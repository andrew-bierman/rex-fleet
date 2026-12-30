//! Running the command on each host and cleaning up after it.
//!
//! Per host: `new` (l.5882), `wait` (l.6763), `capture` (l.6070), `kill` (l.6096).
//! Sessions are tracked by the id `new --json` returned, never by label: duplicate
//! labels are allowed and make label targets ambiguous (OBSERVED).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::classify::{Outcome, abnormal_exit, classify, describe, is_cap_error};
use crate::result::{ErrorKind, HostResult, State};
use crate::rex::{NewSession, RexClient, whole_secs};
use crate::store::{SCROLLBACK_WARN_LINES, Store};

mod progress;
use progress::Progress;

/// How often a run that is still waiting says which hosts it waits for.
const HEARTBEAT: Duration = Duration::from_secs(15);

/// Sessions this run created and still owes a kill: `(host, session id)`.
#[derive(Clone, Default)]
pub struct Registry(Arc<Mutex<RegistryInner>>);

#[derive(Default)]
struct RegistryInner {
    live: BTreeSet<(String, String)>,
    /// Every `(host, session id)` this run was ever given, so orphan recovery never touches a
    /// session of ours that was deliberately kept (`--keep-panes`).
    seen: BTreeSet<(String, String)>,
    /// Hosts with a `new` in flight, and its session label: a session may exist there that has
    /// no id here yet.
    creating: BTreeMap<String, String>,
}

type Pairs = Vec<(String, String)>;

impl Registry {
    /// Cleanup must still work after a host task panicked while holding the lock: the data is a
    /// set of ids that every update leaves whole, so a poisoned lock is safe to keep using.
    fn inner(&self) -> std::sync::MutexGuard<'_, RegistryInner> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    pub fn creating(&self, host: &str, label: &str) {
        self.inner().creating.insert(host.into(), label.into());
    }
    /// The `new` on `host` is settled: registered, recovered or warned about.
    pub fn created(&self, host: &str) {
        self.inner().creating.remove(host);
    }
    /// Live sessions as (session, host) and creates in flight as (host, label), read together
    /// so a `new` that returns right now is in one of them.
    pub fn owed(&self) -> (Pairs, Pairs) {
        let g = self.inner();
        let live = g
            .live
            .iter()
            .map(|(host, session)| (session.clone(), host.clone()))
            .collect();
        let creating = g
            .creating
            .iter()
            .map(|(a, b)| (a.clone(), b.clone()))
            .collect();
        (live, creating)
    }
    pub fn add(&self, host: &str, session: &str) {
        let key = (host.into(), session.into());
        let mut g = self.inner();
        g.live.insert(key.clone());
        g.seen.insert(key);
    }
    pub fn remove(&self, host: &str, session: &str) {
        self.inner().live.remove(&(host.into(), session.into()));
    }
    pub fn is_known(&self, host: &str, session: &str) -> bool {
        self.inner().seen.contains(&(host.into(), session.into()))
    }
}

pub struct Ctx {
    pub rex: RexClient,
    pub store: Store,
    pub run_id: String,
    pub session_label: String,
    /// The label was generated for this run, so any session carrying it is this run's.
    pub label_is_unique: bool,
    pub argv: Vec<String>,
    pub timeout: Duration,
    pub keep_panes: bool,
    pub max_output: usize,
    pub cancel: CancellationToken,
    pub registry: Registry,
}

impl Ctx {
    /// The label for the session of host number `idx`. A generated label is different on every
    /// host: two Rex labels can name one server, and looking there for the session of a failed
    /// `new` must not find the other one's.
    fn label_for(&self, idx: usize) -> String {
        if self.label_is_unique {
            format!("{}-{}", self.session_label, idx + 1)
        } else {
            self.session_label.clone()
        }
    }
}

fn interrupted(host: &str, state: State) -> HostResult {
    HostResult::new(host, state).with_error(ErrorKind::Interrupted, "interrupted by a signal")
}

/// Kill a session. Exit 3 ("not a valid session ID", OBSERVED) means it is already gone.
async fn kill_session(ctx: &Ctx, host: &str, session: &str) -> Result<(), String> {
    match ctx.rex.kill(host, session).await {
        Ok(o) if o.success() || o.code == Some(3) => {
            ctx.registry.remove(host, session);
            Ok(())
        }
        Ok(o) if o.guard_expired => Err("rex kill did not finish in time".into()),
        Ok(o) => Err(describe(&o.stderr, o.code)),
        Err(e) => Err(format!("{e:#}")),
    }
}

/// Kill with one retry, so a transient failure does not report a dead session as left running.
async fn kill_with_retry(ctx: &Ctx, host: &str, session: &str) -> Result<(), String> {
    if kill_session(ctx, host, session).await.is_ok() {
        return Ok(());
    }
    kill_session(ctx, host, session).await
}

fn settle_kill(res: &mut HostResult, kill: Result<(), String>) {
    res.killed = kill.is_ok();
    res.kill_error = kill
        .err()
        .map(|e| crate::sanitize::truncate_chars(&crate::sanitize::clean_line(&e), 300));
}

/// How to find and remove a session fleet never got an id for.
pub fn manual_cleanup(host: &str, label: &str, why: &str) -> String {
    format!(
        "a session labelled {label} may exist on {host} ({why}); check `rex -S {host} ls` and remove it with `rex -S {host} kill SESSION`"
    )
}

/// After a `new` that failed, timed out or returned something unreadable, the server may
/// still have created the session, and fleet was never given its id. Find sessions on that
/// host carrying this label that fleet does not know, and kill them. The label is
/// `fleet-<random>-<n>`, per run and host, so this cannot reach any other session.
/// A `FLEET_SESSION_LABEL` can match sessions fleet did not create, so then nothing is
/// killed by label. If the host cannot be asked, a kill fails or the label is not unique,
/// say so, with the commands to finish the job by hand.
async fn recover_orphans(ctx: &Ctx, host: &str, label: &str, cut_off: bool, res: &mut HostResult) {
    if cut_off {
        // Give a `new` that was cut off a moment to land on the server before looking.
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let manual = |why: &str| manual_cleanup(host, label, why);
    if !ctx.label_is_unique {
        res.orphan_warning = Some(manual(
            "FLEET_SESSION_LABEL is set, so fleet cannot tell it from other sessions",
        ));
        return;
    }
    let listed = match ctx.rex.sessions(host).await {
        Ok(o) if o.success() => crate::rex::sessions_with_label(&o.stdout_text(), label),
        _ => None,
    };
    let Some(found) = listed else {
        res.orphan_warning = Some(manual("could not list its sessions"));
        return;
    };
    let found: Vec<String> = found
        .into_iter()
        .filter(|id| !ctx.registry.is_known(host, id))
        .collect();
    // No answer in time is not a refusal: the server can still be creating the session.
    if cut_off && found.is_empty() {
        res.orphan_warning = Some(manual("`rex new` timed out and it may still appear"));
    }
    let mut failed = false;
    for id in found {
        match kill_with_retry(ctx, host, &id).await {
            Ok(()) => res.orphans_killed.push(id),
            Err(_) => failed = true,
        }
    }
    if failed {
        res.orphan_warning = Some(manual("a kill failed"));
    }
}

async fn run_host(ctx: &Ctx, host: &str, label: &str) -> HostResult {
    let res = run_host_inner(ctx, host, label).await;
    ctx.registry.created(host);
    res
}

async fn run_host_inner(ctx: &Ctx, host: &str, label: &str) -> HostResult {
    if ctx.cancel.is_cancelled() {
        return interrupted(host, State::Skipped);
    }
    let started = Instant::now();
    let elapsed = || u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let mut res = HostResult::new(host, State::Failed);

    ctx.registry.creating(host, label);
    // Not raced against cancellation: dropping `new` mid-flight could orphan a session.
    let created = match ctx.rex.new_session(host, label, &ctx.argv).await {
        Ok(o) => o,
        Err(e) => {
            res.duration_ms = elapsed();
            return res.with_error(ErrorKind::Transport, format!("{e:#}"));
        }
    };
    if !created.success() {
        // At a server limit the create was refused, so there is nothing to look for.
        if !is_cap_error(&created.stderr) {
            // Rex's own `--timeout` cuts a `new` off before fleet's guard does.
            let cut_off = created.guard_expired || created.stderr.contains("timed out");
            recover_orphans(ctx, host, label, cut_off, &mut res).await;
        }
        res.duration_ms = elapsed();
        return if created.guard_expired {
            res.with_error(ErrorKind::Transport, "rex new did not finish in time")
        } else if is_cap_error(&created.stderr) {
            res.with_error(ErrorKind::Cap, describe(&created.stderr, created.code))
        } else {
            res.with_error(
                ErrorKind::Transport,
                describe(&created.stderr, created.code),
            )
        };
    }
    let session = match NewSession::parse(&created.stdout_text()) {
        Ok(s) => s,
        Err(e) => {
            recover_orphans(ctx, host, label, false, &mut res).await;
            res.duration_ms = elapsed();
            return res.with_error(ErrorKind::Protocol, format!("{e:#}"));
        }
    };
    ctx.registry.add(host, &session.session_id);
    ctx.registry.created(host);
    res.session = Some(session.session_id.clone());
    let Some(block) = session.block_id().map(String::from) else {
        res.duration_ms = elapsed();
        let kill = kill_with_retry(ctx, host, &session.session_id).await;
        settle_kill(&mut res, kill);
        return res.with_error(ErrorKind::Protocol, "rex new returned no usable block id");
    };
    res.block = Some(block.clone());
    if ctx.cancel.is_cancelled() {
        res.duration_ms = elapsed();
        return res.with_error(ErrorKind::Interrupted, "interrupted by a signal");
    }

    let waited = tokio::select! {
        biased;
        () = ctx.cancel.cancelled() => None,
        o = ctx.rex.wait(host, &session.session_id, &block, ctx.timeout) => Some(o),
    };
    res.duration_ms = elapsed();
    let Some(waited) = waited else {
        return res.with_error(ErrorKind::Interrupted, "interrupted by a signal");
    };
    let mut abnormal = None;
    let outcome = match waited {
        Ok(o) if o.guard_expired => Outcome::Timeout,
        Ok(o) => {
            abnormal = abnormal_exit(&o.stdout_text());
            classify(&o.stdout_text(), &o.stderr, o.code)
        }
        Err(e) => Outcome::Transport(format!("{e:#}")),
    };
    let mut capture = false;
    match outcome {
        Outcome::Exited(0) => {
            res.state = State::Ok;
            res.exit_code = Some(0);
            capture = true;
        }
        Outcome::Exited(n) => {
            res.exit_code = Some(n);
            if let Some(why) = abnormal {
                res = res.with_error(ErrorKind::Signal, why);
            }
            capture = true;
        }
        Outcome::Timeout => {
            res.state = State::Timeout;
            res = res.with_error(
                ErrorKind::Timeout,
                format!("no exit within {}s", whole_secs(ctx.timeout)),
            );
            capture = true;
        }
        Outcome::Closed => {
            res = res.with_error(
                ErrorKind::Closed,
                "the block was closed from outside while waiting",
            )
        }
        Outcome::Transport(m) => res = res.with_error(ErrorKind::Transport, m),
    }
    if capture {
        capture_output(ctx, host, &session.session_id, &block, &mut res).await;
    }

    // `--keep-panes` keeps only sessions whose command finished. Without a known exit code
    // (timeout, failed wait, closed block) it may still be running and would leak a session.
    if res.exit_code.is_none() || !ctx.keep_panes {
        let kill = kill_with_retry(ctx, host, &session.session_id).await;
        settle_kill(&mut res, kill);
    } else {
        ctx.registry.remove(host, &session.session_id);
    }
    res
}

async fn capture_output(ctx: &Ctx, host: &str, session: &str, block: &str, res: &mut HostResult) {
    let note = |res: &mut HostResult, kind: ErrorKind, msg: String| {
        if res.error.is_none() {
            res.set_error(kind, msg);
        }
    };
    match ctx.rex.capture(host, session, block, ctx.max_output).await {
        Ok(o) if o.success() => {
            let mut text = o.stdout_text();
            res.truncated = o.truncated();
            // Each invalid byte became a three-byte U+FFFD, so the text can be over the cap again.
            let (capped, over) = cap_lossy_text(text, ctx.max_output);
            text = capped;
            if over {
                res.truncated = true;
            }
            res.scrollback_possibly_dropped = o.stdout_lines >= SCROLLBACK_WARN_LINES;
            // `rex capture` ends its output with a newline even when the screen is blank.
            if text.is_empty() || text == "\n" {
                return;
            }
            res.output_bytes = text.len() as u64;
            match ctx.store.write_output(&ctx.run_id, host, &text) {
                Ok(rel) => res.output_ref = Some(rel),
                Err(e) => note(
                    res,
                    ErrorKind::Store,
                    format!("could not save output: {e:#}"),
                ),
            }
            res.preview = Some(text);
        }
        Ok(o) if o.guard_expired => note(
            res,
            ErrorKind::Capture,
            "rex capture did not finish in time".into(),
        ),
        Ok(o) => note(
            res,
            ErrorKind::Capture,
            format!("capture failed: {}", describe(&o.stderr, o.code)),
        ),
        Err(e) => note(res, ErrorKind::Capture, format!("capture failed: {e:#}")),
    }
    // A capture or save failure after a clean exit is not success: the output is
    // missing, so the host is failed (exit 1) rather than ok with exit 0.
    if res.state == State::Ok
        && matches!(res.error_kind, Some(ErrorKind::Capture | ErrorKind::Store))
    {
        res.state = State::Failed;
    }
}

/// Keep at most `cap` bytes of lossy text, dropping from the front on a char boundary.
/// Returns the text and whether anything was dropped. `from_utf8_lossy` can expand one
/// raw byte to a three-byte U+FFFD, so a byte cap applied before decoding is not enough.
pub fn cap_lossy_text(mut text: String, cap: usize) -> (String, bool) {
    if text.len() <= cap {
        return (text, false);
    }
    text.drain(..text.ceil_char_boundary(text.len() - cap));
    (text, true)
}

/// Kill every session still registered. Returns how each kill went, by `(host, session id)`.
pub async fn cleanup(
    ctx: &Arc<Ctx>,
    parallel: usize,
) -> HashMap<(String, String), Result<(), String>> {
    let sem = Arc::new(Semaphore::new(parallel.max(1)));
    let mut set = JoinSet::new();
    for (session, host) in ctx.registry.owed().0 {
        let (ctx, sem) = (ctx.clone(), sem.clone());
        set.spawn(async move {
            let _permit = sem.acquire_owned().await.ok();
            let kill = kill_with_retry(&ctx, &host, &session).await;
            ((host, session), kill)
        });
    }
    let mut kills = HashMap::new();
    while let Some(joined) = set.join_next().await {
        if let Ok((key, kill)) = joined {
            kills.insert(key, kill);
        }
    }
    kills
}

/// Run `hosts` with at most `parallel` in flight, started in the order given (each host's
/// permit is taken before its task is spawned, so `--parallel 1` really is one after another).
/// `on_done` sees each terminal result as it lands; results whose session still needs a kill
/// (interrupted, or the kill failed) are held until cleanup has run, so `killed` is final. Returns results in the order of `hosts`.
/// When stderr is a terminal, each result and the hosts still running are also shown there.
pub async fn fan_out(
    ctx: Arc<Ctx>,
    hosts: &[String],
    parallel: usize,
    on_done: &mut dyn FnMut(&HostResult),
) -> Vec<HostResult> {
    let sem = Arc::new(Semaphore::new(parallel.max(1)));
    let mut set: JoinSet<(usize, HostResult)> = JoinSet::new();
    let mut names = HashMap::new();
    let mut done: Vec<Option<HostResult>> = hosts.iter().map(|_| None).collect();
    let mut held: Vec<(usize, HostResult)> = Vec::new();
    let mut progress = Progress::for_stderr(hosts.len());
    let mut beat = tokio::time::interval_at(tokio::time::Instant::now() + HEARTBEAT, HEARTBEAT);
    beat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut land =
        |joined: Result<(tokio::task::Id, (usize, HostResult)), tokio::task::JoinError>,
         names: &HashMap<tokio::task::Id, usize>,
         progress: &mut Progress| {
            let (idx, res) = match joined {
                Ok((_, pair)) => pair,
                Err(e) => {
                    let idx = names.get(&e.id()).copied().unwrap_or_default();
                    let host = hosts.get(idx).cloned().unwrap_or_default();
                    (
                        idx,
                        HostResult::new(&host, State::Failed)
                            .with_error(ErrorKind::Internal, format!("host task failed: {e}")),
                    )
                }
            };
            progress.stopped(idx);
            if res.interrupted() || res.kill_error.is_some() {
                held.push((idx, res));
            } else {
                on_done(&res);
                progress.landed(&res);
                done[idx] = Some(res);
            }
        };
    for (idx, host) in hosts.iter().enumerate() {
        // Wait for a permit while still landing finished hosts as they complete.
        let permit = loop {
            tokio::select! {
                p = sem.clone().acquire_owned() => break p.ok(),
                Some(joined) = set.join_next_with_id(), if !set.is_empty() => {
                    land(joined, &names, &mut progress);
                }
                _ = beat.tick(), if progress.enabled() => progress.heartbeat(),
            }
        };
        let (c, h) = (ctx.clone(), host.clone());
        let handle = set.spawn(async move {
            let _permit = permit;
            (idx, run_host(&c, &h, &c.label_for(idx)).await)
        });
        names.insert(handle.id(), idx);
        progress.started(idx, host);
    }
    while !set.is_empty() {
        tokio::select! {
            Some(joined) = set.join_next_with_id() => land(joined, &names, &mut progress),
            _ = beat.tick(), if progress.enabled() => progress.heartbeat(),
            // Never a panic here: it would skip the cleanup below.
            else => break,
        }
    }
    // Always: this also catches a session whose task panicked or whose kill failed once.
    let mut kills = cleanup(&ctx, parallel).await;
    for (idx, mut res) in held {
        if let Some(kill) = res
            .session
            .as_ref()
            .and_then(|s| kills.remove(&(res.host.clone(), s.clone())))
        {
            settle_kill(&mut res, kill);
        }
        on_done(&res);
        progress.landed(&res);
        done[idx] = Some(res);
    }
    // Before the caller prints the summary, so the last lines do not land in the middle of it.
    progress.finish().await;
    done.into_iter()
        .enumerate()
        .map(|(i, r)| {
            r.unwrap_or_else(|| {
                HostResult::new(&hosts[i], State::Failed)
                    .with_error(ErrorKind::Internal, "host produced no result")
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cap_lossy_text_keeps_at_most_the_cap_on_char_boundaries() {
        // 2000 invalid bytes become 2000 three-byte replacements; the cap is in bytes.
        let expanded = "\u{fffd}".repeat(2000);
        let (capped, over) = cap_lossy_text(expanded, 1024);
        assert!(over);
        assert!(capped.len() <= 1024, "{} bytes", capped.len());
        assert!(capped.chars().all(|c| c == '\u{fffd}'));
        let (kept, over) = cap_lossy_text("hello".into(), 1024);
        assert_eq!((kept.as_str(), over), ("hello", false));
        // A cut inside a multi-byte character drops to the next boundary, not mid-char.
        let (capped, over) = cap_lossy_text("ééééé".into(), 5);
        assert!(
            over && capped.len() <= 5,
            "{capped:?} {} bytes",
            capped.len()
        );
    }

    #[test]
    fn a_panic_while_holding_the_registry_does_not_stop_cleanup_from_seeing_sessions() {
        let reg = Registry::default();
        reg.add("alpha", "session:aa");
        reg.creating("bravo", "fleet-x-2");
        let poisoner = reg.clone();
        let _ = std::thread::spawn(move || {
            let _guard = poisoner.0.lock().unwrap();
            panic!("host task died holding the registry");
        })
        .join();
        assert!(reg.0.is_poisoned());
        let (live, creating) = reg.owed();
        assert_eq!(live, [("session:aa".to_string(), "alpha".to_string())]);
        assert_eq!(creating, [("bravo".to_string(), "fleet-x-2".to_string())]);
        reg.remove("alpha", "session:aa");
        reg.created("bravo");
        assert!(reg.is_known("alpha", "session:aa"));
        assert!(!reg.is_known("bravo", "session:aa"));
        assert_eq!(reg.owed(), (vec![], vec![]));
    }

    #[test]
    fn two_hosts_with_the_same_session_id_are_both_tracked_and_removed_independently() {
        let reg = Registry::default();
        reg.add("alpha", "session:00000001");
        reg.add("bravo", "session:00000001");
        let (live, _) = reg.owed();
        assert_eq!(
            live,
            [
                ("session:00000001".to_string(), "alpha".to_string()),
                ("session:00000001".to_string(), "bravo".to_string()),
            ]
        );
        reg.remove("alpha", "session:00000001");
        let (live, _) = reg.owed();
        assert_eq!(
            live,
            [("session:00000001".to_string(), "bravo".to_string())]
        );
        assert!(reg.is_known("alpha", "session:00000001"));
        assert!(reg.is_known("bravo", "session:00000001"));
    }
}
