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

use crate::classify::{Outcome, classify, describe, is_cap_error};
use crate::result::{ErrorKind, HostResult, State};
use crate::rex::{NewSession, RexClient};
use crate::store::{SCROLLBACK_WARN_LINES, Store};

/// Sessions this run created and still owes a kill: session id to host.
#[derive(Clone, Default)]
pub struct Registry(Arc<Mutex<RegistryInner>>);

#[derive(Default)]
struct RegistryInner {
    live: BTreeMap<String, String>,
    /// Every id this run was ever given, so orphan recovery never touches a session of ours
    /// that was deliberately kept (`--keep-panes`).
    seen: BTreeSet<String>,
}

impl Registry {
    pub fn add(&self, session: &str, host: &str) {
        let mut g = self.0.lock().unwrap();
        g.live.insert(session.into(), host.into());
        g.seen.insert(session.into());
    }
    pub fn remove(&self, session: &str) {
        self.0.lock().unwrap().live.remove(session);
    }
    pub fn is_known(&self, session: &str) -> bool {
        self.0.lock().unwrap().seen.contains(session)
    }
    pub fn snapshot(&self) -> Vec<(String, String)> {
        self.0
            .lock()
            .unwrap()
            .live
            .iter()
            .map(|(s, h)| (s.clone(), h.clone()))
            .collect()
    }
}

pub struct Ctx {
    pub rex: RexClient,
    pub store: Store,
    pub run_id: String,
    pub session_label: String,
    pub argv: Vec<String>,
    pub timeout: Duration,
    pub keep_panes: bool,
    pub max_output: usize,
    pub cancel: CancellationToken,
    pub registry: Registry,
}

fn interrupted(host: &str, state: State) -> HostResult {
    HostResult::new(host, state).with_error(ErrorKind::Interrupted, "interrupted by a signal")
}

/// Kill a session. Exit 3 ("not a valid session ID", OBSERVED) means it is already gone.
async fn kill_session(ctx: &Ctx, host: &str, session: &str) -> Result<(), String> {
    match ctx.rex.kill(host, session).await {
        Ok(o) if o.success() || o.code == Some(3) => {
            ctx.registry.remove(session);
            Ok(())
        }
        Ok(o) if o.guard_expired => Err("rex kill did not finish in time".into()),
        Ok(o) => Err(describe(&o.stderr, o.code)),
        Err(e) => Err(format!("{e:#}")),
    }
}

/// After a `new` that failed, timed out or returned something unreadable, the server may
/// still have created the session, and fleet was never given its id. Find sessions on that
/// host carrying this run's label that fleet does not know, and kill them. The label is
/// `fleet-<random>` per run, so this cannot reach another run's or a person's sessions
/// (a `FLEET_SESSION_LABEL` override is the caller's responsibility). If the host cannot be
/// asked or a kill fails, say so, with the commands to finish the job by hand.
async fn recover_orphans(ctx: &Ctx, host: &str, expired: bool, res: &mut HostResult) {
    if expired {
        // Give a `new` that was cut off a moment to land on the server before looking.
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let manual = |why: &str| {
        format!(
            "a session labelled {} may exist on {host} ({why}); check `rex -S {host} ls` and remove it with `rex -S {host} kill SESSION`",
            ctx.session_label
        )
    };
    let listed = match ctx.rex.sessions(host).await {
        Ok(o) if o.success() => {
            crate::rex::sessions_with_label(&o.stdout_text(), &ctx.session_label)
        }
        _ => None,
    };
    let Some(found) = listed else {
        res.orphan_warning = Some(manual("could not list its sessions"));
        return;
    };
    let mut failed = false;
    for id in found.into_iter().filter(|id| !ctx.registry.is_known(id)) {
        match kill_session(ctx, host, &id).await {
            Ok(()) => res.orphans_killed.push(id),
            Err(_) => failed = true,
        }
    }
    if failed {
        res.orphan_warning = Some(manual("a kill failed"));
    }
}

pub async fn run_host(ctx: &Ctx, host: &str) -> HostResult {
    if ctx.cancel.is_cancelled() {
        return interrupted(host, State::Skipped);
    }
    let started = Instant::now();
    let elapsed = || u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let mut res = HostResult::new(host, State::Failed);

    // Not raced against cancellation: dropping `new` mid-flight could orphan a session.
    let created = match ctx
        .rex
        .new_session(host, &ctx.session_label, &ctx.argv)
        .await
    {
        Ok(o) => o,
        Err(e) => {
            res.duration_ms = elapsed();
            return res.with_error(ErrorKind::Transport, format!("{e:#}"));
        }
    };
    if !created.success() {
        recover_orphans(ctx, host, created.guard_expired, &mut res).await;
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
            recover_orphans(ctx, host, false, &mut res).await;
            res.duration_ms = elapsed();
            return res.with_error(ErrorKind::Protocol, format!("{e:#}"));
        }
    };
    ctx.registry.add(&session.session_id, host);
    res.session = Some(session.session_id.clone());
    let Some(block) = session.block_id().map(String::from) else {
        res.duration_ms = elapsed();
        res.killed = kill_session(ctx, host, &session.session_id).await.is_ok();
        return res.with_error(ErrorKind::Protocol, "rex new returned no block id");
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
    let outcome = match waited {
        Ok(o) if o.guard_expired => Outcome::Timeout,
        Ok(o) => classify(&o.stdout_text(), &o.stderr, o.code),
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
            capture = true;
        }
        Outcome::Timeout => {
            res.state = State::Timeout;
            res = res.with_error(
                ErrorKind::Timeout,
                format!("no exit within {}s", ctx.timeout.as_secs().max(1)),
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
        // One retry here, so a transient failure does not report a dead session as left running.
        let mut kill = kill_session(ctx, host, &session.session_id).await;
        if kill.is_err() {
            kill = kill_session(ctx, host, &session.session_id).await;
        }
        match kill {
            Ok(()) => res.killed = true,
            Err(e) => {
                res.kill_error = Some(crate::sanitize::truncate_chars(
                    &crate::sanitize::clean_line(&e),
                    300,
                ))
            }
        }
    } else {
        ctx.registry.remove(&session.session_id);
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
            let text = o.stdout_text();
            res.truncated = o.truncated();
            res.scrollback_possibly_dropped = o.stdout_lines >= SCROLLBACK_WARN_LINES;
            if text.is_empty() {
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
}

pub async fn cleanup(ctx: &Arc<Ctx>, parallel: usize) -> Vec<String> {
    let sem = Arc::new(Semaphore::new(parallel.max(1)));
    let mut set = JoinSet::new();
    for (session, host) in ctx.registry.snapshot() {
        let (ctx, sem) = (ctx.clone(), sem.clone());
        set.spawn(async move {
            let _permit = sem.acquire_owned().await.ok();
            kill_session(&ctx, &host, &session)
                .await
                .is_ok()
                .then_some(session)
        });
    }
    let mut killed = Vec::new();
    while let Some(joined) = set.join_next().await {
        if let Ok(Some(session)) = joined {
            killed.push(session);
        }
    }
    killed
}

/// Run `hosts` with at most `parallel` in flight, started in the order given (each host's
/// permit is taken before its task is spawned, so `--parallel 1` really is one after another).
/// `on_done` sees each terminal result as it lands; results of interrupted hosts are held
/// until cleanup has run so `killed` is true. Returns results in the order of `hosts`.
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
    let mut land =
        |joined: Result<(tokio::task::Id, (usize, HostResult)), tokio::task::JoinError>,
         names: &HashMap<tokio::task::Id, usize>| {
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
            if res.interrupted() {
                held.push((idx, res));
            } else {
                on_done(&res);
                done[idx] = Some(res);
            }
        };
    for (idx, host) in hosts.iter().enumerate() {
        // Wait for a permit while still landing finished hosts as they complete.
        let permit = loop {
            tokio::select! {
                p = sem.clone().acquire_owned() => break p.ok(),
                Some(joined) = set.join_next_with_id(), if !set.is_empty() => land(joined, &names),
            }
        };
        let (c, h) = (ctx.clone(), host.clone());
        let handle = set.spawn(async move {
            let _permit = permit;
            (idx, run_host(&c, &h).await)
        });
        names.insert(handle.id(), idx);
    }
    while let Some(joined) = set.join_next_with_id().await {
        land(joined, &names);
    }
    // Always: this also catches a session whose task panicked or whose kill failed once.
    let killed = cleanup(&ctx, parallel).await;
    for (idx, mut res) in held {
        res.killed = res.session.as_ref().is_some_and(|s| killed.contains(s));
        on_done(&res);
        done[idx] = Some(res);
    }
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
