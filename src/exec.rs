//! Running the command on each host and cleaning up after it.
//!
//! Per host: `new` (l.5882), `wait` (l.6763), `capture` (l.6070), `kill` (l.6096).
//! Sessions are tracked by the id `new --json` returned, never by label: duplicate
//! labels are allowed and make label targets ambiguous (OBSERVED).

use std::collections::{BTreeMap, HashMap};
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
pub struct Registry(Arc<Mutex<BTreeMap<String, String>>>);

impl Registry {
    pub fn add(&self, session: &str, host: &str) {
        self.0.lock().unwrap().insert(session.into(), host.into());
    }
    pub fn remove(&self, session: &str) {
        self.0.lock().unwrap().remove(session);
    }
    pub fn snapshot(&self) -> Vec<(String, String)> {
        self.0
            .lock()
            .unwrap()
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

    // A timed-out command is still running, so it is always killed (it would leak a session
    // otherwise); `--keep-panes` keeps the finished ones.
    if res.state == State::Timeout || !ctx.keep_panes {
        match kill_session(ctx, host, &session.session_id).await {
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

/// Run `hosts` with at most `parallel` in flight. `on_done` sees each terminal result as it
/// lands; results of interrupted hosts are held until cleanup has run so `killed` is true.
/// Returns results in the order of `hosts`.
pub async fn fan_out(
    ctx: Arc<Ctx>,
    hosts: &[String],
    parallel: usize,
    on_done: &mut dyn FnMut(&HostResult),
) -> Vec<HostResult> {
    let sem = Arc::new(Semaphore::new(parallel.max(1)));
    let mut set = JoinSet::new();
    let mut names = HashMap::new();
    for host in hosts {
        let (c, s, h) = (ctx.clone(), sem.clone(), host.clone());
        let handle = set.spawn(async move {
            let _permit = s.acquire_owned().await.ok();
            run_host(&c, &h).await
        });
        names.insert(handle.id(), host.clone());
    }
    let mut done: HashMap<String, HostResult> = HashMap::new();
    let mut held = Vec::new();
    while let Some(joined) = set.join_next_with_id().await {
        let res = match joined {
            Ok((_, res)) => res,
            Err(e) => {
                let host = names.get(&e.id()).cloned().unwrap_or_default();
                HostResult::new(&host, State::Failed)
                    .with_error(ErrorKind::Internal, format!("host task failed: {e}"))
            }
        };
        if res.interrupted() {
            held.push(res);
        } else {
            on_done(&res);
            done.insert(res.host.clone(), res);
        }
    }
    // Always: this also catches a session whose task panicked or whose kill failed once.
    let killed = cleanup(&ctx, parallel).await;
    for mut res in held {
        res.killed = res.session.as_ref().is_some_and(|s| killed.contains(s));
        on_done(&res);
        done.insert(res.host.clone(), res);
    }
    hosts.iter().filter_map(|h| done.remove(h)).collect()
}
