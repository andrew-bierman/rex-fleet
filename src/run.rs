//! `fleet run`: plan, confirm, fan out, clean up, report.

use std::cell::Cell;
use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::io::Write as _;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::anyhow;
use serde::Serialize;
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio_util::sync::CancellationToken;

use crate::canary::fan_out_after_canary;
use crate::classify::describe;
use crate::cli::RunArgs;
use crate::exec::{Ctx, Registry, manual_cleanup};
use crate::history::History;
use crate::hosts::{self, HostEntry, Reach};
use crate::recent::{self, Failure};
use crate::records::{CMD_BYTES, Common, HostEvent, RunFinish, RunStart, truncate_cmd};
use crate::report::{
    Disposition, PlanView, Planned, err, render_dry_run, render_plan, render_summary,
};
use crate::result::{Counts, ErrorKind, HostResult, State};
use crate::retry::Retry;
use crate::rex::{EXPECTED_API_REVISION, RexClient, whole_secs};
use crate::run_json;
use crate::safety;
use crate::sanitize::{clean_line, display_label, truncate_chars, valid_label};
use crate::store::Store;

pub enum Fail {
    Usage(String),
    Internal(anyhow::Error),
}

impl From<anyhow::Error> for Fail {
    fn from(e: anyhow::Error) -> Self {
        Fail::Internal(e)
    }
}

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(0))
}

/// The label from `FLEET_SESSION_LABEL`, if set. An unusable one is refused: running under
/// another label would hide the sessions from whoever looks for theirs.
fn label_override() -> Result<Option<String>, Fail> {
    let Some(raw) = std::env::var_os("FLEET_SESSION_LABEL").filter(|l| !l.is_empty()) else {
        return Ok(None);
    };
    match raw.to_str() {
        Some(l) if valid_label(l) => Ok(Some(l.into())),
        _ => Err(Fail::Usage(
            "FLEET_SESSION_LABEL must start with a letter or digit and use at most 63 letters, digits, dots, dashes or underscores".into(),
        )),
    }
}

/// Every host in flight holds a few descriptors, and `--parallel 256` needs more than the 256
/// that macOS allows by default. The hard limit stays as it is; failing here changes nothing.
fn raise_open_file_limit() {
    const WANTED: libc::rlim_t = 4096;
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: both calls only read or write the struct passed to them.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) == 0 && lim.rlim_cur < WANTED {
            lim.rlim_cur = WANTED.min(lim.rlim_max);
            libc::setrlimit(libc::RLIMIT_NOFILE, &lim);
        }
    }
}

fn out(text: &str) {
    let _ = std::io::stdout().write_all(text.as_bytes());
}

fn out_json(doc: &serde_json::Value) {
    // `{:#}` is the pretty form, as `status` and `show` print.
    out(&format!("{doc:#}\n"));
}

pub(crate) fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// SIGINT, SIGTERM or SIGHUP before any session exists: there is nothing to clean up, but
/// the exit code is still 130, and a `rex` call in flight is killed, not left behind in its
/// own process group. `prompting` marks the blocking read of the confirmation answer.
struct EarlySignals {
    cancel: CancellationToken,
    prompting: Arc<std::sync::atomic::AtomicBool>,
    task: tokio::task::JoinHandle<()>,
}

const INTERRUPTED_EARLY: &str = "fleet: interrupted; nothing ran\n";

impl EarlySignals {
    fn watch() -> Result<Self, Fail> {
        use std::sync::atomic::Ordering;
        let mut signals = Signals::install().map_err(|e| Fail::Internal(e.into()))?;
        let cancel = CancellationToken::new();
        let prompting = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (token, flag) = (cancel.clone(), prompting.clone());
        let task = tokio::spawn(async move {
            signals.next().await;
            token.cancel();
            // The prompt blocks its thread on stdin and cannot see the token.
            if flag.load(Ordering::SeqCst) {
                err("\n");
                err(INTERRUPTED_EARLY);
                std::process::exit(130);
            }
        });
        Ok(Self {
            cancel,
            prompting,
            task,
        })
    }

    /// `work`, unless a signal arrives first. Dropping `work` kills its `rex` child.
    async fn or_interrupted<T>(&self, work: impl Future<Output = T>) -> Option<T> {
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => None,
            done = work => Some(done),
        }
    }
}

fn interrupted_early() -> Result<i32, Fail> {
    err(INTERRUPTED_EARLY);
    Ok(130)
}

pub async fn run(args: RunArgs) -> Result<i32, Fail> {
    let prepared = safety::prepare_command(&args.command).map_err(Fail::Usage)?;
    let secret_hits = safety::secret_hits(&prepared.argv);
    if !secret_hits.is_empty() && !args.dry && !args.allow_secret_args {
        return Err(Fail::Usage(format!(
            "refusing to run: the command looks like it carries a secret ({}). Arguments are visible in `ps` on every host. Put the secret in a file on the host instead, or pass --allow-secret-args to run anyway (flagged arguments are then redacted in the run records, not on the hosts)",
            secret_hits.join("; ")
        )));
    }
    let label_override = label_override()?;
    let bin = std::env::var_os("FLEET_REX_BIN")
        .filter(|b| !b.is_empty())
        .unwrap_or_else(|| "rex".into());
    let rex = RexClient::new(bin.into(), args.call_timeout);
    let early = EarlySignals::watch()?;
    let retry = match &args.retry {
        None => None,
        Some(wanted) => {
            let history = History::new(Store::default_dir()?);
            Some(Retry::load(&history, wanted, now_ms())?)
        }
    };
    let retry_of = retry.as_ref().map(|r| r.run_id.as_str());

    let Some(info) = early.or_interrupted(rex.info()).await else {
        return interrupted_early();
    };
    if let Some(i) = &info
        && i.api_revision != EXPECTED_API_REVISION
    {
        err(&format!(
            "fleet: warning: rex api revision is {}, this build was written against {EXPECTED_API_REVISION}\n",
            i.api_revision
        ));
    }
    let rex_version = info.as_ref().map(|i| {
        format!(
            "{} (api {})",
            truncate_chars(&i.version, 64),
            i.api_revision
        )
    });

    let Some(planned) = early
        .or_interrupted(plan_hosts(&rex, &args, retry.as_ref()))
        .await
    else {
        return interrupted_early();
    };
    // `None`: Rex lists no hosts at all. An empty list: `--exclude` or `--retry` left none.
    let planned = planned?;
    let any_listed = planned.is_some();
    let planned = planned.unwrap_or_default();
    // With no host left to hold back there is no canary, only the run.
    let runnable = planned
        .iter()
        .filter(|p| matches!(p.disposition, Disposition::Run))
        .count();
    let canary = args.canary.map(usize::from).filter(|n| *n < runnable);
    let view = PlanView {
        argv: &prepared.argv,
        wrapped: prepared.wrapped,
        rex_version: rex_version.clone(),
        timeout_s: whole_secs(args.timeout),
        check_timeout_s: whole_secs(args.check_timeout),
        parallel: usize::from(args.parallel),
        canary,
        max_output: args.max_output as u64,
        keep_panes: args.keep_panes,
        hosts: &planned,
        secret_hits: &secret_hits,
    };

    let dry_json = || {
        out_json(&run_json::plan(&run_json::Plan {
            cmd: &safety::redact(&prepared.argv),
            wrapped: prepared.wrapped,
            rex_version: rex_version.as_deref(),
            timeout_ms: millis(args.timeout),
            check_timeout_ms: millis(args.check_timeout),
            parallel: usize::from(args.parallel),
            canary,
            max_output: args.max_output,
            keep_panes: args.keep_panes,
            secret_warnings: &secret_hits,
            retry_of,
            hosts: &planned,
        }));
    };

    if planned.is_empty() {
        let msg = if any_listed && retry.is_some() {
            "--hosts and --exclude leave no host to retry.\n"
        } else if any_listed {
            "--exclude leaves no host to run on.\n"
        } else {
            "Rex lists no hosts on this machine (`rex hosts list`), so there is nothing to run on.\n"
        };
        if args.dry {
            if args.json {
                dry_json();
            } else {
                out(msg);
            }
            return Ok(0);
        }
        return Err(Fail::Usage(msg.trim().into()));
    }
    if args.dry {
        if args.json {
            dry_json();
        } else {
            out(&render_dry_run(&view));
        }
        return Ok(0);
    }

    let to_run: Vec<&Planned> = planned
        .iter()
        .filter(|p| matches!(p.disposition, Disposition::Run))
        .collect();
    let all_skipped = planned
        .iter()
        .all(|p| matches!(p.disposition, Disposition::Skipped { .. }));
    let must_confirm = !to_run.is_empty() && !args.yes;
    // With --json the plan is only worth printing when someone has to read it: to answer the
    // prompt, or to see why nothing ran.
    if !args.json || all_skipped || must_confirm {
        err(&render_plan(&view));
    }
    if all_skipped {
        return Err(Fail::Usage(
            "every selected host was skipped; nothing ran".into(),
        ));
    }
    if must_confirm {
        if !safety::stdin_is_terminal() {
            return Err(Fail::Usage(
                "refusing to run without confirmation: stdin is not a terminal (pass --yes to confirm)".into(),
            ));
        }
        early
            .prompting
            .store(true, std::sync::atomic::Ordering::SeqCst);
        if early.cancel.is_cancelled() {
            return interrupted_early();
        }
        let yes = safety::ask_yes_no("Run this command on the hosts above?");
        early
            .prompting
            .store(false, std::sync::atomic::Ordering::SeqCst);
        if !yes {
            return Err(Fail::Usage("not confirmed; nothing ran".into()));
        }
    }

    let store = Store::open(Store::default_dir()?)?;
    let run_id = ulid::Ulid::new().to_string();
    let machine = gethostname::gethostname().to_string_lossy().into_owned();
    let user = std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| "unknown".into());
    // Bounded like every other free text in a record, or `run_start` may not fit its line.
    let user = truncate_chars(&clean_line(&user), 64);
    let label_is_unique = label_override.is_none();
    let session_label =
        label_override.unwrap_or_else(|| format!("fleet-{}", run_id[18..].to_lowercase()));
    let ctx = Arc::new(Ctx {
        rex,
        store: store.clone(),
        run_id: run_id.clone(),
        session_label,
        label_is_unique,
        argv: prepared.argv.clone(),
        timeout: args.timeout,
        keep_panes: args.keep_panes,
        max_output: args.max_output,
        cancel: CancellationToken::new(),
        registry: Registry::default(),
    });
    raise_open_file_limit();
    let finished = CancellationToken::new();
    watch_signals(ctx.clone(), finished.clone())?;
    // From here the watcher above owns the signals. One that came just before it is honoured.
    early.task.abort();
    if early.cancel.is_cancelled() {
        return interrupted_early();
    }

    let started = Instant::now();
    let recorder = Recorder {
        store: store.clone(),
        run_id: run_id.clone(),
        machine,
        warned: Cell::new(false),
    };

    let (cmd, cmd_trunc) = truncate_cmd(&safety::redact(&prepared.argv), CMD_BYTES);
    recorder.write(|common| RunStart {
        common,
        kind: "run_start",
        user,
        cmd,
        cmd_trunc,
        hosts_selected: planned.iter().map(|p| p.label.clone()).collect(),
        parallel: usize::from(args.parallel),
        timeout_ms: millis(args.timeout),
        keep_panes: args.keep_panes,
        fleet_version: env!("CARGO_PKG_VERSION"),
        rex_version,
    });

    // Results are kept by position in `planned`, never by label: labels can collide.
    let mut results: Vec<Option<HostResult>> = planned.iter().map(|_| None).collect();
    for (i, p) in planned.iter().enumerate() {
        let (state, kind, detail) = match &p.disposition {
            Disposition::Run => continue,
            Disposition::Unreachable { kind, detail } => (State::Unreachable, kind, detail),
            Disposition::Skipped { kind, detail } => (State::Skipped, kind, detail),
        };
        let r = HostResult::new(&p.label, state).with_error(*kind, detail.clone());
        recorder.host_event(&r);
        results[i] = Some(r);
    }

    let run_idx: Vec<usize> = planned
        .iter()
        .enumerate()
        .filter(|(_, p)| matches!(p.disposition, Disposition::Run))
        .map(|(i, _)| i)
        .collect();
    let hosts: Vec<String> = to_run.iter().map(|p| p.real.clone()).collect();
    let ran = fan_out_after_canary(
        ctx.clone(),
        &hosts,
        canary.unwrap_or(0),
        usize::from(args.parallel),
        &mut |r: &HostResult| recorder.host_event(r),
    )
    .await;
    for (i, r) in run_idx.into_iter().zip(ran) {
        results[i] = Some(r);
    }

    let ordered: Vec<HostResult> = results.into_iter().flatten().collect();
    let counts = Counts::of(&ordered);
    let interrupted = ctx.cancel.is_cancelled();
    let exit = if interrupted { 130 } else { counts.exit_code() };
    let duration_ms = millis(started.elapsed());
    recorder.write(|common| RunFinish {
        common,
        kind: "run_finish",
        duration_ms,
        counts,
        exit,
        interrupted,
    });
    // Printing can block for good (a paused pager), so from here one signal is enough to stop.
    finished.cancel();
    if args.json {
        out_json(&run_json::finished(&run_json::Finished {
            run_id: &run_id,
            retry_of,
            state_dir: store.root(),
            exit,
            interrupted,
            duration_ms,
            counts: &counts,
            results: &ordered,
            tail: args.tail,
        }));
        return Ok(exit);
    }
    out(&render_summary(
        &ordered,
        &counts,
        store.root(),
        &run_id,
        args.tail,
    ));
    Ok(exit)
}

/// Every selected host and what will happen to it; `None` when Rex lists no hosts to select from.
async fn plan_hosts(
    rex: &RexClient,
    args: &RunArgs,
    retry: Option<&Retry>,
) -> Result<Option<Vec<Planned>>, Fail> {
    let listed = rex.hosts_list().await.map_err(Fail::Internal)?;
    if listed.guard_expired {
        return Err(Fail::Internal(anyhow!(
            "rex hosts list did not finish in time"
        )));
    }
    if !listed.success() {
        return Err(Fail::Internal(anyhow!(
            "rex hosts list failed: {}",
            describe(&listed.stderr, listed.code)
        )));
    }
    let mut all = hosts::parse_hosts_list(&listed.stdout_text()).map_err(Fail::Internal)?;
    // Added before the selection, so `--hosts` and `--exclude` can name these too.
    let mut unlisted = HashSet::new();
    if let Some(retry) = retry
        && !all.is_empty()
    {
        let gone = retry.unlisted(&all);
        unlisted.extend(gone.iter().map(|h| h.label.clone()));
        all.extend(gone);
    }
    let excluded = match &args.exclude {
        Some(raw) if !all.is_empty() => excluded_labels(&all, raw)?,
        _ => HashSet::new(),
    };
    let mut selected: Vec<HostEntry> = match &args.hosts {
        None if all.is_empty() => return Ok(None),
        None => all,
        Some(raw) => {
            let selectors = hosts::split_selectors(raw).map_err(|e| Fail::Usage(e.to_string()))?;
            hosts::select(&all, &selectors).map_err(|e| Fail::Usage(e.to_string()))?
        }
    };
    selected.retain(|h| !excluded.contains(&h.label) && retry.is_none_or(|r| r.includes(&h.label)));

    // A label that repeats an earlier one, ignoring case (the reachability map is lowercased),
    // is skipped rather than merged into it.
    let mut seen = HashSet::new();
    let dup: Vec<bool> = selected
        .iter()
        .map(|h| !seen.insert(h.label.to_ascii_lowercase()))
        .collect();
    let now = now_ms();
    let failed = recent_failures(args.skip_recent, now)?;
    let recent = |label: &str| failed.get(&label.to_ascii_lowercase());
    // Hosts that failed lately are not probed either: a dead one costs the whole check timeout.
    let valid: Vec<String> = selected
        .iter()
        .zip(&dup)
        .filter(|(h, d)| {
            valid_label(&h.label)
                && !**d
                && !unlisted.contains(&h.label)
                && recent(&h.label).is_none()
        })
        .map(|(h, _)| h.label.clone())
        .collect();
    let reach = reachability(rex, &valid, args).await;

    let planned = selected
        .into_iter()
        .zip(dup)
        .enumerate()
        .map(|(i, (h, is_dup))| {
            // Stand-in labels carry the position, so no two rows can share one.
            if !valid_label(&h.label) {
                return Planned {
                    label: format!("{} (invalid label #{})", display_label(&h.label), i + 1),
                    real: String::new(),
                    disposition: Disposition::Skipped {
                        kind: ErrorKind::InvalidLabel,
                        detail: if h.label.is_empty() {
                            "rex hosts list gave this host no usable label".into()
                        } else {
                            "label has characters that are not safe to pass on".into()
                        },
                    },
                };
            }
            if is_dup {
                return Planned {
                    label: format!("{} (duplicate #{})", h.label, i + 1),
                    real: String::new(),
                    disposition: Disposition::Skipped {
                        kind: ErrorKind::DuplicateLabel,
                        detail: "another selected host has this label, ignoring case".into(),
                    },
                };
            }
            if unlisted.contains(&h.label) {
                return Planned {
                    label: h.label.clone(),
                    real: h.label,
                    disposition: Disposition::Skipped {
                        kind: ErrorKind::NotListed,
                        detail: "in the run to retry, but no longer in rex hosts list".into(),
                    },
                };
            }
            if let Some(failure) = recent(&h.label) {
                return Planned {
                    label: h.label.clone(),
                    real: h.label,
                    disposition: Disposition::Skipped {
                        kind: ErrorKind::RecentFailure,
                        detail: failure.describe(now),
                    },
                };
            }
            let disposition = match &reach {
                Err((kind, detail)) => Disposition::Unreachable {
                    kind: *kind,
                    detail: detail.clone(),
                },
                Ok(map) => match map.get(&h.label.to_ascii_lowercase()) {
                    Some(Reach::Reachable) => Disposition::Run,
                    Some(Reach::Unreachable(detail)) => Disposition::Unreachable {
                        kind: ErrorKind::Unreachable,
                        detail: detail.clone(),
                    },
                    None => Disposition::Unreachable {
                        kind: ErrorKind::NotChecked,
                        detail: "rex hosts check did not report this host".into(),
                    },
                },
            };
            Planned {
                label: h.label.clone(),
                real: h.label,
                disposition,
            }
        })
        .collect();
    Ok(Some(planned))
}

/// The labels `--exclude` names, among every host Rex lists: `--exclude db-1` is right whether
/// or not `--hosts` picked db-1. One that matches no listed host is an error, because a typo
/// would otherwise run the command on the very host it was meant to spare.
fn excluded_labels(all: &[HostEntry], raw: &str) -> Result<HashSet<String>, Fail> {
    let selectors =
        hosts::split_selectors(raw).map_err(|_| Fail::Usage("--exclude is empty".into()))?;
    let matched =
        hosts::select(all, &selectors).map_err(|e| Fail::Usage(format!("--exclude: {e}")))?;
    Ok(matched.into_iter().map(|h| h.label).collect())
}

/// Hosts `--skip-recent` leaves out. Records that cannot be read stop the run: going on would
/// use the very hosts the flag was given to avoid.
fn recent_failures(
    window: Option<Duration>,
    now_ms: u64,
) -> Result<HashMap<String, Failure>, Fail> {
    let Some(window) = window else {
        return Ok(HashMap::new());
    };
    let history = History::new(Store::default_dir()?);
    recent::failures(&history, window, now_ms)
        .map_err(|e| Fail::Internal(e.context("--skip-recent could not read the run records")))
}

type ReachMap = HashMap<String, Reach>;

const CONFLICTING_ROWS: &str = "conflicting rows from rex hosts check";

/// One `rex hosts check`. Any trouble reading it marks every host unreachable:
/// a run never executes blind.
async fn reachability(
    rex: &RexClient,
    labels: &[String],
    args: &RunArgs,
) -> Result<ReachMap, (ErrorKind, String)> {
    if labels.is_empty() {
        return Ok(ReachMap::new());
    }
    let o = rex
        .hosts_check(labels, args.check_timeout)
        .await
        .map_err(|e| {
            (
                ErrorKind::CheckFailed,
                format!("rex hosts check could not run: {e:#}"),
            )
        })?;
    if o.guard_expired {
        return Err((
            ErrorKind::CheckFailed,
            "rex hosts check did not finish in time".into(),
        ));
    }
    if !o.success() {
        return Err((
            ErrorKind::CheckFailed,
            format!("rex hosts check failed: {}", describe(&o.stderr, o.code)),
        ));
    }
    let rows = hosts::parse_hosts_check(&o.stdout_text())
        .map_err(|e| (ErrorKind::CheckUnparsed, clean_line(&format!("{e:#}"))))?;
    Ok(fold_reach(rows))
}

/// Keyed by lowercased identity. Rows for one host that disagree are not trusted
/// either way: a run never executes on contradictory evidence.
fn fold_reach(rows: Vec<(String, Reach)>) -> ReachMap {
    let mut map = ReachMap::new();
    for (label, reach) in rows {
        match map.entry(label.to_ascii_lowercase()) {
            Entry::Vacant(e) => {
                e.insert(reach);
            }
            Entry::Occupied(mut e) => {
                if *e.get() != reach {
                    e.insert(Reach::Unreachable(CONFLICTING_ROWS.into()));
                }
            }
        }
    }
    map
}

/// SIGINT, SIGTERM and SIGHUP (a closed terminal or a dropped SSH connection).
struct Signals {
    int: Signal,
    term: Signal,
    /// `None` under `nohup`, which starts fleet with SIGHUP ignored: it stays ignored.
    hup: Option<Signal>,
}

impl Signals {
    fn install() -> std::io::Result<Self> {
        let hup = if sighup_is_ignored() {
            None
        } else {
            Some(signal(SignalKind::hangup())?)
        };
        Ok(Self {
            int: signal(SignalKind::interrupt())?,
            term: signal(SignalKind::terminate())?,
            hup,
        })
    }

    async fn next(&mut self) {
        let hup = async {
            match &mut self.hup {
                Some(hup) => hup.recv().await,
                None => std::future::pending().await,
            }
        };
        tokio::select! { _ = self.int.recv() => {}, _ = self.term.recv() => {}, _ = hup => {} }
    }
}

fn sighup_is_ignored() -> bool {
    // SAFETY: a null new action only reads the current one into `old`.
    unsafe {
        let mut old: libc::sigaction = std::mem::zeroed();
        libc::sigaction(libc::SIGHUP, std::ptr::null(), &mut old) == 0
            && old.sa_sigaction == libc::SIG_IGN
    }
}

/// Like `err`, but gives up after a second: a paused terminal or a full pipe can block a write
/// for good, and that must not keep a signal from stopping the run.
pub(crate) async fn err_briefly(text: String) {
    let print = tokio::task::spawn_blocking(move || err(&text));
    let _ = tokio::time::timeout(Duration::from_secs(1), print).await;
}

/// The first signal cancels the run and cleans up; the second stops waiting for that. Once
/// the run is `finished` there is nothing left to clean up, so any signal just exits.
fn watch_signals(ctx: Arc<Ctx>, finished: CancellationToken) -> Result<(), Fail> {
    let mut signals = Signals::install().map_err(|e| Fail::Internal(e.into()))?;
    tokio::spawn(async move {
        tokio::select! {
            () = signals.next() => {
                ctx.cancel.cancel();
                err_briefly("fleet: interrupted; cleaning up sessions (signal again to give up waiting)\n".into()).await;
            }
            () = finished.cancelled() => {}
        }
        signals.next().await;
        let (live, creating) = ctx.registry.owed();
        for (session, host) in live {
            ctx.rex.spawn_kill_detached(&host, &session);
        }
        let warnings: String = creating
            .iter()
            .map(|(host, label)| {
                let warning = manual_cleanup(host, label, "`rex new` was still running");
                format!("fleet: WARNING: {warning}\n")
            })
            .collect();
        err_briefly(warnings).await;
        std::process::exit(130);
    });
    Ok(())
}

/// Appends records for one run. A write failure warns once and never stops the run.
struct Recorder {
    store: Store,
    run_id: String,
    machine: String,
    warned: Cell<bool>,
}

impl Recorder {
    fn write<T: Serialize>(&self, build: impl FnOnce(Common) -> T) {
        let ts = now_ms();
        let record = build(Common::new(ts, &self.run_id, &self.machine));
        if let Err(e) = self.store.append(ts, &record)
            && !self.warned.replace(true)
        {
            err(&format!(
                "fleet: warning: could not write run records: {e:#}\n"
            ));
        }
    }

    fn host_event(&self, result: &HostResult) {
        self.write(|common| HostEvent::finished(common, result));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fold(json: &str) -> ReachMap {
        fold_reach(hosts::parse_hosts_check(json).unwrap())
    }

    fn conflict() -> Reach {
        Reach::Unreachable(CONFLICTING_ROWS.into())
    }

    #[test]
    fn rows_that_disagree_about_one_host_make_it_unreachable() {
        let json = include_str!("../tests/fixtures/hosts_check_conflicting_rows.json");
        let map = fold(json);
        assert_eq!(map["alpha"], conflict());
        assert_eq!(map["bravo"], Reach::Reachable);
        assert_eq!(map.len(), 2);
        // The order of the rows does not matter, and a later agreeing row does not undo it.
        let map = fold(
            r#"[{"host":"ALPHA","status":"reachable"},
                {"label":"alpha","status":"down"},
                {"label":"Alpha","status":"reachable"}]"#,
        );
        assert_eq!(map["alpha"], conflict());
    }

    #[test]
    fn identical_duplicate_rows_are_kept() {
        let map = fold(
            r#"[{"label":"alpha","status":"reachable"},
                {"host":"ALPHA","reachable":true},
                {"label":"bravo","status":"down","detail":"x"},
                {"label":"bravo","status":"down","detail":"x"}]"#,
        );
        assert_eq!(map["alpha"], Reach::Reachable);
        assert_eq!(map["bravo"], Reach::Unreachable("down: x".into()));
    }

    #[test]
    fn the_alias_fixtures_fold_without_a_conflict() {
        for json in [
            include_str!("../tests/fixtures/hosts_check_mixed.json"),
            include_str!("../tests/fixtures/hosts_check_alias_host.json"),
            include_str!("../tests/fixtures/hosts_check_alias_name.json"),
            include_str!("../tests/fixtures/hosts_check_alias_mixed.json"),
            include_str!("../tests/fixtures/hosts_check_missing_host.json"),
        ] {
            let map = fold(json);
            assert_eq!(map["alpha"], Reach::Reachable);
            assert_eq!(
                map["charlie"],
                Reach::Unreachable("down: connection answered, not a Rex server".into())
            );
            assert!(map.values().all(|r| *r != conflict()));
        }
        let mixed = fold(include_str!(
            "../tests/fixtures/hosts_check_alias_mixed.json"
        ));
        assert_eq!(mixed["charlie.example.ts.net"], Reach::Reachable);
    }
}
