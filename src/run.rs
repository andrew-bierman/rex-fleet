//! `fleet run`: plan, confirm, fan out, clean up, report.

use std::collections::HashMap;
use std::io::Write;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use anyhow::anyhow;
use tokio::signal::unix::{SignalKind, signal};
use tokio_util::sync::CancellationToken;

use crate::classify::describe;
use crate::cli::RunArgs;
use crate::exec::{Ctx, Registry, fan_out};
use crate::hosts::{self, HostEntry, Reach};
use crate::records::{CMD_BYTES, Common, HostEvent, RunFinish, RunStart, truncate_cmd};
use crate::report::{Disposition, PlanView, Planned, render_dry_run, render_plan, render_summary};
use crate::result::{Counts, HostResult, State};
use crate::rex::{EXPECTED_API_REVISION, RexClient};
use crate::safety;
use crate::sanitize::{clean_line, display_label, valid_label};
use crate::store::Store;

pub enum Fail {
    /// Bad usage or a safety refusal: exit 64.
    Usage(String),
    /// Something broke inside fleet or rex: exit 70.
    Internal(anyhow::Error),
}

impl From<anyhow::Error> for Fail {
    fn from(e: anyhow::Error) -> Self {
        Fail::Internal(e)
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(0))
}

fn out(text: &str) {
    let _ = std::io::stdout().write_all(text.as_bytes());
}

pub async fn run(args: RunArgs) -> Result<i32, Fail> {
    let prepared = safety::prepare_command(&args.command).map_err(Fail::Usage)?;
    let secret_hits = safety::secret_hits(&prepared.argv);
    let bin = std::env::var_os("FLEET_REX_BIN")
        .filter(|b| !b.is_empty())
        .unwrap_or_else(|| "rex".into());
    let rex = RexClient::new(bin.into(), args.call_timeout);

    let info = rex.info().await;
    if let Some(i) = &info
        && i.api_revision != EXPECTED_API_REVISION
    {
        eprintln!(
            "fleet: warning: rex api revision is {}, this build was written against {EXPECTED_API_REVISION}",
            i.api_revision
        );
    }
    let rex_version = info
        .as_ref()
        .map(|i| format!("{} (api {})", i.version, i.api_revision));

    let planned = plan_hosts(&rex, &args).await?;
    let view = PlanView {
        argv: &prepared.argv,
        wrapped: prepared.wrapped,
        rex_version: rex_version.clone(),
        timeout_s: args.timeout.as_secs().max(1),
        check_timeout_s: args.check_timeout.as_secs().max(1),
        parallel: usize::from(args.parallel),
        max_output: args.max_output as u64,
        keep_panes: args.keep_panes,
        hosts: &planned,
        secret_hits: &secret_hits,
    };

    if planned.is_empty() {
        let msg = "Rex lists no hosts on this machine (`rex hosts list`), so there is nothing to run on.\n";
        if args.dry {
            out(msg);
            return Ok(0);
        }
        return Err(Fail::Usage(msg.trim().into()));
    }
    if args.dry {
        out(&render_dry_run(&view));
        return Ok(0);
    }

    let to_run: Vec<&Planned> = planned
        .iter()
        .filter(|p| matches!(p.disposition, Disposition::Run))
        .collect();
    let all_skipped = planned
        .iter()
        .all(|p| matches!(p.disposition, Disposition::Skipped { .. }));
    if all_skipped {
        eprint!("{}", render_plan(&view));
        return Err(Fail::Usage(
            "every selected host was skipped; nothing ran".into(),
        ));
    }

    eprint!("{}", render_plan(&view));
    if !to_run.is_empty() && !args.yes {
        if !safety::stdin_is_terminal() {
            return Err(Fail::Usage(
                "refusing to run without confirmation: stdin is not a terminal (pass --yes to confirm)".into(),
            ));
        }
        if !safety::ask_yes_no("Run this command on the hosts above?") {
            return Err(Fail::Usage("not confirmed; nothing ran".into()));
        }
    }

    let store = Store::open(Store::default_dir()?)?;
    let run_id = ulid::Ulid::new().to_string();
    let machine = gethostname::gethostname().to_string_lossy().into_owned();
    let user = std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| "unknown".into());
    let session_label = std::env::var("FLEET_SESSION_LABEL")
        .ok()
        .filter(|l| valid_label(l))
        .unwrap_or_else(|| format!("fleet-{}", run_id[18..].to_lowercase()));
    let ctx = Arc::new(Ctx {
        rex,
        store: store.clone(),
        run_id: run_id.clone(),
        session_label,
        argv: prepared.argv.clone(),
        timeout: args.timeout,
        keep_panes: args.keep_panes,
        max_output: args.max_output,
        cancel: CancellationToken::new(),
        registry: Registry::default(),
    });
    let watcher = watch_signals(ctx.clone())?;

    let started = Instant::now();
    let mut write_failed = false;
    let mut record = |ts: u64, rec: &dyn erased::Record| {
        if let Err(e) = rec.append(&store, ts) {
            if !write_failed {
                eprintln!("fleet: warning: could not write run records: {e:#}");
            }
            write_failed = true;
        }
    };

    let (cmd, cmd_trunc) = truncate_cmd(&prepared.argv, CMD_BYTES);
    let ts = now_ms();
    record(
        ts,
        &erased::of(RunStart {
            common: Common::new(ts, &run_id, &machine),
            kind: "run_start",
            user,
            cmd,
            cmd_trunc,
            hosts_selected: planned.iter().map(|p| p.label.clone()).collect(),
            parallel: usize::from(args.parallel),
            timeout_ms: u64::try_from(args.timeout.as_millis()).unwrap_or(u64::MAX),
            keep_panes: args.keep_panes,
            fleet_version: env!("CARGO_PKG_VERSION"),
            rex_version,
        }),
    );

    let mut results: HashMap<String, HostResult> = HashMap::new();
    for p in &planned {
        let (state, kind, detail) = match &p.disposition {
            Disposition::Run => continue,
            Disposition::Unreachable { kind, detail } => (State::Unreachable, kind, detail),
            Disposition::Skipped { kind, detail } => (State::Skipped, kind, detail),
        };
        let r = HostResult::new(&p.label, state).with_error(kind, detail.clone());
        let ts = now_ms();
        record(
            ts,
            &erased::of(HostEvent::finished(Common::new(ts, &run_id, &machine), &r)),
        );
        results.insert(p.label.clone(), r);
    }

    let hosts: Vec<String> = to_run.iter().map(|p| p.real.clone()).collect();
    let ran = fan_out(
        ctx.clone(),
        &hosts,
        usize::from(args.parallel),
        &mut |r: &HostResult| {
            let ts = now_ms();
            record(
                ts,
                &erased::of(HostEvent::finished(Common::new(ts, &run_id, &machine), r)),
            );
        },
    )
    .await;
    for r in ran {
        results.insert(r.host.clone(), r);
    }
    watcher.abort();

    let ordered: Vec<HostResult> = planned
        .iter()
        .filter_map(|p| results.remove(&p.label))
        .collect();
    let counts = Counts::of(&ordered);
    let interrupted = ctx.cancel.is_cancelled();
    let exit = if interrupted { 130 } else { counts.exit_code() };
    let ts = now_ms();
    record(
        ts,
        &erased::of(RunFinish {
            common: Common::new(ts, &run_id, &machine),
            kind: "run_finish",
            duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            counts,
            exit,
            interrupted,
        }),
    );
    out(&render_summary(
        &ordered,
        &counts,
        store.root(),
        &run_id,
        args.tail,
    ));
    Ok(exit)
}

/// Resolve the host selection and reachability into one `Planned` per host.
async fn plan_hosts(rex: &RexClient, args: &RunArgs) -> Result<Vec<Planned>, Fail> {
    let listed = rex.hosts_list().await.map_err(Fail::Internal)?;
    if !listed.success() {
        return Err(Fail::Internal(anyhow!(
            "rex hosts list failed: {}",
            describe(&listed.stderr, listed.code)
        )));
    }
    let all = hosts::parse_hosts_list(&listed.stdout_text()).map_err(Fail::Internal)?;
    let selected: Vec<HostEntry> = match &args.hosts {
        None if all.is_empty() => return Ok(Vec::new()),
        None => all,
        Some(raw) => {
            let selectors = hosts::split_selectors(raw).map_err(|e| Fail::Usage(e.to_string()))?;
            hosts::select(&all, &selectors).map_err(|e| Fail::Usage(e.to_string()))?
        }
    };

    let valid: Vec<String> = selected
        .iter()
        .filter(|h| valid_label(&h.label))
        .map(|h| h.label.clone())
        .collect();
    let reach = reachability(rex, &valid, args).await;

    Ok(selected
        .into_iter()
        .map(|h| {
            if !valid_label(&h.label) {
                return Planned {
                    label: display_label(&h.label),
                    real: String::new(),
                    disposition: Disposition::Skipped {
                        kind: "invalid_label",
                        detail: "label has characters that are not safe to pass on".into(),
                    },
                };
            }
            let disposition = match &reach {
                Err((kind, detail)) => Disposition::Unreachable {
                    kind,
                    detail: detail.clone(),
                },
                Ok(map) => match map.get(&h.label.to_ascii_lowercase()) {
                    Some(Reach::Reachable) => Disposition::Run,
                    Some(Reach::Unreachable(detail)) => Disposition::Unreachable {
                        kind: "unreachable",
                        detail: detail.clone(),
                    },
                    None => Disposition::Unreachable {
                        kind: "not_checked",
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
        .collect())
}

type ReachMap = HashMap<String, Reach>;

/// One `rex hosts check`. Any trouble reading it marks every host unreachable:
/// a run never executes blind.
async fn reachability(
    rex: &RexClient,
    labels: &[String],
    args: &RunArgs,
) -> Result<ReachMap, (&'static str, String)> {
    if labels.is_empty() {
        return Ok(ReachMap::new());
    }
    let o = rex
        .hosts_check(labels, args.check_timeout)
        .await
        .map_err(|e| {
            (
                "check_failed",
                format!("rex hosts check could not run: {e:#}"),
            )
        })?;
    if o.guard_expired {
        return Err((
            "check_failed",
            "rex hosts check did not finish in time".into(),
        ));
    }
    if !o.success() {
        return Err((
            "check_failed",
            format!("rex hosts check failed: {}", describe(&o.stderr, o.code)),
        ));
    }
    let rows = hosts::parse_hosts_check(&o.stdout_text())
        .map_err(|e| ("check_unparsed", clean_line(&format!("{e:#}"))))?;
    Ok(rows
        .into_iter()
        .map(|(l, r)| (l.to_ascii_lowercase(), r))
        .collect())
}

/// First signal: stop spawning, abort waits, let cleanup run. Second: best-effort kill, exit 130.
fn watch_signals(ctx: Arc<Ctx>) -> Result<tokio::task::JoinHandle<()>, Fail> {
    let mut int = signal(SignalKind::interrupt()).map_err(|e| Fail::Internal(e.into()))?;
    let mut term = signal(SignalKind::terminate()).map_err(|e| Fail::Internal(e.into()))?;
    Ok(tokio::spawn(async move {
        tokio::select! { _ = int.recv() => {}, _ = term.recv() => {} }
        eprintln!("fleet: interrupted; cleaning up sessions (signal again to give up waiting)");
        ctx.cancel.cancel();
        tokio::select! { _ = int.recv() => {}, _ = term.recv() => {} }
        for (session, host) in ctx.registry.snapshot() {
            ctx.rex.spawn_kill_detached(&host, &session);
        }
        std::process::exit(130);
    }))
}

/// Lets one closure append records of different types.
mod erased {
    use crate::store::Store;
    use serde::Serialize;

    pub trait Record {
        fn append(&self, store: &Store, ts: u64) -> anyhow::Result<()>;
    }
    pub struct Of<T>(T);
    pub fn of<T: Serialize>(t: T) -> Of<T> {
        Of(t)
    }
    impl<T: Serialize> Record for Of<T> {
        fn append(&self, store: &Store, ts: u64) -> anyhow::Result<()> {
            store.append(ts, &self.0)
        }
    }
}
