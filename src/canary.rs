//! `fleet run --canary N`: run on N hosts first, and on the others only when all of those
//! finished `ok`. A command that breaks a host then breaks N of them, not the whole fleet.

use std::sync::Arc;

use crate::exec::{Ctx, fan_out};
use crate::result::{ErrorKind, HostResult, State};
use crate::run::err_briefly;

/// Like `fan_out`, with the first `canaries` hosts as a wave of their own (0 for none).
/// Every host gets a result, in the order of `hosts`: one held back is `skipped`.
pub async fn fan_out_after_canary(
    ctx: Arc<Ctx>,
    hosts: &[String],
    canaries: usize,
    parallel: usize,
    on_done: &mut dyn FnMut(&HostResult),
) -> Vec<HostResult> {
    let (first, rest) = hosts.split_at(canaries.min(hosts.len()));
    if first.is_empty() || rest.is_empty() {
        return fan_out(ctx, hosts, parallel, on_done).await;
    }
    let mut results = fan_out(canary_ctx(&ctx), first, parallel, on_done).await;

    // After a signal the others are interrupted, not held back: `fan_out` starts none of them
    // and says so.
    if !ctx.cancel.is_cancelled() {
        if let Some(why) = held_back(&results) {
            err_briefly(format!(
                "fleet: {why}; not running on the other {}\n",
                hosts_noun(rest.len())
            ))
            .await;
            for host in rest {
                let r = HostResult::new(host, State::Skipped)
                    .with_error(ErrorKind::CanaryFailed, format!("not run: {why}"));
                on_done(&r);
                results.push(r);
            }
            return results;
        }
        err_briefly(format!(
            "fleet: canary ok on {}; running on the other {}\n",
            hosts_noun(first.len()),
            hosts_noun(rest.len())
        ))
        .await;
    }
    results.extend(fan_out(ctx, rest, parallel, on_done).await);
    results
}

/// The same run under its own session label. `fan_out` numbers labels from 1 each time, and no
/// two hosts of a run may share one (see `Ctx::label_for`). Cancellation and the registry of
/// sessions to kill stay shared, so a signal cleans up both waves.
fn canary_ctx(ctx: &Ctx) -> Arc<Ctx> {
    let session_label = if ctx.label_is_unique {
        format!("{}-canary", ctx.session_label)
    } else {
        ctx.session_label.clone()
    };
    Arc::new(Ctx {
        rex: ctx.rex.clone(),
        store: ctx.store.clone(),
        run_id: ctx.run_id.clone(),
        session_label,
        label_is_unique: ctx.label_is_unique,
        argv: ctx.argv.clone(),
        timeout: ctx.timeout,
        keep_panes: ctx.keep_panes,
        max_output: ctx.max_output,
        cancel: ctx.cancel.clone(),
        registry: ctx.registry.clone(),
    })
}

/// Why the other hosts must not run, or `None` when every canary finished `ok`.
fn held_back(canaries: &[HostResult]) -> Option<String> {
    let mut bad = canaries.iter().filter(|r| r.state != State::Ok);
    let first = bad.next()?;
    let mut why = format!("canary {} {}", first.host, verdict(first));
    let more = bad.count();
    if more > 0 {
        why.push_str(&format!(" (and {more} more)"));
    }
    Some(why)
}

fn verdict(r: &HostResult) -> String {
    match (r.state, r.exit_code) {
        (State::Timeout, _) => "timed out".into(),
        (State::Failed, Some(code)) if code > 0 => format!("failed with exit {code}"),
        (state, _) => state.as_str().into(),
    }
}

fn hosts_noun(n: usize) -> String {
    format!("{n} host{}", if n == 1 { "" } else { "s" })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failed(host: &str, exit_code: Option<i32>) -> HostResult {
        let mut r = HostResult::new(host, State::Failed);
        r.exit_code = exit_code;
        r
    }

    #[test]
    fn only_ok_canaries_let_the_others_run() {
        let ok = HostResult::new("a", State::Ok);
        assert_eq!(held_back(&[ok.clone(), ok.clone()]), None);
        for (bad, why) in [
            (failed("b", Some(3)), "canary b failed with exit 3"),
            // No exit code, one lost with the output, and one that stands for a signal.
            (failed("b", None), "canary b failed"),
            (failed("b", Some(0)), "canary b failed"),
            (failed("b", Some(-1)), "canary b failed"),
            (HostResult::new("b", State::Timeout), "canary b timed out"),
            (HostResult::new("b", State::Skipped), "canary b skipped"),
        ] {
            assert_eq!(held_back(&[ok.clone(), bad]).as_deref(), Some(why));
        }
    }

    #[test]
    fn several_bad_canaries_are_counted() {
        let bad = [failed("a", Some(1)), failed("b", None), failed("c", None)];
        assert_eq!(
            held_back(&bad).as_deref(),
            Some("canary a failed with exit 1 (and 2 more)")
        );
    }
}
