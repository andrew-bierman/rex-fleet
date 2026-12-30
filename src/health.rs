//! `fleet health`: how each host has been doing, over every run in a window. Read-only: it
//! uses the run records alone and never calls Rex.
//!
//! The same results count as for `--skip-recent`: those that say something about the host.

use std::cmp::Reverse;
use std::collections::HashMap;
use std::fmt::Write as _;

use comfy_table::{Cell, ColumnConstraint};
use serde::Serialize;
use serde_json::{Value, json};

use crate::cli::HealthArgs;
use crate::history::{History, HostRecord, Loaded};
use crate::hosts::{self, HostEntry};
use crate::inspect::{JSON_VERSION, local_time, note_unreadable, out, print_json};
use crate::recent::{Failure, age, tells_about_the_host};
use crate::report::{self, clean_line_cow, seconds};
use crate::result::{Counts, ErrorKind, State};
use crate::run::{Fail, millis, now_ms};
use crate::store::Store;

#[derive(Debug, Serialize)]
struct LastFailure {
    state: State,
    at_ms: u64,
    run_id: String,
    exit_code: Option<i32>,
    error: Option<String>,
    error_kind: Option<ErrorKind>,
}

#[derive(Debug, Serialize)]
struct HostHealth {
    /// As the newest result spells it.
    host: String,
    /// The newest result.
    state: State,
    last_ms: u64,
    results: usize,
    counts: Counts,
    /// Results since the last `ok`; 0 when the newest one is `ok`.
    failing_streak: usize,
    /// When that streak began, as far back as the window goes.
    failing_since_ms: Option<u64>,
    last_ok_ms: Option<u64>,
    /// Over `ok` results only: a timeout's duration is the limit, not the host's speed.
    ok_p50_ms: Option<u64>,
    ok_p95_ms: Option<u64>,
    last_failure: Option<LastFailure>,
}

impl HostHealth {
    /// `seen` is one host's results with their run ids, newest first and never empty.
    fn of(seen: &[(&str, &HostRecord)]) -> Self {
        let newest = seen[0].1;
        let is_ok = |h: &HostRecord| h.result.state == State::Ok;
        let failing_streak = seen.iter().take_while(|(_, h)| !is_ok(h)).count();
        let mut ok_ms: Vec<u64> = seen
            .iter()
            .filter(|(_, h)| is_ok(h))
            .map(|(_, h)| h.result.duration_ms)
            .collect();
        ok_ms.sort_unstable();
        Self {
            host: newest.result.host.clone(),
            state: newest.result.state,
            last_ms: newest.ts,
            results: seen.len(),
            counts: Counts::from_states(seen.iter().map(|(_, h)| h.result.state)),
            failing_streak,
            failing_since_ms: failing_streak.checked_sub(1).map(|i| seen[i].1.ts),
            last_ok_ms: seen.iter().find(|(_, h)| is_ok(h)).map(|(_, h)| h.ts),
            ok_p50_ms: percentile(&ok_ms, 50),
            ok_p95_ms: percentile(&ok_ms, 95),
            last_failure: seen
                .iter()
                .find(|(_, h)| !is_ok(h))
                .map(|(run_id, h)| LastFailure {
                    state: h.result.state,
                    at_ms: h.ts,
                    run_id: (*run_id).to_string(),
                    exit_code: h.result.exit_code,
                    error: h.result.error.clone(),
                    error_kind: h.result.error_kind,
                }),
        }
    }

    /// Rounded down, so 100 always means every result was `ok`.
    fn ok_percent(&self) -> usize {
        self.counts.ok as usize * 100 / self.results
    }
}

/// Nearest rank: always a duration that was really measured.
fn percentile(sorted: &[u64], p: usize) -> Option<u64> {
    let rank = (sorted.len() * p).div_ceil(100);
    sorted.get(rank.checked_sub(1)?).copied()
}

/// Every host with a result between `since` and `now`, the ones that need attention first:
/// longest failing streak, then lowest share of `ok`, then name.
fn assess(loaded: &Loaded, since: u64, now: u64) -> Vec<HostHealth> {
    let mut by_host: HashMap<String, Vec<(&str, &HostRecord)>> = HashMap::new();
    for run in loaded.newest_first() {
        for h in &run.hosts {
            // A record from the future (the clock was set back) has no known age.
            if h.ts >= since && h.ts <= now && tells_about_the_host(h) {
                by_host
                    .entry(h.result.host.to_ascii_lowercase())
                    .or_default()
                    .push((&run.run_id, h));
            }
        }
    }
    let mut found: Vec<HostHealth> = by_host
        .into_values()
        .map(|mut seen| {
            // Runs overlap, so the order of runs is not the order of results.
            seen.sort_by_key(|(_, h)| Reverse(h.ts));
            HostHealth::of(&seen)
        })
        .collect();
    found.sort_by_cached_key(|h| {
        (
            Reverse(h.failing_streak),
            h.ok_percent(),
            h.host.to_ascii_lowercase(),
        )
    });
    found
}

/// Keep the hosts `--hosts` names. One with no result is an error, as it is for `fleet run`:
/// a typo must not read as a healthy host.
fn keep_selected(found: &mut Vec<HostHealth>, raw: &str) -> Result<(), Fail> {
    let selectors = hosts::split_selectors(raw).map_err(|e| Fail::Usage(e.to_string()))?;
    let all: Vec<HostEntry> = found
        .iter()
        .map(|h| HostEntry {
            label: h.host.clone(),
        })
        .collect();
    let kept = hosts::select(&all, &selectors)
        .map_err(|e| Fail::Usage(format!("{e} (among hosts with a result in the window)")))?;
    found.retain(|h| kept.iter().any(|k| k.label == h.host));
    Ok(())
}

pub fn health(args: &HealthArgs) -> Result<i32, Fail> {
    let history = History::new(Store::default_dir()?);
    let now = now_ms();
    let since = now.saturating_sub(millis(args.since));
    let loaded = history.since(since)?;
    let mut found = assess(&loaded, since, now);
    if let Some(raw) = &args.hosts {
        keep_selected(&mut found, raw)?;
    }
    let failing = found.iter().filter(|h| h.failing_streak > 0).count();
    // No evidence is not good news: a check that saw nothing must not pass.
    let code = i32::from(args.check && (failing > 0 || found.is_empty()));

    if args.json {
        print_json(&json!({
            "v": JSON_VERSION,
            "state_dir": history.root().display().to_string(),
            "unreadable_lines": loaded.unreadable,
            "since_ms": since,
            "until_ms": now,
            "failing": failing,
            "hosts": found.iter().map(host_json).collect::<Vec<Value>>(),
        }))?;
        return Ok(code);
    }
    note_unreadable(loaded.unreadable);
    let from = local_time(since);
    if found.is_empty() {
        let dir = history.root().display().to_string();
        out(&format!(
            "no host results since {from} in {}\n",
            clean_line_cow(&dir)
        ));
        return Ok(code);
    }
    let mut text = render(&found, now);
    let _ = writeln!(
        text,
        "{failing} of {} host(s) failing at their newest result; results since {from}",
        found.len()
    );
    out(&text);
    Ok(code)
}

fn host_json(h: &HostHealth) -> Value {
    let mut doc = json!(h);
    doc["failing"] = json!(h.failing_streak > 0);
    doc["ok_percent"] = json!(h.ok_percent());
    doc
}

fn render(found: &[HostHealth], now: u64) -> String {
    let mut table = report::table([
        "HOST",
        "NEWEST",
        "FAILING",
        "OK",
        "P50",
        "P95",
        "LAST FAILURE",
    ]);
    let time = |ms: Option<u64>| ms.map_or("-".into(), seconds);
    for h in found {
        let failing = match h.failing_since_ms {
            None => "-".into(),
            Some(at) => format!("{}x since {} ago", h.failing_streak, age(at, now)),
        };
        let last_failure = h.last_failure.as_ref().map_or("-".into(), |f| {
            Failure {
                state: f.state,
                at: f.at_ms,
                run_id: f.run_id.clone(),
            }
            .describe(now)
        });
        table.add_row(vec![
            Cell::new(clean_line_cow(&h.host)),
            Cell::new(format!("{} {} ago", h.state.as_str(), age(h.last_ms, now))),
            Cell::new(failing),
            Cell::new(format!(
                "{}% ({}/{})",
                h.ok_percent(),
                h.counts.ok,
                h.results
            )),
            Cell::new(time(h.ok_p50_ms)),
            Cell::new(time(h.ok_p95_ms)),
            Cell::new(last_failure),
        ]);
    }
    // On a narrow terminal the other columns wrap: a wrapped host name is hard to read.
    if let Some(host) = table.column_mut(0) {
        host.set_constraint(ColumnConstraint::ContentWidth);
    }
    format!("{table}\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const MIN: u64 = 60_000;
    const NOW: u64 = 1_795_499_300_000;

    /// Health over the last `window_min` minutes of (minutes ago, host, state, ms, error kind),
    /// each result in a run of its own.
    fn health_of(
        rows: &[(u64, &str, &str, u64, Option<&str>)],
        window_min: u64,
    ) -> Vec<HostHealth> {
        let root = PathBuf::from(std::env::var("HOME").unwrap()).join(".cache/rex-fleet/tmp");
        std::fs::create_dir_all(&root).unwrap();
        let tmp = tempfile::Builder::new()
            .prefix("health-")
            .tempdir_in(root)
            .unwrap();
        let store = Store::open(tmp.path().to_path_buf()).unwrap();
        for (n, (ago, host, state, ms, kind)) in rows.iter().enumerate() {
            let ts = NOW - ago * MIN;
            let line = json!({
                "v": 1, "kind": "host_event", "event": "finished", "ts": ts,
                "run_id": ulid::Ulid::from_parts(ts, n as u128).to_string(),
                "host": host, "state": state, "duration_ms": ms, "error_kind": kind,
            });
            store.append(ts, &line).unwrap();
        }
        let since = NOW - window_min * MIN;
        let loaded = History::new(tmp.path().to_path_buf()).since(since).unwrap();
        assess(&loaded, since, NOW)
    }

    #[test]
    fn a_streak_counts_back_to_the_last_ok() {
        // Out of order, and under two spellings.
        let rows = [
            (2, "web", "timeout", 60_000, Some("timeout")),
            (9, "web", "failed", 10, None),
            (5, "WEB", "ok", 700, None),
            (1, "Web", "unreachable", 0, Some("unreachable")),
        ];
        let got = health_of(&rows, 60);
        assert_eq!(got.len(), 1);
        let h = &got[0];
        assert_eq!((h.host.as_str(), h.state), ("Web", State::Unreachable));
        assert_eq!((h.results, h.counts.ok, h.ok_percent()), (4, 1, 25));
        assert_eq!(h.failing_streak, 2);
        assert_eq!(h.failing_since_ms, Some(NOW - 2 * MIN));
        assert_eq!(h.last_ok_ms, Some(NOW - 5 * MIN));
        assert_eq!(h.last_failure.as_ref().unwrap().at_ms, NOW - MIN);
        // The timeout's 60 s are not the host's speed.
        assert_eq!((h.ok_p50_ms, h.ok_p95_ms), (Some(700), Some(700)));
    }

    #[test]
    fn a_recovered_host_is_not_failing_but_keeps_its_last_failure() {
        let rows = [(9, "db", "failed", 10, None), (1, "db", "ok", 20, None)];
        let h = &health_of(&rows, 60)[0];
        assert_eq!((h.failing_streak, h.failing_since_ms), (0, None));
        assert_eq!(h.last_failure.as_ref().unwrap().state, State::Failed);
        // Outside the window the failure is gone.
        let h = &health_of(&rows, 5)[0];
        assert!(h.last_failure.is_none());
        assert_eq!(h.ok_percent(), 100);
    }

    #[test]
    fn results_that_say_nothing_about_the_host_are_left_out() {
        let rows = [
            (3, "a", "ok", 10, None),
            (2, "a", "unreachable", 0, Some("check_failed")),
            (1, "a", "skipped", 0, Some("recent_failure")),
            (1, "b", "failed", 0, Some("interrupted")),
        ];
        let got = health_of(&rows, 60);
        assert_eq!(got.len(), 1);
        assert_eq!((got[0].state, got[0].results), (State::Ok, 1));
    }

    #[test]
    fn hosts_that_need_attention_come_first() {
        let rows = [
            (3, "steady", "ok", 1, None),
            (3, "flaky", "failed", 1, None),
            (2, "flaky", "ok", 1, None),
            (3, "dead", "timeout", 1, None),
            (2, "dead", "timeout", 1, None),
            (2, "new-trouble", "failed", 1, None),
            (3, "Also-steady", "ok", 1, None),
        ];
        let got = health_of(&rows, 60);
        let order: Vec<&str> = got.iter().map(|h| h.host.as_str()).collect();
        assert_eq!(
            order,
            ["dead", "new-trouble", "flaky", "Also-steady", "steady"]
        );
    }

    #[test]
    fn percentiles_are_measured_values() {
        assert_eq!(percentile(&[], 50), None);
        assert_eq!(percentile(&[7], 95), Some(7));
        assert_eq!(percentile(&[1, 2, 3, 4], 50), Some(2));
        let hundred: Vec<u64> = (1..=100).collect();
        assert_eq!(percentile(&hundred, 95), Some(95));
    }
}
