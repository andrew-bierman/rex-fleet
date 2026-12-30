//! `--skip-recent`: which hosts failed lately, from the run records. Read-only.
//!
//! What counts is a host's newest result in the window. A host that has finished `ok` since
//! its failure is healthy again. Results that say nothing about the host are passed over:
//! `skipped` (so skipping a host never keeps it skipped), anything Ctrl-C ended, and trouble on
//! this machine, such as a reachability check that did not run and so marked every host.

use std::collections::HashMap;
use std::time::Duration;

use anyhow::Result;

use crate::history::{History, HostRecord};
use crate::result::{ErrorKind, State};

/// A host's newest result in the window, when that was not `ok`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub state: State,
    /// Epoch ms.
    pub at: u64,
    pub run_id: String,
}

impl Failure {
    /// `timeout 4m ago in run 01K...`.
    pub fn describe(&self, now_ms: u64) -> String {
        format!(
            "{} {} ago in run {}",
            self.state.as_str(),
            age(self.at, now_ms),
            self.run_id
        )
    }
}

/// `4m`. Two units would be noise in a table cell: `1h 59m 3s` is `1h`.
pub(crate) fn age(at_ms: u64, now_ms: u64) -> String {
    let secs = now_ms.saturating_sub(at_ms) / 1000;
    let (n, unit) = match secs {
        0..60 => (secs, 's'),
        60..3600 => (secs / 60, 'm'),
        3600..86_400 => (secs / 3600, 'h'),
        _ => (secs / 86_400, 'd'),
    };
    format!("{n}{unit}")
}

/// False for a result that was not the host's doing.
pub(crate) fn tells_about_the_host(h: &HostRecord) -> bool {
    use ErrorKind::{CheckFailed, CheckUnparsed, Internal, Interrupted, NotChecked, Store};
    h.result.state != State::Skipped
        && !matches!(
            h.result.error_kind,
            Some(Interrupted | CheckFailed | CheckUnparsed | NotChecked | Store | Internal)
        )
}

/// Failures of the last `window` before `now_ms`, keyed by lowercased label.
pub fn failures(
    history: &History,
    window: Duration,
    now_ms: u64,
) -> Result<HashMap<String, Failure>> {
    let window = u64::try_from(window.as_millis()).unwrap_or(u64::MAX);
    let since = now_ms.saturating_sub(window);
    let loaded = history.since(since)?;
    let mut newest: HashMap<String, Failure> = HashMap::new();
    let mut key_buf = String::new();
    for run in loaded.newest_first() {
        for h in &run.hosts {
            // A record from the future (the clock was set back) has no known age.
            if h.ts < since || h.ts > now_ms || !tells_about_the_host(h) {
                continue;
            }
            // Reuse a single scratch buffer for mixed-case labels so older or duplicate
            // records for an already-seen host perform zero heap allocations.
            let key = if h.result.host.bytes().any(|b| b.is_ascii_uppercase()) {
                key_buf.clear();
                key_buf.push_str(&h.result.host);
                key_buf.make_ascii_lowercase();
                key_buf.as_str()
            } else {
                h.result.host.as_str()
            };
            if let Some(f) = newest.get_mut(key) {
                if h.ts > f.at {
                    f.state = h.result.state;
                    f.at = h.ts;
                    f.run_id.clear();
                    f.run_id.push_str(&run.run_id);
                }
            } else {
                newest.insert(
                    key.to_owned(),
                    Failure {
                        state: h.result.state,
                        at: h.ts,
                        run_id: run.run_id.clone(),
                    },
                );
            }
        }
    }
    newest.retain(|_, f| f.state != State::Ok);
    Ok(newest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs;
    use std::path::PathBuf;

    const MIN: u64 = 60_000;
    const NOW: u64 = 1_795_499_300_000;

    /// A history of (minutes ago, host, state, error kind), each in a run of its own.
    fn failing(rows: &[(u64, &str, &str, Option<&str>)], window_min: u64) -> Vec<String> {
        let root = PathBuf::from(std::env::var("HOME").unwrap()).join(".cache/rex-fleet/tmp");
        fs::create_dir_all(&root).unwrap();
        let tmp = tempfile::Builder::new()
            .prefix("recent-")
            .tempdir_in(root)
            .unwrap();
        let store = crate::store::Store::open(tmp.path().to_path_buf()).unwrap();
        for (n, (ago, host, state, kind)) in rows.iter().enumerate() {
            let ts = NOW - ago * MIN;
            let run = ulid::Ulid::from_parts(ts, n as u128).to_string();
            let line = json!({
                "v": 1, "kind": "host_event", "event": "finished", "ts": ts,
                "run_id": run, "host": host, "state": state, "error_kind": kind,
            });
            store.append(ts, &line).unwrap();
        }
        let window = Duration::from_millis(window_min * MIN);
        let found = failures(&History::new(tmp.path().to_path_buf()), window, NOW).unwrap();
        let mut hosts: Vec<String> = found.into_keys().collect();
        hosts.sort();
        hosts
    }

    #[test]
    fn every_kind_of_failure_counts_inside_the_window_only() {
        let rows = [
            (1, "failed", "failed", None),
            (2, "down", "unreachable", Some("unreachable")),
            (3, "slow", "timeout", Some("timeout")),
            (4, "fine", "ok", None),
            (11, "old", "failed", None),
        ];
        assert_eq!(failing(&rows, 10), ["down", "failed", "slow"]);
        assert_eq!(failing(&rows, 60), ["down", "failed", "old", "slow"]);
    }

    #[test]
    fn the_newest_result_decides_in_either_order_and_any_case() {
        let rows = [
            (9, "web", "failed", None),
            (5, "WEB", "ok", None),
            (9, "db", "ok", None),
            (5, "Db", "timeout", None),
        ];
        assert_eq!(failing(&rows, 10), ["db"]);
        let reversed: Vec<_> = rows.iter().rev().copied().collect();
        assert_eq!(failing(&reversed, 10), ["db"]);
    }

    #[test]
    fn skipped_and_interrupted_results_say_nothing_about_a_host() {
        let rows = [
            // Being skipped does not renew the failure, nor hide it.
            (9, "a", "failed", None),
            (1, "a", "skipped", Some("recent_failure")),
            (20, "b", "failed", None),
            (1, "b", "skipped", Some("recent_failure")),
            // Ctrl-C is not the host's fault.
            (1, "c", "failed", Some("interrupted")),
            (1, "d", "skipped", Some("interrupted")),
        ];
        assert_eq!(failing(&rows, 10), ["a"]);
    }

    #[test]
    fn trouble_on_this_machine_is_not_held_against_the_hosts() {
        // One `rex hosts check` that fails to run marks the whole fleet unreachable.
        let rows = [
            (1, "a", "unreachable", Some("check_failed")),
            (1, "b", "unreachable", Some("check_unparsed")),
            (1, "c", "unreachable", Some("not_checked")),
            (1, "d", "failed", Some("store")),
            (1, "e", "failed", Some("internal")),
            // These are about the host, and so is a kind this build does not know.
            (1, "f", "unreachable", Some("unreachable")),
            (1, "g", "failed", Some("transport")),
            (1, "h", "failed", Some("from_the_future")),
            // An older real failure still shows through.
            (5, "a", "timeout", Some("timeout")),
        ];
        assert_eq!(failing(&rows, 10), ["a", "f", "g", "h"]);
    }

    #[test]
    fn a_window_longer_than_a_day_reads_older_day_files() {
        let rows = [(3 * 24 * 60, "web", "failed", None)];
        assert_eq!(failing(&rows, 4 * 24 * 60), ["web"]);
        assert!(failing(&rows, 2 * 24 * 60).is_empty());
    }

    #[test]
    fn no_records_means_no_failures() {
        let nowhere = History::new(PathBuf::from("/nonexistent/rex-fleet"));
        let found = failures(&nowhere, Duration::from_secs(60), NOW).unwrap();
        assert!(found.is_empty());
    }

    #[test]
    fn a_failure_is_described_with_its_age_and_run() {
        let f = Failure {
            state: State::Timeout,
            at: NOW,
            run_id: "RUN".into(),
        };
        for (later, ago) in [
            (0, "0s"),
            (59_000, "59s"),
            (4 * MIN, "4m"),
            (119 * MIN, "1h"),
            (49 * 60 * MIN, "2d"),
        ] {
            assert_eq!(
                f.describe(NOW + later),
                format!("timeout {ago} ago in run RUN")
            );
        }
    }

    #[test]
    fn future_records_are_ignored_and_newer_mixed_case_updates_in_place() {
        let root = PathBuf::from(std::env::var("HOME").unwrap()).join(".cache/rex-fleet/tmp");
        fs::create_dir_all(&root).unwrap();
        let tmp = tempfile::Builder::new()
            .prefix("recent-mixed-")
            .tempdir_in(root)
            .unwrap();
        let store = crate::store::Store::open(tmp.path().to_path_buf()).unwrap();
        // Same run id carries an older failure, a newer timeout under different casing,
        // and a future `ok` record that must be ignored.
        let run_old = ulid::Ulid::from_parts(NOW - 8 * MIN, 1).to_string();
        let run_new = ulid::Ulid::from_parts(NOW - 2 * MIN, 2).to_string();
        for (ts, run, host, state) in [
            (NOW - 8 * MIN, run_old.as_str(), "Web-1", "failed"),
            (NOW - 2 * MIN, run_new.as_str(), "WEB-1", "timeout"),
            (NOW + 5 * MIN, run_new.as_str(), "web-1", "ok"),
        ] {
            let line = json!({
                "v": 1, "kind": "host_event", "event": "finished", "ts": ts,
                "run_id": run, "host": host, "state": state,
            });
            store.append(ts, &line).unwrap();
        }
        let found = failures(
            &History::new(tmp.path().to_path_buf()),
            Duration::from_millis(10 * MIN),
            NOW,
        )
        .unwrap();
        assert_eq!(found.len(), 1);
        let f = &found["web-1"];
        assert_eq!(f.state, State::Timeout);
        assert_eq!(f.at, NOW - 2 * MIN);
        assert_eq!(f.run_id, run_new);
    }

    #[test]
    fn many_repeated_events_keep_the_newest_state_per_host() {
        let rows: Vec<(u64, &str, &str, Option<&str>)> = (1..=200)
            .flat_map(|i| {
                let ago = (i % 9) + 1;
                [
                    (ago, "alpha", if ago == 1 { "ok" } else { "failed" }, None),
                    (
                        ago,
                        "BRAVO",
                        if ago == 1 { "timeout" } else { "ok" },
                        Some("timeout"),
                    ),
                ]
            })
            .collect();
        assert_eq!(failing(&rows, 10), ["bravo"]);
    }
}
