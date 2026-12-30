//! `fleet run --retry RUN`: only the hosts that did not finish `ok` in a past run. Read-only.
//!
//! The command is never taken from the records, where it may be cut or redacted. Only the
//! hosts are, so what runs is always what was typed.

use std::collections::HashSet;

use crate::history::{History, Run};
use crate::hosts::HostEntry;
use crate::recent::age;
use crate::report::{err, shell_line};
use crate::result::State;
use crate::run::Fail;
use crate::sanitize::{truncate_chars, valid_label};

/// The hosts a past run still owes an `ok`.
#[derive(Debug)]
pub struct Retry {
    pub run_id: String,
    /// In the order that run listed them.
    hosts: Vec<String>,
    /// `hosts`, lowercased: labels are the same host whatever their case.
    keys: HashSet<String>,
}

impl Retry {
    /// Look up `wanted` (as `fleet show` does) and say on stderr which run it is, because
    /// `latest` may not be the one that was meant.
    pub fn load(history: &History, wanted: &str, now_ms: u64) -> Result<Self, Fail> {
        let (mut run, unreadable) = history.find(wanted)?;
        crate::inspect::note_unreadable(unreadable);
        run.sort_as_selected();
        let retry = Self::of(&run).map_err(Fail::Usage)?;
        let ran = run.start.as_ref().map_or(String::new(), |s| {
            format!("; it ran: {}", truncate_chars(&shell_line(&s.cmd), 120))
        });
        err(&format!(
            "fleet: --retry: {} of run {} ({} ago) did not finish ok{ran}\n",
            match retry.hosts.len() {
                1 => "1 host".into(),
                n => format!("{n} hosts"),
            },
            run.run_id,
            age(run.started_ms(), now_ms),
        ));
        Ok(retry)
    }

    fn of(run: &Run) -> Result<Self, String> {
        let id = &run.run_id;
        // Its hosts may be busy with the command right now, and would get it a second time.
        let Some(finish) = &run.finish else {
            return Err(format!(
                "run {id} has no recorded end, so it may still be running; if it is not, pick its hosts from `fleet show {id}` and name them with --hosts"
            ));
        };
        let missing = run.without_result();
        // A record too long for its line loses host names, and a damaged one is not read.
        let c = finish.counts;
        let total = [c.ok, c.failed, c.unreachable, c.timeout, c.skipped]
            .into_iter()
            .fold(0, u32::saturating_add);
        if run.hosts.len() + missing.len() < usize::try_from(total).unwrap_or(usize::MAX) {
            return Err(format!(
                "the records of run {id} do not name all of its {total} hosts, so --retry cannot tell which are left; name them with --hosts"
            ));
        }
        let mut keys = HashSet::new();
        // Rows for labels that cannot be used, or that repeat another, are recorded under a
        // stand-in that is no label. They can never run, so there is nothing to retry.
        let hosts: Vec<String> = run
            .hosts
            .iter()
            .filter(|h| h.result.state != State::Ok)
            .map(|h| h.result.host.as_str())
            .chain(missing)
            .filter(|h| valid_label(h) && keys.insert(h.to_ascii_lowercase()))
            .map(String::from)
            .collect();
        if hosts.is_empty() {
            return Err(format!("run {id} left no host to retry; nothing ran"));
        }
        Ok(Self {
            run_id: id.clone(),
            hosts,
            keys,
        })
    }

    pub fn includes(&self, label: &str) -> bool {
        self.keys.contains(&label.to_ascii_lowercase())
    }

    /// Hosts to retry that Rex no longer lists. They are reported, not dropped: a run that
    /// leaves one out must not end in exit 0.
    pub fn unlisted(&self, listed: &[HostEntry]) -> Vec<HostEntry> {
        let listed: HashSet<String> = listed
            .iter()
            .map(|h| h.label.to_ascii_lowercase())
            .collect();
        self.hosts
            .iter()
            .filter(|h| !listed.contains(&h.to_ascii_lowercase()))
            .map(|h| HostEntry { label: h.clone() })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history::{Finish, HostRecord, Start};
    use crate::result::{Counts, HostResult};

    fn run(selected: &[&str], results: &[(&str, State)]) -> Run {
        let hosts: Vec<HostRecord> = results
            .iter()
            .map(|(host, state)| HostRecord {
                ts: 1,
                result: HostResult::new(host, *state),
                raw: serde_json::Value::Null,
            })
            .collect();
        Run {
            run_id: "RUN".into(),
            start: Some(Start {
                hosts_selected: selected.iter().map(|h| h.to_string()).collect(),
                ..Start::default()
            }),
            finish: Some(Finish {
                counts: Counts::from_states(results.iter().map(|(_, s)| *s)),
                ..Finish::default()
            }),
            hosts,
        }
    }

    #[test]
    fn every_state_but_ok_is_retried_and_so_is_a_lost_result() {
        let r = run(
            &["a", "b", "c", "d", "e", "lost"],
            &[
                ("a", State::Ok),
                ("b", State::Failed),
                ("c", State::Unreachable),
                ("d", State::Timeout),
                ("e", State::Skipped),
            ],
        );
        let retry = Retry::of(&r).unwrap();
        assert_eq!(retry.hosts, ["b", "c", "d", "e", "lost"]);
        assert!(retry.includes("B") && !retry.includes("a"));
    }

    #[test]
    fn a_run_without_an_end_is_refused() {
        let mut r = run(&["a"], &[("a", State::Failed)]);
        r.finish = None;
        assert!(Retry::of(&r).unwrap_err().contains("may still be running"));
    }

    #[test]
    fn a_run_whose_hosts_are_not_all_known_is_refused() {
        let mut r = run(&["a", "b"], &[("a", State::Failed), ("b", State::Failed)]);
        // The event of b is gone, and the host list was cut before it.
        r.hosts.pop();
        r.start.as_mut().unwrap().hosts_selected.pop();
        assert!(Retry::of(&r).unwrap_err().contains("all of its 2 hosts"));
        // With the list whole, b is known to have no result.
        r.start.as_mut().unwrap().hosts_selected.push("b".into());
        assert_eq!(Retry::of(&r).unwrap().hosts, ["a", "b"]);
    }

    #[test]
    fn nothing_to_retry_is_said_and_stand_in_labels_do_not_count() {
        let dup = "a (duplicate #2)";
        let r = run(&["a", dup], &[("a", State::Ok), (dup, State::Skipped)]);
        assert!(Retry::of(&r).unwrap_err().contains("no host to retry"));
    }

    #[test]
    fn hosts_rex_no_longer_lists_are_found_whatever_their_case() {
        let r = run(
            &["Web", "gone"],
            &[("Web", State::Failed), ("gone", State::Failed)],
        );
        let listed = [HostEntry {
            label: "web".into(),
        }];
        let gone = Retry::of(&r).unwrap().unlisted(&listed);
        assert_eq!(
            gone,
            [HostEntry {
                label: "gone".into()
            }]
        );
    }
}
