//! The JSONL records, version 1. Readers must ignore unknown fields and unknown kinds;
//! we only ever add fields, and bump `v` for a breaking change.

use anyhow::{Result, bail};
use serde::Serialize;
use serde_json::Value;

use crate::result::{Counts, ErrorKind, HostResult, State};

pub const RECORD_VERSION: u32 = 1;
pub const SOURCE: &str = "rex-fleet";
/// The command is cut to this many bytes in records (the ledger's rule).
pub const CMD_BYTES: usize = 2000;

#[derive(Debug, Clone, Serialize)]
pub struct Common {
    pub v: u32,
    pub source: &'static str,
    pub ts: u64,
    pub run_id: String,
    pub host_machine: String,
}

impl Common {
    pub fn new(ts: u64, run_id: &str, host_machine: &str) -> Self {
        Self {
            v: RECORD_VERSION,
            source: SOURCE,
            ts,
            run_id: run_id.to_string(),
            host_machine: host_machine.to_string(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct RunStart {
    #[serde(flatten)]
    pub common: Common,
    pub kind: &'static str,
    pub user: String,
    pub cmd: Vec<String>,
    pub cmd_trunc: bool,
    pub hosts_selected: Vec<String>,
    pub parallel: usize,
    pub timeout_ms: u64,
    pub keep_panes: bool,
    pub fleet_version: &'static str,
    pub rex_version: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct HostEvent {
    #[serde(flatten)]
    pub common: Common,
    pub kind: &'static str,
    pub event: &'static str,
    pub host: String,
    pub state: State,
    pub exit_code: Option<i32>,
    pub duration_ms: u64,
    pub output_ref: Option<String>,
    pub output_bytes: u64,
    pub truncated: bool,
    pub scrollback_possibly_dropped: bool,
    pub error: Option<String>,
    pub error_kind: Option<ErrorKind>,
    pub session: Option<String>,
    pub block: Option<String>,
    pub killed: bool,
    pub kill_error: Option<String>,
    pub orphans_killed: Vec<String>,
    pub orphan_warning: Option<String>,
}

impl HostEvent {
    pub fn finished(common: Common, r: &HostResult) -> Self {
        Self {
            common,
            kind: "host_event",
            event: "finished",
            host: r.host.clone(),
            state: r.state,
            exit_code: r.exit_code,
            duration_ms: r.duration_ms,
            output_ref: r.output_ref.clone(),
            output_bytes: r.output_bytes,
            truncated: r.truncated,
            scrollback_possibly_dropped: r.scrollback_possibly_dropped,
            error: r.error.clone(),
            error_kind: r.error_kind,
            session: r.session.clone(),
            block: r.block.clone(),
            killed: r.killed,
            kill_error: r.kill_error.clone(),
            orphans_killed: r.orphans_killed.clone(),
            orphan_warning: r.orphan_warning.clone(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct RunFinish {
    #[serde(flatten)]
    pub common: Common,
    pub kind: &'static str,
    pub duration_ms: u64,
    pub counts: Counts,
    pub exit: i32,
    pub interrupted: bool,
}

pub fn truncate_cmd(argv: &[String], budget: usize) -> (Vec<String>, bool) {
    let mut out = Vec::new();
    let mut used = 0usize;
    for arg in argv {
        // An empty argument takes room in the record too, so it is not free.
        let cost = arg.len().max(1);
        if used + cost <= budget {
            used += cost;
            out.push(arg.clone());
            continue;
        }
        let room = budget.saturating_sub(used);
        let mut end = room.min(arg.len());
        while end > 0 && !arg.is_char_boundary(end) {
            end -= 1;
        }
        if end > 0 {
            out.push(arg[..end].to_string());
        }
        return (out, true);
    }
    (out, false)
}

/// Cut `text` to at most `max` bytes, on a character boundary.
fn cap_bytes(text: &mut String, max: usize) {
    if text.len() > max {
        text.truncate(text.floor_char_boundary(max));
    }
}

/// Shrink a record so its line fits `limit` bytes: free text first (`cmd`, then `error`, then any other
/// long text field), then leftover orphan ids, then the host list. Fails only if a record is still too big after that.
pub fn fit_to_limit(value: &mut Value, limit: usize) -> Result<()> {
    let size = |v: &Value| {
        serde_json::to_string(v)
            .map(|s| s.len())
            .unwrap_or(usize::MAX)
    };
    // When the host list alone is over the limit, no cut to `cmd` can make the record fit:
    // trim the list first (every host has its own `host_event`) and keep the command.
    let mut without_hosts = value.clone();
    if let Some(hosts) = without_hosts.get_mut("hosts_selected") {
        *hosts = serde_json::json!([]);
    }
    while size(value) > limit
        && size(&without_hosts) <= limit
        && let Some(Value::Array(hosts)) = value.get_mut("hosts_selected")
        && hosts.pop().is_some()
    {
        value["hosts_selected_trunc"] = Value::Bool(true);
    }
    let mut budget = CMD_BYTES;
    while size(value) > limit && budget > 64 {
        budget /= 2;
        if let Some(Value::Array(cmd)) = value.get("cmd").cloned() {
            let argv: Vec<String> = cmd
                .iter()
                .filter_map(|a| a.as_str().map(String::from))
                .collect();
            let (cmd, cut) = truncate_cmd(&argv, budget);
            if cut {
                value["cmd"] = serde_json::json!(cmd);
                value["cmd_trunc"] = Value::Bool(true);
            }
        }
        if let Some(Value::String(e)) = value.get("error").cloned() {
            value["error"] = Value::String(crate::sanitize::truncate_chars(&e, budget.min(300)));
        }
    }
    // Free text that is not the command or the error (`user`, `rex_version`, `kill_error`, ...)
    // comes from the environment or a remote and has no bound of its own. Cut it before
    // giving up on the record, so one hostile or oversized field cannot lose a whole line.
    for cap in [256, 96] {
        if size(value) <= limit {
            break;
        }
        if let Some(fields) = value.as_object_mut() {
            for field in fields.values_mut() {
                if let Value::String(text) = field {
                    cap_bytes(text, cap);
                }
            }
        }
    }
    while size(value) > limit {
        let Some(Value::Array(ids)) = value.get_mut("orphans_killed") else {
            break;
        };
        if ids.pop().is_none() {
            break;
        }
        value["orphans_killed_trunc"] = Value::Bool(true);
    }
    while size(value) > limit {
        let Some(Value::Array(hosts)) = value.get_mut("hosts_selected") else {
            bail!("record does not fit in {limit} bytes");
        };
        if hosts.pop().is_none() {
            bail!("record does not fit in {limit} bytes");
        }
        value["hosts_selected_trunc"] = Value::Bool(true);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_start(cmd: Vec<String>, hosts: Vec<String>) -> Value {
        let (cmd, trunc) = truncate_cmd(&cmd, CMD_BYTES);
        serde_json::to_value(RunStart {
            common: Common::new(1, "RUN", "machine"),
            kind: "run_start",
            user: "u".into(),
            cmd,
            cmd_trunc: trunc,
            hosts_selected: hosts,
            parallel: 8,
            timeout_ms: 60_000,
            keep_panes: false,
            fleet_version: "0.1.0",
            rex_version: None,
        })
        .unwrap()
    }

    #[test]
    fn short_cmd_is_untouched() {
        let (cmd, cut) = truncate_cmd(&["bash".into(), "-c".into(), "uptime".into()], CMD_BYTES);
        assert_eq!(cmd, ["bash", "-c", "uptime"]);
        assert!(!cut);
    }

    #[test]
    fn long_cmd_is_cut_on_a_char_boundary() {
        let (cmd, cut) = truncate_cmd(&["é".repeat(3000)], CMD_BYTES);
        assert!(cut);
        assert!(cmd[0].len() <= CMD_BYTES);
        assert!(cmd[0].chars().all(|c| c == 'é'));
    }

    #[test]
    fn hostile_cmd_and_host_list_still_fit_in_a_line() {
        let cmd: Vec<String> = (0..10_000)
            .map(|i| format!("arg-{i}-{}", "x".repeat(50)))
            .collect();
        let hosts: Vec<String> = (0..500).map(|i| format!("host-number-{i}")).collect();
        let mut v = run_start(cmd, hosts);
        fit_to_limit(&mut v, 4095).unwrap();
        let line = serde_json::to_string(&v).unwrap();
        assert!(line.len() <= 4095, "{}", line.len());
        assert_eq!(v["kind"], "run_start");
        assert_eq!(v["hosts_selected_trunc"], true);
    }

    #[test]
    fn a_long_host_list_does_not_mark_a_whole_command_as_cut() {
        let hosts: Vec<String> = (0..500).map(|i| format!("host-number-{i}")).collect();
        let mut v = run_start(vec!["uptime".into()], hosts);
        fit_to_limit(&mut v, 4095).unwrap();
        assert_eq!(v["hosts_selected_trunc"], true);
        assert_eq!(v["cmd"], serde_json::json!(["uptime"]));
        assert_eq!(v["cmd_trunc"], false);
    }

    #[test]
    fn a_command_cut_before_the_record_was_shrunk_stays_marked() {
        let hosts: Vec<String> = (0..500).map(|i| format!("host-number-{i}")).collect();
        let mut v = run_start(vec!["uptime".into()], hosts);
        v["cmd_trunc"] = Value::Bool(true);
        fit_to_limit(&mut v, 4095).unwrap();
        assert_eq!(v["cmd_trunc"], true);
    }

    #[test]
    fn thousands_of_empty_arguments_still_fit_in_a_line() {
        let mut cmd = vec!["true".to_string()];
        cmd.resize(5000, String::new());
        let mut v = run_start(cmd, vec!["a".into()]);
        fit_to_limit(&mut v, 4095).unwrap();
        assert_eq!(v["cmd_trunc"], true);
        assert_eq!(v["cmd"][0], "true");
    }

    #[test]
    fn small_records_are_not_rewritten() {
        let mut v = run_start(vec!["uptime".into()], vec!["a".into(), "b".into()]);
        let before = v.clone();
        fit_to_limit(&mut v, 4095).unwrap();
        assert_eq!(v, before);
    }

    #[test]
    fn host_event_has_the_documented_fields_with_explicit_nulls() {
        let r = HostResult::new("alpha", State::Ok);
        let v = serde_json::to_value(HostEvent::finished(Common::new(5, "RUN", "m"), &r)).unwrap();
        for k in [
            "v",
            "kind",
            "source",
            "ts",
            "run_id",
            "host_machine",
            "event",
            "host",
            "state",
            "exit_code",
            "duration_ms",
            "output_ref",
            "output_bytes",
            "truncated",
            "error",
            "error_kind",
            "session",
            "block",
            "killed",
        ] {
            assert!(v.get(k).is_some(), "missing {k}");
        }
        assert_eq!(v["state"], "ok");
        assert!(v["output_ref"].is_null() && v["error"].is_null());
    }

    #[test]
    fn a_long_host_list_is_trimmed_before_the_command() {
        let cmd = vec!["bash".to_string(), "-c".to_string(), "step ".repeat(60)];
        let hosts: Vec<String> = (0..500).map(|i| format!("host-number-{i}")).collect();
        let mut v = run_start(cmd.clone(), hosts);
        fit_to_limit(&mut v, 4095).unwrap();
        assert!(serde_json::to_string(&v).unwrap().len() <= 4095);
        assert_eq!(v["cmd"], serde_json::json!(cmd));
        assert_eq!(v["cmd_trunc"], false);
        assert_eq!(v["hosts_selected_trunc"], true);
        assert!(v["hosts_selected"].as_array().unwrap().len() > 100);
    }

    #[test]
    fn cmd_trunc_is_set_only_when_the_command_was_cut() {
        // An oversized free-text field is capped, not the command: the command stays
        // whole and `cmd_trunc` stays unset.
        let mut v = run_start(vec!["uptime".into()], vec!["a".into()]);
        v["user"] = Value::String("u".repeat(5000));
        fit_to_limit(&mut v, 4095).unwrap();
        assert!(serde_json::to_string(&v).unwrap().len() <= 4095);
        assert_eq!(v["cmd"], serde_json::json!(["uptime"]));
        assert_eq!(v["cmd_trunc"], false);
        assert!(v["user"].as_str().unwrap().len() <= 256);
    }

    #[test]
    fn oversized_free_text_fields_do_not_lose_the_record() {
        // `user` comes from $USER and `rex_version` from the remote `whoami`: no bound of their own.
        let mut v = run_start(vec!["uptime".into()], vec!["alpha".into(), "bravo".into()]);
        v["user"] = Value::String("é".repeat(10_000));
        v["rex_version"] = Value::String("v".repeat(10_000));
        fit_to_limit(&mut v, 4095).unwrap();
        assert!(serde_json::to_string(&v).unwrap().len() <= 4095);
        assert_eq!(v["kind"], "run_start");
        assert!(v["user"].as_str().unwrap().starts_with("éé"));
        // The host list is only cut as a last resort.
        assert_eq!(v["hosts_selected"], serde_json::json!(["alpha", "bravo"]));
        assert!(v.get("hosts_selected_trunc").is_none());
    }

    #[test]
    fn a_host_event_with_many_orphans_still_fits_and_says_it_was_cut() {
        let mut r = HostResult::new("alpha", State::Failed);
        r.orphans_killed = (0..200)
            .map(|i| format!("session:01a20c40-7a59-7cfb-bbcc-{i:012}"))
            .collect();
        r.kill_error = Some("é".repeat(300));
        r.orphan_warning = Some("w".repeat(5000));
        let mut v =
            serde_json::to_value(HostEvent::finished(Common::new(5, "RUN", "m"), &r)).unwrap();
        fit_to_limit(&mut v, 4095).unwrap();
        assert!(serde_json::to_string(&v).unwrap().len() <= 4095);
        assert_eq!(v["kind"], "host_event");
        assert_eq!(v["host"], "alpha");
        assert_eq!(v["state"], "failed");
        assert_eq!(v["orphans_killed_trunc"], true);
        assert!(!v["orphans_killed"].as_array().unwrap().is_empty());
    }

    #[test]
    fn a_record_that_fits_has_no_trunc_marker_for_orphans() {
        let mut r = HostResult::new("alpha", State::Failed);
        r.orphans_killed = vec!["session:1".into()];
        let mut v =
            serde_json::to_value(HostEvent::finished(Common::new(5, "RUN", "m"), &r)).unwrap();
        fit_to_limit(&mut v, 4095).unwrap();
        assert!(v.get("orphans_killed_trunc").is_none());
    }
}
