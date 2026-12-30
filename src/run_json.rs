//! `fleet run --json`: the plan or the finished run as one JSON document on stdout.
//!
//! Field names match `fleet show --json` wherever both say the same thing. Text is as fleet
//! holds it, not cleaned for a terminal: JSON escapes control characters itself.

use std::path::Path;

use serde_json::{Value, json};

use crate::records::{Common, HostEvent};
use crate::report::{Disposition, Planned};
use crate::result::{Counts, HostResult};

/// Version of the documents printed here. Fields may be added without a new one.
const JSON_VERSION: u32 = 1;

/// What the dry-run document says besides the hosts.
pub struct Plan<'a> {
    /// The command with flagged arguments already redacted.
    pub cmd: &'a [String],
    pub wrapped: bool,
    pub rex_version: Option<&'a str>,
    pub timeout_ms: u64,
    pub check_timeout_ms: u64,
    pub parallel: usize,
    pub canary: Option<usize>,
    pub max_output: usize,
    pub keep_panes: bool,
    pub secret_warnings: &'a [String],
    /// The run `--retry` took its hosts from.
    pub retry_of: Option<&'a str>,
    pub hosts: &'a [Planned],
}

pub fn plan(p: &Plan) -> Value {
    let mut canaries = p.canary.unwrap_or(0);
    let hosts: Vec<Value> = p
        .hosts
        .iter()
        .map(|h| {
            let (action, why) = match &h.disposition {
                Disposition::Run => ("run", None),
                Disposition::Unreachable { kind, detail } => ("unreachable", Some((kind, detail))),
                Disposition::Skipped { kind, detail } => ("skipped", Some((kind, detail))),
            };
            let canary = action == "run" && canaries > 0;
            canaries -= usize::from(canary);
            json!({
                "host": h.label,
                "action": action,
                "canary": canary,
                "error": why.map(|(_, detail)| detail),
                "error_kind": why.map(|(kind, _)| kind),
            })
        })
        .collect();
    json!({
        "v": JSON_VERSION,
        "dry": true,
        "cmd": p.cmd,
        "wrapped": p.wrapped,
        "rex_version": p.rex_version,
        "timeout_ms": p.timeout_ms,
        "check_timeout_ms": p.check_timeout_ms,
        "parallel": p.parallel,
        "canary": p.canary,
        "max_output": p.max_output,
        "keep_panes": p.keep_panes,
        "secret_warnings": p.secret_warnings,
        "retry_of": p.retry_of,
        "hosts": hosts,
    })
}

/// A finished (or interrupted) run.
pub struct Finished<'a> {
    pub run_id: &'a str,
    /// The run `--retry` took its hosts from.
    pub retry_of: Option<&'a str>,
    pub state_dir: &'a Path,
    pub exit: i32,
    pub interrupted: bool,
    pub duration_ms: u64,
    pub counts: &'a Counts,
    pub results: &'a [HostResult],
    /// Lines of output kept per host.
    pub tail: usize,
}

pub fn finished(f: &Finished) -> Value {
    let kept: Vec<Value> = f
        .results
        .iter()
        .filter(|r| !r.killed)
        .filter_map(|r| {
            let session = r.session.as_ref()?;
            Some(json!({ "host": r.host, "session": session }))
        })
        .collect();
    let hosts: Vec<Value> = f.results.iter().map(|r| host(r, f.tail)).collect();
    json!({
        "v": JSON_VERSION,
        "dry": false,
        "run_id": f.run_id,
        "retry_of": f.retry_of,
        "state_dir": f.state_dir.display().to_string(),
        "exit": f.exit,
        "interrupted": f.interrupted,
        "duration_ms": f.duration_ms,
        "counts": f.counts,
        "hosts": hosts,
        "kept_sessions": kept,
    })
}

/// The `host_event` fields, without those that repeat the run, plus the end of the output.
fn host(r: &HostResult, tail: usize) -> Value {
    let mut doc = json!(HostEvent::finished(Common::new(0, "", ""), r));
    if let Some(fields) = doc.as_object_mut() {
        for key in [
            "v",
            "source",
            "ts",
            "run_id",
            "host_machine",
            "kind",
            "event",
        ] {
            fields.remove(key);
        }
    }
    let (output, omitted) = match &r.preview {
        None => (None, 0),
        Some(text) => {
            let total = text.lines().count();
            let omitted = total.saturating_sub(tail);
            let kept: String = text
                .lines()
                .skip(omitted)
                .flat_map(|line| [line, "\n"])
                .collect();
            (Some(kept), omitted)
        }
    };
    doc["output"] = json!(output);
    doc["output_omitted_lines"] = json!(omitted);
    doc
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::result::{ErrorKind, State};

    fn run(results: &[HostResult], tail: usize) -> Value {
        let counts = Counts::of(results);
        finished(&Finished {
            run_id: "RUN",
            retry_of: None,
            state_dir: Path::new("/s"),
            exit: counts.exit_code(),
            interrupted: false,
            duration_ms: 7,
            counts: &counts,
            results,
            tail,
        })
    }

    #[test]
    fn only_sessions_that_were_not_killed_are_kept() {
        let mut open = HostResult::new("a", State::Ok);
        open.session = Some("session:1".into());
        let mut closed = open.clone();
        closed.host = "b".into();
        closed.killed = true;
        let never = HostResult::new("c", State::Unreachable)
            .with_error(ErrorKind::Unreachable, "down: no route");
        let doc = run(&[open, closed, never], 10);
        assert_eq!(
            doc["kept_sessions"],
            json!([{ "host": "a", "session": "session:1" }])
        );
        assert_eq!(doc["counts"]["unreachable"], 1);
        assert_eq!(doc["exit"], 2);
        assert_eq!(doc["hosts"][2]["error_kind"], "unreachable");
        assert_eq!(doc["hosts"][2]["output"], Value::Null);
        assert_eq!(doc["hosts"][0].get("run_id"), None);
    }

    #[test]
    fn output_is_the_tail_and_says_how_much_is_missing() {
        let mut r = HostResult::new("a", State::Ok);
        r.preview = Some("one\ntwo\nthree".into());
        for (tail, output, omitted) in [
            (2, "two\nthree\n", 1),
            (9, "one\ntwo\nthree\n", 0),
            (0, "", 3),
        ] {
            let doc = run(std::slice::from_ref(&r), tail);
            assert_eq!(doc["hosts"][0]["output"], output, "tail {tail}");
            assert_eq!(doc["hosts"][0]["output_omitted_lines"], omitted);
        }
    }
}
