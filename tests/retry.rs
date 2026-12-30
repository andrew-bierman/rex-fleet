//! `fleet run --retry RUN` as whole runs of the built `fleet` against
//! `tests/fixtures/scripted-rex` (no Rex server needed).

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{Value, json};

const STUB: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/scripted-rex");
const FAIL: &str = "printf '{\"exit_code\":3}\\n'\nexit 3\n";

/// One test's private directory under Cargo's target dir, with a stub that lists `hosts`.
struct Bench(PathBuf);

impl Bench {
    fn new(name: &str, hosts: &[&str]) -> Self {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("retry-{name}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let b = Self(dir);
        b.list(hosts);
        b
    }

    /// What Rex lists from now on, all of it reachable.
    fn list(&self, hosts: &[&str]) {
        let rows: Vec<Value> = hosts
            .iter()
            .map(|h| json!({ "label": h, "status": "reachable" }))
            .collect();
        let doc = json!({ "hosts": rows }).to_string();
        std::fs::write(self.0.join("list.json"), &doc).unwrap();
        std::fs::write(self.0.join("check.json"), &doc).unwrap();
    }

    fn break_host(&self, host: &str) {
        std::fs::write(self.0.join(format!("wait.{host}.sh")), FAIL).unwrap();
    }

    fn mend_host(&self, host: &str) {
        std::fs::remove_file(self.0.join(format!("wait.{host}.sh"))).unwrap();
    }

    /// The exit code, stdout and stderr of `fleet run --json ARGS -- uptime`.
    fn raw(&self, args: &[&str]) -> (i32, String, String) {
        let o = Command::new(env!("CARGO_BIN_EXE_fleet"))
            .args(["run", "--json"])
            .args(args)
            .args(["--", "uptime"])
            .stdin(Stdio::null())
            .env("FLEET_REX_BIN", STUB)
            .env("FLEET_SHIM_DIR", &self.0)
            .env("REX_FLEET_DIR", self.0.join("state"))
            .env("HOME", &self.0)
            .env_remove("FLEET_SESSION_LABEL")
            .output()
            .unwrap();
        let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        (o.status.code().unwrap(), text(&o.stdout), text(&o.stderr))
    }

    fn run(&self, args: &[&str]) -> (i32, Value, String) {
        let (code, out, err) = self.raw(args);
        let doc = serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}: {err}"));
        (code, doc, err)
    }

    fn calls(&self) -> usize {
        std::fs::read_to_string(self.0.join("calls.log")).map_or(0, |log| log.lines().count())
    }
}

/// `web-1 ok -` for each host: its state (or planned action) and error kind.
fn rows(doc: &Value) -> Vec<String> {
    let s = |v: &Value| v.as_str().unwrap_or("-").to_string();
    doc["hosts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| {
            let state = if h["state"].is_null() {
                &h["action"]
            } else {
                &h["state"]
            };
            format!("{} {} {}", s(&h["host"]), s(state), s(&h["error_kind"]))
        })
        .collect()
}

#[test]
fn retrying_latest_goes_on_until_every_host_is_ok() {
    let b = Bench::new("converge", &["web-1", "web-2", "web-3"]);
    b.break_host("web-2");
    b.break_host("web-3");
    let (code, first, _) = b.run(&["--yes"]);
    assert_eq!((code, &first["retry_of"]), (1, &Value::Null));

    b.mend_host("web-2");
    let (code, second, err) = b.run(&["--yes", "--retry", "latest"]);
    assert_eq!(code, 1, "{second:#}{err}");
    assert_eq!(rows(&second), ["web-2 ok -", "web-3 failed -"]);
    assert_eq!(second["retry_of"], first["run_id"]);
    let id = first["run_id"].as_str().unwrap();
    assert!(err.contains(&format!("2 hosts of run {id}")), "{err}");
    assert!(err.contains("it ran: uptime"), "{err}");

    b.mend_host("web-3");
    let (code, third, err) = b.run(&["--yes", "--retry", "latest"]);
    assert_eq!(code, 0, "{third:#}{err}");
    assert_eq!(rows(&third), ["web-3 ok -"]);

    // Nothing is left, and Rex is not even asked.
    let calls = b.calls();
    let (code, out, err) = b.raw(&["--yes", "--retry", "latest"]);
    assert_eq!((code, out.as_str()), (64, ""), "{err}");
    assert!(err.contains("left no host to retry"), "{err}");
    assert_eq!(b.calls(), calls);

    // An older run can still be named, and narrowed.
    let (code, plan, _) = b.run(&["--dry", "--retry", id, "--exclude", "web-3"]);
    assert_eq!(code, 0);
    assert_eq!(rows(&plan), ["web-2 run -"]);
    assert_eq!(plan["retry_of"], id);
    let (code, _, err) = b.raw(&["--yes", "--retry", id, "--hosts", "web-1"]);
    assert_eq!(code, 64);
    assert!(err.contains("leave no host to retry"), "{err}");
}

#[test]
fn hosts_a_canary_held_back_are_retried_with_it() {
    let b = Bench::new("canary", &["web-1", "web-2", "web-3"]);
    b.break_host("web-1");
    assert_eq!(b.run(&["--yes", "--canary", "1"]).0, 2);
    b.mend_host("web-1");
    let (code, doc, err) = b.run(&["--yes", "--retry", "latest", "--canary", "1"]);
    assert_eq!(code, 0, "{doc:#}{err}");
    assert_eq!(doc["counts"]["ok"], 3);
}

#[test]
fn a_host_rex_no_longer_lists_is_reported_until_it_is_excluded() {
    let b = Bench::new("unlisted", &["web-1", "web-2"]);
    b.break_host("web-1");
    b.break_host("web-2");
    assert_eq!(b.run(&["--yes"]).0, 1);
    b.mend_host("web-1");
    b.list(&["web-1", "web-9"]);
    let (code, doc, err) = b.run(&["--yes", "--retry", "latest"]);
    assert_eq!(code, 2, "{doc:#}{err}");
    assert_eq!(rows(&doc), ["web-1 ok -", "web-2 skipped not_listed"]);

    b.list(&["web-1", "web-2"]);
    b.mend_host("web-2");
    let (code, doc, _) = b.run(&["--yes", "--retry", "latest"]);
    assert_eq!((code, rows(&doc)), (0, vec!["web-2 ok -".to_string()]));
}

#[test]
fn an_unlisted_host_can_be_excluded() {
    let b = Bench::new("unlisted-exclude", &["web-1", "web-2"]);
    b.break_host("web-1");
    b.break_host("web-2");
    assert_eq!(b.run(&["--yes"]).0, 1);
    b.mend_host("web-1");
    b.list(&["web-1"]);
    let (code, doc, err) = b.run(&["--yes", "--retry", "latest", "--exclude", "web-2"]);
    assert_eq!(code, 0, "{doc:#}{err}");
    assert_eq!(rows(&doc), ["web-1 ok -"]);
}

#[test]
fn a_run_that_cannot_be_retried_is_refused_before_rex_is_called() {
    let b = Bench::new("refused", &["web-1"]);
    let refused = |args: &[&str], why: &str| {
        let (code, out, err) = b.raw(args);
        assert_eq!((code, out.as_str()), (64, ""), "{err}");
        assert!(err.contains(why), "{err}");
    };
    refused(&["--yes", "--retry", "latest"], "no runs are recorded yet");
    refused(
        &["--yes", "--retry", "latest", "--skip-recent", "1h"],
        "cannot be used with",
    );
    assert_eq!(b.calls(), 0);

    // Without its last record the run looks like one that is still going.
    b.break_host("web-1");
    assert_eq!(b.run(&["--yes"]).0, 1);
    let calls = b.calls();
    for day in std::fs::read_dir(b.0.join("state/runs")).unwrap() {
        let path = day.unwrap().path();
        let text = std::fs::read_to_string(&path).unwrap();
        let kept: String = text
            .split_inclusive('\n')
            .filter(|l| !l.contains("run_finish"))
            .collect();
        std::fs::write(&path, kept).unwrap();
    }
    refused(&["--yes", "--retry", "latest"], "may still be running");
    assert_eq!(b.calls(), calls);
}
