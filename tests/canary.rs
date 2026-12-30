//! `fleet run --canary N` as whole runs of the built `fleet` against
//! `tests/fixtures/scripted-rex` (no Rex server needed).

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

const STUB: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/scripted-rex");

/// One test's private directory under Cargo's target dir, with a stub that lists `hosts`.
struct Bench(PathBuf);

impl Bench {
    /// Every host is reachable except those in `down`.
    fn new(name: &str, hosts: &[&str], down: &[&str]) -> Self {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("canary-{name}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let list: Vec<Value> = hosts.iter().map(|h| json!({ "label": h })).collect();
        let check: Vec<Value> = hosts
            .iter()
            .map(|h| {
                let status = if down.contains(h) {
                    "down"
                } else {
                    "reachable"
                };
                json!({ "label": h, "status": status })
            })
            .collect();
        std::fs::write(dir.join("list.json"), json!({ "hosts": list }).to_string()).unwrap();
        std::fs::write(
            dir.join("check.json"),
            json!({ "hosts": check }).to_string(),
        )
        .unwrap();
        Self(dir)
    }

    /// Replace one stub call (`wait.web-1`, ...) with a shell snippet.
    fn hook(&self, call: &str, script: &str) {
        std::fs::write(self.0.join(format!("{call}.sh")), script).unwrap();
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fleet"));
        cmd.arg("run")
            .args(args)
            .args(["--", "uptime"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env("FLEET_REX_BIN", STUB)
            .env("FLEET_SHIM_DIR", &self.0)
            .env("REX_FLEET_DIR", self.0.join("state"))
            .env("HOME", &self.0)
            .env_remove("FLEET_SESSION_LABEL");
        cmd
    }

    /// Run with `--json`: the exit code, the document and stderr.
    fn run(&self, args: &[&str]) -> (i32, Value, String) {
        let mut all = vec!["--json"];
        all.extend(args);
        let o = self.command(&all).output().unwrap();
        let err = String::from_utf8_lossy(&o.stderr).into_owned();
        let doc = serde_json::from_slice(&o.stdout).unwrap_or_else(|e| panic!("{e}: {err}"));
        (o.status.code().unwrap(), doc, err)
    }

    /// Logged `new` and `wait` calls as `new web-1`, in order.
    fn calls(&self) -> Vec<String> {
        self.log()
            .iter()
            .filter(|f| f[1] == "new" || f[1] == "wait")
            .map(|f| format!("{} {}", f[1], f[0]))
            .collect()
    }

    fn log(&self) -> Vec<Vec<String>> {
        std::fs::read_to_string(self.0.join("calls.log"))
            .unwrap_or_default()
            .lines()
            .map(|l| l.split('\t').map(String::from).collect())
            .collect()
    }

    fn sessions_left(&self) -> usize {
        std::fs::read_dir(self.0.join("sessions")).map_or(0, Iterator::count)
    }
}

fn states(doc: &Value) -> Vec<String> {
    doc["hosts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| {
            let s = |v: &Value| v.as_str().unwrap_or("-").to_string();
            format!(
                "{} {} {}",
                s(&h["host"]),
                s(&h["state"]),
                s(&h["error_kind"])
            )
        })
        .collect()
}

#[test]
fn the_others_run_once_every_canary_is_ok() {
    let b = Bench::new("ok", &["web-1", "web-2", "web-3", "web-4"], &[]);
    // Slow canaries: the others would overtake them if they did not wait.
    b.hook("wait.web-1", "sleep 0.5\ndefault_call \"$@\"\n");
    let (code, doc, err) = b.run(&["--yes", "--canary", "2"]);
    assert_eq!(code, 0, "{doc:#}{err}");
    assert_eq!(doc["counts"]["ok"], 4);
    assert!(
        err.contains("canary ok on 2 hosts; running on the other 2 hosts"),
        "{err}"
    );
    let calls = b.calls();
    let (first, rest) = calls.split_at(4);
    assert!(
        first.iter().all(|c| c.ends_with("-1") || c.ends_with("-2")),
        "{calls:?}"
    );
    assert_eq!(rest.len(), 4, "{calls:?}");
    // No two hosts share a session label, even though each wave counts from 1.
    let mut labels: Vec<String> = b
        .log()
        .iter()
        .filter(|f| f[1] == "new")
        .map(|f| f[2].split(' ').nth(1).unwrap().to_string())
        .collect();
    labels.sort();
    labels.dedup();
    assert_eq!(labels.len(), 4, "{labels:?}");
    assert_eq!(b.sessions_left(), 0);
}

#[test]
fn a_bad_canary_keeps_the_command_off_every_other_host() {
    let b = Bench::new("bad", &["web-1", "web-2", "web-3"], &[]);
    b.hook("wait.web-1", "printf '{\"exit_code\":3}\\n'\nexit 3\n");
    let (code, doc, err) = b.run(&["--yes", "--canary", "1"]);
    assert_eq!(code, 2, "{doc:#}{err}");
    assert_eq!(
        states(&doc),
        [
            "web-1 failed -",
            "web-2 skipped canary_failed",
            "web-3 skipped canary_failed"
        ]
    );
    assert_eq!(
        doc["hosts"][1]["error"],
        "not run: canary web-1 failed with exit 3"
    );
    assert_eq!(b.calls(), ["new web-1", "wait web-1"]);
    assert_eq!(b.sessions_left(), 0);

    // The records agree, and the hosts held back are not taken for failing ones.
    let (code, doc, err) = b.run(&["--yes", "--skip-recent", "1h"]);
    assert_eq!(code, 2, "{doc:#}{err}");
    assert_eq!(
        states(&doc),
        ["web-1 skipped recent_failure", "web-2 ok -", "web-3 ok -"]
    );
}

#[test]
fn a_host_that_cannot_run_is_not_a_canary() {
    let b = Bench::new("down", &["web-1", "web-2", "web-3"], &["web-1"]);
    let (code, plan, _) = b.run(&["--dry", "--canary", "1"]);
    assert_eq!(code, 0);
    assert_eq!(plan["canary"], 1);
    let first: Vec<&Value> = plan["hosts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| &h["canary"])
        .collect();
    assert_eq!(first, [false, true, false]);

    let text = b.command(&["--dry", "--canary", "1"]).output().unwrap();
    let text = String::from_utf8_lossy(&text.stdout).into_owned();
    assert!(
        text.contains("canary:  1 first; the other 1 only"),
        "{text}"
    );
    assert!(
        text.lines()
            .any(|l| l.contains("web-2") && l.ends_with("will run first (canary)")),
        "{text}"
    );

    let (code, doc, _) = b.run(&["--yes", "--canary", "1"]);
    assert_eq!(code, 2);
    assert_eq!(
        states(&doc),
        ["web-1 unreachable unreachable", "web-2 ok -", "web-3 ok -"]
    );
}

#[test]
fn with_no_host_to_hold_back_there_is_no_canary() {
    let b = Bench::new("all", &["web-1", "web-2"], &[]);
    let (code, plan, _) = b.run(&["--dry", "--canary", "2"]);
    assert_eq!(code, 0);
    assert_eq!(plan["canary"], Value::Null);
    assert_eq!(plan["hosts"][0]["canary"], false);
    let (code, doc, err) = b.run(&["--yes", "--canary", "2"]);
    assert_eq!((code, &doc["counts"]["ok"]), (0, &json!(2)));
    assert!(!err.contains("canary"), "{err}");
}

#[test]
fn a_signal_during_the_canary_starts_no_other_host() {
    let b = Bench::new("signal", &["web-1", "web-2"], &[]);
    b.hook("wait.web-1", ": > \"$dir/waiting\"\nexec sleep 60\n");
    let child = b
        .command(&["--json", "--yes", "--canary", "1"])
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while !b.0.join("waiting").exists() {
        assert!(Instant::now() < deadline, "the canary never started");
        std::thread::sleep(Duration::from_millis(20));
    }
    // SAFETY: signals the child started above, which has not been waited for.
    unsafe { libc::kill(i32::try_from(child.id()).unwrap(), libc::SIGINT) };
    let o = child.wait_with_output().unwrap();
    assert_eq!(o.status.code(), Some(130));
    let doc: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(
        states(&doc),
        ["web-1 failed interrupted", "web-2 skipped interrupted"]
    );
    assert_eq!(b.calls(), ["new web-1", "wait web-1"]);
    assert_eq!(b.sessions_left(), 0);
}

#[test]
fn zero_canaries_is_a_usage_error() {
    let b = Bench::new("zero", &["web-1"], &[]);
    let o = b.command(&["--yes", "--canary", "0"]).output().unwrap();
    assert_eq!(o.status.code(), Some(64));
    assert!(b.log().is_empty());
}
