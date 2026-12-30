//! `fleet status`, `fleet show` and `fleet health` as a user runs them: over records written by real
//! `fleet run`s against `tests/fixtures/scripted-rex`, then damaged by hand.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::Value;

struct Bench {
    dir: PathBuf,
}

impl Bench {
    fn new(name: &str, hosts: &[&str]) -> Self {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("history-{name}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for (file, extra) in [
            ("list.json", ""),
            ("check.json", r#","status":"reachable""#),
        ] {
            let rows: Vec<String> = hosts
                .iter()
                .map(|h| format!(r#"{{"label":"{h}"{extra}}}"#))
                .collect();
            let doc = format!(r#"{{"hosts":[{}]}}"#, rows.join(","));
            std::fs::write(dir.join(file), doc).unwrap();
        }
        Self { dir }
    }

    fn hook(&self, call: &str, script: &str) {
        std::fs::write(self.dir.join(format!("{call}.sh")), script).unwrap();
    }

    fn fleet_with(&self, rex: &str, args: &[&str]) -> (i32, String, String) {
        let o = Command::new(env!("CARGO_BIN_EXE_fleet"))
            .args(args)
            .stdin(Stdio::null())
            .env("FLEET_REX_BIN", rex)
            .env("FLEET_SHIM_DIR", &self.dir)
            .env("REX_FLEET_DIR", self.dir.join("state"))
            .env("HOME", &self.dir)
            .env_remove("FLEET_SESSION_LABEL")
            .output()
            .unwrap();
        (
            o.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&o.stdout).into_owned(),
            String::from_utf8_lossy(&o.stderr).into_owned(),
        )
    }

    fn run(&self, args: &[&str]) -> i32 {
        let stub = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/scripted-rex");
        let args = [&["run", "--yes"], args].concat();
        self.fleet_with(stub, &args).0
    }

    /// A read command. Rex is a path that does not exist: reaching for it would fail.
    fn read(&self, args: &[&str]) -> (i32, String, String) {
        self.fleet_with("/nonexistent/rex", args)
    }

    fn json(&self, args: &[&str]) -> Value {
        let (code, out, err) = self.read(args);
        assert_eq!(code, 0, "{out}{err}");
        serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}: {out}"))
    }

    fn day_file(&self) -> PathBuf {
        let mut files: Vec<PathBuf> = std::fs::read_dir(self.dir.join("state/runs"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        files.sort();
        files.pop().unwrap()
    }

    fn append(&self, text: &str) {
        let path = self.day_file();
        let old = std::fs::read_to_string(&path).unwrap();
        std::fs::write(path, old + text).unwrap();
    }
}

#[test]
fn an_empty_history_is_not_an_error_and_creates_nothing() {
    let b = Bench::new("empty", &["web-1"]);
    let (code, out, err) = b.read(&["status"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("no runs recorded in"), "{out}");
    assert_eq!(b.json(&["status", "--json"])["runs"], serde_json::json!([]));
    let (code, _, err) = b.read(&["show"]);
    assert_eq!(code, 64);
    assert!(err.contains("no runs are recorded yet"), "{err}");
    assert!(!b.dir.join("state").exists());
}

#[test]
fn status_lists_runs_newest_first_with_their_results() {
    let b = Bench::new("status", &["web-1", "web-2"]);
    assert_eq!(b.run(&["--", "uptime"]), 0);
    b.hook(
        "wait.web-2",
        "echo '{\"exit_code\":3}'\necho 'exit status 3' >&2\nexit 3\n",
    );
    assert_eq!(b.run(&["--", "systemctl", "is-active", "my app"]), 1);

    let (code, out, err) = b.read(&["status"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(err, "");
    let newer = out.find("systemctl is-active 'my app'").expect(&out);
    assert!(newer < out.find("uptime").expect(&out), "{out}");
    assert!(
        out.contains("exit 1") && out.contains("1 ok, 1 failed"),
        "{out}"
    );
    assert!(out.contains("2 ok"), "{out}");

    let doc = b.json(&["status", "--json", "--limit", "1"]);
    assert_eq!(doc["v"], 1);
    let runs = doc["runs"].as_array().unwrap();
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0]["exit"], 1);
    assert_eq!(runs[0]["finished"], true);
    assert_eq!(runs[0]["counts"]["failed"], 1);
    assert_eq!(
        runs[0]["cmd"],
        serde_json::json!(["systemctl", "is-active", "my app"])
    );
}

#[test]
fn show_prints_results_and_saved_output_for_any_way_to_name_the_run() {
    let b = Bench::new("show", &["web-1", "web-2"]);
    // web-1 finishes last and is still listed first.
    b.hook("wait.web-1", "sleep 0.5\ndefault_call \"$@\"\n");
    b.hook("capture.web-1", "seq 1 30\n");
    b.hook("capture.web-2", "printf 'red \\033[31mtext\\033[0m\\n'\n");
    assert_eq!(b.run(&["--", "uptime"]), 0);
    let doc = b.json(&["status", "--json"]);
    let id = doc["runs"][0]["run_id"].as_str().unwrap().to_string();

    let (code, latest, err) = b.read(&["show"]);
    assert_eq!(code, 0, "{err}");
    assert!(latest.contains(&id) && latest.contains("command: uptime"));
    assert!(latest.contains("ok 2  failed 0"), "{latest}");
    assert!(
        latest.find("--- web-1") < latest.find("--- web-2"),
        "{latest}"
    );
    assert!(latest.contains("... 20 earlier lines in out/"), "{latest}");
    assert!(latest.contains("\n21\n") && !latest.contains("\n20\n"));
    assert!(
        latest.contains("red text") && !latest.contains('\u{1b}'),
        "{latest}"
    );
    for name in ["latest", &id, &id.to_lowercase(), &id[..20]] {
        assert_eq!(b.read(&["show", name]).1, latest, "{name}");
    }

    let (_, full, _) = b.read(&["show", "--full", "--host", "WEB-1"]);
    assert!(
        full.contains("\n1\n") && full.contains("\n30\n") && !full.contains("earlier lines"),
        "{full}"
    );
    assert!(!full.contains("web-2"), "{full}");
    assert!(full.contains("whole run: ok 2"), "{full}");
    let (_, none, _) = b.read(&["show", "--tail", "0"]);
    assert!(!none.contains("--- web-1"), "{none}");

    let doc = b.json(&["show", "--json", "--host", "web-1", "--tail", "2"]);
    let results = doc["results"].as_array().unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0]["state"], "ok");
    assert_eq!(results[0]["output"], "29\n30\n");
    assert_eq!(results[0]["output_omitted_lines"], 28);
    assert_eq!(doc["counts"]["ok"], 2);
}

#[test]
fn a_run_or_host_that_is_not_there_is_a_usage_error() {
    let b = Bench::new("missing", &["web-1"]);
    assert_eq!(b.run(&["--", "uptime"]), 0);
    for (args, why) in [
        (vec!["show", "7ZZZ"], "no recorded run matches"),
        (vec!["show", "../../etc"], "is not a run id"),
        (vec!["show", "--host", "db-1"], "it has: web-1"),
        (vec!["show", "--full", "--tail", "3"], "cannot be used with"),
        (vec!["status", "--limit", "0"], "--limit"),
    ] {
        let (code, out, err) = b.read(&args);
        assert_eq!(code, 64, "{args:?}: {out}{err}");
        assert!(err.contains(why), "{args:?}: {err}");
    }
}

#[test]
fn a_damaged_file_and_a_run_that_never_finished_are_still_readable() {
    let b = Bench::new("damaged", &["web-1", "web-2"]);
    assert_eq!(b.run(&["--", "uptime"]), 0);
    // As a SIGKILL leaves it: no run_finish, one host without a result, half a line.
    let path = b.day_file();
    let kept: Vec<String> = std::fs::read_to_string(&path)
        .unwrap()
        .lines()
        .filter(|l| !l.contains("run_finish") && !l.contains(r#""host":"web-2""#))
        .map(String::from)
        .collect();
    std::fs::write(&path, kept.join("\n") + "\n").unwrap();
    b.append("{\"v\":1,\"kind\":\"run_st\n");

    let (code, out, err) = b.read(&["status"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("unfinished"), "{out}");
    assert!(out.contains("1 ok, 1 without a result"), "{out}");
    assert!(err.contains("skipped 1 line(s)"), "{err}");
    let (code, out, _) = b.read(&["show"]);
    assert_eq!(code, 0);
    assert!(out.contains("no result recorded: web-2"), "{out}");
    // Narrowing to one host must not turn an unfinished run into a finished one.
    let doc = b.json(&["show", "--json", "--host", "web-2"]);
    assert_eq!(doc["finished"], false);
    assert_eq!(doc["exit"], Value::Null);
    assert_eq!(doc["counts"]["ok"], 1);
    assert_eq!(doc["without_result"], serde_json::json!(["web-2"]));
}

#[test]
fn a_record_cannot_make_show_read_another_file() {
    let b = Bench::new("traversal", &["web-1"]);
    assert_eq!(b.run(&["--", "uptime"]), 0);
    std::fs::write(b.dir.join("private"), "TOP SECRET\n").unwrap();
    let path = b.day_file();
    let text = std::fs::read_to_string(&path).unwrap();
    let re = regex::Regex::new(r#""output_ref":"[^"]+""#).unwrap();
    assert!(re.is_match(&text), "{text}");
    let evil = re.replace(&text, r#""output_ref":"out/../../private""#);
    std::fs::write(&path, evil.as_ref()).unwrap();
    let (code, out, _) = b.read(&["show", "--full"]);
    assert_eq!(code, 0);
    assert!(out.contains("outside this run's output directory"), "{out}");
    assert!(!out.contains("TOP SECRET"), "{out}");
    let doc = b.json(&["show", "--json"]);
    assert_eq!(doc["results"][0]["output"], Value::Null);
    assert!(doc["results"][0]["output_error"].is_string());
}

#[test]
fn show_tail_slices_crlf_and_unterminated_ansi_output_cleanly() {
    let b = Bench::new("tail-edge", &["web-1"]);
    b.hook(
        "capture.web-1",
        "printf 'early \\033]0;unterminated\\r\\nmid\\r\\nlast \\033[32mok\\033[0m\\r\\n'\n",
    );
    assert_eq!(b.run(&["--", "uptime"]), 0);

    let (code, out, err) = b.read(&["show", "--tail", "2"]);
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.contains("... 1 earlier lines in out/"), "{out}");
    assert!(!out.contains("early"), "{out}");
    assert!(
        out.contains("mid\\x0d") && out.contains("last ok\\x0d"),
        "{out}"
    );
    assert!(!out.contains('\u{1b}'), "{out:?}");

    let doc = b.json(&["show", "--json", "--tail", "2"]);
    assert_eq!(doc["results"][0]["output_omitted_lines"], 1);
    assert_eq!(
        doc["results"][0]["output"],
        "mid\nlast \u{1b}[32mok\u{1b}[0m\n"
    );
}

#[test]
fn health_sums_up_hosts_across_runs_and_check_reports_the_failing_ones() {
    let b = Bench::new("health", &["web-1", "web-2"]);
    // Nothing recorded: fine to look at, but no reason for a check to pass.
    let (code, out, err) = b.read(&["health"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("no host results since "), "{out}");
    assert_eq!(b.read(&["health", "--check"]).0, 1);
    assert!(!b.dir.join("state").exists());

    assert_eq!(b.run(&["--", "uptime"]), 0);
    assert_eq!(b.read(&["health", "--check"]).0, 0);
    b.hook(
        "wait.web-2",
        "echo '{\"exit_code\":3}'\necho 'exit status 3' >&2\nexit 3\n",
    );
    assert_eq!(b.run(&["--", "uptime"]), 1);
    assert_eq!(b.run(&["--", "uptime"]), 1);

    let (code, out, err) = b.read(&["health"]);
    assert_eq!((code, err.as_str()), (0, ""), "{out}");
    assert!(out.find("web-2") < out.find("web-1"), "{out}");
    assert!(out.contains("1 of 2 host(s) failing"), "{out}");
    assert!(
        out.contains("33% (1/3)") && out.contains("100% (3/3)"),
        "{out}"
    );

    let doc = b.json(&["health", "--json"]);
    assert_eq!(doc["failing"], 1);
    let bad = &doc["hosts"][0];
    assert_eq!(bad["host"], "web-2");
    assert_eq!(bad["failing"], true);
    assert_eq!(bad["failing_streak"], 2);
    assert_eq!(bad["last_failure"]["exit_code"], 3);
    let latest = b.json(&["show", "--json"]);
    assert_eq!(bad["last_failure"]["run_id"], latest["run_id"]);

    assert_eq!(b.read(&["health", "--check"]).0, 1);
    assert_eq!(b.read(&["health", "--check", "--hosts", "WEB-1"]).0, 0);
    let (code, _, err) = b.read(&["health", "--check", "--hosts", "wbe-1"]);
    assert_eq!(code, 64);
    assert!(err.contains("no host matches: wbe-1"), "{err}");
}
