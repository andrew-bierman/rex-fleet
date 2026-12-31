//! Whole runs of the built `fleet` against `tests/fixtures/scripted-rex`: real processes,
//! real signals and real files, but no Rex server, so these run wherever the unit tests do.
//! Each test injects one failure a healthy server will not produce on request.

use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

const STUB: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/scripted-rex");

/// One test's private directory under Cargo's target dir (never the OS temp dir).
struct Bench {
    dir: PathBuf,
}

impl Bench {
    /// A stub whose registry lists `hosts`, all reachable.
    fn new(name: &str, hosts: &[&str]) -> Self {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("stub-{name}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let bench = Self { dir };
        bench.hosts(hosts, "reachable");
        bench
    }

    fn hosts(&self, hosts: &[&str], status: &str) {
        let rows = |extra: &str| {
            let rows: Vec<String> = hosts
                .iter()
                .map(|h| format!(r#"{{"label":"{h}"{extra}}}"#))
                .collect();
            format!(r#"{{"hosts":[{}]}}"#, rows.join(","))
        };
        std::fs::write(self.dir.join("list.json"), rows("")).unwrap();
        let status = format!(r#","status":"{status}""#);
        std::fs::write(self.dir.join("check.json"), rows(&status)).unwrap();
    }

    /// Replace one stub call (`new`, `wait.web-1`, `hosts-check`, ...) with a shell snippet.
    fn hook(&self, call: &str, script: &str) {
        std::fs::write(self.dir.join(format!("{call}.sh")), script).unwrap();
    }

    fn state(&self) -> PathBuf {
        self.dir.join("state")
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fleet"));
        cmd.args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env("FLEET_REX_BIN", STUB)
            .env("FLEET_SHIM_DIR", &self.dir)
            .env("REX_FLEET_DIR", self.state())
            .env("HOME", &self.dir)
            .env_remove("FLEET_SESSION_LABEL");
        // SAFETY: the child only resets SIGHUP to its default disposition before exec,
        // so a test runner that ignores SIGHUP (nohup, detached SSH) still lets fleet
        // observe it as an interrupt signal.
        unsafe {
            cmd.pre_exec(|| {
                if libc::signal(libc::SIGHUP, libc::SIG_DFL) == libc::SIG_ERR {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        cmd
    }

    fn run(&self, args: &[&str]) -> (i32, String, String) {
        text(self.command(args).output().unwrap())
    }

    /// The stub's call log as (host, subcommand) pairs.
    fn calls(&self) -> Vec<(String, String)> {
        std::fs::read_to_string(self.dir.join("calls.log"))
            .unwrap_or_default()
            .lines()
            .map(|l| {
                let mut f = l.split('\t');
                (
                    f.next().unwrap_or("").to_string(),
                    f.next().unwrap_or("").to_string(),
                )
            })
            .collect()
    }

    fn count(&self, sub: &str) -> usize {
        self.calls().iter().filter(|(_, s)| s == sub).count()
    }

    /// Sessions the pretend server still has.
    fn sessions_left(&self) -> Vec<String> {
        std::fs::read_dir(self.dir.join("sessions"))
            .map(|d| {
                d.map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Every line of every day file, in file then line order.
    fn record_lines(&self) -> Vec<String> {
        let mut files: Vec<PathBuf> = std::fs::read_dir(self.state().join("runs"))
            .map(|d| d.map(|e| e.unwrap().path()).collect())
            .unwrap_or_default();
        files.sort();
        files
            .iter()
            .flat_map(|f| {
                std::fs::read_to_string(f)
                    .unwrap()
                    .lines()
                    .map(String::from)
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    fn records(&self) -> Vec<Value> {
        self.record_lines()
            .iter()
            .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{e}: {l}")))
            .collect()
    }

    fn host_event(&self, host: &str) -> Value {
        self.records()
            .into_iter()
            .find(|r| r["kind"] == "host_event" && r["host"] == host)
            .unwrap_or_else(|| panic!("no host_event for {host}"))
    }

    /// The pid a hook wrote to `child.pid`, once it is there.
    fn child_pid(&self) -> i32 {
        let path = self.dir.join("child.pid");
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if let Ok(pid) = std::fs::read_to_string(&path)
                && let Ok(pid) = pid.trim().parse()
            {
                return pid;
            }
            assert!(Instant::now() < deadline, "the hook never wrote child.pid");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

fn text(o: Output) -> (i32, String, String) {
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

fn alive(pid: i32) -> bool {
    // SAFETY: signal 0 only asks whether the process exists.
    unsafe { libc::kill(pid, 0) == 0 }
}

fn gone_within(pid: i32, limit: Duration) -> bool {
    let deadline = Instant::now() + limit;
    while alive(pid) {
        if Instant::now() > deadline {
            // Do not leave the test's own stray process behind.
            // SAFETY: the pid was written by this test's hook.
            unsafe { libc::kill(pid, libc::SIGKILL) };
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    true
}

fn wait_with_limit(mut child: Child, limit: Duration) -> (i32, String, String) {
    let deadline = Instant::now() + limit;
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("fleet did not exit within {limit:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    text(child.wait_with_output().unwrap())
}

/// A hook body: start a long sleep as a child of the stub, publish its pid, and hang.
const HANG_WITH_CHILD: &str = "sleep 300 &\necho $! > \"$dir/child.pid\"\nwait\n";

#[test]
fn a_whole_run_records_every_host_and_kills_every_session() {
    let b = Bench::new("baseline", &["web-1", "web-2"]);
    let (code, out, err) = b.run(&["run", "--yes", "--", "uptime"]);
    assert_eq!(code, 0, "{out}{err}");
    assert_eq!(b.count("new"), 2);
    assert_eq!(b.count("kill"), 2);
    assert!(b.sessions_left().is_empty(), "{:?}", b.sessions_left());
    let kinds: Vec<String> = b
        .records()
        .iter()
        .map(|r| r["kind"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        kinds,
        ["run_start", "host_event", "host_event", "run_finish"]
    );
    for host in ["web-1", "web-2"] {
        let event = b.host_event(host);
        assert_eq!(event["state"], "ok", "{event}");
        assert_eq!(event["killed"], true, "{event}");
        let saved = b.state().join(event["output_ref"].as_str().unwrap());
        assert_eq!(std::fs::read_to_string(saved).unwrap(), "ok\n");
    }
    let mode = |p: PathBuf| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(b.state().join("runs")), 0o700);
    assert_eq!(mode(b.state().join("out")), 0o700);
}

/// `eprintln!` panics on a closed stderr. Mid-run that skipped the cleanup of sessions
/// already created; before the run it turned a usage error (64) into exit 101.
#[test]
fn a_closed_stderr_neither_panics_nor_skips_cleanup() {
    let closed_pipe = || {
        let mut fds = [0; 2];
        // SAFETY: `pipe` fills the two descriptors; both are owned from here on.
        let (read, write) = unsafe {
            assert_eq!(libc::pipe(fds.as_mut_ptr()), 0);
            (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]))
        };
        drop(read);
        Stdio::from(write)
    };

    let b = Bench::new("closed-stderr", &["web-1", "web-2"]);
    let (code, _, _) = text(
        b.command(&["run", "--yes", "--", ""])
            .stderr(closed_pipe())
            .output()
            .unwrap(),
    );
    assert_eq!(code, 64, "an empty command is a usage error");
    assert_eq!(b.count("new"), 0);

    // The plan goes to stderr before anything runs, and the record warning during the run:
    // make every record write fail so that warning is attempted too.
    std::fs::create_dir_all(b.state().join("runs")).unwrap();
    b.hook(
        "new",
        "chmod 500 \"$FLEET_SHIM_STATE/runs\"\ndefault_call \"$@\"\n",
    );
    let (code, out, _) = text(
        b.command(&["run", "--yes", "--", "uptime"])
            .env("FLEET_SHIM_STATE", b.state())
            .stderr(closed_pipe())
            .output()
            .unwrap(),
    );
    std::fs::set_permissions(
        b.state().join("runs"),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("ok 2"), "{out}");
    assert_eq!(b.count("kill"), 2);
    assert!(b.sessions_left().is_empty(), "{:?}", b.sessions_left());
}

/// `rex` may be a wrapper script whose real process is a child. Killing only the wrapper
/// on a guard expiry left that child running after fleet had given up.
#[test]
fn a_hung_rex_call_is_killed_with_its_whole_process_group() {
    let b = Bench::new("guard-group", &["web-1"]);
    b.hook("hosts-list", HANG_WITH_CHILD);
    let started = Instant::now();
    let (code, out, err) = b.run(&["run", "--dry", "--call-timeout", "1s", "--", "uptime"]);
    assert_eq!(code, 70, "{out}{err}");
    assert!(err.contains("rex hosts list"), "{err}");
    assert!(started.elapsed() < Duration::from_secs(20), "{err}");
    let pid = b.child_pid();
    assert!(
        gone_within(pid, Duration::from_secs(3)),
        "the stub's child {pid} outlived the guard"
    );
}

/// Before any session exists a signal used to take the default action: exit 143 or 129,
/// not the documented 130, with the `rex` call in flight left running in its own group.
#[test]
fn a_signal_while_planning_exits_130_and_leaves_no_rex_call_behind() {
    for (name, signal) in [
        ("term", libc::SIGTERM),
        ("int", libc::SIGINT),
        ("hup", libc::SIGHUP),
    ] {
        let b = Bench::new(&format!("early-signal-{name}"), &["web-1"]);
        b.hook("hosts-check", HANG_WITH_CHILD);
        let child = b
            .command(&["run", "--yes", "--", "uptime"])
            .spawn()
            .unwrap();
        let pid = b.child_pid();
        // SAFETY: signalling the fleet process this test started.
        unsafe { libc::kill(child.id() as i32, signal) };
        let (code, out, err) = wait_with_limit(child, Duration::from_secs(20));
        assert_eq!(code, 130, "{name}: {out}{err}");
        assert!(err.contains("interrupted; nothing ran"), "{name}: {err}");
        assert_eq!(b.count("new"), 0, "{name}");
        assert!(
            gone_within(pid, Duration::from_secs(3)),
            "{name}: the stub's child {pid} outlived fleet"
        );
    }
}

/// Two labels can reach one server, and every host of a run shares the run's label. A
/// failed `new` on one label then looked for orphans by that label while the other label's
/// `new` had created its session but not yet returned the id, and killed it.
#[test]
fn orphan_recovery_does_not_kill_a_sibling_whose_new_has_not_returned() {
    let b = Bench::new("alias-race", &["bad", "slow"]);
    // Fails only once the sibling's session exists on the shared server.
    b.hook(
        "new.bad",
        "while [ -z \"$(ls \"$dir/sessions\" 2>/dev/null)\" ]; do sleep 0.05; done\n\
         echo 'Error: connection reset' >&2\nexit 1\n",
    );
    // Creates the session at once, hands back its id a second later.
    b.hook(
        "new.slow",
        "answer=$(default_call \"$@\")\nsleep 1\nprintf '%s\\n' \"$answer\"\n",
    );
    let (code, out, err) = b.run(&["run", "--yes", "--parallel", "2", "--", "uptime"]);
    assert_eq!(code, 1, "{out}{err}");
    let slow = b.host_event("slow");
    assert_eq!(slow["state"], "ok", "{slow}");
    assert_eq!(slow["exit_code"], 0, "{slow}");
    let bad = b.host_event("bad");
    assert_eq!(bad["error_kind"], "transport", "{bad}");
    assert_eq!(bad["orphans_killed"], serde_json::json!([]), "{bad}");
    assert!(b.sessions_left().is_empty(), "{:?}", b.sessions_left());
}

/// A real orphan is still found: `new` creates the session, then fails without an id.
#[test]
fn a_session_left_by_a_failed_new_is_still_recovered() {
    let b = Bench::new("orphan", &["web-1"]);
    b.hook(
        "new",
        "default_call \"$@\" >/dev/null\necho 'Error: connection reset' >&2\nexit 1\n",
    );
    let (code, out, err) = b.run(&["run", "--yes", "--", "uptime"]);
    assert_eq!(code, 1, "{out}{err}");
    let event = b.host_event("web-1");
    assert_eq!(
        event["orphans_killed"],
        serde_json::json!(["session:00000001"]),
        "{event}"
    );
    assert!(b.sessions_left().is_empty(), "{:?}", b.sessions_left());
}

/// The cap was applied to raw bytes; each invalid byte then became a three-byte
/// replacement character, so the saved output could be three times `--max-output`.
#[test]
fn output_that_is_not_utf8_still_respects_max_output() {
    let b = Bench::new("lossy-cap", &["web-1"]);
    b.hook("capture", "head -c 200000 /dev/zero | tr '\\000' '\\377'\n");
    let (code, out, err) = b.run(&["run", "--yes", "--max-output", "1KiB", "--", "uptime"]);
    assert_eq!(code, 0, "{out}{err}");
    let event = b.host_event("web-1");
    let bytes = event["output_bytes"].as_u64().unwrap();
    assert!(bytes > 0 && bytes <= 1024, "{event}");
    assert_eq!(event["truncated"], true, "{event}");
    let saved = std::fs::read(b.state().join(event["output_ref"].as_str().unwrap())).unwrap();
    assert_eq!(saved.len() as u64, bytes);
    assert!(String::from_utf8(saved).is_ok());
}

/// A short write or a crash leaves a line without its newline. The next record used to be
/// appended to that fragment, which made the next run's `run_start` unreadable.
#[test]
fn a_record_is_never_glued_to_an_unterminated_line() {
    let b = Bench::new("fragment", &["web-1"]);
    let (code, out, err) = b.run(&["run", "--yes", "--", "uptime"]);
    assert_eq!(code, 0, "{out}{err}");
    let day = std::fs::read_dir(b.state().join("runs"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let mut file = std::fs::OpenOptions::new().append(true).open(&day).unwrap();
    std::io::Write::write_all(&mut file, br#"{"kind":"run_sta"#).unwrap();
    drop(file);

    let (code, out, err) = b.run(&["run", "--yes", "--", "uptime"]);
    assert_eq!(code, 0, "{out}{err}");
    let lines = b.record_lines();
    let parsed: Vec<Value> = lines
        .iter()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    assert_eq!(parsed.len(), lines.len() - 1, "only the fragment is lost");
    let starts = parsed.iter().filter(|r| r["kind"] == "run_start").count();
    assert_eq!(starts, 2, "{lines:#?}");
}

/// With a host list too long for one record line, the command was halved down to a few
/// dozen bytes first, although only trimming the host list could make the record fit.
#[test]
fn a_large_fleet_does_not_cost_the_record_its_command() {
    let names: Vec<String> = (0..300)
        .map(|i| format!("web-production-eu-west-{i:03}"))
        .collect();
    let hosts: Vec<&str> = names.iter().map(String::as_str).collect();
    let b = Bench::new("big-fleet", &hosts);
    // Unreachable hosts are recorded but start nothing, which keeps this quick.
    b.hosts(&hosts, "down");
    let step = "deploy-step ".repeat(25);
    let (code, out, err) = b.run(&["run", "--yes", "--", "echo", &step]);
    assert_eq!(code, 2, "{out}{err}");
    for line in b.record_lines() {
        assert!(line.len() < 4096, "{} bytes", line.len());
    }
    let records = b.records();
    let start = &records[0];
    assert_eq!(start["kind"], "run_start");
    assert_eq!(start["cmd"], serde_json::json!(["echo", step]), "{start}");
    assert_eq!(start["cmd_trunc"], false, "{start}");
    assert_eq!(start["hosts_selected_trunc"], true, "{start}");
    assert!(!start["hosts_selected"].as_array().unwrap().is_empty());
    let events = records.iter().filter(|r| r["kind"] == "host_event").count();
    assert_eq!(events, 300, "every host still has its own record");
}

/// `user` was the one unbounded field of `run_start`: a long `$USER` dropped the record.
#[test]
fn an_oversized_user_name_does_not_cost_the_run_its_start_record() {
    let b = Bench::new("long-user", &["web-1"]);
    let (code, out, err) = text(
        b.command(&["run", "--yes", "--", "uptime"])
            .env("USER", "u".repeat(5000))
            .output()
            .unwrap(),
    );
    assert_eq!(code, 0, "{out}{err}");
    assert!(!err.contains("could not write run records"), "{err}");
    let records = b.records();
    assert_eq!(records[0]["kind"], "run_start", "{:?}", records[0]);
    assert!(records[0]["user"].as_str().unwrap().len() <= 64);
}

/// A label the caller set but Rex cannot use was dropped without a word, and the sessions
/// got a random label the caller could not look for afterwards.
#[test]
fn an_unusable_session_label_is_refused_before_anything_runs() {
    let b = Bench::new("bad-label", &["web-1"]);
    let (code, out, err) = text(
        b.command(&["run", "--yes", "--", "uptime"])
            .env("FLEET_SESSION_LABEL", "my label")
            .output()
            .unwrap(),
    );
    assert_eq!(code, 64, "{out}{err}");
    assert!(err.contains("FLEET_SESSION_LABEL"), "{err}");
    assert!(b.calls().is_empty(), "{:?}", b.calls());

    let (code, out, err) = text(
        b.command(&["run", "--yes", "--", "uptime"])
            .env("FLEET_SESSION_LABEL", "pilot-7")
            .output()
            .unwrap(),
    );
    assert_eq!(code, 0, "{out}{err}");
    let log = std::fs::read_to_string(b.dir.join("calls.log")).unwrap();
    assert!(log.contains("new pilot-7 --json"), "{log}");
}

/// Several runs sharing one state directory: every line stays whole and every run complete.
#[test]
fn concurrent_runs_share_a_state_directory_without_mixing_lines() {
    let b = Bench::new("concurrent", &["web-1", "web-2", "web-3"]);
    b.hook("wait", "sleep 0.2\ndefault_call \"$@\"\n");
    let children: Vec<Child> = (0..3)
        .map(|_| {
            b.command(&["run", "--yes", "--", "uptime"])
                .spawn()
                .unwrap()
        })
        .collect();
    for child in children {
        let (code, out, err) = wait_with_limit(child, Duration::from_secs(60));
        assert_eq!(code, 0, "{out}{err}");
    }
    let records = b.records();
    let mut runs: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    for r in &records {
        runs.entry(r["run_id"].as_str().unwrap().to_string())
            .or_default()
            .push(r["kind"].as_str().unwrap().to_string());
    }
    assert_eq!(runs.len(), 3);
    for kinds in runs.values() {
        assert_eq!(
            kinds,
            &[
                "run_start",
                "host_event",
                "host_event",
                "host_event",
                "run_finish"
            ]
        );
    }
    assert!(b.sessions_left().is_empty(), "{:?}", b.sessions_left());
}

/// An interrupt once sessions exist: each is killed, and the exit code is 130.
#[test]
fn an_interrupt_during_the_run_kills_every_session_it_created() {
    let b = Bench::new("interrupt", &["web-1", "web-2"]);
    b.hook(
        "wait",
        "sleep 300 &\necho $! > \"$dir/child.$host.pid.part\"\nmv \"$dir/child.$host.pid.part\" \"$dir/child.$host.pid\"\ntouch \"$dir/waiting.$host\"\nwait\n",
    );
    let child = b
        .command(&["run", "--yes", "--", "uptime"])
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while !(b.dir.join("waiting.web-1").exists() && b.dir.join("waiting.web-2").exists()) {
        assert!(Instant::now() < deadline, "the waits never started");
        std::thread::sleep(Duration::from_millis(20));
    }
    let pids: Vec<i32> = ["web-1", "web-2"]
        .into_iter()
        .map(|h| {
            std::fs::read_to_string(b.dir.join(format!("child.{h}.pid")))
                .unwrap()
                .trim()
                .parse()
                .unwrap()
        })
        .collect();
    // SAFETY: signalling the fleet process this test started.
    unsafe { libc::kill(child.id() as i32, libc::SIGINT) };
    let (code, out, err) = wait_with_limit(child, Duration::from_secs(30));
    assert_eq!(code, 130, "{out}{err}");
    assert_eq!(b.count("kill"), 2, "{:?}", b.calls());
    assert!(b.sessions_left().is_empty(), "{:?}", b.sessions_left());
    for host in ["web-1", "web-2"] {
        let event = b.host_event(host);
        assert_eq!(event["error_kind"], "interrupted", "{event}");
        assert_eq!(event["killed"], true, "{event}");
    }
    let finish = b.records().pop().unwrap();
    assert_eq!(finish["interrupted"], true, "{finish}");
    for pid in pids {
        assert!(
            gone_within(pid, Duration::from_secs(3)),
            "a cancelled `rex wait` left its child {pid} running"
        );
    }
}

/// The arguments of the last `hosts check` call.
fn last_check(b: &Bench) -> String {
    std::fs::read_to_string(b.dir.join("calls.log"))
        .unwrap()
        .lines()
        .rfind(|l| l.contains("\thosts-check\t"))
        .expect("a hosts check")
        .to_string()
}

#[test]
fn skip_recent_leaves_out_a_failed_host_until_it_has_worked_again() {
    let b = Bench::new("skip-recent", &["web-1", "web-2"]);
    b.hook(
        "wait.web-2",
        "echo '{\"exit_code\":3}'\necho 'exit status 3' >&2\nexit 3\n",
    );
    let skip = ["run", "--yes", "--skip-recent", "1h", "--", "uptime"];
    // Nothing is recorded yet, so nothing is skipped.
    let (code, out, err) = b.run(&skip);
    assert_eq!(code, 1, "{out}{err}");

    for _ in 0..2 {
        let before = b.count("new");
        let (code, out, err) = b.run(&skip);
        assert_eq!(code, 2, "{out}{err}");
        assert!(err.contains("2 selected, 1 will run"), "{err}");
        assert!(
            err.contains("failed ") && err.contains(" ago in run "),
            "{err}"
        );
        assert_eq!(b.count("new"), before + 1);
        let check = last_check(&b);
        assert!(
            check.contains("web-1") && !check.contains("web-2"),
            "{check}"
        );
    }
    let skipped = b
        .records()
        .into_iter()
        .rfind(|r| r["kind"] == "host_event" && r["host"] == "web-2")
        .unwrap();
    assert_eq!(skipped["state"], "skipped");
    assert_eq!(skipped["error_kind"], "recent_failure");

    // A plan says the same, and writes nothing.
    let lines = b.record_lines().len();
    let (code, out, _) = b.run(&["run", "--dry", "--skip-recent", "1h", "--", "uptime"]);
    assert_eq!(code, 0);
    assert!(out.contains("2 selected, 1 will run"), "{out}");
    assert_eq!(b.record_lines().len(), lines);

    // Once it has worked again, it is no longer skipped.
    std::fs::remove_file(b.dir.join("wait.web-2.sh")).unwrap();
    assert_eq!(b.run(&["run", "--yes", "--", "uptime"]).0, 0);
    let (code, out, err) = b.run(&skip);
    assert_eq!(code, 0, "{out}{err}");
}

#[test]
fn a_reachability_check_that_did_not_run_does_not_get_the_fleet_skipped() {
    let b = Bench::new("skip-recent-check", &["web-1", "web-2"]);
    b.hook("hosts-check", "echo 'registry locked' >&2\nexit 1\n");
    assert_eq!(b.run(&["run", "--yes", "--", "uptime"]).0, 2);
    assert_eq!(b.host_event("web-1")["error_kind"], "check_failed");
    std::fs::remove_file(b.dir.join("hosts-check.sh")).unwrap();
    let (code, out, err) = b.run(&["run", "--yes", "--skip-recent", "1h", "--", "uptime"]);
    assert_eq!(code, 0, "{out}{err}");
}

#[test]
fn skip_recent_with_no_host_left_runs_nothing_and_probes_nothing() {
    let b = Bench::new("skip-recent-all", &["web-1"]);
    b.hosts(&["web-1"], "down");
    assert_eq!(b.run(&["run", "--yes", "--", "uptime"]).0, 2);
    b.hosts(&["web-1"], "reachable");
    let (checks, lines) = (b.count("hosts-check"), b.record_lines().len());
    let (code, _, err) = b.run(&["run", "--yes", "--skip-recent", "1h", "--", "uptime"]);
    assert_eq!(code, 64, "{err}");
    assert!(
        err.contains("unreachable ") && err.contains("nothing ran"),
        "{err}"
    );
    assert_eq!(b.count("hosts-check"), checks);
    assert_eq!(b.count("new"), 0);
    // The refusal is not a run, so it cannot keep the host skipped.
    assert_eq!(b.record_lines().len(), lines);
}

#[test]
fn skip_recent_refuses_to_run_when_the_records_cannot_be_read() {
    let b = Bench::new("skip-recent-unreadable", &["web-1"]);
    std::fs::create_dir_all(b.state()).unwrap();
    std::fs::write(b.state().join("runs"), "not a directory").unwrap();
    let (code, _, err) = b.run(&["run", "--yes", "--skip-recent", "1h", "--", "uptime"]);
    assert_eq!(code, 70, "{err}");
    assert!(err.contains("--skip-recent could not read"), "{err}");
    assert_eq!(b.count("new"), 0);
}

#[test]
fn a_json_run_prints_one_document_that_agrees_with_the_records() {
    let b = Bench::new("json-run", &["web-1", "web-2", "db-1"]);
    b.hook("capture.web-1", "printf 'one\\ntwo\\nthree\\n'\n");
    b.hook(
        "wait.web-2",
        "echo '{\"exit_code\":3}'\necho 'exit status 3' >&2\nexit 3\n",
    );
    let (code, out, err) = b.run(&[
        "run",
        "--yes",
        "--json",
        "--tail",
        "2",
        "--keep-panes",
        "--exclude",
        "db-*",
        "--",
        "uptime",
    ]);
    assert_eq!(code, 1, "{out}{err}");
    let doc: Value = serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}: {out}"));
    assert_eq!(doc["dry"], false);
    assert_eq!(doc["exit"], 1);
    assert_eq!(doc["interrupted"], false);
    assert_eq!(doc["counts"]["ok"], 1);
    assert_eq!(doc["counts"]["failed"], 1);
    assert_eq!(doc["state_dir"], b.state().display().to_string());
    // The human plan and table are not repeated beside the document.
    assert!(!err.contains("command:") && !err.contains("HOST"), "{err}");

    // An excluded host is not part of the run at all.
    let hosts = doc["hosts"].as_array().unwrap();
    assert_eq!(hosts.len(), 2, "{out}");
    assert!(b.calls().iter().all(|(h, _)| h != "db-1"));
    assert!(!last_check(&b).contains("db-1"));

    assert_eq!(hosts[0]["output"], "two\nthree\n");
    assert_eq!(hosts[0]["output_omitted_lines"], 1);
    for host in hosts {
        let event = b.host_event(host["host"].as_str().unwrap());
        assert_eq!(event["run_id"], doc["run_id"]);
        for key in ["state", "exit_code", "duration_ms", "output_ref", "session"] {
            assert_eq!(host[key], event[key], "{key}");
        }
    }
    let kept = doc["kept_sessions"].as_array().unwrap();
    assert_eq!(kept.len(), 2, "{out}");
    assert_eq!(kept[0]["session"], hosts[0]["session"]);
}

#[test]
fn a_json_run_that_is_refused_prints_no_document_and_says_why() {
    let b = Bench::new("json-refused", &["web-1"]);
    // Without --yes someone has to see the plan, so it is still shown.
    let (code, out, err) = b.run(&["run", "--json", "--", "uptime"]);
    assert_eq!(code, 64, "{err}");
    assert_eq!(out, "");
    assert!(
        err.contains("command: uptime") && err.contains("--yes"),
        "{err}"
    );
    assert_eq!(b.count("new"), 0);
}

/// Every host is its own Rex server, so two can hand out the same session id. Tracking what
/// is owed by id alone killed one of them and left the other running, unreported.
#[test]
fn two_hosts_returning_the_same_session_id_are_both_killed() {
    let b = Bench::new("same-session-id", &["web-1", "web-2"]);
    b.hook(
        "new",
        "printf '{\"session_id\":\"session:00000001\",\"initial_windows\":[{\"block_ids\":[\"block:00000001\"]}]}\\n'\n",
    );
    b.hook("wait", "touch \"$dir/waiting.$host\"\nsleep 300 &\nwait\n");
    let child = b
        .command(&["run", "--yes", "--", "uptime"])
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while !(b.dir.join("waiting.web-1").exists() && b.dir.join("waiting.web-2").exists()) {
        assert!(Instant::now() < deadline, "the waits never started");
        std::thread::sleep(Duration::from_millis(20));
    }
    // SAFETY: signalling the fleet process this test started.
    unsafe { libc::kill(child.id() as i32, libc::SIGINT) };
    let (code, out, err) = wait_with_limit(child, Duration::from_secs(30));
    assert_eq!(code, 130, "{out}{err}");
    // Interrupt cleanup goes through Registry, so both hosts must get their own kill.
    let kills: Vec<String> = b
        .calls()
        .into_iter()
        .filter(|(_, sub)| sub == "kill")
        .map(|(host, _)| host)
        .collect();
    assert_eq!(kills.len(), 2, "{:?}", b.calls());
    for host in ["web-1", "web-2"] {
        assert!(kills.iter().any(|h| h == host), "{:?}", b.calls());
        let event = b.host_event(host);
        assert_eq!(event["error_kind"], "interrupted", "{event}");
        assert_eq!(event["killed"], true, "{event}");
    }
}
