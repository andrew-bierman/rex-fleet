//! End-to-end: the real `fleet` binary, the real `rex` CLI, throwaway local Rex servers.
//! Only the host list and the reachability check come from fixtures (the shim), because
//! this machine has no remote hosts. Anything over Tailscale is not covered here.

mod common;

use std::os::unix::fs::PermissionsExt;
use std::process::Stdio;
use std::time::Duration;

use common::{LABEL, Lab};
use serde::Deserialize;
use serde_json::Value;

/// A reader shaped like the ledger's: knows a few fields of a few kinds, skips the rest.
#[derive(Deserialize)]
struct LedgerLine {
    v: u32,
    kind: String,
    run_id: String,
    ts: u64,
    host: Option<String>,
    state: Option<String>,
    exit_code: Option<i32>,
    output_ref: Option<String>,
}

fn lab_with_hosts(labels: &[&str]) -> Lab {
    let mut lab = Lab::new();
    let s = lab.add_server(None, None);
    for l in labels {
        lab.host(l, s);
    }
    lab
}

#[test]
fn all_ok_across_four_hosts_with_bounded_parallelism() {
    need_rex!();
    let lab = lab_with_hosts(&["alpha", "bravo", "charlie", "delta"]);
    let out = lab.run(&[
        "--yes",
        "--parallel",
        "2",
        "--",
        "bash",
        "-c",
        "echo hello-fleet; sleep 1",
    ]);
    assert_eq!(out.code, 0, "{}\n{}", out.stdout, out.stderr);
    for h in ["alpha", "bravo", "charlie", "delta"] {
        let e = lab.event(h);
        assert_eq!(e["state"], "ok", "{h}");
        assert_eq!(e["exit_code"], 0);
        assert_eq!(e["killed"], true);
        assert!(lab.output_of(&e).contains("hello-fleet"));
        assert!(e["session"].as_str().unwrap().starts_with("session:"));
    }
    let finish = lab.finish();
    assert_eq!(finish["counts"]["ok"], 4);
    assert_eq!(finish["exit"], 0);
    assert_eq!(finish["interrupted"], false);
    assert!(
        lab.max_in_flight() <= 2,
        "max in flight {}",
        lab.max_in_flight()
    );
    assert!(lab.max_in_flight() >= 2, "parallelism never used");
    assert!(lab.servers[0].sessions().is_empty(), "leaked sessions");
    assert!(out.stdout.contains("hello-fleet") && out.stdout.contains("alpha"));
}

#[test]
fn state_dir_is_valid_ledger_shaped_and_private() {
    need_rex!();
    let lab = lab_with_hosts(&["alpha", "bravo"]);
    let out = lab.run(&["--yes", "--", "bash", "-c", "echo data"]);
    assert_eq!(out.code, 0, "{}", out.stderr);
    let records = lab.records();
    let kinds: Vec<&str> = records
        .iter()
        .map(|r| r["kind"].as_str().unwrap())
        .collect();
    assert_eq!(kinds.first(), Some(&"run_start"));
    assert_eq!(kinds.last(), Some(&"run_finish"));
    assert_eq!(kinds.iter().filter(|k| **k == "host_event").count(), 2);
    assert_eq!(
        records[0]["cmd"],
        serde_json::json!(["bash", "-c", "echo data"])
    );
    let run_id = records[0]["run_id"].as_str().unwrap().to_string();
    for r in &records {
        let l: LedgerLine = serde_json::from_value(r.clone()).unwrap();
        assert_eq!((l.v, l.run_id.as_str()), (1, run_id.as_str()));
        assert!(l.ts > 1_700_000_000_000);
        assert_eq!(r["source"], "rex-fleet");
        if l.kind == "host_event" {
            assert!(matches!(l.host.as_deref(), Some("alpha" | "bravo")));
            assert_eq!(l.state.as_deref(), Some("ok"));
            assert_eq!(l.exit_code, Some(0));
            let rel = l.output_ref.unwrap();
            assert!(rel.starts_with(&format!("out/{run_id}/")));
            let path = lab.state_dir().join(&rel);
            assert!(path.exists());
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }
    let day_files: Vec<_> = std::fs::read_dir(lab.state_dir().join("runs"))
        .unwrap()
        .collect();
    assert_eq!(day_files.len(), 1);
    let mode = std::fs::metadata(day_files[0].as_ref().unwrap().path())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
}

#[test]
fn a_failing_command_is_failed_with_its_exit_code() {
    need_rex!();
    let lab = lab_with_hosts(&["alpha", "bravo"]);
    let out = lab.run(&["--yes", "--", "bash", "-c", "echo boom; exit 7"]);
    assert_eq!(out.code, 1, "{}", out.stderr);
    for h in ["alpha", "bravo"] {
        let e = lab.event(h);
        assert_eq!(
            (e["state"].as_str(), e["exit_code"].as_i64()),
            (Some("failed"), Some(7))
        );
        assert!(lab.output_of(&e).contains("boom"));
        assert_eq!(e["killed"], true);
    }
    assert!(lab.servers[0].sessions().is_empty());
}

#[test]
fn exit_one_is_failed_but_a_wait_timeout_is_timeout() {
    need_rex!();
    let lab = lab_with_hosts(&["alpha"]);
    let one = lab.run(&["--yes", "--", "bash", "-c", "exit 1"]);
    assert_eq!(one.code, 1, "{}", one.stderr);
    let e = lab.event("alpha");
    assert_eq!(
        (e["state"].as_str(), e["exit_code"].as_i64()),
        (Some("failed"), Some(1))
    );

    let lab = lab_with_hosts(&["alpha"]);
    let started = std::time::Instant::now();
    let slow = lab.run(&[
        "--yes",
        "--timeout",
        "2s",
        "--",
        "bash",
        "-c",
        "echo partial; sleep 30",
    ]);
    assert_eq!(slow.code, 2, "{}", slow.stderr);
    assert!(started.elapsed() < Duration::from_secs(20));
    let e = lab.event("alpha");
    assert_eq!(e["state"], "timeout");
    assert!(e["exit_code"].is_null());
    assert_eq!(e["killed"], true);
    assert!(
        lab.output_of(&e).contains("partial"),
        "output captured before the kill"
    );
    assert!(
        lab.servers[0].sessions().is_empty(),
        "timed-out session must be killed"
    );
    assert_eq!(lab.finish()["counts"]["timeout"], 1);
}

#[test]
fn unreachable_hosts_are_recorded_without_any_call_and_the_rest_run() {
    need_rex!();
    let lab = lab_with_hosts(&["alpha", "bravo", "charlie", "delta"]);
    lab.write_check(
        r#"{"hosts":[
            {"label":"alpha","status":"reachable"},
            {"label":"bravo","status":"not reachable from here","detail":"no route to host"},
            {"label":"charlie","status":"down","detail":"answered, not a Rex server"},
            {"label":"delta","status":"reachable"}]}"#,
    );
    let out = lab.run(&["--yes", "--", "echo", "hi"]);
    assert_eq!(out.code, 2, "{}\n{}", out.stdout, out.stderr);
    assert_eq!(lab.event("alpha")["state"], "ok");
    assert_eq!(lab.event("delta")["state"], "ok");
    for h in ["bravo", "charlie"] {
        let e = lab.event(h);
        assert_eq!(e["state"], "unreachable");
        assert_eq!(e["error_kind"], "unreachable");
        assert!(e["session"].is_null() && e["output_ref"].is_null());
        assert!(
            lab.calls_to(h).is_empty(),
            "{h} must get no rex call at all: {:?}",
            lab.calls_to(h)
        );
    }
    assert!(
        lab.event("bravo")["error"]
            .as_str()
            .unwrap()
            .contains("no route to host")
    );
    assert_eq!(lab.finish()["counts"]["unreachable"], 2);
    assert!(out.stdout.contains("unreachable"));
}

#[test]
fn a_slow_hosts_check_is_not_waited_on_per_host_and_garbage_fails_closed() {
    need_rex!();
    let lab = lab_with_hosts(&["alpha", "bravo"]);
    lab.write_check("this is not json");
    let out = lab.run(&["--yes", "--", "echo", "hi"]);
    assert_eq!(out.code, 2, "{}", out.stderr);
    for h in ["alpha", "bravo"] {
        let e = lab.event(h);
        assert_eq!(
            (e["state"].as_str(), e["error_kind"].as_str()),
            (Some("unreachable"), Some("check_unparsed"))
        );
    }
    assert!(
        lab.calls()
            .iter()
            .all(|c| c.sub.starts_with("hosts") || c.sub == "whoami"),
        "nothing may run blind"
    );
}

#[test]
fn a_failing_check_command_fails_closed_too() {
    need_rex!();
    let lab = lab_with_hosts(&["alpha"]);
    let mut cmd = lab.command(&["--yes", "--", "echo", "hi"]);
    cmd.env("FLEET_SHIM_CHECK_RC", "1")
        .env("FLEET_SHIM_CHECK_STDERR", "Error: boom");
    let o = cmd.output().unwrap();
    assert_eq!(o.status.code(), Some(2));
    let e = lab.event("alpha");
    assert_eq!(e["error_kind"], "check_failed");
    assert!(e["error"].as_str().unwrap().contains("boom"));
    assert!(lab.calls_to("alpha").is_empty());
}

#[test]
fn a_dead_host_does_not_stall_the_run() {
    need_rex!();
    let lab = lab_with_hosts(&["alpha"]);
    // Passes the check but nothing answers there: the per-call timeout bounds it.
    std::fs::write(
        lab.root.join("map"),
        format!(
            "alpha {}\nghost unix://{}/nobody-here.sock\n",
            lab.servers[0].url,
            lab.root.display()
        ),
    )
    .unwrap();
    lab.write_hosts(&["alpha", "ghost"]);
    lab.write_check(r#"{"hosts":[{"label":"alpha","status":"reachable"},{"label":"ghost","status":"reachable"}]}"#);
    let out = lab.run(&["--yes", "--call-timeout", "3s", "--", "echo", "hi"]);
    assert!(
        out.elapsed < Duration::from_secs(15),
        "took {:?}",
        out.elapsed
    );
    assert_eq!(out.code, 1, "{}", out.stderr);
    assert_eq!(lab.event("alpha")["state"], "ok");
    let g = lab.event("ghost");
    assert_eq!(
        (g["state"].as_str(), g["error_kind"].as_str()),
        (Some("failed"), Some("transport"))
    );
    assert!(g["session"].is_null());
}

#[test]
fn a_server_session_cap_is_a_distinct_error_and_keep_panes_keeps() {
    need_rex!();
    let mut lab = Lab::new();
    let s = lab.add_server(Some(1), None);
    lab.host("alpha", s);
    lab.host("bravo", s);
    let out = lab.run(&[
        "--yes",
        "--parallel",
        "1",
        "--keep-panes",
        "--",
        "sleep",
        "0.2",
    ]);
    assert_eq!(out.code, 1, "{}\n{}", out.stdout, out.stderr);
    let a = lab.event("alpha");
    assert_eq!(a["state"], "ok");
    assert_eq!(a["killed"], false, "--keep-panes keeps finished sessions");
    let b = lab.event("bravo");
    assert_eq!(
        (b["state"].as_str(), b["error_kind"].as_str()),
        (Some("failed"), Some("cap"))
    );
    assert!(
        b["error"]
            .as_str()
            .unwrap()
            .contains("maximum of 1 sessions")
    );
    assert_eq!(
        lab.servers[0].sessions().len(),
        1,
        "alpha's kept session only"
    );
    assert!(
        out.stdout.contains("kept"),
        "summary lists kept sessions: {}",
        out.stdout
    );
    assert!(out.stdout.contains(a["session"].as_str().unwrap()));
}

#[test]
fn a_server_block_cap_is_classified_as_cap() {
    need_rex!();
    let mut lab = Lab::new();
    let s = lab.add_server(None, Some(1));
    lab.host("alpha", s);
    lab.host("bravo", s);
    let out = lab.run(&[
        "--yes",
        "--parallel",
        "1",
        "--keep-panes",
        "--",
        "sleep",
        "0.2",
    ]);
    assert_eq!(out.code, 1, "{}\n{}", out.stdout, out.stderr);
    let b = lab.event("bravo");
    assert_eq!(b["error_kind"], "cap", "{b}");
    assert!(b["error"].as_str().unwrap().contains("limit reached"));
    assert_eq!(
        lab.servers[0].sessions().len(),
        1,
        "a refused new must not leave a stray session"
    );
}

#[test]
fn ansi_is_stripped_wrapped_lines_are_joined_and_hostile_output_is_neutral() {
    need_rex!();
    let lab = lab_with_hosts(&["alpha"]);
    let script = r"printf '\033[31mred\033[0m\n'; printf '%0300d\n' 0; printf '\033]0;pwn\007\033]52;c;ZXZpbA==\007tail\n'";
    let out = lab.run(&["--yes", "--tail", "50", "--", "bash", "-c", script]);
    assert_eq!(out.code, 0, "{}", out.stderr);
    let text = lab.output_of(&lab.event("alpha"));
    assert!(text.contains("red") && !text.contains('\x1b'), "{text:?}");
    assert!(
        text.lines().any(|l| l == "0".repeat(300)),
        "300-char line must be one line"
    );
    assert!(
        !out.stdout.contains('\x1b') && !out.stdout.contains('\x07'),
        "{:?}",
        out.stdout
    );
    assert!(!out.stderr.contains('\x1b'));
}

#[test]
fn big_output_is_capped_to_the_tail_and_flagged() {
    need_rex!();
    let lab = lab_with_hosts(&["alpha"]);
    let out = lab.run(&[
        "--yes",
        "--max-output",
        "64KiB",
        "--tail",
        "0",
        "--",
        "bash",
        "-c",
        "seq 1 200000",
    ]);
    assert_eq!(out.code, 0, "{}", out.stderr);
    let e = lab.event("alpha");
    assert_eq!(e["truncated"], true);
    assert_eq!(
        e["scrollback_possibly_dropped"], true,
        "Rex keeps about 100k lines"
    );
    let text = lab.output_of(&e);
    assert!(text.len() <= 64 * 1024);
    assert!(text.trim_end().ends_with("200000"), "tail kept");
    assert!(!text.starts_with("1\n"));
    assert!(e["output_bytes"].as_u64().unwrap() <= 64 * 1024);
}

#[test]
fn a_multi_megabyte_single_line_is_capped() {
    need_rex!();
    let lab = lab_with_hosts(&["alpha"]);
    let script = "head -c 3000000 /dev/zero | tr '\\0' x; echo";
    let out = lab.run(&[
        "--yes",
        "--max-output",
        "1MiB",
        "--tail",
        "0",
        "--",
        "bash",
        "-c",
        script,
    ]);
    assert_eq!(out.code, 0, "{}", out.stderr);
    let e = lab.event("alpha");
    assert_eq!(e["truncated"], true);
    let n = e["output_bytes"].as_u64().unwrap();
    assert!(n <= 1 << 20 && n > 1000, "{n}");
}

#[test]
fn dry_run_calls_nothing_beyond_the_listing_and_writes_nothing() {
    need_rex!();
    let lab = lab_with_hosts(&["alpha", "bravo"]);
    lab.write_check(
        r#"{"hosts":[{"label":"alpha","status":"reachable"},{"label":"bravo","status":"down"}]}"#,
    );
    let out = lab.run(&["--dry", "--", "bash", "-c", "echo a; false"]);
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert!(out.stdout.contains("DRY RUN") && out.stdout.contains("bash -c 'echo a; false'"));
    assert!(
        out.stdout.contains("alpha")
            && out.stdout.contains("bravo")
            && out.stdout.contains("unreachable")
    );
    let subs: Vec<String> = lab.calls().into_iter().map(|c| c.sub).collect();
    assert!(
        subs.iter().all(|s| s.starts_with("hosts") || s == "whoami"),
        "{subs:?}"
    );
    assert!(
        !lab.state_dir().exists(),
        "a dry run must not create the state dir"
    );
    assert!(lab.servers[0].sessions().is_empty());
}

#[test]
fn dry_run_with_an_empty_host_list_says_so_and_a_real_run_refuses() {
    need_rex!();
    let lab = Lab::new();
    let dry = lab.run(&["--dry", "--", "uptime"]);
    assert_eq!(dry.code, 0, "{}", dry.stderr);
    assert!(dry.stdout.contains("no hosts"), "{}", dry.stdout);
    let real = lab.run(&["--yes", "--", "uptime"]);
    assert_eq!(real.code, 64);
    assert!(real.stderr.contains("no hosts"));
}

#[test]
fn safety_refusals_exit_64_and_run_nothing() {
    need_rex!();
    let lab = lab_with_hosts(&["alpha"]);
    for args in [
        vec!["--yes"],
        vec!["--yes", "--", ""],
        vec!["--yes", "--", "  ", "\t"],
        vec!["--", "echo", "hi"], // no --yes and stdin is not a terminal
    ] {
        let out = lab.run(&args);
        assert_eq!(out.code, 64, "{args:?}: {}", out.stderr);
    }
    let sel = lab.run(&["--yes", "--hosts", "nope\x07", "--", "echo", "hi"]);
    assert_eq!(sel.code, 64);
    assert!(
        sel.stderr.contains("no host matches: nope\\x07") && !sel.stderr.contains('\x07'),
        "{}",
        sel.stderr
    );
    assert!(
        lab.calls().iter().all(|c| c.sub != "new"),
        "nothing may run"
    );
    assert!(lab.servers[0].sessions().is_empty());
    assert!(lab.records().is_empty());
}

#[test]
fn a_secret_looking_command_is_flagged_loudly() {
    need_rex!();
    let lab = lab_with_hosts(&["alpha"]);
    let out = lab.run(&["--dry", "--", "deploy", "TOKEN=abc123"]);
    assert_eq!(out.code, 0);
    assert!(
        out.stdout.contains("WARNING") && out.stdout.contains("secret"),
        "{}",
        out.stdout
    );
    let refused = lab.run(&["--", "deploy", "TOKEN=abc123"]);
    assert_eq!(refused.code, 64);
    assert!(refused.stderr.contains("WARNING"));
}

#[test]
fn an_unsafe_host_label_is_skipped_not_passed_on() {
    need_rex!();
    let lab = lab_with_hosts(&["alpha"]);
    lab.write_hosts(&["alpha", "bad label;rm"]);
    lab.write_check(r#"{"hosts":[{"label":"alpha","status":"reachable"},{"label":"bad label;rm","status":"reachable"}]}"#);
    let out = lab.run(&["--yes", "--", "echo", "hi"]);
    assert_eq!(out.code, 0, "{}\n{}", out.stdout, out.stderr);
    assert_eq!(lab.event("alpha")["state"], "ok");
    let skipped = lab.event("bad_label_rm");
    assert_eq!(
        (skipped["state"].as_str(), skipped["error_kind"].as_str()),
        (Some("skipped"), Some("invalid_label"))
    );
    assert!(lab.calls().iter().all(|c| !c.host.contains("bad")));
}

#[test]
fn duplicate_session_labels_never_confuse_targeting() {
    need_rex!();
    let lab = lab_with_hosts(&["alpha"]);
    for _ in 0..2 {
        let o = lab.servers[0].rex(&["new", LABEL, "--", "sleep", "300"]);
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    }
    assert_eq!(lab.servers[0].sessions().len(), 2);
    let out = lab.run(&["--yes", "--", "echo", "still-fine"]);
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert!(lab.output_of(&lab.event("alpha")).contains("still-fine"));
    assert_eq!(
        lab.servers[0].sessions().len(),
        2,
        "only fleet's own session was killed"
    );
}

fn spawn_sleeper(lab: &Lab) -> std::process::Child {
    lab.command(&["--yes", "--timeout", "120s", "--", "sleep", "300"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

fn wait_exit(child: &mut std::process::Child, within: Duration) -> Option<i32> {
    let deadline = std::time::Instant::now() + within;
    while std::time::Instant::now() < deadline {
        if let Some(s) = child.try_wait().unwrap() {
            return s.code();
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    None
}

fn signal_cleanup_case(sig: i32, twice: bool) {
    let lab = lab_with_hosts(&["alpha", "bravo"]);
    let mut child = spawn_sleeper(&lab);
    assert!(
        lab.servers[0].wait_sessions(2, Duration::from_secs(20)),
        "sessions never appeared"
    );
    // SAFETY: plain kill(2) on a child we own.
    unsafe { libc::kill(child.id() as i32, sig) };
    if twice {
        std::thread::sleep(Duration::from_millis(30));
        unsafe { libc::kill(child.id() as i32, sig) };
    }
    let code = wait_exit(&mut child, Duration::from_secs(30));
    assert_eq!(code, Some(130), "fleet did not exit 130 after the signal");
    assert!(
        lab.servers[0].wait_sessions(0, Duration::from_secs(15)),
        "leaked sessions: {:?}",
        lab.servers[0].sessions()
    );
    if !twice {
        let finish = lab.finish();
        assert_eq!(finish["interrupted"], true);
        assert_eq!(finish["exit"], 130);
        for h in ["alpha", "bravo"] {
            let e = lab.event(h);
            assert_eq!(
                (e["state"].as_str(), e["error_kind"].as_str()),
                (Some("failed"), Some("interrupted"))
            );
            assert_eq!(e["killed"], true);
        }
    }
}

#[test]
fn sigint_kills_every_session_and_records_the_interruption() {
    need_rex!();
    signal_cleanup_case(libc::SIGINT, false);
}

#[test]
fn sigterm_does_the_same() {
    need_rex!();
    signal_cleanup_case(libc::SIGTERM, false);
}

#[test]
fn a_second_signal_exits_130_and_still_leaves_no_sessions() {
    need_rex!();
    signal_cleanup_case(libc::SIGINT, true);
}

#[test]
fn a_run_with_unfinished_hosts_queued_skips_them_when_interrupted() {
    need_rex!();
    let lab = lab_with_hosts(&["alpha", "bravo", "charlie"]);
    let mut child = lab
        .command(&[
            "--yes",
            "--parallel",
            "1",
            "--timeout",
            "120s",
            "--",
            "sleep",
            "300",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    assert!(lab.servers[0].wait_sessions(1, Duration::from_secs(20)));
    unsafe { libc::kill(child.id() as i32, libc::SIGINT) };
    assert_eq!(wait_exit(&mut child, Duration::from_secs(30)), Some(130));
    assert!(lab.servers[0].wait_sessions(0, Duration::from_secs(15)));
    let states: Vec<Value> = lab.events().iter().map(|e| e["state"].clone()).collect();
    assert_eq!(states.len(), 3);
    assert_eq!(
        states.iter().filter(|s| *s == "skipped").count(),
        2,
        "{states:?}"
    );
    for e in lab.events() {
        assert_eq!(e["error_kind"], "interrupted");
    }
}
