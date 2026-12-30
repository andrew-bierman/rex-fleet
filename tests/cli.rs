//! Behaviour that needs no Rex server: help text, argument handling, and planning
//! against a stub `rex` that only answers the host list and the reachability check.

use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};

fn fleet(args: &[&str]) -> (i32, String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_fleet"))
        .args(args)
        .stdin(Stdio::null())
        .env("FLEET_REX_BIN", "/nonexistent/rex")
        .output()
        .unwrap();
    (
        o.status.code().unwrap(),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

#[test]
fn top_level_help_and_version() {
    let (code, out, _) = fleet(&["--help"]);
    assert_eq!(code, 0);
    assert!(out.contains("run") && out.contains("Usage"));
    let (code, out, _) = fleet(&["--version"]);
    assert_eq!(code, 0);
    assert_eq!(out.trim_end(), concat!("fleet ", env!("CARGO_PKG_VERSION")));
}

#[test]
fn run_help_lists_every_flag_and_the_exit_codes() {
    let (code, out, _) = fleet(&["run", "--help"]);
    assert_eq!(code, 0);
    for flag in [
        "--hosts",
        "--exclude",
        "--retry",
        "--skip-recent",
        "--timeout",
        "--check-timeout",
        "--call-timeout",
        "--parallel",
        "--max-output",
        "--tail",
        "--dry",
        "--json",
        "--keep-panes",
        "--yes",
    ] {
        assert!(out.contains(flag), "run --help is missing {flag}");
    }
    for code in ["0 ", "1 ", "2 ", "64", "70", "130"] {
        assert!(
            out.contains(&format!("  {code}")),
            "exit code {code} missing from help"
        );
    }
}

#[test]
fn an_empty_command_is_a_usage_refusal_that_never_reaches_rex() {
    // FLEET_REX_BIN points nowhere: reaching rex would be exit 70, not 64.
    for args in [
        vec!["run"],
        vec!["run", "--yes", "--"],
        vec!["run", "--yes", "--", "  "],
    ] {
        let (code, _, err) = fleet(&args);
        assert_eq!(code, 64, "{args:?}: {err}");
        assert!(err.contains("no command"), "{err}");
    }
}

#[test]
fn clap_usage_errors_exit_64_not_2() {
    for args in [
        vec![],
        vec!["run", "uptime"],
        vec!["run", "--bogus", "--", "x"],
        vec!["run", "--parallel", "0", "--", "x"],
    ] {
        let (code, _, _) = fleet(&args);
        assert_eq!(code, 64, "{args:?}");
    }
}

#[test]
fn a_missing_rex_binary_is_an_internal_error_not_a_hang() {
    let (code, _, err) = fleet(&["run", "--dry", "--", "uptime"]);
    assert_eq!(code, 70, "{err}");
    assert!(err.contains("internal error"), "{err}");
}

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

/// A scratch directory under Cargo's target dir (never the OS temp dir).
fn scratch(name: &str) -> std::path::PathBuf {
    let dir = scratch_dir(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Runs fleet against `tests/fixtures/stub-rex`, which answers only `hosts list` and
/// `hosts check` (from the given JSON) and fails every other call.
fn fleet_with_hosts(name: &str, list: &str, check: &str, args: &[&str]) -> (i32, String, String) {
    let dir = scratch(name);
    std::fs::write(dir.join("list.json"), list).unwrap();
    std::fs::write(dir.join("check.json"), check).unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_fleet"))
        .args(args)
        .stdin(Stdio::null())
        .env("FLEET_REX_BIN", format!("{FIXTURES}/stub-rex"))
        .env("FLEET_SHIM_HOSTS_LIST", dir.join("list.json"))
        .env("FLEET_SHIM_HOSTS_CHECK", dir.join("check.json"))
        .env("REX_FLEET_DIR", dir.join("state"))
        .output()
        .unwrap();
    (
        o.status.code().unwrap(),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

const WEB_AND_DB: &str = r#"{"hosts":[{"label":"web-1"},{"label":"web-2"},{"label":"db-1"}]}"#;
const WEB_AND_DB_UP: &str = r#"{"hosts":[
    {"label":"web-1","status":"reachable"},
    {"label":"web-2","status":"reachable"},
    {"label":"db-1","status":"reachable"}]}"#;

#[test]
fn a_brace_glob_selects_its_alternates() {
    let (code, out, err) = fleet_with_hosts(
        "brace",
        WEB_AND_DB,
        WEB_AND_DB_UP,
        &["run", "--dry", "--hosts", "web-{1,2}", "--", "uptime"],
    );
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.contains("hosts (2 selected, 2 will run)"), "{out}");
    assert!(out.contains("web-1") && out.contains("web-2"), "{out}");
    assert!(!out.contains("db-1"), "{out}");

    // Whitespace after the comma is not part of the label: it used to select web-1 alone.
    let (code, out, err) = fleet_with_hosts(
        "brace-spaced",
        WEB_AND_DB,
        WEB_AND_DB_UP,
        &["run", "--dry", "--hosts", "web-{1, 2}", "--", "uptime"],
    );
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.contains("hosts (2 selected, 2 will run)"), "{out}");

    let (code, _, err) = fleet_with_hosts(
        "brace-unclosed",
        WEB_AND_DB,
        WEB_AND_DB_UP,
        &["run", "--dry", "--hosts", "web-{1,2", "--", "uptime"],
    );
    assert_eq!(code, 64, "{err}");
    assert!(err.contains("bad host selector"), "{err}");
}

#[test]
fn exclude_takes_hosts_out_of_the_selection() {
    let dry = |name: &str, flags: &[&str]| {
        let args = [&["run", "--dry"], flags, &["--", "uptime"]].concat();
        fleet_with_hosts(name, WEB_AND_DB, WEB_AND_DB_UP, &args)
    };
    let (code, out, err) = dry("exclude", &["--exclude", "WEB-{1, 9}"]);
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.contains("hosts (2 selected, 2 will run)"), "{out}");
    assert!(!out.contains("web-1"), "{out}");

    // It names listed hosts, not only selected ones, and wins over --hosts.
    let (code, out, err) = dry(
        "exclude-hosts",
        &["--hosts", "web-*", "--exclude", "web-2,db-1"],
    );
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.contains("hosts (1 selected, 1 will run)"), "{out}");
    assert!(out.contains("web-1") && !out.contains("web-2"), "{out}");

    // A typo must not run the command on the host it was meant to spare.
    for (name, bad, why) in [
        (
            "exclude-typo",
            "web-1,bd-1",
            "--exclude: no host matches: bd-1",
        ),
        ("exclude-empty", " , ", "--exclude is empty"),
        ("exclude-syntax", "web-{1", "bad host selector"),
    ] {
        let (code, out, err) = dry(name, &["--exclude", bad]);
        assert_eq!(code, 64, "{bad}: {out}{err}");
        assert!(err.contains(why), "{bad}: {err}");
    }
}

#[test]
fn excluding_every_host_refuses_a_real_run_and_plans_an_empty_one() {
    let run = |name: &str, flags: &[&str]| {
        let args = [&["run"], flags, &["--exclude", "*", "--", "uptime"]].concat();
        fleet_with_hosts(name, WEB_AND_DB, WEB_AND_DB_UP, &args)
    };
    let (code, out, err) = run("exclude-all", &["--yes"]);
    assert_eq!(code, 64, "{out}{err}");
    assert!(err.contains("--exclude leaves no host"), "{err}");
    let (code, out, _) = run("exclude-all-dry", &["--dry"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("--exclude leaves no host"), "{out}");
    let (code, out, _) = run("exclude-all-json", &["--dry", "--json"]);
    assert_eq!(code, 0, "{out}");
    let doc: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(doc["hosts"], serde_json::json!([]));
}

#[test]
fn a_json_plan_is_one_document_with_a_reason_for_each_host_left_out() {
    let (code, out, err) = fleet_with_hosts(
        "json-dry",
        WEB_AND_DB,
        r#"{"hosts":[{"label":"web-1","status":"reachable"},
                     {"label":"db-1","status":"down","detail":"no route"}]}"#,
        &[
            "run",
            "--dry",
            "--json",
            "--timeout",
            "90s",
            "--",
            "env",
            "API_KEY=hunter2hunter2",
            "true",
        ],
    );
    assert_eq!(code, 0, "{out}{err}");
    let doc: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(doc["v"], 1);
    assert_eq!(doc["dry"], true);
    assert_eq!(doc["timeout_ms"], 90_000);
    let hosts: Vec<_> = doc["hosts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| {
            (
                h["host"].clone(),
                h["action"].clone(),
                h["error_kind"].clone(),
            )
        })
        .collect();
    let null = serde_json::Value::Null;
    assert_eq!(
        hosts,
        [
            ("web-1".into(), "run".into(), null),
            ("web-2".into(), "unreachable".into(), "not_checked".into()),
            ("db-1".into(), "unreachable".into(), "unreachable".into()),
        ]
    );
    // A document meant for logs and other programs does not repeat the secret.
    assert!(!out.contains("hunter2"), "{out}");
    assert_eq!(doc["secret_warnings"].as_array().unwrap().len(), 1);
    assert!(!err.contains("command:"), "{err}");
}

#[test]
fn listed_hosts_without_a_label_are_reported_as_skipped_not_dropped() {
    let list = include_str!("fixtures/hosts_list_label_less_rows.json");
    let up = r#"{"hosts":[{"label":"alpha","status":"reachable"}]}"#;
    let (code, out, err) = fleet_with_hosts(
        "label-less-dry",
        list,
        up,
        &["run", "--dry", "--", "uptime"],
    );
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.contains("hosts (3 selected, 1 will run)"), "{out}");
    assert!(
        out.contains("(invalid label #2)") && out.contains("(invalid label #3)"),
        "{out}"
    );
    assert!(out.contains("no usable label"), "{out}");

    // A real run with alpha down starts no session, yet all three hosts are in the
    // summary, the records and the exit code.
    let down = r#"{"hosts":[{"label":"alpha","status":"down"}]}"#;
    let (code, out, err) = fleet_with_hosts(
        "label-less-run",
        list,
        down,
        &["run", "--yes", "--", "uptime"],
    );
    assert_eq!(code, 2, "{out}{err}");
    assert!(
        out.contains("alpha") && out.contains("(invalid label #2)"),
        "{out}"
    );
    let runs = scratch_dir("label-less-run").join("state/runs");
    let records: String = std::fs::read_dir(runs)
        .unwrap()
        .map(|e| std::fs::read_to_string(e.unwrap().path()).unwrap())
        .collect();
    assert_eq!(records.matches("\"invalid_label\"").count(), 2, "{records}");
}

fn scratch_dir(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("cli-{name}"))
}

#[test]
fn a_host_list_without_a_hosts_array_is_an_internal_error() {
    for (i, list) in ["{}", r#"{"error":"registry locked"}"#]
        .into_iter()
        .enumerate()
    {
        let (code, out, err) = fleet_with_hosts(
            &format!("no-hosts-key-{i}"),
            list,
            "{}",
            &["run", "--dry", "--", "uptime"],
        );
        assert_eq!(code, 70, "{list}: {out}{err}");
        assert!(err.contains("not understood"), "{err}");
    }
    for (i, list) in [r#"{"hosts":null}"#, r#"{"hosts":[]}"#]
        .into_iter()
        .enumerate()
    {
        let name = format!("empty-hosts-{i}");
        let (code, out, err) =
            fleet_with_hosts(&name, list, "{}", &["run", "--dry", "--", "uptime"]);
        assert_eq!(code, 0, "{list}: {out}{err}");
        assert!(out.contains("Rex lists no hosts"), "{out}");
        let (code, _, err) = fleet_with_hosts(&name, list, "{}", &["run", "--yes", "--", "uptime"]);
        assert_eq!(code, 64, "{list}: {err}");
    }
}

#[test]
fn conflicting_reachability_evidence_never_runs() {
    let list = r#"{"hosts":[{"label":"alpha"},{"label":"bravo"}]}"#;
    let (code, out, err) = fleet_with_hosts(
        "conflicting-rows",
        list,
        include_str!("fixtures/hosts_check_conflicting_rows.json"),
        &["run", "--dry", "--", "uptime"],
    );
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.contains("hosts (2 selected, 1 will run)"), "{out}");
    assert!(
        out.contains("conflicting rows from rex hosts check"),
        "{out}"
    );

    let (code, out, err) = fleet_with_hosts(
        "conflicting-bool",
        list,
        r#"[{"label":"alpha","status":"reachable","reachable":false},
            {"label":"bravo","status":"reachable","reachable":false}]"#,
        &["run", "--yes", "--", "uptime"],
    );
    // Had either host been treated as reachable, the stub's refusal of `rex new`
    // would have made this a failed host (exit 1) rather than two unreachable ones.
    assert_eq!(code, 2, "{out}{err}");
    assert!(out.contains("failed 0  unreachable 2"), "{out}");
    assert!(!err.contains("stub-rex: unsupported call"), "{err}");
}

#[test]
fn an_absurd_duration_is_a_usage_error_not_a_panic() {
    for flag in ["--timeout", "--check-timeout", "--call-timeout"] {
        let (code, _, err) = fleet(&["run", flag, "18446744073709551615s", "--dry", "--", "x"]);
        assert_eq!(code, 64, "{flag}: {err}");
        assert!(err.contains("must be at most 7 days"), "{flag}: {err}");
        assert!(!err.contains("panicked"), "{flag}: {err}");
    }
}

#[test]
fn a_closed_stderr_does_not_change_the_exit_code() {
    for (args, want) in [
        (&["run", "--"][..], 64),
        (&["run", "--yes", "--", "true"][..], 70),
    ] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let status = Command::new(env!("CARGO_BIN_EXE_fleet"))
            .args(args)
            .stdin(Stdio::null())
            .stderr(writer)
            .env("FLEET_REX_BIN", "/nonexistent/rex")
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(want), "{args:?}");
    }
}

#[test]
fn the_dry_run_command_line_is_what_would_run() {
    // Hidden, multi-line, quoted and empty arguments: bash must read back exactly these.
    let args = [
        "printf",
        "echo safe\x1b]; touch pwned #\x07",
        "two\nlines\tand 'quotes' \\ $HOME",
        "",
        "caf\u{e9} \u{202e}x\u{200b}",
        "it's",
        "!x",
    ];
    let mut argv = vec!["run", "--dry", "--"];
    argv.extend(args);
    let (code, out, err) = fleet_with_hosts("dry-argv", WEB_AND_DB, WEB_AND_DB_UP, &argv);
    assert_eq!(code, 0, "{out}{err}");
    let line = out
        .lines()
        .find_map(|l| l.strip_prefix("command: "))
        .unwrap();
    assert!(
        line.contains("touch pwned"),
        "part of the command is hidden: {line}"
    );
    assert!(
        !line.contains(['\x1b', '\x07', '\u{202e}', '\u{200b}']),
        "{line:?}"
    );
    let o = Command::new("bash")
        .args(["-c", &format!("printf '%s\\0' {line}")])
        .output()
        .unwrap();
    let mut want = args.join("\0").into_bytes();
    want.push(0);
    assert_eq!(
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&want),
        "{line}"
    );
}

#[test]
fn an_unusable_session_label_is_refused_not_ignored() {
    let long = "a".repeat(64);
    for label in ["my session", "-x", long.as_str()] {
        let o = Command::new(env!("CARGO_BIN_EXE_fleet"))
            .args(["run", "--dry", "--", "uptime"])
            .stdin(Stdio::null())
            .env("FLEET_REX_BIN", "/nonexistent/rex")
            .env("FLEET_SESSION_LABEL", label)
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&o.stderr);
        assert_eq!(o.status.code(), Some(64), "{label}: {err}");
        assert!(err.contains("FLEET_SESSION_LABEL"), "{err}");
    }
}

/// A stand-in rex on which every host works. `capture` prints 1000 bytes that are not UTF-8.
const WORKING_REX: &str = r#"#!/bin/sh
case "$*" in
  *"hosts list"*) cat "$FLEET_SHIM_HOSTS_LIST" ;;
  *"hosts check"*) cat "$FLEET_SHIM_HOSTS_CHECK" ;;
  *" new "*) echo "{\"session_id\":\"session:$$\",\"initial_windows\":[{\"block_ids\":[\"block:$$\"]}]}" ;;
  *" wait "*) sleep 1; echo '{"exit_code":0}' ;;
  *" capture "*) head -c 1000 /dev/zero | tr '\0' '\377' ;;
  *" kill "*) ;;
  *) exit 1 ;;
esac
"#;

/// Runs fleet over `n` hosts of `WORKING_REX` with a soft limit of `files` open files.
fn fleet_over_working_hosts(name: &str, n: usize, files: u64, args: &[&str]) -> (i32, String) {
    let dir = scratch(name);
    let rows: Vec<String> = (0..n)
        .map(|i| format!(r#"{{"label":"h{i}","status":"reachable"}}"#))
        .collect();
    std::fs::write(
        dir.join("hosts.json"),
        format!(r#"{{"hosts":[{}]}}"#, rows.join(",")),
    )
    .unwrap();
    let rex = dir.join("rex");
    std::fs::write(&rex, WORKING_REX).unwrap();
    std::fs::set_permissions(&rex, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fleet"));
    cmd.args(args)
        .stdin(Stdio::null())
        .env("FLEET_REX_BIN", &rex)
        .env("FLEET_SHIM_HOSTS_LIST", dir.join("hosts.json"))
        .env("FLEET_SHIM_HOSTS_CHECK", dir.join("hosts.json"))
        .env("REX_FLEET_DIR", dir.join("state"));
    // SAFETY: getrlimit and setrlimit are plain system calls on a local struct.
    unsafe {
        cmd.pre_exec(move || {
            let mut lim = std::mem::zeroed::<libc::rlimit>();
            libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim);
            lim.rlim_cur = files as libc::rlim_t;
            libc::setrlimit(libc::RLIMIT_NOFILE, &lim);
            Ok(())
        });
    }
    let o = cmd.output().unwrap();
    (
        o.status.code().unwrap(),
        String::from_utf8_lossy(&o.stdout).into_owned(),
    )
}

#[test]
fn a_low_open_file_limit_does_not_fail_hosts() {
    let args = [
        "run",
        "--yes",
        "--tail",
        "0",
        "--parallel",
        "60",
        "--",
        "true",
    ];
    let (code, out) = fleet_over_working_hosts("open-files", 60, 100, &args);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("ok 60  failed 0"), "{out}");
}

#[test]
fn output_that_is_not_utf8_stays_under_max_output() {
    let args = [
        "run",
        "--yes",
        "--tail",
        "0",
        "--max-output",
        "1KiB",
        "--",
        "true",
    ];
    let (code, out) = fleet_over_working_hosts("not-utf8", 1, 256, &args);
    assert_eq!(code, 0, "{out}");
    let run = std::fs::read_dir(scratch_dir("not-utf8").join("state/out"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    let saved = std::fs::metadata(run.path().join("h0.txt")).unwrap().len();
    assert!((1000..=1024).contains(&saved), "{saved} bytes");
    assert!(out.contains("(tail)"), "not flagged as truncated: {out}");
}

#[test]
fn check_rows_wrapped_like_list_rows_or_with_an_empty_label_still_identify_their_host() {
    let (code, out, err) = fleet_with_hosts(
        "check-shapes",
        r#"{"hosts":[{"label":"alpha"},{"label":"bravo"},{"label":"charlie"}]}"#,
        r#"[{"host":{"label":"alpha"},"status":"reachable"},
            {"label":"","host":"bravo","status":"reachable"},
            {"label":"charlie","status":{"code":"up"},"reachable":true}]"#,
        &["run", "--dry", "--", "uptime"],
    );
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.contains("hosts (3 selected, 2 will run)"), "{out}");
    assert!(out.contains("unreadable status"), "{out}");
}
