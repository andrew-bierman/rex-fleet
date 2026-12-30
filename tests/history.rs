//! CLI integration tests for `fleet status` and `fleet show` against recorded state dirs.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::Value;

const STUB: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/scripted-rex");

fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("history-cli-{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_fleet(state_dir: &Path, args: &[&str]) -> (i32, String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_fleet"))
        .args(args)
        .stdin(Stdio::null())
        .env("REX_FLEET_DIR", state_dir)
        .env("FLEET_REX_BIN", "/nonexistent/rex")
        .output()
        .unwrap();
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

fn write_day(state_dir: &Path, day: &str, lines: &[&str]) {
    let runs = state_dir.join("runs");
    fs::create_dir_all(&runs).unwrap();
    let mut body = lines.join("\n");
    body.push('\n');
    fs::write(runs.join(format!("{day}.jsonl")), body).unwrap();
}

#[test]
fn status_on_missing_state_dir_is_read_only_and_succeeds() {
    let dir = scratch("empty");
    let state = dir.join("missing-state");

    let (code, out, err) = run_fleet(&state, &["status"]);
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.contains("No recorded runs"), "{out}");
    assert!(!state.exists(), "status must not create state dir");

    let (code, out, err) = run_fleet(&state, &["status", "--json"]);
    assert_eq!(code, 0, "{out}{err}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["runs"].as_array().unwrap().len(), 0);
    assert!(!state.exists());
}

#[test]
fn status_lists_newest_runs_first_tolerating_broken_lines_and_incomplete_runs() {
    let dir = scratch("list");
    let state = dir.join("state");
    write_day(
        &state,
        "2026-12-27",
        &[
            r#"{"v":1,"kind":"run_start","ts":1735257600000,"run_id":"01RUN0001","user":"alice","host_machine":"ctl","cmd":["uptime"]}"#,
            r#"{"v":1,"kind":"host_event","ts":1735257600500,"run_id":"01RUN0001","host":"web-1","state":"ok","exit_code":0,"duration_ms":120,"killed":true}"#,
            r#"{"v":1,"kind":"run_finish","ts":1735257600600,"run_id":"01RUN0001","duration_ms":600,"counts":{"ok":1,"failed":0,"unreachable":0,"timeout":0,"skipped":0},"exit":0,"interrupted":false}"#,
        ],
    );
    write_day(
        &state,
        "2026-12-29",
        &[
            r#"{"broken":"truncated"#,
            r#"{"v":1,"kind":"run_start","ts":1735430400000,"run_id":"01RUN0002","user":"alice","host_machine":"ctl","cmd":["false"]}"#,
            r#"{"v":1,"kind":"host_event","ts":1735430400500,"run_id":"01RUN0002","host":"web-1","state":"failed","exit_code":1,"duration_ms":50,"killed":true}"#,
            r#"{"v":1,"kind":"run_finish","ts":1735430400600,"run_id":"01RUN0002","duration_ms":600,"counts":{"ok":0,"failed":1,"unreachable":0,"timeout":0,"skipped":0},"exit":1,"interrupted":false}"#,
            r#"{"v":1,"kind":"run_start","ts":1735434000000,"run_id":"01RUN0003","user":"alice","host_machine":"ctl","cmd":["sleep","60"]}"#,
            r#"{"v":1,"kind":"host_event","ts":1735434000500,"run_id":"01RUN0003","host":"web-1","state":"ok","exit_code":0,"duration_ms":40,"killed":true}"#,
        ],
    );

    let (code, out, err) = run_fleet(&state, &["status", "--limit", "2"]);
    assert_eq!(code, 0, "{out}{err}");
    let idx3 = out.find("01RUN0003").expect("newest run present");
    let idx2 = out.find("01RUN0002").expect("second run present");
    assert!(idx3 < idx2, "runs must be newest-first:\n{out}");
    assert!(!out.contains("01RUN0001"), "limit must cap output:\n{out}");
    assert!(out.contains("incomplete"), "{out}");
    assert!(out.contains("exit 1"), "{out}");

    let (code, out, err) = run_fleet(&state, &["status", "--json"]);
    assert_eq!(code, 0, "{out}{err}");
    let v: Value = serde_json::from_str(&out).unwrap();
    let runs = v["runs"].as_array().unwrap();
    assert_eq!(runs.len(), 3);
    assert_eq!(runs[0]["run_id"], "01RUN0003");
    assert_eq!(runs[0]["complete"], false);
    assert_eq!(runs[1]["run_id"], "01RUN0002");
    assert_eq!(runs[1]["exit"], 1);
    assert_eq!(runs[2]["run_id"], "01RUN0001");
    assert_eq!(runs[2]["exit"], 0);
}

#[test]
fn show_resolves_latest_exact_unique_prefix_and_reports_usage_errors() {
    let dir = scratch("lookup");
    let state = dir.join("state");
    write_day(
        &state,
        "2026-12-29",
        &[
            r#"{"v":1,"kind":"run_start","ts":1000,"run_id":"01JAA11111","cmd":["first"]}"#,
            r#"{"v":1,"kind":"run_start","ts":2000,"run_id":"01JAA22222","cmd":["second"]}"#,
            r#"{"v":1,"kind":"run_start","ts":3000,"run_id":"01JZZ99999","cmd":["third"]}"#,
        ],
    );

    let (code, out, err) = run_fleet(&state, &["show", "latest", "--json"]);
    assert_eq!(code, 0, "{out}{err}");
    assert_eq!(
        serde_json::from_str::<Value>(&out).unwrap()["run_id"],
        "01JZZ99999"
    );

    let (code, out, err) = run_fleet(&state, &["show", "01jaa1", "--json"]);
    assert_eq!(code, 0, "{out}{err}");
    assert_eq!(
        serde_json::from_str::<Value>(&out).unwrap()["run_id"],
        "01JAA11111"
    );

    let (code, _, err) = run_fleet(&state, &["show", "01jaa"]);
    assert_eq!(code, 64, "{err}");
    assert!(err.contains("ambiguous"), "{err}");

    let (code, _, err) = run_fleet(&state, &["show", "doesnotexist"]);
    assert_eq!(code, 64, "{err}");
    assert!(err.contains("no recorded run"), "{err}");
}

#[test]
fn show_supports_host_filter_tail_full_and_json_output() {
    let dir = scratch("show-output");
    let state = dir.join("state");
    fs::create_dir_all(state.join("out/01RUNSHOW")).unwrap();
    let thirty: String = (1..=30).map(|i| format!("line-{i}\n")).collect();
    fs::write(state.join("out/01RUNSHOW/web-1.txt"), &thirty).unwrap();
    fs::write(state.join("out/01RUNSHOW/web-2.txt"), "second host\n").unwrap();
    write_day(
        &state,
        "2026-12-29",
        &[
            r#"{"v":1,"kind":"run_start","ts":1735430400000,"run_id":"01RUNSHOW","user":"bob","host_machine":"box","cmd":["seq","1","30"]}"#,
            r#"{"v":1,"kind":"host_event","ts":1735430400500,"run_id":"01RUNSHOW","host":"web-1","state":"ok","exit_code":0,"duration_ms":100,"output_ref":"out/01RUNSHOW/web-1.txt","output_bytes":221,"killed":true}"#,
            r#"{"v":1,"kind":"host_event","ts":1735430400600,"run_id":"01RUNSHOW","host":"web-2","state":"ok","exit_code":0,"duration_ms":110,"output_ref":"out/01RUNSHOW/web-2.txt","output_bytes":12,"killed":true}"#,
            r#"{"v":1,"kind":"run_finish","ts":1735430400700,"run_id":"01RUNSHOW","duration_ms":700,"counts":{"ok":2,"failed":0,"unreachable":0,"timeout":0,"skipped":0},"exit":0,"interrupted":false}"#,
        ],
    );

    // Filter to web-1 (case-insensitive) with tail=3.
    let (code, out, err) = run_fleet(
        &state,
        &["show", "latest", "--host", "WEB-1", "--tail", "3"],
    );
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.contains("line-28") && out.contains("line-30"), "{out}");
    assert!(!out.contains("line-27\n"), "{out}");
    assert!(out.contains("27 earlier lines"), "{out}");
    assert!(!out.contains("second host"), "{out}");

    // Full output includes line-1.
    let (code, out, err) = run_fleet(&state, &["show", "latest", "--host", "web-1", "--full"]);
    assert_eq!(code, 0, "{out}{err}");
    assert!(
        out.contains("line-1\n") && out.contains("line-30\n"),
        "{out}"
    );
    assert!(!out.contains("earlier lines"), "{out}");

    // JSON output includes structured host output and omitted count.
    let (code, out, err) = run_fleet(
        &state,
        &["show", "latest", "--host", "web-1", "--tail", "2", "--json"],
    );
    assert_eq!(code, 0, "{out}{err}");
    let v: Value = serde_json::from_str(&out).unwrap();
    let hosts = v["hosts"].as_array().unwrap();
    assert_eq!(hosts.len(), 1);
    assert_eq!(hosts[0]["host"], "web-1");
    assert_eq!(hosts[0]["output_lines_omitted"], 28);
    assert_eq!(hosts[0]["output"], "line-29\nline-30\n");

    // Unknown host is exit 64.
    let (code, _, err) = run_fleet(&state, &["show", "latest", "--host", "db-9"]);
    assert_eq!(code, 64, "{err}");
    assert!(err.contains("db-9"), "{err}");
}

#[test]
fn show_sanitizes_hostile_output_and_blocks_path_traversal() {
    let dir = scratch("safety");
    let state = dir.join("state");
    fs::create_dir_all(state.join("out/01SAFE")).unwrap();
    let secret = dir.join("secret.txt");
    fs::write(&secret, "NEVER_LEAK_THIS_SECRET\n").unwrap();
    fs::write(
        state.join("out/01SAFE/web-1.txt"),
        "ok\n\x1b]0;pwn\x07\x1b[31mred\x1b[0m\x01\n",
    )
    .unwrap();
    std::os::unix::fs::symlink(&secret, state.join("out/01SAFE/symlink.txt")).unwrap();
    write_day(
        &state,
        "2026-12-29",
        &[
            r#"{"v":1,"kind":"run_start","ts":1000,"run_id":"01SAFE","cmd":["echo","hi"]}"#,
            r#"{"v":1,"kind":"host_event","ts":1100,"run_id":"01SAFE","host":"web-1","state":"ok","exit_code":0,"duration_ms":10,"output_ref":"out/01SAFE/web-1.txt","output_bytes":25,"killed":true}"#,
            r#"{"v":1,"kind":"host_event","ts":1200,"run_id":"01SAFE","host":"web-2","state":"ok","exit_code":0,"duration_ms":10,"output_ref":"../secret.txt","output_bytes":20,"killed":true}"#,
            r#"{"v":1,"kind":"host_event","ts":1300,"run_id":"01SAFE","host":"web-3","state":"ok","exit_code":0,"duration_ms":10,"output_ref":"out/01SAFE/symlink.txt","output_bytes":20,"killed":true}"#,
            r#"{"v":1,"kind":"run_finish","ts":1400,"run_id":"01SAFE","duration_ms":400,"counts":{"ok":3,"failed":0,"unreachable":0,"timeout":0,"skipped":0},"exit":0,"interrupted":false}"#,
        ],
    );

    let (code, out, err) = run_fleet(&state, &["show", "01SAFE"]);
    assert_eq!(code, 0, "{out}{err}");
    assert!(
        !out.contains('\x1b') && !out.contains('\x07') && !out.contains('\x01'),
        "{out:?}"
    );
    assert!(out.contains("red\\x01"), "{out}");
    assert!(!out.contains("NEVER_LEAK_THIS_SECRET"), "{out}");
    assert!(
        out.contains("WARNING: could not read captured output"),
        "{out}"
    );

    let (code, out, err) = run_fleet(&state, &["show", "01SAFE", "--json"]);
    assert_eq!(code, 0, "{out}{err}");
    assert!(!out.contains("NEVER_LEAK_THIS_SECRET"), "{out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert!(v["hosts"][1]["output"].is_null());
    assert!(v["hosts"][1]["output_error"].as_str().is_some());
    assert!(v["hosts"][2]["output"].is_null());
    assert!(v["hosts"][2]["output_error"].as_str().is_some());
}

#[test]
fn status_and_show_read_back_records_written_by_fleet_run() {
    let dir = scratch("roundtrip");
    let state = dir.join("state");
    fs::write(
        dir.join("list.json"),
        r#"{"hosts":[{"label":"alpha"},{"label":"bravo"}]}"#,
    )
    .unwrap();
    fs::write(
        dir.join("check.json"),
        r#"{"hosts":[{"label":"alpha","status":"reachable"},{"label":"bravo","status":"reachable"}]}"#,
    )
    .unwrap();

    let o = Command::new(env!("CARGO_BIN_EXE_fleet"))
        .args(["run", "--yes", "--", "uptime"])
        .stdin(Stdio::null())
        .env("FLEET_REX_BIN", STUB)
        .env("FLEET_SHIM_DIR", &dir)
        .env("REX_FLEET_DIR", &state)
        .env("HOME", &dir)
        .env_remove("FLEET_SESSION_LABEL")
        .output()
        .unwrap();
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );

    let (code, status_json, err) = run_fleet(&state, &["status", "--json"]);
    assert_eq!(code, 0, "{status_json}{err}");
    let status: Value = serde_json::from_str(&status_json).unwrap();
    assert_eq!(status["runs"].as_array().unwrap().len(), 1);
    let run_id = status["runs"][0]["run_id"].as_str().unwrap();
    assert_eq!(status["runs"][0]["counts"]["ok"], 2);
    assert_eq!(status["runs"][0]["exit"], 0);

    let (code, show_out, err) = run_fleet(&state, &["show", &run_id[..8], "--full"]);
    assert_eq!(code, 0, "{show_out}{err}");
    assert!(show_out.contains(run_id), "{show_out}");
    assert!(
        show_out.contains("alpha") && show_out.contains("bravo"),
        "{show_out}"
    );
    assert!(show_out.contains("ok\n"), "{show_out}");
}
