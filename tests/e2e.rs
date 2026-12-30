//! End-to-end: the real `fleet` binary, the real `rex` CLI, throwaway local Rex servers.
//! Only the host list and the reachability check come from fixtures (the shim), because
//! the test machine has no remote hosts. Anything over Tailscale is not covered here.

mod common;

use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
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

/// The configured labels the alias variants are written against: the third one is
/// mixed case on purpose, so a relabeled or lowercased row cannot pass.
const VARIANT_HOSTS: [&str; 5] = ["alpha", "bravo", "Charlie", "delta", "echo"];

fn fixture_path(file: &str) -> String {
    format!(
        "{}{file}",
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/")
    )
}

/// Serve a committed `tests/fixtures/` check fixture through the shim, byte-for-byte.
fn check_fixture(lab: &Lab, file: &str) {
    let raw = std::fs::read_to_string(fixture_path(file)).unwrap();
    lab.write_check(&raw);
}

fn lab_with_check(labels: &[&str], file: &str) -> Lab {
    let lab = lab_with_hosts(labels);
    check_fixture(&lab, file);
    lab
}

/// The committed fixture minus every line carrying `label`'s identity value, so a
/// test can drop one host's check row without editing the committed bytes.
fn fixture_without_host(file: &str, label: &str) -> String {
    let needle = format!("\"{label}\"");
    std::fs::read_to_string(fixture_path(file))
        .unwrap()
        .lines()
        .filter(|l| !l.contains(&needle))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The rendered summary table's data rows as (HOST, STATE, NOTE) triples, in order.
///
/// The table's outer borders are `│` but its internal column separators render as
/// `┆` (comfy-table's UTF8_FULL_CONDENSED preset), so both must be treated as
/// cell delimiters: `│ alpha ┆ ok ┆ … │` splits into 8 cells, HOST at [1],
/// STATE at [2], NOTE at [6].
fn summary_rows(stdout: &str) -> Vec<(String, String, String)> {
    stdout
        .lines()
        .filter(|l| l.trim_start().starts_with('│'))
        .skip(1) // the header row
        .map(|l| {
            let cells: Vec<&str> = l.split(['│', '┆']).collect();
            assert_eq!(cells.len(), 8, "summary row does not have six columns: {l}");
            (
                cells[1].trim().to_string(),
                cells[2].trim().to_string(),
                cells[6].trim().to_string(),
            )
        })
        .collect()
}

/// REQ-002, REQ-003: for every alias spelling, every selected host appears exactly
/// once, in listed order, under its configured label byte-for-byte including case;
/// `unreachable` lands only on the offline configured hosts, with Rex's reason in
/// NOTE; and a reachable host is never marked unreachable or not-checked because its
/// row spells identity with `host` or `name`.
#[test]
fn alias_spelled_check_rows_keep_every_configured_label_and_its_state() {
    need_rex!();
    for file in ["hosts_check_alias_host.json", "hosts_check_alias_name.json"] {
        let lab = lab_with_check(&VARIANT_HOSTS, file);
        let out = lab.run(&["--yes", "--", "echo", "hi"]);
        assert_eq!(out.code, 2, "{file}: {}\n{}", out.stdout, out.stderr);

        let want: [(&str, &str, &str); 5] = [
            ("alpha", "ok", ""),
            (
                "bravo",
                "unreachable",
                "not reachable from here: no route to host",
            ),
            (
                "Charlie",
                "unreachable",
                "down: connection answered, not a Rex server",
            ),
            ("delta", "unreachable", "sleeping"),
            ("echo", "unreachable", "unknown status"),
        ];
        let rows = summary_rows(&out.stdout);
        assert_eq!(
            rows.len(),
            want.len(),
            "{file}: every selected host exactly once: {}",
            out.stdout
        );
        for ((host, state, note), (want_host, want_state, want_note)) in
            rows.iter().zip(want.iter())
        {
            assert_eq!(host, want_host, "{file}: label/order: {}", out.stdout);
            assert_eq!(state, want_state, "{file}: {host}");
            assert_eq!(note, want_note, "{file}: {host}: Rex's reason in NOTE");
        }
        assert!(
            !rows.iter().any(|(h, _, _)| h == "charlie"),
            "{file}: no row is lowercased: {}",
            out.stdout
        );

        // Records agree with the table, one event per configured label.
        let events = lab.events();
        assert_eq!(events.len(), 5, "{file}");
        for (want_host, want_state, _) in want.iter() {
            let e = lab.event(want_host);
            assert_eq!(e["host"], *want_host, "{file}: configured label in records");
            assert_eq!(e["state"], *want_state, "{file}: {want_host}");
        }
        let a = lab.event("alpha");
        assert!(
            a["error_kind"].is_null() && a["session"].as_str().unwrap().starts_with("session:"),
            "{file}: the reachable host ran, spelled {file} or not: {a}"
        );
        assert!(lab.output_of(&a).contains("hi"));
        for h in ["bravo", "Charlie", "delta", "echo"] {
            let e = lab.event(h);
            assert_eq!(e["error_kind"], "unreachable", "{file}: {h}");
            assert!(
                e["session"].is_null() && e["output_ref"].is_null(),
                "{file}: {h}"
            );
            assert!(
                lab.calls_to(h).is_empty(),
                "{file}: {h} must get no rex call at all: {:?}",
                lab.calls_to(h)
            );
        }
        assert!(
            lab.calls()
                .iter()
                .all(|c| c.host.is_empty() || c.host == "alpha"),
            "{file}: only the reachable host is called: {:?}",
            lab.calls()
                .iter()
                .map(|c| (c.host.as_str(), c.sub.as_str()))
                .collect::<Vec<_>>()
        );
        assert_eq!(lab.finish()["counts"]["unreachable"], 4, "{file}");
        assert!(lab.servers[0].sessions().is_empty(), "{file}");
    }
}

/// REQ-002: removing an offline host from the listing and the check leaves every
/// other row's label, order, state, and note unchanged; adding it back is the same run.
#[test]
fn removing_an_offline_host_leaves_every_other_row_unchanged() {
    need_rex!();
    let file = "hosts_check_alias_host.json";
    let full = lab_with_check(&VARIANT_HOSTS, file);
    let out_full = full.run(&["--yes", "--", "echo", "hi"]);
    assert_eq!(out_full.code, 2, "{}\n{}", out_full.stdout, out_full.stderr);
    let rows_full = summary_rows(&out_full.stdout);
    assert_eq!(rows_full.len(), 5, "{}", out_full.stdout);

    let without = lab_with_check(&["alpha", "bravo", "Charlie", "echo"], file);
    without.write_check(&fixture_without_host(file, "delta"));
    let out_without = without.run(&["--yes", "--", "echo", "hi"]);
    assert_eq!(
        out_without.code, 2,
        "{}\n{}",
        out_without.stdout, out_without.stderr
    );
    let rows_without = summary_rows(&out_without.stdout);
    assert_eq!(
        rows_without.len(),
        4,
        "delta is gone: {}",
        out_without.stdout
    );
    assert!(
        !rows_without.iter().any(|(h, _, _)| h.contains("delta")),
        "{}",
        out_without.stdout
    );
    // delta's absence must not disturb any other row: rows_full minus delta's own
    // row equals rows_without exactly — same labels, same order, same states/notes.
    let without_delta: Vec<(String, String, String)> = rows_full
        .iter()
        .filter(|(h, _, _)| h != "delta")
        .cloned()
        .collect();
    assert_eq!(
        rows_without, without_delta,
        "removing delta changed some other row's label, order, state, or note: {}\n---\n{}",
        out_full.stdout, out_without.stdout
    );
    assert_eq!(
        without.finish()["counts"],
        serde_json::json!({"ok": 1, "failed": 0, "unreachable": 3, "timeout": 0, "skipped": 0})
    );
}

/// REQ-003: a selected host that the check output omits entirely keeps the existing
/// not-checked wording, and the run still exits 2 because a selected host did not run.
#[test]
fn a_host_missing_from_check_output_stays_not_checked_and_exits_2() {
    need_rex!();
    let lab = lab_with_check(&VARIANT_HOSTS, "hosts_check_missing_host.json");
    let out = lab.run(&["--yes", "--", "echo", "hi"]);
    assert_eq!(out.code, 2, "{}\n{}", out.stdout, out.stderr);
    let d = lab.event("delta");
    assert_eq!(d["state"], "unreachable");
    assert_eq!(d["error_kind"], "not_checked");
    assert_eq!(d["error"], "rex hosts check did not report this host");
    // The other rows keep the mixed fixture's attribution.
    assert_eq!(lab.event("alpha")["state"], "ok");
    for h in ["bravo", "Charlie", "echo"] {
        assert_eq!(lab.event(h)["state"], "unreachable", "{h}");
    }
    let rows = summary_rows(&out.stdout);
    assert_eq!(rows.len(), 5, "{}", out.stdout);
    assert!(
        rows.iter()
            .any(|(h, _, n)| h == "delta" && n == "rex hosts check did not report this host"),
        "{}",
        out.stdout
    );
    assert_eq!(lab.finish()["counts"]["unreachable"], 4);
    assert_eq!(lab.finish()["exit"], 2);
}

/// REQ-003: a check row whose identity value matches no configured label attributes
/// nothing: the alias-shaped reachable row (`charlie.example.ts.net`) grants no
/// session and changes no host's state (Charlie stays down, alpha stays ok), while
/// the offline host beside it still reports Rex's own reason in NOTE.
#[test]
fn an_alias_valued_check_row_attributes_nothing_to_any_host() {
    need_rex!();
    let lab = lab_with_check(&VARIANT_HOSTS, "hosts_check_alias_mixed.json");
    let out = lab.run(&["--yes", "--", "echo", "hi"]);
    assert_eq!(out.code, 2, "{}\n{}", out.stdout, out.stderr);

    // The summary lists exactly the five configured hosts, in order; the extra
    // alias row contributes no row of its own.
    let rows = summary_rows(&out.stdout);
    let want: [(&str, &str, &str); 5] = [
        ("alpha", "ok", ""),
        (
            "bravo",
            "unreachable",
            "not reachable from here: no route to host",
        ),
        (
            "Charlie",
            "unreachable",
            "down: connection answered, not a Rex server",
        ),
        ("delta", "unreachable", "sleeping"),
        ("echo", "unreachable", "unknown status"),
    ];
    assert_eq!(rows.len(), want.len(), "{}", out.stdout);
    for ((host, state, note), (want_host, want_state, want_note)) in rows.iter().zip(want.iter()) {
        assert_eq!(host, want_host, "{want_host}: label/order: {}", out.stdout);
        assert_eq!(state, want_state, "{want_host}");
        assert_eq!(note, want_note, "{want_host}: {}", out.stdout);
    }
    assert!(
        !rows.iter().any(|(h, _, _)| h.contains("charlie")),
        "the alias-valued row must not become a row of its own: {}",
        out.stdout
    );
    assert!(
        !out.stdout.contains("charlie.example.ts.net"),
        "the alias row's identity surfaces nowhere: {}",
        out.stdout
    );

    // Records agree with the table: the alias row attributed nothing — no host
    // gained or changed state (the `reachable` alias row did not flip Charlie to
    // ok, and alpha is still ok) — and bravo reports Rex's own reason.
    let events = lab.events();
    assert_eq!(events.len(), 5, "{}", out.stdout);
    let a = lab.event("alpha");
    assert_eq!(a["state"], "ok", "{a}");
    let c = lab.event("Charlie");
    assert_eq!(
        (c["state"].as_str(), c["error_kind"].as_str()),
        (Some("unreachable"), Some("unreachable")),
        "{c}"
    );
    assert_eq!(
        c["error"], "down: connection answered, not a Rex server",
        "{c}"
    );
    let b = lab.event("bravo");
    assert_eq!(b["state"], "unreachable", "{b}");
    assert_eq!(b["error_kind"], "unreachable", "{b}");
    assert_eq!(
        b["error"], "not reachable from here: no route to host",
        "{b}"
    );
    assert!(
        lab.calls_to("bravo").is_empty(),
        "{:?}",
        lab.calls_to("bravo")
    );
    assert!(
        lab.calls()
            .iter()
            .all(|c| c.host.is_empty() || c.host == "alpha"),
        "only the reachable configured host is called: {:?}",
        lab.calls()
            .iter()
            .map(|c| (c.host.as_str(), c.sub.as_str()))
            .collect::<Vec<_>>()
    );
    assert_eq!(lab.finish()["counts"]["unreachable"], 4);
    assert_eq!(lab.finish()["exit"], 2);
}

#[test]
fn a_slow_hosts_check_is_not_waited_on_per_host_and_garbage_fails_closed() {
    need_rex!();
    let lab = lab_with_hosts(&["alpha", "bravo"]);
    lab.write_check("this is not json");
    let started = std::time::Instant::now();
    let mut cmd = lab.command(&["--yes", "--", "echo", "hi"]);
    let out = cmd.env("FLEET_SHIM_CHECK_DELAY", "2").output().unwrap();
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "one check, not one per host"
    );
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
    assert_eq!(lab.events().len(), 2);
    assert!(lab.servers[0].wait_sessions(0, Duration::from_secs(5)));
}

/// With one server permit both hosts race for it, so which one wins is not asserted:
/// exactly one is ok and the other is the cap error.
fn ok_and_cap(lab: &Lab) -> (Value, Value) {
    let (a, b) = (lab.event("alpha"), lab.event("bravo"));
    match (a["state"].as_str(), b["state"].as_str()) {
        (Some("ok"), Some("failed")) => (a, b),
        (Some("failed"), Some("ok")) => (b, a),
        other => panic!("expected one ok and one cap, got {other:?}: {a} {b}"),
    }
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
    let (a, b) = ok_and_cap(&lab);
    assert_eq!(a["state"], "ok");
    assert_eq!(a["killed"], false, "--keep-panes keeps finished sessions");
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
    let (_, b) = ok_and_cap(&lab);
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
fn a_secret_looking_command_is_refused_unless_allowed_and_then_redacted_in_records() {
    need_rex!();
    let lab = lab_with_hosts(&["alpha"]);
    let dry = lab.run(&["--dry", "--", "deploy", "TOKEN=abc123"]);
    assert_eq!(dry.code, 0);
    assert!(
        dry.stdout.contains("WARNING") && dry.stdout.contains("secret"),
        "{}",
        dry.stdout
    );
    // --yes alone is not enough.
    let refused = lab.run(&["--yes", "--", "echo", "TOKEN=supersecret123"]);
    assert_eq!(refused.code, 64, "{}", refused.stderr);
    assert!(refused.stderr.contains("--allow-secret-args"));
    assert!(
        lab.calls().iter().all(|c| c.sub != "new"),
        "nothing may run"
    );
    assert!(lab.records().is_empty());

    let allowed = lab.run(&[
        "--yes",
        "--allow-secret-args",
        "--",
        "echo",
        "TOKEN=supersecret123",
    ]);
    assert_eq!(allowed.code, 0, "{}", allowed.stderr);
    assert_eq!(lab.event("alpha")["state"], "ok");
    let mut raw = String::new();
    for f in std::fs::read_dir(lab.state_dir().join("runs")).unwrap() {
        raw.push_str(&std::fs::read_to_string(f.unwrap().path()).unwrap());
    }
    assert!(
        !raw.contains("supersecret123"),
        "secret leaked into records: {raw}"
    );
    assert_eq!(
        lab.records()[0]["cmd"],
        serde_json::json!(["echo", "<redacted>"])
    );
}

#[test]
fn an_unsafe_host_label_is_skipped_not_passed_on_and_fails_the_exit_code() {
    need_rex!();
    let lab = lab_with_hosts(&["alpha"]);
    lab.write_hosts(&["alpha", "bad label;rm"]);
    lab.write_check(r#"{"hosts":[{"label":"alpha","status":"reachable"},{"label":"bad label;rm","status":"reachable"}]}"#);
    let out = lab.run(&["--yes", "--", "echo", "hi"]);
    assert_eq!(
        out.code, 2,
        "a skipped host is not success: {}\n{}",
        out.stdout, out.stderr
    );
    assert_eq!(lab.event("alpha")["state"], "ok");
    let skipped = lab.event("bad_label_rm (invalid label #2)");
    assert_eq!(
        (skipped["state"].as_str(), skipped["error_kind"].as_str()),
        (Some("skipped"), Some("invalid_label"))
    );
    assert!(lab.calls().iter().all(|c| !c.host.contains("bad")));
}

#[test]
fn a_sanitised_label_that_collides_with_a_real_host_does_not_hide_it() {
    need_rex!();
    let lab = lab_with_hosts(&["alpha", "bad_label_rm"]);
    lab.write_hosts(&["alpha", "bad label;rm", "bad_label_rm"]);
    lab.write_check(r#"{"hosts":[{"label":"alpha","status":"reachable"},{"label":"bad_label_rm","status":"reachable"}]}"#);
    let out = lab.run(&["--yes", "--", "echo", "hi"]);
    assert_eq!(out.code, 2, "{}\n{}", out.stdout, out.stderr);
    let finish = lab.finish();
    assert_eq!(finish["counts"]["ok"], 2);
    assert_eq!(finish["counts"]["skipped"], 1);
    let hosts: Vec<String> = lab
        .events()
        .iter()
        .map(|e| e["host"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(hosts.len(), 3, "{hosts:?}");
    assert_eq!(lab.event("bad_label_rm")["state"], "ok");
    assert!(out.stdout.contains("skipped 1"), "{}", out.stdout);
}

#[test]
fn hosts_whose_labels_differ_only_by_case_are_not_merged() {
    need_rex!();
    let lab = lab_with_hosts(&["alpha"]);
    lab.write_hosts(&["alpha", "ALPHA"]);
    lab.write_check(r#"{"hosts":[{"label":"alpha","status":"reachable"}]}"#);
    let out = lab.run(&["--yes", "--", "echo", "hi"]);
    assert_eq!(out.code, 2, "{}\n{}", out.stdout, out.stderr);
    let e = lab.event("ALPHA (duplicate #2)");
    assert_eq!(
        (e["state"].as_str(), e["error_kind"].as_str()),
        (Some("skipped"), Some("duplicate_label"))
    );
    assert_eq!(lab.event("alpha")["state"], "ok");
    assert_eq!(lab.events().len(), 2);
}

/// REQ-004: a case-insensitive glob keeps the configured labels everywhere — the run
/// record, the ledger rows, the captured output files, and the per-host session calls.
#[test]
fn a_case_insensitive_glob_records_the_configured_labels_end_to_end() {
    need_rex!();
    let lab = lab_with_hosts(&["web-1", "WEB-2"]);
    let out = lab.run(&["--yes", "--hosts", "web-*", "--", "echo", "hello-fleet"]);
    assert_eq!(out.code, 0, "{}\n{}", out.stdout, out.stderr);

    // The run record keeps the configured labels, in the order the listing had them:
    // never the glob, never a lowercased form.
    let records = lab.records();
    assert_eq!(records[0]["kind"], "run_start");
    assert_eq!(
        records[0]["hosts_selected"],
        serde_json::json!(["web-1", "WEB-2"])
    );

    // Ledger rows attribute the states to the right configured labels, byte for byte,
    // and each captured output file is named after its own host.
    assert_eq!(lab.events().len(), 2);
    let run_id = records[0]["run_id"].as_str().unwrap();
    for h in ["web-1", "WEB-2"] {
        let e = lab.event(h);
        assert_eq!(e["state"], "ok", "{e}");
        assert_eq!(e["output_ref"], format!("out/{run_id}/{h}.txt"), "{e}");
        assert!(
            lab.output_of(&e).contains("hello-fleet"),
            "{}",
            lab.output_of(&e)
        );
    }

    // Each host's session was created under its exact configured spelling with the run's
    // session label; no lowercased host was ever addressed.
    let calls = lab.calls();
    let news: Vec<_> = calls.iter().filter(|c| c.sub == "new").collect();
    assert_eq!(news.len(), 2, "{calls:?}");
    for c in &news {
        assert!(c.host == "web-1" || c.host == "WEB-2", "{calls:?}");
        assert!(c.args.contains("fleet-test"), "{calls:?}");
    }
    assert!(
        calls.iter().all(|c| c.host != "web-2"),
        "a lowercased host spelling was addressed: {calls:?}"
    );

    let finish = lab.finish();
    assert_eq!(finish["counts"]["ok"], 2);
    assert_eq!(finish["exit"], 0);
    assert!(lab.servers[0].sessions().is_empty(), "leaked sessions");
}

/// REQ-004: duplicate and invalid labels keep their `duplicate #N` / `invalid label #N`
/// stand-ins in the record — position and all — without altering the real hosts' rows,
/// files, or rex calls.
#[test]
fn stand_ins_carry_position_in_records_without_touching_other_hosts() {
    need_rex!();
    let lab = lab_with_hosts(&["web-1", "web-2"]);
    lab.write_hosts(&["web-1", "WEB-1", "bad label;rm", "web-2"]);
    lab.write_check(
        r#"{"hosts":[{"label":"web-1","status":"reachable"},{"label":"web-2","status":"reachable"}]}"#,
    );
    let out = lab.run(&["--yes", "--", "echo", "hi"]);
    assert_eq!(
        out.code, 2,
        "a skipped host is not success: {}\n{}",
        out.stdout, out.stderr
    );

    // hosts_selected keeps the listed order; the stand-ins carry the position and the
    // real labels are not rewritten.
    let records = lab.records();
    assert_eq!(records[0]["kind"], "run_start");
    assert_eq!(
        records[0]["hosts_selected"],
        serde_json::json!([
            "web-1",
            "WEB-1 (duplicate #2)",
            "bad_label_rm (invalid label #3)",
            "web-2"
        ])
    );

    // Ledger rows attribute the right states to the right rows.
    assert_eq!(lab.events().len(), 4);
    for h in ["web-1", "web-2"] {
        let e = lab.event(h);
        assert_eq!(e["state"], "ok", "{e}");
    }
    let dup = lab.event("WEB-1 (duplicate #2)");
    assert_eq!(
        (dup["state"].as_str(), dup["error_kind"].as_str()),
        (Some("skipped"), Some("duplicate_label"))
    );
    let bad = lab.event("bad_label_rm (invalid label #3)");
    assert_eq!(
        (bad["state"].as_str(), bad["error_kind"].as_str()),
        (Some("skipped"), Some("invalid_label"))
    );
    for skipped in [&dup, &bad] {
        assert!(
            skipped["session"].is_null() && skipped["output_ref"].is_null(),
            "{skipped}"
        );
    }

    // Only the hosts that ran have captured output files, named by their configured label.
    let run_id = records[0]["run_id"].as_str().unwrap();
    let mut files: Vec<String> = std::fs::read_dir(lab.state_dir().join("out").join(run_id))
        .unwrap()
        .map(|f| f.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    files.sort();
    assert_eq!(files, ["web-1.txt", "web-2.txt"]);

    // A skipped label never reaches rex.
    assert!(
        lab.calls()
            .iter()
            .all(|c| c.host != "WEB-1" && c.host != "bad label;rm"),
        "{:?}",
        lab.calls()
    );

    assert_eq!(lab.finish()["counts"]["skipped"], 2);
    assert!(lab.servers[0].sessions().is_empty(), "leaked sessions");
}

fn count_calls(lab: &Lab, host: &str, sub: &str) -> usize {
    lab.calls_to(host).iter().filter(|s| *s == sub).count()
}

fn event_sessions_on_server(lab: &Lab) -> Vec<String> {
    lab.servers[0].sessions()
}

#[test]
fn a_new_that_hangs_after_creating_the_session_is_recovered_by_label() {
    need_rex!();
    let lab = lab_with_hosts(&["alpha"]);
    let mut cmd = lab.command(&["--yes", "--call-timeout", "1s", "--", "sleep", "300"]);
    cmd.env_remove("FLEET_SESSION_LABEL")
        .env("FLEET_SHIM_NEW_HANG", "30");
    let o = cmd.output().unwrap();
    let stdout = String::from_utf8_lossy(&o.stdout);
    assert_eq!(o.status.code(), Some(1), "{stdout}");
    let e = lab.event("alpha");
    assert_eq!(e["error_kind"], "transport");
    assert_eq!(e["orphans_killed"].as_array().unwrap().len(), 1, "{e}");
    assert!(e["orphan_warning"].is_null());
    assert!(stdout.contains("never told about"), "{stdout}");
    assert!(
        event_sessions_on_server(&lab).is_empty(),
        "orphan session leaked"
    );
}

#[test]
fn a_new_that_rex_times_out_is_looked_for_after_a_moment() {
    need_rex!();
    let lab = lab_with_hosts(&["alpha"]);
    let mut cmd = lab.command(&["--yes", "--", "sleep", "300"]);
    cmd.env_remove("FLEET_SESSION_LABEL")
        .env("FLEET_SHIM_NEW_TIMEOUT", "late");
    let o = cmd.output().unwrap();
    assert_eq!(o.status.code(), Some(1));
    let e = lab.event("alpha");
    assert_eq!(e["orphans_killed"].as_array().unwrap().len(), 1, "{e}");
    assert!(e["orphan_warning"].is_null(), "{e}");
    assert!(event_sessions_on_server(&lab).is_empty(), "session leaked");
}

#[test]
fn a_new_that_timed_out_with_no_session_yet_is_not_called_clean() {
    need_rex!();
    let lab = lab_with_hosts(&["alpha"]);
    let mut cmd = lab.command(&["--yes", "--", "sleep", "300"]);
    cmd.env_remove("FLEET_SESSION_LABEL")
        .env("FLEET_SHIM_NEW_TIMEOUT", "never");
    let o = cmd.output().unwrap();
    let stdout = String::from_utf8_lossy(&o.stdout);
    assert_eq!(o.status.code(), Some(1));
    let e = lab.event("alpha");
    let warning = e["orphan_warning"].as_str().unwrap_or_default();
    assert!(warning.contains("may still appear"), "{e}");
    assert!(stdout.contains("WARNING: alpha"), "{stdout}");
}

#[test]
fn a_new_with_unparsable_json_is_recovered_by_label() {
    need_rex!();
    let lab = lab_with_hosts(&["alpha"]);
    let mut cmd = lab.command(&["--yes", "--", "sleep", "300"]);
    cmd.env_remove("FLEET_SESSION_LABEL")
        .env("FLEET_SHIM_NEW_TRUNCATE", "1");
    let o = cmd.output().unwrap();
    assert_eq!(o.status.code(), Some(1));
    let e = lab.event("alpha");
    assert_eq!(e["error_kind"], "protocol");
    assert_eq!(e["orphans_killed"].as_array().unwrap().len(), 1, "{e}");
    assert!(event_sessions_on_server(&lab).is_empty());
}

#[test]
fn hostile_ids_from_a_host_are_a_protocol_error_and_never_reach_argv() {
    need_rex!();
    let lab = lab_with_hosts(&["alpha"]);
    let mut cmd = lab.command(&["--yes", "--", "sleep", "300"]);
    cmd.env_remove("FLEET_SESSION_LABEL")
        .env("FLEET_SHIM_NEW_HOSTILE_IDS", "1");
    let o = cmd.output().unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(lab.event("alpha")["error_kind"], "protocol");
    assert!(
        lab.calls()
            .iter()
            .all(|c| !c.args.contains("--version") && !c.args.contains("--help")),
        "ids reached argv"
    );
    assert!(event_sessions_on_server(&lab).is_empty(), "session leaked");
}

#[test]
fn when_orphans_cannot_be_listed_the_summary_says_what_to_run_by_hand() {
    need_rex!();
    let lab = lab_with_hosts(&["alpha"]);
    let mut cmd = lab.command(&["--yes", "--", "sleep", "300"]);
    cmd.env_remove("FLEET_SESSION_LABEL")
        .env("FLEET_SHIM_NEW_TRUNCATE", "1")
        .env("FLEET_SHIM_LS_FAIL", "1");
    let o = cmd.output().unwrap();
    let stdout = String::from_utf8_lossy(&o.stdout);
    assert_eq!(o.status.code(), Some(1));
    assert!(stdout.contains("WARNING: alpha"), "{stdout}");
    assert!(
        stdout.contains("rex -S alpha ls") && stdout.contains("session labelled fleet-"),
        "{stdout}"
    );
    assert!(lab.event("alpha")["orphan_warning"].is_string());
    // Clean the leftover so the test leaves nothing behind.
    for s in lab.servers[0].sessions() {
        lab.servers[0].rex(&["kill", &s]);
    }
}

#[test]
fn a_failed_new_never_kills_someone_elses_session_with_the_same_label() {
    need_rex!();
    // The server is full, and its one session carries the label fleet was told to use.
    let mut lab = Lab::new();
    let s = lab.add_server(Some(1), None);
    lab.host("alpha", s);
    let theirs = lab.servers[0].rex(&["new", LABEL, "--", "sleep", "300"]);
    assert!(theirs.status.success());
    let before = lab.servers[0].sessions();
    let out = lab.run(&["--yes", "--", "echo", "hi"]);
    assert_eq!(out.code, 1, "{}", out.stderr);
    let e = lab.event("alpha");
    assert_eq!(e["error_kind"], "cap", "{e}");
    assert_eq!(
        lab.servers[0].sessions(),
        before,
        "killed a session it did not create"
    );

    // Same label, but the create may have worked: say so and leave both sessions alone.
    let mut lab = Lab::new();
    let s = lab.add_server(None, None);
    lab.host("alpha", s);
    assert!(
        lab.servers[0]
            .rex(&["new", LABEL, "--", "sleep", "300"])
            .status
            .success()
    );
    let mut cmd = lab.command(&["--yes", "--", "sleep", "300"]);
    let o = cmd.env("FLEET_SHIM_NEW_TRUNCATE", "1").output().unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(lab.servers[0].sessions().len(), 2);
    let e = lab.event("alpha");
    let warning = e["orphan_warning"].as_str().unwrap();
    assert!(warning.contains("FLEET_SESSION_LABEL is set"), "{warning}");
}

#[test]
fn a_non_utf8_environment_variable_does_not_crash_fleet() {
    need_rex!();
    use std::os::unix::ffi::OsStrExt;
    let lab = lab_with_hosts(&["alpha"]);
    let mut cmd = lab.command(&["--yes", "--", "echo", "hi"]);
    let o = cmd
        .env("JUNK", std::ffi::OsStr::from_bytes(b"\xff"))
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(0), "{o:?}");
}

#[test]
fn a_session_killed_only_by_the_final_cleanup_is_reported_as_killed() {
    need_rex!();
    let lab = lab_with_hosts(&["alpha"]);
    let mut cmd = lab.command(&["--yes", "--", "echo", "hi"]);
    let o = cmd.env("FLEET_SHIM_KILL_FAIL_TIMES", "2").output().unwrap();
    let stdout = String::from_utf8_lossy(&o.stdout);
    assert_eq!(o.status.code(), Some(0), "{stdout}");
    let e = lab.event("alpha");
    assert_eq!(
        (&e["killed"], e["kill_error"].is_null()),
        (&Value::Bool(true), true),
        "{e}"
    );
    assert!(!stdout.contains("left running"), "{stdout}");
    assert!(lab.servers[0].sessions().is_empty());
}

#[test]
fn an_interrupted_host_records_why_its_kill_failed() {
    need_rex!();
    let lab = lab_with_hosts(&["alpha"]);
    let mut child = lab
        .command(&["--yes", "--timeout", "120s", "--", "sleep", "300"])
        .env("FLEET_SHIM_KILL_FAIL_TIMES", "99")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    assert!(lab.servers[0].wait_sessions(1, Duration::from_secs(20)));
    unsafe { libc::kill(child.id() as i32, libc::SIGINT) };
    assert_eq!(wait_exit(&mut child, Duration::from_secs(30)), Some(130));
    let e = lab.event("alpha");
    assert_eq!(e["killed"], false, "{e}");
    assert_eq!(e["kill_error"], "shim: kill failed", "{e}");
}

#[test]
fn a_second_signal_during_new_names_the_session_it_may_leave() {
    need_rex!();
    let lab = lab_with_hosts(&["alpha"]);
    let mut child = lab
        .command(&["--yes", "--call-timeout", "60s", "--", "sleep", "300"])
        .env("FLEET_SHIM_NEW_HANG", "30")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    assert!(lab.servers[0].wait_sessions(1, Duration::from_secs(20)));
    unsafe { libc::kill(child.id() as i32, libc::SIGINT) };
    std::thread::sleep(Duration::from_millis(300));
    unsafe { libc::kill(child.id() as i32, libc::SIGINT) };
    assert_eq!(wait_exit(&mut child, Duration::from_secs(10)), Some(130));
    let mut stderr = String::new();
    std::io::Read::read_to_string(&mut child.stderr.take().unwrap(), &mut stderr).unwrap();
    assert!(
        stderr.contains("session labelled fleet-test may exist on alpha"),
        "{stderr}"
    );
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

#[test]
fn keep_panes_still_kills_a_command_whose_wait_failed() {
    need_rex!();
    let lab = lab_with_hosts(&["alpha"]);
    let mut cmd = lab.command(&["--yes", "--keep-panes", "--", "sleep", "300"]);
    cmd.env("FLEET_SHIM_WAIT_FAIL", "1");
    let o = cmd.output().unwrap();
    let stdout = String::from_utf8_lossy(&o.stdout);
    assert_eq!(o.status.code(), Some(1), "{stdout}");
    let e = lab.event("alpha");
    assert_eq!(
        (e["state"].as_str(), e["error_kind"].as_str()),
        (Some("failed"), Some("transport")),
        "{e}"
    );
    assert_eq!(e["killed"], true, "{e}");
    assert!(
        lab.servers[0].wait_sessions(0, Duration::from_secs(5)),
        "the still-running command was kept: {:?}",
        lab.servers[0].sessions()
    );
    assert!(!stdout.contains("left running"), "{stdout}");
    assert_eq!(
        count_calls(&lab, "alpha", "wait"),
        1 + rex_fleet::rex::MAX_REATTACH as usize,
        "re-attaching must be bounded: {:?}",
        lab.calls()
    );
}

#[test]
fn a_connection_dropped_while_waiting_is_attached_again() {
    need_rex!();
    let lab = lab_with_hosts(&["alpha"]);
    let mut cmd = lab.command(&[
        "--yes",
        "--timeout",
        "30s",
        "--",
        "sh",
        "-c",
        "sleep 2; echo done",
    ]);
    cmd.env("FLEET_SHIM_WAIT_FAIL_TIMES", "1");
    let o = cmd.output().unwrap();
    let stdout = String::from_utf8_lossy(&o.stdout);
    assert_eq!(o.status.code(), Some(0), "{stdout}");
    let e = lab.event("alpha");
    assert_eq!(e["state"], "ok", "{e}");
    assert_eq!(e["exit_code"], 0, "{e}");
    assert!(lab.output_of(&e).contains("done"));
    for (sub, times) in [("new", 1), ("wait", 2), ("ls", 1)] {
        assert_eq!(
            count_calls(&lab, "alpha", sub),
            times,
            "{sub}: {:?}",
            lab.calls()
        );
    }
    assert!(lab.servers[0].sessions().is_empty(), "leaked sessions");
}

#[test]
fn a_host_that_does_not_answer_the_probe_is_not_waited_on_again() {
    need_rex!();
    let lab = lab_with_hosts(&["alpha"]);
    let mut cmd = lab.command(&["--yes", "--", "sleep", "300"]);
    cmd.env("FLEET_SHIM_WAIT_FAIL", "1")
        .env("FLEET_SHIM_LS_FAIL", "1");
    let o = cmd.output().unwrap();
    let stdout = String::from_utf8_lossy(&o.stdout);
    assert_eq!(o.status.code(), Some(1), "{stdout}");
    let e = lab.event("alpha");
    assert_eq!(e["error_kind"], "transport", "{e}");
    assert_eq!(e["error"], "shim: connection reset by peer", "{e}");
    assert_eq!(e["killed"], true, "{e}");
    for sub in ["wait", "ls"] {
        assert_eq!(
            count_calls(&lab, "alpha", sub),
            1,
            "{sub}: {:?}",
            lab.calls()
        );
    }
    assert!(lab.servers[0].sessions().is_empty(), "leaked sessions");
}

#[test]
fn a_capture_that_fails_once_is_retried_and_keeps_the_output() {
    need_rex!();
    let lab = lab_with_hosts(&["alpha"]);
    let mut cmd = lab.command(&["--yes", "--", "echo", "hi"]);
    cmd.env("FLEET_SHIM_CAPTURE_FAIL_TIMES", "1");
    let o = cmd.output().unwrap();
    let stdout = String::from_utf8_lossy(&o.stdout);
    assert_eq!(o.status.code(), Some(0), "{stdout}");
    let e = lab.event("alpha");
    assert_eq!(e["state"], "ok", "{e}");
    assert!(lab.output_of(&e).contains("hi"));
    assert_eq!(
        count_calls(&lab, "alpha", "capture"),
        2,
        "one failed capture, one retry: {:?}",
        lab.calls()
    );
    assert!(lab.servers[0].sessions().is_empty(), "leaked sessions");
}

#[test]
fn a_kill_that_fails_once_is_retried_and_reported_as_killed() {
    need_rex!();
    let lab = lab_with_hosts(&["alpha"]);
    let mut cmd = lab.command(&["--yes", "--", "echo", "hi"]);
    cmd.env("FLEET_SHIM_KILL_FAIL_TIMES", "1");
    let o = cmd.output().unwrap();
    let stdout = String::from_utf8_lossy(&o.stdout);
    assert_eq!(o.status.code(), Some(0), "{stdout}");
    assert_eq!(
        lab.calls_to("alpha")
            .iter()
            .filter(|s| *s == "kill")
            .count(),
        2,
        "one failed kill, one retry: {:?}",
        lab.calls()
    );
    let e = lab.event("alpha");
    assert_eq!(e["state"], "ok");
    assert_eq!(e["killed"], true, "{e}");
    assert!(e["kill_error"].is_null(), "{e}");
    assert!(
        !stdout.contains("left running") && !stdout.contains("kill failed"),
        "{stdout}"
    );
    assert!(lab.servers[0].sessions().is_empty(), "leaked sessions");
}

#[test]
fn only_an_unexpected_api_revision_warns() {
    need_rex!();
    let lab = lab_with_hosts(&["alpha"]);
    let stderr_at = |revision: u32| {
        let mut cmd = lab.command(&["--dry", "--", "echo", "hi"]);
        cmd.env("FLEET_SHIM_WHOAMI_API_REVISION", revision.to_string());
        let o = cmd.output().unwrap();
        assert_eq!(o.status.code(), Some(0));
        String::from_utf8_lossy(&o.stderr).into_owned()
    };
    let expected = rex_fleet::rex::EXPECTED_API_REVISION;
    let quiet = stderr_at(expected);
    assert!(!quiet.contains("api revision"), "{quiet}");
    let warned = stderr_at(expected + 1);
    assert!(
        warned.contains(&format!(
            "warning: rex api revision is {}, this build was written against {expected}",
            expected + 1
        )),
        "{warned}"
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
fn sighup_does_the_same() {
    need_rex!();
    signal_cleanup_case(libc::SIGHUP, false);
}

/// Regression: an ignored SIGHUP is inherited through exec, so `sighup_does_the_same` failed
/// (fleet hung until the harness gave up) whenever `cargo test` itself ran under `nohup` or a
/// detached job runner. Run that test in a child test binary whose SIGHUP is ignored.
#[test]
fn the_sighup_test_does_not_depend_on_how_the_tests_were_launched() {
    need_rex!();
    let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
    cmd.args(["--exact", "sighup_does_the_same", "--test-threads=1"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: signal(2) is async-signal-safe. This is what nohup does before it execs.
    unsafe {
        cmd.pre_exec(|| {
            libc::signal(libc::SIGHUP, libc::SIG_IGN);
            Ok(())
        });
    }
    let o = cmd.output().unwrap();
    assert!(
        o.status.success() && String::from_utf8_lossy(&o.stdout).contains("1 passed"),
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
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

#[test]
fn a_lost_stderr_and_a_record_failure_do_not_leave_sessions_running() {
    need_rex!();
    let lab = lab_with_hosts(&["alpha", "bravo"]);
    // The first host to get there removes the records directory; the other is still running
    // when fleet then fails to write a record and to say so.
    let script = format!(
        "if mkdir {0}/first; then rm -rf {0}/state/runs; else sleep 3; fi",
        lab.root.display()
    );
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let o = lab
        .command(&["--yes", "--", "sh", "-c", &script])
        .stderr(writer)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&o.stdout);
    assert_eq!(o.status.code(), Some(0), "{stdout}");
    assert!(stdout.contains("ok 2  failed 0"), "{stdout}");
    assert!(
        lab.records().is_empty(),
        "the record failure never happened"
    );
    assert!(lab.servers[0].sessions().is_empty(), "leaked sessions");
}

#[test]
fn a_failed_new_leaves_the_session_of_another_label_for_the_same_server_alone() {
    need_rex!();
    let lab = lab_with_hosts(&["alpha", "bravo"]);
    let o = lab
        .command(&["--yes", "--", "sh", "-c", "sleep 4; echo done"])
        .env_remove("FLEET_SESSION_LABEL")
        .env("FLEET_SHIM_NEW_FAIL_HOST", "alpha")
        .env("FLEET_SHIM_NEW_SLOW_HOST", "bravo")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&o.stdout);
    assert_eq!(o.status.code(), Some(1), "{stdout}");
    let (alpha, bravo) = (lab.event("alpha"), lab.event("bravo"));
    assert_eq!(alpha["state"], "failed", "{alpha}");
    assert!(
        alpha["orphans_killed"].as_array().is_none_or(Vec::is_empty),
        "{alpha}"
    );
    assert_eq!(bravo["state"], "ok", "{bravo}");
    assert_eq!(lab.output_of(&bravo).trim(), "done");
    assert!(lab.servers[0].sessions().is_empty());
}

#[test]
fn a_signal_ends_a_run_whose_summary_nobody_reads() {
    need_rex!();
    let lab = lab_with_hosts(&["alpha"]);
    let script = "i=0; while [ $i -lt 2000 ]; do printf '%0100d\\n' $i; i=$((i+1)); done";
    // A pipe holds 64 KiB, so printing 200 KB blocks until someone reads it.
    let mut child = lab
        .command(&["--yes", "--tail", "5000", "--", "sh", "-c", script])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while !lab.records().iter().any(|r| r["kind"] == "run_finish") {
        assert!(
            std::time::Instant::now() < deadline,
            "the run never finished"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    std::thread::sleep(Duration::from_millis(500));
    assert!(
        child.try_wait().unwrap().is_none(),
        "printing did not block"
    );
    unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
    let code = wait_exit(&mut child, Duration::from_secs(5));
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(code, Some(130));
}

#[test]
fn under_nohup_a_hangup_does_not_stop_the_run() {
    need_rex!();
    let lab = lab_with_hosts(&["alpha"]);
    let mut cmd = lab.command(&["--yes", "--", "sh", "-c", "sleep 3; echo survived"]);
    // SAFETY: signal(2) is async-signal-safe. This is what nohup does before it execs.
    unsafe {
        cmd.pre_exec(|| {
            libc::signal(libc::SIGHUP, libc::SIG_IGN);
            Ok(())
        });
    }
    let mut child = cmd
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    assert!(lab.servers[0].wait_sessions(1, Duration::from_secs(20)));
    unsafe { libc::kill(child.id() as i32, libc::SIGHUP) };
    assert_eq!(wait_exit(&mut child, Duration::from_secs(30)), Some(0));
    assert_eq!(lab.output_of(&lab.event("alpha")).trim(), "survived");
}

/// Fills `pipe` until not one more byte fits, so the next write to it blocks.
fn fill(pipe: &mut std::io::PipeWriter) {
    use std::io::Write;
    use std::os::fd::AsRawFd;
    let fd = pipe.as_raw_fd();
    // SAFETY: fcntl(2) on a descriptor this function borrows.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
    for size in [4096, 1] {
        while pipe.write(&vec![b'x'; size]).is_ok() {}
    }
    unsafe { libc::fcntl(fd, libc::F_SETFL, flags) };
}

#[test]
fn a_signal_stops_the_run_even_when_stderr_is_stalled() {
    need_rex!();
    let lab = lab_with_hosts(&["alpha"]);
    // Nobody reads this end, as with a paused terminal or `2>&1 | less`.
    let (reader, mut writer) = std::io::pipe().unwrap();
    let mut child = lab
        .command(&["--yes", "--timeout", "120s", "--", "sleep", "300"])
        .stdout(Stdio::null())
        .stderr(writer.try_clone().unwrap())
        .spawn()
        .unwrap();
    assert!(lab.servers[0].wait_sessions(1, Duration::from_secs(20)));
    fill(&mut writer);
    unsafe { libc::kill(child.id() as i32, libc::SIGINT) };
    let code = wait_exit(&mut child, Duration::from_secs(15));
    let _ = child.kill();
    let _ = child.wait();
    drop(reader);
    assert_eq!(code, Some(130), "the signal did not stop the run");
    assert!(lab.servers[0].sessions().is_empty(), "leaked sessions");
    assert_eq!(lab.finish()["interrupted"], true);
}

#[test]
fn a_second_signal_exits_even_when_stderr_is_stalled() {
    need_rex!();
    let lab = lab_with_hosts(&["alpha"]);
    let (reader, mut writer) = std::io::pipe().unwrap();
    let mut child = lab
        .command(&["--yes", "--call-timeout", "60s", "--", "sleep", "300"])
        .env("FLEET_SHIM_NEW_HANG", "30")
        .stdout(Stdio::null())
        .stderr(writer.try_clone().unwrap())
        .spawn()
        .unwrap();
    assert!(lab.servers[0].wait_sessions(1, Duration::from_secs(20)));
    fill(&mut writer);
    unsafe { libc::kill(child.id() as i32, libc::SIGINT) };
    std::thread::sleep(Duration::from_millis(300));
    unsafe { libc::kill(child.id() as i32, libc::SIGINT) };
    let code = wait_exit(&mut child, Duration::from_secs(10));
    let _ = child.kill();
    let _ = child.wait();
    drop(reader);
    assert_eq!(code, Some(130));
}

#[test]
fn an_orphan_whose_first_kill_fails_is_killed_by_the_retry() {
    need_rex!();
    let lab = lab_with_hosts(&["alpha"]);
    let o = lab
        .command(&["--yes", "--", "sleep", "300"])
        .env_remove("FLEET_SESSION_LABEL")
        .env("FLEET_SHIM_NEW_TRUNCATE", "1")
        .env("FLEET_SHIM_KILL_FAIL_TIMES", "1")
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    let e = lab.event("alpha");
    assert_eq!(e["orphans_killed"].as_array().unwrap().len(), 1, "{e}");
    assert!(e["orphan_warning"].is_null(), "{e}");
    assert!(lab.servers[0].sessions().is_empty(), "orphan leaked");
}

#[test]
fn a_session_with_an_unusable_block_id_is_still_killed_by_its_id() {
    need_rex!();
    let lab = lab_with_hosts(&["alpha"]);
    // With FLEET_SESSION_LABEL set (as here) nothing is killed by label: the id must do.
    let o = lab
        .command(&["--yes", "--", "sleep", "300"])
        .env("FLEET_SHIM_NEW_HOSTILE_BLOCK", "1")
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    let e = lab.event("alpha");
    assert_eq!(e["error_kind"], "protocol", "{e}");
    assert_eq!(e["killed"], true, "{e}");
    assert!(lab.servers[0].sessions().is_empty(), "session leaked");
    assert!(
        lab.calls().iter().all(|c| !c.args.contains("--help")),
        "the block id reached argv"
    );
}
