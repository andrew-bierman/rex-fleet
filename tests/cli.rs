//! Behaviour that needs no Rex server: help text and argument handling.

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
        "--timeout",
        "--check-timeout",
        "--call-timeout",
        "--parallel",
        "--max-output",
        "--tail",
        "--dry",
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
