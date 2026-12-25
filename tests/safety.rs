//! The secret refusal, driven through the built binary. It happens before any Rex call,
//! so `FLEET_REX_BIN` points nowhere: getting past the refusal ends in exit 70, not 64.

use std::process::{Command, Stdio};

const REFUSAL: &str = "looks like it carries a secret";

fn fleet_run(args: &[&str]) -> (i32, String) {
    let home = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_fleet"))
        .arg("run")
        .args(args)
        .stdin(Stdio::null())
        .env("FLEET_REX_BIN", "/nonexistent/rex")
        .env("REX_FLEET_DIR", home.path().join("state"))
        .env("HOME", home.path())
        .env("XDG_STATE_HOME", home.path().join("xdg-state"))
        .output()
        .unwrap();
    let mut text = String::from_utf8_lossy(&o.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&o.stderr));
    (o.status.code().unwrap(), text)
}

#[test]
fn a_secret_inside_a_one_string_script_is_refused_without_echoing_it() {
    for (script, secret) in [
        ("mysql --password hunter2 -e 'select 1'", "hunter2"),
        ("mysql --db-password hunter2", "hunter2"),
        (
            "gh auth login --with-token ghp_0123456789abcdef0123456789abcdef0123",
            "ghp_0123456789abcdef0123456789abcdef0123",
        ),
        (
            "git clone https://deploy:hunter2@example.com/r.git",
            "hunter2",
        ),
    ] {
        let (code, text) = fleet_run(&["--yes", "--", script]);
        assert_eq!(code, 64, "{script:?}: {text}");
        assert!(text.contains(REFUSAL), "{script:?}: {text}");
        assert!(text.contains("argument 3"), "{script:?}: {text}");
        assert!(!text.contains(secret), "{script:?}: {text}");
    }
}

#[test]
fn the_same_secret_as_separate_arguments_is_refused_too() {
    for args in [
        vec!["--yes", "--", "mysql", "--password", "hunter2"],
        vec!["--yes", "--", "mysql", "--db-password", "hunter2"],
        vec!["--yes", "--", "deploy", "TOKEN=hunter2"],
    ] {
        let (code, text) = fleet_run(&args);
        assert_eq!(code, 64, "{args:?}: {text}");
        assert!(text.contains(REFUSAL), "{args:?}: {text}");
        assert!(!text.contains("hunter2"), "{args:?}: {text}");
    }
}

#[test]
fn ordinary_commands_get_past_the_secret_check() {
    for args in [
        vec!["--yes", "--", "git", "log", "--author=bob"],
        vec!["--yes", "--", "git", "commit", "--author", "A <a@b>"],
        vec!["--yes", "--", "ssh", "-o", "PasswordAuthentication=no", "h"],
        vec!["--yes", "--", "llm", "max_tokens=100"],
        vec!["--yes", "--", "grep -c 'auth: ' /var/log/x"],
        vec!["--yes", "--", "API_KEY=$(cat /etc/app/key) ./deploy"],
    ] {
        let (code, text) = fleet_run(&args);
        assert!(!text.contains(REFUSAL), "{args:?}: {text}");
        // Not refused, so it went on to look for Rex, which is not there.
        assert_eq!(code, 70, "{args:?}: {text}");
    }
}

#[test]
fn allow_secret_args_lifts_the_refusal() {
    let script = "mysql --password hunter2 -e 'select 1'";
    let (code, text) = fleet_run(&["--yes", "--allow-secret-args", "--", script]);
    assert!(!text.contains(REFUSAL), "{text}");
    assert_eq!(code, 70, "{text}");
}

/// The scan for secrets inside a script split it with shlex, which leaves a carriage return,
/// a form feed or a no-break space inside a word, and then recursed on that word for ever:
/// any CRLF script aborted fleet with a stack overflow before anything ran.
#[test]
fn odd_whitespace_in_an_argument_does_not_crash_the_secret_check() {
    for args in [
        vec!["--yes", "--", "echo a\r\necho b"],
        vec!["--yes", "--", "echo", "a\u{a0}b"],
        vec!["--yes", "--", "printf a\u{c}b"],
        vec!["--yes", "--", "echo こんにちは\u{3000}世界"],
        vec!["--dry", "--", "echo", "a\rb"],
        vec!["--yes", "--allow-secret-args", "--", "echo a\r\necho b"],
    ] {
        let (code, text) = fleet_run(&args);
        assert!(!text.contains("overflowed"), "{args:?}: {text}");
        assert!(!text.contains(REFUSAL), "{args:?}: {text}");
        assert_eq!(code, 70, "{args:?}: {text}");
    }
    let (code, text) = fleet_run(&["--yes", "--", "mysql --password hunter2\r\n"]);
    assert_eq!(code, 64, "{text}");
    assert!(text.contains(REFUSAL), "{text}");
    assert!(!text.contains("hunter2"), "{text}");
}
