//! Turning the result of `rex wait` into what happened to the command.
//!
//! Rex docs, `rex wait` (`rex-docs` export l.6763): the exit code of
//! `rex wait` is the child's status, or 1 when the status is unknown or the block
//! closed before the wait started. So the exit code alone cannot tell a command that
//! exited 1 from a wait that timed out. The stdout JSON can: it is printed only when
//! the child's exit status is known (OBSERVED, rex 0.1.0-preview.22).

use crate::sanitize::{clean_line, truncate_chars};

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Exited(i32),
    Timeout,
    Closed,
    Transport(String),
}

pub fn classify(stdout: &str, stderr: &str, code: Option<i32>) -> Outcome {
    if let Some(n) = exit_code_in(stdout) {
        return Outcome::Exited(n);
    }
    if stderr.contains("wait timed out") {
        return Outcome::Timeout;
    }
    // Rex names the block by id (`block block:01a2... closed`); a bare "block" could be part of a
    // host label or any other word in a connection error, and "closed" further on is about
    // something else (`waiting for block:01a2...: connection closed`).
    let block_closed = |rest: &str| {
        rest.split_once(char::is_whitespace)
            .is_some_and(|(_id, after)| after.starts_with("closed"))
    };
    if stderr.split("block:").skip(1).any(block_closed) {
        return Outcome::Closed;
    }
    // Exit 3 is "not found": the block or its session was gone before the wait began.
    // An unknown or dead host is exit 4 (OBSERVED, rex 1.0.1).
    if code == Some(3) && stderr.contains("not found") {
        return Outcome::Closed;
    }
    Outcome::Transport(describe(stderr, code))
}

/// Why a `new` call failed: a server limit (`status=409 code=conflict`) or anything else.
/// OBSERVED texts: "server already has its maximum of N sessions" and
/// "limit reached: the server already has its maximum of N blocks".
pub fn is_cap_error(stderr: &str) -> bool {
    stderr.contains("status=409")
        && (stderr.contains("maximum of") || stderr.contains("limit reached"))
}

pub fn describe(stderr: &str, code: Option<i32>) -> String {
    // Cleaned first: a line of nothing but escape sequences is blank, and a colour reset after
    // a colon would hide that the reason follows.
    let mut lines = stderr
        .lines()
        .map(|l| clean_line(l.trim()).trim().to_string())
        .filter(|l| !l.is_empty());
    let text = match (lines.next(), code) {
        // `host "x" could not be reached:` puts the reason on the next line (OBSERVED, rex 1.0.1).
        (Some(line), _) if line.ends_with(':') => match lines.next() {
            Some(reason) => format!("{line} {reason}"),
            None => line,
        },
        (Some(line), _) => line,
        (None, Some(c)) => format!("rex exited with status {c} and no message"),
        (None, None) => "rex did not exit on its own".to_string(),
    };
    truncate_chars(&text, 300)
}

fn exit_code_in(stdout: &str) -> Option<i32> {
    exit_payload(stdout).map(|(code, _)| code)
}

/// Why a command ended without an exit code of its own, such as `signal: killed`, which rex
/// reports beside `exit_code: -1` (OBSERVED, rex 1.0.1).
pub fn abnormal_exit(stdout: &str) -> Option<String> {
    let (code, v) = exit_payload(stdout)?;
    let why = v.get("error")?.as_str()?.trim();
    (code < 0 && !why.is_empty()).then(|| why.to_string())
}

fn exit_payload(stdout: &str) -> Option<(i32, serde_json::Value)> {
    let trimmed = stdout.trim();
    if !trimmed.contains('{') {
        return None;
    }
    let parse = |s: &str| {
        let v: serde_json::Value = serde_json::from_str(s).ok()?;
        let code = i32::try_from(v.get("exit_code")?.as_i64()?).ok()?;
        Some((code, v))
    };
    parse(trimmed).or_else(|| {
        trimmed
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .and_then(parse)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_signal_death_carries_its_reason() {
        let killed = "{\"exit_code\":-1,\"error\":\"signal: killed\"}\n";
        assert_eq!(
            classify(killed, "Error: signal: killed\n", Some(1)),
            Outcome::Exited(-1)
        );
        assert_eq!(abnormal_exit(killed).as_deref(), Some("signal: killed"));
        assert_eq!(abnormal_exit("{\"exit_code\":7}"), None);
        assert_eq!(abnormal_exit(""), None);
    }

    #[test]
    fn a_block_gone_before_the_wait_is_closed_but_a_lost_host_is_not() {
        let gone = "Error: block or window target \"block:01a2\" not found\n";
        assert_eq!(classify("", gone, Some(3)), Outcome::Closed);
        let lost = "Error: connecting to Rex server: host not found\n";
        assert!(matches!(classify("", lost, Some(4)), Outcome::Transport(_)));
    }

    #[test]
    fn a_reason_on_the_line_after_a_colon_is_kept() {
        let e = "Error: host \"bravo\" could not be reached:\n  unix:///s.sock: timed out\nmore\n";
        assert_eq!(
            describe(e, Some(4)),
            "Error: host \"bravo\" could not be reached: unix:///s.sock: timed out"
        );
        assert_eq!(describe("Error: x\ny\n", Some(1)), "Error: x");
        assert_eq!(describe("Error:\n", Some(1)), "Error:");
    }

    #[test]
    fn exit_zero_is_ok() {
        assert_eq!(
            classify("{\"exit_code\":0}\n", "", Some(0)),
            Outcome::Exited(0)
        );
    }

    #[test]
    fn exit_seven_with_error_field() {
        let out = "{\"exit_code\":7,\"error\":\"exit status 7\"}";
        assert_eq!(
            classify(out, "Error: exit status 7", Some(7)),
            Outcome::Exited(7)
        );
    }

    #[test]
    fn command_exiting_one_is_not_a_timeout() {
        let out = "{\"exit_code\":1,\"error\":\"exit status 1\"}";
        assert_eq!(
            classify(out, "Error: exit status 1", Some(1)),
            Outcome::Exited(1)
        );
    }

    #[test]
    fn wait_timeout_has_no_json() {
        let err = "Error: wait timed out after 2s: context deadline exceeded";
        assert_eq!(classify("", err, Some(1)), Outcome::Timeout);
    }

    #[test]
    fn a_host_label_with_block_in_it_does_not_make_a_lost_connection_a_closed_block() {
        let lost = "Error: host \"blockchain-1\" could not be reached:\n  connection closed\n";
        assert!(
            matches!(classify("", lost, Some(4)), Outcome::Transport(m) if m.contains("blockchain-1"))
        );
        let io = "Error: reading block output: connection closed by peer";
        assert!(matches!(classify("", io, Some(1)), Outcome::Transport(_)));
    }

    #[test]
    fn closed_block() {
        let err = "Error: block block:01a2...f68af4 closed";
        assert_eq!(classify("", err, Some(1)), Outcome::Closed);
    }

    #[test]
    fn connection_timeout_is_transport_not_a_wait_timeout() {
        let err = "Error: timed out after 3s; increase --timeout";
        assert!(
            matches!(classify("", err, Some(1)), Outcome::Transport(m) if m.contains("timed out after 3s"))
        );
    }

    #[test]
    fn transport_cases() {
        assert!(
            matches!(classify("", "", None), Outcome::Transport(m) if m.contains("did not exit"))
        );
        assert!(
            matches!(classify("", "", Some(9)), Outcome::Transport(m) if m.contains("status 9"))
        );
        assert!(
            matches!(classify("not json", "dial tcp: refused\nmore", Some(1)), Outcome::Transport(m) if m == "dial tcp: refused")
        );
    }

    #[test]
    fn json_without_exit_code_is_not_a_result() {
        assert!(matches!(
            classify("{\"hosts\":[]}", "x", Some(1)),
            Outcome::Transport(_)
        ));
    }

    #[test]
    fn transport_message_is_sanitised() {
        let Outcome::Transport(m) = classify("", "\x1b]0;x\x07boom\x01", Some(1)) else {
            panic!()
        };
        assert_eq!(m, "boom\\x01");
    }

    #[test]
    fn json_on_last_line_after_noise() {
        assert_eq!(
            classify("noise\n{\"exit_code\":3}\n", "", Some(3)),
            Outcome::Exited(3)
        );
    }

    #[test]
    fn cap_errors_from_both_observed_messages() {
        let sessions = "Error: stream response \"control-2\" failed: server already has its maximum of 3 sessions; destroy one before creating another (status=409 code=conflict)";
        let blocks = "Error: initial_windows[0]: limit reached: the server already has its maximum of 4 blocks; close one before creating another (status=409 code=conflict)";
        assert!(is_cap_error(sessions));
        assert!(is_cap_error(blocks));
        assert!(!is_cap_error(
            "Error: status=500 code=internal fork/exec failed"
        ));
        assert!(!is_cap_error("maximum of 3 sessions"));
    }

    #[test]
    fn a_connection_lost_while_waiting_on_a_block_is_not_a_closed_block() {
        for lost in [
            "Error: waiting for block:01a2-f68a: connection closed by peer",
            "Error: wait block:01a2-f68a: read unix: use of closed network connection",
            "Error: block:01a2-f68a: stream reset\nconnection closed\n",
        ] {
            assert!(
                matches!(classify("", lost, Some(1)), Outcome::Transport(_)),
                "{lost}"
            );
        }
    }

    #[test]
    fn escape_sequences_do_not_hide_the_reason() {
        assert_eq!(
            describe("\x1b[31m\nError: disk full\x1b[0m\n", Some(1)),
            "Error: disk full"
        );
        assert_eq!(
            describe("\x1b[31mError: host x:\x1b[0m\n  timed out\n", Some(4)),
            "Error: host x: timed out"
        );
        assert_eq!(
            describe("\x1b[0m\n", Some(9)),
            "rex exited with status 9 and no message"
        );
    }
}
