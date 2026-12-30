//! Turning the result of `rex wait` into what happened to the command.
//!
//! Rex docs, `rex wait` (`rex-docs` export l.6763): the exit code of
//! `rex wait` is the child's status, or 1 when the status is unknown or the block
//! closed before the wait started. So the exit code alone cannot tell a command that
//! exited 1 from a wait that timed out. The stdout JSON can: it is printed only when
//! the child's exit status is known (OBSERVED, rex 0.1.0-preview.22).

use std::borrow::Cow;

use serde::Deserialize;
use serde::de::{Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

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
    let mut lines = stderr.lines().filter_map(|l| {
        let cleaned = clean_line(l.trim());
        let trimmed = cleaned.trim();
        if trimmed.is_empty() {
            None
        } else if trimmed.len() == cleaned.len() {
            Some(cleaned)
        } else {
            Some(trimmed.to_string())
        }
    });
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
    if text.len() <= 300 {
        text
    } else {
        truncate_chars(&text, 300)
    }
}

fn exit_code_in(stdout: &str) -> Option<i32> {
    exit_payload(stdout).map(|(code, _)| code)
}

/// Why a command ended without an exit code of its own, such as `signal: killed`, which rex
/// reports beside `exit_code: -1` (OBSERVED, rex 1.0.1).
pub fn abnormal_exit(stdout: &str) -> Option<String> {
    let (code, error) = exit_payload(stdout)?;
    let error = error?;
    let why = error.trim();
    (code < 0 && !why.is_empty()).then(|| why.to_string())
}

struct OptI64(Option<i64>);

impl<'de> Deserialize<'de> for OptI64 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = OptI64;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(OptI64(Some(v)))
            }
            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(OptI64(i64::try_from(v).ok()))
            }
            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(OptI64(None))
            }
            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(OptI64(None))
            }
            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(OptI64(None))
            }
            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(OptI64(None))
            }
            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(OptI64(None))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(OptI64(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(OptI64(None))
            }
        }
        deserializer.deserialize_any(V)
    }
}

struct OptStr<'a>(Option<Cow<'a, str>>);

impl<'de> Deserialize<'de> for OptStr<'de> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = OptStr<'de>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_borrowed_str<E>(self, v: &'de str) -> Result<Self::Value, E> {
                Ok(OptStr(Some(Cow::Borrowed(v))))
            }
            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(OptStr(Some(Cow::Owned(v.to_owned()))))
            }
            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(OptStr(Some(Cow::Owned(v))))
            }
            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(OptStr(None))
            }
            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(OptStr(None))
            }
            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(OptStr(None))
            }
            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(OptStr(None))
            }
            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(OptStr(None))
            }
            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(OptStr(None))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(OptStr(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(OptStr(None))
            }
        }
        deserializer.deserialize_any(V)
    }
}

struct ExitPayload<'a> {
    exit_code: Option<i64>,
    error: Option<Cow<'a, str>>,
}

impl<'de> Deserialize<'de> for ExitPayload<'de> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct PayloadVisitor;
        impl<'de> Visitor<'de> for PayloadVisitor {
            type Value = ExitPayload<'de>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut exit_code = None;
                let mut error = None;
                while let Some(key) = map.next_key::<OptStr<'de>>()? {
                    match key.0.as_deref() {
                        Some("exit_code") => exit_code = map.next_value::<OptI64>()?.0,
                        Some("error") => error = map.next_value::<OptStr<'de>>()?.0,
                        _ => {
                            let _: IgnoredAny = map.next_value()?;
                        }
                    }
                }
                Ok(ExitPayload { exit_code, error })
            }
        }
        deserializer.deserialize_map(PayloadVisitor)
    }
}

fn parse_exit_payload(s: &str) -> Option<(i32, Option<Cow<'_, str>>)> {
    let payload: ExitPayload<'_> = serde_json::from_str(s).ok()?;
    let code = i32::try_from(payload.exit_code?).ok()?;
    Some((code, payload.error))
}

fn exit_payload(stdout: &str) -> Option<(i32, Option<Cow<'_, str>>)> {
    let trimmed = stdout.trim();
    if !trimmed.contains('{') {
        return None;
    }
    parse_exit_payload(trimmed).or_else(|| {
        trimmed
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .and_then(parse_exit_payload)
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

    #[test]
    fn non_string_error_and_escaped_strings_parse_without_dom() {
        assert_eq!(
            classify(
                r#"{"exit_code":1,"error":{"detail":"nested"},"extra":[1,2,3]}"#,
                "",
                Some(1)
            ),
            Outcome::Exited(1)
        );
        assert_eq!(
            abnormal_exit(r#"{"exit_code":-1,"error":{"detail":"nested"}}"#),
            None
        );
        assert_eq!(
            abnormal_exit(r#"{"exit_code":-1,"error":"signal:\tkilled"}"#).as_deref(),
            Some("signal:\tkilled")
        );
        assert_eq!(
            classify(r#"{"exit_code":1.5}"#, "bad float", Some(1)),
            Outcome::Transport("bad float".into())
        );
        assert_eq!(
            classify(r#"{"exit_code":99999999999999}"#, "overflow", Some(1)),
            Outcome::Transport("overflow".into())
        );
        let long = format!("Error: {}", "x".repeat(400));
        assert_eq!(describe(&long, Some(1)).chars().count(), 300);
    }
}
