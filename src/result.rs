//! Per-host results and the run's exit code.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Ok,
    Failed,
    Unreachable,
    Timeout,
    Skipped,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            State::Ok => "ok",
            State::Failed => "failed",
            State::Unreachable => "unreachable",
            State::Timeout => "timeout",
            State::Skipped => "skipped",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    Unreachable,
    CheckUnparsed,
    CheckFailed,
    NotChecked,
    InvalidLabel,
    DuplicateLabel,
    /// Left out by `--skip-recent`.
    RecentFailure,
    /// Held back by `--canary`: a host that ran first did not finish ok.
    CanaryFailed,
    /// Due for `--retry`, but Rex no longer lists it.
    NotListed,
    Transport,
    Protocol,
    Cap,
    Closed,
    Timeout,
    Capture,
    Store,
    Interrupted,
    /// The command was ended by a signal, so it has no exit code of its own.
    Signal,
    Internal,
}

#[derive(Debug, Clone)]
pub struct HostResult {
    pub host: String,
    pub state: State,
    pub exit_code: Option<i32>,
    pub duration_ms: u64,
    pub output_ref: Option<String>,
    pub output_bytes: u64,
    pub truncated: bool,
    pub scrollback_possibly_dropped: bool,
    pub error: Option<String>,
    pub error_kind: Option<ErrorKind>,
    pub session: Option<String>,
    pub block: Option<String>,
    pub killed: bool,
    pub kill_error: Option<String>,
    /// Sessions found by label and killed after a `new` that did not return cleanly.
    pub orphans_killed: Vec<String>,
    /// Set when a session this host may hold could not be ruled out or removed.
    pub orphan_warning: Option<String>,
    /// The captured output tail, for the terminal preview. Not stored in records.
    pub preview: Option<String>,
}

impl HostResult {
    pub fn new(host: &str, state: State) -> Self {
        Self {
            host: host.to_string(),
            state,
            exit_code: None,
            duration_ms: 0,
            output_ref: None,
            output_bytes: 0,
            truncated: false,
            scrollback_possibly_dropped: false,
            error: None,
            error_kind: None,
            session: None,
            block: None,
            killed: false,
            kill_error: None,
            orphans_killed: Vec::new(),
            orphan_warning: None,
            preview: None,
        }
    }

    pub fn set_error(&mut self, kind: ErrorKind, message: impl AsRef<str>) {
        self.error_kind = Some(kind);
        let cleaned = crate::sanitize::clean_line(message.as_ref());
        // UTF-8 char count never exceeds byte length, so short cleaned messages
        // skip the char-count scan and second allocation in `truncate_chars`.
        self.error = Some(if cleaned.len() <= 300 {
            cleaned
        } else {
            crate::sanitize::truncate_chars(&cleaned, 300)
        });
    }

    pub fn with_error(mut self, kind: ErrorKind, message: impl AsRef<str>) -> Self {
        self.set_error(kind, message);
        self
    }

    pub fn interrupted(&self) -> bool {
        self.error_kind == Some(ErrorKind::Interrupted)
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Counts {
    pub ok: u32,
    pub failed: u32,
    pub unreachable: u32,
    pub timeout: u32,
    pub skipped: u32,
}

impl Counts {
    pub fn tally(&mut self, state: State) {
        match state {
            State::Ok => self.ok += 1,
            State::Failed => self.failed += 1,
            State::Unreachable => self.unreachable += 1,
            State::Timeout => self.timeout += 1,
            State::Skipped => self.skipped += 1,
        }
    }

    pub fn from_states(states: impl IntoIterator<Item = State>) -> Self {
        let mut c = Counts::default();
        for state in states {
            c.tally(state);
        }
        c
    }

    pub fn of(results: &[HostResult]) -> Self {
        Self::from_states(results.iter().map(|r| r.state))
    }

    /// 0 all ok, 1 any failed, 2 any unreachable, timeout or skipped (2 wins): a selected
    /// host that never ran is not success. 130 for an interrupted run is applied by the caller.
    pub fn exit_code(&self) -> i32 {
        if self.unreachable + self.timeout + self.skipped > 0 {
            2
        } else if self.failed > 0 {
            1
        } else {
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counts(ok: u32, failed: u32, unreachable: u32, timeout: u32, skipped: u32) -> Counts {
        Counts {
            ok,
            failed,
            unreachable,
            timeout,
            skipped,
        }
    }

    #[test]
    fn exit_code_matrix() {
        assert_eq!(counts(3, 0, 0, 0, 0).exit_code(), 0);
        assert_eq!(counts(2, 1, 0, 0, 0).exit_code(), 1);
        assert_eq!(counts(2, 0, 1, 0, 0).exit_code(), 2);
        assert_eq!(counts(2, 0, 0, 1, 0).exit_code(), 2);
        assert_eq!(counts(0, 1, 0, 1, 0).exit_code(), 2);
        assert_eq!(counts(0, 0, 0, 0, 2).exit_code(), 2);
        assert_eq!(counts(1, 0, 0, 0, 1).exit_code(), 2);
        assert_eq!(counts(0, 1, 0, 0, 1).exit_code(), 2);
    }

    #[test]
    fn counts_tally_states() {
        let rs = vec![
            HostResult::new("a", State::Ok),
            HostResult::new("b", State::Failed),
            HostResult::new("c", State::Timeout),
            HostResult::new("d", State::Ok),
        ];
        assert_eq!(Counts::of(&rs), counts(2, 1, 0, 1, 0));
    }

    #[test]
    fn errors_are_one_clean_line() {
        let r =
            HostResult::new("a", State::Failed).with_error(ErrorKind::Transport, "x\ny\x1b[31m");
        assert_eq!(r.error.as_deref(), Some("x\\x0ay"));

        // Owned String and >300-byte UTF-8 messages both truncate to 300 chars cleanly.
        let long_ascii = "a".repeat(350);
        let r_long = HostResult::new("a", State::Failed).with_error(ErrorKind::Store, long_ascii);
        assert_eq!(r_long.error.as_deref().unwrap().chars().count(), 300);

        // 200 two-byte UTF-8 characters (400 bytes, <= 300 chars) stay intact without truncation.
        let utf8_ok = "é".repeat(200);
        let r_utf8 = HostResult::new("a", State::Failed).with_error(ErrorKind::Store, &utf8_ok);
        assert_eq!(r_utf8.error.as_deref(), Some(utf8_ok.as_str()));
    }

    #[test]
    fn counts_from_states_matches_counts_of() {
        let states = [
            State::Ok,
            State::Failed,
            State::Unreachable,
            State::Timeout,
            State::Skipped,
            State::Ok,
        ];
        assert_eq!(Counts::from_states(states), counts(2, 1, 1, 1, 1));
    }
}
