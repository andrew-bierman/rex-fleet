//! Lines on stderr while a run is in flight: each host as it lands, and now and then the hosts
//! still running. Only for a terminal, so piped and CI output stays as it was.
//!
//! A paused terminal can block a write for good. The lines go through a thread of their own
//! and a bounded queue, so showing progress never holds up the run or its cleanup.

use std::collections::BTreeMap;
use std::io::IsTerminal;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{SyncSender, sync_channel};
use std::time::{Duration, Instant};

use tokio::sync::oneshot;

use crate::result::{ErrorKind, HostResult, State};
use crate::sanitize::{clean_line, truncate_chars};

/// Lines waiting for the terminal. When it is full, new lines are dropped.
const QUEUE: usize = 256;
/// How long `finish` waits for the queued lines to be written.
const FLUSH: Duration = Duration::from_secs(1);
/// Hosts named in one "still running" line.
const NAMED_HOSTS: usize = 5;
const LABEL_CHARS: usize = 64;

struct Writer {
    lines: SyncSender<String>,
    /// Resolves when the thread has written everything it was given.
    written: oneshot::Receiver<()>,
    /// Set when `finish` stops waiting. The lines still queued are then dropped, so they
    /// cannot land in the summary once the terminal takes writes again.
    gave_up: Arc<AtomicBool>,
}

pub struct Progress {
    total: usize,
    done: usize,
    since: Instant,
    /// Hosts whose task is running, by position.
    running: BTreeMap<usize, String>,
    /// `None` when progress is off.
    writer: Option<Writer>,
}

impl Progress {
    /// Progress for `total` hosts, shown only when stderr is a terminal.
    pub fn for_stderr(total: usize) -> Self {
        if std::io::stderr().is_terminal() {
            Self::with_writer(total, crate::report::err)
        } else {
            Self::new(total, None)
        }
    }

    fn new(total: usize, writer: Option<Writer>) -> Self {
        Self {
            total,
            done: 0,
            since: Instant::now(),
            running: BTreeMap::new(),
            writer,
        }
    }

    fn with_writer(total: usize, mut write: impl FnMut(&str) + Send + 'static) -> Self {
        let (lines, queued) = sync_channel::<String>(QUEUE);
        let (all_written, written) = oneshot::channel();
        let gave_up = Arc::new(AtomicBool::new(false));
        let stop = gave_up.clone();
        let thread = std::thread::Builder::new()
            .name("fleet-progress".into())
            .spawn(move || {
                for line in queued {
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    write(&line);
                }
                let _ = all_written.send(());
            });
        // Without a thread there is no progress, but the run goes on.
        let writer = Writer {
            lines,
            written,
            gave_up,
        };
        Self::new(total, thread.ok().map(|_| writer))
    }

    pub fn enabled(&self) -> bool {
        self.writer.is_some()
    }

    pub fn started(&mut self, idx: usize, host: &str) {
        self.running.insert(idx, host.to_string());
    }

    /// The host's task ended. Its result may still be waiting for cleanup.
    pub fn stopped(&mut self, idx: usize) {
        self.running.remove(&idx);
    }

    /// The host's result is final.
    pub fn landed(&mut self, res: &HostResult) {
        self.done += 1;
        if self.enabled() {
            self.emit(landed_line(self.done, self.total, res));
        }
    }

    pub fn heartbeat(&self) {
        if self.enabled() && !self.running.is_empty() {
            let hosts: Vec<&str> = self.running.values().map(String::as_str).collect();
            self.emit(waiting_line(self.since.elapsed(), &hosts));
        }
    }

    /// Never blocks: with the queue full the line is dropped.
    fn emit(&self, mut line: String) {
        if let Some(writer) = &self.writer {
            line.push('\n');
            let _ = writer.lines.try_send(line);
        }
    }

    /// Let the queued lines reach the terminal, but give up on one that is stalled. The line
    /// being written then may still appear later; the ones behind it never do.
    pub async fn finish(self) {
        if let Some(writer) = self.writer {
            drop(writer.lines);
            if tokio::time::timeout(FLUSH, writer.written).await.is_err() {
                writer.gave_up.store(true, Ordering::Relaxed);
            }
        }
    }
}

fn landed_line(done: usize, total: usize, res: &HostResult) -> String {
    let host = label(&res.host);
    let status = status(res);
    let line = format!("fleet: [{done}/{total}] {host} {status}");
    // A host that never started has no duration.
    if res.duration_ms == 0 {
        return line;
    }
    let seconds = res.duration_ms as f64 / 1000.0;
    format!("{line} {seconds:.1}s")
}

fn waiting_line(elapsed: Duration, hosts: &[&str]) -> String {
    let count = hosts.len();
    let noun = if count == 1 { "host" } else { "hosts" };
    let after = humantime::format_duration(Duration::from_secs(elapsed.as_secs()));
    let mut names: Vec<String> = hosts.iter().take(NAMED_HOSTS).map(|h| label(h)).collect();
    if count > NAMED_HOSTS {
        names.push(format!("+{} more", count - NAMED_HOSTS));
    }
    let names = names.join(", ");
    format!("fleet: still running on {count} {noun} after {after}: {names}")
}

fn label(host: &str) -> String {
    truncate_chars(&clean_line(host), LABEL_CHARS)
}

/// The state, and for a failure the exit code or else the kind of error. A command ended by a
/// signal has no exit code of its own, and exit 0 is not why a host failed.
fn status(res: &HostResult) -> String {
    let state = res.state.as_str();
    match (res.state, res.exit_code, res.error_kind) {
        (State::Ok | State::Timeout, _, _) => state.to_string(),
        (_, Some(code), kind) if code != 0 && kind != Some(ErrorKind::Signal) => {
            format!("{state} (exit {code})")
        }
        (_, _, Some(kind)) => format!("{state} ({})", kind_name(kind)),
        _ => state.to_string(),
    }
}

/// The name the run records use for this kind.
fn kind_name(kind: ErrorKind) -> String {
    match serde_json::to_value(kind) {
        Ok(serde_json::Value::String(name)) => name,
        _ => "error".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::{Receiver, channel};

    fn result(host: &str, state: State, ms: u64) -> HostResult {
        let mut res = HostResult::new(host, state);
        res.duration_ms = ms;
        res
    }

    fn recording(total: usize) -> (Progress, Receiver<String>) {
        let (tx, seen) = channel();
        let progress = Progress::with_writer(total, move |line| {
            let _ = tx.send(line.to_string());
        });
        (progress, seen)
    }

    #[test]
    fn a_landed_line_names_the_host_its_state_and_time() {
        let ok = result("alpha", State::Ok, 420);
        assert_eq!(landed_line(2, 5, &ok), "fleet: [2/5] alpha ok 0.4s");

        let mut failed = result("bravo", State::Failed, 1200);
        failed.exit_code = Some(3);
        assert_eq!(
            landed_line(3, 5, &failed),
            "fleet: [3/5] bravo failed (exit 3) 1.2s"
        );

        let timeout =
            result("charlie", State::Timeout, 60_000).with_error(ErrorKind::Timeout, "no exit");
        assert_eq!(
            landed_line(4, 5, &timeout),
            "fleet: [4/5] charlie timeout 60.0s"
        );
    }

    #[test]
    fn a_failure_without_a_useful_exit_code_names_the_kind_of_error() {
        let failed = |kind| result("a", State::Failed, 1000).with_error(kind, "why");
        for (kind, want) in [
            (ErrorKind::Transport, "failed (transport)"),
            (ErrorKind::Interrupted, "failed (interrupted)"),
            (ErrorKind::Cap, "failed (cap)"),
        ] {
            assert_eq!(status(&failed(kind)), want);
        }

        // Exit 0 with the output lost, and a signal reported as an exit code.
        let mut capture = failed(ErrorKind::Capture);
        capture.exit_code = Some(0);
        assert_eq!(status(&capture), "failed (capture)");
        let mut signal = failed(ErrorKind::Signal);
        signal.exit_code = Some(137);
        assert_eq!(status(&signal), "failed (signal)");

        // The command's own failure matters more than its lost output.
        let mut both = failed(ErrorKind::Capture);
        both.exit_code = Some(3);
        assert_eq!(status(&both), "failed (exit 3)");
    }

    #[test]
    fn a_host_that_never_started_has_no_time() {
        let res = result("a", State::Skipped, 0).with_error(ErrorKind::Interrupted, "signal");
        assert_eq!(
            landed_line(1, 1, &res),
            "fleet: [1/1] a skipped (interrupted)"
        );
    }

    #[test]
    fn a_waiting_line_names_at_most_five_hosts() {
        let after = Duration::from_millis(30_900);
        assert_eq!(
            waiting_line(after, &["delta", "echo"]),
            "fleet: still running on 2 hosts after 30s: delta, echo"
        );
        assert_eq!(
            waiting_line(Duration::from_secs(75), &["delta"]),
            "fleet: still running on 1 host after 1m 15s: delta"
        );
        assert_eq!(
            waiting_line(after, &["a", "b", "c", "d", "e"]),
            "fleet: still running on 5 hosts after 30s: a, b, c, d, e"
        );
        assert_eq!(
            waiting_line(after, &["a", "b", "c", "d", "e", "f", "g"]),
            "fleet: still running on 7 hosts after 30s: a, b, c, d, e, +2 more"
        );
    }

    #[test]
    fn hostile_labels_stay_one_short_clean_line() {
        let hostile = format!("a\nb\x1b[31m\u{202e}{}", "x".repeat(500));
        let landed = landed_line(1, 1, &result(&hostile, State::Ok, 100));
        let waiting = waiting_line(Duration::from_secs(15), &[hostile.as_str()]);
        for line in [landed, waiting] {
            assert!(!line.contains(['\n', '\x1b', '\u{202e}']), "{line:?}");
            assert!(line.chars().count() < 150, "{line:?}");
        }
    }

    #[tokio::test]
    async fn lines_count_up_and_are_written_before_finish_returns() {
        let (mut progress, seen) = recording(2);
        progress.started(0, "alpha");
        progress.started(1, "bravo");
        progress.stopped(1);
        progress.landed(&result("bravo", State::Ok, 100));
        progress.heartbeat();
        progress.stopped(0);
        // Nothing is running any more, so there is nothing to say.
        progress.heartbeat();
        progress.landed(&result("alpha", State::Ok, 200));
        progress.finish().await;
        let lines: Vec<String> = seen.try_iter().collect();
        assert_eq!(
            lines,
            [
                "fleet: [1/2] bravo ok 0.1s\n",
                "fleet: still running on 1 host after 0s: alpha\n",
                "fleet: [2/2] alpha ok 0.2s\n",
            ]
        );
    }

    #[tokio::test]
    async fn disabled_progress_does_nothing() {
        let mut progress = Progress::new(1, None);
        assert!(!progress.enabled());
        progress.started(0, "alpha");
        progress.heartbeat();
        progress.stopped(0);
        progress.landed(&result("alpha", State::Ok, 100));
        progress.finish().await;
    }

    #[tokio::test]
    async fn a_full_queue_drops_lines_instead_of_blocking() {
        let (entered_tx, entered) = channel();
        let (release, gate) = channel::<()>();
        let (tx, seen) = channel();
        let progress = Progress::with_writer(1, move |line| {
            let _ = entered_tx.send(());
            let _ = gate.recv();
            let _ = tx.send(line.to_string());
        });
        progress.emit("first".into());
        entered.recv_timeout(Duration::from_secs(5)).unwrap();
        // The thread is stuck on the first line, so the queue takes QUEUE more and no others.
        for n in 0..QUEUE + 10 {
            progress.emit(n.to_string());
        }
        drop(release);
        progress.finish().await;
        let lines: Vec<String> = seen.iter().collect();
        assert_eq!(lines.len(), QUEUE + 1);
        assert_eq!(lines.last(), Some(&format!("{}\n", QUEUE - 1)));
    }

    #[tokio::test]
    async fn finish_gives_up_on_a_stalled_terminal_and_drops_what_is_queued() {
        let (entered_tx, entered) = channel();
        let (release, gate) = channel::<()>();
        let (tx, seen) = channel();
        let progress = Progress::with_writer(1, move |line| {
            let _ = entered_tx.send(());
            let _ = gate.recv();
            let _ = tx.send(line.to_string());
        });
        progress.emit("stuck".into());
        entered.recv_timeout(Duration::from_secs(5)).unwrap();
        progress.emit("late".into());
        let started = Instant::now();
        progress.finish().await;
        assert!(started.elapsed() < FLUSH * 5, "{:?}", started.elapsed());
        // The terminal takes writes again: the line in flight lands, the queued one does not.
        drop(release);
        let lines: Vec<String> = seen.iter().collect();
        assert_eq!(lines, ["stuck\n"]);
    }
}
