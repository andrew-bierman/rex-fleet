//! The only place that builds `rex` command lines.
//!
//! Every call is an argv list (never a shell string) with a short `--timeout` and
//! `--autostart=false`, so a fleet run can neither hang on a dead host nor start a
//! server on one. Docs cites are to `~/.cache/rex-docs/llms-full.txt` line numbers.
//! Global options `-S`, `--timeout`, `--autostart`: l.7587.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;

use crate::sanitize::valid_label;

/// The API revision this tool was written against (`rex whoami`, l.7351).
pub const EXPECTED_API_REVISION: u32 = 19;

/// What one `rex` call produced. Output beyond the cap keeps its tail.
#[derive(Debug, Default)]
pub struct Output {
    pub stdout: Vec<u8>,
    pub stdout_total: u64,
    pub stdout_lines: u64,
    pub stderr: String,
    /// `None` when rex was killed by our guard or by a signal.
    pub code: Option<i32>,
    pub guard_expired: bool,
}

impl Output {
    pub fn truncated(&self) -> bool {
        self.stdout_total > self.stdout.len() as u64
    }
    pub fn stdout_text(&self) -> String {
        crate::store::tail_text(&self.stdout, self.truncated())
    }
    pub fn success(&self) -> bool {
        self.code == Some(0)
    }
}

#[derive(Clone)]
pub struct RexClient {
    bin: PathBuf,
    call_timeout: Duration,
}

#[derive(Debug, PartialEq, Eq)]
pub struct RexInfo {
    pub version: String,
    pub api_revision: u32,
}

#[derive(Debug, Deserialize)]
pub struct NewSession {
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub initial_windows: Vec<InitialWindow>,
}

#[derive(Debug, Deserialize)]
pub struct InitialWindow {
    #[serde(default)]
    pub block_ids: Vec<String>,
}

impl NewSession {
    /// Parse `rex new --json` (l.5882). Unknown fields are ignored.
    pub fn parse(stdout: &str) -> Result<NewSession> {
        let parsed: NewSession =
            serde_json::from_str(stdout.trim()).context("rex new --json was not understood")?;
        if parsed.session_id.is_empty() {
            bail!("rex new --json had no session_id");
        }
        Ok(parsed)
    }
    pub fn block_id(&self) -> Option<&str> {
        self.initial_windows
            .first()
            .and_then(|w| w.block_ids.first())
            .map(String::as_str)
    }
}

/// Rex takes durations like `60s`; whole seconds, at least one.
pub fn rex_duration(d: Duration) -> String {
    let secs = d.as_secs() + u64::from(d.subsec_nanos() > 0);
    format!("{}s", secs.max(1))
}

impl RexClient {
    pub fn new(bin: PathBuf, call_timeout: Duration) -> Self {
        Self { bin, call_timeout }
    }

    /// `[-S host] --timeout T --autostart=false <sub...>`, the whole command line after the binary.
    pub fn argv(host: Option<&str>, timeout: Duration, sub: &[String]) -> Result<Vec<String>> {
        let mut argv = Vec::with_capacity(sub.len() + 5);
        if let Some(h) = host {
            if !valid_label(h) {
                bail!("refusing to pass an unsafe host label to rex");
            }
            argv.push("-S".to_string());
            argv.push(h.to_string());
        }
        argv.push("--timeout".into());
        argv.push(rex_duration(timeout));
        argv.push("--autostart=false".into());
        argv.extend(sub.iter().cloned());
        Ok(argv)
    }

    fn kill_argv(&self, host: &str, session: &str) -> Result<Vec<String>> {
        Self::argv(
            Some(host),
            self.call_timeout,
            &["kill".into(), session.into()],
        )
    }

    /// Last resort on a second Ctrl-C: start `rex kill` and do not wait for it.
    pub fn spawn_kill_detached(&self, host: &str, session: &str) {
        let Ok(argv) = self.kill_argv(host, session) else {
            return;
        };
        let _ = std::process::Command::new(&self.bin)
            .args(argv)
            .env_clear()
            .envs(allowed_env())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }

    async fn exec(&self, argv: Vec<String>, stdout_cap: usize, guard: Duration) -> Result<Output> {
        let mut cmd = Command::new(&self.bin);
        cmd.args(&argv)
            .env_clear()
            .envs(allowed_env())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            // Its own process group, so a terminal Ctrl-C reaches fleet only and
            // cleanup can still run `rex kill`.
            .process_group(0)
            .kill_on_drop(true);
        let mut child = cmd
            .spawn()
            .with_context(|| format!("could not start {}", self.bin.display()))?;
        let stdout = child.stdout.take().context("no stdout pipe")?;
        let stderr = child.stderr.take().context("no stderr pipe")?;
        let work = async {
            let (out, err, status) = tokio::join!(
                read_tail(stdout, stdout_cap),
                read_tail(stderr, 64 * 1024),
                child.wait()
            );
            (out, err, status)
        };
        match tokio::time::timeout(guard, work).await {
            Ok((out, err, status)) => {
                let out = out.context("reading rex stdout")?;
                let err = err.context("reading rex stderr")?;
                let status = status.context("waiting for rex")?;
                Ok(Output {
                    stdout: out.bytes,
                    stdout_total: out.total,
                    stdout_lines: out.lines,
                    stderr: String::from_utf8_lossy(&err.bytes).into_owned(),
                    code: status.code(),
                    guard_expired: false,
                })
            }
            Err(_) => {
                let _ = child.kill().await;
                Ok(Output {
                    guard_expired: true,
                    ..Output::default()
                })
            }
        }
    }

    async fn call(
        &self,
        host: Option<&str>,
        timeout: Duration,
        sub: Vec<String>,
    ) -> Result<Output> {
        let argv = Self::argv(host, timeout, &sub)?;
        self.exec(argv, 1024 * 1024, timeout + Duration::from_secs(5))
            .await
    }

    /// `rex hosts list --json` (l.7277). `-S` does not apply to `rex hosts` (l.7270).
    pub async fn hosts_list(&self) -> Result<Output> {
        self.call(
            None,
            self.call_timeout,
            strings(&["hosts", "list", "--json"]),
        )
        .await
    }

    /// `rex hosts check --json [LABEL...]` (l.7333): all hosts at once, each up to `timeout`.
    pub async fn hosts_check(&self, labels: &[String], timeout: Duration) -> Result<Output> {
        let mut sub = strings(&["hosts", "check", "--json"]);
        sub.extend(labels.iter().cloned());
        self.call(None, timeout, sub).await
    }

    /// `rex whoami --json` (l.7351), for the version only. `None` on any failure.
    pub async fn info(&self) -> Option<RexInfo> {
        let out = self
            .call(None, self.call_timeout, strings(&["whoami", "--json"]))
            .await
            .ok()?;
        if !out.success() {
            return None;
        }
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
        Some(RexInfo {
            version: v.get("rex_version")?.as_str()?.to_string(),
            api_revision: u32::try_from(v.get("api_revision")?.as_u64()?).ok()?,
        })
    }

    /// `rex -S H new LABEL --json --keep-open -- ARGV...` (l.5882). The command is
    /// executed directly, not through a shell (OBSERVED), so `argv` is passed as given.
    pub async fn new_session(&self, host: &str, label: &str, argv: &[String]) -> Result<Output> {
        let mut sub = strings(&["new", label, "--json", "--keep-open", "--"]);
        sub.extend(argv.iter().cloned());
        self.call(Some(host), self.call_timeout, sub).await
    }

    /// `rex -S H wait -s S B --for T --json` (l.6763). Streaming, so the connection
    /// timeout is widened past `--for`; the guard bounds a hung process.
    pub async fn wait(
        &self,
        host: &str,
        session: &str,
        block: &str,
        limit: Duration,
    ) -> Result<Output> {
        let sub = vec![
            "wait".into(),
            "-s".into(),
            session.into(),
            block.into(),
            "--for".into(),
            rex_duration(limit),
            "--json".into(),
        ];
        let timeout = limit + Duration::from_secs(2);
        let argv = Self::argv(Some(host), timeout, &sub)?;
        self.exec(argv, 1024 * 1024, limit + Duration::from_secs(5))
            .await
    }

    /// `rex -S H capture -s S -b B --trim --unwrap` (l.6070). No size flag exists, so the
    /// tail is kept here, at `cap` bytes.
    pub async fn capture(
        &self,
        host: &str,
        session: &str,
        block: &str,
        cap: usize,
    ) -> Result<Output> {
        let sub = strings(&["capture", "-s", session, "-b", block, "--trim", "--unwrap"]);
        let argv = Self::argv(Some(host), self.call_timeout, &sub)?;
        self.exec(argv, cap, self.call_timeout + Duration::from_secs(5))
            .await
    }

    /// `rex -S H kill S` (l.6096). Exit 3 means the id is not (or no longer) a session (OBSERVED).
    pub async fn kill(&self, host: &str, session: &str) -> Result<Output> {
        self.call(Some(host), self.call_timeout, strings(&["kill", session]))
            .await
    }
}

fn strings(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

/// The environment rex needs to find its config and sockets, and nothing else.
/// `REX_BLOCK`, `REX_SESSION`, `REX_CLIENT` and `REX_SERVER` are dropped on purpose:
/// they tie a call to the Rex session fleet happens to run in.
fn allowed_env() -> BTreeMap<String, String> {
    const KEEP: &[&str] = &[
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "LANG",
        "TMPDIR",
        "XDG_RUNTIME_DIR",
        "XDG_CONFIG_HOME",
        "XDG_STATE_HOME",
        "XDG_DATA_HOME",
        "XDG_CACHE_HOME",
        "REX_CONFIG",
        "REX_HOME",
        "REX_RUNTIME_DIR",
    ];
    std::env::vars()
        .filter(|(k, _)| KEEP.contains(&k.as_str()) || k.starts_with("FLEET_SHIM_"))
        .collect()
}

pub struct Tail {
    pub bytes: Vec<u8>,
    pub total: u64,
    pub lines: u64,
}

/// Read to the end, keeping only the last `cap` bytes in memory (never more than `2*cap`).
pub async fn read_tail<R: AsyncRead + Unpin>(mut reader: R, cap: usize) -> std::io::Result<Tail> {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = vec![0u8; 16 * 1024];
    let (mut total, mut lines) = (0u64, 0u64);
    loop {
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        total += n as u64;
        lines += chunk[..n].iter().filter(|&&b| b == b'\n').count() as u64;
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > cap.saturating_mul(2) {
            buf.drain(..buf.len() - cap);
        }
    }
    if buf.len() > cap {
        buf.drain(..buf.len() - cap);
    }
    Ok(Tail {
        bytes: buf,
        total,
        lines,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argv_for_a_host_is_flags_then_subcommand() {
        let argv = RexClient::argv(
            Some("studio"),
            Duration::from_secs(10),
            &strings(&["kill", "session:abc"]),
        )
        .unwrap();
        assert_eq!(
            argv,
            [
                "-S",
                "studio",
                "--timeout",
                "10s",
                "--autostart=false",
                "kill",
                "session:abc"
            ]
        );
    }

    #[test]
    fn argv_without_host_has_no_dash_s() {
        let argv =
            RexClient::argv(None, Duration::from_secs(5), &strings(&["hosts", "list"])).unwrap();
        assert_eq!(
            argv,
            ["--timeout", "5s", "--autostart=false", "hosts", "list"]
        );
    }

    #[test]
    fn unsafe_labels_never_reach_argv() {
        for bad in ["-x", "a b", "a;b", "", "$(id)", "a\nb"] {
            assert!(
                RexClient::argv(Some(bad), Duration::from_secs(1), &[]).is_err(),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn user_command_survives_as_separate_args() {
        let cmd = strings(&["bash", "-c", "echo a; false", "with space"]);
        let mut sub = strings(&["new", "lbl", "--json", "--keep-open", "--"]);
        sub.extend(cmd.iter().cloned());
        let argv = RexClient::argv(Some("h"), Duration::from_secs(1), &sub).unwrap();
        assert_eq!(&argv[argv.len() - 4..], cmd.as_slice());
    }

    #[test]
    fn durations_round_up_to_whole_seconds_and_never_zero() {
        assert_eq!(rex_duration(Duration::from_millis(200)), "1s");
        assert_eq!(rex_duration(Duration::from_secs(60)), "60s");
        assert_eq!(rex_duration(Duration::from_millis(2500)), "3s");
    }

    #[test]
    fn env_is_scrubbed() {
        // SAFETY: tests in this module do not read these variables concurrently.
        unsafe {
            std::env::set_var("REX_BLOCK", "block:x");
            std::env::set_var("AWS_SECRET_ACCESS_KEY", "nope");
        }
        let env = allowed_env();
        assert!(!env.contains_key("REX_BLOCK"));
        assert!(!env.contains_key("AWS_SECRET_ACCESS_KEY"));
        assert!(env.contains_key("PATH"));
    }

    #[test]
    fn new_session_parses_the_observed_shape_and_tolerates_extras() {
        let json = r#"{"session_id":"session:1","extra":true,"initial_windows":[{"window_id":"w","block_ids":["block:9"],"revision":3}]}"#;
        let s = NewSession::parse(json).unwrap();
        assert_eq!(s.session_id, "session:1");
        assert_eq!(s.block_id(), Some("block:9"));
        assert!(NewSession::parse("{}").is_err());
        assert!(NewSession::parse("nope").is_err());
        assert_eq!(
            NewSession::parse(r#"{"session_id":"s"}"#)
                .unwrap()
                .block_id(),
            None
        );
    }

    #[tokio::test]
    async fn read_tail_keeps_only_the_end_and_counts_everything() {
        let data: Vec<u8> = (0..100_000u32)
            .flat_map(|i| format!("{i}\n").into_bytes())
            .collect();
        let total = data.len() as u64;
        let tail = read_tail(&data[..], 1000).await.unwrap();
        assert_eq!(tail.bytes.len(), 1000);
        assert_eq!(tail.total, total);
        assert_eq!(tail.lines, 100_000);
        assert!(data.ends_with(&tail.bytes));
    }

    #[tokio::test]
    async fn read_tail_under_the_cap_keeps_everything() {
        let tail = read_tail(&b"abc\n"[..], 1000).await.unwrap();
        assert_eq!(tail.bytes, b"abc\n");
        assert_eq!((tail.total, tail.lines), (4, 1));
    }

    #[tokio::test]
    async fn a_hung_child_is_killed_at_the_guard() {
        let rex = RexClient::new(PathBuf::from("sleep"), Duration::from_secs(1));
        let started = std::time::Instant::now();
        let out = rex
            .exec(vec!["30".into()], 1024, Duration::from_millis(300))
            .await
            .unwrap();
        assert!(out.guard_expired);
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn huge_stdout_is_capped_at_the_requested_tail() {
        let rex = RexClient::new(PathBuf::from("head"), Duration::from_secs(1));
        // head -c 3000000 /dev/zero: three million bytes, cap 4096.
        let out = rex
            .exec(
                vec!["-c".into(), "3000000".into(), "/dev/zero".into()],
                4096,
                Duration::from_secs(20),
            )
            .await
            .unwrap();
        assert!(out.success());
        assert_eq!(out.stdout.len(), 4096);
        assert_eq!(out.stdout_total, 3_000_000);
        assert!(out.truncated());
    }
}
