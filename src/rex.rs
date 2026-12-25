//! The only place that builds `rex` command lines.
//!
//! Every call is an argv list (never a shell string) with a short `--timeout` and
//! `--autostart=false`, so a fleet run can neither hang on a dead host nor start a
//! server on one. Docs cites are line numbers in the plain-text export of the public Rex docs (see docs/DESIGN.md).
//! Global options `-S`, `--timeout`, `--autostart`: l.7587.

use std::ffi::OsString;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;

use crate::sanitize::valid_label;

/// The API revision this tool was written against (`rex whoami`, l.7351).
pub const EXPECTED_API_REVISION: u32 = 31;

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

/// SIGKILLs a child's process group when dropped, unless disarmed with `None`. The child
/// was started with `process_group(0)`, so its pid is the group id.
struct GroupKill(Option<u32>);

impl Drop for GroupKill {
    fn drop(&mut self) {
        if let Some(pid) = self.0.take().and_then(|pid| i32::try_from(pid).ok())
            && pid > 1
        {
            // SAFETY: `kill` takes plain integers. The id cannot name another group: it
            // stays reserved until the child is reaped and every member of its group is gone.
            unsafe {
                libc::kill(-pid, libc::SIGKILL);
            }
        }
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

/// `session:` or `block:` followed by a uuid-like tail (OBSERVED: `session:01a20c40-7a59-...`).
/// Ids come from a remote machine and are placed in later argv, so anything else is refused.
fn valid_id(id: &str, prefix: &str) -> bool {
    id.len() <= 80
        && id
            .strip_prefix(prefix)
            .is_some_and(|t| !t.is_empty() && t.chars().all(|c| c.is_ascii_hexdigit() || c == '-'))
}

pub fn valid_session_id(id: &str) -> bool {
    valid_id(id, "session:")
}

pub fn valid_block_id(id: &str) -> bool {
    valid_id(id, "block:")
}

impl NewSession {
    /// Parse `rex new --json` (l.5882). Unknown fields are ignored. Ids that do not have the
    /// observed shape are a protocol error: they would otherwise reach later `rex` argv.
    pub fn parse(stdout: &str) -> Result<NewSession> {
        let parsed: NewSession =
            serde_json::from_str(stdout.trim()).context("rex new --json was not understood")?;
        if parsed.session_id.is_empty() {
            bail!("rex new --json had no session_id");
        }
        if !valid_session_id(&parsed.session_id) {
            bail!("rex new --json returned a session id of an unexpected shape");
        }
        if let Some(b) = parsed.block_id()
            && !valid_block_id(b)
        {
            bail!("rex new --json returned a block id of an unexpected shape");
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

/// Sessions in `rex ls --json` output whose label is `label`. `None` if it cannot be read.
pub fn sessions_with_label(json: &str, label: &str) -> Option<Vec<String>> {
    let v: serde_json::Value = serde_json::from_str(json.trim()).ok()?;
    let list = v.get("sessions")?.as_array()?;
    Some(
        list.iter()
            .filter(|s| s.get("label").and_then(|l| l.as_str()) == Some(label))
            .filter_map(|s| s.get("session_id")?.as_str())
            .filter(|id| valid_session_id(id))
            .map(String::from)
            .collect(),
    )
}

/// Rex takes durations like `60s`; whole seconds, at least one.
pub fn rex_duration(d: Duration) -> String {
    format!("{}s", whole_secs(d))
}

/// The seconds `rex_duration` asks for, so messages name the limit that really applied.
pub fn whole_secs(d: Duration) -> u64 {
    (d.as_secs() + u64::from(d.subsec_nanos() > 0)).max(1)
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

    /// `--` ends flag parsing, so an id can never be read as a flag (the id is validated too).
    fn kill_argv(&self, host: &str, session: &str) -> Result<Vec<String>> {
        if !valid_session_id(session) {
            bail!("refusing to pass an unexpected session id to rex");
        }
        Self::argv(
            Some(host),
            self.call_timeout,
            &["kill".into(), "--".into(), session.into()],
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
            // Its own process group, so the terminal's Ctrl-C does not take it down too.
            .process_group(0)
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
        // `kill_on_drop` and `Child::kill` signal one pid. When `rex` is a wrapper script
        // the real process is another member of the group and would outlive a guard expiry
        // or a cancelled call, so the whole group is killed unless the call finished.
        let mut group = GroupKill(child.id());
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
                group.0 = None;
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
                drop(group);
                let _ = child.kill().await;
                Ok(Output {
                    guard_expired: true,
                    ..Output::default()
                })
            }
        }
    }

    /// The longest a `rex new` call can take before its guard cuts it off.
    pub fn new_guard(&self) -> Duration {
        self.call_timeout + Duration::from_secs(5)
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

    /// `rex -S H new LABEL --json --keep-open -- ARGV...` (l.5882). `argv` arrives exactly as
    /// given; the host's login shell only supplies its environment (OBSERVED, rex 1.0.1).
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
        if !valid_session_id(session) || !valid_block_id(block) {
            bail!("refusing to pass unexpected ids to rex");
        }
        let sub = vec![
            "wait".into(),
            format!("--session={session}"),
            "--for".into(),
            rex_duration(limit),
            "--json".into(),
            "--".into(),
            block.into(),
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
        if !valid_session_id(session) || !valid_block_id(block) {
            bail!("refusing to pass unexpected ids to rex");
        }
        let sub = vec![
            "capture".into(),
            format!("--session={session}"),
            format!("--block={block}"),
            "--trim".into(),
            "--unwrap".into(),
        ];
        let argv = Self::argv(Some(host), self.call_timeout, &sub)?;
        self.exec(argv, cap, self.call_timeout + Duration::from_secs(5))
            .await
    }

    /// `rex -S H kill S` (l.6096). Exit 3 means the id is not (or no longer) a session (OBSERVED).
    pub async fn kill(&self, host: &str, session: &str) -> Result<Output> {
        let argv = self.kill_argv(host, session)?;
        self.exec(
            argv,
            1024 * 1024,
            self.call_timeout + Duration::from_secs(5),
        )
        .await
    }

    /// `rex -S H ls --json` (docs l.5895; OBSERVED shape
    /// `{"sessions":[{"session_id","label"}]}`). Read-only. Used to find sessions a failed
    /// `new` may have left behind.
    pub async fn sessions(&self, host: &str) -> Result<Output> {
        self.call(Some(host), self.call_timeout, strings(&["ls", "--json"]))
            .await
    }
}

fn strings(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

/// The environment rex needs to find its config and sockets, and nothing else.
/// `REX_BLOCK`, `REX_SESSION`, `REX_CLIENT` and `REX_SERVER` are dropped on purpose:
/// they tie a call to the Rex session fleet happens to run in.
fn allowed_env() -> Vec<(OsString, OsString)> {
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
    // Not `vars()`: that panics when any variable, even one dropped here, is not UTF-8.
    std::env::vars_os()
        .filter(|(k, _)| {
            k.to_str()
                .is_some_and(|k| KEEP.contains(&k) || k.starts_with("FLEET_SHIM_"))
        })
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
            &strings(&["kill", "--", "session:abc"]),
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
                "--",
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
        let has = |name: &str| env.iter().any(|(k, _)| k == name);
        assert!(!has("REX_BLOCK"));
        assert!(!has("AWS_SECRET_ACCESS_KEY"));
        assert!(has("PATH"));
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
            NewSession::parse(r#"{"session_id":"session:5"}"#)
                .unwrap()
                .block_id(),
            None
        );
    }

    #[test]
    fn ids_from_a_remote_must_have_the_observed_shape() {
        for bad in [
            "--version",
            "-s",
            "session:",
            "session:--help",
            "block:1",
            "session:a b",
            "",
        ] {
            assert!(!valid_session_id(bad), "{bad:?}");
        }
        assert!(valid_session_id(
            "session:01a20c40-7a59-7cfb-bbcc-712b3ed9a32c"
        ));
        assert!(valid_block_id("block:01a20c40-7a5a-7060-a993-d7722c4b3096"));
        let hostile = r#"{"session_id":"--version","initial_windows":[{"block_ids":["--help"]}]}"#;
        assert!(NewSession::parse(hostile).is_err());
        let hostile_block =
            r#"{"session_id":"session:1","initial_windows":[{"block_ids":["--help"]}]}"#;
        assert!(NewSession::parse(hostile_block).is_err());
    }

    #[test]
    fn kill_wait_capture_argv_end_flags_before_ids() {
        let rex = RexClient::new(PathBuf::from("rex"), Duration::from_secs(1));
        let k = rex.kill_argv("h", "session:1").unwrap();
        assert_eq!(&k[k.len() - 3..], ["kill", "--", "session:1"]);
        assert!(rex.kill_argv("h", "--version").is_err());
    }

    #[test]
    fn sessions_are_picked_by_label_and_validated() {
        let json = r#"{"sessions":[{"session_id":"session:a1","label":"mine"},{"session_id":"session:b2","label":"other"},{"session_id":"--x","label":"mine"}]}"#;
        assert_eq!(
            sessions_with_label(json, "mine"),
            Some(vec!["session:a1".to_string()])
        );
        assert_eq!(sessions_with_label("nope", "mine"), None);
        assert_eq!(sessions_with_label("{}", "mine"), None);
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
