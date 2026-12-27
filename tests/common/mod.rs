//! Harness: throwaway local Rex servers plus the fake-rex shim.
//!
//! Nothing here touches the live Rex server or any remote host. Every session is
//! created on an isolated server started under a private temporary root and labelled
//! "fleet-test"; each server is stopped and its directory deleted on drop.
#![allow(dead_code)]

use std::env;
use std::fs;
use std::os::unix::net::SocketAddr;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

pub const LABEL: &str = "fleet-test";

pub fn rex_available() -> bool {
    Command::new("rex")
        .arg("--help")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Skip with a clear message when `rex` is not installed.
#[macro_export]
macro_rules! need_rex {
    () => {
        if !common::rex_available() {
            eprintln!("SKIPPED: `rex` is not on PATH, so the end-to-end test cannot run");
            return;
        }
    };
}

fn isolate(command: &mut Command, home: &Path) {
    command
        .env_clear()
        .env("PATH", std::env::var_os("PATH").expect("PATH"))
        .env("HOME", home)
        .env("SHELL", "/bin/sh")
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_CACHE_HOME", home.join("cache"))
        .env("XDG_DATA_HOME", home.join("data"))
        .env("XDG_STATE_HOME", home.join("state-home"))
        .env("XDG_RUNTIME_DIR", home)
        // Rex finds its home server (and so the live host list) through this one.
        .env("REX_RUNTIME_DIR", home)
        .env("TMPDIR", home)
        .current_dir(home);
}

pub struct Server {
    dir: PathBuf,
    pub url: String,
    child: Child,
}

impl Server {
    pub fn start(dir: PathBuf, max_sessions: Option<u32>, max_blocks: Option<u32>) -> Server {
        let sock = dir.join("s.sock");
        SocketAddr::from_pathname(&sock).unwrap_or_else(|err| {
            panic!(
                "cannot use Rex test socket {}: {err}. Set REX_FLEET_TEST_TMPDIR to a shorter path",
                sock.display()
            )
        });
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("empty.lua"), "").unwrap();
        let url = format!("unix://{}", sock.display());
        let log = fs::File::create(dir.join("server.log")).unwrap();
        let mut cmd = Command::new("rex");
        isolate(&mut cmd, &dir);
        cmd.args([
            "--autostart=false",
            "server",
            "run",
            "--listen",
            &url,
            "--state-dir",
        ])
        .arg(dir.join("state"))
        .arg("--config")
        .arg(dir.join("empty.lua"))
        .args(["--restore=false", "--tailscale=false", "--no-fs"]);
        if let Some(n) = max_sessions {
            cmd.args(["--max-sessions", &n.to_string()]);
        }
        if let Some(n) = max_blocks {
            cmd.args(["--max-blocks", &n.to_string()]);
        }
        let child = cmd
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .expect("start isolated rex server");
        let server = Server { dir, url, child };
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if sock.exists() {
                let out = server.rex(&["whoami", "--json"]);
                if out.status.success() {
                    let identity: Value = serde_json::from_slice(&out.stdout).unwrap();
                    assert_eq!(identity["endpoint"], server.url);
                    assert_eq!(identity["pid"], server.child.id());
                    assert_eq!(identity["session_count"], 0);
                    assert_eq!(identity["tailscale"]["state"], "disabled");
                    return server;
                }
            }
            assert!(
                Instant::now() < deadline,
                "isolated rex server did not come up; see {}",
                server.dir.join("server.log").display()
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    pub fn rex(&self, args: &[&str]) -> std::process::Output {
        let mut cmd = Command::new("rex");
        isolate(&mut cmd, &self.dir);
        cmd.args(["-S", &self.url, "--autostart=false", "--timeout", "10s"])
            .args(args)
            .stdin(Stdio::null())
            .output()
            .expect("run rex")
    }

    pub fn sessions(&self) -> Vec<String> {
        let out = self.rex(&["ls", "-q"]);
        assert!(
            out.status.success(),
            "rex ls failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::to_string)
            .filter(|l| !l.is_empty())
            .collect()
    }

    pub fn wait_sessions(&self, n: usize, within: Duration) -> bool {
        let deadline = Instant::now() + within;
        while Instant::now() < deadline {
            if self.sessions().len() == n {
                return true;
            }
            std::thread::sleep(Duration::from_millis(150));
        }
        false
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.rex(&["server", "stop"]);
        for _ in 0..50 {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

pub struct Out {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
    pub elapsed: Duration,
}

#[derive(Debug)]
pub struct Call {
    pub host: String,
    pub sub: String,
    pub args: String,
}

/// One test's world: a scratch dir, isolated servers, fixtures, and the shim wiring.
pub struct Lab {
    pub root: PathBuf,
    _scratch: tempfile::TempDir,
    pub servers: Vec<Server>,
    map: Vec<(String, usize)>,
}

impl Lab {
    pub fn new() -> Lab {
        let parent = env::var_os("REX_FLEET_TEST_TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                let home = env::var_os("HOME").expect("HOME");
                let dir = PathBuf::from(home).join(".cache/rex-e2e");
                fs::create_dir_all(&dir).unwrap();
                dir
            });
        assert!(
            !parent.starts_with("/tmp"),
            "REX_FLEET_TEST_TMPDIR must not be in /tmp, which may be RAM"
        );
        assert!(
            parent.is_absolute()
                && parent
                    .to_str()
                    .is_some_and(|path| !path.bytes().any(|byte| byte.is_ascii_whitespace())),
            "REX_FLEET_TEST_TMPDIR must be an absolute UTF-8 path without whitespace"
        );
        let scratch = tempfile::Builder::new()
            .prefix("rex-fleet-")
            .tempdir_in(&parent)
            .unwrap_or_else(|err| {
                panic!(
                    "cannot create Rex test lab under {}: {err}",
                    parent.display()
                )
            });
        let lab = Lab {
            root: scratch.path().to_path_buf(),
            _scratch: scratch,
            servers: Vec::new(),
            map: Vec::new(),
        };
        lab.write_hosts(&[]);
        lab.write_check(r#"{"hosts":[]}"#);
        lab
    }

    pub fn add_server(&mut self, max_sessions: Option<u32>, max_blocks: Option<u32>) -> usize {
        let idx = self.servers.len();
        self.servers.push(Server::start(
            self.root.join(format!("srv{idx}")),
            max_sessions,
            max_blocks,
        ));
        idx
    }

    /// Make the logical host `label` mean server `idx`, and list it in `hosts list`.
    pub fn host(&mut self, label: &str, idx: usize) {
        self.map.push((label.to_string(), idx));
        self.write_map();
        let labels: Vec<String> = self.map.iter().map(|(l, _)| l.clone()).collect();
        let refs: Vec<&str> = labels.iter().map(String::as_str).collect();
        self.write_hosts(&refs);
        let rows: Vec<Value> = labels
            .iter()
            .map(|l| serde_json::json!({"label": l, "status": "reachable"}))
            .collect();
        self.write_check(&serde_json::json!({ "hosts": rows }).to_string());
    }

    fn write_map(&self) {
        let text: String = self
            .map
            .iter()
            .map(|(l, i)| format!("{l} {}\n", self.servers[*i].url))
            .collect();
        fs::write(self.root.join("map"), text).unwrap();
    }

    pub fn write_hosts(&self, labels: &[&str]) {
        let hosts: Vec<Value> = labels
            .iter()
            .map(|l| serde_json::json!({"id": format!("host:{l}"), "label": l, "endpoints": [format!("{l}.example.ts.net")]}))
            .collect();
        let json = serde_json::json!({
            "home": {"label": "", "endpoint": "unix:///nowhere", "this_machine": true, "reached": true},
            "hosts": hosts, "warnings": []
        });
        fs::write(self.root.join("hosts_list.json"), json.to_string()).unwrap();
    }

    pub fn write_check(&self, raw: &str) {
        fs::write(self.root.join("hosts_check.json"), raw).unwrap();
    }

    pub fn state_dir(&self) -> PathBuf {
        self.root.join("state")
    }

    pub fn command(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_fleet"));
        isolate(&mut c, &self.root);
        c.arg("run")
            .args(args)
            .env(
                "FLEET_REX_BIN",
                concat!(env!("CARGO_MANIFEST_DIR"), "/tests/shim/fake-rex"),
            )
            .env("FLEET_SHIM_MAP", self.root.join("map"))
            .env("FLEET_SHIM_ROOT", &self.root)
            .env("FLEET_SHIM_HOSTS_LIST", self.root.join("hosts_list.json"))
            .env("FLEET_SHIM_HOSTS_CHECK", self.root.join("hosts_check.json"))
            .env("FLEET_SHIM_CALLS", self.root.join("calls.tsv"))
            .env("REX_FLEET_DIR", self.state_dir())
            .env("FLEET_SESSION_LABEL", LABEL)
            .stdin(Stdio::null());
        // A disposition of "ignore" survives exec. Whoever started `cargo test` (nohup, a
        // detached job runner) may have SIGHUP ignored, and fleet then rightly ignores it too.
        // Start every run with the default, so a test sees the same fleet in any launcher.
        // SAFETY: signal(2) is async-signal-safe, as `pre_exec` requires.
        unsafe {
            c.pre_exec(|| {
                libc::signal(libc::SIGHUP, libc::SIG_DFL);
                Ok(())
            });
        }
        c
    }

    pub fn run(&self, args: &[&str]) -> Out {
        let started = Instant::now();
        let o = self.command(args).output().expect("run fleet");
        Out {
            code: o.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
            elapsed: started.elapsed(),
        }
    }

    pub fn calls(&self) -> Vec<Call> {
        let Ok(text) = fs::read_to_string(self.root.join("calls.tsv")) else {
            return Vec::new();
        };
        text.lines()
            .filter_map(|l| {
                let mut p = l.splitn(3, '\t');
                Some(Call {
                    host: p.next()?.into(),
                    sub: p.next()?.into(),
                    args: p.next().unwrap_or_default().into(),
                })
            })
            .collect()
    }

    pub fn calls_to(&self, host: &str) -> Vec<String> {
        self.calls()
            .into_iter()
            .filter(|c| c.host == host)
            .map(|c| c.sub)
            .collect()
    }

    /// Most hosts between `new` and the end of `kill` at the same moment.
    pub fn max_in_flight(&self) -> usize {
        let (mut cur, mut max) = (0_i32, 0_i32);
        for call in self.calls() {
            match call.sub.as_str() {
                "new" => cur += 1,
                "kill-done" => cur -= 1,
                _ => continue,
            }
            max = max.max(cur);
        }
        max as usize
    }

    /// Every record in the state dir, in file order. Panics on a line that is not JSON.
    pub fn records(&self) -> Vec<Value> {
        let mut out = Vec::new();
        let Ok(dir) = fs::read_dir(self.state_dir().join("runs")) else {
            return out;
        };
        let mut files: Vec<_> = dir.map(|e| e.unwrap().path()).collect();
        files.sort();
        for f in files {
            for line in fs::read_to_string(&f).unwrap().lines() {
                assert!(line.len() < 4096, "line over 4 KiB");
                out.push(
                    serde_json::from_str(line).unwrap_or_else(|e| panic!("bad line {line:?}: {e}")),
                );
            }
        }
        out
    }

    pub fn events(&self) -> Vec<Value> {
        self.records()
            .into_iter()
            .filter(|r| r["kind"] == "host_event")
            .collect()
    }

    pub fn event(&self, host: &str) -> Value {
        self.events()
            .into_iter()
            .find(|e| e["host"] == host)
            .unwrap_or_else(|| panic!("no host_event for {host}"))
    }

    pub fn finish(&self) -> Value {
        self.records()
            .into_iter()
            .rev()
            .find(|r| r["kind"] == "run_finish")
            .expect("run_finish")
    }

    pub fn output_of(&self, event: &Value) -> String {
        let rel = event["output_ref"].as_str().expect("output_ref");
        fs::read_to_string(self.state_dir().join(rel)).unwrap()
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        self.servers.clear();
    }
}
