//! The state directory: append-only run records and captured output files.
//!
//! ```text
//! <dir>/runs/YYYY-MM-DD.jsonl   one JSON object per line, appended with a single write(2)
//! <dir>/out/<run_id>/<host>.txt captured output, mode 0600
//! ```

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use chrono::{Local, TimeZone};
use serde::Serialize;

use crate::records::fit_to_limit;

/// Lines stay under this so one `write` stays whole.
pub const MAX_LINE_BYTES: usize = 4096;

#[derive(Debug, Clone)]
pub struct Store {
    root: PathBuf,
}

impl Store {
    /// `$REX_FLEET_DIR`, else `${XDG_STATE_HOME:-~/.local/state}/rex-fleet/`.
    pub fn default_dir() -> Result<PathBuf> {
        if let Some(dir) = std::env::var_os("REX_FLEET_DIR").filter(|d| !d.is_empty()) {
            return Ok(PathBuf::from(dir));
        }
        let dirs = directories::ProjectDirs::from("", "", "rex-fleet")
            .context("cannot work out a home directory for the state dir")?;
        let base = dirs.state_dir().unwrap_or_else(|| dirs.data_local_dir());
        Ok(base.to_path_buf())
    }

    pub fn open(root: PathBuf) -> Result<Self> {
        mkdir_private(&root.join("runs"))?;
        mkdir_private(&root.join("out"))?;
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The day file for an event at `ts_ms`, by local date.
    pub fn day_file(&self, ts_ms: u64) -> PathBuf {
        let date = Local
            .timestamp_millis_opt(i64::try_from(ts_ms).unwrap_or(0))
            .single()
            .unwrap_or_else(Local::now)
            .format("%Y-%m-%d");
        self.root.join("runs").join(format!("{date}.jsonl"))
    }

    /// Append one record as one line with one `write`.
    pub fn append<T: Serialize>(&self, ts_ms: u64, record: &T) -> Result<()> {
        let mut value = serde_json::to_value(record)?;
        fit_to_limit(&mut value, MAX_LINE_BYTES - 1)?;
        let mut line = serde_json::to_string(&value)?;
        line.push('\n');
        if line.len() > MAX_LINE_BYTES {
            bail!(
                "record is {} bytes after trimming, over {MAX_LINE_BYTES}",
                line.len()
            );
        }
        let path = self.day_file(ts_ms);
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&path)
            .with_context(|| format!("opening {}", path.display()))?;
        let written = file.write(line.as_bytes())?;
        if written != line.len() {
            bail!(
                "short write to {} ({written} of {} bytes)",
                path.display(),
                line.len()
            );
        }
        Ok(())
    }

    /// Write captured output; returns the path relative to the state dir (`output_ref`).
    /// `host` must already be a valid label (it becomes a filename).
    pub fn write_output(&self, run_id: &str, host: &str, text: &str) -> Result<String> {
        if !crate::sanitize::valid_label(host) {
            bail!("refusing to use an unsafe host label as a filename");
        }
        let rel = format!("out/{run_id}/{host}.txt");
        let dir = self.root.join("out").join(run_id);
        mkdir_private(&dir)?;
        let tmp = dir.join(format!(".{host}.txt.tmp"));
        {
            let mut f = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(text.as_bytes())?;
        }
        fs::rename(&tmp, self.root.join(&rel))?;
        Ok(rel)
    }

    pub fn out_dir(&self, run_id: &str) -> PathBuf {
        self.root.join("out").join(run_id)
    }
}

fn mkdir_private(path: &Path) -> Result<()> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .with_context(|| format!("creating {}", path.display()))
}

/// Captured bytes as text. When the front was cut off, drop the partial character it left.
pub fn tail_text(bytes: &[u8], truncated: bool) -> String {
    let mut start = 0;
    if truncated {
        while start < bytes.len() && start < 4 && (bytes[start] & 0xC0) == 0x80 {
            start += 1;
        }
    }
    String::from_utf8_lossy(&bytes[start..]).into_owned()
}

/// At about this many lines Rex's scrollback starts dropping the oldest ones
/// (docs: about 100k lines, OBSERVED 95,714 kept of 200,000).
pub const SCROLLBACK_WARN_LINES: u64 = 90_000;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::records::Common;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;

    fn scratch() -> tempfile::TempDir {
        let root = PathBuf::from(std::env::var("HOME").unwrap()).join(".cache/rex-fleet/tmp");
        fs::create_dir_all(&root).unwrap();
        tempfile::Builder::new()
            .prefix("store-")
            .tempdir_in(root)
            .unwrap()
    }

    #[derive(Serialize)]
    struct Line {
        #[serde(flatten)]
        common: Common,
        kind: &'static str,
        n: u32,
    }

    fn line(n: u32) -> Line {
        Line {
            common: Common::new(1_795_499_300_000, "RUN", "machine"),
            kind: "host_event",
            n,
        }
    }

    #[test]
    fn day_files_rotate_by_local_date() {
        let t = scratch();
        let store = Store::open(t.path().to_path_buf()).unwrap();
        let day = 86_400_000u64;
        let t0 = 1_795_499_300_000u64;
        assert_ne!(store.day_file(t0), store.day_file(t0 + 2 * day));
        assert_eq!(store.day_file(t0), store.day_file(t0));
        let name = store
            .day_file(t0)
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let expect = Local
            .timestamp_millis_opt(t0 as i64)
            .unwrap()
            .format("%Y-%m-%d.jsonl")
            .to_string();
        assert_eq!(name, expect);
    }

    #[test]
    fn concurrent_writers_produce_only_whole_valid_lines() {
        let t = scratch();
        let store = Arc::new(Store::open(t.path().to_path_buf()).unwrap());
        let handles: Vec<_> = (0..16)
            .map(|w| {
                let s = store.clone();
                std::thread::spawn(move || {
                    for i in 0..100 {
                        s.append(1_795_499_300_000, &line(w * 1000 + i)).unwrap();
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        let text = fs::read_to_string(store.day_file(1_795_499_300_000)).unwrap();
        let mut seen = std::collections::BTreeSet::new();
        for l in text.lines() {
            let v: serde_json::Value = serde_json::from_str(l).expect("whole line");
            seen.insert(v["n"].as_u64().unwrap());
        }
        assert_eq!(seen.len(), 1600);
    }

    #[test]
    fn modes_are_private() {
        let t = scratch();
        let store = Store::open(t.path().to_path_buf()).unwrap();
        store.append(1_795_499_300_000, &line(1)).unwrap();
        let rel = store.write_output("RUN", "alpha", "hello\n").unwrap();
        let mode = |p: PathBuf| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(store.day_file(1_795_499_300_000)), 0o600);
        assert_eq!(mode(store.root().join(&rel)), 0o600);
        assert_eq!(mode(store.root().join("runs")), 0o700);
        assert_eq!(mode(store.out_dir("RUN")), 0o700);
    }

    #[test]
    fn output_ref_is_relative_and_resolves() {
        let t = scratch();
        let store = Store::open(t.path().to_path_buf()).unwrap();
        let rel = store.write_output("RUN", "a.b-c", "text").unwrap();
        assert_eq!(rel, "out/RUN/a.b-c.txt");
        assert_eq!(fs::read_to_string(store.root().join(rel)).unwrap(), "text");
        assert!(
            fs::read_dir(store.out_dir("RUN")).unwrap().all(|e| !e
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".tmp"))
        );
    }

    #[test]
    fn unsafe_host_never_becomes_a_filename() {
        let t = scratch();
        let store = Store::open(t.path().to_path_buf()).unwrap();
        assert!(store.write_output("RUN", "../escape", "x").is_err());
    }

    #[test]
    fn tail_text_drops_a_cut_character() {
        let s = "ééé";
        let bytes = &s.as_bytes()[1..]; // starts mid-character
        assert_eq!(tail_text(bytes, true), "éé");
        assert_eq!(tail_text(s.as_bytes(), false), "ééé");
    }
}
