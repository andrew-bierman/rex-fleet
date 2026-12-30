//! The state directory: append-only run records and captured output files.
//!
//! ```text
//! <dir>/runs/YYYY-MM-DD.jsonl   one JSON object per line, appended with a single write(2)
//! <dir>/out/<run_id>/<host>.txt captured output, mode 0600
//! ```

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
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

    pub fn day_file(&self, ts_ms: u64) -> PathBuf {
        let date = Local
            .timestamp_millis_opt(i64::try_from(ts_ms).unwrap_or(0))
            .single()
            .unwrap_or_else(Local::now)
            .format("%Y-%m-%d");
        self.root.join("runs").join(format!("{date}.jsonl"))
    }

    pub fn append<T: Serialize>(&self, ts_ms: u64, record: &T) -> Result<()> {
        // Fast path: serialize directly into a pre-sized byte buffer without allocating a
        // `serde_json::Value` DOM when the line already fits within `MAX_LINE_BYTES`.
        let mut line = Vec::with_capacity(512);
        serde_json::to_writer(&mut line, record)?;
        if line.len() >= MAX_LINE_BYTES {
            let mut value = serde_json::to_value(record)?;
            fit_to_limit(&mut value, MAX_LINE_BYTES - 1)?;
            line.clear();
            serde_json::to_writer(&mut line, &value)?;
        }
        line.push(b'\n');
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
            .read(true)
            .mode(0o600)
            .open(&path)
            .with_context(|| format!("opening {}", path.display()))?;
        let locked = file.lock().is_ok();
        let meta = file.metadata()?;
        // `mode` only applies when the file is created; an existing one may be looser.
        if meta.permissions().mode() & 0o077 != 0 {
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .with_context(|| format!("making {} private", path.display()))?;
        }
        // A write cut short by a full disk leaves half a line. Terminate that fragment under
        // the lock before appending our record so the fragment cannot swallow this record and
        // the record write itself still stays within `MAX_LINE_BYTES`.
        if locked && meta.len() > 0 {
            let mut last = [0u8];
            file.seek(SeekFrom::End(-1))?;
            file.read_exact(&mut last)?;
            if last != *b"\n" {
                file.write_all(b"\n")?;
            }
        }
        let written = file.write(&line)?;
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
        let saved = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)
            .and_then(|mut f| f.write_all(text.as_bytes()))
            .and_then(|()| fs::rename(&tmp, self.root.join(&rel)));
        if let Err(e) = saved {
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
        Ok(rel)
    }

    pub fn out_dir(&self, run_id: &str) -> PathBuf {
        self.root.join("out").join(run_id)
    }
}

/// Creates `path` as 0700, or tightens it when it already exists with group or other
/// bits (`mode` only applies on creation). Parents, including the state dir itself,
/// may be the user's own directory and are left as found.
fn mkdir_private(path: &Path) -> Result<()> {
    // Fast path: once a directory already exists (e.g. `out/<run_id>` after host #1), avoid
    // walking every parent component in `DirBuilder::recursive(true)`.
    if let Ok(meta) = fs::metadata(path)
        && meta.is_dir()
    {
        if meta.permissions().mode() & 0o077 != 0 {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))
                .with_context(|| format!("making {} private", path.display()))?;
        }
        return Ok(());
    }
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .with_context(|| format!("creating {}", path.display()))?;
    if fs::metadata(path)?.permissions().mode() & 0o077 != 0 {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("making {} private", path.display()))?;
    }
    Ok(())
}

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
    fn a_half_written_line_does_not_swallow_the_next_record() {
        let t = scratch();
        let store = Store::open(t.path().to_path_buf()).unwrap();
        let ts = 1_795_499_300_000;
        fs::write(store.day_file(ts), "{\"v\":1,\"kind\":\"run_fi").unwrap();
        store.append(ts, &line(1)).unwrap();
        store.append(ts, &line(2)).unwrap();
        let text = fs::read_to_string(store.day_file(ts)).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3, "{text}");
        for l in &lines[1..] {
            serde_json::from_str::<serde_json::Value>(l).unwrap();
        }
    }

    #[test]
    fn a_record_with_an_oversized_free_text_field_is_still_written() {
        #[derive(Serialize)]
        struct Wide {
            #[serde(flatten)]
            common: Common,
            kind: &'static str,
            user: String,
            orphans_killed: Vec<String>,
        }
        let t = scratch();
        let store = Store::open(t.path().to_path_buf()).unwrap();
        let ts = 1_795_499_300_000;
        let wide = Wide {
            common: Common::new(ts, "RUN", "machine"),
            kind: "host_event",
            user: "u".repeat(20_000),
            orphans_killed: (0..300).map(|i| format!("session:{i:040}")).collect(),
        };
        store.append(ts, &wide).unwrap();
        let text = fs::read_to_string(store.day_file(ts)).unwrap();
        assert_eq!(text.lines().count(), 1);
        assert!(text.len() <= MAX_LINE_BYTES, "{}", text.len());
        let v: serde_json::Value = serde_json::from_str(text.trim_end()).unwrap();
        assert_eq!(v["kind"], "host_event");
        assert_eq!(v["orphans_killed_trunc"], true);
    }

    #[test]
    fn day_files_rotate_by_local_date() {
        let t = scratch();
        let store = Store::open(t.path().to_path_buf()).unwrap();
        let day = 86_400_000u64;
        let t0 = 1_795_499_300_000u64;
        assert_ne!(store.day_file(t0), store.day_file(t0 + 2 * day));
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
    fn a_loose_existing_state_dir_is_tightened_on_use() {
        let t = scratch();
        let root = t.path().join("state");
        let ts = 1_795_499_300_000u64;
        let chmod = |p: &Path, m| fs::set_permissions(p, fs::Permissions::from_mode(m)).unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        // As left by a restored backup or `cp -r`: everything world-readable.
        for d in ["runs", "out/RUN"] {
            fs::create_dir_all(root.join(d)).unwrap();
        }
        for d in ["", "runs", "out", "out/RUN"] {
            chmod(&root.join(d), 0o755);
        }
        let day = Store::open(root.clone()).unwrap().day_file(ts);
        fs::write(&day, "{\"old\":true}\n").unwrap();
        chmod(&day, 0o644);

        let store = Store::open(root.clone()).unwrap();
        assert_eq!(mode(&root.join("runs")), 0o700);
        assert_eq!(mode(&root.join("out")), 0o700);
        assert_eq!(
            mode(&day),
            0o644,
            "the day file is tightened on write, not on open"
        );
        store.append(ts, &line(1)).unwrap();
        assert_eq!(mode(&day), 0o600);
        assert_eq!(fs::read_to_string(&day).unwrap().lines().count(), 2);
        let rel = store.write_output("RUN", "alpha", "hello\n").unwrap();
        assert_eq!(mode(&store.out_dir("RUN")), 0o700);
        assert_eq!(mode(&root.join(rel)), 0o600);
        // The state dir itself may be a directory the user chose; its mode is theirs.
        assert_eq!(mode(&root), 0o755);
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

    #[test]
    fn append_starts_a_new_line_after_an_unterminated_fragment() {
        let dir = scratch();
        let store = Store::open(dir.path().to_path_buf()).unwrap();
        let ts = 1_795_499_300_000;
        store.append(ts, &line(1)).unwrap();
        let path = store.day_file(ts);
        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(br#"{"kind":"run_sta"#).unwrap();
        drop(file);
        store.append(ts, &line(2)).unwrap();
        store.append(ts, &line(3)).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 4, "{text}");
        assert_eq!(lines[1], r#"{"kind":"run_sta"#);
        for (i, n) in [(0, 1), (2, 2), (3, 3)] {
            let v: serde_json::Value = serde_json::from_str(lines[i]).unwrap();
            assert_eq!(v["n"], n);
        }
    }

    #[test]
    fn max_size_record_after_unterminated_fragment_stays_whole_and_within_limit() {
        #[derive(Serialize)]
        struct Full {
            #[serde(flatten)]
            common: Common,
            kind: &'static str,
            hosts_selected: Vec<String>,
        }
        let dir = scratch();
        let store = Store::open(dir.path().to_path_buf()).unwrap();
        let ts = 1_795_499_300_000;
        let path = store.day_file(ts);
        fs::write(&path, r#"{"kind":"partial"#).unwrap();
        let rec = Full {
            common: Common::new(ts, "RUN", "machine"),
            kind: "run_start",
            hosts_selected: (0..400).map(|i| format!("host-{i:04}")).collect(),
        };
        store.append(ts, &rec).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "{text}");
        assert_eq!(lines[0], r#"{"kind":"partial"#);
        assert!(lines[1].len() < MAX_LINE_BYTES, "{}", lines[1].len());
        let v: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(v["kind"], "run_start");
        assert_eq!(v["hosts_selected_trunc"], true);
    }
}
