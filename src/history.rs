//! Reading the run records back. Read-only: nothing here creates, locks or repairs a file.
//!
//! The day files are append-only and may hold half a line (a full disk), lines from a newer
//! fleet, or a run with no `run_finish` (still running, or killed). None of that is an error:
//! a line that cannot be used is counted and skipped.

use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::{fs, io};

use anyhow::{Context, Result};
use chrono::{Days, Local, NaiveDate, TimeZone};
use serde::Deserialize;
use serde_json::Value;
use ulid::Ulid;

use crate::records::RECORD_VERSION;
use crate::result::{Counts, HostResult, State};
use crate::sanitize::valid_label;

/// What `run_start` says. Every field may be missing in a record from another version.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Start {
    pub ts: u64,
    pub host_machine: String,
    pub user: String,
    pub cmd: Vec<String>,
    pub cmd_trunc: bool,
    pub hosts_selected: Vec<String>,
    pub hosts_selected_trunc: bool,
    pub parallel: u64,
    pub timeout_ms: u64,
    pub keep_panes: bool,
    pub fleet_version: Option<String>,
    pub rex_version: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Finish {
    pub duration_ms: u64,
    pub counts: Counts,
    pub exit: i32,
    pub interrupted: bool,
}

/// Just the fields needed to route a line, borrowed from the line itself.
/// Anything that cannot be borrowed (an escape, or an unusual field type) falls
/// back to `add_slow`, which parses through `Value` exactly as before.
#[derive(Debug, Deserialize)]
struct Header<'a> {
    v: u64,
    #[serde(borrow)]
    run_id: &'a str,
    #[serde(borrow)]
    kind: &'a str,
    #[serde(default, borrow)]
    event: Option<&'a str>,
}

/// Borrowed form of `Start`, used to validate records that are then dropped.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct StartRef<'a> {
    ts: u64,
    #[serde(borrow)]
    host_machine: &'a str,
    #[serde(borrow)]
    user: &'a str,
    #[serde(borrow)]
    cmd: Vec<&'a str>,
    cmd_trunc: bool,
    #[serde(borrow)]
    hosts_selected: Vec<&'a str>,
    hosts_selected_trunc: bool,
    parallel: u64,
    timeout_ms: u64,
    keep_panes: bool,
    #[serde(borrow)]
    fleet_version: Option<&'a str>,
    #[serde(borrow)]
    rex_version: Option<&'a str>,
}

impl StartRef<'_> {
    fn owned(self) -> Start {
        Start {
            ts: self.ts,
            host_machine: self.host_machine.into(),
            user: self.user.into(),
            cmd: self.cmd.into_iter().map(str::to_owned).collect(),
            cmd_trunc: self.cmd_trunc,
            hosts_selected: self.hosts_selected.into_iter().map(str::to_owned).collect(),
            hosts_selected_trunc: self.hosts_selected_trunc,
            parallel: self.parallel,
            timeout_ms: self.timeout_ms,
            keep_panes: self.keep_panes,
            fleet_version: self.fleet_version.map(str::to_owned),
            rex_version: self.rex_version.map(str::to_owned),
        }
    }
}

/// Borrowed form of a host event. Validation and the kept-record path share it.
#[derive(Debug, Deserialize)]
struct EventRef<'a> {
    #[serde(borrow)]
    host: &'a str,
    state: State,
    #[serde(default)]
    exit_code: Option<i32>,
    #[serde(default)]
    duration_ms: u64,
    #[serde(default, borrow)]
    output_ref: Option<&'a str>,
    #[serde(default)]
    output_bytes: u64,
    #[serde(default)]
    truncated: bool,
    #[serde(default)]
    scrollback_possibly_dropped: bool,
    #[serde(default, borrow)]
    error: Option<&'a str>,
    /// Kept as JSON: a kind this version does not know must not lose the event.
    #[serde(default)]
    error_kind: Value,
    #[serde(default, borrow)]
    session: Option<&'a str>,
    #[serde(default, borrow)]
    block: Option<&'a str>,
    #[serde(default)]
    killed: bool,
    #[serde(default, borrow)]
    kill_error: Option<&'a str>,
    #[serde(default, borrow)]
    orphans_killed: Vec<&'a str>,
    #[serde(default, borrow)]
    orphan_warning: Option<&'a str>,
}

impl EventRef<'_> {
    fn host_record(self, raw: Value) -> HostRecord {
        HostRecord {
            ts: raw.get("ts").and_then(Value::as_u64).unwrap_or(0),
            result: HostResult {
                exit_code: self.exit_code,
                duration_ms: self.duration_ms,
                output_ref: self.output_ref.map(str::to_owned),
                output_bytes: self.output_bytes,
                truncated: self.truncated,
                scrollback_possibly_dropped: self.scrollback_possibly_dropped,
                error: self.error.map(str::to_owned),
                error_kind: serde_json::from_value(self.error_kind).ok(),
                session: self.session.map(str::to_owned),
                block: self.block.map(str::to_owned),
                killed: self.killed,
                kill_error: self.kill_error.map(str::to_owned),
                orphans_killed: self.orphans_killed.into_iter().map(str::to_owned).collect(),
                orphan_warning: self.orphan_warning.map(str::to_owned),
                ..HostResult::new(self.host, self.state)
            },
            raw,
        }
    }
}

#[derive(Debug, Deserialize)]
struct Event {
    host: String,
    state: State,
    #[serde(default)]
    exit_code: Option<i32>,
    #[serde(default)]
    duration_ms: u64,
    #[serde(default)]
    output_ref: Option<String>,
    #[serde(default)]
    output_bytes: u64,
    #[serde(default)]
    truncated: bool,
    #[serde(default)]
    scrollback_possibly_dropped: bool,
    #[serde(default)]
    error: Option<String>,
    /// Kept as JSON: a kind this version does not know must not lose the event.
    #[serde(default)]
    error_kind: Value,
    #[serde(default)]
    session: Option<String>,
    #[serde(default)]
    block: Option<String>,
    #[serde(default)]
    killed: bool,
    #[serde(default)]
    kill_error: Option<String>,
    #[serde(default)]
    orphans_killed: Vec<String>,
    #[serde(default)]
    orphan_warning: Option<String>,
}

/// One host's result, with the record it came from.
#[derive(Debug, Clone)]
pub struct HostRecord {
    /// When the result was recorded (epoch ms).
    pub ts: u64,
    pub result: HostResult,
    /// The record as written, so JSON output keeps fields this version does not know.
    pub raw: Value,
}

#[derive(Debug, Clone, Default)]
pub struct Run {
    pub run_id: String,
    pub start: Option<Start>,
    pub finish: Option<Finish>,
    pub hosts: Vec<HostRecord>,
}

impl Run {
    /// Epoch ms. Without a `run_start` line the id still says when the run began.
    pub fn started_ms(&self) -> u64 {
        match &self.start {
            Some(s) if s.ts > 0 => s.ts,
            _ => id_time_ms(&self.run_id),
        }
    }

    pub fn results(&self) -> Vec<HostResult> {
        self.hosts.iter().map(|h| h.result.clone()).collect()
    }

    /// The final counts, or what has been recorded so far.
    pub fn counts(&self) -> Counts {
        match &self.finish {
            Some(f) => f.counts,
            None => Counts::of(&self.results()),
        }
    }

    /// Records are in the order hosts finished. Put them in the order the run listed them,
    /// as its own summary did.
    pub fn sort_as_selected(&mut self) {
        let Some(start) = &self.start else { return };
        let place: std::collections::HashMap<&str, usize> = start
            .hosts_selected
            .iter()
            .enumerate()
            .map(|(i, h)| (h.as_str(), i))
            .collect();
        self.hosts.sort_by_key(|h| {
            place
                .get(h.result.host.as_str())
                .copied()
                .unwrap_or(usize::MAX)
        });
    }

    /// Selected hosts with no result: not finished yet, or lost with a killed fleet.
    pub fn without_result(&self) -> Vec<&str> {
        let done: std::collections::HashSet<&str> =
            self.hosts.iter().map(|h| h.result.host.as_str()).collect();
        self.start
            .iter()
            .flat_map(|s| &s.hosts_selected)
            .map(String::as_str)
            .filter(|h| !done.contains(h))
            .collect()
    }
}

/// Walk a file's lines from the end without reading the whole file into memory.
/// Calls `visit` on each line without its trailing newline; stops when it returns true.
fn for_each_line_reverse(path: &Path, mut visit: impl FnMut(&[u8]) -> bool) -> Result<()> {
    const CHUNK: u64 = 256 * 1024;
    let mut file = fs::File::open(path).with_context(|| format!("reading {}", path.display()))?;
    let len = file
        .metadata()
        .with_context(|| format!("reading {}", path.display()))?
        .len();
    let mut pos = len;
    let mut carry: Vec<u8> = Vec::new();
    while pos > 0 {
        let start = pos.saturating_sub(CHUNK);
        let n = (pos - start) as usize;
        let mut buf = vec![0u8; n + carry.len()];
        file.seek(SeekFrom::Start(start))
            .with_context(|| format!("reading {}", path.display()))?;
        file.read_exact(&mut buf[..n])
            .with_context(|| format!("reading {}", path.display()))?;
        buf[n..].copy_from_slice(&carry);
        let mut end = buf.len();
        while let Some(nl) = buf[..end].iter().rposition(|b| *b == b'\n') {
            let line = &buf[nl + 1..end];
            if !line.is_empty() && visit(line) {
                return Ok(());
            }
            end = nl;
        }
        carry = buf[..end].to_vec();
        pos = start;
    }
    if !carry.is_empty() {
        visit(&carry);
    }
    Ok(())
}

fn id_time_ms(run_id: &str) -> u64 {
    Ulid::from_string(run_id).map_or(0, |u| u.timestamp_ms())
}

/// The earliest day file that can mention a run begun at `ms`. One day of slack covers a
/// time zone that changed since, and a run id made just before midnight.
fn first_day(ms: u64) -> Option<NaiveDate> {
    let ms = i64::try_from(ms).ok()?;
    let day = Local.timestamp_millis_opt(ms).single()?.date_naive();
    day.checked_sub_days(Days::new(1))
}

#[derive(Debug, Default)]
pub struct Loaded {
    /// Keyed by run id. Ids are ULIDs, so this order is also the order the runs began in.
    runs: BTreeMap<String, Run>,
    /// Keep only this many newest runs. `None` keeps every run.
    keep: Option<usize>,
    /// Lines that are not whole records of a version this build reads.
    pub unreadable: usize,
}

impl Loaded {
    pub fn is_empty(&self) -> bool {
        self.runs.is_empty()
    }

    pub fn newest_first(&self) -> impl Iterator<Item = &Run> {
        self.runs.values().rev()
    }

    /// True once no file as old as `date` can change the newest `limit` runs.
    fn settled(&self, limit: usize, date: NaiveDate) -> bool {
        self.runs.len() >= limit
            && self.newest_first().take(limit).all(|r| {
                r.start.is_some() || first_day(id_time_ms(&r.run_id)).is_none_or(|d| d > date)
            })
    }

    /// Add one day file's lines, or only those that contain `needle`.
    fn read(&mut self, path: &Path, needle: Option<&str>) -> Result<()> {
        let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        for line in bytes.split(|b| *b == b'\n') {
            let line = String::from_utf8_lossy(line);
            if line.trim().is_empty() || needle.is_some_and(|n| !line.contains(n)) {
                continue;
            }
            if self.add(&line).is_none() {
                self.unreadable += 1;
            }
        }
        Ok(())
    }

    /// Read a day file from the end until `limit` runs have their start, then stop.
    /// Records are appended start-first, so nothing older can enter the newest `limit`.
    fn read_recent_tail(&mut self, path: &Path, limit: usize) -> Result<()> {
        let mut starts = 0usize;
        for_each_line_reverse(path, |bytes| {
            let line = String::from_utf8_lossy(bytes);
            if line.trim().is_empty() {
                return false;
            }
            match self.add(&line) {
                None => self.unreadable += 1,
                Some(true) => {
                    starts += 1;
                    if starts >= limit {
                        return true;
                    }
                }
                Some(false) => {}
            }
            false
        })?;
        Ok(())
    }

    /// True when this record's run belongs in the bounded newest set.
    fn wants(&self, id: &str) -> bool {
        let Some(keep) = self.keep else { return true };
        if self.runs.contains_key(id) || self.runs.len() < keep {
            return true;
        }
        self.runs
            .keys()
            .next()
            .is_some_and(|oldest| id > oldest.as_str())
    }

    fn trim(&mut self) {
        if let Some(keep) = self.keep {
            while self.runs.len() > keep {
                self.runs.pop_first();
            }
        }
    }

    /// `None` when the line cannot be used, otherwise whether it was a valid `run_start`.
    /// An unknown kind is fine, and ignored.
    fn add(&mut self, line: &str) -> Option<bool> {
        match self.add_fast(line) {
            Some(result) => result,
            None => self.add_slow(line),
        }
    }

    /// Borrowing fast path. `None` means the line needs the `Value` fallback.
    fn add_fast(&mut self, line: &str) -> Option<Option<bool>> {
        let header: Header<'_> = serde_json::from_str(line).ok()?;
        if header.v != u64::from(RECORD_VERSION) {
            return Some(None);
        }
        // Fleet only writes ULIDs. Anything else is not used: ids become part of a path.
        let Ok(ulid) = Ulid::from_string(header.run_id) else {
            return Some(None);
        };
        let id = ulid.to_string();
        match header.kind {
            "run_start" => {
                let start: StartRef<'_> = serde_json::from_str(line).ok()?;
                if self.wants(&id) {
                    self.run(id).start = Some(start.owned());
                    self.trim();
                }
                return Some(Some(true));
            }
            "run_finish" => {
                let finish: Finish = serde_json::from_str(line).ok()?;
                if self.wants(&id) {
                    self.run(id).finish = Some(finish);
                    self.trim();
                }
            }
            "host_event" => {
                if header.event.is_some_and(|e| e != "finished") {
                    return Some(Some(false));
                }
                let event: EventRef<'_> = serde_json::from_str(line).ok()?;
                // Validate the line even when the run is too old to keep.
                if !self.wants(&id) {
                    return Some(Some(false));
                }
                let raw: Value = serde_json::from_str(line).ok()?;
                self.run(id).hosts.push(event.host_record(raw));
                self.trim();
            }
            // An unknown kind is allowed by the format; ignore it.
            _ => {}
        }
        Some(Some(false))
    }

    /// Exact `Value`-based path for lines the borrowing parser cannot read.
    fn add_slow(&mut self, line: &str) -> Option<bool> {
        let v: Value = serde_json::from_str(line).ok()?;
        if v.get("v")?.as_u64()? != u64::from(RECORD_VERSION) {
            return None;
        }
        let id = Ulid::from_string(v.get("run_id")?.as_str()?)
            .ok()?
            .to_string();
        let kind = v.get("kind")?.as_str()?;
        if !matches!(kind, "run_start" | "host_event" | "run_finish") {
            return Some(false);
        }
        match kind {
            "run_start" => {
                let start = serde_json::from_value(v).ok()?;
                if self.wants(&id) {
                    self.run(id).start = Some(start);
                    self.trim();
                }
                return Some(true);
            }
            "run_finish" => {
                let finish = serde_json::from_value(v).ok()?;
                if self.wants(&id) {
                    self.run(id).finish = Some(finish);
                    self.trim();
                }
            }
            _ if v.get("event").is_some_and(|e| e != "finished") => {}
            _ => {
                let host = host_record(v)?;
                self.run(id).hosts.push(host);
                self.trim();
            }
        }
        Some(false)
    }

    fn run(&mut self, id: String) -> &mut Run {
        self.runs.entry(id.clone()).or_insert_with(|| Run {
            run_id: id,
            ..Run::default()
        })
    }
}

fn host_record(raw: Value) -> Option<HostRecord> {
    let e: Event = serde_json::from_value(raw.clone()).ok()?;
    Some(HostRecord {
        ts: raw.get("ts").and_then(Value::as_u64).unwrap_or(0),
        result: HostResult {
            exit_code: e.exit_code,
            duration_ms: e.duration_ms,
            output_ref: e.output_ref,
            output_bytes: e.output_bytes,
            truncated: e.truncated,
            scrollback_possibly_dropped: e.scrollback_possibly_dropped,
            error: e.error,
            error_kind: serde_json::from_value(e.error_kind).ok(),
            session: e.session,
            block: e.block,
            killed: e.killed,
            kill_error: e.kill_error,
            orphans_killed: e.orphans_killed,
            orphan_warning: e.orphan_warning,
            ..HostResult::new(&e.host, e.state)
        },
        raw,
    })
}

/// Why a run could not be picked.
#[derive(Debug)]
pub enum Pick {
    /// The request names no single run; the text says why.
    No(String),
    Failed(anyhow::Error),
}

impl From<anyhow::Error> for Pick {
    fn from(e: anyhow::Error) -> Self {
        Pick::Failed(e)
    }
}

#[derive(Debug, Clone)]
pub struct History {
    root: PathBuf,
}

impl History {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Day files, newest first. A state directory that does not exist yet has none.
    fn day_files(&self) -> Result<Vec<(NaiveDate, PathBuf)>> {
        let dir = self.root.join("runs");
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e).with_context(|| format!("reading {}", dir.display())),
        };
        let mut files = Vec::new();
        for entry in entries {
            let entry = entry.with_context(|| format!("reading {}", dir.display()))?;
            let name = entry.file_name();
            let date = name
                .to_str()
                .and_then(|n| n.strip_suffix(".jsonl"))
                .and_then(|d| NaiveDate::parse_from_str(d, "%Y-%m-%d").ok());
            // A directory or a fifo with a day file's name is not one, and a fifo would hang.
            if let Some(date) = date
                && fs::metadata(entry.path()).is_ok_and(|m| m.is_file())
            {
                files.push((date, entry.path()));
            }
        }
        files.sort_by(|a, b| b.cmp(a));
        Ok(files)
    }

    /// The newest `limit` runs, reading no further back than that takes.
    pub fn recent(&self, limit: usize) -> Result<Loaded> {
        let mut loaded = Loaded {
            keep: Some(limit),
            ..Loaded::default()
        };
        for (date, path) in self.day_files()? {
            if loaded.settled(limit, date) {
                break;
            }
            loaded.read_recent_tail(&path, limit)?;
        }
        loaded.trim();
        Ok(loaded)
    }

    /// Every run with a record made at `since_ms` or later. Events are filed by their own day,
    /// so older files are not read; a run that began earlier may come without its start.
    pub fn since(&self, since_ms: u64) -> Result<Loaded> {
        let oldest = first_day(since_ms);
        let mut loaded = Loaded::default();
        for (date, path) in self.day_files()? {
            if oldest.is_some_and(|o| date < o) {
                break;
            }
            loaded.read(&path, None)?;
        }
        Ok(loaded)
    }

    /// The run named by `wanted`: `latest`, a run id, or the start of exactly one id.
    pub fn find(&self, wanted: &str) -> Result<(Run, usize), Pick> {
        let shown = crate::sanitize::clean_line(wanted);
        let none = || {
            Pick::No(format!(
                "no recorded run matches {shown:?} (see `fleet status`)"
            ))
        };
        if wanted.eq_ignore_ascii_case("latest") {
            let loaded = self.recent(1)?;
            let unreadable = loaded.unreadable;
            return loaded
                .runs
                .into_values()
                .next_back()
                .map(|r| (r, unreadable))
                .ok_or_else(|| Pick::No("no runs are recorded yet".into()));
        }
        let prefix = wanted.to_ascii_uppercase();
        if prefix.is_empty()
            || prefix.len() > ulid::ULID_LEN
            || !prefix.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return Err(Pick::No(format!(
                "{shown:?} is not a run id (see `fleet status`)"
            )));
        }
        // An id starts with its time, so its start bounds how far back the run can be.
        let oldest = first_day(id_time_ms(&format!("{prefix:0<26}")));
        let mut loaded = Loaded::default();
        for (date, path) in self.day_files()? {
            if oldest.is_some_and(|o| date < o) {
                break;
            }
            loaded.read(&path, Some(&prefix))?;
        }
        loaded.runs.retain(|id, _| id.starts_with(&prefix));
        if loaded.runs.len() > 1 {
            let mut ids: Vec<&str> = loaded.runs.keys().rev().map(String::as_str).collect();
            let more = ids.len().saturating_sub(5);
            ids.truncate(5);
            let more = match more {
                0 => String::new(),
                n => format!(" and {n} more"),
            };
            return Err(Pick::No(format!(
                "{shown:?} matches more than one run: {}{more}",
                ids.join(", ")
            )));
        }
        let unreadable = loaded.unreadable;
        loaded
            .runs
            .into_values()
            .next()
            .map(|r| (r, unreadable))
            .ok_or_else(none)
    }

    /// The saved output of one host; `Ok(None)` when none was saved. `output_ref` is data from
    /// a file, so only the one path fleet itself would have written is ever opened.
    pub fn output(&self, run_id: &str, host: &HostResult) -> Result<Option<String>, String> {
        let Some(rel) = &host.output_ref else {
            return Ok(None);
        };
        if !valid_label(&host.host) || *rel != format!("out/{run_id}/{}.txt", host.host) {
            return Err("the record points outside this run's output directory".into());
        }
        let missing = |e: io::Error| match e.kind() {
            io::ErrorKind::NotFound => "the saved output is no longer there".to_string(),
            _ => format!("could not read the saved output: {e}"),
        };
        // `out` itself may be a link the user made; nothing below it may lead elsewhere.
        let base = fs::canonicalize(self.root.join("out")).map_err(missing)?;
        let path = fs::canonicalize(self.root.join(rel)).map_err(missing)?;
        if path != base.join(run_id).join(format!("{}.txt", host.host)) {
            return Err("the saved output is a link to somewhere else".into());
        }
        if !fs::metadata(&path).map_err(missing)?.is_file() {
            return Err("the saved output is not a file".into());
        }
        let bytes = fs::read(&path).map_err(missing)?;
        Ok(Some(String::from_utf8_lossy(&bytes).into_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::result::ErrorKind;
    use serde_json::json;

    const DAY: u64 = 86_400_000;
    /// 2026-11-24 in every time zone's reach; tests only use differences.
    const T0: u64 = 1_795_499_300_000;

    struct Dir {
        tmp: tempfile::TempDir,
    }

    impl Dir {
        fn new() -> Self {
            let root = PathBuf::from(std::env::var("HOME").unwrap()).join(".cache/rex-fleet/tmp");
            fs::create_dir_all(&root).unwrap();
            let tmp = tempfile::Builder::new()
                .prefix("history-")
                .tempdir_in(root)
                .unwrap();
            fs::create_dir_all(tmp.path().join("runs")).unwrap();
            Self { tmp }
        }

        fn history(&self) -> History {
            History::new(self.tmp.path().to_path_buf())
        }

        fn day_file(&self, ts: u64) -> PathBuf {
            let day = Local
                .timestamp_millis_opt(ts as i64)
                .unwrap()
                .format("%Y-%m-%d");
            self.tmp.path().join(format!("runs/{day}.jsonl"))
        }

        fn raw(&self, ts: u64, line: &str) {
            use std::io::Write;
            let mut f = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(self.day_file(ts))
                .unwrap();
            writeln!(f, "{line}").unwrap();
        }

        fn line(&self, ts: u64, id: &str, kind: &str, mut extra: Value) {
            for (k, v) in [
                ("v", json!(1)),
                ("ts", json!(ts)),
                ("run_id", json!(id)),
                ("kind", json!(kind)),
            ] {
                extra[k] = v;
            }
            self.raw(ts, &extra.to_string());
        }

        fn start(&self, ts: u64, id: &str) {
            self.line(
                ts,
                id,
                "run_start",
                json!({"cmd": ["uptime"], "hosts_selected": ["a", "b"]}),
            );
        }

        fn finish(&self, ts: u64, id: &str) {
            self.line(
                ts,
                id,
                "run_finish",
                json!({"exit": 0, "duration_ms": 5, "counts": {"ok": 2}}),
            );
        }
    }

    fn id(ts: u64, n: u128) -> String {
        Ulid::from_parts(ts, n).to_string()
    }

    fn ids(l: &Loaded) -> Vec<String> {
        l.newest_first().map(|r| r.run_id.clone()).collect()
    }

    fn refusal(r: Result<(Run, usize), Pick>) -> String {
        match r {
            Err(Pick::No(why)) => why,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    #[test]
    fn a_missing_state_dir_is_an_empty_history_and_is_not_created() {
        let d = Dir::new();
        let root = d.tmp.path().join("never");
        let h = History::new(root.clone());
        assert!(h.recent(10).unwrap().is_empty());
        assert!(refusal(h.find("latest")).contains("no runs"));
        assert!(!root.exists());
    }

    #[test]
    fn runs_come_newest_first_and_stop_at_the_limit() {
        let d = Dir::new();
        let all: Vec<String> = (0..5).map(|i| id(T0 + i * DAY, 1)).collect();
        for (i, run) in all.iter().enumerate() {
            d.start(T0 + i as u64 * DAY, run);
            d.finish(T0 + i as u64 * DAY + 10, run);
        }
        // Reading this file would count a bad line: the limit is met long before it.
        d.raw(T0 - 3 * DAY, "garbage");
        let got = d.history().recent(2).unwrap();
        assert_eq!(ids(&got), [all[4].clone(), all[3].clone()]);
        assert_eq!(got.unreadable, 0);
        let got = d.history().recent(50).unwrap();
        assert_eq!(got.newest_first().count(), 5);
        assert_eq!(got.unreadable, 1);
    }

    #[test]
    fn a_run_that_crosses_midnight_is_put_back_together() {
        let d = Dir::new();
        let (long, short) = (id(T0, 1), id(T0 + 2 * DAY, 2));
        d.start(T0, &long);
        d.start(T0 + 2 * DAY, &short);
        d.finish(T0 + 2 * DAY, &short);
        d.finish(T0 + 2 * DAY + 5, &long);
        // Both ids are in the newest file, but the long run's start is two files back.
        let got = d.history().recent(2).unwrap();
        assert_eq!(ids(&got), [short, long.clone()]);
        assert!(
            got.newest_first()
                .all(|r| r.start.is_some() && r.finish.is_some())
        );
        assert!(d.history().find(&long).unwrap().0.start.is_some());
    }

    #[test]
    fn damaged_foreign_and_newer_lines_are_counted_and_skipped() {
        let d = Dir::new();
        let run = id(T0, 1);
        d.start(T0, &run);
        d.raw(T0, "{\"v\":1,\"kind\":\"run_fi");
        d.raw(T0, "");
        d.raw(
            T0,
            &json!({"v": 2, "kind": "run_start", "run_id": id(T0, 9)}).to_string(),
        );
        d.line(T0, "../../etc", "run_start", json!({}));
        d.line(
            T0,
            &run,
            "host_event",
            json!({"host": "x", "state": "melted"}),
        );
        fs::write(d.tmp.path().join("runs/notes.jsonl"), "not a day file\n").unwrap();
        // Unknown kinds, events and fields are allowed by the format: not even counted.
        d.line(T0, &run, "run_note", json!({}));
        d.line(
            T0,
            &run,
            "host_event",
            json!({"event": "spawned", "host": "a"}),
        );
        d.line(
            T0,
            &run,
            "host_event",
            json!({"host": "a", "state": "failed", "error_kind": "brand_new", "novel": 7}),
        );
        let got = d.history().recent(10).unwrap();
        assert_eq!(got.unreadable, 4);
        assert_eq!(ids(&got), [run]);
        let r = got.newest_first().next().unwrap();
        assert_eq!(r.hosts.len(), 1);
        assert_eq!(r.hosts[0].result.error_kind, None);
        assert_eq!(r.hosts[0].raw["novel"], 7);
    }

    #[test]
    fn an_unfinished_run_counts_what_it_has_and_names_the_rest() {
        let d = Dir::new();
        let run = id(T0, 1);
        d.start(T0, &run);
        d.line(
            T0,
            &run,
            "host_event",
            json!({"host": "a", "state": "timeout", "error_kind": "timeout"}),
        );
        let (r, _) = d.history().find("LATEST").unwrap();
        assert!(r.finish.is_none());
        assert_eq!(r.counts().timeout, 1);
        assert_eq!(r.without_result(), ["b"]);
        assert_eq!(r.hosts[0].result.error_kind, Some(ErrorKind::Timeout));
    }

    #[test]
    fn a_run_without_its_start_line_still_has_a_time() {
        let d = Dir::new();
        let run = id(T0, 1);
        d.finish(T0 + 50, &run);
        let (r, _) = d.history().find("latest").unwrap();
        assert_eq!(r.started_ms(), T0);
        assert_eq!(r.counts().ok, 2);
    }

    #[test]
    fn reverse_line_reader_handles_chunks_and_a_missing_final_newline() {
        let d = Dir::new();
        let path = d.tmp.path().join("chunked.txt");
        let lines: Vec<String> = (0..300)
            .map(|i| format!("line-{i:04}-{}", "x".repeat((i % 7) * 997)))
            .collect();
        for trailing_newline in ["", "\n"] {
            let file = format!("{}{trailing_newline}", lines.join("\n"));
            assert!(file.len() > 512 * 1024, "must cross several read chunks");
            fs::write(&path, file).unwrap();
            let mut got = Vec::new();
            for_each_line_reverse(&path, |line| {
                got.push(String::from_utf8_lossy(line).into_owned());
                false
            })
            .unwrap();
            let want: Vec<String> = lines.iter().rev().cloned().collect();
            assert_eq!(got, want);
        }
    }

    #[test]
    fn a_run_is_found_by_id_or_unique_prefix_in_any_case() {
        let d = Dir::new();
        let (a, b, c) = (id(T0, 1), id(T0, 2), id(T0 + 40 * DAY, 3));
        for run in [&a, &b] {
            d.start(T0, run);
        }
        d.start(T0 + 40 * DAY, &c);
        let h = d.history();
        let found = |s: &str| h.find(s).unwrap().0.run_id;
        assert_eq!(found(&a), a);
        assert_eq!(found(&a.to_lowercase()), a);
        assert_eq!(found(&c[..10]), c);
        let why = refusal(h.find(&a[..10]));
        assert!(why.contains("more than one run"), "{why}");
        assert!(why.contains(&a) && why.contains(&b), "{why}");
        assert!(refusal(h.find("7ZZZ")).contains("no recorded run"));
        for bad in ["", "../x", "a b", &"0".repeat(27), "\u{1b}[31m"] {
            let why = refusal(h.find(bad));
            assert!(why.contains("not a run id"), "{bad:?}: {why}");
            assert!(!why.contains('\u{1b}'));
        }
    }

    #[test]
    fn output_is_read_only_from_the_runs_own_directory() {
        let d = Dir::new();
        let root = d.tmp.path();
        let run = id(T0, 1);
        let dir = root.join("out").join(&run);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("a.txt"), "hello\n").unwrap();
        fs::write(root.join("secret"), "secret").unwrap();
        std::os::unix::fs::symlink(root.join("secret"), dir.join("link.txt")).unwrap();
        fs::create_dir(dir.join("dir.txt")).unwrap();
        let h = d.history();
        let read = |host: &str, rel: &str| {
            let mut r = HostResult::new(host, State::Ok);
            r.output_ref = Some(rel.into());
            h.output(&run, &r)
        };
        let own = |host: &str| read(host, &format!("out/{run}/{host}.txt"));
        assert_eq!(own("a").unwrap().as_deref(), Some("hello\n"));
        assert_eq!(h.output(&run, &HostResult::new("a", State::Ok)), Ok(None));
        for (host, rel) in [
            ("a", "secret".to_string()),
            ("a", "/etc/passwd".into()),
            ("a", format!("out/{run}/../../secret")),
            ("../../secret", format!("out/{run}/../../secret.txt")),
        ] {
            let e = read(host, &rel).unwrap_err();
            assert!(e.contains("outside"), "{rel}: {e}");
        }
        assert!(own("link").unwrap_err().contains("link"));
        assert!(own("dir").unwrap_err().contains("not a file"));
        assert!(own("gone").unwrap_err().contains("no longer there"));
    }
}
