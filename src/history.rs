//! Read-only inspection of recorded runs (`fleet status` and `fleet show`).
//!
//! Scans `$REX_FLEET_DIR/runs/YYYY-MM-DD.jsonl` without creating directories or modifying
//! files, tolerating malformed or truncated lines, unknown fields/kinds, and incomplete runs
//! (missing `run_finish`). Captured output files are loaded through a path-traversal and
//! symlink-escape guard restricted to `$REX_FLEET_DIR/out/`.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, ErrorKind as IoErrorKind, Write as _};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail};
use bytesize::ByteSize;
use chrono::{Local, TimeZone};
use comfy_table::{Cell, ContentArrangement, Table, presets::UTF8_FULL_CONDENSED};
use serde::Serialize;
use serde_json::Value;

use crate::cli::{ShowArgs, StatusArgs};
use crate::report::shell_line;
use crate::result::Counts;
use crate::run::Fail;
use crate::sanitize::{clean_line, clean_text, truncate_chars};
use crate::store::Store;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RecordedHost {
    pub host: String,
    pub state: String,
    pub exit_code: Option<i32>,
    pub duration_ms: u64,
    pub output_ref: Option<String>,
    pub output_bytes: u64,
    pub truncated: bool,
    pub scrollback_possibly_dropped: bool,
    pub error: Option<String>,
    pub error_kind: Option<String>,
    pub session: Option<String>,
    pub block: Option<String>,
    pub killed: bool,
    pub kill_error: Option<String>,
    pub orphans_killed: Vec<String>,
    pub orphan_warning: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RecordedRun {
    pub run_id: String,
    pub started_ts: u64,
    pub finished_ts: Option<u64>,
    pub host_machine: Option<String>,
    pub user: Option<String>,
    pub cmd: Vec<String>,
    pub cmd_trunc: bool,
    pub hosts_selected: Vec<String>,
    pub hosts_selected_trunc: bool,
    pub parallel: Option<usize>,
    pub timeout_ms: Option<u64>,
    pub keep_panes: Option<bool>,
    pub fleet_version: Option<String>,
    pub rex_version: Option<String>,
    pub duration_ms: Option<u64>,
    pub counts: Counts,
    pub exit: Option<i32>,
    pub interrupted: bool,
    pub complete: bool,
    pub hosts: Vec<RecordedHost>,
}

#[derive(Default)]
struct RunBuilder {
    run_id: String,
    has_start: bool,
    started_ts: Option<u64>,
    fallback_ts: Option<u64>,
    finished_ts: Option<u64>,
    host_machine: Option<String>,
    user: Option<String>,
    cmd: Vec<String>,
    cmd_trunc: bool,
    hosts_selected: Vec<String>,
    hosts_selected_trunc: bool,
    parallel: Option<usize>,
    timeout_ms: Option<u64>,
    keep_panes: Option<bool>,
    fleet_version: Option<String>,
    rex_version: Option<String>,
    duration_ms: Option<u64>,
    finish_counts: Option<Counts>,
    exit: Option<i32>,
    interrupted: bool,
    complete: bool,
    hosts: Vec<RecordedHost>,
}

impl RunBuilder {
    fn new(run_id: String) -> Self {
        Self {
            run_id,
            ..Self::default()
        }
    }

    fn ingest(&mut self, v: &Value) {
        let ts = v.get("ts").and_then(Value::as_u64);
        if let Some(ts) = ts {
            self.fallback_ts = Some(self.fallback_ts.map_or(ts, |cur| cur.min(ts)));
        }
        if self.host_machine.is_none() {
            self.host_machine = opt_str(v, "host_machine");
        }
        let Some(kind) = v.get("kind").and_then(Value::as_str) else {
            return;
        };
        match kind {
            "run_start" => {
                self.has_start = true;
                if let Some(ts) = ts {
                    self.started_ts = Some(ts);
                }
                self.user = opt_str(v, "user");
                self.cmd = str_array(v, "cmd");
                self.cmd_trunc = opt_bool(v, "cmd_trunc");
                self.hosts_selected = str_array(v, "hosts_selected");
                self.hosts_selected_trunc = opt_bool(v, "hosts_selected_trunc");
                self.parallel = v
                    .get("parallel")
                    .and_then(Value::as_u64)
                    .and_then(|n| usize::try_from(n).ok());
                self.timeout_ms = v.get("timeout_ms").and_then(Value::as_u64);
                self.keep_panes = v.get("keep_panes").and_then(Value::as_bool);
                self.fleet_version = opt_str(v, "fleet_version");
                self.rex_version = opt_str(v, "rex_version");
            }
            "host_event" => {
                let Some(host) = opt_str(v, "host") else {
                    return;
                };
                let state = opt_str(v, "state").unwrap_or_else(|| "unknown".into());
                self.hosts.push(RecordedHost {
                    host,
                    state,
                    exit_code: v
                        .get("exit_code")
                        .and_then(Value::as_i64)
                        .and_then(|n| i32::try_from(n).ok()),
                    duration_ms: v.get("duration_ms").and_then(Value::as_u64).unwrap_or(0),
                    output_ref: opt_str(v, "output_ref"),
                    output_bytes: v.get("output_bytes").and_then(Value::as_u64).unwrap_or(0),
                    truncated: opt_bool(v, "truncated"),
                    scrollback_possibly_dropped: opt_bool(v, "scrollback_possibly_dropped"),
                    error: opt_str(v, "error"),
                    error_kind: opt_str(v, "error_kind"),
                    session: opt_str(v, "session"),
                    block: opt_str(v, "block"),
                    killed: opt_bool(v, "killed"),
                    kill_error: opt_str(v, "kill_error"),
                    orphans_killed: str_array(v, "orphans_killed"),
                    orphan_warning: opt_str(v, "orphan_warning"),
                });
            }
            "run_finish" => {
                self.complete = true;
                self.finished_ts = ts;
                self.duration_ms = v.get("duration_ms").and_then(Value::as_u64);
                self.exit = v
                    .get("exit")
                    .and_then(Value::as_i64)
                    .and_then(|n| i32::try_from(n).ok());
                self.interrupted = opt_bool(v, "interrupted");
                if let Some(c) = v.get("counts").and_then(Value::as_object) {
                    self.finish_counts = Some(Counts {
                        ok: count_field(c, "ok"),
                        failed: count_field(c, "failed"),
                        unreachable: count_field(c, "unreachable"),
                        timeout: count_field(c, "timeout"),
                        skipped: count_field(c, "skipped"),
                    });
                }
            }
            _ => {}
        }
    }

    fn build(self) -> RecordedRun {
        let counts = self
            .finish_counts
            .unwrap_or_else(|| tally_hosts(&self.hosts));
        RecordedRun {
            run_id: self.run_id,
            started_ts: self.started_ts.or(self.fallback_ts).unwrap_or(0),
            finished_ts: self.finished_ts,
            host_machine: self.host_machine,
            user: self.user,
            cmd: self.cmd,
            cmd_trunc: self.cmd_trunc,
            hosts_selected: self.hosts_selected,
            hosts_selected_trunc: self.hosts_selected_trunc,
            parallel: self.parallel,
            timeout_ms: self.timeout_ms,
            keep_panes: self.keep_panes,
            fleet_version: self.fleet_version,
            rex_version: self.rex_version,
            duration_ms: self.duration_ms,
            counts,
            exit: self.exit,
            interrupted: self.interrupted,
            complete: self.complete,
            hosts: self.hosts,
        }
    }
}

fn opt_str(v: &Value, key: &str) -> Option<String> {
    v.get(key).and_then(Value::as_str).map(String::from)
}

fn opt_bool(v: &Value, key: &str) -> bool {
    v.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn str_array(v: &Value, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|item| item.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

fn count_field(map: &serde_json::Map<String, Value>, key: &str) -> u32 {
    map.get(key)
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .unwrap_or(0)
}

fn tally_hosts(hosts: &[RecordedHost]) -> Counts {
    let mut c = Counts::default();
    for h in hosts {
        match h.state.as_str() {
            "ok" => c.ok += 1,
            "failed" => c.failed += 1,
            "unreachable" => c.unreachable += 1,
            "timeout" => c.timeout += 1,
            "skipped" => c.skipped += 1,
            _ => {}
        }
    }
    c
}

/// Day JSONL files under `$state_dir/runs/`, sorted newest-first by filename.
fn list_day_files_desc(state_dir: &Path) -> Result<Vec<PathBuf>> {
    let runs_dir = state_dir.join("runs");
    let entries = match fs::read_dir(&runs_dir) {
        Ok(d) => d,
        Err(e) if e.kind() == IoErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(e).with_context(|| format!("reading {}", runs_dir.display()));
        }
    };
    let mut files = Vec::new();
    for entry in entries {
        let Ok(entry) = entry else { continue };
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("jsonl") && path.is_file() {
            files.push(path);
        }
    }
    files.sort_by(|a, b| b.file_name().cmp(&a.file_name()));
    Ok(files)
}

/// Stream records from one day file into `runs`. Lines that are truncated, non-UTF-8,
/// invalid JSON, or missing a string `run_id` are silently skipped.
fn ingest_day_file(
    path: &Path,
    runs: &mut HashMap<String, RunBuilder>,
    host_events_order: &mut HashMap<String, Vec<RecordedHost>>,
) -> Result<()> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == IoErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).with_context(|| format!("opening {}", path.display())),
    };
    let mut reader = BufReader::new(file);
    let mut buf = Vec::new();
    let mut per_file_hosts: HashMap<String, Vec<RecordedHost>> = HashMap::new();
    loop {
        buf.clear();
        let n = reader
            .read_until(b'\n', &mut buf)
            .with_context(|| format!("reading {}", path.display()))?;
        if n == 0 {
            break;
        }
        let Ok(line) = std::str::from_utf8(&buf) else {
            continue;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(v) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let Some(run_id) = v
            .get("run_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let builder = runs
            .entry(run_id.to_string())
            .or_insert_with(|| RunBuilder::new(run_id.to_string()));
        let before = builder.hosts.len();
        builder.ingest(&v);
        if builder.hosts.len() > before {
            let host = builder.hosts.pop().expect("just pushed");
            per_file_hosts
                .entry(run_id.to_string())
                .or_default()
                .push(host);
        }
    }
    // Day files are scanned newest-first, so earlier day files' host events belong *before*
    // later day files' host events for runs that crossed midnight.
    for (run_id, mut events) in per_file_hosts {
        let existing = host_events_order.remove(&run_id).unwrap_or_default();
        events.extend(existing);
        host_events_order.insert(run_id, events);
    }
    Ok(())
}

/// Scan up to `limit` newest runs (or all runs if `limit` is `None`), reading day files
/// newest-first and stopping early once `limit` runs all have their `run_start` record.
pub fn load_runs(state_dir: &Path, limit: Option<usize>) -> Result<Vec<RecordedRun>> {
    let files = list_day_files_desc(state_dir)?;
    let mut builders: HashMap<String, RunBuilder> = HashMap::new();
    let mut host_events: HashMap<String, Vec<RecordedHost>> = HashMap::new();
    for path in files {
        ingest_day_file(&path, &mut builders, &mut host_events)?;
        if let Some(lim) = limit
            && builders.len() >= lim
        {
            // Check whether the newest `lim` runs already have their `run_start` record
            // (so none of them is the second half of a run that started in an older day file).
            let mut order: Vec<(u64, &str, bool)> = builders
                .values()
                .map(|b| {
                    (
                        b.started_ts.or(b.fallback_ts).unwrap_or(0),
                        b.run_id.as_str(),
                        b.has_start,
                    )
                })
                .collect();
            order.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(a.1)));
            if order.iter().take(lim).all(|(_, _, has_start)| *has_start) {
                break;
            }
        }
    }
    let mut runs: Vec<RecordedRun> = builders
        .into_iter()
        .map(|(id, mut b)| {
            if let Some(hosts) = host_events.remove(&id) {
                b.hosts = hosts;
            }
            b.build()
        })
        .collect();
    runs.sort_by(|a, b| {
        b.started_ts
            .cmp(&a.started_ts)
            .then_with(|| b.run_id.cmp(&a.run_id))
    });
    if let Some(lim) = limit {
        runs.truncate(lim);
    }
    Ok(runs)
}

#[derive(Debug)]
pub enum LookupError {
    EmptyHistory,
    NotFound(String),
    Ambiguous { query: String, matches: Vec<String> },
}

/// Resolve `latest`, an exact case-insensitive `run_id`, or a unique case-insensitive prefix.
pub fn find_run(
    state_dir: &Path,
    query: &str,
) -> Result<std::result::Result<RecordedRun, LookupError>> {
    let q = query.trim();
    if q.eq_ignore_ascii_case("latest") {
        let mut runs = load_runs(state_dir, Some(1))?;
        return Ok(runs.pop().ok_or(LookupError::EmptyHistory));
    }
    let runs = load_runs(state_dir, None)?;
    if runs.is_empty() {
        return Ok(Err(LookupError::EmptyHistory));
    }
    if let Some(exact) = runs.iter().find(|r| r.run_id.eq_ignore_ascii_case(q)) {
        return Ok(Ok(exact.clone()));
    }
    let q_lower = q.to_ascii_lowercase();
    let mut matches: Vec<RecordedRun> = runs
        .into_iter()
        .filter(|r| r.run_id.to_ascii_lowercase().starts_with(&q_lower))
        .collect();
    match matches.len() {
        0 => Ok(Err(LookupError::NotFound(q.to_string()))),
        1 => Ok(Ok(matches.pop().expect("one match"))),
        _ => Ok(Err(LookupError::Ambiguous {
            query: q.to_string(),
            matches: matches.into_iter().map(|r| r.run_id).collect(),
        })),
    }
}

/// Validate that `output_ref` stays strictly inside `$state_dir/out/` (no `..`, no absolute
/// path, no symlink escape) and read the captured output file.
pub fn load_host_output(state_dir: &Path, output_ref: &str) -> Result<String> {
    if output_ref.is_empty() || output_ref.contains('\0') {
        bail!("refusing unsafe output_ref");
    }
    let rel = Path::new(output_ref);
    let mut normal_parts = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(p) => normal_parts.push(p),
            Component::CurDir
            | Component::ParentDir
            | Component::RootDir
            | Component::Prefix(_) => {
                bail!("refusing output_ref outside state directory");
            }
        }
    }
    if normal_parts.len() < 3 || normal_parts[0] != "out" {
        bail!("refusing output_ref outside out/");
    }
    let out_root = state_dir.join("out");
    let canonical_root =
        fs::canonicalize(&out_root).with_context(|| format!("resolving {}", out_root.display()))?;
    let target = state_dir.join(rel);
    let canonical_target =
        fs::canonicalize(&target).with_context(|| format!("opening {}", target.display()))?;
    if !canonical_target.starts_with(&canonical_root) {
        bail!("refusing output_ref that resolves outside out/");
    }
    if !canonical_target.is_file() {
        bail!("output_ref is not a regular file");
    }
    fs::read_to_string(&canonical_target)
        .with_context(|| format!("reading {}", canonical_target.display()))
}

fn format_ts(ts_ms: u64) -> String {
    if ts_ms == 0 {
        return "-".into();
    }
    Local
        .timestamp_millis_opt(i64::try_from(ts_ms).unwrap_or(0))
        .single()
        .map_or_else(
            || ts_ms.to_string(),
            |dt| dt.format("%Y-%m-%d %H:%M:%S").to_string(),
        )
}

fn format_duration(ms: Option<u64>) -> String {
    match ms {
        None | Some(0) => "-".into(),
        Some(ms) => format!("{:.1}s", ms as f64 / 1000.0),
    }
}

fn status_cell(r: &RecordedRun) -> String {
    if !r.complete {
        return "incomplete".into();
    }
    if r.interrupted {
        return match r.exit {
            Some(code) => format!("exit {code} (interrupted)"),
            None => "interrupted".into(),
        };
    }
    match r.exit {
        Some(code) => format!("exit {code}"),
        None => "complete".into(),
    }
}

fn hosts_summary(c: &Counts) -> String {
    let total = c.ok + c.failed + c.unreachable + c.timeout + c.skipped;
    if total == 0 {
        return "-".into();
    }
    if c.ok == total {
        return format!("{}/{total} ok", c.ok);
    }
    let mut parts = Vec::new();
    if c.ok > 0 {
        parts.push(format!("{} ok", c.ok));
    }
    if c.failed > 0 {
        parts.push(format!("{} fail", c.failed));
    }
    if c.unreachable > 0 {
        parts.push(format!("{} unreach", c.unreachable));
    }
    if c.timeout > 0 {
        parts.push(format!("{} timeout", c.timeout));
    }
    if c.skipped > 0 {
        parts.push(format!("{} skip", c.skipped));
    }
    parts.join(", ")
}

fn command_preview(r: &RecordedRun) -> String {
    if r.cmd.is_empty() {
        return "-".into();
    }
    let mut line = clean_line(&shell_line(&r.cmd));
    if r.cmd_trunc {
        line.push_str(" ...");
    }
    truncate_chars(&line, 60)
}

#[derive(Serialize)]
struct StatusRunJson<'a> {
    run_id: &'a str,
    started_ts: u64,
    finished_ts: Option<u64>,
    complete: bool,
    interrupted: bool,
    exit: Option<i32>,
    duration_ms: Option<u64>,
    counts: Counts,
    hosts_total: u32,
    cmd: &'a [String],
    cmd_trunc: bool,
    user: Option<&'a str>,
    host_machine: Option<&'a str>,
}

#[derive(Serialize)]
struct StatusJson<'a> {
    state_dir: String,
    runs: Vec<StatusRunJson<'a>>,
}

pub fn render_status_table(runs: &[RecordedRun], state_dir: &Path) -> String {
    if runs.is_empty() {
        return format!(
            "No recorded runs in {}.\n",
            clean_line(&state_dir.display().to_string())
        );
    }
    let mut table = Table::new();
    table
        .load_preset(UTF8_FULL_CONDENSED)
        .set_content_arrangement(ContentArrangement::Dynamic)
        .set_header(["RUN", "WHEN", "STATUS", "HOSTS", "TIME", "COMMAND"]);
    if table.width() == Some(0) {
        table.set_content_arrangement(ContentArrangement::Disabled);
    }
    for r in runs {
        table.add_row(vec![
            Cell::new(clean_line(&r.run_id)),
            Cell::new(format_ts(r.started_ts)),
            Cell::new(status_cell(r)),
            Cell::new(hosts_summary(&r.counts)),
            Cell::new(format_duration(r.duration_ms)),
            Cell::new(command_preview(r)),
        ]);
    }
    let mut out = format!("{table}\n");
    let noun = if runs.len() == 1 { "run" } else { "runs" };
    let _ = writeln!(
        out,
        "showing {} {noun} from {}",
        runs.len(),
        clean_line(&state_dir.display().to_string())
    );
    out
}

pub fn render_status_json(runs: &[RecordedRun], state_dir: &Path) -> Result<String> {
    let payload = StatusJson {
        state_dir: state_dir.display().to_string(),
        runs: runs
            .iter()
            .map(|r| StatusRunJson {
                run_id: &r.run_id,
                started_ts: r.started_ts,
                finished_ts: r.finished_ts,
                complete: r.complete,
                interrupted: r.interrupted,
                exit: r.exit,
                duration_ms: r.duration_ms,
                counts: r.counts,
                hosts_total: r.counts.ok
                    + r.counts.failed
                    + r.counts.unreachable
                    + r.counts.timeout
                    + r.counts.skipped,
                cmd: &r.cmd,
                cmd_trunc: r.cmd_trunc,
                user: r.user.as_deref(),
                host_machine: r.host_machine.as_deref(),
            })
            .collect(),
    };
    let mut s = serde_json::to_string_pretty(&payload)?;
    s.push('\n');
    Ok(s)
}

#[derive(Serialize)]
struct ShowHostJson<'a> {
    #[serde(flatten)]
    host: &'a RecordedHost,
    output: Option<String>,
    output_lines_omitted: usize,
    output_error: Option<String>,
}

#[derive(Serialize)]
struct ShowJson<'a> {
    state_dir: String,
    run_id: &'a str,
    started_ts: u64,
    finished_ts: Option<u64>,
    complete: bool,
    interrupted: bool,
    exit: Option<i32>,
    duration_ms: Option<u64>,
    user: Option<&'a str>,
    host_machine: Option<&'a str>,
    cmd: &'a [String],
    cmd_trunc: bool,
    hosts_selected: &'a [String],
    hosts_selected_trunc: bool,
    parallel: Option<usize>,
    timeout_ms: Option<u64>,
    keep_panes: Option<bool>,
    fleet_version: Option<&'a str>,
    rex_version: Option<&'a str>,
    counts: Counts,
    hosts: Vec<ShowHostJson<'a>>,
}

struct LoadedOutput {
    text: Option<String>,
    omitted_lines: usize,
    error: Option<String>,
}

fn load_display_output(
    state_dir: &Path,
    host: &RecordedHost,
    full: bool,
    tail: usize,
) -> LoadedOutput {
    let Some(output_ref) = host.output_ref.as_deref() else {
        return LoadedOutput {
            text: None,
            omitted_lines: 0,
            error: None,
        };
    };
    if !full && tail == 0 {
        return LoadedOutput {
            text: None,
            omitted_lines: 0,
            error: None,
        };
    }
    match load_host_output(state_dir, output_ref) {
        Ok(raw) => {
            if full {
                LoadedOutput {
                    text: Some(raw),
                    omitted_lines: 0,
                    error: None,
                }
            } else {
                let lines: Vec<&str> = raw.lines().collect();
                let from = lines.len().saturating_sub(tail);
                let mut kept = lines[from..].join("\n");
                if !kept.is_empty() && raw.ends_with('\n') {
                    kept.push('\n');
                }
                LoadedOutput {
                    text: Some(kept),
                    omitted_lines: from,
                    error: None,
                }
            }
        }
        Err(e) => LoadedOutput {
            text: None,
            omitted_lines: 0,
            error: Some(clean_line(&format!("{e:#}"))),
        },
    }
}

fn host_state_cell(h: &RecordedHost) -> String {
    match h.error_kind.as_deref() {
        Some("cap") => "failed (cap)".into(),
        Some("interrupted") => format!("{} (interrupted)", clean_line(&h.state)),
        _ => clean_line(&h.state),
    }
}

pub fn render_show_human(
    run: &RecordedRun,
    hosts: &[&RecordedHost],
    state_dir: &Path,
    full: bool,
    tail: usize,
) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "run:     {}", clean_line(&run.run_id));
    let _ = writeln!(out, "when:    {}", format_ts(run.started_ts));
    let _ = writeln!(
        out,
        "status:  {} (duration {})",
        status_cell(run),
        format_duration(run.duration_ms)
    );
    if !run.cmd.is_empty() {
        let mut cmd = clean_line(&shell_line(&run.cmd));
        if run.cmd_trunc {
            cmd.push_str(" [truncated]");
        }
        let _ = writeln!(out, "command: {cmd}");
    }
    if run.user.is_some() || run.host_machine.is_some() {
        let _ = writeln!(
            out,
            "origin:  {}@{}",
            run.user.as_deref().map_or("unknown".into(), clean_line),
            run.host_machine
                .as_deref()
                .map_or("unknown".into(), clean_line)
        );
    }
    if let Some(rex) = &run.rex_version {
        let _ = writeln!(out, "rex:     {}", clean_line(rex));
    }

    let mut table = Table::new();
    table
        .load_preset(UTF8_FULL_CONDENSED)
        .set_content_arrangement(ContentArrangement::Dynamic)
        .set_header(["HOST", "STATE", "EXIT", "TIME", "OUTPUT", "NOTE"]);
    if table.width() == Some(0) {
        table.set_content_arrangement(ContentArrangement::Disabled);
    }
    for h in hosts {
        let output = if h.output_bytes == 0 {
            "-".to_string()
        } else {
            format!(
                "{}{}",
                ByteSize(h.output_bytes),
                if h.truncated { " (tail)" } else { "" }
            )
        };
        let mut note = h.error.clone().unwrap_or_default();
        if let Some(k) = &h.kill_error {
            note = format!("{note} [kill failed: {k}]");
        }
        if h.scrollback_possibly_dropped {
            note = format!("{note} [scrollback may have dropped early lines]");
        }
        table.add_row(vec![
            Cell::new(clean_line(&h.host)),
            Cell::new(host_state_cell(h)),
            Cell::new(h.exit_code.map_or("-".into(), |c| c.to_string())),
            Cell::new(format_duration(Some(h.duration_ms))),
            Cell::new(output),
            Cell::new(truncate_chars(&clean_line(note.trim()), 90)),
        ]);
    }
    let _ = writeln!(out, "{table}");
    let c = &run.counts;
    let _ = writeln!(
        out,
        "ok {}  failed {}  unreachable {}  timeout {}  skipped {}",
        c.ok, c.failed, c.unreachable, c.timeout, c.skipped
    );

    let kept: Vec<_> = hosts
        .iter()
        .copied()
        .filter(|h| h.session.is_some() && !h.killed)
        .collect();
    if !kept.is_empty() {
        let _ = writeln!(
            out,
            "sessions left running or kept (kill them with `rex -S HOST kill SESSION`):"
        );
        for h in kept {
            let _ = writeln!(
                out,
                "  {}  {}",
                clean_line(&h.host),
                clean_line(h.session.as_deref().unwrap_or(""))
            );
        }
    }
    for h in hosts {
        if !h.orphans_killed.is_empty() {
            let _ = writeln!(
                out,
                "note: {} had orphans killed: {}",
                clean_line(&h.host),
                clean_line(&h.orphans_killed.join(", "))
            );
        }
        if let Some(w) = &h.orphan_warning {
            let _ = writeln!(out, "WARNING: {}: {}", clean_line(&h.host), clean_line(w));
        }
    }

    if full || tail > 0 {
        for h in hosts {
            let loaded = load_display_output(state_dir, h, full, tail);
            if let Some(err_msg) = loaded.error {
                let _ = writeln!(
                    out,
                    "\n--- {} ({}) ---",
                    clean_line(&h.host),
                    host_state_cell(h)
                );
                let _ = writeln!(out, "WARNING: could not read captured output: {err_msg}");
                continue;
            }
            let Some(raw) = loaded.text else { continue };
            let cleaned = clean_text(&raw);
            let _ = writeln!(
                out,
                "\n--- {} ({}) ---",
                clean_line(&h.host),
                host_state_cell(h)
            );
            if loaded.omitted_lines > 0 {
                let _ = writeln!(
                    out,
                    "... {} earlier lines in {}",
                    loaded.omitted_lines,
                    clean_line(h.output_ref.as_deref().unwrap_or(""))
                );
            }
            for line in cleaned.lines() {
                if full {
                    let _ = writeln!(out, "{line}");
                } else {
                    let _ = writeln!(out, "{}", truncate_chars(line, 300));
                }
            }
        }
    }
    out
}

pub fn render_show_json(
    run: &RecordedRun,
    hosts: &[&RecordedHost],
    state_dir: &Path,
    full: bool,
    tail: usize,
) -> Result<String> {
    let host_views: Vec<ShowHostJson<'_>> = hosts
        .iter()
        .map(|h| {
            let loaded = load_display_output(state_dir, h, full, tail);
            ShowHostJson {
                host: h,
                output: loaded.text,
                output_lines_omitted: loaded.omitted_lines,
                output_error: loaded.error,
            }
        })
        .collect();
    let payload = ShowJson {
        state_dir: state_dir.display().to_string(),
        run_id: &run.run_id,
        started_ts: run.started_ts,
        finished_ts: run.finished_ts,
        complete: run.complete,
        interrupted: run.interrupted,
        exit: run.exit,
        duration_ms: run.duration_ms,
        user: run.user.as_deref(),
        host_machine: run.host_machine.as_deref(),
        cmd: &run.cmd,
        cmd_trunc: run.cmd_trunc,
        hosts_selected: &run.hosts_selected,
        hosts_selected_trunc: run.hosts_selected_trunc,
        parallel: run.parallel,
        timeout_ms: run.timeout_ms,
        keep_panes: run.keep_panes,
        fleet_version: run.fleet_version.as_deref(),
        rex_version: run.rex_version.as_deref(),
        counts: run.counts,
        hosts: host_views,
    };
    let mut s = serde_json::to_string_pretty(&payload)?;
    s.push('\n');
    Ok(s)
}

fn write_stdout(text: &str) {
    let _ = std::io::stdout().write_all(text.as_bytes());
}

pub fn status(args: StatusArgs) -> Result<i32, Fail> {
    let state_dir = Store::default_dir()?;
    let runs = load_runs(&state_dir, Some(usize::from(args.limit)))?;
    let output = if args.json {
        render_status_json(&runs, &state_dir)?
    } else {
        render_status_table(&runs, &state_dir)
    };
    write_stdout(&output);
    Ok(0)
}

pub fn show(args: ShowArgs) -> Result<i32, Fail> {
    let query = args.run_id.trim();
    if query.is_empty() {
        return Err(Fail::Usage("run id must not be empty".into()));
    }
    let state_dir = Store::default_dir()?;
    let run = match find_run(&state_dir, query)? {
        Ok(r) => r,
        Err(LookupError::EmptyHistory) => {
            return Err(Fail::Usage(format!(
                "no recorded runs in {}",
                clean_line(&state_dir.display().to_string())
            )));
        }
        Err(LookupError::NotFound(q)) => {
            return Err(Fail::Usage(format!(
                "no recorded run matching '{}'",
                clean_line(&q)
            )));
        }
        Err(LookupError::Ambiguous { query, matches }) => {
            let preview: Vec<String> = matches.iter().take(5).map(|m| clean_line(m)).collect();
            let more = matches.len().saturating_sub(preview.len());
            let suffix = if more > 0 {
                format!(", +{more} more")
            } else {
                String::new()
            };
            return Err(Fail::Usage(format!(
                "run id prefix '{}' is ambiguous ({} matches: {}{suffix})",
                clean_line(&query),
                matches.len(),
                preview.join(", ")
            )));
        }
    };
    let filtered: Vec<&RecordedHost> = match args.host.as_deref() {
        Some(target) => {
            let matched: Vec<&RecordedHost> = run
                .hosts
                .iter()
                .filter(|h| h.host.eq_ignore_ascii_case(target))
                .collect();
            if matched.is_empty() {
                return Err(Fail::Usage(format!(
                    "host '{}' was not found in run {}",
                    clean_line(target),
                    clean_line(&run.run_id)
                )));
            }
            matched
        }
        None => run.hosts.iter().collect(),
    };
    let output = if args.json {
        render_show_json(&run, &filtered, &state_dir, args.full, args.tail)?
    } else {
        render_show_human(&run, &filtered, &state_dir, args.full, args.tail)
    };
    write_stdout(&output);
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch() -> tempfile::TempDir {
        let root = PathBuf::from(std::env::var("HOME").unwrap()).join(".cache/rex-fleet/tmp");
        fs::create_dir_all(&root).unwrap();
        tempfile::Builder::new()
            .prefix("history-")
            .tempdir_in(root)
            .unwrap()
    }

    fn write_day(dir: &Path, day: &str, lines: &[&str]) {
        let runs = dir.join("runs");
        fs::create_dir_all(&runs).unwrap();
        let mut body = lines.join("\n");
        body.push('\n');
        fs::write(runs.join(format!("{day}.jsonl")), body).unwrap();
    }

    #[test]
    fn missing_state_dir_returns_empty_without_creating_anything() {
        let t = scratch();
        let missing = t.path().join("does-not-exist");
        let runs = load_runs(&missing, Some(10)).unwrap();
        assert!(runs.is_empty());
        assert!(!missing.exists(), "history scan must be strictly read-only");
    }

    #[test]
    fn tolerates_malformed_lines_unknown_kinds_and_incomplete_runs() {
        let t = scratch();
        write_day(
            t.path(),
            "2026-12-28",
            &[
                r#"{"v":1,"kind":"run_start","ts":1000,"run_id":"01AAA","cmd":["uptime"],"hosts_selected":["a","b"],"extra_future_field":true}"#,
                r#"{"broken json truncated"#,
                r#"{"v":1,"kind":"future_event","ts":1050,"run_id":"01AAA"}"#,
                r#"{"v":1,"kind":"host_event","ts":1100,"run_id":"01AAA","host":"a","state":"ok","exit_code":0,"duration_ms":50,"output_bytes":3,"killed":true}"#,
                r#"{"v":1,"kind":"host_event","ts":1200,"run_id":"01AAA","host":"b","state":"failed","exit_code":2,"duration_ms":80,"error":"boom","killed":true}"#,
            ],
        );
        let runs = load_runs(t.path(), Some(10)).unwrap();
        assert_eq!(runs.len(), 1);
        let run = &runs[0];
        assert_eq!(run.run_id, "01AAA");
        assert!(!run.complete);
        assert_eq!(run.exit, None);
        assert_eq!(run.counts.ok, 1);
        assert_eq!(run.counts.failed, 1);
        assert_eq!(run.hosts.len(), 2);
    }

    #[test]
    fn scans_newest_first_and_merges_midnight_spanning_runs() {
        let t = scratch();
        write_day(
            t.path(),
            "2026-12-27",
            &[
                r#"{"v":1,"kind":"run_start","ts":1000,"run_id":"01OLD","cmd":["old"]}"#,
                r#"{"v":1,"kind":"run_finish","ts":1100,"run_id":"01OLD","duration_ms":100,"counts":{"ok":1,"failed":0,"unreachable":0,"timeout":0,"skipped":0},"exit":0,"interrupted":false}"#,
            ],
        );
        write_day(
            t.path(),
            "2026-12-28",
            &[
                r#"{"v":1,"kind":"run_start","ts":2000,"run_id":"01MID","cmd":["midnight"]}"#,
                r#"{"v":1,"kind":"host_event","ts":2050,"run_id":"01MID","host":"alpha","state":"ok","exit_code":0,"duration_ms":50,"killed":true}"#,
            ],
        );
        write_day(
            t.path(),
            "2026-12-29",
            &[
                r#"{"v":1,"kind":"host_event","ts":2100,"run_id":"01MID","host":"bravo","state":"ok","exit_code":0,"duration_ms":60,"killed":true}"#,
                r#"{"v":1,"kind":"run_finish","ts":2200,"run_id":"01MID","duration_ms":200,"counts":{"ok":2,"failed":0,"unreachable":0,"timeout":0,"skipped":0},"exit":0,"interrupted":false}"#,
            ],
        );
        let latest = load_runs(t.path(), Some(1)).unwrap();
        assert_eq!(latest.len(), 1);
        assert_eq!(latest[0].run_id, "01MID");
        assert_eq!(latest[0].cmd, ["midnight"]);
        assert!(latest[0].complete);
        let host_names: Vec<&str> = latest[0].hosts.iter().map(|h| h.host.as_str()).collect();
        assert_eq!(host_names, ["alpha", "bravo"]);
    }

    #[test]
    fn find_run_supports_latest_exact_and_unique_prefix_and_flags_ambiguity() {
        let t = scratch();
        write_day(
            t.path(),
            "2026-12-29",
            &[
                r#"{"v":1,"kind":"run_start","ts":1000,"run_id":"01JABCD1111","cmd":["a"]}"#,
                r#"{"v":1,"kind":"run_start","ts":2000,"run_id":"01JABCD2222","cmd":["b"]}"#,
                r#"{"v":1,"kind":"run_start","ts":3000,"run_id":"01JXYZ99999","cmd":["c"]}"#,
            ],
        );
        assert_eq!(
            find_run(t.path(), "LATEST").unwrap().unwrap().run_id,
            "01JXYZ99999"
        );
        assert_eq!(
            find_run(t.path(), "01jabcd1111").unwrap().unwrap().run_id,
            "01JABCD1111"
        );
        assert_eq!(
            find_run(t.path(), "01jxyz").unwrap().unwrap().run_id,
            "01JXYZ99999"
        );
        assert!(matches!(
            find_run(t.path(), "01jabcd").unwrap(),
            Err(LookupError::Ambiguous { matches, .. }) if matches.len() == 2
        ));
        assert!(matches!(
            find_run(t.path(), "nope").unwrap(),
            Err(LookupError::NotFound(_))
        ));
    }

    #[test]
    fn output_loader_blocks_path_traversal_and_symlink_escape() {
        let t = scratch();
        let state = t.path().join("state");
        fs::create_dir_all(state.join("out/01RUN")).unwrap();
        let secret = t.path().join("secret.txt");
        fs::write(&secret, "top-secret\n").unwrap();
        fs::write(state.join("out/01RUN/web-1.txt"), "hello\n").unwrap();
        std::os::unix::fs::symlink(&secret, state.join("out/01RUN/escape.txt")).unwrap();

        assert_eq!(
            load_host_output(&state, "out/01RUN/web-1.txt").unwrap(),
            "hello\n"
        );
        for bad in [
            "",
            "/etc/passwd",
            "../secret.txt",
            "out/01RUN/../../secret.txt",
            "runs/2026-12-29.jsonl",
            "out/web-1.txt",
            "out/01RUN/escape.txt",
            "out/01RUN/web-1.txt\0",
        ] {
            assert!(
                load_host_output(&state, bad).is_err(),
                "expected refusal for {bad:?}"
            );
        }
    }
}
