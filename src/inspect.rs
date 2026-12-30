//! `fleet status` and `fleet show`: past runs, from the records alone. Neither calls Rex.

use std::borrow::Cow;
use std::fmt::Write as _;
use std::io::Write as _;

use chrono::{Local, TimeZone};
use comfy_table::{Cell, ColumnConstraint, Width};
use serde_json::{Value, json};

use crate::cli::{ShowArgs, StatusArgs};
use crate::history::{History, HostRecord, Pick, Run};
use crate::report::{self, clean_line_cow, err, seconds, shell_line};
use crate::result::Counts;
use crate::run::Fail;
use crate::sanitize::{clean_text, truncate_chars};
use crate::store::Store;

/// Version of the JSON documents printed here. Fields may be added without a new one.
pub(crate) const JSON_VERSION: u32 = 1;

impl From<Pick> for Fail {
    fn from(p: Pick) -> Self {
        match p {
            Pick::No(why) => Fail::Usage(why),
            Pick::Failed(e) => Fail::Internal(e),
        }
    }
}

/// False when stdout is gone (`fleet show | head`): there is no point in printing more.
pub(crate) fn out(text: &str) -> bool {
    std::io::stdout().write_all(text.as_bytes()).is_ok()
}

pub(crate) fn print_json(doc: &Value) -> Result<(), Fail> {
    let mut text = serde_json::to_string_pretty(doc).map_err(anyhow::Error::from)?;
    text.push('\n');
    out(&text);
    Ok(())
}

pub(crate) fn note_unreadable(lines: usize) {
    if lines > 0 {
        err(&format!(
            "fleet: note: skipped {lines} line(s) of the run records that are damaged or from a newer fleet\n"
        ));
    }
}

pub(crate) fn local_time(ms: u64) -> String {
    i64::try_from(ms)
        .ok()
        .and_then(|ms| Local.timestamp_millis_opt(ms).single())
        .map_or("-".into(), |t| t.format("%Y-%m-%d %H:%M:%S").to_string())
}

fn result_word(run: &Run) -> Cow<'static, str> {
    match &run.finish {
        None => Cow::Borrowed("unfinished"),
        Some(f) if f.interrupted => Cow::Borrowed("interrupted"),
        Some(f) if f.exit == 0 => Cow::Borrowed("ok"),
        Some(f) => Cow::Owned(format!("exit {}", f.exit)),
    }
}

/// `3 ok, 1 failed`: only the states that occur.
fn tally(run: &Run) -> String {
    let c = run.counts();
    let waiting = match run.finish {
        Some(_) => 0,
        None => u32::try_from(run.without_result().len()).unwrap_or(u32::MAX),
    };
    let mut out = String::new();
    for (n, what) in [
        (c.ok, "ok"),
        (c.failed, "failed"),
        (c.unreachable, "unreachable"),
        (c.timeout, "timeout"),
        (c.skipped, "skipped"),
        (waiting, "without a result"),
    ] {
        if n > 0 {
            if !out.is_empty() {
                out.push_str(", ");
            }
            let _ = write!(out, "{n} {what}");
        }
    }
    if out.is_empty() {
        out.push('-');
    }
    out
}

fn command_line(run: &Run) -> Cow<'static, str> {
    match &run.start {
        None => Cow::Borrowed("(not recorded)"),
        Some(s) => {
            let mut line = shell_line(&s.cmd);
            if s.cmd_trunc {
                line.push_str(" [cut]");
            }
            Cow::Owned(line)
        }
    }
}

fn run_json(run: &Run, counts: &Counts) -> Value {
    let start = run.start.as_ref();
    let finish = run.finish.as_ref();
    json!({
        "run_id": run.run_id,
        "started_ms": run.started_ms(),
        "finished": finish.is_some(),
        "interrupted": finish.is_some_and(|f| f.interrupted),
        "exit": finish.map(|f| f.exit),
        "duration_ms": finish.map(|f| f.duration_ms),
        "counts": counts,
        "without_result": run.without_result(),
        "cmd": start.map(|s| &s.cmd),
        "cmd_trunc": start.is_some_and(|s| s.cmd_trunc),
        "user": start.map(|s| &s.user),
        "host_machine": start.map(|s| &s.host_machine),
    })
}

pub fn status(args: &StatusArgs) -> Result<i32, Fail> {
    let history = History::new(Store::default_dir()?);
    let loaded = history.recent(usize::from(args.limit))?;
    if args.json {
        let runs: Vec<Value> = loaded
            .newest_first()
            .map(|r| run_json(r, &r.counts()))
            .collect();
        print_json(&json!({
            "v": JSON_VERSION,
            "state_dir": history.root().display().to_string(),
            "unreadable_lines": loaded.unreadable,
            "runs": runs,
        }))?;
        return Ok(0);
    }
    let dir_raw = history.root().display().to_string();
    let dir = clean_line_cow(&dir_raw);
    note_unreadable(loaded.unreadable);
    if loaded.is_empty() {
        out(&format!("no runs recorded in {dir}\n"));
        return Ok(0);
    }
    let mut rendered = render_status(loaded.newest_first());
    let _ = writeln!(
        rendered,
        "records in {dir}; `fleet show RUN` prints one run"
    );
    out(&rendered);
    Ok(0)
}

fn render_status<'a>(runs: impl Iterator<Item = &'a Run>) -> String {
    let mut table = report::table(["RUN", "STARTED", "RESULT", "TIME", "HOSTS", "COMMAND"]);
    for run in runs {
        let cmd = command_line(run);
        let cmd_cell: Cow<'_, str> = if cmd.len() <= 60 {
            cmd
        } else {
            Cow::Owned(truncate_chars(&cmd, 60))
        };
        let time: Cow<'static, str> = match &run.finish {
            None => Cow::Borrowed("-"),
            Some(f) => Cow::Owned(seconds(f.duration_ms)),
        };
        table.add_row(vec![
            Cell::new(&run.run_id),
            Cell::new(local_time(run.started_ms())),
            Cell::new(result_word(run)),
            Cell::new(time),
            Cell::new(tally(run)),
            Cell::new(cmd_cell),
        ]);
    }
    // On a narrow terminal the other columns wrap: a wrapped run id cannot be copied.
    if let Some(id) = table.column_mut(0) {
        id.set_constraint(ColumnConstraint::ContentWidth);
    }
    // Room for a whole date (and its padding), so it breaks before the time and not inside.
    if let Some(started) = table.column_mut(1) {
        started.set_constraint(ColumnConstraint::LowerBoundary(Width::Fixed(12)));
    }
    format!("{table}\n")
}

pub fn show(args: &ShowArgs) -> Result<i32, Fail> {
    let history = History::new(Store::default_dir()?);
    let (mut run, unreadable) = history.find(&args.run)?;
    run.sort_as_selected();
    // Taken before the run is narrowed: they always describe the whole run.
    let counts = run.counts();
    if let Some(host) = &args.host {
        keep_host(&mut run, host)?;
    }
    let tail = if args.full { None } else { Some(args.tail) };
    if args.json {
        let results: Vec<Value> = run
            .hosts
            .iter()
            .map(|h| host_json(&history, &run.run_id, h, tail))
            .collect();
        let start = run.start.as_ref();
        let mut doc = run_json(&run, &counts);
        for (key, value) in [
            ("v", json!(JSON_VERSION)),
            ("state_dir", json!(history.root().display().to_string())),
            ("unreadable_lines", json!(unreadable)),
            ("parallel", json!(start.map_or(0, |s| s.parallel))),
            ("timeout_ms", json!(start.map_or(0, |s| s.timeout_ms))),
            ("keep_panes", json!(start.is_some_and(|s| s.keep_panes))),
            (
                "fleet_version",
                json!(start.and_then(|s| s.fleet_version.as_deref())),
            ),
            (
                "rex_version",
                json!(start.and_then(|s| s.rex_version.as_deref())),
            ),
            ("results", json!(results)),
        ] {
            doc[key] = value;
        }
        print_json(&doc)?;
        return Ok(0);
    }
    note_unreadable(unreadable);
    if !out(&render_run(&run, &counts, args.host.is_some())) || tail == Some(0) {
        return Ok(0);
    }
    // One host at a time: with --full the whole run's output may be large.
    for h in &run.hosts {
        let text = match history.output(&run.run_id, &h.result) {
            Ok(None) => continue,
            Ok(Some(text)) => render_output(&text, tail, h.result.output_ref.as_deref()),
            Err(why) => format!("({})\n", clean_line_cow(&why)),
        };
        if !out(&format!("\n{}\n{text}", report::output_heading(&h.result))) {
            break;
        }
    }
    Ok(0)
}

/// Narrow the run to one host.
fn keep_host(run: &mut Run, wanted: &str) -> Result<(), Fail> {
    let is_it = |h: &str| h.eq_ignore_ascii_case(wanted);
    let exists = run.hosts.iter().any(|h| is_it(&h.result.host))
        || run.without_result().into_iter().any(is_it);
    if !exists {
        let known: Vec<&str> = run
            .hosts
            .iter()
            .map(|h| h.result.host.as_str())
            .chain(run.without_result())
            .collect();
        return Err(Fail::Usage(format!(
            "run {} has no host {wanted:?}; it has: {}",
            run.run_id,
            truncate_chars(&known.join(", "), 300)
        )));
    }
    run.hosts.retain(|h| is_it(&h.result.host));
    if let Some(start) = &mut run.start {
        start.hosts_selected.retain(|h| is_it(h));
    }
    Ok(())
}

fn render_run(run: &Run, counts: &Counts, one_host: bool) -> String {
    let mut text = String::new();
    let _ = writeln!(text, "run:     {}", run.run_id);
    let _ = writeln!(text, "command: {}", command_line(run));
    let _ = write!(text, "started: {}", local_time(run.started_ms()));
    if let Some(s) = &run.start {
        let _ = write!(
            text,
            " by {} on {}",
            clean_line_cow(&s.user),
            clean_line_cow(&s.host_machine)
        );
    }
    text.push('\n');
    let _ = match &run.finish {
        Some(f) => writeln!(
            text,
            "result:  {} after {}",
            result_word(run),
            seconds(f.duration_ms)
        ),
        None => writeln!(
            text,
            "result:  unfinished (still running, or fleet was killed)"
        ),
    };
    if !run.hosts.is_empty() {
        let _ = writeln!(
            text,
            "{}",
            report::results_table_iter(run.hosts.iter().map(|h| &h.result))
        );
    }
    let _ = writeln!(
        text,
        "{}{}",
        if one_host { "whole run: " } else { "" },
        report::counts_line(counts)
    );
    let waiting = run.without_result();
    if !waiting.is_empty() {
        let _ = writeln!(
            text,
            "no result recorded: {}",
            clean_line_cow(&waiting.join(", "))
        );
    }
    report::write_session_notes_iter(
        &mut text,
        run.hosts.iter().map(|h| &h.result),
        "sessions left running or kept when the run ended (if still there, kill them with `rex -S HOST kill SESSION`):",
    );
    text
}

fn render_output(text: &str, tail: Option<usize>, file: Option<&str>) -> String {
    let (slice, earlier) = match tail {
        None => (text, 0),
        Some(n) => report::tail_slice(text, n),
    };
    let cleaned = clean_text(slice);
    let mut shown = String::with_capacity(cleaned.len() + 64);
    if earlier > 0 {
        let _ = writeln!(
            shown,
            "... {earlier} earlier lines in {} (--full prints them)",
            clean_line_cow(file.unwrap_or("-"))
        );
    }
    for l in cleaned.lines() {
        // `--full` means every character; a tail is a preview, as after `fleet run`.
        let _ = match tail {
            None => writeln!(shown, "{l}"),
            Some(_) if l.len() <= 300 => writeln!(shown, "{l}"),
            Some(_) => writeln!(shown, "{}", truncate_chars(l, 300)),
        };
    }
    shown
}

/// The record as written, without the fields that repeat the run, plus the saved output.
fn host_json(history: &History, run_id: &str, h: &HostRecord, tail: Option<usize>) -> Value {
    let mut doc = h.raw.clone();
    if let Some(fields) = doc.as_object_mut() {
        for key in ["v", "kind", "source", "run_id", "host_machine", "event"] {
            fields.remove(key);
        }
    }
    let (output, omitted, error) = match history.output(run_id, &h.result) {
        Ok(None) => (None, 0, None),
        Ok(Some(text)) => match tail {
            None => (Some(text), 0, None),
            Some(n) => {
                let (slice, earlier) = report::tail_slice(&text, n);
                let mut kept = String::with_capacity(slice.len() + 1);
                for line in slice.lines() {
                    kept.push_str(line);
                    kept.push('\n');
                }
                (Some(kept), earlier, None)
            }
        },
        Err(why) => (None, 0, Some(why)),
    };
    doc["output"] = json!(output);
    doc["output_omitted_lines"] = json!(omitted);
    doc["output_error"] = json!(error);
    doc
}
