//! Everything printed for people: the confirm screen, the dry-run plan, the summary.
//! All text from outside (labels, errors, output) is sanitised before it gets here
//! or inside here; nothing raw reaches the terminal.

use std::borrow::Cow;
use std::fmt::Write;
use std::io::Write as _;
use std::path::Path;

use bytesize::ByteSize;
use comfy_table::{Cell, ContentArrangement, Table, presets::UTF8_FULL_CONDENSED};

use crate::result::{Counts, ErrorKind, HostResult};
use crate::sanitize::{clean_line, clean_text, truncate_chars};

#[derive(Debug, Clone)]
pub enum Disposition {
    Run,
    Unreachable { kind: ErrorKind, detail: String },
    Skipped { kind: ErrorKind, detail: String },
}

#[derive(Debug, Clone)]
pub struct Planned {
    /// A printable label; for an invalid one this is a stand-in, not the real value.
    pub label: String,
    /// The label as Rex gave it. Only used for a host that will run (it is validated then).
    pub real: String,
    pub disposition: Disposition,
}

pub struct PlanView<'a> {
    pub argv: &'a [String],
    pub wrapped: bool,
    pub rex_version: Option<String>,
    pub timeout_s: u64,
    pub check_timeout_s: u64,
    pub parallel: usize,
    /// How many of the hosts that will run go first; fewer than all of them.
    pub canary: Option<usize>,
    pub max_output: u64,
    pub keep_panes: bool,
    pub hosts: &'a [Planned],
    pub secret_hits: &'a [String],
}

/// Print to stderr. Not `eprint!`: that panics when stderr is closed or full, and a panic in
/// the middle of a run would skip the session cleanup.
pub fn err(text: &str) {
    let _ = std::io::stderr().write_all(text.as_bytes());
}

#[inline]
fn is_clean_line_char(c: char) -> bool {
    let code = c as u32;
    if code < 0x20 || (0x7f..=0x9f).contains(&code) {
        return false;
    }
    !matches!(
        c,
        '\u{00ad}'
            | '\u{034f}'
            | '\u{061c}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180e}'
            | '\u{200b}'
            | '\u{200e}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{3164}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{fff0}'..='\u{fffb}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0000}'..='\u{e007f}'
    )
}

fn is_clean_line(s: &str) -> bool {
    if s.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        return true;
    }
    s.chars().all(is_clean_line_char)
}

/// Borrow `s` directly when it is already a clean single line, skipping `clean_line` allocation.
pub(crate) fn clean_line_cow(s: &str) -> Cow<'_, str> {
    if is_clean_line(s) {
        Cow::Borrowed(s)
    } else {
        Cow::Owned(clean_line(s))
    }
}

/// The command as one line that bash reads back as exactly `argv`. An argument with control
/// or invisible characters is written as `$'...'`, so nothing that will run is hidden.
pub fn shell_line(argv: &[String]) -> String {
    let cap: usize = argv.iter().map(|a| a.len() + 3).sum();
    let mut out = String::with_capacity(cap);
    for (i, arg) in argv.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        if is_clean_line(arg)
            && let Ok(quoted) = shlex::try_quote(arg)
        {
            out.push_str(&quoted);
        } else {
            ansi_c_quote_into(&mut out, arg);
        }
    }
    out
}

fn ansi_c_quote_into(out: &mut String, arg: &str) {
    out.push_str("$'");
    for c in arg.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\\' | '\'' => {
                out.push('\\');
                out.push(c);
            }
            // Bytes, not `\u`: that depends on the locale, and bash 3.2 does not know it.
            _ if !is_clean_line_char(c) => {
                let mut buf = [0u8; 4];
                for b in c.encode_utf8(&mut buf).bytes() {
                    let _ = write!(out, "\\x{b:02x}");
                }
            }
            _ => out.push(c),
        }
    }
    out.push('\'');
}

/// Return the tail slice covering at most the last `max_lines` lines of `text`, along with
/// the number of earlier lines omitted. Scans backwards over UTF-8 bytes without allocating
/// a `Vec` of every line, matching `str::lines()` line counts exactly.
pub fn tail_slice(text: &str, max_lines: usize) -> (&str, usize) {
    if text.is_empty() {
        return ("", 0);
    }
    let body = text.strip_suffix('\n').unwrap_or(text);
    let bytes = body.as_bytes();
    if max_lines == 0 {
        let total = 1 + bytes.iter().filter(|&&b| b == b'\n').count();
        return ("", total);
    }
    let mut seen = 0usize;
    for i in (0..bytes.len()).rev() {
        if bytes[i] == b'\n' {
            seen += 1;
            if seen == max_lines {
                let earlier = 1 + bytes[..i].iter().filter(|&&b| b == b'\n').count();
                return (&text[i + 1..], earlier);
            }
        }
    }
    (text, 0)
}

fn write_host_lines(out: &mut String, hosts: &[Planned], mut canaries: usize) {
    for h in hosts {
        let label = clean_line_cow(&h.label);
        match &h.disposition {
            Disposition::Run if canaries > 0 => {
                canaries -= 1;
                let _ = writeln!(out, "  {label:<24} will run first (canary)");
            }
            Disposition::Run => {
                let _ = writeln!(out, "  {label:<24} will run");
            }
            Disposition::Unreachable { detail, .. } => {
                let detail = clean_line_cow(detail);
                if detail.len() <= 100 {
                    let _ = writeln!(out, "  {label:<24} unreachable  ({detail})");
                } else {
                    let _ = writeln!(
                        out,
                        "  {label:<24} unreachable  ({})",
                        truncate_chars(&detail, 100)
                    );
                }
            }
            Disposition::Skipped { detail, .. } => {
                let detail = clean_line_cow(detail);
                if detail.len() <= 100 {
                    let _ = writeln!(out, "  {label:<24} skipped  ({detail})");
                } else {
                    let _ = writeln!(
                        out,
                        "  {label:<24} skipped  ({})",
                        truncate_chars(&detail, 100)
                    );
                }
            }
        }
    }
}

fn write_plan(out: &mut String, p: &PlanView) {
    let _ = writeln!(out, "command: {}", shell_line(p.argv));
    if p.wrapped {
        let _ = writeln!(
            out,
            "         (one script string, wrapped as bash -c; rex does not parse shell syntax)"
        );
    }
    let _ = writeln!(
        out,
        "rex:     {}",
        p.rex_version
            .as_deref()
            .map_or(Cow::Borrowed("version unknown"), clean_line_cow)
    );
    let _ = writeln!(
        out,
        "limits:  command timeout {}s, check timeout {}s, parallel {}, output cap {}, keep panes {}",
        p.timeout_s,
        p.check_timeout_s,
        p.parallel,
        ByteSize(p.max_output),
        if p.keep_panes { "yes" } else { "no" }
    );
    for hit in p.secret_hits {
        let _ = writeln!(
            out,
            "WARNING: {hit}. Arguments are visible in `ps` on the host. Run records save flagged ones as <redacted>."
        );
    }
    let run = p
        .hosts
        .iter()
        .filter(|h| matches!(h.disposition, Disposition::Run))
        .count();
    if let Some(n) = p.canary {
        let _ = writeln!(
            out,
            "canary:  {n} first; the other {} only if every canary finishes ok",
            run - n
        );
    }
    let _ = writeln!(out, "hosts ({} selected, {run} will run):", p.hosts.len());
    write_host_lines(out, p.hosts, p.canary.unwrap_or(0));
}

pub fn render_plan(p: &PlanView) -> String {
    let mut out = String::with_capacity(256 + p.hosts.len() * 48);
    write_plan(&mut out, p);
    out
}

pub fn render_dry_run(p: &PlanView) -> String {
    let mut out = String::with_capacity(320 + p.hosts.len() * 48);
    out.push_str("DRY RUN: nothing was executed and nothing was written.\n");
    write_plan(&mut out, p);
    out
}

fn state_cell(r: &HostResult) -> Cow<'static, str> {
    match r.error_kind {
        Some(ErrorKind::Cap) => Cow::Borrowed("failed (cap)"),
        Some(ErrorKind::Interrupted) => Cow::Owned(format!("{} (interrupted)", r.state.as_str())),
        _ => Cow::Borrowed(r.state.as_str()),
    }
}

/// An empty table in fleet's style.
pub fn table<const N: usize>(header: [&str; N]) -> Table {
    let mut table = Table::new();
    table
        .load_preset(UTF8_FULL_CONDENSED)
        .set_content_arrangement(ContentArrangement::Dynamic)
        .set_header(header);
    // A terminal that reports no width (some ptys say 0 columns) is not one column wide.
    if table.width() == Some(0) {
        table.set_content_arrangement(ContentArrangement::Disabled);
    }
    table
}

pub fn seconds(ms: u64) -> String {
    format!("{:.1}s", ms as f64 / 1000.0)
}

/// One row per host, accepting any iterator of borrowed results so callers need not clone.
pub fn results_table_iter<'a>(results: impl IntoIterator<Item = &'a HostResult>) -> Table {
    let mut table = table(["HOST", "STATE", "EXIT", "TIME", "OUTPUT", "NOTE"]);
    for r in results {
        let output: Cow<'static, str> = if r.output_bytes == 0 {
            Cow::Borrowed("-")
        } else if r.truncated {
            Cow::Owned(format!("{} (tail)", ByteSize(r.output_bytes)))
        } else {
            Cow::Owned(ByteSize(r.output_bytes).to_string())
        };
        let note_cell: Cow<'_, str> =
            if r.error.is_none() && r.kill_error.is_none() && !r.scrollback_possibly_dropped {
                Cow::Borrowed("")
            } else {
                let mut note = r.error.clone().unwrap_or_default();
                if let Some(k) = &r.kill_error {
                    if !note.is_empty() {
                        note.push(' ');
                    }
                    let _ = write!(note, "[kill failed: {k}]");
                }
                if r.scrollback_possibly_dropped {
                    if !note.is_empty() {
                        note.push(' ');
                    }
                    note.push_str("[scrollback may have dropped early lines]");
                }
                let trimmed = note.trim();
                let cleaned = clean_line_cow(trimmed);
                if cleaned.len() <= 90 {
                    if matches!(cleaned, Cow::Borrowed(_)) && trimmed.len() == note.len() {
                        Cow::Owned(note)
                    } else {
                        Cow::Owned(cleaned.into_owned())
                    }
                } else {
                    Cow::Owned(truncate_chars(&cleaned, 90))
                }
            };
        let exit: Cow<'static, str> = match r.exit_code {
            None => Cow::Borrowed("-"),
            Some(c) => Cow::Owned(c.to_string()),
        };
        let time: Cow<'static, str> = if r.duration_ms == 0 {
            Cow::Borrowed("-")
        } else {
            Cow::Owned(seconds(r.duration_ms))
        };
        table.add_row(vec![
            Cell::new(clean_line_cow(&r.host)),
            Cell::new(state_cell(r)),
            Cell::new(exit),
            Cell::new(time),
            Cell::new(output),
            Cell::new(note_cell),
        ]);
    }
    table
}

/// One row per host.
pub fn results_table(results: &[HostResult]) -> Table {
    results_table_iter(results)
}

pub fn counts_line(counts: &Counts) -> String {
    format!(
        "ok {}  failed {}  unreachable {}  timeout {}  skipped {}",
        counts.ok, counts.failed, counts.unreachable, counts.timeout, counts.skipped
    )
}

pub fn output_heading(r: &HostResult) -> String {
    format!("--- {} ({}) ---", clean_line_cow(&r.host), state_cell(r))
}

/// Append sessions the run did not kill, under `kept_heading`, then what it could not account for.
pub fn write_session_notes_iter<'a, I>(out: &mut String, results: I, kept_heading: &str)
where
    I: IntoIterator<Item = &'a HostResult> + Clone,
{
    let mut printed_kept_heading = false;
    for r in results.clone() {
        if r.session.is_some() && !r.killed {
            if !printed_kept_heading {
                let _ = writeln!(out, "{kept_heading}");
                printed_kept_heading = true;
            }
            let _ = writeln!(
                out,
                "  {}  {}",
                clean_line_cow(&r.host),
                clean_line_cow(r.session.as_deref().unwrap_or(""))
            );
        }
    }
    for r in results {
        if !r.orphans_killed.is_empty() {
            let _ = writeln!(
                out,
                "note: {} had a session fleet was never told about (the `rex new` did not return cleanly); found by label and killed: {}",
                clean_line_cow(&r.host),
                clean_line_cow(&r.orphans_killed.join(", "))
            );
        }
        if let Some(w) = &r.orphan_warning {
            let _ = writeln!(
                out,
                "WARNING: {}: {}",
                clean_line_cow(&r.host),
                clean_line_cow(w)
            );
        }
    }
}

/// Sessions the run did not kill, under `kept_heading`, then what it could not account for.
pub fn session_notes(results: &[HostResult], kept_heading: &str) -> String {
    let mut out = String::new();
    write_session_notes_iter(&mut out, results, kept_heading);
    out
}

pub fn render_summary(
    results: &[HostResult],
    counts: &Counts,
    state_dir: &Path,
    run_id: &str,
    tail_lines: usize,
) -> String {
    let mut out = format!("{}\n{}\n", results_table(results), counts_line(counts));
    let _ = writeln!(
        out,
        "run {run_id}; records and output in {}",
        clean_line_cow(&state_dir.display().to_string())
    );
    write_session_notes_iter(
        &mut out,
        results,
        "sessions left running or kept (kill them with `rex -S HOST kill SESSION`):",
    );
    if tail_lines > 0 {
        for r in results.iter().filter(|r| r.preview.is_some()) {
            let raw = r.preview.as_deref().unwrap_or("");
            let (slice, from) = tail_slice(raw, tail_lines);
            let text = clean_text(slice);
            let _ = writeln!(out, "\n{}", output_heading(r));
            if from > 0 {
                let _ = match r.output_ref.as_deref() {
                    Some(f) => writeln!(out, "... {from} earlier lines in {}", clean_line_cow(f)),
                    None => writeln!(out, "... {from} earlier lines were not saved"),
                };
            }
            for l in text.lines() {
                if l.len() <= 300 {
                    let _ = writeln!(out, "{l}");
                } else {
                    let _ = writeln!(out, "{}", truncate_chars(l, 300));
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::result::State;
    use std::path::PathBuf;

    fn s(a: &[&str]) -> Vec<String> {
        a.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn plan_lists_hosts_command_and_limits() {
        let hosts = vec![
            Planned {
                label: "alpha".into(),
                real: "alpha".into(),
                disposition: Disposition::Run,
            },
            Planned {
                label: "bravo".into(),
                real: "bravo".into(),
                disposition: Disposition::Unreachable {
                    kind: ErrorKind::Unreachable,
                    detail: "down: not rex".into(),
                },
            },
        ];
        let argv = s(&["bash", "-c", "echo a; false"]);
        let text = render_dry_run(&PlanView {
            argv: &argv,
            wrapped: false,
            rex_version: Some("0.1.0-preview.22 (api 19)".into()),
            timeout_s: 60,
            check_timeout_s: 5,
            parallel: 8,
            canary: None,
            max_output: 1 << 20,
            keep_panes: false,
            hosts: &hosts,
            secret_hits: &[],
        });
        assert!(text.contains("nothing was executed"));
        assert!(text.contains("bash -c 'echo a; false'"));
        assert!(text.contains("alpha") && text.contains("will run"));
        assert!(
            text.contains("bravo")
                && text.contains("unreachable")
                && text.contains("down: not rex")
        );
        assert!(text.contains("2 selected, 1 will run"));
    }

    #[test]
    fn hostile_text_is_neutral_in_the_summary() {
        let mut r = HostResult::new("a\x1b]0;pwn\x07", State::Failed);
        r.set_error(ErrorKind::Transport, "bad \x1b[31mred\x1b[0m \x07 end");
        r.preview = Some("line1\n\x1b]52;c;ZXZpbA==\x07line2\x01\n".into());
        r.output_ref = Some("out/R/a.txt".into());
        let counts = Counts::of(std::slice::from_ref(&r));
        let text = render_summary(&[r], &counts, &PathBuf::from("/s"), "RUN", 5);
        assert!(
            !text.contains('\x1b') && !text.contains('\x07') && !text.contains('\x01'),
            "{text:?}"
        );
        assert!(text.contains("line2\\x01"));
    }

    #[test]
    fn summary_tail_keeps_the_last_lines_and_points_at_the_file() {
        let mut r = HostResult::new("a", State::Ok);
        r.preview = Some((1..=20).map(|i| format!("l{i}\n")).collect());
        r.output_ref = Some("out/R/a.txt".into());
        r.output_bytes = 60;
        let counts = Counts::of(std::slice::from_ref(&r));
        let text = render_summary(&[r], &counts, &PathBuf::from("/s"), "RUN", 3);
        assert!(text.contains("l20") && text.contains("l18") && !text.contains("l17\n"));
        assert!(text.contains("17 earlier lines in out/R/a.txt"));
    }

    #[test]
    fn wide_cells_do_not_blow_up() {
        let mut r = HostResult::new(&"h".repeat(60), State::Failed);
        r.set_error(ErrorKind::Transport, "x".repeat(1000));
        let counts = Counts::of(std::slice::from_ref(&r));
        let text = render_summary(&[r], &counts, &PathBuf::from("/s"), "RUN", 0);
        assert!(text.contains("..."));
    }

    #[test]
    fn tail_slice_matches_lines_across_edge_cases() {
        for sample in [
            "",
            "\n",
            "\r\n",
            "one",
            "one\n",
            "a\nb\nc",
            "a\nb\nc\n",
            "a\r\nb\r\nc\r\n",
            "a\nb\n\n",
            "a\x1b]0;unterminated\nb\nc\n",
        ] {
            let expected_all: Vec<&str> = sample.lines().collect();
            for n in [0, 1, 2, 3, 10] {
                let (slice, omitted) = tail_slice(sample, n);
                let expected_from = expected_all.len().saturating_sub(n);
                assert_eq!(omitted, expected_from, "sample={sample:?} n={n}");
                let got_lines: Vec<&str> = slice.lines().collect();
                assert_eq!(
                    got_lines,
                    &expected_all[expected_from..],
                    "sample={sample:?} n={n}"
                );
                // Escaped output after slicing must match slicing after escaping.
                let cleaned_full = clean_text(sample);
                let cleaned_full_lines: Vec<&str> = cleaned_full.lines().collect();
                let cleaned_tail = clean_text(slice);
                let cleaned_tail_lines: Vec<&str> = cleaned_tail.lines().collect();
                assert_eq!(
                    cleaned_tail_lines,
                    &cleaned_full_lines[expected_from..],
                    "clean_text parity sample={sample:?} n={n}"
                );
            }
        }
    }

    #[test]
    fn shell_line_quotes_clean_and_hostile_arguments_in_one_buffer() {
        assert_eq!(shell_line(&s(&["uptime"])), "uptime");
        assert_eq!(
            shell_line(&s(&["bash", "-c", "echo a; false"])),
            "bash -c 'echo a; false'"
        );
        assert_eq!(
            shell_line(&s(&["printf", "a\nb\t'\\x\x1b"])),
            "printf $'a\\nb\\t\\'\\\\x\\x1b'"
        );
    }

    #[test]
    fn iter_table_and_session_notes_match_slice_helpers() {
        let mut a = HostResult::new("alpha", State::Ok);
        a.exit_code = Some(0);
        a.duration_ms = 1200;
        a.session = Some("session:1".into());
        a.killed = false;
        let mut b = HostResult::new("bravo", State::Failed);
        b.set_error(ErrorKind::Cap, "limit reached");
        b.orphans_killed = vec!["session:9".into()];
        let results = vec![a, b];
        assert_eq!(
            results_table(&results).to_string(),
            results_table_iter(results.iter()).to_string()
        );
        let mut notes = String::new();
        write_session_notes_iter(&mut notes, results.iter(), "kept:");
        assert_eq!(notes, session_notes(&results, "kept:"));
        assert!(notes.contains("kept:\n  alpha  session:1\n"));
        assert!(notes.contains("found by label and killed: session:9"));
    }
}
