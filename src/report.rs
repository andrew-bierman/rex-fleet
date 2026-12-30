//! Everything printed for people: the confirm screen, the dry-run plan, the summary.
//! All text from outside (labels, errors, output) is sanitised before it gets here
//! or inside here; nothing raw reaches the terminal.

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

/// The command as one line that bash reads back as exactly `argv`. An argument with control
/// or invisible characters is written as `$'...'`, so nothing that will run is hidden.
pub fn shell_line(argv: &[String]) -> String {
    argv.iter()
        .map(|arg| {
            if is_clean_line(arg)
                && let Ok(quoted) = shlex::try_quote(arg)
            {
                quoted.into_owned()
            } else {
                ansi_c_quote(arg)
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn ansi_c_quote(arg: &str) -> String {
    let mut out = String::with_capacity(arg.len() + 3);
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
    out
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

fn host_lines(hosts: &[Planned]) -> String {
    let mut out = String::new();
    for h in hosts {
        let (what, why) = match &h.disposition {
            Disposition::Run => ("will run", String::new()),
            Disposition::Unreachable { detail, .. } => (
                "unreachable",
                format!("  ({})", truncate_chars(&clean_line(detail), 100)),
            ),
            Disposition::Skipped { detail, .. } => (
                "skipped",
                format!("  ({})", truncate_chars(&clean_line(detail), 100)),
            ),
        };
        let _ = writeln!(out, "  {:<24} {what}{why}", clean_line(&h.label));
    }
    out
}

pub fn render_plan(p: &PlanView) -> String {
    let mut out = String::new();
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
            .map_or("version unknown".into(), clean_line)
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
    let _ = writeln!(out, "hosts ({} selected, {run} will run):", p.hosts.len());
    out.push_str(&host_lines(p.hosts));
    out
}

pub fn render_dry_run(p: &PlanView) -> String {
    format!(
        "DRY RUN: nothing was executed and nothing was written.\n{}",
        render_plan(p)
    )
}

fn state_cell(r: &HostResult) -> String {
    match r.error_kind {
        Some(ErrorKind::Cap) => "failed (cap)".into(),
        Some(ErrorKind::Interrupted) => format!("{} (interrupted)", r.state.as_str()),
        _ => r.state.as_str().into(),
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

/// One row per host.
pub fn results_table(results: &[HostResult]) -> Table {
    let mut table = table(["HOST", "STATE", "EXIT", "TIME", "OUTPUT", "NOTE"]);
    for r in results {
        let output = if r.output_bytes == 0 {
            "-".to_string()
        } else {
            format!(
                "{}{}",
                ByteSize(r.output_bytes),
                if r.truncated { " (tail)" } else { "" }
            )
        };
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
        table.add_row(vec![
            Cell::new(clean_line(&r.host)),
            Cell::new(state_cell(r)),
            Cell::new(r.exit_code.map_or("-".into(), |c| c.to_string())),
            Cell::new(if r.duration_ms == 0 {
                "-".into()
            } else {
                seconds(r.duration_ms)
            }),
            Cell::new(output),
            Cell::new(truncate_chars(&clean_line(note.trim()), 90)),
        ]);
    }
    table
}

pub fn counts_line(counts: &Counts) -> String {
    format!(
        "ok {}  failed {}  unreachable {}  timeout {}  skipped {}",
        counts.ok, counts.failed, counts.unreachable, counts.timeout, counts.skipped
    )
}

pub fn output_heading(r: &HostResult) -> String {
    format!("--- {} ({}) ---", clean_line(&r.host), state_cell(r))
}

/// Sessions the run did not kill, under `kept_heading`, then what it could not account for.
pub fn session_notes(results: &[HostResult], kept_heading: &str) -> String {
    let mut out = String::new();
    let kept: Vec<_> = results
        .iter()
        .filter(|r| r.session.is_some() && !r.killed)
        .collect();
    if !kept.is_empty() {
        let _ = writeln!(out, "{kept_heading}");
        for r in kept {
            let _ = writeln!(
                out,
                "  {}  {}",
                clean_line(&r.host),
                clean_line(r.session.as_deref().unwrap_or(""))
            );
        }
    }
    for r in results {
        if !r.orphans_killed.is_empty() {
            let _ = writeln!(
                out,
                "note: {} had a session fleet was never told about (the `rex new` did not return cleanly); found by label and killed: {}",
                clean_line(&r.host),
                clean_line(&r.orphans_killed.join(", "))
            );
        }
        if let Some(w) = &r.orphan_warning {
            let _ = writeln!(out, "WARNING: {}: {}", clean_line(&r.host), clean_line(w));
        }
    }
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
        clean_line(&state_dir.display().to_string())
    );
    out.push_str(&session_notes(
        results,
        "sessions left running or kept (kill them with `rex -S HOST kill SESSION`):",
    ));
    if tail_lines > 0 {
        for r in results.iter().filter(|r| r.preview.is_some()) {
            let raw = r.preview.as_deref().unwrap_or("");
            let (slice, from) = tail_slice(raw, tail_lines);
            let text = clean_text(slice);
            let _ = writeln!(out, "\n{}", output_heading(r));
            if from > 0 {
                let _ = writeln!(
                    out,
                    "... {from} earlier lines {}",
                    r.output_ref
                        .as_deref()
                        .map_or("were not saved".into(), |f| format!("in {}", clean_line(f)))
                );
            }
            for l in text.lines() {
                let _ = writeln!(out, "{}", truncate_chars(l, 300));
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
}
