//! Neutralising text before it reaches a terminal, a filename, or a `-S` value.

/// A host label is used as a `-S` value and a filename, so it must be plain.
/// Rex labels are at most 64 characters (Rex docs, `rex api describe hosts.list`, `label`).
pub fn valid_label(label: &str) -> bool {
    let mut chars = label.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    label.len() <= 63
        && first.is_ascii_alphanumeric()
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// A printable stand-in for a label that failed `valid_label`.
pub fn display_label(label: &str) -> String {
    let cleaned: String = clean_line(label)
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .take(63)
        .collect();
    if cleaned.is_empty() {
        "_".into()
    } else {
        cleaned
    }
}

/// Strip terminal escape sequences and escape the remaining control characters
/// as `\xNN`. Newline and tab survive, so multi-line output stays readable.
pub fn clean_text(s: &str) -> String {
    clean(s, true)
}

/// Like `clean_text`, but newline and tab are escaped too: one physical line out.
pub fn clean_line(s: &str) -> String {
    clean(s, false)
}

/// Keep at most `max` characters, marking the cut.
pub fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max.saturating_sub(3)).collect();
    out.push_str("...");
    out
}

fn clean(s: &str, keep_layout: bool) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\x1b' => skip_escape(&mut chars),
            '\n' | '\t' if keep_layout => out.push(c),
            c if (c as u32) < 0x20 || (0x7f..=0x9f).contains(&(c as u32)) => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            // Bidirectional overrides can make a line read differently than it is.
            '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => {
                out.push_str(&format!("\\u{{{:04x}}}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// Consume the escape sequence that follows an ESC already taken from `chars`.
fn skip_escape(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    match chars.next() {
        // CSI: parameters, then a final byte in 0x40..=0x7e.
        Some('[') => {
            for c in chars.by_ref() {
                if ('\x40'..='\x7e').contains(&c) {
                    break;
                }
            }
        }
        // OSC, DCS, SOS, PM, APC: a string that ends at BEL or ST (ESC \).
        Some(']' | 'P' | 'X' | '^' | '_') => {
            while let Some(c) = chars.next() {
                if c == '\x07' {
                    break;
                }
                if c == '\x1b' {
                    if chars.peek() == Some(&'\\') {
                        chars.next();
                    }
                    break;
                }
            }
        }
        // nF escape: intermediates 0x20..=0x2f, then one final byte.
        Some(c) if ('\x20'..='\x2f').contains(&c) => {
            for c in chars.by_ref() {
                if !('\x20'..='\x2f').contains(&c) {
                    break;
                }
            }
        }
        // Two-character escape such as ESC c or ESC 7.
        Some(_) | None => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels() {
        for ok in ["a", "studio", "a.b_c-d", "9lives"] {
            assert!(valid_label(ok), "{ok}");
        }
        let long = "a".repeat(64);
        for bad in [
            "",
            "-x",
            ".x",
            "a b",
            "a/b",
            "a;b",
            "é",
            "a\nb",
            long.as_str(),
        ] {
            assert!(!valid_label(bad), "{bad:?}");
        }
    }

    #[test]
    fn display_label_is_plain_and_nonempty() {
        assert_eq!(display_label("a b\x1b[31m;c"), "a_b_c");
        assert_eq!(display_label(""), "_");
        assert_eq!(display_label("-weird label"), "-weird_label");
    }

    #[test]
    fn strips_csi_osc_and_dcs() {
        assert_eq!(clean_text("a\x1b[31mred\x1b[0mb"), "aredb");
        assert_eq!(clean_text("x\x1b]0;evil title\x07y"), "xy");
        assert_eq!(
            clean_text("x\x1b]8;;http://e\x1b\\link\x1b]8;;\x1b\\y"),
            "xlinky"
        );
        assert_eq!(clean_text("p\x1bPq data\x1b\\q"), "pq");
        assert_eq!(clean_text("a\x1bcb"), "ab");
    }

    #[test]
    fn escapes_controls_but_keeps_layout_in_text_only() {
        assert_eq!(
            clean_text("a\nb\tc\rd\x07e\x7f"),
            "a\nb\tc\\x0dd\\x07e\\x7f"
        );
        assert_eq!(clean_line("a\nb\tc"), "a\\x0ab\\x09c");
        assert_eq!(clean_text("c1\u{9b}x"), "c1\\x9bx");
        assert_eq!(clean_text("\u{202e}rtl"), "\\u{202e}rtl");
    }

    #[test]
    fn unterminated_sequences_do_not_panic() {
        assert_eq!(clean_text("a\x1b"), "a");
        assert_eq!(clean_text("a\x1b[31"), "a");
        assert_eq!(clean_text("a\x1b]0;never ends"), "a");
    }

    #[test]
    fn truncation_marks_the_cut_on_char_boundaries() {
        assert_eq!(truncate_chars("abcdef", 6), "abcdef");
        assert_eq!(truncate_chars("abcdefg", 6), "abc...");
        assert_eq!(truncate_chars("ééééééé", 5), "éé...");
    }
}
