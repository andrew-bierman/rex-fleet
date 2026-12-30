//! Neutralising text before it reaches a terminal, a filename, or a `-S` value.

use std::fmt::Write as _;

/// A host label is used as a `-S` value and a filename, so it must be plain.
/// Rex labels are at most 64 characters (Rex docs, `rex api describe hosts.list`, `label`).
pub fn valid_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    bytes.len() <= 63
        && first.is_ascii_alphanumeric()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub fn display_label(label: &str) -> String {
    if valid_label(label) {
        return label.to_string();
    }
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

pub fn truncate_chars(s: &str, max: usize) -> String {
    // Every UTF-8 character is at least one byte, so s.len() <= max never exceeds max chars.
    if s.len() <= max {
        return s.to_string();
    }
    let keep = max.saturating_sub(3);
    let mut cut = 0;
    for (i, (byte_idx, _)) in s.char_indices().enumerate() {
        if i == keep {
            cut = byte_idx;
        }
        if i == max {
            let mut out = String::with_capacity(cut + 3);
            out.push_str(&s[..cut]);
            out.push_str("...");
            return out;
        }
    }
    s.to_string()
}

#[inline]
fn is_plain_ascii(b: u8, keep_layout: bool) -> bool {
    (0x20..=0x7e).contains(&b) || (keep_layout && matches!(b, b'\n' | b'\t'))
}

#[inline]
fn is_hidden_unicode(c: char) -> bool {
    // Bidirectional controls can make a line read differently than it is; zero-width
    // and tag characters hide text (so do the soft hyphen, invisible operators, blank
    // Hangul and Khmer fillers and other format controls); U+2028/2029 break a line without a newline.
    matches!(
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

fn clean(s: &str, keep_layout: bool) -> String {
    let bytes = s.as_bytes();
    let Some(first_special) = bytes.iter().position(|&b| !is_plain_ascii(b, keep_layout)) else {
        return s.to_string();
    };
    let mut out = String::with_capacity(s.len());
    out.push_str(&s[..first_special]);
    let mut i = first_special;
    while i < bytes.len() {
        let b = bytes[i];
        if is_plain_ascii(b, keep_layout) {
            let start = i;
            i += 1;
            while i < bytes.len() && is_plain_ascii(bytes[i], keep_layout) {
                i += 1;
            }
            out.push_str(&s[start..i]);
        } else if b == 0x1b {
            i = skip_escape_bytes(bytes, i + 1);
        } else if b < 0x80 {
            let _ = write!(out, "\\x{b:02x}");
            i += 1;
        } else {
            let c = s[i..].chars().next().expect("valid UTF-8 boundary");
            i += c.len_utf8();
            let code = c as u32;
            if (0x80..=0x9f).contains(&code) {
                let _ = write!(out, "\\x{code:02x}");
            } else if is_hidden_unicode(c) {
                let _ = write!(out, "\\u{{{code:04x}}}");
            } else {
                out.push(c);
            }
        }
    }
    out
}

/// Consume the escape sequence that follows an ESC byte at `pos - 1`.
///
/// UTF-8 continuation and multi-byte lead bytes are all `>= 0x80`, so scanning ASCII
/// parameter/terminator bytes lands on a valid UTF-8 character boundary every time.
/// Every scan is bounded, so a truncated or hostile sequence cannot swallow the text after
/// it: output that explains a failure must stay visible.
fn skip_escape_bytes(bytes: &[u8], mut i: usize) -> usize {
    match bytes.get(i) {
        // CSI: parameter and intermediate bytes, then one final byte in 0x40..=0x7e.
        Some(b'[') => {
            i += 1;
            while bytes.get(i).is_some_and(|b| (0x20..=0x3f).contains(b)) {
                i += 1;
            }
            if bytes.get(i).is_some_and(|b| (0x40..=0x7e).contains(b)) {
                i += 1;
            }
        }
        // OSC, DCS, SOS, PM, APC: a string that ends at BEL or ST (ESC \), and never runs
        // past the end of its line. The ESC of ST is left for the caller, which strips it.
        Some(b']' | b'P' | b'X' | b'^' | b'_') => {
            i += 1;
            while let Some(&b) = bytes.get(i) {
                if matches!(b, b'\n' | 0x1b) {
                    break;
                }
                i += 1;
                if b == 0x07 {
                    break;
                }
            }
        }
        // nF escape (intermediates 0x20..=0x2f, then a final byte) or a two-character
        // escape such as ESC c or ESC 7. A control character or newline is never the final.
        _ => {
            while bytes.get(i).is_some_and(|b| (0x20..=0x2f).contains(b)) {
                i += 1;
            }
            if bytes.get(i).is_some_and(|b| (0x30..=0x7e).contains(b)) {
                i += 1;
            }
        }
    }
    i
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
    fn unterminated_sequences_do_not_swallow_the_text_after_them() {
        assert_eq!(clean_text("a\x1b"), "a");
        assert_eq!(clean_text("a\x1b[31"), "a");
        assert_eq!(clean_text("a\x1b]0;never ends"), "a");
        // A string sequence stops at the end of its line.
        assert_eq!(
            clean_text("step ok\n\x1b]\nERROR: disk full\nrm failed\n"),
            "step ok\n\nERROR: disk full\nrm failed\n"
        );
        assert_eq!(clean_text("a\x1bP1$r\nERROR x"), "a\nERROR x");
        assert_eq!(clean_line("a\x1b]0;t\nERROR x"), "a\\x0aERROR x");
        // A CSI takes parameter bytes and one final byte, nothing else.
        assert_eq!(clean_text("a\x1b[31\nERROR x"), "a\nERROR x");
        assert_eq!(clean_text("a\x1b[38;5;1\x07b"), "a\\x07b");
        assert_eq!(clean_text("a\x1b[?25lb"), "ab");
        // A bare ESC, or one with only intermediates, does not eat a newline or a control.
        assert_eq!(clean_text("a\x1b\nb"), "a\nb");
        assert_eq!(clean_text("a\x1b\rb"), "a\\x0db");
        assert_eq!(clean_text("a\x1b(\nb"), "a\nb");
        assert_eq!(clean_text("a\x1b(Bb"), "ab");
        // A new sequence may start right after an unterminated string.
        assert_eq!(clean_text("a\x1b]0;t\x1b[31mred"), "ared");
    }

    #[test]
    fn output_never_holds_a_raw_escape_or_control_byte() {
        for hostile in [
            "\x1b",
            "\x1b\x1b\x1b[",
            "\x1b]\x1b]\x1bP\x1b\\\x1b",
            "x\x1b[\x1b]0;\x07\x1b_\n\x1b^\r\x1b(\x1b",
            "a\u{9b}31m\u{9d}0;t\u{9c}\x00\x08\x0b\x7f",
        ] {
            for cleaned in [clean_text(hostile), clean_line(hostile)] {
                assert!(
                    cleaned
                        .chars()
                        .all(|c| matches!(c, '\n' | '\t') || !c.is_control()),
                    "{hostile:?} -> {cleaned:?}"
                );
            }
            assert!(!clean_line(hostile).contains(['\n', '\t']), "{hostile:?}");
        }
    }

    #[test]
    fn invisible_and_line_breaking_characters_are_escaped() {
        assert_eq!(clean_line("a\u{2028}b\u{2029}c"), "a\\u{2028}b\\u{2029}c");
        assert_eq!(
            clean_text("\u{200e}a\u{200f}b\u{061c}"),
            "\\u{200e}a\\u{200f}b\\u{061c}"
        );
        assert_eq!(
            clean_text("p\u{200b}a\u{2060}w\u{feff}d"),
            "p\\u{200b}a\\u{2060}w\\u{feff}d"
        );
        assert_eq!(
            clean_text("x\u{e0001}\u{e0041}\u{e007f}y"),
            "x\\u{e0001}\\u{e0041}\\u{e007f}y"
        );
        // Soft hyphen, invisible math operators, Mongolian vowel separator and the combining
        // grapheme joiner draw nothing, so they can hide text the same way.
        assert_eq!(
            clean_line("a\u{ad}b\u{2061}\u{2064}c\u{180e}d\u{34f}e"),
            "a\\u{00ad}b\\u{2061}\\u{2064}c\\u{180e}d\\u{034f}e"
        );
        // Ordinary non-ASCII text, including the neighbours of the escaped ranges, is kept.
        for plain in [
            "héllo wörld",
            "日本語 ✓ 🎄",
            "👨\u{200d}👩\u{200d}👧 می\u{200c}خواهم",
            "a\u{2010}b\u{2027}c\u{2030}",
            "\u{e0080}",
        ] {
            assert_eq!(clean_text(plain), plain);
        }
    }

    #[test]
    fn truncation_marks_the_cut_on_char_boundaries() {
        assert_eq!(truncate_chars("abcdef", 6), "abcdef");
        assert_eq!(truncate_chars("abcdefg", 6), "abc...");
        assert_eq!(truncate_chars("ééééééé", 5), "éé...");
        assert_eq!(truncate_chars("ééé", 3), "ééé");
        assert_eq!(truncate_chars("abcd", 2), "...");
        assert_eq!(truncate_chars("", 0), "");
        assert_eq!(truncate_chars("abc", 0), "...");
    }

    #[test]
    fn clean_ascii_fast_path_and_mixed_unicode_escapes_match_semantics() {
        let plain = "plain ascii\tline 1\nline 2\n";
        assert_eq!(clean_text(plain), plain);
        assert_eq!(clean_line(plain), "plain ascii\\x09line 1\\x0aline 2\\x0a");
        assert_eq!(
            clean_text("prefix \x1b[32mok\x1b[0m café \u{200b} suffix"),
            "prefix ok café \\u{200b} suffix"
        );
    }

    #[test]
    fn blank_fillers_and_deprecated_format_characters_are_escaped() {
        for c in [
            '\u{115f}',
            '\u{1160}',
            '\u{17b4}',
            '\u{17b5}',
            '\u{2065}',
            '\u{206a}',
            '\u{206f}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fff0}',
            '\u{fff9}',
            '\u{fffb}',
            '\u{1bca0}',
            '\u{1bca3}',
            '\u{1d173}',
            '\u{1d17a}',
        ] {
            assert_eq!(
                clean_line(&format!("a{c}b")),
                format!("a\\u{{{:04x}}}b", c as u32)
            );
        }
        for plain in [
            "\u{1100}\u{1161}",
            "\u{2070}",
            "\u{3163}\u{3165}",
            "\u{fffd}",
            "❤\u{fe0f}",
        ] {
            assert_eq!(clean_text(plain), plain);
        }
    }
}
