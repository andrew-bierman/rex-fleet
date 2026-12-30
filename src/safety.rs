//! Guard rails that apply before anything runs anywhere.

use std::borrow::Cow;
use std::io::{BufRead, IsTerminal};
use std::sync::LazyLock;

use regex::Regex;

pub struct Prepared {
    pub argv: Vec<String>,
    pub wrapped: bool,
}

/// Turn what followed `--` into the argv handed to `rex new`.
///
/// Rex does not parse the command as shell syntax (OBSERVED: `echo a; false` as one
/// string gives exit 127), so a lone argument that contains whitespace is taken
/// to be a script and wrapped as `bash -c`. More than one argument passes through exactly.
pub fn prepare_command(args: &[String]) -> Result<Prepared, String> {
    if args.is_empty() || args.iter().all(|a| a.trim().is_empty()) {
        return Err(
            "no command given: put it after `--`, for example `fleet run -- uptime`".into(),
        );
    }
    if args[0].trim().is_empty() {
        return Err("the command's first word is empty".into());
    }
    if args.iter().any(|a| a.contains('\0')) {
        return Err("the command contains a NUL byte".into());
    }
    if args.len() == 1 && args[0].contains(char::is_whitespace) {
        return Ok(Prepared {
            argv: vec!["bash".into(), "-c".into(), args[0].clone()],
            wrapped: true,
        });
    }
    Ok(Prepared {
        argv: args.to_vec(),
        wrapped: false,
    })
}

// The name may be a quoted JSON key, itself escaped inside a script (`\"password\":`).
// The value must start with a real character: `grep 'auth: ' file` has only a closing quote there.
static SECRET_ASSIGN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(token|passphrase|passw(?:or)?d|secret|(?:api|access|private)[_-]?key|auth|credential)([a-z0-9_-]*)((?:\\?["'])?\s*[=:]\s*)(["']?[^\s"'])"#)
        .expect("static regex")
});
// `DB_PASS=` and `MYSQL_PWD=`. Too short a word to look for outside a variable name, and a
// value that starts with `/` is a directory.
static SHORT_ASSIGN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\b[A-Z0-9_]*_(?:PASS|PWD)=(["']?[^\s"'/])"#).expect("static regex")
});
// Group 1 marks a switch such as `--no-password` or `--ask-password`, which takes no secret.
static SECRET_FLAG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^--?(?:(no|ask|skip)[_-])?(?:[a-z0-9]+[_-])*(?:token|pass(?:phrase|w(?:or)?d)?|secret|(?:api|access|private|secret)[_-]?key|auth(?:[_-]?(?:token|pass|key))?|authorization|credentials?)$")
        .expect("static regex")
});
static BEARER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)bearer\s+(\S{8,})").expect("static regex"));
static KNOWN_TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.|npm_[A-Za-z0-9]{30,}|glpat-[A-Za-z0-9_-]{20,}|tskey-[a-z]+-[A-Za-z0-9-]{10,}|AIza[A-Za-z0-9_-]{35})|-----BEGIN [A-Z ]*PRIVATE KEY-----(?:\s|\\n)*[A-Za-z0-9+/]{16}")
        .expect("static regex")
});
// A password that starts with `$` is a shell expansion, not a literal.
static URL_USERINFO: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)[a-z][a-z0-9+.-]*://[^/\s:@]*:([^/\s@]*)@").expect("static regex")
});

fn starts_with_ignore_ascii_case(s: &str, prefix: &str) -> bool {
    s.as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

fn ends_with_ignore_ascii_case(s: &str, suffix: &str) -> bool {
    s.len() >= suffix.len()
        && s.as_bytes()[s.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
}

fn contains_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    !needle.is_empty()
        && haystack
            .as_bytes()
            .windows(needle.len())
            .any(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
}

fn pair_ends_with_ignore_ascii_case(a: &str, b: &str, suffix: &str) -> bool {
    let total = a.len() + b.len();
    if total < suffix.len() {
        return false;
    }
    let skip = total - suffix.len();
    let a_part = if skip < a.len() {
        &a.as_bytes()[skip..]
    } else {
        &[]
    };
    let b_part = &b.as_bytes()[skip.saturating_sub(a.len())..];
    let (s1, s2) = suffix.as_bytes().split_at(a_part.len());
    a_part.eq_ignore_ascii_case(s1) && b_part.eq_ignore_ascii_case(s2)
}

/// Whether a name built from a secret keyword and what follows it really names a secret:
/// not a count (`max_tokens`), an author, an `...Authentication` switch, or a file to read.
fn names_a_secret(keyword: &str, tail: &str) -> bool {
    let count = keyword.eq_ignore_ascii_case("token")
        && starts_with_ignore_ascii_case(tail, "s")
        && !tail[1..].starts_with(|c: char| c.is_ascii_alphabetic());
    let author = keyword.eq_ignore_ascii_case("auth")
        && starts_with_ignore_ascii_case(tail, "or")
        && !starts_with_ignore_ascii_case(tail, "ori");
    let switch = pair_ends_with_ignore_ascii_case(keyword, tail, "authentication");
    let file =
        ends_with_ignore_ascii_case(tail, "file") || ends_with_ignore_ascii_case(tail, "path");
    let tokenizer =
        keyword.eq_ignore_ascii_case("token") && starts_with_ignore_ascii_case(tail, "iz");
    !(count || author || switch || file || tokenizer)
}

/// `yes`, `off` and the like: a setting about secrets (`GSSAPIDelegateCredentials=no`).
fn is_switch_value(value: &str) -> bool {
    let word = value
        .trim_start_matches(['"', '\''])
        .split(|c: char| !c.is_ascii_alphanumeric())
        .next()
        .unwrap_or("");
    ["yes", "no", "true", "false", "on", "off"]
        .iter()
        .any(|w| word.eq_ignore_ascii_case(w))
        && value
            .trim_matches(['"', '\''])
            .chars()
            .nth(word.len())
            .is_none_or(|c| {
                c.is_whitespace() || matches!(c, '"' | '\'' | ';' | '&' | '|' | ')' | ',' | '}')
            })
}

/// The value is not a secret itself: read on the host, a yes/no setting, or the path of a key.
fn is_harmless_value(name: &str, value: &str) -> bool {
    let key_path = contains_ignore_ascii_case(name, "private")
        && value
            .trim_start_matches(['"', '\''])
            .starts_with(['/', '~', '.']);
    is_shell_expansion(value) || is_switch_value(value) || key_path
}

/// `$(...)`, `${...}`, `$NAME` or backticks: the secret is read on the host, not carried here.
/// A `$` or backtick that is not a complete expansion is a literal character: `' $ecret99 '` and
/// `` `ecret99 `` (no closing backtick) are carried here, so they are secrets, not expansions.
/// `$NAME` counts only for a conventional all-caps name (`$PW`, `$API_TOKEN`); a mixed- or
/// lower-case name (`$ecret99`, `$Secret`) is treated as literal, which is the safe side.
fn is_shell_expansion(value: &str) -> bool {
    let value = value.strip_prefix('\\').unwrap_or(value);
    let value = value
        .strip_prefix('"')
        .or_else(|| value.strip_prefix('\''))
        .unwrap_or(value);
    if let Some(rest) = value.strip_prefix('`') {
        // A backtick expansion needs a closing backtick with something inside it.
        return rest.contains('`') && !rest.starts_with('`');
    }
    let Some(rest) = value.strip_prefix('$') else {
        return false;
    };
    let Some(first) = rest.chars().next() else {
        return false;
    };
    match first {
        '(' => rest[1..].contains(')'),
        '{' => rest[1..].contains('}'),
        '?' | '#' | '@' | '*' | '$' | '!' | '-' | '0'..='9' => true,
        'A'..='Z' | '_' => {
            let name_len = rest
                .bytes()
                .take_while(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
                .count();
            name_len > 0
                && !rest
                    .as_bytes()
                    .get(name_len)
                    .is_some_and(u8::is_ascii_lowercase)
        }
        _ => false,
    }
}

/// Whether a URL in `arg` carries a password that is not read on the host.
fn has_url_password(arg: &str) -> bool {
    arg.contains("://")
        && arg.contains('@')
        && URL_USERINFO
            .captures(arg)
            .is_some_and(|caps| !caps[1].is_empty() && !is_shell_expansion(&caps[1]))
}

/// Single-pass case-insensitive pre-filter covering every keyword stem matched by
/// `SECRET_ASSIGN` and `SECRET_FLAG` (`key`, `pass`, `auth`, `cred`, `token`, `secret`).
fn has_secret_keyword(s: &str) -> bool {
    let bytes = s.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        let tail = &bytes[i..];
        match b | 0x20 {
            b'k' if tail.len() >= 3 && tail[..3].eq_ignore_ascii_case(b"key") => return true,
            b'p' if tail.len() >= 4 && tail[..4].eq_ignore_ascii_case(b"pass") => return true,
            b'a' if tail.len() >= 4 && tail[..4].eq_ignore_ascii_case(b"auth") => return true,
            b'c' if tail.len() >= 4 && tail[..4].eq_ignore_ascii_case(b"cred") => return true,
            b't' if tail.len() >= 5 && tail[..5].eq_ignore_ascii_case(b"token") => return true,
            b's' if tail.len() >= 6 && tail[..6].eq_ignore_ascii_case(b"secret") => return true,
            _ => {}
        }
    }
    false
}

/// Single-pass prefix pre-filter covering every branch of `KNOWN_TOKEN`.
fn has_known_token_prefix(arg: &str) -> bool {
    let bytes = arg.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        let tail = &bytes[i..];
        let matched = match b {
            b'g' => {
                tail.starts_with(b"gh")
                    || tail.starts_with(b"github_pat_")
                    || tail.starts_with(b"glpat-")
            }
            b'x' => tail.starts_with(b"xox"),
            b's' => tail.starts_with(b"sk-"),
            b'A' => tail.starts_with(b"AKIA") || tail.starts_with(b"AIza"),
            b'e' => tail.starts_with(b"eyJ"),
            b'n' => tail.starts_with(b"npm_"),
            b't' => tail.starts_with(b"tskey-"),
            b'-' => tail.starts_with(b"-----BEGIN "),
            _ => false,
        };
        if matched {
            return true;
        }
    }
    false
}

/// `Authorization: Bearer VALUE`: the scheme is not the secret, VALUE is.
fn after_scheme(value: &str) -> &str {
    let rest = value.strip_prefix(['"', '\'']).unwrap_or(value);
    let after_word = if starts_with_ignore_ascii_case(rest, "bearer") {
        &rest[6..]
    } else if starts_with_ignore_ascii_case(rest, "basic")
        || starts_with_ignore_ascii_case(rest, "token")
    {
        &rest[5..]
    } else {
        return value;
    };
    let trimmed = after_word.trim_start_matches(char::is_whitespace);
    if trimmed.len() == after_word.len() {
        value
    } else {
        trimmed
    }
}

fn has_bearer_token(arg: &str) -> bool {
    arg.len() >= 15
        && contains_ignore_ascii_case(arg, "bearer")
        && BEARER
            .captures_iter(arg)
            .any(|caps| !is_shell_expansion(&caps[1]))
}

fn has_known_token(arg: &str) -> bool {
    arg.len() >= 15 && has_known_token_prefix(arg) && KNOWN_TOKEN.is_match(arg)
}

/// A secret-looking flag whose value, if it has one, is carried here and not read on the host.
/// A flag with no following value (`--with-token` at the end, or before another flag or a
/// redirect) carries nothing, so it is not a hit.
fn is_secret_flag_with(arg: &str, next: Option<&String>) -> bool {
    is_secret_flag(arg)
        && next.is_some_and(|value| {
            !value.starts_with(['-', '<', '>', '|', '&', ';']) && !is_harmless_value(arg, value)
        })
}

/// `--pass=VALUE`, for the flag names the assignment rule is too careful to look for.
fn is_secret_flag_assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(flag, value)| {
        !value.is_empty() && is_secret_flag(flag) && !is_harmless_value(flag, value)
    })
}

/// Curl's `-u`/`-U` in a cluster of switches that take no value (`-su`, `-sSLu`), alone or
/// with `user:password` attached, or `--[proxy-]user=...`. A letter that takes a value would
/// make the rest that value.
fn curl_user_value(arg: &str) -> Option<&str> {
    if let Some(tail) = arg.strip_prefix("--user=") {
        return (!tail.contains('\n')).then_some(tail);
    }
    if let Some(tail) = arg.strip_prefix("--proxy-user=") {
        return (!tail.contains('\n')).then_some(tail);
    }
    let rest = arg.strip_prefix('-')?;
    for (i, &b) in rest.as_bytes().iter().enumerate() {
        match b {
            b'#' | b'0' | b'4' | b'6' | b'B' | b'f' | b'g' | b'I' | b'i' | b'k' | b'L' | b'M'
            | b'N' | b'n' | b'p' | b'q' | b'R' | b'S' | b's' | b'v' => {}
            b'u' | b'U' => {
                let tail = &rest[i + 1..];
                return (!tail.contains('\n')).then_some(tail);
            }
            _ => return None,
        }
    }
    None
}

/// Whether `words[i]` is a password by its place in a well-known command: `curl -u user:PW`,
/// `sshpass -p PW`, `mysql -pPW`, `docker login -p PW`, `aws configure set aws_secret_access_key PW`.
fn is_password_operand(words: &[String], i: usize) -> bool {
    if i == 0 {
        return false;
    }
    let prev = &words[i - 1];
    let word = &words[i];
    let literal = |v: &str| !v.is_empty() && !is_shell_expansion(v);
    if matches!(prev.as_str(), "aws_secret_access_key" | "aws_session_token") {
        return literal(word);
    }
    // Every remaining branch needs either `prev` or `word` to be a flag; bail out in O(1)
    // before scanning backward to avoid O(W^2) cost on long scripts.
    if !prev.starts_with('-') && !word.starts_with('-') {
        return false;
    }
    // Only the command this word belongs to, not one before it in the same script.
    let start = words[..i]
        .iter()
        .rposition(|w| w.ends_with([';', '|', '&']))
        .map_or(0, |at| at + 1);
    let before = &words[start..i];
    let Some(prev) = before.last() else {
        return false;
    };
    let runs = |names: &[&str]| {
        before
            .iter()
            .any(|w| names.contains(&w.rsplit('/').next().unwrap_or(w)))
    };
    let has_password = |value: &str| value.split_once(':').is_some_and(|(_, pw)| literal(pw));
    let user_password = word.contains(':')
        && runs(&["curl"])
        && ((prev == "--user"
            || prev == "--proxy-user"
            || curl_user_value(prev).is_some_and(str::is_empty))
            && has_password(word)
            || curl_user_value(word).is_some_and(has_password));
    let dash_p_prev = prev == "-p" && literal(word);
    let dash_p_word = word.strip_prefix("-p").is_some_and(literal);
    // `docker login -p PW`; `docker run -p 8080:80` publishes a port.
    let login = (dash_p_prev || dash_p_word)
        && runs(&["docker", "podman", "nerdctl", "buildah"])
        && before.iter().any(|w| w == "login");
    let attached = dash_p_word
        && (runs(&["mysql", "mysqldump", "mysqladmin", "mariadb"])
            || prev.rsplit('/').next() == Some("sshpass"));
    let separate = dash_p_prev
        && before.len() > 1
        && before[before.len() - 2].rsplit('/').next() == Some("sshpass");
    user_password || login || attached || separate
}

fn has_secret_assignment(arg: &str) -> bool {
    if !arg.as_bytes().iter().any(|&b| b == b'=' || b == b':') {
        return false;
    }
    if has_secret_keyword(arg) {
        let mut at = 0;
        while let Some(caps) = SECRET_ASSIGN.captures_at(arg, at) {
            let (keyword, value) = (caps.get(1).expect("group 1"), caps.get(4).expect("group 4"));
            let value_text = &arg[value.start()..];
            // `ghcr.io/org/auth:1.2` and `http://auth:8080` are a tag and a port, and `auth: down`
            // is a sentence. A header or a JSON key has something else around its name.
            let before_name = arg[..keyword.start()]
                .trim_end_matches(|c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'));
            let plain_auth = keyword.as_str().eq_ignore_ascii_case("auth")
                && caps[2].is_empty()
                && before_name.len() == keyword.start();
            let not_a_name = (&caps[3] == ":" && before_name.ends_with('/'))
                || (plain_auth && caps[3].starts_with(": "));
            // Only `auth` is common inside ordinary words (`oauth=`, `PubkeyAuth`), so only it
            // must start a word; `PGPASSWORD=` and `dbtoken=` name a secret wherever they sit.
            let starts_word = !keyword.as_str().eq_ignore_ascii_case("auth")
                || arg[..keyword.start()]
                    .chars()
                    .next_back()
                    .is_none_or(|before| !before.is_alphabetic());
            if starts_word
                && names_a_secret(keyword.as_str(), &caps[2])
                && !not_a_name
                && !is_harmless_value(keyword.as_str(), after_scheme(value_text))
            {
                return true;
            }
            at = keyword.start() + 1;
        }
    }
    (arg.contains("_PASS=") || arg.contains("_PWD="))
        && SHORT_ASSIGN.captures_iter(arg).any(|caps| {
            let value = caps.get(1).expect("group 1");
            !is_harmless_value("", &arg[value.start()..])
        })
}

fn is_secret_flag(arg: &str) -> bool {
    // `ffmpeg -pass 1` counts passes. Shortest match is `-pass` or `-auth` (5 bytes).
    arg.starts_with('-')
        && arg.len() >= 5
        && arg != "-pass"
        && has_secret_keyword(arg)
        && SECRET_FLAG
            .captures(arg)
            .is_some_and(|caps| caps.get(1).is_none())
}

fn is_uuid(bytes: &[u8]) -> bool {
    bytes.len() == 36
        && bytes[8] == b'-'
        && bytes[13] == b'-'
        && bytes[18] == b'-'
        && bytes[23] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(i, b)| matches!(i, 8 | 13 | 18 | 23) || b.is_ascii_hexdigit())
}

/// Long arguments that are names: a UUID, or plain lowercase words and short numbers joined by
/// dashes or underscores.
fn is_long_name(arg: &str) -> bool {
    if is_uuid(arg.as_bytes()) {
        return true;
    }
    let mut parts = 0usize;
    for part in arg.split(['-', '_']) {
        let bytes = part.as_bytes();
        if bytes.is_empty() {
            return false;
        }
        let all_lower = bytes.iter().all(u8::is_ascii_lowercase);
        let short_digits = bytes.len() <= 8 && bytes.iter().all(u8::is_ascii_digit);
        if !all_lower && !short_digits {
            return false;
        }
        parts += 1;
    }
    parts >= 3
}

fn is_long_blob(arg: &str) -> bool {
    if arg.len() < 32 {
        return false;
    }
    let mut has_digit = false;
    let mut has_alpha = false;
    let mut all_lower_hex = arg.len() == 40;
    for &b in arg.as_bytes() {
        if b.is_ascii_digit() {
            has_digit = true;
        } else if b.is_ascii_alphabetic() {
            has_alpha = true;
            if !(b'a'..=b'f').contains(&b) {
                all_lower_hex = false;
            }
        } else if matches!(b, b'+' | b'=' | b'_' | b'-') {
            all_lower_hex = false;
        } else {
            return false;
        }
    }
    has_digit && has_alpha && !all_lower_hex && !is_long_name(arg)
}

/// `script` with a `;` after each newline that ends a command. Splitting into words drops the
/// newline, and the next line would then read as more arguments of the command before it. A
/// quoted or escaped newline ends nothing, and quotes in a comment quote nothing.
fn mark_line_ends(script: &str) -> Cow<'_, str> {
    if !script.contains('\n') {
        return Cow::Borrowed(script);
    }
    let mut out = String::with_capacity(script.len());
    let mut quote = None;
    let mut comment = false;
    let mut word_start = true;
    let mut chars = script.chars();
    while let Some(c) = chars.next() {
        out.push(c);
        match (quote, c) {
            (None, '\n') => {
                out.push_str("; ");
                comment = false;
            }
            _ if comment => {}
            (None | Some('"'), '\\') => out.extend(chars.next()),
            (None, '\'' | '"') => quote = Some(c),
            (None, '#') if word_start => comment = true,
            (Some(q), _) if q == c => quote = None,
            _ => {}
        }
        word_start = quote.is_none() && c.is_whitespace();
    }
    Cow::Owned(out)
}

/// What a script-like argument (one that contains whitespace) carries among its words. The
/// whole-argument rules cannot see a flag or a token that is only one word of a script.
fn script_carries(arg: &str) -> Option<&'static str> {
    if !arg.contains(char::is_whitespace) {
        return None;
    }
    let script = mark_line_ends(arg);
    let mut words = shlex::split(&script).unwrap_or_default();
    // shlex splits on space, tab and newline only: a word it hands back whole (`a\rb`,
    // a no-break space) is split on any whitespace instead, or the recursion below
    // would never shorten it.
    if words.is_empty() || words.iter().any(|word| word.len() >= arg.len()) {
        words = script.split_whitespace().map(str::to_string).collect();
    }
    // A flag counts only with a value after it (`--with-token < file` reads the host's file).
    // Long words are not judged here: scripts are full of commit ids and long names.
    words.iter().enumerate().find_map(|(i, word)| {
        let has_value = words
            .get(i + 1)
            .is_some_and(|next| !next.starts_with(['-', '<', '>', '|', '&', ';']));
        let flag_with_value = has_value && is_secret_flag_with(word, words.get(i + 1));
        if flag_with_value || is_secret_flag_assignment(word) {
            Some("a secret-looking flag")
        } else if is_password_operand(&words, i) {
            Some("a password for a command")
        } else if word.len() < arg.len() {
            // Whitespace or quoting was removed. Only ever going shorter makes this end.
            script_carries(word)
        } else {
            None
        }
    })
}

enum SecretReason {
    Assignment,
    Flag,
    Bearer,
    KnownToken,
    UrlPassword,
    PasswordOperand,
    LongBlob,
    Script(&'static str),
}

impl SecretReason {
    fn describe(self, arg_number: usize) -> String {
        match self {
            SecretReason::Assignment => {
                format!("argument {arg_number} looks like KEY=value for a secret")
            }
            SecretReason::Flag => format!("argument {arg_number} is a secret-looking flag"),
            SecretReason::Bearer => format!("argument {arg_number} contains a bearer token"),
            SecretReason::KnownToken => {
                format!("argument {arg_number} contains a token in a well-known format")
            }
            SecretReason::UrlPassword => {
                format!("argument {arg_number} contains a URL with a password")
            }
            SecretReason::PasswordOperand => {
                format!("argument {arg_number} is a password for a command")
            }
            SecretReason::LongBlob => format!("argument {arg_number} is a long token-like string"),
            SecretReason::Script(what) => {
                format!("argument {arg_number} is a script carrying {what}")
            }
        }
    }
}

fn classify_secret_arg(argv: &[String], i: usize) -> Option<SecretReason> {
    let arg = &argv[i];
    if has_secret_assignment(arg) || is_secret_flag_assignment(arg) {
        Some(SecretReason::Assignment)
    } else if is_secret_flag_with(arg, argv.get(i + 1)) {
        Some(SecretReason::Flag)
    } else if has_bearer_token(arg) {
        Some(SecretReason::Bearer)
    } else if has_known_token(arg) {
        Some(SecretReason::KnownToken)
    } else if has_url_password(arg) {
        Some(SecretReason::UrlPassword)
    } else if is_password_operand(argv, i) {
        Some(SecretReason::PasswordOperand)
    } else if is_long_blob(arg) {
        Some(SecretReason::LongBlob)
    } else {
        script_carries(arg).map(SecretReason::Script)
    }
}

/// Arguments that look like they carry a secret, with the reason for each. A heuristic, not
/// a guarantee: argv is visible in `ps` on the target and, unless redacted, in run records.
pub fn secret_args(argv: &[String]) -> Vec<(usize, String)> {
    (0..argv.len())
        .filter_map(|i| classify_secret_arg(argv, i).map(|reason| (i, reason.describe(i + 1))))
        .collect()
}

pub fn secret_hits(argv: &[String]) -> Vec<String> {
    secret_args(argv).into_iter().map(|(_, why)| why).collect()
}

pub const REDACTED: &str = "<redacted>";

/// `argv` with every flagged argument, and the value after a secret-looking flag, replaced.
pub fn redact(argv: &[String]) -> Vec<String> {
    let mut out = argv.to_vec();
    for (i, arg) in argv.iter().enumerate() {
        if let Some(reason) = classify_secret_arg(argv, i) {
            out[i] = REDACTED.into();
            // Only the value after a secret-looking flag is redacted, not the next flag or
            // a redirect that reads the value from a file on the host.
            if (matches!(reason, SecretReason::Flag) || is_secret_flag(arg))
                && let Some(next) = out.get_mut(i + 1)
                && !next.starts_with(['-', '<', '>', '|', '&', ';'])
            {
                *next = REDACTED.into();
            }
        }
    }
    out
}

pub fn ask_yes_no(prompt: &str) -> bool {
    crate::report::err(&format!("{prompt} [y/N] "));
    let mut line = String::new();
    if std::io::stdin().lock().read_line(&mut line).is_err() {
        return false;
    }
    matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

pub fn stdin_is_terminal() -> bool {
    std::io::stdin().is_terminal()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn refuses_empty_and_whitespace_commands() {
        assert!(prepare_command(&[]).is_err());
        assert!(prepare_command(&v(&[""])).is_err());
        assert!(prepare_command(&v(&["  ", "\t"])).is_err());
        assert!(prepare_command(&v(&[" ", "x"])).is_err());
        assert!(prepare_command(&v(&["a\0b"])).is_err());
    }

    #[test]
    fn single_script_string_is_wrapped_in_bash() {
        let p = prepare_command(&v(&["echo a; false"])).unwrap();
        assert!(p.wrapped);
        assert_eq!(p.argv, ["bash", "-c", "echo a; false"]);
    }

    #[test]
    fn single_word_and_argv_lists_pass_through_unchanged() {
        let p = prepare_command(&v(&["uptime"])).unwrap();
        assert!(!p.wrapped);
        assert_eq!(p.argv, ["uptime"]);
        let p = prepare_command(&v(&["printf", "%s|", "a b", "c;d"])).unwrap();
        assert!(!p.wrapped);
        assert_eq!(p.argv, ["printf", "%s|", "a b", "c;d"]);
        let p = prepare_command(&v(&["bash", "-c", "echo a; false"])).unwrap();
        assert!(!p.wrapped);
    }

    #[test]
    fn secrets_heuristic_flags_the_usual_shapes() {
        for bad in [
            v(&["curl", "-H", "Authorization: Bearer abcdefgh12345"]),
            v(&["curl", "-H", "Authorization: Basic dXNlcjpwYXNz"]),
            v(&["deploy", "TOKEN=abc123"]),
            v(&["x", "--password", "hunter2"]),
            v(&["x", "API_KEY=zzz"]),
            v(&["x", "GITHUB_TOKEN=zzz"]),
            v(&["x", "clientSecret=zzz"]),
            v(&["x", "--db-password=hunter2"]),
            v(&["env", "PGPASSWORD=hunter2", "psql"]),
            v(&["bash", "-c", "dbpassword=hunter2 ./run"]),
            v(&["tailscale", "up", "--auth-key", "short"]),
            v(&["x", "--authtoken", "abc123"]),
            v(&["x", "ghp_0123456789abcdef0123456789abcdef0123"]),
            v(&["bash", "-c", "mysql --password=hunter2 -e 'select 1'"]),
            v(&[
                "bash",
                "-c",
                "API_KEY=$(cat /etc/app/key) PASSWORD=hunter2 ./deploy",
            ]),
        ] {
            assert!(!secret_hits(&bad).is_empty(), "{bad:?}");
        }
    }

    #[test]
    fn a_secret_inside_a_script_string_is_flagged_without_printing_it() {
        for (script, secret) in [
            ("mysql --password hunter2 -e 'select 1'", "hunter2"),
            (
                "gh auth login --with-token ghp_0123456789abcdef0123456789abcdef0123",
                "ghp_0123456789abcdef0123456789abcdef0123",
            ),
            ("ssh db 'mysql --password hunter2'", "hunter2"),
            ("mysql --password hunter2 -e 'unbalanced", "hunter2"),
        ] {
            let argv = prepare_command(&v(&[script])).unwrap().argv;
            let hits = secret_hits(&argv);
            assert_eq!(hits.len(), 1, "{script:?}: {hits:?}");
            assert!(hits[0].starts_with("argument 3 "), "{hits:?}");
            assert!(!hits[0].contains(secret), "{hits:?}");
            assert_eq!(redact(&argv), ["bash", "-c", REDACTED]);
        }
        assert_eq!(
            secret_hits(&v(&["bash", "-c", "mysql --password hunter2"])),
            ["argument 3 is a script carrying a secret-looking flag"]
        );
    }

    #[test]
    fn prefixed_flags_tokens_and_url_passwords_are_flagged() {
        for bad in [
            v(&["x", "--db-password", "hunter2"]),
            v(&["x", "--client-secret", "x"]),
            v(&["x", "--access-token", "x"]),
            v(&["x", "--api-key", "x"]),
            v(&["x", "--aws-secret-access-key", "x"]),
            v(&["x", "-token", "x"]),
            v(&[
                "x",
                "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJl",
            ]),
            v(&["git", "clone", "https://user:pass@example.com/r.git"]),
            v(&["x", "gho_0123456789abcdef0123"]),
            v(&["x", "github_pat_11ABCDEFG0123456789_abc"]),
            v(&["x", "xoxb-123456789012-abcdefghij"]),
            v(&["x", "sk-proj-0123456789abcdefghij"]),
            v(&["aws", "configure", "set", "id", "AKIAIOSFODNN7EXAMPLE"]),
            v(&["curl", "-H", "X-Key: AKIAIOSFODNN7EXAMPLE"]),
        ] {
            assert!(!secret_hits(&bad).is_empty(), "{bad:?}");
        }
        assert_eq!(
            redact(&v(&["x", "--db-password", "hunter2", "ok"])),
            ["x", REDACTED, REDACTED, "ok"]
        );
    }

    #[test]
    fn short_names_token_formats_and_password_operands_are_flagged() {
        for bad in [
            v(&["env", "DB_PASS=hunter2", "./run"]),
            v(&["env", "MYSQL_PWD=hunter2", "mysql"]),
            v(&["app", "--pass", "hunter2"]),
            v(&["app", "--pass=hunter2"]),
            v(&["gpg", "--passphrase", "hunter2", "-d", "f"]),
            v(&["curl", "-u", "admin:hunter2", "https://x"]),
            v(&["/usr/bin/curl", "--user", "admin:hunter2", "https://x"]),
            v(&["sshpass", "-p", "hunter2", "ssh", "h", "uptime"]),
            v(&["sshpass", "-phunter2", "ssh", "h", "uptime"]),
            v(&["mysql", "-uroot", "-phunter2", "-e", "select 1"]),
            v(&[
                "aws",
                "configure",
                "set",
                "aws_secret_access_key",
                "wJalr/K7",
            ]),
            v(&["x", "npm_0123456789abcdef0123456789abcdef0123"]),
            v(&["x", "glpat-0123456789abcdefghij"]),
            v(&["x", "tskey-auth-kABC123CNTRL-abcdef0123"]),
            v(&["x", "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA0123"]),
            v(&["bash", "-c", "cd /x && curl -u admin:hunter2 https://x"]),
            v(&["bash", "-c", "app --pass=hunter2 --verbose"]),
            v(&["bash", "-c", "DB_PASS='hunter2' ./run"]),
        ] {
            assert!(!secret_hits(&bad).is_empty(), "{bad:?}");
            assert!(!redact(&bad).join(" ").contains("hunter2"), "{bad:?}");
        }
    }

    #[test]
    fn clustered_and_attached_curl_passwords_and_registry_logins_are_flagged() {
        for bad in [
            v(&["curl", "-su", "admin:hunter2", "https://x"]),
            v(&["curl", "-fsSLu", "admin:hunter2", "https://x"]),
            v(&["curl", "-uadmin:hunter2", "https://x"]),
            v(&["curl", "-suadmin:hunter2", "https://x"]),
            v(&["curl", "--user=admin:hunter2", "https://x"]),
            v(&["curl", "--proxy-user=admin:hunter2", "https://x"]),
            v(&["docker", "login", "-u", "me", "-p", "hunter2", "r.io"]),
            v(&["podman", "login", "-phunter2", "r.io"]),
            v(&["bash", "-c", "curl -su admin:hunter2 https://x"]),
            v(&["bash", "-c", "docker login -u me -p hunter2"]),
        ] {
            assert!(!secret_hits(&bad).is_empty(), "{bad:?}");
            assert!(!redact(&bad).join(" ").contains("hunter2"), "{bad:?}");
        }
        for ok in [
            v(&["curl", "-su", "admin", "https://x"]),
            v(&["curl", "-Auser:agent", "https://x"]),
            v(&["curl", "--user=me:$PW", "https://x"]),
            v(&["curl", "-ume:$PW", "https://x"]),
            v(&["docker", "run", "-p", "8080:80", "nginx"]),
            v(&["docker", "login", "-u", "me", "--password-stdin"]),
            v(&["bash", "-c", "docker login -u me -p \"$PW\""]),
            v(&["bash", "-c", "docker login r.io; docker run -p 80:80 x"]),
        ] {
            assert!(
                secret_hits(&ok).is_empty(),
                "{ok:?}: {:?}",
                secret_hits(&ok)
            );
        }
    }

    #[test]
    fn names_tags_settings_and_ids_are_not_flagged() {
        for ok in [
            v(&["docker", "pull", "ghcr.io/org/auth:1.2"]),
            v(&["docker", "pull", "ghcr.io/org/token-service:1.2"]),
            v(&["curl", "http://auth:8080/health"]),
            v(&[
                "bash",
                "-c",
                "systemctl is-active auth || echo \"auth: down\"",
            ]),
            v(&["env", "TOKENIZERS_PARALLELISM=false", "python", "x.py"]),
            v(&[
                "git",
                "checkout",
                "4be8542d0c1e7a9f3b2c6d8e5f4a1b0c9d8e7f6a",
            ]),
            v(&["docker", "logs", "my-app-production-web-service-01"]),
            v(&["findmnt", "UUID", "123e4567-e89b-12d3-a456-426614174000"]),
            v(&["ansible", "--private-key", "/home/u/.ssh/id", "x"]),
            v(&["ssh", "-o", "GSSAPIDelegateCredentials=no", "h"]),
            v(&["ffmpeg", "-pass", "1"]),
            v(&["env", "OLD_PWD=/srv/app", "true"]),
            v(&["grep", "-rl", "-----BEGIN RSA PRIVATE KEY-----", "/etc"]),
            v(&["bash", "-c", "curl https://x; docker run -u 1000:1000 y"]),
            v(&["bash", "-c", "curl -u \"me:$PW\" https://x"]),
            v(&["bash", "-c", "mysql -p\"$PW\" -e 'select 1'"]),
            v(&["mkdir", "-p", "a/b"]),
            // A bare 40-hex commit id is an id, not a secret, wherever it appears.
            v(&["x", "4be8542d0c1e7a9f3b2c6d8e5f4a1b0c9d8e7f6a"]),
        ] {
            assert!(
                secret_hits(&ok).is_empty(),
                "{ok:?}: {:?}",
                secret_hits(&ok)
            );
        }
        // Close to the exceptions, but still secrets.
        for bad in [
            v(&["curl", "-H", "X-Auth: hunter2"]),
            v(&["curl", "-d", "password: hunter2"]),
            v(&["x", "TOKEN=nothing-to-see"]),
            v(&["x", "TOKEN=no-really-secret"]),
        ] {
            assert!(!secret_hits(&bad).is_empty(), "{bad:?}");
        }
    }

    #[test]
    fn json_keys_name_secrets_too() {
        for bad in [
            v(&["curl", "-d", r#"{"password":"hunter2"}"#, "https://x"]),
            v(&["curl", "-d", r#"{"user":"a", "api_key" : "abc123"}"#]),
            v(&["bash", "-c", r#"curl -d '{"password":"hunter2"}' x"#]),
            v(&["bash", "-c", r#"curl -d "{\"password\":\"hunter2\"}" x"#]),
        ] {
            assert!(!secret_hits(&bad).is_empty(), "{bad:?}");
        }
        for ok in [
            v(&["curl", "-d", r#"{"max_tokens":100,"author":"bob"}"#]),
            v(&["bash", "-c", r#"curl -d "{\"password\":\"$PW\"}" x"#]),
            v(&["bash", "-c", r#"grep -c '"password": ' /etc/app.json"#]),
        ] {
            assert!(secret_hits(&ok).is_empty(), "{ok:?}");
        }
    }

    #[test]
    fn a_secret_read_on_the_host_is_not_flagged_but_a_literal_beside_it_is() {
        for ok in [
            r#"curl -H "Authorization: Bearer $(cat /etc/tok)" x"#,
            r#"curl -H "Authorization: Bearer $API_TOKEN" x"#,
            r#"curl -H "Authorization: Basic ${CREDS}" x"#,
            r#"mysql --password "$DB_PW" -e 'select 1'"#,
        ] {
            assert!(secret_hits(&v(&["bash", "-c", ok])).is_empty(), "{ok}");
        }
        for bad in [
            r#"curl -H "Authorization: Bearer $T" -H "Authorization: Bearer abcdefgh123" x"#,
            r#"mysql --password "$DB_PW"; mysql --password hunter2"#,
            r#"curl -H "Authorization: Bearer $T" -d password=hunter2 x"#,
        ] {
            assert!(!secret_hits(&v(&["bash", "-c", bad])).is_empty(), "{bad}");
        }
    }

    #[test]
    fn redaction_hides_flagged_arguments_and_the_value_after_a_secret_flag() {
        let out = redact(&v(&[
            "echo",
            "TOKEN=supersecret123",
            "--password",
            "hunter2",
            "ok",
        ]));
        assert_eq!(out, ["echo", REDACTED, REDACTED, REDACTED, "ok"]);
        assert_eq!(redact(&v(&["uptime"])), ["uptime"]);
        let commit = v(&["git", "commit", "--author", "A <a@b>", "-m", "x"]);
        assert_eq!(redact(&commit), commit);
    }

    #[test]
    fn ordinary_commands_are_not_flagged() {
        for ok in [
            v(&["uptime"]),
            v(&["bash", "-c", "df -h / && free -m"]),
            v(&["systemctl", "status", "tailscaled"]),
            v(&["ls", "/usr/lib/systemd/system/very-long-unit-name.service"]),
            v(&[
                "ls",
                "/usr/lib/systemd/system/a/much/longer/path/with/d1gits/in/it",
            ]),
            v(&["git", "log", "--author=bob"]),
            v(&["bash", "-c", "oauth=on ./serve"]),
            v(&[
                "bash",
                "-c",
                "cd /srv/app && git checkout 4be8542d0c1e7a9f3b2c6d8e5f4a1b0c9d8e7f6a",
            ]),
            v(&["bash", "-c", "gh auth login --with-token < /etc/gh-token"]),
            v(&["git", "commit", "--author", "A <a@b>"]),
            v(&["env", "GIT_AUTHOR_NAME=bob", "git", "commit"]),
            v(&["ssh", "-o", "PasswordAuthentication=no", "h"]),
            v(&["ssh", "-o", "PubkeyAuthentication=yes", "h"]),
            v(&["llm", "max_tokens=100"]),
            v(&["llm", "--max-tokens", "100"]),
            v(&["psql", "--no-password", "-c", "select 1"]),
            v(&["x", "--password-file", "/etc/app/pw"]),
            v(&["x", "--password-file=/etc/app/pw"]),
            v(&["bash", "-c", "grep -c 'auth: ' /var/log/x"]),
            v(&["bash", "-c", "API_KEY=$(cat /etc/app/key) ./deploy"]),
            v(&["bash", "-c", "TOKEN=\"${APP_TOKEN}\" PASSWORD=$PW ./deploy"]),
            v(&["bash", "-c", "git log --author=bob | head -3"]),
            v(&["git", "clone", "https://example.com:8443/r.git"]),
            v(&["git", "clone", "ssh://git@example.com:22/r.git"]),
            v(&["bash", "-c", "git push https://u:$GH_PW@example.com/r.git"]),
            v(&["x", "task-list-of-everything-to-do"]),
        ] {
            assert!(
                secret_hits(&ok).is_empty(),
                "{ok:?}: {:?}",
                secret_hits(&ok)
            );
        }
    }

    /// shlex does not split on these, so each came back whole and recursed without end.
    #[test]
    fn whitespace_shlex_does_not_split_on_cannot_overflow_the_stack() {
        for arg in [
            "a\rb",
            "echo a\r\necho b",
            "a\u{a0}b",
            "x\u{3000}y",
            "printf a\u{c}b",
            "\r",
            "\u{2028}",
            "'\u{b}",
        ] {
            assert!(secret_hits(&v(&[arg])).is_empty(), "{arg:?}");
        }
        let hits = secret_hits(&v(&["mysql\u{a0}--password\u{a0}hunter2"]));
        assert_eq!(hits.len(), 1, "{hits:?}");
        let hits = secret_hits(&v(&["mysql --password hunter2\r\n"]));
        assert_eq!(hits.len(), 1, "{hits:?}");
    }

    #[test]
    fn a_new_line_in_a_script_ends_the_command_before_it() {
        for ok in [
            "docker login r.io\ndocker run -p 8080:80 nginx",
            "curl https://x\nmytool -u 1000:1000",
            "app login --token\nuptime",
            "# don't log in twice\ndocker login r.io\ndocker run -p 80:80 x",
        ] {
            let hits = secret_hits(&v(&["bash", "-c", ok]));
            assert!(hits.is_empty(), "{ok:?}: {hits:?}");
        }
        // A continued or quoted line is still the same command.
        for bad in [
            "docker login r.io \\\n -u me -p hunter2",
            "uptime\ncurl \\\n  -u admin:hunter2 https://x",
            "curl -H 'a\nb' -u admin:hunter2 https://x",
            "curl -H \"a\\\"\nb\" -u admin:hunter2 https://x",
            "uptime\napp --password hunter2",
            "ssh db '\nmysql --password hunter2\n'",
        ] {
            assert!(!secret_hits(&v(&["bash", "-c", bad])).is_empty(), "{bad:?}");
        }
    }

    #[test]
    fn dollar_and_backtick_literals_are_secrets_but_expansions_are_not() {
        // A `$` or backtick that is not a complete expansion is carried here, not read on the host.
        for bad in [
            v(&["x", "--password", "$ecret99"]),
            v(&["x", "--password", "$Secret"]),
            v(&["x", "--password", "`ecret99"]),
            v(&["x", "--password", "`cat /etc/tok"]),
            v(&["x", "--password", "${PW"]),
            v(&["x", "--password", "$(cat /etc/tok"]),
            v(&["bash", "-c", "mysql --password '$ecret99'"]),
            v(&["bash", "-c", "mysql --password `ecret99"]),
            v(&["bash", "-c", "curl -H 'Authorization: Bearer $ecret99' x"]),
            v(&["git", "push", "https://u:$ecret99@example.com/r.git"]),
            v(&["curl", "-u", "me:$ecret99", "https://x"]),
        ] {
            assert!(
                !secret_hits(&bad).is_empty(),
                "{bad:?}: {:?}",
                secret_hits(&bad)
            );
        }
        for ok in [
            v(&["x", "--password", "$PW"]),
            v(&["x", "--password", "${APP_TOKEN}"]),
            v(&["x", "--password", "$(cat /etc/tok)"]),
            v(&["x", "--password", "`cat /etc/tok`"]),
            v(&["bash", "-c", "mysql --password \"$PW\" -e 'select 1'"]),
            v(&[
                "bash",
                "-c",
                "curl -H \"Authorization: Bearer $API_TOKEN\" x",
            ]),
            v(&["git", "push", "https://u:$GH_PW@example.com/r.git"]),
            v(&["curl", "-u", "me:$PW", "https://x"]),
        ] {
            assert!(
                secret_hits(&ok).is_empty(),
                "{ok:?}: {:?}",
                secret_hits(&ok)
            );
        }
    }

    #[test]
    fn commit_ids_and_uuids_are_not_long_token_like() {
        for ok in [
            v(&["x", "4be8542d0c1e7a9f3b2c6d8e5f4a1b0c9d8e7f6a"]),
            v(&[
                "git",
                "checkout",
                "4be8542d0c1e7a9f3b2c6d8e5f4a1b0c9d8e7f6a",
            ]),
            v(&["x", "123e4567-e89b-12d3-a456-426614174000"]),
        ] {
            assert!(
                secret_hits(&ok).is_empty(),
                "{ok:?}: {:?}",
                secret_hits(&ok)
            );
        }
        // A 40-char hex string with a non-hex letter is still token-like.
        assert!(!secret_hits(&v(&["x", "4be8542d0c1e7a9f3b2c6d8e5f4a1b0c9d8e7f6g"])).is_empty());
    }

    #[test]
    fn a_secret_flag_with_no_value_is_not_a_hit() {
        for ok in [
            v(&["gh", "auth", "login", "--with-token"]),
            v(&["x", "--password"]),
            v(&["x", "--password", "--verbose"]),
            v(&["x", "--password", "<", "/etc/pw"]),
        ] {
            assert!(
                secret_hits(&ok).is_empty(),
                "{ok:?}: {:?}",
                secret_hits(&ok)
            );
            assert_eq!(redact(&ok), ok, "{ok:?}");
        }
        assert!(!secret_hits(&v(&["x", "--password", "hunter2"])).is_empty());
    }

    #[test]
    fn prefilter_boundaries_preserve_every_secret_detector() {
        for bad in [
            // Shortest possible secret flag (`-auth`, 5 bytes).
            v(&["x", "-auth", "hunter2"]),
            // Shortest possible bearer match (15 bytes: `bearer ` + 8 chars).
            v(&["curl", "-H", "bearer 12345678"]),
            // Google API key branch of KNOWN_TOKEN.
            v(&["x", "AIza0123456789abcdef0123456789abcdef012"]),
            // Uppercase 40-hex is not a lowercase git commit id.
            v(&["x", "4BE8542D0C1E7A9F3B2C6D8E5F4A1B0C9D8E7F6A"]),
        ] {
            assert!(!secret_hits(&bad).is_empty(), "{bad:?}");
        }
        assert!(secret_hits(&v(&["curl", "-H", "bearer 1234567"])).is_empty());
    }

    #[test]
    fn byte_parsers_match_exact_scheme_curl_and_long_name_rules() {
        // after_scheme
        assert_eq!(after_scheme("Bearer abc123"), "abc123");
        assert_eq!(after_scheme("\"BASIC\t xyz\""), "xyz\"");
        assert_eq!(after_scheme("'Token \u{a0}secret'"), "secret'");
        assert_eq!(after_scheme("Bearer"), "Bearer");
        assert_eq!(after_scheme("Bearer123"), "Bearer123");
        assert_eq!(after_scheme("Digest abc"), "Digest abc");

        // curl_user_value
        assert_eq!(curl_user_value("-u"), Some(""));
        assert_eq!(curl_user_value("-U"), Some(""));
        assert_eq!(curl_user_value("-fsSLu"), Some(""));
        assert_eq!(curl_user_value("-suadmin:pw"), Some("admin:pw"));
        assert_eq!(curl_user_value("--user=admin:pw"), Some("admin:pw"));
        assert_eq!(curl_user_value("--proxy-user=admin:pw"), Some("admin:pw"));
        assert_eq!(curl_user_value("-Auser:agent"), None);
        assert_eq!(curl_user_value("-uadmin:pw\nextra"), None);
        assert_eq!(curl_user_value("--user=admin:pw\nextra"), None);
        assert_eq!(curl_user_value("--verbose"), None);

        // is_long_name
        assert!(is_long_name("123e4567-e89b-12d3-a456-426614174000"));
        assert!(is_long_name("123E4567-E89B-12D3-A456-426614174000"));
        assert!(is_long_name("my-app-production-web-service-01"));
        assert!(is_long_name("alpha_12345678_beta"));
        assert!(!is_long_name("alpha-beta"));
        assert!(!is_long_name("alpha-123456789-beta"));
        assert!(!is_long_name("alpha--beta-gamma"));
        assert!(!is_long_name("alpha-Beta-gamma"));
        assert!(!is_long_name("alpha-b1-gamma"));

        // has_secret_keyword & has_known_token_prefix
        assert!(has_secret_keyword("API_KEY=1"));
        assert!(has_secret_keyword("--credentials"));
        assert!(!has_secret_keyword("--verbose"));
        assert!(!has_secret_keyword("https://example.com:8443/path"));
        assert!(has_known_token_prefix("-----BEGIN PRIVATE KEY-----"));
        assert!(has_known_token_prefix("github_pat_12345"));
        assert!(!has_known_token_prefix("plain-hostname-value"));

        // Large non-secret script stays fast and clean.
        let mut big = vec!["echo".to_string()];
        big.extend((0..500).map(|i| format!("word{i}")));
        assert!(secret_hits(&big).is_empty());
        let big_script = big.join(" ");
        assert!(secret_hits(&v(&["bash", "-c", &big_script])).is_empty());
    }
}
