//! Guard rails that apply before anything runs anywhere.

use std::io::{BufRead, IsTerminal, Write};
use std::sync::LazyLock;

use regex::Regex;

pub struct Prepared {
    pub argv: Vec<String>,
    pub wrapped: bool,
}

/// Turn what followed `--` into the argv handed to `rex new`.
///
/// Rex executes the command directly, not through a shell (OBSERVED: `echo a; false`
/// as one string gives exit 127), so a lone argument that contains whitespace is taken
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

static SECRET_ASSIGN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(token|passw(or)?d|passwd|secret|api[_-]?key|auth|credential|private[_-]?key)[a-z0-9_-]*\s*[=:]\s*\S")
        .expect("static regex")
});
static SECRET_FLAG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^--?(token|passw(or)?d|secret|api[_-]?key|auth[a-z-]*)$")
        .expect("static regex")
});
static BEARER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)bearer\s+\S{8,}").expect("static regex"));
static LONG_BLOB: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9+=_-]{32,}$").expect("static regex"));

/// Arguments that look like they carry a secret, with the reason for each. A heuristic, not
/// a guarantee: argv is visible in `ps` on the target and, unless redacted, in run records.
pub fn secret_args(argv: &[String]) -> Vec<(usize, String)> {
    let mut hits = Vec::new();
    for (i, arg) in argv.iter().enumerate() {
        let n = i + 1;
        let why = if SECRET_ASSIGN.is_match(arg) {
            format!("argument {n} looks like KEY=value for a secret")
        } else if SECRET_FLAG.is_match(arg) {
            format!("argument {n} is a secret-looking flag")
        } else if BEARER.is_match(arg) {
            format!("argument {n} contains a bearer token")
        } else if LONG_BLOB.is_match(arg)
            && arg.chars().any(|c| c.is_ascii_digit())
            && arg.chars().any(|c| c.is_ascii_alphabetic())
        {
            format!("argument {n} is a long token-like string")
        } else {
            continue;
        };
        hits.push((i, why));
    }
    hits
}

pub fn secret_hits(argv: &[String]) -> Vec<String> {
    secret_args(argv).into_iter().map(|(_, why)| why).collect()
}

pub const REDACTED: &str = "<redacted>";

/// `argv` with every flagged argument, and the value after a secret-looking flag, replaced.
pub fn redact(argv: &[String]) -> Vec<String> {
    let flagged = secret_args(argv);
    let mut out = argv.to_vec();
    for (i, _) in &flagged {
        out[*i] = REDACTED.into();
        if SECRET_FLAG.is_match(&argv[*i])
            && let Some(next) = out.get_mut(i + 1)
        {
            *next = REDACTED.into();
        }
    }
    out
}

pub fn ask_yes_no(prompt: &str) -> bool {
    eprint!("{prompt} [y/N] ");
    let _ = std::io::stderr().flush();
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
            v(&["deploy", "TOKEN=abc123"]),
            v(&["x", "--password", "hunter2"]),
            v(&["x", "API_KEY=zzz"]),
            v(&["x", "ghp_0123456789abcdef0123456789abcdef0123"]),
            v(&["bash", "-c", "mysql --password=hunter2 -e 'select 1'"]),
        ] {
            assert!(!secret_hits(&bad).is_empty(), "{bad:?}");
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
    }

    #[test]
    fn ordinary_commands_are_not_flagged() {
        for ok in [
            v(&["uptime"]),
            v(&["bash", "-c", "df -h / && free -m"]),
            v(&["systemctl", "status", "tailscaled"]),
            v(&["ls", "/usr/lib/systemd/system/very-long-unit-name.service"]),
        ] {
            assert!(secret_hits(&ok).is_empty(), "{ok:?}");
        }
    }
}
