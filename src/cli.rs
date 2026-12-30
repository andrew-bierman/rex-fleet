use std::time::Duration;

use clap::{Args, Parser, Subcommand};

const AFTER_HELP: &str = "\
EXIT CODES:
  0    every host that ran finished ok
  1    at least one host failed (the command exited nonzero, or a transport error)
  2    at least one host was unreachable, timed out or was skipped (wins over 1)
  64   usage or safety refusal; nothing ran
  70   internal error
  130  interrupted by SIGINT, SIGTERM or SIGHUP (sessions were cleaned up)

ENVIRONMENT:
  FLEET_REX_BIN     the rex binary to run (default: rex)
  REX_FLEET_DIR     state directory (default: $XDG_STATE_HOME/rex-fleet or ~/.local/state/rex-fleet)";

#[derive(Parser)]
#[command(name = "fleet", version, about = "Run one command on your Rex hosts and report what happened on each", after_help = AFTER_HELP)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Cmd,
}

#[derive(Subcommand)]
pub enum Cmd {
    /// Run a command on the selected Rex hosts
    Run(RunArgs),
    /// List recent recorded runs from the state directory
    Status(StatusArgs),
    /// Inspect one recorded run and its captured host output
    Show(ShowArgs),
}

#[derive(Args, Debug)]
pub struct StatusArgs {
    /// Most recent runs to list (1 to 1000)
    #[arg(long, default_value_t = 20, value_parser = clap::value_parser!(u16).range(1..=1000), value_name = "N")]
    pub limit: u16,

    /// Emit machine-readable JSON on stdout
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct ShowArgs {
    /// Run ID, unique case-insensitive prefix, or `latest`
    #[arg(value_name = "RUN_ID")]
    pub run_id: String,

    /// Show only the named host (case-insensitive)
    #[arg(long, value_name = "HOST")]
    pub host: Option<String>,

    /// Lines of each host's captured output to print (0 for none)
    #[arg(
        long,
        default_value_t = 20,
        conflicts_with = "full",
        value_name = "LINES"
    )]
    pub tail: usize,

    /// Print each host's full captured output instead of a tail
    #[arg(long)]
    pub full: bool,

    /// Emit machine-readable JSON on stdout
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
#[command(after_help = AFTER_HELP)]
pub struct RunArgs {
    /// Hosts to run on: comma-separated labels or globs (default: every host Rex lists)
    #[arg(long, value_name = "SELECTORS")]
    pub hosts: Option<String>,

    /// How long to wait for the command on each host
    #[arg(long, default_value = "60s", value_parser = parse_duration, value_name = "DURATION")]
    pub timeout: Duration,

    /// How long the reachability check may take
    #[arg(long, default_value = "5s", value_parser = parse_duration, value_name = "DURATION")]
    pub check_timeout: Duration,

    /// Limit for each short rex call (new, capture, kill)
    #[arg(long, default_value = "10s", value_parser = parse_duration, value_name = "DURATION")]
    pub call_timeout: Duration,

    /// Hosts running at once
    #[arg(long, default_value_t = 8, value_parser = clap::value_parser!(u16).range(1..=256), value_name = "N")]
    pub parallel: u16,

    /// Most output kept per host; the tail is kept
    #[arg(long, default_value = "1MiB", value_parser = parse_bytes, value_name = "SIZE")]
    pub max_output: usize,

    /// Lines of each host's output to print after the table (0 for none)
    #[arg(long, default_value_t = 10, value_name = "LINES")]
    pub tail: usize,

    /// Print the plan (hosts, reachability, exact command) and stop; creates nothing
    #[arg(long)]
    pub dry: bool,

    /// Leave the Rex sessions of finished hosts open (a command that has not finished is still killed)
    #[arg(long)]
    pub keep_panes: bool,

    /// Do not ask for confirmation (required when stdin is not a terminal)
    #[arg(short = 'y', long)]
    pub yes: bool,

    /// Run even though the command looks like it carries a secret (flagged arguments are redacted in records)
    #[arg(long)]
    pub allow_secret_args: bool,

    /// The command, after `--`. One string with spaces runs as `bash -c`; several arguments run as given
    #[arg(last = true, value_name = "COMMAND")]
    pub command: Vec<String>,
}

const MAX_DURATION: Duration = Duration::from_secs(7 * 24 * 60 * 60);

fn parse_duration(s: &str) -> Result<Duration, String> {
    let d = humantime::parse_duration(s).map_err(|e| e.to_string())?;
    if d.is_zero() {
        return Err("must be more than zero".into());
    }
    // Later arithmetic adds a few seconds of slack; an unbounded value would overflow it.
    if d > MAX_DURATION {
        return Err("must be at most 7 days".into());
    }
    Ok(d)
}

fn parse_bytes(s: &str) -> Result<usize, String> {
    let n: bytesize::ByteSize = s.parse()?;
    let n = usize::try_from(n.as_u64()).map_err(|e| e.to_string())?;
    if n < 1024 {
        return Err("must be at least 1KiB".into());
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn definition_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn parsers() {
        assert_eq!(parse_duration("90s").unwrap(), Duration::from_secs(90));
        assert_eq!(parse_duration("2m").unwrap(), Duration::from_secs(120));
        assert!(parse_duration("0s").is_err());
        assert!(parse_duration("soon").is_err());
        assert_eq!(parse_duration("7days").unwrap(), MAX_DURATION);
        for too_long in ["8days", "604801s", "18446744073709551615s"] {
            assert_eq!(
                parse_duration(too_long).unwrap_err(),
                "must be at most 7 days",
                "{too_long}"
            );
        }
        assert_eq!(parse_bytes("1MiB").unwrap(), 1 << 20);
        assert!(parse_bytes("10").is_err());
    }

    #[test]
    fn command_comes_only_after_double_dash() {
        let cli = Cli::try_parse_from([
            "fleet", "run", "--dry", "--hosts", "a,b", "--", "bash", "-c", "x; y",
        ])
        .unwrap();
        let Cmd::Run(a) = cli.command else {
            panic!("expected run subcommand");
        };
        assert!(a.dry);
        assert_eq!(a.command, ["bash", "-c", "x; y"]);
        assert!(Cli::try_parse_from(["fleet", "run", "uptime"]).is_err());
    }

    #[test]
    fn status_and_show_flags_parse() {
        let cli = Cli::try_parse_from(["fleet", "status", "--limit", "5", "--json"]).unwrap();
        let Cmd::Status(s) = cli.command else {
            panic!("expected status subcommand");
        };
        assert_eq!(s.limit, 5);
        assert!(s.json);
        assert!(Cli::try_parse_from(["fleet", "status", "--limit", "0"]).is_err());

        let cli = Cli::try_parse_from([
            "fleet", "show", "latest", "--host", "web-1", "--full", "--json",
        ])
        .unwrap();
        let Cmd::Show(s) = cli.command else {
            panic!("expected show subcommand");
        };
        assert_eq!(s.run_id, "latest");
        assert_eq!(s.host.as_deref(), Some("web-1"));
        assert!(s.full);
        assert!(s.json);
        assert!(Cli::try_parse_from(["fleet", "show", "latest", "--tail", "5", "--full"]).is_err());
    }
}
