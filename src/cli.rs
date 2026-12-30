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
    /// List past runs, newest first
    Status(StatusArgs),
    /// Show one past run: each host's result and saved output
    Show(ShowArgs),
    /// Show how each host has been doing over recent runs, the failing ones first
    Health(HealthArgs),
}

const INSPECT_HELP: &str = "\
Reads the run records only: Rex is not called and nothing is written.

EXIT CODES:
  0    printed (whatever the run's own result was)
  64   usage error, or no such run or host
  70   the records could not be read

ENVIRONMENT:
  REX_FLEET_DIR     state directory (default: $XDG_STATE_HOME/rex-fleet or ~/.local/state/rex-fleet)";

#[derive(Args, Debug)]
#[command(after_help = INSPECT_HELP)]
pub struct StatusArgs {
    /// Most runs to list
    #[arg(short = 'n', long, default_value_t = 10, value_parser = clap::value_parser!(u16).range(1..), value_name = "N")]
    pub limit: u16,

    /// Print one JSON document instead of a table
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
#[command(after_help = INSPECT_HELP)]
pub struct ShowArgs {
    /// `latest`, a run id, or the start of one that no other run shares
    #[arg(default_value = "latest", value_name = "RUN")]
    pub run: String,

    /// Only this host
    #[arg(long, value_name = "HOST")]
    pub host: Option<String>,

    /// Lines of each host's saved output to print (0 for none)
    #[arg(long, default_value_t = 10, value_name = "LINES")]
    pub tail: usize,

    /// Print all of the saved output
    #[arg(long, conflicts_with = "tail")]
    pub full: bool,

    /// Print one JSON document instead of text
    #[arg(long)]
    pub json: bool,
}

const HEALTH_HELP: &str = "\
Reads the run records only: Rex is not called and nothing is written.

EXIT CODES:
  0    printed
  1    with --check: a host is failing, or there are no results to judge by
  64   usage error, or a selector that matches no host
  70   the records could not be read

ENVIRONMENT:
  REX_FLEET_DIR     state directory (default: $XDG_STATE_HOME/rex-fleet or ~/.local/state/rex-fleet)";

#[derive(Args, Debug)]
#[command(after_help = HEALTH_HELP)]
pub struct HealthArgs {
    /// How far back to look
    #[arg(long, default_value = "7d", value_parser = parse_window, value_name = "DURATION")]
    pub since: Duration,

    /// Only these hosts: comma-separated labels or globs, matched against recorded hosts
    #[arg(long, value_name = "SELECTORS")]
    pub hosts: Option<String>,

    /// Exit 1 when a host's newest result is not ok, or when there are no results
    #[arg(long)]
    pub check: bool,

    /// Print one JSON document instead of a table
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
#[command(after_help = AFTER_HELP)]
pub struct RunArgs {
    /// Hosts to run on: comma-separated labels or globs (default: every host Rex lists)
    #[arg(long, value_name = "SELECTORS")]
    pub hosts: Option<String>,

    /// Hosts to leave out, written like --hosts; wins over it
    #[arg(long, value_name = "SELECTORS")]
    pub exclude: Option<String>,

    /// Only the hosts that did not finish ok in a past run: `latest`, a run id or the start of one
    #[arg(long, value_name = "RUN", conflicts_with = "skip_recent")]
    pub retry: Option<String>,

    /// Skip hosts whose newest result in the last DURATION was failed, unreachable or timeout
    #[arg(long, value_parser = parse_duration, value_name = "DURATION")]
    pub skip_recent: Option<Duration>,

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

    /// Run on the first N reachable hosts, and on the others only if all of those finish ok
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..), value_name = "N")]
    pub canary: Option<u16>,

    /// Most output kept per host; the tail is kept
    #[arg(long, default_value = "1MiB", value_parser = parse_bytes, value_name = "SIZE")]
    pub max_output: usize,

    /// Lines of each host's output to print after the table (0 for none)
    #[arg(long, default_value_t = 10, value_name = "LINES")]
    pub tail: usize,

    /// Print the plan (hosts, reachability, exact command) and stop; creates nothing
    #[arg(long)]
    pub dry: bool,

    /// Print the result (with --dry, the plan) as one JSON document on stdout
    #[arg(long)]
    pub json: bool,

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

const DAY: Duration = Duration::from_secs(24 * 60 * 60);
const MAX_DURATION: Duration = DAY.saturating_mul(7);
const MAX_WINDOW: Duration = DAY.saturating_mul(365);

fn parse_duration(s: &str) -> Result<Duration, String> {
    let d = parse_nonzero(s)?;
    // Later arithmetic adds a few seconds of slack; an unbounded value would overflow it.
    if d > MAX_DURATION {
        return Err("must be at most 7 days".into());
    }
    Ok(d)
}

/// How far back to read records, which can be longer than anything fleet waits for.
fn parse_window(s: &str) -> Result<Duration, String> {
    let d = parse_nonzero(s)?;
    if d > MAX_WINDOW {
        return Err("must be at most 365 days".into());
    }
    Ok(d)
}

fn parse_nonzero(s: &str) -> Result<Duration, String> {
    let d = humantime::parse_duration(s).map_err(|e| e.to_string())?;
    if d.is_zero() {
        return Err("must be more than zero".into());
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
        assert_eq!(parse_window("365d").unwrap(), MAX_WINDOW);
        assert!(parse_window("366d").is_err());
        assert!(parse_window("0s").is_err());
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
            panic!("not a run");
        };
        assert!(a.dry);
        assert_eq!(a.command, ["bash", "-c", "x; y"]);
        assert!(Cli::try_parse_from(["fleet", "run", "uptime"]).is_err());
    }
}
