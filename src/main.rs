use anyhow::Context;
use clap::Parser;
use rex_fleet::cli::{Cli, Cmd};
use rex_fleet::report::err;
use rex_fleet::run::{Fail, run};
use rex_fleet::sanitize::clean_line;
use rex_fleet::{health, inspect};

fn main() {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => {
            // Help and version are not errors. Clap's own usage-error code (2) would collide
            // with "a host was unreachable", so usage errors exit 64.
            let code = if e.use_stderr() { 64 } else { 0 };
            let _ = e.print();
            std::process::exit(code);
        }
    };
    let done = match cli.command {
        // Only `fleet run` uses async subprocesses; keep `--help`, `--version`,
        // `fleet status`, `fleet show` and `fleet health` free of Tokio runtime startup overhead.
        Cmd::Run(args) => match tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .context("starting async runtime")
        {
            Ok(rt) => {
                let res = rt.block_on(run(args));
                // A stalled stderr pipe can leave `err_briefly`'s `spawn_blocking` thread
                // blocked in write(2); do not let `Runtime::drop` hang before process exit.
                rt.shutdown_background();
                res
            }
            Err(e) => Err(Fail::Internal(e)),
        },
        Cmd::Status(args) => inspect::status(&args),
        Cmd::Show(args) => inspect::show(&args),
        Cmd::Health(args) => health::health(&args),
    };
    let code = match done {
        Ok(code) => code,
        Err(Fail::Usage(msg)) => {
            err(&format!("fleet: {}\n", clean_line(&msg)));
            64
        }
        Err(Fail::Internal(e)) => {
            err(&format!(
                "fleet: internal error: {}\n",
                clean_line(&format!("{e:#}"))
            ));
            70
        }
    };
    std::process::exit(code);
}
