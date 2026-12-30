use clap::Parser;
use rex_fleet::cli::{Cli, Cmd};
use rex_fleet::history;
use rex_fleet::report::err;
use rex_fleet::run::{Fail, run};
use rex_fleet::sanitize::clean_line;

#[tokio::main]
async fn main() {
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
    let result = match cli.command {
        Cmd::Run(args) => run(args).await,
        Cmd::Status(args) => history::status(args),
        Cmd::Show(args) => history::show(args),
    };
    let code = match result {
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
