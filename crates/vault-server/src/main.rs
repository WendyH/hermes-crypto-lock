//! `hcl-server` entry point: admin subcommands, or the HTTPS service.

use clap::Parser;
use vault_server::admin::{self, Cli, Command};
use vault_server::serve::{init_logging, serve};

#[tokio::main]
async fn main() -> std::process::ExitCode {
    init_logging();
    let cli = Cli::parse();
    if !matches!(cli.command, None | Some(Command::Serve)) {
        return std::process::ExitCode::from(admin::run(cli) as u8);
    }
    match serve(cli.config).await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(code) => std::process::ExitCode::from(code),
    }
}
