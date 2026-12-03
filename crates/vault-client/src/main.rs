//! `vault-client`: one run, one delivery, or a long-lived lease broker.

use std::io::Write;

use tracing::error;

use vault_client::cli::{Cli, ExitCode};
use vault_client::{config, logging, proc, run};

#[tokio::main]
async fn main() -> std::process::ExitCode {
    proc::install_panic_hook();
    proc::harden();
    let cli = Cli::parse_args();
    let mode = match cli.mode() {
        Ok(mode) => mode,
        Err(message) => {
            report(&message);
            return std::process::ExitCode::from(ExitCode::Config.code());
        }
    };
    let path = cli.config_path();
    let loaded = match config::load(&path) {
        Ok(loaded) => loaded,
        Err((code, message)) => {
            report(&format!("config `{}`: {message}", path.display()));
            return std::process::ExitCode::from(code.code());
        }
    };
    let _log_guard = logging::init(&loaded.config.log, cli.json_logs);
    let code = match run::run(&loaded.config, mode).await {
        Ok(()) => ExitCode::Success,
        Err(err) => {
            error!(
                exit_code = err.exit_code().code(),
                error = %err,
                "request failed"
            );
            err.exit_code()
        }
    };
    std::process::ExitCode::from(code.code())
}

fn report(message: &str) {
    let mut stderr = std::io::stderr().lock();
    let _ = writeln!(stderr, "{message}");
}
