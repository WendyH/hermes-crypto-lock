//! Argument parsing and process exit codes.

use std::path::PathBuf;

use clap::Parser;
use hcl_config::resolve_client_config_path;

#[derive(Debug, Parser)]
#[command(
    name = "vault-client",
    version,
    about = "One-shot secret delivery for Hermes Crypto Lock"
)]
pub struct Cli {
    /// Path to `vault.yaml`; defaults to `HCL_CLIENT_CONFIG` or the OS location.
    #[arg(long)]
    pub config: Option<PathBuf>,
    /// Emit structured JSON logs on stderr and in the log file.
    #[arg(long)]
    pub json_logs: bool,
}

impl Cli {
    pub fn parse_args() -> Self {
        Self::parse()
    }

    pub fn config_path(&self) -> PathBuf {
        resolve_client_config_path(self.config.clone())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ExitCode {
    Success = 0,
    Internal = 1,
    Config = 2,
    ConfigMissing = 3,
    Network = 4,
    Auth = 5,
    Denied = 6,
    Timeout = 7,
    Crypto = 8,
    SessionClosed = 9,
    RateLimited = 10,
}

impl ExitCode {
    pub fn code(self) -> u8 {
        self as u8
    }
}
