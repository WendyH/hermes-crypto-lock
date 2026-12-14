//! Argument parsing and process exit codes.

use std::path::PathBuf;

use clap::Parser;
use hcl_config::resolve_client_config_path;

/// Which process shape was requested on the command line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mode {
    /// One approval, one JSON object on stdout (legacy Command Helper).
    Delivery,
    /// Long-lived lease broker with a local IPC endpoint.
    Broker,
    /// `key_cmd` mode: print only the lease token for one route.
    Token { route: String },
    /// One-off read of `direct` secrets.
    Secrets,
    /// A startup credential that stays readable for the whole lease.
    PlatformSecret { name: String },
    /// Tell the broker that a new message appeared in the agent's chat.
    Activity,
    /// Ask for a new approval without restarting the broker.
    Renew,
}

#[derive(Debug, Parser)]
#[command(
    name = "vault-client",
    version,
    about = "Hermes Crypto Lock command helper and lease broker"
)]
pub struct Cli {
    /// Path to `vault.yaml`; defaults to `HCL_CLIENT_CONFIG` or the OS location.
    #[arg(long)]
    pub config: Option<PathBuf>,
    /// Emit structured JSON logs on stderr and in the log file.
    #[arg(long)]
    pub json_logs: bool,
    /// Long-lived broker: hold the lease in RAM and serve the local IPC endpoint.
    #[arg(long, conflicts_with_all = ["token", "secrets", "activity", "renew"])]
    pub broker: bool,
    /// Print only the lease token for one route (Hermes `key_cmd` contract).
    #[arg(long, conflicts_with_all = ["secrets", "activity", "renew"], requires = "route")]
    pub token: bool,
    /// Route name used with `--token`.
    #[arg(long, value_name = "NAME", requires = "token")]
    pub route: Option<String>,
    /// Print the `direct` secrets once as `{"KEY":"VALUE"}`.
    #[arg(long, conflicts_with_all = ["activity", "renew"])]
    pub secrets: bool,
    /// Report chat activity to the broker; it may ask for one new approval.
    #[arg(long)]
    pub activity: bool,
    /// Ask the broker for a new approval now, without restarting it.
    #[arg(long)]
    pub renew: bool,
}

impl Cli {
    pub fn parse_args() -> Self {
        Self::parse()
    }

    pub fn config_path(&self) -> PathBuf {
        resolve_client_config_path(self.config.clone())
    }

    pub fn mode(&self) -> Result<Mode, String> {
        let selected = [
            self.broker,
            self.token,
            self.secrets,
            self.activity,
            self.renew,
        ]
        .iter()
        .filter(|chosen| **chosen)
        .count();
        if selected > 1 {
            return Err(
                "--broker, --token, --secrets, --activity and --renew are mutually exclusive"
                    .to_string(),
            );
        }
        if self.activity {
            return Ok(Mode::Activity);
        }
        if self.renew {
            return Ok(Mode::Renew);
        }
        match (self.broker, self.token, self.secrets) {
            (false, false, false) => Ok(Mode::Delivery),
            (true, false, false) => Ok(Mode::Broker),
            (false, true, false) => Ok(Mode::Token {
                route: self
                    .route
                    .clone()
                    .ok_or_else(|| "--token requires --route".to_string())?,
            }),
            (false, false, true) => Ok(Mode::Secrets),
            _ => Err("--broker, --token and --secrets are mutually exclusive".to_string()),
        }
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
