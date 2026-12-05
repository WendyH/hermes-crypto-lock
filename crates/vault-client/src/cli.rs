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
    /// Tell the broker that a new message appeared in the agent's chat.
    Activity,
    /// Ask for a new approval without restarting the broker.
    Renew,
    /// Print the catalog document (`GET /catalog` over broker IPC).
    Catalog,
    /// Merge the catalog into a Hermes Agent config file.
    WriteHermesConfig {
        target: Option<PathBuf>,
        dry_run: bool,
        pin_thinking: bool,
    },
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
    /// Print the server's model catalog as one JSON object.
    #[arg(long, conflicts_with_all = ["token", "secrets", "activity", "renew", "broker"])]
    pub catalog: bool,
    /// Project the catalog into a Hermes Agent `config.yaml` (idempotent merge).
    #[arg(long, conflicts_with_all = ["token", "secrets", "activity", "renew", "broker"])]
    pub write_hermes_config: bool,
    /// Target `config.yaml` for `--write-hermes-config`
    /// (default: `$HERMES_HOME/config.yaml`, else `~/.hermes/config.yaml`).
    #[arg(long, value_name = "PATH", requires = "write_hermes_config")]
    pub hermes_config: Option<PathBuf>,
    /// With `--write-hermes-config`: show the diff and write nothing.
    #[arg(long, requires = "write_hermes_config")]
    pub dry_run: bool,
    /// With `--write-hermes-config`: also pin `agent.reasoning_overrides` from the
    /// catalog defaults. Off by default: a per-model override shadows `/reasoning`.
    #[arg(long, requires = "write_hermes_config")]
    pub pin_thinking: bool,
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
            self.catalog,
            self.write_hermes_config,
        ]
        .iter()
        .filter(|chosen| **chosen)
        .count();
        if selected > 1 {
            return Err(
                "--broker, --token, --secrets, --activity, --renew, --catalog and \
                 --write-hermes-config are mutually exclusive"
                    .to_string(),
            );
        }
        if self.activity {
            return Ok(Mode::Activity);
        }
        if self.renew {
            return Ok(Mode::Renew);
        }
        if self.catalog {
            return Ok(Mode::Catalog);
        }
        if self.write_hermes_config {
            return Ok(Mode::WriteHermesConfig {
                target: self.hermes_config.clone(),
                dry_run: self.dry_run,
                pin_thinking: self.pin_thinking,
            });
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

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Mode, String> {
        let mut argv = vec!["vault-client"];
        argv.extend_from_slice(args);
        Cli::try_parse_from(argv).unwrap().mode()
    }

    #[test]
    fn the_catalog_modes_are_wired() {
        assert_eq!(parse(&["--catalog"]).unwrap(), Mode::Catalog);
        assert_eq!(
            parse(&["--write-hermes-config"]).unwrap(),
            Mode::WriteHermesConfig {
                target: None,
                dry_run: false,
                pin_thinking: false,
            }
        );
        assert_eq!(
            parse(&[
                "--write-hermes-config",
                "--dry-run",
                "--pin-thinking",
                "--hermes-config",
                "/tmp/config.yaml",
            ])
            .unwrap(),
            Mode::WriteHermesConfig {
                target: Some(PathBuf::from("/tmp/config.yaml")),
                dry_run: true,
                pin_thinking: true,
            }
        );
    }

    #[test]
    fn the_catalog_modes_conflict_with_the_other_ones() {
        // clap rejects the combination before `mode()` is consulted.
        assert!(
            Cli::try_parse_from(["vault-client", "--catalog", "--token", "--route", "openai"])
                .is_err()
        );
        assert!(
            Cli::try_parse_from(["vault-client", "--write-hermes-config", "--broker"]).is_err()
        );
        // `--dry-run` alone is a usage error.
        assert!(Cli::try_parse_from(["vault-client", "--dry-run"]).is_err());
    }
}
