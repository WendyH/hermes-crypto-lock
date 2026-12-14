//! `hcl` — one command for Hermes Crypto Lock.

#![forbid(unsafe_code)]

mod client;
mod discovery;
mod hermes_config;
mod plugin;
mod server;
mod util;

use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[derive(Parser, Debug)]
#[command(
    name = "hcl",
    version,
    about = "Hermes Crypto Lock: leases, approvals and egress proxying for AI agents"
)]
struct Cli {
    /// Path to config.toml (server) or client.toml (client).
    #[arg(long, global = true, value_name = "PATH")]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Server: setup, serve, clients, secrets, TLS.
    Server(server::ServerArgs),
    /// Install the client on this host: binary, join, broker, Hermes.
    ///
    /// This is the single command a client operator needs; it replaces the
    /// separate `install-hcl.ps1` / `install-hcl-client.sh` scripts, which
    /// drifted from the CLI twice (a stale `--token --route` spelling made every
    /// Hermes turn fail). Every step prints what it did and the command is
    /// idempotent.
    Install(client::InstallArgs),
    /// Join a server with a one-time URI.
    Join(client::JoinArgs),
    /// Ask the server to approve this device in Telegram.
    Login(client::LoginArgs),
    /// Show the current lease.
    Status(client::ClientArgs),
    /// Print only the access token (Hermes key_cmd).
    Token(client::TokenArgs),
    /// Project the server's model catalog into Hermes' config.yaml.
    WriteHermesConfig(client::WriteHermesConfigArgs),
    /// Print direct secrets once.
    Secrets,
    /// Print a startup credential the broker keeps for the whole lease.
    PlatformSecret {
        /// Environment-variable name, e.g. TELEGRAM_BOT_TOKEN.
        name: String,
    },
    /// Ask for a new approval now.
    Renew,
    /// Report chat activity to the broker.
    Activity,
    /// Run or install the lease broker.
    Broker(client::BrokerArgs),
    /// Update the pinned server certificate.
    Trust(client::TrustArgs),
    /// Remove the local client config.
    Logout,
    /// Check local client state.
    Doctor(client::DoctorArgs),
}

fn main() {
    let cli = Cli::parse();
    let code = match run(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("hcl: {err}");
            2
        }
    };
    std::process::exit(code);
}

fn run(cli: Cli) -> util::Result<i32> {
    match cli.command {
        Command::Server(args) => server::run(cli.config, args),
        Command::Install(args) => client::install(cli.config, args),
        Command::Join(args) => client::join(cli.config, args),
        Command::Login(args) => client::login(cli.config, args),
        Command::Status(args) => client::status(cli.config, args),
        Command::Token(args) => client::token(cli.config, args),
        Command::WriteHermesConfig(args) => client::write_hermes_config(cli.config, args),
        Command::Secrets => client::secrets(cli.config),
        Command::PlatformSecret { name } => client::platform_secret(cli.config, &name),
        Command::Renew => client::renew(cli.config),
        Command::Activity => client::activity(cli.config),
        Command::Broker(args) => client::broker(cli.config, args),
        Command::Trust(args) => client::trust(cli.config, args),
        Command::Logout => client::logout(cli.config),
        Command::Doctor(args) => client::doctor(cli.config, args),
    }
}
