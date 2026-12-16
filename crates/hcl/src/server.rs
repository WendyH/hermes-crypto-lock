//! Server-side commands: setup, serve, clients, secrets, TLS.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use base64::Engine;
use chrono::{Duration, Utc};
use clap::{Args, Subcommand};
use hcl_config::v2::{
    encode_enroll, encode_join, parse_seconds, AllowSpec, CatalogSection, ClientSection,
    DefaultsSection, EnrollPayload, JoinPayload, LimitsSection, ProviderSection, ServerFile,
    ServerSection, TelegramSection, TlsSection,
};
use hcl_core::ids::ClientId;
use hcl_core::token::{generate_auth_token, hash_auth_token, TokenHash};
use hcl_core::vault::{decrypt_vault, fresh_nonce, fresh_salt, seal_vault, write_atomic};
use hcl_core::wire::MessageLanguage;
use ipnet::IpNet;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::util::{
    self, cert_expiry, generate_cert, host_from_url, key_from_pem, master_key_path, msg,
    pin_from_public_key, read_line, read_master_key, read_secret, server_config_path, slugify,
    write_secret, write_yaml_secret, Result,
};

const TEMPLATE_ID: &str = "providers-template";

#[derive(Args, Debug)]
pub struct ServerArgs {
    #[command(subcommand)]
    pub command: ServerCommand,
}

#[derive(Subcommand, Debug)]
pub enum ServerCommand {
    /// Create config.toml, master.key and the TLS certificate.
    Setup(SetupArgs),
    /// Run the HTTPS service (supervises `hcl-server`).
    Serve,
    /// Manage client profiles and join URIs.
    Client(ClientArgs),
    /// Manage proxy and direct secrets.
    Secret(SecretArgs),
    /// Manage upstream providers (global, shared by clients).
    Provider(ProviderArgs),
    /// Inspect or renew the TLS certificate.
    Tls(TlsArgs),
    /// Check configuration, certificate and vaults.
    Doctor(ServerDoctorArgs),
    /// Print or validate the effective configuration.
    Config(ConfigArgs),
}

#[derive(Args, Debug)]
pub struct SetupArgs {
    /// Public URL clients use, e.g. https://203.0.113.10:9443.
    #[arg(long)]
    pub url: Option<String>,
    #[arg(long, default_value = "0.0.0.0:9443")]
    pub listen: String,
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
    /// Read the Telegram bot token from stdin instead of prompting.
    #[arg(long)]
    pub telegram_token_stdin: bool,
    #[arg(long)]
    pub chat_id: Option<i64>,
    #[arg(long, value_delimiter = ',')]
    pub approvers: Vec<i64>,
    #[arg(long)]
    pub force: bool,
    /// Write a systemd unit (does not enable it).
    #[arg(long)]
    pub systemd: bool,
    #[arg(long)]
    pub days: Option<u32>,
}

#[derive(Args, Debug)]
pub struct ClientArgs {
    #[command(subcommand)]
    pub command: ClientCommand,
}

#[derive(Subcommand, Debug)]
pub enum ClientCommand {
    /// Add a client and print a one-time join URI.
    Add(ClientAddArgs),
    /// List clients.
    Ls(ClientLsArgs),
    /// Remove a client and its vault.
    Rm(ClientRmArgs),
    Disable(ClientIdArgs),
    Enable(ClientIdArgs),
    /// Replace the client's CIDR allowlist.
    Allow(ClientAllowArgs),
    /// Issue a new token and print a new join URI.
    Rotate(ClientRotateArgs),
}

#[derive(Args, Debug)]
pub struct ClientAddArgs {
    pub label: String,
    #[arg(long, value_delimiter = ',')]
    pub allow: Vec<IpNet>,
    #[arg(long, value_delimiter = ',')]
    pub providers: Vec<String>,
    #[arg(long, default_value = "15m")]
    pub expires: String,
    /// Print a single-use `hcl://enroll/…` code instead of a join URI with the
    /// token. The server releases the token once, on the first redemption.
    #[arg(long)]
    pub pending: bool,
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct ClientLsArgs {
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct ClientRmArgs {
    pub client: String,
    #[arg(long)]
    pub yes: bool,
}

#[derive(Args, Debug)]
pub struct ClientIdArgs {
    pub client: String,
}

#[derive(Args, Debug)]
pub struct ClientAllowArgs {
    pub client: String,
    #[arg(long, value_delimiter = ',')]
    pub cidrs: Vec<IpNet>,
    /// Remove all restrictions.
    #[arg(long)]
    pub clear: bool,
}

#[derive(Args, Debug)]
pub struct ClientRotateArgs {
    pub client: String,
    #[arg(long, default_value = "15m")]
    pub expires: String,
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct SecretArgs {
    #[command(subcommand)]
    pub command: SecretCommand,
}

#[derive(Subcommand, Debug)]
pub enum SecretCommand {
    /// Set one secret, prompting without echo.
    Set(SecretSetArgs),
    /// List secret names (never values).
    Ls(SecretLsArgs),
    /// Remove a secret.
    Rm(SecretRmArgs),
}

#[derive(Args, Debug)]
pub struct SecretSetArgs {
    pub name: String,
    #[arg(long)]
    pub client: Option<String>,
    #[arg(long, value_parser = ["proxy", "direct"], default_value = "proxy")]
    pub kind: String,
    /// Read the value from stdin instead of prompting.
    #[arg(long)]
    pub stdin: bool,
    /// Move the value from an existing client's vault instead of prompting.
    ///
    /// A stand that grew out of 1.2.x keeps its proxy secrets in per-client
    /// vaults, with no `providers-template`: without this, `client add` for a
    /// second host fails with "provider … needs secret …", even though the
    /// secret is right there. `--from-client` re-seals it for every target.
    #[arg(long, value_name = "CLIENT")]
    pub from_client: Option<String>,
}

#[derive(Args, Debug)]
pub struct SecretLsArgs {
    #[arg(long)]
    pub client: Option<String>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct SecretRmArgs {
    pub name: String,
    #[arg(long)]
    pub client: Option<String>,
    #[arg(long)]
    pub yes: bool,
}

#[derive(Args, Debug)]
pub struct ProviderArgs {
    #[command(subcommand)]
    pub command: ProviderCommand,
}

#[derive(Subcommand, Debug)]
pub enum ProviderCommand {
    /// Add or replace a provider.
    Add(ProviderAddArgs),
    Ls,
    Rm(ProviderRmArgs),
}

#[derive(Args, Debug)]
pub struct ProviderAddArgs {
    pub name: String,
    /// Upstream base URL, e.g. https://api.opencode.ai
    #[arg(long)]
    pub upstream: String,
    /// Name of the secret in the vault, e.g. OPENCODE_GO_KEY
    #[arg(long)]
    pub secret: String,
    #[arg(long, default_value = "Authorization")]
    pub header: String,
    #[arg(long, default_value = "Bearer {secret}")]
    pub format: String,
    #[arg(long, default_value = "/v1/")]
    pub path_prefix: String,
    #[arg(long, value_delimiter = ',', default_value = "GET,POST")]
    pub methods: Vec<String>,
}

#[derive(Args, Debug)]
pub struct ProviderRmArgs {
    pub name: String,
    #[arg(long)]
    pub yes: bool,
}

#[derive(Args, Debug)]
pub struct TlsArgs {
    #[command(subcommand)]
    pub command: TlsCommand,
}

#[derive(Subcommand, Debug)]
pub enum TlsCommand {
    Show,
    Renew(TlsRenewArgs),
}

#[derive(Args, Debug)]
pub struct TlsRenewArgs {
    /// Generate a new key; the SPKI pin changes.
    #[arg(long)]
    pub new_key: bool,
    #[arg(long)]
    pub days: Option<u32>,
    #[arg(long)]
    pub yes: bool,
}

#[derive(Args, Debug)]
pub struct ServerDoctorArgs {
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct ConfigArgs {
    #[command(subcommand)]
    pub command: ConfigCommand,
}

#[derive(Subcommand, Debug)]
pub enum ConfigCommand {
    /// Print a redacted summary.
    Show,
    /// Validate config and decrypt all vaults.
    Validate,
}

pub fn run(config: Option<PathBuf>, args: ServerArgs) -> Result<i32> {
    match args.command {
        ServerCommand::Setup(args) => setup(config, args),
        ServerCommand::Serve => serve(config),
        ServerCommand::Client(args) => client_command(config, args),
        ServerCommand::Secret(args) => secret_command(config, args),
        ServerCommand::Provider(args) => provider_command(config, args),
        ServerCommand::Tls(args) => tls_command(config, args),
        ServerCommand::Doctor(args) => doctor(config, args),
        ServerCommand::Config(args) => config_command(config, args),
    }
}

// ---------------------------------------------------------------------------
// Setup
// ---------------------------------------------------------------------------

fn setup(explicit: Option<PathBuf>, args: SetupArgs) -> Result<i32> {
    let config_path = server_config_path(explicit.as_deref());
    if config_path.exists() && !args.force {
        return Err(msg(format!(
            "{} already exists; pass --force to overwrite",
            config_path.display()
        )));
    }
    let url = match args.url {
        Some(url) => url,
        None => read_line("Public URL (https://host:9443)")?,
    };
    let host = host_from_url(&url)?;
    let listen: std::net::SocketAddr = args
        .listen
        .parse()
        .map_err(|e| msg(format!("invalid --listen: {e}")))?;
    let state_dir = args.state_dir.unwrap_or_else(util::default_state_dir);
    std::fs::create_dir_all(&state_dir)?;
    std::fs::create_dir_all(state_dir.join("vaults"))?;

    let bot_token = read_secret("Telegram bot token", args.telegram_token_stdin)?;
    let chat_id = match args.chat_id {
        Some(id) => id,
        None => read_line("Telegram chat id")?
            .parse()
            .map_err(|e| msg(format!("invalid chat id: {e}")))?,
    };
    let approvers = if args.approvers.is_empty() {
        vec![chat_id]
    } else {
        args.approvers.clone()
    };

    let mut master = [0u8; 32];
    getrandom::fill(&mut master).map_err(|e| msg(format!("cannot read CSPRNG: {e}")))?;
    let master_b64 = base64::engine::general_purpose::STANDARD.encode(master);
    write_secret(&master_key_path(&config_path), master_b64.as_bytes())?;

    let days = args.days.unwrap_or(365);
    let material = generate_cert(&host, days, None)?;
    let tls_dir = state_dir.join("tls");
    let cert_path = tls_dir.join("cert.pem");
    let key_path = tls_dir.join("key.pem");
    write_secret(&cert_path, material.cert_pem.as_bytes())?;
    write_secret(&key_path, material.key_pem.as_bytes())?;

    let file = ServerFile {
        server: ServerSection {
            listen: listen.to_string(),
            url,
            state_dir: state_dir.clone(),
            log: "info".to_string(),
            session_header_fallback: true,
        },
        tls: TlsSection {
            mode: "auto".to_string(),
            days,
            pin: Some(material.pin.clone()),
            cert: Some(cert_path.clone()),
            key: Some(key_path.clone()),
            ca: None,
            domain: None,
            email: None,
        },
        telegram: TelegramSection {
            bot_token,
            chat_id,
            approvers,
            thread_id: None,
            language: MessageLanguage::En,
        },
        providers: BTreeMap::new(),
        defaults: DefaultsSection::default(),
        limits: LimitsSection::default(),
        clients: BTreeMap::new(),
    };
    file.save(&config_path)?;
    let internal = file.to_internal().map_err(msg)?;
    write_yaml_secret(&state_dir.join("server.yaml"), &internal)?;

    if args.systemd {
        write_systemd_unit(&config_path)?;
    }

    println!("Server configured.");
    println!("  config:      {}", config_path.display());
    println!("  master key:  {}", master_key_path(&config_path).display());
    println!("  certificate: {}", cert_path.display());
    println!("  SPKI pin:    {}", material.pin);
    println!();
    println!("Next:");
    println!("  hcl server secret set OPENCODE_GO_KEY          # provider key");
    println!("  hcl server client add hcl-win-prod-01 --allow <egress-ip>/32");
    println!("  hcl server serve");
    Ok(0)
}

fn write_systemd_unit(config_path: &Path) -> Result<()> {
    let exe = std::env::current_exe()?;
    let unit = format!(
        "[Unit]\nDescription=Hermes Crypto Lock\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nExecStart={} server serve --config {}\nRestart=on-failure\nRestartSec=3\n\n[Install]\nWantedBy=multi-user.target\n",
        exe.display(),
        config_path.display()
    );
    let path = PathBuf::from("/etc/systemd/system/hcl.service");
    write_secret(&path, unit.as_bytes())?;
    println!(
        "  unit:        {} (run `systemctl enable --now hcl`)",
        path.display()
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Serve
// ---------------------------------------------------------------------------

fn serve(explicit: Option<PathBuf>) -> Result<i32> {
    let config_path = server_config_path(explicit.as_deref());
    let file = ServerFile::load(&config_path)?;
    let internal = file.to_internal().map_err(msg)?;
    let master = read_master_key(&config_path)?;
    internal.validate(&master).map_err(|e| msg(e.to_string()))?;
    let yaml_path = file.server.state_dir.join("server.yaml");
    write_yaml_secret(&yaml_path, &internal)?;
    let master_b64 = base64::engine::general_purpose::STANDARD.encode(master);
    std::env::set_var("HERMES_MASTER_KEY", master_b64);
    vault_server::serve::init_logging();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| msg(format!("cannot start the async runtime: {e}")))?;
    match runtime.block_on(vault_server::serve::serve(Some(yaml_path))) {
        Ok(()) => Ok(0),
        Err(code) => Ok(i32::from(code)),
    }
}

fn regenerate(explicit: Option<&Path>, file: &ServerFile) -> Result<()> {
    let config_path = server_config_path(explicit);
    let internal = file.to_internal().map_err(msg)?;
    let master = read_master_key(&config_path)?;
    internal.validate(&master).map_err(|e| msg(e.to_string()))?;
    write_yaml_secret(&file.server.state_dir.join("server.yaml"), &internal)
}

// ---------------------------------------------------------------------------
// Clients
// ---------------------------------------------------------------------------

fn client_command(explicit: Option<PathBuf>, args: ClientArgs) -> Result<i32> {
    let config_path = server_config_path(explicit.as_deref());
    let mut file = ServerFile::load(&config_path)?;
    match args.command {
        ClientCommand::Add(args) => client_add(&config_path, &mut file, args),
        ClientCommand::Ls(args) => client_ls(&file, args),
        ClientCommand::Rm(args) => client_rm(&config_path, &mut file, args),
        ClientCommand::Disable(args) => client_toggle(&config_path, &mut file, &args.client, false),
        ClientCommand::Enable(args) => client_toggle(&config_path, &mut file, &args.client, true),
        ClientCommand::Allow(args) => client_allow(&config_path, &mut file, args),
        ClientCommand::Rotate(args) => client_rotate(&config_path, &mut file, args),
    }
}

fn client_add(config_path: &Path, file: &mut ServerFile, args: ClientAddArgs) -> Result<i32> {
    let id = unique_id(file, &args.label);
    let client_id = ClientId::parse(id.clone()).map_err(|e| msg(e.to_string()))?;
    let master = read_master_key(config_path)?;

    let providers = if args.providers.is_empty() {
        file.defaults.providers.clone()
    } else {
        args.providers.clone()
    };
    for name in &providers {
        if !file.providers.contains_key(name) {
            return Err(msg(format!("unknown provider `{name}`")));
        }
    }

    let template = read_vault(file, &master, &template_client_id()?, TEMPLATE_ID)?;
    let (_direct, mut proxy, _) = template.unwrap_or_default();
    for name in &providers {
        let provider = &file.providers[name];
        if !proxy.contains_key(&provider.secret) {
            // A stand inherited from 1.2.x keeps its proxy secrets in per-client
            // vaults only: `secret set` before 2.0 wrote straight to the client
            // that was being enrolled, and no `providers-template` was ever
            // created. Refusing here left such a stand unable to enrol a second
            // host at all — every secret was present, just not where this code
            // looked. Adopt the value from any vault that already spells it,
            // then write it back so the next enrolment finds it in place.
            match find_proxy_secret(file, &master, &provider.secret) {
                Some((source, value)) => {
                    proxy.insert(provider.secret.clone(), value);
                    println!("adopted `{}` from client `{source}`", provider.secret);
                }
                None => {
                    return Err(msg(format!(
                        "provider `{name}` needs secret `{}`; run `hcl server secret set {}` first",
                        provider.secret, provider.secret
                    )))
                }
            }
        }
    }
    if let Some(sealed) = seal_if_template_missing(file, &master, &proxy)? {
        println!("wrote the providers template ({sealed} secret(s))");
    }

    let vault_path = file
        .server
        .state_dir
        .join("vaults")
        .join(format!("{id}.vault"));
    let sealed = seal_vault(
        &master,
        &client_id,
        BTreeMap::new(),
        proxy.clone(),
        1,
        fresh_salt(),
        fresh_nonce(),
        Utc::now(),
    )?;
    write_atomic(&vault_path, &sealed)?;

    let token = generate_auth_token();
    let token_hash = TokenHash::from_bytes(hash_auth_token(&token)).format();
    let allow = if args.allow.is_empty() {
        AllowSpec::Auto(hcl_config::v2::AutoTag::Auto)
    } else {
        AllowSpec::Nets(args.allow.clone())
    };
    file.clients.insert(
        id.clone(),
        ClientSection {
            label: args.label.clone(),
            allow: Some(allow),
            providers: if providers.is_empty() {
                None
            } else {
                Some(providers.clone())
            },
            session_ttl: None,
            lease_ttl: None,
            max_pending: None,
            renewal: None,
            chain_ttl: None,
            renewal_notice: None,
            approval_reminder: None,
            ip_binding: None,
            token_hash: Some(token_hash),
            created: Some(Utc::now()),
            enabled: true,
            // A route with a local catalog (`models_source != upstream`) needs a
            // `model_catalog` entry, so a fresh client section without one made
            // the whole config invalid: every enrolment broke the running
            // server on reload. Inherit the catalog that the stand already uses
            // instead of silently writing an incomplete section.
            catalog: inherit_catalog(file, &providers),
            vault_file: Some(vault_path.clone()),
        },
    );
    file.save(config_path)?;
    regenerate(Some(config_path), file)?;

    let expires = parse_seconds(&args.expires).map_err(msg)?;
    let uri = if args.pending {
        pending_uri(file, &client_id, &id, &token, expires, &master)?
    } else {
        join_uri(file, &id, &token, expires)?
    };
    let expires_at = (Utc::now() + Duration::seconds(expires as i64)).to_rfc3339();
    if args.json {
        let key = if args.pending {
            "enroll_uri"
        } else {
            "join_uri"
        };
        let mut body = serde_json::Map::new();
        body.insert("client_id".into(), serde_json::json!(id));
        body.insert(key.into(), serde_json::json!(uri));
        body.insert("expires_at".into(), serde_json::json!(expires_at));
        body.insert("single_use".into(), serde_json::json!(args.pending));
        util::json(&serde_json::Value::Object(body))?;
    } else {
        println!("Client `{id}` created (label: {}).", args.label);
        if providers.is_empty() {
            println!("  providers: none configured");
        } else {
            println!("  providers: {}", providers.join(", "));
        }
        if args.allow.is_empty() {
            println!("  allow:     any (the lease is bound to the approving peer IP)");
        } else {
            println!(
                "  allow:     {}",
                args.allow
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        println!();
        if args.pending {
            println!("Enrollment code (single use, valid until {expires_at}):");
            println!("{uri}");
            println!();
            println!("The token is released once, when the device redeems the code.");
        } else {
            println!("Join URI (valid until {expires_at}):");
            println!("{uri}");
            println!();
            println!("Send it once to the client operator. It contains the client token.");
        }
    }
    Ok(0)
}

/// Writes a sealed pending record and returns the one-time `hcl://enroll/…`.
fn pending_uri(
    file: &ServerFile,
    client_id: &ClientId,
    id: &str,
    token: &str,
    expires: u64,
    master: &[u8; 32],
) -> Result<String> {
    let mut secret_bytes = [0u8; 32];
    getrandom::fill(&mut secret_bytes).map_err(|e| msg(format!("no randomness: {e}")))?;
    let secret = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret_bytes);
    let key = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(Sha256::digest(secret.as_bytes()).as_slice());
    let dir = file.server.state_dir.join("enroll");
    std::fs::create_dir_all(&dir)?;
    let sealed = seal_vault(
        master,
        client_id,
        BTreeMap::from([("token".to_string(), token.to_string())]),
        BTreeMap::new(),
        1,
        fresh_salt(),
        fresh_nonce(),
        Utc::now(),
    )?;
    write_atomic(&dir.join(format!("{key}.vault")), &sealed)?;
    let expires_at = Utc::now() + Duration::seconds(expires as i64);
    let label = file
        .clients
        .get(id)
        .map(|client| client.label.clone())
        .unwrap_or_default();
    let meta = serde_json::json!({ "client_id": id, "label": label, "expires_at": expires_at });
    write_atomic(
        &dir.join(format!("{key}.json")),
        &serde_json::to_vec(&meta)?,
    )?;

    let cert_path = file
        .tls
        .cert
        .clone()
        .unwrap_or_else(|| file.server.state_dir.join("tls/cert.pem"));
    // Trust anchor for the enrollment payload: `tls.ca` for a private CA, the
    // immediate certificate otherwise (self-signed servers).
    let ca_path = file.tls.ca.clone().unwrap_or_else(|| cert_path.clone());
    let cert_pem = std::fs::read(&ca_path)?;
    let pin = file
        .tls
        .pin
        .clone()
        .ok_or_else(|| msg("tls.pin is missing; run `hcl server tls renew`"))?;
    let payload = EnrollPayload {
        v: 2,
        u: file.server.url.clone(),
        id: id.to_string(),
        s: secret,
        p: pin,
        ca: base64::engine::general_purpose::STANDARD.encode(cert_pem),
        e: expires_at,
    };
    encode_enroll(&payload).map_err(msg)
}

fn client_ls(file: &ServerFile, args: ClientLsArgs) -> Result<i32> {
    if args.json {
        let rows: Vec<_> = file
            .clients
            .iter()
            .map(|(id, client)| {
                serde_json::json!({
                    "id": id,
                    "label": client.label,
                    "enabled": client.enabled,
                    "providers": client.providers.clone().unwrap_or_default(),
                    "allow": client.allow,
                    "created": client.created,
                })
            })
            .collect();
        util::json(&rows)?;
        return Ok(0);
    }
    if file.clients.is_empty() {
        println!("No clients.");
        return Ok(0);
    }
    println!(
        "{:<28} {:<24} {:<8} {:<24} CREATED",
        "ID", "LABEL", "ENABLED", "PROVIDERS"
    );
    for (id, client) in &file.clients {
        let providers = client
            .providers
            .clone()
            .unwrap_or_else(|| file.defaults.providers.clone())
            .join(",");
        println!(
            "{:<28} {:<24} {:<8} {:<24} {}",
            id,
            client.label,
            client.enabled,
            providers,
            client.created.map(|c| c.to_rfc3339()).unwrap_or_default()
        );
    }
    Ok(0)
}

fn client_rm(config_path: &Path, file: &mut ServerFile, args: ClientRmArgs) -> Result<i32> {
    let client = file
        .clients
        .remove(&args.client)
        .ok_or_else(|| msg(format!("unknown client `{}`", args.client)))?;
    util::confirm_or_yes(
        &format!("Remove client `{}` and its vault?", args.client),
        args.yes,
    )?;
    if let Some(path) = client.vault_file {
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }
    }
    file.save(config_path)?;
    regenerate(Some(config_path), file)?;
    println!("Removed `{}`.", args.client);
    Ok(0)
}

fn client_toggle(
    config_path: &Path,
    file: &mut ServerFile,
    id: &str,
    enabled: bool,
) -> Result<i32> {
    let client = file
        .clients
        .get_mut(id)
        .ok_or_else(|| msg(format!("unknown client `{id}`")))?;
    client.enabled = enabled;
    file.save(config_path)?;
    regenerate(Some(config_path), file)?;
    println!(
        "Client `{id}` is now {}.",
        if enabled { "enabled" } else { "disabled" }
    );
    Ok(0)
}

fn client_allow(config_path: &Path, file: &mut ServerFile, args: ClientAllowArgs) -> Result<i32> {
    let client = file
        .clients
        .get_mut(&args.client)
        .ok_or_else(|| msg(format!("unknown client `{}`", args.client)))?;
    client.allow = Some(if args.clear || args.cidrs.is_empty() {
        AllowSpec::Auto(hcl_config::v2::AutoTag::Auto)
    } else {
        AllowSpec::Nets(args.cidrs.clone())
    });
    file.save(config_path)?;
    regenerate(Some(config_path), file)?;
    if args.clear || args.cidrs.is_empty() {
        println!(
            "`{}` accepts any peer IP (lease is bound on approval).",
            args.client
        );
    } else {
        println!(
            "`{}` allowlist: {}",
            args.client,
            args.cidrs
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    Ok(0)
}

fn client_rotate(config_path: &Path, file: &mut ServerFile, args: ClientRotateArgs) -> Result<i32> {
    let token = generate_auth_token();
    let hash = TokenHash::from_bytes(hash_auth_token(&token)).format();
    let client = file
        .clients
        .get_mut(&args.client)
        .ok_or_else(|| msg(format!("unknown client `{}`", args.client)))?;
    client.token_hash = Some(hash);
    file.save(config_path)?;
    regenerate(Some(config_path), file)?;
    let expires = parse_seconds(&args.expires).map_err(msg)?;
    let uri = join_uri(file, &args.client, &token, expires)?;
    if args.json {
        util::json(&serde_json::json!({
            "client_id": args.client,
            "join_uri": uri,
            "expires_at": (Utc::now() + Duration::seconds(expires as i64)).to_rfc3339(),
        }))?;
    } else {
        println!(
            "New token for `{}` (old token is now invalid).",
            args.client
        );
        println!("{uri}");
    }
    Ok(0)
}

fn unique_id(file: &ServerFile, label: &str) -> String {
    let base = slugify(label);
    if !file.clients.contains_key(&base) && ClientId::parse(base.clone()).is_ok() {
        return base;
    }
    for n in 2..1000 {
        let candidate = format!("{}-{n}", base.chars().take(60).collect::<String>());
        if !file.clients.contains_key(&candidate) && ClientId::parse(candidate.clone()).is_ok() {
            return candidate;
        }
    }
    format!("client-{}", Utc::now().timestamp())
}

fn join_uri(file: &ServerFile, id: &str, token: &str, expires_seconds: u64) -> Result<String> {
    let cert_path = file
        .tls
        .cert
        .clone()
        .unwrap_or_else(|| file.server.state_dir.join("tls/cert.pem"));
    // `tls.ca` is the trust anchor for a private CA; the leaf certificate is
    // only a fallback for a self-signed server where they are the same file.
    let ca_path = file.tls.ca.clone().unwrap_or_else(|| cert_path.clone());
    let ca_pem = std::fs::read(&ca_path)?;
    let pin = file
        .tls
        .pin
        .clone()
        .ok_or_else(|| msg("tls.pin is missing; run `hcl server tls renew`"))?;
    let payload = JoinPayload {
        v: 2,
        u: file.server.url.clone(),
        id: id.to_string(),
        t: token.to_string(),
        p: pin,
        ca: base64::engine::general_purpose::STANDARD.encode(&ca_pem),
        e: Utc::now() + Duration::seconds(expires_seconds as i64),
    };
    encode_join(&payload).map_err(msg)
}

fn template_client_id() -> Result<ClientId> {
    ClientId::parse(TEMPLATE_ID).map_err(|e| msg(e.to_string()))
}

// ---------------------------------------------------------------------------
// Providers
// ---------------------------------------------------------------------------

fn provider_command(explicit: Option<PathBuf>, args: ProviderArgs) -> Result<i32> {
    let config_path = server_config_path(explicit.as_deref());
    let mut file = ServerFile::load(&config_path)?;
    match args.command {
        ProviderCommand::Add(args) => {
            url::Url::parse(&args.upstream).map_err(|e| msg(format!("invalid --upstream: {e}")))?;
            file.providers.insert(
                args.name.clone(),
                ProviderSection {
                    upstream: args.upstream,
                    secret: args.secret,
                    header: args.header,
                    format: args.format,
                    path_prefix: args.path_prefix,
                    methods: args.methods,
                    models_source: Default::default(),
                },
            );
            if !file.defaults.providers.contains(&args.name) {
                file.defaults.providers.push(args.name.clone());
            }
            file.save(&config_path)?;
            regenerate(Some(&config_path), &file)?;
            println!("Provider `{}` saved.", args.name);
            println!(
                "  next: hcl server secret set {}",
                file.providers[&args.name].secret
            );
            Ok(0)
        }
        ProviderCommand::Ls => {
            for (name, provider) in &file.providers {
                let secret = &provider.secret;
                let present = file
                    .server
                    .state_dir
                    .join("vaults")
                    .join(format!("{TEMPLATE_ID}.vault"))
                    .is_file();
                println!(
                    "{name:<20} {:<40} secret={secret} (template vault: {})",
                    provider.upstream, present
                );
            }
            Ok(0)
        }
        ProviderCommand::Rm(args) => {
            util::confirm_or_yes(&format!("Remove provider `{}`?", args.name), args.yes)?;
            file.providers.remove(&args.name);
            file.defaults.providers.retain(|name| name != &args.name);
            for client in file.clients.values_mut() {
                if let Some(providers) = &mut client.providers {
                    providers.retain(|name| name != &args.name);
                }
            }
            file.save(&config_path)?;
            regenerate(Some(&config_path), &file)?;
            println!("Removed provider `{}`.", args.name);
            Ok(0)
        }
    }
}

// ---------------------------------------------------------------------------
// Secrets
// ---------------------------------------------------------------------------

type Maps = (BTreeMap<String, String>, BTreeMap<String, String>, u32);

fn read_vault(
    file: &ServerFile,
    master: &[u8; 32],
    client_id: &ClientId,
    name: &str,
) -> Result<Option<Maps>> {
    let path = file
        .server
        .state_dir
        .join("vaults")
        .join(format!("{name}.vault"));
    if !path.is_file() {
        return Ok(None);
    }
    let bytes = std::fs::read(&path)?;
    let (header, mut body) = decrypt_vault(master, client_id, &bytes)?;
    let direct = std::mem::take(&mut body.direct_secrets);
    let proxy = std::mem::take(&mut body.proxy_secrets);
    Ok(Some((direct, proxy, header.generation)))
}

fn write_vault(
    file: &ServerFile,
    master: &[u8; 32],
    client_id: &ClientId,
    name: &str,
    direct: BTreeMap<String, String>,
    proxy: BTreeMap<String, String>,
    generation: u32,
) -> Result<()> {
    let path = file
        .server
        .state_dir
        .join("vaults")
        .join(format!("{name}.vault"));
    let bytes = seal_vault(
        master,
        client_id,
        direct,
        proxy,
        generation,
        fresh_salt(),
        fresh_nonce(),
        Utc::now(),
    )?;
    write_atomic(&path, &bytes)?;
    Ok(())
}

/// Find a proxy secret in any vault of the stand.
///
/// Vaults are ordered by name for determinism, and the template is skipped by
/// the caller because it is the map being filled. Used only to adopt a value
/// that already exists — an inherited 1.2.x stand has no template.
fn find_proxy_secret(
    file: &ServerFile,
    master: &[u8; 32],
    secret: &str,
) -> Option<(String, String)> {
    let mut names: Vec<&String> = file.clients.keys().collect();
    names.sort();
    for name in names {
        if name == TEMPLATE_ID {
            continue;
        }
        let client_id = ClientId::parse(name.clone()).ok()?;
        let Ok(Some((_direct, proxy, _))) = read_vault(file, master, &client_id, name) else {
            continue;
        };
        if let Some(value) = proxy.get(secret) {
            return Some((name.clone(), value.clone()));
        }
    }
    None
}

/// Write the template vault when the stand does not have one yet, so the next
/// enrolment finds the adopted secrets where it expects them.
fn seal_if_template_missing(
    file: &ServerFile,
    master: &[u8; 32],
    proxy: &BTreeMap<String, String>,
) -> Result<Option<usize>> {
    let path = file
        .server
        .state_dir
        .join("vaults")
        .join(format!("{TEMPLATE_ID}.vault"));
    if path.is_file() || proxy.is_empty() {
        return Ok(None);
    }
    write_vault(
        file,
        master,
        &template_client_id()?,
        TEMPLATE_ID,
        BTreeMap::new(),
        proxy.clone(),
        1,
    )?;
    Ok(Some(proxy.len()))
}

/// Pick a catalog for a freshly enrolled client.
///
/// The catalog is per client, so without this a new section carried no models
/// and any route with a local catalog made `server config validate` fail — the
/// reload then rejected the config, so enrolment looked like it worked and the
/// client could never get a lease. Copy the catalog of the first existing
/// client that has one; only fall back to none when the stand genuinely has no
/// catalogs.
fn inherit_catalog(file: &ServerFile, providers: &[String]) -> Option<CatalogSection> {
    let mut names: Vec<&String> = file.clients.keys().collect();
    names.sort();
    for name in names {
        let Some(catalog) = file.clients[name].catalog.clone() else {
            continue;
        };
        if catalog.models.is_empty() {
            continue;
        }
        // The inherited routes must cover the providers this client gets.
        let mut inherited = catalog.clone();
        inherited
            .models
            .retain(|model| providers.is_empty() || providers.contains(&model.route));
        if inherited.models.is_empty() {
            continue;
        }
        inherited.default_model = inherited
            .default_model
            .filter(|model| inherited.models.iter().any(|m| &m.id == model))
            .or_else(|| inherited.models.first().map(|m| m.id.clone()));
        return Some(inherited);
    }
    None
}

fn secret_command(explicit: Option<PathBuf>, args: SecretArgs) -> Result<i32> {
    let config_path = server_config_path(explicit.as_deref());
    let file = ServerFile::load(&config_path)?;
    let master = read_master_key(&config_path)?;
    match args.command {
        SecretCommand::Set(args) => {
            let code = secret_set(&file, &master, args)?;
            regenerate(Some(&config_path), &file)?;
            Ok(code)
        }
        SecretCommand::Ls(args) => secret_ls(&file, &master, args),
        SecretCommand::Rm(args) => {
            let code = secret_rm(&file, &master, args)?;
            regenerate(Some(&config_path), &file)?;
            Ok(code)
        }
    }
}

fn secret_set(file: &ServerFile, master: &[u8; 32], args: SecretSetArgs) -> Result<i32> {
    if args.kind == "direct" && args.client.is_none() {
        return Err(msg("direct secrets are per client; pass --client <id>"));
    }
    // Either take the value from an existing vault (`--from-client`, how a 1.2.x
    // stand is adopted) or read it once and fan it out. The source is read
    // before the targets are computed so `--from-client` can name a target too.
    let value = match &args.from_client {
        Some(source) => {
            let source_id = ClientId::parse(source.clone()).map_err(|e| msg(e.to_string()))?;
            let stored = read_vault(file, master, &source_id, source)?
                .ok_or_else(|| msg(format!("no vault for `{source}`")))?;
            let map = if args.kind == "direct" {
                stored.0
            } else {
                stored.1
            };
            map.get(&args.name).cloned().ok_or_else(|| {
                msg(format!(
                    "`{source}` has no {} secret `{}`",
                    args.kind, args.name
                ))
            })?
        }
        None => read_secret(&format!("{} value", args.name), args.stdin)?,
    };
    let targets = match &args.client {
        Some(id) => vec![id.clone()],
        None => {
            let mut targets = vec![TEMPLATE_ID.to_string()];
            targets.extend(file.clients.keys().cloned());
            targets
        }
    };
    for name in &targets {
        let client_id = ClientId::parse(name.clone()).map_err(|e| msg(e.to_string()))?;
        let existing = read_vault(file, master, &client_id, name)?.unwrap_or_default();
        let (mut direct, mut proxy, generation) = existing;
        if args.kind == "direct" {
            direct.insert(args.name.clone(), value.clone());
        } else {
            proxy.insert(args.name.clone(), value.clone());
        }
        write_vault(
            file,
            master,
            &client_id,
            name,
            direct,
            proxy,
            generation + 1,
        )?;
    }
    println!(
        "Secret `{}` written to {} vault(s).",
        args.name,
        targets.len()
    );
    println!("The server reloads the config within a few seconds.");
    Ok(0)
}

fn secret_ls(file: &ServerFile, master: &[u8; 32], args: SecretLsArgs) -> Result<i32> {
    let mut rows: Vec<(String, String, String)> = Vec::new();
    let targets: Vec<String> = match &args.client {
        Some(id) => vec![id.clone()],
        None => {
            let mut targets = Vec::new();
            if file
                .server
                .state_dir
                .join("vaults")
                .join(format!("{TEMPLATE_ID}.vault"))
                .is_file()
            {
                targets.push(TEMPLATE_ID.to_string());
            }
            targets.extend(file.clients.keys().cloned());
            targets
        }
    };
    for name in targets {
        let client_id = ClientId::parse(name.clone()).map_err(|e| msg(e.to_string()))?;
        if let Some((direct, proxy, _)) = read_vault(file, master, &client_id, &name)? {
            for key in direct.keys() {
                rows.push((key.clone(), name.clone(), "direct".to_string()));
            }
            for key in proxy.keys() {
                rows.push((key.clone(), name.clone(), "proxy".to_string()));
            }
        }
    }
    if args.json {
        util::json(&rows.iter().map(|(key, vault, kind)| serde_json::json!({"name": key, "vault": vault, "kind": kind})).collect::<Vec<_>>())?;
    } else {
        for (key, vault, kind) in rows {
            println!("{key:<32} {kind:<8} {vault}");
        }
    }
    Ok(0)
}

fn secret_rm(file: &ServerFile, master: &[u8; 32], args: SecretRmArgs) -> Result<i32> {
    util::confirm_or_yes(&format!("Remove secret `{}`?", args.name), args.yes)?;
    let targets = match &args.client {
        Some(id) => vec![id.clone()],
        None => {
            let mut targets = vec![TEMPLATE_ID.to_string()];
            targets.extend(file.clients.keys().cloned());
            targets
        }
    };
    for name in targets {
        let client_id = ClientId::parse(name.clone()).map_err(|e| msg(e.to_string()))?;
        if let Some((mut direct, mut proxy, generation)) =
            read_vault(file, master, &client_id, &name)?
        {
            let removed = direct.remove(&args.name).is_some() | proxy.remove(&args.name).is_some();
            if removed {
                write_vault(
                    file,
                    master,
                    &client_id,
                    &name,
                    direct,
                    proxy,
                    generation + 1,
                )?;
            }
        }
    }
    println!("Removed `{}`.", args.name);
    Ok(0)
}

// ---------------------------------------------------------------------------
// TLS
// ---------------------------------------------------------------------------

fn tls_command(explicit: Option<PathBuf>, args: TlsArgs) -> Result<i32> {
    let config_path = server_config_path(explicit.as_deref());
    let mut file = ServerFile::load(&config_path)?;
    match args.command {
        TlsCommand::Show => {
            let cert = file
                .tls
                .cert
                .clone()
                .unwrap_or_else(|| file.server.state_dir.join("tls/cert.pem"));
            println!("certificate: {}", cert.display());
            println!("pin:         {}", file.tls.pin.clone().unwrap_or_default());
            println!(
                "expires:     {}",
                cert_expiry(&cert).unwrap_or_else(|| "unknown".to_string())
            );
            Ok(0)
        }
        TlsCommand::Renew(args) => tls_renew(&config_path, &mut file, args),
    }
}

fn tls_renew(config_path: &Path, file: &mut ServerFile, args: TlsRenewArgs) -> Result<i32> {
    util::confirm_or_yes(
        "Renew the certificate? The server must be restarted afterwards.",
        args.yes,
    )?;
    let host = host_from_url(&file.server.url)?;
    let key_path = file
        .tls
        .key
        .clone()
        .unwrap_or_else(|| file.server.state_dir.join("tls/key.pem"));
    let cert_path = file
        .tls
        .cert
        .clone()
        .unwrap_or_else(|| file.server.state_dir.join("tls/cert.pem"));
    let key = if args.new_key {
        None
    } else {
        Some(key_from_pem(&std::fs::read_to_string(&key_path)?)?)
    };
    let days = args.days.unwrap_or(file.tls.days);
    let material = generate_cert(&host, days, key.as_ref())?;
    write_secret(&cert_path, material.cert_pem.as_bytes())?;
    write_secret(&key_path, material.key_pem.as_bytes())?;
    let changed = file.tls.pin.as_deref() != Some(material.pin.as_str());
    file.tls.pin = Some(material.pin.clone());
    file.tls.days = days;
    file.save(config_path)?;
    regenerate(Some(config_path), file)?;
    println!("Certificate renewed through {} days.", days);
    println!("  pin: {}", material.pin);
    println!("  restart: systemctl restart hcl   (or stop/start `hcl server serve`)");
    if changed {
        println!(
            "  the pin changed: each client must run `hcl trust --pin {} --ca <cert.pem>`",
            material.pin
        );
    }
    Ok(0)
}

// ---------------------------------------------------------------------------
// Doctor and config
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct Check {
    name: String,
    ok: bool,
    detail: String,
}

fn doctor(explicit: Option<PathBuf>, args: ServerDoctorArgs) -> Result<i32> {
    let config_path = server_config_path(explicit.as_deref());
    let mut checks = Vec::new();
    let file = match ServerFile::load(&config_path) {
        Ok(file) => {
            checks.push(Check {
                name: "config".into(),
                ok: true,
                detail: config_path.display().to_string(),
            });
            file
        }
        Err(err) => {
            checks.push(Check {
                name: "config".into(),
                ok: false,
                detail: err.to_string(),
            });
            return finish_doctor(checks, args.json);
        }
    };
    let master = match read_master_key(&config_path) {
        Ok(key) => {
            checks.push(Check {
                name: "master key".into(),
                ok: true,
                detail: master_key_path(&config_path).display().to_string(),
            });
            key
        }
        Err(err) => {
            checks.push(Check {
                name: "master key".into(),
                ok: false,
                detail: err.to_string(),
            });
            return finish_doctor(checks, args.json);
        }
    };
    match file.to_internal().map_err(msg) {
        Ok(internal) => match internal.validate(&master) {
            Ok(()) => checks.push(Check {
                name: "config + vaults".into(),
                ok: true,
                detail: format!("{} client(s)", internal.clients.len()),
            }),
            Err(err) => checks.push(Check {
                name: "config + vaults".into(),
                ok: false,
                detail: err.to_string(),
            }),
        },
        Err(err) => checks.push(Check {
            name: "config + vaults".into(),
            ok: false,
            detail: err.to_string(),
        }),
    }
    let cert_path = file
        .tls
        .cert
        .clone()
        .unwrap_or_else(|| file.server.state_dir.join("tls/cert.pem"));
    let key_path = file
        .tls
        .key
        .clone()
        .unwrap_or_else(|| file.server.state_dir.join("tls/key.pem"));
    let pin = std::fs::read_to_string(&key_path)
        .ok()
        .and_then(|pem| key_from_pem(&pem).ok())
        .map(|key| pin_from_public_key(&key.public_key_der()));
    checks.push(Check {
        name: "certificate".into(),
        ok: cert_path.is_file() && key_path.is_file(),
        detail: cert_expiry(&cert_path).unwrap_or_else(|| cert_path.display().to_string()),
    });
    checks.push(Check {
        name: "tls pin".into(),
        ok: pin.as_deref() == file.tls.pin.as_deref(),
        detail: pin.unwrap_or_else(|| "cannot read key".into()),
    });
    finish_doctor(checks, args.json)
}

fn finish_doctor(checks: Vec<Check>, json: bool) -> Result<i32> {
    if json {
        util::json(&checks)?;
    } else {
        for check in &checks {
            println!(
                "[{}] {:<16} {}",
                if check.ok { "ok" } else { "!!" },
                check.name,
                check.detail
            );
        }
    }
    Ok(if checks.iter().all(|c| c.ok) { 0 } else { 1 })
}

fn config_command(explicit: Option<PathBuf>, args: ConfigArgs) -> Result<i32> {
    let config_path = server_config_path(explicit.as_deref());
    let file = ServerFile::load(&config_path)?;
    match args.command {
        ConfigCommand::Show => {
            println!("config:   {}", config_path.display());
            println!("url:      {}", file.server.url);
            println!("listen:   {}", file.server.listen);
            println!("state:    {}", file.server.state_dir.display());
            println!("pin:      {}", file.tls.pin.clone().unwrap_or_default());
            println!(
                "providers: {}",
                file.providers
                    .keys()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            println!("clients:  {}", file.clients.len());
            for (id, client) in &file.clients {
                println!(
                    "  {id:<28} {} {}",
                    client.label,
                    if client.enabled { "" } else { "(disabled)" }
                );
            }
            Ok(0)
        }
        ConfigCommand::Validate => {
            let master = read_master_key(&config_path)?;
            let internal = file.to_internal().map_err(msg)?;
            internal.validate(&master).map_err(|e| msg(e.to_string()))?;
            println!("config ok: {} client(s)", internal.clients.len());
            Ok(0)
        }
    }
}
