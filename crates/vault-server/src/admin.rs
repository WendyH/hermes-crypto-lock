//! Administrative CLI. Every vault write holds an exclusive lock on the
//! container; the server holds shared locks while reading, so a concurrent
//! write fails with `vault_busy` instead of racing.

use base64::Engine;
use chrono::Utc;
use clap::{Args, Parser, Subcommand};
use fs2::FileExt;
use hcl_config::{resolve_server_config_path, ServerConfig};
use hcl_core::ids::ClientId;
use hcl_core::token::{generate_auth_token, hash_auth_token, TokenHash};
use hcl_core::vault::{
    decrypt_vault, fresh_nonce, fresh_salt, read_header, seal_vault, write_atomic, VaultHeader,
    VaultPlaintext,
};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use tracing::{error, info};

pub const EXIT_OK: i32 = 0;
pub const EXIT_FAILURE: i32 = 1;
pub const EXIT_CONFIG: i32 = 2;

pub const MASTER_KEY_ENV: &str = "HERMES_MASTER_KEY";

#[derive(Parser, Debug)]
#[command(
    name = "hcl-server",
    version,
    about = "Hermes Crypto Lock vault server"
)]
pub struct Cli {
    /// Path to `server.yaml`; defaults to the platform location.
    #[arg(long, global = true, value_name = "PATH")]
    pub config: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Issue a new client auth token (printed once).
    Token(TokenCommand),
    /// Create or update an encrypted vault container.
    Vault(VaultCommand),
    /// Re-encrypt every vault under a new master key.
    Rekey(RekeyArgs),
    /// Validate the config and decrypt every vault.
    Check {
        #[arg(long, value_name = "PATH")]
        config: Option<PathBuf>,
    },
    /// Run the HTTPS service (the default when no subcommand is given).
    Serve,
}

#[derive(Args, Debug)]
pub struct TokenCommand {
    #[command(subcommand)]
    pub command: TokenSubcommand,
}

#[derive(Subcommand, Debug)]
pub enum TokenSubcommand {
    /// Print a new auth_token and its blake3 hash.
    New {
        #[arg(long, value_name = "ID")]
        client: String,
    },
}

#[derive(Args, Debug)]
pub struct VaultCommand {
    #[command(subcommand)]
    pub command: VaultSubcommand,
}

#[derive(Subcommand, Debug)]
pub enum VaultSubcommand {
    /// Create a vault from JSON on stdin.
    Create(VaultStdinArgs),
    /// Replace a vault from JSON on stdin; generation is incremented.
    Update(VaultStdinArgs),
    /// Read one secret interactively, without echo.
    Set(VaultSetArgs),
    /// Print the authenticated 44-byte header without decrypting the body.
    ShowMeta {
        #[arg(long, value_name = "ID")]
        client: String,
    },
}

#[derive(Args, Debug)]
pub struct VaultStdinArgs {
    #[arg(long, value_name = "ID")]
    pub client: String,
    /// Read the vault JSON from stdin (required; file paths are not accepted).
    #[arg(long)]
    pub stdin: bool,
}

#[derive(Args, Debug)]
pub struct VaultSetArgs {
    #[arg(long, value_name = "ID")]
    pub client: String,
    /// Store the value in `proxy_secrets` (never leaves the server).
    #[arg(long, conflicts_with = "direct")]
    pub proxy: bool,
    /// Store the value in `direct_secrets` (delivered to the client).
    #[arg(long)]
    pub direct: bool,
    /// Secret name, for example OPENAI_API_KEY.
    pub key: String,
}

#[derive(Args, Debug)]
pub struct RekeyArgs {
    /// Environment variable holding the old master key.
    #[arg(long, default_value = MASTER_KEY_ENV)]
    pub old_key_env: String,
    /// Environment variable holding the new master key.
    #[arg(long, default_value = MASTER_KEY_ENV)]
    pub new_key_env: String,
    #[arg(long, value_name = "PATH")]
    pub config: Option<PathBuf>,
}

#[derive(Debug, thiserror::Error)]
pub enum AdminError {
    #[error("vault_busy: {0}")]
    VaultBusy(PathBuf),
    #[error("vault not found: {0}")]
    NotFound(PathBuf),
    #[error("vault already exists: {0}")]
    AlreadyExists(PathBuf),
    #[error("vault I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("vault: {0}")]
    Vault(#[from] hcl_core::vault::VaultError),
    #[error("config: {0}")]
    Config(String),
    #[error("input: {0}")]
    Input(String),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VaultInput {
    #[serde(default)]
    client_id: Option<ClientId>,
    #[serde(default)]
    direct_secrets: BTreeMap<String, String>,
    #[serde(default)]
    proxy_secrets: BTreeMap<String, String>,
    #[serde(default, rename = "generation")]
    _generation: Option<u32>,
    #[serde(default)]
    schema_version: Option<u16>,
    #[serde(default, rename = "updated_at")]
    _updated_at: Option<String>,
}

type SecretMaps = (BTreeMap<String, String>, BTreeMap<String, String>);

impl VaultInput {
    fn into_secrets(self, client_id: &ClientId) -> Result<SecretMaps, AdminError> {
        if let Some(input_client) = &self.client_id {
            if input_client != client_id {
                return Err(AdminError::Input(format!(
                    "stdin client_id {input_client} does not match --client {client_id}"
                )));
            }
        }
        if let Some(schema) = self.schema_version {
            if schema != VaultPlaintext::SCHEMA_VERSION {
                return Err(AdminError::Input(format!(
                    "unsupported schema_version {schema}"
                )));
            }
        }
        for key in self.direct_secrets.keys().chain(self.proxy_secrets.keys()) {
            validate_secret_name(key)?;
        }
        Ok((self.direct_secrets, self.proxy_secrets))
    }
}

fn validate_secret_name(key: &str) -> Result<(), AdminError> {
    if key.is_empty() || key.len() > 128 {
        return Err(AdminError::Input(
            "secret name must be 1..=128 characters".to_string(),
        ));
    }
    if key
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '=' || c == ':')
    {
        return Err(AdminError::Input(format!(
            "secret name {key:?} contains an unsupported character"
        )));
    }
    Ok(())
}

pub fn master_key_from_env(var: &str) -> Result<[u8; 32], AdminError> {
    let raw = std::env::var(var)
        .map_err(|_| AdminError::Config(format!("environment variable {var} is not set")))?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(raw.trim())
        .map_err(|err| AdminError::Config(format!("{var} is not valid base64: {err}")))?;
    if bytes.len() != 32 {
        return Err(AdminError::Config(format!(
            "{var} must decode to 32 bytes, got {}",
            bytes.len()
        )));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    Ok(key)
}

fn load_config(explicit: Option<PathBuf>) -> Result<(PathBuf, ServerConfig), AdminError> {
    let path =
        resolve_server_config_path(explicit).map_err(|err| AdminError::Config(err.to_string()))?;
    let config = ServerConfig::load(&path).map_err(|err| AdminError::Config(err.to_string()))?;
    Ok((path, config))
}

fn profile(config: &ServerConfig, client: &str) -> Result<(ClientId, PathBuf), AdminError> {
    let client_id = ClientId::parse(client).map_err(|err| AdminError::Input(err.to_string()))?;
    let profile = config
        .clients
        .iter()
        .find(|profile| profile.client_id == client_id)
        .ok_or_else(|| AdminError::Config(format!("client {client_id} is not in the config")))?;
    Ok((client_id, profile.vault_file_path.clone()))
}

struct LockedVault {
    file: File,
}

impl LockedVault {
    fn open_existing(path: &Path) -> Result<Self, AdminError> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|err| match err.kind() {
                std::io::ErrorKind::NotFound => AdminError::NotFound(path.to_path_buf()),
                _ => err.into(),
            })?;
        match FileExt::try_lock_exclusive(&file) {
            Ok(()) => Ok(Self { file }),
            Err(err) if is_lock_conflict(&err) => Err(AdminError::VaultBusy(path.to_path_buf())),
            Err(err) => Err(err.into()),
        }
    }

    fn create_new(path: &Path) -> Result<Self, AdminError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|err| match err.kind() {
                std::io::ErrorKind::AlreadyExists => AdminError::AlreadyExists(path.to_path_buf()),
                _ => err.into(),
            })?;
        match FileExt::try_lock_exclusive(&file) {
            Ok(()) => Ok(Self { file }),
            Err(err) if is_lock_conflict(&err) => Err(AdminError::VaultBusy(path.to_path_buf())),
            Err(err) => Err(err.into()),
        }
    }

    fn read_all(&mut self) -> Result<Vec<u8>, AdminError> {
        let mut bytes = Vec::new();
        self.file.read_to_end(&mut bytes)?;
        Ok(bytes)
    }
}

impl Drop for LockedVault {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.file);
    }
}

fn is_lock_conflict(err: &std::io::Error) -> bool {
    if err.kind() == std::io::ErrorKind::WouldBlock {
        return true;
    }
    #[cfg(windows)]
    {
        // ERROR_LOCK_VIOLATION
        if err.raw_os_error() == Some(33) {
            return true;
        }
    }
    false
}

fn mutate_vault<F>(
    path: &Path,
    master_key: &[u8; 32],
    client_id: &ClientId,
    create: bool,
    mutate: F,
) -> Result<VaultHeader, AdminError>
where
    F: FnOnce(&mut VaultPlaintext) -> Result<(), AdminError>,
{
    let mut locked = if create {
        LockedVault::create_new(path)?
    } else {
        LockedVault::open_existing(path)?
    };
    let bytes = locked.read_all()?;
    let (mut plaintext, generation) = if create {
        if !bytes.is_empty() {
            return Err(AdminError::Input(
                "new vault file is unexpectedly non-empty".to_string(),
            ));
        }
        (
            VaultPlaintext {
                client_id: client_id.clone(),
                direct_secrets: BTreeMap::new(),
                generation: 1,
                proxy_secrets: BTreeMap::new(),
                schema_version: VaultPlaintext::SCHEMA_VERSION,
                updated_at: Utc::now(),
            },
            1,
        )
    } else {
        let (header, body) = decrypt_vault(master_key, client_id, &bytes)?;
        (
            body,
            header
                .generation
                .checked_add(1)
                .ok_or_else(|| AdminError::Input("vault generation overflow".to_string()))?,
        )
    };
    mutate(&mut plaintext)?;
    plaintext.client_id = client_id.clone();
    plaintext.schema_version = VaultPlaintext::SCHEMA_VERSION;
    plaintext.generation = generation;
    plaintext.updated_at = Utc::now();
    let updated_at = plaintext.updated_at;
    let sealed = seal_vault(
        master_key,
        client_id,
        std::mem::take(&mut plaintext.direct_secrets),
        std::mem::take(&mut plaintext.proxy_secrets),
        generation,
        fresh_salt(),
        fresh_nonce(),
        updated_at,
    )?;
    write_atomic(path, &sealed)?;
    let header = read_header(path)?;
    Ok(header)
}

fn read_stdin_json() -> Result<VaultInput, AdminError> {
    let mut raw = String::new();
    std::io::stdin()
        .read_to_string(&mut raw)
        .map_err(|err| AdminError::Input(format!("cannot read stdin: {err}")))?;
    if raw.trim().is_empty() {
        return Err(AdminError::Input("stdin is empty".to_string()));
    }
    serde_json::from_str(&raw).map_err(|err| AdminError::Input(format!("invalid JSON: {err}")))
}

fn cmd_token_new(client: &str) -> Result<(), AdminError> {
    let client_id = ClientId::parse(client).map_err(|err| AdminError::Input(err.to_string()))?;
    let token = generate_auth_token();
    let hash = TokenHash::from_bytes(hash_auth_token(&token));
    // The token is shown exactly once, on stdout, so it can be piped into the
    // client's secret store; its hash goes to stderr for `server.yaml`.
    println!("{token}");
    eprintln!("{}", hash.format());
    eprintln!("# client_id: {client_id}");
    Ok(())
}

fn cmd_vault_create_or_update(
    explicit_config: &Option<PathBuf>,
    client: &str,
    create: bool,
    from_stdin: bool,
) -> Result<(), AdminError> {
    if !from_stdin {
        return Err(AdminError::Input(
            "--stdin is required; this command never accepts a path to plaintext".to_string(),
        ));
    }
    let (_, config) = load_config(explicit_config.clone())?;
    let (client_id, path) = profile(&config, client)?;
    let master_key = master_key_from_env(MASTER_KEY_ENV)?;
    let input = read_stdin_json()?;
    let (direct, proxy) = input.into_secrets(&client_id)?;
    let header = mutate_vault(&path, &master_key, &client_id, create, |plaintext| {
        plaintext.direct_secrets = direct;
        plaintext.proxy_secrets = proxy;
        Ok(())
    })?;
    println!(
        "{}",
        serde_json::json!({
            "client_id": client_id,
            "path": path,
            "generation": header.generation,
            "direct_count": header.direct_count,
            "proxy_count": header.proxy_count,
        })
    );
    Ok(())
}

fn cmd_vault_set(explicit_config: &Option<PathBuf>, args: &VaultSetArgs) -> Result<(), AdminError> {
    if args.proxy == args.direct {
        return Err(AdminError::Input(
            "choose exactly one of --proxy or --direct".to_string(),
        ));
    }
    validate_secret_name(&args.key)?;
    let (_, config) = load_config(explicit_config.clone())?;
    let (client_id, path) = profile(&config, &args.client)?;
    let master_key = master_key_from_env(MASTER_KEY_ENV)?;
    let value = rpassword::prompt_password(format!("{} for {}: ", args.key, client_id))
        .map_err(|err| AdminError::Input(format!("cannot read the secret: {err}")))?;
    let header = mutate_vault(&path, &master_key, &client_id, false, |plaintext| {
        if args.proxy {
            plaintext.proxy_secrets.insert(args.key.clone(), value);
        } else {
            plaintext.direct_secrets.insert(args.key.clone(), value);
        }
        Ok(())
    })?;
    println!(
        "{}",
        serde_json::json!({
            "client_id": client_id,
            "generation": header.generation,
            "direct_count": header.direct_count,
            "proxy_count": header.proxy_count,
        })
    );
    Ok(())
}

fn cmd_vault_show_meta(explicit_config: &Option<PathBuf>, client: &str) -> Result<(), AdminError> {
    let (_, config) = load_config(explicit_config.clone())?;
    let (client_id, path) = profile(&config, client)?;
    let header = read_header(&path)?;
    println!(
        "{}",
        serde_json::json!({
            "client_id": client_id,
            "format_version": header.format_version,
            "generation": header.generation,
            "direct_count": header.direct_count,
            "proxy_count": header.proxy_count,
        })
    );
    Ok(())
}

fn cmd_rekey(explicit_config: &Option<PathBuf>, args: &RekeyArgs) -> Result<(), AdminError> {
    let (_, config) = load_config(explicit_config.clone().or_else(|| args.config.clone()))?;
    if args.old_key_env == args.new_key_env {
        return Err(AdminError::Config(
            "old and new key environment variables must differ".to_string(),
        ));
    }
    let old_key = master_key_from_env(&args.old_key_env)?;
    let new_key = master_key_from_env(&args.new_key_env)?;
    if old_key == new_key {
        return Err(AdminError::Config(
            "old and new master keys are identical".to_string(),
        ));
    }

    // Phase 1: lock every container before rewriting any of them. A busy file
    // aborts the whole operation, so a running server never sees a mixed set.
    let mut locked = Vec::with_capacity(config.clients.len());
    for profile in &config.clients {
        let entry = LockedVault::open_existing(&profile.vault_file_path)?;
        locked.push((profile, entry));
    }

    // Phase 2: verify all of them against the old key first.
    let mut plaintexts = Vec::with_capacity(locked.len());
    for (profile, mut entry) in locked {
        let bytes = entry.read_all()?;
        let (_, body) = decrypt_vault(&old_key, &profile.client_id, &bytes)?;
        plaintexts.push((profile, body));
    }

    // Phase 3: write every container under the new key.
    let mut rewritten = 0u32;
    for (profile, mut body) in plaintexts {
        let generation = body.generation.checked_add(1).ok_or_else(|| {
            AdminError::Input(format!("vault {} generation overflow", profile.client_id))
        })?;
        body.generation = generation;
        body.updated_at = Utc::now();
        let updated_at = body.updated_at;
        let sealed = seal_vault(
            &new_key,
            &profile.client_id,
            std::mem::take(&mut body.direct_secrets),
            std::mem::take(&mut body.proxy_secrets),
            generation,
            fresh_salt(),
            fresh_nonce(),
            updated_at,
        )?;
        if let Err(err) = write_atomic(&profile.vault_file_path, &sealed) {
            error!(client_id = %profile.client_id, ?err, "rekey write failed");
            return Err(AdminError::Vault(err));
        }
        rewritten += 1;
    }
    info!(rewritten, "rekey complete");
    println!(
        "{}",
        serde_json::json!({ "rewritten": rewritten, "skipped": 0 })
    );
    Ok(())
}

fn cmd_check(explicit_config: Option<PathBuf>) -> Result<(), AdminError> {
    let (path, config) = load_config(explicit_config)?;
    let master_key = master_key_from_env(MASTER_KEY_ENV)?;
    config
        .validate(&master_key)
        .map_err(|err| AdminError::Config(format!("{}: {err}", path.display())))?;
    println!(
        "{}",
        serde_json::json!({ "config": path, "clients": config.clients.len(), "status": "ok" })
    );
    Ok(())
}

fn report(err: &AdminError) -> i32 {
    match err {
        AdminError::Config(_) | AdminError::Input(_) => {
            eprintln!("{err}");
            EXIT_CONFIG
        }
        AdminError::VaultBusy(_) => {
            eprintln!("vault_busy: another process holds the vault lock");
            EXIT_FAILURE
        }
        _ => {
            eprintln!("{err}");
            EXIT_FAILURE
        }
    }
}

/// Runs an administrative command and returns the process exit code.
pub fn run(cli: Cli) -> i32 {
    let Some(command) = cli.command else {
        return EXIT_CONFIG;
    };
    let result = match command {
        Command::Token(args) => match args.command {
            TokenSubcommand::New { client } => cmd_token_new(&client),
        },
        Command::Vault(args) => match args.command {
            VaultSubcommand::Create(args) => {
                cmd_vault_create_or_update(&cli.config, &args.client, true, args.stdin)
            }
            VaultSubcommand::Update(args) => {
                cmd_vault_create_or_update(&cli.config, &args.client, false, args.stdin)
            }
            VaultSubcommand::Set(args) => cmd_vault_set(&cli.config, &args),
            VaultSubcommand::ShowMeta { client } => cmd_vault_show_meta(&cli.config, &client),
        },
        Command::Rekey(args) => cmd_rekey(&cli.config, &args),
        Command::Check { config } => cmd_check(config.or(cli.config.clone())),
        Command::Serve => unreachable!("serve is dispatched in main"),
    };
    match result {
        Ok(()) => EXIT_OK,
        Err(err) => report(&err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hcl_core::vault::decrypt_vault;

    fn client() -> ClientId {
        ClientId::parse("tenant-a").unwrap()
    }

    #[test]
    fn create_then_update_bumps_generation_and_keeps_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.hcl");
        let master = [7u8; 32];
        let client_id = client();

        let header = mutate_vault(&path, &master, &client_id, true, |plaintext| {
            plaintext
                .direct_secrets
                .insert("LOCAL_TOKEN".into(), "local".into());
            Ok(())
        })
        .unwrap();
        assert_eq!(header.generation, 1);
        assert_eq!(header.direct_count, 1);
        assert_eq!(header.proxy_count, 0);

        let header = mutate_vault(&path, &master, &client_id, false, |plaintext| {
            plaintext
                .proxy_secrets
                .insert("OPENAI_API_KEY".into(), "sk-test".into());
            Ok(())
        })
        .unwrap();
        assert_eq!(header.generation, 2);
        assert_eq!(header.direct_count, 1);
        assert_eq!(header.proxy_count, 1);

        let bytes = std::fs::read(&path).unwrap();
        let (_, plaintext) = decrypt_vault(&master, &client_id, &bytes).unwrap();
        assert_eq!(
            plaintext
                .direct_secrets
                .get("LOCAL_TOKEN")
                .map(String::as_str),
            Some("local")
        );
        assert_eq!(
            plaintext
                .proxy_secrets
                .get("OPENAI_API_KEY")
                .map(String::as_str),
            Some("sk-test")
        );
    }

    #[test]
    fn a_locked_vault_is_reported_as_busy() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.hcl");
        let master = [9u8; 32];
        let client_id = client();
        mutate_vault(&path, &master, &client_id, true, |_| Ok(())).unwrap();

        let holder = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        FileExt::lock_exclusive(&holder).unwrap();
        let err = mutate_vault(&path, &master, &client_id, false, |_| Ok(())).unwrap_err();
        assert!(matches!(err, AdminError::VaultBusy(_)), "{err}");
        drop(holder);

        mutate_vault(&path, &master, &client_id, false, |_| Ok(())).unwrap();
    }

    #[test]
    fn create_never_overwrites_an_existing_vault() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.hcl");
        let master = [1u8; 32];
        let client_id = client();
        mutate_vault(&path, &master, &client_id, true, |_| Ok(())).unwrap();
        let err = mutate_vault(&path, &master, &client_id, true, |_| Ok(())).unwrap_err();
        assert!(matches!(err, AdminError::AlreadyExists(_)), "{err}");
    }

    #[test]
    fn client_mismatch_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.hcl");
        let master = [1u8; 32];
        let client_id = client();
        mutate_vault(&path, &master, &client_id, true, |_| Ok(())).unwrap();
        let other = ClientId::parse("tenant-b").unwrap();
        assert!(mutate_vault(&path, &master, &other, false, |_| Ok(())).is_err());
    }
}
