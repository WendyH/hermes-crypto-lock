//! Client-side commands: join, status, token, broker, trust.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use base64::Engine;
use clap::Args;
use hcl_config::v2::{decode_enroll, decode_join, ClientFile, EnrollPayload};
use hcl_config::{ClientTlsConfig, SpkiPin};
use serde::Serialize;

use crate::util::{self, client_config_path, msg, write_secret, write_yaml_secret, Result};
use vault_client::cli::Mode;

#[derive(Args, Debug)]
pub struct JoinArgs {
    /// `hcl://join/...` URI; omit to read it from stdin.
    pub uri: Option<String>,
    #[arg(long)]
    pub force: bool,
    /// Start the broker after joining.
    #[arg(long)]
    pub start: bool,
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct ClientArgs {
    #[arg(long)]
    pub json: bool,
    #[arg(long)]
    pub provider: Option<String>,
}

#[derive(Args, Debug)]
pub struct TokenArgs {
    #[arg(long)]
    pub provider: Option<String>,
}

#[derive(Args, Debug)]
pub struct WriteHermesConfigArgs {
    /// Target Hermes `config.yaml` (default: `$HERMES_HOME/config.yaml`, else
    /// `~/.hermes/config.yaml`, else `%LOCALAPPDATA%\hermes\config.yaml`).
    #[arg(long, value_name = "PATH")]
    pub hermes_config: Option<PathBuf>,
    /// Show the diff and write nothing.
    #[arg(long)]
    pub dry_run: bool,
    /// Also pin `agent.reasoning_overrides` from the catalog defaults. Off by
    /// default: a per-model override shadows Hermes' global `/reasoning`.
    #[arg(long)]
    pub pin_thinking: bool,
}

#[derive(Args, Debug)]
pub struct BrokerArgs {
    #[arg(long)]
    pub install: bool,
    #[arg(long)]
    pub uninstall: bool,
    #[arg(long)]
    pub foreground: bool,
}

#[derive(Args, Debug)]
pub struct TrustArgs {
    #[arg(long)]
    pub pin: String,
    /// New server certificate (PEM).
    #[arg(long)]
    pub ca: Option<PathBuf>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct LoginArgs {
    /// Public server URL, e.g. https://147.45.216.66:9443.
    pub url: String,
    #[arg(long)]
    pub pin: Option<String>,
    /// Client id reserved by the admin with `client add --pending`.
    #[arg(long)]
    pub client: String,
    /// PEM certificate of the server (needed for a self-signed alpha server).
    #[arg(long)]
    pub ca: Option<PathBuf>,
    #[arg(long)]
    pub force: bool,
    /// Start the broker after login.
    #[arg(long)]
    pub start: bool,
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct DoctorArgs {
    #[arg(long)]
    pub json: bool,
}

pub fn join(explicit: Option<PathBuf>, args: JoinArgs) -> Result<i32> {
    let config_path = client_config_path(explicit.as_deref());
    if config_path.exists() && !args.force {
        return Err(msg(format!(
            "{} already exists; pass --force to re-join",
            config_path.display()
        )));
    }
    let uri = match args.uri {
        Some(uri) if uri != "-" => uri,
        _ => {
            let mut line = String::new();
            std::io::stdin().read_line(&mut line)?;
            line.trim().to_string()
        }
    };
    let uri = uri.trim().to_string();
    let ca_path = config_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("ca.pem");

    let (server, token, pin, client_id) = if uri.starts_with("hcl://enroll/") {
        let payload = decode_enroll(&uri).map_err(msg)?;
        write_ca(&payload.ca, &ca_path)?;
        let token = redeem_enrollment(&payload, &ca_path)?;
        (payload.u, token, payload.p, payload.id)
    } else {
        let payload = decode_join(&uri).map_err(msg)?;
        write_ca(&payload.ca, &ca_path)?;
        (payload.u, payload.t, payload.p, payload.id)
    };

    let file = ClientFile {
        server,
        token,
        pin: Some(pin),
        client_id: Some(client_id.clone()),
        provider: None,
    };
    file.save(&config_path)?;
    let internal = file.to_internal(Some(ca_path.clone())).map_err(msg)?;
    let yaml_path = client_yaml_path(&config_path);
    write_yaml_secret(&yaml_path, &internal)?;

    if args.start {
        start_broker(&config_path)?;
    }

    if args.json {
        util::json(&serde_json::json!({
            "client_id": client_id,
            "server": file.server,
            "config": config_path.display().to_string(),
            "broker_started": args.start,
        }))?;
    } else {
        println!("Joined as `{client_id}`.");
        println!("  server: {} (pinned)", file.server);
        println!("  config: {}", config_path.display());
        println!("  ca:     {}", ca_path.display());
        println!();
        println!("Next:");
        println!("  hcl status");
        println!("  hcl broker --install    # start at logon / login");
        println!("  hcl token               # Hermes key_cmd");
    }
    Ok(0)
}

fn write_ca(ca_b64: &str, path: &Path) -> Result<()> {
    let ca = base64::engine::general_purpose::STANDARD
        .decode(ca_b64.as_bytes())
        .map_err(|e| msg(format!("enrollment certificate: {e}")))?;
    write_secret(path, &ca)
}

/// Exchanges the one-time secret for the client token. TLS is pinned exactly
/// like the normal API client: a wrong server or a MITM cannot answer.
fn redeem_enrollment(payload: &EnrollPayload, ca_path: &Path) -> Result<String> {
    let tls = ClientTlsConfig {
        verify_platform_roots: false,
        pin_sha256: vec![SpkiPin::parse(&payload.p).map_err(msg)?],
        ca_file: Some(ca_path.to_path_buf()),
    };
    let tls = vault_client::tls::build(&tls).map_err(|e| msg(e.to_string()))?;
    let url = format!("{}/v2/enroll/join", payload.u.trim_end_matches('/'));
    let secret = payload.s.clone();
    let expected_id = payload.id.clone();
    runtime()?.block_on(async move {
        let client = reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|e| msg(format!("cannot build the HTTP client: {e}")))?;
        let response = client
            .post(&url)
            .json(&serde_json::json!({ "secret": secret }))
            .send()
            .await
            .map_err(|e| msg(format!("cannot reach the server: {e}")))?;
        let status = response.status();
        let body: serde_json::Value = response
            .json()
            .await
            .map_err(|e| msg(format!("invalid server response: {e}")))?;
        if !status.is_success() {
            let code = body
                .pointer("/error/code")
                .and_then(|value| value.as_str())
                .unwrap_or("enrollment_failed");
            let message = body
                .pointer("/error/message")
                .and_then(|value| value.as_str())
                .unwrap_or("no detail");
            return Err(msg(format!("enrollment failed ({code}): {message}")));
        }
        let token = body
            .get("token")
            .and_then(|value| value.as_str())
            .ok_or_else(|| msg("server response has no token"))?;
        let client_id = body
            .get("client_id")
            .and_then(|value| value.as_str())
            .unwrap_or_default();
        if client_id != expected_id {
            return Err(msg("server returned a different client id"));
        }
        Ok(token.to_string())
    })
}

pub fn login(explicit: Option<PathBuf>, args: LoginArgs) -> Result<i32> {
    let config_path = client_config_path(explicit.as_deref());
    if config_path.exists() && !args.force {
        return Err(msg(format!(
            "{} already exists; pass --force to replace it",
            config_path.display()
        )));
    }
    let pin_text = args
        .pin
        .clone()
        .ok_or_else(|| msg("--pin is required; ask the server admin for the SPKI pin"))?;
    let pin = SpkiPin::parse(&pin_text).map_err(msg)?;
    let ca_path = config_path.with_file_name("ca.pem");
    if let Some(parent) = config_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| msg(format!("cannot create {}: {e}", parent.display())))?;
    }
    if let Some(source) = args.ca.as_ref() {
        if source != &ca_path {
            std::fs::copy(source, &ca_path)
                .map_err(|e| msg(format!("cannot copy {}: {e}", source.display())))?;
        }
    }
    if !ca_path.is_file() {
        return Err(msg(
            "the server certificate is required for a self-signed server; pass --ca <cert.pem>",
        ));
    }
    let server = args.url.trim_end_matches('/').to_string();
    let hostname = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "device".to_string());
    let client_id = args.client.clone();

    let token = runtime()?.block_on(async {
        let tls = ClientTlsConfig {
            verify_platform_roots: false,
            pin_sha256: vec![pin],
            ca_file: Some(ca_path.clone()),
        };
        let tls = vault_client::tls::build(&tls).map_err(|e| msg(e.to_string()))?;
        let client = reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .timeout(Duration::from_secs(20))
            .build()
            .map_err(|e| msg(format!("cannot build the HTTP client: {e}")))?;

        let response = client
            .post(format!("{server}/v2/enroll/start"))
            .json(&serde_json::json!({
                "client_id": client_id,
                "hostname": hostname,
                "platform": std::env::consts::OS,
            }))
            .send()
            .await
            .map_err(|e| msg(format!("cannot reach the server: {e}")))?;
        let status = response.status();
        let body: serde_json::Value = response
            .json()
            .await
            .map_err(|e| msg(format!("invalid server response: {e}")))?;
        if !status.is_success() {
            return Err(server_error(status, &body));
        }
        let enrollment_id = body
            .get("enrollment_id")
            .and_then(|value| value.as_str())
            .ok_or_else(|| msg("server response has no enrollment_id"))?
            .to_string();
        let poll_after = body
            .get("poll_after_ms")
            .and_then(|value| value.as_u64())
            .unwrap_or(2000);
        println!("Запрос отправлен. Одобрите вход в Telegram…");
        let deadline = std::time::Instant::now() + Duration::from_secs(600);
        loop {
            if std::time::Instant::now() > deadline {
                return Err(msg("device login expired before approval"));
            }
            tokio::time::sleep(Duration::from_millis(poll_after)).await;
            let response = client
                .get(format!("{server}/v2/enroll/{enrollment_id}"))
                .send()
                .await
                .map_err(|e| msg(format!("cannot reach the server: {e}")))?;
            let status = response.status();
            let body: serde_json::Value = response
                .json()
                .await
                .map_err(|e| msg(format!("invalid server response: {e}")))?;
            match body.get("status").and_then(|value| value.as_str()) {
                Some("pending") => continue,
                Some("approved") => {
                    return body
                        .get("token")
                        .and_then(|value| value.as_str())
                        .map(str::to_string)
                        .ok_or_else(|| msg("server approved the login but sent no token"));
                }
                _ => return Err(server_error(status, &body)),
            }
        }
    })?;

    let file = ClientFile {
        server: server.clone(),
        token,
        pin: Some(pin_text),
        client_id: Some(client_id.clone()),
        provider: None,
    };
    file.save(&config_path)?;
    let internal = file.to_internal(Some(ca_path.clone())).map_err(msg)?;
    write_yaml_secret(&client_yaml_path(&config_path), &internal)?;
    if args.start {
        start_broker(&config_path)?;
    }
    if args.json {
        util::json(&serde_json::json!({
            "client_id": client_id,
            "server": server,
            "config": config_path.display().to_string(),
            "broker_started": args.start,
        }))?;
    } else {
        println!("Вход выполнен: `{client_id}`.");
        println!("  server: {server} (pinned)");
        println!("  config: {}", config_path.display());
        println!();
        println!("Next:");
        println!("  hcl status");
        println!("  hcl broker --install");
    }
    Ok(0)
}

fn server_error(status: reqwest::StatusCode, body: &serde_json::Value) -> crate::util::Error {
    let code = body
        .pointer("/error/code")
        .and_then(|value| value.as_str())
        .unwrap_or("login_failed");
    let message = body
        .pointer("/error/message")
        .and_then(|value| value.as_str())
        .unwrap_or("no detail");
    msg(format!(
        "login failed ({} {code}): {message}",
        status.as_u16()
    ))
}

fn client_yaml_path(config: &Path) -> PathBuf {
    config.with_file_name("client.yaml")
}

fn load_client(explicit: Option<PathBuf>) -> Result<(PathBuf, ClientFile, PathBuf, PathBuf)> {
    let config_path = client_config_path(explicit.as_deref());
    let file = ClientFile::load(&config_path)?;
    let ca_path = config_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("ca.pem");
    let yaml_path = client_yaml_path(&config_path);
    Ok((config_path, file, ca_path, yaml_path))
}

fn provider(file: &ClientFile, explicit: Option<&str>) -> String {
    explicit
        .map(str::to_string)
        .or_else(|| file.provider.clone())
        .unwrap_or_else(|| "opencode".to_string())
}

fn client_bin() -> Result<PathBuf> {
    std::env::current_exe().map_err(|e| msg(format!("cannot locate hcl: {e}")))
}

fn runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| msg(format!("cannot start the async runtime: {e}")))
}

fn run_mode(config: &hcl_config::ClientConfig, mode: Mode) -> Result<i32> {
    match runtime()?.block_on(vault_client::run::run(config, mode)) {
        Ok(()) => Ok(0),
        Err(err) => {
            eprintln!("{err}");
            Ok(i32::from(err.exit_code().code()))
        }
    }
}

fn client_config(
    explicit: Option<PathBuf>,
) -> Result<(PathBuf, ClientFile, hcl_config::ClientConfig)> {
    let (config_path, file, ca_path, _yaml) = load_client(explicit)?;
    let internal = file.to_internal(Some(ca_path)).map_err(msg)?;
    Ok((config_path, file, internal))
}

pub fn status(explicit: Option<PathBuf>, args: ClientArgs) -> Result<i32> {
    let (_config_path, file, config) = client_config(explicit)?;
    let provider = provider(&file, args.provider.as_deref());
    let (active, expires_in, detail, code) =
        match runtime()?.block_on(vault_client::run::token_response(&config, &provider)) {
            Ok(response) => (true, Some(response.expires_in), String::new(), 0),
            Err(err) => (
                false,
                None,
                err.to_string(),
                i32::from(err.exit_code().code()),
            ),
        };
    if args.json {
        util::json(&serde_json::json!({
            "client_id": file.client_id,
            "server": file.server,
            "provider": provider,
            "lease": if active { "active" } else { "unavailable" },
            "expires_in": expires_in,
            "detail": detail,
        }))?;
    } else if active {
        println!(
            "lease:    active ({} route `{}`)",
            format_ttl(expires_in),
            provider
        );
        println!("server:   {}", file.server);
        println!("client:   {}", file.client_id.clone().unwrap_or_default());
    } else {
        println!("lease:    unavailable");
        println!("{detail}");
    }
    Ok(code)
}

fn format_ttl(seconds: Option<u64>) -> String {
    match seconds {
        Some(seconds) if seconds >= 3600 => {
            format!("{}h {}m", seconds / 3600, (seconds % 3600) / 60)
        }
        Some(seconds) if seconds >= 60 => format!("{}m {}s", seconds / 60, seconds % 60),
        Some(seconds) => format!("{seconds}s"),
        None => "unknown".to_string(),
    }
}

pub fn token(explicit: Option<PathBuf>, args: TokenArgs) -> Result<i32> {
    let (_config_path, file, config) = client_config(explicit)?;
    let provider = provider(&file, args.provider.as_deref());
    run_mode(&config, Mode::Token { route: provider })
}

/// `hcl write-hermes-config`: fetch the catalog over the broker's local IPC and
/// project it into Hermes' `config.yaml`.
///
/// The catalog comes from the broker (which holds the lease), never from a
/// fresh network login: this must work on a host that is already approved and
/// must not trigger a new Telegram approval. `key_cmd` is written with the
/// `hcl` binary and this client's `client.toml`, and every provider gets
/// `ssl_ca_cert` from the client's `ca.pem`, so Hermes trusts the self-signed
/// server without `ssl_verify: false`.
pub fn write_hermes_config(explicit: Option<PathBuf>, args: WriteHermesConfigArgs) -> Result<i32> {
    let (config_path, _file, config) = client_config(explicit)?;
    let response = runtime()?
        .block_on(vault_client::run::catalog_response(&config))
        .map_err(|err| msg(err.to_string()))?;
    let ca_path = config_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("ca.pem");

    let target = args
        .hermes_config
        .clone()
        .unwrap_or_else(default_hermes_config);
    let ca_file = ca_path.is_file().then(|| absolute(&ca_path)).flatten();
    let options = crate::hermes_config::Options {
        target,
        vault_config: absolute(&config_path).unwrap_or_else(|| config_path.clone()),
        binary: std::env::current_exe()
            .map(|path| path.display().to_string())
            .unwrap_or_else(|_| "hcl".to_string()),
        ca_file,
        pin_thinking: args.pin_thinking,
        dry_run: args.dry_run,
    };
    let plan = crate::hermes_config::apply(&response.catalog, &options)
        .map_err(|err| msg(err.to_string()))?;
    let summary = plan.to_json(&options);
    util::json(&summary)?;
    if !plan.diff.is_empty() {
        eprintln!();
        eprintln!("{}", plan.diff);
    }
    let target = options.target.display();
    if args.dry_run {
        eprintln!(
            "Dry run: `{target}` not changed. {}",
            if plan.changed {
                "The diff above is what would be written."
            } else {
                "The file already matches the catalog."
            }
        );
    } else if plan.changed {
        eprintln!(
            "Wrote the catalog to `{target}`: providers {}. Pick a model with `hermes model` or /model.",
            plan.providers.join(", ")
        );
    } else {
        eprintln!("`{target}` already matches the catalog; nothing changed.");
    }
    if let Some(reason) = &plan.skipped_default {
        eprintln!(
            "The catalog's default model was not applied: {reason}. Providers and models were written; the choice stays yours."
        );
    }
    Ok(0)
}

/// `$HERMES_HOME/config.yaml`, else `~/.hermes/config.yaml`, else
/// `%LOCALAPPDATA%\hermes\config.yaml` on Windows.
///
/// `%LOCALAPPDATA%\hermes` (lowercase) is the Hermes default on Windows and what
/// the installers use; `%LOCALAPPDATA%\Hermes` does not exist. The documented
/// order is kept, with one concession to real installs: when `~/.hermes` has no
/// config but `%LOCALAPPDATA%\hermes` does, the latter wins — otherwise a bare
/// `hcl write-hermes-config` on Windows would create an unused `~/.hermes`.
pub fn default_hermes_config() -> PathBuf {
    resolve_hermes_config(
        std::env::var_os("HERMES_HOME"),
        dirs::home_dir(),
        local_app_data(),
    )
}

fn local_app_data() -> Option<PathBuf> {
    if cfg!(windows) {
        std::env::var_os("LOCALAPPDATA")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    } else {
        None
    }
}

fn resolve_hermes_config(
    hermes_home: Option<std::ffi::OsString>,
    home: Option<PathBuf>,
    local_app_data: Option<PathBuf>,
) -> PathBuf {
    if let Some(home) = hermes_home.filter(|value| !value.is_empty()) {
        return PathBuf::from(home).join("config.yaml");
    }
    if let Some(home) = &home {
        let candidate = home.join(".hermes").join("config.yaml");
        if candidate.is_file() {
            return candidate;
        }
    }
    if let Some(local) = &local_app_data {
        let candidate = local.join("hermes").join("config.yaml");
        if candidate.is_file() {
            return candidate;
        }
    }
    home.map(|home| home.join(".hermes").join("config.yaml"))
        .or_else(|| local_app_data.map(|local| local.join("hermes").join("config.yaml")))
        .unwrap_or_else(|| PathBuf::from("config.yaml"))
}

/// `key_cmd` must keep working from any cwd, so the paths it carries are
/// absolute. A relative `client.toml` would resolve against Hermes' cwd.
fn absolute(path: &Path) -> Option<PathBuf> {
    if path.is_absolute() {
        return Some(path.to_path_buf());
    }
    let current = std::env::current_dir().ok()?;
    Some(current.join(path))
}

pub fn secrets(explicit: Option<PathBuf>) -> Result<i32> {
    let (_config_path, _file, config) = client_config(explicit)?;
    run_mode(&config, Mode::Secrets)
}

pub fn renew(explicit: Option<PathBuf>) -> Result<i32> {
    let (_config_path, _file, config) = client_config(explicit)?;
    run_mode(&config, Mode::Renew)
}

pub fn activity(explicit: Option<PathBuf>) -> Result<i32> {
    let (_config_path, _file, config) = client_config(explicit)?;
    run_mode(&config, Mode::Activity)
}

pub fn broker(explicit: Option<PathBuf>, args: BrokerArgs) -> Result<i32> {
    let (config_path, _file, config) = client_config(explicit)?;
    if args.uninstall {
        return uninstall_broker();
    }
    if args.install {
        return install_broker(&config_path);
    }
    run_mode(&config, Mode::Broker)
}

fn start_broker(config: &Path) -> Result<()> {
    let bin = client_bin()?;
    Command::new(bin)
        .args([
            "broker".to_string(),
            "--foreground".to_string(),
            "--config".to_string(),
            config.to_string_lossy().to_string(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    println!("Broker started (pid is detached).");
    Ok(())
}

#[cfg(windows)]
fn install_broker(config: &Path) -> Result<i32> {
    let exe = std::env::current_exe()?;
    let cmd_path = config.with_file_name("broker.cmd");
    let script = format!(
        "@echo off\r\n\"{}\" broker --foreground --config \"{}\"\r\n",
        exe.display(),
        config.display()
    );
    std::fs::write(&cmd_path, script)?;
    let cmd_text = cmd_path.to_string_lossy().to_string();
    let status = Command::new("schtasks")
        .args([
            "/Create",
            "/TN",
            "HCL-Broker",
            "/TR",
            &cmd_text,
            "/SC",
            "ONLOGON",
            "/RL",
            "LIMITED",
            "/F",
        ])
        .status()?;
    if !status.success() {
        return Err(msg("schtasks /Create failed"));
    }
    let _ = Command::new("schtasks")
        .args(["/Run", "/TN", "HCL-Broker"])
        .status()?;
    println!("Scheduled task HCL-Broker installed and started.");
    println!("  {}", cmd_path.display());
    Ok(0)
}

#[cfg(windows)]
fn uninstall_broker() -> Result<i32> {
    let _ = Command::new("schtasks")
        .args(["/End", "/TN", "HCL-Broker"])
        .status();
    let status = Command::new("schtasks")
        .args(["/Delete", "/TN", "HCL-Broker", "/F"])
        .status()?;
    if !status.success() {
        return Err(msg("schtasks /Delete failed"));
    }
    println!("Scheduled task HCL-Broker removed.");
    Ok(0)
}

#[cfg(not(windows))]
fn install_broker(config: &Path) -> Result<i32> {
    let bin = client_bin()?;
    let unit_dir = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .unwrap_or_else(|| PathBuf::from("."))
        .join("systemd")
        .join("user");
    std::fs::create_dir_all(&unit_dir)?;
    let unit = format!(
        "[Unit]\nDescription=Hermes Crypto Lock broker\n\n[Service]\nExecStart={} broker --foreground --config {}\nRestart=on-failure\nRestartSec=3\n\n[Install]\nWantedBy=default.target\n",
        bin.display(),
        config.display()
    );
    let path = unit_dir.join("hcl-broker.service");
    std::fs::write(&path, unit)?;
    let _ = Command::new("systemctl")
        .args(["--user", "daemon-reload"])
        .status()?;
    let status = Command::new("systemctl")
        .args(["--user", "enable", "--now", "hcl-broker"])
        .status()?;
    if !status.success() {
        return Err(msg("systemctl --user enable --now hcl-broker failed"));
    }
    println!("User unit installed: {}", path.display());
    Ok(0)
}

#[cfg(not(windows))]
fn uninstall_broker() -> Result<i32> {
    let _ = Command::new("systemctl")
        .args(["--user", "disable", "--now", "hcl-broker"])
        .status()?;
    println!("User unit disabled.");
    Ok(0)
}

pub fn trust(explicit: Option<PathBuf>, args: TrustArgs) -> Result<i32> {
    let config_path = client_config_path(explicit.as_deref());
    let mut file = ClientFile::load(&config_path)?;
    // Validate the pin shape before touching the file.
    hcl_config::SpkiPin::parse(&args.pin).map_err(msg)?;
    file.pin = Some(args.pin.clone());
    if let Some(ca) = args.ca {
        let bytes = std::fs::read(&ca)?;
        let target = config_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("ca.pem");
        write_secret(&target, &bytes)?;
    }
    file.save(&config_path)?;
    let ca_path = config_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("ca.pem");
    let internal = file.to_internal(Some(ca_path)).map_err(msg)?;
    write_yaml_secret(&client_yaml_path(&config_path), &internal)?;
    if args.json {
        util::json(&serde_json::json!({"pin": args.pin}))?;
    } else {
        println!("Pin updated. Restart the broker to pick up the new trust settings.");
    }
    Ok(0)
}

pub fn logout(explicit: Option<PathBuf>) -> Result<i32> {
    let (config_path, _file, ca_path, yaml_path) = load_client(explicit)?;
    util::confirm_or_yes("Remove the client config and CA?", false)?;
    for path in [&config_path, &ca_path, &yaml_path] {
        match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }
    }
    println!("Logged out.");
    Ok(0)
}

#[derive(Serialize)]
struct Check {
    name: String,
    ok: bool,
    detail: String,
}

pub fn doctor(explicit: Option<PathBuf>, args: DoctorArgs) -> Result<i32> {
    let mut checks = Vec::new();
    let (_config_path, file, ca_path, yaml_path) = match load_client(explicit) {
        Ok(value) => {
            checks.push(Check {
                name: "config".into(),
                ok: true,
                detail: value.0.display().to_string(),
            });
            value
        }
        Err(err) => {
            checks.push(Check {
                name: "config".into(),
                ok: false,
                detail: err.to_string(),
            });
            if args.json {
                util::json(&checks)?;
            } else {
                for check in &checks {
                    println!(
                        "[{}] {:<12} {}",
                        if check.ok { "ok" } else { "!!" },
                        check.name,
                        check.detail
                    );
                }
            }
            return Ok(1);
        }
    };
    checks.push(Check {
        name: "ca".into(),
        ok: ca_path.is_file(),
        detail: ca_path.display().to_string(),
    });
    checks.push(Check {
        name: "broker config".into(),
        ok: yaml_path.is_file(),
        detail: yaml_path.display().to_string(),
    });
    checks.push(match file.pin.clone() {
        Some(pin) => match hcl_config::SpkiPin::parse(&pin) {
            Ok(_) => Check {
                name: "pin".into(),
                ok: true,
                detail: pin,
            },
            Err(err) => Check {
                name: "pin".into(),
                ok: false,
                detail: err,
            },
        },
        None => Check {
            name: "pin".into(),
            ok: false,
            detail: "missing".into(),
        },
    });
    checks.push(match file.to_internal(Some(ca_path.clone())) {
        Ok(_) => Check {
            name: "config valid".into(),
            ok: true,
            detail: "converted".into(),
        },
        Err(err) => Check {
            name: "config valid".into(),
            ok: false,
            detail: err,
        },
    });
    if args.json {
        util::json(&checks)?;
    } else {
        for check in &checks {
            println!(
                "[{}] {:<12} {}",
                if check.ok { "ok" } else { "!!" },
                check.name,
                check.detail
            );
        }
    }
    Ok(if checks.iter().all(|c| c.ok) { 0 } else { 1 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_hermes_config_follows_the_documented_order() {
        // `$HERMES_HOME` wins outright, even when both fallbacks exist.
        assert_eq!(
            resolve_hermes_config(
                Some(std::ffi::OsString::from("/srv/hermes")),
                Some(PathBuf::from("/home/u")),
                Some(PathBuf::from("/local")),
            ),
            PathBuf::from("/srv/hermes/config.yaml")
        );
        // An empty `HERMES_HOME` is the same as unset (`env::var_os` reads it
        // as empty when the shell exported `HERMES_HOME=`).
        assert_eq!(
            resolve_hermes_config(
                Some(std::ffi::OsString::new()),
                Some(PathBuf::from("/home/u")),
                None,
            ),
            PathBuf::from("/home/u/.hermes/config.yaml")
        );
    }

    #[test]
    fn an_existing_hermes_home_beats_a_nonexistent_one() {
        // On Windows `~/.hermes` usually does not exist while
        // `%LOCALAPPDATA%\hermes` does; the default must not point at the
        // former and silently create it.
        let home = tempfile::tempdir().unwrap();
        let local = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(home.path().join(".hermes")).unwrap();
        std::fs::write(home.path().join(".hermes/config.yaml"), "version: 12\n").unwrap();
        std::fs::create_dir_all(local.path().join("hermes")).unwrap();
        std::fs::write(local.path().join("hermes/config.yaml"), "version: 12\n").unwrap();

        // Both exist: the documented order (`~/.hermes`) wins.
        assert_eq!(
            resolve_hermes_config(
                None,
                Some(home.path().to_path_buf()),
                Some(local.path().to_path_buf()),
            ),
            home.path().join(".hermes/config.yaml")
        );

        // Only `%LOCALAPPDATA%\hermes`: that one wins.
        std::fs::remove_dir_all(home.path().join(".hermes")).unwrap();
        assert_eq!(
            resolve_hermes_config(
                None,
                Some(home.path().to_path_buf()),
                Some(local.path().to_path_buf()),
            ),
            local.path().join("hermes/config.yaml")
        );
    }
}

// Silence unused import on platforms where a helper is not used.
