//! Client-side commands: join, status, token, broker, trust.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use base64::Engine;
use clap::Args;
use hcl_config::v2::{decode_join, ClientFile};
use serde::Serialize;

use crate::util::{
    self, client_config_path, find_bin, msg, write_secret, write_yaml_secret, Result,
};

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
    pub url: String,
    #[arg(long)]
    pub pin: Option<String>,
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
    let payload = decode_join(uri.trim()).map_err(msg)?;

    let ca_path = config_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("ca.pem");
    let ca = base64::engine::general_purpose::STANDARD
        .decode(payload.ca.as_bytes())
        .map_err(|e| msg(format!("join URI certificate: {e}")))?;
    write_secret(&ca_path, &ca)?;

    let file = ClientFile {
        server: payload.u,
        token: payload.t,
        pin: Some(payload.p),
        client_id: Some(payload.id.clone()),
        provider: None,
    };
    file.save(&config_path)?;
    let internal = file.to_internal(Some(ca_path.clone())).map_err(msg)?;
    let yaml_path = client_yaml_path(&config_path);
    write_yaml_secret(&yaml_path, &internal)?;

    if args.start {
        start_broker(&yaml_path)?;
    }

    if args.json {
        util::json(&serde_json::json!({
            "client_id": payload.id,
            "server": file.server,
            "config": config_path.display().to_string(),
            "broker_started": args.start,
        }))?;
    } else {
        println!("Joined as `{}`.", payload.id);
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

pub fn login(_explicit: Option<PathBuf>, args: LoginArgs) -> Result<i32> {
    let _ = args;
    Err(msg(
        "device login is not available in this build: ask the server admin for a join URI (`hcl server client add <label>`)",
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
    find_bin("HCL_VAULT_CLIENT_BIN", "vault-client")
}

fn base_args(yaml: &Path, provider: &str) -> Vec<String> {
    vec![
        "--config".to_string(),
        yaml.to_string_lossy().to_string(),
        "--route".to_string(),
        provider.to_string(),
    ]
}

pub fn status(explicit: Option<PathBuf>, args: ClientArgs) -> Result<i32> {
    let (_config, file, _ca, yaml) = load_client(explicit)?;
    let provider = provider(&file, args.provider.as_deref());
    let bin = client_bin()?;
    let output = Command::new(&bin)
        .args(base_args(&yaml, &provider))
        .arg("--token")
        .output()?;
    let expires_in = if output.status.success() {
        serde_json::from_slice::<serde_json::Value>(&output.stdout)
            .ok()
            .and_then(|value| value.get("expires_in").and_then(|v| v.as_u64()))
    } else {
        None
    };
    if args.json {
        util::json(&serde_json::json!({
            "client_id": file.client_id,
            "server": file.server,
            "provider": provider,
            "lease": if output.status.success() { "active" } else { "unavailable" },
            "expires_in": expires_in,
            "detail": String::from_utf8_lossy(&output.stderr).trim(),
        }))?;
    } else if output.status.success() {
        println!(
            "lease:    active ({} route `{}`)",
            format_ttl(expires_in),
            provider
        );
        println!("server:   {}", file.server);
        println!("client:   {}", file.client_id.clone().unwrap_or_default());
    } else {
        println!("lease:    unavailable");
        println!("{:}", String::from_utf8_lossy(&output.stderr).trim());
    }
    Ok(output.status.code().unwrap_or(1))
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
    let (_config, file, _ca, yaml) = load_client(explicit)?;
    let provider = provider(&file, args.provider.as_deref());
    let bin = client_bin()?;
    util::run_inherit(
        &bin,
        &base_args(&yaml, &provider)
            .into_iter()
            .chain(["--token".to_string()])
            .collect::<Vec<_>>(),
        &[],
    )
}

pub fn secrets(explicit: Option<PathBuf>) -> Result<i32> {
    let (_config, _file, _ca, yaml) = load_client(explicit)?;
    let bin = client_bin()?;
    util::run_inherit(
        &bin,
        &[
            "--config".into(),
            yaml.to_string_lossy().to_string(),
            "--secrets".into(),
        ],
        &[],
    )
}

pub fn renew(explicit: Option<PathBuf>) -> Result<i32> {
    let (_config, _file, _ca, yaml) = load_client(explicit)?;
    let bin = client_bin()?;
    util::run_inherit(
        &bin,
        &[
            "--config".into(),
            yaml.to_string_lossy().to_string(),
            "--renew".into(),
        ],
        &[],
    )
}

pub fn activity(explicit: Option<PathBuf>) -> Result<i32> {
    let (_config, _file, _ca, yaml) = load_client(explicit)?;
    let bin = client_bin()?;
    util::run_inherit(
        &bin,
        &[
            "--config".into(),
            yaml.to_string_lossy().to_string(),
            "--activity".into(),
        ],
        &[],
    )
}

pub fn broker(explicit: Option<PathBuf>, args: BrokerArgs) -> Result<i32> {
    let (_config, _file, _ca, yaml) = load_client(explicit.clone())?;
    if args.uninstall {
        return uninstall_broker();
    }
    if args.install {
        return install_broker(&yaml);
    }
    let bin = client_bin()?;
    util::run_inherit(
        &bin,
        &[
            "--config".into(),
            yaml.to_string_lossy().to_string(),
            "--broker".into(),
        ],
        &[],
    )
}

fn start_broker(yaml: &Path) -> Result<()> {
    let bin = client_bin()?;
    Command::new(bin)
        .args([
            "--config".to_string(),
            yaml.to_string_lossy().to_string(),
            "--broker".to_string(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    println!("Broker started (pid is detached).");
    Ok(())
}

#[cfg(windows)]
fn install_broker(yaml: &Path) -> Result<i32> {
    let config = yaml.with_file_name("client.toml");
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
fn install_broker(yaml: &Path) -> Result<i32> {
    let bin = client_bin()?;
    let unit_dir = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .unwrap_or_else(|| PathBuf::from("."))
        .join("systemd")
        .join("user");
    std::fs::create_dir_all(&unit_dir)?;
    let unit = format!(
        "[Unit]\nDescription=Hermes Crypto Lock broker\n\n[Service]\nExecStart={} --config {} --broker\nRestart=on-failure\nRestartSec=3\n\n[Install]\nWantedBy=default.target\n",
        bin.display(),
        yaml.display()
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
    checks.push(match find_bin("HCL_VAULT_CLIENT_BIN", "vault-client") {
        Ok(path) => Check {
            name: "vault-client".into(),
            ok: true,
            detail: path.display().to_string(),
        },
        Err(err) => Check {
            name: "vault-client".into(),
            ok: false,
            detail: err.to_string(),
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

// Silence unused import on platforms where a helper is not used.
