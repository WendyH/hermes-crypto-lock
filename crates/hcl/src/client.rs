//! Client-side commands: join, status, token, broker, trust.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use base64::Engine;
use clap::Args;
use hcl_config::v2::{decode_enroll, decode_join, ClientFile, EnrollPayload};
use hcl_config::{ClientTlsConfig, SpkiPin};
use serde::Serialize;
use zeroize::Zeroize;

use crate::discovery;
use crate::util::{self, client_config_path, msg, write_secret, write_yaml_secret, Result};
use vault_client::cli::Mode;
use vault_client::{ipc, output};

#[derive(Args, Debug)]
pub struct InstallArgs {
    /// One-time `hcl://join/...` code printed by `server client add`.
    #[arg(long, value_name = "URI")]
    pub join: Option<String>,
    /// Device login instead of a join code: the server URL.
    #[arg(long, value_name = "URL")]
    pub server: Option<String>,
    /// SPKI pin, required with --server.
    #[arg(long)]
    pub pin: Option<String>,
    /// Client id reserved by the admin, required with --server.
    #[arg(long = "client-id")]
    pub client_id: Option<String>,
    /// Server certificate (PEM) for the device-login path.
    #[arg(long, value_name = "FILE")]
    pub ca: Option<PathBuf>,
    /// Replace an existing client.toml.
    #[arg(long)]
    pub force: bool,
    /// Use an existing client.toml as-is (no join). The installers pass this
    /// when the config is already present and `--force` was not given.
    #[arg(long)]
    pub skip_join: bool,
    /// Do not register broker autostart.
    #[arg(long)]
    pub no_broker: bool,
    /// Do not write the HCL providers into Hermes' config.yaml.
    #[arg(long)]
    pub skip_hermes: bool,
    /// Seconds to wait for the Telegram approval before writing the providers.
    #[arg(long, default_value_t = 300)]
    pub wait: u64,
    /// Hermes home (default: $HERMES_HOME, else ~/.hermes).
    #[arg(long, value_name = "DIR")]
    pub hermes_home: Option<PathBuf>,
    /// Install the binary where the docs and the autostart expect it
    /// (`%LOCALAPPDATA%\HCL\bin\hcl.exe`, `~/.local/bin/hcl`), copy the running
    /// exe there, put it on PATH, and use that copy from then on.
    ///
    /// Without this the operator has to place the exe by hand, and a misplaced
    /// copy is how a host ends up with `key_cmd` pointing at a path that no
    /// longer exists — Hermes then reports `key_cmd exited 1` while the command
    /// works when typed, which is a miserable thing to debug.
    #[arg(long)]
    pub install_self: bool,
    /// Do not touch PATH when --install-self is given.
    #[arg(long)]
    pub no_path: bool,
    #[arg(long)]
    pub json: bool,
}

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
    /// Bring a dead broker up before asking for a token, then mint.
    ///
    /// This is the replacement for the `hcl-token.cmd` wrapper: one signed
    /// binary, one budget, the real exit code, and a `last_error.json` the
    /// plugin can show instead of Hermes' generic `key_cmd exited N`.
    #[arg(long)]
    pub ensure: bool,
    /// Seconds `--ensure` may spend starting the broker.
    #[arg(long, value_name = "SECONDS", default_value_t = 10)]
    pub wait: u64,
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
    /// Wait this long for an active lease before giving up. The installer runs
    /// this right after `broker --install`, when the human has just been asked
    /// to approve in Telegram: without it the write fails with "lease is
    /// expired or revoked" seconds before the approval lands.
    #[arg(long, value_name = "SECONDS", default_value_t = 0)]
    pub wait: u64,
}

#[derive(Args, Debug)]
pub struct BrokerArgs {
    #[arg(long)]
    pub install: bool,
    #[arg(long)]
    pub uninstall: bool,
    #[arg(long)]
    pub foreground: bool,
    /// Report whether the broker is running, without starting anything.
    #[arg(long)]
    pub status: bool,
    /// Start the broker if it is not running, then report.
    #[arg(long)]
    pub ensure: bool,
    /// Seconds `--ensure` may spend starting the broker.
    #[arg(long, value_name = "SECONDS", default_value_t = 10)]
    pub wait: u64,
    /// Start even from an elevated shell. The resulting pipe is usually
    /// unreadable by the ordinary Hermes process, so this is for diagnostics.
    #[arg(long)]
    pub allow_elevated: bool,
    #[arg(long)]
    pub json: bool,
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
    /// Public server URL, e.g. https://hcl.example.com:9443.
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
    /// Apply safe repairs: start a dead broker, restore per-user autostart.
    #[arg(long)]
    pub fix: bool,
}

/// `hcl install`: the whole client onboarding in one command.
///
/// The shipped shell/PowerShell installers and the CLI drifted apart twice (a
/// stale `--token --route` key_cmd and a missing provider step), so the steps
/// that matter live here, where the compiler and the tests see them. The
/// download of the binary stays in the scripts: they run before `hcl` exists.
///
/// Order is load-bearing: `broker --install` starts the broker, which asks for
/// the Telegram approval, and only then can `write-hermes-config` read the
/// catalog. `--wait` covers the human's delay.
///
/// Copy the running binary to the location the docs and autostart use, put it
/// on PATH, and make every later step refer to that copy.
///
/// Returns the installed path. Re-running is safe: an identical copy is left
/// alone (a Windows host cannot overwrite a running exe, and there is no point
/// in trying).
fn install_self(no_path: bool) -> Result<PathBuf> {
    let current = std::env::current_exe().map_err(|e| msg(format!("cannot locate hcl: {e}")))?;
    // `HCL_INSTALL_BIN` overrides the destination. The installers use it so the
    // -Dest/--prefix flag they already document keeps working, and the tests use
    // it to install into a temp directory instead of the operator's real one.
    let target = match std::env::var_os("HCL_INSTALL_BIN") {
        Some(path) => PathBuf::from(path),
        None => default_bin_path()?,
    };
    if let Some(dir) = target.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let same = target.is_file()
        && std::fs::metadata(&target).map(|m| m.len()).ok()
            == std::fs::metadata(&current).map(|m| m.len()).ok();
    if current != target && !same {
        if let Err(err) = std::fs::copy(&current, &target) {
            // Windows refuses to overwrite a running exe, and the broker is
            // normally running from exactly this path. Renaming a running image
            // *is* allowed, so move it aside and copy into the free name — this
            // is what makes an in-place upgrade work without stopping the
            // broker (and therefore without dropping a live lease).
            let aside = target.with_extension("exe.old");
            let moved = std::fs::rename(&target, &aside).is_ok();
            if moved {
                if let Err(second) = std::fs::copy(&current, &target) {
                    let _ = std::fs::rename(&aside, &target);
                    return Err(msg(format!(
                        "cannot install the binary at {}: {second}",
                        target.display()
                    )));
                }
                println!(
                    "The previous binary was still in use; it is now {} — a running broker keeps the old one until it restarts.",
                    aside.display()
                );
            } else {
                return Err(msg(format!(
                    "cannot install the binary at {}: {err}\n  a broker is running from it and it could not be moved aside",
                    target.display()
                )));
            }
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755));
    }
    if !no_path {
        add_to_path(target.parent().unwrap_or_else(|| Path::new(".")))?;
    }
    let _ = BIN_PATH.set(target.clone());
    println!("Installed {}", target.display());
    Ok(target)
}

#[cfg(windows)]
fn default_bin_path() -> Result<PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .ok_or_else(|| msg("LOCALAPPDATA is not set"))?;
    Ok(base.join("HCL").join("bin").join("hcl.exe"))
}

#[cfg(not(windows))]
fn default_bin_path() -> Result<PathBuf> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| msg("HOME is not set"))?;
    Ok(home.join(".local").join("bin").join("hcl"))
}

/// Put the install directory on the user PATH, without elevation.
///
/// Windows: the *user* PATH (`HKCU\Environment`), never the machine one.
/// Unix: a marker block in `~/.profile`, which login shells read.
#[cfg(windows)]
fn add_to_path(dir: &Path) -> Result<()> {
    let dir = dir.to_string_lossy().to_string();
    let script = format!(
        "$d = '{}'; \
         $p = [Environment]::GetEnvironmentVariable('Path','User'); \
         if ([string]::IsNullOrEmpty($p)) {{ $p = '' }}; \
         $parts = $p -split ';' | Where-Object {{ $_ -ne '' }}; \
         if ($parts -notcontains $d) {{ \
             $new = (@($parts) + $d) -join ';'; \
             [Environment]::SetEnvironmentVariable('Path', $new, 'User'); \
             'added' \
         }} else {{ 'present' }}",
        dir.replace('\'', "''")
    );
    let out = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output();
    match out {
        Ok(out) if out.status.success() => {
            println!(
                "PATH (user): {}",
                String::from_utf8_lossy(&out.stdout).trim()
            );
            Ok(())
        }
        Ok(out) => Err(msg(format!(
            "could not update the user PATH: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))),
        Err(err) => Err(msg(format!("could not run powershell: {err}"))),
    }
}

#[cfg(not(windows))]
fn add_to_path(dir: &Path) -> Result<()> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| msg("HOME is not set"))?;
    let profile = home.join(".profile");
    let dir_text = dir.to_string_lossy().to_string();
    let marker = "# added by `hcl install --install-self`";
    let existing = std::fs::read_to_string(&profile).unwrap_or_default();
    if existing.contains(&dir_text) {
        println!("PATH: {dir_text} is already in ~/.profile");
        return Ok(());
    }
    let mut text = existing;
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(&format!(
        "\n{marker}\ncase \":$PATH:\" in\n  *\":{dir_text}:\"*) ;;\n  *) export PATH=\"{dir_text}:$PATH\" ;;\nesac\n"
    ));
    std::fs::write(&profile, text)?;
    println!("PATH: added {dir_text} to ~/.profile (open a new shell)");
    Ok(())
}

/// The `socket` of an existing `client.toml`, so re-joining preserves it.
/// Missing file, unparsable file or no field: `None`, i.e. the default.
fn existing_socket(path: &Path) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    let file: ClientFile = toml::from_str(&text).ok()?;
    file.socket
}

/// Keep the startup-credential list across `join`/`login`: it is local policy,
/// not something the server sends, so rewriting the config must not drop it.
fn existing_platform_secrets(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| toml::from_str::<ClientFile>(&text).ok())
        .map(|file| file.platform_secrets)
        .unwrap_or_default()
}

pub fn install(explicit: Option<PathBuf>, args: InstallArgs) -> Result<i32> {
    // First, because every later step records a path: autostart and Hermes'
    // `key_cmd` must point at the installed copy, not at wherever the operator
    // happened to run this from.
    if args.install_self {
        step("installing the binary");
        install_self(args.no_path)?;
    }
    step("checking the client config");
    // Respect the global `--config`, like every other client command: the
    // installers pass it explicitly and a hard-coded default silently looked at
    // a different profile during verification.
    let config_path = client_config_path(explicit.as_deref());
    let already = config_path.exists();

    if args.skip_join {
        if !already {
            return Err(msg(format!(
                "--skip-join needs an existing {}",
                config_path.display()
            )));
        }
        step("keeping the existing client.toml (--skip-join)");
    } else if let Some(uri) = args.join.clone() {
        // An explicit `--join` is an instruction, not a hint: the code carries
        // the token that was just rotated, and silently keeping the old file is
        // how a machine ends up with a config whose token the server has
        // already replaced ("authentication rejected: invalid credentials").
        if already && !args.force {
            step(&format!(
                "replacing {} with the enrollment code (pass --skip-join to keep it)",
                config_path.display()
            ));
        }
        step("joining with the enrollment code");
        join(
            explicit.clone(),
            JoinArgs {
                uri: Some(uri),
                force: true,
                start: false,
                json: false,
            },
        )?;
    } else if already && !args.force {
        step(&format!(
            "{} already exists; keeping it",
            config_path.display()
        ));
    } else if let Some(server) = args.server.clone() {
        let pin = args
            .pin
            .clone()
            .ok_or_else(|| msg("--pin is required with --server"))?;
        let client = args
            .client_id
            .clone()
            .ok_or_else(|| msg("--client-id is required with --server"))?;
        step(&format!("asking Telegram to approve {client}"));
        login(
            explicit.clone(),
            LoginArgs {
                url: server,
                pin: Some(pin),
                client,
                ca: args.ca.clone(),
                force: args.force,
                start: false,
                json: false,
            },
        )?;
    } else if already {
        step("no join code given; using the existing client.toml");
    } else {
        return Err(msg(
            "pass --join <hcl://join/...>, or --server with --pin and --client-id",
        ));
    }

    if !args.no_broker {
        step("registering broker autostart");
        broker(
            None,
            BrokerArgs {
                install: true,
                uninstall: false,
                foreground: false,
                status: false,
                ensure: false,
                wait: 10,
                allow_elevated: false,
                json: false,
            },
        )?;
    }

    if !args.skip_hermes {
        let home = args
            .hermes_home
            .clone()
            .or_else(|| std::env::var_os("HERMES_HOME").map(PathBuf::from))
            .unwrap_or_else(|| {
                default_hermes_config()
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| PathBuf::from("."))
            });
        let target = home.join("config.yaml");

        // Install the plugin before the providers: the hook it registers is what
        // lets an expired or revoked lease come back on the next chat message.
        // Without it the broker sits in `unanswered`/`denied` until a human runs
        // `hcl renew` — the failure this step exists to prevent.
        if target.is_file() {
            let socket = client_config(explicit.clone())
                .ok()
                .map(|(_, _, config)| config)
                .and_then(|config| config.broker)
                .map(|broker| broker.socket.to_string_lossy().to_string())
                .unwrap_or_default();
            match crate::plugin::install(&home, &socket) {
                Ok(installed) => {
                    step(&format!(
                        "installed the Hermes plugin into {}",
                        installed.plugin_dir.display()
                    ));
                    if installed.config_changed {
                        step("enabled plugins.hcl and secrets.hcl in the Hermes config");
                    }
                }
                Err(err) => eprintln!(
                    "warning: could not install the Hermes plugin: {err}\n  enable plugins.hcl and secrets.hcl by hand, or re-run as the account that owns {}",
                    home.display()
                ),
            }
        }

        if target.is_file() {
            step(&format!(
                "writing the HCL providers into {}",
                target.display()
            ));
            match write_hermes_config(
                explicit.clone(),
                WriteHermesConfigArgs {
                    hermes_config: Some(target.clone()),
                    dry_run: false,
                    pin_thinking: false,
                    wait: args.wait,
                },
            ) {
                Ok(_) => step("the agent has the HCL providers; restart it to pick them up"),
                Err(err) => eprintln!(
                    "warning: {err}\n  approve the broker in Telegram, then run: hcl write-hermes-config"
                ),
            }
        } else {
            step(&format!(
                "no Hermes config at {}; skipping the provider block",
                target.display()
            ));
        }
    }

    if config_path.exists() {
        step("diagnostics");
        let _ = doctor(
            explicit,
            DoctorArgs {
                json: false,
                fix: false,
            },
        );
    }

    if args.json {
        util::json(&serde_json::json!({
            "config": config_path.display().to_string(),
            "broker": !args.no_broker,
            "hermes": !args.skip_hermes,
        }))?;
    } else {
        println!();
        println!("Done. Next:");
        println!("  hcl status");
        println!("  hcl token");
    }
    Ok(0)
}

fn step(text: &str) {
    println!("==> {text}");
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
        // Keep the broker settings of an existing profile across a re-join: the
        // endpoint (a running broker would be orphaned), and the renewal/log
        // choices the operator made.
        socket: existing_socket(&config_path),
        renew_before_seconds: None,
        auto_renew: None,
        rearm_on_activity: None,
        cache_platform_secrets: None,
        log_level: None,
        log_file: None,
        platform_secrets: existing_platform_secrets(&config_path),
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
        socket: existing_socket(&config_path),
        renew_before_seconds: None,
        auto_renew: None,
        rearm_on_activity: None,
        cache_platform_secrets: None,
        log_level: None,
        log_file: None,
        platform_secrets: existing_platform_secrets(&config_path),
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

/// The route to report when the caller did not name one.
///
/// No guessed default: `opencode` used to be hard-coded here, so `hcl status`
/// on a dead lease named a provider the client might not even carry, and on a
/// live lease it reported "unavailable" for a route that was fine.
fn provider(file: &ClientFile, explicit: Option<&str>) -> String {
    explicit
        .map(str::to_string)
        .or_else(|| file.provider.clone())
        .unwrap_or_else(|| "none".to_string())
}

/// Where the running binary lives, as recorded in autostart entries and in
/// Hermes' `key_cmd`.
///
/// `--install-self` copies the exe to the documented location and records that
/// path here, so the config Hermes gets and the autostart command both point at
/// the copy that will still be there tomorrow — not at the folder the operator
/// happened to run `hcl` from (a download dir, a build tree, a temp folder).
static BIN_PATH: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

fn client_bin() -> Result<PathBuf> {
    if let Some(path) = BIN_PATH.get() {
        return Ok(path.clone());
    }
    std::env::current_exe().map_err(|e| msg(format!("cannot locate hcl: {e}")))
}

fn runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| msg(format!("cannot start the async runtime: {e}")))
}

fn run_mode(config: &hcl_config::ClientConfig, mode: Mode) -> Result<i32> {
    // Initialise logging here: `hcl broker` is the long-lived process that makes
    // every approval decision, and without a subscriber its `warn!`/`info!` lines
    // went nowhere. That is why a lease that stopped renewing left no trace on
    // disk — `vault-client` had a log, `hcl` did not.
    let _log_guard = vault_client::logging::init(&config.log, false);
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
    let (config_path, file, config) = client_config(explicit)?;
    let runtime = runtime()?;
    // The lease is shared by every route, so ask the broker about it rather
    // than probing one guessed provider name: `--provider` narrows this to a
    // single route, otherwise the first route of the lease answers.
    let (provider, active, expires_in, detail, code) = match args.provider.clone() {
        Some(provider) => {
            let (active, expires_in, detail, code) =
                match runtime.block_on(vault_client::run::token_response(&config, &provider)) {
                    Ok(response) => (true, Some(response.expires_in), String::new(), 0),
                    Err(err) => (
                        false,
                        None,
                        err.to_string(),
                        i32::from(err.exit_code().code()),
                    ),
                };
            (provider, active, expires_in, detail, code)
        }
        None => match runtime.block_on(vault_client::run::health_response(&config)) {
            Ok(health) => {
                let ttl = health.lease_expires_at.as_deref().and_then(|deadline| {
                    chrono::DateTime::parse_from_rfc3339(deadline)
                        .ok()
                        .map(|deadline| {
                            let left = deadline.with_timezone(&chrono::Utc) - chrono::Utc::now();
                            left.num_seconds().max(0) as u64
                        })
                });
                let provider = health
                    .routes
                    .first()
                    .cloned()
                    .unwrap_or_else(|| provider(&file, None));
                let detail = if health.ok {
                    String::new()
                } else {
                    health.state.to_string()
                };
                let code = if health.ok { 0 } else { 5 };
                (provider, health.ok, ttl, detail, code)
            }
            Err(err) => (
                provider(&file, None),
                false,
                None,
                err.to_string(),
                i32::from(err.exit_code().code()),
            ),
        },
    };
    if args.json {
        let broker = broker_snapshot(&config_path, &config);
        util::json(&serde_json::json!({
            "client_id": file.client_id,
            "server": file.server,
            "provider": provider,
            "lease": if active { "active" } else { "unavailable" },
            "expires_in": expires_in,
            "detail": detail,
            // Honest broker block: `lease: active` used to be printed while the
            // broker was dead, because only the broker's RAM held the lease.
            "broker": broker,
        }))?;
    } else if active {
        println!(
            "lease:    active ({} route `{}`)",
            format_ttl(expires_in),
            provider
        );
        println!("server:   {}", file.server);
        println!("client:   {}", file.client_id.clone().unwrap_or_default());
        let broker = broker_snapshot(&config_path, &config);
        println!(
            "broker:   {} (pid {})",
            if broker["running"].as_bool().unwrap_or(false) {
                "running"
            } else {
                "not running"
            },
            broker["pid"]
        );
    } else {
        println!("lease:    unavailable");
        if !detail.is_empty() {
            println!("{detail}");
        }
        let broker = broker_snapshot(&config_path, &config);
        println!(
            "broker:   {} (ipc: {})",
            if broker["running"].as_bool().unwrap_or(false) {
                "running"
            } else {
                "not running"
            },
            if broker["reachable"].as_bool().unwrap_or(false) {
                "answering"
            } else {
                "no answer"
            }
        );
        // A hint that actually works: the two ways back are a manual renewal
        // (which waits for the Telegram card) and a new chat message, which the
        // plugin turns into one fresh request.
        println!();
        println!("To get a lease again:");
        println!("  hcl renew                 # asks now and waits for the approval");
        println!("  or send a message in the agent's chat (opens one request)");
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
    let (config_path, file, config) = client_config(explicit)?;
    let provider = provider(&file, args.provider.as_deref());

    let _log_guard = vault_client::logging::init(&config.log, false);

    if args.ensure {
        let budget = Duration::from_secs(args.wait.max(1));
        if let Err(err) = ensure_broker(&config_path, &config, budget) {
            let code = i32::from(err.exit_code().code());
            eprintln!("{err}");
            write_last_error(&config_path, &provider, &err.to_string(), code);
            return Ok(code);
        }
    }

    match runtime()?.block_on(vault_client::run::token_response(&config, &provider)) {
        Ok(mut response) => {
            clear_last_error(&config_path);
            let mut output = ipc::TokenOutput {
                access_token: std::mem::take(&mut response.access_token),
                expires_in: response.expires_in,
            };
            let result = output::emit_serialized(&output);
            output.access_token.zeroize();
            result.map(|()| 0).map_err(|err| msg(err.to_string()))
        }
        Err(err) => {
            let code = i32::from(err.exit_code().code());
            eprintln!("{err}");
            write_last_error(&config_path, &provider, &err.to_string(), code);
            Ok(code)
        }
    }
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
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(args.wait);
    let response = loop {
        match runtime()?.block_on(vault_client::run::catalog_response(&config)) {
            Ok(response) => break response,
            Err(err) => {
                if std::time::Instant::now() >= deadline {
                    return Err(msg(err.to_string()));
                }
                // Waiting for the human: report once, then poll quietly.
                eprintln!("{err}; waiting for the lease to be approved…");
                std::thread::sleep(std::time::Duration::from_secs(3));
            }
        }
    };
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
        binary: client_bin()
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

pub fn platform_secret(explicit: Option<PathBuf>, name: &str) -> Result<i32> {
    let (_config_path, _file, config) = client_config(explicit)?;
    run_mode(
        &config,
        Mode::PlatformSecret {
            name: name.to_string(),
        },
    )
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
    let (config_path, file, config) = client_config(explicit)?;
    if args.uninstall {
        return uninstall_broker();
    }
    if args.install {
        return install_broker(&config_path);
    }
    if args.ensure {
        let budget = Duration::from_secs(args.wait.max(1));
        if let Err(err) = ensure_broker(&config_path, &config, budget) {
            eprintln!("{err}");
            return Ok(i32::from(err.exit_code().code()));
        }
    }
    if args.status || args.ensure {
        return broker_status(&config_path, &config, args.json);
    }
    // An elevated broker creates a pipe the ordinary Hermes process cannot
    // open. That is the `os error 5` class: `hcl token` typed into the same
    // elevated console works, every agent turn fails. Refuse up front.
    if vault_client::proc::is_elevated() && !args.allow_elevated {
        eprintln!(
            "hcl: refusing to start the broker with administrator rights: Hermes runs as the \
             ordinary user and cannot open the pipe (os error 5)."
        );
        eprintln!("hcl: start it from a normal terminal: hcl broker --install");
        return Ok(2);
    }
    let client_id = file.client_id.clone().unwrap_or_default();
    let socket = config
        .broker
        .as_ref()
        .map(|broker| broker.socket.clone())
        .ok_or_else(|| msg("client.toml has no broker socket"))?;
    let bin = client_bin()?;
    drop(file);
    let _log_guard = vault_client::logging::init(&config.log, false);
    // Removes only this process's record; a second broker that failed to bind
    // must not delete the live one's file.
    let _guard = discovery::Guard::install(&config_path);
    let write_discovery = || {
        if let Err(err) = discovery::Discovery::write(&config_path, &socket, &client_id, &bin) {
            eprintln!("hcl: cannot write broker.json: {err}");
        }
    };
    match runtime()?.block_on(vault_client::run::run_broker(&config, write_discovery)) {
        Ok(()) => Ok(0),
        Err(err) => {
            eprintln!("{err}");
            Ok(i32::from(err.exit_code().code()))
        }
    }
}

/// `hcl broker --status`: the discovery file plus a live pipe probe.
fn broker_status(config_path: &Path, config: &hcl_config::ClientConfig, json: bool) -> Result<i32> {
    let snapshot = broker_snapshot(config_path, config);
    let running = snapshot["running"].as_bool().unwrap_or(false);
    let reachable = snapshot["reachable"].as_bool().unwrap_or(false);
    if json {
        util::json(&snapshot)?;
    } else {
        println!(
            "broker:   {} (pid {}, {})",
            if running { "running" } else { "not running" },
            snapshot["pid"],
            snapshot["integrity"].as_str().unwrap_or("unknown")
        );
        println!("pipe:     {}", snapshot["pipe"].as_str().unwrap_or("-"));
        println!("version:  {}", snapshot["version"].as_str().unwrap_or("-"));
        println!(
            "ipc:      {}",
            if reachable {
                "answering"
            } else {
                "no answer (broker dead, wrong pipe, or access denied)"
            }
        );
        if let Some(state) = snapshot["state"].as_str() {
            println!("state:    {state}");
        }
        if !running {
            println!();
            println!("Start it with: hcl broker --install   (or: hcl token --ensure)");
        }
    }
    Ok(if running && reachable { 0 } else { 1 })
}

/// Everything `status` knows about the broker, including whether the pid in
/// the discovery file is still alive.
fn broker_snapshot(config_path: &Path, config: &hcl_config::ClientConfig) -> serde_json::Value {
    let (record, alive) = match discovery::live(config_path) {
        Ok(Some((record, alive))) => (Some(record), alive),
        Ok(None) => (None, false),
        Err(_) => (None, false),
    };
    let health = runtime().ok().and_then(|runtime| {
        runtime
            .block_on(vault_client::run::health_probe(
                config,
                Duration::from_millis(700),
            ))
            .ok()
    });
    // A broker built before `broker.json` existed still answers on its pipe.
    // "running" must not be false just because there is no discovery record:
    // a live IPC answer is the strongest evidence there is.
    let reachable = health.is_some();
    serde_json::json!({
        "running": alive || reachable,
        "reachable": reachable,
        "stale": record.is_some() && !alive && !reachable,
        "pid": record.as_ref().map(|r| r.pid).unwrap_or(0),
        "pipe": record
            .as_ref()
            .map(|r| r.pipe.clone())
            .or_else(|| config.broker.as_ref().map(|b| b.socket.display().to_string()))
            .unwrap_or_default(),
        "version": record.as_ref().map(|r| r.version.clone()).unwrap_or_default(),
        "integrity": record.as_ref().map(|r| r.integrity.clone()).unwrap_or_default(),
        "started_at": record.as_ref().map(|r| r.started_at.clone()).unwrap_or_default(),
        "state": health.as_ref().map(|h| h.state.clone()),
        "lease_expires_at": health.as_ref().and_then(|h| h.lease_expires_at.clone()),
        "routes": health.as_ref().map(|h| h.routes.clone()).unwrap_or_default(),
        "revoked": health.as_ref().map(|h| h.revoked).unwrap_or(false),
    })
}

/// Make sure a broker answers on this profile's pipe, starting one if needed.
///
/// Budget discipline matters: this runs from `key_cmd`, whose caller waits
/// 15 s. A dead pipe is detected in well under a second, the broker gets
/// `budget`, and a pending approval is reported immediately instead of being
/// waited out.
fn ensure_broker(
    config_path: &Path,
    config: &hcl_config::ClientConfig,
    budget: Duration,
) -> std::result::Result<(), vault_client::api::ClientError> {
    use vault_client::api::ClientError;

    let probe = |probe_budget: Duration| -> bool {
        runtime()
            .ok()
            .and_then(|runtime| {
                runtime
                    .block_on(vault_client::run::health_probe(config, probe_budget))
                    .ok()
            })
            .is_some()
    };

    if probe(Duration::from_millis(600)) {
        return Ok(());
    }

    // A live pid that does not answer is a hung broker, not a missing one.
    // Starting a second one would only lose the bind race and burn the whole
    // budget; say what to do instead.
    if let Ok(Some((record, true))) = discovery::live(config_path) {
        return Err(ClientError::BrokerUnavailable(format!(
            "broker pid {} is alive but does not answer on {}; stop it by pid and retry \
             (`hcl doctor` shows the state)",
            record.pid, record.pipe
        )));
    }

    // A killed broker leaves its record behind. Remove it so `status` does not
    // keep reporting a dead pid as running.
    if let Ok(Some((_record, false))) = discovery::live(config_path) {
        let _ = std::fs::remove_file(discovery::path_for(config_path));
    }

    let child = spawn_broker(config_path).map_err(|err| {
        ClientError::BrokerUnavailable(format!(
            "cannot start the broker from {}: {err}",
            config_path.display()
        ))
    })?;

    let started = Instant::now();
    let deadline = started + budget;
    let mut checked_alive = false;
    loop {
        // Any answer — even `ok: false, state: pending` — means the broker is
        // up and the caller should get a real reason, not a timeout.
        if probe(Duration::from_millis(400)) {
            return Ok(());
        }
        // The child dying during startup (bad config, pipe already taken,
        // quarantined image) is known within a second; do not wait out the
        // budget for it.
        if !checked_alive && started.elapsed() >= Duration::from_millis(1200) {
            checked_alive = true;
            if !vault_client::proc::process_alive(child) {
                return Err(ClientError::BrokerUnavailable(
                    "broker exited during startup; run `hcl doctor` for the reason".into(),
                ));
            }
        }
        if Instant::now() >= deadline {
            return Err(ClientError::BrokerUnavailable(format!(
                "broker did not answer within {} s after start; run `hcl doctor` \
                 (another broker on the pipe, or a blocked image)",
                budget.as_secs()
            )));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn spawn_broker(config_path: &Path) -> Result<u32> {
    let bin = client_bin()?;
    let args = vec![
        "broker".to_string(),
        "--foreground".to_string(),
        "--config".to_string(),
        config_path.to_string_lossy().to_string(),
    ];
    // `spawn_detached` uses CreateProcessW(bInheritHandles = FALSE) on Windows:
    // a plain `Command::spawn` leaks Hermes' stdout pipe into the broker, and
    // `key_cmd` then waits for EOF until its timeout even though it succeeded.
    Ok(vault_client::proc::spawn_detached(&bin, &args)?)
}

/// Records why the last token attempt failed, next to the config.
///
/// Hermes shows only `key_cmd exited N`; the plugin and `hcl doctor` read this
/// file to say *which* layer broke. It never carries a token or a secret.
fn write_last_error(config_path: &Path, provider: &str, message: &str, code: i32) {
    let body = serde_json::json!({
        "v": 1,
        "at": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        "exit_code": code,
        "provider": provider,
        "message": message,
        "version": env!("CARGO_PKG_VERSION"),
        "binary": std::env::current_exe()
            .map(|path| path.display().to_string())
            .unwrap_or_default(),
    });
    if let Ok(bytes) = serde_json::to_vec_pretty(&body) {
        let _ = std::fs::write(config_path.with_file_name("last_error.json"), bytes);
    }
}

fn clear_last_error(config_path: &Path) {
    let _ = std::fs::remove_file(config_path.with_file_name("last_error.json"));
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
    let exe = client_bin()?;
    // One autostart, under one name: `HCL-Broker`. An older/aliased spelling
    // (`HCL-2.0-Broker`) may exist on an upgraded host, and two entries racing
    // for the same named pipe means the loser exits at logon with "cannot bind
    // broker socket" — an error that only shows up in the broker's own log.
    let run_key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
    for legacy in ["HCL-2.0-Broker", "HCL-Broker"] {
        let _ = Command::new("reg")
            .args(["delete", run_key, "/v", legacy, "/f"])
            .output();
    }
    let cmd_path = config.with_file_name("broker.cmd");
    let script = format!(
        "@echo off\r\n\"{}\" broker --foreground --config \"{}\"\r\n",
        exe.display(),
        config.display()
    );
    std::fs::write(&cmd_path, script)?;
    let cmd_text = cmd_path.to_string_lossy().to_string();

    // A per-user install has no elevation, and `schtasks /Create` needs it:
    // without this fallback `hcl broker --install` failed on every ordinary
    // account and left the host without a broker after the next logon.
    let task = Command::new("schtasks")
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
        .output()
        .ok()
        .filter(|out| out.status.success());
    if task.is_some() {
        let _ = Command::new("schtasks")
            .args(["/Run", "/TN", "HCL-Broker"])
            .status();
        println!("Scheduled task HCL-Broker installed and started.");
        println!("  {}", cmd_path.display());
        return Ok(0);
    }

    // HKCU\...\Run: per-user autostart, no elevation, starts at logon.
    let status = Command::new("reg")
        .args([
            "add",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            "/v",
            "HCL-Broker",
            "/t",
            "REG_SZ",
            "/d",
            &cmd_text,
            "/f",
        ])
        .status()?;
    if !status.success() {
        return Err(msg(
            "could not register autostart: schtasks needs administrator rights and the HKCU Run key could not be written",
        ));
    }
    // Start it now as well, so the first approval can happen during the install
    // instead of after the next logon. Detached: stdout/stderr are discarded.
    let _ = Command::new("cmd")
        .args(["/C", "start", "", "/B", &cmd_text])
        .status();
    println!("Per-user autostart HCL-Broker installed (HKCU Run; starts at logon).");
    println!("  {}", cmd_path.display());
    Ok(0)
}

#[cfg(windows)]
fn uninstall_broker() -> Result<i32> {
    let _ = Command::new("schtasks")
        .args(["/End", "/TN", "HCL-Broker"])
        .status();
    let _ = Command::new("schtasks")
        .args(["/Delete", "/TN", "HCL-Broker", "/F"])
        .status();
    // Both spellings can exist: the task on an elevated install, the Run entry
    // otherwise. Uninstall must clear every name install has ever used, or a
    // leftover entry keeps starting a broker that no longer has a config.
    // Removing a missing value is not an error worth reporting.
    for legacy in ["HCL-Broker", "HCL-2.0-Broker"] {
        let _ = Command::new("reg")
            .args([
                "delete",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "/v",
                legacy,
                "/f",
            ])
            .status();
    }
    println!("Broker autostart removed (scheduled task and HKCU Run entry).");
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
    let (config_path, file, ca_path, yaml_path) = match load_client(explicit) {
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
    let internal = file.to_internal(Some(ca_path.clone()));
    checks.push(match &internal {
        Ok(_) => Check {
            name: "config valid".into(),
            ok: true,
            detail: "converted".into(),
        },
        Err(err) => Check {
            name: "config valid".into(),
            ok: false,
            detail: err.clone(),
        },
    });

    // `--fix` is deliberately limited to safe, reversible actions: it never
    // touches the server, the token or an active lease.
    if args.fix {
        if let Ok(config) = &internal {
            let before = broker_snapshot(&config_path, config);
            if !before["reachable"].as_bool().unwrap_or(false) {
                let _ = ensure_broker(&config_path, config, Duration::from_secs(5));
            }
        }
        if !autostart_installed() {
            let _ = install_broker(&config_path);
        }
    }

    checks.push(Check {
        name: "binary".into(),
        ok: std::env::current_exe()
            .map(|p| p.is_file())
            .unwrap_or(false),
        detail: format!(
            "{} ({})",
            std::env::current_exe()
                .map(|path| path.display().to_string())
                .unwrap_or_else(|_| "unknown".into()),
            env!("CARGO_PKG_VERSION")
        ),
    });

    match &internal {
        Ok(config) => {
            let snapshot = broker_snapshot(&config_path, config);
            let running = snapshot["running"].as_bool().unwrap_or(false);
            let reachable = snapshot["reachable"].as_bool().unwrap_or(false);
            checks.push(Check {
                name: "broker".into(),
                ok: running && reachable,
                detail: if running && reachable {
                    let pid = snapshot["pid"].as_u64().unwrap_or(0);
                    if pid == 0 {
                        // A broker built before `broker.json` existed: it answers,
                        // but there is no pid/version to report.
                        format!(
                            "running (legacy broker, no discovery record), {}",
                            snapshot["state"].as_str().unwrap_or("unknown")
                        )
                    } else {
                        format!(
                            "pid {}, {}, {}",
                            pid,
                            snapshot["integrity"].as_str().unwrap_or("unknown"),
                            snapshot["state"].as_str().unwrap_or("unknown")
                        )
                    }
                } else if running {
                    "pid is alive but the pipe does not answer (access denied or a different build)"
                        .into()
                } else if snapshot["stale"].as_bool().unwrap_or(false) {
                    "discovery file is stale: the broker is dead; run `hcl doctor --fix`".into()
                } else {
                    "not running; run `hcl doctor --fix` or `hcl broker --install`".into()
                },
            });
            checks.push(Check {
                name: "ipc".into(),
                ok: reachable,
                detail: snapshot["pipe"].as_str().unwrap_or("-").into(),
            });
            checks.push(Check {
                name: "approval".into(),
                ok: reachable
                    && matches!(snapshot["state"].as_str(), Some("active") | Some("pending")),
                detail: snapshot["state"].as_str().unwrap_or("unknown").into(),
            });
        }
        Err(_) => {
            for name in ["broker", "ipc", "approval"] {
                checks.push(Check {
                    name: name.into(),
                    ok: false,
                    detail: "skipped: config is invalid".into(),
                });
            }
        }
    }

    checks.push(Check {
        name: "autostart".into(),
        ok: autostart_installed(),
        detail: if autostart_installed() {
            "HCL-Broker is registered".into()
        } else {
            "not registered; `hcl broker --install` (per-user, no admin)".into()
        },
    });

    checks.push(if config_path == client_config_path(None) {
        hermes_check(&config_path)
    } else {
        Check {
            name: "hermes".into(),
            ok: true,
            detail: "skipped: custom --config (run without --config for the active profile)".into(),
        }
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

/// Checks that the Hermes side actually points at this client: every `hcl-*`
/// provider's `key_cmd` must name an existing binary, and the plugin's socket
/// must match the broker's pipe.
fn hermes_check(config_path: &Path) -> Check {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);
    let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    let path = resolve_hermes_config(std::env::var_os("HERMES_HOME"), home, local);
    if !path.is_file() {
        return Check {
            name: "hermes".into(),
            ok: false,
            detail: format!(
                "{} not found; run `hcl write-hermes-config`",
                path.display()
            ),
        };
    }
    let raw = match std::fs::read_to_string(&path) {
        Ok(raw) => raw,
        Err(err) => {
            return Check {
                name: "hermes".into(),
                ok: false,
                detail: format!("cannot read {}: {err}", path.display()),
            }
        }
    };
    let doc: serde_yaml::Value = match serde_yaml::from_str(&raw) {
        Ok(doc) => doc,
        Err(err) => {
            return Check {
                name: "hermes".into(),
                ok: false,
                detail: format!("{} is not valid YAML: {err}", path.display()),
            }
        }
    };

    let mut providers = 0usize;
    let mut problems = Vec::new();
    if let Some(map) = doc.get("providers").and_then(|value| value.as_mapping()) {
        for (name, value) in map {
            let Some(command) = value.get("key_cmd").and_then(|value| value.as_str()) else {
                continue;
            };
            if !command.contains("hcl") {
                continue;
            }
            providers += 1;
            let name = name.as_str().unwrap_or("?");
            match key_cmd_binary(command) {
                Some(binary) if binary.is_file() => {}
                Some(binary) => problems.push(format!(
                    "`{name}` key_cmd points at {} which does not exist",
                    binary.display()
                )),
                None => problems.push(format!("`{name}` has an empty key_cmd")),
            }
        }
    }

    if let Ok(Some((record, _))) = discovery::live(config_path) {
        let configured = doc
            .get("secrets")
            .and_then(|secrets| secrets.get("hcl"))
            .and_then(|hcl| hcl.get("socket"))
            .and_then(|socket| socket.as_str());
        if configured != Some(record.pipe.as_str()) {
            problems.push(format!(
                "secrets.hcl.socket is {} but the broker listens on {}",
                configured.unwrap_or("unset"),
                record.pipe
            ));
        }
    }

    if providers == 0 {
        return Check {
            name: "hermes".into(),
            ok: false,
            detail: "no hcl providers in config.yaml; run `hcl write-hermes-config`".into(),
        };
    }
    Check {
        name: "hermes".into(),
        ok: problems.is_empty(),
        detail: if problems.is_empty() {
            format!("{providers} provider(s), key_cmd and socket ok")
        } else {
            problems.join("; ")
        },
    }
}

/// First word of `key_cmd`, honouring the quotes Hermes needs for paths with
/// spaces. A path that was written unquoted still resolves when it has no space.
fn key_cmd_binary(command: &str) -> Option<PathBuf> {
    let command = command.trim();
    let raw = match command.strip_prefix('"') {
        Some(rest) => rest.split('"').next().unwrap_or(""),
        None => command.split_whitespace().next().unwrap_or(""),
    };
    if raw.is_empty() {
        None
    } else {
        Some(PathBuf::from(raw))
    }
}

#[cfg(windows)]
fn autostart_installed() -> bool {
    let run_key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
    let run = Command::new("reg")
        .args(["query", run_key, "/v", "HCL-Broker"])
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false);
    let task = Command::new("schtasks")
        .args(["/Query", "/TN", "HCL-Broker"])
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false);
    run || task
}

#[cfg(not(windows))]
fn autostart_installed() -> bool {
    Command::new("systemctl")
        .args(["--user", "is-enabled", "hcl-broker"])
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false)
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
