//! `hcl-server` entry point: admin subcommands, or the HTTPS service.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use approval::{ApprovalChannel, DecisionSink};
use axum_server::tls_rustls::RustlsConfig;
use clap::Parser;
use hcl_config::{resolve_server_config_path, ServerConfig, TlsConfig, TlsVersion};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use telegram_gateway::TelegramGateway;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;
use vault_server::admin::{self, Cli, Command, MASTER_KEY_ENV};
use vault_server::state::{build_upstream_client, AppState};

const EXIT_OK: u8 = 0;
const EXIT_FAILURE: u8 = 1;
const EXIT_CONFIG: u8 = 2;

#[tokio::main]
async fn main() -> std::process::ExitCode {
    init_logging();
    let cli = Cli::parse();
    if !matches!(cli.command, None | Some(Command::Serve)) {
        return std::process::ExitCode::from(admin::run(cli) as u8);
    }
    match serve(cli.config).await {
        Ok(()) => std::process::ExitCode::from(EXIT_OK),
        Err(code) => std::process::ExitCode::from(code),
    }
}

fn init_logging() {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,hcl=debug,telegram_gateway=debug"));
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(filter)
        .with_target(true)
        .init();
}

async fn serve(explicit: Option<PathBuf>) -> Result<(), u8> {
    let config_path = resolve_server_config_path(explicit).map_err(|err| {
        eprintln!("config: {err}");
        EXIT_CONFIG
    })?;
    let config = ServerConfig::load(&config_path).map_err(|err| {
        eprintln!("config `{}`: {err}", config_path.display());
        EXIT_CONFIG
    })?;
    let master_key = admin::master_key_from_env(MASTER_KEY_ENV).map_err(|err| {
        eprintln!("{err}");
        EXIT_CONFIG
    })?;
    if let Err(err) = config.validate(&master_key) {
        eprintln!("config `{}` is invalid: {err}", config_path.display());
        return Err(EXIT_CONFIG);
    }
    if let Some(addr) = config.metrics_bind {
        if !addr.ip().is_loopback() {
            eprintln!("metrics_bind must be a loopback address, got {addr}");
            return Err(EXIT_CONFIG);
        }
    }

    let upstream_client = build_upstream_client().map_err(|err| {
        eprintln!("cannot build the upstream HTTP client: {err}");
        EXIT_FAILURE
    })?;
    let state = AppState::new(
        config.clone(),
        master_key,
        upstream_client,
        config_path.clone(),
    )
    .map_err(|err| {
        eprintln!("state: {err}");
        EXIT_CONFIG
    })?;

    let sink: Arc<dyn DecisionSink> = state.clone();
    let gateway = TelegramGateway::start(config.clone(), Arc::downgrade(&sink)).map_err(|err| {
        eprintln!("telegram: {err}");
        EXIT_CONFIG
    })?;
    let channel: Arc<dyn ApprovalChannel> = gateway.clone();
    state.set_approval(channel).map_err(|err| {
        eprintln!("telegram: {err}");
        EXIT_CONFIG
    })?;

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let sweeper = state.spawn_sweeper(shutdown_rx.clone());
    let reloader = tokio::spawn(watch_config(
        state.clone(),
        gateway.clone(),
        config_path.clone(),
        shutdown_rx.clone(),
    ));
    if let Some(metrics_bind) = config.metrics_bind {
        spawn_metrics(state.clone(), metrics_bind, shutdown_rx.clone());
    }

    let tls = load_tls(&config.tls).map_err(|err| {
        eprintln!("tls: {err}");
        EXIT_CONFIG
    })?;
    let app = vault_server::router(state.clone());
    let handle = axum_server::Handle::new();
    let server = axum_server::bind_rustls(config.bind, tls)
        .handle(handle.clone())
        .serve(app.into_make_service_with_connect_info::<SocketAddr>());
    tokio::pin!(server);
    info!(
        bind = %config.bind,
        config = %config_path.display(),
        clients = config.clients.len(),
        "vault server listening"
    );

    let shutdown_signal = async {
        #[cfg(unix)]
        {
            // A layout with no `SIGHUP` handler is killed by the signal — that is
            // what made `systemctl reload hcl-server` (ExecReload=kill -HUP) stop
            // the service instead of reloading it. The config watcher
            // (`watch_config`) owns reloads; SIGHUP is intercepted and ignored
            // here so the documented `ExecReload` can never terminate the server.
            let mut hangup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
                .expect("install SIGHUP handler");
            let mut terminate =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    .expect("install SIGTERM handler");
            loop {
                tokio::select! {
                    _ = hangup.recv() => {
                        info!("SIGHUP received; the config watcher reloads server.yaml on change");
                    }
                    _ = tokio::signal::ctrl_c() => break,
                    _ = terminate.recv() => break,
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
    };

    tokio::select! {
        result = &mut server => {
            if let Err(err) = result {
                error!(?err, "server stopped with an error");
                return Err(EXIT_FAILURE);
            }
        }
        _ = shutdown_signal => {
            info!("shutdown signal received");
            let _ = shutdown_tx.send(true);
            let _ = tokio::time::timeout(Duration::from_secs(5), state.shutdown_sessions()).await;
            gateway.shutdown();
            handle.graceful_shutdown(Some(Duration::from_secs(5)));
            if let Err(err) = server.await {
                error!(?err, "server shutdown failed");
                return Err(EXIT_FAILURE);
            }
            info!("shutdown complete");
        }
    }
    reloader.abort();
    sweeper.abort();
    Ok(())
}

fn load_tls(tls: &TlsConfig) -> Result<RustlsConfig, String> {
    let certs = CertificateDer::pem_file_iter(&tls.cert_path)
        .map_err(|err| format!("cannot open `{}`: {err}", tls.cert_path.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| format!("cannot parse `{}`: {err}", tls.cert_path.display()))?;
    if certs.is_empty() {
        return Err(format!(
            "`{}` contains no certificates",
            tls.cert_path.display()
        ));
    }
    let key = PrivateKeyDer::from_pem_file(&tls.key_path)
        .map_err(|err| format!("cannot load `{}`: {err}", tls.key_path.display()))?;
    let versions: &[&rustls::SupportedProtocolVersion] = match tls.min_protocol {
        TlsVersion::Tls13 => &[&rustls::version::TLS13],
        TlsVersion::Tls12 => &[&rustls::version::TLS13, &rustls::version::TLS12],
    };
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .map_err(|err| format!("cannot select TLS versions: {err}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|err| format!("invalid certificate or key: {err}"))?;
    Ok(RustlsConfig::from_config(Arc::new(server_config)))
}

async fn watch_config(
    state: Arc<AppState>,
    gateway: Arc<TelegramGateway>,
    path: PathBuf,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let mut last = modified(&path);
    let mut ticker = tokio::time::interval(Duration::from_secs(5));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = ticker.tick() => {
                let current = modified(&path);
                if current == last {
                    continue;
                }
                last = current;
                match reload(&state, &gateway, &path).await {
                    Ok(()) => {}
                    Err(reason) => warn!(config = %path.display(), reason, "configuration reload rejected"),
                }
            }
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
        }
    }
}

async fn reload(
    state: &Arc<AppState>,
    gateway: &Arc<TelegramGateway>,
    path: &Path,
) -> Result<(), String> {
    let config = ServerConfig::load(path).map_err(|err| err.to_string())?;
    config
        .validate(state.master_key())
        .map_err(|err| err.to_string())?;
    gateway.sync(&config).map_err(|err| err.to_string())?;
    match state.reload(config) {
        Ok(outcome) => {
            info!(
                revision = outcome.revision,
                revoked_leases = outcome.revoked_leases,
                cancelled_sessions = outcome.cancelled.len(),
                "configuration reloaded"
            );
            Ok(())
        }
        Err(err) => {
            // The gateway already switched; put it back on the live config.
            let old = state.config.load_full();
            let _ = gateway.sync(&old);
            Err(err)
        }
    }
}

fn modified(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path)
        .and_then(|meta| meta.modified())
        .ok()
}

fn spawn_metrics(
    state: Arc<AppState>,
    bind: SocketAddr,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        let app = vault_server::metrics::router(state);
        let listener = match tokio::net::TcpListener::bind(bind).await {
            Ok(listener) => listener,
            Err(err) => {
                error!(%bind, ?err, "metrics listener failed");
                return;
            }
        };
        info!(%bind, "metrics listener started");
        let served = axum::serve(listener, app).with_graceful_shutdown(async move {
            let _ = shutdown.changed().await;
        });
        if let Err(err) = served.await {
            error!(?err, "metrics server stopped with an error");
        }
    });
}
