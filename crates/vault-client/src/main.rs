//! `vault-client`: one run, one delivery, no daemon.

use std::io::Write;
use std::time::{Duration, Instant};

use hcl_config::ClientConfig;
use hcl_core::ids::ClientId;
use hcl_core::payload::ClientOutput;
use hcl_core::wire::{SessionInitResponse, SessionStatusResponse};
use tokio::sync::watch;
use tracing::{debug, error, info, warn};

use vault_client::api::{ApiClient, ClientError};
use vault_client::cli::{Cli, ExitCode};
use vault_client::{config, crypto, logging, output, proc, tls};

#[tokio::main]
async fn main() -> std::process::ExitCode {
    proc::install_panic_hook();
    proc::harden();
    let cli = Cli::parse_args();
    let path = cli.config_path();
    let loaded = match config::load(&path) {
        Ok(loaded) => loaded,
        Err((code, message)) => {
            report(&format!("config `{}`: {message}", path.display()));
            return std::process::ExitCode::from(code.code());
        }
    };
    let _log_guard = logging::init(&loaded.config.log, cli.json_logs);
    let code = match run(&loaded.config).await {
        Ok(()) => ExitCode::Success,
        Err(err) => {
            error!(
                exit_code = err.exit_code().code(),
                error = %err,
                "delivery failed"
            );
            err.exit_code()
        }
    };
    std::process::ExitCode::from(code.code())
}

async fn run(config: &ClientConfig) -> Result<(), ClientError> {
    let tls = tls::build(&config.tls).map_err(|err| ClientError::Config(err.to_string()))?;
    let api = ApiClient::new(config, tls)?;
    let (signal_tx, shutdown) = watch::channel(false);
    spawn_signal_handler(signal_tx);
    let deadline = Instant::now() + Duration::from_millis(config.timeout_ms);

    let keypair = crypto::ClientKeypair::generate();
    info!(client = %config.client_id, "requesting a session");
    let mut init_shutdown = shutdown.clone();
    let init = init_with_retry(&api, &keypair, &mut init_shutdown).await?;
    if Instant::now() >= deadline {
        let _ = api.delete(&init.session_id.encode()).await;
        return Err(ClientError::Timeout(
            "deadline passed before approval".into(),
        ));
    }
    let session_id = init.session_id;
    info!(
        session_id_prefix = %session_id.log_prefix(),
        approval_channel = %init.approval_channel,
        "session pending approval"
    );

    let result = poll_until_approved(
        &api,
        &init,
        &keypair,
        &config.client_id,
        deadline,
        shutdown.clone(),
    )
    .await;
    match result {
        Ok(output) => {
            output::emit(output)?;
            let _ = api.ack(&session_id.encode()).await;
            Ok(())
        }
        Err(err) => {
            if !matches!(err, ClientError::Interrupted) {
                debug!(error = %err, "cancelling the session after a failure");
            }
            let _ = api.delete(&session_id.encode()).await;
            Err(err)
        }
    }
}

async fn init_with_retry(
    api: &ApiClient,
    keypair: &crypto::ClientKeypair,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<SessionInitResponse, ClientError> {
    let first = api.init(keypair.public_base64url(), shutdown).await;
    match first {
        Err(ClientError::RateLimited(reason)) => {
            warn!(%reason, "approval channel unavailable; retrying once");
            sleep_or_shutdown(Duration::from_secs(1), shutdown).await?;
            api.init(keypair.public_base64url(), shutdown).await
        }
        other => other,
    }
}

async fn poll_until_approved(
    api: &ApiClient,
    init: &SessionInitResponse,
    keypair: &crypto::ClientKeypair,
    client_id: &ClientId,
    deadline: Instant,
    mut shutdown: watch::Receiver<bool>,
) -> Result<ClientOutput, ClientError> {
    let session_id = init.session_id;
    let mut poll_interval = Duration::from_millis(init.poll_interval_ms.max(250));
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| ClientError::Timeout("session deadline reached".into()))?;
        if remaining.is_zero() {
            return Err(ClientError::Timeout("session deadline reached".into()));
        }
        if *shutdown.borrow() {
            return Err(ClientError::Interrupted);
        }
        let status = api.status(&session_id.encode(), &mut shutdown).await?;
        match status {
            SessionStatusResponse::Approved { payload, .. } => {
                let opened = crypto::open(keypair, client_id, init, &payload)?;
                return Ok(into_output(opened.payload));
            }
            SessionStatusResponse::Denied { .. } => return Err(ClientError::Denied),
            SessionStatusResponse::Expired { .. } | SessionStatusResponse::Cancelled { .. } => {
                return Err(ClientError::Timeout(
                    "session expired or was cancelled".into(),
                ));
            }
            SessionStatusResponse::Pending { poll_after_ms, .. } => {
                if poll_after_ms > 0 {
                    poll_interval = Duration::from_millis(poll_after_ms);
                }
                let wait = poll_interval.min(remaining);
                sleep_or_shutdown(wait, &mut shutdown).await?;
            }
        }
    }
}

fn into_output(mut payload: hcl_core::payload::SessionPayload) -> ClientOutput {
    ClientOutput {
        lease_expires_at: payload.lease_expires_at,
        proxies: std::mem::take(&mut payload.proxies),
        secrets: std::mem::take(&mut payload.secrets),
    }
}

async fn sleep_or_shutdown(
    duration: Duration,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<(), ClientError> {
    if *shutdown.borrow() {
        return Err(ClientError::Interrupted);
    }
    tokio::select! {
        _ = tokio::time::sleep(duration) => Ok(()),
        _ = shutdown.changed() => Err(ClientError::Interrupted),
    }
}

fn spawn_signal_handler(tx: watch::Sender<bool>) {
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            let mut term = match signal(SignalKind::terminate()) {
                Ok(stream) => stream,
                Err(_) => {
                    let _ = tokio::signal::ctrl_c().await;
                    let _ = tx.send(true);
                    return;
                }
            };
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        let _ = tx.send(true);
    });
}

fn report(message: &str) {
    let mut stderr = std::io::stderr().lock();
    let _ = writeln!(stderr, "{message}");
}
