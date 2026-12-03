//! One approval cycle: `init → pending → approved → decrypt → ack`.
//!
//! Shared by the one-shot delivery mode and the long-lived broker.

use std::time::{Duration, Instant};

use hcl_core::ids::{ClientId, SessionId};
use hcl_core::payload::ClientOutput;
use hcl_core::wire::{SessionInitResponse, SessionStatusResponse};
use tokio::sync::watch;
use tracing::{debug, info, warn};

use crate::api::{ApiClient, ClientError};
use crate::crypto;

pub struct Acquired {
    pub session_id: SessionId,
    pub output: ClientOutput,
}

/// Runs a full approval cycle. The caller decides when the payload counts as
/// delivered and calls `ApiClient::ack`; until then the envelope stays cached
/// on the server.
///
/// On any failure after `init` the pending session is cancelled so an approver
/// never sees a decision for a request that no longer exists.
pub async fn acquire(
    api: &ApiClient,
    client_id: &ClientId,
    timeout_ms: u64,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<Acquired, ClientError> {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let keypair = crypto::ClientKeypair::generate();
    info!(client = %client_id, "requesting a session");
    let init = init_with_retry(api, &keypair, shutdown).await?;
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

    let result = poll_until_approved(api, &init, &keypair, client_id, deadline, shutdown).await;
    match result {
        Ok(output) => Ok(Acquired { session_id, output }),
        Err(err) => {
            if !matches!(err, ClientError::Interrupted | ClientError::Unanswered) {
                debug!(error = %err, "cancelling the session after a failure");
                let _ = api.delete(&session_id.encode()).await;
            }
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
    shutdown: &mut watch::Receiver<bool>,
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
        let status = api.status(&session_id.encode(), shutdown).await?;
        match status {
            SessionStatusResponse::Approved { payload, .. } => {
                let opened = crypto::open(keypair, client_id, init, &payload)?;
                return Ok(into_output(opened.payload));
            }
            SessionStatusResponse::Denied { .. } => return Err(ClientError::Denied),
            // The server closes a pending session at its own TTL. That is the
            // authoritative "nobody answered" signal: leave the record alone so
            // the Telegram message keeps the expired wording instead of racing
            // an unnecessary DELETE.
            SessionStatusResponse::Expired { .. } => return Err(ClientError::Unanswered),
            SessionStatusResponse::Cancelled { .. } => {
                return Err(ClientError::Timeout("session was cancelled".to_string()))
            }
            SessionStatusResponse::Pending {
                poll_after_ms,
                expires_at,
                ..
            } => {
                // The server's deadline beats the client's coarse timeout_ms:
                // stop polling the moment a decision is no longer possible.
                let now = chrono::Utc::now();
                if now >= expires_at {
                    return Err(ClientError::Unanswered);
                }
                let server_wait = (expires_at - now)
                    .to_std()
                    .unwrap_or_else(|_| Duration::from_millis(250));
                if poll_after_ms > 0 {
                    poll_interval = Duration::from_millis(poll_after_ms);
                }
                let wait = poll_interval
                    .min(remaining)
                    .min(server_wait.max(Duration::from_millis(1)));
                sleep_or_shutdown(wait, shutdown).await?;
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

pub fn spawn_signal_handler(tx: watch::Sender<bool>) {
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
