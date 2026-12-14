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
    let keypair = crypto::ClientKeypair::generate();
    info!(client = %client_id, "requesting a session");
    let init = init_with_retry(api, &keypair, shutdown).await?;
    // The server owns the approval window: waiting only `timeout_ms` (20 min)
    // while the card lives `session_ttl` (30 min) cancelled the session and
    // withdrew the card at the exact moment the reminder fired.
    let deadline = approval_deadline(init.expires_at, timeout_ms);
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
    // A network failure here is usually a blip (the server restarting, a dropped
    // TLS session), not a refusal. Giving up on the first one left the host
    // without a lease for as long as nobody noticed, while a later manual retry
    // succeeded immediately. Retry with a short backoff, bounded so a real
    // outage still ends.
    let mut attempt = 0u32;
    loop {
        attempt += 1;
        let result = api.init(keypair.public_base64url(), shutdown).await;
        match result {
            Err(ClientError::RateLimited(reason)) if attempt <= RETRY_LIMIT => {
                warn!(%reason, attempt, "approval channel unavailable; retrying");
                sleep_or_shutdown(backoff(attempt), shutdown).await?;
            }
            Err(err @ (ClientError::Network(_) | ClientError::Timeout(_)))
                if attempt <= RETRY_LIMIT =>
            {
                warn!(error = %err, attempt, "could not reach the server; retrying");
                sleep_or_shutdown(backoff(attempt), shutdown).await?;
            }
            other => return other,
        }
    }
}

const RETRY_LIMIT: u32 = 3;

/// When to stop waiting for a decision, derived from the server's
/// `expires_at` rather than the coarse `timeout_ms`. A client that gives up
/// early deletes the session, which withdraws the card: the approver then
/// presses a dead message.
fn approval_deadline(expires_at: chrono::DateTime<chrono::Utc>, _timeout_ms: u64) -> Instant {
    let remaining = expires_at
        .signed_duration_since(chrono::Utc::now())
        .num_milliseconds();
    // A wrong local clock must not turn into "wait forever" or "give up now".
    let millis = remaining.clamp(60_000, 86_400_000) as u64;
    Instant::now() + Duration::from_millis(millis) + Duration::from_secs(10)
}

fn backoff(attempt: u32) -> Duration {
    Duration::from_secs(1 << attempt.min(4))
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
            // authoritative "window closed" signal: leave the record alone so
            // the Telegram message keeps the expired wording instead of racing
            // an unnecessary DELETE.
            //
            // `delivery_error` separates the two very different cases: the card
            // never reached the approver (wrong token, dead chat) versus the card
            // arrived and nobody pressed. Reporting both as "nobody answered"
            // sent the operator looking for a message that was never sent.
            SessionStatusResponse::Expired {
                delivery_error: Some(reason),
                ..
            } => {
                return Err(ClientError::RateLimited(format!(
                    "the approval request never reached Telegram ({reason}); \
                     check the bot token and chat id on the server"
                )))
            }
            SessionStatusResponse::Expired {
                delivery_error: None,
                ..
            } => return Err(ClientError::Unanswered),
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
