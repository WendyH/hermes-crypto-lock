//! Long-lived lease broker: holds the lease in RAM and answers local IPC.
//!
//! The broker never writes a secret or a token to disk, never logs their
//! values, and keeps serving `--token` calls from memory so Hermes' 15-second
//! `key_cmd` budget is never spent waiting on the network or a human.

use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hcl_config::{BrokerConfig, ClientConfig};
use hcl_core::ids::ClientId;
use hcl_core::payload::{ClientOutput, ProxyLease};
use hcl_core::wire::LeaseStatusResponse;
use tokio::sync::{watch, Mutex, Notify, RwLock};
use tracing::{debug, info, warn};
use zeroize::Zeroize;

use crate::api::{ApiClient, ClientError};
use crate::ipc::{self, HealthResponse, RenewResponse, SecretsResponse, TokenResponse};
use crate::session;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const RENEW_RETRY: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug)]
pub struct BrokerPolicy {
    pub renew_before: Duration,
    pub auto_renew: bool,
    pub lease_check: Duration,
}

impl From<&BrokerConfig> for BrokerPolicy {
    fn from(config: &BrokerConfig) -> Self {
        Self {
            renew_before: Duration::from_secs(config.renew_before_seconds),
            auto_renew: config.auto_renew,
            lease_check: Duration::from_secs(config.lease_check_seconds),
        }
    }
}

/// One approval cycle. Tests substitute a scripted source; production uses
/// [`LiveSessionSource`].
#[async_trait]
pub trait SessionSource: Send + Sync {
    async fn acquire(&self) -> Result<ClientOutput, ClientError>;
}

pub struct LiveSessionSource {
    api: Arc<ApiClient>,
    client_id: ClientId,
    timeout_ms: u64,
    shutdown: watch::Receiver<bool>,
}

impl LiveSessionSource {
    pub fn new(
        api: Arc<ApiClient>,
        config: &ClientConfig,
        shutdown: watch::Receiver<bool>,
    ) -> Self {
        Self {
            api,
            client_id: config.client_id.clone(),
            timeout_ms: config.timeout_ms,
            shutdown,
        }
    }
}

#[async_trait]
impl SessionSource for LiveSessionSource {
    async fn acquire(&self) -> Result<ClientOutput, ClientError> {
        let mut shutdown = self.shutdown.clone();
        let acquired =
            session::acquire(&self.api, &self.client_id, self.timeout_ms, &mut shutdown).await?;
        // The broker keeps the payload in RAM for the whole lease, so it acks as
        // soon as the approval cycle succeeded (before IPC starts accepting).
        let _ = self.api.ack(&acquired.session_id.encode()).await;
        Ok(acquired.output)
    }
}

struct LeaseView {
    proxies: BTreeMap<String, ProxyLease>,
    expires_at: Option<DateTime<Utc>>,
}

impl LeaseView {
    fn is_expired(&self, now: DateTime<Utc>) -> bool {
        // A lease without proxy routes has no expiry by design: the direct
        // secrets are valid until the process stops or the approver revokes
        // them. `None` is not "already expired" — the absence of a lease is
        // represented by `BrokerState::lease` itself being `None`.
        self.expires_at
            .map(|expires| now >= expires)
            .unwrap_or(false)
    }
}

pub struct BrokerState {
    source: Box<dyn SessionSource>,
    api: Option<Arc<ApiClient>>,
    policy: BrokerPolicy,
    lease: RwLock<Option<LeaseView>>,
    direct: Mutex<BTreeMap<String, String>>,
    renew: Mutex<()>,
    renew_notify: Notify,
    last_renew_attempt: Mutex<Option<Instant>>,
    revoked: AtomicBool,
    expiring: AtomicBool,
    /// Set when the approver explicitly denied a renewal: further local token
    /// requests must not spam Telegram. Reset by `install()` or an explicit renew.
    denied: AtomicBool,
}

impl BrokerState {
    pub fn new(
        source: Box<dyn SessionSource>,
        api: Option<Arc<ApiClient>>,
        policy: BrokerPolicy,
    ) -> Self {
        Self {
            source,
            api,
            policy,
            lease: RwLock::new(None),
            direct: Mutex::new(BTreeMap::new()),
            renew: Mutex::new(()),
            renew_notify: Notify::new(),
            last_renew_attempt: Mutex::new(None),
            revoked: AtomicBool::new(false),
            expiring: AtomicBool::new(false),
            denied: AtomicBool::new(false),
        }
    }

    /// First approval; a failure here aborts broker startup, which the service
    /// manager surfaces and retries.
    pub async fn start(&self) -> Result<(), ClientError> {
        let output = self.source.acquire().await?;
        self.install(output).await;
        Ok(())
    }

    pub async fn serve(
        self: Arc<Self>,
        listener: &mut ipc::Listener,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), ClientError> {
        let poller = self.api.clone().map(|api| {
            let state = self.clone();
            let shutdown = shutdown.clone();
            tokio::spawn(async move { state.poll_lease(api, shutdown).await })
        });
        let renewer = {
            let state = self.clone();
            let shutdown = shutdown.clone();
            tokio::spawn(async move { state.renew_loop(shutdown).await })
        };

        let mut shutting_down = shutdown;
        loop {
            tokio::select! {
                _ = shutting_down.changed() => break,
                accepted = listener.accept() => {
                    match accepted {
                        Ok(connection) => {
                            let state = self.clone();
                            tokio::spawn(async move {
                                if let Err(err) = state.handle(connection).await {
                                    debug!(error = %err, "ipc connection failed");
                                }
                            });
                        }
                        Err(err) => {
                            warn!(error = %err, "ipc accept failed");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            }
        }
        if let Some(poller) = poller {
            poller.abort();
        }
        renewer.abort();
        info!("broker stopped");
        Ok(())
    }

    async fn install(&self, mut output: ClientOutput) {
        let direct = std::mem::take(&mut output.secrets);
        {
            let mut previous = self.direct.lock().await;
            for value in previous.values_mut() {
                value.zeroize();
            }
            *previous = direct;
        }
        let view = LeaseView {
            proxies: std::mem::take(&mut output.proxies),
            expires_at: output.lease_expires_at,
        };
        *self.lease.write().await = Some(view);
        self.revoked.store(false, Ordering::Release);
        self.expiring.store(false, Ordering::Release);
        self.denied.store(false, Ordering::Release);
    }

    async fn handle(&self, mut connection: ipc::Connection) -> io::Result<()> {
        let line = match tokio::time::timeout(REQUEST_TIMEOUT, connection.read_line()).await {
            Ok(Ok(Some(line))) => line,
            Ok(Ok(None)) | Ok(Err(_)) | Err(_) => return Ok(()),
        };
        let mut payload = match ipc::Request::parse(&line) {
            Ok(ipc::Request::Token { route }) => match self.token(&route).await {
                Ok(mut response) => {
                    let bytes = serde_json::to_vec(&response);
                    response.access_token.zeroize();
                    bytes
                }
                Err(error) => serde_json::to_vec(&error),
            },
            Ok(ipc::Request::Secrets) => match self.take_secrets().await {
                Ok(mut response) => {
                    let bytes = serde_json::to_vec(&response);
                    let fits = bytes
                        .as_ref()
                        .map(|bytes| bytes.len() < ipc::MAX_LINE)
                        .unwrap_or(false);
                    if fits {
                        for value in response.secrets.values_mut() {
                            value.zeroize();
                        }
                        bytes
                    } else {
                        // Nothing was written: the caller must not lose the
                        // one-shot delivery just because it did not fit.
                        self.restore_secrets(std::mem::take(&mut response.secrets))
                            .await;
                        serde_json::to_vec(&ipc::ErrorResponse::new(
                            ipc::ERROR_INTERNAL,
                            "the direct secret set does not fit into one IPC response",
                        ))
                    }
                }
                Err(error) => serde_json::to_vec(&error),
            },
            Ok(ipc::Request::Health) => serde_json::to_vec(&self.health().await),
            Ok(ipc::Request::Renew) => match self.renew().await {
                Ok(()) => serde_json::to_vec(&RenewResponse {
                    v: ipc::IPC_VERSION,
                    ok: true,
                    lease_expires_at: self
                        .lease_expires_at()
                        .await
                        .map(|expires| expires.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
                }),
                Err(err) => {
                    warn!(error = %err, "lease renewal failed");
                    serde_json::to_vec(&ipc::ErrorResponse::new(
                        ipc::ERROR_INTERNAL,
                        "renewal did not complete",
                    ))
                }
            },
            Err(ipc::ProtocolError::VersionMismatch) => {
                serde_json::to_vec(&ipc::ErrorResponse::new(
                    ipc::ERROR_VERSION_MISMATCH,
                    format!("this broker speaks IPC v{}", ipc::IPC_VERSION),
                ))
            }
            Err(ipc::ProtocolError::Malformed) => serde_json::to_vec(&ipc::ErrorResponse::new(
                ipc::ERROR_INTERNAL,
                "malformed request line",
            )),
        }
        .unwrap_or_default();

        let result = connection.write_line(&payload).await;
        payload.zeroize();
        result
    }

    pub async fn token(&self, route: &str) -> Result<TokenResponse, ipc::ErrorResponse> {
        if self.revoked.load(Ordering::Acquire) {
            return Err(self.lease_unavailable("revoked token request"));
        }
        let lease = self.lease.read().await;
        let Some(view) = lease.as_ref() else {
            return Err(self.lease_unavailable("token request without a lease"));
        };
        let now = Utc::now();
        if view.is_expired(now) {
            return Err(self.lease_unavailable("expired token request"));
        }
        let Some(grant) = view.proxies.get(route) else {
            return Err(ipc::ErrorResponse::new(
                ipc::ERROR_ROUTE_NOT_ALLOWED,
                format!("route `{route}` is not part of this lease"),
            ));
        };
        let expiry = view
            .expires_at
            .map(|expires| expires.signed_duration_since(now).num_seconds().max(0) as u64)
            .unwrap_or(0);
        Ok(TokenResponse {
            v: ipc::IPC_VERSION,
            access_token: grant.lease_token.clone(),
            expires_in: expiry,
        })
    }

    pub async fn take_secrets(&self) -> Result<SecretsResponse, ipc::ErrorResponse> {
        if self.revoked.load(Ordering::Acquire) {
            return Err(self.lease_unavailable("revoked secret request"));
        }
        let active = {
            let lease = self.lease.read().await;
            lease
                .as_ref()
                .map(|view| !view.is_expired(Utc::now()))
                .unwrap_or(false)
        };
        if !active {
            return Err(self.lease_unavailable("secret request without an active lease"));
        }
        let mut guard = self.direct.lock().await;
        Ok(SecretsResponse {
            v: ipc::IPC_VERSION,
            secrets: std::mem::take(&mut *guard),
        })
    }

    async fn restore_secrets(&self, mut secrets: BTreeMap<String, String>) {
        let mut guard = self.direct.lock().await;
        if guard.is_empty() {
            *guard = secrets;
        } else {
            // A newer approval already installed its own secrets; the old set
            // is dropped without ever being handed out.
            for value in secrets.values_mut() {
                value.zeroize();
            }
        }
    }

    pub async fn health(&self) -> HealthResponse {
        let lease = self.lease.read().await;
        let revoked = self.revoked.load(Ordering::Acquire);
        let now = Utc::now();
        let view = lease.as_ref();
        let active = view.map(|view| !view.is_expired(now)).unwrap_or(false);
        HealthResponse {
            v: ipc::IPC_VERSION,
            ok: active && !revoked,
            lease_expires_at: view
                .and_then(|view| view.expires_at)
                .map(|expires| expires.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
            routes: view
                .map(|view| view.proxies.keys().cloned().collect())
                .unwrap_or_default(),
            revoked,
        }
    }

    /// Renewal is a new human decision: the broker only automates the request.
    pub async fn renew(&self) -> Result<(), ClientError> {
        let _guard = self.renew.lock().await;
        self.denied.store(false, Ordering::Release);
        info!("starting a renewal session");
        let output = self.source.acquire().await?;
        self.install(output).await;
        info!("lease replaced");
        Ok(())
    }

    async fn lease_expires_at(&self) -> Option<DateTime<Utc>> {
        self.lease
            .read()
            .await
            .as_ref()
            .and_then(|view| view.expires_at)
    }

    async fn sample_token(&self) -> Option<String> {
        self.lease
            .read()
            .await
            .as_ref()?
            .proxies
            .values()
            .next()
            .map(|grant| grant.lease_token.clone())
    }

    /// Marks the lease unusable locally and asks the renewal loop to start a
    /// new approval cycle. `--token` keeps failing until a new lease is
    /// installed, so no stale token is ever handed to the agent.
    pub fn mark_revoked(&self) {
        if !self.revoked.swap(true, Ordering::AcqRel) {
            warn!("lease was revoked or expired on the server; the broker stops issuing tokens");
            self.request_renewal("lease revoked on the server");
        }
    }

    /// Wake the renewal loop. This never mints a token by itself: a human still
    /// has to press Approve in Telegram for the new session.
    fn request_renewal(&self, reason: &str) {
        if self.denied.load(Ordering::Acquire) {
            debug!(
                reason = reason,
                "renewal suppressed after an explicit denial"
            );
            return;
        }
        info!(reason = reason, "requesting a new approval in Telegram");
        self.renew_notify.notify_one();
    }

    fn lease_unavailable(&self, reason: &str) -> ipc::ErrorResponse {
        self.request_renewal(reason);
        lease_error()
    }

    /// Throttled renewal. `RENEW_RETRY` bounds how often a revoked or
    /// unauthorized request can generate approval messages in Telegram.
    async fn try_auto_renew(&self, reason: &str) -> bool {
        {
            let mut last = self.last_renew_attempt.lock().await;
            if last
                .map(|attempt| attempt.elapsed() < RENEW_RETRY)
                .unwrap_or(false)
            {
                return false;
            }
            *last = Some(Instant::now());
        }
        info!(
            reason = reason,
            "auto-renewing: sending a new approval request"
        );
        match self.renew().await {
            Ok(()) => {
                info!("lease replaced after {}", reason);
                true
            }
            Err(ClientError::Denied) => {
                self.denied.store(true, Ordering::Release);
                warn!("renewal denied by the approver; no further automatic requests");
                false
            }
            Err(err) => {
                warn!(error = %err, reason = reason, "auto-renew failed; retrying in a minute");
                false
            }
        }
    }

    async fn poll_lease(self: Arc<Self>, api: Arc<ApiClient>, mut shutdown: watch::Receiver<bool>) {
        loop {
            tokio::select! {
                _ = shutdown.changed() => return,
                _ = tokio::time::sleep(self.policy.lease_check) => {}
            }
            // Keep polling after a revocation: `renew()` installs a fresh
            // lease and clears the flag, and the new token must be watched too.
            if self.revoked.load(Ordering::Acquire) {
                continue;
            }
            let Some(mut token) = self.sample_token().await else {
                continue;
            };
            let status = api.lease_status(&token).await;
            token.zeroize();
            match status {
                Ok(LeaseStatusResponse::Active { expires_at }) => {
                    if let Some(view) = self.lease.write().await.as_mut() {
                        view.expires_at = Some(expires_at);
                    }
                }
                Ok(LeaseStatusResponse::ExpiredOrRevoked) => self.mark_revoked(),
                // 401/403 is the server saying this lease is unknown/revoked.
                Err(ClientError::Auth(_)) => self.mark_revoked(),
                // An older server without the route answers 404: keep serving
                // and let the expiry timer decide.
                Err(err) => debug!(error = %err, "lease status poll failed"),
            }
        }
    }

    async fn renew_loop(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        let mut ticker = tokio::time::interval(Duration::from_secs(1));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = shutdown.changed() => return,
                _ = self.renew_notify.notified() => {
                    if !self.denied.load(Ordering::Acquire) {
                        let _ = self.try_auto_renew("revoked or unauthorized request").await;
                    }
                    continue;
                }
                _ = ticker.tick() => {}
            }

            let revoked = self.revoked.load(Ordering::Acquire);
            let expiring = {
                let Some(expires_at) = self.lease_expires_at().await else {
                    continue;
                };
                let threshold = chrono::Duration::from_std(self.policy.renew_before)
                    .unwrap_or_else(|_| chrono::Duration::seconds(600));
                expires_at.signed_duration_since(Utc::now()) <= threshold
            };

            if revoked {
                // Retry after a transient failure; `try_auto_renew` throttles.
                if !self.denied.load(Ordering::Acquire) {
                    let _ = self.try_auto_renew("revoked lease").await;
                }
                continue;
            }
            if !expiring {
                continue;
            }
            if !self.expiring.swap(true, Ordering::AcqRel) {
                warn!("lease_expiring");
            }
            if !self.policy.auto_renew {
                continue;
            }
            let _ = self.try_auto_renew("lease expiring").await;
        }
    }
}

impl Drop for BrokerState {
    fn drop(&mut self) {
        if let Ok(mut direct) = self.direct.try_lock() {
            for value in direct.values_mut() {
                value.zeroize();
            }
        }
    }
}

fn lease_error() -> ipc::ErrorResponse {
    ipc::ErrorResponse::new(ipc::ERROR_LEASE_EXPIRED, "lease is expired or revoked")
}
