//! Shared process state, the approval sink that the Telegram gateway calls, and
//! the one-second sweeper.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use approval::{
    ApprovalChannel, ApprovalHandle, CallbackAuthorization, ChannelError, DecisionOutcome,
    DecisionSink, Outcome, WithdrawReason,
};
use arc_swap::ArcSwap;
use chrono::{Duration as ChronoDuration, Utc};
use hcl_config::ServerConfig;
use hcl_core::ids::{ApprovalRef, ClientId};
use secrecy::ExposeSecret;
use subtle::ConstantTimeEq;
use tokio::sync::watch;
use tracing::{info, warn};
use zeroize::Zeroizing;

use crate::lease::LeaseStore;
use crate::metrics::Metrics;
use crate::rate_limit::Limiters;
use crate::registry::ClientRegistry;
use crate::session::{SessionRecord, SessionState, SessionStore};

pub struct AppState {
    pub registry: ArcSwap<ClientRegistry>,
    pub config: ArcSwap<ServerConfig>,
    pub sessions: Arc<SessionStore>,
    pub leases: Arc<LeaseStore>,
    pub logins: Arc<crate::login::LoginStore>,
    pub master_key: Zeroizing<[u8; 32]>,
    approval: OnceLock<Arc<dyn ApprovalChannel>>,
    pub upstream_client: reqwest::Client,
    pub limiters: Limiters,
    pub metrics: Metrics,
    pub started_at: Instant,
    pub config_path: PathBuf,
    pub enroll_dir: PathBuf,
    revision: AtomicU64,
}

impl AppState {
    pub fn new(
        config: ServerConfig,
        master_key: [u8; 32],
        upstream_client: reqwest::Client,
        config_path: PathBuf,
    ) -> Result<Arc<Self>, String> {
        let registry = ClientRegistry::build(&config, 0)?;
        let limiters = Limiters::new(&config.limits);
        let enroll_dir = config_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("enroll");
        Ok(Arc::new(Self {
            registry: ArcSwap::from_pointee(registry),
            config: ArcSwap::from_pointee(config),
            sessions: Arc::new(SessionStore::new()),
            leases: Arc::new(LeaseStore::new()),
            logins: Arc::new(crate::login::LoginStore::new()),
            master_key: Zeroizing::new(master_key),
            approval: OnceLock::new(),
            upstream_client,
            limiters,
            metrics: Metrics::new(),
            started_at: Instant::now(),
            config_path,
            enroll_dir,
            revision: AtomicU64::new(0),
        }))
    }

    /// Installed once by `main` after the Telegram gateway has been built, or by
    /// tests with `FakeChannel`.
    pub fn set_approval(&self, channel: Arc<dyn ApprovalChannel>) -> Result<(), String> {
        self.approval
            .set(channel)
            .map_err(|_| "approval channel is already installed".to_string())
    }

    pub fn approval(&self) -> Option<Arc<dyn ApprovalChannel>> {
        self.approval.get().cloned()
    }

    pub fn master_key(&self) -> &[u8; 32] {
        &self.master_key
    }

    pub fn revision(&self) -> u64 {
        self.revision.load(Ordering::Acquire)
    }

    pub fn public_base_url(&self) -> String {
        self.config
            .load()
            .public_base_url
            .as_str()
            .trim_end_matches('/')
            .to_string()
    }

    /// Authenticates a bearer token. Always computes the hash; on a miss the
    /// comparison runs against a zero digest so timing does not reveal whether
    /// the tenant exists.
    pub fn authenticate(&self, token: &str) -> Option<Arc<crate::registry::ProfileEntry>> {
        let candidate = hcl_core::token::hash_auth_token(token);
        let registry = self.registry.load();
        let found = registry.by_token_hash(&candidate);
        let stored = found
            .as_ref()
            .map(|entry| entry.auth_token_hash)
            .unwrap_or([0u8; 32]);
        let equal: bool = stored.ct_eq(&candidate).into();
        if equal {
            found
        } else {
            None
        }
    }

    pub fn authenticate_for(
        &self,
        token: &str,
        requested: &ClientId,
    ) -> Option<Arc<crate::registry::ProfileEntry>> {
        let entry = self.authenticate(token)?;
        if entry.config.client_id == *requested {
            Some(entry)
        } else {
            None
        }
    }

    /// Swaps in a validated configuration and applies its consequences:
    /// removed, disabled or token-rotated profiles lose leases immediately and
    /// their active sessions are cancelled.
    pub fn reload(&self, new_config: ServerConfig) -> Result<ReloadOutcome, String> {
        new_config
            .validate(self.master_key())
            .map_err(|e| e.to_string())?;
        let old_config = self.config.load_full();
        for field in non_reloadable_changes(&old_config, &new_config) {
            warn!(
                field,
                "configuration field requires a restart; keeping the old value"
            );
        }
        let revision = self.revision.load(Ordering::Acquire) + 1;
        let new_registry = Arc::new(ClientRegistry::build(&new_config, revision)?);
        let old_registry = self.registry.load_full();

        let mut affected: Vec<ClientId> = Vec::new();
        for entry in old_registry.entries() {
            let old = &entry.config;
            match new_registry.get(&old.client_id) {
                None => affected.push(old.client_id.clone()),
                Some(new) => {
                    let revoked = !new.config.enabled
                        || new.auth_token_hash != entry.auth_token_hash
                        || new.config.vault_file_path != old.vault_file_path
                        || new.config.proxy_routes != old.proxy_routes;
                    if revoked {
                        affected.push(old.client_id.clone());
                    }
                }
            }
        }

        self.config.store(Arc::new(new_config));
        self.registry.store(new_registry);
        self.revision.store(revision, Ordering::Release);

        let mut revoked_leases = 0;
        for client_id in &affected {
            revoked_leases += self.leases.revoke_client(client_id);
        }
        let cancelled = self
            .sessions
            .cancel_where(|record| affected.contains(&record.client_id));

        if !affected.is_empty() {
            warn!(
                revision,
                clients = affected.len(),
                revoked_leases,
                cancelled_sessions = cancelled.len(),
                "configuration reload revoked tenant state"
            );
        } else {
            info!(revision, "configuration reloaded");
        }
        Ok(ReloadOutcome {
            revision,
            cancelled,
            revoked_leases,
        })
    }

    /// One sweeper tick: expire sessions and leases, prune rate-limit buckets,
    /// and update Telegram after all locks are released.
    pub async fn sweep_once(&self) {
        let now = Utc::now();
        let expired = self.sessions.sweep(now, ChronoDuration::seconds(300));
        // An expired lease is kept as a tombstone for an hour: the broker polls
        // every `lease_check_seconds` and must see "expired", not "unknown".
        let (expired_leases, _removed) = self.leases.sweep(now, ChronoDuration::seconds(3_600));
        self.limiters.sweep();

        if let Some(channel) = self.approval() {
            // One reminder per card, `approval_reminder_seconds` before the
            // deadline. The card and its buttons stay valid; this is only a
            // second notification, never a new session.
            let registry = self.registry.load();
            for (approval_ref, client_id, expires_at) in self.sessions.pending_without_reminder(now)
            {
                let Some(entry) = registry
                    .entries()
                    .find(|entry| entry.config.client_id == client_id)
                else {
                    continue;
                };
                // A configured reminder longer than the approval window would
                // fire at once; keep at least a minute between the card and
                // the reminder.
                let window = entry
                    .config
                    .approval_reminder_seconds
                    .min(u64::from(entry.config.session_ttl_seconds).saturating_sub(60));
                if window == 0 {
                    continue;
                }
                let left = expires_at.signed_duration_since(now).num_seconds();
                if left <= 0 || left > window as i64 {
                    continue;
                }
                self.sessions.mark_reminded(&approval_ref, now);
                let minutes_left = ((left + 59) / 60).max(1) as u32;
                let handle = ApprovalHandle { approval_ref };
                // Never block the sweeper on Telegram: a 429 sleep would stop
                // expiring sessions and leases for every other client.
                let channel = channel.clone();
                let sessions = self.sessions.clone();
                tokio::spawn(async move {
                    let sent = tokio::time::timeout(
                        Duration::from_secs(10),
                        channel.remind(&handle, minutes_left),
                    )
                    .await;
                    match sent {
                        Ok(Ok(())) => info!(
                            session = %approval_ref.log_prefix(),
                            "approval reminder sent"
                        ),
                        Ok(Err(err)) => {
                            warn!(?err, "telegram reminder for a pending approval failed");
                            sessions.clear_reminded(&approval_ref, Utc::now());
                        }
                        Err(_) => {
                            warn!("telegram reminder timed out");
                            sessions.clear_reminded(&approval_ref, Utc::now());
                        }
                    }
                });
            }
            for (approval_ref, _was_approved) in expired {
                self.metrics.session_terminal("expired");
                let handle = ApprovalHandle { approval_ref };
                if let Err(err) = channel.update(&handle, Outcome::Expired).await {
                    warn!(?err, "telegram update for expired session failed");
                }
            }
            for approval_ref in expired_leases {
                let handle = ApprovalHandle { approval_ref };
                if let Err(err) = channel.update(&handle, Outcome::LeaseExpired).await {
                    warn!(?err, "telegram update for expired lease failed");
                }
            }
        }
    }

    pub fn spawn_sweeper(
        self: &Arc<Self>,
        mut shutdown: watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        let state = self.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(1));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = ticker.tick() => state.sweep_once().await,
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            break;
                        }
                    }
                }
            }
        })
    }

    /// Graceful shutdown: every active session is cancelled and its message is
    /// replaced with the restart notice.
    pub async fn shutdown_sessions(&self) {
        let cancelled = self.sessions.cancel_where(|record| {
            matches!(
                record.state,
                SessionState::Pending | SessionState::Approved { .. }
            )
        });
        if let Some(channel) = self.approval() {
            for approval_ref in cancelled {
                let handle = ApprovalHandle { approval_ref };
                let _ = channel
                    .update(&handle, Outcome::Withdrawn(WithdrawReason::ShuttingDown))
                    .await;
            }
        }
    }
}

fn non_reloadable_changes(old: &ServerConfig, new: &ServerConfig) -> Vec<&'static str> {
    let mut changed = Vec::new();
    if old.bind != new.bind {
        changed.push("bind");
    }
    if old.metrics_bind != new.metrics_bind {
        changed.push("metrics_bind");
    }
    if old.tls.cert_path != new.tls.cert_path
        || old.tls.key_path != new.tls.key_path
        || old.tls.min_protocol.as_str() != new.tls.min_protocol.as_str()
    {
        changed.push("tls");
    }
    let old_shared = old
        .telegram_shared_bot_token
        .as_ref()
        .map(|t| t.expose_secret().to_string());
    let new_shared = new
        .telegram_shared_bot_token
        .as_ref()
        .map(|t| t.expose_secret().to_string());
    if old_shared != new_shared {
        changed.push("telegram_shared_bot_token");
    }
    let a = &old.limits;
    let b = &new.limits;
    if a.init_per_minute_per_client != b.init_per_minute_per_client
        || a.status_per_minute_per_client != b.status_per_minute_per_client
        || a.init_per_minute_per_ip != b.init_per_minute_per_ip
        || a.proxy_per_minute_per_lease != b.proxy_per_minute_per_lease
    {
        changed.push("limits");
    }
    changed
}

pub struct ReloadOutcome {
    pub revision: u64,
    pub cancelled: Vec<ApprovalRef>,
    pub revoked_leases: usize,
}

#[async_trait::async_trait]
impl DecisionSink for AppState {
    async fn approve(
        &self,
        approval_ref: ApprovalRef,
        approver: i64,
    ) -> Result<DecisionOutcome, ChannelError> {
        if let Some(outcome) = self.logins.approve(&approval_ref, approver) {
            return Ok(outcome);
        }
        let session = self
            .sessions
            .get_by_approval_ref(&approval_ref)
            .ok_or(ChannelError::UnknownRequest)?;
        let mut record = lock(&session);
        let now = Utc::now();
        match &record.state {
            SessionState::Pending if now < record.expires_at => {
                record.state = SessionState::Approved {
                    decided_at: now,
                    envelope: None,
                };
                let elapsed = (now - record.created_at).to_std().unwrap_or(Duration::ZERO);
                drop(record);
                self.metrics.approval_latency(elapsed);
                self.metrics.session_terminal("approved");
                Ok(DecisionOutcome::Approved { approver })
            }
            SessionState::Pending => {
                record.state = SessionState::Expired;
                let client_id = record.client_id.clone();
                record.wipe_payload();
                drop(record);
                self.sessions.release_pending(&client_id);
                self.metrics.session_terminal("expired");
                Ok(DecisionOutcome::Expired)
            }
            SessionState::Approved { .. } => Ok(DecisionOutcome::AlreadyHandled),
            SessionState::Expired => Ok(DecisionOutcome::Expired),
            _ => Ok(DecisionOutcome::AlreadyHandled),
        }
    }

    async fn deny(
        &self,
        approval_ref: ApprovalRef,
        approver: i64,
    ) -> Result<DecisionOutcome, ChannelError> {
        if let Some(outcome) = self.logins.deny(&approval_ref, approver) {
            return Ok(outcome);
        }
        let session = self
            .sessions
            .get_by_approval_ref(&approval_ref)
            .ok_or(ChannelError::UnknownRequest)?;
        let mut record = lock(&session);
        let now = Utc::now();
        match &record.state {
            SessionState::Pending if now < record.expires_at => {
                record.state = SessionState::Denied { decided_at: now };
                let client_id = record.client_id.clone();
                record.wipe_payload();
                drop(record);
                self.sessions.release_pending(&client_id);
                self.metrics.session_terminal("denied");
                Ok(DecisionOutcome::Denied { approver })
            }
            SessionState::Pending => {
                record.state = SessionState::Expired;
                let client_id = record.client_id.clone();
                record.wipe_payload();
                drop(record);
                self.sessions.release_pending(&client_id);
                self.metrics.session_terminal("expired");
                Ok(DecisionOutcome::Expired)
            }
            SessionState::Denied { .. } => Ok(DecisionOutcome::AlreadyHandled),
            _ => Ok(DecisionOutcome::AlreadyHandled),
        }
    }

    async fn revoke_lease(
        &self,
        approval_ref: ApprovalRef,
        approver: i64,
    ) -> Result<DecisionOutcome, ChannelError> {
        if self.leases.revoke_by_approval_ref(&approval_ref) {
            Ok(DecisionOutcome::Revoked { approver })
        } else {
            Ok(DecisionOutcome::AlreadyHandled)
        }
    }

    async fn authorization(&self, approval_ref: ApprovalRef) -> Option<CallbackAuthorization> {
        if let Some(auth) = self.logins.authorization(&approval_ref) {
            return Some(auth);
        }
        // A live lease outlives its handshake session: the `Revoke` button must
        // stay authorized for the whole proxy TTL, not just the 2-minute poll
        // window. The lease is checked first so an expired session does not
        // hide an active lease.
        let client_id = if let Some(lease) = self.leases.get_by_approval_ref(&approval_ref) {
            if lease.is_revoked() || lease.is_expired(Utc::now()) {
                return None;
            }
            lease.client_id.clone()
        } else {
            let session = self.sessions.get_by_approval_ref(&approval_ref)?;
            let record = lock(&session);
            if record.state.is_terminal() || Utc::now() >= record.expires_at {
                return None;
            }
            record.client_id.clone()
        };
        let registry = self.registry.load();
        let profile = registry.get(&client_id)?;
        if !profile.config.enabled {
            return None;
        }
        Some(CallbackAuthorization {
            client_id,
            chat_id: profile.config.telegram.chat_id(),
            message_thread_id: profile.config.telegram.thread_id(),
            approver_ids: profile.config.approver_ids.clone(),
        })
    }
}

fn lock(record: &Arc<std::sync::Mutex<SessionRecord>>) -> std::sync::MutexGuard<'_, SessionRecord> {
    match record.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

pub fn build_upstream_client() -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        // Cloudflare-backed upstreams reset idle HTTP/2 streams. Keep the
        // pooled connection warm with PINGs and drop it sooner when it is idle.
        .pool_idle_timeout(Duration::from_secs(30))
        .http2_keep_alive_interval(Duration::from_secs(15))
        .http2_keep_alive_timeout(Duration::from_secs(10))
        .http2_keep_alive_while_idle(true)
        .tcp_keepalive(Duration::from_secs(30))
        .user_agent("hcl-vault-server/0.1")
        .build()
}
