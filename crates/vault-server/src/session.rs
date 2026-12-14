//! In-memory session state and the CAS transitions that guard it.
//!
//! Every transition happens under the per-session mutex after checking the
//! current state; callers perform the `await`able work (Telegram, HTTP) only
//! after releasing it.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Duration, Utc};
use dashmap::DashMap;
use hcl_core::ids::{ApprovalRef, ClientId, SessionId};
use hcl_core::wire::EncryptedEnvelope;
use secrecy::SecretString;
use x25519_dalek::StaticSecret;

use crate::lease::LeaseRecord;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionState {
    Pending,
    Approved {
        decided_at: DateTime<Utc>,
        envelope: Option<EncryptedEnvelope>,
    },
    Denied {
        decided_at: DateTime<Utc>,
    },
    Expired,
    Cancelled,
    Consumed,
}

impl SessionState {
    /// Terminal states no longer hold an envelope or key material. `approved`
    /// is not terminal: the envelope waits for the client's `ack`.
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Denied { .. } | Self::Expired | Self::Cancelled | Self::Consumed
        )
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved { .. } => "approved",
            Self::Denied { .. } => "denied",
            Self::Expired => "expired",
            Self::Cancelled => "cancelled",
            Self::Consumed => "consumed",
        }
    }

    pub fn sealed_at(&self) -> Option<DateTime<Utc>> {
        match self {
            Self::Approved { decided_at, .. } | Self::Denied { decided_at } => Some(*decided_at),
            _ => None,
        }
    }
}

pub struct SessionRecord {
    pub id: SessionId,
    pub client_id: ClientId,
    pub state: SessionState,
    pub pk_c: [u8; 32],
    /// Consumed by the first envelope construction and then dropped.
    pub sk_s: Option<StaticSecret>,
    pub pk_s: [u8; 32],
    pub kdf_salt: [u8; 32],
    pub approval_ref: ApprovalRef,
    pub peer_ip: IpAddr,
    pub hostname: Option<String>,
    pub platform: Option<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    /// Counts and generation announced to the approver at `init`; the vault is
    /// re-checked against them when the envelope is built.
    pub vault_direct_count: u16,
    pub vault_proxy_count: u16,
    pub vault_generation: u32,
    pub lease_ttl_seconds: u32,
    pub bind_lease_to_ip: bool,
    /// Set when the approval request could not be delivered to the channel at
    /// all (Telegram refused the token, the chat is gone, the send timed out).
    ///
    /// Without it a delivery failure and a human who never pressed the button
    /// look identical: the broker reports "nobody answered", which is wrong and
    /// sends the operator looking for a missing message that was never sent.
    pub delivery_error: Option<String>,
    /// Set when the one reminder for this card was sent, so a sweeper tick
    /// cannot repeat it every second.
    pub reminded_at: Option<DateTime<Utc>>,
    /// Retry time after a failed reminder delivery. The card stays pending;
    /// only the notification is delayed, so a Telegram 429 cannot turn this
    /// into a 1 Hz loop.
    pub reminder_retry_at: Option<DateTime<Utc>>,
    /// Built once when the session is approved; `None` until then.
    pub lease: Option<Arc<LeaseRecord>>,
    /// Serializes envelope construction across concurrent `status` polls.
    pub build_gate: Arc<tokio::sync::Mutex<()>>,
}

impl SessionRecord {
    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        now >= self.expires_at && !self.state.is_terminal()
    }

    /// Drops key material and any cached envelope. Idempotent.
    pub fn wipe_payload(&mut self) {
        self.sk_s = None;
        if let SessionState::Approved { envelope, .. } = &mut self.state {
            *envelope = None;
        }
        self.lease = None;
    }
}

impl std::fmt::Debug for SessionRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionRecord")
            .field("id", &self.id)
            .field("client_id", &self.client_id)
            .field("state", &self.state.name())
            .field("approval_ref", &self.approval_ref)
            .field("peer_ip", &self.peer_ip)
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

pub struct SessionStore {
    map: DashMap<SessionId, Arc<Mutex<SessionRecord>>>,
    by_approval_ref: DashMap<ApprovalRef, SessionId>,
    pending: DashMap<ClientId, AtomicU8>,
}

impl Default for SessionStore {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionStore {
    pub fn new() -> Self {
        Self {
            map: DashMap::new(),
            by_approval_ref: DashMap::new(),
            pending: DashMap::new(),
        }
    }

    /// Atomically reserves one pending slot. Returns `false` when the profile is
    /// already at `max_pending`.
    pub fn reserve_pending(&self, client_id: &ClientId, max: u8) -> bool {
        let counter = self
            .pending
            .entry(client_id.clone())
            .or_insert_with(|| AtomicU8::new(0));
        let mut current = counter.load(Ordering::Acquire);
        loop {
            if current >= max {
                return false;
            }
            match counter.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(observed) => current = observed,
            }
        }
    }

    pub fn release_pending(&self, client_id: &ClientId) {
        if let Some(counter) = self.pending.get(client_id) {
            let mut current = counter.load(Ordering::Acquire);
            loop {
                if current == 0 {
                    return;
                }
                match counter.compare_exchange_weak(
                    current,
                    current - 1,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => return,
                    Err(observed) => current = observed,
                }
            }
        }
    }

    pub fn pending_count(&self, client_id: &ClientId) -> u8 {
        self.pending
            .get(client_id)
            .map(|c| c.load(Ordering::Acquire))
            .unwrap_or(0)
    }

    pub fn insert(&self, record: SessionRecord) -> Arc<Mutex<SessionRecord>> {
        let id = record.id;
        let approval_ref = record.approval_ref;
        let record = Arc::new(Mutex::new(record));
        self.map.insert(id, record.clone());
        self.by_approval_ref.insert(approval_ref, id);
        record
    }

    pub fn get(&self, id: &SessionId) -> Option<Arc<Mutex<SessionRecord>>> {
        self.map.get(id).map(|entry| entry.value().clone())
    }

    pub fn get_by_approval_ref(
        &self,
        approval_ref: &ApprovalRef,
    ) -> Option<Arc<Mutex<SessionRecord>>> {
        let id = *self.by_approval_ref.get(approval_ref)?.value();
        self.get(&id)
    }

    /// Cancels the client's pending handshake, if any, and returns its approval
    /// refs so the caller can withdraw the Telegram cards.
    ///
    /// A new request supersedes an old one: with a 15-minute approval window,
    /// leaving the old card pending would make `max_pending_sessions` reject
    /// every new attempt until that window closed.
    pub fn cancel_pending_for(&self, client_id: &ClientId) -> Vec<ApprovalRef> {
        self.cancel_where(|record| {
            &record.client_id == client_id && matches!(record.state, SessionState::Pending)
        })
    }

    /// Cancels every session matching `predicate` and returns their approval
    /// refs so the caller can update Telegram after the locks are released.
    pub fn cancel_where(&self, predicate: impl Fn(&SessionRecord) -> bool) -> Vec<ApprovalRef> {
        let mut cancelled = Vec::new();
        for entry in self.map.iter() {
            let session = entry.value();
            let mut guard = match session.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            if !predicate(&guard) {
                continue;
            }
            match guard.state {
                SessionState::Pending | SessionState::Approved { .. } => {
                    let approval_ref = guard.approval_ref;
                    guard.state = SessionState::Cancelled;
                    guard.wipe_payload();
                    self.release_pending(&guard.client_id);
                    cancelled.push(approval_ref);
                }
                _ => {}
            }
        }
        cancelled
    }

    /// Expires due sessions and drops old terminal records.
    ///
    /// Returns `(approval_ref, was_approved)` for sessions that just expired.
    pub fn sweep(&self, now: DateTime<Utc>, retention: Duration) -> Vec<(ApprovalRef, bool)> {
        let mut expired = Vec::new();
        let mut stale = Vec::new();

        for entry in self.map.iter() {
            let session = entry.value();
            let mut guard = match session.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            if guard.state.is_terminal() {
                if now > guard.expires_at + retention {
                    stale.push((*entry.key(), guard.approval_ref));
                }
                continue;
            }
            if now >= guard.expires_at {
                let was_approved = matches!(guard.state, SessionState::Approved { .. });
                let approval_ref = guard.approval_ref;
                guard.state = SessionState::Expired;
                guard.wipe_payload();
                self.release_pending(&guard.client_id);
                expired.push((approval_ref, was_approved));
            }
        }

        for (id, approval_ref) in stale {
            self.map.remove(&id);
            self.by_approval_ref.remove(&approval_ref);
        }
        expired
    }

    /// Pending sessions whose reminder is due. The caller owns the per-profile
    /// reminder window; the store only knows the state. `now` also drives the
    /// retry spacing after a failed delivery.
    pub fn pending_without_reminder(
        &self,
        now: DateTime<Utc>,
    ) -> Vec<(ApprovalRef, ClientId, DateTime<Utc>)> {
        self.map
            .iter()
            .filter_map(|entry| {
                let guard = match entry.value().lock() {
                    Ok(guard) => guard,
                    Err(poisoned) => poisoned.into_inner(),
                };
                (matches!(guard.state, SessionState::Pending)
                    && guard.reminded_at.is_none()
                    && guard.reminder_retry_at.is_none_or(|at| at <= now))
                .then(|| {
                    (
                        guard.approval_ref,
                        guard.client_id.clone(),
                        guard.expires_at,
                    )
                })
            })
            .collect()
    }

    /// Marks the reminder as sent so the sweeper cannot repeat it every tick.
    pub fn mark_reminded(&self, approval_ref: &ApprovalRef, now: DateTime<Utc>) {
        let Some(session_id) = self.by_approval_ref.get(approval_ref).map(|id| *id.value()) else {
            return;
        };
        if let Some(entry) = self.map.get(&session_id) {
            if let Ok(mut guard) = entry.value().lock() {
                guard.reminded_at = Some(now);
                guard.reminder_retry_at = None;
            }
        }
    }

    /// Clears the reminder mark after a failed delivery, so the next tick can
    /// retry — but only after a pause: a Telegram 429 without backoff turned
    /// this into a 1 Hz retry loop.
    pub fn clear_reminded(&self, approval_ref: &ApprovalRef, now: DateTime<Utc>) {
        let Some(session_id) = self.by_approval_ref.get(approval_ref).map(|id| *id.value()) else {
            return;
        };
        if let Some(entry) = self.map.get(&session_id) {
            if let Ok(mut guard) = entry.value().lock() {
                guard.reminded_at = None;
                guard.reminder_retry_at = Some(now + Duration::seconds(60));
            }
        }
    }

    /// Removes the token of a session whose envelope was acked.
    pub fn mark_consumed(&self, record: &mut SessionRecord) {
        record.state = SessionState::Consumed;
        record.wipe_payload();
        self.release_pending(&record.client_id);
    }
}

/// Everything the server needs to build one envelope, captured under the lock.
pub struct ApprovalContext {
    pub client_id: ClientId,
    pub session_id: SessionId,
    pub approval_ref: ApprovalRef,
    pub pk_c: [u8; 32],
    pub pk_s: [u8; 32],
    pub kdf_salt: [u8; 32],
}

impl ApprovalContext {
    pub fn from_record(record: &SessionRecord) -> Self {
        Self {
            client_id: record.client_id.clone(),
            session_id: record.id,
            approval_ref: record.approval_ref,
            pk_c: record.pk_c,
            pk_s: record.pk_s,
            kdf_salt: record.kdf_salt,
        }
    }
}

/// Direct secrets plus the metadata that must never reach the client payload.
pub struct EnvelopeSecrets {
    pub direct: BTreeMap<String, SecretString>,
    pub proxy: BTreeMap<String, SecretString>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration as ChronoDuration;
    use getrandom::SysRng;
    use rand_core::UnwrapErr;

    fn record(client_id: &ClientId, state: SessionState, ttl_seconds: i64) -> SessionRecord {
        let now = Utc::now();
        SessionRecord {
            id: SessionId::generate(),
            client_id: client_id.clone(),
            state,
            build_gate: Arc::new(tokio::sync::Mutex::new(())),
            pk_c: [1u8; 32],
            sk_s: Some(StaticSecret::random_from_rng(&mut UnwrapErr(SysRng))),
            pk_s: [2u8; 32],
            kdf_salt: [3u8; 32],
            approval_ref: ApprovalRef::generate(),
            peer_ip: "203.0.113.9".parse().unwrap(),
            hostname: Some("WIN-DC01".to_string()),
            platform: Some("windows".to_string()),
            created_at: now,
            expires_at: now + ChronoDuration::seconds(ttl_seconds),
            vault_direct_count: 1,
            vault_proxy_count: 1,
            vault_generation: 1,
            lease_ttl_seconds: 28_800,
            bind_lease_to_ip: true,
            delivery_error: None,
            reminded_at: None,
            reminder_retry_at: None,
            lease: None,
        }
    }

    fn client() -> ClientId {
        ClientId::parse("hermes-win-prod-01").unwrap()
    }

    #[test]
    fn pending_slots_are_cas_reserved() {
        let store = SessionStore::new();
        let id = client();
        assert!(store.reserve_pending(&id, 1));
        assert!(!store.reserve_pending(&id, 1));
        store.release_pending(&id);
        assert_eq!(store.pending_count(&id), 0);
        assert!(store.reserve_pending(&id, 1));
    }

    #[test]
    fn sweeper_expires_and_releases_pending() {
        let store = Arc::new(SessionStore::new());
        let id = client();
        assert!(store.reserve_pending(&id, 1));
        let record = record(&id, SessionState::Pending, 30);
        let session_id = record.id;
        let approval_ref = record.approval_ref;
        store.insert(record);

        let expired = store.sweep(
            Utc::now() + ChronoDuration::seconds(31),
            ChronoDuration::seconds(300),
        );
        assert_eq!(expired, vec![(approval_ref, false)]);
        assert_eq!(store.pending_count(&id), 0);

        let stored = store.get(&session_id).unwrap();
        let guard = stored.lock().unwrap();
        assert_eq!(guard.state, SessionState::Expired);
        assert!(guard.sk_s.is_none());
    }

    #[test]
    fn approved_session_keeps_envelope_until_consumed() {
        let store = Arc::new(SessionStore::new());
        let id = client();
        assert!(store.reserve_pending(&id, 1));
        let envelope = EncryptedEnvelope {
            v: 1,
            alg: "AES-256-GCM".to_string(),
            nonce: "AAAAAAAAAAAAAAAA".to_string(),
            aad: "AA".to_string(),
            ciphertext: "AA".to_string(),
        };
        let record = record(
            &id,
            SessionState::Approved {
                decided_at: Utc::now(),
                envelope: Some(envelope.clone()),
            },
            120,
        );
        let session_id = record.id;
        store.insert(record);

        let stored = store.get(&session_id).unwrap();
        let mut guard = stored.lock().unwrap();
        if let SessionState::Approved {
            envelope: cached, ..
        } = &guard.state
        {
            assert_eq!(cached.as_ref(), Some(&envelope));
        } else {
            panic!("expected approved");
        }
        store.mark_consumed(&mut guard);
        assert_eq!(guard.state, SessionState::Consumed);
        assert!(matches!(guard.state, SessionState::Consumed));
        drop(guard);
        assert_eq!(store.pending_count(&id), 0);
    }

    #[test]
    fn cancel_where_returns_refs_and_releases_slots() {
        let store = Arc::new(SessionStore::new());
        let id = client();
        assert!(store.reserve_pending(&id, 2));
        assert!(store.reserve_pending(&id, 2));
        let first = record(&id, SessionState::Pending, 120);
        let second = record(&id, SessionState::Pending, 120);
        let (first_ref, second_ref) = (first.approval_ref, second.approval_ref);
        store.insert(first);
        store.insert(second);

        let cancelled = store.cancel_where(|r| r.client_id == id);
        assert_eq!(cancelled.len(), 2);
        assert!(cancelled.contains(&first_ref));
        assert!(cancelled.contains(&second_ref));
        assert_eq!(store.pending_count(&id), 0);
        assert!(store.cancel_where(|r| r.client_id == id).is_empty());
    }

    #[test]
    fn a_reminder_is_claimed_once_and_cleared_on_failure() {
        let store = Arc::new(SessionStore::new());
        let id = client();
        let record = record(&id, SessionState::Pending, 600);
        let approval_ref = record.approval_ref;
        store.insert(record);

        let now = Utc::now();
        let pending = store.pending_without_reminder(now);
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].0, approval_ref);

        store.mark_reminded(&approval_ref, now);
        assert!(store.pending_without_reminder(now).is_empty());

        // A failed Telegram send re-arms the reminder after a pause, not on the
        // next 1-second tick: a 429 loop is worse than one lost reminder.
        store.clear_reminded(&approval_ref, now);
        assert!(store.pending_without_reminder(now).is_empty());
        assert_eq!(
            store
                .pending_without_reminder(now + Duration::seconds(61))
                .len(),
            1
        );
    }

    #[test]
    fn terminal_records_are_pruned_after_retention() {
        let store = Arc::new(SessionStore::new());
        let id = client();
        let record = record(&id, SessionState::Cancelled, 0);
        let session_id = record.id;
        store.insert(record);
        store.sweep(
            Utc::now() + ChronoDuration::seconds(301),
            ChronoDuration::seconds(300),
        );
        assert!(store.get(&session_id).is_none());
    }
}
