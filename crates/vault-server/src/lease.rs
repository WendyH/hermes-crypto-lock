//! Active proxy leases. A lease is independent of the handshake session: it
//! keeps working after `consumed` until `expires_at` or an explicit revoke.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Duration, Utc};
use dashmap::DashMap;
use hcl_core::ids::{ApprovalRef, ClientId};
use secrecy::SecretString;

pub struct LeaseRecord {
    pub client_id: ClientId,
    pub approval_ref: ApprovalRef,
    pub peer_ip: IpAddr,
    pub bind_to_ip: bool,
    /// Mutable because a continuous renewal extends it in place: the lease
    /// token stays the same, so the client keeps using the proxy without a
    /// new envelope.
    pub expires_at: Mutex<DateTime<Utc>>,
    /// When this uninterrupted chain of leases started (set at approval).
    /// Cleared only by a new approval, never by a renewal.
    pub chain_started_at: DateTime<Utc>,
    /// Unix seconds of the last "extended automatically" notice (`0` = never).
    pub last_notice_at: AtomicI64,
    /// Set once when the expiry was already reported to the approval channel.
    /// The record itself stays for `lease_retention` so the broker can tell
    /// "expired" from "revoked / unknown".
    pub expiry_notified: AtomicBool,
    pub revoked: AtomicBool,
    /// Only the routes' secrets are kept, not the whole vault.
    pub proxy_secrets: BTreeMap<String, SecretString>,
    pub token_hash: [u8; 32],
}

impl LeaseRecord {
    pub fn expires_at(&self) -> DateTime<Utc> {
        *self
            .expires_at
            .lock()
            .unwrap_or_else(|err| err.into_inner())
    }

    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        now >= self.expires_at()
    }

    /// End of the continuous chain under `chain_ttl` seconds.
    pub fn chain_expires_at(&self, chain_ttl_seconds: u64) -> DateTime<Utc> {
        self.chain_started_at + Duration::seconds(chain_ttl_seconds as i64)
    }

    /// Moves the expiry forward, never backwards. Returns the effective value.
    pub fn extend(&self, new_expiry: DateTime<Utc>) -> DateTime<Utc> {
        let mut guard = self
            .expires_at
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if new_expiry > *guard {
            *guard = new_expiry;
        }
        *guard
    }

    pub fn notice_due(&self, now: DateTime<Utc>, interval_seconds: u64) -> bool {
        if interval_seconds == 0 {
            return false;
        }
        let last = self.last_notice_at.load(Ordering::Acquire);
        if last == 0 {
            return true;
        }
        now.timestamp() - last >= interval_seconds as i64
    }

    pub fn mark_notice(&self, now: DateTime<Utc>) {
        self.last_notice_at
            .store(now.timestamp(), Ordering::Release);
    }

    pub fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::Acquire)
    }

    pub fn revoke(&self) {
        self.revoked.store(true, Ordering::Release);
    }

    pub fn check(&self, now: DateTime<Utc>, peer_ip: IpAddr) -> LeaseCheck {
        if self.is_revoked() || self.is_expired(now) {
            return LeaseCheck::ExpiredOrRevoked;
        }
        if self.bind_to_ip && peer_ip != self.peer_ip {
            return LeaseCheck::IpMismatch;
        }
        LeaseCheck::Active
    }
}

impl std::fmt::Debug for LeaseRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LeaseRecord")
            .field("client_id", &self.client_id)
            .field("approval_ref", &self.approval_ref)
            .field("peer_ip", &self.peer_ip)
            .field("bind_to_ip", &self.bind_to_ip)
            .field("expires_at", &self.expires_at())
            .field("chain_started_at", &self.chain_started_at)
            .field("revoked", &self.is_revoked())
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeaseCheck {
    Active,
    ExpiredOrRevoked,
    IpMismatch,
}

#[derive(Default)]
pub struct LeaseStore {
    by_token_hash: DashMap<[u8; 32], Arc<LeaseRecord>>,
    by_approval_ref: DashMap<ApprovalRef, [u8; 32]>,
}

impl LeaseStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, lease: Arc<LeaseRecord>) {
        self.by_approval_ref
            .insert(lease.approval_ref, lease.token_hash);
        self.by_token_hash.insert(lease.token_hash, lease);
    }

    pub fn get(&self, token_hash: &[u8; 32]) -> Option<Arc<LeaseRecord>> {
        self.by_token_hash
            .get(token_hash)
            .map(|entry| entry.value().clone())
    }

    pub fn get_by_approval_ref(&self, approval_ref: &ApprovalRef) -> Option<Arc<LeaseRecord>> {
        let hash = *self.by_approval_ref.get(approval_ref)?.value();
        self.get(&hash)
    }

    pub fn revoke_by_approval_ref(&self, approval_ref: &ApprovalRef) -> bool {
        match self.get_by_approval_ref(approval_ref) {
            Some(lease) => {
                lease.revoke();
                true
            }
            None => false,
        }
    }

    /// Revokes every lease of a client (profile removed, disabled, or token
    /// rotated). Returns how many were still active.
    pub fn revoke_client(&self, client_id: &ClientId) -> usize {
        let mut revoked = 0;
        for entry in self.by_token_hash.iter() {
            if entry.value().client_id == *client_id && !entry.value().is_revoked() {
                entry.value().revoke();
                revoked += 1;
            }
        }
        revoked
    }

    /// Removes leases past `expires_at + retention`, dropping their secrets.
    ///
    /// An expired lease is kept as a tombstone for `retention`, because the
    /// broker must be able to tell "expired" (re-armable) from "revoked" and
    /// "unknown" (a server restart). Removing it at once made expiry look like
    /// a revoke on `GET /lease/status`, and the broker then zeroized the
    /// bootstrap secret that the whole recovery path depends on.
    ///
    /// Returns `(leases that just expired, leases that were dropped)`.
    pub fn sweep(
        &self,
        now: DateTime<Utc>,
        retention: Duration,
    ) -> (Vec<ApprovalRef>, Vec<ApprovalRef>) {
        let mut expired = Vec::new();
        let mut removed = Vec::new();
        self.by_token_hash.retain(|_, lease| {
            if !lease.is_expired(now) {
                return true;
            }
            if !lease.expiry_notified.swap(true, Ordering::AcqRel) {
                expired.push(lease.approval_ref);
            }
            if now >= lease.expires_at() + retention {
                removed.push(lease.approval_ref);
                false
            } else {
                true
            }
        });
        for approval_ref in &removed {
            self.by_approval_ref.remove(approval_ref);
        }
        (expired, removed)
    }

    pub fn len(&self) -> usize {
        self.by_token_hash.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_token_hash.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration as ChronoDuration;
    use std::collections::BTreeMap;

    fn lease(client_id: &str, ttl_seconds: i64, bind_to_ip: bool) -> Arc<LeaseRecord> {
        let token_hash = hcl_core::token::hash_lease_token(&format!("hcl_lease_test_{client_id}"));
        Arc::new(LeaseRecord {
            client_id: ClientId::parse(client_id).unwrap(),
            approval_ref: ApprovalRef::generate(),
            peer_ip: "203.0.113.9".parse().unwrap(),
            bind_to_ip,
            expires_at: std::sync::Mutex::new(Utc::now() + ChronoDuration::seconds(ttl_seconds)),
            chain_started_at: chrono::Utc::now(),
            last_notice_at: std::sync::atomic::AtomicI64::new(0),
            expiry_notified: AtomicBool::new(false),
            revoked: AtomicBool::new(false),
            proxy_secrets: BTreeMap::from([(
                "OPENAI_API_KEY".to_string(),
                SecretString::from("sk-test".to_string()),
            )]),
            token_hash,
        })
    }

    #[test]
    fn active_lease_checks_ip_and_state() {
        let store = LeaseStore::new();
        let record = lease("hermes-win-prod-01", 300, true);
        let hash = record.token_hash;
        store.insert(record);
        let found = store.get(&hash).unwrap();
        assert_eq!(
            found.check(Utc::now(), "203.0.113.9".parse().unwrap()),
            LeaseCheck::Active
        );
        assert_eq!(
            found.check(Utc::now(), "203.0.113.10".parse().unwrap()),
            LeaseCheck::IpMismatch
        );
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn unbound_lease_ignores_ip() {
        let record = lease("hermes-win-prod-01", 300, false);
        assert_eq!(
            record.check(Utc::now(), "198.51.100.1".parse().unwrap()),
            LeaseCheck::Active
        );
    }

    #[test]
    fn revoke_by_approval_ref_flips_the_flag() {
        let store = LeaseStore::new();
        let record = lease("hermes-win-prod-01", 300, true);
        let approval_ref = record.approval_ref;
        let hash = record.token_hash;
        store.insert(record);
        assert!(store.revoke_by_approval_ref(&approval_ref));
        assert_eq!(
            store
                .get(&hash)
                .unwrap()
                .check(Utc::now(), "203.0.113.9".parse().unwrap()),
            LeaseCheck::ExpiredOrRevoked
        );
        assert!(!store.revoke_by_approval_ref(&ApprovalRef::generate()));
    }

    #[test]
    fn revoke_client_only_touches_its_leases() {
        let store = LeaseStore::new();
        let mine = lease("hermes-win-prod-01", 300, true);
        let other = lease("hermes-win-prod-02", 300, true);
        let mine_hash = mine.token_hash;
        let other_hash = other.token_hash;
        store.insert(mine);
        store.insert(other);
        assert_eq!(
            store.revoke_client(&ClientId::parse("hermes-win-prod-01").unwrap()),
            1
        );
        assert!(store.get(&mine_hash).unwrap().is_revoked());
        assert!(!store.get(&other_hash).unwrap().is_revoked());
    }

    #[test]
    fn sweeper_keeps_an_expired_tombstone_then_removes_it() {
        let store = LeaseStore::new();
        let record = lease("hermes-win-prod-01", 0, true);
        let approval_ref = record.approval_ref;
        store.insert(record);

        // First tick: the lease is expired but still answers "expired" (a
        // tombstone), because the broker polls once per lease_check and must
        // not see "unknown" — that would look like a revoke.
        let (expired, removed) = store.sweep(Utc::now(), ChronoDuration::seconds(3_600));
        assert_eq!(expired, vec![approval_ref]);
        assert!(removed.is_empty());
        assert!(store.get_by_approval_ref(&approval_ref).is_some());

        // The expiry is announced only once.
        let (again, _) = store.sweep(Utc::now(), ChronoDuration::seconds(3_600));
        assert!(again.is_empty());

        // Past the retention the record is gone.
        let (_, removed) = store.sweep(
            Utc::now() + ChronoDuration::seconds(3_601),
            ChronoDuration::seconds(3_600),
        );
        assert_eq!(removed, vec![approval_ref]);
        assert!(store.is_empty());
        assert!(store.get_by_approval_ref(&approval_ref).is_none());
    }
}
