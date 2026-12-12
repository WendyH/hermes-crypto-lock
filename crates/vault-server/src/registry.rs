//! Immutable tenant registry, swapped atomically on `SIGHUP`/file change.
//!
//! Lookup by token hash avoids iterating profiles on the hot path; the caller
//! still compares the digest in constant time with a dummy value when the hash
//! is unknown.

use std::collections::HashMap;
use std::sync::Arc;

use hcl_config::{ClientProfile, ServerConfig};
use hcl_core::ids::ClientId;
use hcl_core::token::{hash_auth_token, TokenHash};

pub struct ProfileEntry {
    pub config: ClientProfile,
    pub auth_token_hash: [u8; 32],
}

impl ProfileEntry {
    pub fn client_id(&self) -> &ClientId {
        &self.config.client_id
    }
}

pub struct ClientRegistry {
    revision: u64,
    by_id: HashMap<ClientId, Arc<ProfileEntry>>,
    by_token_hash: HashMap<[u8; 32], Arc<ProfileEntry>>,
}

impl ClientRegistry {
    pub fn build(config: &ServerConfig, revision: u64) -> Result<Self, String> {
        let mut by_id = HashMap::with_capacity(config.clients.len());
        let mut by_token_hash = HashMap::with_capacity(config.clients.len());
        for profile in &config.clients {
            let parsed = TokenHash::parse(&profile.auth_token_hash)
                .map_err(|e| format!("{}: {e}", profile.client_id))?;
            let entry = Arc::new(ProfileEntry {
                config: profile.clone(),
                auth_token_hash: *parsed.as_bytes(),
            });
            if by_id
                .insert(profile.client_id.clone(), entry.clone())
                .is_some()
            {
                return Err(format!("duplicate client_id {}", profile.client_id));
            }
            by_token_hash.insert(*parsed.as_bytes(), entry);
        }
        Ok(Self {
            revision,
            by_id,
            by_token_hash,
        })
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn get(&self, client_id: &ClientId) -> Option<Arc<ProfileEntry>> {
        self.by_id.get(client_id).cloned()
    }

    pub fn by_token_hash(&self, hash: &[u8; 32]) -> Option<Arc<ProfileEntry>> {
        self.by_token_hash.get(hash).cloned()
    }

    /// Convenience for admin checks; the request path uses `by_token_hash` so
    /// the dummy comparison can run on a miss.
    pub fn by_auth_token(&self, token: &str) -> Option<Arc<ProfileEntry>> {
        self.by_token_hash(&hash_auth_token(token))
    }

    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }

    pub fn entries(&self) -> impl Iterator<Item = &Arc<ProfileEntry>> {
        self.by_id.values()
    }
}
