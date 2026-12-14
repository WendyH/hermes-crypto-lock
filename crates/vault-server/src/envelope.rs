//! Builds the single encrypted envelope for an approved session.
//!
//! Runs on a blocking thread: it reads and decrypts the vault, derives the
//! session key, allocates the lease and reseals the payload under the client's
//! one-time X25519 key. Every plaintext buffer is zeroized on the way out.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;

use chrono::{Duration, Utc};
use hcl_config::UpstreamRoute;
use hcl_core::crypto::{
    build_session_aad, derive_session_key, diffie_hellman_static, encrypt_envelope,
};
use hcl_core::ids::{ApprovalRef, ClientId, SessionId};
use hcl_core::payload::{ProxyLease, SessionPayload};
use hcl_core::token::{generate_lease_token, hash_lease_token};
use hcl_core::vault::VaultHeader;
use hcl_core::wire::EncryptedEnvelope;
use secrecy::SecretString;
use x25519_dalek::StaticSecret;
use zeroize::Zeroizing;

use crate::lease::LeaseRecord;
use crate::session::SessionRecord;
use crate::vault::{self, VaultLoadError};

pub struct EnvelopeInput {
    pub client_id: ClientId,
    pub session_id: SessionId,
    pub approval_ref: ApprovalRef,
    pub pk_c: [u8; 32],
    pub pk_s: [u8; 32],
    pub kdf_salt: [u8; 32],
    pub sk_s: StaticSecret,
    pub vault_path: PathBuf,
    pub master_key: [u8; 32],
    pub expected_direct: u16,
    pub expected_proxy: u16,
    pub expected_generation: u32,
    pub proxy_routes: BTreeMap<String, UpstreamRoute>,
    pub public_base_url: String,
    pub lease_ttl_seconds: u32,
    pub bind_lease_to_ip: bool,
    pub peer_ip: IpAddr,
}

impl EnvelopeInput {
    #[allow(clippy::too_many_arguments)]
    pub fn from_record(
        record: &SessionRecord,
        sk_s: StaticSecret,
        vault_path: PathBuf,
        master_key: [u8; 32],
        proxy_routes: BTreeMap<String, UpstreamRoute>,
        public_base_url: String,
    ) -> Self {
        Self {
            client_id: record.client_id.clone(),
            session_id: record.id,
            approval_ref: record.approval_ref,
            pk_c: record.pk_c,
            pk_s: record.pk_s,
            kdf_salt: record.kdf_salt,
            sk_s,
            vault_path,
            master_key,
            expected_direct: record.vault_direct_count,
            expected_proxy: record.vault_proxy_count,
            expected_generation: record.vault_generation,
            proxy_routes,
            public_base_url,
            lease_ttl_seconds: record.lease_ttl_seconds,
            bind_lease_to_ip: record.bind_lease_to_ip,
            peer_ip: record.peer_ip,
        }
    }
}

pub struct EnvelopeOutput {
    pub envelope: EncryptedEnvelope,
    pub lease: Option<Arc<LeaseRecord>>,
}

#[derive(Debug, thiserror::Error)]
pub enum EnvelopeError {
    #[error("vault: {0}")]
    Vault(#[from] VaultLoadError),
    #[error("vault changed since init (direct {direct}, proxy {proxy}, generation {generation})")]
    VaultChanged {
        direct: u16,
        proxy: u16,
        generation: u32,
    },
    #[error("route {0} references a proxy secret missing from the vault")]
    MissingProxySecret(String),
    #[error("session crypto: {0}")]
    Crypto(#[from] hcl_core::crypto::CryptoError),
    #[error("payload serialization: {0}")]
    Json(#[from] serde_json::Error),
}

pub fn build(input: EnvelopeInput) -> Result<EnvelopeOutput, EnvelopeError> {
    let (header, plaintext) = vault::load(&input.vault_path, &input.master_key, &input.client_id)?;
    check_generation(&header, &plaintext, &input)?;

    // Only referenced proxy secrets are copied into the lease; unrelated vault
    // entries never enter the proxy's memory.
    let mut lease_secrets = BTreeMap::new();
    for (name, route) in &input.proxy_routes {
        let secret = plaintext
            .proxy_secrets
            .get(&route.secret_key)
            .cloned()
            .ok_or_else(|| EnvelopeError::MissingProxySecret(name.clone()))?;
        lease_secrets.insert(route.secret_key.clone(), SecretString::from(secret));
    }

    let now = Utc::now();
    let has_routes = !input.proxy_routes.is_empty();
    let lease_expires_at =
        has_routes.then(|| now + Duration::seconds(input.lease_ttl_seconds as i64));

    let (lease_token, lease) = if has_routes {
        let token = generate_lease_token();
        let record = Arc::new(LeaseRecord {
            client_id: input.client_id.clone(),
            approval_ref: input.approval_ref,
            peer_ip: input.peer_ip,
            bind_to_ip: input.bind_lease_to_ip,
            expires_at: std::sync::Mutex::new(
                lease_expires_at.expect("lease expiry for proxy routes"),
            ),
            chain_started_at: now,
            last_notice_at: std::sync::atomic::AtomicI64::new(0),
            expiry_notified: std::sync::atomic::AtomicBool::new(false),
            revoked: std::sync::atomic::AtomicBool::new(false),
            proxy_secrets: lease_secrets,
            token_hash: hash_lease_token(&token),
        });
        (Some(Zeroizing::new(token)), Some(record))
    } else {
        (None, None)
    };

    let proxies = match &lease_token {
        Some(token) => input
            .proxy_routes
            .iter()
            .map(|(name, route)| {
                // The consumer appends the upstream path to `base_url`, so the
                // route prefix must be part of it. Without this the documented
                // `.../proxy/openai/v1` becomes `.../proxy/openai` and every
                // request is rejected with `route_not_allowed`.
                let base = input.public_base_url.trim_end_matches('/');
                let prefix = route.path_prefix.trim_end_matches('/');
                (
                    name.clone(),
                    ProxyLease {
                        base_url: format!("{base}/proxy/{name}{prefix}"),
                        lease_token: token.to_string(),
                    },
                )
            })
            .collect(),
        None => BTreeMap::new(),
    };

    let payload = SessionPayload {
        client_id: input.client_id.clone(),
        issued_at: now,
        lease_expires_at,
        proxies,
        schema_version: SessionPayload::SCHEMA_VERSION,
        secrets: plaintext.direct_secrets.clone(),
        session_id: input.session_id,
    };
    let mut plaintext_json = Zeroizing::new(Vec::with_capacity(512));
    serde_json::to_writer(&mut *plaintext_json, &payload)?;
    drop(payload);

    let shared = diffie_hellman_static(&input.sk_s, &input.pk_c)?;
    let kek = derive_session_key(shared.as_bytes(), &input.kdf_salt, &input.client_id)?;
    let aad = build_session_aad(
        &input.client_id,
        &input.session_id,
        &input.pk_c,
        &input.pk_s,
        &input.kdf_salt,
    );
    let envelope = encrypt_envelope(&kek, &plaintext_json, &aad)?;
    // `input.sk_s`, `plaintext_json`, `kek` and `shared` zeroize on drop.
    Ok(EnvelopeOutput { envelope, lease })
}

fn check_generation(
    header: &VaultHeader,
    plaintext: &hcl_core::vault::VaultPlaintext,
    input: &EnvelopeInput,
) -> Result<(), EnvelopeError> {
    let changed = header.direct_count != input.expected_direct
        || header.proxy_count != input.expected_proxy
        || header.generation != input.expected_generation
        || plaintext.generation != input.expected_generation;
    if changed {
        return Err(EnvelopeError::VaultChanged {
            direct: header.direct_count,
            proxy: header.proxy_count,
            generation: header.generation,
        });
    }
    Ok(())
}
