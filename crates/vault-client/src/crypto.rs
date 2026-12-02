//! Client side of the session handshake: X25519, HKDF, AES-256-GCM.

use hcl_core::base64url;
use hcl_core::crypto::{
    build_session_aad, decrypt_envelope, derive_session_key, diffie_hellman_static, static_keypair,
};
use hcl_core::ids::ClientId;
use hcl_core::payload::SessionPayload;
use hcl_core::wire::{SessionInitResponse, ENVELOPE_VERSION};
use x25519_dalek::StaticSecret;

use crate::api::ClientError;

pub struct ClientKeypair {
    secret: StaticSecret,
    public: [u8; 32],
}

impl ClientKeypair {
    pub fn generate() -> Self {
        let (secret, public) = static_keypair();
        Self { secret, public }
    }

    pub fn public_base64url(&self) -> String {
        base64url::encode(&self.public)
    }
}

pub struct OpenedEnvelope {
    pub payload: SessionPayload,
}

pub fn open(
    keypair: &ClientKeypair,
    client_id: &ClientId,
    init: &SessionInitResponse,
    envelope: &hcl_core::wire::EncryptedEnvelope,
) -> Result<OpenedEnvelope, ClientError> {
    if init.kdf.alg != hcl_core::wire::KDF_HKDF_SHA256 {
        return Err(ClientError::Crypto(format!(
            "unsupported KDF `{}`",
            init.kdf.alg
        )));
    }
    if init.aead != hcl_core::wire::AEAD_AES_256_GCM {
        return Err(ClientError::Crypto(format!(
            "unsupported AEAD `{}`",
            init.aead
        )));
    }
    if envelope.v != ENVELOPE_VERSION {
        return Err(ClientError::Crypto("unsupported envelope version".into()));
    }
    let server_public = base64url::decode_array::<32>(&init.server_public_key)
        .map_err(|err| ClientError::Crypto(format!("invalid server public key: {err}")))?;
    let salt = base64url::decode_array::<32>(&init.kdf.salt)
        .map_err(|err| ClientError::Crypto(format!("invalid KDF salt: {err}")))?;
    let shared = diffie_hellman_static(&keypair.secret, &server_public)
        .map_err(|err| ClientError::Crypto(format!("key agreement failed: {err}")))?;
    let kek = derive_session_key(shared.as_bytes(), &salt, client_id)
        .map_err(|err| ClientError::Crypto(format!("KDF failed: {err}")))?;
    let aad = build_session_aad(
        client_id,
        &init.session_id,
        &keypair.public,
        &server_public,
        &salt,
    );
    let plaintext = decrypt_envelope(&kek, envelope, &aad)
        .map_err(|err| ClientError::Crypto(format!("envelope rejected: {err}")))?;
    let payload: SessionPayload = serde_json::from_slice(&plaintext)
        .map_err(|err| ClientError::Crypto(format!("payload is malformed: {err}")))?;
    if payload.schema_version != SessionPayload::SCHEMA_VERSION {
        return Err(ClientError::Crypto(format!(
            "unsupported payload schema {}",
            payload.schema_version
        )));
    }
    if payload.session_id != init.session_id || payload.client_id != *client_id {
        return Err(ClientError::Crypto(
            "payload identity does not match the session".into(),
        ));
    }
    Ok(OpenedEnvelope { payload })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use hcl_core::crypto::{
        build_session_aad, derive_session_key, encrypt_envelope, static_keypair,
    };
    use hcl_core::ids::SessionId;
    use std::collections::BTreeMap;

    #[test]
    fn opens_an_envelope_built_by_the_server_side_primitives() {
        let (server_secret, server_public) = static_keypair();
        let client = ClientKeypair::generate();
        let client_id = ClientId::parse("tenant-a").unwrap();
        let session_id = SessionId::generate();
        let salt = [3u8; 32];
        let shared = diffie_hellman_static(&server_secret, &client.public).unwrap();
        let kek = derive_session_key(shared.as_bytes(), &salt, &client_id).unwrap();
        let payload = SessionPayload {
            client_id: client_id.clone(),
            issued_at: Utc::now(),
            lease_expires_at: None,
            proxies: BTreeMap::new(),
            schema_version: SessionPayload::SCHEMA_VERSION,
            secrets: [("LOCAL_TOKEN".to_string(), "s3cret".to_string())]
                .into_iter()
                .collect(),
            session_id,
        };
        let plaintext = serde_json::to_vec(&payload).unwrap();
        let aad = build_session_aad(
            &client_id,
            &session_id,
            &client.public,
            &server_public,
            &salt,
        );
        let envelope = encrypt_envelope(&kek, &plaintext, &aad).unwrap();
        let init = hcl_core::wire::SessionInitResponse {
            session_id,
            server_public_key: base64url::encode(&server_public),
            kdf: hcl_core::wire::KdfParams {
                alg: hcl_core::wire::KDF_HKDF_SHA256.into(),
                salt: base64url::encode(&salt),
            },
            aead: hcl_core::wire::AEAD_AES_256_GCM.into(),
            expires_at: Utc::now(),
            poll_interval_ms: 1000,
            approval_channel: "telegram".into(),
        };
        let opened = open(&client, &client_id, &init, &envelope).unwrap();
        assert_eq!(
            opened
                .payload
                .secrets
                .get("LOCAL_TOKEN")
                .map(String::as_str),
            Some("s3cret")
        );
    }

    #[test]
    fn rejects_an_envelope_with_a_foreign_aad() {
        let (server_secret, server_public) = static_keypair();
        let client = ClientKeypair::generate();
        let client_id = ClientId::parse("tenant-a").unwrap();
        let session_id = SessionId::generate();
        let salt = [5u8; 32];
        let shared = diffie_hellman_static(&server_secret, &client.public).unwrap();
        let kek = derive_session_key(shared.as_bytes(), &salt, &client_id).unwrap();
        let payload = SessionPayload {
            client_id: client_id.clone(),
            issued_at: Utc::now(),
            lease_expires_at: None,
            proxies: BTreeMap::new(),
            schema_version: SessionPayload::SCHEMA_VERSION,
            secrets: BTreeMap::new(),
            session_id,
        };
        let plaintext = serde_json::to_vec(&payload).unwrap();
        let wrong_aad = build_session_aad(
            &client_id,
            &SessionId::generate(),
            &client.public,
            &server_public,
            &salt,
        );
        let envelope = encrypt_envelope(&kek, &plaintext, &wrong_aad).unwrap();
        let init = hcl_core::wire::SessionInitResponse {
            session_id,
            server_public_key: base64url::encode(&server_public),
            kdf: hcl_core::wire::KdfParams {
                alg: hcl_core::wire::KDF_HKDF_SHA256.into(),
                salt: base64url::encode(&salt),
            },
            aead: hcl_core::wire::AEAD_AES_256_GCM.into(),
            expires_at: Utc::now(),
            poll_interval_ms: 1000,
            approval_channel: "telegram".into(),
        };
        assert!(open(&client, &client_id, &init, &envelope).is_err());
    }
}
