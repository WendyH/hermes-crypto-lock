//! X25519 + HKDF-SHA256 + AES-256-GCM protocol primitives.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use getrandom::SysRng;
use hkdf::Hkdf;
use rand_core::{Rng, UnwrapErr};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use x25519_dalek::{EphemeralSecret, PublicKey, SharedSecret, StaticSecret};
use zeroize::Zeroizing;

use crate::base64url::{self, Base64Error};
use crate::ids::{ClientId, SessionId};
use crate::wire::{EncryptedEnvelope, AEAD_AES_256_GCM, ENVELOPE_VERSION};

pub const SESSION_KEY_DOMAIN: &[u8] = b"hcl/v1/session-key/";
pub const VAULT_KEY_DOMAIN: &[u8] = b"hcl/v1/vault-key/";
pub const SESSION_AAD_PREFIX: &[u8; 12] = b"HCL1-SESSION";
pub const SESSION_AAD_VERSION: u8 = 0x01;

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("base64url: {0}")]
    Base64(#[from] Base64Error),
    #[error("X25519 public key is a low-order point")]
    NonContributoryKey,
    #[error("unsupported envelope version or algorithm")]
    UnsupportedEnvelope,
    #[error("AAD does not match the locally computed transcript")]
    AadMismatch,
    #[error("AEAD authentication failed")]
    AuthenticationFailed,
    #[error("HKDF expand failed")]
    Kdf,
}

/// The exact transcript bound into the session AEAD.
///
/// The client recomputes this locally; accepting the server-provided AAD as
/// truth would let a compromised server drop `session_id` from the transcript.
pub fn build_session_aad(
    client_id: &ClientId,
    session_id: &SessionId,
    pk_c: &[u8; 32],
    pk_s: &[u8; 32],
    kdf_salt: &[u8; 32],
) -> Vec<u8> {
    let client = client_id.as_str().as_bytes();
    let mut aad = Vec::with_capacity(12 + 1 + 1 + client.len() + 16 + 32 + 32 + 32);
    aad.extend_from_slice(SESSION_AAD_PREFIX);
    aad.push(SESSION_AAD_VERSION);
    aad.push(client.len() as u8);
    aad.extend_from_slice(client);
    aad.extend_from_slice(session_id.as_bytes());
    aad.extend_from_slice(pk_c);
    aad.extend_from_slice(pk_s);
    aad.extend_from_slice(kdf_salt);
    aad
}

fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8]) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let hkdf = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut okm = Zeroizing::new([0u8; 32]);
    hkdf.expand(info, &mut okm[..])
        .map_err(|_| CryptoError::Kdf)?;
    Ok(okm)
}

/// `KEK = HKDF-SHA256(shared, kdf_salt, "hcl/v1/session-key/" || client_id)`.
pub fn derive_session_key(
    shared: &[u8; 32],
    kdf_salt: &[u8; 32],
    client_id: &ClientId,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let mut info = Vec::with_capacity(SESSION_KEY_DOMAIN.len() + client_id.as_str().len());
    info.extend_from_slice(SESSION_KEY_DOMAIN);
    info.extend_from_slice(client_id.as_str().as_bytes());
    hkdf_sha256(shared, kdf_salt, &info)
}

/// `file_key = HKDF-SHA256(master_key, file_salt, "hcl/v1/vault-key/" || client_id)`.
pub fn derive_vault_key(
    master_key: &[u8; 32],
    file_salt: &[u8; 16],
    client_id: &ClientId,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let mut info = Vec::with_capacity(VAULT_KEY_DOMAIN.len() + client_id.as_str().len());
    info.extend_from_slice(VAULT_KEY_DOMAIN);
    info.extend_from_slice(client_id.as_str().as_bytes());
    hkdf_sha256(master_key, file_salt, &info)
}

pub fn static_keypair() -> (StaticSecret, [u8; 32]) {
    let secret = StaticSecret::random_from_rng(&mut UnwrapErr(SysRng));
    let public = PublicKey::from(&secret);
    (secret, public.to_bytes())
}

pub fn ephemeral_keypair() -> (EphemeralSecret, [u8; 32]) {
    let secret = EphemeralSecret::random_from_rng(&mut UnwrapErr(SysRng));
    let public = PublicKey::from(&secret);
    (secret, public.to_bytes())
}

pub fn diffie_hellman(
    secret: EphemeralSecret,
    peer_public: &[u8; 32],
) -> Result<SharedSecret, CryptoError> {
    let shared = secret.diffie_hellman(&PublicKey::from(*peer_public));
    if !shared.was_contributory() {
        return Err(CryptoError::NonContributoryKey);
    }
    Ok(shared)
}

pub fn diffie_hellman_static(
    secret: &StaticSecret,
    peer_public: &[u8; 32],
) -> Result<SharedSecret, CryptoError> {
    let shared = secret.diffie_hellman(&PublicKey::from(*peer_public));
    if !shared.was_contributory() {
        return Err(CryptoError::NonContributoryKey);
    }
    Ok(shared)
}

pub fn encrypt_envelope(
    kek: &[u8; 32],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<EncryptedEnvelope, CryptoError> {
    let mut nonce = [0u8; 12];
    UnwrapErr(SysRng).fill_bytes(&mut nonce);
    encrypt_envelope_with_nonce(kek, plaintext, aad, &nonce)
}

/// Deterministic variant used only by test vectors and fixtures.
pub fn encrypt_envelope_with_nonce(
    kek: &[u8; 32],
    plaintext: &[u8],
    aad: &[u8],
    nonce: &[u8; 12],
) -> Result<EncryptedEnvelope, CryptoError> {
    let cipher = Aes256Gcm::new_from_slice(kek).map_err(|_| CryptoError::Kdf)?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    Ok(EncryptedEnvelope {
        v: ENVELOPE_VERSION,
        alg: AEAD_AES_256_GCM.to_string(),
        nonce: base64url::encode(nonce),
        aad: base64url::encode(aad),
        ciphertext: base64url::encode(&ciphertext),
    })
}

pub fn decrypt_envelope(
    kek: &[u8; 32],
    envelope: &EncryptedEnvelope,
    expected_aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if envelope.v != ENVELOPE_VERSION || envelope.alg != AEAD_AES_256_GCM {
        return Err(CryptoError::UnsupportedEnvelope);
    }
    let nonce = base64url::decode_array::<12>(&envelope.nonce)?;
    let aad = base64url::decode(&envelope.aad)?;
    if !bool::from(aad.as_slice().ct_eq(expected_aad)) {
        return Err(CryptoError::AadMismatch);
    }
    let ciphertext = base64url::decode(&envelope.ciphertext)?;
    let cipher = Aes256Gcm::new_from_slice(kek).map_err(|_| CryptoError::Kdf)?;
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    Ok(Zeroizing::new(plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn unhex(value: &str) -> Vec<u8> {
        (0..value.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&value[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn x25519_rfc7748_vector_one() {
        let scalar: [u8; 32] =
            unhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
                .try_into()
                .unwrap();
        let point: [u8; 32] =
            unhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
                .try_into()
                .unwrap();
        let output = x25519_dalek::x25519(scalar, point);
        assert_eq!(
            hex(&output),
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
        );
    }

    #[test]
    fn x25519_rfc7748_vector_two() {
        let scalar: [u8; 32] =
            unhex("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d")
                .try_into()
                .unwrap();
        let point: [u8; 32] =
            unhex("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493")
                .try_into()
                .unwrap();
        let output = x25519_dalek::x25519(scalar, point);
        assert_eq!(
            hex(&output),
            "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"
        );
    }

    #[test]
    fn hkdf_rfc5869_test_case_one() {
        let ikm = vec![0x0b; 22];
        let salt = unhex("000102030405060708090a0b0c");
        let info = unhex("f0f1f2f3f4f5f6f7f8f9");
        let hkdf = Hkdf::<Sha256>::new(Some(&salt), &ikm);
        let mut okm = [0u8; 42];
        hkdf.expand(&info, &mut okm).unwrap();
        assert_eq!(
            hex(&okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn aes_256_gcm_nist_vector() {
        // NIST GCM test case 14: 256-bit zero key, zero IV, one zero block.
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let plaintext = [0u8; 16];
        let envelope = encrypt_envelope_with_nonce(&key, &plaintext, b"", &nonce).unwrap();
        let ciphertext = base64url::decode(&envelope.ciphertext).unwrap();
        assert_eq!(hex(&ciphertext[..16]), "cea7403d4d606b6e074ec5d3baf39d18");
        assert_eq!(hex(&ciphertext[16..]), "d0d1c8a799996bf0265b98b5d48ab919");
        let decrypted = decrypt_envelope(&key, &envelope, b"").unwrap();
        assert_eq!(&decrypted[..], &plaintext);
    }

    #[test]
    fn wipes_the_decrypted_payload_on_demand() {
        use zeroize::Zeroize;

        let key = [9u8; 32];
        let plaintext = br#"{"ANTHROPIC_API_KEY":"sk-test-secret"}"#;
        let envelope = encrypt_envelope_with_nonce(&key, plaintext, b"aad", &[2u8; 12]).unwrap();
        let mut decrypted = decrypt_envelope(&key, &envelope, b"aad").unwrap();
        assert_eq!(&decrypted[..], plaintext);
        assert!(decrypted
            .windows(14)
            .any(|window| window == b"sk-test-secret"));

        decrypted.zeroize();
        assert!(
            decrypted.is_empty(),
            "zeroize must clear the decrypted plaintext buffer"
        );
    }

    #[test]
    fn rejects_tampered_aad_and_ciphertext() {
        let key = [7u8; 32];
        let envelope = encrypt_envelope_with_nonce(&key, b"payload", b"aad", &[1u8; 12]).unwrap();
        assert!(matches!(
            decrypt_envelope(&key, &envelope, b"other"),
            Err(CryptoError::AadMismatch)
        ));

        let mut tampered = envelope.clone();
        let mut bytes = base64url::decode(&tampered.ciphertext).unwrap();
        bytes[0] ^= 0x01;
        tampered.ciphertext = base64url::encode(&bytes);
        assert!(matches!(
            decrypt_envelope(&key, &tampered, b"aad"),
            Err(CryptoError::AuthenticationFailed)
        ));
    }

    #[test]
    fn rejects_low_order_public_key() {
        let (secret, _) = ephemeral_keypair();
        assert!(matches!(
            diffie_hellman(secret, &[0u8; 32]),
            Err(CryptoError::NonContributoryKey)
        ));
    }

    #[test]
    fn aad_binds_client_session_and_keys() {
        let client = ClientId::parse("hermes-win-prod-01").unwrap();
        let session = SessionId::from_bytes([9u8; 16]);
        let aad = build_session_aad(&client, &session, &[1u8; 32], &[2u8; 32], &[3u8; 32]);
        assert_eq!(&aad[..12], SESSION_AAD_PREFIX);
        assert_eq!(aad[12], 1);
        assert_eq!(aad[13], 18);
        assert_eq!(aad.len(), 12 + 1 + 1 + 18 + 16 + 32 + 32 + 32);

        let other = build_session_aad(
            &ClientId::parse("hermes-linux-01").unwrap(),
            &session,
            &[1u8; 32],
            &[2u8; 32],
            &[3u8; 32],
        );
        assert_ne!(aad, other);
    }
}
