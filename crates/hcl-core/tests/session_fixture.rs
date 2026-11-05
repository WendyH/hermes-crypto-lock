//! Shared end-to-end vector: both `vault-client` and `vault-server` tests read
//! the same fixture, so a divergence between the two implementations fails here.

use std::path::PathBuf;

use hcl_core::crypto::{
    build_session_aad, decrypt_envelope, derive_session_key, encrypt_envelope_with_nonce,
};
use hcl_core::ids::{ClientId, SessionId};
use hcl_core::wire::EncryptedEnvelope;
use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey, StaticSecret};

#[derive(Serialize, Deserialize)]
struct Fixture {
    client_id: String,
    session_id: String,
    sk_c: String,
    sk_s: String,
    kdf_salt: String,
    nonce: String,
    plaintext: String,
    envelope: EncryptedEnvelope,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(value: &str) -> Vec<u8> {
    (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).unwrap())
        .collect()
}

fn array<const N: usize>(value: &str) -> [u8; N] {
    unhex(value).try_into().unwrap()
}

fn path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/session-envelope.json")
}

fn build() -> Fixture {
    let client_id = ClientId::parse("hermes-win-prod-01").unwrap();
    let session_id = SessionId::from_bytes([0x09; 16]);
    let sk_c = [0x11u8; 32];
    let sk_s = [0x22u8; 32];
    let kdf_salt = [0x33u8; 32];
    let nonce = [0x44u8; 12];

    let secret_c = StaticSecret::from(sk_c);
    let secret_s = StaticSecret::from(sk_s);
    let pk_c = PublicKey::from(&secret_c).to_bytes();
    let pk_s = PublicKey::from(&secret_s).to_bytes();
    let shared = secret_c.diffie_hellman(&PublicKey::from(pk_s));
    assert!(shared.was_contributory());

    let kek = derive_session_key(shared.as_bytes(), &kdf_salt, &client_id).unwrap();
    let aad = build_session_aad(&client_id, &session_id, &pk_c, &pk_s, &kdf_salt);
    let plaintext = format!(
        concat!(
            r#"{{"client_id":"{}","issued_at":"2026-02-11T12:01:03Z","#,
            r#""lease_expires_at":"2026-02-11T20:01:03Z","#,
            r#""proxies":{{"openai":{{"base_url":"https://vault.example.com:8443/proxy/openai/v1","lease_token":"hcl_lease_FIXTURE"}}}},"#,
            r#""schema_version":1,"secrets":{{"LOCAL_DB_PASS":"pw-fixture"}},"session_id":"{}"}}"#
        ),
        client_id, session_id
    );
    let envelope =
        encrypt_envelope_with_nonce(&kek, plaintext.as_bytes(), &aad, &nonce).unwrap();

    Fixture {
        client_id: client_id.to_string(),
        session_id: session_id.to_string(),
        sk_c: hex(&sk_c),
        sk_s: hex(&sk_s),
        kdf_salt: hex(&kdf_salt),
        nonce: hex(&nonce),
        plaintext,
        envelope,
    }
}

#[test]
fn shared_fixture_round_trips() {
    let path = path();
    if std::env::var_os("HCL_WRITE_FIXTURES").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let fixture = build();
        std::fs::write(&path, serde_json::to_vec_pretty(&fixture).unwrap()).unwrap();
        return;
    }

    let fixture: Fixture =
        serde_json::from_slice(&std::fs::read(&path).expect("fixture is committed")).unwrap();
    let client_id = ClientId::parse(fixture.client_id.clone()).unwrap();
    let session_id = fixture.session_id.parse().unwrap();
    let sk_c = StaticSecret::from(array::<32>(&fixture.sk_c));
    let sk_s = StaticSecret::from(array::<32>(&fixture.sk_s));
    let pk_c = PublicKey::from(&sk_c).to_bytes();
    let pk_s = PublicKey::from(&sk_s).to_bytes();
    let kdf_salt = array::<32>(&fixture.kdf_salt);
    let nonce = array::<12>(&fixture.nonce);

    let shared = sk_c.diffie_hellman(&PublicKey::from(pk_s));
    assert!(shared.was_contributory());
    let kek = derive_session_key(shared.as_bytes(), &kdf_salt, &client_id).unwrap();
    let aad = build_session_aad(&client_id, &session_id, &pk_c, &pk_s, &kdf_salt);

    let plaintext = decrypt_envelope(&kek, &fixture.envelope, &aad).unwrap();
    assert_eq!(&plaintext[..], fixture.plaintext.as_bytes());

    let reencrypted =
        encrypt_envelope_with_nonce(&kek, &plaintext, &aad, &nonce).unwrap();
    assert_eq!(reencrypted, fixture.envelope);

    let wrong_aad = build_session_aad(
        &client_id,
        &SessionId::from_bytes([0x0a; 16]),
        &pk_c,
        &pk_s,
        &kdf_salt,
    );
    assert!(decrypt_envelope(&kek, &fixture.envelope, &wrong_aad).is_err());
}
