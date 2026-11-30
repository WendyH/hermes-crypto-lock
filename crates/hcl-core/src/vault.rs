//! The `HCL1` vault container: 44-byte authenticated header plus AES-256-GCM body.
//!
//! ```text
//! offset  len     field
//! 0       4       magic = "HCL1"
//! 4       1       format_version = 0x01
//! 5       1       alg_id = 0x01
//! 6       2       direct_count
//! 8       2       proxy_count
//! 10      2       reserved = 0
//! 12      4       generation
//! 16      16      file_salt
//! 32      12      nonce
//! 44      N+16    ciphertext || tag
//! ```

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use chrono::{DateTime, Utc};
use getrandom::SysRng;
use rand_core::{Rng, UnwrapErr};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{derive_vault_key, CryptoError};
use crate::ids::ClientId;

pub const HEADER_LEN: usize = 44;
pub const MAGIC: [u8; 4] = *b"HCL1";
pub const FORMAT_VERSION: u8 = 0x01;
pub const ALG_ID: u8 = 0x01;
const TAG_LEN: usize = 16;

#[derive(Debug, thiserror::Error)]
pub enum HeaderError {
    #[error("vault file is shorter than the 44-byte header")]
    TooShort,
    #[error("vault magic is not HCL1")]
    BadMagic,
    #[error("unsupported vault format version {0}")]
    UnsupportedVersion(u8),
    #[error("unsupported vault algorithm id {0}")]
    UnsupportedAlgorithm(u8),
    #[error("vault header reserved bytes are not zero")]
    ReservedNotZero,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultHeader {
    pub format_version: u8,
    pub alg_id: u8,
    pub direct_count: u16,
    pub proxy_count: u16,
    pub generation: u32,
    pub file_salt: [u8; 16],
    pub nonce: [u8; 12],
}

impl VaultHeader {
    pub fn new(
        direct_count: u16,
        proxy_count: u16,
        generation: u32,
        file_salt: [u8; 16],
        nonce: [u8; 12],
    ) -> Self {
        Self {
            format_version: FORMAT_VERSION,
            alg_id: ALG_ID,
            direct_count,
            proxy_count,
            generation,
            file_salt,
            nonce,
        }
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, HeaderError> {
        if bytes.len() < HEADER_LEN {
            return Err(HeaderError::TooShort);
        }
        if bytes[0..4] != MAGIC {
            return Err(HeaderError::BadMagic);
        }
        let format_version = bytes[4];
        if format_version != FORMAT_VERSION {
            return Err(HeaderError::UnsupportedVersion(format_version));
        }
        let alg_id = bytes[5];
        if alg_id != ALG_ID {
            return Err(HeaderError::UnsupportedAlgorithm(alg_id));
        }
        let direct_count = u16::from_be_bytes([bytes[6], bytes[7]]);
        let proxy_count = u16::from_be_bytes([bytes[8], bytes[9]]);
        if bytes[10] != 0 || bytes[11] != 0 {
            return Err(HeaderError::ReservedNotZero);
        }
        let generation = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mut file_salt = [0u8; 16];
        file_salt.copy_from_slice(&bytes[16..32]);
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&bytes[32..44]);
        Ok(Self {
            format_version,
            alg_id,
            direct_count,
            proxy_count,
            generation,
            file_salt,
            nonce,
        })
    }

    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[0..4].copy_from_slice(&MAGIC);
        out[4] = self.format_version;
        out[5] = self.alg_id;
        out[6..8].copy_from_slice(&self.direct_count.to_be_bytes());
        out[8..10].copy_from_slice(&self.proxy_count.to_be_bytes());
        // bytes 10..12 stay zero (reserved)
        out[12..16].copy_from_slice(&self.generation.to_be_bytes());
        out[16..32].copy_from_slice(&self.file_salt);
        out[32..44].copy_from_slice(&self.nonce);
        out
    }

    /// AAD = 16-byte header prefix || client_id UTF-8.
    pub fn aad(&self, client_id: &ClientId) -> Vec<u8> {
        let header = self.to_bytes();
        let client = client_id.as_str().as_bytes();
        let mut aad = Vec::with_capacity(16 + client.len());
        aad.extend_from_slice(&header[..16]);
        aad.extend_from_slice(client);
        aad
    }
}

#[derive(Serialize, Deserialize)]
pub struct VaultPlaintext {
    pub client_id: ClientId,
    pub direct_secrets: BTreeMap<String, String>,
    pub generation: u32,
    pub proxy_secrets: BTreeMap<String, String>,
    pub schema_version: u16,
    #[serde(with = "crate::timestamp::rfc3339_secs")]
    pub updated_at: DateTime<Utc>,
}

impl VaultPlaintext {
    pub const SCHEMA_VERSION: u16 = 1;

    pub fn direct_count(&self) -> u16 {
        self.direct_secrets.len() as u16
    }

    pub fn proxy_count(&self) -> u16 {
        self.proxy_secrets.len() as u16
    }
}

impl Drop for VaultPlaintext {
    fn drop(&mut self) {
        for value in self.direct_secrets.values_mut() {
            value.zeroize();
        }
        for value in self.proxy_secrets.values_mut() {
            value.zeroize();
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("vault I/O: {0}")]
    Io(#[from] io::Error),
    #[error("vault header: {0}")]
    Header(#[from] HeaderError),
    #[error("vault crypto: {0}")]
    Crypto(#[from] CryptoError),
    #[error("vault JSON is invalid: {0}")]
    Json(#[from] serde_json::Error),
    #[error("vault body is shorter than the AEAD tag")]
    Truncated,
    #[error("vault direct_count mismatch: header {header}, body {body}")]
    DirectCountMismatch { header: u16, body: u16 },
    #[error("vault proxy_count mismatch: header {header}, body {body}")]
    ProxyCountMismatch { header: u16, body: u16 },
    #[error("vault generation mismatch: header {header}, body {body}")]
    GenerationMismatch { header: u32, body: u32 },
    #[error("vault belongs to another client_id")]
    ClientMismatch,
    #[error("vault schema_version is not 1")]
    SchemaMismatch,
}

pub fn read_header(path: &Path) -> Result<VaultHeader, VaultError> {
    let mut file = fs::File::open(path)?;
    let mut header = [0u8; HEADER_LEN];
    file.read_exact(&mut header)?;
    VaultHeader::parse(&header).map_err(VaultError::Header)
}

pub fn decrypt_vault(
    master_key: &[u8; 32],
    client_id: &ClientId,
    bytes: &[u8],
) -> Result<(VaultHeader, VaultPlaintext), VaultError> {
    let header = VaultHeader::parse(bytes)?;
    if bytes.len() < HEADER_LEN + TAG_LEN {
        return Err(VaultError::Truncated);
    }
    let file_key = derive_vault_key(master_key, &header.file_salt, client_id)?;
    let cipher = Aes256Gcm::new_from_slice(&file_key[..]).map_err(|_| CryptoError::Kdf)?;
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&header.nonce),
            Payload {
                msg: &bytes[HEADER_LEN..],
                aad: &header.aad(client_id),
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    let plaintext = Zeroizing::new(plaintext);
    let body: VaultPlaintext = serde_json::from_slice(&plaintext)?;

    if body.schema_version != VaultPlaintext::SCHEMA_VERSION {
        return Err(VaultError::SchemaMismatch);
    }
    if body.client_id != *client_id {
        return Err(VaultError::ClientMismatch);
    }
    if body.direct_count() != header.direct_count {
        return Err(VaultError::DirectCountMismatch {
            header: header.direct_count,
            body: body.direct_count(),
        });
    }
    if body.proxy_count() != header.proxy_count {
        return Err(VaultError::ProxyCountMismatch {
            header: header.proxy_count,
            body: body.proxy_count(),
        });
    }
    if body.generation != header.generation {
        return Err(VaultError::GenerationMismatch {
            header: header.generation,
            body: body.generation,
        });
    }
    Ok((header, body))
}

/// Seals a vault with the supplied salt/nonce. Production callers pass fresh
/// CSPRNG values; tests pass fixed ones to exercise committed fixtures.
#[allow(clippy::too_many_arguments)]
pub fn seal_vault(
    master_key: &[u8; 32],
    client_id: &ClientId,
    direct_secrets: BTreeMap<String, String>,
    proxy_secrets: BTreeMap<String, String>,
    generation: u32,
    file_salt: [u8; 16],
    nonce: [u8; 12],
    updated_at: DateTime<Utc>,
) -> Result<Vec<u8>, VaultError> {
    if direct_secrets.len() > u16::MAX as usize || proxy_secrets.len() > u16::MAX as usize {
        return Err(VaultError::DirectCountMismatch {
            header: u16::MAX,
            body: direct_secrets.len() as u16,
        });
    }
    let header = VaultHeader::new(
        direct_secrets.len() as u16,
        proxy_secrets.len() as u16,
        generation,
        file_salt,
        nonce,
    );
    let body = VaultPlaintext {
        client_id: client_id.clone(),
        direct_secrets,
        generation,
        proxy_secrets,
        schema_version: VaultPlaintext::SCHEMA_VERSION,
        updated_at,
    };
    let plaintext = Zeroizing::new(serde_json::to_vec(&body)?);
    let file_key = derive_vault_key(master_key, &header.file_salt, client_id)?;
    let cipher = Aes256Gcm::new_from_slice(&file_key[..]).map_err(|_| CryptoError::Kdf)?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&header.nonce),
            Payload {
                msg: &plaintext,
                aad: &header.aad(client_id),
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;

    let mut out = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    out.extend_from_slice(&header.to_bytes());
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

pub fn fresh_salt() -> [u8; 16] {
    let mut salt = [0u8; 16];
    UnwrapErr(SysRng).fill_bytes(&mut salt);
    salt
}

pub fn fresh_nonce() -> [u8; 12] {
    let mut nonce = [0u8; 12];
    UnwrapErr(SysRng).fill_bytes(&mut nonce);
    nonce
}

/// Atomic write: temp file in the same directory, `fsync`, `rename`, `0600`.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    let dir = path.parent().ok_or_else(|| {
        VaultError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "vault path has no parent directory",
        ))
    })?;
    fs::create_dir_all(dir)?;
    let mut suffix = [0u8; 8];
    UnwrapErr(SysRng).fill_bytes(&mut suffix);
    let temp = dir.join(format!(
        ".{}.tmp-{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("vault"),
        suffix
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    ));

    let result = (|| -> Result<(), VaultError> {
        let mut file = fs::File::create(&temp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&temp, fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp, path)?;
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::derive_vault_key;

    /// A vault holds every tenant secret, so the atomic writer must not leave it
    /// readable by other accounts. Windows relies on the ACL of the parent
    /// directory instead, which is why this check is POSIX-only.
    #[cfg(unix)]
    #[test]
    fn the_rewritten_vault_is_readable_only_by_its_owner() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.hcl");
        let master = [4u8; 32];
        let client = ClientId::parse("tenant-a").unwrap();
        write_atomic(
            &path,
            &seal_vault(
                &master,
                &client,
                BTreeMap::new(),
                BTreeMap::new(),
                1,
                fresh_salt(),
                fresh_nonce(),
                chrono::Utc::now(),
            )
            .unwrap(),
        )
        .unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(
            mode & 0o777,
            0o600,
            "vault must not be group/world readable"
        );
        // Rewriting through the temp file must not widen it either.
        write_atomic(
            &path,
            &seal_vault(
                &master,
                &client,
                BTreeMap::new(),
                BTreeMap::new(),
                2,
                fresh_salt(),
                fresh_nonce(),
                chrono::Utc::now(),
            )
            .unwrap(),
        )
        .unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "replace must keep 0600");
    }

    fn fixture_secrets() -> (BTreeMap<String, String>, BTreeMap<String, String>) {
        let direct = [("LOCAL_DB_PASS".to_string(), "pw-1".to_string())]
            .into_iter()
            .collect();
        let proxy = [("OPENAI_API_KEY".to_string(), "sk-test".to_string())]
            .into_iter()
            .collect();
        (direct, proxy)
    }

    #[test]
    fn header_round_trips_and_holds_counts() {
        let header = VaultHeader::new(3, 2, 7, [1u8; 16], [2u8; 12]);
        let bytes = header.to_bytes();
        assert_eq!(VaultHeader::parse(&bytes).unwrap(), header);
        assert_eq!(&bytes[0..4], b"HCL1");
        assert_eq!(bytes[6..8], 3u16.to_be_bytes());
        assert_eq!(bytes[8..10], 2u16.to_be_bytes());
        assert_eq!(bytes[12..16], 7u32.to_be_bytes());
    }

    #[test]
    fn rejects_bad_header() {
        let mut bytes = VaultHeader::new(1, 1, 1, [0u8; 16], [0u8; 12]).to_bytes();
        bytes[0] = b'X';
        assert!(matches!(
            VaultHeader::parse(&bytes),
            Err(HeaderError::BadMagic)
        ));
        let mut bytes = VaultHeader::new(1, 1, 1, [0u8; 16], [0u8; 12]).to_bytes();
        bytes[10] = 1;
        assert!(matches!(
            VaultHeader::parse(&bytes),
            Err(HeaderError::ReservedNotZero)
        ));
    }

    #[test]
    fn seal_and_open_round_trip() {
        let master = [11u8; 32];
        let client = ClientId::parse("hermes-win-prod-01").unwrap();
        let (direct, proxy) = fixture_secrets();
        let now = DateTime::parse_from_rfc3339("2026-02-11T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let bytes = seal_vault(
            &master, &client, direct, proxy, 1, [5u8; 16], [6u8; 12], now,
        )
        .unwrap();

        let probe = VaultHeader::parse(&bytes).unwrap();
        assert_eq!((probe.direct_count, probe.proxy_count), (1, 1));

        let (header, body) = decrypt_vault(&master, &client, &bytes).unwrap();
        assert_eq!(header.generation, 1);
        assert_eq!(body.direct_secrets["LOCAL_DB_PASS"], "pw-1");
        assert_eq!(body.proxy_secrets["OPENAI_API_KEY"], "sk-test");
    }

    #[test]
    fn a_different_client_id_cannot_open_the_vault() {
        let master = [11u8; 32];
        let client = ClientId::parse("hermes-win-prod-01").unwrap();
        let (direct, proxy) = fixture_secrets();
        let bytes = seal_vault(
            &master,
            &client,
            direct,
            proxy,
            1,
            [5u8; 16],
            [6u8; 12],
            Utc::now(),
        )
        .unwrap();
        let other = ClientId::parse("hermes-win-prod-02").unwrap();
        assert!(matches!(
            decrypt_vault(&master, &other, &bytes),
            Err(VaultError::Crypto(CryptoError::AuthenticationFailed))
        ));
    }

    #[test]
    fn tampered_header_count_fails_authentication() {
        let master = [11u8; 32];
        let client = ClientId::parse("hermes-win-prod-01").unwrap();
        let (direct, proxy) = fixture_secrets();
        let mut bytes = seal_vault(
            &master,
            &client,
            direct,
            proxy,
            1,
            [5u8; 16],
            [6u8; 12],
            Utc::now(),
        )
        .unwrap();
        bytes[6..8].copy_from_slice(&2u16.to_be_bytes());
        assert!(matches!(
            decrypt_vault(&master, &client, &bytes),
            Err(VaultError::Crypto(CryptoError::AuthenticationFailed))
        ));
    }

    #[test]
    fn file_key_depends_on_client_and_salt() {
        let master = [11u8; 32];
        let a =
            derive_vault_key(&master, &[1u8; 16], &ClientId::parse("tenant-a").unwrap()).unwrap();
        let b =
            derive_vault_key(&master, &[1u8; 16], &ClientId::parse("tenant-b").unwrap()).unwrap();
        let c =
            derive_vault_key(&master, &[2u8; 16], &ClientId::parse("tenant-a").unwrap()).unwrap();
        assert_ne!(&a[..], &b[..]);
        assert_ne!(&a[..], &c[..]);
    }
}
