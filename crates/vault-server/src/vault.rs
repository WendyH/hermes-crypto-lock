//! Vault access on the server side: shared file lock, then authenticated
//! decryption. No decrypted cache exists, so an administrator's update is
//! picked up by the next approval.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use fs2::FileExt;
use hcl_core::ids::ClientId;
use hcl_core::vault::{decrypt_vault, read_header, VaultHeader, VaultPlaintext};

/// A vault is a few hundred bytes; anything far larger is not ours and must not
/// be read into memory just to fail authentication.
const MAX_VAULT_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum VaultLoadError {
    #[error("vault I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("vault file is too large to be a secret container")]
    TooLarge,
    #[error("vault: {0}")]
    Vault(#[from] hcl_core::vault::VaultError),
}

/// Reads only the authenticated header, for `init` and `show-meta`.
pub fn header(path: &Path) -> Result<VaultHeader, VaultLoadError> {
    let file = File::open(path)?;
    FileExt::lock_shared(&file)?;
    let header = read_header(path)?;
    let _ = FileExt::unlock(&file);
    Ok(header)
}

/// Reads the whole container under a shared lock and returns its plaintext.
pub fn load(
    path: &Path,
    master_key: &[u8; 32],
    client_id: &ClientId,
) -> Result<(VaultHeader, VaultPlaintext), VaultLoadError> {
    let mut file = File::open(path)?;
    FileExt::lock_shared(&file)?;
    let result = (|| {
        let len = file.metadata()?.len();
        if len > MAX_VAULT_BYTES {
            return Err(VaultLoadError::TooLarge);
        }
        let mut bytes = Vec::with_capacity(len as usize);
        file.read_to_end(&mut bytes)?;
        Ok(decrypt_vault(master_key, client_id, &bytes)?)
    })();
    let _ = FileExt::unlock(&file);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use hcl_core::vault::{fresh_nonce, fresh_salt, seal_vault, write_atomic};
    use std::collections::BTreeMap;
    use tempfile::TempDir;

    fn sealed(master: &[u8; 32], client: &ClientId, generation: u32) -> Vec<u8> {
        seal_vault(
            master,
            client,
            BTreeMap::from([("OPENAI_API_KEY".to_string(), "sk-direct".to_string())]),
            BTreeMap::from([("OPENAI_API_KEY".to_string(), "sk-proxy".to_string())]),
            generation,
            fresh_salt(),
            fresh_nonce(),
            chrono::Utc::now(),
        )
        .unwrap()
    }

    #[test]
    fn round_trips_under_a_shared_lock() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("vault.hcl");
        let master = [7u8; 32];
        let client = ClientId::parse("hermes-win-prod-01").unwrap();
        write_atomic(&path, &sealed(&master, &client, 1)).unwrap();

        let (header, body) = load(&path, &master, &client).unwrap();
        assert_eq!(header.generation, 1);
        assert_eq!(body.direct_count(), 1);
        assert_eq!(body.proxy_secrets["OPENAI_API_KEY"], "sk-proxy");

        let meta = self::header(&path).unwrap();
        assert_eq!(meta.generation, 1);
    }

    #[test]
    fn wrong_master_key_is_rejected() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("vault.hcl");
        let client = ClientId::parse("hermes-win-prod-01").unwrap();
        write_atomic(&path, &sealed(&[1u8; 32], &client, 1)).unwrap();
        assert!(matches!(
            load(&path, &[2u8; 32], &client),
            Err(VaultLoadError::Vault(_))
        ));
    }
}
