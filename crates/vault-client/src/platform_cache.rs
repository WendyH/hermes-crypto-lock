//! On-disk cache of bootstrap platform secrets.
//!
//! The broker needs a startup credential (the Telegram bot token) before it has
//! a lease: the gateway starts at the same time as the service, Hermes reads the
//! token once and never retries, and the approval card lives in Telegram. With
//! the cache a reboot costs no human at the machine.
//!
//! Windows: DPAPI (`CryptProtectData`) ties the blob to the current user; another
//! account on the same host cannot read it and cannot forge it. Linux: a `0600`
//! file — best effort, and honest about it. This is not a new trust boundary:
//! `client.toml` next to it already holds the client auth token in clear text,
//! and that token can ask for a lease.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

const FILE_NAME: &str = "platform-secrets.bin";

#[derive(Serialize, Deserialize)]
struct CacheFile {
    v: u8,
    secrets: BTreeMap<String, String>,
}

/// Where this host keeps the cache. `None` when the environment gives no
/// per-user directory — caching is then silently off.
pub fn default_path() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("HCL_PLATFORM_CACHE") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    if cfg!(windows) {
        std::env::var_os("LOCALAPPDATA").map(|base| PathBuf::from(base).join("HCL").join(FILE_NAME))
    } else {
        std::env::var_os("XDG_STATE_HOME")
            .map(|base| PathBuf::from(base).join("hcl").join(FILE_NAME))
            .or_else(|| {
                std::env::var_os("HOME")
                    .map(|home| PathBuf::from(home).join(".local/state/hcl").join(FILE_NAME))
            })
    }
}

/// Reads the cache and keeps only names this profile is allowed to serve.
/// Any error reads as "no cache": a corrupt file must not stop the broker.
pub fn load(path: &Path, allowed: &[String]) -> BTreeMap<String, String> {
    let Ok(raw) = fs::read(path) else {
        return BTreeMap::new();
    };
    let Ok(plain) = unprotect(&raw) else {
        tracing::warn!(path = %path.display(), "cannot unprotect the platform-secret cache");
        return BTreeMap::new();
    };
    let Ok(file) = serde_json::from_slice::<CacheFile>(&plain) else {
        tracing::warn!(path = %path.display(), "platform-secret cache is not valid JSON");
        return BTreeMap::new();
    };
    let mut kept = BTreeMap::new();
    for (name, value) in file.secrets {
        if allowed.iter().any(|configured| configured == &name) {
            kept.insert(name, value);
        }
    }
    if !kept.is_empty() {
        tracing::info!(
            path = %path.display(),
            names = kept.len(),
            "bootstrap secrets restored from the cache"
        );
    }
    kept
}

/// Replaces the cache with `values`. Errors are logged, never fatal: the lease
/// it was just taken from is what matters.
pub fn store(path: &Path, values: &BTreeMap<String, String>) {
    if values.is_empty() {
        return;
    }
    let file = CacheFile {
        v: 1,
        secrets: values
            .iter()
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect(),
    };
    let mut plain = match serde_json::to_vec(&file) {
        Ok(plain) => plain,
        Err(err) => {
            tracing::warn!(error = %err, "cannot serialize the platform-secret cache");
            return;
        }
    };
    let result = protect(&plain).and_then(|sealed| write_sealed(path, &sealed));
    plain.zeroize();
    match result {
        Ok(()) => tracing::info!(
            path = %path.display(),
            names = file.secrets.len(),
            "platform-secret cache updated"
        ),
        Err(err) => tracing::warn!(
            path = %path.display(),
            error = %err,
            "cannot write the platform-secret cache"
        ),
    }
}

/// Removes the cache. Called on an explicit revoke: a decision must not be
/// undone by the next restart.
pub fn clear(path: &Path) {
    match fs::remove_file(path) {
        Ok(()) => tracing::info!(path = %path.display(), "platform-secret cache cleared"),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => tracing::warn!(
            path = %path.display(),
            error = %err,
            "cannot remove the platform-secret cache"
        ),
    }
}

fn write_sealed(path: &Path, sealed: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        io::Write::write_all(&mut file, sealed)?;
    }
    #[cfg(not(unix))]
    {
        fs::write(&tmp, sealed)?;
    }
    fs::rename(&tmp, path)
}

#[cfg(windows)]
fn protect(plain: &[u8]) -> io::Result<Vec<u8>> {
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let input = CRYPT_INTEGER_BLOB {
        cbData: plain.len() as u32,
        pbData: plain.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    let ok = unsafe {
        CryptProtectData(
            &input,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let sealed =
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) }.to_vec();
    unsafe {
        windows_sys::Win32::Foundation::LocalFree(output.pbData as *mut core::ffi::c_void);
    }
    Ok(sealed)
}

#[cfg(windows)]
fn unprotect(sealed: &[u8]) -> io::Result<Vec<u8>> {
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let input = CRYPT_INTEGER_BLOB {
        cbData: sealed.len() as u32,
        pbData: sealed.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    let ok = unsafe {
        CryptUnprotectData(
            &input,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let plain =
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) }.to_vec();
    unsafe {
        windows_sys::Win32::Foundation::LocalFree(output.pbData as *mut core::ffi::c_void);
    }
    Ok(plain)
}

/// POSIX has no DPAPI. The file is `0600`; say so in the documentation instead
/// of pretending it is encrypted.
#[cfg(not(windows))]
fn protect(plain: &[u8]) -> io::Result<Vec<u8>> {
    Ok(plain.to_vec())
}

#[cfg(not(windows))]
fn unprotect(sealed: &[u8]) -> io::Result<Vec<u8>> {
    Ok(sealed.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn map() -> BTreeMap<String, String> {
        BTreeMap::from([
            ("TELEGRAM_BOT_TOKEN".to_string(), "123:bot".to_string()),
            ("OTHER".to_string(), "x".to_string()),
        ])
    }

    #[test]
    fn round_trips_and_filters_by_policy() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("cache.bin");
        store(&path, &map());

        let loaded = load(&path, &["TELEGRAM_BOT_TOKEN".to_string()]);
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded["TELEGRAM_BOT_TOKEN"], "123:bot");

        clear(&path);
        assert!(load(&path, &["TELEGRAM_BOT_TOKEN".to_string()]).is_empty());
    }

    #[test]
    fn a_corrupt_file_reads_as_empty() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("cache.bin");
        fs::write(&path, b"not a cache").unwrap();
        assert!(load(&path, &["TELEGRAM_BOT_TOKEN".to_string()]).is_empty());
    }

    #[test]
    fn an_unknown_name_is_never_served() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("cache.bin");
        store(&path, &map());
        let loaded = load(&path, &["TELEGRAM_BOT_TOKEN".to_string()]);
        assert!(!loaded.contains_key("OTHER"));
    }
}
