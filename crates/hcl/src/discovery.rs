//! Broker discovery file.
//!
//! `broker.json` sits next to `client.toml` and tells every consumer where the
//! live broker actually is: the pipe name, the pid, the build and the
//! integrity level. Before this file the plugin fell back to a hard-coded
//! `\\.\pipe\hcl-hermes`, so a client whose socket was `hcl-laptop`
//! silently talked to a pipe that did not exist while `hcl status` happily
//! reported an active lease.
//!
//! The file is written by `hcl broker` before it serves and removed when the
//! broker exits. A crashed broker leaves it behind, so every reader must check
//! the pid: `running` is `pid alive`, never `file exists`.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::util::{msg, Result};

pub const VERSION: u8 = 1;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Discovery {
    pub v: u8,
    pub pid: u32,
    /// Named pipe (`\\.\pipe\hcl-<id>`) or Unix socket path.
    pub pipe: String,
    pub client_id: String,
    pub version: String,
    /// `medium` or `elevated` (the broker refuses to start elevated).
    pub integrity: String,
    pub elevated: bool,
    pub started_at: String,
    /// `client.toml` this broker serves, so `hcl doctor --fix` and the plugin
    /// can pass the right `--config` instead of guessing the default.
    pub config: String,
    /// Absolute path of the running executable.
    pub binary: String,
}

pub fn path_for(config_path: &Path) -> PathBuf {
    config_path.with_file_name("broker.json")
}

impl Discovery {
    /// Reads the file, or `None` when it does not exist. A malformed file is an
    /// error: silently ignoring it hides a broken write.
    pub fn read(path: &Path) -> Result<Option<Self>> {
        match std::fs::read_to_string(path) {
            Ok(raw) => {
                let parsed: Self = serde_json::from_str(&raw)
                    .map_err(|err| msg(format!("{} is not valid JSON: {err}", path.display())))?;
                Ok(Some(parsed))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err.into()),
        }
    }

    /// Writes a discovery file for the current process atomically.
    pub fn write(config_path: &Path, pipe: &Path, client_id: &str, binary: &Path) -> Result<Self> {
        let record = Self {
            v: VERSION,
            pid: std::process::id(),
            pipe: pipe.display().to_string(),
            client_id: client_id.to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            integrity: vault_client::proc::integrity().to_string(),
            elevated: vault_client::proc::is_elevated(),
            started_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            config: config_path.display().to_string(),
            binary: binary.display().to_string(),
        };
        let path = path_for(config_path);
        let tmp = path.with_extension("json.tmp");
        let body = serde_json::to_vec_pretty(&record)?;
        std::fs::write(&tmp, body)?;
        // `rename` refuses to replace an existing file on Windows; a stale file
        // from a broker that was killed is exactly what we are replacing.
        let _ = std::fs::remove_file(&path);
        std::fs::rename(&tmp, &path)?;
        Ok(record)
    }
}

/// Removes `broker.json` when the broker leaves its scope — but only if the
/// file still describes this process. A second broker that lost the bind race
/// must not delete the live broker's record.
pub struct Guard {
    path: PathBuf,
    pid: u32,
}

impl Guard {
    pub fn install(config_path: &Path) -> Self {
        Self {
            path: path_for(config_path),
            pid: std::process::id(),
        }
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        if let Ok(Some(record)) = Discovery::read(&self.path) {
            if record.pid == self.pid {
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }
}

/// Reads the discovery record and reports whether its process still lives.
pub fn live(config_path: &Path) -> Result<Option<(Discovery, bool)>> {
    let Some(record) = Discovery::read(&path_for(config_path))? else {
        return Ok(None);
    };
    let alive = vault_client::proc::process_alive(record.pid);
    Ok(Some((record, alive)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_next_to_the_config() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("client.toml");
        std::fs::write(&config, "").unwrap();
        let pipe = PathBuf::from(r"\\.\pipe\hcl-test");
        let written = Discovery::write(&config, &pipe, "test", Path::new("C:/hcl.exe")).unwrap();
        // A second write replaces the first instead of failing.
        let second = Discovery::write(&config, &pipe, "test", Path::new("C:/hcl.exe")).unwrap();
        assert!(second.pid > 0);

        let (read, alive) = live(&config).unwrap().unwrap();
        assert_eq!(read.v, VERSION);
        assert_eq!(read.client_id, "test");
        assert_eq!(read.pipe, pipe.display().to_string());
        assert_eq!(read.version, env!("CARGO_PKG_VERSION"));
        assert_eq!(read.config, config.display().to_string());
        assert!(alive, "the current process is alive");
        assert_ne!(written.started_at, "");
    }

    #[test]
    fn a_missing_file_is_not_an_error() {
        let dir = tempfile::tempdir().unwrap();
        assert!(live(&dir.path().join("client.toml")).unwrap().is_none());
    }

    #[test]
    fn a_dead_pid_is_reported_as_not_running() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("client.toml");
        let mut record =
            Discovery::write(&config, Path::new("x"), "test", Path::new("hcl")).unwrap();
        // 0 never denotes a live process to `process_alive`.
        record.pid = 0;
        std::fs::write(path_for(&config), serde_json::to_vec(&record).unwrap()).unwrap();
        let (_, alive) = live(&config).unwrap().unwrap();
        assert!(!alive);
    }
}
