//! Configuration loading with exit-code-aware failures.

use std::path::Path;

use hcl_config::{ClientConfig, ConfigError};

use crate::cli::ExitCode;

pub struct LoadedConfig {
    pub config: ClientConfig,
}

pub fn load(path: &Path) -> Result<LoadedConfig, (ExitCode, String)> {
    let config = ClientConfig::load(path).map_err(|err| {
        let code = match &err {
            ConfigError::Read { source, .. } if source.kind() == std::io::ErrorKind::NotFound => {
                ExitCode::ConfigMissing
            }
            ConfigError::Read { .. } => ExitCode::ConfigMissing,
            ConfigError::Parse { .. }
            | ConfigError::ParseToml { .. }
            | ConfigError::Serialize { .. }
            | ConfigError::Invalid(_) => ExitCode::Config,
        };
        (code, err.to_string())
    })?;
    config
        .validate()
        .map_err(|err| (ExitCode::Config, err.to_string()))?;
    Ok(LoadedConfig { config })
}
