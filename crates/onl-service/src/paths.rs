//! Well-known data locations used by the service, matching the original C# install.
//!
//! `%ProgramData%\OpenNetLimit` holds `rules.json`, `alerts.json`, `traffic.db`,
//! `last-error.txt`, `paused`, `pc-limit.json`, `ask-mode.json`, `quotas.json`, the
//! `plugins` directory and the legacy `apikey.protected` file.

use std::path::PathBuf;

/// Windows' common application data folder: `%ProgramData%`, falling back to
/// `C:\ProgramData` when the variable is missing or blank.
pub fn program_data_dir() -> PathBuf {
    match std::env::var("ProgramData") {
        Ok(value) if !value.trim().is_empty() => PathBuf::from(value),
        _ => PathBuf::from(r"C:\ProgramData"),
    }
}

/// `%ProgramData%\OpenNetLimit`.
pub fn default_data_dir() -> PathBuf {
    program_data_dir().join("OpenNetLimit")
}

/// `%ProgramData%\OpenNetLimit\plugins`.
pub fn default_plugins_dir() -> PathBuf {
    default_data_dir().join("plugins")
}

/// Legacy DPAPI-protected key file path: `<data>\apikey.protected`.
pub fn legacy_api_key_path() -> PathBuf {
    default_data_dir().join("apikey.protected")
}

/// DPAPI-protected named API keys file: `<data>\api-keys.protected`.
pub fn api_keys_path() -> PathBuf {
    default_data_dir().join("api-keys.protected")
}
