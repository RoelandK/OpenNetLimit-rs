//! Executable verification (`Security/VirusTotalVerifier.cs`): SHA-256 of a local file and a
//! hash-only VirusTotal lookup, with local-path and reparse-point validation.

pub mod virus_total;
pub mod virus_total_key_settings;
pub mod virus_total_options;

pub use virus_total::{IProcessVerifier, VirusTotalVerifier};
pub use virus_total_key_settings::{
    MemoryVirusTotalKeyStore, VirusTotalKeyError, VirusTotalKeySettings, VirusTotalKeyStore,
};
pub use virus_total_options::VirusTotalOptions;
