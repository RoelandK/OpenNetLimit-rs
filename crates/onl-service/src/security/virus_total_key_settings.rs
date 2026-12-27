use super::VirusTotalOptions;
use crate::api::ProtectedKeyStore;
use parking_lot::Mutex;
use std::fmt;
use std::sync::Arc;

/// Storage used by [`VirusTotalKeySettings`], injectable for tests.
pub trait VirusTotalKeyStore: Send + Sync {
    fn save_key(&self, key: &str) -> Result<(), String>;
    fn delete_key(&self) -> Result<(), String>;
}

impl VirusTotalKeyStore for ProtectedKeyStore {
    fn save_key(&self, key: &str) -> Result<(), String> {
        ProtectedKeyStore::save_virustotal_key(key)
    }

    fn delete_key(&self) -> Result<(), String> {
        ProtectedKeyStore::delete_virustotal_key()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VirusTotalKeyError {
    /// The key is empty or has characters a header can't carry.
    Invalid(String),
    /// The protected store could not save or remove the key.
    Storage(String),
}

impl fmt::Display for VirusTotalKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VirusTotalKeyError::Invalid(message) => write!(f, "{message}"),
            VirusTotalKeyError::Storage(message) => write!(f, "couldn't save the key: {message}"),
        }
    }
}

impl std::error::Error for VirusTotalKeyError {}

fn fits_in_a_header(key: &str) -> bool {
    key.chars().all(|ch| ('!'..='~').contains(&ch))
}

/// Saves or removes the VirusTotal key for `onl virustotal-key`, in the protected store the REST
/// API's key is in, and puts the change in use right away.
pub struct VirusTotalKeySettings {
    options: VirusTotalOptions,
    store: Arc<dyn VirusTotalKeyStore>,
    lock: Mutex<()>,
}

impl VirusTotalKeySettings {
    /// Production constructor: Credential Manager backed store.
    pub fn new(options: VirusTotalOptions) -> Self {
        Self::with_store(options, Arc::new(ProtectedKeyStore))
    }

    /// Injectable constructor used by tests and hosts with their own store.
    pub fn with_store(options: VirusTotalOptions, store: Arc<dyn VirusTotalKeyStore>) -> Self {
        Self {
            options,
            store,
            lock: Mutex::new(()),
        }
    }

    pub fn options(&self) -> &VirusTotalOptions {
        &self.options
    }

    /// Saves `key` and uses it from now on. Returns the message to show the user.
    pub fn set(&self, key: Option<&str>) -> Result<String, VirusTotalKeyError> {
        let key = key.map(str::trim);
        let Some(key) = key.filter(|key| !key.is_empty()) else {
            return Err(VirusTotalKeyError::Invalid("give a key".to_string()));
        };
        if !fits_in_a_header(key) {
            return Err(VirusTotalKeyError::Invalid(
                "the key can hold letters, digits and symbols, with no spaces".to_string(),
            ));
        }
        {
            let _guard = self.lock.lock();
            self.store.save_key(key).map_err(VirusTotalKeyError::Storage)?;
            self.options.use_saved_key(key);
        }
        let mut message = if self.options.enabled {
            "Saved the VirusTotal key. Lookups use it from now on, and after restarts too."
                .to_string()
        } else {
            "Saved the VirusTotal key. Lookups are turned off (OPENNETLIMIT_VIRUSTOTAL_DISABLED), so the key is used once they're back on.".to_string()
        };
        if self.options.environment_api_key().is_some() {
            message.push_str(
                " OPENNETLIMIT_VIRUSTOTAL_API_KEY is still in the service's environment, where every account on this PC can read it. The service ignores it now, so remove it.",
            );
        }
        Ok(message)
    }

    /// Removes the saved key and goes back to the one in the service's environment, or none, as
    /// the next start would. Returns the message to show the user.
    pub fn clear(&self) -> Result<String, VirusTotalKeyError> {
        {
            let _guard = self.lock.lock();
            self.store
                .delete_key()
                .map_err(VirusTotalKeyError::Storage)?;
            self.options.forget_saved_key();
        }
        if self.options.key_from_environment() {
            Ok("Removed the saved VirusTotal key. The service uses OPENNETLIMIT_VIRUSTOTAL_API_KEY from its environment again, where every account on this PC can read it.".to_string())
        } else {
            Ok("Removed the saved VirusTotal key. Lookups are off from now on, until a key is set again.".to_string())
        }
    }
}

/// In-memory [`VirusTotalKeyStore`] useful for tests.
#[derive(Default)]
pub struct MemoryVirusTotalKeyStore {
    saved: Mutex<Option<String>>,
    fail_saves: bool,
    fail_deletes: bool,
}

impl MemoryVirusTotalKeyStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_saved(key: impl Into<String>) -> Self {
        Self {
            saved: Mutex::new(Some(key.into())),
            fail_saves: false,
            fail_deletes: false,
        }
    }

    pub fn failing_saves() -> Self {
        Self {
            saved: Mutex::new(None),
            fail_saves: true,
            fail_deletes: false,
        }
    }

    pub fn failing_deletes() -> Self {
        Self {
            saved: Mutex::new(None),
            fail_saves: false,
            fail_deletes: true,
        }
    }

    pub fn saved(&self) -> Option<String> {
        self.saved.lock().clone()
    }
}

impl VirusTotalKeyStore for MemoryVirusTotalKeyStore {
    fn save_key(&self, key: &str) -> Result<(), String> {
        if self.fail_saves {
            return Err("CredWrite failed: 5".to_string());
        }
        *self.saved.lock() = Some(key.to_string());
        Ok(())
    }

    fn delete_key(&self) -> Result<(), String> {
        if self.fail_deletes {
            return Err("CredDelete failed: 5".to_string());
        }
        *self.saved.lock() = None;
        Ok(())
    }
}
