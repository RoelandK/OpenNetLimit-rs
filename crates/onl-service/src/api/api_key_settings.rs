use super::{ProtectedKeyStore, RestApiOptions};
use parking_lot::Mutex;
use std::fmt;
use std::sync::Arc;

/// The shortest key accepted. A wrong key gets 10 tries a minute, so length keeps a key from
/// being guessed.
pub const MINIMUM_KEY_LENGTH: usize = 16;

/// Storage used by [`ApiKeySettings`], injectable for tests.
pub trait ApiKeyStore: Send + Sync {
    fn save_key(&self, key: &str) -> Result<(), String>;
    fn delete_key(&self) -> Result<(), String>;
}

impl ApiKeyStore for ProtectedKeyStore {
    fn save_key(&self, key: &str) -> Result<(), String> {
        ProtectedKeyStore::save_key(key)
    }

    fn delete_key(&self) -> Result<(), String> {
        ProtectedKeyStore::delete_key()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiKeyError {
    /// The key is too short, has spaces, or is missing.
    Invalid(String),
    /// The protected store could not save or remove the key.
    Storage(String),
}

impl fmt::Display for ApiKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ApiKeyError::Invalid(message) => write!(f, "{message}"),
            ApiKeyError::Storage(message) => write!(f, "couldn't save the key: {message}"),
        }
    }
}

impl std::error::Error for ApiKeyError {}

/// Saves or removes the REST API key for `onl api-key` and puts the change in use right away.
pub struct ApiKeySettings {
    options: RestApiOptions,
    store: Arc<dyn ApiKeyStore>,
    lock: Mutex<()>,
}

impl ApiKeySettings {
    /// Production constructor: Credential Manager / DPAPI-backed store.
    pub fn new(options: RestApiOptions) -> Self {
        Self::with_store(options, Arc::new(ProtectedKeyStore))
    }

    /// Injectable constructor used by tests and hosts with their own store.
    pub fn with_store(options: RestApiOptions, store: Arc<dyn ApiKeyStore>) -> Self {
        Self {
            options,
            store,
            lock: Mutex::new(()),
        }
    }

    /// Why a key won't do, or `None` when it will.
    pub fn problem(key: Option<&str>) -> Option<String> {
        let key = key.unwrap_or("");
        if key.is_empty() {
            return Some("give a key".to_string());
        }
        if key.chars().count() < MINIMUM_KEY_LENGTH {
            return Some(format!("the key needs at least {MINIMUM_KEY_LENGTH} characters"));
        }
        if key.chars().any(|ch| !('!'..='~').contains(&ch)) {
            return Some("the key can hold letters, digits and symbols, with no spaces".to_string());
        }
        None
    }

    /// Saves `key` and uses it from now on. Returns the message to show the user.
    pub fn set(&self, key: Option<&str>) -> Result<String, ApiKeyError> {
        let key = key.map(str::trim);
        if let Some(problem) = Self::problem(key) {
            return Err(ApiKeyError::Invalid(problem));
        }
        let key = key.unwrap_or("");
        {
            let _guard = self.lock.lock();
            self.store.save_key(key).map_err(ApiKeyError::Storage)?;
            self.options.use_saved_key(key);
        }
        let mut message = if self.options.enabled() {
            "Saved the API key. The REST API takes it from now on, and after restarts too.".to_string()
        } else {
            "Saved the API key. The REST API is turned off (OPENNETLIMIT_API_DISABLED), so the key is used once it's back on.".to_string()
        };
        if self.options.enabled() && self.options.remote_requested() && !self.options.remote_enabled() {
            message.push_str(" Remote access turns on at the next service start (Restart-Service OpenNetLimit).");
        }
        if self.options.environment_api_key().is_some() {
            message.push_str(
                " OPENNETLIMIT_API_KEY is still in the service's Environment value, where every local user can read it. The service ignores it now, so remove it.",
            );
        }
        Ok(message)
    }

    /// Removes the saved key and goes back to the environment key (or none), as the next start
    /// would. Returns the message to show the user.
    pub fn clear(&self) -> Result<String, ApiKeyError> {
        {
            let _guard = self.lock.lock();
            self.store.delete_key().map_err(ApiKeyError::Storage)?;
            self.options.forget_saved_key();
        }
        if self.options.key_from_environment() {
            return Ok("Removed the saved API key. The service uses OPENNETLIMIT_API_KEY from its Environment value again, where every local user can read it.".to_string());
        }
        let mut message = "Removed the saved API key. The REST API refuses changes from now on, until a key is set again. An administrator prompt can still make them over the named pipe.".to_string();
        if self.options.remote_enabled() {
            message.push_str(" Remote requests are refused now, and remote access turns off at the next service start.");
        }
        Ok(message)
    }
}

/// In-memory [`ApiKeyStore`] useful for tests and as a reference implementation.
#[derive(Default)]
pub struct MemoryKeyStore {
    saved: Mutex<Option<String>>,
    fail_saves: bool,
}

impl MemoryKeyStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_saved(key: impl Into<String>) -> Self {
        Self {
            saved: Mutex::new(Some(key.into())),
            fail_saves: false,
        }
    }

    pub fn failing_saves() -> Self {
        Self {
            saved: Mutex::new(None),
            fail_saves: true,
        }
    }

    pub fn saved(&self) -> Option<String> {
        self.saved.lock().clone()
    }
}

impl ApiKeyStore for MemoryKeyStore {
    fn save_key(&self, key: &str) -> Result<(), String> {
        if self.fail_saves {
            return Err("CredWrite failed: 5".to_string());
        }
        *self.saved.lock() = Some(key.to_string());
        Ok(())
    }

    fn delete_key(&self) -> Result<(), String> {
        *self.saved.lock() = None;
        Ok(())
    }
}
