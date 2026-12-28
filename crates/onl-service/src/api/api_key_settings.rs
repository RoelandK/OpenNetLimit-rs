use super::{ProtectedKeyStore, RestApiOptions};
use chrono::{DateTime, Utc};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::Arc;
use uuid::Uuid;

/// The shortest key accepted. A wrong key gets 10 tries a minute, so length keeps a key from
/// being guessed.
pub const MINIMUM_KEY_LENGTH: usize = 16;
/// The longest name a key can be given.
pub const MAX_KEY_NAME_LENGTH: usize = 64;

/// One named API key as stored by the service (including its secret). Serialized only inside
/// the DPAPI-protected key file, never sent to clients.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
pub struct RegisteredKey {
    pub id: String,
    pub name: String,
    pub key: String,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
}

impl Default for RegisteredKey {
    fn default() -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            name: "default".to_string(),
            key: String::new(),
            created_at: Utc::now(),
            last_used_at: None,
        }
    }
}

impl RegisteredKey {
    pub fn new(name: impl Into<String>, key: impl Into<String>) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            name: name.into(),
            key: key.into(),
            created_at: Utc::now(),
            last_used_at: None,
        }
    }

    pub fn info(&self) -> ApiKeyInfo {
        ApiKeyInfo {
            id: self.id.clone(),
            name: self.name.clone(),
            created_at: self.created_at,
            last_used_at: self.last_used_at,
        }
    }
}

/// A named key without its secret, for `onl api-key list`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ApiKeyInfo {
    pub id: String,
    pub name: String,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
}

/// Reply of `API_KEYS` / `onl api-key list`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ApiKeyList {
    pub keys: Vec<ApiKeyInfo>,
    /// True when no saved key exists and the service uses `OPENNETLIMIT_API_KEY`.
    pub environment_key: bool,
}

/// Storage used by [`ApiKeySettings`], injectable for tests.
pub trait ApiKeyStore: Send + Sync {
    fn save_key(&self, key: &str) -> Result<(), String>;
    fn delete_key(&self) -> Result<(), String>;
    fn load_registered_keys(&self) -> Vec<RegisteredKey> {
        Vec::new()
    }
    fn save_registered_keys(&self, _keys: &[RegisteredKey]) -> Result<(), String> {
        Ok(())
    }
    fn delete_registered_keys(&self) -> Result<(), String> {
        Ok(())
    }
}

impl ApiKeyStore for ProtectedKeyStore {
    fn save_key(&self, key: &str) -> Result<(), String> {
        ProtectedKeyStore::save_key(key)
    }

    fn delete_key(&self) -> Result<(), String> {
        ProtectedKeyStore::delete_key()
    }

    fn load_registered_keys(&self) -> Vec<RegisteredKey> {
        ProtectedKeyStore::load_registered_keys()
    }

    fn save_registered_keys(&self, keys: &[RegisteredKey]) -> Result<(), String> {
        ProtectedKeyStore::save_registered_keys(keys)
    }

    fn delete_registered_keys(&self) -> Result<(), String> {
        ProtectedKeyStore::delete_registered_keys()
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

/// Saves, lists or removes the REST API keys for `onl api-key` and puts changes in use at once.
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
        options.attach_key_store(store.clone());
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

    fn trimmed_key<'a>(key: Option<&'a str>) -> Result<&'a str, ApiKeyError> {
        let key = key.map(str::trim);
        if let Some(problem) = Self::problem(key) {
            return Err(ApiKeyError::Invalid(problem));
        }
        Ok(key.unwrap_or(""))
    }

    fn checked_name(raw: Option<&str>, existing: &[RegisteredKey]) -> Result<String, ApiKeyError> {
        let name = raw.map(str::trim).unwrap_or("");
        if name.is_empty() {
            let mut number = existing.len() + 1;
            loop {
                let candidate = format!("Key {number}");
                if !existing.iter().any(|k| k.name.eq_ignore_ascii_case(&candidate)) {
                    return Ok(candidate);
                }
                number += 1;
            }
        }
        if name.chars().count() > MAX_KEY_NAME_LENGTH {
            return Err(ApiKeyError::Invalid(format!(
                "the key name can be at most {MAX_KEY_NAME_LENGTH} characters"
            )));
        }
        if name.chars().any(|ch| ch.is_control()) {
            return Err(ApiKeyError::Invalid(
                "the key name can't hold control characters".to_string(),
            ));
        }
        if existing.iter().any(|k| k.name.eq_ignore_ascii_case(name)) {
            return Err(ApiKeyError::Invalid(format!(
                "there is already an API key named \"{name}\""
            )));
        }
        Ok(name.to_string())
    }

    /// Replaces every saved key with `key` (the original single-key command). Returns the
    /// message to show the user.
    pub fn set(&self, key: Option<&str>) -> Result<String, ApiKeyError> {
        let key = Self::trimmed_key(key)?;
        let keys = vec![RegisteredKey::new("default", key)];
        {
            let _guard = self.lock.lock();
            self.store
                .save_registered_keys(&keys)
                .map_err(ApiKeyError::Storage)?;
            self.options.replace_saved_keys(keys);
        }
        Ok(self.saved_message(true))
    }

    /// Adds a new named key. `key` must already be generated or typed by the caller. Returns the
    /// message to show the user (never including the secret).
    pub fn create(&self, name: Option<&str>, key: Option<&str>) -> Result<String, ApiKeyError> {
        let key = Self::trimmed_key(key)?;
        let _guard = self.lock.lock();
        let mut keys = self.options.registered_keys();
        let name = Self::checked_name(name, &keys)?;
        let entry = RegisteredKey::new(name.clone(), key);
        let id = entry.id.clone();
        keys.push(entry);
        self.store
            .save_registered_keys(&keys)
            .map_err(ApiKeyError::Storage)?;
        self.options.replace_saved_keys(keys);
        let mut message = format!(
            "Saved the API key \"{name}\" (id {id}). It works from now on, and after restarts too."
        );
        message.push_str(&self.remote_note());
        Ok(message)
    }

    /// Lists the saved keys without their secrets, plus whether the environment key is in use.
    pub fn list(&self) -> ApiKeyList {
        ApiKeyList {
            keys: self
                .options
                .registered_keys()
                .iter()
                .map(RegisteredKey::info)
                .collect(),
            environment_key: self.options.key_from_environment(),
        }
    }

    /// Removes one named key by id or name. Other keys keep working.
    pub fn revoke(&self, id_or_name: &str) -> Result<String, ApiKeyError> {
        let wanted = id_or_name.trim();
        if wanted.is_empty() {
            return Err(ApiKeyError::Invalid("give the key's name or id".to_string()));
        }
        let _guard = self.lock.lock();
        let mut keys = self.options.registered_keys();
        let Some(index) = keys
            .iter()
            .position(|k| k.id.eq_ignore_ascii_case(wanted) || k.name.eq_ignore_ascii_case(wanted))
        else {
            return Err(ApiKeyError::Invalid(format!(
                "no API key is named or has the id \"{wanted}\""
            )));
        };
        let removed = keys.remove(index);
        self.store
            .save_registered_keys(&keys)
            .map_err(ApiKeyError::Storage)?;
        self.options.replace_saved_keys(keys);
        let mut message = format!(
            "Revoked the API key \"{}\" (id {}). It stops working right away.",
            removed.name, removed.id
        );
        if self.options.key_from_environment() {
            message.push_str(" The service uses OPENNETLIMIT_API_KEY from its Environment value again.");
        } else if !self.options.has_api_key() {
            message.push_str(
                " No saved key is left, so the REST API refuses changes from now on until a key is added again. An administrator prompt can still make them over the named pipe.",
            );
        }
        Ok(message)
    }

    /// Removes all saved keys and goes back to the environment key (or none), as the next start
    /// would. Returns the message to show the user.
    pub fn clear(&self) -> Result<String, ApiKeyError> {
        {
            let _guard = self.lock.lock();
            self.store.delete_key().map_err(ApiKeyError::Storage)?;
            self.store
                .delete_registered_keys()
                .map_err(ApiKeyError::Storage)?;
            self.options.forget_saved_key();
        }
        if self.options.key_from_environment() {
            return Ok("Removed the saved API keys. The service uses OPENNETLIMIT_API_KEY from its Environment value again, where every local user can read it.".to_string());
        }
        let mut message = "Removed the saved API keys. The REST API refuses changes from now on, until a key is set again. An administrator prompt can still make them over the named pipe.".to_string();
        if self.options.remote_enabled() {
            message.push_str(" Remote requests are refused now, and remote access turns off at the next service start.");
        }
        Ok(message)
    }

    fn remote_note(&self) -> String {
        let mut note = String::new();
        if self.options.enabled() && self.options.remote_requested() && !self.options.remote_enabled() {
            note.push_str(" Remote access turns on at the next service start (Restart-Service OpenNetLimit).");
        }
        if self.options.environment_api_key().is_some() {
            note.push_str(
                " OPENNETLIMIT_API_KEY is still in the service's Environment value, where every local user can read it. The service ignores it now, so remove it.",
            );
        }
        if self.options.key_from_environment() {
            return note;
        }
        let _ = &self.options;
        note
    }

    fn saved_message(&self, _single: bool) -> String {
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
        message
    }
}

/// In-memory [`ApiKeyStore`] useful for tests and as a reference implementation.
#[derive(Default)]
pub struct MemoryKeyStore {
    saved: Mutex<Option<String>>,
    keys: Mutex<Vec<RegisteredKey>>,
    fail_saves: bool,
}

impl MemoryKeyStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_saved(key: impl Into<String>) -> Self {
        let key = key.into();
        Self {
            saved: Mutex::new(Some(key.clone())),
            keys: Mutex::new(vec![RegisteredKey::new("default", key)]),
            fail_saves: false,
        }
    }

    pub fn with_registered_keys(keys: Vec<RegisteredKey>) -> Self {
        let first = keys.first().map(|k| k.key.clone());
        Self {
            saved: Mutex::new(first),
            keys: Mutex::new(keys),
            fail_saves: false,
        }
    }

    pub fn failing_saves() -> Self {
        Self {
            saved: Mutex::new(None),
            keys: Mutex::new(Vec::new()),
            fail_saves: true,
        }
    }

    pub fn saved(&self) -> Option<String> {
        self.saved.lock().clone()
    }

    pub fn registered(&self) -> Vec<RegisteredKey> {
        self.keys.lock().clone()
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

    fn load_registered_keys(&self) -> Vec<RegisteredKey> {
        self.keys.lock().clone()
    }

    fn save_registered_keys(&self, keys: &[RegisteredKey]) -> Result<(), String> {
        if self.fail_saves {
            return Err("CredWrite failed: 5".to_string());
        }
        *self.keys.lock() = keys.to_vec();
        *self.saved.lock() = keys.first().map(|k| k.key.clone());
        Ok(())
    }

    fn delete_registered_keys(&self) -> Result<(), String> {
        self.keys.lock().clear();
        Ok(())
    }
}
