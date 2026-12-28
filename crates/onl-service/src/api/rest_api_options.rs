use super::api_key_settings::{ApiKeyStore, RegisteredKey};
use super::ProtectedKeyStore;
use crate::http_client::ParsedUrl;
use chrono::Utc;
use onl_core::is_enabled;
use parking_lot::RwLock;
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

pub const DEFAULT_API_URL: &str = "http://127.0.0.1:47719/";

#[derive(Clone, Default)]
struct KeyState {
    keys: Vec<RegisteredKey>,
    /// The key `api_key()` reports for older callers: the first saved key, else the environment.
    key: Option<String>,
    from_environment: bool,
    store: Option<Arc<dyn ApiKeyStore>>,
}

/// REST API listener and authentication options, mirroring `API/RestApiOptions.cs`.
/// Clones share the live API key slot, so `SET_API_KEY` / `CLEAR_API_KEY` / named key changes
/// take effect on the next request without rebuilding the router or server.
#[derive(Clone)]
pub struct RestApiOptions {
    enabled: bool,
    urls: Vec<String>,
    remote_enabled: bool,
    remote_requested: bool,
    environment_api_key: Option<String>,
    state: Arc<RwLock<KeyState>>,
}

impl fmt::Debug for RestApiOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.state.read();
        f.debug_struct("RestApiOptions")
            .field("enabled", &self.enabled)
            .field("urls", &self.urls)
            .field("remote_enabled", &self.remote_enabled)
            .field("remote_requested", &self.remote_requested)
            .field("saved_keys", &state.keys.len())
            .field("from_environment", &state.from_environment)
            .finish()
    }
}

impl Default for RestApiOptions {
    fn default() -> Self {
        Self::create(None, None, false, false)
    }
}

impl RestApiOptions {
    pub fn from_environment() -> Self {
        Self::from_saved_keys(
            std::env::var("OPENNETLIMIT_API_URLS").ok().as_deref(),
            ProtectedKeyStore::load_registered_keys(),
            std::env::var("OPENNETLIMIT_API_KEY").ok().as_deref(),
            is_enabled(
                std::env::var("OPENNETLIMIT_ENABLE_REMOTE_API")
                    .ok()
                    .as_deref(),
            ),
            is_enabled(
                std::env::var("OPENNETLIMIT_API_DISABLED")
                    .ok()
                    .as_deref(),
            ),
        )
    }

    /// Creates options from an explicit key (same as `Create(rawUrls, apiKey, remoteRequested, disabled)`).
    pub fn create(
        raw_urls: Option<&str>,
        api_key: Option<&str>,
        remote_requested: bool,
        disabled: bool,
    ) -> Self {
        Self::create_with_environment(raw_urls, api_key, None, remote_requested, disabled)
    }

    /// A saved key (from `onl api-key set`) wins over `environment_key`, so the last key an
    /// administrator set is the one in use.
    pub fn create_with_environment(
        raw_urls: Option<&str>,
        saved_key: Option<&str>,
        environment_key: Option<&str>,
        remote_requested: bool,
        disabled: bool,
    ) -> Self {
        let saved = saved_key
            .filter(|key| !key.trim().is_empty())
            .map(|key| vec![RegisteredKey::new("default", key)])
            .unwrap_or_default();
        Self::from_saved_keys(raw_urls, saved, environment_key, remote_requested, disabled)
    }

    /// Builds options from named saved keys (loaded from the protected store at startup).
    pub fn from_saved_keys(
        raw_urls: Option<&str>,
        saved: Vec<RegisteredKey>,
        environment_key: Option<&str>,
        remote_requested: bool,
        disabled: bool,
    ) -> Self {
        let saved: Vec<RegisteredKey> = saved
            .into_iter()
            .filter(|entry| !entry.key.trim().is_empty())
            .collect();
        let environment_key = environment_key.filter(|key| !key.trim().is_empty());
        let active_key = saved
            .first()
            .map(|entry| entry.key.clone())
            .or_else(|| environment_key.map(str::to_string));
        let remote_enabled = remote_requested && active_key.is_some();
        let mut urls = parse_urls(raw_urls);
        if !remote_enabled {
            urls.retain(|url| Self::is_loopback_prefix(url));
        }
        if urls.is_empty() {
            urls.push(DEFAULT_API_URL.to_string());
        }
        let from_environment = saved.is_empty() && environment_key.is_some();
        Self {
            enabled: !disabled,
            urls,
            remote_enabled,
            remote_requested,
            environment_api_key: environment_key.map(str::to_string),
            state: Arc::new(RwLock::new(KeyState {
                keys: saved,
                key: active_key,
                from_environment,
                store: None,
            })),
        }
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    pub fn urls(&self) -> &[String] {
        &self.urls
    }

    pub fn remote_enabled(&self) -> bool {
        self.remote_enabled
    }

    pub fn remote_requested(&self) -> bool {
        self.remote_requested
    }

    pub fn environment_api_key(&self) -> Option<&str> {
        self.environment_api_key.as_deref()
    }

    pub fn api_key(&self) -> Option<String> {
        self.state.read().key.clone()
    }

    pub fn key_from_environment(&self) -> bool {
        self.state.read().from_environment
    }

    pub fn has_api_key(&self) -> bool {
        self.api_key()
            .is_some_and(|key| !key.trim().is_empty())
    }

    /// The saved named keys (including secrets), for the key manager.
    pub fn registered_keys(&self) -> Vec<RegisteredKey> {
        self.state.read().keys.clone()
    }

    /// Sets the store used to persist last-used times when a key authenticates.
    pub fn attach_key_store(&self, store: Arc<dyn ApiKeyStore>) {
        self.state.write().store = Some(store);
    }

    /// Puts a new list of saved keys in use right away.
    pub fn replace_saved_keys(&self, keys: Vec<RegisteredKey>) {
        let mut state = self.state.write();
        let active_key = keys
            .first()
            .map(|entry| entry.key.clone())
            .or_else(|| self.environment_api_key.clone());
        state.from_environment = keys.is_empty() && self.environment_api_key.is_some();
        state.key = active_key;
        state.keys = keys;
    }

    /// Puts a key just saved with `onl api-key set` in use.
    pub fn use_saved_key(&self, key: &str) {
        self.replace_saved_keys(vec![RegisteredKey::new("default", key)]);
    }

    /// Goes back to the key the service would start with once the saved ones are gone: the one
    /// in its environment, or none.
    pub fn forget_saved_key(&self) {
        self.replace_saved_keys(Vec::new());
    }

    /// Whether `supplied` is one of the allowed keys. A match against a saved key records when
    /// that key was last used and persists it. Saved keys replace the environment key when any
    /// exist, as before.
    pub fn authenticate(&self, supplied: Option<&str>) -> bool {
        let Some(supplied) = supplied else {
            return false;
        };
        let supplied = supplied.trim();
        if supplied.is_empty() {
            return false;
        }
        let (keys, env_key, from_environment, store) = {
            let state = self.state.read();
            (
                state.keys.clone(),
                self.environment_api_key.clone(),
                state.from_environment,
                state.store.clone(),
            )
        };
        let mut matched_id: Option<String> = None;
        let mut env_matched = false;
        if !keys.is_empty() {
            for entry in &keys {
                if constant_time_eq(entry.key.as_bytes(), supplied.as_bytes()) {
                    matched_id = Some(entry.id.clone());
                }
            }
        } else if from_environment {
            if let Some(env) = env_key {
                env_matched = constant_time_eq(env.as_bytes(), supplied.as_bytes());
            }
        }
        if let Some(id) = matched_id {
            let snapshot = {
                let mut state = self.state.write();
                let Some(entry) = state.keys.iter_mut().find(|entry| entry.id == id) else {
                    return true;
                };
                entry.last_used_at = Some(Utc::now());
                state.keys.clone()
            };
            if let Some(store) = store {
                let _ = store.save_registered_keys(&snapshot);
            }
            return true;
        }
        env_matched
    }

    /// Whether a listener prefix only listens on this PC (`localhost` or a loopback address).
    pub fn is_loopback_prefix(prefix: &str) -> bool {
        let Ok(parsed) = ParsedUrl::parse(prefix) else {
            return false;
        };
        if parsed.scheme != "http" && parsed.scheme != "https" {
            return false;
        }
        if parsed.host.eq_ignore_ascii_case("localhost") {
            return true;
        }
        parsed
            .host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
    }
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn ensure_trailing_slash(url: &str) -> String {
    if url.ends_with('/') {
        url.to_string()
    } else {
        format!("{url}/")
    }
}

fn is_standard_prefix(url: &str) -> bool {
    match ParsedUrl::parse(url) {
        Ok(parsed) => parsed.scheme == "http" || parsed.scheme == "https",
        Err(_) => false,
    }
}

fn is_wildcard_http_listener_prefix(url: &str) -> bool {
    let normalized = url
        .replace("://+:", "://localhost:")
        .replace("://*:", "://localhost:");
    normalized != url && is_standard_prefix(&normalized)
}

fn parse_urls(raw: Option<&str>) -> Vec<String> {
    let Some(raw) = raw else {
        return Vec::new();
    };
    let mut urls: Vec<String> = Vec::new();
    for part in raw.split(&[',', ';'][..]) {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let candidate = ensure_trailing_slash(part);
        if (is_standard_prefix(&candidate) || is_wildcard_http_listener_prefix(&candidate))
            && !urls.iter().any(|existing| existing.eq_ignore_ascii_case(&candidate))
        {
            urls.push(candidate);
        }
    }
    urls
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_prefixes_are_recognized() {
        assert!(RestApiOptions::is_loopback_prefix("http://127.0.0.1:47719/"));
        assert!(RestApiOptions::is_loopback_prefix("http://localhost:47719/"));
        assert!(!RestApiOptions::is_loopback_prefix("http://+:47719/"));
    }
}
