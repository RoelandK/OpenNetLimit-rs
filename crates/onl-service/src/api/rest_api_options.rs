use crate::api::ProtectedKeyStore;
use crate::http_client::ParsedUrl;
use onl_core::is_enabled;
use parking_lot::RwLock;
use std::net::IpAddr;
use std::sync::Arc;

pub const DEFAULT_API_URL: &str = "http://127.0.0.1:47719/";

#[derive(Debug, Clone)]
struct KeyInUse {
    key: Option<String>,
    from_environment: bool,
}

/// REST API listener and authentication options, mirroring `API/RestApiOptions.cs`.
/// Clones share the live API key slot, so `SET_API_KEY` / `CLEAR_API_KEY` take effect on the
/// next request without rebuilding the router or server.
#[derive(Debug, Clone)]
pub struct RestApiOptions {
    enabled: bool,
    urls: Vec<String>,
    remote_enabled: bool,
    remote_requested: bool,
    environment_api_key: Option<String>,
    key: Arc<RwLock<KeyInUse>>,
}

impl Default for RestApiOptions {
    fn default() -> Self {
        Self::create(None, None, false, false)
    }
}

impl RestApiOptions {
    pub fn from_environment() -> Self {
        Self::create_with_environment(
            std::env::var("OPENNETLIMIT_API_URLS").ok().as_deref(),
            ProtectedKeyStore::load_key().as_deref(),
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
        let saved_key = saved_key.filter(|key| !key.trim().is_empty());
        let environment_key = environment_key.filter(|key| !key.trim().is_empty());
        let api_key = saved_key.or(environment_key).map(str::to_string);
        let remote_enabled = remote_requested && api_key.is_some();
        let mut urls = parse_urls(raw_urls);
        if !remote_enabled {
            urls.retain(|url| Self::is_loopback_prefix(url));
        }
        if urls.is_empty() {
            urls.push(DEFAULT_API_URL.to_string());
        }
        let from_environment = saved_key.is_none() && environment_key.is_some();
        Self {
            enabled: !disabled,
            urls,
            remote_enabled,
            remote_requested,
            environment_api_key: environment_key.map(str::to_string),
            key: Arc::new(RwLock::new(KeyInUse {
                key: api_key,
                from_environment,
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
        self.key.read().key.clone()
    }

    pub fn key_from_environment(&self) -> bool {
        self.key.read().from_environment
    }

    pub fn has_api_key(&self) -> bool {
        self.api_key()
            .is_some_and(|key| !key.trim().is_empty())
    }

    /// Puts a key just saved with `onl api-key set` in use.
    pub fn use_saved_key(&self, key: &str) {
        let mut slot = self.key.write();
        *slot = KeyInUse {
            key: Some(key.to_string()),
            from_environment: false,
        };
    }

    /// Goes back to the key the service would start with once the saved one is gone: the one
    /// in its environment, or none.
    pub fn forget_saved_key(&self) {
        let mut slot = self.key.write();
        *slot = KeyInUse {
            key: self.environment_api_key.clone(),
            from_environment: self.environment_api_key.is_some(),
        };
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

fn is_supported_prefix(url: &str) -> bool {
    is_standard_prefix(url) || is_wildcard_http_listener_prefix(url)
}

fn parse_urls(raw: Option<&str>) -> Vec<String> {
    let Some(raw) = raw.filter(|r| !r.trim().is_empty()) else {
        return vec![DEFAULT_API_URL.to_string()];
    };
    let mut seen: Vec<String> = Vec::new();
    let mut urls = Vec::new();
    for part in raw.split([';', ',']) {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let url = ensure_trailing_slash(part);
        if !is_supported_prefix(&url) {
            continue;
        }
        let lower = url.to_ascii_lowercase();
        if !seen.contains(&lower) {
            seen.push(lower);
            urls.push(url);
        }
    }
    urls
}
