use crate::api::ProtectedKeyStore;
use crate::geo::geo_ip_options::clamp_cache_hours;
use onl_core::ipc::DiagnosticInfo;
use onl_core::is_enabled;
use parking_lot::RwLock;
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Clone)]
struct KeyInUse {
    key: Option<String>,
    from_environment: bool,
}

/// Options for [`super::VirusTotalVerifier`]. Reads a saved key, the
/// `OPENNETLIMIT_VIRUSTOTAL_API_KEY` environment variable, `OPENNETLIMIT_VIRUSTOTAL_DISABLED` and
/// `OPENNETLIMIT_VIRUSTOTAL_CACHE_HOURS`. Clones share the live key slot, so `SET_VIRUSTOTAL_KEY`
/// takes effect on the next lookup without rebuilding the verifier.
#[derive(Debug, Clone)]
pub struct VirusTotalOptions {
    pub enabled: bool,
    environment_api_key: Option<String>,
    pub cache_duration: Duration,
    key: Arc<RwLock<KeyInUse>>,
}

impl Default for VirusTotalOptions {
    fn default() -> Self {
        Self::create(None, None, false, Duration::from_secs(12 * 60 * 60))
    }
}

impl VirusTotalOptions {
    /// A key saved with `onl virustotal-key set` wins over one in the service's environment.
    pub fn create(
        saved_key: Option<&str>,
        environment_key: Option<&str>,
        disabled: bool,
        cache_duration: Duration,
    ) -> Self {
        let saved = saved_key.map(str::trim).filter(|key| !key.is_empty());
        let environment = environment_key
            .map(str::trim)
            .filter(|key| !key.is_empty())
            .map(str::to_string);
        let key = match saved {
            Some(saved) => KeyInUse {
                key: Some(saved.to_string()),
                from_environment: false,
            },
            None => KeyInUse {
                key: environment.clone(),
                from_environment: environment.is_some(),
            },
        };
        Self {
            enabled: !disabled,
            environment_api_key: environment,
            cache_duration,
            key: Arc::new(RwLock::new(key)),
        }
    }

    pub fn is_configured(&self) -> bool {
        self.enabled
            && self
                .current_api_key()
                .is_some_and(|key| !key.trim().is_empty())
    }

    /// The key in use. `onl virustotal-key` changes it while the service runs, so every lookup
    /// reads it again.
    pub fn current_api_key(&self) -> Option<String> {
        self.key.read().key.clone()
    }

    pub fn key_from_environment(&self) -> bool {
        self.key.read().from_environment
    }

    pub fn environment_api_key(&self) -> Option<&str> {
        self.environment_api_key.as_deref()
    }

    /// Puts a key just saved with `onl virustotal-key set` in use.
    pub fn use_saved_key(&self, key: &str) {
        *self.key.write() = KeyInUse {
            key: Some(key.to_string()),
            from_environment: false,
        };
    }

    /// Goes back to the key in the service's environment, or none, as the next start would.
    pub fn forget_saved_key(&self) {
        *self.key.write() = KeyInUse {
            key: self.environment_api_key.clone(),
            from_environment: self.environment_api_key.is_some(),
        };
    }

    /// Says how VirusTotal is set up in the service's status, and never the key.
    pub fn describe(&self, diagnostics: &mut DiagnosticInfo) {
        diagnostics.virus_total_configured = self.is_configured();
        diagnostics.virus_total_key_saved = self
            .current_api_key()
            .is_some_and(|key| !key.trim().is_empty())
            && !self.key_from_environment();
        diagnostics.virus_total_key_in_environment = self.environment_api_key.is_some();
    }

    /// What to warn about when the key sits in the service's environment, where every account on
    /// the PC can read it. None when it isn't there.
    pub fn environment_key_warning(&self) -> Option<String> {
        self.environment_api_key.as_ref()?;
        if self.key_from_environment() {
            Some(
                "The VirusTotal key comes from OPENNETLIMIT_VIRUSTOTAL_API_KEY in the service's environment, which every account on this PC can read. Run `onl virustotal-key set` in an Administrator terminal to keep it where only the service can read it, then remove the variable and restart the service.".to_string(),
            )
        } else {
            Some(
                "OPENNETLIMIT_VIRUSTOTAL_API_KEY is still in the service's environment, where every account on this PC can read it. The service uses the key saved with `onl virustotal-key set` and ignores this one, so remove the variable.".to_string(),
            )
        }
    }

    pub fn from_env() -> Self {
        let cache_hours = std::env::var("OPENNETLIMIT_VIRUSTOTAL_CACHE_HOURS")
            .ok()
            .and_then(|raw| raw.trim().parse::<f64>().ok())
            .map(clamp_cache_hours)
            .unwrap_or(12.0);
        let saved = ProtectedKeyStore::load_virustotal_key();
        let environment = std::env::var("OPENNETLIMIT_VIRUSTOTAL_API_KEY").ok();
        Self::create(
            saved.as_deref(),
            environment.as_deref(),
            is_enabled(
                std::env::var("OPENNETLIMIT_VIRUSTOTAL_DISABLED")
                    .ok()
                    .as_deref(),
            ),
            Duration::from_secs_f64(cache_hours * 3600.0),
        )
    }

    pub fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    pub fn api_key(mut self, api_key: impl Into<String>) -> Self {
        let key = api_key.into();
        self.key = Arc::new(RwLock::new(KeyInUse {
            key: Some(key),
            from_environment: false,
        }));
        self
    }

    pub fn cache_duration(mut self, duration: Duration) -> Self {
        self.cache_duration = duration;
        self
    }
}
