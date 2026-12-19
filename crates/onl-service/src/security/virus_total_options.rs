use crate::geo::geo_ip_options::clamp_cache_hours;
use onl_core::is_enabled;
use std::time::Duration;

/// Options for [`super::VirusTotalVerifier`]. Reads `OPENNETLIMIT_VIRUSTOTAL_API_KEY`,
/// `OPENNETLIMIT_VIRUSTOTAL_DISABLED` and `OPENNETLIMIT_VIRUSTOTAL_CACHE_HOURS`.
#[derive(Debug, Clone)]
pub struct VirusTotalOptions {
    pub enabled: bool,
    pub api_key: Option<String>,
    pub cache_duration: Duration,
}

impl Default for VirusTotalOptions {
    fn default() -> Self {
        Self {
            enabled: true,
            api_key: None,
            cache_duration: Duration::from_secs(12 * 60 * 60),
        }
    }
}

impl VirusTotalOptions {
    pub fn is_configured(&self) -> bool {
        self.enabled
            && self
                .api_key
                .as_deref()
                .is_some_and(|key| !key.trim().is_empty())
    }

    pub fn from_env() -> Self {
        let cache_hours = std::env::var("OPENNETLIMIT_VIRUSTOTAL_CACHE_HOURS")
            .ok()
            .and_then(|raw| raw.trim().parse::<f64>().ok())
            .map(clamp_cache_hours)
            .unwrap_or(12.0);
        Self {
            enabled: !is_enabled(
                std::env::var("OPENNETLIMIT_VIRUSTOTAL_DISABLED")
                    .ok()
                    .as_deref(),
            ),
            api_key: std::env::var("OPENNETLIMIT_VIRUSTOTAL_API_KEY").ok(),
            cache_duration: Duration::from_secs_f64(cache_hours * 3600.0),
        }
    }

    pub fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    pub fn api_key(mut self, api_key: impl Into<String>) -> Self {
        self.api_key = Some(api_key.into());
        self
    }

    pub fn cache_duration(mut self, duration: Duration) -> Self {
        self.cache_duration = duration;
        self
    }
}
