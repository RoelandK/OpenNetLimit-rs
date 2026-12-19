use crate::http_client::ParsedUrl;
use onl_core::is_enabled;
use std::time::Duration;

pub const DEFAULT_GEOIP_ENDPOINT: &str = "https://free.freeipapi.com/api/json/";
pub const DEFAULT_GEOIP_CACHE_HOURS: f64 = 24.0;

/// Options for [`super::FreeIpApiGeoIpResolver`]. Reads `OPENNETLIMIT_GEOIP_ENABLED`,
/// `OPENNETLIMIT_GEOIP_ENDPOINT` and `OPENNETLIMIT_GEOIP_CACHE_HOURS`.
#[derive(Debug, Clone)]
pub struct GeoIpOptions {
    pub enabled: bool,
    pub endpoint: String,
    pub cache_duration: Duration,
}

impl Default for GeoIpOptions {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: DEFAULT_GEOIP_ENDPOINT.to_string(),
            cache_duration: Duration::from_secs(24 * 60 * 60),
        }
    }
}

impl GeoIpOptions {
    pub fn from_env() -> Self {
        let cache_hours = std::env::var("OPENNETLIMIT_GEOIP_CACHE_HOURS")
            .ok()
            .and_then(|raw| raw.trim().parse::<f64>().ok())
            .map(clamp_cache_hours)
            .unwrap_or(DEFAULT_GEOIP_CACHE_HOURS);
        let endpoint = std::env::var("OPENNETLIMIT_GEOIP_ENDPOINT")
            .ok()
            .map(|raw| raw.trim().to_string())
            .filter(|raw| !raw.is_empty() && ParsedUrl::parse(raw).is_ok())
            .unwrap_or_else(|| DEFAULT_GEOIP_ENDPOINT.to_string());
        Self {
            enabled: is_enabled(std::env::var("OPENNETLIMIT_GEOIP_ENABLED").ok().as_deref()),
            endpoint,
            cache_duration: Duration::from_secs_f64(cache_hours * 3600.0),
        }
    }

    pub fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    pub fn endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint = endpoint.into();
        self
    }

    pub fn cache_duration(mut self, duration: Duration) -> Self {
        self.cache_duration = duration;
        self
    }
}

/// Clamps cache hours to 0.25..=168, as the original does.
pub fn clamp_cache_hours(hours: f64) -> f64 {
    if hours.is_nan() {
        DEFAULT_GEOIP_CACHE_HOURS
    } else {
        hours.clamp(0.25, 168.0)
    }
}
