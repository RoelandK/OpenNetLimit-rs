use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// Automatic ping targets, tried in this order: Google Public DNS, then Quad9.
pub const AUTO_PING_CANDIDATES: [&str; 2] = ["8.8.8.8", "9.9.9.9"];
/// Default speed test service (Cloudflare's CDN speed test endpoints).
pub const DEFAULT_SPEED_TEST_BASE_URL: &str = "https://speed.cloudflare.com";
/// Approximate data a download speed test moves (the UI and CLI say this too).
pub const SPEED_TEST_DOWNLOAD_BYTES: u64 = 25_000_000;
/// Approximate data an upload speed test moves.
pub const SPEED_TEST_UPLOAD_BYTES: usize = 10_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SpeedTestSchedule {
    #[default]
    Off,
    Every6Hours,
    Daily,
}

impl SpeedTestSchedule {
    pub const ALL: [SpeedTestSchedule; 3] = [
        SpeedTestSchedule::Off,
        SpeedTestSchedule::Every6Hours,
        SpeedTestSchedule::Daily,
    ];

    pub fn interval_seconds(self) -> Option<i64> {
        match self {
            SpeedTestSchedule::Off => None,
            SpeedTestSchedule::Every6Hours => Some(6 * 3600),
            SpeedTestSchedule::Daily => Some(24 * 3600),
        }
    }
}

/// Latency monitoring, ping target and speed test settings stored in `quality.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct QualitySettings {
    /// Off by default: nothing is pinged until the user turns tracking on.
    pub latency_monitoring: bool,
    /// `None` means automatic (8.8.8.8 then 9.9.9.9); otherwise one IP literal.
    pub ping_target: Option<String>,
    pub speed_test_schedule: SpeedTestSchedule,
    /// `None` means the Cloudflare default; otherwise an http(s) base URL.
    pub speed_test_base_url: Option<String>,
}

impl Default for QualitySettings {
    fn default() -> Self {
        Self {
            latency_monitoring: false,
            ping_target: None,
            speed_test_schedule: SpeedTestSchedule::Off,
            speed_test_base_url: None,
        }
    }
}

impl QualitySettings {
    /// Validates and canonicalises the target and speed test URL.
    pub fn normalized(mut self) -> Result<Self, String> {
        self.ping_target = normalize_ping_target(self.ping_target.as_deref().unwrap_or(""))?;
        self.speed_test_base_url =
            normalize_speed_test_base_url(self.speed_test_base_url.as_deref().unwrap_or(""))?;
        Ok(self)
    }

    pub fn ping_target_ip(&self) -> Option<IpAddr> {
        self.ping_target.as_deref().and_then(|value| value.parse().ok())
    }

    /// The targets to try in order: the user's single target, or the automatic two.
    pub fn ping_candidates(&self) -> Vec<IpAddr> {
        if let Some(ip) = self.ping_target_ip() {
            return vec![ip];
        }
        AUTO_PING_CANDIDATES
            .iter()
            .filter_map(|text| text.parse().ok())
            .collect()
    }

    pub fn speed_test_base_url(&self) -> &str {
        self.speed_test_base_url
            .as_deref()
            .unwrap_or(DEFAULT_SPEED_TEST_BASE_URL)
    }
}

/// Accepts one IP literal, the word `auto`, or an empty string for automatic targets.
pub fn normalize_ping_target(raw: &str) -> Result<Option<String>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("auto") {
        return Ok(None);
    }
    match trimmed.parse::<IpAddr>() {
        Ok(ip) => Ok(Some(ip.to_string())),
        Err(_) => Err(
            "Enter one IP address, like 8.8.8.8 or 2606:4700:4700::1111, or leave it empty for automatic."
                .to_string(),
        ),
    }
}

/// Accepts an http(s) base URL, or an empty string for the Cloudflare default.
pub fn normalize_speed_test_base_url(raw: &str) -> Result<Option<String>, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Ok(None);
    }
    if !(trimmed.starts_with("http://") || trimmed.starts_with("https://"))
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err("Enter an http:// or https:// URL, or leave it empty for Cloudflare.".to_string());
    }
    Ok(Some(trimmed.to_string()))
}

/// A partial quality settings change, for `PUT /api/v1/quality` and `SET_QUALITY`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct QualitySettingsChange {
    pub latency_monitoring: Option<bool>,
    /// `Some("")` or `Some("auto")` clears the override back to automatic.
    pub ping_target: Option<String>,
    pub speed_test_schedule: Option<SpeedTestSchedule>,
    /// `Some("")` clears a custom base URL back to Cloudflare.
    pub speed_test_base_url: Option<String>,
}

impl QualitySettingsChange {
    pub fn is_empty(&self) -> bool {
        self.latency_monitoring.is_none()
            && self.ping_target.is_none()
            && self.speed_test_schedule.is_none()
            && self.speed_test_base_url.is_none()
    }

    pub fn apply_to(self, current: QualitySettings) -> Result<QualitySettings, String> {
        let mut next = current;
        if let Some(on) = self.latency_monitoring {
            next.latency_monitoring = on;
        }
        if let Some(target) = self.ping_target {
            next.ping_target = normalize_ping_target(&target)?;
        }
        if let Some(schedule) = self.speed_test_schedule {
            next.speed_test_schedule = schedule;
        }
        if let Some(url) = self.speed_test_base_url {
            next.speed_test_base_url = normalize_speed_test_base_url(&url)?;
        }
        Ok(next)
    }
}

/// Live latency values from the latest samples.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct LatencySummary {
    pub last_rtt_ms: Option<i64>,
    pub last_lost: bool,
    pub avg_rtt_ms: Option<i64>,
    pub jitter_ms: Option<i64>,
    /// Percentage of samples lost in the recent live window, when any were taken.
    pub loss_percent: Option<f64>,
    /// The target that answered last, or the one tried on a lost sample.
    pub target: Option<String>,
    pub last_sample_at: Option<DateTime<Utc>>,
}

/// One minute of latency samples from `latency_minutes`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LatencyBucket {
    /// Minute start in UTC as `YYYY-MM-DDTHH:MM`.
    pub minute_utc: String,
    pub samples: i64,
    pub lost: i64,
    pub min_ms: Option<i64>,
    pub avg_ms: Option<f64>,
    pub max_ms: Option<i64>,
    pub jitter_ms: Option<f64>,
}

/// One completed or failed speed test.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SpeedTestResult {
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub download_bytes_per_second: i64,
    pub upload_bytes_per_second: i64,
    pub ping_ms: Option<i64>,
    pub jitter_ms: Option<i64>,
    pub server: String,
    pub error: Option<String>,
}

impl Default for SpeedTestResult {
    fn default() -> Self {
        Self {
            started_at: Utc::now(),
            finished_at: Utc::now(),
            download_bytes_per_second: 0,
            upload_bytes_per_second: 0,
            ping_ms: None,
            jitter_ms: None,
            server: String::new(),
            error: None,
        }
    }
}

/// `GET /api/v1/quality` and the `QUALITY` pipe command response.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct QualityStatus {
    pub settings: QualitySettings,
    /// The target last used, or the user's fixed target; `None` before any sample.
    pub effective_ping_target: Option<String>,
    pub latency: LatencySummary,
    pub speed_test_running: bool,
    pub speed_tests: Vec<SpeedTestResult>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ping_target_is_strictly_one_ip_literal_or_auto() {
        assert_eq!(normalize_ping_target("").unwrap(), None);
        assert_eq!(normalize_ping_target("  AUTO ").unwrap(), None);
        assert_eq!(normalize_ping_target(" 8.8.8.8 ").unwrap().as_deref(), Some("8.8.8.8"));
        assert_eq!(
            normalize_ping_target("2606:4700:4700:0:0:0:0:1111").unwrap().as_deref(),
            Some("2606:4700:4700::1111")
        );
        for bad in ["google.com", "https://8.8.8.8", "8.8.8.8:53", "8.8.8.0/24", "8.8.8.8, 9.9.9.9", "1.2.3"] {
            let err = normalize_ping_target(bad).unwrap_err();
            assert!(err.contains("Enter one IP address"), "{bad}: {err}");
        }
    }

    #[test]
    fn default_targets_are_google_then_quad9_and_override_wins() {
        let settings = QualitySettings::default();
        assert!(!settings.latency_monitoring, "tracking is off by default");
        let targets: Vec<String> = settings.ping_candidates().iter().map(ToString::to_string).collect();
        assert_eq!(targets, vec!["8.8.8.8", "9.9.9.9"]);
        let custom = QualitySettings { ping_target: Some("1.0.0.1".into()), ..Default::default() };
        assert_eq!(custom.ping_candidates(), vec!["1.0.0.1".parse::<IpAddr>().unwrap()]);
    }

    #[test]
    fn settings_change_applies_only_given_fields_and_validates() {
        let current = QualitySettings {
            latency_monitoring: true,
            ping_target: Some("8.8.4.4".into()),
            speed_test_schedule: SpeedTestSchedule::Daily,
            speed_test_base_url: Some("https://speed.example.com".into()),
        };
        let changed = QualitySettingsChange {
            latency_monitoring: Some(false),
            ..Default::default()
        }
        .apply_to(current.clone())
        .unwrap();
        assert!(!changed.latency_monitoring);
        assert_eq!(changed.ping_target.as_deref(), Some("8.8.4.4"));
        assert_eq!(changed.speed_test_schedule, SpeedTestSchedule::Daily);

        let cleared = QualitySettingsChange {
            ping_target: Some("auto".into()),
            speed_test_base_url: Some("".into()),
            ..Default::default()
        }
        .apply_to(current.clone())
        .unwrap();
        assert_eq!(cleared.ping_target, None);
        assert_eq!(cleared.speed_test_base_url, None);
        assert_eq!(cleared.speed_test_base_url(), DEFAULT_SPEED_TEST_BASE_URL);

        assert!(QualitySettingsChange { ping_target: Some("example.com".into()), ..Default::default() }
            .apply_to(current.clone())
            .is_err());
        assert!(QualitySettingsChange { speed_test_base_url: Some("ftp://x".into()), ..Default::default() }
            .apply_to(current)
            .is_err());
    }
}
