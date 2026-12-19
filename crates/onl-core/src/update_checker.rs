//! Update checking: asks GitHub for the latest release at most once a day. Nothing is downloaded
//! or installed. The network request itself lives in the UI crate; this module holds the version
//! logic and the small persisted state file.

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const LATEST_RELEASE_API: &str =
    "https://api.github.com/repos/SysAdminDoc/OpenNetLimit/releases/latest";
pub const RELEASES_PAGE: &str = "https://github.com/SysAdminDoc/OpenNetLimit/releases/latest";

/// Set to 1 (or true, yes) to turn update checks off on a managed PC.
pub const DISABLE_VARIABLE: &str = "OPENNETLIMIT_NO_UPDATE_CHECK";

pub fn policy_disables_checks() -> bool {
    matches!(
        std::env::var(DISABLE_VARIABLE)
            .ok()
            .map(|v| v.trim().to_ascii_lowercase())
            .as_deref(),
        Some("1") | Some("true") | Some("yes")
    )
}

/// A release newer than the one running, as major.minor.patch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
}

impl Version {
    pub fn new(major: u64, minor: u64, patch: u64) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpdateInfo {
    pub version: Version,
}

/// Reads "v1.2.3", "1.2" or "v2.0.0-beta.1" as major.minor.patch.
pub fn parse_version(tag: Option<&str>) -> Option<Version> {
    let tag = tag?;
    let text = tag.trim().trim_start_matches(['v', 'V']);
    let end = text.find(['-', '+']).unwrap_or(text.len());
    let text = &text[..end];
    let mut parts = text.split('.');
    let major: u64 = parts.next()?.parse().ok()?;
    let minor: u64 = parts.next().unwrap_or("0").parse().ok()?;
    let patch: u64 = parts.next().unwrap_or("0").parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some(Version::new(major, minor, patch))
}

pub fn newer(latest_tag: Option<&str>, current: Version) -> Option<UpdateInfo> {
    parse_version(latest_tag)
        .filter(|latest| *latest > current)
        .map(|version| UpdateInfo { version })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct UpdateState {
    pub enabled: bool,
    #[serde(rename = "checkedAt")]
    pub checked_at: Option<DateTime<Utc>>,
    #[serde(rename = "latestTag")]
    pub latest_tag: Option<String>,
}

impl Default for UpdateState {
    fn default() -> Self {
        Self {
            enabled: true,
            checked_at: None,
            latest_tag: None,
        }
    }
}

pub struct UpdateChecker {
    state_file: std::path::PathBuf,
    disabled_by_policy: bool,
    now: Box<dyn Fn() -> DateTime<Utc> + Send + Sync>,
}

impl UpdateChecker {
    pub fn new(state_file: impl AsRef<Path>, disabled_by_policy: bool) -> Self {
        Self {
            state_file: state_file.as_ref().to_path_buf(),
            disabled_by_policy,
            now: Box::new(Utc::now),
        }
    }

    pub fn with_clock(
        state_file: impl AsRef<Path>,
        disabled_by_policy: bool,
        now: impl Fn() -> DateTime<Utc> + Send + Sync + 'static,
    ) -> Self {
        Self {
            state_file: state_file.as_ref().to_path_buf(),
            disabled_by_policy,
            now: Box::new(now),
        }
    }

    pub fn disabled_by_policy(&self) -> bool {
        self.disabled_by_policy
    }

    pub fn load(&self) -> UpdateState {
        std::fs::read_to_string(&self.state_file)
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, state: &UpdateState) {
        if let Some(parent) = self.state_file.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(state) {
            let _ = std::fs::write(&self.state_file, json);
        }
    }

    pub fn enabled(&self) -> bool {
        !self.disabled_by_policy && self.load().enabled
    }

    pub fn set_enabled(&self, enabled: bool) {
        let mut state = self.load();
        state.enabled = enabled;
        self.save(&state);
    }

    /// Whether the last answer is a day old (or in the future, as when the clock was set back).
    pub fn is_due(&self, state: &UpdateState) -> bool {
        match state.checked_at {
            None => true,
            Some(checked_at) => {
                let now = (self.now)();
                now - checked_at >= Duration::days(1) || now < checked_at
            }
        }
    }

    /// Records an answer from GitHub and returns the newer release, if any.
    pub fn record_answer(&self, state: &mut UpdateState, latest_tag: Option<String>, current: Version) -> Option<UpdateInfo> {
        state.checked_at = Some((self.now)());
        state.latest_tag = latest_tag;
        self.save(state);
        newer(state.latest_tag.as_deref(), current)
    }

    /// Falls back to the last stored answer without asking GitHub.
    pub fn cached_newer(&self, current: Version) -> Option<UpdateInfo> {
        newer(self.load().latest_tag.as_deref(), current)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_versions() {
        assert_eq!(parse_version(Some("v1.2.3")), Some(Version::new(1, 2, 3)));
        assert_eq!(parse_version(Some("1.2")), Some(Version::new(1, 2, 0)));
        assert_eq!(parse_version(Some("v2.0.0-beta.1")), Some(Version::new(2, 0, 0)));
        assert_eq!(parse_version(Some("  V10.0.1+meta ")), Some(Version::new(10, 0, 1)));
        assert_eq!(parse_version(Some("nightly")), None);
        assert_eq!(parse_version(None), None);
    }

    #[test]
    fn compares_versions() {
        let current = Version::new(1, 1, 0);
        assert_eq!(
            newer(Some("v1.2.0"), current),
            Some(UpdateInfo { version: Version::new(1, 2, 0) })
        );
        assert_eq!(newer(Some("v1.1.0"), current), None);
        assert_eq!(newer(Some("v1.0.9"), current), None);
        assert_eq!(newer(None, current), None);
    }

    #[test]
    fn due_after_a_day_or_clock_rollback() {
        let clock = std::sync::Arc::new(std::sync::Mutex::new(
            DateTime::<Utc>::from_timestamp(1_700_000_000, 0).unwrap(),
        ));
        let clock_clone = clock.clone();
        let path = std::env::temp_dir().join(format!("onl-update-test-{}.json", uuid::Uuid::new_v4()));
        let checker = UpdateChecker::with_clock(&path, false, move || *clock_clone.lock().unwrap());
        let mut state = UpdateState { enabled: true, checked_at: Some(*clock.lock().unwrap()), latest_tag: Some("v1.2.0".into()) };
        assert!(!checker.is_due(&state));
        *clock.lock().unwrap() += Duration::hours(25);
        assert!(checker.is_due(&state));
        *clock.lock().unwrap() -= Duration::days(3);
        assert!(checker.is_due(&state));
        state.checked_at = None;
        assert!(checker.is_due(&state));
        let _ = std::fs::remove_file(&path);
    }
}
