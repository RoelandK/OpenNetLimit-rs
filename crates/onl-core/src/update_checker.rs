//! Update checking: asks GitHub for the latest release at most once a day. Nothing is downloaded
//! or installed. The network request itself lives in the UI crate; this module holds the version
//! logic and the small persisted state file.

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// The repository this Rust port publishes its own builds from. The update check must ask this
/// repository's releases, not the original C# project's (whose releases are different software
/// and carry unrelated version numbers).
pub const RELEASE_REPO: &str = "RoelandK/OpenNetLimit-rs";
pub const LATEST_RELEASE_API: &str =
    "https://api.github.com/repos/RoelandK/OpenNetLimit-rs/releases/latest";
pub const RELEASES_PAGE: &str = "https://github.com/RoelandK/OpenNetLimit-rs/releases/latest";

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
    /// Which repository the last answer came from. An answer saved by an older build that asked
    /// the original OpenNetLimit repository is ignored, so its version (e.g. 1.3.1) is never
    /// offered as an update for this Rust port.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

impl Default for UpdateState {
    fn default() -> Self {
        Self {
            enabled: true,
            checked_at: None,
            latest_tag: None,
            source: None,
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
        let Some(mut state) = std::fs::read_to_string(&self.state_file)
            .ok()
            .and_then(|text| serde_json::from_str::<UpdateState>(&text).ok())
        else {
            return UpdateState::default();
        };
        // Keep the user's on/off choice, but forget any cached release from another repository
        // (the original C# project) so it isn't shown as an update and this repo is asked anew.
        if state.source.as_deref() != Some(RELEASE_REPO) {
            state.checked_at = None;
            state.latest_tag = None;
            state.source = None;
        }
        state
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
        state.source = Some(RELEASE_REPO.to_string());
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
        let now = DateTime::<Utc>::from_timestamp(1_700_000_000, 0).unwrap();
        let path = std::env::temp_dir().join(format!("onl-update-test-{}.json", uuid::Uuid::new_v4()));
        let checker = UpdateChecker::new(&path, false);
        let mut state = UpdateState {
            enabled: true,
            checked_at: Some(now),
            latest_tag: Some("v1.2.0".into()),
            source: Some(RELEASE_REPO.into()),
        };
        // Compare against the real clock: a check stamped in 2023 is long due.
        assert!(checker.is_due(&state));
        state.checked_at = Some(Utc::now() + Duration::hours(1));
        assert!(checker.is_due(&state), "a future stamp counts as due");
        let mut fresh = UpdateState {
            checked_at: Some(Utc::now()),
            ..UpdateState::default()
        };
        assert!(!checker.is_due(&fresh));
        fresh.checked_at = None;
        assert!(checker.is_due(&fresh));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn update_check_asks_this_rust_ports_repository_not_the_original() {
        assert_eq!(RELEASE_REPO, "RoelandK/OpenNetLimit-rs");
        assert_eq!(
            LATEST_RELEASE_API,
            "https://api.github.com/repos/RoelandK/OpenNetLimit-rs/releases/latest"
        );
        assert_eq!(
            RELEASES_PAGE,
            "https://github.com/RoelandK/OpenNetLimit-rs/releases/latest"
        );
        assert!(!LATEST_RELEASE_API.contains("SysAdminDoc"));
        assert!(!RELEASES_PAGE.contains("SysAdminDoc"));
    }

    #[test]
    fn a_cached_release_from_the_original_repository_is_ignored() {
        let path = std::env::temp_dir().join(format!("onl-update-test-{}.json", uuid::Uuid::new_v4()));
        // What an older build wrote after asking SysAdminDoc/OpenNetLimit: version 1.3.1.
        std::fs::write(
            &path,
            r#"{"enabled":false,"checkedAt":"2026-12-26T12:00:00Z","latestTag":"v1.3.1"}"#,
        )
        .unwrap();
        let checker = UpdateChecker::new(&path, false);
        let state = checker.load();
        assert!(!state.enabled, "the user's on/off choice is kept");
        assert_eq!(state.latest_tag, None, "the original project's tag is dropped");
        assert!(state.checked_at.is_none(), "so this repository is asked again");
        assert_eq!(checker.cached_newer(Version::new(1, 1, 0)), None);
        assert!(checker.is_due(&state));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn answers_from_this_repository_are_cached_and_offered() {
        let path = std::env::temp_dir().join(format!("onl-update-test-{}.json", uuid::Uuid::new_v4()));
        let checker = UpdateChecker::new(&path, false);
        let mut state = checker.load();
        let current = Version::new(1, 1, 0);
        // Same version as running: nothing to offer.
        assert_eq!(checker.record_answer(&mut state, Some("v1.1.0".into()), current), None);
        // A newer release of this Rust port is offered.
        let offer = checker.record_answer(&mut state, Some("v1.2.0".into()), current);
        assert_eq!(offer, Some(UpdateInfo { version: Version::new(1, 2, 0) }));
        assert_eq!(state.source.as_deref(), Some(RELEASE_REPO));
        // And it survives a reload from disk.
        let reloaded = checker.load();
        assert_eq!(reloaded.latest_tag.as_deref(), Some("v1.2.0"));
        assert_eq!(reloaded.source.as_deref(), Some(RELEASE_REPO));
        assert_eq!(
            checker.cached_newer(current),
            Some(UpdateInfo { version: Version::new(1, 2, 0) })
        );
        // A saved state from another source is ignored on load.
        let mut other = reloaded.clone();
        other.source = Some("SomeoneElse/OpenNetLimit".into());
        checker.save(&other);
        assert_eq!(checker.load().latest_tag, None);
        assert_eq!(checker.cached_newer(current), None);
        let _ = std::fs::remove_file(&path);
    }
}
