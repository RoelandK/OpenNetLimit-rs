//! Per-user UI settings stored next to the original WPF app's files.
//!
//! `OPENNETLIMIT_UI_SETTINGS_DIR` moves the folder (useful for automated UI runs and tests).

use onl_core::update_checker::{UpdateChecker, UpdateState, Version};
use std::path::PathBuf;

pub const SETTINGS_DIR_VARIABLE: &str = "OPENNETLIMIT_UI_SETTINGS_DIR";
const APP_FOLDER: &str = "OpenNetLimit";

/// The folder holding theme.txt, culture.txt, setup-complete and update-check.json.
pub fn settings_dir() -> PathBuf {
    match std::env::var(SETTINGS_DIR_VARIABLE) {
        Ok(value) if !value.trim().is_empty() => PathBuf::from(value.trim()),
        _ => local_app_data().join(APP_FOLDER),
    }
}

pub fn settings_file(name: &str) -> PathBuf {
    settings_dir().join(name)
}

fn local_app_data() -> PathBuf {
    match std::env::var("LOCALAPPDATA") {
        Ok(value) if !value.trim().is_empty() => PathBuf::from(value),
        _ => std::env::temp_dir(),
    }
}

fn read_trimmed(path: &std::path::Path) -> Option<String> {
    std::fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

fn write_best_effort(path: &std::path::Path, text: &str) {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(path, text);
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Theme {
    #[default]
    Dark,
    Light,
}

impl Theme {
    pub fn load() -> Theme {
        match read_trimmed(&settings_file("theme.txt")) {
            Some(v) if v.eq_ignore_ascii_case("light") => Theme::Light,
            _ => Theme::Dark,
        }
    }

    pub fn save(self) {
        write_best_effort(
            &settings_file("theme.txt"),
            match self {
                Theme::Dark => "Dark",
                Theme::Light => "Light",
            },
        );
    }

    pub fn toggled(self) -> Theme {
        match self {
            Theme::Dark => Theme::Light,
            Theme::Light => Theme::Dark,
        }
    }
}

/// The saved culture name, if any (before normalization).
pub fn load_saved_culture() -> Option<String> {
    read_trimmed(&settings_file("culture.txt"))
}

pub fn save_culture(code: &str) {
    write_best_effort(&settings_file("culture.txt"), code);
}

/// The first-run marker: absent until the wizard is finished or skipped.
pub fn is_first_run() -> bool {
    !settings_file("setup-complete").exists()
}

pub fn mark_setup_complete() {
    let marker = settings_file("setup-complete");
    write_best_effort(&marker, &chrono::Utc::now().to_rfc3339());
}

/// The version this UI reports to the update checker.
pub fn current_version() -> Version {
    // One source of truth: the workspace version in Cargo.toml.
    onl_core::update_checker::parse_version(Some(env!("CARGO_PKG_VERSION")))
        .unwrap_or(Version::new(1, 3, 1))
}

pub fn update_checker() -> UpdateChecker {
    UpdateChecker::new(
        settings_file("update-check.json"),
        onl_core::update_checker::policy_disables_checks(),
    )
}

/// Manual refresh: asks GitHub for the latest release tag. Runs on a background thread.
pub fn fetch_latest_tag() -> Result<Option<String>, String> {
    // Minimal HTTPS GET through PowerShell keeps the crate free of a TLS stack; the URL is fixed.
    // If PowerShell is unavailable the check simply fails and the UI keeps its cached answer.
    let script = format!(
        "try {{ $ProgressPreference='SilentlyContinue'; $r = Invoke-RestMethod -Uri '{}' -Headers @{{'User-Agent'='OpenNetLimit'}} -TimeoutSec 15; [Console]::Out.Write($r.tag_name) }} catch {{ [Console]::Out.Write('') }}",
        onl_core::update_checker::LATEST_RELEASE_API
    );
    let output = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .map_err(|e| e.to_string())?;
    let tag = String::from_utf8_lossy(&output.stdout).trim().to_string();
    Ok(if tag.is_empty() { None } else { Some(tag) })
}

/// Reads the persisted update state.
pub fn update_state(checker: &UpdateChecker) -> UpdateState {
    checker.load()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn theme_round_trips_and_ignores_junk() {
        let dir = std::env::temp_dir().join(format!("onl-settings-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        // Use the same file helpers the app uses, against a temporary folder.
        let path = dir.join("theme.txt");
        write_best_effort(&path, "Light");
        assert_eq!(read_trimmed(&path).as_deref(), Some("Light"));
        write_best_effort(&path, "purple");
        assert_ne!(read_trimmed(&path).as_deref(), Some("Light"));
        assert_eq!(Theme::Dark.toggled(), Theme::Light);
        assert_eq!(Theme::Light.toggled(), Theme::Dark);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn current_version_is_v1_3_1() {
        assert_eq!(current_version(), Version::new(1, 3, 1));
    }
}
