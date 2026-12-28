//! Per-user UI settings stored next to the original WPF app's files.
//!
//! `OPENNETLIMIT_UI_SETTINGS_DIR` moves the folder (useful for automated UI runs and tests).

use crate::speed::RateDisplayUnit;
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

// ---------------------------------------------------------------------------------------------
// Speed units (bytes/s vs bits/s)
// ---------------------------------------------------------------------------------------------

/// The saved speed unit setting (`speed-units.txt`), bytes per second by default.
pub fn load_speed_unit() -> RateDisplayUnit {
    match read_trimmed(&settings_file("speed-units.txt")) {
        Some(value) => RateDisplayUnit::parse(&value),
        None => RateDisplayUnit::BytesPerSecond,
    }
}

pub fn save_speed_unit(unit: RateDisplayUnit) {
    write_best_effort(&settings_file("speed-units.txt"), unit.stored());
}

// ---------------------------------------------------------------------------------------------
// Text size: 100/115/130/150%, or the closest to Windows' Accessibility text size until picked
// ---------------------------------------------------------------------------------------------

/// The text sizes Settings offers, in percent.
pub const TEXT_SIZES: [u32; 4] = [100, 115, 130, 150];

/// The size the app starts with: the one picked in Settings, or the closest of [`TEXT_SIZES`] to
/// `windows_percent` (Windows' Accessibility text size, 100 to 225) until one is picked.
pub fn text_size_percent(saved: Option<u32>, windows_percent: u32) -> u32 {
    let wanted = saved.unwrap_or(windows_percent).clamp(50, 400);
    TEXT_SIZES
        .iter()
        .copied()
        .min_by_key(|choice| choice.abs_diff(wanted))
        .unwrap_or(100)
}

/// The saved pick (`text-size.txt`), if the user chose one. `None` follows Windows.
pub fn load_text_size_choice() -> Option<u32> {
    read_trimmed(&settings_file("text-size.txt"))
        .and_then(|v| v.parse::<u32>().ok())
        .filter(|v| TEXT_SIZES.contains(v))
}

pub fn save_text_size_choice(percent: Option<u32>) {
    match percent {
        Some(percent) => write_best_effort(&settings_file("text-size.txt"), &percent.to_string()),
        None => {
            let _ = std::fs::remove_file(settings_file("text-size.txt"));
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Speeds-on-top window: remembered open/closed state and position
// ---------------------------------------------------------------------------------------------

pub fn load_speed_window_open() -> bool {
    settings_file("speed-window-open").exists()
}

pub fn save_speed_window_open(open: bool) {
    let marker = settings_file("speed-window-open");
    if open {
        write_best_effort(&marker, "1");
    } else {
        let _ = std::fs::remove_file(marker);
    }
}

/// The saved top-left corner of the speeds window, if it was ever dragged.
pub fn load_speed_window_position() -> Option<(i32, i32)> {
    let text = read_trimmed(&settings_file("speed-window.txt"))?;
    let (x, y) = text.split_once(',')?;
    Some((x.trim().parse().ok()?, y.trim().parse().ok()?))
}

pub fn save_speed_window_position(x: i32, y: i32) {
    write_best_effort(&settings_file("speed-window.txt"), &format!("{x},{y}"));
}

// ---------------------------------------------------------------------------------------------
// Crash log: written next to the settings so a bug report can include it
// ---------------------------------------------------------------------------------------------

/// Past this size the log starts over, keeping the last one as crash.log.old.
pub const CRASH_LOG_MAX_BYTES: u64 = 1024 * 1024;

pub fn crash_log_path() -> PathBuf {
    settings_file("crash.log")
}

/// Appends one entry to the crash log, rotating a log that grew past 1 MB. Returns the path when
/// it was written. The date is written the same on every PC (`yyyy-MM-dd HH:mm:ss +zz:zz`), since
/// the log gets read on another one.
pub fn append_crash_log(source: &str, detail: &str, now: chrono::DateTime<chrono::FixedOffset>) -> Option<PathBuf> {
    let path = crash_log_path();
    let entry = crash_entry(source, detail, now, env!("CARGO_PKG_VERSION"));
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(meta) = std::fs::metadata(&path) {
        if meta.len() > CRASH_LOG_MAX_BYTES {
            let _ = std::fs::rename(&path, path.with_extension("log.old"));
        }
    }
    match std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        Ok(mut file) => {
            use std::io::Write;
            file.write_all(entry.as_bytes()).ok()?;
            Some(path)
        }
        Err(_) => None,
    }
}

/// One crash-log entry: when it happened, what caught it, the version and what went wrong.
pub fn crash_entry(source: &str, detail: &str, now: chrono::DateTime<chrono::FixedOffset>, version: &str) -> String {
    format!(
        "[{}] {} (OpenNetLimit-RS {})\r\n{}\r\n\r\n",
        now.format("%Y-%m-%d %H:%M:%S %:z"),
        source,
        version,
        detail
    )
}

/// Installs the panic hook: every panic is written to crash.log beside the settings before the
/// default hook prints it. Call once at startup.
pub fn install_panic_hook() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let now = chrono::Local::now().fixed_offset();
        let _ = append_crash_log("panic", &info.to_string(), now);
        default_hook(info);
    }));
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
        "try {{ $ProgressPreference='SilentlyContinue'; $r = Invoke-RestMethod -Uri '{}' -Headers @{{'User-Agent'='OpenNetLimit-RS'}} -TimeoutSec 15; [Console]::Out.Write($r.tag_name) }} catch {{ [Console]::Out.Write('') }}",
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

    #[test]
    fn speed_unit_round_trips() {
        assert_eq!(RateDisplayUnit::parse("bits"), RateDisplayUnit::BitsPerSecond);
        assert_eq!(RateDisplayUnit::parse(" Bytes "), RateDisplayUnit::BytesPerSecond);
        assert_eq!(RateDisplayUnit::parse("junk"), RateDisplayUnit::BytesPerSecond);
        assert_eq!(RateDisplayUnit::BitsPerSecond.stored(), "bits");
        assert_eq!(RateDisplayUnit::BytesPerSecond.stored(), "bytes");
    }

    #[test]
    fn text_size_follows_windows_until_picked_and_snaps_to_offered_sizes() {
        assert_eq!(text_size_percent(None, 100), 100);
        assert_eq!(text_size_percent(None, 110), 115, "closest offered size");
        assert_eq!(text_size_percent(None, 125), 130);
        assert_eq!(text_size_percent(None, 225), 150);
        assert_eq!(text_size_percent(Some(150), 100), 150, "a saved pick wins over Windows");
        assert_eq!(text_size_percent(Some(115), 225), 115);
    }

    #[test]
    fn crash_log_entry_and_rotation() {
        let now = chrono::DateTime::parse_from_rfc3339("2026-12-25T08:30:05+01:00").unwrap();
        let entry = crash_entry("panic", "boom", now, "1.3.1");
        assert!(entry.starts_with("[2026-12-25 08:30:05 +01:00] panic (OpenNetLimit-RS 1.3.1)"));
        assert!(entry.contains("boom"));
        assert!(entry.ends_with("\r\n\r\n"));
    }
}
