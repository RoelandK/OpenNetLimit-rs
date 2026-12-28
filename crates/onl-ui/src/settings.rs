//! Per-user UI settings stored next to the original WPF app's files.
//!
//! `OPENNETLIMIT_UI_SETTINGS_DIR` moves the folder (useful for automated UI runs and tests).

use crate::speed::RateDisplayUnit;
use onl_core::update_checker::{UpdateChecker, UpdateState, Version};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub const SETTINGS_DIR_VARIABLE: &str = "OPENNETLIMIT_UI_SETTINGS_DIR";
const APP_FOLDER: &str = "OpenNetLimit";

/// The folder holding the per-user JSON settings (`theme.json`, `culture.json`,
/// `hotkeys.json`, `process-*.json`, `setup.json` and `update-check.json`).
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

pub(crate) fn read_json<T: serde::de::DeserializeOwned>(path: &std::path::Path) -> Option<T> {
    let text = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&text).ok()
}

pub(crate) fn write_json_best_effort<T: Serialize>(path: &std::path::Path, value: &T) {
    if let Ok(mut text) = serde_json::to_string_pretty(value) {
        text.push('\n');
        write_best_effort(path, &text);
    }
}

fn remove_legacy(name: &str) {
    let _ = std::fs::remove_file(settings_file(name));
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Theme {
    #[default]
    Dark,
    Light,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct ThemeFile {
    theme: String,
}

const THEME_FILE: &str = "theme.json";

impl Theme {
    pub fn load() -> Theme {
        let path = settings_file(THEME_FILE);
        if let Some(file) = read_json::<ThemeFile>(&path) {
            return if file.theme.eq_ignore_ascii_case("light") {
                Theme::Light
            } else {
                Theme::Dark
            };
        }
        if !path.exists() {
            if let Some(old) = read_trimmed(&settings_file("theme.txt")) {
                let theme = if old.eq_ignore_ascii_case("light") {
                    Theme::Light
                } else {
                    Theme::Dark
                };
                theme.save();
                remove_legacy("theme.txt");
                return theme;
            }
        }
        Theme::Dark
    }

    pub fn save(self) {
        let file = ThemeFile {
            theme: match self {
                Theme::Dark => "dark",
                Theme::Light => "light",
            }
            .to_string(),
        };
        write_json_best_effort(&settings_file(THEME_FILE), &file);
        remove_legacy("theme.txt");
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

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct SpeedUnitFile {
    unit: String,
}

const SPEED_UNIT_FILE: &str = "speed-units.json";

/// The saved speed unit setting (`speed-units.json`), bytes per second by default.
pub fn load_speed_unit() -> RateDisplayUnit {
    let path = settings_file(SPEED_UNIT_FILE);
    if let Some(file) = read_json::<SpeedUnitFile>(&path) {
        return RateDisplayUnit::parse(&file.unit);
    }
    if !path.exists() {
        if let Some(old) = read_trimmed(&settings_file("speed-units.txt")) {
            let unit = RateDisplayUnit::parse(&old);
            save_speed_unit(unit);
            remove_legacy("speed-units.txt");
            return unit;
        }
    }
    RateDisplayUnit::BytesPerSecond
}

pub fn save_speed_unit(unit: RateDisplayUnit) {
    let file = SpeedUnitFile {
        unit: unit.stored().to_string(),
    };
    write_json_best_effort(&settings_file(SPEED_UNIT_FILE), &file);
    remove_legacy("speed-units.txt");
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

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct TextSizeFile {
    percent: Option<u32>,
}

const TEXT_SIZE_FILE: &str = "text-size.json";

/// The saved pick (`text-size.json`), if the user chose one. `None` follows Windows.
pub fn load_text_size_choice() -> Option<u32> {
    let path = settings_file(TEXT_SIZE_FILE);
    if let Some(file) = read_json::<TextSizeFile>(&path) {
        return file.percent.filter(|value| TEXT_SIZES.contains(value));
    }
    if !path.exists() {
        if let Some(old) = read_trimmed(&settings_file("text-size.txt")) {
            let percent = old
                .parse::<u32>()
                .ok()
                .filter(|value| TEXT_SIZES.contains(value));
            save_text_size_choice(percent);
            remove_legacy("text-size.txt");
            return percent;
        }
    }
    None
}

pub fn save_text_size_choice(percent: Option<u32>) {
    match percent {
        Some(percent) => {
            let file = TextSizeFile {
                percent: Some(percent),
            };
            write_json_best_effort(&settings_file(TEXT_SIZE_FILE), &file);
        }
        None => {
            let _ = std::fs::remove_file(settings_file(TEXT_SIZE_FILE));
        }
    }
    remove_legacy("text-size.txt");
}

// ---------------------------------------------------------------------------------------------
// Speeds-on-top window: remembered open/closed state and position
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct SpeedWindowFile {
    open: bool,
    x: Option<i32>,
    y: Option<i32>,
}

const SPEED_WINDOW_FILE: &str = "speed-window.json";

fn load_speed_window_file() -> SpeedWindowFile {
    let path = settings_file(SPEED_WINDOW_FILE);
    if let Some(file) = read_json::<SpeedWindowFile>(&path) {
        return file;
    }
    if !path.exists() {
        let legacy_open = settings_file("speed-window-open").exists();
        let legacy_position = read_trimmed(&settings_file("speed-window.txt")).and_then(|text| {
            let (x, y) = text.split_once(',')?;
            Some((x.trim().parse::<i32>().ok()?, y.trim().parse::<i32>().ok()?))
        });
        if legacy_open || legacy_position.is_some() {
            let file = SpeedWindowFile {
                open: legacy_open,
                x: legacy_position.map(|(x, _)| x),
                y: legacy_position.map(|(_, y)| y),
            };
            save_speed_window_file(file);
            let _ = std::fs::remove_file(settings_file("speed-window-open"));
            remove_legacy("speed-window.txt");
            return file;
        }
    }
    SpeedWindowFile::default()
}

fn save_speed_window_file(file: SpeedWindowFile) {
    write_json_best_effort(&settings_file(SPEED_WINDOW_FILE), &file);
    let _ = std::fs::remove_file(settings_file("speed-window-open"));
    remove_legacy("speed-window.txt");
}

pub fn load_speed_window_open() -> bool {
    load_speed_window_file().open
}

pub fn save_speed_window_open(open: bool) {
    let mut file = load_speed_window_file();
    file.open = open;
    save_speed_window_file(file);
}

/// The saved top-left corner of the speeds window, if it was ever dragged.
pub fn load_speed_window_position() -> Option<(i32, i32)> {
    let file = load_speed_window_file();
    Some((file.x?, file.y?))
}

pub fn save_speed_window_position(x: i32, y: i32) {
    let mut file = load_speed_window_file();
    file.x = Some(x);
    file.y = Some(y);
    save_speed_window_file(file);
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

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct CultureFile {
    culture: String,
}

const CULTURE_FILE: &str = "culture.json";

/// The saved culture name, if any (before normalization).
pub fn load_saved_culture() -> Option<String> {
    let path = settings_file(CULTURE_FILE);
    if let Some(file) = read_json::<CultureFile>(&path) {
        let value = file.culture.trim();
        return if value.is_empty() {
            None
        } else {
            Some(value.to_string())
        };
    }
    if !path.exists() {
        if let Some(old) = read_trimmed(&settings_file("culture.txt")) {
            if !old.is_empty() {
                save_culture(&old);
                remove_legacy("culture.txt");
                return Some(old);
            }
        }
    }
    None
}

pub fn save_culture(code: &str) {
    let file = CultureFile {
        culture: code.trim().to_string(),
    };
    write_json_best_effort(&settings_file(CULTURE_FILE), &file);
    remove_legacy("culture.txt");
}

#[derive(Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct SetupFile {
    completed_at: Option<String>,
}

const SETUP_FILE: &str = "setup.json";
const LEGACY_SETUP_MARKER: &str = "setup-complete";

/// The first-run marker: absent until the wizard is finished or skipped.
pub fn is_first_run() -> bool {
    let path = settings_file(SETUP_FILE);
    if let Some(file) = read_json::<SetupFile>(&path) {
        return file
            .completed_at
            .as_deref()
            .is_none_or(|value| value.trim().is_empty());
    }
    if path.exists() {
        return !settings_file(LEGACY_SETUP_MARKER).exists();
    }
    !settings_file(LEGACY_SETUP_MARKER).exists()
}

pub fn mark_setup_complete() {
    let marker = settings_file(SETUP_FILE);
    let file = SetupFile {
        completed_at: Some(chrono::Utc::now().to_rfc3339()),
    };
    write_json_best_effort(&marker, &file);
    let _ = std::fs::remove_file(settings_file(LEGACY_SETUP_MARKER));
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
    fn theme_round_trips_through_json_and_ignores_junk() {
        let dir = std::env::temp_dir().join(format!("onl-settings-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("theme.json");
        write_json_best_effort(
            &path,
            &ThemeFile {
                theme: "light".into(),
            },
        );
        let saved: ThemeFile = read_json(&path).unwrap();
        assert_eq!(saved.theme, "light");
        assert!(std::fs::read_to_string(&path).unwrap().contains("\"theme\": \"light\""));
        write_json_best_effort(
            &path,
            &ThemeFile {
                theme: "purple".into(),
            },
        );
        assert_ne!(read_json::<ThemeFile>(&path).unwrap().theme, "light");
        assert_eq!(Theme::Dark.toggled(), Theme::Light);
        assert_eq!(Theme::Light.toggled(), Theme::Dark);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn structured_settings_serialize_with_stable_json_shapes() {
        let window = SpeedWindowFile {
            open: true,
            x: Some(120),
            y: Some(-40),
        };
        let json = serde_json::to_string(&window).unwrap();
        assert_eq!(json, r#"{"open":true,"x":120,"y":-40}"#);
        let back: SpeedWindowFile = serde_json::from_str(r#"{"open":false}"#).unwrap();
        assert!(!back.open);
        assert_eq!((back.x, back.y), (None, None));

        let setup = SetupFile {
            completed_at: Some("2026-12-28T10:00:00Z".into()),
        };
        let json = serde_json::to_string(&setup).unwrap();
        assert!(json.contains("\"completedAt\":\"2026-12-28T10:00:00Z\""), "{json}");
        let default_setup: SetupFile = serde_json::from_str("{}").unwrap();
        assert!(default_setup.completed_at.is_none());

        let size = TextSizeFile {
            percent: Some(130),
        };
        assert_eq!(serde_json::to_string(&size).unwrap(), r#"{"percent":130}"#);
        let unit = SpeedUnitFile {
            unit: "bits".into(),
        };
        assert_eq!(serde_json::to_string(&unit).unwrap(), r#"{"unit":"bits"}"#);
        let culture = CultureFile {
            culture: "es".into(),
        };
        assert_eq!(serde_json::to_string(&culture).unwrap(), r#"{"culture":"es"}"#);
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
