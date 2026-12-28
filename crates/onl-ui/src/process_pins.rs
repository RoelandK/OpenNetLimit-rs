//! Pinned ("sticky") processes for the Applications table, saved per user next to the other UI
//! settings (`process-pins.json`). Pinned rows stay at the top of the list in the order they were
//! pinned, so they don't jump around as rates change; the pin is matched by process name
//! (case-insensitive), so it also holds when the app restarts with a new process ID.

use crate::settings;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

const FILE_NAME: &str = "process-pins.json";
const LEGACY_FILE_NAME: &str = "process-pins.txt";
const LIST_FILE_NAME: &str = "process-list-pin.json";
const LEGACY_LIST_FILE_NAME: &str = "process-list-pin.txt";
/// Bounds a corrupted or hand-edited file; the oldest pins fall off when full.
const MAX_PINS: usize = 200;

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct PinsFile {
    pins: Vec<String>,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct ListPinFile {
    pinned: bool,
}

/// Whether the whole Applications overview is pinned (its row order frozen). Rows then keep
/// their positions as speeds change; new apps land at the bottom and pinned apps still lead.
pub fn load_list_pinned() -> bool {
    let path = settings::settings_file(LIST_FILE_NAME);
    if let Some(file) = settings::read_json::<ListPinFile>(&path) {
        return file.pinned;
    }
    if !path.exists() {
        if let Ok(text) = std::fs::read_to_string(settings::settings_file(LEGACY_LIST_FILE_NAME)) {
            let pinned = parse_list_pinned(&text);
            save_list_pinned(pinned);
            let _ = std::fs::remove_file(settings::settings_file(LEGACY_LIST_FILE_NAME));
            return pinned;
        }
    }
    false
}

fn parse_list_pinned(text: &str) -> bool {
    matches!(
        text.trim().to_ascii_lowercase().as_str(),
        "pinned" | "on" | "true" | "1"
    )
}

pub fn save_list_pinned(pinned: bool) {
    let path = settings::settings_file(LIST_FILE_NAME);
    settings::write_json_best_effort(&path, &ListPinFile { pinned });
    let _ = std::fs::remove_file(settings::settings_file(LEGACY_LIST_FILE_NAME));
}

/// How a process name is stored and compared: trimmed and lowercased.
pub fn pin_key(process_name: &str) -> String {
    process_name.trim().to_lowercase()
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProcessPins {
    /// Normalized process names in pin order (first pinned sits at the top).
    order: Vec<String>,
}

fn pins_path() -> PathBuf {
    settings::settings_file(FILE_NAME)
}

impl ProcessPins {
    /// Loads the saved pins, ignoring a missing file (an empty set).
    pub fn load() -> Self {
        let path = pins_path();
        if let Some(file) = settings::read_json::<PinsFile>(&path) {
            return Self::from_pins(file.pins);
        }
        if !path.exists() {
            if let Ok(text) = std::fs::read_to_string(settings::settings_file(LEGACY_FILE_NAME)) {
                let pins = Self::parse_legacy(&text);
                pins.save();
                let _ = std::fs::remove_file(settings::settings_file(LEGACY_FILE_NAME));
                return pins;
            }
        }
        Self::default()
    }

    fn from_pins(pins: Vec<String>) -> Self {
        let mut order: Vec<String> = Vec::new();
        for entry in pins {
            let key = pin_key(&entry);
            if key.is_empty() || order.contains(&key) {
                continue;
            }
            order.push(key);
            if order.len() >= MAX_PINS {
                break;
            }
        }
        Self { order }
    }

    fn parse_legacy(text: &str) -> Self {
        Self::from_pins(text.lines().map(str::to_string).collect())
    }

    fn to_json(&self) -> String {
        let mut text = serde_json::to_string_pretty(&PinsFile {
            pins: self.order.clone(),
        })
        .unwrap_or_default();
        text.push('\n');
        text
    }

    pub fn save(&self) {
        let path = pins_path();
        settings::write_json_best_effort(
            &path,
            &PinsFile {
                pins: self.order.clone(),
            },
        );
        let _ = std::fs::remove_file(settings::settings_file(LEGACY_FILE_NAME));
    }

    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }

    pub fn len(&self) -> usize {
        self.order.len()
    }

    /// The pinned process names (normalized) in pin order.
    pub fn names(&self) -> &[String] {
        &self.order
    }

    /// Where the process sits in the pinned group, or `None` when it isn't pinned.
    pub fn rank(&self, process_name: &str) -> Option<usize> {
        let key = pin_key(process_name);
        if key.is_empty() {
            return None;
        }
        self.order.iter().position(|pinned| pinned == &key)
    }

    pub fn contains(&self, process_name: &str) -> bool {
        self.rank(process_name).is_some()
    }

    /// Pins the process at the end of the pinned group, or unpins it when it already is.
    /// Returns whether it is pinned afterwards.
    pub fn toggle(&mut self, process_name: &str) -> bool {
        let key = pin_key(process_name);
        if key.is_empty() {
            return false;
        }
        if let Some(index) = self.order.iter().position(|pinned| pinned == &key) {
            self.order.remove(index);
            false
        } else {
            if self.order.len() >= MAX_PINS {
                self.order.remove(0);
            }
            self.order.push(key);
            true
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_trims_lowercases_and_drops_blanks_and_duplicates() {
        let pins = ProcessPins::parse_legacy("  Steam \r\n\nchrome\nSTEAM\n   \t\ndiscord\n");
        assert_eq!(pins.names(), &["steam", "chrome", "discord"]);
        assert_eq!(pins.len(), 3);
        assert!(pins.contains("Steam"));
        assert!(pins.contains("STEAM "));
        assert!(!pins.contains("zoom"));
        assert_eq!(pins.rank("chrome"), Some(1));
        assert_eq!(pins.rank("discord"), Some(2));
        assert_eq!(pins.rank(""), None);
        let from_json = ProcessPins::from_pins(vec![" Steam ".into(), "chrome".into(), "STEAM".into(), " ".into()]);
        assert_eq!(from_json.names(), &["steam", "chrome"]);
    }

    #[test]
    fn to_json_round_trips_through_pins_file() {
        let mut pins = ProcessPins::default();
        pins.toggle("steam");
        pins.toggle("Discord");
        let text = pins.to_json();
        let file: PinsFile = serde_json::from_str(&text).unwrap();
        assert_eq!(file.pins, vec!["steam", "discord"]);
        assert_eq!(ProcessPins::from_pins(file.pins), pins);
        let empty = ProcessPins::default();
        let file: PinsFile = serde_json::from_str(&empty.to_json()).unwrap();
        assert!(file.pins.is_empty());
    }

    #[test]
    fn toggle_pins_in_order_and_unpins_by_name() {
        let mut pins = ProcessPins::default();
        assert!(pins.toggle("steam"));
        assert!(pins.toggle("chrome"));
        assert_eq!(pins.names(), &["steam", "chrome"]);
        // Pinning a second instance of an already pinned app keeps it where it is.
        assert!(!pins.toggle("STEAM"));
        assert_eq!(pins.names(), &["chrome"]);
        // Pinning again puts it at the end of the pinned group.
        assert!(pins.toggle("steam"));
        assert_eq!(pins.names(), &["chrome", "steam"]);
        // Blank names are ignored.
        assert!(!pins.toggle("   "));
        assert_eq!(pins.len(), 2);
    }

    #[test]
    fn overview_pin_setting_parses_known_values_and_ignores_the_rest() {
        for on in ["pinned", "pinned\n", " ON ", "true", "1"] {
            assert!(parse_list_pinned(on), "{on:?}");
        }
        for off in ["", "off", "false", "0", "pinned maybe"] {
            assert!(!parse_list_pinned(off), "{off:?}");
        }
    }

    #[test]
    fn pin_count_is_bounded_and_drops_the_oldest() {
        let mut pins = ProcessPins::default();
        for index in 0..MAX_PINS + 5 {
            assert!(pins.toggle(&format!("app{index}")));
        }
        assert_eq!(pins.len(), MAX_PINS);
        assert!(!pins.contains("app4"), "five pins fell off the front: 0..=4");
        assert!(pins.contains("app5"), "the oldest pin still kept");
        assert!(pins.contains(&format!("app{}", MAX_PINS + 4)));
    }
}
