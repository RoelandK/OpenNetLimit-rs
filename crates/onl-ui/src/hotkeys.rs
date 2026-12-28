//! Global keyboard shortcuts (Pause/Resume, Show window, Speeds on top) and their per-user file.

use serde::{Deserialize, Serialize};

const INVALID: &str = "Use modifiers Ctrl, Alt or Shift plus a letter, number or F1-F24, like Ctrl+Alt+P.";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HotkeyAction {
    PauseResume,
    ShowWindow,
    SpeedsOnTop,
}

impl HotkeyAction {
    pub const ALL: [HotkeyAction; 3] = [
        HotkeyAction::PauseResume,
        HotkeyAction::ShowWindow,
        HotkeyAction::SpeedsOnTop,
    ];

    /// The id passed to `RegisterHotKey` and returned in `WM_HOTKEY`.
    pub fn id(self) -> i32 {
        match self {
            HotkeyAction::PauseResume => 1,
            HotkeyAction::ShowWindow => 2,
            HotkeyAction::SpeedsOnTop => 3,
        }
    }

    pub fn label_key(self) -> &'static str {
        match self {
            HotkeyAction::PauseResume => "Hotkey_PauseResume",
            HotkeyAction::ShowWindow => "Hotkey_ShowWindow",
            HotkeyAction::SpeedsOnTop => "Hotkey_SpeedsOnTop",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HotkeySpec {
    pub ctrl: bool,
    pub alt: bool,
    pub shift: bool,
    pub vk: u32,
}

impl HotkeySpec {
    /// Parses "Ctrl+Alt+P" style text. Empty, "none" and "off" clear the shortcut.
    pub fn parse(text: &str) -> Result<Option<Self>, String> {
        let trimmed = text.trim();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("none")
            || trimmed.eq_ignore_ascii_case("off")
        {
            return Ok(None);
        }
        let mut ctrl = false;
        let mut alt = false;
        let mut shift = false;
        let mut vk = None;
        for part in trimmed.split('+') {
            let token = part.trim().to_ascii_uppercase();
            if token.is_empty() {
                return Err(INVALID.to_string());
            }
            match token.as_str() {
                "CTRL" | "CONTROL" => ctrl = true,
                "ALT" => alt = true,
                "SHIFT" => shift = true,
                _ => {
                    if vk.is_some() {
                        return Err(INVALID.to_string());
                    }
                    vk = Some(key_vk(&token).ok_or_else(|| INVALID.to_string())?);
                }
            }
        }
        let Some(vk) = vk else {
            return Err(INVALID.to_string());
        };
        if !(ctrl || alt || shift) {
            return Err(INVALID.to_string());
        }
        Ok(Some(Self { ctrl, alt, shift, vk }))
    }

    pub fn format(self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if self.ctrl {
            parts.push("Ctrl".to_string());
        }
        if self.alt {
            parts.push("Alt".to_string());
        }
        if self.shift {
            parts.push("Shift".to_string());
        }
        parts.push(key_name(self.vk));
        parts.join("+")
    }

    /// The `fsModifiers` value for `RegisterHotKey`, including `MOD_NOREPEAT`.
    pub fn modifiers(self) -> u32 {
        const MOD_ALT: u32 = 0x0001;
        const MOD_CONTROL: u32 = 0x0002;
        const MOD_SHIFT: u32 = 0x0004;
        const MOD_NOREPEAT: u32 = 0x4000;
        let mut value = MOD_NOREPEAT;
        if self.alt {
            value |= MOD_ALT;
        }
        if self.ctrl {
            value |= MOD_CONTROL;
        }
        if self.shift {
            value |= MOD_SHIFT;
        }
        value
    }
}

fn key_vk(token: &str) -> Option<u32> {
    let bytes = token.as_bytes();
    if bytes.len() == 1 {
        let c = bytes[0];
        if c.is_ascii_uppercase() || c.is_ascii_digit() {
            return Some(c as u32);
        }
        return None;
    }
    if let Some(number) = token.strip_prefix('F') {
        if let Ok(n) = number.parse::<u32>() {
            if (1..=24).contains(&n) {
                return Some(0x70 + n - 1);
            }
        }
    }
    if token == "SPACE" {
        return Some(0x20);
    }
    None
}

fn key_name(vk: u32) -> String {
    if (0x41..=0x5A).contains(&vk) || (0x30..=0x39).contains(&vk) {
        return ((vk as u8) as char).to_string();
    }
    if (0x70..=0x87).contains(&vk) {
        return format!("F{}", vk - 0x70 + 1);
    }
    if vk == 0x20 {
        return "Space".to_string();
    }
    format!("0x{vk:02X}")
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HotkeysFile {
    pub pause_resume: String,
    pub show_window: String,
    pub speeds_on_top: String,
}

impl Default for HotkeysFile {
    fn default() -> Self {
        Self {
            pause_resume: "Ctrl+Alt+P".to_string(),
            show_window: "Ctrl+Alt+O".to_string(),
            speeds_on_top: "Ctrl+Alt+S".to_string(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HotkeysConfig {
    pub pause_resume: Option<HotkeySpec>,
    pub show_window: Option<HotkeySpec>,
    pub speeds_on_top: Option<HotkeySpec>,
}

impl Default for HotkeysConfig {
    fn default() -> Self {
        let file = HotkeysFile::default();
        Self {
            pause_resume: HotkeySpec::parse(&file.pause_resume).ok().flatten(),
            show_window: HotkeySpec::parse(&file.show_window).ok().flatten(),
            speeds_on_top: HotkeySpec::parse(&file.speeds_on_top).ok().flatten(),
        }
    }
}

impl HotkeysConfig {
    pub fn load() -> Self {
        let path = crate::settings::settings_file("hotkeys.json");
        let Ok(text) = std::fs::read_to_string(path) else {
            return Self::default();
        };
        let file: HotkeysFile = serde_json::from_str(&text).unwrap_or_default();
        Self {
            pause_resume: HotkeySpec::parse(&file.pause_resume).ok().flatten(),
            show_window: HotkeySpec::parse(&file.show_window).ok().flatten(),
            speeds_on_top: HotkeySpec::parse(&file.speeds_on_top).ok().flatten(),
        }
    }

    pub fn save(&self) -> Result<(), String> {
        let file = HotkeysFile {
            pause_resume: self.spec(HotkeyAction::PauseResume).map(HotkeySpec::format).unwrap_or_default(),
            show_window: self.spec(HotkeyAction::ShowWindow).map(HotkeySpec::format).unwrap_or_default(),
            speeds_on_top: self.spec(HotkeyAction::SpeedsOnTop).map(HotkeySpec::format).unwrap_or_default(),
        };
        let json = serde_json::to_string_pretty(&file).map_err(|e| e.to_string())?;
        let path = crate::settings::settings_file("hotkeys.json");
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        std::fs::write(path, json).map_err(|e| e.to_string())
    }

    pub fn spec(&self, action: HotkeyAction) -> Option<HotkeySpec> {
        match action {
            HotkeyAction::PauseResume => self.pause_resume,
            HotkeyAction::ShowWindow => self.show_window,
            HotkeyAction::SpeedsOnTop => self.speeds_on_top,
        }
    }

    pub fn text(&self, action: HotkeyAction) -> String {
        self.spec(action).map(HotkeySpec::format).unwrap_or_default()
    }

    pub fn set_text(&mut self, action: HotkeyAction, text: &str) -> Result<(), String> {
        let spec = HotkeySpec::parse(text)?;
        match action {
            HotkeyAction::PauseResume => self.pause_resume = spec,
            HotkeyAction::ShowWindow => self.show_window = spec,
            HotkeyAction::SpeedsOnTop => self.speeds_on_top = spec,
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_the_three_ctrl_alt_shortcuts() {
        let config = HotkeysConfig::default();
        assert_eq!(config.text(HotkeyAction::PauseResume), "Ctrl+Alt+P");
        assert_eq!(config.text(HotkeyAction::ShowWindow), "Ctrl+Alt+O");
        assert_eq!(config.text(HotkeyAction::SpeedsOnTop), "Ctrl+Alt+S");
        let spec = config.spec(HotkeyAction::PauseResume).unwrap();
        assert_eq!(spec.vk, 'P' as u32);
        assert_eq!(spec.modifiers(), 0x4000 | 0x0001 | 0x0002);
    }

    #[test]
    fn parse_normalises_and_rejects_bad_formats() {
        assert_eq!(HotkeySpec::parse("").unwrap(), None);
        assert_eq!(HotkeySpec::parse(" none ").unwrap(), None);
        let parsed = HotkeySpec::parse(" shift + ctrl + f12 ").unwrap().unwrap();
        assert_eq!(parsed.format(), "Ctrl+Shift+F12");
        assert_eq!(parsed.vk, 0x70 + 11);
        let parsed = HotkeySpec::parse("Alt+9").unwrap().unwrap();
        assert_eq!(parsed.format(), "Alt+9");
        for bad in ["P", "Ctrl+", "Ctrl+Alt", "Ctrl+Alt+PP", "Meta+P", "Ctrl+Alt+F25", "Ctrl+Alt+?"] {
            assert!(HotkeySpec::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn set_text_clears_and_round_trips_the_file_shape() {
        let mut config = HotkeysConfig::default();
        config.set_text(HotkeyAction::ShowWindow, "Ctrl+Alt+H").unwrap();
        assert_eq!(config.text(HotkeyAction::ShowWindow), "Ctrl+Alt+H");
        config.set_text(HotkeyAction::SpeedsOnTop, "").unwrap();
        assert_eq!(config.spec(HotkeyAction::SpeedsOnTop), None);
        assert!(config.set_text(HotkeyAction::PauseResume, "Ctrl+Alt+Oops").is_err());
        assert_eq!(config.text(HotkeyAction::PauseResume), "Ctrl+Alt+P");
        let file = HotkeysFile {
            pause_resume: config.text(HotkeyAction::PauseResume),
            show_window: config.text(HotkeyAction::ShowWindow),
            speeds_on_top: config.text(HotkeyAction::SpeedsOnTop),
        };
        let json = serde_json::to_string(&file).unwrap();
        let back: HotkeysFile = serde_json::from_str(&json).unwrap();
        assert_eq!(back.pause_resume, "Ctrl+Alt+P");
        assert_eq!(back.show_window, "Ctrl+Alt+H");
        assert_eq!(back.speeds_on_top, "");
    }
}
