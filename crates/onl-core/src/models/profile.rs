use super::{AutoPauseConfig, NetworkState, WholePcLimit};
use crate::impl_json_enum;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fmt;

/// Summary of one configured rule profile returned by the service control plane.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ProfileSummary {
    pub name: String,
    pub is_active: bool,
    pub is_default: bool,
    pub rule_count: i32,
    /// The programs that switch to it while they run.
    pub programs: Vec<String>,
    /// The networks that switch to it while the PC is on them.
    pub networks: Vec<String>,
    /// The whole-PC limit in force while it's active, or None when it goes by the one for every profile.
    pub pc_limit: Option<WholePcLimit>,
}

/// Snapshot of all configured profiles and the currently active profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfilesSnapshot {
    pub active_profile: String,
    pub profiles: Vec<ProfileSummary>,
    /// Programs and networks may switch the profile. False while one picked by hand stays.
    pub automatic: bool,
    /// What chose the active profile. None from a service too old to say.
    pub choice: Option<ProfileChoice>,
}

impl Default for ProfilesSnapshot {
    fn default() -> Self {
        Self {
            active_profile: ProfilesState::DEFAULT_PROFILE_NAME.to_string(),
            profiles: Vec::new(),
            automatic: false,
            choice: None,
        }
    }
}

/// Persisted set of named rule profiles and the active profile selection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfilesState {
    /// The profile last picked by hand. A program or network that switches the profile doesn't
    /// change it, so it's the one that comes back when the last of them ends.
    pub active_profile: String,
    pub profiles: Vec<String>,
    /// Whether programs and networks switch the profile. None in a file from before they could.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub automatic: Option<bool>,
    /// What switches to each profile, for the profiles that have anything listed.
    pub triggers: HashMap<String, ProfileTriggers>,
    /// The profiles with a whole-PC limit of their own, which takes the place of the one for every
    /// profile. One that's off means no limit while that profile is active.
    pub pc_limits: HashMap<String, WholePcLimit>,
}

impl Default for ProfilesState {
    fn default() -> Self {
        Self {
            active_profile: Self::DEFAULT_PROFILE_NAME.to_string(),
            profiles: vec![Self::DEFAULT_PROFILE_NAME.to_string()],
            automatic: None,
            triggers: HashMap::new(),
            pc_limits: HashMap::new(),
        }
    }
}

impl ProfilesState {
    pub const DEFAULT_PROFILE_NAME: &'static str = "Default";
    pub const MAX_PROFILES: usize = 32;
    pub const MAX_PROFILE_NAME_LENGTH: usize = 64;

    /// A file from before this existed keeps the profile someone had picked, and Default is where nobody had.
    pub fn is_automatic(&self) -> bool {
        self.automatic
            .unwrap_or_else(|| Self::is_default_name(&self.active_profile))
    }

    pub fn triggers_of(&self, profile: &str) -> ProfileTriggers {
        self.triggers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(profile))
            .map(|(_, triggers)| triggers.clone())
            .unwrap_or_default()
    }

    pub fn pc_limit_of(&self, profile: &str) -> Option<WholePcLimit> {
        self.pc_limits
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(profile))
            .map(|(_, limit)| *limit)
    }

    /// The profile a running program or a connected network switches to, or None when none does. A
    /// program wins over a network, and then the profile listed first.
    pub fn find_triggered<F: FnOnce() -> HashSet<String>>(
        &self,
        running_programs: F,
        network: Option<&NetworkState>,
    ) -> Option<(String, ProfileChoice)> {
        if !self.is_automatic() || self.triggers.is_empty() {
            return None;
        }
        let listed: Vec<(String, ProfileTriggers)> = self
            .profiles
            .iter()
            .map(|profile| (profile.clone(), self.triggers_of(profile)))
            .collect();
        if listed.iter().any(|(_, triggers)| !triggers.programs.is_empty()) {
            let running = running_programs();
            for (profile, triggers) in &listed {
                if let Some(program) = triggers.programs.iter().find(|program| {
                    running
                        .iter()
                        .any(|name| name.eq_ignore_ascii_case(program))
                }) {
                    return Some((
                        profile.clone(),
                        ProfileChoice {
                            by: ProfileChooser::Program,
                            program_name: Some(program.clone()),
                            network_name: None,
                        },
                    ));
                }
            }
        }
        if let Some(network) = network {
            for (profile, triggers) in &listed {
                if let Some(name) = triggers
                    .networks
                    .iter()
                    .find(|name| network.is_on(Some(name.as_str())))
                {
                    return Some((
                        profile.clone(),
                        ProfileChoice {
                            by: ProfileChooser::Network,
                            program_name: None,
                            network_name: Some(name.clone()),
                        },
                    ));
                }
            }
        }
        None
    }

    pub fn is_default_name(name: &str) -> bool {
        !name.trim().is_empty()
            && name
                .trim()
                .eq_ignore_ascii_case(Self::DEFAULT_PROFILE_NAME)
    }

    pub fn try_normalize_name(raw: &str) -> Result<String, String> {
        if raw.trim().is_empty() {
            return Err("Profile name cannot be empty.".to_string());
        }
        let trimmed = raw.trim();
        if trimmed == "." || trimmed == ".." {
            return Err("Profile name cannot be \".\" or \"..\".".to_string());
        }
        if trimmed.chars().count() > Self::MAX_PROFILE_NAME_LENGTH {
            return Err(format!(
                "Profile name cannot exceed {} characters.",
                Self::MAX_PROFILE_NAME_LENGTH
            ));
        }
        if trimmed
            .chars()
            .any(|c| c.is_control() || c == '/' || c == '\\')
        {
            return Err("Profile name cannot contain control characters or path separators.".to_string());
        }
        Ok(if Self::is_default_name(trimmed) {
            Self::DEFAULT_PROFILE_NAME.to_string()
        } else {
            trimmed.to_string()
        })
    }

    pub fn normalized(&self) -> Self {
        let mut seen: HashSet<String> = HashSet::new();
        let mut list = vec![Self::DEFAULT_PROFILE_NAME.to_string()];
        seen.insert(Self::DEFAULT_PROFILE_NAME.to_ascii_lowercase());

        for raw in &self.profiles {
            if list.len() >= Self::MAX_PROFILES {
                break;
            }
            if let Ok(name) = Self::try_normalize_name(raw) {
                if seen.insert(name.to_ascii_lowercase()) {
                    list.push(name);
                }
            }
        }

        let mut active = Self::DEFAULT_PROFILE_NAME.to_string();
        if let Ok(requested_active) = Self::try_normalize_name(&self.active_profile) {
            if let Some(found) = list
                .iter()
                .find(|profile| profile.eq_ignore_ascii_case(&requested_active))
            {
                active = found.clone();
            }
        }

        let mut triggers = HashMap::new();
        for (profile, listed) in &self.triggers {
            let normalized = listed.normalized();
            if normalized.is_empty() {
                continue;
            }
            let trimmed = profile.trim();
            if let Some(name) = list
                .iter()
                .find(|candidate| candidate.eq_ignore_ascii_case(trimmed))
            {
                triggers.insert(name.clone(), normalized);
            }
        }

        let mut pc_limits = HashMap::new();
        for (profile, limit) in &self.pc_limits {
            if limit.problem().is_some() {
                continue;
            }
            let trimmed = profile.trim();
            if let Some(name) = list
                .iter()
                .find(|candidate| candidate.eq_ignore_ascii_case(trimmed))
            {
                pc_limits.insert(name.clone(), *limit);
            }
        }

        let automatic = self
            .automatic
            .unwrap_or_else(|| Self::is_default_name(&active));

        Self {
            active_profile: active,
            profiles: list,
            automatic: Some(automatic),
            triggers,
            pc_limits,
        }
    }

    pub fn clone_state(&self) -> Self {
        Self {
            active_profile: self.active_profile.clone(),
            profiles: self.profiles.clone(),
            automatic: self.automatic,
            triggers: self
                .triggers
                .iter()
                .map(|(key, triggers)| (key.clone(), triggers.normalized()))
                .collect(),
            pc_limits: self.pc_limits.clone(),
        }
    }

    pub fn try_parse_json(json: &str) -> Result<ProfilesState, String> {
        if json.trim().is_empty() {
            return Err("Profile state payload is empty.".to_string());
        }
        let value: Value = serde_json::from_str(json).map_err(|e| format!("Invalid JSON: {e}"))?;
        let state = Self::from_value(&value).map_err(|e| format!("Invalid JSON: {e}"))?;
        Ok(state.normalized())
    }

    fn from_value(value: &Value) -> Result<Self, String> {
        let Some(object) = value.as_object() else {
            return Err("expected a JSON object".to_string());
        };
        let mut state = Self::default();

        if let Some(raw) = get_ci(object, "profiles") {
            if !raw.is_null() {
                let Some(items) = raw.as_array() else {
                    return Err("profiles must be a list of names".to_string());
                };
                let mut profiles = Vec::new();
                for item in items {
                    let Some(name) = item.as_str() else {
                        return Err("profile names must be strings".to_string());
                    };
                    profiles.push(name.to_string());
                }
                state.profiles = profiles;
            }
        }
        if let Some(raw) = get_ci(object, "activeProfile") {
            if !raw.is_null() {
                let Some(name) = raw.as_str() else {
                    return Err("activeProfile must be a string".to_string());
                };
                state.active_profile = name.to_string();
            }
        }
        if let Some(raw) = get_ci(object, "automatic") {
            if !raw.is_null() {
                let Some(flag) = raw.as_bool() else {
                    return Err("automatic must be true or false".to_string());
                };
                state.automatic = Some(flag);
            }
        }
        if let Some(raw) = get_ci(object, "triggers") {
            if !raw.is_null() {
                let Some(map) = raw.as_object() else {
                    return Err("triggers must be an object".to_string());
                };
                for (key, value) in map {
                    if value.is_null() {
                        continue;
                    }
                    let Some(trigger_obj) = value.as_object() else {
                        return Err("triggers must hold objects".to_string());
                    };
                    let mut triggers = ProfileTriggers::default();
                    for (field, target) in [
                        ("programs", &mut triggers.programs),
                        ("networks", &mut triggers.networks),
                    ] {
                        if let Some(raw_list) = get_ci(trigger_obj, field) {
                            if raw_list.is_null() {
                                continue;
                            }
                            let Some(items) = raw_list.as_array() else {
                                return Err(format!("{field} must be a list of names"));
                            };
                            for item in items {
                                let Some(name) = item.as_str() else {
                                    return Err(format!("{field} must be a list of names"));
                                };
                                target.push(name.to_string());
                            }
                        }
                    }
                    state.triggers.insert(key.clone(), triggers);
                }
            }
        }
        if let Some(raw) = get_ci(object, "pcLimits") {
            if !raw.is_null() {
                let Some(map) = raw.as_object() else {
                    return Err("pcLimits must be an object".to_string());
                };
                for (key, value) in map {
                    if value.is_null() {
                        continue;
                    }
                    let limit = parse_whole_pc_limit_lenient(value)?;
                    state.pc_limits.insert(key.clone(), limit);
                }
            }
        }
        Ok(state)
    }
}

fn parse_whole_pc_limit_lenient(value: &Value) -> Result<WholePcLimit, String> {
    let Some(object) = value.as_object() else {
        return Err("pcLimits must hold whole-PC limits".to_string());
    };
    let mut limit = WholePcLimit::OFF;
    if let Some(raw) = get_ci(object, "downloadBytesPerSecond").filter(|v| !v.is_null()) {
        limit.download_bytes_per_second = raw
            .as_i64()
            .ok_or_else(|| "downloadBytesPerSecond must be a whole number".to_string())?;
    }
    if let Some(raw) = get_ci(object, "uploadBytesPerSecond").filter(|v| !v.is_null()) {
        limit.upload_bytes_per_second = raw
            .as_i64()
            .ok_or_else(|| "uploadBytesPerSecond must be a whole number".to_string())?;
    }
    if let Some(raw) = get_ci(object, "includeLan").filter(|v| !v.is_null()) {
        limit.include_lan = raw
            .as_bool()
            .ok_or_else(|| "includeLan must be true or false".to_string())?;
    }
    if let Some(raw) = get_ci(object, "followLine").filter(|v| !v.is_null()) {
        limit.follow_line = raw
            .as_bool()
            .ok_or_else(|| "followLine must be true or false".to_string())?;
    }
    Ok(limit)
}

fn get_ci<'a>(
    map: &'a serde_json::Map<String, Value>,
    name: &str,
) -> Option<&'a Value> {
    map.iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value)
}

impl<'de> Deserialize<'de> for ProfilesState {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = Value::deserialize(deserializer)?;
        Self::from_value(&value).map_err(serde::de::Error::custom)
    }
}

/// The programs and networks that switch to a profile while one of them is running or connected.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ProfileTriggers {
    /// Program names as auto-pause takes them: no folder, and no .exe needed.
    pub programs: Vec<String>,
    /// Network names as Windows shows them, matched whatever their case.
    pub networks: Vec<String>,
}

impl fmt::Display for ProfilesState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} profiles (active: {})",
            self.profiles.len(),
            self.active_profile
        )
    }
}

impl ProfileTriggers {
    pub const MAX_ENTRIES: usize = AutoPauseConfig::MAX_ENTRIES;

    pub fn is_empty(&self) -> bool {
        self.programs.is_empty() && self.networks.is_empty()
    }

    pub fn normalized(&self) -> Self {
        Self {
            programs: AutoPauseConfig::normalize_process_names(&self.programs),
            networks: Self::normalize_networks(&self.networks),
        }
    }

    /// Reads a change to `current`. A list that isn't sent stays as it is. A name that can't be a
    /// program is an error, since a dropped one would never switch anything.
    pub fn apply(json: &str, current: &ProfileTriggers) -> Result<ProfileTriggers, String> {
        let value: Value = serde_json::from_str(json).map_err(|e| format!("invalid JSON: {e}"))?;
        let change = if value.is_null() {
            None
        } else if let Some(object) = value.as_object() {
            let mut programs: Option<Vec<String>> = None;
            let mut networks: Option<Vec<String>> = None;
            if let Some(raw) = get_ci(object, "programs") {
                if !raw.is_null() {
                    let Some(items) = raw.as_array() else {
                        return Err("invalid JSON: programs must be a list of names".to_string());
                    };
                    let mut names = Vec::with_capacity(items.len());
                    for item in items {
                        let Some(name) = item.as_str() else {
                            return Err("invalid JSON: programs must be a list of names".to_string());
                        };
                        names.push(name.to_string());
                    }
                    programs = Some(names);
                }
            }
            if let Some(raw) = get_ci(object, "networks") {
                if !raw.is_null() {
                    let Some(items) = raw.as_array() else {
                        return Err("invalid JSON: networks must be a list of names".to_string());
                    };
                    let mut names = Vec::with_capacity(items.len());
                    for item in items {
                        let Some(name) = item.as_str() else {
                            return Err("invalid JSON: networks must be a list of names".to_string());
                        };
                        names.push(name.to_string());
                    }
                    networks = Some(names);
                }
            }
            if programs.is_none() && networks.is_none() {
                return Err(
                    "send programs, networks or both: {\"programs\": [\"steam\"], \"networks\": [\"Office\"]}"
                        .to_string(),
                );
            }
            Some((programs, networks))
        } else {
            return Err("invalid JSON: expected a JSON object".to_string());
        };
        let Some((programs, networks)) = change else {
            return Err(
                "send programs, networks or both: {\"programs\": [\"steam\"], \"networks\": [\"Office\"]}"
                    .to_string(),
            );
        };
        if programs
            .as_ref()
            .is_some_and(|p| p.len() > Self::MAX_ENTRIES)
            || networks
                .as_ref()
                .is_some_and(|n| n.len() > Self::MAX_ENTRIES)
        {
            return Err(format!(
                "a profile can list up to {} programs and {} networks",
                Self::MAX_ENTRIES,
                Self::MAX_ENTRIES
            ));
        }
        if let Some(programs) = &programs {
            let invalid: Vec<String> = programs
                .iter()
                .filter(|name| AutoPauseConfig::normalize_single_name(name).is_none())
                .map(|name| name.clone())
                .collect();
            if !invalid.is_empty() {
                return Err(format!("not a program's name: {}", invalid.join(", ")));
            }
        }
        Ok(Self {
            programs: programs.unwrap_or_else(|| current.programs.clone()),
            networks: networks.unwrap_or_else(|| current.networks.clone()),
        }
        .normalized())
    }

    pub fn normalize_networks(names: &[String]) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut result = Vec::new();
        for raw in names {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if seen.insert(trimmed.to_ascii_lowercase()) {
                result.push(trimmed.to_string());
                if result.len() >= Self::MAX_ENTRIES {
                    break;
                }
            }
        }
        result
    }
}

/// What chose the active profile.
#[repr(i64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ProfileChooser {
    /// Someone picked it, and it stays until they pick Automatic.
    #[default]
    Hand = 0,
    /// One of its programs is running.
    Program = 1,
    /// The PC is on one of its networks.
    Network = 2,
    /// Automatic, with no listed program running and no listed network connected.
    Nothing = 3,
}

impl_json_enum!(ProfileChooser {
    Hand = 0,
    Program = 1,
    Network = 2,
    Nothing = 3,
});

/// What chose the active profile, with the program or network when one did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ProfileChoice {
    pub by: ProfileChooser,
    pub program_name: Option<String>,
    pub network_name: Option<String>,
}

impl ProfileChoice {
    pub fn new(by: ProfileChooser) -> Self {
        Self {
            by,
            program_name: None,
            network_name: None,
        }
    }
}

/// Legacy summary shape kept for compatibility; the service uses [`ProfileSummary`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Profile {
    pub name: String,
    pub is_active: bool,
    pub rule_ids: Vec<uuid::Uuid>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_names() {
        for bad in ["", " ", ".", "..", "bad\nname", "bad/name", r"bad\name"] {
            assert!(ProfilesState::try_normalize_name(bad).is_err(), "{bad:?}");
        }
        assert!(ProfilesState::try_normalize_name(&"a".repeat(65)).is_err());
        assert_eq!(ProfilesState::try_normalize_name("  default  ").unwrap(), "Default");
        assert_eq!(ProfilesState::try_normalize_name(" Gaming ").unwrap(), "Gaming");

        let state = ProfilesState {
            active_profile: "work".into(),
            profiles: vec!["Gaming".into(), "WORK".into(), "gaming".into(), "bad/name".into()],
            automatic: None,
            triggers: HashMap::new(),
            pc_limits: HashMap::new(),
        }
        .normalized();
        assert_eq!(state.profiles, vec!["Default", "Gaming", "WORK"]);
        assert_eq!(state.active_profile, "WORK");
        assert_eq!(state.automatic, Some(false));
    }

    #[test]
    fn triggers_apply_partial_lists_and_validate_names() {
        let current = ProfileTriggers { programs: vec!["cod".into()], networks: vec!["Home".into()] };
        let next = ProfileTriggers::apply(r#"{"programs":["steam.exe","STEAM"]}"#, &current).unwrap();
        assert_eq!(next.programs, vec!["steam"]);
        assert_eq!(next.networks, vec!["Home"]);
        let next = ProfileTriggers::apply(r#"{"networks":[]}"#, &current).unwrap();
        assert_eq!(next.programs, vec!["cod"]);
        assert!(next.networks.is_empty());
        let err = ProfileTriggers::apply(r#"{"programs":["C:\\Games\\game.exe"]}"#, &current).unwrap_err();
        assert!(err.contains("not a program's name"), "{err}");
        assert!(ProfileTriggers::apply("{}", &current).unwrap_err().contains("send programs"));
    }

    #[test]
    fn parsed_state_normalizes_and_round_trips() {
        let state = ProfilesState::try_parse_json(
            r#"{"activeProfile":"gaming","profiles":["Default","Gaming"],"automatic":false,"triggers":{"Gaming":{"programs":["steam.exe"],"networks":["Office"]}},"pcLimits":{"Gaming":{"downloadBytesPerSecond":5000,"followLine":true}}}"#,
        )
        .unwrap();
        assert_eq!(state.active_profile, "Gaming");
        assert_eq!(state.automatic, Some(false));
        assert_eq!(state.triggers_of("gaming").programs, vec!["steam"]);
        assert_eq!(state.pc_limit_of("Gaming").unwrap().download_bytes_per_second, 5000);
        assert!(state.pc_limit_of("Gaming").unwrap().follow_line);
        let json = serde_json::to_value(&state).unwrap();
        assert_eq!(json["activeProfile"], "Gaming");
        assert_eq!(json["triggers"]["Gaming"]["programs"][0], "steam");
        let back: ProfilesState = serde_json::from_value(json).unwrap();
        assert_eq!(back.normalized(), state);
    }

    #[test]
    fn find_triggered_prefers_programs_then_networks_in_list_order() {
        let state = ProfilesState {
            active_profile: "Default".into(),
            profiles: vec!["Default".into(), "Gaming".into(), "Work".into()],
            automatic: Some(true),
            triggers: HashMap::from([
                ("Gaming".to_string(), ProfileTriggers { programs: vec!["steam".into()], networks: vec!["Office".into()] }),
                ("Work".to_string(), ProfileTriggers { programs: vec![], networks: vec!["Office".into()] }),
            ]),
            pc_limits: HashMap::new(),
        };
        let network = NetworkState { metered: false, metered_by_user: None, network_names: vec!["office".into()] };
        let (profile, choice) = state.find_triggered(HashSet::new, Some(&network)).unwrap();
        assert_eq!(profile, "Gaming");
        assert_eq!(choice.by, ProfileChooser::Network);
        let running = HashSet::from(["STEAM".to_string()]);
        let (profile, choice) = state.find_triggered(|| running.clone(), Some(&network)).unwrap();
        assert_eq!(profile, "Gaming");
        assert_eq!(choice.by, ProfileChooser::Program);
        assert_eq!(choice.program_name.as_deref(), Some("steam"));
        let mut hand = state.clone();
        hand.automatic = Some(false);
        assert!(hand.find_triggered(|| running, Some(&network)).is_none());
    }
}
