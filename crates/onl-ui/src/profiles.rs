//! Rule profile helpers ported from `ProfileText.cs`, `ProfileNameDialog.xaml.cs`,
//! `ProfileTriggersDialog.xaml.cs` and the profile parts of `MainViewModel.cs`.

use crate::localization::{format as tr, text, Lang};
use crate::speed::{self, RateDisplayUnit};
use onl_core::models::{
    NetworkState, ProfileChoice, ProfileChooser, ProfileSummary, ProfileTriggers, ProfilesSnapshot,
    ProfilesState, WholePcLimit,
};
use serde_json::json;
use std::collections::HashMap;

/// Stands for Automatic in a list of profiles, where programs and networks pick one. No profile
/// can have it as its name, since a name can't hold a slash.
pub const AUTOMATIC: &str = "/";

/// The built-in profile is stored as "Default" on every PC, so it's named in the app's language
/// here. Names people typed are shown as they typed them.
pub fn profile_name(lang: Lang, profile: &str) -> String {
    if ProfilesState::is_default_name(profile) {
        text(lang, "Profile_DefaultName")
    } else {
        profile.to_string()
    }
}

/// The Automatic entry's text, with the profile that's active under it.
pub fn automatic_name(lang: Lang, active_profile: &str) -> String {
    tr(lang, "Profile_Automatic", &[&profile_name(lang, active_profile)])
}

/// What chose the active profile, for the status line.
pub fn reason_of(lang: Lang, profile: &str, choice: &ProfileChoice) -> String {
    let name = profile_name(lang, profile);
    match choice.by {
        ProfileChooser::Program => tr(
            lang,
            "Profile_ReasonProgram",
            &[&name, choice.program_name.as_deref().unwrap_or("")],
        ),
        ProfileChooser::Network => tr(
            lang,
            "Profile_ReasonNetwork",
            &[&name, choice.network_name.as_deref().unwrap_or("")],
        ),
        ProfileChooser::Hand => tr(lang, "Profile_ReasonHand", &[&name]),
        ProfileChooser::Nothing => tr(lang, "Profile_ReasonNothing", &[&name]),
    }
}

pub fn has_triggers(snapshot: &ProfilesSnapshot) -> bool {
    snapshot
        .profiles
        .iter()
        .any(|profile| !profile.programs.is_empty() || !profile.networks.is_empty())
}

/// The profile list as the picker shows it: Automatic first when a program or network can switch
/// the profile.
pub fn choices(snapshot: &ProfilesSnapshot) -> Vec<String> {
    let mut result = Vec::new();
    if has_triggers(snapshot) {
        result.push(AUTOMATIC.to_string());
    }
    for profile in &snapshot.profiles {
        if !profile.name.trim().is_empty() {
            result.push(profile.name.clone());
        }
    }
    if result.is_empty() {
        result.push(ProfilesState::DEFAULT_PROFILE_NAME.to_string());
    }
    result
}

pub fn selected_choice(snapshot: &ProfilesSnapshot) -> String {
    if has_triggers(snapshot) && snapshot.automatic {
        AUTOMATIC.to_string()
    } else if snapshot.active_profile.trim().is_empty() {
        ProfilesState::DEFAULT_PROFILE_NAME.to_string()
    } else {
        snapshot.active_profile.clone()
    }
}

/// Automatic stands until someone picks a profile. With nothing listed yet, listing something is
/// how it's asked for.
pub fn wants_automatic(snapshot: &ProfilesSnapshot) -> bool {
    !has_triggers(snapshot) || snapshot.automatic
}

/// What chose the active profile, or None while no program or network can switch it.
pub fn profile_reason(lang: Lang, snapshot: &ProfilesSnapshot, active: &str, choice: Option<&ProfileChoice>) -> Option<String> {
    if !has_triggers(snapshot) {
        return None;
    }
    let name = if active.trim().is_empty() { snapshot.active_profile.as_str() } else { active };
    let choice = choice.or(snapshot.choice.as_ref())?;
    Some(reason_of(lang, name, choice))
}

pub fn active_profile_summary<'a>(snapshot: &'a ProfilesSnapshot, active: &str) -> Option<&'a ProfileSummary> {
    snapshot
        .profiles
        .iter()
        .find(|profile| profile.name.eq_ignore_ascii_case(active))
        .or_else(|| snapshot.profiles.iter().find(|profile| profile.is_active))
}

// ---------------------------------------------------------------------------------------------
// New profile name validation (`ProfileNameDialog.Problem`)
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NameProblem {
    Empty,
    Bad,
    Taken(String),
}

impl NameProblem {
    pub fn message(&self, lang: Lang) -> String {
        match self {
            NameProblem::Empty => text(lang, "Profile_NameEmpty"),
            NameProblem::Bad => text(lang, "Profile_NameBad"),
            NameProblem::Taken(name) => tr(lang, "Profile_NameTaken", &[name]),
        }
    }
}

/// What's wrong with a name, or the normalized name when it can be used.
pub fn validate_new_profile_name(raw: &str, taken: &[String]) -> Result<String, NameProblem> {
    if raw.trim().is_empty() {
        return Err(NameProblem::Empty);
    }
    let name = match ProfilesState::try_normalize_name(raw) {
        Ok(name) => name,
        Err(_) => return Err(NameProblem::Bad),
    };
    if let Some(existing) = taken.iter().find(|existing| existing.eq_ignore_ascii_case(&name)) {
        return Err(NameProblem::Taken(existing.clone()));
    }
    Ok(name)
}

// ---------------------------------------------------------------------------------------------
// Commands sent over the pipe / REST API
// ---------------------------------------------------------------------------------------------

pub fn add_profile_command(name: &str) -> String {
    format!("ADD_PROFILE {}", json!({ "name": name }))
}

pub fn use_profile_command(name: &str) -> String {
    format!("USE_PROFILE {}", json!({ "name": name }))
}

pub fn use_automatic_command() -> String {
    r#"USE_PROFILE {"automatic":true}"#.to_string()
}

pub fn delete_profile_command(name: &str) -> String {
    format!("DELETE_PROFILE {}", json!({ "name": name }))
}

pub fn set_triggers_command(name: &str, triggers: &ProfileTriggers) -> String {
    let normalized = triggers.normalized();
    format!(
        "SET_PROFILE_TRIGGERS {}",
        json!({ "name": name, "programs": normalized.programs, "networks": normalized.networks })
    )
}

pub fn set_pc_limit_command(name: &str, limit: Option<WholePcLimit>) -> String {
    format!("SET_PROFILE_PC_LIMIT {}", json!({ "name": name, "limit": limit }))
}

// ---------------------------------------------------------------------------------------------
// Triggers dialog (`ProfileTriggersDialog`)
// ---------------------------------------------------------------------------------------------

/// One name per line: a Wi-Fi name can hold a comma, so commas don't split names.
pub fn network_lines(text: &str) -> Vec<String> {
    ProfileTriggers::normalize_networks(
        &text
            .split(['\r', '\n'])
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_string)
            .collect::<Vec<_>>(),
    )
}

pub fn lines_of(names: &[String]) -> String {
    names.join("\n")
}

/// The networks box with `names` added under what's there, less the names it has.
pub fn add_networks(text: &str, names: &[String]) -> String {
    let mut lines = network_lines(text);
    for name in names {
        let trimmed = name.trim();
        if !trimmed.is_empty() && !lines.iter().any(|line| line.eq_ignore_ascii_case(trimmed)) {
            lines.push(trimmed.to_string());
        }
        if lines.len() >= ProfileTriggers::MAX_ENTRIES {
            break;
        }
    }
    lines_of(&lines)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TriggersProblem {
    /// Index into `profiles` of the profile whose programs box has the bad name.
    pub profile_index: usize,
    pub invalid_name: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TriggersSave {
    /// The profiles whose lists changed.
    pub changed: Vec<(String, ProfileTriggers)>,
    /// Whether programs and networks may switch the profile. None when nothing is listed, so it
    /// makes no difference.
    pub automatic: Option<bool>,
}

/// State of the "Switch profiles automatically" dialog.
#[derive(Clone, Debug)]
pub struct TriggersDialogState {
    pub profiles: Vec<ProfileSummary>,
    pub network: Option<NetworkState>,
    pub automatic: bool,
    pub selected: usize,
    pub programs_text: String,
    pub networks_text: String,
    /// Each profile's lists as they're typed, kept while another profile is on screen.
    typed: HashMap<String, (String, String)>,
    pub problem: Option<TriggersProblem>,
}

impl TriggersDialogState {
    pub fn new(
        profiles: &[ProfileSummary],
        active_profile: &str,
        automatic: bool,
        network: Option<NetworkState>,
    ) -> Self {
        let mut typed = HashMap::new();
        for profile in profiles {
            typed.insert(
                profile.name.to_ascii_lowercase(),
                (lines_of(&profile.programs), lines_of(&profile.networks)),
            );
        }
        let selected = profiles
            .iter()
            .position(|profile| profile.name.eq_ignore_ascii_case(active_profile))
            .unwrap_or(0);
        let (programs_text, networks_text) = profiles
            .get(selected)
            .map(|profile| (lines_of(&profile.programs), lines_of(&profile.networks)))
            .unwrap_or_default();
        Self {
            profiles: profiles.to_vec(),
            network,
            automatic,
            selected,
            programs_text,
            networks_text,
            typed,
            problem: None,
        }
    }

    fn keep(&mut self) {
        if let Some(profile) = self.profiles.get(self.selected) {
            self.typed.insert(
                profile.name.to_ascii_lowercase(),
                (self.programs_text.clone(), self.networks_text.clone()),
            );
        }
    }

    pub fn select(&mut self, index: usize) {
        if index >= self.profiles.len() || index == self.selected {
            return;
        }
        self.keep();
        self.selected = index;
        let key = self.profiles[index].name.to_ascii_lowercase();
        if let Some((programs, networks)) = self.typed.get(&key) {
            self.programs_text = programs.clone();
            self.networks_text = networks.clone();
        }
        self.problem = None;
    }

    pub fn selected_profile(&self) -> Option<&ProfileSummary> {
        self.profiles.get(self.selected)
    }

    pub fn can_add_current_network(&self) -> bool {
        self.network.as_ref().is_some_and(|network| !network.network_names.is_empty())
    }

    pub fn current_network_names(&self) -> Vec<String> {
        self.network
            .as_ref()
            .map(|network| network.network_names.clone())
            .unwrap_or_default()
    }

    /// Adds the networks the PC is on, as the service last read them, to the list.
    pub fn add_current_network(&mut self) {
        if let Some(network) = &self.network {
            self.networks_text = add_networks(&self.networks_text, &network.network_names);
        }
    }

    /// Reads what was typed, or names the profile and the name that can't be a program's.
    /// `lang` only selects the language for the invalid-name message stored in `problem`.
    pub fn read(&mut self) -> Result<TriggersSave, TriggersProblem> {
        self.keep();
        let mut changed = Vec::new();
        let mut any_listed = false;
        for index in 0..self.profiles.len() {
            let profile = &self.profiles[index];
            let (programs_text, networks_text) = self
                .typed
                .get(&profile.name.to_ascii_lowercase())
                .cloned()
                .unwrap_or_default();
            if let Some(invalid) = first_invalid_program(&programs_text) {
                let problem = TriggersProblem {
                    profile_index: index,
                    invalid_name: invalid,
                };
                self.select(index);
                self.problem = Some(problem.clone());
                return Err(problem);
            }
            let triggers = ProfileTriggers {
                programs: parse_program_lines(&programs_text),
                networks: network_lines(&networks_text),
            };
            any_listed |= !triggers.is_empty();
            if triggers.programs != profile.programs || triggers.networks != profile.networks {
                changed.push((profile.name.clone(), triggers));
            }
        }
        self.problem = None;
        Ok(TriggersSave {
            changed,
            automatic: any_listed.then_some(self.automatic),
        })
    }

    /// The commands that save the changed profile lists and, when needed, switch Automatic on or
    /// off. `active_profile` is the profile that stays selected when Automatic is turned off.
    pub fn commands(&self, save: &TriggersSave, snapshot: &ProfilesSnapshot, active_profile: &str) -> Vec<String> {
        let mut commands: Vec<String> = save
            .changed
            .iter()
            .map(|(name, triggers)| set_triggers_command(name, triggers))
            .collect();
        if let Some(on) = save.automatic {
            if on != snapshot.automatic {
                commands.push(if on {
                    use_automatic_command()
                } else if active_profile.trim().is_empty() {
                    use_profile_command(ProfilesState::DEFAULT_PROFILE_NAME)
                } else {
                    use_profile_command(active_profile)
                });
            }
        }
        commands
    }
}

/// Program names as auto-pause takes them: no folder, and no .exe needed.
pub fn parse_program_lines(text: &str) -> Vec<String> {
    let parts: Vec<String> = text
        .split(['\r', '\n'])
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect();
    onl_core::models::AutoPauseConfig::normalize_process_names(&parts)
}

/// The first line that can't be a program's name, if any.
pub fn first_invalid_program(text: &str) -> Option<String> {
    text.split(['\r', '\n'])
        .map(str::trim)
        .find(|line| {
            !line.is_empty() && onl_core::models::AutoPauseConfig::normalize_single_name(line).is_none()
        })
        .map(str::to_string)
}

// ---------------------------------------------------------------------------------------------
// Profile whole-PC limit dialog
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct ProfilePcLimitDialogState {
    pub profile: String,
    /// The profile's own limit when the dialog opened, or None when it goes by the shared one.
    pub own_limit: Option<WholePcLimit>,
    pub download: String,
    pub upload: String,
    pub include_lan: bool,
    pub rate_unit: RateDisplayUnit,
    pub original_down: i64,
    pub original_up: i64,
    pub error: Option<String>,
}

fn box_text(bytes: i64, unit: RateDisplayUnit) -> String {
    if bytes > 0 {
        speed::input_units_for_display(bytes, unit).to_string()
    } else {
        "0".into()
    }
}

impl ProfilePcLimitDialogState {
    /// `own` is the profile's own limit, or None; `shared` is the limit for every profile without
    /// one of its own, which fills the boxes when the profile has none yet.
    pub fn new(profile: &str, own: Option<WholePcLimit>, shared: WholePcLimit, unit: RateDisplayUnit) -> Self {
        let initial = own.unwrap_or(shared);
        Self {
            profile: profile.to_string(),
            own_limit: own,
            download: box_text(initial.download_bytes_per_second, unit),
            upload: box_text(initial.upload_bytes_per_second, unit),
            include_lan: initial.include_lan,
            rate_unit: unit,
            original_down: initial.download_bytes_per_second,
            original_up: initial.upload_bytes_per_second,
            error: None,
        }
    }

    /// The profile's new own limit, or the message key for an unreadable speed box.
    pub fn build_limit(&self) -> Result<WholePcLimit, &'static str> {
        let down = speed::try_bytes(&self.download, self.rate_unit, self.original_down)
            .ok_or("SetLimit_InvalidMessage")?;
        let up = speed::try_bytes(&self.upload, self.rate_unit, self.original_up)
            .ok_or("SetLimit_InvalidMessage")?;
        let limit = WholePcLimit {
            download_bytes_per_second: down,
            upload_bytes_per_second: up,
            include_lan: self.include_lan,
            follow_line: false,
        };
        if limit.problem().is_some() {
            return Err("SetLimit_InvalidMessage");
        }
        Ok(limit)
    }
}

/// Names shown in the profile menu's "whole-PC limit" line for the active profile, if it has one.
pub fn profile_pc_limit_note(lang: Lang, profile: &str, limit: &WholePcLimit, unit: RateDisplayUnit) -> String {
    let rates = crate::process_view::pc_limit_rates_unit(lang, limit, unit);
    tr(
        lang,
        "PcLimit_OfProfile",
        &[&profile_name(lang, profile), &rates],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use onl_core::models::ProfileSummary;

    fn summary(name: &str, active: bool, programs: &[&str], networks: &[&str]) -> ProfileSummary {
        ProfileSummary {
            name: name.to_string(),
            is_active: active,
            is_default: ProfilesState::is_default_name(name),
            rule_count: 0,
            programs: programs.iter().map(|s| s.to_string()).collect(),
            networks: networks.iter().map(|s| s.to_string()).collect(),
            pc_limit: None,
        }
    }

    #[test]
    fn profile_text_names_default_and_automatic_in_language() {
        assert_eq!(profile_name(Lang::En, "Default"), "Default");
        assert_eq!(profile_name(Lang::En, "Gaming"), "Gaming");
        assert_eq!(automatic_name(Lang::En, "Gaming"), "Automatic (Gaming)");
        assert_ne!(profile_name(Lang::Es, "Default"), "Default");
        assert_ne!(profile_name(Lang::Zh, "Default"), "Default");
        let choice = ProfileChoice {
            by: ProfileChooser::Program,
            program_name: Some("steam".into()),
            network_name: None,
        };
        assert_eq!(reason_of(Lang::En, "Gaming", &choice), "Profile Gaming: steam is running");
        let network = ProfileChoice {
            by: ProfileChooser::Network,
            program_name: None,
            network_name: Some("Office".into()),
        };
        assert_eq!(reason_of(Lang::En, "Work", &network), "Profile Work: on the network Office");
        assert_eq!(reason_of(Lang::En, "Gaming", &ProfileChoice::new(ProfileChooser::Hand)), "Profile Gaming: you picked it");
        assert_eq!(
            reason_of(Lang::En, "Gaming", &ProfileChoice::new(ProfileChooser::Nothing)),
            "Profile Gaming: no listed program or network"
        );
    }

    #[test]
    fn profile_name_dialog_checks_empty_bad_and_taken() {
        let taken = vec!["Default".to_string(), "Gaming".to_string()];
        assert_eq!(validate_new_profile_name("  ", &taken), Err(NameProblem::Empty));
        assert_eq!(validate_new_profile_name("bad/name", &taken), Err(NameProblem::Bad));
        assert_eq!(validate_new_profile_name(&"a".repeat(65), &taken), Err(NameProblem::Bad));
        assert_eq!(validate_new_profile_name("gaming", &taken), Err(NameProblem::Taken("Gaming".into())));
        assert_eq!(validate_new_profile_name("  Default ", &taken), Err(NameProblem::Taken("Default".into())));
        assert_eq!(validate_new_profile_name(" Work ", &taken), Ok("Work".into()));
        assert_eq!(NameProblem::Taken("Work".into()).message(Lang::En), "There's already a profile called Work.");
        assert_eq!(NameProblem::Empty.message(Lang::En), "Give the profile a name.");
    }

    #[test]
    fn choices_show_automatic_only_when_something_can_switch() {
        let mut snapshot = ProfilesSnapshot {
            active_profile: "Gaming".into(),
            profiles: vec![summary("Default", false, &[], &[]), summary("Gaming", true, &[], &[])],
            automatic: true,
            choice: None,
        };
        assert!(!has_triggers(&snapshot));
        assert_eq!(choices(&snapshot), vec!["Default".to_string(), "Gaming".to_string()]);
        assert_eq!(selected_choice(&snapshot), "Gaming");
        assert!(wants_automatic(&snapshot));

        snapshot.profiles[1].programs = vec!["steam".into()];
        snapshot.choice = Some(ProfileChoice {
            by: ProfileChooser::Program,
            program_name: Some("steam".into()),
            network_name: None,
        });
        assert!(has_triggers(&snapshot));
        assert_eq!(choices(&snapshot)[0], AUTOMATIC);
        assert_eq!(selected_choice(&snapshot), AUTOMATIC);
        assert_eq!(
            profile_reason(Lang::En, &snapshot, "Gaming", None).as_deref(),
            Some("Profile Gaming: steam is running")
        );
        snapshot.automatic = false;
        assert_eq!(selected_choice(&snapshot), "Gaming");
        assert!(!wants_automatic(&snapshot));
    }

    #[test]
    fn triggers_dialog_tracks_typed_lists_and_only_saves_changes() {
        let profiles = vec![
            summary("Default", true, &[], &[]),
            summary("Gaming", false, &["steam"], &["Home"]),
        ];
        let network = NetworkState { metered: false, metered_by_user: None, network_names: vec!["Home".into(), "Office".into()] };
        let mut state = TriggersDialogState::new(&profiles, "Default", true, Some(network));
        assert_eq!(state.selected_profile().unwrap().name, "Default");
        state.programs_text = "cod.exe\nVALORANT-Win64-Shipping".into();
        state.select(1);
        assert_eq!(state.programs_text, "steam");
        state.add_current_network();
        assert_eq!(state.networks_text, "Home\nOffice");
        let save = state.read().unwrap();
        assert_eq!(save.changed.len(), 2);
        let default_triggers = &save.changed[0].1;
        assert_eq!(default_triggers.programs, vec!["cod", "VALORANT-Win64-Shipping"]);
        assert_eq!(save.changed[1].1.networks, vec!["Home", "Office"]);
        assert_eq!(save.automatic, Some(true));

        let snapshot = ProfilesSnapshot {
            active_profile: "Default".into(),
            profiles: profiles.clone(),
            automatic: false,
            choice: None,
        };
        let commands = state.commands(&save, &snapshot, "Default");
        assert_eq!(commands.len(), 3);
        assert!(commands[0].starts_with("SET_PROFILE_TRIGGERS "));
        assert_eq!(commands[2], r#"USE_PROFILE {"automatic":true}"#);

        // Invalid program names select the offending profile and report it.
        let mut state = TriggersDialogState::new(&profiles, "Default", true, None);
        state.select(1);
        state.programs_text = "ok\nexe\nC:\\Games\\game.exe".into();
        let problem = state.read().unwrap_err();
        assert_eq!(problem.profile_index, 1);
        assert_eq!(problem.invalid_name, r"C:\Games\game.exe");
        assert_eq!(state.selected, 1);
        assert!(state.problem.is_some());
        // Switching back keeps what was typed.
        state.select(0);
        state.select(1);
        assert!(state.programs_text.contains("game.exe"));
    }

    #[test]
    fn triggers_dialog_with_no_listed_triggers_leaves_automatic_alone() {
        let profiles = vec![summary("Default", true, &[], &[])];
        let mut state = TriggersDialogState::new(&profiles, "Default", true, None);
        let save = state.read().unwrap();
        assert!(save.changed.is_empty());
        assert_eq!(save.automatic, None);
        assert!(!state.can_add_current_network());
    }

    #[test]
    fn network_lines_trim_dedupe_and_keep_commas() {
        assert_eq!(network_lines(" Home \r\nhome\nCafe, corner\n\n"), vec!["Home", "Cafe, corner"]);
        assert_eq!(add_networks("home", &["Home".into(), "Office".into(), " ".into()]), "home\nOffice");
        assert_eq!(
            first_invalid_program("vgc\nC:\\Games\\game.exe\nbad*name"),
            Some(r"C:\Games\game.exe".into())
        );
        assert_eq!(parse_program_lines("cod.exe\r\nCOD\r\n bad*name "), vec!["cod"]);
    }

    #[test]
    fn profile_commands_match_service_shapes() {
        assert_eq!(add_profile_command("Gaming"), r#"ADD_PROFILE {"name":"Gaming"}"#);
        assert_eq!(use_profile_command("Gaming"), r#"USE_PROFILE {"name":"Gaming"}"#);
        assert_eq!(use_automatic_command(), r#"USE_PROFILE {"automatic":true}"#);
        assert_eq!(delete_profile_command("Gaming"), r#"DELETE_PROFILE {"name":"Gaming"}"#);
        assert_eq!(
            set_triggers_command("Gaming", &ProfileTriggers { programs: vec!["steam.exe".into()], networks: vec!["Home".into()] }),
            r#"SET_PROFILE_TRIGGERS {"name":"Gaming","networks":["Home"],"programs":["steam"]}"#
        );
        assert_eq!(
            set_pc_limit_command("Gaming", Some(WholePcLimit { download_bytes_per_second: 1024, upload_bytes_per_second: 0, include_lan: false, follow_line: false })),
            r#"SET_PROFILE_PC_LIMIT {"limit":{"downloadBytesPerSecond":1024,"includeLan":false,"uploadBytesPerSecond":0},"name":"Gaming"}"#
        );
        assert_eq!(set_pc_limit_command("Gaming", None), r#"SET_PROFILE_PC_LIMIT {"limit":null,"name":"Gaming"}"#);
    }

    #[test]
    fn profile_pc_limit_dialog_reads_speeds_and_clears_from_own_limit() {
        let shared = WholePcLimit { download_bytes_per_second: 2 * 1024 * 1024, upload_bytes_per_second: 0, include_lan: false, follow_line: false };
        let mut state = ProfilePcLimitDialogState::new("Gaming", None, shared, RateDisplayUnit::BytesPerSecond);
        assert_eq!(state.download, "2048");
        assert_eq!(state.upload, "0");
        assert!(state.own_limit.is_none());
        assert_eq!(
            state.build_limit().unwrap(),
            WholePcLimit { download_bytes_per_second: 2 * 1024 * 1024, upload_bytes_per_second: 0, include_lan: false, follow_line: false }
        );
        state.download = "10 MB/s".into();
        state.upload = "512".into();
        state.include_lan = true;
        assert_eq!(
            state.build_limit().unwrap(),
            WholePcLimit { download_bytes_per_second: 10 * 1024 * 1024, upload_bytes_per_second: 512 * 1024, include_lan: true, follow_line: false }
        );
        state.download = "nonsense".into();
        assert_eq!(state.build_limit(), Err("SetLimit_InvalidMessage"));

        let own = WholePcLimit { download_bytes_per_second: 1024, upload_bytes_per_second: 2048, include_lan: true, follow_line: false };
        let state = ProfilePcLimitDialogState::new("Gaming", Some(own), shared, RateDisplayUnit::BytesPerSecond);
        assert_eq!(state.own_limit, Some(own));
        assert_eq!(state.build_limit().unwrap(), own);
    }
}
