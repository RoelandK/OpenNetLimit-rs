//! Answers "which rule applies to this program, and why not the others" for the pipe and the
//! REST API, mirroring `Control/ProgramRules.cs` and the wire shape of `RuleStanding.cs`.
//!
//! The full standing engine (`RuleStandings`) belongs to the core rule model; this service side
//! derives the states from the fields the rule carries now.

use crate::backend::ServiceBackend;
use chrono::{DateTime, Utc};
use onl_core::models::{BandwidthRule, NetworkState};
use onl_core::normalize_process_name;
use serde::Serialize;
use uuid::Uuid;

/// Well past any real name or path.
pub const MAX_NAME_LENGTH: usize = 1024;
pub const NAME_TOO_LONG: &str =
    "a program's name or path can have at most 1024 characters";

pub fn is_too_long(program: &str) -> bool {
    program.chars().count() > MAX_NAME_LENGTH
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleStanding {
    pub rule: BandwidthRule,
    pub state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub starts_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub overridden_by: Option<Uuid>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleExplanation {
    pub process_name: String,
    pub process_path: Option<String>,
    pub services: Option<Vec<String>>,
    pub is_protected: bool,
    pub deciding_rule: Option<Uuid>,
    pub rules: Vec<RuleStanding>,
    pub is_engine_paused: bool,
    pub started_by: Option<String>,
}

fn state_of(
    rule: &BandwidthRule,
    now: DateTime<Utc>,
    network: Option<&NetworkState>,
    active_profile: &str,
    process_name: &str,
    process_path: Option<&str>,
) -> &'static str {
    if !rule.enabled {
        return "Off";
    }
    if let Some(until) = rule.active_until {
        if now > until {
            return "Expired";
        }
    }
    if !rule.applies_in_profile(Some(active_profile)) {
        return "OtherProfile";
    }
    if let Some(from) = rule.active_from {
        if now < from {
            return "Waiting";
        }
    }
    if let Some(schedule) = &rule.schedule {
        if !schedule.is_active_at(now) {
            return "Waiting";
        }
    }
    if rule.has_network_condition() {
        let Some(network) = network else {
            return "NetworkUnknown";
        };
        if rule.metered_only && !network.metered {
            return "NotMetered";
        }
        if let Some(names) = rule.network_names.as_ref().filter(|n| !n.is_empty()) {
            let on_one = network
                .network_names
                .iter()
                .any(|current| names.iter().any(|n| n.eq_ignore_ascii_case(current)));
            if !on_one {
                return "OtherNetwork";
            }
        }
    }
    let matches = if rule.service_name.is_some() {
        // A service rule only reaches a process through its svchost service names; without the
        // running process's service list an explanation by name can only say it's another program.
        false
    } else {
        rule.matches_process(process_name, process_path)
            || rule
                .process_path
                .as_deref()
                .is_some_and(|pattern| wildcard_path_matches(pattern, process_path))
    };
    if !matches {
        return "OtherProgram";
    }
    if rule.service_name.is_none() && rule.targets_service_host() {
        return "NeedsServiceName";
    }
    "Applies"
}

fn wildcard_path_matches(pattern: &str, path: Option<&str>) -> bool {
    let Some(path) = path else { return false };
    if pattern.contains('*') || pattern.contains('?') {
        onl_core::wildcard_match(path, pattern)
    } else {
        pattern.eq_ignore_ascii_case(path)
    }
}

/// One answer for each copy of the program that's running, or one by what was typed when none is.
pub fn explain<B: ServiceBackend + ?Sized>(
    backend: &B,
    program: &str,
) -> Vec<RuleExplanation> {
    let typed = program.trim().trim_matches('"');
    let has_path = typed.contains('\\');
    let path = has_path.then(|| typed.to_string());
    let file_name = path
        .as_deref()
        .and_then(|p| p.rsplit(['\\', '/']).next())
        .unwrap_or(typed);
    let name = normalize_process_name(Some(file_name)).unwrap_or_else(|| typed.to_string());
    let rules = backend.rules();
    let now = Utc::now();
    let network = backend.network_state();
    let active_profile = backend.active_profile();
    let paused = backend.diagnostics().paused;

    let mut running: Vec<(String, Option<String>, Vec<String>, bool)> = Vec::new();
    for process in backend.processes() {
        if !process.process_name.eq_ignore_ascii_case(&name) {
            continue;
        }
        if let Some(wanted) = path.as_deref() {
            if process.process_path.as_deref() != Some(wanted) {
                continue;
            }
        }
        let key = (
            process.process_name.clone(),
            process.process_path.clone(),
            process.services.clone().unwrap_or_default(),
        );
        if running.iter().any(|(n, p, s, _)| {
            n.eq_ignore_ascii_case(&key.0)
                && p.as_deref().map(str::to_lowercase) == key.1.as_deref().map(str::to_lowercase)
                && *s == key.2
        }) {
            continue;
        }
        running.push((
            process.process_name.clone(),
            process.process_path.clone(),
            process.services.clone().unwrap_or_default(),
            process.is_protected,
        ));
    }
    if running.is_empty() {
        running.push((name, path, Vec::new(), false));
    }

    running
        .into_iter()
        .map(|(proc_name, proc_path, services, is_protected)| {
            let mut standings: Vec<RuleStanding> = rules
                .iter()
                .map(|rule| RuleStanding {
                    rule: rule.clone(),
                    state: state_of(
                        rule,
                        now,
                        network.as_ref(),
                        &active_profile,
                        &proc_name,
                        proc_path.as_deref(),
                    ),
                    starts_at: None,
                    overridden_by: None,
                })
                .collect();
            let deciding = standings
                .iter()
                .find(|standing| standing.state == "Applies" && !standing.rule.has_connection_filters())
                .or_else(|| standings.iter().find(|s| s.state == "Applies"))
                .map(|s| s.rule.id);
            if let Some(deciding_id) = deciding {
                for standing in standings.iter_mut() {
                    if standing.state == "Applies" && standing.rule.id != deciding_id {
                        standing.state = "Overridden";
                        standing.overridden_by = Some(deciding_id);
                    }
                }
            }
            RuleExplanation {
                process_name: proc_name,
                process_path: proc_path,
                services: if services.is_empty() { None } else { Some(services) },
                is_protected,
                deciding_rule: deciding,
                rules: standings,
                is_engine_paused: paused,
                started_by: None,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::InMemoryBackend;
    use crate::backend::ServiceBackend;

    #[test]
    fn name_length_limit_matches_original() {
        assert!(!is_too_long(&"a".repeat(1024)));
        assert!(is_too_long(&"a".repeat(1025)));
    }

    #[test]
    fn explain_marks_matching_rule_and_other_programs() {
        let backend = InMemoryBackend::new();
        let mut steam = BandwidthRule::default();
        steam.name = "steam".into();
        steam.process_name = Some("steam".into());
        backend.add_rule(steam).unwrap();
        let mut other = BandwidthRule::default();
        other.name = "zoom".into();
        other.process_name = Some("zoom".into());
        backend.add_rule(other).unwrap();
        let answers = explain(&backend, "steam.exe");
        assert_eq!(answers.len(), 1);
        let answer = &answers[0];
        assert_eq!(answer.process_name, "steam");
        assert!(answer.deciding_rule.is_some());
        let steam_state = answer
            .rules
            .iter()
            .find(|s| s.rule.name == "steam")
            .unwrap();
        assert_eq!(steam_state.state, "Applies");
        let zoom_state = answer
            .rules
            .iter()
            .find(|s| s.rule.name == "zoom")
            .unwrap();
        assert_eq!(zoom_state.state, "OtherProgram");
    }
}
