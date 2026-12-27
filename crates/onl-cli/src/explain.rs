//! Port of `RuleExplanationText.cs`: what `onl rules explain` prints, in the words the Rules tab
//! uses for a rule's state.

use chrono::{DateTime, Local, NaiveDateTime, TimeZone};
use onl_core::format_rate;
use serde_json::Value;
use std::collections::HashMap;

fn action_str(rule: &Value) -> String {
    match rule.get("action") {
        Some(Value::String(s)) => s.to_ascii_lowercase(),
        Some(Value::Number(n)) => match n.as_i64() {
            Some(1) => "block".into(),
            Some(2) => "allow".into(),
            _ => "limit".into(),
        },
        _ => "limit".into(),
    }
}

fn has_connection_filters(rule: &Value) -> bool {
    let non_empty_str = |key: &str| {
        rule.get(key)
            .and_then(|v| v.as_str())
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false)
    };
    let scope_not_all = match rule.get("trafficScope") {
        Some(Value::Number(n)) => n.as_i64() != Some(0),
        Some(Value::String(s)) => !s.eq_ignore_ascii_case("All"),
        _ => false,
    };
    let non_empty_array = |key: &str| {
        rule.get(key)
            .and_then(|v| v.as_array())
            .map(|a| !a.is_empty())
            .unwrap_or(false)
    };
    let non_null = |key: &str| rule.get(key).map(|v| !v.is_null()).unwrap_or(false);
    scope_not_all
        || non_empty_str("remoteAddressFilter")
        || non_null("remotePortFilter")
        || non_null("protocolFilter")
        || non_empty_array("countryFilter")
        || non_empty_str("dnsDomainFilter")
}

fn name_of(rule: &Value) -> String {
    let str_of = |key: &str| {
        rule.get(key)
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let target = str_of("serviceName")
        .or_else(|| str_of("processPath"))
        .or_else(|| str_of("processName"))
        .unwrap_or_default();
    let name = str_of("name").unwrap_or(target);
    format!("\"{name}\" ({})", action_str(rule))
}

fn when_text(start_local: DateTime<Local>, now_local: DateTime<Local>) -> String {
    let days = (start_local.date_naive() - now_local.date_naive()).num_days();
    let time = start_local.format("%H:%M").to_string();
    if days == 0 {
        time
    } else if (1..=7).contains(&days) {
        format!("{} {}", start_local.format("%a"), time)
    } else {
        format!("{} {}", start_local.format("%m/%d/%Y"), time)
    }
}

fn parse_local_time(text: &str) -> Option<DateTime<Local>> {
    if let Ok(parsed) = DateTime::parse_from_rfc3339(text) {
        return Some(parsed.with_timezone(&Local));
    }
    for format in [
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
    ] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(text.trim_end_matches('Z'), format) {
            if let Some(local) = Local.from_local_datetime(&naive).single() {
                return Some(local);
            }
            if let Some(local) = Local.from_local_datetime(&naive).earliest() {
                return Some(local);
            }
        }
    }
    // A fixed offset without a colon is unusual; try treating it as UTC.
    if let Ok(parsed) = DateTime::parse_from_rfc3339(&format!("{text}Z")) {
        return Some(parsed.with_timezone(&Local));
    }
    None
}

fn state_of(standing: &Value, names: &HashMap<String, String>, now_local: DateTime<Local>) -> String {
    let rule = standing.get("rule").cloned().unwrap_or(Value::Null);
    let state = standing
        .get("state")
        .and_then(|s| s.as_str())
        .unwrap_or("");
    match state {
        "Applies" if has_connection_filters(&rule) => "On, for the connections it names".into(),
        "Applies" => "On, for all of the program's processes together".into(),
        "DataCapBlocks" => "Blocked, data cap used up".into(),
        "DataCapSlows" => {
            let throttle = rule
                .get("quota")
                .and_then(|q| q.get("throttleBytesPerSecond").or_else(|| q.get("throttleBytesPerSecond").or_else(|| q.get("ThrottleBytesPerSecond"))))
                .and_then(|v| v.as_i64())
                .or_else(|| {
                    rule.get("quota").and_then(|q| {
                        q.as_object().and_then(|o| {
                            o.iter()
                                .find(|(k, _)| k.eq_ignore_ascii_case("throttleBytesPerSecond"))
                                .and_then(|(_, v)| v.as_i64())
                        })
                    })
                })
                .unwrap_or(0);
            format!("At most {}, data cap used up", format_rate(throttle))
        }
        "Off" => "Off".into(),
        "Expired" => "Expired".into(),
        "OtherProfile" => {
            let profile = rule
                .get("profileName")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            format!("Other profile ({profile})")
        }
        "Waiting" => match standing
            .get("startsAt")
            .and_then(|v| v.as_str())
            .and_then(parse_local_time)
        {
            Some(start) => format!("Waiting for {}", when_text(start, now_local)),
            None => "Outside its hours".into(),
        },
        "NetworkUnknown" => "Network unknown".into(),
        "OtherNetwork" => {
            let list = rule
                .get("networkNames")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default();
            format!("Other network (only on {list})")
        }
        "NotMetered" => "Not metered".into(),
        "NeedsServiceName" => "Needs a service name, since svchost runs many".into(),
        "Overridden" => {
            let winner = standing.get("overriddenBy").and_then(|v| v.as_str());
            match winner.and_then(|id| names.get(id)) {
                Some(name) => format!("Overridden by {name}"),
                None => "Overridden".into(),
            }
        }
        "OtherPublisher" => {
            let publisher = rule
                .get("publisherFilter")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            format!("Not signed by {publisher}, or not checked yet")
        }
        "OtherProgram" => {
            let path = rule
                .get("processPath")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            format!("For another copy, {path}")
        }
        other => other.to_string(),
    }
}

fn is_another_copy(rule: &Value, process_name: &str) -> bool {
    let is_service = rule
        .get("serviceName")
        .map(|v| !v.is_null())
        .unwrap_or(false);
    if is_service {
        return false;
    }
    let Some(path) = rule.get("processPath").and_then(|v| v.as_str()) else {
        return false;
    };
    let file = onl_core::windows_folders::file_name(path).unwrap_or_default();
    let normalized = onl_core::normalize_process_name(Some(&file)).unwrap_or_default();
    normalized.eq_ignore_ascii_case(process_name)
}

fn id_of(value: Option<&Value>) -> Option<String> {
    match value {
        Some(Value::String(s)) => Some(s.to_ascii_lowercase()),
        Some(v) => v.as_str().map(|s| s.to_ascii_lowercase()),
        None => None,
    }
}

fn rule_id(standing: &Value) -> Option<String> {
    standing
        .get("rule")
        .and_then(|r| r.get("id"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_ascii_lowercase())
}

/// The service's answer, one entry for each copy of the program that's running.
pub fn of_reply(json: &str) -> String {
    let Ok(Value::Array(answers)) = serde_json::from_str::<Value>(json) else {
        return String::new();
    };
    let mut text = String::new();
    let any_paused = answers
        .iter()
        .any(|a| a.get("isEnginePaused").and_then(|v| v.as_bool()) == Some(true));
    if any_paused {
        text.push_str("The engine is paused, so nothing is limited or blocked until it resumes.\n");
    }
    for answer in &answers {
        if !text.is_empty() {
            text.push('\n');
        }
        write_answer(&mut text, answer);
    }
    text
}

fn write_answer(text: &mut String, answer: &Value) {
    let process_name = answer
        .get("processName")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    text.push_str(process_name);
    if let Some(services) = answer
        .get("services")
        .and_then(|v| v.as_array())
        .filter(|a| !a.is_empty())
    {
        let list = services
            .iter()
            .filter_map(|v| v.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        text.push_str(&format!(" ({list})"));
    }
    if let Some(path) = answer.get("processPath").and_then(|v| v.as_str()) {
        text.push_str(&format!("  {path}"));
    }
    text.push('\n');
    if answer.get("isProtected").and_then(|v| v.as_bool()) == Some(true) {
        text.push_str("  Windows needs this process, so no rule slows or blocks it.\n");
    }
    if let Some(starter) = answer.get("startedBy").and_then(|v| v.as_str()) {
        text.push_str(&format!("  Follows the rule for {starter}, which started it\n"));
    }
    let paused = answer.get("isEnginePaused").and_then(|v| v.as_bool()) == Some(true);
    let rules = answer
        .get("rules")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let mut names: HashMap<String, String> = HashMap::new();
    for standing in &rules {
        if let (Some(id), Some(rule)) = (rule_id(standing), standing.get("rule")) {
            names.insert(id, name_of(rule));
        }
    }
    let deciding_id = id_of(answer.get("decidingRule"));
    let decides = deciding_id
        .as_ref()
        .and_then(|id| rules.iter().find(|s| rule_id(s).as_ref() == Some(id)));
    let now_local = Local::now();
    match decides {
        None => text.push_str("  No rule covers all of its traffic\n"),
        Some(decides) => {
            let name = rule_id(decides)
                .and_then(|id| names.get(&id).cloned())
                .unwrap_or_default();
            let verb = if paused { "Would be decided" } else { "Decided" };
            text.push_str(&format!("  {verb} by {name}"));
            let state = decides
                .get("state")
                .and_then(|s| s.as_str())
                .unwrap_or("");
            if state == "DataCapBlocks" || state == "DataCapSlows" {
                text.push_str(&format!(": {}", state_of(decides, &names, now_local)));
            }
            text.push('\n');
        }
    }

    let mut others = 0;
    for standing in &rules {
        if let Some(decides) = decides {
            if rule_id(standing) == rule_id(decides) {
                continue;
            }
        }
        let state = standing
            .get("state")
            .and_then(|s| s.as_str())
            .unwrap_or("");
        let rule = standing.get("rule").cloned().unwrap_or(Value::Null);
        if state == "OtherProgram" && !is_another_copy(&rule, process_name) {
            others += 1;
        } else {
            let name = rule_id(standing)
                .and_then(|id| names.get(&id).cloned())
                .unwrap_or_default();
            text.push_str(&format!(
                "  {name}: {}\n",
                state_of(standing, &names, now_local)
            ));
        }
    }
    if others > 0 {
        if others == 1 {
            text.push_str("  1 rule is for another program\n");
        } else {
            text.push_str(&format!("  {others} rules are for other programs\n"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample() -> Value {
        json!([
            {
                "processName": "chrome",
                "processPath": "C:\\Program Files\\Google\\Chrome\\chrome.exe",
                "isProtected": false,
                "decidingRule": "11111111-1111-1111-1111-111111111111",
                "rules": [
                    {"rule": {"id": "11111111-1111-1111-1111-111111111111", "name": "Browsers", "action": 0, "processName": "chrome"}, "state": "Applies"},
                    {"rule": {"id": "22222222-2222-2222-2222-222222222222", "name": "Work", "action": 0, "networkNames": ["Office"]}, "state": "OtherNetwork"},
                    {"rule": {"id": "33333333-3333-3333-3333-333333333333", "name": "Again", "action": 0}, "state": "Overridden", "overriddenBy": "11111111-1111-1111-1111-111111111111"},
                    {"rule": {"id": "44444444-4444-4444-4444-444444444444", "action": 0, "processPath": "C:\\Old\\chrome.exe"}, "state": "OtherProgram"},
                    {"rule": {"id": "55555555-5555-5555-5555-555555555555", "name": "Steam", "action": 0}, "state": "OtherProgram"},
                    {"rule": {"id": "66666666-6666-6666-6666-666666666666", "name": "Obs", "action": 1}, "state": "OtherProgram"}
                ]
            }
        ])
    }

    #[test]
    fn prints_explanation_like_upstream() {
        let text = of_reply(&sample().to_string());
        let lines: Vec<&str> = text.trim_end().split('\n').collect();
        assert_eq!(
            lines,
            vec![
                "chrome  C:\\Program Files\\Google\\Chrome\\chrome.exe",
                "  Decided by \"Browsers\" (limit)",
                "  \"Work\" (limit): Other network (only on Office)",
                "  \"Again\" (limit): Overridden by \"Browsers\" (limit)",
                "  \"C:\\Old\\chrome.exe\" (limit): For another copy, C:\\Old\\chrome.exe",
                "  2 rules are for other programs",
            ]
        );
    }

    #[test]
    fn says_when_engine_paused_and_data_cap_decides() {
        let reply = json!([{
            "processName": "chrome",
            "isEnginePaused": true,
            "decidingRule": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
            "rules": [{
                "rule": {"id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", "name": "Daily cap", "action": 2,
                         "quota": {"throttleBytesPerSecond": 10240}},
                "state": "DataCapSlows"
            }]
        }]);
        let text = of_reply(&reply.to_string());
        assert!(text.starts_with("The engine is paused, so nothing is limited or blocked until it resumes."));
        assert!(text.contains("  Would be decided by \"Daily cap\" (allow): At most 10.0 KB/s, data cap used up"));
        let no_rule = json!([{"processName": "x", "decidingRule": null, "rules": []}]);
        assert!(of_reply(&no_rule.to_string()).contains("No rule covers all of its traffic"));
    }

    #[test]
    fn explains_protected_children_and_all_states() {
        let reply = json!([{
            "processName": "helper",
            "isProtected": true,
            "startedBy": "launcher",
            "decidingRule": null,
            "rules": [
                {"rule": {"id": "1", "serviceName": "BITS", "name": "Bits", "action": "Block"}, "state": "Waiting",
                 "startsAt": "2099-01-02T08:00:00"},
                {"rule": {"id": "2", "name": "Pub", "action": 2, "publisherFilter": "Valve"}, "state": "OtherPublisher"},
                {"rule": {"id": "3", "name": "Net", "action": 0, "networkNames": ["Home"]}, "state": "NotMetered"},
                {"rule": {"id": "4", "action": 0}, "state": "Applies"}
            ]
        }]);
        let text = of_reply(&reply.to_string());
        assert!(text.contains("  Windows needs this process, so no rule slows or blocks it."));
        assert!(text.contains("  Follows the rule for launcher, which started it"));
        assert!(text.contains("  \"Bits\" (block): Waiting for "), "{text}");
        assert!(text.contains("  \"Pub\" (allow): Not signed by Valve, or not checked yet"));
        assert!(text.contains(": Not metered"));
    }
}
