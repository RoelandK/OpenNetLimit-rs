//! Limit-overrun notices: one notice per new `DiagnosticInfo.limit_overruns` entry, deduplicated
//! by its fields, worded in the chosen language with the app, direction, measured speed, limit
//! and (when known) network adapter.

use crate::localization::{format as tr, text, Lang};
use crate::speed::{format_rate, RateDisplayUnit};
use onl_core::models::{LimitOverrun, RuleDirection};
use std::collections::HashSet;

/// A stable identity for an overrun across polls. Times are part of it because the service can
/// report the same app over the same limit again later.
pub fn overrun_key(overrun: &LimitOverrun) -> String {
    let direction = match overrun.direction {
        RuleDirection::Both => "Both",
        RuleDirection::Download => "Download",
        RuleDirection::Upload => "Upload",
    };
    format!(
        "{}|{}|{}|{}|{}|{}",
        overrun.time.to_rfc3339(),
        overrun.process_name,
        overrun.rule_id.map(|id| id.to_string()).unwrap_or_default(),
        direction,
        overrun.limit_bytes_per_second,
        overrun.measured_bytes_per_second
    )
}

/// Returns the overruns that haven't been seen before, oldest first. The first call only records
/// what the service already had, unless `announce_initial` is set (demo mode shows its sample
/// overrun once); a repeat of the same overrun is never announced twice.
pub fn observe_overruns(
    reported: &[LimitOverrun],
    seen: &mut HashSet<String>,
    initialized: &mut bool,
    announce_initial: bool,
) -> Vec<LimitOverrun> {
    let was_initialized = *initialized;
    *initialized = true;
    let mut fresh = Vec::new();
    for overrun in reported.iter().rev() {
        let key = overrun_key(overrun);
        if seen.insert(key) && (was_initialized || announce_initial) {
            fresh.push(overrun.clone());
        }
    }
    if seen.len() > 1000 {
        let current: HashSet<String> = reported.iter().map(overrun_key).collect();
        seen.retain(|key| current.contains(key));
    }
    fresh
}

/// The notice title and body for one overrun.
pub fn notice_text(lang: Lang, overrun: &LimitOverrun, unit: RateDisplayUnit) -> (String, String) {
    let title = text(lang, "Overrun_Title");
    let process = if overrun.process_name.trim().is_empty() {
        text(lang, "Overrun_UnknownApp")
    } else {
        overrun.process_name.trim().to_string()
    };
    let verb = match overrun.direction {
        RuleDirection::Download => text(lang, "Overrun_DownloadVerb"),
        RuleDirection::Upload => text(lang, "Overrun_UploadVerb"),
        RuleDirection::Both => text(lang, "Overrun_BothVerb"),
    };
    let measured = format_rate(overrun.measured_bytes_per_second, unit);
    let limit = format_rate(overrun.limit_bytes_per_second, unit);
    let adapter = overrun.adapter.as_deref().map(str::trim).filter(|a| !a.is_empty());
    let body = match adapter {
        Some(adapter) => tr(
            lang,
            "Overrun_BodyAdapter",
            &[&process, &verb, &measured, &limit, adapter],
        ),
        None => tr(lang, "Overrun_Body", &[&process, &verb, &measured, &limit]),
    };
    (title, body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{TimeZone, Utc};
    use uuid::Uuid;

    fn overrun(process: &str, seconds: i64, direction: RuleDirection, adapter: Option<&str>) -> LimitOverrun {
        LimitOverrun {
            time: Utc.with_ymd_and_hms(2026, 12, 21, 18, 0, 0).unwrap() + chrono::Duration::seconds(seconds),
            process_name: process.to_string(),
            rule_id: Some(Uuid::nil()),
            rule_name: Some("Backups".into()),
            direction,
            limit_bytes_per_second: 512 * 1024,
            measured_bytes_per_second: 1024 * 1024,
            adapter: adapter.map(str::to_string),
        }
    }

    #[test]
    fn first_poll_records_existing_overruns_without_notifying() {
        let mut seen = HashSet::new();
        let mut initialized = false;
        let reported = vec![overrun("steam", 20, RuleDirection::Download, None), overrun("OneDrive", 10, RuleDirection::Upload, Some("Wi-Fi"))];
        let fresh = observe_overruns(&reported, &mut seen, &mut initialized, false);
        assert!(fresh.is_empty());
        assert!(initialized);
        assert_eq!(seen.len(), 2);

        // Polling again with the same list says nothing.
        assert!(observe_overruns(&reported, &mut seen, &mut initialized, false).is_empty());

        // One new overrun is announced once, oldest first when several arrive together.
        let mut next = reported.clone();
        next.insert(0, overrun("msedge", 30, RuleDirection::Download, Some("Ethernet")));
        next.insert(0, overrun("chrome", 40, RuleDirection::Both, None));
        let fresh = observe_overruns(&next, &mut seen, &mut initialized, false);
        assert_eq!(fresh.iter().map(|o| o.process_name.as_str()).collect::<Vec<_>>(), vec!["msedge", "chrome"]);
        assert!(observe_overruns(&next, &mut seen, &mut initialized, false).is_empty());
        // Even if the service drops and later reports the same entry again, it stays deduplicated.
        assert!(observe_overruns(&reported[..1], &mut seen, &mut initialized, false).is_empty());
    }

    #[test]
    fn demo_first_poll_announces_sample_overruns_once() {
        let mut seen = HashSet::new();
        let mut initialized = false;
        let reported = vec![overrun("OneDrive", 0, RuleDirection::Upload, Some("Wi-Fi"))];
        let fresh = observe_overruns(&reported, &mut seen, &mut initialized, true);
        assert_eq!(fresh.len(), 1);
        assert!(observe_overruns(&reported, &mut seen, &mut initialized, true).is_empty());
    }

    #[test]
    fn same_app_over_limit_again_later_is_announced_again() {
        let mut seen = HashSet::new();
        let mut initialized = true;
        let once = overrun("steam", 0, RuleDirection::Download, None);
        assert_eq!(observe_overruns(std::slice::from_ref(&once), &mut seen, &mut initialized, false).len(), 1);
        let later = overrun("steam", 60, RuleDirection::Download, None);
        assert_eq!(observe_overruns(&[later], &mut seen, &mut initialized, false).len(), 1);
        // Same time and process but a different rule id is distinct.
        let mut other_rule = once.clone();
        other_rule.rule_id = Some(Uuid::from_u128(1));
        assert_eq!(observe_overruns(&[other_rule], &mut seen, &mut initialized, false).len(), 1);
    }

    #[test]
    fn wording_names_process_direction_limit_measured_speed_and_adapter() {
        let download = overrun("steam", 0, RuleDirection::Download, None);
        let (title, body) = notice_text(Lang::En, &download, RateDisplayUnit::BytesPerSecond);
        assert_eq!(title, "Limit didn't hold");
        assert!(body.contains("steam"), "{body}");
        assert!(body.contains("downloaded"), "{body}");
        assert!(body.contains("1.0 MB/s"), "{body}");
        assert!(body.contains("512.0 KB/s"), "{body}");
        assert!(!body.contains(" on "), "{body}");

        let upload = overrun("OneDrive", 0, RuleDirection::Upload, Some("Wi-Fi"));
        let (_, body) = notice_text(Lang::En, &upload, RateDisplayUnit::BytesPerSecond);
        assert!(body.contains("OneDrive"));
        assert!(body.contains("uploaded"));
        assert!(body.contains("1.0 MB/s"));
        assert!(body.contains("512.0 KB/s"));
        assert!(body.contains("Wi-Fi"), "{body}");
        assert!(body.ends_with("Wi-Fi."), "{body}");

        let both = overrun("", 0, RuleDirection::Both, None);
        let (_, body) = notice_text(Lang::En, &both, RateDisplayUnit::BytesPerSecond);
        assert!(body.contains("Unknown app"), "{body}");
        assert!(body.contains("moved data"), "{body}");

        // Bits per second converts both speeds when that unit is chosen.
        let (_, body) = notice_text(Lang::En, &download, RateDisplayUnit::BitsPerSecond);
        assert!(body.contains("8.4 Mbps"), "{body}");
        assert!(body.contains("4.2 Mbps"), "{body}");
    }

    #[test]
    fn wording_is_translated() {
        let overrun = overrun("steam", 0, RuleDirection::Download, Some("Wi-Fi"));
        let (title_es, body_es) = notice_text(Lang::Es, &overrun, RateDisplayUnit::BytesPerSecond);
        let (title_zh, body_zh) = notice_text(Lang::Zh, &overrun, RateDisplayUnit::BytesPerSecond);
        assert_ne!(title_es, "Limit didn't hold");
        assert_ne!(title_zh, "Limit didn't hold");
        assert!(body_es.contains("steam") && body_es.contains("Wi-Fi"));
        assert!(body_zh.contains("steam") && body_zh.contains("Wi-Fi"));
        assert!(body_es.contains("MB/s") && body_zh.contains("MB/s"));
    }
}
