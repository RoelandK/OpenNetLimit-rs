//! History retention choices and change helpers for the Settings tab, ported from
//! `SettingsDialog.xaml.cs` and `ViewModels/HistoryRetentionEditor.cs`.

use crate::localization::{format as tr, text, Lang};
use chrono::{DateTime, Local, Utc};
use onl_core::ipc::ServiceProblem;
use onl_core::models::{HistoryRetention, HistoryRetentionChange, HistoryRetentionStatus};

/// The hourly choices the settings dialog offers (30, 60, 90, 180 or 365 days).
pub const HOURLY_CHOICES: [i32; 5] = [30, 60, 90, 180, 365];
/// The daily choices, with "always" (0) last.
pub const DAILY_CHOICES: [i32; 5] = [90, 180, 365, 730, HistoryRetention::KEEP];

/// Lists the choices and includes what's set, which `onl` can have made a number that isn't one
/// of them. `None` when what's set is unknown.
pub fn choice_values(choices: &[i32], kept: Option<i32>) -> Option<Vec<i32>> {
    let kept = kept?;
    let mut list: Vec<i32> = choices.to_vec();
    if !list.contains(&kept) {
        list.push(kept);
    }
    // "Always" sorts after every number of days.
    list.sort_by_key(|&days| if days == HistoryRetention::KEEP { i64::MAX } else { days as i64 });
    list.dedup();
    Some(list)
}

/// How one choice reads in a list: "90 days", or "Always" for daily totals kept for good.
pub fn choice_label(lang: Lang, days: i32) -> String {
    if days == HistoryRetention::KEEP {
        text(lang, "Settings_HistoryAlways")
    } else {
        tr(lang, "Settings_RetentionDays", &[&days.to_string()])
    }
}

/// The change that turns `from` into `to`, with only what differs in it.
pub fn change_between(from: HistoryRetention, to: HistoryRetention) -> HistoryRetentionChange {
    HistoryRetentionChange {
        hourly_days: (to.hourly_days != from.hourly_days).then_some(to.hourly_days),
        daily_days: (to.daily_days != from.daily_days).then_some(to.daily_days),
    }
}

/// Reads a `HISTORY` reply into the status the card shows, or the reason it couldn't.
pub fn status_from_reply(lang: Lang, reply: Option<&str>) -> Result<HistoryRetentionStatus, String> {
    let Some(reply) = reply else {
        return Err(text(lang, "Engine_ConnectionLost"));
    };
    if let Some(error) = crate::rules_view::error_of(lang, Some(reply)) {
        return Err(error);
    }
    serde_json::from_str::<HistoryRetentionStatus>(reply).map_err(|_| text(lang, "Settings_InvalidServiceResponse"))
}

/// What a `SET_HISTORY` reply said: the new status, plus the warning when the change is in force
/// but couldn't be saved (`notSaved`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistorySaveResult {
    pub status: HistoryRetentionStatus,
    pub not_saved: Option<String>,
}

pub fn saved_from_reply(lang: Lang, reply: Option<&str>) -> Result<HistorySaveResult, String> {
    let Some(reply) = reply else {
        return Err(text(lang, "Engine_ConnectionLost"));
    };
    if let Some(error) = crate::rules_view::error_of(lang, Some(reply)) {
        return Err(error);
    }
    let status = serde_json::from_str::<HistoryRetentionStatus>(reply)
        .map_err(|_| text(lang, "Settings_InvalidServiceResponse"))?;
    let not_saved = ServiceProblem::not_saved_in(Some(reply)).map(|problem| not_saved_text(lang, &problem));
    Ok(HistorySaveResult { status, not_saved })
}

/// Words for a change that is in force but couldn't be written to disk.
pub fn not_saved_text(lang: Lang, problem: &ServiceProblem) -> String {
    if problem.kind == onl_core::ipc::service_problem_kinds::CHANGE {
        tr(
            lang,
            "Problem_NotSaved",
            &[problem.file.as_deref().unwrap_or(""), &problem.reason],
        )
    } else {
        problem.message.clone()
    }
}

/// What goes at the next cleanup with `kept` in place of `before`, or None when nothing more does.
pub fn removal_notice(lang: Lang, kept: HistoryRetention, before: HistoryRetention, next_cleanup_utc: DateTime<Utc>) -> Option<String> {
    let at = next_cleanup_utc
        .with_timezone(&Local)
        .format("%Y-%m-%d %H:%M")
        .to_string();
    removal_notice_at(lang, kept, before, &at)
}

/// The same wording with the cleanup time already formatted, for tests and previews.
pub fn removal_notice_at(lang: Lang, kept: HistoryRetention, before: HistoryRetention, at: &str) -> Option<String> {
    match (kept.shortens_hourly(&before), kept.shortens_daily(&before)) {
        (true, true) => Some(tr(
            lang,
            "History_RemovesBoth",
            &[&kept.hourly_days.to_string(), &kept.daily_days.to_string(), at],
        )),
        (true, false) => Some(tr(lang, "History_RemovesHourly", &[&kept.hourly_days.to_string(), at])),
        (false, true) => Some(tr(lang, "History_RemovesDaily", &[&kept.daily_days.to_string(), at])),
        (false, false) => None,
    }
}

/// The retention shown in the card: `HISTORY` when read, else the days the service status reports.
pub fn current_retention(status: Option<&HistoryRetentionStatus>, hourly_from_status: Option<i32>, daily_from_status: Option<i32>) -> Option<HistoryRetention> {
    if let Some(status) = status {
        return Some(status.retention());
    }
    match (hourly_from_status, daily_from_status) {
        (Some(hourly_days), Some(daily_days)) => Some(HistoryRetention { hourly_days, daily_days }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn choices_include_unknown_current_values_and_put_always_last() {
        assert_eq!(choice_values(&HOURLY_CHOICES, Some(90)), Some(vec![30, 60, 90, 180, 365]));
        assert_eq!(choice_values(&HOURLY_CHOICES, Some(45)), Some(vec![30, 45, 60, 90, 180, 365]));
        assert_eq!(choice_values(&DAILY_CHOICES, Some(0)), Some(vec![90, 180, 365, 730, 0]));
        assert_eq!(choice_values(&DAILY_CHOICES, Some(3650)), Some(vec![90, 180, 365, 730, 3650, 0]));
        assert_eq!(choice_values(&DAILY_CHOICES, None), None);
    }

    #[test]
    fn choice_labels_read_days_and_always_in_every_language() {
        assert_eq!(choice_label(Lang::En, 30), "30 days");
        assert_eq!(choice_label(Lang::En, 0), "Always");
        assert_eq!(choice_label(Lang::Es, 90), "90 días");
        assert_eq!(choice_label(Lang::Es, 0), "Siempre");
        assert_eq!(choice_label(Lang::Zh, 365), "365 天");
        assert_eq!(choice_label(Lang::Zh, 0), "始终保留");
    }

    #[test]
    fn change_between_only_includes_what_changed() {
        let from = HistoryRetention { hourly_days: 90, daily_days: 365 };
        assert_eq!(
            change_between(from, HistoryRetention { hourly_days: 30, daily_days: 365 }),
            HistoryRetentionChange { hourly_days: Some(30), daily_days: None }
        );
        assert_eq!(
            change_between(from, HistoryRetention { hourly_days: 90, daily_days: 0 }),
            HistoryRetentionChange { hourly_days: None, daily_days: Some(0) }
        );
        assert_eq!(
            change_between(from, HistoryRetention { hourly_days: 180, daily_days: 90 }),
            HistoryRetentionChange { hourly_days: Some(180), daily_days: Some(90) }
        );
        assert!(change_between(from, from).is_empty());
    }

    #[test]
    fn status_reply_reads_values_and_reports_errors() {
        let status = status_from_reply(Lang::En, Some(r#"{"hourlyDays":60,"dailyDays":0,"nextCleanupAt":"2026-12-24T14:20:00Z","lastCleanupAt":null}"#)).unwrap();
        assert_eq!(status.hourly_days, 60);
        assert_eq!(status.daily_days, 0);
        assert_eq!(status.retention(), HistoryRetention { hourly_days: 60, daily_days: 0 });

        assert_eq!(status_from_reply(Lang::En, None).unwrap_err(), text(Lang::En, "Engine_ConnectionLost"));
        assert!(status_from_reply(Lang::En, Some(r#"{"error":"admin access required"}"#)).unwrap_err().contains("admin access required"));
        assert_eq!(
            status_from_reply(Lang::En, Some("not json")).unwrap_err(),
            text(Lang::En, "Settings_InvalidServiceResponse")
        );
    }

    #[test]
    fn save_reply_keeps_status_and_surfaces_not_saved_warning() {
        let plain = r#"{"hourlyDays":30,"dailyDays":365,"nextCleanupAt":"2026-12-24T14:20:00Z","lastCleanupAt":null,"previous":{"hourlyDays":90,"dailyDays":365}}"#;
        let saved = saved_from_reply(Lang::En, Some(plain)).unwrap();
        assert_eq!(saved.status.hourly_days, 30);
        assert_eq!(saved.status.previous, Some(HistoryRetention { hourly_days: 90, daily_days: 365 }));
        assert_eq!(saved.not_saved, None);

        let unsaved = r#"{"hourlyDays":30,"dailyDays":365,"notSaved":{"kind":"change","file":"state.json","reason":"disk full","message":"english"}}"#;
        let result = saved_from_reply(Lang::En, Some(unsaved)).unwrap();
        assert_eq!(result.status.hourly_days, 30);
        let warning = result.not_saved.unwrap();
        assert!(warning.contains("state.json"));
        assert!(warning.contains("disk full"));
        assert!(warning.contains("restart"), "{warning}");

        assert_eq!(saved_from_reply(Lang::En, None).unwrap_err(), text(Lang::En, "Engine_ConnectionLost"));
        assert!(saved_from_reply(Lang::En, Some(r#"{"error":"nope"}"#)).unwrap_err().contains("nope"));
        assert_eq!(saved_from_reply(Lang::En, Some("{}x")).unwrap_err(), text(Lang::En, "Settings_InvalidServiceResponse"));
    }

    #[test]
    fn removal_notice_explains_what_goes_at_next_cleanup() {
        let before = HistoryRetention { hourly_days: 90, daily_days: 365 };
        let at = "2026-12-24 15:20";
        assert_eq!(removal_notice_at(Lang::En, before, before, at), None);
        assert_eq!(
            removal_notice_at(Lang::En, HistoryRetention { hourly_days: 30, daily_days: 365 }, before, at).unwrap(),
            "The next cleanup, after 2026-12-24 15:20, removes hourly detail older than 30 days."
        );
        assert_eq!(
            removal_notice_at(Lang::En, HistoryRetention { hourly_days: 90, daily_days: 90 }, before, at).unwrap(),
            "The next cleanup, after 2026-12-24 15:20, removes daily totals older than 90 days."
        );
        assert_eq!(
            removal_notice_at(Lang::En, HistoryRetention { hourly_days: 30, daily_days: 90 }, before, at).unwrap(),
            "The next cleanup, after 2026-12-24 15:20, removes hourly detail older than 30 days and daily totals older than 90 days."
        );
        // Keeping longer, or from "always" to a number, warns only when something goes sooner.
        assert_eq!(removal_notice_at(Lang::En, HistoryRetention { hourly_days: 180, daily_days: 0 }, before, at), None);
        let for_good = HistoryRetention { hourly_days: 90, daily_days: 0 };
        assert_eq!(
            removal_notice_at(Lang::En, HistoryRetention { hourly_days: 90, daily_days: 365 }, for_good, at).unwrap(),
            "The next cleanup, after 2026-12-24 15:20, removes daily totals older than 365 days."
        );
        // UTC input converts to local time in the wording.
        let cleanup = Utc.with_ymd_and_hms(2026, 12, 24, 14, 20, 0).unwrap();
        let expected_at = cleanup.with_timezone(&Local).format("%Y-%m-%d %H:%M").to_string();
        let notice = removal_notice(Lang::Es, HistoryRetention { hourly_days: 30, daily_days: 365 }, before, cleanup).unwrap();
        assert!(notice.contains("30"));
        assert!(notice.contains(&expected_at));
    }

    #[test]
    fn current_retention_prefers_history_and_falls_back_to_status_fields() {
        let status = HistoryRetentionStatus { hourly_days: 30, daily_days: 0, ..Default::default() };
        assert_eq!(current_retention(Some(&status), Some(90), Some(90)), Some(HistoryRetention { hourly_days: 30, daily_days: 0 }));
        assert_eq!(current_retention(None, Some(60), Some(365)), Some(HistoryRetention { hourly_days: 60, daily_days: 365 }));
        assert_eq!(current_retention(None, None, Some(365)), None);
    }

    #[test]
    fn serialized_change_matches_the_strict_service_json() {
        let change = HistoryRetentionChange { hourly_days: Some(30), daily_days: None };
        assert_eq!(serde_json::to_string(&change).unwrap(), r#"{"hourlyDays":30}"#);
        let both = HistoryRetentionChange { hourly_days: None, daily_days: Some(0) };
        assert_eq!(serde_json::to_string(&both).unwrap(), r#"{"dailyDays":0}"#);
    }
}
