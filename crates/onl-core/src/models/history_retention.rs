//! How long traffic history is kept, mirroring `Core/Models/HistoryRetention.cs`.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;

/// How long the traffic history is kept: hour by hour, and as one total a day.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct HistoryRetention {
    pub hourly_days: i32,
    /// Days a daily total is kept, or `KEEP` (0) for good.
    pub daily_days: i32,
}

impl Default for HistoryRetention {
    fn default() -> Self {
        Self {
            hourly_days: Self::DEFAULT_HOURLY_DAYS,
            daily_days: Self::DEFAULT_DAILY_DAYS,
        }
    }
}

impl HistoryRetention {
    pub const MIN_HOURLY_DAYS: i32 = 30;
    pub const MAX_HOURLY_DAYS: i32 = 365;
    pub const MIN_DAILY_DAYS: i32 = 90;
    pub const MAX_DAILY_DAYS: i32 = 3650;
    /// The `daily_days` of daily totals that are never removed.
    pub const KEEP: i32 = 0;
    const DEFAULT_HOURLY_DAYS: i32 = 90;
    const DEFAULT_DAILY_DAYS: i32 = 90;

    /// What a PC nobody changed it on does: 90 days of both.
    pub const DEFAULT: HistoryRetention = HistoryRetention {
        hourly_days: Self::DEFAULT_HOURLY_DAYS,
        daily_days: Self::DEFAULT_DAILY_DAYS,
    };

    /// The longest there is, for when the saved setting can't be read.
    pub const LONGEST: HistoryRetention = HistoryRetention {
        hourly_days: Self::MAX_HOURLY_DAYS,
        daily_days: Self::KEEP,
    };

    /// Why it can't be used, or `None` when it can.
    pub fn problem(&self) -> Option<String> {
        if self.hourly_days < Self::MIN_HOURLY_DAYS || self.hourly_days > Self::MAX_HOURLY_DAYS {
            return Some(format!(
                "Hourly history is kept for {} to {} days, not {}.",
                Self::MIN_HOURLY_DAYS,
                Self::MAX_HOURLY_DAYS,
                self.hourly_days
            ));
        }
        if self.daily_days != Self::KEEP
            && (self.daily_days < Self::MIN_DAILY_DAYS || self.daily_days > Self::MAX_DAILY_DAYS)
        {
            return Some(format!(
                "Daily totals are kept for {} to {} days, or {} to keep them for good, not {}.",
                Self::MIN_DAILY_DAYS,
                Self::MAX_DAILY_DAYS,
                Self::KEEP,
                self.daily_days
            ));
        }
        None
    }

    /// Whether hourly history goes sooner than it would with `before`.
    pub fn shortens_hourly(&self, before: &HistoryRetention) -> bool {
        self.hourly_days < before.hourly_days
    }

    /// Whether daily totals go sooner than it would with `before`.
    pub fn shortens_daily(&self, before: &HistoryRetention) -> bool {
        self.daily_days != Self::KEEP
            && (before.daily_days == Self::KEEP || self.daily_days < before.daily_days)
    }
}

/// What the service answers: how long history is kept, and when what's older is removed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct HistoryRetentionStatus {
    pub hourly_days: i32,
    pub daily_days: i32,
    pub next_cleanup_at: Option<DateTime<Utc>>,
    pub last_cleanup_at: Option<DateTime<Utc>>,
    /// In the answer to a change, what was set before it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous: Option<HistoryRetention>,
}

impl Default for HistoryRetentionStatus {
    fn default() -> Self {
        Self {
            hourly_days: HistoryRetention::DEFAULT.hourly_days,
            daily_days: HistoryRetention::DEFAULT.daily_days,
            next_cleanup_at: None,
            last_cleanup_at: None,
            previous: None,
        }
    }
}

impl HistoryRetentionStatus {
    pub fn retention(&self) -> HistoryRetention {
        HistoryRetention {
            hourly_days: self.hourly_days,
            daily_days: self.daily_days,
        }
    }
}

/// A change to how long history is kept. A field left `None` keeps what's set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryRetentionChange {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hourly_days: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daily_days: Option<i32>,
}

impl HistoryRetentionChange {
    pub fn is_empty(&self) -> bool {
        self.hourly_days.is_none() && self.daily_days.is_none()
    }

    /// What `current` becomes with this change.
    pub fn apply_to(&self, current: HistoryRetention) -> HistoryRetention {
        HistoryRetention {
            hourly_days: self.hourly_days.unwrap_or(current.hourly_days),
            daily_days: self.daily_days.unwrap_or(current.daily_days),
        }
    }

    /// Reads a change a client sent or a file holds, or gives what's wrong with it.
    /// Field names can be in any case. Unknown, duplicate, null or missing fields are problems.
    pub fn parse(json: &str) -> Result<HistoryRetentionChange, String> {
        let entries = read_object_entries(json)?;
        let mut seen_hourly: Option<&str> = None;
        let mut seen_daily: Option<&str> = None;
        let mut hourly: Option<i32> = None;
        let mut daily: Option<i32> = None;
        let mut count = 0usize;
        for (name, value) in entries {
            if name.eq_ignore_ascii_case("nextCleanupAt") || name.eq_ignore_ascii_case("lastCleanupAt") {
                continue;
            }
            let canonical = if name.eq_ignore_ascii_case("hourlyDays") {
                "hourlyDays"
            } else if name.eq_ignore_ascii_case("dailyDays") {
                "dailyDays"
            } else {
                return Err(format!(
                    "invalid history setting: there's no field \"{name}\". It takes hourlyDays and dailyDays"
                ));
            };
            if canonical == "hourlyDays" {
                if seen_hourly.is_some() {
                    return Err("invalid history setting: hourlyDays is in it more than once".to_string());
                }
                seen_hourly = Some("hourlyDays");
            } else {
                if seen_daily.is_some() {
                    return Err("invalid history setting: dailyDays is in it more than once".to_string());
                }
                seen_daily = Some("dailyDays");
            }
            if value.is_null() {
                return Err(format!(
                    "invalid history setting: {canonical} can't be null. Leave it out to keep it as it is"
                ));
            }
            let number = value.as_i64().and_then(|n| i32::try_from(n).ok()).ok_or_else(|| {
                format!("invalid JSON: {canonical} must be a whole number of days")
            })?;
            if canonical == "hourlyDays" {
                hourly = Some(number);
            } else {
                daily = Some(number);
            }
            count += 1;
        }
        if count == 0 {
            return Err("invalid history setting: give hourlyDays, dailyDays or both".to_string());
        }
        let change = HistoryRetentionChange {
            hourly_days: hourly,
            daily_days: daily,
        };
        if let Some(problem) = change.apply_to(HistoryRetention::DEFAULT).problem() {
            return Err(problem);
        }
        Ok(change)
    }
}

enum ObjectEntries {
    NotObject,
    Entries(Vec<(String, serde_json::Value)>),
}

impl<'de> Deserialize<'de> for ObjectEntries {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = ObjectEntries;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a JSON value")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut entries = Vec::new();
                while let Some(key) = map.next_key::<String>()? {
                    let value: serde_json::Value = map.next_value()?;
                    entries.push((key, value));
                }
                Ok(ObjectEntries::Entries(entries))
            }
            fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(ObjectEntries::NotObject)
            }
            fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(ObjectEntries::NotObject)
            }
            fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(ObjectEntries::NotObject)
            }
            fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(ObjectEntries::NotObject)
            }
            fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(ObjectEntries::NotObject)
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(ObjectEntries::NotObject)
            }
            fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(ObjectEntries::NotObject)
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(self, _: A) -> Result<Self::Value, A::Error> {
                Ok(ObjectEntries::NotObject)
            }
        }
        deserializer.deserialize_any(V)
    }
}

fn read_object_entries(json: &str) -> Result<Vec<(String, serde_json::Value)>, String> {
    let mut deserializer = serde_json::Deserializer::from_str(json);
    match ObjectEntries::deserialize(&mut deserializer) {
        Ok(ObjectEntries::Entries(entries)) => {
            deserializer
                .end()
                .map_err(|e| format!("invalid JSON: {e}"))?;
            Ok(entries)
        }
        Ok(ObjectEntries::NotObject) => Err(
            "invalid history setting: send a JSON object like {\"hourlyDays\":90,\"dailyDays\":365}"
                .to_string(),
        ),
        Err(e) => Err(format!("invalid JSON: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_changes() {
        let change = HistoryRetentionChange::parse(r#"{"hourlyDays":30}"#).unwrap();
        assert_eq!(change.hourly_days, Some(30));
        assert_eq!(change.daily_days, None);

        let change = HistoryRetentionChange::parse(r#"{"hourlyDays":365,"dailyDays":0}"#).unwrap();
        assert_eq!(change.hourly_days, Some(365));
        assert_eq!(change.daily_days, Some(0));

        let change = HistoryRetentionChange::parse(r#"{"HOURLYDAYS":31,"dailydays":90}"#).unwrap();
        assert_eq!(change.hourly_days, Some(31));
        assert_eq!(change.daily_days, Some(90));

        let change = HistoryRetentionChange::parse(r#"{"dailyDays":3650}"#).unwrap();
        assert_eq!(change.daily_days, Some(3650));

        let change = HistoryRetentionChange::parse(
            r#"{"hourlyDays":60,"dailyDays":90,"nextCleanupAt":"2026-12-24T14:20:00Z","lastCleanupAt":null}"#,
        )
        .unwrap();
        assert_eq!(change.hourly_days, Some(60));
        assert_eq!(change.daily_days, Some(90));
    }

    #[test]
    fn refuses_bad_changes_with_reasons() {
        let cases: &[(&str, &str)] = &[
            (r#"{"hourlyDays":29}"#, "30 to 365"),
            (r#"{"hourlyDays":366}"#, "30 to 365"),
            (r#"{"hourlyDays":0}"#, "30 to 365"),
            (r#"{"dailyDays":89}"#, "90 to 3650 days, or 0 to keep them for good, not 89"),
            (r#"{"dailyDays":-1}"#, "90 to 3650"),
            (r#"{"dailyDays":3651}"#, "90 to 3650"),
            (r#"{"dailyDays":null}"#, "can't be null"),
            (r#"{"dayliDays":365}"#, "dayliDays"),
            (r#"{"dailyDays":365,"DailyDays":90}"#, "more than once"),
            (r#"{"lastCleanupAt":null}"#, "give hourlyDays"),
            ("{}", "give hourlyDays"),
            ("null", "send a JSON object"),
            (r#"{"dailyDays":"keep"}"#, "invalid JSON"),
            (r#"{"dailyDays":"#, "invalid JSON"),
            ("", "invalid JSON"),
        ];
        for (json, why) in cases {
            let error = HistoryRetentionChange::parse(json).unwrap_err();
            assert!(error.contains(why), "{json} -> {error} (expected {why})");
        }
    }

    #[test]
    fn keeping_for_good_is_longer_than_any_number_of_days() {
        let for_good = HistoryRetention { daily_days: 0, ..HistoryRetention::DEFAULT };
        let longest = HistoryRetention { daily_days: HistoryRetention::MAX_DAILY_DAYS, ..HistoryRetention::DEFAULT };
        assert!(longest.shortens_daily(&for_good));
        assert!(!for_good.shortens_daily(&longest));
        assert!(!for_good.shortens_daily(&for_good));
        assert!(!longest.shortens_hourly(&for_good));
    }

    #[test]
    fn status_defaults_to_ninety_days_and_omits_previous() {
        let status = HistoryRetentionStatus::default();
        let json = serde_json::to_string(&status).unwrap();
        assert!(json.contains("\"hourlyDays\":90"), "{json}");
        assert!(json.contains("\"dailyDays\":90"), "{json}");
        assert!(!json.contains("previous"), "{json}");
    }
}
