use super::RuleDirection;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// One time a limit didn't hold: an app moved data well past it for 10 seconds or more.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct LimitOverrun {
    /// When it was noticed (UTC), 10 seconds or more after it began.
    pub time: DateTime<Utc>,
    pub process_name: String,
    /// The rule whose limit didn't hold, null when no rule covers the whole app any more.
    pub rule_id: Option<Uuid>,
    pub rule_name: Option<String>,
    /// Which way it was over.
    pub direction: RuleDirection,
    pub limit_bytes_per_second: i64,
    /// What everything under the limit moved a second, on average since it went over.
    pub measured_bytes_per_second: i64,
    /// The network adapter the app's busiest connection was on, null when it couldn't be read.
    pub adapter: Option<String>,
}

impl Default for LimitOverrun {
    fn default() -> Self {
        Self {
            time: Utc::now(),
            process_name: String::new(),
            rule_id: None,
            rule_name: None,
            direction: RuleDirection::Both,
            limit_bytes_per_second: 0,
            measured_bytes_per_second: 0,
            adapter: None,
        }
    }
}
