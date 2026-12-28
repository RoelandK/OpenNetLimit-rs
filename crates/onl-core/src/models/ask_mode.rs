use crate::impl_json_enum;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// What to do about a program Ask mode held back.
#[repr(i64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum AskChoice {
    /// An Allow rule: it's never asked about again.
    #[default]
    Allow = 0,
    /// Let it through until it exits. A new start of the program is asked about again.
    AllowOnce = 1,
    /// A Block rule.
    Block = 2,
    /// A Limit rule with the rates in the answer.
    Limit = 3,
}

impl_json_enum!(AskChoice {
    Allow = 0,
    AllowOnce = 1,
    Block = 2,
    Limit = 3,
});

fn epoch() -> DateTime<Utc> {
    DateTime::<Utc>::from_timestamp(0, 0).unwrap_or_else(Utc::now)
}

/// A program that tried to reach the network while Ask mode was on and no rule named it. Its
/// traffic is dropped until someone answers.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AskPrompt {
    #[serde(default = "Uuid::new_v4")]
    pub id: Uuid,
    #[serde(default)]
    pub process_name: String,
    #[serde(default)]
    pub process_path: Option<String>,
    /// Suggested segment-wildcard path when a versioned folder is detected (e.g. `app-*`), or the
    /// whole temp folder (ending in `\*`) for a signed program that runs from one.
    #[serde(default)]
    pub suggested_wildcard_path: Option<String>,
    /// Verified Authenticode publisher name of the executable, if validly signed.
    #[serde(default)]
    pub verified_publisher: Option<String>,
    /// Every running copy of the program that's been held, so Allow once covers them all.
    #[serde(default)]
    pub process_ids: Vec<u32>,
    /// Where its first held connection went.
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub remote_address: String,
    #[serde(default)]
    pub remote_port: i32,
    /// The name it looked up for `remote_address`, when a DNS answer gave one.
    #[serde(default)]
    pub remote_host: Option<String>,
    #[serde(default = "epoch")]
    pub first_attempt_at: DateTime<Utc>,
    #[serde(default = "epoch")]
    pub last_attempt_at: DateTime<Utc>,
    /// Packets held back so far.
    #[serde(default)]
    pub held_packets: i64,
}

impl Default for AskPrompt {
    fn default() -> Self {
        Self {
            id: Uuid::new_v4(),
            process_name: String::new(),
            process_path: None,
            suggested_wildcard_path: None,
            verified_publisher: None,
            process_ids: Vec::new(),
            protocol: String::new(),
            remote_address: String::new(),
            remote_port: 0,
            remote_host: None,
            first_attempt_at: epoch(),
            last_attempt_at: epoch(),
            held_packets: 0,
        }
    }
}

/// An answer to an `AskPrompt`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct AskAnswer {
    pub id: Uuid,
    pub choice: AskChoice,
    /// For `AskChoice::Limit`: 0 leaves that direction unlimited.
    pub download_bytes_per_second: i64,
    pub upload_bytes_per_second: i64,
    /// Use the suggested wildcard path for the rule (a versioned folder, or a signed updater's
    /// temp folder when a publisher is known).
    #[serde(default)]
    pub use_wildcard_path: bool,
    /// The verified publisher of the program, needed before a whole temp folder can be covered.
    #[serde(default)]
    pub publisher_filter: Option<String>,
}

impl Default for AskAnswer {
    fn default() -> Self {
        Self {
            id: Uuid::nil(),
            choice: AskChoice::Allow,
            download_bytes_per_second: 0,
            upload_bytes_per_second: 0,
            use_wildcard_path: false,
            publisher_filter: None,
        }
    }
}

/// Whether Ask mode is on, and what's waiting for an answer.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AskStatus {
    pub enabled: bool,
    /// Whether Ask mode also comes on by itself while the connection is metered.
    #[serde(default)]
    pub ask_when_metered: bool,
    /// It's on only because the connection is metered, and goes off again when that ends.
    #[serde(default)]
    pub on_for_metered: bool,
    #[serde(default)]
    pub pending: Vec<AskPrompt>,
}

/// One of an app's open connections, as the app list shows it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct OpenConnection {
    pub process_id: u32,
    pub protocol: String,
    pub local_address: String,
    pub local_port: i32,
    pub remote_address: String,
    pub remote_port: i32,
    /// The name the PC looked up for the remote address, when a DNS answer gave one.
    pub remote_host: Option<String>,
    /// Friendly name the user gave `remote_address`, when one is saved.
    pub remote_ip_name: Option<String>,
    pub bytes_received: i64,
    pub bytes_sent: i64,
    /// Download rate over the service's last sampling window, 0 when it hasn't sampled yet.
    pub current_download_bytes_per_second: i64,
    /// Upload rate over the service's last sampling window, 0 when it hasn't sampled yet.
    pub current_upload_bytes_per_second: i64,
    pub established_at: DateTime<Utc>,
}

impl Default for OpenConnection {
    fn default() -> Self {
        Self {
            process_id: 0,
            protocol: String::new(),
            local_address: String::new(),
            local_port: 0,
            remote_address: String::new(),
            remote_port: 0,
            remote_host: None,
            remote_ip_name: None,
            bytes_received: 0,
            bytes_sent: 0,
            current_download_bytes_per_second: 0,
            current_upload_bytes_per_second: 0,
            established_at: Utc::now(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prompt_publisher_fields_round_trip_and_default_for_old_json() {
        let old: AskPrompt = serde_json::from_str(r#"{"processName":"app","processPath":"C:\\a.exe"}"#).unwrap();
        assert_eq!(old.suggested_wildcard_path, None);
        assert_eq!(old.verified_publisher, None);

        let prompt = AskPrompt {
            process_name: "app".into(),
            process_path: Some(r"C:\a.exe".into()),
            suggested_wildcard_path: Some(r"C:\app-*\a.exe".into()),
            verified_publisher: Some("Contoso Ltd.".into()),
            ..Default::default()
        };
        let json = serde_json::to_value(&prompt).unwrap();
        assert_eq!(json["suggestedWildcardPath"], r"C:\app-*\a.exe");
        assert_eq!(json["verifiedPublisher"], "Contoso Ltd.");
        let back: AskPrompt = serde_json::from_value(json).unwrap();
        assert_eq!(back.suggested_wildcard_path, prompt.suggested_wildcard_path);
        assert_eq!(back.verified_publisher, prompt.verified_publisher);
    }
}
