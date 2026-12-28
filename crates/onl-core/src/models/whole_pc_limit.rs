use serde::de::{MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;

/// A limit on the whole computer's traffic, on top of each app's own limit. 0 in a direction
/// means no limit that way. Traffic within this PC never counts, and traffic with the local
/// network counts only when `include_lan` is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct WholePcLimit {
    pub download_bytes_per_second: i64,
    pub upload_bytes_per_second: i64,
    pub include_lan: bool,
    /// Lowers the limit while the line is slower than it, which takes pings to
    /// [`LineFollowing`]'s server. Written only while it's on, so a version from before it can
    /// still read a limit without it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub follow_line: bool,
}

impl WholePcLimit {
    pub const OFF: WholePcLimit = WholePcLimit {
        download_bytes_per_second: 0,
        upload_bytes_per_second: 0,
        include_lan: false,
        follow_line: false,
    };

    pub fn is_off(&self) -> bool {
        self.download_bytes_per_second <= 0 && self.upload_bytes_per_second <= 0
    }

    /// Why the limit can't be used, or None when it can.
    pub fn problem(&self) -> Option<&'static str> {
        if self.download_bytes_per_second < 0 || self.upload_bytes_per_second < 0 {
            Some("A whole-PC limit can't be negative. Use 0 for no limit.")
        } else {
            None
        }
    }

    /// Reads a limit a client sent or a file holds, or gives what's wrong with it. Field names
    /// can be in any case. A field it doesn't know, or no rate at all, is a problem: a misspelled
    /// rate used to turn the limit off without a word.
    pub fn parse(json: &str) -> Result<WholePcLimit, String> {
        let seen = fields_in(json, "invalid whole-PC limit")?;
        if !seen.contains_key("downloadBytesPerSecond") && !seen.contains_key("uploadBytesPerSecond")
        {
            return Err(
                "invalid whole-PC limit: give downloadBytesPerSecond, uploadBytesPerSecond or both, with 0 for no limit that way"
                    .to_string(),
            );
        }
        let mut limit = WholePcLimit::OFF;
        if let Some(value) = seen.get("downloadBytesPerSecond") {
            limit.download_bytes_per_second = expect_i64(value, "downloadBytesPerSecond")?;
        }
        if let Some(value) = seen.get("uploadBytesPerSecond") {
            limit.upload_bytes_per_second = expect_i64(value, "uploadBytesPerSecond")?;
        }
        if let Some(value) = seen.get("includeLan") {
            limit.include_lan = value
                .as_bool()
                .ok_or_else(|| "invalid JSON: includeLan must be true or false".to_string())?;
        }
        if let Some(value) = seen.get("followLine") {
            limit.follow_line = value
                .as_bool()
                .ok_or_else(|| "invalid JSON: followLine must be true or false".to_string())?;
        }
        if let Some(problem) = limit.problem() {
            return Err(problem.to_string());
        }
        Ok(limit)
    }
}

/// A whole-PC limit that follows the line: the server it pings, and the limit in force now,
/// which is under the one that was set while the line is slower. 0 in a direction means no limit
/// that way.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct LineFollowing {
    pub ping_server: String,
    pub download_bytes_per_second: i64,
    pub upload_bytes_per_second: i64,
}

impl Default for LineFollowing {
    fn default() -> Self {
        Self {
            ping_server: "8.8.8.8 or 9.9.9.9".to_string(),
            download_bytes_per_second: 0,
            upload_bytes_per_second: 0,
        }
    }
}

/// A change to part of the whole-PC limit. A field left None keeps what's in effect when the
/// change is applied, so a change made elsewhere since the client last read the limit isn't undone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WholePcLimitChange {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub download_bytes_per_second: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upload_bytes_per_second: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_lan: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub follow_line: Option<bool>,
}

impl WholePcLimitChange {
    pub fn is_empty(&self) -> bool {
        self.download_bytes_per_second.is_none()
            && self.upload_bytes_per_second.is_none()
            && self.include_lan.is_none()
            && self.follow_line.is_none()
    }

    /// The limit `current` becomes with this change.
    pub fn apply_to(&self, current: WholePcLimit) -> WholePcLimit {
        WholePcLimit {
            download_bytes_per_second: self
                .download_bytes_per_second
                .unwrap_or(current.download_bytes_per_second),
            upload_bytes_per_second: self
                .upload_bytes_per_second
                .unwrap_or(current.upload_bytes_per_second),
            include_lan: self.include_lan.unwrap_or(current.include_lan),
            follow_line: self.follow_line.unwrap_or(current.follow_line),
        }
    }

    /// Reads a change a client sent, or gives what's wrong with it. Checked like a whole limit,
    /// except that any one field is enough. A field set to null is a problem rather than a field
    /// left alone, so a client can't mean one and get the other.
    pub fn parse(json: &str) -> Result<WholePcLimitChange, String> {
        let seen = fields_in(json, "invalid whole-PC limit change")?;
        if seen.is_empty() {
            return Err(
                "invalid whole-PC limit change: give downloadBytesPerSecond, uploadBytesPerSecond, includeLan or followLine"
                    .to_string(),
            );
        }
        let raw_entries = entries_in(json)?;
        for (name, value) in raw_entries {
            if value.is_null() {
                return Err(format!(
                    "invalid whole-PC limit change: {name} can't be null. Leave it out to keep it as it is"
                ));
            }
        }
        let mut change = WholePcLimitChange::default();
        if let Some(value) = seen.get("downloadBytesPerSecond") {
            change.download_bytes_per_second = Some(expect_i64(value, "downloadBytesPerSecond")?);
        }
        if let Some(value) = seen.get("uploadBytesPerSecond") {
            change.upload_bytes_per_second = Some(expect_i64(value, "uploadBytesPerSecond")?);
        }
        if let Some(value) = seen.get("includeLan") {
            change.include_lan = Some(
                value
                    .as_bool()
                    .ok_or_else(|| "invalid JSON: includeLan must be true or false".to_string())?,
            );
        }
        if let Some(value) = seen.get("followLine") {
            change.follow_line = Some(
                value
                    .as_bool()
                    .ok_or_else(|| "invalid JSON: followLine must be true or false".to_string())?,
            );
        }
        if change.download_bytes_per_second.is_some_and(|v| v < 0)
            || change.upload_bytes_per_second.is_some_and(|v| v < 0)
        {
            return Err("A whole-PC limit can't be negative. Use 0 for no limit.".to_string());
        }
        Ok(change)
    }
}

fn expect_i64(value: &serde_json::Value, field: &str) -> Result<i64, String> {
    value
        .as_i64()
        .ok_or_else(|| format!("invalid JSON: {field} must be a whole number of bytes per second"))
}

/// Reads the raw object entries, keeping duplicates and original field spelling.
fn entries_in(json: &str) -> Result<Vec<(String, serde_json::Value)>, String> {
    // Distinguish "not an object" from an empty object.
    enum Kind {
        NotObject,
        Entries(Vec<(String, serde_json::Value)>),
    }
    struct KindVisitor;
    impl<'de> Visitor<'de> for KindVisitor {
        type Value = Kind;
        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("a JSON value")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut entries = Vec::new();
            while let Some(key) = map.next_key::<String>()? {
                let value: serde_json::Value = map.next_value()?;
                entries.push((key, value));
            }
            Ok(Kind::Entries(entries))
        }
        fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
            Ok(Kind::NotObject)
        }
        fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
            Ok(Kind::NotObject)
        }
        fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
            Ok(Kind::NotObject)
        }
        fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
            Ok(Kind::NotObject)
        }
        fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Self::Value, E> {
            Ok(Kind::NotObject)
        }
        fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(Kind::NotObject)
        }
        fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(Kind::NotObject)
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, _: A) -> Result<Self::Value, A::Error> {
            Ok(Kind::NotObject)
        }
    }

    let mut deserializer = serde_json::Deserializer::from_str(json);
    match deserializer.deserialize_any(KindVisitor) {
        Ok(Kind::Entries(entries)) => {
            deserializer
                .end()
                .map_err(|e| format!("invalid JSON: {e}"))?;
            Ok(entries)
        }
        Ok(Kind::NotObject) => Err("invalid JSON: expected a JSON object".to_string()),
        Err(e) => Err(format!("invalid JSON: {e}")),
    }
}

fn fields_in(
    json: &str,
    context: &str,
) -> Result<std::collections::HashMap<String, serde_json::Value>, String> {
    const FIELDS: [&str; 4] = [
        "downloadBytesPerSecond",
        "uploadBytesPerSecond",
        "includeLan",
        "followLine",
    ];
    let entries = match entries_in(json) {
        Ok(entries) => entries,
        Err(message) if message == "invalid JSON: expected a JSON object" => {
            return Err(format!(
                "{context}: send a JSON object like {{\"downloadBytesPerSecond\":1048576}}"
            ));
        }
        Err(message) => return Err(message),
    };

    let mut seen: std::collections::HashMap<String, serde_json::Value> = std::collections::HashMap::new();
    for (name, value) in entries {
        let Some(known) = FIELDS.iter().find(|f| f.eq_ignore_ascii_case(&name)) else {
            return Err(format!(
                "{context}: there's no field \"{name}\". It takes downloadBytesPerSecond, uploadBytesPerSecond, includeLan and followLine"
            ));
        };
        if seen.contains_key(*known) {
            return Err(format!("{context}: {known} is in it more than once"));
        }
        seen.insert((*known).to_string(), value);
    }
    Ok(seen)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_limit() {
        let limit = WholePcLimit::parse(r#"{"downloadBytesPerSecond":1048576}"#).unwrap();
        assert_eq!(limit.download_bytes_per_second, 1048576);
        assert_eq!(limit.upload_bytes_per_second, 0);
        assert!(!limit.include_lan);

        let limit = WholePcLimit::parse(
            r#"{"downloadBytesPerSecond":1,"uploadBytesPerSecond":2,"includelan":true}"#,
        )
        .unwrap();
        assert_eq!(limit.upload_bytes_per_second, 2);
        assert!(limit.include_lan);
    }

    #[test]
    fn refuses_bad_limits() {
        assert!(WholePcLimit::parse("null").is_err());
        assert!(WholePcLimit::parse("{}").is_err());
        assert!(WholePcLimit::parse(r#"{"includeLan":true}"#).is_err());
        assert!(WholePcLimit::parse(r#"{"downloadBytesPerSecond":-1}"#).is_err());
        assert!(WholePcLimit::parse(r#"{"downloadBytesPerSecond":1,"downloadBytesPerSecond":0}"#).is_err());
        assert!(WholePcLimit::parse(r#"{"download":1}"#).is_err());
        assert!(WholePcLimit::parse("not json").is_err());
    }

    #[test]
    fn parses_changes() {
        let change = WholePcLimitChange::parse(r#"{"uploadBytesPerSecond":500}"#).unwrap();
        assert!(change.download_bytes_per_second.is_none());
        assert_eq!(change.upload_bytes_per_second, Some(500));
        let base = WholePcLimit { download_bytes_per_second: 100, upload_bytes_per_second: 200, include_lan: false, follow_line: true };
        assert_eq!(change.apply_to(base), WholePcLimit { download_bytes_per_second: 100, upload_bytes_per_second: 500, include_lan: false, follow_line: true });
        let follow = WholePcLimitChange::parse(r#"{"followLine":false}"#).unwrap();
        assert_eq!(follow.apply_to(base).follow_line, false);
        assert!(WholePcLimitChange { follow_line: Some(true), ..Default::default() }.apply_to(WholePcLimit::OFF).follow_line);

        assert!(WholePcLimitChange::parse("{}").is_err());
        assert!(WholePcLimitChange::parse(r#"{"downloadBytesPerSecond":null}"#).is_err());
        assert!(WholePcLimitChange::parse(r#"{"downloadBytesPerSecond":-5}"#).is_err());
    }

    #[test]
    fn follow_line_round_trips_and_is_omitted_when_off() {
        let limit = WholePcLimit::parse(r#"{"downloadBytesPerSecond":1000,"followLine":true}"#).unwrap();
        assert!(limit.follow_line);
        let json = serde_json::to_value(limit).unwrap();
        assert_eq!(json["followLine"], true);

        let off = WholePcLimit { download_bytes_per_second: 1000, ..WholePcLimit::OFF };
        let json = serde_json::to_value(off).unwrap();
        assert!(json.get("followLine").is_none());
        let back: WholePcLimit = serde_json::from_value(json).unwrap();
        assert!(!back.follow_line);
        assert!(!WholePcLimit::parse(r#"{"downloadBytesPerSecond":1000,"followLine":"yes"}"#).is_ok());

        let status = LineFollowing {
            ping_server: "8.8.8.8 or 9.9.9.9".into(),
            download_bytes_per_second: 900,
            upload_bytes_per_second: 100,
        };
        let json = serde_json::to_value(status).unwrap();
        assert_eq!(json["pingServer"], "8.8.8.8 or 9.9.9.9");
        assert_eq!(json["downloadBytesPerSecond"], 900);
        assert_eq!(json["uploadBytesPerSecond"], 100);
    }

}
