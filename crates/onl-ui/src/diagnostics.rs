//! Builds the UI's privacy-safe diagnostics bundle (`opennetlimit-diagnose-YYYYMMDD-HHMMSS.zip`),
//! ported from `ViewModels/DiagnosticsFile.cs` and `Core/Diagnostics/DiagnoseBundle.cs` and using
//! the same entry names and redaction rules as `onl diagnose`.

use crate::localization::{format_owned, text, Lang};
use crate::redaction::{redact_json, redact_log, redact_text};
use crate::zip;
use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{json, Value};
use std::path::Path;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

const DATA_FILES: [&str; 5] = [
    "alerts.json",
    "quotas.json",
    "pc-limit.json",
    "ask-mode.json",
    "history.json",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagnoseResult {
    pub output_path: String,
    pub entries: Vec<String>,
    pub warnings: Vec<String>,
    pub cautions: Vec<String>,
}

impl DiagnoseResult {
    pub fn folder(&self) -> String {
        Path::new(&self.output_path)
            .parent()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default()
    }
}

#[derive(Debug, Clone)]
pub struct BundleOptions<'a> {
    pub include_apps: bool,
    pub data_dir: Option<&'a Path>,
    pub now: DateTime<Utc>,
    pub lang: Lang,
    /// Extra lines for environment.txt (service and driver state read from Windows).
    pub extra_environment: Option<&'a str>,
}

impl<'a> BundleOptions<'a> {
    pub fn new(now: DateTime<Utc>, lang: Lang) -> Self {
        Self {
            include_apps: false,
            data_dir: None,
            now,
            lang,
            extra_environment: None,
        }
    }
}

/// `opennetlimit-diagnose-YYYYMMDD-HHMMSS.zip` with the time in UTC, as `onl diagnose` names it.
pub fn new_file_name(now: DateTime<Utc>) -> String {
    format!("opennetlimit-diagnose-{}.zip", now.format("%Y%m%d-%H%M%S"))
}

/// Where the service keeps its state files (`%ProgramData%\OpenNetLimit`).
pub fn service_data_folder() -> std::path::PathBuf {
    let base = std::env::var("ProgramData")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| r"C:\ProgramData".to_string());
    Path::new(base.trim_end_matches(['\\', '/'])).join("OpenNetLimit")
}

/// Reads the service and driver state Windows reports with `sc`, for environment.txt. Returns
/// an empty string on other platforms or when the command can't be started.
pub fn system_details() -> String {
    #[cfg(windows)]
    {
        let mut out = String::new();
        out.push_str("--- Service: OpenNetLimit ---\n");
        append_sc(&mut out, "query", "OpenNetLimit");
        append_sc(&mut out, "qc", "OpenNetLimit");
        out.push_str("--- Driver: WinDivert ---\n");
        append_sc(&mut out, "query", "WinDivert");
        append_sc(&mut out, "qc", "WinDivert");
        out
    }
    #[cfg(not(windows))]
    {
        String::new()
    }
}

#[cfg(windows)]
fn append_sc(out: &mut String, verb: &str, service: &str) {
    use std::process::Command;
    match Command::new("sc.exe").args([verb, service]).output() {
        Ok(output) => {
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let mut capped: String = text.chars().take(16 * 1024).collect();
            if !capped.ends_with('\n') {
                capped.push('\n');
            }
            out.push_str(&capped);
        }
        Err(err) => out.push_str(&format!("(couldn't run sc {verb} {service}: {err})\n")),
    }
}

fn reply_json_error(reply: &str) -> Option<String> {
    let value: Value = serde_json::from_str(reply).ok()?;
    let error = value.as_object()?.get("error")?;
    error.as_str().map(str::to_string).or_else(|| Some(error.to_string()))
}

fn find_reply<'a>(replies: &'a [(String, Option<String>)], command: &str) -> Option<&'a str> {
    replies
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(command))
        .and_then(|(_, reply)| reply.as_deref())
}

fn manifest_json(
    options: &BundleOptions<'_>,
    entries: &[String],
    warnings: &[String],
    cautions: &[String],
) -> String {
    let mut redacted = Vec::new();
    if !options.include_apps {
        redacted.push("App names and paths".to_string());
    }
    for item in [
        "API keys & tokens",
        "Webhook addresses",
        "Remote IP addresses and domains",
        "Windows user profile names",
        "Email addresses",
        "Tokens in web addresses",
        "Network names",
        "The PC's name and account names and SIDs in event log entries",
    ] {
        redacted.push(item.to_string());
    }
    let manifest = json!({
        "version": VERSION,
        "generatedAtUtc": options.now.to_rfc3339_opts(SecondsFormat::AutoSi, true),
        "includeApps": options.include_apps,
        "redacted": redacted,
        "entries": entries,
        "warnings": warnings,
        "cautions": cautions,
    });
    serde_json::to_string_pretty(&manifest).unwrap_or_else(|_| "{}".into())
}

/// Writes a bundle into `folder` with the standard name, creating the folder when it doesn't exist.
pub fn write_bundle(
    folder: &Path,
    replies: &[(String, Option<String>)],
    options: &BundleOptions<'_>,
) -> Result<DiagnoseResult, String> {
    let path = folder.join(new_file_name(options.now));
    write_bundle_at(&path, replies, options)
}

/// Writes a bundle to an exact path (replacing any file already there).
pub fn write_bundle_at(
    output_path: &Path,
    replies: &[(String, Option<String>)],
    options: &BundleOptions<'_>,
) -> Result<DiagnoseResult, String> {
    if let Some(parent) = output_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    let lang = options.lang;
    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    let mut entry_names: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut cautions: Vec<String> = Vec::new();
    let mut write_entry = |name: &str, content: &str| {
        entries.push((name.to_string(), content.as_bytes().to_vec()));
        entry_names.push(name.to_string());
    };

    // 1. Environment: version, OS, service/driver details, and the flags that change behaviour.
    let mut env = String::new();
    env.push_str(&format!("OpenNetLimit-RS version: {VERSION}\n"));
    env.push_str("Made by: OpenNetLimit-RS UI\n");
    env.push_str(&format!(
        "Generated UTC: {}\n",
        options.now.to_rfc3339_opts(SecondsFormat::AutoSi, true)
    ));
    env.push_str(&format!(
        "OS: {} ({})\n",
        std::env::consts::OS,
        std::env::consts::ARCH
    ));
    env.push_str(&format!("Framework: Rust (onl-ui {VERSION})\n"));
    let api_url_set = std::env::var("OPENNETLIMIT_API_URL")
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false);
    let api_key_set = std::env::var("OPENNETLIMIT_API_KEY")
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false);
    env.push_str(&format!("OPENNETLIMIT_API_URL set: {api_url_set}\n"));
    env.push_str(&format!("OPENNETLIMIT_API_KEY set: {api_key_set}\n"));
    let no_update = std::env::var("OPENNETLIMIT_NO_UPDATE_CHECK").unwrap_or_else(|_| "(unset)".into());
    env.push_str(&format!("OPENNETLIMIT_NO_UPDATE_CHECK: {no_update}\n"));
    env.push_str(&format!("IncludeApps: {}\n", options.include_apps));
    if let Some(extra) = options.extra_environment {
        env.push('\n');
        env.push_str(extra);
    }
    write_entry("environment.txt", &redact_log(&env, options.include_apps));

    // 2. Service answers, each redacted. One that didn't answer is left out and noted.
    let mut status_reply: Option<String> = None;
    for (command, entry_name) in [
        ("STATUS", "service-status.json"),
        ("PC_LIMIT", "pc-limit.json"),
        ("SNAPSHOT", "snapshot.json"),
        ("QUOTAS", "quotas.json"),
        ("ASK", "ask.json"),
        ("ALERT_RULES", "alert-rules.json"),
        ("ALERT_EVENTS", "alert-events.json"),
        ("CONNECTION_LOG", "connection-log.json"),
        ("HISTORY", "history.json"),
        ("PLUGINS", "plugins.json"),
        ("GROUPS", "groups.json"),
    ] {
        match find_reply(replies, command) {
            None => warnings.push(format_owned(lang, "DiagnoseWarning_NoAnswer", &[command.to_string()])),
            Some(reply) => {
                if let Some(error) = reply_json_error(reply) {
                    warnings.push(format_owned(
                        lang,
                        "DiagnoseWarning_ErrorAnswer",
                        &[command.to_string(), redact_text(&error)],
                    ));
                } else {
                    if command == "STATUS" {
                        status_reply = Some(reply.to_string());
                    }
                    let content = if command == "GROUPS" && !options.include_apps {
                        redact_groups(reply)
                    } else {
                        redact_json(reply, options.include_apps)
                    };
                    write_entry(entry_name, &content);
                }
            }
        }
    }

    // Rules: always a summary; the full rules only when apps are asked for.
    match find_reply(replies, "RULES") {
        None => warnings.push(format_owned(lang, "DiagnoseWarning_NoAnswer", &["RULES".to_string()])),
        Some(reply) => {
            if let Some(error) = reply_json_error(reply) {
                warnings.push(format_owned(
                    lang,
                    "DiagnoseWarning_ErrorAnswer",
                    &["RULES".to_string(), redact_text(&error)],
                ));
            } else {
                write_entry("rules-summary.json", &summarize_rules(reply));
                if options.include_apps {
                    write_entry("rules.json", &redact_json(reply, true));
                }
            }
        }
    }

    // Cautions: a VirusTotal key in the service's environment is readable by every account.
    if let Some(status) = &status_reply {
        if let Ok(value) = serde_json::from_str::<Value>(status) {
            if value.get("virusTotalKeyInEnvironment").and_then(Value::as_bool) == Some(true) {
                let saved = value.get("virusTotalKeySaved").and_then(Value::as_bool).unwrap_or(false);
                let key = if saved {
                    "Caution_VirusTotalKeyReadableSaved"
                } else {
                    "Caution_VirusTotalKeyReadable"
                };
                cautions.push(format_owned(
                    lang,
                    key,
                    &["OPENNETLIMIT_VIRUSTOTAL_API_KEY".to_string()],
                ));
            }
        }
    }

    // 3. The service's data folder: last-error.txt and its state files, redacted.
    if let Some(data_dir) = options.data_dir {
        let last_error = data_dir.join("last-error.txt");
        if last_error.exists() {
            match std::fs::read_to_string(&last_error) {
                Ok(text) => write_entry("last-error.txt", &redact_log(&text, options.include_apps)),
                Err(err) => warnings.push(format_owned(
                    lang,
                    "DiagnoseWarning_File",
                    &["last-error.txt".to_string(), redact_text(&err.to_string())],
                )),
            }
        }
        for file in DATA_FILES {
            let file_path = data_dir.join(file);
            if !file_path.exists() {
                continue;
            }
            let entry_name = format!("data/{file}");
            match std::fs::read_to_string(&file_path) {
                Ok(text) => write_entry(&entry_name, &redact_json(&text, options.include_apps)),
                Err(err) => warnings.push(format_owned(
                    lang,
                    "DiagnoseWarning_File",
                    &[entry_name, redact_text(&err.to_string())],
                )),
            }
        }
        if options.include_apps {
            let rules_path = data_dir.join("rules.json");
            if rules_path.exists() {
                match std::fs::read_to_string(&rules_path) {
                    Ok(text) => write_entry("data/rules.json", &redact_json(&text, true)),
                    Err(err) => warnings.push(format_owned(
                        lang,
                        "DiagnoseWarning_File",
                        &["data/rules.json".to_string(), redact_text(&err.to_string())],
                    )),
                }
            }
        }
        if data_dir.join("paused").exists() {
            write_entry("data/paused.txt", "stay-paused marker is present");
        }
    }

    // 4. Manifest last, listing every entry collected above.
    let manifest = manifest_json(options, &entry_names, &warnings, &cautions);
    entries.push(("manifest.json".to_string(), manifest.into_bytes()));
    entry_names.push("manifest.json".to_string());

    let mut file = std::fs::File::create(output_path).map_err(|e| e.to_string())?;
    zip::write_zip(&mut file, &entries).map_err(|e| e.to_string())?;

    Ok(DiagnoseResult {
        output_path: output_path.to_string_lossy().into_owned(),
        entries: entry_names,
        warnings,
        cautions,
    })
}

/// Group names are chosen from app names, so without apps they become placeholders (their
/// count stays).
fn redact_groups(json: &str) -> String {
    match serde_json::from_str::<Value>(json) {
        Ok(Value::Array(items)) => {
            let redacted: Vec<Value> = items
                .into_iter()
                .map(|item| match item {
                    Value::String(_) => Value::String("[OMITTED]".into()),
                    other => other,
                })
                .collect();
            serde_json::to_string_pretty(&Value::Array(redacted)).unwrap_or_else(|_| redact_json(json, false))
        }
        Ok(other) => redact_json(&other.to_string(), false),
        Err(_) => redact_json(json, false),
    }
}

fn has_non_null(obj: &serde_json::Map<String, Value>, name: &str) -> bool {
    obj.get(name).is_some_and(|v| !v.is_null())
}

fn has_non_empty_string(obj: &serde_json::Map<String, Value>, name: &str) -> bool {
    obj.get(name).and_then(Value::as_str).is_some_and(|s| !s.trim().is_empty())
}

fn has_non_empty_array(obj: &serde_json::Map<String, Value>, name: &str) -> bool {
    obj.get(name).and_then(Value::as_array).is_some_and(|a| !a.is_empty())
}

/// Counts rules by kind and features, like `DiagnoseBundle.SummarizeRules`.
pub fn summarize_rules(rules_json: &str) -> String {
    let mut total = 0u32;
    let mut enabled = 0u32;
    let mut limit = 0u32;
    let mut block = 0u32;
    let mut allow = 0u32;
    let mut with_schedule = 0u32;
    let mut with_quota = 0u32;
    let mut with_conn_filters = 0u32;
    let mut service_rules = 0u32;
    let mut with_network = 0u32;

    let Ok(root) = serde_json::from_str::<Value>(rules_json) else {
        return "{\n  \"error\": \"Could not parse rules JSON\"\n}".to_string();
    };
    let array = match &root {
        Value::Array(items) => Some(items),
        Value::Object(obj) => obj.get("rules").and_then(Value::as_array),
        _ => None,
    };
    if let Some(items) = array {
        for rule in items {
            let Some(obj) = rule.as_object() else { continue };
            total += 1;
            if obj.get("enabled") != Some(&Value::Bool(false)) {
                enabled += 1;
            }
            if let Some(action) = obj.get("action") {
                let action_text = match action {
                    Value::Number(n) => match n.as_i64() {
                        Some(0) => "Limit",
                        Some(1) => "Block",
                        Some(2) => "Allow",
                        _ => "",
                    },
                    Value::String(s) => s.as_str(),
                    _ => "",
                };
                if action_text.eq_ignore_ascii_case("Limit") {
                    limit += 1;
                } else if action_text.eq_ignore_ascii_case("Block") {
                    block += 1;
                } else if action_text.eq_ignore_ascii_case("Allow") {
                    allow += 1;
                }
            }
            if has_non_null(obj, "schedule") {
                with_schedule += 1;
            }
            if has_non_null(obj, "quota") {
                with_quota += 1;
            }
            if has_non_empty_string(obj, "serviceName") {
                service_rules += 1;
            }
            if obj.get("meteredOnly") == Some(&Value::Bool(true)) || has_non_empty_array(obj, "networkNames") {
                with_network += 1;
            }
            let scope_filter = match obj.get("trafficScope") {
                Some(Value::Number(n)) => n.as_i64() != Some(0),
                Some(Value::String(s)) => !s.eq_ignore_ascii_case("All") && s != "0",
                _ => false,
            };
            if scope_filter
                || has_non_empty_string(obj, "remoteAddressFilter")
                || has_non_null(obj, "protocolFilter")
                || has_non_empty_string(obj, "dnsDomainFilter")
                || has_non_empty_array(obj, "countryFilter")
                || has_non_null(obj, "remotePortFilter")
            {
                with_conn_filters += 1;
            }
        }
    }

    let summary = json!({
        "totalRules": total,
        "enabledRules": enabled,
        "limitRules": limit,
        "blockRules": block,
        "allowRules": allow,
        "withSchedule": with_schedule,
        "withQuota": with_quota,
        "withConnectionFilters": with_conn_filters,
        "serviceTargetedRules": service_rules,
        "withNetworkCondition": with_network,
    });
    serde_json::to_string_pretty(&summary).unwrap_or_else(|_| "{}".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use std::path::PathBuf;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let path = std::env::temp_dir().join(format!("onl-ui-diag-{tag}-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn fixed_now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 21, 18, 0, 0).unwrap()
    }

    fn sample_replies() -> Vec<(String, Option<String>)> {
        let reply = |name: &str, body: &str| (name.to_string(), Some(body.to_string()));
        vec![
            reply(
                "STATUS",
                r#"{"running":true,"apiKey":"secret123","virusTotalKey":"vt-secret","virusTotalKeyInEnvironment":true,"virusTotalKeySaved":false,"autoPausedByProcess":"secretapp","activeRules":2}"#,
            ),
            reply("PC_LIMIT", r#"{"downloadBytesPerSecond":1048576,"uploadBytesPerSecond":0,"includeLan":false}"#),
            reply(
                "RULES",
                r#"[{"processName":"secretapp","processPath":"C:\\Users\\Bob\\secretapp.exe","action":"Limit","remoteAddressFilter":"198.51.100.7/32"}]"#,
            ),
            reply(
                "SNAPSHOT",
                r#"{"processes":[{"processName":"secretapp","processPath":"C:\\Users\\Bob\\secretapp.exe","currentDownloadBytesPerSecond":1000}]}"#,
            ),
            reply("QUOTAS", r#"[{"processName":"secretapp","usedBytes":5}]"#),
            reply(
                "ASK",
                r#"{"enabled":true,"pending":[{"processName":"secretapp","remoteAddress":"93.184.216.34","remoteHost":"updates.example.com"}]}"#,
            ),
            reply("ALERT_RULES", r#"[{"name":"spike","processName":"secretapp"}]"#),
            reply("ALERT_EVENTS", r#"[]"#),
            reply(
                "CONNECTION_LOG",
                r#"[{"timestamp":"2026-12-21T17:59:00Z","processId":300,"processName":"secretapp","action":"Blocked","protocol":"TCP","localEndpoint":"192.168.1.10:50003","remoteEndpoint":"203.0.113.9:443","remoteDomain":"metrics.example.net","ruleName":"Block secretapp"}]"#,
            ),
            reply("HISTORY", r#"{"hourlyDays":90,"dailyDays":365,"nextCleanupAt":null,"lastCleanupAt":null}"#),
            reply("PLUGINS", r#"[{"name":"secretapp","apiKey":"plugin-key"}]"#),
            reply("GROUPS", r#"["secretapp"]"#),
        ]
    }

    fn entry_text(entries: &[(String, Vec<u8>)], name: &str) -> String {
        let (_, data) = entries.iter().find(|(n, _)| n == name).unwrap_or_else(|| panic!("missing {name}"));
        String::from_utf8_lossy(data).into_owned()
    }

    #[test]
    fn file_name_matches_the_upstream_pattern() {
        assert_eq!(new_file_name(fixed_now()), "opennetlimit-diagnose-20261221-180000.zip");
        let name = new_file_name(Utc::now());
        assert!(name.starts_with("opennetlimit-diagnose-"));
        assert!(name.ends_with(".zip"));
        assert_eq!(name.len(), "opennetlimit-diagnose-20261221-180000.zip".len());
    }

    #[test]
    fn bundle_is_a_stored_zip_with_expected_entries_and_no_secrets() {
        let temp = TempDir::new("bundle");
        let options = BundleOptions::new(fixed_now(), Lang::En);
        let result = write_bundle(&temp.0, &sample_replies(), &options).unwrap();
        assert!(result.output_path.ends_with("opennetlimit-diagnose-20261221-180000.zip"));
        let bytes = std::fs::read(&result.output_path).unwrap();
        assert_eq!(&bytes[..4], &[0x50, 0x4b, 0x03, 0x04], "local file header");
        assert!(crate::zip::read_stored_zip(&bytes).is_ok(), "zip CRC and structure are valid");

        let entries = crate::zip::read_stored_zip(&bytes).unwrap();
        let names: Vec<&str> = entries.iter().map(|(n, _)| n.as_str()).collect();
        for expected in [
            "environment.txt",
            "service-status.json",
            "pc-limit.json",
            "rules-summary.json",
            "snapshot.json",
            "quotas.json",
            "ask.json",
            "alert-rules.json",
            "alert-events.json",
            "connection-log.json",
            "history.json",
            "plugins.json",
            "groups.json",
            "manifest.json",
        ] {
            assert!(names.contains(&expected), "{expected} missing from {names:?}");
        }
        assert!(!names.contains(&"rules.json"), "app rules stay out without includeApps");
        assert_eq!(result.entries, names);
        assert_eq!(result.warnings, Vec::<String>::new());
        assert_eq!(result.cautions.len(), 1);
        assert!(result.cautions[0].contains("OPENNETLIMIT_VIRUSTOTAL_API_KEY"));
        assert!(result.cautions[0].contains("Every account on this PC can read the VirusTotal key"));

        let manifest: Value = serde_json::from_str(&entry_text(&entries, "manifest.json")).unwrap();
        assert_eq!(manifest["includeApps"], false);
        assert_eq!(manifest["entries"].as_array().unwrap().len(), names.len() - 1);
        assert_eq!(manifest["cautions"][0].as_str().unwrap(), result.cautions[0]);
        assert_eq!(manifest["warnings"].as_array().unwrap().len(), 0);

        let status = entry_text(&entries, "service-status.json");
        assert!(status.contains("\"apiKey\": \"[REDACTED]\""), "{status}");
        assert!(status.contains("[OMITTED]"), "{status}");
        let log = entry_text(&entries, "connection-log.json");
        assert!(log.contains("[OMITTED]"), "{log}");
        assert!(log.contains("\"remoteEndpoint\": \"[REDACTED-IP]\""), "{log}");
        assert!(log.contains("\"remoteDomain\": \"[REDACTED-DOMAIN]\""), "{log}");
        assert!(log.contains("\"localEndpoint\": \"[REDACTED-IP]\""), "{log}");

        let summary: Value = serde_json::from_str(&entry_text(&entries, "rules-summary.json")).unwrap();
        assert_eq!(summary["totalRules"], 1);
        assert_eq!(summary["withConnectionFilters"], 1);

        // No secret, app identity, remote address/domain or user path anywhere in the zip.
        for (name, data) in &entries {
            let text = String::from_utf8_lossy(data);
            for secret in [
                "secret123",
                "vt-secret",
                "plugin-key",
                "secretapp",
                "Bob",
                "203.0.113.9",
                "192.168.1.10",
                "metrics.example.net",
                "updates.example.com",
                "93.184.216.34",
            ] {
                assert!(!text.contains(secret), "{secret} leaked in {name}: {text}");
            }
        }
    }

    #[test]
    fn missing_and_erroring_replies_are_left_out_with_localized_warnings() {
        let temp = TempDir::new("warnings");
        let replies = vec![
            ("RULES".to_string(), Some(r#"{"error":"unknown command"}"#.to_string())),
        ];
        let options = BundleOptions::new(fixed_now(), Lang::Es);
        let result = write_bundle_at(&temp.0.join("warnings.zip"), &replies, &options).unwrap();
        assert!(result.warnings.iter().any(|w| w == "El servicio no respondió a STATUS."), "{:?}", result.warnings);
        assert!(result.warnings.iter().any(|w| w.contains("El servicio respondió a RULES con un error: unknown command")), "{:?}", result.warnings);
        let bytes = std::fs::read(&result.output_path).unwrap();
        let entries = crate::zip::read_stored_zip(&bytes).unwrap();
        assert!(!entries.iter().any(|(n, _)| n == "service-status.json"));
        assert!(!entries.iter().any(|(n, _)| n == "rules-summary.json"));
        let manifest: Value = serde_json::from_str(&entry_text(&entries, "manifest.json")).unwrap();
        assert_eq!(manifest["warnings"].as_array().unwrap().len(), result.warnings.len());
    }

    #[test]
    fn data_folder_files_are_collected_and_redacted() {
        let temp = TempDir::new("data");
        let data = temp.0.join("data");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(
            data.join("last-error.txt"),
            "Failed connecting to 203.0.113.55 with apiKey=secret999 for bob@example.com in C:/Users/Bob/AppData",
        )
        .unwrap();
        std::fs::write(
            data.join("alerts.json"),
            r#"[{"name":"secretapp spike","processName":"secretapp","processPath":"C:\\Users\\Bob\\secretapp.exe"}]"#,
        )
        .unwrap();
        std::fs::write(data.join("paused"), "1").unwrap();

        let mut options = BundleOptions::new(fixed_now(), Lang::En);
        options.data_dir = Some(&data);
        let result = write_bundle(&temp.0, &sample_replies(), &options).unwrap();
        let bytes = std::fs::read(&result.output_path).unwrap();
        let entries = crate::zip::read_stored_zip(&bytes).unwrap();
        let names: Vec<&str> = entries.iter().map(|(n, _)| n.as_str()).collect();
        assert!(names.contains(&"last-error.txt"));
        assert!(names.contains(&"data/alerts.json"));
        assert!(names.contains(&"data/paused.txt"));
        let error_text = entry_text(&entries, "last-error.txt");
        for secret in ["203.0.113.55", "secret999", "bob@example.com", "Bob"] {
            assert!(!error_text.contains(secret), "{secret} leaked: {error_text}");
        }
        let alerts = entry_text(&entries, "data/alerts.json");
        assert!(!alerts.contains("secretapp"));
        assert!(!alerts.contains("Bob"));
        assert!(alerts.contains("[OMITTED]"));
    }

    #[test]
    fn include_apps_keeps_rules_and_app_names_but_still_redacts_secrets() {
        let temp = TempDir::new("apps");
        let mut options = BundleOptions::new(fixed_now(), Lang::En);
        options.include_apps = true;
        let result = write_bundle_at(&temp.0.join("apps.zip"), &sample_replies(), &options).unwrap();
        let bytes = std::fs::read(&result.output_path).unwrap();
        let entries = crate::zip::read_stored_zip(&bytes).unwrap();
        let names: Vec<&str> = entries.iter().map(|(n, _)| n.as_str()).collect();
        assert!(names.contains(&"rules.json"));
        let log = entry_text(&entries, "connection-log.json");
        assert!(log.contains("secretapp"));
        assert!(!log.contains("203.0.113.9"));
        let status = entry_text(&entries, "service-status.json");
        assert!(status.contains("secretapp"));
        assert!(!status.contains("secret123"));
        assert!(!status.contains("vt-secret"));
    }

    #[test]
    fn summarize_rules_counts_kinds_and_filters() {
        let rules = r#"[
            {"processName":"a","countryFilter":["CN"],"action":0},
            {"processName":"b","dnsDomainFilter":"*.example.com","action":"Block","enabled":false},
            {"processName":"c","countryFilter":[],"action":"Allow"},
            {"processName":"d","protocolFilter":6,"schedule":{"startTime":"09:00:00"},"quota":{"limitBytes":10}}
        ]"#;
        let summary: Value = serde_json::from_str(&summarize_rules(rules)).unwrap();
        assert_eq!(summary["totalRules"], 4);
        assert_eq!(summary["enabledRules"], 3);
        assert_eq!(summary["limitRules"], 1);
        assert_eq!(summary["blockRules"], 1);
        assert_eq!(summary["allowRules"], 1);
        assert_eq!(summary["withSchedule"], 1);
        assert_eq!(summary["withQuota"], 1);
        assert_eq!(summary["withConnectionFilters"], 3);
        assert!(summarize_rules("not json").contains("Could not parse rules JSON"));
    }

    #[test]
    fn unwritable_output_reports_an_error_instead_of_panicking() {
        let temp = TempDir::new("bad");
        let blocked = temp.0.join("blocked");
        std::fs::write(&blocked, "a file where the folder should be").unwrap();
        let options = BundleOptions::new(fixed_now(), Lang::En);
        let err = write_bundle(&blocked, &sample_replies(), &options).unwrap_err();
        assert!(!err.is_empty());
        let parent_is_file = temp.0.join("blocked");
        let err = write_bundle_at(&parent_is_file.join("out.zip"), &sample_replies(), &options).unwrap_err();
        assert!(!err.is_empty());
    }
}
