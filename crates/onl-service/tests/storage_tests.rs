use chrono::{TimeZone, Utc};
use onl_core::models::{
    BandwidthAlertRule, BandwidthRule, ProcessUsageDelta, QuotaAction, QuotaPeriod,
    RuleDirection, TrafficUsageDelta, WholePcLimit, WholePcLimitChange,
};
use onl_engine::monitoring::{TrafficMonitor, TrafficUsageSource};
use onl_engine::rules::{AskGate, BandwidthAlertTracker, QuotaTracker, RuleEngine};
use onl_service::control::ControlPlaneState;
use onl_service::storage::state_file_store::is_kept_copy;
use onl_service::storage::{
    ProcessTotalEntry, StateFileStore, TrackedFileKind, TrafficStatEntry, TrafficStatsDb,
};
use parking_lot::Mutex;
use std::path::PathBuf;
use std::sync::Arc;
use uuid::Uuid;

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("onl_{tag}_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn usage(apps: &[(&str, i64, i64)]) -> TrafficUsageDelta {
    let mut delta = TrafficUsageDelta::default();
    for (i, (name, recv, sent)) in apps.iter().enumerate() {
        delta.processes.push(ProcessUsageDelta {
            process_id: (i + 1) as u32,
            process_name: name.to_string(),
            bytes_received: *recv,
            bytes_sent: *sent,
                local_bytes_received: 0,
local_bytes_sent: 0,
repeated_bytes_received: 0,
repeated_bytes_sent: 0,
});
    }
    delta.total_bytes_received = apps.iter().map(|a| a.1).sum();
    delta.total_bytes_sent = apps.iter().map(|a| a.2).sum();
    delta
}

#[test]
fn paths_are_under_opennetlimit_in_programdata() {
    let dir = onl_service::paths::default_data_dir();
    assert!(dir.ends_with("OpenNetLimit"));
    assert!(dir.parent().is_some());
    assert!(onl_service::paths::default_plugins_dir().ends_with("plugins"));
    assert!(onl_service::paths::legacy_api_key_path().ends_with("apikey.protected"));
}

#[test]
fn state_store_paths_and_marker_and_last_errors() {
    let tmp = TempDir::new("state_paths");
    let cp = Arc::new(ControlPlaneState::new());
    let store = StateFileStore::new(&tmp.0, cp);
    assert_eq!(store.rules_path(), tmp.0.join("rules.json"));
    assert_eq!(store.alerts_path(), tmp.0.join("alerts.json"));
    assert_eq!(store.stats_db_path(), tmp.0.join("traffic.db"));
    assert_eq!(store.last_error_path(), tmp.0.join("last-error.txt"));
    assert_eq!(store.stay_paused_path(), tmp.0.join("paused"));
    assert_eq!(store.pc_limit_path(), tmp.0.join("pc-limit.json"));
    assert_eq!(store.ask_mode_path(), tmp.0.join("ask-mode.json"));
    assert_eq!(store.quotas_path(), tmp.0.join("quotas.json"));

    assert!(!store.stay_paused_marker_exists());
    assert!(store.set_stay_paused_marker(true));
    assert!(store.stay_paused_marker_exists());
    assert!(std::fs::read_to_string(store.stay_paused_path()).unwrap().contains('T'));
    assert!(!store.set_stay_paused_marker(false));
    assert!(!store.stay_paused_marker_exists());

    store.record_last_error("rules", "bad rules");
    store.record_last_error("alerts", "bad alerts");
    store.record_last_error("rules", "still bad");
    let text = std::fs::read_to_string(store.last_error_path()).unwrap();
    assert!(text.contains("[rules] still bad"));
    assert!(text.contains("[alerts] bad alerts"));
    assert!(!text.contains("bad rules\n"));
    assert_eq!(store.last_errors().len(), 2);
    store.clear_last_error(Some("rules"));
    let text = std::fs::read_to_string(store.last_error_path()).unwrap();
    assert!(!text.contains("[rules]"));
    assert!(text.contains("[alerts] bad alerts"));
    store.clear_last_error(Some("not-there"));
    assert!(store.last_error_path().exists());
    store.clear_last_error(None);
    assert!(!store.last_error_path().exists());
}

#[test]
fn rules_round_trip_and_invalid_file_kept_unreadable() {
    let tmp = TempDir::new("rules");
    let cp = Arc::new(ControlPlaneState::new());
    let store = StateFileStore::new(&tmp.0, cp.clone());
    let engine = RuleEngine::new();
    let mut rule = BandwidthRule::default();
    rule.name = "steam limit".into();
    rule.process_name = Some("steam".into());
    rule.download_bytes_per_second = 1024;
    rule.group_name = Some("Games".into());
    let added = engine.add_rule(rule).unwrap();

    store.save_rules("rules", false, |path| engine.save_rules(path).map_err(|e| e.0));
    assert!(store.rules_path().exists());
    assert!(!store.tracked_state(TrackedFileKind::Rules).load_failed);

    let reloaded_engine = RuleEngine::new();
    assert!(store.load_rules(&reloaded_engine));
    let rules = reloaded_engine.get_all_rules();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].id, added.id);
    assert_eq!(rules[0].process_name.as_deref(), Some("steam"));
    assert_eq!(rules[0].download_bytes_per_second, 1024);
    assert_eq!(reloaded_engine.get_group_names(), vec!["Games".to_string()]);

    // An invalid file records the error, preserves a copy and marks the rules unreadable.
    std::fs::write(store.rules_path(), "{ not valid json").unwrap();
    let failed_engine = RuleEngine::new();
    assert!(!store.load_rules(&failed_engine));
    assert!(store.tracked_state(TrackedFileKind::Rules).load_failed);
    assert!(store.tracked_state(TrackedFileKind::Rules).copy_kept);
    let copy = tmp.0.join("rules.json.unreadable");
    assert!(copy.exists());
    assert_eq!(std::fs::read_to_string(&copy).unwrap(), "{ not valid json");
    assert!(std::fs::read_to_string(store.last_error_path())
        .unwrap()
        .contains("[rules] Failed to load rules"));
    let refusal = store.ask_mode_refusal().unwrap();
    assert!(refusal.contains("didn't load"), "{refusal}");

    // Loading the same invalid content again reuses the identical kept copy.
    std::fs::write(store.rules_path(), "garbage two").unwrap();
    assert!(!store.load_rules(&RuleEngine::new()));
    assert_eq!(
        std::fs::read_to_string(&copy).unwrap(),
        "{ not valid json",
        "existing copy is not overwritten"
    );
    assert!(tmp.0.join("rules.json.unreadable-2").exists());

    // A successful save after the failure clears the load-failed flag.
    store.save_rules("rules", false, |path| {
        std::fs::write(path, "{\"version\":1,\"rules\":[]}").map_err(|e| e.to_string())
    });
    assert!(!store.tracked_state(TrackedFileKind::Rules).load_failed);
}

#[test]
fn alerts_round_trip() {
    let tmp = TempDir::new("alerts");
    let cp = Arc::new(ControlPlaneState::new());
    let store = StateFileStore::new(&tmp.0, cp);
    let monitor = TrafficMonitor::new(Default::default());
    let tracker = BandwidthAlertTracker::new(monitor.clone());
    let mut rule = BandwidthAlertRule::default();
    rule.name = "Big".into();
    rule.process_name = Some("steam".into());
    rule.direction = RuleDirection::Download;
    rule.threshold_bytes_per_second = 2048;
    tracker.add_rule(rule);
    store.save_alerts("alert rules", false, |path| tracker.save_rules(path));

    let reloaded = BandwidthAlertTracker::new(monitor);
    assert!(store.load_alerts(&reloaded));
    let rules = reloaded.get_rules();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].name, "Big");
    assert_eq!(rules[0].threshold_bytes_per_second, 2048);

    std::fs::write(store.alerts_path(), "not json").unwrap();
    assert!(!store.load_alerts(&BandwidthAlertTracker::new(TrafficMonitor::new(Default::default()))));
    assert!(store.tracked_state(TrackedFileKind::Alerts).load_failed);
    assert!(tmp.0.join("alerts.json.unreadable").exists());
}

#[test]
fn pc_limit_round_trip_and_atomic_updates() {
    let tmp = TempDir::new("pclimit");
    let cp = Arc::new(ControlPlaneState::new());
    let store = StateFileStore::new(&tmp.0, cp);
    assert_eq!(store.load_pc_limit(), WholePcLimit::OFF);

    let mut applied = None;
    let saved = store
        .update_pc_limit(
            || WholePcLimit::OFF,
            |_| WholePcLimit {
                download_bytes_per_second: 1048576,
                upload_bytes_per_second: 262144,
                include_lan: true,
                        follow_line: false,
},
            |limit| applied = Some(limit),
        )
        .unwrap();
    assert_eq!(applied, Some(saved));
    let file = std::fs::read_to_string(store.pc_limit_path()).unwrap();
    assert!(file.contains("\"downloadBytesPerSecond\": 1048576"), "{file}");
    assert!(file.contains("\"includeLan\": true"));
    assert_eq!(store.load_pc_limit(), saved);

    // Negative limits are refused and leave the file untouched.
    let err = store
        .update_pc_limit(|| saved, |_| WholePcLimit { download_bytes_per_second: -1, ..saved }, |_| {
            panic!("must not apply")
        })
        .unwrap_err();
    assert!(err.contains("negative"), "{err}");
    assert_eq!(store.load_pc_limit(), saved);

    // A partial change only alters what it gives.
    let change = WholePcLimitChange::parse(r#"{"uploadBytesPerSecond":0}"#).unwrap();
    let changed = store
        .update_pc_limit(|| store.load_pc_limit(), |current| change.apply_to(current), |_| {})
        .unwrap();
    assert_eq!(changed.download_bytes_per_second, 1048576);
    assert_eq!(changed.upload_bytes_per_second, 0);
    assert!(changed.include_lan);

    // Corrupt file: off plus a last-error entry.
    std::fs::write(store.pc_limit_path(), r#"{"downloadBytesPerSecond":-5}"#).unwrap();
    assert_eq!(store.load_pc_limit(), WholePcLimit::OFF);
    let errors = store.last_errors();
    assert!(errors.iter().any(|(source, line)| source == "pc-limit" && line.contains("negative")));
}

#[test]
fn ask_mode_round_trip_refusal_and_corruption() {
    let tmp = TempDir::new("ask");
    let cp = Arc::new(ControlPlaneState::new());
    let store = StateFileStore::new(&tmp.0.clone(), cp);
    let gate = AskGate::new(Box::new(Utc::now));
    assert!(!store.load_ask_mode(Some(&gate)));

    let status = store.save_ask_mode(&gate, true);
    assert!(status.enabled);
    assert!(gate.enabled());
    let file = std::fs::read_to_string(store.ask_mode_path()).unwrap();
    assert!(file.contains("\"enabled\": true"), "{file}");

    let gate2 = AskGate::new(Box::new(Utc::now));
    assert!(store.load_ask_mode(Some(&gate2)));
    assert!(gate2.enabled());

    let status = store.save_ask_mode(&gate, false);
    assert!(!status.enabled);
    let gate3 = AskGate::new(Box::new(Utc::now));
    assert!(!store.load_ask_mode(Some(&gate3)));

    std::fs::write(store.ask_mode_path(), "null").unwrap();
    assert!(!store.load_ask_mode(Some(&gate3)));
    assert!(store.last_errors().iter().any(|(s, l)| s == "ask-mode" && l.contains("no setting")));

    // Refused when rules failed to load.
    std::fs::write(store.rules_path(), "{bad").unwrap();
    store.load_rules(&RuleEngine::new());
    std::fs::write(store.ask_mode_path(), r#"{"enabled":true}"#).unwrap();
    let gate4 = AskGate::new(Box::new(Utc::now));
    assert!(!store.load_ask_mode(Some(&gate4)));
    assert!(!gate4.enabled());
}

#[test]
fn quotas_file_accepts_csharp_format_and_saves_string_enums() {
    let tmp = TempDir::new("quotas");
    let cp = Arc::new(ControlPlaneState::new());
    let store = StateFileStore::new(&tmp.0, cp);
    let engine = Arc::new(RuleEngine::new());
    let monitor: Arc<dyn TrafficUsageSource> = TrafficMonitor::new(Default::default());
    let tracker = QuotaTracker::new(engine.clone(), monitor.clone());

    std::fs::write(
        store.quotas_path(),
        r#"{
          "version": 1,
          "quotas": [
            {
              "ruleId": "11111111-1111-4111-8111-111111111111",
              "processName": "chrome",
              "processPath": null,
              "serviceName": null,
              "period": "Weekly",
              "periodStart": "2026-12-14",
              "usedBytes": 1234,
              "isExceeded": false,
              "usedUpAtLimitBytes": 0,
              "warningNotified": true,
              "exceededNotified": false
            },
            null
          ]
        }"#,
    )
    .unwrap();
    assert!(store.load_quotas(Some(&tracker)));

    // A quota rule makes save_states non-empty after the first update.
    let mut rule = BandwidthRule::default();
    rule.process_name = Some("chrome".into());
    rule.quota = Some(onl_core::models::QuotaConfig {
        limit_bytes: 10_000,
        period: QuotaPeriod::Monthly,
        on_exceeded: QuotaAction::Block,
        throttle_bytes_per_second: 0,
        warning_percent: 80,
        reset_day: 1,
    });
    engine.add_rule(rule).unwrap();
    tracker.update();
    store.save_quotas(Some(&tracker), true, false);
    let saved = std::fs::read_to_string(store.quotas_path()).unwrap();
    assert!(saved.contains("\"version\": 1"), "{saved}");
    assert!(saved.contains("\"period\": \"Monthly\""), "{saved}");
    assert!(saved.contains("\"usedBytes\""), "{saved}");

    std::fs::write(store.quotas_path(), r#"{"version":1,"quotas":[{"period":"Sometimes"}]}"#).unwrap();
    assert!(!store.load_quotas(Some(&tracker)));
    assert!(store.last_errors().iter().any(|(s, _)| s == "quotas"));
    // state_loaded=false does nothing
    assert!(!store.load_quotas(None));
}

#[test]
fn kept_copy_name_rules() {
    assert!(is_kept_copy("rules.json.unreadable", "rules.json"));
    assert!(is_kept_copy("RULES.JSON.UNREADABLE-2", "rules.json"));
    assert!(is_kept_copy("rules.json.unreadable-12", "rules.json"));
    assert!(!is_kept_copy("rules.json.unreadable-1", "rules.json"));
    assert!(!is_kept_copy("rules.json.unreadable-0", "rules.json"));
    assert!(!is_kept_copy("rules.json.unreadable-02", "rules.json"));
    assert!(!is_kept_copy("rules.json.unreadable-x", "rules.json"));
    assert!(!is_kept_copy("alerts.json.unreadable", "rules.json"));
}

#[test]
fn traffic_stats_db_accumulates_searches_and_aggregates() {
    let tmp = TempDir::new("stats");
    let db_path = tmp.0.join("traffic.db");
    let db = TrafficStatsDb::new(&db_path).unwrap();
    db.record_usage(&usage(&[("Steam", 1000, 500), ("idle", 0, 0)])).unwrap();
    db.record_usage(&usage(&[("steam", 2000, 1000), ("chrome", 100, 50)])).unwrap();
    db.record_usage(&usage(&[("firefox", 5000, 3000)])).unwrap();

    let steam_hour = db.get_hourly_stats(Some("STEAM"), 1).unwrap();
    assert_eq!(steam_hour.len(), 1);
    assert_eq!(steam_hour[0].bytes_received, 3000);
    assert_eq!(steam_hour[0].bytes_sent, 1500);
    assert_eq!(steam_hour[0].process_name.to_lowercase(), "steam");

    let steam_day = db.get_daily_stats(Some("Steam.exe"), 1).unwrap();
    assert_eq!(steam_day.len(), 1);
    assert_eq!(steam_day[0].bytes_received, 3000);
    assert!(db.get_hourly_stats(Some("stea"), 1).unwrap().is_empty());
    assert!(db.get_hourly_stats(Some("idle"), 1).unwrap().is_empty());

    let all_hour = db.get_hourly_stats(None, 1).unwrap();
    assert_eq!(all_hour.len(), 1);
    assert_eq!(all_hour[0].process_name, "ALL");
    assert_eq!(all_hour[0].bytes_received, 8100);
    assert_eq!(all_hour[0].bytes_sent, 4550);
    let all_day = db.get_daily_stats(None, 1).unwrap();
    assert_eq!(all_day.len(), 1);
    assert_eq!(all_day[0].process_name, "ALL");

    let top = db.get_top_processes(1, 20).unwrap();
    assert_eq!(top.len(), 3);
    assert_eq!(top[0].process_name, "firefox");
    assert_eq!(top[0].total_bytes_received, 5000);
    assert_eq!(top[0].total_bytes_sent, 3000);
    let steam = top.iter().find(|t| t.process_name.eq_ignore_ascii_case("steam")).unwrap();
    assert_eq!(steam.total_bytes_received, 3000);
    assert_eq!(steam.total_bytes_sent, 1500);
    let limited = db.get_top_processes(1, 1).unwrap();
    assert_eq!(limited.len(), 1);
    assert_eq!(limited[0].process_name, "firefox");

    let hour_json = serde_json::to_value(&steam_hour[0]).unwrap();
    assert_eq!(hour_json["processName"].as_str().unwrap().to_lowercase(), "steam");
    assert_eq!(hour_json["period"], hour_json["period"]);
    assert!(hour_json.get("bytesReceived").is_some());
    assert!(hour_json.get("bytesSent").is_some());
    let top_json = serde_json::to_value(&top[0]).unwrap();
    assert!(top_json.get("totalBytesReceived").is_some());
    assert!(top_json.get("totalBytesSent").is_some());

    db.dispose();
    db.dispose();
    assert!(!db.is_open());
    assert!(!PathBuf::from(format!("{}-wal", db_path.display())).exists());
    drop(db);
}

#[test]
fn traffic_stats_db_clock_purge_and_reopen() {
    let tmp = TempDir::new("stats_clock");
    let db_path = tmp.0.join("traffic.db");
    let now = Arc::new(Mutex::new(Utc.with_ymd_and_hms(2026, 1, 10, 12, 0, 0).unwrap()));
    let clock_now = now.clone();
    let db = TrafficStatsDb::with_clock(
        &db_path,
        Box::new(move || *clock_now.lock()),
    )
    .unwrap();
    db.record_usage(&usage(&[("old", 100, 0)])).unwrap();
    *now.lock() = Utc.with_ymd_and_hms(2026, 5, 10, 12, 0, 0).unwrap();
    db.record_usage(&usage(&[("new", 200, 0)])).unwrap();
    assert_eq!(db.get_daily_stats(Some("old"), 3650).unwrap().len(), 1);
    db.purge_older_than(90).unwrap();
    assert!(db.get_daily_stats(Some("old"), 3650).unwrap().is_empty());
    assert_eq!(db.get_daily_stats(Some("new"), 3650).unwrap().len(), 1);
    assert!(db.get_hourly_stats(Some("old"), 24 * 3650).unwrap().is_empty());
    drop(db);

    // Reopening an existing file works and keeps the data.
    // Reopen under the same (fake) clock as the rows were recorded with.
    let reopen_now = now.clone();
    let db2 = TrafficStatsDb::with_clock(&db_path, Box::new(move || *reopen_now.lock())).unwrap();
    assert_eq!(db2.get_daily_stats(Some("new"), 1).unwrap().len(), 1);
    let entry = TrafficStatEntry {
        process_name: "a".into(),
        period: "p".into(),
        bytes_received: 1,
        bytes_sent: 2,
        internet_bytes_received: None,
internet_bytes_sent: None,
local_bytes_received: None,
local_bytes_sent: None,
};
    let round = serde_json::from_str::<TrafficStatEntry>(&serde_json::to_string(&entry).unwrap()).unwrap();
    assert_eq!(round, entry);
    let total = ProcessTotalEntry {
        process_name: "a".into(),
        total_bytes_received: 1,
        total_bytes_sent: 2,
        internet_bytes_received: None,
internet_bytes_sent: None,
local_bytes_received: None,
local_bytes_sent: None,
};
    let round = serde_json::from_str::<ProcessTotalEntry>(&serde_json::to_string(&total).unwrap()).unwrap();
    assert_eq!(round, total);
}
