use chrono::{DateTime, Duration, TimeZone, Utc};
use onl_core::models::{
    ConnectionEventRecord, ConnectionFlowRecord, ConnectionHistoryQuery, HostHistoryQuery,
};
use onl_service::api::{RestApiOptions, RestApiRequest, RestApiRouter};
use onl_service::backend::{InMemoryBackend, ServiceBackend};
use onl_service::storage::TrafficStatsDb;
use parking_lot::Mutex;
use std::sync::Arc;
use uuid::Uuid;

struct TempDir(std::path::PathBuf);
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

fn now() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 28, 12, 0, 0).unwrap()
}

fn event(seconds_ago: i64, process: &str, action: &str, endpoint: &str, host: Option<&str>) -> ConnectionEventRecord {
    ConnectionEventRecord {
        timestamp: now() - Duration::seconds(seconds_ago),
        process_id: 7,
        process_name: process.into(),
        action: action.into(),
        protocol: "Tcp".into(),
        local_endpoint: "192.168.1.20:50000".into(),
        remote_endpoint: endpoint.into(),
        remote_domain: host.map(str::to_string),
        rule_name: Some("rule".into()),
    }
}

fn flow(host: Option<&str>, remote: &str, port: u16, process: &str, received: i64, sent: i64, started_secs_ago: i64, seen_secs_ago: i64) -> ConnectionFlowRecord {
    ConnectionFlowRecord {
        protocol: "TCP".into(),
        local_address: "192.168.1.20".into(),
        local_port: port,
        remote_address: remote.into(),
        remote_port: 443,
        established_at: now() - Duration::seconds(started_secs_ago),
        last_seen_at: now() - Duration::seconds(seen_secs_ago),
        process_id: 7,
        process_name: process.into(),
        process_path: Some(r"C:\Program Files\App\app.exe".into()),
        host: host.map(str::to_string),
        bytes_received: received,
        bytes_sent: sent,
    }
}

#[test]
fn connection_events_are_stored_filtered_and_pruned_after_a_week() {
    let tmp = TempDir::new("conn_events");
    let clock = Arc::new(Mutex::new(now()));
    let clock_for_db = clock.clone();
    let db = TrafficStatsDb::with_clock(tmp.0.join("traffic.db"), Box::new(move || *clock_for_db.lock())).unwrap();
    let events = vec![
        event(60, "steam", "Established", "203.0.113.10:443", Some("cdn.steamstatic.com")),
        event(3_600, "telemetry", "Blocked", "198.51.100.5:443", None),
        event(8 * 86_400, "oldapp", "Established", "203.0.113.10:80", Some("old.example")),
    ];
    assert_eq!(db.record_connection_events(&events).unwrap(), 3);
    assert_eq!(db.record_connection_events(&[]).unwrap(), 0);

    let newest = db.get_connection_history(&ConnectionHistoryQuery::default()).unwrap();
    assert_eq!(newest.len(), 2, "the 8-day-old event is outside the 7-day default");
    assert_eq!(newest[0].process_name, "steam");
    assert_eq!(newest[0].remote_domain.as_deref(), Some("cdn.steamstatic.com"));
    assert!(newest[0].sequence > 0 && newest[1].sequence > 0);

    let all = db
        .get_connection_history(&ConnectionHistoryQuery { days: 30, ..Default::default() })
        .unwrap();
    assert_eq!(all.len(), 3);

    let by_process = db
        .get_connection_history(&ConnectionHistoryQuery {
            process: Some("  STEAM ".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(by_process.len(), 1);
    assert_eq!(by_process[0].process_name, "steam");

    let by_action = db
        .get_connection_history(&ConnectionHistoryQuery {
            action: Some("blocked".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(by_action.len(), 1);
    assert_eq!(by_action[0].process_name, "telemetry");

    let by_host = db
        .get_connection_history(&ConnectionHistoryQuery {
            host: Some("steamstatic".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(by_host.len(), 1);
    let by_endpoint = db
        .get_connection_history(&ConnectionHistoryQuery {
            host: Some("198.51.100".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(by_endpoint.len(), 1);

    let limited = db
        .get_connection_history(&ConnectionHistoryQuery {
            days: 30,
            limit: 1,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(limited.len(), 1);
    assert_eq!(limited[0].process_name, "steam");

    db.purge_with_retention(30, 90).unwrap();
    let left = db
        .get_connection_history(&ConnectionHistoryQuery { days: 3650, ..Default::default() })
        .unwrap();
    assert_eq!(left.len(), 2, "events older than a week are deleted by the purge");
}

#[test]
fn flows_upsert_into_host_history_with_app_breakdown_and_purge() {
    let tmp = TempDir::new("host_history");
    let clock = Arc::new(Mutex::new(now()));
    let clock_for_db = clock.clone();
    let db = TrafficStatsDb::with_clock(tmp.0.join("traffic.db"), Box::new(move || *clock_for_db.lock())).unwrap();

    let first = flow(Some("cdn.steamstatic.com"), "203.0.113.10", 50000, "steam", 100, 20, 3_600, 30);
    db.upsert_connection_flows(&[first.clone()]).unwrap();
    // The same flow again updates its byte counters instead of adding a second row.
    let mut updated = first.clone();
    updated.bytes_received = 300;
    updated.bytes_sent = 60;
    updated.last_seen_at = now();
    db.upsert_connection_flows(&[updated]).unwrap();

    let flows = vec![
        flow(Some("cdn.steamstatic.com"), "203.0.113.11", 50001, "steam", 60, 10, 600, 10),
        flow(Some("example.com"), "203.0.113.20", 50002, "firefox", 50, 5, 300, 5),
        flow(Some("example.com"), "203.0.113.20", 50003, "curl", 10, 1, 250, 5),
        // No domain observed: grouped by its IP address instead.
        flow(None, "198.51.100.7", 50004, "updater", 5, 2, 200, 5),
        // Older than the 30-day flow retention.
        flow(Some("old.example"), "198.51.100.8", 50005, "oldapp", 999, 999, 40 * 86_400, 40 * 86_400),
    ];
    db.upsert_connection_flows(&flows).unwrap();

    let hosts = db.get_host_history(30, 50).unwrap();
    assert_eq!(hosts.len(), 3);
    let all_hosts = db.get_host_history(3650, 50).unwrap();
    assert_eq!(all_hosts.len(), 4, "the old flow is in the database until the purge");
    assert_eq!(hosts[0].host, "cdn.steamstatic.com");
    assert_eq!(hosts[0].bytes_received, 360);
    assert_eq!(hosts[0].bytes_sent, 70);
    assert_eq!(hosts[0].connections, 2);
    assert_eq!(hosts[0].apps.len(), 1);
    assert_eq!(hosts[0].apps[0].process_name, "steam");
    assert_eq!(hosts[0].apps[0].bytes_received, 360);
    assert!(hosts.iter().any(|host| host.host == "198.51.100.7"));

    let example = hosts.iter().find(|host| host.host == "example.com").unwrap();
    assert_eq!(example.bytes_received, 60);
    assert_eq!(example.apps.len(), 2);
    assert_eq!(example.apps[0].process_name, "firefox");

    let two = db.get_host_history(30, 2).unwrap();
    assert_eq!(two.len(), 2);
    assert_eq!(two[0].host, "cdn.steamstatic.com");

    db.purge_with_retention(30, 90).unwrap();
    let after = db.get_host_history(3650, 50).unwrap();
    assert!(after.iter().all(|host| host.host != "old.example"), "flows older than the hourly retention are purged");
    assert_eq!(after.len(), 3);
}

#[test]
fn latency_samples_aggregate_into_minutes_and_speed_tests_round_trip() {
    let tmp = TempDir::new("quality_db");
    let clock = Arc::new(Mutex::new(now()));
    let clock_for_db = clock.clone();
    let db = TrafficStatsDb::with_clock(tmp.0.join("traffic.db"), Box::new(move || *clock_for_db.lock())).unwrap();

    let first = Utc.with_ymd_and_hms(2026, 12, 28, 12, 0, 5).unwrap();
    db.record_latency_sample(first, Some(10), None).unwrap();
    db.record_latency_sample(first + Duration::seconds(15), Some(20), Some(10)).unwrap();
    db.record_latency_sample(first + Duration::seconds(30), None, None).unwrap();
    let next_minute = first + Duration::minutes(1);
    db.record_latency_sample(next_minute, Some(30), Some(10)).unwrap();

    let buckets = db.get_latency_buckets(24).unwrap();
    assert_eq!(buckets.len(), 2);
    assert_eq!(buckets[0].minute_utc, "2026-12-28T12:00");
    assert_eq!(buckets[0].samples, 3);
    assert_eq!(buckets[0].lost, 1);
    assert_eq!(buckets[0].min_ms, Some(10));
    assert_eq!(buckets[0].max_ms, Some(20));
    assert!((buckets[0].avg_ms.unwrap() - 15.0).abs() < 0.001);
    assert!((buckets[0].jitter_ms.unwrap() - 10.0).abs() < 0.001);
    assert_eq!(buckets[1].avg_ms, Some(30.0));

    let result = onl_core::models::SpeedTestResult {
        started_at: first,
        finished_at: first + Duration::seconds(30),
        download_bytes_per_second: 12_000_000,
        upload_bytes_per_second: 3_000_000,
        ping_ms: Some(12),
        jitter_ms: Some(2),
        server: "https://speed.cloudflare.com".into(),
        error: None,
    };
    db.record_speed_test(&result).unwrap();
    db.record_speed_test(&onl_core::models::SpeedTestResult {
        finished_at: first + Duration::minutes(2),
        error: Some("Download failed: offline".into()),
        ..result.clone()
    })
    .unwrap();
    let recent = db.get_speed_tests(10).unwrap();
    assert_eq!(recent.len(), 2);
    assert!(recent[0].error.is_some());
    assert_eq!(recent[1].download_bytes_per_second, 12_000_000);
    assert_eq!(db.get_speed_tests(1).unwrap().len(), 1);

    // 40 days later the hourly retention purge removes the latency buckets and old flows.
    *clock.lock() = now() + Duration::days(91);
    db.purge_with_retention(30, 90).unwrap();
    assert!(db.get_latency_buckets(24 * 365).unwrap().is_empty());
    assert!(db.get_speed_tests(10).unwrap().is_empty());
}

#[test]
fn url_log_rows_round_trip_filter_clear_and_purge() {
    let tmp = TempDir::new("url_log_db");
    let clock = Arc::new(Mutex::new(now()));
    let clock_for_db = clock.clone();
    let db = TrafficStatsDb::with_clock(tmp.0.join("traffic.db"), Box::new(move || *clock_for_db.lock())).unwrap();
    let base = now();
    let entries = vec![
        onl_core::models::UrlLogEntry {
            timestamp: base - Duration::seconds(10),
            direction: "Inbound".into(),
            process_id: 9,
            process_name: "nginx".into(),
            protocol: "TCP".into(),
            local_endpoint: "192.168.1.20:8080".into(),
            remote_endpoint: "192.168.1.5:44444".into(),
            host: "home.local".into(),
            url: "http://home.local:8080/status".into(),
            source: "http".into(),
            ..Default::default()
        },
        onl_core::models::UrlLogEntry {
            timestamp: base - Duration::seconds(5),
            direction: "Outbound".into(),
            process_id: 7,
            process_name: "browser".into(),
            protocol: "TCP".into(),
            local_endpoint: "192.168.1.20:50000".into(),
            remote_endpoint: "93.184.216.34:443".into(),
            host: "example.com".into(),
            url: "https://example.com/".into(),
            source: "tls".into(),
            ..Default::default()
        },
    ];
    assert_eq!(db.record_url_events(&entries).unwrap(), 2);
    let all = db.get_url_events(&onl_core::models::UrlLogQuery::default()).unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].url, "https://example.com/");
    assert_eq!(all[1].direction, "Inbound");
    assert!(all[0].sequence > all[1].sequence);

    let out = db
        .get_url_events(&onl_core::models::UrlLogQuery {
            direction: Some("out".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].host, "example.com");
    let searched = db
        .get_url_events(&onl_core::models::UrlLogQuery {
            search: Some("status".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(searched.len(), 1);
    assert_eq!(searched[0].process_name, "nginx");
    let limited = db
        .get_url_events(&onl_core::models::UrlLogQuery {
            limit: 1,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(limited.len(), 1);
    assert_eq!(limited[0].host, "example.com");

    db.clear_url_events().unwrap();
    assert!(db.get_url_events(&onl_core::models::UrlLogQuery::default()).unwrap().is_empty());
    db.record_url_events(&entries).unwrap();
    *clock.lock() = now() + Duration::days(8);
    db.purge_with_retention(30, 90).unwrap();
    assert!(db.get_url_events(&onl_core::models::UrlLogQuery::default()).unwrap().is_empty());
}

#[test]
fn connection_history_and_host_routes_and_pipe_commands_respond() {
    let backend = Arc::new(InMemoryBackend::new());
    assert_eq!(backend.execute_command("CONNECTION_HISTORY", "", false).unwrap(), "[]");
    assert_eq!(backend.execute_command("HOSTS", r#"{"days":30}"#, false).unwrap(), "[]");
    assert!(backend.execute_command("CONNECTION_HISTORY", "not-json", false).is_err());
    assert!(backend.execute_command("HOSTS", "not-json", false).is_err());

    let options = RestApiOptions::create(None, None, false, false);
    let router = RestApiRouter::new(backend.clone(), options);
    let req = RestApiRequest::new(
        "GET",
        "/api/v1/connections/history",
        "days=3&limit=10&process=steam&host=example.com&action=Blocked",
        "",
        true,
        None,
    );
    let reply = router.handle(req);
    assert_eq!(reply.status_code, 200, "{}", reply.body);
    assert_eq!(reply.body, "[]");

    let req = RestApiRequest::new("GET", "/api/v1/hosts", "days=3650&limit=99999", "", true, None);
    let reply = router.handle(req);
    assert_eq!(reply.status_code, 200, "{}", reply.body);
    assert_eq!(reply.body, "[]");

    let req = RestApiRequest::new("GET", "/api/v1/alerts/new-apps", "", "", true, None);
    let reply = router.handle(req);
    assert_eq!(reply.status_code, 200, "{}", reply.body);
    assert!(reply.body.contains("\"enabled\":true"), "{}", reply.body);

    let req = RestApiRequest::new("GET", "/api/v1/url-log", "", "", true, None);
    let reply = router.handle(req);
    assert_eq!(reply.status_code, 200, "{}", reply.body);
    assert!(reply.body.contains("\"enabled\":false"), "{}", reply.body);
    assert!(reply.body.contains("\"entries\":[]"), "{}", reply.body);
    assert_eq!(backend.execute_command("URL_LOG", "", false).unwrap(), reply.body);
    let toggled = backend
        .execute_command("SET_URL_LOGGING", r#"{"urlLogging":true}"#, true)
        .unwrap();
    assert_eq!(toggled, r#"{"urlLogging":true}"#);
    assert!(backend
        .execute_command("SET_URL_LOGGING", r#"{"urlLogging":true}"#, false)
        .is_err());
    assert!(backend.execute_command("SET_URL_LOGGING", "{}", true).is_err());
    assert_eq!(
        backend.execute_command("CLEAR_URL_LOG", "", true).unwrap(),
        r#"{"cleared":true}"#
    );

    let req = RestApiRequest::new("GET", "/api/v1/ip-names", "", "", true, None);
    let reply = router.handle(req);
    assert_eq!(reply.status_code, 200, "{}", reply.body);
    assert_eq!(reply.body, r#"{"names":[]}"#);
    assert_eq!(backend.execute_command("IP_NAMES", "", false).unwrap(), r#"{"names":[]}"#);
    let saved = backend
        .execute_command("SET_IP_NAME", r#"{"ip":"192.168.1.10","name":"Home server"}"#, true)
        .unwrap();
    assert!(saved.contains("\"ip\":\"192.168.1.10\""), "{saved}");
    assert!(saved.contains("\"name\":\"Home server\""), "{saved}");
    let invalid = backend.execute_command("SET_IP_NAME", r#"{"ip":"router.local","name":"Router"}"#, true);
    assert!(invalid.is_err());
    let removed = backend
        .execute_command("SET_IP_NAME", r#"{"ip":"192.168.1.10","name":""}"#, true)
        .unwrap();
    assert_eq!(removed, r#"{"names":[]}"#);
    let blocked = backend.execute_command("SET_IP_NAME", r#"{"ip":"192.168.1.10","name":"Home"}"#, false);
    assert!(blocked.is_err());

    let query = HostHistoryQuery { days: 0, limit: 9999 }.normalized();
    assert_eq!((query.days, query.limit), (1, 1000));
}
