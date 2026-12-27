use chrono::Utc;
use onl_core::models::{
    AskPrompt, AskStatus, BandwidthAlertEvent, BandwidthAlertRule, BandwidthRule,
    GeoIpInfo, GeoIpStatus, OpenConnection, ProcessTrafficInfo, ProcessVerificationInfo,
    ProcessVerificationStatus, RuleAction, TrafficSnapshot, WholePcLimit,
};
use onl_core::models::TrafficUsageDelta;
use onl_service::api::{RestApiOptions, RestApiRequest, RestApiRouter};
use onl_service::backend::{InMemoryBackend, ServiceBackend};
use onl_service::geo::IGeoIpResolver;
use onl_service::security::IProcessVerifier;
use onl_service::storage::TrafficStatsDb;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use uuid::Uuid;

fn req(method: &str, path: &str, query: &str, body: &str, key: Option<&str>) -> RestApiRequest {
    RestApiRequest::new(method, path, query, body, true, key.map(str::to_string))
}

fn router_with(api_key: Option<&str>) -> (Arc<InMemoryBackend>, RestApiRouter) {
    let backend = Arc::new(InMemoryBackend::new());
    let options = RestApiOptions::create(None, api_key, false, false);
    (backend.clone(), RestApiRouter::new(backend, options))
}

fn body_json(response: &onl_service::api::RestApiResponse) -> serde_json::Value {
    serde_json::from_str(&response.body).unwrap()
}

struct StubVerifier {
    last_path: Mutex<Option<String>>,
    calls: AtomicUsize,
}

impl StubVerifier {
    fn new() -> Self {
        Self {
            last_path: Mutex::new(None),
            calls: AtomicUsize::new(0),
        }
    }
}

impl IProcessVerifier for StubVerifier {
    fn verify_file(&self, process_path: &str) -> ProcessVerificationInfo {
        self.calls.fetch_add(1, Ordering::SeqCst);
        *self.last_path.lock().unwrap() = Some(process_path.to_string());
        ProcessVerificationInfo {
            process_path: Some(process_path.to_string()),
            sha256: Some("abc".into()),
            status: ProcessVerificationStatus::Clean,
            harmless: 1,
            checked_at: Utc::now(),
            ..Default::default()
        }
    }

    fn get_cached_results(&self) -> Vec<ProcessVerificationInfo> {
        vec![ProcessVerificationInfo {
            process_path: Some("cached.exe".into()),
            ..Default::default()
        }]
    }
}

struct StubGeoIp {
    last_ip: Mutex<Option<String>>,
}

impl StubGeoIp {
    fn new() -> Self {
        Self {
            last_ip: Mutex::new(None),
        }
    }
}

impl IGeoIpResolver for StubGeoIp {
    fn resolve(&self, ip_address: IpAddr) -> GeoIpInfo {
        *self.last_ip.lock().unwrap() = Some(ip_address.to_string());
        GeoIpInfo {
            ip_address: Some(ip_address.to_string()),
            status: GeoIpStatus::Located,
            country_name: Some("United States".into()),
            country_code: Some("US".into()),
            city_name: Some("Mountain View".into()),
            checked_at: Utc::now(),
            ..Default::default()
        }
    }

    fn get_cached(&self, _ip_address: IpAddr) -> Option<GeoIpInfo> {
        None
    }

    fn get_cached_results(&self) -> Vec<GeoIpInfo> {
        vec![GeoIpInfo {
            ip_address: Some("1.1.1.1".into()),
            ..Default::default()
        }]
    }
}

#[test]
fn local_read_allows_status_without_api_key() {
    let (_, router) = router_with(None);
    let response = router.handle(req("GET", "/api/v1/status", "", "", None));
    assert_eq!(response.status_code, 200);
    assert!(response.body.contains("\"running\":true"), "{}", response.body);
    assert_eq!(response.content_type, "application/json; charset=utf-8");
}

#[test]
fn health_needs_no_key_locally_and_normalizes_paths() {
    let (_, router) = router_with(None);
    let response = router.handle(req("GET", "/health", "", "", None));
    assert_eq!(response.status_code, 200);
    assert_eq!(body_json(&response)["ok"], true);

    let response = router.handle(req("GET", "/API/V1/STATUS/", "", "", None));
    assert_eq!(response.status_code, 200);
    let response = router.handle(req("GET", "/health/", "", "", None));
    assert_eq!(response.status_code, 200);
    let response = router.handle(req("GET", "/nope", "", "", None));
    assert_eq!(response.status_code, 404);
    assert!(response.body.contains("not found"));
    let response = router.handle(req("GET", "/api/v1/nope", "", "", None));
    assert_eq!(response.status_code, 404);
}

#[test]
fn pause_and_resume_pass_stay_choice_and_require_key_even_locally() {
    let (backend, router) = router_with(Some("secret"));
    let pause = router.handle(req("POST", "/api/v1/engine/pause", "stay=true", "", None));
    assert_eq!(pause.status_code, 401);
    assert!(backend.diagnostics().running);

    let pause = router.handle(req("POST", "/api/v1/engine/pause", "stay=true", "", Some("secret")));
    assert_eq!(pause.status_code, 200);
    let value = body_json(&pause);
    assert_eq!(value["paused"], true);
    assert_eq!(value["stayPaused"], true);
    assert_eq!(value["running"], false);

    let resume = router.handle(req("POST", "/api/v1/engine/resume", "", "", Some("secret")));
    assert_eq!(resume.status_code, 200);
    let value = body_json(&resume);
    assert_eq!(value["running"], true);
    assert_eq!(value["paused"], false);

    let pause = router.handle(req("POST", "/api/v1/engine/pause", "", "", Some("secret")));
    assert_eq!(body_json(&pause)["stayPaused"], false);
}

#[test]
fn pause_and_resume_before_engine_is_up_answer_503() {
    let backend = Arc::new(InMemoryBackend::new().with_engine_control(false));
    let router = RestApiRouter::new(backend, RestApiOptions::create(None, Some("secret"), false, false));
    for path in ["/api/v1/engine/pause", "/api/v1/engine/resume"] {
        let response = router.handle(req("POST", path, "", "", Some("secret")));
        assert_eq!(response.status_code, 503);
        assert!(response.body.contains("engine control unavailable"), "{}", response.body);
    }
}

#[test]
fn remote_requests_always_need_configured_key() {
    let (_, router) = router_with(None);
    let remote = |key: Option<&str>| {
        RestApiRequest::new("GET", "/api/v1/status", "", "", false, key.map(str::to_string))
    };
    let response = router.handle(remote(None));
    assert_eq!(response.status_code, 403);
    assert!(response.body.contains("api key not configured"));

    let (_, router) = router_with(Some("secret"));
    let response = router.handle(remote(None));
    assert_eq!(response.status_code, 401);
    assert!(response.body.contains("api key required"));
    let response = router.handle(remote(Some("wrong")));
    assert_eq!(response.status_code, 401);

    // The key is trimmed before comparison (a trailing newline from a file is fine).
    let response = router.handle(remote(Some("  secret  ")));
    assert_eq!(response.status_code, 200);
    assert_eq!(router.handle(RestApiRequest::new("GET", "/health", "", "", false, None)).status_code, 401);
    assert_eq!(router.handle(RestApiRequest::new("GET", "/health", "", "", false, Some("secret".into()))).status_code, 200);
}

#[test]
fn local_mutations_require_api_key() {
    let (backend, router) = router_with(None);
    let body = r#"{"processName":"chrome"}"#;
    let response = router.handle(req("POST", "/api/v1/rules", "", body, None));
    assert_eq!(response.status_code, 403);
    assert!(backend.rules().is_empty());

    let (backend, router) = router_with(Some("secret"));
    let response = router.handle(req("POST", "/api/v1/rules", "", body, None));
    assert_eq!(response.status_code, 401);
    let response = router.handle(req("POST", "/api/v1/rules", "", body, Some("nope")));
    assert_eq!(response.status_code, 401);
    assert!(backend.rules().is_empty());
}

#[test]
fn add_rule_returns_201_and_stores_it() {
    let (backend, router) = router_with(Some("secret"));
    let response = router.handle(req(
        "POST",
        "/api/v1/rules",
        "",
        r#"{"processName":"steam.exe","downloadBytesPerSecond":100000}"#,
        Some("secret"),
    ));
    assert_eq!(response.status_code, 201, "{}", response.body);
    let value = body_json(&response);
    assert_eq!(value["ok"], true);
    let id = Uuid::parse_str(value["id"].as_str().unwrap()).unwrap();
    let rules = backend.rules();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].id, id);
    assert_eq!(rules[0].process_name.as_deref(), Some("steam"));
    assert_eq!(rules[0].download_bytes_per_second, 100000);

    let list = router.handle(req("GET", "/api/v1/rules", "", "", None));
    assert_eq!(list.status_code, 200);
    assert_eq!(body_json(&list).as_array().unwrap().len(), 1);
    assert!(list.body.contains("\"processName\":\"steam\""));
}

#[test]
fn rule_body_errors_are_400_and_store_nothing() {
    let (backend, router) = router_with(Some("secret"));
    for body in [
        r#"{"downloadBytesPerSecond":1024}"#,
        r#"{"processPath":""}"#,
        r#"{"processName":"   "}"#,
    ] {
        let response = router.handle(req("POST", "/api/v1/rules", "", body, Some("secret")));
        assert_eq!(response.status_code, 400, "{body}: {}", response.body);
        assert!(response.body.contains("ProcessName or ProcessPath"), "{}", response.body);
    }
    let response = router.handle(req("POST", "/api/v1/rules", "", "null", Some("secret")));
    assert_eq!(response.status_code, 400);
    assert!(response.body.contains("invalid rule"));
    let response = router.handle(req("POST", "/api/v1/rules", "", "{bad", Some("secret")));
    assert_eq!(response.status_code, 400);
    assert!(response.body.contains("invalid JSON"));
    let response = router.handle(req("POST", "/api/v1/rules", "", r#"[]"#, Some("secret")));
    assert_eq!(response.status_code, 400);
    assert!(body_json(&response)["error"].as_str().unwrap().starts_with("invalid JSON"), "{}", response.body);
    assert!(backend.rules().is_empty());
}

#[test]
fn rule_actions_accept_names_and_unknown_names_list_choices() {
    let (backend, router) = router_with(Some("secret"));
    for (name, expected) in [("Limit", RuleAction::Limit), ("block", RuleAction::Block), ("ALLOW", RuleAction::Allow)] {
        let body = format!(
            r#"{{"processName":"curl","downloadBytesPerSecond":262144,"action":"{name}","name":"curl limit"}}"#
        );
        let response = router.handle(req("POST", "/api/v1/rules", "", &body, Some("secret")));
        assert_eq!(response.status_code, 201, "{name}: {}", response.body);
        let id = Uuid::parse_str(body_json(&response)["id"].as_str().unwrap()).unwrap();
        assert_eq!(backend.rule(id).unwrap().action, expected);
    }
    let response = router.handle(req(
        "POST",
        "/api/v1/rules",
        "",
        r#"{"processName":"curl","action":"Throttle"}"#,
        Some("secret"),
    ));
    assert_eq!(response.status_code, 400);
    assert!(response.body.contains("Limit, Block, Allow"), "{}", response.body);
    assert_eq!(backend.rules().len(), 3);

    // Responses keep actions as numbers.
    let list = router.handle(req("GET", "/api/v1/rules", "", "", None));
    assert!(list.body.contains("\"action\":1"), "{}", list.body);
}

#[test]
fn put_rule_uses_path_id_rejects_dropped_program_and_keeps_deleted_rules_deleted() {
    let (backend, router) = router_with(Some("secret"));
    let id = Uuid::new_v4();
    backend
        .add_rule(BandwidthRule {
            id,
            process_name: Some("chrome".into()),
            ..Default::default()
        })
        .unwrap();
    let body = BandwidthRule {
        id: Uuid::new_v4(),
        process_name: Some("firefox".into()),
        upload_bytes_per_second: 50_000,
        ..Default::default()
    };
    let response = router.handle(req(
        "PUT",
        &format!("/api/v1/rules/{id}"),
        "",
        &serde_json::to_string(&body).unwrap(),
        Some("secret"),
    ));
    assert_eq!(response.status_code, 200, "{}", response.body);
    let rule = backend.rule(id).unwrap();
    assert_eq!(rule.id, id);
    assert_eq!(rule.process_name.as_deref(), Some("firefox"));
    assert_eq!(rule.upload_bytes_per_second, 50_000);

    let response = router.handle(req(
        "PUT",
        &format!("/api/v1/rules/{id}"),
        "",
        r#"{"processPath":""}"#,
        Some("secret"),
    ));
    assert_eq!(response.status_code, 400);
    assert_eq!(backend.rule(id).unwrap().process_name.as_deref(), Some("firefox"));

    // Delete then PUT says 404 and doesn't bring it back.
    let delete = router.handle(req("DELETE", &format!("/api/v1/rules/{id}"), "", "", Some("secret")));
    assert_eq!(delete.status_code, 200);
    assert!(backend.rule(id).is_none());
    let put = router.handle(req(
        "PUT",
        &format!("/api/v1/rules/{id}"),
        "",
        r#"{"processName":"chrome","enabled":false}"#,
        Some("secret"),
    ));
    assert_eq!(put.status_code, 404);
    assert!(put.body.contains("rule not found"), "{}", put.body);
    assert!(backend.rule(id).is_none());

    let get = router.handle(req("GET", &format!("/api/v1/rules/{id}"), "", "", None));
    assert_eq!(get.status_code, 404);
    assert!(get.body.contains("rule not found"));

    let bad = router.handle(req("GET", "/api/v1/rules/not-a-guid", "", "", None));
    assert_eq!(bad.status_code, 400);
    assert!(bad.body.contains("invalid rule id"));

    let method = router.handle(req("PATCH", &format!("/api/v1/rules/{id}"), "", "", Some("secret")));
    assert_eq!(method.status_code, 405);
    assert!(method.body.contains("method not allowed"));
}

#[test]
fn import_rules_replace_and_merge() {
    let (backend, router) = router_with(Some("secret"));
    let first = BandwidthRule {
        process_name: Some("a".into()),
        ..Default::default()
    };
    let added = backend.add_rule(first).unwrap();
    let second_id = Uuid::new_v4();
    let import = format!(
        r#"[{{"id":"{second_id}","processName":"b"}}]"#
    );
    let response = router.handle(req("POST", "/api/v1/rules/import", "", &import, Some("secret")));
    assert_eq!(response.status_code, 200, "{}", response.body);
    let value = body_json(&response);
    assert_eq!(value["ok"], true);
    assert_eq!(value["replace"], false);
    assert_eq!(backend.rules().len(), 2);
    assert!(backend.rule(added.id).is_some());

    let response = router.handle(req(
        "POST",
        "/api/v1/rules/import?replace=true",
        "?replace=TRUE",
        &import,
        Some("secret"),
    ));
    assert_eq!(response.status_code, 200);
    assert_eq!(body_json(&response)["replace"], true);
    assert_eq!(backend.rules().len(), 1);
    assert!(backend.rule(second_id).is_some());

    let response = router.handle(req(
        "POST",
        "/api/v1/rules/import",
        "",
        r#"[{"processName":"a"},null]"#,
        Some("secret"),
    ));
    assert_eq!(response.status_code, 400);
    assert!(response.body.contains("empty"), "{}", response.body);
    let response = router.handle(req("POST", "/api/v1/rules/import", "", r#"[{"action":1}]"#, Some("secret")));
    assert_eq!(response.status_code, 400);
    assert!(response.body.contains("ProcessName or ProcessPath"));
    let response = router.handle(req("POST", "/api/v1/rules/import", "", "not json", Some("secret")));
    assert_eq!(response.status_code, 400);
    assert!(response.body.contains("invalid JSON"));
    assert_eq!(backend.rules().len(), 1);
}

#[test]
fn changes_while_refused_answer_503_and_change_nothing() {
    let backend = Arc::new(InMemoryBackend::new());
    backend.set_changes_refused(Some("not running as administrator"));
    let router = RestApiRouter::new(backend.clone(), RestApiOptions::create(None, Some("secret"), false, false));
    let rule = backend
        .add_rule(BandwidthRule {
            process_name: Some("chrome".into()),
            ..Default::default()
        })
        .unwrap();
    let alert = BandwidthAlertRule {
        name: "Big".into(),
        threshold_bytes_per_second: 2048,
        ..Default::default()
    };
    backend.add_alert_rule(alert.clone()).unwrap();
    let before_rules = backend.export_rules().unwrap();
    let before_alerts = serde_json::to_string(&backend.alert_rules()).unwrap();

    let cases = [
        ("POST", "/api/v1/rules".to_string(), String::new(), r#"{"processName":"steam"}"#.to_string()),
        ("PUT", format!("/api/v1/rules/{}", rule.id), String::new(), r#"{"processName":"steam"}"#.to_string()),
        ("DELETE", format!("/api/v1/rules/{}", rule.id), String::new(), String::new()),
        ("POST", "/api/v1/rules/import".to_string(), String::new(), r#"[{"processName":"steam"}]"#.to_string()),
        ("POST", "/api/v1/rules/import".to_string(), "?replace=true".to_string(), r#"[{"processName":"steam"}]"#.to_string()),
        ("POST", "/API/V1/ALERTS/RULES".to_string(), String::new(), r#"{"processName":"steam","thresholdBytesPerSecond":1024}"#.to_string()),
        ("PUT", format!("/api/v1/alerts/rules/{}", alert.id), String::new(), r#"{"processName":"steam","thresholdBytesPerSecond":1024}"#.to_string()),
        ("DELETE", format!("/api/v1/alerts/rules/{}", alert.id), String::new(), String::new()),
        ("PUT", "/api/v1/pc-limit".to_string(), String::new(), r#"{"downloadBytesPerSecond":1024}"#.to_string()),
        ("PATCH", "/api/v1/pc-limit".to_string(), String::new(), r#"{"downloadBytesPerSecond":1024}"#.to_string()),
        ("DELETE", "/api/v1/pc-limit".to_string(), String::new(), String::new()),
    ];
    for (method, path, query, body) in cases {
        let response = router.handle(req(method, &path, &query, &body, Some("secret")));
        assert_eq!(response.status_code, 503, "{method} {path}: {}", response.body);
        assert!(response.body.contains("not running as administrator"));
    }
    assert_eq!(backend.export_rules().unwrap(), before_rules);
    assert_eq!(serde_json::to_string(&backend.alert_rules()).unwrap(), before_alerts);
    assert_eq!(backend.pc_limit(), WholePcLimit::OFF);

    // Reads still work.
    for path in ["/api/v1/rules", "/api/v1/alerts/rules", "/api/v1/pc-limit", "/api/v1/status"] {
        let response = router.handle(req("GET", path, "", "", None));
        assert_eq!(response.status_code, 200, "{path}");
    }
}

#[test]
fn groups_list_and_filter_by_name() {
    let (backend, router) = router_with(None);
    backend
        .add_rule(BandwidthRule {
            process_name: Some("steam".into()),
            group_name: Some("Big Group".into()),
            ..Default::default()
        })
        .unwrap();
    backend
        .add_rule(BandwidthRule {
            process_name: Some("chrome".into()),
            group_name: Some("Browsers".into()),
            ..Default::default()
        })
        .unwrap();
    let response = router.handle(req("GET", "/api/v1/groups", "", "", None));
    assert_eq!(response.status_code, 200);
    let groups = body_json(&response);
    assert_eq!(groups, serde_json::json!(["Big Group", "Browsers"]));

    let response = router.handle(req("GET", "/api/v1/groups/Big%20Group", "", "", None));
    assert_eq!(response.status_code, 200);
    let rules = body_json(&response);
    assert_eq!(rules.as_array().unwrap().len(), 1);
    assert_eq!(rules[0]["processName"], "steam");

    let response = router.handle(req("GET", "/api/v1/groups/Missing", "", "", None));
    assert_eq!(response.status_code, 200);
    assert_eq!(body_json(&response), serde_json::json!([]));
}

#[test]
fn alert_rules_crud_events_and_errors() {
    let (backend, router) = router_with(Some("secret"));
    let add_body = r#"{"name":"Big download","processName":"steam","thresholdBytesPerSecond":2048,"direction":"Download"}"#;
    let response = router.handle(req("POST", "/api/v1/alerts/rules", "", add_body, Some("secret")));
    assert_eq!(response.status_code, 201, "{}", response.body);
    let id = Uuid::parse_str(body_json(&response)["id"].as_str().unwrap()).unwrap();
    assert_eq!(backend.alert_rule(id).unwrap().name, "Big download");

    let get = router.handle(req("GET", &format!("/api/v1/alerts/rules/{id}"), "", "", None));
    assert_eq!(get.status_code, 200);
    assert_eq!(body_json(&get)["name"], "Big download");

    let put = router.handle(req(
        "PUT",
        &format!("/api/v1/alerts/rules/{id}"),
        "",
        r#"{"name":"Renamed","thresholdBytesPerSecond":4096}"#,
        Some("secret"),
    ));
    assert_eq!(put.status_code, 200, "{}", put.body);
    assert_eq!(backend.alert_rule(id).unwrap().name, "Renamed");
    assert_eq!(backend.alert_rule(id).unwrap().id, id);

    let bad = router.handle(req("POST", "/api/v1/alerts/rules", "", "null", Some("secret")));
    assert_eq!(bad.status_code, 400);
    assert!(bad.body.contains("invalid alert rule"));
    let bad = router.handle(req("POST", "/api/v1/alerts/rules", "", "{bad", Some("secret")));
    assert_eq!(bad.status_code, 400);
    assert!(bad.body.contains("invalid JSON"));
    let bad = router.handle(req("GET", "/api/v1/alerts/rules/bad", "", "", None));
    assert_eq!(bad.status_code, 400);
    assert!(bad.body.contains("invalid alert rule id"));
    let missing = router.handle(req("GET", &format!("/api/v1/alerts/rules/{}", Uuid::new_v4()), "", "", None));
    assert_eq!(missing.status_code, 404);
    assert!(missing.body.contains("alert rule not found"));
    let method = router.handle(req("PATCH", &format!("/api/v1/alerts/rules/{id}"), "", "", Some("secret")));
    assert_eq!(method.status_code, 405);

    // Events honor ?limit and are clamped to 1..=500.
    let events: Vec<BandwidthAlertEvent> = (0..5)
        .map(|i| BandwidthAlertEvent {
            message: format!("event {i}"),
            ..Default::default()
        })
        .collect();
    backend.set_alert_events(events);
    let response = router.handle(req("GET", "/api/v1/alerts/events", "?limit=2", "", None));
    assert_eq!(response.status_code, 200);
    let value = body_json(&response);
    assert_eq!(value.as_array().unwrap().len(), 2);
    assert_eq!(value[1]["message"], "event 4");
    let response = router.handle(req("GET", "/api/v1/alerts/events", "?limit=0", "", None));
    assert_eq!(body_json(&response).as_array().unwrap().len(), 1);
    let response = router.handle(req("GET", "/api/v1/alerts/events", "", "", None));
    assert_eq!(body_json(&response).as_array().unwrap().len(), 5);

    let delete = router.handle(req("DELETE", &format!("/api/v1/alerts/rules/{id}"), "", "", Some("secret")));
    assert_eq!(delete.status_code, 200);
    assert!(backend.alert_rule(id).is_none());
}

#[test]
fn pc_limit_put_get_patch_delete_round_trip() {
    let (backend, router) = router_with(Some("secret"));
    let put = router.handle(req(
        "PUT",
        "/api/v1/pc-limit",
        "",
        r#"{"downloadBytesPerSecond":1048576,"uploadBytesPerSecond":262144}"#,
        Some("secret"),
    ));
    let get = router.handle(req("GET", "/api/v1/pc-limit", "", "", None));
    assert_eq!(put.status_code, 200);
    assert_eq!(get.status_code, 200);
    assert_eq!(
        backend.pc_limit(),
        WholePcLimit {
            download_bytes_per_second: 1_048_576,
            upload_bytes_per_second: 262_144,
            include_lan: false,
                follow_line: false,
}
    );
    assert_eq!(put.body, get.body);
    assert!(!get.body.contains("isOff"));

    let put = router.handle(req(
        "PUT",
        "/api/v1/pc-limit",
        "",
        r#"{"DownloadBytesPerSecond":2048,"IncludeLan":true}"#,
        Some("secret"),
    ));
    assert_eq!(put.status_code, 200);
    assert_eq!(backend.pc_limit().download_bytes_per_second, 2048);
    assert!(backend.pc_limit().include_lan);

    let patch = router.handle(req("PATCH", "/api/v1/pc-limit", "", r#"{"UploadBytesPerSecond":0}"#, Some("secret")));
    assert_eq!(patch.status_code, 200);
    assert_eq!(backend.pc_limit().download_bytes_per_second, 2048);
    assert_eq!(backend.pc_limit().upload_bytes_per_second, 0);
    assert!(patch.body.contains("\"downloadBytesPerSecond\":2048"));

    let delete = router.handle(req("DELETE", "/api/v1/pc-limit", "", "", Some("secret")));
    assert_eq!(delete.status_code, 200);
    assert_eq!(
        backend.pc_limit(),
        WholePcLimit {
            download_bytes_per_second: 0,
            upload_bytes_per_second: 0,
            include_lan: true,
                follow_line: false,
}
    );
}

#[test]
fn pc_limit_bad_bodies_are_400_and_do_not_apply() {
    let (backend, router) = router_with(Some("secret"));
    backend.set_pc_limit_value(WholePcLimit {
        download_bytes_per_second: 4096,
        upload_bytes_per_second: 0,
        include_lan: false,
        follow_line: false,
});
    for (body, why) in [
        (r#"{"uploadBytesPerSecond":-5}"#, "negative"),
        (r#"{"uploadBytesPerSecond""#, "invalid JSON"),
        ("null", "invalid whole-PC limit"),
        ("{}", "give downloadBytesPerSecond"),
        (r#"{"includeLan":true}"#, "give downloadBytesPerSecond"),
        (r#"{"DownloadBytes":1048576}"#, "DownloadBytes"),
        (r#"{"downloadBytesPerSecond":"fast"}"#, "invalid JSON"),
    ] {
        let response = router.handle(req("PUT", "/api/v1/pc-limit", "", body, Some("secret")));
        assert_eq!(response.status_code, 400, "{body}: {}", response.body);
        assert!(response.body.contains(why), "{body}: {}", response.body);
    }
    for (body, why) in [
        ("{}", "give downloadBytesPerSecond, uploadBytesPerSecond, includeLan or followLine"),
        (r#"{"downloadBytesPerSecond":null}"#, "be null. Leave it out"),
        (r#"{"downloadBytesPerSecond":-5}"#, "negative"),
        (r#"{"DownloadBytes":1048576}"#, "DownloadBytes"),
    ] {
        let response = router.handle(req("PATCH", "/api/v1/pc-limit", "", body, Some("secret")));
        assert_eq!(response.status_code, 400, "{body}: {}", response.body);
        assert!(response.body.contains(why), "{body}: {}", response.body);
    }
    assert_eq!(backend.pc_limit().download_bytes_per_second, 4096);

    // Without an engine handler, valid changes answer 503.
    let backend = Arc::new(InMemoryBackend::new().with_engine_control(false));
    let router = RestApiRouter::new(backend, RestApiOptions::create(None, Some("secret"), false, false));
    let response = router.handle(req("PUT", "/api/v1/pc-limit", "", r#"{"downloadBytesPerSecond":1024}"#, Some("secret")));
    assert_eq!(response.status_code, 503);
    assert!(response.body.contains("engine control unavailable"));
}

#[test]
fn stats_endpoints_normalize_process_names_and_format_csv() {
    let dir = std::env::temp_dir().join(format!("onl_router_stats_{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("traffic.db");
    let stats = Arc::new(TrafficStatsDb::new(&db_path).unwrap());
    let mut usage = TrafficUsageDelta::default();
    usage.processes = vec![
        onl_core::models::ProcessUsageDelta {
            process_id: 1,
            process_name: "steam".into(),
            bytes_received: 4096,
            bytes_sent: 100,
                local_bytes_received: 0,
local_bytes_sent: 0,
repeated_bytes_received: 0,
repeated_bytes_sent: 0,
},
        onl_core::models::ProcessUsageDelta {
            process_id: 2,
            process_name: "=HYPERLINK(\"http://x\")".into(),
            bytes_received: 10,
            bytes_sent: 5,
                local_bytes_received: 0,
local_bytes_sent: 0,
repeated_bytes_received: 0,
repeated_bytes_sent: 0,
},
        onl_core::models::ProcessUsageDelta {
            process_id: 3,
            process_name: "app, \"beta\"".into(),
            bytes_received: 7,
            bytes_sent: 3,
                local_bytes_received: 0,
local_bytes_sent: 0,
repeated_bytes_received: 0,
repeated_bytes_sent: 0,
},
    ];
    stats.record_usage(&usage).unwrap();

    let backend = Arc::new(InMemoryBackend::new().with_stats(stats));
    let router = RestApiRouter::new(backend.clone(), RestApiOptions::create(None, None, false, false));

    let hourly = router.handle(req(
        "GET",
        "/api/v1/stats/hourly",
        "processName=STEAM.exe&hours=1",
        "",
        None,
    ));
    assert_eq!(hourly.status_code, 200, "{}", hourly.body);
    assert!(hourly.body.contains("\"bytesReceived\":4096"), "{}", hourly.body);
    assert!(!hourly.body.contains("HYPERLINK") && !hourly.body.contains("beta"), "other apps stay out");

    let daily = router.handle(req("GET", "/api/v1/stats/daily", "processName=Steam", "", None));
    assert_eq!(daily.status_code, 200);
    assert!(daily.body.contains("\"bytesReceived\":4096"));

    // Without a process filter the stats query aggregates to an "ALL" row (as in the original);
    // a per-app CSV comes from filtering by process name. CSV escaping itself is covered by
    // `csv_helpers_match_the_original`.
    let csv = router.handle(req("GET", "/api/v1/stats/hourly", "?processName=steam&format=CSV", "", None));
    assert_eq!(csv.status_code, 200);
    assert_eq!(csv.content_type, "text/csv; charset=utf-8");
    let lines: Vec<&str> = csv.body.split("\r\n").filter(|l| !l.is_empty()).collect();
    assert_eq!(lines[0], "process_name,period,bytes_received,bytes_sent,internet_received,internet_sent,local_received,local_sent");
    assert!(lines[1].starts_with("steam,"), "{}", csv.body);
    assert!(lines[1].contains(",4096,100,4096,100,0,0"), "{}", csv.body);
    let all = router.handle(req("GET", "/api/v1/stats/hourly", "?format=CSV", "", None));
    assert!(all.body.contains("ALL,"), "{}", all.body);

    let top = router.handle(req("GET", "/api/v1/stats/top", "days=7&limit=2", "", None));
    assert_eq!(top.status_code, 200);
    let value = body_json(&top);
    assert_eq!(value.as_array().unwrap().len(), 2);
    assert_eq!(value[0]["processName"], "steam");
    assert_eq!(value[0]["totalBytesReceived"], 4096);

    // Stats unavailable -> 503.
    let backend = Arc::new(InMemoryBackend::new());
    let router = RestApiRouter::new(backend, RestApiOptions::create(None, None, false, false));
    let response = router.handle(req("GET", "/api/v1/stats/top", "", "", None));
    assert_eq!(response.status_code, 503);
    assert!(response.body.contains("stats unavailable"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn csv_helpers_match_the_original() {
    for (value, expected) in [
        ("=HYPERLINK(\"http://x\")", "\"'=HYPERLINK(\"\"http://x\"\")\""),
        ("+cmd", "'+cmd"),
        ("-2+3", "'-2+3"),
        ("@SUM(A1)", "'@SUM(A1)"),
        ("\tapp", "'\tapp"),
        ("chrome", "chrome"),
        ("my-app", "my-app"),
    ] {
        assert_eq!(RestApiRouter::escape_csv(value), expected);
    }
    let csv = RestApiRouter::format_stats_csv(&[onl_service::storage::TrafficStatEntry {
        process_name: "app, \"beta\"".into(),
        period: "2026-12-18T10".into(),
        bytes_received: 1024,
        bytes_sent: 512,
        internet_bytes_received: None,
internet_bytes_sent: None,
local_bytes_received: None,
local_bytes_sent: None,
}]);
    assert!(csv.contains("process_name,period,bytes_received,bytes_sent"));
    assert!(csv.contains("\"app, \"\"beta\"\"\",2026-12-18T10,1024,512"));
}

#[test]
fn verification_and_geoip_require_key_even_on_loopback() {
    let (_, router) = router_with(None);
    let response = router.handle(req("GET", "/api/v1/verification", "?path=C%3A%5CTools%5Capp.exe", "", None));
    assert_eq!(response.status_code, 403);
    let response = router.handle(req("GET", "/api/v1/geoip", "?ip=8.8.8.8", "", None));
    assert_eq!(response.status_code, 403);
    let response = router.handle(req("GET", "/api/v1/verification/cache", "", "", None));
    assert_eq!(response.status_code, 403);
    let response = router.handle(req("GET", "/api/v1/geoip/cache", "", "", None));
    assert_eq!(response.status_code, 403);

    let (_, router) = router_with(Some("secret"));
    for path in ["/api/v1/verification?path=x", "/api/v1/geoip?ip=8.8.8.8", "/api/v1/verification/cache", "/api/v1/geoip/cache"] {
        let (p, q) = path.split_once('?').unwrap_or((path, ""));
        let response = router.handle(req("GET", p, q, "", None));
        assert_eq!(response.status_code, 401, "{path}");
    }
}

#[test]
fn verification_with_key_uses_backend_verifier_and_cache() {
    let verifier = Arc::new(StubVerifier::new());
    let backend = Arc::new(InMemoryBackend::new().with_verifier(verifier.clone()));
    let router = RestApiRouter::new(backend, RestApiOptions::create(None, Some("secret"), false, false));
    let response = router.handle(req(
        "GET",
        "/api/v1/verification",
        "?path=C%3A%5CTools%5Capp.exe",
        "",
        Some("secret"),
    ));
    assert_eq!(response.status_code, 200, "{}", response.body);
    assert_eq!(verifier.last_path.lock().unwrap().as_deref(), Some(r"C:\Tools\app.exe"));
    assert!(response.body.contains("\"status\":4"), "{}", response.body);

    let missing = router.handle(req("GET", "/api/v1/verification", "?path=%20", "", Some("secret")));
    assert_eq!(missing.status_code, 400);
    assert!(missing.body.contains("path query parameter is required"));

    let cache = router.handle(req("GET", "/api/v1/verification/cache", "", "", Some("secret")));
    // cache requires key only for remote; local without key is allowed (not a mutation).
    assert_eq!(cache.status_code, 200);
    assert!(cache.body.contains("cached.exe"));
}

#[test]
fn geoip_with_key_uses_backend_resolver_and_cache() {
    let geo = Arc::new(StubGeoIp::new());
    let backend = Arc::new(InMemoryBackend::new().with_geoip(geo.clone()));
    let router = RestApiRouter::new(backend, RestApiOptions::create(None, Some("secret"), false, false));
    let response = router.handle(req("GET", "/api/v1/geoip", "?ip=8.8.8.8", "", Some("secret")));
    assert_eq!(response.status_code, 200, "{}", response.body);
    assert_eq!(geo.last_ip.lock().unwrap().as_deref(), Some("8.8.8.8"));
    assert!(response.body.contains("\"countryCode\":\"US\""));

    let bad = router.handle(req("GET", "/api/v1/geoip", "?ip=nope", "", Some("secret")));
    assert_eq!(bad.status_code, 400);
    assert!(bad.body.contains("valid ip query parameter is required"));
    let missing = router.handle(req("GET", "/api/v1/geoip", "", "", Some("secret")));
    assert_eq!(missing.status_code, 400);

    let cache = router.handle(req("GET", "/api/v1/geoip/cache", "", "", Some("secret")));
    assert_eq!(cache.status_code, 200);
    assert!(cache.body.contains("1.1.1.1"));
}

#[test]
fn ask_mode_and_answers() {
    let (backend, router) = router_with(Some("secret"));
    let mut prompt = AskPrompt::default();
    prompt.process_name = "game".into();
    prompt.remote_port = 443;
    let prompt_id = prompt.id;
    backend.set_ask_status(AskStatus {
        enabled: false,
        pending: vec![prompt],
        ..Default::default()
    });

    let read = router.handle(req("GET", "/api/v1/ask", "", "", None));
    assert_eq!(read.status_code, 200);
    assert_eq!(body_json(&read)["pending"].as_array().unwrap().len(), 1);

    let put = router.handle(req("PUT", "/api/v1/ask", "", r#"{"Enabled":true}"#, Some("secret")));
    assert_eq!(put.status_code, 200, "{}", put.body);
    assert_eq!(body_json(&put)["enabled"], true);

    let missing = router.handle(req("PUT", "/api/v1/ask", "", "{}", Some("secret")));
    assert_eq!(missing.status_code, 400);
    assert!(missing.body.contains("say whether Ask mode is on"));
    let bad = router.handle(req("PUT", "/api/v1/ask", "", "{bad", Some("secret")));
    assert_eq!(bad.status_code, 400);
    assert!(bad.body.contains("invalid JSON"));

    let no_id = router.handle(req("POST", "/api/v1/ask/answer", "", r#"{"choice":"Block"}"#, Some("secret")));
    assert_eq!(no_id.status_code, 400);
    assert!(no_id.body.contains("say which prompt this answers (id)"));
    let bad_choice = router.handle(req(
        "POST",
        "/api/v1/ask/answer",
        "",
        &format!(r#"{{"ID":"{prompt_id}","Choice":"Nope"}}"#),
        Some("secret"),
    ));
    assert_eq!(bad_choice.status_code, 400);
    assert!(bad_choice.body.contains("Allow, AllowOnce, Block, Limit"), "{}", bad_choice.body);

    let limit_no_rate = router.handle(req(
        "POST",
        "/api/v1/ask/answer",
        "",
        &format!(r#"{{"ID":"{prompt_id}","CHOICE":"limit"}}"#),
        Some("secret"),
    ));
    assert_eq!(limit_no_rate.status_code, 400);
    assert!(body_json(&limit_no_rate)["error"].as_str().unwrap().contains("Limit"));

    let answer = router.handle(req(
        "POST",
        "/api/v1/ask/answer",
        "",
        &format!(r#"{{"Id":"{prompt_id}","choice":"Block"}}"#),
        Some("secret"),
    ));
    assert_eq!(answer.status_code, 200, "{}", answer.body);
    assert_eq!(body_json(&answer)["enabled"], true);
    assert!(body_json(&answer)["pending"].as_array().unwrap().is_empty());

    let gone = router.handle(req(
        "POST",
        "/api/v1/ask/answer",
        "",
        &format!(r#"{{"id":"{prompt_id}","choice":"Block"}}"#),
        Some("secret"),
    ));
    assert_eq!(gone.status_code, 404);
    assert!(gone.body.contains("waiting for an answer"), "{}", gone.body);

    let unavailable = Arc::new(InMemoryBackend::new().with_engine_control(false));
    let router = RestApiRouter::new(unavailable, RestApiOptions::create(None, Some("secret"), false, false));
    let response = router.handle(req("PUT", "/api/v1/ask", "", r#"{"enabled":true}"#, Some("secret")));
    assert_eq!(response.status_code, 503);
    assert!(response.body.contains("engine control unavailable"));
}

#[test]
fn connections_quotas_plugins_snapshot_and_processes() {
    let backend = Arc::new(InMemoryBackend::new());
    backend.set_open_connections(vec![
        OpenConnection {
            process_id: 7,
            remote_port: 443,
            ..Default::default()
        },
        OpenConnection {
            process_id: 8,
            remote_port: 80,
            ..Default::default()
        },
    ]);
    let mut process = ProcessTrafficInfo::default();
    process.process_id = 9;
    process.process_name = "steam".into();
    backend.set_processes(vec![process.clone()]);
    let mut snapshot = TrafficSnapshot::default();
    snapshot.processes = vec![process];
    snapshot.total_download_bytes_per_second = 42;
    backend.set_snapshot(snapshot);
    let router = RestApiRouter::new(backend.clone(), RestApiOptions::create(None, Some("secret"), false, false));

    let all = router.handle(req("GET", "/api/v1/connections/open", "", "", None));
    assert_eq!(all.status_code, 200);
    assert_eq!(body_json(&all).as_array().unwrap().len(), 2);
    let one = router.handle(req("GET", "/api/v1/connections/open", "pid=7", "", None));
    assert_eq!(one.status_code, 200);
    let value = body_json(&one);
    assert_eq!(value.as_array().unwrap().len(), 1);
    assert_eq!(value[0]["remotePort"], 443);
    let bad = router.handle(req("GET", "/api/v1/connections/open", "pid=chrome", "", None));
    assert_eq!(bad.status_code, 400);
    assert!(bad.body.contains("pid must be a process ID"));
    let bad = router.handle(req("GET", "/api/v1/connections/open", "pid=", "", None));
    assert_eq!(bad.status_code, 400);

    for path in ["/api/v1/connections", "/api/v1/quotas", "/api/v1/plugins", "/api/v1/snapshot", "/api/v1/processes"] {
        let response = router.handle(req("GET", path, "", "", None));
        assert_eq!(response.status_code, 200, "{path}");
    }
    let snapshot = router.handle(req("GET", "/api/v1/snapshot", "", "", None));
    assert!(snapshot.body.contains("\"totalDownloadBytesPerSecond\":42"));
    let processes = router.handle(req("GET", "/api/v1/processes", "", "", None));
    assert!(processes.body.contains("\"processName\":\"steam\""));
    let reload = router.handle(req("POST", "/api/v1/plugins/reload", "", "", Some("secret")));
    assert_eq!(reload.status_code, 200);
    assert!(body_json(&reload).as_array().unwrap().is_empty());
    // plugin reload needs key even locally
    let reload_no_key = router.handle(req("POST", "/api/v1/plugins/reload", "", "", None));
    assert_eq!(reload_no_key.status_code, 401);
}

#[test]
fn backend_rule_list_and_delete_are_shared_with_pipe_commands() {
    let (backend, router) = router_with(Some("secret"));
    let body = r#"{"processName":"curl","downloadBytesPerSecond":1024}"#;
    let response = router.handle(req("POST", "/api/v1/rules", "", body, Some("secret")));
    assert_eq!(response.status_code, 201);
    let id = body_json(&response)["id"].as_str().unwrap().to_string();
    let export = backend.execute_command("EXPORT_RULES", "", true).unwrap();
    assert!(export.contains("\"id\":\""));
    assert_eq!(export.lines().count(), 1);

    let pipe = onl_service::ipc::PipeServer::new(backend.clone());
    let reply = pipe.process_command("REMOVE_RULE", &id);
    assert!(reply.contains("\"ok\":true"), "{reply}");
    assert!(backend.rules().is_empty());
    assert_eq!(backend.stats_hourly(None, 24).unwrap_err().message, "stats unavailable");
}

#[test]
fn stub_trait_objects_are_send_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<StubVerifier>();
    assert_send_sync::<StubGeoIp>();
}
