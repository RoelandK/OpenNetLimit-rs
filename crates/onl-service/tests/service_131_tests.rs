use onl_core::ipc::ServiceProblem;
use onl_core::models::{
    AskStatus, BandwidthRule, OpenConnection, RuleAction, RuleDirection,
};
use onl_service::api::{RestApiOptions, RestApiRequest, RestApiRouter, RestApiServer};
use onl_service::backend::{InMemoryBackend, ServiceBackend};
use onl_service::engine_host::EngineHost;
use onl_service::ipc::PipeServer;
use onl_service::plugins::PluginManager;
use onl_core::models::PluginManifest;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use uuid::Uuid;

fn req(method: &str, path: &str, query: &str, body: &str, key: Option<&str>) -> RestApiRequest {
    RestApiRequest::new(method, path, query, body, true, key.map(str::to_string))
}

fn router_with(api_key: Option<&str>) -> (Arc<InMemoryBackend>, RestApiRouter) {
    let backend = Arc::new(InMemoryBackend::new());
    let options = RestApiOptions::create(None, api_key, false, false);
    (backend.clone(), RestApiRouter::new(backend, options))
}

fn json(response: &onl_service::api::RestApiResponse) -> serde_json::Value {
    serde_json::from_str(&response.body).unwrap_or(serde_json::Value::Null)
}

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("onl_131_{tag}_{}", Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn sample_rule(name: &str) -> BandwidthRule {
    let mut rule = BandwidthRule::default();
    rule.name = name.to_string();
    rule.process_name = Some(name.to_string());
    rule.action = RuleAction::Limit;
    rule.direction = RuleDirection::Both;
    rule.download_bytes_per_second = 50_000;
    rule
}

// ---- History retention ----

#[test]
fn history_api_reads_without_key_and_changes_with_one() {
    let (backend, router) = router_with(Some("secret"));
    let read = router.handle(req("GET", "/api/v1/history", "", "", None));
    assert_eq!(read.status_code, 200);
    let value = json(&read);
    assert_eq!(value["hourlyDays"], 90);
    assert_eq!(value["dailyDays"], 90);
    assert!(value.get("previous").is_none(), "{value}");

    let refused = router.handle(req("PUT", "/api/v1/history", "", r#"{"dailyDays":365}"#, None));
    assert_eq!(refused.status_code, 401);

    let bad = router.handle(req("PUT", "/api/v1/history", "", r#"{"hourlyDays":7}"#, Some("secret")));
    assert_eq!(bad.status_code, 400);
    assert!(bad.body.contains("30 to 365"), "{}", bad.body);
    assert_eq!(backend.history_retention().daily_days, 90);

    let changed = router.handle(req("PUT", "/api/v1/history", "", r#"{"dailyDays":365}"#, Some("secret")));
    assert_eq!(changed.status_code, 200);
    let value = json(&changed);
    assert_eq!(value["hourlyDays"], 90);
    assert_eq!(value["dailyDays"], 365);
    assert_eq!(value["previous"]["hourlyDays"], 90);
    assert_eq!(value["previous"]["dailyDays"], 90);

    let read = router.handle(req("GET", "/api/v1/history", "", "", None));
    let value = json(&read);
    assert_eq!(value["dailyDays"], 365);
    assert!(value.get("previous").is_none(), "{value}");

    let diag = backend.diagnostics();
    assert_eq!(diag.stats_retention_days, 365);
    assert_eq!(diag.stats_hourly_retention_days, 90);
}

#[test]
fn history_changes_are_refused_when_changes_are_refused() {
    let (backend, router) = router_with(Some("secret"));
    backend.set_changes_refused(Some("not running as administrator"));
    let response = router.handle(req("PUT", "/api/v1/history", "", r#"{"dailyDays":365}"#, Some("secret")));
    assert_eq!(response.status_code, 503);
    assert!(response.body.contains("not running as administrator"));
    assert_eq!(backend.history_retention().daily_days, 90);
    let read = router.handle(req("GET", "/api/v1/history", "", "", None));
    assert_eq!(read.status_code, 200);
}

#[test]
fn history_pipe_commands_and_admin_rules() {
    let backend = Arc::new(InMemoryBackend::new());
    let pipe = PipeServer::new(backend.clone());
    let read = pipe.process_command_as("HISTORY", "", false);
    assert!(read.contains("\"dailyDays\":90"), "{read}");
    let refused = pipe.process_command_as("SET_HISTORY", r#"{"dailyDays":365}"#, false);
    assert!(refused.contains("unauthorized: admin required"), "{refused}");
    let set = pipe.process_command_as("SET_HISTORY", r#"{"dailyDays":0}"#, true);
    assert!(set.contains("\"dailyDays\":0"), "{set}");
    assert!(set.contains("\"previous\":{\"hourlyDays\":90,\"dailyDays\":90}"), "{set}");
    let bad = pipe.process_command_as("SET_HISTORY", r#"{"dailyDays":7}"#, true);
    assert!(bad.contains("90 to 3650"), "{bad}");
    assert_eq!(backend.history_retention().daily_days, 0);
}

// ---- Backup and restore ----

#[test]
fn backup_contains_the_setup_and_no_secrets_or_history() {
    let (backend, router) = router_with(Some("secret"));
    backend.add_rule(sample_rule("steam")).unwrap();
    let mut alert = onl_core::models::BandwidthAlertRule::default();
    alert.name = "Big".into();
    alert.process_name = Some("steam".into());
    alert.threshold_bytes_per_second = 2048;
    backend.add_alert_rule(alert).unwrap();
    backend
        .set_pc_limit_value(onl_core::models::WholePcLimit {
            download_bytes_per_second: 1000,
            upload_bytes_per_second: 0,
            include_lan: false,
                follow_line: false,
});
    backend.set_ask_status(AskStatus { enabled: true, pending: vec![], ..Default::default() });
    backend.set_history_retention_value(onl_core::models::HistoryRetention {
        hourly_days: 30,
        daily_days: 0,
    });

    let response = router.handle(req("GET", "/api/v1/backup", "", "", None));
    assert_eq!(response.status_code, 200);
    let value = json(&response);
    assert_eq!(value["version"], 1);
    assert_eq!(value["rules"].as_array().unwrap().len(), 1);
    assert_eq!(value["alerts"].as_array().unwrap().len(), 1);
    assert_eq!(value["profiles"]["profiles"][0], "Default");
    assert_eq!(value["pcLimit"]["downloadBytesPerSecond"], 1000);
    assert_eq!(value["autoPause"]["processes"].as_array().unwrap().len(), 0);
    assert_eq!(value["askMode"]["enabled"], true);
    assert_eq!(value["meteredNetworks"]["names"].as_array().unwrap().len(), 0);
    for forbidden in ["apiKey", "webhooks", "history", "hourlyDays", "quotas"] {
        assert!(value.get(forbidden).is_none(), "backup must not include {forbidden}: {value}");
    }
}

#[test]
fn restore_validates_the_whole_file_before_changing_anything() {
    let (backend, router) = router_with(Some("secret"));
    backend.add_rule(sample_rule("steam")).unwrap();

    let cases: &[(&str, &str)] = &[
        ("[]", "holds rules and nothing else"),
        ("{}", "says its version"),
        (r#"{"version":2,"rules":[]}"#, "newer version"),
        (r#"{"version":1,"secrets":{}}"#, "no section"),
        (r#"{"version":1,"secrets":{}}"#, "secrets"),
        (r#"{"version":1}"#, "nothing in this backup"),
        (
            r#"{"version":1,"rules":[{"processName":"zoom"}],"pcLimit":{"downloadBytesPerSecond":-1}}"#,
            "pcLimit in the backup",
        ),
        (
            r#"{"version":1,"rules":[{"processName":"zoom"}],"alerts":[{"processName":"x","thresholdBytesPerSecond":0}]}"#,
            "thresholdBytesPerSecond",
        ),
        (
            r#"{"version":1,"rules":[{}]}"#,
            "rules in the backup can't be used",
        ),
    ];
    for (body, why) in cases {
        for preview in ["", "?preview=true"] {
            let response = router.handle(req(
                "POST",
                "/api/v1/restore",
                preview,
                body,
                Some("secret"),
            ));
            assert_eq!(response.status_code, 400, "{body} {preview}: {}", response.body);
            assert!(response.body.contains(why), "{body}: {} (expected {why})", response.body);
        }
    }
    // Nothing changed: the rule, alerts and pc limit are as they were.
    assert_eq!(backend.rules().len(), 1);
    assert_eq!(backend.rules()[0].process_name.as_deref(), Some("steam"));
    assert!(backend.pc_limit().is_off());
}

#[test]
fn restore_preview_reports_counts_and_changes_nothing_then_restore_applies() {
    let (backend, router) = router_with(Some("secret"));
    backend.add_rule(sample_rule("steam")).unwrap();

    let backup = r#"{
        "version": 1,
        "rules": [{"name":"zoom","processName":"zoom","downloadBytesPerSecond":1000}],
        "alerts": [],
        "profiles": {"activeProfile":"Default","profiles":["Default","Gaming"],"triggers":{},"pcLimits":{}},
        "pcLimit": {"downloadBytesPerSecond": 5000, "uploadBytesPerSecond": 0, "includeLan": false},
        "autoPause": {"enabled": true, "processes": ["game"]},
        "askMode": {"enabled": true, "askWhenMetered": true},
        "meteredNetworks": {"names": ["My phone"]}
    }"#;
    let preview = router.handle(req("POST", "/api/v1/restore", "?preview=true", backup, Some("secret")));
    assert_eq!(preview.status_code, 200, "{}", preview.body);
    let value = json(&preview);
    assert_eq!(value["preview"], true);
    assert_eq!(value["before"]["rules"], 1);
    assert_eq!(value["before"]["profiles"], 1);
    assert_eq!(value["before"]["pcLimit"], false);
    assert_eq!(value["after"]["rules"], 1);
    assert_eq!(value["after"]["profiles"], 2);
    assert_eq!(value["after"]["pcLimit"], true);
    assert_eq!(value["after"]["autoPausePrograms"], 1);
    assert_eq!(value["after"]["askMode"], true);
    assert_eq!(value["after"]["meteredNetworks"], 1);
    // Preview changed nothing.
    assert_eq!(backend.rules()[0].process_name.as_deref(), Some("steam"));
    assert!(backend.pc_limit().is_off());
    assert!(!backend.ask_status().enabled);

    let restored = router.handle(req("POST", "/api/v1/restore", "", backup, Some("secret")));
    assert_eq!(restored.status_code, 200, "{}", restored.body);
    let value = json(&restored);
    assert_eq!(value["preview"], false);
    assert_eq!(backend.rules().len(), 1);
    assert_eq!(backend.rules()[0].process_name.as_deref(), Some("zoom"));
    assert_eq!(backend.pc_limit().download_bytes_per_second, 5000);
    assert!(backend.ask_status().enabled);
    // The backup reflects what's in force now.
    let after = json(&router.handle(req("GET", "/api/v1/backup", "", "", None)));
    assert_eq!(after["profiles"]["profiles"].as_array().unwrap().len(), 2);
    assert_eq!(after["autoPause"]["processes"][0], "game");
    assert_eq!(after["meteredNetworks"]["names"][0], "My phone");
    assert_eq!(after["askMode"]["askWhenMetered"], true);
}

#[test]
fn restore_leaves_out_sections_as_they_are() {
    let (backend, router) = router_with(Some("secret"));
    backend.add_rule(sample_rule("steam")).unwrap();
    backend
        .set_pc_limit_value(onl_core::models::WholePcLimit {
            download_bytes_per_second: 777,
            upload_bytes_per_second: 0,
            include_lan: false,
                follow_line: false,
});
    let response = router.handle(req(
        "POST",
        "/api/v1/restore",
        "",
        r#"{"version":1,"askMode":{"enabled":true}}"#,
        Some("secret"),
    ));
    assert_eq!(response.status_code, 200, "{}", response.body);
    let value = json(&response);
    assert_eq!(value["after"]["rules"], 1);
    assert_eq!(value["after"]["pcLimit"], true);
    assert!(backend.ask_status().enabled);
    assert_eq!(backend.rules()[0].process_name.as_deref(), Some("steam"));
}

#[test]
fn backup_restore_and_history_need_admin_on_the_pipe() {
    let backend = Arc::new(InMemoryBackend::new());
    let pipe = PipeServer::new(backend);
    for command in ["RESTORE", "PREVIEW_RESTORE", "SET_HISTORY"] {
        let reply = pipe.process_command_as(command, "{}", false);
        assert!(reply.contains("unauthorized: admin required"), "{command}: {reply}");
    }
    let backup = pipe.process_command_as("BACKUP", "", false);
    assert!(backup.contains("\"version\":1"), "{backup}");
    let preview = pipe.process_command_as("PREVIEW_RESTORE", r#"{"version":1,"askMode":{"enabled":true}}"#, true);
    assert!(preview.contains("\"preview\":true"), "{preview}");
    let restored = pipe.process_command_as("RESTORE", r#"{"version":1,"askMode":{"enabled":true}}"#, true);
    assert!(restored.contains("\"preview\":false"), "{restored}");
}

// ---- notSaved ----

#[test]
fn change_replies_carry_not_saved_when_the_file_cannot_be_written() {
    let dir = temp_dir("notsaved");
    let host = EngineHost::with_admin(dir.clone(), true);
    host.load_state();
    // Make rules.json impossible to write by putting a directory in its place after loading.
    std::fs::create_dir(dir.join("rules.json")).unwrap();
    let backend: Arc<dyn ServiceBackend> = host.clone();
    let router = RestApiRouter::new(backend.clone(), RestApiOptions::create(None, Some("secret"), false, false));
    let response = router.handle(req(
        "POST",
        "/api/v1/rules",
        "",
        r#"{"processName":"steam"}"#,
        Some("secret"),
    ));
    // The rule is in force (201) and the reply carries why a restart loses it.
    assert_eq!(response.status_code, 201, "{}", response.body);
    let value = json(&response);
    assert_eq!(value["ok"], true);
    assert_eq!(value["notSaved"]["kind"], "change");
    assert!(value["notSaved"]["file"].as_str().unwrap().ends_with("rules.json"));
    assert!(value["notSaved"]["reason"].as_str().unwrap().len() > 0);
    assert!(value["notSaved"]["message"].as_str().unwrap().contains("restart"));
    assert_eq!(host.rules().len(), 1);
    // The status carries the same newest problem.
    let diag = json(&router.handle(req("GET", "/api/v1/status", "", "", None)));
    assert_eq!(diag["problem"]["kind"], "change");

    // Over the pipe too, and a later request that saves nothing doesn't carry it.
    let mut pipe = PipeServer::new(backend.clone());
    pipe = pipe.with_pipe_name(format!("OpenNetLimit-131-{}", Uuid::new_v4().simple()));
    let reply = pipe.process_command_as("ADD_RULE", r#"{"processName":"zoom"}"#, true);
    let value: serde_json::Value = serde_json::from_str(&reply).unwrap();
    assert_eq!(value["ok"], true, "{reply}");
    assert_eq!(value["notSaved"]["kind"], "change");
    let read = pipe.process_command_as("RULES", "", true);
    assert!(!read.contains("notSaved"), "{read}");

    // Removing the blockage lets a later save clear the problem.
    std::fs::remove_dir(dir.join("rules.json")).unwrap();
    let reply = pipe.process_command_as("ADD_RULE", r#"{"processName":"discord"}"#, true);
    assert!(!reply.contains("notSaved"), "{reply}");
    assert!(backend.save_problems().unwrap().newest().is_none());

    host.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn in_memory_replies_carry_not_saved_only_for_their_own_request() {
    let (backend, router) = router_with(Some("secret"));
    let problems = backend.save_problems().unwrap();
    let track = problems.track();
    problems.failed(
        "rules",
        ServiceProblem::of("change", Some("rules.json"), "The disk is full."),
    );
    let patched = track.add_to(r#"{"ok":true,"id":"x"}"#);
    let value: serde_json::Value = serde_json::from_str(&patched).unwrap();
    assert_eq!(value["ok"], true);
    assert_eq!(value["id"], "x");
    assert_eq!(value["notSaved"]["reason"], "The disk is full.");
    drop(track);
    // Later request carries nothing.
    let response = router.handle(req("GET", "/api/v1/status", "", "", None));
    assert_eq!(response.status_code, 200);
    assert!(response.body.contains("\"problem\""), "{}", response.body);
    // A successful change reply has no notSaved.
    backend.save_problems().unwrap().saved("rules");
    let response = router.handle(req(
        "POST",
        "/api/v1/rules",
        "",
        r#"{"processName":"steam"}"#,
        Some("secret"),
    ));
    assert_eq!(response.status_code, 201);
    assert!(!response.body.contains("notSaved"), "{}", response.body);
}

// ---- Rules explain / close connection ----

#[test]
fn explain_rules_endpoint_and_pipe_command() {
    let (backend, router) = router_with(None);
    backend.add_rule(sample_rule("steam")).unwrap();
    backend.add_rule(sample_rule("zoom")).unwrap();
    let missing = router.handle(req("GET", "/api/v1/rules/explain", "", "", None));
    assert_eq!(missing.status_code, 400);
    let too_long = "a".repeat(1025);
    let response = router.handle(req(
        "GET",
        "/api/v1/rules/explain",
        &format!("process={too_long}"),
        "",
        None,
    ));
    assert_eq!(response.status_code, 400);
    assert!(response.body.contains("1024"), "{}", response.body);

    let response = router.handle(req("GET", "/api/v1/rules/explain", "process=steam.exe", "", None));
    assert_eq!(response.status_code, 200, "{}", response.body);
    let value = json(&response);
    let answers = value.as_array().unwrap();
    assert_eq!(answers.len(), 1);
    assert_eq!(answers[0]["processName"], "steam");
    assert!(answers[0]["decidingRule"].is_string());
    assert_eq!(answers[0]["isEnginePaused"], false);
    let rules = answers[0]["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 2);
    assert_eq!(rules[0]["rule"]["processName"], "steam");
    assert_eq!(rules[0]["state"], "Applies");
    assert_eq!(rules[1]["state"], "OtherProgram");

    let pipe = PipeServer::new(backend);
    let reply = pipe.process_command_as("EXPLAIN_RULES", "steam", false);
    assert!(reply.contains("\"processName\":\"steam\""), "{reply}");
    assert!(pipe.process_command_as("EXPLAIN_RULES", "", false).contains("name a program"));
}

#[test]
fn connections_close_endpoint_and_pipe_command() {
    let (backend, router) = router_with(Some("secret"));
    let connection = OpenConnection {
        process_id: 42,
        protocol: "Tcp".into(),
        local_address: "127.0.0.1".into(),
        local_port: 50000,
        remote_address: "203.0.113.1".into(),
        remote_port: 443,
        ..Default::default()
    };
    backend.set_open_connections(vec![connection.clone()]);
    let body = serde_json::to_string(&connection).unwrap();

    let bad = router.handle(req("POST", "/api/v1/connections/close", "", "null", Some("secret")));
    assert_eq!(bad.status_code, 400);
    assert!(bad.body.contains("only a TCP connection"), "{}", bad.body);
    let udp = body.replace("Tcp", "Udp");
    let bad = router.handle(req("POST", "/api/v1/connections/close", "", &udp, Some("secret")));
    assert_eq!(bad.status_code, 400);
    let no_key = router.handle(req("POST", "/api/v1/connections/close", "", &body, None));
    assert_eq!(no_key.status_code, 401);

    let ok = router.handle(req("POST", "/api/v1/connections/close", "", &body, Some("secret")));
    assert_eq!(ok.status_code, 200, "{}", ok.body);
    assert_eq!(json(&ok)["ok"], true);
    assert!(backend.open_connections(None).is_empty());
    let again = router.handle(req("POST", "/api/v1/connections/close", "", &body, Some("secret")));
    assert_eq!(again.status_code, 404);
    assert!(again.body.contains("isn't open any more"), "{}", again.body);

    let pipe = PipeServer::new(backend);
    let reply = pipe.process_command_as("CLOSE_CONNECTION", &body, true);
    assert!(reply.contains("isn't open any more"), "{reply}");
}

// ---- Host / Origin validation ----

#[test]
fn names_this_api_accepts_loopback_and_configured_hosts_only() {
    let loopback = vec!["http://127.0.0.1:47719/".to_string()];
    assert!(RestApiServer::names_this_api(&loopback, Some("127.0.0.1:47719"), None, true));
    assert!(RestApiServer::names_this_api(&loopback, Some("localhost:47719"), None, true));
    assert!(RestApiServer::names_this_api(&loopback, Some("[::1]:47719"), None, true));
    assert!(!RestApiServer::names_this_api(&loopback, Some("evil.example"), None, true));
    assert!(!RestApiServer::names_this_api(&loopback, Some("127.0.0.1:47720"), None, true));
    assert!(!RestApiServer::names_this_api(&loopback, None, None, true));
    assert!(!RestApiServer::names_this_api(&loopback, Some(""), None, true));
    assert!(RestApiServer::names_this_api(
        &loopback,
        Some("localhost:47719"),
        Some("http://localhost:47719"),
        true
    ));
    assert!(!RestApiServer::names_this_api(
        &loopback,
        Some("localhost:47719"),
        Some("http://evil.example"),
        true
    ));

    let remote = vec!["http://192.168.1.5:47719/".to_string()];
    assert!(RestApiServer::names_this_api(&remote, Some("192.168.1.5:47719"), None, false));
    assert!(RestApiServer::names_this_api(&remote, Some("localhost:47719"), None, true));
    assert!(!RestApiServer::names_this_api(&remote, Some("other.example:47719"), None, false));

    let wildcard = vec!["http://+:47719/".to_string()];
    // A remote client through a wildcard prefix may name the PC any way (it needs the key anyway).
    assert!(RestApiServer::names_this_api(&wildcard, Some("pc.example:47719"), None, false));
    // A loopback request through it still has to name a loopback host.
    assert!(RestApiServer::names_this_api(&wildcard, Some("localhost:47719"), None, true));
    assert!(!RestApiServer::names_this_api(&wildcard, Some("evil.example"), None, true));

    let default_http = vec!["http://127.0.0.1/".to_string()];
    assert!(RestApiServer::names_this_api(&default_http, Some("localhost"), None, true));
    assert!(RestApiServer::names_this_api(&default_http, Some("127.0.0.1:80"), None, true));
}

fn http_call(address: std::net::SocketAddr, request: &str) -> Vec<u8> {
    let mut stream = TcpStream::connect(address).expect("connect to REST listener");
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let mut response = Vec::new();
    let _ = stream.read_to_end(&mut response);
    response
}

#[test]
fn rest_listener_rejects_a_foreign_host_or_origin_with_421_and_empty_body() {
    let dir = temp_dir("host");
    let options = RestApiOptions::create(Some("http://127.0.0.1:0/"), Some("secret"), false, false);
    let host = EngineHost::with_admin_and_options(dir.clone(), false, options);
    host.with_pipe_name(format!("OpenNetLimit-131-host-{}", Uuid::new_v4().simple()));
    host.start();
    let address = host.rest_address().expect("REST started");

    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    let ok = text(&http_call(
        address,
        "GET /api/v1/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    ));
    assert!(ok.starts_with("HTTP/1.1 200 OK\r\n"), "{ok}");

    let evil = text(&http_call(
        address,
        "GET /api/v1/status HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n",
    ));
    assert!(evil.starts_with("HTTP/1.1 421 Misdirected Request\r\n"), "{evil}");
    assert!(evil.ends_with("\r\n\r\n"), "421 must have an empty body: {evil:?}");
    assert!(evil.contains("Content-Length: 0\r\n"), "{evil}");

    let no_host = text(&http_call(
        address,
        "GET /api/v1/status HTTP/1.0\r\nConnection: close\r\n\r\n",
    ));
    assert!(no_host.starts_with("HTTP/1.1 421 Misdirected Request\r\n"), "{no_host}");
    assert!(no_host.ends_with("\r\n\r\n"), "{no_host:?}");

    let evil_origin = text(&http_call(
        address,
        "GET /api/v1/status HTTP/1.1\r\nHost: localhost\r\nOrigin: http://evil.example\r\nConnection: close\r\n\r\n",
    ));
    assert!(evil_origin.starts_with("HTTP/1.1 421 Misdirected Request\r\n"), "{evil_origin}");

    let local_origin = text(&http_call(
        address,
        "GET /api/v1/status HTTP/1.1\r\nHost: localhost\r\nOrigin: http://localhost\r\nConnection: close\r\n\r\n",
    ));
    assert!(local_origin.starts_with("HTTP/1.1 200 OK\r\n"), "{local_origin}");

    host.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

// ---- Plugins: https only and redacted addresses ----

#[test]
fn webhook_plugins_refuse_plain_http_with_a_clear_reason() {
    let mut manifest = PluginManifest {
        id: "hook".into(),
        name: "Hook".into(),
        event_subscriptions: vec!["*".into()],
        webhook_url: Some("http://hooks.example.com/hook".into()),
        ..Default::default()
    };
    let error = PluginManager::validate_manifest(&manifest).unwrap_err();
    assert!(error.contains("http://hooks.example.com"), "{error}");
    assert!(error.contains("isn't encrypted"), "{error}");
    assert!(error.contains("https://"), "{error}");

    manifest.webhook_url = Some("https://hooks.example.com/hook?token=secret".into());
    assert!(PluginManager::validate_manifest(&manifest).is_ok());
    let described = PluginManager::describe(&manifest);
    assert_eq!(described.webhook_url.as_deref(), Some("https://hooks.example.com"));
    assert!(described.webhook_path_hidden);

    manifest.webhook_url = Some("https://hooks.example.com".into());
    let described = PluginManager::describe(&manifest);
    assert_eq!(described.webhook_url.as_deref(), Some("https://hooks.example.com"));
    assert!(!described.webhook_path_hidden);
    manifest.webhook_url = Some("https://hooks.example.com/".into());
    let described = PluginManager::describe(&manifest);
    assert_eq!(described.webhook_url.as_deref(), Some("https://hooks.example.com"));
    assert!(!described.webhook_path_hidden);

    // A plain http manifest is skipped when loading, with the reason logged.
    let dir = temp_dir("plugin_http");
    std::fs::write(
        dir.join("hook.json"),
        r#"{"id":"hook","eventSubscriptions":["*"],"webhookUrl":"http://hooks.example.com/hook"}"#,
    )
    .unwrap();
    let manager = PluginManager::new(
        onl_service::plugins::PluginOptions::default()
            .enabled(true)
            .plugin_directory(&dir),
    );
    assert!(manager.reload().is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

// ---- Pipe transport: elevated line length, idle timeout, held pipe name ----

type Handle = isize;
const INVALID_HANDLE_VALUE: Handle = -1;
const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const OPEN_EXISTING: u32 = 3;
const ERROR_PIPE_BUSY: u32 = 231;

#[allow(non_snake_case)]
#[link(name = "kernel32")]
extern "system" {
    fn CreateFileW(
        lpFileName: *const u16,
        dwDesiredAccess: u32,
        dwShareMode: u32,
        lpSecurityAttributes: *const std::ffi::c_void,
        dwCreationDisposition: u32,
        dwFlagsAndAttributes: u32,
        hTemplateFile: Handle,
    ) -> Handle;
    fn ReadFile(
        hFile: Handle,
        lpBuffer: *mut u8,
        nNumberOfBytesToRead: u32,
        lpNumberOfBytesRead: *mut u32,
        lpOverlapped: *mut std::ffi::c_void,
    ) -> i32;
    fn WriteFile(
        hFile: Handle,
        lpBuffer: *const u8,
        nNumberOfBytesToWrite: u32,
        lpNumberOfBytesWritten: *mut u32,
        lpOverlapped: *mut std::ffi::c_void,
    ) -> i32;
    fn CloseHandle(hObject: Handle) -> i32;
    fn GetLastError() -> u32;
    fn WaitNamedPipeW(lpNamedPipeName: *const u16, nTimeOut: u32) -> i32;
    fn CreateNamedPipeW(
        lpName: *const u16,
        dwOpenMode: u32,
        dwPipeMode: u32,
        nMaxInstances: u32,
        nOutBufferSize: u32,
        nInBufferSize: u32,
        nDefaultTimeOut: u32,
        lpSecurityAttributes: *const std::ffi::c_void,
    ) -> Handle;
}

fn to_wide(value: &str) -> Vec<u16> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    OsStr::new(value).encode_wide().chain(std::iter::once(0)).collect()
}

struct RawClient {
    handle: Handle,
}

impl RawClient {
    fn connect(pipe_name: &str) -> Result<Self, u32> {
        let wide = to_wide(&format!(r"\\.\pipe\{pipe_name}"));
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let handle = unsafe {
                CreateFileW(wide.as_ptr(), GENERIC_READ | GENERIC_WRITE, 0, std::ptr::null(), OPEN_EXISTING, 0, 0)
            };
            if handle != INVALID_HANDLE_VALUE && handle != 0 {
                return Ok(Self { handle });
            }
            let error = unsafe { GetLastError() };
            if Instant::now() > deadline {
                return Err(error);
            }
            if error == ERROR_PIPE_BUSY {
                unsafe {
                    WaitNamedPipeW(wide.as_ptr(), 100);
                }
            } else {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }

    fn write_all(&self, bytes: &[u8]) -> Result<(), u32> {
        let mut offset = 0usize;
        while offset < bytes.len() {
            let mut written = 0u32;
            let ok = unsafe {
                WriteFile(
                    self.handle,
                    bytes[offset..].as_ptr(),
                    (bytes.len() - offset) as u32,
                    &mut written,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(unsafe { GetLastError() });
            }
            if written == 0 {
                return Err(1);
            }
            offset += written as usize;
        }
        Ok(())
    }

    fn read_line(&self) -> Option<String> {
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            let mut read = 0u32;
            let ok = unsafe {
                ReadFile(self.handle, byte.as_mut_ptr(), 1, &mut read, std::ptr::null_mut())
            };
            if ok == 0 || read == 0 {
                return if line.is_empty() {
                    None
                } else {
                    Some(String::from_utf8_lossy(&line).into_owned())
                };
            }
            if byte[0] == b'\n' {
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                return Some(String::from_utf8_lossy(&line).into_owned());
            }
            line.push(byte[0]);
        }
    }

    fn call(&self, line: &str) -> String {
        self.write_all(format!("{line}\r\n").as_bytes()).unwrap();
        self.read_line().expect("reply")
    }
}

impl Drop for RawClient {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.handle);
        }
    }
}

#[test]
fn elevated_clients_may_send_a_restore_larger_than_64k_but_others_may_not() {
    let mut rules = Vec::new();
    for i in 0..420 {
        let rule = serde_json::json!({
            "name": format!("rule-{i}"),
            "processName": format!("app{i}"),
            "processPath": format!("C:\\Program Files\\App{i}\\app{i}.exe"),
            "note": "a note that pads the line so the whole backup is larger than sixty-four kilobytes",
        });
        rules.push(rule);
    }
    let backup = serde_json::json!({ "version": 1, "rules": rules }).to_string();
    assert!(backup.len() > 65_536, "backup is {} bytes", backup.len());
    assert!(backup.len() < 1024 * 1024);

    // Elevated client: 1 MB line allowed, so the restore request goes through.
    let backend = Arc::new(InMemoryBackend::new());
    let name = format!("OpenNetLimit-131-big-{}", Uuid::new_v4().simple());
    let server = Arc::new(
        PipeServer::new(backend)
            .with_pipe_name(name.clone())
            .with_client_is_elevated(Arc::new(|_| true))
            .with_identify_client(Arc::new(|_| ("BUILTIN\\Administrators".into(), true))),
    );
    let handle = server.start().unwrap();
    let client = RawClient::connect(&name).unwrap();
    let reply = client.call(&format!("PREVIEW_RESTORE {backup}"));
    assert!(reply.contains("\"preview\":true"), "{}", &reply[..reply.len().min(200)]);
    drop(client);
    handle.stop();

    // Ordinary user: still capped at 64 KB.
    let backend = Arc::new(InMemoryBackend::new());
    let name = format!("OpenNetLimit-131-small-{}", Uuid::new_v4().simple());
    let server = Arc::new(
        PipeServer::new(backend)
            .with_pipe_name(name.clone())
            .with_client_is_elevated(Arc::new(|_| false))
            .with_identify_client(Arc::new(|_| ("PC\\User".into(), false))),
    );
    let handle = server.start().unwrap();
    let client = RawClient::connect(&name).unwrap();
    // The server refuses the line as soon as it passes 64 KB and closes, so the write itself
    // may see a broken pipe; when the reply arrives first it says why.
    let line = format!("PREVIEW_RESTORE {backup}\r\n");
    let _ = client.write_all(line.as_bytes());
    let mut closed = false;
    for _ in 0..4 {
        match client.read_line() {
            Some(reply) => assert!(reply.contains("request too large"), "{reply}"),
            None => {
                closed = true;
                break;
            }
        }
    }
    // The connection is closed (a reply may still be buffered) and nothing was restored either way.
    assert!(closed);
    drop(client);
    handle.stop();
}

#[test]
fn a_quiet_client_is_closed_after_the_idle_timeout() {
    let backend = Arc::new(InMemoryBackend::new());
    let name = format!("OpenNetLimit-131-idle-{}", Uuid::new_v4().simple());
    let server = Arc::new(
        PipeServer::new(backend)
            .with_pipe_name(name.clone())
            .with_idle_timeout(Duration::from_millis(300)),
    );
    let handle = server.start().unwrap();
    let client = RawClient::connect(&name).unwrap();
    assert!(client.call("STATUS").contains("running"));
    let start = Instant::now();
    assert!(client.read_line().is_none(), "an idle connection is closed");
    assert!(start.elapsed() >= Duration::from_millis(200));
    assert!(start.elapsed() < Duration::from_secs(3));
    drop(client);
    handle.stop();
}

#[test]
fn a_held_pipe_name_is_retried_until_free() {
    let name = format!("OpenNetLimit-131-held-{}", Uuid::new_v4().simple());
    let full = to_wide(&format!(r"\\.\pipe\{name}"));
    // Another program holds the name: first instance, duplex, byte mode.
    let foreign = unsafe {
        CreateNamedPipeW(
            full.as_ptr(),
            0x0000_0003 | 0x0008_0000, // PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE
            0x0000_0000,               // PIPE_TYPE_BYTE
            1, 4096, 4096, 0, std::ptr::null(),
        )
    };
    assert!(foreign != INVALID_HANDLE_VALUE && foreign != 0, "foreign pipe created");

    let backend = Arc::new(InMemoryBackend::new());
    let states: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));
    let calls = Arc::new(AtomicUsize::new(0));
    let states_hook = states.clone();
    let calls_hook = calls.clone();
    let server = Arc::new(
        PipeServer::new(backend)
            .with_pipe_name(name.clone())
            .with_name_taken_retry(Duration::from_millis(80))
            .with_name_taken_changed(Arc::new(move |reason| {
                calls_hook.fetch_add(1, Ordering::SeqCst);
                states_hook.lock().unwrap().push(reason.map(str::to_string));
            })),
    );
    let handle = server.start().unwrap();

    // The service keeps running and reports why nobody can connect while the name is held.
    let deadline = Instant::now() + Duration::from_secs(3);
    while states.lock().unwrap().is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    {
        let seen = states.lock().unwrap();
        assert_eq!(seen.len(), 1, "reason reported once: {seen:?}");
        let reason = seen[0].as_deref().unwrap();
        assert!(reason.contains("already uses the pipe name"), "{reason}");
        assert!(reason.contains(&name), "{reason}");
    }

    // Free the name: the service claims it and starts serving clients.
    unsafe {
        CloseHandle(foreign);
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while states.lock().unwrap().len() < 2 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    {
        let seen = states.lock().unwrap();
        assert_eq!(seen.len(), 2, "freeing reported once: {seen:?}");
        assert!(seen[1].is_none());
    }
    let client = RawClient::connect(&name).expect("connect after the name is free");
    assert!(client.call("STATUS").contains("running"));
    drop(client);
    handle.stop();
}


// ---- Metered networks and auto-pause ----

#[test]
fn metered_networks_and_auto_pause_rest_and_pipe_handlers() {
    let (backend, router) = router_with(Some("secret"));
    let auto = router.handle(req("GET", "/api/v1/auto-pause", "", "", None));
    assert_eq!(auto.status_code, 200);
    assert_eq!(json(&auto)["enabled"], true);
    assert!(json(&auto)["processes"].as_array().unwrap().is_empty());

    let no_key = router.handle(req(
        "PUT",
        "/api/v1/auto-pause",
        "",
        r#"{"enabled":false}"#,
        None,
    ));
    assert_eq!(no_key.status_code, 401);
    let set = router.handle(req(
        "PUT",
        "/api/v1/auto-pause",
        "",
        r#"{"processes":["vgc.exe","VGC"]}"#,
        Some("secret"),
    ));
    assert_eq!(set.status_code, 200, "{}", set.body);
    let value = json(&set);
    assert_eq!(value["enabled"], true, "a list sent alone keeps enabled");
    assert_eq!(value["processes"], serde_json::json!(["vgc"]));
    let bad = router.handle(req(
        "PUT",
        "/api/v1/auto-pause",
        "",
        r#"{"processes":["bad*name"]}"#,
        Some("secret"),
    ));
    assert_eq!(bad.status_code, 400);
    assert!(bad.body.contains("not a process name"), "{}", bad.body);
    let off = router.handle(req(
        "PUT",
        "/api/v1/auto-pause",
        "",
        r#"{"enabled":false}"#,
        Some("secret"),
    ));
    assert_eq!(off.status_code, 200);
    assert_eq!(json(&off)["enabled"], false);
    assert_eq!(json(&off)["processes"], serde_json::json!(["vgc"]));

    let metered = router.handle(req("GET", "/api/v1/metered-networks", "", "", None));
    assert_eq!(metered.status_code, 200);
    assert_eq!(json(&metered)["names"], serde_json::json!([]));
    let put = router.handle(req(
        "PUT",
        "/api/v1/metered-networks",
        "",
        r#"{"names":[" My phone ","my phone","Home"]}"#,
        Some("secret"),
    ));
    assert_eq!(put.status_code, 200, "{}", put.body);
    assert_eq!(json(&put)["names"], serde_json::json!(["My phone", "Home"]));
    let missing = router.handle(req(
        "PUT",
        "/api/v1/metered-networks",
        "",
        "{}",
        Some("secret"),
    ));
    assert_eq!(missing.status_code, 400);
    assert!(missing.body.contains("send the networks' names"), "{}", missing.body);

    // Pipe commands use the same state and admin rules.
    let pipe = PipeServer::new(backend.clone());
    assert!(pipe.process_command_as("AUTO_PAUSE", "", false).contains("\"vgc\""));
    assert!(pipe.process_command_as("SET_AUTO_PAUSE", r#"{"enabled":true}"#, false).contains("unauthorized"));
    let reply = pipe.process_command_as("SET_AUTO_PAUSE", r#"{"enabled":true,"processes":["cod.exe"]}"#, true);
    assert!(reply.contains("\"cod\""), "{reply}");
    assert_eq!(backend.auto_pause_config().processes, vec!["cod"]);
    assert!(pipe.process_command_as("METERED_NETWORKS", "", false).contains("My phone"));
    assert!(pipe.process_command_as("SET_METERED_NETWORKS", r#"{"names":[]}"#, false).contains("unauthorized"));
    let reply = pipe.process_command_as("SET_METERED_NETWORKS", r#"{"names":["Office"]}"#, true);
    assert!(reply.contains("Office"), "{reply}");
    assert_eq!(backend.metered_networks().names, vec!["Office"]);

    // A service that refused changes turns both changes away with 503.
    backend.set_changes_refused(Some("rules failed to load"));
    let refused_pipe = pipe.process_command_as("SET_AUTO_PAUSE", r#"{"enabled":false}"#, true);
    assert!(refused_pipe.contains("rules failed to load"), "{refused_pipe}");
    let refused_rest = router.handle(req(
        "PUT",
        "/api/v1/auto-pause",
        "",
        r#"{"enabled":false}"#,
        Some("secret"),
    ));
    assert_eq!(refused_rest.status_code, 503);
    let refused_metered = router.handle(req(
        "PUT",
        "/api/v1/metered-networks",
        "",
        r#"{"names":[]}"#,
        Some("secret"),
    ));
    assert_eq!(refused_metered.status_code, 503);
}

// ---- Rule profiles ----

#[test]
fn profiles_rest_and_pipe_crud_triggers_and_limits() {
    let (backend, router) = router_with(Some("secret"));
    let initial = router.handle(req("GET", "/api/v1/profiles", "", "", None));
    assert_eq!(initial.status_code, 200);
    let value = json(&initial);
    assert_eq!(value["activeProfile"], "Default");
    assert_eq!(value["automatic"], true);
    assert_eq!(value["profiles"][0]["name"], "Default");
    assert_eq!(value["profiles"][0]["isDefault"], true);
    assert!(value["profiles"][0]["pcLimit"].is_null());

    let unauth = router.handle(req("POST", "/api/v1/profiles", "", r#"{"name":"Gaming"}"#, None));
    assert_eq!(unauth.status_code, 401);
    let missing = router.handle(req("POST", "/api/v1/profiles", "", r#"{}"#, Some("secret")));
    assert_eq!(missing.status_code, 400);
    assert!(missing.body.contains("profile name is required"), "{}", missing.body);
    let created = router.handle(req(
        "POST",
        "/api/v1/profiles",
        "",
        r#"{"name":"Gaming"}"#,
        Some("secret"),
    ));
    assert_eq!(created.status_code, 201, "{}", created.body);
    assert_eq!(json(&created)["profiles"].as_array().unwrap().len(), 2);
    let duplicate = router.handle(req(
        "POST",
        "/api/v1/profiles",
        "",
        r#"{"name":"gaming"}"#,
        Some("secret"),
    ));
    assert_eq!(duplicate.status_code, 400);
    assert!(duplicate.body.contains("already exists"), "{}", duplicate.body);

    let sw = router.handle(req(
        "PUT",
        "/api/v1/profiles/active",
        "",
        r#"{"name":"Gaming"}"#,
        Some("secret"),
    ));
    assert_eq!(sw.status_code, 200, "{}", sw.body);
    assert_eq!(json(&sw)["activeProfile"], "Gaming");
    assert_eq!(json(&sw)["automatic"], false);
    assert_eq!(json(&sw)["choice"]["by"], 0);
    assert_eq!(backend.active_profile(), "Gaming");

    let auto = router.handle(req(
        "PUT",
        "/api/v1/profiles/active",
        "",
        r#"{"automatic":true}"#,
        Some("secret"),
    ));
    assert_eq!(auto.status_code, 200, "{}", auto.body);
    assert_eq!(json(&auto)["automatic"], true);
    let no_name = router.handle(req(
        "PUT",
        "/api/v1/profiles/active",
        "",
        r#"{}"#,
        Some("secret"),
    ));
    assert_eq!(no_name.status_code, 400);
    let unknown = router.handle(req(
        "PUT",
        "/api/v1/profiles/active",
        "",
        r#"{"name":"Nope"}"#,
        Some("secret"),
    ));
    assert_eq!(unknown.status_code, 404);
    assert!(unknown.body.contains("does not exist"), "{}", unknown.body);

    let triggers = router.handle(req(
        "PUT",
        "/api/v1/profiles/Gaming/triggers",
        "",
        r#"{"programs":["steam.exe"],"networks":["Office"]}"#,
        Some("secret"),
    ));
    assert_eq!(triggers.status_code, 200, "{}", triggers.body);
    let value = json(&triggers);
    let gaming = value["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "Gaming")
        .unwrap();
    assert_eq!(gaming["programs"], serde_json::json!(["steam"]));
    assert_eq!(gaming["networks"], serde_json::json!(["Office"]));
    let partial = router.handle(req(
        "PUT",
        "/api/v1/profiles/Gaming/triggers",
        "",
        r#"{"programs":[]}"#,
        Some("secret"),
    ));
    assert_eq!(partial.status_code, 200);
    let gaming = json(&partial)["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "Gaming")
        .unwrap()
        .clone();
    assert_eq!(gaming["programs"], serde_json::json!([]));
    assert_eq!(gaming["networks"], serde_json::json!(["Office"]));
    let bad_trigger = router.handle(req(
        "PUT",
        "/api/v1/profiles/Gaming/triggers",
        "",
        r#"{"programs":["C:\\Games\\x.exe"]}"#,
        Some("secret"),
    ));
    assert_eq!(bad_trigger.status_code, 400);
    assert!(bad_trigger.body.contains("not a program's name"), "{}", bad_trigger.body);
    let missing_profile = router.handle(req(
        "PUT",
        "/api/v1/profiles/Nope/triggers",
        "",
        r#"{"programs":[]}"#,
        Some("secret"),
    ));
    assert_eq!(missing_profile.status_code, 404);

    let limit = router.handle(req(
        "PUT",
        "/api/v1/profiles/Gaming/pc-limit",
        "",
        r#"{"downloadBytesPerSecond":1048576,"uploadBytesPerSecond":0,"includeLan":true,"followLine":false}"#,
        Some("secret"),
    ));
    assert_eq!(limit.status_code, 200, "{}", limit.body);
    let gaming = json(&limit)["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "Gaming")
        .unwrap()
        .clone();
    assert_eq!(gaming["pcLimit"]["downloadBytesPerSecond"], 1048576);
    assert_eq!(gaming["pcLimit"]["includeLan"], true);
    let cleared = router.handle(req(
        "DELETE",
        "/api/v1/profiles/Gaming/pc-limit",
        "",
        "",
        Some("secret"),
    ));
    assert_eq!(cleared.status_code, 200);
    let gaming = json(&cleared)["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "Gaming")
        .unwrap()
        .clone();
    assert!(gaming["pcLimit"].is_null());

    let default_delete = router.handle(req(
        "DELETE",
        "/api/v1/profiles/Default",
        "",
        "",
        Some("secret"),
    ));
    assert_eq!(default_delete.status_code, 400);
    assert!(default_delete.body.contains("cannot be deleted"), "{}", default_delete.body);
    let deleted = router.handle(req(
        "DELETE",
        "/api/v1/profiles/Gaming",
        "",
        "",
        Some("secret"),
    ));
    assert_eq!(deleted.status_code, 200, "{}", deleted.body);
    assert_eq!(json(&deleted)["activeProfile"], "Default");

    // Pipe commands.
    let pipe = PipeServer::new(backend);
    assert!(pipe.process_command_as("ADD_PROFILE", r#"{"name":"Travel"}"#, false).contains("admin required"));
    let added = pipe.process_command_as("ADD_PROFILE", r#"{"name":"Travel"}"#, true);
    assert!(added.contains("Travel"), "{added}");
    let used = pipe.process_command_as("USE_PROFILE", r#"{"name":"Travel"}"#, true);
    assert!(used.contains("\"activeProfile\":\"Travel\""), "{used}");
    let triggers = pipe.process_command_as(
        "SET_PROFILE_TRIGGERS",
        r#"{"name":"Travel","networks":["Cafe"]}"#,
        true,
    );
    assert!(triggers.contains("Cafe"), "{triggers}");
    let limit = pipe.process_command_as(
        "SET_PROFILE_PC_LIMIT",
        r#"{"name":"Travel","limit":{"downloadBytesPerSecond":2048}}"#,
        true,
    );
    assert!(limit.contains("2048"), "{limit}");
    let removed = pipe.process_command_as(
        "SET_PROFILE_PC_LIMIT",
        r#"{"name":"Travel","limit":null}"#,
        true,
    );
    assert!(removed.contains("\"pcLimit\":null"), "{removed}");
    let bad_limit = pipe.process_command_as("SET_PROFILE_PC_LIMIT", r#"{"name":"Travel"}"#, true);
    assert!(bad_limit.contains("send the profile's limit"), "{bad_limit}");
    let switched = pipe.process_command_as("USE_PROFILE", r#"{"automatic":true}"#, true);
    assert!(switched.contains("\"automatic\":true"), "{switched}");
    let deleted = pipe.process_command_as("DELETE_PROFILE", r#"{"name":"Travel"}"#, true);
    assert!(deleted.contains("\"activeProfile\":\"Default\""), "{deleted}");
}

// ---- PC limit suggestion ----

#[test]
fn pc_limit_suggestion_rest_and_pipe_return_the_ninety_percent_shape() {
    let (_, router) = router_with(None);
    let unavailable = router.handle(req("GET", "/api/v1/pc-limit/suggestion", "", "", None));
    assert_eq!(unavailable.status_code, 503);
    assert!(unavailable.body.contains("stats unavailable"));

    let dir = temp_dir("suggest");
    let db = Arc::new(
        onl_service::storage::TrafficStatsDb::new(dir.join("traffic.db")).unwrap(),
    );
    let mut first = onl_core::models::TrafficUsageDelta::default();
    first.line_download_bytes_per_second = 1_000_000;
    first.line_upload_bytes_per_second = 200_000;
    db.record_usage(&first).unwrap();
    let mut second = onl_core::models::TrafficUsageDelta::default();
    second.line_download_bytes_per_second = 800_000;
    second.line_upload_bytes_per_second = 500_000;
    db.record_usage(&second).unwrap();
    let suggestion = db.suggest_pc_limit().unwrap();
    assert_eq!(suggestion.highest_download_bytes_per_second, 1_000_000);
    assert_eq!(suggestion.highest_upload_bytes_per_second, 500_000);
    assert_eq!(suggestion.download_bytes_per_second, 900_000);
    assert_eq!(suggestion.upload_bytes_per_second, 450_000);

    let backend = Arc::new(InMemoryBackend::new().with_stats(db));
    let router2 = RestApiRouter::new(
        backend.clone(),
        RestApiOptions::create(None, None, false, false),
    );
    let response = router2.handle(req("GET", "/api/v1/pc-limit/suggestion", "", "", None));
    assert_eq!(response.status_code, 200, "{}", response.body);
    let value = json(&response);
    assert_eq!(value["highestDownloadBytesPerSecond"], 1_000_000);
    assert_eq!(value["highestUploadBytesPerSecond"], 500_000);
    assert_eq!(value["downloadBytesPerSecond"], 900_000);
    assert_eq!(value["uploadBytesPerSecond"], 450_000);

    let pipe = PipeServer::new(backend);
    let reply = pipe.process_command_as("PC_LIMIT_SUGGESTION", "", false);
    let value: serde_json::Value = serde_json::from_str(&reply).unwrap();
    assert_eq!(value["downloadBytesPerSecond"], 900_000);
    assert_eq!(value["uploadBytesPerSecond"], 450_000);
    let _ = std::fs::remove_dir_all(&dir);
}

// ---- VirusTotal key ----

struct RecordingTransport {
    keys: Mutex<Vec<String>>,
}

impl onl_service::http_client::HttpTransport for RecordingTransport {
    fn send(
        &self,
        request: &onl_service::http_client::HttpRequest,
    ) -> Result<onl_service::http_client::HttpResponse, onl_service::http_client::HttpError> {
        let key = request
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("x-apikey"))
            .map(|(_, value)| value.clone())
            .unwrap_or_default();
        self.keys.lock().unwrap().push(key);
        Ok(onl_service::http_client::HttpResponse {
            status: 404,
            headers: vec![],
            body: vec![],
        })
    }
}

#[test]
fn virus_total_key_pipe_saves_clears_reports_status_and_verifier_uses_it() {
    use onl_service::security::{
        IProcessVerifier, MemoryVirusTotalKeyStore, VirusTotalKeySettings, VirusTotalOptions,
        VirusTotalVerifier,
    };
    const OLD_KEY: &str = "old-key-0123456789abcdef";
    const NEW_KEY: &str = "vt-key-0123456789abcdef";
    let store = Arc::new(MemoryVirusTotalKeyStore::new());
    let options = VirusTotalOptions::create(None, None, false, Duration::from_secs(3600));
    let settings = Arc::new(VirusTotalKeySettings::with_store(options.clone(), store.clone()));
    let backend = Arc::new(InMemoryBackend::new().with_virus_total_key_settings(settings));
    let pipe = PipeServer::new(backend.clone());
    let router = RestApiRouter::new(
        backend.clone(),
        RestApiOptions::create(None, Some("secret"), false, false),
    );

    let refused = pipe.process_command_as(
        "SET_VIRUSTOTAL_KEY",
        &format!(r#"{{"key":"{NEW_KEY}"}}"#),
        false,
    );
    assert!(refused.contains("admin required"), "{refused}");

    let saved = pipe.process_command_as(
        "SET_VIRUSTOTAL_KEY",
        &format!(r#"{{"key":"{NEW_KEY}"}}"#),
        true,
    );
    let value: serde_json::Value = serde_json::from_str(&saved).unwrap();
    assert_eq!(value["ok"], true);
    assert!(value["message"].as_str().unwrap().contains("from now on"), "{saved}");
    assert!(!saved.contains(NEW_KEY), "the key must not be echoed");
    assert_eq!(store.saved().as_deref(), Some(NEW_KEY));
    assert_eq!(options.current_api_key().as_deref(), Some(NEW_KEY));

    let status = router.handle(req("GET", "/api/v1/status", "", "", None));
    let value = json(&status);
    assert_eq!(value["virusTotalConfigured"], true);
    assert_eq!(value["virusTotalKeySaved"], true);
    assert_eq!(value["virusTotalKeyInEnvironment"], false);
    assert!(!status.body.contains(NEW_KEY));

    for (payload, why) in [
        (r#"{"key":"has a space"}"#, "no spaces"),
        (r#"{"key":" "}"#, "give a key"),
        ("{}", "give a key"),
        (r#"{"key":"unterminated"#, "invalid JSON"),
    ] {
        let reply = pipe.process_command_as("SET_VIRUSTOTAL_KEY", payload, true);
        assert!(reply.contains(why), "{payload}: {reply}");
        assert!(reply.contains("\"error\""), "{reply}");
        assert!(!reply.contains(NEW_KEY), "{reply}");
    }
    assert_eq!(options.current_api_key().as_deref(), Some(NEW_KEY));

    // The verifier reads the live key on its next lookup.
    let transport = Arc::new(RecordingTransport { keys: Mutex::new(Vec::new()) });
    let verifier = VirusTotalVerifier::with_transport(options.clone(), transport.clone());
    let file = std::env::temp_dir().join(format!("onl_vt_key_test_{}.bin", Uuid::new_v4()));
    std::fs::write(&file, b"sample").unwrap();
    let looked = verifier.verify_file(&file.to_string_lossy());
    assert_eq!(looked.status, onl_core::models::ProcessVerificationStatus::Unknown);
    assert_eq!(transport.keys.lock().unwrap().as_slice(), &[NEW_KEY.to_string()]);
    let _ = std::fs::remove_file(&file);

    let cleared = pipe.process_command_as("CLEAR_VIRUSTOTAL_KEY", "", true);
    let value: serde_json::Value = serde_json::from_str(&cleared).unwrap();
    assert_eq!(value["ok"], true);
    assert!(value["message"].as_str().unwrap().contains("Removed the saved VirusTotal key"), "{cleared}");
    assert!(store.saved().is_none());
    let status = json(&router.handle(req("GET", "/api/v1/status", "", "", None)));
    assert_eq!(status["virusTotalConfigured"], false);
    assert_eq!(status["virusTotalKeySaved"], false);
    let file2 = std::env::temp_dir().join(format!("onl_vt_key_test_{}.bin", Uuid::new_v4()));
    std::fs::write(&file2, b"sample").unwrap();
    let looked = verifier.verify_file(&file2.to_string_lossy());
    assert_eq!(looked.status, onl_core::models::ProcessVerificationStatus::NotConfigured);
    assert!(looked.error.as_deref().unwrap().contains("onl virustotal-key set"));
    let _ = std::fs::remove_file(&file2);

    // Clearing goes back to the environment key as the next start would.
    let env_options = VirusTotalOptions::create(
        Some(NEW_KEY),
        Some(OLD_KEY),
        false,
        Duration::from_secs(3600),
    );
    let env_store = Arc::new(MemoryVirusTotalKeyStore::with_saved(NEW_KEY));
    let env_settings = Arc::new(VirusTotalKeySettings::with_store(
        env_options.clone(),
        env_store.clone(),
    ));
    let env_backend = Arc::new(InMemoryBackend::new().with_virus_total_key_settings(env_settings));
    let env_pipe = PipeServer::new(env_backend);
    let reply = env_pipe.process_command_as("CLEAR_VIRUSTOTAL_KEY", "", true);
    assert!(reply.contains("every account on this PC can read it"), "{reply}");
    assert_eq!(env_options.current_api_key().as_deref(), Some(OLD_KEY));
    assert!(env_store.saved().is_none());
}
