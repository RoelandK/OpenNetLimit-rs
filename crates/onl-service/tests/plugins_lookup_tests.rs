use chrono::{DateTime, TimeZone, Utc};
use onl_core::models::{
    GeoIpStatus, ProcessVerificationStatus,
};
use onl_service::geo::{FreeIpApiGeoIpResolver, GeoIpOptions, IGeoIpResolver};
use onl_service::http_client::{
    HttpError, HttpRequest, HttpResponse, HttpTransport, SimpleHttpClient,
};
use onl_service::plugins::{PluginManager, PluginOptions};
use onl_service::security::{IProcessVerifier, VirusTotalOptions, VirusTotalVerifier};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;
use uuid::Uuid;

struct MockTransport {
    calls: Mutex<Vec<HttpRequest>>,
    responder: Box<dyn Fn(&HttpRequest) -> Result<HttpResponse, HttpError> + Send + Sync>,
}

impl MockTransport {
    fn new<F>(responder: F) -> Self
    where
        F: Fn(&HttpRequest) -> Result<HttpResponse, HttpError> + Send + Sync + 'static,
    {
        Self {
            calls: Mutex::new(Vec::new()),
            responder: Box::new(responder),
        }
    }
    fn calls(&self) -> Vec<HttpRequest> {
        self.calls.lock().unwrap().clone()
    }
}

impl HttpTransport for MockTransport {
    fn send(&self, request: &HttpRequest) -> Result<HttpResponse, HttpError> {
        self.calls.lock().unwrap().push(request.clone());
        (self.responder)(request)
    }
}

fn response(status: u16, body: &str) -> HttpResponse {
    HttpResponse {
        status,
        headers: vec![("content-type".into(), "application/json".into())],
        body: body.as_bytes().to_vec(),
    }
}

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

fn valid_manifest(id: &str) -> String {
    format!(
        r#"{{
          "id": "{id}",
          "name": "Alert Hook",
          "version": "1.0.0",
          "enabled": true,
          "eventSubscriptions": [ "alert.triggered" ],
          "webhookUrl": "https://203.0.113.1/hook"
        }}"#
    )
}

fn ok_plugins() -> Arc<MockTransport> {
    Arc::new(MockTransport::new(|_| Ok(response(200, "{}"))))
}

#[test]
fn plugin_reload_disabled_returns_empty() {
    let dir = TempDir::new("plugins_disabled");
    std::fs::write(dir.0.join("plugin.json"), valid_manifest("hook")).unwrap();
    let manager = PluginManager::with_transport(
        PluginOptions::default().enabled(false).plugin_directory(&dir.0),
        ok_plugins(),
    );
    assert!(manager.reload().is_empty());
}

#[test]
fn plugin_reload_loads_and_normalizes_valid_manifest() {
    let dir = TempDir::new("plugins_load");
    std::fs::write(dir.0.join("plugin.json"), valid_manifest("hook")).unwrap();
    std::fs::write(dir.0.join("ignored.txt"), "not a manifest").unwrap();
    std::fs::write(dir.0.join("bad.json"), r#"{"id":"bad plugin","eventSubscriptions":[],"webhookUrl":"file:///tmp/x"}"#).unwrap();
    std::fs::write(
        dir.0.join("local.json"),
        valid_manifest("local").replace("203.0.113.1", "127.0.0.1"),
    )
    .unwrap();
    std::fs::write(
        dir.0.join("localname.json"),
        valid_manifest("localname").replace("203.0.113.1", "printer.local"),
    )
    .unwrap();
    std::fs::write(dir.0.join("broken.json"), "{not json").unwrap();
    let manager = PluginManager::with_transport(
        PluginOptions::default().enabled(true).plugin_directory(&dir.0),
        ok_plugins(),
    );
    let plugins = manager.reload();
    assert_eq!(plugins.len(), 1, "{plugins:?}");
    assert_eq!(plugins[0].id, "hook");
    assert_eq!(plugins[0].name, "Alert Hook");
    assert!(plugins[0].enabled);
    assert_eq!(plugins[0].event_subscriptions, vec!["alert.triggered".to_string()]);
    // The API and pipe show only the scheme and host; a webhook's address works like a password.
    assert_eq!(plugins[0].webhook_url.as_deref(), Some("https://203.0.113.1"));
    assert!(plugins[0].webhook_path_hidden);
    assert_eq!(manager.get_plugins().len(), 1);

    // Manifest with missing optional fields gets defaults.
    let minimal = r#"{"id":"mini","eventSubscriptions":["*"],"webhookUrl":"https://hooks.example.com/x"}"#;
    std::fs::write(dir.0.join("mini.json"), minimal).unwrap();
    let plugins = manager.reload();
    let mini = plugins.iter().find(|p| p.id == "mini").unwrap();
    assert_eq!(mini.version, "1.0.0");
    assert_eq!(mini.name, "mini");
    assert!(mini.enabled);

    let normalized = PluginManager::normalize(onl_core::models::PluginManifest {
        id: " hook ".into(),
        name: " ".into(),
        version: " ".into(),
        enabled: true,
        event_subscriptions: vec![" Alert.Triggered ".into(), "alert.triggered".into(), " ".into(), "*".into()],
        webhook_url: Some("  https://hooks.example.com/x  ".into()),
        webhook_path_hidden: false,
    });
    assert_eq!(normalized.id, "hook");
    assert_eq!(normalized.name, "hook");
    assert_eq!(normalized.version, "1.0.0");
    assert_eq!(normalized.event_subscriptions, vec!["Alert.Triggered".to_string(), "*".to_string()]);
    assert_eq!(normalized.webhook_url.as_deref(), Some("https://hooks.example.com/x"));
}

#[test]
fn plugin_private_and_reserved_targets() {
    for host in [
        "localhost",
        "api.localhost",
        "printer.local",
        "metadata.internal",
        "box.localdomain",
        "ip6-localhost",
        "localhost.",
        "127.0.0.1",
        "0.0.0.0",
        "10.0.0.1",
        "100.64.0.1",
        "169.254.169.254",
        "172.16.0.1",
        "192.168.1.1",
        "::1",
        "::",
        "::ffff:127.0.0.1",
        "fc00::1",
        "fe80::1",
        "64:ff9b::10.0.0.1",
        "192.0.0.8",
        "198.18.0.1",
        "198.19.255.1",
        "::10.0.0.1",
        "::ffff:0:10.0.0.1",
        "100::1",
        "2001:0:4136:e378::1",
        "2002:7f00:1::1",
        "2002:c0a8:101::1",
        "",
        "   ",
    ] {
        assert!(PluginManager::is_private_or_loopback(host), "{host} should be disallowed");
    }
    for host in [
        "203.0.113.1",
        "hooks.slack.com",
        "2001:db8::1",
        "198.20.0.1",
        "192.0.1.1",
        "2002:cb00:7101::1",
    ] {
        assert!(!PluginManager::is_private_or_loopback(host), "{host} should be allowed");
    }
}

#[test]
fn plugin_dispatch_posts_envelope_only_to_subscribers() {
    let dir = TempDir::new("plugins_dispatch");
    std::fs::write(dir.0.join("plugin.json"), valid_manifest("hook")).unwrap();
    let transport = ok_plugins();
    let manager = PluginManager::with_transport(
        PluginOptions::default().enabled(true).plugin_directory(&dir.0),
        transport.clone(),
    );
    manager.reload();

    let payload = serde_json::json!({"processName":"chrome"});
    manager.dispatch("alert.triggered", Some(&payload));
    let calls = transport.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].method, "POST");
    assert_eq!(calls[0].url, "https://203.0.113.1/hook");
    assert!(calls[0]
        .headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("content-type") && v.contains("application/json")));
    let body: serde_json::Value = serde_json::from_slice(calls[0].body.as_ref().unwrap()).unwrap();
    assert_eq!(body["pluginId"], "hook");
    assert_eq!(body["eventType"], "alert.triggered");
    assert_eq!(body["payload"]["processName"], "chrome");
    assert!(body["timestamp"].is_string());

    // Case-insensitive and wildcard subscriptions.
    manager.dispatch("ALERT.TRIGGERED", Some(&serde_json::json!({})));
    assert_eq!(transport.calls().len(), 2);
    manager.dispatch("geoip.resolved", Some(&serde_json::json!({"ip":"8.8.8.8"})));
    assert_eq!(transport.calls().len(), 2);
}

#[test]
fn plugin_dispatch_failure_or_timeout_does_not_stop_the_next_plugin() {
    let dir = TempDir::new("plugins_timeout");
    std::fs::write(dir.0.join("a.json"), valid_manifest("first")).unwrap();
    std::fs::write(dir.0.join("b.json"), valid_manifest("second")).unwrap();
    let calls = Arc::new(Mutex::new(0usize));
    let counter = calls.clone();
    let transport = Arc::new(MockTransport::new(move |_| {
        let mut n = counter.lock().unwrap();
        *n += 1;
        if *n == 1 {
            Err(HttpError::Timeout)
        } else {
            Ok(response(200, "{}"))
        }
    }));
    let manager = PluginManager::with_transport(
        PluginOptions::default().enabled(true).plugin_directory(&dir.0),
        transport,
    );
    manager.reload();
    manager.dispatch("alert.triggered", None);
    assert_eq!(*calls.lock().unwrap(), 2);
}

#[test]
fn plugin_dispatch_disabled_does_nothing_and_stop_on_503_continues() {
    let dir = TempDir::new("plugins_dispatch_disabled");
    std::fs::write(dir.0.join("plugin.json"), valid_manifest("hook")).unwrap();
    let transport = ok_plugins();
    let manager = PluginManager::with_transport(
        PluginOptions::default().enabled(false).plugin_directory(&dir.0),
        transport.clone(),
    );
    assert!(manager.reload().is_empty());
    manager.dispatch("alert.triggered", None);
    assert!(transport.calls().is_empty());

    let transport = Arc::new(MockTransport::new(|_| Ok(response(500, "nope"))));
    let manager = PluginManager::with_transport(
        PluginOptions::default().enabled(true).plugin_directory(&dir.0),
        transport.clone(),
    );
    manager.reload();
    manager.dispatch("alert.triggered", None);
    assert_eq!(transport.calls().len(), 1);
}

#[test]
fn safe_http_client_blocks_names_with_any_local_address() {
    let client = PluginManager::create_safe_http_client();
    let resolver: Arc<dyn Fn(&str) -> Result<Vec<IpAddr>, String> + Send + Sync> = Arc::new(|_| {
        Ok(vec![
            "203.0.113.5".parse().unwrap(),
            "127.0.0.1".parse().unwrap(),
        ])
    });
    let client = client.with_resolver(resolver);
    let err = client.resolve_checked("hooks.example.com").unwrap_err();
    assert!(matches!(err, HttpError::DisallowedAddress(_)));
    assert!(err.to_string().contains("disallowed"), "{err}");

    let empty: Arc<dyn Fn(&str) -> Result<Vec<IpAddr>, String> + Send + Sync> =
        Arc::new(|_| Ok(vec![]));
    let client = SimpleHttpClient::new()
        .with_address_policy(Arc::new(|ip| !PluginManager::is_disallowed_address(*ip)))
        .with_resolver(empty);
    let err = client.resolve_checked("hooks.example.com").unwrap_err();
    assert!(matches!(err, HttpError::Resolve(_)));
    assert!(err.to_string().contains("did not resolve"), "{err}");
}

#[test]
fn safe_http_client_refuses_local_literal_without_lookup() {
    let resolver: Arc<dyn Fn(&str) -> Result<Vec<IpAddr>, String> + Send + Sync> =
        Arc::new(|_| panic!("must not resolve a literal IP"));
    let client = PluginManager::create_safe_http_client().with_resolver(resolver);
    let err = client.resolve_checked("127.0.0.1").unwrap_err();
    assert!(err.to_string().contains("disallowed"), "{err}");
}

fn one_shot_server(response: &'static [u8]) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 8192];
        let _ = stream.read(&mut buf);
        let _ = stream.write_all(response);
        let _ = stream.flush();
    });
    (addr, handle)
}

#[test]
fn simple_http_client_parses_content_length_and_chunked_responses() {
    let (addr, server) = one_shot_server(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}",
    );
    let client = SimpleHttpClient::new();
    let request = HttpRequest::new("GET", format!("http://{addr}/api/json/8.8.8.8"), Duration::from_secs(3));
    let response = client.send(&request).unwrap();
    assert_eq!(response.status, 200);
    assert_eq!(response.text_lossy(), "{\"ok\":true}");
    assert_eq!(response.header("content-type"), Some("application/json"));
    server.join().unwrap();

    let (addr, server) = one_shot_server(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n",
    );
    let request = HttpRequest::new("GET", format!("http://{addr}/x"), Duration::from_secs(3));
    let response = client.send(&request).unwrap();
    assert_eq!(response.text_lossy(), "Wikipedia");
    server.join().unwrap();
}

#[test]
fn simple_http_client_returns_redirect_status_without_following_and_sends_body() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 8192];
        let n = stream.read(&mut buf).unwrap();
        let request = String::from_utf8_lossy(&buf[..n]).into_owned();
        let _ = stream.write_all(
            b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/other\r\nContent-Length: 0\r\n\r\n",
        );
        request
    });
    let client = SimpleHttpClient::new();
    let request = HttpRequest::new("POST", format!("http://{addr}/hook"), Duration::from_secs(3))
        .header("Content-Type", "application/json")
        .header("X-Test", "one")
        .body(b"{\"a\":1}".to_vec());
    let response = client.send(&request).unwrap();
    assert_eq!(response.status, 302);
    let seen = server.join().unwrap();
    assert!(seen.starts_with("POST /hook HTTP/1.1\r\n"), "{seen}");
    assert!(seen.contains("Content-Type: application/json\r\n"), "{seen}");
    assert!(seen.contains("X-Test: one\r\n"), "{seen}");
    assert!(seen.contains("Content-Length: 7\r\n"), "{seen}");
    assert!(seen.ends_with("{\"a\":1}"), "{seen}");
}

#[test]
fn simple_http_client_times_out_and_reports_refused_connections() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 1024];
        let _ = stream.read(&mut buf);
        std::thread::sleep(Duration::from_millis(600));
        drop(stream);
    });
    let client = SimpleHttpClient::new();
    let request = HttpRequest::new("GET", format!("http://{addr}/"), Duration::from_millis(150));
    let err = client.send(&request).unwrap_err();
    assert_eq!(err, HttpError::Timeout);
    server.join().unwrap();

    // Bind then drop to get a port that is almost certainly refusing connections.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let closed_addr = listener.local_addr().unwrap();
    drop(listener);
    // Windows retries a refused loopback connect for about two seconds before reporting it.
    let request = HttpRequest::new("GET", format!("http://{closed_addr}/"), Duration::from_millis(8000));
    let err = client.send(&request).unwrap_err();
    assert!(matches!(err, HttpError::Connect(_)), "{err:?}");
}

#[test]
fn geoip_disabled_and_private_addresses_never_call_provider() {
    let transport = Arc::new(MockTransport::new(|_| panic!("must not call")));
    let resolver = FreeIpApiGeoIpResolver::with_transport(
        GeoIpOptions::default().enabled(false),
        transport.clone(),
    );
    let result = resolver.resolve("8.8.8.8".parse().unwrap());
    assert_eq!(result.status, GeoIpStatus::Disabled);
    assert_eq!(result.error.as_deref(), Some("GeoIP lookup is disabled"));
    assert!(transport.calls().is_empty());

    let resolver = FreeIpApiGeoIpResolver::with_transport(
        GeoIpOptions::default().enabled(true),
        transport.clone(),
    );
    for ip in [
        "127.0.0.1",
        "0.0.0.1",
        "10.1.2.3",
        "100.64.0.1",
        "172.16.0.1",
        "192.168.1.5",
        "169.254.1.2",
        "224.0.0.1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.5",
        "fd00::1",
        "fe80::1",
        "64:ff9b::10.0.0.1",
        "::1",
    ] {
        let result = resolver.resolve(ip.parse().unwrap());
        assert_eq!(result.status, GeoIpStatus::PrivateAddress, "{ip}");
        assert_eq!(result.error.as_deref(), Some("Non-public address"));
    }
    assert!(transport.calls().is_empty());
}

#[test]
fn geoip_parses_response_and_uses_cache() {
    let now = Arc::new(Mutex::new(Utc.with_ymd_and_hms(2026, 12, 19, 12, 0, 0).unwrap()));
    let clock_now = now.clone();
    let transport = Arc::new(MockTransport::new(|_| {
        Ok(response(
            200,
            r#"{
              "ipAddress": "8.8.8.8",
              "countryName": "United States",
              "countryCode": "US",
              "regionName": "California",
              "cityName": "Mountain View",
              "latitude": 37.386,
              "longitude": -122.0838,
              "timeZone": "America/Los_Angeles",
              "asn": "AS15169",
              "asnOrganization": "Google LLC"
            }"#,
        ))
    }));
    let resolver = FreeIpApiGeoIpResolver::with_clock(
        GeoIpOptions::default().enabled(true).cache_duration(Duration::from_secs(3600)),
        transport.clone(),
        Box::new(move || *clock_now.lock().unwrap()),
    );
    let first = resolver.resolve("8.8.8.8".parse().unwrap());
    assert_eq!(first.status, GeoIpStatus::Located);
    assert_eq!(first.country_name.as_deref(), Some("United States"));
    assert_eq!(first.country_code.as_deref(), Some("US"));
    assert_eq!(first.region_name.as_deref(), Some("California"));
    assert_eq!(first.city_name.as_deref(), Some("Mountain View"));
    assert_eq!(first.latitude, Some(37.386));
    assert_eq!(first.longitude, Some(-122.0838));
    assert_eq!(first.time_zone.as_deref(), Some("America/Los_Angeles"));
    assert_eq!(first.asn.as_deref(), Some("AS15169"));
    assert_eq!(first.organization.as_deref(), Some("Google LLC"));
    assert!(!first.from_cache);
    let calls = transport.calls();
    assert_eq!(calls.len(), 1);
    assert!(calls[0].url.ends_with("/8.8.8.8"), "{}", calls[0].url);
    assert_eq!(calls[0].method, "GET");

    let second = resolver.resolve("8.8.8.8".parse().unwrap());
    assert!(second.from_cache);
    assert_eq!(transport.calls().len(), 1);
    assert!(resolver.get_cached("8.8.8.8".parse().unwrap()).is_some());
    assert_eq!(resolver.get_cached_results().len(), 1);

    // After the TTL the provider is asked again.
    *now.lock().unwrap() = Utc.with_ymd_and_hms(2026, 12, 19, 14, 0, 0).unwrap();
    let third = resolver.resolve("8.8.8.8".parse().unwrap());
    assert!(!third.from_cache);
    assert_eq!(transport.calls().len(), 2);
}

#[test]
fn geoip_maps_errors_and_normalizes_ipv6_endpoints() {
    let transport = Arc::new(MockTransport::new(|req| {
        if req.url.contains("8.8.4.4") {
            Ok(response(500, "oops"))
        } else if req.url.contains("1.1.1.1") {
            Ok(response(200, r#"{"success":false,"message":"reserved range"}"#))
        } else if req.url.contains("9.9.9.9") {
            Err(HttpError::Timeout)
        } else if req.url.contains("208.67.222.222") {
            Err(HttpError::Connect("refused".into()))
        } else {
            Ok(response(200, r#"{"country":"Canada","countryCode":"CA","lat":45.0,"lon":-75.0,"org":"Example"}"#))
        }
    }));
    let resolver = FreeIpApiGeoIpResolver::with_transport(
        GeoIpOptions::default().enabled(true),
        transport.clone(),
    );
    assert_eq!(resolver.resolve("8.8.4.4".parse().unwrap()).error.as_deref(), Some("GeoIP provider returned 500"));
    let failed = resolver.resolve("1.1.1.1".parse().unwrap());
    assert_eq!(failed.status, GeoIpStatus::Error);
    assert_eq!(failed.error.as_deref(), Some("reserved range"));
    assert!(resolver
        .resolve("9.9.9.9".parse().unwrap())
        .error
        .as_deref()
        .unwrap()
        .contains("in time"));
    let refused = resolver.resolve("208.67.222.222".parse().unwrap());
    assert_eq!(refused.status, GeoIpStatus::Error);
    assert!(refused.error.as_deref().unwrap().contains("refused"));

    // Fallback field names and IPv4-mapped normalization.
    let mapped = resolver.resolve("::ffff:8.8.8.8".parse().unwrap());
    assert_eq!(mapped.status, GeoIpStatus::Located);
    assert_eq!(mapped.country_name.as_deref(), Some("Canada"));
    assert_eq!(mapped.latitude, Some(45.0));
    assert_eq!(mapped.organization.as_deref(), Some("Example"));
    let last = transport.calls().pop().unwrap();
    assert!(last.url.ends_with("/8.8.8.8"), "{}", last.url);

    let public_v6 = resolver.resolve("2001:4860:4860::8888".parse().unwrap());
    assert_eq!(public_v6.status, GeoIpStatus::Located);
    let last = transport.calls().pop().unwrap();
    assert!(last.url.ends_with("/2001%3A4860%3A4860%3A%3A8888"), "{}", last.url);
}

#[test]
fn virustotal_without_key_and_missing_file_and_bad_paths() {
    let transport = Arc::new(MockTransport::new(|_| panic!("must not call")));
    let verifier = VirusTotalVerifier::with_transport(VirusTotalOptions::default(), transport.clone());
    let result = verifier.verify_file("C:\\Windows\\notepad.exe");
    assert_eq!(result.status, ProcessVerificationStatus::NotConfigured);
    assert!(result.error.as_deref().unwrap().contains("OPENNETLIMIT_VIRUSTOTAL_API_KEY"));

    let verifier = VirusTotalVerifier::with_transport(
        VirusTotalOptions::default().api_key("key"),
        transport.clone(),
    );
    let missing = std::env::temp_dir().join(format!("onl_vt_missing_{}.exe", Uuid::new_v4()));
    let result = verifier.verify_file(&missing.to_string_lossy());
    assert_eq!(result.status, ProcessVerificationStatus::FileNotFound);

    for path in [
        r"\\attacker\share\evil.exe",
        "//attacker/share/evil.exe",
        r"\\.\PhysicalDrive0",
        r"\\?\C:\Windows\System32\cmd.exe",
        r"\??\C:\Windows\System32\cmd.exe",
        r"relative\path.exe",
    ] {
        let result = verifier.verify_file(path);
        assert_eq!(result.status, ProcessVerificationStatus::AccessDenied, "{path}");
    }
    let empty = verifier.verify_file("   ");
    assert_eq!(empty.status, ProcessVerificationStatus::FileNotFound);
    assert!(transport.calls().is_empty());
}

#[test]
fn virustotal_queries_by_hash_parses_report_and_caches() {
    let temp = TempDir::new("vt_file");
    let file = temp.0.join("sample.exe");
    std::fs::write(&file, b"known content").unwrap();
    let expected_hash = VirusTotalVerifier::compute_sha256(&file).unwrap();
    let now = Arc::new(Mutex::new(Utc.with_ymd_and_hms(2026, 12, 19, 12, 0, 0).unwrap()));
    let clock_now = now.clone();
    let transport = Arc::new(MockTransport::new(|_| {
        Ok(response(
            200,
            r#"{
              "data": {
                "attributes": {
                  "last_analysis_stats": {
                    "harmless": 70,
                    "malicious": 1,
                    "suspicious": 2,
                    "undetected": 5,
                    "timeout": 0
                  }
                }
              }
            }"#,
        ))
    }));
    let verifier = VirusTotalVerifier::with_clock(
        VirusTotalOptions::default().api_key("key").cache_duration(Duration::from_secs(3600)),
        transport.clone(),
        Box::new(move || *clock_now.lock().unwrap()),
    );
    let path = file.to_string_lossy().to_string();
    let result = verifier.verify_file(&path);
    assert_eq!(result.status, ProcessVerificationStatus::Malicious);
    assert_eq!(result.malicious, 1);
    assert_eq!(result.suspicious, 2);
    assert_eq!(result.harmless, 70);
    assert_eq!(result.undetected, 5);
    assert_eq!(result.timeout, 0);
    assert_eq!(result.sha256.as_deref(), Some(expected_hash.as_str()));
    assert_eq!(result.summary.as_deref(), Some("1 malicious, 2 suspicious, 70 harmless"));
    assert_eq!(
        result.permalink.as_deref(),
        Some(format!("https://www.virustotal.com/gui/file/{expected_hash}").as_str())
    );
    assert!(!result.from_cache);
    let calls = transport.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].method, "GET");
    assert!(calls[0].url.ends_with(&format!("/files/{expected_hash}")), "{}", calls[0].url);
    assert!(calls[0]
        .headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("x-apikey") && v == "key"));

    let second = verifier.verify_file(&path);
    assert!(second.from_cache);
    assert_eq!(transport.calls().len(), 1);
    assert_eq!(verifier.get_cached_results().len(), 1);

    // TTL expiry asks again.
    *now.lock().unwrap() = Utc.with_ymd_and_hms(2026, 12, 19, 14, 0, 0).unwrap();
    assert!(!verifier.verify_file(&path).from_cache);
    assert_eq!(transport.calls().len(), 2);
}

#[test]
fn virustotal_unknown_hash_is_cached_and_status_classification() {
    let temp = TempDir::new("vt_unknown");
    let file = temp.0.join("sample.bin");
    std::fs::write(&file, b"cache me").unwrap();
    let path = file.to_string_lossy().to_string();

    let transport = Arc::new(MockTransport::new(|_| Ok(response(404, ""))));
    let verifier = VirusTotalVerifier::with_transport(
        VirusTotalOptions::default().api_key("key").cache_duration(Duration::from_secs(3600)),
        transport.clone(),
    );
    let first = verifier.verify_file(&path);
    assert_eq!(first.status, ProcessVerificationStatus::Unknown);
    assert_eq!(first.summary.as_deref(), Some("No VirusTotal report for this hash"));
    assert!(first.permalink.as_deref().unwrap().starts_with("https://www.virustotal.com/gui/file/"));
    let second = verifier.verify_file(&path);
    assert!(second.from_cache);
    assert_eq!(transport.calls().len(), 1);

    let classify = |stats: &str| -> ProcessVerificationStatus {
        let responder = stats.to_string();
        let transport = Arc::new(MockTransport::new(move |_| {
            Ok(response(200, &format!(r#"{{"data":{{"attributes":{{"last_analysis_stats":{responder}}}}}}}"#)))
        }));
        let verifier = VirusTotalVerifier::with_transport(
            VirusTotalOptions::default().api_key("key"),
            transport,
        );
        verifier.verify_file(&path).status
    };
    assert_eq!(classify(r#"{"harmless":0,"malicious":0,"suspicious":1}"#), ProcessVerificationStatus::Suspicious);
    assert_eq!(classify(r#"{"harmless":3,"malicious":0,"suspicious":0}"#), ProcessVerificationStatus::Clean);
    assert_eq!(classify(r#"{"undetected":2}"#), ProcessVerificationStatus::Clean);
    assert_eq!(classify(r#"{"harmless":0,"malicious":0,"suspicious":0,"undetected":0}"#), ProcessVerificationStatus::Unknown);
}

#[test]
fn virustotal_errors_timeouts_and_bad_json() {
    let temp = TempDir::new("vt_errors");
    let file = temp.0.join("sample.bin");
    std::fs::write(&file, b"slow lookup").unwrap();
    let path = file.to_string_lossy().to_string();

    let make = |responder: Box<dyn Fn(&HttpRequest) -> Result<HttpResponse, HttpError> + Send + Sync>| {
        VirusTotalVerifier::with_transport(
            VirusTotalOptions::default().api_key("key"),
            Arc::new(MockTransport::new(responder)),
        )
    };
    let rate = make(Box::new(|_| Ok(response(429, "")))).verify_file(&path);
    assert_eq!(rate.status, ProcessVerificationStatus::Error);
    assert_eq!(rate.error.as_deref(), Some("VirusTotal rate limit exceeded"));
    assert!(rate.sha256.is_some());

    let server = make(Box::new(|_| Ok(response(503, "")))).verify_file(&path);
    assert_eq!(server.status, ProcessVerificationStatus::Error);
    assert_eq!(server.error.as_deref(), Some("VirusTotal returned 503"));

    let timeout = make(Box::new(|_| Err(HttpError::Timeout))).verify_file(&path);
    assert_eq!(timeout.status, ProcessVerificationStatus::Error);
    assert!(timeout.error.as_deref().unwrap().contains("in time"));

    let bad_json = make(Box::new(|_| Ok(response(200, "{not json")))).verify_file(&path);
    assert_eq!(bad_json.status, ProcessVerificationStatus::Error);
    assert!(bad_json.error.as_deref().unwrap().contains("invalid JSON"));

    let missing_stats = make(Box::new(|_| Ok(response(200, r#"{"data":{}}"#)))).verify_file(&path);
    assert_eq!(missing_stats.status, ProcessVerificationStatus::Error);
    assert!(missing_stats.error.is_some());
}

#[test]
fn virustotal_sha256_known_vector_and_bad_path_helper() {
    let temp = TempDir::new("vt_hash");
    let file = temp.0.join("hello.bin");
    std::fs::write(&file, b"hello").unwrap();
    assert_eq!(
        VirusTotalVerifier::compute_sha256(&file).unwrap(),
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    );
    assert!(VirusTotalVerifier::try_validate_local_path(&file.to_string_lossy()).is_ok());
    assert!(VirusTotalVerifier::try_validate_local_path(r"\\server\share\x.exe").is_err());
}

#[allow(dead_code)]
fn _keep(_: DateTime<Utc>, _: TcpStream) {}
