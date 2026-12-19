use onl_service::api::rest_client_limits::TickFn;
use onl_service::api::{
    BodyReadError, RestApiOptions, RestApiRequest, RestApiResponse, RestApiRouter, RestApiServer,
    RestClientLimits,
};
use onl_service::backend::{InMemoryBackend, ServiceBackend};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

struct Harness {
    backend: Arc<InMemoryBackend>,
    #[allow(dead_code)]
    router: Arc<RestApiRouter>,
    server: Arc<RestApiServer>,
    clock: Arc<Mutex<i64>>,
    made: Arc<AtomicUsize>,
}

impl Harness {
    fn new() -> Self {
        Self::with_max_clients(4096)
    }

    fn with_max_clients(max_clients: usize) -> Self {
        let clock = Arc::new(Mutex::new(0i64));
        let made = Arc::new(AtomicUsize::new(0));
        let backend = Arc::new(InMemoryBackend::new());
        let options = RestApiOptions::create(None, Some("secret"), false, false);
        let router = Arc::new(RestApiRouter::new(backend.clone(), options.clone()));
        let tick: TickFn = {
            let clock = clock.clone();
            Arc::new(move || *clock.lock().unwrap())
        };
        let new_limits: Arc<dyn Fn() -> RestClientLimits + Send + Sync> = {
            let clock = clock.clone();
            let made = made.clone();
            Arc::new(move || {
                made.fetch_add(1, Ordering::SeqCst);
                let tick: TickFn = {
                    let clock = clock.clone();
                    Arc::new(move || *clock.lock().unwrap())
                };
                RestClientLimits::with_clock(tick)
            })
        };
        let server = Arc::new(
            RestApiServer::with_clock(router.clone(), options, new_limits, tick, None)
                .with_max_clients(max_clients),
        );
        Self {
            backend,
            router,
            server,
            clock,
            made,
        }
    }

    fn advance(&self, ms: i64) {
        *self.clock.lock().unwrap() += ms;
    }

    fn refill(&self) {
        self.server.refill_all();
    }
}

fn send(
    server: &Arc<RestApiServer>,
    method: &str,
    path: &str,
    body: &str,
    key: Option<&str>,
    client: &str,
) -> RestApiResponse {
    let head = RestApiRequest::new(
        method,
        path,
        "",
        "",
        client == "127.0.0.1" || client == "loopback",
        key.map(str::to_string),
    );
    let body_owned = body.to_string();
    server
        .handle_request(client, head, || Ok(body_owned))
        .unwrap()
}

fn add_rule(
    server: &Arc<RestApiServer>,
    n: usize,
    key: Option<&str>,
    client: &str,
) -> RestApiResponse {
    send(
        server,
        "POST",
        "/api/v1/rules",
        &format!(r#"{{"processName":"app{n}"}}"#),
        key,
        client,
    )
}

fn read_status(server: &Arc<RestApiServer>, key: Option<&str>) -> RestApiResponse {
    send(server, "GET", "/api/v1/status", "", key, "127.0.0.1")
}

fn spawn_rule_add(
    server: &Arc<RestApiServer>,
    n: usize,
    key: Option<&'static str>,
    client: &'static str,
    rx: Option<mpsc::Receiver<String>>,
) -> std::thread::JoinHandle<Result<RestApiResponse, BodyReadError>> {
    let server = server.clone();
    std::thread::spawn(move || {
        let head = RestApiRequest::new(
            "POST",
            "/api/v1/rules",
            "",
            "",
            client == "127.0.0.1",
            key.map(str::to_string),
        );
        server.handle_request(client, head, || match rx {
            Some(rx) => Ok(rx.recv().unwrap()),
            None => Ok(format!(r#"{{"processName":"next{n}"}}"#)),
        })
    })
}

#[test]
fn fifty_rule_adds_in_a_row_are_all_taken() {
    let h = Harness::new();
    for i in 0..50 {
        let response = add_rule(&h.server, i, Some("secret"), "127.0.0.1");
        assert_eq!(response.status_code, 201, "{}", response.body);
    }
    assert_eq!(h.backend.rules().len(), 50);
}

#[test]
fn request_past_burst_waits_for_turn_and_refill_releases_it() {
    let h = Harness::new();
    for _ in 0..100 {
        assert_eq!(read_status(&h.server, None).status_code, 200);
    }
    let server = h.server.clone();
    let waiting = std::thread::spawn(move || read_status(&server, None));
    std::thread::sleep(Duration::from_millis(80));
    assert!(!waiting.is_finished(), "must wait for a refill");
    h.advance(250);
    h.refill();
    let response = waiting.join().unwrap();
    assert_eq!(response.status_code, 200, "{}", response.body);
}

#[test]
fn request_past_waiting_line_is_refused_with_retry_after() {
    let h = Harness::new();
    for _ in 0..100 {
        assert_eq!(read_status(&h.server, None).status_code, 200);
    }
    let mut waiting = Vec::new();
    for _ in 0..100 {
        let server = h.server.clone();
        waiting.push(std::thread::spawn(move || read_status(&server, None)));
    }
    // Give the waiters time to queue on the condvar.
    std::thread::sleep(Duration::from_millis(100));
    let refused = read_status(&h.server, None);
    assert_eq!(refused.status_code, 429);
    assert!(refused.body.contains("waiting"), "{}", refused.body);
    assert_eq!(refused.retry_after_seconds, Some(1));
    assert!(waiting.iter().all(|w| !w.is_finished()));

    // Unblock everyone so the test threads finish cleanly.
    h.advance(120_000);
    h.refill();
    for handle in waiting {
        assert_eq!(handle.join().unwrap().status_code, 200);
    }
}

#[test]
fn one_callers_slow_bodies_hold_only_sixteen_handlers_and_next_waits() {
    let h = Harness::new();
    let mut senders = Vec::new();
    let mut slow = Vec::new();
    for i in 0..16 {
        let (tx, rx) = mpsc::channel::<String>();
        senders.push(tx);
        slow.push(spawn_rule_add(&h.server, i, Some("secret"), "127.0.0.1", Some(rx)));
    }
    // Wait until all 16 have taken a handler and are waiting on their bodies.
    std::thread::sleep(Duration::from_millis(100));
    let next = spawn_rule_add(&h.server, 100, Some("secret"), "127.0.0.1", None);
    std::thread::sleep(Duration::from_millis(80));
    assert!(!next.is_finished(), "17th request waits for a handler");
    senders[0].send(r#"{"processName":"slow"}"#.to_string()).unwrap();
    let response = next.join().unwrap().unwrap();
    assert_eq!(response.status_code, 201, "{}", response.body);
    let first = slow.remove(0);
    assert_eq!(first.join().unwrap().unwrap().status_code, 201);
    for sender in senders.iter().skip(1) {
        sender.send(r#"{"processName":"slow"}"#.to_string()).unwrap();
    }
    for handle in slow.into_iter() {
        assert_eq!(handle.join().unwrap().unwrap().status_code, 201);
    }
    let names: Vec<String> = h
        .backend
        .rules()
        .into_iter()
        .filter_map(|r| r.process_name)
        .collect();
    assert!(names.contains(&"next100".to_string()));
    assert!(names.contains(&"slow".to_string()));
}

#[test]
fn one_callers_slow_bodies_do_not_hold_up_another_caller() {
    let h = Harness::new();
    let mut senders = Vec::new();
    let mut slow = Vec::new();
    for i in 0..16 {
        let (tx, rx) = mpsc::channel::<String>();
        senders.push(tx);
        slow.push(spawn_rule_add(&h.server, i, Some("secret"), "192.168.1.20", Some(rx)));
    }
    std::thread::sleep(Duration::from_millis(100));
    let response = add_rule(&h.server, 77, Some("secret"), "192.168.1.30");
    assert_eq!(response.status_code, 201, "{}", response.body);
    for (sender, handle) in senders.iter().zip(slow.into_iter()) {
        sender.send(r#"{"processName":"slow"}"#.to_string()).unwrap();
        assert_eq!(handle.join().unwrap().unwrap().status_code, 201);
    }
}

#[test]
fn ten_wrong_keys_shut_out_even_the_right_one_until_a_try_comes_back() {
    let h = Harness::new();
    for i in 0..10 {
        assert_eq!(add_rule(&h.server, i, Some("guess"), "127.0.0.1").status_code, 401);
    }
    let shut_out = add_rule(&h.server, 100, Some("secret"), "127.0.0.1");
    assert_eq!(shut_out.status_code, 429);
    assert!(shut_out.body.contains("wrong api keys"), "{}", shut_out.body);
    assert_eq!(shut_out.retry_after_seconds, Some(6));
    h.advance(6000);
    let back = add_rule(&h.server, 101, Some("secret"), "127.0.0.1");
    assert_eq!(back.status_code, 201, "{}", back.body);
    let rules = h.backend.rules();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].process_name.as_deref(), Some("app101"));
}

#[test]
fn wrong_keys_sent_all_at_once_still_get_only_ten_and_no_body_is_read() {
    let h = Harness::new();
    let any_body_read = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::new();
    for i in 0..20 {
        let server = h.server.clone();
        let flag = any_body_read.clone();
        handles.push(std::thread::spawn(move || {
            let head = RestApiRequest::new(
                "POST",
                "/api/v1/rules",
                "",
                "",
                true,
                Some(format!("guess{i}")),
            );
            server
                .handle_request("127.0.0.1", head, || {
                    flag.store(true, Ordering::SeqCst);
                    Ok(String::new())
                })
                .unwrap()
                .status_code
        }));
    }
    let statuses: Vec<u16> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(statuses.iter().filter(|s| **s == 401).count(), 10);
    assert_eq!(statuses.iter().filter(|s| **s == 429).count(), 10);
    assert!(!any_body_read.load(Ordering::SeqCst));
    assert!(h.backend.rules().is_empty());
}

#[test]
fn quiet_client_still_has_only_ten_tries() {
    let h = Harness::new();
    assert_eq!(add_rule(&h.server, 0, Some("secret"), "127.0.0.1").status_code, 201);
    h.advance(10 * 60 * 1000);
    for i in 0..10 {
        assert_eq!(add_rule(&h.server, i, Some("guess"), "127.0.0.1").status_code, 401);
    }
    assert_eq!(add_rule(&h.server, 0, Some("guess"), "127.0.0.1").status_code, 429);
}

#[test]
fn right_keys_leave_wrong_key_budget_alone() {
    let h = Harness::new();
    for i in 0..30 {
        assert_eq!(add_rule(&h.server, i, Some("secret"), "127.0.0.1").status_code, 201);
    }
    for i in 0..10 {
        assert_eq!(add_rule(&h.server, i, Some("guess"), "127.0.0.1").status_code, 401);
    }
    assert_eq!(add_rule(&h.server, 0, Some("guess"), "127.0.0.1").status_code, 429);
}

#[test]
fn missing_keys_from_another_pc_do_not_cost_a_try() {
    let h = Harness::new();
    for i in 0..30 {
        assert_eq!(add_rule(&h.server, i, None, "192.168.1.20").status_code, 401);
    }
    assert_eq!(add_rule(&h.server, 0, Some("secret"), "192.168.1.20").status_code, 201);
}

#[test]
fn wrong_key_shutout_does_not_block_keyless_reads_but_blocks_keyed_ones() {
    let h = Harness::new();
    for i in 0..10 {
        assert_eq!(add_rule(&h.server, i, Some("guess"), "127.0.0.1").status_code, 401);
    }
    assert_eq!(read_status(&h.server, None).status_code, 200);
    assert_eq!(read_status(&h.server, Some("secret")).status_code, 429);
}

#[test]
fn wrong_keys_from_one_address_do_not_shut_out_another() {
    let h = Harness::new();
    for i in 0..10 {
        assert_eq!(add_rule(&h.server, i, Some("guess"), "192.168.1.20").status_code, 401);
    }
    assert_eq!(add_rule(&h.server, 0, Some("secret"), "192.168.1.30").status_code, 201);
    assert_eq!(add_rule(&h.server, 1, Some("secret"), "192.168.1.20").status_code, 429);
}

#[test]
fn quiet_client_is_forgotten_while_a_busy_one_is_kept() {
    let h = Harness::new();
    assert_eq!(add_rule(&h.server, 0, Some("secret"), "192.168.1.20").status_code, 201);
    assert_eq!(add_rule(&h.server, 1, Some("secret"), "192.168.1.30").status_code, 201);
    h.advance(10 * 60 * 1000 - 1000);
    assert_eq!(add_rule(&h.server, 2, Some("secret"), "192.168.1.30").status_code, 201);
    h.advance(1000);
    h.refill();
    assert_eq!(add_rule(&h.server, 3, Some("secret"), "192.168.1.20").status_code, 201);
    assert_eq!(add_rule(&h.server, 4, Some("secret"), "192.168.1.30").status_code, 201);
    assert_eq!(h.made.load(Ordering::SeqCst), 3);
}

#[test]
fn full_table_of_busy_clients_turns_newcomers_away_until_they_go_quiet() {
    let h = Harness::with_max_clients(2);
    for i in 0..10 {
        assert_eq!(add_rule(&h.server, i, Some("guess"), "192.168.1.20").status_code, 401);
    }
    h.advance(1000);
    assert_eq!(add_rule(&h.server, 0, Some("secret"), "192.168.1.30").status_code, 201);
    h.advance(1000);
    let newcomer = add_rule(&h.server, 1, Some("secret"), "192.168.1.40");
    assert_eq!(newcomer.status_code, 429);
    assert!(newcomer.body.contains("too many clients"), "{}", newcomer.body);
    assert_eq!(newcomer.retry_after_seconds, Some(60));
    // Forgetting the guesser to make room would have handed it a fresh set of tries.
    assert_eq!(add_rule(&h.server, 2, Some("guess"), "192.168.1.20").status_code, 429);
    h.advance(10 * 60 * 1000);
    assert_eq!(add_rule(&h.server, 3, Some("secret"), "192.168.1.40").status_code, 201);
}

#[test]
fn full_table_still_lets_this_pcs_own_programs_in() {
    let h = Harness::with_max_clients(1);
    assert_eq!(add_rule(&h.server, 0, Some("secret"), "192.168.1.20").status_code, 201);
    let local = send(&h.server, "GET", "/api/v1/status", "", None, "loopback");
    assert_eq!(local.status_code, 200);
}

#[test]
fn client_key_groups_addresses_one_machine_can_send_from() {
    for (address, expected) in [
        ("127.0.0.1", "loopback"),
        ("127.0.0.2", "loopback"),
        ("::1", "loopback"),
        ("::ffff:127.0.0.1", "loopback"),
        ("::ffff:192.168.1.5", "192.168.1.5"),
        ("192.168.1.5", "192.168.1.5"),
        ("2001:db8:1:2:aaaa::1", "2001:db8:1:2::/64"),
        ("2001:db8:1:2:bbbb:cccc:dddd:2", "2001:db8:1:2::/64"),
        ("2001:db8:1:3::1", "2001:db8:1:3::/64"),
    ] {
        let ip: IpAddr = address.parse().unwrap();
        assert_eq!(RestApiServer::client_key(Some(ip)), expected, "{address}");
    }
    assert_eq!(RestApiServer::client_key(None), "unknown");
}

#[test]
fn plain_http_warning_names_remote_cleartext_prefixes() {
    let urls: Vec<String> = [
        "http://127.0.0.1:47719/",
        "http://localhost:47719/",
        "http://[::1]:47719/",
        "https://+:47720/",
        "http://+:47719/",
        "http://192.168.1.5:47719/",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let warning = RestApiServer::plain_http_warning(&urls).unwrap();
    assert!(warning.contains("http://+:47719/"));
    assert!(warning.contains("http://192.168.1.5:47719/"));
    assert!(!warning.contains("127.0.0.1"));
    assert!(!warning.contains("localhost"));
    assert!(!warning.contains("[::1]"));
    assert!(!warning.contains("https://+:47720/"));
    assert!(warning.contains("automation-api.md"));

    let loopback_only: Vec<String> = ["http://127.0.0.1:47719/", "http://[::1]:47719/", "https://+:47720/"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    assert!(RestApiServer::plain_http_warning(&loopback_only).is_none());
}

#[test]
fn is_loopback_fails_closed_when_address_is_missing() {
    assert!(!RestApiServer::is_loopback(None));
    assert!(RestApiServer::is_loopback(Some(IpAddr::V4(Ipv4Addr::LOCALHOST))));
    assert!(RestApiServer::is_loopback(Some(IpAddr::V6(Ipv6Addr::LOCALHOST))));
    assert!(RestApiServer::is_loopback(Some("::ffff:127.0.0.1".parse().unwrap())));
    assert!(!RestApiServer::is_loopback(Some("192.168.1.10".parse().unwrap())));
}

fn http_call(addr: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(addr).expect("connect to REST server");
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    stream.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let mut response = String::new();
    let _ = stream.read_to_string(&mut response);
    response
}

#[test]
fn loopback_http_server_serves_requests_with_paths_auth_and_bodies() {
    let backend = Arc::new(InMemoryBackend::new());
    let options = RestApiOptions::create(Some("http://127.0.0.1:0/"), Some("secret"), false, false);
    let router = Arc::new(RestApiRouter::new(backend.clone(), options.clone()));
    let server = Arc::new(RestApiServer::new(router, options));
    let handle = server.start().expect("server starts");
    let addr = handle.local_addr().expect("bound address");
    assert_ne!(addr.port(), 0);

    let response = http_call(
        addr,
        "GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
    assert!(response.contains("Content-Type: application/json; charset=utf-8"));
    assert!(response.ends_with("{\"ok\":true}"), "{response}");

    let response = http_call(
        addr,
        "GET /api/v1/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
    assert!(response.contains("\"running\":true"), "{response}");

    // Local mutations need the key (a key is configured here, so a missing one is 401).
    let body = r#"{"processName":"app1"}"#;
    let response = http_call(
        addr,
        &format!(
            "POST /api/v1/rules HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        ),
    );
    assert!(response.starts_with("HTTP/1.1 401 Unauthorized\r\n"), "{response}");
    assert!(response.contains("api key required"), "{response}");
    assert!(backend.rules().is_empty());

    // X-OpenNetLimit-Key header.
    let body2 = r#"{"processName":"app2"}"#;
    let response = http_call(
        addr,
        &format!(
            "POST /api/v1/rules HTTP/1.1\r\nHost: localhost\r\nX-OpenNetLimit-Key: secret\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body2.len(),
            body2
        ),
    );
    assert!(response.starts_with("HTTP/1.1 201 Created\r\n"), "{response}");
    assert!(response.contains("\"ok\":true"), "{response}");
    assert_eq!(backend.rules().len(), 1);

    // Authorization: Bearer header, and a wrong key.
    let body3 = r#"{"processName":"app3"}"#;
    let response = http_call(
        addr,
        &format!(
            "POST /api/v1/rules HTTP/1.1\r\nHost: localhost\r\nAuthorization: bearer secret\r\nContent-Length: {}\r\n\r\n{}",
            body3.len(),
            body3
        ),
    );
    assert!(response.starts_with("HTTP/1.1 201 Created\r\n"), "{response}");
    assert_eq!(backend.rules().len(), 2);
    let response = http_call(
        addr,
        &format!(
            "POST /api/v1/rules HTTP/1.1\r\nHost: localhost\r\nX-OpenNetLimit-Key: wrong\r\nContent-Length: {}\r\n\r\n{}",
            body3.len(),
            body3
        ),
    );
    assert!(response.starts_with("HTTP/1.1 401 Unauthorized\r\n"), "{response}");

    // Body too large is refused with 413 once the key is valid.
    let response = http_call(
        addr,
        "POST /api/v1/rules HTTP/1.1\r\nHost: localhost\r\nX-OpenNetLimit-Key: secret\r\nContent-Length: 2000000\r\n\r\n",
    );
    assert!(response.starts_with("HTTP/1.1 413 Payload Too Large\r\n"), "{response}");
    assert!(response.contains("request body too large"), "{response}");

    // Chunked request body.
    let chunk_json = r#"{"processName":"chunked"}"#;
    let request = format!(
        "POST /api/v1/rules HTTP/1.1\r\nHost: localhost\r\nX-OpenNetLimit-Key: secret\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
        chunk_json.len(),
        chunk_json
    );
    let response = http_call(addr, &request);
    assert!(response.starts_with("HTTP/1.1 201 Created\r\n"), "{response}");
    assert_eq!(backend.rules().len(), 3);
    assert!(backend.rules().iter().any(|r| r.process_name.as_deref() == Some("chunked")));

    // Unknown route and method errors are JSON.
    let response = http_call(
        addr,
        "GET /api/v1/nope HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(response.starts_with("HTTP/1.1 404 Not Found\r\n"), "{response}");
    assert!(response.contains("\"error\":\"not found\""), "{response}");

    drop(handle);
    assert!(TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_err());
}

#[test]
fn disabled_server_starts_with_no_listeners() {
    let backend = Arc::new(InMemoryBackend::new());
    let options = RestApiOptions::create(Some("http://127.0.0.1:0/"), Some("secret"), false, true);
    let router = Arc::new(RestApiRouter::new(backend, options.clone()));
    let server = Arc::new(RestApiServer::new(router, options));
    let handle = server.start().unwrap();
    assert!(handle.addresses().is_empty());
    assert!(handle.local_addr().is_none());
}
