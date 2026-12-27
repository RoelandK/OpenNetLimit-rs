//! HTTPS listener tests: in-process TLS termination over real loopback sockets.
//!
//! The certificate and PKCS#8 key below are a throwaway self-signed test fixture for
//! `CN=localhost` (SAN `localhost`, `127.0.0.1`), valid 2020-2050 and used only by these
//! tests. They are not a secret and must never be used outside tests.

use onl_service::api::{
    RestApiOptions, RestApiRouter, RestApiServer, ServerStartError, TlsCertificateConfig,
    TLS_CERT_PEM_ENV, TLS_KEY_PEM_ENV, TLS_THUMBPRINT_ENV,
};
use onl_service::backend::{InMemoryBackend, ServiceBackend};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

const TEST_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIC6jCCAdKgAwIBAgIIUKOxDqhuDU8wDQYJKoZIhvcNAQELBQAwFDESMBAGA1UEAxMJbG9jYWxo
b3N0MCAXDTIwMDEwMTAwMDAwMFoYDzIwNTAwMTAxMDAwMDAwWjAUMRIwEAYDVQQDEwlsb2NhbGhv
c3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDPGHT0SYqszxyL837rWFI8BuMoF/vO
FQjms3xsxZWpuMFwS90C4S8k68aA4xkQGwMaqL54M+tqlJz1x5/xy/S2kFjLTgNQfUxx7vy1mXxK
T8Ur9UJjsYF8u9j8hDBp5bF8tj5bRD4zhBynHShm6DIknigoBdwzcgrVmHvnU7Ti1+5GNG4/NaV4
+QI6bJYgjCY2nVhMGirfbL1dcaDV63LXK27CXqabdSia0HNOOswLmWuc1SkuwfgiT98q1IS5l/Zo
q2oOwgGOOjhQXIRtFDYWGMhueu0wNtncnyCYyjGK8x/7z8zs/ivZiNrALJbmH7FHMI0fXMAEkBYF
XESDoDD9AgMBAAGjPjA8MBoGA1UdEQQTMBGCCWxvY2FsaG9zdIcEfwAAATATBgNVHSUEDDAKBggr
BgEFBQcDATAJBgNVHRMEAjAAMA0GCSqGSIb3DQEBCwUAA4IBAQAylaPxbls4vACXPbuOliGJ00uA
iy0ptUCJ9eqZlv3pakdBHoBW+hYozHIFJZz6euwbt+PGSwI8CtIKft3G0r9MgywfuW61GBufZIKP
mZDRdec5R5QoDTMq0fS4dxA9Gq+RB9r1wIdKlk80faCaX+7cjj++rJQ121KBXNRJT3bN6KLmZaUy
54jznbML5xc3W2m7/2o369Nu2rGbFBey0JBrsNRo2kDmDyMDuz8KZlW0lQcZVwfM8PR2yPXLU169
xJG6ezUQZ7yujGQLvxhoh3zAdGZxQwLXaPXpIN4xFoA9hY1H9dfaIV/mnXEmHwCddxpx/G8ehyPn
uQCuTMp2Ndlb
-----END CERTIFICATE-----
";

const TEST_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDPGHT0SYqszxyL
837rWFI8BuMoF/vOFQjms3xsxZWpuMFwS90C4S8k68aA4xkQGwMaqL54M+tqlJz1
x5/xy/S2kFjLTgNQfUxx7vy1mXxKT8Ur9UJjsYF8u9j8hDBp5bF8tj5bRD4zhByn
HShm6DIknigoBdwzcgrVmHvnU7Ti1+5GNG4/NaV4+QI6bJYgjCY2nVhMGirfbL1d
caDV63LXK27CXqabdSia0HNOOswLmWuc1SkuwfgiT98q1IS5l/Zoq2oOwgGOOjhQ
XIRtFDYWGMhueu0wNtncnyCYyjGK8x/7z8zs/ivZiNrALJbmH7FHMI0fXMAEkBYF
XESDoDD9AgMBAAECggEAKRBdaG8Iq1lp/KosmXfq3nIzKqkOyf9Lw4sFef/3vC6h
VKYGTeLe2UBTHQ1q09G3XNrm4ajR3lFXijiqE2Twwh5/LNjsOVKPDOxpeYzUo1uL
6jp4jpIM7fHFhdSkUOs1tVfhp3ExsD9a+xwB/d2+y5n8tmrrDdxoH5BbyTPE41G4
YaqsHuAxY6g2wE18iD9V0YBFgShoZAEFkXcCiUkKig2eDvOs5dGsHDGgz2/s6GJo
T2DL0CUy1zT2GycPCyCv0cOtiamikphc0rQ7PCmu8g2yq2IGaKTNxKCPjzzOiLrq
aJjUvd1Ysge8cg7UXc5XS+9ruvQqgI2EwbmxEX+lVQKBgQDoGPHWaGGBlWJJxMct
gybsIp6jTpoF9v9x0lP9If7GlktNZWGrAjbbzdjvDShul+8iyP+93TGmyxC9dBAG
9IkG4q1wp5CJyLda5bkpyfEWSvRVAUd6K3EptBp0fAmsmGUWjLdTmWFcszbQQveH
a7k01eLoNdycgjJRet6IgOQ9xwKBgQDkbFuYsfbJfTxogdr50/JvMTVGi1Je21uX
4/2CSTfzF6P8AEQfPuNyDkbyS+Rl/taxrKsPibpWfoMrPxZmSKissUha5CBiJ/4A
KnRuHNg+J/62G+zeY7iyocjFaTM3cAO4onfapmjPZftkOeMo4OKIxO9T5hgxcU5H
DEPhQmjrGwKBgQDfmRB7D6pILcM38EQ2u3Am859DEvldn7wuSoOxjSum46n+ERqL
piF1lpVUj6eRC/xM1blTj6JC3sTsz8CVAsZ0BLM0oamko+LIxiGhebQyVtmWfxn+
P5XQqHsIF2s2hMZ2d/AxsMVUii7XanyPUR9nIFtufF1hxih1yNpURWAdhwKBgQCU
+EogYmf1bhSYf5/E8MIaXDhHgpM8w8iPXaQ2dPPlORS8Q5wp2ITTHJaObIpPLozs
IRUKtCLvR+DZsnI0UMyYm6H5jO/FtBlGGGoIag1pNAI82Cd5vgV1kmdyv7IkRIxY
vLR3x7FxGSyDZ/FK9qcm1XDUAarji+amFUyruvjb4wKBgFpWtUaUy3W9SLpC92mZ
WQd7iXJK/62muSYqhq1dEnprWOr/AKrNX5lbOLeHPha28yNKu9HIs8cUM6Iu3hmx
39vd5Vqxc320UFKy6cn/EkqllkDMaQ/j5SNfU38r7kqwuos2C1RfFBgLEq/IhV4v
TJMVN28pndSD6E6T9hvEZqoK
-----END PRIVATE KEY-----
";

fn test_tls_config() -> TlsCertificateConfig {
    TlsCertificateConfig::Pem {
        cert_pem: TEST_CERT_PEM.as_bytes().to_vec(),
        key_pem: TEST_KEY_PEM.as_bytes().to_vec(),
    }
}

fn spawn_tls_server(prefixes: &str) -> (Arc<InMemoryBackend>, onl_service::RestApiServerHandle) {
    let backend = Arc::new(InMemoryBackend::new());
    let options = RestApiOptions::create(Some(prefixes), Some("secret"), false, false);
    let router = Arc::new(RestApiRouter::new(backend.clone(), options.clone()));
    let server = Arc::new(RestApiServer::new(router, options).with_tls_config(test_tls_config()));
    let handle = server.start().expect("server starts");
    (backend, handle)
}

fn tls_call(addr: SocketAddr, domain: &str, request: &str) -> String {
    let stream = TcpStream::connect(addr).expect("connect to HTTPS listener");
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    stream.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    let connector = native_tls::TlsConnector::builder()
        .danger_accept_invalid_certs(true)
        .danger_accept_invalid_hostnames(true)
        .build()
        .expect("TLS connector");
    let mut tls = connector.connect(domain, stream).expect("TLS handshake");
    tls.write_all(request.as_bytes()).unwrap();
    let mut response = Vec::new();
    let _ = tls.read_to_end(&mut response);
    String::from_utf8_lossy(&response).into_owned()
}

fn plain_call(addr: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(addr).expect("connect to HTTP listener");
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    stream.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let mut response = Vec::new();
    let _ = stream.read_to_end(&mut response);
    String::from_utf8_lossy(&response).into_owned()
}

#[test]
fn https_listener_serves_requests_with_auth_bodies_and_host_checks() {
    let (backend, handle) = spawn_tls_server("https://127.0.0.1:0/");
    let addr = handle.local_addr().expect("bound address");
    assert_ne!(addr.port(), 0);
    assert_eq!(handle.addresses(), &[addr]);
    let urls = handle.urls();
    assert_eq!(urls.len(), 1);
    assert!(
        urls[0].starts_with("https://127.0.0.1:") && urls[0].ends_with('/'),
        "{urls:?}"
    );
    let host = format!("localhost:{}", addr.port());

    // Health and status over TLS; response framing and content type are unchanged.
    let response = tls_call(
        addr,
        "localhost",
        &format!("GET /health HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"),
    );
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
    assert!(response.contains("Content-Type: application/json; charset=utf-8"));
    assert!(response.contains("Content-Length: 11\r\n"), "{response}");
    assert!(response.contains("Connection: close\r\n"), "{response}");
    assert!(response.ends_with("{\"ok\":true}"), "{response}");

    let response = tls_call(
        addr,
        "localhost",
        &format!("GET /api/v1/status HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"),
    );
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
    assert!(response.contains("\"running\":true"), "{response}");

    // Default-port Host/Origin rules still apply over TLS: a foreign Host or Origin is 421.
    let evil_host = tls_call(
        addr,
        "localhost",
        "GET /api/v1/status HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n",
    );
    assert!(
        evil_host.starts_with("HTTP/1.1 421 Misdirected Request\r\n"),
        "{evil_host}"
    );
    assert!(evil_host.contains("Content-Length: 0\r\n"), "{evil_host}");
    assert!(evil_host.ends_with("\r\n\r\n"), "{evil_host:?}");

    let evil_origin = tls_call(
        addr,
        "localhost",
        &format!(
            "GET /api/v1/status HTTP/1.1\r\nHost: {host}\r\nOrigin: https://evil.example\r\nConnection: close\r\n\r\n"
        ),
    );
    assert!(
        evil_origin.starts_with("HTTP/1.1 421 Misdirected Request\r\n"),
        "{evil_origin}"
    );
    let good_origin = tls_call(
        addr,
        "localhost",
        &format!(
            "GET /api/v1/status HTTP/1.1\r\nHost: {host}\r\nOrigin: https://{host}\r\nConnection: close\r\n\r\n"
        ),
    );
    assert!(
        good_origin.starts_with("HTTP/1.1 200 OK\r\n"),
        "{good_origin}"
    );

    // Local mutations need the key; a missing or wrong key is 401 and creates nothing.
    let body = r#"{"processName":"app1"}"#;
    let response = tls_call(
        addr,
        "localhost",
        &format!(
            "POST /api/v1/rules HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        ),
    );
    assert!(
        response.starts_with("HTTP/1.1 401 Unauthorized\r\n"),
        "{response}"
    );
    assert!(response.contains("api key required"), "{response}");
    assert!(backend.rules().is_empty());

    let response = tls_call(
        addr,
        "localhost",
        &format!(
            "POST /api/v1/rules HTTP/1.1\r\nHost: {host}\r\nX-OpenNetLimit-Key: wrong\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        ),
    );
    assert!(
        response.starts_with("HTTP/1.1 401 Unauthorized\r\n"),
        "{response}"
    );
    assert!(backend.rules().is_empty());

    // X-OpenNetLimit-Key and Authorization: Bearer both work over TLS.
    let response = tls_call(
        addr,
        "localhost",
        &format!(
            "POST /api/v1/rules HTTP/1.1\r\nHost: {host}\r\nX-OpenNetLimit-Key: secret\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        ),
    );
    assert!(
        response.starts_with("HTTP/1.1 201 Created\r\n"),
        "{response}"
    );
    assert!(response.contains("\"ok\":true"), "{response}");
    assert_eq!(backend.rules().len(), 1);

    let body2 = r#"{"processName":"app2"}"#;
    let response = tls_call(
        addr,
        "localhost",
        &format!(
            "POST /api/v1/rules HTTP/1.1\r\nHost: {host}\r\nAuthorization: bearer secret\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body2.len(),
            body2
        ),
    );
    assert!(
        response.starts_with("HTTP/1.1 201 Created\r\n"),
        "{response}"
    );
    assert_eq!(backend.rules().len(), 2);

    // Chunked request body over TLS.
    let chunk_json = r#"{"processName":"chunked"}"#;
    let request = format!(
        "POST /api/v1/rules HTTP/1.1\r\nHost: {host}\r\nX-OpenNetLimit-Key: secret\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
        chunk_json.len(),
        chunk_json
    );
    let response = tls_call(addr, "localhost", &request);
    assert!(
        response.starts_with("HTTP/1.1 201 Created\r\n"),
        "{response}"
    );
    assert_eq!(backend.rules().len(), 3);
    assert!(backend
        .rules()
        .iter()
        .any(|r| r.process_name.as_deref() == Some("chunked")));

    // Oversized body with a valid key is 413 over TLS too.
    let response = tls_call(
        addr,
        "localhost",
        &format!(
            "POST /api/v1/rules HTTP/1.1\r\nHost: {host}\r\nX-OpenNetLimit-Key: secret\r\nContent-Length: 2000000\r\nConnection: close\r\n\r\n"
        ),
    );
    assert!(
        response.starts_with("HTTP/1.1 413 Payload Too Large\r\n"),
        "{response}"
    );
    assert!(
        response.contains("request body too large"),
        "{response}"
    );
    assert_eq!(backend.rules().len(), 3);

    // Unknown route is JSON 404 over TLS.
    let response = tls_call(
        addr,
        "localhost",
        &format!("GET /api/v1/nope HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"),
    );
    assert!(
        response.starts_with("HTTP/1.1 404 Not Found\r\n"),
        "{response}"
    );
    assert!(response.contains("\"error\":\"not found\""), "{response}");

    drop(handle);
    assert!(TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_err());
}

#[test]
fn http_and_https_listeners_can_run_together() {
    let (backend, handle) =
        spawn_tls_server("http://127.0.0.1:0/; https://127.0.0.1:0/");
    assert_eq!(handle.addresses().len(), 2);
    let urls = handle.urls();
    assert_eq!(urls.len(), 2);
    assert!(urls[0].starts_with("http://127.0.0.1:"), "{urls:?}");
    assert!(urls[1].starts_with("https://127.0.0.1:"), "{urls:?}");

    let plain_addr = handle.addresses()[0];
    let tls_addr = handle.addresses()[1];
    assert_ne!(plain_addr, tls_addr);

    let response = plain_call(
        plain_addr,
        "GET /api/v1/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
    assert!(response.contains("\"running\":true"), "{response}");

    let response = tls_call(
        tls_addr,
        "localhost",
        "GET /api/v1/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
    assert!(response.contains("\"running\":true"), "{response}");

    // A plain HTTP request to the HTTPS port is not answered as HTTP.
    let plain_on_tls = plain_call(
        tls_addr,
        "GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(!plain_on_tls.contains("HTTP/1.1 200 OK"), "{plain_on_tls:?}");

    let _ = backend;
}

#[test]
fn https_prefix_without_a_certificate_fails_start_with_actionable_error() {
    // No other test in this binary relies on the TLS environment variables.
    std::env::remove_var(TLS_CERT_PEM_ENV);
    std::env::remove_var(TLS_KEY_PEM_ENV);
    std::env::remove_var(TLS_THUMBPRINT_ENV);

    let backend = Arc::new(InMemoryBackend::new());
    let options = RestApiOptions::create(Some("https://127.0.0.1:0/"), Some("secret"), false, false);
    let router = Arc::new(RestApiRouter::new(backend, options.clone()));
    let server = Arc::new(RestApiServer::new(router, options));
    let err = match server.start() {
        Ok(_) => panic!("HTTPS without a certificate must not start"),
        Err(err) => err,
    };
    let message = err.to_string();
    match &err {
        ServerStartError::Tls { url, reason } => {
            assert_eq!(url, "https://127.0.0.1:0/");
            assert!(reason.contains(TLS_CERT_PEM_ENV), "{reason}");
            assert!(reason.contains(TLS_KEY_PEM_ENV), "{reason}");
            assert!(reason.contains(TLS_THUMBPRINT_ENV), "{reason}");
            assert!(reason.contains("netsh http add sslcert"), "{reason}");
        }
        other => panic!("expected TLS start error, got {other:?}"),
    }
    assert!(message.contains("could not serve https://127.0.0.1:0/ over HTTPS"), "{message}");
}

#[test]
fn https_prefix_with_invalid_pem_fails_start_with_clear_error() {
    let backend = Arc::new(InMemoryBackend::new());
    let options = RestApiOptions::create(Some("https://127.0.0.1:0/"), Some("secret"), false, false);
    let router = Arc::new(RestApiRouter::new(backend, options.clone()));
    let server = Arc::new(RestApiServer::new(router, options).with_tls_config(
        TlsCertificateConfig::Pem {
            cert_pem: b"not a certificate".to_vec(),
            key_pem: b"not a key".to_vec(),
        },
    ));
    let err = match server.start() {
        Ok(_) => panic!("invalid certificate must not start"),
        Err(err) => err,
    };
    let message = err.to_string();
    assert!(matches!(err, ServerStartError::Tls { .. }), "{message}");
    assert!(message.contains("HTTPS"), "{message}");
    assert!(
        message.contains("certificate") || message.contains("PEM"),
        "{message}"
    );
}

#[test]
fn https_host_and_origin_validation_handles_default_port_443() {
    let urls: Vec<String> = ["https://127.0.0.1/".to_string()].to_vec();
    assert!(RestApiServer::names_this_api(
        &urls,
        Some("127.0.0.1"),
        None,
        true
    ));
    assert!(RestApiServer::names_this_api(
        &urls,
        Some("127.0.0.1:443"),
        None,
        true
    ));
    assert!(RestApiServer::names_this_api(
        &urls,
        Some("localhost"),
        Some("https://localhost"),
        true
    ));
    assert!(RestApiServer::names_this_api(
        &urls,
        Some("localhost:443"),
        Some("https://localhost:443"),
        true
    ));
    assert!(!RestApiServer::names_this_api(
        &urls,
        Some("localhost:444"),
        None,
        true
    ));
    assert!(!RestApiServer::names_this_api(
        &urls,
        Some("localhost"),
        Some("http://localhost"),
        true
    ));
    assert!(!RestApiServer::names_this_api(
        &urls,
        Some("evil.example"),
        None,
        true
    ));

    // An explicit non-default https port does not accept the bare default authority.
    let custom: Vec<String> = ["https://127.0.0.1:47720/".to_string()].to_vec();
    assert!(RestApiServer::names_this_api(
        &custom,
        Some("localhost:47720"),
        Some("https://localhost:47720"),
        true
    ));
    assert!(!RestApiServer::names_this_api(
        &custom,
        Some("localhost"),
        None,
        true
    ));

    // A wildcard https prefix lets a remote client name the PC any way, while loopback
    // clients still have to name a loopback host.
    let wildcard: Vec<String> = ["https://+:47720/".to_string()].to_vec();
    assert!(RestApiServer::names_this_api(
        &wildcard,
        Some("my-pc.example:47720"),
        Some("https://my-pc.example:47720"),
        false
    ));
    assert!(!RestApiServer::names_this_api(
        &wildcard,
        Some("evil.example:47720"),
        None,
        true
    ));
}
