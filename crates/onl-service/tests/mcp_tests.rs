//! MCP endpoint (`POST /mcp`) on the REST router: token policy (loopback exempt, other clients
//! need the API key), tool calls through the router and the modern 2026-07-28 header rules.

use onl_service::api::{RestApiOptions, RestApiRequest, RestApiResponse, RestApiRouter};
use onl_service::backend::{InMemoryBackend, ServiceBackend};
use serde_json::{json, Value};
use std::sync::Arc;

fn router_with(api_key: Option<&str>) -> (Arc<InMemoryBackend>, RestApiRouter) {
    let backend = Arc::new(InMemoryBackend::new());
    let options = RestApiOptions::create(None, api_key, false, false);
    (backend.clone(), RestApiRouter::new(backend, options))
}

fn body_json(response: &RestApiResponse) -> Value {
    serde_json::from_str(&response.body).unwrap_or_else(|_| panic!("not JSON: {}", response.body))
}

/// A POST to /mcp. `loopback` selects 127.0.0.1 (true) or a remote client (false).
fn mcp(
    router: &RestApiRouter,
    loopback: bool,
    key: Option<&str>,
    message: Value,
    headers: &[(&str, &str)],
) -> RestApiResponse {
    let request = RestApiRequest::new(
        "POST",
        "/mcp",
        "",
        message.to_string(),
        loopback,
        key.map(str::to_string),
    )
    .with_headers(
        headers
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect(),
    );
    router.handle(request)
}

fn initialize(id: i64) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "initialize",
        "params": { "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": { "name": "test", "version": "1" } }
    })
}

fn tool_call(id: i64, name: &str, arguments: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "method": "tools/call", "params": { "name": name, "arguments": arguments } })
}

#[test]
fn loopback_mcp_needs_no_token_and_runs_tools() {
    let (backend, router) = router_with(None);

    let response = mcp(&router, true, None, initialize(1), &[]);
    assert_eq!(response.status_code, 200, "{}", response.body);
    let value = body_json(&response);
    assert_eq!(value["result"]["protocolVersion"], "2025-11-25");
    assert_eq!(value["result"]["serverInfo"]["name"], "opennetlimit");
    assert!(value["result"].get("resultType").is_none());

    let response = mcp(
        &router,
        true,
        None,
        tool_call(2, "add_rule", json!({ "processName": "steam", "downloadKBps": 2048 })),
        &[],
    );
    assert_eq!(response.status_code, 200, "{}", response.body);
    let value = body_json(&response);
    assert_eq!(value["result"]["isError"], false, "{value}");
    assert_eq!(value["result"]["structuredContent"]["ok"], true);
    let id = value["result"]["structuredContent"]["id"].as_str().unwrap().to_string();
    let rules = backend.rules();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].id.to_string(), id);
    assert_eq!(rules[0].process_name.as_deref(), Some("steam"));
    assert_eq!(rules[0].download_bytes_per_second, 2048 * 1024);

    // Reading works through the same endpoint without a token.
    let response = mcp(&router, true, None, tool_call(3, "list_rules", json!({})), &[]);
    let value = body_json(&response);
    assert_eq!(value["result"]["isError"], false);
    assert_eq!(value["result"]["structuredContent"]["items"].as_array().unwrap().len(), 1);

    let response = mcp(&router, true, None, tool_call(4, "get_status", json!({})), &[]);
    let value = body_json(&response);
    assert_eq!(value["result"]["isError"], false);
    assert!(value["result"]["structuredContent"].is_object());

    // Removing the rule back through the tool.
    let response = mcp(&router, true, None, tool_call(5, "remove_rule", json!({ "id": id })), &[]);
    let value = body_json(&response);
    assert_eq!(value["result"]["isError"], false, "{value}");
    assert!(backend.rules().is_empty());

    // Notifications get 202 with an empty body.
    let response = mcp(
        &router,
        true,
        None,
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
        &[],
    );
    assert_eq!(response.status_code, 202);
    assert!(response.body.is_empty());

    // GET /mcp is not offered (no SSE stream): 405 with Allow: POST.
    let get = router.handle(RestApiRequest::new("GET", "/mcp", "", "", true, None));
    assert_eq!(get.status_code, 405);
    assert!(get
        .extra_headers
        .iter()
        .any(|(name, value)| name == "Allow" && value == "POST"));
    assert_eq!(body_json(&get)["error"]["code"], -32600);

    // The REST routes keep their own rule: a local mutation over /api/v1 still needs a key.
    let rest = router.handle(RestApiRequest::new(
        "POST",
        "/api/v1/rules",
        "",
        r#"{"processName":"chrome"}"#,
        true,
        None,
    ));
    assert_eq!(rest.status_code, 403);
    assert!(backend.rules().is_empty());
}

#[test]
fn remote_mcp_requires_the_api_key_token_even_for_reads() {
    // No key configured: remote callers are refused with 403.
    let (_, router) = router_with(None);
    let response = mcp(&router, false, None, initialize(1), &[]);
    assert_eq!(response.status_code, 403);
    let value = body_json(&response);
    assert_eq!(value["error"]["code"], -1001);
    assert!(value["error"]["message"].as_str().unwrap().contains("api key not configured"));
    assert!(!response
        .extra_headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("WWW-Authenticate")));

    // Key configured: remote calls need it for reads and tools alike.
    let (backend, router) = router_with(Some("secret-token-1234"));

    let response = mcp(&router, false, None, initialize(1), &[]);
    assert_eq!(response.status_code, 401);
    let value = body_json(&response);
    assert_eq!(value["error"]["code"], -1001);
    assert!(value["error"]["message"].as_str().unwrap().contains("api key required"));
    assert_eq!(
        response.extra_headers.iter().find(|(name, _)| name == "WWW-Authenticate").map(|(_, value)| value.as_str()),
        Some("Bearer realm=\"OpenNetLimit\"")
    );

    let response = mcp(&router, false, None, json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }), &[]);
    assert_eq!(response.status_code, 401, "tools/list is not exempt for remote callers");

    let response = mcp(&router, false, Some("wrong-token-0000"), initialize(1), &[]);
    assert_eq!(response.status_code, 401);

    // Correct token: allowed, and the key is trimmed like the REST API does.
    let response = mcp(&router, false, Some("  secret-token-1234  "), json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }), &[]);
    assert_eq!(response.status_code, 200, "{}", response.body);
    let value = body_json(&response);
    assert!(value["result"]["tools"].as_array().unwrap().len() >= 20);

    let response = mcp(
        &router,
        false,
        Some("secret-token-1234"),
        tool_call(3, "add_rule", json!({ "processName": "zoom", "uploadKBps": 256, "action": "Allow" })),
        &[],
    );
    assert_eq!(response.status_code, 200, "{}", response.body);
    assert_eq!(body_json(&response)["result"]["isError"], false);
    assert_eq!(backend.rules().len(), 1);

    // Loopback is still exempt when a key is configured (127.0.0.1 needs no token).
    let response = mcp(&router, true, None, json!({ "jsonrpc": "2.0", "id": 4, "method": "tools/list" }), &[]);
    assert_eq!(response.status_code, 200);
    assert!(body_json(&response)["result"]["tools"].is_array());
}

#[test]
fn modern_requests_require_matching_headers_and_return_stateless_results() {
    let (backend, router) = router_with(None);
    let meta = json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientInfo": { "name": "ModernTest", "version": "1.0.0" },
        "io.modelcontextprotocol/clientCapabilities": {}
    });

    // server/discover with the mirrored headers.
    let discover = json!({
        "jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": { "_meta": meta }
    });
    let headers = [
        ("MCP-Protocol-Version", "2026-07-28"),
        ("Mcp-Method", "server/discover"),
    ];
    let response = mcp(&router, true, None, discover.clone(), &headers);
    assert_eq!(response.status_code, 200, "{}", response.body);
    let value = body_json(&response);
    assert_eq!(value["result"]["resultType"], "complete");
    assert_eq!(value["result"]["supportedVersions"][0], "2026-07-28");
    assert_eq!(value["result"]["_meta"]["io.modelcontextprotocol/serverInfo"]["name"], "opennetlimit");

    // Missing Mcp-Method header: 400 HeaderMismatch.
    let response = mcp(&router, true, None, discover.clone(), &[("MCP-Protocol-Version", "2026-07-28")]);
    assert_eq!(response.status_code, 400);
    assert_eq!(body_json(&response)["error"]["code"], -32020);

    // Header version does not match the body: 400 HeaderMismatch.
    let response = mcp(
        &router,
        true,
        None,
        discover,
        &[("MCP-Protocol-Version", "2025-11-25"), ("Mcp-Method", "server/discover")],
    );
    assert_eq!(response.status_code, 400);
    assert_eq!(body_json(&response)["error"]["code"], -32020);

    // Unsupported protocol version (header and body agree): 400 -32022 with the supported list.
    let future = json!({
        "jsonrpc": "2.0", "id": 2, "method": "tools/list",
        "params": { "_meta": { "io.modelcontextprotocol/protocolVersion": "1900-01-01", "io.modelcontextprotocol/clientCapabilities": {} } }
    });
    let response = mcp(
        &router,
        true,
        None,
        future,
        &[("MCP-Protocol-Version", "1900-01-01"), ("Mcp-Method", "tools/list")],
    );
    assert_eq!(response.status_code, 400);
    let value = body_json(&response);
    assert_eq!(value["error"]["code"], -32022);
    assert_eq!(value["error"]["data"]["requested"], "1900-01-01");
    assert!(value["error"]["data"]["supported"].as_array().unwrap().contains(&json!("2026-07-28")));

    // Modern tools/call with all headers: the write runs and the result is marked complete.
    let call = json!({
        "jsonrpc": "2.0", "id": 3, "method": "tools/call",
        "params": { "name": "add_rule", "arguments": { "processName": "steam", "downloadKBps": 1024 }, "_meta": meta }
    });
    let response = mcp(
        &router,
        true,
        None,
        call.clone(),
        &[
            ("MCP-Protocol-Version", "2026-07-28"),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "add_rule"),
        ],
    );
    assert_eq!(response.status_code, 200, "{}", response.body);
    let value = body_json(&response);
    assert_eq!(value["result"]["resultType"], "complete");
    assert_eq!(value["result"]["isError"], false, "{value}");
    assert_eq!(backend.rules().len(), 1);

    // Wrong Mcp-Name: 400 HeaderMismatch and the tool does not run.
    let response = mcp(
        &router,
        true,
        None,
        call,
        &[
            ("MCP-Protocol-Version", "2026-07-28"),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "list_rules"),
        ],
    );
    assert_eq!(response.status_code, 400);
    assert_eq!(body_json(&response)["error"]["code"], -32020);
    assert_eq!(backend.rules().len(), 1);

    // Modern resources/read uses Mcp-Name for the URI.
    let read = json!({
        "jsonrpc": "2.0", "id": 4, "method": "resources/read",
        "params": { "uri": "opennetlimit://docs/mcp", "_meta": meta }
    });
    let response = mcp(
        &router,
        true,
        None,
        read,
        &[
            ("MCP-Protocol-Version", "2026-07-28"),
            ("Mcp-Method", "resources/read"),
            ("Mcp-Name", "opennetlimit://docs/mcp"),
        ],
    );
    assert_eq!(response.status_code, 200, "{}", response.body);
    let value = body_json(&response);
    assert_eq!(value["result"]["resultType"], "complete");
    assert!(value["result"]["contents"][0]["text"].as_str().unwrap().contains("/mcp"));
}

#[test]
fn tool_execution_errors_are_reported_inside_the_result() {
    let (backend, router) = router_with(None);
    let response = mcp(
        &router,
        true,
        None,
        tool_call(1, "remove_rule", json!({ "id": "not-a-uuid" })),
        &[],
    );
    assert_eq!(response.status_code, 200);
    let value = body_json(&response);
    assert_eq!(value["result"]["isError"], true);
    assert!(value["result"]["content"][0]["text"].as_str().unwrap().contains("not a rule id"));

    // A rule id that doesn't exist still succeeds (DELETE is idempotent), like the REST API.
    let response = mcp(
        &router,
        true,
        None,
        tool_call(2, "remove_rule", json!({ "id": "11111111-1111-4111-8111-111111111111" })),
        &[],
    );
    assert_eq!(body_json(&response)["result"]["isError"], false);
    assert!(backend.rules().is_empty());
}
