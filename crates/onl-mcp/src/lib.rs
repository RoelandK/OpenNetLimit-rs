//! Model Context Protocol (MCP) server for OpenNetLimit-RS.
//!
//! One protocol engine serves both transports:
//! - **stdio** (`onl mcp`): newline-delimited JSON-RPC 2.0 on stdin/stdout.
//! - **Streamable HTTP** (`POST /mcp` on the service's REST listener): one JSON-RPC request or
//!   notification per POST, answered with `application/json` (no SSE stream).
//!
//! The server speaks both protocol eras:
//! - **Legacy** (`2024-11-05` .. `2025-11-25`): `initialize` handshake, version negotiation.
//! - **Modern** (`2026-07-28`): stateless, per-request `_meta`
//!   (`io.modelcontextprotocol/protocolVersion`, `io.modelcontextprotocol/clientCapabilities`),
//!   `server/discover`, `resultType: "complete"` and HTTP request-header validation
//!   (`MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name`).
//!
//! Tool handlers translate MCP tool calls into the service's own REST routes through
//! [`McpBackend`], so the stdio bridge and the HTTP endpoint expose the same tools, resources
//! and prompts.

#![forbid(unsafe_code)]

use serde_json::{json, Map, Value};

pub mod tools;

pub use tools::{call_tool, is_known_tool, tool_definitions, TOOL_NAMES};

/// The MCP guide served as the `opennetlimit://docs/mcp` resource and shipped in `docs/mcp.md`.
pub const MCP_GUIDE: &str = include_str!("../../../docs/mcp.md");

pub const SERVER_NAME: &str = "opennetlimit";
pub const SERVER_TITLE: &str = "OpenNetLimit-RS";
pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Latest handshake-based (legacy) protocol revision.
pub const LATEST_LEGACY_VERSION: &str = "2025-11-25";
/// Handshake-based protocol revisions the server accepts in `initialize`.
pub const LEGACY_PROTOCOL_VERSIONS: &[&str] = &[
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
];
/// Stateless (modern) protocol revisions with per-request `_meta`.
pub const MODERN_PROTOCOL_VERSIONS: &[&str] = &["2026-07-28"];
/// Every protocol revision this server understands, newest first.
pub const SUPPORTED_VERSIONS: &[&str] = &[
    "2026-07-28",
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
];

pub const INSTRUCTIONS: &str = "OpenNetLimit-RS limits per-application bandwidth on this Windows PC. \
Typical flow: call get_status to see whether the engine is running or paused; call \
get_traffic_snapshot with activeOnly=true to find what is using bandwidth right now; then call \
add_rule with processName plus downloadKBps and/or uploadKBps (units are KB/s, 1024 KB/s = \
1 MB/s) or action Block/Allow. list_rules shows existing rules with their ids (UUIDs) for \
update_rule and remove_rule. Rates in replies are in bytes per second unless the field name says \
KBps. Changes may need administrator rights or the service API key; if a tool reports that, tell \
the user to run `onl api-key set --generate` in an Administrator terminal (or run the MCP server \
as administrator). Confirm with the user before blocking or removing rules, changing the \
whole-PC limit, pausing the engine or answering Ask mode prompts.";

/// Where the JSON-RPC requests are coming from. HTTP carries the request headers modern clients
/// mirror into headers, which the server has to validate against the body.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HttpMeta {
    /// `MCP-Protocol-Version` header.
    pub protocol_version: Option<String>,
    /// `Mcp-Method` header.
    pub method: Option<String>,
    /// `Mcp-Name` header (raw, possibly `=?base64?...?=` encoded).
    pub name: Option<String>,
}

/// The HTTP reply for one POSTed JSON-RPC message. `body == None` means "no content" (202 for a
/// notification or a client response).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpMessageReply {
    pub status: u16,
    pub body: Option<String>,
}

/// Performs the REST-style call behind a tool. Implemented by the service (direct dispatch) and
/// by the CLI bridge (REST + named-pipe fallback).
pub trait McpBackend {
    /// Runs `METHOD path` (`path` may carry a query string) with an optional JSON `body` and
    /// returns the decoded JSON reply. Errors are human-readable messages surfaced to the model
    /// as tool errors (`isError: true`).
    fn request(&self, method: &str, path: &str, body: Option<&str>) -> Result<Value, String>;
}

/// Runs one REST-style call against `backend` on behalf of the tool handlers.
pub fn call(
    backend: &dyn McpBackend,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<Value, String> {
    backend.request(method, path, body)
}

pub fn arg_str<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

pub fn arg_bool(args: &Value, key: &str) -> Option<bool> {
    match args.get(key)? {
        Value::Bool(value) => Some(*value),
        Value::String(text) => match text.trim().to_ascii_lowercase().as_str() {
            "true" | "yes" | "1" | "on" => Some(true),
            "false" | "no" | "0" | "off" => Some(false),
            _ => None,
        },
        Value::Number(number) => number.as_i64().map(|n| n != 0),
        _ => None,
    }
}

pub fn arg_i64(args: &Value, key: &str) -> Option<i64> {
    match args.get(key)? {
        Value::Number(number) => number
            .as_i64()
            .or_else(|| number.as_f64().filter(|f| f.is_finite()).map(|f| f.round() as i64)),
        Value::String(text) => text.trim().parse::<i64>().ok().or_else(|| {
            text.trim()
                .parse::<f64>()
                .ok()
                .filter(|f| f.is_finite())
                .map(|f| f.round() as i64)
        }),
        _ => None,
    }
}

pub fn arg_f64(args: &Value, key: &str) -> Option<f64> {
    match args.get(key)? {
        Value::Number(number) => number.as_f64(),
        Value::String(text) => text.trim().parse::<f64>().ok(),
        _ => None,
    }
}

pub fn server_info() -> Value {
    json!({
        "name": SERVER_NAME,
        "title": SERVER_TITLE,
        "version": SERVER_VERSION
    })
}

fn server_info_meta() -> Value {
    json!({ "io.modelcontextprotocol/serverInfo": server_info() })
}

fn legacy_capabilities() -> Value {
    json!({
        "tools": { "listChanged": false },
        "resources": { "subscribe": false, "listChanged": false },
        "prompts": { "listChanged": false }
    })
}

fn discover_capabilities() -> Value {
    json!({
        "tools": {},
        "resources": {},
        "prompts": {}
    })
}

// ---------------------------------------------------------------------------------------------
// JSON-RPC helpers
// ---------------------------------------------------------------------------------------------

fn result_response(id: &Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn error_response(id: &Value, code: i64, message: &str, data: Option<Value>) -> Value {
    let mut error = Map::new();
    error.insert("code".into(), json!(code));
    error.insert("message".into(), json!(message));
    if let Some(data) = data {
        error.insert("data".into(), data);
    }
    json!({ "jsonrpc": "2.0", "id": id, "error": Value::Object(error) })
}

/// A JSON-RPC error with the HTTP status to use when the request arrived over HTTP.
#[derive(Debug, Clone)]
struct RpcError {
    code: i64,
    message: String,
    data: Option<Value>,
    http_status: u16,
}

impl RpcError {
    fn invalid_params(message: impl Into<String>) -> Self {
        Self {
            code: -32602,
            message: message.into(),
            data: None,
            http_status: 200,
        }
    }

    fn internal(message: impl Into<String>) -> Self {
        Self {
            code: -32603,
            message: message.into(),
            data: None,
            http_status: 200,
        }
    }

    fn method_not_found(method: &str, modern: bool) -> Self {
        Self {
            code: -32601,
            message: format!("Method not found: {method}"),
            data: None,
            http_status: if modern { 404 } else { 200 },
        }
    }

    fn resource_not_found(uri: &str, modern: bool) -> Self {
        // 2025-11-25 and earlier use -32002; 2026-07-28 moved it to -32602.
        Self {
            code: if modern { -32602 } else { -32002 },
            message: format!("Resource not found: {uri}"),
            data: Some(json!({ "uri": uri })),
            http_status: 200,
        }
    }
}

struct Reply {
    status: u16,
    body: Option<Value>,
}

fn plain_error(status: u16, id: &Value, code: i64, message: &str) -> Reply {
    Reply {
        status,
        body: Some(error_response(id, code, message, None)),
    }
}

fn unsupported_protocol_version(id: &Value, requested: &str) -> Reply {
    Reply {
        status: 400,
        body: Some(error_response(
            id,
            -32022,
            "Unsupported protocol version",
            Some(json!({
                "supported": SUPPORTED_VERSIONS,
                "requested": requested
            })),
        )),
    }
}

fn header_mismatch(id: &Value, detail: &str) -> Reply {
    Reply {
        status: 400,
        body: Some(error_response(
            id,
            -32020,
            &format!("Header mismatch: {detail}"),
            None,
        )),
    }
}

// ---------------------------------------------------------------------------------------------
// Message processing
// ---------------------------------------------------------------------------------------------

/// Handles one POSTed body for the MCP HTTP endpoint and returns the HTTP status plus body.
pub fn handle_http_message(
    backend: &dyn McpBackend,
    body: &str,
    http: Option<&HttpMeta>,
) -> HttpMessageReply {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return HttpMessageReply {
            status: 400,
            body: Some(error_response(&Value::Null, -32700, "Parse error: empty body", None).to_string()),
        };
    }
    let value: Value = match serde_json::from_str(trimmed) {
        Ok(value) => value,
        Err(error) => {
            return HttpMessageReply {
                status: 400,
                body: Some(
                    error_response(
                        &Value::Null,
                        -32700,
                        &format!("Parse error: {error}"),
                        None,
                    )
                    .to_string(),
                ),
            }
        }
    };
    match value {
        Value::Array(items) => {
            if items.is_empty() {
                return HttpMessageReply {
                    status: 400,
                    body: Some(
                        error_response(&Value::Null, -32600, "Invalid Request: empty batch", None)
                            .to_string(),
                    ),
                };
            }
            let mut bodies = Vec::new();
            let mut status = 200;
            for item in &items {
                let reply = process_single(backend, item, http);
                if reply.status >= 400 && status == 200 {
                    status = reply.status;
                }
                if let Some(body) = reply.body {
                    bodies.push(body);
                }
            }
            if bodies.is_empty() {
                HttpMessageReply {
                    status: 202,
                    body: None,
                }
            } else {
                HttpMessageReply {
                    status,
                    body: Some(Value::Array(bodies).to_string()),
                }
            }
        }
        other => {
            let reply = process_single(backend, &other, http);
            HttpMessageReply {
                status: reply.status,
                body: reply.body.map(|value| value.to_string()),
            }
        }
    }
}

/// Handles one newline-delimited message from stdin. Returns the line to write to stdout, or
/// `None` for notifications, client responses and blank lines.
pub fn handle_stdio_message(backend: &dyn McpBackend, line: &str) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let value: Value = match serde_json::from_str(trimmed) {
        Ok(value) => value,
        Err(error) => {
            return Some(
                error_response(
                    &Value::Null,
                    -32700,
                    &format!("Parse error: {error}"),
                    None,
                )
                .to_string(),
            )
        }
    };
    match value {
        Value::Array(items) => {
            if items.is_empty() {
                return Some(
                    error_response(&Value::Null, -32600, "Invalid Request: empty batch", None)
                        .to_string(),
                );
            }
            let mut bodies = Vec::new();
            for item in &items {
                if let Some(body) = process_single(backend, item, None).body {
                    bodies.push(body);
                }
            }
            if bodies.is_empty() {
                None
            } else {
                Some(Value::Array(bodies).to_string())
            }
        }
        other => process_single(backend, &other, None)
            .body
            .map(|value| value.to_string()),
    }
}

fn process_single(backend: &dyn McpBackend, message: &Value, http: Option<&HttpMeta>) -> Reply {
    let Some(object) = message.as_object() else {
        return plain_error(400, &Value::Null, -32600, "Invalid Request: expected a JSON object");
    };
    let id_present = object.contains_key("id");
    let id = match object.get("id") {
        None => Value::Null,
        Some(value @ (Value::String(_) | Value::Number(_) | Value::Null)) => value.clone(),
        Some(_) => {
            return plain_error(
                400,
                &Value::Null,
                -32600,
                "Invalid Request: id must be a string, number or null",
            )
        }
    };
    if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return plain_error(400, &id, -32600, "Invalid Request: jsonrpc must be \"2.0\"");
    }
    let Some(method_value) = object.get("method") else {
        if object.contains_key("result") || object.contains_key("error") {
            // A client response (or something shaped like one): nothing to answer.
            return Reply { status: 202, body: None };
        }
        return plain_error(400, &id, -32600, "Invalid Request: missing method");
    };
    let Some(method) = method_value.as_str() else {
        return plain_error(400, &id, -32600, "Invalid Request: method must be a string");
    };
    if !id_present {
        // Notifications never get a response.
        return Reply { status: 202, body: None };
    }

    let params = match object.get("params") {
        None | Some(Value::Null) => json!({}),
        Some(value @ Value::Object(_)) => value.clone(),
        Some(_) => {
            return Reply {
                status: 200,
                body: Some(error_response(
                    &id,
                    -32602,
                    "Invalid params: params must be an object",
                    None,
                )),
            }
        }
    };

    let modern_version = if method == "initialize" {
        None
    } else {
        params
            .get("_meta")
            .and_then(|meta| meta.get("io.modelcontextprotocol/protocolVersion"))
            .and_then(Value::as_str)
    };

    if let Some(version) = modern_version {
        // ---- Modern (stateless, per-request metadata) ----
        if !MODERN_PROTOCOL_VERSIONS.contains(&version) {
            return unsupported_protocol_version(&id, version);
        }
        let meta = params.get("_meta").cloned().unwrap_or(Value::Null);
        let Some(capabilities) = meta
            .get("io.modelcontextprotocol/clientCapabilities")
            .filter(|value| value.is_object())
        else {
            return Reply {
                status: 400,
                body: Some(error_response(
                    &id,
                    -32602,
                    "Invalid params: _meta.io.modelcontextprotocol/clientCapabilities is required and must be an object",
                    None,
                )),
            };
        };
        let _ = capabilities;
        if let Some(http) = http {
            if let Some(mismatch) = validate_modern_headers(http, &params, method, version) {
                return header_mismatch(&id, &mismatch);
            }
        }
        match dispatch(backend, method, &params, true) {
            Ok(result) => Reply {
                status: 200,
                body: Some(result_response(&id, complete_result(result, true))),
            },
            Err(error) => Reply {
                status: error.http_status,
                body: Some(error_response(&id, error.code, &error.message, error.data)),
            },
        }
    } else {
        // ---- Legacy (initialize handshake) ----
        match dispatch(backend, method, &params, false) {
            Ok(result) => Reply {
                status: 200,
                body: Some(result_response(&id, complete_result(result, false))),
            },
            Err(error) => Reply {
                status: error.http_status,
                body: Some(error_response(&id, error.code, &error.message, error.data)),
            },
        }
    }
}

/// Adds `resultType` and the server's `_meta` identity to a modern result.
fn complete_result(mut result: Value, modern: bool) -> Value {
    if modern {
        if let Value::Object(ref mut map) = result {
            map.insert("resultType".into(), json!("complete"));
            match map.get_mut("_meta") {
                Some(Value::Object(meta)) => {
                    meta.insert("io.modelcontextprotocol/serverInfo".into(), server_info());
                }
                _ => {
                    map.insert("_meta".into(), server_info_meta());
                }
            }
        }
    }
    result
}

/// Checks the Streamable HTTP headers a modern request must carry against the body.
/// Returns the mismatch description, or `None` when everything lines up.
fn validate_modern_headers(
    http: &HttpMeta,
    params: &Value,
    method: &str,
    version: &str,
) -> Option<String> {
    match http.protocol_version.as_deref() {
        None => return Some("missing required header MCP-Protocol-Version".to_string()),
        Some(header) if header != version => {
            return Some(format!(
                "MCP-Protocol-Version header value '{header}' does not match body value '{version}'"
            ))
        }
        Some(_) => {}
    }
    match http.method.as_deref() {
        None => return Some("missing required header Mcp-Method".to_string()),
        Some(header) if header != method => {
            return Some(format!(
                "Mcp-Method header value '{header}' does not match body value '{method}'"
            ))
        }
        Some(_) => {}
    }
    let expected_name = match method {
        "tools/call" | "prompts/get" => params.get("name").and_then(Value::as_str),
        "resources/read" => params.get("uri").and_then(Value::as_str),
        _ => None,
    };
    if let Some(expected) = expected_name {
        let header_label = "Mcp-Name";
        match http.name.as_deref() {
            None => return Some(format!("missing required header {header_label}")),
            Some(raw) => match decode_header_value(raw) {
                Some(decoded) if decoded == expected => {}
                Some(decoded) => {
                    return Some(format!(
                        "{header_label} header value '{decoded}' does not match body value '{expected}'"
                    ))
                }
                None => return Some(format!("{header_label} header value is not valid base64")),
            },
        }
    }
    None
}

/// Decodes the `=?base64?...?=` sentinel used for non-header-safe `Mcp-Name` values. Plain
/// values are returned unchanged.
fn decode_header_value(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.starts_with("=?base64?") && trimmed.ends_with("?=") && trimmed.len() >= 11 {
        let payload = &trimmed[9..trimmed.len() - 2];
        let bytes = base64_decode(payload)?;
        String::from_utf8(bytes).ok()
    } else {
        Some(raw.to_string())
    }
}

fn base64_decode(input: &str) -> Option<Vec<u8>> {
    fn value(byte: u8) -> Option<u8> {
        match byte {
            b'A'..=b'Z' => Some(byte - b'A'),
            b'a'..=b'z' => Some(byte - b'a' + 26),
            b'0'..=b'9' => Some(byte - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if bytes.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for (index, chunk) in bytes.chunks(4).enumerate() {
        let last = index + 1 == bytes.len() / 4;
        let a = value(chunk[0])?;
        let b = value(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        match chunk[2] {
            b'=' => {
                if chunk[3] != b'=' || !last {
                    return None;
                }
            }
            c => {
                let c = value(c)?;
                out.push((b << 4) | (c >> 2));
                match chunk[3] {
                    b'=' => {
                        if !last {
                            return None;
                        }
                    }
                    d => {
                        let d = value(d)?;
                        out.push((c << 6) | d);
                    }
                }
            }
        }
    }
    Some(out)
}

// ---------------------------------------------------------------------------------------------
// Method dispatch
// ---------------------------------------------------------------------------------------------

fn dispatch(
    backend: &dyn McpBackend,
    method: &str,
    params: &Value,
    modern: bool,
) -> Result<Value, RpcError> {
    match method {
        "initialize" => {
            let requested = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or("");
            let negotiated = if LEGACY_PROTOCOL_VERSIONS.contains(&requested) {
                requested
            } else {
                LATEST_LEGACY_VERSION
            };
            Ok(json!({
                "protocolVersion": negotiated,
                "capabilities": legacy_capabilities(),
                "serverInfo": server_info(),
                "instructions": INSTRUCTIONS
            }))
        }
        "ping" => {
            if modern {
                Err(RpcError::method_not_found(method, true))
            } else {
                Ok(json!({}))
            }
        }
        "server/discover" => {
            if !modern {
                return Err(RpcError::method_not_found(method, false));
            }
            Ok(json!({
                "supportedVersions": SUPPORTED_VERSIONS,
                "capabilities": discover_capabilities(),
                "instructions": INSTRUCTIONS,
                "ttlMs": 3_600_000,
                "cacheScope": "public"
            }))
        }
        "tools/list" => Ok(json!({
            "tools": tool_definitions(),
            "ttlMs": 300_000,
            "cacheScope": "public"
        })),
        "tools/call" => call_tool_request(backend, params),
        "resources/list" => Ok(json!({
            "resources": resource_definitions(),
            "ttlMs": 300_000,
            "cacheScope": "public"
        })),
        "resources/templates/list" => Ok(json!({
            "resourceTemplates": [],
            "ttlMs": 300_000,
            "cacheScope": "public"
        })),
        "resources/read" => read_resource(backend, params, modern),
        "prompts/list" => Ok(json!({
            "prompts": prompt_definitions(),
            "ttlMs": 300_000,
            "cacheScope": "public"
        })),
        "prompts/get" => get_prompt(params),
        other => Err(RpcError::method_not_found(other, modern)),
    }
}

fn call_tool_request(backend: &dyn McpBackend, params: &Value) -> Result<Value, RpcError> {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return Err(RpcError::invalid_params("Missing required parameter: name"));
    };
    if !is_known_tool(name) {
        return Err(RpcError::invalid_params(format!("Unknown tool: {name}")));
    }
    let arguments = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
    match call_tool(backend, name, &arguments) {
        Ok(value) => {
            let text = serde_json::to_string_pretty(&value).unwrap_or_else(|_| value.to_string());
            let structured = match value {
                Value::Object(_) => value,
                Value::Array(items) => json!({ "items": items }),
                other => json!({ "value": other }),
            };
            Ok(json!({
                "content": [{ "type": "text", "text": text }],
                "structuredContent": structured,
                "isError": false
            }))
        }
        Err(message) => Ok(json!({
            "content": [{ "type": "text", "text": message }],
            "isError": true
        })),
    }
}

pub fn resource_definitions() -> Value {
    json!([
        {
            "uri": "opennetlimit://status",
            "name": "service-status",
            "title": "OpenNetLimit-RS service status",
            "description": "Live service diagnostics: running/paused state, errors, active rules and packet counters.",
            "mimeType": "application/json"
        },
        {
            "uri": "opennetlimit://snapshot",
            "name": "traffic-snapshot",
            "title": "Active traffic snapshot",
            "description": "Current per-process download and upload rates for the busiest processes with traffic right now.",
            "mimeType": "application/json"
        },
        {
            "uri": "opennetlimit://rules",
            "name": "bandwidth-rules",
            "title": "Bandwidth rules",
            "description": "All bandwidth rules as JSON.",
            "mimeType": "application/json"
        },
        {
            "uri": "opennetlimit://pc-limit",
            "name": "pc-limit",
            "title": "Whole-PC limit",
            "description": "Whole-PC download/upload caps and whether LAN traffic counts.",
            "mimeType": "application/json"
        },
        {
            "uri": "opennetlimit://docs/mcp",
            "name": "mcp-guide",
            "title": "OpenNetLimit-RS MCP guide",
            "description": "How AI agents should use the OpenNetLimit-RS tools, units and security model.",
            "mimeType": "text/markdown"
        }
    ])
}

fn read_resource(
    backend: &dyn McpBackend,
    params: &Value,
    modern: bool,
) -> Result<Value, RpcError> {
    let Some(uri) = params.get("uri").and_then(Value::as_str) else {
        return Err(RpcError::invalid_params("Missing required parameter: uri"));
    };
    if !tools::resource_uris().contains(uri) {
        return Err(RpcError::resource_not_found(uri, modern));
    }
    let (mime, text) = match uri {
        "opennetlimit://status" => (
            "application/json",
            call_tool(backend, "get_status", &json!({})).map_err(RpcError::internal)?,
        ),
        "opennetlimit://rules" => (
            "application/json",
            call_tool(backend, "list_rules", &json!({})).map_err(RpcError::internal)?,
        ),
        "opennetlimit://pc-limit" => (
            "application/json",
            call_tool(backend, "get_pc_limit", &json!({})).map_err(RpcError::internal)?,
        ),
        "opennetlimit://snapshot" => (
            "application/json",
            call_tool(
                backend,
                "get_traffic_snapshot",
                &json!({ "activeOnly": true, "limit": 50 }),
            )
            .map_err(RpcError::internal)?,
        ),
        "opennetlimit://docs/mcp" => ("text/markdown", json!(MCP_GUIDE)),
        _ => return Err(RpcError::resource_not_found(uri, modern)),
    };
    let text = match text {
        Value::String(text) => text,
        other => serde_json::to_string_pretty(&other).unwrap_or_else(|_| other.to_string()),
    };
    Ok(json!({
        "contents": [{ "uri": uri, "mimeType": mime, "text": text }],
        "ttlMs": 5_000,
        "cacheScope": "private"
    }))
}

pub fn prompt_definitions() -> Value {
    json!([
        {
            "name": "find_bandwidth_hogs",
            "title": "Find bandwidth hogs",
            "description": "Inspect live traffic, explain which apps are using the connection and propose limits.",
            "arguments": [
                {
                    "name": "context",
                    "description": "Optional context, e.g. 'video calls are lagging' or 'who is downloading?'.",
                    "required": false
                }
            ]
        },
        {
            "name": "limit_app",
            "title": "Limit an app",
            "description": "Look up an app's traffic and add a bandwidth rule for it.",
            "arguments": [
                { "name": "app", "description": "Process name without .exe, e.g. steam.", "required": true },
                { "name": "downloadKBps", "description": "Download cap in KB/s (1024 = 1 MB/s).", "required": false },
                { "name": "uploadKBps", "description": "Upload cap in KB/s.", "required": false }
            ]
        },
        {
            "name": "network_report",
            "title": "Network report",
            "description": "Summarize engine status, top talkers, quota usage and recent alerts.",
            "arguments": []
        },
        {
            "name": "pause_for_gaming",
            "title": "Pause for gaming",
            "description": "Pause OpenNetLimit-RS (unloads the WinDivert driver) for a game session and resume afterwards.",
            "arguments": []
        }
    ])
}

fn prompt_arg(params: &Value, key: &str) -> Option<String> {
    let value = params.get("arguments")?.get(key)?;
    match value {
        Value::String(text) if !text.trim().is_empty() => Some(text.trim().to_string()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(flag) => Some(flag.to_string()),
        _ => None,
    }
}

fn prompt_message(description: &str, text: &str) -> Value {
    json!({
        "description": description,
        "messages": [{
            "role": "user",
            "content": { "type": "text", "text": text }
        }]
    })
}

fn get_prompt(params: &Value) -> Result<Value, RpcError> {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return Err(RpcError::invalid_params("Missing required parameter: name"));
    };
    match name {
        "find_bandwidth_hogs" => {
            let context = prompt_arg(params, "context")
                .map(|c| format!(" The user says: \"{c}\"."))
                .unwrap_or_default();
            Ok(prompt_message(
                "Find what is using bandwidth and propose rules",
                &format!(
                    "Use OpenNetLimit-RS to find out what is using the network on this PC.{context}\n\
                     1. Call get_traffic_snapshot with activeOnly=true and limit=15.\n\
                     2. Call get_status and list_rules to see whether limiting is active and which rules already exist.\n\
                     3. Explain in plain language which processes are using download and upload bandwidth (show MB/s or KB/s: divide bytes per second by 1048576 or 1024).\n\
                     4. If an app should be limited, propose a specific add_rule call (processName, downloadKBps, uploadKBps, optional action Block/Allow or trafficPriority) and ask the user before applying it."
                ),
            ))
        }
        "limit_app" => {
            let Some(app) = prompt_arg(params, "app") else {
                return Err(RpcError::invalid_params("Missing required argument: app"));
            };
            let download = prompt_arg(params, "downloadKBps");
            let upload = prompt_arg(params, "uploadKBps");
            let rates = match (&download, &upload) {
                (Some(d), Some(u)) => format!("downloadKBps={d} and uploadKBps={u}"),
                (Some(d), None) => format!("downloadKBps={d}"),
                (None, Some(u)) => format!("uploadKBps={u}"),
                (None, None) => "downloadKBps/uploadKBps chosen from what you observe".to_string(),
            };
            Ok(prompt_message(
                "Limit one app's bandwidth",
                &format!(
                    "Limit the app \"{app}\" with OpenNetLimit-RS.\n\
                     1. Call list_rules and get_traffic_snapshot with process=\"{app}\" to check for an existing rule and current usage.\n\
                     2. Unless a rule already covers it, add one with add_rule: processName=\"{app}\" and rates in KB/s ({rates}). Remember 1024 KB/s = 1 MB/s.\n\
                     3. Show the user the rule that was added and its id, and tell them how to change or remove it later (update_rule / remove_rule). If add_rule fails for lack of rights, explain that OpenNetLimit-RS needs an administrator or an API key."
                ),
            ))
        }
        "network_report" => Ok(prompt_message(
            "OpenNetLimit-RS network report",
            "Create a short network report for this PC using OpenNetLimit-RS.\n\
             1. Call get_status, get_pc_limit, get_stats_top with days=7 and limit=10, list_quotas and get_alert_events with limit=20.\n\
             2. Summarize: is the engine running or paused, the whole-PC limit, the top bandwidth users over the last week (in MB/GB), any quotas close to or over their cap, and recent alerts.\n\
             3. Finish with up to three concrete suggestions (for example limiting a heavy app, blocking one that should not be online, or adjusting the whole-PC limit) and ask before changing anything.",
        )),
        "pause_for_gaming" => Ok(prompt_message(
            "Pause OpenNetLimit-RS for gaming",
            "The user wants to pause OpenNetLimit-RS while playing a game.\n\
             1. Call get_status. If it is not running, tell the user there is nothing to pause.\n\
             2. Confirm with the user that pausing unloads the WinDivert driver and stops all bandwidth limits and monitoring until resumed. Ask whether the pause should survive a reboot (stayPaused).\n\
             3. After confirmation call pause_engine with stayPaused. If the reply has a non-empty driverLoadedReason, report that the driver is still loaded and quote the reason.\n\
             4. Remind the user to call resume_engine (or run `onl resume`) when they are done gaming.",
        )),
        other => Err(RpcError::invalid_params(format!("Unknown prompt: {other}"))),
    }
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct MockBackend {
        calls: Mutex<Vec<(String, String, Option<String>)>>,
        respond: Box<dyn Fn(&str, &str, Option<&str>) -> Result<Value, String> + Send + Sync>,
    }

    impl MockBackend {
        fn new(
            respond: impl Fn(&str, &str, Option<&str>) -> Result<Value, String> + Send + Sync + 'static,
        ) -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                respond: Box::new(respond),
            }
        }

        fn calls(&self) -> Vec<(String, String, Option<String>)> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl McpBackend for MockBackend {
        fn request(&self, method: &str, path: &str, body: Option<&str>) -> Result<Value, String> {
            self.calls
                .lock()
                .unwrap()
                .push((method.to_string(), path.to_string(), body.map(str::to_string)));
            (self.respond)(method, path, body)
        }
    }

    fn sample_backend() -> MockBackend {
        MockBackend::new(|method, path, body| match (method, path) {
            ("GET", "/api/v1/status") => Ok(json!({ "running": true, "paused": false })),
            ("GET", "/api/v1/rules") => Ok(json!([])),
            ("POST", "/api/v1/rules") => {
                let parsed: Value = serde_json::from_str(body.unwrap_or("{}")).unwrap();
                Ok(json!({ "ok": true, "id": "11111111-1111-4111-8111-111111111111", "rule": parsed }))
            }
            ("GET", "/api/v1/pc-limit") => Ok(json!({ "downloadBytesPerSecond": 0 })),
            ("GET", "/api/v1/snapshot") => Ok(json!({
                "timestamp": "2026-01-01T00:00:00Z",
                "totalDownloadBytesPerSecond": 3000,
                "totalUploadBytesPerSecond": 100,
                "processes": [
                    { "processName": "steam", "processPath": "C:\\Steam\\steam.exe", "currentDownloadBytesPerSecond": 2048, "currentUploadBytesPerSecond": 64 },
                    { "processName": "idle", "processPath": "C:\\idle.exe", "currentDownloadBytesPerSecond": 0, "currentUploadBytesPerSecond": 0 }
                ]
            })),
            _ => Err("rule not found".to_string()),
        })
    }

    fn request(id: i64, method: &str, params: Value) -> String {
        json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }).to_string()
    }

    fn parse_http(reply: &HttpMessageReply) -> Value {
        serde_json::from_str(reply.body.as_deref().expect("body")).unwrap()
    }

    #[test]
    fn initialize_negotiates_legacy_version() {
        let backend = sample_backend();
        let line = request(
            1,
            "initialize",
            json!({ "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "test", "version": "1" } }),
        );
        let out = handle_stdio_message(&backend, &line).unwrap();
        let value: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(value["id"], 1);
        assert_eq!(value["result"]["protocolVersion"], "2025-06-18");
        assert_eq!(value["result"]["serverInfo"]["name"], "opennetlimit");
        assert!(value["result"]["capabilities"]["tools"].is_object());
        assert!(value["result"].get("resultType").is_none(), "legacy results have no resultType");

        // An unknown requested version gets the latest legacy version the server supports.
        let line = request(2, "initialize", json!({ "protocolVersion": "1999-01-01" }));
        let value: Value = serde_json::from_str(&handle_stdio_message(&backend, &line).unwrap()).unwrap();
        assert_eq!(value["result"]["protocolVersion"], LATEST_LEGACY_VERSION);
        assert!(backend.calls().is_empty(), "initialize does not touch the service");
    }

    #[test]
    fn initialized_notification_gets_no_reply() {
        let backend = sample_backend();
        let line = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        assert_eq!(handle_stdio_message(&backend, line), None);
        let reply = handle_http_message(&backend, line, None);
        assert_eq!(reply.status, 202);
        assert!(reply.body.is_none());
    }

    #[test]
    fn tools_list_exposes_catalogue() {
        let backend = sample_backend();
        let line = request(3, "tools/list", json!({}));
        let value: Value = serde_json::from_str(&handle_stdio_message(&backend, &line).unwrap()).unwrap();
        let tools = value["result"]["tools"].as_array().unwrap();
        let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert_eq!(names.len(), TOOL_NAMES.len());
        for expected in ["get_status", "get_traffic_snapshot", "add_rule", "set_pc_limit", "answer_ask", "pause_engine"] {
            assert!(names.contains(&expected), "missing tool {expected}");
        }
        assert!(value["result"]["ttlMs"].is_number());
        assert_eq!(value["result"]["cacheScope"], "public");
        // Every tool has a JSON Schema input object.
        for tool in tools {
            assert_eq!(tool["inputSchema"]["type"], "object", "{}", tool["name"]);
            assert!(tool["description"].as_str().is_some_and(|d| !d.is_empty()));
        }
        assert!(backend.calls().is_empty());
    }

    #[test]
    fn tools_call_runs_tool_and_returns_text_and_structured_content() {
        let backend = sample_backend();
        let line = request(4, "tools/call", json!({ "name": "get_status", "arguments": {} }));
        let value: Value = serde_json::from_str(&handle_stdio_message(&backend, &line).unwrap()).unwrap();
        assert_eq!(value["result"]["isError"], false);
        assert_eq!(value["result"]["structuredContent"]["running"], true);
        let text = value["result"]["content"][0]["text"].as_str().unwrap();
        let parsed: Value = serde_json::from_str(text).unwrap();
        assert_eq!(parsed["running"], true);
        assert_eq!(backend.calls()[0], ("GET".into(), "/api/v1/status".into(), None));
    }

    #[test]
    fn add_rule_converts_kbps_alias_to_bytes_per_second() {
        let backend = sample_backend();
        let line = request(
            5,
            "tools/call",
            json!({ "name": "add_rule", "arguments": { "processName": "steam", "downloadKBps": 2048, "uploadKBps": 64.5, "action": "Limit" } }),
        );
        let value: Value = serde_json::from_str(&handle_stdio_message(&backend, &line).unwrap()).unwrap();
        assert_eq!(value["result"]["isError"], false, "{value}");
        let calls = backend.calls();
        assert_eq!(calls[0].0, "POST");
        assert_eq!(calls[0].1, "/api/v1/rules");
        let sent: Value = serde_json::from_str(calls[0].2.as_deref().unwrap()).unwrap();
        assert_eq!(sent["downloadBytesPerSecond"], 2048 * 1024);
        assert_eq!(sent["uploadBytesPerSecond"], (64.5f64 * 1024.0).round() as i64);
        assert_eq!(sent["processName"], "steam");
        assert!(sent.get("downloadKBps").is_none());
    }

    #[test]
    fn tool_execution_errors_are_reported_with_is_error() {
        let backend = sample_backend();
        // Invalid rule id is caught before calling the service.
        let line = request(6, "tools/call", json!({ "name": "remove_rule", "arguments": { "id": "not-a-uuid" } }));
        let value: Value = serde_json::from_str(&handle_stdio_message(&backend, &line).unwrap()).unwrap();
        assert_eq!(value["result"]["isError"], true);
        assert!(value["result"]["content"][0]["text"].as_str().unwrap().contains("not a rule id"));
        assert!(backend.calls().is_empty());

        // Backend refusal becomes a tool error the model can read.
        let line = request(7, "tools/call", json!({ "name": "remove_rule", "arguments": { "id": "11111111-1111-4111-8111-111111111111" } }));
        let value: Value = serde_json::from_str(&handle_stdio_message(&backend, &line).unwrap()).unwrap();
        assert_eq!(value["result"]["isError"], true);
        assert!(value["result"]["content"][0]["text"].as_str().unwrap().contains("rule not found"));
    }

    #[test]
    fn unknown_tool_is_a_protocol_error() {
        let backend = sample_backend();
        let line = request(8, "tools/call", json!({ "name": "format_disk", "arguments": {} }));
        let value: Value = serde_json::from_str(&handle_stdio_message(&backend, &line).unwrap()).unwrap();
        assert!(value.get("result").is_none());
        assert_eq!(value["error"]["code"], -32602);
        assert!(value["error"]["message"].as_str().unwrap().contains("Unknown tool"));
    }

    #[test]
    fn snapshot_is_compacted_and_sorted_busiest_first() {
        let backend = sample_backend();
        let line = request(9, "tools/call", json!({ "name": "get_traffic_snapshot", "arguments": { "activeOnly": true, "limit": 5 } }));
        let value: Value = serde_json::from_str(&handle_stdio_message(&backend, &line).unwrap()).unwrap();
        let structured = &value["result"]["structuredContent"];
        assert_eq!(structured["processCount"], 2);
        assert_eq!(structured["matchedCount"], 1);
        assert_eq!(structured["returnedCount"], 1);
        assert_eq!(structured["processes"][0]["processName"], "steam");
        assert_eq!(structured["totalDownloadBytesPerSecond"], 3000);
    }

    #[test]
    fn set_pc_limit_converts_units_and_requires_a_cap() {
        let backend = sample_backend();
        let line = request(10, "tools/call", json!({ "name": "set_pc_limit", "arguments": { "downloadKBps": 1024, "uploadKBps": 256 } }));
        let value: Value = serde_json::from_str(&handle_stdio_message(&backend, &line).unwrap()).unwrap();
        // The mock backend has no PUT handler, so the call reaches it and the error is surfaced.
        assert_eq!(value["result"]["isError"], true);
        let calls = backend.calls();
        assert_eq!(calls[0].0, "PUT");
        assert_eq!(calls[0].1, "/api/v1/pc-limit");
        let sent: Value = serde_json::from_str(calls[0].2.as_deref().unwrap()).unwrap();
        assert_eq!(sent["downloadBytesPerSecond"], 1024 * 1024);
        assert_eq!(sent["uploadBytesPerSecond"], 256 * 1024);
        assert_eq!(sent["includeLan"], false);

        let line = request(11, "tools/call", json!({ "name": "set_pc_limit", "arguments": {} }));
        let value: Value = serde_json::from_str(&handle_stdio_message(&backend, &line).unwrap()).unwrap();
        assert_eq!(value["result"]["isError"], true);
        assert!(value["result"]["content"][0]["text"].as_str().unwrap().contains("downloadKBps"));
    }

    #[test]
    fn resources_list_and_read() {
        let backend = sample_backend();
        let line = request(20, "resources/list", json!({}));
        let value: Value = serde_json::from_str(&handle_stdio_message(&backend, &line).unwrap()).unwrap();
        let resources = value["result"]["resources"].as_array().unwrap();
        assert_eq!(resources.len(), 5);
        assert!(resources.iter().any(|r| r["uri"] == "opennetlimit://docs/mcp"));

        let line = request(21, "resources/read", json!({ "uri": "opennetlimit://status" }));
        let value: Value = serde_json::from_str(&handle_stdio_message(&backend, &line).unwrap()).unwrap();
        assert_eq!(value["result"]["contents"][0]["mimeType"], "application/json");
        let parsed: Value = serde_json::from_str(value["result"]["contents"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(parsed["running"], true);

        let line = request(22, "resources/read", json!({ "uri": "opennetlimit://docs/mcp" }));
        let value: Value = serde_json::from_str(&handle_stdio_message(&backend, &line).unwrap()).unwrap();
        assert_eq!(value["result"]["contents"][0]["mimeType"], "text/markdown");
        assert!(value["result"]["contents"][0]["text"].as_str().unwrap().contains("/mcp"));

        // Unknown resource: legacy error code -32002.
        let line = request(23, "resources/read", json!({ "uri": "opennetlimit://nope" }));
        let value: Value = serde_json::from_str(&handle_stdio_message(&backend, &line).unwrap()).unwrap();
        assert_eq!(value["error"]["code"], -32002);
    }

    #[test]
    fn prompts_list_and_get() {
        let backend = sample_backend();
        let line = request(30, "prompts/list", json!({}));
        let value: Value = serde_json::from_str(&handle_stdio_message(&backend, &line).unwrap()).unwrap();
        let prompts = value["result"]["prompts"].as_array().unwrap();
        assert!(prompts.iter().any(|p| p["name"] == "find_bandwidth_hogs"));
        assert!(prompts.iter().any(|p| p["name"] == "limit_app"));

        let line = request(31, "prompts/get", json!({ "name": "limit_app", "arguments": { "app": "steam", "downloadKBps": 2048 } }));
        let value: Value = serde_json::from_str(&handle_stdio_message(&backend, &line).unwrap()).unwrap();
        let text = value["result"]["messages"][0]["content"]["text"].as_str().unwrap();
        assert!(text.contains("steam"));
        assert!(text.contains("downloadKBps=2048"));
        assert_eq!(value["result"]["messages"][0]["role"], "user");

        let line = request(32, "prompts/get", json!({ "name": "limit_app", "arguments": {} }));
        let value: Value = serde_json::from_str(&handle_stdio_message(&backend, &line).unwrap()).unwrap();
        assert_eq!(value["error"]["code"], -32602);

        let line = request(33, "prompts/get", json!({ "name": "nope" }));
        let value: Value = serde_json::from_str(&handle_stdio_message(&backend, &line).unwrap()).unwrap();
        assert_eq!(value["error"]["code"], -32602);
    }

    #[test]
    fn modern_discover_and_tools_use_per_request_meta() {
        let backend = sample_backend();
        let meta = json!({
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientInfo": { "name": "ModernClient", "version": "1.0.0" },
            "io.modelcontextprotocol/clientCapabilities": {}
        });
        let line = request(40, "server/discover", json!({ "_meta": meta }));
        let reply = handle_http_message(&backend, &line, None);
        assert_eq!(reply.status, 200);
        let value = parse_http(&reply);
        let result = &value["result"];
        assert_eq!(result["resultType"], "complete");
        assert_eq!(result["supportedVersions"][0], "2026-07-28");
        assert!(result["supportedVersions"].as_array().unwrap().contains(&json!("2025-11-25")));
        assert_eq!(result["_meta"]["io.modelcontextprotocol/serverInfo"]["name"], "opennetlimit");
        assert_eq!(result["cacheScope"], "public");
        assert!(result["ttlMs"].is_number());

        let line = request(41, "tools/list", json!({ "_meta": meta }));
        let value = parse_http(&handle_http_message(&backend, &line, None));
        assert_eq!(value["result"]["resultType"], "complete");
        assert!(value["result"]["_meta"]["io.modelcontextprotocol/serverInfo"]["version"].is_string());
        assert_eq!(value["result"]["tools"].as_array().unwrap().len(), TOOL_NAMES.len());

        // Old stateless methods are gone in the modern revision.
        let line = request(42, "ping", json!({ "_meta": meta }));
        let reply = handle_http_message(&backend, &line, None);
        assert_eq!(reply.status, 404);
        let value = parse_http(&reply);
        assert_eq!(value["error"]["code"], -32601);
    }

    #[test]
    fn modern_request_with_unknown_version_gets_unsupported_protocol_version() {
        let backend = sample_backend();
        let line = request(43, "tools/list", json!({
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "1900-01-01",
                "io.modelcontextprotocol/clientCapabilities": {}
            }
        }));
        let reply = handle_http_message(&backend, &line, None);
        assert_eq!(reply.status, 400);
        let value = parse_http(&reply);
        assert_eq!(value["error"]["code"], -32022);
        assert_eq!(value["error"]["data"]["requested"], "1900-01-01");
        assert!(value["error"]["data"]["supported"].as_array().unwrap().contains(&json!("2026-07-28")));

        // A legacy version sent in modern per-request metadata is not a modern version.
        let line = request(44, "tools/list", json!({
            "_meta": { "io.modelcontextprotocol/protocolVersion": "2025-11-25", "io.modelcontextprotocol/clientCapabilities": {} }
        }));
        let value = parse_http(&handle_http_message(&backend, &line, None));
        assert_eq!(value["error"]["code"], -32022);
    }

    #[test]
    fn modern_request_requires_client_capabilities() {
        let backend = sample_backend();
        let line = request(45, "tools/list", json!({
            "_meta": { "io.modelcontextprotocol/protocolVersion": "2026-07-28" }
        }));
        let reply = handle_http_message(&backend, &line, None);
        assert_eq!(reply.status, 400);
        let value = parse_http(&reply);
        assert_eq!(value["error"]["code"], -32602);
        assert!(value["error"]["message"].as_str().unwrap().contains("clientCapabilities"));
    }

    #[test]
    fn modern_http_request_validates_mirrored_headers() {
        let backend = sample_backend();
        let meta = json!({
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {}
        });
        let body = request(50, "tools/call", json!({ "name": "get_status", "arguments": {}, "_meta": meta }));
        let good = HttpMeta {
            protocol_version: Some("2026-07-28".into()),
            method: Some("tools/call".into()),
            name: Some("get_status".into()),
        };
        let reply = handle_http_message(&backend, &body, Some(&good));
        assert_eq!(reply.status, 200, "{:?}", reply.body);
        assert_eq!(parse_http(&reply)["result"]["isError"], false);

        // Missing MCP-Protocol-Version.
        let mut headers = good.clone();
        headers.protocol_version = None;
        let reply = handle_http_message(&backend, &body, Some(&headers));
        assert_eq!(reply.status, 400);
        assert_eq!(parse_http(&reply)["error"]["code"], -32020);
        assert!(parse_http(&reply)["error"]["message"].as_str().unwrap().contains("MCP-Protocol-Version"));

        // Mismatched protocol version.
        let mut headers = good.clone();
        headers.protocol_version = Some("2025-11-25".into());
        let reply = handle_http_message(&backend, &body, Some(&headers));
        assert_eq!(reply.status, 400);
        assert_eq!(parse_http(&reply)["error"]["code"], -32020);
        assert_eq!(parse_http(&reply)["id"], 50);

        // Missing Mcp-Method.
        let mut headers = good.clone();
        headers.method = None;
        let reply = handle_http_message(&backend, &body, Some(&headers));
        assert_eq!(parse_http(&reply)["error"]["code"], -32020);

        // Wrong Mcp-Name.
        let mut headers = good.clone();
        headers.name = Some("list_rules".into());
        let reply = handle_http_message(&backend, &body, Some(&headers));
        assert_eq!(reply.status, 400);
        let value = parse_http(&reply);
        assert_eq!(value["error"]["code"], -32020);
        assert!(value["error"]["message"].as_str().unwrap().contains("Mcp-Name"));

        // Missing Mcp-Name on a name-bearing call.
        let mut headers = good.clone();
        headers.name = None;
        let reply = handle_http_message(&backend, &body, Some(&headers));
        assert_eq!(parse_http(&reply)["error"]["code"], -32020);

        // tools/list needs no Mcp-Name.
        let list_body = request(51, "tools/list", json!({ "_meta": meta }));
        let list_headers = HttpMeta {
            protocol_version: Some("2026-07-28".into()),
            method: Some("tools/list".into()),
            name: None,
        };
        assert_eq!(handle_http_message(&backend, &list_body, Some(&list_headers)).status, 200);
    }

    #[test]
    fn modern_mcp_name_accepts_base64_sentinel() {
        let backend = sample_backend();
        // "c3RlYW0=" is "steam" in base64.
        let meta = json!({
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {}
        });
        let body = request(52, "resources/read", json!({ "uri": "opennetlimit://status", "_meta": meta }));
        let headers = HttpMeta {
            protocol_version: Some("2026-07-28".into()),
            method: Some("resources/read".into()),
            name: Some("=?base64?b3Blbm5ldGxpbWl0Oi8vc3RhdHVz?=".into()),
        };
        let reply = handle_http_message(&backend, &body, Some(&headers));
        assert_eq!(reply.status, 200, "{:?}", reply.body);
        assert_eq!(parse_http(&reply)["result"]["resultType"], "complete");

        assert_eq!(decode_header_value("=?base64?c3RlYW0=?=").as_deref(), Some("steam"));
        assert_eq!(decode_header_value("plain").as_deref(), Some("plain"));
        assert_eq!(decode_header_value("=?base64?!!!?="), None);
        assert_eq!(base64_decode("c3RlYW0=").unwrap(), b"steam");
    }

    #[test]
    fn legacy_http_request_skips_modern_header_validation() {
        let backend = sample_backend();
        let body = request(53, "tools/list", json!({}));
        let reply = handle_http_message(&backend, &body, Some(&HttpMeta::default()));
        assert_eq!(reply.status, 200);
        let value = parse_http(&reply);
        assert!(value["result"].get("resultType").is_none());
    }

    #[test]
    fn malformed_json_and_invalid_requests() {
        let backend = sample_backend();
        let reply = handle_http_message(&backend, "{not json", None);
        assert_eq!(reply.status, 400);
        assert_eq!(parse_http(&reply)["error"]["code"], -32700);

        let line = handle_stdio_message(&backend, "   ").is_none();
        assert!(line);

        let line = r#"{"jsonrpc":"1.0","id":1,"method":"tools/list"}"#;
        let value: Value = serde_json::from_str(&handle_stdio_message(&backend, line).unwrap()).unwrap();
        assert_eq!(value["error"]["code"], -32600);

        // A client response is accepted silently.
        let line = r#"{"jsonrpc":"2.0","id":9,"result":{}}"#;
        assert_eq!(handle_stdio_message(&backend, line), None);

        // Unknown method in legacy mode is a JSON-RPC error with HTTP 200.
        let line = json!({ "jsonrpc": "2.0", "id": 7, "method": "sampling/createMessage" }).to_string();
        let reply = handle_http_message(&backend, &line, None);
        assert_eq!(reply.status, 200);
        assert_eq!(parse_http(&reply)["error"]["code"], -32601);
    }

    #[test]
    fn batch_requests_and_notifications() {
        let backend = sample_backend();
        let batch = json!([
            { "jsonrpc": "2.0", "id": 1, "method": "ping" },
            { "jsonrpc": "2.0", "method": "notifications/initialized" },
            { "jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": { "name": "get_status", "arguments": {} } }
        ])
        .to_string();
        let reply = handle_http_message(&backend, &batch, None);
        assert_eq!(reply.status, 200);
        let value = parse_http(&reply);
        let items = value.as_array().unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0]["id"], 1);
        assert_eq!(items[1]["id"], 2);

        // A batch of only notifications is accepted with 202 and no body.
        let batch = json!([{ "jsonrpc": "2.0", "method": "notifications/initialized" }]).to_string();
        let reply = handle_http_message(&backend, &batch, None);
        assert_eq!(reply.status, 202);
        assert!(reply.body.is_none());
    }
}
