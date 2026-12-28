//! MCP tool catalogue and the handlers that translate tool calls into OpenNetLimit-RS REST-style
//! requests. The same handlers serve the stdio bridge (`onl mcp`) and the service's `/mcp`
//! endpoint, so both expose identical tools.

use crate::{arg_bool, arg_f64, arg_i64, arg_str, call, McpBackend};
use serde_json::{json, Map, Value};
use std::collections::HashSet;

pub const TOOL_NAMES: &[&str] = &[
    "get_status",
    "get_traffic_snapshot",
    "list_rules",
    "add_rule",
    "update_rule",
    "remove_rule",
    "import_rules",
    "list_quotas",
    "list_alert_rules",
    "add_alert_rule",
    "update_alert_rule",
    "remove_alert_rule",
    "get_alert_events",
    "get_pc_limit",
    "set_pc_limit",
    "clear_pc_limit",
    "get_stats_top",
    "get_stats_hourly",
    "get_stats_daily",
    "get_connections",
    "get_connection_log",
    "get_connection_history",
    "get_hosts",
    "get_ask_status",
    "set_ask_mode",
    "answer_ask",
    "pause_engine",
    "resume_engine",
];

pub fn is_known_tool(name: &str) -> bool {
    TOOL_NAMES.contains(&name)
}

/// Percent-encodes a query or path segment (RFC 3986 unreserved characters stay as they are).
pub fn url_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(byte as char),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn rule_properties() -> Value {
    json!({
        "name": {"type": "string", "description": "Human-readable rule name, e.g. \"Steam download\"."},
        "enabled": {"type": "boolean", "description": "Whether the rule is on (default true)."},
        "processName": {"type": "string", "description": "Process name without .exe, e.g. \"steam\" (\"steam.exe\" is accepted too)."},
        "processPath": {"type": "string", "description": "Full program path, or a wildcard path like C:\\Games\\Steam\\*.exe."},
        "serviceName": {"type": "string", "description": "Windows service short name (e.g. DoSvc, BITS). Use instead of processName/processPath."},
        "action": {"type": "string", "enum": ["Limit", "Block", "Allow"], "description": "Limit caps bandwidth; Block drops all traffic; Allow adds no limit (useful with trafficPriority or a quota)."},
        "direction": {"type": "string", "enum": ["Both", "Download", "Upload"], "description": "Which direction a Limit applies to (default Both)."},
        "downloadBytesPerSecond": {"type": "integer", "minimum": 0, "description": "Download cap in bytes per second (0 or omitted means uncapped)."},
        "uploadBytesPerSecond": {"type": "integer", "minimum": 0, "description": "Upload cap in bytes per second (0 or omitted means uncapped)."},
        "downloadKBps": {"type": "number", "minimum": 0, "description": "Convenience alias for downloadBytesPerSecond, in KB/s (multiplied by 1024)."},
        "uploadKBps": {"type": "number", "minimum": 0, "description": "Convenience alias for uploadBytesPerSecond, in KB/s (multiplied by 1024)."},
        "limitEachConnection": {"type": "boolean", "description": "Give each connection the rule matches the rule's rates on its own instead of sharing one bucket across them."},
        "trafficPriority": {"type": "string", "enum": ["Low", "Normal", "High"], "description": "Share of the whole-PC limit when it is full: High is 4x Normal, Normal is 4x Low."},
        "priority": {"type": "integer", "description": "Rule match order: higher-priority rules are checked first (default 0)."},
        "remoteAddressFilter": {"type": "string", "description": "Only match connections to this IP address or CIDR, e.g. 10.0.0.0/8."},
        "remotePortFilter": {"type": "integer", "minimum": 1, "maximum": 65535, "description": "Only match connections to this remote port."},
        "protocolFilter": {"type": "string", "enum": ["Tcp", "Udp"], "description": "Only match this transport protocol."},
        "dnsDomainFilter": {"type": "string", "description": "Only match connections to this domain; *.example.com matches subdomains and example.com."},
        "countryFilter": {"type": "array", "items": {"type": "string"}, "description": "Only match remote IPs in these ISO country codes, e.g. [\"NL\",\"DE\"]."},
        "meteredOnly": {"type": "boolean", "description": "Only apply while Windows marks the connection as metered."},
        "networkNames": {"type": "array", "items": {"type": "string"}, "description": "Only apply on these Windows network profile names."},
        "schedule": {
            "type": "object",
            "description": "Local-time schedule for the rule.",
            "properties": {
                "startTime": {"type": "string", "description": "Start time as HH:MM:SS."},
                "endTime": {"type": "string", "description": "End time as HH:MM:SS; may be earlier than startTime for an overnight window."},
                "activeDays": {"type": "array", "items": {"type": "string", "enum": ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"]}}
            }
        },
        "activeFrom": {"type": "string", "format": "date-time", "description": "Rule starts applying at this UTC time (ISO 8601)."},
        "activeUntil": {"type": "string", "format": "date-time", "description": "Rule stops applying after this UTC time (ISO 8601)."},
        "quota": {
            "type": "object",
            "description": "Data cap for the rule's apps.",
            "properties": {
                "limitBytes": {"type": "integer", "minimum": 0},
                "period": {"type": "string", "enum": ["Daily", "Weekly", "Monthly"]},
                "onExceeded": {"type": "string", "enum": ["Throttle", "Block", "WarnOnly"]},
                "throttleBytesPerSecond": {"type": "integer"},
                "warningPercent": {"type": "integer"}
            }
        },
        "groupName": {"type": "string", "description": "Optional rule group name."},
        "profileName": {"type": "string", "description": "Optional profile name."}
    })
}

fn alert_properties() -> Value {
    json!({
        "name": {"type": "string", "description": "Alert name shown in notifications."},
        "enabled": {"type": "boolean", "description": "Whether the alert is on (default true)."},
        "processName": {"type": "string", "description": "Process name to watch, e.g. \"steam\". Omit both process fields to watch every app."},
        "processPath": {"type": "string", "description": "Program path or wildcard path to watch."},
        "direction": {"type": "string", "enum": ["Both", "Download", "Upload"], "description": "Which rate to watch (default Both)."},
        "thresholdBytesPerSecond": {"type": "integer", "minimum": 1, "description": "Alert when the observed rate reaches this many bytes per second."},
        "cooldownSeconds": {"type": "integer", "minimum": 1, "description": "Minimum seconds between alerts for the same process (default 300)."}
    })
}

/// The tools as MCP `tools/list` reports them.
pub fn tool_definitions() -> Value {
    let readonly = |title: &str, description: &str, properties: Value| -> Value {
        json!({
            "name": "",
            "title": title,
            "description": description,
            "inputSchema": {"type": "object", "properties": properties},
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        })
    };
    let mut tools: Vec<Value> = Vec::new();
    let mut push = |value: Value| tools.push(value);

    let mut t = readonly("Service status", "Get OpenNetLimit-RS service status: whether the engine is running or paused, errors, active flows and rules, current network, and packet counters.", json!({}));
    t["name"] = json!("get_status");
    push(t);

    let mut t = readonly(
        "Live traffic snapshot",
        "Get current per-process download and upload rates, totals, limits, blocked state and priority. Rows are sorted by current traffic; use this to find what is using bandwidth before adding a rule.",
        json!({
            "activeOnly": {"type": "boolean", "description": "Only include processes currently sending or receiving traffic (default false)."},
            "process": {"type": "string", "description": "Only include processes whose name or path contains this text (case-insensitive)."},
            "limit": {"type": "integer", "minimum": 1, "maximum": 200, "description": "Maximum processes to return, busiest first (default 25)."}
        }),
    );
    t["name"] = json!("get_traffic_snapshot");
    push(t);

    let mut t = readonly("List rules", "List all bandwidth rules with their ids, targets, actions, rates, schedules, quotas and enabled state.", json!({}));
    t["name"] = json!("list_rules");
    push(t);

    push(json!({
        "name": "add_rule",
        "title": "Add bandwidth rule",
        "description": "Add a rule for a program (processName and/or processPath) or Windows service (serviceName). Examples: limit steam to 2 MB/s down: {\"processName\":\"steam\",\"downloadKBps\":2048}; block a program: {\"processPath\":\"C:\\\\Apps\\\\foo.exe\",\"action\":\"Block\"}; allow zoom with high priority: {\"processName\":\"zoom\",\"action\":\"Allow\",\"trafficPriority\":\"High\"}. Returns the new rule id. Changes need the service to run as administrator; the service's HTTP /mcp endpoint accepts local 127.0.0.1 requests without a token, while the stdio bridge falls back to the CLI transport (elevated prompt or REST API key) against services without /mcp.",
        "inputSchema": {"type": "object", "properties": rule_properties()},
        "annotations": {"readOnlyHint": false, "destructiveHint": false, "idempotentHint": false}
    }));

    let mut props = rule_properties();
    props["id"] = json!({"type": "string", "description": "Id of the rule to replace (from list_rules)."});
    push(json!({
        "name": "update_rule",
        "title": "Update bandwidth rule",
        "description": "Replace an existing rule by id. Provide the rule's full new definition (same fields as add_rule plus the id); omit a field to fall back to its default, so read list_rules first and send the whole rule back with your changes.",
        "inputSchema": {"type": "object", "properties": props, "required": ["id"]},
        "annotations": {"readOnlyHint": false, "destructiveHint": false, "idempotentHint": true}
    }));

    push(json!({
        "name": "remove_rule",
        "title": "Remove bandwidth rule",
        "description": "Delete a bandwidth rule by id (from list_rules).",
        "inputSchema": {"type": "object", "properties": {"id": {"type": "string", "description": "Rule id (UUID)."}}, "required": ["id"]},
        "annotations": {"readOnlyHint": false, "destructiveHint": true, "idempotentHint": true}
    }));

    push(json!({
        "name": "import_rules",
        "title": "Import rules",
        "description": "Import a JSON array of rules (the format list_rules returns). With replace=true the existing rules are replaced.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "rules": {"type": "array", "items": {"type": "object"}, "description": "Array of rule objects."},
                "replace": {"type": "boolean", "description": "Replace all existing rules instead of merging (default false)."}
            },
            "required": ["rules"]
        },
        "annotations": {"readOnlyHint": false, "destructiveHint": true, "idempotentHint": false}
    }));

    let mut t = readonly("Quota states", "Get data-cap quota usage for rules that have quotas: limit, used bytes, period, action and whether the cap is exceeded.", json!({}));
    t["name"] = json!("list_quotas");
    push(t);

    let mut t = readonly("List alert rules", "List bandwidth alert rules (alerts fire when a process's speed crosses a threshold).", json!({}));
    t["name"] = json!("list_alert_rules");
    push(t);

    push(json!({
        "name": "add_alert_rule",
        "title": "Add bandwidth alert",
        "description": "Add a bandwidth alert rule. Example: alert when steam downloads faster than 1 MB/s: {\"name\":\"Steam fast\",\"processName\":\"steam\",\"direction\":\"Download\",\"thresholdBytesPerSecond\":1048576}.",
        "inputSchema": {"type": "object", "properties": alert_properties()},
        "annotations": {"readOnlyHint": false, "destructiveHint": false, "idempotentHint": false}
    }));

    let mut props = alert_properties();
    props["id"] = json!({"type": "string", "description": "Id of the alert rule to replace (from list_alert_rules)."});
    push(json!({
        "name": "update_alert_rule",
        "title": "Update bandwidth alert",
        "description": "Replace an existing bandwidth alert rule by id (send the full rule with your changes).",
        "inputSchema": {"type": "object", "properties": props, "required": ["id"]},
        "annotations": {"readOnlyHint": false, "destructiveHint": false, "idempotentHint": true}
    }));

    push(json!({
        "name": "remove_alert_rule",
        "title": "Remove bandwidth alert",
        "description": "Delete a bandwidth alert rule by id.",
        "inputSchema": {"type": "object", "properties": {"id": {"type": "string", "description": "Alert rule id (UUID)."}}, "required": ["id"]},
        "annotations": {"readOnlyHint": false, "destructiveHint": true, "idempotentHint": true}
    }));

    let mut t = readonly(
        "Recent bandwidth alerts",
        "Get the most recent bandwidth alert events (newest last).",
        json!({"limit": {"type": "integer", "minimum": 1, "maximum": 500, "description": "Maximum events to return (default 100)."}}),
    );
    t["name"] = json!("get_alert_events");
    push(t);

    let mut t = readonly("Whole-PC limit", "Get the whole-PC bandwidth limit: download/upload caps in bytes per second and whether local network traffic counts.", json!({}));
    t["name"] = json!("get_pc_limit");
    push(t);

    push(json!({
        "name": "set_pc_limit",
        "title": "Set whole-PC limit",
        "description": "Cap the total internet traffic of the whole PC, shared by all apps according to their traffic priority. Values are in KB/s (1024 bytes/s); 0 or omitted means no cap in that direction. Example: {\"downloadKBps\":1024,\"uploadKBps\":256}. Apps with their own limits stay under both.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "downloadKBps": {"type": "number", "minimum": 0, "description": "Total download cap in KB/s (0 = uncapped)."},
                "uploadKBps": {"type": "number", "minimum": 0, "description": "Total upload cap in KB/s (0 = uncapped)."},
                "includeLan": {"type": "boolean", "description": "Also count local network (LAN) traffic (default false: only internet traffic counts)."}
            }
        },
        "annotations": {"readOnlyHint": false, "destructiveHint": false, "idempotentHint": true}
    }));

    push(json!({
        "name": "clear_pc_limit",
        "title": "Turn off whole-PC limit",
        "description": "Turn the whole-PC limit off.",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {"readOnlyHint": false, "destructiveHint": true, "idempotentHint": true}
    }));

    let mut t = readonly(
        "Top bandwidth processes",
        "Get the largest traffic users over the last N days, total bytes received and sent.",
        json!({
            "days": {"type": "integer", "minimum": 1, "maximum": 3650, "description": "Look-back window in days (default 7)."},
            "limit": {"type": "integer", "minimum": 1, "maximum": 200, "description": "Maximum processes to return (default 20)."}
        }),
    );
    t["name"] = json!("get_stats_top");
    push(t);

    let mut t = readonly(
        "Hourly traffic history",
        "Get hourly traffic totals (bytes received and sent) for all apps or one app.",
        json!({
            "processName": {"type": "string", "description": "Only this app (name without .exe; .exe is accepted). Omit for all apps combined."},
            "hours": {"type": "integer", "minimum": 1, "maximum": 8760, "description": "Look-back window in hours (default 24)."}
        }),
    );
    t["name"] = json!("get_stats_hourly");
    push(t);

    let mut t = readonly(
        "Daily traffic history",
        "Get daily traffic totals (bytes received and sent) for all apps or one app.",
        json!({
            "processName": {"type": "string", "description": "Only this app (name without .exe; .exe is accepted). Omit for all apps combined."},
            "days": {"type": "integer", "minimum": 1, "maximum": 3650, "description": "Look-back window in days (default 30)."}
        }),
    );
    t["name"] = json!("get_stats_daily");
    push(t);

    let mut t = readonly(
        "Open connections",
        "List currently open TCP/UDP connections with their owning process, remote endpoint, byte counts and live download/upload rates, for one process or all processes.",
        json!({"processId": {"type": "integer", "minimum": 0, "description": "Only connections of this process ID. Omit for all processes."}}),
    );
    t["name"] = json!("get_connections");
    push(t);

    let mut t = readonly("Connection log", "Get the recent connection decision log (allowed/blocked/limited connections).", json!({}));
    t["name"] = json!("get_connection_log");
    push(t);

    let mut t = readonly(
        "Connection history",
        "Get the persisted connection decision history (allowed, blocked and waiting connections), newest first, with optional filters.",
        json!({
            "days": {"type": "integer", "minimum": 1, "maximum": 3650, "description": "Look-back window in days (default 7)."},
            "limit": {"type": "integer", "minimum": 1, "maximum": 5000, "description": "Most events to return (default 500)."},
            "process": {"type": "string", "description": "Only events for this app name."},
            "host": {"type": "string", "description": "Only events whose remote domain or endpoint contains this text."},
            "action": {"type": "string", "description": "Only events with this action, e.g. Blocked, Waiting or Established."}
        }),
    );
    t["name"] = json!("get_connection_history");
    push(t);

    let mut t = readonly(
        "Host history",
        "Get hosts by bytes moved from the persisted connection flow history, with each app's traffic underneath.",
        json!({
            "days": {"type": "integer", "minimum": 1, "maximum": 3650, "description": "Look-back window in days (default 30)."},
            "limit": {"type": "integer", "minimum": 1, "maximum": 1000, "description": "Most hosts to return (default 50)."}
        }),
    );
    t["name"] = json!("get_hosts");
    push(t);

    let mut t = readonly("Ask mode status", "Get whether Ask mode is on and which unknown programs are waiting for an Allow/Block/Limit answer.", json!({}));
    t["name"] = json!("get_ask_status");
    push(t);

    push(json!({
        "name": "set_ask_mode",
        "title": "Turn Ask mode on or off",
        "description": "Turn Ask mode on (unknown apps are held off the network until answered) or off (held apps are released).",
        "inputSchema": {"type": "object", "properties": {"enabled": {"type": "boolean", "description": "true to turn Ask mode on, false to turn it off."}}, "required": ["enabled"]},
        "annotations": {"readOnlyHint": false, "destructiveHint": false, "idempotentHint": true}
    }));

    push(json!({
        "name": "answer_ask",
        "title": "Answer an Ask mode prompt",
        "description": "Answer a waiting Ask mode prompt (id from get_ask_status). allow, block and limit save a rule for the app; allowOnce lets it through until it exits; limit needs downloadKBps and/or uploadKBps.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "id": {"type": "string", "description": "Prompt id (UUID) from get_ask_status."},
                "choice": {"type": "string", "enum": ["allow", "allowOnce", "block", "limit"], "description": "What to do with the program."},
                "downloadKBps": {"type": "number", "minimum": 0, "description": "For choice=limit: download cap in KB/s (0 or omitted = uncapped)."},
                "uploadKBps": {"type": "number", "minimum": 0, "description": "For choice=limit: upload cap in KB/s (0 or omitted = uncapped)."}
            },
            "required": ["id", "choice"]
        },
        "annotations": {"readOnlyHint": false, "destructiveHint": false, "idempotentHint": false}
    }));

    push(json!({
        "name": "pause_engine",
        "title": "Pause for games",
        "description": "Pause bandwidth limiting and unload the WinDivert driver (for games/anti-cheat that won't run beside it). stayPaused=true keeps it paused after a service or Windows restart.",
        "inputSchema": {"type": "object", "properties": {"stayPaused": {"type": "boolean", "description": "Stay paused after the service or Windows restarts (default false)."}}},
        "annotations": {"readOnlyHint": false, "destructiveHint": false, "idempotentHint": true}
    }));

    push(json!({
        "name": "resume_engine",
        "title": "Resume limiting",
        "description": "Resume bandwidth limiting after a pause and reload the WinDivert driver.",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {"readOnlyHint": false, "destructiveHint": false, "idempotentHint": true}
    }));

    Value::Array(tools)
}

/// Converts KB/s alias fields into the byte-per-second fields the service uses, and serializes
/// the rule object as the request body. `id` is forced when given (for updates).
fn rule_body(args: &Value, id: Option<&str>) -> Result<String, String> {
    let source = match args.get("rule") {
        Some(Value::Object(map)) => map.clone(),
        _ => args.as_object().cloned().ok_or_else(|| "arguments must be a JSON object".to_string())?,
    };
    let mut map: Map<String, Value> = source;
    for (alias, field) in [("downloadKBps", "downloadBytesPerSecond"), ("uploadKBps", "uploadBytesPerSecond")] {
        if let Some(value) = map.remove(alias) {
            if !value.is_null() {
                let kbps = value.as_f64().ok_or_else(|| format!("{alias} must be a number"))?;
                if !kbps.is_finite() || kbps < 0.0 {
                    return Err(format!("{alias} must be a non-negative number"));
                }
                map.insert(field.to_string(), json!((kbps * 1024.0).round() as i64));
            }
        }
    }
    if let Some(id) = id {
        map.insert("id".to_string(), json!(id));
    }
    serde_json::to_string(&Value::Object(map)).map_err(|e| e.to_string())
}

fn alert_body(args: &Value, id: Option<&str>) -> Result<String, String> {
    let source = match args.get("alert") {
        Some(Value::Object(map)) => map.clone(),
        _ => args.as_object().cloned().ok_or_else(|| "arguments must be a JSON object".to_string())?,
    };
    let mut map = source;
    if let Some(id) = id {
        map.insert("id".to_string(), json!(id));
    }
    serde_json::to_string(&Value::Object(map)).map_err(|e| e.to_string())
}

fn required_id(args: &Value) -> Result<String, String> {
    let id = arg_str(args, "id").ok_or_else(|| "Missing required argument: id".to_string())?;
    if uuid_like(id) {
        Ok(id.to_string())
    } else {
        Err(format!("\"{id}\" is not a rule id (expected a UUID like 3f2a...-...)"))
    }
}

fn uuid_like(text: &str) -> bool {
    let parts: Vec<&str> = text.split('-').collect();
    parts.len() == 5
        && parts.iter().map(|p| p.len()).eq([8, 4, 4, 4, 12])
        && text.chars().all(|c| c == '-' || c.is_ascii_hexdigit())
}

/// Compacts a traffic snapshot: optional name/path filter, active-only, busiest first, limit rows.
pub fn compact_snapshot(snapshot: &Value, process_filter: Option<&str>, active_only: bool, limit: usize) -> Value {
    let processes = snapshot.get("processes").and_then(Value::as_array).cloned().unwrap_or_default();
    let total_count = processes.len();
    let needle = process_filter.map(|s| s.to_lowercase());
    let mut rows: Vec<Value> = processes
        .into_iter()
        .filter(|row| {
            if active_only {
                let down = row.get("currentDownloadBytesPerSecond").and_then(Value::as_i64).unwrap_or(0);
                let up = row.get("currentUploadBytesPerSecond").and_then(Value::as_i64).unwrap_or(0);
                if down <= 0 && up <= 0 {
                    return false;
                }
            }
            if let Some(needle) = &needle {
                let name = row.get("processName").and_then(Value::as_str).unwrap_or("").to_lowercase();
                let path = row.get("processPath").and_then(Value::as_str).unwrap_or("").to_lowercase();
                if !name.contains(needle) && !path.contains(needle) {
                    return false;
                }
            }
            true
        })
        .collect();
    let rate = |row: &Value| -> i64 {
        row.get("currentDownloadBytesPerSecond").and_then(Value::as_i64).unwrap_or(0)
            + row.get("currentUploadBytesPerSecond").and_then(Value::as_i64).unwrap_or(0)
    };
    rows.sort_by(|a, b| rate(b).cmp(&rate(a)));
    let matched = rows.len();
    rows.truncate(limit);
    json!({
        "timestamp": snapshot.get("timestamp").cloned().unwrap_or(Value::Null),
        "totalDownloadBytesPerSecond": snapshot.get("totalDownloadBytesPerSecond").cloned().unwrap_or(json!(0)),
        "totalUploadBytesPerSecond": snapshot.get("totalUploadBytesPerSecond").cloned().unwrap_or(json!(0)),
        "processCount": total_count,
        "matchedCount": matched,
        "returnedCount": rows.len(),
        "processes": rows
    })
}

/// Runs one tool. Returns the tool's JSON result, or an error message for a tool-level failure
/// (reported to the client as `isError: true`).
pub fn call_tool(backend: &dyn McpBackend, name: &str, args: &Value) -> Result<Value, String> {
    let args = if args.is_null() { &json!({}) } else { args };
    if !args.is_object() && !matches!(name, "get_status" | "list_rules" | "list_quotas" | "list_alert_rules" | "get_pc_limit" | "clear_pc_limit" | "get_connection_log" | "get_ask_status" | "resume_engine") {
        return Err("arguments must be a JSON object".to_string());
    }
    match name {
        "get_status" => call(backend, "GET", "/api/v1/status", None),
        "get_traffic_snapshot" => {
            let snapshot = call(backend, "GET", "/api/v1/snapshot", None)?;
            let active_only = arg_bool(args, "activeOnly").unwrap_or(false);
            let process = arg_str(args, "process");
            let limit = arg_i64(args, "limit").unwrap_or(25).clamp(1, 200) as usize;
            Ok(compact_snapshot(&snapshot, process, active_only, limit))
        }
        "list_rules" => call(backend, "GET", "/api/v1/rules", None),
        "add_rule" => {
            let body = rule_body(args, None)?;
            call(backend, "POST", "/api/v1/rules", Some(&body))
        }
        "update_rule" => {
            let id = required_id(args)?;
            let body = rule_body(args, Some(&id))?;
            call(backend, "PUT", &format!("/api/v1/rules/{id}"), Some(&body))
        }
        "remove_rule" => {
            let id = required_id(args)?;
            call(backend, "DELETE", &format!("/api/v1/rules/{id}"), None)
        }
        "import_rules" => {
            let rules = args
                .get("rules")
                .ok_or_else(|| "Missing required argument: rules (a JSON array of rule objects)".to_string())?;
            if !rules.is_array() {
                return Err("rules must be a JSON array of rule objects".to_string());
            }
            let replace = arg_bool(args, "replace").unwrap_or(false);
            let body = serde_json::to_string(rules).map_err(|e| e.to_string())?;
            call(backend, "POST", &format!("/api/v1/rules/import?replace={replace}"), Some(&body))
        }
        "list_quotas" => call(backend, "GET", "/api/v1/quotas", None),
        "list_alert_rules" => call(backend, "GET", "/api/v1/alerts/rules", None),
        "add_alert_rule" => {
            let body = alert_body(args, None)?;
            call(backend, "POST", "/api/v1/alerts/rules", Some(&body))
        }
        "update_alert_rule" => {
            let id = required_id(args)?;
            let body = alert_body(args, Some(&id))?;
            call(backend, "PUT", &format!("/api/v1/alerts/rules/{id}"), Some(&body))
        }
        "remove_alert_rule" => {
            let id = required_id(args)?;
            call(backend, "DELETE", &format!("/api/v1/alerts/rules/{id}"), None)
        }
        "get_alert_events" => {
            let limit = arg_i64(args, "limit").unwrap_or(100).clamp(1, 500);
            call(backend, "GET", &format!("/api/v1/alerts/events?limit={limit}"), None)
        }
        "get_pc_limit" => call(backend, "GET", "/api/v1/pc-limit", None),
        "set_pc_limit" => {
            let download = arg_f64(args, "downloadKBps");
            let upload = arg_f64(args, "uploadKBps");
            if download.is_none() && upload.is_none() {
                return Err("Give downloadKBps, uploadKBps or both (0 means no cap in that direction). Use clear_pc_limit to turn the limit off.".to_string());
            }
            let to_bytes = |value: Option<f64>, field: &str| -> Result<i64, String> {
                match value {
                    None => Ok(0),
                    Some(v) if !v.is_finite() || v < 0.0 => Err(format!("{field} must be a non-negative number")),
                    Some(v) => Ok((v * 1024.0).round() as i64),
                }
            };
            let body = json!({
                "downloadBytesPerSecond": to_bytes(download, "downloadKBps")?,
                "uploadBytesPerSecond": to_bytes(upload, "uploadKBps")?,
                "includeLan": arg_bool(args, "includeLan").unwrap_or(false)
            });
            call(backend, "PUT", "/api/v1/pc-limit", Some(&body.to_string()))
        }
        "clear_pc_limit" => call(backend, "DELETE", "/api/v1/pc-limit", None),
        "get_stats_top" => {
            let days = arg_i64(args, "days").unwrap_or(7).clamp(1, 3650);
            let limit = arg_i64(args, "limit").unwrap_or(20).clamp(1, 200);
            call(backend, "GET", &format!("/api/v1/stats/top?days={days}&limit={limit}"), None)
        }
        "get_stats_hourly" => {
            let hours = arg_i64(args, "hours").unwrap_or(24).clamp(1, 24 * 365);
            let mut path = format!("/api/v1/stats/hourly?hours={hours}");
            if let Some(process) = arg_str(args, "processName") {
                path.push_str(&format!("&processName={}", url_encode(process)));
            }
            call(backend, "GET", &path, None)
        }
        "get_stats_daily" => {
            let days = arg_i64(args, "days").unwrap_or(30).clamp(1, 3650);
            let mut path = format!("/api/v1/stats/daily?days={days}");
            if let Some(process) = arg_str(args, "processName") {
                path.push_str(&format!("&processName={}", url_encode(process)));
            }
            call(backend, "GET", &path, None)
        }
        "get_connections" => match arg_i64(args, "processId") {
            Some(pid) if (0..=u32::MAX as i64).contains(&pid) => {
                call(backend, "GET", &format!("/api/v1/connections/open?pid={pid}"), None)
            }
            Some(pid) => Err(format!("processId {pid} is not a valid process id")),
            None => call(backend, "GET", "/api/v1/connections/open", None),
        },
        "get_connection_log" => call(backend, "GET", "/api/v1/connections", None),
        "get_connection_history" => {
            let days = arg_i64(args, "days").unwrap_or(7).clamp(1, 3650);
            let limit = arg_i64(args, "limit").unwrap_or(500).clamp(1, 5000);
            let mut path = format!("/api/v1/connections/history?days={days}&limit={limit}");
            if let Some(process) = arg_str(args, "process") {
                path.push_str(&format!("&process={}", url_encode(process)));
            }
            if let Some(host) = arg_str(args, "host") {
                path.push_str(&format!("&host={}", url_encode(host)));
            }
            if let Some(action) = arg_str(args, "action") {
                path.push_str(&format!("&action={}", url_encode(action)));
            }
            call(backend, "GET", &path, None)
        }
        "get_hosts" => {
            let days = arg_i64(args, "days").unwrap_or(30).clamp(1, 3650);
            let limit = arg_i64(args, "limit").unwrap_or(50).clamp(1, 1000);
            call(
                backend,
                "GET",
                &format!("/api/v1/hosts?days={days}&limit={limit}"),
                None,
            )
        }
        "get_ask_status" => call(backend, "GET", "/api/v1/ask", None),
        "set_ask_mode" => {
            let enabled = arg_bool(args, "enabled").ok_or_else(|| "Missing required argument: enabled (true or false)".to_string())?;
            call(backend, "PUT", "/api/v1/ask", Some(&json!({"enabled": enabled}).to_string()))
        }
        "answer_ask" => {
            let id = arg_str(args, "id").ok_or_else(|| "Missing required argument: id (the prompt id from get_ask_status)".to_string())?;
            if !uuid_like(id) {
                return Err(format!("\"{id}\" is not a prompt id (expected a UUID)"));
            }
            let raw_choice = arg_str(args, "choice").ok_or_else(|| "Missing required argument: choice (allow, allowOnce, block or limit)".to_string())?;
            let normalized: String = raw_choice.chars().filter(|c| *c != '_' && *c != '-' && *c != ' ').collect::<String>().to_ascii_lowercase();
            let choice = match normalized.as_str() {
                "allow" => "Allow",
                "allowonce" => "AllowOnce",
                "block" => "Block",
                "limit" => "Limit",
                _ => return Err(format!("\"{raw_choice}\" is not a choice; use allow, allowOnce, block or limit")),
            };
            let to_bytes = |key: &str| -> Result<i64, String> {
                match arg_f64(args, key) {
                    None => Ok(0),
                    Some(v) if !v.is_finite() || v < 0.0 => Err(format!("{key} must be a non-negative number")),
                    Some(v) => Ok((v * 1024.0).round() as i64),
                }
            };
            let download = to_bytes("downloadKBps")?;
            let upload = to_bytes("uploadKBps")?;
            if choice == "Limit" && download == 0 && upload == 0 {
                return Err("choice \"limit\" needs downloadKBps and/or uploadKBps greater than 0; use allow to let the app through without a limit".to_string());
            }
            let body = json!({
                "id": id,
                "choice": choice,
                "downloadBytesPerSecond": download,
                "uploadBytesPerSecond": upload
            });
            call(backend, "POST", "/api/v1/ask/answer", Some(&body.to_string()))
        }
        "pause_engine" => {
            let stay = arg_bool(args, "stayPaused").unwrap_or(false);
            call(backend, "POST", &format!("/api/v1/engine/pause?stay={stay}"), None)
        }
        "resume_engine" => call(backend, "POST", "/api/v1/engine/resume", None),
        other => Err(format!("Unknown tool: {other}")),
    }
}

/// Used by resources/read to decide whether a string is one of the known resource URIs.
pub fn resource_uris() -> HashSet<&'static str> {
    ["opennetlimit://status", "opennetlimit://rules", "opennetlimit://pc-limit", "opennetlimit://snapshot", "opennetlimit://docs/mcp"]
        .into_iter()
        .collect()
}
