//! REST API routing, authentication and response formatting, mirroring `API/RestApiRouter.cs`.

use super::{
    RestApiOptions, RestApiRequest, RestApiResponse,
};
use crate::backend::{
    error_response, parse_ask_answer, parse_ask_mode_request, parse_profile_name_request,
    ServiceBackend,
};
use crate::storage::TrafficStatEntry;
use crate::util::{
    constant_time_eq, enrich_json_message, parse_query, percent_decode, query_bool, query_int,
};
use onl_core::ipc::{CONNECTION_NOT_OPEN, RULE_NOT_FOUND};
use onl_core::models::{
    AutoPauseConfig, BandwidthAlertRule, BandwidthRule, ConnectionHistoryQuery, HistoryRetentionChange,
    HostHistoryQuery, MeteredNetworks, OpenConnection, QualitySettingsChange, UrlLogQuery,
    WholePcLimit, WholePcLimitChange,
};
use onl_core::normalize_process_name;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use uuid::Uuid;

pub struct RestApiRouter {
    backend: Arc<dyn ServiceBackend>,
    options: RestApiOptions,
}

impl RestApiRouter {
    pub fn new(backend: Arc<dyn ServiceBackend>, options: RestApiOptions) -> Self {
        Self { backend, options }
    }

    pub fn options(&self) -> &RestApiOptions {
        &self.options
    }

    pub fn backend(&self) -> &Arc<dyn ServiceBackend> {
        &self.backend
    }

    /// Whether a request with this method can carry a body the API reads: only a change does.
    pub fn carries_body(method: &str) -> bool {
        matches!(method.to_ascii_uppercase().as_str(), "POST" | "PUT" | "PATCH" | "DELETE")
    }

    /// The refusal the request gets for its key, or `None` when it may go on.
    pub fn authorize(&self, request: &RestApiRequest) -> Option<RestApiResponse> {
        let method = request.method.to_ascii_uppercase();
        let path = normalize_path(&request.path);
        self.authorize_parts(request, &method, &path)
    }

    fn authorize_parts(
        &self,
        request: &RestApiRequest,
        method: &str,
        path: &str,
    ) -> Option<RestApiResponse> {
        // The MCP endpoint needs the API key token only beyond loopback: requests arriving from
        // 127.0.0.1 / ::1 are trusted, every other client must present the key on every call
        // (reads included). The REST routes keep their own rule: a key is needed for mutations
        // and for every non-loopback request.
        let is_mcp = path.eq_ignore_ascii_case("/mcp");
        if is_mcp {
            if request.is_loopback {
                return None;
            }
        } else if request.is_loopback && !requires_api_key(method, path) {
            return None;
        }
        if !self.options.has_api_key() {
            return Some(if is_mcp {
                mcp_auth_error(403, "api key not configured")
            } else {
                RestApiResponse::error(403, "api key not configured")
            });
        }
        if !self.has_valid_api_key(request.api_key.as_deref()) {
            return Some(if is_mcp {
                mcp_auth_error(401, "api key required")
            } else {
                RestApiResponse::error(401, "api key required")
            });
        }
        None
    }

    fn has_valid_api_key(&self, supplied: Option<&str>) -> bool {
        // Checks every saved named key and records when the matched one was last used.
        self.options.authenticate(supplied)
    }

    /// Handles one REST request, delegating all stateful work to the backend.
    pub fn handle(&self, request: RestApiRequest) -> RestApiResponse {
        let method = request.method.to_ascii_uppercase();
        let path = normalize_path(&request.path);
        if let Some(refusal) = self.authorize_parts(&request, &method, &path) {
            return refusal;
        }
        let track = self.backend.save_problems().map(|problems| problems.track());
        let mut response = if path == "/mcp" {
            self.handle_mcp(&request)
        } else {
            self.dispatch_authorized(&request)
        };
        if let Some(track) = &track {
            response.body = track.add_to(&response.body);
        }
        response
    }

    /// Serves the MCP Streamable HTTP endpoint (`POST /mcp`). Authorization already ran in
    /// [`authorize_parts`](Self::authorize_parts): loopback callers are exempt from the token,
    /// other callers presented the API key. Responses are plain JSON-RPC (no SSE stream).
    fn handle_mcp(&self, request: &RestApiRequest) -> RestApiResponse {
        let method = request.method.to_ascii_uppercase();
        if method != "POST" {
            return RestApiResponse::json_value(
                405,
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": {
                        "code": -32600,
                        "message": "Method not allowed: POST JSON-RPC messages to /mcp"
                    }
                }),
            )
            .with_header("Allow", "POST");
        }
        let meta = onl_mcp::HttpMeta {
            protocol_version: request.header("mcp-protocol-version").map(str::to_string),
            method: request.header("mcp-method").map(str::to_string),
            name: request.header("mcp-name").map(str::to_string),
        };
        let backend = RouterMcpBackend { router: self };
        let reply = onl_mcp::handle_http_message(&backend, &request.body, Some(&meta));
        let body = reply.body.unwrap_or_default();
        RestApiResponse::new(
            reply.status,
            RestApiResponse::JSON_CONTENT_TYPE,
            body,
        )
        .with_header("Cache-Control", "no-store")
    }

    /// Handles one request whose authorization was already decided. The MCP endpoint calls
    /// this for the REST routes behind its tools (loopback callers are exempt from the token
    /// there, so the REST mutation key rule must not be applied a second time).
    fn dispatch_authorized(&self, request: &RestApiRequest) -> RestApiResponse {
        let method = request.method.to_ascii_uppercase();
        let path = normalize_path(&request.path);

        if path == "/health" && method == "GET" {
            return RestApiResponse::json_value(200, serde_json::json!({ "ok": true }));
        }
        if !path.starts_with("/api/v1/") {
            return RestApiResponse::error(404, "not found");
        }

        let query = parse_query(&request.query_string);

        // A service that didn't load its saved state would keep a change only until it stops.
        if method != "GET" {
            if let Some(refused) = self.backend.changes_refused() {
                if path.starts_with("/api/v1/rules")
                    || path.starts_with("/api/v1/alerts/rules")
                    || path == "/api/v1/pc-limit"
                    || path == "/api/v1/history"
                    || path == "/api/v1/auto-pause"
                    || path == "/api/v1/metered-networks"
                    || path == "/api/v1/restore"
                    || path.starts_with("/api/v1/profiles")
                {
                    return RestApiResponse::error(503, refused);
                }
            }
        }

        match (method.as_str(), path.as_str()) {
            ("GET", "/api/v1/status") => {
                return RestApiResponse::json(200, &self.backend.diagnostics());
            }
            ("GET", "/api/v1/snapshot") => {
                return RestApiResponse::json(200, &self.backend.snapshot());
            }
            ("GET", "/api/v1/processes") => {
                return RestApiResponse::json(200, &self.backend.processes());
            }
            ("GET", "/api/v1/rules") => {
                return RestApiResponse::json(200, &self.backend.rules());
            }
            ("POST", "/api/v1/rules") => return self.add_rule(&request.body),
            ("GET", "/api/v1/rules/explain") => return self.explain_rules(&query),
            ("POST", "/api/v1/rules/import") => {
                return self.import_rules(&request.body, query_bool(&query, "replace"));
            }
            ("GET", "/api/v1/stats/hourly") => return self.get_hourly_stats(&query),
            ("GET", "/api/v1/stats/daily") => return self.get_daily_stats(&query),
            ("GET", "/api/v1/stats/top") => return self.get_top_processes(&query),
            ("GET", "/api/v1/quotas") => {
                return RestApiResponse::json(200, &self.backend.quotas());
            }
            ("GET", "/api/v1/connections") => {
                return RestApiResponse::json(200, &self.backend.connection_log());
            }
            ("GET", "/api/v1/connections/history") => return self.get_connection_history(&query),
            ("GET", "/api/v1/connections/open") => return self.get_open_connections(&query),
            ("GET", "/api/v1/ports") => return self.get_ports(&query),
            ("GET", "/api/v1/hosts") => return self.get_hosts(&query),
            ("GET", "/api/v1/quality") => {
                return RestApiResponse::json(200, &self.backend.quality());
            }
            ("GET", "/api/v1/alerts/new-apps") => {
                return RestApiResponse::json(200, &self.backend.new_app_alerts());
            }
            ("PUT", "/api/v1/alerts/new-apps") => {
                return self.set_new_app_alerts(&request.body);
            }
            ("GET", "/api/v1/ip-names") => {
                return RestApiResponse::json(200, &self.backend.ip_names());
            }
            ("PUT", "/api/v1/ip-names") => return self.set_ip_name(&request.body),
            ("GET", "/api/v1/url-log") => return self.get_url_log(&query),
            ("PUT", "/api/v1/url-log") => return self.set_url_logging(&request.body),
            ("DELETE", "/api/v1/url-log") => {
                return match self.backend.clear_url_log() {
                    Ok(cleared) => RestApiResponse::json(200, &serde_json::json!({ "cleared": cleared })),
                    Err(e) => error_response(e),
                };
            }
            ("PUT", "/api/v1/quality") => return self.set_quality(&request.body),
            ("GET", "/api/v1/quality/latency") => return self.get_latency_history(&query),
            ("POST", "/api/v1/speedtest") => {
                return match self.backend.run_speed_test() {
                    Ok(started) => RestApiResponse::json(200, &serde_json::json!({ "started": started })),
                    Err(e) => error_response(e),
                };
            }
            ("POST", "/api/v1/connections/close") => return self.close_connection(&request.body),
            ("GET", "/api/v1/history") => {
                return RestApiResponse::json(200, &self.backend.history_retention());
            }
            ("PUT", "/api/v1/history") => return self.set_history_retention(&request.body),
            ("GET", "/api/v1/backup") => return self.get_backup(),
            ("POST", "/api/v1/restore") => {
                return self.restore(&request.body, query_bool(&query, "preview"));
            }
            ("GET", "/api/v1/ask") => {
                return RestApiResponse::json(200, &self.backend.ask_status());
            }
            ("PUT", "/api/v1/ask") => return self.set_ask_mode(&request.body),
            ("GET", "/api/v1/auto-pause") => {
                return RestApiResponse::json(200, &self.backend.auto_pause_config());
            }
            ("PUT", "/api/v1/auto-pause") => return self.set_auto_pause(&request.body),
            ("GET", "/api/v1/metered-networks") => {
                return RestApiResponse::json(200, &self.backend.metered_networks());
            }
            ("PUT", "/api/v1/metered-networks") => {
                return self.set_metered_networks(&request.body);
            }
            ("GET", "/api/v1/profiles") => {
                return RestApiResponse::json(200, &self.backend.profiles());
            }
            ("POST", "/api/v1/profiles") => return self.create_profile(&request.body),
            ("PUT", "/api/v1/profiles/active") => return self.switch_profile(&request.body),
            ("POST", "/api/v1/ask/answer") => return self.answer_ask(&request.body),
            ("GET", "/api/v1/verification") => return self.verify_process(&query),
            ("GET", "/api/v1/verification/cache") => {
                return RestApiResponse::json(200, &self.backend.verification_cache());
            }
            ("GET", "/api/v1/geoip") => return self.resolve_geoip(&query),
            ("GET", "/api/v1/geoip/cache") => {
                return RestApiResponse::json(200, &self.backend.geoip_cache());
            }
            ("GET", "/api/v1/alerts/rules") => {
                return RestApiResponse::json(200, &self.backend.alert_rules());
            }
            ("POST", "/api/v1/alerts/rules") => return self.add_alert_rule(&request.body),
            ("GET", "/api/v1/alerts/events") => {
                let limit = query_int(&query, "limit", 100, 1, 500) as usize;
                return RestApiResponse::json(200, &self.backend.alert_events(limit));
            }
            ("GET", "/api/v1/groups") => {
                return RestApiResponse::json(200, &self.backend.group_names());
            }
            ("GET", "/api/v1/plugins") => {
                return RestApiResponse::json(200, &self.backend.plugins());
            }
            ("POST", "/api/v1/plugins/reload") => {
                return RestApiResponse::json(200, &self.backend.reload_plugins());
            }
            ("POST", "/api/v1/engine/pause") => {
                return match self.backend.pause(query_bool(&query, "stay")) {
                    Ok(diag) => RestApiResponse::json(200, &diag),
                    Err(e) => error_response(e),
                };
            }
            ("GET", "/api/v1/pc-limit") => {
                return RestApiResponse::json(200, &self.backend.pc_limit());
            }
            ("GET", "/api/v1/pc-limit/suggestion") => {
                return match self.backend.pc_limit_suggestion() {
                    Ok(suggestion) => RestApiResponse::json(200, &suggestion),
                    Err(e) => error_response(e),
                };
            }
            ("PUT", "/api/v1/pc-limit") => return self.set_pc_limit(&request.body),
            ("PATCH", "/api/v1/pc-limit") => return self.patch_pc_limit(&request.body),
            ("DELETE", "/api/v1/pc-limit") => {
                return self.apply_pc_limit_change(WholePcLimitChange {
                    download_bytes_per_second: Some(0),
                    upload_bytes_per_second: Some(0),
                    include_lan: None,
                    follow_line: None,
                });
            }
            ("POST", "/api/v1/engine/resume") => {
                return match self.backend.resume() {
                    Ok(diag) => RestApiResponse::json(200, &diag),
                    Err(e) => error_response(e),
                };
            }
            _ => {}
        }

        if path.starts_with("/api/v1/groups/") && method == "GET" {
            return self.handle_group_by_name(&path);
        }
        if path.starts_with("/api/v1/profiles/") {
            return self.handle_profile_path(&method, &path, &request.body);
        }
        if path.starts_with("/api/v1/alerts/rules/") {
            return self.handle_alert_rule_by_id(&method, &path, &request.body);
        }
        self.handle_rule_by_id(&method, &path, &request.body)
    }

    fn set_auto_pause(&self, body: &str) -> RestApiResponse {
        let current = self.backend.auto_pause_config();
        let config = match AutoPauseConfig::apply_json(body, &current) {
            Ok(config) => config,
            Err(message) => return RestApiResponse::error(400, message),
        };
        match self.backend.set_auto_pause_config(config) {
            Ok(saved) => RestApiResponse::json(200, &saved),
            Err(e) => error_response(e),
        }
    }

    fn set_metered_networks(&self, body: &str) -> RestApiResponse {
        let networks = match MeteredNetworks::parse(body) {
            Ok(networks) => networks,
            Err(message) => return RestApiResponse::error(400, message),
        };
        match self.backend.set_metered_networks(networks) {
            Ok(saved) => RestApiResponse::json(200, &saved),
            Err(e) => error_response(e),
        }
    }

    fn create_profile(&self, body: &str) -> RestApiResponse {
        let parsed = match parse_profile_name_request(body) {
            Ok(parsed) => parsed,
            Err(e) => return error_response(e),
        };
        let Some(name) = parsed.name.filter(|name| !name.trim().is_empty()) else {
            return RestApiResponse::error(400, "profile name is required: {\"name\": \"Gaming\"}");
        };
        match self.backend.create_profile(&name) {
            Ok(snapshot) => RestApiResponse::json(201, &snapshot),
            Err(e) => error_response(e),
        }
    }

    fn switch_profile(&self, body: &str) -> RestApiResponse {
        let parsed = match parse_profile_name_request(body) {
            Ok(parsed) => parsed,
            Err(e) => return error_response(e),
        };
        match parsed.name.filter(|name| !name.trim().is_empty()) {
            Some(name) => match self.backend.switch_profile(&name) {
                Ok(snapshot) => RestApiResponse::json(200, &snapshot),
                Err(e) => error_response(e),
            },
            None if parsed.automatic == Some(true) => {
                match self.backend.use_automatic_profile() {
                    Ok(snapshot) => RestApiResponse::json(200, &snapshot),
                    Err(e) => error_response(e),
                }
            }
            None => RestApiResponse::error(
                400,
                "send a profile's name or automatic: {\"name\": \"Gaming\"} or {\"automatic\": true}",
            ),
        }
    }

    fn handle_profile_path(&self, method: &str, path: &str, body: &str) -> RestApiResponse {
        const PREFIX: &str = "/api/v1/profiles/";
        let rest = &path[PREFIX.len()..];
        let lower = rest.to_ascii_lowercase();
        if matches!(method, "PUT" | "DELETE") && lower.ends_with("/pc-limit") {
            let raw_name = &rest[..rest.len() - "/pc-limit".len()];
            let name = percent_decode(raw_name);
            let limit = if method == "PUT" {
                match WholePcLimit::parse(body) {
                    Ok(limit) => Some(limit),
                    Err(problem) => return RestApiResponse::error(400, problem),
                }
            } else {
                None
            };
            return match self.backend.set_profile_pc_limit(&name, limit) {
                Ok(snapshot) => RestApiResponse::json(200, &snapshot),
                Err(e) => error_response(e),
            };
        }
        if method == "DELETE" {
            let name = percent_decode(rest);
            if name.trim().is_empty() {
                return RestApiResponse::error(400, "profile name is required");
            }
            return match self.backend.delete_profile(&name) {
                Ok(snapshot) => RestApiResponse::json(200, &snapshot),
                Err(e) => error_response(e),
            };
        }
        if method == "PUT" && lower.ends_with("/triggers") {
            let raw_name = &rest[..rest.len() - "/triggers".len()];
            let name = percent_decode(raw_name);
            return match self.backend.set_profile_triggers(&name, body) {
                Ok(snapshot) => RestApiResponse::json(200, &snapshot),
                Err(e) => error_response(e),
            };
        }
        RestApiResponse::error(404, "not found")
    }

    fn add_rule(&self, body: &str) -> RestApiResponse {
        let rule = match parse_rule_body(body) {
            Ok(rule) => rule,
            Err(response) => return response,
        };
        match self.backend.add_rule(rule) {
            Ok(added) => RestApiResponse::json_value(201, serde_json::json!({ "ok": true, "id": added.id })),
            Err(e) => error_response(e),
        }
    }

    fn import_rules(&self, body: &str, replace: bool) -> RestApiResponse {
        match self.backend.import_rules(body, replace) {
            Ok(()) => RestApiResponse::json_value(200, serde_json::json!({ "ok": true, "replace": replace })),
            Err(e) => error_response(e),
        }
    }

    fn explain_rules(&self, query: &HashMap<String, String>) -> RestApiResponse {
        let Some(program) = query.get("process") else {
            return RestApiResponse::error(400, "process is required");
        };
        if program.trim().is_empty() {
            return RestApiResponse::error(400, "process is required");
        }
        if crate::control::program_rules::is_too_long(program) {
            return RestApiResponse::error(400, crate::control::program_rules::NAME_TOO_LONG);
        }
        RestApiResponse::json(200, &self.backend.explain_rules(program))
    }

    fn close_connection(&self, body: &str) -> RestApiResponse {
        let connection = match serde_json::from_str::<Option<OpenConnection>>(body) {
            Ok(Some(connection)) => connection,
            Ok(None) => {
                return RestApiResponse::error(
                    400,
                    "only a TCP connection can be closed: send one as connections/open lists it",
                )
            }
            Err(e) => {
                return RestApiResponse::error(
                    400,
                    format!("invalid JSON: {}", enrich_json_message(&e.to_string())),
                )
            }
        };
        if !connection.protocol.eq_ignore_ascii_case("Tcp") {
            return RestApiResponse::error(
                400,
                "only a TCP connection can be closed: send one as connections/open lists it",
            );
        }
        match self.backend.close_connection(&connection) {
            Ok(true) => RestApiResponse::json_value(200, serde_json::json!({ "ok": true })),
            Ok(false) => RestApiResponse::error(404, CONNECTION_NOT_OPEN),
            Err(e) => error_response(e),
        }
    }

    fn set_history_retention(&self, body: &str) -> RestApiResponse {
        let change = match HistoryRetentionChange::parse(body) {
            Ok(change) => change,
            Err(problem) => return RestApiResponse::error(400, problem),
        };
        match self.backend.change_history_retention(change) {
            Ok(status) => RestApiResponse::json(200, &status),
            Err(e) => error_response(e),
        }
    }

    fn get_backup(&self) -> RestApiResponse {
        match self.backend.backup() {
            Ok(backup) => RestApiResponse::json_value(200, backup),
            Err(e) => error_response(e),
        }
    }

    fn restore(&self, body: &str, preview: bool) -> RestApiResponse {
        match self.backend.restore(body, preview) {
            Ok(result) => RestApiResponse::json(200, &result),
            Err(e) => error_response(e),
        }
    }

    fn get_connection_history(&self, query: &HashMap<String, String>) -> RestApiResponse {
        let days = query_int(query, "days", 7, 1, 3650);
        let limit = query_int(query, "limit", 500, 1, 5_000) as usize;
        let history_query = ConnectionHistoryQuery {
            days,
            limit,
            process: query
                .get("process")
                .or_else(|| query.get("processName"))
                .cloned(),
            host: query.get("host").cloned(),
            action: query.get("action").cloned(),
        }
        .normalized();
        match self.backend.connection_history(history_query) {
            Ok(events) => RestApiResponse::json(200, &events),
            Err(e) => error_response(e),
        }
    }

    fn set_new_app_alerts(&self, body: &str) -> RestApiResponse {
        let enabled = match crate::backend::parse_new_app_alerts_request(body) {
            Ok(enabled) => enabled,
            Err(error) => return RestApiResponse::error(400, error),
        };
        match self.backend.set_new_app_alerts(enabled) {
            Ok(status) => RestApiResponse::json(200, &status),
            Err(e) => error_response(e),
        }
    }

    fn set_ip_name(&self, body: &str) -> RestApiResponse {
        let (ip, name) = match crate::backend::parse_ip_name_request(body) {
            Ok(parsed) => parsed,
            Err(error) => return RestApiResponse::error(400, error),
        };
        match self.backend.set_ip_name(&ip, &name) {
            Ok(status) => RestApiResponse::json(200, &status),
            Err(e) => error_response(e),
        }
    }

    fn get_url_log(&self, query: &HashMap<String, String>) -> RestApiResponse {
        let request = UrlLogQuery {
            days: query_int(query, "days", 7, 1, 3650),
            limit: query_int(query, "limit", 500, 1, 5_000) as usize,
            direction: query.get("direction").cloned(),
            process: query.get("process").cloned(),
            search: query.get("search").cloned(),
        }
        .normalized();
        match self.backend.url_log(request) {
            Ok(status) => RestApiResponse::json(200, &status),
            Err(e) => error_response(e),
        }
    }

    fn set_url_logging(&self, body: &str) -> RestApiResponse {
        let change = match crate::backend::parse_url_log_settings_change(body) {
            Ok(change) => change,
            Err(error) => return RestApiResponse::error(400, error),
        };
        match self.backend.set_url_logging(change) {
            Ok(settings) => RestApiResponse::json(200, &settings),
            Err(e) => error_response(e),
        }
    }

    fn set_quality(&self, body: &str) -> RestApiResponse {
        let change: QualitySettingsChange = match serde_json::from_str(body.trim()) {
            Ok(change) => change,
            Err(e) => return RestApiResponse::error(400, format!("invalid quality settings: {e}")),
        };
        if change.is_empty() {
            return RestApiResponse::error(
                400,
                "give at least one of latencyMonitoring, pingTarget, speedTestSchedule or speedTestBaseUrl",
            );
        }
        match self.backend.set_quality(change) {
            Ok(status) => RestApiResponse::json(200, &status),
            Err(e) => error_response(e),
        }
    }

    fn get_latency_history(&self, query: &HashMap<String, String>) -> RestApiResponse {
        let hours = query_int(query, "hours", 24, 1, 24 * 365);
        match self.backend.latency_history(hours) {
            Ok(buckets) => RestApiResponse::json(200, &buckets),
            Err(e) => error_response(e),
        }
    }

    fn get_hosts(&self, query: &HashMap<String, String>) -> RestApiResponse {
        let days = query_int(query, "days", 30, 1, 3650);
        let limit = query_int(query, "limit", 50, 1, 1_000) as usize;
        let host_query = HostHistoryQuery { days, limit }.normalized();
        match self.backend.host_history(host_query) {
            Ok(hosts) => RestApiResponse::json(200, &hosts),
            Err(e) => error_response(e),
        }
    }

    fn get_open_connections(&self, query: &HashMap<String, String>) -> RestApiResponse {
        let mut process_id = None;
        if let Some(raw) = query.get("pid") {
            match raw.trim().parse::<u32>() {
                Ok(id) => process_id = Some(id),
                Err(_) => return RestApiResponse::error(400, "pid must be a process ID"),
            }
        }
        RestApiResponse::json(200, &self.backend.open_connections(process_id))
    }

    fn get_ports(&self, query: &HashMap<String, String>) -> RestApiResponse {
        let mut port = None;
        if let Some(raw) = query.get("port") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                match trimmed.parse::<u16>() {
                    Ok(value) if value > 0 => port = Some(value),
                    _ => return RestApiResponse::error(400, "port must be a number from 1 to 65535"),
                }
            }
        }
        match self.backend.port_owners(port) {
            Ok(owners) => RestApiResponse::json(200, &owners),
            Err(e) => error_response(e),
        }
    }

    fn set_ask_mode(&self, body: &str) -> RestApiResponse {
        let request = match parse_ask_mode_request(body) {
            Ok(request) => request,
            Err(message) => return RestApiResponse::error(400, message),
        };
        if request.enabled.is_none() && request.ask_when_metered.is_none() {
            return RestApiResponse::error(
                400,
                "say whether Ask mode is on: {\"enabled\": true} or {\"enabled\": false}",
            );
        }
        if let Some(enabled) = request.enabled {
            if let Err(e) = self.backend.set_ask_mode(enabled) {
                return error_response(e);
            }
        }
        if let Some(on) = request.ask_when_metered {
            if let Err(e) = self.backend.set_ask_when_metered(on) {
                return error_response(e);
            }
        }
        RestApiResponse::json(200, &self.backend.ask_status())
    }

    fn answer_ask(&self, body: &str) -> RestApiResponse {
        let answer = match parse_ask_answer(body) {
            Ok(Some(answer)) if !answer.id.is_nil() => answer,
            Ok(_) => return RestApiResponse::error(400, "say which prompt this answers (id)"),
            Err(message) => return RestApiResponse::error(400, message),
        };
        match self.backend.answer_ask(answer) {
            Ok(status) => RestApiResponse::json(200, &status),
            Err(e) => error_response(e),
        }
    }

    fn set_pc_limit(&self, body: &str) -> RestApiResponse {
        let limit = match WholePcLimit::parse(body) {
            Ok(limit) => limit,
            Err(problem) => return RestApiResponse::error(400, problem),
        };
        if let Some(problem) = limit.problem() {
            return RestApiResponse::error(400, problem);
        }
        match self.backend.set_pc_limit(limit) {
            Ok(limit) => RestApiResponse::json(200, &limit),
            Err(e) => error_response(e),
        }
    }

    fn patch_pc_limit(&self, body: &str) -> RestApiResponse {
        match WholePcLimitChange::parse(body) {
            Ok(change) => self.apply_pc_limit_change(change),
            Err(problem) => RestApiResponse::error(400, problem),
        }
    }

    fn apply_pc_limit_change(&self, change: WholePcLimitChange) -> RestApiResponse {
        match self.backend.change_pc_limit(change) {
            Ok(limit) => RestApiResponse::json(200, &limit),
            Err(e) => error_response(e),
        }
    }

    fn add_alert_rule(&self, body: &str) -> RestApiResponse {
        let rule = match parse_alert_rule_body(body) {
            Ok(rule) => rule,
            Err(response) => return response,
        };
        let id = rule.id;
        match self.backend.add_alert_rule(rule) {
            Ok(()) => RestApiResponse::json_value(201, serde_json::json!({ "ok": true, "id": id })),
            Err(e) => error_response(e),
        }
    }

    fn handle_group_by_name(&self, path: &str) -> RestApiResponse {
        const PREFIX: &str = "/api/v1/groups/";
        let name = percent_decode(path[PREFIX.len()..].trim_matches('/'));
        if name.is_empty() {
            return RestApiResponse::error(400, "group name required");
        }
        RestApiResponse::json(200, &self.backend.rules_by_group(&name))
    }

    fn handle_rule_by_id(&self, method: &str, path: &str, body: &str) -> RestApiResponse {
        const PREFIX: &str = "/api/v1/rules/";
        if !path.starts_with(PREFIX) {
            return RestApiResponse::error(404, "not found");
        }
        let raw_id = &path[PREFIX.len()..];
        let id = match Uuid::parse_str(raw_id) {
            Ok(id) => id,
            Err(_) => return RestApiResponse::error(400, "invalid rule id"),
        };
        match method {
            "GET" => match self.backend.rule(id) {
                Some(rule) => RestApiResponse::json(200, &rule),
                None => RestApiResponse::error(404, RULE_NOT_FOUND),
            },
            "PUT" => {
                let mut rule = match parse_rule_body(body) {
                    Ok(rule) => rule,
                    Err(response) => return response,
                };
                rule.id = id;
                match self.backend.update_rule(rule) {
                    Ok(true) => RestApiResponse::json_value(200, serde_json::json!({ "ok": true, "id": id })),
                    Ok(false) => RestApiResponse::error(404, RULE_NOT_FOUND),
                    Err(e) => error_response(e),
                }
            }
            "DELETE" => {
                self.backend.remove_rule(id);
                RestApiResponse::json_value(200, serde_json::json!({ "ok": true }))
            }
            _ => RestApiResponse::error(405, "method not allowed"),
        }
    }

    fn handle_alert_rule_by_id(&self, method: &str, path: &str, body: &str) -> RestApiResponse {
        const PREFIX: &str = "/api/v1/alerts/rules/";
        if !path.starts_with(PREFIX) {
            return RestApiResponse::error(404, "not found");
        }
        let raw_id = &path[PREFIX.len()..];
        let id = match Uuid::parse_str(raw_id) {
            Ok(id) => id,
            Err(_) => return RestApiResponse::error(400, "invalid alert rule id"),
        };
        match method {
            "GET" => match self.backend.alert_rule(id) {
                Some(rule) => RestApiResponse::json(200, &rule),
                None => RestApiResponse::error(404, "alert rule not found"),
            },
            "PUT" => {
                let mut rule = match parse_alert_rule_body(body) {
                    Ok(rule) => rule,
                    Err(response) => return response,
                };
                rule.id = id;
                match self.backend.update_alert_rule(rule) {
                    Ok(()) => RestApiResponse::json_value(200, serde_json::json!({ "ok": true, "id": id })),
                    Err(e) => error_response(e),
                }
            }
            "DELETE" => {
                self.backend.remove_alert_rule(id);
                RestApiResponse::json_value(200, serde_json::json!({ "ok": true }))
            }
            _ => RestApiResponse::error(405, "method not allowed"),
        }
    }

    fn get_hourly_stats(&self, query: &HashMap<String, String>) -> RestApiResponse {
        let hours = query_int(query, "hours", 24, 1, 24 * 365);
        let process_name = normalized_process_name(query);
        match self.backend.stats_hourly(process_name.as_deref(), hours) {
            Ok(entries) => stats_response(entries, query),
            Err(e) => error_response(e),
        }
    }

    fn get_daily_stats(&self, query: &HashMap<String, String>) -> RestApiResponse {
        let days = query_int(query, "days", 30, 1, 3650);
        let process_name = normalized_process_name(query);
        match self.backend.stats_daily(process_name.as_deref(), days) {
            Ok(entries) => stats_response(entries, query),
            Err(e) => error_response(e),
        }
    }

    fn get_top_processes(&self, query: &HashMap<String, String>) -> RestApiResponse {
        let days = query_int(query, "days", 7, 1, 3650);
        let limit = query_int(query, "limit", 20, 1, 200);
        match self.backend.stats_top(days, limit) {
            Ok(entries) => RestApiResponse::json(200, &entries),
            Err(e) => error_response(e),
        }
    }

    fn verify_process(&self, query: &HashMap<String, String>) -> RestApiResponse {
        let Some(path) = query.get("path").filter(|p| !p.trim().is_empty()) else {
            return RestApiResponse::error(400, "path query parameter is required");
        };
        match self.backend.verify_process(path) {
            Ok(info) => RestApiResponse::json(200, &info),
            Err(e) => error_response(e),
        }
    }

    fn resolve_geoip(&self, query: &HashMap<String, String>) -> RestApiResponse {
        let Some(raw) = query.get("ip") else {
            return RestApiResponse::error(400, "valid ip query parameter is required");
        };
        let Ok(ip) = raw.trim().parse::<IpAddr>() else {
            return RestApiResponse::error(400, "valid ip query parameter is required");
        };
        match self.backend.geoip(ip) {
            Ok(info) => RestApiResponse::json(200, &info),
            Err(e) => error_response(e),
        }
    }

    /// Formats stats as CSV, matching `RestApiRouter.FormatStatsCsv`.
    pub fn format_stats_csv(entries: &[TrafficStatEntry]) -> String {
        let mut out = String::from(
            "process_name,period,bytes_received,bytes_sent,internet_received,internet_sent,local_received,local_sent\r\n",
        );
        for entry in entries {
            out.push_str(&Self::escape_csv(&entry.process_name));
            out.push(',');
            out.push_str(&Self::escape_csv(&entry.period));
            out.push(',');
            out.push_str(&entry.bytes_received.to_string());
            out.push(',');
            out.push_str(&entry.bytes_sent.to_string());
            out.push(',');
            // Empty where the period isn't split.
            out.push_str(&entry.internet_bytes_received.map(|v| v.to_string()).unwrap_or_default());
            out.push(',');
            out.push_str(&entry.internet_bytes_sent.map(|v| v.to_string()).unwrap_or_default());
            out.push(',');
            out.push_str(&entry.local_bytes_received.map(|v| v.to_string()).unwrap_or_default());
            out.push(',');
            out.push_str(&entry.local_bytes_sent.map(|v| v.to_string()).unwrap_or_default());
            out.push_str("\r\n");
        }
        out
    }

    /// Escapes one CSV field and neutralizes leading spreadsheet formula characters.
    pub fn escape_csv(value: &str) -> String {
        let mut text = value.to_string();
        if let Some(first) = text.chars().next() {
            if matches!(first, '=' | '+' | '-' | '@' | '\t' | '\r') {
                text.insert(0, '\'');
            }
        }
        if text.contains([',', '"', '\r', '\n']) {
            format!("\"{}\"", text.replace('"', "\"\""))
        } else {
            text
        }
    }
}

/// JSON-RPC-shaped refusal for the MCP endpoint. The HTTP status stays 401/403 so MCP clients
/// see the transport-level refusal; a 401 carries `WWW-Authenticate: Bearer`.
fn mcp_auth_error(status: u16, message: &str) -> RestApiResponse {
    let label = if status == 401 { "Unauthorized" } else { "Forbidden" };
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": null,
        "error": { "code": -1001, "message": format!("{label}: {message}") }
    });
    let response = RestApiResponse::json_value(status, body);
    if status == 401 {
        response.with_header("WWW-Authenticate", "Bearer realm=\"OpenNetLimit\"")
    } else {
        response
    }
}

/// Adapts the REST router to the MCP tool handlers: each tool's REST-style call is dispatched
/// in-process (authorization already happened at the `/mcp` boundary).
struct RouterMcpBackend<'a> {
    router: &'a RestApiRouter,
}

impl onl_mcp::McpBackend for RouterMcpBackend<'_> {
    fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> Result<serde_json::Value, String> {
        let (route, query_string) = match path.split_once('?') {
            Some((route, query)) => (route, format!("?{query}")),
            None => (path, String::new()),
        };
        let request = RestApiRequest::new(
            method,
            route,
            query_string,
            body.unwrap_or(""),
            true,
            None,
        );
        let response = self.router.dispatch_authorized(&request);
        if (200..300).contains(&response.status_code) {
            match serde_json::from_str::<serde_json::Value>(&response.body) {
                Ok(value) => Ok(value),
                Err(_) => Ok(serde_json::Value::String(response.body)),
            }
        } else {
            Err(response_error_message(&response))
        }
    }
}

fn response_error_message(response: &RestApiResponse) -> String {
    if let Ok(serde_json::Value::Object(map)) =
        serde_json::from_str::<serde_json::Value>(&response.body)
    {
        if let Some(serde_json::Value::String(message)) = map.get("error") {
            if !message.trim().is_empty() {
                return message.clone();
            }
        }
    }
    let body = response.body.trim();
    if body.is_empty() {
        format!(
            "The service refused the request (HTTP {}).",
            response.status_code
        )
    } else {
        body.to_string()
    }
}

fn stats_response(entries: Vec<TrafficStatEntry>, query: &HashMap<String, String>) -> RestApiResponse {
    let wants_csv = query
        .get("format")
        .is_some_and(|f| f.eq_ignore_ascii_case("csv"));
    if wants_csv {
        RestApiResponse::new(
            200,
            RestApiResponse::CSV_CONTENT_TYPE,
            RestApiRouter::format_stats_csv(&entries),
        )
    } else {
        RestApiResponse::json(200, &entries)
    }
}

fn normalized_process_name(query: &HashMap<String, String>) -> Option<String> {
    let raw = query.get("processname")?;
    let normalized = normalize_process_name(Some(raw))?;
    if normalized.trim().is_empty() {
        None
    } else {
        Some(normalized)
    }
}

/// Reads a JSON object body as `T`. A null body is the caller's `null_message`; any other
/// non-object (array, string, number, bare boolean) is an invalid JSON body, as the original's
/// serializer rejects it without trying to read it as a struct.
fn parse_object_body<T: serde::de::DeserializeOwned>(
    body: &str,
    null_message: &str,
) -> Result<T, RestApiResponse> {
    let value: serde_json::Value = match serde_json::from_str(body) {
        Ok(value) => value,
        Err(e) => {
            return Err(RestApiResponse::error(
                400,
                format!("invalid JSON: {}", enrich_json_message(&e.to_string())),
            ));
        }
    };
    if value.is_null() {
        return Err(RestApiResponse::error(400, null_message));
    }
    if !value.is_object() {
        return Err(RestApiResponse::error(
            400,
            format!("invalid JSON: expected a JSON object, found {}", json_kind(&value)),
        ));
    }
    match serde_json::from_value::<T>(value) {
        Ok(parsed) => Ok(parsed),
        Err(e) => Err(RestApiResponse::error(
            400,
            format!("invalid JSON: {}", enrich_json_message(&e.to_string())),
        )),
    }
}

fn json_kind(value: &serde_json::Value) -> &'static str {
    match value {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "a boolean",
        serde_json::Value::Number(_) => "a number",
        serde_json::Value::String(_) => "a string",
        serde_json::Value::Array(_) => "an array",
        serde_json::Value::Object(_) => "an object",
    }
}

fn parse_rule_body(body: &str) -> Result<BandwidthRule, RestApiResponse> {
    parse_object_body(body, "invalid rule")
}

fn parse_alert_rule_body(body: &str) -> Result<BandwidthAlertRule, RestApiResponse> {
    parse_object_body(body, "invalid alert rule")
}

fn is_mutation(method: &str) -> bool {
    matches!(method, "POST" | "PUT" | "PATCH" | "DELETE")
}

fn requires_api_key(method: &str, path: &str) -> bool {
    is_mutation(method)
        || path.eq_ignore_ascii_case("/api/v1/verification")
        || path.eq_ignore_ascii_case("/api/v1/verification/cache")
        || path.eq_ignore_ascii_case("/api/v1/geoip")
        || path.eq_ignore_ascii_case("/api/v1/geoip/cache")
}

/// Trims, drops a query string, lowercases and removes trailing slashes.
pub fn normalize_path(path: &str) -> String {
    if path.trim().is_empty() {
        return "/".to_string();
    }
    let before_query = path.split('?').next().unwrap_or(path);
    let trimmed = before_query.trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else {
        trimmed.to_lowercase()
    }
}
