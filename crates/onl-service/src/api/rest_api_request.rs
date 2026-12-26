use serde::Serialize;
use std::collections::HashMap;

/// One REST request as the router sees it. Mirrors `API/RestApiRequest.cs`.
#[derive(Debug, Clone)]
pub struct RestApiRequest {
    pub method: String,
    pub path: String,
    pub query_string: String,
    pub body: String,
    pub is_loopback: bool,
    pub api_key: Option<String>,
    /// Request headers with lowercased names, as received by the HTTP server. Empty for
    /// requests built directly by callers and tests. The MCP endpoint uses these for the
    /// mirrored `MCP-Protocol-Version`, `Mcp-Method` and `Mcp-Name` headers.
    pub headers: Vec<(String, String)>,
}

impl RestApiRequest {
    pub fn new(
        method: impl Into<String>,
        path: impl Into<String>,
        query_string: impl Into<String>,
        body: impl Into<String>,
        is_loopback: bool,
        api_key: Option<String>,
    ) -> Self {
        Self {
            method: method.into(),
            path: path.into(),
            query_string: query_string.into(),
            body: body.into(),
            is_loopback,
            api_key,
            headers: Vec::new(),
        }
    }

    /// Attaches received request headers (`(name, value)` pairs, any case).
    pub fn with_headers(mut self, headers: Vec<(String, String)>) -> Self {
        self.headers = headers
            .into_iter()
            .map(|(name, value)| (name.trim().to_ascii_lowercase(), value))
            .collect();
        self
    }

    /// Looks up a request header (case-insensitive). When a header was sent more than once the
    /// server joins values with ", ".
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// Request headers as a map, for callers that prefer one.
    pub fn header_map(&self) -> HashMap<&str, &str> {
        self.headers
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str()))
            .collect()
    }
}

/// One REST response. Mirrors `API/RestApiResponse.cs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestApiResponse {
    pub status_code: u16,
    pub content_type: String,
    pub body: String,
    /// Sent as `Retry-After` when set.
    pub retry_after_seconds: Option<u32>,
    /// Additional response headers sent verbatim (for example `WWW-Authenticate` or `Allow`).
    pub extra_headers: Vec<(String, String)>,
}

impl RestApiResponse {
    pub const JSON_CONTENT_TYPE: &'static str = "application/json; charset=utf-8";
    pub const CSV_CONTENT_TYPE: &'static str = "text/csv; charset=utf-8";

    pub fn new(status_code: u16, content_type: impl Into<String>, body: impl Into<String>) -> Self {
        Self {
            status_code,
            content_type: content_type.into(),
            body: body.into(),
            retry_after_seconds: None,
            extra_headers: Vec::new(),
        }
    }

    pub fn json<T: Serialize>(status_code: u16, value: &T) -> Self {
        let body = serde_json::to_string(value).unwrap_or_else(|_| "null".to_string());
        Self::new(status_code, Self::JSON_CONTENT_TYPE, body)
    }

    pub fn json_value(status_code: u16, value: serde_json::Value) -> Self {
        Self::new(
            status_code,
            Self::JSON_CONTENT_TYPE,
            serde_json::to_string(&value).unwrap_or_else(|_| "null".to_string()),
        )
    }

    pub fn error(status_code: u16, message: impl Into<String>) -> Self {
        let mut map = serde_json::Map::new();
        map.insert("error".to_string(), serde_json::Value::String(message.into()));
        Self::json_value(status_code, serde_json::Value::Object(map))
    }

    pub fn with_retry_after(mut self, seconds: u32) -> Self {
        self.retry_after_seconds = Some(seconds);
        self
    }

    /// Adds one response header (sent as-is on the wire).
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.extra_headers.push((name.into(), value.into()));
        self
    }
}
