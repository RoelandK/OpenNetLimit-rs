//! `onl mcp`: the Model Context Protocol stdio server for AI agent hosts.
//!
//! Each stdin line is one JSON-RPC message. It is POSTed to the service's `/mcp` endpoint
//! first, so a Rust service answers with the same tools the HTTP endpoint exposes (and
//! loopback callers need no token). When the service doesn't have `/mcp` (an older build) or
//! can't be reached, the message is handled in-process by [`onl_mcp`] with the CLI's own
//! transport (REST with the named-pipe fallback). Only MCP messages go to stdout; anything
//! else goes to stderr.

use crate::cli::Backend;
use crate::pipe::PipeError;
use crate::transport::{self, HttpSender, HttpMethod};
use onl_mcp::McpBackend;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::time::Duration;

/// The CLI-side [`McpBackend`]: REST first, with the named-pipe fallback the CLI uses.
struct CliMcpBackend<'a> {
    http: &'a dyn HttpSender,
    base_url: &'a str,
    api_key: Option<&'a str>,
    pipe_allowed: bool,
    send_pipe: &'a dyn Fn(&str, Option<Duration>) -> Result<(bool, String), PipeError>,
    http_timeout: Duration,
}

impl McpBackend for CliMcpBackend<'_> {
    fn request(&self, method: &str, path: &str, body: Option<&str>) -> Result<Value, String> {
        let http_method = match method.to_ascii_uppercase().as_str() {
            "GET" => HttpMethod::Get,
            "POST" => HttpMethod::Post,
            "PUT" => HttpMethod::Put,
            "DELETE" => HttpMethod::Delete,
            other => return Err(format!("Unsupported request method: {other}")),
        };
        let reply = transport::send_async(
            self.http,
            self.base_url,
            self.api_key,
            self.pipe_allowed,
            http_method,
            path,
            body,
            self.send_pipe,
            self.http_timeout,
        )
        .map_err(|error| format!("Can't reach the OpenNetLimit-RS service: {}", error.message))?;
        if reply.succeeded {
            Ok(serde_json::from_str::<Value>(&reply.body).unwrap_or(Value::String(reply.body)))
        } else {
            let mut message = transport::error_of(&reply.body).unwrap_or_else(|| {
                let text = reply.body.trim();
                if text.is_empty() {
                    "The OpenNetLimit-RS service refused the request.".to_string()
                } else {
                    text.to_string()
                }
            });
            if let Some(hint) = reply.hint {
                message.push(' ');
                message.push_str(&hint);
            }
            Err(message)
        }
    }
}

enum ProxyResult {
    /// The service's `/mcp` endpoint answered: the line to print, if any.
    Answered(Option<String>),
    /// No usable `/mcp` endpoint (older service, or service not reachable): handle locally.
    FallBack,
}

/// The service's MCP endpoint lives at `<base>/mcp`.
fn mcp_url(base_url: &str) -> String {
    format!("{}/mcp", base_url.trim_end_matches('/'))
}

fn describe_body(body: &str) -> String {
    if let Some(message) = transport::error_of(body) {
        return message;
    }
    let text = body.trim();
    if text.is_empty() {
        "the request failed".to_string()
    } else {
        text.chars().take(200).collect()
    }
}

/// A JSON-RPC error response for a request that has an `id`; `None` for notifications or
/// input that isn't a JSON-RPC request.
fn synthesize_error_line(line: &str, message: &str) -> Option<String> {
    let value: Value = serde_json::from_str(line).ok()?;
    let object = value.as_object()?;
    let id = object.get("id")?.clone();
    Some(
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32603, "message": message }
        })
        .to_string(),
    )
}

fn try_service_mcp(
    http: &dyn HttpSender,
    base_url: &str,
    api_key: Option<&str>,
    line: &str,
    timeout: Duration,
) -> ProxyResult {
    let response = match http.send(
        HttpMethod::Post,
        &mcp_url(base_url),
        api_key,
        Some(line),
        timeout,
    ) {
        Ok(response) => response,
        // Service down or unreachable: let the local engine answer (it still handles the
        // handshake and reports the service error inside tool results).
        Err(_) => return ProxyResult::FallBack,
    };
    if response.is_success() {
        let body = response.body.trim();
        return ProxyResult::Answered(if body.is_empty() {
            None
        } else {
            Some(body.to_string())
        });
    }
    if response.body.contains("\"jsonrpc\"") {
        // A JSON-RPC error body (for example a refusal or an unsupported modern request) is a
        // real answer from the service.
        return ProxyResult::Answered(Some(response.body.trim().to_string()));
    }
    // Services without `/mcp` treat it as an unknown REST route: 404 "not found" once
    // authorized, or 403 "api key not configured" for a local POST without a key.
    let older_service = response.status == 404
        || (response.status == 403 && response.body.contains("api key not configured"));
    if older_service {
        return ProxyResult::FallBack;
    }
    let message = format!(
        "The OpenNetLimit-RS MCP endpoint refused the request (HTTP {}): {}",
        response.status,
        describe_body(&response.body)
    );
    ProxyResult::Answered(synthesize_error_line(line, &message))
}

/// Runs the stdio MCP server until stdin closes (end of file) and returns the process exit code.
pub fn serve_stdio(
    backend: &dyn Backend,
    base_url: &str,
    api_key: Option<&str>,
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    http_timeout: Duration,
) -> i32 {
    let base = base_url.trim_end_matches('/');
    let pipe_allowed = transport::can_fallback_to_local_pipe(base, api_key);
    let send_pipe = |command: &str, reply_timeout: Option<Duration>| {
        backend.send_pipe(command, reply_timeout)
    };
    let local = CliMcpBackend {
        http: backend.http(),
        base_url: base,
        api_key,
        pipe_allowed,
        send_pipe: &send_pipe,
        http_timeout,
    };
    let mut reader = BufReader::new(stdin);
    let mut raw = Vec::new();
    loop {
        raw.clear();
        match reader.read_until(b'\n', &mut raw) {
            Ok(0) => break,
            Ok(_) => {}
            Err(error) => {
                let _ = writeln!(stderr, "onl mcp: couldn't read stdin: {error}");
                return 1;
            }
        }
        let line = String::from_utf8_lossy(&raw);
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let reply = if serde_json::from_str::<Value>(line).is_ok() {
            match try_service_mcp(backend.http(), base, api_key, line, http_timeout) {
                ProxyResult::Answered(reply) => reply,
                ProxyResult::FallBack => onl_mcp::handle_stdio_message(&local, line),
            }
        } else {
            // Not a JSON-RPC message: answer with a parse error locally, without a round trip.
            onl_mcp::handle_stdio_message(&local, line)
        };
        if let Some(reply) = reply {
            if writeln!(stdout, "{reply}").and_then(|_| stdout.flush()).is_err() {
                return 1;
            }
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::{HttpError, HttpReply};
    use std::cell::RefCell;

    type PipeFn = Box<dyn FnMut(&str) -> Result<(bool, String), PipeError>>;

    struct TestBackend {
        http_error: Option<HttpError>,
        status: u16,
        body: String,
        http_calls: RefCell<Vec<(HttpMethod, String, Option<String>, Option<String>)>>,
        pipe_calls: RefCell<Vec<String>>,
        pipe: RefCell<PipeFn>,
    }

    impl TestBackend {
        fn new(status: u16, body: &str) -> Self {
            Self {
                http_error: None,
                status,
                body: body.to_string(),
                http_calls: RefCell::new(Vec::new()),
                pipe_calls: RefCell::new(Vec::new()),
                pipe: RefCell::new(Box::new(|_| Err(PipeError::ConnectTimeout))),
            }
        }

        fn down(message: &str) -> Self {
            Self {
                http_error: Some(HttpError::new(message)),
                ..Self::new(200, "")
            }
        }

        fn with_pipe(
            self,
            mut pipe: impl FnMut(&str) -> Result<(bool, String), PipeError> + 'static,
        ) -> Self {
            *self.pipe.borrow_mut() = Box::new(move |command| pipe(command));
            self
        }

        fn http_calls(&self) -> Vec<(HttpMethod, String, Option<String>, Option<String>)> {
            self.http_calls.borrow().clone()
        }

        fn pipe_calls(&self) -> Vec<String> {
            self.pipe_calls.borrow().clone()
        }
    }

    impl HttpSender for TestBackend {
        fn send(
            &self,
            method: HttpMethod,
            url: &str,
            api_key: Option<&str>,
            body: Option<&str>,
            _timeout: Duration,
        ) -> Result<HttpReply, HttpError> {
            self.http_calls.borrow_mut().push((
                method,
                url.to_string(),
                api_key.map(str::to_string),
                body.map(str::to_string),
            ));
            if let Some(error) = &self.http_error {
                return Err(error.clone());
            }
            Ok(HttpReply {
                status: self.status,
                body: self.body.clone(),
            })
        }
    }

    impl Backend for TestBackend {
        fn http(&self) -> &dyn HttpSender {
            self
        }

        fn send_pipe(
            &self,
            command: &str,
            _reply_timeout: Option<Duration>,
        ) -> Result<(bool, String), PipeError> {
            self.pipe_calls.borrow_mut().push(command.to_string());
            (self.pipe.borrow_mut())(command)
        }
    }

    fn run(
        backend: &TestBackend,
        api_key: Option<&str>,
        input: &str,
    ) -> (i32, String, String) {
        let mut stdin = input.as_bytes();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = serve_stdio(
            backend,
            "http://127.0.0.1:47719/",
            api_key,
            &mut stdin,
            &mut stdout,
            &mut stderr,
            Duration::from_secs(5),
        );
        (
            code,
            String::from_utf8(stdout).unwrap(),
            String::from_utf8(stderr).unwrap(),
        )
    }

    fn response(id: i64, result: Value) -> String {
        json!({ "jsonrpc": "2.0", "id": id, "result": result }).to_string()
    }

    #[test]
    fn proxies_messages_to_the_service_mcp_endpoint() {
        let reply = response(1, json!({ "protocolVersion": "2025-11-25", "capabilities": {} }));
        let backend = TestBackend::new(200, &reply);
        let input = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{}}}"#;
        let (code, stdout, stderr) = run(&backend, Some("secret-key-123456"), &format!("{input}\n"));
        assert_eq!(code, 0);
        assert_eq!(stdout, format!("{reply}\n"));
        assert!(stderr.is_empty());
        let calls = backend.http_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, HttpMethod::Post);
        assert_eq!(calls[0].1, "http://127.0.0.1:47719/mcp");
        assert_eq!(calls[0].2.as_deref(), Some("secret-key-123456"));
        assert_eq!(calls[0].3.as_deref(), Some(input));
        assert!(backend.pipe_calls().is_empty(), "the local transport is not used when /mcp answers");
    }

    #[test]
    fn notification_answered_with_202_prints_nothing() {
        let backend = TestBackend::new(202, "");
        let input = "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n";
        let (code, stdout, _) = run(&backend, None, input);
        assert_eq!(code, 0);
        assert!(stdout.is_empty());
        assert_eq!(backend.http_calls().len(), 1);
    }

    #[test]
    fn older_service_without_mcp_falls_back_to_the_cli_transport() {
        // The original service refuses local POSTs without a key: 403 "api key not configured".
        let backend = TestBackend::new(403, r#"{"error":"api key not configured"}"#).with_pipe(|command| {
            if command == "STATUS" {
                Ok((true, r#"{"running":true,"paused":false}"#.to_string()))
            } else {
                Ok((false, r#"{"error":"unauthorized: admin required"}"#.to_string()))
            }
        });
        let input = [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{}}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_status","arguments":{}}}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"add_rule","arguments":{"processName":"steam","downloadKBps":1024}}}"#,
        ]
        .join("\n");
        let (code, stdout, stderr) = run(&backend, None, &format!("{input}\n"));
        assert_eq!(code, 0);
        assert!(stderr.is_empty());
        let lines: Vec<Value> = stdout
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(lines.len(), 3, "notification produced no line: {stdout}");
        assert_eq!(lines[0]["id"], 1);
        assert_eq!(lines[0]["result"]["serverInfo"]["name"], "opennetlimit");
        assert_eq!(lines[1]["id"], 2);
        assert_eq!(lines[1]["result"]["isError"], false);
        assert_eq!(lines[1]["result"]["structuredContent"]["running"], true);
        assert_eq!(lines[2]["id"], 3);
        assert_eq!(lines[2]["result"]["isError"], true);
        let text = lines[2]["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("unauthorized: admin required"), "{text}");
        assert!(text.contains("administrator"), "the admin hint is added: {text}");
        let pipe = backend.pipe_calls();
        assert_eq!(pipe[0], "STATUS");
        assert!(pipe[1].starts_with("ADD_RULE "), "{pipe:?}");
        // First HTTP call is the /mcp probe; the fallback talks REST first, then the pipe.
        let calls = backend.http_calls();
        assert_eq!(calls[0].1, "http://127.0.0.1:47719/mcp");
        assert!(calls.iter().any(|c| c.1.ends_with("/api/v1/status")));
        assert!(calls.iter().any(|c| c.1.ends_with("/api/v1/rules")));
    }

    #[test]
    fn service_without_mcp_returns_404_to_authorized_callers() {
        let backend = TestBackend::new(404, r#"{"error":"not found"}"#);
        let input = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#;
        let (code, stdout, _) = run(&backend, None, &format!("{input}\n"));
        assert_eq!(code, 0);
        let line: Value = serde_json::from_str(stdout.lines().next().unwrap()).unwrap();
        assert!(line["result"]["tools"].as_array().unwrap().len() >= 20);
    }

    #[test]
    fn token_refusal_on_remote_mcp_is_answered_not_bypassed() {
        let refusal = json!({
            "jsonrpc": "2.0",
            "id": null,
            "error": { "code": -1001, "message": "Unauthorized: api key required" }
        })
        .to_string();
        let backend = TestBackend::new(401, &refusal).with_pipe(|_| {
            panic!("the local transport must not be used to bypass the token check")
        });
        let input = r#"{"jsonrpc":"2.0","id":7,"method":"tools/list","params":{}}"#;
        let (code, stdout, _) = run(&backend, Some("wrong-token-000000"), &format!("{input}\n"));
        assert_eq!(code, 0);
        let line: Value = serde_json::from_str(stdout.lines().next().unwrap()).unwrap();
        assert_eq!(line["error"]["code"], -1001);
        assert!(line["error"]["message"].as_str().unwrap().contains("api key required"));
        assert_eq!(backend.http_calls().len(), 1);
        assert!(backend.pipe_calls().is_empty());
    }

    #[test]
    fn unreachable_service_still_answers_the_handshake_and_reports_tool_errors() {
        let backend = TestBackend::down("No connection could be made");
        let input = [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{}}}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_status","arguments":{}}}"#,
        ]
        .join("\n");
        let (code, stdout, _) = run(&backend, None, &format!("{input}\n"));
        assert_eq!(code, 0);
        let lines: Vec<Value> = stdout
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["result"]["protocolVersion"], "2025-11-25");
        assert_eq!(lines[1]["result"]["isError"], true);
        let text = lines[1]["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("Can't reach the OpenNetLimit-RS service"), "{text}");
    }

    #[test]
    fn malformed_line_is_a_parse_error_and_blank_lines_are_skipped() {
        // With the service unreachable, malformed input is answered by the local engine; blank
        // lines never reach it.
        let backend = TestBackend::down("No connection could be made");
        let (code, stdout, _) = run(&backend, None, "\n   \nnot json\n");
        assert_eq!(code, 0);
        let lines: Vec<Value> = stdout
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["error"]["code"], -32700);
        assert!(backend.http_calls().is_empty(), "malformed input never reaches the service");
    }

    #[test]
    fn mcp_names_are_never_written_to_stdout() {
        let backend = TestBackend::new(200, &response(4, json!({ "resultType": "complete", "tools": [] })));
        let input = "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/list\",\"params\":{}}\n";
        let (_, stdout, stderr) = run(&backend, None, input);
        for line in stdout.lines() {
            let value: Value = serde_json::from_str(line).expect("stdout only carries JSON-RPC messages");
            assert_eq!(value["jsonrpc"], "2.0");
        }
        assert!(stderr.is_empty());
    }
}
