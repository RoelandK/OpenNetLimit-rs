//! Minimal HTTP client over WinHTTP (raw FFI), used for the REST side of the CLI. WinHTTP gives
//! us Windows' TLS stack and proxy settings without extra crates.

use crate::transport::{HttpError, HttpMethod, HttpReply, HttpSender};
use std::ffi::c_void;
use std::time::Duration;

type Handle = *mut c_void;

const WINHTTP_ACCESS_TYPE_DEFAULT_PROXY: u32 = 0;
const WINHTTP_FLAG_SECURE: u32 = 0x0080_0000;
const WINHTTP_QUERY_STATUS_CODE: u32 = 19;
const WINHTTP_QUERY_FLAG_NUMBER: u32 = 0x2000_0000;
const INTERNET_DEFAULT_HTTP_PORT: u16 = 80;
const INTERNET_DEFAULT_HTTPS_PORT: u16 = 443;
const ERROR_WINHTTP_TIMEOUT: u32 = 12002;
const ERROR_WINHTTP_NAME_NOT_RESOLVED: u32 = 12007;
const ERROR_WINHTTP_CANNOT_CONNECT: u32 = 12029;
const ERROR_WINHTTP_SECURE_FAILURE: u32 = 12175;

#[repr(C)]
struct UrlComponents {
    dw_struct_size: u32,
    lpsz_scheme: *mut u16,
    dw_scheme_length: u32,
    n_scheme: u32,
    lpsz_host_name: *mut u16,
    dw_host_name_length: u32,
    n_port: u16,
    lpsz_user_name: *mut u16,
    dw_user_name_length: u32,
    lpsz_password: *mut u16,
    dw_password_length: u32,
    lpsz_url_path: *mut u16,
    dw_url_path_length: u32,
    lpsz_extra_info: *mut u16,
    dw_extra_info_length: u32,
}

#[link(name = "winhttp")]
extern "system" {
    fn WinHttpOpen(
        psz_agent: *const u16,
        dw_access_type: u32,
        psz_proxy_name: *const u16,
        psz_proxy_bypass: *const u16,
        dw_flags: u32,
    ) -> Handle;
    fn WinHttpConnect(
        h_session: Handle,
        pswz_server_name: *const u16,
        n_server_port: u16,
        dw_reserved: u32,
    ) -> Handle;
    fn WinHttpOpenRequest(
        h_connect: Handle,
        pwsz_verb: *const u16,
        pwsz_object_name: *const u16,
        pwsz_version: *const u16,
        pwsz_referrer: *const u16,
        ppwsz_accept_types: *const *const u16,
        dw_flags: u32,
    ) -> Handle;
    fn WinHttpSendRequest(
        h_request: Handle,
        lpsz_headers: *const u16,
        dw_headers_length: u32,
        lp_optional: *const c_void,
        dw_optional_length: u32,
        dw_total_length: u32,
        dw_context: usize,
    ) -> i32;
    fn WinHttpReceiveResponse(h_request: Handle, lp_reserved: *mut c_void) -> i32;
    fn WinHttpQueryHeaders(
        h_request: Handle,
        dw_info_level: u32,
        pwsz_name: *const u16,
        lp_buffer: *mut c_void,
        lpdw_buffer_length: *mut u32,
        lpdw_index: *mut u32,
    ) -> i32;
    fn WinHttpReadData(
        h_request: Handle,
        lp_buffer: *mut c_void,
        dw_number_of_bytes_to_read: u32,
        lpdw_number_of_bytes_read: *mut u32,
    ) -> i32;
    fn WinHttpQueryDataAvailable(h_request: Handle, lpdw_number_of_bytes_available: *mut u32) -> i32;
    fn WinHttpSetTimeouts(
        h_internet: Handle,
        dw_resolve_timeout: i32,
        dw_connect_timeout: i32,
        dw_send_timeout: i32,
        dw_receive_timeout: i32,
    ) -> i32;
    fn WinHttpCloseHandle(h_internet: Handle) -> i32;
    fn WinHttpCrackUrl(
        pwsz_url: *const u16,
        dw_url_length: u32,
        dw_flags: u32,
        lp_url_components: *mut UrlComponents,
    ) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetLastError() -> u32;
}

struct OwnedWinHttp(Handle);

impl Drop for OwnedWinHttp {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                WinHttpCloseHandle(self.0);
            }
        }
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn slice_from(ptr: *const u16, len: u32) -> String {
    if ptr.is_null() || len == 0 {
        return String::new();
    }
    let chars = unsafe { std::slice::from_raw_parts(ptr, len as usize) };
    String::from_utf16_lossy(chars)
}

struct ParsedUrl {
    secure: bool,
    host: String,
    port: u16,
    /// Path plus query (what goes to WinHttpOpenRequest).
    object: String,
    /// Host as shown in error messages (`host:port`).
    display_authority: String,
}

fn crack_url(url: &str) -> Option<ParsedUrl> {
    let wide_url = wide(url);
    let mut comps: UrlComponents = unsafe { std::mem::zeroed() };
    comps.dw_struct_size = std::mem::size_of::<UrlComponents>() as u32;
    comps.dw_scheme_length = u32::MAX;
    comps.dw_host_name_length = u32::MAX;
    comps.dw_user_name_length = u32::MAX;
    comps.dw_password_length = u32::MAX;
    comps.dw_url_path_length = u32::MAX;
    comps.dw_extra_info_length = u32::MAX;
    let ok = unsafe { WinHttpCrackUrl(wide_url.as_ptr(), 0, 0, &mut comps) };
    if ok == 0 {
        return None;
    }
    let scheme = slice_from(comps.lpsz_scheme, comps.dw_scheme_length);
    let secure = scheme.eq_ignore_ascii_case("https");
    if !secure && !scheme.eq_ignore_ascii_case("http") {
        return None;
    }
    let host = slice_from(comps.lpsz_host_name, comps.dw_host_name_length);
    if host.is_empty() {
        return None;
    }
    let port = if comps.n_port != 0 {
        comps.n_port
    } else if secure {
        INTERNET_DEFAULT_HTTPS_PORT
    } else {
        INTERNET_DEFAULT_HTTP_PORT
    };
    let mut object = slice_from(comps.lpsz_url_path, comps.dw_url_path_length);
    object.push_str(&slice_from(comps.lpsz_extra_info, comps.dw_extra_info_length));
    if object.is_empty() {
        object.push('/');
    }
    let display_authority = format!("{host}:{port}");
    Some(ParsedUrl {
        secure,
        host,
        port,
        object,
        display_authority,
    })
}

fn winhttp_error(url: &ParsedUrl, code: u32) -> HttpError {
    match code {
        ERROR_WINHTTP_TIMEOUT => HttpError::timeout(),
        ERROR_WINHTTP_CANNOT_CONNECT => HttpError::new(format!(
            "No connection could be made because the target machine actively refused it. ({})",
            url.display_authority
        )),
        ERROR_WINHTTP_NAME_NOT_RESOLVED => HttpError::new(format!(
            "No such host is known. ({})",
            url.display_authority
        )),
        ERROR_WINHTTP_SECURE_FAILURE => {
            HttpError::new("The SSL connection could not be established, see inner exception.")
        }
        _ => HttpError::new("An error occurred while sending the request."),
    }
}

fn last_error(url: &ParsedUrl) -> HttpError {
    winhttp_error(url, unsafe { GetLastError() })
}

pub struct WinHttpClient;

impl WinHttpClient {
    pub fn new() -> Self {
        Self
    }

    fn send_inner(
        &self,
        method: HttpMethod,
        url: &str,
        api_key: Option<&str>,
        body: Option<&str>,
        timeout: Duration,
    ) -> Result<HttpReply, HttpError> {
        let parsed = crack_url(url)
            .ok_or_else(|| HttpError::new("Invalid URI: The format of the URI could not be determined."))?;

        let agent = wide("OpenNetLimit-RS-CLI/1.3.1");
        let session = OwnedWinHttp(unsafe {
            WinHttpOpen(
                agent.as_ptr(),
                WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                std::ptr::null(),
                std::ptr::null(),
                0,
            )
        });
        if session.0.is_null() {
            return Err(HttpError::new("An error occurred while sending the request."));
        }
        let timeout_ms = timeout.as_millis().min(i32::MAX as u128) as i32;
        unsafe {
            WinHttpSetTimeouts(session.0, timeout_ms, timeout_ms, timeout_ms, timeout_ms);
        }

        // WinHttpConnect accepts the host as WinHttpCrackUrl returned it.
        let host_w = wide(&parsed.host);
        let connect = OwnedWinHttp(unsafe { WinHttpConnect(session.0, host_w.as_ptr(), parsed.port, 0) });
        if connect.0.is_null() {
            return Err(last_error(&parsed));
        }

        let verb_w = wide(method.as_str());
        let object_w = wide(&parsed.object);
        let flags = if parsed.secure { WINHTTP_FLAG_SECURE } else { 0 };
        let request = OwnedWinHttp(unsafe {
            WinHttpOpenRequest(
                connect.0,
                verb_w.as_ptr(),
                object_w.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                flags,
            )
        });
        if request.0.is_null() {
            return Err(last_error(&parsed));
        }

        let mut headers = String::new();
        if body.is_some() {
            headers.push_str("Content-Type: application/json; charset=utf-8\r\n");
        }
        if let Some(key) = api_key {
            if key.contains('\r') || key.contains('\n') {
                return Err(HttpError::new("Invalid header value."));
            }
            headers.push_str(&format!("X-OpenNetLimit-Key: {key}\r\n"));
        }
        let headers_w = if headers.is_empty() {
            None
        } else {
            Some(wide(&headers))
        };

        let body_bytes = body.map(|b| b.as_bytes()).unwrap_or(&[]);
        let optional_ptr = if body.is_some() && !body_bytes.is_empty() {
            body_bytes.as_ptr() as *const c_void
        } else {
            std::ptr::null()
        };
        let (headers_ptr, headers_len) = match &headers_w {
            Some(h) => (h.as_ptr(), u32::MAX),
            None => (std::ptr::null(), 0),
        };
        // .NET sends Content-Length: 0 for an empty POST body; WINHTTP with dwTotalLength 0 does too.
        let ok = unsafe {
            WinHttpSendRequest(
                request.0,
                headers_ptr,
                headers_len,
                optional_ptr,
                body_bytes.len() as u32,
                body_bytes.len() as u32,
                0,
            )
        };
        if ok == 0 {
            return Err(last_error(&parsed));
        }
        let ok = unsafe { WinHttpReceiveResponse(request.0, std::ptr::null_mut()) };
        if ok == 0 {
            return Err(last_error(&parsed));
        }

        let mut status: u32 = 0;
        let mut status_len: u32 = std::mem::size_of::<u32>() as u32;
        let ok = unsafe {
            WinHttpQueryHeaders(
                request.0,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                std::ptr::null(),
                &mut status as *mut u32 as *mut c_void,
                &mut status_len,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(last_error(&parsed));
        }

        let mut response_body: Vec<u8> = Vec::new();
        loop {
            let mut available: u32 = 0;
            if unsafe { WinHttpQueryDataAvailable(request.0, &mut available) } == 0 {
                return Err(last_error(&parsed));
            }
            if available == 0 {
                break;
            }
            let mut buf = vec![0u8; available.min(64 * 1024) as usize];
            let mut read: u32 = 0;
            if unsafe {
                WinHttpReadData(
                    request.0,
                    buf.as_mut_ptr() as *mut c_void,
                    buf.len() as u32,
                    &mut read,
                )
            } == 0
            {
                return Err(last_error(&parsed));
            }
            if read == 0 {
                break;
            }
            response_body.extend_from_slice(&buf[..read as usize]);
        }

        let text = String::from_utf8_lossy(&response_body).into_owned();
        let text = text.strip_prefix('\u{feff}').map(str::to_string).unwrap_or(text);
        Ok(HttpReply {
            status: status as u16,
            body: text,
        })
    }
}

impl Default for WinHttpClient {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpSender for WinHttpClient {
    fn send(
        &self,
        method: HttpMethod,
        url: &str,
        api_key: Option<&str>,
        body: Option<&str>,
        timeout: Duration,
    ) -> Result<HttpReply, HttpError> {
        self.send_inner(method, url, api_key, body, timeout)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn crack_url_parses_host_port_and_path() {
        let u = crack_url("http://127.0.0.1:47719/api/v1/status?x=1").unwrap();
        assert!(!u.secure);
        assert_eq!(u.host, "127.0.0.1");
        assert_eq!(u.port, 47719);
        assert_eq!(u.object, "/api/v1/status?x=1");
        assert_eq!(u.display_authority, "127.0.0.1:47719");

        let u = crack_url("https://example.test/api/v1/status").unwrap();
        assert!(u.secure);
        assert_eq!(u.port, 443);

        let u = crack_url("http://example.test").unwrap();
        assert_eq!(u.object, "/");
        assert_eq!(u.port, 80);

        assert!(crack_url("not-a-url").is_none());
        assert!(crack_url("ftp://example.test/").is_none());
    }

    /// One-shot local HTTP server: reads the request, records it, writes `response`.
    fn one_shot_server(response: &'static str) -> (u16, std::sync::Arc<std::sync::Mutex<String>>, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let seen_thread = seen.clone();
        let join = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                stream.set_read_timeout(Some(Duration::from_millis(500))).ok();
                // Read headers (and Content-Length body).
                let mut data = Vec::new();
                let mut buf = [0u8; 1024];
                loop {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            data.extend_from_slice(&buf[..n]);
                            if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                                let headers = String::from_utf8_lossy(&data[..pos]).to_ascii_lowercase();
                                let content_length = headers
                                    .lines()
                                    .find_map(|l| l.strip_prefix("content-length:"))
                                    .and_then(|v| v.trim().parse::<usize>().ok())
                                    .unwrap_or(0);
                                if data.len() >= pos + 4 + content_length {
                                    break;
                                }
                            }
                        }
                    }
                }
                *seen_thread.lock().unwrap() = String::from_utf8_lossy(&data).into_owned();
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });
        (port, seen, join)
    }

    #[test]
    fn winhttp_client_round_trips_get_with_api_key() {
        let (port, seen, server) = one_shot_server(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 16\r\nConnection: close\r\n\r\n{\"running\":true}",
        );
        let client = WinHttpClient::new();
        let reply = client
            .send(
                HttpMethod::Get,
                &format!("http://127.0.0.1:{port}/api/v1/status"),
                Some("secret-key-123"),
                None,
                Duration::from_secs(5),
            )
            .unwrap();
        server.join().unwrap();
        assert_eq!(reply.status, 200);
        assert_eq!(reply.body, "{\"running\":true}");
        let request = seen.lock().unwrap().clone();
        assert!(request.starts_with("GET /api/v1/status HTTP/1.1"), "{request}");
        let lower = request.to_ascii_lowercase();
        assert!(lower.contains("x-opennetlimit-key: secret-key-123"), "{request}");
    }

    #[test]
    fn winhttp_client_sends_post_body_and_reports_status() {
        let body = r#"{"processName":"steam"}"#;
        let response = "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: 34\r\nConnection: close\r\n\r\n{\"error\":\"api key not configured\"}";
        let (port, seen, server) = one_shot_server(response);
        let client = WinHttpClient::new();
        let reply = client
            .send(
                HttpMethod::Post,
                &format!("http://127.0.0.1:{port}/api/v1/rules"),
                None,
                Some(body),
                Duration::from_secs(5),
            )
            .unwrap();
        server.join().unwrap();
        assert_eq!(reply.status, 403);
        assert!(reply.body.contains("api key not configured"));
        let request = seen.lock().unwrap().clone();
        assert!(request.starts_with("POST /api/v1/rules HTTP/1.1"), "{request}");
        let lower = request.to_ascii_lowercase();
        assert!(lower.contains("content-type: application/json; charset=utf-8"), "{request}");
        assert!(request.contains(body), "{request}");
    }

    #[test]
    fn winhttp_client_connection_refused_matches_dotnet_message() {
        // Bind and drop a listener so the port is closed.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let client = WinHttpClient::new();
        let err = client
            .send(
                HttpMethod::Get,
                &format!("http://127.0.0.1:{port}/api/v1/status"),
                None,
                None,
                Duration::from_secs(5),
            )
            .unwrap_err();
        assert_eq!(
            err.message,
            format!("No connection could be made because the target machine actively refused it. (127.0.0.1:{port})")
        );
    }
}
