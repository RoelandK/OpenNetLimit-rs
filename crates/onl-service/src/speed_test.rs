//! Connection quality: the Cloudflare (or custom) speed test and latency ping helper.
//!
//! The transfer paths stream over one HTTP/1.1 connection and measure the time from sending the
//! request to the last byte, so no large response is kept in memory.

use crate::http_client::{Conn, SimpleHttpClient};
use chrono::Utc;
use onl_core::models::{
    SpeedTestResult, DEFAULT_SPEED_TEST_BASE_URL, SPEED_TEST_DOWNLOAD_BYTES, SPEED_TEST_UPLOAD_BYTES,
};
use onl_engine::monitoring::PingTargetState;
use std::io::{Read, Write};
use std::time::{Duration, Instant};

const DOWNLOAD_MAX_DURATION: Duration = Duration::from_secs(40);
const UPLOAD_MAX_DURATION: Duration = Duration::from_secs(40);

fn url_base(base_url: &str) -> &str {
    let trimmed = base_url.trim();
    if trimmed.is_empty() {
        DEFAULT_SPEED_TEST_BASE_URL
    } else {
        trimmed.trim_end_matches('/')
    }
}

/// Reads an HTTP response head and returns its status code plus any body bytes already read.
fn read_response_headers(conn: &mut Conn, leftover: &mut Vec<u8>) -> Result<u16, String> {
    let mut head = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        if let Some(pos) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            let after = head.split_off(pos + 4);
            leftover.extend_from_slice(&after);
            let text = String::from_utf8_lossy(&head);
            let status = text
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .and_then(|code| code.parse::<u16>().ok())
                .ok_or_else(|| "speed test server sent an invalid response".to_string())?;
            return Ok(status);
        }
        if head.len() > 64 * 1024 {
            return Err("speed test server sent response headers that are too large".to_string());
        }
        match conn.read(&mut buf) {
            Ok(0) => return Err("speed test server closed the connection before answering".to_string()),
            Ok(n) => head.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("speed test read failed: {e}")),
        }
    }
}

fn http_error(error: crate::http_client::HttpError) -> String {
    error.to_string()
}

/// Streams `bytes` from `{base}/__down?bytes=N` and returns the download rate in bytes per second.
pub fn measure_download(
    client: &SimpleHttpClient,
    base_url: &str,
    bytes: u64,
    max_duration: Duration,
) -> Result<i64, String> {
    let base = url_base(base_url);
    let url = format!("{base}/__down?bytes={bytes}");
    let (mut conn, parsed) = client
        .open_connection(&url, max_duration)
        .map_err(http_error)?;
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: OpenNetLimit-RS/1.3.1\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        parsed.target, parsed.host_header
    );
    conn.write_all(request.as_bytes())
        .and_then(|_| conn.flush())
        .map_err(|e| format!("speed test request failed: {e}"))?;
    let started = Instant::now();
    let mut leftover = Vec::new();
    let status = read_response_headers(&mut conn, &mut leftover)?;
    if status != 200 {
        return Err(format!("speed test server answered HTTP {status}"));
    }
    let mut total = leftover.len() as u64;
    let mut buf = [0u8; 64 * 1024];
    while total < bytes && started.elapsed() < max_duration {
        match conn.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => total += n as u64,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                if total == 0 {
                    return Err(format!("speed test download failed: {e}"));
                }
                break;
            }
        }
    }
    if total == 0 {
        return Err("speed test server sent no download data".to_string());
    }
    let elapsed = started.elapsed().as_secs_f64().max(0.001);
    Ok((total as f64 / elapsed) as i64)
}

/// Posts `payload` to `{base}/__up` and returns the upload rate in bytes per second.
pub fn measure_upload(
    client: &SimpleHttpClient,
    base_url: &str,
    payload: &[u8],
    max_duration: Duration,
) -> Result<i64, String> {
    let base = url_base(base_url);
    let url = format!("{base}/__up");
    let (mut conn, parsed) = client
        .open_connection(&url, max_duration)
        .map_err(http_error)?;
    let head = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: OpenNetLimit-RS/1.3.1\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        parsed.target,
        parsed.host_header,
        payload.len()
    );
    conn.write_all(head.as_bytes())
        .map_err(|e| format!("speed test request failed: {e}"))?;
    let started = Instant::now();
    for chunk in payload.chunks(64 * 1024) {
        conn.write_all(chunk)
            .map_err(|e| format!("speed test upload failed: {e}"))?;
    }
    conn.flush().map_err(|e| format!("speed test upload failed: {e}"))?;
    let elapsed = started.elapsed().as_secs_f64().max(0.001);
    let mut leftover = Vec::new();
    let status = read_response_headers(&mut conn, &mut leftover)?;
    if !(200..300).contains(&status) {
        return Err(format!("speed test server answered HTTP {status}"));
    }
    Ok((payload.len() as f64 / elapsed) as i64)
}

fn upload_payload() -> Vec<u8> {
    let mut data = vec![0u8; SPEED_TEST_UPLOAD_BYTES];
    let mut state: u32 = 0x9E37_79B9;
    for chunk in data.chunks_mut(4) {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        let bytes = state.to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
    data
}

fn measure_ping(ping_target: &PingTargetState) -> (Option<i64>, Option<i64>, Option<String>) {
    let mut samples = Vec::new();
    let mut target = None;
    for _ in 0..3 {
        let (ip, rtt) = ping_target.ping(Duration::from_millis(1_000));
        if target.is_none() {
            target = ip.map(|address| address.to_string());
        }
        if let Some(ms) = rtt {
            samples.push(ms);
        }
    }
    if samples.is_empty() {
        return (None, None, target);
    }
    let mut sorted = samples.clone();
    sorted.sort_unstable();
    let ping = sorted[sorted.len() / 2];
    let jitter = if samples.len() >= 2 {
        let diffs: Vec<i64> = samples.windows(2).map(|w| (w[1] - w[0]).abs()).collect();
        Some(diffs.iter().sum::<i64>() / diffs.len() as i64)
    } else {
        None
    };
    (Some(ping), jitter, target)
}

/// Runs one full speed test: ping/jitter, Cloudflare-style download and upload.
pub fn run_speed_test(ping_target: &PingTargetState, base_url: &str) -> SpeedTestResult {
    let started_at = Utc::now();
    let server = url_base(base_url).to_string();
    let (ping_ms, jitter_ms, _) = measure_ping(ping_target);
    let client = SimpleHttpClient::new();
    let download = measure_download(&client, &server, SPEED_TEST_DOWNLOAD_BYTES, DOWNLOAD_MAX_DURATION);
    let download_bps = match download {
        Ok(rate) => rate,
        Err(error) => {
            return SpeedTestResult {
                started_at,
                finished_at: Utc::now(),
                download_bytes_per_second: 0,
                upload_bytes_per_second: 0,
                ping_ms,
                jitter_ms,
                server,
                error: Some(format!("Download failed: {error}")),
            }
        }
    };
    let payload = upload_payload();
    let upload = measure_upload(&client, &server, &payload, UPLOAD_MAX_DURATION);
    let (upload_bps, error) = match upload {
        Ok(rate) => (rate, None),
        Err(error) => (0, Some(format!("Upload failed: {error}"))),
    };
    SpeedTestResult {
        started_at,
        finished_at: Utc::now(),
        download_bytes_per_second: download_bps,
        upload_bytes_per_second: upload_bps,
        ping_ms,
        jitter_ms,
        server,
        error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread;

    fn read_request(stream: &mut TcpStream) -> (String, Vec<u8>) {
        let mut head = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = stream.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            head.extend_from_slice(&buf[..n]);
            if head.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let pos = head.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let text = String::from_utf8_lossy(&head[..pos + 4]).to_string();
        let mut body = head[pos + 4..].to_vec();
        let content_length = text
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        while body.len() < content_length {
            let n = stream.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            body.extend_from_slice(&buf[..n]);
        }
        (text, body)
    }

    fn serve(responses: usize, status: u16, download_bytes: usize) -> (String, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let done = Arc::new(AtomicBool::new(false));
        let stop = done.clone();
        let handle = thread::spawn(move || {
            for _ in 0..responses {
                let (mut stream, _) = listener.accept().unwrap();
                let (head, _body) = read_request(&mut stream);
                if head.starts_with("GET ") && status == 200 {
                    let body = vec![7u8; download_bytes];
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    stream.write_all(reply.as_bytes()).unwrap();
                    stream.write_all(&body).unwrap();
                } else {
                    let reason = if status == 200 { "OK" } else { "Server Error" };
                    let reply = format!("HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    stream.write_all(reply.as_bytes()).unwrap();
                }
                let _ = stream.flush();
            }
            stop.store(true, Ordering::SeqCst);
        });
        (format!("http://{address}"), handle)
    }

    #[test]
    fn download_and_upload_measure_throughput_against_a_local_server() {
        let (base, handle) = serve(2, 200, 131_072);
        let client = SimpleHttpClient::new();
        let down = measure_download(&client, &base, 131_072, Duration::from_secs(5)).unwrap();
        assert!(down > 0, "download rate was {down}");
        let payload = vec![1u8; 65_536];
        let up = measure_upload(&client, &base, &payload, Duration::from_secs(5)).unwrap();
        assert!(up > 0, "upload rate was {up}");
        handle.join().unwrap();
    }

    #[test]
    fn server_errors_become_clear_errors() {
        let (base, handle) = serve(1, 500, 0);
        let client = SimpleHttpClient::new();
        let err = measure_download(&client, &base, 1024, Duration::from_secs(5)).unwrap_err();
        assert!(err.contains("HTTP 500"), "{err}");
        handle.join().unwrap();

        let (base, handle) = serve(1, 500, 0);
        let err = measure_upload(&client, &base, b"data", Duration::from_secs(5)).unwrap_err();
        assert!(err.contains("HTTP 500"), "{err}");
        handle.join().unwrap();
    }

    #[test]
    fn upload_payload_is_incompressible_sized_and_not_constant() {
        let payload = upload_payload();
        assert_eq!(payload.len(), SPEED_TEST_UPLOAD_BYTES);
        assert!(payload.windows(8).any(|w| w.iter().any(|b| *b != payload[0])));
    }
}
