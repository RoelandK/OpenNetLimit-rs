use super::VirusTotalOptions;
use crate::http_client::{HttpError, HttpRequest, HttpTransport, SimpleHttpClient};
use crate::logging;
use chrono::{DateTime, Utc};
use onl_core::models::{ProcessVerificationInfo, ProcessVerificationStatus};
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::ffi::OsStr;
use std::io::Read;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration as StdDuration;

const MAX_FILE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_CACHE_ENTRIES: usize = 4096;
const MAX_LINK_HOPS: usize = 8;
const REQUEST_TIMEOUT: StdDuration = StdDuration::from_secs(15);
pub const DEFAULT_VIRUSTOTAL_BASE_URL: &str = "https://www.virustotal.com/api/v3/";

const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
const INVALID_FILE_ATTRIBUTES: u32 = 0xFFFF_FFFF;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_PATH_NOT_FOUND: u32 = 3;
const DRIVE_REMOTE: u32 = 4;

#[allow(non_snake_case)]
#[link(name = "kernel32")]
extern "system" {
    fn GetFileAttributesW(lpFileName: *const u16) -> u32;
    fn GetDriveTypeW(lpRootPathName: *const u16) -> u32;
    fn GetLastError() -> u32;
}

/// Injectable executable verifier, mirroring `IProcessVerifier`.
pub trait IProcessVerifier: Send + Sync {
    fn verify_file(&self, process_path: &str) -> ProcessVerificationInfo;
    fn get_cached_results(&self) -> Vec<ProcessVerificationInfo>;
}

type ClockFn = Box<dyn Fn() -> DateTime<Utc> + Send + Sync>;

/// VirusTotal hash-only verifier with an in-memory TTL cache keyed by SHA-256.
pub struct VirusTotalVerifier {
    options: VirusTotalOptions,
    transport: Arc<dyn HttpTransport>,
    cache: Mutex<HashMap<String, ProcessVerificationInfo>>,
    now: ClockFn,
    base_url: String,
}

impl VirusTotalVerifier {
    pub fn new(options: VirusTotalOptions) -> Self {
        if let Some(warning) = options.environment_key_warning() {
            logging::warn(format!("{warning}"));
        }
        Self::with_transport(options, Arc::new(SimpleHttpClient::new()))
    }

    pub fn with_transport(options: VirusTotalOptions, transport: Arc<dyn HttpTransport>) -> Self {
        Self::with_clock(options, transport, Box::new(Utc::now))
    }

    pub fn with_clock(
        options: VirusTotalOptions,
        transport: Arc<dyn HttpTransport>,
        now: ClockFn,
    ) -> Self {
        Self {
            options,
            transport,
            cache: Mutex::new(HashMap::new()),
            now,
            base_url: DEFAULT_VIRUSTOTAL_BASE_URL.to_string(),
        }
    }

    /// Overrides the API base URL (useful for a local mock server in tests).
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into();
        self
    }

    pub fn options(&self) -> &VirusTotalOptions {
        &self.options
    }

    /// SHA-256 of a file, lowercase hex, streamed in 64 KiB chunks.
    pub fn compute_sha256(file_path: impl AsRef<Path>) -> std::io::Result<String> {
        let mut file = std::fs::File::open(file_path)?;
        let mut hasher = Sha256::new();
        let mut buffer = [0u8; 64 * 1024];
        loop {
            let read = file.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
        }
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(digest.len() * 2);
        for byte in digest {
            hex.push_str(&format!("{byte:02x}"));
        }
        Ok(hex)
    }

    /// Validates that `raw_path` is a regular local drive path without UNC/device prefixes and
    /// without reparse points that lead to a share or device. Returns the normalized full path.
    pub fn try_validate_local_path(raw_path: &str) -> Result<PathBuf, String> {
        let trimmed = raw_path.trim();
        if trimmed.len() < 3 || trimmed.contains('\0') {
            return Err("process path must be a full local drive path".to_string());
        }
        if trimmed.starts_with(r"\\") || trimmed.starts_with("//") || trimmed.starts_with(r"\??\") {
            return Err("network (UNC) and device paths are not allowed".to_string());
        }
        let bytes = trimmed.as_bytes();
        if !bytes[0].is_ascii_alphabetic()
            || bytes[1] != b':'
            || (bytes[2] != b'\\' && bytes[2] != b'/')
        {
            return Err("process path must be a full local drive path".to_string());
        }
        let full = std::path::absolute(trimmed).map_err(|_| "invalid process path".to_string())?;
        let full_str = full.to_string_lossy().into_owned();
        let full_bytes = full_str.as_bytes();
        if full_str.starts_with(r"\\")
            || full_bytes.len() < 3
            || !full_bytes[0].is_ascii_alphabetic()
            || full_bytes[1] != b':'
        {
            return Err("network (UNC) and device paths are not allowed".to_string());
        }
        stays_local(&full_str, 0)?;
        Ok(PathBuf::from(full_str))
    }

    fn cache_result(&self, sha256: &str, info: &ProcessVerificationInfo, now: DateTime<Utc>) {
        let mut cache = self.cache.lock();
        if cache.len() >= MAX_CACHE_ENTRIES {
            let ttl = chrono::Duration::from_std(self.options.cache_duration)
                .unwrap_or_else(|_| chrono::Duration::zero());
            cache.retain(|_, entry| now.signed_duration_since(entry.checked_at) < ttl);
            if cache.len() >= MAX_CACHE_ENTRIES {
                let mut entries: Vec<(String, DateTime<Utc>)> = cache
                    .iter()
                    .map(|(key, entry)| (key.clone(), entry.checked_at))
                    .collect();
                entries.sort_by_key(|(_, checked)| *checked);
                let remove_count = cache.len() - MAX_CACHE_ENTRIES + 1;
                for (key, _) in entries.into_iter().take(remove_count) {
                    cache.remove(&key);
                }
            }
        }
        let mut copy = info.clone();
        copy.from_cache = false;
        cache.insert(sha256.to_string(), copy);
    }

    fn error(
        process_path: &str,
        status: ProcessVerificationStatus,
        message: &str,
        sha256: Option<&str>,
        now: DateTime<Utc>,
    ) -> ProcessVerificationInfo {
        ProcessVerificationInfo {
            source: "VirusTotal".to_string(),
            process_path: Some(process_path.to_string()),
            sha256: sha256.map(str::to_string),
            status,
            error: Some(message.to_string()),
            permalink: sha256.map(build_permalink),
            checked_at: now,
            ..Default::default()
        }
    }

    fn parse_report(
        process_path: &str,
        sha256: &str,
        json: &str,
        now: DateTime<Utc>,
    ) -> Result<ProcessVerificationInfo, String> {
        let value: serde_json::Value =
            serde_json::from_str(json).map_err(|e| format!("invalid JSON: {e}"))?;
        let stats = value
            .get("data")
            .and_then(|d| d.get("attributes"))
            .and_then(|a| a.get("last_analysis_stats"))
            .ok_or_else(|| "VirusTotal response is missing last_analysis_stats".to_string())?;
        let get_int = |name: &str| -> i32 {
            stats
                .get(name)
                .and_then(|v| v.as_i64())
                .map(|v| v as i32)
                .unwrap_or(0)
        };
        let harmless = get_int("harmless");
        let malicious = get_int("malicious");
        let suspicious = get_int("suspicious");
        let undetected = get_int("undetected");
        let timeout = get_int("timeout");
        let status = if malicious > 0 {
            ProcessVerificationStatus::Malicious
        } else if suspicious > 0 {
            ProcessVerificationStatus::Suspicious
        } else if harmless > 0 || undetected > 0 {
            ProcessVerificationStatus::Clean
        } else {
            ProcessVerificationStatus::Unknown
        };
        Ok(ProcessVerificationInfo {
            source: "VirusTotal".to_string(),
            process_path: Some(process_path.to_string()),
            sha256: Some(sha256.to_string()),
            status,
            harmless,
            malicious,
            suspicious,
            undetected,
            timeout,
            summary: Some(format!(
                "{malicious} malicious, {suspicious} suspicious, {harmless} harmless"
            )),
            permalink: Some(build_permalink(sha256)),
            error: None,
            checked_at: now,
            from_cache: false,
        })
    }
}

impl IProcessVerifier for VirusTotalVerifier {
    fn verify_file(&self, process_path: &str) -> ProcessVerificationInfo {
        let now = (self.now)();
        // Read once: `onl virustotal-key clear` can take it away while the file is hashed.
        let api_key = self.options.current_api_key();
        if !self.options.enabled {
            return ProcessVerificationInfo {
                source: "VirusTotal".to_string(),
                process_path: Some(process_path.to_string()),
                status: ProcessVerificationStatus::NotConfigured,
                error: Some(
                    "VirusTotal lookups are turned off (OPENNETLIMIT_VIRUSTOTAL_DISABLED)"
                        .to_string(),
                ),
                checked_at: now,
                ..Default::default()
            };
        }
        if api_key.as_deref().map(str::trim).unwrap_or("").is_empty() {
            return ProcessVerificationInfo {
                source: "VirusTotal".to_string(),
                process_path: Some(process_path.to_string()),
                status: ProcessVerificationStatus::NotConfigured,
                error: Some(
                    "no VirusTotal key is set. Save one with `onl virustotal-key set` in an Administrator terminal (OPENNETLIMIT_VIRUSTOTAL_API_KEY is not set)"
                        .to_string(),
                ),
                checked_at: now,
                ..Default::default()
            };
        }
        if process_path.trim().is_empty() {
            return Self::error(
                process_path,
                ProcessVerificationStatus::FileNotFound,
                "process path is required",
                None,
                now,
            );
        }
        let full_path = match Self::try_validate_local_path(process_path) {
            Ok(path) => path,
            Err(message) => {
                return Self::error(
                    process_path,
                    ProcessVerificationStatus::AccessDenied,
                    &message,
                    None,
                    now,
                )
            }
        };
        if !full_path.exists() {
            return Self::error(
                process_path,
                ProcessVerificationStatus::FileNotFound,
                "file not found",
                None,
                now,
            );
        }
        match std::fs::metadata(&full_path) {
            Ok(meta) => {
                if meta.is_dir() {
                    return Self::error(
                        process_path,
                        ProcessVerificationStatus::AccessDenied,
                        "only regular local files can be verified",
                        None,
                        now,
                    );
                }
                if meta.len() > MAX_FILE_BYTES {
                    return Self::error(
                        process_path,
                        ProcessVerificationStatus::Error,
                        &format!(
                            "file exceeds the {} MB verification limit",
                            MAX_FILE_BYTES / (1024 * 1024)
                        ),
                        None,
                        now,
                    );
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                return Self::error(
                    process_path,
                    ProcessVerificationStatus::AccessDenied,
                    &e.to_string(),
                    None,
                    now,
                )
            }
            Err(e) => {
                return Self::error(
                    process_path,
                    ProcessVerificationStatus::Error,
                    &e.to_string(),
                    None,
                    now,
                )
            }
        }

        let sha256 = match Self::compute_sha256(&full_path) {
            Ok(hash) => hash,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                return Self::error(
                    process_path,
                    ProcessVerificationStatus::AccessDenied,
                    &e.to_string(),
                    None,
                    now,
                )
            }
            Err(e) => {
                return Self::error(
                    process_path,
                    ProcessVerificationStatus::Error,
                    &e.to_string(),
                    None,
                    now,
                )
            }
        };

        let ttl = chrono::Duration::from_std(self.options.cache_duration)
            .unwrap_or_else(|_| chrono::Duration::zero());
        if let Some(cached) = self.cache.lock().get(&sha256).cloned() {
            if now.signed_duration_since(cached.checked_at) < ttl {
                let mut copy = cached;
                copy.from_cache = true;
                copy.process_path = Some(process_path.to_string());
                return copy;
            }
        }

        let url = format!("{}files/{sha256}", self.base_url);
        let api_key = api_key.unwrap_or_default();
        let request = HttpRequest::new("GET", url, REQUEST_TIMEOUT).header("x-apikey", api_key);
        match self.transport.send(&request) {
            Ok(response) if response.status == 404 => {
                let parsed_at = (self.now)();
                let unknown = ProcessVerificationInfo {
                    source: "VirusTotal".to_string(),
                    process_path: Some(process_path.to_string()),
                    sha256: Some(sha256.clone()),
                    status: ProcessVerificationStatus::Unknown,
                    summary: Some("No VirusTotal report for this hash".to_string()),
                    permalink: Some(build_permalink(&sha256)),
                    checked_at: parsed_at,
                    from_cache: false,
                    ..Default::default()
                };
                self.cache_result(&sha256, &unknown, parsed_at);
                unknown
            }
            Ok(response) if response.status == 429 => Self::error(
                process_path,
                ProcessVerificationStatus::Error,
                "VirusTotal rate limit exceeded",
                Some(&sha256),
                (self.now)(),
            ),
            Ok(response) if !(200..300).contains(&response.status) => Self::error(
                process_path,
                ProcessVerificationStatus::Error,
                &format!("VirusTotal returned {}", response.status),
                Some(&sha256),
                (self.now)(),
            ),
            Ok(response) => {
                let parsed_at = (self.now)();
                match Self::parse_report(process_path, &sha256, &response.text_lossy(), parsed_at) {
                    Ok(parsed) => {
                        self.cache_result(&sha256, &parsed, parsed_at);
                        parsed
                    }
                    Err(message) => Self::error(
                        process_path,
                        ProcessVerificationStatus::Error,
                        &message,
                        Some(&sha256),
                        (self.now)(),
                    ),
                }
            }
            Err(HttpError::Timeout) => Self::error(
                process_path,
                ProcessVerificationStatus::Error,
                "VirusTotal didn't answer in time",
                Some(&sha256),
                (self.now)(),
            ),
            Err(e) => Self::error(
                process_path,
                ProcessVerificationStatus::Error,
                &e.to_string(),
                Some(&sha256),
                (self.now)(),
            ),
        }
    }

    fn get_cached_results(&self) -> Vec<ProcessVerificationInfo> {
        let mut results: Vec<ProcessVerificationInfo> = self.cache.lock().values().cloned().collect();
        results.sort_by(|a, b| b.checked_at.cmp(&a.checked_at));
        results
    }
}

fn build_permalink(sha256: &str) -> String {
    format!("https://www.virustotal.com/gui/file/{sha256}")
}

fn wide(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain(std::iter::once(0)).collect()
}

fn stays_local(full_path: &str, depth: usize) -> Result<(), String> {
    if depth > MAX_LINK_HOPS {
        return Err("too many links in the process path".to_string());
    }
    let bytes = full_path.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return Err("network drives are not allowed".to_string());
    }
    let root = format!("{}:\\", (bytes[0] as char).to_ascii_uppercase());
    if is_network_drive(&root) {
        return Err("network drives are not allowed".to_string());
    }
    let rest = &full_path[3..];
    let parts: Vec<&str> = rest
        .split(['\\', '/'])
        .filter(|part| !part.is_empty())
        .collect();
    let mut current = root.clone();
    for (index, part) in parts.iter().enumerate() {
        current = combine(&current, part);
        let attributes = match file_attributes(Path::new(&current)) {
            Ok(Some(attributes)) => attributes,
            Ok(None) => return Ok(()),
            Err(()) => return Err("the process path can't be checked for links".to_string()),
        };
        if attributes & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
            continue;
        }
        let target = match std::fs::read_link(Path::new(&current)) {
            Ok(target) => target,
            Err(e) => {
                // Other reparse points (cloud placeholders, deduplicated files) aren't links.
                let raw = e.raw_os_error();
                if e.kind() == std::io::ErrorKind::InvalidInput
                    || raw == Some(4390) // ERROR_NOT_A_REPARSE_POINT
                    || raw == Some(123) // ERROR_INVALID_NAME
                {
                    continue;
                }
                return Err("the process path can't be checked for links".to_string());
            }
        };
        let target_text = target.to_string_lossy().into_owned();
        let Some(local) = local_link_target(&target_text) else {
            return Err("links to network or device paths are not allowed".to_string());
        };
        if local.is_empty() {
            return Ok(());
        }
        let local_bytes = local.as_bytes();
        let has_drive = local_bytes.len() >= 2 && local_bytes[0].is_ascii_alphabetic() && local_bytes[1] == b':';
        let resolved = if has_drive {
            if local_bytes.len() < 3 || (local_bytes[2] != b'\\' && local_bytes[2] != b'/') {
                return Err("invalid link target in the process path".to_string());
            }
            PathBuf::from(&local)
        } else {
            let parent = Path::new(&current)
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from(&root));
            parent.join(&local)
        };
        let tail = parts[index + 1..].join("\\");
        let joined = if tail.is_empty() {
            resolved
        } else {
            resolved.join(tail)
        };
        let next = std::path::absolute(&joined)
            .map_err(|_| "invalid link target in the process path".to_string())?;
        let next_text = next.to_string_lossy().into_owned();
        let next_bytes = next_text.as_bytes();
        if next_text.len() < 3
            || next_text.starts_with(r"\\")
            || !next_bytes[0].is_ascii_alphabetic()
            || next_bytes[1] != b':'
        {
            return Err("links to network or device paths are not allowed".to_string());
        }
        return stays_local(&next_text, depth + 1);
    }
    Ok(())
}

fn combine(directory: &str, name: &str) -> String {
    let dir = directory.trim_end_matches(['\\', '/']);
    if directory.ends_with(['\\', '/']) {
        format!("{dir}\\{name}")
    } else {
        format!("{dir}\\{name}")
    }
}

/// Attributes for the entry itself (not its target), or `Ok(None)` when the entry doesn't
/// exist. `Err(())` for any other failure.
fn file_attributes(path: &Path) -> Result<Option<u32>, ()> {
    let wide_path = wide(path.as_os_str());
    let result = unsafe { GetFileAttributesW(wide_path.as_ptr()) };
    if result != INVALID_FILE_ATTRIBUTES {
        return Ok(Some(result));
    }
    let error = unsafe { GetLastError() };
    if error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND {
        Ok(None)
    } else {
        Err(())
    }
}

fn is_network_drive(root: &str) -> bool {
    let os: std::ffi::OsString = root.into();
    let wide_root = wide(&os);
    let drive_type = unsafe { GetDriveTypeW(wide_root.as_ptr()) };
    drive_type == DRIVE_REMOTE
}

/// A link's target as a drive or relative path (`Some("")` for a local volume GUID path), or
/// `None` when it points at a share, a device, or a path with no drive.
fn local_link_target(target: &str) -> Option<String> {
    let mut path = target;
    if let Some(stripped) = path.strip_prefix(r"\??\") {
        path = stripped;
    } else if let Some(stripped) = path.strip_prefix(r"\\?\") {
        path = stripped;
    }
    if path.len() >= 4 && path[..4].eq_ignore_ascii_case("UNC\\") {
        return None;
    }
    if path.len() >= 7 && path[..7].eq_ignore_ascii_case("Volume{") {
        return Some(String::new());
    }
    let bytes = path.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' {
        return if bytes[0].is_ascii_alphabetic() {
            Some(path.to_string())
        } else {
            None
        };
    }
    if path.starts_with('\\') || path.starts_with('/') {
        return None;
    }
    Some(path.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn rejects_unc_device_and_relative_paths() {
        for path in [
            r"\\attacker\share\evil.exe",
            "//attacker/share/evil.exe",
            r"\\.\PhysicalDrive0",
            r"\\?\C:\Windows\System32\cmd.exe",
            r"\??\C:\Windows\System32\cmd.exe",
            r"relative\path.exe",
            "C:relative.exe",
        ] {
            let err = VirusTotalVerifier::try_validate_local_path(path).unwrap_err();
            assert!(
                err.contains("network") || err.contains("full local drive path"),
                "{path}: {err}"
            );
        }
    }

    #[test]
    fn accepts_a_local_temp_file_and_hashes_it() {
        let path = std::env::temp_dir().join(format!("onl_vt_test_{}.bin", uuid::Uuid::new_v4()));
        std::fs::write(&path, b"hello").unwrap();
        let validated = VirusTotalVerifier::try_validate_local_path(&path.to_string_lossy()).unwrap();
        assert!(validated.exists());
        let hash = VirusTotalVerifier::compute_sha256(&path).unwrap();
        assert_eq!(
            hash,
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn local_link_target_rules() {
        assert_eq!(local_link_target(r"\??\C:\Windows"), Some(r"C:\Windows".to_string()));
        assert_eq!(local_link_target(r"\\?\UNC\server\share"), None);
        assert_eq!(local_link_target(r"UNC\server\share"), None);
        assert_eq!(local_link_target(r"\\server\share"), None);
        assert_eq!(local_link_target("Volume{abc}"), Some(String::new()));
        assert_eq!(local_link_target(r"\Windows"), None);
        assert_eq!(local_link_target("relative"), Some("relative".to_string()));
    }

    #[allow(dead_code)]
    fn _ip(_: IpAddr, _: Ipv4Addr) {}
}
