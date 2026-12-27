use super::authenticode_signer::verify_windows_authenticode_publisher;
use chrono::{DateTime, Duration, Utc};
use parking_lot::Mutex;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

const MAX_CACHE_ENTRIES: usize = 2048;
const EVICT_BATCH_SIZE: usize = 512;
const MAX_CONCURRENT_VERIFICATIONS: usize = 32;
const CACHE_TTL_MINUTES: i64 = 5;

/// Called when verification discovers a signed publisher for an uncached path or detects a
/// publisher change on an existing cached path, so callers can re-reconcile publisher rules.
pub type PublisherVerifiedHandler = Arc<dyn Fn(&str, Option<&str>) + Send + Sync>;

#[derive(Clone)]
struct CacheEntry {
    publisher: Option<String>,
    length: i64,
    last_write_ticks: i64,
    checked_at: DateTime<Utc>,
    generation: u64,
}

struct CacheInner {
    verify_file: Arc<dyn Fn(&str) -> Option<String> + Send + Sync>,
    utc_now: Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>,
    /// Keyed by the local path lower-cased, matching the original case-insensitive dictionary.
    cache: Mutex<HashMap<String, CacheEntry>>,
    in_flight: Mutex<HashSet<String>>,
    generation: AtomicU64,
    publisher_verified: Mutex<Vec<PublisherVerifiedHandler>>,
}

struct InFlightGuard {
    inner: Arc<CacheInner>,
    key: String,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.inner.in_flight.lock().remove(&self.key);
    }
}

/// Caches verified Windows Authenticode publisher names (via `WinVerifyTrust` + signer
/// certificate subject SimpleName). [`Self::get_cached_publisher`] is a pure in-memory lookup
/// with zero disk I/O on the packet loop and warms misses asynchronously in the background;
/// [`Self::get_verified_publisher`] validates file size and modification timestamp synchronously
/// for out-of-band callers.
#[derive(Clone)]
pub struct AuthenticodeSignerCache {
    inner: Arc<CacheInner>,
}

impl Default for AuthenticodeSignerCache {
    fn default() -> Self {
        Self::new()
    }
}

impl AuthenticodeSignerCache {
    pub fn new() -> Self {
        Self::with_verifier_and_clock(verify_windows_authenticode_publisher, Utc::now)
    }

    /// Builds a cache with an injected signer lookup (tests and non-Windows hosts), using the
    /// system clock.
    pub fn with_verifier<F>(verify_file: F) -> Self
    where
        F: Fn(&str) -> Option<String> + Send + Sync + 'static,
    {
        Self::with_verifier_and_clock(verify_file, Utc::now)
    }

    /// Builds a cache with an injected signer lookup and clock.
    pub fn with_verifier_and_clock<F, C>(verify_file: F, utc_now: C) -> Self
    where
        F: Fn(&str) -> Option<String> + Send + Sync + 'static,
        C: Fn() -> DateTime<Utc> + Send + Sync + 'static,
    {
        Self {
            inner: Arc::new(CacheInner {
                verify_file: Arc::new(verify_file),
                utc_now: Arc::new(utc_now),
                cache: Mutex::new(HashMap::new()),
                in_flight: Mutex::new(HashSet::new()),
                generation: AtomicU64::new(0),
                publisher_verified: Mutex::new(Vec::new()),
            }),
        }
    }

    pub fn subscribe_publisher_verified(&self, handler: PublisherVerifiedHandler) {
        self.inner.publisher_verified.lock().push(handler);
    }

    /// Non-blocking, zero-disk-I/O cache lookup for the hot packet loop. On cache miss or TTL
    /// expiry, schedules a deduplicated background verification and returns the cached publisher
    /// (or `None` until verified, failing closed for publisher-constrained rules).
    pub fn get_cached_publisher(&self, process_path: Option<&str>) -> Option<String> {
        let Some(path) = normalize_local_path(process_path) else {
            return None;
        };
        let key = path.to_ascii_lowercase();
        let now = (self.inner.utc_now)();
        let cached = self.inner.cache.lock().get(&key).cloned();
        match cached {
            Some(entry) => {
                if now - entry.checked_at >= Duration::minutes(CACHE_TTL_MINUTES) {
                    self.schedule_background_verify(&path, &key);
                }
                entry.publisher
            }
            None => {
                self.schedule_background_verify(&path, &key);
                None
            }
        }
    }

    /// Whether the file's signature is still to be checked: [`Self::get_cached_publisher`] has
    /// no publisher for it because nobody has looked, not because it has none.
    pub fn is_unchecked(&self, process_path: Option<&str>) -> bool {
        let Some(path) = normalize_local_path(process_path) else {
            return false;
        };
        !self
            .inner
            .cache
            .lock()
            .contains_key(&path.to_ascii_lowercase())
    }

    /// Synchronously verifies (with file size and last-write-time cache invalidation) and returns
    /// the verified Authenticode publisher name, or `None` if unsigned, untrusted, unreadable,
    /// or on a non-local/network path. Intended for background workers and tests, not packet
    /// threads.
    pub fn get_verified_publisher(&self, process_path: Option<&str>) -> Option<String> {
        let Some(path) = normalize_local_path(process_path) else {
            return None;
        };
        let key = path.to_ascii_lowercase();
        let now = (self.inner.utc_now)();
        let generation = self.inner.generation.fetch_add(1, Ordering::SeqCst) + 1;

        let Some((safe_path, length, last_write_ticks)) = validate_local_file(&path) else {
            // Cache negative validation result so stale positive publishers expire and rejected
            // paths don't churn background tasks; a later valid file has length >= 0 and bypasses
            // this entry.
            self.store(
                &key,
                &path,
                CacheEntry {
                    publisher: None,
                    length: -1,
                    last_write_ticks: -1,
                    checked_at: now,
                    generation,
                },
            );
            return None;
        };

        if let Some(cached) = self.inner.cache.lock().get(&key).cloned() {
            if cached.length == length
                && cached.last_write_ticks == last_write_ticks
                && now - cached.checked_at < Duration::minutes(CACHE_TTL_MINUTES)
            {
                return cached.publisher;
            }
        }

        let verify_file = self.inner.verify_file.clone();
        let publisher = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| verify_file(&safe_path)))
            .unwrap_or(None);
        self.store(
            &key,
            &path,
            CacheEntry {
                publisher: publisher.clone(),
                length,
                last_write_ticks,
                checked_at: now,
                generation,
            },
        );
        publisher
    }

    fn schedule_background_verify(&self, path: &str, key: &str) {
        let mut in_flight = self.inner.in_flight.lock();
        if in_flight.len() >= MAX_CONCURRENT_VERIFICATIONS || !in_flight.insert(key.to_string()) {
            return;
        }
        drop(in_flight);

        let cache = self.clone();
        let path = path.to_string();
        let guard = InFlightGuard {
            inner: self.inner.clone(),
            key: key.to_string(),
        };
        let spawned = std::thread::Builder::new()
            .name("onl-signer".to_string())
            .spawn(move || {
                let _guard = guard;
                let _ = cache.get_verified_publisher(Some(&path));
            });
        // On spawn failure the closure (and its guard) is dropped here, clearing the in-flight mark.
        let _ = spawned;
    }

    fn store(&self, key: &str, path: &str, entry: CacheEntry) {
        let changed = {
            let mut cache = self.inner.cache.lock();
            if cache.len() >= MAX_CACHE_ENTRIES {
                let mut oldest: Vec<(DateTime<Utc>, String)> = cache
                    .iter()
                    .map(|(key, value)| (value.checked_at, key.clone()))
                    .collect();
                oldest.sort_by_key(|(checked_at, _)| *checked_at);
                for (_, key) in oldest.into_iter().take(EVICT_BATCH_SIZE) {
                    cache.remove(&key);
                }
            }
            let previous = cache.get(key).cloned();
            let changed = match &previous {
                None => entry.publisher.is_some(),
                Some(previous) => !publishers_equal(previous.publisher.as_deref(), entry.publisher.as_deref()),
            };
            match previous {
                Some(previous) if entry.generation < previous.generation => false,
                _ => {
                    cache.insert(key.to_string(), entry.clone());
                    changed
                }
            }
        };
        if changed {
            let handlers = self.inner.publisher_verified.lock().clone();
            for handler in handlers {
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handler(path, entry.publisher.as_deref())
                }));
            }
        }
    }

    /// Closure adapter for the engine's cached publisher resolver.
    pub fn cached_resolver(&self) -> Arc<dyn Fn(&str) -> Option<String> + Send + Sync> {
        let cache = self.clone();
        Arc::new(move |path: &str| cache.get_cached_publisher(Some(path)))
    }

    /// Closure adapter reporting whether a path's signature has not been checked yet.
    pub fn unchecked_checker(&self) -> Arc<dyn Fn(&str) -> bool + Send + Sync> {
        let cache = self.clone();
        Arc::new(move |path: &str| cache.is_unchecked(Some(path)))
    }
}

fn publishers_equal(a: Option<&str>, b: Option<&str>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        (None, None) => true,
        _ => false,
    }
}

fn has_local_drive_prefix(path: &str) -> bool {
    let bytes = path.as_bytes();
    if path.trim().is_empty() || path.contains('\0') {
        return false;
    }
    if bytes.first().is_some_and(|b| *b == b'\\' || *b == b'/') {
        return false;
    }
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

fn normalize_local_path(process_path: Option<&str>) -> Option<String> {
    let trimmed = process_path?.trim();
    has_local_drive_prefix(trimmed).then(|| trimmed.to_string())
}

fn validate_local_file(path: &str) -> Option<(String, i64, i64)> {
    if !has_local_drive_prefix(path) || path.ends_with('\\') || path.ends_with('/') {
        return None;
    }
    let root = format!("{}\\", &path[..2]);
    #[cfg(windows)]
    if !is_local_drive(&root) {
        return None;
    }

    let parts: Vec<&str> = path[3..]
        .split(['\\', '/'])
        .filter(|part| !part.is_empty())
        .collect();
    if parts.is_empty() {
        return None;
    }

    let mut current = root;
    for (index, part) in parts.iter().enumerate() {
        if part.contains(':') || *part == "." || *part == ".." {
            return None;
        }
        current.push_str(part);
        let metadata = std::fs::symlink_metadata(&current).ok()?;
        // Reparse points could redirect into a network or device path; fail closed instead of
        // following them.
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if metadata.file_attributes() & 0x400 != 0 {
                return None;
            }
        }
        let is_last = index + 1 == parts.len();
        if is_last {
            if metadata.is_dir() {
                return None;
            }
            let length = metadata.len() as i64;
            let last_write_ticks = metadata
                .modified()
                .ok()
                .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|duration| duration.as_nanos() as i64)
                .unwrap_or(0);
            return Some((current, length, last_write_ticks));
        }
        if !metadata.is_dir() {
            return None;
        }
        current.push('\\');
    }
    None
}

#[cfg(windows)]
fn is_local_drive(root: &str) -> bool {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetDriveTypeW(root_path_name: *const u16) -> u32;
    }
    const DRIVE_UNKNOWN: u32 = 0;
    const DRIVE_NO_ROOT_DIR: u32 = 1;
    const DRIVE_NETWORK: u32 = 4;
    let wide: Vec<u16> = root.encode_utf16().chain(std::iter::once(0)).collect();
    let drive_type = unsafe { GetDriveTypeW(wide.as_ptr()) };
    !matches!(drive_type, DRIVE_UNKNOWN | DRIVE_NO_ROOT_DIR | DRIVE_NETWORK)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{mpsc, Condvar};
    use std::time::{Duration as StdDuration, Instant};

    fn temp_file(tag: &str, body: &str) -> String {
        let path = std::env::temp_dir().join(format!("onl-sig-{tag}-{}.bin", uuid::Uuid::new_v4()));
        std::fs::write(&path, body).unwrap();
        path.to_string_lossy().to_string()
    }

    fn poll_publisher(cache: &AuthenticodeSignerCache, path: &str) -> Option<String> {
        let deadline = Instant::now() + StdDuration::from_secs(5);
        loop {
            if let Some(publisher) = cache.get_cached_publisher(Some(path)) {
                return Some(publisher);
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(StdDuration::from_millis(20));
        }
    }

    #[test]
    fn get_cached_publisher_warms_asynchronously_without_blocking() {
        let file = temp_file("async", "signed-body");
        let release = Arc::new((std::sync::Mutex::new(false), Condvar::new()));
        let release_for_verifier = release.clone();
        let (entered_tx, entered_rx) = mpsc::channel();
        let cache = AuthenticodeSignerCache::with_verifier(move |_| {
            let _ = entered_tx.send(());
            let (lock, cv) = &*release_for_verifier;
            let mut released = lock.lock().unwrap();
            while !*released {
                released = cv.wait(released).unwrap();
            }
            Some("Discord Inc.".to_string())
        });

        // Cache miss returns None immediately and schedules background verification.
        assert_eq!(cache.get_cached_publisher(Some(&file)), None);
        entered_rx.recv_timeout(StdDuration::from_secs(5)).expect("background verify started");
        assert_eq!(cache.get_cached_publisher(Some(&file)), None, "still blocked");

        let (lock, cv) = &*release;
        *lock.lock().unwrap() = true;
        cv.notify_all();
        assert_eq!(poll_publisher(&cache, &file).as_deref(), Some("Discord Inc."));

        // Drive-relative paths like C:app.exe are rejected without invoking the verifier.
        assert_eq!(cache.get_verified_publisher(Some("C:app.exe")), None);

        // Deleting the file clears the cached positive publisher on re-verification.
        std::fs::remove_file(&file).unwrap();
        assert_eq!(cache.get_verified_publisher(Some(&file)), None);
        assert_eq!(cache.get_cached_publisher(Some(&file)), None);
    }

    #[test]
    fn caches_by_file_identity_and_invalidates_on_modification() {
        let file = temp_file("identity", "v1");
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_for_verifier = calls.clone();
        let current_signer = Arc::new(Mutex::new(Some("Discord Inc.".to_string())));
        let signer_for_verifier = current_signer.clone();
        let cache = AuthenticodeSignerCache::with_verifier(move |_| {
            calls_for_verifier.fetch_add(1, Ordering::SeqCst);
            signer_for_verifier.lock().clone()
        });

        assert_eq!(cache.get_verified_publisher(Some(&file)).as_deref(), Some("Discord Inc."));
        assert_eq!(cache.get_verified_publisher(Some(&file)).as_deref(), Some("Discord Inc."));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Modifying file size/mtime invalidates cache immediately (prevents binary swap bypass).
        *current_signer.lock() = None;
        std::fs::write(&file, "v2-tampered-unsigned").unwrap();
        assert_eq!(cache.get_verified_publisher(Some(&file)), None);
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // UNC and non-existent paths return None without invoking the verifier.
        assert_eq!(cache.get_verified_publisher(Some(r"\\server\share\app.exe")), None);
        let missing = std::env::temp_dir().join(format!("onl-sig-missing-{}.exe", uuid::Uuid::new_v4()));
        assert_eq!(cache.get_verified_publisher(Some(missing.to_string_lossy().as_ref())), None);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        let _ = std::fs::remove_file(&file);
    }

    #[test]
    fn tells_an_unchecked_file_from_an_unsigned_one() {
        let file = temp_file("unsigned", "unsigned");
        let cache = AuthenticodeSignerCache::with_verifier(|_| None);
        assert!(cache.is_unchecked(Some(&file)));
        assert_eq!(cache.get_verified_publisher(Some(&file)), None);
        assert!(!cache.is_unchecked(Some(&file)));
        // These are never checked, so nothing would ever come of waiting.
        assert!(!cache.is_unchecked(Some(r"\\server\share\app.exe")));
        assert!(!cache.is_unchecked(None));
        let _ = std::fs::remove_file(&file);
    }

    #[test]
    fn raises_publisher_verified_on_background_warm_and_handles_verifier_panics() {
        let file = temp_file("bg", "signed-payload");
        let (verified_tx, verified_rx) = mpsc::channel();
        let cache = AuthenticodeSignerCache::with_verifier(|_| Some("Contoso Ltd.".to_string()));
        cache.subscribe_publisher_verified(Arc::new(move |path, publisher| {
            let _ = verified_tx.send((path.to_string(), publisher.map(str::to_string)));
        }));

        // Cold lookup fails closed and warms asynchronously.
        assert_eq!(cache.get_cached_publisher(Some(&file)), None);
        let (verified_path, verified_publisher) =
            verified_rx.recv_timeout(StdDuration::from_secs(5)).expect("publisher event");
        assert_eq!(verified_path, file);
        assert_eq!(verified_publisher.as_deref(), Some("Contoso Ltd."));
        assert_eq!(poll_publisher(&cache, &file).as_deref(), Some("Contoso Ltd."));

        // Verifier panics fail closed cleanly without crashing.
        let panicking = AuthenticodeSignerCache::with_verifier(|_| panic!("boom"));
        assert_eq!(panicking.get_verified_publisher(Some(&file)), None);
        let _ = std::fs::remove_file(&file);
    }

    #[test]
    fn older_concurrent_verification_does_not_overwrite_newer_negative_entry() {
        let file = temp_file("race", "binary-v1");
        let release = Arc::new((std::sync::Mutex::new(false), Condvar::new()));
        let release_for_verifier = release.clone();
        let (entered_tx, entered_rx) = mpsc::channel();
        let cache = AuthenticodeSignerCache::with_verifier(move |_| {
            let _ = entered_tx.send(());
            let (lock, cv) = &*release_for_verifier;
            let mut released = lock.lock().unwrap();
            while !*released {
                released = cv.wait(released).unwrap();
            }
            Some("Stale Publisher".to_string())
        });

        let worker_cache = cache.clone();
        let worker_path = file.clone();
        let worker = std::thread::spawn(move || worker_cache.get_verified_publisher(Some(&worker_path)));
        entered_rx.recv_timeout(StdDuration::from_secs(5)).expect("slow verification entered");

        // Delete the file while the older verification is still in-flight, and record a newer check.
        std::fs::remove_file(&file).unwrap();
        assert_eq!(cache.get_verified_publisher(Some(&file)), None);

        let (lock, cv) = &*release;
        *lock.lock().unwrap() = true;
        cv.notify_all();
        let _ = worker.join().unwrap();

        // The newer negative entry wins over the older in-flight positive result.
        assert_eq!(cache.get_cached_publisher(Some(&file)), None);
    }

    #[test]
    fn ttl_expiry_returns_cached_value_and_schedules_refresh() {
        let file = temp_file("ttl", "body");
        let now = Arc::new(Mutex::new(DateTime::<Utc>::from_timestamp(1_700_000_000, 0).unwrap()));
        let now_for_clock = now.clone();
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_for_verifier = calls.clone();
        let cache = AuthenticodeSignerCache::with_verifier_and_clock(
            move |_| {
                calls_for_verifier.fetch_add(1, Ordering::SeqCst);
                Some("Contoso Ltd.".to_string())
            },
            move || *now_for_clock.lock(),
        );

        assert_eq!(cache.get_cached_publisher(Some(&file)), None);
        assert_eq!(poll_publisher(&cache, &file).as_deref(), Some("Contoso Ltd."));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        *now.lock() += Duration::minutes(6);
        assert_eq!(cache.get_cached_publisher(Some(&file)).as_deref(), Some("Contoso Ltd."));
        let deadline = Instant::now() + StdDuration::from_secs(5);
        while calls.load(Ordering::SeqCst) < 2 && Instant::now() < deadline {
            std::thread::sleep(StdDuration::from_millis(20));
        }
        assert!(calls.load(Ordering::SeqCst) >= 2, "TTL expiry schedules a refresh");
        let _ = std::fs::remove_file(&file);
    }
}
