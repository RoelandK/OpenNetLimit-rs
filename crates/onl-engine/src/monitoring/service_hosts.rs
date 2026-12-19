//! The services in each process, read from the Service Control Manager. Readers get the last
//! read without waiting, and a new read replaces it whole.

use super::ServiceHostsSource;
use crate::sys;
use chrono::{DateTime, Duration, Utc};
use onl_core::models::BandwidthRule;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration as StdDuration;

/// How soon a svchost the last read didn't have can cause another read.
pub const MIN_READ_GAP: StdDuration = StdDuration::from_secs(1);
/// Shorter refresh interval used while a rule names a service or a svchost is limited.
pub const FAST_REFRESH_INTERVAL: StdDuration = StdDuration::from_secs(2);

pub type ReadServicesFn = Arc<dyn Fn() -> Result<HashMap<u32, Vec<String>>, String> + Send + Sync>;
pub type QueueFn = Arc<dyn Fn(Box<dyn FnOnce() + Send + 'static>) + Send + Sync>;
type ChangedHandler = Arc<dyn Fn() + Send + Sync>;

struct HostsInner {
    hosts: HashMap<u32, Vec<String>>,
    last_read: Option<DateTime<Utc>>,
    read_queued: bool,
    disposed: bool,
}

struct FastState {
    active: bool,
    stop: Option<Arc<AtomicBool>>,
}

struct Shared {
    inner: Mutex<HostsInner>,
    read: ReadServicesFn,
    utc_now: Box<dyn Fn() -> DateTime<Utc> + Send + Sync>,
    queue: QueueFn,
    changed: Mutex<Vec<ChangedHandler>>,
    fast: Mutex<FastState>,
    fast_interval: StdDuration,
    min_read_gap: Duration,
}

/// Reads and caches which services run in which process (svchost).
#[derive(Clone)]
pub struct ServiceHosts {
    shared: Arc<Shared>,
}

impl Default for ServiceHosts {
    fn default() -> Self {
        Self::new()
    }
}

impl ServiceHosts {
    pub fn new() -> Self {
        Self::with_reader(
            Arc::new(read_service_manager),
            Box::new(Utc::now),
            Arc::new(|work| {
                std::thread::spawn(work);
            }),
            FAST_REFRESH_INTERVAL,
        )
    }

    pub fn with_reader(
        read: ReadServicesFn,
        utc_now: Box<dyn Fn() -> DateTime<Utc> + Send + Sync>,
        queue: QueueFn,
        fast_interval: StdDuration,
    ) -> Self {
        Self {
            shared: Arc::new(Shared {
                inner: Mutex::new(HostsInner {
                    hosts: HashMap::new(),
                    last_read: None,
                    read_queued: false,
                    disposed: false,
                }),
                read,
                utc_now,
                queue,
                changed: Mutex::new(Vec::new()),
                fast: Mutex::new(FastState { active: false, stop: None }),
                fast_interval,
                min_read_gap: Duration::from_std(MIN_READ_GAP).unwrap_or_else(|_| Duration::seconds(1)),
            }),
        }
    }

    pub fn subscribe_changed(&self, handler: ChangedHandler) {
        self.shared.changed.lock().push(handler);
    }

    /// The process Windows runs shared services in.
    pub fn is_service_host(process_name: &str) -> bool {
        process_name.eq_ignore_ascii_case(BandwidthRule::SERVICE_HOST_NAME)
    }

    pub fn fast_refresh_active(&self) -> bool {
        self.shared.fast.lock().active
    }

    /// Reads the list again, raising Changed when a process's services changed.
    pub fn refresh(&self) -> bool {
        self.shared.refresh_shared()
    }

    pub fn request_read(&self) {
        let shared = &self.shared;
        let (since_last, queued) = {
            let mut inner = shared.inner.lock();
            if inner.disposed || inner.read_queued {
                return;
            }
            let since = match inner.last_read {
                Some(last) => (shared.utc_now)() - last,
                None => Duration::seconds(60),
            };
            if since >= Duration::zero() && since < shared.min_read_gap {
                return;
            }
            inner.read_queued = true;
            (since, false)
        };
        let _ = (since_last, queued);
        let shared_clone = shared.clone();
        (shared.queue)(Box::new(move || {
            shared_clone.inner.lock().read_queued = false;
            shared_clone.refresh_shared();
        }));
    }
}

impl Shared {
    fn refresh_shared(&self) -> bool {
        let changed;
        {
            let mut inner = self.inner.lock();
            if inner.disposed {
                return false;
            }
            inner.last_read = Some((self.utc_now)());
            let read = match (self.read)() {
                Ok(read) => read,
                Err(message) => {
                    eprintln!("Reading the running services failed: {message}");
                    return false;
                }
            };
            let next: HashMap<u32, Vec<String>> = read
                .into_iter()
                .map(|(pid, mut services)| {
                    services.sort_by(|a, b| a.to_lowercase().cmp(&b.to_lowercase()));
                    (pid, services)
                })
                .collect();
            changed = !same_hosts(&inner.hosts, &next);
            inner.hosts = next;
        }
        if changed {
            let handlers = self.changed.lock().clone();
            for handler in handlers {
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handler()));
            }
        }
        changed
    }
}

fn same_hosts(before: &HashMap<u32, Vec<String>>, after: &HashMap<u32, Vec<String>>) -> bool {
    if before.len() != after.len() {
        return false;
    }
    after.iter().all(|(pid, services)| {
        before.get(pid).is_some_and(|old| {
            old.len() == services.len()
                && old.iter().zip(services).all(|(a, b)| a.eq_ignore_ascii_case(b))
        })
    })
}

impl ServiceHostsSource for ServiceHosts {
    fn services_in(&self, process_id: u32) -> Option<Vec<String>> {
        self.shared.inner.lock().hosts.get(&process_id).cloned()
    }

    fn resolve(&self, process_id: u32, process_name: &str) -> Option<Vec<String>> {
        if let Some(known) = self.services_in(process_id) {
            return Some(known);
        }
        if Self::is_service_host(process_name) {
            self.request_read();
        }
        None
    }

    fn refresh(&self) {
        let _ = ServiceHosts::refresh(self);
    }

    fn set_fast_refresh(&self, active: bool) {
        let shared = &self.shared;
        {
            let mut fast = shared.fast.lock();
            if fast.active == active {
                return;
            }
            fast.active = active;
            if let Some(stop) = fast.stop.take() {
                stop.store(true, Ordering::SeqCst);
            }
            if !active {
                return;
            }
            let stop = Arc::new(AtomicBool::new(false));
            fast.stop = Some(stop.clone());
            let weak = Arc::downgrade(shared);
            let interval = shared.fast_interval;
            std::thread::Builder::new()
                .name("OpenNetLimit.ServiceHosts".to_string())
                .spawn(move || {
                    let step = StdDuration::from_millis(100);
                    loop {
                        let mut waited = StdDuration::ZERO;
                        while waited < interval {
                            if stop.load(Ordering::SeqCst) {
                                return;
                            }
                            std::thread::sleep(step);
                            waited += step;
                        }
                        if stop.load(Ordering::SeqCst) {
                            return;
                        }
                        let Some(shared) = weak.upgrade() else { return };
                        shared.refresh_shared();
                    }
                })
                .ok();
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ServiceStatusProcess {
    service_type: u32,
    current_state: u32,
    controls_accepted: u32,
    win32_exit_code: u32,
    service_specific_exit_code: u32,
    checkpoint: u32,
    wait_hint: u32,
    process_id: u32,
    service_flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct EnumServiceStatusProcess {
    service_name: *const u16,
    display_name: *const u16,
    status: ServiceStatusProcess,
}

/// Every running Win32 service with a process, grouped by that process.
pub fn read_service_manager() -> Result<HashMap<u32, Vec<String>>, String> {
    const SC_MANAGER_ENUMERATE_SERVICE: u32 = 0x0004;
    const SC_ENUM_PROCESS_INFO: i32 = 0;
    const SERVICE_WIN32: u32 = 0x30;
    const SERVICE_ACTIVE: u32 = 0x1;
    const ERROR_MORE_DATA: u32 = 234;

    let manager = unsafe { sys::OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_ENUMERATE_SERVICE) };
    if manager == 0 {
        return Err(format!("OpenSCManager failed (Windows error {})", unsafe { sys::GetLastError() }));
    }
    let mut hosts: HashMap<u32, Vec<String>> = HashMap::new();
    let mut resume: u32 = 0;
    let mut size: u32 = 0;
    let mut more = true;
    while more {
        let mut buffer: Vec<u8> = if size == 0 { Vec::new() } else { vec![0u8; size as usize] };
        let mut needed: u32 = 0;
        let mut count: u32 = 0;
        let done = unsafe {
            sys::EnumServicesStatusExW(
                manager,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_ACTIVE,
                if buffer.is_empty() { ptr::null_mut() } else { buffer.as_mut_ptr() },
                buffer.len() as u32,
                &mut needed,
                &mut count,
                &mut resume,
                ptr::null(),
            )
        };
        let error = if done != 0 { 0 } else { unsafe { sys::GetLastError() } };
        if done == 0 && error != ERROR_MORE_DATA {
            unsafe { sys::CloseServiceHandle(manager) };
            return Err(format!("EnumServicesStatusEx failed (Windows error {error})"));
        }
        let entry_size = std::mem::size_of::<EnumServiceStatusProcess>();
        for i in 0..count as usize {
            let offset = i * entry_size;
            if offset + entry_size > buffer.len() {
                break;
            }
            let entry = unsafe { ptr::read_unaligned(buffer.as_ptr().add(offset) as *const EnumServiceStatusProcess) };
            let process_id = entry.status.process_id;
            if process_id == 0 || entry.service_name.is_null() {
                continue;
            }
            let name = unsafe { wide_ptr_to_string(entry.service_name) };
            if name.is_empty() {
                continue;
            }
            hosts.entry(process_id).or_default().push(name);
        }
        more = done == 0;
        if more && count == 0 {
            // Nothing fit, so the next try needs a bigger buffer than this one.
            if needed <= size {
                unsafe { sys::CloseServiceHandle(manager) };
                return Err(format!("EnumServicesStatusEx failed (Windows error {error})"));
            }
            size = needed;
        } else if more {
            size = size.max(needed);
        }
    }
    unsafe { sys::CloseServiceHandle(manager) };
    Ok(hosts)
}

unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *ptr.add(len) != 0 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn refresh_groups_and_sorts_services_and_notifies_on_change() {
        let version = Arc::new(AtomicUsize::new(0));
        let v = version.clone();
        let read: ReadServicesFn = Arc::new(move || {
            let mut map = HashMap::new();
            if v.load(Ordering::SeqCst) == 0 {
                map.insert(100, vec!["nsi".to_string(), "BITS".to_string()]);
                map.insert(200, vec!["Dnscache".to_string()]);
            } else {
                map.insert(100, vec!["BITS".to_string(), "nsi".to_string()]);
            }
            Ok(map)
        });
        let hosts = ServiceHosts::with_reader(
            read,
            Box::new(Utc::now),
            Arc::new(|work| work()),
            StdDuration::from_millis(10),
        );
        assert!(hosts.refresh());
        assert_eq!(hosts.services_in(100), Some(vec!["BITS".to_string(), "nsi".to_string()]));
        assert_eq!(hosts.services_in(200), Some(vec!["Dnscache".to_string()]));
        assert_eq!(hosts.services_in(300), None);
        // Same data in another case/order doesn't count as a change.
        assert!(!hosts.refresh());
        version.store(1, Ordering::SeqCst);
        let changed = Arc::new(AtomicUsize::new(0));
        let c = changed.clone();
        hosts.subscribe_changed(Arc::new(move || {
            c.fetch_add(1, Ordering::SeqCst);
        }));
        assert!(hosts.refresh());
        assert_eq!(changed.load(Ordering::SeqCst), 1);
        assert_eq!(hosts.services_in(200), None);
    }

    #[test]
    fn resolve_requests_a_read_for_unknown_svchost_only() {
        let reads = Arc::new(AtomicUsize::new(0));
        let r = reads.clone();
        let read: ReadServicesFn = Arc::new(move || {
            r.fetch_add(1, Ordering::SeqCst);
            Ok(HashMap::new())
        });
        let hosts = ServiceHosts::with_reader(
            read,
            Box::new(Utc::now),
            Arc::new(|work| work()),
            StdDuration::from_millis(10),
        );
        assert!(hosts.resolve(500, "chrome").is_none());
        assert_eq!(reads.load(Ordering::SeqCst), 0);
        assert!(hosts.resolve(500, "SVCHOST").is_none());
        assert_eq!(reads.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn reads_the_real_service_manager_without_error() {
        // Works as a normal user: enumerating active services doesn't need admin.
        let map = read_service_manager().expect("SCM enumeration");
        for names in map.values() {
            assert!(!names.is_empty());
        }
    }
}
