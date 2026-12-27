//! The services in each process, read from the Service Control Manager. Readers get the last
//! read without waiting, and a new read replaces it whole. Each process read is held open and
//! watched for exit, so its services leave the list before Windows can hand its id to another
//! process.

use super::{held_process, process_token, ServiceHostsSource};
use crate::sys;
use chrono::{DateTime, Duration, Utc};
use onl_core::models::BandwidthRule;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration as StdDuration;

/// How soon a svchost the last read didn't have can cause another read.
pub const MIN_READ_GAP: StdDuration = StdDuration::from_secs(1);
/// Shorter refresh interval used while a rule names a service or a svchost is limited.
pub const FAST_REFRESH_INTERVAL: StdDuration = StdDuration::from_secs(2);

pub type ReadServicesFn = Arc<dyn Fn() -> Result<HashMap<u32, Vec<String>>, String> + Send + Sync>;
pub type QueueFn = Arc<dyn Fn(Box<dyn FnOnce() + Send + 'static>) + Send + Sync>;
pub type ExitedFn = Arc<dyn Fn() + Send + Sync>;
type ChangedHandler = Arc<dyn Fn() + Send + Sync>;

/// A watch on a process that goes away when disposed. Disposing stops the wait and lets go of
/// the process handle.
pub trait WatchHandle: Send + Sync {
    fn dispose(&self);
}

/// What [`WatchExitFn`] did with a process from the last read.
pub enum WatchOutcome {
    /// The process was opened and is watched; its handle is held until this is disposed.
    Watched(Box<dyn WatchHandle>),
    /// The process could not be watched (no access, for example), but the read still stands.
    Unwatched,
    /// The process is gone already, or one that started after the read began has its id, so it
    /// is left out of the list.
    NewerThanRead,
}

/// Watches a process for exit and returns a handle to stop watching. Leaving it out
/// ([`ServiceHosts::with_reader`]) keeps every process in the list unwatched.
pub type WatchExitFn = Arc<dyn Fn(u32, DateTime<Utc>, ExitedFn) -> WatchOutcome + Send + Sync>;

struct WatchEntry {
    id: u64,
    handle: Option<Box<dyn WatchHandle>>,
}

struct HostsInner {
    hosts: HashMap<u32, Vec<String>>,
    /// One watch per process in `hosts`. A held process can't give its id to another, so an
    /// entry always means the process it was read for. Only touched under `inner`.
    watches: HashMap<u32, WatchEntry>,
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
    watch_exit: WatchExitFn,
    queue: QueueFn,
    changed: Mutex<Vec<ChangedHandler>>,
    fast: Mutex<FastState>,
    fast_interval: StdDuration,
    min_read_gap: Duration,
    next_watch_id: AtomicU64,
    disposed: AtomicBool,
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
        Self::with_watch(
            Arc::new(read_service_manager),
            Box::new(Utc::now),
            Arc::new(watch_process),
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
        Self::with_watch(
            read,
            utc_now,
            Arc::new(|_, _, _| WatchOutcome::Unwatched),
            queue,
            fast_interval,
        )
    }

    pub fn with_watch(
        read: ReadServicesFn,
        utc_now: Box<dyn Fn() -> DateTime<Utc> + Send + Sync>,
        watch_exit: WatchExitFn,
        queue: QueueFn,
        fast_interval: StdDuration,
    ) -> Self {
        Self {
            shared: Arc::new(Shared {
                inner: Mutex::new(HostsInner {
                    hosts: HashMap::new(),
                    watches: HashMap::new(),
                    last_read: None,
                    read_queued: false,
                    disposed: false,
                }),
                read,
                utc_now,
                watch_exit,
                queue,
                changed: Mutex::new(Vec::new()),
                fast: Mutex::new(FastState { active: false, stop: None }),
                fast_interval,
                min_read_gap: Duration::from_std(MIN_READ_GAP).unwrap_or_else(|_| Duration::seconds(1)),
                next_watch_id: AtomicU64::new(1),
                disposed: AtomicBool::new(false),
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
        {
            let mut inner = shared.inner.lock();
            if inner.disposed || inner.read_queued {
                return;
            }
            let since = match inner.last_read {
                Some(last) => (shared.utc_now)() - last,
                None => Duration::seconds(60),
            };
            // A last read stamped ahead of the clock was made before the clock was set back,
            // which doesn't make it recent.
            if since >= Duration::zero() && since < shared.min_read_gap {
                return;
            }
            inner.read_queued = true;
        }
        let shared_clone = shared.clone();
        (shared.queue)(Box::new(move || {
            shared_clone.inner.lock().read_queued = false;
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                shared_clone.refresh_shared();
            }));
        }));
    }

    /// Stops watching every process and fast-refreshing. Reads after this do nothing.
    pub fn dispose(&self) {
        let handles = {
            let mut inner = self.shared.inner.lock();
            if inner.disposed {
                return;
            }
            inner.disposed = true;
            self.shared.disposed.store(true, Ordering::SeqCst);
            let watches = std::mem::take(&mut inner.watches);
            watches
                .into_values()
                .filter_map(|entry| entry.handle)
                .collect::<Vec<_>>()
        };
        // Let go outside `inner`: a waiter thread whose callback is waiting on it must be able
        // to finish before its handle is joined.
        for handle in handles {
            handle.dispose();
        }
        let stop = {
            let mut fast = self.shared.fast.lock();
            fast.active = false;
            fast.stop.take()
        };
        if let Some(stop) = stop {
            stop.store(true, Ordering::SeqCst);
        }
    }
}

impl Drop for Shared {
    fn drop(&mut self) {
        self.disposed.store(true, Ordering::SeqCst);
        let handles = {
            let inner = self.inner.get_mut();
            inner.disposed = true;
            inner
                .watches
                .drain()
                .filter_map(|(_, entry)| entry.handle)
                .collect::<Vec<_>>()
        };
        for handle in handles {
            handle.dispose();
        }
        let stop = self.fast.lock().stop.take();
        if let Some(stop) = stop {
            stop.store(true, Ordering::SeqCst);
        }
    }
}

impl Shared {
    fn notify_changed(&self) {
        let handlers = self.changed.lock().clone();
        for handler in handlers {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handler()));
        }
    }

    fn refresh_shared(self: &Arc<Self>) -> bool {
        let (changed, released);
        {
            let mut inner = self.inner.lock();
            if inner.disposed {
                return false;
            }
            let started = (self.utc_now)();
            inner.last_read = Some(started);
            let read = match (self.read)() {
                Ok(read) => read,
                Err(message) => {
                    eprintln!("Reading the running services failed: {message}");
                    return false;
                }
            };
            // Processes from the last read keep their watches, so a still-listed process is
            // watched once for its whole life.
            let mut old_watches = std::mem::take(&mut inner.watches);
            let mut new_watches: HashMap<u32, WatchEntry> = HashMap::new();
            let mut hosts: HashMap<u32, Vec<String>> = HashMap::new();
            let built = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                for (process_id, mut services) in read {
                    let entry = if let Some(watch) = old_watches.remove(&process_id) {
                        watch
                    } else {
                        let id = self.next_watch_id.fetch_add(1, Ordering::SeqCst);
                        let weak = Arc::downgrade(self);
                        let exited: ExitedFn = Arc::new(move || {
                            if let Some(shared) = weak.upgrade() {
                                shared.on_exited(process_id, id);
                            }
                        });
                        match (self.watch_exit)(process_id, started, exited) {
                            WatchOutcome::Watched(handle) => WatchEntry { id, handle: Some(handle) },
                            WatchOutcome::Unwatched => WatchEntry { id, handle: None },
                            WatchOutcome::NewerThanRead => continue,
                        }
                    };
                    // Record the watch before sorting or inserting anything that can fail, so a
                    // failure never leaks a watch handle.
                    new_watches.insert(process_id, entry);
                    services.sort_by(|a, b| a.to_lowercase().cmp(&b.to_lowercase()));
                    hosts.insert(process_id, services);
                }
            }));
            if let Err(payload) = built {
                // Put back what this read took over, so their exits still drop them and let go.
                for (process_id, entry) in new_watches {
                    old_watches.insert(process_id, entry);
                }
                inner.watches = old_watches;
                std::panic::resume_unwind(payload);
            }
            released = old_watches
                .into_values()
                .filter_map(|entry| entry.handle)
                .collect::<Vec<_>>();
            inner.watches = new_watches;
            changed = !same_hosts(&inner.hosts, &hosts);
            inner.hosts = hosts;
        }
        if changed {
            self.notify_changed();
        }
        // Let go only once the rules heard: one of these may have exited, and its id is free
        // the moment its last handle closes.
        for handle in released {
            handle.dispose();
        }
        changed
    }

    /// Drops a process that exited and lets the rules catch up before letting go of it, so
    /// whatever takes its id next never gets its services, or its limit.
    fn on_exited(self: &Arc<Self>, process_id: u32, id: u64) {
        let handle = {
            let mut inner = self.inner.lock();
            if inner.disposed {
                return;
            }
            // A read since dropped it, or a newer watch has the id.
            if !inner.watches.get(&process_id).is_some_and(|entry| entry.id == id) {
                return;
            }
            let entry = inner.watches.remove(&process_id);
            inner.hosts.remove(&process_id);
            entry.and_then(|entry| entry.handle)
        };
        self.notify_changed();
        if let Some(handle) = handle {
            handle.dispose();
        }
        // The id is free now. Whatever gets it next has its own token, read afresh.
        process_token::forget(process_id);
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
        if shared.disposed.load(Ordering::SeqCst) {
            return;
        }
        // Nearly every call changes nothing, and it comes from the packet loop: no lock for those.
        if shared.fast.lock().active == active {
            return;
        }
        {
            let mut fast = shared.fast.lock();
            if shared.disposed.load(Ordering::SeqCst) || fast.active == active {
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
            let _ = std::thread::Builder::new()
                .name("OpenNetLimit.ServiceHosts".to_string())
                .spawn(move || {
                    let step = StdDuration::from_millis(100);
                    loop {
                        let mut waited = StdDuration::ZERO;
                        while waited < interval {
                            if stop.load(Ordering::SeqCst) {
                                return;
                            }
                            let chunk = step.min(interval - waited);
                            std::thread::sleep(chunk);
                            waited += chunk;
                        }
                        if stop.load(Ordering::SeqCst) {
                            return;
                        }
                        let Some(shared) = weak.upgrade() else { return };
                        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            shared.refresh_shared();
                        }));
                    }
                });
        }
    }
}

struct ExitWatchState {
    stop: sys::OwnedHandle,
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

struct ProcessExitWatch {
    state: Arc<ExitWatchState>,
}

impl WatchHandle for ProcessExitWatch {
    fn dispose(&self) {
        // Wake the waiter first, then wait for it to finish so the process handle is closed
        // before this returns. Called from the waiter thread itself (the process just exited),
        // there is no one to join: the thread ends as soon as the exit callback returns.
        unsafe {
            sys::SetEvent(self.state.stop.raw());
        }
        let handle = self.state.thread.lock().take();
        if let Some(handle) = handle {
            if handle.thread().id() != std::thread::current().id() {
                let _ = handle.join();
            }
        }
    }
}

/// Holds `process_id` open and waits on a thread for it to exit. Returns
/// [`WatchOutcome::NewerThanRead`] when the process is gone or started after `read_started_utc`,
/// which means its id went to another process since the read.
pub fn watch_process(process_id: u32, read_started_utc: DateTime<Utc>, exited: ExitedFn) -> WatchOutcome {
    let handle = match sys::open_process(
        sys::SYNCHRONIZE | sys::PROCESS_QUERY_LIMITED_INFORMATION,
        process_id,
    ) {
        Ok(handle) => handle,
        Err(error) => {
            // No such process any more. Anything else (no access, when not running as the
            // service) leaves the read as it was, like before processes were watched.
            return if error == sys::ERROR_INVALID_PARAMETER {
                WatchOutcome::NewerThanRead
            } else {
                WatchOutcome::Unwatched
            };
        }
    };
    let mut created = 0i64;
    let mut exit = 0i64;
    let mut kernel = 0i64;
    let mut user = 0i64;
    let has_times = unsafe {
        sys::GetProcessTimes(handle.raw(), &mut created, &mut exit, &mut kernel, &mut user) != 0
    };
    if has_times {
        let created_utc = DateTime::<Utc>::from_timestamp_millis(sys::filetime_to_unix_ms(created))
            .unwrap_or(DateTime::<Utc>::UNIX_EPOCH);
        if held_process::started_since(created_utc, read_started_utc, Utc::now()) {
            return WatchOutcome::NewerThanRead;
        }
    }
    let stop_raw = unsafe { sys::CreateEventW(ptr::null_mut(), 1, 0, ptr::null()) };
    if stop_raw == 0 || stop_raw == sys::INVALID_HANDLE_VALUE {
        return WatchOutcome::Unwatched;
    }
    let state = Arc::new(ExitWatchState {
        stop: sys::OwnedHandle(stop_raw),
        thread: Mutex::new(None),
    });
    let thread_state = state.clone();
    let spawned = std::thread::Builder::new()
        .name("OpenNetLimit.ServiceHostWait".to_string())
        .spawn(move || {
            let handles = [handle.raw(), thread_state.stop.raw()];
            let wait = unsafe { sys::WaitForMultipleObjects(2, handles.as_ptr(), 0, sys::INFINITE) };
            if wait == sys::WAIT_OBJECT_0 {
                // `handle` stays open until the exit callback has returned, so the id can't go
                // to another process before the rules have caught up.
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| exited()));
            }
            drop(handle);
        });
    match spawned {
        Ok(thread) => {
            *state.thread.lock() = Some(thread);
            WatchOutcome::Watched(Box::new(ProcessExitWatch { state }))
        }
        Err(_) => WatchOutcome::Unwatched,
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
    use std::collections::HashSet;
    use std::sync::atomic::AtomicUsize;

    struct FakeWatch {
        exit: ExitedFn,
        disposed: AtomicBool,
    }

    impl FakeWatch {
        fn exit(&self) {
            (self.exit)();
        }

        fn disposed(&self) -> bool {
            self.disposed.load(Ordering::SeqCst)
        }
    }

    struct FakeHandle(Arc<FakeWatch>);

    impl WatchHandle for FakeHandle {
        fn dispose(&self) {
            self.0.disposed.store(true, Ordering::SeqCst);
        }
    }

    struct Harness {
        now: Arc<Mutex<DateTime<Utc>>>,
        running: Arc<Mutex<HashMap<u32, Vec<String>>>>,
        reads: Arc<AtomicUsize>,
        read_fails: Arc<Mutex<Option<String>>>,
        queued: Arc<Mutex<Vec<Box<dyn FnOnce() + Send>>>>,
        watches: Arc<Mutex<HashMap<u32, Arc<FakeWatch>>>>,
        newer: Arc<Mutex<HashSet<u32>>>,
        unwatchable: Arc<Mutex<HashSet<u32>>>,
        watch_throws: Arc<Mutex<HashSet<u32>>>,
    }

    impl Harness {
        fn new() -> (Self, ServiceHosts) {
            let now = Arc::new(Mutex::new(
                DateTime::<Utc>::from_timestamp(1_795_000_000, 0).unwrap_or_else(Utc::now),
            ));
            let running: Arc<Mutex<HashMap<u32, Vec<String>>>> = Arc::new(Mutex::new(HashMap::new()));
            let reads = Arc::new(AtomicUsize::new(0));
            let read_fails: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
            let queued: Arc<Mutex<Vec<Box<dyn FnOnce() + Send>>>> = Arc::new(Mutex::new(Vec::new()));
            let watches: Arc<Mutex<HashMap<u32, Arc<FakeWatch>>>> = Arc::new(Mutex::new(HashMap::new()));
            let newer: Arc<Mutex<HashSet<u32>>> = Arc::new(Mutex::new(HashSet::new()));
            let unwatchable: Arc<Mutex<HashSet<u32>>> = Arc::new(Mutex::new(HashSet::new()));
            let watch_throws: Arc<Mutex<HashSet<u32>>> = Arc::new(Mutex::new(HashSet::new()));

            let read_running = running.clone();
            let read_count = reads.clone();
            let read_error = read_fails.clone();
            let read: ReadServicesFn = Arc::new(move || {
                read_count.fetch_add(1, Ordering::SeqCst);
                if let Some(failure) = read_error.lock().clone() {
                    return Err(failure);
                }
                Ok(read_running.lock().clone())
            });
            let now_reader = now.clone();
            let now_fn: Box<dyn Fn() -> DateTime<Utc> + Send + Sync> =
                Box::new(move || *now_reader.lock());
            let watches_for_fn = watches.clone();
            let newer_for_fn = newer.clone();
            let unwatchable_for_fn = unwatchable.clone();
            let throws_for_fn = watch_throws.clone();
            let now_for_watch = now.clone();
            let watch_exit: WatchExitFn = Arc::new(move |pid, read_started, exited| {
                assert_eq!(read_started, *now_for_watch.lock());
                if newer_for_fn.lock().contains(&pid) {
                    return WatchOutcome::NewerThanRead;
                }
                if unwatchable_for_fn.lock().contains(&pid) {
                    return WatchOutcome::Unwatched;
                }
                if throws_for_fn.lock().contains(&pid) {
                    panic!("watch failed");
                }
                let watch = Arc::new(FakeWatch {
                    exit: exited,
                    disposed: AtomicBool::new(false),
                });
                watches_for_fn.lock().insert(pid, watch.clone());
                WatchOutcome::Watched(Box::new(FakeHandle(watch)))
            });
            let queue_for_fn = queued.clone();
            let queue: QueueFn = Arc::new(move |work| queue_for_fn.lock().push(work));

            let hosts = ServiceHosts::with_watch(
                read,
                now_fn,
                watch_exit,
                queue,
                StdDuration::from_millis(35),
            );
            (
                Self {
                    now,
                    running,
                    reads,
                    read_fails,
                    queued,
                    watches,
                    newer,
                    unwatchable,
                    watch_throws,
                },
                hosts,
            )
        }

        fn set_running(&self, pid: u32, services: &[&str]) {
            self.running
                .lock()
                .insert(pid, services.iter().map(|s| (*s).to_string()).collect());
        }

        fn remove_running(&self, pid: u32) {
            self.running.lock().remove(&pid);
        }

        fn watch(&self, pid: u32) -> Arc<FakeWatch> {
            self.watches.lock().get(&pid).cloned().expect("watch")
        }

        fn run_queued(&self) {
            let work: Vec<_> = self.queued.lock().drain(..).collect();
            for work in work {
                work();
            }
        }

        fn advance(&self, by: StdDuration) {
            *self.now.lock() += Duration::from_std(by).unwrap_or_else(|_| Duration::zero());
        }
    }

    #[test]
    fn resolve_a_svchost_the_last_read_did_not_have_reads_again_off_thread_at_most_once_a_second() {
        let (h, hosts) = Harness::new();
        let changes = Arc::new(AtomicUsize::new(0));
        let c = changes.clone();
        hosts.subscribe_changed(Arc::new(move || {
            c.fetch_add(1, Ordering::SeqCst);
        }));
        h.set_running(200, &["BITS"]);

        assert_eq!(hosts.resolve(200, "svchost"), None);
        assert_eq!(h.reads.load(Ordering::SeqCst), 0);
        assert_eq!(hosts.resolve(200, "svchost"), None);
        assert_eq!(h.queued.lock().len(), 1);
        h.run_queued();
        assert_eq!(h.reads.load(Ordering::SeqCst), 1);
        assert_eq!(changes.load(Ordering::SeqCst), 1);
        assert_eq!(hosts.resolve(200, "svchost"), Some(vec!["BITS".to_string()]));

        // A svchost started since: the read a moment ago stands until a second has passed.
        h.set_running(201, &["DoSvc"]);
        assert_eq!(hosts.resolve(201, "svchost"), None);
        assert!(h.queued.lock().is_empty());

        h.advance(MIN_READ_GAP);
        assert_eq!(hosts.resolve(201, "SVCHOST"), None);
        h.run_queued();
        assert_eq!(
            hosts.services_in(201),
            Some(vec!["DoSvc".to_string()])
        );
        assert_eq!(h.reads.load(Ordering::SeqCst), 2);
        assert_eq!(changes.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn resolve_after_clock_set_back_still_reads_for_a_new_svchost() {
        let (h, hosts) = Harness::new();
        h.set_running(200, &["BITS"]);
        hosts.refresh();

        // The clock goes back an hour, and a svchost starts. The last read is stamped an hour
        // ahead of the clock, which doesn't make it recent.
        h.advance(StdDuration::from_secs(3600));
        {
            let mut now = h.now.lock();
            *now -= Duration::hours(2);
        }
        h.set_running(201, &["DoSvc"]);
        assert_eq!(hosts.resolve(201, "svchost"), None);
        h.run_queued();

        assert_eq!(
            hosts.services_in(201),
            Some(vec!["DoSvc".to_string()])
        );
        assert_eq!(h.reads.load(Ordering::SeqCst), 2);
        h.set_running(202, &["Spooler"]);
        assert_eq!(hosts.resolve(202, "svchost"), None);
        assert!(h.queued.lock().is_empty());
        h.advance(MIN_READ_GAP);
        assert_eq!(hosts.resolve(202, "svchost"), None);
        h.run_queued();
        assert_eq!(
            hosts.services_in(202),
            Some(vec!["Spooler".to_string()])
        );
    }

    #[test]
    fn a_watched_svchost_stays_watched_and_exits_cleanly_after_clock_set_back() {
        let (h, hosts) = Harness::new();
        h.set_running(200, &["DoSvc"]);
        hosts.refresh();
        let watch = h.watch(200);

        // Read again an hour earlier by the clock: the process is the one watched all along.
        {
            let mut now = h.now.lock();
            *now -= Duration::hours(1);
        }
        hosts.refresh();
        assert!(Arc::ptr_eq(&watch, &h.watch(200)));
        assert!(!watch.disposed());
        assert_eq!(
            hosts.services_in(200),
            Some(vec!["DoSvc".to_string()])
        );

        watch.exit();
        assert_eq!(hosts.services_in(200), None);
        assert!(watch.disposed());
    }

    #[test]
    fn resolve_a_known_svchost_or_another_app_never_reads_the_list() {
        let (h, hosts) = Harness::new();
        h.set_running(200, &["BITS"]);
        hosts.refresh();
        h.advance(StdDuration::from_secs(60));

        assert_eq!(hosts.resolve(200, "svchost"), Some(vec!["BITS".to_string()]));
        assert_eq!(hosts.resolve(300, "chrome"), None);
        assert!(h.queued.lock().is_empty());
        assert_eq!(h.reads.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_process_that_exits_leaves_the_list_before_its_id_is_free() {
        let (h, hosts) = Harness::new();
        h.set_running(200, &["DoSvc"]);
        h.set_running(201, &["BITS"]);
        hosts.refresh();
        let watch = h.watch(200);
        let held_during_change = Arc::new(AtomicBool::new(false));
        let seen = held_during_change.clone();
        let hosts_for_handler = hosts.clone();
        let watch_for_handler = watch.clone();
        hosts.subscribe_changed(Arc::new(move || {
            seen.store(
                !watch_for_handler.disposed() && hosts_for_handler.services_in(200).is_none(),
                Ordering::SeqCst,
            );
        }));

        watch.exit();

        assert_eq!(hosts.services_in(200), None);
        assert_eq!(hosts.services_in(201), Some(vec!["BITS".to_string()]));
        assert!(held_during_change.load(Ordering::SeqCst));
        assert!(watch.disposed());
        assert!(!h.watch(201).disposed());
    }

    #[test]
    fn a_process_started_after_the_read_began_is_left_out() {
        let (h, hosts) = Harness::new();
        h.set_running(200, &["DoSvc"]);
        h.set_running(201, &["BITS"]);
        h.newer.lock().insert(200);

        hosts.refresh();

        assert_eq!(hosts.services_in(200), None);
        assert_eq!(hosts.services_in(201), Some(vec!["BITS".to_string()]));
    }

    #[test]
    fn a_process_that_cant_be_watched_keeps_what_the_read_found() {
        let (h, hosts) = Harness::new();
        h.set_running(200, &["DoSvc"]);
        h.unwatchable.lock().insert(200);

        hosts.refresh();

        assert_eq!(hosts.services_in(200), Some(vec!["DoSvc".to_string()]));
    }

    #[test]
    fn a_process_still_listed_is_watched_once_and_one_that_left_the_list_is_let_go() {
        let (h, hosts) = Harness::new();
        h.set_running(200, &["DoSvc"]);
        hosts.refresh();
        let first = h.watch(200);

        h.set_running(200, &["DoSvc", "BITS"]);
        hosts.refresh();
        assert!(Arc::ptr_eq(&first, &h.watch(200)));
        assert!(!first.disposed());
        assert_eq!(
            hosts.services_in(200),
            Some(vec!["BITS".to_string(), "DoSvc".to_string()])
        );

        // It may have exited without the exit being heard yet, so the rules hear first.
        let held_during_change = Arc::new(AtomicBool::new(false));
        let seen = held_during_change.clone();
        let watch_for_handler = first.clone();
        hosts.subscribe_changed(Arc::new(move || {
            seen.store(!watch_for_handler.disposed(), Ordering::SeqCst);
        }));
        h.remove_running(200);
        hosts.refresh();
        assert!(held_during_change.load(Ordering::SeqCst));
        assert!(first.disposed());
    }

    #[test]
    fn an_exit_heard_after_a_read_dropped_it_changes_nothing() {
        let (h, hosts) = Harness::new();
        h.set_running(200, &["DoSvc"]);
        hosts.refresh();
        let old = h.watch(200);
        h.remove_running(200);
        hosts.refresh();
        // A new svchost took the id, and the old one's exit is only heard now.
        h.set_running(200, &["Dhcp"]);
        hosts.refresh();
        let changes = Arc::new(AtomicUsize::new(0));
        let c = changes.clone();
        hosts.subscribe_changed(Arc::new(move || {
            c.fetch_add(1, Ordering::SeqCst);
        }));

        old.exit();

        assert_eq!(hosts.services_in(200), Some(vec!["Dhcp".to_string()]));
        assert_eq!(changes.load(Ordering::SeqCst), 0);
        assert!(!h.watch(200).disposed());
    }

    #[test]
    fn dispose_lets_go_of_every_process() {
        let (h, hosts) = Harness::new();
        h.set_running(200, &["DoSvc"]);
        h.set_running(201, &["BITS"]);
        hosts.refresh();

        hosts.dispose();
        hosts.refresh();

        for watch in h.watches.lock().values() {
            assert!(watch.disposed());
        }
        assert_eq!(h.reads.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_watch_that_panics_keeps_the_processes_the_read_had_already_taken_over() {
        let (h, hosts) = Harness::new();
        h.set_running(200, &["DoSvc"]);
        h.set_running(201, &["BITS"]);
        hosts.refresh();
        let do_svc = h.watch(200);
        let bits = h.watch(201);

        h.set_running(202, &["wuauserv"]);
        h.watch_throws.lock().insert(202);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| hosts.refresh()));
        assert!(result.is_err());

        assert_eq!(hosts.services_in(200), Some(vec!["DoSvc".to_string()]));
        do_svc.exit();
        assert_eq!(hosts.services_in(200), None);
        assert!(do_svc.disposed());

        hosts.dispose();
        assert!(bits.disposed());
    }

    #[test]
    fn started_since_is_true_only_for_a_process_created_between_then_and_now() {
        let seen = DateTime::<Utc>::from_timestamp(1_795_000_000, 0).unwrap_or_else(Utc::now);
        let now = seen + Duration::hours(1);
        for (created_seconds_after, started_since) in [(-60, false), (0, false), (1, true), (7200, false)] {
            let created = seen + Duration::seconds(created_seconds_after);
            assert_eq!(
                held_process::started_since(created, seen, now),
                started_since
            );
        }
    }

    #[test]
    fn watch_process_hears_a_real_process_exit_and_refuses_one_newer_than_the_read() {
        use std::os::windows::process::CommandExt;
        let mut child = std::process::Command::new("ping.exe")
            .args(["-n", "30", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .creation_flags(0x0800_0000)
            .spawn()
            .expect("ping");
        let process_id = child.id();
        assert!(matches!(
            watch_process(
                process_id,
                Utc::now() - Duration::seconds(5),
                Arc::new(|| {})
            ),
            WatchOutcome::NewerThanRead
        ));

        let exited = Arc::new(AtomicBool::new(false));
        let flag = exited.clone();
        let outcome = watch_process(
            process_id,
            Utc::now(),
            Arc::new(move || flag.store(true, Ordering::SeqCst)),
        );
        let handle = match outcome {
            WatchOutcome::Watched(handle) => handle,
            _ => panic!("expected a watch on the running process"),
        };
        std::thread::sleep(StdDuration::from_millis(200));
        assert!(!exited.load(Ordering::SeqCst));
        let _ = child.kill();
        let deadline = std::time::Instant::now() + StdDuration::from_secs(10);
        while std::time::Instant::now() < deadline && !exited.load(Ordering::SeqCst) {
            std::thread::sleep(StdDuration::from_millis(10));
        }
        assert!(exited.load(Ordering::SeqCst));
        handle.dispose();
        let _ = child.wait();
    }

    #[test]
    fn watch_process_a_process_already_gone_is_left_out() {
        use std::os::windows::process::CommandExt;
        let mut child = std::process::Command::new("cmd.exe")
            .args(["/c", "exit 0"])
            .stdout(std::process::Stdio::null())
            .creation_flags(0x0800_0000)
            .spawn()
            .expect("cmd");
        let process_id = child.id();
        let _ = child.wait();

        // Once the last handle closes, the id names no process (or a newer one).
        assert!(matches!(
            watch_process(
                process_id,
                Utc::now() - Duration::seconds(30),
                Arc::new(|| {})
            ),
            WatchOutcome::NewerThanRead | WatchOutcome::Unwatched
        ));
    }

    #[test]
    fn refresh_says_so_only_when_a_process_services_changed() {
        let (h, hosts) = Harness::new();
        let changes = Arc::new(AtomicUsize::new(0));
        let c = changes.clone();
        hosts.subscribe_changed(Arc::new(move || {
            c.fetch_add(1, Ordering::SeqCst);
        }));

        h.set_running(200, &["wuauserv", "BITS"]);
        hosts.refresh();
        assert_eq!(changes.load(Ordering::SeqCst), 1);

        // Windows lists them in its own order, which isn't a change.
        h.set_running(200, &["bits", "WUAUSERV"]);
        hosts.refresh();
        assert_eq!(changes.load(Ordering::SeqCst), 1);

        h.set_running(200, &["BITS"]);
        hosts.refresh();
        assert_eq!(changes.load(Ordering::SeqCst), 2);

        // The service restarted in another svchost.
        h.remove_running(200);
        h.set_running(201, &["BITS"]);
        hosts.refresh();
        assert_eq!(changes.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn a_failed_read_keeps_the_last_list() {
        let (h, hosts) = Harness::new();
        h.set_running(200, &["BITS"]);
        let changes = Arc::new(AtomicUsize::new(0));
        let c = changes.clone();
        hosts.subscribe_changed(Arc::new(move || {
            c.fetch_add(1, Ordering::SeqCst);
        }));
        hosts.refresh();

        *h.read_fails.lock() = Some("access denied".to_string());
        hosts.refresh();
        h.advance(MIN_READ_GAP);

        assert_eq!(hosts.services_in(200), Some(vec!["BITS".to_string()]));
        assert_eq!(hosts.resolve(201, "svchost"), None);
        h.run_queued();
        assert_eq!(hosts.services_in(200), Some(vec!["BITS".to_string()]));
        assert_eq!(changes.load(Ordering::SeqCst), 1);
        assert_eq!(h.reads.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn services_in_lists_them_by_name() {
        let (h, hosts) = Harness::new();
        h.set_running(200, &["wuauserv", "BITS", "Appinfo"]);
        hosts.refresh();

        assert_eq!(
            hosts.services_in(200),
            Some(vec!["Appinfo".to_string(), "BITS".to_string(), "wuauserv".to_string()])
        );
    }

    #[test]
    fn fast_refresh_detects_networking_service_joining_shared_svchost_quickly() {
        let (h, hosts) = Harness::new();
        h.set_running(200, &["BITS"]);
        hosts.refresh();
        assert_eq!(hosts.services_in(200), Some(vec!["BITS".to_string()]));
        assert!(!hosts.fast_refresh_active());

        let changed = Arc::new(AtomicBool::new(false));
        let c = changed.clone();
        hosts.subscribe_changed(Arc::new(move || {
            c.store(true, Ordering::SeqCst);
        }));

        hosts.set_fast_refresh(true);
        assert!(hosts.fast_refresh_active());
        h.set_running(200, &["BITS", "Dnscache"]);

        let deadline = std::time::Instant::now() + StdDuration::from_secs(2);
        while std::time::Instant::now() < deadline && !changed.load(Ordering::SeqCst) {
            std::thread::sleep(StdDuration::from_millis(10));
        }
        assert!(changed.load(Ordering::SeqCst));
        let services = hosts.services_in(200).unwrap_or_default();
        assert!(services.iter().any(|s| s == "Dnscache"), "{services:?}");

        hosts.set_fast_refresh(false);
        assert!(!hosts.fast_refresh_active());
    }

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
