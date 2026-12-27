//! Keeps the network the PC is on. It's read again every few seconds (and on request), so a
//! rule that follows the network goes on or off within a few seconds of joining or leaving one.

use super::nlm_networks;
use onl_core::models::NetworkState;
use parking_lot::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::thread::JoinHandle;
use std::time::Duration as StdDuration;

/// How often the network is read. Under five seconds, so a missed notice is caught in time.
pub const POLL_EVERY: StdDuration = StdDuration::from_secs(4);

type ReadFn = Arc<dyn Fn() -> Result<NetworkState, String> + Send + Sync>;
type ChangedHandler = Arc<dyn Fn() + Send + Sync>;

struct WatcherInner {
    current: Option<NetworkState>,
    failing: bool,
    disposed: bool,
    read_queued: bool,
}

pub struct NetworkWatcher {
    inner: Mutex<WatcherInner>,
    read: ReadFn,
    changed: Mutex<Vec<ChangedHandler>>,
    stop: Arc<AtomicBool>,
    thread: Mutex<Option<JoinHandle<()>>>,
    poll_every: StdDuration,
    polling: bool,
}

impl NetworkWatcher {
    pub fn new() -> Arc<Self> {
        Self::with_reader(Arc::new(nlm_networks::read), POLL_EVERY, true)
    }

    pub fn with_reader(read: ReadFn, poll_every: StdDuration, polling: bool) -> Arc<Self> {
        let watcher = Arc::new(Self {
            inner: Mutex::new(WatcherInner {
                current: None,
                failing: false,
                disposed: false,
                read_queued: false,
            }),
            read,
            changed: Mutex::new(Vec::new()),
            stop: Arc::new(AtomicBool::new(false)),
            thread: Mutex::new(None),
            poll_every,
            polling,
        });
        watcher.refresh();
        if polling {
            watcher.clone().start_polling();
        }
        watcher
    }

    fn start_polling(self: Arc<Self>) {
        let weak: Weak<NetworkWatcher> = Arc::downgrade(&self);
        let stop = self.stop.clone();
        let interval = self.poll_every;
        let handle = std::thread::Builder::new()
            .name("OpenNetLimit.NetworkWatcher".to_string())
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
                    let Some(watcher) = weak.upgrade() else { return };
                    watcher.refresh();
                }
            })
            .ok();
        *self.thread.lock() = handle;
    }

    pub fn current(&self) -> Option<NetworkState> {
        self.inner.lock().current.clone()
    }

    pub fn subscribe_changed(&self, handler: ChangedHandler) {
        self.changed.lock().push(handler);
    }

    /// Reads the network again now, raising Changed when it differs.
    pub fn refresh(&self) -> bool {
        let changed = {
            let mut inner = self.inner.lock();
            if inner.disposed {
                return false;
            }
            match (self.read)() {
                Ok(read) => {
                    inner.failing = false;
                    let changed = inner.current.as_ref() != Some(&read);
                    if changed {
                        inner.current = Some(read);
                    }
                    changed
                }
                Err(message) => {
                    if !inner.failing {
                        eprintln!(
                            "The network the PC is on couldn't be read, so rules that follow it stay as they are: {message}"
                        );
                    }
                    inner.failing = true;
                    false
                }
            }
        };
        if changed {
            let handlers = self.changed.lock().clone();
            for handler in handlers {
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handler()));
            }
        }
        changed
    }

    /// Reads on another thread; notices that arrive while one is waiting share its read.
    pub fn request_read(self: &Arc<Self>) {
        {
            let mut inner = self.inner.lock();
            if inner.disposed || inner.read_queued {
                return;
            }
            inner.read_queued = true;
        }
        let weak = Arc::downgrade(self);
        std::thread::spawn(move || {
            if let Some(watcher) = weak.upgrade() {
                watcher.inner.lock().read_queued = false;
                watcher.refresh();
            }
        });
    }

    pub fn dispose(&self) {
        {
            let mut inner = self.inner.lock();
            if inner.disposed {
                return;
            }
            inner.disposed = true;
        }
        self.stop.store(true, Ordering::SeqCst);
        let handle = self.thread.lock().take();
        if let Some(handle) = handle {
            if handle.thread().id() != std::thread::current().id() {
                let _ = handle.join();
            }
        }
        let _ = self.polling;
    }
}

impl Drop for NetworkWatcher {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn refresh_raises_changed_only_when_the_network_differs() {
        let version = Arc::new(AtomicUsize::new(0));
        let v = version.clone();
        let read: ReadFn = Arc::new(move || {
            Ok(match v.load(Ordering::SeqCst) {
                0 => NetworkState { metered_by_user: None, metered: false, network_names: vec!["Home WiFi".into()] },
                _ => NetworkState { metered_by_user: None, metered: true, network_names: vec!["Home WiFi".into()] },
            })
        });
        let watcher = NetworkWatcher::with_reader(read, StdDuration::from_millis(20), false);
        assert_eq!(watcher.current().unwrap().network_names, vec!["Home WiFi".to_string()]);
        assert!(!watcher.current().unwrap().metered);
        let changes = Arc::new(AtomicUsize::new(0));
        let c = changes.clone();
        watcher.subscribe_changed(Arc::new(move || {
            c.fetch_add(1, Ordering::SeqCst);
        }));
        assert!(!watcher.refresh());
        assert_eq!(changes.load(Ordering::SeqCst), 0);
        version.store(1, Ordering::SeqCst);
        assert!(watcher.refresh());
        assert_eq!(changes.load(Ordering::SeqCst), 1);
        assert!(watcher.current().unwrap().metered);
    }

    #[test]
    fn a_failing_read_keeps_the_last_network() {
        let calls = Arc::new(AtomicUsize::new(0));
        let c = calls.clone();
        let read: ReadFn = Arc::new(move || {
            if c.fetch_add(1, Ordering::SeqCst) == 0 {
                Ok(NetworkState { metered_by_user: None, metered: false, network_names: vec!["Office".into()] })
            } else {
                Err("boom".to_string())
            }
        });
        let watcher = NetworkWatcher::with_reader(read, StdDuration::from_millis(20), false);
        assert!(!watcher.refresh());
        assert_eq!(watcher.current().unwrap().network_names, vec!["Office".to_string()]);
    }

    #[test]
    fn polling_picks_up_changes() {
        let version = Arc::new(AtomicUsize::new(0));
        let v = version.clone();
        let read: ReadFn = Arc::new(move || {
            Ok(NetworkState { metered_by_user: None, metered: v.load(Ordering::SeqCst) > 0, network_names: vec![] })
        });
        let watcher = NetworkWatcher::with_reader(read, StdDuration::from_millis(40), true);
        assert!(!watcher.current().unwrap().metered);
        version.store(1, Ordering::SeqCst);
        let deadline = std::time::Instant::now() + StdDuration::from_secs(2);
        while std::time::Instant::now() < deadline && !watcher.current().unwrap().metered {
            std::thread::sleep(StdDuration::from_millis(20));
        }
        watcher.dispose();
        assert!(watcher.current().unwrap().metered);
    }
}
