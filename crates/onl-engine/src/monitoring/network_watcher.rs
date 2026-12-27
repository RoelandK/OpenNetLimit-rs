//! Keeps the network the PC is on. It's read again as soon as Windows says a network or its cost
//! changed, and every few seconds as a fallback when Windows won't take the subscription, so a
//! rule that follows the network goes on or off within five seconds of joining or leaving one.

use super::nlm_networks::{self, WatchSubscription};
use onl_core::models::NetworkState;
use parking_lot::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::thread::JoinHandle;
use std::time::Duration as StdDuration;

/// How often the network is read when Windows says nothing. Under five seconds, so even a missed
/// notice is caught in time.
pub const POLL_EVERY: StdDuration = StdDuration::from_secs(4);

type ReadFn = Arc<dyn Fn() -> Result<NetworkState, String> + Send + Sync>;
type ChangedHandler = Arc<dyn Fn() + Send + Sync>;
/// Called by Windows when something about the network changed. Runs on a thread Windows chose.
pub type NoticeFn = Arc<dyn Fn() + Send + Sync>;
/// Asks Windows for change notices, or returns None when it won't say.
pub type WatchFn = Arc<dyn Fn(NoticeFn) -> Option<Box<dyn WatchSubscription>> + Send + Sync>;

struct WatcherInner {
    current: Option<NetworkState>,
    failing: bool,
    disposed: bool,
    read_queued: bool,
}

/// A subscription the watcher owns nothing on, used when the caller asked for no watching.
struct NoSubscription;

impl WatchSubscription for NoSubscription {
    fn dispose(&self) {}
}

pub struct NetworkWatcher {
    inner: Mutex<WatcherInner>,
    read: ReadFn,
    changed: Mutex<Vec<ChangedHandler>>,
    stop: Arc<AtomicBool>,
    thread: Mutex<Option<JoinHandle<()>>>,
    subscription: Mutex<Option<Box<dyn WatchSubscription>>>,
    poll_every: StdDuration,
}

impl NetworkWatcher {
    pub fn new() -> Arc<Self> {
        Self::with_watch(
            Arc::new(nlm_networks::read),
            Some(Arc::new(|changed| nlm_networks::watch(changed))),
            POLL_EVERY,
        )
    }

    /// Keeps the old test/construction shape: `polling` forces a poll thread and no watcher,
    /// otherwise the network is read only on request.
    pub fn with_reader(read: ReadFn, poll_every: StdDuration, polling: bool) -> Arc<Self> {
        if polling {
            Self::with_watch(read, None, poll_every)
        } else {
            Self::with_watch(
                read,
                Some(Arc::new(|_| Some(Box::new(NoSubscription)))),
                poll_every,
            )
        }
    }

    /// Reads the network, subscribes to Windows' notices when a watcher is given, and falls back
    /// to polling every `poll_every` when the subscription is refused.
    pub fn with_watch(read: ReadFn, watch: Option<WatchFn>, poll_every: StdDuration) -> Arc<Self> {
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
            subscription: Mutex::new(None),
            poll_every,
        });
        watcher.refresh();
        let mut subscribed = false;
        if let Some(watch) = watch {
            let weak = Arc::downgrade(&watcher);
            let notice: NoticeFn = Arc::new(move || {
                if let Some(watcher) = weak.upgrade() {
                    watcher.request_read();
                }
            });
            match watch(notice) {
                Some(subscription) => {
                    *watcher.subscription.lock() = Some(subscription);
                    subscribed = true;
                }
                None => {
                    eprintln!(
                        "Windows won't say when the network changes, so it's read every few seconds instead"
                    );
                }
            }
        }
        if !subscribed {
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
                        let chunk = step.min(interval - waited);
                        std::thread::sleep(chunk);
                        waited += chunk;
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

    /// Windows said something changed. The read runs on another thread: Windows' callback
    /// shouldn't wait on it. Notices that come while one is waiting share its read, and one that
    /// comes during a read gets another, since the network may still be settling.
    pub fn request_read(self: &Arc<Self>) {
        {
            let mut inner = self.inner.lock();
            if inner.disposed || inner.read_queued {
                return;
            }
            inner.read_queued = true;
        }
        let weak = Arc::downgrade(self);
        let _ = std::thread::Builder::new()
            .name("OpenNetLimit.NetworkRead".to_string())
            .spawn(move || {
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
        let subscription = self.subscription.lock().take();
        if let Some(subscription) = subscription {
            subscription.dispose();
        }
        self.stop.store(true, Ordering::SeqCst);
        let handle = self.thread.lock().take();
        if let Some(handle) = handle {
            if handle.thread().id() != std::thread::current().id() {
                let _ = handle.join();
            }
        }
    }
}

impl Drop for NetworkWatcher {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(subscription) = self.subscription.get_mut().take() {
            subscription.dispose();
        }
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
    fn a_network_that_could_never_be_read_is_unknown() {
        let read: ReadFn = Arc::new(|| Err("unavailable".to_string()));
        let watcher = NetworkWatcher::with_reader(read, StdDuration::from_millis(20), false);
        assert!(watcher.current().is_none());
    }

    #[test]
    fn the_same_network_read_again_is_no_change() {
        let read: ReadFn = Arc::new(|| {
            Ok(NetworkState {
                metered_by_user: None,
                metered: false,
                network_names: vec!["B".into(), "A".into()],
            })
        });
        let watcher = NetworkWatcher::with_reader(read, StdDuration::from_millis(20), false);
        let changes = Arc::new(AtomicUsize::new(0));
        let c = changes.clone();
        watcher.subscribe_changed(Arc::new(move || {
            c.fetch_add(1, Ordering::SeqCst);
        }));
        assert!(!watcher.refresh());
        assert!(!watcher.refresh());
        assert_eq!(changes.load(Ordering::SeqCst), 0);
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

    #[test]
    fn a_notice_from_windows_reads_the_network_again_right_away() {
        let current = Arc::new(Mutex::new(NetworkState {
            metered_by_user: None,
            metered: false,
            network_names: vec!["Home WiFi".into()],
        }));
        let read_current = current.clone();
        let read: ReadFn = Arc::new(move || Ok(read_current.lock().clone()));
        let notice: Arc<Mutex<Option<NoticeFn>>> = Arc::new(Mutex::new(None));
        let notice_for_watch = notice.clone();
        let watch: WatchFn = Arc::new(move |changed| {
            *notice_for_watch.lock() = Some(changed);
            Some(Box::new(NoSubscription))
        });
        let watcher = NetworkWatcher::with_watch(read, Some(watch), StdDuration::from_secs(3600));
        let changed = Arc::new(AtomicBool::new(false));
        let c = changed.clone();
        watcher.subscribe_changed(Arc::new(move || {
            c.store(true, Ordering::SeqCst);
        }));
        assert!(!watcher.current().unwrap().metered);

        *current.lock() = NetworkState {
            metered_by_user: None,
            metered: true,
            network_names: vec!["Phone hotspot".into()],
        };
        let callback = notice.lock().clone().expect("notice callback");
        callback();

        let deadline = std::time::Instant::now() + StdDuration::from_secs(2);
        while std::time::Instant::now() < deadline && !changed.load(Ordering::SeqCst) {
            std::thread::sleep(StdDuration::from_millis(10));
        }
        assert!(changed.load(Ordering::SeqCst));
        assert!(watcher.current().unwrap().metered);
        watcher.dispose();
    }

    #[test]
    fn a_refused_subscription_falls_back_to_polling() {
        let version = Arc::new(AtomicUsize::new(0));
        let v = version.clone();
        let read: ReadFn = Arc::new(move || {
            Ok(NetworkState { metered_by_user: None, metered: v.load(Ordering::SeqCst) > 0, network_names: vec![] })
        });
        let watches = Arc::new(AtomicUsize::new(0));
        let w = watches.clone();
        let watch: WatchFn = Arc::new(move |_| {
            w.fetch_add(1, Ordering::SeqCst);
            None
        });
        let watcher = NetworkWatcher::with_watch(read, Some(watch), StdDuration::from_millis(40));
        assert_eq!(watches.load(Ordering::SeqCst), 1);
        assert!(!watcher.current().unwrap().metered);
        version.store(1, Ordering::SeqCst);
        let deadline = std::time::Instant::now() + StdDuration::from_secs(2);
        while std::time::Instant::now() < deadline && !watcher.current().unwrap().metered {
            std::thread::sleep(StdDuration::from_millis(20));
        }
        watcher.dispose();
        assert!(watcher.current().unwrap().metered);
    }

    #[test]
    fn the_subscription_is_released_on_dispose_and_dropped_only_once() {
        struct CountedSubscription(Arc<AtomicUsize>);
        impl WatchSubscription for CountedSubscription {
            fn dispose(&self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        let read: ReadFn = Arc::new(|| {
            Ok(NetworkState { metered_by_user: None, metered: false, network_names: vec![] })
        });
        let disposed = Arc::new(AtomicUsize::new(0));
        let d = disposed.clone();
        let watch: WatchFn = Arc::new(move |_| Some(Box::new(CountedSubscription(d.clone()))));
        let watcher = NetworkWatcher::with_watch(read, Some(watch), StdDuration::from_secs(3600));
        assert_eq!(disposed.load(Ordering::SeqCst), 0);
        watcher.dispose();
        assert_eq!(disposed.load(Ordering::SeqCst), 1);
        watcher.dispose();
        assert_eq!(disposed.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_background_notice_is_ignored_after_dispose() {
        let reads = Arc::new(AtomicUsize::new(0));
        let r = reads.clone();
        let read: ReadFn = Arc::new(move || {
            r.fetch_add(1, Ordering::SeqCst);
            Ok(NetworkState { metered_by_user: None, metered: false, network_names: vec![] })
        });
        let notice: Arc<Mutex<Option<NoticeFn>>> = Arc::new(Mutex::new(None));
        let notice_for_watch = notice.clone();
        let watch: WatchFn = Arc::new(move |changed| {
            *notice_for_watch.lock() = Some(changed);
            Some(Box::new(NoSubscription))
        });
        let watcher = NetworkWatcher::with_watch(read, Some(watch), StdDuration::from_secs(3600));
        assert_eq!(reads.load(Ordering::SeqCst), 1);
        watcher.dispose();
        let callback = notice.lock().clone().expect("notice callback");
        callback();
        std::thread::sleep(StdDuration::from_millis(50));
        assert_eq!(reads.load(Ordering::SeqCst), 1);
    }
}
