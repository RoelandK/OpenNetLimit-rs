use super::windivert_address::WinDivertAddress;
use parking_lot::{Condvar, Mutex};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub type PacketBatchSender = Arc<dyn Fn(&[u8], &[WinDivertAddress]) + Send + Sync>;

/// Maximum number of delayed packets queued for one process (both directions together).
pub const MAX_QUEUE_PER_PROCESS: usize = 512;
/// A packet that would wait longer than this is dropped instead.
pub const MAX_DELAY_MS: u64 = 2000;
/// Maximum number of delayed packets sent in a single batched WinDivert SendEx call.
pub const SEND_BATCH_MAX: usize = 64;
/// Initial batch buffer size (512 KB fits 64 full-MTU Ethernet packets or 7+ 64 KB loopback packets).
pub const SEND_BATCH_BUFFER_BYTES: usize = 512 * 1024;
const LANE_COUNT: usize = 2;

#[derive(Clone)]
struct QueuedPacket {
    process_id: u32,
    data: Vec<u8>,
    addr: WinDivertAddress,
    send_at: Instant,
    epoch: i64,
    lane: usize,
}

struct ProcessQueue {
    lanes: [VecDeque<QueuedPacket>; LANE_COUNT],
    in_flight: [i32; LANE_COUNT],
    count: usize,
    last_activity: Instant,
    retired: bool,
}

impl ProcessQueue {
    fn new(now: Instant) -> Self {
        Self {
            lanes: [VecDeque::new(), VecDeque::new()],
            in_flight: [0, 0],
            count: 0,
            last_activity: now,
            retired: false,
        }
    }

    fn has_unsent(&self, lane: usize) -> bool {
        !self.lanes[lane].is_empty() || self.in_flight[lane] > 0
    }
}

struct Inner {
    state: Mutex<State>,
    cv: Condvar,
    total_delayed: AtomicI64,
    total_dropped: AtomicI64,
    total_sent: AtomicI64,
}

struct State {
    queues: HashMap<u32, ProcessQueue>,
    sender: Option<PacketBatchSender>,
    disposed: bool,
    staged_count: usize,
    earliest_staged: Option<Instant>,
    committed_epoch: i64,
    enqueue_seq: u64,
    next_wake: Option<Instant>,
}

/// Delays packets so each app's traffic leaves at its limit, per-direction in-order, and sends
/// due packets in batches. A dedicated pacer thread drains the queues; a staged packet waits
/// until `CommitStaged`, so a packet delayed by microseconds can't overtake one that came before
/// it in the same receive batch.
pub struct PacketScheduler {
    inner: Arc<Inner>,
    pacer: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl PacketScheduler {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Arc::new(Inner {
                state: Mutex::new(State {
                    queues: HashMap::new(),
                    sender: None,
                    disposed: false,
                    staged_count: 0,
                    earliest_staged: None,
                    committed_epoch: 0,
                    enqueue_seq: 0,
                    next_wake: None,
                }),
                cv: Condvar::new(),
                total_delayed: AtomicI64::new(0),
                total_dropped: AtomicI64::new(0),
                total_sent: AtomicI64::new(0),
            }),
            pacer: Mutex::new(None),
        })
    }

    pub fn total_delayed(&self) -> i64 {
        self.inner.total_delayed.load(Ordering::SeqCst)
    }

    pub fn total_dropped(&self) -> i64 {
        self.inner.total_dropped.load(Ordering::SeqCst)
    }

    pub fn total_sent(&self) -> i64 {
        self.inner.total_sent.load(Ordering::SeqCst)
    }

    /// Attaches the sender (the WinDivert handle's batched send) and starts the pacer thread.
    pub fn set_sender(self: &Arc<Self>, sender: PacketBatchSender) -> Result<(), &'static str> {
        let mut handle = self.pacer.lock();
        {
            let mut state = self.inner.state.lock();
            if state.disposed {
                return Err("packet scheduler is disposed");
            }
            state.sender = Some(sender);
        }
        self.inner.cv.notify_all();
        if handle.is_none() {
            let weak = Arc::downgrade(&self.inner);
            let thread = std::thread::Builder::new()
                .name("OpenNetLimit.PacketPacer".to_string())
                .spawn(move || pacer_loop(weak))
                .map_err(|_| "could not start packet pacer thread")?;
            *handle = Some(thread);
        }
        Ok(())
    }

    /// Sends every queued packet right away and lets go of the sender, so the handle can be
    /// closed. `set_sender` attaches the next one.
    pub fn detach(&self) {
        let drained = {
            let mut state = self.inner.state.lock();
            let sender = state.sender.take();
            let packets = drain_all(&mut state);
            state.next_wake = None;
            self.inner.cv.notify_all();
            (sender, packets)
        };
        if let (Some(sender), packets) = drained {
            send_batch(&self.inner, &sender, &packets);
        }
    }

    /// Whether a process's queue can take another packet.
    pub fn has_room(&self, process_id: u32) -> bool {
        let state = self.inner.state.lock();
        state.queues.get(&process_id).is_none_or(|q| q.count < MAX_QUEUE_PER_PROCESS)
    }

    /// Whether a process still has packets waiting, or on their way out, in one direction.
    pub fn has_queued(&self, process_id: u32, is_outbound: bool) -> bool {
        let lane = if is_outbound { 1 } else { 0 };
        let state = self.inner.state.lock();
        state.queues.get(&process_id).is_some_and(|q| q.has_unsent(lane))
    }

    /// Counts a packet the caller dropped instead of queueing.
    pub fn record_drop(&self) {
        self.inner.total_dropped.fetch_add(1, Ordering::SeqCst);
    }

    /// Counts packets the caller lost, such as a reinjection the driver failed.
    pub fn record_drops(&self, count: usize) {
        self.inner.total_dropped.fetch_add(count as i64, Ordering::SeqCst);
    }

    /// Queues a packet to leave after `delay`, to be taken by the pacer as soon as it is due.
    pub fn enqueue(&self, process_id: u32, packet_data: &[u8], addr: &WinDivertAddress, delay: Duration) {
        let send_at = {
            let mut state = self.inner.state.lock();
            if state.disposed {
                self.inner.total_dropped.fetch_add(1, Ordering::SeqCst);
                return;
            }
            match try_add(&self.inner, &mut state, process_id, packet_data, *addr, delay, 0) {
                Some(send_at) => send_at,
                None => return,
            }
        };
        let mut state = self.inner.state.lock();
        state.enqueue_seq = state.enqueue_seq.wrapping_add(1);
        if state.next_wake.is_none_or(|wake| send_at < wake) {
            drop(state);
            self.inner.cv.notify_all();
        }
    }

    /// Like `enqueue`, but the pacer holds the packet until `commit_staged`. Only the packet loop
    /// stages, and it must commit in a finally/drop guard. Packets must be whole IP packets.
    pub fn stage(&self, process_id: u32, packet_data: &[u8], addr: &WinDivertAddress, delay: Duration) {
        let mut state = self.inner.state.lock();
        if state.disposed {
            self.inner.total_dropped.fetch_add(1, Ordering::SeqCst);
            return;
        }
        let epoch = state.committed_epoch + 1;
        if let Some(send_at) = try_add(&self.inner, &mut state, process_id, packet_data, *addr, delay, epoch) {
            state.staged_count += 1;
            state.earliest_staged = Some(match state.earliest_staged {
                Some(earliest) if earliest <= send_at => earliest,
                _ => send_at,
            });
        }
    }

    /// Lets the pacer send what `stage` held, waking it if one is due before its next wake.
    pub fn commit_staged(&self) {
        let mut state = self.inner.state.lock();
        if state.staged_count == 0 {
            return;
        }
        state.earliest_staged = None;
        state.staged_count = 0;
        state.committed_epoch += 1;
        state.enqueue_seq = state.enqueue_seq.wrapping_add(1);
        drop(state);
        self.inner.cv.notify_all();
    }

    /// Drops a process's queue and the packets in it.
    pub fn remove_process(&self, process_id: u32) {
        let mut state = self.inner.state.lock();
        if let Some(queue) = state.queues.remove(&process_id) {
            let queued: usize = queue.lanes.iter().map(|l| l.len()).sum();
            if queued > 0 {
                self.inner.total_dropped.fetch_add(queued as i64, Ordering::SeqCst);
            }
        }
    }

    pub fn dispose(&self) {
        let (sender, packets) = {
            let mut state = self.inner.state.lock();
            if state.disposed {
                return;
            }
            state.disposed = true;
            let sender = state.sender.take();
            let packets = drain_all(&mut state);
            drop(state);
            self.inner.cv.notify_all();
            (sender, packets)
        };
        let handle = self.pacer.lock().take();
        if let Some(handle) = handle {
            if handle.thread().id() != std::thread::current().id() {
                let _ = handle.join();
            }
        }
        if let (Some(sender), packets) = (sender, packets) {
            send_batch(&self.inner, &sender, &packets);
        }
    }
}

impl Drop for PacketScheduler {
    fn drop(&mut self) {
        self.dispose();
    }
}

fn try_add(
    inner: &Inner,
    state: &mut State,
    process_id: u32,
    packet_data: &[u8],
    addr: WinDivertAddress,
    delay: Duration,
    epoch: i64,
) -> Option<Instant> {
    if delay > Duration::from_millis(MAX_DELAY_MS) {
        inner.total_dropped.fetch_add(1, Ordering::SeqCst);
        return None;
    }
    let now = Instant::now();
    let send_at = now + delay;
    let queue = state
        .queues
        .entry(process_id)
        .or_insert_with(|| ProcessQueue::new(now));
    if queue.retired {
        *queue = ProcessQueue::new(now);
    }
    queue.last_activity = now;
    if queue.count >= MAX_QUEUE_PER_PROCESS {
        inner.total_dropped.fetch_add(1, Ordering::SeqCst);
        return None;
    }
    let lane = addr.lane();
    queue.lanes[lane].push_back(QueuedPacket {
        process_id,
        data: packet_data.to_vec(),
        addr,
        send_at,
        epoch,
        lane,
    });
    queue.count += 1;
    inner.total_delayed.fetch_add(1, Ordering::SeqCst);
    Some(send_at)
}

fn drain_all(state: &mut State) -> Vec<QueuedPacket> {
    let mut packets = Vec::new();
    for queue in state.queues.values_mut() {
        for lane in 0..LANE_COUNT {
            while let Some(pkt) = queue.lanes[lane].pop_front() {
                queue.count = queue.count.saturating_sub(1);
                packets.push(pkt);
            }
        }
    }
    packets
}

/// Removes up to one batch of due packets from the queues (marking them in flight) and returns
/// it, plus the earliest future deadline seen. Called with the state lock held.
fn drain_ready_batch(state: &mut State, now: Instant) -> (Vec<QueuedPacket>, Option<Instant>) {
    let committed = state.committed_epoch;
    let mut batch: Vec<QueuedPacket> = Vec::new();
    let mut batch_bytes = 0usize;
    let mut earliest_future: Option<Instant> = None;
    let mut full = false;

    'outer: for queue in state.queues.values_mut() {
        for lane in 0..LANE_COUNT {
            while let Some(head) = queue.lanes[lane].front() {
                // Staged by a batch whose own packets aren't out yet. Its commit wakes the pacer.
                if head.epoch > committed {
                    break;
                }
                if head.send_at > now {
                    earliest_future = Some(match earliest_future {
                        Some(current) if current <= head.send_at => current,
                        _ => head.send_at,
                    });
                    break;
                }
                if batch.len() >= SEND_BATCH_MAX || (batch_bytes + head.data.len() > SEND_BATCH_BUFFER_BYTES && !batch.is_empty()) {
                    full = true;
                    break 'outer;
                }
                let Some(pkt) = queue.lanes[lane].pop_front() else { break };
                queue.count = queue.count.saturating_sub(1);
                queue.in_flight[lane] += 1;
                batch_bytes += pkt.data.len();
                batch.push(pkt);
            }
        }
    }
    if full {
        earliest_future = None;
    }
    (batch, earliest_future)
}

fn pacer_loop(weak: std::sync::Weak<Inner>) {
    loop {
        let Some(inner) = weak.upgrade() else { return };
        let (sender, batch) = {
            let mut state = inner.state.lock();
            loop {
                if state.disposed {
                    return;
                }
                // Packets only leave while a sender is attached; otherwise they wait for one.
                let Some(sender) = state.sender.clone() else {
                    inner.cv.wait(&mut state);
                    continue;
                };
                let now = Instant::now();
                let (batch, earliest_future) = drain_ready_batch(&mut state, now);
                state.next_wake = earliest_future;
                if !batch.is_empty() {
                    break (sender, batch);
                }
                match earliest_future {
                    Some(due) if due > now => {
                        inner.cv.wait_for(&mut state, due - now);
                    }
                    _ => {
                        // Nothing due yet (or what's next is staged): wait for an
                        // enqueue/commit/sender/dispose notice.
                        inner.cv.wait(&mut state);
                    }
                }
            }
        };
        send_batch(&inner, &sender, &batch);
        let mut state = inner.state.lock();
        for pkt in &batch {
            if let Some(queue) = state.queues.get_mut(&pkt.process_id) {
                queue.in_flight[pkt.lane] = (queue.in_flight[pkt.lane] - 1).max(0);
            }
        }
    }
}

/// Sends the batch buffers once. A failed batch is never sent again: the driver injects every
/// packet in a batch it can and fails the call for the ones it couldn't, so a retry put the
/// others on the wire twice.
fn send_batch(inner: &Inner, sender: &PacketBatchSender, batch: &[QueuedPacket]) {
    if batch.is_empty() {
        return;
    }
    let total_bytes: usize = batch.iter().map(|p| p.data.len()).sum();
    let mut bytes = Vec::with_capacity(total_bytes);
    let mut addrs = Vec::with_capacity(batch.len());
    for pkt in batch {
        bytes.extend_from_slice(&pkt.data);
        addrs.push(pkt.addr);
    }
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| sender(&bytes, &addrs)));
    match result {
        Ok(()) => {
            inner.total_sent.fetch_add(batch.len() as i64, Ordering::SeqCst);
        }
        Err(_) => {
            // At least one was lost; the driver doesn't say how many.
            inner.total_sent.fetch_add(batch.len() as i64 - 1, Ordering::SeqCst);
            inner.total_dropped.fetch_add(1, Ordering::SeqCst);
            eprintln!("Sending {} delayed packet(s) failed, so at least one was lost", batch.len());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    fn addr(outbound: bool) -> WinDivertAddress {
        let mut a = WinDivertAddress::default();
        a.set_outbound(outbound);
        a
    }

    struct SentPacket {
        data: Vec<u8>,
        addrs: Vec<WinDivertAddress>,
    }

    fn recording_sender() -> (PacketBatchSender, mpsc::Receiver<SentPacket>) {
        let (tx, rx) = mpsc::channel();
        let sender: PacketBatchSender = Arc::new(move |bytes: &[u8], addrs: &[WinDivertAddress]| {
            let _ = tx.send(SentPacket { data: bytes.to_vec(), addrs: addrs.to_vec() });
        });
        (sender, rx)
    }

    fn wait_for<T>(rx: &mpsc::Receiver<T>, timeout: Duration) -> Option<T> {
        rx.recv_timeout(timeout).ok()
    }

    #[test]
    fn new_scheduler_has_zero_counters_and_constants_are_sane() {
        let scheduler = PacketScheduler::new();
        assert_eq!(scheduler.total_delayed(), 0);
        assert_eq!(scheduler.total_dropped(), 0);
        assert_eq!(scheduler.total_sent(), 0);
        assert!(MAX_QUEUE_PER_PROCESS > 0);
        assert_eq!(MAX_DELAY_MS, 2000);
        scheduler.dispose();
        scheduler.dispose();
        scheduler.detach();
    }

    #[test]
    fn enqueue_exceeding_max_delay_drops() {
        let scheduler = PacketScheduler::new();
        let (tx, _rx) = mpsc::channel::<SentPacket>();
        scheduler
            .set_sender(Arc::new(move |bytes: &[u8], addrs: &[WinDivertAddress]| {
                let _ = tx.send(SentPacket { data: bytes.to_vec(), addrs: addrs.to_vec() });
            }))
            .unwrap();
        scheduler.enqueue(1, &[1, 2, 3], &addr(true), Duration::from_millis(MAX_DELAY_MS + 1));
        assert_eq!(scheduler.total_dropped(), 1);
        assert_eq!(scheduler.total_delayed(), 0);
        scheduler.dispose();
    }

    #[test]
    fn due_packets_are_sent_in_one_batch() {
        let scheduler = PacketScheduler::new();
        let (sender, rx) = recording_sender();
        scheduler.set_sender(sender).unwrap();
        for i in 0..3u8 {
            scheduler.enqueue(1, &[i; 10], &addr(true), Duration::ZERO);
        }
        let sent = wait_for(&rx, Duration::from_secs(2)).expect("batch sent");
        assert_eq!(sent.addrs.len(), 3);
        assert_eq!(sent.data.len(), 30);
        assert_eq!(scheduler.total_delayed(), 3);
        let deadline = Instant::now() + Duration::from_secs(2);
        while scheduler.total_sent() < 3 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(scheduler.total_sent(), 3);
        assert_eq!(scheduler.total_dropped(), 0);
        scheduler.dispose();
    }

    #[test]
    fn earlier_deadline_preempts_longer_scheduled_packet() {
        let scheduler = PacketScheduler::new();
        let (sender, rx) = recording_sender();
        scheduler.set_sender(sender).unwrap();
        scheduler.enqueue(1, &[0xAA], &addr(true), Duration::from_millis(150));
        scheduler.enqueue(1, &[0xBB], &addr(false), Duration::from_millis(20));
        let first = wait_for(&rx, Duration::from_secs(2)).expect("first");
        assert_eq!(first.data, vec![0xBB]);
        let second = wait_for(&rx, Duration::from_secs(2)).expect("second");
        assert_eq!(second.data, vec![0xAA]);
        scheduler.dispose();
    }

    #[test]
    fn staged_packets_wait_for_commit() {
        let scheduler = PacketScheduler::new();
        let (sender, rx) = recording_sender();
        scheduler.set_sender(sender).unwrap();
        scheduler.stage(1, &[1], &addr(true), Duration::from_millis(5));
        assert!(rx.recv_timeout(Duration::from_millis(80)).is_err());
        scheduler.commit_staged();
        let sent = wait_for(&rx, Duration::from_secs(2)).expect("sent after commit");
        assert_eq!(sent.data, vec![1]);
        // An empty commit does nothing.
        scheduler.commit_staged();
        assert!(rx.recv_timeout(Duration::from_millis(30)).is_err());
        scheduler.dispose();
    }

    #[test]
    fn queues_respect_capacity_and_report_per_direction() {
        let scheduler = PacketScheduler::new();
        // No sender attached: packets stay queued.
        for _ in 0..MAX_QUEUE_PER_PROCESS {
            scheduler.enqueue(1, &[0u8; 4], &addr(true), Duration::ZERO);
        }
        assert!(!scheduler.has_room(1));
        assert!(scheduler.has_queued(1, true));
        assert!(!scheduler.has_queued(1, false));
        scheduler.enqueue(1, &[0u8; 4], &addr(true), Duration::ZERO);
        assert_eq!(scheduler.total_dropped(), 1);
        scheduler.remove_process(1);
        assert!(scheduler.has_room(1));
        assert_eq!(scheduler.total_dropped(), 1 + MAX_QUEUE_PER_PROCESS as i64);
        scheduler.dispose();
    }

    #[test]
    fn detach_flushes_queued_packets_immediately() {
        let scheduler = PacketScheduler::new();
        let (sender, rx) = recording_sender();
        scheduler.set_sender(sender).unwrap();
        scheduler.enqueue(1, &[9, 9], &addr(true), Duration::from_secs(1));
        scheduler.enqueue(2, &[8, 8], &addr(false), Duration::from_secs(1));
        let start = Instant::now();
        scheduler.detach();
        assert!(start.elapsed() < Duration::from_millis(500));
        let flushed = wait_for(&rx, Duration::from_secs(1)).expect("flush");
        assert_eq!(flushed.addrs.len(), 2);
        // After detach, newly enqueued packets wait for the next sender.
        scheduler.enqueue(1, &[7], &addr(true), Duration::ZERO);
        assert!(rx.recv_timeout(Duration::from_millis(50)).is_err());
        let (sender2, rx2) = recording_sender();
        scheduler.set_sender(sender2).unwrap();
        let sent = wait_for(&rx2, Duration::from_secs(2)).expect("sent by second sender");
        assert_eq!(sent.data, vec![7]);
        scheduler.dispose();
    }

    #[test]
    fn failed_batch_is_not_retried() {
        let scheduler = PacketScheduler::new();
        let calls = Arc::new(AtomicI64::new(0));
        let c = calls.clone();
        let sender: PacketBatchSender = Arc::new(move |_bytes: &[u8], _addrs: &[WinDivertAddress]| {
            c.fetch_add(1, Ordering::SeqCst);
            panic!("driver failed");
        });
        scheduler.set_sender(sender).unwrap();
        scheduler.enqueue(1, &[1], &addr(true), Duration::ZERO);
        scheduler.enqueue(1, &[2], &addr(true), Duration::ZERO);
        let deadline = Instant::now() + Duration::from_secs(2);
        while scheduler.total_sent() + scheduler.total_dropped() < 2 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(scheduler.total_sent(), 1);
        assert_eq!(scheduler.total_dropped(), 1);
        scheduler.dispose();
    }

    #[test]
    fn a_long_wait_one_way_does_not_hold_up_the_other_direction() {
        let scheduler = PacketScheduler::new();
        let (sender, rx) = recording_sender();
        scheduler.set_sender(sender).unwrap();
        scheduler.enqueue(1, &[0x01], &addr(true), Duration::from_millis(400));
        scheduler.enqueue(1, &[0x02], &addr(false), Duration::from_millis(10));
        let first = wait_for(&rx, Duration::from_secs(2)).expect("first");
        assert_eq!(first.data, vec![0x02]);
        assert!(first.addrs[0].outbound() == false);
        let second = wait_for(&rx, Duration::from_secs(2)).expect("second");
        assert_eq!(second.data, vec![0x01]);
        scheduler.dispose();
    }

    #[test]
    fn record_drop_counts() {
        let scheduler = PacketScheduler::new();
        scheduler.record_drop();
        scheduler.record_drops(4);
        assert_eq!(scheduler.total_dropped(), 5);
        scheduler.dispose();
    }
}
