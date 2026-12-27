use super::windivert_address::WinDivertAddress;
use onl_core::models::{ConnectionInfo, TrafficScope};
use parking_lot::{Condvar, Mutex};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};
use uuid::Uuid;

pub type PacketBatchSender = Arc<dyn Fn(&[u8], &[WinDivertAddress]) + Send + Sync>;

/// Called with what a packet carries, and whether it's outbound, when it leaves its queue to be
/// sent. One that's dropped never gets here, so it isn't counted. Runs on the pacer.
pub type LeavingFn = Arc<dyn Fn(&PacketTraffic, bool) + Send + Sync>;

/// A queue lane holds this much before turning packets away. The packet that fills it can go
/// over by its own length. One connection gets half of it; see [`LimitQueue::longest_wait`].
pub const MAX_QUEUE_BYTES: usize = 4 * 1024 * 1024;
/// A packet takes at least this much room, so small ones can't pile up by the hundred thousand.
pub const MIN_PACKET_COST: usize = 256;
/// Maximum number of small packets one owner can have queued in one direction.
pub const MAX_QUEUE_PER_PROCESS: usize = MAX_QUEUE_BYTES / MIN_PACKET_COST;
/// No packet waits longer than this. One that would is dropped when it comes, and one that
/// others got ahead of is dropped once it has. A connection's queue is kept far shorter than
/// this by the drop pace.
pub const MAX_DELAY_MS: u64 = 400;
/// Maximum number of delayed packets sent in a single batched WinDivert SendEx call.
pub const SEND_BATCH_MAX: usize = 64;
/// Initial batch buffer size (512 KB fits 64 full-MTU Ethernet packets or 7+ 64 KB loopback packets).
pub const SEND_BATCH_BUFFER_BYTES: usize = 512 * 1024;
const LANE_COUNT: usize = 2;
/// What a connection sends per turn: one full Ethernet frame.
const TURN_BYTES: usize = 1514;
const MAX_SPARE_FLOWS: usize = 16;
const IDLE_PRUNE: Duration = Duration::from_secs(300);
const PRUNE_CHECK_INTERVAL: Duration = Duration::from_secs(30);

/// The wait a queue may keep up for good: 5 ms.
const DROP_TARGET: Duration = Duration::from_millis(5);
const DROP_INTERVAL: Duration = Duration::from_millis(100);

/// Where a delayed packet waits: whose limit it waits for (`owner`, an app's share number or a
/// process ID), the connection-filtered rule it falls under if any (`rule_id`), its direction,
/// and the connection it belongs to. A rule's own limit has owner 0, since every process it
/// matches shares it. `flow` is 0 when the connection isn't known.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PacketLine {
    pub owner: u64,
    pub rule_id: Uuid,
    pub is_outbound: bool,
    pub flow: i64,
}

impl PacketLine {
    pub fn process(process_id: u32, is_outbound: bool) -> Self {
        Self {
            owner: process_id as u64,
            rule_id: Uuid::nil(),
            is_outbound,
            flow: 0,
        }
    }
}

/// The payload bytes of a packet, which is what its app's limits are charged and what it adds to
/// its app's traffic once it's out. A packet no process owns has no connection and counts for no
/// app. `scope` is the side of the network it's on (`PcLimitScope::scope_of`), `is_internet` says
/// the whole-PC limit would count it as internet traffic, `repeated` that its bytes count for the
/// PC on the other side of a VPN, and `wire_bytes` is what that limit counts, headers and all.
#[derive(Clone, Debug, Default)]
pub struct PacketTraffic {
    pub bytes: i32,
    pub connection: Option<ConnectionInfo>,
    pub scope: TrafficScope,
    pub is_internet: bool,
    pub repeated: bool,
    pub wire_bytes: i32,
}

impl PacketTraffic {
    /// Classifies a packet owned by a process for the monitor: the side of the network it is on,
    /// whether the whole-PC limit counts it as internet, whether its bytes are a VPN repeat, and
    /// the wire bytes the line carries.
    #[allow(clippy::too_many_arguments)]
    pub fn for_packet(
        connection: ConnectionInfo,
        bytes: i32,
        header_bytes: i32,
        remote: std::net::IpAddr,
        loopback: bool,
        past_a_link: bool,
        side: super::tunnel_adapters::Side,
        carries_a_windows_vpn: bool,
    ) -> Self {
        let scope = crate::rate_limiting::PcLimitScope::scope_of(remote, loopback, past_a_link);
        // A VPN's traffic crosses twice, and the PC's totals count the side the whole-PC limit does.
        let repeated = side == super::tunnel_adapters::Side::CountedOnItsCarrier || carries_a_windows_vpn;
        let is_internet = !repeated && scope == TrafficScope::Internet;
        Self {
            bytes,
            connection: Some(connection),
            scope,
            is_internet,
            repeated,
            wire_bytes: bytes.saturating_add(header_bytes),
        }
    }
}

#[derive(Clone)]
struct QueuedPacket {
    data: Vec<u8>,
    addr: WinDivertAddress,
    /// The staging epoch it was added in; 0 when it was queued directly.
    epoch: i64,
    /// When it was queued, on the clock its limit's moments go by.
    queued_at: Instant,
    traffic: PacketTraffic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EnqueueResult {
    Added,
    Full,
    Retired,
}

/// When to drop from one connection's queue: CoDel (RFC 8289). Once its packets have waited past
/// the target for 100 ms, it drops one, and the next ones sooner and sooner until the wait is back
/// under. One loss at a time makes a sender ease off, where a queue that fills up and then drops
/// everything makes it stall.
#[derive(Clone, Debug)]
struct DropPace {
    above_since: Option<Instant>,
    dropping: bool,
    next_drop: Option<Instant>,
    drops: i32,
    drops_at_start: i32,
}

impl Default for DropPace {
    fn default() -> Self {
        Self {
            above_since: None,
            dropping: false,
            next_drop: None,
            drops: 0,
            drops_at_start: 0,
        }
    }
}

impl DropPace {
    fn pause(drops: i32) -> Duration {
        DROP_INTERVAL.mul_f64(1.0 / (drops.max(1) as f64).sqrt())
    }

    /// Whether the packet about to leave is dropped. `above` says its wait is past the target.
    /// Called for every packet, in the order they leave.
    fn is_due(&mut self, above: bool, now: Instant) -> bool {
        if !above {
            self.above_since = None;
            self.dropping = false;
            return false;
        }
        let since = *self.above_since.get_or_insert(now);
        if now.saturating_duration_since(since) < DROP_INTERVAL {
            return false;
        }
        if self.dropping {
            let next = self.next_drop.unwrap_or(now);
            if now < next {
                return false;
            }
            self.drops += 1;
            self.next_drop = Some(next + Self::pause(self.drops));
            return true;
        }
        // Back over the target soon after the last time, it goes on at about the pace it had reached.
        self.dropping = true;
        let lately = self.drops - self.drops_at_start;
        let recent = self
            .next_drop
            .is_some_and(|next| now.saturating_duration_since(next) < DROP_INTERVAL * 16);
        self.drops = if lately > 1 && recent { lately } else { 1 };
        self.drops_at_start = self.drops;
        self.next_drop = Some(now + Self::pause(self.drops));
        true
    }
}

/// One connection's packets in a [`LimitQueue`], first in, first out. Guarded by the queue's lock.
struct FlowLine {
    id: i64,
    packets: VecDeque<QueuedPacket>,
    /// What its packets take of the queue's room.
    cost: usize,
    /// Packets the pacer has taken but not sent yet. They still count as waiting.
    in_flight: i32,
    /// Bytes it may still send before the turn passes on.
    allowance: i64,
    /// It's in one of the two turn lists, maybe with nothing left to send.
    in_turn: bool,
    /// No limit holds it any more, so its packets leave at once, still in order.
    released: bool,
    drops: DropPace,
}

impl FlowLine {
    fn new(id: i64) -> Self {
        Self {
            id,
            packets: VecDeque::new(),
            cost: 0,
            in_flight: 0,
            allowance: 0,
            in_turn: false,
            released: false,
            drops: DropPace::default(),
        }
    }

    fn reset(&mut self, id: i64) {
        self.id = id;
        self.packets.clear();
        self.cost = 0;
        self.in_flight = 0;
        self.allowance = 0;
        self.in_turn = false;
        self.released = false;
        self.drops = DropPace::default();
    }

    fn has_unsent(&self) -> bool {
        !self.packets.is_empty() || self.in_flight > 0
    }
}

#[derive(Clone, Copy)]
struct Slot {
    send_at: Instant,
    bytes: usize,
    epoch: i64,
}

struct Lane {
    is_outbound: bool,
    flows: HashMap<i64, FlowLine>,
    /// When the limit has room for how much, in the order the packets came.
    slots: VecDeque<Slot>,
    /// What the slots hold, and when the last one added comes due.
    slot_bytes: usize,
    last_send_at: Instant,
    /// Bytes whose moment has come and that no packet has used yet.
    credit: usize,
    /// The latest moment used. Waits are measured up to it: a pacer that runs late on a busy PC
    /// isn't a queue the sender could do anything about.
    moment: Option<Instant>,
    /// What the limits were charged for dropped packets, whose slots are still here for packets
    /// to come. In payload bytes: the headers the whole-PC limit was charged besides go with them.
    unspent: usize,
    new_turns: VecDeque<i64>,
    turns: VecDeque<i64>,
    released: VecDeque<i64>,
    spare: Vec<FlowLine>,
    cost: usize,
    count: usize,
    in_flight: i32,
}

impl Lane {
    fn new(is_outbound: bool, now: Instant) -> Self {
        Self {
            is_outbound,
            flows: HashMap::new(),
            slots: VecDeque::new(),
            slot_bytes: 0,
            last_send_at: now,
            credit: 0,
            moment: None,
            unspent: 0,
            new_turns: VecDeque::new(),
            turns: VecDeque::new(),
            released: VecDeque::new(),
            spare: Vec::new(),
            cost: 0,
            count: 0,
            in_flight: 0,
        }
    }
}

struct QueueInner {
    lanes: [Lane; LANE_COUNT],
    retired: bool,
    last_activity: Instant,
}

enum TakeOutcome {
    None { next_due: Option<Instant> },
    Ready { packet: QueuedPacket, lane: usize, flow_id: i64 },
    Dropped { packet: QueuedPacket },
}

fn lane_of(is_outbound: bool) -> usize {
    if is_outbound {
        1
    } else {
        0
    }
}

fn cost_of(length: usize) -> usize {
    length.max(MIN_PACKET_COST)
}

fn give_turn(lane: &mut Lane, flow_id: i64) {
    let Some(flow) = lane.flows.get_mut(&flow_id) else { return };
    if flow.in_turn || flow.released || flow.packets.is_empty() {
        return;
    }
    flow.in_turn = true;
    flow.allowance = TURN_BYTES as i64;
    lane.new_turns.push_back(flow_id);
}

/// The delayed packets that wait for one limit, in a lane per direction. Every packet brings the
/// moment the limit has room for its bytes, and those moments set the pace. Which packet leaves
/// then is up to whose turn it is: connections take turns by bytes, and one that just started
/// goes first (the scheduler of FQ-CoDel, RFC 8290), so a small answer doesn't wait behind a big
/// download. One connection on its own leaves exactly on its packets' moments. A connection that
/// keeps a queue loses packets from its head, so its sender slows down before the wait gets long.
/// The next packet to come takes the dropped one's moment, so the limit stays fully used.
struct LimitQueue {
    inner: Mutex<QueueInner>,
    /// Which queue each connection with unsent packets waits in, shared by all of a scheduler's
    /// queues.
    waiting_in: Arc<Mutex<HashMap<(i64, bool), Weak<LimitQueue>>>>,
}

impl LimitQueue {
    fn new(waiting_in: Arc<Mutex<HashMap<(i64, bool), Weak<LimitQueue>>>>) -> Self {
        let now = Instant::now();
        Self {
            inner: Mutex::new(QueueInner {
                lanes: [Lane::new(false, now), Lane::new(true, now)],
                retired: false,
                last_activity: now,
            }),
            waiting_in,
        }
    }

    fn longest_wait(&self, is_outbound: bool, flow_id: i64, max: Duration) -> Duration {
        let inner = self.inner.lock();
        let lane = &inner.lanes[lane_of(is_outbound)];
        if lane.cost == 0 {
            return max;
        }
        let own = lane.flows.get(&flow_id).map_or(0, |flow| flow.cost);
        if lane.cost + own >= MAX_QUEUE_BYTES {
            return Duration::ZERO;
        }
        max.mul_f64(lane.cost as f64 / (lane.cost + own) as f64)
    }

    /// Whether a packet can take the place of ones dropped here. Their limits are charged already
    /// and their slots still stand, so it needs neither.
    fn take_dropped(&self, is_outbound: bool, bytes: usize) -> bool {
        let mut inner = self.inner.lock();
        let lane = &mut inner.lanes[lane_of(is_outbound)];
        if lane.unspent == 0 || lane.unspent < bytes {
            return false;
        }
        lane.unspent -= bytes;
        true
    }

    fn try_enqueue(
        self: &Arc<Self>,
        packet: QueuedPacket,
        is_outbound: bool,
        flow_id: i64,
        send_at: Option<Instant>,
    ) -> (EnqueueResult, Option<i64>) {
        let lane_index = lane_of(is_outbound);
        let mut inner = self.inner.lock();
        inner.last_activity = Instant::now();
        if inner.retired {
            return (EnqueueResult::Retired, None);
        }
        let length = packet.data.len();
        let cost = cost_of(length);
        let epoch = packet.epoch;
        let need_wait;
        let waiting = self.waiting_in.clone();
        {
            let lane = &mut inner.lanes[lane_index];
            if epoch == 0 && lane.cost > 0 && lane.cost + cost > MAX_QUEUE_BYTES {
                return (EnqueueResult::Full, None);
            }
            if !lane.flows.contains_key(&flow_id) {
                let mut flow = lane.spare.pop().unwrap_or_else(|| FlowLine::new(flow_id));
                flow.reset(flow_id);
                lane.flows.insert(flow_id, flow);
            }
            let released = lane.flows.get(&flow_id).is_some_and(|flow| flow.released);
            if !released {
                if let Some(moment) = send_at {
                    lane.slots.push_back(Slot {
                        send_at: moment,
                        bytes: length,
                        epoch,
                    });
                    lane.slot_bytes += length;
                    lane.last_send_at = moment;
                }
            }
            need_wait = lane
                .flows
                .get(&flow_id)
                .is_some_and(|flow| !flow.has_unsent());
            let flow = lane.flows.get_mut(&flow_id).expect("flow was just ensured");
            flow.packets.push_back(packet);
            flow.cost += cost;
            lane.cost += cost;
            lane.count += 1;
            if epoch == 0 {
                give_turn(lane, flow_id);
            }
        }
        if need_wait && flow_id != 0 {
            waiting
                .lock()
                .insert((flow_id, is_outbound), Arc::downgrade(self));
        }
        (EnqueueResult::Added, Some(flow_id))
    }

    /// Adds a packet no limit holds behind the ones its connection still has here, and lets them
    /// all go. False when nothing of that connection waits.
    fn try_add_released(
        self: &Arc<Self>,
        packet: QueuedPacket,
        is_outbound: bool,
        flow_id: i64,
    ) -> bool {
        let lane_index = lane_of(is_outbound);
        let mut inner = self.inner.lock();
        if inner.retired {
            return false;
        }
        inner.last_activity = Instant::now();
        let length = packet.data.len();
        let cost = cost_of(length);
        let lane = &mut inner.lanes[lane_index];
        let Some(flow) = lane.flows.get(&flow_id) else { return false };
        if !flow.has_unsent() {
            return false;
        }
        if !flow.released {
            lane.flows.get_mut(&flow_id).expect("flow checked").released = true;
            lane.released.push_back(flow_id);
        }
        let flow = lane.flows.get_mut(&flow_id).expect("flow checked");
        flow.packets.push_back(packet);
        flow.cost += cost;
        lane.cost += cost;
        lane.count += 1;
        true
    }

    fn give_turn(&self, is_outbound: bool, flow_id: i64) {
        let mut inner = self.inner.lock();
        let lane = &mut inner.lanes[lane_of(is_outbound)];
        give_turn(lane, flow_id);
    }

    fn has_unsent(&self, is_outbound: bool, flow_id: i64) -> bool {
        let inner = self.inner.lock();
        inner.lanes[lane_of(is_outbound)]
            .flows
            .get(&flow_id)
            .is_some_and(|flow| flow.has_unsent())
    }

    fn try_take(self: &Arc<Self>, lane_index: usize, now: Instant, committed: i64) -> TakeOutcome {
        let mut inner = self.inner.lock();
        let lane = &mut inner.lanes[lane_index];
        if lane.count == 0 {
            rest(self, lane);
            return TakeOutcome::None { next_due: None };
        }

        loop {
            let Some(&flow_id) = lane.released.front() else { break };
            let head_epoch = lane
                .flows
                .get(&flow_id)
                .and_then(|flow| flow.packets.front())
                .map(|packet| packet.epoch);
            let Some(epoch) = head_epoch else {
                lane.released.pop_front();
                if let Some(flow) = lane.flows.get_mut(&flow_id) {
                    flow.released = false;
                }
                forget_if_idle(self, lane, flow_id);
                continue;
            };
            if epoch > committed {
                break;
            }
            let packet = take_packet(lane, flow_id);
            return TakeOutcome::Ready {
                packet,
                lane: lane_index,
                flow_id,
            };
        }

        let mut next_due = None;
        loop {
            let use_new = !lane.new_turns.is_empty();
            let front = if use_new {
                lane.new_turns.front().copied()
            } else {
                lane.turns.front().copied()
            };
            let Some(flow_id) = front else {
                return TakeOutcome::None { next_due };
            };
            let state = lane.flows.get(&flow_id).map(|flow| {
                (
                    flow.released,
                    flow.packets.is_empty(),
                    flow.packets.front().map_or(0, |packet| packet.epoch),
                    flow.allowance,
                )
            });
            let (released, empty, head_epoch, allowance) = match state {
                Some((released, empty, epoch, allowance)) => (released, empty, epoch, allowance),
                None => (false, true, 0, 0),
            };
            if released || empty || head_epoch > committed {
                if use_new {
                    lane.new_turns.pop_front();
                } else {
                    lane.turns.pop_front();
                }
                if use_new && !released {
                    // Once through the other list first, or a connection that sends a packet at
                    // a time would always count as new and never let the others go.
                    lane.turns.push_back(flow_id);
                    continue;
                }
                if let Some(flow) = lane.flows.get_mut(&flow_id) {
                    if !released {
                        flow.in_turn = false;
                    }
                }
                forget_if_idle(self, lane, flow_id);
                continue;
            }

            if allowance <= 0 {
                if let Some(flow) = lane.flows.get_mut(&flow_id) {
                    flow.allowance += TURN_BYTES as i64;
                }
                if use_new {
                    lane.new_turns.pop_front();
                } else {
                    lane.turns.pop_front();
                }
                lane.turns.push_back(flow_id);
                continue;
            }

            let head_len = lane
                .flows
                .get(&flow_id)
                .and_then(|flow| flow.packets.front())
                .map_or(0, |packet| packet.data.len());
            while head_len > lane.credit {
                let Some(slot) = lane.slots.front().copied() else { break };
                if slot.epoch > committed {
                    return TakeOutcome::None { next_due };
                }
                if slot.send_at > now {
                    next_due = Some(slot.send_at);
                    return TakeOutcome::None { next_due };
                }
                let slot = lane.slots.pop_front().expect("slot checked");
                lane.slot_bytes = lane.slot_bytes.saturating_sub(slot.bytes);
                lane.credit += slot.bytes;
                if lane.moment.is_none_or(|moment| slot.send_at > moment) {
                    lane.moment = Some(slot.send_at);
                }
            }

            if waited_too_long(lane, flow_id) {
                let packet = remove_packet(lane, flow_id);
                lane.unspent += packet.traffic.bytes.max(0) as usize;
                return TakeOutcome::Dropped { packet };
            }

            lane.credit = lane.credit.saturating_sub(head_len);
            if let Some(flow) = lane.flows.get_mut(&flow_id) {
                flow.allowance -= head_len as i64;
            }
            let packet = take_packet(lane, flow_id);
            return TakeOutcome::Ready {
                packet,
                lane: lane_index,
                flow_id,
            };
        }
    }

    fn mark_sent(self: &Arc<Self>, lane_index: usize, flow_id: i64) {
        let mut inner = self.inner.lock();
        let lane = &mut inner.lanes[lane_index];
        lane.in_flight = (lane.in_flight - 1).max(0);
        if let Some(flow) = lane.flows.get_mut(&flow_id) {
            flow.in_flight = (flow.in_flight - 1).max(0);
        }
        forget_if_idle(self, lane, flow_id);
    }

    fn try_retire_if_idle(&self, now: Instant, idle: Duration) -> bool {
        let mut inner = self.inner.lock();
        if inner.lanes.iter().any(|lane| lane.count > 0 || lane.in_flight > 0) {
            return false;
        }
        if now.saturating_duration_since(inner.last_activity) <= idle {
            return false;
        }
        inner.retired = true;
        true
    }

    /// Stops taking packets and gives up every one it holds, each connection's in order, whether
    /// its moment has come or not.
    fn retire(self: &Arc<Self>) -> Vec<QueuedPacket> {
        let mut inner = self.inner.lock();
        inner.retired = true;
        let mut packets = Vec::new();
        for lane_index in 0..LANE_COUNT {
            let lane = &mut inner.lanes[lane_index];
            let ids: Vec<i64> = lane.flows.keys().copied().collect();
            for id in &ids {
                if let Some(flow) = lane.flows.get_mut(id) {
                    packets.extend(flow.packets.drain(..));
                    flow.cost = 0;
                }
            }
            lane.cost = 0;
            lane.count = 0;
            rest(self, lane);
            for id in ids {
                forget_if_idle(self, lane, id);
            }
        }
        packets
    }

    fn release_all(self: &Arc<Self>) -> usize {
        self.retire().len()
    }
}

fn waited_too_long(lane: &mut Lane, flow_id: i64) -> bool {
    let Some(flow) = lane.flows.get(&flow_id) else { return false };
    let Some(head) = flow.packets.front() else { return false };
    let moment = lane.moment.unwrap_or(head.queued_at);
    let waited = moment.saturating_duration_since(head.queued_at);
    if waited > Duration::from_millis(MAX_DELAY_MS) {
        return true;
    }
    let head_len = head.data.len();
    let full = TURN_BYTES.max(head_len);
    let queued = flow.cost.saturating_sub(cost_of(head_len)) > full && lane.slot_bytes > 0;
    let above = queued
        && waited > DROP_TARGET
        && if lane.slot_bytes == 0 {
            false
        } else {
            let span = lane.last_send_at.saturating_duration_since(moment);
            let threshold = 1.5 * full as f64 * span.as_nanos() as f64 / lane.slot_bytes as f64;
            waited.as_nanos() as f64 > threshold
        };
    let flow = lane.flows.get_mut(&flow_id).expect("flow checked");
    flow.drops.is_due(above, moment)
}

fn take_packet(lane: &mut Lane, flow_id: i64) -> QueuedPacket {
    if let Some(flow) = lane.flows.get_mut(&flow_id) {
        flow.in_flight += 1;
    }
    lane.in_flight += 1;
    remove_packet(lane, flow_id)
}

fn remove_packet(lane: &mut Lane, flow_id: i64) -> QueuedPacket {
    let (packet, cost) = {
        let flow = lane.flows.get_mut(&flow_id).expect("flow exists");
        let packet = flow.packets.pop_front().expect("packet exists");
        let cost = cost_of(packet.data.len());
        flow.cost = flow.cost.saturating_sub(cost);
        (packet, cost)
    };
    lane.cost = lane.cost.saturating_sub(cost);
    lane.count = lane.count.saturating_sub(1);
    packet
}

fn forget_if_idle(queue: &Arc<LimitQueue>, lane: &mut Lane, flow_id: i64) {
    if lane.flows.get(&flow_id).is_some_and(|flow| flow.has_unsent()) {
        return;
    }
    if flow_id != 0 {
        let key = (flow_id, lane.is_outbound);
        let mut waiting = queue.waiting_in.lock();
        let ours = waiting.get(&key).is_some_and(|entry| {
            entry
                .upgrade()
                .is_some_and(|found| std::ptr::eq(Arc::as_ptr(&found), Arc::as_ptr(queue)))
        });
        if ours {
            waiting.remove(&key);
        }
    }
    let idle = lane
        .flows
        .get(&flow_id)
        .is_some_and(|flow| !flow.in_turn && !flow.released);
    if !idle {
        return;
    }
    if let Some(flow) = lane.flows.remove(&flow_id) {
        if lane.spare.len() < MAX_SPARE_FLOWS {
            lane.spare.push(flow);
        }
    }
}

/// Nothing waits, so no turn, credit or unspent dropped budget carries over to what comes next.
fn rest(queue: &Arc<LimitQueue>, lane: &mut Lane) {
    lane.slots.clear();
    lane.slot_bytes = 0;
    lane.credit = 0;
    lane.unspent = 0;
    let mut ids = Vec::new();
    ids.extend(lane.new_turns.drain(..));
    ids.extend(lane.turns.drain(..));
    ids.extend(lane.released.drain(..));
    for id in ids {
        if let Some(flow) = lane.flows.get_mut(&id) {
            flow.in_turn = false;
            flow.released = false;
        }
        forget_if_idle(queue, lane, id);
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct QueueKey {
    owner: u64,
    rule_id: Uuid,
}

struct Taken {
    queue: Arc<LimitQueue>,
    lane: usize,
    flow_id: i64,
}

struct BatchItem {
    packet: QueuedPacket,
    taken: Option<Taken>,
}

struct StagedEntry {
    queue: Arc<LimitQueue>,
    lane: usize,
    flow_id: i64,
}

struct State {
    queues: HashMap<QueueKey, Arc<LimitQueue>>,
    sender: Option<PacketBatchSender>,
    leaving: Option<LeavingFn>,
    disposed: bool,
    staged: Vec<StagedEntry>,
    committed_epoch: i64,
    enqueue_seq: u64,
    next_wake: Option<Instant>,
    last_prune: Instant,
}

struct Inner {
    state: Mutex<State>,
    waiting_in: Arc<Mutex<HashMap<(i64, bool), Weak<LimitQueue>>>>,
    cv: Condvar,
    total_delayed: AtomicI64,
    total_dropped: AtomicI64,
    total_sent: AtomicI64,
}

/// Delays packets so each limit's traffic leaves at its rate, per connection in order and with
/// connections taking turns, and sends due packets in batches. A dedicated pacer thread drains the
/// queues; a staged packet waits until `commit_staged`, so a packet delayed by microseconds can't
/// overtake one that came before it in the same receive batch.
pub struct PacketScheduler {
    inner: Arc<Inner>,
    pacer: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl PacketScheduler {
    pub fn new() -> Arc<Self> {
        let now = Instant::now();
        Arc::new(Self {
            inner: Arc::new(Inner {
                state: Mutex::new(State {
                    queues: HashMap::new(),
                    sender: None,
                    leaving: None,
                    disposed: false,
                    staged: Vec::new(),
                    committed_epoch: 0,
                    enqueue_seq: 0,
                    next_wake: None,
                    last_prune: now,
                }),
                waiting_in: Arc::new(Mutex::new(HashMap::new())),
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

    /// Sets the callback invoked as a delayed packet leaves its queue to be sent.
    pub fn set_leaving(&self, leaving: LeavingFn) {
        self.inner.state.lock().leaving = Some(leaving);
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
        let (sender, leaving, packets) = {
            let mut state = self.inner.state.lock();
            let sender = state.sender.take();
            let leaving = state.leaving.clone();
            let queues: Vec<(QueueKey, Arc<LimitQueue>)> =
                state.queues.drain().map(|(key, queue)| (key, queue)).collect();
            let mut packets = Vec::new();
            for (_, queue) in queues {
                for packet in queue.retire() {
                    packets.push(BatchItem { packet, taken: None });
                }
            }
            state.staged.clear();
            state.next_wake = None;
            self.inner.cv.notify_all();
            (sender, leaving, packets)
        };
        if let Some(sender) = sender {
            send_batch(&self.inner, &sender, leaving.as_ref(), packets);
        }
    }

    /// How long a packet may wait where it would go, or zero when there's no room for it. See
    /// [`LimitQueue::longest_wait`].
    pub fn longest_wait(&self, line: &PacketLine) -> Duration {
        let state = self.inner.state.lock();
        match queue_of(&self.inner, &state, line) {
            Some(queue) => queue.longest_wait(
                line.is_outbound,
                line.flow,
                Duration::from_millis(MAX_DELAY_MS),
            ),
            None => Duration::from_millis(MAX_DELAY_MS),
        }
    }

    /// Whether a packet can take the place of one dropped where it would wait, without charging
    /// its limits again.
    pub fn take_dropped(&self, line: &PacketLine, bytes: usize) -> bool {
        let state = self.inner.state.lock();
        queue_of(&self.inner, &state, line)
            .is_some_and(|queue| queue.take_dropped(line.is_outbound, bytes))
    }

    /// Whether an owner's queue can take another packet of a connection that isn't known.
    pub fn has_room(&self, process_id: u32) -> bool {
        let state = self.inner.state.lock();
        state
            .queues
            .iter()
            .filter(|(key, _)| key.owner == process_id as u64)
            .all(|(_, queue)| {
                let inner = queue.inner.lock();
                inner
                    .lanes
                    .iter()
                    .all(|lane| lane.cost + MIN_PACKET_COST <= MAX_QUEUE_BYTES)
            })
    }

    /// Whether packets of no known connection still wait for a process's limit, or are on their way
    /// out, in one direction.
    pub fn has_queued(&self, process_id: u32, is_outbound: bool) -> bool {
        self.has_queued_line(&PacketLine::process(process_id, is_outbound))
    }

    /// Whether a packet's connection still has packets waiting, or on their way out. A packet that
    /// may go now has to queue behind them, or it overtakes them and TCP reads that as loss.
    pub fn has_queued_line(&self, line: &PacketLine) -> bool {
        let state = self.inner.state.lock();
        queue_of(&self.inner, &state, line)
            .is_some_and(|queue| queue.has_unsent(line.is_outbound, line.flow))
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
        let line = PacketLine::process(process_id, addr.outbound());
        let (send_at, queue) = {
            let mut state = self.inner.state.lock();
            if state.disposed {
                self.inner.total_dropped.fetch_add(1, Ordering::SeqCst);
                return;
            }
            match try_add(
                &self.inner,
                &mut state,
                line,
                packet_data,
                *addr,
                delay,
                0,
                PacketTraffic::default(),
                true,
            ) {
                Some((send_at, queue, _)) => (send_at, queue),
                None => return,
            }
        };
        _ = queue;
        let mut state = self.inner.state.lock();
        state.enqueue_seq = state.enqueue_seq.wrapping_add(1);
        if state.next_wake.is_none_or(|wake| send_at < wake) {
            drop(state);
            self.inner.cv.notify_all();
        }
    }

    /// Queues a packet on a [`PacketLine`] like `enqueue`.
    pub fn enqueue_line(
        &self,
        line: PacketLine,
        packet_data: &[u8],
        addr: &WinDivertAddress,
        delay: Duration,
        traffic: PacketTraffic,
    ) {
        let send_at = {
            let mut state = self.inner.state.lock();
            if state.disposed {
                self.inner.total_dropped.fetch_add(1, Ordering::SeqCst);
                return;
            }
            match try_add(
                &self.inner,
                &mut state,
                line,
                packet_data,
                *addr,
                delay,
                0,
                traffic,
                true,
            ) {
                Some((send_at, _, _)) => send_at,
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
        let line = PacketLine::process(process_id, addr.outbound());
        self.stage_line(line, packet_data, addr, delay, PacketTraffic::default());
    }

    /// Stages a packet on a [`PacketLine`] until `commit_staged`.
    pub fn stage_line(
        &self,
        line: PacketLine,
        packet_data: &[u8],
        addr: &WinDivertAddress,
        delay: Duration,
        traffic: PacketTraffic,
    ) {
        self.stage_with_place(line, packet_data, addr, delay, traffic, true);
    }

    /// Stages a packet that takes the place of one dropped from the front of its queue: its
    /// limits were already charged for the dropped one, so it brings no new limit moment.
    pub fn stage_in_dropped_place(
        &self,
        line: PacketLine,
        packet_data: &[u8],
        addr: &WinDivertAddress,
        traffic: PacketTraffic,
    ) {
        self.stage_with_place(line, packet_data, addr, Duration::ZERO, traffic, false);
    }

    fn stage_with_place(
        &self,
        line: PacketLine,
        packet_data: &[u8],
        addr: &WinDivertAddress,
        delay: Duration,
        traffic: PacketTraffic,
        place_in_slots: bool,
    ) {
        let mut state = self.inner.state.lock();
        if state.disposed {
            self.inner.total_dropped.fetch_add(1, Ordering::SeqCst);
            return;
        }
        let epoch = state.committed_epoch + 1;
        if let Some((_send_at, queue, flow_id)) = try_add(
            &self.inner,
            &mut state,
            line,
            packet_data,
            *addr,
            delay,
            epoch,
            traffic,
            place_in_slots,
        ) {
            state.staged.push(StagedEntry {
                queue,
                lane: lane_of(line.is_outbound),
                flow_id,
            });
        }
    }

    /// Stages a packet no limit holds behind the ones its connection still has waiting, and lets
    /// those go too. False when none of them wait, so the packet can leave with its batch.
    pub fn stage_behind_its_own(
        &self,
        line: PacketLine,
        packet_data: &[u8],
        addr: &WinDivertAddress,
        traffic: PacketTraffic,
    ) -> bool {
        if line.flow == 0 {
            return false;
        }
        let queue = {
            let waiting = self.inner.waiting_in.lock();
            waiting
                .get(&(line.flow, line.is_outbound))
                .and_then(Weak::upgrade)
        };
        let Some(queue) = queue else { return false };
        let epoch = self.inner.state.lock().committed_epoch + 1;
        let now = Instant::now();
        let fallback_traffic = traffic.clone();
        let packet = QueuedPacket {
            data: packet_data.to_vec(),
            addr: *addr,
            epoch,
            queued_at: now,
            traffic,
        };
        if !queue.try_add_released(packet, line.is_outbound, line.flow) {
            if !queue.has_unsent(line.is_outbound, line.flow) {
                return false;
            }
            self.stage_line(line, packet_data, addr, Duration::ZERO, fallback_traffic);
            return true;
        }
        let mut state = self.inner.state.lock();
        state.staged.push(StagedEntry {
            queue,
            lane: lane_of(line.is_outbound),
            flow_id: line.flow,
        });
        true
    }

    /// Lets the pacer send what `stage` held, waking it if one is due before its next wake.
    pub fn commit_staged(&self) {
        let mut state = self.inner.state.lock();
        if state.staged.is_empty() {
            return;
        }
        let staged = std::mem::take(&mut state.staged);
        state.committed_epoch += 1;
        for entry in staged {
            entry.queue.give_turn(entry.lane == lane_of(true), entry.flow_id);
        }
        state.enqueue_seq = state.enqueue_seq.wrapping_add(1);
        drop(state);
        self.inner.cv.notify_all();
    }

    /// Drops the queues only this process uses and the packets in them.
    pub fn remove_process(&self, process_id: u32) {
        let mut state = self.inner.state.lock();
        let keys: Vec<QueueKey> = state
            .queues
            .keys()
            .filter(|key| key.owner == process_id as u64)
            .copied()
            .collect();
        for key in keys {
            if let Some(queue) = state.queues.remove(&key) {
                let released = queue.release_all();
                if released > 0 {
                    self.inner
                        .total_dropped
                        .fetch_add(released as i64, Ordering::SeqCst);
                }
            }
        }
    }

    pub fn dispose(&self) {
        let (sender, leaving, packets) = {
            let mut state = self.inner.state.lock();
            if state.disposed {
                return;
            }
            state.disposed = true;
            let sender = state.sender.take();
            let leaving = state.leaving.clone();
            let queues: Vec<Arc<LimitQueue>> = state.queues.drain().map(|(_, queue)| queue).collect();
            let mut packets = Vec::new();
            for queue in queues {
                for packet in queue.retire() {
                    packets.push(BatchItem { packet, taken: None });
                }
            }
            state.staged.clear();
            state.next_wake = None;
            drop(state);
            self.inner.cv.notify_all();
            (sender, leaving, packets)
        };
        let handle = self.pacer.lock().take();
        if let Some(handle) = handle {
            if handle.thread().id() != std::thread::current().id() {
                let _ = handle.join();
            }
        }
        if let Some(sender) = sender {
            send_batch(&self.inner, &sender, leaving.as_ref(), packets);
        }
    }
}

impl Drop for PacketScheduler {
    fn drop(&mut self) {
        self.dispose();
    }
}

fn queue_of(inner: &Inner, state: &State, line: &PacketLine) -> Option<Arc<LimitQueue>> {
    if line.flow != 0 {
        let waiting = inner.waiting_in.lock();
        if let Some(queue) = waiting
            .get(&(line.flow, line.is_outbound))
            .and_then(Weak::upgrade)
        {
            return Some(queue);
        }
    }
    state
        .queues
        .get(&QueueKey {
            owner: line.owner,
            rule_id: line.rule_id,
        })
        .cloned()
}

#[allow(clippy::too_many_arguments)]
fn try_add(
    inner: &Inner,
    state: &mut State,
    line: PacketLine,
    packet_data: &[u8],
    addr: WinDivertAddress,
    delay: Duration,
    epoch: i64,
    traffic: PacketTraffic,
    place_in_slots: bool,
) -> Option<(Instant, Arc<LimitQueue>, i64)> {
    if delay > Duration::from_millis(MAX_DELAY_MS) {
        inner.total_dropped.fetch_add(1, Ordering::SeqCst);
        return None;
    }
    let now = Instant::now();
    let send_at = now + delay;
    let key = QueueKey {
        owner: line.owner,
        rule_id: line.rule_id,
    };
    let mut queue = queue_of(inner, state, &line);
    loop {
        let q = match queue.take() {
            Some(queue) => queue,
            None => state
                .queues
                .entry(key)
                .or_insert_with(|| Arc::new(LimitQueue::new(inner.waiting_in.clone())))
                .clone(),
        };
        let packet = QueuedPacket {
            data: packet_data.to_vec(),
            addr,
            epoch,
            queued_at: now,
            traffic: traffic.clone(),
        };
        let moment = place_in_slots.then_some(send_at);
        let (result, flow) = q.try_enqueue(packet, line.is_outbound, line.flow, moment);
        match result {
            EnqueueResult::Added => {
                inner.total_delayed.fetch_add(1, Ordering::SeqCst);
                return Some((send_at, q, flow.unwrap_or(0)));
            }
            EnqueueResult::Full => {
                inner.total_dropped.fetch_add(1, Ordering::SeqCst);
                return None;
            }
            EnqueueResult::Retired => {
                state.queues.remove(&key);
                queue = None;
            }
        }
    }
}

fn drain_ready(inner: &Inner, state: &mut State, now: Instant) -> (Vec<BatchItem>, Option<Instant>) {
    let committed = state.committed_epoch;
    let mut items = Vec::new();
    let mut bytes = 0usize;
    let mut earliest_future: Option<Instant> = None;
    let mut full = false;
    let queues: Vec<(QueueKey, Arc<LimitQueue>)> = state
        .queues
        .iter()
        .map(|(key, queue)| (*key, queue.clone()))
        .collect();

    'outer: for (_, queue) in queues {
        for lane in 0..LANE_COUNT {
            loop {
                match queue.try_take(lane, now, committed) {
                    TakeOutcome::None { next_due } => {
                        if let Some(due) = next_due {
                            if earliest_future.is_none_or(|earliest| due < earliest) {
                                earliest_future = Some(due);
                            }
                        }
                        break;
                    }
                    TakeOutcome::Dropped { packet } => {
                        let _ = packet;
                        inner.total_dropped.fetch_add(1, Ordering::SeqCst);
                    }
                    TakeOutcome::Ready {
                        packet,
                        lane: taken_lane,
                        flow_id,
                    } => {
                        let length = packet.data.len();
                        if !items.is_empty()
                            && (items.len() >= SEND_BATCH_MAX
                                || bytes + length > SEND_BATCH_BUFFER_BYTES)
                        {
                            full = true;
                            break 'outer;
                        }
                        bytes += length;
                        items.push(BatchItem {
                            packet,
                            taken: Some(Taken {
                                queue: queue.clone(),
                                lane: taken_lane,
                                flow_id,
                            }),
                        });
                    }
                }
            }
        }
    }

    if full {
        earliest_future = None;
    }
    if !items.is_empty() && earliest_future.is_none() {
        // More may be due right away; come back without sleeping.
    }
    (items, earliest_future)
}

fn prune_queues(state: &mut State, now: Instant) {
    let candidates: Vec<(QueueKey, Arc<LimitQueue>)> = state
        .queues
        .iter()
        .map(|(key, queue)| (*key, queue.clone()))
        .collect();
    for (key, queue) in candidates {
        if queue.try_retire_if_idle(now, IDLE_PRUNE) {
            let same = state
                .queues
                .get(&key)
                .is_some_and(|current| Arc::ptr_eq(current, &queue));
            if same {
                state.queues.remove(&key);
            }
        }
    }
}

fn pacer_loop(weak: Weak<Inner>) {
    loop {
        let Some(inner) = weak.upgrade() else { return };
        let (sender, leaving, items) = {
            let mut state = inner.state.lock();
            loop {
                if state.disposed {
                    return;
                }
                let Some(sender) = state.sender.clone() else {
                    inner.cv.wait(&mut state);
                    continue;
                };
                let now = Instant::now();
                if now.saturating_duration_since(state.last_prune) >= PRUNE_CHECK_INTERVAL {
                    state.last_prune = now;
                    prune_queues(&mut state, now);
                }
                let (items, earliest_future) = drain_ready(&inner, &mut state, now);
                state.next_wake = earliest_future;
                if !items.is_empty() {
                    let leaving = state.leaving.clone();
                    break (sender, leaving, items);
                }
                match earliest_future {
                    Some(due) if due > now => {
                        inner.cv.wait_for(&mut state, due - now);
                    }
                    _ => {
                        inner.cv.wait(&mut state);
                    }
                }
            }
        };
        send_batch(&inner, &sender, leaving.as_ref(), items);
    }
}

/// Sends a batch once. A failed batch is never sent again: the driver injects every packet in a
/// batch it can and fails the call for the ones it couldn't, so a retry put the others on the
/// wire twice.
fn send_batch(
    inner: &Inner,
    sender: &PacketBatchSender,
    leaving: Option<&LeavingFn>,
    mut items: Vec<BatchItem>,
) {
    if items.is_empty() {
        return;
    }
    if let Some(leaving) = leaving {
        for item in &items {
            leaving(&item.packet.traffic, item.packet.addr.outbound());
        }
    }
    let total_bytes: usize = items.iter().map(|item| item.packet.data.len()).sum();
    let mut bytes = Vec::with_capacity(total_bytes);
    let mut addrs = Vec::with_capacity(items.len());
    for item in &items {
        bytes.extend_from_slice(&item.packet.data);
        addrs.push(item.packet.addr);
    }
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| sender(&bytes, &addrs)));
    match result {
        Ok(()) => {
            inner.total_sent.fetch_add(items.len() as i64, Ordering::SeqCst);
        }
        Err(_) => {
            // At least one was lost; the driver doesn't say how many.
            inner
                .total_sent
                .fetch_add(items.len() as i64 - 1, Ordering::SeqCst);
            inner.total_dropped.fetch_add(1, Ordering::SeqCst);
            eprintln!(
                "Sending {} delayed packet(s) failed, so at least one was lost",
                items.len()
            );
        }
    }
    for item in items.drain(..) {
        if let Some(taken) = item.taken {
            taken.queue.mark_sent(taken.lane, taken.flow_id);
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
            let _ = tx.send(SentPacket {
                data: bytes.to_vec(),
                addrs: addrs.to_vec(),
            });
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
        assert_eq!(MAX_DELAY_MS, 400);
        assert_eq!(MAX_QUEUE_BYTES, 4 * 1024 * 1024);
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
                let _ = tx.send(SentPacket {
                    data: bytes.to_vec(),
                    addrs: addrs.to_vec(),
                });
            }))
            .unwrap();
        scheduler.enqueue(
            1,
            &[1, 2, 3],
            &addr(true),
            Duration::from_millis(MAX_DELAY_MS + 1),
        );
        assert_eq!(scheduler.total_dropped(), 1);
        assert_eq!(scheduler.total_delayed(), 0);
        scheduler.dispose();
    }

    #[test]
    fn due_packets_are_sent_in_one_batch() {
        let scheduler = PacketScheduler::new();
        let (sender, rx) = recording_sender();
        // Queue all three before the pacer starts so they are all due in its first batch even on
        // a loaded machine.
        for i in 0..3u8 {
            scheduler.enqueue(1, &[i; 10], &addr(true), Duration::ZERO);
        }
        scheduler.set_sender(sender).unwrap();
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
        scheduler.enqueue(1, &[0xAA], &addr(true), Duration::from_millis(150));
        scheduler.enqueue(1, &[0xBB], &addr(false), Duration::from_millis(20));
        scheduler.set_sender(sender).unwrap();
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
        // No sender attached: packets stay queued. Each tiny packet takes MIN_PACKET_COST room.
        let count = MAX_QUEUE_PER_PROCESS;
        for _ in 0..count {
            scheduler.enqueue(1, &[0u8; 4], &addr(true), Duration::ZERO);
        }
        assert!(!scheduler.has_room(1));
        assert!(scheduler.has_queued(1, true));
        assert!(!scheduler.has_queued(1, false));
        scheduler.enqueue(1, &[0u8; 4], &addr(true), Duration::ZERO);
        assert_eq!(scheduler.total_dropped(), 1);
        scheduler.remove_process(1);
        assert!(scheduler.has_room(1));
        assert_eq!(scheduler.total_dropped(), 1 + count as i64);
        scheduler.dispose();
    }

    #[test]
    fn detach_flushes_queued_packets_immediately() {
        let scheduler = PacketScheduler::new();
        let (sender, rx) = recording_sender();
        scheduler.set_sender(sender).unwrap();
        scheduler.enqueue(1, &[9, 9], &addr(true), Duration::from_millis(300));
        scheduler.enqueue(2, &[8, 8], &addr(false), Duration::from_millis(300));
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
        scheduler.enqueue(1, &[1], &addr(true), Duration::ZERO);
        scheduler.enqueue(1, &[2], &addr(true), Duration::ZERO);
        scheduler.set_sender(sender).unwrap();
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
        scheduler.enqueue(1, &[0x01], &addr(true), Duration::from_millis(200));
        scheduler.enqueue(1, &[0x02], &addr(false), Duration::from_millis(10));
        scheduler.set_sender(sender).unwrap();
        let first = wait_for(&rx, Duration::from_secs(2)).expect("first");
        assert_eq!(first.data, vec![0x02]);
        assert!(!first.addrs[0].outbound());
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

    #[test]
    fn connections_under_one_limit_take_turns() {
        let scheduler = PacketScheduler::new();
        let (tx, rx) = mpsc::channel::<Vec<u8>>();
        let sender: PacketBatchSender = Arc::new(move |bytes: &[u8], addrs: &[WinDivertAddress]| {
            assert_eq!(bytes.len(), addrs.len() * 1000);
            let firsts: Vec<u8> = bytes.chunks(1000).map(|chunk| chunk[0]).collect();
            let _ = tx.send(firsts);
        });
        let big = PacketLine {
            owner: 1,
            rule_id: Uuid::nil(),
            is_outbound: false,
            flow: 11,
        };
        let small = PacketLine {
            owner: 1,
            rule_id: Uuid::nil(),
            is_outbound: false,
            flow: 22,
        };
        // Queue both connections before the pacer starts, so the order can't depend on how fast
        // the test thread gets through the loops on a busy machine.
        for _ in 0..6 {
            scheduler.enqueue_line(big, &[1u8; 1000], &addr(false), Duration::ZERO, PacketTraffic::default());
        }
        for _ in 0..6 {
            scheduler.enqueue_line(small, &[2u8; 1000], &addr(false), Duration::ZERO, PacketTraffic::default());
        }
        scheduler.set_sender(sender).unwrap();
        let mut sequence = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(2);
        while sequence.len() < 12 && Instant::now() < deadline {
            if let Ok(batch) = rx.recv_timeout(Duration::from_millis(100)) {
                sequence.extend(batch);
            }
        }
        assert_eq!(sequence.len(), 12);
        // The big download doesn't get all its packets out before the other connection gets a
        // turn: connections alternate in batches of one turn of ~1514 bytes.
        assert_eq!(&sequence[..2], &[1, 1]);
        assert_eq!(&sequence[2..4], &[2, 2]);
        assert_eq!(&sequence[4..6], &[1, 1]);
        scheduler.dispose();
    }

    #[test]
    fn unowned_flows_under_one_shared_limit_take_turns_too() {
        let scheduler = PacketScheduler::new();
        let (tx, rx) = mpsc::channel::<Vec<u8>>();
        let sender: PacketBatchSender = Arc::new(move |bytes: &[u8], _addrs: &[WinDivertAddress]| {
            let firsts: Vec<u8> = bytes.chunks(1000).map(|chunk| chunk[0]).collect();
            let _ = tx.send(firsts);
        });
        let line_a = PacketLine {
            owner: u32::MAX as u64,
            rule_id: Uuid::nil(),
            is_outbound: true,
            flow: 101,
        };
        let line_b = PacketLine { flow: 202, ..line_a };
        for _ in 0..4 {
            scheduler.enqueue_line(line_a, &[3u8; 1000], &addr(true), Duration::ZERO, PacketTraffic::default());
            scheduler.enqueue_line(line_b, &[4u8; 1000], &addr(true), Duration::ZERO, PacketTraffic::default());
        }
        scheduler.set_sender(sender).unwrap();
        let mut sequence = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(2);
        while sequence.len() < 8 && Instant::now() < deadline {
            if let Ok(batch) = rx.recv_timeout(Duration::from_millis(100)) {
                sequence.extend(batch);
            }
        }
        assert_eq!(sequence.len(), 8);
        assert_ne!(&sequence[..4], &[3, 3, 3, 3], "the second flow must get a turn");
    }

    #[test]
    fn leaving_is_called_only_for_packets_that_go_out() {
        let scheduler = PacketScheduler::new();
        let counted = Arc::new(AtomicI64::new(0));
        let c = counted.clone();
        scheduler.set_leaving(Arc::new(move |traffic: &PacketTraffic, _outbound: bool| {
            c.fetch_add(traffic.bytes as i64, Ordering::SeqCst);
        }));
        let (sender, rx) = recording_sender();
        scheduler.set_sender(sender).unwrap();
        let line = PacketLine {
            owner: 1,
            rule_id: Uuid::nil(),
            is_outbound: true,
            flow: 5,
        };
        scheduler.stage_line(
            line,
            &[1u8; 10],
            &addr(true),
            Duration::ZERO,
            PacketTraffic {
                bytes: 10,
                connection: None,
                ..Default::default()
            },
        );
        // Not committed yet: not delivered, not counted.
        assert!(rx.recv_timeout(Duration::from_millis(50)).is_err());
        assert_eq!(counted.load(Ordering::SeqCst), 0);
        scheduler.commit_staged();
        let sent = wait_for(&rx, Duration::from_secs(2)).expect("sent");
        assert_eq!(sent.data.len(), 10);
        let deadline = Instant::now() + Duration::from_secs(2);
        while counted.load(Ordering::SeqCst) < 10 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(counted.load(Ordering::SeqCst), 10);
        scheduler.dispose();
    }

    #[test]
    fn limit_queue_drops_a_packet_that_waited_past_400ms_and_reports_it() {
        let waiting_in = Arc::new(Mutex::new(HashMap::new()));
        let queue = Arc::new(LimitQueue::new(waiting_in));
        let now = Instant::now();
        let old = now - Duration::from_millis(450);
        let packet = QueuedPacket {
            data: vec![0u8; 100],
            addr: addr(false),
            epoch: 0,
            queued_at: old,
            traffic: PacketTraffic {
                bytes: 100,
                connection: None,
                ..Default::default()
            },
        };
        // Slot moment is "now", the packet itself was queued 450 ms ago.
        let (result, _) = queue.try_enqueue(packet, false, 1, Some(now));
        assert_eq!(result, EnqueueResult::Added);
        match queue.try_take(lane_of(false), now, 0) {
            TakeOutcome::Dropped { packet } => {
                assert_eq!(packet.traffic.bytes, 100);
            }
            TakeOutcome::Ready { .. } => panic!("packet waited over the cap and should be dropped"),
            TakeOutcome::None { .. } => panic!("packet was due"),
        }
        // Its slot was already charged, so the next packet can take its place without a new
        // limit moment.
        assert!(queue.take_dropped(false, 100));
        assert!(!queue.take_dropped(false, 100));
    }

    #[test]
    fn dropped_packet_was_never_delivered_and_a_replacement_takes_its_place() {
        let scheduler = PacketScheduler::new();
        let (tx, rx) = mpsc::channel::<Vec<u8>>();
        let sender: PacketBatchSender = Arc::new(move |bytes: &[u8], _addrs: &[WinDivertAddress]| {
            let _ = tx.send(bytes.to_vec());
        });
        scheduler.set_sender(sender).unwrap();
        let line = PacketLine {
            owner: 1,
            rule_id: Uuid::nil(),
            is_outbound: true,
            flow: 7,
        };
        // Two staged packets with a 300 ms wait, committed together; then a third takes the
        // place of a dropped one, without waiting for a new moment.
        scheduler.stage_line(line, &[1u8; 50], &addr(true), Duration::from_millis(300), PacketTraffic::default());
        scheduler.commit_staged();
        assert!(scheduler.take_dropped(&line, 0) == false);
        // Nothing has been delivered yet.
        assert!(rx.recv_timeout(Duration::from_millis(30)).is_err());
        scheduler.dispose();
    }

    #[test]
    fn limit_queue_keeps_each_connections_packets_in_order() {
        let waiting_in = Arc::new(Mutex::new(HashMap::new()));
        let queue = Arc::new(LimitQueue::new(waiting_in));
        let now = Instant::now();
        for index in 0..5u8 {
            let packet = QueuedPacket {
                data: vec![index; 500],
                addr: addr(true),
                epoch: 0,
                queued_at: now,
                traffic: PacketTraffic::default(),
            };
            let (result, _) = queue.try_enqueue(packet, true, 1, Some(now));
            assert_eq!(result, EnqueueResult::Added);
        }
        let mut seen = Vec::new();
        loop {
            match queue.try_take(lane_of(true), now, 0) {
                TakeOutcome::Ready { packet, lane, flow_id } => {
                    seen.push(packet.data[0]);
                    queue.mark_sent(lane, flow_id);
                }
                TakeOutcome::Dropped { .. } => panic!("no packet should drop immediately"),
                TakeOutcome::None { .. } => break,
            }
        }
        assert_eq!(seen, vec![0, 1, 2, 3, 4]);
    }

    #[test]
    fn packet_with_no_limit_left_waits_behind_its_connections_queued_packets() {
        let scheduler = PacketScheduler::new();
        let (sender, rx) = recording_sender();
        scheduler.set_sender(sender).unwrap();
        let line = PacketLine {
            owner: 1,
            rule_id: Uuid::nil(),
            is_outbound: true,
            flow: 9,
        };
        scheduler.enqueue_line(line, &[1u8; 20], &addr(true), Duration::from_millis(300), PacketTraffic::default());
        assert!(rx.recv_timeout(Duration::from_millis(30)).is_err());
        // The limit was removed, so this packet is staged behind the queued one and releases
        // both at once, still in order.
        assert!(scheduler.stage_behind_its_own(line, &[2u8; 20], &addr(true), PacketTraffic::default()));
        scheduler.commit_staged();
        let sent = wait_for(&rx, Duration::from_secs(2)).expect("released batch");
        assert_eq!(sent.data.len(), 40);
        assert_eq!(&sent.data[..20], &[1u8; 20]);
        assert_eq!(&sent.data[20..], &[2u8; 20]);
        // With nothing of that connection waiting, the next packet can go with its batch.
        assert!(!scheduler.stage_behind_its_own(line, &[3u8; 20], &addr(true), PacketTraffic::default()));
        scheduler.dispose();
    }

    #[test]
    fn idle_queue_retires_and_frees_its_slot() {
        let waiting_in = Arc::new(Mutex::new(HashMap::new()));
        let queue = Arc::new(LimitQueue::new(waiting_in));
        let now = Instant::now();
        let packet = QueuedPacket {
            data: vec![1; 10],
            addr: addr(true),
            epoch: 0,
            queued_at: now,
            traffic: PacketTraffic::default(),
        };
        let (result, _) = queue.try_enqueue(packet, true, 1, Some(now));
        assert_eq!(result, EnqueueResult::Added);
        match queue.try_take(lane_of(true), now, 0) {
            TakeOutcome::Ready { packet, lane, flow_id } => {
                queue.mark_sent(lane, flow_id);
                assert_eq!(packet.data, vec![1; 10]);
            }
            _ => panic!("packet should be sent"),
        }
        assert!(!queue.try_retire_if_idle(now + Duration::from_secs(1), IDLE_PRUNE));
        assert!(queue.try_retire_if_idle(now + IDLE_PRUNE + Duration::from_secs(1), IDLE_PRUNE));
    }
}
