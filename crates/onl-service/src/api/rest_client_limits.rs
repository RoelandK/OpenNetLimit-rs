//! Per-client REST rate limits and wrong-key budget, mirroring `API/RestClientLimits.cs`.
//!
//! * Requests: burst of 100, then 5 tokens every 100 ms (50/s), with a fair FIFO line of up to
//!   100 waiting requests. Past that, a request is refused with `None` (HTTP 429).
//! * Handlers: at most 16 requests per client are processed at once, with a FIFO line of up to
//!   100 waiting for a handler.
//! * Wrong keys: 10 tries, one coming back every 6 seconds. A wrong key spends its try as soon
//!   as it arrives, before the request waits for its turn or sends a body.

use parking_lot::{Condvar, Mutex};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::Arc;
use std::time::Duration;

pub const REQUEST_BURST: i64 = 100;
pub const REQUESTS_PER_SECOND: i64 = 50;
pub const REQUESTS_WAITING: usize = 100;
pub const WRONG_KEY_BURST: i64 = 10;
pub const HANDLERS_AT_ONCE: usize = 16;
pub const REFILL_PERIOD_MS: i64 = 100;
pub const TOKENS_PER_PERIOD: i64 = REQUESTS_PER_SECOND * REFILL_PERIOD_MS / 1000;
pub const WRONG_KEY_REFILL_MS: i64 = 6_000;

pub type TickFn = Arc<dyn Fn() -> i64 + Send + Sync>;

struct TokenState {
    tokens: i64,
    last_refill_ms: i64,
    queue: VecDeque<u64>,
    next_id: u64,
    disposed: bool,
}

struct HandlerState {
    active: usize,
    queue: VecDeque<u64>,
    next_id: u64,
    disposed: bool,
}

struct WrongKeyState {
    left: f64,
    at_ms: i64,
}

/// A client's request bucket, handler concurrency limiter and wrong-key budget.
pub struct RestClientLimits {
    tick_ms: TickFn,
    tokens: Mutex<TokenState>,
    tokens_cv: Condvar,
    handlers: Mutex<HandlerState>,
    handlers_cv: Condvar,
    wrong_keys: Mutex<WrongKeyState>,
    last_request_ms: AtomicI64,
    disposed: AtomicBool,
}

impl RestClientLimits {
    pub fn new() -> Self {
        Self::with_clock(Arc::new(onl_engine::clock::monotonic_ms))
    }

    pub fn with_clock(tick_ms: TickFn) -> Self {
        let now = tick_ms();
        Self {
            tick_ms,
            tokens: Mutex::new(TokenState {
                tokens: REQUEST_BURST,
                last_refill_ms: now,
                queue: VecDeque::new(),
                next_id: 0,
                disposed: false,
            }),
            tokens_cv: Condvar::new(),
            handlers: Mutex::new(HandlerState {
                active: 0,
                queue: VecDeque::new(),
                next_id: 0,
                disposed: false,
            }),
            handlers_cv: Condvar::new(),
            wrong_keys: Mutex::new(WrongKeyState {
                left: WRONG_KEY_BURST as f64,
                at_ms: now,
            }),
            last_request_ms: AtomicI64::new(0),
            disposed: AtomicBool::new(false),
        }
    }

    /// When the client last sent a request, on the server's clock.
    pub fn last_request_ms(&self) -> i64 {
        self.last_request_ms.load(Ordering::SeqCst)
    }

    pub fn set_last_request_ms(&self, value: i64) {
        self.last_request_ms.store(value, Ordering::SeqCst);
    }

    /// Adds the requests the time since the last refill is worth and wakes waiting requests.
    /// A refill right after another adds nothing.
    pub fn refill_requests(&self) {
        let Some(now) = Some((self.tick_ms)()) else { return };
        let mut state = self.tokens.lock();
        if state.disposed {
            return;
        }
        if now <= state.last_refill_ms {
            return;
        }
        let elapsed = now - state.last_refill_ms;
        let periods = elapsed / REFILL_PERIOD_MS;
        if periods <= 0 {
            return;
        }
        let before = state.tokens;
        let added = periods.saturating_mul(TOKENS_PER_PERIOD);
        state.tokens = (state.tokens + added).min(REQUEST_BURST);
        state.last_refill_ms += periods * REFILL_PERIOD_MS;
        if state.tokens > before {
            self.tokens_cv.notify_all();
        }
    }

    /// Waits for the client's turn. `None` when too many of its requests are already waiting.
    pub fn wait_turn(&self) -> Option<TurnGuard<'_>> {
        let mut state = self.tokens.lock();
        if state.disposed {
            return None;
        }
        if state.tokens >= 1 {
            state.tokens -= 1;
            return Some(TurnGuard {
                _marker: std::marker::PhantomData,
            });
        }
        if state.queue.len() >= REQUESTS_WAITING {
            return None;
        }
        let id = state.next_id;
        state.next_id += 1;
        state.queue.push_back(id);
        loop {
            if state.disposed {
                state.queue.retain(|queued| *queued != id);
                return None;
            }
            if state.tokens >= 1 && state.queue.front() == Some(&id) {
                state.queue.pop_front();
                state.tokens -= 1;
                return Some(TurnGuard {
                    _marker: std::marker::PhantomData,
                });
            }
            self.tokens_cv.wait(&mut state);
        }
    }

    /// Waits for one of the client's handlers to be free, after its turn. `None` when too many
    /// requests are already waiting for one.
    pub fn wait_for_handler(&self) -> Option<HandlerGuard<'_>> {
        let mut state = self.handlers.lock();
        if state.disposed {
            return None;
        }
        if state.active < HANDLERS_AT_ONCE {
            state.active += 1;
            return Some(HandlerGuard { limits: self });
        }
        if state.queue.len() >= REQUESTS_WAITING {
            return None;
        }
        let id = state.next_id;
        state.next_id += 1;
        state.queue.push_back(id);
        loop {
            if state.disposed {
                state.queue.retain(|queued| *queued != id);
                return None;
            }
            if state.active < HANDLERS_AT_ONCE && state.queue.front() == Some(&id) {
                state.queue.pop_front();
                state.active += 1;
                return Some(HandlerGuard { limits: self });
            }
            self.handlers_cv.wait(&mut state);
        }
    }

    fn refill_wrong_keys(state: &mut WrongKeyState, now: i64) {
        if now <= state.at_ms {
            return;
        }
        let elapsed = (now - state.at_ms) as f64;
        state.left = (state.left + elapsed / WRONG_KEY_REFILL_MS as f64).min(WRONG_KEY_BURST as f64);
        state.at_ms = now;
    }

    /// Whether a request that carries a key may have it checked.
    pub fn can_try_a_key(&self) -> bool {
        let now = (self.tick_ms)();
        let mut state = self.wrong_keys.lock();
        Self::refill_wrong_keys(&mut state, now);
        state.left >= 1.0
    }

    /// Takes a try for a wrong key; false when none is left.
    pub fn try_spend_wrong_key(&self) -> bool {
        let now = (self.tick_ms)();
        let mut state = self.wrong_keys.lock();
        Self::refill_wrong_keys(&mut state, now);
        if state.left < 1.0 {
            return false;
        }
        state.left -= 1.0;
        true
    }

    /// How long until a try comes back; zero when one is left.
    pub fn until_next_try(&self) -> Duration {
        let now = (self.tick_ms)();
        let mut state = self.wrong_keys.lock();
        Self::refill_wrong_keys(&mut state, now);
        if state.left >= 1.0 {
            Duration::ZERO
        } else {
            let millis = (1.0 - state.left) * WRONG_KEY_REFILL_MS as f64;
            Duration::from_secs_f64(millis.max(0.0) / 1000.0)
        }
    }

    /// Marks the limiter disposed; waiting callers wake and give up. Idempotent.
    pub fn dispose(&self) {
        self.disposed.store(true, Ordering::SeqCst);
        {
            let mut state = self.tokens.lock();
            state.disposed = true;
            self.tokens_cv.notify_all();
        }
        {
            let mut state = self.handlers.lock();
            state.disposed = true;
            self.handlers_cv.notify_all();
        }
    }

    pub fn is_disposed(&self) -> bool {
        self.disposed.load(Ordering::SeqCst)
    }
}

impl Default for RestClientLimits {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for RestClientLimits {
    fn drop(&mut self) {
        self.dispose();
    }
}

pub struct TurnGuard<'a> {
    _marker: std::marker::PhantomData<&'a ()>,
}

pub struct HandlerGuard<'a> {
    limits: &'a RestClientLimits,
}

impl Drop for HandlerGuard<'_> {
    fn drop(&mut self) {
        let mut state = self.limits.handlers.lock();
        state.active = state.active.saturating_sub(1);
        self.limits.handlers_cv.notify_all();
    }
}
