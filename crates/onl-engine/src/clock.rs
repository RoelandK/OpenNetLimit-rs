use std::sync::{Arc, OnceLock};
use std::time::Instant;

/// Milliseconds on a monotonic clock. Only differences between readings are meaningful.
pub type ClockFn = Arc<dyn Fn() -> i64 + Send + Sync>;

/// Milliseconds on a high-resolution monotonic clock, the pacer's time base.
pub fn monotonic_ms() -> i64 {
    static START: OnceLock<Instant> = OnceLock::new();
    let start = START.get_or_init(Instant::now);
    start.elapsed().as_millis() as i64
}

pub fn system_clock() -> ClockFn {
    Arc::new(monotonic_ms)
}
