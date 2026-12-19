//! Holds a process open so Windows can't hand its ID to another one, which can say whether it
//! has exited.

use crate::clock::monotonic_ms;
use crate::sys;
use chrono::{DateTime, Duration, Utc};
use std::time::Duration as StdDuration;

/// Windows stamps a process's start with the time as of the clock's last tick, up to 15.6 ms
/// before it really started. A name read in that gap would look newer than the process.
pub const START_STAMP_LAG_MS: i64 = 16;
/// How far a name's time can be past the clock before it's taken for the clock being set.
pub const CLOCK_SLACK_SECS: i64 = 5;

fn utc_from_unix_ms(ms: i64) -> DateTime<Utc> {
    DateTime::<Utc>::from_timestamp_millis(ms).unwrap_or(DateTime::<Utc>::UNIX_EPOCH)
}

fn unix_ms(dt: DateTime<Utc>) -> i64 {
    dt.timestamp_millis()
}

/// A held process: either open (so its ID can't be reused), already gone (with the moment the ID
/// may be free), or unheld (it couldn't be opened, so it's taken to be running).
#[derive(Debug)]
pub enum HeldState {
    Held {
        handle: sys::OwnedHandle,
        started_utc: Option<DateTime<Utc>>,
        started_tick_ms: Option<i64>,
    },
    /// A process that couldn't be held. It never reads as exited.
    Unheld,
    /// A process that exited, whose ID may be another one's from `id_free_since` on.
    Gone {
        id_free_since: DateTime<Utc>,
        id_free_since_tick_ms: Option<i64>,
        held: Option<Box<HeldState>>,
    },
}

impl HeldState {
    pub fn has_exited(&self) -> bool {
        match self {
            HeldState::Held { handle, .. } => {
                unsafe { sys::WaitForSingleObject(handle.raw(), 0) == sys::WAIT_OBJECT_0 }
            }
            HeldState::Unheld => false,
            HeldState::Gone { .. } => true,
        }
    }

    pub fn id_free_since(&self) -> Option<DateTime<Utc>> {
        match self {
            HeldState::Gone { id_free_since, .. } => Some(*id_free_since),
            _ => None,
        }
    }

    pub fn id_free_since_tick_ms(&self) -> Option<i64> {
        match self {
            HeldState::Gone { id_free_since_tick_ms, .. } => *id_free_since_tick_ms,
            _ => None,
        }
    }

    pub fn started_utc(&self) -> Option<DateTime<Utc>> {
        match self {
            HeldState::Held { started_utc, .. } => *started_utc,
            _ => None,
        }
    }

    pub fn started_tick_ms(&self) -> Option<i64> {
        match self {
            HeldState::Held { started_tick_ms, .. } => *started_tick_ms,
            _ => None,
        }
    }
}

/// Holds a process seen at `first_seen_utc`, and at `first_seen_tick_ms` by the tick count when
/// known. None means the idle process or kernel, or nothing to hold for them; Some(Unheld) when
/// it can't be held; Some(Gone) when the process that has the ID started after the first sighting.
pub fn hold(process_id: u32, first_seen_utc: DateTime<Utc>, first_seen_tick_ms: Option<i64>) -> Option<HeldState> {
    // The idle process and the kernel never exit, and Windows won't open the idle one.
    if process_id == 0 || process_id == 4 {
        return Some(HeldState::Unheld);
    }
    let looked_at = Utc::now();
    let looked_at_ms = monotonic_ms();
    let handle = match sys::open_process(sys::SYNCHRONIZE | sys::PROCESS_QUERY_LIMITED_INFORMATION, process_id) {
        Ok(handle) => handle,
        Err(error) => {
            return Some(if error == sys::ERROR_INVALID_PARAMETER {
                HeldState::Gone {
                    id_free_since: looked_at,
                    id_free_since_tick_ms: Some(looked_at_ms),
                    held: None,
                }
            } else {
                HeldState::Unheld
            });
        }
    };
    let mut started_utc = None;
    let mut started_tick_ms = None;
    if let Some(created) = process_creation_filetime(handle.raw()) {
        let started = utc_from_unix_ms(sys::filetime_to_unix_ms(created));
        let now_ms = monotonic_ms();
        let now = Utc::now();
        started_tick_ms = tick_count_at(started, now, now_ms);
        if started_since_ticks(started, started_tick_ms, first_seen_utc, first_seen_tick_ms, now) {
            drop(handle);
            // The start by the tick count, counted back from now.
            let free_since = started + Duration::milliseconds(START_STAMP_LAG_MS);
            let free_ms = now_ms - (now - free_since).num_milliseconds();
            return Some(HeldState::Gone {
                id_free_since: free_since,
                id_free_since_tick_ms: Some(free_ms),
                held: None,
            });
        }
        started_utc = Some(started);
    }
    Some(HeldState::Held {
        handle,
        started_utc,
        started_tick_ms,
    })
}

/// A process's start by the tick count, counted back from `now_utc` (which is `now_ms`). None
/// when the clock reads before the start.
pub fn tick_count_at(started_utc: DateTime<Utc>, now_utc: DateTime<Utc>, now_ms: i64) -> Option<i64> {
    if started_utc > now_utc {
        None
    } else {
        Some(now_ms - (now_utc - started_utc).num_milliseconds())
    }
}

/// A process held for the ID that turned out to have started at `started_utc`, after a name read
/// for the ID: the one named exited, and the ID went to this one.
pub fn started_after_a_name(held: HeldState, started_utc: DateTime<Utc>) -> HeldState {
    let started_tick_ms = held.started_tick_ms();
    HeldState::Gone {
        id_free_since: started_utc + Duration::milliseconds(START_STAMP_LAG_MS),
        id_free_since_tick_ms: started_tick_ms.map(|ms| ms + START_STAMP_LAG_MS),
        held: Some(Box::new(held)),
    }
}

/// When the process that has the ID started, as a FILETIME. None when it can't be opened or
/// nothing has the ID. The idle process and the kernel never change, so theirs is zero.
pub fn started_at(process_id: u32) -> Option<i64> {
    if process_id == 0 || process_id == 4 {
        return Some(0);
    }
    let handle = sys::open_process(sys::PROCESS_QUERY_LIMITED_INFORMATION, process_id).ok()?;
    process_creation_filetime(handle.raw())
}

fn process_creation_filetime(handle: sys::Handle) -> Option<i64> {
    let mut creation = 0i64;
    let mut exit = 0i64;
    let mut kernel = 0i64;
    let mut user = 0i64;
    let ok = unsafe { sys::GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) };
    (ok != 0).then_some(creation)
}

/// Whether a process created at `created_utc` started after `since_utc`, so it can't be the one
/// seen then. One created after `now_utc` means the clock was set back since, which says nothing.
pub fn started_since(created_utc: DateTime<Utc>, since_utc: DateTime<Utc>, now_utc: DateTime<Utc>) -> bool {
    created_utc > since_utc && created_utc <= now_utc
}

/// `started_since`, by the tick count when the start and the time since both have one.
pub fn started_since_ticks(
    created_utc: DateTime<Utc>,
    created_tick_ms: Option<i64>,
    since_utc: DateTime<Utc>,
    since_tick_ms: Option<i64>,
    now_utc: DateTime<Utc>,
) -> bool {
    match (created_tick_ms, since_tick_ms) {
        (Some(created_ms), Some(since_ms)) => created_ms > since_ms,
        _ => started_since(created_utc, since_utc, now_utc),
    }
}

/// A short sleep helper for poll loops, in milliseconds.
pub fn sleep_ms(ms: u64) {
    std::thread::sleep(StdDuration::from_millis(ms));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn holds_own_process_and_sees_it_running() {
        let state = hold(std::process::id(), Utc::now(), Some(monotonic_ms())).unwrap();
        assert!(!state.has_exited());
        assert!(state.started_utc().is_some());
        assert!(state.id_free_since().is_none());
    }

    #[test]
    fn idle_and_kernel_are_unheld() {
        assert!(matches!(hold(0, Utc::now(), None), Some(HeldState::Unheld)));
        assert!(matches!(hold(4, Utc::now(), None), Some(HeldState::Unheld)));
    }

    #[test]
    fn first_seen_long_after_the_process_started_means_another_process_has_the_id() {
        let past = Utc::now() - Duration::hours(1);
        let state = hold(std::process::id(), past, Some(monotonic_ms() - 3_600_000)).unwrap();
        assert!(state.has_exited());
        assert!(state.id_free_since().is_some());
    }

    #[test]
    fn started_since_helpers() {
        let now = Utc::now();
        let earlier = now - Duration::seconds(10);
        let created = now - Duration::seconds(5);
        assert!(started_since(created, earlier, now));
        assert!(!started_since(created, now - Duration::seconds(2), now));
        assert!(started_since_ticks(created, Some(500), earlier, Some(100), now));
        assert!(!started_since_ticks(created, Some(50), earlier, Some(100), now));
    }
}
