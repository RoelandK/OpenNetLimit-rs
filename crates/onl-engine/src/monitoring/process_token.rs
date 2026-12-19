//! Checks whether a running process executes under a Windows system or service security token
//! (SYSTEM, LocalService, NetworkService, or carrying the NT AUTHORITY\SERVICE / NT SERVICE\*
//! group SID). Prevents a regular user from launching System32\svchost.exe to spoof protection.

use super::protected_processes::TokenCheck;
use crate::clock::monotonic_ms;
use crate::sys;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

/// A cached token check callable by the monitor, reconciler and packet loop.
pub type TokenCheckCacheFn = Arc<dyn Fn(u32) -> TokenCheck + Send + Sync>;

const TOKEN_USER_CLASS: i32 = 1;
const TOKEN_GROUPS_CLASS: i32 = 2;
const SE_GROUP_ENABLED: u32 = 0x0000_0004;
pub const MAX_ENTRIES: usize = 1024;
pub const TTL_MS: i64 = 60_000;

fn running_as_system() -> bool {
    static RUNNING: OnceLock<bool> = OnceLock::new();
    *RUNNING.get_or_init(|| {
        let Ok(handle) = sys::open_process(sys::PROCESS_QUERY_LIMITED_INFORMATION, std::process::id()) else {
            return false;
        };
        let mut token: sys::Handle = 0;
        if unsafe { sys::OpenProcessToken(handle.raw(), sys::TOKEN_QUERY, &mut token) } == 0 {
            return false;
        }
        let token = sys::OwnedHandle(token);
        match read_token_user_sid(token.raw()) {
            Some(sid) => sid == "S-1-5-18",
            None => false,
        }
    })
}

fn token_info(token: sys::Handle, class: i32, max: u32) -> Option<Vec<u8>> {
    let mut needed: u32 = 0;
    unsafe {
        sys::GetTokenInformation(token, class, ptr::null_mut(), 0, &mut needed);
    }
    if needed == 0 || needed > max {
        return None;
    }
    let mut buffer = vec![0u8; needed as usize];
    let ok = unsafe {
        sys::GetTokenInformation(token, class, buffer.as_mut_ptr() as *mut c_void, needed, &mut needed)
    };
    (ok != 0).then_some(buffer)
}

fn read_token_user_sid(token: sys::Handle) -> Option<String> {
    let buffer = token_info(token, TOKEN_USER_CLASS, 65_536)?;
    let sid_ptr = usize::from_ne_bytes(buffer.get(..std::mem::size_of::<usize>())?.try_into().ok()?) as *const u8;
    if sid_ptr.is_null() {
        return None;
    }
    unsafe { sid_to_string(sid_ptr) }
}

/// Reads enabled group SIDs: TOKEN_GROUPS is a u32 count followed by pointer-aligned
/// SID_AND_ATTRIBUTES entries { Sid: *mut SID, Attributes: u32 }.
fn read_enabled_group_sids(token: sys::Handle) -> Vec<String> {
    let Some(buffer) = token_info(token, TOKEN_GROUPS_CLASS, 262_144) else {
        return Vec::new();
    };
    if buffer.len() < 4 {
        return Vec::new();
    }
    let count = u32::from_ne_bytes(buffer[..4].try_into().unwrap_or([0; 4])) as usize;
    let entry_size = 2 * std::mem::size_of::<usize>();
    let start = std::mem::size_of::<usize>();
    let mut result = Vec::new();
    for i in 0..count {
        let offset = start + i * entry_size;
        let Some(entry) = buffer.get(offset..offset + entry_size) else { break };
        let sid_ptr = usize::from_ne_bytes(entry[..std::mem::size_of::<usize>()].try_into().unwrap()) as *const u8;
        let attributes = u32::from_ne_bytes(
            entry[std::mem::size_of::<usize>()..std::mem::size_of::<usize>() + 4]
                .try_into()
                .unwrap(),
        );
        if !sid_ptr.is_null() && (attributes & SE_GROUP_ENABLED) != 0 {
            if let Some(sid) = unsafe { sid_to_string(sid_ptr) } {
                result.push(sid);
            }
        }
    }
    result
}

/// Formats a binary SID as "S-1-5-18" and friends.
unsafe fn sid_to_string(sid: *const u8) -> Option<String> {
    let revision = *sid;
    let count = *sid.add(1) as usize;
    let mut authority: u64 = 0;
    for i in 0..6 {
        authority = (authority << 8) | *sid.add(2 + i) as u64;
    }
    let mut text = format!("S-{revision}-{authority}");
    let subs = sid.add(8) as *const u32;
    for i in 0..count {
        text.push('-');
        text.push_str(&(*subs.add(i)).to_string());
    }
    Some(text)
}

/// Pure SID evaluation: true if the user SID is SYSTEM/LocalService/NetworkService or any enabled
/// group SID is NT AUTHORITY\SERVICE (S-1-5-6) or an NT SERVICE\* SID (S-1-5-80-*).
pub fn is_system_or_service_sid(user_sid: &str, enabled_group_sids: &[String]) -> bool {
    if is_well_known_system_account(user_sid) {
        return true;
    }
    enabled_group_sids
        .iter()
        .any(|g| g == "S-1-5-6" || g.starts_with("S-1-5-80-"))
}

fn is_well_known_system_account(sid: &str) -> bool {
    matches!(sid, "S-1-5-18" | "S-1-5-19" | "S-1-5-20")
}

/// Reads the live OS token of `process_id`. Not cached.
pub fn check(process_id: u32) -> TokenCheck {
    if process_id == 0 || process_id == 4 {
        return TokenCheck::SystemOrService;
    }
    let process = match sys::open_process(sys::PROCESS_QUERY_LIMITED_INFORMATION, process_id) {
        Ok(handle) => handle,
        Err(error) => {
            // Gone already, or refused. Only SYSTEM can tell a refusal means anything.
            return if error != sys::ERROR_INVALID_PARAMETER && running_as_system() {
                TokenCheck::Unreadable
            } else {
                TokenCheck::NotChecked
            };
        }
    };
    let mut token: sys::Handle = 0;
    if unsafe { sys::OpenProcessToken(process.raw(), sys::TOKEN_QUERY, &mut token) } == 0
        || token == 0
        || token == sys::INVALID_HANDLE_VALUE
    {
        return if running_as_system() {
            TokenCheck::Unreadable
        } else {
            TokenCheck::NotChecked
        };
    }
    let token = sys::OwnedHandle(token);
    let Some(user_sid) = read_token_user_sid(token.raw()) else {
        return if running_as_system() {
            TokenCheck::Unreadable
        } else {
            TokenCheck::NotChecked
        };
    };
    if is_well_known_system_account(&user_sid) {
        return TokenCheck::SystemOrService;
    }
    let groups = read_enabled_group_sids(token.raw());
    if is_system_or_service_sid(&user_sid, &groups) {
        TokenCheck::SystemOrService
    } else {
        TokenCheck::User
    }
}

struct CacheEntry {
    result: TokenCheck,
    cached_at_ms: i64,
}

struct Cache {
    entries: Mutex<HashMap<u32, CacheEntry>>,
    forgets: AtomicU64,
    tick_ms: fn() -> i64,
}

static CACHE: OnceLock<Cache> = OnceLock::new();

fn cache() -> &'static Cache {
    CACHE.get_or_init(|| Cache {
        entries: Mutex::new(HashMap::new()),
        forgets: AtomicU64::new(0),
        tick_ms: monotonic_ms,
    })
}

/// Token checks by process ID. An entry goes when its process exits (`forget`) and after a
/// minute in any case, so an ID Windows hands to another process is read afresh.
pub fn check_cached(process_id: u32) -> TokenCheck {
    if process_id == 0 || process_id == 4 {
        return TokenCheck::SystemOrService;
    }
    let cache = cache();
    let now = (cache.tick_ms)();
    {
        let entries = cache.entries.lock();
        if let Some(entry) = entries.get(&process_id) {
            if now - entry.cached_at_ms < TTL_MS {
                return entry.result;
            }
        }
    }
    let forgets = cache.forgets.load(Ordering::SeqCst);
    let result = check(process_id);
    if cache.forgets.load(Ordering::SeqCst) == forgets {
        let mut entries = cache.entries.lock();
        if entries.len() >= MAX_ENTRIES {
            entries.clear();
        }
        entries.insert(process_id, CacheEntry { result, cached_at_ms: now });
    }
    result
}

/// Drops what's cached for a process that exited, before its ID goes to another.
pub fn forget(process_id: u32) {
    let cache = cache();
    cache.forgets.fetch_add(1, Ordering::SeqCst);
    cache.entries.lock().remove(&process_id);
}

pub fn clear_cache() {
    cache().entries.lock().clear();
}

pub fn is_system_or_service(process_id: u32) -> Option<bool> {
    match check_cached(process_id) {
        TokenCheck::SystemOrService => Some(true),
        TokenCheck::User => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sid_evaluation() {
        assert!(is_system_or_service_sid("S-1-5-18", &[]));
        assert!(is_system_or_service_sid("S-1-5-19", &[]));
        assert!(is_system_or_service_sid("S-1-5-20", &[]));
        assert!(is_system_or_service_sid("S-1-5-21-1-2-3-1001", &["S-1-5-6".to_string()]));
        assert!(is_system_or_service_sid("S-1-5-21-1-2-3-1001", &["S-1-5-80-1-2-3".to_string()]));
        assert!(!is_system_or_service_sid("S-1-5-21-1-2-3-1001", &["S-1-5-32-544".to_string()]));
        assert!(!is_system_or_service_sid("S-1-5-21-1-2-3-1001", &[]));
    }

    #[test]
    fn checks_own_token_and_special_pids() {
        assert_eq!(check_cached(0), TokenCheck::SystemOrService);
        assert_eq!(check_cached(4), TokenCheck::SystemOrService);
        let own = check_cached(std::process::id());
        assert!(matches!(own, TokenCheck::SystemOrService | TokenCheck::User | TokenCheck::Unreadable));
        // A missing process reads as not checked (or unreadable when running as SYSTEM).
        let missing = check(0xFFFF_FFF0);
        assert!(matches!(missing, TokenCheck::NotChecked | TokenCheck::Unreadable));
    }

    #[test]
    fn cache_forgets_entry() {
        let pid = 0xFFFF_FFF1;
        let first = check_cached(pid);
        forget(pid);
        let second = check_cached(pid);
        assert_eq!(first, second);
    }
}
