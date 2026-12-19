//! Administrator check for the current process, matching `EngineWorker.IsRunningAsAdmin`:
//! the process token must be elevated (`TokenElevation`), otherwise WinDivert cannot open and
//! the saved rules are not loaded.

use std::ffi::c_void;
use std::ptr;

type Handle = isize;

const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_ELEVATION: u32 = 20;

#[repr(C)]
struct TokenElevation {
    token_is_elevated: u32,
}

#[allow(non_snake_case)]
#[link(name = "advapi32")]
extern "system" {
    fn OpenProcessToken(process: Handle, desired_access: u32, token: *mut Handle) -> i32;
    fn GetTokenInformation(
        token: Handle,
        class: u32,
        info: *mut c_void,
        length: u32,
        return_length: *mut u32,
    ) -> i32;
    fn CheckTokenMembership(token: Handle, sid_to_check: *mut c_void, is_member: *mut i32) -> i32;
    fn ConvertStringSidToSidW(string_sid: *const u16, sid: *mut *mut c_void) -> i32;
}

#[allow(non_snake_case)]
#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> Handle;
    fn CloseHandle(handle: Handle) -> i32;
    fn LocalFree(memory: *mut c_void) -> *mut c_void;
}

/// Whether the current process token is elevated (what `WindowsPrincipal.IsInRole(Administrator)`
/// reports for the process the service runs as).
pub fn is_running_as_admin() -> bool {
    let mut token: Handle = 0;
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 || token == 0 {
        return false;
    }
    let elevated = query_token_elevation(token).unwrap_or_else(|| check_administrators_group(token));
    unsafe {
        CloseHandle(token);
    }
    elevated
}

fn query_token_elevation(token: Handle) -> Option<bool> {
    let mut elevation = TokenElevation { token_is_elevated: 0 };
    let mut returned = 0u32;
    let ok = unsafe {
        GetTokenInformation(
            token,
            TOKEN_ELEVATION,
            &mut elevation as *mut TokenElevation as *mut c_void,
            std::mem::size_of::<TokenElevation>() as u32,
            &mut returned,
        )
    };
    if ok == 0 {
        None
    } else {
        Some(elevation.token_is_elevated != 0)
    }
}

fn check_administrators_group(token: Handle) -> bool {
    let sid_text: Vec<u16> = "S-1-5-32-544\0".encode_utf16().collect();
    let mut sid: *mut c_void = ptr::null_mut();
    if unsafe { ConvertStringSidToSidW(sid_text.as_ptr(), &mut sid) } == 0 || sid.is_null() {
        return false;
    }
    let mut member = 0i32;
    let ok = unsafe { CheckTokenMembership(token, sid, &mut member) };
    unsafe {
        LocalFree(sid);
    }
    ok != 0 && member != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admin_check_answers_a_bool_without_panicking() {
        let first = is_running_as_admin();
        let second = is_running_as_admin();
        assert_eq!(first, second);
    }
}
