//! One OpenNetLimit window per user and elevation level.
//!
//! A second launch at the same elevation brings the first one's window to the front and exits. A
//! launch as administrator takes over from a window that isn't, by setting a named exit event the
//! non-elevated copy watches; a normal launch while an administrator's window runs brings that
//! one up and exits. Names are per elevation because Windows doesn't let a non-elevated process
//! open most objects an elevated one made.

/// The prefix every named kernel object starts with. Session-local.
pub const DEFAULT_PREFIX: &str = r"Local\OpenNetLimit.UI.";

pub fn mutex_name(elevated: bool) -> String {
    format!("{DEFAULT_PREFIX}SingleInstance.{}", if elevated { "Admin" } else { "User" })
}

pub fn exit_event_name() -> String {
    format!("{DEFAULT_PREFIX}Exit.User")
}

#[cfg(windows)]
mod imp {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    type Handle = *mut core::ffi::c_void;
    type Hwnd = isize;
    type Bool = i32;

    const ERROR_ALREADY_EXISTS: u32 = 183;
    const EVENT_MODIFY_STATE: u32 = 0x0002;
    const MUTEX_SYNCHRONIZE: u32 = 0x0010_0000;
    const WAIT_OBJECT_0: u32 = 0;
    const SW_RESTORE: i32 = 9;
    const SW_SHOW: i32 = 5;
    const GW_OWNER: u32 = 4;
    const ASFW_ANY: u32 = u32::MAX;

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateMutexW(attributes: *mut core::ffi::c_void, initial_owner: Bool, name: *const u16) -> Handle;
        fn OpenMutexW(access: u32, inherit: Bool, name: *const u16) -> Handle;
        fn CreateEventW(attributes: *mut core::ffi::c_void, manual_reset: Bool, initial_state: Bool, name: *const u16) -> Handle;
        fn OpenEventW(access: u32, inherit: Bool, name: *const u16) -> Handle;
        fn SetEvent(event: Handle) -> Bool;
        fn WaitForSingleObject(handle: Handle, milliseconds: u32) -> u32;
        fn CloseHandle(handle: Handle) -> Bool;
        fn GetLastError() -> u32;
        fn GetCurrentProcessId() -> u32;
        fn OpenProcess(access: u32, inherit: Bool, pid: u32) -> Handle;
        fn QueryFullProcessImageNameW(process: Handle, flags: u32, name: *mut u16, size: *mut u32) -> Bool;
    }

    #[link(name = "user32")]
    extern "system" {
        fn EnumWindows(callback: extern "system" fn(Hwnd, isize) -> Bool, lparam: isize) -> Bool;
        fn IsWindowVisible(hwnd: Hwnd) -> Bool;
        fn IsIconic(hwnd: Hwnd) -> Bool;
        fn ShowWindow(hwnd: Hwnd, cmd: i32) -> Bool;
        fn SetForegroundWindow(hwnd: Hwnd) -> Bool;
        fn GetWindowThreadProcessId(hwnd: Hwnd, pid: *mut u32) -> u32;
        fn GetWindow(hwnd: Hwnd, cmd: u32) -> Hwnd;
        fn GetWindowTextLengthW(hwnd: Hwnd) -> i32;
        fn AllowSetForegroundWindow(pid: u32) -> Bool;
    }

    fn wide(text: &str) -> Vec<u16> {
        OsStr::new(text).encode_wide().chain(std::iter::once(0)).collect()
    }

    /// An acquired single-instance guard; dropping it releases the mutex.
    pub struct Guard {
        mutex: Handle,
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            unsafe {
                if !self.mutex.is_null() {
                    CloseHandle(self.mutex);
                }
            }
        }
    }

    fn exists(name: &str, access: u32) -> bool {
        let w = wide(name);
        unsafe {
            let handle = OpenMutexW(access, 0, w.as_ptr());
            if handle.is_null() {
                false
            } else {
                CloseHandle(handle);
                true
            }
        }
    }

    pub fn acquire(elevated: bool) -> Option<Guard> {
        let admin_mutex = super::mutex_name(true);
        let own_mutex = super::mutex_name(elevated);
        // An administrator's window can do everything this one could, so hand over to it.
        if !elevated && exists(&admin_mutex, MUTEX_SYNCHRONIZE) {
            activate_existing();
            return None;
        }
        let name = wide(&own_mutex);
        let mutex = unsafe { CreateMutexW(ptr::null_mut(), 1, name.as_ptr()) };
        if mutex.is_null() {
            // If Windows wouldn't make the mutex, run without the guard rather than not at all.
            return Some(Guard { mutex });
        }
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            unsafe { CloseHandle(mutex) };
            activate_existing();
            return None;
        }
        if elevated {
            // Ask a non-elevated copy to close so the two never run side by side.
            let exit_name = wide(&super::exit_event_name());
            unsafe {
                let event = OpenEventW(EVENT_MODIFY_STATE, 0, exit_name.as_ptr());
                if event.is_null() {
                    let created = CreateEventW(ptr::null_mut(), 1, 0, exit_name.as_ptr());
                    if !created.is_null() {
                        CloseHandle(created);
                    }
                } else {
                    SetEvent(event);
                    CloseHandle(event);
                }
            }
        }
        Some(Guard { mutex })
    }

    /// True when an elevated launch asked this non-elevated window to close.
    pub fn exit_requested() -> bool {
        let name = wide(&super::exit_event_name());
        unsafe {
            let event = OpenEventW(MUTEX_SYNCHRONIZE, 0, name.as_ptr());
            if event.is_null() {
                return false;
            }
            let result = WaitForSingleObject(event, 0) == WAIT_OBJECT_0;
            CloseHandle(event);
            result
        }
    }

    /// Whether `name` is a mutex this process created or just opened.
    pub fn is_other_instance_running(elevated: bool) -> bool {
        exists(&super::mutex_name(elevated), MUTEX_SYNCHRONIZE)
    }

    extern "system" fn activate_enum(hwnd: Hwnd, lparam: isize) -> Bool {
        let me = lparam as u32;
        unsafe {
            if IsWindowVisible(hwnd) == 0 || GetWindow(hwnd, GW_OWNER) != 0 || GetWindowTextLengthW(hwnd) == 0 {
                return 1;
            }
            let mut pid: u32 = 0;
            GetWindowThreadProcessId(hwnd, &mut pid);
            if pid == 0 || pid == me {
                return 1;
            }
            let process = OpenProcess(0x1000, 0, pid); // PROCESS_QUERY_LIMITED_INFORMATION
            let mut same_program = false;
            if !process.is_null() {
                let mut buffer = [0u16; 1024];
                let mut size = buffer.len() as u32;
                if QueryFullProcessImageNameW(process, 0, buffer.as_mut_ptr(), &mut size) != 0 {
                    let other = String::from_utf16_lossy(&buffer[..size as usize]);
                    if let Ok(me_path) = std::env::current_exe() {
                        let me_name = me_path.file_name().map(|n| n.to_os_string());
                        let other_name = std::path::Path::new(&other).file_name().map(|n| n.to_os_string());
                        same_program = me_name.is_some() && me_name == other_name;
                    }
                }
                CloseHandle(process);
            }
            if !same_program {
                return 1;
            }
            AllowSetForegroundWindow(ASFW_ANY);
            if IsIconic(hwnd) != 0 {
                ShowWindow(hwnd, SW_RESTORE);
            } else {
                ShowWindow(hwnd, SW_SHOW);
            }
            SetForegroundWindow(hwnd);
            0 // found it
        }
    }

    /// Brings the running copy's window to the front, by finding the visible top-level window of
    /// another process running this same program.
    pub fn activate_existing() -> bool {
        let me = unsafe { GetCurrentProcessId() };
        unsafe { EnumWindows(activate_enum, me as isize) != 0 }
    }
}

#[cfg(not(windows))]
mod imp {
    pub struct Guard;
    pub fn acquire(_elevated: bool) -> Option<Guard> {
        Some(Guard)
    }
    pub fn exit_requested() -> bool {
        false
    }
    pub fn is_other_instance_running(_elevated: bool) -> bool {
        false
    }
    pub fn activate_existing() -> bool {
        false
    }
}

#[allow(unused_imports)]
pub use imp::{acquire, activate_existing, exit_requested, is_other_instance_running, Guard};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_per_elevation_and_session_local() {
        assert!(mutex_name(false).starts_with(DEFAULT_PREFIX));
        assert!(mutex_name(true).starts_with(DEFAULT_PREFIX));
        assert_ne!(mutex_name(false), mutex_name(true));
        assert!(mutex_name(false).contains("User"));
        assert!(mutex_name(true).contains("Admin"));
        assert!(exit_event_name().starts_with(DEFAULT_PREFIX));
    }
}
