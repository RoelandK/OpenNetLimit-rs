//! Small Win32 helpers: elevation check, service registration lookup and opening a URL.
//! Everything degrades gracefully when the call is unavailable.

#[cfg(windows)]
mod imp {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    type Bool = i32;
    type Dword = u32;
    type Handle = *mut core::ffi::c_void;

    #[repr(C)]
    struct SidIdentifierAuthority {
        value: [u8; 6],
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn AllocateAndInitializeSid(
            authority: *const SidIdentifierAuthority,
            sub_authority_count: u8,
            sub_authority0: Dword,
            sub_authority1: Dword,
            sub_authority2: Dword,
            sub_authority3: Dword,
            sub_authority4: Dword,
            sub_authority5: Dword,
            sub_authority6: Dword,
            sub_authority7: Dword,
            sid: *mut *mut core::ffi::c_void,
        ) -> Bool;
        fn CheckTokenMembership(token: Handle, sid: *mut core::ffi::c_void, is_member: *mut Bool) -> Bool;
        fn FreeSid(sid: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
        fn RegOpenKeyExW(
            key: Handle,
            sub_key: *const u16,
            options: Dword,
            sam: Dword,
            result: *mut Handle,
        ) -> i32;
        fn RegCloseKey(key: Handle) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetUserDefaultUILanguage() -> u16;
        fn GetLastError() -> Dword;
    }

    /// The Windows display language as a culture tag, for the languages the UI is translated to.
    pub fn system_language_tag() -> &'static str {
        let lang_id = unsafe { GetUserDefaultUILanguage() };
        match lang_id & 0x03ff {
            0x0a => "es", // Spanish
            0x04 => "zh-Hans", // Chinese (Simplified script is the only translation offered)
            _ => "en",
        }
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn RegQueryValueExW(
            key: Handle,
            value_name: *const u16,
            reserved: *mut Dword,
            value_type: *mut Dword,
            data: *mut u8,
            data_size: *mut Dword,
        ) -> i32;
    }

    /// Windows' Accessibility text size slider (100 to 225), or 100 when it was never moved or
    /// can't be read.
    pub fn system_text_scale_percent() -> u32 {
        const HKEY_CURRENT_USER: Handle = 0x8000_0001u32 as usize as Handle;
        const KEY_READ: Dword = 0x20019;
        let sub_key = wide(r"Software\Microsoft\Accessibility");
        let value_name = wide("TextScaleFactor");
        let mut key: Handle = std::ptr::null_mut();
        let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sub_key.as_ptr(), 0, KEY_READ, &mut key) };
        if rc != 0 {
            return 100;
        }
        let mut data: u32 = 0;
        let mut size: Dword = 4;
        let mut kind: Dword = 0;
        let ok = unsafe {
            RegQueryValueExW(
                key,
                value_name.as_ptr(),
                std::ptr::null_mut(),
                &mut kind,
                &mut data as *mut u32 as *mut u8,
                &mut size,
            )
        };
        unsafe { RegCloseKey(key) };
        if ok == 0 && (100..=400).contains(&data) {
            data
        } else {
            100
        }
    }

    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteW(
            hwnd: Handle,
            operation: *const u16,
            file: *const u16,
            parameters: *const u16,
            directory: *const u16,
            show_cmd: i32,
        ) -> Handle;
    }

    fn wide(text: &str) -> Vec<u16> {
        OsStr::new(text).encode_wide().chain(std::iter::once(0)).collect()
    }

    /// Whether the current process token is in the Administrators group (elevated or not).
    pub fn is_admin() -> bool {
        const SECURITY_BUILTIN_DOMAIN_RID: Dword = 0x20;
        const DOMAIN_ALIAS_RID_ADMINS: Dword = 0x220;
        let authority = SidIdentifierAuthority {
            value: [0, 0, 0, 0, 0, 5],
        };
        unsafe {
            let mut sid: *mut core::ffi::c_void = std::ptr::null_mut();
            if AllocateAndInitializeSid(
                &authority,
                2,
                SECURITY_BUILTIN_DOMAIN_RID,
                DOMAIN_ALIAS_RID_ADMINS,
                0,
                0,
                0,
                0,
                0,
                0,
                &mut sid,
            ) == 0
            {
                return false;
            }
            let mut member: Bool = 0;
            let ok = CheckTokenMembership(std::ptr::null_mut(), sid, &mut member);
            FreeSid(sid);
            ok != 0 && member != 0
        }
    }

    /// `Some(true)` when the OpenNetLimit service key exists, `Some(false)` when it doesn't,
    /// `None` when the registry couldn't be read.
    pub fn service_installed() -> Option<bool> {
        const HKEY_LOCAL_MACHINE: Handle = 0x8000_0002u32 as usize as Handle;
        const KEY_READ: Dword = 0x20019;
        const ERROR_FILE_NOT_FOUND: i32 = 2;
        let sub_key = wide(r"SYSTEM\CurrentControlSet\Services\OpenNetLimit");
        let mut key: Handle = std::ptr::null_mut();
        let rc = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub_key.as_ptr(), 0, KEY_READ, &mut key) };
        if rc == 0 {
            unsafe { RegCloseKey(key) };
            Some(true)
        } else if rc == ERROR_FILE_NOT_FOUND {
            Some(false)
        } else {
            None
        }
    }

    pub fn open_url(url: &str) -> bool {
        let op = wide("open");
        let file = wide(url);
        let result = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                op.as_ptr(),
                file.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1,
            )
        };
        result as usize > 32
    }

    /// Shows a file selected in its folder in Explorer, like `DiagnosticsFile.cs` does after
    /// saving a diagnostics bundle.
    pub fn show_in_folder(path: &str) -> bool {
        let op = wide("open");
        let file = wide("explorer.exe");
        let params = wide(&format!("/select,\"{}\"", path));
        let result = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                op.as_ptr(),
                file.as_ptr(),
                params.as_ptr(),
                std::ptr::null(),
                1,
            )
        };
        result as usize > 32
    }

    /// Starts a downloaded program (the update setup) elevated through the UAC prompt (`runas`).
    /// `Ok(())` once Windows accepted the request; `Err(code)` holds the Win32 error code
    /// (1223 when the UAC prompt was declined).
    pub fn shell_execute_runas(path: &str) -> Result<(), u32> {
        let op = wide("runas");
        let file = wide(path);
        let result = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                op.as_ptr(),
                file.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1,
            )
        };
        let code = result as usize;
        if code > 32 {
            Ok(())
        } else if code == 0 {
            Err(unsafe { GetLastError() })
        } else {
            Err(code as u32)
        }
    }

    /// Starts a new copy of this program elevated through the UAC prompt (`runas`). Returns true
    /// when Windows accepted the request, in which case this non-elevated copy should exit.
    pub fn relaunch_as_admin() -> bool {
        relaunch_as_admin_with_extra(&[])
    }

    /// Starts a new copy of this program elevated through the UAC prompt (`runas`), after this
    /// process's own arguments and `extra` (used to hand a running power watch over to the
    /// elevated copy). Returns true when Windows accepted the request, in which case this
    /// non-elevated copy should exit.
    pub fn relaunch_as_admin_with_extra(extra: &[String]) -> bool {
        let Ok(exe) = std::env::current_exe() else {
            return false;
        };
        let op = wide("runas");
        let file = wide(&exe.to_string_lossy());
        let args: Vec<String> = std::env::args()
            .skip(1)
            .chain(extra.iter().cloned())
            .map(|arg| {
                if arg.contains(' ') || arg.contains('"') {
                    format!("\"{}\"", arg.replace('"', "\\\""))
                } else {
                    arg
                }
            })
            .collect();
        let params = wide(&args.join(" "));
        let directory = exe
            .parent()
            .map(|p| wide(&p.to_string_lossy()))
            .unwrap_or_else(|| wide(""));
        let result = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                op.as_ptr(),
                file.as_ptr(),
                params.as_ptr(),
                directory.as_ptr(),
                1,
            )
        };
        result as usize > 32
    }
}

#[cfg(not(windows))]
mod imp {
    pub fn is_admin() -> bool {
        false
    }
    pub fn service_installed() -> Option<bool> {
        None
    }
    pub fn open_url(_url: &str) -> bool {
        false
    }
    pub fn show_in_folder(_path: &str) -> bool {
        false
    }
    pub fn relaunch_as_admin() -> bool {
        false
    }
    pub fn relaunch_as_admin_with_extra(_extra: &[String]) -> bool {
        false
    }
    pub fn shell_execute_runas(_path: &str) -> Result<(), u32> {
        Err(0)
    }
    pub fn system_language_tag() -> &'static str {
        "en"
    }
    pub fn system_text_scale_percent() -> u32 {
        100
    }
}

pub use imp::{
    is_admin, open_url, relaunch_as_admin, relaunch_as_admin_with_extra, service_installed, shell_execute_runas,
    show_in_folder, system_language_tag, system_text_scale_percent,
};
