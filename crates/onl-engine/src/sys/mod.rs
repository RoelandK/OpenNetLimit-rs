//! Thin Win32 FFI helpers used by the engine. Everything here is Windows-only, matching the
//! original project.
#![allow(non_snake_case, clippy::missing_safety_doc)]

use std::ffi::c_void;

pub type Handle = isize;
pub const INVALID_HANDLE_VALUE: Handle = -1;

pub const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
pub const SYNCHRONIZE: u32 = 0x0010_0000;
pub const TOKEN_QUERY: u32 = 0x0008;
pub const ERROR_INVALID_PARAMETER: u32 = 87;
pub const WAIT_OBJECT_0: u32 = 0;
pub const WAIT_TIMEOUT: u32 = 0x102;
pub const INFINITE: u32 = 0xFFFF_FFFF;

#[link(name = "kernel32")]
extern "system" {
    pub fn OpenProcess(access: u32, inherit: i32, process_id: u32) -> Handle;
    pub fn CloseHandle(handle: Handle) -> i32;
    pub fn GetLastError() -> u32;
    pub fn QueryFullProcessImageNameW(handle: Handle, flags: u32, name: *mut u16, size: *mut u32) -> i32;
    pub fn GetProcessTimes(handle: Handle, creation: *mut i64, exit: *mut i64, kernel: *mut i64, user: *mut i64) -> i32;
    pub fn WaitForSingleObject(handle: Handle, milliseconds: u32) -> u32;
    pub fn WaitForMultipleObjects(
        count: u32,
        handles: *const Handle,
        wait_all: i32,
        milliseconds: u32,
    ) -> u32;
    pub fn CreateEventW(
        attributes: *mut c_void,
        manual_reset: i32,
        initial_state: i32,
        name: *const u16,
    ) -> Handle;
    pub fn SetEvent(handle: Handle) -> i32;
    pub fn QueryDosDeviceW(device_name: *const u16, target_path: *mut u16, max: u32) -> u32;
    pub fn GetLogicalDrives() -> u32;
    pub fn GetPackageFullName(handle: Handle, length: *mut u32, name: *mut u16) -> i32;
    pub fn QueryPerformanceCounter(value: *mut i64) -> i32;
    pub fn QueryPerformanceFrequency(value: *mut i64) -> i32;
}

#[link(name = "advapi32")]
extern "system" {
    pub fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> i32;
    pub fn GetTokenInformation(token: Handle, class: i32, info: *mut c_void, length: u32, ret_length: *mut u32) -> i32;
    pub fn OpenSCManagerW(machine: *const u16, database: *const u16, access: u32) -> Handle;
    pub fn CloseServiceHandle(handle: Handle) -> i32;
    pub fn EnumServicesStatusExW(
        manager: Handle,
        info_level: i32,
        service_type: u32,
        service_state: u32,
        services: *mut u8,
        buffer_size: u32,
        bytes_needed: *mut u32,
        services_returned: *mut u32,
        resume_handle: *mut u32,
        group_name: *const u16,
    ) -> i32;
}

#[link(name = "ntdll")]
extern "system" {
    pub fn NtQuerySystemInformation(class: u32, info: *mut c_void, length: u32, ret_length: *mut u32) -> i32;
}

#[link(name = "iphlpapi")]
extern "system" {
    pub fn GetExtendedTcpTable(
        table: *mut u8,
        size: *mut u32,
        sort: i32,
        family: i32,
        table_class: i32,
        reserved: u32,
    ) -> u32;
    pub fn GetExtendedUdpTable(
        table: *mut u8,
        size: *mut u32,
        sort: i32,
        family: i32,
        table_class: i32,
        reserved: u32,
    ) -> u32;
}

#[link(name = "ole32")]
extern "system" {
    pub fn CoInitializeEx(reserved: *mut c_void, coinit: u32) -> i32;
    pub fn CoCreateInstance(
        clsid: *const Guid,
        outer: *mut c_void,
        cls_context: u32,
        iid: *const Guid,
        ppv: *mut *mut c_void,
    ) -> i32;
    pub fn CoUninitialize();
}

#[link(name = "oleaut32")]
extern "system" {
    pub fn SysFreeString(bstr: *mut u16);
}

/// A 128-bit GUID in the COM layout.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

impl Guid {
    pub const fn new(data1: u32, data2: u16, data3: u16, data4: [u8; 8]) -> Self {
        Self { data1, data2, data3, data4 }
    }
}

/// An owned Win32 handle that closes itself on drop.
#[derive(Debug)]
pub struct OwnedHandle(pub Handle);

impl OwnedHandle {
    pub fn is_valid(&self) -> bool {
        self.0 != 0 && self.0 != INVALID_HANDLE_VALUE
    }

    pub fn raw(&self) -> Handle {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if self.is_valid() {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

pub fn open_process(access: u32, process_id: u32) -> Result<OwnedHandle, u32> {
    let handle = unsafe { OpenProcess(access, 0, process_id) };
    if handle == 0 || handle == INVALID_HANDLE_VALUE {
        Err(unsafe { GetLastError() })
    } else {
        Ok(OwnedHandle(handle))
    }
}

/// Converts a Windows FILETIME (100 ns intervals since 1601-01-01 UTC) to a UTC DateTime, in
/// milliseconds since the Unix epoch (kept as i64 milliseconds; precise enough for all callers).
pub fn filetime_to_unix_ms(filetime: i64) -> i64 {
    filetime / 10_000 - 11_644_473_600_000
}

pub fn path_to_wide(path: &str) -> Vec<u16> {
    path.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn wide_to_string(wide: &[u16]) -> String {
    let end = wide.iter().position(|&c| c == 0).unwrap_or(wide.len());
    String::from_utf16_lossy(&wide[..end])
}
