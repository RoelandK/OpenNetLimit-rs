//! Access to the shared `WinDivert` kernel driver service and its registration.

use crate::sys::{self, Handle};
use std::fmt;

pub const SERVICE_NAME: &str = "WinDivert";

const SC_MANAGER_CONNECT: u32 = 0x0001;
const SERVICE_QUERY_STATUS: u32 = 0x0004;
const SERVICE_STOP: u32 = 0x0020;
const DELETE: u32 = 0x10000;
const SERVICE_CONTROL_STOP: u32 = 1;
pub const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;
pub const ERROR_SERVICE_NOT_ACTIVE: i32 = 1062;
pub const ERROR_SERVICE_CANNOT_ACCEPT_CONTROL: i32 = 1061;
pub const ERROR_SERVICE_MARKED_FOR_DELETE: i32 = 1072;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverServiceState {
    NotInstalled,
    Stopped,
    StartPending,
    StopPending,
    Running,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriverServiceError {
    pub code: i32,
    pub message: String,
}

impl DriverServiceError {
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn from_code(code: i32) -> Self {
        Self {
            code,
            message: crate::interception::windivert::windows_error_message(code as u32),
        }
    }

    pub fn formatted(&self) -> String {
        format!("{} (Windows error {})", self.message, self.code)
    }
}

impl fmt::Display for DriverServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for DriverServiceError {}

/// The `WinDivert` kernel driver service. Every WinDivert 2.x program on the PC shares it, so it
/// can be registered, started or left behind by some other program.
pub trait DriverService: Send + Sync {
    fn query_state(&self) -> Result<DriverServiceState, DriverServiceError>;

    /// The registration's ImagePath, with environment variables expanded when Windows would
    /// expand them, or None when there's none.
    fn registered_image_path(&self) -> Result<Option<String>, DriverServiceError>;

    /// Removes the registration. WinDivert registers itself again on the next open.
    fn delete_registration(&self) -> Result<(), DriverServiceError>;

    /// Asks Windows to unload the driver. Nothing happens when it isn't loaded. While another
    /// program has it open it stays loaded in StopPending and unloads once that program closes it.
    fn stop(&self) -> Result<(), DriverServiceError>;
}

#[repr(C)]
struct ServiceStatus {
    service_type: u32,
    current_state: u32,
    controls_accepted: u32,
    win32_exit_code: u32,
    service_specific_exit_code: u32,
    check_point: u32,
    wait_hint: u32,
}

struct ScHandle(Handle);

impl Drop for ScHandle {
    fn drop(&mut self) {
        unsafe {
            sys::CloseServiceHandle(self.0);
        }
    }
}

#[link(name = "advapi32")]
extern "system" {
    fn OpenServiceW(manager: Handle, service_name: *const u16, access: u32) -> Handle;
    fn QueryServiceStatus(service: Handle, status: *mut ServiceStatus) -> i32;
    fn DeleteService(service: Handle) -> i32;
    fn ControlService(service: Handle, control: u32, status: *mut ServiceStatus) -> i32;
    fn RegOpenKeyExW(hive: isize, subkey: *const u16, options: u32, sam: u32, result: *mut isize) -> i32;
    fn RegQueryValueExW(
        hive: isize,
        value_name: *const u16,
        reserved: *mut u32,
        kind: *mut u32,
        data: *mut u8,
        size: *mut u32,
    ) -> i32;
    fn RegCloseKey(hive: isize) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn ExpandEnvironmentStringsW(source: *const u16, target: *mut u16, size: u32) -> u32;
}

fn wide_z(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

fn open_service(access: u32) -> Result<Option<ScHandle>, DriverServiceError> {
    let manager = unsafe { sys::OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
    if manager == 0 {
        return Err(DriverServiceError::from_code(unsafe { sys::GetLastError() } as i32));
    }
    let name = wide_z(SERVICE_NAME);
    let service = unsafe { OpenServiceW(manager, name.as_ptr(), access) };
    unsafe {
        sys::CloseServiceHandle(manager);
    }
    if service != 0 {
        return Ok(Some(ScHandle(service)));
    }
    let error = unsafe { sys::GetLastError() } as i32;
    if error == ERROR_SERVICE_DOES_NOT_EXIST {
        Ok(None)
    } else {
        Err(DriverServiceError::from_code(error))
    }
}

pub const HKEY_LOCAL_MACHINE: isize = 0x8000_0002u32 as i32 as isize;
const KEY_READ: u32 = 0x20019;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;

/// Reads a string value from HKLM through the Win32 registry API. Environment variables in a
/// REG_EXPAND_SZ value are expanded, matching Windows' registry API.
pub(crate) fn read_registry_string(
    hive: isize,
    subkey: &str,
    value_name: &str,
) -> Result<Option<String>, DriverServiceError> {
    let subkey_wide = wide_z(subkey);
    let mut key: isize = 0;
    let result = unsafe { RegOpenKeyExW(hive, subkey_wide.as_ptr(), 0, KEY_READ, &mut key) };
    if result != 0 {
        if result == 2 {
            // ERROR_FILE_NOT_FOUND: no key, hence no value.
            return Ok(None);
        }
        return Err(DriverServiceError::from_code(result));
    }
    let value_wide = wide_z(value_name);
    let query = |kind: &mut u32, data: *mut u8, size: &mut u32| -> i32 {
        unsafe { RegQueryValueExW(key, value_wide.as_ptr(), std::ptr::null_mut(), kind, data, size) }
    };
    let mut kind = 0u32;
    let mut size = 0u32;
    let mut err = query(&mut kind, std::ptr::null_mut(), &mut size);
    if err == 2 {
        unsafe {
            RegCloseKey(key);
        }
        return Ok(None);
    }
    if err != 0 && err != 234 {
        unsafe {
            RegCloseKey(key);
        }
        return Err(DriverServiceError::from_code(err));
    }
    let mut buffer = vec![0u8; size as usize + 2];
    let mut actual = buffer.len() as u32;
    err = query(&mut kind, buffer.as_mut_ptr(), &mut actual);
    unsafe {
        RegCloseKey(key);
    }
    if err != 0 {
        return Err(DriverServiceError::from_code(err));
    }
    if kind != REG_SZ && kind != REG_EXPAND_SZ {
        return Ok(None);
    }
    let usable = (actual as usize).min(buffer.len()) / 2;
    let wide: Vec<u16> = buffer[..usable * 2]
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let end = wide.iter().position(|&c| c == 0).unwrap_or(wide.len());
    let text = String::from_utf16_lossy(&wide[..end]);
    if kind == REG_EXPAND_SZ {
        Ok(Some(expand_environment(&text)))
    } else {
        Ok(Some(text))
    }
}

fn expand_environment(value: &str) -> String {
    let source = wide_z(value);
    let needed = unsafe { ExpandEnvironmentStringsW(source.as_ptr(), std::ptr::null_mut(), 0) };
    if needed == 0 {
        return value.to_string();
    }
    let mut buffer = vec![0u16; needed as usize];
    let written = unsafe { ExpandEnvironmentStringsW(source.as_ptr(), buffer.as_mut_ptr(), needed) };
    if written == 0 || written as usize > buffer.len() {
        return value.to_string();
    }
    let end = buffer.iter().position(|&c| c == 0).unwrap_or(written as usize);
    String::from_utf16_lossy(&buffer[..end])
}

/// The real `WinDivert` service, through the service manager and the registry.
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsDriverService;

impl WindowsDriverService {
    pub fn new() -> Self {
        Self
    }
}

impl DriverService for WindowsDriverService {
    fn query_state(&self) -> Result<DriverServiceState, DriverServiceError> {
        let Some(service) = open_service(SERVICE_QUERY_STATUS)? else {
            return Ok(DriverServiceState::NotInstalled);
        };
        let mut status = ServiceStatus {
            service_type: 0,
            current_state: 0,
            controls_accepted: 0,
            win32_exit_code: 0,
            service_specific_exit_code: 0,
            check_point: 0,
            wait_hint: 0,
        };
        let ok = unsafe { QueryServiceStatus(service.0, &mut status) };
        if ok == 0 {
            return Err(DriverServiceError::from_code(unsafe { sys::GetLastError() } as i32));
        }
        Ok(match status.current_state {
            1 => DriverServiceState::Stopped,
            2 => DriverServiceState::StartPending,
            3 => DriverServiceState::StopPending,
            4 => DriverServiceState::Running,
            _ => DriverServiceState::Other,
        })
    }

    fn registered_image_path(&self) -> Result<Option<String>, DriverServiceError> {
        let path = format!(r"SYSTEM\CurrentControlSet\Services\{SERVICE_NAME}");
        read_registry_string(HKEY_LOCAL_MACHINE, &path, "ImagePath")
    }

    fn delete_registration(&self) -> Result<(), DriverServiceError> {
        let Some(service) = open_service(DELETE)? else {
            return Ok(());
        };
        let ok = unsafe { DeleteService(service.0) };
        if ok == 0 {
            return Err(DriverServiceError::from_code(unsafe { sys::GetLastError() } as i32));
        }
        Ok(())
    }

    fn stop(&self) -> Result<(), DriverServiceError> {
        let Some(service) = open_service(SERVICE_STOP)? else {
            return Ok(());
        };
        let mut status = ServiceStatus {
            service_type: 0,
            current_state: 0,
            controls_accepted: 0,
            win32_exit_code: 0,
            service_specific_exit_code: 0,
            check_point: 0,
            wait_hint: 0,
        };
        let ok = unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut status) };
        if ok == 0 {
            let error = unsafe { sys::GetLastError() } as i32;
            // Not loaded, or already stopping (a stop sent while another program has it open
            // stays StopPending until that program closes it).
            if error != ERROR_SERVICE_NOT_ACTIVE && error != ERROR_SERVICE_CANNOT_ACCEPT_CONTROL {
                return Err(DriverServiceError::from_code(error));
            }
        }
        Ok(())
    }
}
