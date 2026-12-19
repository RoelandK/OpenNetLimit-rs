//! Dynamic binding to `WinDivert.dll` (WinDivert 2.2 ABI).
//!
//! The DLL ships next to the service executable at runtime, and is loaded with `LoadLibraryW`
//! on first use so the engine builds and unit-tests on machines without it. Every entry point is
//! resolved with `GetProcAddress`; a missing DLL or export becomes a descriptive
//! `WinDivertOpenException` rather than a link failure.

use super::windivert_address::{WinDivertAddress, WINDIVERT_ADDRESS_SIZE};
use super::windivert_open_exception::{WinDivertLayer, WinDivertOpenException};
use crate::sys::Handle;
use std::ffi::{c_void, OsStr};
use std::fmt;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// WinDivert parameters (`WINDIVERT_PARAM`).
pub const WINDIVERT_PARAM_QUEUE_LENGTH: i32 = 0;
pub const WINDIVERT_PARAM_QUEUE_TIME: i32 = 1;
pub const WINDIVERT_PARAM_QUEUE_SIZE: i32 = 2;

/// WinDivert limits (from windivert.h v2.2.2).
pub const QUEUE_LENGTH_MAX: u64 = 16_384;
pub const QUEUE_SIZE_MAX: u64 = 33_554_432;
pub const BATCH_MAX: usize = 0xFF;
pub const MTU_MAX: usize = 40 + 0xFFFF;

/// Shutdown parameter (`WINDIVERT_SHUTDOWN_RECV`).
pub const WINDIVERT_SHUTDOWN_RECV: i32 = 0x1;

type Hmodule = *mut c_void;

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryW(name: *const u16) -> Hmodule;
    fn FreeLibrary(module: Hmodule) -> i32;
    fn GetProcAddress(module: Hmodule, name: *const u8) -> *mut c_void;
    fn GetLastError() -> u32;
    fn FormatMessageW(
        flags: u32,
        source: *const c_void,
        message_id: u32,
        language_id: u32,
        buffer: *mut u16,
        size: u32,
        args: *mut *const c_void,
    ) -> u32;
    fn GetModuleHandleW(name: *const u16) -> Hmodule;
    fn GetModuleFileNameW(module: Hmodule, filename: *mut u16, size: u32) -> u32;
}

/// The system's text for a Windows error code.
pub fn windows_error_message(code: u32) -> String {
    const FORMAT_MESSAGE_FROM_SYSTEM: u32 = 0x0000_1000;
    const FORMAT_MESSAGE_IGNORE_INSERTS: u32 = 0x0000_0200;
    let mut buffer = [0u16; 512];
    let len = unsafe {
        FormatMessageW(
            FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
            std::ptr::null(),
            code,
            0,
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            std::ptr::null_mut(),
        )
    };
    if len == 0 {
        return format!("Windows error {code}");
    }
    let text = String::from_utf16_lossy(&buffer[..len as usize]);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        format!("Windows error {code}")
    } else {
        trimmed.to_string()
    }
}

fn wide_z(value: &str) -> Vec<u16> {
    OsStr::new(value).encode_wide().chain(std::iter::once(0)).collect()
}

fn last_error() -> u32 {
    unsafe { GetLastError() }
}

/// An error from a WinDivert call other than open (receive, send, shutdown, set parameter).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WinDivertCallError {
    pub code: u32,
    pub message: String,
}

impl WinDivertCallError {
    pub fn from_last_error() -> Self {
        let code = last_error();
        Self {
            code,
            message: windows_error_message(code),
        }
    }
}

impl fmt::Display for WinDivertCallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (Windows error {})", self.message, self.code)
    }
}

impl std::error::Error for WinDivertCallError {}

type FnOpen = unsafe extern "system" fn(*const u8, i32, i16, u64) -> Handle;
type FnRecvEx = unsafe extern "system" fn(
    Handle,
    *mut c_void,
    u32,
    *mut u32,
    u64,
    *mut WinDivertAddress,
    *mut u32,
    *mut c_void,
) -> i32;
type FnSendEx = unsafe extern "system" fn(
    Handle,
    *const c_void,
    u32,
    *mut u32,
    u64,
    *const WinDivertAddress,
    u32,
    *mut c_void,
) -> i32;
type FnShutdown = unsafe extern "system" fn(Handle, i32) -> i32;
type FnClose = unsafe extern "system" fn(Handle) -> i32;
type FnSetParam = unsafe extern "system" fn(Handle, i32, u64) -> i32;
type FnGetParam = unsafe extern "system" fn(Handle, i32, *mut u64) -> i32;

struct WinDivertLib {
    module: Hmodule,
    open: FnOpen,
    recv_ex: FnRecvEx,
    send_ex: FnSendEx,
    shutdown: FnShutdown,
    close: FnClose,
    set_param: FnSetParam,
    get_param: FnGetParam,
}

impl Drop for WinDivertLib {
    fn drop(&mut self) {
        unsafe {
            FreeLibrary(self.module);
        }
    }
}

// The module handle and function pointers are immutable for the life of the library and safe
// to share between the interceptor threads; WinDivert handles are thread-safe per the API.
unsafe impl Send for WinDivertLib {}
unsafe impl Sync for WinDivertLib {}

unsafe fn resolve<T: Copy>(module: Hmodule, name: &[u8]) -> Option<T> {
    let symbol = GetProcAddress(module, name.as_ptr());
    if symbol.is_null() {
        None
    } else {
        Some(std::mem::transmute_copy::<*mut c_void, T>(&symbol))
    }
}

impl WinDivertLib {
    fn load() -> Result<Arc<Self>, u32> {
        let module = unsafe { LoadLibraryW(wide_z("WinDivert.dll").as_ptr()) };
        if module.is_null() {
            return Err(last_error());
        }
        let missing = || {
            unsafe {
                FreeLibrary(module);
            }
            127u32
        };
        unsafe {
            let Some(open) = resolve::<FnOpen>(module, b"WinDivertOpen\0") else {
                return Err(missing());
            };
            let Some(recv_ex) = resolve::<FnRecvEx>(module, b"WinDivertRecvEx\0") else {
                return Err(missing());
            };
            let Some(send_ex) = resolve::<FnSendEx>(module, b"WinDivertSendEx\0") else {
                return Err(missing());
            };
            let Some(shutdown) = resolve::<FnShutdown>(module, b"WinDivertShutdown\0") else {
                return Err(missing());
            };
            let Some(close) = resolve::<FnClose>(module, b"WinDivertClose\0") else {
                return Err(missing());
            };
            let Some(set_param) = resolve::<FnSetParam>(module, b"WinDivertSetParam\0") else {
                return Err(missing());
            };
            let Some(get_param) = resolve::<FnGetParam>(module, b"WinDivertGetParam\0") else {
                return Err(missing());
            };
            Ok(Arc::new(Self {
                module,
                open,
                recv_ex,
                send_ex,
                shutdown,
                close,
                set_param,
                get_param,
            }))
        }
    }
}

struct WinDivertHandleInner {
    lib: Arc<WinDivertLib>,
    handle: Handle,
}

impl Drop for WinDivertHandleInner {
    fn drop(&mut self) {
        unsafe {
            (self.lib.close)(self.handle);
        }
    }
}

/// An open WinDivert handle. Cloning shares the handle; the last clone closes it.
#[derive(Clone)]
pub struct WinDivertHandle {
    inner: Arc<WinDivertHandleInner>,
}

impl WinDivertHandle {
    /// Opens a WinDivert handle with the given filter, layer, priority and flags.
    pub fn open(filter: &str, layer: WinDivertLayer, priority: i16, flags: u64) -> Result<Self, WinDivertOpenException> {
        let lib = match WinDivertLib::load() {
            Ok(lib) => lib,
            Err(code) => {
                return Err(WinDivertOpenException::new(
                    layer,
                    flags,
                    code as i32,
                    "WinDivert.dll could not be loaded.",
                ));
            }
        };
        let mut filter_bytes = filter.as_bytes().to_vec();
        filter_bytes.push(0);
        let handle = unsafe { (lib.open)(filter_bytes.as_ptr(), layer.value(), priority, flags) };
        if handle == 0 || handle == crate::sys::INVALID_HANDLE_VALUE {
            let code = last_error();
            return Err(WinDivertOpenException::new(
                layer,
                flags,
                code as i32,
                windows_error_message(code),
            ));
        }
        Ok(Self {
            inner: Arc::new(WinDivertHandleInner { lib, handle }),
        })
    }

    pub fn raw_handle(&self) -> Handle {
        self.inner.handle
    }

    /// Sets a `WINDIVERT_PARAM_*` parameter on the handle.
    pub fn set_param(&self, param: i32, value: u64) -> Result<(), WinDivertCallError> {
        let ok = unsafe { (self.inner.lib.set_param)(self.inner.handle, param, value) };
        if ok == 0 {
            Err(WinDivertCallError::from_last_error())
        } else {
            Ok(())
        }
    }

    pub fn get_param(&self, param: i32) -> Result<u64, WinDivertCallError> {
        let mut value = 0u64;
        let ok = unsafe { (self.inner.lib.get_param)(self.inner.handle, param, &mut value) };
        if ok == 0 {
            Err(WinDivertCallError::from_last_error())
        } else {
            Ok(value)
        }
    }

    /// Receives a batch of packets (or flow events, with `packet = None`) and their addresses.
    /// Returns `(packet_bytes, address_count)`.
    pub fn recv_ex(
        &self,
        packet: Option<&mut [u8]>,
        addrs: &mut [WinDivertAddress],
    ) -> Result<(usize, usize), WinDivertCallError> {
        if addrs.is_empty() {
            return Ok((0, 0));
        }
        let (ptr, len) = match packet {
            Some(buffer) => (buffer.as_mut_ptr() as *mut c_void, buffer.len() as u32),
            None => (std::ptr::null_mut(), 0),
        };
        let mut recv_len: u32 = 0;
        let mut addr_len: u32 = (addrs.len() * WINDIVERT_ADDRESS_SIZE) as u32;
        let ok = unsafe {
            (self.inner.lib.recv_ex)(
                self.inner.handle,
                ptr,
                len,
                &mut recv_len,
                0,
                addrs.as_mut_ptr(),
                &mut addr_len,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(WinDivertCallError::from_last_error());
        }
        let count = (addr_len as usize / WINDIVERT_ADDRESS_SIZE).min(addrs.len());
        Ok((recv_len as usize, count))
    }

    /// Reinjects a batch of concatenated packets with their addresses.
    pub fn send_ex(&self, packets: &[u8], addrs: &[WinDivertAddress]) -> Result<usize, WinDivertCallError> {
        if addrs.is_empty() {
            return Ok(0);
        }
        let mut sent_len: u32 = 0;
        let addr_len = (addrs.len() * WINDIVERT_ADDRESS_SIZE) as u32;
        let ok = unsafe {
            (self.inner.lib.send_ex)(
                self.inner.handle,
                packets.as_ptr() as *const c_void,
                packets.len() as u32,
                &mut sent_len,
                0,
                addrs.as_ptr(),
                addr_len,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            Err(WinDivertCallError::from_last_error())
        } else {
            Ok(sent_len as usize)
        }
    }

    /// Makes a blocked `recv_ex` return so a stopping packet loop can exit.
    pub fn shutdown_recv(&self) -> Result<(), WinDivertCallError> {
        let ok = unsafe { (self.inner.lib.shutdown)(self.inner.handle, WINDIVERT_SHUTDOWN_RECV) };
        if ok == 0 {
            Err(WinDivertCallError::from_last_error())
        } else {
            Ok(())
        }
    }
}

/// True when `WinDivert.dll` is already loaded into this process.
pub fn is_windivert_loaded() -> bool {
    let name = wide_z("WinDivert.dll");
    !unsafe { GetModuleHandleW(name.as_ptr()) }.is_null()
}

/// The folder of the loaded `WinDivert.dll`, if any.
pub fn loaded_driver_folder() -> Option<PathBuf> {
    let name = wide_z("WinDivert.dll");
    let module = unsafe { GetModuleHandleW(name.as_ptr()) };
    if module.is_null() {
        return None;
    }
    let mut buffer = [0u16; 4096];
    let len = unsafe { GetModuleFileNameW(module, buffer.as_mut_ptr(), buffer.len() as u32) };
    if len == 0 || len as usize >= buffer.len() {
        return None;
    }
    let path = String::from_utf16_lossy(&buffer[..len as usize]);
    Path::new(&path).parent().filter(|p| !p.as_os_str().is_empty()).map(|p| p.to_path_buf())
}

/// `WinDivertInterceptor.DriverFolder(modules)` from the C# engine: the folder of the first
/// module named `WinDivert.dll` (case-insensitive), otherwise `fallback`.
pub fn driver_folder_from_modules<I, S>(modules: I, fallback: &Path) -> PathBuf
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    for module in modules {
        let path = Path::new(module.as_ref());
        let is_dll = path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.eq_ignore_ascii_case("WinDivert.dll"));
        if is_dll {
            if let Some(folder) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                return folder.to_path_buf();
            }
        }
    }
    fallback.to_path_buf()
}

/// The app folder used when WinDivert.dll isn't loaded: the directory of the current executable.
pub fn default_driver_folder() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|p| p.to_path_buf()))
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."))
}

/// The folder to tell the driver preflight to look in: the loaded WinDivert.dll's folder, else
/// the app folder.
pub fn driver_folder() -> PathBuf {
    loaded_driver_folder().unwrap_or_else(default_driver_folder)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn driver_folder_is_where_loaded_dll_is() {
        let native = r"C:\Program Files\OpenNetLimit\runtimes\win-x64\native";
        let modules = [
            r"C:\Program Files\OpenNetLimit\OpenNetLimit.Service.exe",
            r"C:\Windows\System32\ntdll.dll",
            r"C:\Program Files\OpenNetLimit\runtimes\win-x64\native\WINDIVERT.DLL",
        ];
        assert_eq!(driver_folder_from_modules(modules, Path::new(r"C:\App")), PathBuf::from(native));
    }

    #[test]
    fn driver_folder_without_loaded_dll_is_app_folder() {
        let fallback = Path::new(r"C:\App");
        assert_eq!(driver_folder_from_modules([r"C:\Windows\System32\ntdll.dll"], fallback), fallback);
    }

    #[test]
    fn missing_dll_is_reported_not_panicked() {
        // This machine normally has no WinDivert.dll; even if it does, the call must not panic.
        let result = WinDivertHandle::open("true", WinDivertLayer::Network, 0, 0);
        match result {
            Ok(handle) => {
                let _ = handle.shutdown_recv();
                drop(handle);
            }
            Err(err) => assert!(err.native_error_code > 0),
        }
    }
}
