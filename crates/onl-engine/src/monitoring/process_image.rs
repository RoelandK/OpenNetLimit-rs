//! Reads the full path of the program a process runs, its display name and (best effort) its
//! Appx package name.

use crate::sys;
use std::ffi::c_void;
use onl_core::{normalize_process_name, windows_folders::file_name};
use std::ptr;

const SYSTEM_PROCESS_ID_INFORMATION: u32 = 88;
const MAX_PATH_CHARS: usize = 32767;

/// The program's full path, or None when no process has the ID or it runs no program file (the
/// kernel). Protected processes give theirs through the kernel query, so a copy of a program
/// under their name can't pass for them.
pub fn path_of(process_id: u32) -> Option<String> {
    if process_id == 0 || process_id == 4 {
        return None;
    }
    queried(process_id).or_else(|| from_kernel(process_id))
}

/// Asks the process, which takes only the right to query its basic information.
pub fn queried(process_id: u32) -> Option<String> {
    let handle = sys::open_process(sys::PROCESS_QUERY_LIMITED_INFORMATION, process_id).ok()?;
    let mut buffer = vec![0u16; MAX_PATH_CHARS + 1];
    let mut size = buffer.len() as u32;
    let ok = unsafe {
        sys::QueryFullProcessImageNameW(handle.raw(), 0, buffer.as_mut_ptr(), &mut size)
    };
    if ok != 0 {
        Some(String::from_utf16_lossy(&buffer[..size as usize]))
    } else {
        None
    }
}

#[repr(C)]
struct ProcessIdInformation {
    process_id: usize,
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

/// Asks the kernel, which names any process's program without opening the process, even one
/// that keeps everyone out. It answers with a device path, turned back into a drive letter here.
pub fn from_kernel(process_id: u32) -> Option<String> {
    let mut buffer = vec![0u16; MAX_PATH_CHARS];
    let mut info = ProcessIdInformation {
        process_id: process_id as usize,
        length: 0,
        maximum_length: (MAX_PATH_CHARS * 2) as u16,
        buffer: buffer.as_mut_ptr(),
    };
    let mut returned = 0u32;
    let status = unsafe {
        sys::NtQuerySystemInformation(
            SYSTEM_PROCESS_ID_INFORMATION,
            &mut info as *mut _ as *mut c_void,
            std::mem::size_of::<ProcessIdInformation>() as u32,
            &mut returned,
        )
    };
    if status != 0 || info.length == 0 {
        return None;
    }
    let count = info.length as usize / 2;
    let text = String::from_utf16_lossy(&buffer[..count.min(buffer.len())]);
    Some(drive_path(&text))
}

/// The device path with its volume swapped for the drive it's mounted as, or as it came when
/// none matches.
pub fn drive_path(device_path: &str) -> String {
    let mask = unsafe { sys::GetLogicalDrives() };
    for bit in 0..26u32 {
        if mask & (1 << bit) == 0 {
            continue;
        }
        let drive = format!("{}:", (b'A' + bit as u8) as char);
        let wide = sys::path_to_wide(&drive);
        let mut target = vec![0u16; 1024];
        let length = unsafe { sys::QueryDosDeviceW(wide.as_ptr(), target.as_mut_ptr(), target.len() as u32) };
        if length == 0 {
            continue;
        }
        let device = sys::wide_to_string(&target[..length as usize]);
        let prefix = format!("{device}\\");
        if device_path.len() >= prefix.len() && device_path[..prefix.len()].eq_ignore_ascii_case(&prefix) {
            return format!("{drive}{}", &device_path[device.len()..]);
        }
    }
    const NETWORK: &str = r"\Device\Mup\";
    if device_path.len() >= NETWORK.len() && device_path[..NETWORK.len()].eq_ignore_ascii_case(NETWORK) {
        return format!(r"\\{}", &device_path[NETWORK.len()..]);
    }
    device_path.to_string()
}

/// A process's name (the way Windows shows it: file stem without ".exe") and full path.
pub fn identify(process_id: u32) -> (String, Option<String>) {
    let path = path_of(process_id);
    let name = path
        .as_deref()
        .and_then(file_name)
        .and_then(|file| normalize_process_name(Some(&file)))
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| {
            if process_id == 4 {
                "System".to_string()
            } else {
                String::new()
            }
        });
    (name, path)
}

/// The Appx package full name of a UWP/Store process, or None for ordinary programs.
pub fn appx_package_name(process_id: u32) -> Option<String> {
    if process_id == 0 || process_id == 4 {
        return None;
    }
    let handle = sys::open_process(sys::PROCESS_QUERY_LIMITED_INFORMATION, process_id).ok()?;
    let mut length: u32 = 0;
    unsafe {
        sys::GetPackageFullName(handle.raw(), &mut length, ptr::null_mut());
    }
    if length == 0 || length > 65_536 {
        return None;
    }
    let mut buffer = vec![0u16; length as usize];
    let result = unsafe { sys::GetPackageFullName(handle.raw(), &mut length, buffer.as_mut_ptr()) };
    if result == 0 {
        Some(sys::wide_to_string(&buffer))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_own_image_path_and_name() {
        let pid = std::process::id();
        let path = path_of(pid).expect("own process path");
        assert!(path.to_ascii_lowercase().ends_with(".exe"), "path was {path}");
        let (name, identified_path) = identify(pid);
        assert_eq!(identified_path.as_deref(), Some(path.as_str()));
        assert!(!name.is_empty());
        assert!(!name.to_ascii_lowercase().ends_with(".exe"));
    }

    #[test]
    fn system_and_idle_have_no_path() {
        assert_eq!(path_of(0), None);
        assert_eq!(path_of(4), None);
    }

    #[test]
    fn drive_path_leaves_unknown_devices_alone() {
        assert_eq!(drive_path(r"\Device\NotARealVolume\foo.exe"), r"\Device\NotARealVolume\foo.exe");
        assert_eq!(drive_path(r"\Device\Mup\server\share\x.exe"), r"\\server\share\x.exe");
    }
}
