//! Lists every program running on the PC with the process that started it, in one call to the kernel.

use crate::sys;
use onl_core::normalize_process_name;
use std::ptr;

/// One running process as the kernel lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningProcess {
    pub process_id: u32,
    /// The ID of the process that started it, as it was then. That one may have exited, and its
    /// ID may have gone to another process since.
    pub parent_id: u32,
    /// When it started, as a Windows FILETIME.
    pub started_at: i64,
    /// Its file's name, without ".exe".
    pub name: String,
}

const SYSTEM_PROCESS_INFORMATION_CLASS: u32 = 5;
const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;

/// Lists every running program. Returns an error message when the list can't be read.
pub fn read() -> Result<Vec<RunningProcess>, String> {
    let mut size: usize = 1 << 20;
    loop {
        let words = size.div_ceil(8);
        let mut buffer: Vec<u64> = vec![0; words];
        let mut needed: u32 = 0;
        let status = unsafe {
            sys::NtQuerySystemInformation(
                SYSTEM_PROCESS_INFORMATION_CLASS,
                buffer.as_mut_ptr() as *mut std::ffi::c_void,
                (words * 8) as u32,
                &mut needed,
            )
        };
        if status == STATUS_INFO_LENGTH_MISMATCH {
            size = (needed as usize).max(words * 8) + (64 << 10);
            continue;
        }
        if status != 0 {
            return Err(format!("reading the running processes failed (status {status:#x})"));
        }
        let bytes = unsafe { std::slice::from_raw_parts(buffer.as_ptr() as *const u8, words * 8) };
        return Ok(parse(bytes));
    }
}

fn read_u32(bytes: &[u8], at: usize) -> u32 {
    let mut b = [0u8; 4];
    b.copy_from_slice(&bytes[at..at + 4]);
    u32::from_ne_bytes(b)
}

fn read_u16(bytes: &[u8], at: usize) -> u16 {
    let mut b = [0u8; 2];
    b.copy_from_slice(&bytes[at..at + 2]);
    u16::from_ne_bytes(b)
}

fn read_i64(bytes: &[u8], at: usize) -> i64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&bytes[at..at + 8]);
    i64::from_ne_bytes(b)
}

fn read_usize(bytes: &[u8], at: usize) -> usize {
    let mut b = [0u8; std::mem::size_of::<usize>()];
    let n = b.len();
    b.copy_from_slice(&bytes[at..at + n]);
    usize::from_ne_bytes(b)
}

/// Parses SYSTEM_PROCESS_INFORMATION entries out of the buffer.
fn parse(bytes: &[u8]) -> Vec<RunningProcess> {
    let mut processes = Vec::with_capacity(256);
    let mut offset = 0usize;
    let base = bytes.as_ptr() as usize;
    let end = base + bytes.len();
    while offset + 100 <= bytes.len() {
        let entry = &bytes[offset..];
        let next = read_u32(entry, 0) as usize;
        let name_length = read_u16(entry, 56) as usize;
        let name_ptr = if std::mem::size_of::<usize>() == 8 {
            read_usize(entry, 64)
        } else {
            read_u32(entry, 60) as usize
        };
        let handle_count = if std::mem::size_of::<usize>() == 8 {
            read_u32(entry, 96)
        } else {
            read_u32(entry, 80)
        };
        // One that has exited stays listed until its last thread is off the processor. Its handles
        // are closed before anyone hears it exited, and nothing that runs a program has none.
        if handle_count != 0 {
            let process_id = if std::mem::size_of::<usize>() == 8 {
                read_usize(entry, 80) as u32
            } else {
                read_u32(entry, 68)
            };
            let parent_id = if std::mem::size_of::<usize>() == 8 {
                read_usize(entry, 88) as u32
            } else {
                read_u32(entry, 72)
            };
            let started_at = read_i64(entry, 32);
            let name = if name_length > 0
                && name_ptr != 0
                && name_ptr >= base
                && name_ptr + name_length <= end
            {
                let raw = unsafe {
                    std::slice::from_raw_parts(name_ptr as *const u16, name_length / 2)
                };
                normalize_process_name(Some(&String::from_utf16_lossy(raw))).unwrap_or_default()
            } else {
                String::new()
            };
            processes.push(RunningProcess {
                process_id,
                parent_id,
                started_at,
                name,
            });
        }
        if next == 0 {
            break;
        }
        if offset.checked_add(next).is_none_or(|o| o >= bytes.len()) {
            break;
        }
        offset += next;
    }
    processes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_this_process() {
        let processes = read().expect("process list");
        let me = processes
            .iter()
            .find(|p| p.process_id == std::process::id())
            .expect("this process is listed");
        assert!(me.started_at > 0);
        assert!(!processes.is_empty());
        let _ = ptr::null::<u8>();
    }
}
