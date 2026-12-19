//! Console helpers: whether stdin is redirected, and reading a line without echoing it.

use std::io::{Read, Write};

type Handle = *mut std::ffi::c_void;

const STD_INPUT_HANDLE: u32 = -10i32 as u32;
const ENABLE_PROCESSED_INPUT: u32 = 0x0001;
const ENABLE_LINE_INPUT: u32 = 0x0002;
const ENABLE_ECHO_INPUT: u32 = 0x0004;

#[link(name = "kernel32")]
extern "system" {
    fn GetStdHandle(n_std_handle: u32) -> Handle;
    fn GetConsoleMode(h_console_handle: Handle, lp_mode: *mut u32) -> i32;
    fn SetConsoleMode(h_console_handle: Handle, dw_mode: u32) -> i32;
    fn ReadConsoleW(
        h_console_input: Handle,
        lp_buffer: *mut u16,
        n_number_of_chars_to_read: u32,
        lp_number_of_chars_read: *mut u32,
        p_input_control: *mut std::ffi::c_void,
    ) -> i32;
}

/// `Console.IsInputRedirected`: true when standard input isn't a console.
pub fn stdin_is_redirected() -> bool {
    let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    if handle.is_null() || handle == (-1isize as Handle) {
        return true;
    }
    let mut mode = 0u32;
    unsafe { GetConsoleMode(handle, &mut mode) == 0 }
}

/// Asks for a line on stderr without showing what's typed (`Console.ReadKey(intercept: true)`
/// loop in `ApiKeyCommand.ReadHiddenLine`). Falls back to reading a line from stdin when the
/// input isn't a console.
pub fn read_hidden_line(prompt: &str) -> Option<String> {
    let mut err = std::io::stderr();
    let _ = err.write_all(prompt.as_bytes());
    let _ = err.flush();

    let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    let mut mode = 0u32;
    let is_console = !handle.is_null()
        && handle != (-1isize as Handle)
        && unsafe { GetConsoleMode(handle, &mut mode) != 0 };
    if !is_console {
        let mut line = String::new();
        let stdin = std::io::stdin();
        let mut lock = stdin.lock();
        let mut buf = [0u8; 1];
        loop {
            match lock.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if buf[0] == b'\n' {
                        break;
                    }
                    line.push(buf[0] as char);
                }
            }
        }
        let _ = writeln!(err);
        let _ = err.flush();
        return Some(line.trim_end_matches('\r').to_string());
    }

    let new_mode = mode & !(ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT);
    unsafe {
        SetConsoleMode(handle, new_mode);
    }
    let mut line = String::new();
    loop {
        let mut ch: u16 = 0;
        let mut read: u32 = 0;
        let ok = unsafe { ReadConsoleW(handle, &mut ch, 1, &mut read, std::ptr::null_mut()) };
        if ok == 0 || read == 0 {
            break;
        }
        let c = char::from_u32(ch as u32).unwrap_or('\0');
        if c == '\r' || c == '\n' {
            break;
        }
        if c == '\u{8}' {
            line.pop();
        } else if !c.is_control() {
            line.push(c);
        }
    }
    unsafe {
        SetConsoleMode(handle, mode);
    }
    let _ = writeln!(err);
    let _ = err.flush();
    Some(line)
}
