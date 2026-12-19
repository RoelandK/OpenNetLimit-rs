//! Port of `ApiKeyCommand.cs`: `onl api-key set [--generate]` and `onl api-key clear`.
//!
//! The key is never written by the CLI itself. It goes to the service over the local named pipe
//! (`SET_API_KEY {"key":"..."}`), which takes it only from an administrator, and the service keeps
//! it in its own Windows Credential Manager entry (target `OpenNetLimit/ApiKey`, LocalSystem's
//! credential store; DPAPI-protected legacy file `%ProgramData%\OpenNetLimit\apikey.protected`).

use crate::pipe::PipeError;
use std::io::{Read, Write};

pub const USAGE: &str = "Usage: onl api-key set [--generate] | onl api-key clear";

pub const ADMIN_HINT: &str =
    "Setting or clearing the API key needs administrator rights. Run onl from an Administrator terminal.";

/// Where the key comes from and where the answers go. Tests fill it in.
pub struct Terminal<'a> {
    pub out: &'a mut dyn Write,
    pub error: &'a mut dyn Write,
    pub input_redirected: bool,
    pub input: &'a mut dyn Read,
    /// Asks for a line without showing what's typed.
    pub read_hidden: &'a mut dyn FnMut(&str) -> Option<String>,
}

/// The sender signature: one pipe command, one reply.
pub type SendPipe<'a> = dyn Fn(&str) -> Result<(bool, String), PipeError> + 'a;

pub fn run(
    args: &[String],
    terminal: &mut Terminal<'_>,
    send_pipe: &SendPipe<'_>,
) -> i32 {
    let verb = args
        .first()
        .map(|a| a.to_ascii_lowercase())
        .unwrap_or_default();
    let command: String;
    let mut generated: Option<String> = None;
    match verb.as_str() {
        "set" => {
            let generate = args
                .iter()
                .any(|a| a.eq_ignore_ascii_case("--generate"));
            let key = if generate {
                let key = new_key();
                generated = Some(key.clone());
                Some(key)
            } else {
                read_key(terminal)
            };
            let Some(key) = key else {
                return 1;
            };
            let payload = format!(
                "{{\"key\":{}}}",
                serde_json::to_string(&key).unwrap_or_else(|_| "\"\"".into())
            );
            command = format!("SET_API_KEY {payload}");
        }
        "clear" => {
            command = "CLEAR_API_KEY".to_string();
        }
        _ => {
            let _ = writeln!(terminal.error, "{USAGE}");
            return 1;
        }
    }

    let reply = match send_pipe(&command) {
        Ok(reply) => reply,
        Err(err) => {
            let _ = writeln!(
                terminal.error,
                "Error: couldn't reach the OpenNetLimit service on this PC. {}",
                err.message()
            );
            return 1;
        }
    };

    let (succeeded, body) = reply;
    if !succeeded {
        if crate::transport::is_admin_refusal(&body) {
            let _ = writeln!(terminal.error, "{ADMIN_HINT}");
        } else {
            let message = field(&body, "error").unwrap_or_else(|| body.clone());
            let _ = writeln!(terminal.error, "Error: {message}");
        }
        return 1;
    }

    let message = field(&body, "message").unwrap_or_else(|| "Done.".to_string());
    match generated {
        None => {
            let _ = writeln!(terminal.out, "{message}");
            0
        }
        Some(key) => {
            // Only the key on stdout, so a script can capture it.
            let _ = writeln!(terminal.out, "{key}");
            let _ = writeln!(
                terminal.error,
                "That's the new key, shown this once. Give it to your scripts in OPENNETLIMIT_API_KEY."
            );
            let _ = writeln!(terminal.error, "{message}");
            0
        }
    }
}

/// 32 random bytes as lower-case hex, which travels in a header as it is.
pub fn new_key() -> String {
    let mut bytes = [0u8; 32];
    let ok = unsafe { BCryptGenRandom(std::ptr::null_mut(), bytes.as_mut_ptr(), 32, 2) };
    if ok != 0 {
        // Practically unreachable on Windows; fall back to a time/pid mix rather than panic.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let pid = std::process::id() as u128;
        let mut state = now ^ (pid << 64) ^ 0x9E37_79B9_7F4A_7C15u128;
        for chunk in bytes.chunks_mut(8) {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let le = state.to_le_bytes();
            chunk.copy_from_slice(&le[..chunk.len()]);
        }
    }
    let mut out = String::with_capacity(64);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[link(name = "bcrypt")]
extern "system" {
    fn BCryptGenRandom(
        h_algorithm: *mut std::ffi::c_void,
        pb_buffer: *mut u8,
        cb_buffer: u32,
        dw_flags: u32,
    ) -> i32;
}

/// The key piped in, or typed twice at a prompt that doesn't show it. `None`, with why on stderr,
/// when there's none.
fn read_key(terminal: &mut Terminal<'_>) -> Option<String> {
    let key: Option<String>;
    if terminal.input_redirected {
        let mut raw = Vec::new();
        let _ = terminal.input.read_to_end(&mut raw);
        key = Some(String::from_utf8_lossy(&raw).trim().to_string());
    } else {
        let first = (terminal.read_hidden)("API key: ").map(|s| s.trim().to_string());
        if let Some(first_key) = &first {
            if !first_key.is_empty() {
                let second = (terminal.read_hidden)("Type it again: ").map(|s| s.trim().to_string());
                if second.as_deref() != Some(first_key.as_str()) {
                    let _ = writeln!(
                        terminal.error,
                        "Error: the two keys don't match. Nothing was changed."
                    );
                    return None;
                }
            }
        }
        key = first;
    }
    match key {
        Some(k) if !k.is_empty() => Some(k),
        _ => {
            let _ = writeln!(
                terminal.error,
                "Error: no key given. Pipe one in, type one at the prompt, or use --generate."
            );
            None
        }
    }
}

fn field(json: &str, name: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(json).ok()?;
    match value {
        serde_json::Value::Object(map) => match map.get(name) {
            Some(serde_json::Value::String(s)) => Some(s.clone()),
            _ => None,
        },
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct FakeTerminal {
        out: Vec<u8>,
        error: Vec<u8>,
        input: std::io::Cursor<Vec<u8>>,
        input_redirected: bool,
        prompts: Vec<String>,
        hidden: std::collections::VecDeque<String>,
    }

    impl FakeTerminal {
        fn redirected(input: &str) -> Self {
            Self {
                out: Vec::new(),
                error: Vec::new(),
                input: std::io::Cursor::new(input.as_bytes().to_vec()),
                input_redirected: true,
                prompts: Vec::new(),
                hidden: Default::default(),
            }
        }
        fn interactive() -> Self {
            Self {
                input_redirected: false,
                ..Self::redirected("")
            }
        }
        fn out_text(&self) -> String {
            String::from_utf8_lossy(&self.out).trim().to_string()
        }
        fn err_text(&self) -> String {
            String::from_utf8_lossy(&self.error).into_owned()
        }
        fn run(&mut self, args: &[&str], sender: &SendPipe<'_>) -> i32 {
            let mut hidden = std::mem::take(&mut self.hidden);
            let mut prompts = Vec::new();
            let mut read_hidden = |prompt: &str| {
                prompts.push(prompt.to_string());
                hidden.pop_front()
            };
            let mut terminal = Terminal {
                out: &mut self.out,
                error: &mut self.error,
                input_redirected: self.input_redirected,
                input: &mut self.input,
                read_hidden: &mut read_hidden,
            };
            let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
            let code = run(&args, &mut terminal, sender);
            drop(terminal);
            self.hidden = hidden;
            self.prompts = prompts;
            code
        }
    }

    const OLD_KEY: &str = "old-key-0123456789abcdef";
    const NEW_KEY: &str = "new-key-0123456789abcdef";

    #[test]
    fn set_sends_a_piped_key_over_the_pipe() {
        let mut terminal = FakeTerminal::redirected(&format!("  {NEW_KEY}\r\n"));
        let sent = RefCell::new(None);
        let exit = terminal.run(&["set"], &|command| {
            *sent.borrow_mut() = Some(command.to_string());
            Ok((true, r#"{"ok":true,"message":"Saved the API key."}"#.to_string()))
        });
        assert_eq!(exit, 0);
        assert_eq!(
            sent.borrow().as_deref(),
            Some(format!("SET_API_KEY {{\"key\":\"{NEW_KEY}\"}}").as_str())
        );
        assert_eq!(terminal.out_text(), "Saved the API key.");
        assert_eq!(terminal.err_text(), "");
    }

    #[test]
    fn set_generate_sends_a_new_key_and_prints_it_once() {
        let mut terminal = FakeTerminal::redirected("");
        let sent = RefCell::new(None);
        let exit = terminal.run(&["set", "--generate"], &|command| {
            *sent.borrow_mut() = Some(command.to_string());
            Ok((true, r#"{"ok":true,"message":"Saved the API key."}"#.to_string()))
        });
        let printed = terminal.out_text();
        assert_eq!(exit, 0);
        assert_eq!(printed.len(), 64);
        assert!(printed.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        assert_eq!(
            sent.borrow().as_deref(),
            Some(format!("SET_API_KEY {{\"key\":\"{printed}\"}}").as_str())
        );
        assert!(terminal.err_text().contains("shown this once"));
        assert!(terminal.err_text().contains("Saved the API key."));
    }

    #[test]
    fn set_generate_flag_is_case_insensitive() {
        let mut terminal = FakeTerminal::redirected("");
        let exit = terminal.run(&["SET", "--GENERATE"], &|_| Ok((true, "{}".to_string())));
        assert_eq!(exit, 0);
        assert_eq!(terminal.out_text().len(), 64);
        assert!(terminal.err_text().contains("Done."));
    }

    #[test]
    fn set_typed_twice_without_a_match_sends_nothing() {
        let mut terminal = FakeTerminal::interactive();
        terminal.hidden = [NEW_KEY.to_string(), OLD_KEY.to_string()].into_iter().collect();
        let sent = RefCell::new(false);
        let exit = terminal.run(&["set"], &|_| {
            *sent.borrow_mut() = true;
            Ok((true, "{}".to_string()))
        });
        assert_eq!(exit, 1);
        assert!(!*sent.borrow());
        assert!(terminal.err_text().contains("don't match"));
        assert_eq!(
            terminal.prompts,
            vec!["API key: ".to_string(), "Type it again: ".to_string()]
        );
    }

    #[test]
    fn set_typed_twice_matching_sends_the_key() {
        let mut terminal = FakeTerminal::interactive();
        terminal.hidden = [NEW_KEY.to_string(), NEW_KEY.to_string()].into_iter().collect();
        let sent = RefCell::new(None);
        let exit = terminal.run(&["set"], &|command| {
            *sent.borrow_mut() = Some(command.to_string());
            Ok((true, r#"{"message":"Saved."}"#.to_string()))
        });
        assert_eq!(exit, 0);
        assert_eq!(
            sent.borrow().as_deref(),
            Some(format!("SET_API_KEY {{\"key\":\"{NEW_KEY}\"}}").as_str())
        );
        assert_eq!(terminal.out_text(), "Saved.");
    }

    #[test]
    fn set_with_no_key_reports_how_to_give_one() {
        let mut terminal = FakeTerminal::redirected("   \r\n");
        let exit = terminal.run(&["set"], &|_| panic!("nothing should be sent"));
        assert_eq!(exit, 1);
        assert!(terminal.err_text().contains("no key given"));
        assert!(terminal.err_text().contains("--generate"));
    }

    #[test]
    fn clear_sends_clear_api_key() {
        let mut terminal = FakeTerminal::redirected("");
        let sent = RefCell::new(None);
        let exit = terminal.run(&["clear"], &|command| {
            *sent.borrow_mut() = Some(command.to_string());
            Ok((true, r#"{"ok":true,"message":"Removed the saved API key."}"#.to_string()))
        });
        assert_eq!(exit, 0);
        assert_eq!(sent.borrow().as_deref(), Some("CLEAR_API_KEY"));
        assert_eq!(terminal.out_text(), "Removed the saved API key.");
    }

    #[test]
    fn unknown_or_missing_verb_prints_usage() {
        for args in [vec![], vec!["nope"]] {
            let mut terminal = FakeTerminal::redirected("");
            let exit = terminal.run(&args, &|_| panic!("nothing should be sent"));
            assert_eq!(exit, 1);
            assert!(terminal.err_text().contains("Usage: onl api-key set [--generate] | onl api-key clear"));
        }
    }

    #[test]
    fn admin_refusal_says_to_use_an_administrator_terminal() {
        for verb in ["set", "clear"] {
            let mut terminal = FakeTerminal::redirected(NEW_KEY);
            let exit = terminal.run(&[verb], &|_| {
                Ok((false, r#"{"error":"unauthorized: admin required"}"#.to_string()))
            });
            assert_eq!(exit, 1);
            assert!(terminal.err_text().contains("Administrator terminal"));
            assert!(!terminal.err_text().contains("unauthorized"));
        }
    }

    #[test]
    fn other_error_shows_the_services_reason() {
        let mut terminal = FakeTerminal::redirected(NEW_KEY);
        let exit = terminal.run(&["set"], &|_| {
            Ok((false, r#"{"error":"the key needs at least 16 characters"}"#.to_string()))
        });
        assert_eq!(exit, 1);
        assert_eq!(
            terminal.err_text().trim(),
            "Error: the key needs at least 16 characters"
        );
    }

    #[test]
    fn unreachable_service_says_so_with_the_reason() {
        let mut terminal = FakeTerminal::redirected(NEW_KEY);
        let exit = terminal.run(&["clear"], &|_| Err(PipeError::ConnectTimeout));
        assert_eq!(exit, 1);
        assert_eq!(
            terminal.err_text().trim(),
            "Error: couldn't reach the OpenNetLimit service on this PC. The operation has timed out."
        );
    }

    #[test]
    fn missing_message_field_defaults_to_done() {
        let mut terminal = FakeTerminal::redirected("");
        let exit = terminal.run(&["clear"], &|_| Ok((true, "{}".to_string())));
        assert_eq!(exit, 0);
        assert_eq!(terminal.out_text(), "Done.");
    }

    #[test]
    fn new_key_is_64_lowercase_hex_and_unique() {
        let a = new_key();
        let b = new_key();
        assert_eq!(a.len(), 64);
        assert!(a.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')));
        assert_ne!(a, b);
    }

    /// Round-trip through a fake service that keeps the key in a temp file (standing in for the
    /// service's Credential Manager store): set stores it, clear removes it.
    #[test]
    fn api_key_round_trip_set_then_clear() {
        let dir = std::env::temp_dir().join(format!("onl-apikey-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let store = dir.join("api-key-roundtrip.txt");
        let _ = std::fs::remove_file(&store);
        let sender = |command: &str| -> Result<(bool, String), PipeError> {
            if command == "CLEAR_API_KEY" {
                let _ = std::fs::remove_file(&store);
                return Ok((true, r#"{"ok":true,"message":"Removed the saved API key."}"#.to_string()));
            }
            if let Some(json) = command.strip_prefix("SET_API_KEY ") {
                let value: serde_json::Value = serde_json::from_str(json).unwrap();
                let key = value["key"].as_str().unwrap().to_string();
                std::fs::write(&store, key).unwrap();
                return Ok((true, r#"{"ok":true,"message":"Saved the API key."}"#.to_string()));
            }
            Ok((false, r#"{"error":"unknown command"}"#.to_string()))
        };

        let mut terminal = FakeTerminal::redirected(&format!("{NEW_KEY}\n"));
        assert_eq!(terminal.run(&["set"], &sender), 0);
        assert_eq!(std::fs::read_to_string(&store).unwrap(), NEW_KEY);

        let mut terminal = FakeTerminal::redirected("");
        assert_eq!(terminal.run(&["clear"], &sender), 0);
        assert!(!store.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
