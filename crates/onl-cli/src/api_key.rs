//! Port of `ApiKeyCommand.cs`: `onl api-key` and `onl virustotal-key`, with `set` and `clear`.
//!
//! The key is never written by the CLI itself. It goes to the service over the local named pipe
//! (`SET_API_KEY {"key":"..."}` / `SET_VIRUSTOTAL_KEY ...`), which takes it only from an
//! administrator, and the service keeps it where only it can read it. It's never taken on the
//! command line, where any program can read it.

use crate::pipe::PipeError;
use std::io::{Read, Write};

/// One of the keys the service keeps.
pub struct SavedKey {
    /// What `onl` calls it.
    pub command: &'static str,
    /// What messages call it.
    pub name: &'static str,
    /// What the pipe's SET_ and CLEAR_ commands call it.
    pub pipe_name: &'static str,
    /// Whether `--generate` can make one, which it can't for another company's key.
    pub can_generate: bool,
}

pub const REST: SavedKey = SavedKey {
    command: "api-key",
    name: "API key",
    pipe_name: "API_KEY",
    can_generate: true,
};

pub const VIRUSTOTAL: SavedKey = SavedKey {
    command: "virustotal-key",
    name: "VirusTotal key",
    pipe_name: "VIRUSTOTAL_KEY",
    can_generate: false,
};

impl SavedKey {
    pub fn usage(&self) -> String {
        let generate = if self.can_generate { " [--generate]" } else { "" };
        format!(
            "Usage: onl {} set{generate} | onl {} clear",
            self.command, self.command
        )
    }

    pub fn admin_hint(&self) -> String {
        format!(
            "Setting or clearing the {} needs administrator rights. Run onl from an Administrator terminal.",
            self.name
        )
    }
}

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

fn run_kind(
    kind: &SavedKey,
    args: &[String],
    terminal: &mut Terminal<'_>,
    send_pipe: &SendPipe<'_>,
) -> i32 {
    let verb = args
        .first()
        .map(|a| a.to_ascii_lowercase())
        .unwrap_or_default();
    let generate = kind.can_generate
        && verb == "set"
        && args.len() == 2
        && args[1].eq_ignore_ascii_case("--generate");
    if args.len() > 1 && !generate {
        // Not repeated back: it can be the key itself.
        if verb == "set" {
            let _ = writeln!(
                terminal.error,
                "Error: a key isn't taken on the command line, where any program can read it. Pipe it in, or type it at the prompt."
            );
        }
        let _ = writeln!(terminal.error, "{}", kind.usage());
        return 1;
    }
    let command: String;
    let mut generated: Option<String> = None;
    match verb.as_str() {
        "set" => {
            let key = if generate {
                let key = new_key();
                generated = Some(key.clone());
                Some(key)
            } else {
                read_key(kind, terminal)
            };
            let Some(key) = key else {
                return 1;
            };
            let payload = format!(
                "{{\"key\":{}}}",
                serde_json::to_string(&key).unwrap_or_else(|_| "\"\"".into())
            );
            command = format!("SET_{} {payload}", kind.pipe_name);
        }
        "clear" => {
            command = format!("CLEAR_{}", kind.pipe_name);
        }
        _ => {
            let _ = writeln!(terminal.error, "{}", kind.usage());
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
            let _ = writeln!(terminal.error, "{}", kind.admin_hint());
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

pub fn run(
    args: &[String],
    terminal: &mut Terminal<'_>,
    send_pipe: &SendPipe<'_>,
) -> i32 {
    run_kind(&REST, args, terminal, send_pipe)
}

pub fn run_virustotal(
    args: &[String],
    terminal: &mut Terminal<'_>,
    send_pipe: &SendPipe<'_>,
) -> i32 {
    run_kind(&VIRUSTOTAL, args, terminal, send_pipe)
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
fn read_key(kind: &SavedKey, terminal: &mut Terminal<'_>) -> Option<String> {
    let key: Option<String>;
    if terminal.input_redirected {
        let mut raw = Vec::new();
        let _ = terminal.input.read_to_end(&mut raw);
        key = Some(String::from_utf8_lossy(&raw).trim().to_string());
    } else {
        let first = (terminal.read_hidden)(&format!("{}: ", kind.name))
            .map(|s| s.trim().to_string());
        if let Some(first_key) = &first {
            if !first_key.is_empty() {
                let second = (terminal.read_hidden)("Type it again: ")
                    .map(|s| s.trim().to_string());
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
                "{}",
                if kind.can_generate {
                    "Error: no key given. Pipe one in, type one at the prompt, or use --generate."
                } else {
                    "Error: no key given. Pipe one in, or type one at the prompt."
                }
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
            self.run_kind(&REST, args, sender)
        }
        fn run_kind(&mut self, kind: &SavedKey, args: &[&str], sender: &SendPipe<'_>) -> i32 {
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
            let code = run_kind(kind, &args, &mut terminal, sender);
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
    fn set_refuses_a_key_on_the_command_line() {
        let mut terminal = FakeTerminal::redirected("");
        let sent = RefCell::new(false);
        let exit = terminal.run(&["set", "my-secret-key"], &|_| {
            *sent.borrow_mut() = true;
            Ok((true, "{}".to_string()))
        });
        assert_eq!(exit, 1);
        assert!(!*sent.borrow());
        let err = terminal.err_text();
        assert!(err.contains("a key isn't taken on the command line"), "{err}");
        assert!(!err.contains("my-secret-key"), "the key must not be echoed back: {err}");
        assert!(err.contains("Usage: onl api-key set [--generate] | onl api-key clear"));
    }

    #[test]
    fn virustotal_key_uses_its_own_pipe_commands_and_refuses_generate() {
        let mut terminal = FakeTerminal::redirected("vt-key-0123456789abcdef\n");
        let sent = RefCell::new(None);
        let exit = terminal.run_kind(&VIRUSTOTAL, &["set"], &|command| {
            *sent.borrow_mut() = Some(command.to_string());
            Ok((true, r#"{"ok":true,"message":"Saved the VirusTotal key."}"#.to_string()))
        });
        assert_eq!(exit, 0);
        assert_eq!(
            sent.borrow().as_deref(),
            Some(r#"SET_VIRUSTOTAL_KEY {"key":"vt-key-0123456789abcdef"}"#)
        );
        assert_eq!(terminal.out_text(), "Saved the VirusTotal key.");

        let mut terminal = FakeTerminal::redirected("");
        let sent = RefCell::new(None);
        let exit = terminal.run_kind(&VIRUSTOTAL, &["clear"], &|command| {
            *sent.borrow_mut() = Some(command.to_string());
            Ok((true, "{}".to_string()))
        });
        assert_eq!(exit, 0);
        assert_eq!(sent.borrow().as_deref(), Some("CLEAR_VIRUSTOTAL_KEY"));

        // VirusTotal keys can't be generated: --generate is treated as an argument.
        let mut terminal = FakeTerminal::redirected("");
        let exit = terminal.run_kind(&VIRUSTOTAL, &["set", "--generate"], &|_| {
            panic!("nothing should be sent")
        });
        assert_eq!(exit, 1);
        assert!(terminal.err_text().contains("a key isn't taken on the command line"));
        assert!(terminal.err_text().contains("Usage: onl virustotal-key set | onl virustotal-key clear"));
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

        let mut terminal = FakeTerminal::redirected("   ");
        let exit = terminal.run_kind(&VIRUSTOTAL, &["set"], &|_| panic!("nothing should be sent"));
        assert_eq!(exit, 1);
        let err = terminal.err_text();
        assert!(err.contains("Error: no key given. Pipe one in, or type one at the prompt."));
        assert!(!err.contains("--generate"));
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
