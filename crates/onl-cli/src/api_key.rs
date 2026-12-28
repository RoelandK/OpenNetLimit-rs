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
        if self.can_generate {
            return format!(
                "Usage: onl {0} set [--generate] | onl {0} clear | onl {0} create [--name NAME] [--generate] | onl {0} list | onl {0} revoke NAME|ID",
                self.command
            );
        }
        format!(
            "Usage: onl {} set | onl {} clear",
            self.command, self.command
        )
    }

    pub fn admin_hint(&self) -> String {
        format!(
            "Managing the {} needs administrator rights. Run onl from an Administrator terminal.",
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
                "Error: couldn't reach the OpenNetLimit-RS service on this PC. {}",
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
    let verb = args
        .first()
        .map(|a| a.to_ascii_lowercase())
        .unwrap_or_default();
    match verb.as_str() {
        "create" | "add" => run_create(args, terminal, send_pipe),
        "list" | "ls" => run_list(args, terminal, send_pipe),
        "revoke" | "remove" | "delete" => run_revoke(args, terminal, send_pipe),
        _ => run_kind(&REST, args, terminal, send_pipe),
    }
}

/// Sends a management pipe command and reports service errors the same way set/clear do.
fn send_management(
    command: &str,
    terminal: &mut Terminal<'_>,
    send_pipe: &SendPipe<'_>,
) -> Result<String, i32> {
    let reply = match send_pipe(command) {
        Ok(reply) => reply,
        Err(err) => {
            let _ = writeln!(
                terminal.error,
                "Error: couldn't reach the OpenNetLimit-RS service on this PC. {}",
                err.message()
            );
            return Err(1);
        }
    };
    let (succeeded, body) = reply;
    if !succeeded {
        if crate::transport::is_admin_refusal(&body) {
            let _ = writeln!(terminal.error, "{}", REST.admin_hint());
        } else {
            let message = field(&body, "error").unwrap_or_else(|| body.clone());
            let _ = writeln!(terminal.error, "Error: {message}");
        }
        return Err(1);
    }
    Ok(body)
}

fn run_create(args: &[String], terminal: &mut Terminal<'_>, send_pipe: &SendPipe<'_>) -> i32 {
    let mut generate = false;
    let mut name: Option<String> = None;
    let mut index = 1;
    while index < args.len() {
        let arg = &args[index];
        if arg.eq_ignore_ascii_case("--generate") {
            generate = true;
            index += 1;
        } else if arg.eq_ignore_ascii_case("--name") {
            if index + 1 >= args.len() {
                let _ = writeln!(terminal.error, "Error: --name needs a value.");
                let _ = writeln!(terminal.error, "{}", REST.usage());
                return 1;
            }
            name = Some(args[index + 1].clone());
            index += 2;
        } else if let Some(value) = arg.strip_prefix("--name=") {
            name = Some(value.to_string());
            index += 1;
        } else {
            let _ = writeln!(
                terminal.error,
                "Error: a key isn't taken on the command line, where any program can read it. Pipe it in, or type it at the prompt."
            );
            let _ = writeln!(terminal.error, "{}", REST.usage());
            return 1;
        }
    }
    let mut generated = false;
    let key = if generate {
        generated = true;
        new_key()
    } else {
        let Some(key) = read_key(&REST, terminal) else {
            return 1;
        };
        key
    };
    let key_json = serde_json::to_string(&key).unwrap_or_else(|_| "\"\"".to_string());
    let command = match &name {
        Some(name) => format!(
            "CREATE_API_KEY {{\"name\":{},\"key\":{}}}",
            serde_json::to_string(name).unwrap_or_else(|_| "\"\"".to_string()),
            key_json
        ),
        None => format!("CREATE_API_KEY {{\"key\":{key_json}}}"),
    };
    let body = match send_management(&command, terminal, send_pipe) {
        Ok(body) => body,
        Err(code) => return code,
    };
    let message = field(&body, "message").unwrap_or_else(|| "Done.".to_string());
    if generated {
        let _ = writeln!(terminal.out, "{key}");
        let _ = writeln!(
            terminal.error,
            "That's the new key, shown this once. Give it to your scripts in OPENNETLIMIT_API_KEY."
        );
        let _ = writeln!(terminal.error, "{message}");
    } else {
        let _ = writeln!(terminal.out, "{message}");
    }
    0
}

fn run_list(args: &[String], terminal: &mut Terminal<'_>, send_pipe: &SendPipe<'_>) -> i32 {
    if args.len() > 1 {
        let _ = writeln!(terminal.error, "{}", REST.usage());
        return 1;
    }
    let body = match send_management("API_KEYS", terminal, send_pipe) {
        Ok(body) => body,
        Err(code) => return code,
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&body) else {
        let _ = writeln!(terminal.error, "Error: the service sent an invalid answer.");
        return 1;
    };
    let keys = value.get("keys").and_then(|k| k.as_array()).cloned().unwrap_or_default();
    let env_key = value
        .get("environmentKey")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if keys.is_empty() {
        if env_key {
            let _ = writeln!(
                terminal.out,
                "No saved API keys. The service uses OPENNETLIMIT_API_KEY from its Environment value."
            );
        } else {
            let _ = writeln!(terminal.out, "No saved API keys.");
        }
        return 0;
    }
    let rows: Vec<(String, String, String, String)> = keys
        .iter()
        .map(|key| {
            let name = key.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let id = key.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let created = format_time(key.get("createdAt").and_then(|v| v.as_str()));
            let last_used = match key.get("lastUsedAt").and_then(|v| v.as_str()) {
                Some(time) if !time.trim().is_empty() => format_time(Some(time)),
                _ => "never".to_string(),
            };
            (name, id, created, last_used)
        })
        .collect();
    let name_w = rows.iter().map(|r| r.0.chars().count()).max().unwrap_or(4).max(4);
    let id_w = rows.iter().map(|r| r.1.chars().count()).max().unwrap_or(2).max(2);
    let created_w = rows.iter().map(|r| r.2.chars().count()).max().unwrap_or(7).max(7);
    let _ = writeln!(
        terminal.out,
        "{:<name_w$}  {:<id_w$}  {:<created_w$}  LAST USED",
        "NAME", "ID", "CREATED"
    );
    for (name, id, created, last_used) in rows {
        let _ = writeln!(
            terminal.out,
            "{:<name_w$}  {:<id_w$}  {:<created_w$}  {last_used}",
            name, id, created
        );
    }
    if env_key {
        let _ = writeln!(
            terminal.error,
            "OPENNETLIMIT_API_KEY is also set in the service's Environment value; saved keys take priority."
        );
    }
    0
}

fn format_time(raw: Option<&str>) -> String {
    let Some(raw) = raw else {
        return "-".to_string();
    };
    match chrono::DateTime::parse_from_rfc3339(raw) {
        Ok(time) => time
            .with_timezone(&chrono::Local)
            .format("%Y-%m-%d %H:%M:%S")
            .to_string(),
        Err(_) => raw.to_string(),
    }
}

fn run_revoke(args: &[String], terminal: &mut Terminal<'_>, send_pipe: &SendPipe<'_>) -> i32 {
    if args.len() != 2 || args[1].trim().is_empty() {
        let _ = writeln!(terminal.error, "{}", REST.usage());
        return 1;
    }
    let target = args[1].trim();
    let command = format!(
        "REVOKE_API_KEY {{\"idOrName\":{}}}",
        serde_json::to_string(target).unwrap_or_else(|_| "\"\"".to_string())
    );
    let body = match send_management(&command, terminal, send_pipe) {
        Ok(body) => body,
        Err(code) => return code,
    };
    let message = field(&body, "message").unwrap_or_else(|| "Done.".to_string());
    let _ = writeln!(terminal.out, "{message}");
    0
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
            let code = if kind.can_generate && kind.pipe_name == REST.pipe_name {
                run(&args, &mut terminal, sender)
            } else {
                run_kind(kind, &args, &mut terminal, sender)
            };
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
            "Error: couldn't reach the OpenNetLimit-RS service on this PC. The operation has timed out."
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
    fn create_generate_sends_a_named_key_and_prints_it_once() {
        let mut terminal = FakeTerminal::redirected("");
        let sent = RefCell::new(None);
        let exit = terminal.run(&["create", "--name", "Laptop", "--generate"], &|command| {
            *sent.borrow_mut() = Some(command.to_string());
            Ok((true, r#"{"ok":true,"message":"Saved the API key \"Laptop\"."}"#.to_string()))
        });
        let printed = terminal.out_text();
        assert_eq!(exit, 0);
        assert_eq!(printed.len(), 64);
        let sent = sent.borrow().clone().unwrap();
        assert!(sent.starts_with("CREATE_API_KEY {"), "{sent}");
        assert!(sent.contains("\"name\":\"Laptop\""), "{sent}");
        assert!(sent.contains(&format!("\"key\":\"{printed}\"")), "{sent}");
        assert!(terminal.err_text().contains("shown this once"));
    }

    #[test]
    fn create_with_typed_key_and_no_name_uses_service_default() {
        let mut terminal = FakeTerminal::redirected(&format!("{NEW_KEY}\n"));
        let sent = RefCell::new(None);
        let exit = terminal.run(&["create"], &|command| {
            *sent.borrow_mut() = Some(command.to_string());
            Ok((true, r#"{"ok":true,"message":"Saved."}"#.to_string()))
        });
        assert_eq!(exit, 0);
        assert_eq!(
            sent.borrow().as_deref(),
            Some(format!("CREATE_API_KEY {{\"key\":\"{NEW_KEY}\"}}").as_str())
        );
        assert_eq!(terminal.out_text(), "Saved.");
    }

    #[test]
    fn list_prints_names_ids_and_last_used() {
        let mut terminal = FakeTerminal::redirected("");
        let sent = RefCell::new(None);
        let reply = r#"{"keys":[{"id":"11111111-1111-1111-1111-111111111111","name":"Laptop","createdAt":"2026-12-28T10:00:00Z","lastUsedAt":"2026-12-28T11:30:00Z"},{"id":"22222222-2222-2222-2222-222222222222","name":"Server","createdAt":"2026-12-28T10:05:00Z","lastUsedAt":null}],"environmentKey":false}"#;
        let exit = terminal.run(&["list"], &|command| {
            *sent.borrow_mut() = Some(command.to_string());
            Ok((true, reply.to_string()))
        });
        assert_eq!(exit, 0);
        assert_eq!(sent.borrow().as_deref(), Some("API_KEYS"));
        let out = terminal.out_text();
        assert!(out.contains("NAME") && out.contains("LAST USED"), "{out}");
        assert!(out.contains("Laptop") && out.contains("11111111-1111-1111-1111-111111111111"), "{out}");
        assert!(out.contains("Server") && out.contains("never"), "{out}");
        assert!(!out.contains("2026-12-28T11:30:00Z"), "{out}");
    }

    #[test]
    fn revoke_sends_the_name_or_id_and_prints_the_message() {
        let mut terminal = FakeTerminal::redirected("");
        let sent = RefCell::new(None);
        let exit = terminal.run(&["revoke", "Laptop"], &|command| {
            *sent.borrow_mut() = Some(command.to_string());
            Ok((true, r#"{"ok":true,"message":"Revoked the API key \"Laptop\"."}"#.to_string()))
        });
        assert_eq!(exit, 0);
        assert_eq!(
            sent.borrow().as_deref(),
            Some(r#"REVOKE_API_KEY {"idOrName":"Laptop"}"#)
        );
        assert_eq!(terminal.out_text(), "Revoked the API key \"Laptop\".");

        let mut terminal = FakeTerminal::redirected("");
        assert_eq!(terminal.run(&["revoke"], &|_| panic!("nothing should be sent")), 1);
        assert!(terminal.err_text().contains("api-key revoke NAME|ID"));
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
