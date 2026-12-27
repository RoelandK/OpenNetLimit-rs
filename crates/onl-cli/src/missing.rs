//! Port of `MissingRules.cs` / `MissingPrograms.cs`: the rules on a program that isn't on this PC
//! any more. It says so only when that's certain: only fixed drives are looked at, and anything but
//! a plain "no such file" (no access, a locked drive) isn't an answer.

use serde_json::Value;

fn is_fully_qualified(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        return true;
    }
    if let Some(rest) = path.strip_prefix(r"\\") {
        let mut parts = rest.split(['\\', '/']);
        let server = parts.next().unwrap_or("");
        let share = parts.next().unwrap_or("");
        return !server.is_empty() && !share.is_empty() && server != "?" && server != ".";
    }
    false
}

/// The path could be one Windows gives a running program: a drive, share or \Device\ path, with
/// no quotes, spaces or variable around it and no "." or ".." folders, doubled backslashes or
/// forward slashes left to resolve.
pub fn could_be_a_programs_path(path: &str) -> bool {
    if path != path.trim() {
        return false;
    }
    let bytes = path.as_bytes();
    if bytes.contains(&b'/') || bytes.contains(&0) {
        return false;
    }
    if bytes.len() > 1 && bytes[1..].windows(2).any(|w| w == b"\\\\") {
        return false;
    }
    let fully_qualified = is_fully_qualified(path)
        || path
            .get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case(r"\Device\"));
    fully_qualified && !path.split('\\').any(|folder| folder == "." || folder == "..")
}

fn non_empty_string(rule: &Value, key: &str) -> Option<String> {
    rule.get(key)
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .filter(|s| !s.trim().is_empty())
}

/// The one file the rule is on, as written. None for a rule by name, on a service or with a
/// publisher, for a wildcard path, or for a path written in a way no running program's ever is.
pub fn only_program_file(rule: &Value) -> Option<String> {
    if non_empty_string(rule, "serviceName").is_some()
        || non_empty_string(rule, "publisherFilter").is_some()
    {
        return None;
    }
    let path = non_empty_string(rule, "processPath")?;
    if path.contains('*') || path.contains('?') || !could_be_a_programs_path(&path) {
        return None;
    }
    Some(path)
}

/// Whether the one file `rule` is on is gone from a fixed drive that's there.
pub fn is_gone_with(
    rule: &Value,
    drive_is_fixed: &dyn Fn(&str) -> bool,
    file_exists: &dyn Fn(&str) -> bool,
) -> bool {
    let Some(path) = only_program_file(rule) else {
        return false;
    };
    let bytes = path.as_bytes();
    // Only a drive path like C:\... can be checked on a fixed drive.
    if bytes.len() < 3
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || bytes[2] != b'\\'
    {
        return false;
    }
    let root = &path[..3];
    if !drive_is_fixed(root) {
        return false;
    }
    !file_exists(&path)
}

#[cfg(windows)]
pub fn drive_is_fixed(root: &str) -> bool {
    use std::ffi::c_void;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetDriveTypeW(root_path_name: *const u16) -> u32;
    }
    const DRIVE_FIXED: u32 = 3;
    let wide: Vec<u16> = root
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let _ = std::ptr::null::<c_void>();
    unsafe { GetDriveTypeW(wide.as_ptr()) == DRIVE_FIXED }
}

#[cfg(not(windows))]
pub fn drive_is_fixed(_root: &str) -> bool {
    false
}

/// `MissingPrograms.IsGone` against the real disk.
pub fn is_gone(rule: &Value) -> bool {
    is_gone_with(
        rule,
        &drive_is_fixed,
        &|path| std::path::Path::new(path).exists(),
    )
}

/// Parses the service's rules and picks out the ones whose program is gone. `Err` carries the
/// message for stderr.
pub fn find_missing(
    rules_json: &str,
    is_gone_fn: &dyn Fn(&Value) -> bool,
) -> Result<Vec<Value>, String> {
    let value: Value = serde_json::from_str(rules_json)
        .map_err(|e| format!("Error: the service's rules couldn't be read: {e}"))?;
    let Value::Array(items) = value else {
        return Err("Error: the service's rules couldn't be read: expected an array".to_string());
    };
    Ok(items.into_iter().filter(|r| is_gone_fn(r)).collect())
}

pub fn rule_id(rule: &Value) -> Option<String> {
    rule.get("id").and_then(|v| v.as_str()).map(str::to_string)
}

pub fn rule_process_path(rule: &Value) -> String {
    rule.get("processPath")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_full_paths_without_wildcards_or_publisher_are_checked() {
        assert_eq!(
            only_program_file(&json!({"processName": "a", "processPath": r"C:\Games\a.exe"})).as_deref(),
            Some(r"C:\Games\a.exe")
        );
        assert!(only_program_file(&json!({"serviceName": "BITS", "processPath": r"C:\a.exe"})).is_none());
        assert!(only_program_file(&json!({"publisherFilter": "Valve", "processPath": r"C:\a.exe"})).is_none());
        assert!(only_program_file(&json!({"processPath": r"C:\Games\*.exe"})).is_none());
        assert!(only_program_file(&json!({"processPath": r"C:\Games\..\a.exe"})).is_none());
        assert!(only_program_file(&json!({"processPath": r"C:\Games\a.exe "})).is_none());
        assert!(only_program_file(&json!({"processName": "steam"})).is_none());
        assert!(only_program_file(&json!({"processPath": r"relative\a.exe"})).is_none());
    }

    #[test]
    fn checks_fixed_drives_only_and_missing_files() {
        let rule = json!({"processName": "gone", "processPath": r"D:\Apps\gone.exe"});
        assert!(is_gone_with(&rule, &|root| root == "D:\\", &|_| false));
        assert!(!is_gone_with(&rule, &|root| root == "D:\\", &|_| true));
        // A removable or network drive says nothing.
        assert!(!is_gone_with(&rule, &|_| false, &|_| false));
        // A UNC path is never checked.
        let unc = json!({"processPath": r"\\server\share\a.exe"});
        assert!(!is_gone_with(&unc, &|_| true, &|_| false));
    }

    #[test]
    fn find_missing_filters_and_reports_bad_json() {
        let rules = r#"[{"id":"1","processPath":"C:\\a.exe"},{"id":"2","processPath":"C:\\b.exe"}]"#;
        let missing = find_missing(rules, &|r| r["id"] == "2").unwrap();
        assert_eq!(missing.len(), 1);
        assert_eq!(rule_id(&missing[0]).as_deref(), Some("2"));
        assert_eq!(rule_process_path(&missing[0]), r"C:\b.exe");
        assert!(find_missing("not json", &|_| false).unwrap_err().starts_with("Error: the service's rules couldn't be read"));
    }
}
