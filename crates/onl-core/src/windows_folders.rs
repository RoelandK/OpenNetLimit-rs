//! The folders Windows runs its own programs from, which only administrators and Windows can write to.

use std::sync::OnceLock;

pub struct WindowsFolders;

fn windows_dir() -> String {
    let from_env = std::env::var("SystemRoot").ok().or_else(|| std::env::var("WINDIR").ok());
    let trimmed = from_env.unwrap_or_default();
    let trimmed = trimmed.trim().trim_end_matches(['\\', '/']);
    if trimmed.is_empty() {
        r"C:\Windows".to_string()
    } else {
        trimmed.to_string()
    }
}

fn folders() -> &'static [String; 2] {
    static FOLDERS: OnceLock<[String; 2]> = OnceLock::new();
    FOLDERS.get_or_init(|| {
        let windows = windows_dir();
        [
            format!(r"{windows}\System32"),
            format!(r"{windows}\SysWOW64"),
        ]
    })
}

fn sysnative() -> &'static [String; 1] {
    static SYSNATIVE: OnceLock<[String; 1]> = OnceLock::new();
    SYSNATIVE.get_or_init(|| {
        let windows = windows_dir();
        [format!(r"{windows}\Sysnative")]
    })
}

/// Directory part of a Windows path, the way `Path.GetDirectoryName` returns it: trailing
/// separators are dropped first; a drive root keeps its backslash; there is no directory for a
/// bare file name or a bare root.
pub fn directory_name(path: &str) -> Option<String> {
    let trimmed = path.trim_end_matches(['\\', '/']);
    if trimmed.is_empty() {
        return None;
    }
    let had_trailing_separator = trimmed.len() != path.len();
    // "C:" or "C:\" or "\" are roots with no directory above them.
    let is_drive_only = trimmed.len() == 2 && trimmed.as_bytes()[1] == b':';
    if had_trailing_separator {
        if is_drive_only || trimmed == "\\" || trimmed == "/" {
            return None;
        }
        return Some(trimmed.to_string());
    }
    let idx = trimmed.rfind(['\\', '/'])?;
    if idx == 0 {
        return None;
    }
    let dir = &trimmed[..idx];
    if dir.len() == 2 && dir.as_bytes()[1] == b':' {
        return Some(format!("{dir}\\"));
    }
    Some(dir.to_string())
}

/// File-name part of a Windows path (`Path.GetFileName`).
pub fn file_name(path: &str) -> Option<String> {
    let trimmed = path.trim_end_matches(['\\', '/']);
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.rfind(['\\', '/']) {
        Some(idx) => {
            let name = &trimmed[idx + 1..];
            if name.is_empty() {
                None
            } else {
                Some(name.to_string())
            }
        }
        None => Some(trimmed.to_string()),
    }
}

/// Drive or share root of a path, with a trailing backslash (`Path.GetPathRoot` for a full path).
fn path_root(path: &str) -> Option<String> {
    let bytes = path.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let rest = &path[2..];
        if rest.starts_with('\\') || rest.starts_with('/') {
            let root = &path[..3];
            return Some(root.replace('/', "\\"));
        }
        return Some(path[..2].to_string() + "\\");
    }
    if let Some(rest) = path.strip_prefix(r"\\") {
        // UNC: \\server\share\...
        let mut parts = rest.splitn(3, ['\\', '/']);
        let server = parts.next()?;
        let share = parts.next()?;
        if server.is_empty() || share.is_empty() {
            return None;
        }
        return Some(format!(r"\\{server}\{share}\"));
    }
    if path.starts_with('\\') || path.starts_with('/') {
        return Some(path[..1].to_string());
    }
    None
}

fn combine(root: &str, rest: &str) -> String {
    let rest = rest.trim_start_matches(['\\', '/']);
    if root.ends_with('\\') || root.ends_with('/') {
        format!("{root}{rest}")
    } else {
        format!(r"{root}\{rest}")
    }
}

fn in_folders(program_path: Option<&str>, folders: &[String]) -> bool {
    let Some(program_path) = program_path else {
        return false;
    };
    if program_path.trim().is_empty() {
        return false;
    }
    let cleaned = program_path.trim().trim_matches('"');
    let Some(folder) = directory_name(cleaned) else {
        return false;
    };
    folders.iter().any(|f| f.eq_ignore_ascii_case(&folder))
}

impl WindowsFolders {
    /// Whether the program at `program_path` sits directly in System32 or SysWOW64.
    pub fn contain(program_path: Option<&str>) -> bool {
        in_folders(program_path, folders())
    }

    /// Whether the program sits directly in System32 (not SysWOW64).
    pub fn contain_system32(program_path: Option<&str>) -> bool {
        in_folders(program_path, &folders()[..1])
    }

    /// Whether a path written in a rule names a program in System32 or SysWOW64, however it's
    /// spelled: directly, through Sysnative, or through a `\Device\` volume path.
    pub fn named_in(rule_path: Option<&str>) -> bool {
        if in_folders(rule_path, folders()) || in_folders(rule_path, sysnative()) {
            return true;
        }
        let Some(rule_path) = rule_path else {
            return false;
        };
        let path = rule_path.trim().trim_matches('"');
        let lower = path.to_ascii_lowercase();
        const DEVICE: &str = r"\device\";
        if !lower.starts_with(DEVICE) {
            return false;
        }
        let rest = &path[DEVICE.len()..];
        let Some(volume_end) = rest.find('\\') else {
            return false;
        };
        let Some(root) = path_root(&folders()[0]) else {
            return false;
        };
        let on_windows_drive = combine(&root, &rest[volume_end + 1..]);
        in_folders(Some(&on_windows_drive), folders())
            || in_folders(Some(&on_windows_drive), sysnative())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directory_and_file_names() {
        assert_eq!(directory_name(r"C:\Windows\System32\svchost.exe").as_deref(), Some(r"C:\Windows\System32"));
        assert_eq!(directory_name(r"C:\foo\bar\").as_deref(), Some(r"C:\foo\bar"));
        assert_eq!(directory_name(r"C:\foo").as_deref(), Some(r"C:\"));
        assert_eq!(directory_name("svchost.exe"), None);
        assert_eq!(file_name(r"C:\Windows\System32\svchost.exe").as_deref(), Some("svchost.exe"));
        assert_eq!(file_name("svchost.exe").as_deref(), Some("svchost.exe"));
    }

    #[test]
    fn contains_system_folders() {
        assert!(WindowsFolders::contain(Some(r"C:\Windows\System32\svchost.exe")));
        assert!(WindowsFolders::contain(Some(r"C:\Windows\SysWOW64\svchost.exe")));
        assert!(!WindowsFolders::contain(Some(r"C:\Temp\svchost.exe")));
        assert!(!WindowsFolders::contain(Some("svchost.exe")));
        assert!(WindowsFolders::contain_system32(Some(r"C:\Windows\System32\lsass.exe")));
        assert!(!WindowsFolders::contain_system32(Some(r"C:\Windows\SysWOW64\lsass.exe")));
    }
}
