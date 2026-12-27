//! Programs that do nothing of their own: each process runs whatever app or script it was started
//! for, so two of them under one path are usually two apps that have nothing to do with each other.
//! Their processes don't share a limit, a data cap's slowdown or a share of the whole-PC limit.

/// File names without ".exe", as process names are compared here.
const NAMES: &[&str] = &[
    "dotnet",
    "java",
    "javaw",
    // Shared by every app that shows web pages in WebView2. One app's traffic all goes through
    // one of these processes, so a limit for each process is a limit for each app.
    "msedgewebview2",
    "node",
    "powershell",
    "pwsh",
    "python",
    "pythonw",
];

pub struct HostPrograms;

impl HostPrograms {
    /// Whether the process is one of them, going by its file when that's known and its name
    /// when not.
    pub fn contains(process_name: &str, process_path: Option<&str>) -> bool {
        let Some(name) = normalized_name(process_name, process_path) else {
            return false;
        };
        NAMES.iter().any(|known| *known == name) || is_versioned_python(&name)
    }

    /// What the processes of one program have in common, whatever the case it's written in.
    pub fn program_of(process_name: &str, process_path: Option<&str>) -> String {
        let raw = process_path
            .filter(|path| !path.trim().is_empty())
            .unwrap_or(process_name);
        raw.trim().trim_matches('"').to_uppercase()
    }
}

fn normalized_name(process_name: &str, process_path: Option<&str>) -> Option<String> {
    let source = match process_path.filter(|path| !path.trim().is_empty()) {
        Some(path) => file_name(path.trim().trim_matches('"')),
        None => process_name.trim().trim_matches('"'),
    };
    let source = source.trim();
    if source.is_empty() {
        return None;
    }
    let without_ext = if source.len() > 4 && source[source.len() - 4..].eq_ignore_ascii_case(".exe") {
        &source[..source.len() - 4]
    } else {
        source
    };
    Some(without_ext.to_ascii_lowercase())
}

fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// Python from the Microsoft Store runs as python3.12, and python.org's free-threaded build as
/// python3.14t.
fn is_versioned_python(name: &str) -> bool {
    let rest = name
        .strip_prefix("pythonw")
        .or_else(|| name.strip_prefix("python"));
    let Some(mut rest) = rest else {
        return false;
    };
    if let Some(stripped) = rest.strip_suffix('t') {
        rest = stripped;
    }
    if rest.is_empty() {
        return false;
    }
    rest.split('.')
        .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_host_programs_match_by_name_and_path() {
        assert!(HostPrograms::contains("java", None));
        assert!(HostPrograms::contains("Java.exe", None));
        assert!(HostPrograms::contains("pwsh", Some(r"C:\Program Files\PowerShell\7\pwsh.exe")));
        assert!(HostPrograms::contains("node", None));
        assert!(HostPrograms::contains("msedgewebview2", None));
        assert!(HostPrograms::contains("dotnet", None));
        assert!(HostPrograms::contains("powershell", None));
        assert!(HostPrograms::contains("python", None));
        assert!(HostPrograms::contains("pythonw", None));
        // A path wins over the process name.
        assert!(!HostPrograms::contains("python", Some(r"C:\Games\python\game.exe")));
        assert!(HostPrograms::contains("renamed", Some(r"C:\Program Files\Java\bin\javaw.exe")));
        assert!(!HostPrograms::contains("chrome", None));
        assert!(!HostPrograms::contains("svchost", Some(r"C:\Windows\System32\svchost.exe")));
        assert!(!HostPrograms::contains("", None));
    }

    #[test]
    fn versioned_python_matches_store_and_free_threaded_builds() {
        assert!(HostPrograms::contains("python3.12", None));
        assert!(HostPrograms::contains("pythonw3.14t", None));
        assert!(HostPrograms::contains("python3.13", Some(r"C:\Program Files\WindowsApps\python3.13.exe")));
        assert!(HostPrograms::contains("python3", None));
        assert!(!HostPrograms::contains("python3.", None));
        assert!(!HostPrograms::contains("python3..12", None));
        assert!(!HostPrograms::contains("pythonfoo", None));
    }

    #[test]
    fn program_key_is_the_upper_cased_path_or_name() {
        assert_eq!(HostPrograms::program_of("chrome", None), "CHROME");
        assert_eq!(
            HostPrograms::program_of("chrome", Some(r"C:\Program Files\Chrome\chrome.exe")),
            r"C:\PROGRAM FILES\CHROME\CHROME.EXE"
        );
        assert_eq!(HostPrograms::program_of("chrome", Some(" ")), "CHROME");
    }
}
