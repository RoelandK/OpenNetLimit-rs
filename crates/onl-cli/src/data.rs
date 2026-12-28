//! Port of `DataCommand.cs`: `onl data remove` deletes the rules, history and saved keys that
//! uninstalling leaves behind. Needs an Administrator terminal.

use crate::diagnose;
use crate::pipe::PipeError;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const USAGE: &str = "Usage: onl data remove";

pub const ADMIN_HINT: &str =
    "Removing the rules, history and saved keys needs administrator rights. Run onl from an Administrator terminal.";

pub struct Target {
    pub data_folder: String,
    pub is_administrator: bool,
    pub service_is_running: Box<dyn Fn() -> bool>,
    pub stop_service: Box<dyn Fn()>,
    pub patience: Duration,
    pub wait_step: Duration,
}

impl Target {
    pub fn this_pc() -> Self {
        Self {
            data_folder: diagnose::service_data_folder(),
            is_administrator: runs_as_administrator(),
            service_is_running: Box::new(service_process_exists),
            stop_service: Box::new(run_net_stop),
            patience: Duration::from_secs(30),
            wait_step: Duration::from_millis(250),
        }
    }
}

const SAVED_KEYS: [(&str, &str, &str); 2] = [
    ("CLEAR_API_KEY", "an API key", "onl api-key set"),
    ("CLEAR_VIRUSTOTAL_KEY", "a VirusTotal key", "onl virustotal-key set"),
];

/// 0 when everything is gone, 2 when the folder is but a saved key may not be (why goes to stderr),
/// 1 when it was refused or didn't work.
pub fn run_with(
    args: &[String],
    target: &Target,
    output: &mut dyn Write,
    error: &mut dyn Write,
    send_pipe: &dyn Fn(&str) -> Result<(bool, String), PipeError>,
) -> i32 {
    let verb_ok = match args {
        [verb] => verb.eq_ignore_ascii_case("remove"),
        // `--yes` is accepted for scripts that pass it; nothing asks first either way.
        [verb, yes] => verb.eq_ignore_ascii_case("remove") && yes == "--yes",
        _ => false,
    };
    if !verb_ok {
        let _ = writeln!(error, "{USAGE}");
        return 1;
    }
    if !target.is_administrator {
        let _ = writeln!(error, "{ADMIN_HINT}");
        return 1;
    }
    let folder = &target.data_folder;
    if let Some(problem) = problem(folder) {
        let _ = writeln!(error, "Error: {problem} Nothing was removed.");
        return 1;
    }

    // Windows keeps the saved keys for the service's account and shows them to no other, so only
    // the service can remove them, and only while it runs.
    let was_running = (target.service_is_running)();
    let kept: Vec<(&str, &str, &str)> = if was_running {
        clear_keys(send_pipe)
    } else {
        SAVED_KEYS.to_vec()
    };
    if was_running {
        (target.stop_service)();
        if !wait_until(
            || !(target.service_is_running)(),
            target.patience,
            target.wait_step,
        ) {
            let _ = writeln!(
                error,
                "Error: the OpenNetLimit-RS service didn't stop, so {folder} is still there. Stop it with `sc.exe stop OpenNetLimit`, then run this again."
            );
            return 1;
        }
    }

    let existed = Path::new(folder).exists();
    let mut failure: Option<String> = None;
    if !wait_until(
        || {
            failure = try_delete(folder).err();
            failure.is_none()
        },
        target.patience,
        target.wait_step,
    ) {
        let _ = writeln!(
            error,
            "Error: couldn't remove everything in {folder}. {}",
            failure.unwrap_or_default()
        );
        return 1;
    }

    if existed {
        let _ = writeln!(output, "Removed the rules and history in {folder}.");
    } else {
        let _ = writeln!(
            output,
            "There are no rules or history to remove: {folder} doesn't exist."
        );
    }
    if was_running {
        let _ = writeln!(
            output,
            "The service is stopped. It starts with nothing saved when Windows restarts, or now with `sc.exe start OpenNetLimit`."
        );
    }
    if kept.is_empty() {
        let _ = writeln!(output, "The service holds no saved keys anymore.");
        return 0;
    }
    let which = kept
        .iter()
        .map(|(_, name, set)| format!("{name} with `{set}`"))
        .collect::<Vec<_>>()
        .join(" or ");
    let _ = writeln!(
        error,
        "Note: if you saved {which}, it's still there. Only the service can remove it, and {} Start the service and run this again to remove it too.",
        if was_running { "it didn't." } else { "it isn't running." }
    );
    2
}

fn clear_keys(
    send_pipe: &dyn Fn(&str) -> Result<(bool, String), PipeError>,
) -> Vec<(&'static str, &'static str, &'static str)> {
    let mut kept = Vec::new();
    for key in SAVED_KEYS {
        match send_pipe(key.0) {
            Ok((true, _)) => {}
            _ => kept.push(key),
        }
    }
    kept
}

fn wait_until(mut done: impl FnMut() -> bool, patience: Duration, step: Duration) -> bool {
    let start = Instant::now();
    loop {
        if done() {
            return true;
        }
        if start.elapsed() >= patience {
            return false;
        }
        if step > Duration::ZERO {
            std::thread::sleep(step);
        }
    }
}

/// Why this folder isn't one to delete, or None. Windows says where ProgramData is, and with no
/// answer from it the path would mean a folder beside wherever onl was started.
pub fn problem(folder: &str) -> Option<String> {
    let full = diagnose::absolute_path(folder);
    let normalized = if full.len() > 3 {
        full.trim_end_matches(['\\', '/']).to_string()
    } else {
        full.clone()
    };
    let folder_trimmed = if folder.len() > 3 {
        folder.trim_end_matches(['\\', '/']).to_string()
    } else {
        folder.to_string()
    };
    let name = onl_core::windows_folders::file_name(&folder_trimmed).unwrap_or_default();
    if !is_fully_qualified(folder)
        || normalized != folder_trimmed
        || !name.eq_ignore_ascii_case("OpenNetLimit")
    {
        return Some(format!(
            "'{folder}' isn't where OpenNetLimit-RS keeps its data."
        ));
    }
    let path = Path::new(folder);
    if path.exists() && is_link(path) {
        return Some(format!(
            "{folder} is a link to another folder. Delete the link and what it points at yourself."
        ));
    }
    None
}

fn is_fully_qualified(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'\\'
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

fn is_link(path: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        return std::fs::symlink_metadata(path)
            .map(|m| m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
            .unwrap_or(false);
    }
    #[cfg(not(windows))]
    {
        std::fs::symlink_metadata(path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
    }
}

fn try_delete(folder: &str) -> Result<(), String> {
    let path = Path::new(folder);
    if !path.exists() {
        return Ok(());
    }
    delete_tree(path).map_err(|e| e.to_string())
}

/// Deletes a folder with everything in it. A link in it goes, and what it points at stays.
fn delete_tree(folder: &Path) -> std::io::Result<()> {
    for entry in std::fs::read_dir(folder)? {
        let entry = entry?;
        let path: PathBuf = entry.path();
        let meta = std::fs::symlink_metadata(&path)?;
        let is_dir = meta.is_dir() && !is_link(&path);
        if is_dir {
            delete_tree(&path)?;
            continue;
        }
        if meta.permissions().readonly() {
            let mut permissions = meta.permissions();
            permissions.set_readonly(false);
            let _ = std::fs::set_permissions(&path, permissions);
        }
        if meta.is_dir() {
            std::fs::remove_dir(&path)?;
        } else {
            std::fs::remove_file(&path)?;
        }
    }
    std::fs::remove_dir(folder)
}

#[cfg(windows)]
fn runs_as_administrator() -> bool {
    #[link(name = "shell32")]
    extern "system" {
        fn IsUserAnAdmin() -> i32;
    }
    unsafe { IsUserAnAdmin() != 0 }
}

#[cfg(not(windows))]
fn runs_as_administrator() -> bool {
    false
}

#[cfg(windows)]
fn service_process_exists() -> bool {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let tasklist = format!(r"{system_root}\System32\tasklist.exe");
    Command::new(tasklist)
        .args(["/FI", "IMAGENAME eq OpenNetLimit.Service.exe", "/NH"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|out| {
            String::from_utf8_lossy(&out.stdout)
                .to_ascii_lowercase()
                .contains("opennetlimit.service")
        })
        .unwrap_or(false)
}

#[cfg(not(windows))]
fn service_process_exists() -> bool {
    false
}

#[cfg(windows)]
fn run_net_stop() {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let net = format!(r"{system_root}\System32\net.exe");
    let _ = Command::new(net)
        .args(["stop", "OpenNetLimit", "/y"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status();
}

#[cfg(not(windows))]
fn run_net_stop() {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!("onl-data-remove-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn target(folder: &Path, admin: bool, running: bool) -> Target {
        let flag = std::rc::Rc::new(std::cell::Cell::new(running));
        let stop_flag = flag.clone();
        Target {
            data_folder: folder.to_string_lossy().into_owned(),
            is_administrator: admin,
            service_is_running: Box::new(move || flag.get()),
            stop_service: Box::new(move || stop_flag.set(false)),
            patience: Duration::from_millis(50),
            wait_step: Duration::from_millis(1),
        }
    }

    #[test]
    fn refuses_without_admin_or_wrong_verb_or_folder() {
        let tmp = TempDir::new("refuse");
        let folder = tmp.0.join("OpenNetLimit");
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_with(
            &["remove".to_string()],
            &target(&folder, false, false),
            &mut out,
            &mut err,
            &|_| Ok((true, "{}".into())),
        );
        assert_eq!(code, 1);
        assert!(String::from_utf8_lossy(&err).contains("needs administrator rights"));

        let mut err = Vec::new();
        let code = run_with(
            &["bogus".to_string()],
            &target(&folder, true, false),
            &mut out,
            &mut err,
            &|_| Ok((true, "{}".into())),
        );
        assert_eq!(code, 1);
        assert_eq!(String::from_utf8_lossy(&err).trim(), USAGE);

        let bad = tmp.0.join("NotOurApp");
        let mut err = Vec::new();
        let code = run_with(
            &["remove".to_string()],
            &target(&bad, true, false),
            &mut out,
            &mut err,
            &|_| Ok((true, "{}".into())),
        );
        assert_eq!(code, 1);
        assert!(String::from_utf8_lossy(&err).contains("isn't where OpenNetLimit-RS keeps its data"));
    }

    #[test]
    fn removes_folder_and_reports_missing_folder() {
        let tmp = TempDir::new("remove");
        let folder = tmp.0.join("OpenNetLimit");
        std::fs::create_dir_all(folder.join("sub")).unwrap();
        std::fs::write(folder.join("rules.json"), "[]").unwrap();
        std::fs::write(folder.join("sub").join("x.txt"), "x").unwrap();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_with(
            &["remove".to_string()],
            &target(&folder, true, false),
            &mut out,
            &mut err,
            &|_| Ok((true, "{}".into())),
        );
        assert!(!folder.exists());
        // No service running: both keys are reported as kept.
        assert_eq!(code, 2);
        let out_text = String::from_utf8_lossy(&out);
        assert!(out_text.contains("Removed the rules and history in"));
        assert!(String::from_utf8_lossy(&err).contains("it isn't running."));

        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_with(
            &["remove".to_string()],
            &target(&folder, true, false),
            &mut out,
            &mut err,
            &|_| Ok((true, "{}".into())),
        );
        assert!(String::from_utf8_lossy(&out).contains("There are no rules or history to remove"));
        assert_eq!(code, 2);
    }

    #[test]
    fn running_service_clears_keys_and_stops() {
        let tmp = TempDir::new("running");
        let folder = tmp.0.join("OpenNetLimit");
        std::fs::create_dir_all(&folder).unwrap();
        let sent: RefCell<Vec<String>> = RefCell::new(Vec::new());
        let mut out = Vec::new();
        let mut err = Vec::new();
        let t = target(&folder, true, true);
        let code = run_with(
            &["remove".to_string()],
            &t,
            &mut out,
            &mut err,
            &|cmd| {
                sent.borrow_mut().push(cmd.to_string());
                Ok((true, "{}".into()))
            },
        );
        assert_eq!(code, 0);
        assert_eq!(
            *sent.borrow(),
            vec!["CLEAR_API_KEY".to_string(), "CLEAR_VIRUSTOTAL_KEY".to_string()]
        );
        let out_text = String::from_utf8_lossy(&out);
        assert!(out_text.contains("The service holds no saved keys anymore."));
        assert!(out_text.contains("sc.exe start OpenNetLimit"));
        assert!(err.is_empty());
        assert!(!folder.exists());
    }

    #[test]
    fn stopped_service_keeps_and_notes_keys() {
        let tmp = TempDir::new("kept");
        let folder = tmp.0.join("OpenNetLimit");
        std::fs::create_dir_all(&folder).unwrap();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let t = target(&folder, true, true);
        let code = run_with(
            &["remove".to_string()],
            &t,
            &mut out,
            &mut err,
            &|_| Err(PipeError::ConnectTimeout),
        );
        assert_eq!(code, 2);
        let err_text = String::from_utf8_lossy(&err);
        assert!(err_text.contains("an API key with `onl api-key set`"), "{err_text}");
        assert!(err_text.contains("a VirusTotal key with `onl virustotal-key set`"), "{err_text}");
        assert!(err_text.contains("and it didn't."), "{err_text}");
    }
}
