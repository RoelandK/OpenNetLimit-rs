//! Port of `UpdateCommand.cs`: `onl update` says whether there's a newer release on GitHub, and
//! `onl update install` downloads its setup, checks it against GitHub's own SHA-256, and starts it.

use crate::transport::{HttpMethod, HttpSender};
use crate::winhttp::WinHttpClient;
pub use onl_core::update_checker::Version;
use onl_core::update_checker::{
    newer, policy_disables_checks, LATEST_RELEASE_API, RELEASE_REPO,
};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::time::Duration;

pub const USAGE: &str = "Usage: onl update [install]";

#[derive(Clone)]
pub struct DownloadedSetup {
    pub path: String,
    pub sha256: String,
}

pub trait UpdateBackend {
    /// Asks GitHub now. `Err` is either a refusal ("Updates are turned off...") or a failure to reach GitHub.
    fn find(&self, current: Version) -> Result<Option<Version>, UpdateError>;
    fn setup_name(&self, version: &Version) -> String;
    fn download(&self, current: Version) -> Result<DownloadedSetup, UpdateError>;
    fn start(&self, path: &str) -> Result<(), String>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateError {
    /// A refused update, printed as `Error: {message} Nothing was installed.`
    Refused(String),
    /// Couldn't reach GitHub, printed as `Error: couldn't get the update from GitHub. {message}`
    Network(String),
}

fn version3(v: &Version) -> String {
    format!("{}.{}.{}", v.major, v.minor, v.patch)
}

pub fn run_with(
    args: &[String],
    current: Version,
    backend: &dyn UpdateBackend,
    output: &mut dyn Write,
    error: &mut dyn Write,
) -> i32 {
    let install = matches!(args, [verb] if verb.eq_ignore_ascii_case("install"));
    if !args.is_empty() && !install {
        let _ = writeln!(error, "{USAGE}");
        return 1;
    }
    let found = match backend.find(current) {
        Ok(found) => found,
        Err(UpdateError::Refused(message)) => {
            let _ = writeln!(error, "Error: {message} Nothing was installed.");
            return 1;
        }
        Err(UpdateError::Network(message)) => {
            let _ = writeln!(error, "Error: couldn't get the update from GitHub. {message}");
            return 1;
        }
    };
    let Some(version) = found else {
        let _ = writeln!(
            output,
            "There's nothing newer than the {} you have.",
            version3(&current)
        );
        return 0;
    };
    let version_text = version3(&version);
    if !install {
        let _ = writeln!(
            output,
            "Version {version_text} is available, and you have {}. Run `onl update install` to install it.",
            version3(&current)
        );
        return 0;
    }
    let _ = writeln!(
        output,
        "Downloading {} from GitHub...",
        backend.setup_name(&version)
    );
    let setup = match backend.download(current) {
        Ok(setup) => setup,
        Err(UpdateError::Refused(message)) => {
            let _ = writeln!(error, "Error: {message} Nothing was installed.");
            return 1;
        }
        Err(UpdateError::Network(message)) => {
            let _ = writeln!(error, "Error: couldn't get the update from GitHub. {message}");
            return 1;
        }
    };
    let _ = writeln!(
        output,
        "Its SHA-256 is the one GitHub has: {}",
        setup.sha256.to_ascii_lowercase()
    );
    if let Err(message) = backend.start(&setup.path) {
        let _ = writeln!(
            error,
            "Error: setup didn't start, so nothing was changed. {message}"
        );
        return 1;
    }
    let _ = writeln!(output, "Setup is open. Follow it to finish the update.");
    0
}

// ---------------------------------------------------------------------------------------------
// Real backend
// ---------------------------------------------------------------------------------------------

struct ReleaseFile {
    name: String,
    size: i64,
    digest: Option<String>,
    browser_download_url: Option<String>,
}

struct Release {
    tag_name: String,
    assets: Vec<ReleaseFile>,
}

fn fetch_release() -> Result<Release, String> {
    let client = WinHttpClient::new();
    let reply = client
        .send(
            HttpMethod::Get,
            LATEST_RELEASE_API,
            None,
            None,
            Duration::from_secs(20),
        )
        .map_err(|e| e.message)?;
    if !(200..300).contains(&reply.status) {
        return Err(format!("GitHub answered {}.", reply.status));
    }
    let value: serde_json::Value =
        serde_json::from_str(&reply.body).map_err(|e| format!("Invalid JSON: {e}"))?;
    let tag = value
        .get("tag_name")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .filter(|t| !t.trim().is_empty())
        .ok_or_else(|| "The release has no tag.".to_string())?;
    let assets = value
        .get("assets")
        .and_then(|v| v.as_array())
        .map(|list| {
            list.iter()
                .filter_map(|asset| {
                    Some(ReleaseFile {
                        name: asset.get("name")?.as_str()?.to_string(),
                        size: asset.get("size")?.as_i64()?,
                        digest: asset
                            .get("digest")
                            .and_then(|d| d.as_str())
                            .map(str::to_string),
                        browser_download_url: asset
                            .get("browser_download_url")
                            .and_then(|d| d.as_str())
                            .map(str::to_string),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(Release {
        tag_name: tag,
        assets,
    })
}

fn setup_name(version: &Version) -> String {
    let arch = if cfg!(target_arch = "aarch64") {
        "win-arm64"
    } else {
        "win-x64"
    };
    format!(
        "OpenNetLimit-v{}-setup-{arch}.exe",
        version3(version)
    )
}

fn sha256_of_digest(digest: Option<&str>) -> Option<String> {
    let text = digest?;
    if text.len() != 71 || !text.starts_with("sha256:") {
        return None;
    }
    let hex = &text[7..];
    if hex.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(hex.to_string())
    } else {
        None
    }
}

pub struct RealUpdateBackend;

impl UpdateBackend for RealUpdateBackend {
    fn find(&self, current: Version) -> Result<Option<Version>, UpdateError> {
        if policy_disables_checks() {
            return Err(UpdateError::Refused(
                "Updates are turned off on this PC by OPENNETLIMIT_NO_UPDATE_CHECK.".to_string(),
            ));
        }
        let release = fetch_release().map_err(UpdateError::Network)?;
        Ok(newer(Some(&release.tag_name), current).map(|info| info.version))
    }

    fn setup_name(&self, version: &Version) -> String {
        setup_name(version)
    }

    fn download(&self, current: Version) -> Result<DownloadedSetup, UpdateError> {
        if policy_disables_checks() {
            return Err(UpdateError::Refused(
                "Updates are turned off on this PC by OPENNETLIMIT_NO_UPDATE_CHECK.".to_string(),
            ));
        }
        let release = fetch_release().map_err(UpdateError::Network)?;
        let Some(info) = newer(Some(&release.tag_name), current) else {
            return Err(UpdateError::Refused(format!(
                "GitHub's latest release is {}, which isn't newer than the {} you have.",
                release.tag_name,
                version3(&current)
            )));
        };
        let version = info.version;
        let name = setup_name(&version);
        let Some(file) = release.assets.iter().find(|a| a.name == name) else {
            return Err(UpdateError::Refused(format!(
                "The release has no {name} with a SHA-256 to check it by."
            )));
        };
        let Some(expected) = sha256_of_digest(file.digest.as_deref()) else {
            return Err(UpdateError::Refused(format!(
                "The release has no {name} with a SHA-256 to check it by."
            )));
        };
        let address = format!(
            "https://github.com/{RELEASE_REPO}/releases/download/v{}/{name}",
            version3(&version)
        );
        if file.browser_download_url.as_deref() != Some(address.as_str()) {
            return Err(UpdateError::Refused(format!(
                "GitHub pointed at '{}', which is outside this project's releases.",
                file.browser_download_url.as_deref().unwrap_or("")
            )));
        }
        let folder = std::env::temp_dir().join(format!(
            "OpenNetLimit-update\\{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder)
            .map_err(|e| UpdateError::Network(e.to_string()))?;
        let path = folder.join(&name);
        // curl.exe ships with Windows 10 1803 and later and follows GitHub's redirects.
        let status = std::process::Command::new("curl.exe")
            .args(["-L", "-sS", "-f", "-o"])
            .arg(&path)
            .arg(&address)
            .status()
            .map_err(|e| UpdateError::Network(e.to_string()))?;
        if !status.success() {
            let _ = std::fs::remove_dir_all(&folder);
            return Err(UpdateError::Network(format!(
                "GitHub answered with an error while downloading {name}."
            )));
        }
        let bytes = std::fs::read(&path).map_err(|e| UpdateError::Network(e.to_string()))?;
        if file.size > 0 && bytes.len() as i64 > file.size {
            let _ = std::fs::remove_dir_all(&folder);
            return Err(UpdateError::Refused(
                "The download's SHA-256 isn't the one GitHub has for it. It was deleted."
                    .to_string(),
            ));
        }
        let digest = Sha256::digest(&bytes);
        let actual: String = digest.iter().map(|b| format!("{b:02X}")).collect();
        if !actual.eq_ignore_ascii_case(&expected) {
            let _ = std::fs::remove_dir_all(&folder);
            return Err(UpdateError::Refused(
                "The download's SHA-256 isn't the one GitHub has for it. It was deleted."
                    .to_string(),
            ));
        }
        Ok(DownloadedSetup {
            path: path.to_string_lossy().into_owned(),
            sha256: actual,
        })
    }

    fn start(&self, path: &str) -> Result<(), String> {
        std::process::Command::new(path)
            .spawn()
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeBackend {
        found: Result<Option<Version>, UpdateError>,
        downloaded: Result<DownloadedSetup, UpdateError>,
        start_result: Result<(), String>,
        started: std::cell::RefCell<Vec<String>>,
    }

    impl UpdateBackend for FakeBackend {
        fn find(&self, _current: Version) -> Result<Option<Version>, UpdateError> {
            self.found.clone()
        }
        fn setup_name(&self, version: &Version) -> String {
            setup_name(version)
        }
        fn download(&self, _current: Version) -> Result<DownloadedSetup, UpdateError> {
            self.downloaded.clone()
        }
        fn start(&self, path: &str) -> Result<(), String> {
            self.started.borrow_mut().push(path.to_string());
            self.start_result.clone()
        }
    }

    fn fake(
        found: Result<Option<Version>, UpdateError>,
        downloaded: Result<DownloadedSetup, UpdateError>,
    ) -> FakeBackend {
        FakeBackend {
            found,
            downloaded,
            start_result: Ok(()),
            started: std::cell::RefCell::new(Vec::new()),
        }
    }

    fn run(args: &[&str], backend: &FakeBackend) -> (i32, String, String) {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let owned: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let code = run_with(&owned, Version::new(1, 3, 1), backend, &mut out, &mut err);
        (
            code,
            String::from_utf8_lossy(&out).into_owned(),
            String::from_utf8_lossy(&err).into_owned(),
        )
    }

    #[test]
    fn up_to_date_and_newer_messages() {
        let backend = fake(Ok(None), Ok(DownloadedSetup { path: "x".into(), sha256: "ab".into() }));
        let (code, out, err) = run(&[], &backend);
        assert_eq!(code, 0);
        assert_eq!(out, "There's nothing newer than the 1.3.1 you have.\n");
        assert_eq!(err, "");

        let backend = fake(
            Ok(Some(Version::new(1, 4, 0))),
            Ok(DownloadedSetup { path: "x".into(), sha256: "ab".into() }),
        );
        let (code, out, _) = run(&[], &backend);
        assert_eq!(code, 0);
        assert_eq!(
            out,
            "Version 1.4.0 is available, and you have 1.3.1. Run `onl update install` to install it.\n"
        );
        assert!(backend.started.borrow().is_empty());
    }

    #[test]
    fn install_downloads_checks_and_starts() {
        let backend = fake(
            Ok(Some(Version::new(1, 4, 0))),
            Ok(DownloadedSetup {
                path: r"C:\Temp\setup.exe".into(),
                sha256: "ABCDEF".into(),
            }),
        );
        let (code, out, err) = run(&["install"], &backend);
        assert_eq!(code, 0, "{err}");
        assert_eq!(
            out,
            "Downloading OpenNetLimit-v1.4.0-setup-win-x64.exe from GitHub...\n\
Its SHA-256 is the one GitHub has: abcdef\n\
Setup is open. Follow it to finish the update.\n"
        );
        assert_eq!(*backend.started.borrow(), vec![r"C:\Temp\setup.exe".to_string()]);
    }

    #[test]
    fn bad_subcommand_and_failures() {
        let backend = fake(Ok(None), Ok(DownloadedSetup { path: "x".into(), sha256: "ab".into() }));
        let (code, _, err) = run(&["maybe"], &backend);
        assert_eq!(code, 1);
        assert_eq!(err, "Usage: onl update [install]\n");

        let backend = fake(
            Err(UpdateError::Network("offline".into())),
            Ok(DownloadedSetup { path: "x".into(), sha256: "ab".into() }),
        );
        let (code, _, err) = run(&[], &backend);
        assert_eq!(code, 1);
        assert_eq!(err, "Error: couldn't get the update from GitHub. offline\n");

        let backend = fake(
            Ok(Some(Version::new(1, 4, 0))),
            Err(UpdateError::Refused("The download's SHA-256 isn't the one GitHub has for it. It was deleted.".into())),
        );
        let (code, out, err) = run(&["install"], &backend);
        assert_eq!(code, 1);
        assert!(out.starts_with("Downloading OpenNetLimit-v1.4.0-setup-win-x64.exe"));
        assert_eq!(
            err,
            "Error: The download's SHA-256 isn't the one GitHub has for it. It was deleted. Nothing was installed.\n"
        );

        let mut backend = fake(
            Ok(Some(Version::new(1, 4, 0))),
            Ok(DownloadedSetup { path: "x".into(), sha256: "ab".into() }),
        );
        backend.start_result = Err("Access is denied".into());
        let (code, _, err) = run(&["install"], &backend);
        assert_eq!(code, 1);
        assert!(err.contains("setup didn't start, so nothing was changed. Access is denied"));
    }
}
