//! In-app update installation, ported from `ViewModels/UpdateInstall.cs`. The download, SHA-256
//! check and refusal rules come from `onl-cli`'s `update` module (`onl update install`); this
//! module turns its results into the UI's wording and fetches release notes for the dialog.

use crate::localization::{format as tr, text, Lang};
use onl_cli::update::{RealUpdateBackend, UpdateBackend, UpdateError};
use onl_core::update_checker::{self, Version};

/// What the update dialog shows while installing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateInstallProgress {
    /// Fetching the release and downloading the setup.
    Downloading,
    /// Starting the downloaded setup (Windows asks for administrator rights).
    Starting,
}

/// How an in-app update ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateInstallOutcome {
    Started { version: String },
    TurnedOff,
    NotNewer { found: String, current: String },
    NoCheckedSetup { found: String },
    OtherAddress { found: String },
    Mismatch,
    NotStarted,
    Failed { message: String },
}

impl UpdateInstallOutcome {
    pub fn is_error(&self) -> bool {
        !matches!(self, UpdateInstallOutcome::Started { .. })
    }

    pub fn message(&self, lang: Lang) -> String {
        match self {
            UpdateInstallOutcome::Started { version } => {
                tr(lang, "Update_Started", &[version])
            }
            UpdateInstallOutcome::TurnedOff => text(lang, "Update_TurnedOff"),
            UpdateInstallOutcome::NotNewer { found, current } => {
                tr(lang, "Update_NotNewer", &[found, current])
            }
            UpdateInstallOutcome::NoCheckedSetup { found } => {
                tr(lang, "Update_NoCheckedSetup", &[found])
            }
            UpdateInstallOutcome::OtherAddress { found } => {
                tr(lang, "Update_OtherAddress", &[found])
            }
            UpdateInstallOutcome::Mismatch => text(lang, "Update_Mismatch"),
            UpdateInstallOutcome::NotStarted => text(lang, "Update_NotStarted"),
            UpdateInstallOutcome::Failed { message } => {
                tr(lang, "Update_Failed", &[message])
            }
        }
    }
}

pub fn version3(version: &Version) -> String {
    format!("{}.{}.{}", version.major, version.minor, version.patch)
}

/// Maps a refused update's message (from the CLI backend) to the dialog's wording.
pub fn classify_refused(message: &str) -> UpdateInstallOutcome {
    if message.contains("Updates are turned off") || message.contains(update_checker::DISABLE_VARIABLE) {
        return UpdateInstallOutcome::TurnedOff;
    }
    if message.contains("isn't newer than the") {
        let found = between(message, "latest release is ", ",")
            .unwrap_or_default()
            .trim()
            .to_string();
        let current = between(message, "than the ", " you have")
            .unwrap_or_default()
            .trim()
            .to_string();
        return UpdateInstallOutcome::NotNewer { found, current };
    }
    if message.contains("with a SHA-256 to check it by") {
        let found = between(message, "has no ", " with a SHA-256")
            .unwrap_or_default()
            .trim()
            .to_string();
        return UpdateInstallOutcome::NoCheckedSetup { found };
    }
    if message.contains("outside this project's releases") {
        let found = between(message, "'", "'")
            .or_else(|| message.rsplit_once('\'').map(|(before, _)| before.rsplit('\'').next().unwrap_or("")))
            .unwrap_or_default()
            .to_string();
        return UpdateInstallOutcome::OtherAddress { found };
    }
    if message.contains("SHA-256 isn't the one GitHub has") {
        return UpdateInstallOutcome::Mismatch;
    }
    UpdateInstallOutcome::Failed {
        message: message.to_string(),
    }
}

fn between<'a>(text: &'a str, start: &str, end: &str) -> Option<&'a str> {
    let rest = text.split_once(start)?.1;
    let rest = rest.split_once(end)?.0;
    Some(rest)
}

/// A local failure while starting the downloaded setup. 1223 is ERROR_CANCELLED (the UAC prompt
/// was declined), which the original reports as "setup didn't start, nothing was changed".
pub fn classify_start_error(code: u32) -> UpdateInstallOutcome {
    if code == 1223 {
        UpdateInstallOutcome::NotStarted
    } else {
        UpdateInstallOutcome::Failed {
            message: format!("Windows error {code}"),
        }
    }
}

/// Runs the same download/check as `onl update install` and starts the setup as administrator.
/// `progress` is called with each stage as it starts.
pub fn install_update(
    version: &Version,
    mut progress: impl FnMut(UpdateInstallProgress),
) -> UpdateInstallOutcome {
    if update_checker::policy_disables_checks() {
        return UpdateInstallOutcome::TurnedOff;
    }
    progress(UpdateInstallProgress::Downloading);
    let backend = RealUpdateBackend;
    let setup = match backend.download(crate::settings::current_version()) {
        Ok(setup) => setup,
        Err(UpdateError::Refused(message)) => return classify_refused(&message),
        Err(UpdateError::Network(message)) => {
            return UpdateInstallOutcome::Failed { message }
        }
    };
    progress(UpdateInstallProgress::Starting);
    match crate::win_ffi::shell_execute_runas(&setup.path) {
        Ok(()) => UpdateInstallOutcome::Started {
            version: version3(version),
        },
        Err(code) => classify_start_error(code),
    }
}

// ---------------------------------------------------------------------------------------------
// Release notes
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ReleaseNotes {
    pub tag: String,
    pub name: String,
    pub body: String,
    pub html_url: String,
}

impl ReleaseNotes {
    pub fn page_url(&self) -> &str {
        if self.html_url.trim().is_empty() {
            update_checker::RELEASES_PAGE
        } else {
            &self.html_url
        }
    }
}

/// Asks GitHub for the latest release's notes. Runs PowerShell like the existing tag check so the
/// crate stays free of a TLS stack; the URL is fixed.
pub fn fetch_release_notes() -> Result<ReleaseNotes, String> {
    let script = format!(
        "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; try {{ $ProgressPreference='SilentlyContinue'; $r = Invoke-RestMethod -Uri '{}' -Headers @{{'User-Agent'='OpenNetLimit'}} -TimeoutSec 15; @{{ tag=[string]$r.tag_name; name=[string]$r.name; body=[string]$r.body; htmlUrl=[string]$r.html_url }} | ConvertTo-Json -Compress }} catch {{ [Console]::Out.Write('') }}",
        update_checker::LATEST_RELEASE_API
    );
    let output = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .map_err(|e| e.to_string())?;
    let raw = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if raw.is_empty() {
        return Err("GitHub didn't answer.".to_string());
    }
    let notes: ReleaseNotes = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    if notes.tag.trim().is_empty() {
        return Err("The release has no tag.".to_string());
    }
    Ok(notes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refused_messages_map_to_the_original_problems() {
        assert_eq!(
            classify_refused("Updates are turned off on this PC by OPENNETLIMIT_NO_UPDATE_CHECK."),
            UpdateInstallOutcome::TurnedOff
        );
        assert_eq!(
            classify_refused("GitHub's latest release is v1.3.1, which isn't newer than the 1.3.1 you have."),
            UpdateInstallOutcome::NotNewer { found: "v1.3.1".into(), current: "1.3.1".into() }
        );
        assert_eq!(
            classify_refused("The release has no OpenNetLimit-v1.4.0-setup-win-x64.exe with a SHA-256 to check it by."),
            UpdateInstallOutcome::NoCheckedSetup { found: "OpenNetLimit-v1.4.0-setup-win-x64.exe".into() }
        );
        assert_eq!(
            classify_refused("GitHub pointed at 'https://evil.example/x.exe', which is outside this project's releases."),
            UpdateInstallOutcome::OtherAddress { found: "https://evil.example/x.exe".into() }
        );
        assert_eq!(
            classify_refused("The download's SHA-256 isn't the one GitHub has for it. It was deleted."),
            UpdateInstallOutcome::Mismatch
        );
        assert_eq!(
            classify_refused("something else"),
            UpdateInstallOutcome::Failed { message: "something else".into() }
        );
    }

    #[test]
    fn outcomes_use_the_localized_wording() {
        let started = UpdateInstallOutcome::Started { version: "1.4.0".into() };
        assert!(!started.is_error());
        assert_eq!(
            started.message(Lang::En),
            "Setup for version 1.4.0 is open. Follow it to finish the update."
        );
        let cases = [
            (UpdateInstallOutcome::TurnedOff, "Updates are turned off on this PC. Nothing was downloaded."),
            (UpdateInstallOutcome::NotStarted, "Setup needs administrator rights, so it didn't start. Nothing was changed."),
            (UpdateInstallOutcome::Mismatch, "The download's SHA-256 isn't the one GitHub has for it. It was deleted, and nothing was installed."),
        ];
        for (outcome, expected) in cases {
            assert!(outcome.is_error());
            assert_eq!(outcome.message(Lang::En), expected);
        }
        assert_eq!(
            UpdateInstallOutcome::NotNewer { found: "v1.1.0".into(), current: "1.3.1".into() }.message(Lang::En),
            "GitHub's latest release is v1.1.0, which isn't newer than the 1.3.1 you have. Nothing was downloaded."
        );
        assert_eq!(
            UpdateInstallOutcome::NoCheckedSetup { found: "setup.exe".into() }.message(Lang::En),
            "The release has no setup.exe with a SHA-256 to check it by. Nothing was downloaded."
        );
        assert_eq!(
            UpdateInstallOutcome::OtherAddress { found: "https://x".into() }.message(Lang::En),
            "GitHub pointed at an address outside this project's releases, so nothing was installed: https://x"
        );
        assert_eq!(
            UpdateInstallOutcome::Failed { message: "offline".into() }.message(Lang::En),
            "The update didn't work, and nothing was changed: offline"
        );
        assert_ne!(started.message(Lang::Es), started.message(Lang::En));
        assert_ne!(started.message(Lang::Zh), started.message(Lang::En));
    }

    #[test]
    fn start_errors_distinguish_cancelled_uac_from_other_failures() {
        assert_eq!(classify_start_error(1223), UpdateInstallOutcome::NotStarted);
        assert_eq!(
            classify_start_error(5),
            UpdateInstallOutcome::Failed { message: "Windows error 5".into() }
        );
    }

    #[test]
    fn release_notes_fall_back_to_the_releases_page() {
        let notes = ReleaseNotes { tag: "v1.4.0".into(), body: "- fixes".into(), ..Default::default() };
        assert_eq!(notes.page_url(), update_checker::RELEASES_PAGE);
        let custom = ReleaseNotes { html_url: "https://example.test/release".into(), ..Default::default() };
        assert_eq!(custom.page_url(), "https://example.test/release");
    }

    #[test]
    fn policy_turned_off_installs_nothing() {
        // install_update checks the policy first, before any network or process work.
        if update_checker::policy_disables_checks() {
            let outcome = install_update(&Version::new(1, 3, 1), |_| panic!("no progress when off"));
            assert_eq!(outcome, UpdateInstallOutcome::TurnedOff);
        }
    }
}
