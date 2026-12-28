//! Service glue for the WinDivert driver signature check: logs the result through the service
//! logger (upstream `CheckWinDivertDriverSignature` messages plus the expiry warning) and maps
//! it onto the additive [`DiagnosticInfo`] status fields.

use crate::logging::{self, Level};
use chrono::{DateTime, Utc};
use onl_core::ipc::DiagnosticInfo;
use onl_engine::interception::driver_signature::{
    check_installed_driver, format_driver_signature, DriverSignatureStatus,
};

/// Pure description of what to log for a signature status, mirroring upstream
/// `EngineLifecycleController.CheckWinDivertDriverSignature` and its expiry warning.
pub fn describe_driver_signature(
    status: &DriverSignatureStatus,
    now_utc: DateTime<Utc>,
) -> Option<(Level, String)> {
    match status {
        DriverSignatureStatus::NotChecked => None,
        DriverSignatureStatus::Missing => Some((
            Level::Warning,
            "WinDivert driver binary not found for signature check".to_string(),
        )),
        DriverSignatureStatus::UnsignedOrUnreadable => Some((
            Level::Warning,
            "Couldn't read a signature on the WinDivert driver. Windows won't load it without one, so the file may be damaged or replaced"
                .to_string(),
        )),
        DriverSignatureStatus::Present(report) => {
            if let Some(warning) = &report.warning {
                return Some((Level::Warning, warning.clone()));
            }
            if report.trusted {
                Some((
                    Level::Information,
                    format!(
                        "WinDivert driver {}",
                        format_driver_signature(
                            report.signer.as_deref(),
                            report.expires_at_utc,
                            now_utc
                        )
                    ),
                ))
            } else {
                Some((
                    Level::Warning,
                    "The WinDivert driver's signature isn't trusted by Windows. Windows won't load it without one, so the file may be damaged or replaced."
                        .to_string(),
                ))
            }
        }
    }
}

pub fn log_driver_signature(status: &DriverSignatureStatus, now_utc: DateTime<Utc>) {
    if let Some((level, message)) = describe_driver_signature(status, now_utc) {
        logging::log(level, message);
    }
}

/// Runs the check and logs its result. Called once on service start; a file missing in a
/// development tree, an unsigned file or a certificate close to expiry never stops startup.
pub fn inspect_driver_signature(now_utc: DateTime<Utc>) -> DriverSignatureStatus {
    let status = check_installed_driver(now_utc);
    log_driver_signature(&status, now_utc);
    status
}

/// Fills the additive driver signature fields of a status snapshot.
pub fn apply_to_diagnostics(status: &DriverSignatureStatus, info: &mut DiagnosticInfo) {
    info.driver_signature_status = status.status_name().map(str::to_string);
    if let Some(report) = status.report() {
        info.driver_signature_signer = report.signer.clone();
        info.driver_signature_expires_at = Some(report.expires_at_utc);
        info.driver_signature_days_left = Some(report.days_left);
        info.driver_signature_trusted = Some(report.trusted);
        info.driver_signature_warning = report.warning.clone();
    }
    if matches!(status, DriverSignatureStatus::UnsignedOrUnreadable) {
        info.driver_signature_warning = Some(
            "Couldn't read a signature on the WinDivert driver. Windows won't load it without one, so the file may be damaged or replaced"
                .to_string(),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use onl_engine::interception::driver_signature::{
        report_from_signature, AuthenticodeSignature,
    };

    fn utc(year: i32, month: u32, day: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(year, month, day, 12, 0, 0).single().unwrap()
    }

    #[test]
    fn status_messages_match_upstream_wording_and_levels() {
        let now = utc(2026, 12, 28);
        assert!(describe_driver_signature(&DriverSignatureStatus::NotChecked, now).is_none());
        let (level, missing) = describe_driver_signature(&DriverSignatureStatus::Missing, now).unwrap();
        assert_eq!(level, Level::Warning);
        assert_eq!(missing, "WinDivert driver binary not found for signature check");
        let (level, unsigned) =
            describe_driver_signature(&DriverSignatureStatus::UnsignedOrUnreadable, now).unwrap();
        assert_eq!(level, Level::Warning);
        assert!(unsigned.starts_with("Couldn't read a signature on the WinDivert driver."));

        let ok = DriverSignatureStatus::Present(report_from_signature(
            AuthenticodeSignature {
                signer: Some("Microsoft".into()),
                expires_at_utc: utc(2028, 1, 15),
                trusted: true,
            },
            now,
        ));
        let (level, message) = describe_driver_signature(&ok, now).unwrap();
        assert_eq!(level, Level::Information);
        assert_eq!(message, "WinDivert driver signed by Microsoft, expires 2028-01-15 UTC");

        let close = DriverSignatureStatus::Present(report_from_signature(
            AuthenticodeSignature {
                signer: Some("Microsoft".into()),
                expires_at_utc: utc(2027, 1, 10),
                trusted: true,
            },
            now,
        ));
        let (level, message) = describe_driver_signature(&close, now).unwrap();
        assert_eq!(level, Level::Information);
        assert_eq!(message, "WinDivert driver signed by Microsoft, expires 2027-01-10 UTC");

        let expired = DriverSignatureStatus::Present(report_from_signature(
            AuthenticodeSignature {
                signer: Some("Old".into()),
                expires_at_utc: utc(2023, 9, 21),
                trusted: true,
            },
            now,
        ));
        let (level, message) = describe_driver_signature(&expired, now).unwrap();
        assert_eq!(level, Level::Information);
        assert_eq!(message, "WinDivert driver signed by Old, expires 2023-09-21 UTC (expired)");

        let untrusted = DriverSignatureStatus::Present(report_from_signature(
            AuthenticodeSignature {
                signer: Some("Unknown".into()),
                expires_at_utc: utc(2030, 1, 1),
                trusted: false,
            },
            now,
        ));
        let (level, message) = describe_driver_signature(&untrusted, now).unwrap();
        assert_eq!(level, Level::Warning);
        assert!(message.contains("isn't trusted by Windows"), "{message}");
    }

    #[test]
    fn diagnostics_fields_are_filled_additively() {
        let now = utc(2026, 12, 28);
        let mut info = DiagnosticInfo::new();
        assert!(info.driver_signature_status.is_none());
        apply_to_diagnostics(&DriverSignatureStatus::Missing, &mut info);
        assert_eq!(info.driver_signature_status.as_deref(), Some("missing"));
        assert!(info.driver_signature_expires_at.is_none());

        let report = report_from_signature(
            AuthenticodeSignature {
                signer: Some("Microsoft".into()),
                expires_at_utc: utc(2027, 1, 10),
                trusted: true,
            },
            now,
        );
        let status = DriverSignatureStatus::Present(report.clone());
        apply_to_diagnostics(&status, &mut info);
        assert_eq!(info.driver_signature_status.as_deref(), Some("expiringSoon"));
        assert_eq!(info.driver_signature_signer.as_deref(), Some("Microsoft"));
        assert_eq!(info.driver_signature_expires_at, Some(utc(2027, 1, 10)));
        assert_eq!(info.driver_signature_days_left, Some(report.days_left));
        assert_eq!(info.driver_signature_trusted, Some(true));
        assert_eq!(info.driver_signature_warning, report.warning);

        let json = serde_json::to_string(&info).unwrap();
        assert!(json.contains("\"driverSignatureStatus\":\"expiringSoon\""), "{json}");
        assert!(json.contains("\"driverSignatureDaysLeft\""), "{json}");
        // Older status JSON without the additive fields still decodes with defaults.
        let old: DiagnosticInfo = serde_json::from_str(r#"{"protocolVersion":1}"#).unwrap();
        assert!(old.driver_signature_status.is_none());
    }
}
