//! WinDivert driver file signature check: signer, certificate expiry and trust.
//!
//! Mirrors the upstream `EngineLifecycleController.CheckWinDivertDriverSignature` and
//! `Core/Diagnostics/DiagnoseSources.cs` (`ReadDriverSignatureInfo` /
//! `FormatDriverSignature`), and adds the expiry warning the service status exposes. The
//! Authenticode trust check uses `WinVerifyTrust` with the same flags as upstream
//! `AuthenticodeSignerCache`; the signer certificate is read from the embedded PKCS#7
//! signature with `CryptQueryObject`. Missing, unsigned and unreadable files return a
//! fallback status instead of panicking.

use super::windivert::{default_driver_folder, driver_folder};
use chrono::{DateTime, Utc};
use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr;

/// Days before the driver signing certificate's end date at which the service warns. Upstream
/// only reports the date (`expires YYYY-MM-DD UTC (expired)`); the warning threshold is a
/// service-side approximation for the additive status field.
pub const SIGNATURE_WARNING_DAYS: i64 = 30;

/// Format a driver signature exactly like `DiagnoseSources.FormatDriverSignature`:
/// `signed by {signer}, expires {yyyy-MM-dd} UTC` with ` (expired)` when the end date passed.
pub fn format_driver_signature(
    signer_name: Option<&str>,
    not_after_utc: DateTime<Utc>,
    now_utc: DateTime<Utc>,
) -> String {
    let signer = signer_name
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .unwrap_or("unknown signer");
    let expiry = not_after_utc.format("%Y-%m-%d");
    let state = if not_after_utc < now_utc {
        " (expired)"
    } else {
        ""
    };
    format!("signed by {signer}, expires {expiry} UTC{state}")
}

/// Whole days until `expires_at_utc`, truncated toward zero (negative once expired by whole
/// days, `0` during the final day and during the first day past expiry).
pub fn days_left_until(expires_at_utc: DateTime<Utc>, now_utc: DateTime<Utc>) -> i64 {
    expires_at_utc
        .signed_duration_since(now_utc)
        .num_days()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverSignatureState {
    Ok,
    ExpiringSoon,
    Expired,
    Untrusted,
}

impl DriverSignatureState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::ExpiringSoon => "expiringSoon",
            Self::Expired => "expired",
            Self::Untrusted => "untrusted",
        }
    }
}

/// Signature details read from a driver file, before applying the expiry warning at `now`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticodeSignature {
    pub signer: Option<String>,
    pub expires_at_utc: DateTime<Utc>,
    /// Whether `WinVerifyTrust` accepts the Authenticode signature and signer chain.
    pub trusted: bool,
}

/// The signature report exposed in service diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriverSignatureReport {
    pub signer: Option<String>,
    pub expires_at_utc: DateTime<Utc>,
    pub trusted: bool,
    /// Whole days until expiry, truncated toward zero.
    pub days_left: i64,
    pub state: DriverSignatureState,
    pub warning: Option<String>,
}

/// Result of checking the driver file. Missing and unsigned/unreadable files are reported
/// separately so the service can log upstream's distinct messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DriverSignatureStatus {
    /// No check has run yet (e.g. a unit-test host that never started).
    NotChecked,
    /// WinDivert64.sys / WinDivert.sys wasn't found.
    Missing,
    /// The file exists but has no readable Authenticode signature.
    UnsignedOrUnreadable,
    Present(DriverSignatureReport),
}

impl Default for DriverSignatureStatus {
    fn default() -> Self {
        Self::NotChecked
    }
}

impl DriverSignatureStatus {
    /// Wire-friendly status name, or `None` before the first check.
    pub fn status_name(&self) -> Option<&'static str> {
        match self {
            Self::NotChecked => None,
            Self::Missing => Some("missing"),
            Self::UnsignedOrUnreadable => Some("unsignedOrUnreadable"),
            Self::Present(report) => Some(report.state.as_str()),
        }
    }

    pub fn report(&self) -> Option<&DriverSignatureReport> {
        match self {
            Self::Present(report) => Some(report),
            _ => None,
        }
    }
}

/// Applies the expiry/trust rules to a parsed signature.
pub fn report_from_signature(
    signature: AuthenticodeSignature,
    now_utc: DateTime<Utc>,
) -> DriverSignatureReport {
    let days_left = days_left_until(signature.expires_at_utc, now_utc);
    let expiry_date = signature.expires_at_utc.format("%Y-%m-%d");
    let signer_phrase = signature
        .signer
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(|name| format!(" (signed by {name})"))
        .unwrap_or_default();
    let (state, warning) = if !signature.trusted {
        (
            DriverSignatureState::Untrusted,
            Some(
                "The WinDivert driver's signature isn't trusted by Windows. Windows won't load it without one, so the file may be damaged or replaced."
                    .to_string(),
            ),
        )
    } else if signature.expires_at_utc <= now_utc {
        (
            DriverSignatureState::Expired,
            Some(format!(
                "The WinDivert driver signature certificate expired on {expiry_date} UTC{signer_phrase}. Update OpenNetLimit to get a driver with a newer signature."
            )),
        )
    } else if days_left <= SIGNATURE_WARNING_DAYS {
        let when = if days_left <= 0 {
            format!("expires today ({expiry_date} UTC)")
        } else if days_left == 1 {
            format!("expires in 1 day, on {expiry_date} UTC")
        } else {
            format!("expires in {days_left} days, on {expiry_date} UTC")
        };
        (
            DriverSignatureState::ExpiringSoon,
            Some(format!(
                "The WinDivert driver signature certificate {when}{signer_phrase}. Update OpenNetLimit to get a driver with a newer signature."
            )),
        )
    } else {
        (DriverSignatureState::Ok, None)
    };
    DriverSignatureReport {
        signer: signature.signer,
        expires_at_utc: signature.expires_at_utc,
        trusted: signature.trusted,
        days_left,
        state,
        warning,
    }
}

/// Looks for WinDivert64.sys then WinDivert.sys in `folder`, like upstream.
pub fn find_driver_file(folder: &Path) -> Option<PathBuf> {
    for name in ["WinDivert64.sys", "WinDivert.sys"] {
        let candidate = folder.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// The driver file next to the loaded WinDivert.dll, else next to the executable.
pub fn locate_installed_driver_file() -> Option<PathBuf> {
    let loaded = driver_folder();
    if let Some(found) = find_driver_file(&loaded) {
        return Some(found);
    }
    let fallback = default_driver_folder();
    if fallback != loaded {
        find_driver_file(&fallback)
    } else {
        None
    }
}

/// Checks a driver file on disk. Missing files and files without a readable signature are
/// returned as their fallback statuses.
pub fn check_driver_file(path: &Path, now_utc: DateTime<Utc>) -> DriverSignatureStatus {
    if !path.exists() {
        return DriverSignatureStatus::Missing;
    }
    match read_file_signature(path) {
        Some(signature) => DriverSignatureStatus::Present(report_from_signature(signature, now_utc)),
        None => DriverSignatureStatus::UnsignedOrUnreadable,
    }
}

/// Checks the installed WinDivert driver file.
pub fn check_installed_driver(now_utc: DateTime<Utc>) -> DriverSignatureStatus {
    match locate_installed_driver_file() {
        Some(path) => check_driver_file(&path, now_utc),
        None => DriverSignatureStatus::Missing,
    }
}

/// Reads the Authenticode signer, certificate end date and trust of `path`, or `None` when
/// the file is unsigned, unreadable or not a signed PE.
pub fn read_file_signature(path: &Path) -> Option<AuthenticodeSignature> {
    if !path.is_file() {
        return None;
    }
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let trusted = verify_trust(&wide);
    let (signer, expires_at_utc) = unsafe { read_signer_certificate(&wide) }?;
    Some(AuthenticodeSignature {
        signer,
        expires_at_utc,
        trusted,
    })
}

// ---- Win32 Authenticode FFI ----

#[repr(C)]
#[derive(Clone, Copy)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

const WINTRUST_ACTION_GENERIC_VERIFY_V2: Guid = Guid {
    data1: 0x00AA_C56B,
    data2: 0xCD44,
    data3: 0x11D0,
    data4: [0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE],
};

const WTD_UI_NONE: u32 = 2;
const WTD_REVOKE_NONE: u32 = 0;
const WTD_CHOICE_FILE: u32 = 1;
const WTD_STATEACTION_VERIFY: u32 = 1;
const WTD_STATEACTION_CLOSE: u32 = 2;
const WTD_REVOCATION_CHECK_NONE: u32 = 0x0000_0010;
const WTD_CACHE_ONLY_URL_RETRIEVAL: u32 = 0x0000_1000;

#[repr(C)]
struct WinTrustFileInfo {
    cb_struct: u32,
    file_path: *const u16,
    file_handle: isize,
    known_subject: *const c_void,
}

#[repr(C)]
struct WinTrustData {
    cb_struct: u32,
    policy_callback_data: *const c_void,
    sip_client_data: *const c_void,
    ui_choice: u32,
    revocation_checks: u32,
    union_choice: u32,
    file: *mut WinTrustFileInfo,
    state_action: u32,
    wvt_state_data: isize,
    url_reference: *const u16,
    prov_flags: u32,
    ui_context: u32,
    signature_settings: *const c_void,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CryptBlob {
    cb_data: u32,
    pb_data: *mut u8,
}

#[repr(C)]
struct CryptAlgorithmIdentifier {
    psz_obj_id: *const i8,
    parameters: CryptBlob,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FileTime {
    low: u32,
    high: u32,
}

#[repr(C)]
struct CertInfo {
    version: u32,
    serial_number: CryptBlob,
    signature_algorithm: CryptAlgorithmIdentifier,
    issuer: CryptBlob,
    not_before: FileTime,
    not_after: FileTime,
    subject: CryptBlob,
    // The remaining CERT_INFO fields follow in wincrypt.h and are not needed here.
}

#[repr(C)]
struct CertContext {
    cert_encoding_type: u32,
    cert_encoded: *const u8,
    cert_encoded_len: u32,
    cert_info: *const CertInfo,
    cert_store: *mut c_void,
}

#[repr(C)]
struct CmsgSignerInfo {
    version: u32,
    issuer: CryptBlob,
    serial_number: CryptBlob,
    hash_algorithm: CryptAlgorithmIdentifier,
    hash_encryption_algorithm: CryptAlgorithmIdentifier,
    encrypted_hash: CryptBlob,
    auth_attrs: CryptAttributes,
    unauth_attrs: CryptAttributes,
}

#[repr(C)]
struct CryptAttributes {
    c_attr: u32,
    rg_attr: *mut c_void,
}

const CERT_QUERY_OBJECT_FILE: u32 = 1;
const CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED: u32 = 1 << 10;
const CERT_QUERY_FORMAT_FLAG_BINARY: u32 = 1 << 1;
const CMSG_SIGNER_INFO_PARAM: u32 = 6;
const CERT_NAME_SIMPLE_DISPLAY_TYPE: u32 = 4;

#[allow(non_snake_case)]
#[link(name = "wintrust")]
extern "system" {
    fn WinVerifyTrust(
        hwnd: *mut c_void,
        pg_action_id: *const Guid,
        p_wvt_data: *mut WinTrustData,
    ) -> i32;
}

#[allow(non_snake_case)]
#[link(name = "crypt32")]
extern "system" {
    fn CryptQueryObject(
        dw_object_type: u32,
        pv_object: *const c_void,
        dw_expected_content_type_flags: u32,
        dw_expected_format_type_flags: u32,
        dw_flags: u32,
        pdw_msg_and_cert_encoding_type: *mut u32,
        pdw_content_type: *mut u32,
        pdw_format_type: *mut u32,
        ph_cert_store: *mut *mut c_void,
        ph_msg: *mut *mut c_void,
        ppv_context: *mut *mut c_void,
    ) -> i32;
    fn CryptMsgGetParam(
        h_crypt_msg: *mut c_void,
        dw_param_type: u32,
        dw_index: u32,
        pv_data: *mut c_void,
        pcb_data: *mut u32,
    ) -> i32;
    fn CryptMsgClose(h_crypt_msg: *mut c_void) -> i32;
    fn CertEnumCertificatesInStore(
        h_cert_store: *mut c_void,
        p_prev_cert_context: *const CertContext,
    ) -> *const CertContext;
    fn CertFreeCertificateContext(p_cert_context: *const CertContext) -> i32;
    fn CertCloseStore(h_cert_store: *mut c_void, dw_flags: u32) -> i32;
    fn CertGetNameStringW(
        p_cert_context: *const CertContext,
        dw_type: u32,
        dw_flags: u32,
        pv_type_para: *const c_void,
        psz_name_string: *mut u16,
        cch_name_string: u32,
    ) -> u32;
}

fn verify_trust(path: &[u16]) -> bool {
    let mut file_info = WinTrustFileInfo {
        cb_struct: std::mem::size_of::<WinTrustFileInfo>() as u32,
        file_path: path.as_ptr(),
        file_handle: 0,
        known_subject: ptr::null(),
    };
    let mut data = WinTrustData {
        cb_struct: std::mem::size_of::<WinTrustData>() as u32,
        policy_callback_data: ptr::null(),
        sip_client_data: ptr::null(),
        ui_choice: WTD_UI_NONE,
        revocation_checks: WTD_REVOKE_NONE,
        union_choice: WTD_CHOICE_FILE,
        file: &mut file_info,
        state_action: WTD_STATEACTION_VERIFY,
        wvt_state_data: 0,
        url_reference: ptr::null(),
        prov_flags: WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL,
        ui_context: 0,
        signature_settings: ptr::null(),
    };
    let status = unsafe { WinVerifyTrust(ptr::null_mut(), &WINTRUST_ACTION_GENERIC_VERIFY_V2, &mut data) };
    data.state_action = WTD_STATEACTION_CLOSE;
    let _ = unsafe { WinVerifyTrust(ptr::null_mut(), &WINTRUST_ACTION_GENERIC_VERIFY_V2, &mut data) };
    status == 0
}

fn filetime_to_datetime(time: FileTime) -> Option<DateTime<Utc>> {
    let ticks = ((time.high as u64) << 32) | time.low as u64;
    if ticks == 0 {
        return None;
    }
    const EPOCH_DIFF_SECS: i64 = 11_644_473_600;
    let seconds_since_1601 = (ticks / 10_000_000) as i64;
    let nanos = ((ticks % 10_000_000) * 100) as u32;
    let unix_seconds = seconds_since_1601.checked_sub(EPOCH_DIFF_SECS)?;
    DateTime::<Utc>::from_timestamp(unix_seconds, nanos)
}

unsafe fn blob_equals_bytes(blob: &CryptBlob, expected: &[u8]) -> bool {
    if blob.cb_data == 0
        || blob.cb_data as usize != expected.len()
        || blob.pb_data.is_null()
    {
        return false;
    }
    std::slice::from_raw_parts(blob.pb_data, blob.cb_data as usize) == expected
}

unsafe fn certificate_name(context: *const CertContext) -> Option<String> {
    let needed = CertGetNameStringW(
        context,
        CERT_NAME_SIMPLE_DISPLAY_TYPE,
        0,
        ptr::null(),
        ptr::null_mut(),
        0,
    );
    if needed <= 1 {
        return None;
    }
    let mut buffer = vec![0u16; needed as usize];
    let written = CertGetNameStringW(
        context,
        CERT_NAME_SIMPLE_DISPLAY_TYPE,
        0,
        ptr::null(),
        buffer.as_mut_ptr(),
        needed,
    );
    if written == 0 {
        return None;
    }
    let end = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
    let name = String::from_utf16_lossy(&buffer[..end]);
    let trimmed = name.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

unsafe fn copy_blob(blob: &CryptBlob) -> Option<Vec<u8>> {
    if blob.cb_data == 0 || blob.pb_data.is_null() {
        return None;
    }
    Some(std::slice::from_raw_parts(blob.pb_data, blob.cb_data as usize).to_vec())
}

unsafe fn read_signer_info(msg: *mut c_void) -> Option<(Vec<u8>, Vec<u8>)> {
    if msg.is_null() {
        return None;
    }
    let mut needed = 0u32;
    if CryptMsgGetParam(
        msg,
        CMSG_SIGNER_INFO_PARAM,
        0,
        ptr::null_mut(),
        &mut needed,
    ) == 0
        || needed == 0
    {
        return None;
    }
    let mut buffer = vec![0u64; (needed as usize + 7) / 8];
    if CryptMsgGetParam(
        msg,
        CMSG_SIGNER_INFO_PARAM,
        0,
        buffer.as_mut_ptr() as *mut c_void,
        &mut needed,
    ) == 0
        || (needed as usize) < std::mem::size_of::<CmsgSignerInfo>()
    {
        return None;
    }
    let info = &*(buffer.as_ptr() as *const CmsgSignerInfo);
    Some((copy_blob(&info.issuer)?, copy_blob(&info.serial_number)?))
}

unsafe fn read_signer_certificate(path: &[u16]) -> Option<(Option<String>, DateTime<Utc>)> {
    let mut encoding = 0u32;
    let mut content_type = 0u32;
    let mut format_type = 0u32;
    let mut store: *mut c_void = ptr::null_mut();
    let mut msg: *mut c_void = ptr::null_mut();
    let mut context: *mut c_void = ptr::null_mut();
    let ok = CryptQueryObject(
        CERT_QUERY_OBJECT_FILE,
        path.as_ptr() as *const c_void,
        CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
        CERT_QUERY_FORMAT_FLAG_BINARY,
        0,
        &mut encoding,
        &mut content_type,
        &mut format_type,
        &mut store,
        &mut msg,
        &mut context,
    );
    if ok == 0 || store.is_null() {
        if !msg.is_null() {
            CryptMsgClose(msg);
        }
        if !store.is_null() {
            CertCloseStore(store, 0);
        }
        return None;
    }

    let signer_info = read_signer_info(msg);
    let mut fallback: Option<(Option<String>, DateTime<Utc>)> = None;
    let mut matched: Option<(Option<String>, DateTime<Utc>)> = None;
    let mut current: *const CertContext = ptr::null();
    loop {
        let next = CertEnumCertificatesInStore(store, current);
        if next.is_null() {
            break;
        }
        current = next;
        let cert_info = (*next).cert_info;
        if cert_info.is_null() {
            continue;
        }
        let expires = match filetime_to_datetime((*cert_info).not_after) {
            Some(expires) => expires,
            None => continue,
        };
        let name = certificate_name(next);
        let candidate = (name, expires);
        if fallback.is_none() {
            fallback = Some(candidate.clone());
        }
        if let Some((issuer, serial)) = signer_info.as_ref() {
            if blob_equals_bytes(&(*cert_info).issuer, issuer)
                && blob_equals_bytes(&(*cert_info).serial_number, serial)
            {
                matched = Some(candidate);
                CertFreeCertificateContext(next);
                current = ptr::null();
                break;
            }
        }
    }

    if !msg.is_null() {
        CryptMsgClose(msg);
    }
    CertCloseStore(store, 0);
    let _ = current;
    matched.or(fallback)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use uuid::Uuid;

    fn utc(year: i32, month: u32, day: u32, hour: u32, minute: u32, second: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(year, month, day, hour, minute, second)
            .single()
            .unwrap()
    }

    #[test]
    fn signature_summary_matches_upstream_diagnose_format() {
        let now = utc(2026, 12, 21, 0, 0, 0);
        assert_eq!(
            format_driver_signature(
                Some("WinDivert"),
                utc(2023, 9, 21, 0, 0, 0),
                now
            ),
            "signed by WinDivert, expires 2023-09-21 UTC (expired)"
        );
        assert_eq!(
            format_driver_signature(Some("Microsoft"), utc(2028, 1, 15, 0, 0, 0), now),
            "signed by Microsoft, expires 2028-01-15 UTC"
        );
        assert_eq!(
            format_driver_signature(Some("   "), utc(2028, 1, 15, 0, 0, 0), now),
            "signed by unknown signer, expires 2028-01-15 UTC"
        );
        assert_eq!(
            format_driver_signature(None, utc(2028, 1, 15, 0, 0, 0), now),
            "signed by unknown signer, expires 2028-01-15 UTC"
        );
        assert_eq!(
            format_driver_signature(Some(" Microsoft "), utc(2028, 1, 15, 0, 0, 0), now),
            "signed by Microsoft, expires 2028-01-15 UTC"
        );
    }

    #[test]
    fn days_left_truncates_toward_zero_and_goes_negative_after_expiry() {
        let now = utc(2026, 12, 28, 12, 0, 0);
        assert_eq!(days_left_until(utc(2026, 12, 28, 13, 0, 0), now), 0);
        assert_eq!(days_left_until(utc(2026, 12, 29, 13, 0, 0), now), 1);
        assert_eq!(days_left_until(utc(2027, 1, 7, 12, 0, 0), now), 10);
        assert_eq!(days_left_until(utc(2026, 12, 26, 12, 0, 0), now), -2);
        assert_eq!(days_left_until(utc(2026, 12, 28, 11, 0, 0), now), 0);
    }

    #[test]
    fn expiry_warning_appears_at_threshold_before_and_after_expiry() {
        let now = utc(2026, 12, 28, 12, 0, 0);
        let far = report_from_signature(
            AuthenticodeSignature {
                signer: Some("Microsoft".into()),
                expires_at_utc: utc(2027, 3, 1, 0, 0, 0),
                trusted: true,
            },
            now,
        );
        assert_eq!(far.state, DriverSignatureState::Ok);
        assert!(far.warning.is_none());
        assert_eq!(far.state.as_str(), "ok");

        let at_threshold = report_from_signature(
            AuthenticodeSignature {
                signer: Some("Microsoft".into()),
                expires_at_utc: now + chrono::Duration::days(SIGNATURE_WARNING_DAYS),
                trusted: true,
            },
            now,
        );
        assert_eq!(at_threshold.state, DriverSignatureState::ExpiringSoon);
        assert_eq!(at_threshold.days_left, SIGNATURE_WARNING_DAYS);
        let warning = at_threshold.warning.expect("warning");
        assert!(warning.contains("expires in 30 days"), "{warning}");
        assert!(warning.contains("2027-01-27 UTC"), "{warning}");
        assert!(warning.contains("signed by Microsoft"), "{warning}");

        let tomorrow = report_from_signature(
            AuthenticodeSignature {
                signer: Some("Microsoft".into()),
                expires_at_utc: now + chrono::Duration::days(1),
                trusted: true,
            },
            now,
        );
        assert_eq!(tomorrow.state, DriverSignatureState::ExpiringSoon);
        assert!(tomorrow
            .warning
            .as_deref()
            .is_some_and(|text| text.contains("expires in 1 day, on 2026-12-29 UTC")));

        let today = report_from_signature(
            AuthenticodeSignature {
                signer: Some("Microsoft".into()),
                expires_at_utc: now + chrono::Duration::hours(1),
                trusted: true,
            },
            now,
        );
        assert_eq!(today.state, DriverSignatureState::ExpiringSoon);
        assert!(today
            .warning
            .as_deref()
            .is_some_and(|text| text.contains("expires today (2026-12-28 UTC)")));

        let expired = report_from_signature(
            AuthenticodeSignature {
                signer: Some("Old Signer".into()),
                expires_at_utc: utc(2023, 9, 21, 0, 0, 0),
                trusted: true,
            },
            now,
        );
        assert_eq!(expired.state, DriverSignatureState::Expired);
        assert!(expired.days_left < 0);
        let warning = expired.warning.expect("warning");
        assert!(warning.contains("expired on 2023-09-21 UTC"), "{warning}");
        assert!(warning.contains("signed by Old Signer"), "{warning}");
        assert_eq!(
            format_driver_signature(
                expired.signer.as_deref(),
                expired.expires_at_utc,
                now
            ),
            "signed by Old Signer, expires 2023-09-21 UTC (expired)"
        );
    }

    #[test]
    fn untrusted_signature_warns_even_when_dates_are_fine() {
        let now = utc(2026, 12, 28, 12, 0, 0);
        let report = report_from_signature(
            AuthenticodeSignature {
                signer: Some("Unknown".into()),
                expires_at_utc: utc(2030, 1, 1, 0, 0, 0),
                trusted: false,
            },
            now,
        );
        assert_eq!(report.state, DriverSignatureState::Untrusted);
        assert_eq!(report.state.as_str(), "untrusted");
        assert!(report
            .warning
            .as_deref()
            .is_some_and(|text| text.contains("isn't trusted by Windows")));
    }

    #[test]
    fn status_names_and_report_accessor() {
        assert_eq!(DriverSignatureStatus::default(), DriverSignatureStatus::NotChecked);
        assert_eq!(DriverSignatureStatus::NotChecked.status_name(), None);
        assert_eq!(DriverSignatureStatus::Missing.status_name(), Some("missing"));
        assert_eq!(
            DriverSignatureStatus::UnsignedOrUnreadable.status_name(),
            Some("unsignedOrUnreadable")
        );
        let present = DriverSignatureStatus::Present(report_from_signature(
            AuthenticodeSignature {
                signer: Some("Microsoft".into()),
                expires_at_utc: utc(2030, 1, 1, 0, 0, 0),
                trusted: true,
            },
            utc(2026, 12, 28, 12, 0, 0),
        ));
        assert_eq!(present.status_name(), Some("ok"));
        assert!(present.report().is_some());
        assert!(DriverSignatureStatus::Missing.report().is_none());
    }

    #[test]
    fn find_driver_file_prefers_windivert64_then_windivert() {
        let dir = std::env::temp_dir().join(format!("onl_sig_{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(find_driver_file(&dir).is_none());
        std::fs::write(dir.join("WinDivert.sys"), b"not a driver").unwrap();
        assert_eq!(find_driver_file(&dir), Some(dir.join("WinDivert.sys")));
        std::fs::write(dir.join("WinDivert64.sys"), b"not a driver").unwrap();
        assert_eq!(find_driver_file(&dir), Some(dir.join("WinDivert64.sys")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_and_unsigned_files_fall_back_without_panicking() {
        let dir = std::env::temp_dir().join(format!("onl_sig_{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let now = utc(2026, 12, 28, 12, 0, 0);
        let missing = dir.join("WinDivert64.sys");
        assert_eq!(check_driver_file(&missing, now), DriverSignatureStatus::Missing);
        assert!(read_file_signature(&missing).is_none());

        std::fs::write(&missing, b"unsigned test bytes").unwrap();
        assert_eq!(
            check_driver_file(&missing, now),
            DriverSignatureStatus::UnsignedOrUnreadable
        );
        assert!(read_file_signature(&missing).is_none());

        // A directory with the driver's name is unreadable, not a panic.
        let dir_named_driver = dir.join("WinDivert.sys");
        std::fs::create_dir(&dir_named_driver).unwrap();
        assert_eq!(
            check_driver_file(&dir_named_driver, now),
            DriverSignatureStatus::UnsignedOrUnreadable
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn filetime_conversion_reads_utc_dates() {
        // 2026-12-28T00:00:00Z = 134,xxx seconds since 1601; compute via Unix epoch.
        let unix = 1_798_416_000i64; // 2026-12-28T00:00:00Z
        let ticks = (unix + 11_644_473_600) as u64 * 10_000_000;
        let ft = FileTime {
            low: ticks as u32,
            high: (ticks >> 32) as u32,
        };
        assert_eq!(filetime_to_datetime(ft), Some(utc(2026, 12, 28, 0, 0, 0)));
        assert_eq!(
            filetime_to_datetime(FileTime { low: 0, high: 0 }),
            None
        );
    }
}
