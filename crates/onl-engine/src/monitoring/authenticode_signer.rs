//! Windows Authenticode publisher lookup: `WinVerifyTrust` for the trust decision, then the
//! signer certificate's subject SimpleName (the same pair the original uses through
//! `WinVerifyTrust` + `X509Certificate.CreateFromSignedFile` + `GetNameInfo(SimpleName)`).

use crate::sys::Guid;

/// Returns the verified Authenticode publisher (signer certificate subject SimpleName) of
/// `file_path`, or `None` if the file is unsigned, untrusted, unreadable, or not a local file.
pub fn verify_windows_authenticode_publisher(file_path: &str) -> Option<String> {
    #[cfg(windows)]
    {
        imp::verify(file_path)
    }
    #[cfg(not(windows))]
    {
        let _ = file_path;
        None
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::ffi::c_void;
    use std::ptr;

    const WINTRUST_ACTION_GENERIC_VERIFY_V2: Guid = Guid::new(
        0x00AA_C56B,
        0xCD44,
        0x11D0,
        [0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE],
    );

    const WTD_UI_NONE: u32 = 2;
    const WTD_REVOKE_NONE: u32 = 0;
    const WTD_CHOICE_FILE: u32 = 1;
    const WTD_STATEACTION_VERIFY: u32 = 1;
    const WTD_STATEACTION_CLOSE: u32 = 2;
    const WTD_REVOCATION_CHECK_NONE: u32 = 0x0000_0010;
    const WTD_CACHE_ONLY_URL_RETRIEVAL: u32 = 0x0000_1000;

    const CERT_QUERY_OBJECT_FILE: u32 = 0x1;
    const CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED: u32 = 1 << 10;
    const CERT_QUERY_FORMAT_FLAG_BINARY: u32 = 1 << 1;
    const CMSG_SIGNER_INFO_PARAM: u32 = 6;
    const CERT_FIND_SUBJECT_CERT: u32 = 11 << 16;
    const X509_ASN_ENCODING: u32 = 0x1;
    const PKCS_7_ASN_ENCODING: u32 = 0x0001_0000;
    const CERT_NAME_SIMPLE_DISPLAY_TYPE: u32 = 4;

    #[repr(C)]
    struct WinTrustFileInfo {
        cb_struct: u32,
        pcwsz_file_path: *const u16,
        h_file: *mut c_void,
        pg_known_subject: *mut c_void,
    }

    #[repr(C)]
    struct WinTrustData {
        cb_struct: u32,
        policy_callback_data: *mut c_void,
        sip_client_data: *mut c_void,
        dw_ui_choice: u32,
        fdw_revocation_checks: u32,
        dw_union_choice: u32,
        p_file: *mut c_void,
        dw_state_action: u32,
        h_wvt_state_data: *mut c_void,
        pwsz_url_reference: *mut u16,
        dw_prov_flags: u32,
        dw_ui_context: u32,
        p_signature_settings: *mut c_void,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CryptDataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CryptAlgorithmIdentifier {
        psz_obj_id: *mut i8,
        parameters: CryptDataBlob,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CryptBitBlob {
        cb_data: u32,
        pb_data: *mut u8,
        c_unused_bits: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CertPublicKeyInfo {
        algorithm: CryptAlgorithmIdentifier,
        public_key: CryptBitBlob,
    }

    #[repr(C)]
    struct CertExtension {
        psz_obj_id: *mut i8,
        f_critical: i32,
        value: CryptDataBlob,
    }

    #[repr(C)]
    struct CertInfo {
        dw_version: u32,
        serial_number: CryptDataBlob,
        signature_algorithm: CryptAlgorithmIdentifier,
        issuer: CryptDataBlob,
        not_before: i64,
        not_after: i64,
        subject: CryptDataBlob,
        subject_public_key_info: CertPublicKeyInfo,
        issuer_unique_id: CryptBitBlob,
        subject_unique_id: CryptBitBlob,
        c_extension: u32,
        rg_extension: *mut CertExtension,
    }

    #[repr(C)]
    struct CryptAttributes {
        c_attr: u32,
        rg_attr: *mut c_void,
    }

    #[repr(C)]
    struct CmsgSignerInfo {
        dw_version: u32,
        issuer: CryptDataBlob,
        serial_number: CryptDataBlob,
        hash_algorithm: CryptAlgorithmIdentifier,
        hash_encryption_algorithm: CryptAlgorithmIdentifier,
        encrypted_hash: CryptDataBlob,
        auth_attrs: CryptAttributes,
        unauth_attrs: CryptAttributes,
    }

    #[link(name = "wintrust")]
    extern "system" {
        fn WinVerifyTrust(hwnd: *mut c_void, action: *mut Guid, data: *mut c_void) -> i32;
    }

    #[link(name = "crypt32")]
    extern "system" {
        fn CryptQueryObject(
            object_type: u32,
            object: *const c_void,
            expected_content_flags: u32,
            expected_format_flags: u32,
            flags: u32,
            msg_and_cert_encoding_type: *mut u32,
            content_type: *mut u32,
            format_type: *mut u32,
            cert_store: *mut *mut c_void,
            msg: *mut *mut c_void,
            context: *mut *mut c_void,
        ) -> i32;
        fn CryptMsgGetParam(
            msg: *mut c_void,
            param_type: u32,
            index: u32,
            data: *mut c_void,
            data_len: *mut u32,
        ) -> i32;
        fn CryptMsgClose(msg: *mut c_void) -> i32;
        fn CertFindCertificateInStore(
            cert_store: *mut c_void,
            cert_encoding_type: u32,
            find_flags: u32,
            find_type: u32,
            find_para: *const c_void,
            prev_cert: *const CertContext,
        ) -> *const CertContext;
        fn CertGetNameStringW(
            cert_context: *const CertContext,
            name_type: u32,
            flags: u32,
            type_para: *mut c_void,
            name_string: *mut u16,
            name_string_len: u32,
        ) -> u32;
        fn CertFreeCertificateContext(cert_context: *const CertContext) -> i32;
        fn CertCloseStore(cert_store: *mut c_void, flags: u32) -> i32;
    }

    #[repr(C)]
    struct CertContext {
        dw_cert_encoding_type: u32,
        pb_cert_encoded: *mut u8,
        cb_cert_encoded: u32,
        p_cert_info: *mut c_void,
        h_cert_store: *mut c_void,
    }

    fn to_wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn wide_to_string(wide: &[u16]) -> String {
        let end = wide.iter().position(|&c| c == 0).unwrap_or(wide.len());
        String::from_utf16_lossy(&wide[..end])
    }

    fn is_trusted_authenticode_file(file_path: &str) -> bool {
        let wide = to_wide(file_path);
        let mut file_info = WinTrustFileInfo {
            cb_struct: std::mem::size_of::<WinTrustFileInfo>() as u32,
            pcwsz_file_path: wide.as_ptr(),
            h_file: ptr::null_mut(),
            pg_known_subject: ptr::null_mut(),
        };
        let mut data = WinTrustData {
            cb_struct: std::mem::size_of::<WinTrustData>() as u32,
            policy_callback_data: ptr::null_mut(),
            sip_client_data: ptr::null_mut(),
            dw_ui_choice: WTD_UI_NONE,
            fdw_revocation_checks: WTD_REVOKE_NONE,
            dw_union_choice: WTD_CHOICE_FILE,
            p_file: &mut file_info as *mut WinTrustFileInfo as *mut c_void,
            dw_state_action: WTD_STATEACTION_VERIFY,
            h_wvt_state_data: ptr::null_mut(),
            pwsz_url_reference: ptr::null_mut(),
            dw_prov_flags: WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL,
            dw_ui_context: 0,
            p_signature_settings: ptr::null_mut(),
        };
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let status = unsafe {
            WinVerifyTrust(
                ptr::null_mut(),
                &mut action,
                &mut data as *mut WinTrustData as *mut c_void,
            )
        };
        // Always close state data to release WinTrust handles/memory.
        data.dw_state_action = WTD_STATEACTION_CLOSE;
        unsafe {
            WinVerifyTrust(
                ptr::null_mut(),
                &mut action,
                &mut data as *mut WinTrustData as *mut c_void,
            );
        }
        status == 0
    }

    fn signer_simple_name(file_path: &str) -> Option<String> {
        let wide = to_wide(file_path);
        let mut encoding = 0u32;
        let mut content = 0u32;
        let mut format = 0u32;
        let mut cert_store: *mut c_void = ptr::null_mut();
        let mut msg: *mut c_void = ptr::null_mut();
        let mut context: *mut c_void = ptr::null_mut();
        let queried = unsafe {
            CryptQueryObject(
                CERT_QUERY_OBJECT_FILE,
                wide.as_ptr() as *const c_void,
                CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                CERT_QUERY_FORMAT_FLAG_BINARY,
                0,
                &mut encoding,
                &mut content,
                &mut format,
                &mut cert_store,
                &mut msg,
                &mut context,
            )
        };
        if queried == 0 || cert_store.is_null() || msg.is_null() {
            if !msg.is_null() {
                unsafe { CryptMsgClose(msg) };
            }
            if !cert_store.is_null() {
                unsafe { CertCloseStore(cert_store, 0) };
            }
            return None;
        }

        let result = (|| {
            let mut signer_len = 0u32;
            if unsafe {
                CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, ptr::null_mut(), &mut signer_len)
            } == 0
                || signer_len == 0
                || signer_len as usize > 1024 * 1024
            {
                return None;
            }
            let mut buffer = vec![0u8; signer_len as usize];
            if unsafe {
                CryptMsgGetParam(
                    msg,
                    CMSG_SIGNER_INFO_PARAM,
                    0,
                    buffer.as_mut_ptr() as *mut c_void,
                    &mut signer_len,
                )
            } == 0
            {
                return None;
            }
            if signer_len as usize > buffer.len() {
                return None;
            }
            let signer = unsafe { &*(buffer.as_ptr() as *const CmsgSignerInfo) };
            let cert_info = CertInfo {
                dw_version: 0,
                serial_number: signer.serial_number,
                signature_algorithm: CryptAlgorithmIdentifier {
                    psz_obj_id: ptr::null_mut(),
                    parameters: CryptDataBlob { cb_data: 0, pb_data: ptr::null_mut() },
                },
                issuer: signer.issuer,
                not_before: 0,
                not_after: 0,
                subject: CryptDataBlob { cb_data: 0, pb_data: ptr::null_mut() },
                subject_public_key_info: CertPublicKeyInfo {
                    algorithm: CryptAlgorithmIdentifier {
                        psz_obj_id: ptr::null_mut(),
                        parameters: CryptDataBlob { cb_data: 0, pb_data: ptr::null_mut() },
                    },
                    public_key: CryptBitBlob { cb_data: 0, pb_data: ptr::null_mut(), c_unused_bits: 0 },
                },
                issuer_unique_id: CryptBitBlob { cb_data: 0, pb_data: ptr::null_mut(), c_unused_bits: 0 },
                subject_unique_id: CryptBitBlob { cb_data: 0, pb_data: ptr::null_mut(), c_unused_bits: 0 },
                c_extension: 0,
                rg_extension: ptr::null_mut(),
            };
            let cert = unsafe {
                CertFindCertificateInStore(
                    cert_store,
                    X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                    0,
                    CERT_FIND_SUBJECT_CERT,
                    &cert_info as *const CertInfo as *const c_void,
                    ptr::null(),
                )
            };
            if cert.is_null() {
                return None;
            }
            let required =
                unsafe { CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, ptr::null_mut(), ptr::null_mut(), 0) };
            let name = if required > 0 {
                let mut name_buf = vec![0u16; required as usize];
                let written = unsafe {
                    CertGetNameStringW(
                        cert,
                        CERT_NAME_SIMPLE_DISPLAY_TYPE,
                        0,
                        ptr::null_mut(),
                        name_buf.as_mut_ptr(),
                        required,
                    )
                };
                if written > 0 {
                    name_buf.truncate(written as usize);
                    let text = wide_to_string(&name_buf);
                    let trimmed = text.trim();
                    (!trimmed.is_empty()).then(|| trimmed.to_string())
                } else {
                    None
                }
            } else {
                None
            };
            unsafe { CertFreeCertificateContext(cert) };
            name
        })();

        unsafe { CryptMsgClose(msg) };
        unsafe { CertCloseStore(cert_store, 0) };
        result
    }

    pub fn verify(file_path: &str) -> Option<String> {
        if file_path.is_empty() || !is_trusted_authenticode_file(file_path) {
            return None;
        }
        signer_simple_name(file_path)
    }
}
