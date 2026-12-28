//! Protected storage for the REST API key, mirroring `API/ProtectedKeyStore.cs`.
//!
//! The key lives in Windows Credential Manager under `OpenNetLimit/ApiKey` (local machine
//! persistence, readable by the service account), with the older DPAPI machine-scope file
//! `%ProgramData%\OpenNetLimit\apikey.protected` migrated on first load.

use super::api_key_settings::RegisteredKey;
use crate::paths::{api_keys_path, legacy_api_key_path};
use std::ffi::{c_void, OsStr};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;
use std::slice;

pub const CREDENTIAL_TARGET: &str = "OpenNetLimit/ApiKey";
pub const VIRUSTOTAL_CREDENTIAL_TARGET: &str = "OpenNetLimit/VirusTotalApiKey";
const CRED_TYPE_GENERIC: u32 = 1;
const CRED_PERSIST_LOCAL_MACHINE: u32 = 2;
const ERROR_NOT_FOUND: u32 = 1168;
const CRYPTPROTECT_LOCAL_MACHINE: u32 = 0x4;
const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;

#[repr(C)]
struct CredentialW {
    flags: u32,
    type_: u32,
    target_name: *const u16,
    comment: *const u16,
    last_written: i64,
    credential_blob_size: u32,
    credential_blob: *mut u8,
    persist: u32,
    attribute_count: u32,
    attributes: *mut c_void,
    target_alias: *const u16,
    user_name: *const u16,
}

#[repr(C)]
struct DataBlob {
    cb_data: u32,
    pb_data: *mut u8,
}

#[allow(non_snake_case)]
#[link(name = "advapi32")]
extern "system" {
    fn CredReadW(target_name: *const u16, type_: u32, flags: u32, credential: *mut *mut CredentialW) -> i32;
    fn CredWriteW(credential: *const CredentialW, flags: u32) -> i32;
    fn CredDeleteW(target_name: *const u16, type_: u32, flags: u32) -> i32;
    fn CredFree(buffer: *mut c_void);
}

#[allow(non_snake_case)]
#[link(name = "crypt32")]
extern "system" {
    fn CryptProtectData(
        data_in: *const DataBlob,
        data_descr: *const u16,
        optional_entropy: *const DataBlob,
        reserved: *mut c_void,
        prompt_struct: *mut c_void,
        flags: u32,
        data_out: *mut DataBlob,
    ) -> i32;
    fn CryptUnprotectData(
        data_in: *const DataBlob,
        data_descr: *mut *mut u16,
        optional_entropy: *const DataBlob,
        reserved: *mut c_void,
        prompt_struct: *mut c_void,
        flags: u32,
        data_out: *mut DataBlob,
    ) -> i32;
}

#[allow(non_snake_case)]
#[link(name = "kernel32")]
extern "system" {
    fn LocalFree(memory: *mut c_void) -> *mut c_void;
    fn GetLastError() -> u32;
}

fn to_wide(value: &str) -> Vec<u16> {
    OsStr::new(value).encode_wide().chain(std::iter::once(0)).collect()
}

/// Static helpers for the service's protected API key store.
pub struct ProtectedKeyStore;

impl ProtectedKeyStore {
    /// Loads the key: Credential Manager first, then the legacy DPAPI file (migrating it).
    pub fn load_key() -> Option<String> {
        let key = Self::load_from_credential_manager(CREDENTIAL_TARGET);
        if key.is_some() {
            return key;
        }
        let legacy = legacy_api_key_path();
        let key = Self::load_dpapi_file(&legacy);
        if let Some(key) = &key {
            let _ = Self::save_to_credential_manager(CREDENTIAL_TARGET, key);
            let _ = std::fs::remove_file(&legacy);
        }
        key
    }

    /// Saves the key in Credential Manager for the service account (LocalSystem).
    pub fn save_key(api_key: &str) -> Result<(), String> {
        Self::save_to_credential_manager(CREDENTIAL_TARGET, api_key)
    }

    /// Removes the saved key, and the legacy DPAPI file too.
    pub fn delete_key() -> Result<(), String> {
        Self::delete_from_credential_manager(CREDENTIAL_TARGET)?;
        let legacy = legacy_api_key_path();
        if legacy.exists() {
            std::fs::remove_file(&legacy).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    /// Loads the named API keys, migrating the old single key as `default` on first run.
    pub fn load_registered_keys() -> Vec<RegisteredKey> {
        let path = api_keys_path();
        if let Ok(encrypted) = std::fs::read(&path) {
            if let Ok(plain) = Self::dpapi_unprotect(&encrypted) {
                if let Ok(keys) = serde_json::from_slice::<Vec<RegisteredKey>>(&plain) {
                    if keys.iter().any(|key| !key.key.trim().is_empty()) {
                        return keys;
                    }
                }
            }
        }
        let Some(legacy) = Self::load_key() else {
            return Vec::new();
        };
        let entry = RegisteredKey::new("default", legacy);
        let migrated = Self::save_registered_keys(std::slice::from_ref(&entry)).is_ok();
        if migrated {
            let _ = Self::delete_key();
        }
        vec![entry]
    }

    /// Saves the named API keys in the service's DPAPI-protected data file.
    pub fn save_registered_keys(keys: &[RegisteredKey]) -> Result<(), String> {
        let json = serde_json::to_vec(keys).map_err(|e| e.to_string())?;
        let encrypted = Self::dpapi_protect(&json)?;
        let path = api_keys_path();
        if let Some(dir) = path.parent() {
            if !dir.as_os_str().is_empty() {
                std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
            }
        }
        std::fs::write(&path, encrypted).map_err(|e| e.to_string())
    }

    /// Removes the named API keys file. Missing is already removed.
    pub fn delete_registered_keys() -> Result<(), String> {
        let path = api_keys_path();
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }

    /// Loads the VirusTotal key saved with `onl virustotal-key set`, or None.
    pub fn load_virustotal_key() -> Option<String> {
        Self::load_from_credential_manager(VIRUSTOTAL_CREDENTIAL_TARGET)
    }

    /// Saves the VirusTotal key in Credential Manager for the service account.
    pub fn save_virustotal_key(api_key: &str) -> Result<(), String> {
        Self::save_to_credential_manager(VIRUSTOTAL_CREDENTIAL_TARGET, api_key)
    }

    /// Removes the saved VirusTotal key. One that isn't there is already removed.
    pub fn delete_virustotal_key() -> Result<(), String> {
        Self::delete_from_credential_manager(VIRUSTOTAL_CREDENTIAL_TARGET)
    }

    pub fn load_from_credential_manager(target: &str) -> Option<String> {
        let target_wide = to_wide(target);
        let mut credential: *mut CredentialW = ptr::null_mut();
        let ok = unsafe { CredReadW(target_wide.as_ptr(), CRED_TYPE_GENERIC, 0, &mut credential) };
        if ok == 0 || credential.is_null() {
            return None;
        }
        let result = unsafe {
            let cred = &*credential;
            if cred.credential_blob_size == 0 || cred.credential_blob.is_null() {
                None
            } else {
                let bytes = slice::from_raw_parts(cred.credential_blob, cred.credential_blob_size as usize);
                Some(String::from_utf8_lossy(bytes).into_owned())
            }
        };
        unsafe {
            CredFree(credential as *mut c_void);
        }
        result
    }

    pub fn save_to_credential_manager(target: &str, api_key: &str) -> Result<(), String> {
        let target_wide = to_wide(target);
        let user_name_wide = to_wide("OpenNetLimit");
        let mut blob = api_key.as_bytes().to_vec();
        let credential = CredentialW {
            flags: 0,
            type_: CRED_TYPE_GENERIC,
            target_name: target_wide.as_ptr(),
            comment: ptr::null(),
            last_written: 0,
            credential_blob_size: blob.len() as u32,
            credential_blob: blob.as_mut_ptr(),
            persist: CRED_PERSIST_LOCAL_MACHINE,
            attribute_count: 0,
            attributes: ptr::null_mut(),
            target_alias: ptr::null(),
            user_name: user_name_wide.as_ptr(),
        };
        let ok = unsafe { CredWriteW(&credential, 0) };
        if ok == 0 {
            let error = unsafe { GetLastError() };
            return Err(format!("CredWrite failed: {error}"));
        }
        Ok(())
    }

    pub fn delete_from_credential_manager(target: &str) -> Result<(), String> {
        let target_wide = to_wide(target);
        let ok = unsafe { CredDeleteW(target_wide.as_ptr(), CRED_TYPE_GENERIC, 0) };
        if ok != 0 {
            return Ok(());
        }
        let error = unsafe { GetLastError() };
        if error == ERROR_NOT_FOUND {
            Ok(())
        } else {
            Err(format!("CredDelete failed: {error}"))
        }
    }

    /// Encrypts with DPAPI at machine scope (`CRYPTPROTECT_LOCAL_MACHINE`).
    pub fn dpapi_protect(data: &[u8]) -> Result<Vec<u8>, String> {
        let input = DataBlob {
            cb_data: data.len() as u32,
            pb_data: data.as_ptr() as *mut u8,
        };
        let mut output = DataBlob {
            cb_data: 0,
            pb_data: ptr::null_mut(),
        };
        let ok = unsafe {
            CryptProtectData(
                &input,
                ptr::null(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if ok == 0 {
            let error = unsafe { GetLastError() };
            return Err(format!("CryptProtectData failed: {error}"));
        }
        let result = if output.cb_data == 0 || output.pb_data.is_null() {
            Vec::new()
        } else {
            unsafe { slice::from_raw_parts(output.pb_data, output.cb_data as usize).to_vec() }
        };
        if !output.pb_data.is_null() {
            unsafe {
                LocalFree(output.pb_data as *mut c_void);
            }
        }
        Ok(result)
    }

    /// Decrypts DPAPI data protected at machine scope.
    pub fn dpapi_unprotect(data: &[u8]) -> Result<Vec<u8>, String> {
        let input = DataBlob {
            cb_data: data.len() as u32,
            pb_data: data.as_ptr() as *mut u8,
        };
        let mut output = DataBlob {
            cb_data: 0,
            pb_data: ptr::null_mut(),
        };
        let ok = unsafe {
            CryptUnprotectData(
                &input,
                ptr::null_mut(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if ok == 0 {
            let error = unsafe { GetLastError() };
            return Err(format!("CryptUnprotectData failed: {error}"));
        }
        let result = if output.cb_data == 0 || output.pb_data.is_null() {
            Vec::new()
        } else {
            unsafe { slice::from_raw_parts(output.pb_data, output.cb_data as usize).to_vec() }
        };
        if !output.pb_data.is_null() {
            unsafe {
                LocalFree(output.pb_data as *mut c_void);
            }
        }
        Ok(result)
    }

    /// Writes a DPAPI-protected key file (the legacy `apikey.protected` format).
    pub fn save_dpapi_file(path: &Path, api_key: &str) -> Result<(), String> {
        if let Some(dir) = path.parent() {
            if !dir.as_os_str().is_empty() {
                std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
            }
        }
        let encrypted = Self::dpapi_protect(api_key.as_bytes())?;
        std::fs::write(path, encrypted).map_err(|e| e.to_string())
    }

    /// Reads a DPAPI-protected key file, or `None` when missing or undecryptable.
    pub fn load_dpapi_file(path: &Path) -> Option<String> {
        let encrypted = std::fs::read(path).ok()?;
        let decrypted = Self::dpapi_unprotect(&encrypted).ok()?;
        Some(String::from_utf8_lossy(&decrypted).into_owned())
    }
}
