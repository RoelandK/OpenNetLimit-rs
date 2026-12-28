//! Locks the service data folder so only SYSTEM and administrators can add or change files in
//! it, and sets aside state files another account left there. Mirrors `Storage/DataFolderAccess.cs`.
//!
//! A folder made under ProgramData otherwise inherits the right for every user to create files,
//! and the service trusts what it finds there: rules, profiles, the stay-paused marker, a saved
//! API key. Everyone can still read the folder, apart from the plugin folder: a webhook's address
//! works like a password, so only SYSTEM and administrators can read the manifests.

use std::ffi::{c_void, OsStr};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const SET_ASIDE_SUFFIX: &str = ".untrusted";
const PLUGINS_NAME: &str = "plugins";

const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

const FILE_READ_DATA: u32 = 0x0000_0001;
const FILE_WRITE_DATA: u32 = 0x0000_0002;
const FILE_APPEND_DATA: u32 = 0x0000_0004;
const FILE_WRITE_EA: u32 = 0x0000_0010;
const FILE_DELETE_CHILD: u32 = 0x0000_0040;
const FILE_WRITE_ATTRIBUTES: u32 = 0x0000_0100;
const DELETE: u32 = 0x0001_0000;
const READ_CONTROL: u32 = 0x0002_0000;
const WRITE_DAC: u32 = 0x0004_0000;
const WRITE_OWNER: u32 = 0x0008_0000;
const GENERIC_ALL: u32 = 0x1000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const GENERIC_READ: u32 = 0x8000_0000;

/// WriteData, AppendData, WriteExtendedAttributes, WriteAttributes, Delete,
/// DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership and the generic write/all
/// rights that include any of those.
const ANY_WRITE: u32 = FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_WRITE_EA
    | FILE_WRITE_ATTRIBUTES
    | DELETE
    | FILE_DELETE_CHILD
    | WRITE_DAC
    | WRITE_OWNER
    | GENERIC_WRITE
    | GENERIC_ALL;

/// ReadData, and GENERIC_ALL and GENERIC_READ, which an entry for what's made in a folder later
/// can hold as they are.
const ANY_READ: u32 = FILE_READ_DATA | GENERIC_ALL | GENERIC_READ;

const LOCAL_SYSTEM_SID: &str = "S-1-5-18";
const ADMINISTRATORS_SID: &str = "S-1-5-32-544";
const USERS_SID: &str = "S-1-5-32-545";
const CREATOR_OWNER_SID: &str = "S-1-3-0";
const TRUSTED_INSTALLER_SID: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
/// Nobody. An entry for it on the locked folder says what's inside hasn't all been dealt with yet.
const UNFINISHED_SID: &str = "S-1-0-0";

/// How locking the data folder went.
#[derive(Clone)]
pub struct DataFolderState {
    /// What had to be set aside or couldn't be done, for the log.
    pub warnings: Vec<String>,
    /// Whether a file in the folder is one the service or an administrator wrote. Always true
    /// once the folder is locked and the service's own. Until then each file is judged by
    /// itself, since another account can hold one open, which keeps it from being set aside, or
    /// unlock a folder it still owns.
    pub(crate) may_load: Arc<dyn Fn(&Path) -> bool + Send + Sync>,
}

impl DataFolderState {
    pub fn may_load(&self, path: &Path) -> bool {
        (self.may_load)(path)
    }

    pub fn trusting() -> Self {
        Self {
            warnings: Vec::new(),
            may_load: Arc::new(|_| true),
        }
    }
}

impl std::fmt::Debug for DataFolderState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DataFolderState")
            .field("warnings", &self.warnings)
            .finish()
    }
}

/// One entry of an allow or deny ACE, as parsed from a DACL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AceEntry {
    pub allow: bool,
    pub mask: u32,
    pub sid: String,
    /// ACE inheritance flags: 0x01 object inherit, 0x02 container inherit.
    pub flags: u8,
}

/// Whether an ACE's SID is one the service trusts: SYSTEM, Administrators, TrustedInstaller, or
/// the account the service runs as.
pub fn is_trusted_sid(sid: &str, account: &str) -> bool {
    sid.eq_ignore_ascii_case(LOCAL_SYSTEM_SID)
        || sid.eq_ignore_ascii_case(ADMINISTRATORS_SID)
        || sid.eq_ignore_ascii_case(TRUSTED_INSTALLER_SID)
        || sid.eq_ignore_ascii_case(account)
}

/// Whether an account besides the service's own, SYSTEM and administrators can change something
/// protected by these ACEs.
pub fn aces_allow_others_to_change(aces: &[AceEntry], account: &str) -> bool {
    aces.iter()
        .any(|ace| ace.allow && (ace.mask & ANY_WRITE) != 0 && !is_trusted_sid(&ace.sid, account))
}

/// Whether an account besides the service's own, SYSTEM and administrators can read something
/// protected by these ACEs. CREATOR OWNER stands for whoever makes a file there later.
pub fn aces_allow_others_to_read(aces: &[AceEntry], account: &str) -> bool {
    aces.iter().any(|ace| {
        ace.allow
            && (ace.mask & ANY_READ) != 0
            && !ace.sid.eq_ignore_ascii_case(CREATOR_OWNER_SID)
            && !is_trusted_sid(&ace.sid, account)
    })
}

/// Whether a rule's mask and identity would let another account write. Used by the folder lock
/// decision and kept separate so it's testable without touching a real ACL.
pub fn others_can_change_aces(aces: &[AceEntry], account: &str) -> bool {
    aces_allow_others_to_change(aces, account)
}

/// Locks `folder` when the service runs with administrator rights. Mirrors `DataFolderAccess.Secure`.
pub fn secure(folder: &Path) -> DataFolderState {
    let account = current_account_sid();
    // SYSTEM and elevated administrators may lock the folder; a service started from an
    // ordinary prompt can't change it, and doesn't filter traffic either.
    let privileged = account.as_deref() == Some(LOCAL_SYSTEM_SID)
        || crate::sys_admin::is_running_as_admin();
    if !privileged {
        return DataFolderState::trusting();
    }
    match account {
        Some(account) => match DataFolderAccess::new(folder, account, ADMINISTRATORS_SID, None).run() {
            Ok(state) => state,
            Err(message) => DataFolderState {
                warnings: vec![format!("Couldn't lock {}: {message}", folder.display())],
                may_load: Arc::new(|path| is_trusted_file(path)),
            },
        },
        None => DataFolderState {
            warnings: vec![format!(
                "Couldn't lock {}: the service's account couldn't be read",
                folder.display()
            )],
            may_load: Arc::new(|path| is_trusted_file(path)),
        },
    }
}

/// Whether `path` was written by the service or an administrator.
pub fn is_trusted_file(path: &Path) -> bool {
    let Some(account) = current_account_sid() else {
        return false;
    };
    is_trusted_path(path, &account) && !others_can_change(path, &account)
}

/// Whether an account besides the service's own, SYSTEM and administrators can read `folder` or
/// a plugin manifest in it.
pub fn others_can_read_in(folder: &Path, account: Option<&str>) -> bool {
    let account = account.map(str::to_string).or_else(current_account_sid);
    let account = account.as_deref().unwrap_or("");
    if others_can_read(folder, account) {
        return true;
    }
    let Ok(entries) = std::fs::read_dir(folder) else {
        return false;
    };
    entries.flatten().any(|entry| {
        let path = entry.path();
        let is_json = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("json"));
        is_json && others_can_read(&path, account)
    })
}

/// The SID string of the account the service runs as, or None when the token can't be read.
pub fn current_account_sid() -> Option<String> {
    win32_current_account_sid()
}

type Handle = isize;
const INVALID_HANDLE_VALUE: Handle = -1;

#[repr(C)]
struct SecurityAttributes {
    length: u32,
    security_descriptor: *mut c_void,
    inherit_handle: i32,
}

#[repr(C)]
struct AclSizeInformation {
    ace_count: u32,
    acl_bytes_in_use: u32,
    acl_bytes_free: u32,
}

#[repr(C)]
struct AceHeader {
    ace_type: u8,
    ace_flags: u8,
    ace_size: u16,
}

#[allow(non_snake_case)]
#[link(name = "kernel32")]
extern "system" {
    fn CreateFileW(
        lpFileName: *const u16,
        dwDesiredAccess: u32,
        dwShareMode: u32,
        lpSecurityAttributes: *const SecurityAttributes,
        dwCreationDisposition: u32,
        dwFlagsAndAttributes: u32,
        hTemplateFile: Handle,
    ) -> Handle;
    fn CloseHandle(hObject: Handle) -> i32;
    fn GetLastError() -> u32;
    fn LocalFree(hMem: *mut c_void) -> *mut c_void;
    fn GetCurrentProcess() -> Handle;
    fn GetFinalPathNameByHandleW(
        hFile: Handle,
        lpszFilePath: *mut u16,
        cchFilePath: u32,
        dwFlags: u32,
    ) -> u32;
}

#[allow(non_snake_case)]
#[link(name = "advapi32")]
extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        StringSecurityDescriptor: *const u16,
        StringSDRevision: u32,
        SecurityDescriptor: *mut *mut c_void,
        SecurityDescriptorSize: *mut u32,
    ) -> i32;
    fn ConvertStringSidToSidW(StringSid: *const u16, Sid: *mut *mut c_void) -> i32;
    fn ConvertSidToStringSidW(Sid: *mut c_void, StringSid: *mut *mut u16) -> i32;
    fn GetLengthSid(Sid: *mut c_void) -> u32;
    fn GetSecurityInfo(
        handle: Handle,
        object_type: u32,
        security_info: u32,
        owner: *mut *mut c_void,
        group: *mut *mut c_void,
        dacl: *mut *mut c_void,
        sacl: *mut *mut c_void,
        descriptor: *mut *mut c_void,
    ) -> u32;
    fn GetAclInformation(
        pAcl: *mut c_void,
        pAclInformation: *mut c_void,
        nAclInformationLength: u32,
        dwAclInformationClass: u32,
    ) -> i32;
    fn GetAce(pAcl: *mut c_void, dwAceIndex: u32, pAce: *mut *mut c_void) -> i32;
    fn SetNamedSecurityInfoW(
        pObjectName: *const u16,
        ObjectType: u32,
        SecurityInfo: u32,
        psidOwner: *mut c_void,
        psidGroup: *mut c_void,
        pDacl: *mut c_void,
        pSacl: *mut c_void,
    ) -> u32;
    fn SetKernelObjectSecurity(
        Handle: Handle,
        SecurityInformation: u32,
        SecurityDescriptor: *const c_void,
    ) -> i32;
    fn GetSecurityDescriptorDacl(
        pSecurityDescriptor: *mut c_void,
        lpbDaclPresent: *mut i32,
        pDacl: *mut *mut c_void,
        lpbDaclDefaulted: *mut i32,
    ) -> i32;
    fn OpenProcessToken(ProcessHandle: Handle, DesiredAccess: u32, TokenHandle: *mut Handle) -> i32;
    fn GetTokenInformation(
        TokenHandle: Handle,
        TokenInformationClass: u32,
        TokenInformation: *mut c_void,
        TokenInformationLength: u32,
        ReturnLength: *mut u32,
    ) -> i32;
}

const SE_FILE_OBJECT: u32 = 1;
const OWNER_SECURITY_INFORMATION: u32 = 0x1;
const DACL_SECURITY_INFORMATION: u32 = 0x4;
const TOKEN_QUERY: u32 = 0x8;
const TOKEN_USER: u32 = 1;

fn to_wide(value: &str) -> Vec<u16> {
    OsStr::new(value).encode_wide().chain(std::iter::once(0)).collect()
}

fn sid_to_string(sid: *mut c_void) -> Option<String> {
    if sid.is_null() {
        return None;
    }
    let mut ptr: *mut u16 = std::ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut ptr) } == 0 || ptr.is_null() {
        return None;
    }
    let mut len = 0usize;
    unsafe {
        while *ptr.add(len) != 0 {
            len += 1;
        }
        let value = String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len));
        LocalFree(ptr as *mut c_void);
        Some(value)
    }
}

fn string_to_sid(sid: &str) -> Option<*mut c_void> {
    let wide = to_wide(sid);
    let mut ptr: *mut c_void = std::ptr::null_mut();
    if unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut ptr) } == 0 || ptr.is_null() {
        None
    } else {
        Some(ptr)
    }
}

fn win32_current_account_sid() -> Option<String> {
    let mut token: Handle = 0;
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 || token == 0 {
        return None;
    }
    let result = (|| {
        let mut required = 0u32;
        unsafe {
            GetTokenInformation(token, TOKEN_USER, std::ptr::null_mut(), 0, &mut required);
        }
        if required == 0 {
            return None;
        }
        let mut buffer = vec![0u64; (required as usize + 7) / 8];
        if unsafe {
            GetTokenInformation(
                token,
                TOKEN_USER,
                buffer.as_mut_ptr() as *mut c_void,
                required,
                &mut required,
            )
        } == 0
        {
            return None;
        }
        // TOKEN_USER starts with SID_AND_ATTRIBUTES { PSID Sid; DWORD Attributes; }.
        let sid = unsafe { *(buffer.as_ptr() as *const *mut c_void) };
        sid_to_string(sid)
    })();
    unsafe {
        CloseHandle(token);
    }
    result
}

fn open_itself(path: &Path, access: u32) -> Result<Handle, u32> {
    let wide = to_wide(&path.as_os_str().to_string_lossy());
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            access,
            0x7, // FILE_SHARE_READ | WRITE | DELETE
            std::ptr::null(),
            3,          // OPEN_EXISTING
            0x0200_0000 | 0x0020_0000, // BACKUP_SEMANTICS | OPEN_REPARSE_POINT
            0,
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle == 0 {
        Err(unsafe { GetLastError() })
    } else {
        Ok(handle)
    }
}

fn read_owner(path: &Path) -> Option<String> {
    let handle = open_itself(path, READ_CONTROL).ok()?;
    let mut owner: *mut c_void = std::ptr::null_mut();
    let mut descriptor: *mut c_void = std::ptr::null_mut();
    let result = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    let sid = if result == 0 { sid_to_string(owner) } else { None };
    if !descriptor.is_null() {
        unsafe {
            LocalFree(descriptor);
        }
    }
    unsafe {
        CloseHandle(handle);
    }
    sid
}

/// Reads the allow ACEs of a path's DACL. Returns None when the security can't be read.
fn read_aces(path: &Path) -> Option<Vec<AceEntry>> {
    let handle = open_itself(path, READ_CONTROL).ok()?;
    let mut dacl: *mut c_void = std::ptr::null_mut();
    let mut descriptor: *mut c_void = std::ptr::null_mut();
    let result = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    let mut aces = Vec::new();
    if result == 0 && !dacl.is_null() {
        let mut info = AclSizeInformation {
            ace_count: 0,
            acl_bytes_in_use: 0,
            acl_bytes_free: 0,
        };
        if unsafe {
            GetAclInformation(
                dacl,
                &mut info as *mut AclSizeInformation as *mut c_void,
                std::mem::size_of::<AclSizeInformation>() as u32,
                2,
            )
        } != 0
        {
            for index in 0..info.ace_count {
                let mut ace_ptr: *mut c_void = std::ptr::null_mut();
                if unsafe { GetAce(dacl, index, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
                    continue;
                }
                let header = unsafe { &*(ace_ptr as *const AceHeader) };
                let (allow, mask, sid_ptr) = match header.ace_type {
                    // ACCESS_ALLOWED_ACE_TYPE and callback allow ACE share the layout.
                    0 | 0x11 => (true, unsafe { *(ace_ptr.cast::<u8>().add(4).cast::<u32>()) }, unsafe {
                        ace_ptr.cast::<u8>().add(8).cast::<c_void>()
                    }),
                    // ACCESS_DENIED_ACE_TYPE and callback deny.
                    1 | 0x12 => (false, unsafe { *(ace_ptr.cast::<u8>().add(4).cast::<u32>()) }, unsafe {
                        ace_ptr.cast::<u8>().add(8).cast::<c_void>()
                    }),
                    _ => continue,
                };
                let _ = unsafe { GetLengthSid(sid_ptr) };
                if let Some(sid) = sid_to_string(sid_ptr) {
                    aces.push(AceEntry { allow, mask, sid, flags: header.ace_flags });
                }
            }
        }
    }
    if !descriptor.is_null() {
        unsafe {
            LocalFree(descriptor);
        }
    }
    unsafe {
        CloseHandle(handle);
    }
    Some(aces)
}

fn others_can_change(path: &Path, account: &str) -> bool {
    match read_aces(path) {
        Some(aces) => aces_allow_others_to_change(&aces, account),
        None => true,
    }
}

fn others_can_read(path: &Path, account: &str) -> bool {
    match read_aces(path) {
        Some(aces) => aces_allow_others_to_read(&aces, account),
        None => false,
    }
}

fn is_trusted_path(path: &Path, account: &str) -> bool {
    read_owner(path)
        .map(|owner| is_trusted_sid(&owner, account))
        .unwrap_or(false)
}

fn exists(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

fn attributes(path: &Path) -> Option<u32> {
    std::fs::symlink_metadata(path).ok().map(|m| m.file_attributes())
}

fn is_plain_folder(path: &Path) -> bool {
    attributes(path)
        .map(|a| (a & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == FILE_ATTRIBUTE_DIRECTORY)
        .unwrap_or(false)
}

/// Builds a protected DACL string: full control for SYSTEM, administrators and the service's
/// account; read/execute for Users unless the folder is the plugin folder; and optionally the
/// "unfinished" marker for NullSid.
pub fn locked_sddl(account: &str, for_plugins_folder: bool, unfinished: bool) -> String {
    let mut sddl = String::from("D:P");
    let mut accounts: Vec<String> = vec![LOCAL_SYSTEM_SID.into(), ADMINISTRATORS_SID.into()];
    if !account.is_empty() && !accounts.iter().any(|a| a.eq_ignore_ascii_case(account)) {
        accounts.push(account.to_string());
    }
    // OICI: hand the same rights down to folders and files made or moved inside, so locking the
    // folder doesn't strip the inherited rights of the files already there (and new ones inherit
    // them). Without them every existing file's inherited DACL becomes empty and unreadable.
    for sid in accounts {
        sddl.push_str(&format!("(A;OICI;FA;;;{sid})"));
    }
    if !for_plugins_folder {
        sddl.push_str(&format!("(A;OICI;FRFX;;;{USERS_SID})"));
    }
    if unfinished {
        sddl.push_str(&format!("(A;;0x80;;;{UNFINISHED_SID})"));
    }
    sddl
}

/// Converts an SDDL string into a security descriptor pointer. Free with LocalFree.
fn security_descriptor_from_sddl(sddl: &str) -> Result<*mut c_void, u32> {
    let wide = to_wide(sddl);
    let mut descriptor: *mut c_void = std::ptr::null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide.as_ptr(),
            1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    } == 0
        || descriptor.is_null()
    {
        return Err(unsafe { GetLastError() });
    }
    Ok(descriptor)
}

fn set_kernel_object_security(path: &Path, info: u32, descriptor: *mut c_void) -> Result<(), u32> {
    let access = READ_CONTROL
        | WRITE_DAC
        | if (info & OWNER_SECURITY_INFORMATION) != 0 { WRITE_OWNER } else { 0 };
    let handle = open_itself(path, access)?;
    let ok = unsafe { SetKernelObjectSecurity(handle, info, descriptor) };
    let error = if ok == 0 { unsafe { GetLastError() } } else { 0 };
    unsafe {
        CloseHandle(handle);
    }
    if ok == 0 {
        Err(error)
    } else {
        Ok(())
    }
}

fn final_path(handle: Handle) -> Option<String> {
    let mut buffer = vec![0u16; 1024];
    let len = unsafe { GetFinalPathNameByHandleW(handle, buffer.as_mut_ptr(), buffer.len() as u32, 0) };
    if len == 0 || len as usize >= buffer.len() {
        return None;
    }
    Some(String::from_utf16_lossy(&buffer[..len as usize]))
}

struct FolderPin {
    handle: Handle,
    name: String,
}

impl Drop for FolderPin {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.handle);
        }
    }
}

pub struct DataFolderAccess {
    folder: PathBuf,
    account: String,
    new_owner: String,
    owner_of: Option<Arc<dyn Fn(&Path) -> Option<String> + Send + Sync>>,
    warnings: Vec<String>,
    unfinished: bool,
}

impl DataFolderAccess {
    pub fn new(
        folder: impl Into<PathBuf>,
        account: impl Into<String>,
        new_owner: impl Into<String>,
        owner_of: Option<Arc<dyn Fn(&Path) -> Option<String> + Send + Sync>>,
    ) -> Self {
        Self {
            folder: folder.into(),
            account: account.into(),
            new_owner: new_owner.into(),
            owner_of,
            warnings: Vec::new(),
            unfinished: false,
        }
    }

    fn owner_of(&self, path: &Path) -> Option<String> {
        match &self.owner_of {
            Some(owner_of) => owner_of(path),
            None => read_owner(path),
        }
    }

    fn is_trusted_path(&self, path: &Path) -> bool {
        self.owner_of(path)
            .is_some_and(|owner| is_trusted_sid(&owner, &self.account))
    }

    fn is_in_plugins(&self, path: &Path) -> bool {
        let plugins = self.folder.join(PLUGINS_NAME);
        path.to_string_lossy().eq_ignore_ascii_case(&plugins.to_string_lossy())
            || path
                .to_string_lossy()
                .to_ascii_lowercase()
                .starts_with(&format!("{}\\", plugins.to_string_lossy().to_ascii_lowercase()))
            || path
                .to_string_lossy()
                .to_ascii_lowercase()
                .starts_with(&format!("{}/", plugins.to_string_lossy().to_ascii_lowercase()))
    }

    pub fn run(mut self) -> Result<DataFolderState, String> {
        for _attempt in 0..5 {
            if !exists(&self.folder) {
                if let Some(parent) = self.folder.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                    }
                }
                let sddl = locked_sddl(&self.account, false, false);
                let descriptor = security_descriptor_from_sddl(&sddl).map_err(|e| format!("error {e}"))?;
                let wide = to_wide(&self.folder.as_os_str().to_string_lossy());
                let mut dacl: *mut c_void = std::ptr::null_mut();
                let mut present = 0i32;
                let mut defaulted = 0i32;
                unsafe {
                    GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted);
                }
                let result = unsafe {
                    SetNamedSecurityInfoW(
                        wide.as_ptr(),
                        SE_FILE_OBJECT,
                        DACL_SECURITY_INFORMATION,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        dacl,
                        std::ptr::null_mut(),
                    )
                };
                unsafe {
                    LocalFree(descriptor);
                }
                if result != 0 {
                    // Let the loop try to lock the existing folder instead.
                }
            }

            let folder = self.folder.clone();
            if !self.is_trusted_path(&folder)
                && (self.try_set_aside(&folder) || !is_plain_folder(&folder))
            {
                continue;
            }
            if self.is_locked(&folder) {
                self.lock_plugins();
                return Ok(self.finish(true));
            }
            if self.lock_tree(&folder, true) {
                if self.unfinished || !self.is_trusted_path(&folder) {
                    return Ok(self.finish(false));
                }
                self.lock_plugins();
                return Ok(self.finish(true));
            }
            self.try_set_aside(&folder);
        }
        self.warnings.push(format!(
            "Couldn't lock {}, so any user of this PC can still add files to it.",
            self.folder.display()
        ));
        Ok(self.finish(false))
    }

    fn finish(self, may_load_all: bool) -> DataFolderState {
        let folder = self.folder.clone();
        let account = self.account.clone();
        let warnings = self.warnings.clone();
        let may_load: Arc<dyn Fn(&Path) -> bool + Send + Sync> = if may_load_all {
            Arc::new(|_| true)
        } else {
            Arc::new(move |file| {
                let trusted = is_trusted_path(file, &account);
                trusted && !others_can_change(file, &account)
            })
        };
        let _ = folder;
        DataFolderState { warnings, may_load }
    }

    fn lock_plugins(&mut self) {
        let plugins = self.folder.join(PLUGINS_NAME);
        let warning = format!(
            "Couldn't lock {}, so other accounts on this PC may be able to read the webhook addresses in it.",
            plugins.display()
        );
        if !exists(&plugins) {
            let sddl = locked_sddl(&self.account, true, false);
            if let Ok(descriptor) = security_descriptor_from_sddl(&sddl) {
                let wide = to_wide(&plugins.as_os_str().to_string_lossy());
                let mut dacl: *mut c_void = std::ptr::null_mut();
                let mut present = 0i32;
                let mut defaulted = 0i32;
                unsafe {
                    GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted);
                    SetNamedSecurityInfoW(
                        wide.as_ptr(),
                        SE_FILE_OBJECT,
                        DACL_SECURITY_INFORMATION,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        dacl,
                        std::ptr::null_mut(),
                    );
                    LocalFree(descriptor);
                }
            }
            // Make sure it exists even if the ACL call failed; the next start retries the lock.
            let _ = std::fs::create_dir_all(&plugins);
            if !exists(&plugins) {
                self.warnings.push(warning);
            }
        } else if is_plain_folder(&plugins) {
            if !self.lock_tree(&plugins, false) {
                self.warnings.push(warning);
            }
        }
    }

    fn is_locked(&self, folder: &Path) -> bool {
        if !self.is_trusted_path(folder) {
            return false;
        }
        match read_aces(folder) {
            Some(aces) => {
                let inherits = aces.iter().any(|ace| {
                    ace.allow
                        && ace.sid.eq_ignore_ascii_case(LOCAL_SYSTEM_SID)
                        && (ace.mask & 0x1F01FF) == 0x1F01FF
                        && (ace.flags & 0x03) == 0x03
                });
                !aces_allow_others_to_change(&aces, &self.account)
                    && !aces.iter().any(|ace| ace.sid.eq_ignore_ascii_case(UNFINISHED_SID))
                    && inherits
            }
            None => false,
        }
    }

    fn lock_tree(&mut self, folder: &Path, is_top: bool) -> bool {
        if !self.lock_folder_only(folder) {
            return false;
        }
        let pin = match self.pin(folder) {
            Some(pin) => pin,
            None => return false,
        };
        let mut entries: Vec<PathBuf> = match std::fs::read_dir(folder) {
            Ok(iter) => iter
                .flatten()
                .map(|entry| entry.path())
                .filter(|entry| {
                    entry
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_none_or(|n| !n.eq_ignore_ascii_case(&pin.name))
                })
                .collect(),
            Err(_) => Vec::new(),
        };
        entries.sort();
        for entry in entries {
            if let Err(error) = self.lock_entry(&entry, is_top) {
                self.unfinished = true;
                self.warnings.push(format!(
                    "Couldn't lock {}, so it isn't used: {error}",
                    entry.display()
                ));
            }
        }
        if !self.unfinished {
            let sddl = locked_sddl(&self.account, self.is_in_plugins(folder), false);
            if let Ok(descriptor) = security_descriptor_from_sddl(&sddl) {
                let wide = to_wide(&folder.as_os_str().to_string_lossy());
                let mut dacl: *mut c_void = std::ptr::null_mut();
                let mut present = 0i32;
                let mut defaulted = 0i32;
                unsafe {
                    GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted);
                    SetNamedSecurityInfoW(
                        wide.as_ptr(),
                        SE_FILE_OBJECT,
                        DACL_SECURITY_INFORMATION,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        dacl,
                        std::ptr::null_mut(),
                    );
                    // Also set the protected flag on the folder itself.
                    let _ = set_kernel_object_security(folder, DACL_SECURITY_INFORMATION, descriptor);
                    LocalFree(descriptor);
                }
            }
        }
        drop(pin);
        true
    }

    fn lock_folder_only(&mut self, folder: &Path) -> bool {
        let sddl = locked_sddl(&self.account, self.is_in_plugins(folder), true);
        let Ok(descriptor) = security_descriptor_from_sddl(&sddl) else {
            return false;
        };
        let is_top = folder == self.folder;
        let mut info = DACL_SECURITY_INFORMATION;
        let mut owner_sid: Option<*mut c_void> = None;
        if !self.is_trusted_path(folder) && !is_top {
            if let Some(sid) = string_to_sid(&self.new_owner) {
                owner_sid = Some(sid);
                info |= OWNER_SECURITY_INFORMATION;
            }
        }
        let result = if let Some(sid) = owner_sid {
            // SetKernelObjectSecurity takes the owner from the descriptor; put it there by
            // calling SetNamedSecurityInfoW for the owner first, then the descriptor for the DACL.
            let wide = to_wide(&folder.as_os_str().to_string_lossy());
            let owner_result = unsafe {
                SetNamedSecurityInfoW(
                    wide.as_ptr(),
                    SE_FILE_OBJECT,
                    OWNER_SECURITY_INFORMATION,
                    sid,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            let dacl_result = set_kernel_object_security(folder, DACL_SECURITY_INFORMATION, descriptor);
            let _ = owner_result;
            dacl_result
        } else {
            set_kernel_object_security(folder, info, descriptor)
        };
        unsafe {
            LocalFree(descriptor);
            if let Some(sid) = owner_sid {
                LocalFree(sid);
            }
        }
        result.is_ok()
    }

    /// Puts a file in the folder until it's dropped, so an empty folder opened before it was
    /// locked can't be turned into a link while it's being locked.
    fn pin(&self, folder: &Path) -> Option<FolderPin> {
        let name = format!("onl-pin-{}.tmp", uuid::Uuid::new_v4().simple());
        let path = folder.join(&name);
        let wide = to_wide(&path.as_os_str().to_string_lossy());
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                0x4000_0000 | 0x8000_0000 | DELETE, // GENERIC_WRITE | GENERIC_READ | DELETE
                0,
                std::ptr::null(),
                1, // CREATE_NEW
                0x0400_0000, // FILE_FLAG_DELETE_ON_CLOSE
                0,
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle == 0 {
            return None;
        }
        let pin = FolderPin { handle, name };
        // Make sure the folder we're in isn't a link someone swapped in.
        if let (Some(pin_final), Some(folder_final)) = (final_path(pin.handle), final_path(open_itself(folder, FILE_READ_DATA).ok()?)) {
            let pin_parent = Path::new(&pin_final).parent().map(|p| p.to_string_lossy().to_ascii_lowercase());
            if pin_parent.as_deref() != Some(folder_final.to_ascii_lowercase().as_str()) {
                return None;
            }
        }
        Some(pin)
    }

    fn lock_entry(&mut self, entry: &Path, is_top: bool) -> Result<(), String> {
        let attrs = attributes(entry).ok_or_else(|| "the entry couldn't be read".to_string())?;
        let is_folder = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
        let is_link = (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
        let is_trusted = self.is_trusted_path(entry)
            && (is_folder || is_link || !others_can_change(entry, &self.account));

        if is_link {
            if is_trusted {
                return Ok(());
            }
            // Deleting a link leaves what it points at alone.
            let removed = if is_folder {
                std::fs::remove_dir(entry)
            } else {
                std::fs::remove_file(entry)
            };
            if let Err(e) = removed {
                return Err(e.to_string());
            }
            self.warnings.push(format!(
                "Removed {}: another account made this link in the data folder.",
                entry.display()
            ));
            return Ok(());
        }

        if !is_trusted && is_top && !is_placed_by_hand(entry, is_folder) {
            let moved = self.set_aside(entry)?;
            if is_plain_folder(&moved) {
                self.lock_tree(&moved, false);
            } else {
                self.take_over(&moved);
            }
            return Ok(());
        }

        if is_folder {
            if !self.lock_tree(entry, false) {
                self.set_aside(entry)?;
            }
        } else if !is_trusted || (self.is_in_plugins(entry) && others_can_read(entry, &self.account)) {
            self.take_over(entry);
        }
        Ok(())
    }

    fn set_aside(&mut self, path: &Path) -> Result<PathBuf, String> {
        let base = PathBuf::from(format!("{}{SET_ASIDE_SUFFIX}", path.to_string_lossy()));
        let mut target = base.clone();
        let mut number = 2u32;
        while exists(&target) {
            target = PathBuf::from(format!("{}{SET_ASIDE_SUFFIX}{number}", path.to_string_lossy()));
            number += 1;
        }
        std::fs::rename(path, &target).map_err(|e| e.to_string())?;
        self.warnings.push(format!(
            "Renamed {} to {}: another account made it or could change it, and only the service writes it.",
            path.display(),
            target
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default()
        ));
        Ok(target)
    }

    fn try_set_aside(&mut self, path: &Path) -> bool {
        self.set_aside(path).is_ok()
    }

    fn take_over(&mut self, file: &Path) {
        // Give it to administrators and let only trusted accounts keep writing.
        let sddl = format!(
            "O:BA D:P(A;;FA;;;{LOCAL_SYSTEM_SID})(A;;FA;;;{ADMINISTRATORS_SID})(A;;FA;;;{})",
            self.account
        );
        let Ok(descriptor) = security_descriptor_from_sddl(&sddl) else {
            return;
        };
        let wide = to_wide(&file.as_os_str().to_string_lossy());
        let owner_sid = string_to_sid(&self.new_owner);
        let mut dacl: *mut c_void = std::ptr::null_mut();
        let mut present = 0i32;
        let mut defaulted = 0i32;
        unsafe {
            GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted);
            let info = DACL_SECURITY_INFORMATION
                | if owner_sid.is_some() { OWNER_SECURITY_INFORMATION } else { 0 };
            let result = SetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                info,
                owner_sid.unwrap_or(std::ptr::null_mut()),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null_mut(),
            );
            if result != 0 {
                let _ = set_kernel_object_security(file, DACL_SECURITY_INFORMATION, descriptor);
            }
            if let Some(sid) = owner_sid {
                LocalFree(sid);
            }
            LocalFree(descriptor);
        }
    }
}

fn is_placed_by_hand(entry: &Path, is_folder: bool) -> bool {
    if is_folder {
        entry
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case(PLUGINS_NAME))
    } else {
        entry
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("mmdb"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCOUNT: &str = "S-1-5-21-1-2-3-1001";
    const STRANGER: &str = "S-1-5-21-9-8-7-1002";

    fn ace(allow: bool, mask: u32, sid: &str) -> AceEntry {
        AceEntry {
            allow,
            mask,
            sid: sid.to_string(),
            flags: 0,
        }
    }

    #[test]
    fn only_trusted_accounts_may_write() {
        let aces = vec![
            ace(true, 0x1F01FF, LOCAL_SYSTEM_SID),
            ace(true, 0x1F01FF, ADMINISTRATORS_SID),
            ace(true, 0x1F01FF, TRUSTED_INSTALLER_SID),
            ace(true, 0x1F01FF, ACCOUNT),
            ace(true, 0x1200A9, USERS_SID), // users read and execute only
        ];
        assert!(!aces_allow_others_to_change(&aces, ACCOUNT));
        assert!(!others_can_change_aces(&aces, ACCOUNT));
        assert!(aces_allow_others_to_read(&aces, ACCOUNT));
    }

    #[test]
    fn another_accounts_write_is_refused() {
        let mut aces = vec![ace(true, 0x1200A9, USERS_SID)];
        assert!(!aces_allow_others_to_change(&aces, ACCOUNT));
        aces.push(ace(true, FILE_WRITE_DATA, STRANGER));
        assert!(aces_allow_others_to_change(&aces, ACCOUNT));
        // A deny ACE doesn't grant write.
        let denied = vec![ace(false, 0x1F01FF, STRANGER)];
        assert!(!aces_allow_others_to_change(&denied, ACCOUNT));
        // CREATOR OWNER write counts for change, but not for read.
        let creator = vec![ace(true, 0x1F01FF, CREATOR_OWNER_SID)];
        assert!(aces_allow_others_to_change(&creator, ACCOUNT));
        assert!(!aces_allow_others_to_read(&creator, ACCOUNT));
    }

    #[test]
    fn locked_sddl_grants_system_admin_and_service_account() {
        let sddl = locked_sddl(ACCOUNT, false, false);
        assert!(sddl.starts_with("D:P"), "{sddl}");
        assert!(sddl.contains("(A;OICI;FA;;;S-1-5-18)"), "{sddl}");
        assert!(sddl.contains("(A;OICI;FA;;;S-1-5-32-544)"), "{sddl}");
        assert!(sddl.contains(&format!("(A;OICI;FA;;;{ACCOUNT})")), "{sddl}");
        assert!(sddl.contains("(A;OICI;FRFX;;;S-1-5-32-545)"), "{sddl}");
        assert!(!sddl.contains(UNFINISHED_SID), "{sddl}");

        let plugins = locked_sddl(ACCOUNT, true, false);
        assert!(!plugins.contains(USERS_SID), "{plugins}");
        let unfinished = locked_sddl(ACCOUNT, false, true);
        assert!(unfinished.contains(UNFINISHED_SID), "{unfinished}");
    }

    #[test]
    fn secure_on_a_temp_folder_answers_and_keeps_it_usable() {
        let dir = std::env::temp_dir().join(format!("onl-access-test-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("rules.json");
        std::fs::write(&file, "[]").unwrap();
        let state = secure(&dir);
        // Whatever the elevation of the test runner, the state answers and a file the current
        // account just wrote is loadable.
        assert!(state.may_load(&file));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn locking_a_folder_keeps_inherited_files_readable() {
        let dir = std::env::temp_dir().join(format!("onl-access-inherit-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("rules.json");
        std::fs::write(&file, r#"{"version":1,"rules":[]}"#).unwrap();
        let account = current_account_sid().expect("current account SID");
        let state = DataFolderAccess::new(&dir, account, ADMINISTRATORS_SID, None).run().unwrap();
        // Files that were in the folder (with inherited rights) must stay readable after the lock.
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            r#"{"version":1,"rules":[]}"#
        );
        assert!(state.may_load(&file));
        // A second run recognizes the folder (and its inheritance flags) as already locked.
        let again = DataFolderAccess::new(&dir, current_account_sid().unwrap(), ADMINISTRATORS_SID, None)
            .run()
            .unwrap();
        assert!(again.warnings.is_empty(), "{:?}", again.warnings);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), r#"{"version":1,"rules":[]}"#);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sddl_can_be_converted_on_windows() {
        let sddl = locked_sddl(ACCOUNT, false, true);
        let descriptor = security_descriptor_from_sddl(&sddl).unwrap();
        unsafe {
            LocalFree(descriptor);
        }
    }
}
