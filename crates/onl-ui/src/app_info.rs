//! Each program's own icon and display name, read from its file once on a background thread and
//! kept by path. Ported from the OpenNetLimit 1.3.1 `AppIcons` and `AppNames` helpers.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::mpsc::{self, Receiver, Sender};

/// RGBA pixels of an app icon (straight alpha, top-left origin).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IconPixels {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

/// The description when it says more than the file name does: `None` when it's empty, too long to
/// be a name, or only the file name again. Matches `AppNames.Usable`.
pub fn usable_description(description: Option<&str>, file_name: &str) -> Option<String> {
    let name = description?.trim();
    if name.is_empty() || name.chars().count() > 64 {
        return None;
    }
    if name.eq_ignore_ascii_case(file_name) {
        return None;
    }
    let stem = Path::new(file_name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(file_name);
    if name.eq_ignore_ascii_case(stem) {
        return None;
    }
    Some(name.to_string())
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Name,
    Icon,
}

struct Request {
    path: String,
    kind: Kind,
}

enum ResultMsg {
    Name { path: String, name: Option<String> },
    Icon { path: String, icon: Option<IconPixels> },
}

/// Cache and background reader for app names and icons, keyed by lowercased file path.
pub struct AppInfoCache {
    names: HashMap<String, Option<String>>,
    icons: HashMap<String, Option<IconPixels>>,
    pending_names: HashSet<String>,
    pending_icons: HashSet<String>,
    requests: Sender<Request>,
    results: Receiver<ResultMsg>,
}

impl Default for AppInfoCache {
    fn default() -> Self {
        Self::new()
    }
}

impl AppInfoCache {
    pub fn new() -> Self {
        let (req_tx, req_rx) = mpsc::channel::<Request>();
        let (res_tx, res_rx) = mpsc::channel::<ResultMsg>();
        let _ = std::thread::Builder::new()
            .name("onl-ui-app-info".into())
            .spawn(move || {
                while let Ok(req) = req_rx.recv() {
                    match req.kind {
                        Kind::Name => {
                            let name = read_description(&req.path);
                            let _ = res_tx.send(ResultMsg::Name { path: req.path, name });
                        }
                        Kind::Icon => {
                            let icon = read_icon(&req.path, 32);
                            let _ = res_tx.send(ResultMsg::Icon { path: req.path, icon });
                        }
                    }
                }
            });
        Self {
            names: HashMap::new(),
            icons: HashMap::new(),
            pending_names: HashSet::new(),
            pending_icons: HashSet::new(),
            requests: req_tx,
            results: res_rx,
        }
    }

    fn key(path: &str) -> String {
        path.to_ascii_lowercase()
    }

    /// The cached description for `path`, asking the background reader the first time.
    pub fn description(&mut self, path: &str) -> Option<String> {
        let key = Self::key(path);
        if let Some(found) = self.names.get(&key) {
            return found.clone();
        }
        if self.pending_names.insert(key.clone()) {
            let _ = self.requests.send(Request { path: path.to_string(), kind: Kind::Name });
        }
        None
    }

    /// The cached icon for `path`, asking the background reader the first time.
    pub fn icon(&mut self, path: &str) -> Option<IconPixels> {
        let key = Self::key(path);
        if let Some(found) = self.icons.get(&key) {
            return found.clone();
        }
        if self.pending_icons.insert(key.clone()) {
            let _ = self.requests.send(Request { path: path.to_string(), kind: Kind::Icon });
        }
        None
    }

    /// Drains finished reads; returns true when anything new arrived.
    pub fn poll(&mut self) -> bool {
        let mut changed = false;
        while let Ok(msg) = self.results.try_recv() {
            match msg {
                ResultMsg::Name { path, name } => {
                    let key = Self::key(&path);
                    self.pending_names.remove(&key);
                    self.names.insert(key, name);
                    changed = true;
                }
                ResultMsg::Icon { path, icon } => {
                    let key = Self::key(&path);
                    self.pending_icons.remove(&key);
                    self.icons.insert(key, icon);
                    changed = true;
                }
            }
        }
        changed
    }
}

// ---------------------------------------------------------------------------------------------
// Win32 readers (degrade to None everywhere else)
// ---------------------------------------------------------------------------------------------

#[cfg(windows)]
fn read_description(path: &str) -> Option<String> {
    let file = imp::file_name(path);
    imp::file_description(path).and_then(|d| usable_description(Some(&d), &file))
}

#[cfg(not(windows))]
fn read_description(_path: &str) -> Option<String> {
    None
}

#[cfg(windows)]
fn read_icon(path: &str, size: u32) -> Option<IconPixels> {
    imp::extract_icon_rgba(path, size)
}

#[cfg(not(windows))]
fn read_icon(_path: &str, _size: u32) -> Option<IconPixels> {
    None
}

#[cfg(windows)]
mod imp {
    use super::IconPixels;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    type Handle = *mut core::ffi::c_void;
    type Hicon = isize;
    type Bool = i32;

    #[repr(C)]
    struct VsFixedFileInfo {
        signature: u32,
        struc_version: u32,
        file_version_ms: u32,
        file_version_ls: u32,
        product_version_ms: u32,
        product_version_ls: u32,
        file_flags_mask: u32,
        file_flags: u32,
        file_os: u32,
        file_type: u32,
        file_subtype: u32,
        file_date_ms: u32,
        file_date_ls: u32,
    }

    #[repr(C)]
    struct BitmapInfoHeader {
        size: u32,
        width: i32,
        height: i32,
        planes: u16,
        bit_count: u16,
        compression: u32,
        size_image: u32,
        x_pels_per_meter: i32,
        y_pels_per_meter: i32,
        clr_used: u32,
        clr_important: u32,
    }

    #[repr(C)]
    struct BitmapInfo {
        header: BitmapInfoHeader,
        colors: [u32; 1],
    }

    #[link(name = "version")]
    extern "system" {
        fn GetFileVersionInfoSizeW(file: *const u16, handle: *mut u32) -> u32;
        fn GetFileVersionInfoW(file: *const u16, handle: u32, length: u32, data: *mut core::ffi::c_void) -> Bool;
        fn VerQueryValueW(
            block: *const core::ffi::c_void,
            sub_block: *const u16,
            buffer: *mut *mut core::ffi::c_void,
            length: *mut u32,
        ) -> Bool;
    }

    #[link(name = "shell32")]
    extern "system" {
        fn ExtractIconExW(
            file: *const u16,
            index: i32,
            large_icon: *mut Hicon,
            small_icon: *mut Hicon,
            icons: u32,
        ) -> u32;
    }

    #[link(name = "user32")]
    extern "system" {
        fn DrawIconEx(
            hdc: Handle,
            x: i32,
            y: i32,
            hicon: Hicon,
            width: i32,
            height: i32,
            step_if_animated: u32,
            flicker_free_brush: *mut core::ffi::c_void,
            flags: u32,
        ) -> Bool;
        fn DestroyIcon(icon: Hicon) -> Bool;
    }

    #[link(name = "gdi32")]
    extern "system" {
        fn CreateCompatibleDC(hdc: Handle) -> Handle;
        fn DeleteDC(hdc: Handle) -> Bool;
        fn CreateDIBSection(
            hdc: Handle,
            bitmap_info: *const BitmapInfo,
            usage: u32,
            bits: *mut *mut core::ffi::c_void,
            section: Handle,
            offset: u32,
        ) -> Handle;
        fn SelectObject(hdc: Handle, object: Handle) -> Handle;
        fn DeleteObject(object: Handle) -> Bool;
    }

    fn wide(text: &str) -> Vec<u16> {
        OsStr::new(text).encode_wide().chain(std::iter::once(0)).collect()
    }

    pub fn file_name(path: &str) -> String {
        std::path::Path::new(path)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| path.to_string())
    }

    /// The file description Windows shows in Task Manager (`FileDescription`), if the file has
    /// version information.
    pub fn file_description(path: &str) -> Option<String> {
        let file = wide(path);
        unsafe {
            let mut dummy: u32 = 0;
            let size = GetFileVersionInfoSizeW(file.as_ptr(), &mut dummy);
            if size == 0 {
                return None;
            }
            let mut block = vec![0u8; size as usize];
            if GetFileVersionInfoW(file.as_ptr(), 0, size, block.as_mut_ptr() as *mut core::ffi::c_void) == 0 {
                return None;
            }
            // Prefer the first translation's language and code page.
            let mut lang = 0x0409u16;
            let mut codepage = 0x04b0u16;
            let translation_key = wide(r"\VarFileInfo\Translation");
            let mut ptr: *mut core::ffi::c_void = std::ptr::null_mut();
            let mut len: u32 = 0;
            if VerQueryValueW(block.as_ptr() as *const core::ffi::c_void, translation_key.as_ptr(), &mut ptr, &mut len) != 0
                && !ptr.is_null()
                && len >= 4
            {
                let words = std::slice::from_raw_parts(ptr as *const u16, 2);
                lang = words[0];
                codepage = words[1];
            }
            let query = wide(&format!(r"\StringFileInfo\{:04x}{:04x}\FileDescription", lang, codepage));
            let mut value_ptr: *mut core::ffi::c_void = std::ptr::null_mut();
            let mut value_len: u32 = 0;
            if VerQueryValueW(block.as_ptr() as *const core::ffi::c_void, query.as_ptr(), &mut value_ptr, &mut value_len) == 0
                || value_ptr.is_null()
                || value_len == 0
            {
                return None;
            }
            let units = std::slice::from_raw_parts(value_ptr as *const u16, value_len as usize);
            let end = units.iter().position(|c| *c == 0).unwrap_or(units.len());
            Some(String::from_utf16_lossy(&units[..end]))
        }
    }

    /// Extracts the first icon from the program at `path` and draws it into a 32-bit bitmap,
    /// giving straight-alpha RGBA pixels. `None` when the file has no icon or can't be read.
    pub fn extract_icon_rgba(path: &str, size: u32) -> Option<IconPixels> {
        let side = size.clamp(16, 64) as i32;
        let file = wide(path);
        let mut large: Hicon = 0;
        let mut small: Hicon = 0;
        let count = unsafe { ExtractIconExW(file.as_ptr(), 0, &mut large, &mut small, 1) };
        if count == 0 || (large == 0 && small == 0) {
            return None;
        }
        // Draw the closest match (large 32px) scaled to the requested side.
        let icon = if large != 0 { large } else { small };
        let result = unsafe { draw_icon(icon, side) };
        unsafe {
            if large != 0 {
                DestroyIcon(large);
            }
            if small != 0 && small != large {
                DestroyIcon(small);
            }
        }
        result
    }

    unsafe fn draw_icon(icon: Hicon, side: i32) -> Option<IconPixels> {
        let screen_dc = CreateCompatibleDC(std::ptr::null_mut());
        if screen_dc.is_null() {
            return None;
        }
        let info = BitmapInfo {
            header: BitmapInfoHeader {
                size: std::mem::size_of::<BitmapInfoHeader>() as u32,
                width: side,
                height: -side, // top-down rows
                planes: 1,
                bit_count: 32,
                compression: 0, // BI_RGB
                size_image: 0,
                x_pels_per_meter: 0,
                y_pels_per_meter: 0,
                clr_used: 0,
                clr_important: 0,
            },
            colors: [0],
        };
        let mut bits: *mut core::ffi::c_void = std::ptr::null_mut();
        let bitmap = CreateDIBSection(screen_dc, &info, 0, &mut bits, std::ptr::null_mut(), 0);
        if bitmap.is_null() || bits.is_null() {
            DeleteDC(screen_dc);
            return None;
        }
        let old = SelectObject(screen_dc, bitmap);
        // DI_NORMAL = 0x0003.
        let drawn = DrawIconEx(screen_dc, 0, 0, icon, side, side, 0, std::ptr::null_mut(), 0x0003) != 0;
        SelectObject(screen_dc, old);
        let pixels = if drawn {
            let count = (side * side) as usize;
            let raw = std::slice::from_raw_parts(bits as *const u8, count * 4);
            let mut rgba = Vec::with_capacity(count * 4);
            let mut any_alpha = false;
            for chunk in raw.chunks_exact(4) {
                let (b, g, r, a) = (chunk[0], chunk[1], chunk[2], chunk[3]);
                if a > 0 {
                    any_alpha = true;
                }
                rgba.push(r);
                rgba.push(g);
                rgba.push(b);
                rgba.push(a);
            }
            if !any_alpha {
                // Old 24-bit icons drawn without alpha come out fully transparent; drop them so
                // the list keeps its painted fallback instead of a blank square.
                None
            } else {
                // DrawIconEx into a DIB gives premultiplied alpha; egui expects straight alpha.
                for chunk in rgba.chunks_exact_mut(4) {
                    let a = chunk[3] as u32;
                    if a > 0 && a < 255 {
                        chunk[0] = ((chunk[0] as u32 * 255 + a / 2) / a).min(255) as u8;
                        chunk[1] = ((chunk[1] as u32 * 255 + a / 2) / a).min(255) as u8;
                        chunk[2] = ((chunk[2] as u32 * 255 + a / 2) / a).min(255) as u8;
                    }
                }
                Some(IconPixels { width: side as u32, height: side as u32, rgba })
            }
        } else {
            None
        };
        DeleteObject(bitmap);
        DeleteDC(screen_dc);
        pixels
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usable_description_drops_empty_long_and_redundant_names() {
        assert_eq!(usable_description(Some("Microsoft Edge"), "msedge.exe").as_deref(), Some("Microsoft Edge"));
        assert_eq!(usable_description(Some("  Microsoft Edge  "), "msedge.exe").as_deref(), Some("Microsoft Edge"));
        assert_eq!(usable_description(Some("msedge.exe"), "msedge.exe"), None);
        assert_eq!(usable_description(Some("msedge"), "msedge.exe"), None);
        assert_eq!(usable_description(Some("MSEDGE"), "msedge.exe"), None);
        assert_eq!(usable_description(Some(""), "chrome.exe"), None);
        assert_eq!(usable_description(Some("   "), "chrome.exe"), None);
        assert_eq!(usable_description(None, "chrome.exe"), None);
        let long = "x".repeat(65);
        assert_eq!(usable_description(Some(&long), "chrome.exe"), None);
        let fits = "x".repeat(64);
        assert_eq!(usable_description(Some(&fits), "chrome.exe").as_deref(), Some(fits.as_str()));
    }

    #[test]
    fn app_info_cache_reads_in_background() {
        let mut cache = AppInfoCache::new();
        // Missing files resolve to None, never hang or crash.
        assert_eq!(cache.icon(r"C:\definitely\not\here\nope.exe"), None);
        assert_eq!(cache.description(r"C:\definitely\not\here\nope.exe"), None);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            cache.poll();
            let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                // Entries are cached once the worker has answered.
                cache.names.contains_key(&AppInfoCache::key(r"C:\definitely\not\here\nope.exe"))
                    && cache.icons.contains_key(&AppInfoCache::key(r"C:\definitely\not\here\nope.exe"))
            }))
            .unwrap_or(false);
            if ok || std::time::Instant::now() > deadline {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
}
