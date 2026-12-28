//! Windows notification-area (system tray) icon and "minimize to tray" behaviour, matching the
//! WPF app: minimizing the window hides it to the tray, double-clicking the tray icon (or Show in
//! its menu) restores it, and the icon's menu offers Show / Pause for games (Resume while paused)
//! / Stay paused after restart / Exit. The tooltip reports whether the service is connected,
//! paused, stopped, or how many limits are in force.
//!
//! Everything time-critical lives on the tray thread: egui may stop repainting while the window
//! is minimized, so that thread watches for a minimized main window, hides it, restores it on
//! Show, and sends Pause/Resume jobs straight to the backend worker. The UI thread only pushes
//! fresh menu labels and tooltip text through `Tray::set_state`.

use crate::hotkeys::{HotkeyAction, HotkeysConfig};
use crate::process_view::ProcessRow;
use crate::worker::Job;
use onl_core::models::WholePcLimit;
use std::collections::HashSet;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};

/// What the tray menu shows. The app refreshes it as it polls, so labels follow the language and
/// the pause state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrayMenuState {
    pub tooltip: String,
    pub show_label: String,
    pub pause_label: String,
    pub resume_label: String,
    pub stay_label: String,
    pub exit_label: String,
    pub speeds_label: String,
    pub can_pause: bool,
    pub can_stay: bool,
    pub paused: bool,
    pub stay_checked: bool,
    pub speeds_checked: bool,
}

impl Default for TrayMenuState {
    fn default() -> Self {
        Self {
            tooltip: "OpenNetLimit-RS".to_string(),
            show_label: "Show".to_string(),
            pause_label: "Pause for games".to_string(),
            resume_label: "Resume".to_string(),
            stay_label: "Stay paused after restart".to_string(),
            exit_label: "Exit".to_string(),
            speeds_label: "Speeds on top".to_string(),
            can_pause: false,
            can_stay: false,
            paused: false,
            stay_checked: false,
            speeds_checked: false,
        }
    }
}

struct TrayShared {
    state: Mutex<TrayMenuState>,
    /// The tray thread's hidden window.
    hwnd: std::sync::atomic::AtomicIsize,
    /// The app's main window, cached by the tray thread.
    main_hwnd: std::sync::atomic::AtomicIsize,
    jobs: Mutex<Sender<Job>>,
    /// Set by the tray menu's "Speeds on top" item; the UI thread takes it each frame.
    toggle_speed_window: std::sync::atomic::AtomicBool,
    /// A pending balloon notification: (title, body, warning).
    balloon: Mutex<Option<(String, String, bool)>>,
    /// Global keyboard shortcuts wanted by the UI; the tray thread registers them.
    hotkeys: Mutex<HotkeysConfig>,
    /// Shortcuts Windows refused (usually because another program already owns them).
    hotkey_errors: Mutex<Vec<String>>,
}

/// The tray icon owned by the app. Dropping it removes the icon and stops its message thread.
pub struct Tray {
    shared: Arc<TrayShared>,
    last_state: Mutex<Option<TrayMenuState>>,
    #[cfg(windows)]
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl Tray {
    /// Starts the tray icon. `jobs` is the UI backend worker's job channel, used to pause or
    /// resume the engine straight from the tray menu even while the window is hidden. Returns
    /// None when the tray couldn't start (the app then simply has no tray icon).
    pub fn start(jobs: Sender<Job>) -> Option<Tray> {
        #[cfg(not(windows))]
        {
            let _ = jobs;
            return None;
        }
        #[cfg(windows)]
        {
            let shared = Arc::new(TrayShared {
                state: Mutex::new(TrayMenuState::default()),
                hwnd: std::sync::atomic::AtomicIsize::new(0),
                main_hwnd: std::sync::atomic::AtomicIsize::new(0),
                jobs: Mutex::new(jobs),
                toggle_speed_window: std::sync::atomic::AtomicBool::new(false),
                balloon: Mutex::new(None),
                hotkeys: Mutex::new(HotkeysConfig::default()),
                hotkey_errors: Mutex::new(Vec::new()),
            });
            let for_thread = shared.clone();
            let thread = std::thread::Builder::new()
                .name("OpenNetLimit.Tray".to_string())
                .spawn(move || imp::run(for_thread))
                .ok()?;
            Some(Tray {
                shared,
                last_state: Mutex::new(None),
                thread: Mutex::new(Some(thread)),
            })
        }
    }

    /// Updates the tray tooltip and menu labels. Does nothing when nothing changed.
    pub fn set_state(&self, state: TrayMenuState) {
        {
            let mut last = self.last_state.lock().unwrap_or_else(|e| e.into_inner());
            if last.as_ref() == Some(&state) {
                return;
            }
            *last = Some(state.clone());
        }
        *self.shared.state.lock().unwrap_or_else(|e| e.into_inner()) = state;
        #[cfg(windows)]
        imp::refresh(&self.shared);
    }

    /// Returns true once after the tray menu's "Speeds on top" item was clicked.
    pub fn take_speed_window_toggle(&self) -> bool {
        self.shared.toggle_speed_window.swap(false, std::sync::atomic::Ordering::SeqCst)
    }

    /// Replaces the global shortcuts and asks the tray thread to register them.
    pub fn set_hotkeys(&self, config: HotkeysConfig) {
        if let Ok(mut slot) = self.shared.hotkeys.lock() {
            *slot = config;
        }
        #[cfg(windows)]
        imp::reregister_hotkeys(&self.shared);
    }

    /// Windows refusals from the last registration attempt, if any. Cleared by reading.
    pub fn take_hotkey_errors(&self) -> Vec<String> {
        self.shared
            .hotkey_errors
            .lock()
            .map(|mut errors| std::mem::take(&mut *errors))
            .unwrap_or_default()
    }

    /// Shows a tray balloon notification (when alerts fire or the engine stops).
    pub fn show_balloon(&self, title: &str, body: &str, warning: bool) {
        if let Ok(mut slot) = self.shared.balloon.lock() {
            *slot = Some((title.to_string(), body.to_string(), warning));
        }
        #[cfg(windows)]
        imp::refresh(&self.shared);
    }
}

impl Drop for Tray {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            imp::shutdown(&self.shared);
            let handle = self.thread.lock().unwrap_or_else(|e| e.into_inner()).take();
            if let Some(handle) = handle {
                let _ = handle.join();
            }
        }
    }
}

/// The number of limits holding now: each app/blocked app counted once per display name, plus
/// one when the whole-PC limit is on (mirrors the WPF `TrayStatus.LimitsInForce`).
pub fn limits_in_force(rows: &[ProcessRow], pc_limit: &WholePcLimit) -> usize {
    let names: HashSet<String> = rows
        .iter()
        .filter(|r| r.is_blocked || r.down_limit > 0 || r.up_limit > 0)
        .map(|r| r.display_name().to_lowercase())
        .collect();
    names.len() + usize::from(!pc_limit.is_off())
}

/// The tray tooltip: not connected, paused, stopped, or how many limits hold.
pub fn tooltip(lang: crate::localization::Lang, connected: bool, paused: bool, running: bool, limits: usize) -> String {
    tooltip_with_speeds(lang, connected, paused, running, limits, None)
}

/// The tray tooltip with the PC's current download and upload speeds under the limits count,
/// already formatted in the chosen unit.
pub fn tooltip_with_speeds(
    lang: crate::localization::Lang,
    connected: bool,
    paused: bool,
    running: bool,
    limits: usize,
    speeds: Option<(&str, &str)>,
) -> String {
    use crate::localization::{format, text};
    let raw = if !connected {
        text(lang, "Tray_TooltipNotConnected")
    } else if paused {
        text(lang, "Tray_TooltipPaused")
    } else if !running {
        text(lang, "Tray_TooltipStopped")
    } else {
        match limits {
            0 => text(lang, "Tray_TooltipNoLimits"),
            1 => text(lang, "Tray_TooltipOneLimit"),
            n => format(lang, "Tray_TooltipLimits", &[&n.to_string()]),
        }
    };
    let combined = match speeds {
        Some((down, up)) if connected && !paused && running => {
            format!("{raw}\n{}", format(lang, "Tray_TooltipSpeeds", &[down, up]))
        }
        _ => raw,
    };
    fit_tooltip(&combined)
}

/// Windows tooltips hold 127 characters plus a terminator.
pub fn fit_tooltip(text: &str) -> String {
    const MAX: usize = 127;
    if text.chars().count() <= MAX {
        text.to_string()
    } else {
        let mut out: String = text.chars().take(MAX - 1).collect();
        out.push('…');
        out
    }
}

// ---------------------------------------------------------------------------------------------
// Win32 tray icon, menu and main-window watcher
// ---------------------------------------------------------------------------------------------

#[cfg(windows)]
mod imp {
    use super::{TrayMenuState, TrayShared};
    use crate::hotkeys::HotkeyAction;
    use crate::worker::Job;
    use std::ffi::c_void;
    use std::ptr;
    use std::sync::atomic::{AtomicIsize, AtomicU32, Ordering};
    use std::sync::{Arc, OnceLock};

    type Hwnd = isize;
    type Hinstance = isize;
    type Hicon = isize;
    type Hmenu = isize;
    type Hcursor = isize;
    type Hbrush = isize;
    type WndProc = unsafe extern "system" fn(Hwnd, u32, usize, isize) -> isize;

    const WM_NULL: u32 = 0x0000;
    const WM_CLOSE: u32 = 0x0010;
    const WM_QUIT: u32 = 0x0012;
    const WM_DESTROY: u32 = 0x0002;
    const WM_APP: u32 = 0x8000;
    const WM_TRAY: u32 = WM_APP + 1;
    const WM_TRAY_REFRESH: u32 = WM_APP + 2;
    const WM_TRAY_BALLOON: u32 = WM_APP + 3;
    const WM_TRAY_HOTKEYS: u32 = WM_APP + 4;
    const WM_HOTKEY: u32 = 0x0312;
    const WM_LBUTTONUP: u32 = 0x0202;
    const WM_LBUTTONDBLCLK: u32 = 0x0203;
    const WM_RBUTTONUP: u32 = 0x0205;
    const WM_CONTEXTMENU: u32 = 0x007B;

    const NIM_ADD: u32 = 0;
    const NIM_MODIFY: u32 = 1;
    const NIM_DELETE: u32 = 2;
    const NIF_MESSAGE: u32 = 0x01;
    const NIF_ICON: u32 = 0x02;
    const NIF_TIP: u32 = 0x04;
    const NIF_INFO: u32 = 0x10;
    const NIIF_INFO: u32 = 0x01;
    const NIIF_WARNING: u32 = 0x02;
    const IDI_APPLICATION: usize = 32512;

    const MF_STRING: u32 = 0x0000;
    const MF_SEPARATOR: u32 = 0x0800;
    const MF_GRAYED: u32 = 0x0001;
    const MF_CHECKED: u32 = 0x0008;
    const TPM_RIGHTBUTTON: u32 = 0x0002;
    const TPM_NONOTIFY: u32 = 0x0080;
    const TPM_RETURNCMD: u32 = 0x0100;

    const ID_SHOW: u32 = 1;
    const ID_PAUSE: u32 = 2;
    const ID_STAY: u32 = 3;
    const ID_EXIT: u32 = 4;
    const ID_SPEEDS: u32 = 5;

    const WM_SETICON: u32 = 0x0080;
    const ICON_SMALL: usize = 0;
    const ICON_BIG: usize = 1;
    const SM_CXICON: i32 = 11;
    const SM_CXSMICON: i32 = 49;

    const SW_HIDE: i32 = 0;
    const SW_SHOW: i32 = 5;
    const SW_RESTORE: i32 = 9;
    const GW_OWNER: u32 = 4;
    const PM_REMOVE: u32 = 0x0001;
    const QS_ALLINPUT: u32 = 0x04FF;
    const INFINITE: u32 = 0xFFFF_FFFF;

    #[repr(C)]
    struct WndClassW {
        style: u32,
        lpfn_wnd_proc: Option<WndProc>,
        cb_cls_extra: i32,
        cb_wnd_extra: i32,
        h_instance: Hinstance,
        h_icon: Hicon,
        h_cursor: Hcursor,
        h_brush: Hbrush,
        lpsz_menu_name: *const u16,
        lpsz_class_name: *const u16,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Point {
        x: i32,
        y: i32,
    }

    #[repr(C)]
    struct Msg {
        hwnd: Hwnd,
        message: u32,
        w_param: usize,
        l_param: isize,
        time: u32,
        pt: Point,
        l_private: u32,
    }

    // NOTIFYICONDATAW (Vista+ layout, 976 bytes on x64).
    #[repr(C)]
    struct NotifyIconDataW {
        cb_size: u32,
        h_wnd: Hwnd,
        u_id: u32,
        u_flags: u32,
        u_callback_message: u32,
        h_icon: Hicon,
        sz_tip: [u16; 128],
        dw_state: u32,
        dw_state_mask: u32,
        sz_info: [u16; 256],
        u_timeout_or_version: u32,
        sz_info_title: [u16; 64],
        dw_info_flags: u32,
        guid_item: [u8; 16],
        h_balloon_icon: Hicon,
    }

    impl NotifyIconDataW {
        fn new(hwnd: Hwnd, icon: Hicon, tip: &str) -> Self {
            let mut data = NotifyIconDataW {
                cb_size: std::mem::size_of::<NotifyIconDataW>() as u32,
                h_wnd: hwnd,
                u_id: 1,
                u_flags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
                u_callback_message: WM_TRAY,
                h_icon: icon,
                sz_tip: [0; 128],
                dw_state: 0,
                dw_state_mask: 0,
                sz_info: [0; 256],
                u_timeout_or_version: 0,
                sz_info_title: [0; 64],
                dw_info_flags: 0,
                guid_item: [0; 16],
                h_balloon_icon: 0,
            };
            data.set_tip(tip);
            data
        }

        fn set_tip(&mut self, tip: &str) {
            self.sz_tip = [0; 128];
            for (slot, ch) in self.sz_tip.iter_mut().take(127).zip(tip.encode_utf16()) {
                *slot = ch;
            }
        }

        fn set_info(&mut self, title: &str, body: &str, warning: bool) {
            self.u_flags = NIF_INFO;
            self.sz_info = [0; 256];
            for (slot, ch) in self.sz_info.iter_mut().take(255).zip(body.encode_utf16()) {
                *slot = ch;
            }
            self.sz_info_title = [0; 64];
            for (slot, ch) in self.sz_info_title.iter_mut().take(63).zip(title.encode_utf16()) {
                *slot = ch;
            }
            self.dw_info_flags = if warning { NIIF_WARNING } else { NIIF_INFO };
            self.u_timeout_or_version = 5000;
        }
    }

    #[link(name = "shell32")]
    extern "system" {
        fn Shell_NotifyIconW(message: u32, data: *mut NotifyIconDataW) -> i32;
    }

    #[link(name = "user32")]
    extern "system" {
        fn RegisterClassW(class: *const WndClassW) -> u16;
        fn CreateWindowExW(
            ex_style: u32,
            class_name: *const u16,
            window_name: *const u16,
            style: u32,
            x: i32,
            y: i32,
            width: i32,
            height: i32,
            parent: Hwnd,
            menu: Hmenu,
            instance: Hinstance,
            param: *mut c_void,
        ) -> Hwnd;
        fn DefWindowProcW(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize;
        fn DestroyWindow(hwnd: Hwnd) -> i32;
        fn PeekMessageW(msg: *mut Msg, hwnd: Hwnd, min: u32, max: u32, remove: u32) -> i32;
        fn TranslateMessage(msg: *const Msg) -> i32;
        fn DispatchMessageW(msg: *const Msg) -> isize;
        fn PostQuitMessage(code: i32);
        fn PostMessageW(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> i32;
        fn MsgWaitForMultipleObjects(
            count: u32,
            handles: *const c_void,
            wait_all: i32,
            milliseconds: u32,
            wake_mask: u32,
        ) -> u32;
        fn LoadIconW(instance: Hinstance, name: *const u16) -> Hicon;
        fn CreatePopupMenu() -> Hmenu;
        fn AppendMenuW(menu: Hmenu, flags: u32, id: usize, item: *const u16) -> i32;
        fn DestroyMenu(menu: Hmenu) -> i32;
        fn TrackPopupMenu(
            menu: Hmenu,
            flags: u32,
            x: i32,
            y: i32,
            reserved: i32,
            hwnd: Hwnd,
            rect: *const c_void,
        ) -> i32;
        fn SetForegroundWindow(hwnd: Hwnd) -> i32;
        fn GetCursorPos(point: *mut Point) -> i32;
        fn IsIconic(hwnd: Hwnd) -> i32;
        fn IsWindow(hwnd: Hwnd) -> i32;
        fn IsWindowVisible(hwnd: Hwnd) -> i32;
        fn ShowWindow(hwnd: Hwnd, cmd: i32) -> i32;
        fn EnumWindows(callback: extern "system" fn(Hwnd, isize) -> i32, lparam: isize) -> i32;
        fn GetWindowThreadProcessId(hwnd: Hwnd, pid: *mut u32) -> u32;
        fn GetWindow(hwnd: Hwnd, cmd: u32) -> Hwnd;
        fn GetClassNameW(hwnd: Hwnd, name: *mut u16, max: i32) -> i32;
        fn GetWindowTextLengthW(hwnd: Hwnd) -> i32;
        fn CreateIconFromResourceEx(
            bits: *const u8,
            size: u32,
            is_icon: i32,
            version: u32,
            width: i32,
            height: i32,
            flags: u32,
        ) -> Hicon;
        fn DestroyIcon(icon: Hicon) -> i32;
        fn SendMessageW(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize;
        fn GetSystemMetrics(index: i32) -> i32;
        fn RegisterHotKey(hwnd: Hwnd, id: i32, modifiers: u32, vk: u32) -> i32;
        fn UnregisterHotKey(hwnd: Hwnd, id: i32) -> i32;
    }

    unsafe fn register_hotkeys(hwnd: Hwnd, shared: &TrayShared) {
        let config = shared
            .hotkeys
            .lock()
            .map(|config| config.clone())
            .unwrap_or_default();
        for action in HotkeyAction::ALL {
            UnregisterHotKey(hwnd, action.id());
        }
        let mut errors = Vec::new();
        for action in HotkeyAction::ALL {
            if let Some(spec) = config.spec(action) {
                if RegisterHotKey(hwnd, action.id(), spec.modifiers(), spec.vk) == 0 {
                    errors.push(format!(
                        "{} could not be registered; another program may already use it.",
                        spec.format()
                    ));
                }
            }
        }
        if let Ok(mut slot) = shared.hotkey_errors.lock() {
            *slot = errors;
        }
    }

    /// Asks the tray thread to register the shortcuts stored in `shared.hotkeys`.
    pub fn reregister_hotkeys(shared: &TrayShared) {
        let hwnd = shared.hwnd.load(Ordering::SeqCst);
        if hwnd != 0 {
            unsafe {
                PostMessageW(hwnd, WM_TRAY_HOTKEYS, 0, 0);
            }
        }
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetModuleHandleW(name: *const u16) -> Hinstance;
        fn GetCurrentProcessId() -> u32;
        fn GetLastError() -> u32;
    }

    static GLOBAL: OnceLock<Arc<TrayShared>> = OnceLock::new();

    /// The original OpenNetLimit application icon (a multi-size .ico), embedded so the tray and
    /// window icons don't depend on loose files.
    const APP_ICON: &[u8] = include_bytes!("../assets/OpenNetLimit.ico");

    /// Creates an HICON from the embedded .ico: the smallest image at least `target_px` wide,
    /// or the largest one when none is that big.
    unsafe fn load_app_icon(target_px: i32) -> Hicon {
        if APP_ICON.len() < 6 {
            return 0;
        }
        let count = u16::from_le_bytes([APP_ICON[4], APP_ICON[5]]) as usize;
        let target = if target_px <= 0 { 32 } else { target_px };
        let mut best: Option<(i32, usize, usize)> = None;
        for index in 0..count {
            let entry = 6 + 16 * index;
            if entry + 16 > APP_ICON.len() {
                break;
            }
            let width = if APP_ICON[entry] == 0 { 256 } else { APP_ICON[entry] as i32 };
            let size = u32::from_le_bytes(APP_ICON[entry + 8..entry + 12].try_into().unwrap()) as usize;
            let offset = u32::from_le_bytes(APP_ICON[entry + 12..entry + 16].try_into().unwrap()) as usize;
            if offset.checked_add(size).is_none_or(|end| end > APP_ICON.len()) {
                continue;
            }
            let better = match best {
                None => true,
                Some((best_width, _, _)) => {
                    let best_big_enough = best_width >= target;
                    let big_enough = width >= target;
                    if big_enough && best_big_enough {
                        width < best_width
                    } else if big_enough != best_big_enough {
                        big_enough
                    } else {
                        width > best_width
                    }
                }
            };
            if better {
                best = Some((width, offset, size));
            }
        }
        let Some((_, offset, size)) = best else {
            return 0;
        };
        // 0x00030000 is the icon resource version; bit 0 of flags is LR_DEFAULTCOLOR.
        CreateIconFromResourceEx(
            APP_ICON.as_ptr().add(offset),
            size as u32,
            1,
            0x00030000,
            0,
            0,
            0,
        )
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn state_snapshot(shared: &TrayShared) -> TrayMenuState {
        match shared.state.lock() {
            Ok(state) => state.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    fn send_job(shared: &TrayShared, job: Job) {
        if let Ok(tx) = shared.jobs.lock() {
            let _ = tx.send(job);
        }
    }

    unsafe fn refresh_tooltip(hwnd: Hwnd, shared: &TrayShared) {
        let tip = state_snapshot(shared).tooltip;
        let mut data = NotifyIconDataW::new(hwnd, 0, &tip);
        data.u_flags = NIF_TIP;
        Shell_NotifyIconW(NIM_MODIFY, &mut data);
        let pending = shared.balloon.lock().ok().and_then(|mut slot| slot.take());
        if let Some((title, body, warning)) = pending {
            let mut balloon = NotifyIconDataW::new(hwnd, 0, "");
            balloon.set_info(&title, &body, warning);
            Shell_NotifyIconW(NIM_MODIFY, &mut balloon);
        }
    }

    // ----- Main window helpers (minimize to tray / restore) ---------------------------------

    static FIND_PID: AtomicU32 = AtomicU32::new(0);
    static FOUND_HWND: AtomicIsize = AtomicIsize::new(0);

    extern "system" fn enum_proc(hwnd: Hwnd, _lparam: isize) -> i32 {
        unsafe {
            let mut pid = 0u32;
            GetWindowThreadProcessId(hwnd, &mut pid);
            if pid != FIND_PID.load(Ordering::SeqCst) || IsWindowVisible(hwnd) == 0 || GetWindow(hwnd, GW_OWNER) != 0 {
                return 1;
            }
            // winit also creates a visible, untitled "Winit Thread Event Target" window for the
            // same process; the app window is the one with a title (and the "Window Class" class).
            let mut buf = [0u16; 64];
            let len = GetClassNameW(hwnd, buf.as_mut_ptr(), buf.len() as i32).max(0) as usize;
            let class = String::from_utf16_lossy(&buf[..len.min(buf.len())]);
            if class == "Winit Thread Event Target" || GetWindowTextLengthW(hwnd) <= 0 {
                return 1;
            }
            FOUND_HWND.store(hwnd, Ordering::SeqCst);
            0
        }
    }

    /// The visible top-level window of this process (the main OpenNetLimit window), or 0.
    fn find_main_window() -> isize {
        FOUND_HWND.store(0, Ordering::SeqCst);
        unsafe {
            FIND_PID.store(GetCurrentProcessId(), Ordering::SeqCst);
            EnumWindows(enum_proc, 0);
        }
        FOUND_HWND.load(Ordering::SeqCst)
    }

    fn is_window(hwnd: isize) -> bool {
        hwnd != 0 && unsafe { IsWindow(hwnd) != 0 }
    }

    /// Brings the main window back from the tray (or the minimized state) and focuses it.
    fn restore_window(shared: &TrayShared) {
        unsafe {
            let mut main = shared.main_hwnd.load(Ordering::SeqCst);
            if !is_window(main) {
                // A hidden window isn't found by the visible-window search; this only happens if
                // the cache was lost, so try anyway.
                main = find_main_window();
            }
            if main == 0 {
                return;
            }
            shared.main_hwnd.store(main, Ordering::SeqCst);
            ShowWindow(main, SW_SHOW);
            ShowWindow(main, SW_RESTORE);
            SetForegroundWindow(main);
        }
    }

    /// Watches the main window: remembers its handle and hides it once it is minimized, which is
    /// what makes minimizing go to the tray instead of the taskbar. Runs on the tray thread so it
    /// works even when egui stops repainting a minimized window.
    fn watch_main_window(shared: &TrayShared, small_icon: Hicon, big_icon: Hicon, icons_applied: &mut bool) {
        unsafe {
            let mut main = shared.main_hwnd.load(Ordering::SeqCst);
            if main == 0 || !is_window(main) {
                let found = find_main_window();
                if found != 0 {
                    shared.main_hwnd.store(found, Ordering::SeqCst);
                }
                if found == 0 {
                    return;
                }
                main = found;
            }
            // Give the window (title bar, taskbar button, Alt+Tab) the OpenNetLimit icon.
            if !*icons_applied {
                if big_icon != 0 {
                    SendMessageW(main, WM_SETICON, ICON_BIG, big_icon);
                }
                if small_icon != 0 {
                    SendMessageW(main, WM_SETICON, ICON_SMALL, small_icon);
                }
                *icons_applied = true;
            }
            if IsIconic(main) != 0 {
                ShowWindow(main, SW_HIDE);
            }
        }
    }

    // ----- Tray menu ------------------------------------------------------------------------

    fn toggle_pause(shared: &TrayShared) {
        let mut state = match shared.state.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        if !state.can_pause {
            return;
        }
        if state.paused {
            send_job(shared, Job::Resume);
            state.paused = false;
            state.can_stay = false;
        } else {
            send_job(shared, Job::Pause { stay: false });
            state.paused = true;
            state.can_stay = true;
        }
    }

    fn toggle_stay(shared: &TrayShared) {
        let mut state = match shared.state.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        if !state.can_stay || !state.paused {
            return;
        }
        state.stay_checked = !state.stay_checked;
        let stay = state.stay_checked;
        send_job(shared, Job::Pause { stay });
    }

    fn exit_app(shared: &TrayShared) {
        unsafe {
            let main = shared.main_hwnd.load(Ordering::SeqCst);
            if is_window(main) {
                PostMessageW(main, WM_CLOSE, 0, 0);
            }
        }
    }

    unsafe fn show_menu(hwnd: Hwnd, shared: &TrayShared) {
        let state = state_snapshot(shared);
        let menu = CreatePopupMenu();
        if menu == 0 {
            return;
        }
        let item = |flags: u32, id: u32, label: &str| {
            let w = wide(label);
            AppendMenuW(menu, flags, id as usize, w.as_ptr());
        };
        item(MF_STRING, ID_SHOW, &state.show_label);
        item(MF_SEPARATOR, 0, "");
        let pause_label = if state.paused { &state.resume_label } else { &state.pause_label };
        item(
            MF_STRING | if state.can_pause { 0 } else { MF_GRAYED },
            ID_PAUSE,
            pause_label,
        );
        item(
            MF_STRING
                | if state.can_stay { 0 } else { MF_GRAYED }
                | if state.stay_checked { MF_CHECKED } else { 0 },
            ID_STAY,
            &state.stay_label,
        );
        item(
            MF_STRING | if state.speeds_checked { MF_CHECKED } else { 0 },
            ID_SPEEDS,
            &state.speeds_label,
        );
        item(MF_SEPARATOR, 0, "");
        item(MF_STRING, ID_EXIT, &state.exit_label);

        let mut pt = Point::default();
        GetCursorPos(&mut pt);
        // Required so the menu closes when clicking somewhere else, and so it is dismissed
        // correctly after the click.
        SetForegroundWindow(hwnd);
        let chosen = TrackPopupMenu(
            menu,
            TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY,
            pt.x,
            pt.y,
            0,
            hwnd,
            ptr::null(),
        );
        PostMessageW(hwnd, WM_NULL, 0, 0);
        DestroyMenu(menu);

        match chosen as u32 {
            ID_SHOW => restore_window(shared),
            ID_PAUSE => toggle_pause(shared),
            ID_STAY => toggle_stay(shared),
            ID_SPEEDS => {
                shared.toggle_speed_window.store(true, Ordering::SeqCst);
                if let Ok(mut state) = shared.state.lock() {
                    state.speeds_checked = !state.speeds_checked;
                }
            }
            ID_EXIT => exit_app(shared),
            _ => {}
        }
    }

    unsafe extern "system" fn wnd_proc(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize {
        match msg {
            WM_TRAY => {
                let Some(shared) = GLOBAL.get() else {
                    return 0;
                };
                let event = (lparam as u32) & 0xFFFF;
                match event {
                    WM_LBUTTONUP | WM_LBUTTONDBLCLK => restore_window(shared),
                    WM_RBUTTONUP | WM_CONTEXTMENU => show_menu(hwnd, shared),
                    _ => {}
                }
                0
            }
            WM_TRAY_REFRESH => {
                if let Some(shared) = GLOBAL.get() {
                    refresh_tooltip(hwnd, shared);
                }
                0
            }
            WM_TRAY_HOTKEYS => {
                if let Some(shared) = GLOBAL.get() {
                    register_hotkeys(hwnd, shared);
                }
                0
            }
            WM_HOTKEY => {
                if let Some(shared) = GLOBAL.get() {
                    match wparam as i32 {
                        1 => toggle_pause(shared),
                        2 => restore_window(shared),
                        3 => {
                            shared.toggle_speed_window.store(true, Ordering::SeqCst);
                        }
                        _ => {}
                    }
                }
                0
            }
            WM_CLOSE => {
                DestroyWindow(hwnd);
                0
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    /// Runs the tray icon's hidden window and message loop on its own thread.
    pub fn run(shared: Arc<TrayShared>) {
        let _ = GLOBAL.set(shared.clone());
        unsafe {
            let instance = GetModuleHandleW(ptr::null());
            let class_name = wide("OpenNetLimitTrayWindow");
            let window_name = wide("OpenNetLimitTray");
            let class = WndClassW {
                style: 0,
                lpfn_wnd_proc: Some(wnd_proc),
                cb_cls_extra: 0,
                cb_wnd_extra: 0,
                h_instance: instance,
                h_icon: 0,
                h_cursor: 0,
                h_brush: 0,
                lpsz_menu_name: ptr::null(),
                lpsz_class_name: class_name.as_ptr(),
            };
            let atom = RegisterClassW(&class);
            if atom == 0 && GetLastError() != 1410 {
                // 1410 = ERROR_CLASS_ALREADY_EXISTS (the icon was recreated earlier).
                return;
            }
            let hwnd = CreateWindowExW(
                0,
                class_name.as_ptr(),
                window_name.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                instance,
                ptr::null_mut(),
            );
            if hwnd == 0 {
                return;
            }
            shared.hwnd.store(hwnd, Ordering::SeqCst);

            let small_target = GetSystemMetrics(SM_CXSMICON).max(16);
            let big_target = GetSystemMetrics(SM_CXICON).max(32);
            let small_icon = load_app_icon(small_target);
            let big_icon = load_app_icon(big_target);
            let tray_icon = load_app_icon(small_target);
            let icon = if tray_icon != 0 {
                tray_icon
            } else {
                LoadIconW(0, IDI_APPLICATION as *const u16)
            };
            let tip = state_snapshot(&shared).tooltip;
            let mut data = NotifyIconDataW::new(hwnd, icon, &tip);
            if Shell_NotifyIconW(NIM_ADD, &mut data) == 0 {
                DestroyWindow(hwnd);
                shared.hwnd.store(0, Ordering::SeqCst);
                return;
            }
            register_hotkeys(hwnd, &shared);

            // Pump messages, waking five times a second to watch the main window for minimize.
            let mut icons_applied = false;
            let mut msg: Msg = std::mem::zeroed();
            'pump: loop {
                while PeekMessageW(&mut msg, 0, 0, 0, PM_REMOVE) != 0 {
                    if msg.message == WM_QUIT {
                        break 'pump;
                    }
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
                watch_main_window(&shared, small_icon, big_icon, &mut icons_applied);
                MsgWaitForMultipleObjects(0, ptr::null(), 0, 200, QS_ALLINPUT);
            }
            for action in HotkeyAction::ALL {
                UnregisterHotKey(hwnd, action.id());
            }
            Shell_NotifyIconW(NIM_DELETE, &mut data);
            for handle in [tray_icon, small_icon, big_icon] {
                if handle != 0 {
                    DestroyIcon(handle);
                }
            }
            shared.hwnd.store(0, Ordering::SeqCst);
        }
    }

    /// Asks the tray thread to refresh its tooltip (safe to call from the UI thread).
    pub fn refresh(shared: &TrayShared) {
        let hwnd = shared.hwnd.load(Ordering::SeqCst);
        if hwnd != 0 {
            unsafe {
                PostMessageW(hwnd, WM_TRAY_REFRESH, 0, 0);
            }
        }
    }

    /// Closes the tray window (removing the icon) so its thread can finish.
    pub fn shutdown(shared: &TrayShared) {
        let hwnd = shared.hwnd.load(Ordering::SeqCst);
        if hwnd != 0 {
            unsafe {
                PostMessageW(hwnd, WM_CLOSE, 0, 0);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::localization::Lang;

    #[test]
    fn tooltips_cover_every_state_and_stay_within_the_windows_limit() {
        assert!(tooltip(Lang::En, false, false, true, 0).contains("not connected"));
        assert!(tooltip(Lang::En, true, true, false, 3).contains("paused"));
        assert!(tooltip(Lang::En, true, false, false, 3).contains("engine stopped"));
        assert!(tooltip(Lang::En, true, false, true, 0).contains("no limits"));
        assert!(tooltip(Lang::En, true, false, true, 1).contains("1 limit active"));
        assert!(tooltip(Lang::En, true, false, true, 4).contains("4 limits active"));
        assert_eq!(fit_tooltip("short"), "short");
        let long = "x".repeat(200);
        let fitted = fit_tooltip(&long);
        assert_eq!(fitted.chars().count(), 127);
        assert!(fitted.ends_with('…'));
        assert!(!tooltip(Lang::Es, true, false, true, 2).is_empty());
    }

    #[test]
    fn tooltip_carries_speeds_in_the_chosen_unit() {
        let tip = tooltip_with_speeds(Lang::En, true, false, true, 2, Some(("20.0 Mbps", "1.0 Mbps")));
        assert_eq!(tip, "OpenNetLimit-RS (2 limits active)\n↓ 20.0 Mbps  ↑ 1.0 Mbps");
        // Paused or disconnected doesn't show stale speeds.
        assert!(!tooltip_with_speeds(Lang::En, true, true, false, 2, Some(("1", "2"))).contains('↓'));
        assert!(!tooltip_with_speeds(Lang::En, false, false, true, 0, Some(("1", "2"))).contains('↓'));
        // Stays inside the tray tooltip limit.
        assert!(tooltip_with_speeds(Lang::En, true, false, true, 2, Some(("1 Gbps", "1 Gbps"))).chars().count() <= 127);
    }

    #[test]
    fn limits_in_force_counts_apps_once_and_the_pc_limit() {
        use onl_core::models::ProcessTrafficInfo;
        let info = |name: &str, down: Option<i64>, blocked: bool| ProcessTrafficInfo {
            process_id: 1,
            process_name: name.to_string(),
            download_limit_bytes_per_second: down,
            is_blocked: blocked,
            ..Default::default()
        };
        let rows = vec![
            ProcessRow::from_info(&info("steam", Some(1024), false)),
            ProcessRow::from_info(&info("Steam", Some(2048), false)),
            ProcessRow::from_info(&info("zoom", None, false)),
            ProcessRow::from_info(&info("chrome", None, true)),
        ];
        assert_eq!(limits_in_force(&rows, &WholePcLimit::OFF), 2);
        let with_pc = WholePcLimit { download_bytes_per_second: 1, ..Default::default() };
        assert_eq!(limits_in_force(&rows, &with_pc), 3);
        assert_eq!(limits_in_force(&[], &WholePcLimit::OFF), 0);
    }
}
