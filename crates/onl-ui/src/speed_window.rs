//! "Speeds on top": a small always-on-top window with the PC's download and upload speeds.
//!
//! Ported from the OpenNetLimit 1.3.1 SpeedWindow. On Windows it is a borderless, layered,
//! non-activating tool window (`WS_EX_NOACTIVATE`): it never takes the keyboard from another
//! program, can be dragged by its body, remembers where it was left, and follows the theme and
//! speed units. Elsewhere it is a no-op.

use crate::speed::RateDisplayUnit;
use std::sync::atomic::AtomicIsize;
use std::sync::{Arc, Mutex};

/// What the speed window shows and how it looks.
#[derive(Clone, Debug)]
pub struct SpeedWindowContent {
    pub down: String,
    pub up: String,
    /// Window background, text, download and upload colors as `(r, g, b)`.
    pub background: (u8, u8, u8),
    pub text_color: (u8, u8, u8),
    pub download: (u8, u8, u8),
    pub upload: (u8, u8, u8),
    pub visible: bool,
}

impl Default for SpeedWindowContent {
    fn default() -> Self {
        Self {
            down: "0 B/s".into(),
            up: "0 B/s".into(),
            background: (0x0F, 0x17, 0x26),
            text_color: (0xF4, 0xF7, 0xFB),
            download: (0x2C, 0xCA, 0xF6),
            upload: (0x4B, 0xE5, 0xA2),
            visible: false,
        }
    }
}

/// Builds the window content from the formatted speeds and the current theme.
pub fn content_for(theme: crate::settings::Theme, unit: RateDisplayUnit, down_bytes: i64, up_bytes: i64) -> (String, String) {
    let _ = (theme, unit);
    (
        crate::speed::format_rate(down_bytes, unit),
        crate::speed::format_rate(up_bytes, unit),
    )
}

/// The window's remembered position, kept inside the primary screen when it hasn't been moved.
pub fn initial_position(saved: Option<(i32, i32)>, width: i32, height: i32, screen_w: i32, screen_h: i32) -> (i32, i32) {
    const EDGE_GAP: i32 = 16;
    match saved {
        Some((x, y)) if x > -width + 40 && y > -10 && screen_w > 0 && screen_h > 0 => {
            let max_x = (screen_w - width).max(0);
            let max_y = (screen_h - height).max(0);
            (x.clamp(0, max_x), y.clamp(0, max_y))
        }
        _ => ((screen_w - width - EDGE_GAP).max(0), (screen_h - height - EDGE_GAP).max(0)),
    }
}

/// Handle to the speeds window owned by the app.
pub struct SpeedWindow {
    shared: Arc<Mutex<SpeedWindowContent>>,
    hwnd: Arc<AtomicIsize>,
    #[cfg(windows)]
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl SpeedWindow {
    pub fn start(content: SpeedWindowContent) -> Self {
        let shared = Arc::new(Mutex::new(content));
        let hwnd = Arc::new(AtomicIsize::new(0));
        #[cfg(windows)]
        let thread = {
            let shared = shared.clone();
            let hwnd = hwnd.clone();
            std::thread::Builder::new()
                .name("OpenNetLimit.SpeedWindow".into())
                .spawn(move || imp::run(shared, hwnd))
                .ok()
        };
        #[cfg(not(windows))]
        let _ = (&shared, &hwnd);
        Self {
            shared,
            hwnd,
            #[cfg(windows)]
            thread: Mutex::new(thread),
        }
    }

    /// Replaces what the window shows and paints it again.
    pub fn update(&self, content: SpeedWindowContent) {
        if let Ok(mut state) = self.shared.lock() {
            *state = content;
        }
        #[cfg(windows)]
        imp::refresh(&self.hwnd);
    }

    /// Shows or hides the window without activating it.
    pub fn set_visible(&self, visible: bool) {
        if let Ok(mut state) = self.shared.lock() {
            state.visible = visible;
        }
        #[cfg(windows)]
        imp::apply_visibility(&self.hwnd, &self.shared);
    }
}

impl Drop for SpeedWindow {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            imp::shutdown(&self.hwnd);
            if let Ok(mut guard) = self.thread.lock() {
                if let Some(handle) = guard.take() {
                    let _ = handle.join();
                }
            }
        }
    }
}

#[cfg(windows)]
mod imp {
    use super::{initial_position, SpeedWindowContent};
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::sync::atomic::{AtomicIsize, Ordering};
    use std::sync::{Arc, Mutex};

    type Hwnd = isize;
    type Handle = *mut core::ffi::c_void;
    type Bool = i32;
    type WndProc = unsafe extern "system" fn(Hwnd, u32, usize, isize) -> isize;

    const WS_POPUP: u32 = 0x8000_0000;
    const WS_EX_TOPMOST: u32 = 0x0000_0008;
    const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
    const WS_EX_LAYERED: u32 = 0x0008_0000;
    const WS_EX_NOACTIVATE: u32 = 0x0800_0000;
    const LWA_ALPHA: u32 = 0x2;
    const WM_PAINT: u32 = 0x000F;
    const WM_CLOSE: u32 = 0x0010;
    const WM_DESTROY: u32 = 0x0002;
    const WM_EXITSIZEMOVE: u32 = 0x0232;
    const WM_NCHITTEST: u32 = 0x0084;
    const WM_APP_SHUTDOWN: u32 = 0x8000 + 1;
    const HTCAPTION: isize = 2;
    const SW_SHOWNOACTIVATE: i32 = 4;
    const SW_HIDE: i32 = 0;
    const HWND_TOPMOST: Hwnd = -1;
    const SWP_NOSIZE: u32 = 0x0001;
    const SWP_NOMOVE: u32 = 0x0002;
    const SWP_NOACTIVATE: u32 = 0x0010;
    const SWP_SHOWWINDOW: u32 = 0x0040;
    const DT_LEFT: u32 = 0x0000;
    const DT_VCENTER: u32 = 0x0004;
    const DT_SINGLELINE: u32 = 0x0020;
    const DT_NOPREFIX: u32 = 0x0800;
    const TRANSPARENT: i32 = 1;
    const SM_CXSCREEN: i32 = 0;
    const SM_CYSCREEN: i32 = 1;
    const FW_SEMIBOLD: i32 = 600;
    const DEFAULT_CHARSET: u32 = 1;
    const OUT_DEFAULT_PRECIS: u32 = 0;
    const CLIP_DEFAULT_PRECIS: u32 = 0;
    const CLEARTYPE_QUALITY: u32 = 5;
    const DEFAULT_PITCH: u32 = 0;

    const WIDTH: i32 = 218;
    const HEIGHT: i32 = 58;

    #[repr(C)]
    struct WndClassW {
        style: u32,
        lpfn_wnd_proc: Option<WndProc>,
        cb_cls_extra: i32,
        cb_wnd_extra: i32,
        h_instance: isize,
        h_icon: isize,
        h_cursor: isize,
        h_brush: isize,
        lpsz_menu_name: *const u16,
        lpsz_class_name: *const u16,
    }

    #[repr(C)]
    struct Point {
        x: i32,
        y: i32,
    }

    #[repr(C)]
    struct Rect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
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

    #[repr(C)]
    struct PaintStruct {
        hdc: Handle,
        erase: Bool,
        paint_rect: Rect,
        restore: Bool,
        inc_update: Bool,
        reserved: [u8; 32],
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetModuleHandleW(name: *const u16) -> isize;
        fn GetLastError() -> u32;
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
            menu: isize,
            instance: isize,
            param: *mut core::ffi::c_void,
        ) -> Hwnd;
        fn DefWindowProcW(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize;
        fn ShowWindow(hwnd: Hwnd, cmd: i32) -> Bool;
        fn DestroyWindow(hwnd: Hwnd) -> Bool;
        fn SetWindowPos(hwnd: Hwnd, insert_after: Hwnd, x: i32, y: i32, cx: i32, cy: i32, flags: u32) -> Bool;
        fn GetWindowRect(hwnd: Hwnd, rect: *mut Rect) -> Bool;
        fn SetLayeredWindowAttributes(hwnd: Hwnd, key: u32, alpha: u8, flags: u32) -> Bool;
        fn InvalidateRect(hwnd: Hwnd, rect: *const Rect, erase: Bool) -> Bool;
        fn BeginPaint(hwnd: Hwnd, ps: *mut PaintStruct) -> Handle;
        fn EndPaint(hwnd: Hwnd, ps: *const PaintStruct) -> Bool;
        fn FillRect(hdc: Handle, rect: *const Rect, brush: Handle) -> i32;
        fn DrawTextW(hdc: Handle, text: *const u16, len: i32, rect: *mut Rect, format: u32) -> i32;
        fn GetSystemMetrics(index: i32) -> i32;
        fn PeekMessageW(msg: *mut Msg, hwnd: Hwnd, min: u32, max: u32, remove: u32) -> Bool;
        fn TranslateMessage(msg: *const Msg) -> Bool;
        fn DispatchMessageW(msg: *const Msg) -> isize;
        fn PostQuitMessage(code: i32);
        fn PostMessageW(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> Bool;
        fn MsgWaitForMultipleObjects(
            count: u32,
            handles: *const core::ffi::c_void,
            wait_all: Bool,
            milliseconds: u32,
            wake_mask: u32,
        ) -> u32;
    }

    #[link(name = "gdi32")]
    extern "system" {
        fn CreateSolidBrush(color: u32) -> Handle;
        fn DeleteObject(object: Handle) -> Bool;
        fn SetBkMode(hdc: Handle, mode: i32) -> i32;
        fn SetTextColor(hdc: Handle, color: u32) -> u32;
        fn CreateFontW(
            height: i32,
            width: i32,
            escapement: i32,
            orientation: i32,
            weight: i32,
            italic: u32,
            underline: u32,
            strike_out: u32,
            charset: u32,
            out_precision: u32,
            clip_precision: u32,
            quality: u32,
            pitch_and_family: u32,
            face: *const u16,
        ) -> Handle;
        fn SelectObject(hdc: Handle, object: Handle) -> Handle;
    }

    static STATE: Mutex<Option<Arc<Mutex<SpeedWindowContent>>>> = Mutex::new(None);

    fn wide(text: &str) -> Vec<u16> {
        OsStr::new(text).encode_wide().chain(std::iter::once(0)).collect()
    }

    fn colorref(rgb: (u8, u8, u8)) -> u32 {
        (rgb.0 as u32) | ((rgb.1 as u32) << 8) | ((rgb.2 as u32) << 16)
    }

    unsafe fn paint(hwnd: Hwnd, content: &SpeedWindowContent) {
        let mut ps: PaintStruct = std::mem::zeroed();
        let hdc = BeginPaint(hwnd, &mut ps);
        if hdc.is_null() {
            return;
        }
        let mut rc = Rect { left: 0, top: 0, right: WIDTH, bottom: HEIGHT };
        let bg = CreateSolidBrush(colorref(content.background));
        FillRect(hdc, &rc, bg);
        DeleteObject(bg);
        SetBkMode(hdc, TRANSPARENT);
        let face = wide("Segoe UI");
        let font = CreateFontW(
            -15,
            0,
            0,
            0,
            FW_SEMIBOLD,
            0,
            0,
            0,
            DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS,
            CLIP_DEFAULT_PRECIS,
            CLEARTYPE_QUALITY,
            DEFAULT_PITCH,
            face.as_ptr(),
        );
        let old = SelectObject(hdc, font);
        let format = DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX;
        let mut down_rc = Rect { left: 14, top: 4, right: WIDTH - 10, bottom: HEIGHT / 2 };
        SetTextColor(hdc, colorref(content.download));
        let down = wide(&format!("↓ {}", content.down));
        DrawTextW(hdc, down.as_ptr(), -1, &mut down_rc, format);
        let mut up_rc = Rect { left: 14, top: HEIGHT / 2 - 2, right: WIDTH - 10, bottom: HEIGHT - 4 };
        SetTextColor(hdc, colorref(content.upload));
        let up = wide(&format!("↑ {}", content.up));
        DrawTextW(hdc, up.as_ptr(), -1, &mut up_rc, format);
        SelectObject(hdc, old);
        DeleteObject(font);
        EndPaint(hwnd, &ps);
    }

    unsafe extern "system" fn wnd_proc(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize {
        match msg {
            WM_PAINT => {
                let content = STATE
                    .lock()
                    .ok()
                    .and_then(|guard| guard.as_ref().cloned())
                    .and_then(|shared| shared.lock().ok().map(|c| c.clone()))
                    .unwrap_or_default();
                paint(hwnd, &content);
                0
            }
            WM_NCHITTEST => HTCAPTION,
            WM_EXITSIZEMOVE => {
                let mut rc = Rect { left: 0, top: 0, right: 0, bottom: 0 };
                if GetWindowRect(hwnd, &mut rc) != 0 {
                    crate::settings::save_speed_window_position(rc.left, rc.top);
                }
                0
            }
            WM_CLOSE => {
                ShowWindow(hwnd, SW_HIDE);
                if let Ok(mut guard) = STATE.lock() {
                    if let Some(shared) = guard.as_ref() {
                        if let Ok(mut content) = shared.lock() {
                            content.visible = false;
                            crate::settings::save_speed_window_open(false);
                        }
                    }
                }
                0
            }
            WM_APP_SHUTDOWN => {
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

    pub fn run(shared: Arc<Mutex<SpeedWindowContent>>, hwnd_slot: Arc<AtomicIsize>) {
        if let Ok(mut guard) = STATE.lock() {
            *guard = Some(shared.clone());
        }
        unsafe {
            let instance = GetModuleHandleW(std::ptr::null());
            let class_name = wide("OpenNetLimitSpeedWindow");
            let window_name = wide("OpenNetLimit-RS speeds");
            let class = WndClassW {
                style: 0,
                lpfn_wnd_proc: Some(wnd_proc),
                cb_cls_extra: 0,
                cb_wnd_extra: 0,
                h_instance: instance,
                h_icon: 0,
                h_cursor: 0,
                h_brush: 0,
                lpsz_menu_name: std::ptr::null(),
                lpsz_class_name: class_name.as_ptr(),
            };
            let atom = RegisterClassW(&class);
            if atom == 0 && GetLastError() != 1410 {
                return;
            }
            let (x, y) = initial_position(
                crate::settings::load_speed_window_position(),
                WIDTH,
                HEIGHT,
                GetSystemMetrics(SM_CXSCREEN),
                GetSystemMetrics(SM_CYSCREEN),
            );
            let hwnd = CreateWindowExW(
                WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_LAYERED | WS_EX_NOACTIVATE,
                class_name.as_ptr(),
                window_name.as_ptr(),
                WS_POPUP,
                x,
                y,
                WIDTH,
                HEIGHT,
                0,
                0,
                instance,
                std::ptr::null_mut(),
            );
            if hwnd == 0 {
                return;
            }
            SetLayeredWindowAttributes(hwnd, 0, 235, LWA_ALPHA);
            hwnd_slot.store(hwnd, Ordering::SeqCst);
            let visible = shared.lock().map(|c| c.visible).unwrap_or(false);
            if visible {
                ShowWindow(hwnd, SW_SHOWNOACTIVATE);
                SetWindowPos(hwnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW);
            }
            let mut msg: Msg = std::mem::zeroed();
            'pump: loop {
                while PeekMessageW(&mut msg, 0, 0, 0, 1) != 0 {
                    if msg.message == 0x0012 {
                        break 'pump;
                    }
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
                MsgWaitForMultipleObjects(0, std::ptr::null(), 0, 500, 0x04FF);
            }
            hwnd_slot.store(0, Ordering::SeqCst);
        }
    }

    pub fn refresh(hwnd_slot: &AtomicIsize) {
        let hwnd = hwnd_slot.load(Ordering::SeqCst);
        if hwnd != 0 {
            unsafe {
                InvalidateRect(hwnd, std::ptr::null(), 0);
            }
        }
    }

    pub fn apply_visibility(hwnd_slot: &AtomicIsize, shared: &Arc<Mutex<SpeedWindowContent>>) {
        let hwnd = hwnd_slot.load(Ordering::SeqCst);
        if hwnd == 0 {
            return;
        }
        let visible = shared.lock().map(|c| c.visible).unwrap_or(false);
        unsafe {
            if visible {
                ShowWindow(hwnd, SW_SHOWNOACTIVATE);
                SetWindowPos(hwnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW);
                InvalidateRect(hwnd, std::ptr::null(), 0);
            } else {
                ShowWindow(hwnd, SW_HIDE);
            }
        }
    }

    pub fn shutdown(hwnd_slot: &AtomicIsize) {
        let hwnd = hwnd_slot.load(Ordering::SeqCst);
        if hwnd != 0 {
            unsafe {
                // Destroy the window (not WM_CLOSE, which only hides it), so the thread's message
                // loop gets WM_DESTROY -> WM_QUIT and the join in Drop returns.
                PostMessageW(hwnd, WM_APP_SHUTDOWN, 0, 0);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn positions_default_to_bottom_right_and_stay_on_screen() {
        assert_eq!(initial_position(None, 200, 60, 1920, 1080), (1704, 1004));
        assert_eq!(initial_position(Some((100, 200)), 200, 60, 1920, 1080), (100, 200));
        // Off-screen saved positions are clamped back inside the primary screen.
        assert_eq!(initial_position(Some((5000, 5000)), 200, 60, 1920, 1080), (1720, 1020));
        assert_eq!(initial_position(Some((-400, -50)), 200, 60, 1920, 1080), (1704, 1004));
        // A missing screen area still returns a safe position.
        let (x, y) = initial_position(None, 200, 60, 0, 0);
        assert!(x >= 0 && y >= 0);
    }

    #[test]
    fn content_uses_the_chosen_speed_unit() {
        let (down, up) = content_for(crate::settings::Theme::Dark, RateDisplayUnit::BitsPerSecond, 2_500_000, 125_000);
        assert_eq!(down, "20.0 Mbps");
        assert_eq!(up, "1.0 Mbps");
        let (down, up) = content_for(crate::settings::Theme::Light, RateDisplayUnit::BytesPerSecond, 2048, 0);
        assert_eq!(down, "2.0 KB/s");
        assert_eq!(up, "0 B/s");
    }
}
