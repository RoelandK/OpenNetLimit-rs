//! OpenNetLimit desktop UI (egui/eframe port of the WPF app).
//!
//! The window runs on its own; when the service's named pipe isn't available it falls back to a
//! built-in demo backend that speaks the same command protocol, so every screen stays usable
//! without the administrator service.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod actions;
mod app;
mod app_info;
mod connection_log;
mod demo;
mod diagnostics;
mod engine_pause;
mod format;
mod history;
mod history_retention;
mod host_history;
mod hotkeys;
mod ip_names;
mod url_log;
mod i18n;
mod localization;
mod overrun;
mod pipe_client;
mod port_lookup;
mod power_watch;
mod process_pins;
mod redaction;
mod process_sort;
mod process_view;
mod profiles;
mod rules_view;
mod settings;
mod single_instance;
mod sink;
mod speed;
mod speed_window;
mod table_columns;
mod toast;
mod tray;
mod ui;
mod update_install;
mod win_ffi;
mod window_fit;
mod worker;
mod zip;

fn main() -> eframe::Result {
    // Crash log next to the settings, written whenever a panic happens.
    settings::install_panic_hook();
    // One window per user and elevation level; a second launch brings the first one to the front.
    // The documentation screenshot mode runs beside a normal window, so it skips the guard.
    let guard = if std::env::var_os("OPENNETLIMIT_UI_SCREENSHOT").is_some() {
        None
    } else {
        let Some(guard) = single_instance::acquire(win_ffi::is_admin()) else {
            return Ok(());
        };
        Some(guard)
    };
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_inner_size([window_fit::DEFAULT_WIDTH, window_fit::DEFAULT_HEIGHT])
            .with_min_inner_size([window_fit::MIN_WIDTH, window_fit::MIN_HEIGHT])
            .with_title("OpenNetLimit-RS")
            .with_app_id("OpenNetLimit-RS"),
        ..Default::default()
    };
    eframe::run_native(
        "OpenNetLimit-RS",
        options,
        Box::new(move |cc| Ok(Box::new(app::OnlApp::new(cc, guard)) as Box<dyn eframe::App>)),
    )
}
