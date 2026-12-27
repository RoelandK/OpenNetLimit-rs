//! OpenNetLimit desktop UI (egui/eframe port of the WPF app).
//!
//! The window runs on its own; when the service's named pipe isn't available it falls back to a
//! built-in demo backend that speaks the same command protocol, so every screen stays usable
//! without the administrator service.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod actions;
mod app;
mod demo;
mod engine_pause;
mod format;
mod history;
mod i18n;
mod localization;
mod pipe_client;
mod process_pins;
mod process_sort;
mod process_view;
mod rules_view;
mod settings;
mod sink;
mod table_columns;
mod tray;
mod ui;
mod win_ffi;
mod window_fit;
mod worker;

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_inner_size([window_fit::DEFAULT_WIDTH, window_fit::DEFAULT_HEIGHT])
            .with_min_inner_size([window_fit::MIN_WIDTH, window_fit::MIN_HEIGHT])
            .with_title("OpenNetLimit")
            .with_app_id("OpenNetLimit"),
        ..Default::default()
    };
    eframe::run_native(
        "OpenNetLimit",
        options,
        Box::new(|cc| Ok(Box::new(app::OnlApp::new(cc)) as Box<dyn eframe::App>)),
    )
}
