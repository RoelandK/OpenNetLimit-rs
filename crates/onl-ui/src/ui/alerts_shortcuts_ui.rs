//! Settings card for first-connection alerts and the global keyboard shortcuts.

use crate::app::OnlApp;
use crate::hotkeys::HotkeyAction;
use crate::localization::{format as tr, text, Lang};
use crate::ui::{self, compact_button, primary_button, section_title, subtitle_wrapped};
use eframe::egui::{self, Align, Layout, RichText, Ui};

fn hotkey_row(ui: &mut Ui, p: &ui::Palette, lang: Lang, action: HotkeyAction, value: &mut String, hint: &str) {
    ui.horizontal(|ui| {
        ui.allocate_ui_with_layout(egui::vec2(170.0, 24.0), Layout::left_to_right(Align::Center), |ui| {
            ui.label(RichText::new(text(lang, action.label_key())).color(p.muted));
        });
        ui.add(egui::TextEdit::singleline(value).hint_text(hint).desired_width(190.0));
    });
}

pub fn settings_card(app: &mut OnlApp, ui: &mut Ui, p: &ui::Palette, lang: Lang) {
    let mut toggle_alerts: Option<bool> = None;
    let mut save_hotkeys = false;
    let mut reset_hotkeys = false;
    ui::card(p).show(ui, |ui| {
        ui.set_width(ui.available_width());
        section_title(ui, p, &text(lang, "Settings_SectionAlertsShortcuts"));

        // ----- New-app alerts --------------------------------------------------------------
        let enabled = app.new_app_status.as_ref().map(|status| status.enabled).unwrap_or(true);
        let mut checked = enabled;
        if ui
            .checkbox(&mut checked, text(lang, "Settings_NewAppAlerts"))
            .changed()
        {
            toggle_alerts = Some(checked);
        }
        subtitle_wrapped(ui, p, &text(lang, "Settings_NewAppAlertsHint"));
        if let Some((message, is_error)) = &app.new_app_message {
            ui.label(
                RichText::new(message)
                    .size(12.0)
                    .color(if *is_error { p.danger } else { p.success }),
            );
        }
        if let Some(status) = &app.new_app_status {
            ui.add_space(4.0);
            if status.events.is_empty() {
                ui.label(RichText::new(text(lang, "Settings_NewAppAlertsNone")).size(12.0).color(p.muted));
            } else {
                ui.label(
                    RichText::new(text(lang, "Settings_NewAppAlertsRecent"))
                        .size(12.0)
                        .color(p.muted),
                );
                for event in status.events.iter().rev().take(5) {
                    let when = event
                        .first_seen_at
                        .with_timezone(&chrono::Local)
                        .format("%m-%d %H:%M")
                        .to_string();
                    let body = if event.process_name.trim().is_empty() {
                        event.message.clone()
                    } else {
                        tr(lang, "Alert_NewAppBody", &[&event.process_name])
                    };
                    ui.label(RichText::new(format!("{when}  {body}")).size(12.0).color(p.text));
                }
            }
        }

        ui.add_space(10.0);
        ui.separator();
        ui.add_space(6.0);

        // ----- Global shortcuts ------------------------------------------------------------
        ui.label(RichText::new(text(lang, "Settings_ShortcutsTitle")).strong().color(p.text));
        subtitle_wrapped(ui, p, &text(lang, "Settings_ShortcutsHint"));
        hotkey_row(ui, p, lang, HotkeyAction::PauseResume, &mut app.hotkey_pause_text, "Ctrl+Alt+P");
        hotkey_row(ui, p, lang, HotkeyAction::ShowWindow, &mut app.hotkey_show_text, "Ctrl+Alt+O");
        hotkey_row(ui, p, lang, HotkeyAction::SpeedsOnTop, &mut app.hotkey_speeds_text, "Ctrl+Alt+S");
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            if ui.add(primary_button(p, text(lang, "Settings_ShortcutsSave"))).clicked() {
                save_hotkeys = true;
            }
            if ui.add(compact_button(text(lang, "Settings_ShortcutsDefaults"))).clicked() {
                reset_hotkeys = true;
            }
            if let Some((message, is_error)) = &app.hotkey_message {
                ui.label(
                    RichText::new(message)
                        .size(12.0)
                        .color(if *is_error { p.danger } else { p.success }),
                );
            }
        });
        for error in &app.hotkey_errors {
            ui.label(RichText::new(error).size(12.0).color(p.danger));
        }
    });
    if let Some(enabled) = toggle_alerts {
        app.save_new_app_alerts(enabled);
    }
    if reset_hotkeys {
        app.reset_hotkeys_to_defaults();
    }
    if save_hotkeys {
        app.save_hotkeys();
    }
}
