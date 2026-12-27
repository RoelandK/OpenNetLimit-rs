//! The Settings & diagnostics tab: service connection and demo mode, engine pause/resume,
//! appearance/language, update checks, the diagnostics bundle and the first-run wizard.

use crate::app::{OnlApp, WizardState};
use crate::engine_pause::paused_detail;
use crate::localization::{format as tr, text, Lang};
use crate::settings;
use crate::ui::{self, compact_button, primary_button, section_title, subtitle, subtitle_wrapped};
use crate::win_ffi;
use crate::worker::{Job, Mode};
use eframe::egui::{self, RichText, ScrollArea, Ui};

fn block_title(ui: &mut Ui, app: &OnlApp, key: &str) {
    let p = app.palette();
    section_title(ui, &p, &text(app.lang, key));
}

pub fn show(app: &mut OnlApp, ui: &mut Ui) {
    let p = app.palette();
    let lang = app.lang;
    let mut send_demo: Option<bool> = None;
    let mut reconnect = false;
    let mut pause_clicked = false;
    let mut resume_clicked = false;
    let mut stay_toggled = false;
    let mut toggle_theme = false;
    let mut set_lang: Option<Lang> = None;
    let mut updates_toggled = false;
    let mut updates_check = false;
    let mut open_release = false;
    let mut diagnose = false;
    let mut open_folder = false;
    let mut open_wizard = false;
    let mut open_data = false;

    ScrollArea::vertical().id_salt("settings_scroll").auto_shrink([false, false]).show(ui, |ui| {
        // ----- Service connection ---------------------------------------------------------
        ui::card(&p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            block_title(ui, app, "Settings_Service");
            let mode_text = match app.backend.mode {
                Mode::Connecting => app.t("Status_Connecting"),
                Mode::Service => app.t("Status_Connected"),
                Mode::Demo { forced: true } => app.t("Demo_ModeDetail"),
                Mode::Demo { forced: false } => app.t("Status_ServiceNotRunning"),
            };
            ui.horizontal(|ui| {
                let (dot, color) = match app.backend.mode {
                    Mode::Service => ("●", p.success),
                    Mode::Connecting => ("●", p.muted),
                    Mode::Demo { .. } => ("●", p.warning),
                };
                ui.label(RichText::new(dot).color(color));
                ui.label(RichText::new(mode_text).strong().color(p.text));
                if let Some(detail) = &app.backend.detail {
                    ui.label(RichText::new(format!("— {detail}")).color(p.muted));
                }
            });
            if app.backend.is_demo() {
                subtitle_wrapped(ui, &p, &text(lang, "Demo_ShowingSampleData"));
            } else if app.backend.mode == Mode::Connecting {
                subtitle(ui, &p, &text(lang, "Status_ServiceNotRunning_Detail"));
            } else {
                match app.service_installed {
                    Some(true) => subtitle(ui, &p, &text(lang, "Mode_Administrator")),
                    Some(false) => subtitle_wrapped(ui, &p, &text(lang, "Status_ServiceNotInstalled_Detail")),
                    None => {}
                };
            }
            ui.add_space(4.0);
            let mut forced_demo = app.backend.demo_forced();
            if ui.checkbox(&mut forced_demo, text(lang, "Settings_Demo")).changed() {
                send_demo = Some(forced_demo);
            }
            ui.horizontal(|ui| {
                if ui.add(compact_button(text(lang, "Settings_Reconnect"))).clicked() {
                    reconnect = true;
                }
                if let Some(detail) = &app.backend.detail {
                    if app.backend.is_demo() {
                        ui.label(RichText::new(detail).size(11.5).color(p.muted));
                    }
                }
            });
        });
        ui.add_space(8.0);

        // ----- Engine ---------------------------------------------------------------------
        ui::card(&p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            block_title(ui, app, "Settings_Engine");
            subtitle_wrapped(ui, &p, &text(lang, "Settings_EngineHint"));
            let status = app.last_status.clone();
            let paused = status.as_ref().is_some_and(|s| s.paused);
            let running = status.as_ref().is_some_and(|s| s.running);
            ui.horizontal(|ui| {
                let (state_text, color) = if paused {
                    (app.t("Status_Paused"), p.warning)
                } else if running {
                    (app.t("Status_Connected"), p.success)
                } else if status.is_some() {
                    (app.t("Status_EngineFailed"), p.danger)
                } else {
                    (app.t("Status_Disconnected"), p.muted)
                };
                ui.label(RichText::new(state_text).strong().color(color));
                if app.engine_working {
                    ui.label(RichText::new(app.t("Settings_Pending")).color(p.warning));
                }
                if let Some(s) = &status {
                    if paused {
                        if let Some(detail) = paused_detail(s) {
                            ui.add(egui::Label::new(RichText::new(detail).size(11.5).color(p.muted)).truncate());
                        }
                    } else if let Some(err) = s.engine_error.as_deref().filter(|e| !e.trim().is_empty()) {
                        ui.add(egui::Label::new(RichText::new(err).size(11.5).color(p.danger)).truncate())
                            .on_hover_text(err);
                    }
                }
            });
            ui.horizontal(|ui| {
                let can_control = app.can_control_engine();
                let pause_label = text(lang, "Settings_Pause");
                if ui.add_enabled(can_control && !paused, primary_button(&p, pause_label)).clicked() {
                    app.stay_paused = false;
                    stay_toggled = false;
                    pause_clicked = true;
                }
                if ui.add_enabled(can_control && paused, primary_button(&p, text(lang, "Settings_Resume"))).clicked() {
                    resume_clicked = true;
                }
                let mut stay = app.stay_paused;
                let stay_resp = ui.add_enabled(paused && can_control, egui::Checkbox::new(&mut stay, text(lang, "Settings_StayPaused")));
                if stay_resp.changed() {
                    app.stay_paused = stay;
                    stay_toggled = true;
                }
                if !app.is_demo() && !app.is_admin {
                    ui.label(RichText::new(app.t("Menu_AdminRequired")).size(11.5).color(p.warning));
                }
            });
        });
        ui.add_space(8.0);

        // ----- Appearance & language ------------------------------------------------------
        ui::card(&p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            block_title(ui, app, "Settings_Appearance");
            ui.horizontal(|ui| {
                let theme_name = app.t(if app.theme == settings::Theme::Dark { "Theme_Dark" } else { "Theme_Light" });
                if ui.add(compact_button(tr(lang, "ThemeDisplay", &[&theme_name]))).clicked() {
                    toggle_theme = true;
                }
                ui.add_space(12.0);
                ui.label(RichText::new(tr(lang, "LanguageDisplay", &[&lang.code().to_uppercase()])).color(p.muted));
                for option in Lang::ALL {
                    if ui.selectable_label(lang == option, option.native_name()).clicked() && lang != option {
                        set_lang = Some(option);
                    }
                }
            });
        });
        ui.add_space(8.0);

        // ----- Updates --------------------------------------------------------------------
        ui::card(&p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            block_title(ui, app, "Settings_UpdatesTitle");
            subtitle_wrapped(ui, &p, &text(lang, "Settings_UpdateHint"));
            let mut enabled = app.updates_enabled;
            let resp = ui.add_enabled(!app.updates_policy_disabled, egui::Checkbox::new(&mut enabled, text(lang, "Updates_On")));
            if resp.changed() {
                updates_toggled = true;
            }
            if app.updates_policy_disabled {
                subtitle(ui, &p, "OPENNETLIMIT_NO_UPDATE_CHECK=1");
            }
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(app.updates_enabled && !app.updates_working, compact_button(text(lang, "History_Refresh")))
                    .clicked()
                {
                    updates_check = true;
                }
                if app.updates_working {
                    ui.label(RichText::new(app.t("Settings_Pending")).color(p.warning));
                }
                if let Some(update) = &app.update_available {
                    let label = tr(lang, "Update_Available", &[&format!("{}.{}.{}", update.version.major, update.version.minor, update.version.patch)]);
                    if ui.add(primary_button(&p, label)).on_hover_text(text(lang, "Update_Available_Tooltip")).clicked() {
                        open_release = true;
                    }
                }
                match &app.updates_latest_tag {
                    Some(tag) if !app.updates_working => {
                        ui.label(RichText::new(format!("GitHub: {tag}")).size(11.5).color(p.muted));
                    }
                    _ => {}
                }
            });
            if let Some(error) = &app.updates_error {
                ui.add(egui::Label::new(RichText::new(error).size(11.5).color(p.danger)).wrap());
            }
        });
        ui.add_space(8.0);

        // ----- Diagnostics ----------------------------------------------------------------
        ui::card(&p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            block_title(ui, app, "Settings_Diagnostics");
            subtitle_wrapped(ui, &p, &text(lang, "Settings_DiagnosticsHint"));
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(!app.diagnostics_working, primary_button(&p, text(lang, "Diagnose_Button")))
                    .on_hover_text(text(lang, "Diagnose_Tooltip"))
                    .clicked()
                {
                    diagnose = true;
                }
                if ui.add(compact_button(text(lang, "Settings_OpenDataFolder"))).clicked() {
                    open_folder = true;
                }
                if ui.add(compact_button(text(lang, "Settings_ShowWizard"))).clicked() {
                    open_wizard = true;
                }
            });
            if app.diagnostics_working {
                ui.label(RichText::new(app.t("Diagnose_Working")).color(p.muted));
            }
            if let Some((message, is_error)) = &app.diagnostics_message {
                let color = if *is_error { p.danger } else { p.success };
                ui.add(egui::Label::new(RichText::new(message).size(12.0).color(color)).wrap());
            }
            if let Some(detail) = &app.diagnostics_detail {
                ui.horizontal(|ui| {
                    ui.add(egui::Label::new(RichText::new(detail).size(11.5).color(p.muted).monospace()).truncate());
                    if ui.add(compact_button(text(lang, "Settings_OpenDataFolder"))).clicked() {
                        open_data = true;
                    }
                });
            }
        });
        ui.add_space(8.0);
    });

    // ----- Apply deferred actions -----------------------------------------------------------
    if let Some(enabled) = send_demo {
        app.set_demo_mode(enabled);
    }
    if reconnect {
        app.send(Job::Connect);
    }
    if pause_clicked {
        app.engine_working = true;
        app.send(Job::Pause { stay: app.stay_paused });
    }
    if resume_clicked {
        app.engine_working = true;
        app.send(Job::Resume);
    }
    if stay_toggled && app.is_paused() && app.can_edit() {
        // Changing the stay-paused choice re-sends PAUSE with the new flag, like the tray menu did.
        app.engine_working = true;
        app.send(Job::Pause { stay: app.stay_paused });
    }
    if toggle_theme {
        app.toggle_theme();
    }
    if let Some(lang) = set_lang {
        app.set_language(lang);
    }
    if updates_toggled {
        app.toggle_updates();
    }
    if updates_check {
        app.request_update_check();
    }
    if open_release {
        win_ffi::open_url(onl_core::update_checker::RELEASES_PAGE);
    }
    if diagnose {
        app.diagnostics_working = true;
        app.diagnostics_message = None;
        app.send(Job::Diagnose);
    }
    if open_folder {
        win_ffi::open_url(&settings::settings_dir().to_string_lossy());
    }
    if open_data {
        if let Some(detail) = &app.diagnostics_detail {
            let folder = std::path::Path::new(detail).parent().map(|p| p.to_string_lossy().to_string());
            if let Some(folder) = folder {
                win_ffi::open_url(&folder);
            }
        }
    }
    if open_wizard {
        app.wizard = Some(WizardState::default());
    }
}
