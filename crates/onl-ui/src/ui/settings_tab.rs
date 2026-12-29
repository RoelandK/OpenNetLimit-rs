//! The Settings tab, laid out like OpenNetLimit 1.3.1: a section list down the left (Display,
//! Engine, Updates, History retention, Service connection, Diagnostics) that jumps to a section
//! and follows along while scrolling, and cards on the right. The Display card holds the theme,
//! language, speed units, text size and the "Speeds on top" window; those choices take effect
//! when Save is selected.

use crate::app::{OnlApp, WizardState};
use crate::engine_pause::paused_detail;
use crate::localization::{format as tr, text, Lang};
use crate::settings;
use crate::speed::RateDisplayUnit;
use crate::ui::{self, compact_button, primary_button, section_title, subtitle, subtitle_wrapped};
use crate::win_ffi;
use crate::worker::{Job, Mode};
use eframe::egui::{self, Align, Color32, Layout, RichText, ScrollArea, Stroke, Ui};
use std::time::Duration;

pub const SECTION_COUNT: usize = 13;

fn section_key(index: usize) -> &'static str {
    match index {
        0 => "Settings_Display",
        1 => "Settings_Engine",
        2 => "Settings_UpdatesTitle",
        3 => "Settings_HistoryRetention",
        4 => "Settings_Service",
        5 => "Settings_Diagnostics",
        6 => "Settings_SectionAutoPause",
        7 => "Settings_SectionMetered",
        8 => "Settings_SectionBackup",
        9 => "Settings_SectionQuality",
        10 => "Settings_SectionAlertsShortcuts",
        11 => "Settings_SectionAdvanced",
        _ => "Settings_SectionVersion",
    }
}

pub fn show(app: &mut OnlApp, ui: &mut Ui) {
    let p = app.palette();
    let lang = app.lang;
    let mut save_clicked = false;
    let mut send_demo: Option<bool> = None;
    let mut reconnect = false;
    let mut pause_clicked = false;
    let mut resume_clicked = false;
    let mut stay_toggled = false;
    let mut updates_toggled = false;
    let mut updates_check = false;
    let mut open_release = false;
    let mut diagnose = false;
    let mut open_folder = false;
    let mut open_wizard = false;
    let mut open_data = false;
    let mut save_history = false;
    let mut scroll_target: Option<usize> = None;

    // ----- Header row: title, saved confirmation, Save ------------------------------------
    ui.horizontal(|ui| {
        section_title(ui, &p, &text(lang, "Settings_Title"));
        if app
            .settings_saved_message
            .is_some_and(|at| at.elapsed() < Duration::from_secs(4))
        {
            ui.label(RichText::new(text(lang, "Settings_Saved")).size(12.0).color(p.success));
        }
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if ui.add(primary_button(&p, text(lang, "Settings_Save"))).clicked() {
                save_clicked = true;
            }
        });
    });
    ui.add_space(8.0);

    let footer_h = 12.0;
    let body_h = (ui.available_height() - footer_h).max(200.0);

    // ----- Section list down the left ------------------------------------------------------
    let nav_w = 176.0;
    ui.horizontal_top(|ui| {
        ui.allocate_ui_with_layout(egui::vec2(nav_w, body_h), Layout::top_down(Align::Min), |ui| {
            ui.set_width(nav_w);
            ui.add_space(4.0);
            for index in 0..SECTION_COUNT {
                let selected = app.settings_active_section == index;
                let label = text(lang, section_key(index));
                let fill = if selected { p.accent_soft } else { Color32::TRANSPARENT };
                let stroke = if selected { Stroke::new(1.0, p.accent) } else { Stroke::NONE };
                let button = egui::Button::new(
                    RichText::new(label)
                        .size(13.0)
                        .strong()
                        .color(if selected { p.accent } else { p.text }),
                )
                .fill(fill)
                .stroke(stroke)
                .min_size(egui::vec2(nav_w - 8.0, 30.0));
                if ui.add(button).clicked() {
                    scroll_target = Some(index);
                    app.settings_active_section = index;
                    // Keep the clicked entry highlighted while the cards scroll to it.
                    app.settings_scroll_until = Some(std::time::Instant::now() + Duration::from_millis(700));
                }
            }
        });
        ui.add_space(10.0);

        // ----- Scrolling cards -----------------------------------------------------------------
        let scroll_w = ui.available_width().max(240.0);
        ui.allocate_ui_with_layout(egui::vec2(scroll_w, body_h), Layout::top_down(Align::Min), |ui| {
            ui.set_width(scroll_w);
            ScrollArea::vertical()
                .id_salt("settings_scroll")
                .auto_shrink([false, false])
                .max_height(body_h)
                .show(ui, |ui| {
                    ui.set_width(scroll_w - 12.0);
                    let mut tops = app.settings_tops;
                    let mut active = 0usize;
                    let clip_top = ui.clip_rect().top();
                    for index in 0..SECTION_COUNT {
                        if index > 0 {
                            ui.add_space(8.0);
                        }
                        let top = ui.cursor().top();
                        tops[index] = top;
                        if top <= clip_top + 40.0 {
                            active = index;
                        }
                        if scroll_target == Some(index) {
                            let rect = egui::Rect::from_min_size(
                                egui::pos2(ui.max_rect().left(), top),
                                egui::vec2(ui.available_width(), 1.0),
                            );
                            ui.scroll_to_rect(rect, Some(Align::TOP));
                        }
                        ui.push_id(("settings_section", index), |ui| match index {
                            0 => display_card(app, ui, &p, lang),
                            1 => engine_card(app, ui, &p, lang, &mut pause_clicked, &mut resume_clicked, &mut stay_toggled),
                            2 => updates_card(
                                app,
                                ui,
                                &p,
                                lang,
                                &mut updates_toggled,
                                &mut updates_check,
                                &mut open_release,
                            ),
                            3 => history_retention_card(app, ui, &p, lang, &mut save_history),
                            4 => service_card(app, ui, &p, lang, &mut send_demo, &mut reconnect),
                            5 => diagnostics_card(
                                app,
                                ui,
                                &p,
                                lang,
                                &mut diagnose,
                                &mut open_folder,
                                &mut open_wizard,
                                &mut open_data,
                            ),
                            6 => crate::ui::service_settings_ui::auto_pause_card(app, ui, &p, lang),
                            7 => crate::ui::service_settings_ui::metered_card(app, ui, &p, lang),
                            8 => crate::ui::service_settings_ui::backup_card(app, ui, &p, lang),
                            9 => crate::ui::quality_ui::quality_card(app, ui, &p, lang),
                            10 => crate::ui::alerts_shortcuts_ui::settings_card(app, ui, &p, lang),
                            11 => crate::ui::url_log_ui::advanced_card(app, ui, &p, lang),
                            _ => version_info_card(ui, &p, lang),
                        });
                    }
                    // The last cards couldn't scroll up to the top of the viewport before: the
                    // scroll area ended right after the backup card, so clicking "Metered
                    // networks" or "Back up and restore" stopped at the anti-cheat card, which
                    // then took the highlight. Leave enough room below the last card for every
                    // section to reach the top.
                    let card_bottom = ui.cursor().top();
                    let last_top = tops[SECTION_COUNT - 1];
                    let trailing = (body_h - (card_bottom - last_top) + 12.0).max(0.0);
                    ui.add_space(trailing);
                    let scroll_latched = app
                        .settings_scroll_until
                        .is_some_and(|until| std::time::Instant::now() < until);
                    if !scroll_latched {
                        app.settings_scroll_until = None;
                    }
                    if scroll_target.is_none() && !scroll_latched {
                        app.settings_active_section = active;
                    }
                    app.settings_tops = tops;
                    ui.add_space(8.0);
                });
        });
    });

    // ----- Apply deferred actions -----------------------------------------------------------
    if save_clicked {
        app.apply_settings_draft();
    }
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
    if updates_toggled {
        app.toggle_updates();
    }
    if updates_check {
        app.request_update_check();
    }
    if open_release {
        app.open_update_dialog();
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
    if save_history {
        app.save_history_retention();
    }
}

// ---------------------------------------------------------------------------------------------
// Display
// ---------------------------------------------------------------------------------------------

fn display_card(app: &mut OnlApp, ui: &mut Ui, p: &ui::Palette, lang: Lang) {
    ui::card(p).show(ui, |ui| {
        ui.set_width(ui.available_width());
        section_title(ui, p, &text(lang, "Settings_Display"));
        subtitle_wrapped(ui, p, &text(lang, "Settings_ApplyOnSave"));
        ui.add_space(6.0);

        // Theme
        ui.horizontal(|ui| {
            let label_w = 150.0;
            ui.allocate_ui_with_layout(egui::vec2(label_w, 24.0), Layout::left_to_right(Align::Center), |ui| {
                ui.label(RichText::new(text(lang, "Settings_Theme")).color(p.muted));
            });
            for option in [settings::Theme::Dark, settings::Theme::Light] {
                let key = if option == settings::Theme::Dark { "Theme_Dark" } else { "Theme_Light" };
                if ui.selectable_label(app.settings_draft.theme == option, text(lang, key)).clicked() {
                    app.settings_draft.theme = option;
                }
            }
        });

        // Language: each listed by its own name, applied on Save.
        ui.horizontal(|ui| {
            ui.allocate_ui_with_layout(egui::vec2(150.0, 24.0), Layout::left_to_right(Align::Center), |ui| {
                ui.label(RichText::new(text(lang, "Settings_Language")).color(p.muted));
            });
            for option in Lang::ALL {
                if ui.selectable_label(app.settings_draft.lang == option, option.native_name()).clicked() {
                    app.settings_draft.lang = option;
                }
            }
        });

        // Speed units: bytes/s vs bits/s everywhere speeds show.
        ui.horizontal(|ui| {
            ui.allocate_ui_with_layout(egui::vec2(150.0, 24.0), Layout::left_to_right(Align::Center), |ui| {
                ui.label(RichText::new(text(lang, "Settings_SpeedUnits")).color(p.muted));
            });
            for (option, key) in [
                (RateDisplayUnit::BytesPerSecond, "Settings_UnitsBytes"),
                (RateDisplayUnit::BitsPerSecond, "Settings_UnitsBits"),
            ] {
                if ui.selectable_label(app.settings_draft.speed_unit == option, text(lang, key)).clicked() {
                    app.settings_draft.speed_unit = option;
                }
            }
        });

        // Text size: Windows default (snapped to the nearest offered size) or a fixed percent.
        let windows_percent = settings::text_size_percent(None, win_ffi::system_text_scale_percent());
        ui.horizontal_wrapped(|ui| {
            ui.allocate_ui_with_layout(egui::vec2(150.0, 24.0), Layout::left_to_right(Align::Center), |ui| {
                ui.label(RichText::new(text(lang, "Settings_TextSize")).color(p.muted));
            });
            let auto_label = tr(lang, "Settings_TextSizeAuto", &[&windows_percent.to_string()]);
            if ui.selectable_label(app.settings_draft.text_size.is_none(), auto_label).clicked() {
                app.settings_draft.text_size = None;
            }
            for size in settings::TEXT_SIZES {
                if ui
                    .selectable_label(app.settings_draft.text_size == Some(size), format!("{size}%"))
                    .clicked()
                {
                    app.settings_draft.text_size = Some(size);
                }
            }
        });
        subtitle_wrapped(ui, p, &text(lang, "Settings_TextSizeHint"));

        ui.add_space(4.0);
        // Small always-on-top speed window.
        ui.checkbox(&mut app.settings_draft.speed_window_open, text(lang, "Settings_SpeedOnTop"))
            .on_hover_text(text(lang, "Settings_SpeedOnTopHint"));
        ui.add_space(2.0);
    });
}

// ---------------------------------------------------------------------------------------------
// Version info
// ---------------------------------------------------------------------------------------------

/// High-level build information and links back to the project, its releases and issues.
fn version_info_card(ui: &mut Ui, p: &ui::Palette, lang: Lang) {
    let version = env!("CARGO_PKG_VERSION");
    let build = if cfg!(debug_assertions) { "Debug" } else { "Release" };
    let arch = std::env::consts::ARCH;
    const PROJECT: &str = "https://github.com/RoelandK/OpenNetLimit-rs";
    const RELEASES: &str = "https://github.com/RoelandK/OpenNetLimit-rs/releases/latest";
    const ISSUES: &str = "https://github.com/RoelandK/OpenNetLimit-rs/issues";
    const PAGE: &str = "https://roelandk.github.io/OpenNetLimit-rs/";
    const MCP: &str = "https://github.com/RoelandK/OpenNetLimit-rs/blob/master/docs/mcp.md";
    const NOTICES: &str =
        "https://github.com/RoelandK/OpenNetLimit-rs/blob/master/THIRD-PARTY-NOTICES.txt";
    const LICENSE: &str = "https://github.com/RoelandK/OpenNetLimit-rs/blob/master/LICENSE";
    const ORIGINAL: &str = "https://github.com/SysAdminDoc/OpenNetLimit";

    ui::card(p).show(ui, |ui| {
        ui.set_width(ui.available_width());
        section_title(ui, p, &text(lang, "Settings_SectionVersion"));
        subtitle_wrapped(ui, p, &text(lang, "Settings_VersionHint"));
        ui.add_space(6.0);

        egui::Grid::new("settings_version_grid")
            .num_columns(2)
            .spacing([14.0, 6.0])
            .show(ui, |ui| {
                let mut row = |label: String, value: String, strong: bool| {
                    ui.label(RichText::new(label).size(12.0).color(p.muted));
                    let mut rich = RichText::new(value).size(12.5).color(p.text);
                    if strong {
                        rich = rich.strong();
                    }
                    ui.add(egui::Label::new(rich).wrap());
                    ui.end_row();
                };
                row(
                    text(lang, "Settings_VersionVersion"),
                    format!("OpenNetLimit-RS {version}"),
                    true,
                );
                row(
                    text(lang, "Settings_VersionBasedOn"),
                    text(lang, "Settings_VersionBasedOnValue"),
                    false,
                );
                row(
                    text(lang, "Settings_VersionBuild"),
                    format!("{build} · {arch} · {}", std::env::consts::OS),
                    false,
                );
                row(text(lang, "Settings_VersionLicense"), text(lang, "Settings_VersionLicenseValue"), false);
                row(
                    text(lang, "Settings_VersionEngine"),
                    text(lang, "Settings_VersionEngineValue"),
                    false,
                );
            });

        ui.add_space(10.0);
        ui::hline(ui, p);
        ui.add_space(8.0);
        ui.label(RichText::new(text(lang, "Settings_VersionLinks")).size(12.0).strong().color(p.text));
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            let mut link = |label: &str, url: &'static str| {
                if ui
                    .add(compact_button(text(lang, label)))
                    .on_hover_text(url)
                    .clicked()
                {
                    win_ffi::open_url(url);
                }
            };
            link("Settings_LinkProjectPage", PAGE);
            link("Settings_LinkSource", PROJECT);
            link("Settings_LinkReleases", RELEASES);
            link("Settings_LinkIssues", ISSUES);
            link("Settings_LinkMcp", MCP);
            link("Settings_LinkNotices", NOTICES);
            link("Settings_LinkLicense", LICENSE);
            link("Settings_LinkOriginal", ORIGINAL);
        });
        ui.add_space(6.0);
        subtitle_wrapped(ui, p, &text(lang, "Settings_VersionFooter"));
    });
}

// ---------------------------------------------------------------------------------------------
// Engine
// ---------------------------------------------------------------------------------------------

fn engine_card(
    app: &mut OnlApp,
    ui: &mut Ui,
    p: &ui::Palette,
    lang: Lang,
    pause_clicked: &mut bool,
    resume_clicked: &mut bool,
    stay_toggled: &mut bool,
) {
    ui::card(p).show(ui, |ui| {
        ui.set_width(ui.available_width());
        section_title(ui, p, &text(lang, "Settings_Engine"));
        subtitle_wrapped(ui, p, &text(lang, "Settings_EngineHint"));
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
                    if let Some(detail) = paused_detail(lang, s) {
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
            if ui.add_enabled(can_control && !paused, primary_button(p, pause_label)).clicked() {
                app.stay_paused = false;
                *stay_toggled = false;
                *pause_clicked = true;
            }
            if ui.add_enabled(can_control && paused, primary_button(p, text(lang, "Settings_Resume"))).clicked() {
                *resume_clicked = true;
            }
            let mut stay = app.stay_paused;
            let stay_resp = ui.add_enabled(paused && can_control, egui::Checkbox::new(&mut stay, text(lang, "Settings_StayPaused")));
            if stay_resp.changed() {
                app.stay_paused = stay;
                *stay_toggled = true;
            }
            if !app.is_demo() && !app.is_admin {
                ui.label(RichText::new(app.t("Menu_AdminRequired")).size(11.5).color(p.warning));
            }
        });
    });
}

// ---------------------------------------------------------------------------------------------
// Updates
// ---------------------------------------------------------------------------------------------

fn updates_card(
    app: &mut OnlApp,
    ui: &mut Ui,
    p: &ui::Palette,
    lang: Lang,
    updates_toggled: &mut bool,
    updates_check: &mut bool,
    open_release: &mut bool,
) {
    ui::card(p).show(ui, |ui| {
        ui.set_width(ui.available_width());
        section_title(ui, p, &text(lang, "Settings_UpdatesTitle"));
        subtitle_wrapped(ui, p, &text(lang, "Settings_UpdateHint"));
        let mut enabled = app.updates_enabled;
        let resp = ui.add_enabled(
            !app.updates_policy_disabled,
            egui::Checkbox::new(&mut enabled, text(lang, "Updates_On")),
        );
        if resp.changed() {
            *updates_toggled = true;
        }
        if app.updates_policy_disabled {
            subtitle(ui, p, "OPENNETLIMIT_NO_UPDATE_CHECK=1");
        }
        ui.horizontal(|ui| {
            if ui
                .add_enabled(app.updates_enabled && !app.updates_working, compact_button(text(lang, "History_Refresh")))
                .clicked()
            {
                *updates_check = true;
            }
            if app.updates_working {
                ui.label(RichText::new(app.t("Settings_Pending")).color(p.warning));
            }
            if let Some(update) = &app.update_available {
                let label = tr(
                    lang,
                    "Update_Available",
                    &[&format!("{}.{}.{}", update.version.major, update.version.minor, update.version.patch)],
                );
                if ui
                    .add(primary_button(p, label))
                    .on_hover_text(text(lang, "Update_Available_OpenHint"))
                    .clicked()
                {
                    *open_release = true;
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
}

// ---------------------------------------------------------------------------------------------
// History retention
// ---------------------------------------------------------------------------------------------

fn retention_combo(
    ui: &mut Ui,
    id_salt: &str,
    lang: Lang,
    choices: &[i32],
    kept: i32,
    enabled: bool,
) -> Option<i32> {
    use crate::history_retention::{choice_label, choice_values};
    let mut picked = None;
    ui.add_enabled_ui(enabled, |ui| {
        egui::ComboBox::from_id_salt(id_salt)
            .selected_text(choice_label(lang, kept))
            .width(180.0)
            .show_ui(ui, |ui| {
                if let Some(values) = choice_values(choices, Some(kept)) {
                    for value in values {
                        if ui
                            .selectable_label(kept == value, choice_label(lang, value))
                            .clicked()
                            && kept != value
                        {
                            picked = Some(value);
                        }
                    }
                }
            });
    });
    picked
}

fn history_retention_card(
    app: &mut OnlApp,
    ui: &mut Ui,
    p: &ui::Palette,
    lang: Lang,
    save_clicked: &mut bool,
) {
    use crate::history_retention::{change_between, current_retention, DAILY_CHOICES, HOURLY_CHOICES};
    ui::card(p).show(ui, |ui| {
        ui.set_width(ui.available_width());
        section_title(ui, p, &text(lang, "Settings_HistoryRetention"));
        subtitle_wrapped(ui, p, &text(lang, "Settings_HistoryHint"));
        ui.add_space(4.0);

        // Prefer the service's HISTORY answer (it has the cleanup times); before it arrives, or
        // from a service that only reports the days in STATUS, show the status values.
        if app.history_retention_draft.is_none() {
            app.history_retention_draft = app.history_retention_current();
        }
        let from_status = match &app.last_status {
            Some(status) => Some((status.stats_hourly_retention_days, status.stats_retention_days)),
            None => None,
        };
        let shown = current_retention(
            app.history_retention.as_ref(),
            from_status.map(|(hourly, _)| hourly),
            from_status.map(|(_, daily)| daily),
        );
        let Some(shown) = shown else {
            ui.label(RichText::new(text(lang, "Settings_HistoryUnknown")).strong().color(p.text));
            if !app.backend.is_demo() {
                subtitle_wrapped(ui, p, &text(lang, "Settings_AutoPauseReadOnly"));
            }
            return;
        };
        let draft = app.history_retention_draft.unwrap_or(shown);
        let can_edit = app.history_retention.as_ref().is_some_and(|_| app.can_edit()) && !app.history_retention_pending;
        let mut next = draft;

        ui.horizontal(|ui| {
            ui.allocate_ui_with_layout(
                egui::vec2(170.0, 24.0),
                Layout::left_to_right(Align::Center),
                |ui| {
                    ui.label(RichText::new(text(lang, "Settings_HistoryHourly")).color(p.muted));
                },
            );
            if let Some(picked) = retention_combo(
                ui,
                "history_hourly_combo",
                lang,
                &HOURLY_CHOICES,
                draft.hourly_days,
                can_edit,
            ) {
                next.hourly_days = picked;
            }
        });
        ui.horizontal(|ui| {
            ui.allocate_ui_with_layout(
                egui::vec2(170.0, 24.0),
                Layout::left_to_right(Align::Center),
                |ui| {
                    ui.label(RichText::new(text(lang, "Settings_HistoryDaily")).color(p.muted));
                },
            );
            if let Some(picked) = retention_combo(
                ui,
                "history_daily_combo",
                lang,
                &DAILY_CHOICES,
                draft.daily_days,
                can_edit,
            ) {
                next.daily_days = picked;
            }
        });
        if next != draft {
            app.history_retention_draft = Some(next);
        }

        let changed = app
            .history_retention
            .as_ref()
            .map(|status| !change_between(status.retention(), next).is_empty())
            .unwrap_or(false);
        ui.horizontal(|ui| {
            if ui
                .add_enabled(
                    can_edit && changed,
                    primary_button(p, text(lang, "Settings_Save")),
                )
                .clicked()
            {
                *save_clicked = true;
            }
            if !can_edit && app.history_retention.is_some() && !app.history_retention_pending {
                ui.label(RichText::new(text(lang, "Settings_AutoPauseReadOnly")).size(11.5).color(p.warning));
            }
            if app.history_retention_pending {
                ui.label(RichText::new(text(lang, "Settings_Pending")).size(11.5).color(p.warning));
            }
        });
        if let Some((message, is_error)) = &app.history_retention_message {
            let color = if *is_error { p.danger } else { p.success };
            ui.add(egui::Label::new(RichText::new(message).size(12.0).color(color)).wrap());
        }
    });
}

// ---------------------------------------------------------------------------------------------
// Service connection
// ---------------------------------------------------------------------------------------------

fn service_card(
    app: &mut OnlApp,
    ui: &mut Ui,
    p: &ui::Palette,
    lang: Lang,
    send_demo: &mut Option<bool>,
    reconnect: &mut bool,
) {
    ui::card(p).show(ui, |ui| {
        ui.set_width(ui.available_width());
        section_title(ui, p, &text(lang, "Settings_Service"));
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
                ui.label(RichText::new(format!("- {detail}")).color(p.muted));
            }
        });
        if app.backend.is_demo() {
            subtitle_wrapped(ui, p, &text(lang, "Demo_ShowingSampleData"));
        } else if app.backend.mode == Mode::Connecting {
            subtitle(ui, p, &text(lang, "Status_ServiceNotRunning_Detail"));
        } else {
            match app.service_installed {
                Some(true) => subtitle(ui, p, &text(lang, "Mode_Administrator")),
                Some(false) => subtitle_wrapped(ui, p, &text(lang, "Status_ServiceNotInstalled_Detail")),
                None => {}
            };
        }
        ui.add_space(4.0);
        let mut forced_demo = app.backend.demo_forced();
        if ui.checkbox(&mut forced_demo, text(lang, "Settings_Demo")).changed() {
            *send_demo = Some(forced_demo);
        }
        ui.horizontal(|ui| {
            if ui.add(compact_button(text(lang, "Settings_Reconnect"))).clicked() {
                *reconnect = true;
            }
            if let Some(detail) = &app.backend.detail {
                if app.backend.is_demo() {
                    ui.label(RichText::new(detail).size(11.5).color(p.muted));
                }
            }
        });
    });
}

// ---------------------------------------------------------------------------------------------
// Diagnostics
// ---------------------------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn diagnostics_card(
    app: &mut OnlApp,
    ui: &mut Ui,
    p: &ui::Palette,
    lang: Lang,
    diagnose: &mut bool,
    open_folder: &mut bool,
    open_wizard: &mut bool,
    open_data: &mut bool,
) {
    ui::card(p).show(ui, |ui| {
        ui.set_width(ui.available_width());
        section_title(ui, p, &text(lang, "Settings_Diagnostics"));
        subtitle_wrapped(ui, p, &text(lang, "Settings_DiagnosticsHint"));
        ui.horizontal(|ui| {
            if ui
                .add_enabled(!app.diagnostics_working, primary_button(p, text(lang, "Diagnose_Button")))
                .on_hover_text(text(lang, "Diagnose_Tooltip"))
                .clicked()
            {
                *diagnose = true;
            }
            if ui.add(compact_button(text(lang, "Settings_OpenDataFolder"))).clicked() {
                *open_folder = true;
            }
            if ui.add(compact_button(text(lang, "Settings_ShowWizard"))).clicked() {
                *open_wizard = true;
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
                    *open_data = true;
                }
            });
        }
    });
}
