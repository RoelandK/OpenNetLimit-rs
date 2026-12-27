//! Power watch banner, dialog and poll ticking, ported from `PowerWatchDialog.xaml(.cs)` and
//! the power-watch parts of `MainWindow.xaml(.cs)` / `MainViewModel.cs`.

use crate::app::{Notice, OnlApp};
use crate::localization::{format as tr, text};
use crate::power_watch::{self, PowerWatchAction, PowerWatchDialogState};
use crate::speed;
use crate::ui::{self, compact_button, primary_button};
use crate::worker::Mode;
use eframe::egui::{self, Align, Align2, Layout, Margin, RichText, Stroke};
use onl_core::models::ProcessTrafficInfo;
use std::time::Instant;

/// Whether the power watch can be started from the app list right now (`CanStartPowerWatch`):
/// one app selected while the real service is connected. Demo sample data must never sleep or
/// shut down the PC.
pub fn can_start(app: &OnlApp) -> bool {
    app.backend.mode == Mode::Service && !app.is_demo()
}

pub fn open_dialog(app: &mut OnlApp, process_name: &str) {
    let existing = app
        .power_watch
        .config()
        .filter(|config| config.process_name.eq_ignore_ascii_case(process_name.trim()))
        .cloned();
    app.power_watch_dialog = Some(PowerWatchDialogState::new(
        process_name,
        existing,
        app.speed_unit,
    ));
}

/// The banner above the application list while a watch is running, with Edit and Cancel.
pub fn draw_banner(app: &mut OnlApp, ui: &mut egui::Ui) {
    if !app.power_watch.is_active() {
        return;
    }
    let p = app.palette();
    let lang = app.lang;
    let banner_text = app.power_watch.banner_text(lang);
    let final_warning = app.power_watch.is_final_warning();
    let stroke = if final_warning { p.warning } else { p.accent };
    let mut edit = false;
    let mut cancel = false;
    egui::Frame::new()
        .fill(p.raised)
        .stroke(Stroke::new(1.0, stroke))
        .corner_radius(egui::CornerRadius::same(8))
        .inner_margin(Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui::status_dot(ui, stroke, 14.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(&banner_text)
                            .size(12.5)
                            .color(if final_warning { p.warning } else { p.text }),
                    )
                    .wrap(),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .add(compact_button(text(lang, "PowerWatch_CancelButton")))
                        .on_hover_text(text(lang, "PowerWatch_CancelAutomation"))
                        .clicked()
                    {
                        cancel = true;
                    }
                    if ui
                        .add(compact_button(text(lang, "PowerWatch_EditButton")))
                        .on_hover_text(text(lang, "PowerWatch_EditAutomation"))
                        .clicked()
                    {
                        edit = true;
                    }
                });
            });
        });
    ui.add_space(4.0);
    if cancel {
        app.power_watch.cancel();
    }
    if edit {
        if let Some(config) = app.power_watch.config().cloned() {
            let process_name = config.process_name.clone();
            let unit = app.speed_unit;
            app.power_watch_dialog = Some(PowerWatchDialogState::new(
                &process_name,
                Some(config),
                unit,
            ));
        }
    }
}

/// Called once per poll. The quiet countdown is paused while the service can't see the traffic
/// (disconnected, demo data, or engine paused/stopped), since a transfer still running would look
/// quiet.
pub fn on_poll(app: &mut OnlApp, processes: &[ProcessTrafficInfo]) {
    if !app.power_watch.is_active() || app.power_watch_dialog.is_some() {
        return;
    }
    let live = app.backend.mode == Mode::Service
        && !app.is_demo()
        && app
            .last_status
            .as_ref()
            .is_some_and(|status| status.running && !status.paused);
    if !live {
        app.power_watch.on_service_disconnected();
        return;
    }
    let result = app.power_watch.tick(processes);
    if result.should_restore_from_tray {
        let lang = app.lang;
        if let Some(config) = app.power_watch.config().cloned() {
            if let Some(ctx) = &app.edit_ctx {
                ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
            }
            let body = tr(
                lang,
                "PowerWatch_FinalWarningBody",
                &[
                    &config.process_name,
                    &config.action.display_name(lang),
                    &power_watch::format_countdown(app.power_watch.remaining()),
                ],
            );
            app.set_notice(Notice {
                title: text(lang, "PowerWatch_FinalWarningTitle"),
                body,
                warning: true,
                shown_at: Instant::now(),
            });
        }
    } else if result.should_execute_action {
        let lang = app.lang;
        if let Err(error) = power_watch::execute_power_action(lang, result.action) {
            app.set_notice(Notice {
                title: text(lang, "PowerWatch_FailedTitle"),
                body: error,
                warning: true,
                shown_at: Instant::now(),
            });
        }
    }
}

pub fn show_dialogs(app: &mut OnlApp, ctx: &egui::Context) {
    let Some(mut state) = app.power_watch_dialog.take() else {
        return;
    };
    let p = app.palette();
    let lang = app.lang;
    let unit = state.rate_unit;
    let mut open = true;
    let mut start = false;
    let mut cancel = false;
    egui::Window::new(text(lang, "PowerWatch_DialogTitle"))
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
        .default_width(480.0)
        .frame(ui::card(&p).inner_margin(Margin::same(16)))
        .show(ctx, |ui| {
            ui.set_max_width(480.0);
            ui.add(
                egui::Label::new(
                    RichText::new(tr(lang, "PowerWatch_DialogSubtitle", &[&state.process_name]))
                        .size(11.5)
                        .color(p.muted),
                )
                .wrap(),
            );
            ui.add_space(8.0);
            egui::Grid::new("power_watch_grid")
                .num_columns(2)
                .spacing([12.0, 10.0])
                .show(ui, |ui| {
                    ui.label(RichText::new(text(lang, "PowerWatch_ActionLabel")).color(p.muted));
                    let mut picked = state.action;
                    egui::ComboBox::from_id_salt("power_watch_action")
                        .selected_text(state.action.display_name(lang))
                        .width(200.0)
                        .show_ui(ui, |ui| {
                            for action in PowerWatchAction::ALL {
                                if ui
                                    .selectable_label(
                                        state.action == action,
                                        action.display_name(lang),
                                    )
                                    .clicked()
                                {
                                    picked = action;
                                }
                            }
                        });
                    state.action = picked;
                    ui.end_row();

                    ui.label(RichText::new(text(lang, "PowerWatch_ThresholdLabel")).color(p.muted));
                    ui.horizontal(|ui| {
                        let resp = ui.add(
                            egui::TextEdit::singleline(&mut state.threshold)
                                .id_salt("power_watch_threshold")
                                .desired_width(96.0),
                        );
                        if resp.changed() {
                            state.error = None;
                        }
                        let shows_unit = !speed::says_its_unit(&state.threshold, unit);
                        ui.label(RichText::new(text(lang, unit.label_key())).color(p.muted));
                        let other = speed::in_other_unit(&state.threshold, unit);
                        if !other.is_empty() {
                            let _ = shows_unit;
                            ui.label(RichText::new(format!("= {other}")).size(11.5).color(p.accent));
                        }
                    });
                    ui.end_row();

                    ui.label(RichText::new(text(lang, "PowerWatch_QuietMinutesLabel")).color(p.muted));
                    ui.horizontal(|ui| {
                        let resp = ui.add(
                            egui::TextEdit::singleline(&mut state.quiet_minutes)
                                .id_salt("power_watch_minutes")
                                .desired_width(72.0),
                        );
                        if resp.changed() {
                            state.error = None;
                        }
                        ui.label(RichText::new(text(lang, "PowerWatch_MinutesUnit")).color(p.muted));
                    });
                    ui.end_row();
                });
            ui.add_space(4.0);
            ui.add(
                egui::Label::new(RichText::new(text(lang, "PowerWatch_Hint")).size(11.0).color(p.muted))
                    .wrap(),
            );
            if let Some(key) = state.error {
                ui.add_space(4.0);
                ui.add(
                    egui::Label::new(RichText::new(text(lang, key)).size(12.0).color(p.danger)).wrap(),
                );
            }
            ui.add_space(10.0);
            ui::hline(ui, &p);
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .add(primary_button(&p, text(lang, state.start_label_key())))
                        .clicked()
                    {
                        start = true;
                    }
                    if ui.add(compact_button(text(lang, "Action_Cancel"))).clicked() {
                        cancel = true;
                    }
                });
            });
        });
    if start {
        match state.build_config() {
            Ok(config) => {
                app.power_watch.update(config);
                return;
            }
            Err(err) => {
                state.error = Some(err.key);
                app.power_watch_dialog = Some(state);
                return;
            }
        }
    }
    if open && !cancel {
        app.power_watch_dialog = Some(state);
    }
}

/// Parses a saved watch from this process's command line (`PowerWatchHandOver.FromArguments`).
pub fn arguments_hand_over() -> Option<power_watch::PowerWatchHandOver> {
    let args: Vec<String> = std::env::args().collect();
    power_watch::PowerWatchHandOver::from_arguments(&args)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::power_watch::TransferPowerWatchConfig;

    #[test]
    fn hand_over_arguments_are_parsed_from_process_argv() {
        // Guards the argument helper's contract without touching the real process arguments.
        let args = vec![
            "onl-ui.exe".to_string(),
            "--power-watch".to_string(),
            "Sleep|1048576|180|armed|steam".to_string(),
        ];
        let parsed = crate::power_watch::PowerWatchHandOver::from_arguments(&args).unwrap();
        assert!(parsed.armed);
        assert_eq!(parsed.config.process_name, "steam");
        assert_eq!(parsed.config.action, PowerWatchAction::Sleep);
    }

    #[test]
    fn config_round_trips_through_dialog_state() {
        let existing = TransferPowerWatchConfig {
            process_name: "steam".into(),
            action: PowerWatchAction::Shutdown,
            threshold_bytes_per_second: 64 * 1024,
            quiet_duration: std::time::Duration::from_secs(300),
        };
        let state = PowerWatchDialogState::new("steam", Some(existing.clone()), crate::speed::RateDisplayUnit::BytesPerSecond);
        assert_eq!(state.build_config().unwrap(), existing);
    }
}
