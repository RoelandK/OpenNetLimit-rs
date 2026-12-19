//! Overlay windows: Set Bandwidth Limit / Whole-PC Limit dialog, Ask mode prompt, first-run setup
//! wizard, rule/alert editors, JSON text import/export, and transient notices.

use crate::app::{OnlApp, SetLimitKind, WIZARD_STEPS};
use crate::format;
use crate::localization::{format as tr, text};
use crate::process_view;
use crate::rules_view::{self, day_name};
use crate::settings;
use crate::ui::{self, compact_button, eyebrow, primary_button, section_title, subtitle};
use crate::worker::{Job, Mode};
use eframe::egui::{self, Align, Align2, Color32, CornerRadius, Frame, Layout, Margin, RichText, ScrollArea, Stroke, Ui};
use onl_core::models::*;

pub fn show(app: &mut OnlApp, ctx: &egui::Context) {
    draw_set_limit(app, ctx);
    draw_ask_panel(app, ctx);
    draw_rule_editor(app, ctx);
    draw_alert_editor(app, ctx);
    draw_import_text(app, ctx);
    draw_export_text(app, ctx);
    draw_notice(app, ctx);
    draw_wizard(app, ctx);
}

// ---------------------------------------------------------------------------------------------
// Set Bandwidth Limit / Whole-PC Limit dialog
// ---------------------------------------------------------------------------------------------

fn draw_set_limit(app: &mut OnlApp, ctx: &egui::Context) {
    let Some(mut state) = app.set_limit.take() else { return };
    let p = app.palette();
    let lang = app.lang;
    let mut open = true;
    let mut ok = false;
    let mut cancel = false;
    let is_pc = state.kind == SetLimitKind::WholePc;
    let title = text(lang, if is_pc { "PcLimit_Title" } else { "SetLimit_Title" });
    egui::Window::new(title)
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
        .default_width(480.0)
        .frame(ui::card(&p).inner_margin(Margin::same(16)))
        .show(ctx, |ui| {
            ui.set_max_width(480.0);
            subtitle(ui, &p, &text(lang, if is_pc { "PcLimit_Subtitle" } else { "SetLimit_Subtitle" }));
            ui.add_space(6.0);
            ui.add(egui::Label::new(RichText::new(&state.process_label).size(13.5).strong().color(p.text)).wrap());
            if !is_pc && state.services.len() > 1 {
                let mut picked = state.picked_service;
                let selected = state.services.get(picked).cloned().unwrap_or_default();
                egui::ComboBox::from_id_salt("set_limit_service")
                    .selected_text(selected)
                    .width(220.0)
                    .show_ui(ui, |ui| {
                        for (i, service) in state.services.iter().enumerate() {
                            if ui.selectable_label(picked == i, service).clicked() {
                                picked = i;
                            }
                        }
                    });
                state.picked_service = picked;
            }
            if !is_pc {
                if let Some(note) = state.shared_note(lang) {
                    ui.add(egui::Label::new(RichText::new(note).size(11.5).color(p.muted)).wrap());
                }
            }
            ui.add_space(8.0);
            ui::hline(ui, &p);
            ui.add_space(8.0);
            let mut download_changed = false;
            let mut upload_changed = false;
            egui::Grid::new("set_limit_grid").num_columns(3).spacing([10.0, 10.0]).show(ui, |ui| {
                ui.label(RichText::new(text(lang, "SetLimit_DownloadLabel")).color(p.muted));
                download_changed = ui
                    .add(egui::TextEdit::singleline(&mut state.download).desired_width(140.0).horizontal_align(Align::RIGHT))
                    .changed();
                ui.label(RichText::new(text(lang, "RateUnit_Kbps")).color(p.muted));
                ui.end_row();
                ui.label(RichText::new(text(lang, "SetLimit_UploadLabel")).color(p.muted));
                upload_changed = ui
                    .add(egui::TextEdit::singleline(&mut state.upload).desired_width(140.0).horizontal_align(Align::RIGHT))
                    .changed();
                ui.label(RichText::new(text(lang, "RateUnit_Kbps")).color(p.muted));
                ui.end_row();
            });
            if state.track_edits {
                if download_changed {
                    state.download_edited = true;
                }
                if upload_changed {
                    state.upload_edited = true;
                }
            }
            if is_pc {
                ui.add_space(6.0);
                ui.checkbox(&mut state.include_lan, text(lang, "PcLimit_IncludeLan"));
            }
            ui.add_space(6.0);
            let hint = text(lang, if is_pc { "PcLimit_ZeroHint" } else { "SetLimit_ZeroHint" });
            ui.add(egui::Label::new(RichText::new(hint).size(11.5).color(p.muted)).wrap());
            if let Some(err) = &state.error {
                ui.add(egui::Label::new(RichText::new(err).size(12.0).color(p.danger)).wrap());
            }
            ui.add_space(8.0);
            ui::hline(ui, &p);
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                let down_ok = format::parse_kbps(&state.download).is_some();
                let up_ok = format::parse_kbps(&state.upload).is_some();
                ui.label(
                    RichText::new(format!(
                        "↓ {}  ↑ {}",
                        if down_ok { format!("{} KB/s", format::parse_kbps(&state.download).unwrap_or(0)) } else { "?".into() },
                        if up_ok { format!("{} KB/s", format::parse_kbps(&state.upload).unwrap_or(0)) } else { "?".into() }
                    ))
                    .size(11.5)
                    .color(p.muted),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(primary_button(&p, text(lang, "Action_Ok"))).clicked() {
                        ok = true;
                    }
                    if ui.add(compact_button(text(lang, "Action_Cancel"))).clicked() {
                        cancel = true;
                    }
                });
            });
        });

    if ok {
        match (format::parse_kbps(&state.download), format::parse_kbps(&state.upload)) {
            (Some(down), Some(up)) => match state.kind {
                SetLimitKind::Process => {
                    let pid = state.pid.unwrap_or(0);
                    if let Some(row) = app.rows.iter_mut().find(|r| r.pid == pid) {
                        row.revert_limit_text();
                    }
                    app.send(Job::AppSetLimit {
                        pid,
                        process_name: state.process_name.clone(),
                        process_path: state.process_path.clone(),
                        service_name: state.service_name(),
                        down: down * format::BYTES_PER_KB,
                        up: up * format::BYTES_PER_KB,
                    });
                    return;
                }
                SetLimitKind::WholePc => {
                    let change = WholePcLimitChange {
                        download_bytes_per_second: (state.track_edits && state.download_edited).then_some(down * format::BYTES_PER_KB),
                        upload_bytes_per_second: (state.track_edits && state.upload_edited).then_some(up * format::BYTES_PER_KB),
                        include_lan: (state.track_edits && state.include_lan != state.shown_include_lan).then_some(state.include_lan),
                    };
                    if !change.is_empty() {
                        app.send(Job::ChangePcLimit(change));
                    }
                    return;
                }
            },
            _ => {
                state.error = Some(text(lang, "SetLimit_InvalidMessage"));
                app.set_limit = Some(state);
                return;
            }
        }
    }
    if open && !cancel {
        app.set_limit = Some(state);
    }
}

// ---------------------------------------------------------------------------------------------
// Ask mode prompt
// ---------------------------------------------------------------------------------------------

fn draw_ask_panel(app: &mut OnlApp, ctx: &egui::Context) {
    if !app.ask_panel_open || app.ask.pending.is_empty() {
        return;
    }
    let p = app.palette();
    let lang = app.lang;
    if app.ask_index >= app.ask.pending.len() {
        app.ask_index = app.ask.pending.len() - 1;
    }
    let prompt = app.ask.pending[app.ask_index].clone();
    let count = app.ask.pending.len();
    let mut open = true;
    let mut answer: Option<AskAnswer> = None;
    let mut later = false;
    let mut prev = false;
    let mut next = false;
    let mut allow_with_limit = false;

    egui::Window::new(text(lang, "Ask_WindowTitle"))
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .anchor(Align2::RIGHT_BOTTOM, [-16.0, -52.0])
        .default_width(430.0)
        .frame(ui::card(&p).inner_margin(Margin::same(16)))
        .show(ctx, |ui| {
            ui.set_max_width(430.0);
            ui.add(
                egui::Label::new(
                    RichText::new(tr(lang, "Ask_PromptTitle", &[&prompt.process_name]))
                        .size(15.0)
                        .strong()
                        .color(p.text),
                )
                .wrap(),
            );
            if let Some(path) = &prompt.process_path {
                ui.add(egui::Label::new(RichText::new(path).size(11.5).color(p.muted)).wrap());
            }
            ui.add_space(4.0);
            let destination = process_view::ask_destination(&prompt);
            ui.add(
                egui::Label::new(
                    RichText::new(tr(lang, "Ask_PromptDestination", &[&destination, &prompt.protocol.to_uppercase()]))
                        .size(12.5)
                        .color(p.text),
                )
                .wrap(),
            );
            let held_at = prompt.first_attempt_at.with_timezone(&chrono::Local).format("%H:%M:%S").to_string();
            let held_key = if prompt.held_packets == 1 { "Ask_PromptHeldOne" } else { "Ask_PromptHeldMany" };
            ui.label(
                RichText::new(tr(lang, held_key, &[&prompt.held_packets.to_string(), &held_at]))
                    .size(11.5)
                    .color(p.muted),
            );
            ui.add_space(6.0);
            let can_answer = (app.is_admin || app.is_demo()) && !app.ask_answering;
            ui.horizontal_wrapped(|ui| {
                if ui.add_enabled(can_answer, primary_button(&p, text(lang, "Ask_Allow"))).clicked() {
                    answer = Some(AskAnswer { id: prompt.id, choice: AskChoice::Allow, ..AskAnswer::default() });
                }
                if ui
                    .add_enabled(can_answer, compact_button(text(lang, "Ask_AllowOnce")))
                    .on_hover_text(text(lang, "Ask_AllowOnceHint"))
                    .clicked()
                {
                    answer = Some(AskAnswer { id: prompt.id, choice: AskChoice::AllowOnce, ..AskAnswer::default() });
                }
                let block = egui::Button::new(RichText::new(text(lang, "Ask_Block")).size(12.5).color(p.danger))
                    .min_size(egui::vec2(0.0, 24.0));
                if ui.add_enabled(can_answer, block).clicked() {
                    answer = Some(AskAnswer { id: prompt.id, choice: AskChoice::Block, ..AskAnswer::default() });
                }
            });
            ui.add_space(4.0);
            Frame::new()
                .fill(p.raised)
                .stroke(Stroke::new(1.0, p.border))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::same(10))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(text(lang, "Ask_LimitLabel")).size(11.5).color(p.muted));
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("↓").color(p.download));
                        ui.add(egui::TextEdit::singleline(&mut app.ask_download).desired_width(66.0));
                        ui.label(RichText::new("↑").color(p.upload));
                        ui.add(egui::TextEdit::singleline(&mut app.ask_upload).desired_width(66.0));
                        ui.label(RichText::new(text(lang, "RateUnit_Kbps")).size(11.5).color(p.muted));
                        if ui.add_enabled(can_answer, compact_button(text(lang, "Ask_AllowWithLimit"))).clicked() {
                            allow_with_limit = true;
                        }
                    });
                });
            if let Some(err) = &app.ask_error {
                ui.add(egui::Label::new(RichText::new(err).size(12.0).color(p.danger)).wrap());
            }
            if !(app.is_admin || app.is_demo()) {
                ui.label(RichText::new(text(lang, "Ask_AdminRequired")).size(12.0).color(p.warning));
            }
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(app.ask_index > 0, compact_button("<"))
                    .on_hover_text(text(lang, "Ask_Previous"))
                    .clicked()
                {
                    prev = true;
                }
                ui.label(
                    RichText::new(tr(lang, "Ask_PromptPosition", &[&(app.ask_index + 1).to_string(), &count.to_string()]))
                        .size(11.5)
                        .color(p.muted),
                );
                if ui
                    .add_enabled(app.ask_index + 1 < count, compact_button(">"))
                    .on_hover_text(text(lang, "Ask_Next"))
                    .clicked()
                {
                    next = true;
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .add(compact_button(text(lang, "Ask_Later")))
                        .on_hover_text(text(lang, "Ask_LaterHint"))
                        .clicked()
                    {
                        later = true;
                    }
                });
            });
        });

    if !open || later {
        app.ask_panel_open = false;
    }
    if prev && app.ask_index > 0 {
        app.ask_index -= 1;
        app.ask_download.clear();
        app.ask_upload.clear();
        app.ask_error = None;
    }
    if next && app.ask_index + 1 < count {
        app.ask_index += 1;
        app.ask_download.clear();
        app.ask_upload.clear();
        app.ask_error = None;
    }
    if allow_with_limit {
        match process_view::ask_limit_answer(prompt.id, &app.ask_download, &app.ask_upload) {
            Ok(a) => answer = Some(a),
            Err(key) => app.ask_error = Some(text(lang, key)),
        }
    }
    if let Some(a) = answer {
        app.ask_error = None;
        app.ask_answering = true;
        app.send(Job::AnswerAsk(a));
    }
}

// ---------------------------------------------------------------------------------------------
// Rule editor
// ---------------------------------------------------------------------------------------------

fn draw_rule_editor(app: &mut OnlApp, ctx: &egui::Context) {
    let Some(mut state) = app.rule_editor.take() else { return };
    let p = app.palette();
    let lang = app.lang;
    let current_networks: Vec<String> = app
        .last_status
        .as_ref()
        .and_then(|s| s.network.as_ref())
        .map(|n| n.network_names.clone())
        .unwrap_or_default();
    let mut open = true;
    let mut save = false;
    let mut cancel = false;
    let title = text(lang, if state.original.is_none() { "RuleEditor_AddTitle" } else { "RuleEditor_EditTitle" });

    egui::Window::new(title)
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
        .default_width(680.0)
        .frame(ui::card(&p).inner_margin(Margin::same(16)))
        .show(ctx, |ui| {
            ui.set_max_width(680.0);
            subtitle(ui, &p, &text(lang, "RuleEditor_Subtitle"));
            ui.add_space(2.0);
            ScrollArea::vertical().id_salt("rule_editor_scroll").max_height(470.0).auto_shrink([false, true]).show(ui, |ui| {
                let mut browse = false;
                egui::Grid::new("rule_editor_grid").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
                    let lbl = |ui: &mut Ui, key: &str| {
                        ui.label(RichText::new(text(lang, key)).size(12.0).color(p.muted));
                    };
                    let hint = |ui: &mut Ui, key: &str| {
                        ui.add(egui::Label::new(RichText::new(text(lang, key)).size(10.8).color(p.muted)).wrap());
                    };

                    lbl(ui, "RuleEditor_ProgramLabel");
                    ui.add(egui::TextEdit::singleline(&mut state.draft.process_name).desired_width(420.0));
                    ui.end_row();

                    lbl(ui, "RuleEditor_PathLabel");
                    ui.horizontal(|ui| {
                        ui.add(egui::TextEdit::singleline(&mut state.draft.process_path).desired_width(330.0));
                        if ui.add(compact_button(text(lang, "RuleEditor_Browse"))).clicked() {
                            browse = true;
                        }
                    });
                    ui.end_row();

                    ui.label("");
                    hint(ui, "RuleEditor_ProgramHint");
                    ui.end_row();

                    lbl(ui, "RuleEditor_ServiceLabel");
                    ui.add(egui::TextEdit::singleline(&mut state.draft.service_name).desired_width(420.0));
                    ui.end_row();

                    ui.label("");
                    hint(ui, "RuleEditor_ServiceHint");
                    ui.end_row();

                    lbl(ui, "RuleEditor_NameLabel");
                    ui.add(egui::TextEdit::singleline(&mut state.draft.name).desired_width(420.0));
                    ui.end_row();

                    lbl(ui, "RuleEditor_ActionLabel");
                    ui.horizontal(|ui| {
                        egui::ComboBox::from_id_salt("rule_editor_action")
                            .selected_text(rules_view::action_name(lang, state.draft.action))
                            .width(150.0)
                            .show_ui(ui, |ui| {
                                ui.selectable_value(&mut state.draft.action, RuleAction::Limit, text(lang, "Rules_ActionLimit"));
                                ui.selectable_value(&mut state.draft.action, RuleAction::Block, text(lang, "Rules_ActionBlock"));
                                ui.selectable_value(&mut state.draft.action, RuleAction::Allow, text(lang, "Rules_ActionAllow"));
                            });
                        ui.add_space(10.0);
                        ui.label(RichText::new(text(lang, "RuleEditor_PriorityLabel")).size(12.0).color(p.muted))
                            .on_hover_text(text(lang, "RuleEditor_PriorityHint"));
                        ui.add_enabled_ui(state.draft.action != RuleAction::Block, |ui| {
                            egui::ComboBox::from_id_salt("rule_editor_priority")
                                .selected_text(rules_view::priority_name(lang, state.draft.traffic_priority))
                                .width(110.0)
                                .show_ui(ui, |ui| {
                                    for option in [TrafficPriority::Low, TrafficPriority::Normal, TrafficPriority::High] {
                                        ui.selectable_value(&mut state.draft.traffic_priority, option, rules_view::priority_name(lang, option));
                                    }
                                });
                        });
                    });
                    ui.end_row();

                    lbl(ui, "RuleEditor_SpeedLabel");
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(text(lang, "RuleEditor_DownloadLabel")).size(12.0).color(p.muted));
                        ui.add(egui::TextEdit::singleline(&mut state.draft.download_kbps).desired_width(76.0));
                        ui.label(RichText::new(text(lang, "RateUnit_Kbps")).size(12.0).color(p.muted));
                        ui.add_space(8.0);
                        ui.label(RichText::new(text(lang, "RuleEditor_UploadLabel")).size(12.0).color(p.muted));
                        ui.add(egui::TextEdit::singleline(&mut state.draft.upload_kbps).desired_width(76.0));
                        ui.label(RichText::new(text(lang, "RateUnit_Kbps")).size(12.0).color(p.muted));
                    });
                    ui.end_row();

                    ui.label("");
                    hint(ui, "RuleEditor_ZeroHint");
                    ui.end_row();

                    lbl(ui, "RuleEditor_HoursLabel");
                    ui.horizontal(|ui| {
                        ui.add(egui::TextEdit::singleline(&mut state.draft.schedule_start).desired_width(72.0).hint_text("09:00"));
                        ui.label(RichText::new(text(lang, "RuleEditor_To")).size(12.0).color(p.muted));
                        ui.add(egui::TextEdit::singleline(&mut state.draft.schedule_end).desired_width(72.0).hint_text("17:00"));
                    });
                    ui.end_row();

                    lbl(ui, "RuleEditor_DaysLabel");
                    ui.horizontal_wrapped(|ui| {
                        for i in 0..7 {
                            ui.checkbox(&mut state.draft.days[i], day_name(lang, i));
                        }
                    });
                    ui.end_row();

                    ui.label("");
                    hint(ui, "RuleEditor_ScheduleHint");
                    ui.end_row();

                    lbl(ui, "RuleEditor_NetworkLabel");
                    ui.checkbox(&mut state.draft.metered_only, text(lang, "RuleEditor_MeteredOnly"))
                        .on_hover_text(text(lang, "RuleEditor_MeteredHint"));
                    ui.end_row();

                    lbl(ui, "RuleEditor_NetworksLabel");
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::multiline(&mut state.draft.network_names)
                                .desired_width(330.0)
                                .desired_rows(3),
                        );
                        if ui
                            .add_enabled(!current_networks.is_empty(), compact_button(text(lang, "RuleEditor_AddNetwork")))
                            .clicked()
                        {
                            state.draft.network_names = rules_view::add_networks(&state.draft.network_names, &current_networks);
                        }
                    });
                    ui.end_row();

                    ui.label("");
                    hint(ui, "RuleEditor_NetworkHint");
                    ui.end_row();

                    lbl(ui, "RuleEditor_GroupLabel");
                    ui.horizontal(|ui| {
                        ui.add(egui::TextEdit::singleline(&mut state.draft.group_name).desired_width(180.0));
                        ui.add_space(10.0);
                        ui.checkbox(&mut state.draft.enabled, text(lang, "RuleEditor_Enabled"));
                    });
                    ui.end_row();

                    ui.label("");
                    ui.add(egui::Label::new(RichText::new("—").color(p.border)));
                    ui.end_row();

                    lbl(ui, "RuleEditor_QuotaCheck");
                    ui.checkbox(&mut state.draft.has_quota, RichText::new(text(lang, "RuleEditor_QuotaCheck")).strong());
                    ui.end_row();

                    if state.draft.has_quota {
                        lbl(ui, "RuleEditor_QuotaLabel");
                        ui.horizontal(|ui| {
                            ui.add(egui::TextEdit::singleline(&mut state.draft.quota_megabytes).desired_width(88.0));
                            ui.label(RichText::new(text(lang, "RateUnit_MB")).size(12.0).color(p.muted));
                            egui::ComboBox::from_id_salt("rule_editor_quota_period")
                                .selected_text(text(
                                    lang,
                                    match state.draft.quota_period {
                                        QuotaPeriod::Daily => "RuleEditor_PeriodDaily",
                                        QuotaPeriod::Weekly => "RuleEditor_PeriodWeekly",
                                        QuotaPeriod::Monthly => "RuleEditor_PeriodMonthly",
                                    },
                                ))
                                .width(120.0)
                                .show_ui(ui, |ui| {
                                    ui.selectable_value(&mut state.draft.quota_period, QuotaPeriod::Daily, text(lang, "RuleEditor_PeriodDaily"));
                                    ui.selectable_value(&mut state.draft.quota_period, QuotaPeriod::Weekly, text(lang, "RuleEditor_PeriodWeekly"));
                                    ui.selectable_value(&mut state.draft.quota_period, QuotaPeriod::Monthly, text(lang, "RuleEditor_PeriodMonthly"));
                                });
                        });
                        ui.end_row();

                        lbl(ui, "RuleEditor_WhenUsedUp");
                        ui.horizontal(|ui| {
                            egui::ComboBox::from_id_salt("rule_editor_quota_action")
                                .selected_text(text(
                                    lang,
                                    match state.draft.quota_action {
                                        QuotaAction::Throttle => "RuleEditor_QuotaThrottle",
                                        QuotaAction::Block => "RuleEditor_QuotaBlock",
                                        QuotaAction::WarnOnly => "RuleEditor_QuotaWarn",
                                    },
                                ))
                                .width(160.0)
                                .show_ui(ui, |ui| {
                                    ui.selectable_value(&mut state.draft.quota_action, QuotaAction::Throttle, text(lang, "RuleEditor_QuotaThrottle"));
                                    ui.selectable_value(&mut state.draft.quota_action, QuotaAction::Block, text(lang, "RuleEditor_QuotaBlock"));
                                    ui.selectable_value(&mut state.draft.quota_action, QuotaAction::WarnOnly, text(lang, "RuleEditor_QuotaWarn"));
                                });
                            if state.draft.quota_action == QuotaAction::Throttle {
                                ui.label(RichText::new(text(lang, "RuleEditor_SlowTo")).size(12.0).color(p.muted));
                                ui.add(egui::TextEdit::singleline(&mut state.draft.throttle_kbps).desired_width(72.0));
                                ui.label(RichText::new(text(lang, "RateUnit_Kbps")).size(12.0).color(p.muted));
                            }
                        });
                        ui.end_row();
                    }
                });
                if browse {
                    if let Some(path) = rfd::FileDialog::new()
                        .set_title(text(lang, "RuleEditor_Browse"))
                        .add_filter("Programs", &["exe"])
                        .pick_file()
                    {
                        state.draft.process_path = path.to_string_lossy().to_string();
                    }
                }
            });
            ui.add_space(6.0);
            ui::hline(ui, &p);
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if let Some((key, _field)) = state.error {
                    let message = text(lang, key);
                    let avail = (ui.available_width() - 190.0).max(120.0);
                    ui.allocate_ui_with_layout(egui::vec2(avail, 24.0), Layout::left_to_right(Align::Center), |ui| {
                        ui.add(egui::Label::new(RichText::new(message).size(12.0).color(p.danger)).truncate());
                    });
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(primary_button(&p, text(lang, "Action_Save"))).clicked() {
                        save = true;
                    }
                    if ui.add(compact_button(text(lang, "Action_Cancel"))).clicked() {
                        cancel = true;
                    }
                });
            });
        });

    if cancel {
        return;
    }
    if save {
        match state.draft.build(state.original.as_ref()) {
            Ok(rule) => {
                let is_new = state.original.is_none();
                app.undo = None;
                app.send(Job::SaveRule { rule, is_new });
                return;
            }
            Err((key, field)) => {
                state.error = Some((key, field));
            }
        }
    }
    if open {
        app.rule_editor = Some(state);
    }
}

// ---------------------------------------------------------------------------------------------
// Alert editor
// ---------------------------------------------------------------------------------------------

fn draw_alert_editor(app: &mut OnlApp, ctx: &egui::Context) {
    let Some(mut state) = app.alert_editor.take() else { return };
    let p = app.palette();
    let lang = app.lang;
    let mut open = true;
    let mut save = false;
    let mut cancel = false;
    let title = text(lang, if state.original.is_none() { "AlertEditor_AddTitle" } else { "AlertEditor_EditTitle" });
    let mut browse = false;

    egui::Window::new(title)
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
        .default_width(560.0)
        .frame(ui::card(&p).inner_margin(Margin::same(16)))
        .show(ctx, |ui| {
            ui.set_max_width(560.0);
            subtitle(ui, &p, &text(lang, "AlertEditor_Subtitle"));
            ui.add_space(4.0);
            egui::Grid::new("alert_editor_grid").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
                let lbl = |ui: &mut Ui, key: &str| {
                    ui.label(RichText::new(text(lang, key)).size(12.0).color(p.muted));
                };
                lbl(ui, "RuleEditor_ProgramLabel");
                ui.add(egui::TextEdit::singleline(&mut state.draft.process_name).desired_width(380.0));
                ui.end_row();

                lbl(ui, "RuleEditor_PathLabel");
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut state.draft.process_path).desired_width(290.0));
                    if ui.add(compact_button(text(lang, "RuleEditor_Browse"))).clicked() {
                        browse = true;
                    }
                });
                ui.end_row();

                ui.label("");
                ui.add(egui::Label::new(RichText::new(text(lang, "AlertEditor_ProgramHint")).size(10.8).color(p.muted)).wrap());
                ui.end_row();

                lbl(ui, "RuleEditor_NameLabel");
                ui.add(egui::TextEdit::singleline(&mut state.draft.name).desired_width(380.0));
                ui.end_row();

                lbl(ui, "AlertEditor_DirectionLabel");
                egui::ComboBox::from_id_salt("alert_editor_direction")
                    .selected_text(rules_view::direction_name(lang, state.draft.direction))
                    .width(200.0)
                    .show_ui(ui, |ui| {
                        for option in [RuleDirection::Both, RuleDirection::Download, RuleDirection::Upload] {
                            ui.selectable_value(&mut state.draft.direction, option, rules_view::direction_name(lang, option));
                        }
                    });
                ui.end_row();

                lbl(ui, "AlertEditor_ThresholdLabel");
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut state.draft.threshold_kbps).desired_width(120.0));
                    ui.label(RichText::new(text(lang, "RateUnit_Kbps")).size(12.0).color(p.muted));
                });
                ui.end_row();

                lbl(ui, "AlertEditor_CooldownLabel");
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut state.draft.cooldown_minutes).desired_width(120.0));
                    ui.label(RichText::new(text(lang, "AlertEditor_Minutes")).size(12.0).color(p.muted));
                });
                ui.end_row();

                ui.label("");
                ui.checkbox(&mut state.draft.enabled, text(lang, "RuleEditor_Enabled"));
                ui.end_row();
            });
            if let Some(key) = state.error {
                ui.add(egui::Label::new(RichText::new(text(lang, key)).size(12.0).color(p.danger)).wrap());
            }
            ui.add_space(6.0);
            ui::hline(ui, &p);
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(primary_button(&p, text(lang, "Action_Save"))).clicked() {
                        save = true;
                    }
                    if ui.add(compact_button(text(lang, "Action_Cancel"))).clicked() {
                        cancel = true;
                    }
                });
            });
        });

    if browse {
        if let Some(path) = rfd::FileDialog::new()
            .set_title(text(lang, "RuleEditor_Browse"))
            .add_filter("Programs", &["exe"])
            .pick_file()
        {
            state.draft.process_path = path.to_string_lossy().to_string();
        }
    }
    if cancel {
        return;
    }
    if save {
        match state.draft.build(state.original.as_ref()) {
            Ok(alert) => {
                let is_new = state.original.is_none();
                app.undo = None;
                app.send(Job::SaveAlert { alert, is_new });
                return;
            }
            Err(key) => state.error = Some(key),
        }
    }
    if open {
        app.alert_editor = Some(state);
    }
}

// ---------------------------------------------------------------------------------------------
// Import / export as JSON text
// ---------------------------------------------------------------------------------------------

fn draw_import_text(app: &mut OnlApp, ctx: &egui::Context) {
    let Some(mut state) = app.import_text.take() else { return };
    let p = app.palette();
    let lang = app.lang;
    let mut open = true;
    let mut do_import = false;
    let mut cancel = false;
    egui::Window::new(text(lang, "Rules_ImportTextTitle"))
        .open(&mut open)
        .collapsible(false)
        .resizable(true)
        .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
        .default_width(560.0)
        .frame(ui::card(&p).inner_margin(Margin::same(16)))
        .show(ctx, |ui| {
            ui.set_max_width(560.0);
            ui.add(
                egui::Label::new(
                    RichText::new(text(lang, "Rules_ImportNotList")).size(11.5).color(p.muted),
                )
                .wrap(),
            );
            ui.add(
                egui::TextEdit::multiline(&mut state.text)
                    .desired_rows(12)
                    .desired_width(f32::INFINITY)
                    .code_editor()
                    .hint_text(r#"[{"processName":"steam","action":0,"downloadBytesPerSecond":1048576}]"#),
            );
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add_enabled(!state.text.trim().is_empty() && app.can_edit(), primary_button(&p, text(lang, "Action_Import"))).clicked() {
                        do_import = true;
                    }
                    if ui.add(compact_button(text(lang, "Action_Cancel"))).clicked() {
                        cancel = true;
                    }
                });
            });
        });
    if do_import {
        let file_name = text(lang, "Rules_ImportTextTitle");
        app.undo = None;
        app.send(Job::ImportRules { text: state.text, file_name });
        return;
    }
    if open && !cancel {
        app.import_text = Some(state);
    }
}

fn draw_export_text(app: &mut OnlApp, ctx: &egui::Context) {
    let Some(state) = app.export_text.take() else { return };
    let p = app.palette();
    let lang = app.lang;
    let mut open = true;
    let mut copy = false;
    let mut close = false;
    let mut shown = state.text.clone();
    egui::Window::new(text(lang, "Rules_ExportTextTitle"))
        .open(&mut open)
        .collapsible(false)
        .resizable(true)
        .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
        .default_width(560.0)
        .frame(ui::card(&p).inner_margin(Margin::same(16)))
        .show(ctx, |ui| {
            ui.set_max_width(560.0);
            ui.add(
                egui::TextEdit::multiline(&mut shown)
                    .desired_rows(14)
                    .desired_width(f32::INFINITY)
                    .code_editor(),
            );
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                if ui.add(primary_button(&p, text(lang, "Action_Copy"))).clicked() {
                    copy = true;
                }
                if ui.add(compact_button(text(lang, "Rules_Export"))).clicked() {
                    if let Some(path) = rfd::FileDialog::new()
                        .set_title(text(lang, "FileDialog_RulesExport"))
                        .add_filter("JSON", &["json"])
                        .set_file_name("opennetlimit-rules.json")
                        .save_file()
                    {
                        app.send(Job::ExportRules { path });
                    }
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(compact_button(text(lang, "Action_Close"))).clicked() {
                        close = true;
                    }
                });
            });
        });
    if copy {
        ctx.copy_text(state.text.clone());
    }
    if open && !close {
        app.export_text = Some(state);
    }
}

// ---------------------------------------------------------------------------------------------
// Transient notice
// ---------------------------------------------------------------------------------------------

fn draw_notice(app: &mut OnlApp, ctx: &egui::Context) {
    let Some(notice) = app.notice.clone() else { return };
    let p = app.palette();
    let mut close = false;
    egui::Window::new("notice")
        .title_bar(false)
        .collapsible(false)
        .resizable(false)
        .anchor(Align2::RIGHT_TOP, [-16.0, 108.0])
        .default_width(360.0)
        .frame(
            ui::card(&p)
                .stroke(Stroke::new(1.0, if notice.warning { p.warning } else { p.accent }))
                .inner_margin(Margin::same(12)),
        )
        .show(ctx, |ui| {
            ui.set_max_width(360.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new(if notice.warning { "!" } else { "i" }).strong().color(if notice.warning { p.warning } else { p.accent }));
                ui.add(egui::Label::new(RichText::new(&notice.title).strong().color(p.text)).truncate());
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(compact_button("x")).clicked() {
                        close = true;
                    }
                });
            });
            ui.add(egui::Label::new(RichText::new(&notice.body).size(12.0).color(p.text)).wrap());
        });
    if close {
        app.notice = None;
    }
}

// ---------------------------------------------------------------------------------------------
// First-run setup wizard
// ---------------------------------------------------------------------------------------------

fn draw_wizard(app: &mut OnlApp, ctx: &egui::Context) {
    let Some(mut state) = app.wizard.take() else { return };
    let p = app.palette();
    let lang = app.lang;
    let mut open = true;
    let mut next = false;
    let mut back = false;
    let mut skip = false;

    egui::Window::new(text(lang, "Setup_Title"))
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
        .default_width(580.0)
        .frame(ui::card(&p).inner_margin(Margin::same(18)))
        .show(ctx, |ui| {
            ui.set_max_width(580.0);
            ui.horizontal(|ui| {
                for (i, key) in ["Setup_StepWelcome", "Setup_StepRequirements", "Setup_StepReady"].iter().enumerate() {
                    let selected = state.step == i;
                    let fill = if selected { p.accent_soft } else { Color32::TRANSPARENT };
                    Frame::new()
                        .fill(fill)
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(Margin::symmetric(8, 4))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(text(lang, key))
                                    .size(11.5)
                                    .strong()
                                    .color(if selected { p.accent } else { p.muted }),
                            );
                        });
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let step_key = ["Setup_StepOneOfThree", "Setup_StepTwoOfThree", "Setup_StepThreeOfThree"]
                        [state.step.min(WIZARD_STEPS - 1)];
                    eyebrow(ui, &p, &text(lang, step_key));
                });
            });
            ui.add_space(8.0);
            ui::hline(ui, &p);
            ui.add_space(12.0);
            match state.step {
                0 => {
                    section_title(ui, &p, &text(lang, "Setup_WelcomeTitle"));
                    ui.add_space(6.0);
                    ui.add(egui::Label::new(RichText::new(text(lang, "Setup_WelcomeBody")).size(13.0).color(p.text)).wrap());
                    ui.add_space(8.0);
                    Frame::new()
                        .fill(p.raised)
                        .stroke(Stroke::new(1.0, p.border))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::same(12))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.label(RichText::new(text(lang, "Setup_WelcomeCardTitle")).strong().color(p.text));
                            ui.add_space(3.0);
                            ui.add(egui::Label::new(RichText::new(text(lang, "Setup_WelcomeHint")).size(12.0).color(p.muted)).wrap());
                        });
                    ui.add_space(8.0);
                    ui.label(RichText::new(text(lang, "Setup_LocalNote")).size(11.5).color(p.muted));
                }
                1 => {
                    section_title(ui, &p, &text(lang, "Setup_RequirementsTitle"));
                    ui.add_space(8.0);
                    for key in [
                        "Setup_RequirementsPrivileges",
                        "Setup_RequirementsService",
                        "Setup_RequirementsAntivirus",
                        "Setup_RequirementsStorage",
                    ] {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new("•").color(p.accent));
                            ui.add(egui::Label::new(RichText::new(text(lang, key)).size(12.5).color(p.text)).wrap());
                        });
                        ui.add_space(5.0);
                    }
                }
                _ => {
                    section_title(ui, &p, &text(lang, "Setup_ReadyTitle"));
                    ui.add_space(6.0);
                    ui.add(egui::Label::new(RichText::new(text(lang, "Setup_ReadyBodyPrimary")).size(13.0).color(p.text)).wrap());
                    ui.add_space(6.0);
                    ui.add(egui::Label::new(RichText::new(text(lang, "Setup_ReadyBodySecondary")).size(12.5).color(p.muted)).wrap());
                    ui.add_space(8.0);
                    ui.label(RichText::new(text(lang, "Setup_ReadyHint")).size(12.0).color(p.accent));
                }
            }
            ui.add_space(14.0);
            ui::hline(ui, &p);
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.add(compact_button(text(lang, "Action_Skip"))).clicked() {
                    skip = true;
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let next_key = if state.step + 1 >= WIZARD_STEPS { "Action_Finish" } else { "Action_Next" };
                    if ui.add(primary_button(&p, text(lang, next_key))).clicked() {
                        next = true;
                    }
                    if ui.add_enabled(state.step > 0, compact_button(text(lang, "Action_Back"))).clicked() {
                        back = true;
                    }
                });
            });
        });

    if skip || (next && state.step + 1 >= WIZARD_STEPS) {
        settings::mark_setup_complete();
        if app.backend.mode == Mode::Connecting {
            app.send(Job::Connect);
        }
        return;
    }
    if next {
        state.step = (state.step + 1).min(WIZARD_STEPS - 1);
    }
    if back {
        state.step = state.step.saturating_sub(1);
    }
    if open || next || back {
        app.wizard = Some(state);
    }
}


