//! The Rules tab: rule list and toolbar, message/undo bar, and the bandwidth alert rules list.

use crate::app::{ImportTextState, OnlApp, RuleEditorState, AlertEditorState, UndoEntry};
use crate::localization::{format as tr, text};
use crate::rules_view;
use crate::speed;
use crate::ui::{self, cell, compact_button, primary_button, section_title, subtitle, subtitle_wrapped};
use crate::worker::Job;
use eframe::egui::{self, Align, Color32, CornerRadius, Frame, Id, Layout, Margin, RichText, ScrollArea, Sense, Stroke, Ui};
use onl_core::models::{BandwidthAlertRule, BandwidthRule};

struct RuleWidths {
    target: f32,
    name: f32,
    action: f32,
    limit: f32,
    schedule: f32,
    network: f32,
    group: f32,
    note: f32,
    quota: f32,
    state: f32,
    show_network: bool,
    show_group: bool,
    show_note: bool,
    show_quota: bool,
}

fn rule_widths(total: f32, any_note: bool) -> RuleWidths {
    let state = 54.0;
    let action = 54.0;
    let name = 112.0;
    let limit = 150.0;
    let schedule = 118.0;
    let network = 84.0;
    let group = 56.0;
    let quota = 112.0;
    let show_note = any_note;
    let note = if show_note { 118.0 } else { 0.0 };
    let show_network = total >= 780.0;
    let show_group = total >= 720.0;
    let show_quota = total >= 660.0;
    let mut fixed = state + action + name + limit + schedule + note;
    if show_network {
        fixed += network;
    }
    if show_group {
        fixed += group;
    }
    if show_quota {
        fixed += quota;
    }
    RuleWidths {
        target: (total - fixed).max(70.0),
        name,
        action,
        limit,
        schedule,
        network,
        group,
        note,
        quota,
        state,
        show_network,
        show_group,
        show_note,
        show_quota,
    }
}

pub fn show(app: &mut OnlApp, ui: &mut Ui) {
    let p = app.palette();
    let lang = app.lang;
    let can_edit = app.can_edit();
    let edit_hint = app.edit_hint();

    let mut add_rule = false;
    let mut edit_rule: Option<BandwidthRule> = None;
    let mut toggle_rule: Option<(BandwidthRule, bool)> = None;
    let mut delete_rule: Option<BandwidthRule> = None;
    let mut add_alert = false;
    let mut edit_alert: Option<BandwidthAlertRule> = None;
    let mut delete_alert: Option<(BandwidthAlertRule, String)> = None;
    let mut undo_clicked = false;
    let mut refresh_clicked = false;
    let mut import_file = false;
    let mut export_file = false;
    let mut export_text = false;
    let mut import_text = false;
    let mut select_rule: Option<uuid::Uuid> = None;
    let mut select_alert: Option<uuid::Uuid> = None;

    let available_h = ui.available_height();
    let alerts_h = (available_h * 0.30).clamp(150.0, 205.0);
    let rules_h = (available_h - alerts_h - 52.0).max(170.0);

    // ----- Rules card ---------------------------------------------------------------------
    ui.allocate_ui_with_layout(egui::vec2(ui.available_width(), rules_h), Layout::top_down(Align::Min), |ui| {
        Frame::new()
            .fill(p.panel)
            .stroke(Stroke::new(1.0, p.border))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(Margin::same(12))
            .show(ui, |ui| {
                ui.set_min_height((rules_h - 24.0).max(120.0));
                ui.set_width(ui.available_width());
                // Title on the left; toolbar on the right: Add rule (primary), Edit, Turn off,
                // Delete, and a More menu with import/export/refresh, as in OpenNetLimit 1.3.1.
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        section_title(ui, &p, &text(lang, "Rules_Title"));
                        subtitle(ui, &p, &text(lang, "Rules_Subtitle"));
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let tip = |resp: egui::Response| -> egui::Response {
                            match &edit_hint {
                                Some(hint) => resp.on_disabled_hover_text(hint.clone()),
                                None => resp,
                            }
                        };
                        let selected_rule = app.selected_rule.and_then(|id| app.rules.iter().find(|r| r.id == id));
                        let can_change = can_edit && selected_rule.is_some();
                        ui.menu_button(
                            RichText::new(format!("{} ▼", text(lang, "Rules_More"))).size(12.5),
                            |ui| {
                                if tip(ui.add_enabled(can_edit, egui::Button::new(text(lang, "Rules_Import")))).clicked() {
                                    import_file = true;
                                    ui.close();
                                }
                                if tip(ui.add_enabled(can_edit, egui::Button::new(text(lang, "Rules_FromText")))).clicked() {
                                    import_text = true;
                                    ui.close();
                                }
                                if tip(ui.add(egui::Button::new(text(lang, "Rules_Export")))).clicked() {
                                    export_file = true;
                                    ui.close();
                                }
                                if tip(ui.add(egui::Button::new(text(lang, "Rules_ToText")))).clicked() {
                                    export_text = true;
                                    ui.close();
                                }
                                ui.separator();
                                if tip(ui.add(egui::Button::new(text(lang, "Rules_Refresh")))).clicked() {
                                    refresh_clicked = true;
                                    ui.close();
                                }
                            },
                        );
                        if tip(ui.add_enabled(can_change, compact_button(text(lang, "Rules_Delete")))).clicked() {
                            if let Some(rule) = selected_rule {
                                delete_rule = Some(rule.clone());
                            }
                        }
                        let toggle_label = text(
                            lang,
                            if selected_rule.is_some_and(|r| !r.enabled) { "Rules_TurnOn" } else { "Rules_TurnOff" },
                        );
                        if tip(ui.add_enabled(can_change, compact_button(toggle_label))).clicked() {
                            if let Some(rule) = selected_rule {
                                toggle_rule = Some((rule.clone(), !rule.enabled));
                            }
                        }
                        if tip(ui.add_enabled(can_change, compact_button(text(lang, "Rules_Edit")))).clicked() {
                            if let Some(rule) = selected_rule {
                                edit_rule = Some(rule.clone());
                            }
                        }
                        if tip(ui.add_enabled(can_edit, primary_button(&p, text(lang, "Rules_Add")))).clicked() {
                            add_rule = true;
                        }
                    });
                });
                ui.add_space(4.0);
                crate::ui::profiles_ui::toolbar(app, ui, can_edit, edit_hint.as_deref());
                ui.add_space(4.0);
                let filter_needle = app.rules_filter.trim().to_lowercase();
                let visible_rules: Vec<usize> = app
                    .rules
                    .iter()
                    .enumerate()
                    .filter(|(_, rule)| rules_view::matches_rule_filter(lang, rule, &filter_needle))
                    .map(|(index, _)| index)
                    .collect();
                ui.horizontal(|ui| {
                    let filter_w = (ui.available_width() * 0.32).clamp(200.0, 320.0);
                    ui.add(
                        egui::TextEdit::singleline(&mut app.rules_filter)
                            .hint_text(text(lang, "Rules_FilterPlaceholder"))
                            .desired_width(filter_w),
                    );
                    if !filter_needle.is_empty() {
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new(tr(lang, "Rules_FilterCount", &[&visible_rules.len().to_string(), &app.rules.len().to_string()]))
                                .size(11.5)
                                .color(p.muted),
                        );
                    }
                });
                ui.add_space(4.0);
                ui::hline(ui, &p);
                ui.add_space(2.0);

                let total_w = (ui.available_width() - 14.0).max(560.0);
                let any_note = app.rules.iter().any(|r| r.note.as_deref().is_some_and(|n| !n.trim().is_empty()));
                let c = rule_widths(total_w, any_note);
                let now = chrono::Utc::now();
                let list_h = ui.available_height().max(80.0);
                ScrollArea::vertical().id_salt("rules_list_scroll").auto_shrink([false, false]).max_height(list_h).show(ui, |ui| {
                    if app.rules_loaded && app.rules.is_empty() {
                        ui.add_space(26.0);
                        ui.vertical_centered(|ui| {
                            let msg = match &app.rules_message {
                                Some((m, true)) => m.resolve(lang),
                                _ => text(lang, "Rules_Empty"),
                            };
                            subtitle_wrapped(ui, &p, &msg);
                        });
                    } else if app.rules_loaded && visible_rules.is_empty() {
                        ui.add_space(26.0);
                        ui.vertical_centered(|ui| {
                            subtitle_wrapped(ui, &p, &text(lang, "Rules_NoMatches"));
                        });
                    } else {
                        // Header
                        Frame::new().fill(p.grid_header).inner_margin(Margin::symmetric(4, 3)).corner_radius(CornerRadius::same(4)).show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 0.0;
                                let header = |ui: &mut Ui, w: f32, key: &str| {
                                    let label = if key.is_empty() { String::new() } else { text(lang, key) };
                                    cell(ui, w, |ui| {
                                        ui.add(egui::Label::new(RichText::new(label).size(11.5).color(p.muted).strong()).truncate());
                                    });
                                };
                                header(ui, c.target, "Column_Program");
                                header(ui, c.name, "Column_Name");
                                header(ui, c.action, "Column_Action");
                                header(ui, c.limit, "Column_Limit");
                                header(ui, c.schedule, "Column_Schedule");
                                if c.show_network {
                                    header(ui, c.network, "Column_Network");
                                }
                                if c.show_group {
                                    header(ui, c.group, "Column_Group");
                                }
                                if c.show_note {
                                    header(ui, c.note, "Rules_ColumnNote");
                                }
                                if c.show_quota {
                                    header(ui, c.quota, "Column_Quota");
                                }
                                header(ui, c.state, "Column_State");
                            });
                        });
                        ui.add_space(2.0);
                        for (vis_index, rule_index) in visible_rules.iter().enumerate() {
                            let rule = &app.rules[*rule_index];
                            let alt = vis_index % 2 == 1;
                            let selected = app.selected_rule == Some(rule.id);
                            let fill = if selected { p.selection } else if alt { p.grid_alt } else { p.grid_bg };
                            let raw_target = rules_view::target_of(lang, rule);
                            let missing = rules_view::program_not_found(rule);
                            let mut target_parts: Vec<String> = vec![raw_target.clone()];
                            if missing {
                                target_parts.push(text(lang, "Rules_ProgramNotFound"));
                            }
                            target_parts.extend(rules_view::rule_hints(lang, rule));
                            let target = target_parts.join(" · ");
                            let target_color = if missing { p.warning } else { p.text };
                            let limit = rules_view::limit_and_priority_of_unit(lang, rule, app.speed_unit);
                            let schedule = rules_view::schedule_of(lang, rule.schedule.as_ref());
                            let network = rules_view::network_of(lang, rule);
                            let group = rule.group_name.clone().unwrap_or_default();
                            let note = rule.note.clone().unwrap_or_default();
                            let quota = rules_view::quota_of(lang, rule.quota.as_ref(), app.quotas.get(&rule.id));
                            let expired = rules_view::is_expired(rule, now);
                            let state = rules_view::state_of_rule(lang, rule, now);
                            let state_color = if expired {
                                p.warning
                            } else if rule.enabled {
                                p.text
                            } else {
                                p.muted
                            };
                            let row = Frame::new()
                                .fill(fill)
                                .inner_margin(Margin::symmetric(4, 4))
                                .corner_radius(CornerRadius::same(4))
                                .show(ui, |ui| {
                                    ui.set_width(total_w);
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = 0.0;
                                        let text_cell = |ui: &mut Ui, w: f32, value: &str, color: Color32| {
                                            cell(ui, w, |ui| {
                                                ui::ellipsis_label(ui, value, color, 12.0);
                                            });
                                        };
                                        text_cell(ui, c.target, &target, target_color);
                                        text_cell(ui, c.name, &rule.name, p.text);
                                        text_cell(ui, c.action, &rules_view::action_name(lang, rule.action), p.text);
                                        text_cell(ui, c.limit, &limit, p.muted);
                                        text_cell(ui, c.schedule, &schedule, p.muted);
                                        if c.show_network {
                                            text_cell(ui, c.network, &network, p.muted);
                                        }
                                        if c.show_group {
                                            text_cell(ui, c.group, &group, p.muted);
                                        }
                                        if c.show_note {
                                            text_cell(ui, c.note, &note, p.muted);
                                        }
                                        if c.show_quota {
                                            text_cell(ui, c.quota, &quota, p.muted);
                                        }
                                        text_cell(ui, c.state, &state, state_color);
                                    });
                                });
                            if selected {
                                // Accent bar on the left edge marks the selected rule, as in 1.3.1.
                                let r = row.response.rect;
                                ui.painter().rect_filled(
                                    egui::Rect::from_min_max(egui::pos2(r.left(), r.top() + 2.0), egui::pos2(r.left() + 2.5, r.bottom() - 2.0)),
                                    CornerRadius::same(1),
                                    p.accent,
                                );
                            }
                            let resp = ui.interact(row.response.rect, Id::new(("rule_row", rule.id)), Sense::click());
                            if resp.clicked() {
                                select_rule = Some(rule.id);
                            }
                            if resp.double_clicked() && can_edit {
                                edit_rule = Some(rule.clone());
                            }
                        }
                    }
                });
            });
    });

    // ----- Message / undo bar ----------------------------------------------------------------
    ui.allocate_ui_with_layout(egui::vec2(ui.available_width(), 34.0), Layout::left_to_right(Align::Center), |ui| {
        if let Some((msg, is_error)) = &app.rules_message {
            let color = if *is_error { p.danger } else { p.muted };
            let resolved = msg.resolve(lang);
            ui.add(egui::Label::new(RichText::new(resolved).size(12.0).color(color)).truncate());
        }
        if app.undo.is_some() && can_edit {
            if ui.add(compact_button(text(lang, "Rules_Undo"))).clicked() {
                undo_clicked = true;
            }
        }
    });

    // ----- Alerts card ----------------------------------------------------------------------
    ui.allocate_ui_with_layout(egui::vec2(ui.available_width(), alerts_h), Layout::top_down(Align::Min), |ui| {
        Frame::new()
            .fill(p.panel)
            .stroke(Stroke::new(1.0, p.border))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(Margin::same(12))
            .show(ui, |ui| {
                ui.set_min_height((alerts_h - 24.0).max(100.0));
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        section_title(ui, &p, &text(lang, "Alerts_Title"));
                        subtitle(ui, &p, &text(lang, "Alerts_Subtitle"));
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let selected_alert = app.selected_alert.and_then(|id| app.alerts.iter().find(|a| a.id == id));
                        let can_change = can_edit && selected_alert.is_some();
                        let mut tip = |resp: egui::Response| -> egui::Response {
                            match &edit_hint {
                                Some(hint) => resp.on_disabled_hover_text(hint.clone()),
                                None => resp,
                            }
                        };
                        if tip(ui.add_enabled(can_change, compact_button(text(lang, "Rules_Delete")))).clicked() {
                            if let Some(alert) = selected_alert {
                                delete_alert = Some((alert.clone(), rules_view::alert_name(lang, alert)));
                            }
                        }
                        if tip(ui.add_enabled(can_change, compact_button(text(lang, "Rules_Edit")))).clicked() {
                            if let Some(alert) = selected_alert {
                                edit_alert = Some(alert.clone());
                            }
                        }
                        if tip(ui.add_enabled(can_edit, compact_button(text(lang, "Alerts_Add")))).clicked() {
                            add_alert = true;
                        }
                    });
                });
                ui.add_space(2.0);
                ui::hline(ui, &p);
                ui.add_space(2.0);
                let total_w = (ui.available_width() - 14.0).max(520.0);
                let state_w = 36.0;
                let dir_w = 104.0;
                let over_w = 84.0;
                let cool_w = 88.0;
                let flex = (total_w - state_w - dir_w - over_w - cool_w - 8.0).max(200.0);
                let name_w = flex * 0.45;
                let target_w = flex - name_w;
                let list_h = ui.available_height().max(60.0);
                ScrollArea::vertical().id_salt("alerts_list_scroll").auto_shrink([false, false]).max_height(list_h).show(ui, |ui| {
                    if app.alerts_loaded && app.alerts.is_empty() {
                        ui.add_space(18.0);
                        ui.vertical_centered(|ui| {
                            subtitle(ui, &p, &text(lang, "Alerts_Empty"));
                        });
                    } else {
                        Frame::new().fill(p.grid_header).inner_margin(Margin::symmetric(4, 3)).corner_radius(CornerRadius::same(4)).show(ui, |ui| {
                            ui.set_width(total_w);
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 0.0;
                                for (w, key) in [
                                    (name_w, "Column_Name"),
                                    (target_w, "Column_Program"),
                                    (dir_w, "Column_Direction"),
                                    (over_w, "Column_Threshold"),
                                    (cool_w, "Column_Cooldown"),
                                    (state_w, "Column_State"),
                                ] {
                                    cell(ui, w, |ui| {
                                        ui.add(egui::Label::new(RichText::new(text(lang, key)).size(11.5).color(p.muted).strong()).truncate());
                                    });
                                }
                            });
                        });
                        ui.add_space(2.0);
                        for (i, alert) in app.alerts.iter().enumerate() {
                            let alt = i % 2 == 1;
                            let selected = app.selected_alert == Some(alert.id);
                            let fill = if selected { p.selection } else if alt { p.grid_alt } else { p.grid_bg };
                            let name = rules_view::alert_name(lang, alert);
                            let target = rules_view::alert_target(lang, alert);
                            let direction = rules_view::direction_name(lang, alert.direction);
                            let threshold = speed::format_rate(alert.threshold_bytes_per_second, app.speed_unit);
                            let cooldown = rules_view::alert_cooldown(lang, alert.cooldown_seconds);
                            let state = rules_view::state_of(lang, alert.enabled);
                            let row = Frame::new()
                                .fill(fill)
                                .inner_margin(Margin::symmetric(4, 4))
                                .corner_radius(CornerRadius::same(4))
                                .show(ui, |ui| {
                                    ui.set_width(total_w);
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = 0.0;
                                        let text_cell = |ui: &mut Ui, w: f32, value: &str, color: Color32| {
                                            cell(ui, w, |ui| {
                                                ui::ellipsis_label(ui, value, color, 12.0);
                                            });
                                        };
                                        text_cell(ui, name_w, &name, p.text);
                                        text_cell(ui, target_w, &target, p.muted);
                                        text_cell(ui, dir_w, &direction, p.text);
                                        text_cell(ui, over_w, &threshold, p.text);
                                        text_cell(ui, cool_w, &cooldown, p.muted);
                                        text_cell(ui, state_w, &state, if alert.enabled { p.text } else { p.muted });
                                    });
                                });
                            if selected {
                                let r = row.response.rect;
                                ui.painter().rect_filled(
                                    egui::Rect::from_min_max(egui::pos2(r.left(), r.top() + 2.0), egui::pos2(r.left() + 2.5, r.bottom() - 2.0)),
                                    CornerRadius::same(1),
                                    p.accent,
                                );
                            }
                            let resp = ui.interact(row.response.rect, Id::new(("alert_row", alert.id)), Sense::click());
                            if resp.clicked() {
                                select_alert = Some(alert.id);
                            }
                            if resp.double_clicked() && can_edit {
                                edit_alert = Some(alert.clone());
                            }
                        }
                    }
                });
            });
    });

    // ----- Apply deferred actions -----------------------------------------------------------
    if let Some(id) = select_rule {
        app.selected_rule = Some(id);
        app.selected_alert = None;
    }
    if let Some(id) = select_alert {
        app.selected_alert = Some(id);
        app.selected_rule = None;
    }
    if add_rule && can_edit {
        app.rule_editor = Some(RuleEditorState::new(None, app.speed_unit));
    }
    if let Some(rule) = edit_rule {
        let id = rule.id;
        app.selected_rule = Some(id);
        app.rule_editor = Some(RuleEditorState::new(Some(rule), app.speed_unit));
    }
    if let Some((rule, enabled)) = toggle_rule {
        let target = rules_view::target_of(lang, &rule);
        app.undo = None;
        app.send(Job::ToggleRule { rule, enabled, target });
    }
    if let Some(rule) = delete_rule {
        let target = rules_view::target_of(lang, &rule);
        let command = format!(
            "ADD_RULE {}",
            serde_json::to_string(&rule).unwrap_or_else(|_| "{}".into())
        );
        app.undo = None;
        app.pending_undo = Some(UndoEntry { command, target, is_alert: false });
        app.send(Job::DeleteRule { rule });
    }
    if add_alert && can_edit {
        app.alert_editor = Some(AlertEditorState::new(None, app.speed_unit));
    }
    if let Some(alert) = edit_alert {
        app.selected_alert = Some(alert.id);
        app.alert_editor = Some(AlertEditorState::new(Some(alert), app.speed_unit));
    }
    if let Some((alert, name)) = delete_alert {
        let command = format!(
            "ADD_ALERT_RULE {}",
            serde_json::to_string(&alert).unwrap_or_else(|_| "{}".into())
        );
        app.undo = None;
        app.pending_undo = Some(UndoEntry { command, target: name.clone(), is_alert: true });
        app.send(Job::DeleteAlert { alert, name });
    }
    if undo_clicked {
        if let Some(entry) = app.undo.take() {
            app.send(Job::Undo { command: entry.command, target: entry.target, is_alert: entry.is_alert });
        }
    }
    if refresh_clicked {
        app.refresh_rules();
    }
    if import_file && can_edit {
        if let Some(path) = rfd::FileDialog::new()
            .set_title(text(lang, "Rules_ImportTitle"))
            .add_filter("JSON", &["json"])
            .pick_file()
        {
            match std::fs::read_to_string(&path) {
                Ok(text) => {
                    let file_name = path
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| path.to_string_lossy().to_string());
                    app.undo = None;
                    app.send(Job::ImportRules { text, file_name });
                }
                Err(e) => {
                    app.rules_message = Some((
                        rules_view::Msg::owned("Rules_FileError", &[e.to_string()]),
                        true,
                    ));
                }
            }
        }
    }
    if export_file {
        if let Some(path) = rfd::FileDialog::new()
            .set_title(text(lang, "Rules_ExportTitle"))
            .add_filter("JSON", &["json"])
            .set_file_name("opennetlimit-rules.json")
            .save_file()
        {
            app.send(Job::ExportRules { path });
        }
    }
    if export_text {
        app.send(Job::ExportRulesText);
    }
    if import_text {
        app.import_text = Some(ImportTextState { text: String::new() });
    }
    let _ = tr;
}
