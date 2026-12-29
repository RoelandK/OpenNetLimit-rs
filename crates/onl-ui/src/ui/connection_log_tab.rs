//! The Connection log tab: persisted connection events and host traffic history, plus the port
//! lookup dialog entry. The event table is ported from `MainWindow.xaml` ConnectionLog tab and
//! `ViewModels/ConnectionLogViewModel.cs`.

use crate::app::OnlApp;
use crate::connection_log::{matches_filter, ConnectionLogActionFilter, ConnectionLogView};
use crate::localization::{text, Lang};
use crate::ui::{self, cell, compact_button, section_title, subtitle_wrapped};
use eframe::egui::{self, Align, CornerRadius, Frame, Layout, Margin, RichText, ScrollArea, Stroke, Ui};
use onl_core::format_bytes;

fn header_label(ui: &mut Ui, p: &ui::Palette, width: f32, label: String) {
    cell(ui, width, |ui| {
        ui.add(egui::Label::new(RichText::new(label).size(11.5).color(p.muted).strong()).truncate());
    });
}

fn local_seen(at: chrono::DateTime<chrono::Utc>) -> String {
    at.with_timezone(&chrono::Local).format("%m-%d %H:%M").to_string()
}

pub fn show(app: &mut OnlApp, ui: &mut Ui) {
    let p = app.palette();
    let lang = app.lang;
    let connected = app.list_connected();
    let mut refresh_clicked = false;
    let mut copy_clicked = false;
    let mut clear_clicked = false;
    let mut open_ports = false;
    let mut open_ip_names = false;
    let mut toggle_index: Option<usize> = None;
    let mut toggle_host: Option<String> = None;
    let mut view_switch: Option<ConnectionLogView> = None;
    let mut days_switch: Option<i32> = None;
    let mut toggle_url_logging: Option<bool> = None;
    let view = app.connection_log_view;
    let events_view = view == ConnectionLogView::Events;
    let hosts_view = view == ConnectionLogView::Hosts;
    let urls_view = view == ConnectionLogView::Urls;

    // ----- Header card: title, view/range switch, search, filters, actions ---------------------
    ui::card(&p).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                section_title(ui, &p, &text(lang, "ConnLog_Title"));
                subtitle_wrapped(ui, &p, &text(lang, "ConnLog_Subtitle"));
                if events_view {
                    if let Some(message) = &app.connection_log.status_message {
                        let color = if app.connection_log.status_message_is_error { p.danger } else { p.muted };
                        ui.add(egui::Label::new(RichText::new(message).size(12.0).color(color)).wrap());
                    }
                } else if hosts_view {
                    if let Some(message) = &app.host_history.error {
                        ui.add(egui::Label::new(RichText::new(message).size(12.0).color(p.danger)).wrap());
                    }
                } else if urls_view {
                    let mut enabled = app.url_log.enabled;
                    ui.horizontal(|ui| {
                        if ui
                            .checkbox(&mut enabled, text(lang, "UrlLog_Toggle"))
                            .on_hover_text(text(lang, "UrlLog_Hint"))
                            .changed()
                        {
                            toggle_url_logging = Some(enabled);
                        }
                        if let Some((message, is_error)) = &app.url_log.message {
                            ui.label(
                                RichText::new(message)
                                    .size(12.0)
                                    .color(if *is_error { p.danger } else { p.muted }),
                            );
                        }
                    });
                    if let Some(error) = &app.url_log.error {
                        ui.add(egui::Label::new(RichText::new(error).size(12.0).color(p.danger)).wrap());
                    }
                }
                ui.horizontal(|ui| {
                    for candidate in ConnectionLogView::ALL {
                        let selected = view == candidate;
                        if ui
                            .selectable_label(selected, text(lang, candidate.label_key()))
                            .clicked()
                            && !selected
                        {
                            view_switch = Some(candidate);
                        }
                    }
                    ui.add_space(10.0);
                    for (days, key) in [
                        (1, "ConnLog_Last24Hours"),
                        (7, "ConnLog_Last7Days"),
                    ] {
                        let selected = app.connection_log_days == days;
                        if ui.selectable_label(selected, text(lang, key)).clicked() && !selected {
                            days_switch = Some(days);
                        }
                    }
                });
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let busy = if events_view {
                    app.connection_log_pending
                } else if hosts_view {
                    app.host_history_pending
                } else {
                    app.url_log.loading || app.url_log.pending
                };
                let refresh = ui.add_enabled(!busy, compact_button(text(lang, "History_Refresh")));
                if refresh.clicked() {
                    refresh_clicked = true;
                }
                if events_view {
                    let can_clear = app.connection_log.can_clear();
                    let clear = ui
                        .add_enabled(can_clear, compact_button(text(lang, "ConnLog_Clear")))
                        .on_hover_text(text(lang, "ConnLog_ClearHint"))
                        .on_disabled_hover_text(text(lang, "ConnLog_ClearHint"));
                    if clear.clicked() {
                        clear_clicked = true;
                    }
                    let can_copy = app.connection_log.can_copy(lang);
                    let copy = ui
                        .add_enabled(can_copy, compact_button(text(lang, "ConnLog_Copy")))
                        .on_hover_text(text(lang, "ConnLog_CopyHint"))
                        .on_disabled_hover_text(text(lang, "ConnLog_CopyHint"));
                    if copy.clicked() {
                        copy_clicked = true;
                    }
                } else if urls_view {
                    let can_clear = !app.url_log.entries.is_empty();
                    if ui
                        .add_enabled(can_clear, compact_button(text(lang, "UrlLog_Clear")))
                        .clicked()
                    {
                        clear_clicked = true;
                    }
                }
                if ui
                    .add(compact_button(text(lang, "ConnLog_IpNames")))
                    .on_hover_text(text(lang, "ConnLog_IpNamesHint"))
                    .clicked()
                {
                    open_ip_names = true;
                }
                if ui
                    .add(compact_button(text(lang, "ConnLog_PortLookup")))
                    .on_hover_text(text(lang, "ConnLog_PortLookupHint"))
                    .clicked()
                {
                    open_ports = true;
                }
                if events_view {
                    for filter in [
                        ConnectionLogActionFilter::Waiting,
                        ConnectionLogActionFilter::Blocked,
                        ConnectionLogActionFilter::All,
                    ] {
                        let selected = app.connection_log.action_filter == filter;
                        if ui
                            .selectable_label(selected, text(lang, filter.label_key()))
                            .clicked()
                            && !selected
                        {
                            app.connection_log.action_filter = filter;
                        }
                    }
                    ui.add(
                        egui::TextEdit::singleline(&mut app.connection_log.search_text)
                            .hint_text(text(lang, "ConnLog_SearchPlaceholder"))
                            .desired_width(184.0),
                    );
                } else if hosts_view {
                    ui.add(
                        egui::TextEdit::singleline(&mut app.host_history.search_text)
                            .hint_text(text(lang, "Hosts_SearchPlaceholder"))
                            .desired_width(220.0),
                    );
                } else {
                    ui.add(
                        egui::TextEdit::singleline(&mut app.url_log.search_text)
                            .hint_text(text(lang, "UrlLog_SearchPlaceholder"))
                            .desired_width(220.0),
                    );
                }
            });
        });
    });

    ui.add_space(8.0);

    // ----- Table card -------------------------------------------------------------------------
    Frame::new()
        .fill(p.panel)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            if events_view {
                show_events_table(app, ui, &p, lang, connected, &mut toggle_index);
            } else if hosts_view {
                show_hosts_table(app, ui, &p, lang, connected, &mut toggle_host);
            } else {
                show_urls_table(app, ui, &p, lang, connected);
            }
        });

    // ----- Apply deferred actions -------------------------------------------------------------
    if let Some(index) = toggle_index {
        if !app.connection_log_selected.remove(&index) {
            app.connection_log_selected.insert(index);
        }
    }
    if let Some(host) = toggle_host {
        if !app.host_history.expanded.remove(&host) {
            app.host_history.expanded.insert(host);
        }
    }
    if let Some(next_view) = view_switch {
        app.connection_log_view = next_view;
        app.request_connection_tab();
    }
    if let Some(days) = days_switch {
        app.connection_log_days = days;
        app.request_connection_tab();
    }
    if refresh_clicked {
        if events_view {
            app.request_connection_log();
        } else if hosts_view {
            app.request_host_history();
        } else {
            app.request_url_log();
        }
    }
    if open_ports {
        app.port_lookup.open = true;
    }
    if open_ip_names {
        app.open_ip_names();
    }
    if copy_clicked {
        let selected: Vec<usize> = app.connection_log_selected.iter().copied().collect();
        app.copy_connection_log(ui.ctx(), &selected);
    }
    if clear_clicked {
        if urls_view {
            app.clear_url_log();
        } else {
            app.clear_connection_log();
        }
    }
    if let Some(enabled) = toggle_url_logging {
        app.set_url_logging(enabled);
    }
}

fn show_events_table(
    app: &OnlApp,
    ui: &mut Ui,
    p: &ui::Palette,
    lang: Lang,
    connected: bool,
    toggle_index: &mut Option<usize>,
) {
    let total_w = (ui.available_width() - 16.0).max(520.0);
    let time_w = 96.0_f32;
    let action_w = 108.0_f32;
    let protocol_w = 82.0_f32;
    let star = (total_w - time_w - action_w - protocol_w - 72.0).max(240.0) / 4.5;
    let process_w = star * 1.2;
    let remote_w = star * 2.1;
    let rule_w = star * 1.2;
    let row_w = time_w + process_w + action_w + protocol_w + remote_w + rule_w;

    Frame::new()
        .fill(p.grid_header)
        .inner_margin(Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                header_label(ui, p, time_w, text(lang, "ConnLog_ColumnTime"));
                header_label(ui, p, process_w, text(lang, "Column_Process"));
                header_label(ui, p, action_w, text(lang, "ConnLog_ColumnAction"));
                header_label(ui, p, protocol_w, text(lang, "ConnLog_ColumnProtocol"));
                header_label(ui, p, remote_w, text(lang, "ConnLog_ColumnRemote"));
                header_label(ui, p, rule_w, text(lang, "ConnLog_ColumnRule"));
            });
        });

    let avail_h = (ui.available_height() - 4.0).max(120.0);
    ScrollArea::vertical()
        .id_salt("connection_log_scroll")
        .auto_shrink([false, false])
        .max_height(avail_h)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            let entries = &app.connection_log.entries;
            let visible_count = entries
                .iter()
                .filter(|row| matches_filter(row, app.connection_log.action_filter, &app.connection_log.search_text, lang))
                .count();
            if visible_count == 0 {
                let message = app
                    .connection_log
                    .empty_message(lang, connected)
                    .unwrap_or_else(|| text(lang, "History_Loading"));
                ui.add_space(48.0);
                ui.vertical_centered(|ui| {
                    subtitle_wrapped(ui, p, &message);
                });
                return;
            }
            for (index, row) in entries.iter().enumerate() {
                if !matches_filter(row, app.connection_log.action_filter, &app.connection_log.search_text, lang) {
                    continue;
                }
                let selected = app.connection_log_selected.contains(&index);
                let alt = index % 2 == 1;
                let fill = if selected {
                    p.selection
                } else if alt {
                    p.grid_alt
                } else {
                    p.grid_bg
                };
                let inner = Frame::new()
                    .fill(fill)
                    .inner_margin(Margin::symmetric(12, 4))
                    .show(ui, |ui| {
                        ui.set_width(row_w);
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 0.0;
                            cell(ui, time_w, |ui| {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(row.timestamp_display()).size(12.0).color(p.muted),
                                    )
                                    .truncate(),
                                );
                            });
                            cell(ui, process_w, |ui| {
                                let color = if selected { p.selection_text } else { p.text };
                                ui::ellipsis_label(ui, &row.process_name, color, 12.5);
                            });
                            cell(ui, action_w, |ui| {
                                let color = if row.is_blocked() {
                                    p.danger
                                } else if row.is_waiting() {
                                    p.warning
                                } else if selected {
                                    p.selection_text
                                } else {
                                    p.text
                                };
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(row.action_display(lang)).size(12.5).color(color),
                                    )
                                    .truncate(),
                                );
                            });
                            cell(ui, protocol_w, |ui| {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&row.protocol).size(12.0).color(p.muted),
                                    )
                                    .truncate(),
                                );
                            });
                            cell(ui, remote_w, |ui| {
                                let color = if selected { p.selection_text } else { p.text };
                                ui::ellipsis_label(ui, &row.remote_display(), color, 12.0);
                            });
                            cell(ui, rule_w, |ui| {
                                let display = row.rule_display(lang);
                                let color = if selected { p.selection_text } else { p.muted };
                                ui::ellipsis_label(ui, &display, color, 12.0);
                            });
                        });
                    });
                let click_id = ui.id().with(("conn_log_row", index));
                if ui.interact(inner.response.rect, click_id, egui::Sense::click()).clicked() {
                    *toggle_index = Some(index);
                }
            }
        });
}

fn show_hosts_table(
    app: &OnlApp,
    ui: &mut Ui,
    p: &ui::Palette,
    lang: Lang,
    connected: bool,
    toggle_host: &mut Option<String>,
) {
    let total_w = (ui.available_width() - 16.0).max(520.0);
    let expand_w = 28.0_f32;
    let apps_w = 60.0_f32;
    let rec_w = 96.0_f32;
    let sent_w = 96.0_f32;
    let conn_w = 96.0_f32;
    let seen_w = 112.0_f32;
    let host_w = (total_w - expand_w - apps_w - rec_w - sent_w - conn_w - seen_w - 24.0).max(180.0);
    let row_w = expand_w + host_w + apps_w + rec_w + sent_w + conn_w + seen_w;

    Frame::new()
        .fill(p.grid_header)
        .inner_margin(Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                cell(ui, expand_w, |_ui| {});
                header_label(ui, p, host_w, text(lang, "Hosts_ColumnHost"));
                header_label(ui, p, apps_w, text(lang, "Hosts_ColumnApps"));
                header_label(ui, p, rec_w, text(lang, "Hosts_ColumnReceived"));
                header_label(ui, p, sent_w, text(lang, "Hosts_ColumnSent"));
                header_label(ui, p, conn_w, text(lang, "Hosts_ColumnConnections"));
                header_label(ui, p, seen_w, text(lang, "Hosts_ColumnLastSeen"));
            });
        });

    let avail_h = (ui.available_height() - 4.0).max(120.0);
    ScrollArea::vertical()
        .id_salt("host_history_scroll")
        .auto_shrink([false, false])
        .max_height(avail_h)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            if app.host_history.loading && !app.host_history.loaded {
                ui.add_space(48.0);
                ui.vertical_centered(|ui| {
                    subtitle_wrapped(ui, p, &text(lang, "History_Loading"));
                });
                return;
            }
            let visible = app.host_history.visible();
            if visible.is_empty() {
                let message = if !app.host_history.loaded {
                    text(lang, if connected { "History_Loading" } else { "Hosts_Empty" })
                } else if app.host_history.rows.is_empty() {
                    text(lang, "Hosts_Empty")
                } else {
                    text(lang, "Hosts_NoMatch")
                };
                ui.add_space(48.0);
                ui.vertical_centered(|ui| {
                    subtitle_wrapped(ui, p, &message);
                });
                return;
            }
            for (index, entry) in visible.iter().enumerate() {
                let expanded = app.host_history.expanded.contains(&entry.host);
                let alt = index % 2 == 1;
                let fill = if alt { p.grid_alt } else { p.grid_bg };
                let host = entry.host.clone();
                let inner = Frame::new()
                    .fill(fill)
                    .inner_margin(Margin::symmetric(12, 4))
                    .show(ui, |ui| {
                        ui.set_width(row_w);
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 0.0;
                            cell(ui, expand_w, |ui| {
                                let btn = ui::expand_toggle(ui, expanded, p.muted, p.control_hover, p.accent);
                                if btn.clicked() {
                                    *toggle_host = Some(host.clone());
                                }
                            });
                            cell(ui, host_w, |ui| {
                                let label = match entry.ip_name.as_deref().filter(|name| !name.trim().is_empty()) {
                                    Some(name) => format!("{name} ({})", entry.host),
                                    None => entry.host.clone(),
                                };
                                ui::ellipsis_label(ui, &label, p.text, 12.5);
                            });
                            cell(ui, apps_w, |ui| {
                                ui.label(RichText::new(entry.apps.len().to_string()).size(12.0).color(p.muted));
                            });
                            cell(ui, rec_w, |ui| {
                                ui.label(RichText::new(format_bytes(entry.bytes_received)).size(12.0).color(p.download));
                            });
                            cell(ui, sent_w, |ui| {
                                ui.label(RichText::new(format_bytes(entry.bytes_sent)).size(12.0).color(p.upload));
                            });
                            cell(ui, conn_w, |ui| {
                                ui.label(RichText::new(entry.connections.to_string()).size(12.0).color(p.muted));
                            });
                            cell(ui, seen_w, |ui| {
                                ui.label(RichText::new(local_seen(entry.last_seen)).size(12.0).color(p.muted));
                            });
                        });
                    });
                let click_id = ui.id().with(("host_history_row", index));
                if ui.interact(inner.response.rect, click_id, egui::Sense::click()).clicked() {
                    *toggle_host = Some(entry.host.clone());
                }
                if expanded {
                    Frame::new()
                        .fill(p.raised)
                        .stroke(Stroke::new(1.0, p.grid_line))
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(Margin::symmetric(30, 5))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            for app in &entry.apps {
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 0.0;
                                    cell(ui, host_w, |ui| {
                                        ui::ellipsis_label(ui, &app.process_name, p.text, 12.0);
                                    });
                                    cell(ui, apps_w, |_ui| {});
                                    cell(ui, rec_w, |ui| {
                                        ui.label(RichText::new(format_bytes(app.bytes_received)).size(11.5).color(p.download));
                                    });
                                    cell(ui, sent_w, |ui| {
                                        ui.label(RichText::new(format_bytes(app.bytes_sent)).size(11.5).color(p.upload));
                                    });
                                    cell(ui, conn_w, |ui| {
                                        ui.label(RichText::new(app.connections.to_string()).size(11.5).color(p.muted));
                                    });
                                    cell(ui, seen_w, |ui| {
                                        ui.label(RichText::new(local_seen(app.last_seen)).size(11.5).color(p.muted));
                                    });
                                });
                            }
                        });
                }
            }
        });
}

fn show_urls_table(app: &OnlApp, ui: &mut Ui, p: &ui::Palette, lang: Lang, connected: bool) {
    let total_w = (ui.available_width() - 16.0).max(520.0);
    let time_w = 96.0_f32;
    let dir_w = 64.0_f32;
    let proc_w = 140.0_f32;
    let host_w = 170.0_f32;
    let url_w = (total_w - time_w - dir_w - proc_w - host_w - 24.0).max(200.0);
    let row_w = time_w + dir_w + proc_w + host_w + url_w;

    Frame::new()
        .fill(p.grid_header)
        .inner_margin(Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                header_label(ui, p, time_w, text(lang, "UrlLog_ColumnTime"));
                header_label(ui, p, dir_w, text(lang, "UrlLog_ColumnDirection"));
                header_label(ui, p, proc_w, text(lang, "UrlLog_ColumnProcess"));
                header_label(ui, p, host_w, text(lang, "UrlLog_ColumnHost"));
                header_label(ui, p, url_w, text(lang, "UrlLog_ColumnUrl"));
            });
        });

    let avail_h = (ui.available_height() - 4.0).max(120.0);
    ScrollArea::vertical()
        .id_salt("url_log_scroll")
        .auto_shrink([false, false])
        .max_height(avail_h)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            if app.url_log.loading && !app.url_log.loaded {
                ui.add_space(48.0);
                ui.vertical_centered(|ui| {
                    subtitle_wrapped(ui, p, &text(lang, "History_Loading"));
                });
                return;
            }
            let visible = app.url_log.visible();
            if visible.is_empty() {
                let message = if !app.url_log.loaded {
                    text(lang, if connected { "History_Loading" } else { "UrlLog_Unavailable" })
                } else if app.url_log.entries.is_empty() {
                    if app.url_log.enabled {
                        text(lang, "UrlLog_Empty")
                    } else {
                        text(lang, "UrlLog_Off")
                    }
                } else {
                    text(lang, "UrlLog_NoMatch")
                };
                ui.add_space(48.0);
                ui.vertical_centered(|ui| {
                    subtitle_wrapped(ui, p, &message);
                });
                return;
            }
            for (index, entry) in visible.iter().enumerate() {
                let alt = index % 2 == 1;
                let fill = if alt { p.grid_alt } else { p.grid_bg };
                Frame::new()
                    .fill(fill)
                    .inner_margin(Margin::symmetric(12, 4))
                    .show(ui, |ui| {
                        ui.set_width(row_w);
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 0.0;
                            cell(ui, time_w, |ui| {
                                ui.add(
                                    egui::Label::new(RichText::new(local_seen(entry.timestamp)).size(12.0).color(p.muted))
                                        .truncate(),
                                );
                            });
                            cell(ui, dir_w, |ui| {
                                let (key, color) = if entry.direction.eq_ignore_ascii_case("Inbound") {
                                    ("UrlLog_DirectionIn", p.warning)
                                } else {
                                    ("UrlLog_DirectionOut", p.accent)
                                };
                                ui.label(RichText::new(text(lang, key)).size(11.5).color(color));
                            });
                            cell(ui, proc_w, |ui| {
                                ui::ellipsis_label(ui, &entry.process_name, p.text, 12.0);
                            });
                            cell(ui, host_w, |ui| {
                                ui::ellipsis_label(ui, &entry.host, p.text, 12.0);
                            });
                            cell(ui, url_w, |ui| {
                                ui.add(
                                    egui::Label::new(RichText::new(&entry.url).size(12.0).color(p.text))
                                        .truncate(),
                                )
                                .on_hover_text(format!(
                                    "{}\n{} -> {} ({})",
                                    entry.url, entry.local_endpoint, entry.remote_endpoint, entry.source
                                ));
                            });
                        });
                    });
            }
        });
}
