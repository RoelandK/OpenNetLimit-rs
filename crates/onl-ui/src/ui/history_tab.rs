//! The History tab: range chips (24 hours to 12 months), process filter, totals, bar chart and
//! the Top apps table, laid out like the original's History page.

use crate::app::OnlApp;
use crate::history::{self, HistorySpan, ALL_PROCESSES};
use crate::localization::{format as tr, text, Lang};
use crate::ui::{self, cell, compact_button, section_title, subtitle_wrapped};
use eframe::egui::{self, Align, CornerRadius, Frame, Layout, Margin, RichText, ScrollArea, Sense, Stroke, Ui};
use egui_plot::{Bar, BarChart, Plot};
use onl_core::format_bytes;

fn subtitle_text(app: &OnlApp, lang: Lang) -> String {
    if app.history_pending && app.history_entries.is_empty() {
        return text(lang, "History_Loading").to_string();
    }
    let entries = &app.history_entries;
    if entries.is_empty() {
        return text(lang, "History_Subtitle").to_string();
    }
    let (total, split) = history::totals(entries);
    match split {
        Some((internet, local)) => {
            tr(lang, "History_Split", &[&format_bytes(internet), &format_bytes(local)])
        }
        None => tr(lang, "History_Total", &[&format_bytes(total)]),
    }
}

fn header_label(ui: &mut Ui, p: &ui::Palette, width: f32, label: String) {
    cell(ui, width, |ui| {
        ui.add(egui::Label::new(RichText::new(label).size(11.5).color(p.muted).strong()).truncate());
    });
}

pub fn show(app: &mut OnlApp, ui: &mut Ui) {
    let p = app.palette();
    let lang = app.lang;
    let mut reload = false;
    let mut do_export = false;

    // ----- Header card: title + totals, Refresh/Export, process filter + range chips ---------
    ui::card(&p).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                section_title(ui, &p, &text(lang, "History_Title"));
                let subtitle = subtitle_text(app, lang);
                ui.add(egui::Label::new(RichText::new(subtitle).size(12.0).color(p.muted)).wrap());
                if let Some((msg, is_error)) = &app.history_message {
                    let color = if *is_error { p.danger } else { p.muted };
                    ui.add(egui::Label::new(RichText::new(msg).size(12.0).color(color)).wrap());
                }
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let can_export = !app.history_entries.is_empty();
                let export_btn = ui.add_enabled(can_export, compact_button(text(lang, "History_Export")));
                if export_btn.on_hover_text(text(lang, "History_ExportHint")).clicked() {
                    do_export = true;
                }
                if ui
                    .add_enabled(!app.history_pending, compact_button(text(lang, "History_Refresh")))
                    .clicked()
                {
                    reload = true;
                }
            });
        });
        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            let all_label = text(lang, "History_AllApps").to_string();
            let selected_label = if app.history_process == ALL_PROCESSES {
                all_label.clone()
            } else {
                app.history_process.clone()
            };
            egui::ComboBox::from_id_salt("history_process_filter")
                .selected_text(selected_label)
                .width(190.0)
                .show_ui(ui, |ui| {
                    for name in &app.history_names {
                        let label = if name == ALL_PROCESSES { all_label.clone() } else { name.clone() };
                        if ui.selectable_label(app.history_process == *name, label).clicked()
                            && app.history_process != *name
                        {
                            app.history_process = name.clone();
                            reload = true;
                        }
                    }
                });
            ui.add_space(8.0);
            for span in HistorySpan::ALL {
                let selected = app.history_span == span;
                if ui.selectable_label(selected, text(lang, span.label_key())).clicked() && !selected {
                    app.history_span = span;
                    reload = true;
                }
            }
        });
    });
    if reload {
        app.request_history();
        app.request_latency_history();
    }

    ui.add_space(8.0);
    let avail_h = ui.available_height();
    let top_rows = history::build_top_apps(&app.history_top);
    let top_h = ((top_rows.len().min(8) as f32) * 29.0 + 76.0).clamp(96.0, (avail_h * 0.42).max(96.0));
    let quality_h = 146.0;
    let chart_h = (avail_h - top_h - quality_h - 24.0).max(150.0);

    // ----- Chart card ---------------------------------------------------------------------
    Frame::new()
        .fill(p.panel)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(14))
        .show(ui, |ui| {
            ui.set_min_height((chart_h - 28.0).max(140.0));
            ui.set_width(ui.available_width());
            // A horizontal row inside the card: without the wrapping `ui.horizontal`, a
            // right-to-left layout with vertical centring would claim the whole card height.
            ui.horizontal(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(RichText::new(text(lang, "History_Sent")).size(12.0).color(p.muted));
                    ui::status_dot(ui, p.upload, 12.0);
                    ui.add_space(10.0);
                    ui.label(RichText::new(text(lang, "History_Received")).size(12.0).color(p.muted));
                    ui::status_dot(ui, p.download, 12.0);
                });
            });
            ui.add_space(4.0);
            let entries = &app.history_entries;
            if entries.is_empty() {
                ui.add_space(36.0);
                ui.vertical_centered(|ui| {
                    let message = if app.history_pending {
                        text(lang, "History_Loading").to_string()
                    } else if let Some((msg, _)) = &app.history_message {
                        msg.clone()
                    } else {
                        text(lang, "History_ChartEmpty").to_string()
                    };
                    subtitle_wrapped(ui, &p, &message);
                });
            } else {
                let offset = ui::local_offset_seconds();
                let hourly = app.history_showing_span.is_hourly();
                let labels: Vec<String> = entries
                    .iter()
                    .map(|e| history::format_history_label_for(&e.period, hourly, offset, lang))
                    .collect();
                let largest = entries
                    .iter()
                    .map(|e| e.bytes_received.max(e.bytes_sent))
                    .max()
                    .unwrap_or(0)
                    .max(0);
                let (unit, unit_name) = history::chart_unit(largest);
                let received_name = text(lang, "History_Received").to_string();
                let sent_name = text(lang, "History_Sent").to_string();
                let mut received: Vec<Bar> = Vec::with_capacity(entries.len());
                let mut sent: Vec<Bar> = Vec::with_capacity(entries.len());
                for (index, entry) in entries.iter().enumerate() {
                    let x = index as f64;
                    let label = labels.get(index).cloned().unwrap_or_default();
                    received.push(
                        Bar::new(x - 0.19, entry.bytes_received.max(0) as f64 / unit)
                            .name(format!("{label} - {received_name}"))
                            .fill(p.download),
                    );
                    sent.push(
                        Bar::new(x + 0.19, entry.bytes_sent.max(0) as f64 / unit)
                            .name(format!("{label} - {sent_name}"))
                            .fill(p.upload),
                    );
                }
                let tallest = largest as f64 / unit;
                let y_max = history::chart_y_max(tallest);
                let n = entries.len() as f64;
                // Height from the card's share of the window, not the remaining window space,
                // so the Top apps card below stays on screen.
                let plot_h = (chart_h - 28.0 - 40.0).max(150.0);
                let x_labels = labels.clone();
                Plot::new("history_plot")
                    .height(plot_h)
                    .allow_zoom(false)
                    .allow_drag(false)
                    .allow_scroll(false)
                    .allow_double_click_reset(false)
                    .show_background(false)
                    .show_axes([true, true])
                    .show_grid([false, true])
                    .include_x(-0.6)
                    .include_x(n - 0.4)
                    .include_y(0.0)
                    .include_y(y_max)
                    .x_axis_formatter(move |mark, _range| {
                        let i = mark.value.round();
                        if i >= 0.0 && (i as usize) < x_labels.len() && (mark.value - i).abs() < 0.25 {
                            x_labels[i as usize].clone()
                        } else {
                            String::new()
                        }
                    })
                    .y_axis_formatter(move |mark, _range| history::format_chart_axis(mark.value, unit_name))
                    .show(ui, |plot_ui| {
                        plot_ui.bar_chart(BarChart::new("received", received));
                        plot_ui.bar_chart(BarChart::new("sent", sent));
                    });
            }
        });

    ui.add_space(8.0);
    crate::ui::quality_ui::history_quality_card(app, ui, &p, lang, quality_h);

    ui.add_space(8.0);

    // ----- Top apps card ------------------------------------------------------------------
    Frame::new()
        .fill(p.panel)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(14))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            section_title(ui, &p, &text(lang, "History_TopAppsTitle"));
            if top_rows.is_empty() {
                subtitle_wrapped(ui, &p, &text(lang, "History_TopAppsEmpty"));
            } else {
                ui.add_space(4.0);
                let total_w = (ui.available_width() - 10.0).max(420.0);
                let num_w = 92.0_f32;
                let share_w = 150.0_f32;
                let app_w = (total_w - num_w * 3.0 - share_w).max(120.0);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    header_label(ui, &p, app_w, text(lang, "History_ColumnApp"));
                    header_label(ui, &p, num_w, text(lang, "History_Received"));
                    header_label(ui, &p, num_w, text(lang, "History_Sent"));
                    header_label(ui, &p, num_w, text(lang, "History_ColumnTotal"));
                    header_label(ui, &p, share_w, text(lang, "History_ColumnShare"));
                });
                ui.add_space(2.0);
                ui::hline(ui, &p);
                let list_h = ui.available_height().max(60.0);
                ScrollArea::vertical()
                    .id_salt("history_top_scroll")
                    .auto_shrink([false, false])
                    .max_height(list_h)
                    .show(ui, |ui| {
                        for (index, row) in top_rows.iter().take(50).enumerate() {
                            let alt = index % 2 == 1;
                            Frame::new()
                                .fill(if alt { p.grid_alt } else { p.grid_bg })
                                .inner_margin(Margin::symmetric(4, 4))
                                .corner_radius(CornerRadius::same(4))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = 0.0;
                                        cell(ui, app_w, |ui| {
                                            ui::ellipsis_label(ui, &row.process_name, p.text, 12.5);
                                        });
                                        cell(ui, num_w, |ui| {
                                            ui.label(RichText::new(format_bytes(row.bytes_received)).size(12.0).color(p.text));
                                        });
                                        cell(ui, num_w, |ui| {
                                            ui.label(RichText::new(format_bytes(row.bytes_sent)).size(12.0).color(p.text));
                                        });
                                        cell(ui, num_w, |ui| {
                                            ui.label(RichText::new(format_bytes(row.total)).size(12.0).color(p.text));
                                        });
                                        cell(ui, share_w, |ui| {
                                            let bar_w = 92.0_f32;
                                            let (rect, _) = ui.allocate_exact_size(egui::vec2(bar_w, 8.0), Sense::hover());
                                            let bar_rect = egui::Rect::from_min_size(
                                                egui::pos2(rect.left(), rect.center().y - 3.0),
                                                egui::vec2(bar_w, 6.0),
                                            );
                                            ui.painter().rect_filled(bar_rect, CornerRadius::same(2), p.grid_line);
                                            let fill_w = (bar_w * (row.share_percent as f32 / 100.0)).clamp(0.0, bar_w);
                                            if fill_w > 0.5 {
                                                let fill_rect = egui::Rect::from_min_size(
                                                    bar_rect.min,
                                                    egui::vec2(fill_w, bar_rect.height()),
                                                );
                                                ui.painter().rect_filled(fill_rect, CornerRadius::same(2), p.accent);
                                            }
                                            ui.add_space(6.0);
                                            ui.label(
                                                RichText::new(format!("{:.1}%", row.share_percent))
                                                    .size(12.0)
                                                    .color(p.muted),
                                            );
                                        });
                                    });
                                });
                        }
                    });
            }
        });

    if do_export {
        if let Some(path) = rfd::FileDialog::new()
            .set_title(text(lang, "FileDialog_HistoryExport"))
            .add_filter("CSV", &["csv"])
            .set_file_name(history::export_file_name(app.history_showing_span))
            .save_file()
        {
            app.history_export(&path);
        }
    }
}
