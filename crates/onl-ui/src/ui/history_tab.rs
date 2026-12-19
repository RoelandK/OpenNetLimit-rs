//! The History tab: process filter, hourly/daily views, bar chart and CSV export.

use crate::app::OnlApp;
use crate::format;
use crate::history::{self, ALL_PROCESSES};
use crate::localization::{format as tr, text};
use crate::ui::{self, compact_button, section_title, subtitle, subtitle_wrapped};
use crate::win_ffi;
use eframe::egui::{self, Align, CornerRadius, Frame, Layout, Margin, RichText, Stroke, Ui};
use egui_plot::{Bar, BarChart, Plot};

pub fn show(app: &mut OnlApp, ui: &mut Ui) {
    let p = app.palette();
    let lang = app.lang;
    let mut reload_entries = false;
    let mut reload_top = false;
    let mut do_export = false;

    ui::card(&p).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                section_title(ui, &p, &text(lang, "History_Title"));
                subtitle(ui, &p, &text(lang, "History_Subtitle"));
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
                if ui.add_enabled(!app.history_pending, compact_button(text(lang, "History_Refresh"))).clicked() {
                    reload_top = true;
                }
                // Granularity
                if ui.selectable_label(!app.history_hourly, text(lang, "History_Daily")).clicked() && app.history_hourly {
                    app.history_hourly = false;
                    reload_entries = true;
                }
                if ui.selectable_label(app.history_hourly, text(lang, "History_Hourly")).clicked() && !app.history_hourly {
                    app.history_hourly = true;
                    reload_entries = true;
                }
                // Process filter
                let selected_label = if app.history_process == ALL_PROCESSES {
                    format!("{} ({})", text(lang, "History_AllProcesses"), ALL_PROCESSES)
                } else {
                    app.history_process.clone()
                };
                egui::ComboBox::from_id_salt("history_process_filter")
                    .selected_text(selected_label)
                    .width(180.0)
                    .show_ui(ui, |ui| {
                        for name in &app.history_names {
                            let label = if name == ALL_PROCESSES {
                                format!("{} ({})", text(lang, "History_AllProcesses"), ALL_PROCESSES)
                            } else {
                                name.clone()
                            };
                            if ui.selectable_label(app.history_process == *name, label).clicked() && app.history_process != *name {
                                app.history_process = name.clone();
                                reload_entries = true;
                            }
                        }
                    });
            });
        });
    });

    ui.add_space(8.0);
    let chart_card_h = ui.available_height().max(200.0);
    let entries = &app.history_entries;
    Frame::new()
        .fill(p.panel)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(14))
        .show(ui, |ui| {
            ui.set_min_height((chart_card_h - 30.0).max(160.0));
            ui.set_width(ui.available_width());
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(RichText::new(text(lang, "History_Sent")).size(12.0).color(p.muted));
                ui.label(RichText::new("■").size(13.0).color(p.upload));
                ui.add_space(10.0);
                ui.label(RichText::new(text(lang, "History_Received")).size(12.0).color(p.muted));
                ui.label(RichText::new("■").size(13.0).color(p.download));
            });
            ui.add_space(2.0);
            if entries.is_empty() {
                ui.add_space(40.0);
                ui.vertical_centered(|ui| {
                    let message = match &app.history_message {
                        Some((msg, _)) => msg.clone(),
                        None => text(lang, "Rules_NoService"),
                    };
                    subtitle_wrapped(ui, &p, &message);
                });
            } else {
                let offset = ui::local_offset_seconds();
                let showing_hourly = app.history_showing_hourly;
                let labels: Vec<String> = entries
                    .iter()
                    .map(|e| history::format_history_label(&e.period, showing_hourly, offset))
                    .collect();
                let mut received: Vec<Bar> = Vec::with_capacity(entries.len());
                let mut sent: Vec<Bar> = Vec::with_capacity(entries.len());
                let mut max_mb = 0.0_f64;
                for (i, entry) in entries.iter().enumerate() {
                    let recv = entry.bytes_received as f64 / (1024.0 * 1024.0);
                    let send = entry.bytes_sent as f64 / (1024.0 * 1024.0);
                    max_mb = max_mb.max(recv).max(send);
                    let x = i as f64;
                    received.push(Bar::new(x - 0.19, recv));
                    sent.push(Bar::new(x + 0.19, send));
                }
                let n = entries.len() as f64;
                let plot_h = (ui.available_height() - 8.0).max(140.0);
                let received_name = text(lang, "History_Received");
                let sent_name = text(lang, "History_Sent");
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
                    .include_y(max_mb * 1.15 + 1.0)
                    .x_axis_formatter(move |mark, _range| {
                        let i = mark.value.round();
                        if i >= 0.0 && (i as usize) < x_labels.len() && (mark.value - i).abs() < 0.5 {
                            x_labels[i as usize].clone()
                        } else {
                            String::new()
                        }
                    })
                    .y_axis_formatter(|mark, _range| format::format_history_axis(mark.value))
                    .show(ui, |plot_ui| {
                        plot_ui.bar_chart(BarChart::new(received_name, received).color(p.download));
                        plot_ui.bar_chart(BarChart::new(sent_name, sent).color(p.upload));
                    });
            }
        });

    if reload_top {
        app.request_history(true);
    } else if reload_entries {
        app.request_history(false);
    }
    if do_export {
        if let Some(path) = rfd::FileDialog::new()
            .set_title(text(lang, "FileDialog_HistoryExport"))
            .add_filter("CSV", &["csv"])
            .set_file_name(history::export_file_name(app.history_showing_hourly))
            .save_file()
        {
            app.history_export(&path);
        }
    }
    let _ = (win_ffi::open_url, tr);
}
