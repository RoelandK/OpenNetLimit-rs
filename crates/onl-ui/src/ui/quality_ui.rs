//! Connection quality settings card and the History tab latency chart.

use crate::app::OnlApp;
use crate::localization::{format as tr, text, Lang};
use crate::ui::{self, compact_button, primary_button, section_title, subtitle_wrapped};
use eframe::egui::{self, Align, CornerRadius, Frame, Layout, Margin, RichText, Stroke, Ui};
use egui_plot::{Line, Plot, PlotPoints};
use onl_core::models::{LatencySummary, SpeedTestSchedule};
use std::time::Duration;

fn schedule_label(lang: Lang, schedule: SpeedTestSchedule) -> String {
    text(
        lang,
        match schedule {
            SpeedTestSchedule::Off => "Quality_ScheduleOff",
            SpeedTestSchedule::Every6Hours => "Quality_Schedule6h",
            SpeedTestSchedule::Daily => "Quality_ScheduleDaily",
        },
    )
    .to_string()
}

fn mbps(bytes_per_second: i64) -> String {
    format!("{:.1}", bytes_per_second as f64 * 8.0 / 1_000_000.0)
}

fn live_text(lang: Lang, enabled: bool, latency: Option<&LatencySummary>) -> String {
    if !enabled {
        return text(lang, "Quality_LiveOff").to_string();
    }
    let Some(latency) = latency else {
        return text(lang, "Quality_LiveNoAnswer").to_string();
    };
    if latency.last_sample_at.is_none() {
        return text(lang, "Quality_LiveNoAnswer").to_string();
    }
    let mut parts: Vec<String> = Vec::new();
    if let Some(rtt) = latency.last_rtt_ms.filter(|_| !latency.last_lost) {
        parts.push(tr(lang, "Quality_LivePing", &[&rtt.to_string()]));
    } else {
        parts.push(text(lang, "Quality_LiveNoAnswer").to_string());
    }
    if let Some(jitter) = latency.jitter_ms {
        parts.push(tr(lang, "Quality_LiveJitter", &[&jitter.to_string()]));
    }
    if let Some(loss) = latency.loss_percent {
        parts.push(tr(lang, "Quality_LiveLoss", &[&format!("{loss:.0}")]));
    }
    if let Some(target) = &latency.target {
        parts.push(target.clone());
    }
    parts.join(" | ")
}

pub fn quality_card(app: &mut OnlApp, ui: &mut Ui, p: &ui::Palette, lang: Lang) {
    let mut save_clicked = false;
    let mut test_clicked = false;
    ui::card(p).show(ui, |ui| {
        ui.set_width(ui.available_width());
        section_title(ui, p, &text(lang, "Settings_SectionQuality"));
        subtitle_wrapped(ui, p, &text(lang, "Quality_Hint"));
        ui.add_space(6.0);
        if let Some(error) = &app.quality_error {
            ui.add(egui::Label::new(RichText::new(error).size(12.0).color(p.danger)).wrap());
        }
        if app.quality.is_none() && app.quality_loading {
            ui.label(RichText::new(text(lang, "History_Loading")).size(12.0).color(p.muted));
        }

        ui.checkbox(&mut app.quality_latency_on, text(lang, "Quality_TrackLatency"));
        ui.add_space(4.0);

        ui.horizontal(|ui| {
            ui.allocate_ui_with_layout(egui::vec2(150.0, 24.0), Layout::left_to_right(Align::Center), |ui| {
                ui.label(RichText::new(text(lang, "Quality_TargetLabel")).color(p.muted));
            });
            ui.add(
                egui::TextEdit::singleline(&mut app.quality_target_text)
                    .hint_text("8.8.8.8")
                    .desired_width(220.0),
            );
        });
        subtitle_wrapped(ui, p, &text(lang, "Quality_TargetHint"));
        if app.quality_target_error.is_some() {
            ui.label(RichText::new(text(lang, "Quality_TargetInvalid")).size(12.0).color(p.danger));
        }

        let live = live_text(lang, app.quality_latency_on, app.quality.as_ref().map(|q| &q.latency));
        ui.label(RichText::new(live).size(12.5).color(p.accent));
        ui.add_space(4.0);

        ui.horizontal(|ui| {
            ui.allocate_ui_with_layout(egui::vec2(150.0, 24.0), Layout::left_to_right(Align::Center), |ui| {
                ui.label(RichText::new(text(lang, "Quality_ScheduleLabel")).color(p.muted));
            });
            egui::ComboBox::from_id_salt("quality_schedule")
                .selected_text(schedule_label(lang, app.quality_schedule))
                .width(170.0)
                .show_ui(ui, |ui| {
                    for option in SpeedTestSchedule::ALL {
                        ui.selectable_value(&mut app.quality_schedule, option, schedule_label(lang, option));
                    }
                });
        });
        ui.add_space(4.0);

        ui.horizontal(|ui| {
            ui.allocate_ui_with_layout(egui::vec2(150.0, 24.0), Layout::left_to_right(Align::Center), |ui| {
                ui.label(RichText::new(text(lang, "Quality_BaseUrlLabel")).color(p.muted));
            });
            ui.add(
                egui::TextEdit::singleline(&mut app.quality_base_url_text)
                    .hint_text("https://speed.cloudflare.com")
                    .desired_width(300.0),
            );
        });
        subtitle_wrapped(ui, p, &text(lang, "Quality_BaseUrlHint"));
        if app.quality_base_url_error.is_some() {
            ui.label(RichText::new(text(lang, "Quality_BaseUrlInvalid")).size(12.0).color(p.danger));
        }
        ui.add_space(6.0);

        ui.horizontal(|ui| {
            if ui.add(primary_button(p, text(lang, "Quality_Save"))).clicked() {
                save_clicked = true;
            }
            let running = app.quality.as_ref().is_some_and(|quality| quality.speed_test_running);
            let label = text(lang, if running { "Quality_Running" } else { "Quality_RunTest" });
            if ui
                .add_enabled(!running, compact_button(label))
                .on_hover_text(text(lang, "Quality_RunTestHint"))
                .clicked()
            {
                test_clicked = true;
            }
            if app.quality_saved_at.is_some_and(|at| at.elapsed() < Duration::from_secs(4)) {
                ui.label(RichText::new(text(lang, "Quality_Saved")).size(12.0).color(p.success));
            }
        });

        if let Some(quality) = &app.quality {
            ui.add_space(6.0);
            if quality.speed_tests.is_empty() {
                subtitle_wrapped(ui, p, &text(lang, "Quality_NoTests"));
            } else {
                for result in quality.speed_tests.iter().take(5) {
                    let when = result.finished_at.with_timezone(&chrono::Local).format("%m-%d %H:%M").to_string();
                    let line = match &result.error {
                        Some(error) => tr(lang, "Quality_LastTestFailed", &[error]),
                        None => tr(
                            lang,
                            "Quality_LastResult",
                            &[&mbps(result.download_bytes_per_second), &mbps(result.upload_bytes_per_second)],
                        ),
                    };
                    let color = if result.error.is_some() { p.danger } else { p.text };
                    ui.label(RichText::new(format!("{when}  {line}")).size(12.0).color(color));
                }
            }
        }
    });
    if save_clicked {
        app.save_quality_draft();
    }
    if test_clicked {
        app.start_speed_test();
    }
}

fn minute_label(minute_utc: &str, hourly: bool) -> String {
    if hourly {
        minute_utc.get(11..16).unwrap_or(minute_utc).to_string()
    } else if minute_utc.len() >= 10 {
        format!("{}-{}", &minute_utc[5..7], &minute_utc[8..10])
    } else {
        minute_utc.to_string()
    }
}

pub fn history_quality_card(app: &OnlApp, ui: &mut Ui, p: &ui::Palette, lang: Lang, height: f32) {
    let tracking_on = app.quality.as_ref().is_some_and(|q| q.settings.latency_monitoring);
    Frame::new()
        .fill(p.panel)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(12))
        .show(ui, |ui| {
            ui.set_min_height((height - 24.0).max(70.0));
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                section_title(ui, p, &text(lang, "History_QualityTitle"));
                let live = live_text(lang, tracking_on, app.quality.as_ref().map(|q| &q.latency));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(RichText::new(live).size(12.0).color(p.muted));
                });
            });
            if !tracking_on {
                subtitle_wrapped(ui, p, &text(lang, "History_QualityOff"));
                return;
            }
            if app.latency_buckets.is_empty() {
                let message = if app.latency_pending {
                    text(lang, "History_Loading")
                } else {
                    text(lang, "History_QualityEmpty")
                };
                subtitle_wrapped(ui, p, &message);
                return;
            }
            let total: i64 = app.latency_buckets.iter().map(|bucket| bucket.samples).sum();
            let lost: i64 = app.latency_buckets.iter().map(|bucket| bucket.lost).sum();
            let loss_percent = if total > 0 { 100.0 * lost as f64 / total as f64 } else { 0.0 };
            let points: Vec<[f64; 2]> = app
                .latency_buckets
                .iter()
                .enumerate()
                .filter_map(|(index, bucket)| bucket.avg_ms.map(|avg| [index as f64, avg]))
                .collect();
            if points.is_empty() {
                subtitle_wrapped(
                    ui,
                    p,
                    &format!(
                        "{} | {}",
                        text(lang, "History_QualityEmpty"),
                        tr(lang, "History_QualityLoss", &[&format!("{loss_percent:.0}")])
                    ),
                );
                return;
            }
            let labels: Vec<String> = app
                .latency_buckets
                .iter()
                .map(|bucket| minute_label(&bucket.minute_utc, app.history_span.is_hourly()))
                .collect();
            let largest = points.iter().map(|point| point[1]).fold(0.0f64, f64::max);
            let y_max = (largest * 1.25).max(20.0);
            let n = app.latency_buckets.len() as f64;
            let step = (labels.len() / 7).max(1);
            let plot_h = (height - 74.0).max(60.0);
            Plot::new("latency_plot")
                .height(plot_h)
                .allow_zoom(false)
                .allow_drag(false)
                .allow_scroll(false)
                .allow_double_click_reset(false)
                .show_background(false)
                .show_axes([true, true])
                .show_grid([false, true])
                .include_x(-0.5)
                .include_x(n - 0.5)
                .include_y(0.0)
                .include_y(y_max)
                .x_axis_formatter(move |mark, _range| {
                    let index = mark.value.round();
                    if index >= 0.0
                        && (index as usize) < labels.len()
                        && (mark.value - index).abs() < 0.25
                        && (index as usize) % step == 0
                    {
                        labels[index as usize].clone()
                    } else {
                        String::new()
                    }
                })
                .y_axis_formatter(move |mark, _range| format!("{:.0} ms", mark.value))
                .show(ui, |plot_ui| {
                    let line_name = format!(
                        "{} | {}",
                        text(lang, "History_QualityTitle"),
                        tr(lang, "History_QualityLoss", &[&format!("{loss_percent:.0}")])
                    );
                    plot_ui.line(
                        Line::new(line_name, PlotPoints::from(points))
                            .color(p.accent)
                            .width(2.0),
                    );
                });
        });
}
