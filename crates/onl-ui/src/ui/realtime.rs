//! The Real-time tab: stat cards, live throughput chart, whole-PC limit card, Ask mode toggle and
//! the application list with inline limits, priority, block and expandable connections.

use crate::app::OnlApp;
use crate::localization::{format as tr, text};
use crate::process_view::{self, matches_process_filter, AppGroup, RowActionKind, SortColumn, SortDirection};
use crate::speed;
use crate::table_columns;
use crate::rules_view::priority_name;
use crate::ui::{self, cell, compact_button, eyebrow, section_title, subtitle};
use crate::worker::Job;
use eframe::egui::{self, pos2, Align, Align2, CornerRadius, CursorIcon, Frame, Id, Layout, Margin, Rect, RichText, ScrollArea, Sense, Stroke, Ui};
use egui_plot::{FilledArea, Line, Plot, PlotPoints};
use onl_core::models::TrafficPriority;
use onl_core::format_bytes;
use std::collections::HashMap;

/// The preset limits in the row's right-click menu.
pub const LIMIT_PRESETS: &[(&str, i64)] = &[
    ("128 KB/s", 128 * 1024),
    ("512 KB/s", 512 * 1024),
    ("1 MB/s", 1024 * 1024),
    ("5 MB/s", 5 * 1024 * 1024),
];

#[derive(Default)]
struct RowAction {
    kind: RowActionKind,
    pid: u32,
    name: String,
    path: Option<String>,
    services: Option<Vec<String>>,
    down: i64,
    up: i64,
    priority: Option<TrafficPriority>,
}

struct ColumnWidths {
    expand: f32,
    name: f32,
    pid: f32,
    down: f32,
    up: f32,
    total_down: f32,
    total_up: f32,
    limit: f32,
    priority: f32,
    block: f32,
}

/// The 4px rounded color stripe on the left of the Download and Upload cards.
fn accent_bar(ui: &mut Ui, color: egui::Color32, height: f32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(4.0, height), egui::Sense::hover());
    ui.painter().rect_filled(rect, egui::CornerRadius::same(2), color);
}

/// A short rounded line swatch for the chart legend, matching the plotted stroke.
fn legend_swatch(ui: &mut Ui, color: egui::Color32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(14.0, 4.0), egui::Sense::hover());
    ui.painter().rect_filled(rect, egui::CornerRadius::same(2), color);
}

fn column_widths(eff: &[f32; table_columns::COLUMN_COUNT]) -> ColumnWidths {
    ColumnWidths {
        expand: eff[table_columns::COL_EXPAND],
        name: eff[table_columns::COL_NAME],
        pid: eff[table_columns::COL_PID],
        down: eff[table_columns::COL_DOWN],
        up: eff[table_columns::COL_UP],
        total_down: eff[table_columns::COL_TOTAL_DOWN],
        total_up: eff[table_columns::COL_TOTAL_UP],
        limit: eff[table_columns::COL_LIMIT],
        priority: eff[table_columns::COL_PRIORITY],
        block: eff[table_columns::COL_BLOCK],
    }
}

pub fn show(app: &mut OnlApp, ui: &mut Ui) {
    let p = app.palette();
    let lang = app.lang;
    let unit = app.speed_unit;

    // ----- Stat cards -------------------------------------------------------------------
    let avail_w = ui.available_width();
    let gap = 8.0;
    let card_w = ((avail_w - gap * 3.0) / 4.0).max(150.0) - 2.0;
    let mut open_pc = false;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = gap;
        // Download: cyan accent bar, label and value, matching the download line and legend.
        ui.allocate_ui_with_layout(egui::vec2(card_w, 86.0), Layout::top_down(Align::Min), |ui| {
            ui.set_min_size(egui::vec2(card_w, 86.0));
            ui::card(&p).show(ui, |ui| {
                ui.horizontal(|ui| {
                    accent_bar(ui, p.download, 54.0);
                    ui.vertical(|ui| {
                        ui.label(RichText::new(text(lang, "Metric_Download")).size(10.5).strong().color(p.download));
                        ui.label(
                            RichText::new(speed::format_rate(app.total_down, unit))
                                .size(21.0)
                                .strong()
                                .color(p.download),
                        );
                        subtitle(ui, &p, &text(lang, "Metric_LiveTotal"));
                    });
                });
            });
        });
        // Upload: mint-green accent bar, label and value, like the upload line and legend.
        ui.allocate_ui_with_layout(egui::vec2(card_w, 86.0), Layout::top_down(Align::Min), |ui| {
            ui.set_min_size(egui::vec2(card_w, 86.0));
            ui::card(&p).show(ui, |ui| {
                ui.horizontal(|ui| {
                    accent_bar(ui, p.upload, 54.0);
                    ui.vertical(|ui| {
                        ui.label(RichText::new(text(lang, "Metric_Upload")).size(10.5).strong().color(p.upload));
                        ui.label(
                            RichText::new(speed::format_rate(app.total_up, unit))
                                .size(21.0)
                                .strong()
                                .color(p.upload),
                        );
                        subtitle(ui, &p, &text(lang, "Metric_LiveTotal"));
                    });
                });
            });
        });
        // Active applications
        ui.allocate_ui_with_layout(egui::vec2(card_w, 86.0), Layout::top_down(Align::Min), |ui| {
            ui.set_min_size(egui::vec2(card_w, 86.0));
            ui::card(&p).show(ui, |ui| {
                eyebrow(ui, &p, &text(lang, "Metric_Applications"));
                ui.label(RichText::new(app.active_apps.to_string()).size(21.0).strong().color(p.text));
                ui.add(egui::Label::new(RichText::new(text(lang, "Metric_ApplicationsHint")).size(11.5).color(p.muted)).truncate());
            });
        });
        // Whole-PC limit
        ui.allocate_ui_with_layout(egui::vec2(card_w, 86.0), Layout::top_down(Align::Min), |ui| {
            ui.set_min_size(egui::vec2(card_w, 86.0));
            ui::card(&p).show(ui, |ui| {
                eyebrow(ui, &p, &text(lang, "Metric_PcLimit"));
                let display = crate::process_view::pc_limit_rates_unit(lang, &app.pc_card.limit, unit);
                ui.add(egui::Label::new(RichText::new(&display).size(17.0).strong().color(p.text)).truncate())
                    .on_hover_text(&display);
                ui.horizontal(|ui| {
                    let (hint, is_error) = match &app.pc_card.error {
                        Some(err) => (err.clone(), true),
                        None => (crate::process_view::pc_limit_scope(lang, &app.pc_card.limit), false),
                    };
                    let color = if is_error { p.danger } else { p.muted };
                    let hint_w = (ui.available_width() - 68.0).max(40.0);
                    ui.allocate_ui_with_layout(egui::vec2(hint_w, 22.0), Layout::left_to_right(Align::Center), |ui| {
                        ui.add(egui::Label::new(RichText::new(&hint).size(11.0).color(color)).truncate())
                            .on_hover_text(&hint);
                    });
                    let edit_hint = app.edit_hint();
                    let button = ui.add_enabled(app.can_edit(), compact_button(text(lang, "PcLimit_Change")));
                    let button = match edit_hint {
                        Some(hint) => button.on_disabled_hover_text(hint),
                        None => button,
                    };
                    if button.clicked() {
                        open_pc = true;
                    }
                });
            });
        });
    });
    if open_pc {
        app.open_pc_limit_dialog();
    }
    ui.add_space(6.0);

    // ----- Live chart (steps aside on short windows, like WindowFit.ShowsChart) ---------
    let remaining = ui.available_height();
    if remaining > 470.0 {
        let chart_h = (remaining * 0.32).clamp(124.0, 186.0);
        draw_chart(app, ui, chart_h);
        ui.add_space(6.0);
    }

    // ----- Power watch banner (while a transfer watch is running) -------------------------
    crate::ui::power_watch_ui::draw_banner(app, ui);

    // ----- Applications card --------------------------------------------------------------
    draw_apps_card(app, ui);
}

fn draw_chart(app: &OnlApp, ui: &mut Ui, height: f32) {
    let p = app.palette();
    let lang = app.lang;
    ui::card(&p).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                section_title(ui, &p, &text(lang, "Chart_LiveTitle"));
                subtitle(ui, &p, &text(lang, "Chart_LiveSubtitle"));
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                eyebrow(ui, &p, &text(lang, "Chart_WindowLabel"));
                ui.label(RichText::new(text(lang, "Chart_Upload")).size(11.0).color(p.muted));
                legend_swatch(ui, p.upload);
                ui.add_space(8.0);
                ui.label(RichText::new(text(lang, "Chart_Download")).size(11.0).color(p.muted));
                legend_swatch(ui, p.download);
            });
        });
        let max_v = app
            .chart_down
            .iter()
            .chain(app.chart_up.iter())
            .copied()
            .fold(0.0_f64, f64::max)
            .max(1024.0);
        // The chart is always a minute wide with the newest sample at the right edge, so the
        // line scrolls in from the right while the first minute fills (as in OpenNetLimit 1.3.1).
        let samples = app.chart_down.len().max(app.chart_up.len());
        let first_x = 59.0 - samples.saturating_sub(1) as f64;
        let down_pts: Vec<[f64; 2]> = app
            .chart_down
            .iter()
            .enumerate()
            .map(|(i, v)| [first_x + i as f64, *v])
            .collect();
        let up_pts: Vec<[f64; 2]> = app
            .chart_up
            .iter()
            .enumerate()
            .map(|(i, v)| [first_x + i as f64, *v])
            .collect();
        let down_name = text(lang, "Chart_Download");
        let up_name = text(lang, "Chart_Upload");
        let plot_h = (height - 58.0).max(70.0);
        let unit = app.speed_unit;
        Plot::new("live_traffic_plot")
            .height(plot_h)
            .allow_zoom(false)
            .allow_drag(false)
            .allow_scroll(false)
            .allow_double_click_reset(false)
            .show_background(false)
            .show_axes([false, true])
            .show_grid([false, true])
            .include_x(0.0)
            .include_x(59.0)
            .include_y(0.0)
            .include_y(max_v * 1.15)
            .y_axis_formatter(move |mark, _range| speed::format_rate_axis(mark.value, unit))
            .show(ui, |plot_ui| {
                // Translucent fill under each line (same strengths as the original: 0x28
                // download, 0x24 upload), drawn first so the strokes stay crisp on top.
                let area = |color: egui::Color32, alpha: u8, pts: &[[f64; 2]], name: &'static str| {
                    if pts.len() < 2 {
                        return None;
                    }
                    let xs: Vec<f64> = pts.iter().map(|p| p[0]).collect();
                    let ys: Vec<f64> = pts.iter().map(|p| p[1]).collect();
                    let zeros = vec![0.0; ys.len()];
                    Some(
                        FilledArea::new(name, &xs, &zeros, &ys)
                            .fill_color(egui::Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), alpha))
                            .allow_hover(false),
                    )
                };
                if let Some(fill) = area(p.upload, 0x24, &up_pts, "upload_area") {
                    plot_ui.add(fill);
                }
                if let Some(fill) = area(p.download, 0x28, &down_pts, "download_area") {
                    plot_ui.add(fill);
                }
                if !up_pts.is_empty() {
                    plot_ui.line(Line::new(up_name, PlotPoints::from(up_pts)).color(p.upload).width(2.2));
                }
                if !down_pts.is_empty() {
                    plot_ui.line(Line::new(down_name, PlotPoints::from(down_pts)).color(p.download).width(2.2));
                }
            });
    });
}

/// Drops keyboard focus from any inline limit box and forgets half-typed text, so an explicit
/// reorder (a column header click, a pin toggle) always takes effect instead of being held back
/// by a text box that still has focus. (egui clickable labels don't steal focus from a
/// TextEdit, so clicking a header alone would leave the box focused.)
fn stop_inline_editing(app: &mut OnlApp, ui: &Ui) {
    let unit = app.speed_unit;
    for row in app.rows.iter_mut() {
        if row.is_editing_limit {
            row.is_editing_limit = false;
            row.revert_limit_text_unit(unit);
            ui.memory_mut(|m| {
                m.surrender_focus(Id::new(("inline_down", row.pid)));
                m.surrender_focus(Id::new(("inline_up", row.pid)));
            });
        }
    }
}

struct RowVisual {
    label: String,
    tooltip: String,
    icon: Option<egui::TextureId>,
}

/// Resolves each visible row's display label (Windows file description when known), tooltip and
/// icon texture. Names and icons are read once on a background thread and cached by path.
fn ensure_row_visuals(app: &mut OnlApp, ctx: &egui::Context, visible: &[usize]) -> HashMap<usize, RowVisual> {
    let mut out = HashMap::new();
    for &idx in visible {
        let Some(row) = app.rows.get(idx) else { continue };
        let name = row.process_name.clone();
        let path = row.process_path.clone();
        let services = row.services.clone();
        let desc = path.as_deref().and_then(|p| app.app_info.description(p));
        let label = process_view::app_display_label(&name, &services, desc.as_deref());
        let mut icon_tex = None;
        if let Some(p) = path.as_deref() {
            let key = p.to_ascii_lowercase();
            if let Some(existing) = app.app_icons.get(&key) {
                icon_tex = Some(existing.id());
            } else if let Some(pixels) = app.app_info.icon(p) {
                let expected = (pixels.width as usize)
                    .saturating_mul(pixels.height as usize)
                    .saturating_mul(4);
                if pixels.width > 0 && pixels.height > 0 && pixels.rgba.len() == expected {
                    let image = egui::ColorImage::from_rgba_unmultiplied(
                        [pixels.width as usize, pixels.height as usize],
                        &pixels.rgba,
                    );
                    let tex = ctx.load_texture(format!("app-icon:{key}"), image, egui::TextureOptions::LINEAR);
                    icon_tex = Some(tex.id());
                    app.app_icons.insert(key, tex);
                }
            }
        }
        let mut tip = label.clone();
        if !name.is_empty() && !name.eq_ignore_ascii_case(&label) {
            tip.push('\n');
            tip.push_str(&name);
        }
        if let Some(p) = &path {
            tip.push('\n');
            tip.push_str(p);
        }
        out.insert(idx, RowVisual { label, tooltip: tip, icon: icon_tex });
    }
    out
}

fn draw_apps_card(app: &mut OnlApp, ui: &mut Ui) {
    let p = app.palette();
    let lang = app.lang;
    let unit = app.speed_unit;
    let edit_hint = app.edit_hint();
    let can_edit = edit_hint.is_none();
    let admin_restart_needed = !app.is_admin && !app.backend.is_demo();
    let disabled_hint = edit_hint.clone().unwrap_or_default();
    let mut relaunch_admin = false;
    let mut reset_columns_requested = false;
    let mut drags: Vec<(usize, f32)> = Vec::new();
    let mut drag_done = false;
    let mut table_avail = 0.0_f32;
    let card_h = ui.available_height().max(180.0);
    let mut actions: Vec<RowAction> = Vec::new();
    let mut sort_click: Option<SortColumn> = None;
    let mut toggle_pin: Option<String> = None;
    let mut toggle_list_pin = false;
    let mut toggle_expand: Option<u32> = None;
    let mut toggle_group: Option<String> = None;
    let mut ask_toggle: Option<bool> = None;
    let mut open_ask_panel = false;
    let mut inline_error = false;
    let mut select_pid: Option<u32> = None;
    let can_power_watch = crate::ui::power_watch_ui::can_start(app);
    let mut power_watch_process: Option<String> = None;

    // Rows shown this frame: filtered, grouped one row per app (when shareable), with summed rates.
    let now = chrono::Utc::now();
    let visible: Vec<usize> = app
        .rows
        .iter()
        .enumerate()
        .filter(|(_, r)| matches_process_filter(r, &app.process_search, app.active_only, now))
        .map(|(i, _)| i)
        .collect();
    let visuals = ensure_row_visuals(app, ui.ctx(), &visible);
    let groups: Vec<AppGroup> = process_view::group_visible_rows(&app.rows, &visible, &app.rules);
    // Per group: summed download, upload, total down, total up.
    let aggregates: Vec<(i64, i64, i64, i64)> = groups
        .iter()
        .map(|group| {
            let mut down = 0i64;
            let mut up = 0i64;
            let mut total_down = 0i64;
            let mut total_up = 0i64;
            for &idx in &group.rows {
                if let Some(row) = app.rows.get(idx) {
                    down = down.saturating_add(row.download_rate);
                    up = up.saturating_add(row.upload_rate);
                    total_down = total_down.saturating_add(row.total_down);
                    total_up = total_up.saturating_add(row.total_up);
                }
            }
            (down, up, total_down, total_up)
        })
        .collect();

    Frame::new()
        .fill(p.panel)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(12))
        .show(ui, |ui| {
            ui.set_min_height((card_h - 26.0).max(120.0));
            ui.set_width(ui.available_width());

            // Header: title/hint/message on the left, filter and Ask controls on the right.
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    section_title(ui, &p, &text(lang, "ProcessList_Title"));
                    subtitle(ui, &p, &text(lang, "ProcessList_Hint"));
                    if let Some((msg, is_error)) = &app.limit_message {
                        let color = if *is_error { p.danger } else { p.muted };
                        let text_msg = msg.resolve(lang);
                        ui.add(egui::Label::new(RichText::new(text_msg).size(12.0).color(color)).wrap());
                    }
                });
                ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                    ui.vertical(|ui| {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            // Ask mode toggle
                            let mut ask_checked = app.ask.enabled;
                            let ask_resp = ui.add_enabled(can_edit, egui::Checkbox::new(&mut ask_checked, text(lang, "Ask_ModeLabel")));
                            let ask_resp = match &edit_hint {
                                Some(hint) => ask_resp.on_disabled_hover_text(hint),
                                None => ask_resp.on_hover_text(text(lang, "Ask_ModeHint")),
                            };
                            if ask_resp.changed() {
                                ask_toggle = Some(ask_checked);
                            }
                            if !app.ask.pending.is_empty() {
                                let label = app.ask_pending_text();
                                let btn = ui.add(egui::Button::new(RichText::new(label).size(12.5).color(p.warning)).min_size(egui::vec2(0.0, 24.0)));
                                if btn.clicked() {
                                    open_ask_panel = true;
                                }
                            }
                            ui.checkbox(&mut app.active_only, text(lang, "ProcessList_ActiveOnly"))
                                .on_hover_text(text(lang, "ProcessList_ActiveOnlyHint"));
                            // Whole-overview pin: freezes the order of every row at once.
                            let pin_list_label = text(lang, "ProcessList_PinList");
                            let pin_list_resp = ui
                                .horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 3.0;
                                    let icon = ui::pin_toggle(ui, app.pin_overview, p.disabled, p.control_hover, p.accent)
                                        .on_hover_cursor(CursorIcon::PointingHand);
                                    let label_color = if app.pin_overview { p.accent } else { p.text };
                                    let label = ui
                                        .add(
                                            egui::Label::new(RichText::new(&pin_list_label).size(12.0).color(label_color))
                                                .sense(Sense::click()),
                                        )
                                        .on_hover_cursor(CursorIcon::PointingHand);
                                    icon.union(label)
                                })
                                .inner
                                .on_hover_text(text(lang, "ProcessList_PinListHint"));
                            if pin_list_resp.clicked() {
                                toggle_list_pin = true;
                            }
                            let search_w = (ui.available_width() * 0.22).clamp(110.0, 170.0);
                            ui.add(
                                egui::TextEdit::singleline(&mut app.process_search)
                                    .hint_text(text(lang, "ProcessList_SearchPlaceholder"))
                                    .desired_width(search_w),
                            );
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            eyebrow(
                                ui,
                                &p,
                                &crate::localization::format(lang, "StatusBar_ActiveRules", &[&app.active_rule_count.to_string()]),
                            );
                            if app.columns.customized
                                && ui
                                    .add(compact_button(text(lang, "Columns_Reset")))
                                    .on_hover_text(text(lang, "Columns_ResizeHint"))
                                    .clicked()
                            {
                                reset_columns_requested = true;
                            }
                        });
                    });
                });
            });
            ui.add_space(4.0);
            ui::hline(ui, &p);
            ui.add_space(2.0);

            let card_avail = ui.available_width();
            table_avail = (card_avail - 8.0).max(240.0);
            let (eff, total_w) = app.columns.effective(table_avail);
            let c = column_widths(&eff);
            let content_w = total_w + 8.0;
            let list_h = ui.available_height().max(120.0);
            let limit_header_key = if unit.is_bits() { "Column_LimitKilobits" } else { "Column_LimitKbps" };

            // Both axes scroll, so no column can be cut off in a narrow window and the header's
            // resize handles move with the columns.
            ScrollArea::both()
                .id_salt("process_list_scroll")
                .auto_shrink([false, false])
                .max_height(list_h)
                .show(ui, |ui| {
                ui.set_width(content_w);
                // Header row
                let header = Frame::new().fill(p.grid_header).inner_margin(Margin::symmetric(4, 3)).corner_radius(CornerRadius::same(4)).show(ui, |ui| {
                    ui.set_width(total_w);
                    ui.spacing_mut().item_spacing.x = 0.0;
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 0.0;
                        let sort_arrow = |col: SortColumn, app_col: SortColumn, app_dir: SortDirection| -> &'static str {
                            if app_col == col {
                                if app_dir == SortDirection::Ascending { " ▲" } else { " ▼" }
                            } else {
                                ""
                            }
                        };
                        let mut header = |ui: &mut Ui, w: f32, label: String, col: Option<SortColumn>| {
                            cell(ui, w, |ui| {
                                let text_el = RichText::new(label).size(11.0).color(p.muted).strong();
                                if let Some(col) = col {
                                    let resp = ui.add(egui::Label::new(text_el).truncate().sense(Sense::click()));
                                    if resp.clicked() {
                                        sort_click = Some(col);
                                    }
                                } else {
                                    ui.add(egui::Label::new(text_el).truncate());
                                }
                            });
                        };
                        header(ui, c.expand, String::new(), None);
                        header(ui, c.name, format!("{}{}", text(lang, "Column_Process"), sort_arrow(SortColumn::Name, app.sort_column, app.sort_dir)), Some(SortColumn::Name));
                        header(ui, c.pid, format!("{}{}", text(lang, "Column_PID"), sort_arrow(SortColumn::Pid, app.sort_column, app.sort_dir)), Some(SortColumn::Pid));
                        header(ui, c.down, format!("{}{}", text(lang, "Column_DownloadPerSecond"), sort_arrow(SortColumn::Download, app.sort_column, app.sort_dir)), Some(SortColumn::Download));
                        header(ui, c.up, format!("{}{}", text(lang, "Column_UploadPerSecond"), sort_arrow(SortColumn::Upload, app.sort_column, app.sort_dir)), Some(SortColumn::Upload));
                        header(ui, c.total_down, format!("{}{}", text(lang, "Column_TotalDown"), sort_arrow(SortColumn::TotalDown, app.sort_column, app.sort_dir)), Some(SortColumn::TotalDown));
                        header(ui, c.total_up, format!("{}{}", text(lang, "Column_TotalUp"), sort_arrow(SortColumn::TotalUp, app.sort_column, app.sort_dir)), Some(SortColumn::TotalUp));
                        header(ui, c.limit, text(lang, limit_header_key), None);
                        header(ui, c.priority, text(lang, "Column_Priority"), None);
                        header(ui, c.block, String::new(), None);
                    });
                });

                // Resize handles along the right edge of every header column: drag to resize,
                // double-click to restore the designed widths.
                let header_rect = header.response.rect;
                let mut x = header_rect.left() + 4.0;
                for col in 0..table_columns::COLUMN_COUNT - 1 {
                    x += eff[col];
                    let handle = Rect::from_min_max(pos2(x - 3.0, header_rect.top()), pos2(x + 3.0, header_rect.bottom()));
                    let resp = ui.interact(handle, Id::new(("proc_col_handle", col)), Sense::drag());
                    if resp.hovered() || resp.dragged() {
                        ui.ctx().set_cursor_icon(CursorIcon::ResizeHorizontal);
                    }
                    let stroke = Stroke::new(
                        if resp.dragged() { 2.0 } else if resp.hovered() { 1.5 } else { 1.0 },
                        if resp.dragged() { p.accent } else if resp.hovered() { p.muted } else { p.grid_line },
                    );
                    ui.painter().line_segment([pos2(x, header_rect.top() + 3.0), pos2(x, header_rect.bottom() - 3.0)], stroke);
                    if resp.dragged() {
                        let delta = resp.drag_delta().x;
                        if delta != 0.0 {
                            drags.push((col, delta));
                        }
                    }
                    if resp.drag_stopped() {
                        drag_done = true;
                    }
                    if resp.double_clicked() {
                        reset_columns_requested = true;
                    }
                    resp.on_hover_text(text(lang, "Columns_ResizeHint"));
                }

                ui.add_space(2.0);
                if visible.is_empty() {
                    ui.add_space(24.0);
                    ui.vertical_centered(|ui| {
                        subtitle(ui, &p, &text(lang, "ProcessList_SearchPlaceholder"));
                    });
                }
                for (vis_index, group) in groups.iter().enumerate() {
                    let primary = group.rows[0];
                    if primary >= app.rows.len() {
                        continue;
                    }
                    let multi = group.is_multi();
                    let group_expanded = multi && app.expanded_groups.contains(&group.key);
                    let (sum_down, sum_up, sum_total_down, sum_total_up) = aggregates[vis_index];
                    let alt = vis_index % 2 == 1;
                    let visual = visuals.get(&primary);
                    let row = &mut app.rows[primary];
                    let selected = app.selected_pid == Some(row.pid);
                    let pinned = app.pins.contains(&row.process_name);
                    let fill = if selected { p.selection } else if alt { p.grid_alt } else { p.grid_bg };
                    let is_multi = multi;
                    let group_key = group.key.clone();
                    let frame = Frame::new()
                        .fill(fill)
                        .inner_margin(Margin::symmetric(4, 2))
                        .corner_radius(CornerRadius::same(4))
                        .show(ui, |ui| {
                            ui.set_width(total_w);
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 0.0;
                                // Expand toggle: connections for a single process row, the process
                                // list for an app row grouping several processes.
                                cell(ui, c.expand, |ui| {
                                    let expanded = if is_multi { group_expanded } else { row.expanded };
                                    let btn = ui::expand_toggle(ui, expanded, p.muted, p.control_hover, p.accent);
                                    if btn.on_hover_text(text(lang, "Connections_Expand")).clicked() {
                                        if is_multi {
                                            toggle_group = Some(group_key.clone());
                                        } else {
                                            toggle_expand = Some(row.pid);
                                        }
                                    }
                                });

                                // Icon + process/app name + indicators + right-click menu
                                cell(ui, c.name, |ui| {
                                    // Pin toggle: locked rows stay at the top of the list.
                                    let pin = ui::pin_toggle(ui, pinned, p.disabled, p.control_hover, p.accent);
                                    let pin = pin
                                        .on_hover_cursor(CursorIcon::PointingHand)
                                        .on_hover_text(text(lang, if pinned { "ProcessList_UnpinHint" } else { "ProcessList_PinHint" }));
                                    if pin.clicked() {
                                        toggle_pin = Some(row.process_name.clone());
                                    }
                                    // Per-app icon: extracted from the program file, or a painted badge.
                                    match visual.and_then(|v| v.icon) {
                                        Some(tex_id) => {
                                            ui.add_space(2.0);
                                            ui.add(
                                                egui::Image::new(egui::load::SizedTexture::new(tex_id, egui::vec2(18.0, 18.0)))
                                                    .fit_to_exact_size(egui::vec2(18.0, 18.0)),
                                            );
                                            ui.add_space(3.0);
                                        }
                                        None => {
                                            let (rect, _) = ui.allocate_exact_size(egui::vec2(20.0, 18.0), Sense::hover());
                                            let badge = Rect::from_center_size(rect.center(), egui::vec2(18.0, 18.0));
                                            ui.painter().rect_filled(badge, CornerRadius::same(4), p.accent_soft);
                                            let label = visual.map(|v| v.label.as_str()).unwrap_or(row.process_name.as_str());
                                            let glyph = label.chars().find(|c| c.is_alphanumeric()).unwrap_or('?').to_ascii_uppercase().to_string();
                                            ui.painter().text(
                                                badge.center(),
                                                Align2::CENTER_CENTER,
                                                glyph,
                                                egui::FontId::proportional(11.0),
                                                p.accent,
                                            );
                                        }
                                    }
                                    let name_text = visual
                                        .map(|v| v.label.clone())
                                        .unwrap_or_else(|| row.display_name());
                                    let tip = visual.map(|v| v.tooltip.clone()).unwrap_or_else(|| {
                                        let mut t = row.display_name();
                                        if let Some(path) = &row.process_path {
                                            t.push('\n');
                                            t.push_str(path);
                                        }
                                        t
                                    });
                                    let mut resp = ui.add(
                                        egui::Label::new(RichText::new(&name_text).size(12.5).color(p.text))
                                            .sense(Sense::click())
                                            .truncate(),
                                    );
                                    resp = resp.on_hover_text(&tip);
                                    if resp.clicked() {
                                        select_pid = Some(row.pid);
                                    }
                                    if row.is_protected {
                                        let reason = row.protected_reason(lang).unwrap_or_default();
                                        ui.label(RichText::new("●").size(10.0).color(p.disabled)).on_hover_text(reason);
                                    }
                                    if row.is_blocked {
                                        ui.label(RichText::new("●").size(10.0).color(p.danger)).on_hover_text(text(lang, "Limit_Blocked"));
                                    }
                                    let name_clone = row.process_name.clone();
                                    let path_clone = row.process_path.clone();
                                    let services_clone = if row.services.is_empty() { None } else { Some(row.services.clone()) };
                                    let pid = row.pid;
                                    resp.context_menu(|ui| {
                                        ui.set_min_width(210.0);
                                        let pin_label = text(lang, if pinned { "Menu_Unpin" } else { "Menu_Pin" });
                                        if ui.button(pin_label).clicked() {
                                            toggle_pin = Some(name_clone.clone());
                                            ui.close();
                                        }
                                        ui.separator();
                                        if admin_restart_needed {
                                            if ui
                                                .add(egui::Button::new(RichText::new(text(lang, "Menu_RestartAsAdmin")).color(p.accent)))
                                                .clicked()
                                            {
                                                relaunch_admin = true;
                                                ui.close();
                                            }
                                            ui.separator();
                                        }
                                        let resp = ui.add_enabled(can_edit, egui::Button::new(text(lang, "Menu_SetBandwidthLimit")));
                                        let resp = if can_edit { resp } else { resp.on_disabled_hover_text(&disabled_hint) };
                                        if resp.clicked() {
                                            actions.push(RowAction { kind: RowActionKind::OpenLimit, pid, ..Default::default() });
                                            ui.close();
                                        }
                                        let resp = ui.add_enabled_ui(can_edit, |ui| {
                                            ui.menu_button(text(lang, "Menu_LimitTo"), |ui| {
                                                for (label, bytes) in LIMIT_PRESETS {
                                                    if ui.button(*label).clicked() {
                                                        actions.push(RowAction {
                                                            kind: RowActionKind::SetLimit,
                                                            pid,
                                                            name: name_clone.clone(),
                                                            path: path_clone.clone(),
                                                            services: None,
                                                            down: *bytes,
                                                            up: *bytes,
                                                            priority: None,
                                                        });
                                                        ui.close();
                                                    }
                                                }
                                            });
                                        });
                                        if !can_edit {
                                            resp.response.on_disabled_hover_text(&disabled_hint);
                                        }
                                        let block_label = if row.is_blocked { "Inline_Unblock" } else { "Inline_Block" };
                                        let resp = ui.add_enabled(can_edit, egui::Button::new(text(lang, block_label)));
                                        let resp = if can_edit { resp } else { resp.on_disabled_hover_text(&disabled_hint) };
                                        if resp.clicked() {
                                            actions.push(RowAction {
                                                kind: RowActionKind::ToggleBlock,
                                                pid,
                                                name: name_clone.clone(),
                                                path: path_clone.clone(),
                                                services: None,
                                                down: 0,
                                                up: 0,
                                                priority: None,
                                            });
                                            ui.close();
                                        }
                                        let resp = ui.add_enabled(can_edit, egui::Button::new(text(lang, "Menu_RemoveLimit")));
                                        let resp = if can_edit { resp } else { resp.on_disabled_hover_text(&disabled_hint) };
                                        if resp.clicked() {
                                            actions.push(RowAction {
                                                kind: RowActionKind::RemoveAll,
                                                pid,
                                                name: name_clone.clone(),
                                                path: path_clone.clone(),
                                                services: services_clone.clone(),
                                                down: 0,
                                                up: 0,
                                                priority: None,
                                            });
                                            ui.close();
                                        }
                                        ui.separator();
                                        let pw = ui.add_enabled(
                                            can_power_watch,
                                            egui::Button::new(text(lang, "Menu_WhenTransferFinishes")),
                                        );
                                        let pw = if can_power_watch {
                                            pw
                                        } else {
                                            pw.on_disabled_hover_text(text(lang, "PowerWatch_MenuDisabledHint"))
                                        };
                                        if pw.clicked() {
                                            power_watch_process = Some(name_clone.clone());
                                            ui.close();
                                        }
                                    });
                                });

                                // PID (or how many processes share an app row)
                                cell(ui, c.pid, |ui| {
                                    let pid_text = if is_multi {
                                        tr(lang, "ProcessList_GroupProcesses", &[&group.rows.len().to_string()])
                                    } else {
                                        row.pid.to_string()
                                    };
                                    ui.add(egui::Label::new(RichText::new(&pid_text).size(12.0).color(p.muted)).truncate());
                                });
                                // Download / upload rates (summed for a grouped app row)
                                cell(ui, c.down, |ui| {
                                    ui.label(RichText::new(speed::format_rate(sum_down, unit)).size(12.0).color(p.download));
                                });
                                cell(ui, c.up, |ui| {
                                    ui.label(RichText::new(speed::format_rate(sum_up, unit)).size(12.0).color(p.upload));
                                });
                                cell(ui, c.total_down, |ui| {
                                    ui.label(RichText::new(format_bytes(sum_total_down)).size(12.0).color(p.muted));
                                });
                                cell(ui, c.total_up, |ui| {
                                    ui.label(RichText::new(format_bytes(sum_total_up)).size(12.0).color(p.muted));
                                });

                                // Inline limit boxes (one pair for the app; the primary process carries them)
                                cell(ui, c.limit, |ui| {
                                    let cell_hovered = ui.rect_contains_pointer(ui.max_rect());
                                    let can_inline = row.can_edit_inline(lang, edit_hint.as_deref());
                                    let can_limit = can_inline && !row.is_blocked;
                                    if can_limit {
                                        let hint = row.limit_hint(lang, edit_hint.as_deref());
                                        let down_id = Id::new(("inline_down", row.pid));
                                        let up_id = Id::new(("inline_up", row.pid));
                                        ui::arrow_icon(ui, false, p.download);
                                        let down_resp = ui.add(
                                            egui::TextEdit::singleline(&mut row.down_limit_text)
                                                .id(down_id)
                                                .desired_width(60.0)
                                                .font(egui::TextStyle::Small)
                                                .horizontal_align(Align::RIGHT),
                                        );
                                        ui::arrow_icon(ui, true, p.upload);
                                        let up_resp = ui.add(
                                            egui::TextEdit::singleline(&mut row.up_limit_text)
                                                .id(up_id)
                                                .desired_width(60.0)
                                                .font(egui::TextStyle::Small)
                                                .horizontal_align(Align::RIGHT),
                                        );
                                        let boxes_rect = down_resp.rect.union(up_resp.rect);
                                        // Live hints in the other unit join the usual limit hint on hover.
                                        let mut hover_hint = hint.clone();
                                        let dh = speed::speed_hint(&row.down_limit_text, unit);
                                        let uh = speed::speed_hint(&row.up_limit_text, unit);
                                        if !dh.is_empty() {
                                            hover_hint.push_str(&format!("\n↓ {dh}"));
                                        }
                                        if !uh.is_empty() {
                                            hover_hint.push_str(&format!("\n↑ {uh}"));
                                        }
                                        let _down_resp = down_resp.on_hover_text(&hover_hint);
                                        let _up_resp = up_resp.on_hover_text(&hover_hint);
                                        let down_focus = ui.memory(|m| m.has_focus(down_id));
                                        let up_focus = ui.memory(|m| m.has_focus(up_id));
                                        if down_focus || up_focus {
                                            row.is_editing_limit = true;
                                        }
                                        // An empty limit box says "No limit" only on the row being
                                        // pointed at or typed in, so a long list stays quiet.
                                        let empty = row.down_limit_text.trim().is_empty() && row.up_limit_text.trim().is_empty();
                                        if empty && !(down_focus || up_focus) && (cell_hovered || row.is_editing_limit) {
                                            ui.painter().text(
                                                boxes_rect.center(),
                                                Align2::CENTER_CENTER,
                                                text(lang, "ProcessList_NoLimit"),
                                                egui::FontId::proportional(11.0),
                                                p.muted,
                                            );
                                        }
                                        let escape = ui.input(|i| i.key_pressed(egui::Key::Escape));
                                        let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
                                        let commit = (enter && (down_focus || up_focus)) || (!down_focus && !up_focus && row.is_editing_limit);
                                        if escape && (down_focus || up_focus) {
                                            row.revert_limit_text_unit(unit);
                                            row.is_editing_limit = false;
                                            ui.memory_mut(|m| m.surrender_focus(down_id));
                                            ui.memory_mut(|m| m.surrender_focus(up_id));
                                        } else if commit {
                                            row.is_editing_limit = false;
                                            match (
                                                speed::try_bytes(&row.down_limit_text, unit, row.down_limit),
                                                speed::try_bytes(&row.up_limit_text, unit, row.up_limit),
                                            ) {
                                                (Some(down), Some(up)) => {
                                                    if down == row.down_limit && up == row.up_limit {
                                                        row.revert_limit_text_unit(unit);
                                                    } else if down == 0 && up == 0 {
                                                        actions.push(RowAction {
                                                            kind: RowActionKind::ClearLimit,
                                                            pid: row.pid,
                                                            name: row.process_name.clone(),
                                                            path: row.process_path.clone(),
                                                            ..Default::default()
                                                        });
                                                    } else {
                                                        actions.push(RowAction {
                                                            kind: RowActionKind::SetLimit,
                                                            pid: row.pid,
                                                            name: row.process_name.clone(),
                                                            path: row.process_path.clone(),
                                                            services: None,
                                                            down,
                                                            up,
                                                            priority: None,
                                                        });
                                                    }
                                                }
                                                _ => {
                                                    row.revert_limit_text_unit(unit);
                                                    inline_error = true;
                                                }
                                            }
                                            if down_focus || up_focus {
                                                ui.memory_mut(|m| m.surrender_focus(down_id));
                                                ui.memory_mut(|m| m.surrender_focus(up_id));
                                            }
                                        }
                                    } else {
                                        let color = if row.is_blocked { p.danger } else { p.muted };
                                        let text_limit = row.limit_text_unit(lang, unit);
                                        let resp = ui.add(egui::Label::new(RichText::new(&text_limit).size(12.0).color(color)).truncate());
                                        let hint = row.limit_hint(lang, edit_hint.as_deref());
                                        resp.on_hover_text(hint);
                                    }
                                });

                                // Priority
                                cell(ui, c.priority, |ui| {
                                    let can_limit = row.can_edit_inline(lang, edit_hint.as_deref()) && !row.is_blocked;
                                    let hint = row.limit_hint(lang, edit_hint.as_deref());
                                    ui.add_enabled_ui(can_limit, |ui| {
                                        egui::ComboBox::from_id_salt(("priority", row.pid))
                                            .selected_text(RichText::new(priority_name(lang, row.priority)).size(12.0))
                                            .width(78.0)
                                            .show_ui(ui, |ui| {
                                                for option in [TrafficPriority::Low, TrafficPriority::Normal, TrafficPriority::High] {
                                                    if ui.selectable_label(row.priority == option, priority_name(lang, option)).clicked() && row.priority != option {
                                                        actions.push(RowAction {
                                                            kind: RowActionKind::SetPriority,
                                                            pid: row.pid,
                                                            name: row.process_name.clone(),
                                                            path: row.process_path.clone(),
                                                            priority: Some(option),
                                                            ..Default::default()
                                                        });
                                                    }
                                                }
                                            });
                                    })
                                    .response
                                    .on_hover_text(hint);
                                });

                                // Block / Unblock
                                cell(ui, c.block, |ui| {
                                    let can_inline = row.can_edit_inline(lang, edit_hint.as_deref());
                                    let label = row.block_button_text(lang);
                                    let mut button = compact_button(label);
                                    if row.is_blocked {
                                        button = button.fill(p.control).stroke(Stroke::new(1.0, p.danger));
                                    }
                                    let resp = ui.add_enabled(can_inline, button).on_hover_text(row.block_hint(lang, edit_hint.as_deref()));
                                    if resp.clicked() {
                                        actions.push(RowAction {
                                            kind: RowActionKind::ToggleBlock,
                                            pid: row.pid,
                                            name: row.process_name.clone(),
                                            path: row.process_path.clone(),
                                            ..Default::default()
                                        });
                                    }
                                });
                            });

                            // Open connections under an expanded single-process row.
                            if !is_multi && row.expanded {
                                Frame::new()
                                    .fill(p.raised)
                                    .stroke(Stroke::new(1.0, p.grid_line))
                                    .corner_radius(CornerRadius::same(6))
                                    .inner_margin(Margin::symmetric(30, 6))
                                    .show(ui, |ui| {
                                        ui.set_width(ui.available_width());
                                        if row.connections.is_empty() {
                                            subtitle(ui, &p, &text(lang, "Connections_None"));
                                        } else {
                                            let conn_w = ui.available_width();
                                            let proto_w = 44.0;
                                            let rate_w = 78.0;
                                            let total_w2 = 82.0;
                                            let port_w = 46.0;
                                            let remote_w = (conn_w - proto_w - rate_w * 2.0 - total_w2 * 2.0 - port_w).max(120.0);
                                            for conn in &row.connections {
                                                ui.horizontal(|ui| {
                                                    cell(ui, proto_w, |ui| {
                                                        ui.label(RichText::new(&conn.protocol).size(11.5).color(p.muted));
                                                    });
                                                    cell(ui, remote_w, |ui| {
                                                        ui.add(egui::Label::new(RichText::new(&conn.remote).size(12.0).color(p.text)).truncate())
                                                            .on_hover_text(&conn.remote_address);
                                                    });
                                                    cell(ui, rate_w, |ui| {
                                                        ui.label(RichText::new(speed::format_rate(conn.download_rate, unit)).size(11.5).color(p.download));
                                                    });
                                                    cell(ui, rate_w, |ui| {
                                                        ui.label(RichText::new(speed::format_rate(conn.upload_rate, unit)).size(11.5).color(p.upload));
                                                    });
                                                    cell(ui, total_w2, |ui| {
                                                        ui.label(RichText::new(format_bytes(conn.bytes_received)).size(11.5).color(p.muted));
                                                    });
                                                    cell(ui, total_w2, |ui| {
                                                        ui.label(RichText::new(format_bytes(conn.bytes_sent)).size(11.5).color(p.muted));
                                                    });
                                                    cell(ui, port_w, |ui| {
                                                        ui.label(RichText::new(format!(":{}", conn.local_port)).size(11.5).color(p.muted));
                                                    });
                                                });
                                            }
                                        }
                                    });
                            }
                        });
                    if pinned {
                        // Accent bar along the left edge marks the locked rows.
                        let r = frame.response.rect;
                        ui.painter().rect_filled(
                            Rect::from_min_max(pos2(r.left(), r.top() + 2.0), pos2(r.left() + 2.0, r.bottom() - 2.0)),
                            CornerRadius::same(1),
                            p.accent,
                        );
                    }
                    // An expanded app row lists each process with its own rates and limit.
                    if multi && group_expanded {
                        let block_w = 4.0_f32;
                        Frame::new()
                            .fill(p.raised)
                            .stroke(Stroke::new(1.0, p.grid_line))
                            .corner_radius(CornerRadius::same(6))
                            .inner_margin(Margin::symmetric(44, 6))
                            .show(ui, |ui| {
                                ui.set_width((total_w - 90.0).max(300.0));
                                let down_w = 96.0;
                                let up_w = 96.0;
                                let td_w = 96.0;
                                let tu_w = 96.0;
                                let limit_w = 176.0;
                                let rest = (ui.available_width() - down_w - up_w - td_w - tu_w - limit_w - block_w).max(150.0);
                                let pid_w = 56.0;
                                let name_w = (rest - pid_w).max(96.0);
                                for &child_index in &group.rows {
                                    let Some(child) = app.rows.get(child_index) else { continue };
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = 0.0;
                                        cell(ui, block_w, |_ui| {});
                                        cell(ui, name_w, |ui| {
                                            let child_label = visuals
                                                .get(&child_index)
                                                .map(|v| v.label.clone())
                                                .unwrap_or_else(|| child.display_name());
                                            ui.add(egui::Label::new(RichText::new(child_label).size(11.5).color(p.text)).truncate());
                                        });
                                        cell(ui, pid_w, |ui| {
                                            ui.label(RichText::new(child.pid.to_string()).size(11.5).color(p.muted));
                                        });
                                        cell(ui, down_w, |ui| {
                                            ui.label(RichText::new(speed::format_rate(child.download_rate, unit)).size(11.5).color(p.download));
                                        });
                                        cell(ui, up_w, |ui| {
                                            ui.label(RichText::new(speed::format_rate(child.upload_rate, unit)).size(11.5).color(p.upload));
                                        });
                                        cell(ui, td_w, |ui| {
                                            ui.label(RichText::new(format_bytes(child.total_down)).size(11.5).color(p.muted));
                                        });
                                        cell(ui, tu_w, |ui| {
                                            ui.label(RichText::new(format_bytes(child.total_up)).size(11.5).color(p.muted));
                                        });
                                        cell(ui, limit_w, |ui| {
                                            let limit = child.limit_text_unit(lang, unit);
                                            ui.add(egui::Label::new(RichText::new(limit).size(11.5).color(p.muted)).truncate());
                                        });
                                    });
                                }
                            });
                    }
                }
            });
        });

    // ----- Apply column width changes -------------------------------------------------------
    if reset_columns_requested {
        app.columns.reset();
    } else if !drags.is_empty() {
        for (col, delta) in drags.drain(..) {
            app.columns.drag(col, delta, table_avail);
        }
        if drag_done {
            app.columns.save();
        }
    }

    // ----- Apply deferred UI actions -------------------------------------------------------
    if let Some(pid) = select_pid {
        app.selected_pid = Some(pid);
    }
    if let Some(pid) = toggle_expand {
        if let Some(row) = app.rows.iter_mut().find(|r| r.pid == pid) {
            row.expanded = !row.expanded;
            if !row.expanded {
                row.connections.clear();
                row.connections_read_at = None;
            }
        }
    }
    if let Some(key) = toggle_group {
        if !app.expanded_groups.remove(&key) {
            app.expanded_groups.insert(key);
        }
    }
    if let Some(col) = sort_click {
        if app.sort_column == col {
            app.sort_dir = app.sort_dir.toggled();
        } else {
            app.sort_column = col;
            app.sort_dir = match col {
                SortColumn::Name | SortColumn::Pid => SortDirection::Ascending,
                _ => SortDirection::Descending,
            };
        }
        crate::process_sort::save(app.sort_column, app.sort_dir);
        // A header click is an explicit reorder request: end any inline edit first so a limit box
        // that kept keyboard focus can't hold the sort back.
        stop_inline_editing(app, ui);
        if app.pin_overview {
            // An explicit column sort re-orders the pinned overview: its base order becomes the
            // chosen column's order (ignoring pins), then per-app pins still lead on top.
            let no_pins = crate::process_pins::ProcessPins::default();
            crate::process_view::sort_rows(&mut app.rows, app.sort_column, app.sort_dir, false, &no_pins);
            app.overview_order = app.rows.iter().map(crate::process_view::row_order_key).collect();
            crate::process_view::sort_rows_frozen(&mut app.rows, &app.overview_order, &app.pins);
        } else {
            crate::process_view::sort_rows(&mut app.rows, app.sort_column, app.sort_dir, false, &app.pins);
        }
    }
    if let Some(name) = toggle_pin {
        stop_inline_editing(app, ui);
        app.pins.toggle(&name);
        app.pins.save();
        if app.pin_overview {
            crate::process_view::sort_rows_frozen(&mut app.rows, &app.overview_order, &app.pins);
        } else {
            crate::process_view::sort_rows(&mut app.rows, app.sort_column, app.sort_dir, false, &app.pins);
        }
    }
    if toggle_list_pin {
        app.pin_overview = !app.pin_overview;
        crate::process_pins::save_list_pinned(app.pin_overview);
        if app.pin_overview {
            // Freeze the overview exactly as it is on screen right now.
            app.overview_order = app.rows.iter().map(crate::process_view::row_order_key).collect();
        } else {
            stop_inline_editing(app, ui);
            app.overview_order.clear();
            crate::process_view::sort_rows(&mut app.rows, app.sort_column, app.sort_dir, false, &app.pins);
        }
    }
    if inline_error {
        let msg = crate::rules_view::Msg::new("Inline_BadNumber", &[]);
        let resolved = msg.resolve(lang);
        app.limit_message = Some((msg, true));
        app.toast.show(crate::toast::Toast::error(resolved), std::time::Instant::now());
    }
    if open_ask_panel && !app.ask.pending.is_empty() {
        app.ask_panel_open = true;
    }
    if let Some(enabled) = ask_toggle {
        app.send(Job::ToggleAskMode(enabled));
    }
    if relaunch_admin {
        let ctx = ui.ctx().clone();
        app.relaunch_as_admin(&ctx);
    }
    if let Some(process_name) = power_watch_process {
        crate::ui::power_watch_ui::open_dialog(app, &process_name);
    }
    let lang = app.lang;
    for action in actions {
        match action.kind {
            RowActionKind::None => {}
            RowActionKind::OpenLimit => {
                if let Some(row) = app.rows.iter().find(|r| r.pid == action.pid).cloned() {
                    app.open_set_limit_for_row(&row);
                }
            }
            RowActionKind::SetLimit => {
                let services = action.services.clone();
                app.send(Job::AppSetLimit {
                    pid: action.pid,
                    process_name: action.name,
                    process_path: action.path,
                    service_name: None,
                    down: action.down,
                    up: action.up,
                });
                let _ = services;
            }
            RowActionKind::ClearLimit => {
                if let Some(row) = app.rows.iter_mut().find(|r| r.pid == action.pid) {
                    row.is_editing_limit = false;
                }
                app.send(Job::AppClearLimit { pid: action.pid, process_name: action.name, process_path: action.path });
            }
            RowActionKind::ToggleBlock => {
                let block = app.rows.iter().find(|r| r.pid == action.pid).map(|r| !r.is_blocked).unwrap_or(true);
                if block {
                    app.send(Job::AppBlock { pid: action.pid, process_name: action.name, process_path: action.path });
                } else {
                    app.send(Job::AppUnblock { pid: action.pid, process_name: action.name, process_path: action.path });
                }
            }
            RowActionKind::SetPriority => {
                if let Some(priority) = action.priority {
                    app.send(Job::AppSetPriority {
                        pid: action.pid,
                        process_name: action.name,
                        process_path: action.path,
                        priority,
                    });
                }
            }
            RowActionKind::RemoveAll => {
                app.send(Job::AppRemoveAll {
                    pid: action.pid,
                    process_name: action.name,
                    process_path: action.path,
                    services: action.services,
                });
            }
        }
    }
    let _ = lang;
}
