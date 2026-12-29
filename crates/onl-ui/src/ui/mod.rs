//! Shared egui styling: the Dark/Light palettes ported from `ThemeManager.cs`, card frames and
//! small widget helpers used by every screen.

pub mod alerts_shortcuts_ui;
pub mod connection_log_tab;
pub mod dialogs;
pub mod history_tab;
pub mod ip_names_ui;
pub mod port_lookup_ui;
pub mod power_watch_ui;
pub mod profiles_ui;
pub mod quality_ui;
pub mod realtime;
pub mod rules_tab;
pub mod service_settings_ui;
pub mod settings_tab;
pub mod update_ui;
pub mod url_log_ui;

use crate::localization::text;
use crate::settings::Theme;
use eframe::egui::{self, Color32, CornerRadius, Frame, Margin, RichText, Stroke, Ui};

pub const fn rgb(hex: u32) -> Color32 {
    Color32::from_rgb((hex >> 16) as u8, ((hex >> 8) & 0xFF) as u8, (hex & 0xFF) as u8)
}

/// The palette keys the original WPF app swapped between Dark and Light.
#[derive(Clone, Copy, Debug)]
pub struct Palette {
    pub window: Color32,
    pub panel: Color32,
    pub raised: Color32,
    pub control: Color32,
    pub control_hover: Color32,
    pub input: Color32,
    pub input_border: Color32,
    pub text: Color32,
    pub muted: Color32,
    pub border: Color32,
    pub grid_bg: Color32,
    pub grid_header: Color32,
    pub grid_alt: Color32,
    pub grid_line: Color32,
    pub selection: Color32,
    pub selection_text: Color32,
    pub disabled: Color32,
    pub statusbar: Color32,
    pub accent: Color32,
    pub accent_soft: Color32,
    pub download: Color32,
    pub upload: Color32,
    pub success: Color32,
    pub warning: Color32,
    pub danger: Color32,
}

pub fn palette(theme: Theme) -> Palette {
    match theme {
        Theme::Dark => Palette {
            window: rgb(0x080D16),
            panel: rgb(0x0F1726),
            raised: rgb(0x131E30),
            control: rgb(0x172337),
            control_hover: rgb(0x1F304A),
            input: rgb(0x0B1220),
            input_border: rgb(0x2B3D58),
            text: rgb(0xF4F7FB),
            muted: rgb(0x93A4BC),
            border: rgb(0x22324A),
            grid_bg: rgb(0x0B1321),
            grid_header: rgb(0x111C2D),
            grid_alt: rgb(0x0E1929),
            grid_line: rgb(0x1D2B41),
            selection: rgb(0x123D55),
            selection_text: rgb(0xFFFFFF),
            disabled: rgb(0x627086),
            statusbar: rgb(0x0B1220),
            accent: rgb(0x27C7F3),
            accent_soft: rgb(0x153C4B),
            download: rgb(0x2CCAF6),
            upload: rgb(0x4BE5A2),
            success: rgb(0x4BE5A2),
            warning: rgb(0xF2C66D),
            danger: rgb(0xF27887),
        },
        Theme::Light => Palette {
            window: rgb(0xF3F7FB),
            panel: rgb(0xFFFFFF),
            raised: rgb(0xF8FBFE),
            control: rgb(0xEAF1F7),
            control_hover: rgb(0xDFEAF3),
            input: rgb(0xFFFFFF),
            input_border: rgb(0xAFC0D0),
            text: rgb(0x142033),
            muted: rgb(0x5E6F84),
            border: rgb(0xD5E0EA),
            grid_bg: rgb(0xFFFFFF),
            grid_header: rgb(0xF0F5F9),
            grid_alt: rgb(0xF7FAFC),
            grid_line: rgb(0xE1E9F0),
            selection: rgb(0xD8F2FA),
            selection_text: rgb(0x142033),
            disabled: rgb(0x8594A6),
            statusbar: rgb(0xEAF1F7),
            accent: rgb(0x007FA8),
            accent_soft: rgb(0xDDF3F8),
            download: rgb(0x008FC2),
            upload: rgb(0x168A5E),
            success: rgb(0x168A5E),
            warning: rgb(0xA66A05),
            danger: rgb(0xB53A4A),
        },
    }
}

/// Applies the egui visuals for the chosen theme at 100% text size.
pub fn apply_theme(ctx: &egui::Context, theme: Theme) {
    apply_theme_scaled(ctx, theme, 1.0);
}

/// Applies the egui visuals for the chosen theme and text size (100% = 1.0, 115% = 1.15, ...).
pub fn apply_theme_scaled(ctx: &egui::Context, theme: Theme, scale: f32) {
    let scale = if scale.is_finite() { scale.clamp(0.8, 2.0) } else { 1.0 };
    let p = palette(theme);
    let mut visuals = match theme {
        Theme::Dark => egui::Visuals::dark(),
        Theme::Light => egui::Visuals::light(),
    };
    visuals.panel_fill = p.window;
    visuals.window_fill = p.panel;
    visuals.window_stroke = Stroke::new(1.0, p.border);
    visuals.extreme_bg_color = p.input;
    visuals.faint_bg_color = p.grid_alt;
    visuals.window_corner_radius = CornerRadius::same(10);
    visuals.menu_corner_radius = CornerRadius::same(6);
    visuals.selection.bg_fill = p.selection;
    visuals.selection.stroke = Stroke::new(1.0, p.accent);
    visuals.hyperlink_color = p.accent;
    visuals.warn_fg_color = p.warning;
    visuals.error_fg_color = p.danger;

    visuals.widgets.noninteractive.bg_fill = p.panel;
    visuals.widgets.noninteractive.weak_bg_fill = p.panel;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, p.border);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, p.text);

    visuals.widgets.inactive.bg_fill = p.control;
    visuals.widgets.inactive.weak_bg_fill = p.control;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, p.input_border);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, p.text);

    visuals.widgets.hovered.bg_fill = p.control_hover;
    visuals.widgets.hovered.weak_bg_fill = p.control_hover;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, p.accent);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, p.text);

    visuals.widgets.active.bg_fill = p.selection;
    visuals.widgets.active.weak_bg_fill = p.selection;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0, p.accent);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0, p.selection_text);

    visuals.widgets.open.bg_fill = p.control_hover;
    visuals.widgets.open.weak_bg_fill = p.control_hover;
    visuals.widgets.open.bg_stroke = Stroke::new(1.0, p.accent);
    visuals.widgets.open.fg_stroke = Stroke::new(1.0, p.text);

    ctx.set_theme(match theme {
        Theme::Dark => egui::ThemePreference::Dark,
        Theme::Light => egui::ThemePreference::Light,
    });
    ctx.set_visuals(visuals);

    ctx.all_styles_mut(|style| {
        style.spacing.item_spacing = egui::vec2(8.0 * scale, 6.0 * scale);
        style.spacing.button_padding = egui::vec2(10.0 * scale, 4.0 * scale);
        style.spacing.interact_size.y = 24.0 * scale;
        style.spacing.scroll.bar_width = 8.0;
        style.text_styles.insert(egui::TextStyle::Body, egui::FontId::proportional(13.5 * scale));
        style.text_styles.insert(egui::TextStyle::Button, egui::FontId::proportional(13.0 * scale));
        style.text_styles.insert(egui::TextStyle::Small, egui::FontId::proportional(11.5 * scale));
        style.text_styles.insert(egui::TextStyle::Heading, egui::FontId::proportional(18.0 * scale));
        style.text_styles.insert(egui::TextStyle::Monospace, egui::FontId::monospace(12.5 * scale));
    });
}

/// Loads a system CJK font as a fallback so Simplified Chinese labels render instead of tofu.
pub fn install_fonts(ctx: &egui::Context) {
    const CANDIDATES: &[&str] = &[
        r"C:\Windows\Fonts\msyh.ttc",
        r"C:\Windows\Fonts\msyh.ttf",
        r"C:\Windows\Fonts\msyhbd.ttc",
        r"C:\Windows\Fonts\simsun.ttc",
        r"C:\Windows\Fonts\simhei.ttf",
        r"C:\Windows\Fonts\Deng.ttf",
        r"C:\Windows\Fonts\msjh.ttc",
        r"C:\Windows\Fonts\NotoSansCJK-Regular.ttc",
    ];
    for path in CANDIDATES {
        let Ok(bytes) = std::fs::read(path) else { continue };
        if bytes.len() < 1024 {
            continue;
        }
        let mut fonts = egui::FontDefinitions::default();
        fonts
            .font_data
            .insert("cjk-fallback".to_string(), std::sync::Arc::new(egui::FontData::from_owned(bytes)));
        for family in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
            fonts.families.entry(family).or_default().push("cjk-fallback".to_string());
        }
        ctx.set_fonts(fonts);
        return;
    }
}

pub fn card(p: &Palette) -> Frame {
    Frame::new()
        .fill(p.panel)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(12))
}

pub fn plain_card(p: &Palette) -> Frame {
    card(p).inner_margin(Margin::same(0))
}

pub fn eyebrow(ui: &mut Ui, p: &Palette, s: &str) {
    ui.label(RichText::new(s).size(10.5).color(p.muted).strong());
}

pub fn section_title(ui: &mut Ui, p: &Palette, s: &str) {
    ui.label(RichText::new(s).size(15.0).color(p.text).strong());
}

pub fn subtitle(ui: &mut Ui, p: &Palette, s: &str) {
    ui.label(RichText::new(s).size(11.5).color(p.muted));
}

pub fn subtitle_wrapped(ui: &mut Ui, p: &Palette, s: &str) {
    ui.add(egui::Label::new(RichText::new(s).size(11.5).color(p.muted)).wrap());
}

pub fn hline(ui: &mut Ui, p: &Palette) {
    let width = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(egui::vec2(width, 1.0), egui::Sense::hover());
    ui.painter().rect_filled(rect, 0.0, p.border);
}

pub fn compact_button(label: impl Into<String>) -> egui::Button<'static> {
    egui::Button::new(RichText::new(label.into()).size(12.5)).min_size(egui::vec2(0.0, 24.0))
}

pub fn primary_button(p: &Palette, label: impl Into<String>) -> egui::Button<'static> {
    egui::Button::new(RichText::new(label.into()).size(12.5).strong().color(p.accent))
        .fill(p.accent_soft)
        .stroke(Stroke::new(1.0, p.accent))
        .min_size(egui::vec2(0.0, 24.0))
}

/// A fixed-width cell in a hand-rolled table row.
pub fn cell(ui: &mut Ui, width: f32, add: impl FnOnce(&mut Ui)) {
    ui.allocate_ui_with_layout(
        egui::vec2(width, 26.0),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            ui.set_width(width);
            ui.set_max_width(width);
            add(ui);
        },
    );
}

/// A painted triangle toggle for expanding a row's connections. Painted rather than a font glyph
/// so it renders with every font setup.
pub fn expand_toggle(ui: &mut Ui, expanded: bool, idle: Color32, hover_bg: Color32, accent: Color32) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(18.0, 18.0), egui::Sense::click());
    if resp.hovered() || resp.dragged() {
        ui.painter().rect_filled(rect.shrink(1.0), CornerRadius::same(3), hover_bg);
    }
    let color = if expanded || resp.hovered() { accent } else { idle };
    let c = rect.center();
    let points = if expanded {
        vec![
            egui::pos2(c.x - 4.0, c.y - 2.0),
            egui::pos2(c.x + 4.0, c.y - 2.0),
            egui::pos2(c.x, c.y + 3.0),
        ]
    } else {
        vec![
            egui::pos2(c.x - 2.0, c.y - 4.0),
            egui::pos2(c.x + 3.0, c.y),
            egui::pos2(c.x - 2.0, c.y + 4.0),
        ]
    };
    ui.painter().add(egui::Shape::convex_polygon(points, color, Stroke::NONE));
    resp
}

/// A painted pushpin toggle for the application list. Pinned rows stay at the top of the list.
/// The pin is upright (flat head cap, tapered body, needle) so it doesn't read as a magnifying
/// glass: accent when pinned or hovered, a quiet grey otherwise.
pub fn pin_toggle(ui: &mut Ui, pinned: bool, idle: Color32, hover_bg: Color32, accent: Color32) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(18.0, 18.0), egui::Sense::click());
    if resp.hovered() || resp.dragged() {
        ui.painter().rect_filled(rect.shrink(1.0), CornerRadius::same(3), hover_bg);
    }
    let color = if pinned || resp.hovered() { accent } else { idle };
    let c = rect.center();
    let painter = ui.painter();
    // Head cap.
    painter.rect_filled(
        egui::Rect::from_min_max(egui::pos2(c.x - 4.4, c.y - 6.0), egui::pos2(c.x + 4.4, c.y - 3.6)),
        CornerRadius::same(1),
        color,
    );
    // Tapered body with a little gap under the cap so the two shapes read separately.
    let body = vec![
        egui::pos2(c.x - 3.3, c.y - 2.6),
        egui::pos2(c.x + 3.3, c.y - 2.6),
        egui::pos2(c.x + 1.1, c.y + 2.0),
        egui::pos2(c.x - 1.1, c.y + 2.0),
    ];
    painter.add(egui::Shape::convex_polygon(body, color, Stroke::NONE));
    // Needle.
    painter.line_segment(
        [egui::pos2(c.x, c.y + 2.0), egui::pos2(c.x, c.y + 6.4)],
        Stroke::new(1.5, color),
    );
    resp
}

/// A painted down/up arrow, used before the inline download/upload limit boxes.
pub fn arrow_icon(ui: &mut Ui, up: bool, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(10.0, 16.0), egui::Sense::hover());
    let c = rect.center();
    let stroke = Stroke::new(1.5, color);
    if up {
        ui.painter().line_segment([egui::pos2(c.x, c.y + 4.5), egui::pos2(c.x, c.y - 3.0)], stroke);
        ui.painter().add(egui::Shape::convex_polygon(
            vec![
                egui::pos2(c.x - 3.5, c.y - 2.0),
                egui::pos2(c.x + 3.5, c.y - 2.0),
                egui::pos2(c.x, c.y - 6.0),
            ],
            color,
            Stroke::NONE,
        ));
    } else {
        ui.painter().line_segment([egui::pos2(c.x, c.y - 4.5), egui::pos2(c.x, c.y + 3.0)], stroke);
        ui.painter().add(egui::Shape::convex_polygon(
            vec![
                egui::pos2(c.x - 3.5, c.y + 2.0),
                egui::pos2(c.x + 3.5, c.y + 2.0),
                egui::pos2(c.x, c.y + 6.0),
            ],
            color,
            Stroke::NONE,
        ));
    }
}

/// A painted status dot (font independent).
pub fn status_dot(ui: &mut Ui, color: Color32, size: f32) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());
    ui.painter().circle_filled(rect.center(), (size * 0.32).max(2.5), color);
    resp
}

/// The OpenNetLimit-RS logo: the orange gear and circuit emblem with "RS" and flow arrows.
const LOGO_PNG: &[u8] = include_bytes!("../../assets/logo-128.png");

/// The header badge: this port's own logo, loaded once into a texture.
pub fn logo_badge(ui: &mut Ui, _p: &Palette) {
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(40.0, 40.0), egui::Sense::click());
    let ctx = ui.ctx().clone();
    let id = egui::Id::new("onl_logo_badge_texture");
    let texture = match ctx.data(|d| d.get_temp::<egui::TextureHandle>(id)) {
        Some(texture) => texture,
        None => {
            let image = image::load_from_memory(LOGO_PNG).expect("embedded logo.png").to_rgba8();
            let size = [image.width() as usize, image.height() as usize];
            let color = egui::ColorImage::from_rgba_unmultiplied(size, image.as_raw());
            let texture = ctx.load_texture("onl_logo_badge", color, egui::TextureOptions::LINEAR);
            ctx.data_mut(|d| d.insert_temp(id, texture.clone()));
            texture
        }
    };
    ui.painter().image(
        texture.id(),
        rect,
        egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
        Color32::WHITE,
    );
    let _ = resp;
}

/// A banner shown when the UI isn't elevated: explains why editing controls are disabled and
/// offers to relaunch with the UAC prompt.
pub fn draw_admin_banner(app: &mut crate::app::OnlApp, ui: &mut Ui) {
    if app.is_admin || app.backend.is_demo() {
        return;
    }
    let p = palette(app.theme);
    let lang = app.lang;
    let mut restart = false;
    Frame::new()
        .fill(p.raised)
        .stroke(Stroke::new(1.0, p.warning))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                status_dot(ui, p.warning, 16.0);
                ui.add(egui::Label::new(RichText::new(text(lang, "AdminBanner_Text")).size(12.5).color(p.text)).wrap());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.add(primary_button(&p, text(lang, "AdminBanner_Button"))).clicked() {
                        restart = true;
                    }
                });
            });
        });
    ui.add_space(6.0);
    if restart {
        app.relaunch_as_admin(ui.ctx());
    }
}

/// A muted single-line label that truncates and shows the full text on hover.
pub fn ellipsis_label(ui: &mut Ui, text: &str, color: Color32, size: f32) {
    if text.is_empty() {
        return;
    }
    let truncated: String = if text.chars().count() > 42 {
        let mut s: String = text.chars().take(41).collect();
        s.push('…');
        s
    } else {
        text.to_string()
    };
    let resp = ui.add(egui::Label::new(RichText::new(truncated).size(size).color(color)).truncate());
    if resp.hovered() || resp.contains_pointer() {
        resp.on_hover_text(text);
    }
}

/// Formats the current local UTC offset in seconds (east positive).
pub fn local_offset_seconds() -> i32 {
    use chrono::Offset;
    chrono::Local::now().offset().fix().local_minus_utc()
}

/// The header status pill: demo mode, connecting, or the engine status from the last poll.
fn header_pill(app: &crate::app::OnlApp) -> crate::process_view::StatusPill {
    use crate::process_view::{status_from_diagnostics, StatusLevel, StatusPill};
    use crate::worker::Mode;
    let lang = app.lang;
    if app.backend.demo_forced() {
        return StatusPill {
            text: text(lang, "Demo_ModeDetail"),
            detail: Some(text(lang, "Demo_ShowingSampleData")),
            level: StatusLevel::Warning,
            paused: false,
        };
    }
    if app.backend.mode == Mode::Connecting {
        return StatusPill {
            text: text(lang, "Status_Connecting"),
            detail: None,
            level: StatusLevel::Disconnected,
            paused: false,
        };
    }
    if app.backend.is_demo() {
        let reason = app
            .backend
            .detail
            .clone()
            .unwrap_or_else(|| text(lang, "Status_ServiceNotRunning"));
        let mut pill = status_from_diagnostics(lang, None, None, Some(&reason));
        pill.detail = Some(format!(
            "{} {}",
            text(lang, "Status_ServiceNotRunning_Detail"),
            text(lang, "Demo_ShowingSampleData")
        ));
        pill.level = StatusLevel::Error;
        return pill;
    }
    let detail = app.status_detail();
    status_from_diagnostics(lang, app.last_status.as_ref(), detail.as_deref(), None)
}

/// Draws the top header: logo, titles, the service status pill and the tab bar.
pub fn draw_header(app: &mut crate::app::OnlApp, root: &mut Ui) {
    use crate::app::Tab;
    use crate::process_view::StatusLevel;
    use eframe::egui::{Align, Layout};
    use std::time::Instant;
    let p = palette(app.theme);
    let lang = app.lang;
    let mut switch: Option<Tab> = None;
    egui::Panel::top("onl_header")
        .resizable(false)
        .frame(
            Frame::new()
                .fill(p.panel)
                .inner_margin(Margin { left: 20, right: 20, top: 12, bottom: 0 })
                .stroke(Stroke::new(1.0, p.border)),
        )
        .show(root, |ui| {
            ui.horizontal(|ui| {
                logo_badge(ui, &p);
                ui.add_space(4.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new(text(lang, "Main_Title")).size(22.0).strong().color(p.text));
                    ui.label(RichText::new(text(lang, "Main_Subtitle")).size(12.0).color(p.muted));
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let pill = header_pill(app);
                    let dot_color = match pill.level {
                        StatusLevel::Connected => p.success,
                        StatusLevel::Warning => p.warning,
                        StatusLevel::Error => p.danger,
                        StatusLevel::Disconnected => p.muted,
                    };
                    Frame::new()
                        .fill(p.raised)
                        .stroke(Stroke::new(1.0, p.border))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::symmetric(12, 8))
                        .show(ui, |ui| {
                            ui.set_max_width(400.0);
                            ui.horizontal(|ui| {
                                status_dot(ui, dot_color, 14.0);
                                ui.vertical(|ui| {
                                    eyebrow(ui, &p, &text(lang, "Service_Label"));
                                    ui.label(RichText::new(&pill.text).strong().color(p.text));
                                    if let Some(detail) = &pill.detail {
                                        ui.add(
                                            egui::Label::new(RichText::new(detail).size(11.0).color(p.muted))
                                                .wrap()
                                                .truncate(),
                                        )
                                        .on_hover_text(detail);
                                    }
                                });
                            });
                        });
                });
            });
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                for tab in Tab::ALL {
                    let selected = app.tab == tab;
                    let mut button = egui::Button::selectable(
                        selected,
                        RichText::new(text(lang, tab.label_key()))
                            .size(13.0)
                            .strong()
                            .color(if selected { p.accent } else { p.muted }),
                    )
                    .min_size(egui::vec2(112.0, 28.0));
                    button = if selected {
                        button.fill(p.accent_soft).stroke(Stroke::new(1.0, p.accent))
                    } else {
                        button.fill(Color32::TRANSPARENT).stroke(Stroke::new(1.0, Color32::TRANSPARENT))
                    };
                    if ui.add(button).clicked() && !selected {
                        switch = Some(tab);
                    }
                }
                // Toast line beside the tabs: latest outcome, with Undo when one is available.
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let current = app.toast.current().cloned();
                    let mut undo_clicked = false;
                    let mut dismiss_clicked = false;
                    if let Some(toast) = &current {
                        let shows_undo = app.toast.shows_undo(app.undo.is_some()) && app.can_edit();
                        if ui.add(compact_button("×")).on_hover_text(text(lang, "Notice_Dismiss")).clicked() {
                            dismiss_clicked = true;
                        }
                        if shows_undo && ui.add(compact_button(text(lang, "Rules_Undo"))).on_hover_text(text(lang, "Notice_UndoHint")).clicked() {
                            undo_clicked = true;
                        }
                        let color = if toast.is_error { p.danger } else { p.text };
                        let label = ui.add(
                            egui::Label::new(RichText::new(&toast.text).size(12.0).color(color))
                                .truncate()
                                .sense(egui::Sense::click()),
                        );
                        let label = match &toast.detail {
                            Some(detail) => label.on_hover_text(detail),
                            None if toast.is_error => label.on_hover_text(&toast.text),
                            None => label,
                        };
                        if label.clicked() && toast.is_error {
                            dismiss_clicked = true;
                        }
                    }
                    if undo_clicked {
                        if let Some(entry) = app.undo.take() {
                            app.send(crate::worker::Job::Undo {
                                command: entry.command,
                                target: entry.target,
                                is_alert: entry.is_alert,
                            });
                            app.toast.clear(Instant::now(), false);
                        }
                    } else if dismiss_clicked {
                        app.toast.dismiss(Instant::now(), app.undo.is_some());
                    }
                });
            });
        });
    if let Some(tab) = switch {
        app.switch_tab(tab);
    }
}

/// Draws the bottom status bar: live counters, mode, diagnostics message and quick toggles.
pub fn draw_status_bar(app: &mut crate::app::OnlApp, root: &mut Ui) {
    use crate::localization::format as tr;
    use crate::worker::Job;
    use eframe::egui::{Align, Layout};
    let p = palette(app.theme);
    let lang = app.lang;
    let mut toggle_updates = false;
    let mut diagnose = false;
    let mut open_update = false;
    let mut toggle_pause = false;
    egui::Panel::bottom("onl_status_bar")
        .resizable(false)
        .frame(
            Frame::new()
                .fill(p.statusbar)
                .inner_margin(Margin::symmetric(16, 6))
                .stroke(Stroke::new(1.0, p.border)),
        )
        .show(root, |ui| {
            ui.horizontal(|ui| {
                let small = 11.5;
                ui.label(RichText::new(tr(lang, "StatusBar_Connections", &[&app.active_apps.to_string()])).size(small).color(p.muted));
                ui.label(RichText::new("|").size(small).color(p.border));
                ui.label(RichText::new(tr(lang, "StatusBar_ActiveRules", &[&app.active_rule_count.to_string()])).size(small).color(p.muted));
                ui.label(RichText::new("|").size(small).color(p.border));
                ui.label(RichText::new(tr(lang, "StatusBar_RecentAlerts", &[&app.recent_alert_count.to_string()])).size(small).color(p.muted));
                ui.label(RichText::new("|").size(small).color(p.border));
                let mode = text(lang, if app.is_admin { "Mode_Administrator" } else { "Mode_ReadOnly" });
                ui.label(RichText::new(tr(lang, "StatusBar_Mode", &[&mode])).size(small).color(p.muted));
                if let Some((msg, is_error)) = &app.diagnostics_message {
                    ui.label(RichText::new("|").size(small).color(p.border));
                    let color = if *is_error { p.danger } else { p.muted };
                    let full = app.diagnostics_detail.clone().unwrap_or_else(|| msg.clone());
                    ui.allocate_ui_with_layout(egui::vec2(240.0, 22.0), Layout::left_to_right(Align::Center), |ui| {
                        ui.add(egui::Label::new(RichText::new(msg).size(small).color(color)).truncate())
                            .on_hover_text(full);
                    });
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    // Theme, language and update preferences live in Settings (Display / Updates).
                    if !app.updates_policy_disabled {
                        let on = text(lang, if app.updates_enabled { "Updates_On" } else { "Updates_Off" });
                        if ui
                            .add(compact_button(tr(lang, "UpdatesDisplay", &[&on])))
                            .on_hover_text(text(lang, "Updates_Tooltip"))
                            .clicked()
                        {
                            toggle_updates = true;
                        }
                    }
                    if let Some(update) = &app.update_available {
                        let label = tr(
                            lang,
                            "Update_Available",
                            &[&format!("{}.{}.{}", update.version.major, update.version.minor, update.version.patch)],
                        );
                        if ui
                            .add(egui::Button::new(RichText::new(label).size(12.0).color(p.accent)).min_size(egui::vec2(0.0, 24.0)))
                            .on_hover_text(text(lang, "Update_Available_OpenHint"))
                            .clicked()
                        {
                            open_update = true;
                        }
                    }
                    if ui
                        .add(compact_button(text(lang, "Diagnose_Button")))
                        .on_hover_text(text(lang, "Diagnose_Tooltip"))
                        .clicked()
                    {
                        diagnose = true;
                    }
                    // Pause / unpause filtering and the WinDivert driver, right beside Diagnostics.
                    let paused = app.is_paused();
                    let can_control = app.can_control_engine();
                    let label = text(
                        lang,
                        if paused { "StatusBar_Resume" } else { "StatusBar_Pause" },
                    );
                    let hint = text(
                        lang,
                        if paused { "StatusBar_ResumeHint" } else { "StatusBar_PauseHint" },
                    );
                    if ui
                        .add_enabled(can_control, compact_button(label))
                        .on_hover_text(hint)
                        .clicked()
                    {
                        toggle_pause = true;
                    }
                });
            });
        });
    if toggle_pause {
        app.engine_working = true;
        if app.is_paused() {
            app.send(Job::Resume);
        } else {
            app.send(Job::Pause { stay: app.stay_paused });
        }
    }
    if toggle_updates {
        app.toggle_updates();
    }
    if open_update {
        app.open_update_dialog();
    }
    if diagnose {
        app.diagnostics_working = true;
        app.diagnostics_message = None;
        app.send(Job::Diagnose);
    }
}
