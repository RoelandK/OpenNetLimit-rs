//! The Port lookup dialog: local TCP/UDP sockets and which process owns each one.

use crate::app::OnlApp;
use crate::localization::text;
use crate::ui::{self, compact_button, section_title, subtitle_wrapped};
use crate::worker::Job;
use eframe::egui::{self, Align2, Margin, RichText};

pub fn show_dialogs(app: &mut OnlApp, ctx: &egui::Context) {
    if !app.port_lookup.open {
        return;
    }
    if !app.port_lookup.loaded && !app.port_lookup.loading {
        app.port_lookup.loading = true;
        app.port_lookup.error = None;
        app.send(Job::Ports);
    }
    let p = app.palette();
    let lang = app.lang;
    let mut open = true;
    let mut refresh = false;
    egui::Window::new(text(lang, "PortLookup_Title"))
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
        .default_width(620.0)
        .frame(ui::card(&p).inner_margin(Margin::same(16)))
        .show(ctx, |ui| {
            ui.set_max_width(620.0);
            section_title(ui, &p, &text(lang, "PortLookup_Title"));
            subtitle_wrapped(ui, &p, &text(lang, "PortLookup_Subtitle"));
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut app.port_lookup.query)
                        .hint_text(text(lang, "PortLookup_Search"))
                        .desired_width(360.0),
                );
                let busy = app.port_lookup.loading;
                if ui
                    .add_enabled(!busy, compact_button(text(lang, "History_Refresh")))
                    .clicked()
                {
                    refresh = true;
                }
            });
            ui.add_space(6.0);
            if app.port_lookup.loading && !app.port_lookup.loaded {
                ui.label(RichText::new(text(lang, "History_Loading")).size(12.0).color(p.muted));
            }
            if let Some(error) = &app.port_lookup.error {
                ui.add(egui::Label::new(RichText::new(error).size(12.0).color(p.danger)).wrap());
            }
            let visible = app.port_lookup.visible();
            if app.port_lookup.loaded && visible.is_empty() {
                let key = if app.port_lookup.rows.is_empty() {
                    "PortLookup_Empty"
                } else {
                    "PortLookup_NoMatch"
                };
                ui.add_space(10.0);
                ui.label(RichText::new(text(lang, key)).size(12.5).color(p.muted));
                return;
            }
            if !visible.is_empty() {
                ui.add_space(4.0);
                egui::ScrollArea::vertical()
                    .id_salt("port_lookup_scroll")
                    .auto_shrink([false, false])
                    .max_height(320.0)
                    .show(ui, |ui| {
                        egui::Grid::new("port_lookup_grid")
                            .num_columns(5)
                            .striped(true)
                            .spacing([14.0, 4.0])
                            .show(ui, |ui| {
                                for key in [
                                    "PortLookup_ColumnProtocol",
                                    "PortLookup_ColumnLocal",
                                    "PortLookup_ColumnPid",
                                    "PortLookup_ColumnProcess",
                                    "PortLookup_ColumnPath",
                                ] {
                                    ui.label(RichText::new(text(lang, key)).size(11.0).strong().color(p.muted));
                                }
                                ui.end_row();
                                for row in visible {
                                    ui.label(RichText::new(&row.protocol).size(12.0).color(p.text));
                                    ui.label(RichText::new(row.local_endpoint()).size(12.0).color(p.text).monospace());
                                    ui.label(RichText::new(row.process_id.to_string()).size(12.0).color(p.muted));
                                    ui.label(RichText::new(&row.process_name).size(12.0).strong().color(p.text));
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(row.process_path.as_deref().unwrap_or("")).size(11.0).color(p.muted),
                                        )
                                        .truncate(),
                                    );
                                    ui.end_row();
                                }
                            });
                    });
            }
        });
    if refresh {
        app.port_lookup.loading = true;
        app.port_lookup.error = None;
        app.send(Job::Ports);
    }
    app.port_lookup.open = open;
}
