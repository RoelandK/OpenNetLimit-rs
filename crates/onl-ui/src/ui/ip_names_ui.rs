//! The IP names dialog: friendly names for IPv4 and IPv6 addresses.

use crate::app::OnlApp;
use crate::ip_names::IpNameDraftError;
use crate::localization::text;
use crate::ui::{self, compact_button, primary_button, section_title, subtitle_wrapped};
use eframe::egui::{self, Align2, Margin, RichText};

pub fn show_dialogs(app: &mut OnlApp, ctx: &egui::Context) {
    if !app.ip_names.open {
        return;
    }
    if !app.ip_names.loaded && !app.ip_names.loading && !app.ip_names.pending {
        app.request_ip_names();
    }
    let p = app.palette();
    let lang = app.lang;
    let mut open = true;
    let mut refresh = false;
    let mut save_draft = false;
    let mut edit_row: Option<(String, String)> = None;
    let mut remove_row: Option<String> = None;
    egui::Window::new(text(lang, "IpNames_Title"))
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
        .default_width(560.0)
        .frame(ui::card(&p).inner_margin(Margin::same(16)))
        .show(ctx, |ui| {
            ui.set_max_width(560.0);
            section_title(ui, &p, &text(lang, "IpNames_Title"));
            subtitle_wrapped(ui, &p, &text(lang, "IpNames_Subtitle"));
            ui.add_space(8.0);

            ui.horizontal(|ui| {
                ui.label(RichText::new(text(lang, "IpNames_Address")).color(p.muted));
                ui.add(
                    egui::TextEdit::singleline(&mut app.ip_names.ip_text)
                        .hint_text(text(lang, "IpNames_AddressHint"))
                        .desired_width(190.0),
                );
                ui.label(RichText::new(text(lang, "IpNames_Name")).color(p.muted));
                ui.add(
                    egui::TextEdit::singleline(&mut app.ip_names.name_text)
                        .hint_text(text(lang, "IpNames_NameHint"))
                        .desired_width(180.0),
                );
            });
            ui.horizontal(|ui| {
                let busy = app.ip_names.pending;
                if ui
                    .add_enabled(!busy, primary_button(&p, text(lang, "IpNames_Add")))
                    .clicked()
                {
                    save_draft = true;
                }
                if ui
                    .add_enabled(!busy, compact_button(text(lang, "History_Refresh")))
                    .clicked()
                {
                    refresh = true;
                }
                if let Some(message) = &app.ip_names.message {
                    let color = if message.1 { p.danger } else { p.success };
                    ui.label(RichText::new(&message.0).size(12.0).color(color));
                }
            });
            if let Some(error) = &app.ip_names.form_error {
                let key = match error {
                    IpNameDraftError::Address(_) => "IpNames_InvalidAddress",
                    IpNameDraftError::Name(_) => "IpNames_InvalidName",
                };
                ui.label(RichText::new(text(lang, key)).size(12.0).color(p.danger));
            }
            if let Some(error) = &app.ip_names.error {
                ui.add(egui::Label::new(RichText::new(error).size(12.0).color(p.danger)).wrap());
            }
            ui.add_space(6.0);
            ui::hline(ui, &p);
            ui.add_space(6.0);
            if app.ip_names.loading && !app.ip_names.loaded {
                ui.label(RichText::new(text(lang, "History_Loading")).size(12.0).color(p.muted));
                return;
            }
            if app.ip_names.rows.is_empty() {
                ui.label(RichText::new(text(lang, "IpNames_Empty")).size(12.5).color(p.muted));
                return;
            }
            egui::ScrollArea::vertical()
                .id_salt("ip_names_scroll")
                .auto_shrink([false, false])
                .max_height(280.0)
                .show(ui, |ui| {
                    egui::Grid::new("ip_names_grid")
                        .num_columns(3)
                        .striped(true)
                        .spacing([14.0, 4.0])
                        .show(ui, |ui| {
                            ui.label(RichText::new(text(lang, "IpNames_ColumnAddress")).size(11.0).strong().color(p.muted));
                            ui.label(RichText::new(text(lang, "IpNames_ColumnName")).size(11.0).strong().color(p.muted));
                            ui.label("");
                            ui.end_row();
                            for entry in &app.ip_names.rows {
                                ui.label(RichText::new(&entry.ip).size(12.0).color(p.text).monospace());
                                ui.label(RichText::new(&entry.name).size(12.0).strong().color(p.text));
                                ui.horizontal(|ui| {
                                    if ui
                                        .add_enabled(!app.ip_names.pending, compact_button(text(lang, "IpNames_Edit")))
                                        .clicked()
                                    {
                                        edit_row = Some((entry.ip.clone(), entry.name.clone()));
                                    }
                                    if ui
                                        .add_enabled(!app.ip_names.pending, compact_button(text(lang, "IpNames_Remove")))
                                        .clicked()
                                    {
                                        remove_row = Some(entry.ip.clone());
                                    }
                                });
                                ui.end_row();
                            }
                        });
                });
        });
    app.ip_names.open = open;
    if refresh {
        app.request_ip_names();
    }
    if let Some((ip, name)) = edit_row {
        app.ip_names.edit(&ip, &name);
    }
    if let Some(ip) = remove_row {
        app.ip_names.message = None;
        app.save_ip_name(ip, String::new());
    }
    if save_draft {
        app.ip_names.message = None;
        match app.ip_names.validate_draft() {
            Ok((ip, name)) => app.save_ip_name(ip, name),
            Err(error) => app.ip_names.form_error = Some(error),
        }
    }
}
