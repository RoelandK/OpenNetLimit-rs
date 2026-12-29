//! Settings card for advanced mode URL logging.

use crate::app::OnlApp;
use crate::localization::{text, Lang};
use crate::ui::{self, section_title, subtitle_wrapped};
use eframe::egui::{RichText, Ui};

pub fn advanced_card(app: &mut OnlApp, ui: &mut Ui, p: &ui::Palette, lang: Lang) {
    let mut toggle: Option<bool> = None;
    ui::card(p).show(ui, |ui| {
        ui.set_width(ui.available_width());
        section_title(ui, p, &text(lang, "Settings_SectionAdvanced"));
        subtitle_wrapped(ui, p, &text(lang, "UrlLog_Hint"));
        ui.add_space(4.0);
        let mut enabled = app.url_log.enabled;
        if ui.checkbox(&mut enabled, text(lang, "UrlLog_Toggle")).changed() {
            toggle = Some(enabled);
        }
        if let Some((message, is_error)) = &app.url_log.message {
            ui.label(
                RichText::new(message)
                    .size(12.0)
                    .color(if *is_error { p.danger } else { p.success }),
            );
        }
        if let Some(error) = &app.url_log.error {
            ui.label(RichText::new(error).size(12.0).color(p.danger));
        }
    });
    if let Some(enabled) = toggle {
        app.set_url_logging(enabled);
    }
}
