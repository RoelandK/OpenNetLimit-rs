//! The in-app update dialog: release notes, install progress, errors and restart guidance.

use crate::app::OnlApp;
use crate::localization::{format as tr, text};
use crate::ui::{self, compact_button, primary_button, subtitle};
use crate::update_install::{
    ReleaseNotes, UpdateInstallOutcome, UpdateInstallProgress,
};
use crate::worker::Job;
use eframe::egui::{self, Align, Align2, Layout, Margin, RichText, ScrollArea};
use onl_core::update_checker;

#[derive(Default)]
pub struct UpdateUiState {
    pub dialog_open: bool,
    pub notes_loading: bool,
    pub notes: Option<ReleaseNotes>,
    pub notes_error: Option<String>,
    pub installing: bool,
    pub progress: Option<UpdateInstallProgress>,
    pub outcome: Option<UpdateInstallOutcome>,
}

impl UpdateUiState {
    /// True while the Install button should be offered.
    pub fn can_install(&self) -> bool {
        !self.installing && !matches!(self.outcome, Some(UpdateInstallOutcome::Started { .. }))
    }
}

impl OnlApp {
    pub fn open_update_dialog(&mut self) {
        if self.update_available.is_none() {
            return;
        }
        self.update_ui.dialog_open = true;
        if self.update_ui.notes.is_none() && !self.update_ui.notes_loading {
            self.update_ui.notes_error = None;
            self.update_ui.notes_loading = true;
            self.send(Job::UpdateReleaseNotes);
        }
    }

    pub fn start_update_install(&mut self) {
        if !self.update_ui.can_install() {
            return;
        }
        let Some(update) = self.update_available.clone() else {
            return;
        };
        if self.updates_policy_disabled {
            self.update_ui.outcome = Some(UpdateInstallOutcome::TurnedOff);
            return;
        }
        self.update_ui.installing = true;
        self.update_ui.progress = Some(UpdateInstallProgress::Downloading);
        self.update_ui.outcome = None;
        self.send(Job::UpdateInstall { version: update.version });
    }

    pub fn handle_release_notes(&mut self, result: Result<ReleaseNotes, String>) {
        self.update_ui.notes_loading = false;
        match result {
            Ok(notes) => {
                self.update_ui.notes = Some(notes);
                self.update_ui.notes_error = None;
            }
            Err(error) => {
                self.update_ui.notes_error = Some(error);
            }
        }
    }

    pub fn handle_update_progress(&mut self, progress: UpdateInstallProgress) {
        self.update_ui.installing = true;
        self.update_ui.progress = Some(progress);
    }

    pub fn handle_update_done(&mut self, outcome: UpdateInstallOutcome) {
        let lang = self.lang;
        self.update_ui.installing = false;
        self.update_ui.progress = None;
        let is_error = outcome.is_error();
        let message = outcome.message(lang);
        self.update_ui.outcome = Some(outcome);
        self.show_toast(message, is_error, false);
    }
}

pub fn show_dialogs(app: &mut OnlApp, ctx: &egui::Context) {
    if !app.update_ui.dialog_open {
        return;
    }
    let Some(update) = app.update_available.clone() else {
        app.update_ui.dialog_open = false;
        return;
    };
    let p = app.palette();
    let lang = app.lang;
    let version_text = format!(
        "{}.{}.{}",
        update.version.major, update.version.minor, update.version.patch
    );
    let current_text = crate::update_install::version3(&crate::settings::current_version());
    let mut open = true;
    let mut install = false;
    let mut close = false;
    let mut open_release = false;
    let page_url = app
        .update_ui
        .notes
        .as_ref()
        .map(|notes| notes.page_url().to_string())
        .unwrap_or_else(|| update_checker::RELEASES_PAGE.to_string());
    egui::Window::new(text(lang, "Update_DialogTitle"))
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
        .default_width(520.0)
        .frame(ui::card(&p).inner_margin(Margin::same(16)))
        .show(ctx, |ui| {
            ui.set_max_width(520.0);
            ui.label(
                RichText::new(tr(lang, "Update_Available", &[&version_text]))
                    .size(15.0)
                    .strong()
                    .color(p.text),
            );
            subtitle(
                ui,
                &p,
                &tr(lang, "Update_CurrentVersion", &[&current_text]),
            );
            if app.is_demo() {
                ui.add_space(4.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(text(lang, "Update_DemoNote")).size(11.5).color(p.warning),
                    )
                    .wrap(),
                );
            }
            ui.add_space(8.0);
            ui::hline(ui, &p);
            ui.add_space(8.0);
            ui.label(RichText::new(text(lang, "Update_NotesTitle")).size(12.5).strong().color(p.text));
            if app.update_ui.notes_loading {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(RichText::new(text(lang, "Update_NotesLoading")).size(11.5).color(p.muted));
                });
            } else if let Some(notes) = &app.update_ui.notes {
                if !notes.name.trim().is_empty() {
                    ui.label(RichText::new(notes.name.trim()).size(12.0).strong().color(p.text));
                }
                let body = notes.body.trim();
                if body.is_empty() {
                    ui.add(
                        egui::Label::new(
                            RichText::new(text(lang, "Update_NotesUnavailable")).size(11.5).color(p.muted),
                        )
                        .wrap(),
                    );
                } else {
                    egui::Frame::new()
                        .fill(p.raised)
                        .stroke(egui::Stroke::new(1.0, p.border))
                        .corner_radius(egui::CornerRadius::same(6))
                        .inner_margin(Margin::same(8))
                        .show(ui, |ui| {
                            ScrollArea::vertical()
                                .id_salt("update_notes_scroll")
                                .max_height(180.0)
                                .auto_shrink([false, true])
                                .show(ui, |ui| {
                                    ui.add(
                                        egui::Label::new(RichText::new(body).size(12.0).color(p.text))
                                            .wrap(),
                                    );
                                });
                        });
                }
            } else if app.update_ui.notes_error.is_some() {
                ui.add(
                    egui::Label::new(
                        RichText::new(text(lang, "Update_NotesUnavailable")).size(11.5).color(p.muted),
                    )
                    .wrap(),
                );
            }
            if app.updates_policy_disabled {
                ui.add_space(6.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(text(lang, "Update_TurnedOff")).size(12.0).color(p.danger),
                    )
                    .wrap(),
                );
            }
            if app.update_ui.installing {
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.spinner();
                    let key = match app.update_ui.progress {
                        Some(UpdateInstallProgress::Starting) => "Update_Starting",
                        _ => "Update_Working",
                    };
                    ui.label(RichText::new(text(lang, key)).size(12.0).color(p.warning));
                });
            }
            if let Some(outcome) = &app.update_ui.outcome {
                ui.add_space(8.0);
                let color = if outcome.is_error() { p.danger } else { p.success };
                ui.add(
                    egui::Label::new(
                        RichText::new(outcome.message(lang)).size(12.5).color(color),
                    )
                    .wrap(),
                );
                if !outcome.is_error() {
                    ui.add(
                        egui::Label::new(
                            RichText::new(text(lang, "Update_RestartHint")).size(11.5).color(p.muted),
                        )
                        .wrap(),
                    );
                }
            }
            ui.add_space(10.0);
            ui::hline(ui, &p);
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui
                    .add(compact_button(text(lang, "Update_OpenReleasePage")))
                    .clicked()
                {
                    open_release = true;
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let can_install = app.update_ui.can_install() && !app.updates_policy_disabled;
                    let button = ui
                        .add_enabled(can_install, primary_button(&p, text(lang, "Update_Install")))
                        .on_hover_text(text(lang, "Update_Install_Tooltip"));
                    if button.clicked() {
                        install = true;
                    }
                    if ui.add(compact_button(text(lang, "Update_Close"))).clicked() {
                        close = true;
                    }
                });
            });
        });
    if open_release {
        crate::win_ffi::open_url(&page_url);
    }
    if install {
        app.start_update_install();
    }
    if close || !open {
        app.update_ui.dialog_open = false;
        // A finished install has said its piece in the toast; a fresh open shows the outcome
        // again only if the install is still running.
        if !app.update_ui.installing {
            app.update_ui.outcome = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn can_install_is_false_while_working_or_after_start() {
        let mut state = UpdateUiState::default();
        assert!(state.can_install());
        state.installing = true;
        assert!(!state.can_install());
        state.installing = false;
        state.outcome = Some(UpdateInstallOutcome::Started { version: "1.4.0".into() });
        assert!(!state.can_install());
        state.outcome = Some(UpdateInstallOutcome::Mismatch);
        assert!(state.can_install(), "a failed attempt can be tried again");
    }

    #[test]
    fn outcome_message_is_localized() {
        let started = UpdateInstallOutcome::Started { version: "1.4.0".into() };
        assert!(started.message(crate::localization::Lang::En).contains("1.4.0"));
        assert_ne!(
            started.message(crate::localization::Lang::Es),
            started.message(crate::localization::Lang::En)
        );
    }
}
