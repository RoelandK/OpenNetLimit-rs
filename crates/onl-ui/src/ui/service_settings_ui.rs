//! Settings cards and dialogs for the service-side features that used to be CLI-only:
//! the auto-pause watchlist, user-marked metered networks, and setup backup / restore preview.

use crate::app::{OnlApp, UndoEntry};
use crate::localization::{format as tr, text, Lang};
use crate::rules_view::Msg;
use crate::ui::{self, compact_button, primary_button, section_title, subtitle, subtitle_wrapped};
use crate::worker::{Job, Mode};
use eframe::egui::{self, Align, Align2, Layout, Margin, RichText, Ui};
use onl_core::models::{AutoPauseConfig, MeteredNetworks, RestoreResult};
use std::path::PathBuf;

#[derive(Clone, Debug, PartialEq)]
pub struct AutoPauseDraft {
    pub enabled: bool,
    pub processes: Vec<String>,
    pub add_text: String,
    pub error: Option<String>,
}

impl Default for AutoPauseDraft {
    fn default() -> Self {
        Self {
            enabled: false,
            processes: Vec::new(),
            add_text: String::new(),
            error: None,
        }
    }
}

impl AutoPauseDraft {
    pub fn from_config(config: &AutoPauseConfig) -> Self {
        Self {
            enabled: config.enabled,
            processes: config.processes.clone(),
            add_text: String::new(),
            error: None,
        }
    }

    /// Adds what's in the add box as a watched program, or sets the validation message.
    pub fn add(&mut self, lang: Lang) {
        let raw = self.add_text.trim().to_string();
        if raw.is_empty() {
            return;
        }
        let Some(name) = AutoPauseConfig::normalize_single_name(&raw) else {
            self.error = Some(tr(lang, "Settings_AutoPauseBadName", &[&raw]));
            return;
        };
        if self.processes.iter().any(|existing| existing.eq_ignore_ascii_case(&name)) {
            self.add_text.clear();
            self.error = None;
            return;
        }
        if self.processes.len() >= AutoPauseConfig::MAX_ENTRIES {
            self.error = Some(tr(
                lang,
                "Settings_AutoPauseFull",
                &[&AutoPauseConfig::MAX_ENTRIES.to_string()],
            ));
            return;
        }
        self.processes.push(name);
        self.add_text.clear();
        self.error = None;
    }

    pub fn remove(&mut self, index: usize) {
        if index < self.processes.len() {
            self.processes.remove(index);
        }
        self.error = None;
    }

    pub fn to_config(&self) -> AutoPauseConfig {
        AutoPauseConfig {
            enabled: self.enabled,
            processes: self.processes.clone(),
        }
        .normalized()
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct MeteredDraft {
    pub names: Vec<String>,
    pub add_text: String,
    pub error: Option<String>,
}

impl MeteredDraft {
    pub fn from_networks(networks: &MeteredNetworks) -> Self {
        Self {
            names: networks.names.clone(),
            add_text: String::new(),
            error: None,
        }
    }

    /// Adds the connected network's names; returns false (with the error set) when the list is full.
    pub fn add_names(&mut self, names: &[String], lang: Lang) -> bool {
        for name in names {
            if !self.push(name, lang) {
                return false;
            }
        }
        true
    }

    fn push(&mut self, raw: &str, lang: Lang) -> bool {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return true;
        }
        if self.names.iter().any(|existing| existing.eq_ignore_ascii_case(trimmed)) {
            return true;
        }
        if self.names.len() >= MeteredNetworks::MAX_ENTRIES {
            self.error = Some(tr(
                lang,
                "Settings_MeteredFull",
                &[&MeteredNetworks::MAX_ENTRIES.to_string()],
            ));
            return false;
        }
        self.names.push(trimmed.to_string());
        true
    }

    pub fn add(&mut self, lang: Lang) {
        let raw = self.add_text.trim().to_string();
        if raw.is_empty() {
            return;
        }
        if self.push(&raw, lang) {
            self.add_text.clear();
            self.error = None;
        }
    }

    pub fn remove(&mut self, index: usize) {
        if index < self.names.len() {
            self.names.remove(index);
        }
        self.error = None;
    }

    pub fn to_networks(&self) -> MeteredNetworks {
        MeteredNetworks { names: self.names.clone() }.normalized()
    }
}

#[derive(Clone, Debug)]
pub struct RestorePreviewDialog {
    pub path: PathBuf,
    pub file_name: String,
    pub preview: RestoreResult,
}

#[derive(Default)]
pub struct ServiceSettingsUi {
    /// Last config the service reported, or None while unknown.
    pub auto_pause: Option<AutoPauseConfig>,
    pub auto_pause_error: Option<String>,
    pub auto_pause_draft: AutoPauseDraft,
    pub auto_pause_saving: bool,
    pub metered: Option<MeteredNetworks>,
    pub metered_error: Option<String>,
    pub metered_draft: MeteredDraft,
    pub metered_saving: bool,
    pub load_pending: bool,
    pub backup_working: bool,
    pub backup_message: Option<(String, bool)>,
    pub restore_preview: Option<RestorePreviewDialog>,
    pub restore_working: bool,
}

impl ServiceSettingsUi {
    pub fn reset(&mut self) {
        self.auto_pause = None;
        self.auto_pause_error = None;
        self.auto_pause_draft = AutoPauseDraft::default();
        self.auto_pause_saving = false;
        self.metered = None;
        self.metered_error = None;
        self.metered_draft = MeteredDraft::default();
        self.metered_saving = false;
        self.load_pending = false;
        self.backup_working = false;
        self.restore_preview = None;
        self.restore_working = false;
    }
}

// ---------------------------------------------------------------------------------------------
// Auto-pause watch card
// ---------------------------------------------------------------------------------------------

pub fn auto_pause_card(app: &mut OnlApp, ui: &mut Ui, p: &ui::Palette, lang: Lang) {
    let can_edit = app.can_edit();
    let mut save = false;
    ui::card(p).show(ui, |ui| {
        ui.set_width(ui.available_width());
        section_title(ui, p, &text(lang, "Settings_SectionAutoPause"));
        subtitle_wrapped(ui, p, &text(lang, "Settings_AutoPauseHint"));
        if let Some(process) = app
            .last_status
            .as_ref()
            .filter(|status| status.paused)
            .and_then(|status| status.auto_paused_by_process.clone())
        {
            ui.label(
                RichText::new(tr(lang, "AutoPause_PausedDetail", &[&process]))
                    .size(12.0)
                    .color(p.warning),
            );
        }
        if !can_edit {
            subtitle_wrapped(ui, p, &text(lang, "Settings_AutoPauseReadOnly"));
        }
        let loaded = app.service_settings.auto_pause.is_some();
        if !loaded && !app.service_settings.load_pending {
            if let Some(err) = app.service_settings.auto_pause_error.clone() {
                ui.add(egui::Label::new(RichText::new(err).size(11.5).color(p.danger)).wrap());
            } else {
                subtitle(ui, p, &text(lang, "Settings_InvalidServiceResponse"));
            }
        }
        ui.add_space(4.0);
        let saving = app.service_settings.auto_pause_saving;
        let pending_text = app.t("Settings_Pending");
        let draft = &mut app.service_settings.auto_pause_draft;
        ui.add_enabled_ui(can_edit && loaded && !saving, |ui| {
            ui.checkbox(&mut draft.enabled, text(lang, "Settings_AutoPauseEnabled"));
            ui.add_space(2.0);
            ui.label(RichText::new(text(lang, "Settings_AutoPauseWatchedList")).size(11.5).color(p.muted));
            let mut remove: Option<usize> = None;
            if draft.processes.is_empty() {
                ui.label(RichText::new(text(lang, "Settings_AutoPauseEmpty")).size(11.5).color(p.muted));
            }
            for (index, process) in draft.processes.iter().enumerate() {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(process).size(12.5).color(p.text));
                    if ui
                        .add(compact_button(text(lang, "Action_Remove")))
                        .clicked()
                    {
                        remove = Some(index);
                    }
                });
            }
            if let Some(index) = remove {
                draft.remove(index);
            }
            let mut add = false;
            ui.horizontal(|ui| {
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut draft.add_text)
                        .id_salt("auto_pause_add")
                        .desired_width(200.0),
                );
                if resp.changed() {
                    draft.error = None;
                }
                if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    add = true;
                }
                if ui.add(compact_button(text(lang, "Action_Add"))).clicked() {
                    add = true;
                }
            });
            if add {
                draft.add(lang);
            }
            if let Some(err) = &draft.error {
                ui.add(egui::Label::new(RichText::new(err).size(11.5).color(p.danger)).wrap());
            }
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                if ui.add(primary_button(p, text(lang, "Action_Save"))).clicked() {
                    save = true;
                }
                if saving {
                    ui.label(RichText::new(&pending_text).color(p.warning));
                }
            });
        });
    });
    if save {
        let config = app.service_settings.auto_pause_draft.to_config();
        app.service_settings.auto_pause_saving = true;
        app.send(Job::SaveAutoPause(config));
    }
}

// ---------------------------------------------------------------------------------------------
// Metered networks card
// ---------------------------------------------------------------------------------------------

pub fn metered_card(app: &mut OnlApp, ui: &mut Ui, p: &ui::Palette, lang: Lang) {
    let can_edit = app.can_edit();
    let network = app.last_status.as_ref().and_then(|status| status.network.clone());
    let mut save = false;
    ui::card(p).show(ui, |ui| {
        ui.set_width(ui.available_width());
        section_title(ui, p, &text(lang, "Settings_SectionMetered"));
        subtitle_wrapped(ui, p, &text(lang, "Settings_MeteredHint"));
        // Whether the current connection counts as metered, and why.
        match &network {
            None => {
                ui.label(RichText::new(text(lang, "Settings_MeteredUnknown")).size(11.5).color(p.muted));
            }
            Some(net) => {
                let names = net.network_names.join(", ");
                let state_text = if net.metered {
                    text(lang, "Settings_MeteredYes")
                } else {
                    text(lang, "Settings_MeteredNo")
                };
                let color = if net.metered { p.warning } else { p.muted };
                if names.is_empty() {
                    ui.label(RichText::new(state_text).size(12.0).color(color));
                } else {
                    ui.label(
                        RichText::new(format!(
                            "{} - {}",
                            tr(lang, "Settings_MeteredCurrent", &[&names]),
                            state_text
                        ))
                        .size(12.0)
                        .color(color),
                    );
                }
                if let Some(name) = &net.metered_by_user {
                    ui.label(
                        RichText::new(tr(lang, "Status_MeteredByUser", &[name]))
                            .size(11.5)
                            .color(p.warning),
                    );
                }
            }
        }
        if !can_edit {
            subtitle_wrapped(ui, p, &text(lang, "Settings_AutoPauseReadOnly"));
        }
        let loaded = app.service_settings.metered.is_some();
        if !loaded && !app.service_settings.load_pending {
            if let Some(err) = app.service_settings.metered_error.clone() {
                ui.add(egui::Label::new(RichText::new(err).size(11.5).color(p.danger)).wrap());
            } else {
                subtitle(ui, p, &text(lang, "Settings_InvalidServiceResponse"));
            }
        }
        ui.add_space(4.0);
        let saving = app.service_settings.metered_saving;
        let pending_text = app.t("Settings_Pending");
        let draft = &mut app.service_settings.metered_draft;
        ui.add_enabled_ui(can_edit && loaded && !saving, |ui| {
            ui.label(RichText::new(text(lang, "Settings_MeteredListLabel")).size(11.5).color(p.muted));
            let mut remove: Option<usize> = None;
            if draft.names.is_empty() {
                ui.label(RichText::new(text(lang, "Settings_MeteredEmpty")).size(11.5).color(p.muted));
            }
            for (index, name) in draft.names.iter().enumerate() {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(name).size(12.5).color(p.text));
                    if ui.add(compact_button(text(lang, "Action_Remove"))).clicked() {
                        remove = Some(index);
                    }
                });
            }
            if let Some(index) = remove {
                draft.remove(index);
            }
            let mut add = false;
            ui.horizontal(|ui| {
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut draft.add_text)
                        .id_salt("metered_add")
                        .desired_width(200.0),
                );
                if resp.changed() {
                    draft.error = None;
                }
                if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    add = true;
                }
                if ui.add(compact_button(text(lang, "Action_Add"))).clicked() {
                    add = true;
                }
            });
            if add {
                draft.add(lang);
            }
            let current_names = network
                .as_ref()
                .map(|net| net.network_names.clone())
                .unwrap_or_default();
            let add_current = ui
                .add_enabled(
                    !current_names.is_empty(),
                    compact_button(text(lang, "Settings_MeteredAdd")),
                )
                .on_disabled_hover_text(text(lang, "RuleEditor_AddNetworkDisabledHint"));
            if add_current.clicked() {
                draft.add_names(&current_names, lang);
            }
            if let Some(err) = &draft.error {
                ui.add(egui::Label::new(RichText::new(err).size(11.5).color(p.danger)).wrap());
            }
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                if ui.add(primary_button(p, text(lang, "Action_Save"))).clicked() {
                    save = true;
                }
                if saving {
                    ui.label(RichText::new(&pending_text).color(p.warning));
                }
            });
        });
    });
    if save {
        let networks = app.service_settings.metered_draft.to_networks();
        app.service_settings.metered_saving = true;
        app.send(Job::SaveMetered(networks));
    }
}

// ---------------------------------------------------------------------------------------------
// Backup and restore card
// ---------------------------------------------------------------------------------------------

pub fn backup_card(app: &mut OnlApp, ui: &mut Ui, p: &ui::Palette, lang: Lang) {
    let can_edit = app.can_edit();
    let connected = app.backend.mode == Mode::Service || app.backend.is_demo();
    let working = app.service_settings.backup_working || app.service_settings.restore_working;
    let mut backup_clicked = false;
    let mut restore_clicked = false;
    ui::card(p).show(ui, |ui| {
        ui.set_width(ui.available_width());
        section_title(ui, p, &text(lang, "Settings_SectionBackup"));
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            if ui
                .add_enabled(
                    connected && !working,
                    primary_button(p, text(lang, "Settings_BackUp")),
                )
                .clicked()
            {
                backup_clicked = true;
            }
            if ui
                .add_enabled(can_edit && !working, compact_button(text(lang, "Settings_Restore")))
                .clicked()
            {
                restore_clicked = true;
            }
            if working {
                ui.label(RichText::new(app.t("Settings_Pending")).color(p.warning));
            }
        });
        ui.add_space(4.0);
        if let Some((message, is_error)) = &app.service_settings.backup_message {
            let color = if *is_error { p.danger } else { p.success };
            ui.add(egui::Label::new(RichText::new(message).size(12.0).color(color)).wrap());
        }
        ui.add_space(2.0);
        subtitle_wrapped(ui, p, &text(lang, "Settings_BackupHint"));
    });
    if backup_clicked {
        if let Some(path) = rfd::FileDialog::new()
            .set_title(text(lang, "FileDialog_BackupSave"))
            .add_filter("JSON", &["json"])
            .set_file_name("opennetlimit-backup.json")
            .save_file()
        {
            app.service_settings.backup_working = true;
            app.service_settings.backup_message = None;
            app.send(Job::Backup { path });
        }
    }
    if restore_clicked {
        if let Some(path) = rfd::FileDialog::new()
            .set_title(text(lang, "FileDialog_BackupOpen"))
            .add_filter("JSON", &["json"])
            .pick_file()
        {
            app.service_settings.restore_working = true;
            app.service_settings.backup_message = None;
            app.send(Job::PreviewRestore { path });
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Restore preview dialog
// ---------------------------------------------------------------------------------------------

fn bool_text(lang: Lang, value: bool) -> String {
    text(lang, if value { "Setup_On" } else { "Setup_Off" })
}

pub fn draw_restore_preview(app: &mut OnlApp, ctx: &egui::Context) {
    let Some(dialog) = app.service_settings.restore_preview.clone() else {
        return;
    };
    let p = app.palette();
    let lang = app.lang;
    let can_edit = app.can_edit();
    let mut open = true;
    let mut confirm = false;
    let mut cancel = false;
    egui::Window::new(text(lang, "Setup_PreviewTitle"))
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
        .default_width(470.0)
        .frame(ui::card(&p).inner_margin(Margin::same(16)))
        .show(ctx, |ui| {
            ui.set_max_width(470.0);
            subtitle(ui, &p, &tr(lang, "Setup_PreviewFile", &[&dialog.file_name]));
            ui.add_space(4.0);
            ui.add(egui::Label::new(RichText::new(text(lang, "Setup_PreviewHint")).size(11.5).color(p.muted)).wrap());
            ui.add_space(8.0);
            ui::hline(ui, &p);
            ui.add_space(8.0);
            let before = &dialog.preview.before;
            let after = &dialog.preview.after;
            let int_rows = [
                ("Setup_CountRules", before.rules, after.rules),
                ("Setup_CountAlerts", before.alerts, after.alerts),
                ("Setup_CountProfiles", before.profiles, after.profiles),
                ("Setup_CountAutoPause", before.auto_pause_programs, after.auto_pause_programs),
                ("Setup_CountMetered", before.metered_networks, after.metered_networks),
            ];
            egui::Grid::new("restore_preview_counts")
                .num_columns(3)
                .spacing([18.0, 6.0])
                .show(ui, |ui| {
                    ui.label("");
                    ui.label(RichText::new(text(lang, "Setup_Now")).size(11.5).strong().color(p.muted));
                    ui.label(RichText::new(text(lang, "Setup_After")).size(11.5).strong().color(p.muted));
                    ui.end_row();
                    for (key, now, next) in int_rows {
                        ui.label(RichText::new(text(lang, key)).size(12.5).color(p.text));
                        ui.label(RichText::new(now.to_string()).size(12.5).color(p.muted));
                        ui.label(
                            RichText::new(next.to_string())
                                .size(12.5)
                                .strong()
                                .color(if now != next { p.accent } else { p.text }),
                        );
                        ui.end_row();
                    }
                    let bool_rows = [
                        ("Setup_CountPcLimit", before.pc_limit, after.pc_limit),
                        ("Setup_CountAsk", before.ask_mode, after.ask_mode),
                    ];
                    for (key, now, next) in bool_rows {
                        ui.label(RichText::new(text(lang, key)).size(12.5).color(p.text));
                        ui.label(RichText::new(bool_text(lang, now)).size(12.5).color(p.muted));
                        ui.label(
                            RichText::new(bool_text(lang, next))
                                .size(12.5)
                                .strong()
                                .color(if now != next { p.accent } else { p.text }),
                        );
                        ui.end_row();
                    }
                });
            ui.add_space(10.0);
            ui::hline(ui, &p);
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add_enabled(can_edit, primary_button(&p, text(lang, "Settings_Restore"))).clicked() {
                        confirm = true;
                    }
                    if ui.add(compact_button(text(lang, "Action_Cancel"))).clicked() {
                        cancel = true;
                    }
                });
            });
        });
    if confirm {
        let dialog = app.service_settings.restore_preview.take();
        if let Some(dialog) = dialog {
            app.service_settings.restore_working = true;
            app.service_settings.backup_message = None;
            app.send(Job::Restore { path: dialog.path });
        }
        return;
    }
    if cancel || !open {
        app.service_settings.restore_preview = None;
    }
}

// ---------------------------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------------------------

impl OnlApp {
    pub fn request_service_management(&mut self) {
        if self.service_settings.load_pending {
            return;
        }
        self.service_settings.load_pending = true;
        self.send(Job::ManagementRefresh);
    }

    pub fn handle_management(
        &mut self,
        auto_pause: Option<AutoPauseConfig>,
        auto_pause_error: Option<String>,
        metered: Option<MeteredNetworks>,
        metered_error: Option<String>,
    ) {
        self.service_settings.load_pending = false;
        self.service_settings.auto_pause_error = auto_pause_error;
        if let Some(config) = auto_pause {
            self.service_settings.auto_pause_draft = AutoPauseDraft::from_config(&config);
            self.service_settings.auto_pause = Some(config);
        }
        self.service_settings.metered_error = metered_error;
        if let Some(networks) = metered {
            self.service_settings.metered_draft = MeteredDraft::from_networks(&networks);
            self.service_settings.metered = Some(networks);
        }
    }

    pub fn handle_auto_pause_saved(&mut self, result: Result<AutoPauseConfig, String>) {
        let lang = self.lang;
        self.service_settings.auto_pause_saving = false;
        match result {
            Ok(config) => {
                self.service_settings.auto_pause_draft = AutoPauseDraft::from_config(&config);
                self.service_settings.auto_pause = Some(config);
                self.service_settings.auto_pause_error = None;
                let message = text(lang, "Settings_AutoPauseSaved");
                self.toast.show(crate::toast::Toast::info(message), std::time::Instant::now());
            }
            Err(error) => {
                self.service_settings.auto_pause_draft.error = Some(error.clone());
                self.show_toast(error, true, false);
            }
        }
    }

    pub fn handle_metered_saved(&mut self, result: Result<MeteredNetworks, String>) {
        let lang = self.lang;
        self.service_settings.metered_saving = false;
        match result {
            Ok(networks) => {
                self.service_settings.metered_draft = MeteredDraft::from_networks(&networks);
                self.service_settings.metered = Some(networks);
                self.service_settings.metered_error = None;
                let message = text(lang, "Settings_MeteredSaved");
                self.toast.show(crate::toast::Toast::info(message), std::time::Instant::now());
            }
            Err(error) => {
                self.service_settings.metered_draft.error = Some(error.clone());
                self.show_toast(error, true, false);
            }
        }
    }

    pub fn handle_backup_saved(&mut self, result: Result<String, Msg>) {
        let lang = self.lang;
        self.service_settings.backup_working = false;
        match result {
            Ok(path) => {
                let message = tr(lang, "Settings_BackedUp", &[&path]);
                self.service_settings.backup_message = Some((message.clone(), false));
                self.show_toast(message, false, false);
            }
            Err(msg) => {
                let message = msg.resolve(lang);
                self.service_settings.backup_message = Some((message.clone(), true));
                self.show_toast(message, true, false);
            }
        }
    }

    pub fn handle_restore_preview(
        &mut self,
        path: PathBuf,
        file_name: String,
        result: Result<RestoreResult, Msg>,
    ) {
        let lang = self.lang;
        self.service_settings.restore_working = false;
        match result {
            Ok(preview) => {
                self.service_settings.restore_preview = Some(RestorePreviewDialog {
                    path,
                    file_name,
                    preview,
                });
            }
            Err(msg) => {
                let message = msg.resolve(lang);
                self.service_settings.backup_message = Some((message.clone(), true));
                self.show_toast(message, true, false);
            }
        }
    }

    pub fn handle_restore_done(
        &mut self,
        file_name: String,
        result: Result<RestoreResult, Msg>,
        before_backup: Option<String>,
    ) {
        let lang = self.lang;
        self.service_settings.restore_working = false;
        match result {
            Ok(restored) => {
                let before = restored.before;
                let after = restored.after;
                let message = tr(
                    lang,
                    "Setup_Restored",
                    &[
                        &file_name,
                        &after.rules.to_string(),
                        &before.rules.to_string(),
                        &after.alerts.to_string(),
                        &before.alerts.to_string(),
                        &after.profiles.to_string(),
                        &before.profiles.to_string(),
                    ],
                );
                self.service_settings.backup_message = Some((message.clone(), false));
                let has_undo = before_backup.is_some();
                if let Some(before) = before_backup {
                    self.undo = Some(UndoEntry {
                        command: format!("RESTORE {before}"),
                        target: file_name.clone(),
                        is_alert: false,
                    });
                }
                self.show_toast(message, false, has_undo);
                self.rules_loaded = false;
                self.refresh_rules();
                self.request_service_management();
                self.request_profiles();
            }
            Err(msg) => {
                let message = msg.resolve(lang);
                self.service_settings.backup_message = Some((message.clone(), true));
                self.show_toast(message, true, false);
            }
        }
    }
}

/// Formats a count pair for tests and diagnostics.
pub fn count_pair(before: i32, after: i32) -> String {
    format!("{before} -> {after}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use onl_core::models::SetupCounts;

    #[test]
    fn auto_pause_draft_adds_normalizes_validates_and_removes() {
        let mut draft = AutoPauseDraft::from_config(&AutoPauseConfig {
            enabled: true,
            processes: vec!["cod".into()],
        });
        assert!(draft.enabled);
        draft.add_text = "VALORANT-Win64-Shipping.exe".into();
        draft.add(Lang::En);
        assert_eq!(draft.processes, vec!["cod", "VALORANT-Win64-Shipping"]);
        assert!(draft.add_text.is_empty());
        assert!(draft.error.is_none());

        // Duplicate (case-insensitive, with or without .exe) is ignored quietly.
        draft.add_text = "COD.exe".into();
        draft.add(Lang::En);
        assert_eq!(draft.processes.len(), 2);
        assert!(draft.error.is_none());

        // Invalid names are reported instead of dropped.
        draft.add_text = r"C:\Games\game.exe".into();
        draft.add(Lang::En);
        assert!(draft.error.as_deref().unwrap().contains(r"C:\Games\game.exe"));
        assert_eq!(draft.processes.len(), 2);

        draft.add_text = "bad*name".into();
        draft.add(Lang::Es);
        assert!(draft.error.as_deref().unwrap().contains("bad*name"));

        draft.remove(0);
        assert_eq!(draft.processes, vec!["VALORANT-Win64-Shipping"]);
        assert!(draft.error.is_none());
        let config = draft.to_config();
        assert!(config.enabled);
        assert_eq!(config.processes, vec!["VALORANT-Win64-Shipping"]);
    }

    #[test]
    fn auto_pause_draft_stops_at_the_watchlist_limit() {
        let processes: Vec<String> = (0..AutoPauseConfig::MAX_ENTRIES).map(|i| format!("app{i}")).collect();
        let mut draft = AutoPauseDraft { enabled: true, processes, add_text: "overflow".into(), error: None };
        draft.add(Lang::En);
        assert_eq!(draft.processes.len(), AutoPauseConfig::MAX_ENTRIES);
        assert!(draft.error.as_deref().unwrap().contains("128"));
    }

    #[test]
    fn metered_draft_adds_dedupes_trims_and_limits() {
        let mut draft = MeteredDraft::from_networks(&MeteredNetworks { names: vec!["Home WiFi".into()] });
        draft.add_text = "  My phone  ".into();
        draft.add(Lang::En);
        assert_eq!(draft.names, vec!["Home WiFi", "My phone"]);
        draft.add_text = "my phone".into();
        draft.add(Lang::En);
        assert_eq!(draft.names.len(), 2);
        draft.add_names(&["Home WiFi".into(), "Office".into(), " ".into()], Lang::En);
        assert_eq!(draft.names, vec!["Home WiFi", "My phone", "Office"]);
        draft.remove(1);
        assert_eq!(draft.to_networks().names, vec!["Home WiFi", "Office"]);

        let mut full = MeteredDraft {
            names: (0..MeteredNetworks::MAX_ENTRIES).map(|i| format!("net{i}")).collect(),
            add_text: "extra".into(),
            error: None,
        };
        full.add(Lang::En);
        assert_eq!(full.names.len(), MeteredNetworks::MAX_ENTRIES);
        assert!(full.error.as_deref().unwrap().contains("128"));
    }

    #[test]
    fn metered_draft_uses_localized_limit_error() {
        let mut full = MeteredDraft {
            names: (0..MeteredNetworks::MAX_ENTRIES).map(|i| format!("net{i}")).collect(),
            add_text: "extra".into(),
            error: None,
        };
        full.add(Lang::Es);
        assert!(full.error.as_deref().unwrap().contains("128"));
        assert_ne!(text(Lang::Es, "Settings_MeteredFull"), text(Lang::En, "Settings_MeteredFull"));
    }

    #[test]
    fn restore_counts_compare_fields() {
        let before = SetupCounts {
            rules: 3,
            alerts: 1,
            profiles: 2,
            pc_limit: true,
            auto_pause_programs: 1,
            ask_mode: false,
            metered_networks: 0,
        };
        let after = SetupCounts {
            rules: 5,
            ..before
        };
        assert_ne!(before, after);
        assert_eq!(before.rules, 3);
        assert_eq!(after.rules, 5);
        assert_eq!(count_pair(before.rules, after.rules), "3 -> 5");
        assert_eq!(bool_text(Lang::En, true), "On");
        assert_eq!(bool_text(Lang::En, false), "Off");
    }

    #[test]
    fn backup_and_restore_command_shapes_are_documented() {
        // The UI sends BACKUP / PREVIEW_RESTORE / RESTORE through the worker; these helpers keep
        // the file-name and count wording pure for tests.
        let restored = tr(
            Lang::En,
            "Setup_Restored",
            &["backup.json", "4", "2", "1", "1", "3", "2"],
        );
        assert_eq!(
            restored,
            "Restored backup.json. Rules: 4, before 2. Alerts: 1, before 1. Profiles: 3, before 2."
        );
    }
}
