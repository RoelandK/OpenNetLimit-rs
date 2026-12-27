//! Rule profile selector, menu and dialogs on the Rules tab, ported from the profile parts of
//! `MainWindow.xaml(.cs)`, `ProfileNameDialog` and `ProfileTriggersDialog`.

use crate::app::OnlApp;
use crate::localization::{format as tr, text};
use crate::profiles::{
    self, NameProblem, ProfilePcLimitDialogState, TriggersDialogState, AUTOMATIC,
};
use crate::rules_view::Msg;
use crate::speed;
use crate::ui::{self, compact_button, primary_button, subtitle};
use crate::worker::Job;
use eframe::egui::{self, Align, Align2, Layout, Margin, RichText};
use onl_core::ipc::DiagnosticInfo;
use onl_core::models::{ProfileChoice, ProfilesSnapshot, ProfilesState};

#[derive(Clone, Debug)]
pub struct ProfileAddDialog {
    pub text: String,
    pub error: Option<NameProblem>,
    pub taken: Vec<String>,
}

#[derive(Default)]
pub struct ProfilesStateUi {
    pub snapshot: ProfilesSnapshot,
    pub loaded: bool,
    pub pending: bool,
    pub error: Option<String>,
    /// The active profile and what chose it, as the latest STATUS reported.
    pub status_active: String,
    pub status_choice: Option<ProfileChoice>,
    pub add_dialog: Option<ProfileAddDialog>,
    pub triggers_dialog: Option<TriggersDialogState>,
    pub pc_limit_dialog: Option<ProfilePcLimitDialogState>,
}

impl ProfilesStateUi {
    pub fn reset(&mut self) {
        self.snapshot = ProfilesSnapshot::default();
        self.loaded = false;
        self.pending = false;
        self.error = None;
        self.status_active.clear();
        self.status_choice = None;
        self.triggers_dialog = None;
        self.pc_limit_dialog = None;
    }

    /// The active profile: STATUS is authoritative once it has reported one.
    pub fn active_name(&self) -> String {
        if !self.status_active.trim().is_empty() {
            self.status_active.clone()
        } else if !self.snapshot.active_profile.trim().is_empty() {
            self.snapshot.active_profile.clone()
        } else {
            ProfilesState::DEFAULT_PROFILE_NAME.to_string()
        }
    }
}

impl OnlApp {
    pub fn request_profiles(&mut self) {
        if self.profiles_ui.pending {
            return;
        }
        self.profiles_ui.pending = true;
        self.send(Job::ProfilesRefresh);
    }

    /// Sends one or more profile commands as one batch; the service answers each with a snapshot.
    pub fn send_profile_commands(&mut self, commands: Vec<String>, toast: Option<Msg>) {
        if commands.is_empty() {
            return;
        }
        self.profiles_ui.pending = true;
        self.profiles_ui.error = None;
        self.send(Job::ProfileCommands { commands, toast });
    }

    pub fn handle_profiles(&mut self, result: Result<ProfilesSnapshot, String>) {
        self.profiles_ui.pending = false;
        match result {
            Ok(snapshot) => self.apply_profiles_snapshot(snapshot),
            Err(error) => self.profiles_ui.error = Some(error),
        }
    }

    pub fn handle_profile_command_done(
        &mut self,
        result: Result<ProfilesSnapshot, String>,
        toast: Option<Msg>,
    ) {
        self.profiles_ui.pending = false;
        let lang = self.lang;
        match result {
            Ok(snapshot) => {
                self.apply_profiles_snapshot(snapshot);
                if let Some(msg) = toast {
                    let message = msg.resolve(lang);
                    self.show_toast(message, false, false);
                }
            }
            Err(error) => {
                self.profiles_ui.error = Some(error.clone());
                self.show_toast(error, true, false);
            }
        }
    }

    fn apply_profiles_snapshot(&mut self, snapshot: ProfilesSnapshot) {
        self.profiles_ui.snapshot = snapshot;
        self.profiles_ui.loaded = true;
        self.profiles_ui.error = None;
        if self.profiles_ui.snapshot.active_profile.trim().is_empty() {
            self.profiles_ui.snapshot.active_profile = ProfilesState::DEFAULT_PROFILE_NAME.to_string();
        }
    }

    /// Keeps the profile picker in step with STATUS (programs and networks can switch it by
    /// themselves while the window is open).
    pub fn on_profile_status(&mut self, status: &DiagnosticInfo) {
        self.profiles_ui.status_active = status.active_profile.clone();
        self.profiles_ui.status_choice = status.profile_choice.clone();
        if self.profiles_ui.loaded
            && !status.active_profile.trim().is_empty()
            && !self
                .profiles_ui
                .snapshot
                .active_profile
                .eq_ignore_ascii_case(&status.active_profile)
        {
            self.profiles_ui.snapshot.active_profile = status.active_profile.clone();
            for profile in &mut self.profiles_ui.snapshot.profiles {
                profile.is_active = profile
                    .name
                    .eq_ignore_ascii_case(&status.active_profile);
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Selector and menu on the Rules tab
// ---------------------------------------------------------------------------------------------

/// The "Profile [combo] [⋯]" row at the top of the Rules card. `can_manage` mirrors
/// `MainViewModel.CanManageProfiles`.
pub fn toolbar(app: &mut OnlApp, ui: &mut egui::Ui, can_edit: bool, edit_hint: Option<&str>) {
    let p = app.palette();
    let lang = app.lang;
    let snapshot = app.profiles_ui.snapshot.clone();
    let active = app.profiles_ui.active_name();
    let loaded = app.profiles_ui.loaded;
    let pending = app.profiles_ui.pending;
    let error = app.profiles_ui.error.clone();
    let status_choice = app.profiles_ui.status_choice.clone();
    let can_manage = can_edit && !pending;

    let mut switch_to: Option<String> = None;
    let mut open_add = false;
    let mut open_triggers = false;
    let mut open_pc_limit = false;
    let mut clear_pc_limit = false;
    let mut delete_profile = false;

    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new(text(lang, "Profile_Label")).size(12.0).color(p.muted));
        let choices = profiles::choices(&snapshot);
        let selected = if snapshot.profiles.is_empty() && !loaded {
            active.clone()
        } else {
            profiles::selected_choice(&snapshot)
        };
        let selected_text = if selected == AUTOMATIC {
            profiles::automatic_name(lang, &active)
        } else {
            profiles::profile_name(lang, &selected)
        };
        ui.add_enabled_ui(can_manage, |ui| {
            egui::ComboBox::from_id_salt("profile_selector")
                .selected_text(selected_text)
                .width(170.0)
                .show_ui(ui, |ui| {
                    for choice in choices {
                        let label = if choice == AUTOMATIC {
                            profiles::automatic_name(lang, &active)
                        } else {
                            profiles::profile_name(lang, &choice)
                        };
                        let is_selected = choice.eq_ignore_ascii_case(&selected);
                        if ui.selectable_label(is_selected, label).clicked() && !is_selected {
                            switch_to = Some(choice.clone());
                            ui.close();
                        }
                    }
                });
        });
        ui.menu_button(RichText::new(text(lang, "Profile_MenuAutomation")).size(12.5), |ui| {
            let add = ui.add_enabled(can_manage, egui::Button::new(text(lang, "Profile_AddAutomation")));
            let add = match edit_hint {
                Some(hint) if !can_manage => add.on_disabled_hover_text(hint.to_string()),
                _ => add.on_hover_text(text(lang, "Profile_AddHint")),
            };
            if add.clicked() {
                open_add = true;
                ui.close();
            }
            let triggers = ui.add_enabled(
                can_manage && !snapshot.profiles.is_empty(),
                egui::Button::new(text(lang, "Profile_TriggersTitle")),
            );
            let triggers = match edit_hint {
                Some(hint) if !can_manage => triggers.on_disabled_hover_text(hint.to_string()),
                _ => triggers.on_hover_text(text(lang, "Profile_TriggersHint")),
            };
            if triggers.clicked() {
                open_triggers = true;
                ui.close();
            }
            let active_summary = profiles::active_profile_summary(&snapshot, &active);
            let own_limit = active_summary.and_then(|profile| profile.pc_limit);
            let pc = ui.add_enabled(can_manage, egui::Button::new(text(lang, "Profile_PcLimit")));
            if pc
                .on_hover_text(text(lang, "PcLimit_Title"))
                .clicked()
            {
                open_pc_limit = true;
                ui.close();
            }
            let clear = ui.add_enabled(
                can_manage && own_limit.is_some(),
                egui::Button::new(text(lang, "Profile_PcLimitClear")),
            );
            if clear.clicked() {
                clear_pc_limit = true;
                ui.close();
            }
            ui.separator();
            let can_delete = can_manage && !ProfilesState::is_default_name(&active);
            let delete = ui.add_enabled(can_delete, egui::Button::new(text(lang, "Profile_DeleteAutomation")));
            let delete = if !can_delete && !ProfilesState::is_default_name(&active) {
                match edit_hint {
                    Some(hint) => delete.on_disabled_hover_text(hint.to_string()),
                    None => delete.on_disabled_hover_text(text(lang, "Profile_DeleteHint")),
                }
            } else {
                delete.on_hover_text(text(lang, "Profile_DeleteHint"))
            };
            if delete.clicked() {
                delete_profile = true;
                ui.close();
            }
        });
        if let Some(reason) = profiles::profile_reason(lang, &snapshot, &active, status_choice.as_ref()) {
            ui.label(RichText::new(reason).size(11.5).color(p.muted));
        }
        if let Some(summary) = profiles::active_profile_summary(&snapshot, &active) {
            if let Some(limit) = summary.pc_limit {
                ui.label(
                    RichText::new(profiles::profile_pc_limit_note(lang, &active, &limit, app.speed_unit))
                        .size(11.5)
                        .color(p.accent),
                );
            }
        }
        if let Some(err) = &error {
            ui.label(RichText::new(err).size(11.5).color(p.danger));
        }
    });

    if let Some(choice) = switch_to {
        let command = if choice == AUTOMATIC {
            profiles::use_automatic_command()
        } else {
            profiles::use_profile_command(&choice)
        };
        app.send_profile_commands(vec![command], None);
    }
    if open_add {
        let mut taken: Vec<String> = snapshot
            .profiles
            .iter()
            .map(|profile| profile.name.clone())
            .collect();
        if !taken.iter().any(|name| ProfilesState::is_default_name(name)) {
            taken.push(ProfilesState::DEFAULT_PROFILE_NAME.to_string());
        }
        app.profiles_ui.add_dialog = Some(ProfileAddDialog {
            text: String::new(),
            error: None,
            taken,
        });
    }
    if open_triggers {
        app.profiles_ui.triggers_dialog = Some(TriggersDialogState::new(
            &snapshot.profiles,
            &active,
            profiles::wants_automatic(&snapshot),
            app.last_status.as_ref().and_then(|status| status.network.clone()),
        ));
    }
    if open_pc_limit {
        let own = profiles::active_profile_summary(&snapshot, &active).and_then(|profile| profile.pc_limit);
        app.profiles_ui.pc_limit_dialog = Some(ProfilePcLimitDialogState::new(
            &active,
            own,
            app.pc_card.limit,
            app.speed_unit,
        ));
    }
    if clear_pc_limit {
        app.send_profile_commands(
            vec![profiles::set_pc_limit_command(&active, None)],
            Some(Msg::new("Settings_Saved", &[])),
        );
    }
    if delete_profile {
        app.send_profile_commands(
            vec![profiles::delete_profile_command(&active)],
            Some(Msg::owned("Profile_Deleted", &[active.clone()])),
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Dialogs
// ---------------------------------------------------------------------------------------------

pub fn show_dialogs(app: &mut OnlApp, ctx: &egui::Context) {
    draw_add_dialog(app, ctx);
    draw_triggers_dialog(app, ctx);
    draw_pc_limit_dialog(app, ctx);
}

fn draw_add_dialog(app: &mut OnlApp, ctx: &egui::Context) {
    let Some(mut state) = app.profiles_ui.add_dialog.take() else {
        return;
    };
    let p = app.palette();
    let lang = app.lang;
    let mut open = true;
    let mut submit = false;
    let mut cancel = false;
    egui::Window::new(text(lang, "Profile_AddTitle"))
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
        .default_width(460.0)
        .frame(ui::card(&p).inner_margin(Margin::same(16)))
        .show(ctx, |ui| {
            ui.set_max_width(460.0);
            subtitle(ui, &p, &text(lang, "Profile_AddPrompt"));
            ui.add_space(8.0);
            ui.label(RichText::new(text(lang, "Profile_NameLabel")).size(12.0).color(p.muted));
            let resp = ui.add(
                egui::TextEdit::singleline(&mut state.text)
                    .id_salt("profile_add_name")
                    .desired_width(f32::INFINITY)
                    .char_limit(ProfilesState::MAX_PROFILE_NAME_LENGTH),
            );
            if resp.changed() {
                state.error = None;
            }
            if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                submit = true;
            }
            if let Some(problem) = &state.error {
                ui.add_space(4.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(problem.message(lang)).size(12.0).color(p.danger),
                    )
                    .wrap(),
                );
            }
            ui.add_space(10.0);
            ui::hline(ui, &p);
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(primary_button(&p, text(lang, "Profile_Add"))).clicked() {
                        submit = true;
                    }
                    if ui.add(compact_button(text(lang, "Action_Cancel"))).clicked() {
                        cancel = true;
                    }
                });
            });
        });
    if submit {
        match profiles::validate_new_profile_name(&state.text, &state.taken) {
            Ok(name) => {
                app.send_profile_commands(
                    vec![
                        profiles::add_profile_command(&name),
                        profiles::use_profile_command(&name),
                    ],
                    Some(Msg::owned("Profile_Created", &[name])),
                );
                return;
            }
            Err(problem) => {
                state.error = Some(problem);
                app.profiles_ui.add_dialog = Some(state);
                return;
            }
        }
    }
    if open && !cancel {
        app.profiles_ui.add_dialog = Some(state);
    }
}

fn draw_triggers_dialog(app: &mut OnlApp, ctx: &egui::Context) {
    let Some(mut state) = app.profiles_ui.triggers_dialog.take() else {
        return;
    };
    let p = app.palette();
    let lang = app.lang;
    let snapshot = app.profiles_ui.snapshot.clone();
    let active = app.profiles_ui.active_name();
    let mut open = true;
    let mut submit = false;
    let mut cancel = false;
    egui::Window::new(text(lang, "Profile_TriggersTitle"))
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
        .default_width(500.0)
        .frame(ui::card(&p).inner_margin(Margin::same(16)))
        .show(ctx, |ui| {
            ui.set_max_width(500.0);
            ui.add(
                egui::Label::new(RichText::new(text(lang, "Profile_TriggersPrompt")).size(11.5).color(p.muted))
                    .wrap(),
            );
            ui.add_space(6.0);
            ui.checkbox(&mut state.automatic, text(lang, "Profile_TriggersAutomatic"));
            ui.add(
                egui::Label::new(
                    RichText::new(text(lang, "Profile_TriggersAutomaticHint")).size(11.0).color(p.muted),
                )
                .wrap(),
            );
            ui.add_space(6.0);
            ui::hline(ui, &p);
            ui.add_space(6.0);
            ui.label(RichText::new(text(lang, "Profile_Label")).size(12.0).color(p.muted));
            let selected_name = state
                .selected_profile()
                .map(|profile| profiles::profile_name(lang, &profile.name))
                .unwrap_or_default();
            let mut pick: Option<usize> = None;
            egui::ComboBox::from_id_salt("profile_triggers_choice")
                .selected_text(selected_name)
                .width(220.0)
                .show_ui(ui, |ui| {
                    for (index, profile) in state.profiles.iter().enumerate() {
                        if ui
                            .selectable_label(state.selected == index, profiles::profile_name(lang, &profile.name))
                            .clicked()
                        {
                            pick = Some(index);
                        }
                    }
                });
            if let Some(index) = pick {
                state.select(index);
            }
            ui.add_space(4.0);
            ui.label(RichText::new(text(lang, "Settings_AutoPauseListLabel")).size(12.0).color(p.muted));
            let programs = ui.add(
                egui::TextEdit::multiline(&mut state.programs_text)
                    .id_salt("profile_triggers_programs")
                    .desired_rows(4)
                    .desired_width(f32::INFINITY),
            );
            if programs.changed() {
                state.problem = None;
            }
            ui.add_space(4.0);
            ui.label(RichText::new(text(lang, "Profile_TriggersNetworks")).size(12.0).color(p.muted));
            ui.add(
                egui::TextEdit::multiline(&mut state.networks_text)
                    .id_salt("profile_triggers_networks")
                    .desired_rows(3)
                    .desired_width(f32::INFINITY),
            );
            let add_network = ui
                .add_enabled(state.can_add_current_network(), compact_button(text(lang, "RuleEditor_AddNetwork")))
                .on_disabled_hover_text(
                    if state.can_add_current_network() {
                        state.current_network_names().join(", ")
                    } else {
                        text(lang, "RuleEditor_AddNetworkDisabledHint")
                    },
                );
            if add_network.clicked() {
                state.add_current_network();
            }
            ui.add(
                egui::Label::new(
                    RichText::new(text(lang, "Profile_TriggersOrderHint")).size(11.0).color(p.muted),
                )
                .wrap(),
            );
            if let Some(problem) = &state.problem {
                ui.add_space(4.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(tr(
                            lang,
                            "Settings_AutoPauseBadName",
                            &[&problem.invalid_name],
                        ))
                        .size(12.0)
                        .color(p.danger),
                    )
                    .wrap(),
                );
            }
            ui.add_space(10.0);
            ui::hline(ui, &p);
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(primary_button(&p, text(lang, "Action_Save"))).clicked() {
                        submit = true;
                    }
                    if ui.add(compact_button(text(lang, "Action_Cancel"))).clicked() {
                        cancel = true;
                    }
                });
            });
        });
    if submit {
        match state.read() {
            Ok(save) => {
                let commands = state.commands(&save, &snapshot, &active);
                if !commands.is_empty() {
                    app.send_profile_commands(commands, Some(Msg::new("Profile_TriggersSaved", &[])));
                }
                return;
            }
            Err(_) => {
                app.profiles_ui.triggers_dialog = Some(state);
                return;
            }
        }
    }
    if open && !cancel {
        app.profiles_ui.triggers_dialog = Some(state);
    }
}

fn draw_pc_limit_dialog(app: &mut OnlApp, ctx: &egui::Context) {
    let Some(mut state) = app.profiles_ui.pc_limit_dialog.take() else {
        return;
    };
    let p = app.palette();
    let lang = app.lang;
    let unit = state.rate_unit;
    let mut open = true;
    let mut save = false;
    let mut remove = false;
    let mut cancel = false;
    egui::Window::new(text(lang, "PcLimit_Title"))
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
        .default_width(500.0)
        .frame(ui::card(&p).inner_margin(Margin::same(16)))
        .show(ctx, |ui| {
            ui.set_max_width(500.0);
            ui.add(
                egui::Label::new(
                    RichText::new(tr(
                        lang,
                        "PcLimit_ProfileSubtitle",
                        &[&profiles::profile_name(lang, &state.profile)],
                    ))
                    .size(11.5)
                    .color(p.muted),
                )
                .wrap(),
            );
            ui.add_space(6.0);
            ui.label(
                RichText::new(tr(
                    lang,
                    "PcLimit_OnlyProfile",
                    &[&profiles::profile_name(lang, &state.profile)],
                ))
                .size(13.0)
                .strong()
                .color(p.text),
            );
            ui.add_space(8.0);
            ui::hline(ui, &p);
            ui.add_space(8.0);
            let mut down_hint = String::new();
            let mut up_hint = String::new();
            egui::Grid::new("profile_pc_limit_grid")
                .num_columns(3)
                .spacing([10.0, 10.0])
                .show(ui, |ui| {
                    ui.label(RichText::new(text(lang, "SetLimit_DownloadLabel")).color(p.muted));
                    ui.add(
                        egui::TextEdit::singleline(&mut state.download)
                            .id_salt("profile_pc_limit_down")
                            .desired_width(160.0)
                            .horizontal_align(Align::RIGHT),
                    );
                    down_hint = speed::speed_hint(&state.download, unit);
                    ui.label(RichText::new(unit_label(&state.download, unit, lang)).color(p.muted));
                    ui.end_row();
                    ui.label(RichText::new(text(lang, "SetLimit_UploadLabel")).color(p.muted));
                    ui.add(
                        egui::TextEdit::singleline(&mut state.upload)
                            .id_salt("profile_pc_limit_up")
                            .desired_width(160.0)
                            .horizontal_align(Align::RIGHT),
                    );
                    up_hint = speed::speed_hint(&state.upload, unit);
                    ui.label(RichText::new(unit_label(&state.upload, unit, lang)).color(p.muted));
                    ui.end_row();
                });
            let mut parts: Vec<String> = Vec::new();
            if !down_hint.is_empty() {
                parts.push(format!("↓ {down_hint}"));
            }
            if !up_hint.is_empty() {
                parts.push(format!("↑ {up_hint}"));
            }
            let live = parts.join("    ");
            if !live.trim().is_empty() {
                ui.add(egui::Label::new(RichText::new(live).size(11.5).color(p.accent)).wrap());
            }
            ui.add_space(6.0);
            ui.checkbox(&mut state.include_lan, text(lang, "PcLimit_IncludeLan"));
            ui.add_space(4.0);
            ui.add(
                egui::Label::new(RichText::new(text(lang, "PcLimit_ZeroHint")).size(11.5).color(p.muted))
                    .wrap(),
            );
            if let Some(err) = &state.error {
                ui.add(egui::Label::new(RichText::new(err).size(12.0).color(p.danger)).wrap());
            }
            ui.add_space(8.0);
            ui::hline(ui, &p);
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if state.own_limit.is_some() {
                    if ui.add(compact_button(text(lang, "Profile_PcLimitClear"))).clicked() {
                        remove = true;
                    }
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(primary_button(&p, text(lang, "Action_Save"))).clicked() {
                        save = true;
                    }
                    if ui.add(compact_button(text(lang, "Action_Cancel"))).clicked() {
                        cancel = true;
                    }
                });
            });
        });
    if remove {
        app.send_profile_commands(
            vec![profiles::set_pc_limit_command(&state.profile, None)],
            Some(Msg::new("Settings_Saved", &[])),
        );
        return;
    }
    if save {
        match state.build_limit() {
            Ok(limit) => {
                app.send_profile_commands(
                    vec![profiles::set_pc_limit_command(&state.profile, Some(limit))],
                    Some(Msg::new("Settings_Saved", &[])),
                );
                return;
            }
            Err(key) => {
                state.error = Some(text(lang, key));
                app.profiles_ui.pc_limit_dialog = Some(state);
                return;
            }
        }
    }
    if open && !cancel {
        app.profiles_ui.pc_limit_dialog = Some(state);
    }
}

fn unit_label(value: &str, unit: crate::speed::RateDisplayUnit, lang: crate::localization::Lang) -> String {
    if speed::says_its_unit(value, unit) {
        String::new()
    } else {
        text(lang, unit.label_key())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_name_prefers_status_then_snapshot_then_default() {
        let mut state = ProfilesStateUi::default();
        assert_eq!(state.active_name(), "Default");
        state.snapshot.active_profile = "Gaming".into();
        assert_eq!(state.active_name(), "Gaming");
        state.status_active = "Work".into();
        assert_eq!(state.active_name(), "Work");
    }
}
