//! Pause/resume request building and the wording of their answers, ported from `EnginePause.cs`.

use crate::actions::error_msg;
use crate::localization::{text, Lang};
use crate::rules_view::Msg;
use onl_core::ipc::DiagnosticInfo;

/// What the UI shows after a pause, resume or engine change (the original showed a tray balloon).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EngineNotice {
    pub title: Msg,
    pub body: String,
    pub is_warning: bool,
}

impl EngineNotice {
    pub fn resolve_title(&self, lang: Lang) -> String {
        self.title.resolve(lang)
    }
}

pub fn pause_command(stay_paused: bool) -> String {
    format!("PAUSE {}", serde_json::json!({ "stayPaused": stay_paused }))
}

pub const RESUME_COMMAND: &str = "RESUME";

/// Reads a STATUS reply or the answer to a pause/resume. Returns `None` for an error reply or
/// anything that isn't a status object (one without a `running` field).
pub fn parse_diagnostics(reply: Option<&str>) -> Option<DiagnosticInfo> {
    let reply = reply?;
    let value: serde_json::Value = serde_json::from_str(reply).ok()?;
    let obj = value.as_object()?;
    if !obj.contains_key("running") {
        return None;
    }
    serde_json::from_value::<DiagnosticInfo>(value).ok()
}

/// What to say about a paused engine: the auto-pause trigger, why a resume failed or was
/// refused, and what still holds the driver. A refusal already names the holder, so it's said once.
pub fn paused_detail(lang: Lang, status: &DiagnosticInfo) -> Option<String> {
    crate::process_view::paused_detail(lang, status)
}

fn reason_of(lang: Lang, reply: Option<&str>, status: Option<&DiagnosticInfo>) -> Option<String> {
    if let Some(s) = status.filter(|s| s.paused) {
        if let Some(detail) = paused_detail(lang, s) {
            return Some(detail);
        }
    }
    if let Some(err) = status.and_then(|s| s.engine_error.as_deref()).filter(|e| !e.trim().is_empty()) {
        return Some(err.to_string());
    }
    let reply = reply?;
    let value: serde_json::Value = serde_json::from_str(reply).ok()?;
    value
        .as_object()?
        .get("error")?
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.to_string())
}

fn no_reply(lang: Lang) -> EngineNotice {
    EngineNotice {
        title: Msg::new("Engine_NoReply_Title", &[]),
        body: text(lang, "Engine_ConnectionLost"),
        is_warning: true,
    }
}

/// What to say once the service answers a pause. `stay_requested` is whether the pause asked to
/// stay paused after a restart.
pub fn after_pause(lang: Lang, reply: Option<&str>, status: Option<&DiagnosticInfo>, stay_requested: bool) -> EngineNotice {
    if reply.is_none() {
        return no_reply(lang);
    }
    if !status.is_some_and(|s| s.paused) {
        let body = reason_of(lang, reply, status).unwrap_or_else(|| text(lang, "Engine_NoAnswer"));
        return EngineNotice { title: Msg::new("Pause_Failed_Title", &[]), body, is_warning: true };
    }
    let status = status.expect("checked above");
    let stay_warning: Option<&'static str> = if status.stay_paused != stay_requested {
        Some(if stay_requested { "Pause_StayNotSaved_Body" } else { "Pause_StayNotCleared_Body" })
    } else {
        None
    };
    if let Some(reason) = status.driver_loaded_reason.as_deref().filter(|r| !r.trim().is_empty()) {
        let mut body = reason.to_string();
        if let Some(extra) = stay_warning {
            body.push(' ');
            body.push_str(&text(lang, extra));
        }
        return EngineNotice { title: Msg::new("Pause_StillLoaded_Title", &[]), body, is_warning: true };
    }
    let body = match stay_warning {
        Some(extra) => format!("{} {}", text(lang, "Pause_Unloaded_Body"), text(lang, extra)),
        None => text(lang, "Pause_Unloaded_Body"),
    };
    EngineNotice {
        title: Msg::new("Status_Paused", &[]),
        body,
        is_warning: stay_warning.is_some(),
    }
}

/// What to say once the service answers a resume.
pub fn after_resume(lang: Lang, reply: Option<&str>, status: Option<&DiagnosticInfo>) -> EngineNotice {
    if reply.is_none() {
        return no_reply(lang);
    }
    if !status.is_some_and(|s| s.running && !s.paused) {
        let body = reason_of(lang, reply, status).unwrap_or_else(|| text(lang, "Engine_NoAnswer"));
        return EngineNotice { title: Msg::new("Resume_Failed_Title", &[]), body, is_warning: true };
    }
    let status = status.expect("checked above");
    if status.stay_paused {
        EngineNotice {
            title: Msg::new("Resume_Done_Title", &[]),
            body: format!("{} {}", text(lang, "Resume_Done_Body"), text(lang, "Resume_StayNotCleared_Body")),
            is_warning: true,
        }
    } else {
        EngineNotice {
            title: Msg::new("Resume_Done_Title", &[]),
            body: text(lang, "Resume_Done_Body"),
            is_warning: false,
        }
    }
}

/// The notice for an engine that stopped or failed to start, derived from STATUS every poll.
/// The caller tracks whether it was already shown (`stop_shown`).
pub fn engine_stopped_notice(_lang: Lang, status: &DiagnosticInfo) -> Option<EngineNotice> {
    if status.running || status.paused {
        return None;
    }
    // The service gives a reason whenever its engine fails or stops; one with none is still starting.
    let error = status.engine_error.as_deref().filter(|e| !e.trim().is_empty())?;
    Some(EngineNotice {
        title: Msg::new("Tray_EngineStopped_Title", &[]),
        body: error.to_string(),
        is_warning: true,
    })
}

/// The error wording for a refused command, if any.
pub fn refusal(lang: Lang, reply: Option<&str>) -> Option<String> {
    error_msg(reply).map(|m| m.resolve(lang))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(paused: bool, running: bool) -> DiagnosticInfo {
        DiagnosticInfo { paused, running, ..DiagnosticInfo::new() }
    }

    #[test]
    fn pause_command_is_camel_case_json() {
        assert_eq!(pause_command(true), r#"PAUSE {"stayPaused":true}"#);
        assert_eq!(pause_command(false), r#"PAUSE {"stayPaused":false}"#);
        assert_eq!(RESUME_COMMAND, "RESUME");
    }

    #[test]
    fn parses_status_objects_only() {
        let reply = r#"{"protocolVersion":1,"running":true,"paused":false,"activeRules":2,"startedAt":"2026-01-01T00:00:00Z"}"#;
        let d = parse_diagnostics(Some(reply)).unwrap();
        assert!(d.running);
        assert_eq!(d.active_rules, 2);
        assert!(parse_diagnostics(Some(r#"{"error":"nope"}"#)).is_none());
        assert!(parse_diagnostics(Some("[]")).is_none());
        assert!(parse_diagnostics(None).is_none());
    }

    #[test]
    fn after_pause_words_success_still_loaded_and_failure() {
        let ok = after_pause(Lang::En, Some(r#"{"running":false,"paused":true,"stayPaused":false}"#), Some(&status(true, false)), false);
        assert_eq!(ok.resolve_title(Lang::En), "Paused");
        assert_eq!(ok.body, "Nothing from OpenNetLimit-RS is loaded now, so you can start your game.");
        assert!(!ok.is_warning);

        let stay_not_saved = after_pause(Lang::En, Some("{}"), Some(&DiagnosticInfo { stay_paused: false, ..status(true, false) }), true);
        assert!(stay_not_saved.is_warning);
        assert!(stay_not_saved.body.contains("stay paused couldn't be saved"));

        let still_loaded = DiagnosticInfo { driver_loaded_reason: Some("pid 42 holds the driver".into()), ..status(true, false) };
        let notice = after_pause(Lang::En, Some("{}"), Some(&still_loaded), false);
        assert_eq!(notice.resolve_title(Lang::En), "Paused, but the driver is still loaded");
        assert_eq!(notice.body, "pid 42 holds the driver");

        let failed = after_pause(Lang::En, Some(r#"{"error":"driver missing"}"#), Some(&status(false, true)), false);
        assert_eq!(failed.resolve_title(Lang::En), "Couldn't pause");
        assert_eq!(failed.body, "driver missing");
        assert!(failed.is_warning);

        let no_reply_notice = after_pause(Lang::En, None, None, false);
        assert_eq!(no_reply_notice.resolve_title(Lang::En), "No answer from the service");
        assert!(no_reply_notice.is_warning);
    }

    #[test]
    fn after_resume_words_success_failure_and_leftover_stay() {
        let ok = after_resume(Lang::En, Some("{}"), Some(&status(false, true)));
        assert_eq!(ok.resolve_title(Lang::En), "Resumed");
        assert_eq!(ok.body, "Your limits and blocks apply again.");
        assert!(!ok.is_warning);

        let leftover = after_resume(Lang::En, Some("{}"), Some(&DiagnosticInfo { stay_paused: true, ..status(false, true) }));
        assert!(leftover.is_warning);
        assert!(leftover.body.contains("comes up paused again"));

        let failed = after_resume(Lang::En, Some("{}"), Some(&DiagnosticInfo { engine_error: Some("driver unloading".into()), ..status(true, false) }));
        assert_eq!(failed.resolve_title(Lang::En), "Couldn't resume");
        assert_eq!(failed.body, "driver unloading");
    }

    #[test]
    fn stopped_engine_notice_needs_an_error_and_not_paused() {
        assert!(engine_stopped_notice(Lang::En, &status(false, true)).is_none());
        assert!(engine_stopped_notice(Lang::En, &status(true, false)).is_none());
        let starting = DiagnosticInfo { running: false, paused: false, engine_error: None, ..DiagnosticInfo::new() };
        assert!(engine_stopped_notice(Lang::En, &starting).is_none());
        let failed = DiagnosticInfo { running: false, paused: false, engine_error: Some("WinDivert missing".into()), ..DiagnosticInfo::new() };
        let notice = engine_stopped_notice(Lang::En, &failed).unwrap();
        assert_eq!(notice.resolve_title(Lang::En), "OpenNetLimit-RS stopped limiting");
        assert_eq!(notice.body, "WinDivert missing");
    }
}
