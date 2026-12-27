//! What the service couldn't write, each until a later write of the same file works. Mirrors
//! `Control/SaveProblems.cs`: the status carries the newest, the reply to a change carries the
//! one that change ran into as `notSaved`.

use onl_core::ipc::{service_problem_kinds, ServiceProblem};
use parking_lot::Mutex;
use std::cell::RefCell;
use std::collections::HashSet;

thread_local! {
    /// Sources whose change saves the current request ran into (the C# `AsyncLocal<Request>`).
    static REQUEST_SOURCES: RefCell<Option<HashSet<String>>> = const { RefCell::new(None) };
}

#[derive(Default)]
pub struct SaveProblems {
    /// Oldest first, one for each source.
    open: Mutex<Vec<(String, ServiceProblem)>>,
}

impl SaveProblems {
    pub fn new() -> Self {
        Self::default()
    }

    /// The newest one still open, or None. One about a change goes before the service's own work.
    pub fn newest(&self) -> Option<ServiceProblem> {
        let open = self.open.lock();
        open.iter()
            .rev()
            .find(|(_, problem)| problem.kind == service_problem_kinds::CHANGE)
            .or_else(|| open.last())
            .map(|(_, problem)| problem.clone())
    }

    /// A write failed. `source` names what was written.
    pub fn failed(&self, source: &str, problem: ServiceProblem) {
        {
            let mut open = self.open.lock();
            open.retain(|(existing, _)| existing != source);
            open.push((source.to_string(), problem.clone()));
        }
        if problem.kind == service_problem_kinds::CHANGE {
            REQUEST_SOURCES.with(|slot| {
                if let Some(sources) = slot.borrow_mut().as_mut() {
                    sources.insert(source.to_string());
                }
            });
        }
    }

    /// A write worked. Each one writes the whole file, so what failed before is in it too.
    pub fn saved(&self, source: &str) {
        self.open.lock().retain(|(existing, _)| existing != source);
    }

    /// Starts noting which changes the calling request couldn't save.
    pub fn track(&self) -> RequestTrack<'_> {
        RequestTrack {
            problems: self,
            previous: REQUEST_SOURCES.with(|slot| slot.borrow_mut().replace(HashSet::new())),
        }
    }
}

/// Guards the thread-local tracking for one request; dropping restores whatever was there.
pub struct RequestTrack<'a> {
    problems: &'a SaveProblems,
    previous: Option<HashSet<String>>,
}

impl RequestTrack<'_> {
    /// The reply, with why the change couldn't be saved when that's so, as `notSaved`.
    pub fn add_to(&self, reply: &str) -> String {
        let sources = REQUEST_SOURCES.with(|slot| slot.borrow().clone());
        let Some(sources) = sources.filter(|s| !s.is_empty()) else {
            return reply.to_string();
        };
        let problem = {
            let open = self.problems.open.lock();
            open.iter()
                .rev()
                .find(|(source, _)| sources.contains(source))
                .map(|(_, problem)| problem.clone())
        };
        let Some(problem) = problem else {
            return reply.to_string();
        };
        let Ok(serde_json::Value::Object(mut body)) = serde_json::from_str::<serde_json::Value>(reply) else {
            return reply.to_string();
        };
        if let Ok(value) = serde_json::to_value(&problem) {
            body.insert(ServiceProblem::NOT_SAVED_FIELD.to_string(), value);
        }
        serde_json::to_string(&serde_json::Value::Object(body)).unwrap_or_else(|_| reply.to_string())
    }
}

impl Drop for RequestTrack<'_> {
    fn drop(&mut self) {
        let previous = self.previous.take();
        REQUEST_SOURCES.with(|slot| *slot.borrow_mut() = previous);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn change(file: &str) -> ServiceProblem {
        ServiceProblem::of(service_problem_kinds::CHANGE, Some(file), "The disk is full.")
    }

    #[test]
    fn newest_open_one_is_shown_until_its_file_is_saved() {
        let problems = SaveProblems::new();
        problems.failed("rules", change("rules.json"));
        problems.failed("alerts", change("alerts.json"));
        assert_eq!(problems.newest().unwrap().file.as_deref(), Some("alerts.json"));
        problems.saved("alerts");
        assert_eq!(problems.newest().unwrap().file.as_deref(), Some("rules.json"));
        problems.saved("rules");
        assert!(problems.newest().is_none());
    }

    #[test]
    fn a_change_is_shown_before_the_services_own_work() {
        let problems = SaveProblems::new();
        problems.failed("rules", change("rules.json"));
        problems.failed(
            "history",
            ServiceProblem::of(service_problem_kinds::HISTORY, Some("traffic.db"), "The disk is full."),
        );
        assert_eq!(problems.newest().unwrap().file.as_deref(), Some("rules.json"));
        problems.saved("rules");
        assert_eq!(problems.newest().unwrap().file.as_deref(), Some("traffic.db"));
    }

    #[test]
    fn a_reply_carries_only_what_its_own_request_ran_into() {
        let problems = SaveProblems::new();
        let first = {
            let track = problems.track();
            problems.failed("rules", change("rules.json"));
            track.add_to(r#"{"ok":true}"#)
        };
        let second = {
            let track = problems.track();
            problems.failed("alerts", change("alerts.json"));
            track.add_to(r#"{"ok":true}"#)
        };
        let later = problems.track().add_to(r#"{"ok":true}"#);
        assert_eq!(ServiceProblem::not_saved_in(Some(&first)).unwrap().file.as_deref(), Some("rules.json"));
        assert_eq!(ServiceProblem::not_saved_in(Some(&second)).unwrap().file.as_deref(), Some("alerts.json"));
        assert_eq!(later, r#"{"ok":true}"#);
        let value: serde_json::Value = serde_json::from_str(&first).unwrap();
        assert_eq!(value["ok"], true);
    }

    #[test]
    fn a_reply_says_nothing_once_a_later_save_in_the_same_request_worked() {
        let problems = SaveProblems::new();
        let track = problems.track();
        problems.failed("rules", change("rules.json"));
        problems.saved("rules");
        assert_eq!(track.add_to(r#"{"ok":true}"#), r#"{"ok":true}"#);
    }

    #[test]
    fn the_services_own_work_is_never_in_a_reply() {
        let problems = SaveProblems::new();
        let track = problems.track();
        problems.failed(
            "quotas",
            ServiceProblem::of(service_problem_kinds::QUOTA_USE, Some("quotas.json"), "The disk is full."),
        );
        assert_eq!(track.add_to(r#"{"ok":true}"#), r#"{"ok":true}"#);
        assert_eq!(problems.newest().unwrap().kind, service_problem_kinds::QUOTA_USE);
    }

    #[test]
    fn service_problem_fields_match_the_wire_shape() {
        let problem = change("rules.json");
        let json = serde_json::to_string(&problem).unwrap();
        assert!(json.contains("\"kind\":\"change\""), "{json}");
        assert!(json.contains("\"file\":\"rules.json\""), "{json}");
        assert!(json.contains("What you changed is in force but couldn't be saved to rules.json"), "{json}");
        assert!(ServiceProblem::not_saved_in(None).is_none());
        assert!(ServiceProblem::not_saved_in(Some("OK")).is_none());
        assert!(ServiceProblem::not_saved_in(Some("[]")).is_none());
        assert!(ServiceProblem::not_saved_in(Some(r#"{"ok":true,"notSaved":null}"#)).is_none());
        assert!(ServiceProblem::not_saved_in(Some(r#"{"ok":true,"notSaved":"yes"}"#)).is_none());
        let reply = r#"{"ok":true,"notSaved":{"kind":"change","file":"rules.json","reason":"full","message":"m"}}"#;
        assert_eq!(ServiceProblem::without_not_saved(reply), r#"{"ok":true}"#);
    }
}
