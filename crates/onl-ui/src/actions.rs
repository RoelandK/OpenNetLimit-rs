//! Changes made from the Real-time app list: setting and clearing limits, blocking and
//! unblocking, choosing a priority. Ported from `AppLimitActions.cs` and `LimitMenu.cs`.
//!
//! Everything works through a [`CommandSink`], so the same code drives the real pipe client, the
//! demo service and scripted test doubles.

use crate::localization::{text, Lang};
use crate::pipe_client::{error_of, is_ok, is_rule_not_found};
use crate::rules_view::{join_names, limit_of, priority_name, target_of, Msg};
use crate::sink::CommandSink;
use onl_core::ipc::DiagnosticInfo;
use onl_core::models::*;
use onl_core::WindowsFolders;

/// The message a change shows under the Applications card: never shown when `is_error` is set
/// and the text is empty (the "rule gone" sentinel, which is retried once).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LimitOutcome {
    pub msg: Msg,
    pub is_error: bool,
}

impl LimitOutcome {
    pub fn done(msg: Msg) -> Self {
        Self { msg, is_error: false }
    }
    pub fn failed(msg: Msg) -> Self {
        Self { msg, is_error: true }
    }
    pub fn is_sentinel(&self) -> bool {
        self.is_error && self.msg.key.is_empty()
    }
    pub fn resolve(&self, lang: Lang) -> String {
        self.msg.resolve(lang)
    }
}

/// The error a reply carries, worded: no reply is "couldn't reach the service".
pub fn error_msg(reply: Option<&str>) -> Option<Msg> {
    let Some(reply) = reply else {
        return Some(Msg::new("Rules_NoService", &[]));
    };
    error_of(Some(reply)).map(|e| {
        if e.trim().eq_ignore_ascii_case("unknown command") {
            // A 1.3.1 app talking to an older service (the original .NET service, for one).
            Msg::new("Service_Outdated", &[])
        } else {
            Msg::owned("Rules_ServiceError", &[e])
        }
    })
}

/// What went wrong with a change: `None` only for `{"ok":true}`.
pub fn write_error_msg(reply: Option<&str>) -> Option<Msg> {
    if let Some(msg) = error_msg(reply) {
        return Some(msg);
    }
    match reply {
        Some(r) if is_ok(r) => None,
        _ => Some(Msg::new("Rules_NoService", &[])),
    }
}

fn step_failed(msg: Msg) -> LimitOutcome {
    LimitOutcome::failed(msg)
}

#[derive(Clone, Debug)]
enum Step {
    Done(LimitOutcome),
    Failed(Msg),
    Gone,
}

impl Step {
    fn is_gone(&self) -> bool {
        matches!(self, Step::Gone)
    }

    fn into_outcome(self, target: &str) -> LimitOutcome {
        match self {
            Step::Done(outcome) => outcome,
            Step::Failed(msg) => LimitOutcome::failed(msg),
            Step::Gone => LimitOutcome::failed(Msg::owned("Rules_Gone", &[target.to_string()])),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Rule lookup helpers (LimitMenu.cs)
// ---------------------------------------------------------------------------------------------

/// Whether the rule is in force now: turned on, inside its hours, and on its network by the
/// service's last status. Before there is a status, the network isn't looked at.
pub fn in_force(rule: &BandwidthRule, status: Option<&DiagnosticInfo>) -> bool {
    match status {
        Some(s) => rule.is_active_now_on(s.network.as_ref()),
        None => rule.is_active_now(),
    }
}

fn normalized(name: &str) -> String {
    onl_core::normalize_process_name(Some(name)).unwrap_or_else(|| name.to_string())
}

/// The path of a program called svchost that runs outside Windows' folders (some other program's
/// copy). A rule reaches it by that path, since a rule on the name svchost alone is one on
/// Windows' svchost.
fn svchost_copy_path(process_name: &str, process_path: Option<&str>) -> Option<String> {
    let path = process_path.filter(|p| !p.trim().is_empty())?;
    if crate::process_view::is_service_host(process_name) && !WindowsFolders::contain(Some(path)) {
        Some(path.to_string())
    } else {
        None
    }
}

/// A new Limit rule on the service when `service_name` names one, otherwise on the program (and
/// on its path too when it's a svchost copy).
pub fn new_limit(process_name: &str, service_name: Option<&str>, down: i64, up: i64, process_path: Option<&str>) -> BandwidthRule {
    BandwidthRule {
        process_name: if service_name.is_none() { Some(process_name.to_string()) } else { None },
        process_path: if service_name.is_some() { None } else { svchost_copy_path(process_name, process_path) },
        service_name: service_name.map(|s| s.to_string()),
        download_bytes_per_second: down,
        upload_bytes_per_second: up,
        action: RuleAction::Limit,
        ..BandwidthRule::default()
    }
}

/// A new rule on the program by name (and path when it's a svchost copy).
pub fn new_own(process_name: &str, process_path: Option<&str>, action: RuleAction) -> BandwidthRule {
    BandwidthRule {
        process_name: Some(process_name.to_string()),
        process_path: svchost_copy_path(process_name, process_path),
        action,
        ..BandwidthRule::default()
    }
}

/// Whether the rule is the program's own: it names the program, or has no name and sits on its
/// exact path, and the service would match it to the row. A rule on a folder or pattern with no
/// name covers other programs too, so it isn't this one's to change or delete.
pub fn is_own(rule: &BandwidthRule, process_name: &str, process_path: Option<&str>) -> bool {
    let program = normalized(process_name);
    rule.service_name.is_none()
        && (rule
            .process_name
            .as_deref()
            .is_some_and(|n| n.eq_ignore_ascii_case(&program))
            || (rule.process_name.as_deref().is_none_or(|n| n.is_empty())
                && process_path.is_some()
                && rule.process_path.as_deref().is_some_and(|p| Some(p) == process_path)))
        && rule.matches_process(&program, process_path)
}

/// The first Limit rule on the service (when `service_name` names one) or the program's own,
/// with no connection filters and in force: the one Set limit changes.
pub fn existing_limit(
    rules: &[BandwidthRule],
    process_name: &str,
    service_name: Option<&str>,
    process_path: Option<&str>,
    status: Option<&DiagnosticInfo>,
) -> Option<usize> {
    let program = normalized(process_name);
    rules.iter().position(|r| {
        r.action == RuleAction::Limit
            && !r.has_connection_filters()
            && in_force(r, status)
            && match service_name {
                Some(service) => r.service_name.as_deref().is_some_and(|s| s.eq_ignore_ascii_case(service)),
                None => is_own(r, &program, process_path),
            }
    })
}

/// The rule that decides what happens to all of the program's traffic: the first one in force
/// that reaches it, skipping rules that only cover some connections.
pub fn deciding(
    rules: &[BandwidthRule],
    process_name: &str,
    process_path: Option<&str>,
    services: Option<&[String]>,
    status: Option<&DiagnosticInfo>,
) -> Option<usize> {
    let program = normalized(process_name);
    rules.iter().position(|r| {
        !r.has_connection_filters()
            && in_force(r, status)
            && r.matches_process_services(&program, process_path, services)
    })
}

/// A match order that puts a new rule ahead of every rule reaching the program.
pub fn order_above(rules: &[BandwidthRule], process_name: &str, process_path: Option<&str>, services: Option<&[String]>) -> i32 {
    let program = normalized(process_name);
    rules
        .iter()
        .filter(|r| r.matches_process_services(&program, process_path, services))
        .map(|r| r.priority)
        .max()
        .map(|p| p.saturating_add(1))
        .unwrap_or(0)
}

/// The rules Remove limit deletes for a row: limits and blocks of the program's own that reach
/// it, and those on any service running in it.
pub fn rules_for(rules: &[BandwidthRule], process_name: &str, services: Option<&[String]>, process_path: Option<&str>) -> Vec<BandwidthRule> {
    let program = normalized(process_name);
    rules
        .iter()
        .filter(|r| {
            r.action != RuleAction::Allow
                && match &r.service_name {
                    Some(service) => services.is_some_and(|list| list.iter().any(|s| s.eq_ignore_ascii_case(service))),
                    None => is_own(r, &program, process_path),
                }
        })
        .cloned()
        .collect()
}

fn read_rules(sink: &mut dyn CommandSink) -> Result<Vec<BandwidthRule>, Msg> {
    let reply = sink.send("RULES");
    if let Some(msg) = error_msg(reply.as_deref()) {
        return Err(msg);
    }
    match serde_json::from_str::<Vec<BandwidthRule>>(reply.as_deref().unwrap_or("")) {
        Ok(rules) => Ok(rules),
        Err(_) => Err(Msg::new("Rules_NoService", &[])),
    }
}

fn send_rule(sink: &mut dyn CommandSink, verb: &str, rule: &BandwidthRule) -> Option<String> {
    let json = serde_json::to_string(rule).unwrap_or_else(|_| "{}".into());
    sink.send(&format!("{verb} {json}"))
}

fn done(_lang: Lang, key: &'static str, args: &[String]) -> LimitOutcome {
    LimitOutcome::done(Msg::new_owned(key, args))
}

fn target_arg(lang: Lang, rule: &BandwidthRule) -> String {
    target_of(lang, rule)
}

// ---------------------------------------------------------------------------------------------
// Set limit
// ---------------------------------------------------------------------------------------------

/// Limits the program (or the service when `service_name` names one in a svchost). Changes the
/// rule the service applies to it when there is one, else adds one.
pub fn set_limit(
    sink: &mut dyn CommandSink,
    lang: Lang,
    status: Option<&DiagnosticInfo>,
    process_name: &str,
    down: i64,
    up: i64,
    service_name: Option<&str>,
    process_path: Option<&str>,
) -> LimitOutcome {
    let mut first = set_limit_once(sink, lang, status, process_name, down, up, service_name, process_path);
    if first.is_gone() {
        first = set_limit_once(sink, lang, status, process_name, down, up, service_name, process_path);
    }
    first.into_outcome(process_name)
}

fn set_limit_once(
    sink: &mut dyn CommandSink,
    lang: Lang,
    status: Option<&DiagnosticInfo>,
    process_name: &str,
    down: i64,
    up: i64,
    service_name: Option<&str>,
    process_path: Option<&str>,
) -> Step {
    let rules = match read_rules(sink) {
        Ok(rules) => rules,
        Err(msg) => return Step::Failed(msg),
    };
    let services: Option<Vec<String>> = service_name.map(|s| vec![s.to_string()]);
    let existing = existing_limit(&rules, process_name, service_name, process_path, status);
    let had_limit = existing.is_some();
    let mut found: Option<BandwidthRule> = existing.map(|i| rules[i].clone());
    if found.is_none() && service_name.is_none() {
        // An Allow rule of the program's own (one that only set its priority, say) turns into the limit.
        found = rules
            .iter()
            .find(|r| {
                r.action == RuleAction::Allow
                    && !r.has_connection_filters()
                    && in_force(r, status)
                    && is_own(r, process_name, process_path)
            })
            .cloned();
    }
    let is_new = found.is_none();
    let deciding_rule = deciding(&rules, process_name, process_path, services.as_deref(), status).map(|i| rules[i].clone());
    let mut rule = match found {
        Some(mut rule) => {
            rule.action = RuleAction::Limit;
            rule.download_bytes_per_second = down;
            rule.upload_bytes_per_second = up;
            // Both rates come from the dialog, 0 for no limit that way. A rule kept on one
            // direction would ignore the other one typed in.
            rule.direction = RuleDirection::Both;
            rule
        }
        None => {
            let mut rule = new_limit(process_name, service_name, down, up, process_path);
            // Keeps the priority the rule deciding for the program gave it.
            rule.traffic_priority = deciding_rule.as_ref().map(|d| d.traffic_priority).unwrap_or(TrafficPriority::Normal);
            rule
        }
    };
    // A wider rule deciding for the program would leave the limit unused, so it goes ahead of
    // that. Never ahead of a block, which would let the program out.
    if let Some(dec) = &deciding_rule {
        if dec.id != rule.id {
            if dec.action != RuleAction::Block {
                rule.priority = order_above(&rules, process_name, process_path, services.as_deref());
            } else if is_new {
                rule.priority = dec.priority;
            }
        }
    }

    let reply = send_rule(sink, if is_new { "ADD_RULE" } else { "UPDATE_RULE" }, &rule);
    if !is_new && is_rule_not_found(reply.as_deref()) {
        return Step::Gone;
    }
    if let Some(msg) = write_error_msg(reply.as_deref()) {
        return Step::Failed(msg);
    }
    let key = if had_limit { "AppLimit_Changed" } else { "AppLimit_Set" };
    Step::Done(done(
        lang,
        key,
        &[target_arg(lang, &rule), limit_of(lang, &rule)],
    ))
}

// ---------------------------------------------------------------------------------------------
// Clear limit
// ---------------------------------------------------------------------------------------------

/// Takes the limit off the program from the row: its own Limit rule goes, or turns into an Allow
/// rule when it carries a priority or a wider rule would limit the program once it's gone.
pub fn clear_limit(
    sink: &mut dyn CommandSink,
    lang: Lang,
    status: Option<&DiagnosticInfo>,
    process_name: &str,
    process_path: Option<&str>,
) -> LimitOutcome {
    let mut outcome = clear_limit_once(sink, lang, status, process_name, process_path, "AppLimit_NothingToRemove");
    if outcome.is_gone() {
        // Deleting the rule somewhere else took its limit off. A wider rule's limit is still
        // lifted from the rules as they are now, and with none, the line says the rule went elsewhere.
        outcome = clear_limit_once(sink, lang, status, process_name, process_path, "Rules_Gone");
        if outcome.is_gone() {
            return done(lang, "Rules_Gone", &[process_name.to_string()]);
        }
    }
    outcome.into_outcome(process_name)
}

fn clear_limit_once(
    sink: &mut dyn CommandSink,
    lang: Lang,
    status: Option<&DiagnosticInfo>,
    process_name: &str,
    process_path: Option<&str>,
    nothing_left_key: &'static str,
) -> Step {
    let rules = match read_rules(sink) {
        Ok(rules) => rules,
        Err(msg) => return Step::Failed(msg),
    };
    let own_idx = existing_limit(&rules, process_name, None, process_path, status);
    let deciding_idx = deciding(&rules, process_name, process_path, None, status);
    let without_own: Vec<BandwidthRule> = rules
        .iter()
        .enumerate()
        .filter(|(i, _)| Some(*i) != own_idx)
        .map(|(_, r)| r.clone())
        .collect();
    let wider_limit = own_idx.is_some()
        && deciding(&without_own, process_name, process_path, None, status)
            .is_some_and(|i| without_own[i].action == RuleAction::Limit);

    let (command, own_target): (String, Option<String>) = if let Some(i) = own_idx {
        let own = &rules[i];
        if own.traffic_priority != TrafficPriority::Normal || wider_limit {
            let mut updated = own.clone();
            updated.action = RuleAction::Allow;
            // Ahead of the wider limit it sat behind, but never ahead of a block.
            if wider_limit
                && deciding_idx != Some(i)
                && !deciding_idx.is_some_and(|d| rules[d].action == RuleAction::Block)
            {
                updated.priority = order_above(&rules, process_name, process_path, None);
            }
            let json = serde_json::to_string(&updated).unwrap_or_else(|_| "{}".into());
            (format!("UPDATE_RULE {json}"), Some(target_arg(lang, &updated)))
        } else {
            (format!("REMOVE_RULE {}", own.id), Some(target_arg(lang, own)))
        }
    } else if let Some(d) = deciding_idx.filter(|i| rules[*i].action == RuleAction::Limit) {
        let mut allow = new_own(process_name, process_path, RuleAction::Allow);
        allow.priority = order_above(&rules, process_name, process_path, None);
        allow.traffic_priority = rules[d].traffic_priority;
        let json = serde_json::to_string(&allow).unwrap_or_else(|_| "{}".into());
        (format!("ADD_RULE {json}"), None)
    } else {
        return Step::Done(done(lang, nothing_left_key, &[process_name.to_string()]));
    };

    let is_update = command.starts_with("UPDATE_RULE ");
    let reply = sink.send(&command);
    if is_update && is_rule_not_found(reply.as_deref()) {
        return Step::Gone;
    }
    if let Some(msg) = write_error_msg(reply.as_deref()) {
        return Step::Failed(msg);
    }
    let target = own_target.unwrap_or_else(|| process_name.to_string());
    Step::Done(done(lang, "AppLimit_Removed", &[target]))
}

// ---------------------------------------------------------------------------------------------
// Block / unblock
// ---------------------------------------------------------------------------------------------

/// Cuts the program off with a Block rule of its own, ahead of every rule that reaches it. Its
/// limit stays, so it's back once the program is unblocked.
pub fn block(
    sink: &mut dyn CommandSink,
    lang: Lang,
    status: Option<&DiagnosticInfo>,
    process_name: &str,
    process_path: Option<&str>,
) -> LimitOutcome {
    let rules = match read_rules(sink) {
        Ok(rules) => rules,
        Err(msg) => return LimitOutcome::failed(msg),
    };
    if deciding(&rules, process_name, process_path, None, status).is_some_and(|i| rules[i].action == RuleAction::Block) {
        return done(lang, "AppLimit_AlreadyBlocked", &[process_name.to_string()]);
    }
    let mut new_block = new_own(process_name, process_path, RuleAction::Block);
    new_block.priority = order_above(&rules, process_name, process_path, None);
    let reply = send_rule(sink, "ADD_RULE", &new_block);
    if let Some(msg) = write_error_msg(reply.as_deref()) {
        return fail(msg);
    }
    done(lang, "AppLimit_Blocked", &[target_arg(lang, &new_block)])
}

fn fail(msg: Msg) -> LimitOutcome {
    step_failed(msg)
}

/// Lets the program connect again: its own Block rules go. When something would still hold it
/// back (a wider Block rule, or Ask mode with no rule left on it), a rule of its own goes ahead
/// of that: its Limit rule when it has one, else an Allow rule.
pub fn unblock(
    sink: &mut dyn CommandSink,
    lang: Lang,
    status: Option<&DiagnosticInfo>,
    process_name: &str,
    process_path: Option<&str>,
    ask_mode: bool,
) -> LimitOutcome {
    let mut first = unblock_once(sink, lang, status, process_name, process_path, ask_mode);
    if first.is_gone() {
        first = unblock_once(sink, lang, status, process_name, process_path, ask_mode);
    }
    first.into_outcome(process_name)
}

fn unblock_once(
    sink: &mut dyn CommandSink,
    lang: Lang,
    status: Option<&DiagnosticInfo>,
    process_name: &str,
    process_path: Option<&str>,
    ask_mode: bool,
) -> Step {
    let rules = match read_rules(sink) {
        Ok(rules) => rules,
        Err(msg) => return Step::Failed(msg),
    };
    let program = normalized(process_name);
    // The blocks cutting off all of the program's traffic now. One on a port or an address, or
    // outside its hours, stays as the user set it.
    let own_blocks: Vec<BandwidthRule> = rules
        .iter()
        .filter(|r| {
            r.action == RuleAction::Block
                && !r.has_connection_filters()
                && in_force(r, status)
                && is_own(r, process_name, process_path)
        })
        .cloned()
        .collect();
    let own_block_ids: Vec<uuid::Uuid> = own_blocks.iter().map(|r| r.id).collect();
    let rest: Vec<BandwidthRule> = rules.iter().filter(|r| !own_block_ids.contains(&r.id)).cloned().collect();
    let rest_deciding = deciding(&rest, process_name, process_path, None, status).map(|i| rest[i].clone());
    let still_held = rest_deciding.as_ref().is_some_and(|d| d.action == RuleAction::Block)
        || (ask_mode && !rest.iter().any(|r| r.enabled && r.matches_process(&program, process_path)));
    if own_blocks.is_empty() && !still_held {
        if let Some(d) = &rest_deciding {
            if d.action == RuleAction::Limit
                && d.quota.as_ref().is_some_and(|q| q.on_exceeded == QuotaAction::Block)
            {
                return Step::Failed(Msg::owned("AppLimit_QuotaBlocked", &[process_name.to_string()]));
            }
        }
        return Step::Done(done(lang, "AppLimit_NotBlocked", &[process_name.to_string()]));
    }

    let mut commands: Vec<(String, bool)> = Vec::new(); // (command, is_update)
    if still_held {
        let order = order_above(&rest, process_name, process_path, None);
        let own_limit = rest.iter().find(|r| {
            r.action == RuleAction::Limit && !r.has_connection_filters() && in_force(r, status) && is_own(r, process_name, process_path)
        });
        if let Some(limit) = own_limit {
            let mut updated = limit.clone();
            updated.priority = order;
            commands.push((format!("UPDATE_RULE {}", serde_json::to_string(&updated).unwrap_or_else(|_| "{}".into())), true));
        } else if !own_blocks.is_empty() {
            // The Block rule becomes the Allow rule, which keeps it where the user put it in the list.
            let mut allow = own_blocks[0].clone();
            allow.action = RuleAction::Allow;
            allow.enabled = true;
            allow.priority = order;
            commands.push((format!("UPDATE_RULE {}", serde_json::to_string(&allow).unwrap_or_else(|_| "{}".into())), true));
            for b in own_blocks.iter().skip(1) {
                commands.push((format!("REMOVE_RULE {}", b.id), false));
            }
        } else {
            let mut allow = new_own(process_name, process_path, RuleAction::Allow);
            allow.priority = order;
            commands.push((format!("ADD_RULE {}", serde_json::to_string(&allow).unwrap_or_else(|_| "{}".into())), false));
            for b in &own_blocks {
                commands.push((format!("REMOVE_RULE {}", b.id), false));
            }
        }
    } else {
        for b in &own_blocks {
            commands.push((format!("REMOVE_RULE {}", b.id), false));
        }
    }

    for (command, is_update) in commands {
        let reply = sink.send(&command);
        if is_update && is_rule_not_found(reply.as_deref()) {
            return Step::Gone;
        }
        if let Some(msg) = write_error_msg(reply.as_deref()) {
            return Step::Failed(msg);
        }
    }
    Step::Done(done(lang, "AppLimit_Unblocked", &[process_name.to_string()]))
}

// ---------------------------------------------------------------------------------------------
// Priority
// ---------------------------------------------------------------------------------------------

/// Sets how the program shares the whole-PC limit. The rule that decides for it carries the
/// priority.
pub fn set_priority(
    sink: &mut dyn CommandSink,
    lang: Lang,
    status: Option<&DiagnosticInfo>,
    process_name: &str,
    process_path: Option<&str>,
    priority: TrafficPriority,
    ask_mode: bool,
) -> LimitOutcome {
    let mut first = set_priority_once(sink, lang, status, process_name, process_path, priority, ask_mode);
    if first.is_gone() {
        first = set_priority_once(sink, lang, status, process_name, process_path, priority, ask_mode);
    }
    first.into_outcome(process_name)
}

fn set_priority_once(
    sink: &mut dyn CommandSink,
    lang: Lang,
    status: Option<&DiagnosticInfo>,
    process_name: &str,
    process_path: Option<&str>,
    priority: TrafficPriority,
    ask_mode: bool,
) -> Step {
    let rules = match read_rules(sink) {
        Ok(rules) => rules,
        Err(msg) => return Step::Failed(msg),
    };
    let dec_idx = deciding(&rules, process_name, process_path, None, status);
    let dec = dec_idx.map(|i| rules[i].clone());
    if dec.as_ref().is_some_and(|d| d.action == RuleAction::Block) {
        return Step::Failed(Msg::owned("AppLimit_PriorityWhileBlocked", &[process_name.to_string()]));
    }
    if dec.as_ref().map(|d| d.traffic_priority).unwrap_or(TrafficPriority::Normal) == priority {
        return Step::Done(done(
            lang,
            "AppLimit_Priority",
            &[process_name.to_string(), priority_name(lang, priority)],
        ));
    }
    if dec.is_none() && ask_mode {
        let program = normalized(process_name);
        // An Allow rule would answer the Ask prompt for the user without them seeing it.
        if !rules.iter().any(|r| r.enabled && r.matches_process(&program, process_path)) {
            return Step::Failed(Msg::owned("AppLimit_PriorityAskFirst", &[process_name.to_string()]));
        }
    }

    let (command, is_update) = match &dec {
        Some(d) if is_own(d, process_name, process_path) => {
            let mut updated = d.clone();
            updated.traffic_priority = priority;
            (format!("UPDATE_RULE {}", serde_json::to_string(&updated).unwrap_or_else(|_| "{}".into())), true)
        }
        _ => {
            let mut own = new_own(process_name, process_path, dec.as_ref().map(|d| d.action).unwrap_or(RuleAction::Allow));
            if let Some(d) = &dec {
                // The copy limits the program just as the wider rule did: the same rates, hours,
                // dates and data cap, so a new priority doesn't also take those off.
                own.direction = d.direction;
                own.download_bytes_per_second = d.download_bytes_per_second;
                own.upload_bytes_per_second = d.upload_bytes_per_second;
                own.schedule = d.schedule.clone();
                own.active_from = d.active_from;
                own.active_until = d.active_until;
                own.quota = d.quota.clone();
            }
            own.traffic_priority = priority;
            own.priority = order_above(&rules, process_name, process_path, None);
            (format!("ADD_RULE {}", serde_json::to_string(&own).unwrap_or_else(|_| "{}".into())), false)
        }
    };
    let reply = sink.send(&command);
    if is_update && is_rule_not_found(reply.as_deref()) {
        return Step::Gone;
    }
    if let Some(msg) = write_error_msg(reply.as_deref()) {
        return Step::Failed(msg);
    }
    Step::Done(done(
        lang,
        "AppLimit_Priority",
        &[process_name.to_string(), priority_name(lang, priority)],
    ))
}

// ---------------------------------------------------------------------------------------------
// Remove all limits and blocks on a row
// ---------------------------------------------------------------------------------------------

/// Removes the rules on the program and on any service running in it.
pub fn remove_all(
    sink: &mut dyn CommandSink,
    lang: Lang,
    process_name: &str,
    services: Option<&[String]>,
    process_path: Option<&str>,
) -> LimitOutcome {
    let rules = match read_rules(sink) {
        Ok(rules) => rules,
        Err(msg) => return LimitOutcome::failed(msg),
    };
    let targets = rules_for(&rules, process_name, services, process_path);
    if targets.is_empty() {
        return done(lang, "AppLimit_NothingToRemove", &[process_name.to_string()]);
    }
    let mut removed: Vec<BandwidthRule> = Vec::new();
    let mut refused: Vec<BandwidthRule> = Vec::new();
    let mut first_error: Option<Msg> = None;
    for rule in targets {
        let reply = sink.send(&format!("REMOVE_RULE {}", rule.id));
        if let Some(msg) = write_error_msg(reply.as_deref()) {
            if first_error.is_none() {
                first_error = Some(msg);
            }
            refused.push(rule);
        } else {
            removed.push(rule);
        }
    }
    let removed_names = join_names(removed.iter().map(|r| target_arg(lang, r)));
    match first_error {
        None => {
            let key = if removed.len() == 1 { "AppLimit_Removed" } else { "AppLimit_RemovedMany" };
            done(lang, key, &[removed_names])
        }
        Some(err) if removed.is_empty() => LimitOutcome::failed(err),
        Some(err) => {
            let refused_names = join_names(refused.iter().map(|r| target_arg(lang, r)));
            let error_text = err.resolve(lang);
            LimitOutcome::failed(Msg::owned(
                "AppLimit_RemovedSome",
                &[removed_names, refused_names, error_text],
            ))
        }
    }
}

/// One app a change from the right-click menu goes to.
pub struct AppChange {
    pub name: String,
    pub left_alone: Option<String>,
    pub change: Box<dyn FnMut(&mut dyn CommandSink) -> LimitOutcome>,
}

/// Makes the same change on each selected app, one after another, and says it in one line.
pub fn for_each(
    sink: &mut dyn CommandSink,
    lang: Lang,
    apps: &mut [AppChange],
    many_key: &'static str,
    some_key: &'static str,
    detail: Option<&str>,
) -> LimitOutcome {
    if apps.len() == 1 {
        let app = &mut apps[0];
        return match &app.left_alone {
            Some(reason) => LimitOutcome::failed(Msg::new_raw(reason.clone())),
            None => (app.change)(sink),
        };
    }
    let mut changed: Vec<String> = Vec::new();
    let mut unchanged: Vec<String> = Vec::new();
    let mut first_error: Option<String> = None;
    for app in apps.iter_mut() {
        let outcome = match &app.left_alone {
            Some(reason) => LimitOutcome::failed(Msg::new_raw(reason.clone())),
            None => (app.change)(sink),
        };
        if outcome.is_error {
            if first_error.is_none() {
                first_error = Some(outcome.resolve(lang));
            }
            unchanged.push(app.name.clone());
        } else {
            changed.push(app.name.clone());
        }
    }
    match first_error {
        None => LimitOutcome::done(Msg::new_owned(
            many_key,
            &[join_names(changed), detail.unwrap_or("").to_string()],
        )),
        Some(err) if changed.is_empty() => LimitOutcome::failed(Msg::new_raw(err)),
        Some(err) => LimitOutcome::failed(Msg::new_owned(
            some_key,
            &[join_names(changed), join_names(unchanged), err],
        )),
    }
}

/// For the limit text used as the `detail` of "set limit on several apps".
pub fn limits_detail(lang: Lang, down: i64, up: i64) -> String {
    let rule = BandwidthRule {
        download_bytes_per_second: down,
        upload_bytes_per_second: up,
        ..BandwidthRule::default()
    };
    limit_of(lang, &rule)
}

/// The localized "Administrator privileges required" hint text used by callers.
pub fn admin_required(lang: Lang) -> String {
    text(lang, "Menu_AdminRequired")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::demo::DemoService;

    struct MockSink {
        rules: Vec<BandwidthRule>,
        sent: Vec<String>,
        fail_updates_once: bool,
        removed_updates: Vec<uuid::Uuid>,
    }

    impl MockSink {
        fn new(rules: Vec<BandwidthRule>) -> Self {
            Self { rules, sent: Vec::new(), fail_updates_once: false, removed_updates: Vec::new() }
        }
    }

    impl CommandSink for MockSink {
        fn send(&mut self, command: &str) -> Option<String> {
            self.sent.push(command.to_string());
            if command == "RULES" {
                return Some(serde_json::to_string(&self.rules).unwrap());
            }
            let (verb, rest) = command.split_once(' ').unwrap_or((command, ""));
            match verb {
                "ADD_RULE" => {
                    let rule: BandwidthRule = serde_json::from_str(rest).unwrap();
                    self.rules.push(rule);
                    Some(r#"{"ok":true}"#.into())
                }
                "UPDATE_RULE" => {
                    let rule: BandwidthRule = serde_json::from_str(rest).unwrap();
                    if self.fail_updates_once && self.removed_updates.contains(&rule.id) {
                        self.removed_updates.retain(|id| *id != rule.id);
                        self.rules.retain(|r| r.id != rule.id);
                        return Some(r#"{"error":"rule not found"}"#.into());
                    }
                    if let Some(existing) = self.rules.iter_mut().find(|r| r.id == rule.id) {
                        *existing = rule;
                        Some(r#"{"ok":true}"#.into())
                    } else {
                        Some(r#"{"error":"rule not found"}"#.into())
                    }
                }
                "REMOVE_RULE" => {
                    if let Ok(id) = uuid::Uuid::parse_str(rest) {
                        self.rules.retain(|r| r.id != id);
                    }
                    Some(r#"{"ok":true}"#.into())
                }
                _ => Some(r#"{"ok":true}"#.into()),
            }
        }
    }

    fn own(action: RuleAction, priority: i32, traffic_priority: TrafficPriority) -> BandwidthRule {
        BandwidthRule {
            process_name: Some("steam".into()),
            action,
            priority,
            traffic_priority,
            download_bytes_per_second: if action == RuleAction::Limit { 100 * 1024 } else { 0 },
            ..BandwidthRule::default()
        }
    }

    fn folder(action: RuleAction, priority: i32) -> BandwidthRule {
        BandwidthRule {
            process_path: Some(r"C:\Games\*".into()),
            action,
            priority,
            download_bytes_per_second: if action == RuleAction::Limit { 50_000 } else { 0 },
            ..BandwidthRule::default()
        }
    }

    fn verbs(sink: &MockSink) -> Vec<&str> {
        sink.sent.iter().map(|c| c.split(' ').next().unwrap_or("")).collect()
    }

    fn sent_rule(sink: &MockSink, index: usize, verb: &str) -> BandwidthRule {
        let command = &sink.sent[index];
        assert!(command.starts_with(&format!("{verb} ")), "command {index} was {command}");
        serde_json::from_str(&command[verb.len() + 1..]).unwrap()
    }

    const PATH: &str = r"C:\Games\Steam\steam.exe";

    #[test]
    fn block_goes_ahead_of_every_rule_that_reaches_the_app() {
        let mut sink = MockSink::new(vec![folder(RuleAction::Allow, 5), own(RuleAction::Limit, 2, TrafficPriority::Normal)]);
        let outcome = block(&mut sink, Lang::En, None, "steam", Some(PATH));
        assert_eq!(verbs(&sink), vec!["RULES", "ADD_RULE"]);
        let b = sent_rule(&sink, 1, "ADD_RULE");
        assert_eq!(b.action, RuleAction::Block);
        assert_eq!(b.process_name.as_deref(), Some("steam"));
        assert_eq!(b.priority, 6);
        assert!(!outcome.is_error);
        assert_eq!(outcome.resolve(Lang::En), "Blocked steam. Its limit stays for when you unblock it.");
    }

    #[test]
    fn block_when_already_blocked_sends_nothing() {
        let mut sink = MockSink::new(vec![own(RuleAction::Block, 0, TrafficPriority::Normal)]);
        let outcome = block(&mut sink, Lang::En, None, "steam", Some(PATH));
        assert_eq!(verbs(&sink), vec!["RULES"]);
        assert_eq!(outcome.resolve(Lang::En), "steam is already blocked.");
    }

    #[test]
    fn unblock_takes_its_block_away_so_its_limit_is_in_force_again() {
        let b = own(RuleAction::Block, 1, TrafficPriority::Normal);
        let id = b.id;
        let mut sink = MockSink::new(vec![b, own(RuleAction::Limit, 0, TrafficPriority::Normal)]);
        let outcome = unblock(&mut sink, Lang::En, None, "steam", Some(PATH), false);
        assert_eq!(verbs(&sink), vec!["RULES", "REMOVE_RULE"]);
        assert_eq!(sink.sent[1], format!("REMOVE_RULE {id}"));
        assert_eq!(outcome.resolve(Lang::En), "steam can connect again.");
    }

    #[test]
    fn unblock_in_ask_mode_keeps_the_rule_as_an_allow() {
        let b = own(RuleAction::Block, 0, TrafficPriority::Normal);
        let id = b.id;
        let mut sink = MockSink::new(vec![b]);
        unblock(&mut sink, Lang::En, None, "steam", Some(PATH), true);
        assert_eq!(verbs(&sink), vec!["RULES", "UPDATE_RULE"]);
        let allow = sent_rule(&sink, 1, "UPDATE_RULE");
        assert_eq!(allow.id, id);
        assert_eq!(allow.action, RuleAction::Allow);
    }

    #[test]
    fn unblock_under_a_wider_block_puts_its_limit_ahead_of_it() {
        let mut sink = MockSink::new(vec![folder(RuleAction::Block, 3), own(RuleAction::Limit, 0, TrafficPriority::Normal)]);
        unblock(&mut sink, Lang::En, None, "steam", Some(PATH), false);
        assert_eq!(verbs(&sink), vec!["RULES", "UPDATE_RULE"]);
        let raised = sent_rule(&sink, 1, "UPDATE_RULE");
        assert_eq!(raised.action, RuleAction::Limit);
        assert_eq!(raised.priority, 4);
    }

    #[test]
    fn unblock_under_a_wider_block_with_no_rule_of_its_own_adds_an_allow_ahead_of_it() {
        let mut sink = MockSink::new(vec![folder(RuleAction::Block, 3)]);
        unblock(&mut sink, Lang::En, None, "steam", Some(PATH), false);
        assert_eq!(verbs(&sink), vec!["RULES", "ADD_RULE"]);
        let allow = sent_rule(&sink, 1, "ADD_RULE");
        assert_eq!(allow.action, RuleAction::Allow);
        assert_eq!(allow.process_name.as_deref(), Some("steam"));
        assert_eq!(allow.priority, 4);
    }

    #[test]
    fn unblock_when_not_blocked_and_quota_cut_it_off_says_so() {
        let mut sink = MockSink::new(vec![own(RuleAction::Limit, 0, TrafficPriority::Normal)]);
        let outcome = unblock(&mut sink, Lang::En, None, "steam", Some(PATH), false);
        assert_eq!(verbs(&sink), vec!["RULES"]);
        assert_eq!(outcome.resolve(Lang::En), "steam isn't blocked.");

        let mut capped = own(RuleAction::Limit, 0, TrafficPriority::Normal);
        capped.quota = Some(QuotaConfig { limit_bytes: 1 << 30, on_exceeded: QuotaAction::Block, ..QuotaConfig::default() });
        let mut sink = MockSink::new(vec![capped]);
        let outcome = unblock(&mut sink, Lang::En, None, "steam", Some(PATH), false);
        assert!(outcome.is_error);
        assert!(outcome.resolve(Lang::En).contains("used up its data cap"));
    }

    #[test]
    fn set_priority_on_its_own_rule_changes_that_rule() {
        let limit = own(RuleAction::Limit, 0, TrafficPriority::Normal);
        let id = limit.id;
        let mut sink = MockSink::new(vec![limit]);
        let outcome = set_priority(&mut sink, Lang::En, None, "steam", Some(PATH), TrafficPriority::High, false);
        assert_eq!(verbs(&sink), vec!["RULES", "UPDATE_RULE"]);
        let changed = sent_rule(&sink, 1, "UPDATE_RULE");
        assert_eq!(changed.id, id);
        assert_eq!(changed.traffic_priority, TrafficPriority::High);
        assert_eq!(changed.download_bytes_per_second, 100 * 1024);
        assert_eq!(outcome.resolve(Lang::En), "steam has High priority now.");
    }

    #[test]
    fn set_priority_with_no_rule_adds_an_allow_rule_that_carries_it() {
        let mut sink = MockSink::new(vec![]);
        set_priority(&mut sink, Lang::En, None, "steam", Some(PATH), TrafficPriority::Low, false);
        assert_eq!(verbs(&sink), vec!["RULES", "ADD_RULE"]);
        let allow = sent_rule(&sink, 1, "ADD_RULE");
        assert_eq!(allow.action, RuleAction::Allow);
        assert_eq!(allow.traffic_priority, TrafficPriority::Low);
        assert_eq!(allow.process_name.as_deref(), Some("steam"));
    }

    #[test]
    fn set_priority_under_a_wider_limit_copies_that_limit_and_its_conditions() {
        let mut wide = folder(RuleAction::Limit, 2);
        wide.schedule = Some(RuleSchedule {
            active_days: Some(vec![
                DayOfWeek::Monday,
                DayOfWeek::Tuesday,
                DayOfWeek::Wednesday,
                DayOfWeek::Thursday,
                DayOfWeek::Friday,
                DayOfWeek::Saturday,
                DayOfWeek::Sunday,
            ]),
            ..RuleSchedule::default()
        });
        wide.active_until = Some(chrono::Utc::now() + chrono::Duration::days(30));
        wide.quota = Some(QuotaConfig { limit_bytes: 5 << 30, on_exceeded: QuotaAction::Block, ..QuotaConfig::default() });
        let mut sink = MockSink::new(vec![wide.clone()]);
        set_priority(&mut sink, Lang::En, None, "steam", Some(PATH), TrafficPriority::High, false);
        assert_eq!(verbs(&sink), vec!["RULES", "ADD_RULE"]);
        let mine = sent_rule(&sink, 1, "ADD_RULE");
        assert_ne!(mine.id, wide.id);
        assert_eq!(mine.action, RuleAction::Limit);
        assert_eq!(mine.download_bytes_per_second, 50_000);
        assert_eq!(mine.traffic_priority, TrafficPriority::High);
        assert_eq!(mine.priority, 3);
        assert_eq!(mine.schedule.as_ref().unwrap().active_days.as_ref().unwrap().len(), 7);
        assert_eq!(mine.active_until, wide.active_until);
        assert_eq!(mine.quota.as_ref().unwrap().limit_bytes, 5 << 30);
    }

    #[test]
    fn set_priority_while_blocked_or_waiting_in_ask_mode_is_refused() {
        let mut sink = MockSink::new(vec![own(RuleAction::Block, 0, TrafficPriority::Normal)]);
        let outcome = set_priority(&mut sink, Lang::En, None, "steam", Some(PATH), TrafficPriority::High, false);
        assert_eq!(verbs(&sink), vec!["RULES"]);
        assert!(outcome.is_error);
        assert!(outcome.resolve(Lang::En).contains("is blocked"));

        let mut sink = MockSink::new(vec![]);
        let outcome = set_priority(&mut sink, Lang::En, None, "steam", Some(PATH), TrafficPriority::High, true);
        assert_eq!(verbs(&sink), vec!["RULES"]);
        assert!(outcome.is_error);
        assert!(outcome.resolve(Lang::En).contains("waiting for you to answer"));

        // A rule on one port already keeps the service from asking, so the Allow is added.
        let mut one_port = own(RuleAction::Limit, 0, TrafficPriority::Normal);
        one_port.remote_port_filter = Some(PortFilter::from(443));
        let mut sink = MockSink::new(vec![one_port]);
        let outcome = set_priority(&mut sink, Lang::En, None, "steam", Some(PATH), TrafficPriority::High, true);
        assert_eq!(verbs(&sink), vec!["RULES", "ADD_RULE"]);
        assert!(!outcome.is_error);
    }

    #[test]
    fn set_priority_to_what_it_has_sends_nothing() {
        let mut sink = MockSink::new(vec![own(RuleAction::Limit, 0, TrafficPriority::High)]);
        let outcome = set_priority(&mut sink, Lang::En, None, "steam", Some(PATH), TrafficPriority::High, false);
        assert_eq!(verbs(&sink), vec!["RULES"]);
        assert!(!outcome.is_error);
    }

    #[test]
    fn set_limit_updates_existing_or_adds_ahead_of_a_wider_limit() {
        // Leaves a limit on one port alone and adds one for all traffic.
        let mut one_port = own(RuleAction::Limit, 0, TrafficPriority::Normal);
        one_port.remote_port_filter = Some(PortFilter::from(443));
        let mut sink = MockSink::new(vec![one_port]);
        set_limit(&mut sink, Lang::En, None, "steam", 200 * 1024, 0, None, Some(PATH));
        assert_eq!(verbs(&sink), vec!["RULES", "ADD_RULE"]);
        let added = sent_rule(&sink, 1, "ADD_RULE");
        assert!(added.remote_port_filter.is_none());
        assert_eq!(added.download_bytes_per_second, 200 * 1024);

        // Under a wider limit it goes ahead, keeping that rule's priority.
        let mut wide = folder(RuleAction::Limit, 2);
        wide.traffic_priority = TrafficPriority::Low;
        let mut sink = MockSink::new(vec![wide]);
        set_limit(&mut sink, Lang::En, None, "steam", 200 * 1024, 0, None, Some(PATH));
        let added = sent_rule(&sink, 1, "ADD_RULE");
        assert_eq!(added.priority, 3);
        assert_eq!(added.traffic_priority, TrafficPriority::Low);

        // On a blocked app it stays behind the block.
        let blocked = own(RuleAction::Block, 4, TrafficPriority::Normal);
        let block_id = blocked.id;
        let mut sink = MockSink::new(vec![blocked]);
        set_limit(&mut sink, Lang::En, None, "steam", 200 * 1024, 0, None, Some(PATH));
        let added = sent_rule(&sink, 1, "ADD_RULE");
        assert_eq!(added.priority, 4);
        assert_ne!(added.id, block_id);
    }

    #[test]
    fn set_limit_on_an_allow_rule_of_its_own_turns_it_into_the_limit() {
        let allow = own(RuleAction::Allow, 0, TrafficPriority::High);
        let id = allow.id;
        let mut sink = MockSink::new(vec![allow]);
        let outcome = set_limit(&mut sink, Lang::En, None, "steam", 200 * 1024, 0, None, Some(PATH));
        assert_eq!(verbs(&sink), vec!["RULES", "UPDATE_RULE"]);
        let limit = sent_rule(&sink, 1, "UPDATE_RULE");
        assert_eq!(limit.id, id);
        assert_eq!(limit.action, RuleAction::Limit);
        assert_eq!(limit.download_bytes_per_second, 200 * 1024);
        assert_eq!(limit.traffic_priority, TrafficPriority::High);
        assert!(outcome.resolve(Lang::En).starts_with("Set the limit on steam: "));
    }

    #[test]
    fn stale_updates_are_retried_against_fresh_rules() {
        // ClearLimit on a rule deleted elsewhere says so after the retry.
        let limit = own(RuleAction::Limit, 0, TrafficPriority::High);
        let mut sink = MockSink::new(vec![limit.clone()]);
        sink.fail_updates_once = true;
        sink.removed_updates.push(limit.id);
        let outcome = clear_limit(&mut sink, Lang::En, None, "steam", Some(PATH));
        assert_eq!(verbs(&sink), vec!["RULES", "UPDATE_RULE", "RULES"]);
        assert!(!outcome.is_error);
        assert_eq!(outcome.resolve(Lang::En), "The rule for steam was deleted somewhere else, so nothing was changed.");
    }

    #[test]
    fn set_limit_on_a_rule_deleted_elsewhere_adds_it_again() {
        let limit = own(RuleAction::Limit, 0, TrafficPriority::Normal);
        let mut sink = MockSink::new(vec![limit.clone()]);
        sink.fail_updates_once = true;
        sink.removed_updates.push(limit.id);
        let outcome = set_limit(&mut sink, Lang::En, None, "steam", 200 * 1024, 0, None, Some(PATH));
        assert_eq!(verbs(&sink), vec!["RULES", "UPDATE_RULE", "RULES", "ADD_RULE"]);
        let added = sent_rule(&sink, 3, "ADD_RULE");
        assert_eq!(added.action, RuleAction::Limit);
        assert_eq!(added.download_bytes_per_second, 200 * 1024);
        assert!(!outcome.is_error);
    }

    #[test]
    fn clear_limit_keeps_a_priority_as_an_allow_and_otherwise_removes_the_rule() {
        let limit = own(RuleAction::Limit, 0, TrafficPriority::High);
        let mut sink = MockSink::new(vec![limit.clone()]);
        let outcome = clear_limit(&mut sink, Lang::En, None, "steam", Some(PATH));
        assert_eq!(verbs(&sink), vec!["RULES", "UPDATE_RULE"]);
        let kept = sent_rule(&sink, 1, "UPDATE_RULE");
        assert_eq!(kept.id, limit.id);
        assert_eq!(kept.action, RuleAction::Allow);
        assert_eq!(kept.traffic_priority, TrafficPriority::High);
        assert_eq!(outcome.resolve(Lang::En), "Removed the limit on steam.");

        let plain = own(RuleAction::Limit, 0, TrafficPriority::Normal);
        let plain_id = plain.id;
        let mut sink = MockSink::new(vec![plain]);
        clear_limit(&mut sink, Lang::En, None, "steam", Some(PATH));
        assert_eq!(verbs(&sink), vec!["RULES", "REMOVE_RULE"]);
        assert_eq!(sink.sent[1], format!("REMOVE_RULE {plain_id}"));
    }

    #[test]
    fn clear_limit_from_a_wider_rule_adds_an_allow_ahead_of_it() {
        let mut sink = MockSink::new(vec![folder(RuleAction::Limit, 1)]);
        clear_limit(&mut sink, Lang::En, None, "steam", Some(PATH));
        assert_eq!(verbs(&sink), vec!["RULES", "ADD_RULE"]);
        let allow = sent_rule(&sink, 1, "ADD_RULE");
        assert_eq!(allow.action, RuleAction::Allow);
        assert_eq!(allow.priority, 2);

        // Own limit behind a wider one: moved ahead as an Allow.
        let mut sink = MockSink::new(vec![folder(RuleAction::Limit, 4), own(RuleAction::Limit, 1, TrafficPriority::Normal)]);
        clear_limit(&mut sink, Lang::En, None, "steam", Some(PATH));
        assert_eq!(verbs(&sink), vec!["RULES", "UPDATE_RULE"]);
        let kept = sent_rule(&sink, 1, "UPDATE_RULE");
        assert_eq!(kept.action, RuleAction::Allow);
        assert_eq!(kept.priority, 5);

        // With no limit at all nothing is sent.
        let mut sink = MockSink::new(vec![]);
        let outcome = clear_limit(&mut sink, Lang::En, None, "steam", Some(PATH));
        assert_eq!(verbs(&sink), vec!["RULES"]);
        assert_eq!(outcome.resolve(Lang::En), "steam has no limit to remove.");
    }

    #[test]
    fn remove_all_deletes_own_and_service_rules_but_not_allows() {
        let mut service_rule = BandwidthRule { service_name: Some("BITS".into()), action: RuleAction::Limit, ..BandwidthRule::default() };
        service_rule.download_bytes_per_second = 1024;
        let service_id = service_rule.id;
        let mut sink = MockSink::new(vec![
            own(RuleAction::Limit, 0, TrafficPriority::Normal),
            own(RuleAction::Allow, 0, TrafficPriority::High),
            service_rule,
        ]);
        let services = vec!["BITS".to_string()];
        let outcome = remove_all(&mut sink, Lang::En, "steam", Some(&services), Some(PATH));
        assert!(sink.sent.contains(&format!("REMOVE_RULE {service_id}")));
        assert!(!outcome.is_error);
        assert!(outcome.resolve(Lang::En).starts_with("Removed the limits on "));
    }

    #[test]
    fn unknown_command_points_at_an_outdated_service() {
        let msg = error_msg(Some(r#"{"error":"unknown command"}"#)).unwrap();
        assert_eq!(msg.key, "Service_Outdated");
        assert!(msg.resolve(Lang::En).contains("1.3.1 service"));
        let other = error_msg(Some(r#"{"error":"rule not found"}"#)).unwrap();
        assert_eq!(other.key, "Rules_ServiceError");
    }

    #[test]
    fn actions_work_against_the_demo_service() {
        let mut demo = DemoService::new();
        let outcome = block(&mut demo, Lang::En, None, "discord", Some(r"C:\Discord\Discord.exe"));
        assert!(!outcome.is_error, "{}", outcome.resolve(Lang::En));
        let snapshot: TrafficSnapshot = serde_json::from_str(&demo.execute("SNAPSHOT")).unwrap();
        assert!(snapshot.processes.iter().find(|p| p.process_name == "discord").unwrap().is_blocked);
        let outcome = unblock(&mut demo, Lang::En, None, "discord", Some(r"C:\Discord\Discord.exe"), false);
        assert!(!outcome.is_error, "{}", outcome.resolve(Lang::En));
        let outcome = set_limit(&mut demo, Lang::En, None, "discord", 128 * 1024, 0, None, Some(r"C:\Discord\Discord.exe"));
        assert!(!outcome.is_error, "{}", outcome.resolve(Lang::En));
        assert_eq!(outcome.resolve(Lang::En), "Set the limit on discord: ↓ 128.0 KB/s");
        let outcome = clear_limit(&mut demo, Lang::En, None, "discord", Some(r"C:\Discord\Discord.exe"));
        assert_eq!(outcome.resolve(Lang::En), "Removed the limit on discord.");
    }
}
