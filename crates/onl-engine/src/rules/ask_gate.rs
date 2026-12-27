use crate::interception::FlowTracker;
use crate::monitoring::ProcessProtection;
use chrono::{DateTime, Duration, Utc};
use onl_core::models::{AskPrompt, AskStatus, BandwidthRule};
use parking_lot::Mutex;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};

/// Prompts kept at most. Past this the one waiting longest without a try goes.
pub const MAX_PENDING: usize = 100;
/// A prompt with no try for this long is dropped. The program asks again if it tries again.
pub const EXPIRY_MINUTES: i64 = 30;
const SYSTEM_PROCESS_ID: u32 = 4;

/// What happens to a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// It goes on to the limits as usual.
    Pass,
    /// Dropped: its program is already waiting for an answer.
    Hold,
    /// Dropped, and its program is waiting for an answer from now on.
    HoldAndAsk,
}

struct GateInner {
    /// In force: what the user set, or metered turning it on by itself.
    enabled: bool,
    /// What the user set. `enabled` is also true while a metered connection turns Ask mode on.
    set_on: bool,
    ask_when_metered: bool,
    metered: bool,
    /// The user set Ask mode after the connection became metered, and that stands until it stops.
    set_while_metered: bool,
    pending: HashMap<String, AskPrompt>,
    allowed_once: HashSet<u32>,
    /// Counts answers that added a rule, so a check whose rule lookup one overlapped can tell.
    rules_answered: i32,
}

impl GateInner {
    fn apply(&mut self) {
        self.enabled = self.set_on || (self.ask_when_metered && self.metered && !self.set_while_metered);
        if !self.enabled {
            self.pending.clear();
        }
    }
}

/// Ask mode: a program no rule names is held off the network until someone says what to do
/// about it. Its packets are dropped meanwhile, so a connection it opens retries (TCP tries
/// again for about 20 seconds) and goes through once it's allowed.
pub struct AskGate {
    inner: Mutex<GateInner>,
    utc_now: Box<dyn Fn() -> DateTime<Utc> + Send + Sync>,
    own_folder: Option<PathBuf>,
}

impl AskGate {
    pub fn new(utc_now: Box<dyn Fn() -> DateTime<Utc> + Send + Sync>) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(GateInner {
                enabled: false,
                set_on: false,
                ask_when_metered: false,
                metered: false,
                set_while_metered: false,
                pending: HashMap::new(),
                allowed_once: HashSet::new(),
                rules_answered: 0,
            }),
            utc_now,
            own_folder: None,
        })
    }

    /// Programs from `own_folder` (the app's own) are never held.
    pub fn with_own_folder(
        utc_now: Box<dyn Fn() -> DateTime<Utc> + Send + Sync>,
        own_folder: Option<&Path>,
    ) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(GateInner {
                enabled: false,
                set_on: false,
                ask_when_metered: false,
                metered: false,
                set_while_metered: false,
                pending: HashMap::new(),
                allowed_once: HashSet::new(),
                rules_answered: 0,
            }),
            utc_now,
            own_folder: own_folder.map(normalize_folder),
        })
    }

    /// For the service: its own programs (the window and onl) are never held, and a process that
    /// exits loses what Allow once gave it, before its ID goes to another.
    pub fn for_service(flows: &Arc<FlowTracker>, own_folder: &Path) -> Arc<Self> {
        let gate = Self::with_own_folder(Box::new(Utc::now), Some(own_folder));
        gate.attach_to_flows(flows);
        gate
    }

    pub fn attach_to_flows(self: &Arc<Self>, flows: &FlowTracker) {
        let weak: Weak<AskGate> = Arc::downgrade(self);
        flows.on_forgetting_process(Arc::new(move |process_id, _, _| {
            if let Some(gate) = weak.upgrade() {
                gate.forget_process(process_id);
            }
        }));
    }

    pub fn enabled(&self) -> bool {
        self.inner.lock().enabled
    }

    /// Turning it off lets every held program through and forgets what was waiting.
    pub fn set_enabled(&self, enabled: bool) {
        let mut inner = self.inner.lock();
        inner.set_on = enabled;
        inner.set_while_metered = inner.metered;
        inner.apply();
        if !enabled {
            inner.allowed_once.clear();
        }
    }

    /// Whether Ask mode comes on by itself while the connection is metered. Changing this on a
    /// metered connection takes effect at once.
    pub fn set_ask_when_metered(&self, on: bool) {
        let mut inner = self.inner.lock();
        if on != inner.ask_when_metered {
            inner.set_while_metered = false;
        }
        inner.ask_when_metered = on;
        inner.apply();
    }

    pub fn ask_when_metered(&self) -> bool {
        self.inner.lock().ask_when_metered
    }

    /// It's on only because the connection is metered, and goes off again when that ends.
    pub fn on_for_metered(&self) -> bool {
        let inner = self.inner.lock();
        inner.enabled && !inner.set_on
    }

    /// Says whether the connection is metered. Once it isn't, Ask mode is what the user last set.
    /// Programs that got Allow once keep it, since a hotspot can drop and come back at any time.
    pub fn set_metered(&self, metered: bool) {
        let mut inner = self.inner.lock();
        inner.metered = metered;
        if !metered {
            inner.set_while_metered = false;
        }
        inner.apply();
    }

    /// Whether a packet waits for an answer. Only packets no rule matched get here, and
    /// `has_rule` says whether a rule names the program at all. It's only called when
    /// everything else would hold the packet.
    #[allow(clippy::too_many_arguments)]
    pub fn check(
        &self,
        process_id: u32,
        process_name: &str,
        process_path: Option<&str>,
        protection: ProcessProtection,
        loopback: bool,
        remote_address: IpAddr,
        remote_port: i32,
        protocol: &str,
        remote_host: Option<&str>,
        has_rule: &dyn Fn() -> bool,
    ) -> Verdict {
        if !self.enabled() || !self.askable(process_id, process_name, process_path, protection, loopback, remote_address) {
            return Verdict::Pass;
        }
        let answered;
        {
            let inner = self.inner.lock();
            if !inner.enabled || inner.allowed_once.contains(&process_id) {
                return Verdict::Pass;
            }
            answered = inner.rules_answered;
        }
        if has_rule() {
            return Verdict::Pass;
        }

        let mut inner = self.inner.lock();
        if !inner.enabled || inner.allowed_once.contains(&process_id) {
            return Verdict::Pass;
        }
        let now = (self.utc_now)();
        let key = key_of(process_name, process_path);
        if let Some(prompt) = inner.pending.get_mut(&key) {
            if now - prompt.last_attempt_at < Duration::minutes(EXPIRY_MINUTES) {
                prompt.last_attempt_at = now;
                prompt.held_packets += 1;
                if !prompt.process_ids.contains(&process_id) {
                    prompt.process_ids.push(process_id);
                }
                return Verdict::Hold;
            }
        }

        // An answer put a rule in while has_rule looked, and it may name this program. Asking
        // again would show a prompt for an app that has its rule; the next packet finds it.
        if answered != inner.rules_answered {
            return Verdict::Hold;
        }

        drop_expired(&mut inner, now);
        if inner.pending.len() >= MAX_PENDING {
            if let Some(oldest) = inner
                .pending
                .iter()
                .min_by_key(|(_, p)| p.last_attempt_at)
                .map(|(k, _)| k.clone())
            {
                inner.pending.remove(&oldest);
            }
        }
        let prompt = AskPrompt {
            process_name: process_name.to_string(),
            process_path: process_path.map(str::to_string),
            process_ids: vec![process_id],
            protocol: protocol.to_string(),
            remote_address: remote_address.to_string(),
            remote_port,
            remote_host: remote_host.map(str::to_string),
            first_attempt_at: now,
            last_attempt_at: now,
            held_packets: 1,
            ..Default::default()
        };
        inner.pending.insert(key, prompt);
        Verdict::HoldAndAsk
    }

    /// Programs Ask mode never holds: Windows' own, System, this app, and traffic that stays on the PC.
    fn askable(
        &self,
        process_id: u32,
        process_name: &str,
        process_path: Option<&str>,
        protection: ProcessProtection,
        loopback: bool,
        remote_address: IpAddr,
    ) -> bool {
        if protection != ProcessProtection::None || loopback || remote_address.is_loopback() {
            return false;
        }
        if process_id == 0
            || process_id == SYSTEM_PROCESS_ID
            || BandwidthRule::is_service_host(process_name, process_path)
        {
            return false;
        }
        !self.is_own(process_path)
    }

    fn is_own(&self, process_path: Option<&str>) -> bool {
        let Some(own_folder) = &self.own_folder else {
            return false;
        };
        let Some(process_path) = process_path.filter(|p| !p.is_empty()) else {
            return false;
        };
        let Ok(full) = std::path::absolute(process_path) else {
            return false;
        };
        let Some(folder) = full.parent() else {
            return false;
        };
        normalize_folder(folder).to_string_lossy().eq_ignore_ascii_case(&own_folder.to_string_lossy())
    }

    /// What's waiting for an answer, oldest first.
    pub fn pending(&self) -> Vec<AskPrompt> {
        let mut inner = self.inner.lock();
        drop_expired(&mut inner, (self.utc_now)());
        let mut prompts: Vec<AskPrompt> = inner.pending.values().cloned().collect();
        prompts.sort_by_key(|p| p.first_attempt_at);
        prompts
    }

    pub fn status(&self) -> AskStatus {
        let (enabled, ask_when_metered, on_for_metered) = {
            let inner = self.inner.lock();
            (
                inner.enabled,
                inner.ask_when_metered,
                inner.enabled && !inner.set_on,
            )
        };
        AskStatus {
            enabled,
            ask_when_metered,
            on_for_metered,
            pending: self.pending(),
        }
    }

    /// The prompt with this ID, if it's still waiting.
    pub fn find(&self, id: uuid::Uuid) -> Option<AskPrompt> {
        self.inner.lock().pending.values().find(|p| p.id == id).cloned()
    }

    /// Takes the prompt off the list once its answer is in place: a rule that names the program,
    /// or (`allow_once`) its running copies let through until they exit.
    pub fn resolve(&self, id: uuid::Uuid, allow_once: bool) -> bool {
        let mut inner = self.inner.lock();
        let Some(key) = inner.pending.iter().find(|(_, p)| p.id == id).map(|(k, _)| k.clone()) else {
            return false;
        };
        if let Some(prompt) = inner.pending.remove(&key) {
            if allow_once {
                inner.allowed_once.extend(prompt.process_ids.iter().copied());
            } else {
                inner.rules_answered += 1;
            }
        }
        true
    }

    /// Takes off the list every other program waiting that a rule now names. An answer can cover
    /// more than its own program, like a publisher's temp folder for an updater, and those would
    /// otherwise wait for their own answer or for 30 minutes.
    pub fn resolve_covered(&self, has_rule: impl Fn(&str, Option<&str>) -> bool) {
        let waiting: Vec<AskPrompt> = {
            let inner = self.inner.lock();
            inner.pending.values().cloned().collect()
        };
        let covered: HashSet<uuid::Uuid> = waiting
            .iter()
            .filter(|p| has_rule(&p.process_name, p.process_path.as_deref()))
            .map(|p| p.id)
            .collect();
        if covered.is_empty() {
            return;
        }
        let mut inner = self.inner.lock();
        inner.pending.retain(|_, p| !covered.contains(&p.id));
    }

    fn forget_process(&self, process_id: u32) {
        let mut inner = self.inner.lock();
        inner.allowed_once.remove(&process_id);
        for prompt in inner.pending.values_mut() {
            prompt.process_ids.retain(|id| *id != process_id);
        }
    }
}

fn normalize_folder(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    let trimmed = text.trim_end_matches(['\\', '/']);
    if trimmed.is_empty() && text.starts_with(['\\', '/']) {
        PathBuf::from(text.as_ref())
    } else {
        PathBuf::from(trimmed)
    }
}

fn drop_expired(inner: &mut GateInner, now: DateTime<Utc>) {
    let expiry = Duration::minutes(EXPIRY_MINUTES);
    inner.pending.retain(|_, prompt| now - prompt.last_attempt_at < expiry);
}

fn key_of(process_name: &str, process_path: Option<&str>) -> String {
    match process_path {
        Some(path) if !path.is_empty() => path.to_string(),
        _ => process_name.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use onl_core::models::AskChoice;
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicI64, Ordering};

    fn gate(now: Arc<AtomicI64>, own_folder: Option<&Path>) -> Arc<AskGate> {
        let n = now.clone();
        AskGate::with_own_folder(
            Box::new(move || DateTime::<Utc>::from_timestamp(n.load(Ordering::SeqCst), 0).unwrap()),
            own_folder,
        )
    }

    fn remote() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(93, 184, 215, 14))
    }

    #[test]
    fn disabled_gate_passes_everything() {
        let now = Arc::new(AtomicI64::new(1_700_000_000));
        let gate = gate(now, None);
        let verdict = gate.check(1234, "newapp", None, ProcessProtection::None, false, remote(), 443, "TCP", None, &|| false);
        assert_eq!(verdict, Verdict::Pass);
    }

    #[test]
    fn holds_unknown_app_and_reuses_prompt() {
        let now = Arc::new(AtomicI64::new(1_700_000_000));
        let gate = gate(now.clone(), None);
        gate.set_enabled(true);
        let v = gate.check(1234, "newapp", Some(r"C:\Apps\newapp.exe"), ProcessProtection::None, false, remote(), 443, "TCP", Some("example.com"), &|| false);
        assert_eq!(v, Verdict::HoldAndAsk);
        let pending = gate.pending();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].process_name, "newapp");
        assert_eq!(pending[0].remote_address, "93.184.215.14");
        assert_eq!(pending[0].remote_host.as_deref(), Some("example.com"));
        assert_eq!(pending[0].held_packets, 1);

        // A second packet from another running copy joins the same prompt.
        now.fetch_add(1, Ordering::SeqCst);
        let v = gate.check(5678, "newapp", Some(r"C:\Apps\newapp.exe"), ProcessProtection::None, false, remote(), 443, "TCP", None, &|| false);
        assert_eq!(v, Verdict::Hold);
        let pending = gate.pending();
        assert_eq!(pending[0].held_packets, 2);
        assert_eq!(pending[0].process_ids, vec![1234, 5678]);
    }

    #[test]
    fn never_holds_protected_system_or_loopback() {
        let now = Arc::new(AtomicI64::new(1_700_000_000));
        let gate = gate(now.clone(), None);
        gate.set_enabled(true);
        let check = |pid, name, protection, loopback, remote: IpAddr| {
            gate.check(pid, name, None, protection, loopback, remote, 443, "TCP", None, &|| false)
        };
        assert_eq!(check(100, "lsass", ProcessProtection::Windows, false, remote()), Verdict::Pass);
        assert_eq!(check(100, "steam", ProcessProtection::None, true, remote()), Verdict::Pass);
        assert_eq!(check(100, "steam", ProcessProtection::None, false, IpAddr::V4(Ipv4Addr::LOCALHOST)), Verdict::Pass);
        assert_eq!(check(4, "System", ProcessProtection::None, false, remote()), Verdict::Pass);
        assert_eq!(check(0, "System Idle", ProcessProtection::None, false, remote()), Verdict::Pass);
        assert_eq!(check(100, "svchost", ProcessProtection::None, false, remote()), Verdict::Pass);
    }

    #[test]
    fn own_folder_programs_are_never_held() {
        let now = Arc::new(AtomicI64::new(1_700_000_000));
        let gate = gate(now, Some(Path::new(r"C:\ProgramData\OpenNetLimit")));
        gate.set_enabled(true);
        let verdict = gate.check(
            100,
            "onl",
            Some(r"C:\ProgramData\OpenNetLimit\onl.exe"),
            ProcessProtection::None,
            false,
            remote(),
            443,
            "TCP",
            None,
            &|| false,
        );
        assert_eq!(verdict, Verdict::Pass);
        let other = gate.check(
            101,
            "onl",
            Some(r"C:\ProgramData\OpenNetLimit2\onl.exe"),
            ProcessProtection::None,
            false,
            remote(),
            443,
            "TCP",
            None,
            &|| false,
        );
        assert_eq!(other, Verdict::HoldAndAsk);
    }

    #[test]
    fn rule_naming_app_means_no_prompt() {
        let now = Arc::new(AtomicI64::new(1_700_000_000));
        let gate = gate(now, None);
        gate.set_enabled(true);
        let verdict = gate.check(1234, "steam", None, ProcessProtection::None, false, remote(), 443, "TCP", None, &|| true);
        assert_eq!(verdict, Verdict::Pass);
        assert!(gate.pending().is_empty());
    }

    #[test]
    fn allow_once_resolves_and_forgetting_process_ends_it() {
        let now = Arc::new(AtomicI64::new(1_700_000_000));
        let flows = Arc::new(FlowTracker::new());
        let gate = gate(now, None);
        gate.attach_to_flows(&flows);
        gate.set_enabled(true);
        let _ = gate.check(1234, "newapp", None, ProcessProtection::None, false, remote(), 443, "TCP", None, &|| false);
        let id = gate.pending()[0].id;
        assert!(gate.resolve(id, true));
        assert!(gate.pending().is_empty());
        // Allowed once passes without asking.
        assert_eq!(
            gate.check(1234, "newapp", None, ProcessProtection::None, false, remote(), 80, "TCP", None, &|| false),
            Verdict::Pass
        );
        // Process exits: Allow once is forgotten.
        flows.forget_process(1234, None, None);
        assert_eq!(
            gate.check(1234, "newapp", None, ProcessProtection::None, false, remote(), 80, "TCP", None, &|| false),
            Verdict::HoldAndAsk
        );
    }

    #[test]
    fn resolving_with_rule_removes_prompt_and_counts_answer() {
        let now = Arc::new(AtomicI64::new(1_700_000_000));
        let gate = gate(now, None);
        gate.set_enabled(true);
        let _ = gate.check(1234, "newapp", None, ProcessProtection::None, false, remote(), 443, "TCP", None, &|| false);
        let id = gate.pending()[0].id;
        assert!(gate.resolve(id, false));
        assert!(!gate.resolve(id, false));
        assert!(gate.find(id).is_none());
        assert!(!gate.status().enabled || gate.status().pending.is_empty());
    }

    #[test]
    fn turning_off_clears_pending_and_allow_once() {
        let now = Arc::new(AtomicI64::new(1_700_000_000));
        let gate = gate(now, None);
        gate.set_enabled(true);
        let _ = gate.check(1234, "newapp", None, ProcessProtection::None, false, remote(), 443, "TCP", None, &|| false);
        let id = gate.pending()[0].id;
        gate.resolve(id, true);
        gate.set_enabled(false);
        assert_eq!(
            gate.check(1234, "newapp", None, ProcessProtection::None, false, remote(), 443, "TCP", None, &|| false),
            Verdict::Pass
        );
        gate.set_enabled(true);
        assert_eq!(
            gate.check(1234, "newapp", None, ProcessProtection::None, false, remote(), 443, "TCP", None, &|| false),
            Verdict::HoldAndAsk
        );
    }

    #[test]
    fn expired_prompt_is_replaced() {
        let now = Arc::new(AtomicI64::new(1_700_000_000));
        let gate = gate(now.clone(), None);
        gate.set_enabled(true);
        let _ = gate.check(1234, "newapp", None, ProcessProtection::None, false, remote(), 443, "TCP", None, &|| false);
        now.fetch_add(31 * 60, Ordering::SeqCst);
        assert!(gate.pending().is_empty());
        assert_eq!(
            gate.check(1234, "newapp", None, ProcessProtection::None, false, remote(), 443, "TCP", None, &|| false),
            Verdict::HoldAndAsk
        );
    }

    #[test]
    fn answer_clears_other_waiting_programs_the_new_rule_covers() {
        let now = Arc::new(AtomicI64::new(1_700_000_000));
        let gate = gate(now, None);
        gate.set_enabled(true);
        let _ = gate.check(1, "updater", Some(r"C:\Temp\setup-1\updater.exe"), ProcessProtection::None, false, remote(), 443, "TCP", None, &|| false);
        let _ = gate.check(2, "updater2", Some(r"C:\Temp\setup-2\updater2.exe"), ProcessProtection::None, false, remote(), 443, "TCP", None, &|| false);
        let _ = gate.check(3, "other", Some(r"C:\Apps\other.exe"), ProcessProtection::None, false, remote(), 443, "TCP", None, &|| false);
        assert_eq!(gate.pending().len(), 3);
        gate.resolve_covered(|name, path| {
            path.is_some_and(|p| p.to_ascii_lowercase().contains(r"\temp\setup-"))
                && name.starts_with("updater")
        });
        let left = gate.pending();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].process_name, "other");
    }

    #[test]
    fn metered_setting_turns_ask_on_and_off_with_the_connection() {
        let now = Arc::new(AtomicI64::new(1_700_000_000));
        let gate = gate(now, None);
        assert!(!gate.ask_when_metered());
        gate.set_ask_when_metered(true);
        assert!(!gate.enabled());
        gate.set_metered(true);
        assert!(gate.enabled());
        let status = gate.status();
        assert!(status.enabled && status.ask_when_metered && status.on_for_metered);
        // An Allow once answer survives metered going away and coming back.
        let _ = gate.check(10, "app", None, ProcessProtection::None, false, remote(), 443, "TCP", None, &|| false);
        let id = gate.pending()[0].id;
        gate.resolve(id, true);
        gate.set_metered(false);
        assert!(!gate.enabled());
        assert!(!gate.status().enabled);
        gate.set_metered(true);
        assert_eq!(
            gate.check(10, "app", None, ProcessProtection::None, false, remote(), 443, "TCP", None, &|| false),
            Verdict::Pass
        );
        // Turning the metered setting off on a metered connection turns Ask off at once.
        gate.set_ask_when_metered(false);
        assert!(!gate.enabled());
        // A user who turns Ask on manually keeps it on when the connection stops being metered.
        gate.set_enabled(true);
        gate.set_metered(false);
        assert!(gate.enabled());
        assert!(!gate.on_for_metered());
    }

    #[test]
    fn ask_choice_default_is_allow_and_choices_round_trip() {
        assert_eq!(AskChoice::default(), AskChoice::Allow);
        assert_eq!(serde_json::from_str::<AskChoice>("\"allowOnce\"").unwrap(), AskChoice::AllowOnce);
    }
}
