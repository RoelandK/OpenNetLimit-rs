//! Finds which processes were started by one whose rule includes the programs it starts.
//!
//! Windows only keeps the ID of the process that started another, and that ID is free for the next
//! one once it exits. So every process in a family is held open, which keeps its ID from being
//! reused, from the look that finds it until the look after it exits. A process that shows up with
//! the ID of a held one as its parent's was started by that one, whether or not it still runs. One
//! that starts another and exits between two looks is remembered for a few seconds so what it
//! started still finds it.

use crate::clock::monotonic_ms;
use onl_core::models::{is_shell_program, BandwidthRule, FamilyHead};
use parking_lot::Mutex;
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use super::held_process::{self, HeldState};
use super::process_image;
use super::running_processes::{self, RunningProcess};

/// How often it looks while a rule asks for it.
pub const LOOK_EVERY_MS: i64 = 500;
/// How long a process that has come and gone can still be found to have started another.
pub const RECENT_FOR_MS: i64 = 10_000;

pub type ReadProcessesFn = Arc<dyn Fn() -> Result<Vec<RunningProcess>, String> + Send + Sync>;
pub type PathOfFn = Arc<dyn Fn(u32) -> Option<String> + Send + Sync>;
pub type FamilyHoldFn = Arc<dyn Fn(u32, i64) -> Option<HeldState> + Send + Sync>;

struct Node {
    process: RunningProcess,
    path: Option<String>,
    started_by: Option<Arc<Node>>,
    head: FamilyHead,
}

struct Member {
    node: Arc<Node>,
    held: Option<HeldState>,
}

struct Recent {
    node: Arc<Node>,
    at_ms: i64,
}

struct FamiliesInner {
    members: HashMap<u32, Member>,
    recent: VecDeque<Recent>,
    heads: HashMap<u32, FamilyHead>,
}

/// Tracks which process each program follows because the one that started it has a rule that
/// includes the programs it starts.
pub struct ProcessFamilies {
    rules: Arc<crate::rules::RuleEngine>,
    read: ReadProcessesFn,
    path_of: PathOfFn,
    hold: FamilyHoldFn,
    inner: Mutex<FamiliesInner>,
}

impl ProcessFamilies {
    /// Reads the running processes and holds open the members of each family.
    pub fn new<R, P, H>(rules: Arc<crate::rules::RuleEngine>, read: R, path_of: P, hold: H) -> Arc<Self>
    where
        R: Fn() -> Result<Vec<RunningProcess>, String> + Send + Sync + 'static,
        P: Fn(u32) -> Option<String> + Send + Sync + 'static,
        H: Fn(u32, i64) -> Option<HeldState> + Send + Sync + 'static,
    {
        Arc::new(Self {
            rules,
            read: Arc::new(read),
            path_of: Arc::new(path_of),
            hold: Arc::new(hold),
            inner: Mutex::new(FamiliesInner {
                members: HashMap::new(),
                recent: VecDeque::new(),
                heads: HashMap::new(),
            }),
        })
    }

    /// The service's families: real process list, image paths and held processes.
    pub fn for_service(rules: Arc<crate::rules::RuleEngine>) -> Arc<Self> {
        Self::new(
            rules,
            running_processes::read,
            process_image::path_of,
            |pid, started_at| {
                let started = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(
                    crate::sys::filetime_to_unix_ms(started_at),
                )
                .unwrap_or_else(chrono::Utc::now);
                held_process::hold(pid, started - chrono::Duration::seconds(1), None)
            },
        )
    }

    /// The family head the process follows, when one does. This is the process itself when it is
    /// the head of its family, so callers tell "is in a family" from "follows another process".
    pub fn head_of(&self, process_id: u32) -> Option<FamilyHead> {
        self.inner.lock().heads.get(&process_id).cloned()
    }

    /// Looks at the running processes again, using the rules the engine holds. Returns whether any
    /// process changed which rule it follows.
    pub fn refresh(&self) -> bool {
        self.refresh_at(monotonic_ms())
    }

    pub fn refresh_at(&self, now_ms: i64) -> bool {
        let rules = self.rules.get_all_rules();
        self.refresh_for_rules(&rules, now_ms)
    }

    /// `refresh` with the rules given, for callers that already read them and tests.
    pub fn refresh_for_rules(&self, rules: &[BandwidthRule], now_ms: i64) -> bool {
        let active_profile = self.rules.active_profile();
        let including: Vec<BandwidthRule> = rules
            .iter()
            .filter(|r| {
                r.enabled && r.include_children && r.applies_in_profile(Some(&active_profile))
            })
            .cloned()
            .collect();
        let mut inner = self.inner.lock();
        if including.is_empty() {
            inner.members.clear();
            inner.recent.clear();
            let changed = !inner.heads.is_empty();
            inner.heads.clear();
            return changed;
        }
        let running = match (self.read)() {
            Ok(running) => running,
            Err(_) => return false,
        };
        let current_ids: HashMap<u32, i64> = running
            .iter()
            .map(|p| (p.process_id, p.started_at))
            .collect();

        let mut previous = std::mem::take(&mut inner.members);
        let previous_ids: Vec<u32> = previous.keys().copied().collect();
        for pid in previous_ids {
            let still_same = current_ids
                .get(&pid)
                .is_some_and(|started| previous.get(&pid).is_some_and(|m| m.node.process.started_at == *started));
            if !still_same {
                if let Some(member) = previous.remove(&pid) {
                    inner.recent.push_back(Recent {
                        node: member.node,
                        at_ms: now_ms,
                    });
                }
            }
        }
        while inner.recent.front().is_some_and(|r| now_ms - r.at_ms > RECENT_FOR_MS) {
            inner.recent.pop_front();
        }

        // Build a node for each running process, reusing the old one when it's the same process.
        let mut nodes: Vec<Arc<Node>> = Vec::with_capacity(running.len());
        for process in &running {
            let same_previous = previous.get(&process.process_id).filter(|m| {
                m.node.process.process_id == process.process_id
                    && m.node.process.started_at == process.started_at
            });
            let node = match same_previous {
                Some(member) => Arc::new(Node {
                    process: process.clone(),
                    path: member.node.path.clone(),
                    started_by: member.node.started_by.clone(),
                    head: member.node.head.clone(),
                }),
                None => {
                    let path = (self.path_of)(process.process_id);
                    Arc::new(Node {
                        process: process.clone(),
                        path: path.clone(),
                        started_by: None,
                        head: FamilyHead {
                            process_id: process.process_id,
                            started_at: process.started_at,
                            name: process.name.clone(),
                            path,
                        },
                    })
                }
            };
            nodes.push(node);
        }

        // Link each process to the one that had its parent's ID when it started, running or not.
        // Oldest start first, so what an ID leads to is the last process that had it before.
        let mut ordered: Vec<Arc<Node>> = inner
            .recent
            .iter()
            .map(|r| r.node.clone())
            .chain(nodes.iter().cloned())
            .collect();
        ordered.sort_by_key(|n| n.process.started_at);
        let mut latest: HashMap<u32, Arc<Node>> = HashMap::new();
        let mut linked: HashMap<(u32, i64), Arc<Node>> = HashMap::new();
        for node in ordered {
            let mut n = node;
            let is_running = nodes
                .iter()
                .any(|m| m.process.process_id == n.process.process_id && m.process.started_at == n.process.started_at);
            if n.started_by.is_none() && n.process.parent_id != n.process.process_id && n.process.parent_id != 0 {
                if let Some(starter) = latest.get(&n.process.parent_id) {
                    if n.process.started_at >= starter.process.started_at {
                        n = Arc::new(Node {
                            process: n.process.clone(),
                            path: n.path.clone(),
                            started_by: Some(starter.clone()),
                            head: n.head.clone(),
                        });
                    }
                }
            }
            latest.insert(n.process.process_id, n.clone());
            if is_running {
                linked.insert((n.process.process_id, n.process.started_at), n);
            }
        }

        // Find the nearest ancestor whose rule includes its children.
        let mut heads: HashMap<u32, FamilyHead> = HashMap::new();
        let mut final_members: HashMap<u32, Member> = HashMap::new();
        for node in &nodes {
            let linked_node = linked
                .get(&(node.process.process_id, node.process.started_at))
                .cloned()
                .unwrap_or_else(|| node.clone());
            let mut nearest = Some(linked_node.clone());
            while let Some(candidate) = nearest.clone() {
                let matches_including = including.iter().any(|rule| {
                    rule.matches_process_services(&candidate.process.name, candidate.path.as_deref(), None)
                });
                if matches_including {
                    break;
                }
                let parent = candidate.started_by.clone();
                nearest = parent.filter(|p| !is_shell_program(Some(&p.process.name), p.path.as_deref()));
            }
            let Some(nearest) = nearest else { continue };
            // A program with a rule of its own follows that rule instead (the engine matches the
            // process itself before its family head, and here we drop the family link).
            if nearest.process.process_id != linked_node.process.process_id
                && self.rules.has_rule_for(&linked_node.process.name, linked_node.path.as_deref(), None)
            {
                continue;
            }
            let mut previous_member = previous.remove(&node.process.process_id);
            let mut held = previous_member
                .as_mut()
                .filter(|m| m.node.process.started_at == node.process.started_at)
                .and_then(|m| m.held.take());
            if held.is_none() {
                held = (self.hold)(node.process.process_id, node.process.started_at);
            }
            // One that can't be held could give its ID to another process unseen, which would get
            // the limit.
            let Some(held) = held else { continue };
            heads.insert(node.process.process_id, nearest.head.clone());
            final_members.insert(
                node.process.process_id,
                Member {
                    node: linked_node,
                    held: Some(held),
                },
            );
        }
        let changed = heads != inner.heads;
        inner.members = final_members;
        inner.heads = heads;
        changed
    }

    /// Releases held processes (on shutdown).
    pub fn clear(&self) {
        let mut inner = self.inner.lock();
        inner.members.clear();
        inner.recent.clear();
        inner.heads.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use onl_core::models::RuleAction;
    use parking_lot::Mutex as PMutex;

    fn process(pid: u32, parent: u32, started: i64, name: &str) -> RunningProcess {
        RunningProcess {
            process_id: pid,
            parent_id: parent,
            started_at: started,
            name: name.to_string(),
        }
    }

    fn hold_ok(_pid: u32, _started: i64) -> Option<HeldState> {
        Some(HeldState::Unheld)
    }

    fn rules_with_launcher(engine: &crate::rules::RuleEngine, include: bool) -> BandwidthRule {
        let mut rule = BandwidthRule::default();
        rule.name = "launcher".into();
        rule.process_name = Some("launcher".into());
        rule.action = RuleAction::Limit;
        rule.download_bytes_per_second = 1000;
        rule.include_children = include;
        engine.add_rule(rule).unwrap()
    }

    fn engine() -> Arc<crate::rules::RuleEngine> {
        Arc::new(crate::rules::RuleEngine::new())
    }

    #[test]
    fn child_follows_launchers_rule_and_keeps_it_after_launcher_exits() {
        let engine = engine();
        let rule = rules_with_launcher(&engine, true);
        let list = Arc::new(PMutex::new(vec![
            process(10, 1, 100, "launcher"),
            process(11, 10, 120, "helper"),
        ]));
        let read_list = list.clone();
        let families = ProcessFamilies::new(engine.clone(), move || Ok(read_list.lock().clone()), |_| None, hold_ok);
        assert!(families.refresh_at(1000));
        assert_eq!(families.head_of(10).unwrap().name, "launcher");
        assert_eq!(families.head_of(11).unwrap().name, "launcher");

        // Launcher exits; helper keeps following its rule for a while.
        list.lock().retain(|p| p.process_id != 10);
        let _changed = families.refresh_at(2000);
        assert!(families.head_of(10).is_none());
        assert_eq!(families.head_of(11).unwrap().name, "launcher");
        let head = families.head_of(11).unwrap();
        let found = engine.find_matching_rule_full(
            "helper", None, None, None, None, None, None, None, None, false, false, Some(&head),
        );
        assert_eq!(found.unwrap().id, rule.id);
    }

    #[test]
    fn child_with_its_own_rule_follows_that_rule_and_nothing_tracked_without_include_children() {
        let engine = engine();
        rules_with_launcher(&engine, true);
        let mut own = BandwidthRule::default();
        own.process_name = Some("helper".into());
        own.action = RuleAction::Allow;
        own.priority = 10;
        engine.add_rule(own).unwrap();
        let all = engine.get_all_rules();
        let list = Arc::new(PMutex::new(vec![
            process(10, 1, 100, "launcher"),
            process(11, 10, 120, "helper"),
        ]));
        let read_list = list.clone();
        let families = ProcessFamilies::new(engine.clone(), move || Ok(read_list.lock().clone()), |_| None, hold_ok);
        families.refresh_for_rules(&all, 1000);
        assert_eq!(families.head_of(10).unwrap().name, "launcher");
        assert!(families.head_of(11).is_none(), "a child with a rule of its own doesn't follow the launcher");

        let engine2 = self::engine();
        rules_with_launcher(&engine2, false);
        let all2 = engine2.get_all_rules();
        let families2 = ProcessFamilies::new(engine2, move || Ok(list.lock().clone()), |_| None, hold_ok);
        assert!(!families2.refresh_for_rules(&all2, 1000));
        assert!(families2.head_of(10).is_none());
    }

    #[test]
    fn helper_whose_starter_exited_between_looks_is_still_linked() {
        let engine = engine();
        rules_with_launcher(&engine, true);
        let list = Arc::new(PMutex::new(vec![process(10, 1, 100, "launcher")]));
        let read_list = list.clone();
        let families = ProcessFamilies::new(engine, move || Ok(read_list.lock().clone()), |_| None, hold_ok);
        families.refresh_at(1000);
        assert_eq!(families.head_of(10).unwrap().name, "launcher");
        // Launcher starts helper and exits before the next look: only helper is listed now.
        list.lock().clear();
        list.lock().push(process(11, 10, 120, "helper"));
        let changed = families.refresh_at(1100);
        assert!(changed);
        assert_eq!(families.head_of(11).unwrap().name, "launcher");
    }

    #[test]
    fn process_switching_families_changes_heads() {
        let engine = engine();
        rules_with_launcher(&engine, true);
        let list = Arc::new(PMutex::new(vec![
            process(10, 1, 100, "launcher"),
            process(11, 10, 120, "helper"),
        ]));
        let read_list = list.clone();
        let families = ProcessFamilies::new(engine, move || Ok(read_list.lock().clone()), |_| None, hold_ok);
        families.refresh_at(1000);
        assert!(families.head_of(11).is_some());
        // A new process gets the helper's old ID and parent (reparented), so it no longer follows.
        list.lock().clear();
        list.lock().push(process(11, 999, 200, "helper"));
        assert!(families.refresh_at(1100));
        assert!(families.head_of(11).is_none());
    }
}
