//! Drafts of the network config: one per user, kept in memory. A draft records the chain head it was started from
//! (its base, the `ETag` of `GET /network-config` at the time) and the config being edited; every change keeps the
//! previous state, so changes can be undone one by one.

use std::collections::BTreeMap;
use std::sync::Mutex;

use ircu3_core::netconfig::NetConfig;

/// Undo steps a draft keeps.
pub const MAX_UNDO: usize = 100;

/// One user's draft.
#[derive(Debug, Clone, PartialEq)]
pub struct Draft {
    /// The chain head the draft is based on, 64 hex digits; sent as `If-Match` when applied.
    pub base_head: String,
    /// The config at `base_head`.
    pub base: NetConfig,
    /// The config being edited (its version stays the base's until it is signed).
    pub config: NetConfig,
    pub started_ms: u64,
    /// Earlier states, oldest first, each with the change that left it.
    pub undo: Vec<Step>,
}

/// The state before a change.
#[derive(Debug, Clone, PartialEq)]
pub struct Step {
    /// What the change did, e.g. `Members: added leaf2 (id 102)`.
    pub label: String,
    pub base_head: String,
    pub base: NetConfig,
    pub config: NetConfig,
}

impl Draft {
    /// A draft of `config`, the config at chain head `head`, with no change yet.
    pub fn new(head: &str, config: NetConfig, now_ms: u64) -> Draft {
        Draft {
            base_head: head.to_string(),
            base: config.clone(),
            config,
            started_ms: now_ms,
            undo: Vec::new(),
        }
    }

    /// Records a change described by `label` that leaves the draft based on `base_head`/`base` with `config`.
    pub fn change(&mut self, label: String, base_head: String, base: NetConfig, config: NetConfig) {
        self.undo.push(Step {
            label,
            base_head: std::mem::replace(&mut self.base_head, base_head),
            base: std::mem::replace(&mut self.base, base),
            config: std::mem::replace(&mut self.config, config),
        });
        if self.undo.len() > MAX_UNDO {
            self.undo.remove(0);
        }
    }

    /// Undoes the latest change; its label, or `None` when there is nothing to undo.
    pub fn undo(&mut self) -> Option<String> {
        let step = self.undo.pop()?;
        self.base_head = step.base_head;
        self.base = step.base;
        self.config = step.config;
        Some(step.label)
    }

    /// The labels of the changes that can be undone, newest first.
    pub fn changes(&self) -> Vec<String> {
        self.undo.iter().rev().map(|s| s.label.clone()).collect()
    }
}

/// Every user's draft.
#[derive(Debug, Default)]
pub struct Drafts {
    by_user: Mutex<BTreeMap<String, Draft>>,
}

impl Drafts {
    fn map(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Draft>> {
        self.by_user.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn get(&self, user: &str) -> Option<Draft> {
        self.map().get(user).cloned()
    }

    /// Sets `user`'s draft (a new one, or one rebased or reloaded).
    pub fn put(&self, user: &str, draft: Draft) {
        self.map().insert(user.to_string(), draft);
    }

    /// Runs `f` on `user`'s draft; `None` without one.
    pub fn with<T>(&self, user: &str, f: impl FnOnce(&mut Draft) -> T) -> Option<T> {
        self.map().get_mut(user).map(f)
    }

    /// Drops `user`'s draft; whether there was one.
    pub fn discard(&self, user: &str) -> bool {
        self.map().remove(user).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netedit::tests::base_config;

    #[test]
    fn changes_are_undone_newest_first() {
        let c = base_config();
        let mut d = Draft::new("aa", c.clone(), 5);
        assert_eq!(d.undo(), None);
        let mut c1 = c.clone();
        c1.features.monitor = true;
        d.change("monitor on".into(), "aa".into(), c.clone(), c1.clone());
        let mut c2 = c1.clone();
        c2.nick_jupes = vec!["X".into()];
        let mut base2 = c.clone();
        base2.version = 9;
        d.change("rebased".into(), "bb".into(), base2.clone(), c2.clone());
        assert_eq!(d.changes(), ["rebased", "monitor on"]);
        assert_eq!((d.base_head.as_str(), &d.base), ("bb", &base2));
        assert_eq!(d.undo().as_deref(), Some("rebased"));
        assert_eq!((d.base_head.as_str(), &d.base, &d.config), ("aa", &c, &c1));
        assert_eq!(d.undo().as_deref(), Some("monitor on"));
        assert_eq!(d.config, c);
        assert_eq!(d.started_ms, 5);
    }

    #[test]
    fn undo_is_bounded() {
        let c = base_config();
        let mut d = Draft::new("aa", c.clone(), 0);
        for i in 0..MAX_UNDO + 5 {
            d.change(format!("{i}"), "aa".into(), c.clone(), c.clone());
        }
        assert_eq!(d.undo.len(), MAX_UNDO);
        assert_eq!(d.undo[0].label, "5");
    }

    #[test]
    fn one_draft_per_user() {
        let drafts = Drafts::default();
        let c = base_config();
        assert!(drafts.get("alice").is_none());
        drafts.put("alice", Draft::new("aa", c.clone(), 0));
        assert!(drafts.get("bob").is_none());
        assert_eq!(
            drafts.with("alice", |d| d.base_head.clone()).as_deref(),
            Some("aa")
        );
        assert!(drafts.discard("alice"));
        assert!(!drafts.discard("alice"));
    }
}
