//! A Ready server that reachable servers do not show, or that does not show reachable servers, is a silent outage:
//! its users are hidden elsewhere (and, while its node is outside its branch's side, registrations on it are never
//! applied), yet the process looks healthy. Splits, heals and joins hide servers for a few seconds as a matter of
//! course, so only a state that lasts [`VISIBILITY_WARN_MS`] is reported: once per episode, as a
//! [`ServerOutput::Warning`] for the host's log, and again when it ends. `/summary` shows the same at any moment
//! (`visible_to_network`, `unseen_by`, `hidden_reachable`).
//!
//! Clients get nothing: ircu2 has no such state (a server is linked or it is not), so a client connecting meanwhile
//! is answered as on any server. See split-semantics.md, "Visible to the network".

use std::collections::BTreeSet;

use ircu3_core::ids::ServerId;
use serde::{Deserialize, Serialize};

use super::{MS, Server, ServerOutput};

/// How long a server must stay unseen by, or hide, reachable servers before the warning. Well above what a heal takes
/// (reachability timeout, partition and merge settle times, side state transfer) or a growth checkpoint needs to take
/// in a server that joined by snapshot.
pub const VISIBILITY_WARN_MS: u64 = 30_000;

/// The episode under watch.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct VisibilityWatch {
    /// Monotonic time since which the node has been Ready with a non-empty `unseen_by` or `hidden_reachable`.
    since_ns: Option<u64>,
    /// The warning for this episode went out.
    warned: bool,
}

impl Server {
    /// `(unseen_by, hidden_reachable)` of the node (`Node::unseen_by`, `Node::hidden_reachable`).
    fn visibility_gaps(&self) -> (BTreeSet<ServerId>, BTreeSet<ServerId>) {
        #[cfg(test)]
        if let Some(gaps) = &self.visibility_override {
            return gaps.clone();
        }
        (self.node.unseen_by(), self.node.hidden_reachable())
    }

    /// Sweep: starts, reports or ends a visibility episode.
    pub(super) fn visibility_sweep(&mut self) {
        let (unseen, hidden) = self.visibility_gaps();
        if !self.ready() || (unseen.is_empty() && hidden.is_empty()) {
            if self.visibility.warned {
                self.out.push(ServerOutput::Warning {
                    text: "this server is visible to the network again".to_string(),
                });
            }
            self.visibility = VisibilityWatch::default();
            return;
        }
        let now = self.now.mono_ns;
        let since = *self.visibility.since_ns.get_or_insert(now);
        if self.visibility.warned
            || now.saturating_sub(since) < VISIBILITY_WARN_MS.saturating_mul(MS)
        {
            return;
        }
        self.visibility.warned = true;
        let names = |set: &BTreeSet<ServerId>| {
            if set.is_empty() {
                "none".to_string()
            } else {
                set.iter()
                    .map(|&s| self.server_name_of(s))
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        };
        let text = format!(
            "ready but not visible to the network for {} s: reachable servers not showing this one: {}; reachable \
             servers not shown here: {}. Their clients do not see this server's users; see /summary \
             (visible_to_network, unseen_by, hidden_reachable)",
            now.saturating_sub(since) / (1_000 * MS),
            names(&unseen),
            names(&hidden),
        );
        self.out.push(ServerOutput::Warning { text });
    }
}
