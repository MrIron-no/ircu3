//! Visibility and majority: the visible set, its epoch, the majority test
//! and `settling`; the shown and linked sets clients follow instead (split-semantics.md, "Soft
//! split").

use std::collections::BTreeSet;

use ircu3_core::ids::ServerId;
use ircu3_core::rules;

use super::Node;
use crate::io::{Output, SoftSplit};
use crate::liveness;

impl Node {
    /// Reachable and caught up as of the last tick; self always included.
    pub fn visible(&self) -> &BTreeSet<ServerId> {
        &self.visible
    }

    /// Reachable servers that, as far as this node can tell, do not show it: those that report another branch than
    /// this node's (a server shows only servers of its own branch's side), and, while this node is outside its own
    /// branch's side (it joined by snapshot and was not taken in yet), every reachable server of its branch too.
    /// Servers that reported no branch yet are left out. Empty in a healthy network; during a heal, or right after a
    /// join by snapshot, it is briefly not. A set that stays non-empty means clients elsewhere never see this
    /// server's users, and registrations here are not applied while this node is outside its side (the client
    /// layer warns, `/summary` reports it as `visible_to_network`).
    ///
    /// Only the branch reasons are known here. A server may also hide this one while it lacks its latest events
    /// (the caught-up gate of `Liveness::visible_next`), which this node cannot see.
    pub fn unseen_by(&self) -> BTreeSet<ServerId> {
        let branch = self.log.branch_id();
        let outside = self
            .log
            .branch_side()
            .is_some_and(|side| !side.contains(&self.me.server));
        self.liveness
            .reachable()
            .iter()
            .filter(|&&s| s != self.me.server)
            .filter(|&&s| {
                self.split
                    .reported_branch(s)
                    .is_some_and(|reported| reported != branch || outside)
            })
            .copied()
            .collect()
    }

    /// Reachable servers this node does not show (`reachable ∖ visible`, as of the last tick).
    pub fn hidden_reachable(&self) -> BTreeSet<ServerId> {
        self.liveness
            .reachable()
            .difference(&self.visible)
            .copied()
            .collect()
    }

    /// The servers whose users clients are shown (split-semantics.md, "Soft split"): `rules::shown_servers` of the
    /// state (the branch side and the soft split servers), every member of the effective network config while the
    /// state never partitioned, and this server. Client views, deliveries and the client commands follow it; the
    /// visible set ([`Node::visible`]) is the mesh's own view, for partitions, heals and message release. A server
    /// cut off by a `Partition` stays in it until the `Netsplit` or the heal, so a lag that ends in a heal shows
    /// clients no split. Recomputed whenever the state changes.
    pub fn shown(&self) -> &BTreeSet<ServerId> {
        &self.shown
    }

    /// Recomputes [`Node::shown`]. Every call that changes the state does; a node decoded from a handover blob of
    /// a build that did not keep it needs it once.
    pub fn refresh_shown(&mut self) {
        let state = self.log.state();
        let mut shown = rules::shown_servers(state);
        if state.side.is_none() && state.network.is_none() {
            shown.extend(self.network.member_ids());
        }
        shown.insert(self.me.server);
        self.shown = shown;
        self.refresh_linked();
    }

    /// The shown servers clients see linked (IRCu's server list): a shown server joins once it is visible here (or
    /// is in the soft split) and leaves only with the shown set, at the `Netsplit` that ends its soft split. So a
    /// server that lags, or is cut off until a heal, stays listed, and a member of the network config that never
    /// came up is not. `LINKS`, `MAP`, `LUSERS` and the `Net junction`/`Net break` notices follow it.
    pub fn linked_servers(&self) -> &BTreeSet<ServerId> {
        &self.linked
    }

    fn refresh_linked(&mut self) {
        let soft = &self.log.state().soft_split;
        let shown = &self.shown;
        let mut linked: BTreeSet<ServerId> = self
            .linked
            .iter()
            .chain(self.visible.iter())
            .chain(soft.keys())
            .filter(|s| shown.contains(s))
            .copied()
            .collect();
        linked.insert(self.me.server);
        self.linked = linked;
    }

    /// The servers of the soft split (`State::soft_split`), each with the wall time (ms) of the `Partition` that
    /// cut it off and the countdown to its `Netsplit` ([`Node::netsplit_in_ms`]).
    pub fn soft_split(&self) -> Vec<SoftSplit> {
        self.log
            .state()
            .soft_split
            .iter()
            .map(|(&server, stamp)| SoftSplit {
                server,
                since_ms: stamp.wall_ms,
                netsplit_in_ms: self.netsplit_in_ms(server, *stamp),
            })
            .collect()
    }

    /// Servers held for message release (`msgbuf.rs`, "Holds"): shown to clients but not visible here.
    pub(super) fn held_servers(&self) -> BTreeSet<ServerId> {
        self.shown.difference(&self.visible).copied().collect()
    }

    /// Incremented on every change of `visible`.
    pub fn visibility_epoch(&self) -> u64 {
        self.visibility_epoch
    }

    /// Reachable votes (as of the last tick) are a strict majority of all votes.
    pub fn majority(&self) -> bool {
        liveness::majority(self.liveness.reachable(), &self.network.votes())
    }

    /// The state is still moving towards what the visible servers hold: a
    /// Readmit stalls the log, or events of a visible server's current origin are unplaced.
    /// The client layer defers view flushes meanwhile.
    pub fn settling(&self) -> bool {
        // A Merge waiting for its side states is about to change everything.
        if self.log.stall().is_some() || self.log.blob_stall().is_some() {
            return true;
        }
        let unplaced = self.log.unplaced_counts();
        self.visible.iter().any(|&s| {
            let origin = if s == self.me.server {
                Some(self.me)
            } else {
                self.liveness.current_origin(s)
            };
            origin.is_some_and(|o| unplaced.contains_key(&o))
        })
    }

    /// Tick, after step 1: recomputes the visible set and reports a change.
    pub(super) fn recompute_visibility(&mut self) {
        let gate = self.branch_gate();
        let contig = self.delivery.seq_vector();
        let next = self.liveness.visible_next(
            self.me.server,
            &self.visible,
            |o| contig.get(&o).copied().unwrap_or(0),
            gate,
        );
        if next != self.visible {
            self.visible = next;
            self.refresh_linked();
            self.visibility_epoch += 1;
            self.out.push(Output::VisibilityChanged {
                visible: self.visible.clone(),
            });
        }
    }
}
