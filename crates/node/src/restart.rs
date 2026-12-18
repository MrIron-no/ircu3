//! Crash restart ("Restart / join"): joining by replay, and the detection of
//! restarted servers (`ServerRestarted` plus `Exclude(old)`).
//!
//! A node starts `Joining` on a genesis log. Every ready peer's Hello raises the join target to
//! the per-origin maximum of the seq vectors seen; the node is caught up once its contiguous
//! seqs reach that target. Without any ready peer until `JoinGrace` fires, it starts at genesis.
//!
//! Restart detection runs at tick: every held origin whose incarnation is older than its
//! server's current one (as the node passes it: confirmed by the server itself) belongs to a
//! dead incarnation. One `ServerRestarted` per server (for the highest such incarnation) and one
//! `Exclude` per old origin are emitted, at most once each from this node. `Restart` keeps the
//! bookkeeping; `node.rs` creates the events.

use std::collections::{BTreeMap, BTreeSet};

use ircu3_core::ids::{Incarnation, OriginId, ServerId};
use ircu3_core::state::State;
use serde::{Deserialize, Serialize};

/// An event restart detection asks the node to create.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RestartAction {
    /// `ServerRestarted{server, old_incarnation}`.
    Restarted {
        server: ServerId,
        old_incarnation: Incarnation,
    },
    /// `Exclude{origin, cutoff_seq, ..}` of an old incarnation's origin.
    Exclude { origin: OriginId, cutoff_seq: u64 },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Restart {
    /// A ready peer's Hello arrived while joining.
    seen_ready: bool,
    /// Per-origin maximum of every ready peer's `Hello.seq_vector` seen while joining (own
    /// origin left out).
    target: BTreeMap<OriginId, u64>,
    /// Highest old incarnation per server this node created a `ServerRestarted` for.
    restarted_sent: BTreeMap<ServerId, Incarnation>,
    /// Old origins this node created an `Exclude` for (on the branch `excluded_on`).
    excluded_sent: BTreeSet<OriginId>,
    /// The branch `excluded_sent` is about (`Log::branch_id`); `None` while never partitioned.
    #[serde(default)]
    excluded_on: Option<(OriginId, u64)>,
}

impl Restart {
    /// A ready peer's Hello while joining: raises the target to its seq vector, every origin
    /// except `me`.
    pub(crate) fn on_ready_hello(&mut self, me: OriginId, seq_vector: &BTreeMap<OriginId, u64>) {
        self.seen_ready = true;
        for (&origin, &seq) in seq_vector {
            if origin == me {
                continue;
            }
            let t = self.target.entry(origin).or_insert(seq);
            *t = (*t).max(seq);
        }
    }

    pub(crate) fn seen_ready(&self) -> bool {
        self.seen_ready
    }

    /// Origins whose contiguous seq is below the target, with the target, ascending.
    pub(crate) fn lagging(&self, contig: &BTreeMap<OriginId, u64>) -> Vec<(OriginId, u64)> {
        self.target
            .iter()
            .filter(|&(o, &t)| contig.get(o).copied().unwrap_or(0) < t)
            .map(|(&o, &t)| (o, t))
            .collect()
    }

    /// The restart events to create now, in order: per server (ascending) a `ServerRestarted`
    /// for its highest old incarnation held, then an `Exclude` per old origin (ascending).
    ///
    /// - `contig`: held contiguous seqs (`delivery.seq_vector()`), which list the old origins;
    /// - `current`: the server's current incarnation, if known;
    /// - a `ServerRestarted` is due if `state.restarted[server] <= old` (it records old + 1) and
    ///   this node has not created one for `old` or higher;
    /// - an `Exclude` is due if the origin is not excluded and this node has not created one.
    pub(crate) fn actions(
        &self,
        contig: &BTreeMap<OriginId, u64>,
        current: impl Fn(ServerId) -> Option<Incarnation>,
        state: &State,
    ) -> Vec<RestartAction> {
        let mut old: BTreeMap<ServerId, Vec<(OriginId, u64)>> = BTreeMap::new();
        for (&o, &seq) in contig {
            if current(o.server).is_some_and(|c| o.incarnation < c) {
                old.entry(o.server).or_default().push((o, seq));
            }
        }
        let mut out = Vec::new();
        for (server, origins) in old {
            let Some(max_old) = origins.iter().map(|(o, _)| o.incarnation).max() else {
                continue;
            };
            let applied = state.restarted.get(&server).is_some_and(|&r| r > max_old);
            let sent = self
                .restarted_sent
                .get(&server)
                .is_some_and(|&s| s >= max_old);
            if !applied && !sent {
                out.push(RestartAction::Restarted {
                    server,
                    old_incarnation: max_old,
                });
            }
            for (origin, cutoff_seq) in origins {
                if !state.excluded.contains_key(&origin) && !self.excluded_sent.contains(&origin) {
                    out.push(RestartAction::Exclude { origin, cutoff_seq });
                }
            }
        }
        out
    }

    /// [`Restart::actions`] on a branch whose side leaves out the `outside` servers: their restarts are
    /// still recorded (`ServerRestarted`), but their old origins are not excluded here (an `Exclude` would not stay
    /// on its branch; the old incarnation's fences are its own branch's business).
    pub(crate) fn branch_actions(
        &self,
        contig: &BTreeMap<OriginId, u64>,
        current: impl Fn(ServerId) -> Option<Incarnation>,
        state: &State,
        outside: impl Fn(ServerId) -> bool,
    ) -> Vec<RestartAction> {
        self.actions(contig, current, state)
            .into_iter()
            .filter(
                |a| !matches!(a, RestartAction::Exclude { origin, .. } if outside(origin.server)),
            )
            .collect()
    }

    /// Records a created `ServerRestarted{server, old_incarnation: old}`.
    pub(crate) fn restarted_sent(&mut self, server: ServerId, old: Incarnation) {
        let s = self.restarted_sent.entry(server).or_insert(old);
        *s = (*s).max(old);
    }

    /// Records a created `Exclude` of the old origin `origin`.
    pub(crate) fn exclude_sent(&mut self, origin: OriginId) {
        self.excluded_sent.insert(origin);
    }

    /// The node is on `branch` (`Log::branch_id`; `None`, never partitioned, resets nothing). A new branch forgets the
    /// `Exclude`s this node created: a Merge of two or more sides empties `state.excluded` (`merge::merge_sides`), and
    /// an old incarnation still held must be excluded again on the merged branch. Kept once per node, it was never
    /// excluded there, stayed counted for the watermark with no event ever to come, and held W (and every Merge's
    /// finality, so every growth checkpoint) back for good.
    pub(crate) fn on_branch(&mut self, branch: Option<(OriginId, u64)>) {
        if branch.is_some() && branch != self.excluded_on {
            self.excluded_sent.clear();
            self.excluded_on = branch;
        }
    }
}

#[cfg(test)]
mod tests {
    use ircu3_core::hlc::Stamp;
    use ircu3_core::state::Exclusion;

    use super::*;

    fn o(s: u32, i: u64) -> OriginId {
        OriginId {
            server: ServerId(s),
            incarnation: Incarnation(i),
        }
    }

    fn sv(list: &[(OriginId, u64)]) -> BTreeMap<OriginId, u64> {
        list.iter().copied().collect()
    }

    #[test]
    fn join_target_is_union_of_ready_hellos_without_own_origin() {
        let me = o(1, 9);
        let mut r = Restart::default();
        assert!(!r.seen_ready());
        r.on_ready_hello(me, &sv(&[(o(2, 1), 5), (o(3, 1), 2), (me, 4)]));
        r.on_ready_hello(me, &sv(&[(o(2, 1), 3), (o(3, 1), 7), (o(1, 1), 6)]));
        assert!(r.seen_ready());
        let contig = sv(&[(o(2, 1), 5), (o(3, 1), 3)]);
        assert_eq!(r.lagging(&contig), vec![(o(1, 1), 6), (o(3, 1), 7)]);
        let contig = sv(&[(o(1, 1), 6), (o(2, 1), 5), (o(3, 1), 9)]);
        assert!(r.lagging(&contig).is_empty());
    }

    fn current(list: &'static [(u32, u64)]) -> impl Fn(ServerId) -> Option<Incarnation> {
        move |s| {
            list.iter()
                .find(|(id, _)| ServerId(*id) == s)
                .map(|&(_, i)| Incarnation(i))
        }
    }

    #[test]
    fn old_incarnations_get_one_restarted_per_server_and_one_exclude_each() {
        let r = Restart::default();
        let contig = sv(&[
            (o(1, 5), 9),
            (o(2, 1), 3),
            (o(2, 2), 4),
            (o(2, 3), 1),
            (o(3, 1), 2),
        ]);
        let acts = r.actions(&contig, current(&[(1, 5), (2, 3), (3, 1)]), &State::new());
        assert_eq!(
            acts,
            vec![
                RestartAction::Restarted {
                    server: ServerId(2),
                    old_incarnation: Incarnation(2)
                },
                RestartAction::Exclude {
                    origin: o(2, 1),
                    cutoff_seq: 3
                },
                RestartAction::Exclude {
                    origin: o(2, 2),
                    cutoff_seq: 4
                },
            ]
        );
        // Unknown current incarnation: nothing.
        assert_eq!(r.actions(&contig, |_| None, &State::new()), vec![]);
    }

    /// A server outside the branch side: its restart is recorded, its old origins are not excluded.
    #[test]
    fn a_server_outside_the_branch_gets_a_restarted_but_no_exclude() {
        let r = Restart::default();
        let contig = sv(&[(o(2, 1), 3), (o(3, 1), 2), (o(3, 2), 4)]);
        let acts = r.branch_actions(&contig, current(&[(2, 2), (3, 2)]), &State::new(), |s| {
            s == ServerId(2)
        });
        assert_eq!(
            acts,
            vec![
                RestartAction::Restarted {
                    server: ServerId(2),
                    old_incarnation: Incarnation(1)
                },
                RestartAction::Restarted {
                    server: ServerId(3),
                    old_incarnation: Incarnation(1)
                },
                RestartAction::Exclude {
                    origin: o(3, 1),
                    cutoff_seq: 2
                },
            ]
        );
    }

    /// A Merge of two or more sides empties `state.excluded`; on the merged branch
    /// the old incarnation is excluded again, once per branch. With no branch (`None`) the record is never reset.
    #[test]
    fn a_new_branch_excludes_an_old_incarnation_again() {
        let mut r = Restart::default();
        let contig = sv(&[(o(2, 1), 3), (o(2, 2), 1)]);
        let cur = current(&[(2, 2)]);
        let branch = |seq| Some((o(1, 1), seq));
        let exclude = RestartAction::Exclude {
            origin: o(2, 1),
            cutoff_seq: 3,
        };
        let mut state = State::new();
        state.restarted.insert(ServerId(2), Incarnation(2));
        r.on_branch(branch(5));
        assert_eq!(r.actions(&contig, &cur, &state), vec![exclude]);
        r.exclude_sent(o(2, 1));
        assert_eq!(r.actions(&contig, &cur, &state), vec![]);
        // Same branch: still sent. A new branch (the Merge): due again.
        r.on_branch(branch(5));
        assert_eq!(r.actions(&contig, &cur, &state), vec![]);
        r.on_branch(branch(9));
        assert_eq!(r.actions(&contig, &cur, &state), vec![exclude]);
        // Never partitioned (no branch): the record stands.
        r.exclude_sent(o(2, 1));
        r.on_branch(None);
        assert_eq!(r.actions(&contig, &cur, &state), vec![]);
    }

    #[test]
    fn restart_actions_are_emitted_once_and_not_after_they_were_applied() {
        let mut r = Restart::default();
        let contig = sv(&[(o(2, 1), 3), (o(2, 2), 1)]);
        let cur = current(&[(2, 2)]);
        r.restarted_sent(ServerId(2), Incarnation(1));
        r.exclude_sent(o(2, 1));
        assert_eq!(r.actions(&contig, &cur, &State::new()), vec![]);
        // Applied by someone else's events: also nothing.
        let mut state = State::new();
        state.restarted.insert(ServerId(2), Incarnation(2));
        state.excluded.insert(
            o(2, 1),
            Exclusion {
                cutoff_seq: 3,
                readmitted_to: 0,
                votes: 1,
                lowest_hub: ServerId(1),
                stamp: Stamp::ZERO,
                by: o(1, 1),
                by_seq: 1,
            },
        );
        assert_eq!(r.actions(&contig, &cur, &state), vec![]);
        let fresh = Restart::default();
        assert_eq!(fresh.actions(&contig, &cur, &state), vec![]);
        // A later restart (incarnation 3 current): incarnation 2 is old now.
        let contig = sv(&[(o(2, 1), 3), (o(2, 2), 4), (o(2, 3), 1)]);
        assert_eq!(
            r.actions(&contig, current(&[(2, 3)]), &state),
            vec![
                RestartAction::Restarted {
                    server: ServerId(2),
                    old_incarnation: Incarnation(2)
                },
                RestartAction::Exclude {
                    origin: o(2, 2),
                    cutoff_seq: 4
                },
            ]
        );
    }
}
