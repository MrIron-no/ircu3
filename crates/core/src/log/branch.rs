//! Branch placement (split-semantics.md §4 "Log"): which `Partition` and `Merge` events
//! ("branch fences") this node follows, and where that puts every held event.
//!
//! The result is a pure function of the node's own server, the folded branch fences (`base_fences`) and the held
//! branch fences with their fence placement (§7.3), so it never depends on arrival order. Its effect on one event (`BranchRes::place`), applied in key order over the effective fences:
//! - **Partition** `{side, cut}`: an event of an origin outside `side` with `seq > cut[origin]` is *foreign*
//!   (held aside, never applied), wherever its stamp lies: the emitter did not have it when the branch forked.
//! - **Merge** M with merged cut `C` (pointwise max of its sides' cuts) and servers `U`: an event with
//!   `seq <= C[origin]` is *subsumed* (its effect is in the merged state) unless it is on this branch and placed
//!   before M; an event of an origin in `U` with `seq > C[origin]` is placed after M: at its own key if that is
//!   after M, else at `(M.stamp, 1, own stamp)`; an event of an origin outside `U` stays (or becomes) foreign.
//!
//! A branch fence is placed at its own key whatever the fence resolution says (an Exclude does not unplace it:
//! split-semantics.md). An event the fence resolution leaves unplaced is still subsumed by a
//! Merge whose cut covers it, and foreign beyond a Partition that leaves its origin out.
//!
//! Which branch fences are effective is decided in key order (folded ones first, trusted as effective):
//! - a fence foreign, subsumed or moved by the effective fences before it is inert (a fence a Merge moved was
//!   superseded by that Merge); a Merge may be foreign (it is usually emitted on the other side);
//! - **Partition**: the node's own server and the emitter are in `side`, `side` is a strict subset of the
//!   current branch side (as `apply` checks against `state.side`), and its `cut` covers the fence that established
//!   that side: a Partition emitted on an ancestor branch, before its emitter held the Merge or Partition this branch
//!   descends from, is inert here (split-semantics.md);
//! - **Merge**: valid against concurrent Merges (below), the own server is among its servers, and one of its
//!   `SideRef`s *is* this branch: its `side` equals the current branch side and its `cut` covers the fence that
//!   established that side. A Merge's result ignores the applying state, so a node
//!   only applies a Merge that includes its own branch's history; any other is inert at this node. A checkpoint
//!   (a Merge with a single `SideRef`, the leader's own state) also matches a never-partitioned branch
//!   that holds the own server in its side, and may name a superset of the current side (`names_this_branch`); a
//!   node outside its own branch's side (joined by snapshot) follows that branch's checkpoints and heals
//!   (`outside_follows`).
//!   A Merge of two or more sides takes its sides as its cuts saw them: if no `SideRef` names the current branch,
//!   held effective Partitions of its servers right before it (newest first, never folded ones) are taken back,
//!   inert from then on, until one names what is left. Such a Partition was emitted while the side's state was
//!   being merged, so it lies beyond the Merge's cut and would otherwise leave the Merge applied on some sides only
//!   (split-semantics.md).
//!
//! Restarts in a split: a node outside its branch's side follows the
//! branch's Partitions too (the first in key order among concurrent ones), and a log loaded from a snapshot
//! (`Follow`) judges every branch fence the snapshot held as its provider did, with the provider's server in place of
//! the own one. After a Merge an event of a dead incarnation (the Merge's cut names a newer one of its server) above the
//! cut is foreign, not placed after it (`dead_beyond`).
//!
//! Concurrent Merges: every held or folded Merge, of any branch, in `(stamp, origin, seq)` order, is valid unless it
//! conflicts with an earlier valid one. Two Merges conflict when their servers overlap and neither descends from
//! the other; M2 descends from M1 when one of M2's `SideRef` cuts covers M1. So the lower `(stamp, origin)` wins
//! everywhere, whichever branch a node is on. Merges that left the log (`Log::merge_skeletons`) stay inputs of this
//! rule, and a Merge that arrives stamped at or below the base frontier (`Log::late_merges`) makes none of the Merges
//! decided by then (stamped at or below that frontier) lose.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::EventId;
use crate::event::{Event, OrderKey, Payload, SideRef};
use crate::hlc::Stamp;
use crate::ids::{OriginId, ServerId};

/// Where an event goes once fence (§7.3) and branch placement are done.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Slot {
    /// Placed at this key.
    Key(OrderKey),
    /// Origin excluded and seq not readmitted (§7.3).
    Unplaced,
    /// Of another branch: held aside, never applied.
    Foreign,
    /// Its effect is in an effective Merge's state: held aside until that Merge is final, never applied.
    Subsumed,
}

impl Slot {
    pub(super) fn key(self) -> Option<OrderKey> {
        match self {
            Slot::Key(k) => Some(k),
            _ => None,
        }
    }
}

/// An effective branch fence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum Eff {
    Partition {
        id: EventId,
        key: OrderKey,
        side: BTreeSet<ServerId>,
        cut: BTreeMap<OriginId, u64>,
    },
    Merge {
        id: EventId,
        key: OrderKey,
        /// Every server of its sides.
        servers: BTreeSet<ServerId>,
        /// Pointwise max of its sides' cuts.
        cut: BTreeMap<OriginId, u64>,
        /// `SideRef::hash` of every side, in `SideRef` order.
        hashes: Vec<[u8; 32]>,
    },
}

impl Eff {
    pub(super) fn id(&self) -> EventId {
        match self {
            Eff::Partition { id, .. } | Eff::Merge { id, .. } => *id,
        }
    }
}

/// Cached branch resolution.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct BranchRes {
    /// Effective branch fences in key order, folded ones first.
    pub(super) eff: Vec<Eff>,
    /// How many of `eff` are folded into the base.
    pub(super) folded: usize,
    /// Held branch fences that are not effective: placed like any event, never applied.
    pub(super) inert: BTreeSet<EventId>,
    /// Branch side after the last effective fence (`None`: the base never partitioned).
    pub(super) side: Option<BTreeSet<ServerId>>,
    /// Pointwise max of the cuts of the held (not folded) effective Merges: an event at or below is subsumed.
    pub(super) subsumed: BTreeMap<OriginId, u64>,
}

/// Inputs of [`resolve_branch`].
pub(super) struct BranchInput<'a> {
    /// The node's own server (`None`: no held branch fence is effective).
    pub(super) own: Option<ServerId>,
    /// `base.side`, used when no branch fence is folded.
    pub(super) base_side: Option<&'a BTreeSet<ServerId>>,
    /// Folded branch fences (`base_fences`).
    pub(super) folded: Vec<&'a Event>,
    /// Merges that left the log (`Log::merge_skeletons`): inputs of the concurrent-Merge rule only.
    pub(super) skeletons: Vec<&'a Event>,
    /// Held Merges that arrived late (`Log::late_merges`), with the base frontier when each arrived
    /// (`Log::late_frontiers`; `None`: unknown, every Merge was final then).
    pub(super) late: BTreeMap<EventId, Option<Stamp>>,
    /// Held branch fences with their fence placement (`None`: unplaced, never effective; the Log passes their own
    /// keys).
    pub(super) held: Vec<(&'a Event, Option<OrderKey>)>,
    /// The provider whose snapshot this log was loaded from (`Log::from_snapshot_for`), and the held seq vector of
    /// that snapshot. Every branch fence it covers is judged as the provider judged it: with the provider's server
    /// in place of the own one.
    pub(super) follow: Option<&'a Follow>,
}

/// The snapshot a log was loaded from (`Log::from_snapshot_for`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Follow {
    /// The provider's server.
    pub server: ServerId,
    /// The snapshot's held seq vector: the branch fences at or below it are judged with `server` as the own server.
    pub upto: BTreeMap<OriginId, u64>,
}

fn cut_of(cut: &BTreeMap<OriginId, u64>, o: OriginId) -> u64 {
    cut.get(&o).copied().unwrap_or(0)
}

fn merge_sides(e: &Event) -> Option<&[SideRef]> {
    match &e.payload {
        Payload::Merge { sides } => Some(sides),
        _ => None,
    }
}

/// Whether `o` is a dead incarnation for a Merge with `cut` (the cut names a newer incarnation of its
/// server) and `seq` is above what the cut holds of it. Such an event was not in any merged side's state: it ran on
/// another branch (or reached none), and no node waits for it (the watermark counts no dead incarnation), so placed
/// after the Merge it would land at `(M.stamp, 1, ..)`, below the base frontier of every node that folded the Merge
/// before it came (`BelowBase`; with the history pruned, adoption). It is foreign instead, on every node alike; a later Merge whose cut covers it subsumes it.
fn dead_beyond(cut: &BTreeMap<OriginId, u64>, o: OriginId, seq: u64) -> bool {
    let newer = OriginId {
        server: o.server,
        incarnation: crate::ids::Incarnation(o.incarnation.0.saturating_add(1)),
    };
    seq > cut_of(cut, o)
        && o.incarnation.0 < u64::MAX
        && cut
            .range(newer..)
            .next()
            .is_some_and(|(c, _)| c.server == o.server)
}

fn merge_eff(e: &Event, key: OrderKey, sides: &[SideRef]) -> Eff {
    let mut cut: BTreeMap<OriginId, u64> = BTreeMap::new();
    for r in sides {
        for (o, c) in &r.cut {
            let v = cut.entry(*o).or_insert(0);
            *v = (*v).max(*c);
        }
    }
    Eff::Merge {
        id: e.id(),
        key,
        servers: sides.iter().flat_map(|r| r.side.iter().copied()).collect(),
        cut,
        hashes: sides.iter().map(|r| r.hash).collect(),
    }
}

/// Whether a Merge with `sides` includes the Merge `earlier` in one of its side states.
fn descends(sides: &[SideRef], earlier: EventId) -> bool {
    sides.iter().any(|r| cut_of(&r.cut, earlier.0) >= earlier.1)
}

/// Whether two Merges conflict (module docs): their servers overlap and neither descends from the other. False if
/// either is not a Merge.
fn merges_conflict(a: &Event, b: &Event) -> bool {
    let (Some(a_sides), Some(b_sides)) = (merge_sides(a), merge_sides(b)) else {
        return false;
    };
    let servers = |sides: &[SideRef]| -> BTreeSet<ServerId> {
        sides.iter().flat_map(|r| r.side.iter().copied()).collect()
    };
    !servers(a_sides).is_disjoint(&servers(b_sides))
        && !descends(a_sides, b.id())
        && !descends(b_sides, a.id())
}

/// The held Merges of a snapshot that its provider must have held as late (`Log::late_merges`): those stamped at or
/// below the snapshot's base frontier that conflict with a folded Merge. The provider folded that Merge, so it never
/// lost there; a rival that would beat it (a lower stamp, which also puts the rival at or below the frontier) can only
/// have come after the provider's base had passed it. A snapshot does not carry the provider's late Merges, and
/// without them the loader made the folded Merge lose to such a rival and refused the snapshot as a base conflict
/// (`snapshot_mismatches`) although its state was the provider's. Each is late as of the snapshot's base frontier
/// (the provider's frontier then was at most that). Merges that conflict with no folded one are left as they come:
/// nothing in the snapshot says how they arrived.
pub(super) fn snapshot_late_merges<'a>(
    folded: &[Event],
    held: impl IntoIterator<Item = &'a Event>,
    base_frontier: Stamp,
) -> BTreeSet<EventId> {
    held.into_iter()
        .filter(|m| merge_sides(m).is_some() && m.stamp <= base_frontier)
        .filter(|m| folded.iter().any(|f| merges_conflict(m, f)))
        .map(Event::id)
        .collect()
}

/// Valid Merges among `merges` (concurrent-Merge rule, module docs).
///
/// A `late` Merge X (it arrived stamped at or below the base frontier `B`, `Log::late_merges`) found every Merge
/// stamped at or below `B` decided: X is valid only if it conflicts with no valid such Merge that is not late, and it
/// makes none of them lose. A Merge stamped above `B` was still undecided when X came, so against it the lower Merge
/// wins as usual, X included. Before, a late Merge made no Merge lose at all: a node that held a lower Merge only once
/// its base had passed that Merge's stamp, but before the higher rival was final, followed the rival, while every node
/// that held the lower one in time followed that one.
fn valid_merges(merges: &[&Event], late: &BTreeMap<EventId, Option<Stamp>>) -> BTreeSet<EventId> {
    let mut sorted: Vec<&Event> = merges
        .iter()
        .copied()
        .filter(|m| merge_sides(m).is_some())
        .collect();
    sorted.sort_by_key(|e| (e.stamp, e.origin, e.seq));
    sorted.dedup_by_key(|e| e.id());
    let conflict = merges_conflict;
    // Whether `m` was decided when the late Merge `x` arrived (stamped at or below the base frontier then).
    let final_for = |x: &Event, m: &Event| {
        late.get(&x.id())
            .is_some_and(|b| b.is_none_or(|b| m.stamp <= b))
    };
    let is_late = |m: &Event| late.contains_key(&m.id());
    // Late Merges that lost to a Merge final when they came; the pass runs again without them.
    let mut lost: BTreeSet<EventId> = BTreeSet::new();
    loop {
        let mut valid: Vec<&Event> = Vec::new();
        for &m in sorted.iter().filter(|m| !lost.contains(&m.id())) {
            // An earlier valid Merge beats `m` unless it is late and `m` was decided when it came; late Merges never
            // beat each other.
            let beaten = valid
                .iter()
                .any(|v| conflict(m, v) && (!is_late(v) || (!is_late(m) && !final_for(v, m))));
            if !beaten {
                valid.push(m);
            }
        }
        let losing: Vec<EventId> = valid
            .iter()
            .filter(|x| is_late(x))
            .filter(|x| {
                valid
                    .iter()
                    .any(|m| !is_late(m) && final_for(x, m) && conflict(x, m))
            })
            .map(|x| x.id())
            .collect();
        if losing.is_empty() {
            return valid.iter().map(|m| m.id()).collect();
        }
        lost.extend(losing);
    }
}

/// The inputs of the concurrent-Merge rule: the folded Merges, the skeletons and the held Merges with a fence
/// placement.
fn merge_inputs<'a>(
    folded: &[&'a Event],
    skeletons: &[&'a Event],
    held: &[(&'a Event, Option<OrderKey>)],
) -> Vec<&'a Event> {
    folded
        .iter()
        .copied()
        .chain(skeletons.iter().copied())
        .chain(held.iter().filter(|(_, k)| k.is_some()).map(|(e, _)| *e))
        .filter(|e| merge_sides(e).is_some())
        .collect()
}

/// The Merges that beat a checkpoint taken now with `cut` (concurrent-Merge rule, module docs): valid ones of
/// `inp` that are not effective under `res`, which `cut` does not cover. Each conflicts with such a checkpoint if
/// their servers overlap, and wins, as the checkpoint gets a higher stamp. With the servers of each.
pub(super) fn checkpoint_rivals(
    inp: &BranchInput<'_>,
    res: &BranchRes,
    cut: &BTreeMap<OriginId, u64>,
) -> Vec<(EventId, BTreeSet<ServerId>)> {
    let merges = merge_inputs(&inp.folded, &inp.skeletons, &inp.held);
    let valid = valid_merges(&merges, &inp.late);
    merges
        .into_iter()
        .filter(|m| valid.contains(&m.id()) && !res.eff.iter().any(|f| f.id() == m.id()))
        .filter(|m| cut_of(cut, m.origin) < m.seq)
        .filter_map(|m| {
            let sides = merge_sides(m)?;
            Some((
                m.id(),
                sides.iter().flat_map(|r| r.side.iter().copied()).collect(),
            ))
        })
        .collect()
}

/// Branch resolution (module docs). `Err(origin)`: a folded Merge loses to a held concurrent one, i.e. the base
/// contradicts the resolution (the emitter of the winning Merge is reported).
pub(super) fn resolve_branch(inp: BranchInput<'_>) -> Result<BranchRes, OriginId> {
    let mut res = BranchRes::default();
    let mut side: Option<BTreeSet<ServerId>> = None;
    let mut est: Option<EventId> = None;
    let mut folded = inp.folded;
    folded.sort_by_key(|e| (e.stamp, e.origin, e.seq));
    for f in &folded {
        match &f.payload {
            Payload::Partition { side: s, cut } => {
                res.eff.push(Eff::Partition {
                    id: f.id(),
                    key: f.order_key(),
                    side: s.clone(),
                    cut: cut.clone(),
                });
                side = Some(s.clone());
            }
            Payload::Merge { sides } => {
                res.eff.push(merge_eff(f, f.order_key(), sides));
                side = Some(sides.iter().flat_map(|r| r.side.iter().copied()).collect());
            }
            _ => continue,
        }
        est = Some(f.id());
    }
    if folded.is_empty() {
        side = inp.base_side.cloned();
    }
    res.folded = res.eff.len();
    // Per effective fence, the branch (side, establishing fence) before it; folded ones are never taken back.
    let mut before: Vec<(Option<BTreeSet<ServerId>>, Option<EventId>)> =
        vec![(None, None); res.folded];

    let merges = merge_inputs(&folded, &inp.skeletons, &inp.held);
    let valid = valid_merges(&merges, &inp.late);
    if let Some(lost) = folded
        .iter()
        .find(|f| merge_sides(f).is_some() && !valid.contains(&f.id()))
    {
        // The winner is the lowest held Merge that conflicts with it; report its emitter.
        let winner = merges
            .iter()
            .filter(|m| valid.contains(&m.id()) && (m.stamp, m.origin) < (lost.stamp, lost.origin))
            .map(|m| m.origin)
            .min()
            .unwrap_or(lost.origin);
        return Err(winner);
    }

    // The server a fence is judged for: the own one, or the snapshot provider's for a fence the snapshot held
    // (`Follow`).
    let judge = |f: &Event| -> Option<ServerId> {
        match inp.follow {
            Some(fw) if f.seq <= cut_of(&fw.upto, f.origin) => Some(fw.server),
            _ => inp.own,
        }
    };
    let mut held = inp.held;
    held.sort_by_key(|(e, k)| (*k, e.id()));
    for (f, natural) in held {
        let Some(k) = natural else {
            res.inert.insert(f.id());
            continue;
        };
        let slot = place_in(&res.eff, f, Some(k));
        let mut prev_side = side.clone();
        let own = judge(f);
        let effective = match &f.payload {
            Payload::Partition { side: s, cut } => {
                // A node outside its branch's side (it joined the branch after it was partitioned away)
                // follows the branch's Partitions too, the first in key order among concurrent ones; it takes no
                // side's view of its own.
                let outsider = outside_follows(side.as_ref(), own);
                let ok = slot == Slot::Key(k)
                    && (own.is_some_and(|o| s.contains(&o)) || outsider)
                    && s.contains(&f.origin.server)
                    && side.as_ref().is_none_or(|cur| s.is_subset(cur) && s != cur)
                    && covers_est(cut, est);
                ok.then(|| {
                    side = Some(s.clone());
                    Eff::Partition {
                        id: f.id(),
                        key: k,
                        side: s.clone(),
                        cut: cut.clone(),
                    }
                })
            }
            Payload::Merge { sides } => {
                let servers: BTreeSet<ServerId> =
                    sides.iter().flat_map(|r| r.side.iter().copied()).collect();
                let accepts = |cur: Option<&BTreeSet<ServerId>>, est: Option<EventId>| {
                    (own.is_some_and(|o| servers.contains(&o)) || outside_follows(cur, own))
                        && names_this_branch(sides, cur, est, own)
                };
                let ok = matches!(slot, Slot::Foreign) || slot == Slot::Key(k);
                let ok = ok && valid.contains(&f.id());
                // The branch as the heal's cut saw it: held effective Partitions of its servers before it in key
                // order, newest first, are taken back until a SideRef names what is left (module docs). Not for a
                // checkpoint (one side): it heals nothing, and a split concurrent with it stands.
                let mut at = res.eff.len();
                let mut found = (ok && accepts(side.as_ref(), est)).then_some(at);
                while ok && sides.len() >= 2 && found.is_none() && at > res.folded {
                    match &res.eff[at - 1] {
                        Eff::Partition { id: (o, _), .. } if servers.contains(&o.server) => {}
                        _ => break,
                    }
                    at -= 1;
                    let (cur, e) = &before[at];
                    if accepts(cur.as_ref(), *e) {
                        found = Some(at);
                    }
                }
                found.map(|at| {
                    if at < res.eff.len() {
                        (prev_side, est) = before[at].clone();
                        for taken in res.eff.drain(at..) {
                            res.inert.insert(taken.id());
                        }
                        before.truncate(at);
                    }
                    side = Some(servers);
                    merge_eff(f, k, sides)
                })
            }
            _ => None,
        };
        match effective {
            Some(eff) => {
                // The branch before this fence (the Partition's or Merge's own update of `side` aside).
                before.push((prev_side, est));
                if let Eff::Merge { cut, .. } = &eff {
                    for (o, c) in cut {
                        let v = res.subsumed.entry(*o).or_insert(0);
                        *v = (*v).max(*c);
                    }
                }
                est = Some(f.id());
                res.eff.push(eff);
            }
            None => {
                res.inert.insert(f.id());
            }
        }
    }
    res.side = side;
    Ok(res)
}

/// Whether `cut` (a `Partition`'s or a `SideRef`'s) covers `est`, the effective fence that established the current
/// branch (`None` while it never partitioned): the fence's emitter (or side-state producer) was on this branch. A
/// Partition emitted on an ancestor branch, before its emitter held the Merge or Partition this branch descends from,
/// does not cover it and is inert here (split-semantics.md).
fn covers_est(cut: &BTreeMap<OriginId, u64>, est: Option<EventId>) -> bool {
    est.is_none_or(|(o, q)| cut_of(cut, o) >= q)
}

/// Whether a Merge with `sides` includes this branch (side `cur`, established by the effective fence `est`, `None`
/// for both while it never partitioned) as one of its sides (module docs):
/// - a `SideRef` whose side is `cur` and whose cut covers `est`;
/// - a *checkpoint* (exactly one `SideRef`): its side may also be a strict superset of `cur` (servers
///   that joined the branch by snapshot report it but are outside its side; the checkpoint takes them in), and
///   while the branch never partitioned, any single side holding the own server is this branch. (An earlier design used the
///   member set of the base's network config as the never-partitioned side; but two nodes whose bases straddle a
///   config change would then disagree about the same Merge, and compaction would change the resolution.)
fn names_this_branch(
    sides: &[SideRef],
    cur: Option<&BTreeSet<ServerId>>,
    est: Option<EventId>,
    own: Option<ServerId>,
) -> bool {
    let covers = |r: &SideRef| covers_est(&r.cut, est);
    match (cur, sides) {
        (None, [only]) => own.is_some_and(|o| only.side.contains(&o)),
        (None, _) => false,
        (Some(cur), [only]) => covers(only) && only.side.is_superset(cur),
        (Some(cur), _) => sides.iter().any(|r| &r.side == cur && covers(r)),
    }
}

/// A node outside its own branch's side (it joined the branch by snapshot after it was partitioned
/// away) follows the branch's Merges without being in their sides (`names_this_branch` still decides which), so it
/// keeps reporting the branch its leader is on and is taken in by a checkpoint that grows the side. Only such nodes.
///
/// Checkpoints and heals alike: a heal of its branch with another one may come before the growth checkpoint (the
/// leader checkpoints only while no other branch is reachable). Following only checkpoints, the node stayed behind
/// on the healed branch for good, alone, making no offer (it has no side of its own), so no later heal could name it
/// . Its own events stay foreign (its server is in none of the sides) until the growth
/// checkpoint of the merged branch takes it in.
fn outside_follows(cur: Option<&BTreeSet<ServerId>>, own: Option<ServerId>) -> bool {
    cur.is_some_and(|c| own.is_some_and(|o| !c.contains(&o)))
}

/// Branch placement of `e` given its fence placement `natural` under the effective fences `eff` (module docs).
///
/// An event without a fence placement (`None`: its origin is excluded beyond the cutoff here) is on no branch
/// before a Merge: a Merge whose cut covers it subsumes it (its effect, or its absence, is in the merged state),
/// and a Partition leaving its origin out makes it foreign, as for a placed event. Only otherwise is it unplaced.
pub(super) fn place_in(eff: &[Eff], e: &Event, natural: Option<OrderKey>) -> Slot {
    let (o, seq) = e.id();
    let Some(mut k) = natural else {
        let mut foreign = false;
        for f in eff {
            match f {
                Eff::Partition { side, cut, .. } => {
                    if !side.contains(&o.server) && seq > cut_of(cut, o) {
                        foreign = true;
                    }
                }
                Eff::Merge { servers, cut, .. } => {
                    if seq <= cut_of(cut, o) {
                        return Slot::Subsumed;
                    }
                    foreign = !servers.contains(&o.server) || dead_beyond(cut, o, seq);
                }
            }
        }
        return if foreign {
            Slot::Foreign
        } else {
            Slot::Unplaced
        };
    };
    let mut foreign = false;
    for f in eff {
        match f {
            Eff::Partition { side, cut, .. } => {
                if !side.contains(&o.server) && seq > cut_of(cut, o) {
                    foreign = true;
                }
            }
            Eff::Merge {
                key: mk,
                servers,
                cut,
                ..
            } => {
                if seq <= cut_of(cut, o) {
                    if foreign || k > *mk {
                        return Slot::Subsumed;
                    }
                } else if servers.contains(&o.server) && !dead_beyond(cut, o, seq) {
                    if k < *mk {
                        k = OrderKey::after_merge(mk.stamp, e.stamp);
                    }
                    foreign = false;
                } else {
                    foreign = true;
                }
            }
        }
    }
    if foreign { Slot::Foreign } else { Slot::Key(k) }
}

impl BranchRes {
    /// Branch placement of a held event. An effective branch fence is placed at its own key, whatever the fence
    /// resolution says (it was found effective there, `resolve_branch`); an inert one is placed like any event, so an
    /// Exclude of its origin keeps it unplaced (with that origin's other events) until a Readmit places it.
    pub(super) fn place(&self, e: &Event, natural: Option<OrderKey>) -> Slot {
        if e.is_branch_fence() && self.eff.iter().any(|f| f.id() == e.id()) {
            return Slot::Key(e.order_key());
        }
        place_in(&self.eff, e, natural)
    }

    /// Held (not folded) effective fences.
    pub(super) fn held_eff(&self) -> &[Eff] {
        &self.eff[self.folded..]
    }

    /// `Some(n)`: every event of `o` with `seq > n` is foreign under the effective fences (`place_in`); `None`: no
    /// seq of `o` is foreign. A Partition leaving `o` out makes `seq > cut` foreign for good (the lowest such cut
    /// wins); a Merge resets it: nothing above its cut is foreign if `o`'s server is among its servers, else
    /// everything above it is.
    pub(super) fn foreign_above(&self, o: OriginId) -> Option<u64> {
        let mut limit: Option<u64> = None;
        for f in &self.eff {
            match f {
                Eff::Partition { side, cut, .. } => {
                    if !side.contains(&o.server) {
                        let c = cut_of(cut, o);
                        limit = Some(limit.map_or(c, |l| l.min(c)));
                    }
                }
                Eff::Merge { servers, cut, .. } => {
                    let dead = dead_beyond(cut, o, cut_of(cut, o).saturating_add(1));
                    limit = (!servers.contains(&o.server) || dead).then(|| cut_of(cut, o));
                }
            }
        }
        limit
    }
}
