//! Fence resolution (with the §7.10 amendment): which Exclude and Readmit events are
//! effective, where every held event is placed, and when a resolution contradicts the base.
//!
//! The input is every fence event the node has ever held, folded into the base (`base_fences`)
//! or still held. Neither `base.excluded` nor `readmitted_to` is an input, so compaction never
//! changes the result (§7.10.2, §7.10.8).
//!
//! Scopes the input to the branch: fences
//! held aside (foreign, or subsumed by an effective Merge) are not inputs, and a Merge of two or
//! more sides starts a new *segment*: the events placed after it are placed by a resolution over
//! the fences placed after it only. The fences of the merged branches before it are in no
//! common history (each node held its own side's, and perhaps some of the other's), and the
//! Merge's state carries no exclusions (`merge::merge_sides`), so every node of the merged
//! branch resolves the same. With no such Merge there is one segment and every fence counts.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::{EventId, Stall};
use crate::event::{Event, OrderKey, Payload, Precedence};
use crate::hlc::Stamp;
use crate::ids::{OriginId, ServerId};
use crate::state::State;

/// Cached result of the fence resolution.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Resolution {
    /// Effective cutoff per closed (excluded) origin.
    pub(super) closed: BTreeMap<OriginId, u64>,
    /// Effective Readmits (folded or held) per target origin, ascending stamp:
    /// `(stamp, to_seq, id)`.
    pub(super) readmits: BTreeMap<OriginId, Vec<(Stamp, u64, EventId)>>,
    /// First effective Readmit (key order) with a covered event not held.
    pub(super) stall: Option<Stall>,
}

impl Resolution {
    /// Step C of §7.3: the event's key, or `None` if it is unplaced. A key at or below the base
    /// frontier means the event belongs to the base.
    pub(super) fn place(&self, event: &Event) -> Option<OrderKey> {
        match self.closed.get(&event.origin) {
            Some(cutoff) if event.seq > *cutoff => {}
            _ => return Some(event.order_key()),
        }
        self.readmits
            .get(&event.origin)
            .and_then(|rs| rs.iter().find(|(_, to, _)| *to >= event.seq))
            .map(|(stamp, _, _)| OrderKey::new(*stamp, event.seq))
    }

    /// Highest seq of `origin` covered by an effective Readmit stamped at or below `frontier`.
    fn readmitted_below(&self, origin: OriginId, frontier: Stamp) -> u64 {
        self.readmits.get(&origin).map_or(0, |rs| {
            rs.iter()
                .filter(|(stamp, _, _)| *stamp <= frontier)
                .map(|(_, to, _)| *to)
                .max()
                .unwrap_or(0)
        })
    }
}

/// An effective Merge of two or more sides, where a fence segment starts (module docs).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct SegStart {
    /// Every server of its sides.
    pub(super) servers: BTreeSet<ServerId>,
    /// Pointwise max of its sides' cuts.
    pub(super) cut: BTreeMap<OriginId, u64>,
    /// Folded into the base (final).
    pub(super) folded: bool,
    /// Servers outside `servers` that a later effective Merge takes in (a checkpoint growing the side: a node that
    /// joined by snapshot from outside the side), each group with that Merge's cut. Their events past it are placed
    /// after that Merge, so after this one too.
    #[serde(default)]
    pub(super) joined: Vec<(BTreeSet<ServerId>, BTreeMap<OriginId, u64>)>,
}

impl SegStart {
    /// Whether event `(origin, seq)` is placed after this Merge: past its cut, of one of its servers, or past the cut
    /// of a later effective Merge that took its server in (`joined`).
    pub(super) fn after(&self, origin: OriginId, seq: u64) -> bool {
        let past = |servers: &BTreeSet<ServerId>, cut: &BTreeMap<OriginId, u64>| {
            servers.contains(&origin.server) && seq > cut.get(&origin).copied().unwrap_or(0)
        };
        past(&self.servers, &self.cut) || self.joined.iter().any(|(s, c)| past(s, c))
    }
}

/// The segment of event `(origin, seq)`: 0 before every start, `i + 1` after `starts[i]` (the last start it is
/// placed after).
pub(super) fn segment_of(starts: &[SegStart], origin: OriginId, seq: u64) -> usize {
    starts
        .iter()
        .rposition(|s| s.after(origin, seq))
        .map_or(0, |i| i + 1)
}

/// Folded seqs of `origin` whose placement the fence resolution still decides: those above `cover` (a folded
/// Merge's cut). Below it the base is that Merge's state, whatever placed the events before it.
fn decided(
    base_seq: &BTreeMap<OriginId, u64>,
    cover: &BTreeMap<OriginId, u64>,
    x: &OriginId,
) -> u64 {
    let folded = base_seq.get(x).copied().unwrap_or(0);
    if folded > cover.get(x).copied().unwrap_or(0) {
        folded
    } else {
        0
    }
}

/// An Exclude candidate of §7.3 step A.
struct Candidate {
    prec: Precedence,
    by: OriginId,
    by_seq: u64,
    target: OriginId,
    cutoff: u64,
    src: EventId,
}

/// Fence resolution (§7.3 steps A and B) over `fences`: every fence event the node has ever held
/// (`base_fences` and held). Returns the resolution (without `stall`) and the inert fences.
pub(super) fn resolve<'a>(
    fences: impl IntoIterator<Item = &'a Event>,
) -> (Resolution, BTreeSet<EventId>) {
    let mut cands: Vec<Candidate> = Vec::new();
    let mut readmits: Vec<&Event> = Vec::new();
    for e in fences {
        match e.payload {
            Payload::Exclude {
                origin,
                cutoff_seq,
                votes,
                lowest_hub,
            } => cands.push(Candidate {
                prec: (Reverse(votes), lowest_hub, e.stamp),
                by: e.origin,
                by_seq: e.seq,
                target: origin,
                cutoff: cutoff_seq,
                src: e.id(),
            }),
            Payload::Readmit { .. } => readmits.push(e),
            _ => {}
        }
    }
    cands.sort_by(|a, b| {
        (a.prec, a.by, a.by_seq, a.src, a.target).cmp(&(b.prec, b.by, b.by_seq, b.src, b.target))
    });

    // Step A: effective Excludes. Terminates: `forced_inert` only grows.
    let mut forced_inert: BTreeSet<usize> = BTreeSet::new();
    let (closed, effective) = loop {
        let mut closed: BTreeMap<OriginId, u64> = BTreeMap::new();
        let mut effective: Vec<usize> = Vec::new();
        for (i, c) in cands.iter().enumerate() {
            if forced_inert.contains(&i) || closed.get(&c.by).is_some_and(|cut| c.by_seq > *cut) {
                continue;
            }
            let cut = closed.entry(c.target).or_insert(c.cutoff);
            *cut = (*cut).min(c.cutoff);
            effective.push(i);
        }
        let late = effective.iter().copied().find(|i| {
            let c = &cands[*i];
            closed.get(&c.by).is_some_and(|cut| c.by_seq > *cut)
        });
        match late {
            Some(i) => {
                forced_inert.insert(i);
            }
            None => break (closed, effective),
        }
    };
    let effective: BTreeSet<usize> = effective.into_iter().collect();
    let mut inert: BTreeSet<EventId> = cands
        .iter()
        .enumerate()
        .filter(|(i, _)| !effective.contains(i))
        .map(|(_, c)| c.src)
        .collect();

    // Step B: effective Readmits, ascending stamp, so a Readmit can only make later ones effective.
    readmits.sort_by_key(|e| (e.stamp, e.id()));
    let mut by_target: BTreeMap<OriginId, Vec<(Stamp, u64, EventId)>> = BTreeMap::new();
    for r in readmits {
        let Payload::Readmit {
            origin: x, to_seq, ..
        } = r.payload
        else {
            continue;
        };
        let (o, s) = r.id();
        let covered = by_target
            .get(&o)
            .is_some_and(|v| v.iter().any(|(_, to, _)| *to >= s));
        let emitter_closed = closed.get(&o).is_some_and(|cut| s > *cut) && !covered;
        if closed.contains_key(&x) && !emitter_closed {
            by_target
                .entry(x)
                .or_default()
                .push((r.stamp, to_seq, r.id()));
        } else {
            inert.insert(r.id());
        }
    }

    let res = Resolution {
        closed,
        readmits: by_target,
        stall: None,
    };
    (res, inert)
}

/// Target origin of a fence event.
fn fence_target(e: &Event) -> Option<OriginId> {
    match e.payload {
        Payload::Exclude { origin, .. } | Payload::Readmit { origin, .. } => Some(origin),
        _ => None,
    }
}

/// Base conflict check for an insert (§7.10.3 as refined by §7.10.8): the minimum origin over
/// all hits, or `None`.
///
/// - (0) flip: a fence folded into the base changed inert status; the hit is its target.
/// - (i″) `closed[X]` changed (appeared, vanished, or moved) and some folded event of X lies
///   above the lower of the old and new cutoffs, so its placement inside the base changed.
///
/// `cover` is the folded Merges' cut (`Log::merge_cover`); folded events at or below it count as not
/// folded, and `old`/`new` are the resolutions of the segment the base ends in.
pub(super) fn insert_conflict(
    base_seq: &BTreeMap<OriginId, u64>,
    cover: &BTreeMap<OriginId, u64>,
    base_fences: &BTreeMap<EventId, Event>,
    old: (&Resolution, &BTreeSet<EventId>),
    new: (&Resolution, &BTreeSet<EventId>),
) -> Option<OriginId> {
    let flip = base_fences
        .iter()
        .filter(|(id, _)| old.1.contains(id) != new.1.contains(id))
        .filter_map(|(_, e)| fence_target(e));
    let origins: BTreeSet<OriginId> = old
        .0
        .closed
        .keys()
        .chain(new.0.closed.keys())
        .copied()
        .collect();
    let moved = origins.into_iter().filter(|x| {
        let (a, b) = (old.0.closed.get(x), new.0.closed.get(x));
        let lower = match (a, b) {
            (Some(a), Some(b)) => (*a).min(*b),
            (Some(c), None) | (None, Some(c)) => *c,
            (None, None) => return false,
        };
        a != b && decided(base_seq, cover, x) > lower
    });
    flip.chain(moved).min()
}

/// Base conflict check for a bulk load (§7.10.4): there is no earlier resolution, so the base
/// state is checked against this one. The minimum origin over all hits, or `None`.
///
/// - (i′) `X ∈ base.excluded` and `closed[X]` is `None`, or below the base cutoff with folded
///   events of X above it; or
/// - (ii) `X ∉ base.excluded`, X is closed, and folded events of X lie above the cutoff;
///
/// where folded events covered by an effective Readmit stamped at or below the base frontier
/// do not count (they were folded at the Readmit's key).
///
/// As for [`insert_conflict`], `cover` exempts folded events at or below a folded Merge's cut.
pub(super) fn load_conflict(
    base: &State,
    base_seq: &BTreeMap<OriginId, u64>,
    cover: &BTreeMap<OriginId, u64>,
    base_frontier: Stamp,
    res: &Resolution,
) -> Option<OriginId> {
    let origins: BTreeSet<OriginId> = base
        .excluded
        .keys()
        .chain(res.closed.keys())
        .copied()
        .collect();
    origins.into_iter().find(|x| {
        let folded = decided(base_seq, cover, x);
        let Some(c) = res.closed.get(x).copied() else {
            return true;
        };
        let above = folded > c.max(res.readmitted_below(*x, base_frontier));
        match base.excluded.get(x) {
            Some(b) => c < b.cutoff_seq && above,
            None => above,
        }
    })
}
