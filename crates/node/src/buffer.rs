//! Local frontier, stable watermark W and the replay-buffer limit.
//!
//! `Buffer` keeps the beacon bookkeeping the watermark needs and computes, as pure functions of
//! that bookkeeping plus the node state passed in `Inputs`:
//! - the local frontier `F_m` (filled into every own `Beacon.frontier`);
//! - the stable watermark `W_m` (the node compacts its log up to it);
//! - the origins to exclude when the uncompacted log is over `replay_buffer_max_events`.
//!
//! Only `node.rs` creates events, compacts the log and pushes outputs. Everything is recomputed
//! only in `tick`, so the result depends on node state and `Time` alone.
//!
//! **Usable beacons.** A beacon from origin o is usable at m once m holds o's events up to the
//! beacon's `last_seq` (`last_seq <= contig[o]`). By H2 its `hlc` then bounds o's
//! unseen events from below, so it may raise `term(o)`; and the sender's frontier is trusted only
//! from usable beacons. A beacon's frontier is never trusted above the beacon's own `hlc` (an
//! honest sender's frontier is at most its `hlc`): `Buffer::record_beacon` clamps it.

use std::collections::{BTreeMap, BTreeSet};

use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{OriginId, ServerId};
use ircu3_core::log::Log;
use serde::{Deserialize, Serialize};

use crate::frame::{Beacon, BranchId};

/// Beacons kept per origin while they wait to become usable; the oldest are dropped first.
pub(crate) const MAX_QUEUED_BEACONS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct BeaconRec {
    last_seq: u64,
    hlc: Stamp,
    /// Already clamped to `hlc`.
    frontier: Stamp,
    /// The sender's branch, as the beacon reported it.
    #[serde(default)]
    branch: Option<BranchId>,
}

/// The frontier of the highest-numbered usable beacon of an origin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct Usable {
    beacon_no: u64,
    frontier: Stamp,
    /// The branch its beacon reported: the frontier is of that branch's events.
    #[serde(default)]
    branch: Option<BranchId>,
}

/// Node state the frontier and watermark are computed from.
pub(crate) struct Inputs<'a> {
    pub(crate) me: OriginId,
    /// Every member other than me, with its current origin if one is known.
    pub(crate) others: &'a BTreeMap<ServerId, Option<OriginId>>,
    /// As of the tick's liveness recompute; self included.
    pub(crate) reachable: &'a BTreeSet<ServerId>,
    /// `delivery.contig`.
    pub(crate) contig: &'a BTreeMap<OriginId, u64>,
    pub(crate) log: &'a Log,
    /// An extra cap on the local frontier (a standing side-state offer, `split.rs`).
    pub(crate) cap: Option<Stamp>,
}

impl Inputs<'_> {
    fn contig(&self, o: OriginId) -> u64 {
        self.contig.get(&o).copied().unwrap_or(0)
    }

    fn is_excluded(&self, o: OriginId) -> bool {
        self.log.state().excluded.contains_key(&o)
    }

    /// Excluded, and m holds every event of `o` up to its effective cutoff: `o`'s events above
    /// the cutoff are placed by Readmits (whose stamps the fence argument of §6.6 (c) bounds),
    /// so `o` no longer needs to be counted. While `contig[o] < effective_cutoff(o)` m still
    /// lacks events of `o` that are placed at their own stamps, and `o` stays counted
    /// (§6.1 fix, §7.10.8).
    fn excluded_and_settled(&self, o: OriginId) -> bool {
        self.log.state().excluded.get(&o).is_some_and(|x| {
            let cutoff = self.log.effective_cutoff(o).unwrap_or(x.cutoff_seq);
            self.contig(o) >= cutoff
        })
    }

    /// A dead incarnation (below its server's `State::restarted` entry: a `ServerRestarted` for it applied here) whose
    /// every event this node holds is folded into the base. It makes no more events, and its term would stay at the
    /// base frontier for good, holding the frontier there: with no `Exclude` of it on this branch (its restart was
    /// detected on another branch, or by a node that went on without it) nothing else ever lets the frontier pass
    /// (every node's frontier stuck at the base, and a growth checkpoint waiting for a final `Merge` for good). A late event of it still in flight is refused by apply like any of a dead incarnation, and
    /// one ordered below the base is a base conflict, which a rebuild repairs.
    fn dead_and_folded(&self, o: OriginId) -> bool {
        self.log
            .state()
            .restarted
            .get(&o.server)
            .is_some_and(|&alive| o.incarnation < alive)
            && self.last_stamp(o) <= self.log.base_frontier()
    }

    /// Stamp of `(o, contig[o])`, or `Stamp::ZERO` if the log no longer serves it (folded into
    /// the base without archive; `term` covers that case with `base_frontier`).
    fn last_stamp(&self, o: OriginId) -> Stamp {
        match self.contig(o) {
            0 => Stamp::ZERO,
            c => self.log.get(o, c).map_or(Stamp::ZERO, |e| e.stamp),
        }
    }

    /// The counted origins `O_m`, and whether every member's current origin is
    /// known (if not, the frontier is `None`).
    /// Whether `o` counts for this branch. An origin of a server outside the branch side counts only
    /// until its events up to the branch cut are held (`Log::foreign_above`): beyond that nothing of it is ever
    /// applied here, so it must not hold the frontier back for the length of a split.
    fn on_branch(&self, o: OriginId) -> bool {
        match self.log.branch_side() {
            None => true,
            Some(side) => {
                side.contains(&o.server)
                    || self
                        .log
                        .foreign_above(o)
                        .is_none_or(|limit| self.contig(o) < limit)
            }
        }
    }

    fn counted_origins(&self) -> (BTreeSet<OriginId>, bool) {
        let mut all_known = true;
        let mut set = BTreeSet::new();
        for cur in self.others.values() {
            match cur {
                Some(o) => {
                    set.insert(*o);
                }
                None => all_known = false,
            }
        }
        set.extend(self.contig.keys().copied());
        set.remove(&self.me);
        set.retain(|o| {
            !self.excluded_and_settled(*o) && !self.dead_and_folded(*o) && self.on_branch(*o)
        });
        (set, all_known)
    }

    /// Some member S is uncounted: its current origin is excluded and S is unreachable. Events
    /// compacted meanwhile go to the archive so S can still fetch them.
    ///
    /// Unused while pruning is suspended (compaction always archives); kept
    /// for the later phase that prunes below a network-wide horizon.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn uncounted_member(&self) -> bool {
        self.others
            .iter()
            .any(|(s, cur)| cur.is_some_and(|o| self.is_excluded(o)) && !self.reachable.contains(s))
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Buffer {
    /// Received beacons not yet usable, per origin, by `beacon_no`.
    queued: BTreeMap<OriginId, BTreeMap<u64, BeaconRec>>,
    /// Max `hlc` over usable beacons, per origin.
    promise: BTreeMap<OriginId, Stamp>,
    /// Per origin, the frontier of its highest-numbered usable beacon.
    usable: BTreeMap<OriginId, Usable>,
    /// `F_m` of the last own beacon (`NodeSnapshot.frontier`).
    pub(crate) last_frontier: Option<Stamp>,
    /// `W_m` of the last tick (`NodeSnapshot.watermark`).
    pub(crate) last_watermark: Option<Stamp>,
}

impl Buffer {
    /// Records an accepted (deduplicated) foreign beacon. It becomes usable at the next
    /// [`Buffer::promote`] that finds its `last_seq` held. The frontier is clamped to the
    /// beacon's `hlc`.
    pub(crate) fn record_beacon(&mut self, b: &Beacon) {
        let q = self.queued.entry(b.origin).or_default();
        q.insert(
            b.beacon_no,
            BeaconRec {
                last_seq: b.last_seq,
                hlc: b.hlc,
                frontier: b.frontier.min(b.hlc),
                branch: b.branch,
            },
        );
        while q.len() > MAX_QUEUED_BEACONS {
            q.pop_first();
        }
    }

    /// Moves every queued beacon whose `last_seq` is now held into `promise` and `usable`.
    pub(crate) fn promote(&mut self, contig: &BTreeMap<OriginId, u64>) {
        for (o, q) in &mut self.queued {
            let held = contig.get(o).copied().unwrap_or(0);
            let ready: Vec<u64> = q
                .iter()
                .filter(|(_, r)| r.last_seq <= held)
                .map(|(&no, _)| no)
                .collect();
            for no in ready {
                let Some(r) = q.remove(&no) else { continue };
                let p = self.promise.entry(*o).or_insert(r.hlc);
                *p = (*p).max(r.hlc);
                let u = self.usable.entry(*o).or_insert(Usable {
                    beacon_no: no,
                    frontier: r.frontier,
                    branch: r.branch,
                });
                if no >= u.beacon_no {
                    *u = Usable {
                        beacon_no: no,
                        frontier: r.frontier,
                        branch: r.branch,
                    };
                }
            }
        }
        self.queued.retain(|_, q| !q.is_empty());
    }

    /// The frontier of `o`'s highest-numbered usable beacon, with the branch that beacon reported: `o` held every
    /// event of that branch stamped at or below it when it sent the beacon. `None` before any beacon of `o` is usable.
    pub(crate) fn usable_frontier(&self, o: OriginId) -> Option<(Stamp, Option<BranchId>)> {
        self.usable.get(&o).map(|u| (u.frontier, u.branch))
    }

    /// `term(o) = max(last_stamp[o], promise[o], base_frontier)`: m holds every event of `o`
    /// stamped at or below it ((a)).
    fn term(&self, inp: &Inputs<'_>, o: OriginId) -> Stamp {
        let promise = self.promise.get(&o).copied().unwrap_or(Stamp::ZERO);
        inp.last_stamp(o).max(promise).max(inp.log.base_frontier())
    }

    /// `F_m = min(own_term, min_{o ∈ O_m \ skip} term(o), stall_cap)`; `None` if some member's
    /// current origin is unknown.
    pub(crate) fn local_frontier(
        &self,
        inp: &Inputs<'_>,
        own_term: Stamp,
        skip: &BTreeSet<OriginId>,
    ) -> Option<Stamp> {
        let (origins, all_known) = inp.counted_origins();
        if !all_known {
            return None;
        }
        let mut f = origins
            .difference(skip)
            .map(|&o| self.term(inp, o))
            .fold(own_term, Stamp::min);
        // Never past a Merge waiting for its side states, nor past a standing
        // side-state offer's cap.
        if let Some(bs) = inp.log.blob_stall() {
            f = f.min(bs.cap);
        }
        if let Some(cap) = inp.cap {
            f = f.min(cap);
        }
        if let Some(st) = inp.log.stall() {
            f = f.min(st.cap);
        }
        Some(f)
    }

    /// `W_m = min(F_m, min_{S ∈ M_m} usable[S])`. `None` if `F_m` is, or if a
    /// counted member has no usable frontier.
    pub(crate) fn watermark(&self, inp: &Inputs<'_>, own_term: Stamp) -> Option<Stamp> {
        let mut w = self.local_frontier(inp, own_term, &BTreeSet::new())?;
        for (s, cur) in inp.others {
            let cur = (*cur)?;
            // Counted members `M_m`: not excluded, or reachable.
            if inp.is_excluded(cur) && !inp.reachable.contains(s) {
                continue;
            }
            w = w.min(self.usable.get(&cur)?.frontier);
        }
        Some(w)
    }
}

#[cfg(test)]
mod tests {
    use ircu3_core::event::{Event, Payload};
    use ircu3_core::ids::Incarnation;
    use ircu3_core::state::State;

    use super::*;

    fn o(s: u32) -> OriginId {
        OriginId {
            server: ServerId(s),
            incarnation: Incarnation(1),
        }
    }

    fn st(origin: OriginId, wall_ms: u64) -> Stamp {
        Stamp {
            wall_ms,
            counter: 0,
            server: origin.server,
            incarnation: origin.incarnation,
        }
    }

    /// Event `seq` of `origin` stamped at `wall_ms`.
    fn ev(origin: OriginId, seq: u64, wall_ms: u64) -> Event {
        Event {
            origin,
            seq,
            stamp: st(origin, wall_ms),
            session: None,
            payload: Payload::Probe { value: seq },
        }
    }

    fn exclude(by: OriginId, seq: u64, wall_ms: u64, target: OriginId, cutoff: u64) -> Event {
        Event {
            payload: Payload::Exclude {
                origin: target,
                cutoff_seq: cutoff,
                votes: 2,
                lowest_hub: ServerId(1),
            },
            ..ev(by, seq, wall_ms)
        }
    }

    fn beacon(origin: OriginId, beacon_no: u64, last_seq: u64, hlc: u64, frontier: u64) -> Beacon {
        Beacon {
            origin,
            beacon_no,
            last_seq,
            hlc: st(origin, hlc),
            frontier: st(origin, frontier),
            max_rules_version: 2,
            view: BTreeMap::new(),
            branch: None,
            offer: None,
            held: Vec::new(),
        }
    }

    /// Node m = hub1 with members hub1..hub3, all reachable unless changed.
    struct Fixture {
        log: Log,
        contig: BTreeMap<OriginId, u64>,
        others: BTreeMap<ServerId, Option<OriginId>>,
        reachable: BTreeSet<ServerId>,
        buffer: Buffer,
    }

    impl Fixture {
        fn new() -> Fixture {
            Fixture {
                log: Log::new(State::new()),
                contig: BTreeMap::new(),
                others: BTreeMap::from([(ServerId(2), Some(o(2))), (ServerId(3), Some(o(3)))]),
                reachable: [1, 2, 3].into_iter().map(ServerId).collect(),
                buffer: Buffer::default(),
            }
        }

        /// Holds `origin`'s events `contig+1 ..` at the given wall times.
        fn hold(&mut self, origin: OriginId, walls: &[u64]) {
            for &w in walls {
                let seq = self.contig.get(&origin).copied().unwrap_or(0) + 1;
                self.log.insert(ev(origin, seq, w));
                self.contig.insert(origin, seq);
            }
        }

        fn hold_event(&mut self, e: Event) {
            self.contig.insert(e.origin, e.seq);
            self.log.insert(e);
        }

        fn beacon(&mut self, b: Beacon) {
            self.buffer.record_beacon(&b);
            self.buffer.promote(&self.contig);
        }

        fn inputs(&self) -> Inputs<'_> {
            Inputs {
                me: o(1),
                others: &self.others,
                reachable: &self.reachable,
                contig: &self.contig,
                log: &self.log,
                cap: None,
            }
        }

        fn w(&self, own: u64) -> Option<Stamp> {
            self.buffer.watermark(&self.inputs(), st(o(1), own))
        }

        fn f(&self, own: u64) -> Option<Stamp> {
            self.buffer
                .local_frontier(&self.inputs(), st(o(1), own), &BTreeSet::new())
        }

        fn unreachable(&mut self, s: u32) {
            self.reachable.remove(&ServerId(s));
        }
    }

    /// hub2 and hub3 each created two events and beaconed after them.
    fn steady() -> Fixture {
        let mut f = Fixture::new();
        f.hold(o(1), &[10, 20]);
        f.hold(o(2), &[11, 21]);
        f.hold(o(3), &[12, 22]);
        f.beacon(beacon(o(2), 1, 2, 90, 80));
        f.beacon(beacon(o(3), 1, 2, 95, 70));
        f
    }

    #[test]
    fn watermark_is_min_member_frontier() {
        let f = steady();
        // F_m = min(own 100, term(o2) = 90, term(o3) = 95) = 90.
        assert_eq!(f.f(100), Some(st(o(2), 90)));
        // W = min(F_m, usable[2] = 80, usable[3] = 70).
        assert_eq!(f.w(100), Some(st(o(3), 70)));
        // The own term bounds it too.
        assert_eq!(f.w(50), Some(st(o(1), 50)));
    }

    #[test]
    fn watermark_uses_the_latest_usable_beacon_per_member() {
        let mut f = steady();
        f.beacon(beacon(o(3), 2, 2, 120, 85));
        assert_eq!(f.w(200), Some(st(o(2), 80)));
        // An older beacon arriving late (multipath) never replaces a newer one.
        let mut g = steady();
        g.beacon(beacon(o(3), 3, 2, 120, 85));
        g.beacon(beacon(o(3), 2, 2, 110, 60));
        assert_eq!(g.w(200), Some(st(o(2), 80)));
    }

    #[test]
    fn idle_origin_does_not_stall_watermark() {
        let mut f = steady();
        // hub3 stays idle: its last event is at 22, but its beacons keep promising that
        // nothing new below their hlc can come (H2).
        f.beacon(beacon(o(2), 2, 2, 300, 290));
        f.beacon(beacon(o(3), 2, 2, 310, 295));
        assert_eq!(f.f(400), Some(st(o(2), 300)));
        assert_eq!(f.w(400), Some(st(o(2), 290)));
    }

    #[test]
    fn unusable_beacon_is_not_counted_until_its_events_are_held() {
        let mut f = steady();
        // hub3 announces seq 3, which m does not hold: the beacon promises nothing yet.
        f.beacon(beacon(o(3), 2, 3, 300, 290));
        f.beacon(beacon(o(2), 2, 2, 300, 290));
        assert_eq!(f.f(400), Some(st(o(3), 95)), "term(o3) is still 95");
        assert_eq!(
            f.w(400),
            Some(st(o(3), 70)),
            "usable[3] is still beacon 1's"
        );
        // Once seq 3 arrives the queued beacon is promoted.
        f.hold(o(3), &[250]);
        f.buffer.promote(&f.contig);
        assert_eq!(f.f(400), Some(st(o(2), 300)));
        assert_eq!(f.w(400), Some(st(o(2), 290)));
    }

    #[test]
    fn member_without_usable_beacon_means_no_watermark() {
        let mut f = Fixture::new();
        f.hold(o(2), &[11]);
        f.beacon(beacon(o(2), 1, 1, 90, 80));
        assert_eq!(f.w(100), None, "no usable beacon from hub3");
        // hub3 announces an event m lacks: still not usable.
        f.beacon(beacon(o(3), 1, 1, 90, 80));
        assert_eq!(f.w(100), None);
    }

    #[test]
    fn unknown_member_origin_means_no_frontier() {
        let mut f = steady();
        f.others.insert(ServerId(4), None);
        assert_eq!(f.f(100), None);
        assert_eq!(f.w(100), None);
    }

    #[test]
    fn beacon_frontier_above_its_hlc_is_clamped() {
        let mut f = steady();
        f.beacon(beacon(o(2), 2, 2, 300, 9_999));
        f.beacon(beacon(o(3), 2, 2, 400, 9_999));
        assert_eq!(f.w(1_000), Some(st(o(2), 300)));
    }

    #[test]
    fn queued_beacons_are_capped_per_origin() {
        let mut b = Buffer::default();
        for no in 1..=(MAX_QUEUED_BEACONS as u64 + 10) {
            b.record_beacon(&beacon(o(2), no, 100 + no, 50 + no, 40));
        }
        let q = &b.queued[&o(2)];
        assert_eq!(q.len(), MAX_QUEUED_BEACONS);
        assert_eq!(q.keys().next(), Some(&11), "the oldest are dropped");
    }

    #[test]
    fn stall_cap_bounds_the_frontier() {
        let mut f = steady();
        f.beacon(beacon(o(2), 2, 2, 300, 290));
        f.beacon(beacon(o(3), 2, 2, 310, 295));
        // hub2 excludes hub3 at 2, then readmits 3..=4, which m lacks.
        f.hold_event(exclude(o(2), 3, 100, o(3), 2));
        f.hold_event(Event {
            payload: Payload::Readmit {
                origin: o(3),
                from_seq: 3,
                to_seq: 4,
            },
            ..ev(o(2), 4, 200)
        });
        let cap = f.log.stall().expect("stalled").cap;
        assert!(cap < st(o(2), 200));
        // hub2's events are held up to 200, but nothing past the cap counts.
        assert_eq!(f.f(400), Some(cap));
    }

    #[test]
    fn compaction_drops_events_below_watermark() {
        let mut f = steady();
        let hash = f.log.hash();
        let w = f.w(100).expect("watermark");
        assert_eq!(w, st(o(3), 70));
        assert!(!f.inputs().uncounted_member());
        f.log.compact(w, false);
        assert_eq!(f.log.base_frontier(), w);
        // Every event is stamped below 70: all folded and dropped.
        assert_eq!(f.log.uncompacted_len(), 0);
        assert_eq!(f.log.archive_len(), 0);
        assert!(f.log.get(o(2), 1).is_none());
        assert!(f.log.contains(o(2), 2));
        assert_eq!(f.log.hash(), hash, "compaction keeps the state");
        // An event above W stays.
        f.hold(o(2), &[150]);
        f.beacon(beacon(o(2), 2, 3, 300, 120));
        f.beacon(beacon(o(3), 2, 2, 300, 290));
        let w = f.w(400).expect("watermark");
        assert_eq!(w, st(o(2), 120));
        f.log.compact(w, false);
        assert_eq!(f.log.uncompacted_len(), 1);
        assert!(f.log.get(o(2), 3).is_some());
    }

    #[test]
    fn last_stamp_falls_back_to_the_base_after_compaction() {
        let mut f = steady();
        f.log.compact(st(o(3), 70), false);
        // Without archive, (o2, 2) is base-only; term(o2) is then the base frontier at least.
        let inp = f.inputs();
        assert_eq!(inp.last_stamp(o(2)), Stamp::ZERO);
        assert_eq!(f.buffer.term(&inp, o(2)), st(o(2), 90), "promise");
    }

    #[test]
    fn unreachable_member_stalls_watermark() {
        let mut f = steady();
        f.unreachable(3);
        // hub3 is gone; hub2 keeps beaconing and creating events.
        f.hold(o(2), &[200, 300]);
        f.beacon(beacon(o(2), 2, 4, 400, 390));
        // Not excluded: hub3 stays counted, with its last usable frontier and its last term.
        assert_eq!(f.w(500), Some(st(o(3), 70)));
        f.beacon(beacon(o(2), 3, 4, 600, 590));
        assert_eq!(f.w(700), Some(st(o(3), 70)), "W does not move");
        assert!(!f.inputs().uncounted_member());
    }

    #[test]
    fn an_excluded_origin_stays_counted_while_its_events_below_the_cutoff_are_missing() {
        let mut f = steady();
        f.unreachable(3);
        // hub2 excluded hub3 at cutoff 4; m holds hub3 only up to 2, so hub3 stays counted.
        f.hold_event(exclude(o(2), 3, 100, o(3), 4));
        f.beacon(beacon(o(2), 2, 3, 400, 390));
        let (counted, _) = f.inputs().counted_origins();
        assert!(counted.contains(&o(3)));
        // It is still holding W back.
        assert_eq!(f.w(500), Some(st(o(3), 95)));
    }

    #[test]
    fn excluded_origin_stays_counted_until_contig_reaches_cutoff() {
        let mut f = steady();
        f.unreachable(3);
        f.hold_event(exclude(o(2), 3, 100, o(3), 4));
        f.beacon(beacon(o(2), 2, 3, 400, 390));
        // (o3, 3) is stamped 96: W must stay below it until m holds it.
        let w = f.w(500).expect("watermark");
        assert!(w < st(o(3), 96), "{w:?}");
        f.hold(o(3), &[96]);
        let w = f.w(500).expect("watermark");
        assert!(w < st(o(3), 97), "{w:?}");
        // At the cutoff hub3 is settled: uncounted, and hub3 (excluded, unreachable) is an
        // uncounted member, so compaction archives.
        f.hold(o(3), &[97]);
        let (counted, _) = f.inputs().counted_origins();
        assert!(!counted.contains(&o(3)));
        assert!(f.inputs().uncounted_member());
        assert_eq!(f.w(500), Some(st(o(2), 390)));
    }

    #[test]
    fn excluded_but_reachable_member_stays_counted() {
        let mut f = steady();
        f.hold_event(exclude(o(2), 3, 100, o(3), 2));
        f.beacon(beacon(o(2), 2, 3, 400, 390));
        // hub3's origin is excluded and settled, but hub3 is reachable: its frontier counts.
        assert!(!f.inputs().uncounted_member());
        assert_eq!(f.w(500), Some(st(o(3), 70)));
        f.unreachable(3);
        assert!(f.inputs().uncounted_member());
        assert_eq!(f.w(500), Some(st(o(2), 390)));
    }
}
