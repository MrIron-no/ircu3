//! Incoming events: plausibility and incarnation checks, re-acks, and ingest into the log (with the rule-R
//! history rebuild on a base conflict).

use std::collections::BTreeSet;

use ircu3_core::event::{Event, Payload};
use ircu3_core::ids::{Incarnation, OriginId, ServerId};
use ircu3_core::log::InsertOutcome;
use serde::{Deserialize, Serialize};

use crate::delivery::Offer;
use crate::frame::{Ack, BranchId, Frame};
use crate::io::{LinkId, Phase};

use super::{MAX_FUTURE_SKEW_MS, MAX_UNCONFIRMED_INCARNATIONS, Node};

/// A split-off server's tail: the events of an origin that came after its own
/// `Partition` leaving this node out (and no other server of this node's branch side), while this node's branch still
/// has the origin's server. On this branch that `Partition` is inert, so they would apply here, although the origin
/// made them on its own branch: a cut-off Hydra owner's `QUIT` of the primary it killed `ISOLATED` (hydra.md "Owner-uplink domain")
/// ended the session on the standby's side before (or instead of) that side's own `Partition` promoting it (campaign
/// `flap_owner_*`). They are held back from the log (not acked, but forwarded at once), and the server is not visible
/// meanwhile (`branch_gate`: it is on another branch), so this branch partitions it off within `partition_settle_ms`.
/// The hold ends when this node's branch changes (its own `Partition` without the server makes them foreign, a
/// `Merge` places them) or after `split_tail_hold_ns`; then they go to the log in order as if they had just arrived.
/// Holding back only delays them, as a slow link would: placement is unchanged.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct SplitTail {
    /// The seq of the origin's `Partition`: its events above it are held.
    after: u64,
    /// This node's branch when the `Partition` was taken.
    branch: Option<BranchId>,
    /// When the `Partition` was taken (monotonic ns).
    since_mono_ns: u64,
    /// The held events in seq order, with the link each arrived on.
    held: Vec<(Event, Option<LinkId>)>,
}

impl Node {
    pub(super) fn on_event(&mut self, from: LinkId, ev: Event) {
        // A former member's events are still taken: its Exclude decides where they go.
        if !self.known_servers.contains(&ev.origin.server) {
            self.unknown_origin(from);
            return;
        }
        if ev.stamp.origin() != ev.origin {
            self.close(from, "stamp origin mismatch".into());
            return;
        }
        if ev.stamp.wall_ms > self.now.wall_ms.saturating_add(MAX_FUTURE_SKEW_MS) {
            self.close(from, "stamp too far in future".into());
            return;
        }
        if self.implausible(ev.origin, ev.stamp.wall_ms) {
            self.close(from, "implausible incarnation".into());
            return;
        }
        // Echoes of events we created are ordinary duplicates below; a higher seq was never ours.
        if ev.origin == self.me && ev.seq >= self.own.next_seq {
            self.counters.forged_own_dropped += 1;
            return;
        }
        if ev.seq == 1 && !self.incarnation_slot_free(ev.origin) {
            self.counters.incarnations_dropped += 1;
            return;
        }
        // M1: a peer must not get a fresh pending allowance per made-up incarnation.
        let current = self
            .liveness
            .current_origin(ev.origin.server)
            .map(|o| o.incarnation);
        if !self.delivery.admits(&ev, current) {
            self.counters.pending_dropped += 1;
            return;
        }
        self.hlc.observe(&ev.stamp);
        let (origin, seq) = (ev.origin, ev.seq);
        // A Merge usually comes from another branch, whose split-era events are never fetched, so it
        // would wait behind that gap for good. It goes to the log at once (and on to the peers); delivery keeps
        // its copy, released as a duplicate once the Merge's subsumed range is skipped.
        let merge = matches!(ev.payload, Payload::Merge { .. }).then(|| ev.clone());
        match self.delivery.offer(ev, from) {
            Offer::LinkOverflow => self.close(from, "pending buffer overflow".into()),
            Offer::Duplicate => {
                self.counters.duplicates_dropped += 1;
                self.reack_to_origin(from, origin, seq);
            }
            Offer::Pending { stored } => {
                // A stored event only needs the gap before it; one dropped because the pending
                // buffer is full is wanted itself.
                let upto = if stored { seq - 1 } else { seq };
                self.want_events(origin, upto, Some(from));
                if let Some(m) = merge
                    && !self.log.contains(origin, seq)
                {
                    self.ingest(m, Some(from));
                }
            }
            // The "accepted contiguously" point (design C16): each event is released in seq
            // order, after all of its origin's predecessors.
            Offer::Accepted(list) => {
                for (e, link) in list {
                    self.ingest(e, Some(link));
                }
            }
            // H1: an origin's stamps strictly increase with seq. The events released
            // before the offender are ingested; the offender is discarded and its link closed
            // first, so nothing more is forwarded to it.
            Offer::Violation { link, accepted } => {
                self.close(link, "non-monotonic stamp".into());
                for (e, l) in accepted {
                    self.ingest(e, Some(l));
                }
            }
        }
        self.maybe_finish_join();
    }

    /// Lost-ack recovery: the origin itself sent us an event we already hold contiguously. It
    /// re-sends an event only when it does not know we hold it (Hello replay after a relink,
    /// racing the copy we got from another neighbour), so the ack it was waiting for may never
    /// have reached it: either it went to another neighbour (we accepted the event from there)
    /// or it was lost with a link. Ack it again on the origin's own link, so the origin can
    /// confirm. Duplicates from other peers, and events only waiting in the pending buffer, are
    /// not acked; repeated acks are ignored by the origin. An event foreign on this
    /// branch is acked once a `Merge` places it here, as on its first arrival (`ingest_now`).
    fn reack_to_origin(&mut self, from: LinkId, origin: OriginId, seq: u64) {
        let from_origin = self
            .links
            .get(&from)
            .is_some_and(|l| l.peer == origin.server);
        if from_origin && seq <= self.delivery.contig(origin) && !self.in_split_tail(origin, seq) {
            if self.is_foreign(origin, seq) {
                self.defer_foreign_ack(origin, seq);
            } else {
                self.send(from, &Frame::Ack(Ack { origin, seq }));
            }
        }
    }

    /// Whether `origin`'s event `seq` is foreign on this node's branch: of another branch, applied here only if a
    /// later `Merge` places it.
    fn is_foreign(&self, origin: OriginId, seq: u64) -> bool {
        self.log.foreign_above(origin).is_some_and(|n| seq > n)
    }

    /// An incarnation is its server's start time in ms (`ircd`: unix ms at start; the sim: its
    /// skewed wall clock at boot), and its stamps never go below it (`Node::new`). An origin
    /// whose incarnation is above the stamp it came with, or above this node's wall clock plus
    /// `MAX_FUTURE_SKEW_MS`, is implausible: events, beacons and messages of it close their
    /// link. Bounds the incarnations a relaying peer can make up.
    pub(super) fn implausible(&self, origin: OriginId, stamp_wall_ms: u64) -> bool {
        origin.incarnation.0 > stamp_wall_ms
            || origin.incarnation.0 > self.now.wall_ms.saturating_add(MAX_FUTURE_SKEW_MS)
    }

    /// The highest incarnation named by the Hello of an established direct link to `server`:
    /// while one exists, no relayed event raises `server` above it (H1).
    pub(super) fn hello_pin(&self, server: ServerId) -> Option<Incarnation> {
        self.links
            .values()
            .filter(|l| l.peer == server)
            .filter_map(|l| l.hello.as_ref().map(|h| h.incarnation))
            .max()
    }

    /// M1: may seq 1 of `origin` be accepted? Yes for an origin already holding events, and for
    /// an incarnation at or below its server's self-confirmed one (this node's own for itself);
    /// otherwise only while fewer than `MAX_UNCONFIRMED_INCARNATIONS` other origins of the
    /// server above that one (any, with none confirmed) hold accepted events and are not
    /// excluded or dead (below the state's `restarted` entry of the server: an applied
    /// `ServerRestarted` for them). Each accepted origin stays in the log for good.
    ///
    /// Dead incarnations do not take a slot: a Merge of two or more sides empties `excluded`
    ///, and a node that has no link to the
    /// server (so no confirmation) and already excluded nothing itself could otherwise drop seq 1
    /// of a server's third incarnation for good, while the Excludes it waits for are that very
    /// incarnation's events.
    fn incarnation_slot_free(&self, origin: OriginId) -> bool {
        if self.delivery.contig(origin) > 0 {
            return true;
        }
        let confirmed = if origin.server == self.me.server {
            Some(self.me.incarnation)
        } else {
            self.liveness
                .confirmed_origin(origin.server)
                .map(|o| o.incarnation)
        };
        let unconfirmed = |i: Incarnation| confirmed.is_none_or(|c| i > c);
        if !unconfirmed(origin.incarnation) {
            return true;
        }
        let excluded = &self.log.state().excluded;
        let restarted = self.log.state().restarted.get(&origin.server).copied();
        let dead = |i: Incarnation| restarted.is_some_and(|r| i < r);
        let of_server = |incarnation| OriginId {
            server: origin.server,
            incarnation,
        };
        let held = self
            .delivery
            .seq_vector()
            .range(of_server(Incarnation(0))..=of_server(Incarnation(u64::MAX)))
            .filter(|&(o, &seq)| {
                seq > 0
                    && unconfirmed(o.incarnation)
                    && !excluded.contains_key(o)
                    && !dead(o.incarnation)
            })
            .count();
        held < MAX_UNCONFIRMED_INCARNATIONS
    }

    /// Stores a contiguously accepted foreign event and forwards it (`ingest`), unless it belongs to a
    /// split-off server's tail ([`SplitTail`]), which is forwarded and held back.
    pub(super) fn ingest(&mut self, e: Event, from: Option<LinkId>) {
        if self.hold_split_tail(&e, from) {
            return;
        }
        self.ingest_now(e, from, true);
        self.release_split_tails();
    }

    /// The split-off server's tail `e` belongs to, if it is still held: whether `e` was held back (and forwarded).
    /// A `Merge` is never held (it goes to the log out of its origin's order anyway, `on_event`).
    fn hold_split_tail(&mut self, e: &Event, from: Option<LinkId>) -> bool {
        if matches!(e.payload, Payload::Merge { .. }) {
            return false;
        }
        let holds = self
            .split_tails
            .get(&e.origin)
            .is_some_and(|t| e.seq > t.after && self.split_tail_holds(t));
        if !holds {
            return false;
        }
        if let Some(t) = self.split_tails.get_mut(&e.origin) {
            t.held.push((e.clone(), from));
        }
        self.counters.split_tail_deferred += 1;
        self.broadcast(&Frame::Event(e.clone()), from);
        true
    }

    /// Whether the tail of `origin` is still held back: this node's branch is the one the hold was taken on and the
    /// hold has not run out.
    fn split_tail_holds(&self, t: &SplitTail) -> bool {
        t.branch == self.log.branch_id()
            && self.now.mono_ns.saturating_sub(t.since_mono_ns) < self.split_tail_hold_ns()
    }

    /// The longest a tail is held back, a safety bound: with the server not visible this branch partitions it off
    /// within `partition_settle_ms` (a heal's group still on the never-partitioned branch too, before its `Merge`).
    fn split_tail_hold_ns(&self) -> u64 {
        self.cfg
            .reachability_timeout_ms
            .saturating_add(self.cfg.partition_settle_ms)
            .saturating_add(self.cfg.merge_settle_ms)
            .saturating_mul(1_000_000)
    }

    /// The servers whose tail this node holds back: not visible (`branch_gate`), as a server of another branch.
    pub(super) fn split_off_servers(&self) -> BTreeSet<ServerId> {
        self.split_tails
            .iter()
            .filter(|(_, t)| self.split_tail_holds(t))
            .map(|(o, _)| o.server)
            .collect()
    }

    /// A `Partition` of `e.origin`'s own that leaves this node out, placed on this branch (inert here) while the
    /// server is still in this branch's side, and that takes no other server of this branch's side along: its origin's
    /// later events are held back from now on. Every node of this branch then holds them alike, so its own
    /// `Partition` without the server finds them applied nowhere on it. (Where the `Partition` takes others of this
    /// side along, those follow it and apply the events; a hold here would only make this branch's cut disagree with
    /// theirs.) Only a live split counts: a Ready node (a joining one replays history, where a later `Merge` took the
    /// server back), and a `Partition` emitted on this branch: stamped after this branch's own fence (an older one is
    /// history the branch already went past) and with a cut that covers it. A `Partition` whose cut leaves that fence
    /// out was emitted on an ancestor branch, concurrently with the fence (such as a growth checkpoint): it is stale,
    /// inert on this branch at every node, its emitter's included once it holds the fence (split-semantics.md, "Stale
    /// Partitions"), so the origin's later events are this branch's and every other node applies them. Held back here
    /// alone, the server is not visible to this node only, nobody partitions it off, and once the hold runs out the
    /// events come below a base the others' frontiers moved past.
    fn note_split_tail(&mut self, e: &Event) {
        let Payload::Partition { side, cut } = &e.payload else {
            return;
        };
        if self.phase != Phase::Ready {
            return;
        }
        if let Some((origin, seq)) = self.log.branch_id()
            && (cut.get(&origin).is_none_or(|c| *c < seq)
                || self
                    .log
                    .get(origin, seq)
                    .is_none_or(|fence| fence.stamp >= e.stamp))
        {
            return;
        }
        let side_now = self.side_now();
        if !side.contains(&e.origin.server)
            || side.contains(&self.me.server)
            || side
                .iter()
                .filter(|s| side_now.contains(s))
                .ne([&e.origin.server])
        {
            return;
        }
        let tail = SplitTail {
            after: e.seq,
            branch: self.log.branch_id(),
            since_mono_ns: self.now.mono_ns,
            held: Vec::new(),
        };
        self.split_tails.entry(e.origin).or_insert(tail);
    }

    /// Hands every tail that is no longer held to the log, in seq order (each event as if it had just arrived; it
    /// was forwarded when it came). Also at every tick, for the hold bound.
    pub(super) fn release_split_tails(&mut self) {
        loop {
            let done: Vec<OriginId> = self
                .split_tails
                .iter()
                .filter(|(_, t)| !self.split_tail_holds(t))
                .map(|(o, _)| *o)
                .collect();
            if done.is_empty() {
                return;
            }
            for origin in done {
                let Some(t) = self.split_tails.remove(&origin) else {
                    continue;
                };
                for (e, link) in t.held {
                    self.ingest_now(e, link, false);
                }
            }
        }
    }

    /// The contiguous seqs the watermark may count as held (`Buffer`): delivery's, but an origin whose
    /// split-off tail is held back only up to its `Partition`. The held events are not in the log, and this node's
    /// own `Partition` without the server will leave them out of its cut (`held_seq_vector`): its frontier must not
    /// vouch for them. Counted (and the origin's beacon promises with them), the frontier passed them, a node of this
    /// branch that held them in its log folded them, and the `Partition` then contradicted its base (`adoptions`).
    pub(super) fn frontier_contig(
        &self,
    ) -> std::borrow::Cow<'_, std::collections::BTreeMap<OriginId, u64>> {
        let contig = self.delivery.seq_vector();
        if !self
            .split_tails
            .iter()
            .any(|(o, t)| self.split_tail_holds(t) && contig.get(o).is_some_and(|c| *c > t.after))
        {
            return std::borrow::Cow::Borrowed(contig);
        }
        let mut capped = contig.clone();
        for (o, t) in &self.split_tails {
            if self.split_tail_holds(t)
                && let Some(c) = capped.get_mut(o)
            {
                *c = (*c).min(t.after);
            }
        }
        std::borrow::Cow::Owned(capped)
    }

    /// Whether `origin`'s event `seq` is held back in its split-off tail.
    fn in_split_tail(&self, origin: OriginId, seq: u64) -> bool {
        self.split_tails
            .get(&origin)
            .is_some_and(|t| t.held.iter().any(|(e, _)| e.seq == seq))
    }

    /// `ingest` without the tail hold; `forward` = broadcast it (a released tail event was forwarded when it came).
    fn ingest_now(&mut self, e: Event, from: Option<LinkId>, forward: bool) {
        // The outcome decides whether the event is forwarded at all, so it is checked first.
        let outcome = self.log_insert(&e);
        // An event of another branch is held and forwarded but not acked while it is foreign:
        // the ack confirms an event to its origin, and only a branch that applies it may.
        let foreign = outcome == InsertOutcome::Foreign;
        let held = match outcome {
            InsertOutcome::Applied
            | InsertOutcome::Rewound { .. }
            // Covered by the compacted base: nothing to do.
            | InsertOutcome::Duplicate
            // Placed behind a Readmit that still waits for events; applied once they arrive.
            | InsertOutcome::Held
            // Quarantined until a Readmit covers it.
            | InsertOutcome::Unplaced
            // Of another branch, held aside (bounded).
            | InsertOutcome::Foreign => true,
            // Not inserted: the event contradicts the compacted base. Rule R (design
            // §7.10.10): the log is rebuilt from genesis over the full history and the event,
            // which holds it.
            InsertOutcome::BelowBase | InsertOutcome::BaseConflict { .. } => {
                self.recover_from_conflict(e.clone(), from)
            }
            // Not inserted: another event holds its key (equal stamps, never produced by a
            // correct origin). A protocol violation by the sender: close the source link and do
            // not forward. Delivery's contig already counts the event; replay serves it as a gap
            // (`Log::get` is `None`), like a compacted event.
            InsertOutcome::KeyCollision => {
                if let Some(link) = from {
                    self.close(link, "key collision".into());
                }
                false
            }
        };
        // An event of another branch counts as well. Its incarnation runs there, and its beacons must count
        // here so the heal can see that branch: a server that restarted and partitioned alone has no applied event on
        // any other branch until the Merge, which needs it reachable (sim scenario kill_leaf_under_load_then_restart).
        if foreign || self.log.is_applied(e.origin, e.seq) {
            // An applied event of a newer incarnation is what makes it current (beacons cannot);
            // only the server's own `ServerRestarted` from it also confirms it (H1).
            let (server, incarnation) = (e.origin.server, e.origin.incarnation);
            let pin = self.hello_pin(server);
            let own_restart = matches!(e.payload,
                Payload::ServerRestarted { server: s, old_incarnation }
                    if s == server && old_incarnation < incarnation);
            if own_restart {
                self.liveness.note_own_restart(server, incarnation, pin);
            } else {
                self.liveness.note_applied(server, incarnation, pin);
            }
        }
        if matches!(
            outcome,
            InsertOutcome::Applied | InsertOutcome::Rewound { .. }
        ) {
            self.note_split_tail(&e);
        }
        if let Payload::Merge { sides } = &e.payload
            && e.origin.server != self.me.server
            && matches!(
                outcome,
                InsertOutcome::Applied
                    | InsertOutcome::Rewound { .. }
                    | InsertOutcome::Held
                    | InsertOutcome::Unplaced
            )
        {
            self.confirm_merged(sides);
        }
        if held {
            // Ack it to the link it arrived on (design C16), if that link is still open, and
            // forward it. A foreign event from its origin is acked once a `Merge` places it on
            // this branch.
            if let Some(link) = from.filter(|l| self.links.contains_key(l)) {
                if !foreign {
                    let ack = Frame::Ack(Ack {
                        origin: e.origin,
                        seq: e.seq,
                    });
                    self.send(link, &ack);
                } else if self.links[&link].peer == e.origin.server {
                    self.defer_foreign_ack(e.origin, e.seq);
                }
            }
            if forward {
                self.broadcast(&Frame::Event(e), from);
            }
        }
        self.check_halt();
        // Design §7.4: a stall or a foreign cutoff may now wait for events.
        self.want_missing();
    }

    /// `e` contradicts the compacted base (`BelowBase` / `BaseConflict`). Rule R (design
    /// §7.10.10): rebuild the log from genesis over the full history and `e`; true = `e` is
    /// held now. An adopting node (dormant fallback) only keeps `e` for the re-entry, and if the
    /// rebuild fails the node falls back to adopting a snapshot, preferring the peer that sent
    /// `e`.
    fn recover_from_conflict(&mut self, e: Event, from: Option<LinkId>) -> bool {
        if self.phase != Phase::Adopting && self.rebuild_from_history(Some(e.clone())) {
            return true;
        }
        self.rebase.reject(e, self.cfg.replay_buffer_max_events);
        let prefer = from.and_then(|l| self.links.get(&l)).map(|l| l.peer);
        self.enter_adopting(prefer);
        false
    }
}
