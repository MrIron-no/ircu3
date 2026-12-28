//! The P10 border in the node (p10-border.md,;: one configured border, no claims or epochs).
//!
//! **Submitting.** The border's irc layer translates P10 lines (crate `ircu3-p10`) and submits each batch as
//! `InjectOp::P10Ops`; the node checks it ([`Node::p10_payload`]) and creates one `Payload::P10Ops` event, which is
//! one atomic log position (p10-border.md §6). Refused (`Output::Refused` with a [`P10Refusal`] text) unless this server is the border member of the applied signed config's `p10` table and the
//! batch is within the caps. A refused batch never reaches the log, while the translator's mirror already holds it:
//! the border must then close its P10 link (and submit the `Squit` of our numeric once it may again), never retry the
//! batch alone.
//!
//! **Applied.** An own event is applied to the node's state when it is created (it is stamped above everything the
//! node holds), unless the node's own origin is fenced off; [`Node::p10_unapplied`] names the oldest batch of this
//! incarnation whose effect is not in [`Node::state`], so the outbound diff waits for it (a P10 user the state
//! does not hold yet would look removed and be killed).
//!
//! **Backpressure.** The backlog is the batches created and not yet acked by any peer nor timed out
//! ([`Node::p10_backlog`]). From [`P10_BACKLOG_HIGH`] on ([`Node::p10_backpressure`]) the border stops reading its P10
//! socket (TCP backpressure up to the peer's sendq, §6); at [`MAX_P10_BACKLOG`] the node refuses further batches.
//!
//! **Border loss.** Core removes the P10 side by itself on every node when the border restarts (`ServerRestarted`),
//! is cut off (`Partition`), or the signed config moves or drops the border (`NetworkConfig`). A P10 link that closes
//! while the border runs is the irc layer's to report: it submits `P10Op::Squit` of our own numeric.
//!
//! **Link gate.** At most one gateway may hold a live P10 link at any instant, which core alone cannot promise: an
//! isolated gateway keeps its TCP link until it acts, and a gateway that a new config replaced keeps it until it
//! applies that config. So the host opens, accepts and keeps a P10 link only while [`Node::p10_may_link`] holds:
//! - this server is the gateway the applied config names;
//! - its **hub lease** holds: a hub of its side confirmed it recently, the Hydra node lease over the hubs of the
//!   side ([`Node::hydra_lease_until`]). It lapses before any side without this server can apply a `Partition` that
//!   drops the P10 side there, so an isolated gateway closes its link (and squits its own numeric on its side) before
//!   the rest of the network drops the P10 side;
//! - the hub lease has **settled**: it has held without a lapse for `p10_lease_stable_ms` (gateway.toml
//!   `p10_lease_stable_secs`, 15 s by default; [`Node::note_hub_lease`]). Only liveness rests on this: on a path
//!   whose round trip is near what the lease tolerates, or that loses bursts of beacons, the lease can lapse and
//!   return every few seconds, and each return would otherwise be a relink, a `SQUIT` and a burst for both trees.
//!   A gateway starting up, or one whose lease just came back after a real outage, waits the same time;
//! - this incarnation has **caught up**: its local frontier is past its start, so its state holds every config
//!   signed before it started (a restarted gateway otherwise could link on a stale config);
//! - the **handoff fence** is passed: for every gateway a config moved the link away from that is still fenced
//!   (`P10State::previous_gateways`, one entry per gateway, so moves in quick succession fence each old gateway),
//!   that gateway's latest usable beacon, from this node's branch, reports a frontier at or past the event that moved
//!   the link away from it, so it has applied it and closed its link; or that gateway is outside this node's side
//!   and every other hub of the config, on the side, reports the same of itself, so no hub can confirm it under
//!   an older config. Core moves a gateway's fence on to the new incarnation when it restarts.
//!
//! **Lifting the fence.** A passed fence would otherwise stay in the state, and a later split that puts the old
//! gateway (or a hub) on the far side would close the gate again until the heal. Once the evidence for a fence is
//! lasting ([`Node::p10_fence`]: every other hub of the config is on the side and reports the move applied, and the
//! old gateway either reports it too or is outside the side), the gateway submits `P10HandoffDone` for it (tick
//! step 6a, [`Node::emit_p10_handoff_done`]), once per fence entry and branch; a restart, or a fence that comes back
//! with a `Merge`, gets it submitted again when the evidence holds on the new branch.

use std::collections::BTreeSet;

use ircu3_core::event::Payload;
use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{Incarnation, OriginId, ServerId, Time};
use ircu3_core::netconfig::NetRole;
use ircu3_core::p10::P10Op;
use serde::{Deserialize, Serialize};

use super::Node;
use crate::frame::BranchId;
use crate::io::Phase;

/// Most ops in one `InjectOp::P10Ops` batch (p10-border.md §4.1: the border flushes at 512 ops).
pub const MAX_P10_BATCH_OPS: usize = 512;
/// Largest postcard encoding of one batch's ops, in bytes (§4.1: the border flushes at 64 KiB).
pub const MAX_P10_BATCH_BYTES: usize = 64 * 1024;
/// Unacked batches from which the border should stop reading its P10 socket ([`Node::p10_backpressure`]).
pub const P10_BACKLOG_HIGH: usize = 64;
/// Unacked batches at which the node refuses further ones ([`P10Refusal::BacklogFull`]).
pub const MAX_P10_BACKLOG: usize = 256;

/// Why the node refused an `InjectOp::P10Ops` (`Output::Refused` carries its text).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum P10Refusal {
    /// The applied signed config has no `p10` table (or none applied yet).
    #[error("no p10 border configured")]
    NoBorder,
    /// The configured border is another member.
    #[error("not the p10 border")]
    NotBorder,
    /// This node's own origin is excluded: its events would not apply.
    #[error("excluded")]
    Excluded,
    #[error("empty p10 batch")]
    EmptyBatch,
    /// Over [`MAX_P10_BATCH_OPS`].
    #[error("too many p10 ops")]
    TooManyOps,
    /// Over [`MAX_P10_BATCH_BYTES`].
    #[error("p10 batch too large")]
    TooLarge,
    /// [`MAX_P10_BACKLOG`] batches await a peer's ack.
    #[error("p10 backlog full")]
    BacklogFull,
}

/// Whether this server may hold a P10 link now ([`Node::p10_link_gate`]). In JSON (`p10_link` in `GET /state` and
/// `GET /summary`) a snake_case string: `open`, `no_hub`, `handoff`, ...
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum P10LinkGate {
    /// The applied signed config has no `p10` table (or none applied yet).
    #[default]
    NoGateway,
    /// The config names another member as the P10 gateway.
    OtherGateway,
    /// No hub of this server's side confirms its hub lease.
    NoHub,
    /// The hub lease holds, but has not yet held without a lapse for `p10_lease_stable_ms`.
    LeaseSettling,
    /// This incarnation has not yet held every event stamped before it started (its local frontier is behind its
    /// start), so its state may predate a config that moved the link away.
    CatchingUp,
    /// The handoff fence holds: a previous gateway is not known to have closed its link.
    Handoff,
    /// This server may link.
    Open,
}

impl P10LinkGate {
    /// The reason a P10 link is refused or closed under this gate (`None` for [`P10LinkGate::Open`]).
    pub fn reason(self) -> Option<&'static str> {
        match self {
            P10LinkGate::NoGateway => Some("No P10 border configured"),
            P10LinkGate::OtherGateway => Some("P10 gateway moved"),
            P10LinkGate::NoHub => Some("No hub reachable"),
            P10LinkGate::LeaseSettling => Some("Waiting for the hub lease to settle"),
            P10LinkGate::CatchingUp => Some("Catching up with the mesh"),
            P10LinkGate::Handoff => Some("P10 gateway handoff in progress"),
            P10LinkGate::Open => None,
        }
    }
}

/// This node's own P10 batches by seq: those awaiting their first peer ack (the backlog) and those not applied to the
/// state yet. Part of the serialised node, so a hot reload keeps both.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(super) struct P10Book {
    unacked: BTreeSet<u64>,
    unapplied: BTreeSet<u64>,
    /// The handoff fence entries (old gateway origin, stamp) this incarnation submitted `P10HandoffDone` for, with
    /// the branch it was submitted on. Pruned to the entries still in the state.
    #[serde(default)]
    handoff_done: BTreeSet<(OriginId, Stamp, Option<BranchId>)>,
}

/// What the gateway knows of one handoff fence ([`Node::p10_fence`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct FenceCheck {
    /// The link gate passes this fence now.
    pub passed: bool,
    /// The evidence holds for good: the gateway may lift the fence (`P10HandoffDone`).
    pub lasting: bool,
}

/// `InjectOp::P10Ops`.
pub(super) fn is_p10_op(op: &crate::io::InjectOp) -> bool {
    matches!(op, crate::io::InjectOp::P10Ops { .. })
}

impl Node {
    /// The gateway member the applied signed config's `p10` table names (`P10Config::gateway`), which hosts the P10
    /// border, if any. The irc layer routes a remote query for a P10 server or user to it (`Input::Query { to }`,
    /// p10-border.md §4.5).
    pub fn p10_gateway(&self) -> Option<ServerId> {
        let state = self.log.state();
        state.network.as_ref()?.p10_gateway().map(|m| m.id)
    }

    /// This server is the gateway member that hosts the P10 border: it may link to P10 and submit `P10Ops`. Once it is not (a signed config moved
    /// or dropped the border, `Output::NetworkChanged`), its irc layer closes the P10 link; core has already dropped
    /// the P10 side.
    pub fn is_p10_gateway(&self) -> bool {
        self.p10_gateway() == Some(self.me.server)
    }

    /// This server may open, accept and keep a P10 link at `now` (module docs, "Link gate").
    pub fn p10_may_link(&self, now: Time) -> bool {
        self.p10_link_gate(now) == P10LinkGate::Open
    }

    /// [`Node::p10_may_link`] with the first condition that fails.
    pub fn p10_link_gate(&self, now: Time) -> P10LinkGate {
        match self.p10_gateway() {
            None => return P10LinkGate::NoGateway,
            Some(g) if g != self.me.server => return P10LinkGate::OtherGateway,
            Some(_) => {}
        }
        if !self
            .hydra_lease_until(now)
            .is_some_and(|until| now.mono_ns < until)
        {
            return P10LinkGate::NoHub;
        }
        let stable_ns = self.cfg.p10_lease_stable_ms.saturating_mul(1_000_000);
        if stable_ns > 0
            && !self
                .hub_lease_since
                .is_some_and(|since| now.mono_ns.saturating_sub(since) >= stable_ns)
        {
            return P10LinkGate::LeaseSettling;
        }
        // Caught up since this incarnation started: the local frontier (every event stamped at or below it is held)
        // is past the start (the incarnation is the start time in ms). A restarted gateway may otherwise link on a
        // state from before a config that moved the link away while it was down, after the fence on its old
        // incarnation was lifted.
        if !self
            .buffer
            .last_frontier
            .is_some_and(|f| f.wall_ms >= self.me.incarnation.0)
        {
            return P10LinkGate::CatchingUp;
        }
        if !self.p10_handoff_done() || self.p10_old_branch_leased(now) {
            return P10LinkGate::Handoff;
        }
        P10LinkGate::Open
    }

    /// A snapshot moved this node to another branch (`branch_moved_ns`) so recently that a gateway on the old branch
    /// may still hold a lease on its echoes from there: the lease, the margin and the longest back-off a server
    /// announces (its confirmations count from `base`, up to `(k - 1)` reachability timeouts after the echoed beacon,
    /// `lease.rs`). The handoff fence cannot see this: such a gateway is outside the side, and the hubs of the side
    /// that hold the move do not include this node. A `Partition` would have left the old branch no earlier than a
    /// reachability timeout and `partition_settle_ms` after the last echo, past the lease.
    fn p10_old_branch_leased(&self, now: Time) -> bool {
        let Some(moved) = self.branch_moved_ns else {
            return false;
        };
        let timeout_ns = self.cfg.reachability_timeout_ms.saturating_mul(1_000_000);
        let stretch = crate::mesh::stretch(
            self.cfg.beacon_idle_interval_ms,
            self.cfg.heartbeat_interval_ms,
        );
        let hold_ns = (self.cfg.hydra_lease_ms + crate::lease::HYDRA_LEASE_MARGIN_MS)
            .saturating_mul(1_000_000)
            .saturating_add(timeout_ns.saturating_mul(stretch.saturating_sub(1)));
        now.mono_ns < moved.saturating_add(hold_ns)
    }

    /// End of `handle`: on a gateway member, notes since when its hub lease has held without a lapse
    /// (`hub_lease_since`, the gate's [`P10LinkGate::LeaseSettling`]). The lease can only be extended by an input
    /// (an echo, a beacon, a state change), and every input ends here, so it lapsed in between exactly when this
    /// input comes at or after the end computed at the last one. Checked after every input rather than every tick,
    /// so a lapse shorter than a (possibly idle) beacon interval is not missed. Kept on every gateway member, not only
    /// the configured one, so a config that moves the link to a member whose lease has long held opens its gate at
    /// once (the handoff fence permitting).
    pub(super) fn note_hub_lease(&mut self) {
        let gateway_member = self
            .network
            .member_by_id(self.me.server)
            .is_some_and(|m| m.role == crate::config::Role::Gateway);
        if !gateway_member {
            self.hub_lease_since = None;
            return;
        }
        let now = self.now.mono_ns;
        match self
            .hydra_lease_until(self.now)
            .filter(|&until| now < until)
        {
            None => self.hub_lease_since = None,
            Some(until) => {
                if now >= self.hub_lease_until {
                    self.hub_lease_since = None;
                }
                self.hub_lease_since.get_or_insert(now);
                self.hub_lease_until = until;
            }
        }
    }

    /// The handoff fence is passed for every fenced previous gateway ([`Node::p10_fence`]).
    fn p10_handoff_done(&self) -> bool {
        self.log
            .state()
            .p10
            .fenced()
            .all(|(prev, stamp)| self.p10_fence(prev, stamp).passed)
    }

    /// The fence on `prev`, set by the event at `stamp`. It is **passed** in one of two ways:
    /// - it applied the move: its current origin (no older than the fenced incarnation), on this node's side, sent a
    ///   usable beacon from this node's branch whose frontier reached the event that moved the link away from it;
    /// - it is cut off and no hub can confirm it any more: it is outside this node's side, every other hub of the
    ///   config is on the side, and each of those hubs applied the move, shown the same way. Its lease then rests on
    ///   hubs that all hold the config naming another gateway, and any branch it shares with one of them holds that
    ///   config too. Being on the side is not enough for a hub: the side may still list a hub that is already gone
    ///   without the move, which can rejoin the old gateway and confirm its lease under the old config.
    ///
    /// The evidence is **lasting** when every other hub of the config is on the side and applied the move, and the
    /// old gateway applied it too or is outside the side. The first way alone is not: a hub that never got the move
    /// could later confirm a restarted old gateway on a branch without it, which the gate would notice (the old
    /// gateway leaves the side, the hub is missing) only while the fence is kept. Once every hub holds the move, any
    /// lease the old gateway gets again rests on a hub holding it, so its own state does too once it has caught up.
    ///
    /// A frontier reported from another branch says nothing about this one: the same config may not apply there.
    /// Nor does reaching the event's own stamp show it applied when a Merge of this branch took the event in: its
    /// effect is in the state only from the Merge on (`Log::applied_by`), and a server still waiting for that Merge's
    /// side states reports a frontier below the Merge, but possibly above the event.
    pub(super) fn p10_fence(&self, prev: OriginId, stamp: Stamp) -> FenceCheck {
        let state = self.log.state();
        let branch = self.log.branch_id();
        let due = self.log.applied_by(stamp);
        let applied = |server: ServerId, floor: Incarnation| {
            self.liveness
                .current_origin(server)
                .filter(|o| o.incarnation >= floor)
                .and_then(|o| self.buffer.usable_frontier(o))
                .is_some_and(|(frontier, theirs)| theirs == branch && frontier >= due)
        };
        let on_side = |server: ServerId| {
            state
                .side
                .as_ref()
                .is_none_or(|side| side.contains(&server))
        };
        let hubs_applied = || {
            state.network.as_ref().is_some_and(|config| {
                config
                    .members
                    .iter()
                    .filter(|m| m.role == NetRole::Hub && m.id != prev.server)
                    .all(|m| on_side(m.id) && applied(m.id, Incarnation(0)))
            })
        };
        if on_side(prev.server) {
            let closed = applied(prev.server, prev.incarnation);
            FenceCheck {
                passed: closed,
                lasting: closed && hubs_applied(),
            }
        } else {
            let hubs = hubs_applied();
            FenceCheck {
                passed: hubs,
                lasting: hubs,
            }
        }
    }

    /// Tick step 6a: the configured gateway submits `P10HandoffDone` for each fence whose evidence is lasting
    /// ([`Node::p10_fence`]), once per fence entry and branch. Only a Ready, non-halted node whose own origin is not
    /// excluded acts.
    pub(super) fn emit_p10_handoff_done(&mut self) {
        if self.phase != Phase::Ready
            || self.halted.is_some()
            || self.log.state().excluded.contains_key(&self.me)
            || !self.is_p10_gateway()
        {
            return;
        }
        let fences: Vec<(OriginId, Stamp)> = self.log.state().p10.fenced().collect();
        self.p10
            .handoff_done
            .retain(|(prev, stamp, _)| fences.contains(&(*prev, *stamp)));
        let branch = self.log.branch_id();
        for (prev, stamp) in fences {
            if self.p10.handoff_done.contains(&(prev, stamp, branch))
                || !self.p10_fence(prev, stamp).lasting
            {
                continue;
            }
            let payload = Payload::P10HandoffDone {
                gateway: prev.server,
                incarnation: prev.incarnation,
                stamp,
            };
            if self.create_event(payload, None, None) {
                self.p10.handoff_done.insert((prev, stamp, branch));
            }
        }
    }

    /// Own P10 batches awaiting their first peer ack (and not timed out).
    pub fn p10_backlog(&self) -> usize {
        self.p10.unacked.len()
    }

    /// The backlog reached [`P10_BACKLOG_HIGH`]: stop reading the P10 socket until it drops below.
    pub fn p10_backpressure(&self) -> bool {
        self.p10_backlog() >= P10_BACKLOG_HIGH
    }

    /// The seq of the oldest own P10 batch (of this incarnation) whose effect is not in the state; `None` when every
    /// one is applied, which is when the border may diff the state against its mirror.
    pub fn p10_unapplied(&self) -> Option<u64> {
        self.p10
            .unapplied
            .iter()
            .copied()
            .find(|&seq| !self.log.is_applied(self.me, seq))
    }

    /// Own event `seq` (a P10 batch's, from its `Output::Created`) is applied to the state.
    pub fn p10_applied(&self, seq: u64) -> bool {
        self.log.is_applied(self.me, seq)
    }

    /// The `P10Ops` payload of a batch, checked as the module docs say.
    pub(super) fn p10_payload(&self, ops: Vec<P10Op>) -> Result<Payload, P10Refusal> {
        let state = self.log.state();
        let border = state
            .network
            .as_ref()
            .and_then(|n| n.p10_gateway())
            .ok_or(P10Refusal::NoBorder)?;
        if border.id != self.me.server {
            return Err(P10Refusal::NotBorder);
        }
        if state.excluded.contains_key(&self.me) {
            return Err(P10Refusal::Excluded);
        }
        if ops.is_empty() {
            return Err(P10Refusal::EmptyBatch);
        }
        if ops.len() > MAX_P10_BATCH_OPS {
            return Err(P10Refusal::TooManyOps);
        }
        let bytes = postcard::to_allocvec(&ops).map_or(usize::MAX, |b| b.len());
        if bytes > MAX_P10_BATCH_BYTES {
            return Err(P10Refusal::TooLarge);
        }
        if self.p10.unacked.len() >= MAX_P10_BACKLOG {
            return Err(P10Refusal::BacklogFull);
        }
        Ok(Payload::P10Ops { ops })
    }

    /// Own P10 batch `seq` was just created: it is in the backlog, and among the unapplied if its effect is not in
    /// the state.
    pub(super) fn p10_created(&mut self, seq: u64) {
        self.p10.unacked.insert(seq);
        if !self.log.is_applied(self.me, seq) {
            self.p10.unapplied.insert(seq);
        }
    }

    /// Own event `seq` got its first peer ack or its ack timeout: out of the backlog.
    pub(super) fn p10_settled(&mut self, seq: u64) {
        self.p10.unacked.remove(&seq);
    }

    /// End of `handle` after a state change: forgets the unapplied batches that are applied now.
    pub(super) fn p10_prune_applied(&mut self) {
        if self.p10.unapplied.is_empty() {
            return;
        }
        let (log, me) = (&self.log, self.me);
        self.p10.unapplied.retain(|&seq| !log.is_applied(me, seq));
    }
}
