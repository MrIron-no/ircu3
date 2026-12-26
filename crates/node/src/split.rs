//! Split bookkeeping (split-semantics.md §4 Node): when to emit a `Partition`, when and with
//! which side states to emit a `Merge`, and the side-state (blob) transfer.
//!
//! `Split` is pure bookkeeping; `node/heal.rs` feeds it the node's view and turns its answers into events and
//! frames.
//!
//! - **Partition.** The candidate side is the branch side (all members while the node never partitioned) less
//!   every server that has been out of the visible set for `partition_settle_ms` (or most of a short window,
//!   [`Split::partition_due`]). When it is a strict subset of the branch side, its leader, the lowest server in it,
//!   emits `Partition { side: candidate, cut: held_seq_vector }`, at most once per (branch, side).
//! - **Branches.** Every node reports its branch (`Log::branch_id`) in its Hello and beacons. The reachable
//!   servers grouped by reported branch are the *groups*; two or more groups that stay the same for
//!   `merge_settle_ms` are a heal, or longer while heal damping holds one of their servers
//!   ([`Split::heal_hold_ms`]).
//! - **Netsplit.** The servers a `Partition` cut off stay soft (their users shown) until the branch leader names
//!   them in a `Netsplit`: once this node has not heard them for twice `ping_freq`, or at once for a server that
//!   said it shuts down ([`Split::note_bye`]).
//! - **Offers.** The producer of a group, its lowest server, takes its own state as the group's side state: a
//!   `SideRef` with the branch side, the applied cut (`Log::applied_seq_vector`), the log's highest stamp and the
//!   blob hash, advertised in its beacons. While the offer stands its local frontier is capped at the frontier it
//!   had when it took the blob, so no post-cut event folds before the Merge arrives. The offer
//!   ends when the branch changes, when a held Merge references it, or after `offer_ttl` (the cap is released;
//!   the blob is kept for late fetches). A group that never partitioned has no branch a Merge can name: its
//!   producer partitions it to the group first.
//! - **Merge.** The leader, the lowest server of all groups, emits `Merge` with one `SideRef` per group once it
//!   holds an offer for every group, at most once per set of offers (a new set only after `offer_ttl`), and only
//!   once every server of the groups (the leader included) holds every side state it names, as their beacons report
//!   (`held`): a Merge never names a side state only its producer holds, which a crash of that producer would lose
//!   for good. Every node therefore fetches the side states on offer by the
//!   servers it can reach while a heal is under way (*prefetch*), and keeps them: every one still on offer, and
//!   up to `PREFETCHED_BLOBS` that no longer are.
//! - **Checkpoints**. The leader of a branch (its lowest server, with every server of the side
//!   visible and no heal under way) emits a single-side `Merge` of its own state once the branch is
//!   `checkpoint_interval_ms` old, once the log and archive hold `checkpoint_max_events`, or at once when reachable
//!   servers outside the side report this branch (they joined it by snapshot: the checkpoint's side takes them
//!   in). Once final it is a prune horizon (`Log::horizon`). At most one per branch per retry time.
//! - **Blobs.** A node whose log stalls on a Merge fetches the missing side states by hash from its peers, one
//!   request at a time over kind 6/7 frames (`SnapshotRequest::blob`), trying each established link in turn; a
//!   peer that does not hold the blob answers with an empty chunk (`total` 0). A hash whose links all failed waits
//!   for the next round (the next tick), so a side state nobody reachable holds does not keep the links busy; a
//!   tick in the middle of a sweep does not restart it.

use std::collections::{BTreeMap, BTreeSet};

use ircu3_core::event::{OrderKey, SideRef};
use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{Incarnation, OriginId, ServerId};
use ircu3_core::merge::SideState;
use serde::{Deserialize, Serialize};

use crate::frame::{BranchId, SideOffer, SnapshotChunk};
use crate::io::LinkId;

/// Reachable servers grouped by the branch they report (`None`: never partitioned).
pub(crate) type Groups = BTreeMap<Option<BranchId>, BTreeSet<ServerId>>;

/// Side states offered by this node kept for late fetches after their offer ended.
pub(crate) const KEPT_BLOBS: usize = 4;

/// Side states fetched ahead of a Merge that this node keeps once they are no longer on offer (`Split::keep_prefetched`).
/// Those still on offer are kept whatever their number: one per reachable server at most.
pub const PREFETCHED_BLOBS: usize = 8;

/// Request ids of blob fetches have this bit set, so they never match a snapshot fetch on the same link.
pub(crate) const BLOB_REQUEST_BIT: u64 = 1 << 63;

/// Heal damping: the hold before merging a server's group back after the second `Partition` in
/// [`HEAL_DAMP_FORGET_MS`] that cut it off; each further one doubles it, up to `ping_freq`.
pub const HEAL_DAMP_BASE_MS: u64 = 15_000;
/// Heal damping: a server no `Partition` cut off for this long starts afresh.
pub const HEAL_DAMP_FORGET_MS: u64 = 900_000;

/// Partition onset: how far back the time a server spent out of the visible set is summed
/// ([`Split::partition_due`]), in reachability timeouts plus partition settle times.
const ONSET_WINDOW_FACTOR: u64 = 2;

/// What a server last reported about its branch (its Hello, or a beacon of its current origin).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Report {
    incarnation: Incarnation,
    branch: Option<BranchId>,
    /// Its side state on offer (beacons only).
    offer: Option<SideOffer>,
    /// Side states on offer it holds (beacons only).
    #[serde(default)]
    held: BTreeSet<[u8; 32]>,
    /// Monotonic time this node first heard `offer` (0 with none).
    #[serde(default)]
    offer_heard_ns: u64,
}

/// This node's own side state on offer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct OwnOffer {
    pub(crate) offer: SideOffer,
    pub(crate) blob: SideState,
    /// The local frontier when the blob was taken: the frontier stays at or below it while the offer stands.
    pub(crate) cap: Stamp,
    /// Monotonic time the offer was made.
    pub(crate) at_ns: u64,
}

/// A blob fetch in flight.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct BlobFetch {
    hash: [u8; 32],
    link: LinkId,
    request_id: u64,
    #[serde(with = "serde_bytes")]
    data: Vec<u8>,
    next_index: u32,
    total: Option<u32>,
    /// Monotonic time after which the fetch counts as failed.
    deadline_ns: u64,
}

/// Result of [`Split::on_chunk`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BlobChunk {
    /// Not for the blob fetch in flight.
    Ignored,
    /// More chunks follow.
    Partial,
    /// The peer does not hold the blob, or the transfer broke: the next link is tried.
    Failed,
    /// The whole side state, checked against the hash it was asked for.
    Complete(Box<SideState>),
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Split {
    /// Partitions this node created, as (branch it was on, side).
    partitions_sent: BTreeSet<(Option<BranchId>, BTreeSet<ServerId>)>,
    reports: BTreeMap<ServerId, Report>,
    /// Groups (with two or more branches) and the monotonic time they were first seen like this.
    diverged: Option<(Groups, u64)>,
    own: Option<OwnOffer>,
    /// Side states this node offered, newest last, at most `KEPT_BLOBS`.
    kept: Vec<SideState>,
    /// Hashes of the last Merge this node created, and when.
    merge_sent: Option<(Vec<[u8; 32]>, u64)>,
    fetch: Option<BlobFetch>,
    /// Per hash, the links that failed it this round (`new_round`). (Handover formats before it had a `tried` set of
    /// links for the one hash fetched; it is ignored on decode, so the restored node tries every link again.)
    #[serde(default)]
    tried_by_hash: BTreeMap<[u8; 32], BTreeSet<LinkId>>,
    /// Side states on offer by others, fetched ahead of a Merge, newest last (`Split::keep_prefetched`).
    #[serde(default)]
    prefetched: Vec<SideState>,
    /// The stalled Merge and applied vector at which this node last compared its own state with the missing side
    /// states (`Split::own_state_unchecked`).
    #[serde(default)]
    own_state_checked: Option<(OrderKey, BTreeMap<OriginId, u64>)>,
    next_request_id: u64,
    /// Branch this bookkeeping is about: everything above resets when it changes.
    branch: Option<BranchId>,
    /// Per origin, the seq delivery skipped to over a Merge's subsumed range (re-wanted if that Merge turns inert).
    skipped: BTreeMap<OriginId, u64>,
    /// Branch side at the last visibility recompute.
    last_side: Option<BTreeSet<ServerId>>,
    /// Monotonic time the current branch was first ticked on (`None` until then).
    #[serde(default)]
    branch_since_ns: Option<u64>,
    /// Monotonic time this node last created a checkpoint on the current branch.
    #[serde(default)]
    checkpoint_sent_ns: Option<u64>,
    /// Monotonic time since which this node has been stranded on the current branch (`Split::stranded_for`).
    #[serde(default)]
    stranded_since_ns: Option<u64>,
    /// The servers of the `Netsplit`s this node created on its current branch, each with the monotonic time it did.
    #[serde(default)]
    netsplit_sent_at: Vec<(BTreeSet<ServerId>, u64)>,
    /// Per server of the soft split: the monotonic time this node first saw it there. A soft server this node
    /// never heard counts as silent from then (`Node::netsplit_in_ms`).
    #[serde(default)]
    soft_seen: BTreeMap<ServerId, u64>,
    /// Servers that said they shut down (`Frame::Bye` "shutdown") on a link to this node, with the incarnation
    /// that did: their soft split ends at once (`Node::emit_netsplit`).
    #[serde(default)]
    byes: BTreeMap<ServerId, Incarnation>,
    /// Heal damping: per server, the incarnation that was cut off, how many `Partition`s cut it off within
    /// [`HEAL_DAMP_FORGET_MS`] of each other, and the monotonic time of the last one.
    #[serde(default)]
    cut_offs: BTreeMap<ServerId, (Option<Incarnation>, u32, u64)>,
    /// Partition onset: per server of the branch side, when it was out of the visible set lately.
    #[serde(default)]
    out: BTreeMap<ServerId, OutTrack>,
    /// Heal damping for failed heals ([`Split::note_failed_heal`]): how many failed within
    /// [`HEAL_DAMP_FORGET_MS`] of each other, and the monotonic time of the last one.
    #[serde(default)]
    failed_heals: Option<(u32, u64)>,
    /// The branch side the divergence timer was started under ([`Split::note_branch_side`]).
    #[serde(default)]
    timer_side: Option<BTreeSet<ServerId>>,
    /// Heal damping: the servers in reach while the groups stand apart, and since when they did; a branch side that
    /// only shrinks leaves it running ([`Split::note_branch_side`]).
    #[serde(default)]
    apart: Option<(BTreeSet<ServerId>, u64)>,
}

/// When a server was out of the visible set within the onset window ([`Split::partition_due`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct OutTrack {
    /// Out since this monotonic time (`None`: visible now).
    since: Option<u64>,
    /// Earlier times out, as (from, to), oldest first; only those that end within the window are kept.
    past: Vec<(u64, u64)>,
    /// Visible here at least once since tracking began. The time out before that (this node starting, restarting
    /// or joining a branch while the server is still catching up) is not flicker: it does not count against the
    /// server's stability.
    #[serde(default)]
    seen: bool,
}

impl OutTrack {
    fn note(&mut self, now_ns: u64, visible: bool, window_ns: u64) {
        match (visible, self.since) {
            (true, Some(since)) => {
                if self.seen {
                    self.past.push((since, now_ns));
                }
                self.since = None;
            }
            (false, None) => self.since = Some(now_ns),
            _ => {}
        }
        self.seen |= visible;
        let start = now_ns.saturating_sub(window_ns);
        self.past.retain(|&(_, to)| to > start);
    }

    /// How long it has been out without a break.
    fn continuous_ns(&self, now_ns: u64) -> u64 {
        self.since.map_or(0, |since| now_ns.saturating_sub(since))
    }

    /// How long it was out within the window ending now.
    fn within_ns(&self, now_ns: u64, window_ns: u64) -> u64 {
        let start = now_ns.saturating_sub(window_ns);
        let past: u64 = self
            .past
            .iter()
            .map(|&(from, to)| to.saturating_sub(from.max(start)))
            .sum();
        past.saturating_add(
            self.since
                .map_or(0, |s| now_ns.saturating_sub(s.max(start))),
        )
    }
}

/// The servers of `within` that `from` reaches over direct links between servers of `within` (`links`: each
/// server's linked peers; a link counts if either end reports it), `from` included.
fn linked_within(
    from: ServerId,
    within: &BTreeSet<ServerId>,
    links: &BTreeMap<ServerId, BTreeSet<ServerId>>,
) -> BTreeSet<ServerId> {
    let linked = |a: ServerId, b: ServerId| {
        links.get(&a).is_some_and(|l| l.contains(&b))
            || links.get(&b).is_some_and(|l| l.contains(&a))
    };
    let mut reached = BTreeSet::from([from]);
    let mut todo = vec![from];
    while let Some(a) = todo.pop() {
        for &b in within {
            if !reached.contains(&b) && linked(a, b) {
                reached.insert(b);
                todo.push(b);
            }
        }
    }
    reached
}

impl Split {
    /// The node's branch is `branch` now: a change drops the partition candidate, the own offer (its blob is kept), the
    /// Merge record and the `Netsplit`s sent. The divergence timer stays: the groups it compares name the branch (a
    /// new one restarts it), but a hold of heal damping must run on through this node's checkpoints
    /// ([`Split::divergence_settled`]); a change of the branch side restarts it ([`Split::note_branch_side`]).
    pub(crate) fn on_branch(&mut self, branch: Option<BranchId>) {
        if self.branch == branch {
            return;
        }
        self.branch = branch;
        self.merge_sent = None;
        self.branch_since_ns = None;
        self.checkpoint_sent_ns = None;
        self.stranded_since_ns = None;
        self.netsplit_sent_at.clear();
        self.end_offer();
    }

    // ---- Netsplit (stage 2 of a soft split) ----

    /// Whether this node may create a `Netsplit { servers }` now: it did not on its current branch, or did more than
    /// `retry_ms` ago and the servers are still soft.
    pub(crate) fn may_netsplit(
        &self,
        servers: &BTreeSet<ServerId>,
        now_ns: u64,
        retry_ms: u64,
    ) -> bool {
        self.netsplit_sent_at
            .iter()
            .filter(|(s, _)| s == servers)
            .all(|&(_, at)| now_ns.saturating_sub(at) >= retry_ms.saturating_mul(1_000_000))
    }

    /// This node created a `Netsplit { servers }` on its current branch.
    pub(crate) fn note_netsplit(&mut self, servers: BTreeSet<ServerId>, now_ns: u64) {
        self.netsplit_sent_at.retain(|(s, _)| *s != servers);
        self.netsplit_sent_at.push((servers, now_ns));
    }

    /// Tick: the servers of the soft split now are `soft`; each one new there is seen from `now_ns`.
    pub(crate) fn note_soft(&mut self, soft: impl Iterator<Item = ServerId>, now_ns: u64) {
        let soft: BTreeSet<ServerId> = soft.collect();
        self.soft_seen.retain(|s, _| soft.contains(s));
        for s in soft {
            self.soft_seen.entry(s).or_insert(now_ns);
        }
    }

    /// The monotonic time this node first saw `server` in the soft split.
    pub(crate) fn soft_seen(&self, server: ServerId) -> Option<u64> {
        self.soft_seen.get(&server).copied()
    }

    /// `server`'s `incarnation` said on a link to this node that it shuts down.
    pub(crate) fn note_bye(&mut self, server: ServerId, incarnation: Incarnation) {
        self.byes.insert(server, incarnation);
    }

    /// Whether `server`'s incarnation `current` said it shuts down.
    pub(crate) fn said_bye(&self, server: ServerId, current: Option<Incarnation>) -> bool {
        current.is_some_and(|c| self.byes.get(&server) == Some(&c))
    }

    /// `server` said Hello on a link: whatever goodbye it said before is over.
    pub(crate) fn forget_bye(&mut self, server: ServerId) {
        self.byes.remove(&server);
    }

    // ---- Heal damping ----

    /// The branch side changed from `before` to `after` (`None`: never partitioned, `members` then): each server it
    /// lost was cut off by a `Partition` now. `incarnation` is a server's current incarnation: the count is per
    /// incarnation, so a server that restarted (its old incarnation's users went with its `ServerRestarted`) starts
    /// afresh; holding its new incarnation's heal would only keep a fresh server out longer.
    pub(crate) fn note_side_change(
        &mut self,
        before: Option<&BTreeSet<ServerId>>,
        after: Option<&BTreeSet<ServerId>>,
        members: &BTreeSet<ServerId>,
        now_ns: u64,
        incarnation: impl Fn(ServerId) -> Option<Incarnation>,
    ) {
        let Some(after) = after else {
            return;
        };
        let before = before.unwrap_or(members);
        let forget_ns = HEAL_DAMP_FORGET_MS.saturating_mul(1_000_000);
        for &s in before.difference(after) {
            let inc = incarnation(s);
            let count = match self.cut_offs.get(&s) {
                Some(&(i, count, last)) if i == inc && now_ns.saturating_sub(last) <= forget_ns => {
                    count.saturating_add(1)
                }
                _ => 1,
            };
            self.cut_offs.insert(s, (inc, count, now_ns));
        }
        self.cut_offs
            .retain(|_, (_, _, last)| now_ns.saturating_sub(*last) <= forget_ns);
    }

    /// Heal damping: how long a heal that takes `server` back waits at least (0: no hold). The second `Partition`
    /// within [`HEAL_DAMP_FORGET_MS`] that cut it off holds it for [`HEAL_DAMP_BASE_MS`], each further one doubles
    /// that, up to `max_ms`. A link that flaps around the timeouts then takes its server back once per hold instead
    /// of every few seconds.
    /// `current` is the server's current incarnation: a server that restarted since is not held.
    pub(crate) fn heal_hold_ms(
        &self,
        server: ServerId,
        current: Option<Incarnation>,
        now_ns: u64,
        max_ms: u64,
    ) -> u64 {
        let forget_ns = HEAL_DAMP_FORGET_MS.saturating_mul(1_000_000);
        match self.cut_offs.get(&server) {
            Some(&(inc, count, last))
                if inc == current && count >= 2 && now_ns.saturating_sub(last) <= forget_ns =>
            {
                HEAL_DAMP_BASE_MS
                    .saturating_mul(1u64 << (count - 2).min(16))
                    .min(max_ms)
            }
            _ => 0,
        }
    }

    // ---- Checkpoints ----

    /// Tick: the current branch is known to exist since `now_ns` if it was not ticked on before.
    pub(crate) fn tick_branch(&mut self, now_ns: u64) {
        self.branch_since_ns.get_or_insert(now_ns);
    }

    /// Reachable servers outside `side` that report this node's branch: they joined it by snapshot and a checkpoint
    /// takes them into the side. Only `members` count.
    pub(crate) fn joined(
        &self,
        reachable: &BTreeSet<ServerId>,
        side: &BTreeSet<ServerId>,
        members: &BTreeSet<ServerId>,
    ) -> BTreeSet<ServerId> {
        reachable
            .iter()
            .filter(|s| !side.contains(s) && members.contains(s))
            .filter(|s| self.reports_this_branch(**s))
            .copied()
            .collect()
    }

    /// Whether `server` last reported this node's branch (never while this node is on none).
    pub(crate) fn reports_this_branch(&self, server: ServerId) -> bool {
        self.reports
            .get(&server)
            .is_some_and(|r| self.branch.is_some() && r.branch == self.branch)
    }

    /// Whether a checkpoint is due (the caller checked that this node leads a settled branch): servers to take in
    /// (`grow`), the log over its size (`full`), or the branch `interval_ms` old; never twice within `retry_ms` on
    /// one branch (a checkpoint that lost to a concurrent Merge is retried after it).
    pub(crate) fn checkpoint_due(
        &self,
        now_ns: u64,
        interval_ms: u64,
        retry_ms: u64,
        grow: bool,
        full: bool,
    ) -> bool {
        let ms = |since: u64| now_ns.saturating_sub(since) / 1_000_000;
        if self.checkpoint_sent_ns.is_some_and(|at| ms(at) < retry_ms) {
            return false;
        }
        grow || full || self.branch_since_ns.is_some_and(|at| ms(at) >= interval_ms)
    }

    /// A checkpoint was created on the current branch.
    pub(crate) fn checkpoint_sent(&mut self, now_ns: u64) {
        self.checkpoint_sent_ns = Some(now_ns);
    }

    /// Whether this node (`me`) has been stranded on its branch for `hold_ms`: outside the branch `side`, while no
    /// reachable server of that side reports this branch. Only such a server can take it in (a growth checkpoint by
    /// the branch's leader) or offer the branch's side state at a heal (servers outside their side take no role),
    /// so a stranded node is never taken in and never made visible by anyone, and a heal that counts its group waits
    /// for it for good.
    ///
    /// A node inside its side is stranded the same way when it cannot offer its state (`cannot_offer`: its applied
    /// cut leaves out a fence of its branch, `Log::uncovered_fences`) while it is its group's producer (no lower
    /// reachable server of the side reports this branch). The events below that fence are its branch's past, but
    /// once the side's other servers moved to other branches and pruned them there, no peer can replay them: the
    /// node never offers, and the heal waits for its group for good.
    ///
    /// The time restarts whenever the node is not stranded.
    pub(crate) fn stranded_for(
        &mut self,
        now_ns: u64,
        hold_ms: u64,
        me: ServerId,
        side: Option<&BTreeSet<ServerId>>,
        reachable: &BTreeSet<ServerId>,
        cannot_offer: bool,
    ) -> bool {
        let on_branch = |s: &ServerId| {
            *s != me
                && reachable.contains(s)
                && self.reports.get(s).is_some_and(|r| r.branch == self.branch)
        };
        let stranded = self.branch.is_some()
            && side.is_some_and(|side| {
                if side.contains(&me) {
                    cannot_offer && !side.iter().any(|s| *s < me && on_branch(s))
                } else {
                    !side.iter().any(on_branch)
                }
            });
        if !stranded {
            self.stranded_since_ns = None;
            return false;
        }
        let since = *self.stranded_since_ns.get_or_insert(now_ns);
        now_ns.saturating_sub(since) >= hold_ms.saturating_mul(1_000_000)
    }

    /// The stranded node took another branch's snapshot (or is about to): the hold starts again.
    pub(crate) fn stranded_reset(&mut self) {
        self.stranded_since_ns = None;
    }

    // ---- Partition ----

    /// Tick: the side to partition to, if this node should emit a `Partition` now. `side_now` is the branch side
    /// (every member while never partitioned); `visible` the visible set (self included).
    ///
    /// Each server of the side is judged on its own: it is **due** once it has been out of the visible set for
    /// `settle_ms` without a break, or for `reach_ms + settle_ms` in all within the last [`ONSET_WINDOW_FACTOR`]
    /// times that (a server that comes and goes under heavy loss). Once some server is due, the candidate side is
    /// the servers of the branch side that are **stable** here, visible now and out for less than half `settle_ms` in
    /// all within the window (and this node), and linked to this node through each other (`links`: each server's
    /// established direct links, as the mesh reports them; `None`: not checked); its leader, the lowest server in
    /// it, partitions to it.
    ///
    /// Before, one candidate timer covered the whole visible set and restarted whenever it changed, so under heavy
    /// loss the flicker of some servers held back the split of others that were gone (by up to ~23 s). Now nothing
    /// holds a due server back. Taking only stable servers into the side cuts the servers that flicker along with
    /// the one that is due (a hub and the leaf behind it black-holed a tick apart go in one `Partition`), and keeps a
    /// node that is itself the one losing packets, and so sees every other server flicker, from naming them in its
    /// side: it partitions itself off alone instead of taking healthy servers onto its branch. Stage 1 is silent, so
    /// cutting a flickering server costs a heal, not a netsplit. The link check covers what the stability check
    /// cannot: a leaf that reads its only hub slowly still hears another leaf's beacons now and then through that
    /// hub, and the other leaf may look stable from there; but a side is what stays together once the others are
    /// cut off, and the two leaves are linked only through the hubs it cuts off.
    ///
    /// A server of `unconfirmed` is not heard here, but the rest of what this node hears does not confirm the silence
    /// (`Node::unconfirmed_absent`), so the silence may be this node's own. While only such servers are due, this
    /// node partitions only to a side of itself alone, which takes no one else along, never to one naming other
    /// servers. Such a server is still tracked as out: it counts as due as soon as it leaves `unconfirmed`, with its
    /// time out already counted, and it is not stable, so it goes with a server that is due. The stability check
    /// alone does not catch a lossy node whose stalled streams deliver the others' old beacons in bursts: the servers
    /// whose latest beacon made it into a burst look stable, and one whose latest beacon just missed it looks gone.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn partition_due(
        &mut self,
        now_ns: u64,
        reach_ms: u64,
        settle_ms: u64,
        me: ServerId,
        visible: &BTreeSet<ServerId>,
        side_now: &BTreeSet<ServerId>,
        links: Option<&BTreeMap<ServerId, BTreeSet<ServerId>>>,
        unconfirmed: &BTreeSet<ServerId>,
    ) -> Option<BTreeSet<ServerId>> {
        let ms = 1_000_000u64;
        let budget_ns = reach_ms.saturating_add(settle_ms).saturating_mul(ms);
        let window_ns = budget_ns.saturating_mul(ONSET_WINDOW_FACTOR);
        let settle_ns = settle_ms.saturating_mul(ms);
        self.out.retain(|s, _| side_now.contains(s) && *s != me);
        for &s in side_now.iter().filter(|s| **s != me) {
            self.out
                .entry(s)
                .or_default()
                .note(now_ns, visible.contains(&s), window_ns);
        }
        let due = |t: &OutTrack| {
            t.since.is_some()
                && (t.continuous_ns(now_ns) >= settle_ns
                    || t.within_ns(now_ns, window_ns) >= budget_ns)
        };
        if !self.out.values().any(due) {
            return None;
        }
        let confirmed = self
            .out
            .iter()
            .any(|(s, t)| !unconfirmed.contains(s) && due(t));
        let stable =
            |t: &OutTrack| t.since.is_none() && t.within_ns(now_ns, window_ns) < settle_ns / 2;
        let stable: BTreeSet<ServerId> = side_now
            .iter()
            .filter(|s| **s == me || self.out.get(s).is_none_or(stable))
            .copied()
            .collect();
        let cand = match links {
            Some(links) => linked_within(me, &stable, links),
            None => stable,
        };
        if cand == *side_now || !cand.contains(&me) {
            return None;
        }
        // Only an unconfirmed silence is due: this node may partition itself off alone, which takes no one else
        // along, but not name others in its side.
        if !confirmed && cand.len() > 1 {
            return None;
        }
        let leader = cand.first() == Some(&me);
        (leader && !self.partitions_sent.contains(&(self.branch, cand.clone()))).then_some(cand)
    }

    /// A `Partition { side }` was created on the current branch.
    pub(crate) fn partition_sent(&mut self, side: BTreeSet<ServerId>) {
        self.partitions_sent.insert((self.branch, side));
    }

    // ---- Branch reports and groups ----

    /// A Hello or a beacon of `server`'s current origin reported its branch (and, in a beacon, its offer and the
    /// side states on offer it holds). A report of an older incarnation than the one known is ignored.
    pub(crate) fn note_report(
        &mut self,
        server: ServerId,
        incarnation: Incarnation,
        branch: Option<BranchId>,
        offer: Option<SideOffer>,
        held: BTreeSet<[u8; 32]>,
        now_ns: u64,
    ) {
        let old = self.reports.get(&server);
        if old.is_some_and(|r| r.incarnation > incarnation) {
            return;
        }
        let offer_heard_ns = match (old, &offer) {
            (_, None) => 0,
            (Some(r), Some(o)) if r.offer.as_ref() == Some(o) => r.offer_heard_ns,
            (_, Some(_)) => now_ns,
        };
        self.reports.insert(
            server,
            Report {
                incarnation,
                branch,
                offer,
                held,
                offer_heard_ns,
            },
        );
    }

    /// A server's own Hello reported its branch: like a beacon's report, but an offer and held side states heard
    /// from the same incarnation on the same branch stay (a Hello carries neither).
    pub(crate) fn note_hello(
        &mut self,
        server: ServerId,
        incarnation: Incarnation,
        branch: Option<BranchId>,
        now_ns: u64,
    ) {
        let (offer, held) = self
            .reports
            .get(&server)
            .filter(|r| r.incarnation == incarnation && r.branch == branch)
            .map(|r| (r.offer.clone(), r.held.clone()))
            .unwrap_or_default();
        self.note_report(server, incarnation, branch, offer, held, now_ns);
    }

    /// The branch `server` last reported (`None`: nothing heard from it).
    pub(crate) fn reported_branch(&self, server: ServerId) -> Option<Option<BranchId>> {
        self.reports.get(&server).map(|r| r.branch)
    }

    /// The reachable servers grouped by reported branch; `me` is on `self.branch`. Servers that reported nothing
    /// yet are left out.
    pub(crate) fn groups(&self, me: ServerId, reachable: &BTreeSet<ServerId>) -> Groups {
        let mut groups = Groups::new();
        for &s in reachable {
            let branch = if s == me {
                self.branch
            } else {
                match self.reports.get(&s) {
                    Some(r) => r.branch,
                    None => continue,
                }
            };
            groups.entry(branch).or_default().insert(s);
        }
        groups.entry(self.branch).or_default().insert(me);
        groups
    }

    /// `groups` as the heal roles (producer, leader) see them: a server outside its branch's side (it joined the
    /// branch by snapshot) makes no offer and no Merge (`Node::heal`), so it must not take either role, or the heal
    /// waits for it for good (such a node was the lowest server of all). For this
    /// node's branch the side is `side` (`None`: never partitioned, no one is outside); for another branch, the side
    /// of an offer heard for it (none yet: the group stands as it is, and no Merge can name it anyway).
    pub(crate) fn role_groups(&self, groups: &Groups, side: Option<&BTreeSet<ServerId>>) -> Groups {
        groups
            .iter()
            .map(|(branch, servers)| {
                let side = if *branch == self.branch {
                    side
                } else {
                    self.heard_offer(*branch, servers).map(|r| &r.side)
                };
                let inside = match side {
                    Some(side) => servers.intersection(side).copied().collect(),
                    None => servers.clone(),
                };
                (*branch, inside)
            })
            .collect()
    }

    /// The offer heard for `branch` (a server of `servers`, its group, reported it), if any.
    fn heard_offer(
        &self,
        branch: Option<BranchId>,
        servers: &BTreeSet<ServerId>,
    ) -> Option<&SideRef> {
        servers.iter().find_map(|s| {
            self.reports
                .get(s)
                .and_then(|r| r.offer.as_ref())
                .filter(|o| Some(o.branch) == branch)
                .map(|o| &o.side_ref)
        })
    }

    /// The current incarnation of `server` as far as this node knows (`me` for itself).
    fn incarnation_of(&self, me: OriginId, server: ServerId) -> Option<Incarnation> {
        if server == me.server {
            return Some(me.incarnation);
        }
        self.reports.get(&server).map(|r| r.incarnation)
    }

    /// The servers of `side`, this node's branch side, that another branch took away from this node's group while
    /// it was down (see [`stale_cut`]). This node (`me`) partitions
    /// them off before it offers a side state, so its state's outdated view of them is never merged (empty: nothing
    /// to cut).
    pub(crate) fn claimed_elsewhere(
        &self,
        me: OriginId,
        roles: &Groups,
        side: &BTreeSet<ServerId>,
        cut: &BTreeMap<OriginId, u64>,
    ) -> BTreeSet<ServerId> {
        let empty = BTreeSet::new();
        let mine = roles.get(&self.branch).unwrap_or(&empty);
        let others: Vec<(&BTreeSet<ServerId>, &SideRef)> = roles
            .iter()
            .filter(|(b, _)| **b != self.branch)
            .filter_map(|(b, servers)| self.heard_offer(*b, servers).map(|r| (servers, r)))
            .collect();
        stale_cut(mine, side, cut, &others, |s| self.incarnation_of(me, s))
    }

    /// Whether a Merge of `refs` (one per group of `roles`, in its order: [`Split::merge_refs`]) would name a stale
    /// branch's side ([`Split::claimed_elsewhere`]): the leader `me` waits until that branch's producer partitioned.
    pub(crate) fn names_stale_branch(
        &self,
        me: OriginId,
        roles: &Groups,
        refs: &[SideRef],
    ) -> bool {
        let groups: Vec<(&BTreeSet<ServerId>, &SideRef)> = roles.values().zip(refs).collect();
        groups.iter().enumerate().any(|(i, (mine, r))| {
            let others: Vec<(&BTreeSet<ServerId>, &SideRef)> = groups
                .iter()
                .enumerate()
                .filter(|(j, _)| *j != i)
                .map(|(_, g)| *g)
                .collect();
            !stale_cut(mine, &r.side, &r.cut, &others, |s| {
                self.incarnation_of(me, s)
            })
            .is_empty()
        })
    }

    /// Whether this node created a `Partition { side }` on its current branch.
    pub(crate) fn partitioned_to(&self, side: &BTreeSet<ServerId>) -> bool {
        self.partitions_sent.contains(&(self.branch, side.clone()))
    }

    /// The branch side is `side` now (`None`: never partitioned). A change (a Partition, a heal's Merge or a growth
    /// checkpoint; not a plain checkpoint) restarts the divergence timer: the groups seen while the servers apply it are no settled divergence,
    /// even where they hold the same servers as before. A side that only shrinks (a Partition) leaves a hold of heal
    /// damping running ([`Split::divergence_settled`]): the servers it cuts off were apart already, and the hold
    /// waits out servers dropping out of reach and coming back, not this side catching up with a split that stands.
    /// A side that takes servers in (a Merge, a growth checkpoint) restarts the hold too.
    pub(crate) fn note_branch_side(&mut self, side: Option<&BTreeSet<ServerId>>) {
        if self.timer_side.as_ref() == side {
            return;
        }
        // `None` is the whole network: any side shrinks it.
        let shrinks = match (self.timer_side.as_ref(), side) {
            (None, Some(_)) => true,
            (Some(before), Some(after)) => after.is_subset(before),
            (_, None) => false,
        };
        if !shrinks {
            self.apart = None;
        }
        self.timer_side = side.cloned();
        self.diverged = None;
    }

    /// How long the groups have stood apart (as [`Split::divergence_settled`] last compared them), in ms; 0 while they
    /// do not.
    pub(crate) fn diverged_ms(&self, now_ns: u64) -> u64 {
        self.diverged
            .as_ref()
            .map_or(0, |(_, since)| now_ns.saturating_sub(*since) / 1_000_000)
    }

    /// Whether `groups` (two or more branches) have stood unchanged for `settle_ms`, and, while heal damping holds
    /// this heal (`hold_ms` above `settle_ms`, [`Split::heal_hold_ms`]), the same servers stood apart for `hold_ms`.
    /// Fewer than two branches clears both timers.
    ///
    /// While damped the groups count as unchanged while the same servers stay in reach, whatever branches they
    /// report: the checkpoints the branch leaders take meanwhile are each a new branch, which a side's servers apply
    /// one after another (so for a while the side spans two branches, seen from anywhere), and they must not restart
    /// the hold. What the hold waits out is servers dropping out of reach and coming back. A change of the branch
    /// side restarts the settle time ([`Split::note_branch_side`]), and the hold only if the side takes servers in.
    pub(crate) fn divergence_settled(
        &mut self,
        now_ns: u64,
        settle_ms: u64,
        hold_ms: u64,
        groups: &Groups,
    ) -> bool {
        if groups.len() < 2 {
            self.diverged = None;
            self.apart = None;
            return false;
        }
        let damped = hold_ms > settle_ms;
        let servers = |g: &Groups| g.values().flatten().copied().collect::<BTreeSet<_>>();
        let reach = servers(groups);
        let apart_since = match &self.apart {
            Some((s, since)) if *s == reach => *since,
            _ => {
                self.apart = Some((reach, now_ns));
                now_ns
            }
        };
        let same = |g: &Groups| {
            if damped {
                servers(g) == servers(groups)
            } else {
                g == groups
            }
        };
        let since = match &self.diverged {
            Some((g, since)) if same(g) => *since,
            _ => {
                self.diverged = Some((groups.clone(), now_ns));
                now_ns
            }
        };
        let stood =
            |since: u64, ms: u64| now_ns.saturating_sub(since) >= ms.saturating_mul(1_000_000);
        stood(since, settle_ms) && (!damped || stood(apart_since, hold_ms))
    }

    // ---- Offers ----

    /// This node's offer, if one stands.
    pub(crate) fn own_offer(&self) -> Option<&OwnOffer> {
        self.own.as_ref()
    }

    /// The frontier cap of the standing offer.
    pub(crate) fn cap(&self) -> Option<Stamp> {
        self.own.as_ref().map(|o| o.cap)
    }

    /// Records this node's offer of `blob` for its branch.
    pub(crate) fn offer(&mut self, offer: SideOffer, blob: SideState, cap: Stamp, now_ns: u64) {
        self.end_offer();
        self.own = Some(OwnOffer {
            offer,
            blob,
            cap,
            at_ns: now_ns,
        });
    }

    /// Ends the standing offer: its cap goes, its blob is kept for late fetches.
    pub(crate) fn end_offer(&mut self) {
        if let Some(o) = self.own.take() {
            let hash = o.blob.hash();
            self.kept.retain(|b| b.hash() != hash);
            self.kept.push(o.blob);
            if self.kept.len() > KEPT_BLOBS {
                self.kept.remove(0);
            }
        }
    }

    /// Ends the standing offer once it is older than `ttl_ms`; whether it did (it ran out without a Merge).
    pub(crate) fn expire_offer(&mut self, now_ns: u64, ttl_ms: u64) -> bool {
        if self
            .own
            .as_ref()
            .is_some_and(|o| now_ns.saturating_sub(o.at_ns) >= ttl_ms.saturating_mul(1_000_000))
        {
            self.end_offer();
            return true;
        }
        false
    }

    /// Heal damping for a heal that fails: this node's offer ran out without a Merge. Until [`Split::failed_heal_until`] this node starts no new attempt (it offers nothing of its own
    /// accord) and its branch checkpoints as usual; the first hold is [`HEAL_DAMP_BASE_MS`], each further failure
    /// within [`HEAL_DAMP_FORGET_MS`] doubles it, up to `ping_freq`. A server whose path cannot carry a heal (a slow
    /// reader, a link that keeps flickering) stays in the soft split, its users shown, while finality and memory keep
    /// moving; it heals once its path holds up for one attempt.
    pub(crate) fn note_failed_heal(&mut self, now_ns: u64) {
        let forget_ns = HEAL_DAMP_FORGET_MS.saturating_mul(1_000_000);
        let count = match self.failed_heals {
            Some((count, last)) if now_ns.saturating_sub(last) <= forget_ns => {
                count.saturating_add(1)
            }
            _ => 1,
        };
        self.failed_heals = Some((count, now_ns));
    }

    /// The monotonic time until which a failed heal holds this node back from starting another
    /// ([`Split::note_failed_heal`]; 0: none). The hold is counted from the failure, the same moment for every
    /// side of the heal give or take the time their offers were made apart, so all sides come back to it together.
    pub(crate) fn failed_heal_until(&self, max_ms: u64) -> u64 {
        let Some((count, last)) = self.failed_heals else {
            return 0;
        };
        let hold_ms = HEAL_DAMP_BASE_MS
            .saturating_mul(1u64 << (count - 1).min(16))
            .min(max_ms);
        last.saturating_add(hold_ms.saturating_mul(1_000_000))
    }

    /// Whether a server of another group of `groups` (another branch than this node's) has a side state on offer
    /// that this node first heard after its last failed heal, and less than `fresh_ms` ago: a new attempt started by
    /// another side, which this node joins even while its own hold lasts. (One heard before the failure is the
    /// attempt that just failed. One heard long ago is near the end of its lifetime: a Merge of it would reach its
    /// producer after the offer ran out there, its frontier cap gone and its log compacted past the Merge.)
    pub(crate) fn new_attempt_heard(&self, groups: &Groups, now_ns: u64, fresh_ms: u64) -> bool {
        let fresh_after = now_ns.saturating_sub(fresh_ms.saturating_mul(1_000_000));
        let after = self
            .failed_heals
            .map_or(fresh_after, |(_, last)| last.max(fresh_after));
        self.other_offer_heard(groups, Some(after))
    }

    /// Whether a server of another group of `groups` has a side state on offer for its branch, first heard after
    /// `after_ns` (`None`: whenever): a heal attempt another side started.
    pub(crate) fn other_offer_heard(&self, groups: &Groups, after_ns: Option<u64>) -> bool {
        groups
            .iter()
            .filter(|(b, _)| **b != self.branch)
            .flat_map(|(b, servers)| servers.iter().map(move |s| (b, s)))
            .any(|(b, s)| {
                self.reports.get(s).is_some_and(|r| {
                    r.offer.as_ref().is_some_and(|o| Some(o.branch) == *b)
                        && after_ns.is_none_or(|t| r.offer_heard_ns > t)
                })
            })
    }

    /// A side state this node offered (standing or kept) or prefetched, by hash.
    pub(crate) fn offered_blob(&self, hash: &[u8; 32]) -> Option<&SideState> {
        self.own
            .as_ref()
            .map(|o| &o.blob)
            .filter(|b| b.hash() == *hash)
            .or_else(|| self.kept.iter().find(|b| b.hash() == *hash))
            .or_else(|| self.prefetched.iter().find(|b| b.hash() == *hash))
    }

    /// Keeps a side state on offer by another server, fetched ahead of a Merge. Past `PREFETCHED_BLOBS` the oldest
    /// one that is not in `on_offer` (the side states on offer by the servers this node reaches, `heal_offers`) is
    /// dropped; one still on offer never is. A heal of more groups than the bound needs every one of their side
    /// states held everywhere before its Merge (`all_hold`): dropping the oldest of them would have the node fetch
    /// it again and drop another, round after round, and the heal would never be merged.
    pub(crate) fn keep_prefetched(&mut self, blob: SideState, on_offer: &BTreeSet<[u8; 32]>) {
        let hash = blob.hash();
        if self.offered_blob(&hash).is_some() {
            return;
        }
        self.prefetched.push(blob);
        while self.prefetched.len() > PREFETCHED_BLOBS {
            let Some(stale) = self
                .prefetched
                .iter()
                .position(|b| !on_offer.contains(&b.hash()))
            else {
                break;
            };
            self.prefetched.remove(stale);
        }
    }

    /// Hashes of the side states on offer by `servers` (this node's own offer included): what a Merge of a heal
    /// among them can name.
    pub(crate) fn heal_offers(&self, servers: &BTreeSet<ServerId>) -> BTreeSet<[u8; 32]> {
        servers
            .iter()
            .filter_map(|s| self.reports.get(s).and_then(|r| r.offer.as_ref()))
            .chain(self.own.as_ref().map(|o| &o.offer))
            .map(|o| o.side_ref.hash)
            .collect()
    }

    /// Whether every server of `servers` but `me` reported that it holds every side state of `hashes`.
    pub(crate) fn all_hold(
        &self,
        me: ServerId,
        servers: &BTreeSet<ServerId>,
        hashes: &[[u8; 32]],
    ) -> bool {
        servers.iter().filter(|s| **s != me).all(|s| {
            self.reports
                .get(s)
                .is_some_and(|r| hashes.iter().all(|h| r.held.contains(h)))
        })
    }

    /// One `SideRef` per group, if an offer for every group's branch is known: this node's own for its branch,
    /// else the one reported by the lowest server of the group whose offer names that branch. `None` if a group
    /// never partitioned or lacks an offer.
    pub(crate) fn merge_refs(&self, groups: &Groups) -> Option<Vec<SideRef>> {
        let mut refs = Vec::with_capacity(groups.len());
        for (branch, servers) in groups {
            let branch = (*branch)?;
            let own = self
                .own
                .as_ref()
                .filter(|o| Some(branch) == self.branch && o.offer.branch == branch)
                .map(|o| &o.offer);
            let heard = || {
                servers.iter().find_map(|s| {
                    self.reports
                        .get(s)
                        .and_then(|r| r.offer.as_ref())
                        .filter(|o| o.branch == branch)
                })
            };
            refs.push(own.or_else(heard)?.side_ref.clone());
        }
        Some(refs)
    }

    /// Whether a Merge over `hashes` may be created now: not the same set as the last one, and no other one within
    /// `ttl_ms`.
    pub(crate) fn may_merge(&self, hashes: &[[u8; 32]], now_ns: u64, ttl_ms: u64) -> bool {
        match &self.merge_sent {
            None => true,
            Some((h, _)) if h == hashes => false,
            Some((_, at)) => now_ns.saturating_sub(*at) >= ttl_ms.saturating_mul(1_000_000),
        }
    }

    pub(crate) fn merge_sent(&mut self, hashes: Vec<[u8; 32]>, now_ns: u64) {
        self.merge_sent = Some((hashes, now_ns));
    }

    // ---- Blob fetch ----

    /// Whether a blob fetch is in flight.
    pub(crate) fn fetching(&self) -> bool {
        self.fetch.is_some()
    }

    /// Starts fetching `hash` from the first established link not yet tried for it this round (ascending). Returns
    /// the request to send on that link; `None` while a fetch is in flight or every link failed `hash` this round.
    pub(crate) fn begin_fetch(
        &mut self,
        hash: [u8; 32],
        links: &[LinkId],
        now_ns: u64,
        timeout_ms: u64,
    ) -> Option<(LinkId, u64)> {
        if self.fetch.is_some() {
            return None;
        }
        let tried = self.tried_by_hash.get(&hash);
        let link = links
            .iter()
            .copied()
            .find(|l| tried.is_none_or(|t| !t.contains(l)))?;
        self.next_request_id += 1;
        let request_id = BLOB_REQUEST_BIT | self.next_request_id;
        self.fetch = Some(BlobFetch {
            hash,
            link,
            request_id,
            data: Vec::new(),
            next_index: 0,
            total: None,
            deadline_ns: now_ns.saturating_add(timeout_ms.saturating_mul(1_000_000)),
        });
        Some((link, request_id))
    }

    /// The fetch in flight failed on its link: that link is marked tried for its hash this round.
    pub(crate) fn fail_fetch(&mut self) {
        if let Some(f) = self.fetch.take() {
            self.tried_by_hash.entry(f.hash).or_default().insert(f.link);
        }
    }

    /// Whether the own state at `applied` was not compared with the side states missing for the Merge at `merge`
    /// yet; it counts as compared from now on.
    pub(crate) fn own_state_unchecked(
        &mut self,
        merge: OrderKey,
        applied: &BTreeMap<OriginId, u64>,
    ) -> bool {
        if self
            .own_state_checked
            .as_ref()
            .is_some_and(|(m, a)| *m == merge && a == applied)
        {
            return false;
        }
        self.own_state_checked = Some((merge, applied.clone()));
        true
    }

    /// A new round (every tick) for every hash whose sweep is over (each of the established `links` failed it): every
    /// link may be tried again for it. A sweep still in progress goes on, so a fetch whose round trips outlast the
    /// tick still reaches the links after the first ones.
    pub(crate) fn new_round(&mut self, links: &[LinkId]) {
        self.tried_by_hash
            .retain(|_, tried| links.iter().any(|l| !tried.contains(l)));
    }

    /// Fails the fetch in flight if it timed out or its link is `gone`.
    pub(crate) fn check_fetch(&mut self, now_ns: u64, gone: Option<LinkId>) {
        if self
            .fetch
            .as_ref()
            .is_some_and(|f| now_ns > f.deadline_ns || Some(f.link) == gone)
        {
            self.fail_fetch();
        }
        if let Some(link) = gone {
            for t in self.tried_by_hash.values_mut() {
                t.remove(&link);
            }
        }
    }

    /// A chunk arrived on `link`: in order, with a consistent `total`, at most `max_bytes` in all. A blob that
    /// does not hash to the one asked for fails like a peer that does not hold it.
    pub(crate) fn on_chunk(
        &mut self,
        link: LinkId,
        chunk: SnapshotChunk,
        max_bytes: u64,
    ) -> BlobChunk {
        let Some(f) = self.fetch.as_mut() else {
            return BlobChunk::Ignored;
        };
        if f.link != link || f.request_id != chunk.request_id {
            return BlobChunk::Ignored;
        }
        let total = *f.total.get_or_insert(chunk.total);
        let size = (f.data.len() as u64).saturating_add(chunk.data.len() as u64);
        if total == 0 || chunk.total != total || chunk.index != f.next_index || size > max_bytes {
            self.fail_fetch();
            return BlobChunk::Failed;
        }
        f.data.extend_from_slice(&chunk.data);
        f.next_index += 1;
        if f.next_index < total {
            return BlobChunk::Partial;
        }
        let hash = f.hash;
        let data = std::mem::take(&mut f.data);
        match ircu3_core::encoding::decode::<SideState>(&data) {
            Ok(blob) if blob.hash() == hash => {
                self.fetch = None;
                self.tried_by_hash.remove(&hash);
                BlobChunk::Complete(Box::new(blob))
            }
            _ => {
                self.fail_fetch();
                BlobChunk::Failed
            }
        }
    }

    // ---- Delivery over subsumed ranges, visibility ----

    /// Delivery skipped `origin` to `seq` over a Merge's subsumed range.
    pub(crate) fn note_skipped(&mut self, origin: OriginId, seq: u64) {
        let s = self.skipped.entry(origin).or_insert(seq);
        *s = (*s).max(seq);
    }

    /// The skipped ranges, by origin.
    pub(crate) fn skipped(&self) -> &BTreeMap<OriginId, u64> {
        &self.skipped
    }

    pub(crate) fn forget_skipped(&mut self, origin: OriginId) {
        self.skipped.remove(&origin);
    }

    /// The branch side at the last visibility recompute.
    pub(crate) fn last_side(&self) -> Option<&BTreeSet<ServerId>> {
        self.last_side.as_ref()
    }

    /// The branch side at the last visibility recompute, replaced by `side`.
    pub(crate) fn swap_side(
        &mut self,
        side: Option<BTreeSet<ServerId>>,
    ) -> Option<BTreeSet<ServerId>> {
        std::mem::replace(&mut self.last_side, side)
    }
}

/// The servers a group must partition off before its side state may be merged: `mine` are its servers (inside its
/// branch side `side`), `others` the other groups as (servers, offer), `incarnation` the current incarnation of a
/// server. Two sides naming one server merge ambiguously: `merge::merge_p10` keeps one P10 side and assumes at most
/// one side holds the border, and a server that came back on the branch it had died on (a `Partition` without it is
/// inert there, its own server not being in the side) kept applying events against users another branch had already
/// removed (a Hydra session promoted onto a server of that branch by the hubs' `ServerRestarted`). So a group whose
/// side claims servers of another group H, while H's side holds none of its own, partitions them off first. At most
/// one of two groups can claim the other's servers this way (H's side would have to hold none of the group's servers
/// and one of them at once), so some group can always merge.
///
/// A mutual claim: H's side also holds a server of `mine` (H partitioned to a side with it, and this group never
/// applied that Partition: its only path to H ran through a third branch, which relays none of H's events). If `cut`,
/// this group's cut, is older than H's for the current origin of a server of H's group, this group's view of that
/// server is outdated, and the Merge's union would bring back what H's side removed since (a P10 user that quit, the
/// border's whole P10 side after a link drop). This group partitions off H's side less its own servers, H then cuts
/// this group's servers by the rule above, and the sides merge disjoint.
fn stale_cut(
    mine: &BTreeSet<ServerId>,
    side: &BTreeSet<ServerId>,
    cut: &BTreeMap<OriginId, u64>,
    others: &[(&BTreeSet<ServerId>, &SideRef)],
    incarnation: impl Fn(ServerId) -> Option<Incarnation>,
) -> BTreeSet<ServerId> {
    // This group's view of a server of H's group it claims is older than H's own.
    let behind = |servers: &BTreeSet<ServerId>, r: &SideRef| {
        servers.intersection(side).any(|&s| {
            incarnation(s).is_some_and(|incarnation| {
                let o = OriginId {
                    server: s,
                    incarnation,
                };
                cut.get(&o).copied().unwrap_or(0) < r.cut.get(&o).copied().unwrap_or(0)
            })
        })
    };
    others
        .iter()
        .filter(|(servers, r)| {
            !servers.is_disjoint(side) && (r.side.is_disjoint(mine) || behind(servers, r))
        })
        .flat_map(|(_, r)| {
            r.side
                .intersection(side)
                .filter(|s| !mine.contains(s))
                .copied()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use ircu3_core::state::State;

    use super::*;

    const MS: u64 = 1_000_000;

    fn ids(v: &[u32]) -> BTreeSet<ServerId> {
        v.iter().map(|&s| ServerId(s)).collect()
    }

    fn o(s: u32) -> OriginId {
        OriginId {
            server: ServerId(s),
            incarnation: Incarnation(1),
        }
    }

    fn side_offer(branch: BranchId, side: &[u32], hash: u8) -> SideOffer {
        SideOffer {
            branch,
            side_ref: SideRef {
                side: ids(side),
                cut: BTreeMap::new(),
                max_stamp: Stamp::ZERO,
                hash: [hash; 32],
            },
        }
    }

    #[test]
    fn checkpoint_is_due_after_the_interval_or_when_full_or_growing_but_not_twice_on_a_branch() {
        let mut s = Split::default();
        assert!(
            !s.checkpoint_due(0, 600_000, 10_000, false, false),
            "branch never ticked"
        );
        s.tick_branch(1_000 * MS);
        s.tick_branch(5_000 * MS);
        assert!(!s.checkpoint_due(600_999 * MS, 600_000, 10_000, false, false));
        assert!(s.checkpoint_due(601_000 * MS, 600_000, 10_000, false, false));
        assert!(
            s.checkpoint_due(2_000 * MS, 600_000, 10_000, true, false),
            "growth"
        );
        assert!(
            s.checkpoint_due(2_000 * MS, 600_000, 10_000, false, true),
            "full"
        );
        s.checkpoint_sent(601_000 * MS);
        assert!(!s.checkpoint_due(610_999 * MS, 600_000, 10_000, true, true));
        assert!(
            s.checkpoint_due(611_000 * MS, 600_000, 10_000, false, false),
            "retried"
        );
        // A new branch (the checkpoint took effect) starts over.
        s.on_branch(Some((o(1), 9)));
        assert!(!s.checkpoint_due(700_000 * MS, 600_000, 10_000, false, false));
        s.tick_branch(700_000 * MS);
        assert!(s.checkpoint_due(700_000 * MS, 600_000, 10_000, true, false));
    }

    #[test]
    fn servers_reporting_this_branch_from_outside_its_side_have_joined_it() {
        let mut s = Split::default();
        let b = (o(1), 5);
        s.on_branch(Some(b));
        s.note_report(
            ServerId(3),
            Incarnation(1),
            Some(b),
            None,
            BTreeSet::new(),
            0,
        );
        s.note_report(
            ServerId(4),
            Incarnation(1),
            Some((o(4), 2)),
            None,
            BTreeSet::new(),
            0,
        );
        s.note_report(
            ServerId(5),
            Incarnation(1),
            Some(b),
            None,
            BTreeSet::new(),
            0,
        );
        s.note_report(
            ServerId(2),
            Incarnation(1),
            Some(b),
            None,
            BTreeSet::new(),
            0,
        );
        let joined = s.joined(&ids(&[1, 2, 3, 4, 5]), &ids(&[1, 2]), &ids(&[1, 2, 3, 4]));
        assert_eq!(
            joined,
            ids(&[3]),
            "5 is no member, 4 on another branch, 2 in the side"
        );
        // A never-partitioned branch has no side a server could be outside of by snapshot.
        let mut n = Split::default();
        n.note_report(ServerId(3), Incarnation(1), None, None, BTreeSet::new(), 0);
        assert!(
            n.joined(&ids(&[1, 3]), &ids(&[1]), &ids(&[1, 3]))
                .is_empty()
        );
    }

    #[test]
    fn partition_waits_for_the_settle_time_and_only_the_leader_emits() {
        let all = ids(&[1, 2, 3, 4]);
        let mut s = Split::default();
        // Nothing missing: no candidate.
        assert_eq!(
            s.partition_due(
                0,
                2_000,
                2_000,
                ServerId(1),
                &all,
                &all,
                None,
                &BTreeSet::new()
            ),
            None
        );
        let vis = ids(&[1, 2]);
        assert_eq!(
            s.partition_due(
                0,
                2_000,
                2_000,
                ServerId(1),
                &vis,
                &all,
                None,
                &BTreeSet::new()
            ),
            None
        );
        assert_eq!(
            s.partition_due(
                1_999 * MS,
                2_000,
                2_000,
                ServerId(1),
                &vis,
                &all,
                None,
                &BTreeSet::new()
            ),
            None
        );
        assert_eq!(
            s.partition_due(
                2_000 * MS,
                2_000,
                2_000,
                ServerId(1),
                &vis,
                &all,
                None,
                &BTreeSet::new()
            ),
            Some(vis.clone())
        );
        // Not the leader of its candidate.
        let mut t = Split::default();
        t.partition_due(
            0,
            2_000,
            2_000,
            ServerId(2),
            &vis,
            &all,
            None,
            &BTreeSet::new(),
        );
        assert_eq!(
            t.partition_due(
                5_000 * MS,
                2_000,
                2_000,
                ServerId(2),
                &vis,
                &all,
                None,
                &BTreeSet::new()
            ),
            None
        );
    }

    #[test]
    fn an_unconfirmed_silence_is_not_due_but_keeps_counting() {
        let all = ids(&[1, 2, 3, 4]);
        let vis = ids(&[2, 3, 4]);
        let held = ids(&[1]);
        let mut s = Split::default();
        let due = |s: &mut Split, ms: u64, held: &BTreeSet<ServerId>| {
            s.partition_due(ms * MS, 2_000, 2_000, ServerId(2), &vis, &all, None, held)
        };
        assert_eq!(due(&mut s, 0, &held), None);
        assert_eq!(due(&mut s, 3_000, &held), None);
        // Confirmed at last: due at once, its time out already counted.
        assert_eq!(due(&mut s, 3_500, &BTreeSet::new()), Some(vis.clone()));
        // A side of this node alone takes no one else along: an unconfirmed silence is enough for it.
        let alone = ids(&[2]);
        let mut a = Split::default();
        let all_held = ids(&[1, 3, 4]);
        let due_alone = |a: &mut Split, ms: u64| {
            a.partition_due(
                ms * MS,
                2_000,
                2_000,
                ServerId(2),
                &alone,
                &all,
                None,
                &all_held,
            )
        };
        assert_eq!(due_alone(&mut a, 0), None);
        assert_eq!(due_alone(&mut a, 2_000), Some(alone.clone()));
    }

    #[test]
    fn each_server_has_its_own_settle_timer() {
        let all = ids(&[1, 2, 3, 4]);
        let mut s = Split::default();
        s.partition_due(
            0,
            2_000,
            2_000,
            ServerId(1),
            &ids(&[1, 2, 3]),
            &all,
            None,
            &BTreeSet::new(),
        );
        // 3 drops out too at 1.5 s: 4 is due at 2 s, its timer not restarted by 3, which goes with it (not stable).
        s.partition_due(
            1_500 * MS,
            2_000,
            2_000,
            ServerId(1),
            &ids(&[1, 2]),
            &all,
            None,
            &BTreeSet::new(),
        );
        assert_eq!(
            s.partition_due(
                1_999 * MS,
                2_000,
                2_000,
                ServerId(1),
                &ids(&[1, 2]),
                &all,
                None,
                &BTreeSet::new()
            ),
            None
        );
        assert_eq!(
            s.partition_due(
                2_000 * MS,
                2_000,
                2_000,
                ServerId(1),
                &ids(&[1, 2]),
                &all,
                None,
                &BTreeSet::new()
            ),
            Some(ids(&[1, 2]))
        );
        assert_eq!(
            s.partition_due(
                3_500 * MS,
                2_000,
                2_000,
                ServerId(1),
                &ids(&[1, 2]),
                &all,
                None,
                &BTreeSet::new()
            ),
            Some(ids(&[1, 2]))
        );
        // Back to everything visible: no candidate at all.
        assert_eq!(
            s.partition_due(
                4_000 * MS,
                2_000,
                2_000,
                ServerId(1),
                &all,
                &all,
                None,
                &BTreeSet::new()
            ),
            None
        );
    }

    #[test]
    fn a_flickering_server_does_not_hold_back_the_split_of_a_silent_one() {
        // Heavy loss: 4 is gone from 0 s, 3 drops out of the visible set for half a second every second, 2 stays.
        let all = ids(&[1, 2, 3, 4]);
        let mut s = Split::default();
        let mut due = None;
        for step in 0..=8u64 {
            let at = step * 500 * MS;
            let vis = if step % 2 == 0 {
                ids(&[1, 2, 3])
            } else {
                ids(&[1, 2])
            };
            due = s.partition_due(
                at,
                2_000,
                2_000,
                ServerId(1),
                &vis,
                &all,
                None,
                &BTreeSet::new(),
            );
            if due.is_some() {
                assert_eq!(at, 2_000 * MS, "at the settle time, as without the flicker");
                break;
            }
        }
        // The flickering 3 goes with 4; 2, stable, stays.
        assert_eq!(due, Some(ids(&[1, 2])));
    }

    /// A leaf reading its only hub slowly hears another leaf now and then through that hub, and that leaf may look
    /// stable from there: it still partitions itself off alone, as the two are linked only through the hubs it cuts.
    #[test]
    fn a_side_holds_only_servers_linked_without_the_ones_it_cuts() {
        // Hubs 1, 2 and 3, fully meshed; leaf 13 on hub 3, leaf 14 on hub 1.
        let links = BTreeMap::from([
            (ServerId(1), ids(&[2, 3, 14])),
            (ServerId(2), ids(&[1, 3])),
            (ServerId(3), ids(&[1, 2, 13])),
            (ServerId(13), ids(&[3])),
            (ServerId(14), ids(&[1])),
        ]);
        let all = ids(&[1, 2, 3, 13, 14]);
        let mut s = Split::default();
        let vis = ids(&[13, 14]);
        assert_eq!(
            s.partition_due(
                0,
                2_000,
                2_000,
                ServerId(13),
                &vis,
                &all,
                Some(&links),
                &BTreeSet::new()
            ),
            None
        );
        assert_eq!(
            s.partition_due(
                2_000 * MS,
                2_000,
                2_000,
                ServerId(13),
                &vis,
                &all,
                Some(&links),
                &BTreeSet::new()
            ),
            Some(ids(&[13])),
            "14 looks stable, but is linked to 13 only through the hubs"
        );
        let mut s = Split::default();
        s.partition_due(
            0,
            2_000,
            2_000,
            ServerId(13),
            &vis,
            &all,
            None,
            &BTreeSet::new(),
        );
        assert_eq!(
            s.partition_due(
                2_000 * MS,
                2_000,
                2_000,
                ServerId(13),
                &vis,
                &all,
                None,
                &BTreeSet::new()
            ),
            Some(ids(&[13, 14])),
            "unchecked, the stable servers make the side"
        );
        // The healthy side keeps what is linked through it: 14 through hub 1.
        let mut s = Split::default();
        let vis = ids(&[1, 2, 3, 14]);
        s.partition_due(
            0,
            2_000,
            2_000,
            ServerId(1),
            &vis,
            &all,
            Some(&links),
            &BTreeSet::new(),
        );
        assert_eq!(
            s.partition_due(
                2_000 * MS,
                2_000,
                2_000,
                ServerId(1),
                &vis,
                &all,
                Some(&links),
                &BTreeSet::new()
            ),
            Some(ids(&[1, 2, 3, 14]))
        );
    }

    /// A node that is itself losing packets sees every other server flicker: once one of them is due it
    /// partitions itself off alone, instead of naming the others in its side (and taking them onto its branch).
    #[test]
    fn a_node_that_sees_everyone_flicker_partitions_itself_off_alone() {
        let all = ids(&[1, 2, 3, 4]);
        let mut s = Split::default();
        let mut due = None;
        for step in 0..=8u64 {
            let at = step * 500 * MS;
            // 1 is out from 0 s; 3 and 4 come and go.
            let vis = if step % 2 == 0 {
                ids(&[2, 3, 4])
            } else {
                ids(&[2])
            };
            due = s.partition_due(
                at,
                2_000,
                2_000,
                ServerId(2),
                &vis,
                &all,
                None,
                &BTreeSet::new(),
            );
            if due.is_some() {
                break;
            }
        }
        assert_eq!(due, Some(ids(&[2])));
    }

    #[test]
    fn a_server_out_most_of_the_time_is_split_off_without_a_long_break() {
        // 4 comes back for a moment every 1.5 s: never out for the settle time in one go, but out for the
        // reachability timeout plus the settle time within the window.
        let all = ids(&[1, 2, 3, 4]);
        let mut s = Split::default();
        let mut first = None;
        for step in 0..40u64 {
            let at = step * 250 * MS;
            let vis = if step % 6 == 5 {
                all.clone()
            } else {
                ids(&[1, 2, 3])
            };
            if s.partition_due(
                at,
                2_000,
                2_000,
                ServerId(1),
                &vis,
                &all,
                None,
                &BTreeSet::new(),
            ) == Some(ids(&[1, 2, 3]))
            {
                first = Some(at);
                break;
            }
        }
        let at = first.expect("split off");
        // Its time out before it was first seen does not count: 4 s out within the window by about 6.5 s.
        assert!(at <= 7_000 * MS, "{at}");
    }

    #[test]
    fn a_partition_is_emitted_once_per_branch_and_side() {
        let all = ids(&[1, 2, 3]);
        let vis = ids(&[1, 2]);
        let mut s = Split::default();
        s.partition_due(
            0,
            2_000,
            2_000,
            ServerId(1),
            &vis,
            &all,
            None,
            &BTreeSet::new(),
        );
        let side = s.partition_due(
            2_000 * MS,
            2_000,
            2_000,
            ServerId(1),
            &vis,
            &all,
            None,
            &BTreeSet::new(),
        );
        s.partition_sent(side.expect("due"));
        assert_eq!(
            s.partition_due(
                9_000 * MS,
                2_000,
                2_000,
                ServerId(1),
                &vis,
                &all,
                None,
                &BTreeSet::new()
            ),
            None
        );
        // On another branch the same side is a new decision.
        s.on_branch(Some((o(9), 1)));
        s.partition_due(
            10_000 * MS,
            2_000,
            2_000,
            ServerId(1),
            &vis,
            &all,
            None,
            &BTreeSet::new(),
        );
        assert_eq!(
            s.partition_due(
                12_000 * MS,
                2_000,
                2_000,
                ServerId(1),
                &vis,
                &all,
                None,
                &BTreeSet::new()
            ),
            Some(vis)
        );
    }

    /// Heal damping: the second Partition cutting a server off within 15 minutes holds its heal for 15 s, each
    /// further one doubles that up to `ping_freq`; 15 minutes without one start afresh.
    #[test]
    fn heal_damping_holds_a_server_cut_off_again_and_again_longer_each_time() {
        let members = ids(&[1, 2, 3]);
        let mut s = Split::default();
        let inc = |_: ServerId| Some(Incarnation(1));
        let cut = |s: &mut Split, at_ms: u64| {
            s.note_side_change(
                Some(&members),
                Some(&ids(&[1, 2])),
                &members,
                at_ms * MS,
                inc,
            );
        };
        let hold = |s: &Split, at_ms: u64| {
            s.heal_hold_ms(ServerId(3), Some(Incarnation(1)), at_ms * MS, 90_000)
        };
        // Never partitioned: the side was all members.
        s.note_side_change(None, Some(&ids(&[1, 2])), &members, 0, inc);
        assert_eq!(hold(&s, 1_000), 0, "the first cut holds nothing");
        assert_eq!(
            s.heal_hold_ms(ServerId(1), Some(Incarnation(1)), 1_000 * MS, 90_000),
            0
        );
        let mut at = 0;
        for expected in [15_000, 30_000, 60_000, 90_000, 90_000] {
            at += 60_000;
            cut(&mut s, at);
            assert_eq!(hold(&s, at), expected, "at {at}");
        }
        // A side that grows back cuts nothing.
        s.note_side_change(
            Some(&ids(&[1, 2])),
            Some(&members),
            &members,
            (at + 1) * MS,
            inc,
        );
        assert_eq!(hold(&s, at + 1), 90_000);
        // A restarted server is not held.
        assert_eq!(
            s.heal_hold_ms(ServerId(3), Some(Incarnation(2)), (at + 1) * MS, 90_000),
            0
        );
        // 15 minutes later it is forgotten, and the next cut is a first one again.
        assert_eq!(hold(&s, at + HEAL_DAMP_FORGET_MS + 1), 0);
        cut(&mut s, at + HEAL_DAMP_FORGET_MS + 1);
        assert_eq!(hold(&s, at + HEAL_DAMP_FORGET_MS + 1), 0);
    }

    /// A Netsplit of the same servers goes out again only once the retry time passed; another set at once.
    #[test]
    fn a_netsplit_is_repeated_only_after_the_retry_time() {
        let mut s = Split::default();
        assert!(s.may_netsplit(&ids(&[3]), 0, 2_000));
        s.note_netsplit(ids(&[3]), 1_000 * MS);
        assert!(!s.may_netsplit(&ids(&[3]), 2_999 * MS, 2_000));
        assert!(s.may_netsplit(&ids(&[3, 4]), 2_999 * MS, 2_000));
        assert!(s.may_netsplit(&ids(&[3]), 3_000 * MS, 2_000));
        // A new branch forgets them.
        s.on_branch(Some((o(9), 1)));
        assert!(s.may_netsplit(&ids(&[3]), 1_001 * MS, 2_000));
    }

    #[test]
    fn a_second_loss_partitions_the_branch_again() {
        // First loss: 4 of {1..5}.
        let all = ids(&[1, 2, 3, 4, 5]);
        let mut s = Split::default();
        let first = ids(&[1, 2, 3, 5]);
        s.partition_due(
            0,
            2_000,
            2_000,
            ServerId(1),
            &first,
            &all,
            None,
            &BTreeSet::new(),
        );
        let side = s.partition_due(
            2_000 * MS,
            2_000,
            2_000,
            ServerId(1),
            &first,
            &all,
            None,
            &BTreeSet::new(),
        );
        assert_eq!(side, Some(first.clone()));
        s.partition_sent(first.clone());
        // The Partition took effect: the branch side is now `first`, everything in it visible.
        s.on_branch(Some((o(1), 7)));
        assert_eq!(
            s.partition_due(
                3_000 * MS,
                2_000,
                2_000,
                ServerId(1),
                &first,
                &first,
                None,
                &BTreeSet::new()
            ),
            None
        );
        // Second loss, 5: a new candidate on the new branch, emitted once it settled.
        let rest = ids(&[1, 2, 3]);
        assert_eq!(
            s.partition_due(
                10_000 * MS,
                2_000,
                2_000,
                ServerId(1),
                &rest,
                &first,
                None,
                &BTreeSet::new()
            ),
            None
        );
        assert_eq!(
            s.partition_due(
                12_000 * MS,
                2_000,
                2_000,
                ServerId(1),
                &rest,
                &first,
                None,
                &BTreeSet::new()
            ),
            Some(rest)
        );
    }

    #[test]
    fn groups_follow_reports_of_reachable_servers() {
        let mut s = Split::default();
        let a = Some((o(1), 5));
        let b = Some((o(3), 7));
        s.on_branch(a);
        s.note_report(ServerId(2), Incarnation(1), a, None, BTreeSet::new(), 0);
        s.note_report(ServerId(3), Incarnation(1), b, None, BTreeSet::new(), 0);
        s.note_report(ServerId(4), Incarnation(1), b, None, BTreeSet::new(), 0);
        let g = s.groups(ServerId(1), &ids(&[1, 2, 3, 4, 5]));
        assert_eq!(g, Groups::from([(a, ids(&[1, 2])), (b, ids(&[3, 4]))]));
        // An older incarnation's report does not replace a newer one's.
        s.note_report(ServerId(3), Incarnation(2), a, None, BTreeSet::new(), 0);
        s.note_report(ServerId(3), Incarnation(1), b, None, BTreeSet::new(), 0);
        assert_eq!(s.groups(ServerId(1), &ids(&[1, 3]))[&a], ids(&[1, 3]));
        // Unreachable servers do not count.
        assert_eq!(
            s.groups(ServerId(1), &ids(&[1])),
            Groups::from([(a, ids(&[1]))])
        );
    }

    #[test]
    fn stranded_only_outside_the_side_with_no_side_server_on_the_branch_for_the_hold() {
        let mut s = Split::default();
        let mine = Some((o(2), 5));
        let other = Some((o(1), 9));
        s.on_branch(mine);
        let side = ids(&[2, 4]);
        // Server 2 of the side reports this branch: it can take this node (3) in.
        s.note_report(ServerId(2), Incarnation(1), mine, None, BTreeSet::new(), 0);
        s.note_report(ServerId(4), Incarnation(1), other, None, BTreeSet::new(), 0);
        let reach = ids(&[1, 2, 3, 4]);
        assert!(!s.stranded_for(0, 10_000, ServerId(3), Some(&side), &reach, false));
        assert!(!s.stranded_for(20_000 * MS, 10_000, ServerId(3), Some(&side), &reach, false));
        // Server 2 moved to another branch: stranded, once the hold has passed.
        s.note_report(ServerId(2), Incarnation(1), other, None, BTreeSet::new(), 0);
        assert!(!s.stranded_for(30_000 * MS, 10_000, ServerId(3), Some(&side), &reach, false));
        assert!(!s.stranded_for(39_999 * MS, 10_000, ServerId(3), Some(&side), &reach, false));
        assert!(s.stranded_for(40_000 * MS, 10_000, ServerId(3), Some(&side), &reach, false));
        // A server inside its side, or a node that never partitioned, is never stranded; the hold starts over.
        assert!(!s.stranded_for(41_000 * MS, 10_000, ServerId(2), Some(&side), &reach, false));
        assert!(!s.stranded_for(42_000 * MS, 10_000, ServerId(3), None, &reach, false));
        assert!(!s.stranded_for(50_000 * MS, 10_000, ServerId(3), Some(&side), &reach, false));
        // Unreachable side servers cannot take it in either, whatever they last reported.
        s.note_report(ServerId(2), Incarnation(1), mine, None, BTreeSet::new(), 0);
        assert!(!s.stranded_for(55_000 * MS, 10_000, ServerId(3), Some(&side), &reach, false));
        assert!(!s.stranded_for(
            60_000 * MS,
            10_000,
            ServerId(3),
            Some(&side),
            &ids(&[1, 3, 4]),
            false
        ));
        assert!(s.stranded_for(
            70_000 * MS,
            10_000,
            ServerId(3),
            Some(&side),
            &ids(&[1, 3, 4]),
            false
        ));
        // A new branch resets the hold.
        s.on_branch(other);
        assert!(!s.stranded_for(
            70_000 * MS,
            10_000,
            ServerId(3),
            Some(&side),
            &ids(&[1, 3]),
            false
        ));
    }

    /// Lag sim `packet_loss` ("hubs h2+h3 50% loss"): h2 followed h1's Partition `{1,2,11,14}` before it held
    /// h1's events below it; h1, l1 and l4 moved on to other branches and pruned those events, so h2's cut never
    /// covered its branch fence, it never offered, and the heal waited for its group for good.
    #[test]
    fn stranded_inside_the_side_when_it_cannot_offer_and_produces_its_group() {
        let mut s = Split::default();
        let mine = Some((o(1), 135));
        let other = Some((o(1), 371));
        s.on_branch(mine);
        let side = ids(&[1, 2, 11, 14]);
        for srv in [1, 11, 14] {
            s.note_report(
                ServerId(srv),
                Incarnation(1),
                other,
                None,
                BTreeSet::new(),
                0,
            );
        }
        let reach = ids(&[1, 2, 3, 11, 12, 13, 14]);
        // A node that can offer is not stranded, whatever its side's servers report.
        assert!(!s.stranded_for(0, 10_000, ServerId(2), Some(&side), &reach, false));
        assert!(!s.stranded_for(20_000 * MS, 10_000, ServerId(2), Some(&side), &reach, false));
        // One that cannot, while no lower server of its side reports its branch: stranded once the hold has passed.
        assert!(!s.stranded_for(30_000 * MS, 10_000, ServerId(2), Some(&side), &reach, true));
        assert!(!s.stranded_for(39_999 * MS, 10_000, ServerId(2), Some(&side), &reach, true));
        assert!(s.stranded_for(40_000 * MS, 10_000, ServerId(2), Some(&side), &reach, true));
        // A higher server of the side on the branch does not keep it: it is the group's producer.
        s.note_report(ServerId(14), Incarnation(1), mine, None, BTreeSet::new(), 0);
        assert!(s.stranded_for(41_000 * MS, 10_000, ServerId(2), Some(&side), &reach, true));
        // A lower one does: that server produces the group's side state.
        s.note_report(ServerId(1), Incarnation(1), mine, None, BTreeSet::new(), 0);
        assert!(!s.stranded_for(42_000 * MS, 10_000, ServerId(2), Some(&side), &reach, true));
        // Unless it is unreachable.
        assert!(!s.stranded_for(
            43_000 * MS,
            10_000,
            ServerId(2),
            Some(&side),
            &ids(&[2, 14]),
            true
        ));
        assert!(s.stranded_for(
            53_000 * MS,
            10_000,
            ServerId(2),
            Some(&side),
            &ids(&[2, 14]),
            true
        ));
    }

    #[test]
    fn a_failed_heal_holds_back_new_attempts_but_not_another_sides() {
        let mut s = Split::default();
        let mine = Some((o(1), 1));
        let other = Some((o(9), 1));
        s.on_branch(mine);
        let groups = Groups::from([(mine, ids(&[1])), (other, ids(&[9]))]);
        assert_eq!(s.failed_heal_until(90_000), 0);
        let offer = |hash: u8| SideOffer {
            branch: (o(9), 1),
            side_ref: SideRef {
                side: ids(&[9]),
                cut: BTreeMap::new(),
                max_stamp: Stamp::ZERO,
                hash: [hash; 32],
            },
        };
        // The other side's offer of the attempt that fails, heard before the failure.
        s.note_report(
            ServerId(9),
            Incarnation(1),
            other,
            Some(offer(1)),
            BTreeSet::new(),
            1_000 * MS,
        );
        assert!(s.other_offer_heard(&groups, None));
        s.note_failed_heal(10_000 * MS);
        assert_eq!(s.failed_heal_until(90_000), 25_000 * MS);
        assert!(
            !s.new_attempt_heard(&groups, 10_000 * MS, 5_000),
            "the failed attempt's offer is no new attempt"
        );
        // The same offer heard again keeps its time; a new one starts a new attempt.
        s.note_report(
            ServerId(9),
            Incarnation(1),
            other,
            Some(offer(1)),
            BTreeSet::new(),
            12_000 * MS,
        );
        assert!(!s.new_attempt_heard(&groups, 12_000 * MS, 5_000));
        s.note_report(
            ServerId(9),
            Incarnation(1),
            other,
            Some(offer(2)),
            BTreeSet::new(),
            13_000 * MS,
        );
        assert!(s.new_attempt_heard(&groups, 13_000 * MS, 5_000));
        assert!(
            !s.new_attempt_heard(&groups, 18_000 * MS, 5_000),
            "too late to join: the attempt is near its end"
        );
        // Further failures double the hold, up to the cap.
        s.note_failed_heal(30_000 * MS);
        assert_eq!(s.failed_heal_until(90_000), 60_000 * MS);
        s.note_failed_heal(70_000 * MS);
        s.note_failed_heal(80_000 * MS);
        assert_eq!(s.failed_heal_until(90_000), 170_000 * MS);
        // Forgotten after a long quiet spell.
        s.note_failed_heal(80_000 * MS + HEAL_DAMP_FORGET_MS * MS + MS);
        assert_eq!(
            s.failed_heal_until(90_000),
            80_000 * MS + HEAL_DAMP_FORGET_MS * MS + MS + HEAL_DAMP_BASE_MS * MS
        );
    }

    #[test]
    fn divergence_must_stand_for_the_settle_time() {
        let mut s = Split::default();
        let one = Groups::from([(None, ids(&[1, 2]))]);
        assert!(!s.divergence_settled(0, 2_000, 0, &one));
        let two = Groups::from([(Some((o(1), 1)), ids(&[1])), (Some((o(2), 1)), ids(&[2]))]);
        assert!(!s.divergence_settled(0, 2_000, 0, &two));
        assert!(!s.divergence_settled(1_999 * MS, 2_000, 0, &two));
        assert!(s.divergence_settled(2_000 * MS, 2_000, 0, &two));
        assert!(!s.divergence_settled(2_100 * MS, 2_000, 0, &one));
        assert!(!s.divergence_settled(2_200 * MS, 2_000, 0, &two));
        // Held by heal damping: a checkpoint (a new branch of the same servers) does not restart the timer.
        let checkpointed =
            Groups::from([(Some((o(1), 2)), ids(&[1])), (Some((o(2), 1)), ids(&[2]))]);
        assert!(!s.divergence_settled(3_000 * MS, 2_000, 15_000, &two));
        assert!(!s.divergence_settled(10_000 * MS, 2_000, 15_000, &checkpointed));
        assert!(s.divergence_settled(17_200 * MS, 2_000, 15_000, &checkpointed));
        assert!(
            !s.divergence_settled(17_300 * MS, 2_000, 0, &checkpointed),
            "not damped: a new branch restarts it"
        );
    }

    #[test]
    fn a_damped_hold_runs_on_while_the_side_applies_a_checkpoint() {
        let mut s = Split::default();
        s.note_branch_side(Some(&ids(&[1, 2, 3])));
        let held = Groups::from([
            (Some((o(1), 1)), ids(&[1, 2, 3])),
            (Some((o(9), 1)), ids(&[9])),
        ]);
        assert!(!s.divergence_settled(0, 2_000, 15_000, &held));
        // The leader took a checkpoint that server 3 has not applied yet: the side spans two branches for a while.
        let applying = Groups::from([
            (Some((o(1), 1)), ids(&[3])),
            (Some((o(1), 2)), ids(&[1, 2])),
            (Some((o(9), 1)), ids(&[9])),
        ]);
        assert!(!s.divergence_settled(5_000 * MS, 2_000, 15_000, &applying));
        let after = Groups::from([
            (Some((o(1), 2)), ids(&[1, 2, 3])),
            (Some((o(9), 1)), ids(&[9])),
        ]);
        assert!(s.divergence_settled(15_000 * MS, 2_000, 15_000, &after));
        // This node's own checkpoint (its branch changes, its side does not) does not restart it either.
        s.on_branch(Some((o(1), 3)));
        s.note_branch_side(Some(&ids(&[1, 2, 3])));
        let own = Groups::from([
            (Some((o(1), 3)), ids(&[1, 2, 3])),
            (Some((o(9), 1)), ids(&[9])),
        ]);
        assert!(s.divergence_settled(15_500 * MS, 2_000, 15_000, &own));
        // A server coming into reach restarts it.
        let grown = Groups::from([
            (Some((o(1), 2)), ids(&[1, 2, 3])),
            (Some((o(9), 1)), ids(&[8, 9])),
        ]);
        assert!(!s.divergence_settled(16_000 * MS, 2_000, 15_000, &grown));
        // So does a server going out of reach.
        assert!(s.divergence_settled(31_000 * MS, 2_000, 15_000, &grown));
        let lost = Groups::from([
            (Some((o(1), 2)), ids(&[1, 2])),
            (Some((o(9), 1)), ids(&[8, 9])),
        ]);
        assert!(!s.divergence_settled(32_000 * MS, 2_000, 15_000, &lost));
        // A heal's Merge (the side changes) restarts it, even while the same servers stay in reach.
        assert!(s.divergence_settled(47_000 * MS, 2_000, 15_000, &lost));
        assert_eq!(s.diverged_ms(47_000 * MS), 15_000);
        s.note_branch_side(Some(&ids(&[1, 2, 8, 9])));
        assert_eq!(s.diverged_ms(47_000 * MS), 0);
        assert!(!s.divergence_settled(48_000 * MS, 2_000, 15_000, &lost));
    }

    #[test]
    fn a_damped_hold_runs_on_when_the_side_shrinks_and_restarts_when_it_grows() {
        let mut s = Split::default();
        // A cut-off ended before this side partitioned: its branch side still names everyone.
        s.note_branch_side(Some(&ids(&[1, 2, 8, 9])));
        let apart = Groups::from([
            (Some((o(1), 1)), ids(&[1, 2])),
            (Some((o(8), 1)), ids(&[8, 9])),
        ]);
        assert!(!s.divergence_settled(0, 2_000, 15_000, &apart));
        assert!(s.divergence_settled(15_000 * MS, 2_000, 15_000, &apart));
        // Only then it partitions the far side off (it heard that side's offer): the settle time starts over, the
        // hold does not.
        s.on_branch(Some((o(1), 2)));
        s.note_branch_side(Some(&ids(&[1, 2])));
        let partitioned = Groups::from([
            (Some((o(1), 2)), ids(&[1, 2])),
            (Some((o(8), 1)), ids(&[8, 9])),
        ]);
        assert_eq!(s.diverged_ms(15_000 * MS), 0);
        assert!(!s.divergence_settled(15_500 * MS, 2_000, 15_000, &partitioned));
        assert!(!s.divergence_settled(17_400 * MS, 2_000, 15_000, &partitioned));
        assert!(s.divergence_settled(17_500 * MS, 2_000, 15_000, &partitioned));
        // From a never partitioned branch (the whole network) too.
        let mut s = Split::default();
        assert!(!s.divergence_settled(0, 2_000, 15_000, &apart));
        s.note_branch_side(Some(&ids(&[1, 2])));
        assert!(!s.divergence_settled(15_000 * MS, 2_000, 15_000, &partitioned));
        assert!(s.divergence_settled(17_000 * MS, 2_000, 15_000, &partitioned));
        // A side that takes servers in restarts the hold, even with the same servers in reach.
        s.note_branch_side(Some(&ids(&[1, 2, 8])));
        assert!(!s.divergence_settled(20_000 * MS, 2_000, 15_000, &partitioned));
        assert!(!s.divergence_settled(34_999 * MS, 2_000, 15_000, &partitioned));
        assert!(s.divergence_settled(35_000 * MS, 2_000, 15_000, &partitioned));
    }

    #[test]
    fn merge_refs_need_an_offer_for_every_group() {
        let a = (o(1), 5);
        let b = (o(3), 7);
        let mut s = Split::default();
        s.on_branch(Some(a));
        let groups = Groups::from([(Some(a), ids(&[1, 2])), (Some(b), ids(&[3, 4]))]);
        assert_eq!(s.merge_refs(&groups), None);
        let blob = SideState {
            state: State::new(),
        };
        s.offer(side_offer(a, &[1, 2], 1), blob.clone(), Stamp::ZERO, 0);
        assert_eq!(s.merge_refs(&groups), None, "no offer of b yet");
        // An offer naming another branch does not count for b.
        s.note_report(
            ServerId(4),
            Incarnation(1),
            Some(b),
            Some(side_offer(a, &[3], 9)),
            BTreeSet::new(),
            0,
        );
        assert_eq!(s.merge_refs(&groups), None);
        s.note_report(
            ServerId(3),
            Incarnation(1),
            Some(b),
            Some(side_offer(b, &[3, 4], 2)),
            BTreeSet::new(),
            0,
        );
        let refs = s.merge_refs(&groups).expect("all offers");
        assert_eq!(
            refs.iter().map(|r| r.hash[0]).collect::<Vec<_>>(),
            vec![1, 2]
        );
        // A group that never partitioned cannot be merged.
        let with_none = Groups::from([(None, ids(&[5])), (Some(a), ids(&[1]))]);
        assert_eq!(s.merge_refs(&with_none), None);
    }

    /// Heal roles leave out servers outside their branch's side (joined by snapshot): the own branch's by its side,
    /// another branch's by the side of its offer; a group without an offer yet stands as it is.
    #[test]
    fn role_groups_leave_out_servers_outside_their_branch_side() {
        let a = (o(2), 9);
        let b = (o(4), 7);
        let c = (o(5), 3);
        let mut s = Split::default();
        s.on_branch(Some(a));
        let groups = Groups::from([
            (Some(a), ids(&[1, 2, 3, 5])),
            (Some(b), ids(&[4, 6])),
            (Some(c), ids(&[7])),
        ]);
        s.note_report(
            ServerId(6),
            Incarnation(1),
            Some(b),
            Some(side_offer(b, &[6], 1)),
            BTreeSet::new(),
            0,
        );
        let roles = s.role_groups(&groups, Some(&ids(&[2, 3, 5])));
        assert_eq!(
            roles,
            Groups::from([
                (Some(a), ids(&[2, 3, 5])),
                (Some(b), ids(&[6])),
                (Some(c), ids(&[7])),
            ])
        );
        // The lowest of all, server 1, leads no heal: server 2 does.
        assert_eq!(roles.values().flatten().min(), Some(&ServerId(2)));
        // Never partitioned: nobody is outside.
        assert_eq!(s.role_groups(&groups, None)[&Some(a)], ids(&[1, 2, 3, 5]));
    }

    /// "A stale branch at a heal" (campaign `kill_hub_then_owner_8s_*`): l1 (4) died after the Partition to
    /// {2 3 4 5} and restarted (incarnation 2) on that branch; the hubs (2 3) and l2 (5) are on the later branch
    /// {2 3 5} that partitioned l1's old incarnation off; restarted h1 (1) is alone on {1}. Only l1's branch is stale:
    /// it cuts {2 3 5} (partitions to {4}); the others cut nothing, and the leader does not merge while a named side
    /// is stale. Not stale: the same sides when the hubs' cut knows l1 at its current incarnation (it stayed up, as in
    /// a flap: the server that left partitioned on its own), and a node that merely lags behind a Partition whose side
    /// holds it.
    #[test]
    fn a_branch_whose_servers_partitioned_it_off_while_it_was_down_is_stale() {
        let old = (o(2), 4);
        let new = (o(2), 9);
        let alone = (o(1), 2);
        let l1 = |inc: u64| OriginId {
            server: ServerId(4),
            incarnation: Incarnation(inc),
        };
        let with_cut = |mut offer: SideOffer, cut: &[OriginId]| {
            offer.side_ref.cut = cut.iter().map(|o| (*o, 3)).collect();
            offer
        };
        let roles = Groups::from([
            (Some(alone), ids(&[1])),
            (Some(old), ids(&[4])),
            (Some(new), ids(&[2, 3, 5])),
        ]);
        let offers = |knows: OriginId| {
            [
                (ServerId(1), alone, side_offer(alone, &[1], 1)),
                (ServerId(4), old, side_offer(old, &[2, 3, 4, 5], 2)),
                (
                    ServerId(2),
                    new,
                    with_cut(side_offer(new, &[2, 3, 5], 3), &[o(2), knows]),
                ),
            ]
        };
        let split_on = |branch: BranchId, knows: OriginId| {
            let mut s = Split::default();
            s.on_branch(Some(branch));
            for (server, b, offer) in offers(knows) {
                let inc = if server == ServerId(4) { 2 } else { 1 };
                if b != branch {
                    s.note_report(
                        server,
                        Incarnation(inc),
                        Some(b),
                        Some(offer),
                        BTreeSet::new(),
                        0,
                    );
                }
            }
            s
        };
        let me = |server: u32, inc: u64| OriginId {
            server: ServerId(server),
            incarnation: Incarnation(inc),
        };
        let stale = split_on(old, l1(1));
        assert_eq!(
            stale.claimed_elsewhere(me(4, 2), &roles, &ids(&[2, 3, 4, 5]), &BTreeMap::new()),
            ids(&[2, 3, 5])
        );
        let hubs = split_on(new, l1(1));
        assert!(
            hubs.claimed_elsewhere(me(2, 1), &roles, &ids(&[2, 3, 5]), &BTreeMap::new())
                .is_empty()
        );
        assert!(
            split_on(alone, l1(1))
                .claimed_elsewhere(me(1, 1), &roles, &ids(&[1]), &BTreeMap::new())
                .is_empty()
        );
        // The leader (h1) waits for the stale branch to partition; once it did ({4}), the sides merge.
        let leader = split_on(alone, l1(1));
        let refs: Vec<SideRef> = offers(l1(1))
            .iter()
            .map(|(_, _, o)| o.side_ref.clone())
            .collect();
        assert!(leader.names_stale_branch(me(1, 1), &roles, &refs));
        let mut after = refs.clone();
        after[1].side = ids(&[4]);
        assert!(!leader.names_stale_branch(me(1, 1), &roles, &after));
        // Up all along (the hubs' cut knows l1's current incarnation, a flap): two sides may not name one server
        // either.
        let up = split_on(old, l1(2));
        let refs_up: Vec<SideRef> = offers(l1(2))
            .iter()
            .map(|(_, _, o)| o.side_ref.clone())
            .collect();
        assert_eq!(
            up.claimed_elsewhere(me(4, 2), &roles, &ids(&[2, 3, 4, 5]), &BTreeMap::new()),
            ids(&[2, 3, 5])
        );
        assert!(split_on(alone, l1(2)).names_stale_branch(me(1, 1), &roles, &refs_up));
    }

    /// A mutual claim: h1 (1) partitioned from {1 3 4} to {1 4} while h4 (4), whose
    /// only path to h1 ran through a third branch, never applied that Partition and stayed on {1 3 4} with h1's
    /// events up to 25 (h1's side holds 42). Each side names the other's server. h4's view of h1 is older than h1's
    /// own: h4 cuts {1} (partitions to {3 4}), and the leader waits for it. h1's view of h4 is not older: h1 cuts
    /// nothing until h4's side holds none of h1's servers, then cuts {4} by the plain claim rule. When h4's view of h1
    /// is current, nothing changes.
    #[test]
    fn a_side_that_claims_another_groups_server_with_an_older_view_of_it_partitions_it_off() {
        let h1 = o(1);
        let h4 = o(4);
        let old = (h1, 19);
        let new = (h1, 39);
        let roles = Groups::from([(Some(new), ids(&[1])), (Some(old), ids(&[4]))]);
        let cut = |c1: u64, c4: u64| BTreeMap::from([(h1, c1), (h4, c4)]);
        let mut h1_offer = side_offer(new, &[1, 4], 1);
        h1_offer.side_ref.cut = cut(42, 3);
        let mut h4_offer = side_offer(old, &[1, 3, 4], 2);
        h4_offer.side_ref.cut = cut(25, 3);
        let on = |branch: BranchId, other: ServerId, offer: &SideOffer| {
            let mut s = Split::default();
            s.on_branch(Some(branch));
            s.note_report(
                other,
                Incarnation(1),
                Some(offer.branch),
                Some(offer.clone()),
                BTreeSet::new(),
                0,
            );
            s
        };
        let at_h4 = on(old, ServerId(1), &h1_offer);
        let side4 = ids(&[1, 3, 4]);
        assert_eq!(
            at_h4.claimed_elsewhere(h4, &roles, &side4, &cut(25, 3)),
            ids(&[1])
        );
        assert!(
            at_h4
                .claimed_elsewhere(h4, &roles, &side4, &cut(42, 3))
                .is_empty(),
            "a current view is merged as it is"
        );
        let at_h1 = on(new, ServerId(4), &h4_offer);
        assert!(
            at_h1
                .claimed_elsewhere(h1, &roles, &ids(&[1, 4]), &cut(42, 3))
                .is_empty()
        );
        // In `roles` order: the old branch first.
        let refs = vec![h4_offer.side_ref.clone(), h1_offer.side_ref.clone()];
        assert!(at_h1.names_stale_branch(h1, &roles, &refs));
        // h4 partitioned to {3 4}: h1 cuts {4}, and once it partitioned to {1} the sides merge.
        let mut h4_after = side_offer((h4, 1), &[3, 4], 3);
        h4_after.side_ref.cut = cut(25, 4);
        let roles = Groups::from([(Some(new), ids(&[1])), (Some((h4, 1)), ids(&[4]))]);
        let at_h1 = on(new, ServerId(4), &h4_after);
        assert_eq!(
            at_h1.claimed_elsewhere(h1, &roles, &ids(&[1, 4]), &cut(42, 3)),
            ids(&[4])
        );
        let mut h1_after = h1_offer.clone();
        h1_after.side_ref.side = ids(&[1]);
        assert!(!at_h1.names_stale_branch(h1, &roles, &[h1_after.side_ref, h4_after.side_ref]));
    }

    #[test]
    fn merges_are_not_repeated_for_the_same_offers() {
        let mut s = Split::default();
        assert!(s.may_merge(&[[1; 32]], 0, 10_000));
        s.merge_sent(vec![[1; 32]], 0);
        assert!(!s.may_merge(&[[1; 32]], 60_000 * MS, 10_000));
        assert!(!s.may_merge(&[[2; 32]], 9_999 * MS, 10_000));
        assert!(s.may_merge(&[[2; 32]], 10_000 * MS, 10_000));
        s.on_branch(Some((o(1), 1)));
        assert!(s.may_merge(&[[1; 32]], 0, 10_000));
    }

    #[test]
    fn an_offer_caps_until_it_ends_and_its_blob_is_kept() {
        let mut s = Split::default();
        let a = (o(1), 5);
        s.on_branch(Some(a));
        let blob = SideState {
            state: State::new(),
        };
        let cap = Stamp {
            wall_ms: 7,
            ..Stamp::ZERO
        };
        s.offer(side_offer(a, &[1], 1), blob.clone(), cap, 0);
        assert_eq!(s.cap(), Some(cap));
        s.expire_offer(9_999 * MS, 10_000);
        assert_eq!(s.cap(), Some(cap));
        s.expire_offer(10_000 * MS, 10_000);
        assert_eq!(s.cap(), None);
        assert_eq!(s.offered_blob(&blob.hash()), Some(&blob));
        // A branch change ends an offer too.
        s.offer(side_offer(a, &[1], 1), blob.clone(), cap, 0);
        s.on_branch(None);
        assert_eq!(s.own_offer(), None);
        assert_eq!(s.kept.len(), 1, "kept once");
    }

    #[test]
    fn a_merge_waits_until_every_server_of_the_heal_holds_every_side_state() {
        let a = (o(1), 5);
        let b = (o(3), 7);
        let mut s = Split::default();
        s.on_branch(Some(a));
        let blob = SideState {
            state: State::new(),
        };
        s.offer(side_offer(a, &[1], 1), blob, Stamp::ZERO, 0);
        s.note_report(
            ServerId(3),
            Incarnation(1),
            Some(b),
            Some(side_offer(b, &[3, 4], 2)),
            BTreeSet::from([[2; 32]]),
            0,
        );
        s.note_report(
            ServerId(4),
            Incarnation(1),
            Some(b),
            None,
            BTreeSet::new(),
            0,
        );
        let servers = ids(&[1, 3, 4]);
        assert_eq!(s.heal_offers(&servers), BTreeSet::from([[1; 32], [2; 32]]));
        assert_eq!(s.heal_offers(&ids(&[1])), BTreeSet::from([[1; 32]]));
        let hashes = [[1; 32], [2; 32]];
        assert!(
            !s.all_hold(ServerId(1), &servers, &hashes),
            "3 and 4 lack 1"
        );
        s.note_report(
            ServerId(3),
            Incarnation(1),
            Some(b),
            Some(side_offer(b, &[3, 4], 2)),
            BTreeSet::from([[1; 32], [2; 32]]),
            0,
        );
        assert!(!s.all_hold(ServerId(1), &servers, &hashes), "4 lacks both");
        s.note_report(
            ServerId(4),
            Incarnation(1),
            Some(b),
            None,
            BTreeSet::from([[1; 32], [2; 32]]),
            0,
        );
        assert!(s.all_hold(ServerId(1), &servers, &hashes));
        // A Hello keeps what the same incarnation's beacon reported on the same branch.
        s.note_hello(ServerId(4), Incarnation(1), Some(b), 0);
        assert!(s.all_hold(ServerId(1), &servers, &hashes));
        // A new incarnation holds nothing yet.
        s.note_hello(ServerId(4), Incarnation(2), Some(b), 0);
        assert!(!s.all_hold(ServerId(1), &servers, &hashes));
    }

    #[test]
    fn prefetched_side_states_are_served_and_bounded() {
        let mut s = Split::default();
        let blobs: Vec<SideState> = (0..=PREFETCHED_BLOBS as u64)
            .map(|i| SideState {
                state: State {
                    rules_version: i as u16,
                    ..State::new()
                },
            })
            .collect();
        for b in &blobs {
            s.keep_prefetched(b.clone(), &BTreeSet::new());
            s.keep_prefetched(b.clone(), &BTreeSet::new());
        }
        assert_eq!(s.prefetched.len(), PREFETCHED_BLOBS, "once each, bounded");
        assert_eq!(s.offered_blob(&blobs[0].hash()), None, "oldest dropped");
        let last = &blobs[PREFETCHED_BLOBS];
        assert_eq!(s.offered_blob(&last.hash()), Some(last));
    }

    #[test]
    fn prefetched_side_states_still_on_offer_are_never_dropped() {
        // A heal of more groups than the bound: every side state stays until the Merge, and the one no longer on
        // offer goes first.
        let blobs: Vec<SideState> = (0..PREFETCHED_BLOBS as u64 + 3)
            .map(|i| SideState {
                state: State {
                    rules_version: i as u16,
                    ..State::new()
                },
            })
            .collect();
        let stale = &blobs[0];
        let on_offer: BTreeSet<[u8; 32]> = blobs[1..].iter().map(SideState::hash).collect();
        let mut s = Split::default();
        for b in &blobs {
            s.keep_prefetched(b.clone(), &on_offer);
        }
        assert_eq!(s.offered_blob(&stale.hash()), None, "not on offer: dropped");
        assert_eq!(s.prefetched.len(), blobs.len() - 1);
        for b in &blobs[1..] {
            assert_eq!(s.offered_blob(&b.hash()), Some(b), "on offer: kept");
        }
        // Once the heal is over, the next one brings them back to the bound, oldest first.
        let next = SideState {
            state: State {
                rules_version: 100,
                ..State::new()
            },
        };
        s.keep_prefetched(next.clone(), &BTreeSet::from([next.hash()]));
        assert_eq!(s.prefetched.len(), PREFETCHED_BLOBS);
        assert_eq!(s.offered_blob(&next.hash()), Some(&next));
        assert_eq!(s.offered_blob(&blobs[1].hash()), None, "oldest dropped");
    }

    fn chunk(request_id: u64, index: u32, total: u32, data: &[u8]) -> SnapshotChunk {
        SnapshotChunk {
            request_id,
            index,
            total,
            data: data.to_vec(),
        }
    }

    #[test]
    fn blob_fetch_tries_each_link_and_checks_the_hash() {
        let blob = SideState {
            state: State::new(),
        };
        let hash = blob.hash();
        let links = [LinkId(1), LinkId(2)];
        let mut s = Split::default();
        let (l, id) = s.begin_fetch(hash, &links, 0, 2_000).expect("a link");
        assert_eq!(l, LinkId(1));
        assert_ne!(id & BLOB_REQUEST_BIT, 0);
        assert_eq!(s.begin_fetch(hash, &links, 0, 2_000), None, "one at a time");
        // Another request's chunk, or another link's, is not ours.
        assert_eq!(
            s.on_chunk(LinkId(2), chunk(id, 0, 1, &[]), 1 << 20),
            BlobChunk::Ignored
        );
        // Link 1 does not hold it.
        assert_eq!(
            s.on_chunk(LinkId(1), chunk(id, 0, 0, &[]), 1 << 20),
            BlobChunk::Failed
        );
        let (l, id) = s.begin_fetch(hash, &links, 0, 2_000).expect("next link");
        assert_eq!(l, LinkId(2));
        let bytes = ircu3_core::encoding::encode(&blob);
        let (a, b) = bytes.split_at(bytes.len() / 2);
        assert_eq!(
            s.on_chunk(l, chunk(id, 0, 2, a), 1 << 20),
            BlobChunk::Partial
        );
        assert_eq!(
            s.on_chunk(l, chunk(id, 1, 2, b), 1 << 20),
            BlobChunk::Complete(Box::new(blob))
        );
        assert!(!s.fetching());
    }

    /// A round ends for a hash only once every established link failed it: a tick in the middle of a sweep (a
    /// round trip longer than the beacon tick) does not send the fetch back to the first links, which would keep
    /// asking the same peers that lack the side state and never reach the one that holds it.
    #[test]
    fn a_new_round_keeps_a_sweep_in_progress() {
        let links = [LinkId(1), LinkId(2), LinkId(3)];
        let mut s = Split::default();
        let (l, _) = s.begin_fetch([0; 32], &links, 0, 2_000).expect("a link");
        assert_eq!(l, LinkId(1));
        s.fail_fetch();
        s.new_round(&links);
        let (l, _) = s.begin_fetch([0; 32], &links, 0, 2_000).expect("next");
        assert_eq!(l, LinkId(2), "the sweep goes on after a tick");
        s.fail_fetch();
        s.new_round(&links);
        let (l, _) = s.begin_fetch([0; 32], &links, 0, 2_000).expect("last");
        assert_eq!(l, LinkId(3));
        s.fail_fetch();
        // Every link failed it: nothing until the next round, which starts over.
        assert_eq!(s.begin_fetch([0; 32], &links, 0, 2_000), None);
        s.new_round(&links);
        let (l, _) = s.begin_fetch([0; 32], &links, 0, 2_000).expect("again");
        assert_eq!(l, LinkId(1));
        s.fail_fetch();
        // A sweep whose untried links are all gone is exhausted too.
        s.new_round(&links[..1]);
        let (l, _) = s.begin_fetch([0; 32], &links[..1], 0, 2_000).expect("over");
        assert_eq!(l, LinkId(1));
    }

    #[test]
    fn blob_fetch_fails_on_a_wrong_hash_timeout_or_lost_link() {
        let other = SideState {
            state: State {
                rules_version: 4,
                ..State::new()
            },
        };
        let links = [LinkId(1), LinkId(2)];
        let mut s = Split::default();
        let (l, id) = s.begin_fetch([0; 32], &links, 0, 2_000).expect("a link");
        let bytes = ircu3_core::encoding::encode(&other);
        assert_eq!(
            s.on_chunk(l, chunk(id, 0, 1, &bytes), 1 << 20),
            BlobChunk::Failed
        );
        let (l, _) = s.begin_fetch([0; 32], &links, 0, 2_000).expect("next");
        assert_eq!(l, LinkId(2));
        s.check_fetch(2_000 * MS, None);
        assert!(s.fetching(), "deadline is inclusive");
        s.check_fetch(2_000 * MS + 1, None);
        assert!(!s.fetching());
        // Every link tried: nothing until the next round, while another hash is still tried.
        assert_eq!(s.begin_fetch([0; 32], &links, 0, 2_000), None);
        let (l, _) = s
            .begin_fetch([1; 32], &links, 0, 2_000)
            .expect("other hash");
        assert_eq!(l, LinkId(1));
        s.fail_fetch();
        s.new_round(&links);
        let (l, _) = s.begin_fetch([0; 32], &links, 0, 2_000).expect("again");
        assert_eq!(l, LinkId(1));
        s.check_fetch(0, Some(LinkId(1)));
        assert!(!s.fetching());
        // Too large.
        let (l, id) = s.begin_fetch([0; 32], &links, 0, 2_000).expect("again");
        assert_eq!(
            s.on_chunk(l, chunk(id, 0, 1, &[0; 10]), 9),
            BlobChunk::Failed
        );
    }
}
