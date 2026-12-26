//! Splits on the node (split-semantics.md §4 Node): Partition emission, offers and the Merge,
//! blob transfer, delivery over subsumed ranges, and the branch-scoped wants. The decisions are in `split.rs`.

use std::collections::{BTreeMap, BTreeSet};

use ircu3_core::encoding::encode;
use ircu3_core::event::{Payload, SideRef};
use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{OriginId, ServerId};
use ircu3_core::log::BlobStall;
use ircu3_core::merge::SideState;

use super::{MAX_FUTURE_SKEW_MS, Node};
use crate::frame::{
    BranchId, Frame, SNAPSHOT_CHUNK_BYTES, SideOffer, SnapshotChunk, SnapshotRequest,
};
use crate::io::{LinkId, Phase};
use crate::rebase;
use crate::split::{BLOB_REQUEST_BIT, BlobChunk, Groups};

/// An offer stands at most this many merge settle times (its frontier cap with it).
const OFFER_TTL_SETTLES: u64 = 5;

impl Node {
    /// This node's branch (`Log::branch_id`).
    pub fn branch(&self) -> Option<BranchId> {
        self.log.branch_id()
    }

    /// The servers of this node's branch (`Log::branch_side`); `None` while it never partitioned.
    pub fn branch_side(&self) -> Option<&BTreeSet<ServerId>> {
        self.log.branch_side()
    }

    /// What this node holds, by kind (the long-split memory bound).
    pub fn footprint(&self) -> Footprint {
        Footprint {
            log_len: self.log.uncompacted_len(),
            archive_len: self.log.archive_len(),
            aside_len: self.log.aside_len(),
            pending: self.delivery.pending_total(),
            msgbuf: self.msgbuf.held_len(),
            blobs: self.blob_archive.len() as u64,
        }
    }

    /// Whether this node holds event `(origin, seq)` in any form (placed, unplaced, held aside or archived).
    pub fn holds_event(&self, origin: OriginId, seq: u64) -> bool {
        self.log.get(origin, seq).is_some()
    }

    /// Whether event `(origin, seq)` is in this node's state: every event of `origin` up to `seq` applied
    /// (`Log::applied_seq_vector`). An event this node created can be held without applying, e.g. foreign to the branch
    /// while the node is not yet taken into its side.
    pub fn event_applied(&self, origin: OriginId, seq: u64) -> bool {
        self.log
            .applied_seq_vector()
            .get(&origin)
            .is_some_and(|n| *n >= seq)
    }

    /// The branch side, or every member while the node never partitioned.
    pub(super) fn side_now(&self) -> BTreeSet<ServerId> {
        self.log
            .branch_side()
            .cloned()
            .unwrap_or_else(|| self.network.member_ids())
    }

    pub(super) fn offer_ttl_ms(&self) -> u64 {
        self.cfg.merge_settle_ms.saturating_mul(OFFER_TTL_SETTLES)
    }

    /// Whether another side started a heal attempt this node may still join: first heard after this node's last failed
    /// heal, and within the first half of the offer's lifetime ([`Split::new_attempt_heard`]).
    fn joinable_attempt(&self, groups: &Groups) -> bool {
        self.split
            .new_attempt_heard(groups, self.now.mono_ns, self.offer_ttl_ms() / 2)
    }

    /// Whether a failed heal holds this node back from starting another ([`Split::note_failed_heal`]).
    fn failed_heal_held(&self) -> bool {
        self.now.mono_ns < self.split.failed_heal_until(self.cfg.ping_freq_ms)
    }

    /// Wants `origin`'s events up to `upto` (to `link` or the lowest established link), never into its foreign
    /// range on this branch (no cross-branch replay).
    pub(super) fn want_events(&mut self, origin: OriginId, upto: u64, link: Option<LinkId>) {
        let upto = self.log.foreign_above(origin).map_or(upto, |l| upto.min(l));
        let links = self.established();
        let req = self.delivery.want(origin, upto, link, &links);
        self.send_gap_request(req);
    }

    /// The highest seq of `origin` a peer on `branch` with `side` gets in its Hello replay: this branch's limits
    /// for a peer on it (or one that never partitioned, such as a joining node), and for a peer of another branch
    /// only that branch's own origins.
    pub(super) fn replay_limit(
        &self,
        branch: Option<BranchId>,
        side: Option<&BTreeSet<ServerId>>,
        origin: OriginId,
    ) -> Option<u64> {
        match side {
            Some(side) if branch != self.log.branch_id() => {
                (!side.contains(&origin.server)).then_some(0)
            }
            _ => self.log.foreign_above(origin),
        }
    }

    /// Tick: split bookkeeping, then (Ready, not halted, own origin open) Partition and heal.
    pub(super) fn split_tick(&mut self) {
        self.split.on_branch(self.log.branch_id());
        self.split.note_branch_side(self.log.branch_side());
        self.split.tick_branch(self.now.mono_ns);
        self.split.note_soft(
            self.log.state().soft_split.keys().copied(),
            self.now.mono_ns,
        );
        self.split.check_fetch(self.now.mono_ns, None);
        let links = self.established();
        self.split.new_round(&links);
        // An offer that ran out (a Merge naming it ends it earlier) is a failed heal (heal damping).
        if self
            .split
            .expire_offer(self.now.mono_ns, self.offer_ttl_ms())
        {
            self.split.note_failed_heal(self.now.mono_ns);
        }
        // An offer stands for its whole lifetime even when the other groups drop out of reach meanwhile: a Merge
        // naming it may still be on its way over a lossy path, and the frontier cap keeps this node's log from
        // compacting past that Merge (which it could then only take by adopting a snapshot). An offer that runs out
        // that way is a failed heal, and the hold that follows lets the branch checkpoint again.
        if self.phase != Phase::Ready
            || self.halted.is_some()
            || self.log.state().excluded.contains_key(&self.me)
        {
            return;
        }
        if self.rejoin_if_stranded() {
            return;
        }
        self.emit_partition();
        self.emit_netsplit();
        self.heal();
        self.emit_checkpoint();
    }

    /// A stranded node (`Split::stranded_for`: outside its branch's side, and no reachable server of that side on the
    /// branch, for the offer TTL) takes a snapshot of a ready peer on another branch, preferring one inside its own
    /// branch's side as its Hello reported it, as a node joining by snapshot does; a peer outside its side only while
    /// a server of that side is in reach on its branch. It then reports that branch, whose leader takes it in with a
    /// growth checkpoint, or whose heal can go on without it (it takes no role there either,
    /// but its group is no longer one no one can offer). Such a node got there by joining a branch whose side servers
    /// all moved on later (a server restarted while the network was split, then cut off with that branch's last
    /// in-side server elsewhere): nothing else ever brings it back, it is reachable but never visible to anyone, and
    /// its own clients' registrations are never applied. Waits while no linked ready peer is on another branch.
    ///
    /// A node inside its side is stranded too while it produces its group and cannot offer: its applied cut leaves
    /// out a fence of its branch (`Log::uncovered_fences`), and gap repair never brings the events below it. It took
    /// that fence ahead of them under heavy loss, and the side's other servers moved to other branches and pruned
    /// them there (lag sim `packet_loss`: every link up, the heal waiting for its group for good).
    fn rejoin_if_stranded(&mut self) -> bool {
        let side = self.log.branch_side().cloned();
        let cannot_offer = side.as_ref().is_some_and(|s| s.contains(&self.me.server))
            && !self
                .log
                .uncovered_fences(&self.log.applied_seq_vector())
                .is_empty();
        // A heal that heal damping holds back is not a lost one: the node waits out the hold before it counts as
        // stranded (else it would leave its branch by snapshot while the heal that would take it back is only held).
        let failed_ms = self
            .split
            .failed_heal_until(self.cfg.ping_freq_ms)
            .saturating_sub(self.now.mono_ns)
            / 1_000_000;
        let hold_ms = self
            .offer_ttl_ms()
            .saturating_add(self.heal_hold_ms().max(failed_ms));
        if !self.split.stranded_for(
            self.now.mono_ns,
            hold_ms,
            self.me.server,
            side.as_ref(),
            self.liveness.reachable(),
            cannot_offer,
        ) {
            return false;
        }
        let branch = self.log.branch_id();
        let reachable = self.liveness.reachable();
        let peer = self
            .links
            .values()
            .filter_map(|l| {
                let h = l.hello.as_ref().filter(|h| h.ready)?;
                let reported = self.split.reported_branch(l.peer).unwrap_or(h.branch);
                if reported == branch {
                    return None;
                }
                // Its Hello's side describes the branch it reports now only if it did not move since.
                let side = h.side.as_ref().filter(|_| h.branch == reported);
                let inside = side.is_none_or(|s| s.contains(&l.peer));
                // A peer that joined its branch from outside the side will do as well while a server of that side is
                // in reach on that branch: its leader takes this node in with the peer. A node whose only peers are
                // such servers (a leaf whose hubs all restarted onto that branch) would otherwise wait for good, since
                // its own group, which can never offer, holds back the growth checkpoint that would take them in. A
                // branch with no server of its side in reach is stranded itself and is no way out.
                let taken_in = inside
                    || side.is_some_and(|s| {
                        s.iter().any(|x| {
                            reachable.contains(x)
                                && self.split.reported_branch(*x) == Some(reported)
                        })
                    });
                taken_in.then_some((!inside, l.peer))
            })
            .min()
            .map(|(_, peer)| peer);
        let Some(peer) = peer else {
            return false;
        };
        self.split.stranded_reset();
        self.counters.stranded_rejoins += 1;
        self.enter_adopting(Some(peer));
        true
    }

    /// The leader of a settled branch (every server of its side visible, no heal under way, no Merge
    /// that is not final yet) checkpoints its state as a single-side `Merge` when it is due (`Split::checkpoint_due`).
    /// The side takes in reachable members that report this branch from outside it (joined by snapshot).
    fn emit_checkpoint(&mut self) {
        // A heal that heal damping holds back (a server cut off again and again, or a heal whose offers ran out,
        // `Split::note_failed_heal`) is no heal under way: the branch takes its time and size checkpoints meanwhile,
        // so finality and memory keep moving for as long as the hold lasts. It takes no one in by a growth checkpoint
        // then: the held heal decides about the servers of the other groups. Not while another side has a side state
        // on offer, though: a checkpoint is a new branch, and the attempt under way would wait for an offer of this
        // side's old branch in vain.
        let groups = self.split.groups(self.me.server, self.liveness.reachable());
        let held = groups.len() > 1;
        if self.log.blob_stall().is_some()
            || self.log.holds_effective_merge()
            || self.split.own_offer().is_some()
            || (held && self.heal_hold_ms() <= self.cfg.merge_settle_ms && !self.failed_heal_held())
            || (held && self.split.other_offer_heard(&groups, None))
        {
            return;
        }
        let side = self.side_now();
        if side.first() != Some(&self.me.server) || !side.is_subset(&self.visible) {
            return;
        }
        let members = self.network.member_ids();
        let joined = if held {
            BTreeSet::new()
        } else {
            self.split
                .joined(self.liveness.reachable(), &side, &members)
        };
        let full =
            self.log.uncompacted_len() + self.log.archive_len() >= self.cfg.checkpoint_max_events;
        if !self.split.checkpoint_due(
            self.now.mono_ns,
            self.cfg.checkpoint_interval_ms,
            self.offer_ttl_ms(),
            !joined.is_empty(),
            full,
        ) {
            return;
        }
        let mut cut = self.log.applied_seq_vector();
        if !self.cut_covers_branch(&cut) {
            return;
        }
        let taken: BTreeSet<ServerId> = side.union(&joined).copied().collect();
        self.cover_left_merges(&mut cut, &taken);
        let blob = SideState {
            state: self.log.state().clone(),
        };
        let side_ref = SideRef {
            side: taken,
            cut,
            max_stamp: self.log.max_stamp(),
            hash: blob.hash(),
        };
        self.hlc.observe(&side_ref.max_stamp);
        if self.create_event(
            Payload::Merge {
                sides: vec![side_ref],
            },
            None,
            None,
        ) {
            self.provide_blob(blob);
            self.split.checkpoint_sent(self.now.mono_ns);
            self.counters.checkpoints_emitted += 1;
        }
    }

    /// Raises a checkpoint's `cut` to cover each Merge that would beat it (`Log::checkpoint_rivals`) and that every
    /// server of it has left: they are all in the checkpoint's side `taken`, and each other server reports this
    /// branch. Such a Merge is effective nowhere (no server is on its branch any more, the servers that rejoined this
    /// one by snapshot judge it as their provider does), yet as the older of the two it beat every checkpoint of
    /// this branch, the growth checkpoint that takes those servers in too: their events stayed foreign for good.
    /// Covered, the checkpoint descends from it and the two no longer conflict.
    ///
    /// The cut then covers that Merge's origin up to the Merge. Only if every event of that origin above the cut is
    /// foreign here (`Log::foreign_above`): those ran on the branch that was left, are in no state of this branch, and
    /// the checkpoint subsumes them on every node alike; none that this branch applies or will apply is covered. A
    /// Merge that a server still on its branch may follow is left alone, and the checkpoint loses to it as before.
    fn cover_left_merges(&self, cut: &mut BTreeMap<OriginId, u64>, taken: &BTreeSet<ServerId>) {
        for ((origin, seq), servers) in self.log.checkpoint_rivals(cut) {
            let left = servers.is_subset(taken)
                && servers
                    .iter()
                    .all(|s| *s == self.me.server || self.split.reports_this_branch(*s))
                && self
                    .log
                    .foreign_above(origin)
                    .is_some_and(|n| n <= cut.get(&origin).copied().unwrap_or(0));
            if left {
                let c = cut.entry(origin).or_insert(0);
                *c = (*c).max(seq);
            }
        }
    }

    /// Split-semantics §4: the leader of a visible set smaller than the branch side partitions to it once it stood
    /// for `partition_settle_ms`. Not while a Merge waits for its side states.
    fn emit_partition(&mut self) {
        if self.log.blob_stall().is_some() {
            return;
        }
        let side_now = self.side_now();
        let links = self.mesh_links(&side_now);
        let unconfirmed = self.unconfirmed_absent(&side_now);
        let due = self.split.partition_due(
            self.now.mono_ns,
            self.cfg.reachability_timeout_ms,
            self.cfg.partition_settle_ms,
            self.me.server,
            &self.visible,
            &side_now,
            Some(&links),
            &unconfirmed,
        );
        if let Some(side) = due {
            self.create_partition(side);
        }
    }

    /// The servers of `servers` that this node does not hear, but whose silence the rest of what it hears does not
    /// confirm. None of them is due for a `Partition` ([`Split::partition_due`]).
    ///
    /// The silence is judged by stamps, not by arrival times. A silent server was last seen alive at the newest stamp
    /// it vouches for here: that of its latest beacon, or of any beacon it sent on a direct link to this node, its
    /// own or one it relayed (it had observed that stamp when it sent it). Its silence is confirmed once a reachable
    /// server's latest beacon here was stamped at least its reachability timeout (stretched by its announced idle
    /// back-off) after that. Every server relays each beacon it accepts to its other links at once, ahead of its own
    /// later beacons on the same link, so a beacon of a third server sent that much later shows the silence there
    /// too. Without one the silence may be this node's own: on a lossy link a stalled stream delivers a burst of old
    /// beacons late, and the servers whose latest beacon made it into the burst count as reachable, while one whose
    /// latest beacon fell just before a gap does not, though it is no staler. A link that just came up carries what
    /// the peer relays at once, but the peer's own beacons only from its next tick on, so a peer may be heard of
    /// through what it relays before it is heard itself.
    ///
    /// A node that judged by arrival times alone would name the servers of such a burst as its side and leave the
    /// other out, and those servers would follow its `Partition` even with a clean link to the one it left out. An
    /// unconfirmed silence still lets this node partition itself off alone ([`Split::partition_due`]). A node that
    /// hears no other server at all has nothing to compare with: the silence counts as before. The stamps come from different clocks, but each server's
    /// clock observes the stamps it receives, so a clock that runs behind delays the onset by at most its lag, and
    /// one that runs ahead pulls the others along.
    ///
    /// [`Split::partition_due`]: crate::split::Split::partition_due
    fn unconfirmed_absent(&self, servers: &BTreeSet<ServerId>) -> BTreeSet<ServerId> {
        let reachable = self.liveness.reachable();
        let sent_ms = |s: ServerId| {
            self.liveness
                .current_origin(s)
                .and_then(|o| self.mesh.latest(o))
                .map(|e| e.beacon.hlc.wall_ms)
        };
        let Some(freshest) = reachable
            .iter()
            .filter(|&&s| s != self.me.server)
            .filter_map(|&s| sent_ms(s))
            .max()
        else {
            return BTreeSet::new();
        };
        servers
            .iter()
            .filter(|&&s| s != self.me.server && !reachable.contains(&s))
            .filter(|&&s| {
                let relayed = self
                    .links
                    .values()
                    .filter(|l| l.peer == s && l.hello.is_some())
                    .map(|l| l.relayed_wall_ms)
                    .max()
                    .unwrap_or(0);
                let alive_ms = sent_ms(s).unwrap_or(0).max(relayed);
                let stretch = self.liveness.heard(s).map_or(1, |h| h.stretch.max(1));
                let timeout_ms = self.cfg.reachability_timeout_ms.saturating_mul(stretch);
                alive_ms > 0 && freshest < alive_ms.saturating_add(timeout_ms)
            })
            .copied()
            .collect()
    }

    /// The established direct links of each server of `servers`: this node's own, the others' as their current
    /// origin last reported them in the mesh (none known: none).
    fn mesh_links(&self, servers: &BTreeSet<ServerId>) -> BTreeMap<ServerId, BTreeSet<ServerId>> {
        servers
            .iter()
            .map(|&s| {
                let peers: BTreeSet<ServerId> = if s == self.me.server {
                    self.links
                        .values()
                        .filter(|l| l.hello.is_some())
                        .map(|l| l.peer)
                        .collect()
                } else {
                    self.liveness
                        .current_origin(s)
                        .and_then(|o| self.mesh.topology(o))
                        .map(|t| {
                            t.links
                                .iter()
                                .filter(|l| l.established)
                                .map(|l| l.peer)
                                .collect()
                        })
                        .unwrap_or_default()
                };
                (s, peers)
            })
            .collect()
    }

    /// Split-semantics.md, "Soft split", stage 2: the leader of the branch side (its lowest server) ends the soft
    /// split of every server of `State::soft_split` that is due ([`Node::netsplit_in_ms`]) with one `Netsplit`
    /// naming them all: their users leave this side's clients with the split reason. A server that said it shuts
    /// down (`Frame::Bye` "shutdown") on a link to this node is due at once, and this node names it whether it
    /// leads or not. Re-emitted after `ack_timeout_ms` if the servers are still soft; not while a Merge waits for
    /// its side states, nor by a node outside its branch's side. Until then soft servers stay soft: their users stay
    /// shown and their messages are held until the heal.
    fn emit_netsplit(&mut self) {
        if self.log.blob_stall().is_some()
            || self
                .log
                .branch_side()
                .is_some_and(|s| !s.contains(&self.me.server))
        {
            return;
        }
        let leader = self.side_now().first() == Some(&self.me.server);
        let soft: Vec<(ServerId, Stamp)> = self
            .log
            .state()
            .soft_split
            .iter()
            .map(|(s, stamp)| (*s, *stamp))
            .collect();
        let servers: BTreeSet<ServerId> = soft
            .into_iter()
            .filter(|&(s, stamp)| {
                self.said_bye(s) || (leader && self.netsplit_in_ms(s, stamp) == Some(0))
            })
            .map(|(s, _)| s)
            .collect();
        if servers.is_empty()
            || !self
                .split
                .may_netsplit(&servers, self.now.mono_ns, self.cfg.ack_timeout_ms)
        {
            return;
        }
        if self.create_event(
            Payload::Netsplit {
                servers: servers.clone(),
            },
            None,
            None,
        ) {
            self.split.note_netsplit(servers, self.now.mono_ns);
        }
    }

    /// Whether the current incarnation of `server` said on a link to this node that it shuts down.
    fn said_bye(&self, server: ServerId) -> bool {
        let current = self.liveness.current_origin(server).map(|o| o.incarnation);
        self.split.said_bye(server, current)
    }

    /// How long until soft server `server`, cut off by the `Partition` stamped `stamp`, is due for the `Netsplit`
    /// (0: due now; `None`: never). The stage 2 timer: twice `ping_freq_ms` without a beacon heard here from its
    /// current origin, counted from the last one heard (from when this node first saw it soft if it heard none),
    /// and only while it is not reachable: a server heard again, but not merged back yet (heal damping, a heal
    /// under way), is never due. `NodeConfig::netsplit_delay_ms` replaces the timer in tests.
    pub(super) fn netsplit_in_ms(&self, server: ServerId, stamp: Stamp) -> Option<u64> {
        match self.cfg.netsplit_delay_ms {
            Some(u64::MAX) => None,
            Some(delay) => {
                Some(delay.saturating_sub(self.now.wall_ms.saturating_sub(stamp.wall_ms)))
            }
            None => {
                let limit = self.cfg.ping_freq_ms.saturating_mul(2);
                if self.liveness.reachable().contains(&server) {
                    return Some(limit);
                }
                let since = self
                    .liveness
                    .heard(server)
                    .map(|h| h.at_mono_ns)
                    .or_else(|| self.split.soft_seen(server))
                    .unwrap_or(self.now.mono_ns);
                let silent_ms = self.now.mono_ns.saturating_sub(since) / 1_000_000;
                Some(limit.saturating_sub(silent_ms))
            }
        }
    }

    /// Creates `Partition { side, cut }` with the held seq vector as the cut, raised to what this branch's Partitions
    /// put in its past (`Log::partition_cut`: the cut covers every origin). Not while the cut leaves
    /// out an effective branch fence (`Log::uncovered_fences`): such a Partition would be inert on this branch, its
    /// emitter included, so the node first fetches what it lacks below the fence.
    fn create_partition(&mut self, side: BTreeSet<ServerId>) {
        let cut = self.log.partition_cut();
        if !self.cut_covers_branch(&cut) {
            return;
        }
        let payload = Payload::Partition {
            side: side.clone(),
            cut,
        };
        if self.create_event(payload, None, None) {
            self.split.partition_sent(side);
            self.counters.partitions_emitted += 1;
        }
        self.split.on_branch(self.log.branch_id());
        self.emit_netsplit();
    }

    /// Heal (split-semantics §4): reachable servers on two or more branches for `merge_settle_ms`. The producer of
    /// this node's group offers its side state (a group that never partitioned partitions first); the leader of
    /// all groups merges once it holds an offer for each.
    fn heal(&mut self) {
        // Joined by snapshot from outside the branch side, this node has no side of its own to offer; it
        // follows the branch's checkpoints until one takes it in.
        if self
            .log
            .branch_side()
            .is_some_and(|s| !s.contains(&self.me.server))
        {
            return;
        }
        let groups = self.split.groups(self.me.server, self.liveness.reachable());
        // Heal damping: a server cut off again and again is taken back only after its hold.
        let hold_ms = self.heal_hold_ms();
        let damped = hold_ms > self.cfg.merge_settle_ms;
        let settled = self.split.divergence_settled(
            self.now.mono_ns,
            self.cfg.merge_settle_ms,
            hold_ms,
            &groups,
        );
        // A held heal that another side has started anyway (its hold ran out first) is joined once the groups stood
        // apart for the merge settle time: holds run on each side's own clock, and an attempt only one side takes part
        // in cannot succeed.
        let joins = damped
            && self.split.diverged_ms(self.now.mono_ns) >= self.cfg.merge_settle_ms
            && self.joinable_attempt(&groups);
        if !settled && !joins {
            return;
        }
        let branch = self.log.branch_id();
        // Servers outside their branch's side take no role (`Split::role_groups`).
        let roles = self.split.role_groups(&groups, self.log.branch_side());
        let mine = roles.get(&branch).cloned().unwrap_or_default();
        if mine.first() == Some(&self.me.server) {
            match branch {
                None => {
                    let members = self.network.member_ids();
                    let side: BTreeSet<ServerId> = mine.intersection(&members).copied().collect();
                    if side != members && side.contains(&self.me.server) {
                        self.create_partition(side);
                    }
                    return;
                }
                Some(b) => {
                    // A stale branch: another branch took some of
                    // this side's servers and partitioned this group off. Partition them off here first (its offer,
                    // if one stands, ends with the branch), so the Merge never takes this state's outdated view of
                    // them, such as a Hydra session promoted onto one of them that its real branch had removed.
                    if let Some(side) = self.log.branch_side() {
                        let applied = self.log.applied_seq_vector();
                        let cut = self
                            .split
                            .claimed_elsewhere(self.me, &roles, side, &applied);
                        if !cut.is_empty() {
                            let keep: BTreeSet<ServerId> = side.difference(&cut).copied().collect();
                            if keep.contains(&self.me.server) && !self.split.partitioned_to(&keep) {
                                self.create_partition(keep);
                            }
                            return;
                        }
                    }
                    let stands = self.split.own_offer().is_some_and(|o| o.offer.branch == b);
                    // After a failed heal this side starts no attempt before its hold ends, but joins one another
                    // side starts.
                    let attempt = !self.failed_heal_held() || self.joinable_attempt(&groups);
                    if !stands && attempt && self.log.blob_stall().is_none() {
                        self.make_offer(b);
                    }
                }
            }
        }
        if roles.values().flatten().min() == Some(&self.me.server) {
            self.try_merge(&groups, &roles);
        }
    }

    /// Heal damping (`Split::heal_hold_ms`): the longest hold of any reachable server, by its current incarnation.
    fn heal_hold_ms(&self) -> u64 {
        self.liveness
            .reachable()
            .iter()
            .map(|&s| {
                let current = if s == self.me.server {
                    Some(self.me.incarnation)
                } else {
                    self.liveness.current_origin(s).map(|o| o.incarnation)
                };
                self.split
                    .heal_hold_ms(s, current, self.now.mono_ns, self.cfg.ping_freq_ms)
            })
            .max()
            .unwrap_or(0)
    }

    /// Takes this node's state as its branch's side state: the applied cut, the log's highest stamp, and the
    /// frontier cap (the local frontier now; nothing above it is in the cut's past).
    fn make_offer(&mut self, branch: BranchId) {
        let Some(side) = self.log.branch_side().cloned() else {
            return;
        };
        let cut = self.log.applied_seq_vector();
        if !self.cut_covers_branch(&cut) {
            return;
        }
        let blob = SideState {
            state: self.log.state().clone(),
        };
        let side_ref = SideRef {
            side,
            cut,
            max_stamp: self.log.max_stamp(),
            hash: blob.hash(),
        };
        let own_term = self.hlc.last();
        let cap = self
            .with_buffer(|b, inp| b.local_frontier(inp, own_term, &BTreeSet::new()))
            .unwrap_or(Stamp::ZERO);
        self.split
            .offer(SideOffer { branch, side_ref }, blob, cap, self.now.mono_ns);
    }

    /// Whether `cut` (of a Partition or a side state this node is about to emit) covers every effective branch fence
    /// of its branch (`Log::uncovered_fences`). If not, it wants the events up to each fence it leaves out: this node
    /// holds the fence ahead of its origin's earlier events, which are on this branch and arrive by gap repair.
    ///
    /// It also wants what the cuts of its branch's held effective Partitions cover and it does not hold
    /// (`Log::unheld_partition_cuts`), but does not wait for them: a neighbour on another branch may never hold them
    /// (a Merge there subsumed them), and nothing below needs them. A Partition of this node's own keeps them in its
    /// cut (`Log::partition_cut`), and a side state's cut is the applied vector, which describes its state with or
    /// without them (split-semantics.md).
    fn cut_covers_branch(&mut self, cut: &BTreeMap<OriginId, u64>) -> bool {
        let gaps = self.log.uncovered_fences(cut);
        for &(origin, seq) in gaps.iter().chain(&self.log.unheld_partition_cuts()) {
            self.want_events(origin, seq, None);
        }
        gaps.is_empty()
    }

    /// The leader's Merge: one `SideRef` per group, the clock above every side's highest stamp. Not while a side is
    /// a stale branch's (`Split::names_stale_branch`): its producer partitions first.
    fn try_merge(&mut self, groups: &Groups, roles: &Groups) {
        let Some(refs) = self.split.merge_refs(groups) else {
            return;
        };
        if self.split.names_stale_branch(self.me, roles, &refs)
            || self.names_older_own_state(groups, &refs)
        {
            return;
        }
        let bound = self.now.wall_ms.saturating_add(MAX_FUTURE_SKEW_MS);
        if refs.iter().any(|r| r.max_stamp.wall_ms > bound) {
            return;
        }
        let hashes: Vec<[u8; 32]> = refs.iter().map(|r| r.hash).collect();
        if !self
            .split
            .may_merge(&hashes, self.now.mono_ns, self.offer_ttl_ms())
        {
            return;
        }
        // "Lost Merge input": only once every server of the heal holds every side state the Merge names, so no
        // single crash can take one with it (the others fetch them ahead, `fetch_blob`).
        let servers: BTreeSet<ServerId> = groups.values().flatten().copied().collect();
        if !hashes.iter().all(|h| self.holds_blob(h))
            || !self.split.all_hold(self.me.server, &servers, &hashes)
        {
            return;
        }
        for r in &refs {
            self.hlc.observe(&r.max_stamp);
        }
        if self.create_event(Payload::Merge { sides: refs }, None, None) {
            self.split.merge_sent(hashes, self.now.mono_ns);
            self.counters.merges_emitted += 1;
        }
    }

    /// Whether a side state of `refs` (one per group of `groups`, in its order) is older, for the current
    /// origin of one of its own servers (in its side and reporting its branch), than another side's cut. The Merge would count those events subsumed (the merged cut is the sides' maximum), while
    /// the merged state takes that server's own data (its users, and the border's P10 side, `merge::merge_p10`) from
    /// the side holding the server: what they did would be lost on every node. It happens when another side followed
    /// the server's branch for a while (a restarted server that joined through it, then partitioned alone), and
    /// the server's own side took its state before its latest events: the P10 border's batches after its offer, a P10
    /// user's quit staying in the mesh (p10-border.md open item 2). The leader waits:
    /// that side's producer offers again once its offer expired, and holds its own server's events by then.
    fn names_older_own_state(&self, groups: &Groups, refs: &[SideRef]) -> bool {
        let current = |s: ServerId| {
            if s == self.me.server {
                Some(self.me)
            } else {
                self.liveness.current_origin(s)
            }
        };
        // A stale branch's side may still name servers that report another branch (`Split::names_stale_branch`):
        // they are not its own.
        groups.values().zip(refs).any(|(servers, own)| {
            let own_servers = own.side.intersection(servers);
            own_servers.filter_map(|&s| current(s)).any(|o| {
                let mine = own.cut.get(&o).copied().unwrap_or(0);
                refs.iter()
                    .any(|other| other.cut.get(&o).copied().unwrap_or(0) > mine)
            })
        })
    }

    /// End of every `handle`: blobs this node holds go to a stalled Merge, delivery skips subsumed ranges (and
    /// re-wants one whose Merge turned inert), and a missing blob is fetched.
    pub(super) fn sync_split(&mut self) {
        // Side states this node holds itself (its offers, any it fetched ahead or saw before), or its own state when
        // that is the missing side state.
        while let Some(stall) = self.log.blob_stall() {
            let held = stall.missing.iter().find_map(|h| {
                self.split
                    .offered_blob(h)
                    .or_else(|| self.blob_archive.get(h))
                    .cloned()
            });
            match held.or_else(|| self.own_side_state(&stall)) {
                Some(blob) => self.provide_blob(blob),
                None => break,
            }
        }
        // The Merge referencing the offer is held: the offer (and its cap) ends.
        if let Some(h) = self.split.own_offer().map(|o| o.offer.side_ref.hash)
            && self.log.blob(&h).is_some()
        {
            self.split.end_offer();
        }
        let subsumed: Vec<(OriginId, u64)> =
            self.log.subsumed().iter().map(|(o, s)| (*o, *s)).collect();
        for (origin, seq) in subsumed {
            if self.delivery.contig(origin) < seq {
                self.split.note_skipped(origin, seq);
                for (e, link) in self.delivery.skip_to(origin, seq) {
                    self.ingest(e, Some(link));
                }
            }
        }
        let skipped: Vec<(OriginId, u64)> =
            self.split.skipped().iter().map(|(o, s)| (*o, *s)).collect();
        for (origin, seq) in skipped {
            if self.log.base_seq().get(&origin).is_some_and(|b| *b >= seq) {
                self.split.forget_skipped(origin);
            } else if !self.log.contains(origin, seq) {
                // Its Merge turned inert: what was skipped is wanted again.
                let held = self
                    .log
                    .held_seq_vector()
                    .get(&origin)
                    .copied()
                    .unwrap_or(0);
                self.delivery.lower_contig(origin, held);
                self.split.forget_skipped(origin);
                self.want_events(origin, seq, None);
            }
        }
        self.fetch_blob();
        // A Merge (or Partition) changed the branch side: the visible set follows in the same call, so a client's
        // view flush shows a netjoin whole, not the merged state first and the merged-in servers' users
        // one tick later.
        if self.log.branch_side() != self.split.last_side() {
            self.recompute_visibility();
        }
    }

    /// "Lost Merge input": a node of a side that applied exactly what that side's state covers (nothing past the cut
    /// is applied before the Merge) holds that very state, whoever produced it, so a Merge whose producer died
    /// before anyone fetched its side state is not stuck while another server of the side lives. The state's hash
    /// decides; it is computed once per stalled Merge and applied vector.
    fn own_side_state(&mut self, stall: &BlobStall) -> Option<SideState> {
        let applied = self.log.applied_seq_vector();
        if !self.split.own_state_unchecked(stall.merge, &applied) {
            return None;
        }
        let blob = SideState {
            state: self.log.state().clone(),
        };
        stall.missing.contains(&blob.hash()).then_some(blob)
    }

    /// Whether this node holds the side state `hash` in any form.
    pub(super) fn holds_blob(&self, hash: &[u8; 32]) -> bool {
        self.split.offered_blob(hash).is_some()
            || self.log.blob(hash).is_some()
            || self.blob_archive.contains_key(hash)
    }

    /// The side states on offer by reachable servers (a heal under way) that this node holds: its beacons' `held`.
    pub(super) fn held_offers(&self) -> Vec<[u8; 32]> {
        self.split
            .heal_offers(self.liveness.reachable())
            .into_iter()
            .filter(|h| self.holds_blob(h))
            .collect()
    }

    /// Side states to fetch: the missing ones of a stalled Merge, else those on offer by reachable servers that this
    /// node lacks (fetched ahead of the Merge).
    fn wanted_blobs(&self) -> Vec<[u8; 32]> {
        if let Some(stall) = self.log.blob_stall() {
            return stall.missing;
        }
        self.split
            .heal_offers(self.liveness.reachable())
            .into_iter()
            .filter(|h| !self.holds_blob(h))
            .collect()
    }

    /// Once the log's history is no longer complete (a final Merge pruned it), a rule-R rebuild from
    /// genesis is impossible, so only the side states of Merges the log still holds are kept, and those of the last
    /// final one: a node that joined the branch by snapshot from outside its side may still need it (it is not counted
    /// for W until a checkpoint takes it in).
    pub(super) fn prune_blob_archive(&mut self) {
        if self.log.history_complete() {
            return;
        }
        let mut keep = self.log.referenced_blob_hashes();
        keep.extend(self.log.base_merge_hashes());
        self.blob_archive.retain(|h, _| keep.contains(h));
    }

    /// `Log::provide_blob`, keeping a copy (every side state stays servable and survives a log rebuild).
    fn provide_blob(&mut self, blob: SideState) {
        let hash = blob.hash();
        if self.log.provide_blob(blob.clone()) {
            self.blob_archive.insert(hash, blob);
            self.changes.loaded = true;
            self.check_halt();
        }
    }

    /// Starts a fetch of the first wanted side state (`wanted_blobs`) with a link not yet tried for it this round,
    /// if none is in flight.
    fn fetch_blob(&mut self) {
        if self.split.fetching() {
            return;
        }
        let links = self.established();
        let timeout = self.cfg.snapshot_timeout_ms;
        for hash in self.wanted_blobs() {
            if let Some((link, request_id)) =
                self.split
                    .begin_fetch(hash, &links, self.now.mono_ns, timeout)
            {
                let req = SnapshotRequest {
                    request_id,
                    blob: Some(hash),
                };
                self.send(link, &Frame::SnapshotRequest(req));
                return;
            }
        }
    }

    /// A peer asks for a side state: served from this node's offers, its log or its copies, else answered with an
    /// empty chunk (`total` 0). Any phase serves.
    pub(super) fn serve_blob(&mut self, link: LinkId, request_id: u64, hash: [u8; 32]) {
        let blob = self
            .split
            .offered_blob(&hash)
            .or_else(|| self.log.blob(&hash))
            .or_else(|| self.blob_archive.get(&hash))
            .map(encode);
        let chunks = match blob {
            Some(bytes) => {
                self.counters.blobs_served += 1;
                rebase::chunk(&bytes, request_id, SNAPSHOT_CHUNK_BYTES)
            }
            None => vec![SnapshotChunk {
                request_id,
                index: 0,
                total: 0,
                data: Vec::new(),
            }],
        };
        for c in chunks {
            self.send(link, &Frame::Snapshot(c));
        }
    }

    /// A chunk with a blob request id: the fetch in flight continues, fails over to the next link, or completes.
    /// True if the chunk was a blob chunk.
    pub(super) fn on_blob_chunk(&mut self, link: LinkId, chunk: SnapshotChunk) -> bool {
        if chunk.request_id & BLOB_REQUEST_BIT == 0 {
            return false;
        }
        match self
            .split
            .on_chunk(link, chunk, self.cfg.max_snapshot_bytes)
        {
            BlobChunk::Ignored | BlobChunk::Partial => {}
            BlobChunk::Failed => self.fetch_blob(),
            BlobChunk::Complete(blob) => {
                self.counters.blobs_fetched += 1;
                let hash = blob.hash();
                self.provide_blob((*blob).clone());
                if !self.blob_archive.contains_key(&hash) {
                    // Fetched ahead of its Merge: kept, served and reported held.
                    let on_offer = self.split.heal_offers(self.liveness.reachable());
                    self.split.keep_prefetched(*blob, &on_offer);
                }
                self.fetch_blob();
            }
        }
        true
    }

    /// The visible set's branch gate (`Liveness::visible_next`): a server outside the branch side is never
    /// visible, nor one whose split-off tail this node holds back (it partitioned this node off: another branch);
    /// one a Merge just brought in is caught up.
    pub(super) fn branch_gate(&mut self) -> impl Fn(ServerId) -> Option<bool> + use<> {
        let side = self.log.branch_side().cloned();
        let last = self.split.swap_side(side.clone());
        if side != last {
            let members = self.network.member_ids();
            let liveness = &self.liveness;
            self.split.note_side_change(
                last.as_ref(),
                side.as_ref(),
                &members,
                self.now.mono_ns,
                |s| liveness.current_origin(s).map(|o| o.incarnation),
            );
        }
        let merged_in: BTreeSet<ServerId> = match (&side, &last) {
            (Some(s), Some(l)) => s.difference(l).copied().collect(),
            _ => BTreeSet::new(),
        };
        let split_off = self.split_off_servers();
        move |s| match &side {
            Some(side) if !side.contains(&s) => Some(false),
            _ if split_off.contains(&s) => Some(false),
            _ => merged_in.contains(&s).then_some(true),
        }
    }
}

/// What a node holds, by kind (`Node::footprint`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Footprint {
    /// Placed and unplaced log entries.
    pub log_len: u64,
    pub archive_len: u64,
    /// Foreign and subsumed events held aside.
    pub aside_len: u64,
    /// Out-of-order events in delivery.
    pub pending: u64,
    /// Client messages held.
    pub msgbuf: u64,
    /// Side states kept.
    pub blobs: u64,
}
