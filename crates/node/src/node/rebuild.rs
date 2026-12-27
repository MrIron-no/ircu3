//! Rebase: Readmits, restart events, missing-event wants, snapshot adoption and the local
//! history rebuild.

use std::collections::BTreeMap;

use ircu3_core::event::{Event, Payload};
use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{OriginId, ServerId};
use ircu3_core::log::Log;
use ircu3_core::state::State;

use crate::buffer::Buffer;
use crate::delivery::Delivery;
use crate::frame::{Frame, SnapshotChunk, SnapshotRequest};
use crate::io::{LinkId, Output, Phase, TimerId};
use crate::rebase::{self, ChunkResult};
use crate::restart::RestartAction;

use super::{Node, sum_log_counters};

impl Node {
    /// Tick step 5: the lowest reachable open member readmits the events of every
    /// excluded origin it holds beyond the readmit horizon. Only a Ready, non-halted node whose
    /// own origin is not excluded emits fences.
    pub(super) fn emit_readmits(&mut self) {
        if self.phase != Phase::Ready
            || self.halted.is_some()
            || self.log.state().excluded.contains_key(&self.me)
        {
            return;
        }
        let others = self.other_members();
        // The lowest reachable open member of this branch's side readmits. A Readmit is an event of its emitter's
        // branch, foreign on every other: led by the lowest reachable member of all, a branch whose servers were not
        // the lowest would never place its excluded old incarnations' tails, such as the events before a dead
        // incarnation's own Partition its new incarnation's branch rests on (the side state never covered that
        // Partition, so the branch never offered one and no heal came).
        let mut reachable = self.liveness.reachable().clone();
        if let Some(side) = self.log.branch_side() {
            reachable.retain(|s| side.contains(s));
        }
        let list = self.rebase.readmit_candidates(
            self.me,
            &reachable,
            &others,
            &self.log,
            self.delivery.seq_vector(),
        );
        for (origin, from_seq, to_seq) in list {
            let payload = Payload::Readmit {
                origin,
                from_seq,
                to_seq,
            };
            if self.create_event(payload, None, None) {
                self.rebase.readmit_sent(origin, to_seq);
            }
        }
    }

    /// Tick step 5, after the Readmits: restart detection. Every held origin
    /// whose incarnation is older than the one its server itself confirmed (its direct Hello or
    /// its own `ServerRestarted`; H1) is a dead incarnation: per server one `ServerRestarted` for the highest such incarnation, then `Exclude(old)` at
    /// this node's contiguous seq, each at most once from this node and only while not yet in
    /// the state. Only a Ready, non-halted node whose own origin is not excluded acts.
    ///
    /// Nor does a node Ready only by `JoinGrace` until its first ready peer has settled that its genesis is the
    /// network's (`genesis_by_grace`, `rejoin_if_genesis_behind`). Until then its log holds whatever the restarted
    /// servers around it relayed, not the network's history: an `Exclude` at its contiguous seq can close an old
    /// incarnation below events of it the network already folded into its bases. Once such a node joins the network
    /// (by snapshot, as a server outside the branch side) its events are taken into the branch by a growth checkpoint,
    /// and that Exclude contradicts every base holding those events: no node could insert the checkpoint, nor load a
    /// snapshot that left it out.
    pub(super) fn emit_restart_events(&mut self) {
        if self.phase != Phase::Ready
            || self.genesis_by_grace
            || self.halted.is_some()
            || self.log.state().excluded.contains_key(&self.me)
        {
            return;
        }
        let me = self.me;
        // Old incarnations are excluded only within this branch (an `Exclude` of a server of another
        // branch would not stay on its branch: its old incarnation's fences are that branch's business). Its restart
        // is still recorded here (`ServerRestarted` only): nothing on this branch can come from the dead incarnation
        // any more, and the record is what lets this branch's nodes without a link to the server take its new
        // incarnation from its beacons (`Liveness::accept_beacon_after`), so a heal can name its branch.
        let side = self.log.branch_side();
        let outside = |s: ServerId| side.is_some_and(|side| !side.contains(&s));
        let current = |s: ServerId| {
            if s == me.server {
                (!outside(s)).then_some(me.incarnation)
            } else {
                self.liveness.confirmed_origin(s).map(|o| o.incarnation)
            }
        };
        let branch = self.log.branch_id();
        self.restart.on_branch(branch);
        let actions = self.restart.branch_actions(
            self.delivery.seq_vector(),
            current,
            self.log.state(),
            outside,
        );
        for action in actions {
            match action {
                RestartAction::Restarted {
                    server,
                    old_incarnation,
                } => {
                    let payload = Payload::ServerRestarted {
                        server,
                        old_incarnation,
                    };
                    if self.create_event(payload, None, None) {
                        self.restart.restarted_sent(server, old_incarnation);
                    }
                }
                RestartAction::Exclude { origin, cutoff_seq } => {
                    let (votes, lowest_hub) = self.liveness.votes(&self.network.votes());
                    let payload = Payload::Exclude {
                        origin,
                        cutoff_seq,
                        votes,
                        lowest_hub,
                    };
                    if self.create_event(payload, None, None) {
                        self.restart.exclude_sent(origin);
                    }
                }
            }
        }
    }

    /// Design §7.4: wants the events a stalled Readmit waits for, and those of every excluded
    /// origin below its effective cutoff (placed at their own stamps; §6.1 keeps the origin
    /// counted until they are held).
    pub(super) fn want_missing(&mut self) {
        let mut wants: Vec<(OriginId, u64)> = Vec::new();
        if let Some(st) = self.log.stall() {
            wants.push((st.origin, st.need_to));
        }
        for &x in self.log.state().excluded.keys() {
            if let Some(cutoff) = self.log.effective_cutoff(x)
                && self.delivery.contig(x) < cutoff
            {
                wants.push((x, cutoff));
            }
        }
        for (origin, upto) in wants {
            self.want_events(origin, upto, None);
        }
        self.want_dead_tails();
    }

    /// The events of a dead incarnation (its server runs a newer one) that a linked peer said it held in its Hello,
    /// beyond what this node holds. A live origin's beacons drive catch-up, a dead one sends none, and
    /// the Hello replay leaves out another branch's origins (no cross-branch replay): a dead incarnation's tail held
    /// only on one side of a split never reached the other side after the heal, so the nodes kept different seq
    /// vectors for good, and the lowest open member, which readmits an excluded origin's tail, never held it.
    ///
    /// Also past this branch's foreign limit: a dead incarnation's tail can be foreign on every branch for good (made
    /// outside its branch's side, or beyond a Merge whose cut names a newer incarnation, `branch.rs` `dead_beyond`), so
    /// no later cut covers it and a node that lacks it would never get it. It is finished and bounded, unlike a live
    /// branch's split-era events, and held aside here like any foreign event, whatever its stamp. That part counts
    /// this node's own server too (a server restarted alone in a split never met the incarnation before it that the
    /// rest held). Within the limit its own server's dead incarnations are its join's business: they are in the join
    /// target, and fetched later they would be placed on this branch below a base that has moved past them.
    fn want_dead_tails(&mut self) {
        let mut wants: Vec<(OriginId, u64, LinkId)> = Vec::new();
        for (&link, l) in &self.links {
            let Some(h) = l.hello.as_ref() else {
                continue;
            };
            for (&o, &seq) in &h.seq_vector {
                let contig = self.delivery.contig(o);
                if seq <= contig {
                    continue;
                }
                let own = o.server == self.me.server;
                let current = if own {
                    Some(self.me)
                } else {
                    self.liveness.current_origin(o.server)
                };
                if !current.is_some_and(|c| c.incarnation > o.incarnation) {
                    continue;
                }
                // Own server: only once everything within the foreign limit is held, so the request covers foreign
                // events only.
                if own && self.log.foreign_above(o).is_none_or(|limit| contig < limit) {
                    continue;
                }
                wants.push((o, seq, link));
            }
        }
        let links = self.established();
        for (origin, upto, link) in wants {
            let req = self.delivery.want(origin, upto, Some(link), &links);
            self.send_gap_request(req);
        }
    }

    /// Dormant fallback: only when a rule-R rebuild fails, or on a Hello
    /// "behind" (impossible while no node prunes). A Ready node becomes `Adopting` and fetches
    /// a snapshot, preferring `prefer`. It keeps relaying, acking and ingesting into its
    /// current log meanwhile, and refuses injections. A no-op in other phases.
    pub(super) fn enter_adopting(&mut self, prefer: Option<ServerId>) {
        if self.phase != Phase::Ready {
            return;
        }
        self.phase = Phase::Adopting;
        self.counters.adoptions += 1;
        self.rebase.start(prefer);
        self.try_fetch();
    }

    /// Starts a snapshot fetch if the node is adopting and none is in flight: from the next
    /// ready peer ("Peer choice"), with a `SnapshotTimeout`. Once every candidate
    /// was tried, another round starts. With no ready peer it waits for the next tick or ready
    /// Hello.
    pub(super) fn try_fetch(&mut self) {
        let fetching =
            self.phase == Phase::Adopting || (self.phase == Phase::Joining && self.snapshot_join);
        if !fetching || self.rebase.in_flight() {
            return;
        }
        let candidates: Vec<(LinkId, ServerId)> = self
            .links
            .iter()
            .filter(|(_, l)| l.hello.as_ref().is_some_and(|h| h.ready))
            .map(|(&link, l)| (link, l.peer))
            .collect();
        let mut pick = self.rebase.pick_peer(&candidates);
        if pick.is_none() {
            self.rebase.clear_tried();
            pick = self.rebase.pick_peer(&candidates);
        }
        let Some((link, peer)) = pick else {
            return;
        };
        let req = self.rebase.begin(link, peer);
        self.send(link, &Frame::SnapshotRequest(req));
        let at_mono_ns = self
            .now
            .mono_ns
            .saturating_add(self.cfg.snapshot_timeout_ms.saturating_mul(1_000_000));
        self.out.push(Output::SetTimer {
            timer: TimerId::SnapshotTimeout,
            at_mono_ns,
        });
    }

    /// The fetch in flight failed: the next peer is tried.
    fn retry_fetch(&mut self) {
        self.rebase.fail();
        self.try_fetch();
    }

    /// `TimerId::SnapshotTimeout`: the fetch in flight took too long. A timer left over from a
    /// finished fetch is a no-op.
    pub(super) fn on_snapshot_timeout(&mut self) {
        if self.rebase.in_flight() {
            self.retry_fetch();
        }
    }

    /// The link of the fetch in flight went away: the next peer is tried.
    pub(super) fn on_fetch_link_lost(&mut self, link: LinkId) {
        if self.rebase.fetch_link() == Some(link) {
            self.retry_fetch();
        }
    }

    /// Serves a peer's `SnapshotRequest` on its link (Serve). Only a Ready node
    /// serves; otherwise the request is silently ignored (the requester times out). At most
    /// one snapshot per link per `snapshot_timeout_ms` (review): a requester asks again only
    /// after its own timeout, so a faster repeat is dropped rather than building and sending
    /// the whole log again.
    ///
    /// A node that still judges held fences as the provider of its own snapshot did (`Log::judges_for_provider`)
    /// declines the same way: the snapshot does not carry that judgement, so a node loading it could follow another
    /// branch and fail the state hash. The requester takes one from another peer; a request repeated on the link
    /// after every other peer failed it is served ([`rebase::Rebase::decline_first`]).
    pub(super) fn on_snapshot_request(&mut self, link: LinkId, req: &SnapshotRequest) {
        if let Some(hash) = req.blob {
            self.serve_blob(link, req.request_id, hash);
            return;
        }
        if self.phase != Phase::Ready {
            return;
        }
        if self.log.judges_for_provider() && self.rebase.decline_first(link) {
            return;
        }
        let gap_ns = self.cfg.snapshot_timeout_ms.saturating_mul(1_000_000);
        if !self.rebase.may_serve(link, self.now.mono_ns, gap_ns) {
            return;
        }
        let Some(version) = self.link_version(link) else {
            return;
        };
        for chunk in rebase::build_snapshot(&self.log, req.request_id, version) {
            self.send(link, &Frame::Snapshot(chunk));
        }
    }

    /// A snapshot chunk (Load): once the last one is in, the snapshot is loaded,
    /// checked and adopted, or counted as a mismatch and fetched from the next peer.
    pub(super) fn on_snapshot_chunk(&mut self, link: LinkId, chunk: SnapshotChunk) {
        if self.on_blob_chunk(link, chunk.clone()) {
            return;
        }
        match self
            .rebase
            .on_chunk(link, chunk, self.cfg.max_snapshot_bytes)
        {
            ChunkResult::Ignored | ChunkResult::Partial => {}
            ChunkResult::Bad => {
                self.counters.snapshot_mismatches += 1;
                self.retry_fetch();
            }
            ChunkResult::Complete(bytes) => {
                let provider = self.rebase.fetch_peer();
                // The chunks were encoded at the version their frames came in (the serving end sends them at once).
                let version = self
                    .link_received_version(link)
                    .expect("a chunk arrived on a negotiated link");
                let old = self.history();
                // The rollback check guards a config this node holds as the network's. A joining node holds none: its
                // log is what it received so far over a history the peers pruned (why it joins by snapshot), so a
                // config there may have applied without the `Partition` that kept it from applying on the network
                // (a config signed on a side without a quorum), and must not make every peer's snapshot look like a
                // rollback.
                let current_version = if self.phase == Phase::Joining {
                    0
                } else {
                    rebase::network_version(self.log.state())
                };
                let adopted = rebase::load_from(
                    &bytes,
                    version,
                    self.cfg.admin_key,
                    current_version,
                    self.me.server,
                    provider,
                    self.cfg.runnable_max_rules(),
                )
                .and_then(|mut new| {
                    let skipped = rebase::reenter(&mut new, old)?;
                    Ok((new, skipped))
                });
                match adopted {
                    Ok((new, skipped)) if self.phase == Phase::Joining => {
                        self.counters.reentry_skipped += skipped;
                        self.join_from_snapshot(new);
                    }
                    Ok((new, skipped)) => {
                        self.counters.reentry_skipped += skipped;
                        self.adopt(new);
                    }
                    // The provider has not yet seen an event of ours that contradicts its base
                    // (it lost to us on that fence, as we lost to it on another): not a
                    // corrupt snapshot. The provider adopts in turn once our event reaches it;
                    // meanwhile the next peer is tried.
                    Err(rebase::LoadFailure::Reentry(..)) => {
                        self.counters.reentry_conflicts += 1;
                        self.retry_fetch();
                    }
                    Err(_) => {
                        self.counters.snapshot_mismatches += 1;
                        self.retry_fetch();
                    }
                }
            }
        }
    }

    /// Every event this node holds: the log's placed, unplaced and archived events (its own
    /// created events among them; the audit's copies, if kept, are duplicates), and the events
    /// the log rejected since adoption started (re-entry).
    fn history(&self) -> Vec<Event> {
        let mut all = self.log.all_events();
        all.extend(self.own.created.iter().cloned());
        all.extend(self.rebase.rejected().cloned());
        all
    }

    /// Rule R: rebuilds the log from genesis over the full history plus
    /// `extra` (the event the old log rejected, if any). Nothing is folded, so the load cannot
    /// conflict, and the result is the same pure function of the event set every node computes.
    /// The phase, delivery and acks are unchanged (the history holds every event delivery
    /// counts); the base frontier is `ZERO` again and beacon bookkeeping is reset, so W waits
    /// for fresh beacons. A node that loaded a snapshot rebuilds on that snapshot's base instead, while no
    /// fold pruned history since ([`rebase::RebuildBase`]). Returns false (and changes nothing) if the history is
    /// incomplete otherwise (a final Merge pruned it) or does not load.
    pub(super) fn rebuild_from_history(&mut self, extra: Option<Event>) -> bool {
        let mut events = self.history();
        events.extend(extra);
        let rebuilt = if self.log.history_complete() {
            Log::from_snapshot(
                State::genesis(self.cfg.admin_key),
                Stamp::ZERO,
                BTreeMap::new(),
                Vec::new(),
                events,
            )
            .and_then(|log| log.with_own_server(self.me.server))
        } else if let Some(rb) = self.rebuild_base_intact() {
            // The node holds every event since the base of the snapshot it loaded, or of the last Merge it folded:
            // rule R from there.
            // Before, it fell back to adopting a peer's snapshot whenever an event contradicted its base, such as a
            // Partition whose cut left out events it had folded while the Partition's emitter had not held them (P10
            // the sim requires `adoptions` 0).
            self.log.rebuilt_on(
                rb.base.clone(),
                rb.base_frontier,
                rb.base_seq_vector.clone(),
                rb.base_fences.clone(),
                rb.follow.clone(),
                events,
            )
        } else {
            // The history was pruned past the base kept for rule R: adoption instead.
            return false;
        };
        match rebuilt {
            Ok(mut log) => {
                // The Merges it replays need their side states again.
                for blob in self.blob_archive.values() {
                    log.provide_blob(blob.clone());
                }
                self.counters.history_rebuilds += 1;
                self.swap_log(log);
                self.want_missing();
                true
            }
            Err(_) => false,
        }
    }

    /// The [`rebase::RebuildBase`], while no fold pruned history since it was taken (the log's horizon is
    /// the one it was taken with).
    fn rebuild_base_intact(&self) -> Option<&rebase::RebuildBase> {
        self.rebuild_base
            .as_deref()
            .filter(|rb| self.log.horizon() == rb.horizon)
    }

    /// A snapshot was loaded, or the log folded a Merge (which prunes the history below its cut): its base is the
    /// [`rebase::RebuildBase`]. (After a Merge it is the base right after the Merge, not after a fold up to the
    /// watermark: that would have folded everything up to it, and the event rule R must take back in is usually
    /// among it.)
    pub(super) fn note_rebuild_base(&mut self) {
        self.rebuild_base = Some(Box::new(rebase::RebuildBase::of(&self.log)));
    }

    /// Swaps in an adopted log (Load step 6) and returns to Ready. Delivery
    /// restarts from the new log's contiguous seqs: events held before but not in it are
    /// fetched again by the usual gap repair.
    fn adopt(&mut self, new: Log) {
        self.counters.snapshots_loaded += 1;
        self.swap_log(new);
        self.note_rebuild_base();
        self.delivery = self.rebuilt_delivery();
        // Held-back tails are not in the new log, so delivery wants them again.
        self.split_tails.clear();
        self.phase = Phase::Ready;
        self.want_missing();
    }

    /// A joining node takes the snapshot of a peer that can no longer replay what it lacks (the latest
    /// final checkpoint, folded into its base, and what followed) and is Ready.
    fn join_from_snapshot(&mut self, new: Log) {
        self.counters.snapshot_joins += 1;
        self.swap_log(new);
        self.note_rebuild_base();
        self.delivery = self.rebuilt_delivery();
        self.split_tails.clear();
        self.snapshot_join = false;
        self.finish_join();
        self.want_missing();
        // What the ready peers' Hellos advertised above the snapshot, as a replay join wants it (events dropped
        // while joining, such as those of a member this node did not know yet, included).
        for (origin, upto) in self.restart.lagging(self.delivery.seq_vector()) {
            self.want_events(origin, upto, None);
        }
    }

    /// Replaces the log, carrying its counters. Beacon bookkeeping is dropped, so the
    /// watermark waits for fresh beacons judged against the new log; the fetch, adoption and
    /// Readmit bookkeeping are cleared.
    fn swap_log(&mut self, new: Log) {
        self.carried = sum_log_counters(self.carried, self.log.counters());
        // A lease rests only on echoes given on the leased server's own branch (`lease::Echoes`). A log without a
        // branch yet is a node that just started joining (the echoes of its old incarnation went with it,
        // `lease::Echo::origin`) or one on a network that never split.
        if self.log.branch_id().is_some() && self.log.branch_id() != new.branch_id() {
            self.branch_moved_ns = Some(self.now.mono_ns);
        }
        self.log = new;
        if self.final_events {
            self.out.push(Output::FinalReset {
                frontier: self.log.base_frontier(),
            });
        }
        // Side states a snapshot brought stay servable (as any provided one).
        for blob in self.log.blobs() {
            self.blob_archive
                .entry(blob.hash())
                .or_insert_with(|| blob.clone());
        }
        self.changes.loaded = true;
        self.hlc.observe(&self.log.max_stamp());
        self.buffer = Buffer::default();
        self.rebase.finish();
        self.check_halt();
    }

    /// A `Delivery` whose contiguous seqs (and last stamps) are the log's held seq vector.
    /// Pending out-of-order events and wants are dropped; they are requested again.
    /// The last stamp of an origin held only in the base is unknown: `Stamp::ZERO` (no H1 check
    /// for its next event).
    fn rebuilt_delivery(&self) -> Delivery {
        let mut d = Delivery::new(self.cfg.replay_buffer_max_events);
        for (origin, seq) in self.log.held_seq_vector() {
            // `accept_own` reads only the origin, seq and stamp of the event.
            let marker = match self.log.get(origin, seq) {
                Some(e) => e.clone(),
                None => Event {
                    origin,
                    seq,
                    stamp: Stamp::ZERO,
                    session: None,
                    payload: Payload::Probe { value: 0 },
                },
            };
            d.accept_own(&marker);
        }
        d
    }
}
