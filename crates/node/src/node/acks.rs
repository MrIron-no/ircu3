//! Acks and the replay buffer: peer acks and confirm timeouts (`ack.rs`), idle links, the replay-buffer limit and
//! compaction to the stable watermark (`buffer.rs`).

use std::collections::BTreeMap;

use ircu3_core::event::SideRef;
use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{OriginId, ServerId};

use crate::buffer::{Buffer, Inputs};
use crate::frame::{Ack, Frame};
use crate::io::{LinkId, Output};

use super::Node;

/// How many reachability timeouts a peer's frontier may trail this node's before the peer counts as behind
/// (`Node::peer_behind`), on top of the heartbeats and settle times. Well above a healthy gap (a round trip plus a
/// heartbeat) even with one-way latencies near the reachability timeout itself.
pub(crate) const PEER_BEHIND_FACTOR: u64 = 4;

impl Node {
    /// A peer acked one of our events. The first ack for an own event confirms
    /// it, also after its timeout (C17). Acks for other origins, for seqs never created and
    /// repeated acks are ignored.
    pub(super) fn on_ack(&mut self, a: Ack) {
        if a.origin != self.me {
            return;
        }
        self.p10_settled(a.seq);
        if let Some(request) = self.acks.on_ack(a.seq) {
            self.out.push(Output::Confirmed {
                request,
                origin: self.me,
                seq: a.seq,
            });
        }
    }

    /// A `Merge` by another member, inserted on this node's branch, covers the own events up to its highest side cut
    /// for this origin: a member of that side held them, and they are in the merged state. Each one still awaiting
    /// its first ack is confirmed now, as by an ack. Some of them are never acked: a neighbour that held one only in
    /// its pending buffer (behind a gap of this node's branch, which it never fetches) drops it as covered once the
    /// `Merge` is in.
    pub(super) fn confirm_merged(&mut self, sides: &[SideRef]) {
        let Some(covered) = sides.iter().filter_map(|s| s.cut.get(&self.me)).max() else {
            return;
        };
        for (seq, request) in self.acks.confirm_through(*covered) {
            self.p10_settled(seq);
            self.out.push(Output::Confirmed {
                request,
                origin: self.me,
                seq,
            });
        }
    }

    /// An event of `origin` that came from `origin` itself is held in the log but foreign on this branch: it is
    /// acked once it is no longer foreign ([`Node::ack_no_longer_foreign`]), not now. The ack confirms the event to
    /// its origin, and only a branch that applies it may do that.
    pub(super) fn defer_foreign_ack(&mut self, origin: OriginId, seq: u64) {
        self.foreign_unacked.entry(origin).or_default().insert(seq);
    }

    /// End of every `handle`: acks the deferred foreign events that a `Merge` placed on this branch since (applied
    /// after it, or covered by its cut), on a link to their origin. One the log no longer holds (dropped by its
    /// foreign hold bound, or a rebuild) is forgotten, and so is every one whose origin has no established link: the
    /// origin replays its unconfirmed events when a link comes up again, and the duplicate is acked or deferred then
    /// (`reack_to_origin`).
    pub(super) fn ack_no_longer_foreign(&mut self) {
        if self.foreign_unacked.is_empty() {
            return;
        }
        let log = &self.log;
        let links = &self.links;
        let mut acks: Vec<(LinkId, Ack)> = Vec::new();
        self.foreign_unacked.retain(|&origin, seqs| {
            let Some(link) = links
                .iter()
                .find(|(_, l)| l.peer == origin.server && l.hello.is_some())
                .map(|(&id, _)| id)
            else {
                return false;
            };
            let foreign_above = log.foreign_above(origin);
            seqs.retain(|&seq| {
                if !log.contains(origin, seq) {
                    return false;
                }
                if foreign_above.is_some_and(|n| seq > n) {
                    return true;
                }
                acks.push((link, Ack { origin, seq }));
                false
            });
            !seqs.is_empty()
        });
        for (link, ack) in acks {
            self.send(link, &Frame::Ack(ack));
        }
    }

    /// `TimerId::AckTimeout{seq}`: no peer acked own event `seq` in time. Reported once; a timer
    /// for an event already confirmed (or never created) is a no-op.
    pub(super) fn on_ack_timeout(&mut self, seq: u64) {
        self.p10_settled(seq);
        if let Some(request) = self.acks.on_timeout(seq) {
            self.counters.confirm_timeouts += 1;
            self.out.push(Output::ConfirmTimeout {
                request,
                origin: self.me,
                seq,
            });
        }
    }

    /// Closes every established link with no inbound bytes for more than twice `ping_freq_ms` ("Ping timeout", as
    /// IRCu's `check_pings` for a server link). The digest every heartbeat carries is the PING: a link that stays
    /// silent that long has a peer that is gone without the connection noticing (a host killed behind a
    /// packet-dropping partition sends no RST). A shorter silence only stops its beacons from counting
    /// (reachability, stage 1 of a soft split) and starts probe dials ([`Node::probe_silent_links`]), which
    /// replace a connection that died silently while the peer is still there.
    ///
    /// A link whose Hello has not arrived within twice the reachability timeout of its `LinkUp` is closed with
    /// "hello timeout", whatever bytes it carried: a peer that never completes the handshake would otherwise hold
    /// the link (and the shell's connection) forever.
    ///
    /// The mirror of the idle timeout: an established link whose peer keeps talking but has fallen behind
    /// ([`Node::peer_behind`]) for the same bound is closed with "peer not keeping up". Such a peer gets what it is
    /// sent too slowly: it reads too slowly (CPU-starved, or a slow-drip connection whose socket buffers absorb
    /// minutes of traffic before a write stalls) or this direction of the link loses or delays what the other
    /// carries on time. Its beacons still arrive, so it stays reachable and counts in every server's watermark W
    /// while its view of the network grows ever older: finality (W, checkpoints, services that follow final
    /// events) would stall network-wide for as long as it lasts. Dropped, the peer is split off like any server
    /// that went silent (a leaf behind one hub), as IRCu drops a server whose SendQ overflows.
    pub(super) fn close_idle_links(&mut self) {
        let limit_ns = self
            .cfg
            .reachability_timeout_ms
            .saturating_mul(2)
            .saturating_mul(1_000_000);
        let ping_ns = self
            .cfg
            .ping_freq_ms
            .saturating_mul(2)
            .saturating_mul(1_000_000);
        // A peer counts as not keeping up once it has been behind for the idle bound, or for the settle times if
        // they are longer (the time a heal takes to settle).
        let behind_ns = limit_ns.max(
            self.cfg
                .partition_settle_ms
                .saturating_add(self.cfg.merge_settle_ms)
                .saturating_mul(1_000_000),
        );
        let now = self.now.mono_ns;
        // A peer that announced an idle back-off sends less often (Addendum B).
        let stretch = |peer: ServerId| self.liveness.heard(peer).map_or(1, |h| h.stretch.max(1));
        // ... and this node's own announced back-off stretches how long the peer may go without hearing it.
        let own_stretch =
            crate::mesh::stretch(self.beacon_interval_ms, self.cfg.heartbeat_interval_ms);
        let behind: BTreeMap<LinkId, bool> = self
            .links
            .iter()
            .filter(|(_, l)| l.hello.is_some())
            .map(|(&link, l)| (link, self.peer_behind(l.peer, own_stretch)))
            .collect();
        for (link, behind) in behind {
            if let Some(l) = self.links.get_mut(&link) {
                l.behind_since_mono_ns = if behind {
                    // Counted from the first tick that sees it, so never from before the Hello.
                    Some(l.behind_since_mono_ns.unwrap_or(now))
                } else {
                    None
                };
            }
        }
        let stale: Vec<(LinkId, &'static str)> = self
            .links
            .iter()
            .filter_map(|(&link, l)| match l.hello {
                Some(_) if now.saturating_sub(l.last_rx_mono_ns) > ping_ns => {
                    Some((link, "Ping timeout"))
                }
                Some(_)
                    if l.behind_since_mono_ns.is_some_and(|since| {
                        now.saturating_sub(since)
                            > behind_ns.saturating_mul(stretch(l.peer).max(own_stretch))
                    }) =>
                {
                    Some((link, "peer not keeping up"))
                }
                None if now.saturating_sub(l.up_mono_ns) > limit_ns => {
                    Some((link, "hello timeout"))
                }
                _ => None,
            })
            .collect();
        for (link, reason) in stale {
            // A failing established link counts for flap damping; a Hello that never came does not (no Partition
            // or Merge follows it, and a peer far away keeps trying cheaply), nor does a link superseded by a probe
            // dial's (`Node::supersede_silent_links`).
            let failed = self
                .links
                .get(&link)
                .and_then(|l| l.hello.as_ref())
                .map(|h| (h.server, h.incarnation));
            self.close(link, reason.into());
            if let Some((peer, incarnation)) = failed {
                self.note_link_failed(peer, incarnation);
            }
        }
        self.probe_silent_links();
    }

    /// `peer`, shown here (reachable, caught up, on this node's side), is behind: the frontier of its latest usable
    /// beacon trails this node's own local frontier by more than [`PEER_BEHIND_FACTOR`] reachability timeouts plus
    /// two heartbeats and the partition and merge settle times (all stretched by either side's idle back-off). Both
    /// frontiers are bounded by the slowest server's events, so a server lagging elsewhere holds both back alike;
    /// the gap only opens when what this node holds does not reach `peer`. In a healthy network it is about the
    /// round trip between the two plus a heartbeat. A peer not shown here (split off, or not merged back yet), one
    /// that vouches for nothing (`Stamp::ZERO`: joining or adopting), and any peer while a heal is under way here
    /// are not judged: their frontiers move with the heal, not with what this node sends.
    fn peer_behind(&self, peer: ServerId, own_stretch: u64) -> bool {
        if !self.visible.contains(&peer) {
            return false;
        }
        let Some(mine) = self.buffer.last_frontier else {
            return false;
        };
        // A heal under way here (a Merge waiting for side states, a stalled Readmit, an own side-state offer) holds
        // frontiers back while side states move: not judged meanwhile.
        if self.log.stall().is_some()
            || self.log.blob_stall().is_some()
            || self.split.own_offer().is_some()
        {
            return false;
        }
        let Some((theirs, _)) = self
            .liveness
            .current_origin(peer)
            .and_then(|o| self.buffer.usable_frontier(o))
        else {
            return false;
        };
        if theirs == ircu3_core::hlc::Stamp::ZERO {
            return false;
        }
        let stretch = self
            .liveness
            .heard(peer)
            .map_or(1, |h| h.stretch.max(1))
            .max(own_stretch);
        // Healthy gaps: a beacon interval each way plus the round trip, and while a split is being noticed one side
        // may hold back for the settle times longer than the other.
        let cfg = &self.cfg;
        let bound_ms = cfg
            .reachability_timeout_ms
            .saturating_mul(PEER_BEHIND_FACTOR)
            .saturating_add(cfg.heartbeat_interval_ms.saturating_mul(2))
            .saturating_add(cfg.partition_settle_ms)
            .saturating_add(cfg.merge_settle_ms)
            .saturating_mul(stretch);
        mine.wall_ms.saturating_sub(theirs.wall_ms) > bound_ms
    }

    /// Every member other than me, with its current origin if known (`buffer::Inputs`).
    /// Only the members of this node's branch (W and the archive count only them).
    pub(super) fn other_members(&self) -> BTreeMap<ServerId, Option<OriginId>> {
        let side = self.log.branch_side();
        self.network
            .member_ids()
            .into_iter()
            .filter(|&s| s != self.me.server && side.is_none_or(|side| side.contains(&s)))
            .map(|s| (s, self.liveness.current_origin(s)))
            .collect()
    }

    /// Runs `f` on the buffer with the current node state as its inputs.
    pub(super) fn with_buffer<R>(&self, f: impl FnOnce(&Buffer, &Inputs<'_>) -> R) -> R {
        let others = self.other_members();
        let contig = self.frontier_contig();
        let inputs = Inputs {
            me: self.me,
            others: &others,
            reachable: self.liveness.reachable(),
            contig: &contig,
            log: &self.log,
            cap: self.split.cap(),
        };
        f(&self.buffer, &inputs)
    }

    /// Tick step 3: over `replay_buffer_max_events` the node only counts the tick
    /// (`buffer_over_limit_ticks`). It never excludes for the buffer: a far side is partitioned away
    /// instead and its events are foreign (bounded apart); Exclude remains only for old
    /// incarnations (restart detection).
    pub(super) fn enforce_buffer_limit(&mut self) {
        if self.log.uncompacted_len() > self.cfg.replay_buffer_max_events {
            self.counters.buffer_over_limit_ticks += 1;
        }
    }

    /// Tick step 4: recompute W and compact up to it. Compaction always archives
    /// and the archive is never pruned (history invariant H): every node keeps
    /// every event it ever accepted, so a base conflict is repaired by a local rebuild (rule
    /// R) and a restarted node joins by replay. Memory is O(all events ever created) until a
    /// later phase prunes below a network-wide horizon.
    pub(super) fn compact_to_watermark(&mut self) {
        let own_term = self.hlc.last();
        let w = self.with_buffer(|b, inp| b.watermark(inp, own_term));
        self.buffer.last_watermark = w;
        let Some(w) = w else { return };
        // Folding a Merge prunes the history below its cut, so rule R can no longer rebuild from genesis: compacting
        // to each Merge first, the base right after it is kept to rebuild from instead.
        while let Some(at) = self.log.first_merge_below(w)
            && at > self.log.base_frontier()
        {
            self.compact_up_to(at);
            if self.log.base_frontier() < at {
                // Held back below the Merge (a stalled Merge or Readmit): it is folded later.
                return;
            }
            self.note_rebuild_base();
        }
        self.compact_up_to(w);
    }

    /// Compacts the log up to `w` (`Output::Finalized` with the folded events for a service member).
    fn compact_up_to(&mut self, w: Stamp) {
        if w > self.log.base_frontier() {
            if self.final_events {
                let events = self.log.compact_final(w, true);
                if !events.is_empty() {
                    self.out.push(Output::Finalized {
                        events,
                        frontier: self.log.base_frontier(),
                    });
                }
            } else {
                self.log.compact(w, true);
            }
            self.prune_blob_archive();
        }
    }
}
