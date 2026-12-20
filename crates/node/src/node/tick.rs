//! The beacon tick (`tick`) and `wake`, which ends the idle back-off.

use std::collections::{BTreeMap, BTreeSet};

use ircu3_core::hlc::Stamp;
use ircu3_core::ids::ServerId;

use crate::frame::{Beacon, DigestEntry, MeshReport};
use crate::io::{Output, Phase, TimerId};
use crate::mesh::{self};

use super::Node;

impl Node {
    /// `TimerId::Beacon` (`tick`). Idle links are closed first, so the beacon is not
    /// sent on them.
    pub(super) fn tick(&mut self) {
        self.close_idle_links();
        // Step 1. A change of the reachable or visible set or of the branch ends the idle back-off.
        let before = (
            self.liveness.reachable().clone(),
            self.visibility_epoch,
            self.log.branch_id(),
        );
        self.liveness.recompute(
            self.now.mono_ns,
            self.started_mono_ns,
            self.me.server,
            self.cfg.reachability_timeout_ms,
        );
        self.recompute_visibility();
        if before
            != (
                self.liveness.reachable().clone(),
                self.visibility_epoch,
                self.log.branch_id(),
            )
        {
            self.mesh.activity(self.now.mono_ns);
        }
        self.prune_stale_messages();
        self.forget_unreachable_streams();
        // Queries unanswered for `QUERY_EXPIRY_MS` time out; hold-downs that passed are forgotten.
        self.expire_queries();
        self.forget_passed_holds();
        // A hot upgrade to a build of a newer protocol offers it on links that run below it.
        self.offer_higher_protocols();
        // A joining node checks each tick whether it caught up.
        self.maybe_finish_join();
        // Step 2: beacons whose events are now held become usable.
        let contig = self.frontier_contig().into_owned();
        self.buffer.promote(&contig);
        // Step 3: buffer limit. Step 4: watermark and compaction. A node that is not Ready
        // (joining, or adopting a snapshot) neither excludes nor compacts.
        self.enforce_buffer_limit();
        if self.phase == Phase::Ready {
            self.compact_to_watermark();
        }
        // Step 5: readmits, and wants for events a stalled Readmit or a foreign cutoff waits
        // for; then restart detection.
        self.emit_readmits();
        self.want_missing();
        self.emit_restart_events();
        // Step 6: rules activation.
        self.emit_activation();
        // Step 6a: the P10 gateway lifts handoff fences it passed for good (p10-border.md "Handoff fence").
        self.emit_p10_handoff_done();
        // Step 6b: Partition, offers and Merge (split-semantics.md §4 Node).
        self.split_tick();
        // Split-off tails whose hold ended (an own Partition or Merge above, or the bound) go to the log.
        self.release_split_tails();
        // Step 7: an adopting node without a fetch in flight starts one.
        self.try_fetch();
        // Step 8: the beacon, carrying the local frontier with this beacon's stamp as own term.
        // Unknown (some member's origin is not known yet) goes out as `Stamp::ZERO`, which lets
        // no one compact anything. A node that is not Ready (joining or adopting) vouches for
        // nothing either.
        let hlc = self.hlc.now(self.now.wall_ms);
        let frontier = if self.phase == Phase::Ready {
            self.with_buffer(|b, inp| b.local_frontier(inp, hlc, &BTreeSet::new()))
        } else {
            None
        };
        self.buffer.last_frontier = frontier;
        let frontier = frontier.unwrap_or(Stamp::ZERO);
        let beacon_no = self.liveness.next_own(self.me);
        // The Hydra echo (hydra.md "Owner-uplink domain", final rule) is only read from hubs (the role, not vote weights).
        let voting = self
            .network
            .member_by_id(self.me.server)
            .is_some_and(|m| m.role == crate::config::Role::Hub);
        let beacon = Beacon {
            origin: self.me,
            beacon_no,
            last_seq: self.own.next_seq - 1,
            hlc,
            frontier,
            max_rules_version: self.cfg.max_rules_version,
            // Recorded as seen above, so the own entry is this beacon's number.
            // Members only: a hub that applied a config removing a server stops confirming it (the removal fence,
            // hydra.md "A dead owner voted out").
            view: if voting {
                let mut view = self.liveness.view(self.me);
                view.retain(|s, _| self.network.member_by_id(*s).is_some());
                view
            } else {
                BTreeMap::new()
            },
            branch: self.log.branch_id(),
            offer: self.split.own_offer().map(|o| o.offer.clone()),
            held: self.held_offers(),
        };
        // Addendum B: idle back-off, announced with this beacon. Hubs back off like any member: the leases that rest
        // on their echoes get them at once ([`Frame::Echo`](crate::frame::Frame::Echo)), not at their next tick.
        let interval = self.mesh.interval_ms(
            self.now.mono_ns,
            self.cfg.heartbeat_interval_ms,
            self.cfg.beacon_idle_interval_ms,
            self.cfg.beacon_idle_after_ms,
        );
        self.beacon_interval_ms = interval;
        // The Hydra lease counts confirmations of this beacon from its send time and announced stretch.
        self.own_beacons.record(
            beacon_no,
            self.now.mono_ns,
            mesh::stretch(interval, self.cfg.heartbeat_interval_ms),
        );
        let (topology_rev, topology) =
            self.mesh
                .own_topology(beacon_no, self.own_topology(), self.now.mono_ns);
        let own = DigestEntry {
            beacon,
            report: Some(MeshReport {
                interval_ms: interval,
                state: self.state_digest(),
                topology_rev,
                topology: Some(topology),
            }),
        };
        self.send_digests(&own);
        // Step 9.
        self.next_tick_at = self
            .next_tick_at
            .saturating_add(interval.saturating_mul(1_000_000));
        self.out.push(Output::SetTimer {
            timer: TimerId::Beacon,
            at_mono_ns: self.next_tick_at,
        });
    }

    /// Addendum B: activity ends the idle back-off at once: the next tick comes within a heartbeat.
    pub(super) fn wake(&mut self) {
        self.mesh.activity(self.now.mono_ns);
        self.tick_within_heartbeat();
    }

    /// Whether `server` is a hub member of the network config (only hubs echo for leases, `lease.rs`).
    pub(super) fn is_hub(&self, server: ServerId) -> bool {
        self.network
            .member_by_id(server)
            .is_some_and(|m| m.role == crate::config::Role::Hub)
    }

    /// The next tick comes within a heartbeat.
    pub(super) fn tick_within_heartbeat(&mut self) {
        let soon = self
            .now
            .mono_ns
            .saturating_add(self.cfg.heartbeat_interval_ms.saturating_mul(1_000_000));
        if self.next_tick_at > soon {
            self.next_tick_at = soon;
            self.out.push(Output::SetTimer {
                timer: TimerId::Beacon,
                at_mono_ns: soon,
            });
        }
    }
}
