//! Liveness: digests and beacons received and relayed (`liveness.rs`, `lease.rs`), and the digests, topology
//! and state digest this node sends.

use ircu3_core::ids::OriginId;

use crate::frame::{
    Digest, DigestEntry, EchoFrame, Frame, PeerLink, ProtocolVersion, StateDigest, Topology,
};
use crate::io::LinkId;
use crate::mesh::{self};

use super::{MAX_FUTURE_SKEW_MS, Node};

impl Node {
    /// A digest on an established link (Addendum B): each entry is taken like a beacon used to be
    /// (validated like an event, deduplicated by `(origin, beacon_no)`, observed, used for
    /// catch-up, never stored in the log), and the entries new here go on at once to every other link
    /// that has not carried them, in one digest per link.
    pub(super) fn on_digest(&mut self, from: LinkId, d: Digest) {
        let mut fresh = Vec::new();
        for entry in d.entries {
            // A bad entry closes the link: the rest of the digest is dropped with it.
            let Some(l) = self.links.get_mut(&from) else {
                return;
            };
            // While this end has accepted a switch the peer has not made yet, the peer's frames still come in the
            // older layout: what they carry does not count as carried in the newer one.
            let switching = l.decoder.switching_to().is_some();
            l.known.note_received(&entry, !switching);
            // A topology without the version this node holds for it, over a link whose frames carry versions: the
            // peer holds a copy that came over protocol 1 links. The link carries this node's copy back.
            if let Some(r) = &entry.report
                && let Some(t) = &r.topology
                && t.version.is_none()
                && l.decoder
                    .version()
                    .is_some_and(ProtocolVersion::carries_versions)
                && self
                    .mesh
                    .holds_version(entry.beacon.origin, r.topology_rev, self.me)
            {
                l.known.forget_topology(entry.beacon.origin);
            }
            let accepted = self.on_beacon(from, &entry);
            // What the peer vouches for having observed, a duplicate as well (`Node::unconfirmed_absent`); not a
            // stamp too far ahead (`on_beacon` closed the link on it) nor a non-member's.
            let wall_ms = entry.beacon.hlc.wall_ms;
            if self
                .network
                .member_by_id(entry.beacon.origin.server)
                .is_some()
                && wall_ms <= self.now.wall_ms.saturating_add(MAX_FUTURE_SKEW_MS)
                && let Some(l) = self.links.get_mut(&from)
            {
                l.relayed_wall_ms = l.relayed_wall_ms.max(wall_ms);
            }
            if accepted {
                fresh.push(entry);
            } else if entry.beacon.origin != self.me
                && self.links.contains_key(&from)
                && self.mesh.add_version(&entry)
            {
                // The beacon came first by a path of protocol 1 links, without the version.
                self.carry_topology_again(entry.beacon.origin, from);
            }
        }
        self.relay(&fresh, Some(from));
    }

    /// Every link but `except` carries `origin`'s topology again, with its next entry: the topology held gained a
    /// version (`mesh` module docs).
    fn carry_topology_again(&mut self, origin: OriginId, except: LinkId) {
        for (&id, l) in &mut self.links {
            if id != except {
                l.known.forget_topology(origin);
            }
        }
    }

    /// One digest entry: true if its beacon is new here (accepted). An invalid one closes `from`.
    fn on_beacon(&mut self, from: LinkId, entry: &DigestEntry) -> bool {
        let b = &entry.beacon;
        if self.network.member_by_id(b.origin.server).is_none() {
            // A former member's beacon, relayed by a peer that has not applied its removal
            // yet: dropped, so the removed server never counts as reachable.
            if !self.known_servers.contains(&b.origin.server) {
                self.unknown_origin(from);
            }
            return false;
        }
        if b.hlc.origin() != b.origin {
            self.close(from, "stamp origin mismatch".into());
            return false;
        }
        if b.hlc.wall_ms > self.now.wall_ms.saturating_add(MAX_FUTURE_SKEW_MS) {
            self.close(from, "stamp too far in future".into());
            return false;
        }
        if self.implausible(b.origin, b.hlc.wall_ms) {
            self.close(from, "implausible incarnation".into());
            return false;
        }
        // `frontier` is not checked here: `Buffer::record_beacon` clamps it to `hlc`.
        // Echoes of own beacons, or forgeries of them: nothing to learn, nothing to forward.
        if b.origin == self.me {
            return false;
        }
        // A server whose current incarnation the state knows dead (an applied `ServerRestarted`), or which went
        // silent, takes a newer one from its beacons, unless a direct link's Hello names its incarnation.
        let restarted = self.log.state().restarted.get(&b.origin.server).copied();
        let pinned = self.hello_pin(b.origin.server).is_some();
        if !self
            .liveness
            .accept_beacon_after(b, self.now.mono_ns, restarted, pinned)
        {
            return false;
        }
        if let Some(r) = &entry.report {
            // An announced back-off is honoured up to this node's own idle interval.
            let longest = self
                .cfg
                .heartbeat_interval_ms
                .max(self.cfg.beacon_idle_interval_ms);
            let interval = r.interval_ms.min(longest);
            self.liveness.note_interval(
                b.origin,
                mesh::stretch(interval, self.cfg.heartbeat_interval_ms),
            );
        }
        if self.mesh.record(entry.clone()) {
            self.carry_topology_again(b.origin, from);
        }
        self.hlc.observe(&b.hlc);
        self.rules
            .note(b.origin.server, b.origin.incarnation, b.max_rules_version);
        self.split.note_report(
            b.origin.server,
            b.origin.incarnation,
            b.branch,
            b.offer.clone(),
            b.held.iter().copied().collect(),
            self.now.mono_ns,
        );
        // Hydra, from the server's current origin only: what it echoes, for takeover fences; its echo of our
        // beacons, for the lease, only while it reports our own branch.
        if self.liveness.current_origin(b.origin.server) == Some(b.origin) {
            // Its next beacon follows within the interval it announced (honoured up to our own idle interval, as
            // above; the longest of them when it announced none).
            let longest = self
                .cfg
                .heartbeat_interval_ms
                .max(self.cfg.beacon_idle_interval_ms);
            let interval_ms = entry
                .report
                .as_ref()
                .map_or(longest, |r| r.interval_ms.min(longest));
            self.view_seen.note(
                b.origin.server,
                b.branch,
                &b.view,
                self.now.mono_ns,
                interval_ms.saturating_mul(1_000_000),
            );
            if b.branch == self.log.branch_id() {
                self.lease_echoes.note(
                    b.origin,
                    b.view.get(&self.me.server).copied(),
                    self.now.mono_ns,
                );
                self.note_takeover_hub(b.origin.server, &b.view);
            }
            self.echo_beacon(from, b.origin, b.beacon_no);
        }
        // Usable for the watermark once we hold the origin's events up to `last_seq` (§6.1).
        self.buffer.record_beacon(b);
        // Beacon-driven catch-up: the origin has created events we lack. This
        // also re-sends a want left unarmed when no link was available at its retry.
        let (origin, last_seq) = (b.origin, b.last_seq);
        if last_seq > self.delivery.contig(origin) {
            self.want_events(origin, last_seq, Some(from));
        }
        true
    }

    /// A hub that accepted beacon `beacon_no` of `origin` (the server's current origin) from `from` echoes it back at
    /// once ([`Frame::Echo`]) when `origin` is the link's peer and not a hub: that server's lease (its Hydra primaries,
    /// the P10 gateway's hub lease, `lease.rs`) rests on hub echoes, and an echo in the hub's next beacon would come up
    /// to a (possibly idle) beacon interval later. Hubs do not echo each other: a hub needs no lease.
    fn echo_beacon(&mut self, from: LinkId, origin: OriginId, beacon_no: u64) {
        let peer = self
            .links
            .get(&from)
            .and_then(|l| l.hello.as_ref())
            .map(|h| h.server);
        if peer != Some(origin.server) || !self.is_hub(self.me.server) || self.is_hub(origin.server)
        {
            return;
        }
        let echo = Frame::Echo(EchoFrame {
            origin: self.me,
            branch: self.log.branch_id(),
            of: beacon_no,
        });
        self.send(from, &echo);
    }

    /// A hub's [`Frame::Echo`] of one of our beacons: counted like a beacon of the hub whose `view` echoes it
    /// (`lease::Echoes`), under the same conditions: only from the hub itself (the link's peer), from its current
    /// origin, and while it reports this node's own branch. Anything else is ignored; [`Node::hydra_domain_lease_until`]
    /// checks the beacon number as for a beacon's echo.
    pub(super) fn on_echo(&mut self, from: LinkId, e: &EchoFrame) {
        let peer = self
            .links
            .get(&from)
            .and_then(|l| l.hello.as_ref())
            .map(|h| h.server);
        if peer != Some(e.origin.server)
            || self.liveness.current_origin(e.origin.server) != Some(e.origin)
            || e.branch != self.log.branch_id()
        {
            return;
        }
        self.lease_echoes
            .note(e.origin, Some(e.of), self.now.mono_ns);
    }

    /// Sends `entries` to every established link except `except`, each link only what it has not
    /// carried (topology revisions included): one digest per link, none if empty.
    fn relay(&mut self, entries: &[DigestEntry], except: Option<LinkId>) {
        if entries.is_empty() {
            return;
        }
        let links: Vec<LinkId> = self
            .links
            .iter()
            .filter(|(id, l)| l.hello.is_some() && Some(**id) != except)
            .map(|(id, _)| *id)
            .collect();
        for link in links {
            let Some(l) = self.links.get_mut(&link) else {
                continue;
            };
            let mut out = Vec::new();
            for e in entries {
                let o = e.beacon.origin;
                if e.beacon.beacon_no <= l.known.beacon(o) {
                    continue;
                }
                let mut e = e.clone();
                if let Some(r) = e.report.as_mut() {
                    if !l.known.wants_topology(o, r.topology_rev) {
                        r.topology = None;
                    } else if r.topology.is_none() {
                        r.topology = self.mesh.topology_at(o, r.topology_rev).cloned();
                    }
                }
                l.known.note(&e);
                out.push(e);
            }
            if !out.is_empty() {
                self.send(link, &Frame::Digest(Digest { entries: out }));
            }
        }
    }

    /// Tick step 8 (Addendum B): every established link gets one digest, the own entry first, then every reachable
    /// server's latest beacon the link has not carried (a new link gets them all at once).
    pub(super) fn send_digests(&mut self, own: &DigestEntry) {
        let reachable = self.liveness.reachable().clone();
        let current: Vec<OriginId> = self
            .mesh
            .origins()
            .filter(|o| {
                reachable.contains(&o.server) && self.liveness.current_origin(o.server) == Some(*o)
            })
            .collect();
        let links: Vec<LinkId> = self.established();
        for link in links {
            let Some(l) = self.links.get_mut(&link) else {
                continue;
            };
            let mut own = own.clone();
            if let Some(r) = own.report.as_mut()
                && !l.known.wants_topology(self.me, r.topology_rev)
            {
                r.topology = None;
            }
            l.known.note(&own);
            let mut entries = vec![own];
            for &o in &current {
                if let Some(e) = self.mesh.entry_for(o, &l.known) {
                    l.known.note(&e);
                    entries.push(e);
                }
            }
            self.send(link, &Frame::Digest(Digest { entries }));
        }
    }

    /// This node's direct links, the servers it hears, its link reports and its version (mesh reports).
    pub(super) fn own_topology(&self) -> Topology {
        let mut links: Vec<PeerLink> = self
            .links
            .values()
            .map(|l| PeerLink {
                peer: l.peer,
                established: l.hello.is_some(),
            })
            .collect();
        links.sort_by_key(|l| (l.peer, !l.established));
        links.dedup_by_key(|l| l.peer);
        Topology {
            links,
            hears: self
                .liveness
                .reachable()
                .iter()
                .copied()
                .filter(|&s| s != self.me.server)
                .collect(),
            reports: Some(self.link_reports()),
            version: self.version.clone(),
        }
    }

    /// The first 8 bytes of the state hash, the applied event count and the rules version: enough for
    /// one node to tell whether two servers agree.
    pub(super) fn state_digest(&self) -> StateDigest {
        let state = self.log.state();
        let mut hash = [0; 8];
        hash.copy_from_slice(&self.log.hash()[..8]);
        StateDigest {
            hash,
            applied: self.log.applied_seq_vector().values().sum(),
            rules_version: state.rules_version,
        }
    }
}
