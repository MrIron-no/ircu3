//! Beacon digests and the mesh as heard through them (split-semantics.md Addendum B).
//!
//! Every tick a node sends each link one [`Digest`]: its own latest beacon with its mesh report, plus every
//! beacon of a reachable server the link has not carried yet. A beacon learned from a link is relayed to every
//! other link at once, in one digest per link, and only to links that have not carried it: so each origin's beacon
//! crosses a link at most once per interval and an idle link carries O(N) entries per interval (the old per-origin
//! flooding carried N beacons of N view entries each). Liveness keeps its semantics: a server is reachable while a
//! newer beacon of its current origin arrived, by any path, within its reachability timeout.
//!
//! A mesh report (`frame::MeshReport`) travels with its beacon: the origin's beacon interval (idle back-off), a
//! digest of its state, and its direct links and whom it hears, the latter only on a link that has not carried
//! that revision yet. [`MeshBook`] keeps the latest entry and topology per origin for relaying and for the
//! `/summary` mesh section, so one node can describe the whole mesh.
//!
//! **Idle back-off.** A node with no activity (no event created or accepted, no message, no link, reachability
//! or visibility change) for `beacon_idle_after_ms` ticks every `beacon_idle_interval_ms` instead of every
//! heartbeat and announces it in its reports; receivers stretch its reachability timeout by the same factor. Any
//! activity returns to the heartbeat at once (the next tick is pulled in).

use std::collections::BTreeMap;

use ircu3_core::ids::OriginId;
use serde::{Deserialize, Serialize};

use crate::frame::{DigestEntry, Topology};

/// A reported topology with more links or heard servers than this is ignored (a member list is far smaller).
pub(crate) const MAX_TOPOLOGY_ITEMS: usize = 4096;

/// Origins per server whose latest entry is kept (the current one and the two before it, as liveness tracks).
const ORIGINS_PER_SERVER: usize = 3;

/// The latest digest entry and topology per origin, the own topology, and the activity clock of the idle back-off.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct MeshBook {
    /// Latest accepted entry per origin, its report's topology taken out (kept in `topology`).
    latest: BTreeMap<OriginId, DigestEntry>,
    /// Latest topology per origin with its revision.
    topology: BTreeMap<OriginId, (u64, Topology)>,
    /// The own topology and its revision (the own beacon number it changed with).
    own_topology: Option<(u64, Topology)>,
    /// Monotonic time of the last activity.
    last_activity_ns: u64,
}

/// What a link has carried, either way: per origin the highest beacon number and topology revision.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LinkKnown {
    beacons: BTreeMap<OriginId, u64>,
    topology: BTreeMap<OriginId, u64>,
}

impl LinkKnown {
    /// `entry` crossed the link (sent on it, or received from it: the sender holds it and assumes this end holds
    /// the topology revision it names).
    pub(crate) fn note(&mut self, entry: &DigestEntry) {
        let o = entry.beacon.origin;
        let b = self.beacons.entry(o).or_default();
        *b = (*b).max(entry.beacon.beacon_no);
        if let Some(r) = &entry.report {
            let t = self.topology.entry(o).or_default();
            *t = (*t).max(r.topology_rev);
        }
    }

    pub(crate) fn beacon(&self, o: OriginId) -> u64 {
        self.beacons.get(&o).copied().unwrap_or(0)
    }

    pub(crate) fn topology(&self, o: OriginId) -> u64 {
        self.topology.get(&o).copied().unwrap_or(0)
    }
}

impl MeshBook {
    /// Stores an accepted entry (its topology, if newer than the one held and not oversized, apart).
    pub(crate) fn record(&mut self, mut entry: DigestEntry) {
        let origin = entry.beacon.origin;
        if let Some(r) = entry.report.as_mut()
            && let Some(t) = r.topology.take()
            && t.links.len() <= MAX_TOPOLOGY_ITEMS
            && t.hears.len() <= MAX_TOPOLOGY_ITEMS
            && self
                .topology
                .get(&origin)
                .is_none_or(|(rev, _)| r.topology_rev > *rev)
        {
            self.topology.insert(origin, (r.topology_rev, t));
        }
        self.latest.insert(origin, entry);
        let of_server: Vec<OriginId> = self
            .latest
            .keys()
            .filter(|o| o.server == origin.server)
            .copied()
            .collect();
        for old in of_server.iter().rev().skip(ORIGINS_PER_SERVER) {
            self.latest.remove(old);
            self.topology.remove(old);
        }
    }

    /// The entry of `origin` for a link that has carried `known`, its topology attached if the link lacks that
    /// revision; `None` if the link carried this beacon already (or none is held).
    pub(crate) fn entry_for(&self, origin: OriginId, known: &LinkKnown) -> Option<DigestEntry> {
        let e = self.latest.get(&origin)?;
        if e.beacon.beacon_no <= known.beacon(origin) {
            return None;
        }
        let mut e = e.clone();
        if let Some(r) = e.report.as_mut()
            && r.topology_rev > known.topology(origin)
        {
            r.topology = self
                .topology
                .get(&origin)
                .filter(|(rev, _)| *rev == r.topology_rev)
                .map(|(_, t)| t.clone());
        }
        Some(e)
    }

    /// Origins with an entry, ascending.
    pub(crate) fn origins(&self) -> impl Iterator<Item = OriginId> + '_ {
        self.latest.keys().copied()
    }

    pub(crate) fn latest(&self, origin: OriginId) -> Option<&DigestEntry> {
        self.latest.get(&origin)
    }

    /// The latest topology `origin` reported (its own, for the own origin).
    pub(crate) fn topology(&self, origin: OriginId) -> Option<&Topology> {
        self.topology.get(&origin).map(|(_, t)| t)
    }

    /// The topology `origin` reported at revision `rev`, if that is the one held.
    pub(crate) fn topology_at(&self, origin: OriginId, rev: u64) -> Option<&Topology> {
        self.topology
            .get(&origin)
            .filter(|(r, _)| *r == rev)
            .map(|(_, t)| t)
    }

    /// The own topology now, as of own beacon `beacon_no`; returns its revision (raised to `beacon_no` on a change).
    pub(crate) fn own_topology(&mut self, beacon_no: u64, now: Topology) -> u64 {
        match &self.own_topology {
            Some((rev, t)) if *t == now => *rev,
            _ => {
                self.own_topology = Some((beacon_no, now));
                beacon_no
            }
        }
    }

    /// Something happened: the idle back-off ends.
    pub(crate) fn activity(&mut self, now_ns: u64) {
        self.last_activity_ns = self.last_activity_ns.max(now_ns);
    }

    /// The beacon interval at `now_ns`: `idle_ms` after `idle_after_ms` without activity (if `idle_ms` exceeds
    /// `heartbeat_ms`), else `heartbeat_ms`.
    pub(crate) fn interval_ms(
        &self,
        now_ns: u64,
        heartbeat_ms: u64,
        idle_ms: u64,
        idle_after_ms: u64,
    ) -> u64 {
        let quiet =
            now_ns.saturating_sub(self.last_activity_ns) >= idle_after_ms.saturating_mul(1_000_000);
        if idle_ms > heartbeat_ms && quiet {
            idle_ms
        } else {
            heartbeat_ms
        }
    }
}

/// How many heartbeats an announced interval spans (at least 1): the reachability timeout's stretch.
pub(crate) fn stretch(interval_ms: u64, heartbeat_ms: u64) -> u64 {
    interval_ms.div_ceil(heartbeat_ms.max(1)).max(1)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use ircu3_core::hlc::Stamp;
    use ircu3_core::ids::{Incarnation, ServerId};

    use super::*;
    use crate::frame::{Beacon, MeshReport, PeerLink, StateDigest};

    const MS: u64 = 1_000_000;

    fn o(s: u32, i: u64) -> OriginId {
        OriginId {
            server: ServerId(s),
            incarnation: Incarnation(i),
        }
    }

    fn topo(peers: &[u32]) -> Topology {
        Topology {
            links: peers
                .iter()
                .map(|&p| PeerLink {
                    peer: ServerId(p),
                    established: true,
                })
                .collect(),
            hears: peers.iter().map(|&p| ServerId(p)).collect(),
        }
    }

    fn entry(origin: OriginId, beacon_no: u64, rev: u64, t: Option<Topology>) -> DigestEntry {
        let hlc = Stamp {
            wall_ms: 10,
            counter: 0,
            server: origin.server,
            incarnation: origin.incarnation,
        };
        DigestEntry {
            beacon: Beacon {
                origin,
                beacon_no,
                last_seq: 0,
                hlc,
                frontier: hlc,
                max_rules_version: 4,
                view: BTreeMap::new(),
                branch: None,
                offer: None,
                held: Vec::new(),
            },
            report: Some(MeshReport {
                interval_ms: 500,
                state: StateDigest::default(),
                topology_rev: rev,
                topology: t,
            }),
        }
    }

    #[test]
    fn a_link_gets_each_beacon_once_and_each_topology_revision_once() {
        let mut m = MeshBook::default();
        m.record(entry(o(2, 1), 1, 1, Some(topo(&[1]))));
        let mut link = LinkKnown::default();
        let first = m.entry_for(o(2, 1), &link).expect("new");
        assert_eq!(
            first.report.as_ref().and_then(|r| r.topology.clone()),
            Some(topo(&[1]))
        );
        link.note(&first);
        assert_eq!(m.entry_for(o(2, 1), &link), None, "carried");
        // The next beacon, same topology revision: sent without it.
        m.record(entry(o(2, 1), 2, 1, None));
        let second = m.entry_for(o(2, 1), &link).expect("newer beacon");
        assert_eq!(
            second.report.as_ref().and_then(|r| r.topology.clone()),
            None
        );
        assert_eq!(m.topology(o(2, 1)), Some(&topo(&[1])), "kept apart");
        // A new revision goes out with its topology.
        link.note(&second);
        m.record(entry(o(2, 1), 3, 3, Some(topo(&[1, 3]))));
        let third = m.entry_for(o(2, 1), &link).expect("newer");
        assert_eq!(third.report.and_then(|r| r.topology), Some(topo(&[1, 3])));
    }

    #[test]
    fn a_received_entry_counts_as_carried_by_its_link() {
        let mut link = LinkKnown::default();
        link.note(&entry(o(2, 1), 5, 4, None));
        let mut m = MeshBook::default();
        m.record(entry(o(2, 1), 5, 4, Some(topo(&[3]))));
        assert_eq!(m.entry_for(o(2, 1), &link), None);
        m.record(entry(o(2, 1), 6, 4, None));
        let e = m.entry_for(o(2, 1), &link).expect("newer");
        assert_eq!(
            e.report.and_then(|r| r.topology),
            None,
            "the link names rev 4"
        );
    }

    #[test]
    fn older_topology_revisions_and_old_origins_are_dropped() {
        let mut m = MeshBook::default();
        m.record(entry(o(2, 1), 9, 9, Some(topo(&[1]))));
        m.record(entry(o(2, 1), 10, 5, Some(topo(&[7]))));
        assert_eq!(m.topology(o(2, 1)), Some(&topo(&[1])));
        for i in 2..=5 {
            m.record(entry(o(2, i), 1, 1, None));
        }
        let kept: Vec<OriginId> = m.origins().collect();
        assert_eq!(kept, vec![o(2, 3), o(2, 4), o(2, 5)]);
        assert_eq!(m.topology(o(2, 1)), None);
    }

    #[test]
    fn own_topology_revision_moves_only_on_a_change() {
        let mut m = MeshBook::default();
        assert_eq!(m.own_topology(1, topo(&[2])), 1);
        assert_eq!(m.own_topology(2, topo(&[2])), 1);
        assert_eq!(m.own_topology(3, topo(&[2, 3])), 3);
        assert_eq!(m.own_topology(4, topo(&[2, 3])), 3);
    }

    #[test]
    fn idle_back_off_needs_quiet_and_a_longer_idle_interval() {
        let mut m = MeshBook::default();
        m.activity(1_000 * MS);
        assert_eq!(m.interval_ms(5_000 * MS, 500, 2_000, 10_000), 500);
        assert_eq!(m.interval_ms(11_000 * MS, 500, 2_000, 10_000), 2_000);
        assert_eq!(m.interval_ms(11_000 * MS, 500, 500, 10_000), 500, "off");
        m.activity(11_000 * MS);
        assert_eq!(m.interval_ms(11_500 * MS, 500, 2_000, 10_000), 500);
        assert_eq!(
            (stretch(2_000, 500), stretch(500, 500), stretch(0, 500)),
            (4, 1, 1)
        );
        assert_eq!(stretch(700, 500), 2);
    }
}
