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
//! **Link reports** (`frame::Topology::reports`) travel inside the topology and share its revision. A change of the
//! own reports that only moves a dial's failure count or a hold's end by a moment raises the revision at most every
//! [`REPORT_REFRESH_MS`], so a peer redialled every few seconds does not resend the topology on every tick.
//!
//! **Versions** (`frame::Topology::version`) also travel inside the topology, from protocol 2 on: a protocol 1 link
//! carries a topology without. A held topology without a version takes the same revision's again when it arrives with
//! one, and every link then carries it again ([`MeshBook::record`]); a link that moves to protocol 2 carries every
//! topology again ([`LinkKnown::forget_topologies`]); and a link that brings a topology without the version this
//! node holds for it carries this node's copy back. So once every server is upgraded, each knows every version.
//!
//! **Idle back-off.** A node with no activity (no event created or accepted, no message, no link, reachability
//! or visibility change) for `beacon_idle_after_ms` ticks every `beacon_idle_interval_ms` instead of every
//! heartbeat and announces it in its reports; receivers stretch its reachability timeout by the same factor. Any
//! activity returns to the heartbeat at once (the next tick is pulled in).

use std::collections::BTreeMap;

use ircu3_core::ids::OriginId;
use serde::{Deserialize, Serialize};

use crate::frame::{DigestEntry, MAX_DIAL_ERROR_BYTES, Topology};

/// A reported topology with more links or heard servers than this is ignored (a member list is far smaller).
pub(crate) const MAX_TOPOLOGY_ITEMS: usize = 4096;

/// The own topology's revision follows a change of its link reports that is only a dial's failure count or a hold's
/// end moving by at most [`HOLD_END_SLACK_MS`] at most this often (ms).
pub(crate) const REPORT_REFRESH_MS: u64 = 30_000;

/// A hold's end (wall ms) computed afresh may move by this much without counting as a change.
const HOLD_END_SLACK_MS: u64 = 1_000;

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
    /// Monotonic time the own topology's revision last moved.
    #[serde(default)]
    own_topology_ns: u64,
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
    /// `entry` was sent on the link: the peer holds its beacon and the topology revision it names (sent with it, or
    /// carried before).
    pub(crate) fn note(&mut self, entry: &DigestEntry) {
        let o = entry.beacon.origin;
        let b = self.beacons.entry(o).or_default();
        *b = (*b).max(entry.beacon.beacon_no);
        if let Some(r) = &entry.report {
            let t = self.topology.entry(o).or_default();
            *t = (*t).max(r.topology_rev);
        }
    }

    /// `entry` was received from the link: the peer holds its beacon, and, with `topology`, the topology revision it
    /// names when it came with it. An entry without its topology names a revision the peer believes this end holds;
    /// that belief may come from frames of an older protocol (a link that just moved up), so only a topology that
    /// crossed counts. A frame of the older protocol read after this end accepted a switch (`topology` false) carried
    /// it in the older layout, which does not count either.
    pub(crate) fn note_received(&mut self, entry: &DigestEntry, topology: bool) {
        let o = entry.beacon.origin;
        let b = self.beacons.entry(o).or_default();
        *b = (*b).max(entry.beacon.beacon_no);
        if let Some(r) = entry
            .report
            .as_ref()
            .filter(|r| topology && r.topology.is_some())
        {
            let t = self.topology.entry(o).or_default();
            *t = (*t).max(r.topology_rev);
        }
    }

    /// Whether the link should carry `origin`'s topology of revision `rev`: it has not carried that revision.
    pub(crate) fn wants_topology(&self, origin: OriginId, rev: u64) -> bool {
        rev > self.topology(origin)
    }

    /// The link carries every topology again: it moved to a protocol whose topologies carry more.
    pub(crate) fn forget_topologies(&mut self) {
        self.topology.clear();
    }

    /// The link carries `origin`'s topology again: the one held gained a version.
    pub(crate) fn forget_topology(&mut self, origin: OriginId) {
        self.topology.remove(&origin);
    }

    pub(crate) fn beacon(&self, o: OriginId) -> u64 {
        self.beacons.get(&o).copied().unwrap_or(0)
    }

    pub(crate) fn topology(&self, o: OriginId) -> u64 {
        self.topology.get(&o).copied().unwrap_or(0)
    }
}

impl MeshBook {
    /// Stores an accepted entry (its topology apart, if it is not oversized and is newer than the one held, or the
    /// same revision with a version where the one held has none). True when the topology replaced one of the same
    /// revision: links that carried that revision should carry it again ([`LinkKnown::forget_topology`]).
    pub(crate) fn record(&mut self, mut entry: DigestEntry) -> bool {
        let origin = entry.beacon.origin;
        let mut gained_version = false;
        if let Some(r) = entry.report.as_mut()
            && let Some(t) = r.topology.take()
            && within_limits(&t)
        {
            let take = match self.topology.get(&origin) {
                None => true,
                Some((rev, held)) if r.topology_rev == *rev => {
                    gained_version = held.version.is_none() && t.version.is_some();
                    gained_version
                }
                Some((rev, _)) => r.topology_rev > *rev,
            };
            if take {
                self.topology.insert(origin, (r.topology_rev, t));
            }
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
        gained_version
    }

    /// The version an entry that was not accepted (its beacon arrived before, by another path) brings to the
    /// topology held: the same revision without a version takes the entry's with one. True if it did; links that
    /// carried that revision should carry it again ([`LinkKnown::forget_topology`]).
    pub(crate) fn add_version(&mut self, entry: &DigestEntry) -> bool {
        let Some(r) = &entry.report else {
            return false;
        };
        let Some(t) = r.topology.as_ref().filter(|t| t.version.is_some()) else {
            return false;
        };
        match self.topology.get_mut(&entry.beacon.origin) {
            Some((rev, held))
                if *rev == r.topology_rev && held.version.is_none() && within_limits(t) =>
            {
                *held = t.clone();
                true
            }
            _ => false,
        }
    }

    /// The entry of `origin` for a link that has carried `known`, its topology attached if the link wants it
    /// ([`LinkKnown::wants_topology`]); `None` if the link carried this beacon already (or none is held).
    pub(crate) fn entry_for(&self, origin: OriginId, known: &LinkKnown) -> Option<DigestEntry> {
        let e = self.latest.get(&origin)?;
        if e.beacon.beacon_no <= known.beacon(origin) {
            return None;
        }
        let mut e = e.clone();
        if let Some(r) = e.report.as_mut()
            && known.wants_topology(origin, r.topology_rev)
        {
            r.topology = self.topology_at(origin, r.topology_rev).cloned();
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

    /// Whether the topology this node holds for `origin` (its own, for `me`) is of revision `rev` and has a version.
    pub(crate) fn holds_version(&self, origin: OriginId, rev: u64, me: OriginId) -> bool {
        let held = if origin == me {
            self.own_topology.as_ref()
        } else {
            self.topology.get(&origin)
        };
        held.is_some_and(|(r, t)| *r == rev && t.version.is_some())
    }

    /// The topology `origin` reported at revision `rev`, if that is the one held.
    pub(crate) fn topology_at(&self, origin: OriginId, rev: u64) -> Option<&Topology> {
        self.topology
            .get(&origin)
            .filter(|(r, _)| *r == rev)
            .map(|(_, t)| t)
    }

    /// The own topology now, as of own beacon `beacon_no` at monotonic `now_ns`: its revision (raised to
    /// `beacon_no` on a change) and the topology of that revision. A change that only moves dial failure counts or
    /// hold ends by a moment ([`minor_change`]) keeps the held revision and topology for up to
    /// [`REPORT_REFRESH_MS`].
    pub(crate) fn own_topology(
        &mut self,
        beacon_no: u64,
        now: Topology,
        now_ns: u64,
    ) -> (u64, Topology) {
        if let Some((rev, held)) = &self.own_topology {
            let fresh = now_ns.saturating_sub(self.own_topology_ns)
                < REPORT_REFRESH_MS.saturating_mul(1_000_000);
            if *held == now || (fresh && minor_change(held, &now)) {
                return (*rev, held.clone());
            }
        }
        self.own_topology = Some((beacon_no, now.clone()));
        self.own_topology_ns = now_ns;
        (beacon_no, now)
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

/// A received topology small enough to keep: at most [`MAX_TOPOLOGY_ITEMS`] links, heard servers and link reports,
/// and dial errors of at most [`MAX_DIAL_ERROR_BYTES`].
fn within_limits(t: &Topology) -> bool {
    t.links.len() <= MAX_TOPOLOGY_ITEMS
        && t.hears.len() <= MAX_TOPOLOGY_ITEMS
        && t.reports.as_ref().is_none_or(|r| {
            r.len() <= MAX_TOPOLOGY_ITEMS
                && r.iter()
                    .filter_map(|r| r.dial.as_ref())
                    .all(|d| d.error.len() <= MAX_DIAL_ERROR_BYTES)
        })
}

/// Whether `new` differs from `old` only in dial failure counts and in hold ends moved by at most
/// [`HOLD_END_SLACK_MS`] (each computed afresh from the monotonic clock).
fn minor_change(old: &Topology, new: &Topology) -> bool {
    let (Some(a), Some(b)) = (&old.reports, &new.reports) else {
        return false;
    };
    old.links == new.links
        && old.hears == new.hears
        && old.version == new.version
        && a.len() == b.len()
        && a.iter().zip(b).all(|(x, y)| {
            let hold = match (x.hold, y.hold) {
                (None, None) => true,
                (Some(h), Some(k)) => {
                    h.cause == k.cause && h.until_ms.abs_diff(k.until_ms) <= HOLD_END_SLACK_MS
                }
                _ => false,
            };
            let dial = match (&x.dial, &y.dial) {
                (None, None) => true,
                (Some(d), Some(e)) => {
                    d.step == e.step
                        && d.error == e.error
                        && d.failing_since_ms == e.failing_since_ms
                }
                _ => false,
            };
            x.peer == y.peer && x.since_ms == y.since_ms && hold && dial
        })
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
    use crate::frame::{
        Beacon, DialReport, DialStep, HoldReport, LinkReport, MeshReport, PeerLink, StateDigest,
    };
    use crate::io::HoldCause;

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
            reports: None,
            version: None,
        }
    }

    /// `topo(peers)` with link reports: each peer linked since `since_ms`, the last one's dials failing `failures`
    /// times.
    fn reported(peers: &[u32], since_ms: u64, failures: u32) -> Topology {
        let mut t = topo(peers);
        let mut reports: Vec<LinkReport> = peers
            .iter()
            .map(|&p| LinkReport {
                peer: ServerId(p),
                since_ms,
                hold: None,
                dial: None,
            })
            .collect();
        if let Some(last) = reports.last_mut() {
            last.dial = Some(DialReport {
                step: DialStep::Connect,
                error: "Connection refused".into(),
                failures,
                failing_since_ms: 5,
            });
        }
        t.reports = Some(reports);
        t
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
        link.note_received(&entry(o(2, 1), 5, 4, Some(topo(&[3]))), true);
        let mut m = MeshBook::default();
        m.record(entry(o(2, 1), 5, 4, Some(topo(&[3]))));
        assert_eq!(m.entry_for(o(2, 1), &link), None);
        m.record(entry(o(2, 1), 6, 4, None));
        let e = m.entry_for(o(2, 1), &link).expect("newer");
        assert_eq!(
            e.report.and_then(|r| r.topology),
            None,
            "the link carried rev 4"
        );
        // One without its topology: the beacon crossed, the topology did not.
        let mut link = LinkKnown::default();
        link.note_received(&entry(o(2, 1), 5, 4, None), true);
        assert_eq!(
            m.entry_for(o(2, 1), &link).map(|e| e.beacon.beacon_no),
            Some(6)
        );
        let e = m.entry_for(o(2, 1), &link).expect("newer");
        assert_eq!(e.report.and_then(|r| r.topology), Some(topo(&[3])));
        // One with its topology in an older layout than the link moves to: neither.
        let mut link = LinkKnown::default();
        link.note_received(&entry(o(2, 1), 5, 4, Some(topo(&[3]))), false);
        assert_eq!(link.beacon(o(2, 1)), 5);
        assert!(link.wants_topology(o(2, 1), 4));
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

    /// A topology with an oversized dial error is not kept.
    #[test]
    fn an_oversized_topology_is_not_kept() {
        let mut m = MeshBook::default();
        m.record(entry(o(2, 1), 1, 1, Some(reported(&[1], 7, 1))));
        let mut long = reported(&[1, 3], 7, 1);
        if let Some(d) = long.reports.as_mut().and_then(|r| r[1].dial.as_mut()) {
            d.error = "x".repeat(MAX_DIAL_ERROR_BYTES + 1);
        }
        m.record(entry(o(2, 1), 4, 4, Some(long)));
        assert_eq!(m.topology(o(2, 1)), Some(&reported(&[1], 7, 1)));
    }

    /// A dial's failure count moving alone raises the own revision only every `REPORT_REFRESH_MS`; any other
    /// change of the reports raises it at once.
    #[test]
    fn dial_counts_alone_refresh_the_own_revision_slowly() {
        let mut m = MeshBook::default();
        let refresh = REPORT_REFRESH_MS * MS;
        assert_eq!(
            m.own_topology(1, reported(&[2, 3], 7, 1), 0),
            (1, reported(&[2, 3], 7, 1))
        );
        let (rev, held) = m.own_topology(2, reported(&[2, 3], 7, 2), MS);
        assert_eq!(
            (rev, held),
            (1, reported(&[2, 3], 7, 1)),
            "the held revision, as it was"
        );
        assert_eq!(m.own_topology(3, reported(&[2, 3], 7, 5), refresh).0, 3);
        assert_eq!(
            m.own_topology(4, reported(&[2, 3], 8, 5), refresh + MS).0,
            4,
            "since moved"
        );
        let mut held_down = reported(&[2, 3], 8, 5);
        if let Some(r) = held_down.reports.as_mut() {
            r[0].hold = Some(HoldReport {
                cause: HoldCause::Operator,
                until_ms: 60_000,
            });
        }
        assert_eq!(m.own_topology(5, held_down.clone(), refresh + 2 * MS).0, 5);
        if let Some(r) = held_down.reports.as_mut() {
            r[0].hold = Some(HoldReport {
                cause: HoldCause::Operator,
                until_ms: 60_400,
            });
        }
        assert_eq!(
            m.own_topology(6, held_down, refresh + 3 * MS).0,
            5,
            "the end moved by a moment"
        );
    }

    #[test]
    fn own_topology_revision_moves_only_on_a_change() {
        let mut m = MeshBook::default();
        assert_eq!(m.own_topology(1, topo(&[2]), 0).0, 1);
        assert_eq!(m.own_topology(2, topo(&[2]), 0).0, 1);
        assert_eq!(m.own_topology(3, topo(&[2, 3]), 0).0, 3);
        assert_eq!(m.own_topology(4, topo(&[2, 3]), 0).0, 3);
    }

    fn versioned(peers: &[u32], v: &str) -> Topology {
        Topology {
            version: crate::frame::ServerVersion::new(v),
            ..topo(peers)
        }
    }

    /// A topology held without a version (it came over protocol 1) takes the same revision's with one, from an
    /// accepted entry or from one whose beacon arrived before; never the other way round, nor an older revision's.
    #[test]
    fn a_held_topology_takes_its_version_once() {
        let mut m = MeshBook::default();
        assert!(!m.record(entry(o(2, 1), 1, 1, Some(topo(&[1])))));
        assert!(m.record(entry(o(2, 1), 2, 1, Some(versioned(&[1], "v2")))));
        assert_eq!(m.topology(o(2, 1)), Some(&versioned(&[1], "v2")));
        assert!(!m.record(entry(o(2, 1), 3, 1, Some(topo(&[1])))), "kept");
        assert_eq!(m.topology(o(2, 1)), Some(&versioned(&[1], "v2")));
        assert!(
            !m.record(entry(o(2, 1), 4, 1, Some(versioned(&[1], "v9")))),
            "kept"
        );
        assert_eq!(m.topology(o(2, 1)), Some(&versioned(&[1], "v2")));

        let mut m = MeshBook::default();
        m.record(entry(o(2, 1), 5, 4, Some(topo(&[1]))));
        assert!(
            !m.add_version(&entry(o(2, 1), 5, 3, Some(versioned(&[1], "v2")))),
            "older"
        );
        assert!(
            !m.add_version(&entry(o(2, 1), 5, 4, Some(topo(&[1])))),
            "none"
        );
        assert!(
            !m.add_version(&entry(o(3, 1), 5, 4, Some(versioned(&[1], "v3")))),
            "not held"
        );
        assert!(m.add_version(&entry(o(2, 1), 5, 4, Some(versioned(&[1], "v2")))));
        assert!(
            !m.add_version(&entry(o(2, 1), 5, 4, Some(versioned(&[1], "v9")))),
            "has one"
        );
        assert_eq!(m.topology(o(2, 1)), Some(&versioned(&[1], "v2")));
        assert_eq!(m.latest(o(2, 1)).map(|e| e.beacon.beacon_no), Some(5));
    }

    /// A link forgets which topologies it carried, all at once (it moved up a protocol) or one origin's (it gained a
    /// version).
    #[test]
    fn a_link_carries_topologies_again_once_it_forgot_them() {
        let mut link = LinkKnown::default();
        link.note(&entry(o(2, 1), 3, 3, None));
        link.note(&entry(o(3, 1), 3, 2, None));
        assert!(!link.wants_topology(o(2, 1), 3));
        link.forget_topology(o(2, 1));
        assert!(link.wants_topology(o(2, 1), 3));
        assert!(!link.wants_topology(o(3, 1), 2));
        link.forget_topologies();
        assert!(link.wants_topology(o(3, 1), 2));
        assert_eq!(link.beacon(o(3, 1)), 3, "beacons stay carried");
    }

    /// A new version is a change of the own topology, never a minor one.
    #[test]
    fn a_new_version_raises_the_own_revision() {
        let mut m = MeshBook::default();
        assert_eq!(m.own_topology(1, reported(&[2], 7, 1), 0).0, 1);
        let with = Topology {
            version: crate::frame::ServerVersion::new("v2"),
            ..reported(&[2], 7, 2)
        };
        assert_eq!(m.own_topology(2, with.clone(), MS).0, 2);
        assert_eq!(m.own_topology(3, with, 2 * MS).0, 2);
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
