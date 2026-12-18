//! The Hydra node lease (hydra.md "Owner-uplink domain"); rewritten for the final rule): how long
//! this server may keep accepting commands of the Hydra sessions it is primary for, so that it stops before any other
//! side can promote one of their standbys.
//!
//! A session migrates only on a `Partition` whose side keeps every hub of the session's **domain** (hydra.md
//! "Owner-uplink domain": the uplinks its owner's server declared, carried in the session). So a primary on a **hub of
//! the domain** needs no lease (no side that promotes can leave it out), and any other primary holds the lease while at
//! least one hub of the domain on its current side confirms it; a session with no acknowledged standby, or an empty
//! domain, needs none. The evidence is the beacon echo, which a hub gives in two ways:
//! - every hub puts the highest beacon number it has seen from each server into its own beacons (`Beacon::view`);
//! - a hub that accepts a beacon from the server at the other end of a direct link, not itself a hub, sends it back
//!   at once in a `Frame::Echo` (protocol 4) naming the hub's origin, its branch and the beacon number.
//!
//! When hub `h` on our own branch echoes our beacon `n` either way, `h` had heard from us no earlier than we sent
//! `n`, and keeps us reachable for at least a reachability timeout (stretched by our announced idle back-off) after
//! it hears our latest beacon; a `Partition` that drops us on its side waits a further `partition_settle_ms`. The
//! lease holds until the latest such confirmation plus `hydra_lease_ms`. Echo-based: a one-way link loses it (our
//! beacons do not get through, so the echo stops advancing; or theirs do not, so we stop seeing it). A `Partition`
//! emitted from a stale view (its leader still counted us while that hub heard us) is covered by the takeover fence
//! on the promoting side ([`Takeover`]).
//!
//! **What an echo proves, not when it comes.** The bound above rests only on the fact the echo carries: `h`, on our
//! branch, had heard beacon `n`, so it cannot drop us before `base(n) + reachability_timeout_ms`, and no `Partition`
//! without us comes before that plus `partition_settle_ms`. When the echo arrives does not enter it (a late echo
//! only leaves less of the lease, a lost one none); so the immediate echo needs no new argument and the beacon view
//! stays a sound fallback. What the timing does decide is liveness: with the immediate echo a confirmation of a
//! beacon sent at `s` arrives at `s + rtt`, so a member beaconing every interval `i` keeps the lease while
//! `i + rtt < hydra_lease_ms + (k - 1) * reachability_timeout_ms` (2.5 s of round trip at the heartbeat and
//! defaults), whatever interval the hubs themselves beacon at. Before it, the echo came with the hub's next beacon,
//! up to an idle interval later, and hubs had to stay at the heartbeat for it.
//!
//! **Idle back-off** (split-semantics.md Addendum B): a beacon announced with interval `i` makes every receiver keep
//! us reachable for `k = ceil(i / heartbeat)` reachability timeouts after it. So a confirmation of beacon `n` is
//! good, not from `sent(n)`, but from
//! `base(n) = min over own beacons m >= n of (sent(m) + (k(m) - 1) * reachability_timeout)`:
//! `h` heard some beacon `m >= n` last and drops us no earlier than `sent(m) + k(m) * reachability_timeout`, and with
//! `hydra_lease_ms + margin <= reachability_timeout + partition_settle_ms` the lease ends at least `margin` before
//! any `Partition` without us can be emitted. With no back-off (`k = 1` throughout) `base(n) = sent(n)`, the
//! design's `confirmed_at(h)`. Without the stretch an idle network (beacons every 2 s on both ends) would confirm
//! only every ~4 s and the 3 s lease would lapse between confirmations; with it, it holds
//! `hydra_lease_ms + (k - 1) * reachability_timeout` (9 s at the defaults). The minimum keeps a later wake-up (`k` back to 1) from extending
//! a lease the receivers no longer honour.
//!
//! This assumes every node runs the same `heartbeat_interval_ms` and `beacon_idle_interval_ms` (receivers cap an
//! announced interval at their own idle interval), as the shipped defaults and the harness do.

use std::collections::{BTreeMap, VecDeque};

use ircu3_core::ids::{OriginId, ServerId};
use serde::{Deserialize, Serialize};

use crate::frame::BranchId;

/// Own beacons whose send times are kept. A confirmation echoing an older one is ignored (counts as none): with
/// hubs echoing every beacon, 64 intervals is far beyond any useful lease.
pub const OWN_BEACON_RING: usize = 64;

/// Safety margin between the end of the lease and the earliest `Partition` that could drop this server elsewhere
/// (clock-rate drift, scheduling). `NodeConfig::validate` requires
/// `hydra_lease_ms + HYDRA_LEASE_MARGIN_MS <= reachability_timeout_ms + partition_settle_ms`.
pub const HYDRA_LEASE_MARGIN_MS: u64 = 1_000;

/// One own beacon: its number, monotonic send time and the stretch announced with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct Sent {
    beacon_no: u64,
    at_mono_ns: u64,
    /// `mesh::stretch` of the interval announced with it (at least 1).
    stretch: u64,
}

/// The last [`OWN_BEACON_RING`] own beacons, ascending.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct OwnBeacons {
    sent: VecDeque<Sent>,
}

impl OwnBeacons {
    /// Records own beacon `beacon_no`, sent at `at_mono_ns` announcing `stretch`. Numbers only grow.
    pub(crate) fn record(&mut self, beacon_no: u64, at_mono_ns: u64, stretch: u64) {
        if self.sent.back().is_some_and(|s| s.beacon_no >= beacon_no) {
            return;
        }
        self.sent.push_back(Sent {
            beacon_no,
            at_mono_ns,
            stretch: stretch.max(1),
        });
        while self.sent.len() > OWN_BEACON_RING {
            self.sent.pop_front();
        }
    }

    /// The send time of own beacon `n` (the design's `confirmed_at` for a hub echoing `n`); `None` if it is not
    /// kept (older than the ring, or never sent).
    pub(crate) fn sent_at(&self, n: u64) -> Option<u64> {
        self.sent
            .iter()
            .find(|s| s.beacon_no == n)
            .map(|s| s.at_mono_ns)
    }

    /// `base(n)` (module docs): the time from which an echo of own beacon `n` counts, accounting for the stretch
    /// announced with `n` and every later beacon. `None` if `n` is not kept.
    pub(crate) fn base(&self, n: u64, reachability_timeout_ms: u64) -> Option<u64> {
        self.sent_at(n)?;
        let timeout_ns = reachability_timeout_ms.saturating_mul(1_000_000);
        self.sent
            .iter()
            .filter(|s| s.beacon_no >= n)
            .map(|s| {
                s.at_mono_ns
                    .saturating_add(timeout_ns.saturating_mul(s.stretch - 1))
            })
            .min()
    }
}

/// A hub's latest echo of our beacons heard while it reported this node's branch (from its beacons or its immediate
/// echoes): the own beacon number it echoed (if any) and when it arrived.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Echo {
    /// The member's origin that sent it (a restart makes a new one, whose echoes start over).
    pub(crate) origin: OriginId,
    pub(crate) echo: Option<u64>,
    pub(crate) at_mono_ns: u64,
}

/// Confirmations for the lease, per member: only beacons reporting this node's own branch count. A member on
/// another branch (it applied a `Partition` without us, or a `Merge` we have not) may still hear us and echo our
/// beacons, but nothing it applies there is held back by that: it may promote one of our sessions' standbys. Its
/// last echo from our branch stays, and its echoes count again once it reports our branch again.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Echoes {
    by_server: BTreeMap<ServerId, Echo>,
}

impl Echoes {
    /// Records an echo by `origin`, the server's current origin, that reported this node's branch: a beacon (`echo`
    /// is its `view` of us) or an immediate echo (`Frame::Echo`). The latest one replaces the one before, as a hub's
    /// beacons and its immediate echoes reach us in the order it sent them: each beacon goes out on the direct link
    /// too, ahead of any echo the hub sends after it. Keeping the highest number instead would let an echo from
    /// before this incarnation's numbering (which `Node::hydra_domain_lease_until` ignores) block the valid ones.
    pub(crate) fn note(&mut self, origin: OriginId, echo: Option<u64>, at_mono_ns: u64) {
        self.by_server.insert(
            origin.server,
            Echo {
                origin,
                echo,
                at_mono_ns,
            },
        );
    }

    pub(crate) fn get(&self, server: ServerId) -> Option<&Echo> {
        self.by_server.get(&server)
    }
}

/// What member `v`'s beacons echo of server `x` (`view[x]`), for the takeover fence ([`fence_until`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct Seen {
    /// The latest echo and when a beacon of `v` showing it first arrived here: `v` had heard that beacon of `x` by
    /// then.
    value: u64,
    since: u64,
    /// The branch `v` reported in its latest beacon.
    branch: Option<BranchId>,
    /// A bound on every echo of `x` that `v` made on earlier branches: `since` when `v` last changed branch (the first
    /// arrival, for what came before `v`'s first beacon seen here).
    before: u64,
    /// While `v`'s latest beacon does not echo `x` (a hub drops a server its network config removed): a bound on
    /// every echo of `x` that `v` made before ([`ViewSeen::note`]). `None` while `v` echoes `x`.
    #[serde(default)]
    dropped: Option<u64>,
    /// The arrival of `v`'s latest beacon echoing `x`, plus the interval announced with it: `v`'s next beacon was
    /// sent by then, so anything `v` did before that next beacon (an immediate echo included) was done by then. 0 in
    /// state saved by a build without it.
    #[serde(default)]
    next_by: u64,
}

/// Per voting member `v` and server `x`: what `v` echoes of `x`, and the time by which every echo it made on the
/// branches it left had been heard here. `v`'s confirmations of `x` on such a branch rest on nothing sent later.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ViewSeen {
    by_pair: BTreeMap<(ServerId, ServerId), Seen>,
}

impl ViewSeen {
    /// A beacon of `v` reporting `branch` arrived at `at_mono_ns` with `view`, announcing that its next one follows
    /// within `interval_ns`.
    ///
    /// Besides its beacons' `view`, a hub echoes a beacon of a server it is linked to at once (`Frame::Echo`), before
    /// its own next beacon shows it. Every such echo is of a beacon that raised `v`'s `view` of that server, so the
    /// bounds read the view this way:
    /// - `v` changes branch: if its view of `x` is unchanged, `v` accepted no new beacon of `x` since that value first
    ///   arrived (`since`), so it echoed none; otherwise it may have echoed one at once just before it left, and only
    ///   this beacon's arrival bounds that (it left before sending it);
    /// - `v` stops echoing `x` (it applied a config without `x`, and from then on echoes nothing of it): its last echo
    ///   came before it sent this beacon, and before its next beacon after the last one showing `x` (`next_by`).
    pub(crate) fn note(
        &mut self,
        v: ServerId,
        branch: Option<BranchId>,
        view: &BTreeMap<ServerId, u64>,
        at_mono_ns: u64,
        interval_ns: u64,
    ) {
        let next_by = at_mono_ns.saturating_add(interval_ns);
        for (&x, &n) in view {
            let e = self.by_pair.entry((v, x)).or_insert(Seen {
                value: n,
                since: at_mono_ns,
                branch,
                before: at_mono_ns,
                dropped: None,
                next_by,
            });
            if e.branch != branch {
                e.before = if e.value == n { e.since } else { at_mono_ns };
                e.branch = branch;
            }
            if e.value != n {
                e.value = n;
                e.since = at_mono_ns;
            }
            e.dropped = None;
            e.next_by = next_by;
        }
        for ((_, x), e) in self
            .by_pair
            .range_mut((v, ServerId(0))..=(v, ServerId(u32::MAX)))
        {
            if !view.contains_key(x) && e.dropped.is_none() {
                e.dropped = Some(e.next_by.min(at_mono_ns).max(e.since));
            }
        }
    }

    /// While `v`'s latest beacon seen here does not echo `x` though an earlier one did: the time by which every echo of
    /// `x` that `v` made had first arrived here (the removal fence, hydra.md "A dead owner voted out").
    pub(crate) fn dropped(&self, v: ServerId, x: ServerId) -> Option<u64> {
        self.by_pair.get(&(v, x)).and_then(|e| e.dropped)
    }

    /// The bound on every echo of `x` that `v` made on branches before the one it reports now, if `v` ever echoed
    /// `x` here.
    pub(crate) fn before(&self, v: ServerId, x: ServerId) -> Option<u64> {
        self.by_pair.get(&(v, x)).map(|e| e.before)
    }
}

/// A Hydra session this server took over through a branch change (a `Partition` promoted its standby here, 's
/// takeover fence adapted to the owner-uplink domain): commands wait until the old owner's lease has certainly run
/// out. The same structure without the hold (`hold == false`) is the **domain fence** of a handoff, a restart or a
/// merge-time promotion that changed the session's domain: commands wait until every hub of the previous domain
/// reports our branch.
///
/// A leaf owner's lease needs a confirmation from a hub of the session's domain, made from a beacon sent while that
/// hub was on the old owner's branch. Every such hub is a hub of the previous version's domain (the promoting side
/// held all of it), fixed here at the takeover: a later split of our side does not let a hub that never left the
/// old branch drop out of the count. Each hub's entry is filled once it reports our branch (it left the old one, so
/// it confirms the old owner no more), with the time by which every echo of the old owner it made before had arrived
/// here (`ViewSeen::before`); for this server itself, when it last heard the old owner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Takeover {
    /// The previous owner.
    pub(crate) old: OriginId,
    /// The generation taken over at.
    pub(crate) generation: ircu3_core::ids::Generation,
    /// The hubs of the previous domain, each with its bound once it left the old owner's branch.
    pub(crate) hubs: BTreeMap<ServerId, Option<u64>>,
    /// Wait out the old owner's lease after the last bound (a `Partition` takeover); `false` for a domain fence, which
    /// only waits for the reports (the old owner stopped first, or its incarnation is dead).
    #[serde(default = "hold_default")]
    pub(crate) hold: bool,
    /// When the takeover was noted (monotonic ns): a domain fence ends no earlier (the hubs' bounds lie before it).
    #[serde(default)]
    pub(crate) at_ns: u64,
    /// The **removal fence** (with `hold`): the old owner's server left the network config (hydra.md "A dead owner
    /// voted out"), with no branch change. A hub leaves the old owner once its beacon (reporting our branch) no longer
    /// echoes the old owner's server (it applied the config, which drops a non-member from its view), with the bound
    /// `ViewSeen::dropped`.
    #[serde(default)]
    pub(crate) removed: bool,
}

fn hold_default() -> bool {
    true
}

impl Takeover {
    /// Hub `v` reports our branch; every echo of the old owner it made on an earlier branch first arrived here by
    /// `since`. The first report counts: later branch changes of ours do not undo it.
    pub(crate) fn left(&mut self, v: ServerId, since: u64) {
        if let Some(e @ None) = self.hubs.get_mut(&v) {
            *e = Some(since);
        }
    }

    /// The fence end (monotonic ns), each hub's bound plus `hold_ns` (the lease, the old owner's announced back-off
    /// and the margin): `None` while some hub of the promoting side has not left the old owner's branch (wait, how
    /// long is unknown), `Some(0)` without hubs (no lease to wait for).
    pub(crate) fn until(&self, hold_ns: u64) -> Option<u64> {
        let mut end = 0;
        for since in self.hubs.values() {
            end = end.max(since.as_ref()?.saturating_add(hold_ns));
        }
        Some(end)
    }
}

/// The lease end (monotonic ns) from the confirmations of a leaf's hubs: the latest `base` plus `lease_ms`; `None`
/// when no hub confirms.
pub(crate) fn lease_until(bases: impl IntoIterator<Item = u64>, lease_ms: u64) -> Option<u64> {
    bases
        .into_iter()
        .max()
        .map(|base| base.saturating_add(lease_ms.saturating_mul(1_000_000)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: u64 = 1_000_000;

    fn ring(entries: &[(u64, u64, u64)]) -> OwnBeacons {
        let mut r = OwnBeacons::default();
        for &(no, at_ms, k) in entries {
            r.record(no, at_ms * MS, k);
        }
        r
    }

    #[test]
    fn the_ring_keeps_the_latest_beacons() {
        let mut r = OwnBeacons::default();
        for no in 1..=(OWN_BEACON_RING as u64 + 10) {
            r.record(no, no * 500 * MS, 1);
        }
        assert_eq!(r.sent_at(10), None, "fell out of the ring");
        assert_eq!(r.sent_at(11), Some(11 * 500 * MS));
        assert_eq!(
            r.sent_at(OWN_BEACON_RING as u64 + 10),
            Some((OWN_BEACON_RING as u64 + 10) * 500 * MS)
        );
        assert_eq!(r.sent_at(OWN_BEACON_RING as u64 + 11), None, "never sent");
        // Numbers never go back.
        r.record(5, 0, 1);
        assert_eq!(r.sent_at(5), None);
    }

    #[test]
    fn without_back_off_the_base_is_the_send_time() {
        let r = ring(&[(1, 0, 1), (2, 500, 1), (3, 1000, 1)]);
        assert_eq!(r.base(2, 2000), Some(500 * MS));
        assert_eq!(r.base(3, 2000), Some(1000 * MS));
        assert_eq!(r.base(4, 2000), None);
    }

    #[test]
    fn idle_stretch_extends_the_base_but_a_wake_up_caps_it() {
        // Idle: every 2 s, stretch 4. An echo of beacon 1 counts from 0 + 3 * 2000.
        let r = ring(&[(1, 0, 4), (2, 2000, 4)]);
        assert_eq!(r.base(1, 2000), Some(6000 * MS));
        assert_eq!(r.base(2, 2000), Some(8000 * MS));
        // Woken at 2500: beacon 3 announces stretch 1. Receivers that heard 3 drop us 2000 ms after it, so the
        // echo of beacon 1 now counts only from 2500.
        let r = ring(&[(1, 0, 4), (2, 2000, 4), (3, 2500, 1)]);
        assert_eq!(r.base(1, 2000), Some(2500 * MS));
        assert_eq!(r.base(3, 2000), Some(2500 * MS));
    }

    #[test]
    fn the_lease_runs_from_the_latest_hub_confirmation() {
        // Any one hub suffices: the latest confirmation counts.
        assert_eq!(
            lease_until([100 * MS, 400 * MS, 300 * MS], 3000),
            Some((400 + 3000) * MS)
        );
        assert_eq!(lease_until([100 * MS], 3000), Some((100 + 3000) * MS));
        assert_eq!(lease_until([], 3000), None);
    }

    fn takeover(hubs: &[u32]) -> Takeover {
        Takeover {
            old: OriginId {
                server: ServerId(9),
                incarnation: ircu3_core::ids::Incarnation(1),
            },
            generation: ircu3_core::ids::Generation(1),
            hubs: hubs.iter().map(|&h| (ServerId(h), None)).collect(),
            hold: true,
            at_ns: 0,
            removed: false,
        }
    }

    #[test]
    fn the_fence_waits_for_every_hub_of_the_promoting_side() {
        let mut f = takeover(&[1, 2, 3]);
        assert_eq!(f.until(3000), None, "no hub left the old branch yet");
        f.left(ServerId(1), 500);
        f.left(ServerId(3), 700);
        assert_eq!(f.until(3000), None, "hub 2 may still confirm the old owner");
        f.left(ServerId(2), 100);
        assert_eq!(f.until(3000), Some(3700), "the latest bound plus the hold");
        // The first report counts; a server outside the promoting side changes nothing.
        f.left(ServerId(3), 9000);
        f.left(ServerId(4), 9000);
        assert_eq!(f.until(3000), Some(3700));
        // No hubs: no lease to wait for.
        assert_eq!(takeover(&[]).until(3000), Some(0));
    }

    #[test]
    fn view_seen_bounds_the_echoes_made_on_branches_left() {
        let (v, x, y) = (ServerId(2), ServerId(4), ServerId(5));
        let old = None;
        let new = Some((
            OriginId {
                server: ServerId(1),
                incarnation: ircu3_core::ids::Incarnation(1),
            },
            9,
        ));
        let mut s = ViewSeen::default();
        assert_eq!(s.before(v, x), None);
        // Everything before the first beacon seen here is bounded by its arrival.
        s.note(v, old, &BTreeMap::from([(x, 7), (y, 1)]), 100, 50);
        assert_eq!(s.before(v, x), Some(100));
        s.note(v, old, &BTreeMap::from([(x, 8), (y, 1)]), 200, 50);
        s.note(v, old, &BTreeMap::from([(x, 8), (y, 1)]), 300, 50);
        // v moves to the new branch. Its view of y is unchanged: it heard no beacon of y since 1 first arrived (100),
        // so it echoed none later. Its view of x went up: it may have echoed x's beacon 9 at once just before it
        // left, bounded by this beacon's arrival.
        s.note(v, new, &BTreeMap::from([(x, 9), (y, 1)]), 400, 50);
        assert_eq!(s.before(v, x), Some(400));
        assert_eq!(s.before(v, y), Some(100));
        // Later echoes on the new branch do not move the bound.
        s.note(v, new, &BTreeMap::from([(x, 12), (y, 3)]), 900, 50);
        assert_eq!(s.before(v, x), Some(400));
        assert_eq!(s.before(x, v), None);
        // Back on the old branch with the same view of x as when it left the new one: since 12 first arrived (900).
        s.note(v, old, &BTreeMap::from([(x, 12), (y, 3)]), 1_500, 50);
        assert_eq!(s.before(v, x), Some(900));
    }

    #[test]
    fn view_seen_bounds_the_echoes_made_before_x_left_the_view() {
        let (v, x, y) = (ServerId(2), ServerId(4), ServerId(5));
        let mut s = ViewSeen::default();
        assert_eq!(s.dropped(v, x), None);
        s.note(v, None, &BTreeMap::from([(x, 7), (y, 1)]), 100, 500);
        s.note(v, None, &BTreeMap::from([(x, 8), (y, 1)]), 200, 500);
        s.note(v, None, &BTreeMap::from([(x, 8), (y, 1)]), 300, 500);
        assert_eq!(s.dropped(v, x), None, "still echoed");
        // v stops echoing x (x left its network config). It may have echoed a beacon of x at once after its beacon
        // that arrived at 300, until its next beacon, sent by 300 + 500 and by this one's arrival (400).
        s.note(v, None, &BTreeMap::from([(y, 2)]), 400, 500);
        assert_eq!(s.dropped(v, x), Some(400));
        assert_eq!(s.dropped(v, y), None);
        // Later beacons without x keep the bound; x echoed again clears it.
        s.note(v, None, &BTreeMap::from([(y, 3)]), 900, 500);
        assert_eq!(s.dropped(v, x), Some(400));
        s.note(v, None, &BTreeMap::from([(x, 9), (y, 3)]), 1_000, 500);
        assert_eq!(s.dropped(v, x), None);
        // The announced interval bounds it when the next beacon arrives late.
        s.note(v, None, &BTreeMap::from([(y, 4)]), 3_000, 500);
        assert_eq!(s.dropped(v, x), Some(1_500));
        // The branch bound is untouched by a drop.
        assert_eq!(s.before(v, x), Some(100));
    }
}
