//! Liveness: periodic beacons and the reachable set.
//!
//! Every node floods a `Beacon` every `heartbeat_interval_ms`. Beacons are deduplicated by
//! `(origin, beacon_no)` and never stored in the log. A member is reachable while a beacon from
//! its current origin has arrived, by any path, within `reachability_timeout_ms` of monotonic
//! time. `Liveness` only keeps the bookkeeping; `node.rs` validates, observes, forwards and builds
//! beacons.
//!
//! Also the majority test and the visible set: a reachable server becomes
//! visible once this node holds its current origin's events up to the `last_seq` of its latest
//! beacon, and stays visible while reachable.

use std::collections::{BTreeMap, BTreeSet};

use ircu3_core::ids::{Incarnation, OriginId, ServerId};
use serde::{Deserialize, Serialize};

use crate::frame::Beacon;

/// The latest beacon heard from a server's current origin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Heard {
    pub(crate) origin: OriginId,
    pub(crate) beacon_no: u64,
    /// Monotonic arrival time.
    pub(crate) at_mono_ns: u64,
    /// The beacon's `last_seq`: the origin's events created so far.
    #[serde(default)]
    pub(crate) last_seq: u64,
    /// Idle back-off: the origin announced its next beacon within this many heartbeat intervals, so
    /// its reachability timeout is this many times the configured one. 0 counts as 1.
    #[serde(default)]
    pub(crate) stretch: u64,
}

/// Origins of one server below its current incarnation whose beacons are tracked (`seen`, and
/// so `Buffer::queued`). A beacon of a further lower origin is dropped: a relaying peer could
/// otherwise make up one origin per beacon and grow both maps without bound. A late beacon of
/// the incarnation that was current before a restart is already tracked and still counts.
pub(crate) const MAX_OLD_BEACON_ORIGINS: usize = 2;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct Liveness {
    /// Last own `beacon_no` issued; the first beacon is 1.
    next_beacon_no: u64,
    /// Highest `beacon_no` seen per origin (own beacons included).
    seen: BTreeMap<OriginId, u64>,
    heard: BTreeMap<ServerId, Heard>,
    /// Current incarnation per server: whose beacons count. Set by a first-contact beacon (a
    /// guess, see `guessed`), by the server's own Hello on a direct link (`note_hello`), and by
    /// applied events (`note_applied`, `note_own_restart`), which never raise it above the
    /// incarnation a direct link's Hello names.
    incarnations: BTreeMap<ServerId, Incarnation>,
    /// Servers whose `incarnations` entry is only a first-contact beacon guess: the next Hello or
    /// applied event replaces it, even with a lower incarnation.
    #[serde(default)]
    guessed: BTreeSet<ServerId>,
    /// Highest incarnation per server that the server itself confirmed: its Hello on a direct
    /// link, or an applied `ServerRestarted` of its own from that incarnation.
    #[serde(default)]
    self_confirmed: BTreeMap<ServerId, Incarnation>,
    /// As of the last `recompute`; self always included.
    reachable: BTreeSet<ServerId>,
    /// Servers that left the reachable set at a `recompute` (were reachable, then timed out), or that have a known
    /// incarnation and were not reachable at a `recompute` a full reachability timeout after this node started (never
    /// heard here in that time), until they are reachable again or say Hello on a direct link: a beacon of a newer
    /// incarnation of such a server is taken as a guess (`accept_beacon_after`).
    #[serde(default)]
    silent: BTreeSet<ServerId>,
}

impl Liveness {
    /// Records a received beacon. False if it is a duplicate or older than one already seen from
    /// the same origin (multipath reordering makes older beacons stale), if it is from an
    /// incarnation newer than the server's current one, or if it is from a lower incarnation not
    /// yet tracked while `MAX_OLD_BEACON_ORIGINS` such origins of the server are; the caller
    /// then drops it without forwarding.
    ///
    /// A beacon never raises a known incarnation: anyone can relay one, so a single forged
    /// `Beacon{origin: (S, u64::MAX)}` would otherwise make S's real origin stale everywhere (its
    /// messages dropped, its events taken for a dead incarnation's). The newer incarnation's
    /// beacons count once a direct Hello or an applied event of it raised the incarnation. A
    /// server with no known incarnation takes the beacon's (first contact, a guess). Two cases are
    /// a first contact again (`accept_beacon_after`): the current incarnation is known dead (an
    /// applied `ServerRestarted`), or it went silent.
    ///
    /// The node calls `accept_beacon_after` with the state's `restarted` entry; this is the same
    /// without one.
    #[cfg(test)]
    pub(crate) fn accept_beacon(&mut self, b: &Beacon, now_mono_ns: u64) -> bool {
        self.accept_beacon_after(b, now_mono_ns, None, false)
    }

    /// [`Liveness::accept_beacon`], where `restarted` is the applied state's `restarted` entry of the beacon's server
    /// (every incarnation below it is dead: a `ServerRestarted` for it applied here). A beacon of an incarnation at
    /// or above it, while the current one is below it, is taken as a guess, like a first contact: the current
    /// incarnation is known dead, so nothing real is displaced. Without it a restarted server whose events never
    /// reach this node (its own branch's events cross to no other branch, by replay or at all if it had no
    /// link when it made them) is never reachable here, so no heal can name it. As for a first contact, the guess is
    /// replaced by the next Hello or applied event of the server.
    ///
    /// The same for a server that went silent here (`silent`: it was reachable and timed out, or this node has run a
    /// full reachability timeout without hearing it): a newer incarnation's beacon is then a first contact again. A
    /// restarted server's old incarnation may have made no event at all (its first-contact guess was never replaced),
    /// and a node on another branch than the restart's never applies the `ServerRestarted` (it only holds it aside, if
    /// it ever gets it): either way nothing else could raise it here, short of a direct link. A node that restarted
    /// itself may know the server only from the dead incarnation's applied events and never hear it at all, so it
    /// never was reachable to time out. Trust: as for a first contact, a relaying member could forge such a beacon; the real
    /// incarnation's next applied event replaces the guess. Restart detection and the stale-message check use only the
    /// confirmed incarnation (H1), which this does not touch.
    ///
    /// `pinned`: a direct link's Hello names the server's incarnation (authoritative): nothing is raised.
    pub(crate) fn accept_beacon_after(
        &mut self,
        b: &Beacon,
        now_mono_ns: u64,
        restarted: Option<Incarnation>,
        pinned: bool,
    ) -> bool {
        if self
            .seen
            .get(&b.origin)
            .is_some_and(|&seen| b.beacon_no <= seen)
        {
            return false;
        }
        let server = b.origin.server;
        let mut current = match self.incarnations.get(&server) {
            Some(&c) => c,
            None => {
                self.incarnations.insert(server, b.origin.incarnation);
                self.guessed.insert(server);
                b.origin.incarnation
            }
        };
        // A newer incarnation replaces one known dead, or one that went silent: a first contact again.
        let dead = restarted.is_some_and(|r| current < r && b.origin.incarnation >= r);
        let silent = self.silent.contains(&server);
        if !pinned && b.origin.incarnation > current && (dead || silent) {
            self.incarnations.insert(server, b.origin.incarnation);
            self.guessed.insert(server);
            self.silent.remove(&server);
            current = b.origin.incarnation;
        }
        if b.origin.incarnation > current {
            return false;
        }
        if b.origin.incarnation < current && !self.seen.contains_key(&b.origin) {
            let tracked = self
                .seen
                .keys()
                .filter(|o| o.server == server && o.incarnation < current)
                .count();
            if tracked >= MAX_OLD_BEACON_ORIGINS {
                return false;
            }
        }
        self.seen.insert(b.origin, b.beacon_no);
        if b.origin.incarnation == current {
            // The announced back-off holds until the origin announces another (`note_interval`).
            let stretch = self
                .heard
                .get(&server)
                .filter(|h| h.origin == b.origin)
                .map_or(0, |h| h.stretch);
            self.heard.insert(
                server,
                Heard {
                    origin: b.origin,
                    beacon_no: b.beacon_no,
                    at_mono_ns: now_mono_ns,
                    last_seq: b.last_seq,
                    stretch,
                },
            );
        }
        true
    }

    /// `origin` announced (with its latest beacon) that its next one follows within `stretch` heartbeat intervals:
    /// it stays reachable for `stretch` reachability timeouts after it (idle back-off).
    pub(crate) fn note_interval(&mut self, origin: OriginId, stretch: u64) {
        if let Some(h) = self.heard.get_mut(&origin.server)
            && h.origin == origin
        {
            h.stretch = stretch;
        }
    }

    /// The latest beacon heard from `server`'s current origin.
    pub(crate) fn heard(&self, server: ServerId) -> Option<&Heard> {
        self.heard
            .get(&server)
            .filter(|h| Some(h.origin) == self.current_origin(server))
    }

    /// Issues the next own `beacon_no` and records it as seen.
    pub(crate) fn next_own(&mut self, me: OriginId) -> u64 {
        self.next_beacon_no += 1;
        self.seen.insert(me, self.next_beacon_no);
        self.next_beacon_no
    }

    /// An event of `(server, incarnation)` was applied. It makes `incarnation` current if it is
    /// higher than the current one, or if the current one is only a first-contact guess (even
    /// a higher guess: H2). It confirms nothing (see [`Liveness::confirmed_origin`]). `pin` is
    /// the highest incarnation named by the Hello of an established direct link to `server`:
    /// an event above it changes nothing, since the server itself says it runs `pin` (H1).
    pub(crate) fn note_applied(
        &mut self,
        server: ServerId,
        incarnation: Incarnation,
        pin: Option<Incarnation>,
    ) {
        if pin.is_some_and(|p| incarnation > p) {
            return;
        }
        let guessed = self.guessed.remove(&server);
        let known = self.incarnations.entry(server).or_insert(incarnation);
        if guessed || incarnation > *known {
            *known = incarnation;
        }
    }

    /// An applied `ServerRestarted` that `(server, incarnation)` created about its own server:
    /// the server itself confirms `incarnation`. Raises like [`Liveness::note_applied`], with
    /// the same `pin` bound, and records the confirmation.
    pub(crate) fn note_own_restart(
        &mut self,
        server: ServerId,
        incarnation: Incarnation,
        pin: Option<Incarnation>,
    ) {
        if pin.is_some_and(|p| incarnation > p) {
            return;
        }
        self.note_applied(server, incarnation, pin);
        let c = self.self_confirmed.entry(server).or_insert(incarnation);
        *c = (*c).max(incarnation);
    }

    /// The server's own Hello on a direct link (mTLS names the peer): its incarnation is the
    /// current and confirmed one. The strongest evidence there is, so it replaces whatever was
    /// known, even a higher incarnation (a guess, an unconfirmed one, or one "confirmed" by a
    /// `ServerRestarted` that a relaying peer may have forged).
    pub(crate) fn note_hello(&mut self, server: ServerId, incarnation: Incarnation) {
        self.self_confirmed.insert(server, incarnation);
        self.incarnations.insert(server, incarnation);
        self.guessed.remove(&server);
        self.silent.remove(&server);
    }

    /// The highest incarnation of `server` that the server itself confirmed (its direct Hello
    /// or its own `ServerRestarted`). Restart detection and stale-message checks use it: an
    /// unconfirmed incarnation, from a beacon guess or any other applied event, must not
    /// declare the server's real origin dead.
    pub(crate) fn confirmed_origin(&self, server: ServerId) -> Option<OriginId> {
        self.self_confirmed
            .get(&server)
            .map(|&incarnation| OriginId {
                server,
                incarnation,
            })
    }

    /// Recomputes and stores the reachable set (see [`Liveness::reachable_at`]) and the `silent` servers: those that
    /// left it, and, once `timeout_ms` passed since `started_mono_ns` (when this node started), every server with a
    /// known incarnation that is not in it. A node that restarted learns a server's incarnation from the events it
    /// joins with; if that incarnation is dead and the restart that replaced it lies on another branch, the server
    /// was never reachable here and would otherwise never go silent.
    pub(crate) fn recompute(
        &mut self,
        now_mono_ns: u64,
        started_mono_ns: u64,
        me: ServerId,
        timeout_ms: u64,
    ) {
        let next = self.reachable_at(now_mono_ns, me, timeout_ms);
        self.silent
            .extend(self.reachable.difference(&next).copied());
        let timeout_ns = timeout_ms.saturating_mul(1_000_000);
        if now_mono_ns.saturating_sub(started_mono_ns) >= timeout_ns {
            self.silent.extend(
                self.incarnations
                    .keys()
                    .filter(|&&s| s != me && !next.contains(&s)),
            );
        }
        self.silent.retain(|s| !next.contains(s));
        self.reachable = next;
    }

    /// The reachable set as of the last `recompute`.
    pub(crate) fn reachable(&self) -> &BTreeSet<ServerId> {
        &self.reachable
    }

    /// `{me} ∪ {S : now - heard[S].at <= timeout × stretch[S]}`, where `heard[S]` is from S's current origin and
    /// `stretch[S]` its announced back-off (at least 1).
    pub(crate) fn reachable_at(
        &self,
        now_mono_ns: u64,
        me: ServerId,
        timeout_ms: u64,
    ) -> BTreeSet<ServerId> {
        let timeout_ns = timeout_ms.saturating_mul(1_000_000);
        let mut set: BTreeSet<ServerId> = self
            .heard
            .iter()
            .filter(|(s, h)| {
                Some(h.origin) == self.current_origin(**s)
                    && now_mono_ns.saturating_sub(h.at_mono_ns)
                        <= timeout_ns.saturating_mul(h.stretch.max(1))
            })
            .map(|(&s, _)| s)
            .collect();
        set.insert(me);
        set
    }

    /// `OriginId{S, incarnations[S]}`, if any incarnation of S is known. The node answers for
    /// itself (`me`) without asking.
    pub(crate) fn current_origin(&self, server: ServerId) -> Option<OriginId> {
        self.incarnations.get(&server).map(|&incarnation| OriginId {
            server,
            incarnation,
        })
    }

    /// `(Σ weights[reachable], min reachable member with a weight > 0)`, the sum saturating
    /// at `u16::MAX` and the lowest `ServerId(u32::MAX)` if no voting member is reachable.
    /// With the default weights (1 per hub, 0 per leaf) this is the reachable hub count and the
    /// lowest reachable hub. Uses the set of the last `recompute`.
    pub(crate) fn votes(&self, weights: &BTreeMap<ServerId, u16>) -> (u16, ServerId) {
        let voting: Vec<(ServerId, u16)> = self
            .reachable
            .iter()
            .filter_map(|s| weights.get(s).filter(|&&w| w > 0).map(|&w| (*s, w)))
            .collect();
        let sum = voting.iter().map(|&(_, w)| u32::from(w)).sum::<u32>();
        (
            u16::try_from(sum).unwrap_or(u16::MAX),
            voting.first().map_or(ServerId(u32::MAX), |&(s, _)| s),
        )
    }

    /// The visible set after this tick: `{me} ∪ {S ∈ reachable: S ∈ prev ||
    /// contig(current origin of S) >= heard[S].last_seq}`. The caught-up gate keeps a healed
    /// server hidden until its backlog is replayed. Uses the set of the last `recompute`.
    ///
    /// `branch(S)` overrides that: `Some(false)` for a server of another branch (never
    /// visible: its users are not in this branch's state and its split-era events are never
    /// fetched, so the gate could not pass), `Some(true)` for a server a Merge just brought into
    /// this branch (caught up: the Merge holds its state), `None` for the gate as above.
    pub(crate) fn visible_next(
        &self,
        me: ServerId,
        prev: &BTreeSet<ServerId>,
        contig: impl Fn(OriginId) -> u64,
        branch: impl Fn(ServerId) -> Option<bool>,
    ) -> BTreeSet<ServerId> {
        let mut next: BTreeSet<ServerId> = self
            .reachable
            .iter()
            .filter(|&&s| {
                s != me
                    && branch(s).unwrap_or_else(|| {
                        prev.contains(&s)
                            // Reachable means heard from the current origin.
                            || self.heard.get(&s).is_some_and(|h| contig(h.origin) >= h.last_seq)
                    })
            })
            .copied()
            .collect();
        next.insert(me);
        next
    }

    /// Highest `beacon_no` seen from each known server's current origin, `me` included.
    /// Servers whose current origin has sent no beacon yet are absent.
    pub(crate) fn view(&self, me: OriginId) -> BTreeMap<ServerId, u64> {
        let mut view: BTreeMap<ServerId, u64> = self
            .incarnations
            .iter()
            .filter(|(s, _)| **s != me.server)
            .filter_map(|(&server, &incarnation)| {
                self.seen
                    .get(&OriginId {
                        server,
                        incarnation,
                    })
                    .map(|&no| (server, no))
            })
            .collect();
        if let Some(&no) = self.seen.get(&me) {
            view.insert(me.server, no);
        }
        view
    }
}

/// `2 * Σ weights[reachable] > Σ weights`. With no votes at all there is no
/// majority.
pub(crate) fn majority(reachable: &BTreeSet<ServerId>, weights: &BTreeMap<ServerId, u16>) -> bool {
    let total: u32 = weights.values().map(|&w| u32::from(w)).sum();
    let have: u32 = reachable
        .iter()
        .filter_map(|s| weights.get(s))
        .map(|&w| u32::from(w))
        .sum();
    2 * have > total
}

#[cfg(test)]
mod tests {
    use ircu3_core::hlc::Stamp;

    use super::*;

    const MS: u64 = 1_000_000;

    fn o(s: u32, i: u64) -> OriginId {
        OriginId {
            server: ServerId(s),
            incarnation: Incarnation(i),
        }
    }

    fn beacon(origin: OriginId, beacon_no: u64) -> Beacon {
        beacon_seq(origin, beacon_no, 0)
    }

    fn beacon_seq(origin: OriginId, beacon_no: u64, last_seq: u64) -> Beacon {
        let hlc = Stamp {
            wall_ms: 10,
            counter: 0,
            server: origin.server,
            incarnation: origin.incarnation,
        };
        Beacon {
            origin,
            beacon_no,
            last_seq,
            hlc,
            frontier: hlc,
            max_rules_version: 2,
            view: BTreeMap::new(),
            branch: None,
            offer: None,
            held: Vec::new(),
        }
    }

    fn ids(v: &[u32]) -> BTreeSet<ServerId> {
        v.iter().map(|&s| ServerId(s)).collect()
    }

    #[test]
    fn duplicate_and_older_beacons_are_rejected() {
        let mut l = Liveness::default();
        assert!(l.accept_beacon(&beacon(o(2, 1), 2), 0));
        assert!(!l.accept_beacon(&beacon(o(2, 1), 2), 0));
        assert!(!l.accept_beacon(&beacon(o(2, 1), 1), 0));
        assert!(l.accept_beacon(&beacon(o(2, 1), 3), 0));
        // Another origin has its own sequence.
        assert!(l.accept_beacon(&beacon(o(3, 1), 1), 0));
        l.note_applied(ServerId(2), Incarnation(2), None);
        assert!(l.accept_beacon(&beacon(o(2, 2), 1), 0));
    }

    #[test]
    fn beacon_never_raises_a_known_incarnation() {
        let mut l = Liveness::default();
        l.note_hello(ServerId(2), Incarnation(5));
        assert!(!l.accept_beacon(&beacon(o(2, u64::MAX), 1), 0));
        assert_eq!(l.current_origin(ServerId(2)), Some(o(2, 5)));
        assert_eq!(l.confirmed_origin(ServerId(2)), Some(o(2, 5)));
        // Not recorded: once an event of the new incarnation applies, its beacons count.
        assert!(l.accept_beacon(&beacon(o(2, 5), 1), 0));
        assert!(!l.accept_beacon(&beacon(o(2, 6), 1), 0));
        l.note_applied(ServerId(2), Incarnation(6), None);
        assert!(l.accept_beacon(&beacon(o(2, 6), 1), 0));
        assert_eq!(l.reachable_at(0, ServerId(1), 2_000), ids(&[1, 2]));
    }

    #[test]
    fn first_contact_beacon_is_an_unconfirmed_guess() {
        let mut l = Liveness::default();
        assert!(l.accept_beacon(&beacon(o(2, u64::MAX), 1), 0));
        assert_eq!(l.current_origin(ServerId(2)), Some(o(2, u64::MAX)));
        assert_eq!(l.confirmed_origin(ServerId(2)), None);
        // The server's own Hello replaces it.
        l.note_hello(ServerId(2), Incarnation(5));
        assert_eq!(l.confirmed_origin(ServerId(2)), Some(o(2, 5)));
        assert!(l.accept_beacon(&beacon(o(2, 5), 1), 0));
        assert_eq!(l.reachable_at(0, ServerId(1), 2_000), ids(&[1, 2]));
        // An applied event of a lower incarnation does not lower it.
        l.note_applied(ServerId(2), Incarnation(3), None);
        assert_eq!(l.current_origin(ServerId(2)), Some(o(2, 5)));
    }

    /// H2: a first-contact guess, even a higher one, is replaced by the first applied event.
    #[test]
    fn applied_event_replaces_a_guess_even_a_lower_one() {
        let mut l = Liveness::default();
        assert!(l.accept_beacon(&beacon(o(3, 900), 1), 0));
        assert_eq!(l.current_origin(ServerId(3)), Some(o(3, 900)));
        l.note_applied(ServerId(3), Incarnation(103), None);
        assert_eq!(l.current_origin(ServerId(3)), Some(o(3, 103)));
        assert_eq!(
            l.confirmed_origin(ServerId(3)),
            None,
            "an event confirms nothing"
        );
        assert!(l.accept_beacon(&beacon(o(3, 103), 1), 0));
        assert_eq!(l.reachable_at(0, ServerId(1), 2_000), ids(&[1, 3]));
        // No longer a guess: a lower event does not lower it, a higher one raises it.
        l.note_applied(ServerId(3), Incarnation(50), None);
        assert_eq!(l.current_origin(ServerId(3)), Some(o(3, 103)));
        l.note_applied(ServerId(3), Incarnation(203), None);
        assert_eq!(l.current_origin(ServerId(3)), Some(o(3, 203)));
    }

    /// H1 (b): while a direct link's Hello names incarnation I, nothing raises the server
    /// above I.
    #[test]
    fn applied_event_or_restart_never_raises_above_the_direct_hello() {
        let mut l = Liveness::default();
        l.note_hello(ServerId(2), Incarnation(102));
        let pin = Some(Incarnation(102));
        l.note_applied(ServerId(2), Incarnation(5_000), pin);
        l.note_own_restart(ServerId(2), Incarnation(5_000), pin);
        assert_eq!(l.current_origin(ServerId(2)), Some(o(2, 102)));
        assert_eq!(l.confirmed_origin(ServerId(2)), Some(o(2, 102)));
        // Without the link, an applied event raises the current incarnation, unconfirmed.
        l.note_applied(ServerId(2), Incarnation(5_000), None);
        assert_eq!(l.current_origin(ServerId(2)), Some(o(2, 5_000)));
        assert_eq!(l.confirmed_origin(ServerId(2)), Some(o(2, 102)));
    }

    /// H1 (c): only the server's own Hello or its own `ServerRestarted` confirms.
    #[test]
    fn own_restart_confirms_and_hello_replaces_unconfirmed() {
        let mut l = Liveness::default();
        l.note_applied(ServerId(2), Incarnation(202), None);
        assert_eq!(l.confirmed_origin(ServerId(2)), None);
        l.note_own_restart(ServerId(2), Incarnation(202), None);
        assert_eq!(l.confirmed_origin(ServerId(2)), Some(o(2, 202)));
        // An unconfirmed higher incarnation is replaced by the server's own Hello.
        l.note_applied(ServerId(2), Incarnation(900), None);
        assert_eq!(l.current_origin(ServerId(2)), Some(o(2, 900)));
        l.note_hello(ServerId(2), Incarnation(302));
        assert_eq!(l.current_origin(ServerId(2)), Some(o(2, 302)));
        assert_eq!(l.confirmed_origin(ServerId(2)), Some(o(2, 302)));
        // The direct Hello is authoritative, also over an own `ServerRestarted` (which a
        // relaying peer could have forged).
        l.note_own_restart(ServerId(2), Incarnation(400), None);
        l.note_hello(ServerId(2), Incarnation(350));
        assert_eq!(l.confirmed_origin(ServerId(2)), Some(o(2, 350)));
        assert_eq!(l.current_origin(ServerId(2)), Some(o(2, 350)));
    }

    /// M1: beacons of lower incarnations get `seen` (and so `Buffer::queued`) entries for at
    /// most `MAX_OLD_BEACON_ORIGINS` origins per server; a late beacon of the incarnation that
    /// was current is always taken.
    #[test]
    fn lower_incarnation_beacon_origins_are_capped_per_server() {
        let mut l = Liveness::default();
        l.note_hello(ServerId(2), Incarnation(1_000));
        for i in 0..MAX_OLD_BEACON_ORIGINS as u64 {
            assert!(l.accept_beacon(&beacon(o(2, 10 + i), 1), 0));
        }
        assert!(!l.accept_beacon(&beacon(o(2, 500), 1), 0));
        assert!(l.accept_beacon(&beacon(o(2, 10), 2), 0), "already tracked");
        let tracked = l.seen.keys().filter(|x| x.server == ServerId(2)).count();
        assert_eq!(tracked, MAX_OLD_BEACON_ORIGINS);
        // The current origin is not limited.
        assert!(l.accept_beacon(&beacon(o(2, 1_000), 1), 0));
        // After a restart the previous incarnation is already tracked.
        l.note_hello(ServerId(2), Incarnation(2_000));
        assert!(l.accept_beacon(&beacon(o(2, 1_000), 2), 0));
    }

    #[test]
    fn reachable_includes_self_and_heard_within_timeout() {
        let mut l = Liveness::default();
        assert_eq!(l.reachable_at(0, ServerId(1), 2_000), ids(&[1]));
        l.accept_beacon(&beacon(o(2, 1), 1), 100 * MS);
        assert_eq!(l.reachable_at(100 * MS, ServerId(1), 2_000), ids(&[1, 2]));
        // Inclusive bound.
        assert_eq!(l.reachable_at(2_100 * MS, ServerId(1), 2_000), ids(&[1, 2]));
        assert_eq!(
            l.reachable_at(2_100 * MS + 1, ServerId(1), 2_000),
            ids(&[1])
        );
    }

    /// Idle back-off: an origin that announced its next beacon within 4 heartbeats stays reachable for 4
    /// timeouts; its next beacon keeps the announcement until it announces another.
    #[test]
    fn announced_back_off_stretches_the_timeout() {
        let mut l = Liveness::default();
        l.accept_beacon(&beacon(o(2, 1), 1), 0);
        l.note_interval(o(2, 1), 4);
        assert_eq!(l.reachable_at(8_000 * MS, ServerId(1), 2_000), ids(&[1, 2]));
        assert_eq!(
            l.reachable_at(8_000 * MS + 1, ServerId(1), 2_000),
            ids(&[1])
        );
        l.accept_beacon(&beacon(o(2, 1), 2), 8_000 * MS);
        assert_eq!(l.heard(ServerId(2)).map(|h| h.stretch), Some(4));
        l.note_interval(o(2, 1), 1);
        assert_eq!(l.reachable_at(10_001 * MS, ServerId(1), 2_000), ids(&[1]));
        // Another origin's announcement changes nothing.
        l.note_interval(o(2, 9), 8);
        assert_eq!(l.heard(ServerId(2)).map(|h| h.stretch), Some(1));
    }

    #[test]
    fn recompute_stores_the_set() {
        let mut l = Liveness::default();
        assert!(l.reachable.is_empty());
        l.accept_beacon(&beacon(o(2, 1), 1), 0);
        l.recompute(5 * MS, 0, ServerId(1), 2_000);
        assert_eq!(l.reachable, ids(&[1, 2]));
        l.recompute(3_000 * MS, 0, ServerId(1), 2_000);
        assert_eq!(l.reachable, ids(&[1]));
    }

    #[test]
    fn old_incarnation_beacon_does_not_keep_server_reachable() {
        let mut l = Liveness::default();
        l.note_applied(ServerId(2), Incarnation(5), None);
        // Late beacon of the previous incarnation: deduped per origin but not heard.
        assert!(l.accept_beacon(&beacon(o(2, 4), 9), 0));
        assert_eq!(l.reachable_at(0, ServerId(1), 2_000), ids(&[1]));
        assert!(l.accept_beacon(&beacon(o(2, 5), 1), 0));
        assert_eq!(l.reachable_at(0, ServerId(1), 2_000), ids(&[1, 2]));
    }

    #[test]
    fn newer_incarnation_beacon_supersedes_heard_from_old() {
        let mut l = Liveness::default();
        l.accept_beacon(&beacon(o(2, 4), 1), 0);
        assert_eq!(l.current_origin(ServerId(2)), Some(o(2, 4)));
        // Hello of the restarted server: the old origin's beacons no longer count.
        l.note_applied(ServerId(2), Incarnation(5), None);
        assert_eq!(l.current_origin(ServerId(2)), Some(o(2, 5)));
        assert_eq!(l.reachable_at(0, ServerId(1), 2_000), ids(&[1]));
        l.accept_beacon(&beacon(o(2, 5), 1), 0);
        assert_eq!(l.reachable_at(0, ServerId(1), 2_000), ids(&[1, 2]));
    }

    /// A newer incarnation's beacon replaces a current incarnation the state knows dead (`restarted` above it), and
    /// only that: not one the state still counts, and not with an incarnation below the `restarted` entry.
    #[test]
    fn a_newer_incarnation_replaces_one_known_dead() {
        let mut l = Liveness::default();
        l.note_applied(ServerId(2), Incarnation(5), None);
        assert!(!l.accept_beacon_after(&beacon(o(2, 7), 1), 0, None, false));
        assert!(!l.accept_beacon_after(&beacon(o(2, 7), 2), 0, Some(Incarnation(5)), false));
        assert!(!l.accept_beacon_after(&beacon(o(2, 7), 3), 0, Some(Incarnation(8)), false));
        assert_eq!(l.current_origin(ServerId(2)), Some(o(2, 5)));
        assert!(l.accept_beacon_after(&beacon(o(2, 7), 4), 0, Some(Incarnation(6)), false));
        assert_eq!(l.current_origin(ServerId(2)), Some(o(2, 7)));
        assert_eq!(l.reachable_at(0, ServerId(1), 2_000), ids(&[1, 2]));
        // A guess like a first contact: the next applied event replaces it, even a lower one.
        l.note_applied(ServerId(2), Incarnation(6), None);
        assert_eq!(l.current_origin(ServerId(2)), Some(o(2, 6)));
    }

    /// A server that was reachable and timed out takes a newer incarnation's beacon (a first contact again), a guess
    /// or one known from an applied event alike; one still reachable, or pinned by a direct Hello, does not.
    #[test]
    fn a_silent_server_takes_a_newer_incarnation() {
        let mut l = Liveness::default();
        assert!(l.accept_beacon(&beacon(o(2, 5), 1), 0));
        l.note_applied(ServerId(3), Incarnation(5), None);
        assert!(l.accept_beacon(&beacon(o(3, 5), 1), 0));
        l.recompute(0, 0, ServerId(1), 2_000);
        assert!(!l.accept_beacon(&beacon(o(2, 7), 1), MS));
        assert!(!l.accept_beacon(&beacon(o(3, 7), 1), MS));
        l.recompute(3_000 * MS, 0, ServerId(1), 2_000);
        assert_eq!(l.reachable(), &ids(&[1]));
        assert!(
            !l.accept_beacon_after(&beacon(o(2, 7), 2), 3_000 * MS, None, true),
            "pinned"
        );
        assert!(l.accept_beacon(&beacon(o(2, 7), 3), 3_000 * MS));
        assert!(l.accept_beacon(&beacon(o(3, 7), 2), 3_000 * MS));
        assert_eq!(l.current_origin(ServerId(2)), Some(o(2, 7)));
        assert_eq!(l.current_origin(ServerId(3)), Some(o(3, 7)));
        l.recompute(3_000 * MS, 0, ServerId(1), 2_000);
        assert_eq!(l.reachable(), &ids(&[1, 2, 3]));
        // Heard again: no longer silent.
        assert!(!l.accept_beacon(&beacon(o(3, 9), 1), 3_000 * MS));
    }

    /// Mixed: a node that knows a server only from applied events (a restarted node joining) and has not
    /// heard it for a full reachability timeout since it started takes a newer incarnation's beacon; before that
    /// timeout it does not, and a server it hears does not go silent. Its own server never does.
    #[test]
    fn a_server_never_heard_since_start_goes_silent_after_a_timeout() {
        let mut l = Liveness::default();
        let started = 10_000 * MS;
        l.note_applied(ServerId(1), Incarnation(1), None);
        l.note_applied(ServerId(2), Incarnation(5), None);
        l.note_applied(ServerId(3), Incarnation(5), None);
        assert!(l.accept_beacon(&beacon(o(3, 5), 1), started));
        l.recompute(started, started, ServerId(1), 2_000);
        l.recompute(started + 1_999 * MS, started, ServerId(1), 2_000);
        assert!(!l.accept_beacon(&beacon(o(2, 7), 1), started + 1_999 * MS));
        assert_eq!(l.current_origin(ServerId(2)), Some(o(2, 5)));
        assert!(l.accept_beacon(&beacon(o(3, 5), 2), started + 1_999 * MS));
        l.recompute(started + 2_000 * MS, started, ServerId(1), 2_000);
        assert_eq!(l.reachable(), &ids(&[1, 3]));
        assert!(l.accept_beacon(&beacon(o(2, 7), 2), started + 2_000 * MS));
        assert_eq!(l.current_origin(ServerId(2)), Some(o(2, 7)));
        assert!(
            !l.accept_beacon(&beacon(o(3, 7), 1), started + 2_000 * MS),
            "heard"
        );
        assert!(!l.silent.contains(&ServerId(1)), "own server");
        // A guess like a first contact: the next applied event replaces it.
        l.note_applied(ServerId(2), Incarnation(6), None);
        assert_eq!(l.current_origin(ServerId(2)), Some(o(2, 6)));
    }

    #[test]
    fn note_applied_keeps_the_maximum() {
        let mut l = Liveness::default();
        assert_eq!(l.current_origin(ServerId(2)), None);
        l.note_applied(ServerId(2), Incarnation(7), None);
        l.note_applied(ServerId(2), Incarnation(3), None);
        assert_eq!(l.current_origin(ServerId(2)), Some(o(2, 7)));
    }

    #[test]
    fn own_beacon_numbers_start_at_one_and_are_seen() {
        let mut l = Liveness::default();
        let me = o(1, 1);
        assert_eq!(l.next_own(me), 1);
        assert_eq!(l.next_own(me), 2);
        // An echo of an own beacon is a duplicate.
        assert!(!l.accept_beacon(&beacon(me, 2), 0));
    }

    #[test]
    fn view_lists_current_origins_and_self() {
        let mut l = Liveness::default();
        let me = o(1, 1);
        assert_eq!(l.view(me), BTreeMap::new());
        l.next_own(me);
        l.accept_beacon(&beacon(o(2, 1), 4), 0);
        l.accept_beacon(&beacon(o(3, 1), 2), 0);
        l.note_hello(ServerId(3), Incarnation(2));
        l.accept_beacon(&beacon(o(3, 2), 1), 0);
        // Known from Hello only: no beacon yet.
        l.note_applied(ServerId(4), Incarnation(1), None);
        assert_eq!(
            l.view(me),
            BTreeMap::from([(ServerId(1), 1), (ServerId(2), 4), (ServerId(3), 1)])
        );
    }

    fn weights(v: &[(u32, u16)]) -> BTreeMap<ServerId, u16> {
        v.iter().map(|&(s, w)| (ServerId(s), w)).collect()
    }

    #[test]
    fn votes_count_reachable_hubs_and_lowest() {
        let mut l = Liveness::default();
        // Default weights: hubs 2, 3, 5 have one vote, members 1 and 4 are leaves.
        let hubs = weights(&[(1, 0), (2, 1), (3, 1), (4, 0), (5, 1)]);
        l.recompute(0, 0, ServerId(1), 2_000);
        assert_eq!(l.votes(&hubs), (0, ServerId(u32::MAX)));
        l.accept_beacon(&beacon(o(3, 1), 1), 0);
        l.accept_beacon(&beacon(o(5, 1), 1), 0);
        l.accept_beacon(&beacon(o(4, 1), 1), 0);
        l.recompute(0, 0, ServerId(1), 2_000);
        assert_eq!(l.votes(&hubs), (2, ServerId(3)));
        // Self counts when it is a hub.
        l.recompute(0, 0, ServerId(2), 2_000);
        assert_eq!(l.votes(&hubs), (3, ServerId(2)));
    }

    #[test]
    fn votes_are_weighted_and_lowest_skips_zero_weight() {
        let mut l = Liveness::default();
        let w = weights(&[(1, 0), (2, 3), (3, 2), (4, 1)]);
        l.accept_beacon(&beacon(o(3, 1), 1), 0);
        l.accept_beacon(&beacon(o(4, 1), 1), 0);
        l.recompute(0, 0, ServerId(1), 2_000);
        // Member 1 is reachable but has no vote.
        assert_eq!(l.votes(&w), (3, ServerId(3)));
        // Saturates instead of overflowing.
        let big = weights(&[(1, u16::MAX), (3, u16::MAX)]);
        assert_eq!(l.votes(&big), (u16::MAX, ServerId(1)));
    }

    #[test]
    fn majority_is_strict_and_weighted() {
        let w = weights(&[(1, 1), (2, 1), (3, 1), (101, 0)]);
        assert!(!majority(&ids(&[1]), &w));
        assert!(majority(&ids(&[1, 2]), &w));
        // Leaves add nothing.
        assert!(!majority(&ids(&[1, 101]), &w));
        // Even split: no majority on either side.
        let w = weights(&[(1, 1), (2, 1), (3, 1), (4, 1)]);
        assert!(!majority(&ids(&[1, 2]), &w));
        assert!(!majority(&ids(&[3, 4]), &w));
        // A weight breaks the tie.
        let w = weights(&[(1, 2), (2, 1), (3, 1), (4, 1)]);
        assert!(majority(&ids(&[1, 2]), &w));
        assert!(!majority(&ids(&[3, 4]), &w));
        // A heavy leaf alone.
        let w = weights(&[(1, 1), (2, 1), (101, 3)]);
        assert!(majority(&ids(&[101]), &w));
        // No votes anywhere: never a majority.
        assert!(!majority(&ids(&[1]), &weights(&[(1, 0)])));
    }

    #[test]
    fn visible_needs_reachable_and_caught_up_then_sticks() {
        let me = ServerId(1);
        let mut l = Liveness::default();
        l.accept_beacon(&beacon_seq(o(2, 1), 1, 5), 0);
        l.accept_beacon(&beacon_seq(o(3, 1), 1, 0), 0);
        l.recompute(0, 0, me, 2_000);
        let contig = |c: u64| move |o: OriginId| if o.server == ServerId(2) { c } else { 0 };
        let prev = ids(&[1]);
        // Server 3 has created nothing: caught up. Server 2 created 5, we hold 4.
        assert_eq!(l.visible_next(me, &prev, contig(4), |_| None), ids(&[1, 3]));
        assert_eq!(
            l.visible_next(me, &prev, contig(5), |_| None),
            ids(&[1, 2, 3])
        );
        // Once visible it stays while reachable, even behind a newer beacon.
        l.accept_beacon(&beacon_seq(o(2, 1), 2, 9), 0);
        assert_eq!(
            l.visible_next(me, &ids(&[1, 2, 3]), contig(5), |_| None),
            ids(&[1, 2, 3])
        );
        // Unreachable: hidden, whatever prev says; self always visible.
        l.recompute(3_000 * MS, 0, me, 2_000);
        assert_eq!(
            l.visible_next(me, &ids(&[2, 3]), contig(9), |_| None),
            ids(&[1])
        );
    }

    #[test]
    fn visible_checks_the_current_origin() {
        let me = ServerId(1);
        let mut l = Liveness::default();
        l.accept_beacon(&beacon_seq(o(2, 1), 1, 3), 0);
        l.note_hello(ServerId(2), Incarnation(2));
        l.accept_beacon(&beacon_seq(o(2, 2), 1, 2), 0);
        l.recompute(0, 0, me, 2_000);
        // Holding the old incarnation's 3 events says nothing about the new one's 2.
        let old_only = |x: OriginId| if x == o(2, 1) { 3 } else { 0 };
        assert_eq!(
            l.visible_next(me, &ids(&[1]), old_only, |_| None),
            ids(&[1])
        );
        let new_held = |x: OriginId| if x == o(2, 2) { 2 } else { 0 };
        assert_eq!(
            l.visible_next(me, &ids(&[1]), new_held, |_| None),
            ids(&[1, 2])
        );
    }

    #[test]
    fn branch_overrides_the_caught_up_gate() {
        let me = ServerId(1);
        let mut l = Liveness::default();
        l.accept_beacon(&beacon_seq(o(2, 1), 1, 5), 0);
        l.accept_beacon(&beacon_seq(o(3, 1), 1, 5), 0);
        l.recompute(0, 0, me, 2_000);
        let nothing = |_: OriginId| 0;
        // Server 2 is of another branch: hidden even though it was visible. Server 3 was just merged in: shown
        // although nothing of it is held.
        let branch = |s: ServerId| match s.0 {
            2 => Some(false),
            3 => Some(true),
            _ => None,
        };
        assert_eq!(
            l.visible_next(me, &ids(&[1, 2]), nothing, branch),
            ids(&[1, 3])
        );
        // Unreachable still wins.
        l.recompute(3_000 * MS, 0, me, 2_000);
        assert_eq!(
            l.visible_next(me, &ids(&[1, 3]), nothing, branch),
            ids(&[1])
        );
    }
}
