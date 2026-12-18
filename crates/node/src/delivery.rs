//! Delivery by flooding with `(origin, seq)` dedup, per-origin FIFO and gap requests.
//!
//! `Delivery` decides which received events are handed to the log, and in which order: every
//! origin's events are released strictly in seq order. An event that arrives ahead of a gap waits
//! in a bounded pending buffer, and the gap is requested with a `ReplayRequest`. Only `node.rs`
//! turns the returned data into `Output`s.
//!
//! The pending buffer is bounded per origin (`pending_cap` events), in bytes overall
//! (`PENDING_MAX_BYTES`) and per arrival link (`PENDING_MAX_LINK_BYTES`), and in the number of
//! never-accepted incarnations per server it holds (`MAX_UNKNOWN_INCARNATIONS`, checked by the
//! node through [`Delivery::admits`]); an origin whose gap repair makes no progress for
//! `MAX_GAP_RETRIES` retries is dropped. Without these a peer could fill memory with events of
//! fresh random incarnations, each with its own per-origin allowance.

use std::collections::BTreeMap;

use ircu3_core::encoding;
use ircu3_core::event::Event;
use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{Incarnation, OriginId, ServerId};
use serde::{Deserialize, Serialize};

use crate::frame::ReplayRequest;
use crate::io::LinkId;

/// Result of [`Delivery::offer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Offer {
    /// Already accepted, or already waiting in the pending buffer.
    Duplicate,
    /// Ahead of a gap. `stored` is false if the pending buffer was full and the event was
    /// dropped; it is then covered by the gap request instead.
    Pending { stored: bool },
    /// Accepted contiguously: the event plus every pending successor it released, in seq order,
    /// each with the link it arrived on.
    Accepted(Vec<(Event, LinkId)>),
    /// An event's stamp is not strictly greater than its predecessor's from the same origin
    /// (H1). `link` is the link the offending event arrived on; the event is
    /// discarded and `contig` stops before it. `accepted` holds the events released before it,
    /// in seq order (empty if the offered event itself was the offender); later pending events
    /// keep waiting.
    Violation {
        link: LinkId,
        accepted: Vec<(Event, LinkId)>,
    },
    /// Ahead of a gap, and storing it would take the pending bytes of the link it arrived on
    /// past the per-link cap: not stored, and the node closes the link.
    LinkOverflow,
}

/// Pending bytes (encoded events) over every origin. An out-of-order event that would exceed
/// it is dropped like one over the per-origin cap: gap repair asks for it again.
pub(crate) const PENDING_MAX_BYTES: u64 = 128 << 20;
/// Pending bytes of the events that arrived on one link. An out-of-order event that would
/// exceed it closes that link (`Offer::LinkOverflow`).
pub(crate) const PENDING_MAX_LINK_BYTES: u64 = 32 << 20;
/// Origins of one server with pending events and nothing accepted yet, other than the server's
/// current incarnation, that may wait at once (see [`Delivery::admits`]).
pub(crate) const MAX_UNKNOWN_INCARNATIONS: usize = 2;
/// `GapRetry`s in a row without the origin's contiguous seq moving, after which its want and
/// pending events are dropped (expired). A later want (beacon catch-up, a new gap) starts over.
pub(crate) const MAX_GAP_RETRIES: u32 = 30;

fn default_max_bytes() -> u64 {
    PENDING_MAX_BYTES
}

fn default_max_link_bytes() -> u64 {
    PENDING_MAX_LINK_BYTES
}

/// An outstanding gap request for one origin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct Want {
    /// Highest seq wanted; the want is cleared once `contig >= upto`.
    upto: u64,
    /// Link the last request went to (`None` after that link went down).
    link: Option<LinkId>,
    /// A request is in flight and its `GapRetry` timer is set.
    armed: bool,
    /// Retries since `contig` last moved.
    #[serde(default)]
    retries: u32,
    /// `contig` at the last retry.
    #[serde(default)]
    contig_seen: u64,
}

/// An out-of-order event waiting for its predecessors.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Pending {
    event: Event,
    link: LinkId,
    /// Encoded size, counted in `pending_bytes` and `link_bytes`.
    bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Delivery {
    /// Maximum number of out-of-order events held per origin.
    pending_cap: u64,
    /// Highest seq accepted contiguously from 1, per origin.
    contig: BTreeMap<OriginId, u64>,
    /// Stamp of the event at `contig`, per origin.
    last_stamp: BTreeMap<OriginId, Stamp>,
    pending: BTreeMap<OriginId, BTreeMap<u64, Pending>>,
    want: BTreeMap<OriginId, Want>,
    /// Sum of `Pending::bytes`.
    #[serde(default)]
    pending_bytes: u64,
    /// Sum of `Pending::bytes` per arrival link (no zero entries).
    #[serde(default)]
    link_bytes: BTreeMap<LinkId, u64>,
    #[serde(default = "default_max_bytes")]
    max_bytes: u64,
    #[serde(default = "default_max_link_bytes")]
    max_link_bytes: u64,
    /// Origins expired by `on_gap_retry`, ever.
    #[serde(default)]
    expired: u64,
}

impl Delivery {
    pub(crate) fn new(pending_cap: u64) -> Delivery {
        Delivery {
            pending_cap,
            contig: BTreeMap::new(),
            last_stamp: BTreeMap::new(),
            pending: BTreeMap::new(),
            want: BTreeMap::new(),
            pending_bytes: 0,
            link_bytes: BTreeMap::new(),
            max_bytes: PENDING_MAX_BYTES,
            max_link_bytes: PENDING_MAX_LINK_BYTES,
            expired: 0,
        }
    }

    /// Lowers the byte caps (tests).
    #[cfg(test)]
    pub(crate) fn set_byte_caps(&mut self, max_bytes: u64, max_link_bytes: u64) {
        self.max_bytes = max_bytes;
        self.max_link_bytes = max_link_bytes;
    }

    #[cfg(test)]
    pub(crate) fn pending_bytes(&self) -> u64 {
        self.pending_bytes
    }

    #[cfg(test)]
    pub(crate) fn link_pending_bytes(&self, link: LinkId) -> u64 {
        self.link_bytes.get(&link).copied().unwrap_or(0)
    }

    /// Origins expired by gap repair so far (see [`MAX_GAP_RETRIES`]).
    pub(crate) fn expired(&self) -> u64 {
        self.expired
    }

    /// Whether `ev` may enter delivery, given `current`, the incarnation of `ev`'s server the
    /// node knows as current. Refused: an out-of-order event (seq above 1) of an origin with
    /// nothing accepted and nothing pending, not the current incarnation, while
    /// `MAX_UNKNOWN_INCARNATIONS` such origins of the same server already wait. The node drops
    /// it without a gap request.
    pub(crate) fn admits(&self, ev: &Event, current: Option<Incarnation>) -> bool {
        let origin = ev.origin;
        if ev.seq <= 1
            || current == Some(origin.incarnation)
            || self.contig(origin) > 0
            || self.pending.contains_key(&origin)
        {
            return true;
        }
        let unknown = self
            .pending
            .range(server_origins(origin.server))
            .filter(|(o, _)| self.contig(**o) == 0 && current != Some(o.incarnation))
            .count();
        unknown < MAX_UNKNOWN_INCARNATIONS
    }

    /// Takes the pending event `seq` of `origin` out, releasing its bytes.
    fn take_pending(&mut self, origin: OriginId, seq: u64) -> Option<(Event, LinkId)> {
        let p = self.pending.get_mut(&origin)?.remove(&seq)?;
        self.release(&p);
        Some((p.event, p.link))
    }

    fn release(&mut self, p: &Pending) {
        self.pending_bytes -= p.bytes;
        if let Some(b) = self.link_bytes.get_mut(&p.link) {
            *b -= p.bytes;
            if *b == 0 {
                self.link_bytes.remove(&p.link);
            }
        }
    }

    /// Drops every pending event of `origin`.
    fn drop_pending(&mut self, origin: OriginId) {
        for p in self
            .pending
            .remove(&origin)
            .unwrap_or_default()
            .into_values()
        {
            self.release(&p);
        }
    }

    /// Highest contiguous seq per origin (origins with nothing accepted are absent).
    pub(crate) fn seq_vector(&self) -> &BTreeMap<OriginId, u64> {
        &self.contig
    }

    pub(crate) fn contig(&self, origin: OriginId) -> u64 {
        self.contig.get(&origin).copied().unwrap_or(0)
    }

    /// Stamp of the last contiguous event from `origin` (the local frontier input).
    // TODO(node-buffer): read by the frontier computation; tests only until then.
    #[cfg(test)]
    pub(crate) fn last_stamp(&self, origin: OriginId) -> Option<Stamp> {
        self.last_stamp.get(&origin).copied()
    }

    /// Number of out-of-order events waiting for `origin`.
    #[cfg(test)]
    pub(crate) fn pending_len(&self, origin: OriginId) -> usize {
        self.pending.get(&origin).map_or(0, BTreeMap::len)
    }

    pub(crate) fn offer(&mut self, ev: Event, from: LinkId) -> Offer {
        let origin = ev.origin;
        let contig = self.contig(origin);
        let pending = self.pending.get(&origin);
        if ev.seq <= contig || pending.is_some_and(|p| p.contains_key(&ev.seq)) {
            return Offer::Duplicate;
        }
        let waiting = pending.map_or(0, BTreeMap::len) as u64;
        if ev.seq != contig + 1 {
            if waiting >= self.pending_cap {
                return Offer::Pending { stored: false };
            }
            let bytes = encoding::encode(&ev).len() as u64;
            let link_bytes = self.link_bytes.get(&from).copied().unwrap_or(0);
            if link_bytes.saturating_add(bytes) > self.max_link_bytes {
                return Offer::LinkOverflow;
            }
            if self.pending_bytes.saturating_add(bytes) > self.max_bytes {
                return Offer::Pending { stored: false };
            }
            self.pending_bytes += bytes;
            *self.link_bytes.entry(from).or_insert(0) += bytes;
            self.pending.entry(origin).or_default().insert(
                ev.seq,
                Pending {
                    event: ev,
                    link: from,
                    bytes,
                },
            );
            return Offer::Pending { stored: true };
        }
        let mut prev = self.last_stamp.get(&origin).copied();
        if prev.is_some_and(|p| ev.stamp <= p) {
            return Offer::Violation {
                link: from,
                accepted: Vec::new(),
            };
        }
        prev = Some(ev.stamp);
        let mut accepted = vec![(ev, from)];
        let mut next = contig + 2;
        let mut violation = None;
        while let Some((e, link)) = self.take_pending(origin, next) {
            if prev.is_some_and(|p| e.stamp <= p) {
                violation = Some(link);
                break;
            }
            prev = Some(e.stamp);
            accepted.push((e, link));
            next += 1;
        }
        if self.pending.get(&origin).is_some_and(BTreeMap::is_empty) {
            self.pending.remove(&origin);
        }
        let top = next - 1;
        self.contig.insert(origin, top);
        if let Some((last, _)) = accepted.last() {
            self.last_stamp.insert(origin, last.stamp);
        }
        if self.want.get(&origin).is_some_and(|w| top >= w.upto) {
            self.want.remove(&origin);
        }
        match violation {
            Some(link) => Offer::Violation { link, accepted },
            None => Offer::Accepted(accepted),
        }
    }

    /// Pending out-of-order events over every origin.
    pub(crate) fn pending_total(&self) -> u64 {
        self.pending.values().map(|p| p.len() as u64).sum()
    }

    /// `origin`'s events up to `seq` are covered without being delivered (a Merge subsumed them), so
    /// `contig` moves up to `seq`. Pending events at or below it are dropped; the pending successors it releases are
    /// returned in seq order, like `Offer::Accepted` (a stamp violation stops the release there). The stamp at the
    /// new `contig` is unknown, so the next event's is not checked (as after a rebuild).
    pub(crate) fn skip_to(&mut self, origin: OriginId, seq: u64) -> Vec<(Event, LinkId)> {
        if seq <= self.contig(origin) {
            return Vec::new();
        }
        let below: Vec<u64> = self
            .pending
            .get(&origin)
            .map(|p| p.range(..=seq).map(|(s, _)| *s).collect())
            .unwrap_or_default();
        for s in below {
            self.take_pending(origin, s);
        }
        self.contig.insert(origin, seq);
        self.last_stamp.remove(&origin);
        let mut accepted = Vec::new();
        let mut prev: Option<Stamp> = None;
        let mut next = seq + 1;
        while let Some(p) = self.pending.get(&origin).and_then(|p| p.get(&next)) {
            if prev.is_some_and(|ps| p.event.stamp <= ps) {
                break;
            }
            let Some((e, link)) = self.take_pending(origin, next) else {
                break;
            };
            prev = Some(e.stamp);
            accepted.push((e, link));
            next += 1;
        }
        if self.pending.get(&origin).is_some_and(BTreeMap::is_empty) {
            self.pending.remove(&origin);
        }
        self.contig.insert(origin, next - 1);
        if let Some(st) = prev {
            self.last_stamp.insert(origin, st);
        }
        if self.want.get(&origin).is_some_and(|w| next > w.upto) {
            self.want.remove(&origin);
        }
        accepted
    }

    /// `origin`'s `contig` goes back to `seq` (a skipped range is no longer covered: its Merge turned
    /// inert), so gap repair fetches what lies above it again.
    pub(crate) fn lower_contig(&mut self, origin: OriginId, seq: u64) {
        if seq < self.contig(origin) {
            if seq == 0 {
                self.contig.remove(&origin);
            } else {
                self.contig.insert(origin, seq);
            }
            self.last_stamp.remove(&origin);
        }
    }

    /// Records an event this node created (always the next own seq).
    pub(crate) fn accept_own(&mut self, ev: &Event) {
        self.contig.insert(ev.origin, ev.seq);
        self.last_stamp.insert(ev.origin, ev.stamp);
    }

    /// Wants `origin`'s events up to `upto`. Returns the request to send if none is in flight:
    /// to `link`, or to the lowest of `links` (established, ascending) if `link` is `None`.
    /// The caller sets the `GapRetry` timer whenever a request is returned.
    pub(crate) fn want(
        &mut self,
        origin: OriginId,
        upto: u64,
        link: Option<LinkId>,
        links: &[LinkId],
    ) -> Option<(LinkId, ReplayRequest)> {
        let contig = self.contig(origin);
        if upto <= contig {
            return None;
        }
        let w = self.want.entry(origin).or_insert(Want {
            upto,
            link: None,
            armed: false,
            retries: 0,
            contig_seen: contig,
        });
        w.upto = w.upto.max(upto);
        if w.armed {
            return None;
        }
        let target = link.or_else(|| links.first().copied())?;
        w.link = Some(target);
        w.armed = true;
        Some((target, request(origin, contig, w.upto)))
    }

    /// `GapRetry{origin}` fired: drops a satisfied want, otherwise re-sends the request to the
    /// next established link after the last one used (ascending, wrapping). `None` if there is
    /// nothing to send; with no link at all the want stays, unarmed, for the next `want`.
    pub(crate) fn on_gap_retry(
        &mut self,
        origin: OriginId,
        links: &[LinkId],
    ) -> Option<(LinkId, ReplayRequest)> {
        let contig = self.contig(origin);
        let w = self.want.get_mut(&origin)?;
        if contig >= w.upto {
            self.want.remove(&origin);
            return None;
        }
        if contig > w.contig_seen {
            w.contig_seen = contig;
            w.retries = 0;
        }
        w.retries += 1;
        if w.retries >= MAX_GAP_RETRIES {
            // No peer serves the gap: give the origin up rather than hold its pending events
            // (and retry timers) forever. Wants of a real origin come back (beacon catch-up).
            self.want.remove(&origin);
            self.drop_pending(origin);
            self.expired += 1;
            return None;
        }
        let next = w
            .link
            .and_then(|last| links.iter().copied().find(|l| *l > last))
            .or_else(|| links.first().copied());
        let Some(target) = next else {
            // No established link: the `GapRetry` timer is not re-armed. The next link-up's
            // Hello replay sends everything the peer holds beyond our contig, and
            // the next `want` (a new gap or beacon catch-up) re-sends the request.
            w.armed = false;
            return None;
        };
        w.link = Some(target);
        w.armed = true;
        Some((target, request(origin, contig, w.upto)))
    }

    /// Wants whose last request went to `link` are unarmed; their pending `GapRetry` timer
    /// re-sends on another link.
    pub(crate) fn on_link_down(&mut self, link: LinkId) {
        for w in self.want.values_mut() {
            if w.link == Some(link) {
                w.link = None;
                w.armed = false;
            }
        }
    }
}

/// Every origin of `server`, as a range of `OriginId`s.
fn server_origins(server: ServerId) -> std::ops::RangeInclusive<OriginId> {
    OriginId {
        server,
        incarnation: Incarnation(0),
    }..=OriginId {
        server,
        incarnation: Incarnation(u64::MAX),
    }
}

fn request(origin: OriginId, contig: u64, upto: u64) -> ReplayRequest {
    ReplayRequest {
        origin,
        from_seq: contig + 1,
        to_seq: upto,
    }
}

#[cfg(test)]
mod tests {
    use ircu3_core::event::Payload;
    use ircu3_core::ids::{Incarnation, ServerId};

    use super::*;

    fn o() -> OriginId {
        OriginId {
            server: ServerId(2),
            incarnation: Incarnation(7),
        }
    }

    fn ev(seq: u64) -> Event {
        Event {
            origin: o(),
            seq,
            stamp: Stamp {
                wall_ms: 100 + seq,
                counter: 0,
                server: ServerId(2),
                incarnation: Incarnation(7),
            },
            session: None,
            payload: Payload::Probe { value: seq },
        }
    }

    fn seqs(offer: &Offer) -> Vec<(u64, LinkId)> {
        match offer {
            Offer::Accepted(v) => v.iter().map(|(e, l)| (e.seq, *l)).collect(),
            other => panic!("expected Accepted, got {other:?}"),
        }
    }

    fn req(from_seq: u64, to_seq: u64) -> ReplayRequest {
        ReplayRequest {
            origin: o(),
            from_seq,
            to_seq,
        }
    }

    const L1: LinkId = LinkId(1);
    const L2: LinkId = LinkId(2);
    const L3: LinkId = LinkId(3);

    #[test]
    fn skip_to_covers_a_subsumed_range_and_releases_successors() {
        let mut d = Delivery::new(10);
        d.offer(ev(1), L1);
        for seq in [3, 6, 7, 9] {
            assert_eq!(d.offer(ev(seq), L2), Offer::Pending { stored: true });
        }
        assert!(d.want(o(), 9, Some(L2), &[L1, L2]).is_some());
        assert_eq!(d.pending_total(), 4);
        // Seqs 2..=5 are subsumed: 3 is dropped, 6 and 7 are released, 9 waits for 8.
        let released: Vec<(u64, LinkId)> =
            d.skip_to(o(), 5).iter().map(|(e, l)| (e.seq, *l)).collect();
        assert_eq!(released, vec![(6, L2), (7, L2)]);
        assert_eq!(d.contig(o()), 7);
        assert_eq!(d.pending_len(o()), 1);
        assert_eq!(d.last_stamp(o()), Some(ev(7).stamp));
        // Nothing below contig moves it back.
        assert!(d.skip_to(o(), 4).is_empty());
        assert_eq!(d.contig(o()), 7);
        // Gap repair goes on from the new contig.
        assert_eq!(d.on_gap_retry(o(), &[L1, L2]), Some((L1, req(8, 9))));
    }

    #[test]
    fn lower_contig_makes_a_range_wanted_again() {
        let mut d = Delivery::new(10);
        d.offer(ev(1), L1);
        d.skip_to(o(), 6);
        d.lower_contig(o(), 1);
        assert_eq!(d.contig(o()), 1);
        assert_eq!(d.want(o(), 6, Some(L1), &[L1]), Some((L1, req(2, 6))));
        // Raising is not what it does.
        d.lower_contig(o(), 4);
        assert_eq!(d.contig(o()), 1);
        // A stamp check no longer applies: the stamp at contig is unknown.
        assert_eq!(d.last_stamp(o()), None);
    }

    #[test]
    fn in_order_events_are_accepted_one_by_one() {
        let mut d = Delivery::new(10);
        assert_eq!(seqs(&d.offer(ev(1), L1)), vec![(1, L1)]);
        assert_eq!(seqs(&d.offer(ev(2), L2)), vec![(2, L2)]);
        assert_eq!(d.contig(o()), 2);
        assert_eq!(d.last_stamp(o()), Some(ev(2).stamp));
        assert_eq!(d.seq_vector().get(&o()), Some(&2));
    }

    #[test]
    fn gap_holds_then_drains_in_seq_order_with_original_links() {
        let mut d = Delivery::new(10);
        assert_eq!(d.offer(ev(3), L2), Offer::Pending { stored: true });
        assert_eq!(d.offer(ev(2), L3), Offer::Pending { stored: true });
        assert_eq!(d.offer(ev(5), L2), Offer::Pending { stored: true });
        assert_eq!(d.contig(o()), 0);
        assert_eq!(d.pending_len(o()), 3);
        assert_eq!(seqs(&d.offer(ev(1), L1)), vec![(1, L1), (2, L3), (3, L2)]);
        assert_eq!(d.contig(o()), 3);
        assert_eq!(d.last_stamp(o()), Some(ev(3).stamp));
        assert_eq!(d.pending_len(o()), 1);
    }

    #[test]
    fn duplicates_of_accepted_and_pending_are_detected() {
        let mut d = Delivery::new(10);
        d.offer(ev(1), L1);
        d.offer(ev(3), L1);
        assert_eq!(d.offer(ev(1), L2), Offer::Duplicate);
        assert_eq!(d.offer(ev(3), L2), Offer::Duplicate);
        assert_eq!(d.pending_len(o()), 1);
    }

    #[test]
    fn pending_buffer_is_capped_per_origin() {
        let mut d = Delivery::new(2);
        assert_eq!(d.offer(ev(3), L1), Offer::Pending { stored: true });
        assert_eq!(d.offer(ev(4), L1), Offer::Pending { stored: true });
        assert_eq!(d.offer(ev(5), L1), Offer::Pending { stored: false });
        assert_eq!(d.pending_len(o()), 2);
        // The dropped event is not a duplicate later.
        assert_eq!(seqs(&d.offer(ev(1), L1)), vec![(1, L1)]);
        assert_eq!(seqs(&d.offer(ev(2), L1)), vec![(2, L1), (3, L1), (4, L1)]);
        assert_eq!(seqs(&d.offer(ev(5), L2)), vec![(5, L2)]);
    }

    #[test]
    fn zero_cap_drops_every_out_of_order_event() {
        let mut d = Delivery::new(0);
        assert_eq!(d.offer(ev(2), L1), Offer::Pending { stored: false });
        assert_eq!(d.pending_len(o()), 0);
        assert_eq!(seqs(&d.offer(ev(1), L1)), vec![(1, L1)]);
    }

    #[test]
    fn accept_own_advances_contig() {
        let mut d = Delivery::new(10);
        d.accept_own(&ev(1));
        d.accept_own(&ev(2));
        assert_eq!(d.contig(o()), 2);
        assert_eq!(d.offer(ev(2), L1), Offer::Duplicate);
    }

    #[test]
    fn want_sends_once_and_coalesces_while_armed() {
        let mut d = Delivery::new(10);
        let links = [L1, L2];
        assert_eq!(d.want(o(), 2, Some(L2), &links), Some((L2, req(1, 2))));
        assert_eq!(d.want(o(), 4, Some(L1), &links), None);
        // The retry asks for the coalesced range on the next link.
        assert_eq!(d.on_gap_retry(o(), &links), Some((L1, req(1, 4))));
    }

    #[test]
    fn want_without_link_uses_lowest_established() {
        let mut d = Delivery::new(10);
        assert_eq!(d.want(o(), 3, None, &[L2, L3]), Some((L2, req(1, 3))));
        let mut d = Delivery::new(10);
        assert_eq!(d.want(o(), 3, None, &[]), None);
        // Unarmed: the next want with a link sends.
        assert_eq!(d.want(o(), 2, None, &[L1]), Some((L1, req(1, 3))));
    }

    #[test]
    fn want_at_or_below_contig_is_ignored() {
        let mut d = Delivery::new(10);
        d.offer(ev(1), L1);
        assert_eq!(d.want(o(), 1, Some(L1), &[L1]), None);
        assert_eq!(d.on_gap_retry(o(), &[L1]), None);
    }

    #[test]
    fn retry_rotates_through_links_and_wraps() {
        let mut d = Delivery::new(10);
        let links = [L1, L2, L3];
        d.want(o(), 1, Some(L2), &links);
        assert_eq!(d.on_gap_retry(o(), &links).map(|r| r.0), Some(L3));
        assert_eq!(d.on_gap_retry(o(), &links).map(|r| r.0), Some(L1));
        assert_eq!(d.on_gap_retry(o(), &links).map(|r| r.0), Some(L2));
    }

    #[test]
    fn retry_with_single_link_reuses_it() {
        let mut d = Delivery::new(10);
        d.want(o(), 1, Some(L1), &[L1]);
        assert_eq!(d.on_gap_retry(o(), &[L1]), Some((L1, req(1, 1))));
    }

    #[test]
    fn filling_the_gap_clears_the_want() {
        let mut d = Delivery::new(10);
        d.offer(ev(2), L1);
        d.want(o(), 1, Some(L1), &[L1, L2]);
        d.offer(ev(1), L2);
        assert_eq!(d.on_gap_retry(o(), &[L1, L2]), None);
        // A fresh gap starts a fresh request.
        d.offer(ev(4), L1);
        assert_eq!(d.want(o(), 3, Some(L1), &[L1, L2]), Some((L1, req(3, 3))));
    }

    #[test]
    fn partial_fill_keeps_want_and_narrows_range() {
        let mut d = Delivery::new(10);
        d.offer(ev(5), L1);
        d.want(o(), 4, Some(L1), &[L1, L2]);
        d.offer(ev(1), L2);
        d.offer(ev(2), L2);
        assert_eq!(d.on_gap_retry(o(), &[L1, L2]), Some((L2, req(3, 4))));
    }

    #[test]
    fn link_down_unarms_and_retry_picks_lowest_remaining() {
        let mut d = Delivery::new(10);
        d.want(o(), 2, Some(L2), &[L1, L2, L3]);
        d.on_link_down(L2);
        assert_eq!(d.on_gap_retry(o(), &[L1, L3]), Some((L1, req(1, 2))));
        // Unarmed by link loss with no link left: nothing to send, want kept.
        d.on_link_down(L1);
        assert_eq!(d.on_gap_retry(o(), &[]), None);
        assert_eq!(d.want(o(), 2, Some(L3), &[L3]), Some((L3, req(1, 2))));
    }

    #[test]
    fn link_down_unarms_so_next_want_sends_immediately() {
        let mut d = Delivery::new(10);
        d.want(o(), 2, Some(L1), &[L1, L2]);
        d.on_link_down(L1);
        assert_eq!(d.want(o(), 3, Some(L2), &[L2]), Some((L2, req(1, 3))));
    }

    /// `ev(seq)` with the stamp's `wall_ms` replaced.
    fn ev_at(seq: u64, wall_ms: u64) -> Event {
        let mut e = ev(seq);
        e.stamp.wall_ms = wall_ms;
        e
    }

    fn violation(offer: Offer) -> (LinkId, Vec<(u64, LinkId)>) {
        match offer {
            Offer::Violation { link, accepted } => {
                (link, accepted.iter().map(|(e, l)| (e.seq, *l)).collect())
            }
            other => panic!("expected Violation, got {other:?}"),
        }
    }

    #[test]
    fn equal_stamp_at_next_seq_is_a_violation() {
        let mut d = Delivery::new(10);
        d.offer(ev_at(1, 500), L1);
        assert_eq!(violation(d.offer(ev_at(2, 500), L2)), (L2, vec![]));
        assert_eq!(d.contig(o()), 1);
        assert_eq!(d.last_stamp(o()), Some(ev_at(1, 500).stamp));
        // Discarded, not remembered: a correct seq 2 is still accepted.
        assert_eq!(seqs(&d.offer(ev_at(2, 501), L1)), vec![(2, L1)]);
    }

    #[test]
    fn lower_stamp_than_previous_is_a_violation() {
        let mut d = Delivery::new(10);
        d.offer(ev_at(1, 500), L1);
        assert_eq!(violation(d.offer(ev_at(2, 499), L3)), (L3, vec![]));
        assert_eq!(d.contig(o()), 1);
    }

    #[test]
    fn violation_after_own_event_is_detected() {
        let mut d = Delivery::new(10);
        d.accept_own(&ev_at(1, 500));
        assert_eq!(violation(d.offer(ev_at(2, 400), L1)), (L1, vec![]));
    }

    #[test]
    fn equal_stamp_in_pending_drain_stops_the_chain() {
        let mut d = Delivery::new(10);
        assert_eq!(d.offer(ev_at(2, 600), L2), Offer::Pending { stored: true });
        assert_eq!(d.offer(ev_at(3, 600), L3), Offer::Pending { stored: true });
        assert_eq!(d.offer(ev_at(4, 700), L2), Offer::Pending { stored: true });
        // 1 and 2 are released; 3 repeats 2's stamp and is discarded; 4 keeps waiting.
        assert_eq!(
            violation(d.offer(ev_at(1, 500), L1)),
            (L3, vec![(1, L1), (2, L2)])
        );
        assert_eq!(d.contig(o()), 2);
        assert_eq!(d.last_stamp(o()), Some(ev_at(2, 600).stamp));
        assert_eq!(d.pending_len(o()), 1);
        assert_eq!(seqs(&d.offer(ev_at(3, 650), L1)), vec![(3, L1), (4, L2)]);
    }

    #[test]
    fn pending_head_lower_than_accepted_is_a_violation() {
        let mut d = Delivery::new(10);
        d.offer(ev_at(2, 400), L2);
        // seq 1 itself is fine; drained seq 2 goes backwards.
        assert_eq!(violation(d.offer(ev_at(1, 500), L1)), (L2, vec![(1, L1)]));
        assert_eq!(d.contig(o()), 1);
        assert_eq!(d.pending_len(o()), 0);
    }

    #[test]
    fn strictly_increasing_stamps_are_unaffected() {
        let mut d = Delivery::new(10);
        d.offer(ev_at(3, 502), L1);
        d.offer(ev_at(2, 501), L1);
        assert_eq!(
            seqs(&d.offer(ev_at(1, 500), L2)),
            vec![(1, L2), (2, L1), (3, L1)]
        );
        // Same wall clock, higher counter is still strictly greater.
        let mut e4 = ev_at(4, 502);
        e4.stamp.counter = 1;
        assert_eq!(seqs(&d.offer(e4, L1)), vec![(4, L1)]);
    }

    #[test]
    fn incarnations_of_one_server_are_separate_origins() {
        let mut d = Delivery::new(10);
        d.offer(ev_at(1, 900), L1);
        // A restarted server's new incarnation starts at seq 1 with a lower stamp.
        let mut fresh = ev_at(1, 100);
        fresh.origin.incarnation = Incarnation(8);
        fresh.stamp.incarnation = Incarnation(8);
        assert_eq!(seqs(&d.offer(fresh.clone(), L1)), vec![(1, L1)]);
        assert_eq!(d.last_stamp(fresh.origin), Some(fresh.stamp));
        assert_eq!(d.contig(o()), 1);
    }

    #[test]
    fn retry_for_unknown_origin_is_noop() {
        let mut d = Delivery::new(10);
        assert_eq!(d.on_gap_retry(o(), &[L1]), None);
    }

    // ---- Bounds against unknown origins ----

    /// `ev(seq)` of incarnation `inc` of the same server.
    fn ev_inc(inc: u64, seq: u64) -> Event {
        let mut e = ev(seq);
        e.origin.incarnation = Incarnation(inc);
        e.stamp.incarnation = Incarnation(inc);
        e
    }

    fn size(e: &Event) -> u64 {
        ircu3_core::encoding::encode(e).len() as u64
    }

    #[test]
    fn pending_bytes_are_counted_and_released() {
        let mut d = Delivery::new(10);
        d.offer(ev(3), L1);
        d.offer(ev(2), L2);
        assert_eq!(d.pending_bytes(), size(&ev(3)) + size(&ev(2)));
        assert_eq!(d.link_pending_bytes(L1), size(&ev(3)));
        d.offer(ev(1), L1);
        assert_eq!(d.pending_bytes(), 0);
        assert_eq!(d.link_pending_bytes(L1), 0);
        assert_eq!(d.link_pending_bytes(L2), 0);
    }

    #[test]
    fn link_over_its_pending_byte_cap_is_reported() {
        let mut d = Delivery::new(100);
        let one = size(&ev(3));
        d.set_byte_caps(100 * one, 2 * one);
        assert_eq!(d.offer(ev(3), L1), Offer::Pending { stored: true });
        assert_eq!(d.offer(ev(4), L1), Offer::Pending { stored: true });
        assert_eq!(d.offer(ev(5), L1), Offer::LinkOverflow);
        assert_eq!(d.pending_len(o()), 2);
        // Another link still has room.
        assert_eq!(d.offer(ev(5), L2), Offer::Pending { stored: true });
    }

    #[test]
    fn over_the_global_pending_byte_cap_events_are_dropped() {
        let mut d = Delivery::new(100);
        let one = size(&ev(3));
        d.set_byte_caps(2 * one, 100 * one);
        assert_eq!(d.offer(ev(3), L1), Offer::Pending { stored: true });
        assert_eq!(d.offer(ev(4), L2), Offer::Pending { stored: true });
        assert_eq!(d.offer(ev(5), L3), Offer::Pending { stored: false });
        assert_eq!(d.pending_len(o()), 2);
    }

    #[test]
    fn unknown_incarnations_of_a_server_are_capped() {
        let mut d = Delivery::new(100);
        let current = Some(Incarnation(7));
        // Two incarnations never seen before may wait.
        for inc in [100, 101] {
            assert!(d.admits(&ev_inc(inc, 5), current), "{inc}");
            d.offer(ev_inc(inc, 5), L1);
        }
        // A third is refused; more events of the two waiting ones are not.
        assert!(!d.admits(&ev_inc(102, 5), current));
        assert!(d.admits(&ev_inc(101, 6), current));
        // The current incarnation, one with accepted events and seq 1 always pass.
        assert!(d.admits(&ev_inc(7, 5), current));
        assert!(d.admits(&ev_inc(103, 1), current));
        d.offer(ev_inc(103, 1), L1);
        assert!(d.admits(&ev_inc(103, 5), current));
        // Another server has its own allowance.
        let mut other = ev_inc(104, 5);
        other.origin.server = ServerId(3);
        other.stamp.server = ServerId(3);
        assert!(d.admits(&other, current));
    }

    #[test]
    fn gap_repair_without_progress_expires_the_origin() {
        let mut d = Delivery::new(100);
        d.offer(ev(5), L1);
        assert!(d.want(o(), 4, Some(L1), &[L1]).is_some());
        for _ in 1..MAX_GAP_RETRIES {
            assert!(d.on_gap_retry(o(), &[L1]).is_some());
        }
        // The last retry gives up: want and pending events dropped.
        assert_eq!(d.on_gap_retry(o(), &[L1]), None);
        assert_eq!(d.pending_len(o()), 0);
        assert_eq!(d.pending_bytes(), 0);
        assert_eq!(d.expired(), 1);
        assert_eq!(d.on_gap_retry(o(), &[L1]), None);
        // Progress resets the count.
        let mut d = Delivery::new(100);
        d.offer(ev(5), L1);
        d.want(o(), 4, Some(L1), &[L1]);
        for i in 1..=MAX_GAP_RETRIES + 2 {
            if i == MAX_GAP_RETRIES / 2 {
                d.offer(ev(1), L1);
            }
            assert!(d.on_gap_retry(o(), &[L1]).is_some(), "retry {i}");
        }
    }
}
