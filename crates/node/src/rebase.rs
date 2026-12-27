//! Rebase after exclusion, divergence detection and snapshot adoption.
//!
//! `Rebase` keeps the bookkeeping, and the free functions compute, as pure functions of what
//! they are given:
//! - which `Readmit`s the lowest reachable open member emits each tick (§7.5);
//! - the snapshot transfer: peer choice, `SnapshotRequest` / `SnapshotChunk` bookkeeping, building
//!   a chunked snapshot for a peer, loading one (`Log::from_snapshot`, network config root,
//!   hash check) and the re-entry of the old log's events into the adopted one (§7.7).
//!
//! The Hello "behind" check of §7.6 is gone: while no node prunes (history invariant H) a Hello
//! claiming pruned events closes its link, and adoption is only the fallback of a failed rule-R
//! rebuild.
//!
//! Only `node.rs` creates events, swaps the log and pushes outputs.

use std::collections::{BTreeMap, BTreeSet};

use ircu3_core::event::{Event, Payload};
use ircu3_core::ids::{OriginId, ServerId};
use ircu3_core::log::{InsertOutcome, LoadError, Log};
use ircu3_core::netconfig;
use ircu3_core::state::State;
use serde::{Deserialize, Serialize};

use crate::frame::{
    ProtocolVersion, SNAPSHOT_CHUNK_BYTES, SnapshotChunk, SnapshotData, SnapshotRequest,
};
use crate::io::LinkId;

/// A snapshot fetch in flight.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Fetch {
    request_id: u64,
    link: LinkId,
    peer: ServerId,
    /// Concatenated chunk data so far.
    #[serde(with = "serde_bytes")]
    data: Vec<u8>,
    next_index: u32,
    /// `total` of the first chunk; every later chunk must repeat it.
    total: Option<u32>,
}

/// Result of [`Rebase::on_chunk`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ChunkResult {
    /// Not for the fetch in flight (another request, another link, or no fetch): dropped.
    Ignored,
    /// Accepted; more chunks follow.
    Partial,
    /// The last chunk: the concatenated `encode(&SnapshotData)`.
    Complete(Vec<u8>),
    /// For the fetch in flight, but out of order or with an inconsistent `total`: the transfer
    /// is broken (a mismatch).
    Bad,
}

/// Why a received snapshot was not adopted. `Reentry` counts as `reentry_conflicts`, every other
/// failure as `snapshot_mismatches`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LoadFailure {
    Decode(String),
    Load(LoadError),
    /// The loaded log's hash differs from `state_hash_at_end`.
    Hash,
    /// The snapshot's genesis `admin_root` is not the pinned admin key, or its network config
    /// chain is not rooted at it (or no key is pinned). `Log::from_snapshot` already checked
    /// that the chain verifies.
    UnpinnedNetwork,
    /// The loaded state's network config version (0 for none) is below the current one (L1).
    NetworkRollback,
    /// Re-entering an event of the old log hit this outcome.
    Reentry(OriginId, u64, InsertOutcome),
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Rebase {
    /// Highest `to_seq` of every Readmit this node emitted, per target origin.
    readmits_sent: BTreeMap<OriginId, u64>,
    fetch: Option<Fetch>,
    /// Peers whose snapshot failed (timeout, link loss, mismatch) since adoption started.
    tried: BTreeSet<ServerId>,
    /// Asked first (the peer that delivered the conflicting event, or the "ahead" peer).
    prefer: Option<ServerId>,
    /// Last `SnapshotRequest.request_id` used; the first is 1.
    next_request_id: u64,
    /// Events the log rejected as contradicting its base (`BelowBase`, `BaseConflict`) since
    /// adoption started: re-entered into the next log with the old log's events. At most
    /// `replay_buffer_max_events` of them (see [`Rebase::reject`]).
    rejected: BTreeMap<(OriginId, u64), Event>,
    /// Monotonic time a snapshot was last served on each link (see [`Rebase::may_serve`]).
    served: BTreeMap<LinkId, u64>,
    /// Links whose last snapshot request was declined (see [`Rebase::decline_first`]). Not carried across a
    /// handover: the new process declines a link's next request first again, which costs its requester one timeout.
    #[serde(skip)]
    declined: BTreeSet<LinkId>,
}

impl Rebase {
    /// The Readmits to emit this tick, as `(origin, from_seq, to_seq)` in
    /// ascending origin order. The caller has checked phase, halt and that its own origin is
    /// open; this checks that `me` is the lowest reachable member whose current origin is open.
    ///
    /// `others` maps every other member to its current origin (if known); `contig` is
    /// `delivery.contig`.
    pub(crate) fn readmit_candidates(
        &self,
        me: OriginId,
        reachable: &BTreeSet<ServerId>,
        others: &BTreeMap<ServerId, Option<OriginId>>,
        log: &Log,
        contig: &BTreeMap<OriginId, u64>,
    ) -> Vec<(OriginId, u64, u64)> {
        let excluded = &log.state().excluded;
        let current = |s: ServerId| {
            if s == me.server {
                Some(me)
            } else {
                others.get(&s).copied().flatten()
            }
        };
        let lowest_open = reachable
            .iter()
            .copied()
            .find(|&s| current(s).is_none_or(|o| !excluded.contains_key(&o)));
        if lowest_open != Some(me.server) {
            return Vec::new();
        }
        excluded
            .keys()
            .copied()
            .filter_map(|x| {
                let present = reachable.contains(&x.server) || current(x.server) != Some(x);
                let hi = contig.get(&x).copied().unwrap_or(0);
                let horizon = log.readmit_horizon(x);
                let sent = self.readmits_sent.get(&x).copied().unwrap_or(0);
                (present && hi > horizon && hi > sent).then_some((x, horizon + 1, hi))
            })
            .collect()
    }

    /// Records an emitted `Readmit{origin, .., to_seq}`.
    pub(crate) fn readmit_sent(&mut self, origin: OriginId, to_seq: u64) {
        let sent = self.readmits_sent.entry(origin).or_insert(to_seq);
        *sent = (*sent).max(to_seq);
    }

    /// Starts a fresh adoption: forgets earlier failures and prefers `prefer`. A fetch already
    /// in flight is abandoned (its late chunks are ignored).
    pub(crate) fn start(&mut self, prefer: Option<ServerId>) {
        self.fetch = None;
        self.tried.clear();
        self.prefer = prefer;
    }

    /// Keeps an event the log rejected (see `rejected`), unless `cap` events are kept already:
    /// a peer flooding conflicting events while this node adopts cannot grow the set without
    /// bound. A dropped event is fetched again by gap repair once the new log is in. Returns
    /// whether the event is kept.
    pub(crate) fn reject(&mut self, e: Event, cap: u64) -> bool {
        let id = e.id();
        if !self.rejected.contains_key(&id) && self.rejected.len() as u64 >= cap {
            return false;
        }
        self.rejected.insert(id, e);
        true
    }

    /// The rejected events kept since adoption started, `(origin, seq)` order.
    pub(crate) fn rejected(&self) -> impl Iterator<Item = &Event> {
        self.rejected.values()
    }

    /// Every candidate was tried: the next round starts over.
    pub(crate) fn clear_tried(&mut self) {
        self.tried.clear();
    }

    pub(crate) fn in_flight(&self) -> bool {
        self.fetch.is_some()
    }

    /// The link of the fetch in flight.
    pub(crate) fn fetch_link(&self) -> Option<LinkId> {
        self.fetch.as_ref().map(|f| f.link)
    }

    /// The peer of the fetch in flight.
    pub(crate) fn fetch_peer(&self) -> Option<ServerId> {
        self.fetch.as_ref().map(|f| f.peer)
    }

    /// The peer to fetch from ("Peer choice"): among `candidates` (established
    /// links whose Hello said ready, ascending `LinkId`), the preferred peer first, then
    /// ascending `ServerId`, skipping peers already tried. `None` once every candidate was
    /// tried (the caller decides between a local rebuild and [`Rebase::clear_tried`]) or if
    /// there is no candidate. A peer with several links is asked on its lowest one.
    pub(crate) fn pick_peer(
        &mut self,
        candidates: &[(LinkId, ServerId)],
    ) -> Option<(LinkId, ServerId)> {
        let mut by_peer: BTreeMap<ServerId, LinkId> = BTreeMap::new();
        for &(link, peer) in candidates {
            by_peer.entry(peer).or_insert(link);
        }
        let untried = |p: &ServerId| !self.tried.contains(p);
        let peer = self
            .prefer
            .filter(|p| by_peer.contains_key(p) && untried(p))
            .or_else(|| by_peer.keys().copied().find(untried))?;
        Some((by_peer[&peer], peer))
    }

    /// Starts a fetch from `peer` on `link`; returns the request to send.
    pub(crate) fn begin(&mut self, link: LinkId, peer: ServerId) -> SnapshotRequest {
        self.next_request_id += 1;
        self.fetch = Some(Fetch {
            request_id: self.next_request_id,
            link,
            peer,
            data: Vec::new(),
            next_index: 0,
            total: None,
        });
        SnapshotRequest {
            request_id: self.next_request_id,
            blob: None,
        }
    }

    /// A chunk arrived on `link` (Load step 1): only chunks for the current request
    /// on its link count, and they must come in order with a consistent `total`.
    ///
    /// Bounds: a snapshot is at most `max_bytes` long. A first chunk whose
    /// `total` needs more (more than `ceil(max_bytes / SNAPSHOT_CHUNK_BYTES)` chunks, at least
    /// one) is `Bad` before anything is kept, and so is any chunk that would take the
    /// reassembled data over `max_bytes`.
    pub(crate) fn on_chunk(
        &mut self,
        link: LinkId,
        chunk: SnapshotChunk,
        max_bytes: u64,
    ) -> ChunkResult {
        let Some(f) = self.fetch.as_mut() else {
            return ChunkResult::Ignored;
        };
        if f.link != link || f.request_id != chunk.request_id {
            return ChunkResult::Ignored;
        }
        let total = *f.total.get_or_insert(chunk.total);
        if chunk.total != total || chunk.index != f.next_index || chunk.index >= total {
            return ChunkResult::Bad;
        }
        let max_chunks = max_bytes.div_ceil(SNAPSHOT_CHUNK_BYTES as u64).max(1);
        let size = (f.data.len() as u64).saturating_add(chunk.data.len() as u64);
        if u64::from(total) > max_chunks || size > max_bytes {
            return ChunkResult::Bad;
        }
        f.data.extend_from_slice(&chunk.data);
        f.next_index += 1;
        if f.next_index == total {
            ChunkResult::Complete(std::mem::take(&mut f.data))
        } else {
            ChunkResult::Partial
        }
    }

    /// The fetch in flight failed (timeout, link loss, mismatch): its peer is tried, and the
    /// fetch is dropped. Returns the peer.
    pub(crate) fn fail(&mut self) -> Option<ServerId> {
        let f = self.fetch.take()?;
        self.tried.insert(f.peer);
        Some(f.peer)
    }

    /// A new log was installed (adopted or rebuilt): the fetch, the adoption bookkeeping and
    /// the Readmits sent are cleared. The new log's horizons decide what is readmitted next; a
    /// `readmits_sent` entry from the old log could hold back a Readmit the new one needs.
    pub(crate) fn finish(&mut self) {
        self.fetch = None;
        self.tried.clear();
        self.prefer = None;
        self.rejected.clear();
        self.readmits_sent.clear();
    }

    /// Rate limit for serving snapshots (review): true, and recorded, unless a snapshot was
    /// served on `link` less than `min_gap_ns` before `now_ns`. One transfer per link per
    /// requester timeout: a requester asks again only after its `SnapshotTimeout`.
    pub(crate) fn may_serve(&mut self, link: LinkId, now_ns: u64, min_gap_ns: u64) -> bool {
        if self
            .served
            .get(&link)
            .is_some_and(|&at| now_ns.saturating_sub(at) < min_gap_ns)
        {
            return false;
        }
        self.served.insert(link, now_ns);
        true
    }

    /// Whether a snapshot request on `link` is declined by a node that should not serve one
    /// (`Log::judges_for_provider`): every other request on a link is. A declined requester times out and asks its
    /// other ready peers first; it comes back to this link only once every one of them failed or declined it too
    /// (such as the only peer of a two-node network), and that request is served rather than leaving it stranded.
    pub(crate) fn decline_first(&mut self, link: LinkId) -> bool {
        if self.declined.remove(&link) {
            return false;
        }
        self.declined.insert(link);
        true
    }

    /// The link is gone: its serving record is dropped.
    pub(crate) fn on_link_down(&mut self, link: LinkId) {
        self.served.remove(&link);
        self.declined.remove(&link);
    }
}

/// `SnapshotData` for `log` (Serve), split into chunks of at most
/// `SNAPSHOT_CHUNK_BYTES` (at least one chunk, `index` 0..total).
pub(crate) fn build_snapshot(
    log: &Log,
    request_id: u64,
    version: ProtocolVersion,
) -> Vec<SnapshotChunk> {
    let data = SnapshotData {
        base: log.base_state().clone(),
        base_frontier: log.base_frontier(),
        base_seq_vector: log.base_seq().clone(),
        base_fences: log.base_fences(),
        events: log.snapshot_events(),
        state_hash_at_end: log.hash(),
        blobs: log.blobs().cloned().collect(),
    };
    chunk(&data.encode_as(version), request_id, SNAPSHOT_CHUNK_BYTES)
}

/// Splits `bytes` into consecutive `size`-byte chunks (the last may be shorter; an empty input
/// gives one empty chunk).
pub(crate) fn chunk(bytes: &[u8], request_id: u64, size: usize) -> Vec<SnapshotChunk> {
    let pieces: Vec<&[u8]> = if bytes.is_empty() {
        vec![&[]]
    } else {
        bytes.chunks(size).collect()
    };
    let total = u32::try_from(pieces.len()).expect("snapshot chunk count fits in u32");
    pieces
        .into_iter()
        .zip(0..)
        .map(|(data, index)| SnapshotChunk {
            request_id,
            index,
            total,
            data: data.to_vec(),
        })
        .collect()
}

/// Loads a received snapshot (Load steps 2-4): decode, bulk load (which validates
/// the base, its network config chain included), hash check. The base and the loaded state must
/// carry `pinned`, the node's `NodeConfig::admin_key`, as their genesis `admin_root` (else the
/// snapshot comes from a network with another genesis) and a config chain rooted there, every
/// root of it, not only the first (`State::chain_rooted_at`): a peer cannot hand over a network
/// config the admin did not sign. The side states it carries are kept only for the Merges that
/// name them, and a Merge whose side state is not rooted there is inert (`apply_split::merge`).
/// And the loaded
/// state's config version must not be below `current_version` (the version of the config this
/// node holds, 0 for none): adoption never takes the network config back. The log follows the
/// branch of server `own`, as the provider's follows its own; with `provider` (the peer that served it),
/// it judges the snapshot's branch fences as the provider did (`Log::from_snapshot_for`), so it follows
/// the provider's branch. The base's rules version may be at most `max_rules` (`NodeConfig::runnable_max_rules`).
pub(crate) fn load_from(
    bytes: &[u8],
    version: ProtocolVersion,
    pinned: Option<[u8; 32]>,
    current_version: u64,
    own: ServerId,
    provider: Option<ServerId>,
    max_rules: u16,
) -> Result<Log, LoadFailure> {
    let data =
        SnapshotData::decode_as(bytes, version).map_err(|e| LoadFailure::Decode(e.to_string()))?;
    if !data.base.chain_rooted_at(pinned) {
        return Err(LoadFailure::UnpinnedNetwork);
    }
    let mut log = Log::from_snapshot_for(
        max_rules,
        data.base,
        data.base_frontier,
        data.base_seq_vector,
        data.base_fences,
        data.events,
        own,
        provider,
    )
    .map_err(LoadFailure::Load)?;
    for blob in data.blobs {
        log.provide_blob(blob);
    }
    if !log.state().chain_rooted_at(pinned) {
        return Err(LoadFailure::UnpinnedNetwork);
    }
    if network_version(log.state()) < current_version {
        return Err(LoadFailure::NetworkRollback);
    }
    if log.hash() == data.state_hash_at_end {
        Ok(log)
    } else {
        Err(LoadFailure::Hash)
    }
}

/// The base of a loaded snapshot, or right after the last Merge the log folded, kept for rule R
/// (`Node::rebuild_from_history`): the node holds no history below it, but it holds (placed, unplaced, aside or archived: compaction archives) every event since, until a fold
/// prunes some of them (`horizon` changes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RebuildBase {
    pub(crate) base: State,
    pub(crate) base_frontier: ircu3_core::hlc::Stamp,
    pub(crate) base_seq_vector: BTreeMap<OriginId, u64>,
    pub(crate) base_fences: Vec<Event>,
    /// `Log::follow` of the log it was taken from.
    pub(crate) follow: Option<ircu3_core::log::Follow>,
    /// `Log::horizon` of that log.
    pub(crate) horizon: BTreeMap<OriginId, u64>,
}

impl RebuildBase {
    /// `log`'s base as it is now.
    pub(crate) fn of(log: &Log) -> RebuildBase {
        RebuildBase {
            base: log.base_state().clone(),
            base_frontier: log.base_frontier(),
            base_seq_vector: log.base_seq().clone(),
            base_fences: log.base_fences(),
            follow: log.follow().cloned(),
            horizon: log.horizon(),
        }
    }
}

/// The version of `state.network`, 0 for none.
pub(crate) fn network_version(state: &State) -> u64 {
    state.network.as_ref().map_or(0, |c| c.version)
}

/// `state`'s network config chain verifies rooted at `pinned` (`netconfig::verify_chain_rooted`: every root carries
/// it, not only the first) and ends at `state.network`. A state with no chain and no config passes.
pub(crate) fn rooted_at(state: &State, pinned: Option<[u8; 32]>) -> bool {
    matches!(
        netconfig::verify_chain_rooted(&state.network_chain, pinned, state.rules_version),
        Ok(head) if head.as_ref() == state.network.as_ref()
    )
}

/// Re-entry (Load step 5): inserts every event of `old` (the old log's events plus
/// the own `created` list, any order, duplicates allowed) that `new` does not hold, in
/// `(origin, seq)` order.
///
/// Per origin only the events that extend `new`'s contiguous seq are inserted: the log assumes
/// contiguous per-origin delivery (`Log::contains` relies on it). An origin whose old events
/// have a gap above `new`'s coverage (its events were folded and dropped here, never archived)
/// stops at the gap; delivery re-requests the rest from peers, as for any lagging origin.
///
/// A `Merge` is the exception: it goes in behind a gap as well, as on receipt (`node/events.rs`: a Merge goes to the
/// log at once, whatever its origin's events before it). A node that joins by snapshot while the leader takes it in
/// with a growth checkpoint can hold that checkpoint without the leader's event before it (the Merge went to its log
/// ahead of the gap, and the snapshot it loaded was taken before both). Left out, the checkpoint was lost for good:
/// its cut subsumes the gap, so the event before it is never sent again once the checkpoint is final (every peer
/// pruned it), and the node, never taken in, was stranded outside the side and had to adopt a snapshot. What the
/// Merge subsumes counts as held from then on.
///
/// Any insert outcome other than placed, held, unplaced or duplicate fails the re-entry: the
/// snapshot contradicts events this node holds. On success, returns how many events were
/// skipped behind such a gap (the node counts them as `reentry_skipped`).
pub(crate) fn reenter(
    new: &mut Log,
    old: impl IntoIterator<Item = Event>,
) -> Result<u64, LoadFailure> {
    let old: BTreeMap<(OriginId, u64), Event> = old.into_iter().map(|e| (e.id(), e)).collect();
    let mut held = new.held_seq_vector();
    let mut skipped = 0;
    for ((origin, seq), e) in old {
        if new.contains(origin, seq) {
            continue;
        }
        let top = held.get(&origin).copied().unwrap_or(0);
        if seq <= top {
            // Covered by what a Merge re-entered earlier subsumes.
            continue;
        }
        let merge = matches!(e.payload, Payload::Merge { .. });
        if seq != top + 1 && !merge {
            skipped += 1;
            continue;
        }
        match new.insert(e) {
            InsertOutcome::Applied
            | InsertOutcome::Rewound { .. }
            | InsertOutcome::Held
            | InsertOutcome::Unplaced
            | InsertOutcome::Foreign => {
                if merge {
                    for (o, s) in new.held_seq_vector() {
                        let t = held.entry(o).or_insert(0);
                        *t = (*t).max(s);
                    }
                } else {
                    held.insert(origin, seq);
                }
            }
            InsertOutcome::Duplicate => {}
            outcome => return Err(LoadFailure::Reentry(origin, seq, outcome)),
        }
    }
    Ok(skipped)
}

/// [`load_from`] at the current protocol version, without a provider.
#[cfg(test)]
pub(crate) fn load(
    bytes: &[u8],
    pinned: Option<[u8; 32]>,
    current_version: u64,
    own: ServerId,
    max_rules: u16,
) -> Result<Log, LoadFailure> {
    load_from(
        bytes,
        ProtocolVersion::CURRENT,
        pinned,
        current_version,
        own,
        None,
        max_rules,
    )
}

#[cfg(test)]
mod tests {
    use ircu3_core::encoding::{decode, encode};
    use ircu3_core::event::Payload;
    use ircu3_core::hlc::Stamp;
    use ircu3_core::ids::Incarnation;
    use ircu3_core::rules;
    use ircu3_core::state::{InvalidState, State};

    use super::*;

    fn o(s: u32) -> OriginId {
        OriginId {
            server: ServerId(s),
            incarnation: Incarnation(1),
        }
    }

    fn ev(origin: OriginId, seq: u64, wall_ms: u64) -> Event {
        Event {
            origin,
            seq,
            stamp: Stamp {
                wall_ms,
                counter: 0,
                server: origin.server,
                incarnation: origin.incarnation,
            },
            session: None,
            payload: Payload::Probe { value: seq },
        }
    }

    fn exclude(by: OriginId, seq: u64, wall_ms: u64, target: OriginId, cutoff: u64) -> Event {
        Event {
            payload: Payload::Exclude {
                origin: target,
                cutoff_seq: cutoff,
                votes: 2,
                lowest_hub: ServerId(1),
            },
            ..ev(by, seq, wall_ms)
        }
    }

    fn readmit(
        by: OriginId,
        seq: u64,
        wall_ms: u64,
        target: OriginId,
        from: u64,
        to: u64,
    ) -> Event {
        Event {
            payload: Payload::Readmit {
                origin: target,
                from_seq: from,
                to_seq: to,
            },
            ..ev(by, seq, wall_ms)
        }
    }

    fn servers(ids: &[u32]) -> BTreeSet<ServerId> {
        ids.iter().copied().map(ServerId).collect()
    }

    /// Members 1..=4 with incarnation-1 origins, seen from `me`.
    fn others(me: u32) -> BTreeMap<ServerId, Option<OriginId>> {
        (1..=4)
            .filter(|&s| s != me)
            .map(|s| (ServerId(s), Some(o(s))))
            .collect()
    }

    /// hub2 excluded hub3 at cutoff 2; the log holds hub3's events 1..=`held`.
    fn excluded_log(held: u64) -> (Log, BTreeMap<OriginId, u64>) {
        let mut log = Log::new(State::new());
        log.insert(ev(o(2), 1, 10));
        log.insert(exclude(o(2), 2, 50, o(3), 2));
        for seq in 1..=held {
            log.insert(ev(o(3), seq, 20 + seq));
        }
        let contig = BTreeMap::from([(o(2), 2), (o(3), held)]);
        (log, contig)
    }

    // ---- Readmit emission ----

    #[test]
    fn readmit_covers_horizon_to_contig_from_the_lowest_open_member() {
        let (log, contig) = excluded_log(5);
        let r = Rebase::default();
        let all = servers(&[1, 2, 3, 4]);
        assert_eq!(
            r.readmit_candidates(o(1), &all, &others(1), &log, &contig),
            vec![(o(3), 3, 5)]
        );
        // hub2 is not the lowest reachable open member while hub1 is reachable.
        assert_eq!(
            r.readmit_candidates(o(2), &all, &others(2), &log, &contig),
            vec![]
        );
        // With hub1 gone, hub2 is.
        assert_eq!(
            r.readmit_candidates(o(2), &servers(&[2, 3, 4]), &others(2), &log, &contig),
            vec![(o(3), 3, 5)]
        );
    }

    #[test]
    fn excluded_members_are_skipped_when_choosing_the_emitter() {
        // hub1 itself is excluded (at cutoff 0) by hub2: hub2 is the lowest open member.
        let (mut log, mut contig) = excluded_log(5);
        log.insert(exclude(o(2), 3, 60, o(1), 0));
        contig.insert(o(2), 3);
        let r = Rebase::default();
        let all = servers(&[1, 2, 3, 4]);
        assert_eq!(
            r.readmit_candidates(o(1), &all, &others(1), &log, &contig),
            vec![]
        );
        // hub1's contig is 0 (nothing of hub1 to readmit); hub3 is readmitted by hub2.
        assert_eq!(
            r.readmit_candidates(o(2), &all, &others(2), &log, &contig),
            vec![(o(3), 3, 5)]
        );
    }

    #[test]
    fn readmit_needs_events_above_the_horizon_and_a_reachable_origin() {
        let r = Rebase::default();
        // Nothing above the cutoff held: nothing to readmit.
        let (log, contig) = excluded_log(2);
        let all = servers(&[1, 2, 3, 4]);
        assert_eq!(
            r.readmit_candidates(o(1), &all, &others(1), &log, &contig),
            vec![]
        );
        // hub3 unreachable: its current origin is not readmitted.
        let (log, contig) = excluded_log(5);
        assert_eq!(
            r.readmit_candidates(o(1), &servers(&[1, 2, 4]), &others(1), &log, &contig),
            vec![]
        );
        // An old incarnation is readmitted even though its server is unreachable.
        let mut others = others(1);
        others.insert(
            ServerId(3),
            Some(OriginId {
                incarnation: Incarnation(2),
                ..o(3)
            }),
        );
        assert_eq!(
            r.readmit_candidates(o(1), &servers(&[1, 2, 4]), &others, &log, &contig),
            vec![(o(3), 3, 5)]
        );
    }

    #[test]
    fn readmit_is_not_repeated_and_follows_new_events() {
        let (mut log, mut contig) = excluded_log(5);
        let mut r = Rebase::default();
        let all = servers(&[1, 2, 3, 4]);
        r.readmit_sent(o(3), 5);
        assert_eq!(
            r.readmit_candidates(o(1), &all, &others(1), &log, &contig),
            vec![],
            "already sent, not yet held"
        );
        // Once the Readmit is in the log the horizon covers it as well.
        log.insert(readmit(o(1), 1, 100, o(3), 3, 5));
        contig.insert(o(1), 1);
        assert_eq!(log.readmit_horizon(o(3)), 5);
        // hub3 creates two more: readmitted from the horizon.
        log.insert(ev(o(3), 6, 120));
        log.insert(ev(o(3), 7, 130));
        contig.insert(o(3), 7);
        assert_eq!(
            r.readmit_candidates(o(1), &all, &others(1), &log, &contig),
            vec![(o(3), 6, 7)]
        );
    }

    // ---- Peer choice and chunks ----

    fn cands(list: &[(u64, u32)]) -> Vec<(LinkId, ServerId)> {
        list.iter()
            .map(|&(l, s)| (LinkId(l), ServerId(s)))
            .collect()
    }

    #[test]
    fn peer_choice_prefers_then_ascends_then_wraps() {
        let mut r = Rebase::default();
        let c = cands(&[(1, 3), (2, 2), (5, 4), (7, 2)]);
        r.start(Some(ServerId(4)));
        assert_eq!(r.pick_peer(&c), Some((LinkId(5), ServerId(4))));
        r.begin(LinkId(5), ServerId(4));
        assert_eq!(r.fail(), Some(ServerId(4)));
        // Then ascending ServerId, on the peer's lowest link.
        assert_eq!(r.pick_peer(&c), Some((LinkId(2), ServerId(2))));
        r.begin(LinkId(2), ServerId(2));
        r.fail();
        assert_eq!(r.pick_peer(&c), Some((LinkId(1), ServerId(3))));
        r.begin(LinkId(1), ServerId(3));
        r.fail();
        // All tried: nothing, until the caller starts a new round (preferred first again).
        assert_eq!(r.pick_peer(&c), None);
        r.clear_tried();
        assert_eq!(r.pick_peer(&c), Some((LinkId(5), ServerId(4))));
        assert_eq!(r.pick_peer(&[]), None);
    }

    #[test]
    fn preferred_peer_without_a_ready_link_is_skipped() {
        let mut r = Rebase::default();
        r.start(Some(ServerId(9)));
        assert_eq!(
            r.pick_peer(&cands(&[(3, 3), (1, 2)])),
            Some((LinkId(1), ServerId(2)))
        );
    }

    #[test]
    fn request_ids_increase_per_fetch() {
        let mut r = Rebase::default();
        assert_eq!(r.begin(LinkId(1), ServerId(2)).request_id, 1);
        assert!(r.in_flight());
        assert_eq!(r.fetch_link(), Some(LinkId(1)));
        r.fail();
        assert!(!r.in_flight());
        assert_eq!(r.begin(LinkId(1), ServerId(2)).request_id, 2);
    }

    #[test]
    fn rejected_events_are_kept_until_the_next_log_is_adopted() {
        let mut r = Rebase::default();
        assert!(r.reject(ev(o(2), 3, 30), 10));
        assert!(r.reject(ev(o(1), 5, 10), 10));
        assert!(r.reject(ev(o(2), 3, 30), 10));
        let ids: Vec<(OriginId, u64)> = r.rejected().map(Event::id).collect();
        assert_eq!(ids, vec![(o(1), 5), (o(2), 3)]);
        r.finish();
        assert_eq!(r.rejected().count(), 0);
    }

    #[test]
    fn rejected_events_are_capped() {
        let mut r = Rebase::default();
        assert!(r.reject(ev(o(1), 1, 10), 2));
        assert!(r.reject(ev(o(1), 2, 20), 2));
        assert!(!r.reject(ev(o(1), 3, 30), 2), "over the cap: dropped");
        assert!(r.reject(ev(o(1), 2, 20), 2), "already kept: still kept");
        let ids: Vec<(OriginId, u64)> = r.rejected().map(Event::id).collect();
        assert_eq!(ids, vec![(o(1), 1), (o(1), 2)]);
    }

    #[test]
    fn log_swap_resets_readmits_sent() {
        let (log, contig) = excluded_log(5);
        let all = servers(&[1, 2, 3, 4]);
        let mut r = Rebase::default();
        r.readmit_sent(o(3), 5);
        assert_eq!(
            r.readmit_candidates(o(1), &all, &others(1), &log, &contig),
            vec![]
        );
        r.finish();
        assert_eq!(
            r.readmit_candidates(o(1), &all, &others(1), &log, &contig),
            vec![(o(3), 3, 5)]
        );
    }

    #[test]
    fn snapshots_are_served_at_most_once_per_link_per_interval() {
        let mut r = Rebase::default();
        assert!(r.may_serve(LinkId(1), 100, 50));
        assert!(!r.may_serve(LinkId(1), 149, 50), "still in flight");
        assert!(
            r.may_serve(LinkId(2), 149, 50),
            "other links are independent"
        );
        assert!(r.may_serve(LinkId(1), 150, 50));
        assert!(!r.may_serve(LinkId(1), 160, 50));
        r.on_link_down(LinkId(1));
        assert!(r.may_serve(LinkId(1), 160, 50), "a new link starts afresh");
    }

    #[test]
    fn every_other_request_on_a_link_is_declined() {
        let mut r = Rebase::default();
        assert!(r.decline_first(LinkId(1)));
        assert!(r.decline_first(LinkId(2)), "other links are independent");
        assert!(!r.decline_first(LinkId(1)), "the requester came back");
        assert!(
            r.decline_first(LinkId(1)),
            "a later fetch is declined first again"
        );
        r.on_link_down(LinkId(1));
        assert!(r.decline_first(LinkId(1)), "a new link starts afresh");
        assert!(!r.decline_first(LinkId(2)));
    }

    const MAX: u64 = crate::config::DEFAULT_MAX_SNAPSHOT_BYTES;

    fn piece(request_id: u64, index: u32, total: u32, data: &[u8]) -> SnapshotChunk {
        SnapshotChunk {
            request_id,
            index,
            total,
            data: data.to_vec(),
        }
    }

    #[test]
    fn chunks_are_reassembled_in_order_for_the_current_request_only() {
        let mut r = Rebase::default();
        assert_eq!(
            r.on_chunk(LinkId(1), piece(1, 0, 1, b"x"), MAX),
            ChunkResult::Ignored,
            "no fetch"
        );
        let req = r.begin(LinkId(1), ServerId(2)).request_id;
        assert_eq!(
            r.on_chunk(LinkId(2), piece(req, 0, 2, b"ab"), MAX),
            ChunkResult::Ignored,
            "other link"
        );
        assert_eq!(
            r.on_chunk(LinkId(1), piece(req + 7, 0, 2, b"ab"), MAX),
            ChunkResult::Ignored,
            "stale request"
        );
        assert_eq!(
            r.on_chunk(LinkId(1), piece(req, 0, 2, b"ab"), MAX),
            ChunkResult::Partial
        );
        assert_eq!(
            r.on_chunk(LinkId(1), piece(req, 1, 2, b"cd"), MAX),
            ChunkResult::Complete(b"abcd".to_vec())
        );
    }

    #[test]
    fn out_of_order_or_inconsistent_chunks_are_bad() {
        for (first, second) in [
            (piece(1, 0, 3, b"a"), piece(1, 2, 3, b"c")),
            (piece(1, 0, 3, b"a"), piece(1, 1, 4, b"b")),
            (piece(1, 1, 3, b"b"), piece(1, 0, 3, b"a")),
            (piece(1, 0, 0, b""), piece(1, 0, 0, b"")),
        ] {
            let mut r = Rebase::default();
            r.begin(LinkId(1), ServerId(2));
            let a = r.on_chunk(LinkId(1), first.clone(), MAX);
            let b = r.on_chunk(LinkId(1), second.clone(), MAX);
            assert!(
                a == ChunkResult::Bad || b == ChunkResult::Bad,
                "{first:?} {second:?}: {a:?} {b:?}"
            );
        }
    }

    // ---- Snapshot reassembly bounds ----

    #[test]
    fn total_beyond_the_snapshot_limit_is_rejected_at_the_first_chunk() {
        // Two full chunks fit at most.
        let max = 2 * SNAPSHOT_CHUNK_BYTES as u64;
        for (total, limit) in [(u32::MAX, max), (3, max), (u32::MAX, MAX)] {
            let mut r = Rebase::default();
            let req = r.begin(LinkId(1), ServerId(2)).request_id;
            assert_eq!(
                r.on_chunk(LinkId(1), piece(req, 0, total, b"a"), limit),
                ChunkResult::Bad,
                "total {total}, limit {limit}"
            );
        }
        let mut r = Rebase::default();
        let req = r.begin(LinkId(1), ServerId(2)).request_id;
        assert_eq!(
            r.on_chunk(LinkId(1), piece(req, 0, 2, b"a"), max),
            ChunkResult::Partial
        );
    }

    /// One full chunk plus `extra` bytes.
    fn limit(extra: u64) -> u64 {
        SNAPSHOT_CHUNK_BYTES as u64 + extra
    }

    #[test]
    fn accumulated_bytes_beyond_the_snapshot_limit_are_rejected() {
        let full = vec![7u8; SNAPSHOT_CHUNK_BYTES];
        let mut r = Rebase::default();
        let req = r.begin(LinkId(1), ServerId(2)).request_id;
        assert_eq!(
            r.on_chunk(LinkId(1), piece(req, 0, 2, &full), limit(2)),
            ChunkResult::Partial
        );
        assert_eq!(
            r.on_chunk(LinkId(1), piece(req, 1, 2, b"def"), limit(2)),
            ChunkResult::Bad
        );
        // A single chunk over the limit as well.
        let mut r = Rebase::default();
        let req = r.begin(LinkId(1), ServerId(2)).request_id;
        assert_eq!(
            r.on_chunk(LinkId(1), piece(req, 0, 1, b"abcdef"), 5),
            ChunkResult::Bad
        );
    }

    #[test]
    fn snapshot_exactly_at_the_limit_is_accepted() {
        let full = vec![7u8; SNAPSHOT_CHUNK_BYTES];
        let mut r = Rebase::default();
        let req = r.begin(LinkId(1), ServerId(2)).request_id;
        assert_eq!(
            r.on_chunk(LinkId(1), piece(req, 0, 2, &full), limit(3)),
            ChunkResult::Partial
        );
        let mut all = full.clone();
        all.extend_from_slice(b"def");
        assert_eq!(
            r.on_chunk(LinkId(1), piece(req, 1, 2, b"def"), limit(3)),
            ChunkResult::Complete(all)
        );
        let mut r = Rebase::default();
        let req = r.begin(LinkId(1), ServerId(2)).request_id;
        assert_eq!(
            r.on_chunk(LinkId(1), piece(req, 0, 1, b"abcde"), 5),
            ChunkResult::Complete(b"abcde".to_vec())
        );
        // An empty snapshot (one empty chunk) fits any limit.
        let mut r = Rebase::default();
        let req = r.begin(LinkId(1), ServerId(2)).request_id;
        assert_eq!(
            r.on_chunk(LinkId(1), piece(req, 0, 1, b""), 0),
            ChunkResult::Complete(Vec::new())
        );
    }

    #[test]
    fn chunking_splits_at_the_size_and_keeps_one_chunk_for_empty_data() {
        let bytes: Vec<u8> = (0..10u8).collect();
        let c = chunk(&bytes, 4, 4);
        assert_eq!(c.len(), 3);
        assert!(c.iter().all(|p| p.request_id == 4 && p.total == 3));
        assert_eq!(c.iter().map(|p| p.index).collect::<Vec<_>>(), vec![0, 1, 2]);
        assert_eq!(c[2].data, vec![8, 9]);
        assert_eq!(chunk(&[], 1, 4), vec![piece(1, 0, 1, b"")]);
    }

    // ---- Build, load, re-entry ----

    /// A log with probes from hub1..hub3, hub3 excluded by hub2 at 2 (hub3's 3..=4 unplaced), and
    /// half of it compacted (archived).
    fn rich_log() -> Log {
        let (mut log, _) = excluded_log(4);
        for seq in 1..=6 {
            log.insert(ev(o(1), seq, 10 * seq + 5));
        }
        log.insert(ev(o(2), 3, 70));
        log.compact(ev(o(1), 3, 35).stamp, true);
        assert!(log.base_fences_len() > 0 || log.base_frontier() < ev(o(2), 2, 50).stamp);
        log
    }

    fn reassemble(chunks: &[SnapshotChunk]) -> Vec<u8> {
        let mut r = Rebase::default();
        let req = r.begin(LinkId(1), ServerId(2)).request_id;
        let mut out = None;
        for c in chunks {
            let c = SnapshotChunk {
                request_id: req,
                ..c.clone()
            };
            match r.on_chunk(LinkId(1), c, MAX) {
                ChunkResult::Partial => {}
                ChunkResult::Complete(d) => out = Some(d),
                other => panic!("{other:?}"),
            }
        }
        out.expect("complete")
    }

    #[test]
    fn built_snapshot_loads_to_an_equal_log() {
        let log = rich_log();
        let chunks = build_snapshot(&log, 9, ProtocolVersion::CURRENT);
        assert!(chunks.iter().all(|c| c.request_id == 9));
        let loaded = load(
            &reassemble(&chunks),
            None,
            0,
            ServerId(1),
            rules::SUPPORTED_MAX_RULES,
        )
        .expect("load");
        assert_eq!(loaded.hash(), log.hash());
        assert_eq!(loaded.base_frontier(), log.base_frontier());
        assert_eq!(loaded.held_seq_vector(), log.held_seq_vector());
        assert_eq!(loaded.unplaced_counts(), log.unplaced_counts());
        assert_eq!(loaded.effective_cutoff(o(3)), Some(2));
        assert_eq!(loaded.base_fences(), log.base_fences());
    }

    #[test]
    fn snapshot_over_the_frame_cap_is_chunked_and_reassembled() {
        let mut log = Log::new(State::new());
        // Probes with 10-byte values: about 24 bytes each, well over 1 MiB in all.
        for seq in 1..=60_000 {
            log.insert(Event {
                payload: Payload::Probe {
                    value: u64::MAX - seq,
                },
                ..ev(o(1), seq, seq)
            });
        }
        let chunks = build_snapshot(&log, 1, ProtocolVersion::CURRENT);
        assert!(chunks.len() >= 2, "{}", chunks.len());
        for c in &chunks {
            assert!(c.data.len() <= SNAPSHOT_CHUNK_BYTES);
            let f = crate::frame::Frame::Snapshot(c.clone()).encode();
            assert!(f.len() - 4 <= crate::frame::MAX_FRAME_LEN as usize);
        }
        let loaded = load(
            &reassemble(&chunks),
            None,
            0,
            ServerId(1),
            rules::SUPPORTED_MAX_RULES,
        )
        .expect("load");
        assert_eq!(loaded.hash(), log.hash());
        assert_eq!(loaded.uncompacted_len(), 60_000);
    }

    #[test]
    fn corrupted_snapshots_fail_to_load() {
        let log = rich_log();
        let bytes = reassemble(&build_snapshot(&log, 1, ProtocolVersion::CURRENT));
        // Truncated: not decodable.
        assert!(matches!(
            load(
                &bytes[..bytes.len() / 2],
                None,
                0,
                ServerId(1),
                rules::SUPPORTED_MAX_RULES
            ),
            Err(LoadFailure::Decode(_))
        ));
        // A wrong end hash.
        let mut data: SnapshotData = decode(&bytes).expect("decode");
        data.state_hash_at_end[0] ^= 1;
        assert_eq!(
            load(
                &encode(&data),
                None,
                0,
                ServerId(1),
                rules::SUPPORTED_MAX_RULES
            ),
            Err(LoadFailure::Hash)
        );
        // Events that do not reproduce the state.
        let mut data: SnapshotData = decode(&bytes).expect("decode");
        data.events.remove(0);
        assert_eq!(
            load(
                &encode(&data),
                None,
                0,
                ServerId(1),
                rules::SUPPORTED_MAX_RULES
            ),
            Err(LoadFailure::Hash)
        );
        // A non-fence in base_fences.
        let mut data: SnapshotData = decode(&bytes).expect("decode");
        data.base_fences.push(ev(o(4), 1, 1));
        assert!(matches!(
            load(
                &encode(&data),
                None,
                0,
                ServerId(1),
                rules::SUPPORTED_MAX_RULES
            ),
            Err(LoadFailure::Load(LoadError::NotFence(_)))
        ));
    }

    /// A snapshot of a network at unreleased rules (here one past the released maximum) loads only up to the node's
    /// runnable maximum (`NodeConfig::runnable_max_rules`, raised by the test-only `allow_unreleased_rules`); one at
    /// released rules loads without it.
    #[test]
    fn a_snapshot_at_unreleased_rules_loads_only_when_allowed() {
        let unreleased = rules::SUPPORTED_MAX_RULES + 1;
        let mut log = Log::new(State::new());
        log.insert(ev(o(1), 1, 10));
        let bytes = reassemble(&build_snapshot(&log, 1, ProtocolVersion::CURRENT));
        let loaded =
            load(&bytes, None, 0, ServerId(1), rules::SUPPORTED_MAX_RULES).expect("released");
        assert_eq!(loaded.state().rules_version, rules::INITIAL_RULES);
        let mut base = State::new();
        base.rules_version = unreleased;
        let mut log = Log::from_snapshot_up_to(
            unreleased,
            base,
            Stamp::ZERO,
            BTreeMap::new(),
            Vec::new(),
            Vec::new(),
        )
        .expect("unreleased base");
        log.insert(ev(o(1), 1, 10));
        let bytes = reassemble(&build_snapshot(&log, 1, ProtocolVersion::CURRENT));
        assert_eq!(
            load(&bytes, None, 0, ServerId(1), rules::SUPPORTED_MAX_RULES),
            Err(LoadFailure::Load(LoadError::InvalidBase(
                InvalidState::RulesVersion
            )))
        );
        let loaded = load(&bytes, None, 0, ServerId(1), unreleased).expect("allowed");
        assert_eq!(loaded.hash(), log.hash());
        assert_eq!(loaded.state().rules_version, unreleased);
    }

    #[test]
    fn reentry_inserts_missing_events_contiguously() {
        let mut new = Log::new(State::new());
        new.insert(ev(o(1), 1, 10));
        let old = vec![
            ev(o(1), 1, 10),
            ev(o(1), 2, 20),
            // A gap for hub2: 1 is missing, so 2..=3 cannot be inserted yet.
            ev(o(2), 2, 30),
            ev(o(2), 3, 40),
            ev(o(3), 1, 15),
            ev(o(3), 2, 25),
            ev(o(1), 2, 20),
        ];
        // hub2's 2..=3 are skipped behind the gap.
        assert_eq!(reenter(&mut new, old), Ok(2));
        assert_eq!(
            new.held_seq_vector(),
            BTreeMap::from([(o(1), 2), (o(3), 2)])
        );
        let mut twin = Log::new(State::new());
        for e in [
            ev(o(1), 1, 10),
            ev(o(3), 1, 15),
            ev(o(1), 2, 20),
            ev(o(3), 2, 25),
        ] {
            twin.insert(e);
        }
        assert_eq!(new.hash(), twin.hash());
    }

    /// A Merge goes in behind its origin's gap, as on receipt; the origin's other events after the gap still wait.
    #[test]
    fn reentry_takes_a_merge_in_behind_a_gap() {
        let mut new = Log::new(State::new());
        new.insert(ev(o(1), 1, 10));
        let mut merge = ev(o(1), 3, 30);
        merge.payload = Payload::Merge { sides: Vec::new() };
        // hub1's 2 is missing: its Merge at 3 goes in, its 4 is skipped behind the gap.
        let old = vec![ev(o(1), 4, 40), merge];
        assert_eq!(reenter(&mut new, old), Ok(1));
        assert!(new.contains(o(1), 3));
        assert!(!new.contains(o(1), 2));
        assert!(!new.contains(o(1), 4));
    }

    #[test]
    fn reentry_of_excluded_era_events_leaves_them_unplaced() {
        let (mut new, _) = excluded_log(2);
        reenter(&mut new, (1..=5).map(|s| ev(o(3), s, 20 + s))).expect("reenter");
        assert_eq!(new.unplaced_counts(), BTreeMap::from([(o(3), 3)]));
    }

    #[test]
    fn reentry_below_the_base_fails() {
        let mut new = Log::new(State::new());
        for seq in 1..=3 {
            new.insert(ev(o(1), seq, 10 * seq));
        }
        new.compact(ev(o(1), 3, 30).stamp, false);
        // hub2's event 1 is stamped below the adopted base: it contradicts the base.
        let err = reenter(&mut new, vec![ev(o(2), 1, 5)]).expect_err("below base");
        assert_eq!(err, LoadFailure::Reentry(o(2), 1, InsertOutcome::BelowBase));
    }
}
