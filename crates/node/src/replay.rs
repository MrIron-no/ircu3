//! Replay on link-up: exchange events the peer lacks according to `Hello.seq_vector`, and serve
//! `ReplayRequest`s.
//!
//! Both functions read only the core `Log` (placed, unplaced and archived events, via
//! `Log::get`) and return events in the order they must be sent: `missing_for_peer` by
//! `(stamp, origin, seq)`, `serve` by seq. Only `node.rs` turns them into `Send` outputs.
//!
//! A relink is a replay, never a reburst: `missing_for_peer` starts every origin right after the
//! peer's contiguous seq, so nothing the peer reported holding is sent again.

use std::collections::BTreeMap;

use ircu3_core::event::Event;
use ircu3_core::ids::OriginId;
use ircu3_core::log::Log;

use crate::frame::ReplayRequest;

/// Most events one `ReplayRequest` is answered with. The range is peer-controlled; the cap bounds
/// the work and the output of a single request. A requester asking for more gets the first
/// `MAX_REPLAY_BATCH` events; its want stays open (its contig is still below `upto`) and its
/// `GapRetry` re-requests the rest from its new contig.
pub(crate) const MAX_REPLAY_BATCH: u64 = 10_000;

/// Every event this node holds that the peer lacks: for each origin in `mine` with
/// `mine[o] > theirs[o]` (0 if absent), the events `theirs[o] + 1 ..= mine[o]`, all sorted by
/// `(stamp, origin, seq)`. Each origin's events stay in seq order, since an
/// origin's stamps increase with seq (H1), and a joining peer receives the whole history roughly
/// in key order, so its log appends instead of rewinding on every event.
///
/// `mine` is this node's contiguous seq vector, `theirs` the peer's `Hello.seq_vector`. Origins
/// of older incarnations are included like any other. An origin stops at its first event the
/// log can no longer serve (compacted without archive): sending later events would leave a gap
/// at the peer that nobody can fill.
///
/// No cross-branch replay: `limit(o)` is the highest seq of `o` the peer may get
/// (`None`: no limit). The node passes the foreign limits of its own branch for a peer on it, and
/// for a peer of another branch only that branch's own origins.
pub(crate) fn missing_for_peer(
    log: &Log,
    mine: &BTreeMap<OriginId, u64>,
    theirs: &BTreeMap<OriginId, u64>,
    limit: impl Fn(OriginId) -> Option<u64>,
) -> Vec<Event> {
    let mut out = Vec::new();
    for (&origin, &top) in mine {
        let top = limit(origin).map_or(top, |l| top.min(l));
        let from = theirs.get(&origin).copied().unwrap_or(0).saturating_add(1);
        // When this stops short because the events were pruned, the peer detects that it is
        // behind from `Hello.pruned` and adopts a snapshot.
        out.extend(servable(log, origin, from, top));
    }
    out.sort_by_key(|e| (e.stamp, e.origin, e.seq));
    out
}

/// Answers a peer's `ReplayRequest`: the events `from_seq ..= min(to_seq, contig)` of
/// `req.origin`, in seq order, at most `MAX_REPLAY_BATCH` of them, stopping at the first event
/// the log can no longer serve. `contig` is this node's contiguous seq for `req.origin`.
///
/// The range is peer-controlled: a `to_seq` far beyond `contig` (up to `u64::MAX`) is clamped,
/// a `from_seq` of 0 is treated as 1, and an empty or inverted range yields nothing. The work is
/// bounded by the batch cap, never by the requested range.
pub(crate) fn serve(log: &Log, req: &ReplayRequest, contig: u64) -> Vec<Event> {
    let to = req.to_seq.min(contig);
    // A request for compacted (pruned) events gets nothing here; the requester learns that it
    // is behind from the `Hello.pruned` of its next link to us and adopts a snapshot (§7.6).
    servable(log, req.origin, req.from_seq.max(1), to)
        .take(usize::try_from(MAX_REPLAY_BATCH).unwrap_or(usize::MAX))
        .collect()
}

/// `origin`'s events `from ..= to` in seq order, up to the first one `log` cannot serve. Lazy:
/// a huge range costs only what is actually held.
fn servable(log: &Log, origin: OriginId, from: u64, to: u64) -> impl Iterator<Item = Event> + '_ {
    (from..=to).map_while(move |seq| log.get(origin, seq).cloned())
}

#[cfg(test)]
mod tests {
    use ircu3_core::event::Payload;
    use ircu3_core::hlc::Stamp;
    use ircu3_core::ids::{Incarnation, ServerId};
    use ircu3_core::state::State;

    use super::*;

    fn o(s: u32) -> OriginId {
        OriginId {
            server: ServerId(s),
            incarnation: Incarnation(1),
        }
    }

    fn ev(origin: OriginId, seq: u64) -> Event {
        Event {
            origin,
            seq,
            stamp: Stamp {
                wall_ms: 1_000 + seq,
                counter: 0,
                server: origin.server,
                incarnation: origin.incarnation,
            },
            session: None,
            payload: Payload::Probe { value: seq },
        }
    }

    /// A log holding `origin`'s seqs `1..=n` for every `(origin, n)`.
    fn log_with(held: &[(OriginId, u64)]) -> Log {
        let mut log = Log::new(State::new());
        for &(origin, n) in held {
            for seq in 1..=n {
                log.insert(ev(origin, seq));
            }
        }
        log
    }

    fn ids(events: &[Event]) -> Vec<(OriginId, u64)> {
        events.iter().map(|e| (e.origin, e.seq)).collect()
    }

    fn req(origin: OriginId, from_seq: u64, to_seq: u64) -> ReplayRequest {
        ReplayRequest {
            origin,
            from_seq,
            to_seq,
        }
    }

    #[test]
    fn relink_stops_each_origin_at_its_limit() {
        let log = log_with(&[(o(1), 5), (o(2), 3), (o(3), 2)]);
        let mine = log.held_seq_vector();
        // o1 is limited to 4, o3 to nothing (another branch's foreign range).
        let limit = |x: OriginId| match x.server.0 {
            1 => Some(4),
            3 => Some(0),
            _ => None,
        };
        assert_eq!(
            ids(&missing_for_peer(
                &log,
                &mine,
                &BTreeMap::from([(o(1), 2)]),
                limit
            )),
            vec![(o(2), 1), (o(2), 2), (o(1), 3), (o(2), 3), (o(1), 4)]
        );
    }

    #[test]
    fn relink_sends_only_missing_events() {
        let log = log_with(&[(o(1), 5), (o(2), 3), (o(3), 2)]);
        let mine = log.held_seq_vector();
        // The peer holds o1 up to 3, all of o2, nothing of o3, and an origin we never saw.
        let theirs = BTreeMap::from([(o(1), 3), (o(2), 3), (o(9), 4)]);
        assert_eq!(
            ids(&missing_for_peer(&log, &mine, &theirs, |_| None)),
            vec![(o(3), 1), (o(3), 2), (o(1), 4), (o(1), 5)]
        );
    }

    #[test]
    fn replay_is_stamp_ordered() {
        // Design §7.10.10: sorted by (stamp, origin, seq), so a joining node appends instead of
        // rewinding; each origin's events stay in seq order (stamps increase with seq).
        let mut log = Log::new(State::new());
        for (s, seq, wall) in [(1, 1, 50), (1, 2, 60), (2, 1, 10), (2, 2, 55), (3, 1, 50)] {
            log.insert(Event {
                stamp: Stamp {
                    wall_ms: wall,
                    ..ev(o(s), seq).stamp
                },
                ..ev(o(s), seq)
            });
        }
        let mine = log.held_seq_vector();
        assert_eq!(
            ids(&missing_for_peer(&log, &mine, &BTreeMap::new(), |_| None)),
            vec![(o(2), 1), (o(1), 1), (o(3), 1), (o(2), 2), (o(1), 2)]
        );
    }

    #[test]
    fn peer_holding_everything_gets_nothing() {
        let log = log_with(&[(o(1), 5), (o(2), 3)]);
        let mine = log.held_seq_vector();
        assert!(missing_for_peer(&log, &mine, &mine, |_| None).is_empty());
        // Ahead of us on some origin: still nothing for that origin.
        let ahead = BTreeMap::from([(o(1), 9), (o(2), 3)]);
        assert!(missing_for_peer(&log, &mine, &ahead, |_| None).is_empty());
    }

    #[test]
    fn empty_peer_gets_everything_in_stamp_order() {
        let log = log_with(&[(o(2), 2), (o(1), 3)]);
        let mine = log.held_seq_vector();
        // Equal wall clocks: the stamp's server breaks the tie.
        assert_eq!(
            ids(&missing_for_peer(&log, &mine, &BTreeMap::new(), |_| None)),
            vec![(o(1), 1), (o(2), 1), (o(1), 2), (o(2), 2), (o(1), 3)]
        );
    }

    #[test]
    fn older_incarnations_are_replayed_too() {
        let old = o(1);
        let new = OriginId {
            incarnation: Incarnation(2),
            ..o(1)
        };
        let log = log_with(&[(old, 2), (new, 1)]);
        let mine = log.held_seq_vector();
        let theirs = BTreeMap::from([(new, 1)]);
        assert_eq!(
            ids(&missing_for_peer(&log, &mine, &theirs, |_| None)),
            vec![(old, 1), (old, 2)]
        );
    }

    #[test]
    fn missing_stops_at_first_unservable_event() {
        let mut log = log_with(&[(o(1), 4)]);
        // `mine` claims more than the log can serve (e.g. compacted without archive).
        let mine = BTreeMap::from([(o(1), 6)]);
        assert_eq!(
            ids(&missing_for_peer(
                &log,
                &mine,
                &BTreeMap::from([(o(1), 2)]),
                |_| None
            )),
            vec![(o(1), 3), (o(1), 4)]
        );
        // Compacting everything without archive leaves nothing servable.
        log.compact(ev(o(1), 4).stamp, false);
        assert!(log.contains(o(1), 1));
        assert!(missing_for_peer(&log, &mine, &BTreeMap::new(), |_| None).is_empty());
    }

    #[test]
    fn archived_events_are_replayed() {
        let mut log = log_with(&[(o(1), 4)]);
        log.compact(ev(o(1), 2).stamp, true);
        assert_eq!(log.archive_len(), 2);
        let mine = log.held_seq_vector();
        assert_eq!(
            ids(&missing_for_peer(&log, &mine, &BTreeMap::new(), |_| None)),
            vec![(o(1), 1), (o(1), 2), (o(1), 3), (o(1), 4)]
        );
        assert_eq!(
            ids(&serve(&log, &req(o(1), 2, 3), 4)),
            vec![(o(1), 2), (o(1), 3)]
        );
    }

    #[test]
    fn replay_request_served_in_seq_order() {
        let log = log_with(&[(o(1), 6), (o(2), 6)]);
        assert_eq!(
            ids(&serve(&log, &req(o(2), 2, 5), 6)),
            vec![(o(2), 2), (o(2), 3), (o(2), 4), (o(2), 5)]
        );
    }

    #[test]
    fn replay_request_range_clamped_to_contig() {
        let log = log_with(&[(o(1), 6)]);
        // The log holds 6, but only 4 count as contiguous for the caller.
        assert_eq!(
            ids(&serve(&log, &req(o(1), 3, 6), 4)),
            vec![(o(1), 3), (o(1), 4)]
        );
        // from_seq 0 is treated as 1.
        assert_eq!(ids(&serve(&log, &req(o(1), 0, 2), 6)).len(), 2);
    }

    #[test]
    fn replay_request_empty_and_inverted_ranges_yield_nothing() {
        let log = log_with(&[(o(1), 6)]);
        assert!(serve(&log, &req(o(1), 5, 4), 6).is_empty());
        assert!(serve(&log, &req(o(1), 7, 9), 6).is_empty());
        assert!(serve(&log, &req(o(1), 1, 3), 0).is_empty());
        assert!(
            serve(&log, &req(o(2), 1, 3), 6).is_empty(),
            "unknown origin"
        );
        assert!(serve(&log, &req(o(1), u64::MAX, u64::MAX), u64::MAX).is_empty());
    }

    #[test]
    fn huge_to_seq_is_clamped_without_looping() {
        let log = log_with(&[(o(1), 3)]);
        assert_eq!(ids(&serve(&log, &req(o(1), 1, u64::MAX), 3)).len(), 3);
        // Even if `contig` overstated what the log holds, iteration stops at the first gap
        // instead of walking to u64::MAX.
        assert_eq!(
            ids(&serve(&log, &req(o(1), 2, u64::MAX), u64::MAX)),
            vec![(o(1), 2), (o(1), 3)]
        );
        assert_eq!(
            ids(&missing_for_peer(
                &log,
                &BTreeMap::from([(o(1), u64::MAX)]),
                &BTreeMap::from([(o(1), u64::MAX - 1)]),
                |_| None,
            )),
            vec![]
        );
        // A peer claiming u64::MAX does not overflow.
        assert!(
            missing_for_peer(
                &log,
                &log.held_seq_vector(),
                &BTreeMap::from([(o(1), u64::MAX)]),
                |_| None,
            )
            .is_empty()
        );
    }

    #[test]
    fn replay_request_batch_is_capped() {
        let n = MAX_REPLAY_BATCH + 5;
        let log = log_with(&[(o(1), n)]);
        let first = serve(&log, &req(o(1), 1, u64::MAX), n);
        assert_eq!(first.len() as u64, MAX_REPLAY_BATCH);
        assert_eq!(first.first().map(|e| e.seq), Some(1));
        assert_eq!(first.last().map(|e| e.seq), Some(MAX_REPLAY_BATCH));
        // The follow-up request from the requester's new contig gets the rest.
        let rest = serve(&log, &req(o(1), MAX_REPLAY_BATCH + 1, u64::MAX), n);
        assert_eq!(rest.len(), 5);
    }
}
