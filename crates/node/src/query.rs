//! Remote query bookkeeping: the bounded seen-set that deduplicates flooded query and reply
//! frames, and this node's own queries awaiting an answer. Pure data; `node/query.rs` routes the frames.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use ircu3_core::ids::{OriginId, ServerId};
use serde::{Deserialize, Serialize};

use crate::io::{MAX_PENDING_QUERIES, MAX_QUERY_SEEN, QUERY_EXPIRY_MS, RequestId};

/// What a flooded query or reply frame is deduplicated by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SeenKey {
    /// Query `id` of `origin`.
    Query { origin: OriginId, id: RequestId },
    /// `origin`'s answer to query `id` of `to` (two queriers may use the same id).
    Reply {
        origin: OriginId,
        to: OriginId,
        id: RequestId,
    },
}

/// Why an own query cannot be added.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingError {
    Duplicate,
    Full,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Queries {
    /// Seen keys with their (monotonic) arrival, oldest first; arrivals never decrease.
    order: VecDeque<(u64, SeenKey)>,
    /// The keys of `order`.
    seen: BTreeSet<SeenKey>,
    /// Own queries awaiting an answer: id → monotonic send time.
    pending: BTreeMap<RequestId, u64>,
    /// The server each own query was sent to: only its answer is taken. A pending
    /// query restored from a build without this map has no entry and takes any answer, as before.
    #[serde(default)]
    targets: BTreeMap<RequestId, ServerId>,
}

fn expiry_ns() -> u64 {
    QUERY_EXPIRY_MS * 1_000_000
}

impl Queries {
    /// Records `key` as seen at `now_ns`; false if it was seen already (within `QUERY_EXPIRY_MS`). At
    /// `MAX_QUERY_SEEN` entries the oldest is forgotten first.
    pub fn see(&mut self, key: SeenKey, now_ns: u64) -> bool {
        self.forget_expired(now_ns);
        if self.seen.contains(&key) {
            return false;
        }
        while self.order.len() >= MAX_QUERY_SEEN {
            if let Some((_, old)) = self.order.pop_front() {
                self.seen.remove(&old);
            }
        }
        self.order.push_back((now_ns, key));
        self.seen.insert(key);
        true
    }

    /// Number of keys in the seen-set.
    pub fn seen_len(&self) -> usize {
        self.seen.len()
    }

    /// Adds own query `id` to the server `to`, sent at `now_ns`.
    pub fn add_pending(
        &mut self,
        id: RequestId,
        to: ServerId,
        now_ns: u64,
    ) -> Result<(), PendingError> {
        if self.pending.contains_key(&id) {
            return Err(PendingError::Duplicate);
        }
        if self.pending.len() >= MAX_PENDING_QUERIES {
            return Err(PendingError::Full);
        }
        self.pending.insert(id, now_ns);
        self.targets.insert(id, to);
        Ok(())
    }

    /// Ends own query `id` with the answer of server `from`; false if it is not pending (never sent, answered, or
    /// timed out) or was sent to another server (the query stays pending).
    pub fn answer(&mut self, id: RequestId, from: ServerId) -> bool {
        if !self.pending.contains_key(&id) || self.targets.get(&id).is_some_and(|to| *to != from) {
            return false;
        }
        self.targets.remove(&id);
        self.pending.remove(&id).is_some()
    }

    /// Forgets the seen keys and ends the own queries that are `QUERY_EXPIRY_MS` old at `now_ns`; the ids of the
    /// queries that timed out, ascending.
    pub fn expire(&mut self, now_ns: u64) -> Vec<RequestId> {
        self.forget_expired(now_ns);
        let timed_out: Vec<RequestId> = self
            .pending
            .iter()
            .filter(|&(_, &sent)| now_ns.saturating_sub(sent) >= expiry_ns())
            .map(|(&id, _)| id)
            .collect();
        for id in &timed_out {
            self.pending.remove(id);
            self.targets.remove(id);
        }
        timed_out
    }

    fn forget_expired(&mut self, now_ns: u64) {
        while let Some(&(at, key)) = self.order.front() {
            if now_ns.saturating_sub(at) < expiry_ns() {
                break;
            }
            self.order.pop_front();
            self.seen.remove(&key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ircu3_core::ids::{Incarnation, ServerId};

    const MS: u64 = 1_000_000;

    fn origin(s: u32) -> OriginId {
        OriginId {
            server: ServerId(s),
            incarnation: Incarnation(7),
        }
    }

    fn q(s: u32, id: u64) -> SeenKey {
        SeenKey::Query {
            origin: origin(s),
            id: RequestId(id),
        }
    }

    #[test]
    fn a_key_is_new_once_until_it_expires() {
        let mut qs = Queries::default();
        assert!(qs.see(q(1, 1), 0));
        assert!(!qs.see(q(1, 1), 5 * MS));
        assert!(!qs.see(q(1, 1), (QUERY_EXPIRY_MS - 1) * MS));
        // Another origin, or a reply with the same id, is another key.
        assert!(qs.see(q(2, 1), MS));
        let reply = SeenKey::Reply {
            origin: origin(2),
            to: origin(1),
            id: RequestId(1),
        };
        assert!(qs.see(reply, MS));
        let other_querier = SeenKey::Reply {
            origin: origin(2),
            to: origin(3),
            id: RequestId(1),
        };
        assert!(qs.see(other_querier, MS));
        // Forgotten 10 s after it was first seen.
        assert!(qs.see(q(1, 1), QUERY_EXPIRY_MS * MS));
    }

    #[test]
    fn the_seen_set_is_bounded_and_forgets_the_oldest() {
        let mut qs = Queries::default();
        for id in 0..MAX_QUERY_SEEN as u64 + 10 {
            assert!(qs.see(q(1, id), 0));
        }
        assert_eq!(qs.seen_len(), MAX_QUERY_SEEN);
        // The ten oldest are forgotten, the rest still dedupe.
        assert!(qs.see(q(1, 0), 0));
        assert!(!qs.see(q(1, 20), 0));
        assert_eq!(qs.seen_len(), MAX_QUERY_SEEN);
    }

    #[test]
    fn expire_forgets_seen_keys() {
        let mut qs = Queries::default();
        qs.see(q(1, 1), 0);
        qs.see(q(1, 2), 3_000 * MS);
        assert_eq!(qs.expire(QUERY_EXPIRY_MS * MS), Vec::<RequestId>::new());
        assert_eq!(qs.seen_len(), 1);
        qs.expire(13_000 * MS);
        assert_eq!(qs.seen_len(), 0);
    }

    #[test]
    fn pending_queries_are_answered_once_or_time_out() {
        let mut qs = Queries::default();
        assert_eq!(qs.add_pending(RequestId(1), ServerId(2), 0), Ok(()));
        assert_eq!(
            qs.add_pending(RequestId(1), ServerId(2), 0),
            Err(PendingError::Duplicate)
        );
        assert_eq!(
            qs.add_pending(RequestId(2), ServerId(2), 2_000 * MS),
            Ok(())
        );
        assert!(qs.answer(RequestId(2), ServerId(2)));
        assert!(
            !qs.answer(RequestId(2), ServerId(2)),
            "one answer per query"
        );
        assert_eq!(
            qs.add_pending(RequestId(3), ServerId(2), 1_000 * MS),
            Ok(())
        );
        assert_eq!(qs.expire((QUERY_EXPIRY_MS - 1) * MS), vec![]);
        assert_eq!(qs.expire(QUERY_EXPIRY_MS * MS), vec![RequestId(1)]);
        assert_eq!(qs.expire(11_000 * MS), vec![RequestId(3)]);
        assert!(
            !qs.answer(RequestId(3), ServerId(2)),
            "a late answer finds nothing"
        );
    }

    #[test]
    fn pending_queries_are_bounded() {
        let mut qs = Queries::default();
        for id in 0..MAX_PENDING_QUERIES as u64 {
            assert_eq!(qs.add_pending(RequestId(id), ServerId(2), 0), Ok(()));
        }
        assert_eq!(
            qs.add_pending(RequestId(u64::MAX), ServerId(2), 0),
            Err(PendingError::Full)
        );
        assert!(qs.answer(RequestId(0), ServerId(2)));
        assert_eq!(qs.add_pending(RequestId(u64::MAX), ServerId(2), 0), Ok(()));
    }
}
