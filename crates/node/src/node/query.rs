//! Remote queries: opaque query and reply frames (kinds 10 and 11), flooded hop by hop with a
//! TTL of the member count and deduplicated by a bounded seen-set (`query.rs`). Nothing of them is stored in the log;
//! a query or reply lost to a partition is simply gone, and the querier's `Output::QueryTimeout` says so.

use ircu3_core::ids::{OriginId, ServerId};

use super::Node;
use crate::frame::{Frame, QueryFrame, QueryReplyFrame};
use crate::io::{LinkId, MAX_QUERY_PAYLOAD_BYTES, Output, RequestId};
use crate::query::{PendingError, SeenKey};

impl Node {
    /// The TTL a new query or reply starts with: the member count (a path never has more hops).
    fn query_ttl(&self) -> u16 {
        u16::try_from(self.network.members.len()).unwrap_or(u16::MAX)
    }

    /// `Input::Query`: refused (see `Input::Query`) or sent, and pending until answered or timed out.
    pub(super) fn on_query_input(&mut self, id: RequestId, to: ServerId, payload: Vec<u8>) {
        let refuse = |node: &mut Node, reason: &str| {
            node.out.push(Output::Refused {
                request: id,
                reason: reason.to_string(),
            });
        };
        if payload.len() > MAX_QUERY_PAYLOAD_BYTES {
            return refuse(self, "payload too large");
        }
        if to == self.me.server || self.network.member_by_id(to).is_none() {
            return refuse(self, "no such server");
        }
        if !self.liveness.reachable().contains(&to) && !self.linked_peers().contains(&to) {
            return refuse(self, "unreachable");
        }
        match self.queries.add_pending(id, to, self.now.mono_ns) {
            Err(PendingError::Duplicate) => return refuse(self, "duplicate query id"),
            Err(PendingError::Full) => return refuse(self, "too many queries"),
            Ok(()) => {}
        }
        // Echoes of the own query are dropped as seen.
        self.queries.see(
            SeenKey::Query {
                origin: self.me,
                id,
            },
            self.now.mono_ns,
        );
        let frame = Frame::Query(QueryFrame {
            origin: self.me,
            id,
            to,
            ttl: self.query_ttl(),
            payload,
        });
        self.broadcast(&frame, None);
    }

    /// `Input::QueryReply`: sent towards `to`, or dropped and counted (see `Input::QueryReply`).
    pub(super) fn on_query_reply_input(&mut self, to: OriginId, id: RequestId, payload: Vec<u8>) {
        if payload.len() > MAX_QUERY_PAYLOAD_BYTES || to.server == self.me.server {
            self.counters.query_replies_dropped += 1;
            return;
        }
        // One answer per query: a second one (same key, within the expiry) would be dropped on the way anyway.
        let key = SeenKey::Reply {
            origin: self.me,
            to,
            id,
        };
        if !self.queries.see(key, self.now.mono_ns) {
            self.counters.query_replies_dropped += 1;
            return;
        }
        let frame = Frame::QueryReply(QueryReplyFrame {
            origin: self.me,
            to,
            id,
            ttl: self.query_ttl(),
            payload,
        });
        self.broadcast(&frame, None);
    }

    /// Checks a received query or reply frame's size and origin; false = dropped (the link closed if it broke the
    /// protocol). A former member's frame is dropped with the link kept, as a message's.
    fn query_frame_ok(&mut self, from: LinkId, origin: OriginId, payload_len: usize) -> bool {
        if payload_len > MAX_QUERY_PAYLOAD_BYTES {
            self.close(from, "query too large".into());
            return false;
        }
        if self.network.member_by_id(origin.server).is_none() {
            if !self.known_servers.contains(&origin.server) {
                self.unknown_origin(from);
            }
            return false;
        }
        true
    }

    /// Forwards a frame for another server with one hop less, while hops are left.
    fn forward_query(&mut self, from: LinkId, ttl: u16, frame: impl FnOnce(u16) -> Frame) {
        let ttl = ttl.min(self.query_ttl());
        if ttl <= 1 {
            self.counters.query_ttl_dropped += 1;
            return;
        }
        let frame = frame(ttl - 1);
        self.broadcast(&frame, Some(from));
    }

    /// A query frame from a peer: handed up once if it is for this server, else forwarded once.
    pub(super) fn on_query_frame(&mut self, from: LinkId, q: QueryFrame) {
        if !self.query_frame_ok(from, q.origin, q.payload.len()) {
            return;
        }
        let key = SeenKey::Query {
            origin: q.origin,
            id: q.id,
        };
        if q.origin == self.me || !self.queries.see(key, self.now.mono_ns) {
            self.counters.query_duplicates += 1;
            return;
        }
        if q.to == self.me.server {
            self.out.push(Output::Query {
                from: q.origin,
                id: q.id,
                payload: q.payload,
            });
            return;
        }
        let ttl = q.ttl;
        self.forward_query(from, ttl, |ttl| Frame::Query(QueryFrame { ttl, ..q }));
    }

    /// A reply frame from a peer: handed up if it answers a pending own query from the server it was sent to (else
    /// dropped), forwarded once if it is for another server. One for an older incarnation of this server is dropped:
    /// nobody else can take it.
    pub(super) fn on_query_reply_frame(&mut self, from: LinkId, r: QueryReplyFrame) {
        if !self.query_frame_ok(from, r.origin, r.payload.len()) {
            return;
        }
        let key = SeenKey::Reply {
            origin: r.origin,
            to: r.to,
            id: r.id,
        };
        if r.origin == self.me || !self.queries.see(key, self.now.mono_ns) {
            self.counters.query_duplicates += 1;
            return;
        }
        if r.to.server == self.me.server {
            // Only the queried server answers.
            if r.to == self.me && self.queries.answer(r.id, r.origin.server) {
                self.out.push(Output::QueryReply {
                    from: r.origin,
                    id: r.id,
                    payload: r.payload,
                });
            } else {
                self.counters.query_replies_dropped += 1;
            }
            return;
        }
        let ttl = r.ttl;
        self.forward_query(from, ttl, |ttl| {
            Frame::QueryReply(QueryReplyFrame { ttl, ..r })
        });
    }

    /// Tick: own queries unanswered for `QUERY_EXPIRY_MS` end with `Output::QueryTimeout`; old seen keys are
    /// forgotten.
    pub(super) fn expire_queries(&mut self) {
        for id in self.queries.expire(self.now.mono_ns) {
            self.counters.query_timeouts += 1;
            self.out.push(Output::QueryTimeout { id });
        }
    }
}
