//! `XQUERY`/`XREPLY` of service members (ircu2's `m_xquery.c`, `m_xreply.c`): a service holding `query.xquery` asks
//! another server a free-form query and gets its reply lines back.
//!
//! **Asking** ([`ServiceInput::XQuery`]): the target is a service member, reached directly over the mesh's query
//! frames, or a P10 server, reached through the P10 border (`server/border/xquery.rs`), which relays the query as an
//! `XQ` and the server's `XR` lines back. Both carry a [`RemoteRequest::XQuery`] and acknowledge it with an
//! [`IauthAck`]. A target that is not linked fails at once (ircu2's `mo_xquery` answers `402`); a later
//! `Unreachable`, a refusal or a timeout of the acknowledgement fails the query ([`ServiceEvent::XQueryFailed`]).
//! Each reply line arrives as a [`RemoteRequest::XReply`] from the member asked (the border, for a P10 server) and
//! goes to the host as [`ServiceEvent::XReply`]. Plain `XQUERY` has no final reply, so a query stays open until the
//! service ends it ([`ServiceInput::XQueryDone`]) or no line came for [`TOKEN_IDLE_MS`]. The routing is the
//! asker's: it must be unique among its open queries to that server, as it is what an `XREPLY` names.
//!
//! **Answering**: an `XQUERY` naming this service member, from a member whose grant holds `query.xquery`, goes to the
//! host as [`ServiceEvent::XQuery`]; the host answers with any number of [`ServiceInput::XReply`] lines, as a
//! GNUWorld module calls `xServer::XReply`. Answering needs no scope: as in ircu2, a server answers what it is asked.

use std::collections::BTreeMap;

use ircu3_core::ids::{OriginId, ServerId};
use ircu3_core::service::Scope;
use ircu3_node::io::{Input, RequestId};
use serde::{Deserialize, Serialize};

use super::border::TOKEN_IDLE_MS;
use super::{MS, Pending, Server, ServerOutput, ServiceEvent};
use crate::remote::{IauthAck, RemoteReply, RemoteRequest};

/// Longest routing word.
pub const MAX_ROUTING_BYTES: usize = 64;
/// Longest query or reply text (an `XQ`/`XR` line with it stays within IRC's 512 bytes).
pub const MAX_XQUERY_TEXT_BYTES: usize = 450;
/// Most queries one service member keeps open.
pub const MAX_OPEN_XQUERIES: usize = 1024;

/// Why an `XQUERY` failed after it was taken ([`ServiceEvent::XQueryFailed`]).
pub const XQUERY_NOT_ONLINE: &str = "Server not online";

/// The `XQUERY`s this service member has open, by key.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct XqAsked {
    next_key: u64,
    open: BTreeMap<u64, XqOpen>,
}

/// One open `XQUERY`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct XqOpen {
    request: RequestId,
    /// The server asked, as resolved (its client-visible name, or the P10 server's name).
    server: String,
    /// The member the replies come from: the service member asked, or the P10 border.
    via: ServerId,
    /// A P10 server, relayed by the border.
    p10: bool,
    routing: String,
    /// Monotonic ns after which the query is forgotten.
    expires: u64,
}

/// A routing word: 1 to [`MAX_ROUTING_BYTES`] bytes, no space, no leading `:`, no control character.
pub(crate) fn routing_ok(routing: &str) -> bool {
    !routing.is_empty()
        && routing.len() <= MAX_ROUTING_BYTES
        && !routing.starts_with(':')
        && !routing.bytes().any(|b| b == b' ' || b.is_ascii_control())
}

/// A query or reply text: 1 to [`MAX_XQUERY_TEXT_BYTES`] bytes, no CR, LF or NUL.
pub(crate) fn text_ok(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_XQUERY_TEXT_BYTES
        && !text.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0))
}

impl Server {
    fn xquery_idle_deadline(&self) -> u64 {
        self.now
            .mono_ns
            .saturating_add(TOKEN_IDLE_MS.saturating_mul(MS))
    }

    /// [`ServiceInput::XQuery`](super::ServiceInput::XQuery): `Err` is the refusal's reason.
    pub(super) fn xquery_start(
        &mut self,
        request: RequestId,
        server: &str,
        routing: &str,
        query: &str,
    ) -> Result<(), String> {
        if !self.service_may(self.node.origin().server, Scope::QueryXquery) {
            return Err(format!("missing scope {}", Scope::QueryXquery));
        }
        if !routing_ok(routing) || !text_ok(query) {
            return Err("malformed routing or query".into());
        }
        if self.xquery_asked.open.len() >= MAX_OPEN_XQUERIES {
            return Err("too many open queries".into());
        }
        let me = self.node.origin().server;
        let member = self
            .node
            .state()
            .network
            .as_ref()
            .and_then(|n| n.service_named(server).map(|m| (m.id, n.client_name(m))));
        let (via, name, p10) = match member {
            Some((id, _)) if id == me => return Err("no such server".into()),
            Some((id, _)) if !self.linked_servers().contains(&id) => {
                return Err(XQUERY_NOT_ONLINE.into());
            }
            Some((id, name)) => (id, name, false),
            None => match (self.p10_server_named(server), self.node.p10_gateway()) {
                (Some(s), Some(gateway)) => (gateway, s.name.clone(), true),
                _ => return Err("no such server".into()),
            },
        };
        if self
            .xquery_asked
            .open
            .values()
            .any(|o| o.via == via && o.server.eq_ignore_ascii_case(&name) && o.routing == routing)
        {
            return Err("routing in use".into());
        }
        self.xquery_asked.next_key += 1;
        let key = self.xquery_asked.next_key;
        let expires = self.xquery_idle_deadline();
        self.xquery_asked.open.insert(
            key,
            XqOpen {
                request,
                server: name.clone(),
                via,
                p10,
                routing: routing.to_string(),
                expires,
            },
        );
        let id = self.alloc_check_request();
        self.pending.insert(id, Pending::XQueryAck { key });
        let payload = RemoteRequest::XQuery {
            key,
            server: name,
            routing: routing.to_string(),
            query: query.to_string(),
        }
        .encode();
        self.node_input(Input::Query {
            id,
            to: via,
            payload,
        });
        Ok(())
    }

    /// [`ServiceInput::XQueryDone`](super::ServiceInput::XQueryDone): the query is forgotten (the border too, for a
    /// P10 server). An unknown request is no error.
    pub(super) fn xquery_done(&mut self, request: RequestId) {
        let Some(key) = self
            .xquery_asked
            .open
            .iter()
            .find(|(_, o)| o.request == request)
            .map(|(k, _)| *k)
        else {
            return;
        };
        let Some(open) = self.xquery_asked.open.remove(&key) else {
            return;
        };
        if open.p10 {
            let id = self.alloc_check_request();
            self.pending.insert(id, Pending::CheckNote);
            let payload = RemoteRequest::XQueryDone { key }.encode();
            self.node_input(Input::Query {
                id,
                to: open.via,
                payload,
            });
        }
    }

    /// The acknowledgement of `XQUERY` `key` (`None`: refused or timed out): anything but `Sent` fails it.
    pub(super) fn xquery_ack(&mut self, key: u64, payload: Option<&[u8]>) {
        if payload.and_then(IauthAck::decode) == Some(IauthAck::Sent) {
            return;
        }
        let Some(open) = self.xquery_asked.open.remove(&key) else {
            return;
        };
        self.out
            .push(ServerOutput::Service(ServiceEvent::XQueryFailed {
                request: open.request,
                server: open.server,
                routing: open.routing,
                reason: XQUERY_NOT_ONLINE.to_string(),
            }));
    }

    /// [`ServiceInput::XReply`](super::ServiceInput::XReply): a reply line to the service member `to`.
    pub(super) fn xreply_send(
        &mut self,
        to: &str,
        routing: &str,
        text: &str,
    ) -> Result<(), String> {
        if !routing_ok(routing) || !text_ok(text) {
            return Err("malformed routing or text".into());
        }
        let me = self.node.origin().server;
        let Some(to) = self
            .node
            .state()
            .network
            .as_ref()
            .and_then(|n| n.service_named(to))
            .map(|m| m.id)
            .filter(|id| *id != me)
        else {
            return Err("no such server".into());
        };
        let id = self.alloc_check_request();
        self.pending.insert(id, Pending::CheckNote);
        let payload = RemoteRequest::XReply {
            server: self.cfg.server_name.clone(),
            routing: routing.to_string(),
            text: text.to_string(),
        }
        .encode();
        self.node_input(Input::Query { id, to, payload });
        Ok(())
    }

    /// An `XQUERY` naming this service member (handed up when the asker holds `query.xquery`), or an `XREPLY` line to
    /// one of its open queries from the member it went to; the query frame's answer. `None`: not one of these.
    pub(super) fn xquery_incoming(
        &mut self,
        from: OriginId,
        request: &RemoteRequest,
    ) -> Option<Vec<u8>> {
        match request {
            RemoteRequest::XQuery {
                server,
                routing,
                query,
                ..
            } => {
                let me = self.node.origin().server;
                let named = self
                    .node
                    .state()
                    .network
                    .as_ref()
                    .and_then(|n| n.service_named(server))
                    .is_some_and(|m| m.id == me);
                let ack = if named
                    && self.service_may(from.server, Scope::QueryXquery)
                    && routing_ok(routing)
                    && text_ok(query)
                {
                    let from = self.server_name_of(from.server);
                    self.out.push(ServerOutput::Service(ServiceEvent::XQuery {
                        from,
                        routing: routing.clone(),
                        query: query.clone(),
                    }));
                    IauthAck::Sent
                } else {
                    IauthAck::Unreachable
                };
                Some(ack.encode())
            }
            RemoteRequest::XReply {
                server,
                routing,
                text,
            } => {
                let expires = self.xquery_idle_deadline();
                // From the member asked; a P10 server's lines also name the server the border asked.
                let open = self.xquery_asked.open.values_mut().find(|o| {
                    o.via == from.server
                        && &o.routing == routing
                        && (!o.p10 || o.server.eq_ignore_ascii_case(server))
                });
                if let Some(o) = open {
                    o.expires = expires;
                    let event = ServiceEvent::XReply {
                        request: o.request,
                        from: o.server.clone(),
                        routing: routing.clone(),
                        text: text.clone(),
                    };
                    self.out.push(ServerOutput::Service(event));
                }
                Some(RemoteReply::default().encode())
            }
            _ => None,
        }
    }

    /// Every sweep: queries without a reply line for [`TOKEN_IDLE_MS`] are forgotten.
    pub(super) fn xquery_sweep(&mut self) {
        let now = self.now.mono_ns;
        self.xquery_asked.open.retain(|_, o| o.expires > now);
    }
}
