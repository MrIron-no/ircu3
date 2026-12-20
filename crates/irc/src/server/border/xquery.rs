//! The border's `XQ`/`XR` relay for registration checks (p10-border.md
//! "Registration checks"): `iauth:` routing, never spam verdicts (there is no P10 spam filter; the spam filter is a
//! service member, `server/sline.rs`). The opt-in SASL relay (`sasl:` routing, `server/border/sasl.rs`) shares the
//! tokens.
//!
//! A check of a mesh server for a P10 server (ccontrol, dronescan, a verify service) is asked by the border:
//! `<our YY> XQ <server YY> iauth:<token> :<query>`, where `<token>` is the border's own counter. The server's
//! `XR <our YY> iauth:<token> :<reply>` is accepted **only from the server that was asked** (ircu2's `ms_xreply`
//! dispatches on the routing alone, `m_xreply.c` 119-138; here a reply naming the token from any other server is
//! dropped) and only while it names us. It goes to the member that asked by a [`RemoteRequest::IauthReply`] query (the
//! asker checks that it came from the P10 border; the border runs on a gateway member, which has no clients of its
//! own to check). A final reply (`OK`, `NO`) ends the token; `MORE`/`AGAIN` keep it.
//!
//! A server that is not linked when the check is asked is unreachable at once (ircu2's `iauth_cmd_xquery` answers
//! iauthd's `X` with `x … :Server not online`). A token without activity for [`TOKEN_IDLE_MS`] is forgotten (its
//! client registered or left long ago). At most [`MAX_TOKENS`] wait; past that a check is unreachable.
//!
//! **Service queries** (`service:` routing): a service member holding `query.xquery` asks a P10 server anything
//! (GNUWorld's mod.cservice `ISUSER`, `cservice.cc` `doXQIsCheck`) with a [`RemoteRequest::XQuery`]. The border sends
//! `<asker's P10 server> XQ <server YY> service:<token> :<query>` (ircu2's `ms_xquery` forwards an `XQUERY` with its
//! sender as the source, `m_xquery.c` 137-139; the border's own numeric while the asker's server is not shown to the
//! P10 side) and acknowledges `Sent`, or `Unreachable` when the server is not linked or the asker lacks the scope.
//! Every `XR` naming the token from the server asked goes to the asker as a [`RemoteRequest::XReply`] with the asker's
//! own routing. Plain `XQUERY` has no final reply (GNUWorld ends `ISUSER` with an `EOL` line, other modules with
//! nothing), so the token lives until the asker sends [`RemoteRequest::XQueryDone`] or it is idle for
//! [`TOKEN_IDLE_MS`].
//!
//! The tokens are in the handover blob ([`XqRelay`] is a field of the server), so replies keep reaching their askers
//! across a hot reload.
//!
//! The other direction, a P10 server's `XQ` with `iauth:` routing for a service member, is `border/p10_checks.rs`.

use std::collections::BTreeMap;

use ircu3_core::ids::OriginId;
use ircu3_core::p10::ServerNumeric as CoreNumeric;
use ircu3_node::io::Input;
use ircu3_p10::base64::ServerNumeric;
use ircu3_p10::parse::{Body, Message, Source};
use ircu3_p10::tokens::Command;
use serde::{Deserialize, Serialize};

use super::{MS, Phase, Server};
use crate::regcheck::CheckReply;
use crate::remote::RemoteRequest;

/// Routing prefix of the relayed registration checks (ircu2's `iauth:`).
pub const ROUTING_PREFIX: &str = "iauth:";
/// Routing prefix of the relayed `XQUERY`s of service members.
pub const SERVICE_ROUTING_PREFIX: &str = "service:";

/// What a relayed query is for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum XqKind {
    /// A registration check (`iauth:`, `server/regcheck.rs`).
    #[default]
    Iauth,
    /// A held S-line match of an older build (`spam:`). Never asked now; such a token from an older blob gets no
    /// reply through and is forgotten when idle.
    Spam,
    /// A relayed SASL exchange (`sasl:`, `server/border/sasl.rs`).
    Sasl,
    /// A service member's `XQUERY` (`service:`).
    Service,
}

/// A token without a reply for this long is forgotten.
pub const TOKEN_IDLE_MS: u64 = 600_000;
/// Tokens waiting at most.
pub const MAX_TOKENS: usize = 10_000;

/// Who asked a relayed check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum XqAsker {
    /// A member, by `RemoteRequest::Iauth`.
    Remote(OriginId),
}

/// One relayed query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct XqToken {
    #[serde(default)]
    pub(crate) kind: XqKind,
    pub(crate) asker: XqAsker,
    /// The asker's check key or hold token.
    pub(crate) key: u64,
    /// The P10 server asked: only its `XR` counts.
    pub(crate) server: CoreNumeric,
    /// Monotonic ns after which the token is forgotten.
    pub(crate) expires: u64,
    /// A relayed SASL exchange of a registered user: its session.
    #[serde(default)]
    pub(crate) session: Option<ircu3_core::ids::SessionId>,
    /// A service query: the asker's routing, given back with each reply.
    #[serde(default)]
    pub(crate) routing: String,
    /// A service query: the P10 server the `XQ` came from (the asker's), which the `XR` names.
    #[serde(default)]
    pub(crate) source: Option<CoreNumeric>,
}

/// The border's relayed checks, by token.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct XqRelay {
    pub(super) next_token: u64,
    pub(crate) tokens: BTreeMap<u64, XqToken>,
    /// The registration checks P10 servers asked service members, by the gateway's check key
    /// (`border/p10_checks.rs`).
    #[serde(default)]
    pub(crate) inbound: BTreeMap<u64, super::p10_checks::P10Check>,
}

impl Server {
    /// The registered link and its mirror's numerics, if this server is the border with one.
    pub(super) fn xq_link(&self) -> Option<(crate::p10link::P10LinkId, ServerNumeric)> {
        self.border
            .links
            .iter()
            .find(|(_, l)| l.proto.phase == Phase::Registered)
            .map(|(id, l)| (*id, l.proto.mirror.our))
    }

    /// Ask the P10 server `server` the `kind` query `key` of `asker`: `true` when the `XQ` went out.
    pub(crate) fn xq_ask(
        &mut self,
        kind: XqKind,
        asker: XqAsker,
        key: u64,
        server: &str,
        query: &str,
    ) -> bool {
        let target = self
            .node
            .state()
            .p10
            .servers
            .iter()
            .find(|(_, s)| s.name.eq_ignore_ascii_case(server))
            .map(|(n, _)| *n);
        let (Some(target), Some((link, ours))) = (target, self.xq_link()) else {
            return false;
        };
        let Some(yy) = ServerNumeric::from_core(target) else {
            return false;
        };
        if self.xq.tokens.len() >= MAX_TOKENS {
            return false;
        }
        self.xq.next_token += 1;
        let token = self.xq.next_token;
        let Some(line) = xq_line(ours, yy, ROUTING_PREFIX, token, query) else {
            return false;
        };
        self.p10_send_raw(link, line);
        let expires = self
            .now
            .mono_ns
            .saturating_add(TOKEN_IDLE_MS.saturating_mul(MS));
        self.xq.tokens.insert(
            token,
            XqToken {
                kind,
                asker,
                key,
                server: target,
                expires,
                session: None,
                routing: String::new(),
                source: None,
            },
        );
        true
    }

    /// The `XQUERY` `key` of service member `asker` (with `query.xquery`) for the P10 server `server`, with the
    /// asker's `routing`: `true` when the `XQ` went out.
    fn xq_ask_service(
        &mut self,
        asker: OriginId,
        key: u64,
        server: &str,
        routing: &str,
        query: &str,
    ) -> bool {
        if !self.node.is_p10_gateway()
            || !self.service_may(asker.server, ircu3_core::service::Scope::QueryXquery)
            || self.xq.tokens.len() >= MAX_TOKENS
        {
            return false;
        }
        let target = self
            .node
            .state()
            .p10
            .servers
            .iter()
            .find(|(_, s)| s.name.eq_ignore_ascii_case(server))
            .map(|(n, _)| *n);
        let Some(target) = target else {
            return false;
        };
        let (Some((link, ours)), Some(yy)) = (self.xq_link(), ServerNumeric::from_core(target))
        else {
            return false;
        };
        // The asker's own P10 server once the P10 side knows it, else ours.
        let source = self
            .p10_config()
            .and_then(|c| c.member_numeric(asker.server))
            .and_then(ServerNumeric::from_core)
            .filter(|n| {
                self.border
                    .links
                    .get(&link)
                    .is_some_and(|l| l.proto.mirror.ours.contains_key(n))
            })
            .unwrap_or(ours);
        let token = self.xq.next_token + 1;
        let Some(line) = xq_line(source, yy, SERVICE_ROUTING_PREFIX, token, query) else {
            return false;
        };
        self.xq.next_token = token;
        self.p10_send_raw(link, line);
        let expires = self
            .now
            .mono_ns
            .saturating_add(TOKEN_IDLE_MS.saturating_mul(MS));
        self.xq.tokens.insert(
            token,
            XqToken {
                kind: XqKind::Service,
                asker: XqAsker::Remote(asker),
                key,
                server: target,
                expires,
                session: None,
                routing: routing.to_string(),
                source: Some(source.core()),
            },
        );
        true
    }

    /// A service member's `XQUERY` messages to the border (`RemoteRequest::XQuery`, `XQueryDone`): answered here;
    /// `false` for any other request.
    pub(crate) fn on_xquery_query(
        &mut self,
        from: OriginId,
        id: ircu3_node::io::RequestId,
        request: &RemoteRequest,
    ) -> bool {
        let reply = match request {
            RemoteRequest::XQuery {
                key,
                server,
                routing,
                query,
            } => if self.xq_ask_service(from, *key, server, routing, query) {
                crate::remote::IauthAck::Sent
            } else {
                crate::remote::IauthAck::Unreachable
            }
            .encode(),
            RemoteRequest::XQueryDone { key } => {
                self.xq_done(XqKind::Service, XqAsker::Remote(from), *key, false);
                crate::remote::RemoteReply::default().encode()
            }
            _ => return false,
        };
        self.node_input(Input::QueryReply {
            to: from,
            id,
            payload: reply,
        });
        true
    }

    /// The asker no longer waits for its `kind` query `key`: forget its token; `disconnect`: tell the server
    /// `DISCONNECT`.
    pub(crate) fn xq_done(&mut self, kind: XqKind, asker: XqAsker, key: u64, disconnect: bool) {
        let Some(token) = self
            .xq
            .tokens
            .iter()
            .find(|(_, t)| t.kind == kind && t.asker == asker && t.key == key)
            .map(|(token, _)| *token)
        else {
            return;
        };
        let Some(t) = self.xq.tokens.remove(&token) else {
            return;
        };
        if !disconnect {
            return;
        }
        if let (Some((link, ours)), Some(yy)) = (self.xq_link(), ServerNumeric::from_core(t.server))
            && let Some(line) = xq_line(ours, yy, ROUTING_PREFIX, token, "DISCONNECT")
        {
            self.p10_send_raw(link, line);
        }
    }

    /// An `XR <target> <routing> :<text>` from the P10 server `from`: an `iauth:` reply to one of our
    /// tokens from the server that was asked, naming us, goes to its asker; anything else is dropped.
    pub(super) fn xq_reply(&mut self, from: CoreNumeric, params: &[String]) {
        let [target, routing, text] = params else {
            return;
        };
        if let Some(token) = routing
            .strip_prefix(SERVICE_ROUTING_PREFIX)
            .and_then(|t| t.parse::<u64>().ok())
        {
            self.xq_service_reply(from, target, token, text);
            return;
        }
        let sasl = routing.strip_prefix(super::sasl::ROUTING_PREFIX);
        let Some(token) = routing
            .strip_prefix(ROUTING_PREFIX)
            .or(sasl)
            .and_then(|t| t.parse::<u64>().ok())
        else {
            return;
        };
        let us = self.xq_link().is_some_and(|(_, ours)| {
            *target == ours.to_string()
                || self
                    .p10_config()
                    .is_some_and(|c| c.name.eq_ignore_ascii_case(target))
        });
        if !us {
            return;
        }
        if sasl.is_some() {
            self.sasl_border_xr(from, token, text);
            return;
        }
        let Some(t) = self.xq.tokens.get_mut(&token) else {
            return;
        };
        // Only the server that was asked may answer (unlike ircu2's `ms_xreply`), with the routing it was asked.
        if t.server != from || t.kind != XqKind::Iauth {
            return;
        }
        let (asker, key) = (t.asker, t.key);
        if CheckReply::parse(text).is_some_and(|r| r.is_final()) {
            self.xq.tokens.remove(&token);
        } else {
            t.expires = self
                .now
                .mono_ns
                .saturating_add(TOKEN_IDLE_MS.saturating_mul(MS));
        }
        let XqAsker::Remote(origin) = asker;
        let id = self.alloc_check_request();
        self.pending.insert(id, super::Pending::CheckNote);
        let text = text.clone();
        let payload = RemoteRequest::IauthReply { key, text }.encode();
        self.node_input(Input::Query {
            id,
            to: origin.server,
            payload,
        });
    }

    /// An `XR <target> service:<token> :<text>` from the P10 server `from`: from the server asked and naming the
    /// server the `XQ` came from, it goes to the asking member with its routing (ircu2's `ms_xreply` dispatches on the
    /// routing alone, `m_xreply.c` 119-138); anything else is dropped.
    fn xq_service_reply(&mut self, from: CoreNumeric, target: &str, token: u64, text: &str) {
        let Some(t) = self.xq.tokens.get_mut(&token) else {
            return;
        };
        let source = t.source.and_then(ServerNumeric::from_core);
        if t.kind != XqKind::Service
            || t.server != from
            || source.is_none_or(|s| s.to_string() != *target)
        {
            return;
        }
        t.expires = self
            .now
            .mono_ns
            .saturating_add(TOKEN_IDLE_MS.saturating_mul(MS));
        let XqAsker::Remote(origin) = t.asker;
        let routing = t.routing.clone();
        let Some(server) = self
            .node
            .state()
            .p10
            .servers
            .get(&from)
            .map(|s| s.name.clone())
        else {
            return;
        };
        let id = self.alloc_check_request();
        self.pending.insert(id, super::Pending::CheckNote);
        let payload = RemoteRequest::XReply {
            server,
            routing,
            text: text.to_string(),
        }
        .encode();
        self.node_input(Input::Query {
            id,
            to: origin.server,
            payload,
        });
    }

    /// Every sweep: tokens idle past [`TOKEN_IDLE_MS`] are forgotten.
    pub(super) fn xq_expire(&mut self) {
        let now = self.now.mono_ns;
        self.xq.tokens.retain(|_, t| t.expires > now);
    }
}

/// `<ours> XQ <yy> <prefix><token> :<query>` (ircu2's `iauth_cmd_xquery` and `m_sasl` form).
pub(super) fn xq_line(
    ours: ServerNumeric,
    yy: ServerNumeric,
    prefix: &str,
    token: u64,
    query: &str,
) -> Option<String> {
    let m = Message::new(
        Source::Server(ours),
        Body::Other {
            command: Command::Xquery,
            params: vec![
                yy.to_string(),
                format!("{prefix}{token}"),
                query.to_string(),
            ],
        },
    );
    ircu3_p10::render::render(&m)
        .and_then(|l| l.with_trailing().to_wire())
        .ok()
}
