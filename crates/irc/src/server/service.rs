//! Service members in the irc layer (docs/design/service-members.md).
//!
//! **On a service member** (a `Server` whose own member has role `service`; the embedding is `ircu3-service`):
//! - no client is ever accepted ([`Server::is_service`]: `ClientOpen` is closed at once);
//! - messages for its pseudo-users (a `User`/`Directed` target it owns, a channel one of them is in, `WALLOPS`) are
//!   handed to the host as [`ServiceEvent::Message`];
//! - registration checks (`RemoteRequest::Iauth`) naming it and SASL exchanges (`RemoteRequest::Sasl`) sent to it
//!   are handed up as [`ServiceEvent::Check`] and [`ServiceEvent::Sasl`]; the host answers with
//!   [`ServiceInput::CheckReply`] and [`ServiceInput::SaslReply`], checked against its grant (`query.answer`,
//!   `sasl.answer`) first;
//! - messages from its pseudo-users go out with [`ServiceInput::Send`] (`WALLOPS` needs `wallops`, a broadcast to
//!   every user `broadcast`);
//! - on the spam filter (`sline`), held S-line matches (`RemoteRequest::Spam`) are handed up as
//!   [`ServiceEvent::Spam`] and answered with [`ServiceInput::SpamReply`].
//!
//! Events (introducing pseudo-users, modes, kills, accounts, G-lines …) are ordinary `Input::Inject`s of the host:
//! the node checks them against the grant (`ircu3_node` `node/service.rs`) and apply decides.
//!
//! **On every server**: a registration check whose `server` is a service member goes to it as a directed query
//! (`server/regcheck.rs`, `Route::Service`); with `sasl_service` configured (node.toml `[sasl] backend = "service"`)
//! a client's SASL exchange goes to that member ([`Server::sasl_to_service`]) and its verdict is taken only from it,
//! while its grant holds `sasl.answer`; a broadcast or `WALLOPS` from a service's pseudo-user is delivered only within
//! its grant (`server/delivery.rs`).

use std::collections::BTreeMap;

use ircu3_core::ids::{OriginId, ServerId, SessionId};
use ircu3_core::service::Scope;
use ircu3_node::io::{Input, Message, MsgKind, MsgTarget, RequestId};

use super::{ConnId, Pending, Server, ServerOutput};
use crate::remote::{DirectedAck, IauthAck, RemoteReply, RemoteRequest, SaslVerdict, SpamTarget};
use crate::sasl::{AuthRequest, AuthResult};

/// What a service host tells its service member's server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceInput {
    /// A message from the pseudo-user `from` (one of this service's). Refused ([`ServiceEvent::Refused`]) for a user
    /// it does not own, a `WALLOPS` without `wallops`, a broadcast without `broadcast`, or over the mesh limits.
    Send {
        from: SessionId,
        target: MsgTarget,
        kind: MsgKind,
        text: String,
        tags: BTreeMap<String, String>,
    },
    /// A reply line (`OK`, `NO <reason>`, `MORE <text>`, `AGAIN <text>`) to registration check `key` of server `to`
    /// ([`ServiceEvent::Check`]). Needs `query.answer`.
    CheckReply {
        to: OriginId,
        key: u64,
        text: String,
    },
    /// The verdict on SASL exchange `id` of server `to` ([`ServiceEvent::Sasl`]). Needs `sasl.answer`.
    SaslReply {
        to: OriginId,
        id: RequestId,
        verdict: SaslVerdict,
    },
    /// A message from the service's **server** (no pseudo-user; the source clients see is the server's name):
    /// `NOTICE`/`PRIVMSG` to a user or a channel (`server.notice`), `WALLOPS` (`wallops`), a notice to every user
    /// (`broadcast`).
    ServerSend {
        target: MsgTarget,
        kind: MsgKind,
        text: String,
        tags: BTreeMap<String, String>,
    },
    /// The answer to directed message `id` of server `to` ([`ServiceEvent::Directed`]): `known` = the name exists
    /// (else the sender gets `401`).
    DirectedReply {
        to: OriginId,
        id: RequestId,
        known: bool,
    },
    /// The spam filter's verdict on held message `key` of server `to` ([`ServiceEvent::Spam`]): `allow` delivers it
    /// (ircu2's `YES`), otherwise it is blocked (`NO`). Needs `sline`.
    SpamReply { to: OriginId, key: u64, allow: bool },
    /// An `XQUERY` (`server/service_xquery.rs`, ircu2's `m_xquery.c`) to `server`, a service member or a P10 server,
    /// with the asker's `routing` (one word): its reply lines come back as [`ServiceEvent::XReply`]s naming
    /// `request`. Needs `query.xquery`. Refused for a server that is unknown or not linked, a routing already open to
    /// it, or a malformed routing or query.
    XQuery {
        request: RequestId,
        server: String,
        routing: String,
        query: String,
    },
    /// The service no longer waits for the replies to `XQUERY` `request`.
    XQueryDone { request: RequestId },
    /// Looks up the account `name` in the network's policy backend (`server/account_lookup.rs`); the answer comes as
    /// [`ServiceEvent::AccountLookup`] naming `request`. Needs `account.lookup`.
    AccountLookup { request: RequestId, name: String },
    /// An `XREPLY` line to the service member `to` that asked ([`ServiceEvent::XQuery`]), with its `routing`. Needs no
    /// scope.
    XReply {
        to: String,
        routing: String,
        text: String,
    },
}

/// What a service member's server hands its host (inside [`ServerOutput::Service`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceEvent {
    /// A message for the pseudo-users `recipients` (this service's users it reaches: the target user, the members of
    /// the channel, or the `+w` ones of a `WALLOPS`). `Directed` targets (`nick@server`) are secure, as GNUWorld's.
    Message {
        message: Message,
        recipients: Vec<SessionId>,
    },
    /// Registration check `key` of server `from`: the query line (`CHECK …`, `VERIFY …`, a custom template). Answer
    /// with [`ServiceInput::CheckReply`]s.
    Check {
        from: OriginId,
        key: u64,
        query: String,
    },
    /// Server `from` no longer waits for check `key` (`disconnect`: its client left before registering, iauthd-c's
    /// `DISCONNECT`).
    CheckDone {
        from: OriginId,
        key: u64,
        disconnect: bool,
    },
    /// A client of server `from` authenticates: answer exchange `id` with [`ServiceInput::SaslReply`] within the
    /// mesh query expiry (10 s), or the client fails.
    Sasl {
        from: OriginId,
        id: RequestId,
        request: AuthRequest,
    },
    /// The client of SASL exchange `id` of server `from` aborted it; its verdict is no longer wanted.
    SaslAbort { from: OriginId, id: RequestId },
    /// A [`ServiceInput`] refused locally (`what` names it).
    Refused { what: String, reason: String },
    /// On the spam filter (`sline`): a message of `sender` to `target` matched an S-line on server `from` and is held
    /// there (ircu2's `sline_notify_spamfilter`); `captures` are the pattern's submatches, space-separated (ircu2's
    /// form), never the text. Answer with [`ServiceInput::SpamReply`] within the `[sline]` hold timeout.
    Spam {
        from: OriginId,
        key: u64,
        sender: SessionId,
        target: SpamTarget,
        captures: String,
    },
    /// Server `from` no longer waits for the verdict on held message `key` (its sender left, or it timed out).
    SpamDone { from: OriginId, key: u64 },
    /// An `XQUERY` of the service member `from` (its name) to this one: answer with [`ServiceInput::XReply`] lines to
    /// `from` with `routing`.
    XQuery {
        from: String,
        routing: String,
        query: String,
    },
    /// An `XREPLY` line to this service's `XQUERY` `request` from the server `from` it asked.
    XReply {
        request: RequestId,
        from: String,
        routing: String,
        text: String,
    },
    /// The answer to account lookup `request` of `name` ([`ServiceInput::AccountLookup`]).
    AccountLookup {
        request: RequestId,
        name: String,
        result: crate::remote::AccountLookupResult,
    },
    /// `XQUERY` `request` to `server` failed after it was sent (the server went, or could not be asked): no reply
    /// comes.
    XQueryFailed {
        request: RequestId,
        server: String,
        routing: String,
        reason: String,
    },
    /// A `PRIVMSG`/`NOTICE` to `<name>@<this service>` where `name` is no pseudo-user (ircu2's `nick@server` routing,
    /// GNUWorld's stealth modules): the sender (`sender`, its `nick!user@host`, `account` and `tls` as of sending),
    /// `name` as written, the kind, text and tags. Answer with [`ServiceInput::DirectedReply`] (whether `name`
    /// exists) within the mesh query expiry (10 s), or the sender gets `402`.
    Directed {
        from: OriginId,
        id: RequestId,
        sender: SessionId,
        nick: String,
        user: String,
        host: String,
        account: Option<String>,
        tls: bool,
        name: String,
        kind: MsgKind,
        text: String,
        tags: BTreeMap<String, String>,
    },
}

impl Server {
    /// This server is a service member of the applied network config: it takes no clients.
    pub fn is_service(&self) -> bool {
        self.node.is_service_member()
    }

    /// The grant of service member `server` holds `scope` (in the applied config).
    pub(crate) fn service_may(&self, server: ServerId, scope: Scope) -> bool {
        self.node
            .state()
            .network
            .as_ref()
            .and_then(|n| n.service_grant(server))
            .is_some_and(|g| g.has(scope))
    }

    fn own_service_scope(&self, scope: Scope) -> bool {
        self.service_may(self.node.origin().server, scope)
    }

    fn service_refused(&mut self, what: &str, reason: &str) {
        self.out.push(ServerOutput::Service(ServiceEvent::Refused {
            what: what.to_string(),
            reason: reason.to_string(),
        }));
    }

    pub(super) fn service_input(&mut self, input: ServiceInput) {
        if !self.is_service() {
            return self.service_refused("service input", "not a service member");
        }
        match input {
            ServiceInput::Send {
                from,
                target,
                kind,
                text,
                tags,
            } => {
                let me = self.node.origin().server;
                let owned = self
                    .node
                    .state()
                    .users
                    .get(&from)
                    .is_some_and(|u| u.owner.server == me);
                let needed = match (&target, kind) {
                    (MsgTarget::Broadcast, MsgKind::Wallops) => Some(Scope::Wallops),
                    (MsgTarget::Broadcast, _) => Some(Scope::Broadcast),
                    _ => None,
                };
                let reason = if !owned {
                    Some("not an own pseudo-user".to_string())
                } else if let Some(scope) = needed.filter(|s| !self.own_service_scope(*s)) {
                    Some(format!("missing scope {scope}"))
                } else if !ircu3_node::io::msg_within_limits(&text, &tags)
                    || !ircu3_node::io::msg_shape_ok(kind, &target)
                {
                    Some("message too long or of the wrong shape".to_string())
                } else {
                    None
                };
                if let Some(reason) = reason {
                    return self.service_refused("send", &reason);
                }
                let mut tags = tags;
                if target == MsgTarget::Broadcast
                    && matches!(kind, MsgKind::Privmsg | MsgKind::Notice)
                {
                    // A notice to every user goes as the P10 border's `$*` does (`server/delivery.rs`).
                    tags.entry(super::border::TAG_MASK.to_string())
                        .or_insert_with(|| "$*".to_string());
                }
                self.node_input(Input::SendMessage {
                    from,
                    target,
                    kind,
                    text,
                    tags,
                });
            }
            ServiceInput::CheckReply { to, key, text } => {
                if !self.own_service_scope(Scope::QueryAnswer) {
                    return self.service_refused("check reply", "missing scope query.answer");
                }
                let id = self.alloc_check_request();
                self.pending.insert(id, Pending::CheckNote);
                let payload = RemoteRequest::IauthReply { key, text }.encode();
                self.node_input(Input::Query {
                    id,
                    to: to.server,
                    payload,
                });
            }
            ServiceInput::SaslReply { to, id, verdict } => {
                if !self.own_service_scope(Scope::SaslAnswer) {
                    return self.service_refused("sasl reply", "missing scope sasl.answer");
                }
                self.node_input(Input::QueryReply {
                    to,
                    id,
                    payload: verdict.encode(),
                });
            }
            ServiceInput::ServerSend {
                target,
                kind,
                text,
                mut tags,
            } => {
                let Some(scope) = server_send_scope(&target, kind) else {
                    return self.service_refused(
                        "server send",
                        "a server message goes to a user or a channel (PRIVMSG/NOTICE), or is WALLOPS or a notice \
                         to every user",
                    );
                };
                if !self.own_service_scope(scope) {
                    return self.service_refused("server send", &format!("missing scope {scope}"));
                }
                if !ircu3_node::io::msg_within_limits(&text, &tags)
                    || !ircu3_node::io::msg_shape_ok(kind, &target)
                {
                    return self
                        .service_refused("server send", "message too long or of the wrong shape");
                }
                if target == MsgTarget::Broadcast && kind != MsgKind::Wallops {
                    tags.entry(super::border::TAG_MASK.to_string())
                        .or_insert_with(|| "$*".to_string());
                }
                self.node_input(Input::SendMessage {
                    from: super::border::SERVER_SENDER,
                    target,
                    kind,
                    text,
                    tags,
                });
            }
            ServiceInput::SpamReply { to, key, allow } => {
                if !self.own_service_scope(Scope::Sline) {
                    return self.service_refused("spam reply", "missing scope sline");
                }
                let id = self.alloc_check_request();
                self.pending.insert(id, Pending::CheckNote);
                let text = if allow { "YES" } else { "NO" }.to_string();
                let payload = RemoteRequest::SpamReply { key, text }.encode();
                self.node_input(Input::Query {
                    id,
                    to: to.server,
                    payload,
                });
            }
            ServiceInput::XQuery {
                request,
                server,
                routing,
                query,
            } => {
                if let Err(reason) = self.xquery_start(request, &server, &routing, &query) {
                    self.service_refused("xquery", &reason);
                }
            }
            ServiceInput::XQueryDone { request } => self.xquery_done(request),
            ServiceInput::AccountLookup { request, name } => {
                if let Err(reason) = self.account_lookup_start(request, &name) {
                    self.service_refused("account lookup", &reason);
                }
            }
            ServiceInput::XReply { to, routing, text } => {
                if let Err(reason) = self.xreply_send(&to, &routing, &text) {
                    self.service_refused("xreply", &reason);
                }
            }
            ServiceInput::DirectedReply { to, id, known } => {
                let ack = if known {
                    DirectedAck::Delivered
                } else {
                    DirectedAck::NoSuchName
                };
                self.node_input(Input::QueryReply {
                    to,
                    id,
                    payload: ack.encode(),
                });
            }
        }
    }

    /// Whether `message` from `SERVER_SENDER` is a service member's server message within its grant: the prefix
    /// clients see (its server name); `None` when it is not a service's (`Some(Err)`: a service's beyond its grant).
    pub(super) fn service_server_source(&self, message: &Message) -> Option<Result<String, ()>> {
        if message.from != super::border::SERVER_SENDER
            || message.tags.contains_key(super::border::TAG_P10_SERVER)
        {
            return None;
        }
        let net = self.node.state().network.as_ref()?;
        let member = net.member(message.origin.server)?;
        if member.role != ircu3_core::netconfig::NetRole::Service {
            return None;
        }
        let ok = server_send_scope(&message.target, message.kind)
            .is_some_and(|s| self.service_may(member.id, s));
        Some(if ok {
            Ok(net.client_name(member))
        } else {
            Err(())
        })
    }

    /// The member `name@server` addresses as a stealth target: `server` names a service member.
    pub(crate) fn stealth_target(&self, name: &str) -> Option<ServerId> {
        let (_, server) = name.split_once('@')?;
        if name.len() > ircu3_node::io::MAX_DIRECTED_NAME_BYTES {
            return None;
        }
        self.node
            .state()
            .network
            .as_ref()?
            .service_named(server)
            .map(|m| m.id)
    }

    /// `conn`'s `kind` `text` to `name` (no pseudo-user) goes to service member `to` as a directed query.
    pub(crate) fn stealth_send(
        &mut self,
        conn: ConnId,
        to: ServerId,
        name: &str,
        kind: MsgKind,
        text: String,
        tags: BTreeMap<String, String>,
    ) {
        let Some(session) = self
            .conns
            .get(&conn)
            .filter(|c| c.conn.state == crate::conn::ConnState::Registered)
            .and_then(|c| c.conn.session)
        else {
            return;
        };
        let Some(user) = self.node.state().users.get(&session) else {
            return;
        };
        let request = RemoteRequest::Directed {
            sender: session,
            nick: user.nick.clone(),
            user: user.ident.clone(),
            host: user.host.clone(),
            account: user.account.clone(),
            tls: user.umodes.tls,
            name: name.to_string(),
            kind,
            text,
            tags,
        };
        let id = self.alloc_check_request();
        self.pending.insert(
            id,
            Pending::Stealth {
                conn,
                name: name.to_string(),
                kind,
            },
        );
        self.node_input(Input::Query {
            id,
            to,
            payload: request.encode(),
        });
    }

    /// The service's answer to `conn`'s stealth message to `name` (`None`: refused or timed out): `401` for a name
    /// it does not know, `402` when it could not be asked; a NOTICE is never answered (IRCu).
    pub(super) fn stealth_reply(
        &mut self,
        conn: ConnId,
        name: &str,
        kind: MsgKind,
        payload: Option<&[u8]>,
    ) {
        if kind == MsgKind::Notice {
            return;
        }
        let s = self.cfg.server_name.clone();
        let me = self.nick_of(conn).to_string();
        let line = match payload.map(DirectedAck::decode) {
            Some(Some(DirectedAck::Delivered)) => return,
            Some(Some(DirectedAck::NoSuchName)) => crate::numeric::err_nosuchnick(&s, &me, name),
            _ => {
                let server = name.split_once('@').map_or(name, |(_, s)| s);
                crate::numeric::err_nosuchserver(&s, &me, server)
            }
        };
        self.reply(conn, vec![line]);
        self.flush_views();
    }

    /// Final events for the host (service members, service-members.md "Final history").
    pub fn set_final_events(&mut self, on: bool) {
        self.node.set_final_events(on);
    }

    /// A node delivery on a service member: handed to the host when it reaches one of its pseudo-users (its own
    /// messages excepted).
    pub(super) fn service_deliver(&mut self, message: &Message) {
        let me = self.node.origin().server;
        let state = self.node.state();
        let own = |sid: &SessionId| state.users.get(sid).is_some_and(|u| u.owner.server == me);
        if own(&message.from) {
            return;
        }
        let recipients: Vec<SessionId> = match &message.target {
            MsgTarget::User(u) | MsgTarget::Directed { user: u, .. } => {
                if own(u) {
                    vec![*u]
                } else {
                    Vec::new()
                }
            }
            MsgTarget::Channel(key) => state
                .channels
                .get(key)
                .map(|c| c.members.keys().filter(|s| own(s)).copied().collect())
                .unwrap_or_default(),
            MsgTarget::Broadcast => match message.kind {
                MsgKind::Wallops => state
                    .users
                    .iter()
                    .filter(|(s, u)| own(s) && u.umodes.wallops)
                    .map(|(s, _)| *s)
                    .collect(),
                _ => Vec::new(),
            },
        };
        if recipients.is_empty() {
            return;
        }
        self.out.push(ServerOutput::Service(ServiceEvent::Message {
            message: message.clone(),
            recipients,
        }));
    }

    /// A query for this service member (`RemoteRequest::Iauth`, `IauthDone`, `Sasl`, `SaslAbort`): handed up, and the
    /// query answered; `false` for anything else.
    pub(super) fn service_query(
        &mut self,
        from: OriginId,
        id: RequestId,
        request: &RemoteRequest,
    ) -> bool {
        if !self.is_service() {
            return false;
        }
        if let Some(reply) = self.xquery_incoming(from, request) {
            self.node_input(Input::QueryReply {
                to: from,
                id,
                payload: reply,
            });
            return true;
        }
        let reply = match request {
            RemoteRequest::Iauth { key, server, query } => {
                let me = self.node.origin().server;
                let named = self
                    .node
                    .state()
                    .network
                    .as_ref()
                    .and_then(|n| n.service_named(server))
                    .is_some_and(|m| m.id == me);
                if named && self.own_service_scope(Scope::QueryAnswer) {
                    self.out.push(ServerOutput::Service(ServiceEvent::Check {
                        from,
                        key: *key,
                        query: query.clone(),
                    }));
                    IauthAck::Sent
                } else {
                    IauthAck::Unreachable
                }
                .encode()
            }
            RemoteRequest::IauthDone { key, disconnect } => {
                self.out
                    .push(ServerOutput::Service(ServiceEvent::CheckDone {
                        from,
                        key: *key,
                        disconnect: *disconnect,
                    }));
                RemoteReply::default().encode()
            }
            RemoteRequest::Sasl { request } => {
                if !self.own_service_scope(Scope::SaslAnswer) {
                    SaslVerdict::Failure.encode()
                } else {
                    // Answered by the host (`ServiceInput::SaslReply`).
                    self.out.push(ServerOutput::Service(ServiceEvent::Sasl {
                        from,
                        id,
                        request: request.clone(),
                    }));
                    return true;
                }
            }
            RemoteRequest::Directed {
                sender,
                nick,
                user,
                host,
                account,
                tls,
                name,
                kind,
                text,
                tags,
            } => {
                // Answered by the host (`ServiceInput::DirectedReply`).
                self.out.push(ServerOutput::Service(ServiceEvent::Directed {
                    from,
                    id,
                    sender: *sender,
                    nick: nick.clone(),
                    user: user.clone(),
                    host: host.clone(),
                    account: account.clone(),
                    tls: *tls,
                    name: name.clone(),
                    kind: *kind,
                    text: text.clone(),
                    tags: tags.clone(),
                }));
                return true;
            }
            RemoteRequest::Spam {
                key,
                sender,
                target,
                captures,
                ..
            } => if self.own_service_scope(Scope::Sline) {
                self.out.push(ServerOutput::Service(ServiceEvent::Spam {
                    from,
                    key: *key,
                    sender: *sender,
                    target: target.clone(),
                    captures: captures.clone(),
                }));
                IauthAck::Sent
            } else {
                IauthAck::Unreachable
            }
            .encode(),
            RemoteRequest::SpamDone { key } => {
                self.out.push(ServerOutput::Service(ServiceEvent::SpamDone {
                    from,
                    key: *key,
                }));
                RemoteReply::default().encode()
            }
            RemoteRequest::SaslAbort { id: aborted } => {
                self.out
                    .push(ServerOutput::Service(ServiceEvent::SaslAbort {
                        from,
                        id: RequestId(*aborted),
                    }));
                RemoteReply::default().encode()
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

    /// The service member that answers this server's SASL (`ServerConfig::sasl_service`), by name, if it is one.
    fn sasl_service_id(&self) -> Option<ServerId> {
        let name = self.cfg.sasl_service.as_deref()?;
        self.node
            .state()
            .network
            .as_ref()?
            .service_named(name)
            .map(|m| m.id)
    }

    /// Whether SASL goes to a service member here (`sasl_service` configured).
    pub(super) fn sasl_by_service(&self) -> bool {
        self.cfg.sasl_service.is_some()
    }

    /// Attempt `attempt` of `conn`'s SASL goes to the configured service member as a directed query. Fails closed:
    /// no such service member, or a refused query, is a failure (`904`).
    pub(super) fn sasl_to_service(&mut self, conn: ConnId, attempt: u64, request: AuthRequest) {
        // The empty-authzid refusal of the policy backend (cservice-api, as GNUWorld's `doXQSASL`) is kept: a PLAIN
        // response without the account as authzid fails here, whatever the service would say.
        if matches!(&request, AuthRequest::Plain { authzid, .. } if authzid.is_empty()) {
            self.auth_result(conn, attempt, AuthResult::Failure, true);
            return;
        }
        let Some(to) = self.sasl_service_id() else {
            self.auth_result(conn, attempt, AuthResult::Failure, false);
            return;
        };
        let id = self.alloc_check_request();
        self.pending.insert(id, Pending::Sasl { conn, attempt, to });
        let payload = RemoteRequest::Sasl { request }.encode();
        self.node_input(Input::Query { id, to, payload });
    }

    /// The client aborted attempt `attempt` of `conn`: the service is told; the pending query still ends the attempt
    /// (its verdict or timeout is ignored then).
    pub(super) fn sasl_service_abort(&mut self, conn: ConnId, attempt: u64) {
        let found = self.pending.iter().find_map(|(id, p)| match p {
            Pending::Sasl {
                conn: c,
                attempt: a,
                to,
            } if *c == conn && *a == attempt => Some((*id, *to)),
            _ => None,
        });
        let Some((query, to)) = found else {
            return;
        };
        let id = self.alloc_check_request();
        self.pending.insert(id, Pending::CheckNote);
        let payload = RemoteRequest::SaslAbort { id: query.0 }.encode();
        self.node_input(Input::Query { id, to, payload });
    }

    /// The service's verdict on attempt `attempt` of `conn` (`payload`: a [`SaslVerdict`]): taken only while its
    /// grant holds `sasl.answer` (the node already took the reply only from the member asked); anything else fails.
    pub(super) fn sasl_service_reply(
        &mut self,
        conn: ConnId,
        attempt: u64,
        to: ServerId,
        payload: &[u8],
    ) {
        let result = match SaslVerdict::decode(payload) {
            Some(SaslVerdict::Success {
                account,
                account_id,
                account_flags,
            }) if self.service_may(to, Scope::SaslAnswer) => AuthResult::Success {
                account,
                account_id,
                account_flags,
                oper: None,
            },
            _ => AuthResult::Failure,
        };
        self.auth_result(conn, attempt, result, true);
    }

    /// The SASL query of `conn` got no verdict (refused, timed out): a failure, never another backend.
    pub(super) fn sasl_service_failed(&mut self, conn: ConnId, attempt: u64) {
        self.auth_result(conn, attempt, AuthResult::Failure, false);
    }
}

/// The scope a server message of `kind` to `target` needs; `None`: not a server message a service may send.
fn server_send_scope(target: &MsgTarget, kind: MsgKind) -> Option<Scope> {
    match (target, kind) {
        (MsgTarget::User(_) | MsgTarget::Channel(_), MsgKind::Privmsg | MsgKind::Notice) => {
            Some(Scope::ServerNotice)
        }
        (MsgTarget::Broadcast, MsgKind::Wallops) => Some(Scope::Wallops),
        (MsgTarget::Broadcast, MsgKind::Notice | MsgKind::Privmsg) => Some(Scope::Broadcast),
        _ => None,
    }
}
