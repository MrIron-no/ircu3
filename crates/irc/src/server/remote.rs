//! Remote queries ([`crate::remote`]): sending this server's clients' `STATS`/`TRACE`/`CONNECT`,
//! `WHOIS <server> <nick>` and the `<server>` forms of TIME, VERSION, ADMIN, INFO, MOTD, LUSERS, LINKS and WHOWAS to
//! another server over the query frames, answering other servers' queries, and forwarding the answers.
//!
//! A query is a server request ([`Pending::Remote`]): its answer's lines go to the asking client as they came (from
//! this server under `HIS_REWRITE`, except to an operator); a
//! refusal (`no such server`, `unreachable`, …) or a timeout (`QUERY_EXPIRY_MS`, 10 s) answers `402 <server> :No such
//! server`, as IRCu's `hunt_server_cmd` does for a server it cannot reach. Nothing is retried: a query lost to a
//! partition is answered by its timeout.
//!
//! A labeled query (labeled-response) is answered inside its capture: the query is one of the capture's server
//! requests (`Server::label_request`), and its answer, `402` or timeout goes into the capture before the capture
//! finishes (`Server::label_answer`), so the remote server's lines arrive in the labeled batch, not after an `ACK`.

use ircu3_core::ids::{OriginId, ServerId, SessionId};
use ircu3_core::oper::{Authority, Target};
use ircu3_core::privs::Priv;
use ircu3_core::rules;
use ircu3_node::io::{Input, RequestId};

use super::{ConnId, Pending, Server, is_server_request};
use crate::line::IrcLine;
use crate::numeric;
use crate::remote::{RemoteReply, RemoteRequest, ServerQuery, WhoisIdle, WhoisIdleReply};

/// Who asks a query: this server's client, or another server's user (a remote query).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Asker {
    /// The nick the replies address.
    pub(crate) nick: String,
    pub(crate) session: Option<SessionId>,
    /// The asker's operator authority (IRCu `IsAnOper` and its privileges and scope, resolved live).
    pub(crate) oper: Option<Authority>,
    /// This server's client (IRCu `MyUser`); `None` for a remote asker.
    pub(crate) conn: Option<ConnId>,
}

impl Asker {
    pub(crate) fn is_oper(&self) -> bool {
        self.oper.is_some()
    }

    /// An operator holding `p` whose scope covers `target` (where the command takes effect).
    pub(crate) fn may(&self, p: Priv, target: Target) -> bool {
        self.oper.as_ref().is_some_and(|o| o.may(p, target))
    }

    /// IRCu `MyUser`.
    pub(crate) fn is_local(&self) -> bool {
        self.conn.is_some()
    }
}

impl Server {
    /// The client `conn` as an [`Asker`].
    pub(crate) fn asker(&self, conn: ConnId) -> Asker {
        Asker {
            nick: self.nick_of(conn).to_string(),
            session: self.session_of(conn),
            oper: self.oper_of(conn),
            conn: Some(conn),
        }
    }

    /// Send `request` from the client `conn` to `to` (`server` names it for a `402`); its answer comes from `to`.
    pub(crate) fn remote_query(
        &mut self,
        conn: ConnId,
        to: ServerId,
        server: &str,
        request: &RemoteRequest,
    ) {
        let answerer = self.server_name_of(to);
        self.remote_query_as(conn, to, server, request, answerer);
    }

    /// [`Server::remote_query`] whose answer's lines come from `answerer` (a P10 server the border asks for us).
    pub(crate) fn remote_query_as(
        &mut self,
        conn: ConnId,
        to: ServerId,
        server: &str,
        request: &RemoteRequest,
        answerer: String,
    ) {
        let id = self.alloc_request();
        self.pending.insert(
            id,
            Pending::Remote {
                conn,
                server: server.to_string(),
                answerer: Some(answerer),
            },
        );
        self.node_input(Input::Query {
            id,
            to,
            payload: request.encode(),
        });
    }

    /// A refused or unanswered query of `conn`: `402 <server> :No such server`.
    pub(super) fn remote_failed(&mut self, conn: ConnId, server: &str) {
        let line = numeric::err_nosuchserver(&self.cfg.server_name, self.nick_of(conn), server);
        self.send_lines(conn, &[line]);
    }

    /// `CONNECT` (`connect: true`, `LinkDial`) or `SQUIT` (`LinkDrop` holding the link down `hold_ms`) of the
    /// peer `peer` named `name`, for `conn` (`None`: a remote asker, whose refusal is only dropped).
    pub(crate) fn link_control(
        &mut self,
        conn: Option<ConnId>,
        peer: ServerId,
        name: &str,
        drop_hold_ms: Option<u64>,
    ) {
        let request = self.alloc_request();
        self.pending.insert(
            request,
            Pending::Link {
                conn,
                server: name.to_string(),
                connect: drop_hold_ms.is_none(),
            },
        );
        let input = match drop_hold_ms {
            None => Input::LinkDial { request, peer },
            Some(hold_ms) => Input::LinkDrop {
                request,
                peer,
                hold_ms,
            },
        };
        self.node_input(input);
    }

    /// A refused `LinkDial`/`LinkDrop`: `*** Connection to <server> failed: <reason>` (IRCu's `mo_connect` text) or
    /// `*** SQUIT of <server> failed: <reason>`.
    pub(super) fn link_refused(
        &mut self,
        conn: Option<ConnId>,
        server: &str,
        connect: bool,
        reason: &str,
    ) {
        let Some(conn) = conn.filter(|c| self.conns.contains_key(c)) else {
            return;
        };
        let text = if connect {
            format!("*** Connection to {server} failed: {reason}")
        } else {
            format!("*** SQUIT of {server} failed: {reason}")
        };
        let line = super::notice(&self.cfg.server_name, self.nick_of(conn), &text);
        self.send_lines(conn, &[line]);
    }

    /// `Output::Query`: answer it if it is ours; `false` passes it up to the host.
    pub(super) fn on_query(&mut self, from: OriginId, id: RequestId, payload: &[u8]) -> bool {
        let Some(request) = RemoteRequest::decode(payload) else {
            return false;
        };
        // A service member's checks and SASL exchanges (`server/service.rs`).
        if self.service_query(from, id, &request) {
            return true;
        }
        // Registration checks (`server/regcheck.rs`, `server/border/xquery.rs`).
        if self.on_check_query(from, id, &request) {
            return true;
        }
        // Spam verdicts of held S-line matches (`server/sline.rs`, `server/border/xquery.rs`).
        if self.on_spam_query(from, id, &request) {
            return true;
        }
        // A service member's account lookup, for this node's policy backend (`server/account_lookup.rs`).
        if let RemoteRequest::AccountLookup { name } = &request {
            self.account_lookup_asked(from, id, name);
            return true;
        }
        // Service members' `XQUERY`s relayed to P10 servers (`server/border/xquery.rs`).
        if self.on_xquery_query(from, id, &request) {
            return true;
        }
        // SASL relayed to the P10 services (`server/sasl_relay.rs`, `server/border/sasl.rs`).
        if self.on_sasl_relay_query(from, id, &request) {
            return true;
        }
        // A query for a P10 server: the border asks its peer and answers once the numerics are in (`border.rs`).
        if let RemoteRequest::P10 {
            session,
            nick,
            server,
            query,
        } = request
        {
            let reply = super::border::QueryReplyTo { to: from, id };
            self.p10_query_out(reply, session, &nick, &server, &query);
            return true;
        }
        // The P10 border asks for the idle times of this server's users in a P10 user's WHOIS.
        if let RemoteRequest::WhoisIdle { sessions } = &request {
            let payload = self.whois_idle(sessions).encode();
            self.node_input(Input::QueryReply {
                to: from,
                id,
                payload,
            });
            return true;
        }
        // A numeric a P10 server sent one of this server's users unasked: only the P10 border may forward one.
        if let RemoteRequest::P10Numeric {
            session,
            server,
            code,
            text,
        } = &request
        {
            if self.node.p10_gateway() == Some(from.server) {
                self.p10_numeric_deliver(*session, server, *code, text);
            }
            self.node_input(Input::QueryReply {
                to: from,
                id,
                payload: RemoteReply::default().encode(),
            });
            return true;
        }
        let lines = self.answer(&request);
        let reply = RemoteReply {
            lines: lines
                .iter()
                .filter_map(|l| l.format().ok())
                .map(|b| {
                    String::from_utf8_lossy(&b)
                        .trim_end_matches(['\r', '\n'])
                        .to_string()
                })
                .collect(),
        };
        self.node_input(Input::QueryReply {
            to: from,
            id,
            payload: reply.encode(),
        });
        true
    }

    /// The connection details of this server's registered users among `sessions` (at most the 50 users one WHOIS
    /// shows), for [`RemoteRequest::WhoisIdle`].
    fn whois_idle(&self, sessions: &[SessionId]) -> WhoisIdleReply {
        let local = self.local_users();
        let users = sessions
            .iter()
            .take(crate::commands::whois::MAX_WHOIS_LINES)
            .filter_map(|s| {
                let l = local.get(s)?;
                Some(WhoisIdle {
                    session: *s,
                    idle: l.idle,
                    signon: l.signon,
                    webirc: l.webirc.as_ref().map(|w| w.description.clone()),
                })
            })
            .collect();
        WhoisIdleReply { users }
    }

    /// The lines answering `request` here.
    fn answer(&mut self, request: &RemoteRequest) -> Vec<IrcLine> {
        let (session, nick) = match request {
            RemoteRequest::Stats { session, nick, .. }
            | RemoteRequest::Trace { session, nick, .. }
            | RemoteRequest::Connect { session, nick, .. }
            | RemoteRequest::Whois { session, nick, .. }
            | RemoteRequest::Server { session, nick, .. }
            | RemoteRequest::P10 { session, nick, .. } => (*session, nick.clone()),
            // Answered by `on_check_query` and `on_spam_query`.
            RemoteRequest::Iauth { .. }
            | RemoteRequest::IauthReply { .. }
            | RemoteRequest::IauthDone { .. }
            | RemoteRequest::Spam { .. }
            | RemoteRequest::SpamReply { .. }
            | RemoteRequest::SpamDone { .. }
            | RemoteRequest::Sasl { .. }
            | RemoteRequest::SaslAbort { .. }
            | RemoteRequest::Directed { .. }
            | RemoteRequest::WhoisIdle { .. }
            | RemoteRequest::P10Numeric { .. }
            | RemoteRequest::SaslRelay { .. }
            | RemoteRequest::SaslRelayReply { .. }
            | RemoteRequest::SaslRelayLost { .. }
            | RemoteRequest::SaslRelayDone { .. }
            | RemoteRequest::SaslRelayInfo
            | RemoteRequest::XQuery { .. }
            | RemoteRequest::XReply { .. }
            | RemoteRequest::XQueryDone { .. }
            | RemoteRequest::AccountLookup { .. } => return Vec::new(),
        };
        let asker = Asker {
            nick,
            session: Some(session),
            oper: {
                let state = self.node.state();
                state
                    .users
                    .get(&session)
                    .and_then(|u| rules::oper_authority(state, u))
            },
            conn: None,
        };
        match request {
            RemoteRequest::Stats { query, param, .. } => {
                crate::commands::stats::report(self, &asker, query, param.as_deref())
            }
            RemoteRequest::Trace { target, .. } => {
                crate::commands::trace::report(self, &asker, Some(target))
            }
            RemoteRequest::Connect { server, port, .. } => {
                crate::commands::connect::connect_here(self, &asker, server, port.as_deref())
            }
            RemoteRequest::Whois { list, .. } => {
                crate::commands::whois::remote_report(self, &asker, list)
            }
            RemoteRequest::Server { query, .. } => self.answer_server_query(&asker, query),
            // Answered by the border or the user's server (`on_query`), `on_check_query` or `on_spam_query`.
            RemoteRequest::P10 { .. }
            | RemoteRequest::WhoisIdle { .. }
            | RemoteRequest::Iauth { .. }
            | RemoteRequest::IauthReply { .. }
            | RemoteRequest::IauthDone { .. }
            | RemoteRequest::Spam { .. }
            | RemoteRequest::SpamReply { .. }
            | RemoteRequest::SpamDone { .. }
            | RemoteRequest::Sasl { .. }
            | RemoteRequest::SaslAbort { .. }
            | RemoteRequest::Directed { .. }
            | RemoteRequest::P10Numeric { .. }
            | RemoteRequest::SaslRelay { .. }
            | RemoteRequest::SaslRelayReply { .. }
            | RemoteRequest::SaslRelayLost { .. }
            | RemoteRequest::SaslRelayDone { .. }
            | RemoteRequest::SaslRelayInfo
            | RemoteRequest::XQuery { .. }
            | RemoteRequest::XReply { .. }
            | RemoteRequest::XQueryDone { .. }
            | RemoteRequest::AccountLookup { .. } => Vec::new(),
        }
    }

    /// A [`ServerQuery`] of another server's user, as IRCu's handler runs it for a remote `sptr`: its
    /// `hunt_server_cmd` checks `MustBeOper` again with this server's features (`m_time`, `m_version`, `m_motd`:
    /// `HIS_REMOTE`; `ms_info`, `ms_links`, `m_whowas`, `m_names`: always; `ms_admin`, `ms_lusers`, `ms_ping`: never), `481` for anyone
    /// but an operator; then the answer for a user who is not `MyUser` (no `005`, LUSERS without `252`/`254` unless a
    /// operator, WHOWAS capped at 20).
    pub(super) fn answer_server_query(&self, asker: &Asker, query: &ServerQuery) -> Vec<IrcLine> {
        use crate::commands::{
            admin, info, links, lusers, motd, names, ping, time, version, whowas,
        };
        let must_be_oper = match query {
            ServerQuery::Time | ServerQuery::Version | ServerQuery::Motd => self.cfg.his.remote,
            ServerQuery::Info
            | ServerQuery::Links { .. }
            | ServerQuery::Whowas { .. }
            | ServerQuery::Names { .. } => true,
            // `ms_ping` answers any server's PING; the asker's server checked `mo_ping`.
            ServerQuery::Admin | ServerQuery::Lusers | ServerQuery::Ping { .. } => false,
        };
        let nick = asker.nick.as_str();
        if must_be_oper && !asker.is_oper() {
            return vec![numeric::err_noprivileges(&self.cfg.server_name, nick)];
        }
        match query {
            ServerQuery::Time => time::report(self, nick),
            ServerQuery::Version => version::report(self, nick, false),
            ServerQuery::Admin => admin::report(self, nick),
            ServerQuery::Info => info::report(self, nick),
            ServerQuery::Motd => motd::report(self, nick),
            ServerQuery::Lusers => lusers::report(self, nick, asker.is_oper()),
            ServerQuery::Links { mask } => links::report(self, nick, Some(mask)),
            ServerQuery::Whowas { list, count } => whowas::remote_report(self, asker, list, count),
            ServerQuery::Ping { origin } => ping::report(&self.cfg.server_name, origin),
            ServerQuery::Names { list, delayed } => {
                names::remote_report(self, asker, list, *delayed)
            }
        }
    }

    /// `Output::QueryReply` to one of this server's queries: forward the lines; `false` passes it up.
    pub(super) fn on_query_reply(&mut self, id: RequestId, payload: &[u8]) -> bool {
        if !is_server_request(id) {
            return false;
        }
        if self.p10_whois_idle_reply(id, Some(payload)) {
            return true;
        }
        let (conn, answerer) = match self.pending.remove(&id) {
            Some(Pending::Remote { conn, answerer, .. }) => (conn, answerer),
            Some(Pending::CheckAck { conn, key }) => {
                self.check_ack(conn, key, payload);
                return true;
            }
            Some(Pending::SpamAck { token }) => {
                self.spam_ack(token, payload);
                return true;
            }
            Some(Pending::Sasl { conn, attempt, to }) => {
                self.sasl_service_reply(conn, attempt, to, payload);
                return true;
            }
            Some(Pending::SaslRelayAck { key }) => {
                self.sasl_relay_ack(key, Some(payload));
                return true;
            }
            Some(Pending::SaslRelayStatus) => {
                self.sasl_relay_status_reply(Some(payload));
                return true;
            }
            Some(Pending::Stealth { conn, name, kind }) => {
                self.stealth_reply(conn, &name, kind, Some(payload));
                return true;
            }
            Some(Pending::XQueryAck { key }) => {
                self.xquery_ack(key, Some(payload));
                return true;
            }
            Some(Pending::P10CheckAck { key }) => {
                self.p10_check_ack(key, Some(payload));
                return true;
            }
            Some(Pending::AccountLookup { key }) => {
                self.account_lookup_reply(key, Some(payload));
                return true;
            }
            _ => return true,
        };
        let Some(reply) = RemoteReply::decode(payload) else {
            self.label_answer(id, false, |_| {});
            return true;
        };
        // HIS_REWRITE (`s_numeric.c` `do_numeric` 96-99): another server's numerics come from this server, except
        // to an operator (`IsOper`: every operator is network-wide).
        let rewrite =
            (self.cfg.his.rewrite && !self.is_oper(conn)).then(|| self.cfg.server_name.clone());
        let prefix = rewrite.or(answerer);
        let nick = self.nick_of(conn).to_string();
        let mut lines = Vec::new();
        for line in reply.lines {
            // Lines another server formatted: checked again before they reach the client, and kept only as what an
            // answer is: a numeric or a NOTICE, addressed to the asker, from the
            // server asked. A numeric below 100 becomes 1xx (ircu2 `do_numeric`, `s_numeric.c` 88-89).
            let Ok(mut parsed) = crate::line::parse(line.as_bytes()) else {
                continue;
            };
            let code = reply_numeric(&parsed.command);
            // A `PONG` answers an operator's `PING <origin> <server>` (`ms_pong` to the asker): `PONG <server>
            // :<origin>`, from the server asked.
            let pong = parsed.command.eq_ignore_ascii_case("PONG");
            if !(code.is_some() || pong || parsed.command.eq_ignore_ascii_case("NOTICE"))
                || parsed.params.is_empty()
            {
                continue;
            }
            if let Some(code @ 1..100) = code {
                parsed.command = format!("{:03}", code + 100);
            }
            parsed.tags.clear();
            if let Some(p) = &prefix {
                parsed.prefix = Some(p.clone());
            }
            if pong {
                parsed.command = "PONG".to_string();
                parsed.params.truncate(2);
                match &parsed.prefix {
                    Some(p) => parsed.params[0].clone_from(p),
                    None => continue,
                }
            } else {
                parsed.params[0].clone_from(&nick);
            }
            if let Ok(bytes) = parsed.format() {
                lines.push(bytes);
            }
        }
        // Into the labeled capture the query belongs to, if any, one line at a time.
        self.label_answer(id, false, |s| {
            if s.conns.contains_key(&conn) {
                for bytes in lines {
                    s.send_bytes(conn, bytes);
                }
            }
        });
        true
    }

    /// `Output::QueryTimeout` of one of this server's queries: `402`; `false` passes it up.
    pub(super) fn on_query_timeout(&mut self, id: RequestId) -> bool {
        if !is_server_request(id) {
            return false;
        }
        if self.p10_whois_idle_reply(id, None) {
            return true;
        }
        match self.pending.remove(&id) {
            Some(Pending::Remote { conn, server, .. }) => {
                self.label_answer(id, false, |s| s.remote_failed(conn, &server));
            }
            Some(Pending::CheckAck { conn, key }) => self.check_unreachable(conn, key),
            Some(Pending::SpamAck { token }) => self.spam_unreachable(token),
            Some(Pending::Sasl { conn, attempt, .. }) => self.sasl_service_failed(conn, attempt),
            Some(Pending::SaslRelayAck { key }) => self.sasl_relay_ack(key, None),
            Some(Pending::SaslRelayStatus) => self.sasl_relay_status_reply(None),
            Some(Pending::Stealth { conn, name, kind }) => {
                self.stealth_reply(conn, &name, kind, None)
            }
            Some(Pending::XQueryAck { key }) => self.xquery_ack(key, None),
            Some(Pending::P10CheckAck { key }) => self.p10_check_ack(key, None),
            Some(Pending::AccountLookup { key }) => self.account_lookup_reply(key, None),
            _ => {}
        }
        true
    }
}

/// The number of a three-digit numeric command (`001`-`999`), else `None`.
fn reply_numeric(command: &str) -> Option<u16> {
    if command.len() != 3 || !command.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    command.parse().ok().filter(|c| *c > 0)
}
