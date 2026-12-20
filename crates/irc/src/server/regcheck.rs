//! Registration checks of this server's connections (the state machine and reply grammar
//! are [`crate::regcheck`]): when they fire, how they reach their server, their timeouts, and what a reply does.
//!
//! - **Fire point.** A check with `wait_for_sasl` fires when the connection is ready to register (its
//!   `ReadyToRegister`: after DNS, ident, `WEBIRC` and `CAP END`), after the G-line and `Client` block checks and
//!   before the nick is taken; one without fires as soon as nick, user and the lookups are in. Every check fires once
//!   per connection. A check this node disables (`[registration] disable_checks`) is skipped and counted.
//! - **Hold.** The registration waits until every check is settled ([`crate::regcheck::ConnChecks::settled`]); its
//!   waiting lines stay queued meanwhile. A settled check re-emits the connection's outstanding `ReadyToRegister`,
//!   which then registers as without checks. `NO` (or an unreachable `on_unreachable = "reject"` check) closes the
//!   connection with the reason, as ircu2's `iauth_cmd_kill` (`ERROR :Closing Link: <nick> by <server> (<reason>)`).
//! - **Forced nick** (`NICK <nick>`, only with `[registration] forced_nick`; ircu2 PR #97's iauth `f`): the nick is
//!   cut and checked as a `NICK` is (`do_nick_name`), then against the nick jupes and the nicks in use; one that
//!   passes is the client's from then on (`:<old> NICK :<nick>` if it had another) and releases any check waiting for
//!   one. One that does not (or none at all) is not applied: the client keeps its nick and is told nothing, and the
//!   check holds registration until it forces a usable nick (PR #97's `AR_IAUTH_NEEDS_NICK`) or its timeout releases
//!   it. Either way the client's own `NICK` is ignored until it registers. A forced nick someone else takes before
//!   the client registers closes the client with ircu2's `Overridden by other sign on` (`m_nick.c`: an unregistered
//!   local client holding a nick loses it to a sign-on).
//! - **Transport** (`Server::verdict_route`, shared with the S-line verdicts). `server` names a P10 server of the
//!   replicated P10 state or a service member. A P10 server: the check goes to the gateway member hosting the P10
//!   border with a [`RemoteRequest::Iauth`] query frame; the border asks the P10 server (`server/border/xquery.rs`) and
//!   its acknowledgement says whether the `XQ` went out; the replies come back as [`RemoteRequest::IauthReply`]
//!   queries, accepted only from the member that is the P10 border. A service member (`Route::Service`, service-members.md §6): the same query frames
//!   go to it directly, and its replies count only while its grant holds `query.answer`. Anything else (another mesh
//!   member, no border, a refused or unanswered query frame): the check is unreachable.
//! - **Timers.** A check's deadline arms an early sweep wake-up; every sweep times out what is due.
//! - **Handover.** The checks are part of each connection's state, the keys index and the border's tokens part of the
//!   server's, all in the blob; the node's pending query frames travel with the node.

use ircu3_core::ids::OriginId;
use ircu3_core::regcheck::{QueryFields, RegCheck};
use ircu3_node::io::Input;

use super::border::{XqAsker, XqKind};
use super::registration::RegisterDetails;
use super::{Client, ConnId, MS, Pending, Server, ServerOutput};
use crate::conn::ConnState;
use crate::line::IrcLine;
use crate::numeric;
use crate::regcheck::{Action, CheckRun, Route, Status, auth_notice, enabled};
use crate::remote::{IauthAck, RemoteReply, RemoteRequest};

impl Server {
    /// The signed config's registration checks.
    fn net_checks(&self) -> Vec<RegCheck> {
        self.node
            .state()
            .network
            .as_ref()
            .map(|n| n.registration_checks.clone())
            .unwrap_or_default()
    }

    /// The `ReadyToRegister` of `conn` with `details`: fire the checks not fired yet; `true` when registration may
    /// go on now (no checks, or all settled).
    pub(super) fn checks_gate(&mut self, conn: ConnId, details: &RegisterDetails) -> bool {
        let Some(c) = self.conns.get(&conn) else {
            return false;
        };
        if c.checks.ready {
            return c.checks.settled();
        }
        let checks = self.net_checks();
        if checks.is_empty() && c.checks.is_empty() {
            return true;
        }
        let fields = Fields {
            nick: details.nick.clone(),
            user: details.ident.clone(),
            realname: details.realname.clone(),
            account: details.account.clone(),
        };
        self.checks_fire(conn, &checks, &fields, true);
        let Some(c) = self.conns.get_mut(&conn) else {
            return false;
        };
        c.checks.ready = true;
        c.checks.settled()
    }

    /// After `conn`'s events: fire the checks that do not wait for SASL once nick, user and lookups are in.
    pub(super) fn checks_early(&mut self, conn: ConnId) {
        let Some(c) = self.conns.get(&conn) else {
            return;
        };
        if c.checks.ready || c.conn.state != ConnState::Registering {
            return;
        }
        let Some(network) = self.node.state().network.as_ref() else {
            return;
        };
        if !network
            .registration_checks
            .iter()
            .any(|k| !k.wait_for_sasl && !c.checks.considered(&k.name))
        {
            return;
        }
        let Some(preview) = c.conn.registration_preview() else {
            return;
        };
        let checks = network.registration_checks.clone();
        let fields = Fields {
            nick: preview.nick,
            user: preview.ident,
            realname: preview.realname,
            account: preview.account,
        };
        self.checks_fire(conn, &checks, &fields, false);
    }

    /// Fire every check of `checks` not considered yet for `conn` (`late`: the `wait_for_sasl` ones too).
    fn checks_fire(&mut self, conn: ConnId, checks: &[RegCheck], fields: &Fields, late: bool) {
        let disabled = self.cfg.disabled_checks.clone();
        for (check, on) in enabled(checks, &disabled) {
            let Some(c) = self.conns.get_mut(&conn) else {
                return;
            };
            if c.checks.considered(&check.name) || (!late && check.wait_for_sasl) {
                continue;
            }
            c.checks.considered.push(check.name.clone());
            if !on {
                self.check_stats
                    .entry(check.name.clone())
                    .or_default()
                    .disabled += 1;
                continue;
            }
            self.check_send(conn, check, fields);
        }
    }

    /// Send `check` for `conn`: the run is recorded first, so an unreachable answer during the send finds it.
    fn check_send(&mut self, conn: ConnId, check: &RegCheck, fields: &Fields) {
        let Some(c) = self.conns.get(&conn) else {
            return;
        };
        let ip = c.conn.peer.ip.clone();
        let host = match c.conn.host() {
            "" => ip.clone(),
            h => h.to_string(),
        };
        let query = match check.template() {
            Ok(t) => t.render(&QueryFields {
                nick: &fields.nick,
                user: &fields.user,
                ip: &ip,
                host: &host,
                account: fields.account.as_deref(),
                realname: &fields.realname,
                certfp: c.conn.peer.cert_sha256.as_deref().unwrap_or_default(),
            }),
            // `NetConfig::check` refuses a config with a bad template: never here.
            Err(_) => String::new(),
        };
        self.next_check_key += 1;
        let key = self.next_check_key;
        // A service member directly, a P10 server through the border (as the S-line verdicts, `server/sline.rs`).
        let found = self.verdict_route(&check.server);
        let route = found.unwrap_or(Route::Unreachable);
        let deadline = self
            .now
            .mono_ns
            .saturating_add(u64::from(check.timeout_ms).saturating_mul(MS));
        let run = CheckRun {
            name: check.name.clone(),
            kind: check.kind,
            server: check.server.clone(),
            key,
            route,
            ack: None,
            hold: check.hold,
            on_unreachable: check.on_unreachable,
            escalated: false,
            status: Status::Waiting,
            deadline,
            timed_out: false,
            nick_wanted: false,
        };
        if let Some(c) = self.conns.get_mut(&conn) {
            c.checks.runs.push(run);
        }
        self.check_index.insert(key, conn);
        self.p10_wake(deadline);
        if query.is_empty() || found.is_none() {
            self.check_unreachable(conn, key);
            return;
        }
        self.check_stats.entry(check.name.clone()).or_default().sent += 1;
        match route {
            Route::Unreachable => self.check_unreachable(conn, key),
            Route::Remote { border: to } | Route::Service { member: to } => {
                let id = self.alloc_check_request();
                if let Some(run) = self
                    .conns
                    .get_mut(&conn)
                    .and_then(|c| c.checks.run_mut(key))
                {
                    run.ack = Some(id);
                }
                self.pending.insert(id, Pending::CheckAck { conn, key });
                let payload = RemoteRequest::Iauth {
                    key,
                    server: check.server.clone(),
                    query,
                }
                .encode();
                self.node_input(Input::Query { id, to, payload });
            }
        }
    }

    /// Check `key` of `conn` cannot be asked.
    pub(super) fn check_unreachable(&mut self, conn: ConnId, key: u64) {
        let Some(c) = self.conns.get_mut(&conn) else {
            return;
        };
        let actions = c.checks.on_unreachable(key, &mut self.check_stats);
        self.check_actions(conn, actions);
    }

    /// The border's acknowledgement of check `key` of `conn` (`payload`: an [`IauthAck`]).
    pub(super) fn check_ack(&mut self, conn: ConnId, key: u64, payload: &[u8]) {
        if let Some(run) = self
            .conns
            .get_mut(&conn)
            .and_then(|c| c.checks.run_mut(key))
        {
            run.ack = None;
        }
        if IauthAck::decode(payload) != Some(IauthAck::Sent) {
            self.check_unreachable(conn, key);
        }
    }

    /// A reply `text` to check `key`, relayed by the border or given by the service member `from`. Only the member the
    /// check was sent to counts.
    pub(super) fn check_reply(&mut self, from: OriginId, key: u64, text: &str) {
        let Some(&conn) = self.check_index.get(&key) else {
            return;
        };
        let Some(c) = self.conns.get_mut(&conn) else {
            return;
        };
        let Some(run) = c.checks.runs.iter().find(|r| r.key == key) else {
            return;
        };
        let expected = match run.route {
            Route::Unreachable => None,
            Route::Remote { border } => Some(border),
            Route::Service { member } => Some(member),
        };
        if Some(from.server) != expected {
            return;
        }
        let actions = c.checks.on_reply(key, text, &mut self.check_stats);
        self.check_actions(conn, actions);
    }

    /// Notices to `conn`, a forced nick, or its rejection; then registration goes on if every check is settled.
    fn check_actions(&mut self, conn: ConnId, actions: Vec<Action>) {
        for action in actions {
            match action {
                Action::Notice(text) => self.send_lines(conn, &[auth_notice(&text)]),
                Action::Reject(reason) => {
                    self.close_conn(conn, &reason);
                    self.flush_views();
                    return;
                }
                Action::ForceNick { key, nick } => self.force_nick(conn, key, &nick),
            }
        }
        self.checks_release(conn);
    }

    /// Check `key`'s `NICK <nick>` for `conn` (see the module docs). Ignored without `[registration] forced_nick`.
    fn force_nick(&mut self, conn: ConnId, key: u64, nick: &str) {
        if !self.cfg.forced_nick {
            return;
        }
        let ctx = super::conn_ctx(&self.cfg, self.node.state(), &self.sasl_relay);
        // ircu2 PR #97 `iauth_cmd_nick_forced`: cut at NICKLEN and at a `~`, then `do_nick_name`, `isNickJuped` and
        // `FindClient`.
        let wanted = nick.split('~').next().unwrap_or_default();
        let usable = crate::conn::parse_nick(wanted, ctx.nicklen).filter(|n| {
            let folded = ircu3_core::rules::casefold_rfc1459(n);
            let juped = ctx
                .nick_jupes
                .iter()
                .any(|j| ircu3_core::rules::casefold_rfc1459(j) == folded);
            !juped && !self.nick_in_use(n)
        });
        let Some(c) = self.conns.get_mut(&conn) else {
            return;
        };
        let Some(n) = usable else {
            c.checks.nick_failed(key);
            c.conn.lock_nick();
            return;
        };
        c.checks.nick_applied();
        if let Some(line) = c.conn.force_nick(&n) {
            self.send_lines(conn, &[line]);
        }
    }

    /// Every check of `conn` is settled while its registration waits: re-emit its `ReadyToRegister`.
    fn checks_release(&mut self, conn: ConnId) {
        let Some(c) = self.conns.get(&conn) else {
            return;
        };
        if !c.checks.settled() || c.reg_request.is_some() || c.conn.registration_refused() {
            return;
        }
        if let Some(event) = c.conn.pending_ready() {
            self.conn_events(conn, vec![event]);
            self.flush_views();
        }
    }

    /// Every sweep (and early wake-up): time out what is due, release what that settles, arm the next wake-up.
    pub(super) fn checks_tick(&mut self) {
        if self.check_index.is_empty() {
            return;
        }
        let now = self.now.mono_ns;
        let conns: Vec<ConnId> = self.check_index.values().copied().collect();
        let mut next: Option<u64> = None;
        for conn in conns {
            let Some(c) = self.conns.get_mut(&conn) else {
                continue;
            };
            let was = c.checks.settled();
            c.checks.on_time(now, &mut self.check_stats);
            next = match (next, c.checks.next_deadline()) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            if !was && c.checks.settled() {
                self.checks_release(conn);
            }
        }
        if let Some(due) = next {
            self.p10_wake(due);
        }
    }

    /// `client` (`conn`) is gone: forget its checks; a check still waiting while it registered is told the client
    /// left (iauthd-c PR #2 sends `DISCONNECT`).
    pub(super) fn checks_left(&mut self, client: &Client) {
        let registering = client.conn.state == ConnState::Registering;
        for run in &client.checks.runs {
            self.check_index.remove(&run.key);
            if !registering || run.status != Status::Waiting {
                continue;
            }
            match run.route {
                Route::Unreachable => {}
                Route::Remote { border } | Route::Service { member: border } => {
                    let id = self.alloc_check_request();
                    self.pending.insert(id, Pending::CheckNote);
                    let payload = RemoteRequest::IauthDone {
                        key: run.key,
                        disconnect: true,
                    }
                    .encode();
                    self.node_input(Input::Query {
                        id,
                        to: border,
                        payload,
                    });
                }
            }
        }
    }

    /// `conn` registered: its checks are over (iauthd-c forgets the request once ircd accepts the client).
    pub(super) fn checks_registered(&mut self, conn: ConnId) {
        let Some(c) = self.conns.get_mut(&conn) else {
            return;
        };
        let runs = std::mem::take(&mut c.checks);
        for run in runs.runs {
            self.check_index.remove(&run.key);
        }
    }

    /// A server request id for a check message: like any, but never part of a labeled-response capture (a check
    /// fired by a labeled `CAP END` must not keep its `ACK` waiting).
    pub(super) fn alloc_check_request(&mut self) -> ircu3_node::io::RequestId {
        self.next_request += 1;
        ircu3_node::io::RequestId(super::SERVER_REQUEST_BIT | self.next_request)
    }

    /// A registration check message of the mesh's query frames from `from` (`RemoteRequest::Iauth*`): answered here;
    /// `false` for any other request.
    pub(super) fn on_check_query(
        &mut self,
        from: OriginId,
        id: ircu3_node::io::RequestId,
        request: &RemoteRequest,
    ) -> bool {
        let reply = match request {
            RemoteRequest::Iauth { key, server, query } => {
                let sent = self.node.is_p10_gateway()
                    && self.xq_ask(XqKind::Iauth, XqAsker::Remote(from), *key, server, query);
                if sent {
                    IauthAck::Sent
                } else {
                    IauthAck::Unreachable
                }
                .encode()
            }
            RemoteRequest::IauthReply { key, text } => {
                // Only the P10 border relays replies, and a service member with `query.answer` gives its own
                // (`check_reply` also checks it is the member asked), to a check of this server's client or, on the
                // P10 border, to one a P10 server asked (`border/p10_checks.rs`).
                if (self.node.p10_gateway() == Some(from.server)
                    || self.service_may(from.server, ircu3_core::service::Scope::QueryAnswer))
                    && !self.p10_check_reply(from, *key, text)
                {
                    self.check_reply(from, *key, text);
                }
                RemoteReply::default().encode()
            }
            RemoteRequest::IauthDone { key, disconnect } => {
                if self.node.is_p10_gateway() {
                    self.xq_done(XqKind::Iauth, XqAsker::Remote(from), *key, *disconnect);
                }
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

    /// A warning for each name of `[registration] disable_checks` the signed config has no check of (at start, on a
    /// REHASH and when a hot reload restores the server).
    pub(super) fn warn_unknown_disabled_checks(&mut self) {
        let Some(network) = self.node.state().network.as_ref() else {
            return;
        };
        let unknown: Vec<String> = self
            .cfg
            .disabled_checks
            .iter()
            .filter(|d| !network.registration_checks.iter().any(|c| &c.name == *d))
            .cloned()
            .collect();
        for name in unknown {
            self.out.push(ServerOutput::Warning {
                text: format!(
                    "[registration] disable_checks names {name:?}, which is no registration check of the signed \
                     network config"
                ),
            });
        }
    }

    /// `STATS b` (and `STATS iauth`): a header, then per check of the signed config `<flag><name> <server> <kind>`
    /// and its counters, `-` before a check this node disables (iauthd-c's `iauth_xquery` stats flag a service that
    /// is not configured the same way); `249` lines (ircu2 relays iauthd's stats as `RPL_STATSDEBUG`).
    pub(crate) fn checks_report(&self, s: &str, n: &str) -> Vec<IrcLine> {
        let line = |text: &str| numeric::text_reply(s, numeric::RPL_STATSDEBUG, n, &[], text);
        let mut out = vec![line(
            "check server kind sent ok no more again timeout unreachable disabled",
        )];
        for check in self.net_checks() {
            let off = self.cfg.disabled_checks.iter().any(|d| d == &check.name);
            let st = self
                .check_stats
                .get(&check.name)
                .copied()
                .unwrap_or_default();
            let kind = match check.kind {
                ircu3_core::regcheck::CheckKind::Dronecheck => "dronecheck",
                ircu3_core::regcheck::CheckKind::Verify => "verify",
                ircu3_core::regcheck::CheckKind::Custom => "custom",
            };
            out.push(line(&format!(
                "{}{} {} {kind} {} {} {} {} {} {} {} {}{}",
                if off { '-' } else { ' ' },
                check.name,
                check.server,
                st.sent,
                st.ok,
                st.no,
                st.more,
                st.again,
                st.timeout,
                st.unreachable,
                st.disabled,
                if off { " (disabled)" } else { "" },
            )));
        }
        out
    }
}

/// The registration data a check is built from (the `ReadyToRegister`'s, or the connection's preview).
struct Fields {
    nick: String,
    user: String,
    realname: String,
    account: Option<String>,
}
