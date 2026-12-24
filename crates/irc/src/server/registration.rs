//! Registration, quits, closes and the sweep (see the [`super`] module docs).

use ircu3_core::event::Event;
use ircu3_core::ids::SessionId;
use ircu3_core::rules;
use ircu3_core::state::{State, User};
use ircu3_node::io::{InjectOp, Input, RequestId};

use super::hydra::HydraStart;
use super::{
    ConnId, MS, Pending, REASON_CONNECTION_CLOSED, REASON_SESSION_LOST, Server, ServerOutput,
    clean_reason, conn_ctx, conn_ctx_of, myinfo_modes, notice,
};
use crate::commands;
use crate::config::ServerConfig;
use crate::conn::{ConnEvent, Lusers, WelcomeCtx, derive_session_id};
use crate::line::IrcLine;
use crate::numeric;
use crate::render::user_prefix;
use crate::sasl::SaslReply;
use crate::umode;
use crate::view::project;

/// ircu2 `m_nick.c`'s reason for closing an unregistered local client whose nick another client signs on with: here
/// a client whose forced nick (`server/regcheck.rs`) is taken before it registers.
const OVERRIDDEN: &str = "Overridden by other sign on";

/// What a [`ConnEvent::ReadyToRegister`] asks to register.
pub(super) struct RegisterDetails {
    pub(super) nick: String,
    pub(super) ident: String,
    pub(super) realname: String,
    pub(super) account: Option<String>,
    pub(super) invisible: bool,
}

/// What a registration sends after the welcome burst (`s_user.c` `register_user` 436-442 and 488-501):
/// `396` when the host is hidden already (`+x` from `USER` and an account from SASL: `hide_hostmask`), then the user
/// modes from none (`send_umode`, `+iwxz…`, from the new identity), if any.
pub(super) fn registration_modes(server: &str, state: &State, user: &User) -> Vec<IrcLine> {
    let settings = rules::settings(state);
    let host = rules::displayed_host(user, &settings);
    let mut lines = Vec::new();
    if host != user.host {
        lines.push(numeric::rpl_hosthidden(server, &user.nick, &host));
    }
    let flags = umode::Flags::of(user, &Default::default());
    let change = umode::umode_change(&umode::Flags::default(), &flags);
    if !change.is_empty()
        && let Some(prefix) = user_prefix(&user.nick, &user.ident, &host)
    {
        lines.push(umode::mode_line(prefix, &user.nick, &change));
    }
    lines
}

/// The welcome burst's settings under `state`.
pub(super) fn welcome_ctx<'a>(
    cfg: &'a ServerConfig,
    state: &State,
    lusers: Lusers,
) -> WelcomeCtx<'a> {
    let (user_modes, chan_modes, chan_modes_with_param) = myinfo_modes(state);
    WelcomeCtx {
        server_name: &cfg.server_name,
        network: &cfg.network_name,
        version: &cfg.version,
        created: &cfg.created,
        user_modes,
        chan_modes,
        chan_modes_with_param,
        features: rules::features(state),
        nicklen: rules::nicklen(state),
        lusers,
        motd: cfg.motd.as_deref(),
    }
}

impl Server {
    pub(super) fn on_created(&mut self, request: RequestId, event: &Event) {
        let Some(pending) = self.pending.remove(&request) else {
            return;
        };
        let Pending::Register {
            conn,
            generation,
            session,
            nick,
            hydra,
        } = pending
        else {
            match pending {
                Pending::ResumeTake { .. } | Pending::ResumeHold { .. } | Pending::ResumeOp => {
                    self.resume_created(pending, event);
                }
                Pending::Background | Pending::P10Batch { .. } => {}
                _ => self.hydra_created(pending, event),
            }
            return;
        };
        let assigned = self
            .node
            .state()
            .users
            .get(&session)
            .map(|u| u.nick.clone());
        let lusers = self.lusers_registering(conn);
        let Some(client) = self.conns.get_mut(&conn) else {
            // The connection went away while the registration was in flight.
            self.quit(session, REASON_CONNECTION_CLOSED.to_string());
            return;
        };
        if client.reg_request == Some(request) {
            client.reg_request = None;
        }
        // Whatever the outcome, lines waiting for this registration may run now (or keep waiting for a newer one).
        self.resume.insert(conn);
        // IRCu's `register_user`: idle time counts from registration.
        client.last_secs = crate::flood::secs(self.now.mono_ns);
        let Some(assigned) = assigned else {
            // Apply ignored the registration: answer as if the nick were taken.
            let lines = client.conn.reject_nick(
                generation,
                &nick,
                &conn_ctx(&self.cfg, self.node.state(), &self.sasl_relay),
            );
            self.send_lines(conn, &lines);
            return;
        };
        let welcome = welcome_ctx(&self.cfg, self.node.state(), lusers);
        let lines = client
            .conn
            .complete_registration(generation, &assigned, session, &welcome);
        if lines.is_empty() {
            // Superseded meanwhile: the session is not this connection's.
            self.quit(session, REASON_CONNECTION_CLOSED.to_string());
            return;
        }
        let mut modes = Vec::new();
        if let Some(user) = self.node.state().users.get(&session) {
            // `wallops` is mirrored per connection (`crate::umode`).
            client.modes.wallops = user.umodes.wallops;
            modes = registration_modes(&self.cfg.server_name, self.node.state(), user);
        }
        client.conn.shown = project(self.node.state(), self.node.shown(), session);
        self.by_session.insert(session, conn);
        self.send_lines(conn, &lines);
        // The Hydra session's lines (or its `FAIL`) right after the welcome burst.
        self.hydra_registered(conn, session, event, hydra);
        self.checks_registered(conn);
        self.ipcheck_registered(conn);
        self.notice_connect(conn);
        // After the connect notice and IPcheck's, as `register_user` (`hide_hostmask` and `send_umode` come last).
        self.send_lines(conn, &modes);
        // The account backend's operator grant, right after the introduction.
        self.apply_service_oper(conn);
        self.replicate_account_meta(conn);
        self.submit_token(conn);
    }

    /// The account id and flags the backend gave with a login before registration (taken from the connection), when
    /// the introduction did not carry them: a follow-up `UserAccount` for the same name, which brings a first
    /// non-zero id and the flags (ircu2 `ms_account`). Nothing without them or without an account, or when the user
    /// has them already.
    fn replicate_account_meta(&mut self, conn: ConnId) {
        let Some(client) = self.conns.get_mut(&conn) else {
            return;
        };
        let meta = client.conn.take_account_meta();
        if meta == Default::default() {
            return;
        }
        let Some(session) = self.session_of(conn) else {
            return;
        };
        let Some(user) = self.node.state().users.get(&session) else {
            return;
        };
        if user.account_meta == meta {
            return;
        }
        let (Some(account), nick) = (user.account.clone(), user.nick.clone()) else {
            return;
        };
        self.inject(
            conn,
            &nick,
            InjectOp::Account {
                session,
                account,
                id: meta.id,
                flags: (meta.flags != 0).then_some(meta.flags),
            },
        );
    }

    pub(super) fn on_refused(&mut self, request: RequestId, reason: &str) {
        // A query the border could not send for a P10 user's WHOIS (`server/border.rs`).
        if self.p10_whois_idle_reply(request, None) {
            return;
        }
        let Some(pending) = self.pending.remove(&request) else {
            return;
        };
        let not_ready = reason == "not ready";
        match pending {
            Pending::Register {
                conn,
                generation,
                nick,
                ..
            } => {
                let Some(client) = self.conns.get_mut(&conn) else {
                    return;
                };
                if client.reg_request == Some(request) {
                    client.reg_request = None;
                }
                if not_ready {
                    // Retried once the node is Ready.
                    return;
                }
                if reason == "g-lined" {
                    // A G-line matched meanwhile: refused as `admit` refuses.
                    self.refuse_glined(conn);
                    return;
                }
                // A forced nick lost by log order: closed as ircu2 closes an unregistered client whose nick another
                // signs on with (`server/regcheck.rs`).
                let lost = self.nick_in_use(&nick);
                let Some(client) = self.conns.get_mut(&conn) else {
                    return;
                };
                if lost && client.conn.forced_nick() == Some(nick.as_str()) {
                    self.close_conn(conn, OVERRIDDEN);
                    return;
                }
                client.conn.refuse_registration(generation);
                self.resume.insert(conn);
                let s = &self.cfg.server_name;
                let target = client.conn.target().to_string();
                let lines = vec![
                    notice(s, &target, &format!("*** Registration refused: {reason}")),
                    numeric::err_unavailresource(s, &target, &nick, reason),
                ];
                self.send_lines(conn, &lines);
            }
            Pending::Quit { session, reason } => {
                if not_ready {
                    self.pending_quits.push((session, reason));
                } else {
                    // Not retried (e.g. halted): counted for the operator.
                    self.counters.refused_quits += 1;
                }
            }
            Pending::Command { conn, target } => {
                let nick = self.nick_of(conn).to_string();
                let line =
                    numeric::err_unavailresource(&self.cfg.server_name, &nick, &target, reason);
                self.send_lines(conn, &[line]);
            }
            p @ (Pending::ResumeTake { .. } | Pending::ResumeHold { .. } | Pending::ResumeOp) => {
                self.resume_refused(request, p, reason);
            }
            Pending::Remote { conn, server, .. } => self.remote_failed(conn, &server),
            Pending::Background => self.out.push(ServerOutput::Warning {
                text: format!("server op refused: {reason}"),
            }),
            Pending::Link {
                conn,
                server,
                connect,
            } => self.link_refused(conn, &server, connect, reason),
            Pending::P10Batch { link } => self.p10_refused(link, reason),
            Pending::CheckAck { conn, key } => self.check_unreachable(conn, key),
            Pending::SpamAck { token } => self.spam_unreachable(token),
            Pending::CheckNote => {}
            Pending::Sasl { conn, attempt, .. } => self.sasl_service_failed(conn, attempt),
            Pending::SaslRelayAck { key } => self.sasl_relay_ack(key, None),
            Pending::SaslRelayStatus => self.sasl_relay_status_reply(None),
            Pending::Stealth { conn, name, kind } => self.stealth_reply(conn, &name, kind, None),
            Pending::XQueryAck { key } => self.xquery_ack(key, None),
            Pending::P10CheckAck { key } => self.p10_check_ack(key, None),
            Pending::AccountLookup { key } => self.account_lookup_reply(key, None),
            hydra => self.hydra_refused(request, hydra, reason),
        }
    }

    /// Retry what waited for the node to be Ready: pending quits and registrations.
    pub(super) fn retry_pending(&mut self) {
        if !self.ready() {
            return;
        }
        for (session, reason) in std::mem::take(&mut self.pending_quits) {
            self.quit(session, reason);
        }
        let waiting: Vec<(ConnId, ConnEvent)> = self
            .conns
            .iter()
            .filter(|(_, c)| c.reg_request.is_none())
            .filter_map(|(&id, c)| c.conn.pending_ready().map(|e| (id, e)))
            .filter(|(id, e)| match e {
                ConnEvent::ReadyToRegister { .. } => !self.conns[id].conn.registration_refused(),
                ConnEvent::ReadyToAttach { .. } | ConnEvent::Resume { .. } => true,
                _ => false,
            })
            .collect();
        for (id, event) in waiting {
            self.conn_events(id, vec![event]);
        }
    }

    /// Run the lines that waited for the registration of the connections in `resume` (`ClientConn::resume`), after
    /// everything else the current call did (the welcome burst or the `433` goes out first).
    pub(super) fn resume_waiting(&mut self) {
        while let Some(conn) = self.resume.pop_first() {
            let ctx = conn_ctx_of(
                &self.cfg,
                self.node.state(),
                &self.sasl_relay,
                self.conns.get(&conn),
            );
            let now = self.now.mono_ns;
            if let Some(c) = self.conns.get_mut(&conn) {
                let events = c.conn.resume(now, &ctx);
                self.conn_events(conn, events);
            }
        }
    }

    /// Act on a connection's events in order.
    pub(super) fn conn_events(&mut self, conn: ConnId, events: Vec<ConnEvent>) {
        for event in events {
            if !self.conns.contains_key(&conn) {
                return;
            }
            match event {
                ConnEvent::Send(lines) => self.send_lines(conn, &lines),
                ConnEvent::Close(reason) => {
                    self.close_conn(conn, &reason);
                    self.flush_views();
                }
                ConnEvent::Quit(reason) => {
                    self.quit_conn(conn, &reason);
                    self.flush_views();
                }
                ConnEvent::AuthRequest { attempt, request } => {
                    // M4: an address backing off is refused without hashing.
                    if self.auth_backing_off(conn) {
                        self.auth_result(conn, attempt, crate::sasl::AuthResult::Failure, false);
                        continue;
                    }
                    // SASL by a service member (`server/service.rs`), never the host's backend too.
                    if self.sasl_by_service() {
                        self.sasl_to_service(conn, attempt, request);
                        continue;
                    }
                    self.out.push(ServerOutput::AuthRequest {
                        conn,
                        attempt,
                        request,
                    });
                }
                ConnEvent::SaslRelay { attempt, step } => self.sasl_relay_step(conn, attempt, step),
                ConnEvent::SaslRelayEnd { attempt } => self.sasl_relay_end(conn, attempt),
                ConnEvent::AuthCancel { attempt } => {
                    if self.sasl_by_service() {
                        self.sasl_service_abort(conn, attempt);
                        continue;
                    }
                    self.out.push(ServerOutput::AuthCancel { conn, attempt });
                }
                ConnEvent::ReadyToRegister {
                    generation,
                    nick,
                    ident,
                    realname,
                    account,
                    invisible,
                } => {
                    let details = RegisterDetails {
                        nick,
                        ident,
                        realname,
                        account,
                        invisible,
                    };
                    // G-lines, Client blocks (`server/bans.rs`).
                    if self.ready() && !self.admit(conn) {
                        self.flush_views();
                        continue;
                    }
                    // Registration checks (`server/regcheck.rs`): fired now; registration waits for them.
                    if self.ready() && !self.checks_gate(conn, &details) {
                        self.flush_views();
                        continue;
                    }
                    self.try_register(conn, generation, details);
                    self.flush_views();
                }
                ConnEvent::ReadyToAttach {
                    session,
                    token,
                    account,
                } => {
                    if self.ready() && !self.admit_as(conn, session.parse().ok()) {
                        self.flush_views();
                        continue;
                    }
                    self.try_attach(conn, &session, &token, account);
                    self.flush_views();
                }
                ConnEvent::Command(line) => {
                    if self.hydra_gate(conn, &line) {
                        self.flush_views();
                        continue;
                    }
                    if self.hold_behind_oper(conn, &line) {
                        continue;
                    }
                    let before = self.client_ops;
                    let bytes = line.format().map_or(0, |b| b.len());
                    self.count_command(
                        &line.command,
                        bytes,
                        commands::find(&line.command).is_some(),
                    );
                    commands::dispatch(self, conn, &line);
                    self.charge_state_changes(conn, &line.command, self.client_ops - before);
                    self.flush_views();
                }
                ConnEvent::Webirc(params) => self.webirc(conn, &params),
                ConnEvent::LoggedIn { account } => {
                    self.logged_in(conn, account);
                    self.flush_views();
                }
                e @ (ConnEvent::ResumeCap { .. } | ConnEvent::Resume { .. }) => {
                    self.resume_event(conn, e);
                    self.flush_views();
                }
                ConnEvent::LabelStart(label) => self.label_start(conn, label),
                ConnEvent::LabelEnd => self.label_end(conn),
                ConnEvent::ReadGate { paused } => self.read_gate(conn, paused),
            }
        }
        // Registration checks that do not wait for SASL go out once nick, user and lookups are in.
        self.checks_early(conn);
    }

    pub(super) fn try_register(&mut self, conn: ConnId, generation: u64, details: RegisterDetails) {
        let RegisterDetails {
            nick,
            ident,
            realname,
            account,
            invisible,
        } = details;
        if !self.ready() {
            // Retried once the node is Ready (`retry_pending`).
            return;
        }
        // A nick a registration check forced (`server/regcheck.rs`) taken meanwhile: ircu2's `m_nick.c` closes an
        // unregistered local client whose nick another signs on with.
        if self.nick_in_use(&nick)
            && self.conns.get(&conn).and_then(|c| c.conn.forced_nick()) == Some(nick.as_str())
        {
            self.close_conn(conn, OVERRIDDEN);
            return;
        }
        if self.nick_in_use(&nick) {
            let ctx = conn_ctx(&self.cfg, self.node.state(), &self.sasl_relay);
            if let Some(client) = self.conns.get_mut(&conn) {
                let lines = client.conn.reject_nick(generation, &nick, &ctx);
                self.send_lines(conn, &lines);
                self.resume.insert(conn);
            }
            return;
        }
        if !self.conns.contains_key(&conn) {
            return;
        }
        let session = derive_session_id(self.node.origin(), self.next_session);
        self.next_session += 1;
        // A connection with the Hydra cap starts a Hydra session with its registration (hydra.md "Starting a
        // session"): the introduction carries the first token's hash.
        let hydra = self.hydra_start(conn, session, account.as_deref());
        let token_hash = match &hydra {
            Some(HydraStart::Asked { token }) => Some(crate::hydra::token_hash(token)),
            _ => None,
        };
        let Some(client) = self.conns.get(&conn) else {
            return;
        };
        let host = client.conn.host().to_string();
        let state = self.node.state();
        // `UserIntroduce`: the IP, TLS (`+z`) and every user mode `USER` asked for (`m_user.c`).
        let peer = &client.conn.peer;
        let host_hiding = rules::settings(state).host_hiding;
        let flags = umode::registration_flags(client.conn.user_modes(), peer.tls, host_hiding);
        // The login's account id and flags go with the account, as ircu2's introduction carries them (`umode_str`).
        let account_meta = if account.is_some() {
            client.conn.account_meta()
        } else {
            Default::default()
        };
        let op = InjectOp::Introduce {
            session,
            nick: nick.clone(),
            ident,
            host,
            ip: peer.ip.clone(),
            realname,
            account,
            umodes: flags.replicated(),
            tls: peer.tls,
            invisible: invisible || flags.invisible,
            hydra: token_hash,
            account_id: account_meta.id,
            account_flags: account_meta.flags,
            // The node keeps it only under rules 2 (`rules::TLS_FINGERPRINT_RULES`).
            tls_fingerprint: peer.cert_sha256.clone().filter(|_| peer.tls),
        };
        let request = self.alloc_request();
        if let Some(client) = self.conns.get_mut(&conn) {
            client.reg_request = Some(request);
        }
        self.pending.insert(
            request,
            Pending::Register {
                conn,
                generation,
                session,
                nick,
                hydra,
            },
        );
        self.node_input(Input::Inject { request, op });
    }

    /// SASL after registration (the IRCu fork's `sasl.c` 380-398 with services' account and
    /// `hide_hostmask`): `UserAccount`, then `396` if `+x` hides the host from now on, `900` with the identity
    /// the account gives, and `903`.
    fn logged_in(&mut self, conn: ConnId, account: String) {
        let Some(session) = self.session_of(conn) else {
            return;
        };
        let state = self.node.state();
        let Some(user) = state.users.get(&session) else {
            return;
        };
        // IRCu's account rules: an account is fixed once set (here by the services before the login ended): `907`, no rename.
        // The login's own account, which relayed P10 services set with `AC` before they answer (ircu2 `sasl.c`
        // 377-388): `900` and `903`, nothing more to apply.
        if let Some(current) = user.account.clone() {
            let nick = user.nick.clone();
            let s = self.cfg.server_name.clone();
            let lines = if current.eq_ignore_ascii_case(&account) {
                let host = rules::displayed_host(user, &rules::settings(state)).into_owned();
                let mask = user_prefix(&nick, &user.ident, &host).unwrap_or_default();
                vec![
                    SaslReply::LoggedIn {
                        account: current.clone(),
                    }
                    .to_line(&s, &nick, &mask),
                    SaslReply::Success.to_line(&s, &nick, ""),
                ]
            } else {
                vec![SaslReply::Already.to_line(&s, &nick, "")]
            };
            if let Some(c) = self.conns.get_mut(&conn) {
                c.conn.adopt_account(&current);
                c.conn.take_account_meta();
            }
            self.reply(conn, lines);
            return;
        }
        let settings = rules::settings(state);
        let mut after = user.clone();
        after.account = Some(account.clone());
        let host = rules::displayed_host(&after, &settings).into_owned();
        let s = self.cfg.server_name.clone();
        let nick = user.nick.clone();
        let mask = user_prefix(&nick, &user.ident, &host).unwrap_or_default();
        let meta = self
            .conns
            .get_mut(&conn)
            .map(|c| c.conn.take_account_meta())
            .unwrap_or_default();
        // The `396` of the host change is the view diff's (`HostChange`).
        let lines = vec![
            SaslReply::LoggedIn {
                account: account.clone(),
            }
            .to_line(&s, &nick, &mask),
            SaslReply::Success.to_line(&s, &nick, ""),
        ];
        self.inject(
            conn,
            &nick,
            InjectOp::Account {
                session,
                account,
                id: meta.id,
                flags: (meta.flags != 0).then_some(meta.flags),
            },
        );
        self.reply(conn, lines);
        // Operator classes: the account backend's operator grant, at once.
        self.apply_service_oper(conn);
    }

    /// Submit a quit for `session`, or queue it while the node is not Ready.
    pub(super) fn quit(&mut self, session: SessionId, reason: String) {
        let reason = clean_reason(&reason);
        if !self.ready() {
            self.pending_quits.push((session, reason));
            return;
        }
        let request = self.alloc_request();
        self.pending.insert(
            request,
            Pending::Quit {
                session,
                reason: reason.clone(),
            },
        );
        self.node_input(Input::Inject {
            request,
            op: InjectOp::Quit { session, reason },
        });
    }

    /// Close `conn` from the server side: `ERROR`, [`ServerOutput::ClientClose`], and a quit if it was registered.
    ///
    /// The `ERROR` is IRCu `exit_client`'s for a local client (`s_misc.c` 421-436): `Closing Link: <nick> by <killer>
    /// (<comment>)`, `cli_name(IsServer(killer) ? &his : killer)`. Every server-side close in ircu2 passes `&me` as
    /// the killer (ping timeout `ircd.c` 454, Excess Flood `s_bsd.c` 900, G-lines `gline.c` 335 and `s_conf.c` 1203,
    /// registration refusals `s_auth.c` 553-745, throttling 1551, registration timeout 1007-1022, WEBIRC
    /// `m_webirc.c` 112-133, CLOSE `s_bsd.c` 534), and `&me` is `STAT_ME`, not `IsServer`: so this server's real name,
    /// whatever the HIS settings. `<nick>` is `cli_name(victim)`: the nick, also one given before registration, and
    /// empty without one (`Closing Link:  by …`). ircu3's own closes (SASL failures, Hydra, resume, a session lost in
    /// a merge) use the same form.
    pub(super) fn close_conn(&mut self, conn: ConnId, reason: &str) {
        let Some(client) = self.conns.get(&conn) else {
            return;
        };
        let mut error = IrcLine {
            command: "ERROR".to_string(),
            ..IrcLine::default()
        };
        let nick = client.conn.reg.nick.as_deref().unwrap_or("");
        numeric::push_text(
            &mut error,
            &format!(
                "Closing Link: {nick} by {} ({})",
                self.cfg.server_name,
                clean_reason(reason)
            ),
        );
        self.send_lines(conn, &[error]);
        self.drop_conn(conn, reason, Some(reason));
    }

    /// The client of `conn` quit itself (`QUIT`, an unregistered `POST`): [`ServerOutput::ClientClose`] and a quit if
    /// it was registered, but no `ERROR` (IRCu `exit_client`, `s_misc.c` 421-422: `victim != cli_from(killer)` is false
    /// for a client's own quit, "the source knows already"). A labeled `QUIT` stays unanswered, as in ircu2's
    /// labeled-response (`exit_client` drops a local client's captures, `label_capture_client_gone`): no `ACK`, the
    /// connection closing is the answer.
    pub(super) fn quit_conn(&mut self, conn: ConnId, reason: &str) {
        self.label_conn_gone(conn, false);
        self.drop_conn(conn, reason, Some(reason));
    }

    /// Forget `conn`; quit its session (with `reason`) if registered. `close`: also tell the host to close it.
    pub(super) fn drop_conn(&mut self, conn: ConnId, reason: &str, close: Option<&str>) {
        if !self.conns.contains_key(&conn) {
            return;
        }
        self.label_conn_gone(conn, close.is_some());
        let Some(client) = self.conns.remove(&conn) else {
            return;
        };
        self.count_closed(conn, client.first_secs);
        self.lookup_left(&client);
        self.checks_left(&client);
        self.sasl_relay_left(conn, &client);
        self.slines_left(conn);
        self.listeners = None;
        self.ipcheck_left(&client);
        if let Some(error) = close {
            self.out.push(ServerOutput::ClientClose {
                conn,
                error: clean_reason(error),
            });
        }
        if let Some(session) = client.conn.session {
            if self.by_session.get(&session) == Some(&conn) {
                self.by_session.remove(&session);
            }
            if self.hydra_left(&client, session, reason) {
                return;
            }
            if self.resume_left(&client, session, reason) {
                return;
            }
            self.notice_exit(session, &client.conn.peer.ip, reason);
            // A session already gone from the state (a frozen view) has nothing to quit.
            if !self.ready() || self.node.state().users.contains_key(&session) {
                self.quit(session, reason.to_string());
            }
        }
    }

    pub(super) fn sweep(&mut self) {
        self.check_ready();
        self.userload_tick();
        let now = self.now.mono_ns;
        let ids: Vec<ConnId> = self.conns.keys().copied().collect();
        for id in ids {
            self.sync_lag_exempt(id);
            let ctx = conn_ctx_of(
                &self.cfg,
                self.node.state(),
                &self.sasl_relay,
                self.conns.get(&id),
            );
            if let Some(c) = self.conns.get_mut(&id) {
                let events = c.conn.on_sweep(now, &ctx);
                self.conn_events(id, events);
            }
        }
        if self.ready() {
            let limit = self.cfg.ghost_close_ms.saturating_mul(MS);
            let lost: Vec<ConnId> = self
                .conns
                .iter()
                .filter(|(_, c)| {
                    c.conn
                        .ghost_since
                        .is_some_and(|t| now.saturating_sub(t) >= limit)
                })
                .map(|(&id, _)| id)
                .collect();
            for id in lost {
                self.close_conn(id, REASON_SESSION_LOST);
            }
        }
        self.ipcheck_expire();
        self.lookup_timeouts();
        self.hydra_sweep();
        self.resume_sweep();
        self.p10_sweep();
        self.xquery_sweep();
        self.account_lookup_sweep();
        self.sasl_relay_poll();
        self.label_sweep();
        self.visibility_sweep();
        self.retry_pending();
        self.flush_views();
        self.schedule_sweep();
    }
}
