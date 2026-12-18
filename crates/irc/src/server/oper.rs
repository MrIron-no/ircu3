//! `OPER` (IRCu's `m_oper.c`), services' operator grants, and the per-connection user modes (see [`crate::oper`]).
//!
//! - `OPER <name> <password>`: an operator gets `381` again (IRCu's `mo_oper`). Otherwise `461` without both
//!   parameters; no `[[oper]]` entry named `name` whose hosts match the client: `491`; the entry lists certificate
//!   fingerprints and the client presented none of them (a second factor): `532`; the entry's class is not defined by
//!   the network config or its scope names no member: `491` and a `SNO_OLDREALOP` notice `Operator grant for …
//!   refused`; else the host checks the password ([`ServerOutput::OperRequest`], argon2 off the server's thread) and
//!   the result gives `464`, or the operator: `+o` with `+w`, `+s` and `+g`, the mask gaining `SNO_OPERDEFAULT`; the
//!   client sees the `MODE` change, `381` and a `NOTICE` naming its class and scope (ircu3's). Every failure is a
//!   `SNO_OLDREALOP` notice `Failed OPER attempt by …`, a success a `SNO_OLDSNO` notice `… is now operator` (no
//!   `(O)`). One check at a time per connection: an `OPER` while one is out is ignored. The grant
//!   (`OperGrant::Oper`) is replicated (`UserMode` `Oper`): every operator is network-wide.
//! - **Services**: an account backend's login result may carry an operator grant
//!   ([`crate::sasl::ServiceOper`]); it is applied right after the user's introduction (or at once for a login after
//!   registration) as an `OperGrant::Service`. A grant naming an unknown class or a non-member is refused with a
//!   warning notice; the login stands. Not for `EXTERNAL` logins.
//! - **De-oper**: `-o` (a `Deoper`); an `OPER` grant whose class the network config dropped is removed by apply on
//!   every node, and this server then shows its client `MODE -o` ([`Server::sync_deopered`]); a `REHASH` that removes
//!   or changes an `[[oper]]` entry de-opers the users of this server that used it ([`Server::deoper_removed_entries`]).

use std::collections::BTreeMap;

use ircu3_core::event::{Event, Payload, ServiceAct, UserModeChange};
use ircu3_core::ids::{ServerId, SessionId};
use ircu3_core::oper::{Authority, OperGrant, OperScope, Target};
use ircu3_core::p10::{P10Op, P10Source, UserOpMode};
use ircu3_core::privs::Priv;
use ircu3_core::rules;
use ircu3_node::io::InjectOp;
use serde::{Deserialize, Serialize};

use super::{ConnId, Server, ServerOutput};
use crate::conn::ConnState;
use crate::line::{IrcLine, parse};
use crate::numeric;
use crate::oper::{
    LocalModes, OperRequest, OperResult, Umodes, find_block, oper_grant, set_user_mode,
    umode_change,
};
use crate::render::user_prefix;
use crate::sasl::ServiceOper;
use crate::snomask::{
    SNO_ALL, SNO_OLDREALOP, SNO_OLDSNO, SNO_OPERDEFAULT, SNO_OPERKILL, SNO_SERVKILL, text,
};

/// Commands held behind one `OPER` check at most.
pub const MAX_HELD_LINES: usize = 100;
/// `464 ERR_PASSWDMISMATCH`.
pub const ERR_PASSWDMISMATCH: &str = "464";
/// `381 RPL_YOUREOPER`.
pub const RPL_YOUREOPER: &str = "381";
/// `491 ERR_NOOPERHOST`.
pub const ERR_NOOPERHOST: &str = "491";
/// `532 ERR_TLSCLIFINGERPRINT`.
pub const ERR_TLSCLIFINGERPRINT: &str = "532";

/// An `OPER` waiting for the host's password check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PendingOper {
    attempt: u64,
    /// The grant a matching password gives (before operator classes a blob held the entry's name, `global` and `privs`
    /// here; such a check reads as no grant and answers `464`).
    #[serde(default)]
    grant: Option<OperGrant>,
}

fn text_reply(server: &str, code: &str, nick: &str, text: &str) -> IrcLine {
    let mut line = numeric::numeric(server, code, nick, Vec::new());
    numeric::push_text(&mut line, text);
    line
}

impl Server {
    /// The per-connection user modes of `conn` (defaults if it does not exist). For a user this server
    /// owns, the operator grant is the replicated one.
    pub(crate) fn local_modes(&self, conn: ConnId) -> LocalModes {
        let mut modes = self
            .conns
            .get(&conn)
            .map(|c| c.modes.clone())
            .unwrap_or_default();
        if let Some(replicated) = self.replicated_oper(conn) {
            modes.oper = replicated;
        }
        modes
    }

    /// The replicated operator grant of `conn`'s user when this server owns it (`Some(None)`: not an operator); `None`
    /// for a user owned elsewhere (a demoted Hydra primary) or without a user.
    pub(crate) fn replicated_oper(&self, conn: ConnId) -> Option<Option<OperGrant>> {
        let state = self.node.state();
        let user = state.users.get(&self.session_of(conn)?)?;
        (user.owner.server == self.node.origin().server).then(|| user.oper.clone())
    }

    /// What `conn` may do as an operator now: the replicated grant of its session ([`oper_grant`]) resolved live
    /// against the network config's classes (`rules::grant_authority`). `None` for a non-operator, for a grant whose
    /// class the network config no longer defines (a service grant stays in the record but counts as no operator) or a
    /// connection that does not exist.
    pub fn oper_of(&self, conn: ConnId) -> Option<Authority> {
        self.conns.get(&conn)?;
        let state = self.node.state();
        let user = self.session_of(conn).and_then(|s| state.users.get(&s));
        oper_grant(user)
            .filter(|g| rules::oper_class_exists(state, g.class()))
            .map(|g| rules::grant_authority(state, g))
    }

    /// [`ServerInput::Reconfigure`](super::ServerInput::Reconfigure): the host's reloaded settings (`REHASH`). The
    /// server's identity (name, network, version, creation time) stays; `motd_only` takes the MOTD alone. Operators
    /// whose `[[oper]]` entry is gone or changed are de-opered ([`Server::deoper_removed_entries`]).
    pub(super) fn reconfigure(&mut self, mut cfg: crate::config::ServerConfig, motd_only: bool) {
        if motd_only {
            self.cfg.motd = cfg.motd;
            return;
        }
        cfg.server_name = self.cfg.server_name.clone();
        cfg.network_name = self.cfg.network_name.clone();
        cfg.version = self.cfg.version.clone();
        cfg.created = self.cfg.created.clone();
        let old_opers = std::mem::take(&mut self.cfg.opers);
        self.cfg = cfg;
        self.listeners = None;
        self.prime_observers();
        self.deoper_removed_entries(&old_opers);
        self.warn_unknown_disabled_checks();
    }

    /// Ask the host to reload (`REHASH`), restart (`RESTART`) or stop (`DIE`).
    pub(crate) fn host_control(&mut self, output: ServerOutput) {
        self.out.push(output);
    }

    /// The connection of this server's client `session` (its primary, for a Hydra session).
    pub(crate) fn conn_of(&self, session: SessionId) -> Option<ConnId> {
        self.by_session.get(&session).copied()
    }

    /// Mark `conn` an operator before its lines are processed: IRCu charges an operator input lag for its
    /// `MFLG_SLOW` commands only (`parse.c` 985), and `[flood] oper_lag_exempt` exempts it from all of it.
    pub(super) fn sync_lag_exempt(&mut self, conn: ConnId) {
        let oper = self.is_oper(conn);
        let exempt = oper && self.cfg.flood.oper_lag_exempt;
        if let Some(c) = self.conns.get_mut(&conn) {
            c.conn.is_oper = oper;
            c.conn.lag_exempt = exempt;
        }
    }

    /// `conn` is an operator (IRCu `IsAnOper`; every operator is network-wide), per [`Server::oper_of`].
    pub fn is_oper(&self, conn: ConnId) -> bool {
        self.oper_of(conn).is_some()
    }

    /// `conn` is an operator holding `p` with a scope covering this server (REHASH, RESTART, DIE, SET, CLOSE, …).
    pub(crate) fn may_here(&self, conn: ConnId, p: Priv) -> bool {
        let me = self.node.origin().server;
        self.oper_of(conn)
            .is_some_and(|o| o.may(p, Target::Server(me)))
    }

    /// Replace the per-connection modes of `conn`. A user of this server losing its replicated
    /// operator status (`-o`) is a `UserMode` `Deoper`.
    pub(crate) fn set_local_modes(&mut self, conn: ConnId, modes: LocalModes) {
        let deoper =
            modes.oper.is_none() && self.replicated_oper(conn).is_some_and(|o| o.is_some());
        if let Some(c) = self.conns.get_mut(&conn) {
            c.modes = modes;
            self.listeners = None;
        }
        if deoper && let Some(session) = self.session_of(conn) {
            let nick = self.nick_of(conn).to_string();
            let changes = vec![UserModeChange::Deoper];
            self.inject(conn, &nick, InjectOp::UserMode { session, changes });
        }
        self.prime_observers();
    }

    /// The user flags of `conn` (`+i` from the state).
    pub(crate) fn umodes_of(&self, conn: ConnId) -> Umodes {
        let invisible = self
            .session_of(conn)
            .and_then(|s| self.node.state().users.get(&s))
            .is_some_and(|u| u.invisible);
        self.local_modes(conn).umodes(invisible)
    }

    /// `(nick, user, host)` of the registered client `conn`, from the state.
    fn identity(&self, conn: ConnId) -> Option<(String, String, String)> {
        let session = self.session_of(conn)?;
        let u = self.node.state().users.get(&session)?;
        Some((u.nick.clone(), u.ident.clone(), u.host.clone()))
    }

    /// `names` (member server names, any case) as a scope: `None` if one is no member of the network or none is
    /// given.
    fn scope_of_names(&self, names: &[String]) -> Option<OperScope> {
        let network = self.node.network();
        let mut ids: Vec<ServerId> = names
            .iter()
            .map(|n| {
                network
                    .members
                    .iter()
                    .find(|m| m.name.eq_ignore_ascii_case(n))
                    .map(|m| m.id)
            })
            .collect::<Option<_>>()?;
        ids.sort();
        ids.dedup();
        let scope = OperScope::Servers(ids);
        scope.is_well_formed().then_some(scope)
    }

    /// The class `class` and the scope `names` as a grant's parts, checked against the network config: `Err` says why
    /// not (an unknown class, a name that is no member).
    fn grant_parts(
        &self,
        class: &str,
        names: Option<&[String]>,
    ) -> Result<Option<OperScope>, String> {
        if !rules::oper_class_exists(self.node.state(), class) {
            return Err(format!("operator class {class} is not defined"));
        }
        match names {
            None => Ok(None),
            Some(names) => self
                .scope_of_names(names)
                .map(Some)
                .ok_or_else(|| format!("scope {} names no member", names.join(","))),
        }
    }

    /// `*** You are an operator of class <class> (scope: <network|servers>)` (ircu3's).
    fn class_notice(&self, conn: ConnId) -> Option<IrcLine> {
        let auth = self.oper_of(conn)?;
        let scope = match &auth.scope {
            OperScope::Network => "network".to_string(),
            OperScope::Servers(ids) if ids.is_empty() => "none".to_string(),
            OperScope::Servers(ids) => ids
                .iter()
                .map(|id| {
                    self.node
                        .network()
                        .member_by_id(*id)
                        .map_or_else(|| id.0.to_string(), |m| m.name.clone())
                })
                .collect::<Vec<_>>()
                .join(", "),
        };
        Some(super::server_notice(
            &self.cfg.server_name,
            self.nick_of(conn),
            &format!(
                "*** You are an operator of class {} (scope: {scope})",
                auth.class
            ),
        ))
    }

    /// `OPER [<name> [<password>]]` of the registered client `conn`.
    pub(crate) fn oper_command(&mut self, conn: ConnId, params: &[String]) {
        let s = self.cfg.server_name.clone();
        let nick = self.nick_of(conn).to_string();
        if self.is_oper(conn) {
            self.reply(
                conn,
                vec![text_reply(
                    &s,
                    RPL_YOUREOPER,
                    &nick,
                    "You are now an IRC Operator",
                )],
            );
            return;
        }
        let name = params.first().filter(|p| !p.is_empty());
        let password = params.get(1).filter(|p| !p.is_empty());
        let (Some(name), Some(password)) = (name, password) else {
            self.reply(conn, vec![numeric::err_needmoreparams(&s, &nick, "OPER")]);
            return;
        };
        let Some((_, user, host)) = self.identity(conn) else {
            return;
        };
        let Some(c) = self.conns.get(&conn) else {
            return;
        };
        if c.oper_check.is_some() {
            return;
        }
        let ip = c.conn.peer.ip.parse().ok();
        let cert = c.conn.peer.cert_sha256.clone();
        // M4: an address backing off fails at once, without asking the host.
        if self.auth_backing_off(conn) {
            self.oper_failed_as(conn, ERR_PASSWDMISMATCH, "Password Incorrect", false);
            return;
        }
        let Some(block) = find_block(&self.cfg.opers, name, &user, &host, ip).cloned() else {
            self.oper_failed(conn, ERR_NOOPERHOST, "No Operator block for your host");
            return;
        };
        if !block.fingerprint_ok(cert.as_deref()) {
            self.oper_failed(
                conn,
                ERR_TLSCLIFINGERPRINT,
                "TLS certificate fingerprint did not match",
            );
            return;
        }
        let scope = match self.grant_parts(&block.class, block.scope.as_deref()) {
            Ok(scope) => scope,
            Err(why) => {
                self.grant_refused(conn, &why);
                self.oper_failed(conn, ERR_NOOPERHOST, "No Operator block for your host");
                return;
            }
        };
        let grant = OperGrant::Oper {
            class: block.class.clone(),
            scope,
            entry: block.name.clone(),
            node: self.node.origin().server,
        };
        let Some(c) = self.conns.get_mut(&conn) else {
            return;
        };
        let attempt = c.lookup.next_attempt();
        c.oper_check = Some(PendingOper {
            attempt,
            grant: Some(grant),
        });
        self.out.push(ServerOutput::OperRequest {
            conn,
            attempt,
            request: OperRequest {
                password: password.clone(),
                password_hash: block.password_hash,
            },
        });
    }

    /// The failure reply `code` and IRCu's `Failed OPER attempt` notice; the failure counts for the connection and
    /// its address ([`crate::authfail`]).
    fn oper_failed(&mut self, conn: ConnId, code: &str, reply: &str) {
        self.oper_failed_as(conn, code, reply, true);
    }

    /// [`Server::oper_failed`]; `count_addr`: the failure counts for the address too (not for a check refused because
    /// the address is backing off). The connection is closed after `authfail::MAX_OPER_FAILURES` failures.
    fn oper_failed_as(&mut self, conn: ConnId, code: &str, reply: &str, count_addr: bool) {
        let s = self.cfg.server_name.clone();
        let nick = self.nick_of(conn).to_string();
        self.reply(conn, vec![text_reply(&s, code, &nick, reply)]);
        if let Some((nick, user, host)) = self.identity(conn) {
            self.snotice(SNO_OLDREALOP, &text::failed_oper(&nick, &user, &host));
        }
        let now = self.auth_clock_ms();
        let Some(c) = self.conns.get_mut(&conn) else {
            return;
        };
        c.oper_failures = c.oper_failures.saturating_add(1);
        let (failures, ip) = (c.oper_failures, c.conn.peer.ip.clone());
        if count_addr {
            self.auth_failures.failed(&ip, now);
        }
        if failures >= crate::authfail::MAX_OPER_FAILURES {
            self.close_conn(conn, crate::authfail::REASON_OPER_FAILURES);
        }
    }

    /// The monotonic clock of the failure limits, in milliseconds.
    pub(super) fn auth_clock_ms(&self) -> u64 {
        self.now.mono_ns / 1_000_000
    }

    /// `conn`'s address is backing off its `OPER`/SASL checks (`crate::authfail`).
    pub(super) fn auth_backing_off(&self, conn: ConnId) -> bool {
        let now = self.auth_clock_ms();
        self.conns
            .get(&conn)
            .is_some_and(|c| self.auth_failures.backing_off(&c.conn.peer.ip, now))
    }

    /// The host's (or, with `count_addr` off, the backoff's) SASL verdict for `attempt` of `conn`. A refusal of the
    /// pending verification counts, with `count_addr`, for its address (the connection counts its own failures and
    /// closes after `conn::MAX_SASL_FAILURES`).
    pub(super) fn auth_result(
        &mut self,
        conn: ConnId,
        attempt: u64,
        result: crate::sasl::AuthResult,
        count_addr: bool,
    ) {
        let ctx = super::conn_ctx_of(
            &self.cfg,
            self.node.state(),
            &self.sasl_relay,
            self.conns.get(&conn),
        );
        let (now_ns, now) = (self.now.mono_ns, self.auth_clock_ms());
        let Some(c) = self.conns.get_mut(&conn) else {
            return;
        };
        let sasl = &c.conn.reg.sasl;
        let failed = result == crate::sasl::AuthResult::Failure
            && sasl.in_progress()
            && sasl.outstanding() == Some(attempt);
        let events = c.conn.on_auth_result(attempt, result, now_ns, &ctx);
        let ip = c.conn.peer.ip.clone();
        if failed && count_addr {
            self.auth_failures.failed(&ip, now);
        }
        self.conn_events(conn, events);
    }

    /// A grant that could not be applied: a warning for the host's log ([`ServerOutput::Warning`]) and the
    /// `SNO_OLDREALOP` notice `Operator grant for … refused: <why>`.
    fn grant_refused(&mut self, conn: ConnId, why: &str) {
        if let Some((nick, user, host)) = self.identity(conn) {
            let text = text::oper_grant_refused(&nick, &user, &host, why);
            self.out.push(ServerOutput::Warning { text: text.clone() });
            self.snotice(SNO_OLDREALOP, &text);
        }
    }

    /// While an `OPER` check is out, the client's further commands wait behind it (IRCu answers OPER before reading
    /// the next line, and clients send `OPER` and `MODE +s` back to back). `true` if `line` was held. More than
    /// [`MAX_HELD_LINES`] close the client `Excess Flood`.
    pub(super) fn hold_behind_oper(&mut self, conn: ConnId, line: &IrcLine) -> bool {
        let Some(c) = self.conns.get_mut(&conn) else {
            return false;
        };
        if c.oper_check.is_none() {
            return false;
        }
        // A labeled line runs (and is answered labeled) when released.
        self.label_abort_active(conn);
        let Some(c) = self.conns.get_mut(&conn) else {
            return false;
        };
        if c.held.len() >= MAX_HELD_LINES {
            self.close_conn(conn, "Excess Flood");
            return true;
        }
        // A line the connection accepted formats back (a refusal would only drop it).
        if let Ok(raw) = line.format() {
            c.held.push_back(raw);
        }
        true
    }

    /// Run the commands held behind an `OPER` check, until another check starts.
    fn release_held(&mut self, conn: ConnId) {
        loop {
            let Some(c) = self.conns.get_mut(&conn) else {
                return;
            };
            if c.oper_check.is_some() {
                return;
            }
            let Some(raw) = c.held.pop_front() else {
                return;
            };
            if let Ok(line) = parse(&raw) {
                let label = self
                    .conns
                    .get(&conn)
                    .and_then(|c| crate::conn::request_label(c.conn.caps(), &line));
                let labeled = label.is_some();
                if let Some(label) = label {
                    self.label_start(conn, label);
                }
                crate::commands::dispatch(self, conn, &line);
                self.flush_views();
                if labeled {
                    self.label_end(conn);
                }
            }
        }
    }

    pub(super) fn on_oper_result(&mut self, conn: ConnId, attempt: u64, result: OperResult) {
        // The labeled OPER that started the check gets its answer now.
        self.label_oper_answer(conn, |s| s.apply_oper_result(conn, attempt, result));
        self.release_held(conn);
    }

    fn apply_oper_result(&mut self, conn: ConnId, attempt: u64, result: OperResult) {
        let already = self.is_oper(conn);
        let Some(c) = self.conns.get_mut(&conn) else {
            return;
        };
        if c.oper_check.as_ref().is_none_or(|p| p.attempt != attempt) {
            return;
        }
        let Some(pending) = c.oper_check.take() else {
            return;
        };
        if c.conn.state != ConnState::Registered || already {
            return;
        }
        let Some(grant) = pending.grant.filter(|_| result == OperResult::Match) else {
            self.oper_failed(conn, ERR_PASSWDMISMATCH, "Password Incorrect");
            return;
        };
        // The class may have gone while the password was checked.
        if !rules::oper_class_exists(self.node.state(), grant.class()) {
            self.grant_refused(
                conn,
                &format!("operator class {} is not defined", grant.class()),
            );
            self.oper_failed(conn, ERR_NOOPERHOST, "No Operator block for your host");
            return;
        }
        self.become_oper(conn, grant, true);
    }

    /// `conn` becomes an operator with `grant`: the grant is replicated first (`UserMode` `Oper`, with `+w` and `+g`
    /// for an `OPER`, which IRCu's `mo_oper` sends on with `send_umode_out`; `+s` stays local), then the connection's
    /// modes follow (`+o`, and for an `OPER` IRCu's `+wsg` and the operator notice mask); the client sees the `MODE`
    /// change, `381` and the class notice; operators see `… is now operator`.
    fn become_oper(&mut self, conn: ConnId, grant: OperGrant, oper_command: bool) {
        let before = self.umodes_of(conn);
        if let Some(session) = self.session_of(conn) {
            let nick = self.nick_of(conn).to_string();
            let mut changes = vec![UserModeChange::Oper {
                grant: grant.clone(),
            }];
            if oper_command {
                if !before.wallops {
                    changes.push(UserModeChange::Wallops { on: true });
                }
                if !before.debug {
                    changes.push(UserModeChange::Debug { on: true });
                }
            }
            self.inject(conn, &nick, InjectOp::UserMode { session, changes });
        }
        self.show_oper(conn, before, grant, oper_command);
    }

    /// The local side of becoming an operator with `grant` (the grant is replicated already): the connection's modes
    /// (`+o`, and with `oper_command` IRCu's `+wsg` and the operator notice mask), the `MODE` change from `before`,
    /// `381`, the class notice and `… is now operator`.
    fn show_oper(&mut self, conn: ConnId, before: Umodes, grant: OperGrant, oper_command: bool) {
        let mut modes = self.local_modes(conn);
        modes.oper = Some(grant);
        if oper_command {
            modes.wallops = true;
            modes.servnotice = true;
            modes.debug = true;
            modes.snomask = (modes.snomask | SNO_OPERDEFAULT) & SNO_ALL;
        }
        self.set_local_modes(conn, modes);
        let after = self.umodes_of(conn);
        let s = self.cfg.server_name.clone();
        let Some((nick, user, host)) = self.identity(conn) else {
            return;
        };
        let change = umode_change(&before, &after);
        let mut lines = Vec::new();
        if !change.is_empty() {
            lines.push(umode_line(&nick, &user, &host, &change));
        }
        lines.push(text_reply(
            &s,
            RPL_YOUREOPER,
            &nick,
            "You are now an IRC Operator",
        ));
        lines.extend(self.class_notice(conn));
        self.reply(conn, lines);
        self.snotice(SNO_OLDSNO, &text::now_operator(&nick, &user, &host));
    }

    /// Operator classes: the account backend's grant with the login of `conn` (taken from the connection, if any), applied
    /// as an `OperGrant::Service`: right after the user's introduction, or at once for a login after registration.
    /// An unknown class or a scope naming no member refuses the grant (warning, `SNO_OLDREALOP` notice), not the
    /// login. Nothing for a client that already is an operator.
    pub(super) fn apply_service_oper(&mut self, conn: ConnId) {
        let Some(request) = self
            .conns
            .get_mut(&conn)
            .and_then(|c| c.conn.take_service_oper())
        else {
            return;
        };
        if self.is_oper(conn) {
            return;
        }
        let ServiceOper { class, scope } = request;
        match self.grant_parts(&class, scope.as_deref()) {
            Ok(scope) => self.become_oper(conn, OperGrant::Service { class, scope }, false),
            Err(why) => self.grant_refused(conn, &why),
        }
    }

    /// `conn` stops being an operator by this server's decision: its modes drop `o` as `-o` would (the
    /// operator-only notice bits go; a `Deoper` if the state still has the grant) and the client sees `:<server> MODE
    /// <nick> :-o`.
    pub(super) fn server_deoper(&mut self, conn: ConnId) {
        let modes = self.conns.get(&conn).map(|c| c.modes.clone());
        let Some(modes) = modes else {
            return;
        };
        let mut before = self.umodes_of(conn);
        before.oper |= modes.oper.is_some();
        let out = set_user_mode(before, modes.snomask, &["-o".to_string()]);
        let new_modes = LocalModes {
            oper: None,
            wallops: out.after.wallops,
            servnotice: out.after.servnotice,
            debug: out.after.debug,
            snomask: out.snomask,
        };
        self.set_local_modes(conn, new_modes);
        let change = umode_change(&before, &self.umodes_of(conn));
        if change.is_empty() {
            return;
        }
        let nick = self.nick_of(conn).to_string();
        let mut line = IrcLine {
            prefix: Some(self.cfg.server_name.clone()),
            command: "MODE".to_string(),
            params: vec![nick],
            ..IrcLine::default()
        };
        numeric::push_text(&mut line, &change);
        self.send_lines(conn, &[line]);
    }

    /// This server's clients whose replicated grant is gone while the connection still holds it (apply
    /// removed an `OPER` grant whose class the network config dropped, or another path cleared it) are shown `MODE
    /// -o` and lose the operator modes ([`Server::server_deoper`]).
    pub(super) fn sync_deopered(&mut self) {
        let gone: Vec<ConnId> = self
            .conns
            .iter()
            .filter(|(id, c)| {
                c.modes.oper.is_some() && self.replicated_oper(**id).is_some_and(|o| o.is_none())
            })
            .map(|(id, _)| *id)
            .collect();
        for conn in gone {
            self.server_deoper(conn);
        }
    }

    /// Services' user `OPMODE` (`P10Op::UserOpMode` from a uworld server, `ServiceAct::UserOpMode` from a service
    /// member's server; applied in `events`) of this server's clients, as ircu2's `ms_opmode` shows it to its own
    /// user: `+o` is `make_oper` (the client becomes an operator with `+wsg` and the operator notice mask, sees the
    /// `MODE` change and `381`; operators see `… is now operator`); `+x` is `MODE <nick> :+x` after the host change
    /// the view diff showed. `-o` is [`Server::sync_deopered`]'s.
    pub(super) fn sync_user_opmodes(&mut self, events: &[Event]) {
        let mut opered = Vec::new();
        let mut hidden = Vec::new();
        let mut take = |target: SessionId, mode: UserOpMode| match mode {
            UserOpMode::Oper => opered.push(target),
            UserOpMode::HideHost => hidden.push(target),
            UserOpMode::Deoper => {}
        };
        for e in events {
            match &e.payload {
                Payload::P10Ops { ops } => {
                    for op in ops {
                        if let P10Op::UserOpMode { target, mode, .. } = op {
                            take(*target, *mode);
                        }
                    }
                }
                Payload::ServiceAct {
                    act: ServiceAct::UserOpMode { target, mode, .. },
                    ..
                } => take(*target, *mode),
                _ => {}
            }
        }
        for session in opered {
            let Some(&conn) = self.by_session.get(&session) else {
                continue;
            };
            let local = self.conns.get(&conn).and_then(|c| c.modes.oper.clone());
            if local.is_some() {
                continue;
            }
            let Some(Some(grant)) = self.replicated_oper(conn) else {
                continue;
            };
            let mut before = self.umodes_of(conn);
            before.oper = false;
            // `make_oper` sets `+wg` (and the local `+s`) and sends the global ones on with `send_umode_out`, as an
            // `OPER` does ([`Server::become_oper`]).
            let mut changes = Vec::new();
            if !before.wallops {
                changes.push(UserModeChange::Wallops { on: true });
            }
            if !before.debug {
                changes.push(UserModeChange::Debug { on: true });
            }
            if !changes.is_empty() {
                let nick = self.nick_of(conn).to_string();
                self.inject(conn, &nick, InjectOp::UserMode { session, changes });
            }
            self.show_oper(conn, before, grant, true);
        }
        for session in hidden {
            let Some(&conn) = self.by_session.get(&session) else {
                continue;
            };
            let state = self.node.state();
            let Some(u) = state.users.get(&session).filter(|u| u.umodes.hidden_host) else {
                continue;
            };
            let line = umode_line(&u.nick, &u.ident, &u.host, "+x");
            self.reply(conn, vec![line]);
        }
    }

    /// After a `REHASH`: an `OPER` grant this server gave by an `[[oper]]` entry that is gone now, or that changed in
    /// any field from `old` (its class, hosts, password hash, certificate list or scope: the grant was checked
    /// against what the entry was), is removed (the owner emits the `Deoper`). Only
    /// this server's own users: an operator who moved to another server (Hydra, resume) keeps the grant until it
    /// de-opers or its class goes.
    pub(super) fn deoper_removed_entries(&mut self, old: &[crate::oper::OperBlock]) {
        let me = self.node.origin().server;
        let find = |blocks: &'_ [crate::oper::OperBlock], folded: &str| {
            blocks
                .iter()
                .find(|b| rules::casefold_rfc1459(&b.name) == folded)
                .cloned()
        };
        let gone: Vec<ConnId> = self
            .conns
            .keys()
            .copied()
            .filter(|conn| {
                let entry = match self.local_modes(*conn).oper {
                    Some(OperGrant::Oper { entry, node, .. }) if node == me => entry,
                    _ => return false,
                };
                let folded = rules::casefold_rfc1459(&entry);
                match find(&self.cfg.opers, &folded) {
                    None => true,
                    Some(now) => find(old, &folded).is_some_and(|before| before != now),
                }
            })
            .collect();
        for conn in gone {
            self.server_deoper(conn);
        }
    }
}

/// The P10 server through which `server` is reached: the border's direct peer on `server`'s uplink chain (whose uplink
/// is the mesh), or `server` itself when the chain is broken.
fn p10_link_of(
    p10: &ircu3_core::p10::P10State,
    server: ircu3_core::p10::ServerNumeric,
) -> ircu3_core::p10::ServerNumeric {
    let mut n = server;
    for _ in 0..p10.servers.len() {
        match p10.servers.get(&n).map(|s| s.uplink) {
            Some(up) if p10.servers.contains_key(&up) => n = up,
            _ => break,
        }
    }
    n
}

/// A `UserKill` among the inserted events that took effect (its target is gone from the state).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct AppliedKill {
    pub(super) target: SessionId,
    /// The killer's nick, user and displayed host (`*` if it is gone too).
    pub(super) killer: (String, String, String),
    /// The reason as the operator gave it.
    pub(super) reason: String,
    pub(super) at_ms: u64,
    /// For a kill by a server: the server the kill came over (for a P10 server the border's direct peer, IRCu's
    /// `cptr`; for a service member its own name).
    pub(super) server_link: Option<String>,
}

impl Server {
    /// The `UserKill`s among `events` that removed their target (`commands/kill.rs`), the KILLs of a P10
    /// batch (`P10Op::Kill`: by a P10 user, or by a P10 server, named as the killer) and a service member's
    /// server-sourced KILLs (`ServiceAct::Kill`, the server named as the killer).
    pub(super) fn applied_kills(&self, events: &[Event]) -> Vec<AppliedKill> {
        let state = self.node.state();
        let settings = ircu3_core::rules::settings(state);
        // IRCu's `cli_user(sptr)->host`: the killer's displayed host (hidden for `+x` with an account).
        let user = |s: &SessionId| {
            state.users.get(s).map_or_else(
                || ("*".to_string(), "*".to_string(), "*".to_string()),
                |u| {
                    let host = ircu3_core::rules::displayed_host(u, &settings);
                    (u.nick.clone(), u.ident.clone(), host.into_owned())
                },
            )
        };
        let mut out = Vec::new();
        for e in events {
            match &e.payload {
                Payload::UserKill {
                    session,
                    target,
                    reason,
                } if !state.users.contains_key(target) => out.push(AppliedKill {
                    target: *target,
                    killer: user(session),
                    reason: reason.clone(),
                    at_ms: e.stamp.wall_ms,
                    server_link: None,
                }),
                // A service member's server kills by its name, as a P10 server does.
                Payload::ServiceAct {
                    act: ServiceAct::Kill { target, reason },
                    ..
                } if !state.users.contains_key(target) => {
                    let name = state
                        .network
                        .as_ref()
                        .and_then(|n| n.member(e.origin.server).map(|m| n.client_name(m)))
                        .unwrap_or_else(|| "*".to_string());
                    out.push(AppliedKill {
                        target: *target,
                        killer: (name.clone(), String::new(), String::new()),
                        reason: reason.clone(),
                        at_ms: e.stamp.wall_ms,
                        server_link: Some(name),
                    });
                }
                Payload::P10Ops { ops } => {
                    for op in ops {
                        let P10Op::Kill { by, target, reason } = op else {
                            continue;
                        };
                        if state.users.contains_key(target) {
                            continue;
                        }
                        let server_name = |n: &ircu3_core::p10::ServerNumeric| {
                            state
                                .p10
                                .servers
                                .get(n)
                                .map_or_else(|| "*".to_string(), |s| s.name.clone())
                        };
                        let (killer, server_link) = match by {
                            P10Source::User(s) => (user(s), None),
                            // A server kills by its name (an empty user makes the prefix the bare name).
                            P10Source::Server(n) => (
                                (server_name(n), String::new(), String::new()),
                                Some(server_name(&p10_link_of(&state.p10, *n))),
                            ),
                        };
                        // P10 carries `<path> (<reason>)`: the reason without its parentheses.
                        let reason = reason
                            .strip_prefix('(')
                            .and_then(|r| r.strip_suffix(')'))
                            .unwrap_or(reason);
                        out.push(AppliedKill {
                            target: *target,
                            killer,
                            reason: reason.to_string(),
                            at_ms: e.stamp.wall_ms,
                            server_link,
                        });
                    }
                }
                _ => {}
            }
        }
        out
    }

    /// Who a kill is shown as coming from: the hidden server name under `HIS_KILLWHO`, else the killer's nick.
    fn kill_who(&self, kill: &AppliedKill) -> String {
        if self.cfg.his.killwho {
            self.cfg.his.servername.clone()
        } else {
            kill.killer.0.clone()
        }
    }

    /// IRCu `do_kill`'s quit reason: `Killed (<who> (<reason>))`.
    pub(super) fn kill_quit_reason(&self, kill: &AppliedKill) -> String {
        format!("Killed ({} ({}))", self.kill_who(kill), kill.reason)
    }

    /// The victim's own server: `:<who> KILL <nick> :<who> (<reason>)`, then `ERROR :Closing Link: <nick> by <by>
    /// (Killed (<who> (<reason>)))` (IRCu `do_kill` and `exit_client`; `<by>` is this server's real name under
    /// `HIS_KILLWHO`, else the operator), and the connection closes. The session is
    /// already gone from the state: nothing to quit, no Hydra handoff, no resume hold.
    pub(super) fn close_killed(&mut self, conn: ConnId, kill: &AppliedKill) {
        let Some(client) = self.conns.get(&conn) else {
            return;
        };
        let nick = client.conn.target().to_string();
        let who = self.kill_who(kill);
        let source = if self.cfg.his.killwho {
            who.clone()
        } else {
            let (n, u, h) = &kill.killer;
            user_prefix(n, u, h).unwrap_or_else(|| n.clone())
        };
        let mut kill_line = IrcLine {
            prefix: Some(source),
            command: "KILL".to_string(),
            params: vec![nick.clone()],
            ..IrcLine::default()
        };
        numeric::push_text(&mut kill_line, &format!("{who} ({})", kill.reason));
        let quit = self.kill_quit_reason(kill);
        let mut error = IrcLine {
            command: "ERROR".to_string(),
            ..IrcLine::default()
        };
        // `m_kill.c` 157: under HIS_KILLWHO the exit's killer is `&me`, which `exit_client` names as itself
        // (`s_misc.c` 433-435: only a killer that `IsServer`, which `&me` is not, becomes `&his`); else the operator.
        let by = if self.cfg.his.killwho {
            self.cfg.server_name.clone()
        } else {
            who
        };
        numeric::push_text(
            &mut error,
            &format!("Closing Link: {nick} by {by} ({quit})"),
        );
        self.send_lines(conn, &[kill_line, error]);
        if let Some(c) = self.conns.get_mut(&conn) {
            c.quit_requested = true;
        }
        self.drop_conn(conn, &quit, Some(&quit));
    }

    /// IRCu's `Received KILL message` notices for the kills among `events`: `(victim, mask, notice, quit reason)`,
    /// the mask `SNO_SERVKILL` for a server's kill, else `SNO_OPERKILL` (ircu2 `do_kill`). `seen` holds the victims'
    /// nicks and, for this server's clients, `user@ip` (they are gone from the state).
    pub(super) fn kill_notices(
        &self,
        events: &[Event],
        seen: &BTreeMap<SessionId, (String, Option<String>)>,
    ) -> Vec<(SessionId, u32, String, String)> {
        self.applied_kills(events)
            .into_iter()
            .map(|k| {
                let victim = match seen.get(&k.target) {
                    Some((nick, Some(addr))) => format!("{nick}[{addr}]"),
                    Some((nick, None)) => nick.clone(),
                    None => k.target.to_string(),
                };
                let (killer, _, host) = &k.killer;
                let reason = format!("({})", k.reason);
                // `Path: <inpath>!<path>`: an operator's host and nick; for a server, the link the kill came over and
                // the path the server gave, its own name.
                let (mask, path_host) = match &k.server_link {
                    Some(link) => (SNO_SERVKILL, link),
                    None => (SNO_OPERKILL, host),
                };
                let notice = text::received_kill(&victim, killer, path_host, &reason);
                (k.target, mask, notice, self.kill_quit_reason(&k))
            })
            .collect()
    }

    /// The server named `name` (case-insensitive; `*`/`?` match the first): this server by its configured name, a
    /// network member by its client-facing name ([`Server::server_name_of`]) or its member name.
    pub(crate) fn find_server(&self, name: &str) -> Option<ServerId> {
        let me = self.node.origin().server;
        let network = self.node.network();
        let ids =
            std::iter::once(me).chain(network.members.iter().map(|m| m.id).filter(|id| *id != me));
        let mask = rules::casefold_rfc1459(name);
        let wild = name.contains('*') || name.contains('?');
        for id in ids {
            let mut candidates = vec![self.server_name_of(id)];
            if let Some(m) = network.member_by_id(id) {
                candidates.push(m.name.clone());
            }
            let hit = candidates.iter().any(|c| {
                let c = rules::casefold_rfc1459(c);
                if wild {
                    rules::mask_matches_folded(&mask, &c)
                } else {
                    c == mask
                }
            });
            if hit {
                return Some(id);
            }
        }
        None
    }
}

/// `:<nick>!<user>@<host> MODE <nick> :<change>` (IRCu `send_umode`).
pub(crate) fn umode_line(nick: &str, user: &str, host: &str, change: &str) -> IrcLine {
    let mut line = IrcLine {
        prefix: Some(user_prefix(nick, user, host).unwrap_or_else(|| nick.to_string())),
        command: "MODE".to_string(),
        params: vec![nick.to_string()],
        ..IrcLine::default()
    };
    numeric::push_text(&mut line, change);
    line
}
