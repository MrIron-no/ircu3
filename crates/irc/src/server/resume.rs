//! Resume in the server (resume.md, spec `draft/resume-0.6` as `undernet.org/resume`): tokens, `RESUME`, `BRB`,
//! holds on disconnect, the old connection's silent close, expiry and the replay. The pure pieces (tokens, `FAIL`
//! codes, lines) are `crate::resume`; `RESUME` before registration is `crate::conn`.
//!
//! - **Tokens**: enabling the cap mints a token (`RESUME TOKEN <token>`, before or after registration); once the
//!   connection has a session its hash goes to the state (`ResumeToken`), and disabling the cap drops it.
//! - **`RESUME`** ([`Server::try_resume`], see resume.md for the order of the checks) submits `ResumeTake` with the
//!   new connection's token; once created and applied: `RESUME SUCCESS <oldnick>`, the registration burst, the
//!   client's own `MODE`, and at the next flush the view burst (a diff from the empty view: per channel `JOIN`,
//!   topic, `NAMES`); all of it after `RESUME SUCCESS` inside a `draft/resume-0.6` batch when the client negotiated
//!   `batch` (`server/label.rs`), without one otherwise, as the spec says.
//! - **Holds**: `BRB <reason>` and the loss of a resumable connection (without `QUIT`; socket close, or ping timeout
//!   with `hold_on_ping_timeout`) submit `ResumeHold`; the connection's node-local modes are kept with the hold and
//!   come back on a resume on this server. A Hydra primary is handed off to a standby first if one is eligible.
//! - **Reconcile** (every flush): a local connection whose session another server took over is closed without a
//!   QUIT; a connection replaced by a resume on this server was closed at once.
//! - **Expiry** (every sweep): a held session past its deadline is expired (`ResumeExpire`) by its owner's server,
//!   or by the lowest visible server when the owner's is not visible; duplicates are no-ops in apply.

use std::collections::{BTreeMap, BTreeSet};

use ircu3_core::apply_resume;
use ircu3_core::event::{Event, Payload};
use ircu3_core::ids::{AttachId, SessionId};
use ircu3_core::rules;
use ircu3_node::io::{InjectOp, Input, RequestId};
use serde::{Deserialize, Serialize};

use super::hydra::{HydraConn, HydraRole};
use super::{Client, ConnId, Pending, Server, clean_reason, conn_ctx_of, welcome_ctx};
use crate::caps::Cap;
use crate::conn::{ConnEvent, ConnState, REASON_PING_TIMEOUT};
use crate::line::IrcLine;
use crate::numeric;
use crate::oper::LocalModes;
use crate::resume::{self as proto, FailCode, why};
use crate::snomask::{SNO_CONNEXIT, text};
use crate::umode;

/// Close reason of a connection whose session was resumed by another connection.
pub const REASON_RESUMED: &str = "Session resumed";
/// Close reason after `BRB`.
pub const REASON_BRB: &str = "BRB";

/// A connection's resume bookkeeping.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ResumeConn {
    /// The token this connection was given (`RESUME TOKEN`), while it has the cap.
    #[serde(default)]
    token: Option<String>,
    /// `RESUME` attempts on this connection.
    #[serde(default)]
    attempts: u32,
    /// The session is held (`BRB`) or was resumed elsewhere: closing this connection quits nothing.
    #[serde(default)]
    no_quit: bool,
}

/// What this server keeps of a session it holds: the connection's node-local modes and address.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct HeldLocal {
    modes: LocalModes,
    ip: String,
}

/// The server's resume bookkeeping.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct ResumeServer {
    /// Tokens minted (the PRF counter).
    #[serde(default)]
    tokens: u64,
    /// Sessions this server held, by session.
    #[serde(default)]
    held: BTreeMap<SessionId, HeldLocal>,
    /// Expiries submitted, per session and generation.
    #[serde(default)]
    expiries: BTreeSet<(SessionId, u32)>,
}

impl Server {
    /// Resume is on here: configured.
    fn resume_on(&self) -> bool {
        self.cfg.resume.enabled
    }

    fn resume_fail(&mut self, conn: ConnId, code: FailCode, why: &str) {
        let line = proto::fail(&self.cfg.server_name, code, why);
        self.send_lines(conn, &[line]);
    }

    /// Submit a resume op as a server request answered through `pending`.
    fn resume_inject(&mut self, pending: Pending, op: InjectOp) -> RequestId {
        let request = self.alloc_request();
        self.pending.insert(request, pending);
        self.node_input(Input::Inject { request, op });
        request
    }

    // ---- tokens ----

    /// The connection enabled (`on`) or disabled `undernet.org/resume`.
    pub(super) fn resume_cap(&mut self, conn: ConnId, on: bool) {
        if on {
            let n = self.resumes.tokens;
            self.resumes.tokens += 1;
            let token = proto::mint_token(&self.hydra.seed, self.node.origin(), n);
            let line = proto::token_line(&self.cfg.server_name, &token);
            if let Some(c) = self.conns.get_mut(&conn) {
                c.resume.token = Some(token);
            }
            self.send_lines(conn, &[line]);
            self.submit_token(conn);
            return;
        }
        if let Some(c) = self.conns.get_mut(&conn) {
            c.resume.token = None;
        }
        let Some(session) = self.registered_session(conn) else {
            return;
        };
        if self.owned_here(session) && self.node.state().users[&session].resume.is_some() {
            self.resume_inject(
                Pending::ResumeOp,
                InjectOp::ResumeToken {
                    session,
                    token_hash: None,
                    tls: false,
                    hold_ms: 0,
                },
            );
        }
    }

    /// The session of the registered, non-Hydra-standby connection `conn`.
    fn registered_session(&self, conn: ConnId) -> Option<SessionId> {
        let c = self.conns.get(&conn)?;
        if c.conn.state != ConnState::Registered || c.is_standby() {
            return None;
        }
        c.conn.session
    }

    /// `session` is in the state and owned by this server.
    fn owned_here(&self, session: SessionId) -> bool {
        self.node
            .state()
            .users
            .get(&session)
            .is_some_and(|u| u.owner.server == self.node.origin().server)
    }

    /// Replicate the token of the registered connection `conn` (`ResumeToken`), if it has one and owns its session.
    pub(super) fn submit_token(&mut self, conn: ConnId) {
        if !self.resume_on() || !self.ready() {
            return;
        }
        let Some(session) = self.registered_session(conn) else {
            return;
        };
        let Some(c) = self.conns.get(&conn) else {
            return;
        };
        let Some(token) = c.resume.token.as_deref() else {
            return;
        };
        if !self.owned_here(session) {
            return;
        }
        let op = InjectOp::ResumeToken {
            session,
            token_hash: Some(proto::token_hash(token)),
            tls: c.conn.peer.tls,
            hold_ms: self.cfg.resume.hold_secs.saturating_mul(1000),
        };
        self.resume_inject(Pending::ResumeOp, op);
    }

    // ---- RESUME ----

    /// A connection's `RESUME <token>` (before registration): check it and submit `ResumeTake`, or fail it.
    pub(super) fn try_resume(&mut self, conn: ConnId, token: &str, account: Option<String>) {
        if !self.ready() {
            // Retried once the node is Ready (`retry_pending`).
            return;
        }
        match self.resume_check(conn, token, account) {
            Ok((session, old_hash)) => {
                // M2: the admission a registration passes (G-lines, `[[client]]`
                // blocks, class and `maxlinks`), against the new connection's address and the session's user name
                // and realname; a refusal closes the connection as it would close a registration.
                if !self.admit_as(conn, Some(session)) {
                    // A block password being checked retries the RESUME (`pass_result`): this attempt does not count.
                    if let Some(c) = self.conns.get_mut(&conn) {
                        c.resume.attempts = c.resume.attempts.saturating_sub(1);
                    }
                    return;
                }
                let Some(c) = self.conns.get(&conn) else {
                    return;
                };
                let tls = c.conn.peer.tls;
                let new = match c.resume.token.clone() {
                    Some(t) => t,
                    None => {
                        let n = self.resumes.tokens;
                        self.resumes.tokens += 1;
                        proto::mint_token(&self.hydra.seed, self.node.origin(), n)
                    }
                };
                if let Some(c) = self.conns.get_mut(&conn) {
                    c.resume.token = Some(new.clone());
                }
                let request = self.alloc_request();
                if let Some(c) = self.conns.get_mut(&conn) {
                    c.reg_request = Some(request);
                }
                self.pending
                    .insert(request, Pending::ResumeTake { conn, session });
                self.node_input(Input::Inject {
                    request,
                    op: InjectOp::ResumeTake {
                        session,
                        old_hash,
                        token_hash: proto::token_hash(&new),
                        tls,
                    },
                });
            }
            Err((code, why)) => self.resume_failed(conn, code, why),
        }
    }

    /// The checks of a `RESUME` (resume.md, in this order): `(session, the token's hash)`.
    fn resume_check(
        &mut self,
        conn: ConnId,
        token: &str,
        account: Option<String>,
    ) -> Result<(SessionId, [u8; 32]), (FailCode, &'static str)> {
        let max = self.cfg.resume.max_attempts;
        let c = self
            .conns
            .get_mut(&conn)
            .ok_or((FailCode::CannotResume, why::REFUSED))?;
        let new_tls = c.conn.peer.tls;
        c.resume.attempts = c.resume.attempts.saturating_add(1);
        if c.resume.attempts > max {
            return Err((FailCode::CannotResume, why::TOO_MANY_ATTEMPTS));
        }
        if !self.resume_on() {
            return Err((FailCode::CannotResume, why::UNAVAILABLE));
        }
        let state = self.node.state();
        let invalid = (FailCode::InvalidToken, "");
        let sid = proto::find_session(state, token).ok_or(invalid)?;
        if !self.is_visible(sid) {
            return Err(invalid);
        }
        let user = &state.users[&sid];
        let r = user.resume.as_ref().ok_or(invalid)?;
        if r.held
            .as_ref()
            .is_some_and(|h| self.now.wall_ms >= h.until_ms)
        {
            return Err(invalid);
        }
        if self.cfg.resume.tls_only && !r.tls {
            return Err((FailCode::CannotResume, why::INSECURE));
        }
        // L5: `+z` and the `+Z` channels it admits to must not outlive TLS, so a
        // plaintext connection does not take over a session on TLS (rather than clearing `+z`, which IRCu never does).
        if (r.tls || user.umodes.tls) && !new_tls {
            return Err((FailCode::CannotResume, why::SECURE));
        }
        // M3 b: an operator grant never travels with a bare token: SASL as the session's account, `sasl_first` or not.
        if self.session_is_oper(sid) {
            match (&account, &user.account) {
                (_, None) => return Err((FailCode::CannotResume, why::OPER_ACCOUNT)),
                (None, Some(_)) => return Err((FailCode::SaslFirst, "")),
                (Some(a), Some(b)) if a != b => return Err(invalid),
                _ => {}
            }
        }
        if self.cfg.resume.sasl_first && user.account.is_some() {
            match account {
                None => return Err((FailCode::SaslFirst, "")),
                Some(a) if Some(a.as_str()) != user.account.as_deref() => return Err(invalid),
                Some(_) => {}
            }
        }
        Ok((sid, r.token_hash))
    }

    /// `sid` holds an operator grant (the replicated one).
    fn session_is_oper(&self, sid: SessionId) -> bool {
        let state = self.node.state();
        if state.users.get(&sid).is_some_and(|u| u.oper.is_some()) {
            return true;
        }
        self.resumes
            .held
            .get(&sid)
            .is_some_and(|h| h.modes.oper.is_some())
            || self
                .by_session
                .get(&sid)
                .and_then(|c| self.conns.get(c))
                .is_some_and(|c| c.modes.oper.is_some())
    }

    /// After a resume or a Hydra promotion made `conn` the session's connection, an `OPER` grant stays only if `conn`
    /// still meets its `[[oper]]` entry: the entry's address restriction (`hosts`, against the session's user name
    /// and the connection's host and address) and, if it requires one, a client certificate of the entry. Else the
    /// client is de-opered (`MODE -o`, a `Deoper`): moving a session never gives privileges the new connection could
    /// not have obtained. The entry is this server's of the grant's name: authoritative when this server gave the
    /// grant, a stand-in for another server's entry (whose `node.toml` this server cannot read); a grant whose entry
    /// this server does not have cannot be verified and is dropped. Service grants are bound to the account, which
    /// never changes, not to the connection.
    pub(super) fn recheck_oper(&mut self, conn: ConnId) {
        let Some(ircu3_core::oper::OperGrant::Oper { entry, .. }) = self.local_modes(conn).oper
        else {
            return;
        };
        let Some(c) = self.conns.get(&conn) else {
            return;
        };
        let cert = c.conn.peer.cert_sha256.clone();
        let (host, ip) = (c.conn.host().to_string(), c.conn.peer.ip.parse().ok());
        let ident = self
            .session_of(conn)
            .and_then(|s| self.node.state().users.get(&s))
            .map_or_else(String::new, |u| u.ident.clone());
        let folded = rules::casefold_rfc1459(&entry);
        let ok = self
            .cfg
            .opers
            .iter()
            .find(|b| rules::casefold_rfc1459(&b.name) == folded)
            .is_some_and(|b| {
                b.fingerprint_ok(cert.as_deref()) && b.matches_host(&ident, &host, ip)
            });
        if !ok {
            self.server_deoper(conn);
        }
    }

    /// After a resume or a Hydra promotion made `conn` the session's connection, its host and address become the
    /// user's everywhere (`UserAddress`), so G-lines and bans match where the user is now.
    pub(super) fn replicate_address(&mut self, conn: ConnId) {
        let (Some(session), Some(c)) = (self.session_of(conn), self.conns.get(&conn)) else {
            return;
        };
        let (host, ip) = (c.conn.host().to_string(), c.conn.peer.ip.clone());
        if self
            .node
            .state()
            .users
            .get(&session)
            .is_none_or(|u| u.host == host && u.ip == ip)
        {
            return;
        }
        let nick = self.nick_of(conn).to_string();
        self.inject(conn, &nick, InjectOp::Address { session, host, ip });
    }

    /// After a resume or a Hydra promotion made `conn` the session's connection, its TLS client certificate
    /// fingerprint becomes the user's (`UserTlsFingerprint`), when it differs from the one recorded. Only under
    /// `rules::TLS_FINGERPRINT_RULES`: below it no fingerprint is replicated.
    pub(super) fn replicate_fingerprint(&mut self, conn: ConnId) {
        let (Some(session), Some(c)) = (self.session_of(conn), self.conns.get(&conn)) else {
            return;
        };
        let state = self.node.state();
        if !rules::tls_fingerprints(state) {
            return;
        }
        let peer = &c.conn.peer;
        let fingerprint = peer
            .cert_sha256
            .clone()
            .filter(|f| peer.tls && rules::valid_tls_fingerprint(f));
        if state.users.get(&session).is_none_or(|u| {
            state.tls_fingerprints.get(&session) == fingerprint.as_ref()
                || (fingerprint.is_some() && !u.umodes.tls)
        }) {
            return;
        }
        let nick = self.nick_of(conn).to_string();
        self.inject(
            conn,
            &nick,
            InjectOp::TlsFingerprint {
                session,
                fingerprint,
            },
        );
    }

    /// `FAIL RESUME <code>`, then registration continues (and the lines that waited for the answer run).
    fn resume_failed(&mut self, conn: ConnId, code: FailCode, why: &str) {
        self.resume_fail(conn, code, why);
        let ctx = conn_ctx_of(
            &self.cfg,
            self.node.state(),
            &self.sasl_relay,
            self.conns.get(&conn),
        );
        let Some(c) = self.conns.get_mut(&conn) else {
            return;
        };
        let events = c.conn.fail_resume(&ctx);
        self.resume.insert(conn);
        self.conn_events(conn, events);
    }

    /// The `ResumeTake` of `conn` for `session` was created as `event`: complete the resume if it applied.
    fn take_created(&mut self, conn: ConnId, session: SessionId, event: &Event) {
        let me = self.node.origin();
        let state = self.node.state();
        let token = self.conns.get(&conn).and_then(|c| c.resume.token.clone());
        let applied = state.users.get(&session).is_some_and(|u| {
            u.owner == me
                && u.resume.as_ref().map(|r| r.token_hash)
                    == token.as_deref().map(proto::token_hash)
        });
        if !self.conns.contains_key(&conn) {
            if applied {
                // The client went while its resume was in flight: hold the session again.
                self.hold_session(
                    session,
                    super::REASON_CONNECTION_CLOSED,
                    HeldLocal::default(),
                );
            }
            return;
        }
        if let Some(c) = self.conns.get_mut(&conn) {
            c.reg_request = None;
        }
        if !applied {
            self.resume_failed(conn, FailCode::InvalidToken, "");
            return;
        }
        // A connection of this server that still held the session: closed silently, its modes carried over. A Hydra
        // standby here is detached like the session's other standbys (`HYDRA DETACHED REMOVED`); its modes are not the
        // session's.
        let mut local = self.resumes.held.remove(&session).unwrap_or_default();
        if let Some(&old) = self.by_session.get(&session)
            && old != conn
        {
            self.by_session.remove(&session);
            let standby = self.conns.get(&old).is_some_and(Client::is_standby);
            if !standby && let Some(c) = self.conns.get_mut(&old) {
                local = HeldLocal {
                    modes: c.modes.clone(),
                    ip: c.conn.peer.ip.clone(),
                };
                c.resume.no_quit = true;
                c.set_hydra(None);
            }
            if standby {
                self.hydra_detached(old, super::hydra::DETACHED_REMOVED);
            } else {
                self.close_conn(old, REASON_RESUMED);
            }
        }
        let lusers = self.lusers_registering(conn);
        let state = self.node.state();
        let Some(user) = state.users.get(&session) else {
            return;
        };
        let (nick, ident, host, realname, invisible) = (
            user.nick.clone(),
            user.ident.clone(),
            user.host.clone(),
            user.realname.clone(),
            user.invisible,
        );
        let hydra = user.hydra.is_some();
        let account = user.account.clone();
        let welcome = welcome_ctx(&self.cfg, state, lusers);
        let now = crate::flood::secs(self.now.mono_ns);
        let Some(c) = self.conns.get_mut(&conn) else {
            return;
        };
        let lines = c
            .conn
            .complete_resume(session, &nick, &ident, &realname, invisible, &welcome);
        if lines.is_empty() {
            return;
        }
        // IRCu's account rules: the session's account is fixed; `AUTHENTICATE` on the resumed connection is `907`.
        if let Some(account) = &account {
            c.conn.adopt_account(account);
        }
        let new_ip = c.conn.peer.ip.clone();
        let hydra_cap = c.conn.caps().has(Cap::Hydra);
        c.last_secs = now;
        c.conn.shown = None;
        c.modes = local.modes;
        if hydra {
            let attach = AttachId {
                origin: event.origin,
                n: event.seq,
            };
            c.set_hydra(Some(HydraConn::primary(attach, hydra_cap)));
            self.hydra.owned_insert(attach);
        }
        self.by_session.insert(session, conn);
        self.listeners = None;
        self.replicate_address(conn);
        self.replicate_fingerprint(conn);
        let opered = self.local_modes(conn).oper.is_some();
        // `RESUME SUCCESS` (after any SASL abort replies), then the replay, inside a `draft/resume-0.6` batch when
        // the client negotiated `batch` (`server/label.rs`): closed after the view burst of the next flush.
        let split = lines
            .iter()
            .position(|l| l.command == proto::COMMAND)
            .map_or(0, |i| i + 1);
        self.send_lines(conn, &lines[..split]);
        self.resume_batch_open(conn);
        self.send_lines(conn, &lines[split..]);
        // IRCu's IPcheck notice closes the registration burst, as for a new client.
        self.ipcheck_registered(conn);
        // The client's own user modes, as a MODE from itself (the spec's replay item 2): every mode `221` lists, the
        // replicated ones (`+z`, `+x`, `+d`, ...) with the connection's own (`+o`, `+s`, ...).
        let local_modes = self.local_modes(conn);
        let mode_line = self.node.state().users.get(&session).and_then(|user| {
            let flags = umode::Flags::of(user, &local_modes);
            let change = umode::umode_change(&umode::Flags::default(), &flags);
            let shown = rules::displayed_host(user, &rules::settings(self.node.state()));
            let prefix = crate::render::user_prefix(&nick, &ident, &shown)?;
            (!change.is_empty()).then(|| umode::mode_line(prefix, &nick, &change))
        });
        if let Some(line) = mode_line {
            self.send_lines(conn, &[line]);
        }
        self.resume_batch_pause(conn);
        if opered {
            self.recheck_oper(conn);
        }
        // `HYDRA SESSION`, `HYDRA PRIMARY`, the new token and the advice are not part of the replay: they follow the
        // end of the resume batch (`Server::hydra_announce`).
        self.counters.resumes += 1;
        if self.cfg.connexit_notices {
            let old_ip = if local.ip.is_empty() {
                "unknown".to_string()
            } else {
                local.ip
            };
            let t =
                text::client_resumed(&nick, &ident, &host, &new_ip, &old_ip, &session.to_string());
            self.snotice(SNO_CONNEXIT, &t);
        }
        // The view burst (a diff from the empty view) goes out at the flush, before the lines that waited.
        self.dirty = true;
        self.resume.insert(conn);
    }

    // ---- BRB and holds ----

    /// `BRB <reason>` of a registered client.
    pub(crate) fn brb_command(&mut self, conn: ConnId, line: &IrcLine) {
        let Some(reason) = line.params.first().filter(|r| !r.is_empty()) else {
            let nick = self.nick_of(conn).to_string();
            let reply = numeric::err_needmoreparams(&self.cfg.server_name, &nick, proto::BRB);
            self.reply(conn, vec![reply]);
            return;
        };
        let has_cap = self
            .conns
            .get(&conn)
            .is_some_and(|c| c.conn.caps().has(Cap::Resume));
        if !self.resume_on() || !has_cap {
            self.resume_fail(conn, FailCode::CannotBrb, why::BRB_UNSUPPORTED);
            return;
        }
        let session = self.registered_session(conn);
        let ok = session.is_some_and(|s| {
            self.owned_here(s)
                && self.node.state().users[&s].resume.is_some()
                && apply_resume::held(&self.node.state().users[&s]).is_none()
        });
        let (Some(session), true) = (session, ok && self.ready()) else {
            self.resume_fail(conn, FailCode::CannotBrb, why::BRB_UNAVAILABLE);
            return;
        };
        let reason = clean_reason(reason);
        let secs = self.cfg.resume.brb_secs;
        let local = self.held_local(conn);
        self.resumes.held.insert(session, local);
        self.resume_inject(
            Pending::ResumeHold {
                session,
                quit: format!("Quit: {reason}"),
                brb: Some((conn, secs)),
            },
            InjectOp::ResumeHold {
                session,
                until_ms: self.now.wall_ms.saturating_add(secs.saturating_mul(1000)),
                quit: format!("Quit: {reason}"),
                away: Some(reason),
            },
        );
    }

    fn held_local(&self, conn: ConnId) -> HeldLocal {
        self.conns
            .get(&conn)
            .map(|c| HeldLocal {
                modes: c.modes.clone(),
                ip: c.conn.peer.ip.clone(),
            })
            .unwrap_or_default()
    }

    /// A registered connection of `session` closing with `reason` should hold its session (resume.md "Holds on
    /// disconnect"): resume on here, the client negotiated the cap and did not `QUIT`, the session is resumable,
    /// owned here and not held, and the reason is a transport loss the config covers.
    pub(super) fn should_hold(&self, client: &Client, session: SessionId, reason: &str) -> bool {
        let cfg = &self.cfg.resume;
        let transport = reason == super::REASON_CONNECTION_CLOSED
            || (reason == REASON_PING_TIMEOUT && cfg.hold_on_ping_timeout);
        self.resume_on()
            && self.ready()
            && cfg.hold_on_disconnect
            && transport
            && !client.quit_requested
            && client.conn.caps().has(Cap::Resume)
            && self.node.state().users.get(&session).is_some_and(|u| {
                u.owner.server == self.node.origin().server
                    && u.resume.is_some()
                    && apply_resume::held(u).is_none()
            })
    }

    /// `client` (with `session`) is going (`drop_conn`): returns whether the session is taken care of here (held, or
    /// nothing to quit); `false` leaves the ordinary quit to the caller.
    pub(super) fn resume_left(
        &mut self,
        client: &Client,
        session: SessionId,
        reason: &str,
    ) -> bool {
        if client.resume.no_quit {
            return true;
        }
        if !self.should_hold(client, session, reason) {
            return false;
        }
        let local = HeldLocal {
            modes: client.modes.clone(),
            ip: client.conn.peer.ip.clone(),
        };
        self.hold_session(session, reason, local);
        true
    }

    /// Hold `session` (its connection was lost with `reason`) for `hold_secs`; the quit if the node refuses.
    fn hold_session(&mut self, session: SessionId, reason: &str, local: HeldLocal) {
        let quit = clean_reason(reason);
        if self.cfg.connexit_notices
            && let Some(u) = self.node.state().users.get(&session)
        {
            let t = text::client_held(
                &u.nick,
                &u.ident,
                &u.host,
                &quit,
                &local.ip,
                &session.to_string(),
            );
            self.snotice(SNO_CONNEXIT, &t);
        }
        self.resumes.held.insert(session, local);
        let until_ms = self
            .now
            .wall_ms
            .saturating_add(self.cfg.resume.hold_secs.saturating_mul(1000));
        self.resume_inject(
            Pending::ResumeHold {
                session,
                quit: quit.clone(),
                brb: None,
            },
            InjectOp::ResumeHold {
                session,
                until_ms,
                quit,
                away: None,
            },
        );
    }

    /// `session` (owned here) lost its primary connection with `reason` and nothing else takes it over (a Hydra
    /// session without a standby, or whose connection is missing): hold it when it is resumable and the config covers
    /// the reason, else quit it.
    pub(super) fn hold_or_quit(&mut self, session: SessionId, reason: String) {
        let cfg = &self.cfg.resume;
        let transport = reason == super::REASON_CONNECTION_CLOSED
            || (reason == REASON_PING_TIMEOUT && cfg.hold_on_ping_timeout);
        let hold = self.resume_on()
            && self.ready()
            && cfg.hold_on_disconnect
            && transport
            && self.node.state().users.get(&session).is_some_and(|u| {
                u.owner.server == self.node.origin().server
                    && u.resume.is_some()
                    && apply_resume::held(u).is_none()
            });
        if hold {
            let local = self.resumes.held.remove(&session).unwrap_or_default();
            self.hold_session(session, &reason, local);
        } else {
            self.quit(session, reason);
        }
    }

    /// A Hydra primary of `session` went without an eligible standby: hold it if [`Server::should_hold`] says so for
    /// `client`'s close.
    pub(super) fn hydra_hold(&mut self, client: &Client, session: SessionId, reason: &str) -> bool {
        if !self.should_hold(client, session, reason) {
            return false;
        }
        let local = HeldLocal {
            modes: client.modes.clone(),
            ip: client.conn.peer.ip.clone(),
        };
        self.hold_session(session, reason, local);
        true
    }

    // ---- node answers ----

    /// A server request of a resume op was created as `event`.
    pub(super) fn resume_created(&mut self, pending: Pending, event: &Event) {
        match pending {
            Pending::ResumeTake { conn, session } => self.take_created(conn, session, event),
            Pending::ResumeHold {
                brb: Some((conn, secs)),
                session,
                ..
            } => {
                let held = matches!(&event.payload, Payload::ResumeHold { .. })
                    && self
                        .node
                        .state()
                        .users
                        .get(&session)
                        .and_then(apply_resume::held)
                        .is_some();
                if !held {
                    self.resume_fail(conn, FailCode::CannotBrb, why::BRB_UNAVAILABLE);
                    return;
                }
                let line = proto::brb_line(&self.cfg.server_name, secs);
                self.send_lines(conn, &[line]);
                if let Some(c) = self.conns.get_mut(&conn) {
                    c.resume.no_quit = true;
                }
                self.close_conn(conn, REASON_BRB);
            }
            _ => {}
        }
    }

    /// A server request of a resume op was refused with `reason`.
    pub(super) fn resume_refused(&mut self, request: RequestId, pending: Pending, reason: &str) {
        let not_ready = reason == "not ready";
        match pending {
            Pending::ResumeTake { conn, .. } => {
                let Some(c) = self.conns.get_mut(&conn) else {
                    return;
                };
                if c.reg_request == Some(request) {
                    c.reg_request = None;
                }
                if not_ready {
                    // Retried once the node is Ready (the `RESUME` is still pending on the connection).
                    return;
                }
                let code = if reason == ircu3_node::node::ResumeRefusal::TokenMismatch.to_string()
                    || reason == ircu3_node::node::ResumeRefusal::Expired.to_string()
                    || reason == ircu3_node::node::ResumeRefusal::UnknownSession.to_string()
                    || reason == ircu3_node::node::ResumeRefusal::NotResumable.to_string()
                {
                    (FailCode::InvalidToken, "")
                } else {
                    (FailCode::CannotResume, why::REFUSED)
                };
                self.resume_failed(conn, code.0, code.1);
            }
            Pending::ResumeHold { session, quit, brb } => {
                self.resumes.held.remove(&session);
                match brb {
                    Some((conn, _)) => {
                        self.resume_fail(conn, FailCode::CannotBrb, why::BRB_UNAVAILABLE);
                    }
                    None => self.quit(session, quit),
                }
            }
            _ => {}
        }
    }

    // ---- reconcile and expiry ----

    /// Close (without a QUIT) local connections whose session another server took over, and forget what this server
    /// kept of sessions it no longer holds.
    pub(super) fn resume_reconcile(&mut self) {
        if !self.ready() {
            return;
        }
        let me = self.node.origin().server;
        let state = self.node.state();
        let moved: Vec<ConnId> = self
            .conns
            .iter()
            .filter(|(_, c)| c.conn.state == ConnState::Registered && c.hydra.is_none())
            .filter(|(_, c)| {
                c.conn
                    .session
                    .and_then(|s| state.users.get(&s))
                    .is_some_and(|u| u.resume.is_some() && u.owner.server != me)
            })
            .map(|(&id, _)| id)
            .collect();
        self.resumes.held.retain(|s, _| {
            state
                .users
                .get(s)
                .is_some_and(|u| u.owner.server == me && u.resume.is_some())
        });
        for id in moved {
            if let Some(c) = self.conns.get_mut(&id) {
                c.resume.no_quit = true;
            }
            self.close_conn(id, REASON_RESUMED);
        }
    }

    /// Expire held sessions past their deadline: this server emits for the sessions it owns, and for those whose
    /// owner is not visible when it is the lowest visible server (resume.md "Deterministic expiry").
    pub(super) fn resume_sweep(&mut self) {
        if !self.ready() {
            return;
        }
        let me = self.node.origin().server;
        let now = self.now.wall_ms;
        let visible = self.node.visible();
        let leader = visible.iter().next().copied();
        let state = self.node.state();
        let mut due = Vec::new();
        for (sid, u) in &state.users {
            let Some(h) = apply_resume::held(u) else {
                continue;
            };
            if now < h.until_ms {
                continue;
            }
            let emitter = if visible.contains(&u.owner.server) {
                u.owner.server == me
            } else {
                leader == Some(me)
            };
            if emitter {
                due.push((*sid, u.generation.0, h.quit.clone()));
            }
        }
        self.resumes.expiries.retain(|(sid, generation)| {
            state
                .users
                .get(sid)
                .is_some_and(|u| u.generation.0 == *generation)
        });
        for (session, generation, reason) in due {
            if !self.resumes.expiries.insert((session, generation)) {
                continue;
            }
            self.resume_inject(
                Pending::ResumeOp,
                InjectOp::ResumeExpire { session, reason },
            );
        }
    }

    /// `ConnEvent::Resume` and `ConnEvent::ResumeCap` of `conn`.
    pub(super) fn resume_event(&mut self, conn: ConnId, event: ConnEvent) {
        match event {
            ConnEvent::ResumeCap { on } => self.resume_cap(conn, on),
            ConnEvent::Resume { token, account } => self.try_resume(conn, &token, account),
            _ => {}
        }
    }
}

impl HydraConn {
    /// A primary connection after a resume; it needs a new Hydra token if it negotiated the cap. Its role is
    /// announced once the replay ended.
    pub(super) fn primary(attach: AttachId, needs_token: bool) -> HydraConn {
        let mut h = HydraConn::new(HydraRole::Primary(attach));
        h.set_needs_token(needs_token);
        h.set_announce();
        h
    }
}
