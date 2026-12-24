//! Hydra in the server (hydra.md): one session attached through a primary connection (on the session
//! owner's server) and passive standbys on other servers. The pure pieces (tokens, `FAIL` codes, lines) are
//! `crate::hydra`; the attach request before registration is `crate::conn`.
//!
//! - **Roles** per connection ([`HydraRole`]): `Pending` (an attach in flight), `Standby`, `Primary`. A server hosts
//!   at most one attachment of a session (core rule), so `by_session` still maps a session to one connection.
//! - **Caps** (the IRCv3 draft `draft/hydra`; see hydra.md "The IRCv3 draft"): offered only over TLS; a session and
//!   `ATTACH` need `undernet.org/hydra`, `message-tags` and `echo-message` ([`proto::SESSION_CAPS`]), which a
//!   connection of a session cannot drop. A connection without the cap (a resume) is sent no `HYDRA` line.
//! - **Held sessions** (`BRB`, or a lost primary with nothing to take over) are never promoted: a `RESUME` detaches the
//!   standbys, expiry ends the session. A primary that cannot confirm its session has its view held as well as its
//!   commands ([`Server::hydra_held_views`]); view changes carry message ids (`view_ids`).
//! - **Start** (hydra.md "Starting a session"): a connection that negotiated the cap and registers (rather than
//!   attaching) starts a Hydra session with its registration. Before the introduction the server checks, in order,
//!   the SASL account (`ACCOUNT_REQUIRED`), the caps above (`NEED_CAPS`), the account's session limit
//!   (`TOO_MANY_SESSIONS`), that it can host a session (a signed network config naming a hub uplink of it,
//!   `NOT_ELIGIBLE`) and that one of those hubs is reachable now (`NOT_REACHABLE`). If they pass, the introduction is
//!   `HydraIntroduce` with a fresh token's hash, so every server holds the user as a Hydra session from its first
//!   appearance; right after the welcome burst the connection, now the primary, gets `HYDRA SESSION <sid> <gen>
//!   <attach-id>`, `HYDRA PRIMARY <gen>`, `HYDRA TOKEN <gen> <token>` and the first `HYDRA SERVERS`. Otherwise (or if
//!   apply introduced the user without the session) it gets `FAIL HYDRA <code>` there and goes on as an ordinary
//!   connection.
//! - **ATTACH** (`ConnEvent::ReadyToAttach`): caps, account, the account's attach rate on this server, the session
//!   (visible, a Hydra session, same account, not owned here), the address (`hydra_ip_check`), the token (constant
//!   time; `STALE_TOKEN` for an earlier generation), one attachment per server and the standby limit; then
//!   `HydraAttach`. Once created: `001`–`005` with the session's nick, the view burst (a diff from the empty view, at
//!   the next flush) and `HYDRA STANDBY <gen> <attach-id>`. Any failure: `FAIL HYDRA <code>` and the connection
//!   closes (one attempt per connection).
//! - **Advice** (hydra.md "HYDRA SERVERS advice"): the primary gets `HYDRA SERVERS <host:port> …`, the public client
//!   addresses of the servers its standbys should attach to (`proto::advise`), after `HYDRA SESSION`/`HYDRA PRIMARY`
//!   and whenever it changes; empty when there is none. An attach this server cannot serve from its view (a token
//!   of a later generation, or an unknown session while it does not see the whole network) fails `NOT_REACHABLE`.
//! - **Standby filter**: a standby may send only `PING`, `PONG`, `CAP` (the connection answers these), `QUIT` and
//!   `HYDRA`; anything else answers `FAIL <command> NOT_PRIMARY`. Standbys get the full mirror: their own view and
//!   every delivery to the session (the client dedupes by `msgid`).
//! - **Reconcile** (every view flush and before a command of a Hydra connection): a standby whose attachment became
//!   the primary on this server is promoted (`HYDRA PRIMARY <gen>`, then a new token through `HydraRekey`); a primary
//!   whose attachment became a standby (a voluntary handoff keeps the old primary) is demoted (`HYDRA STANDBY`, its
//!   buffered commands discarded); a
//!   connection whose attachment went is told `HYDRA DETACHED <reason>` and closed; this server's standbys without a
//!   connection are detached (`HydraDetach`), its sessions' unacknowledged standbys acknowledged (`HydraAck`), and a
//!   session it owns without a primary connection is handed off (below) or quit. A `Partition` promotion (a leaf
//!   failure) reaches the standby as above; a standby whose session this side's `Partition` removed (its primary cut
//!   off by a hub split, or by a leaf failure without an eligible standby here) is told `HYDRA DETACHED SPLIT` and
//!   closed: the session lives on with its primary and comes back at the heal (hydra.md "Owner-uplink domain").
//! - **Disconnect**: `QUIT` on a standby detaches it; `QUIT` on the primary ends the session (the standbys' servers
//!   then close them with `HYDRA DETACHED SESSION_ENDED`). Any other close of the primary (socket closed, ping
//!   timeout, SendQ) hands the session off to the eligible standby on a visible server with the highest rendezvous
//!   weight (`HydraPromote`, without keeping the old primary): observers see no QUIT. Without one the session quits.
//!   Flood rules: `Excess Flood` quits as a `QUIT` does; a SendQ overflow of a primary promoted
//!   less than `[flood] sendq_handoff_window_secs` ago quits too; a promoted primary starts in debt (full input lag,
//!   no free target).
//!   `HYDRA HANDOFF [attach-id]` hands off voluntarily and keeps the old primary as a standby.
//! - **Lease** (hydra.md "Owner-uplink domain": no suspended state): before every command
//!   of a primary (but `QUIT` and `HYDRA`) the session's lease is checked (`Node::hydra_session_lease_valid`: always
//!   on a hub of the session's domain; elsewhere while a hub of the domain on this server's side confirms it). While
//!   it does not hold and the session needs it (`Node::hydra_lease_needed`: an acknowledged standby and a non-empty
//!   domain, visible or not, since under a one-way drop we hear them while they no longer hear us), or while a session
//!   taken over waits for the previous owner's lease or domain (`Node::hydra_fence_until`), commands are held
//!   **silently** (at most [`MAX_BUFFERED`]) and run in order once that clears; a demotion discards them. A lease that
//!   stays lost for the isolation grace (the node's reachability timeout plus its partition settle time) **kills**
//!   the primary: `HYDRA DETACHED ISOLATED`, then the ordinary close (a handoff to a visible standby, else a resumable
//!   hold or a quit on this branch). So does, at once, this server's own `Partition` to a side holding no hub of the
//!   session's domain while an acknowledged standby's server is outside it (that side may promote it).
//! - **Operators** (operator classes, superseding the `+O` rule): there are no local operators. The
//!   operator grant is replicated with the session, so a promoted standby is the operator the old primary was (its
//!   scope still bounds what it may do); a demoted primary keeps `+o` (inert while it is a standby).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use ircu3_core::apply_hydra;
use ircu3_core::event::{Event, Payload};
use ircu3_core::ids::{AttachId, Generation, SessionId};
use ircu3_core::rules;
use ircu3_node::io::{InjectOp, Input, RequestId};
use serde::{Deserialize, Serialize};

use super::{Client, ConnId, MS, Pending, RateBucket, Server, welcome_ctx};
use crate::caps::Cap;
use crate::conn::{ConnState, HydraLink};
use crate::flood::{REASON_EXCESS_FLOOD, REASON_MAX_SENDQ};
use crate::hydra::{self as proto, FailCode, HydraSeed, TokenCheck};
use crate::line::{IrcLine, parse};
use crate::numeric;

/// Commands a held primary may have buffered; more are dropped (counted).
pub const MAX_BUFFERED: usize = 100;
/// Attachments of this server that left the state (`HydraState::departed`) remembered at most; beyond it the oldest
/// are forgotten.
pub const MAX_DEPARTED: usize = 4096;
/// `HYDRA DETACHED` reason: the session ended (the primary quit, or the session was removed).
pub const DETACHED_SESSION_ENDED: &str = "SESSION_ENDED";
/// `HYDRA DETACHED` reason: the attachment was removed (by the owner, a restart, a promotion elsewhere).
pub const DETACHED_REMOVED: &str = "REMOVED";
/// `HYDRA DETACHED` reason: this primary was replaced by a promotion elsewhere that did not keep it.
pub const DETACHED_REPLACED: &str = "REPLACED";
/// `HYDRA DETACHED` reason (final rule): this side's `Partition` cut the session's primary off and did not
/// migrate it (a hub split, or a leaf failure without an eligible standby here): the session lives on with its
/// primary and reappears here at the heal, when the client may attach again.
pub const DETACHED_SPLIT: &str = "SPLIT";
/// `HYDRA DETACHED` reason (replacing the suspended state): this primary lost its lease for
/// longer than the isolation grace, or its server's side holds no hub of the session's domain while an acknowledged
/// standby is outside it. Another side may promote that standby, so the connection is closed (the ordinary close path
/// follows); the client continues through a standby.
pub const DETACHED_ISOLATED: &str = "ISOLATED";
/// The close reason of an isolated primary ([`DETACHED_ISOLATED`]).
pub const REASON_ISOLATED: &str = "Hydra primary isolated";

/// A connection's part in a Hydra session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum HydraRole {
    /// `HYDRA ATTACH` checked and submitted; the attachment is not created yet.
    Pending,
    Standby(AttachId),
    Primary(AttachId),
}

impl HydraRole {
    pub(crate) fn name(self) -> &'static str {
        match self {
            HydraRole::Pending => "pending",
            HydraRole::Standby(_) => "standby",
            HydraRole::Primary(_) => "primary",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct HydraConn {
    pub(crate) role: HydraRole,
    /// Commands are held (the lease does not hold, or a takeover fence): new ones are buffered behind them, silently.
    #[serde(default, alias = "suspended")]
    held: bool,
    /// Since when (monotonic ns) the lease has been lost while the session needs it: past the isolation grace the
    /// primary is killed (`HYDRA DETACHED ISOLATED`).
    #[serde(default)]
    lease_lost_since: Option<u64>,
    /// Commands (as sent) waiting for the lease.
    #[serde(default)]
    buffered: VecDeque<Vec<u8>>,
    /// A promoted primary still needs its new token (`HydraRekey`).
    #[serde(default)]
    needs_token: bool,
    /// The role is announced after the first view flush: `HYDRA STANDBY` after an attach's burst, `HYDRA PRIMARY`
    /// (then the token and the advice) after a resume's replay.
    #[serde(default)]
    announce: bool,
    /// The `HYDRA SERVERS` advice last sent to this primary (`None`: none yet, so the next one goes out even if
    /// empty). Reset with every role change.
    #[serde(default)]
    advised: Option<Vec<String>>,
}

impl HydraConn {
    pub(super) fn new(role: HydraRole) -> HydraConn {
        HydraConn {
            role,
            held: false,
            lease_lost_since: None,
            buffered: VecDeque::new(),
            needs_token: false,
            announce: false,
            advised: None,
        }
    }

    /// A promoted (or resumed) primary needs a new token (`HydraRekey`).
    pub(super) fn set_needs_token(&mut self, needs: bool) {
        self.needs_token = needs;
    }

    /// The connection's role is announced once its burst went out (`Server::hydra_announce`).
    pub(super) fn set_announce(&mut self) {
        self.announce = true;
    }
}

impl HydraState {
    /// `attach` was created by this server for one of its connections (a resume makes the new connection the
    /// primary).
    pub(super) fn owned_insert(&mut self, attach: AttachId) {
        self.owned.insert(attach);
    }
}

/// The Hydra session a registration starts (hydra.md "Starting a session"), carried by its `Pending::Register`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum HydraStart {
    /// The introduction asks for the session (`HydraIntroduce`); `token` is its first attach token, whose hash the
    /// introduction carries.
    Asked { token: String },
    /// A check failed before the introduction: the user is introduced as an ordinary one and told the code after the
    /// welcome burst.
    Refused(FailCode),
}

/// What reconcile submitted for a session in a generation: not submitted again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
enum Sent {
    Ack(AttachId),
    Detach(AttachId),
    Orphan,
}

/// The server's Hydra bookkeeping.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct HydraState {
    /// The PRF key of attach tokens (`crate::hydra`).
    #[serde(default)]
    pub(super) seed: HydraSeed,
    /// Tokens issued (the PRF counter).
    #[serde(default)]
    tokens: u64,
    /// Attach attempts per account on this server.
    #[serde(default)]
    attach_rate: BTreeMap<String, RateBucket>,
    /// Ops reconcile submitted, per session and generation.
    #[serde(default)]
    sent: BTreeSet<(SessionId, u32, Sent)>,
    /// Attachments this server created for one of its connections (a start, `ATTACH`) that are still in the state:
    /// only these are detached or handed off when their connection is missing. Attachments injected by the host
    /// (tests, tools) have no connection to miss.
    #[serde(default)]
    owned: BTreeSet<AttachId>,
    /// Owned attachments that left the state (their session removed, e.g. by this side's `Partition` as a split user,
    /// the connection closed `HYDRA DETACHED SPLIT`). A `Merge` can bring such a record back, even promoted to one of
    /// them (another branch's `ServerRestarted` or merge-time promotion); they are owned again then, so reconcile
    /// detaches them or ends the session instead of keeping a ghost no connection speaks for. At most
    /// [`MAX_DEPARTED`], the oldest forgotten first.
    #[serde(default)]
    departed: BTreeSet<AttachId>,
}

/// Actions of one reconcile pass over the connections.
enum Act {
    Detached(ConnId, &'static str),
    Demote(ConnId, AttachId),
    Promote(ConnId, AttachId),
}

impl Client {
    pub(crate) fn hydra_role(&self) -> Option<HydraRole> {
        self.hydra.as_ref().map(|h| h.role)
    }

    /// Set the connection's Hydra bookkeeping; the connection learns its part ([`HydraLink`]), which locks the caps
    /// the session needs and keeps a standby from authenticating.
    pub(super) fn set_hydra(&mut self, hydra: Option<HydraConn>) {
        self.conn.hydra_link = match hydra.as_ref().map(|h| h.role) {
            None => HydraLink::None,
            Some(HydraRole::Primary(_)) => HydraLink::Primary,
            Some(HydraRole::Standby(_) | HydraRole::Pending) => HydraLink::Standby,
        };
        self.hydra = hydra;
    }

    /// The connection is a Hydra standby (or still attaching).
    pub(crate) fn is_standby(&self) -> bool {
        matches!(
            self.hydra_role(),
            Some(HydraRole::Standby(_) | HydraRole::Pending)
        )
    }
}

impl Server {
    fn hydra_role_of(&self, conn: ConnId) -> Option<HydraRole> {
        self.conns.get(&conn).and_then(Client::hydra_role)
    }

    fn generation_of(&self, session: SessionId) -> u32 {
        self.node
            .state()
            .users
            .get(&session)
            .map_or(0, |u| u.generation.0)
    }

    /// `HYDRA <params…>` to `conn`, if it negotiated the cap: a connection that resumed a Hydra session without it
    /// is the primary but sees no `HYDRA` line.
    fn hydra_send(&mut self, conn: ConnId, params: &[&str]) {
        if !self
            .conns
            .get(&conn)
            .is_some_and(|c| c.conn.caps().has(Cap::Hydra))
        {
            return;
        }
        let line = proto::line(&self.cfg.server_name, params);
        self.send_lines(conn, &[line]);
    }

    fn hydra_fail(&mut self, conn: ConnId, code: FailCode) {
        let line = proto::fail(&self.cfg.server_name, code);
        self.send_lines(conn, &[line]);
    }

    /// A new token for `session` in `generation`.
    fn mint(&mut self, session: SessionId, generation: Generation) -> String {
        let n = self.hydra.tokens;
        self.hydra.tokens += 1;
        proto::mint_token(&self.hydra.seed, self.node.origin(), session, generation, n)
    }

    /// Submit a Hydra op as a server request answered through `pending`.
    fn hydra_inject(&mut self, pending: Pending, op: InjectOp) -> RequestId {
        let request = self.alloc_request();
        self.pending.insert(request, pending);
        self.node_input(Input::Inject { request, op });
        request
    }

    // ---- starting a session at registration ----

    /// What the registration of `conn` as `session`, logged in as `account`, does about Hydra (hydra.md "Starting a
    /// session"): nothing without the cap (a connection that sent `HYDRA ATTACH` never registers this way); else the
    /// checks of a new session and, if they pass, a first token for it.
    pub(super) fn hydra_start(
        &mut self,
        conn: ConnId,
        session: SessionId,
        account: Option<&str>,
    ) -> Option<HydraStart> {
        if !self.conns.get(&conn)?.conn.caps().has(Cap::Hydra) {
            return None;
        }
        Some(match self.start_check(conn, account) {
            Ok(()) => HydraStart::Asked {
                token: self.mint(session, Generation(0)),
            },
            Err(code) => HydraStart::Refused(code),
        })
    }

    /// The checks of a new session for `conn`, logged in as `account`, in order: an account, the session's caps, the
    /// account's session limit, a server that can host a session (a signed network config naming a hub uplink of it)
    /// and one of those hubs reachable now (or this server is one).
    fn start_check(&self, conn: ConnId, account: Option<&str>) -> Result<(), FailCode> {
        let account = account.ok_or(FailCode::AccountRequired)?;
        let c = self.conns.get(&conn).ok_or(FailCode::TryAgain)?;
        if !proto::session_caps(c.conn.caps()) {
            return Err(FailCode::NeedCaps);
        }
        let state = self.node.state();
        let sessions = state
            .users
            .values()
            .filter(|u| u.hydra.is_some() && u.account.as_deref() == Some(account))
            .count();
        if sessions >= rules::MAX_HYDRA_SESSIONS_PER_ACCOUNT {
            return Err(FailCode::TooManySessions);
        }
        let uplinks = self.node.hydra_uplinks();
        if state.network.is_none() || uplinks.is_empty() {
            return Err(FailCode::NotEligible);
        }
        let me = self.node.origin().server;
        let side = apply_hydra::current_side(state);
        let visible = self.node.visible();
        if !uplinks
            .iter()
            .any(|h| *h == me || (visible.contains(h) && side.contains(h)))
        {
            return Err(FailCode::NotReachable);
        }
        Ok(())
    }

    /// The registration of `conn` as `session` was created as `event` and its welcome burst went out: right after it,
    /// `HYDRA SESSION <sid> <gen> <attach-id>`, `HYDRA PRIMARY <gen>`, `HYDRA TOKEN <gen> <token>` and the first
    /// `HYDRA SERVERS` if the session started, else `FAIL HYDRA <code>` (the connection goes on as an ordinary one).
    pub(super) fn hydra_registered(
        &mut self,
        conn: ConnId,
        session: SessionId,
        event: &Event,
        start: Option<HydraStart>,
    ) {
        let token = match start {
            None => return,
            Some(HydraStart::Refused(code)) => {
                let line = proto::start_fail(&self.cfg.server_name, code);
                self.send_lines(conn, &[line]);
                return;
            }
            Some(HydraStart::Asked { token }) => token,
        };
        let attach = AttachId {
            origin: event.origin,
            n: event.seq,
        };
        let user = self.node.state().users.get(&session);
        if !user
            .and_then(|u| u.hydra.as_ref())
            .is_some_and(|h| h.primary == attach)
        {
            // Apply introduced the user without the session: an event ordered before it changed what the checks saw
            // (another session of the account, a new network config).
            let account = user.and_then(|u| u.account.clone());
            let code = self
                .start_check(conn, account.as_deref())
                .err()
                .unwrap_or(FailCode::TryAgain);
            let line = proto::start_fail(&self.cfg.server_name, code);
            self.send_lines(conn, &[line]);
            return;
        }
        if let Some(c) = self.conns.get_mut(&conn) {
            c.set_hydra(Some(HydraConn::new(HydraRole::Primary(attach))));
        }
        self.hydra.owned.insert(attach);
        let generation = self.generation_of(session).to_string();
        self.hydra_send(
            conn,
            &[
                "SESSION",
                &session.to_string(),
                &generation,
                &attach.to_string(),
            ],
        );
        self.hydra_send(conn, &["PRIMARY", &generation]);
        self.hydra_send(conn, &["TOKEN", &generation, &token]);
        self.hydra_advise();
    }

    // ---- commands of registered connections ----

    /// `HYDRA <subcommand> …` from a registered connection.
    pub(crate) fn hydra_command(&mut self, conn: ConnId, line: &IrcLine) {
        let Some(c) = self.conns.get(&conn) else {
            return;
        };
        if !c.conn.caps().has(Cap::Hydra) {
            self.hydra_fail(conn, FailCode::NeedCaps);
            return;
        }
        let sub = line.params.first().map(|p| p.to_ascii_uppercase());
        match sub.as_deref() {
            Some("LIST") => self.hydra_list(conn),
            Some("HANDOFF") => self.hydra_handoff(conn, line.params.get(1).map(String::as_str)),
            Some("REKEY") => self.hydra_rekey(conn),
            Some("ATTACH") => {
                let nick = self.nick_of(conn).to_string();
                let reply = numeric::err_alreadyregistred(&self.cfg.server_name, &nick);
                self.reply(conn, vec![reply]);
            }
            None | Some("") => self.hydra_fail(conn, FailCode::InvalidParams),
            Some(_) => self.hydra_fail(conn, FailCode::UnknownSubcommand),
        }
    }

    /// `HYDRA LIST`: one `HYDRA LIST <gen> <attach-id> PRIMARY|STANDBY <server> [ELIGIBLE|PENDING]` per attachment,
    /// then `HYDRA LISTEND <gen>`.
    fn hydra_list(&mut self, conn: ConnId) {
        let Some(session) = self.session_of(conn) else {
            return;
        };
        let state = self.node.state();
        let Some((user, h)) = state
            .users
            .get(&session)
            .and_then(|u| Some((u, u.hydra.as_ref()?)))
        else {
            self.hydra_fail(conn, FailCode::NotEnabled);
            return;
        };
        let generation = user.generation.0.to_string();
        // A held session cannot be promoted: its standbys are listed as not eligible.
        let held = ircu3_core::apply_resume::held(user).is_some();
        let mut rows: Vec<Vec<String>> = vec![vec![
            h.primary.to_string(),
            "PRIMARY".to_string(),
            self.server_name_of(h.primary.origin.server),
        ]];
        for (a, s) in &h.standbys {
            rows.push(vec![
                a.to_string(),
                "STANDBY".to_string(),
                self.server_name_of(a.origin.server),
                if s.acked && !held {
                    "ELIGIBLE"
                } else {
                    "PENDING"
                }
                .to_string(),
            ]);
        }
        let s = self.cfg.server_name.clone();
        let mut lines: Vec<IrcLine> = rows
            .iter()
            .map(|row| {
                let mut params = vec!["LIST", generation.as_str()];
                params.extend(row.iter().map(String::as_str));
                proto::line(&s, &params)
            })
            .collect();
        lines.push(proto::line(&s, &["LISTEND", &generation]));
        self.reply(conn, lines);
    }

    /// The primary connection of a Hydra session `conn` is, if it is one: `(session, its attachment)`.
    fn primary_of(&self, conn: ConnId) -> Result<(SessionId, AttachId), FailCode> {
        let session = self.session_of(conn).ok_or(FailCode::NotEnabled)?;
        match self.hydra_role_of(conn) {
            Some(HydraRole::Primary(a)) => Ok((session, a)),
            Some(_) => Err(FailCode::NotPrimary),
            None => Err(FailCode::NotEnabled),
        }
    }

    /// `HYDRA HANDOFF [attach-id]`: promote the named eligible standby (or the best one), keeping this connection as a
    /// standby.
    fn hydra_handoff(&mut self, conn: ConnId, target: Option<&str>) {
        let to = (|| {
            let (session, _) = self.primary_of(conn)?;
            let to = match target.filter(|t| !t.is_empty()) {
                Some(t) => {
                    let a: AttachId = t.parse().map_err(|_| FailCode::InvalidParams)?;
                    let user = self.node.state().users.get(&session);
                    let h = user.and_then(|u| u.hydra.as_ref());
                    if !h.is_some_and(|h| h.standbys.contains_key(&a)) {
                        return Err(FailCode::UnknownAttachment);
                    }
                    if !self.eligible_target(session, &a) {
                        return Err(FailCode::NotEligible);
                    }
                    a
                }
                None => self.pick_standby(session).ok_or(FailCode::NoStandby)?,
            };
            Ok((session, to))
        })();
        match to {
            Ok((session, to)) => {
                self.hydra_inject(
                    Pending::HydraOp { conn: Some(conn) },
                    InjectOp::HydraPromote {
                        session,
                        to,
                        keep_old: true,
                    },
                );
                self.hydra_reconcile();
            }
            Err(code) => self.hydra_fail(conn, code),
        }
    }

    fn hydra_rekey(&mut self, conn: ConnId) {
        match self.primary_of(conn) {
            Ok((session, _)) => self.issue_token(conn, session),
            Err(code) => self.hydra_fail(conn, code),
        }
    }

    /// Mint a token for the primary `conn` of `session` and submit its hash (`HydraRekey`); `HYDRA TOKEN` follows.
    fn issue_token(&mut self, conn: ConnId, session: SessionId) {
        let generation = Generation(self.generation_of(session));
        let token = self.mint(session, generation);
        let token_hash = proto::token_hash(&token);
        self.hydra_inject(
            Pending::HydraToken {
                conn,
                token,
                generation: generation.0,
            },
            InjectOp::HydraRekey {
                session,
                token_hash,
            },
        );
    }

    /// `attach` may take over `session` now: acknowledged in this generation, the session not held, on a visible
    /// server other than this one.
    fn eligible_target(&self, session: SessionId, attach: &AttachId) -> bool {
        let server = attach.origin.server;
        self.node
            .state()
            .users
            .get(&session)
            .is_some_and(|u| apply_hydra::promotable(u, attach))
            && server != self.node.origin().server
            && self.node.visible().contains(&server)
    }

    /// The eligible standby of `session` with the highest rendezvous weight (`apply_hydra::rendezvous`).
    fn pick_standby(&self, session: SessionId) -> Option<AttachId> {
        let user = self.node.state().users.get(&session)?;
        let h = user.hydra.as_ref()?;
        h.standbys
            .keys()
            .filter(|a| self.eligible_target(session, a))
            .max_by_key(|a| apply_hydra::rendezvous(session, user.generation, a.origin.server))
            .copied()
    }

    // ---- attach ----

    /// A connection's `HYDRA ATTACH` is ready: check it and submit `HydraAttach`, or fail it.
    pub(super) fn try_attach(
        &mut self,
        conn: ConnId,
        session: &str,
        token: &str,
        account: Option<String>,
    ) {
        if !self.ready() {
            // Retried once the node is Ready (`retry_pending`).
            return;
        }
        match self.attach_check(conn, session, token, account) {
            Ok((session, account, ip)) => {
                let request = self.alloc_request();
                if let Some(c) = self.conns.get_mut(&conn) {
                    c.reg_request = Some(request);
                    c.set_hydra(Some(HydraConn::new(HydraRole::Pending)));
                }
                self.pending.insert(request, Pending::HydraAttach { conn });
                self.node_input(Input::Inject {
                    request,
                    op: InjectOp::HydraAttach {
                        session,
                        account,
                        ip,
                    },
                });
            }
            Err(code) => self.fail_attach(conn, code),
        }
    }

    /// The checks of an attach (see the module docs): `(session, account, the session's ip)`.
    fn attach_check(
        &mut self,
        conn: ConnId,
        session: &str,
        token: &str,
        account: Option<String>,
    ) -> Result<(SessionId, String, String), FailCode> {
        let c = self.conns.get(&conn).ok_or(FailCode::TryAgain)?;
        // The cap is offered only over TLS; a connection that lost TLS since (an insecure `WEBIRC`) lost it too.
        if !proto::session_caps(c.conn.caps()) || !c.conn.peer.tls {
            return Err(FailCode::NeedCaps);
        }
        let peer_ip = c.conn.peer.ip.clone();
        let account = account.ok_or(FailCode::AccountRequired)?;
        let (burst, refill_ns, now) = (
            self.cfg.hydra_attach_burst,
            self.cfg.hydra_attach_refill_ms.saturating_mul(MS),
            self.now.mono_ns,
        );
        let bucket = self
            .hydra
            .attach_rate
            .entry(account.clone())
            .or_insert_with(|| RateBucket::full(burst, now));
        if !bucket.take(burst, refill_ns, now) {
            return Err(FailCode::RateLimited);
        }
        let sid: SessionId = session.parse().map_err(|_| FailCode::InvalidParams)?;
        let state = self.node.state();
        // Unknown here: `NOT_REACHABLE` while this server does not see the whole network (the session may live on
        // another branch), else `UNKNOWN_SESSION`. Either answer depends on this server's view only, never on the
        // session, so it tells another account nothing.
        let (user, h) = state
            .users
            .get(&sid)
            .filter(|_| self.is_visible(sid))
            .and_then(|u| Some((u, u.hydra.as_ref()?)))
            .ok_or_else(|| {
                if self.sees_whole_network() {
                    FailCode::UnknownSession
                } else {
                    FailCode::NotReachable
                }
            })?;
        if user.account.as_deref() != Some(account.as_str()) {
            return Err(FailCode::AccountMismatch);
        }
        let here = self.node.origin().server;
        if user.owner.server == here {
            return Err(FailCode::PrimaryServer);
        }
        if self.cfg.hydra_ip_check && peer_ip != h.ip {
            return Err(FailCode::IpMismatch);
        }
        match proto::check_token(token, user.generation, &h.token_hash) {
            TokenCheck::Valid => {}
            TokenCheck::Stale => return Err(FailCode::StaleToken),
            // Promoted on a branch this server has not merged (checked after the account and the address).
            TokenCheck::Later => return Err(FailCode::NotReachable),
            TokenCheck::Invalid => return Err(FailCode::InvalidToken),
        }
        if h.standbys.keys().any(|a| a.origin.server == here) {
            return Err(FailCode::AlreadyAttached);
        }
        if h.standbys.len() >= rules::MAX_HYDRA_STANDBYS {
            return Err(FailCode::TooManyStandbys);
        }
        Ok((sid, account, h.ip.clone()))
    }

    /// `FAIL HYDRA <code>` and close the attaching connection.
    fn fail_attach(&mut self, conn: ConnId, code: FailCode) {
        self.hydra_fail(conn, code);
        self.close_conn(conn, &format!("Hydra attach failed ({})", code.as_str()));
    }

    /// This server sees every member of the network config: all visible and on its current side (no config: true).
    fn sees_whole_network(&self) -> bool {
        let state = self.node.state();
        let Some(net) = &state.network else {
            return true;
        };
        let side = apply_hydra::current_side(state);
        let visible = self.node.visible();
        net.members
            .iter()
            .all(|m| side.contains(&m.id) && visible.contains(&m.id))
    }

    /// The `HydraAttach` of `conn` was created as `attach`.
    fn attach_created(&mut self, conn: ConnId, session: SessionId, attach: AttachId) {
        // Ours even if the connection went meanwhile: reconcile then detaches it.
        self.hydra.owned.insert(attach);
        let lusers = self.lusers();
        let state = self.node.state();
        let Some(user) = state.users.get(&session) else {
            self.fail_attach(conn, FailCode::TryAgain);
            return;
        };
        let (nick, ident, realname) =
            (user.nick.clone(), user.ident.clone(), user.realname.clone());
        let welcome = welcome_ctx(&self.cfg, state, lusers);
        let now = crate::flood::secs(self.now.mono_ns);
        let Some(c) = self.conns.get_mut(&conn) else {
            return;
        };
        c.reg_request = None;
        let lines = c
            .conn
            .complete_attach(session, &nick, &ident, &realname, &welcome);
        if lines.is_empty() {
            return;
        }
        c.last_secs = now;
        c.conn.shown = None;
        c.set_hydra(Some(HydraConn {
            announce: true,
            ..HydraConn::new(HydraRole::Standby(attach))
        }));
        self.by_session.insert(session, conn);
        self.send_lines(conn, &lines);
        self.ipcheck_registered(conn);
        // The burst (a diff from the empty view) and `HYDRA STANDBY` go out at the flush, before the lines that waited
        // for the attach run.
        self.dirty = true;
        self.resume.insert(conn);
    }

    /// The role of connections whose burst went out: `HYDRA STANDBY <gen> <attach-id>` after an attach's burst;
    /// `HYDRA SESSION <sid> <gen> <attach-id>` and `HYDRA PRIMARY <gen>` after a resume's replay (and its batch)
    /// ended, then the new token and the advice, which are not part of the replay either. The view flush calls this
    /// right after the bursts, so nothing it sends a connection comes between the end of its burst and these lines.
    pub(super) fn hydra_announce(&mut self) {
        let due: Vec<(ConnId, HydraRole, SessionId)> = self
            .conns
            .iter()
            .filter(|(id, c)| c.conn.shown.is_some() && !self.resume_batch_open_for(**id))
            .filter_map(|(&id, c)| {
                let h = c.hydra.as_ref().filter(|h| h.announce)?;
                Some((id, h.role, c.conn.session?))
            })
            .collect();
        let mut primaries = false;
        for (id, role, session) in due {
            let needs_token = match self.conns.get_mut(&id).and_then(|c| c.hydra.as_mut()) {
                Some(h) => {
                    h.announce = false;
                    std::mem::take(&mut h.needs_token)
                }
                None => continue,
            };
            let generation = self.generation_of(session).to_string();
            match role {
                HydraRole::Standby(a) => {
                    self.hydra_send(id, &["STANDBY", &generation, &a.to_string()]);
                }
                HydraRole::Primary(a) => {
                    // As at the start of a session, so a client that lost its state (a restart) learns the session and
                    // the attachment again and can attach standbys. `HYDRA SESSION` is the first line after the resume
                    // batch (this runs right after the burst that closes it): a client tells by it that it resumed a
                    // Hydra session.
                    self.hydra_send(
                        id,
                        &["SESSION", &session.to_string(), &generation, &a.to_string()],
                    );
                    self.hydra_send(id, &["PRIMARY", &generation]);
                    if needs_token {
                        self.issue_token(id, session);
                    }
                    primaries = true;
                }
                HydraRole::Pending => {}
            }
        }
        if primaries {
            self.hydra_advise();
        }
    }

    // ---- node answers ----

    /// A server request of a Hydra op was created as `event`.
    pub(super) fn hydra_created(&mut self, pending: Pending, event: &Event) {
        match pending {
            Pending::HydraAttach { conn } => {
                if let Payload::HydraAttach {
                    session, attach, ..
                } = &event.payload
                {
                    self.attach_created(conn, *session, *attach);
                }
            }
            Pending::HydraToken {
                conn,
                token,
                generation,
            } => {
                if !matches!(self.hydra_role_of(conn), Some(HydraRole::Primary(_))) {
                    return;
                }
                self.hydra_send(conn, &["TOKEN", &generation.to_string(), &token]);
            }
            Pending::HydraOp { .. } | Pending::HydraHandoff { .. } => {}
            _ => {}
        }
    }

    /// A server request of a Hydra op was refused with `reason`.
    pub(super) fn hydra_refused(&mut self, request: RequestId, pending: Pending, reason: &str) {
        let not_ready = reason == "not ready";
        match pending {
            Pending::HydraAttach { conn } => {
                let Some(c) = self.conns.get_mut(&conn) else {
                    return;
                };
                if c.reg_request == Some(request) {
                    c.reg_request = None;
                }
                if not_ready {
                    // Retried once the node is Ready (the attach event is still pending on the connection).
                    c.set_hydra(None);
                    return;
                }
                self.fail_attach(conn, FailCode::from_refusal(reason));
            }
            Pending::HydraToken { conn, .. } => {
                if not_ready
                    && let Some(h) = self.conns.get_mut(&conn).and_then(|c| c.hydra.as_mut())
                {
                    h.needs_token = true;
                    return;
                }
                self.hydra_fail(conn, FailCode::from_refusal(reason));
            }
            Pending::HydraOp { conn: Some(conn) } => {
                self.hydra_fail(conn, FailCode::from_refusal(reason));
            }
            Pending::HydraHandoff { session, reason } => self.hold_or_quit(session, reason),
            _ => {}
        }
    }

    // ---- disconnects ----

    /// `client` (with `session`) is going: detach a standby, hand off (or let quit) a primary. Returns whether the
    /// session is taken care of here; `false` leaves the ordinary quit to the caller.
    pub(super) fn hydra_left(&mut self, client: &Client, session: SessionId, reason: &str) -> bool {
        let Some(role) = client.hydra_role() else {
            return false;
        };
        let me = self.node.origin();
        let state = self.node.state();
        let user = state.users.get(&session);
        let h = user.and_then(|u| u.hydra.as_ref());
        match role {
            HydraRole::Pending => true,
            HydraRole::Standby(a) => {
                if a.origin == me && h.is_some_and(|h| h.standbys.contains_key(&a)) {
                    self.hydra_inject(
                        Pending::HydraOp { conn: None },
                        InjectOp::HydraDetach {
                            session,
                            attach: a,
                            reason: super::clean_reason(reason),
                        },
                    );
                }
                true
            }
            HydraRole::Primary(a) => {
                let current =
                    user.is_some_and(|u| u.owner == me) && h.is_some_and(|h| h.primary == a);
                if !current {
                    return true;
                }
                // `BRB` held the session before closing the connection: it stays held, no standby takes over (the
                // client resumes it, or the hold expires).
                if user.is_some_and(|u| ircu3_core::apply_resume::held(u).is_some()) {
                    return true;
                }
                if client.quit_requested || self.flood_ends_session(client, reason) {
                    return false;
                }
                // Resume (resume.md): without a standby to take over, a resumable session is held instead of quit.
                if (self.pick_standby(session).is_none() || !self.ready())
                    && self.hydra_hold(client, session, reason)
                {
                    return true;
                }
                self.handoff_or_quit(session, reason);
                true
            }
        }
    }

    /// The flood rules of a primary going: closed `Excess Flood` (the receive-queue
    /// limit, or the throttle's caps) it quits like any IRCu client, no handoff; closed `Max sendQ exceeded` it hands
    /// off only if it was not itself promoted within `[flood] sendq_handoff_window_secs` (a session hands off for
    /// SendQ at most once per window, so a client cannot bounce its session around the mesh by not reading).
    fn flood_ends_session(&self, client: &Client, reason: &str) -> bool {
        match reason {
            REASON_EXCESS_FLOOD => true,
            REASON_MAX_SENDQ => {
                let window = self
                    .cfg
                    .flood
                    .sendq_handoff_window_secs
                    .saturating_mul(1_000 * MS);
                client
                    .promoted_mono
                    .is_some_and(|at| self.now.mono_ns.saturating_sub(at) < window)
            }
            _ => false,
        }
    }

    /// The primary connection of `session` (owned here) went without `QUIT`: promote the best eligible standby on a
    /// visible server, else quit the session.
    fn handoff_or_quit(&mut self, session: SessionId, reason: &str) {
        let reason = super::clean_reason(reason);
        match self.pick_standby(session) {
            Some(to) if self.ready() => {
                self.hydra_inject(
                    Pending::HydraHandoff { session, reason },
                    InjectOp::HydraPromote {
                        session,
                        to,
                        keep_old: false,
                    },
                );
            }
            // Resume (resume.md): a resumable session is held rather than quit.
            _ => self.hold_or_quit(session, reason),
        }
    }

    // ---- reconcile ----

    /// Bring the connections' roles in line with the state (see the module docs).
    pub(super) fn hydra_reconcile(&mut self) {
        if !self.ready() {
            return;
        }
        let me = self.node.origin();
        let state = self.node.state();
        let mut acts = Vec::new();
        let mut plain = Vec::new();
        for (&id, c) in &self.conns {
            let (Some(role), Some(session)) = (c.hydra_role(), c.conn.session) else {
                continue;
            };
            if c.conn.state != ConnState::Registered {
                continue;
            }
            let user = state.users.get(&session);
            let h = user.and_then(|u| u.hydra.as_ref());
            match (role, user, h) {
                (HydraRole::Standby(_), None, _) => {
                    let reason = if self.split_removed(c) {
                        DETACHED_SPLIT
                    } else {
                        DETACHED_SESSION_ENDED
                    };
                    acts.push(Act::Detached(id, reason));
                }
                // A primary whose session is missing is left to the frozen-view (ghost) handling, unless this side's
                // Partition removed it (closed by the view flush that carries the Partition, `flush_diffs`).
                (_, None, _) | (HydraRole::Pending, _, _) => {}
                (HydraRole::Standby(_), Some(_), None) => {
                    acts.push(Act::Detached(id, DETACHED_SESSION_ENDED));
                }
                // The session is no longer a Hydra session (a merge kept another record): an ordinary connection.
                (HydraRole::Primary(_), Some(_), None) => plain.push(id),
                (HydraRole::Primary(a), Some(u), Some(h)) => {
                    if h.primary == a && u.owner == me {
                        continue;
                    }
                    if h.standbys.contains_key(&a) {
                        acts.push(Act::Demote(id, a));
                    } else {
                        acts.push(Act::Detached(id, DETACHED_REPLACED));
                    }
                }
                (HydraRole::Standby(a), Some(u), Some(h)) => {
                    if h.primary == a && u.owner == me {
                        acts.push(Act::Promote(id, a));
                    } else if !h.standbys.contains_key(&a)
                        // Our own `HydraAttach` may be held unapplied (foreign while this server is not yet taken
                        // into the branch side after a snapshot join): wait for it rather than call it removed.
                        && !(a.origin == me && !self.node.event_applied(a.origin, a.n))
                    {
                        acts.push(Act::Detached(id, DETACHED_REMOVED));
                    }
                }
            }
        }
        for id in plain {
            if let Some(c) = self.conns.get_mut(&id) {
                c.set_hydra(None);
            }
        }
        for act in acts {
            match act {
                Act::Detached(id, reason) => self.hydra_detached(id, reason),
                Act::Demote(id, a) => self.demote(id, a),
                Act::Promote(id, a) => self.promote(id, a),
            }
        }
        self.reconcile_sessions();
        self.hydra_advise();
    }

    /// `HYDRA SERVERS <host:port> …` (hydra.md "HYDRA SERVERS advice") to every current primary on this server whose
    /// advice ([`proto::advise`]) differs from the last one it was sent: after `HYDRA SESSION` or `HYDRA PRIMARY`
    /// (always, even when empty) and whenever it changes (membership, visibility, a standby attached or lost, a
    /// migration). Standbys are never advised.
    fn hydra_advise(&mut self) {
        let me = self.node.origin();
        let state = self.node.state();
        let Some(net) = &state.network else {
            return;
        };
        let side = apply_hydra::current_side(state);
        let reachable: BTreeSet<_> = self
            .node
            .visible()
            .iter()
            .filter(|s| side.contains(s))
            .copied()
            .collect();
        let mut due = Vec::new();
        for (&id, c) in &self.conns {
            let (Some(h), Some(session)) = (c.hydra.as_ref(), c.conn.session) else {
                continue;
            };
            let HydraRole::Primary(a) = h.role else {
                continue;
            };
            // A resumed primary is advised once its replay ended (`hydra_announce`).
            if c.conn.state != ConnState::Registered || h.announce {
                continue;
            }
            let Some(s) = state
                .users
                .get(&session)
                .filter(|u| u.owner == me)
                .and_then(|u| u.hydra.as_ref())
                .filter(|s| s.primary == a)
            else {
                continue;
            };
            let attached: BTreeSet<_> = s.standbys.keys().map(|a| a.origin.server).collect();
            let advice = proto::advise(net, session, me.server, &s.domain, &attached, &reachable);
            if h.advised.as_ref() != Some(&advice) {
                due.push((id, advice));
            }
        }
        for (id, advice) in due {
            let mut params = vec!["SERVERS"];
            params.extend(advice.iter().map(String::as_str));
            self.hydra_send(id, &params);
            if let Some(h) = self.conns.get_mut(&id).and_then(|c| c.hydra.as_mut()) {
                h.advised = Some(advice);
            }
        }
    }

    /// Ops for the sessions this server takes part in: orphans, acknowledgements, detaches, new tokens.
    fn reconcile_sessions(&mut self) {
        let me = self.node.origin();
        let state = self.node.state();
        let mut local: BTreeMap<AttachId, (ConnId, bool)> = BTreeMap::new();
        for (&id, c) in &self.conns {
            // A resumed primary's token waits for its replay to end (`hydra_announce`).
            match c
                .hydra
                .as_ref()
                .map(|h| (h.role, h.needs_token && !h.announce))
            {
                Some((HydraRole::Primary(a), needs_token)) => {
                    local.insert(a, (id, needs_token));
                }
                Some((HydraRole::Standby(a), _)) => {
                    local.insert(a, (id, false));
                }
                _ => {}
            }
        }
        let mut todo: Vec<(SessionId, u32, Sent)> = Vec::new();
        let mut tokens: Vec<(ConnId, SessionId)> = Vec::new();
        let present: BTreeSet<AttachId> = state
            .users
            .values()
            .filter_map(|u| u.hydra.as_ref())
            .flat_map(|h| std::iter::once(h.primary).chain(h.standbys.keys().copied()))
            .collect();
        // Attachments of ours a merge brought back are ours again.
        let back: Vec<AttachId> = self
            .hydra
            .departed
            .iter()
            .filter(|a| present.contains(a))
            .copied()
            .collect();
        for a in back {
            self.hydra.departed.remove(&a);
            self.hydra.owned.insert(a);
        }
        let owned = &self.hydra.owned;
        for (&sid, u) in &state.users {
            let Some(h) = &u.hydra else {
                continue;
            };
            let generation = u.generation.0;
            if u.owner == me {
                match local.get(&h.primary) {
                    // A held session (resume.md) has no primary connection on purpose.
                    None if owned.contains(&h.primary)
                        && ircu3_core::apply_resume::held(u).is_none() =>
                    {
                        todo.push((sid, generation, Sent::Orphan));
                    }
                    None => {}
                    Some(&(conn, needs_token)) => {
                        if needs_token {
                            tokens.push((conn, sid));
                        }
                        todo.extend(
                            h.standbys
                                .iter()
                                .filter(|(_, s)| !s.acked)
                                .map(|(a, _)| (sid, generation, Sent::Ack(*a))),
                        );
                    }
                }
            }
            todo.extend(
                h.standbys
                    .keys()
                    .filter(|a| a.origin == me && owned.contains(a) && !local.contains_key(a))
                    .map(|a| (sid, generation, Sent::Detach(*a))),
            );
        }
        let gone: Vec<AttachId> = self
            .hydra
            .owned
            .iter()
            .filter(|a| !present.contains(a))
            .copied()
            .collect();
        for a in gone {
            self.hydra.owned.remove(&a);
            self.hydra.departed.insert(a);
        }
        while self.hydra.departed.len() > MAX_DEPARTED {
            self.hydra.departed.pop_first();
        }
        self.hydra.sent.retain(|(sid, generation, _)| {
            state
                .users
                .get(sid)
                .is_some_and(|u| u.hydra.is_some() && u.generation.0 == *generation)
        });
        for (conn, session) in tokens {
            if let Some(h) = self.conns.get_mut(&conn).and_then(|c| c.hydra.as_mut()) {
                h.needs_token = false;
            }
            self.issue_token(conn, session);
        }
        for key in todo {
            if !self.hydra.sent.insert(key) {
                continue;
            }
            let (session, _, what) = key;
            match what {
                Sent::Orphan => self.handoff_or_quit(session, super::REASON_CONNECTION_CLOSED),
                Sent::Ack(attach) => {
                    self.hydra_inject(
                        Pending::HydraOp { conn: None },
                        InjectOp::HydraAck { session, attach },
                    );
                }
                Sent::Detach(attach) => {
                    self.hydra_inject(
                        Pending::HydraOp { conn: None },
                        InjectOp::HydraDetach {
                            session,
                            attach,
                            reason: "Connection closed".to_string(),
                        },
                    );
                }
            }
        }
    }

    /// The session of standby connection `c`, gone from the state, was removed by a `Partition` or `Netsplit` among
    /// the events since the last flush that left its primary's server (as `c` was last shown it) out: an ordinary split
    /// user on this side, not an ended session.
    fn split_removed(&self, c: &Client) -> bool {
        let owner = c
            .conn
            .session
            .and_then(|s| c.conn.shown.as_ref()?.users.get(&s)?.server);
        self.hint_events.iter().any(|e| match &e.payload {
            Payload::Partition { side, .. } => owner.is_none_or(|o| !side.contains(&o)),
            Payload::Netsplit { servers } => owner.is_none_or(|o| servers.contains(&o)),
            _ => false,
        })
    }

    /// `HYDRA DETACHED <reason>` and close `conn` (its attachment is gone: no detach, no quit).
    pub(super) fn hydra_detached(&mut self, conn: ConnId, reason: &str) {
        self.hydra_send(conn, &["DETACHED", reason]);
        if let Some(h) = self.conns.get_mut(&conn).and_then(|c| c.hydra.as_mut()) {
            h.buffered.clear();
        }
        self.close_conn(conn, &format!("Hydra session detached ({reason})"));
    }

    /// The primary `conn` became the standby `attach` (a voluntary handoff kept it).
    fn demote(&mut self, conn: ConnId, attach: AttachId) {
        let Some(c) = self.conns.get_mut(&conn) else {
            return;
        };
        let Some(h) = c.hydra.as_ref() else {
            return;
        };
        let dropped = h.buffered.len() as u64;
        c.set_hydra(Some(HydraConn::new(HydraRole::Standby(attach))));
        self.counters.hydra_dropped += dropped;
        let generation = self
            .session_of(conn)
            .map_or(0, |s| self.generation_of(s))
            .to_string();
        self.hydra_send(conn, &["STANDBY", &generation, &attach.to_string()]);
    }

    /// The standby `conn` became the primary `attach` here: `HYDRA PRIMARY <gen>`, then a new token.
    fn promote(&mut self, conn: ConnId, attach: AttachId) {
        let Some(c) = self.conns.get_mut(&conn).filter(|c| c.hydra.is_some()) else {
            return;
        };
        c.set_hydra(Some(HydraConn {
            needs_token: true,
            ..HydraConn::new(HydraRole::Primary(attach))
        }));
        // The new primary starts in debt: the full input lag and no free target, so a handoff never buys a flooder a
        // new burst (a promoted primary gets no more flood allowance than the connection it replaces had left).
        let (mono, now) = (self.now.mono_ns, self.now_secs());
        if let Some(c) = self.conns.get_mut(&conn) {
            c.promoted_mono = Some(mono);
            c.conn.start_in_debt(mono);
            c.targets.set_next_target(c.targets.next_target().max(now));
        }
        // An operator keeps `+o` across a handoff: operator status is session state, replicated with the session.
        let generation = self
            .session_of(conn)
            .map_or(0, |s| self.generation_of(s))
            .to_string();
        self.hydra_send(conn, &["PRIMARY", &generation]);
        // The new primary's address and certificate fingerprint become the user's, so bans match where the user is
        // now; and a promotion never gives privileges: an OPER grant bound to a certificate or an address the new
        // connection lacks is dropped.
        self.replicate_address(conn);
        self.replicate_fingerprint(conn);
        self.recheck_oper(conn);
        // Resume (resume.md): the new primary's resume token becomes the session's.
        self.submit_token(conn);
    }

    // ---- standby filter and lease ----

    /// The command gate for a registered connection: a standby's command other than `QUIT`/`HYDRA` is refused, a
    /// primary's is buffered while the lease does not hold (see the module docs). Returns whether `line` was handled.
    pub(super) fn hydra_gate(&mut self, conn: ConnId, line: &IrcLine) -> bool {
        if self.hydra_role_of(conn).is_none() {
            return false;
        }
        self.hydra_reconcile();
        let Some(role) = self.hydra_role_of(conn) else {
            return !self.conns.contains_key(&conn);
        };
        let command = line.command.as_str();
        // A `PING` naming another server (`commands/ping.rs`) is answered as the connection answers any other.
        if command == "QUIT" || command == "PING" || command == proto::COMMAND {
            return false;
        }
        let HydraRole::Primary(_) = role else {
            let fail = proto::fail_line(&self.cfg.server_name, command, FailCode::NotPrimary, &[]);
            self.send_lines(conn, &[fail]);
            return true;
        };
        let Some(session) = self.session_of(conn) else {
            return false;
        };
        let held = self
            .conns
            .get(&conn)
            .and_then(|c| c.hydra.as_ref())
            .is_some_and(|h| h.held);
        if !held && !self.must_hold(session) {
            return false;
        }
        let raw = line.format().unwrap_or_default();
        // A labeled command is answered labeled when the buffer runs.
        self.label_abort_active(conn);
        let Some(h) = self.conns.get_mut(&conn).and_then(|c| c.hydra.as_mut()) else {
            return true;
        };
        if h.buffered.len() >= MAX_BUFFERED || raw.is_empty() {
            self.counters.hydra_dropped += 1;
        } else {
            h.buffered.push_back(raw);
        }
        h.held = true;
        true
    }

    /// The session's lease is lost while the session needs it (`Node::hydra_lease_needed`: an acknowledged standby and
    /// a non-empty domain; `Node::hydra_session_lease_valid`). Whether the acked servers are visible here does not
    /// matter: under a one-way drop they are, while they have stopped hearing us.
    fn lease_lost(&self, session: SessionId) -> bool {
        self.node.hydra_lease_needed(session) && !self.session_lease_valid(session)
    }

    /// Commands of `session`'s primary must wait: the lease is lost ([`Server::lease_lost`]), or this server took the
    /// session over and the previous owner's lease or domain may still be in force (`Node::hydra_fence_until`).
    fn must_hold(&self, session: SessionId) -> bool {
        self.lease_lost(session) || self.node.hydra_fence_until(session, self.now).is_some()
    }

    /// The Hydra primaries on this server whose view is held back: their server cannot confirm the session (the lease
    /// is lost, [`Server::lease_lost`], which needs an acknowledged standby; or this server's `Partition` cut it off,
    /// [`Server::cut_off`]; or it no longer sees any hub of the domain, [`Server::unseen_domain`]). A standby elsewhere may take the session over, on a side where the network did not
    /// split; showing the primary this side's split (netsplit `QUIT`s, the modes and kicks that follow) would leave
    /// the client's state wrong once it continues there. As with held commands, the change is shown once the
    /// session is confirmed again, and never if the primary is isolated.
    pub(super) fn hydra_held_views(&self) -> BTreeSet<ConnId> {
        let me = self.node.origin();
        let state = self.node.state();
        self.conns
            .iter()
            .filter(|(_, c)| c.conn.state == ConnState::Registered)
            .filter_map(|(&id, c)| {
                let HydraRole::Primary(a) = c.hydra_role()? else {
                    return None;
                };
                let session = c.conn.session?;
                let current = state.users.get(&session).is_some_and(|u| {
                    u.owner == me && u.hydra.as_ref().is_some_and(|h| h.primary == a)
                });
                (current
                    && (self.lease_lost(session)
                        || self.cut_off(session)
                        || self.unseen_domain(session)))
                .then_some(id)
            })
            .collect()
    }

    /// No hub of `session`'s domain is visible here and some acknowledged standby's server is not either: this server
    /// is showing a split that may end with the standby promoted (the [`Server::cut_off`] case before this server's own
    /// `Partition`). The lease can still hold for a moment then: a hub's immediate echo of a beacon sent just before
    /// the cut confirms it for `hydra_lease_ms` from that beacon, longer than the hub stays visible.
    fn unseen_domain(&self, session: SessionId) -> bool {
        let Some(h) = self
            .node
            .state()
            .users
            .get(&session)
            .and_then(|u| u.hydra.as_ref())
        else {
            return false;
        };
        let visible = self.node.visible();
        !h.domain.is_empty()
            && h.domain.is_disjoint(visible)
            && h.acked_servers.iter().any(|s| !visible.contains(s))
    }

    /// The isolation grace (monotonic ns): twice the node's reachability timeout plus its partition settle time, the
    /// longest a `Partition` that drops this server elsewhere takes to settle when the server comes and goes under
    /// heavy loss (the onset of `Split::partition_due`). Killed earlier, the primary's quit could reach the hubs before
    /// their `Partition` promotes a standby (hydra.md, "Isolation grace and the per-server onset").
    fn isolation_grace_ns(&self) -> u64 {
        let cfg = self.node.config();
        cfg.reachability_timeout_ms
            .saturating_add(cfg.partition_settle_ms)
            .saturating_mul(2)
            .saturating_mul(MS)
    }

    /// The primary of `session` (owned here) is **isolated** at once: this server's side holds no hub of the session's
    /// domain, and some acknowledged standby's server is outside the side (that side may hold the whole domain and
    /// promote it).
    fn cut_off(&self, session: SessionId) -> bool {
        let state = self.node.state();
        let Some(h) = state.users.get(&session).and_then(|u| u.hydra.as_ref()) else {
            return false;
        };
        let side = apply_hydra::current_side(state);
        !h.domain.is_empty()
            && h.domain.is_disjoint(&side)
            && h.acked_servers.iter().any(|s| !side.contains(s))
    }

    /// Kills the isolated primaries (module docs): a lease lost for longer than the isolation grace, or cut off by
    /// this server's own `Partition` ([`Server::cut_off`]). Tracks when each primary's lease was lost.
    fn hydra_isolation(&mut self) {
        if !self.ready() {
            return;
        }
        let me = self.node.origin();
        let now = self.now.mono_ns;
        let grace = self.isolation_grace_ns();
        let mut primaries = Vec::new();
        for (&id, c) in &self.conns {
            let (Some(HydraRole::Primary(a)), Some(session)) = (c.hydra_role(), c.conn.session)
            else {
                continue;
            };
            let current =
                self.node.state().users.get(&session).is_some_and(|u| {
                    u.owner == me && u.hydra.as_ref().is_some_and(|h| h.primary == a)
                });
            if current && c.conn.state == ConnState::Registered {
                primaries.push((id, session));
            }
        }
        let mut kill = Vec::new();
        for (id, session) in primaries {
            let lost = self.lease_lost(session);
            let cut_off = self.cut_off(session);
            let Some(h) = self.conns.get_mut(&id).and_then(|c| c.hydra.as_mut()) else {
                continue;
            };
            if !lost {
                h.lease_lost_since = None;
                continue;
            }
            let since = *h.lease_lost_since.get_or_insert(now);
            if cut_off || now.saturating_sub(since) >= grace {
                kill.push(id);
            }
        }
        for id in kill {
            self.hydra_isolated(id);
        }
    }

    /// `HYDRA DETACHED ISOLATED`, then the ordinary close of the primary `conn` ([`Server::hydra_left`]: a handoff to
    /// a visible standby, a resumable hold, or a quit on this branch). Its held commands are dropped (at most once).
    fn hydra_isolated(&mut self, conn: ConnId) {
        self.hydra_send(conn, &["DETACHED", DETACHED_ISOLATED]);
        if let Some(h) = self.conns.get_mut(&conn).and_then(|c| c.hydra.as_mut()) {
            self.counters.hydra_dropped += h.buffered.len() as u64;
            h.buffered.clear();
            h.held = false;
        }
        self.close_conn(conn, REASON_ISOLATED);
    }

    /// Kills isolated primaries ([`Server::hydra_isolation`]), then releases held primaries whose commands may run
    /// again: the buffered commands run in order, silently (no notification).
    pub(super) fn hydra_resume(&mut self) {
        self.hydra_isolation();
        let held: Vec<ConnId> = self
            .conns
            .iter()
            .filter(|(_, c)| c.hydra.as_ref().is_some_and(|h| h.held))
            .map(|(&id, _)| id)
            .collect();
        for id in held {
            let Some(session) = self.session_of(id) else {
                continue;
            };
            if self.must_hold(session) {
                continue;
            }
            let Some(h) = self.conns.get_mut(&id).and_then(|c| c.hydra.as_mut()) else {
                continue;
            };
            if !h.held {
                continue;
            }
            h.held = false;
            let buffered = std::mem::take(&mut h.buffered);
            for raw in buffered {
                if !self.conns.contains_key(&id) {
                    break;
                }
                if let Ok(line) = parse(&raw) {
                    let events = self.command_events(id, line);
                    self.conn_events(id, events);
                }
            }
        }
    }

    /// Forget attach rates that are full again.
    pub(super) fn hydra_sweep(&mut self) {
        let (burst, refill_ns, now) = (
            self.cfg.hydra_attach_burst,
            self.cfg.hydra_attach_refill_ms.saturating_mul(MS),
            self.now.mono_ns,
        );
        let full_after = refill_ns.saturating_mul(u64::from(burst));
        self.hydra
            .attach_rate
            .retain(|_, b| now.saturating_sub(b.last_mono) < full_after);
        self.hydra_resume();
    }
}

pub(super) mod view_ids;

#[cfg(test)]
mod tests;
