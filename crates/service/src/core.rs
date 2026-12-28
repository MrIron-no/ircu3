//! The sans-IO service member: [`ServiceCore`] hosts the service's `ircu3_irc::server::Server` (and through it the
//! mesh `Node`), turns its outputs into [`Action`]s for the transport and [`Event`]s for the service, and offers the
//! calls a service makes, each checked against the grant before anything is sent.
//!
//! No clock, socket or randomness is read here: every call takes the time, as `Node::handle` does.

use std::collections::BTreeMap;

use ircu3_core::event::Event as LogEvent;
use ircu3_core::event::ServiceAct;
use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{Incarnation, OriginId, ServerId, SessionId, Time};
use ircu3_core::service::{Scope, ServiceGrant};
use ircu3_core::state::{State, UserModes};
use ircu3_irc::config::ServerConfig;
use ircu3_irc::remote::{AccountLookupResult, SaslVerdict, SpamTarget};
use ircu3_irc::sasl::AuthRequest;
use ircu3_irc::server::{
    InvalidVersion, Server, ServerInput, ServerOutput, ServerTimer, ServiceEvent, ServiceInput,
};
use ircu3_node::config::{Member, NetworkConfig, NodeConfig};
use ircu3_node::io::{InjectOp, Input, LinkId, Message, MsgKind, MsgTarget, Output, RequestId};
use serde::{Deserialize, Serialize};

/// What the transport must do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Write `data` to mesh link `link`.
    Send { link: LinkId, data: Vec<u8> },
    /// Close mesh link `link` (after what was written).
    Close { link: LinkId, reason: String },
    /// Fire `timer` at `at_mono_ns` (replaces the timer's previous deadline) with [`ServiceCore::timer`].
    SetTimer { timer: ServerTimer, at_mono_ns: u64 },
    /// Dial the link to `peer` now (the node asked, e.g. after an operator's `CONNECT`).
    Dial { peer: ServerId },
    /// The membership changed: rebuild the certificate pins and the dial set from `network`.
    NetworkChanged { network: NetworkConfig },
    /// Something for the service.
    Event(Event),
}

/// What the service hears about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The member can act: its node is ready, the applied config makes it a service member, and no user of an earlier
    /// incarnation of it is left (after a restart, once its `ServerRestarted` has removed them, so their nicks are free
    /// again). Sent once per change to ready (again after the node rejoined, e.g. after a split healed by a snapshot).
    Ready,
    /// History became final: the watermark W advanced and `events` (in order) were folded into
    /// [`ServiceCore::final_state`], whose position is now `frontier`. Final events are never rewound; follow the
    /// network with these.
    Final {
        events: Vec<LogEvent>,
        frontier: Stamp,
    },
    /// The final state was replaced as a whole (the member joined from a snapshot, adopted another history, or
    /// rebuilt its log): resync from [`ServiceCore::final_state`] at `frontier`. A member that started
    /// with the network (at genesis) or rejoined by replay gets none: its final history arrives as [`Event::Final`].
    FinalReset { frontier: Stamp },
    /// Opt-in ([`ServiceCore::set_live_events`]): the live state changed: `inserted` are the events just applied, in
    /// order; with `full`, more may have changed. Live history can be rewound (an event ordered before arrives
    /// later); [`ServiceCore::state`] reads it.
    StateChanged { inserted: Vec<LogEvent>, full: bool },
    /// A `PRIVMSG`/`NOTICE` to `<name>@<this server>` where `name` is no pseudo-user (ircu2's `nick@server`
    /// routing, as GNUWorld's stealth modules use it). Answer with [`ServiceCore::reply_directed`] whether `name`
    /// exists: the sender gets `401` if not, `402` if no answer comes within 10 s.
    Directed {
        from: OriginId,
        id: RequestId,
        /// The sender, and what it was when it sent.
        sender: SessionId,
        nick: String,
        user: String,
        host: String,
        account: Option<String>,
        tls: bool,
        /// `<name>@<server>` as the sender wrote it.
        name: String,
        kind: MsgKind,
        text: String,
        tags: BTreeMap<String, String>,
    },
    /// A message for the pseudo-users `recipients` (a private one, a `nick@server` secure one, a channel one of them
    /// is in, or `WALLOPS`).
    Message {
        message: Message,
        recipients: Vec<SessionId>,
    },
    /// A registration check naming this service: answer it with [`ServiceCore::reply_check`].
    Check {
        from: OriginId,
        key: u64,
        query: String,
    },
    /// The asking server no longer waits for check `key` (`disconnect`: its client left).
    CheckDone {
        from: OriginId,
        key: u64,
        disconnect: bool,
    },
    /// A SASL exchange: answer it with [`ServiceCore::reply_sasl`] within 10 s.
    Sasl {
        from: OriginId,
        id: RequestId,
        request: AuthRequest,
    },
    /// The client aborted SASL exchange `id`.
    SaslAbort { from: OriginId, id: RequestId },
    /// On the spam filter (`sline`): a message of `sender` to `target` matched an S-line on server `from` and is held
    /// there; `captures` are the pattern's submatches, space-separated (never the text). Answer with
    /// [`ServiceCore::reply_spam`] within the `[sline]` hold timeout.
    Spam {
        from: OriginId,
        key: u64,
        sender: SessionId,
        target: SpamTarget,
        captures: String,
    },
    /// Server `from` no longer waits for the verdict on held message `key`.
    SpamDone { from: OriginId, key: u64 },
    /// An `XQUERY` of the service member `from` (its name) to this one (ircu2's `m_xquery.c`): answer with any number
    /// of [`ServiceCore::xreply`] lines to `from` with `routing`. Answering needs no scope.
    XQuery {
        from: String,
        routing: String,
        query: String,
    },
    /// An `XREPLY` line to this service's [`ServiceCore::xquery`] `request`, from the server `from` it asked, with the
    /// routing it gave. A query has no final reply: it stays open until [`ServiceCore::xquery_done`] or until no line
    /// came for 10 minutes.
    XReply {
        request: RequestId,
        from: String,
        routing: String,
        text: String,
    },
    /// The answer to [`ServiceCore::account_lookup`] `request` of `name`.
    AccountLookup {
        request: RequestId,
        name: String,
        result: AccountLookupResult,
    },
    /// [`ServiceCore::xquery`] `request` to `server` failed after it was sent (`reason`: `Server not online`, as
    /// ircu2 answers for a server it cannot reach); no reply comes.
    XQueryFailed {
        request: RequestId,
        server: String,
        routing: String,
        reason: String,
    },
    /// Submission `request` became an event (it applies on every node, where apply may still refuse it if an event
    /// ordered before changed what it relied on). Sent during the call that submitted it, so it comes before the call
    /// returns the `RequestId`: a service that waits for an outcome waits for [`Event::Confirmed`] or
    /// [`Event::Refused`].
    Accepted { request: RequestId },
    /// Submission `request` reached at least one other node: a peer acknowledged the event, or a `Merge` by another
    /// member took it in (a member restarted after the network split it off rejoins on its own side, and the events
    /// it makes until the heal reach the network only through that `Merge`). Sent once per submission.
    Confirmed { request: RequestId },
    /// No other node acknowledged submission `request` within the ack timeout (2 s by default): the member has no
    /// link, or its side of a split has not healed yet. [`Event::Confirmed`] still follows once the event reaches
    /// another node.
    Unconfirmed { request: RequestId },
    /// Submission `request` was refused after it was taken (asynchronously; synchronous refusals are the
    /// [`SubmitError`] of the call).
    Refused { request: RequestId, reason: String },
    /// Something to log.
    Warning { text: String },
}

/// Why a call was refused at once.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SubmitError {
    /// The member cannot act yet ([`Event::Ready`] not seen, or not a service member).
    #[error("not ready")]
    NotReady,
    /// The grant lacks the scope (checked locally; apply checks again).
    #[error("missing scope {0}")]
    Scope(Scope),
    /// The node refused it (the text of `Output::Refused`, e.g. `service: nick not granted`).
    #[error("refused: {0}")]
    Refused(String),
}

/// A pseudo-user to introduce ([`ServiceCore::introduce`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PseudoUser {
    pub nick: String,
    pub ident: String,
    pub host: String,
    pub realname: String,
    /// Its user modes (within the grant's `umodes`; `chserv` is `+k`, `pseudo_oper` is `+o`: shown as an operator on
    /// every server, with no operator class and no privilege).
    pub umodes: UserModes,
    pub invisible: bool,
    /// `+z` (on TLS): on by default, as the pseudo-user's only connection is the service member's mesh link (mutual
    /// TLS); `false` introduces it without. Needs no grant letter. `umodes.tls` is not used.
    pub tls: bool,
}

impl PseudoUser {
    /// A pseudo-user `nick!ident@host` with `realname`, no modes but `+z`.
    pub fn new(nick: &str, ident: &str, host: &str, realname: &str) -> PseudoUser {
        PseudoUser {
            nick: nick.into(),
            ident: ident.into(),
            host: host.into(),
            realname: realname.into(),
            umodes: UserModes::default(),
            invisible: false,
            tls: true,
        }
    }
}

/// Session counters of pseudo-users start here, away from the counters the irc layer uses for clients.
const SESSION_BASE: u64 = 1 << 62;

/// The sans-IO service member.
pub struct ServiceCore {
    server: Server,
    actions: Vec<Action>,
    next_request: u64,
    next_session: u64,
    ready: bool,
    /// Node-local dial addresses by member name (`[[peer]]` of the service config), for members the network config
    /// gives none.
    peer_addresses: BTreeMap<String, String>,
    /// The members the runner dials: this member's link neighbours with an address.
    pub(crate) dial: Vec<(Member, String)>,
    /// The mesh links up now, and their peers ([`ServiceCore::freeze`]).
    links: BTreeMap<LinkId, ServerId>,
    /// Hand the host `Event::StateChanged` (live history) too.
    live_events: bool,
    /// Own events of submissions not yet confirmed ([`Event::Confirmed`]), by seq.
    unconfirmed: BTreeMap<u64, RequestId>,
    /// No user of an earlier incarnation of this member is left in the state (`previous_incarnation_gone`). Once
    /// true it stays true: a dead incarnation introduces no users.
    previous_gone: bool,
    /// The deadline of every timer requested and not yet fired, carried over a freeze.
    timers: BTreeMap<ServerTimer, u64>,
}

/// A frozen service member ([`ServiceCore::freeze`]): its whole server and node state in the hot-reload codec of
/// the ircd (`ircu3_irc::handover`), and the mesh links it had. The service keeps its own modules' state in its own
/// blob next to this one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Frozen {
    #[serde(with = "serde_bytes_vec")]
    server: Vec<u8>,
    next_request: u64,
    next_session: u64,
    peer_addresses: BTreeMap<String, String>,
    live_events: bool,
    /// Own events of submissions not yet confirmed, by seq (absent in blobs of older versions).
    #[serde(default)]
    unconfirmed: BTreeMap<u64, RequestId>,
    /// The links up at the freeze, by id, with their peers. Their sockets are not carried yet (see
    /// [`ServiceCore::restore`]).
    pub links: Vec<(LinkId, ServerId)>,
    /// The member's monotonic and wall time at the freeze (0 in blobs of older versions).
    #[serde(default)]
    mono_ns: u64,
    #[serde(default)]
    wall_ms: u64,
    /// Timers requested and not yet fired at the freeze, with their deadlines in the member's monotonic time.
    #[serde(default)]
    timers: Vec<(ServerTimer, u64)>,
}

impl Frozen {
    /// The frozen member as bytes (named MessagePack, as the ircd's handover blob).
    pub fn to_bytes(&self) -> Result<Vec<u8>, ircu3_irc::handover::CodecError> {
        ircu3_irc::handover::encode(self)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Frozen, ircu3_irc::handover::CodecError> {
        ircu3_irc::handover::decode(bytes)
    }

    /// The member's monotonic time at the freeze.
    pub fn mono_ns(&self) -> u64 {
        self.mono_ns
    }

    /// The wall time at the freeze, in ms since the Unix epoch.
    pub fn wall_ms(&self) -> u64 {
        self.wall_ms
    }

    /// The clock to run the restored member on: its monotonic time goes on from the freeze, advanced by the wall
    /// time that passed since (never backwards), so the carried timer deadlines keep their meaning.
    pub fn resume_clock(&self) -> crate::runner::Clock {
        let gap_ms = crate::runner::unix_ms().saturating_sub(self.wall_ms);
        crate::runner::Clock::with_origin(
            self.mono_ns
                .saturating_add(gap_ms.saturating_mul(1_000_000)),
        )
    }
}

/// Why a frozen member could not be restored.
#[derive(Debug, thiserror::Error)]
pub enum RestoreError {
    #[error("blob: {0}")]
    Codec(#[from] ircu3_irc::handover::CodecError),
    #[error("{0}")]
    Server(#[from] ircu3_irc::server::RestoreError),
}

mod serde_bytes_vec {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(v)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        serde_bytes::ByteBuf::deserialize(d).map(serde_bytes::ByteBuf::into_vec)
    }
}

impl ServiceCore {
    /// The member `node` describes (its `server_name`/`server_id` must be a member of role `service` once the signed
    /// config applies), started as `incarnation` (a fresh one per start: e.g. the wall clock in ms) at `now`.
    pub fn new(node: NodeConfig, incarnation: Incarnation, now: Time) -> ServiceCore {
        ServiceCore::with_peers(node, BTreeMap::new(), incarnation, now)
    }

    /// [`ServiceCore::new`] with node-local dial addresses by member name (used where the network config gives a
    /// member no `address`).
    pub fn with_peers(
        node: NodeConfig,
        peer_addresses: BTreeMap<String, String>,
        incarnation: Incarnation,
        now: Time,
    ) -> ServiceCore {
        let name = ircu3_core::netconfig::client_server_name(&node.server_name, &node.network.name);
        let cfg = ServerConfig::new(&name, &node.network.name);
        let (mut server, out) = Server::new(node, cfg, incarnation, now);
        server.set_final_events(true);
        let mut core = ServiceCore {
            server,
            actions: Vec::new(),
            next_request: 1,
            next_session: 0,
            ready: false,
            peer_addresses,
            dial: Vec::new(),
            links: BTreeMap::new(),
            live_events: false,
            unconfirmed: BTreeMap::new(),
            previous_gone: false,
            timers: BTreeMap::new(),
        };
        core.recompute_dial();
        core.absorb(out, None);
        core
    }

    /// Freezes the member for a hot upgrade of the service process: the whole server and node state (its
    /// incarnation, so its pseudo-users stay: the network sees the same server) and the links it had. Stop the
    /// runner first ([`crate::RunnerHandle::stop`] returns the core); then hand [`Frozen::to_bytes`] (and the
    /// service's own state) to the new process. `now` is the runner's clock at the freeze; the frozen member carries
    /// it and its pending timers, so the new process runs on [`Frozen::resume_clock`].
    pub fn freeze(self, now: Time) -> Result<Frozen, ircu3_irc::handover::CodecError> {
        Ok(Frozen {
            server: ircu3_irc::handover::encode(&self.server)?,
            next_request: self.next_request,
            next_session: self.next_session,
            peer_addresses: self.peer_addresses,
            live_events: self.live_events,
            unconfirmed: self.unconfirmed,
            links: self.links.into_iter().collect(),
            mono_ns: now.mono_ns,
            wall_ms: now.wall_ms,
            timers: self.timers.into_iter().collect(),
        })
    }

    /// Restores a frozen member in a new process on `node` (the same member; a raised `max_rules_version` is fine)
    /// at `now`. The link sockets are not handed over yet: every frozen link is reported down at once and the
    /// runner dials the hubs again. A redial within the peers' reachability timeout (2 s by default) keeps the
    /// member reachable, so nothing is split off and the pseudo-users stay; carrying the sockets (and kTLS state) as
    /// the ircd's `upgrade` does is the next step.
    pub fn restore(
        frozen: Frozen,
        node: NodeConfig,
        now: Time,
    ) -> Result<ServiceCore, RestoreError> {
        let old: Server = ircu3_irc::handover::decode(&frozen.server)?;
        let name = ircu3_core::netconfig::client_server_name(&node.server_name, &node.network.name);
        let cfg = ServerConfig::new(&name, &node.network.name);
        let mut server = Server::restore(old, node, cfg)?;
        server.set_final_events(true);
        let mut core = ServiceCore {
            server,
            actions: Vec::new(),
            next_request: frozen.next_request,
            next_session: frozen.next_session,
            ready: false,
            peer_addresses: frozen.peer_addresses,
            dial: Vec::new(),
            links: BTreeMap::new(),
            live_events: frozen.live_events,
            unconfirmed: frozen.unconfirmed,
            previous_gone: false,
            timers: BTreeMap::new(),
        };
        core.recompute_dial();
        // The timers pending at the freeze are requested again, with their deadlines unchanged: the runner on
        // `Frozen::resume_clock` fires them when they fall due (at once, for one that passed meanwhile).
        for (timer, at_mono_ns) in frozen.timers {
            core.set_timer(timer, at_mono_ns);
        }
        for (link, _) in frozen.links {
            core.input(now, ServerInput::Node(Input::LinkDown { link }));
        }
        Ok(core)
    }

    /// Sets the version string this member reports: its IRC `351` reply, and the version every server of the mesh
    /// shows for it (`/summary`, `ircu3-admin`), carried in its topology over mesh protocol 2 links. By default it is
    /// the ircu3 library's ([`crate::VERSION`]); a service sets its own program's, e.g.
    /// `concat!("rustworld-", env!("CARGO_PKG_VERSION"))`, after [`ServiceCore::new`] and again after
    /// [`ServiceCore::restore`]. A version is 1 to 64 bytes of printable ASCII without spaces; anything else is
    /// refused and the version stays.
    pub fn set_version(&mut self, version: &str) -> Result<(), InvalidVersion> {
        self.server.set_version(version)
    }

    /// The version string this member reports ([`ServiceCore::set_version`]).
    pub fn version(&self) -> &str {
        &self.server.config().version
    }

    /// Opt in (or out) of [`Event::StateChanged`], the live history. Off by default: services follow the final
    /// history ([`Event::Final`]).
    pub fn set_live_events(&mut self, on: bool) {
        self.live_events = on;
    }

    /// The final state: folded at or below the watermark W, never rewound. Its position is
    /// [`ServiceCore::final_frontier`].
    pub fn final_state(&self) -> &State {
        self.server.node().final_state()
    }

    /// The position of [`ServiceCore::final_state`]: every event stamped at or below it is in it.
    pub fn final_frontier(&self) -> Stamp {
        self.server.node().final_frontier()
    }

    fn recompute_dial(&mut self) {
        let net = self.server.node().network();
        let me = self.origin().server;
        self.dial = net
            .neighbours(me)
            .into_iter()
            .filter_map(|id| net.member_by_id(id))
            .filter_map(|m| {
                let address = m
                    .address
                    .clone()
                    .or_else(|| self.peer_addresses.get(&m.name).cloned())?;
                Some((m.clone(), address))
            })
            .collect();
    }

    /// The actions queued since the last call, in order.
    pub fn take_actions(&mut self) -> Vec<Action> {
        std::mem::take(&mut self.actions)
    }

    /// The live state, after every applied event (read-only). Live history can be rewound; services normally read
    /// [`ServiceCore::final_state`].
    pub fn state(&self) -> &State {
        self.server.state()
    }

    /// This member's origin (server id and incarnation).
    pub fn origin(&self) -> OriginId {
        self.server.node().origin()
    }

    /// The grant of this member in the applied config, if it is a service member.
    pub fn grant(&self) -> Option<&ServiceGrant> {
        self.state()
            .network
            .as_ref()
            .and_then(|n| n.service_grant(self.origin().server))
    }

    /// See [`Event::Ready`].
    pub fn is_ready(&self) -> bool {
        self.server.node().ready() && self.server.is_service() && self.previous_gone
    }

    /// Whether the state holds no user of an earlier incarnation of this member that its `ServerRestarted` has not
    /// removed yet. A restarted member catches up on a state that still has its old incarnation's pseudo-users until
    /// that `ServerRestarted` applies (the member's own restart detection creates it once ready, or a hub's does), so
    /// their nicks are taken until then: an introduction reusing one would be a nick collision, which kills the newer
    /// of two users as IRCu does.
    fn previous_incarnation_gone(&self) -> bool {
        let me = self.origin();
        let state = self.state();
        // `restarted[server]` is one above the highest incarnation removed.
        let removed_below = state.restarted.get(&me.server).copied();
        !state.users.values().any(|u| {
            u.owner.server == me.server
                && u.owner.incarnation < me.incarnation
                && removed_below.is_none_or(|r| u.owner.incarnation >= r)
        })
    }

    /// The pseudo-users this service owns now, by session.
    pub fn pseudo_users(&self) -> BTreeMap<SessionId, String> {
        let me = self.origin().server;
        self.state()
            .users
            .iter()
            .filter(|(_, u)| u.owner.server == me)
            .map(|(s, u)| (*s, u.nick.clone()))
            .collect()
    }

    /// The members this member has an established mesh link to.
    pub fn linked_peers(&self) -> std::collections::BTreeSet<ServerId> {
        self.server.node().linked_peers()
    }

    /// The session of the user named `nick` (any server's), if one has it.
    pub fn find_user(&self, nick: &str) -> Option<SessionId> {
        self.server.find_user(nick)
    }

    /// The TLS client certificate fingerprint of user `session` (a mesh user or a P10 user) in the live state: the
    /// SHA-256 of the certificate, 64 lowercase hex digits, as ircu2 keeps it; `Ok(None)` for a user without one or
    /// an unknown session. Needs `user.tls.fingerprint` (clients never see a fingerprint). The network records
    /// fingerprints only from rules version 2 (`rules::TLS_FINGERPRINT_RULES`): users introduced before have none
    /// until a resume or a Hydra promotion records theirs.
    ///
    /// This member, a full replica, holds every user's fingerprint in its state (`State::tls_fingerprints`) and its
    /// log whatever its grant: this accessor is the only place the scope is checked, so a service that reads
    /// [`ServiceCore::state`] or the events directly sees them all.
    pub fn tls_fingerprint(&self, session: SessionId) -> Result<Option<&str>, SubmitError> {
        self.need(Scope::UserTlsFingerprint)?;
        Ok(self
            .state()
            .tls_fingerprints
            .get(&session)
            .map(String::as_str))
    }

    /// A mesh link to member `peer` is up (its certificate verified by the transport).
    pub fn link_up(&mut self, now: Time, link: LinkId, peer: ServerId) {
        self.links.insert(link, peer);
        self.input(now, ServerInput::Node(Input::LinkUp { link, peer }));
    }

    /// Mesh link `link` went down.
    pub fn link_down(&mut self, now: Time, link: LinkId) {
        self.links.remove(&link);
        self.input(now, ServerInput::Node(Input::LinkDown { link }));
    }

    /// Bytes read from mesh link `link`.
    pub fn bytes(&mut self, now: Time, link: LinkId, data: Vec<u8>) {
        self.input(now, ServerInput::Node(Input::Bytes { link, data }));
    }

    /// `timer` fired ([`Action::SetTimer`]).
    pub fn timer(&mut self, now: Time, timer: ServerTimer) {
        self.timers.remove(&timer);
        let input = match timer {
            ServerTimer::Node(timer) => ServerInput::Node(Input::TimerFired { timer }),
            ServerTimer::Sweep => ServerInput::Sweep,
        };
        self.input(now, input);
    }

    /// A fresh session id for a pseudo-user (unique network-wide: derived from this incarnation).
    pub fn new_session(&mut self) -> SessionId {
        self.next_session += 1;
        ircu3_irc::conn::derive_session_id(self.origin(), SESSION_BASE + self.next_session)
    }

    /// Submits `op` (an event to author: `InjectOp::Introduce`, `Quit`, `NickChange`, `Join`, `Mode`, `Kick`,
    /// `Topic`, `Account`, `UserMode`, `Kill`, `Gline`, `Jupe`, `OperMode`, `ClearMode` …). The node checks it against
    /// the grant at once (an `Err` names why); apply checks again on every node.
    pub fn submit(&mut self, now: Time, op: InjectOp) -> Result<RequestId, SubmitError> {
        if !self.is_ready() {
            return Err(SubmitError::NotReady);
        }
        let request = RequestId(self.next_request);
        self.next_request += 1;
        let out = self
            .server
            .handle(now, ServerInput::Node(Input::Inject { request, op }));
        let refused = out.iter().find_map(|o| match o {
            ServerOutput::Node(Output::Refused { request: r, reason }) if *r == request => {
                Some(reason.clone())
            }
            _ => None,
        });
        self.absorb(out, Some(request));
        match refused {
            Some(reason) => Err(SubmitError::Refused(reason)),
            None => Ok(request),
        }
    }

    /// Introduces `user` as a new pseudo-user (needs `pseudo`; `+o` needs `o` in the grant's `umodes`; `+z` from
    /// `user.tls`, no grant letter), one event per pseudo-user; its session on success.
    pub fn introduce(&mut self, now: Time, user: PseudoUser) -> Result<SessionId, SubmitError> {
        self.need(Scope::Pseudo)?;
        let session = self.new_session();
        self.submit(
            now,
            InjectOp::Introduce {
                account_id: 0,
                account_flags: 0,
                tls_fingerprint: None,
                session,
                nick: user.nick,
                ident: user.ident,
                host: user.host,
                ip: "127.0.0.1".into(),
                realname: user.realname,
                account: None,
                umodes: UserModes {
                    tls: false,
                    ..user.umodes
                },
                tls: user.tls,
                invisible: user.invisible,
                hydra: None,
            },
        )?;
        Ok(session)
    }

    /// Quits pseudo-user `session`.
    pub fn quit(
        &mut self,
        now: Time,
        session: SessionId,
        reason: &str,
    ) -> Result<RequestId, SubmitError> {
        self.submit(
            now,
            InjectOp::Quit {
                session,
                reason: reason.into(),
            },
        )
    }

    /// Sends a message from pseudo-user `from` (a `PRIVMSG`/`NOTICE` to a user or channel; `WALLOPS` needs
    /// `wallops`, a broadcast to every user `broadcast`).
    pub fn send(
        &mut self,
        now: Time,
        from: SessionId,
        target: MsgTarget,
        kind: MsgKind,
        text: &str,
    ) -> Result<(), SubmitError> {
        if !self.is_ready() {
            return Err(SubmitError::NotReady);
        }
        match (&target, kind) {
            (MsgTarget::Broadcast, MsgKind::Wallops) => self.need(Scope::Wallops)?,
            (MsgTarget::Broadcast, _) => self.need(Scope::Broadcast)?,
            _ => {}
        }
        self.service_input(
            now,
            ServiceInput::Send {
                from,
                target,
                kind,
                text: text.into(),
                tags: BTreeMap::new(),
            },
        )
    }

    /// Answers registration check `key` of server `to` ([`Event::Check`]) with `text` (`OK`, `NO <reason>`,
    /// `MORE <text>`, `AGAIN <text>`). Needs `query.answer`.
    pub fn reply_check(
        &mut self,
        now: Time,
        to: OriginId,
        key: u64,
        text: &str,
    ) -> Result<(), SubmitError> {
        self.need(Scope::QueryAnswer)?;
        self.service_input(
            now,
            ServiceInput::CheckReply {
                to,
                key,
                text: text.into(),
            },
        )
    }

    /// Answers SASL exchange `id` of server `to` ([`Event::Sasl`]). Needs `sasl.answer`.
    pub fn reply_sasl(
        &mut self,
        now: Time,
        to: OriginId,
        id: RequestId,
        verdict: SaslVerdict,
    ) -> Result<(), SubmitError> {
        self.need(Scope::SaslAnswer)?;
        self.service_input(now, ServiceInput::SaslReply { to, id, verdict })
    }

    /// An act of the service's **server**, with no pseudo-user (clients see the server's name as its source, as
    /// for uworld's over P10): `Mode` (`channel.mode`), `OpMode` (`channel.opmode`), `ClearMode`
    /// (`channel.clearmode`), `+R` in a mode also `channel.register`; `Kill` (`user.kill`), `Gline` (`gline`), `Jupe`
    /// (`jupe`), `Kick` (`channel.kick`), `Topic` (`channel.topic`), `Sline` (`sline`), `UserOpMode` (`user.opmode`,
    /// [`ServiceCore::set_user_opmode`]). Checked against the grant at once; apply checks again. `Invite` is refused
    /// here (`service: an invite needs a pseudo-user (by)`): an invite comes from a user, as ircu2's `ms_invite` has
    /// it, so a service invites through [`ServiceCore::pseudo_act`].
    pub fn server_act(&mut self, now: Time, act: ServiceAct) -> Result<RequestId, SubmitError> {
        self.submit(now, InjectOp::ServiceAct { act, by: None })
    }

    /// [`ServiceCore::server_act`] with one of your live pseudo-users, `by`, as its source: clients and the P10 side
    /// see it come from that pseudo-user (`:Nick!user@host KILL …`, `MODE`, `KICK`, `TOPIC`, `INVITE`, and from its
    /// numnick over P10; a G-line's or jupe's setter is its nick), as GNUWorld's acts are. The authority is the same
    /// scope as for the server's act: the pseudo-user needs no `+o`, and its `+o` gives none. `UserOpMode` and `Sline`
    /// stay the server's. Refused when `by` is not one of your live pseudo-users (`service: not an own
    /// pseudo-user`).
    pub fn pseudo_act(
        &mut self,
        now: Time,
        by: SessionId,
        act: ServiceAct,
    ) -> Result<RequestId, SubmitError> {
        self.submit(now, InjectOp::ServiceAct { act, by: Some(by) })
    }

    /// A burst join of your pseudo-user `by` (`channel.burst`; GNUWorld's `xServer::JoinChannel`): it joins `channel`
    /// as one member of an ircu2 `BURST`, with op and voice as asked and `modes` added, wherever it joins from:
    /// - no such channel: created at `ts` (`None`: now) with exactly `modes`;
    /// - the channel exists and `ts` is `None` or not older than its TS: the channel's TS is kept and `modes` are
    ///   added (an equal-TS `BURST`): the way to join an existing channel opped;
    /// - `ts` older than the channel's (also needs `channel.burst.ts`): the channel takes it, and its modes, bans,
    ///   topic and every member's op and voice are wiped first, as an older `BURST` wipes them.
    ///
    /// `+R` in `modes` also needs `channel.register`. Clients see the `JOIN` and then a `MODE` from a server, as for
    /// a netjoin. On the P10 side it is part of your server's burst while that is still on its way, else your
    /// pseudo-user's `J` (or `C`) and a `MODE` from your server (an older TS: a `BURST` from your server). Refused
    /// without a pseudo-user (`service: a burst join needs a pseudo-user (by)`) or for one that is not yours.
    #[allow(clippy::too_many_arguments)]
    pub fn burst_join(
        &mut self,
        now: Time,
        by: SessionId,
        channel: &str,
        ts: Option<u64>,
        modes: ircu3_core::state::ChannelModes,
        op: bool,
        voice: bool,
    ) -> Result<RequestId, SubmitError> {
        self.pseudo_act(
            now,
            by,
            ServiceAct::BurstJoin {
                channel: channel.into(),
                ts,
                modes,
                op,
                voice,
            },
        )
    }

    /// A user `OPMODE` from the service's server (`user.opmode`; ircu2's `OPMODE <nick> +o|-o|+x`, as a uworld
    /// server's): `Oper` makes a mesh user who is no operator an operator of `class`, network-wide: one of the
    /// grant's `oper_classes`, `None` for its first. A later `Oper` of another class re-classes an operator grant this
    /// service gave; any other operator keeps the grant it has. `Deoper` removes any operator grant and changes
    /// nothing for a user who is no operator; `HideHost` sets `+x` on a user with an account and changes nothing for
    /// one without (as ircu2's `OPMODE` does; both are still confirmed); both take no class. The grant is not removed at logout or an account change:
    /// send `Deoper`. Refused for a P10 user, the service's own pseudo-users, a class the grant does not list and a
    /// class with `Deoper` or `HideHost` (`service: not a mesh user`, `service: own pseudo-user`, `service: operator
    /// class not granted`, `service: malformed act`).
    pub fn set_user_opmode(
        &mut self,
        now: Time,
        target: SessionId,
        mode: ircu3_core::p10::UserOpMode,
        class: Option<String>,
    ) -> Result<RequestId, SubmitError> {
        self.server_act(
            now,
            ServiceAct::UserOpMode {
                target,
                mode,
                class,
            },
        )
    }

    /// Sets the account of any user (`account.set`; ircu2's `AC`: set once, never renamed; the same name brings a
    /// first non-zero `id`, and `flags` replace the old ones unless `None`). A server act: no pseudo-user needed.
    /// An account name longer than ACCOUNTLEN or outside IRCu's account characters
    /// ([`ircu3_core::rules::valid_account`]) is refused at once (`SubmitError::Refused` with
    /// [`ircu3_node::node::INVALID_ACCOUNT_REFUSED`]), as is an `InjectOp::Introduce` carrying one.
    pub fn set_account(
        &mut self,
        now: Time,
        target: SessionId,
        account: &str,
        id: u64,
        flags: Option<u64>,
    ) -> Result<RequestId, SubmitError> {
        self.submit(
            now,
            InjectOp::Account {
                session: target,
                account: account.into(),
                id,
                flags,
            },
        )
    }

    /// Changes the user modes of any user (`user.mode` for one it does not own; never `+o`, `+k` only on its own
    /// pseudo-users within the grant's `umodes`). A server act: no pseudo-user needed.
    pub fn set_user_modes(
        &mut self,
        now: Time,
        target: SessionId,
        changes: Vec<ircu3_core::event::UserModeChange>,
    ) -> Result<RequestId, SubmitError> {
        self.submit(
            now,
            InjectOp::UserMode {
                session: target,
                changes,
            },
        )
    }

    /// The spam filter's verdict on held message `key` of server `to` ([`Event::Spam`]): `allow` delivers it,
    /// otherwise it is blocked. Needs `sline`.
    pub fn reply_spam(
        &mut self,
        now: Time,
        to: OriginId,
        key: u64,
        allow: bool,
    ) -> Result<(), SubmitError> {
        self.need(Scope::Sline)?;
        self.service_input(now, ServiceInput::SpamReply { to, key, allow })
    }

    /// A message from the service's **server**: `NOTICE`/`PRIVMSG` to a user or a channel (`server.notice`),
    /// `WALLOPS` (`wallops`), a notice to every user (`broadcast`). Clients see the server's name as its source.
    pub fn send_as_server(
        &mut self,
        now: Time,
        target: MsgTarget,
        kind: MsgKind,
        text: &str,
    ) -> Result<(), SubmitError> {
        if !self.is_ready() {
            return Err(SubmitError::NotReady);
        }
        let scope = match (&target, kind) {
            (MsgTarget::User(_) | MsgTarget::Channel(_), MsgKind::Privmsg | MsgKind::Notice) => {
                Scope::ServerNotice
            }
            (MsgTarget::Broadcast, MsgKind::Wallops) => Scope::Wallops,
            _ => Scope::Broadcast,
        };
        self.need(scope)?;
        self.service_input(
            now,
            ServiceInput::ServerSend {
                target,
                kind,
                text: text.into(),
                tags: BTreeMap::new(),
            },
        )
    }

    /// Answers directed message `id` of server `to` ([`Event::Directed`]): `known` = the name exists.
    pub fn reply_directed(
        &mut self,
        now: Time,
        to: OriginId,
        id: RequestId,
        known: bool,
    ) -> Result<(), SubmitError> {
        self.service_input(now, ServiceInput::DirectedReply { to, id, known })
    }

    /// Sends an `XQUERY` (ircu2's `m_xquery.c`; needs `query.xquery`) to `target`: another service member (by name)
    /// over the mesh, or a P10 server (e.g. GNUWorld's, `ISUSER +<account>` to mod.cservice) through the P10 border.
    /// `routing` is one word of yours, unique among your open queries to `target`; `query` the text. The replies
    /// arrive as [`Event::XReply`] with the returned id, as many lines as the server sends; a failure after sending
    /// as [`Event::XQueryFailed`]. Refused at once for an unknown server or one that is not linked (`Server not
    /// online`), a routing in use, or a malformed routing or query.
    pub fn xquery(
        &mut self,
        now: Time,
        target: &str,
        routing: &str,
        query: &str,
    ) -> Result<RequestId, SubmitError> {
        if !self.is_ready() {
            return Err(SubmitError::NotReady);
        }
        self.need(Scope::QueryXquery)?;
        let request = RequestId(self.next_request);
        self.next_request += 1;
        self.service_input(
            now,
            ServiceInput::XQuery {
                request,
                server: target.into(),
                routing: routing.into(),
                query: query.into(),
            },
        )?;
        Ok(request)
    }

    /// Looks up the account `name` in the network's policy backend (cservice-api), through a linked member that has
    /// one (needs `account.lookup`): the answer comes as [`Event::AccountLookup`] with the returned id, `Found` with
    /// the account's canonical name and id, `NotFound`, or `Unavailable` (no member with a backend reachable, or the
    /// backend failed). Refused at once for a malformed name (empty, longer than 64 bytes, a space or control
    /// character).
    pub fn account_lookup(&mut self, now: Time, name: &str) -> Result<RequestId, SubmitError> {
        if !self.is_ready() {
            return Err(SubmitError::NotReady);
        }
        self.need(Scope::AccountLookup)?;
        let request = RequestId(self.next_request);
        self.next_request += 1;
        self.service_input(
            now,
            ServiceInput::AccountLookup {
                request,
                name: name.into(),
            },
        )?;
        Ok(request)
    }

    /// Ends [`ServiceCore::xquery`] `request`: later reply lines are dropped (and the P10 border forgets it).
    pub fn xquery_done(&mut self, now: Time, request: RequestId) -> Result<(), SubmitError> {
        self.service_input(now, ServiceInput::XQueryDone { request })
    }

    /// Answers an [`Event::XQuery`] with one `XREPLY` line `text` to the service member `to`, with its `routing`.
    /// Needs no scope.
    pub fn xreply(
        &mut self,
        now: Time,
        to: &str,
        routing: &str,
        text: &str,
    ) -> Result<(), SubmitError> {
        self.service_input(
            now,
            ServiceInput::XReply {
                to: to.into(),
                routing: routing.into(),
                text: text.into(),
            },
        )
    }

    fn need(&self, scope: Scope) -> Result<(), SubmitError> {
        match self.grant() {
            Some(g) if g.has(scope) => Ok(()),
            Some(_) => Err(SubmitError::Scope(scope)),
            None => Err(SubmitError::NotReady),
        }
    }

    fn service_input(&mut self, now: Time, input: ServiceInput) -> Result<(), SubmitError> {
        let out = self.server.handle(now, ServerInput::Service(input));
        let refused = out.iter().find_map(|o| match o {
            ServerOutput::Service(ServiceEvent::Refused { reason, .. }) => Some(reason.clone()),
            _ => None,
        });
        self.absorb(out, None);
        match refused {
            Some(reason) => Err(SubmitError::Refused(reason)),
            None => Ok(()),
        }
    }

    /// The member is stopping: `Frame::Bye` on every link, as an ircd says at shutdown.
    pub(crate) fn shutdown(&mut self, now: Time) {
        self.input(now, ServerInput::Node(Input::Shutdown));
    }

    fn input(&mut self, now: Time, input: ServerInput) {
        let out = self.server.handle(now, input);
        self.absorb(out, None);
    }

    /// Outputs into actions; `sync` is the request whose refusal the caller reports itself.
    fn absorb(&mut self, out: Vec<ServerOutput>, sync: Option<RequestId>) {
        for o in out {
            match o {
                ServerOutput::Node(o) => self.node_output(o, sync),
                ServerOutput::SetSweep { at_mono_ns } => {
                    self.set_timer(ServerTimer::Sweep, at_mono_ns)
                }
                ServerOutput::Service(e) => {
                    let event = match e {
                        ServiceEvent::Message {
                            message,
                            recipients,
                        } => Event::Message {
                            message,
                            recipients,
                        },
                        ServiceEvent::Check { from, key, query } => {
                            Event::Check { from, key, query }
                        }
                        ServiceEvent::CheckDone {
                            from,
                            key,
                            disconnect,
                        } => Event::CheckDone {
                            from,
                            key,
                            disconnect,
                        },
                        ServiceEvent::Sasl { from, id, request } => {
                            Event::Sasl { from, id, request }
                        }
                        ServiceEvent::SaslAbort { from, id } => Event::SaslAbort { from, id },
                        ServiceEvent::Directed {
                            from,
                            id,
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
                        } => Event::Directed {
                            from,
                            id,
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
                        },
                        ServiceEvent::Spam {
                            from,
                            key,
                            sender,
                            target,
                            captures,
                        } => Event::Spam {
                            from,
                            key,
                            sender,
                            target,
                            captures,
                        },
                        ServiceEvent::SpamDone { from, key } => Event::SpamDone { from, key },
                        ServiceEvent::XQuery {
                            from,
                            routing,
                            query,
                        } => Event::XQuery {
                            from,
                            routing,
                            query,
                        },
                        ServiceEvent::XReply {
                            request,
                            from,
                            routing,
                            text,
                        } => Event::XReply {
                            request,
                            from,
                            routing,
                            text,
                        },
                        ServiceEvent::AccountLookup {
                            request,
                            name,
                            result,
                        } => Event::AccountLookup {
                            request,
                            name,
                            result,
                        },
                        ServiceEvent::XQueryFailed {
                            request,
                            server,
                            routing,
                            reason,
                        } => Event::XQueryFailed {
                            request,
                            server,
                            routing,
                            reason,
                        },
                        // The caller of the refused input got it as its error.
                        ServiceEvent::Refused { .. } => continue,
                    };
                    self.actions.push(Action::Event(event));
                }
                ServerOutput::Warning { text } => {
                    self.actions.push(Action::Event(Event::Warning { text }));
                }
                // No clients and no P10 links on a service member.
                _ => {}
            }
        }
        if !self.previous_gone && self.server.node().ready() {
            self.previous_gone = self.previous_incarnation_gone();
        }
        let ready = self.is_ready();
        if ready && !self.ready {
            self.actions.push(Action::Event(Event::Ready));
        }
        self.ready = ready;
    }

    /// Requests `timer` at `at_mono_ns` from the runner and remembers it for a freeze.
    fn set_timer(&mut self, timer: ServerTimer, at_mono_ns: u64) {
        self.timers.insert(timer, at_mono_ns);
        self.actions.push(Action::SetTimer { timer, at_mono_ns });
    }

    fn node_output(&mut self, o: Output, sync: Option<RequestId>) {
        let action = match o {
            Output::Send { link, data } => Action::Send { link, data },
            Output::Close { link, reason } => Action::Close { link, reason },
            Output::SetTimer { timer, at_mono_ns } => {
                self.set_timer(ServerTimer::Node(timer), at_mono_ns);
                return;
            }
            // A probe dial is a dial: the runner dials a peer only while no dial of it is in progress.
            Output::Dial { peer } | Output::ProbeDial { peer } => Action::Dial { peer },
            Output::NetworkChanged { config } => {
                self.recompute_dial();
                Action::NetworkChanged { network: config }
            }
            Output::StateChanged { inserted, full, .. } => {
                if !self.live_events {
                    return;
                }
                Action::Event(Event::StateChanged { inserted, full })
            }
            Output::Finalized { events, frontier } => {
                Action::Event(Event::Final { events, frontier })
            }
            Output::FinalReset { frontier } => Action::Event(Event::FinalReset { frontier }),
            Output::Created {
                request: Some(request),
                origin,
                seq,
                ..
            } => {
                if origin == self.origin() {
                    self.unconfirmed.insert(seq, request);
                }
                Action::Event(Event::Accepted { request })
            }
            // The node confirms each own event once: on its first peer ack, or when a `Merge` by another member
            // covers it.
            Output::Confirmed {
                request: Some(_),
                seq,
                ..
            } => match self.unconfirmed.remove(&seq) {
                Some(request) => Action::Event(Event::Confirmed { request }),
                None => return,
            },
            Output::ConfirmTimeout {
                request: Some(_),
                seq,
                ..
            } => match self.unconfirmed.get(&seq) {
                Some(&request) => Action::Event(Event::Unconfirmed { request }),
                None => return,
            },
            Output::Refused { request, reason } if Some(request) != sync => {
                Action::Event(Event::Refused { request, reason })
            }
            _ => return,
        };
        self.actions.push(action);
    }
}
