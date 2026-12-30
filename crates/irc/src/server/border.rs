//! The P10 border's link handling (p10-border.md): the protocol glue between the host's P10 links
//! ([`crate::p10link`]) and the mesh.
//!
//! **Lifecycle.** A link starts in the handshake. Dialled (`outbound`), we send `PASS` and our `SERVER` at once, as
//! ircu2's `completed_connection`; accepted, we wait for the peer's `PASS` and `SERVER` and answer with ours
//! (`mr_server`). The peer's `SERVER` must name the `[[p10_link]]` entry, carry its password, speak protocol 10 or 11
//! (`J10`/`P10`, and GNUWorld's `J11`; we answer `J10` and never negotiate P11), be allowed by the signed config's
//! `p10.servers` masks and not be ours or a member's; else `ERROR :Closing Link: …` and the link closes. Once
//! registered we send our net burst at once (`server_estab`: G-lines, jupes, users, channels, `EB`); GNUWorld waits
//! for our `EB` before bursting. The peer's `EB` is answered `EA`. We `PING` (AsLL `G !<ts> <peer> <ts>`) a link idle
//! for `ping_freq`; the host closes one silent for twice that. Our `SERVER` line is `SERVER <p10.name> 1 <start>
//! <link-ts> J10 <YY>]]] +h6[z] :<description>` (`z` on a TLS link).
//!
//! **Inbound.** Every line of a registered link goes through `Translator::translate` (crate `ircu3-p10`), which keeps
//! the mirror (the peer's view). Its ops are submitted as `InjectOp::P10Ops` batches, in order, split at the node's
//! caps, at the latest at the end of each input; its replies (collision KILLs, ghost bounces, refused SERVERs) go back
//! on the link; its messages are submitted from the foreign session after the batch before them (`after_seq`), so
//! they follow the JOIN they depend on. A refused batch closes the link (the mirror ran ahead of the mesh;
//! contract). Lines wait in the border, unprocessed, while the node is not Ready or `p10_backpressure()` holds (the
//! host keeps reading; past [`MAX_RECVQ`] bytes waiting the link closes "Max RecvQ exceeded"). A P10 server's own
//! messages travel the mesh with the server named in an internal tag ([`TAG_P10_SERVER`]), `$mask` broadcasts as a
//! tagged `Broadcast` ([`TAG_MASK`]). Lines that do not parse or that the translator drops are protocol violations
//! (noticed; past [`MAX_VIOLATIONS`] in [`VIOLATION_WINDOW_MS`] the link closes).
//!
//! **Queries** (§4.5). A mesh client's query aimed at a P10 server comes from its server as `RemoteRequest::P10`
//! ([`Server::p10_query`]) and goes to the peer from the client's numnick; the numerics the peer sends that user are
//! collected until the query's last one and answered like any remote query; any other numeric for a mesh user goes to
//! the user's server, which gives it to the client as ircu2's `do_numeric` does ([`Server::p10_numeric`]). A P10
//! user's query of the mesh server is answered as for another member's user, in P10 form; its `WHOIS` waits a little
//! for the idle times the users' own servers know ([`Server::p10_whois`]).
//!
//! **Outbound.** After each input, once the node is Ready, `p10_unapplied()` is `None` and every link's batches are
//! submitted, the changes since the last pass go to the peer, in one of two ways (p10-border.md "Steady state"):
//! - **One by one** ([`Server::p10_step_pass`]), as an ircu2 server relays each command it processes. The border keeps
//!   the state the peers' views were last brought up to (`p10_base`). When every event since was applied in turn at
//!   the end of the log (`StateChanged::in_order`), the pass applies them to it one at a time (a P10 batch one op at a
//!   time) and sends after each the scoped diff of what it touched (`border/steps.rs`, `ircu3_p10::scope`), with that
//!   event's hints (its actor and reasons): a change undone later in the pass still goes out, and a `KICK` after a
//!   `MODE -o` comes after it. The mesh messages delivered meanwhile (`P`/`O`/`WC`/`WV`/`WA`/`WU` from the sender's
//!   numnick) go at their place among the steps (`Output::Deliver::before`), and an invite of a P10 user (`I` from the
//!   inviter's numnick, as ircu2's `m_invite` relays one toward the target's server) at its step. A step of a link's own
//!   batch sends nothing back, but reconciles what the peer's lines changed: a line the mesh refused is bounced at once,
//!   unless a later batch of the link in the pass touches the same users or channels (the mirror already holds it),
//!   then at the last such batch. These passes run at once.
//! - **As the net change**: `project` + `diff` of the whole state with the hints of every event, then the messages and
//!   invites in the order they came, so neither overtakes the `JOIN` before it. That is for what no step can show
//!   (heals, splits, P10 links, bursts and splits, rewinds and rebuilds, config, rules and Hydra changes, a change of
//!   the shown servers), past [`MAX_P10_STEPS`] steps, for a mesh change before one of the peer's batches in the same
//!   pass (a mixed pass: the mirror holds the peer's later lines already), and when the peer holds a channel older than
//!   the mesh's. Such a pass within the coalescing window of the previous one ([`Server::p10_coalesce_window_ns`],
//!   from the state's size) waits for the window's end (an early sweep timer), so a busy large state is projected at
//!   most once per window; the steps behind it wait with it.
//!
//! Messages alone need no projection. With the step check on ([`Server::set_p10_step_check`]), every step is compared
//! with a whole diff and every pass must leave nothing to send.
//!
//! **No clients.** The border runs on a gateway member ([`Server::is_gateway`]), which takes no clients: every mesh
//! user is another member's, and reaches the P10 side through the mesh. A mesh user's query of a P10 server comes as
//! a `RemoteRequest::P10` query frame, a registration check for a P10 server as a `RemoteRequest::Iauth`
//! (`border/xquery.rs`), and the operator notices the border gives go to every server's operators
//! ([`Server::snotice_network`]).
//!
//! **Link gate.** A link is accepted, and kept after every input, only while the node's link gate is open
//! (`Node::p10_link_gate`: this server is the configured gateway, a hub of its side confirms its lease, and no handoff
//! from a previous gateway is pending); else it is refused or closed with the gate's reason ("P10 gateway moved",
//! "No hub reachable").
//!
//! **Loss.** When a link that registered goes down while this server is the border, a batch `[Squit <our numeric>]`
//! drops the whole P10 side on every node (unless the peer's own `SQUIT` of us already carried it). A gateway whose
//! hub lease lapsed is still the border: it closes its link and squits our numeric on its own side, so the P10 side
//! sees one clean `SQUIT` and the mesh side drops the P10 side before the rest of the network partitions it off.
//!
//! **Handover.** The per-link protocol state ([`Proto`]: phase, mirror, numnick table, translator, waiting lines)
//! travels in the host's handover record ([`Server::p10_link_state`], format [`STATE_FORMAT`], MessagePack) and comes
//! back with [`P10Input::Adopted`]; an unknown format or none closes the link (it is redialled).
//!
//! P10 users are mesh users owned by this server's origin, but they have no connection here: everything the irc layer
//! does for its own clients goes through its connections (`conns`, `by_session`), never through `owner`, so they get
//! no upgrade burst, ping, flood control, Hydra or quit-on-close.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use ircu3_core::apply::apply;
use ircu3_core::encoding::encode;
use ircu3_core::event::{Event, Payload, ServiceAct};
use ircu3_core::ids::{OriginId, ServerId, SessionId};
use ircu3_core::p10::{P10Config, P10Op};
use ircu3_core::rules::casefold_rfc1459;
use ircu3_core::state::{State, User};
use ircu3_node::io::{
    InjectOp, Input, Message as NodeMessage, MsgKind, MsgTarget as NodeTarget, RequestId,
};
use ircu3_node::node::{MAX_P10_BATCH_BYTES, MAX_P10_BATCH_OPS};
use ircu3_p10::NetworkFeatures;
use ircu3_p10::base64::{self, ClientNumeric, ServerNumeric};
use ircu3_p10::diff::{
    self, ForeignSessions, Hints as P10Hints, KillHint as P10KillHint, Killer as P10Killer,
};
use ircu3_p10::mirror::Mirror;
use ircu3_p10::numnick::NumnickTable;
use ircu3_p10::parse::{self, Body, Message, ServerFlags, ServerIntro, Source};
use ircu3_p10::project::{ProjectOpts, Target, project, project_scoped};
use ircu3_p10::render::to_wire;
use ircu3_p10::scope::{DiffScope, Exclude};
use ircu3_p10::tokens::Command;
use ircu3_p10::translate::{
    LinkEvent, MsgTarget, P10Message, P10Source, SessionAlloc, Translator, older_peer_channels,
};
use ircu3_p10::wire::{MAX_BODY_BYTES, truncate_bytes};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::conn::derive_session_id;
use crate::diff::Hints;
use crate::line::IrcLine;
use crate::p10link::{P10Input, P10LinkId, P10LinkInfo, P10LinkState, P10Output};
use crate::remote::{P10Query, RemoteReply, RemoteRequest, ServerQuery, WhoisIdle, WhoisIdleReply};
use crate::snomask::{SNO_HACK2, SNO_HACK4, SNO_NETWORK, SNO_OLDSNO};

use super::delivery::{Step, is_net_change, split_steps, step_count};
use super::remote::Asker;
use super::{ConnId, LocalUser, MAX_HINT_EVENTS, MS, Pending, Server, ServerOutput};

mod p10_checks;
mod sasl;
mod steps;
mod xquery;
use steps::{Names, StepKind, step_kind};
pub(crate) use xquery::{TOKEN_IDLE_MS, XqAsker, XqKind, XqRelay};

/// The format of [`P10LinkState::data`] this build writes and reads. 2: the numnick table holds only the numnicks
/// the peer knows (the numnicks themselves are replicated, `State::numnicks`); a link carried in format 1 is closed
/// and dialled again.
pub const STATE_FORMAT: u32 = 2;
/// The protocol we announce (`J10`): P11 is a later negotiated extension.
pub const PROTOCOL: u32 = 10;
/// Bytes of peer lines that may wait unprocessed (node not Ready, backpressure) before the link closes.
pub const MAX_RECVQ: usize = 32 << 20;
/// Mesh messages kept for the next outbound flush; older ones are dropped past this.
const MAX_OUTBOX: usize = 10_000;
/// Postcard bytes kept free below the node's batch cap (the batch is a `Vec`: its length prefix).
const BATCH_SLACK: usize = 16;

/// Internal tag of a mesh message whose sender is a P10 server, not a user: its value is the server's name, the
/// prefix clients see (ircu2 shows a server's message as `:<server> NOTICE …`). The message's `from` is then
/// [`SERVER_SENDER`]. Honoured only on a message of the P10 border's origin ([`Server::p10_server_source`]). Tags
/// without `+` never come from clients (`commands::relay::client_tags`) and never reach them
/// (`delivery::client_tag_allowed`), so the node carries the source without a new frame shape: a build that does not
/// know the tag finds no user `from` and drops the message.
pub(crate) const TAG_P10_SERVER: &str = "ircu3/p10-server";
/// Internal tag of a `$mask` broadcast from the P10 side (ircu2 `server_relay_masked_message`): a `Broadcast`
/// PRIVMSG/NOTICE whose value is the mask as written (`$<server mask>` or `$@<host mask>`). A build that does not
/// know it delivers no `Broadcast` PRIVMSG/NOTICE.
pub(crate) const TAG_MASK: &str = "ircu3/mask";
/// The `from` of a message whose sender is a P10 server ([`TAG_P10_SERVER`]): no session.
pub(crate) const SERVER_SENDER: SessionId = SessionId(0);
/// How long the border waits for the peer's answer to a query (below the asking node's 10 s query expiry, so a
/// partial answer still reaches it).
pub const PEER_QUERY_WAIT_MS: u64 = 8_000;
/// Queries waiting for the peer at most; more are answered `402`. With [`MAX_PEER_ANSWER_BYTES`] each, the answers
/// waiting hold at most ~6 MiB (1000 × 500 lines before).
const MAX_PEER_QUERIES: usize = 100;
/// The bytes of one query's answer lines (each counted with [`ANSWER_LINE_OVERHEAD`]): what fits a `RemoteReply`
/// below the mesh's query payload limit with room for its envelope and the truncation notice. Lines past it are
/// dropped and the answer ends with [`TRUNCATED`]; an answer over the limit would be dropped whole by the node.
const MAX_PEER_ANSWER_BYTES: usize = ircu3_node::io::MAX_QUERY_PAYLOAD_BYTES - 1024;
/// Encoding bytes per line beyond its text (a MessagePack string header is at most 5 bytes).
const ANSWER_LINE_OVERHEAD: usize = 5;
/// The notice ending a truncated answer.
const TRUNCATED: &str = "*** Answer truncated: too long to relay";
/// IRCv3 SASL's numerics (`900`-`908`): the mesh answers SASL itself, the P10 side's never reach clients.
const SASL_NUMERICS: std::ops::RangeInclusive<u16> = 900..=908;
/// Numerics that end any query: `402 ERR_NOSUCHSERVER`, `481 ERR_NOPRIVILEGES`.
const QUERY_ERRORS: [u16; 2] = [402, 481];
/// The outbound diff's cost per mesh user and channel (`project` + `diff` of an unchanged state measured 0.5-0.8 µs
/// per user in release builds, `crates/p10/tests/border.rs` `diff_cost`), rounded up.
const DIFF_NS_PER_ITEM: u64 = 1_000;
/// After a diff the next one waits this many times its cost (so diffs take at most a tenth of the time).
const DIFF_DUTY: u64 = 10;
/// Windows shorter than this are not worth waiting for (a state of under ~100 users and channels diffs at once).
const MIN_COALESCE_NS: u64 = 1_000_000;
/// The longest a change waits for its diff.
pub const MAX_COALESCE_MS: u64 = 250;
/// Steps (events, a P10 batch counting one per op) above which an outbound pass sends the net change instead of each
/// change in turn. In a state of 50,000 users a step costs 5-25 µs on a channel of up to 100 members and 1.5 ms on
/// one of 5,000, against 60 ms for a whole diff and 11 ms for a copy of the state, in release builds
/// (`crates/p10/tests/border.rs` `step_cost`, `diff_cost`): a pass of this many steps on such channels costs about
/// what one net pass does.
pub const MAX_P10_STEPS: usize = 4096;

/// Protocol violations (§7 "Abuse": malformed lines, refused servers and nicks; not unknown prefixes or the wrong
/// direction, which are only counted, as in ircu2) a link may
/// make within [`VIOLATION_WINDOW_MS`]; one more closes it "Too many protocol violations".
pub const MAX_VIOLATIONS: u32 = 100;
pub const VIOLATION_WINDOW_MS: u64 = 60_000;
/// Violations noticed to operators per window (ircu2 notices every one; a misbehaving peer would flood them).
pub const VIOLATION_NOTICES: u32 = 5;
/// A link still in the handshake (no valid `SERVER` from the peer) this long after it came up is closed
/// "Registration Timeout" (ircu2 `check_pings` for an unregistered connection).
pub const HANDSHAKE_TIMEOUT_MS: u64 = 60_000;
/// How long a P10 user's `WHOIS` waits for the members owning the users named to give their idle times; past it the
/// answer goes without the details of those that did not answer.
pub const WHOIS_IDLE_WAIT_MS: u64 = 5_000;

/// The links the host reported up.
#[derive(Debug, Clone, Default)]
pub(crate) struct Border {
    links: BTreeMap<P10LinkId, Link>,
    /// Events inserted since the last outbound diff: its hints (at most [`MAX_HINT_EVENTS`]).
    hint_events: Vec<Event>,
    hints_overflow: bool,
    /// The state changed since the last outbound diff.
    dirty: bool,
    /// Mesh messages delivered here and invites of P10 users applied here since the last flush, in that order (at
    /// most [`MAX_OUTBOX`]).
    outbox: VecDeque<Outgoing>,
    /// Queries sent to the peer for mesh users, waiting for their numerics (oldest first).
    queries: VecDeque<PeerQuery>,
    /// P10 users' `WHOIS` waiting for the owning members' idle times (at most [`MAX_PEER_QUERIES`]).
    whois: Vec<PendingWhois>,
    /// Monotonic ns of the last outbound diff, and the wake-up last armed for a waiting diff (the host's sweep timer,
    /// until the regular sweep is armed again).
    last_diff: Option<u64>,
    pub(super) wake_at: Option<u64>,
    /// When the regular sweep is due (`Server::schedule_sweep`): an earlier wake-up for a waiting diff re-arms it.
    pub(super) sweep_at: u64,
    /// Outbound diffs of the whole state run (net passes; a counter for tests and measurements).
    pub(super) diffs: u64,
    /// Outbound passes that sent each change in turn (a counter for tests).
    pub(super) stepped: u64,
    /// The state the peers' views were last brought up to (see the module docs, "Outbound"): a stepping pass applies
    /// the events inserted since to it one at a time. `None` while no link is registered and after a hot reload.
    p10_base: Option<State>,
    /// The servers shown (`Node::shown`) at the last pass.
    p10_shown: Option<BTreeSet<ServerId>>,
    /// Every `StateChanged` since the last pass was in order (and not full) and their events fit in
    /// [`MAX_P10_STEPS`]: `step_events` holds them, as applied.
    steps_in_order: bool,
    step_events: Vec<Event>,
    /// Steps observed since the last pass: the place of a message delivered now.
    steps_seen: usize,
    /// Our P10 batches by their seq (this server's origin), with the link they came from: their steps are the peer's
    /// own lines, not sent back.
    own_batches: BTreeMap<u64, P10LinkId>,
    /// The next pass sends the net change: a peer's view changed without an event (our burst, the peer's `SQUIT`
    /// of one of our servers, the burst replay, an adopted link).
    net_next: bool,
    /// Tests: every step of a stepping pass is checked against a whole diff on a copy of the peer's view, and every
    /// pass ends with a whole diff that must be empty ([`Server::set_p10_step_check`]).
    step_check: bool,
    /// Measurements only: diff after every input, as before the coalescing.
    #[cfg(test)]
    pub(super) no_coalescing: bool,
}

/// Where the events of one node call start among the outbound's steps, for the messages it delivered
/// ([`Server::p10_delivered`]).
pub(super) struct P10Call {
    /// The step of each inserted event, then the step after the last.
    offsets: Vec<usize>,
}

/// What goes to the peer after the next outbound diff, in the order it happened here.
#[derive(Debug, Clone)]
enum Outgoing {
    /// A mesh message for P10 recipients ([`relay`]), and the step it came before (the number of steps observed
    /// before it since the last pass).
    Message(NodeMessage, usize),
    /// A mesh user's invite of a P10 user that apply let through ([`relay_invite`]). Only a net pass sends these: a
    /// stepping pass relays each invite at its step.
    Invite(OutInvite),
}

/// An applied `ChannelInvite` of a P10 user, as [`Server::p10_observe`] found it.
#[derive(Debug, Clone)]
struct OutInvite {
    /// The event's origin server: shown here when it goes, or it is dropped.
    origin: ServerId,
    by: SessionId,
    target: SessionId,
    /// The casefolded channel name.
    channel: String,
}

/// Where the answer to a query asked of the peer goes: the query of the member whose user asked
/// (`RemoteRequest::P10`), answered by `QueryReply`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct QueryReplyTo {
    pub(crate) to: OriginId,
    pub(crate) id: RequestId,
}

/// A query asked of the peer for the mesh user `session` (p10-border.md §4.5): the numerics addressed to that user
/// are collected until one of `ends` (the query's last numeric, or an error that ends it) or `deadline`.
#[derive(Debug, Clone)]
struct PeerQuery {
    session: SessionId,
    /// The P10 server asked (for a `402`).
    server: String,
    reply: QueryReplyTo,
    ends: &'static [u16],
    /// A `PING`: the answer is the P10 server's `PONG` (`p10_pong`), not a numeric.
    pong: bool,
    /// IRC lines (`:<server> <nnn> <nick> …`), as the asker's server forwards them, and their bytes
    /// ([`MAX_PEER_ANSWER_BYTES`]); `truncated` once a line did not fit.
    lines: Vec<String>,
    bytes: usize,
    truncated: Option<String>,
    /// Monotonic ns.
    deadline: u64,
}

/// A P10 user's `WHOIS` waiting for the idle times of other members' users ([`Server::p10_whois`]).
#[derive(Debug, Clone)]
struct PendingWhois {
    link: P10LinkId,
    /// The asking P10 user, and its numnick.
    session: SessionId,
    asker: ClientNumeric,
    /// The nicks asked, as given.
    list: String,
    /// The `RemoteRequest::WhoisIdle` queries not answered yet.
    waiting: BTreeSet<RequestId>,
    /// The details the members gave.
    found: BTreeMap<SessionId, WhoisIdle>,
    /// Monotonic ns.
    deadline: u64,
}

/// One link.
#[derive(Debug, Clone)]
struct Link {
    info: P10LinkInfo,
    proto: Proto,
    /// Monotonic ns the link came up (or was adopted): the handshake's deadline counts from it
    /// ([`HANDSHAKE_TIMEOUT_MS`]).
    up_at: u64,
    /// Monotonic ns of the last line received and of our last `PING`.
    last_rx: u64,
    last_ping: u64,
    /// Ops translated and not yet submitted (empty at the end of every input).
    ops: Vec<P10Op>,
    /// Their postcard size.
    ops_bytes: usize,
    /// Protocol violations in the window that started at `violations_since` (monotonic ns).
    violations: u32,
    violations_since: u64,
}

/// Where a link is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Phase {
    /// Before the peer's `SERVER`.
    Handshake,
    Registered,
    /// Closed by us (or by the peer's `ERROR`/`SQUIT`): nothing more is read; `LinkDown` follows.
    Closing,
}

/// The protocol state of a link, carried across a hot reload.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Proto {
    phase: Phase,
    mirror: Mirror,
    numnicks: NumnickTable,
    translator: Translator,
    /// The peer's `PASS`, until its `SERVER`.
    pass: Option<String>,
    /// Our `PASS` and `SERVER` went out.
    introduced: bool,
    /// Our `SERVER`'s link timestamp.
    link_ts: u64,
    /// The peer's `SERVER` was submitted to the mesh: losing the link drops the P10 side.
    linked: bool,
    /// The `Squit` of our numeric was submitted (the peer squit us).
    squit_sent: bool,
    /// Lines received and not processed yet, and their bytes.
    queue: VecDeque<String>,
    queued: usize,
    /// From our net burst to the peer's `EB`: what the mirror needs to take both bursts in the peer's order
    /// ([`BurstReplay`]). `None` outside that window, or once it grew past [`MAX_REPLAY_LINES`].
    #[serde(default)]
    replay: Option<BurstReplay>,
}

/// Most lines a [`BurstReplay`] keeps (both ways); past it the mirror keeps its own order, as before.
const MAX_REPLAY_LINES: usize = 200_000;

/// The crossing of the two net bursts (p10-border.md). The peer sends its whole burst when
/// it takes our `SERVER` (`ircd/s_serv.c` `server_estab`), before it reads anything we send after it, so it applies
/// its own burst first and every line of ours after it. The mirror took our burst first and the peer's lines as they
/// came, interleaved with what we answered (the KILLs of nick collisions). Mostly the order does not matter, but a
/// channel whose mesh members our KILLs remove is destroyed in that order and created again by the peer's newer
/// `BURST`, while the peer, which applied our older `BURST` after its own (a wipeout of its ops) and then our KILLs,
/// keeps the older timestamp. At the peer's `EB` the mirror is rebuilt in the peer's order:
/// `base` (the mirror before our burst), the peer's burst lines, then ours.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct BurstReplay {
    base: Mirror,
    /// The peer's lines since our burst, with the time (seconds) each was applied.
    theirs: Vec<(String, u64)>,
    /// Our lines since our burst (the burst itself first).
    ours: Vec<(String, u64)>,
}

/// Session ids for P10 users: `derive_session_id(border origin, n)` from the server's own counter, so they never
/// collide with its clients'.
struct Alloc<'a> {
    origin: OriginId,
    next: &'a mut u64,
}

impl SessionAlloc for Alloc<'_> {
    fn new_session(&mut self) -> SessionId {
        let s = derive_session_id(self.origin, *self.next);
        *self.next += 1;
        s
    }
}

/// The oldest start or link timestamp a `SERVER` line may carry (ircu2 `ircd.h` `OLDEST_TS`).
const OLDEST_TS: u64 = 780_000_000;

/// The reason a directly connected peer announcing no `6` server flag is refused.
const IPV6_REQUIRED: &str = "IPv6 support (+6) required";

/// ircu2 `m_server.c`'s reason for a `SERVER` line with a timestamp before [`OLDEST_TS`].
fn bogus_timestamps(si: &ServerIntro) -> String {
    format!("Bogus timestamps ({} {})", si.start_ts, si.link_ts)
}

/// `<YY>` of the mesh's P10 server.
fn our_numeric(cfg: &P10Config) -> Option<ServerNumeric> {
    ServerNumeric::from_core(cfg.numeric)
}

/// A rendered line, or `None` if it cannot be (dropped).
fn wire(m: &Message) -> Option<String> {
    to_wire(m).ok()
}

impl Server {
    /// The signed config's P10 table.
    pub(crate) fn p10_config(&self) -> Option<&P10Config> {
        let state = self.node.state();
        state.network.as_ref()?.p10.as_deref()
    }

    /// The client-facing name of `user`'s server, and its description when it has its own: a P10 user's P10 server
    /// (WHOIS `312`, WHO), else its mesh server ([`Server::server_name_of`]).
    pub(crate) fn user_server(&self, id: SessionId, user: &User) -> (String, Option<&str>) {
        let p10 = &self.node.state().p10;
        match p10.user(id).and_then(|f| p10.servers.get(&f.server)) {
            Some(s) => (s.name.clone(), Some(s.description.as_str())),
            None => (self.server_name_of(user.owner.server), None),
        }
    }

    /// The user a private message target names: `nick` (a `User` target), or IRCu's directed form
    /// `nick[%host]@server` (a `Directed` target carrying `target` as written; ircu2's `relay_directed_message`, P10
    /// services as `X@channels.undernet.org`). ircu2 accepts the directed form only towards a service server (`+s`
    /// in its `SERVER` line, `IsService`), answering `401` otherwise: here a P10 server with the service flag. Mesh
    /// servers are never services (as ircu2's own server), so `nick@<mesh server>` is `401` too. ircu2 then hands
    /// the text to the service server unchecked; the mesh needs a recipient, so `nick` must be a user of that server.
    pub(crate) fn find_message_target(&self, target: &str) -> Option<NodeTarget> {
        let Some((nick, server)) = target.split_once('@') else {
            return self.find_user(target).map(NodeTarget::User);
        };
        // A P10 service server (`+s`), or a service member of the mesh (service-members.md).
        let p10_service = self
            .p10_config()
            .and_then(|_| self.p10_server_named(server))
            .is_some_and(|s| s.flags.service);
        let mesh_service = self
            .node
            .state()
            .network
            .as_ref()
            .is_some_and(|n| n.service_named(server).is_some());
        if target.len() > ircu3_node::io::MAX_DIRECTED_NAME_BYTES || !(p10_service || mesh_service)
        {
            return None;
        }
        let nick = nick.split('%').next().unwrap_or(nick);
        let sid = self.find_user(nick)?;
        let user = self.node.state().users.get(&sid)?;
        self.user_server(sid, user)
            .0
            .eq_ignore_ascii_case(server)
            .then(|| NodeTarget::Directed {
                user: sid,
                name: target.to_string(),
            })
    }

    /// The P10 server named `name` (case-insensitive) and its description, if the border's side holds one.
    pub(crate) fn p10_server_named(&self, name: &str) -> Option<&ircu3_core::p10::ForeignServer> {
        self.node
            .state()
            .p10
            .servers
            .values()
            .find(|s| s.name.eq_ignore_ascii_case(name))
    }

    pub(super) fn p10_input(&mut self, input: P10Input) {
        match input {
            P10Input::LinkUp { link, info } => self.p10_link_up(link, info, None),
            P10Input::Adopted { link, info, state } => {
                let proto = state
                    .filter(|s| s.format == STATE_FORMAT)
                    .and_then(|s| rmp_serde::from_slice::<Proto>(&s.data).ok());
                match proto {
                    Some(proto) => self.p10_link_up(link, info, Some(proto)),
                    None => {
                        let reason = "P10 link state lost in the hot reload".to_string();
                        self.out
                            .push(ServerOutput::P10(P10Output::Close { link, reason }));
                    }
                }
            }
            P10Input::Line { link, line } => {
                let now = self.now.mono_ns;
                let Some(l) = self.border.links.get_mut(&link) else {
                    return;
                };
                l.last_rx = now;
                if l.proto.phase == Phase::Closing {
                    return;
                }
                l.proto.queued += line.len();
                l.proto.queue.push_back(line);
                if l.proto.queued > MAX_RECVQ {
                    self.p10_close(link, "Max RecvQ exceeded");
                    return;
                }
                self.p10_drain(link);
            }
            P10Input::LinkDown { link, reason } => self.p10_link_down(link, &reason),
        }
        self.flush_views();
    }

    /// The border's protocol state of P10 link `link`, for the host's handover record (hot reload); the successor
    /// hands it back with [`P10Input::Adopted`]. `None`: no such link.
    pub fn p10_link_state(&self, link: P10LinkId) -> Option<P10LinkState> {
        let l = self.border.links.get(&link)?;
        let data = rmp_serde::to_vec_named(&l.proto).ok()?;
        Some(P10LinkState {
            format: STATE_FORMAT,
            data,
        })
    }

    /// A link is up (or adopted with `proto`).
    fn p10_link_up(&mut self, link: P10LinkId, info: P10LinkInfo, proto: Option<Proto>) {
        let now = self.now.mono_ns;
        let Some(cfg) = self.p10_config().cloned() else {
            self.p10_refuse(link, &info, "No P10 border configured");
            return;
        };
        if let Some(why) = self.node.p10_link_gate(self.now).reason() {
            self.p10_refuse(link, &info, why);
            return;
        }
        let Some(ours) = our_numeric(&cfg) else {
            self.p10_refuse(link, &info, "Bad P10 numeric");
            return;
        };
        let adopted = proto.is_some();
        let proto = proto.unwrap_or_else(|| Proto {
            phase: Phase::Handshake,
            mirror: Mirror::new(ours, &cfg.name),
            numnicks: NumnickTable::new(),
            translator: Translator::new(),
            pass: None,
            introduced: false,
            link_ts: self.now.wall_ms / 1000,
            linked: false,
            squit_sent: false,
            queue: VecDeque::new(),
            queued: 0,
            replay: None,
        });
        let outbound = info.outbound;
        self.border.links.insert(
            link,
            Link {
                info,
                proto,
                up_at: now,
                last_rx: now,
                last_ping: now,
                ops: Vec::new(),
                ops_bytes: 0,
                violations: 0,
                violations_since: now,
            },
        );
        if adopted {
            // The hints of the old process are gone: diff once without them.
            self.p10_net_next();
            self.p10_drain(link);
        } else if outbound {
            self.p10_introduce(link);
        }
    }

    /// `ERROR` and close a link that cannot be used.
    fn p10_refuse(&mut self, link: P10LinkId, info: &P10LinkInfo, why: &str) {
        let me = self
            .p10_config()
            .map_or_else(|| self.cfg.server_name.clone(), |c| c.name.clone());
        self.p10_send_raw(
            link,
            format!("ERROR :Closing Link: {} by {me} ({why})", info.name),
        );
        self.out.push(ServerOutput::P10(P10Output::Close {
            link,
            reason: why.to_string(),
        }));
    }

    fn p10_send_raw(&mut self, link: P10LinkId, line: String) {
        self.out
            .push(ServerOutput::P10(P10Output::Send { link, line }));
    }

    /// Sends `m` rendered for the peer.
    fn p10_send(&mut self, link: P10LinkId, m: &Message) {
        if let Ok(line) = ircu3_p10::render::to_wire(m) {
            if let Some(l) = self.border.links.get_mut(&link) {
                l.proto.translator.note_sent(&l.proto.mirror, m);
            }
            self.p10_replay_note(link, &line, false);
            self.p10_send_raw(link, line);
        }
    }

    /// Records a line of the burst window ([`BurstReplay`]): `theirs` received, else sent.
    fn p10_replay_note(&mut self, link: P10LinkId, line: &str, theirs: bool) {
        let now = self.now.wall_ms / 1000;
        let Some(l) = self.border.links.get_mut(&link) else {
            return;
        };
        let Some(r) = l.proto.replay.as_mut() else {
            return;
        };
        if r.theirs.len() + r.ours.len() >= MAX_REPLAY_LINES {
            l.proto.replay = None;
            return;
        }
        let list = if theirs { &mut r.theirs } else { &mut r.ours };
        list.push((line.to_string(), now));
    }

    /// The peer's `EB`: the mirror again, with both bursts in the peer's order ([`BurstReplay`]).
    fn p10_replay_bursts(&mut self, link: P10LinkId) {
        let Some(l) = self.border.links.get_mut(&link) else {
            return;
        };
        let Some(r) = l.proto.replay.take() else {
            return;
        };
        let mut mirror = r.base;
        for (line, now) in r.theirs.iter().chain(&r.ours) {
            if let Ok(m) = parse::parse_server(line.as_bytes()) {
                mirror.apply(&m, *now);
            }
        }
        l.proto.mirror = mirror;
        self.p10_net_next();
    }

    /// Our `PASS` and `SERVER` (`ircd/s_bsd.c` `completed_connection`, `ircd/s_serv.c` `server_estab`).
    fn p10_introduce(&mut self, link: P10LinkId) {
        let Some(cfg) = self.p10_config().cloned() else {
            return;
        };
        let start = u64::try_from(self.started_unix()).unwrap_or(0);
        let Some(l) = self.border.links.get_mut(&link) else {
            return;
        };
        if l.proto.introduced {
            return;
        }
        l.proto.introduced = true;
        let pass = Message {
            source: None,
            body: Body::Pass {
                password: l.info.password.clone(),
            },
        };
        let server = Message {
            source: None,
            body: Body::Server(ServerIntro {
                name: cfg.name.clone(),
                hops: 1,
                start_ts: start,
                link_ts: l.proto.link_ts,
                bursting: true,
                protocol: PROTOCOL,
                numeric: l.proto.mirror.our,
                capacity: base64::capacity_mask(base64::MAX_CLIENTS),
                flags: ServerFlags {
                    hub: true,
                    ipv6: true,
                    tls: l.info.tls(),
                    ..ServerFlags::default()
                },
                description: cfg.description.clone(),
            }),
        };
        self.p10_send(link, &pass);
        self.p10_send(link, &server);
    }

    /// Close a link from our side: `ERROR`, then the host closes it (`LinkDown` follows).
    pub(super) fn p10_close(&mut self, link: P10LinkId, why: &str) {
        let Some(l) = self.border.links.get_mut(&link) else {
            return;
        };
        if l.proto.phase == Phase::Closing {
            return;
        }
        l.proto.phase = Phase::Closing;
        l.proto.queue.clear();
        l.proto.queued = 0;
        let peer = l.info.name.clone();
        let me = l.proto.mirror.our_name.clone();
        self.p10_send_raw(link, format!("ERROR :Closing Link: {peer} by {me} ({why})"));
        self.out.push(ServerOutput::P10(P10Output::Close {
            link,
            reason: why.to_string(),
        }));
    }

    /// The link went away: drop the P10 side if it was linked.
    fn p10_link_down(&mut self, link: P10LinkId, reason: &str) {
        let Some(mut l) = self.border.links.remove(&link) else {
            return;
        };
        // Ops still waiting (none at the end of an input) are dropped with the link: the Squit removes the rest.
        l.ops.clear();
        if l.proto.linked && !l.proto.squit_sent && self.node.is_p10_gateway() {
            let numeric = l.proto.mirror.our.core();
            let op = P10Op::Squit {
                numeric,
                reason: reason.to_string(),
            };
            self.p10_submit(link, vec![op]);
        }
        // The `Net break` notices come from every server's observation of the P10 side (`server/notices.rs`).
        if self.border.links.is_empty() {
            self.border.hint_events.clear();
            self.border.hints_overflow = false;
            self.border.outbox.clear();
            // The queries asked of the peer end: what came, or `402` for those with nothing.
            for q in std::mem::take(&mut self.border.queries) {
                if q.lines.is_empty() {
                    let nick = self
                        .node
                        .state()
                        .users
                        .get(&q.session)
                        .map_or_else(|| "*".to_string(), |u| u.nick.clone());
                    self.p10_query_failed(q.reply, &nick, &q.server);
                } else {
                    self.p10_query_done(q);
                }
            }
        }
    }

    /// Process the waiting lines of `link` while the node takes batches.
    fn p10_drain(&mut self, link: P10LinkId) {
        loop {
            if !self.ready() || self.node.p10_backpressure() {
                break;
            }
            let Some(l) = self.border.links.get_mut(&link) else {
                return;
            };
            if l.proto.phase == Phase::Closing {
                return;
            }
            let Some(line) = l.proto.queue.pop_front() else {
                break;
            };
            l.proto.queued = l.proto.queued.saturating_sub(line.len());
            match l.proto.phase {
                Phase::Handshake => self.p10_handshake_line(link, &line),
                Phase::Registered => self.p10_line(link, &line),
                Phase::Closing => {}
            }
        }
        self.p10_flush_ops(link);
    }

    /// Process every link's waiting lines (the node became Ready, or backpressure cleared).
    fn p10_drain_all(&mut self) {
        let waiting: Vec<P10LinkId> = self
            .border
            .links
            .iter()
            .filter(|(_, l)| !l.proto.queue.is_empty())
            .map(|(id, _)| *id)
            .collect();
        if waiting.is_empty() {
            return;
        }
        for link in waiting {
            self.p10_drain(link);
        }
        self.flush_views();
    }

    /// Arm the early sweep wake-up at `due` unless the regular sweep or an earlier wake-up comes first.
    pub(super) fn p10_wake(&mut self, due: u64) {
        let now = self.now.mono_ns;
        let armed = self.border.wake_at.filter(|w| *w > now);
        if due < self.border.sweep_at && armed.is_none_or(|w| due < w) {
            self.border.wake_at = Some(due);
            self.out.push(ServerOutput::SetSweep { at_mono_ns: due });
        }
    }

    /// A line before the peer's `SERVER` (`mr_pass`, `mr_server`, `mr_error`). Anything else (or a line that does not
    /// parse) is a protocol violation, so junk cannot keep a link in its handshake for free.
    fn p10_handshake_line(&mut self, link: P10LinkId, line: &str) {
        let Ok(m) = parse::parse_unregistered(line.as_bytes()) else {
            self.p10_violation(link, "malformed line before registration");
            return;
        };
        match m.body {
            Body::Pass { password } => {
                if let Some(l) = self.border.links.get_mut(&link) {
                    l.proto.pass = Some(password);
                }
            }
            Body::Error { message } => {
                self.p10_peer_error(link, &message);
            }
            Body::Server(ref si) if m.source.is_none() => {
                if let Err(why) = self.p10_check_server(link, si) {
                    self.p10_close(link, &why);
                    return;
                }
                // Client addresses go to the peer in the IPv6 form, so it must announce the `6` flag.
                if !si.flags.ipv6 {
                    let peer = si.name.clone();
                    self.snotice_network(
                        SNO_OLDSNO,
                        &format!("Link {peer} cancelled: {IPV6_REQUIRED}"),
                    );
                    self.p10_close(link, IPV6_REQUIRED);
                    return;
                }
                self.p10_register(link, &m);
            }
            // Anything else before registration is refused (ircu2's unregistered handlers answer
            // `ERR_NOTREGISTERED`): counted.
            _ => self.p10_violation(link, "unexpected line before registration"),
        }
    }

    /// ircu2's `mr_server` checks of the peer's `SERVER` line, against the `[[p10_link]]` entry and the signed
    /// config's P10 table (its server masks and its `uplinks`).
    fn p10_check_server(&self, link: P10LinkId, si: &ServerIntro) -> Result<(), String> {
        let l = self.border.links.get(&link).ok_or("no link")?;
        let cfg = self.p10_config().ok_or("No P10 border configured")?;
        if !(10..=11).contains(&si.protocol) {
            return Err("Incompatible protocol".into());
        }
        if si.link_ts < OLDEST_TS || si.start_ts < OLDEST_TS {
            return Err(bogus_timestamps(si));
        }
        if !si.name.eq_ignore_ascii_case(&l.info.name) {
            return Err("No Connect block".into());
        }
        let pass = l.proto.pass.as_deref().unwrap_or("");
        if !bool::from(pass.as_bytes().ct_eq(l.info.password.as_bytes())) {
            return Err("Bad password".into());
        }
        if self.p10_name_taken(&si.name) || si.numeric.core() == cfg.numeric {
            return Err("Server exists".into());
        }
        // The directly connected peer must also be one of the configured uplinks.
        if !cfg.server_allowed(&si.name) || !cfg.is_uplink(&si.name) {
            return Err("Server not allowed".into());
        }
        Ok(())
    }

    /// Why the mesh refuses `si`, a server introduced behind the peer `peer` (the checks of core's P10 `SERVER`
    /// apply that the mirror does not make), with the protocol violation to count, if any. The reasons are ircu2's
    /// (`m_server.c`): its `SQUIT` of a refused server, where the hub mask of the peer's `Connect` block stands for
    /// the configured `servers` masks. ircu2 squits the server that introduced a refused one, unless the refused
    /// one arrives in a net junction (it then squits the junction's own server); the border squits the refused
    /// server, so a P10 link is never dropped for a server behind it.
    fn p10_server_refusal(
        &self,
        si: &ServerIntro,
        peer: &str,
    ) -> Option<(String, Option<&'static str>)> {
        let name = &si.name;
        if self.p10_name_taken(name) {
            return Some((
                "Server exists".into(),
                Some("server named like a mesh server"),
            ));
        }
        if !ircu3_core::p10::server_name_ok(name) {
            return Some((
                format!("Bogus server name ({name})"),
                Some("bogus server name"),
            ));
        }
        let cfg = self.p10_config()?;
        if !cfg.server_allowed(name) {
            return Some((format!("{peer} is not allowed to hub for {name}"), None));
        }
        let state = self.node.state();
        if let Some(j) = state
            .jupes
            .get(&name.to_ascii_lowercase())
            .filter(|j| ircu3_core::rules::jupe_active(j, self.now.wall_ms))
        {
            return Some((format!("Juped: {}", j.reason), None));
        }
        let numeric = si.numeric.core();
        if numeric == cfg.numeric
            || Some(numeric) == cfg.hydra_numeric()
            || state
                .network
                .as_ref()
                .is_some_and(|n| n.p10_member_servers().iter().any(|(_, m, _)| *m == numeric))
        {
            return Some((
                "Server exists".into(),
                Some("server numbered like a mesh server"),
            ));
        }
        None
    }

    /// `name` (ASCII case-insensitive) is a mesh server's or ours: this server's own `server_name`, a member's config
    /// name or client-visible name ([`NetConfig::names_member`](ircu3_core::netconfig::NetConfig::names_member)), or
    /// the mesh's P10 name. A P10 server may take none of them
    ///: clients would take it for the mesh server, and `hunt_server` could route to it.
    fn p10_name_taken(&self, name: &str) -> bool {
        name.eq_ignore_ascii_case(&self.cfg.server_name)
            || self.p10_config().is_some_and(|c| {
                name.eq_ignore_ascii_case(&c.name) || name.eq_ignore_ascii_case(&c.hydra_name())
            })
            || self
                .node
                .state()
                .network
                .as_ref()
                .is_some_and(|n| n.names_member(name))
    }

    /// The peer's `SERVER` passed: answer with ours if it dialled us, translate it, send our burst.
    fn p10_register(&mut self, link: P10LinkId, m: &Message) {
        self.p10_introduce(link);
        let inbound = self.p10_translate(link, m);
        let Some(l) = self.border.links.get_mut(&link) else {
            return;
        };
        if inbound.ops.is_empty() {
            // The mirror refused it (a collision with us): the reply is the SQUIT.
            self.p10_close(link, "Server exists");
            return;
        }
        l.proto.phase = Phase::Registered;
        l.proto.linked = true;
        l.proto.pass = None;
        self.p10_take(link, inbound);
        // Our net burst, at once (`server_estab`).
        let now_ms = self.now.wall_ms;
        let state = self.node.state();
        let Some(l) = self.border.links.get_mut(&link) else {
            return;
        };
        let target = project(state, &state.p10, &ProjectOpts::default(), now_ms);
        l.proto.replay = Some(BurstReplay {
            base: l.proto.mirror.clone(),
            theirs: Vec::new(),
            ours: Vec::new(),
        });
        let features = NetworkFeatures::of(state.network.as_ref().and_then(|c| c.p10.as_deref()));
        let lines = diff::burst_with(&mut l.proto.mirror, &target, now_ms / 1000, features);
        l.proto.numnicks.advance(&target, now_ms / 1000);
        for line in &lines {
            self.p10_send(link, line);
        }
        // `Net junction` is noticed by every server's observation of the P10 side (`server/notices.rs`).
        self.p10_net_next();
    }

    /// The translation of one message on `link`.
    fn p10_translate(&mut self, link: P10LinkId, m: &Message) -> ircu3_p10::translate::Inbound {
        let now = self.now.wall_ms / 1000;
        let origin = self.node.origin();
        let Some(l) = self.border.links.get_mut(&link) else {
            return Default::default();
        };
        let mut alloc = Alloc {
            origin,
            next: &mut self.next_session,
        };
        let p = &mut l.proto;
        p.translator
            .translate(&mut p.mirror, &p.numnicks, &mut alloc, m, now)
    }

    /// One line of a registered link.
    fn p10_line(&mut self, link: P10LinkId, line: &str) {
        let Ok(m) = parse::parse_server(line.as_bytes()) else {
            self.p10_violation(link, "malformed line");
            return;
        };
        // ircu2 `ms_server`: a server introduced with a link timestamp before `OLDEST_TS` drops the link.
        if let Body::Server(si) = &m.body
            && m.source.is_some()
            && si.link_ts < OLDEST_TS
        {
            self.p10_close(link, &bogus_timestamps(si));
            return;
        }
        // A server behind the peer that the mesh refuses: squit before the mirror sees it, so the mirror and the mesh
        // stay alike. Were the mirror to take it, the mesh would hold none of its users and every diff would kill
        // them one by one ("Removed by the mesh").
        if let (Body::Server(si), Some(l)) = (&m.body, self.border.links.get(&link))
            && m.source.is_some()
            && let Some((reason, violation)) = self.p10_server_refusal(si, &l.info.name)
        {
            let squit = Message::new(
                Source::Server(l.proto.mirror.our),
                Body::Squit {
                    server: si.name.clone(),
                    link_ts: si.link_ts,
                    reason: reason.clone(),
                },
            );
            self.p10_send(link, &squit);
            match violation {
                Some(why) => self.p10_violation(link, why),
                None => self.snotice_network(
                    SNO_NETWORK,
                    &format!("P10 server {} refused: {reason}", si.name),
                ),
            }
            return;
        }
        let ours_before = self
            .border
            .links
            .get(&link)
            .map(|l| l.proto.mirror.ours.len());
        let inbound = self.p10_translate(link, &m);
        // The peer squit one of our servers (an operator's `SQUIT`): the mesh did not split, so the next diff
        // introduces it again, whether or not the mesh changed meanwhile.
        if self
            .border
            .links
            .get(&link)
            .map(|l| l.proto.mirror.ours.len())
            < ours_before
        {
            self.p10_net_next();
        }
        // The peer removed users of ours whose channel changes it may have dropped: the view took them back, and the
        // next diff, of the channels they touched, sends them again.
        if self.border.links.get_mut(&link).is_some_and(|l| {
            let p = &mut l.proto;
            p.translator.take_back_crossed(&mut p.mirror)
        }) {
            self.p10_net_next();
        }
        let dropped = inbound.dropped;
        if dropped.is_none() {
            self.p10_replay_note(link, line, true);
        }
        self.p10_take(link, inbound);
        match dropped {
            // ircu2 drops these silently and only counts them (parse.c `is_unpf`, `is_wrdi`): a line from a user
            // that quit or was killed while it was on its way is an ordinary race, not a violation.
            Some("unknown prefix") => {
                let t = &mut self.local_stats.totals;
                t.unknown_prefixes = t.unknown_prefixes.saturating_add(1);
            }
            Some("fake direction") => {
                let t = &mut self.local_stats.totals;
                t.wrong_direction = t.wrong_direction.saturating_add(1);
            }
            Some(why) => self.p10_violation(link, why),
            None => {}
        }
    }

    /// A protocol violation of `link` (ircu2 `protocol_violation`: `Protocol Violation from <peer>: <why>` to
    /// operators, `HACK2` here); past [`MAX_VIOLATIONS`] within [`VIOLATION_WINDOW_MS`] the link closes (§7).
    fn p10_violation(&mut self, link: P10LinkId, why: &str) {
        let now = self.now.mono_ns;
        let Some(l) = self.border.links.get_mut(&link) else {
            return;
        };
        if now.saturating_sub(l.violations_since) >= VIOLATION_WINDOW_MS.saturating_mul(MS) {
            l.violations = 0;
            l.violations_since = now;
        }
        l.violations += 1;
        let (count, peer) = (l.violations, l.info.name.clone());
        if count <= VIOLATION_NOTICES {
            self.snotice_network(SNO_HACK2, &format!("Protocol Violation from {peer}: {why}"));
        }
        if count > MAX_VIOLATIONS {
            let reason = "Too many protocol violations";
            self.snotice_network(
                SNO_NETWORK,
                &format!(
                    "P10 link to {peer} closed: {reason} ({count} in {} s)",
                    VIOLATION_WINDOW_MS / 1000
                ),
            );
            self.out.push(ServerOutput::Warning {
                text: format!("P10 link to {peer} closed: {reason}"),
            });
            self.p10_close(link, reason);
        }
    }

    /// What a translation produced: replies sent, ops batched, messages submitted after the ops before them, link
    /// events handled.
    fn p10_take(&mut self, link: P10LinkId, inbound: ircu3_p10::translate::Inbound) {
        for r in &inbound.replies {
            self.p10_send(link, r);
        }
        for op in inbound.ops {
            self.p10_hack4(&op);
            self.p10_checks_on_op(&op);
            self.p10_push_op(link, op);
        }
        if !inbound.messages.is_empty() {
            self.p10_flush_ops(link);
            for msg in inbound.messages {
                self.p10_message(msg);
            }
        }
        for e in inbound.link {
            self.p10_link_event(link, e);
        }
    }

    /// The `HACK(4)` notices of a P10 `OPMODE`, `CLEARMODE` or uworld server's `MODE` (ircu2 `ms_opmode`,
    /// `ms_clearmode`, `ms_mode`), before the op applies, for every server's operators ([`Server::snotice_network`]).
    fn p10_hack4(&mut self, op: &P10Op) {
        let state = self.node.state();
        let server_name =
            |n: &ircu3_core::p10::ServerNumeric| state.p10.servers.get(n).map(|s| s.name.clone());
        // The source's name, and its server's (ircu2's `cli_name(cli_user(sptr)->server)` for a user).
        let names = |by: &P10Source| match by {
            P10Source::User(s) => {
                let nick = state.users.get(s)?.nick.clone();
                let server = state.p10.user(*s).and_then(|f| server_name(&f.server))?;
                Some((nick, server))
            }
            P10Source::Server(n) => server_name(n).map(|name| (name.clone(), name)),
        };
        let texts = match op {
            P10Op::OpMode {
                by,
                channel,
                changes,
            } => names(by).map(|(source, server)| {
                self.forced_modes_notices(&source, &server, channel, changes)
            }),
            P10Op::Mode {
                by: by @ P10Source::Server(_),
                channel,
                changes,
                ..
            } => names(by)
                .filter(|(source, _)| self.p10_config().is_some_and(|c| c.is_uworld(source)))
                .map(|(source, server)| {
                    self.forced_modes_notices(&source, &server, channel, changes)
                }),
            P10Op::ClearMode { by, channel, modes } => {
                names(by).map(|(source, _)| self.clearmode_notices(&source, channel, modes))
            }
            _ => None,
        };
        for t in texts.unwrap_or_default() {
            self.snotice_network(SNO_HACK4, &t);
        }
    }

    /// Batch `op`, submitting the batch first if `op` would take it over the node's caps.
    fn p10_push_op(&mut self, link: P10LinkId, op: P10Op) {
        // A P10 user's certificate fingerprint is replicated from rules version 2 on: below it the op is not sent, so
        // a batch stays one that every build of the network reads.
        if matches!(op, P10Op::TlsFingerprint { .. })
            && !ircu3_core::rules::tls_fingerprints(self.node.state())
        {
            return;
        }
        let size = encode(&op).len();
        let full = self.border.links.get(&link).is_some_and(|l| {
            !l.ops.is_empty()
                && (l.ops.len() >= MAX_P10_BATCH_OPS
                    || l.ops_bytes + size + BATCH_SLACK > MAX_P10_BATCH_BYTES)
        });
        if full {
            self.p10_flush_ops(link);
        }
        if let Some(l) = self.border.links.get_mut(&link) {
            l.ops.push(op);
            l.ops_bytes += size;
        }
    }

    /// Submit the batched ops of `link`.
    fn p10_flush_ops(&mut self, link: P10LinkId) {
        let Some(l) = self.border.links.get_mut(&link) else {
            return;
        };
        if l.ops.is_empty() {
            return;
        }
        let ops = std::mem::take(&mut l.ops);
        l.ops_bytes = 0;
        if ops
            .iter()
            .any(|op| matches!(op, P10Op::Squit { numeric, .. } if *numeric == l.proto.mirror.our.core()))
        {
            l.proto.squit_sent = true;
        }
        self.p10_submit(link, ops);
    }

    fn p10_submit(&mut self, link: P10LinkId, ops: Vec<P10Op>) {
        let request = self.alloc_request();
        self.pending.insert(request, Pending::P10Batch { link });
        self.node_input(Input::Inject {
            request,
            op: InjectOp::P10Ops { ops },
        });
    }

    /// The node refused a batch of `link`: its mirror ran ahead of the mesh, close it.
    pub(super) fn p10_refused(&mut self, link: P10LinkId, reason: &str) {
        self.out.push(ServerOutput::Warning {
            text: format!("P10 batch refused by the mesh: {reason}"),
        });
        self.p10_close(link, &format!("Refused by the mesh: {reason}"));
    }

    /// Submit a message from the P10 side to the mesh: a P10 user's, or a P10 server's (tagged
    /// [`TAG_P10_SERVER`]); a `$mask` goes as a tagged `Broadcast` ([`TAG_MASK`]).
    fn p10_message(&mut self, msg: P10Message) {
        let (from, target, kind, text) = match msg {
            P10Message::Privmsg { from, target, text } => (from, target, MsgKind::Privmsg, text),
            P10Message::Notice { from, target, text } => (from, target, MsgKind::Notice, text),
            P10Message::Wallchops {
                from,
                channel,
                text,
            } => (
                P10Source::User(from),
                MsgTarget::Channel(channel),
                MsgKind::Wallchops,
                text,
            ),
            P10Message::Wallvoices {
                from,
                channel,
                text,
            } => (
                P10Source::User(from),
                MsgTarget::Channel(channel),
                MsgKind::Wallvoices,
                text,
            ),
            // `ms_wallops`/`ms_wallusers`: any source; every server's `+w` clients.
            P10Message::Wallops { from, text } => {
                (from, MsgTarget::Mask(String::new()), MsgKind::Wallops, text)
            }
            P10Message::Wallusers { from, text } => (
                from,
                MsgTarget::Mask(String::new()),
                MsgKind::Wallusers,
                text,
            ),
            // DESYNCH (`ms_desynch`, to `+g` operators) is not relayed.
            P10Message::Desynch { .. } => return,
        };
        let mut tags = BTreeMap::new();
        let target = match (&target, kind) {
            (MsgTarget::Mask(_), MsgKind::Wallops | MsgKind::Wallusers) => NodeTarget::Broadcast,
            (MsgTarget::Mask(mask), MsgKind::Privmsg | MsgKind::Notice) => {
                if !self.p10_may_mask(from) {
                    return;
                }
                tags.insert(TAG_MASK.to_string(), mask.clone());
                NodeTarget::Broadcast
            }
            (MsgTarget::Mask(_), _) => return,
            _ => match self.p10_msg_target(&target) {
                Some(t) => t,
                None => return,
            },
        };
        let from = match from {
            P10Source::User(s) => s,
            P10Source::Server(n) => {
                let Some(server) = self.node.state().p10.servers.get(&n) else {
                    return;
                };
                tags.insert(TAG_P10_SERVER.to_string(), server.name.clone());
                SERVER_SENDER
            }
        };
        self.node_input(Input::SendMessage {
            from,
            target,
            kind,
            text,
            tags,
        });
    }

    /// `$mask` from `from` is relayed: a P10 operator (ircu2 `ms_privmsg`: `IsOper(sptr)`), or a uworld or service
    /// server (ircu2 drops a server's, since no server is `IsOper`; services that broadcast as a server are let
    /// through).
    fn p10_may_mask(&self, from: P10Source) -> bool {
        let state = self.node.state();
        match from {
            P10Source::User(s) => state.users.get(&s).is_some_and(|u| u.oper.is_some()),
            P10Source::Server(n) => state.p10.servers.get(&n).is_some_and(|s| {
                s.flags.service || self.p10_config().is_some_and(|c| c.is_uworld(&s.name))
            }),
        }
    }

    /// A P10 message target in the mesh: a channel, a user, `nick[%host]@server` (a user of that name).
    fn p10_msg_target(&self, t: &MsgTarget) -> Option<NodeTarget> {
        match t {
            MsgTarget::Channel(c) => Some(NodeTarget::Channel(casefold_rfc1459(c))),
            MsgTarget::User(s) => Some(NodeTarget::User(*s)),
            MsgTarget::Service(s) => {
                let (nick, _server) = s.split_once('@')?;
                let nick = nick.split('%').next().unwrap_or(nick);
                self.node
                    .state()
                    .nicks
                    .get(&casefold_rfc1459(nick))
                    .map(|s| NodeTarget::User(*s))
            }
            MsgTarget::Mask(_) => None,
        }
    }

    /// The sender of a delivered mesh message that names a P10 server ([`TAG_P10_SERVER`]): `Some(Ok(name))` when it
    /// is honoured (the message is of the P10 border's origin and names a server name), `Some(Err(()))` when it is
    /// not (dropped), `None` for a user's message.
    pub(crate) fn p10_server_source(&self, m: &NodeMessage) -> Option<Result<String, ()>> {
        let name = m.tags.get(TAG_P10_SERVER)?;
        let ok = self.is_from_p10_gateway(m)
            && m.from == SERVER_SENDER
            && name.contains('.')
            && !name.is_empty()
            && name
                .bytes()
                .all(|c| c.is_ascii_graphic() && !matches!(c, b':' | b'!' | b'@'));
        Some(if ok { Ok(name.clone()) } else { Err(()) })
    }

    /// `m` was sent by the P10 border member of the signed config (only it may speak for the P10 side).
    pub(crate) fn is_from_p10_gateway(&self, m: &NodeMessage) -> bool {
        let border = self
            .node
            .state()
            .network
            .as_ref()
            .and_then(|n| n.p10_gateway())
            .map(|b| b.id);
        border == Some(m.origin.server)
    }

    /// The local clients a `$mask` broadcast ([`TAG_MASK`]) reaches (ircu2 `match_it`): `$<mask>` matches the
    /// client's server, as this server's name or as the mesh's P10 name (which the P10 side routes the mask by);
    /// `$@<mask>` its displayed or real host.
    pub(crate) fn mask_recipients(&self, mask: &str) -> Vec<ConnId> {
        use ircu3_core::rules::mask_matches_folded;
        let Some(rest) = mask.strip_prefix('$') else {
            return Vec::new();
        };
        let state = self.node.state();
        let settings = ircu3_core::rules::settings(state);
        let matches = |pattern: &str, subject: &str| {
            mask_matches_folded(&casefold_rfc1459(pattern), &casefold_rfc1459(subject))
        };
        let host_mask = rest.strip_prefix('@');
        let server_hit = host_mask.is_none()
            && (matches(rest, &self.cfg.server_name)
                || self.p10_config().is_some_and(|c| matches(rest, &c.name)));
        self.conns
            .iter()
            .filter(|(_, c)| c.conn.state == crate::conn::ConnState::Registered)
            .filter(|(_, c)| {
                let Some(user) = c.conn.session.and_then(|s| state.users.get(&s)) else {
                    return false;
                };
                match host_mask {
                    None => server_hit,
                    Some(h) => {
                        matches(h, &ircu3_core::rules::displayed_host(user, &settings))
                            || matches(h, &user.host)
                    }
                }
            })
            .map(|(id, _)| *id)
            .collect()
    }

    fn p10_link_event(&mut self, link: P10LinkId, e: LinkEvent) {
        let Some(l) = self.border.links.get(&link) else {
            return;
        };
        let ours = l.proto.mirror.our;
        let peer = l.info.name.clone();
        match e {
            LinkEvent::SlineIgnored => self.slines.counters.p10_ignored += 1,
            LinkEvent::BadNick { nick, from } => {
                // ircu2 `ms_nick` (`m_nick.c` 329-332).
                self.snotice_network(SNO_OLDSNO, &format!("Bad Nick: {nick} From: {from} {peer}"));
            }
            LinkEvent::Ping(params) => {
                // `ms_ping` (ircd/m_ping.c:219-268): AsLL answered with the times, else `<origin> :<sender>`.
                let peer_num = l.proto.mirror.peer;
                let line = if params.len() >= 3 {
                    let now = self.now.wall_ms;
                    let theirs = params[2].trim_start_matches('!');
                    let sent = asll_ms(theirs).unwrap_or(now);
                    let diff = now.saturating_sub(sent);
                    format!(
                        "{ours} Z {ours} {} {} {diff} {}",
                        params[0],
                        params[2],
                        militime(now)
                    )
                } else {
                    let origin = params.first().cloned().unwrap_or_default();
                    match peer_num {
                        Some(p) => format!("{ours} Z {origin} :{p}"),
                        None => return,
                    }
                };
                self.p10_send_raw(link, line);
            }
            LinkEvent::PeerEndOfBurst => {
                self.p10_replay_bursts(link);
                self.p10_send(link, &Message::new(Source::Server(ours), Body::EobAck));
                self.snotice_network(SNO_NETWORK, &format!("Completed net.burst from {peer}."));
            }
            LinkEvent::Error(message) => self.p10_peer_error(link, &message),
            LinkEvent::LinkSquit => {
                // The translator emitted the Squit of our numeric: submit it, then close.
                self.p10_flush_ops(link);
                if let Some(l) = self.border.links.get_mut(&link) {
                    l.proto.phase = Phase::Closing;
                    l.proto.queue.clear();
                    l.proto.queued = 0;
                }
                self.out.push(ServerOutput::P10(P10Output::Close {
                    link,
                    reason: "SQUIT by the peer".to_string(),
                }));
            }
            LinkEvent::Settime { ts } => {
                // Event-stamp expiry: the border keeps its clock (`RELIABLE_CLOCK`).
                self.snotice_network(
                    SNO_OLDSNO,
                    &format!("SETTIME {ts} from {peer} ignored: this server keeps its own clock"),
                );
            }
            LinkEvent::Query { from, message } => self.p10_routed(link, from, &message),
            LinkEvent::Numeric {
                from,
                code,
                target,
                rest,
            } => self.p10_numeric(from, code, target, &rest),
            // PONG: the link is alive (the host times it). A PASS after registration: ignored. `EA` of any server:
            // nothing to do.
            LinkEvent::EobAck(server) => self.snotice_network(
                SNO_NETWORK,
                &format!("{server} acknowledged end of net.burst."),
            ),
            LinkEvent::NickCollision(c) => {
                // `%C` of the holder's `cli_from`: a client of this server is its own; a P10 user came over the link.
                let from = if c.holder_ours { &c.holder } else { &peer };
                let text = match &c.changer {
                    None => format!(
                        "Nick collision on {} ({from} {} <- {peer} {} ({} user@host))",
                        c.holder,
                        c.holder_ts,
                        c.ts,
                        if c.differ { "Different" } else { "Same" }
                    ),
                    Some(old) => format!(
                        "Nick change collision from {old} to {} ({from} {} <- {peer} {})",
                        c.holder, c.holder_ts, c.ts
                    ),
                };
                self.snotice_network(SNO_OLDSNO, &text);
            }
            LinkEvent::ReceivedSquit { server, from } => {
                self.snotice_network(
                    SNO_OLDSNO,
                    &format!("Received SQUIT {server} from {from} :"),
                );
            }
            LinkEvent::Pong(params) => {
                // `Z <server> <origin> …`: the answer to a fence `PING` of ours (`ms_ping`, `ircd/m_ping.c`).
                if let (Some(origin), Some(l)) = (params.get(1), self.border.links.get_mut(&link)) {
                    l.proto.translator.fence_pong(origin);
                }
                self.p10_pong(link, &params);
            }
            LinkEvent::Pass(_) => {}
        }
    }

    /// `<YY> Z <origin> :<numnick>`: a P10 server's answer to a mesh operator's `PING <origin> <server>` (`ms_ping`).
    /// The query waiting for that user's `PING` ends with `:<server> PONG <server> :<origin>` (`ms_pong` to a local
    /// user). Any other `PONG` (the link's own) is not ours.
    fn p10_pong(&mut self, link: P10LinkId, params: &[String]) {
        let [origin, numnick] = params else {
            return;
        };
        let Some(session) =
            self.border.links.get(&link).and_then(|l| {
                ClientNumeric::parse(numnick).and_then(|n| l.proto.numnicks.session(n))
            })
        else {
            return;
        };
        let Some(i) = self
            .border
            .queries
            .iter()
            .position(|q| q.session == session && q.pong)
        else {
            return;
        };
        if let Some(mut q) = self.border.queries.remove(i) {
            q.lines.push(format!(":{0} PONG {0} :{origin}", q.server));
            self.p10_query_done(q);
        }
    }

    /// The peer's `ERROR`: the link closes (`mr_error`/`ms_error`).
    fn p10_peer_error(&mut self, link: P10LinkId, message: &str) {
        let Some(l) = self.border.links.get_mut(&link) else {
            return;
        };
        let peer = l.info.name.clone();
        l.proto.phase = Phase::Closing;
        l.proto.queue.clear();
        l.proto.queued = 0;
        self.snotice_network(
            SNO_OLDSNO,
            &format!("Received ERROR message from {peer}: {message}"),
        );
        self.out.push(ServerOutput::P10(P10Output::Close {
            link,
            reason: format!("ERROR: {message}"),
        }));
    }

    /// A routed command without a typed form: `WHOIS <us> :<nicks>` (ircu2 `ms_whois`) and the other remote queries
    /// aimed at us ([`Server::p10_server_query`]), are answered as the mesh server (§4.5); a P10 server's `XR` with
    /// `iauth:` routing answers a registration check (`border/xquery.rs`); its `XQ` with `iauth:` routing asks a
    /// service member one (`border/p10_checks.rs`); a server's `RPING` of us is answered `RPONG`; everything else
    /// (other `XR`s and `XQ`s, `ASLL`, `OPER`, …) is ignored (p10-border.md).
    fn p10_routed(&mut self, link: P10LinkId, from: P10Source, m: &Message) {
        let Body::Other { command, params } = &m.body else {
            return;
        };
        if *command == Command::Xreply {
            if let P10Source::Server(n) = from {
                self.xq_reply(n, params);
            }
            return;
        }
        if *command == Command::Xquery {
            if let P10Source::Server(n) = from {
                self.p10_xquery(link, n, params);
            }
            return;
        }
        if *command == Command::Rping
            && let Some(Source::Server(source)) = m.source
        {
            self.p10_rping(link, source, params);
            return;
        }
        let (P10Source::User(sid), Some(Source::User(asker))) = (from, m.source) else {
            return;
        };
        if *command != Command::Whois {
            self.p10_server_query(link, sid, asker, *command, params);
            return;
        }
        let list = params.last().cloned().unwrap_or_default();
        self.p10_whois(link, sid, asker, list);
    }

    /// A P10 user's `W <us> :<nicks>` (ircu2 `ms_whois` with `parc >= 3`): `do_whois` for each nick, answered from
    /// the replicated state. Only a user's own server knows its idle time, signon time and WebIRC gateway (`317`,
    /// `320`), so the border first asks the members owning the mesh users named (`RemoteRequest::WhoisIdle`) and
    /// answers once they replied, or after [`WHOIS_IDLE_WAIT_MS`] without the details of those that did not.
    fn p10_whois(&mut self, link: P10LinkId, sid: SessionId, asker: ClientNumeric, list: String) {
        let me = self.node.origin().server;
        let state = self.node.state();
        let network = state.network.as_ref();
        let mut owners: BTreeMap<ServerId, Vec<SessionId>> = BTreeMap::new();
        for nick in list
            .split(',')
            .filter(|n| !n.is_empty())
            .take(crate::commands::whois::MAX_WHOIS_LINES)
        {
            let Some((&target, user)) = state
                .nicks
                .get(&casefold_rfc1459(nick))
                .and_then(|s| state.users.get_key_value(s))
            else {
                continue;
            };
            let owner = user.owner.server;
            // Users of the P10 side, of a service member (pseudo-users) or of this server have no connection to ask
            // about.
            if owner == me
                || state.p10.user(target).is_some()
                || network.is_none_or(|n| n.member(owner).is_none() || n.is_service(owner))
            {
                continue;
            }
            owners.entry(owner).or_default().push(target);
        }
        if owners.is_empty() || self.border.whois.len() >= MAX_PEER_QUERIES {
            self.p10_whois_answer(link, sid, asker, &list, &BTreeMap::new());
            return;
        }
        let asks: Vec<(RequestId, ServerId, Vec<SessionId>)> = owners
            .into_iter()
            .map(|(owner, sessions)| (self.alloc_check_request(), owner, sessions))
            .collect();
        let deadline = self
            .now
            .mono_ns
            .saturating_add(WHOIS_IDLE_WAIT_MS.saturating_mul(MS));
        // Registered before the first query goes out: a query the node refuses at once is answered as it is sent.
        self.border.whois.push(PendingWhois {
            link,
            session: sid,
            asker,
            list,
            waiting: asks.iter().map(|(id, _, _)| *id).collect(),
            found: BTreeMap::new(),
            deadline,
        });
        self.p10_wake(deadline);
        for (id, to, sessions) in asks {
            let payload = RemoteRequest::WhoisIdle { sessions }.encode();
            self.node_input(Input::Query { id, to, payload });
        }
    }

    /// The answer to a member's [`RemoteRequest::WhoisIdle`] query `id` (`None`: refused or timed out): `true` when
    /// the query was one of the border's. The `WHOIS` is answered once no query of it waits.
    pub(super) fn p10_whois_idle_reply(&mut self, id: RequestId, payload: Option<&[u8]>) -> bool {
        let Some(i) = self
            .border
            .whois
            .iter()
            .position(|w| w.waiting.contains(&id))
        else {
            return false;
        };
        let w = &mut self.border.whois[i];
        w.waiting.remove(&id);
        if let Some(reply) = payload.and_then(WhoisIdleReply::decode) {
            for u in reply.users {
                w.found.insert(u.session, u);
            }
        }
        if w.waiting.is_empty() {
            let w = self.border.whois.remove(i);
            self.p10_whois_done(w);
        }
        true
    }

    /// `WHOIS` answers whose members did not all reply within [`WHOIS_IDLE_WAIT_MS`]: answered with what came.
    pub(super) fn p10_expire_whois(&mut self) {
        let now = self.now.mono_ns;
        let (done, waiting): (Vec<PendingWhois>, Vec<PendingWhois>) =
            std::mem::take(&mut self.border.whois)
                .into_iter()
                .partition(|w| w.deadline <= now);
        self.border.whois = waiting;
        for w in done {
            self.p10_whois_done(w);
        }
    }

    fn p10_whois_done(&mut self, w: PendingWhois) {
        let state = self.node.state();
        // A user's details count only while it is still the same user of the member that answered.
        let found: BTreeMap<SessionId, LocalUser> = w
            .found
            .into_values()
            .filter(|u| state.users.contains_key(&u.session))
            .map(|u| {
                let webirc = u.webirc.map(|description| crate::lookup::WebircInfo {
                    gateway_ip: String::new(),
                    description,
                });
                let local = LocalUser {
                    ip: String::new(),
                    tls: false,
                    idle: u.idle,
                    signon: u.signon,
                    modes: Default::default(),
                    webirc,
                };
                (u.session, local)
            })
            .collect();
        self.p10_whois_answer(w.link, w.session, w.asker, &w.list, &found);
    }

    /// The `WHOIS` answer for the P10 user `sid` (`asker`), with the connection details `found` of other members'
    /// users, sent on `link`.
    fn p10_whois_answer(
        &mut self,
        link: P10LinkId,
        sid: SessionId,
        asker: ClientNumeric,
        list: &str,
        found: &BTreeMap<SessionId, LocalUser>,
    ) {
        let Some(l) = self.border.links.get(&link) else {
            return;
        };
        if l.proto.phase != Phase::Registered {
            return;
        }
        let ours = l.proto.mirror.our;
        let our_name = l.proto.mirror.our_name.clone();
        let description = self
            .p10_config()
            .map(|c| c.description.clone())
            .unwrap_or_default();
        let state = self.node.state();
        let Some(user) = state.users.get(&sid) else {
            return;
        };
        // As for any remote asker: head-in-sand by the asker's operator status.
        let asker_info = Asker {
            nick: user.nick.clone(),
            session: Some(sid),
            oper: ircu3_core::rules::oper_authority(state, user),
            conn: None,
        };
        let mut lines = crate::commands::whois::remote_report_with(self, &asker_info, list, found);
        // The P10 side knows a mesh user on the P10 server it was introduced on (its member's, or the Hydra server):
        // its `312` names that server, unless head-in-sand hid the name.
        let hidden = self.his_as(asker_info.is_oper()).servername;
        for line in &mut lines {
            if line.command != "312" || line.params.len() < 4 || line.params[2] == hidden {
                continue;
            }
            let Some(sid) = state
                .nicks
                .get(&casefold_rfc1459(&line.params[1]))
                .filter(|s| state.p10.user(**s).is_none())
            else {
                continue;
            };
            let (name, info) = match ircu3_p10::project::user_server(state, *sid) {
                Some((_, s)) => (s.name, s.description),
                None => (our_name.clone(), description.clone()),
            };
            line.params[2] = name;
            line.params[3] = info;
        }
        for line in p10_reply_lines(ours, asker, &lines) {
            self.p10_send_raw(link, line);
        }
    }

    /// A P10 user's remote query of the mesh server (ircu2 `hunt_server_cmd` forms `V`, `TI`, `AD`, `F`, `MO`,
    /// `LU <mask>`, `LI <server> :<mask>`, `X <nick> <count>`, `R <query> [<server> :<param>]`, `TR <target>`, and
    /// `CO`, `UP`, `PR`): answered
    /// as the mesh server answers another server's user (`server/remote.rs`: `HIS_REMOTE` and the other `MustBeOper`
    /// checks, `481`), in P10 form (`<YY> <nnn> <numnick> …`; a server `NOTICE` as `<YY> O <numnick> :…`).
    fn p10_server_query(
        &mut self,
        link: P10LinkId,
        sid: SessionId,
        asker_numeric: ClientNumeric,
        command: Command,
        params: &[String],
    ) {
        let Some(ours) = self.border.links.get(&link).map(|l| l.proto.mirror.our) else {
            return;
        };
        let state = self.node.state();
        let Some(user) = state.users.get(&sid) else {
            return;
        };
        let asker = Asker {
            nick: user.nick.clone(),
            session: Some(sid),
            oper: ircu3_core::rules::oper_authority(state, user),
            conn: None,
        };
        let param = |i: usize| params.get(i).map_or("", String::as_str);
        let server_query = match command {
            Command::Version => Some(ServerQuery::Version),
            Command::Time => Some(ServerQuery::Time),
            Command::Admin => Some(ServerQuery::Admin),
            Command::Info => Some(ServerQuery::Info),
            Command::Motd => Some(ServerQuery::Motd),
            Command::Lusers => Some(ServerQuery::Lusers),
            Command::Links => Some(ServerQuery::Links {
                mask: params.get(1).cloned().unwrap_or_else(|| "*".into()),
            }),
            Command::Whowas => Some(ServerQuery::Whowas {
                list: param(0).to_string(),
                count: param(1).to_string(),
            }),
            _ => None,
        };
        // `V` of another member's server: that member's version as the mesh reports it, the one its own `351` shows.
        if command == Command::Version
            && let Some((numeric, lines)) = self.p10_member_version(&asker, param(0))
        {
            for line in p10_reply_lines(numeric, asker_numeric, &lines) {
                self.p10_send_raw(link, line);
            }
            return;
        }
        let lines = match (server_query, command) {
            (Some(q), _) => self.answer_server_query(&asker, &q),
            (None, Command::Stats) => {
                let extra = (params.len() >= 3).then(|| param(2));
                crate::commands::stats::report(self, &asker, param(0), extra)
            }
            (None, Command::Trace) => {
                // `TR <target> :<server>`: a target naming us (our numeric or P10 name) is this server.
                let target = param(0);
                let us = self
                    .p10_config()
                    .is_some_and(|c| c.name.eq_ignore_ascii_case(target))
                    || target == ours.to_string();
                let target = if us {
                    self.cfg.server_name.clone()
                } else {
                    target.to_string()
                };
                crate::commands::trace::report(self, &asker, Some(&target))
            }
            // `CO <server> <port> :<us>` (ircu2 `ms_connect`): `mo_connect` here for the remote operator.
            (None, Command::Connect) => {
                let (target, port) = (param(0).to_string(), param(1).to_string());
                crate::commands::connect::connect_here(self, &asker, &target, Some(&port))
            }
            (None, Command::Uping) => self.p10_uping(&asker, params),
            (None, Command::Privs) => self.p10_privs(link, &asker, params),
            _ => return,
        };
        for line in p10_reply_lines(ours, asker_numeric, &lines) {
            self.p10_send_raw(link, line);
        }
    }

    /// A P10 `V` aimed at the P10 server of member `target` (its numeric or name), not the gateway's own: the `351`
    /// that member gives, from its P10 server, with the version string it reports to the mesh, under the same
    /// `HIS_REMOTE` check as a mesh server's answer. `None` for any other target, and for a member whose version is
    /// not known: the mesh server answers then.
    fn p10_member_version(
        &self,
        asker: &Asker,
        target: &str,
    ) -> Option<(ServerNumeric, Vec<IrcLine>)> {
        let net = self.node.state().network.as_ref()?;
        let (id, numeric, name) = net.p10_member_servers().into_iter().find(|(_, n, name)| {
            ServerNumeric::from_core(*n).is_some_and(|n| n.to_string() == target)
                || name.eq_ignore_ascii_case(target)
        })?;
        if id == self.node.config().server_id {
            return None;
        }
        let version = self.node.server_version(id)?;
        let numeric = ServerNumeric::from_core(numeric)?;
        let lines = if self.cfg.his.remote && !asker.is_oper() {
            vec![crate::numeric::err_noprivileges(&name, &asker.nick)]
        } else {
            crate::commands::version::member_report(&name, &asker.nick, version.as_str())
        };
        Some((numeric, lines))
    }

    /// ircu2 `ms_uping` aimed at us (`UP <server> <port> :<us> <count>`): `481` for a non-operator, `461` short of
    /// parameters, a count that is not positive refused; the mesh sends no UDP pings, so any server is one it has no
    /// `Connect` block for.
    fn p10_uping(&self, asker: &Asker, params: &[String]) -> Vec<IrcLine> {
        let s = &self.cfg.server_name;
        if !asker.is_oper() {
            return vec![crate::numeric::err_noprivileges(s, &asker.nick)];
        }
        if params.len() < 4 {
            return vec![crate::numeric::err_needmoreparams(s, &asker.nick, "UPING")];
        }
        let count = &params[3];
        let text = if count.parse::<i64>().map_or(true, |c| c <= 0) {
            format!("UPING : Illegal number of packets: {count}")
        } else {
            format!("UPING: Host {} not listed in ircd.conf", params[0])
        };
        vec![super::server_notice(s, &asker.nick, &text)]
    }

    /// ircu2 `ms_privs` (`PR <numnick>…`): `270` with the privileges of each of our users named (`client_report_privs`);
    /// numnicks of other servers' users are theirs to answer.
    fn p10_privs(&self, link: P10LinkId, asker: &Asker, params: &[String]) -> Vec<IrcLine> {
        let s = &self.cfg.server_name;
        let state = self.node.state();
        let Some(numnicks) = self.border.links.get(&link).map(|l| &l.proto.numnicks) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for numnick in params.iter().flat_map(|p| p.split(' ')) {
            let Some(sid) = ClientNumeric::parse(numnick).and_then(|n| numnicks.session(n)) else {
                continue;
            };
            let Some(user) = state.users.get(&sid) else {
                continue;
            };
            let privs = crate::oper::oper_grant(Some(user))
                .map_or(ircu3_core::privs::Privs::NONE, |g| {
                    ircu3_core::rules::grant_authority(state, g).privs
                });
            let names: Vec<String> = privs.iter().map(|p| p.name().to_string()).collect();
            out.extend(crate::numeric::rpl_privs(
                s,
                &asker.nick,
                &user.nick,
                &names,
            ));
        }
        out
    }

    /// ircu2 `ms_rping` from a server aimed at us (`RI <us> <oper> <start> <usec> :<text>`): answered
    /// `RO <server> <oper> <start> <usec> :<text>` to the server that sent it.
    fn p10_rping(&mut self, link: P10LinkId, source: ServerNumeric, params: &[String]) {
        let Some(l) = self.border.links.get(&link) else {
            return;
        };
        let mirror = &l.proto.mirror;
        let (ours, our_name) = (mirror.our, mirror.our_name.clone());
        let Some(from) = mirror.servers.get(&source).map(|s| s.name.clone()) else {
            return;
        };
        if params.len() < 5 {
            return;
        }
        let dest = &params[0];
        if *dest != ours.to_string() && !dest.eq_ignore_ascii_case(&our_name) {
            return;
        }
        let line = format!(
            "{ours} RO {from} {} {} {} :{}",
            params[1], params[2], params[3], params[4]
        );
        self.p10_send_raw(link, truncate_bytes(&line, MAX_BODY_BYTES).to_string());
    }

    /// A query of this server's client `conn` aimed at the P10 server `server` (`hunt_server` named it, or one of its
    /// users): it goes to the gateway member hosting the border by the mesh's query frames (`RemoteRequest::P10`),
    /// whose answer, `402` or timeout follows as for any remote query. The gateway takes no clients, so every query
    /// of the P10 side takes this path.
    pub(crate) fn p10_query(&mut self, conn: ConnId, server: &str, query: P10Query) {
        let asker = self.asker(conn);
        let Some(session) = asker.session else {
            return;
        };
        match self.node.p10_gateway() {
            Some(border) => {
                let request = RemoteRequest::P10 {
                    session,
                    nick: asker.nick,
                    server: server.to_string(),
                    query,
                };
                // The answer's lines come from the P10 server, not from the border.
                self.remote_query_as(conn, border, server, &request, server.to_string());
            }
            _ => self.remote_failed(conn, server),
        }
    }

    /// Ask the peer `query` for the mesh user `session` (`nick`) about the P10 server `server`, from the user's
    /// numnick in ircu2's `hunt_server_cmd` form; its numerics go to `reply` ([`Server::p10_numeric`]). `402` when
    /// there is no registered link, no such server, or the peer does not know the user.
    pub(super) fn p10_query_out(
        &mut self,
        reply: QueryReplyTo,
        session: SessionId,
        nick: &str,
        server: &str,
        query: &P10Query,
    ) {
        let state = self.node.state();
        let target = state
            .p10
            .servers
            .iter()
            .find(|(_, s)| s.name.eq_ignore_ascii_case(server))
            .and_then(|(n, _)| ServerNumeric::from_core(*n));
        let link = self
            .border
            .links
            .iter()
            .find(|(_, l)| l.proto.phase == Phase::Registered)
            .and_then(|(id, l)| {
                let n = l.proto.numnicks.get(session)?;
                l.proto.mirror.users.contains_key(&n).then_some((*id, n))
            });
        let (Some(yy), Some((link, numnick))) = (target, link) else {
            self.p10_query_failed(reply, nick, server);
            return;
        };
        if self.border.queries.len() >= MAX_PEER_QUERIES {
            self.p10_query_failed(reply, nick, server);
            return;
        }
        let yy = yy.to_string();
        let (command, params, ends): (Command, Vec<String>, &'static [u16]) = match query {
            P10Query::Whois { list } => (Command::Whois, vec![yy, list.clone()], &[318]),
            P10Query::Stats { query, param } => {
                let mut p = vec![query.clone(), yy];
                p.extend(param.clone());
                (Command::Stats, p, &[219])
            }
            P10Query::Server(q) => match q {
                ServerQuery::Time => (Command::Time, vec![yy], &[391]),
                ServerQuery::Version => (Command::Version, vec![yy], &[351]),
                ServerQuery::Admin => (Command::Admin, vec![yy], &[259, 423]),
                ServerQuery::Info => (Command::Info, vec![yy], &[374]),
                ServerQuery::Motd => (Command::Motd, vec![yy], &[376, 422]),
                ServerQuery::Lusers => (Command::Lusers, vec!["*".into(), yy], &[255]),
                ServerQuery::Links { mask } => (Command::Links, vec![yy, mask.clone()], &[365]),
                ServerQuery::Whowas { list, count } => (
                    Command::Whowas,
                    vec![list.clone(), count.clone(), yy],
                    &[369],
                ),
                // `mo_ping` forwards `<origin> :<server name>`; the answer is a `PONG` (`p10_pong`).
                ServerQuery::Ping { origin } => {
                    (Command::Ping, vec![origin.clone(), server.to_string()], &[])
                }
                ServerQuery::Names { list, delayed } => {
                    let mut p = Vec::new();
                    if *delayed {
                        p.push("-D".to_string());
                    }
                    p.extend([list.clone(), yy]);
                    (Command::Names, p, &[366])
                }
            },
        };
        // `hunt_server_cmd` writes the last parameter after a `:` (`"%C :%s"`).
        let m = Message::new(Source::User(numnick), Body::Other { command, params });
        let line = ircu3_p10::render::render(&m).and_then(|l| l.with_trailing().to_wire());
        let Ok(line) = line else {
            self.p10_query_failed(reply, nick, server);
            return;
        };
        self.p10_send_raw(link, line);
        let deadline = self
            .now
            .mono_ns
            .saturating_add(PEER_QUERY_WAIT_MS.saturating_mul(MS));
        let pong = matches!(query, P10Query::Server(ServerQuery::Ping { .. }));
        self.border.queries.push_back(PeerQuery {
            session,
            server: server.to_string(),
            reply,
            ends,
            pong,
            lines: Vec::new(),
            bytes: 0,
            truncated: None,
            deadline,
        });
    }

    /// A query that cannot be asked: `402 <server> :No such server`.
    fn p10_query_failed(&mut self, reply: QueryReplyTo, nick: &str, server: &str) {
        let line = crate::numeric::err_nosuchserver(&self.cfg.server_name, nick, server);
        let lines = line
            .format()
            .ok()
            .map(|b| {
                String::from_utf8_lossy(&b)
                    .trim_end_matches(['\r', '\n'])
                    .to_string()
            })
            .into_iter()
            .collect();
        let payload = RemoteReply { lines }.encode();
        let QueryReplyTo { to, id } = reply;
        self.node_input(Input::QueryReply { to, id, payload });
    }

    /// A query's answer is complete (its last numeric, its deadline, or the link's loss): the lines go to the asker.
    fn p10_query_done(&mut self, q: PeerQuery) {
        let mut lines = q.lines;
        lines.extend(q.truncated);
        let payload = RemoteReply { lines }.encode();
        let QueryReplyTo { to, id } = q.reply;
        self.node_input(Input::QueryReply { to, id, payload });
    }

    /// A numeric the peer sent a mesh user (`<YY> <nnn> <numnick> <rest>`): part of the answer to a query waiting for
    /// that user, or else, as ircu2's `do_numeric` forwards any numeric to its client, sent to the member the user is
    /// connected to (`RemoteRequest::P10Numeric`), which gives it to the client ([`Server::p10_numeric_deliver`]). As
    /// `do_numeric` (`s_numeric.c` 88-89), a numeric below 100 becomes 1xx, so the peer cannot send a client a
    /// registration numeric (`001`, `005`); SASL's [`SASL_NUMERICS`] are the mesh's own and dropped.
    fn p10_numeric(&mut self, from: P10Source, code: u16, target: Option<SessionId>, rest: &str) {
        let (P10Source::Server(n), Some(session)) = (from, target) else {
            return;
        };
        if SASL_NUMERICS.contains(&code) {
            return;
        }
        let code = if code < 100 { code + 100 } else { code };
        let state = self.node.state();
        let (Some(source), Some(nick)) = (
            state.p10.servers.get(&n).map(|s| s.name.clone()),
            state.users.get(&session).map(|u| u.nick.clone()),
        ) else {
            return;
        };
        let line = if rest.is_empty() {
            format!(":{source} {code:03} {nick}")
        } else {
            format!(":{source} {code:03} {nick} {rest}")
        };
        if let Some(i) = self
            .border
            .queries
            .iter()
            .position(|q| q.session == session)
        {
            let q = &mut self.border.queries[i];
            let cost = line.len() + ANSWER_LINE_OVERHEAD;
            if q.truncated.is_none() && q.bytes + cost <= MAX_PEER_ANSWER_BYTES {
                q.bytes += cost;
                q.lines.push(line);
            } else if q.truncated.is_none() {
                q.truncated = Some(format!(":{source} NOTICE {nick} :{TRUNCATED}"));
            }
            if (q.ends.contains(&code) || QUERY_ERRORS.contains(&code))
                && let Some(q) = self.border.queries.remove(i)
            {
                self.p10_query_done(q);
            }
            return;
        }
        let state = self.node.state();
        let Some(owner) = state.users.get(&session).map(|u| u.owner.server) else {
            return;
        };
        // A service's pseudo-users have no client to give it to.
        if state.network.as_ref().is_none_or(|n| n.is_service(owner)) {
            return;
        }
        if owner == self.node.origin().server {
            self.p10_numeric_deliver(session, &source, code, rest);
            return;
        }
        let id = self.alloc_check_request();
        self.pending.insert(id, Pending::CheckNote);
        let payload = RemoteRequest::P10Numeric {
            session,
            server: source,
            code,
            text: rest.to_string(),
        }
        .encode();
        self.node_input(Input::Query {
            id,
            to: owner,
            payload,
        });
    }

    /// A numeric P10 server `server` sent this server's user `session` unasked, forwarded by the border
    /// ([`RemoteRequest::P10Numeric`]): ircu2's `do_numeric` (`s_numeric.c` 96-99) gives it to the client as
    /// `:<server> <code> <nick> <text>`, from this server's own name under `HIS_REWRITE` unless the client is an
    /// operator. A Hydra session's primary gets it; its standbys do not. A line that does not parse, or a code outside
    /// 100-999, is dropped.
    pub(super) fn p10_numeric_deliver(
        &mut self,
        session: SessionId,
        server: &str,
        code: u16,
        text: &str,
    ) {
        if !(100..=999).contains(&code) || SASL_NUMERICS.contains(&code) {
            return;
        }
        let Some(&conn) = self.by_session.get(&session) else {
            return;
        };
        let Some(c) = self.conns.get(&conn) else {
            return;
        };
        if c.conn.state != crate::conn::ConnState::Registered
            || matches!(
                c.hydra_role(),
                Some(super::hydra::HydraRole::Standby(_) | super::hydra::HydraRole::Pending)
            )
        {
            return;
        }
        let nick = c.conn.target().to_string();
        let prefix = if self.cfg.his.rewrite && !self.is_oper(conn) {
            self.cfg.server_name.clone()
        } else {
            server.to_string()
        };
        let raw = if text.is_empty() {
            format!(":{prefix} {code:03} {nick}")
        } else {
            format!(":{prefix} {code:03} {nick} {text}")
        };
        let Ok(mut line) = crate::line::parse(raw.as_bytes()) else {
            self.counters.dropped_lines += 1;
            return;
        };
        if line.prefix.as_deref() != Some(prefix.as_str())
            || line.params.first().map(String::as_str) != Some(nick.as_str())
        {
            self.counters.dropped_lines += 1;
            return;
        }
        line.tags.clear();
        self.send_lines(conn, &[line]);
    }

    /// Queries past their deadline end with what came (ircu2 answers nothing for a query the services ignore).
    fn p10_expire_queries(&mut self) {
        let now = self.now.mono_ns;
        let (done, waiting): (VecDeque<PeerQuery>, VecDeque<PeerQuery>) =
            std::mem::take(&mut self.border.queries)
                .into_iter()
                .partition(|q| q.deadline <= now);
        self.border.queries = waiting;
        for q in done {
            self.p10_query_done(q);
        }
    }

    // ---- outbound ----

    /// A registered P10 link exists (hints and messages are kept for it).
    fn p10_active(&self) -> bool {
        self.border
            .links
            .values()
            .any(|l| l.proto.phase == Phase::Registered)
    }

    /// Events inserted into the state (`inserted` as applied, `shown` as presented): the next pass's hints and steps
    /// (`in_order`: [`ircu3_node::io::Output::StateChanged`]'s, and not full), and the invites of P10 users for a net
    /// pass ([`Server::p10_invites`]). Returns where the call's events start among the steps, for the messages it
    /// delivered.
    pub(super) fn p10_observe(
        &mut self,
        inserted: &[Event],
        shown: &[Event],
        in_order: bool,
    ) -> Option<P10Call> {
        if !self.p10_active() {
            return None;
        }
        self.border.dirty = true;
        self.p10_invites(shown);
        let mut offsets = Vec::with_capacity(inserted.len() + 1);
        let mut at = self.border.steps_seen;
        for e in inserted {
            offsets.push(at);
            at = at.saturating_add(step_count(e));
        }
        offsets.push(at);
        self.border.steps_seen = at;
        if self.border.steps_in_order {
            if in_order && at <= MAX_P10_STEPS {
                self.border.step_events.extend(inserted.iter().cloned());
            } else {
                self.border.steps_in_order = false;
                self.border.step_events = Vec::new();
            }
        }
        if !self.border.hints_overflow {
            if self.border.hint_events.len() + shown.len() > MAX_HINT_EVENTS {
                self.border.hint_events = Vec::new();
                self.border.hints_overflow = true;
            } else {
                self.border.hint_events.extend(shown.iter().cloned());
            }
        }
        Some(P10Call { offsets })
    }

    /// A batch of ours was created (`Output::Created` of a server request): one of a link's batches is the peer's own
    /// lines, which its step does not send back.
    pub(super) fn p10_created(&mut self, request: RequestId, event: &Event) {
        if let Some(Pending::P10Batch { link }) = self.pending.get(&request) {
            self.border.own_batches.insert(event.seq, *link);
        }
    }

    /// The next pass sends the net change (a peer's view changed without an event).
    fn p10_net_next(&mut self) {
        self.border.dirty = true;
        self.border.net_next = true;
    }

    /// The invites among `inserted` (as shown: a service pseudo-user's act is its `ChannelInvite`) that go to the
    /// peer, as ircu2's `m_invite` sends one toward the target's server (`ircd/m_invite.c:183-185`), queued for a net
    /// pass (a stepping pass relays each at its step, [`p10_invite_of`]).
    fn p10_invites(&mut self, inserted: &[Event]) {
        for e in inserted {
            let Some(invite) = p10_invite_of(self.node.state(), e) else {
                continue;
            };
            if self.border.outbox.len() >= MAX_OUTBOX {
                self.border.outbox.pop_front();
            }
            self.border.outbox.push_back(Outgoing::Invite(invite));
        }
    }

    /// A mesh message delivered here: kept for the P10 side unless it came from it. A `$mask` message ([`TAG_MASK`])
    /// goes only from an operator whose scope covers this server, and only if a P10 user matches the mask
    /// ([`p10_mask_matches`]), as ircu2's `sendcmdto_match_butone` sends it towards a matching client's server.
    /// `call` and `before` place it among the steps: before the event of the call it was released before, else after
    /// every step observed so far.
    pub(super) fn p10_delivered(
        &mut self,
        message: &NodeMessage,
        call: Option<&P10Call>,
        before: Option<u32>,
    ) {
        if !self.p10_active()
            || message.kind == MsgKind::Tagmsg
            || message.tags.contains_key(TAG_P10_SERVER)
            || message.tags.contains_key(super::notices::TAG_SNOTICE)
            || self.node.state().p10.user(message.from).is_some()
        {
            return;
        }
        if let Some(mask) = message.tags.get(TAG_MASK) {
            let me = self.node.origin().server;
            let state = self.node.state();
            let oper = state.users.get(&message.from).is_some_and(|u| {
                u.owner.server == message.origin.server
                    && ircu3_core::rules::oper_authority(state, u)
                        .is_some_and(|a| a.covers(ircu3_core::oper::Target::Server(me)))
            });
            if !oper || !p10_mask_matches(state, mask) {
                return;
            }
        }
        let step = match (call, before) {
            (Some(c), Some(b)) => usize::try_from(b)
                .ok()
                .and_then(|b| c.offsets.get(b))
                .copied()
                .unwrap_or(self.border.steps_seen),
            _ => self.border.steps_seen,
        };
        if self.border.outbox.len() >= MAX_OUTBOX {
            self.border.outbox.pop_front();
        }
        self.border
            .outbox
            .push_back(Outgoing::Message(message.clone(), step));
    }

    /// After every input: waiting lines, then the outbound diff and messages (see the module docs).
    pub(super) fn p10_after_input(&mut self) {
        if self.border.links.is_empty() {
            return;
        }
        // The link gate (`Node::p10_link_gate`): a gateway that the config moved, or whose hub lease lapsed, closes
        // its link; the link-down then squits our numeric on our side while we are still the configured gateway.
        // Operators everywhere are told why (a gateway that lost its hubs reaches none of them now; they see the P10
        // side's `Net break` instead).
        if let Some(why) = self.node.p10_link_gate(self.now).reason() {
            let links: Vec<(P10LinkId, String)> = self
                .border
                .links
                .iter()
                .filter(|(_, l)| l.proto.phase != Phase::Closing)
                .map(|(id, l)| (*id, l.info.name.clone()))
                .collect();
            for (link, peer) in links {
                self.snotice_network(SNO_NETWORK, &format!("P10 link to {peer} closed: {why}"));
                self.p10_close(link, why);
            }
            return;
        }
        self.p10_drain_all();
        self.p10_outbound();
        self.p10_fences();
    }

    /// A `PING` after our lines that put our users on channels, while none is in flight (`JoinFence` of the
    /// translator): its answer shows the peer took them. In the AsLL form of the link's own pings (`check_pings`),
    /// which `ms_ping` answers at once (`ircd/m_ping.c`).
    fn p10_fences(&mut self) {
        let wall = self.now.wall_ms;
        let mut pings = Vec::new();
        for (id, l) in &mut self.border.links {
            if l.proto.phase != Phase::Registered {
                continue;
            }
            if let Some(token) = l.proto.translator.fence_ping(wall) {
                let ours = l.proto.mirror.our;
                pings.push((
                    *id,
                    format!("{ours} G {token} {} {}", l.info.name, militime(wall)),
                ));
            }
        }
        for (link, line) in pings {
            self.p10_send_raw(link, line);
        }
    }

    fn p10_outbound(&mut self) {
        if !self.p10_active() {
            self.border.hint_events.clear();
            self.border.hints_overflow = false;
            self.border.outbox.clear();
            self.border.p10_base = None;
            self.p10_steps_done();
            return;
        }
        if !self.ready() || self.node.p10_unapplied().is_some() {
            return;
        }
        if !self.border.dirty && self.border.outbox.is_empty() {
            return;
        }
        let now = self.now.mono_ns;
        let dirty = self.border.dirty;
        // Live changes go out one by one at once; only a net pass waits for the coalescing window.
        let stepping = if dirty { self.p10_stepping() } else { None };
        if let Some((base, steps)) = stepping {
            self.border.hint_events.clear();
            self.border.hints_overflow = false;
            self.border.dirty = false;
            let outbox: Vec<Outgoing> = self.border.outbox.drain(..).collect();
            self.p10_step_pass(base, steps, outbox);
            return;
        }
        if dirty && let Some(due) = self.p10_diff_waits(now) {
            // Coalesced (§6): the changes and the messages behind them go out at the window's end, by an early
            // sweep timer unless the regular sweep comes first.
            self.p10_wake(due);
            return;
        }
        let events = std::mem::take(&mut self.border.hint_events);
        self.border.hints_overflow = false;
        self.border.dirty = false;
        if dirty {
            self.border.last_diff = Some(now);
            self.border.diffs += 1;
        }
        let hints = p10_hints(self.node.state(), &events, None);
        let outbox: Vec<Outgoing> = self.border.outbox.drain(..).collect();
        let now_ms = self.now.wall_ms;
        let registered: Vec<(P10LinkId, bool)> = self
            .border
            .links
            .iter()
            .filter(|(_, l)| l.proto.phase == Phase::Registered)
            .map(|(id, l)| (*id, l.ops.is_empty()))
            .collect();
        let mut resync = Vec::new();
        let mut follow = Vec::new();
        let mut recorded = Vec::new();
        // A link left behind (ops of its own still waiting) is no longer at the state the next pass would step from.
        let mut behind = registered.iter().any(|(_, ready)| !ready);
        for link in registered
            .iter()
            .filter(|(_, ready)| *ready)
            .map(|(id, _)| *id)
        {
            let state = self.node.state();
            let Some(l) = self.border.links.get_mut(&link) else {
                continue;
            };
            if let Some(why) = resync_reason(&l.proto.mirror, &state.p10) {
                resync.push((link, why));
                continue;
            }
            let p = &mut l.proto;
            // Messages alone (the state did not change) need no projection.
            let mut lines = Vec::new();
            if dirty {
                let target = project(state, &state.p10, &ProjectOpts::default(), now_ms);
                // The peer holds a channel with an older timestamp than the mesh: the mesh takes the peer's
                // (`older_peer_channels`); the diff runs once that batch is applied.
                let older = older_peer_channels(&p.mirror, &target, &state.p10);
                if !older.is_empty() {
                    follow.push((link, older));
                    continue;
                }
                // The applied config's gate: a newly signed config changes what is sent from here on, as ircu2
                // applies a FEATURE change to later sends.
                let features =
                    NetworkFeatures::of(state.network.as_ref().and_then(|c| c.p10.as_deref()));
                // A P10 user the mesh removed is gone from `state.p10`; the translator still names its session,
                // which the kill's hint is keyed by.
                lines = diff::diff_with(
                    &mut p.mirror,
                    &target,
                    &hints,
                    &p.numnicks,
                    &(&state.p10, &p.translator),
                    now_ms / 1000,
                    features,
                );
                p.numnicks.advance(&target, now_ms / 1000);
                let mut gone = killed_p10_users(p, &lines);
                gone.extend(raised_topics(p, state, &lines));
                if !gone.is_empty() {
                    recorded.push((link, gone));
                }
            }
            let shown = self.node.shown();
            for o in &outbox {
                let line = match o {
                    Outgoing::Message(m, _) => relay(state, p, m),
                    Outgoing::Invite(i) => relay_invite(state, shown, p, i),
                };
                lines.extend(line);
            }
            for line in &lines {
                self.p10_send(link, line);
            }
            if dirty {
                self.p10_check_converged(link, self.node.state());
            }
        }
        behind |= !follow.is_empty();
        for (link, ops) in follow {
            // The diff (and the messages behind it) waits for the batch.
            self.p10_net_next();
            self.border.outbox.extend(outbox.iter().cloned());
            let later = std::mem::take(&mut self.border.hint_events);
            self.border.hint_events = events.iter().cloned().chain(later).collect();
            for op in ops {
                self.p10_push_op(link, op);
            }
            self.p10_flush_ops(link);
        }
        if dirty {
            // The peers' views are at the node's state now: the next pass may step from it.
            self.border.p10_base = (!behind).then(|| self.node.state().clone());
            self.border.p10_shown = Some(self.node.shown().clone());
            self.p10_steps_done();
        }
        for (link, ops) in recorded {
            for op in ops {
                self.p10_push_op(link, op);
            }
            self.p10_flush_ops(link);
        }
        for (link, why) in resync {
            self.out.push(ServerOutput::Warning {
                text: format!("P10 link resync: {why}"),
            });
            self.p10_close(link, why);
        }
    }

    /// The steps of the events since the last pass were consumed: the next pass starts afresh.
    fn p10_steps_done(&mut self) {
        self.border.steps_in_order = true;
        self.border.step_events = Vec::new();
        self.border.steps_seen = 0;
        self.border.own_batches.clear();
        self.border.net_next = false;
    }

    /// The base and the steps of this pass if it sends each change in turn (see the module docs, "Outbound"):
    /// the base is held, every event since the last pass was applied in turn at the end of the log and fits in
    /// [`MAX_P10_STEPS`] steps, the hints did not overflow, the shown servers are those of the last pass, no step is
    /// a heal, a split, a burst or another change no scope names ([`StepKind::Net`]), every link's batches are
    /// applied, no link's own batch comes after a step of anything else (a mixed pass) and no change diffed whole
    /// comes before another of the link's own batches, and the peer holds no channel older than the mesh's among
    /// those the steps name. Else `None`: the pass sends the net change.
    fn p10_stepping(&mut self) -> Option<(State, Vec<(Step, StepKind)>)> {
        if self.border.net_next || !self.border.steps_in_order || self.border.hints_overflow {
            return None;
        }
        let base = self.border.p10_base.as_ref()?;
        if self.border.p10_shown.as_ref() != Some(self.node.shown())
            || self
                .border
                .step_events
                .iter()
                .any(|e| is_net_change(base, e))
        {
            return None;
        }
        let me = self.node.origin();
        let steps: Vec<(Step, StepKind)> = split_steps(self.border.step_events.clone())
            .into_iter()
            .map(|step| {
                let kind = step_kind(&step.0);
                (step, kind)
            })
            .collect();
        if steps.iter().any(|(_, k)| *k == StepKind::Net) {
            return None;
        }
        let own = |e: &Event| {
            (e.origin == me)
                .then(|| self.border.own_batches.get(&e.seq).copied())
                .flatten()
        };
        let mut channels = DiffScope::new();
        for (_, kind) in &steps {
            if let StepKind::Scoped(n) = kind {
                channels.channels.extend(n.channels.iter().cloned());
            }
        }
        let state = self.node.state();
        let target = (!channels.channels.is_empty())
            .then(|| project_scoped(state, &state.p10, &ProjectOpts::default(), &channels));
        for (id, l) in &self.border.links {
            if l.proto.phase != Phase::Registered {
                continue;
            }
            if !l.ops.is_empty() {
                return None;
            }
            let mut other = false;
            let mut whole = false;
            for ((e, _), kind) in &steps {
                if own(e) == Some(*id) {
                    if other || whole {
                        return None;
                    }
                    whole = *kind == StepKind::Whole;
                } else {
                    other = true;
                }
            }
            if let Some(t) = &target
                && !older_peer_channels(&l.proto.mirror, t, &state.p10).is_empty()
            {
                return None;
            }
        }
        let base = self.border.p10_base.take()?;
        Some((base, steps))
    }

    /// A pass that sends each change in turn (see the module docs, "Outbound"): `base` steps through `steps`; at each,
    /// the messages that came before it go out, then each link gets the scoped diff of what the step changed, with
    /// that step's hints, or, at its own batch's step, the reconciliation of what the peer's lines changed (a refused
    /// line is bounced at once, unless a later batch of the pass touches the same users or channels: then at the
    /// last such batch), then an invite the step made. The messages after the last step close it.
    fn p10_step_pass(
        &mut self,
        mut base: State,
        steps: Vec<(Step, StepKind)>,
        outbox: Vec<Outgoing>,
    ) {
        self.border.stepped += 1;
        let me = self.node.origin();
        let state = self.node.state();
        let features = NetworkFeatures::of(state.network.as_ref().and_then(|c| c.p10.as_deref()));
        let mut links = Vec::new();
        let mut resync = Vec::new();
        for (id, l) in &self.border.links {
            if l.proto.phase != Phase::Registered {
                continue;
            }
            match resync_reason(&l.proto.mirror, &state.p10) {
                Some(why) => resync.push((*id, why)),
                None => links.push(*id),
            }
        }
        let own_batches = std::mem::take(&mut self.border.own_batches);
        let own = |e: &Event| {
            (e.origin == me)
                .then(|| own_batches.get(&e.seq).copied())
                .flatten()
        };
        // Per link: the names of its own batches' steps still to come, and what earlier own steps left for later.
        let mut ahead: BTreeMap<P10LinkId, Ahead> = BTreeMap::new();
        for ((e, _), kind) in &steps {
            if let (Some(link), StepKind::Scoped(names)) = (own(e), kind) {
                ahead.entry(link).or_default().add(names, 1);
            }
        }
        let mut deferred: BTreeMap<P10LinkId, DiffScope> = BTreeMap::new();
        let mut sent: BTreeMap<P10LinkId, Vec<Message>> = BTreeMap::new();
        let mut messages: VecDeque<(NodeMessage, usize)> = outbox
            .into_iter()
            .filter_map(|o| match o {
                Outgoing::Message(m, step) => Some((m, step)),
                Outgoing::Invite(_) => None,
            })
            .collect();
        let count = steps.len();
        for (i, ((event, _), kind)) in steps.into_iter().enumerate() {
            self.p10_relay_messages(&base, &links, &mut messages, Some(i));
            let from = own(&event);
            if let (Some(link), StepKind::Scoped(names)) = (from, &kind) {
                ahead.entry(link).or_default().add(names, -1);
            }
            let mut scope = match &kind {
                StepKind::Scoped(names) => Some(names.scope(&base)),
                _ => None,
            };
            let kills_before = base.nick_kills.recorded();
            apply(&mut base, &event);
            let shown = event.presented().into_owned();
            let hints = p10_hints(&base, std::slice::from_ref(&shown), Some(kills_before));
            if let Some(s) = scope.as_mut() {
                for victim in new_nick_kills(&base, kills_before) {
                    s.users.insert(victim);
                    if !s.noted(victim) {
                        // Its numeric before the collision is unknown: diffed whole.
                        scope = None;
                        break;
                    }
                }
            }
            if let Some(s) = scope.as_mut() {
                s.close(&base, &base.p10, &hints);
            }
            let none_ahead = Ahead::default();
            for link in &links {
                let lines = if from == Some(*link) {
                    let ahead = ahead.get(link).unwrap_or(&none_ahead);
                    let mut s = scope.clone();
                    if let Some(s) = s.as_mut() {
                        if let Some(d) = deferred.remove(link) {
                            s.merge(d);
                        }
                        let later = self.p10_later_part(*link, &base, ahead, s);
                        deferred.insert(*link, later);
                    }
                    let check = ahead.is_empty();
                    self.p10_step_diff(*link, &base, s.as_ref(), &hints, features, check)
                } else {
                    self.p10_step_diff(*link, &base, scope.as_ref(), &hints, features, true)
                };
                for line in &lines {
                    self.p10_send(*link, line);
                }
                sent.entry(*link).or_default().extend(lines);
            }
            if let Some(invite) = p10_invite_of(&base, &shown) {
                let shown_servers = self.node.shown();
                let lines: Vec<(P10LinkId, Message)> = links
                    .iter()
                    .filter_map(|link| {
                        let p = &self.border.links.get(link)?.proto;
                        Some((*link, relay_invite(&base, shown_servers, p, &invite)?))
                    })
                    .collect();
                for (link, line) in lines {
                    self.p10_send(link, &line);
                }
            }
        }
        self.p10_relay_messages(&base, &links, &mut messages, None);
        debug_assert!(
            base == *self.node.state(),
            "the P10 outbound's stepped base left the node state ({count} steps)"
        );
        let mut recorded = Vec::new();
        for link in &links {
            let state = self.node.state();
            let (Some(l), Some(lines)) = (self.border.links.get(link), sent.get(link)) else {
                continue;
            };
            let mut ops = killed_p10_users(&l.proto, lines);
            ops.extend(raised_topics(&l.proto, state, lines));
            if !ops.is_empty() {
                recorded.push((*link, ops));
            }
        }
        for link in &links {
            self.p10_check_converged(*link, &base);
        }
        self.border.p10_base = Some(base);
        self.border.p10_shown = Some(self.node.shown().clone());
        self.p10_steps_done();
        for (link, ops) in recorded {
            for op in ops {
                self.p10_push_op(link, op);
            }
            self.p10_flush_ops(link);
        }
        for (link, why) in resync {
            self.out.push(ServerOutput::Warning {
                text: format!("P10 link resync: {why}"),
            });
            self.p10_close(link, why);
        }
    }

    /// The part of `scope`, the reconciliation of `link`'s own batch at its step, that a later own batch of the pass
    /// also touches (`ahead`): taken out of `scope` and returned, for that batch's step. The peer's view already holds
    /// that batch's lines, so reconciling those users and channels now would undo them. A user is touched if a
    /// later batch names it or claims its nick; a channel if a later batch names it, or may take one of its members
    /// (on either side) out of it without naming it (a `QUIT`, a `KILL`, a `JOIN 0`, a nick collision).
    fn p10_later_part(
        &self,
        link: P10LinkId,
        base: &State,
        ahead: &Ahead,
        scope: &mut DiffScope,
    ) -> DiffScope {
        if ahead.is_empty() {
            return DiffScope::new();
        }
        let Some(l) = self.border.links.get(&link) else {
            return DiffScope::new();
        };
        let p = &l.proto;
        let user = |s: SessionId| {
            ahead.users.contains_key(&s)
                || base.users.get(&s).is_some_and(|u| {
                    ahead
                        .nicks
                        .contains_key(&ircu3_core::rules::casefold_rfc1459(&u.nick))
                })
        };
        let session_of = |n: ClientNumeric| {
            p.numnicks
                .session(n)
                .or_else(|| (&base.p10, &p.translator).session_of(n))
        };
        let leaves = |s: SessionId| {
            ahead.leaving.contains_key(&s)
                || (!ahead.nicks.is_empty()
                    && base.users.get(&s).is_some_and(|u| {
                        ahead
                            .nicks
                            .contains_key(&ircu3_core::rules::casefold_rfc1459(&u.nick))
                    }))
        };
        let channel = |c: &str| {
            ahead.channels.contains_key(c)
                || base
                    .channels
                    .get(c)
                    .is_some_and(|ch| ch.members.keys().any(|s| leaves(*s)))
                || p.mirror.channels.get(c).is_some_and(|ch| {
                    ch.members
                        .keys()
                        .any(|n| session_of(*n).is_some_and(leaves))
                })
        };
        let jupe = |j: &str| ahead.jupes.contains_key(j);
        scope.split_off(&Exclude {
            user: &user,
            channel: &channel,
            jupe: &jupe,
        })
    }

    /// One step's lines for `link`: the diff of the peer's view against `base`, limited to `scope` (`None`: whole),
    /// with the step's `hints`. With the step check on and `check`, the lines must be those of a whole diff.
    fn p10_step_diff(
        &mut self,
        link: P10LinkId,
        base: &State,
        scope: Option<&DiffScope>,
        hints: &P10Hints,
        features: NetworkFeatures,
        check: bool,
    ) -> Vec<Message> {
        let now_ms = self.now.wall_ms;
        let step_check = self.border.step_check && check;
        let Some(l) = self.border.links.get_mut(&link) else {
            return Vec::new();
        };
        let p = &mut l.proto;
        if scope.is_some_and(DiffScope::is_empty) {
            return Vec::new();
        }
        let opts = ProjectOpts::default();
        let before = step_check.then(|| (p.mirror.clone(), p.numnicks.clone()));
        let foreign = (&base.p10, &p.translator);
        let scope = scope.map(|s| {
            let mut s = s.clone();
            s.close_for(&p.mirror, &p.numnicks, base, &base.p10);
            s
        });
        let lines = match &scope {
            Some(scope) => {
                let target = project_scoped(base, &base.p10, &opts, scope);
                let lines = diff::diff_scoped(
                    &mut p.mirror,
                    &target,
                    Some(scope),
                    hints,
                    &p.numnicks,
                    &foreign,
                    now_ms / 1000,
                    features,
                );
                p.numnicks
                    .advance_scoped(&target, &scope.users, now_ms / 1000);
                lines
            }
            None => {
                let target = project(base, &base.p10, &opts, now_ms);
                let lines = diff::diff_with(
                    &mut p.mirror,
                    &target,
                    hints,
                    &p.numnicks,
                    &foreign,
                    now_ms / 1000,
                    features,
                );
                p.numnicks.advance(&target, now_ms / 1000);
                lines
            }
        };
        if let Some((mut mirror, numnicks)) = before {
            let target = project(base, &base.p10, &opts, now_ms);
            let whole = diff::diff_with(
                &mut mirror,
                &target,
                hints,
                &numnicks,
                &foreign,
                now_ms / 1000,
                features,
            );
            let wires =
                |lines: &[Message]| -> Vec<String> { lines.iter().filter_map(wire).collect() };
            assert_eq!(
                wires(&lines),
                wires(&whole),
                "a scoped P10 step differs from the whole diff (scope {scope:?})"
            );
            assert_eq!(mirror, p.mirror, "a scoped P10 step left another peer view");
        }
        lines
    }

    /// The messages that came before step `before` (`None`: all that are left), relayed to every link from `base`.
    fn p10_relay_messages(
        &mut self,
        base: &State,
        links: &[P10LinkId],
        messages: &mut VecDeque<(NodeMessage, usize)>,
        before: Option<usize>,
    ) {
        while let Some((m, step)) = messages.front() {
            if before.is_some_and(|b| *step > b) {
                break;
            }
            let lines: Vec<(P10LinkId, Message)> = links
                .iter()
                .filter_map(|link| {
                    let p = &self.border.links.get(link)?.proto;
                    Some((*link, relay(base, p, m)?))
                })
                .collect();
            messages.pop_front();
            for (link, line) in lines {
                self.p10_send(link, &line);
            }
        }
    }

    /// Tests: after a pass, a whole diff of `link`'s peer view against `state` has nothing left to send
    /// ([`Server::set_p10_step_check`]).
    fn p10_check_converged(&self, link: P10LinkId, state: &State) {
        if !self.border.step_check {
            return;
        }
        let Some(l) = self.border.links.get(&link) else {
            return;
        };
        let p = &l.proto;
        let mut mirror = p.mirror.clone();
        let now_ms = self.now.wall_ms;
        let target: Target = project(state, &state.p10, &ProjectOpts::default(), now_ms);
        let features = NetworkFeatures::of(state.network.as_ref().and_then(|c| c.p10.as_deref()));
        let left = diff::diff_with(
            &mut mirror,
            &target,
            &P10Hints::default(),
            &p.numnicks,
            &(&state.p10, &p.translator),
            now_ms / 1000,
            features,
        );
        let left: Vec<String> = left.iter().filter_map(wire).collect();
        assert!(
            left.is_empty(),
            "the peer's view still differs from the state after a pass: {left:?}"
        );
    }

    /// Tests and simulations: check every step of the P10 outbound against a whole diff, and every pass for an empty
    /// whole diff after it. Costs a whole projection per step.
    #[doc(hidden)]
    pub fn set_p10_step_check(&mut self, on: bool) {
        self.border.step_check = on;
    }

    /// The coalescing window after a diff (§6), from the state's size: [`DIFF_DUTY`] times the diff's estimated
    /// cost, none under [`MIN_COALESCE_NS`], at most [`MAX_COALESCE_MS`].
    pub(crate) fn p10_coalesce_window_ns(&self) -> u64 {
        let state = self.node.state();
        let items = u64::try_from(state.users.len() + state.channels.len()).unwrap_or(u64::MAX);
        let window = items
            .saturating_mul(DIFF_NS_PER_ITEM)
            .saturating_mul(DIFF_DUTY);
        if window < MIN_COALESCE_NS {
            0
        } else {
            window.min(MAX_COALESCE_MS.saturating_mul(MS))
        }
    }

    /// When a diff wanted now must wait for the end of the coalescing window that its predecessor opened: that end.
    /// A change after a quiet spell goes out at once (the leading edge), so single changes keep their latency.
    fn p10_diff_waits(&self, now: u64) -> Option<u64> {
        #[cfg(test)]
        if self.border.no_coalescing {
            return None;
        }
        let due = self
            .border
            .last_diff?
            .saturating_add(self.p10_coalesce_window_ns());
        // On a whole millisecond (timers are kept in ms by some hosts).
        let due = due.div_ceil(MS).saturating_mul(MS);
        (now < due).then_some(due)
    }

    /// A sweep timer that fired before the regular sweep is due: the wake-up for a waiting diff
    /// ([`Server::p10_outbound`] set it). The regular sweep is armed again; the diff runs after the input.
    pub(super) fn p10_early_wake(&mut self) -> bool {
        if self.now.mono_ns >= self.border.sweep_at {
            return false;
        }
        let at = self.border.sweep_at;
        self.out.push(ServerOutput::SetSweep { at_mono_ns: at });
        // A diff that must still wait arms its wake-up again.
        self.border.wake_at = None;
        true
    }

    /// Every sweep: `PING` the registered links idle for `ping_freq` (ircu2 `check_pings`, AsLL form); links still in
    /// the handshake after [`HANDSHAKE_TIMEOUT_MS`] close; queries past their deadline end.
    pub(super) fn p10_sweep(&mut self) {
        self.p10_expire_queries();
        self.sasl_border_sweep();
        self.xq_expire();
        self.p10_checks_expire();
        let now = self.now.mono_ns;
        // A link still in its handshake past the deadline (ircu2 `check_pings`: "Registration Timeout").
        let stale: Vec<P10LinkId> = self
            .border
            .links
            .iter()
            .filter(|(_, l)| {
                l.proto.phase == Phase::Handshake
                    && now.saturating_sub(l.up_at) >= HANDSHAKE_TIMEOUT_MS.saturating_mul(MS)
            })
            .map(|(id, _)| *id)
            .collect();
        for link in stale {
            self.p10_close(link, "Registration Timeout");
        }
        let wall = self.now.wall_ms;
        let mut pings = Vec::new();
        for (id, l) in &mut self.border.links {
            if l.proto.phase != Phase::Registered {
                continue;
            }
            let freq = l.info.ping_freq_ms.saturating_mul(1_000_000);
            if now.saturating_sub(l.last_rx) >= freq && now.saturating_sub(l.last_ping) >= freq {
                l.last_ping = now;
                let t = militime(wall);
                let ours = l.proto.mirror.our;
                pings.push((*id, format!("{ours} G !{t} {} {t}", l.info.name)));
            }
        }
        for (link, line) in pings {
            self.p10_send_raw(link, line);
        }
    }
}

/// This server's answer `lines` (`:<server> <nnn> <nick> <rest>`, a `NOTICE` likewise) in P10 form for the asker
/// `numnick`: `<YY> <nnn> <numnick> <rest>` (`send_reply` to a remote user), a `NOTICE` as `<YY> O <numnick> <rest>`;
/// other lines are left out.
fn p10_reply_lines(ours: ServerNumeric, numnick: ClientNumeric, lines: &[IrcLine]) -> Vec<String> {
    let mut out = Vec::new();
    for line in lines {
        let Ok(bytes) = line.format() else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        let text = text.trim_end_matches(['\r', '\n']);
        let mut words = text.splitn(4, ' ');
        let (_prefix, command, _target, rest) =
            (words.next(), words.next(), words.next(), words.next());
        let token = match command {
            Some(c) if c.len() == 3 && c.bytes().all(|b| b.is_ascii_digit()) => c,
            Some("NOTICE") => "O",
            _ => continue,
        };
        let p10 = match rest {
            Some(rest) => format!("{ours} {token} {numnick} {rest}"),
            None => format!("{ours} {token} {numnick}"),
        };
        out.push(truncate_bytes(&p10, MAX_BODY_BYTES).to_string());
    }
    out
}

/// `militime_float` (`ircd/s_misc.c`): `<seconds>.<milliseconds>`.
fn militime(wall_ms: u64) -> String {
    format!("{}.{:03}", wall_ms / 1000, wall_ms % 1000)
}

/// Milliseconds of a `militime_float` string.
fn asll_ms(s: &str) -> Option<u64> {
    let (secs, frac) = s.split_once('.').unwrap_or((s, "0"));
    let secs: u64 = secs.parse().ok()?;
    let frac: String = frac.chars().take(3).collect();
    let ms: u64 = format!("{frac:0<3}").parse().ok()?;
    Some(secs.saturating_mul(1000).saturating_add(ms))
}

/// Why a registered link must be dropped and linked again (a full burst both ways): the mesh no longer holds the
/// peer's server although every batch of the link is applied. The diff cannot bring that back; it would kill every
/// P10 user ("Removed by the mesh"). Seen when a mesh heal's `Merge` used a side state of the border's side older than
/// the link's first batches while another side had folded them and then dropped the P10 side (p10-border.md,
/// "Findings"), and when the mesh refuses the peer's `SERVER` (a jupe of its name).
fn resync_reason(mirror: &Mirror, p10: &ircu3_core::p10::P10State) -> Option<&'static str> {
    mirror
        .peer
        .is_some_and(|peer| !p10.servers.contains_key(&peer.core()))
        .then_some("P10 side lost in the mesh")
}

/// The P10 users a diff's `lines` kill, as `Quit` ops recording on the mesh what the peer now believes. The diff kills
/// a P10 user that the mesh state at hand no longer holds, and the peer applies that `KILL` for good. The mesh state
/// is not final, though: an event that arrives late with an earlier stamp (another side's `QUIT` placed after a
/// `Merge`, for instance) re-applies the batches after it, and a `NICK` that collided with a user that is now gone
/// takes its nick after all. Without a record of the kill the mesh would keep a user the peer no longer has, and no
/// diff can introduce a P10 user to its own tree. Where the mesh already removed the user the op changes nothing.
fn killed_p10_users(p: &Proto, lines: &[Message]) -> Vec<P10Op> {
    lines
        .iter()
        .filter_map(|m| match &m.body {
            Body::Kill { target, reason, .. } if !p.mirror.is_ours(*target) => {
                let session = p.translator.session_of(*target)?;
                let reason = reason.as_deref().unwrap_or("");
                // The peer's exit reason (`m_kill.c` 157): the killer by its name there.
                let by = p.mirror.source_name(m.source);
                Some(P10Op::Quit {
                    session,
                    reason: format!("Killed ({by} {reason})"),
                })
            }
            _ => None,
        })
        .collect()
}

/// The mesh's topics a diff's `lines` restore on the peer with a later time than the mesh's, as `Topic` ops recording on
/// the mesh what the peer now believes. The peer ignores a topic older than its own (`ircd/m_topic.c` 207-208), so a
/// topic the mesh undid after the peer had it (a change voided when a late event, such as a nick collision placed
/// before it, removed its setter) is restored with the peer's time; the mesh takes that time too, so both hold the
/// same topic. The text and setter are the mesh's own: its clients see no change.
fn raised_topics(p: &Proto, state: &ircu3_core::state::State, lines: &[Message]) -> Vec<P10Op> {
    let Some(peer) = p.mirror.peer else {
        return Vec::new();
    };
    lines
        .iter()
        .filter_map(|m| match &m.body {
            Body::Topic {
                channel,
                chan_ts,
                topic_ts: Some(ts),
                setter,
                text,
            } if m.source == Some(Source::Server(p.mirror.our)) => {
                let chan = state.channels.get(&casefold_rfc1459(channel))?;
                let topic = chan.topic.as_ref()?;
                (topic.text == *text && topic.set_at.wall_ms / 1000 < *ts).then(|| P10Op::Topic {
                    by: P10Source::Server(peer.core()),
                    channel: channel.clone(),
                    chan_ts: *chan_ts,
                    topic_ts: Some(*ts),
                    setter: setter.clone(),
                    text: text.clone(),
                })
            }
            _ => None,
        })
        .collect()
}

/// The P10 diff's hints from the applied events (the client diff's, `crate::diff::Hints::from_events`), with each
/// kill's source and path from `state`, where the killer still is. `kills_since`: the nick collisions recorded in
/// `state` past that count ([`ircu3_core::state::NickKills::recorded`]) only, those of one step; `None`: all it holds.
fn p10_hints(state: &State, events: &[Event], kills_since: Option<u64>) -> P10Hints {
    let h = Hints::from_events(events);
    let mut out = P10Hints::default();
    for (s, q) in &h.quits {
        out.quits.insert(*s, q.reason.clone());
    }
    for (s, reason) in &h.kills {
        out.kills.insert(
            *s,
            P10KillHint {
                by: None,
                path: None,
                reason: reason.clone(),
            },
        );
    }
    // Users a nick collision in the mesh removed (a claim in the log, a merge): our server's `KILL` with IRCu's
    // reason (`m_nick.c` 488-492, `<server> (<reason>)`). A collision with a P10 `NICK` the P10 server decided on its
    // own side as well (the translator's mirror follows it), so it gets nothing.
    let held: Vec<&ircu3_core::state::NickKill> = state.nick_kills.iter().collect();
    let skip = kills_since.map_or(0, |since| {
        held.len().saturating_sub(new_kills(state, since))
    });
    for kill in held.into_iter().skip(skip).filter(|k| !k.at_p10) {
        if !state.users.contains_key(&kill.session) {
            out.kills
                .entry(kill.session)
                .or_insert_with(|| P10KillHint {
                    by: None,
                    path: None,
                    reason: kill.reason.text().to_string(),
                });
        }
    }
    // An operator's kill, or a pseudo-user's (a service act shown as its `UserKill`): from the user, as ircu2 relays
    // a remote `mo_kill` (`m_kill.c` 134, 289): `<the user's server>!<its displayed host>!<its nick>`.
    let settings = ircu3_core::rules::settings(state);
    for (target, (by, r)) in &h.user_kills {
        let path = state.users.get(by).and_then(|u| {
            let (_, server) = ircu3_p10::project::user_server(state, *by)?;
            let host = ircu3_core::rules::displayed_host(u, &settings);
            Some(format!("{}!{host}!{}", server.name, u.nick))
        });
        out.kills.insert(
            *target,
            P10KillHint {
                by: Some(P10Killer::User(*by)),
                path,
                reason: r.reason.clone(),
            },
        );
    }
    // A service member's server-sourced kill: from that member's P10 server, which names itself as the path
    // (`m_nick.c` 490), relayed by ours (`<server>!<server>`).
    let members = state
        .network
        .as_ref()
        .map(|n| n.p10_member_servers())
        .unwrap_or_default();
    for e in events {
        if let Payload::ServiceAct {
            act: ServiceAct::Kill { target, reason },
            by: None,
        } = &e.payload
        {
            let server = members
                .iter()
                .find(|(id, _, _)| *id == e.origin.server)
                .and_then(|(_, n, name)| Some((ServerNumeric::from_core(*n)?, name)));
            out.kills.insert(
                *target,
                P10KillHint {
                    by: server.map(|(n, _)| P10Killer::Server(n)),
                    path: server.map(|(_, name)| format!("{name}!{name}")),
                    reason: reason.clone(),
                },
            );
        }
    }
    // A service member's burst join: the channel's modes past that member's burst come from its P10 server, as
    // GNUWorld's `+o` after its `J` (`server.cc` 1486-1491), and an older TS goes as its `BURST`.
    for e in events {
        if let Payload::ServiceAct {
            act: ServiceAct::BurstJoin { channel, .. },
            by: Some(_),
        } = &e.payload
            && let Some(n) = members
                .iter()
                .find(|(id, _, _)| *id == e.origin.server)
                .and_then(|(_, n, _)| ServerNumeric::from_core(*n))
        {
            out.burst_joins.insert(casefold_rfc1459(channel), n);
        }
    }
    for (k, p) in &h.parts {
        out.parts.insert(k.clone(), p.reason.clone());
    }
    for (k, kick) in &h.kicks {
        out.kicks.insert(k.clone(), (kick.by, kick.reason.clone()));
    }
    out.net_rides.extend(h.net_rides.keys().cloned());
    for (chan, modes) in &h.modes {
        if let Some(last) = modes.last() {
            out.mode_actors.insert(chan.clone(), last.actor.by);
        }
        let members: Vec<(SessionId, char)> = modes
            .iter()
            .filter_map(|m| match &m.made {
                crate::diff::ModeMade::Changes(changes) => Some(changes),
                crate::diff::ModeMade::Removals => None,
            })
            .flatten()
            .filter_map(|c| match c {
                ircu3_core::event::ModeChange::Op { target, .. } => Some((*target, 'o')),
                ircu3_core::event::ModeChange::Voice { target, .. } => Some((*target, 'v')),
                _ => None,
            })
            .collect();
        if !members.is_empty() {
            out.member_modes.insert(chan.clone(), members);
        }
        let params: Vec<char> = modes
            .iter()
            .filter_map(|m| match &m.made {
                crate::diff::ModeMade::Changes(changes) => Some(changes),
                crate::diff::ModeMade::Removals => None,
            })
            .flatten()
            .filter_map(|c| match c {
                ircu3_core::event::ModeChange::Key(_) => Some('k'),
                ircu3_core::event::ModeChange::Limit(_) => Some('l'),
                _ => None,
            })
            .collect();
        if !params.is_empty() {
            out.param_modes.insert(chan.clone(), params);
        }
    }
    for (chan, a) in &h.topic_actor {
        out.topic_actors.insert(chan.clone(), a.by);
    }
    out
}

/// How many nick collisions `state` recorded past the count `since`.
fn new_kills(state: &State, since: u64) -> usize {
    usize::try_from(state.nick_kills.recorded().wrapping_sub(since)).unwrap_or(usize::MAX)
}

/// The users nick collisions removed from `state` past the count `since` (one step's).
fn new_nick_kills(state: &State, since: u64) -> Vec<SessionId> {
    let held: Vec<SessionId> = state.nick_kills.iter().map(|k| k.session).collect();
    let skip = held.len().saturating_sub(new_kills(state, since));
    held.into_iter().skip(skip).collect()
}

/// The names of a link's own batches still to come in a stepping pass, counted per step
/// ([`Server::p10_later_part`]).
#[derive(Debug, Clone, Default)]
struct Ahead {
    users: BTreeMap<SessionId, usize>,
    channels: BTreeMap<String, usize>,
    jupes: BTreeMap<String, usize>,
    nicks: BTreeMap<String, usize>,
    leaving: BTreeMap<SessionId, usize>,
}

impl Ahead {
    /// Counts the names of one step in (`by` 1) or out (`by` -1).
    fn add(&mut self, names: &Names, by: isize) {
        fn count<K: Ord + Clone>(map: &mut BTreeMap<K, usize>, keys: &BTreeSet<K>, by: isize) {
            for k in keys {
                let n = map.entry(k.clone()).or_default();
                *n = n.saturating_add_signed(by);
                if *n == 0 {
                    map.remove(k);
                }
            }
        }
        count(&mut self.users, &names.users, by);
        count(&mut self.channels, &names.channels, by);
        count(&mut self.jupes, &names.jupes, by);
        count(&mut self.nicks, &names.nicks, by);
        count(&mut self.leaving, &names.leaving, by);
    }

    fn is_empty(&self) -> bool {
        self.users.is_empty()
            && self.channels.is_empty()
            && self.jupes.is_empty()
            && self.nicks.is_empty()
    }
}

/// The invite `e` (as shown: a service pseudo-user's act is its `ChannelInvite`) makes for the peer, as ircu2's
/// `m_invite` sends one toward the target's server (`ircd/m_invite.c:183-185`): a mesh user's invite of a P10 user
/// that apply let through (the target is in the channel's invite list in `state`, the state after it). A P10 user's
/// own invite (`P10Op::Invite`) came from the peer and is not echoed. A service member's invite without a
/// pseudo-user is refused when submitted: ircu2's `ms_invite` refuses an invite from a server ("Server attempting to
/// invite", `ircd/m_invite.c:241-247`), and P10 has no other form for it.
fn p10_invite_of(state: &State, e: &Event) -> Option<OutInvite> {
    let Payload::ChannelInvite {
        session,
        channel,
        target,
    } = &e.payload
    else {
        return None;
    };
    let key = casefold_rfc1459(channel);
    if state.p10.user(*target).is_none()
        || state.p10.user(*session).is_some()
        || !state
            .channels
            .get(&key)
            .is_some_and(|c| c.invites.contains(target))
    {
        return None;
    }
    Some(OutInvite {
        origin: e.origin.server,
        by: *session,
        target: *target,
        channel: key,
    })
}

/// Some P10 user matches the `$mask` ([`TAG_MASK`]): `$<mask>` its server's name, `$@<mask>` its displayed or real
/// host (ircu2 `match_it`).
fn p10_mask_matches(state: &ircu3_core::state::State, mask: &str) -> bool {
    use ircu3_core::rules::mask_matches_folded;
    let Some(rest) = mask.strip_prefix('$') else {
        return false;
    };
    let matches = |pattern: &str, subject: &str| {
        mask_matches_folded(&casefold_rfc1459(pattern), &casefold_rfc1459(subject))
    };
    let settings = ircu3_core::rules::settings(state);
    state.users.iter().any(|(sid, u)| {
        let Some(f) = state.p10.user(*sid) else {
            return false;
        };
        match rest.strip_prefix('@') {
            Some(h) => {
                matches(h, &ircu3_core::rules::displayed_host(u, &settings)) || matches(h, &u.host)
            }
            None => state
                .p10
                .servers
                .get(&f.server)
                .is_some_and(|s| matches(rest, &s.name)),
        }
    })
}

/// A mesh message as a P10 line for the peer, if it has a recipient there: a P10 user, a channel with a P10
/// member, every server (WALLOPS/WALLUSERS), or a `$mask` ([`TAG_MASK`], checked by `p10_delivered`). Sent from the
/// sender's numnick, which the peer must know.
fn relay(state: &ircu3_core::state::State, p: &Proto, m: &NodeMessage) -> Option<Message> {
    let from = p.numnicks.get(m.from)?;
    if !p.mirror.users.contains_key(&from) {
        return None;
    }
    let target = match &m.target {
        NodeTarget::User(sid) => {
            let f = state.p10.user(*sid)?;
            ClientNumeric::from_core(f.server, f.numeric)?.to_string()
        }
        // ircu2's `relay_directed_message`: `P <nick[%host]@server> :text` to the service server, the target as the
        // sender wrote it; GNUWorld takes a target with `@` as a secure message (`msg_P`), which X's LOGIN needs.
        NodeTarget::Directed { user, name } => {
            state.p10.user(*user)?;
            name.clone()
        }
        NodeTarget::Channel(key) => {
            let c = p.mirror.channels.get(key)?;
            if !c.members.keys().any(|n| !p.mirror.is_ours(*n)) {
                return None;
            }
            c.name.clone()
        }
        NodeTarget::Broadcast => String::new(),
    };
    let text = m.text.clone();
    let body = match (m.kind, &m.target) {
        (MsgKind::Wallops, NodeTarget::Broadcast) => Body::Wallops { text },
        (MsgKind::Wallusers, NodeTarget::Broadcast) => Body::Wallusers { text },
        (MsgKind::Privmsg, NodeTarget::Broadcast) => Body::Privmsg {
            target: m.tags.get(TAG_MASK)?.clone(),
            text,
        },
        (MsgKind::Notice, NodeTarget::Broadcast) => Body::Notice {
            target: m.tags.get(TAG_MASK)?.clone(),
            text,
        },
        (_, NodeTarget::Broadcast) => return None,
        (MsgKind::Privmsg, _) => Body::Privmsg { target, text },
        (MsgKind::Notice, _) => Body::Notice { target, text },
        (MsgKind::Wallchops, NodeTarget::Channel(_)) => Body::Wallchops {
            channel: target,
            text,
        },
        (MsgKind::Wallvoices, NodeTarget::Channel(_)) => Body::Wallvoices {
            channel: target,
            text,
        },
        _ => return None,
    };
    let mut msg = Message::new(Source::User(from), body);
    // A mesh message may be longer than a P10 line: its text is cut until the line fits.
    for _ in 0..2 {
        let len = ircu3_p10::render::render(&msg)
            .ok()?
            .params
            .iter()
            .map(|p| p.len() + 2)
            .sum::<usize>()
            + from.to_string().len()
            + 3;
        if wire(&msg).is_some() {
            return Some(msg);
        }
        let text = match &mut msg.body {
            Body::Privmsg { text, .. }
            | Body::Notice { text, .. }
            | Body::Wallchops { text, .. }
            | Body::Wallvoices { text, .. }
            | Body::Wallops { text }
            | Body::Wallusers { text } => text,
            _ => return None,
        };
        let keep = text
            .len()
            .saturating_sub(len.saturating_sub(MAX_BODY_BYTES));
        *text = truncate_bytes(text, keep).to_string();
    }
    wire(&msg).map(|_| msg)
}

/// An invite of a P10 user as the peer's `I` (ircu2 `m_invite`, `ircd/m_invite.c:183-185`): `<inviter> I <nick>
/// <#chan> <channel TS>`, with the nick and the timestamp the peer knows. Sent from the inviter's numnick, which the
/// peer must know; dropped, as a delivery is, if the event's origin or the inviter's server is not shown here, and if
/// the target or the channel is gone from the peer's view.
fn relay_invite(
    state: &ircu3_core::state::State,
    shown: &BTreeSet<ServerId>,
    p: &Proto,
    i: &OutInvite,
) -> Option<Message> {
    let inviter = state.users.get(&i.by)?;
    if !shown.contains(&i.origin) || !shown.contains(&inviter.owner.server) {
        return None;
    }
    let from = p.numnicks.get(i.by)?;
    if !p.mirror.users.contains_key(&from) {
        return None;
    }
    let f = state.p10.user(i.target)?;
    let target = ClientNumeric::from_core(f.server, f.numeric)?;
    let nick = &p.mirror.users.get(&target)?.nick;
    let c = p.mirror.channels.get(&i.channel)?;
    let msg = Message::new(
        Source::User(from),
        Body::Invite {
            nick: nick.clone(),
            channel: c.name.clone(),
            ts: Some(c.ts),
        },
    );
    wire(&msg).map(|_| msg)
}

#[cfg(test)]
mod tests;
