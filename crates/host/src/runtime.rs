//! Tokio runtime driving one IRC `Server` (the mesh `Node` plus client connections): actor task,
//! link and client tasks, timers, dialer and wall/monotonic time.
//!
//! - One **actor** task owns the [`Server`] (and through it the node) exclusively. Everything
//!   reaches it as a [`Command`] over one mpsc channel; it feeds the server and carries out the
//!   server's outputs.
//! - One **link task** per connection reads bytes into the actor and writes the actor's `Send`
//!   data out. A link ends when the peer closes, on an I/O error, when a write stalls for
//!   [`LinkLimits::write_timeout`] (`ping_freq`), when the node emits `Close` (queued data is flushed for at most
//!   [`CLOSE_FLUSH_TIMEOUT`]), when its write queue overflows [`LinkLimits::max_queued_bytes`] (the link
//!   is aborted without flushing: a peer that does not read must not grow our memory; "Max SendQ exceeded"), when
//!   test control drops it (`POST /links/drop`, aborted the same way), or on shutdown (after the node's goodbye,
//!   `Input::Shutdown`, had [`SHUTDOWN_FLUSH`] to go out). The reason is logged with `link down` (and traced,
//!   `crate::trace`).
//! - **Link accounting**: the node sees exactly one `LinkUp` and exactly one `LinkDown` per link.
//!   The actor feeds `LinkDown` when it drops its entry for the link: on the link task's report,
//!   on write-queue overflow (the task's later report is then ignored), or for every link still
//!   open when the actor stops.
//! - **Clients**: each client listener (TLS and/or plaintext) admits connections at accept, before any TLS
//!   handshake (`runtime/client.rs`): [`ClientLimits`] caps them overall, per IP address (IPv6: per /64) and per
//!   IPv6 /48, caps TLS handshakes in progress, and IRCu's IP registry throttles fast reconnects. Each connection gets a [`ConnId`] from one counter per runtime (monotonic, never
//!   reused) and one **client task** that feeds bytes in and writes the server's `ClientSend`
//!   data out. The same accounting as for links holds: the server sees one `ClientOpen` and one
//!   `ClientClosed` per connection (`ClientSendqExceeded` instead for a SendQ overflow). The send
//!   queue (SendQ) is bounded by the client's class (`Server::client_sendq`, `[[class]] sendq`):
//!   overflowing it drops the client without flushing and its session quits "Max sendQ exceeded"
//!   (IRCu `dead_link`). `ClientClose` flushes what was queued (at most `write_timeout`), then
//!   closes. `ClientReadGate` (the flood throttle) pauses or resumes reading a client
//!   ([`LinkCtl::PauseRead`]); a paused socket is still watched for its peer closing (Linux:
//!   read-closed readiness), and client sockets get `TCP_USER_TIMEOUT`
//!   ([`ClientLimits::tcp_user_timeout`]). After a thaw or an adoption the actor pauses again
//!   every connection the server says is throttled. On shutdown each client gets a final `ERROR`
//!   line after a short flush. The client tasks live in `runtime/client.rs`.
//! - **SASL**: an `AuthRequest` runs as a task on the [`AuthBackend`]; its answer comes back as
//!   [`Command::AuthDone`] and is fed as `ServerInput::AuthResult`. A connection has at most one
//!   such task. `AuthCancel` (the client aborted) and the connection going away abort the task,
//!   dropping the backend future; a cancelled request is answered at once with a `Failure` the
//!   connection ignores, which lets it start a new exchange.
//! - **Lookups and WEBIRC** (`crate::lookup`, `crate::auth::WebircAuth`): a `LookupRequest` starts one task per
//!   lookup (DNS, ident) on the [`LookupBackend`]; each answer comes back as [`Command::LookupDone`] and is fed as
//!   `ServerInput::LookupResult`. `LookupCancel` and the connection going away abort them. A `WebircRequest` runs on
//!   [`WebircAuth`] (argon2 off the actor) and comes back as [`Command::WebircDone`]; an `OperRequest` likewise on
//!   [`OperAuth`] as [`Command::OperDone`].
//! - **Timers** live in the actor ([`Timers`]): one deadline per [`ServerTimer`], so a newer
//!   `SetTimer`/`SetSweep` for the same timer replaces the older one and the replaced one never
//!   fires.
//! - **Time**: `wall_ms` is the system clock plus a test-control offset; `mono_ns` counts from
//!   the runtime's start `Instant` (an adopted runtime continues its predecessor's count,
//!   [`Clock::with_origin`]).
//! - **Hot reload** (`docs/design/hot-reload.md`, `runtime/handover.rs`): [`Runtime::freeze`]
//!   pauses the acceptors and parks every link and client task ([`LinkCtl::Park`]: it stops
//!   reading, stops at a write boundary and hands its connection back); [`Frozen::thaw`] resumes
//!   them, [`Frozen::export`] turns them into a [`crate::handover::HandoverState`] plus the
//!   connections' transport handles, and [`Runtime::adopt`] starts a runtime from those.
//! - **Dialer**: the server dials exactly its `[[peer]]` entries ([`Setup::peers`], IRCu's `Connect` blocks) that
//!   are link neighbours in the effective network (`NetworkConfig::dial_plan`), at the member's address from the
//!   network config when it has one, else at the `[[peer]]` address (resolved at each dial, so a DNS name may
//!   change). It redials with [`Backoff`](dialer::Backoff) (200 ms doubling to 2,000 ms; reset only after a link
//!   stayed up longer than [`STABLE_LINK`]) and skips a dial while a link to the peer is up (the peer dialled us),
//!   as IRCu's autoconnect skips a server that is already linked. The other side accepts, admitting
//!   connections by source address before their handshake (`runtime/admission.rs`: at most
//!   [`MAX_PENDING_HANDSHAKES`] from known member addresses, a small budget for unknown ones), and drops
//!   unauthenticated ones on shutdown. If both ends list each other and their dials cross, each end keeps the link the lower `ServerId`
//!   dialled and closes the other ("duplicate link"); two links of the same direction (a redial while the old link
//!   is not yet known dead) are both kept, as before. `REHASH` replaces the peers ([`Runtime::set_peers`]): new
//!   peers are dialled at once, removed ones are no longer redialled, and links that are up stay until they drop.
//! - **Network changes**: the network starts as `network.toml` says and
//!   follows the node's effective network from then on. On `Output::NetworkChanged` (also after
//!   a restart, once the node has replayed the applied config) the actor hands the new member
//!   set to the transport ([`Transport::set_network`]: the TLS pins) and publishes it to the
//!   acceptor and the dial supervisor over a `watch` channel. The acceptor checks each new
//!   connection against the current network; the supervisor starts a dial loop for every new
//!   dial target (of the network and the peers), and a dial loop whose peer is no longer a target (or changed
//!   address) stops redialling. Links to removed members are closed by the node itself.
//!   `POST /network-config` reaches the node as `Input::ProposeNetworkConfig` through
//!   [`RuntimeHandle::propose_network_within`].
//! - **Failure**: any runtime task ending before shutdown (e.g. an actor panic) is reported by
//!   [`Runtime::failed`].
//! - `LinkId`s and host `RequestId`s are assigned by the actor from counters starting at 1.
//!   Host request ids keep the high bit clear ([`ircu3_irc::server::SERVER_REQUEST_BIT`]): ids with
//!   it set belong to the server, which consumes their answers.
//!
//! Where things live: this file holds the shared types (limits, [`Command`], the actor's state), [`Setup`] and
//! [`Runtime`] (start, assembly, shutdown). `runtime/actor.rs` is the actor's loop and output handling,
//! `runtime/tasks.rs` its SASL, lookup, WEBIRC and OPER tasks, `runtime/handle.rs` the [`RuntimeHandle`],
//! `runtime/link.rs` the mesh link tasks and acceptor, `runtime/admission.rs` the mesh acceptor's admission, `runtime/dialer.rs` the dialer and [`Backoff`](dialer::Backoff),
//! `runtime/transport.rs` the [`Transport`] trait, `runtime/clock.rs` [`Clock`] and [`Timers`],
//! `runtime/client.rs` the client listeners and tasks, `runtime/pump.rs` the byte pumps, `runtime/stream.rs`
//! [`ConnStream`], `runtime/handover.rs` freeze, export and adopt (hot reload) and `runtime/p10.rs` the P10 border's
//! links (`[[p10_link]]`: dial, accept, TLS, framing; the protocol is the server's).

use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize};
use std::time::Duration;

use ircu3_core::ids::{Incarnation, OriginId, ServerId};
use ircu3_core::netconfig::{ChainEntry, NetConfig};
use ircu3_irc::config::ServerConfig;
use ircu3_irc::lookup::{LookupRequest, LookupResult, WebircRequest, WebircResult};
use ircu3_irc::oper::{OperRequest, OperResult};
use ircu3_irc::sasl::{AuthRequest, AuthResult};
use ircu3_irc::server::{ClientInfo, ConnId, PeerInfo, Server, ServerTimer, is_server_request};
use ircu3_node::config::{NetworkConfig, NodeConfig, Peer};
use ircu3_node::io::{AuditPage, ExpectHead, InjectOp, LinkId, NodeSnapshot, RequestId};
#[cfg(test)]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tokio::task::{AbortHandle, JoinError, JoinHandle, JoinSet};
use tokio::time::Instant;
use tracing::{info, warn};

use crate::auth::{AuthBackend, NoSasl, OperAuth, WebircAuth};
use crate::handover::state::{LastUpgrade, RuntimeCounters};
use crate::lookup::{LookupBackend, NoLookup};
#[cfg(feature = "test-control")]
use crate::trace::{ConnTrace, LinkTracer, TraceSettings, TraceSwitch};

/// Without `test-control` nothing is traced: a stand-in for `crate::trace::ConnTrace`.
#[cfg(not(feature = "test-control"))]
#[derive(Debug, Clone)]
struct ConnTrace;

#[cfg(not(feature = "test-control"))]
impl ConnTrace {
    fn connect(&self, _: Option<&str>, _: &ConnEnds, _: Option<&str>) {}
    fn handshake(&self, _: &str, _: &ConnEnds, _: Option<&TlsInfo>, _: Duration) {}
    fn handshake_failed(&self, _: Option<&str>, _: &ConnEnds, _: &str, _: &str, _: Duration) {}
}

mod actor;
mod admission;
mod client;
mod clock;
mod dialer;
mod handle;
mod handover;
mod link;
mod p10;
mod pump;
mod stream;
mod tasks;
mod transport;

#[cfg(test)]
pub(crate) use client::test_client;
pub use client::{ClientLimits, ClientListener, DEFAULT_TCP_USER_TIMEOUT};
use client::{ClientShared, client_accept_loop};
pub use clock::{Clock, Timers, hydra_seed, unix_ms};
use dialer::{DialBook, dial_supervisor};
#[cfg(feature = "test-control")]
pub use handle::{DroppedLink, REASON_DROPPED};
pub use handle::{InjectOutcome, NetworkHead, RuntimeHandle, RuntimeStopped};
#[allow(unused_imports)]
pub use handover::{AdoptError, AdoptOptions, ExportError, FreezeError, Frozen, Handles};
use link::{accept_loop, accept_unless_paused, pump_link, read_failed, run_link, write_failed};
use p10::{P10Actor, P10Command, P10Ctx, P10Status, p10_accept_loop, p10_dial_loop};
pub use p10::{P10Gate, P10Setup};
use pump::{Guard, LinkCtl, Parked, PumpState};
pub use stream::ConnStream;
pub use transport::{Authenticated, BoxFuture, ConnEnds, ConnSide, TlsInfo, Transport};
#[cfg(test)]
pub use transport::{BoxedStream, PlainTcp};

/// First redial delay.
pub const BACKOFF_INITIAL: Duration = Duration::from_millis(200);
/// Redial delay cap.
pub const BACKOFF_MAX: Duration = Duration::from_millis(2_000);
/// A link that stayed up longer than this resets the redial backoff.
pub const STABLE_LINK: Duration = Duration::from_secs(2);
/// Upper bound for dialling plus transport authentication.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a mesh link the node closed may take to flush what was queued.
pub const CLOSE_FLUSH_TIMEOUT: Duration = Duration::from_secs(10);
/// A single write to a P10 link taking longer kills the link.
pub const P10_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the links get at shutdown to carry the node's goodbye (`Frame::Bye`) before they are dropped.
pub const SHUTDOWN_FLUSH: Duration = Duration::from_millis(500);
/// Upper bound for transport authentication of an accepted connection.
const ACCEPT_TIMEOUT: Duration = Duration::from_secs(5);
/// Accepted mesh connections from known member addresses allowed to be authenticating at once; further ones are
/// dropped (`runtime/admission.rs`).
pub const MAX_PENDING_HANDSHAKES: usize = 64;
/// Commands queued towards the actor before link readers wait (backpressure).
const COMMAND_QUEUE: usize = 1024;
/// Probe dial requests queued for the dial loops (a slow loop misses older ones; the node asks again).
const PROBE_QUEUE: usize = 64;
const READ_BUF: usize = 64 * 1024;
/// Close reason of a client whose send queue overflowed: its session quits with it (IRCu
/// `dead_link`, `send.c` 241-246; `ServerInput::ClientSendqExceeded`).
use ircu3_irc::flood::REASON_MAX_SENDQ;

/// Per-link write limits (IRCu's SendQ for server links).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkLimits {
    /// Bytes queued for a link but not yet written; exceeding it kills the link ("Max SendQ exceeded").
    pub max_queued_bytes: usize,
    /// A single write taking longer kills the link: `ping_freq` ([`LinkLimits::for_ping_freq`]), so a peer that
    /// stops reading for a while is not dropped before the Ping timeout would drop a silent one; a longer stall
    /// ends at `max_queued_bytes`.
    pub write_timeout: Duration,
}

impl LinkLimits {
    /// The defaults with a write timeout of `ping_freq_ms`.
    pub fn for_ping_freq(ping_freq_ms: u64) -> LinkLimits {
        LinkLimits {
            write_timeout: Duration::from_millis(ping_freq_ms),
            ..LinkLimits::default()
        }
    }
}

impl Default for LinkLimits {
    fn default() -> Self {
        LinkLimits {
            // 64 frames of the 1 MiB maximum frame size.
            max_queued_bytes: 64 << 20,
            write_timeout: Duration::from_millis(ircu3_node::config::DEFAULT_PING_FREQ_MS),
        }
    }
}

/// A host [`RequestId`] from the actor's counter. The server owns ids with the high bit set, so a
/// host id must never have it.
fn host_request(n: u64) -> RequestId {
    let request = RequestId(n);
    assert!(
        !is_server_request(request),
        "host request id {n} collides with the server's id space"
    );
    request
}

/// Counts of `LinkUp` / `LinkDown` inputs fed to the node.
#[derive(Debug, Default)]
struct LinkCounts {
    up: AtomicU64,
    down: AtomicU64,
}

/// What a link or client task hands the actor when it registers.
struct LinkPorts {
    writer: mpsc::UnboundedSender<Vec<u8>>,
    /// Bytes handed to `writer` and not yet written; shared with the task.
    queued: Arc<AtomicUsize>,
    ctl: mpsc::UnboundedSender<LinkCtl>,
}

/// The task's ends of a connection's channels.
struct TaskEnds {
    outgoing: mpsc::UnboundedReceiver<Vec<u8>>,
    ctl: mpsc::UnboundedReceiver<LinkCtl>,
    queued: Arc<AtomicUsize>,
}

impl TaskEnds {
    /// What a pump starts from: `stream`, with `unsent` to write first and `unread` to hand to
    /// the actor first.
    fn pump(
        self,
        stream: ConnStream,
        unsent: Vec<u8>,
        unread: Vec<u8>,
        guard: Option<Guard>,
    ) -> PumpState {
        PumpState {
            stream,
            unsent,
            unread,
            outgoing: self.outgoing,
            ctl: self.ctl,
            queued: self.queued,
            guard,
        }
    }
}

/// The channels of a new connection: the actor's ends and the task's. `queued` bytes (to be
/// written before anything the actor queues) count as queued already.
fn channels(queued: usize) -> (LinkPorts, TaskEnds) {
    let (writer, outgoing) = mpsc::unbounded_channel();
    let (ctl, ctl_rx) = mpsc::unbounded_channel();
    let queued = Arc::new(AtomicUsize::new(queued));
    let ports = LinkPorts {
        writer,
        queued: queued.clone(),
        ctl,
    };
    let ends = TaskEnds {
        outgoing,
        ctl: ctl_rx,
        queued,
    };
    (ports, ends)
}

/// Messages into the actor.
enum Command {
    LinkUp {
        peer: ServerId,
        ends: ConnEnds,
        ports: LinkPorts,
        reply: oneshot::Sender<LinkId>,
    },
    /// Park every connection and stop (hot reload): see [`Runtime::freeze`].
    Freeze {
        deadline: Instant,
        reply: oneshot::Sender<Result<(), FreezeError>>,
    },
    /// Whether a mesh link to `peer` is up (not closing): a dial loop does not dial a peer already linked.
    Linked {
        peer: ServerId,
        reply: oneshot::Sender<bool>,
    },
    /// A dial loop's dial of `peer` failed at `step` (`Input::DialFailed`).
    DialFailed {
        peer: ServerId,
        step: ircu3_node::frame::DialStep,
        error: String,
    },
    /// A dial loop dialled `peer` successfully, or stopped dialling it (`Input::DialCleared`).
    DialCleared {
        peer: ServerId,
    },
    /// Shutdown: the node says goodbye on every link (`Input::Shutdown`), and every link flushes and closes.
    Goodbye {
        reply: oneshot::Sender<()>,
    },
    LinkDown {
        link: LinkId,
        /// Why the link task ended (`eof`, `read error: …`, `write stalled`, …).
        reason: String,
    },
    /// Test control: closes the links to `peer` (every link if `None`) without flushing; the
    /// dialling side redials them.
    #[cfg(feature = "test-control")]
    DropLinks {
        peer: Option<String>,
        reply: oneshot::Sender<Vec<DroppedLink>>,
    },
    Bytes {
        link: LinkId,
        data: Vec<u8>,
    },
    /// A client connection from `ip` was accepted: IRCu's IP registry admits it (`true`) or refuses it as throttled.
    /// An admitted connection is followed by `ClientUp` or `ClientAbandoned`.
    ClientAdmit {
        conn: ConnId,
        ip: std::net::IpAddr,
        reply: oneshot::Sender<bool>,
    },
    /// An admitted client connection ended before `ClientUp` (its TLS handshake failed or timed out).
    ClientAbandoned {
        conn: ConnId,
    },
    ClientUp {
        conn: ConnId,
        peer: PeerInfo,
        ports: LinkPorts,
        /// A WebSocket connection: the actor frames and unframes its bytes (`crate::ws`).
        ws: Option<crate::ws::Mode>,
    },
    ClientBytes {
        conn: ConnId,
        data: Vec<u8>,
    },
    ClientDown {
        conn: ConnId,
    },
    AuthDone {
        conn: ConnId,
        attempt: u64,
        result: AuthResult,
    },
    LookupDone {
        conn: ConnId,
        attempt: u64,
        result: LookupResult,
    },
    WebircDone {
        conn: ConnId,
        attempt: u64,
        result: WebircResult,
    },
    OperDone {
        conn: ConnId,
        attempt: u64,
        result: OperResult,
    },
    /// The policy backend's answer to a service member's account lookup (`ServerOutput::AccountLookup`).
    AccountLookupDone {
        id: u64,
        result: ircu3_irc::remote::AccountLookupResult,
    },
    Clients {
        reply: oneshot::Sender<Vec<ClientInfo>>,
    },
    /// The server's `LUSERS` counts (local clients and links among them), for the metrics endpoint.
    Lusers {
        reply: oneshot::Sender<ircu3_irc::conn::Lusers>,
    },
    Inject {
        op: InjectOp,
        reply: oneshot::Sender<InjectOutcome>,
        created: oneshot::Sender<(OriginId, u64)>,
    },
    /// `Input::ProposeNetworkConfig`; answered like an injection.
    ProposeNetwork {
        config: Box<NetConfig>,
        signature: Vec<u8>,
        expect_head: Option<ExpectHead>,
        reply: oneshot::Sender<InjectOutcome>,
        created: oneshot::Sender<(OriginId, u64)>,
    },
    Snapshot {
        reply: oneshot::Sender<NodeSnapshot>,
    },
    /// The node's summary and overview (`/summary`, `/metrics`), built from its state in place; with `lists`, the
    /// summary carries the user and channel lists.
    Overview {
        lists: bool,
        reply: oneshot::Sender<ircu3_node::summary::Overview>,
    },
    /// An admin API lookup (`crate::admin::lookup`), answered from the state in place.
    Lookup {
        query: crate::admin::lookup::Lookup,
        reply: oneshot::Sender<crate::admin::lookup::LookupAnswer>,
    },
    /// The node's signed network config chain (`State::network_chain`): for a joiner bootstrapping from this node
    /// (`crate::bootstrap`) and the seed-mode cache.
    NetworkChain {
        reply: oneshot::Sender<Vec<ChainEntry>>,
    },
    /// The applied network config (`State::network`) and the id of its chain head, read in one step; `None` before
    /// any config was signed.
    NetworkHead {
        reply: oneshot::Sender<Option<NetworkHead>>,
    },
    Audit {
        since: u64,
        reply: oneshot::Sender<AuditPage>,
    },
    /// A P10 link of the border (`runtime/p10.rs`).
    P10(P10Command),
    /// The client-facing settings reloaded for an operator's `REHASH` (`ServerInput::Reconfigure`).
    Reconfigure {
        cfg: Box<ServerConfig>,
        motd_only: bool,
    },
    /// Test hook: makes the actor panic.
    #[cfg(test)]
    Panic,
}

impl std::fmt::Debug for Command {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Command::LinkUp { peer, .. } => write!(f, "LinkUp({})", peer.0),
            Command::Linked { peer, .. } => write!(f, "Linked({})", peer.0),
            Command::DialFailed { peer, step, error } => {
                write!(f, "DialFailed({}, {step}: {error})", peer.0)
            }
            Command::DialCleared { peer } => write!(f, "DialCleared({})", peer.0),
            Command::Goodbye { .. } => write!(f, "Goodbye"),
            Command::LinkDown { link, reason } => write!(f, "LinkDown({}, {reason})", link.0),
            #[cfg(feature = "test-control")]
            Command::DropLinks { peer, .. } => write!(f, "DropLinks({peer:?})"),
            Command::Bytes { link, data } => write!(f, "Bytes({}, {})", link.0, data.len()),
            Command::Inject { op, .. } => write!(f, "Inject({op:?})"),
            Command::ProposeNetwork { config, .. } => {
                write!(f, "ProposeNetwork(v{})", config.version)
            }
            Command::Snapshot { .. } => write!(f, "Snapshot"),
            Command::Overview { lists, .. } => write!(f, "Overview(lists: {lists})"),
            // The query may name a user; keep it out of logs.
            Command::Lookup { .. } => write!(f, "Lookup"),
            Command::NetworkChain { .. } => write!(f, "NetworkChain"),
            Command::NetworkHead { .. } => write!(f, "NetworkHead"),
            Command::Audit { since, .. } => write!(f, "Audit({since})"),
            Command::Reconfigure { motd_only, .. } => {
                write!(f, "Reconfigure(motd_only={motd_only})")
            }
            Command::ClientAdmit { conn, ip, .. } => write!(f, "ClientAdmit({}, {ip})", conn.0),
            Command::ClientAbandoned { conn } => write!(f, "ClientAbandoned({})", conn.0),
            Command::ClientUp { conn, peer, ws, .. } => {
                write!(
                    f,
                    "ClientUp({}, {}, tls={}, ws={ws:?})",
                    conn.0, peer.ip, peer.tls
                )
            }
            Command::ClientBytes { conn, data } => {
                write!(f, "ClientBytes({}, {})", conn.0, data.len())
            }
            Command::ClientDown { conn } => write!(f, "ClientDown({})", conn.0),
            // The result names the account; keep it out of logs.
            Command::AuthDone { conn, attempt, .. } => {
                write!(f, "AuthDone({}, {attempt})", conn.0)
            }
            Command::LookupDone { conn, attempt, .. } => {
                write!(f, "LookupDone({}, {attempt})", conn.0)
            }
            Command::WebircDone { conn, attempt, .. } => {
                write!(f, "WebircDone({}, {attempt})", conn.0)
            }
            Command::OperDone { conn, attempt, .. } => {
                write!(f, "OperDone({}, {attempt})", conn.0)
            }
            Command::AccountLookupDone { id, .. } => write!(f, "AccountLookupDone({id})"),
            Command::Clients { .. } => write!(f, "Clients"),
            Command::Lusers { .. } => write!(f, "Lusers"),
            Command::Freeze { .. } => write!(f, "Freeze"),
            Command::P10(c) => write!(f, "{c:?}"),
            #[cfg(test)]
            Command::Panic => write!(f, "Panic"),
        }
    }
}

/// The actor's view of one connection (link or client) the server knows about.
struct LinkEntry {
    /// `None` once the node closed the link; the entry stays until the link task ends.
    writer: Option<mpsc::UnboundedSender<Vec<u8>>>,
    queued: Arc<AtomicUsize>,
    ctl: Option<mpsc::UnboundedSender<LinkCtl>>,
    /// The connection while its task is parked (frozen runtime): data for it goes to
    /// `Parked::unsent`.
    parked: Option<Parked>,
    /// A client's SendQ allowance after a net merge's burst ([`LinkEntry::enqueue_client`]).
    burst_grace: bool,
    /// A WebSocket client's framing state (survives a hot reload: `ClientRecord::ws`).
    ws: Option<crate::ws::Codec>,
}

/// The actor's view of one mesh link.
struct MeshLink {
    io: LinkEntry,
    peer: ServerId,
    /// Why the actor closed the link, once it did; reported as the reason it went down.
    closing: Option<String>,
    /// Which side opened the connection, and the peer's address.
    ends: ConnEnds,
}

/// An auth request in flight.
struct AuthInflight {
    attempt: u64,
    /// Kept to run it again after a handover.
    request: AuthRequest,
    /// `None` while frozen (it runs once the runtime resumes).
    task: Option<AbortHandle>,
}

/// The DNS/ident lookups of one connection in flight.
struct LookupInflight {
    attempt: u64,
    /// Kept to run them again after a handover.
    request: LookupRequest,
    /// Answers still due (one per kind asked for).
    remaining: u8,
    /// Empty while frozen (they run once the runtime resumes).
    tasks: Vec<AbortHandle>,
}

/// A `WEBIRC` check in flight.
struct WebircInflight {
    attempt: u64,
    /// Kept to run it again after a handover.
    request: WebircRequest,
    /// `None` while frozen.
    task: Option<AbortHandle>,
}

/// An `OPER` password check in flight.
struct OperInflight {
    attempt: u64,
    /// Kept to run it again after a handover.
    request: OperRequest,
    /// `None` while frozen.
    task: Option<AbortHandle>,
}

/// An injection waiting for the node's final word.
struct PendingInject {
    reply: oneshot::Sender<InjectOutcome>,
    created: Option<oneshot::Sender<(OriginId, u64)>>,
}

/// The single owner of the `Server` (and through it of the `Node`).
struct Actor {
    server: Server,
    clock: Clock,
    limits: LinkLimits,
    links: BTreeMap<LinkId, MeshLink>,
    counts: Arc<LinkCounts>,
    next_link: u64,
    next_request: u64,
    pending: BTreeMap<RequestId, PendingInject>,
    client_limits: ClientLimits,
    clients: BTreeMap<ConnId, LinkEntry>,
    auth: Arc<dyn AuthBackend>,
    /// For auth tasks to answer; weak so the actor does not keep its own channel open.
    cmd: mpsc::WeakSender<Command>,
    /// Auth requests in flight; aborted when the actor stops.
    auth_tasks: JoinSet<()>,
    /// The auth request in flight per connection (at most one: `ircu3_irc::sasl`), to cancel it.
    auth_inflight: BTreeMap<ConnId, AuthInflight>,
    lookup: Arc<dyn LookupBackend>,
    webirc: Arc<WebircAuth>,
    /// DNS/ident tasks per connection (run in `auth_tasks`), to cancel them.
    lookup_inflight: BTreeMap<ConnId, LookupInflight>,
    /// The `WEBIRC` check in flight per connection.
    webirc_inflight: BTreeMap<ConnId, WebircInflight>,
    /// Operators' REHASH, RESTART and DIE, for the main loop (`Runtime::take_controls`).
    controls: mpsc::UnboundedSender<OperControl>,
    /// `OPER` password checks (argon2 off the actor).
    oper: OperAuth,
    /// The `OPER` check in flight per connection.
    oper_inflight: BTreeMap<ConnId, OperInflight>,
    transport: Arc<dyn Transport>,
    /// The effective network, for the acceptor and the dial supervisor.
    network: watch::Sender<NetworkConfig>,
    /// For connection tasks the actor starts itself (resumed after a freeze, adopted).
    shutdown: watch::Receiver<bool>,
    /// Connection tasks the actor started itself.
    resumed: JoinSet<()>,
    /// Frozen: auth requests are recorded, not run.
    frozen: bool,
    /// The border's P10 links (`runtime/p10.rs`).
    p10: P10Actor,
    /// The node's probe dials (`Output::ProbeDial`), for the dial loops (`runtime/dialer.rs`).
    probes: broadcast::Sender<ServerId>,
    #[cfg(feature = "test-control")]
    tracer: LinkTracer,
}

/// How the actor's loop ended.
enum ActorExit {
    Stopped,
    /// Every connection is parked; the actor and its state wait to be thawed or exported.
    Frozen(Box<FrozenActor>),
}

/// A frozen actor with its timers and command queue.
struct FrozenActor {
    actor: Actor,
    timers: Timers<ServerTimer>,
    rx: mpsc::Receiver<Command>,
}

/// Resolves once shutdown is requested or the `Runtime` is gone.
async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    let _ = rx.wait_for(|&stop| stop).await;
}

/// Why a runtime stopped on its own.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct RuntimeFailure(pub String);

impl RuntimeFailure {
    fn from_join(result: Result<(), JoinError>) -> RuntimeFailure {
        match result {
            Ok(()) => RuntimeFailure("a runtime task stopped unexpectedly".into()),
            Err(e) if e.is_panic() => {
                let payload = e.into_panic();
                let msg = payload
                    .downcast_ref::<&str>()
                    .map(|s| (*s).to_string())
                    .or_else(|| payload.downcast_ref::<String>().cloned())
                    .unwrap_or_else(|| "non-string panic payload".into());
                RuntimeFailure(format!("runtime task panicked: {msg}"))
            }
            Err(e) => RuntimeFailure(format!("runtime task failed: {e}")),
        }
    }
}

/// Everything a [`Runtime`] starts from.
pub struct Setup {
    pub node: NodeConfig,
    /// Bound mesh listener.
    pub mesh_listener: TcpListener,
    pub transport: Arc<dyn Transport>,
    pub limits: LinkLimits,
    /// Client-facing settings of the server.
    pub server: ServerConfig,
    pub auth: Arc<dyn AuthBackend>,
    /// DNS and ident lookups (`server.lookup` says which the server asks for); none by default.
    pub lookup: Arc<dyn LookupBackend>,
    /// `[[webirc]]` blocks; none by default (every `WEBIRC` is refused).
    pub webirc: Arc<WebircAuth>,
    /// Bound client listeners; none hosts no clients.
    pub client_listeners: Vec<ClientListener>,
    /// `websocket_allowed_origins`: the `Origin`s a WebSocket upgrade may carry; empty (the default) allows any.
    pub websocket_allowed_origins: Vec<String>,
    pub client_limits: ClientLimits,
    /// Hand every client TLS connection to the kernel at the end of its handshake (kTLS; `[upgrade] enabled`).
    /// Mesh connections follow their transport (`TlsTransport::with_ktls`).
    pub ktls: bool,
    /// Mesh frame tracing at start (`crate::trace`).
    #[cfg(feature = "test-control")]
    pub trace: TraceSettings,
    /// The members this server dials (`[[peer]]`; [`Runtime::set_peers`] changes them). [`Setup::new`] leaves it
    /// empty, except in unit tests, where it is the lower-id rule (`lower_id_peers`) the tests' networks assume.
    pub peers: Vec<Peer>,
    /// The border's P10 links (`[[p10_link]]`, `p10_listen`; `runtime/p10.rs`); none by default.
    pub p10: P10Setup,
}

impl Setup {
    /// A setup with default limits, no client listeners and no SASL accounts. The client-facing
    /// server name is the member's (`netconfig::client_server_name`).
    pub fn new(
        node: NodeConfig,
        mesh_listener: TcpListener,
        transport: Arc<dyn Transport>,
    ) -> Setup {
        let peers = if cfg!(test) {
            ircu3_node::config::lower_id_peers(node.server_id, &node.network)
        } else {
            Vec::new()
        };
        let limits = LinkLimits::for_ping_freq(node.ping_freq_ms);
        let server = ServerConfig::new(
            &ircu3_core::netconfig::client_server_name(&node.server_name, &node.network.name),
            &node.network.name,
        );
        Setup {
            node,
            mesh_listener,
            transport,
            limits,
            server,
            auth: Arc::new(NoSasl),
            lookup: Arc::new(NoLookup),
            webirc: Arc::new(WebircAuth::new(Vec::new())),
            client_listeners: Vec::new(),
            websocket_allowed_origins: Vec::new(),
            client_limits: ClientLimits::default(),
            ktls: false,
            #[cfg(feature = "test-control")]
            trace: TraceSettings::default(),
            peers,
            p10: P10Setup::default(),
        }
    }
}

/// A running node: actor, acceptors and dialers.
pub struct Runtime {
    handle: RuntimeHandle,
    local_addr: SocketAddr,
    client_addrs: Vec<SocketAddr>,
    incarnation: Incarnation,
    shutdown: watch::Sender<bool>,
    /// Acceptors leave new connections in the backlog while set (frozen).
    paused: watch::Sender<bool>,
    /// The actor task; `None` while frozen or once it ended.
    actor: Option<JoinHandle<ActorExit>>,
    /// Acceptors and the dial supervisor.
    tasks: JoinSet<()>,
    /// The listeners (the acceptors hold clones), handed over by an export.
    mesh_listener: Arc<TcpListener>,
    client_listeners: Vec<(Arc<TcpListener>, bool)>,
    /// Source of [`ConnId`]s, shared with the client acceptors.
    next_conn: Arc<AtomicU64>,
    /// The upgrade that started this runtime, if it was adopted.
    last_upgrade: Option<LastUpgrade>,
    /// Client TLS handshakes in progress.
    handshaking: Arc<AtomicUsize>,
    /// Operators' REHASH, RESTART and DIE ([`Runtime::take_controls`]).
    controls: mpsc::UnboundedReceiver<OperControl>,
    /// The members the dial supervisor dials ([`Runtime::set_peers`]).
    peers: watch::Sender<Vec<Peer>>,
    /// The `[[p10_link]]` entries the P10 dial loop and acceptor follow ([`Runtime::set_p10_links`]).
    p10_links: watch::Sender<Vec<crate::config::P10LinkConfig>>,
    /// `p10_listen` (the acceptor holds a clone), handed over by an export.
    p10_listener: Option<Arc<TcpListener>>,
    /// Its local address.
    p10_addr: Option<SocketAddr>,
}

/// What an operator asked of the process: `REHASH`, `RESTART`, `DIE`; the main loop acts on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperControl {
    /// Reload node.toml's client-facing settings (`motd_only`: the MOTD alone) and hand them to the server.
    Rehash { motd_only: bool },
    /// Restart: a hot-reload upgrade to this binary.
    Restart { by: String },
    /// Stop the process.
    Die { by: String },
}

/// What an adopted runtime carries on from its predecessor (defaults for a fresh start).
struct Carried {
    counters: RuntimeCounters,
    last_upgrade: Option<LastUpgrade>,
    /// Restored from a handed-over state (an upgrade or a rollback).
    adopted: bool,
}

impl Default for Carried {
    fn default() -> Carried {
        Carried {
            counters: RuntimeCounters {
                next_link: 1,
                next_request: 1,
                next_conn: 1,
                links_up: 0,
                links_down: 0,
                next_p10_link: 1,
            },
            last_upgrade: None,
            adopted: false,
        }
    }
}

/// What a runtime being assembled hands its preparation step: the actor before it runs, its
/// timers, the client acceptors' shared state, and the end signals of adopted links per peer
/// (for the dial supervisor).
struct Assembly<'a> {
    actor: &'a mut Actor,
    timers: &'a mut Timers<ServerTimer>,
    clients: &'a ClientShared,
    adopted_links: &'a mut BTreeMap<ServerId, oneshot::Receiver<()>>,
    /// The end signal of an adopted P10 link (the P10 dial loop waits for it).
    adopted_p10: &'a mut Option<oneshot::Receiver<()>>,
}

impl Runtime {
    /// Starts the node on an already bound mesh listener with default [`LinkLimits`] and no
    /// client listeners. Must be called within a tokio runtime.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn start(
        config: NodeConfig,
        listener: TcpListener,
        transport: Arc<dyn Transport>,
    ) -> io::Result<Runtime> {
        Runtime::launch(Setup::new(config, listener, transport))
    }

    /// Starts the node on an already bound mesh listener with no client listeners. Must be
    /// called within a tokio runtime.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn start_with(
        config: NodeConfig,
        listener: TcpListener,
        transport: Arc<dyn Transport>,
        limits: LinkLimits,
    ) -> io::Result<Runtime> {
        let mut setup = Setup::new(config, listener, transport);
        setup.limits = limits;
        Runtime::launch(setup)
    }

    /// Starts the server: actor, mesh acceptor and dialers, client acceptors. Must be called
    /// within a tokio runtime.
    pub fn launch(setup: Setup) -> io::Result<Runtime> {
        let clock = Clock::new();
        let incarnation = Incarnation(unix_ms());
        let (mut server, initial) = Server::new(
            setup.node.clone(),
            setup.server.clone(),
            incarnation,
            clock.now(),
        );
        server.set_hydra_seed(hydra_seed()?);
        Runtime::assemble(setup, server, clock, Carried::default(), |a| {
            a.actor.apply(initial, a.timers);
        })
    }

    /// Starts a runtime around `server` (new, or restored by an adoption): `prepare` sets the
    /// actor up before anything runs.
    fn assemble(
        setup: Setup,
        server: Server,
        clock: Clock,
        carried: Carried,
        prepare: impl FnOnce(Assembly<'_>),
    ) -> io::Result<Runtime> {
        let Setup {
            node: config,
            mesh_listener: listener,
            transport,
            limits,
            server: _,
            auth,
            lookup,
            webirc,
            client_listeners,
            websocket_allowed_origins,
            client_limits,
            ktls: setup_ktls,
            #[cfg(feature = "test-control")]
            trace,
            peers,
            p10: p10_setup,
        } = setup;
        #[cfg(feature = "test-control")]
        let trace = Arc::new(TraceSwitch::new(trace));
        #[cfg(feature = "test-control")]
        let tracer = LinkTracer::new(&config.server_name, trace.clone());
        #[cfg(feature = "test-control")]
        let conn_trace = tracer.conn();
        #[cfg(not(feature = "test-control"))]
        let conn_trace = ConnTrace;
        let local_addr = listener.local_addr()?;
        let client_addrs = client_listeners
            .iter()
            .map(|l| l.listener.local_addr())
            .collect::<io::Result<Vec<_>>>()?;
        let incarnation = server.node().origin().incarnation;
        let me = config.server_id;
        // The effective network: the start-up one, or the applied one a restored node carries.
        let effective = server.node().network().clone();
        if effective != config.network {
            transport.set_network(&effective);
        }
        let (network, network_rx) = watch::channel(effective);
        let (peers, peers_rx) = watch::channel(peers);
        let P10Setup {
            links: p10_links,
            listener: p10_listener,
            tls: p10_tls,
            backoff_initial: p10_backoff,
        } = p10_setup;
        let p10_addr = p10_listener
            .as_ref()
            .map(TcpListener::local_addr)
            .transpose()?;
        let (p10_links, p10_links_rx) = watch::channel(p10_links);
        let (p10_status, p10_status_rx) = watch::channel(P10Status {
            gate: P10Gate::NoBorder,
            up: false,
        });
        info!(
            server = %config.server_name,
            id = config.server_id.0,
            incarnation = incarnation.0,
            %local_addr,
            adopted = carried.adopted,
            "starting node"
        );

        let (tx, rx) = mpsc::channel(COMMAND_QUEUE);
        let counts = Arc::new(LinkCounts {
            up: AtomicU64::new(carried.counters.links_up),
            down: AtomicU64::new(carried.counters.links_down),
        });
        let (shutdown, shutdown_rx) = watch::channel(false);
        let (paused, paused_rx) = watch::channel(false);
        let (controls, controls_rx) = mpsc::unbounded_channel();
        let (probes, _) = broadcast::channel(PROBE_QUEUE);
        let mut actor = Actor {
            server,
            clock: clock.clone(),
            limits,
            links: BTreeMap::new(),
            counts: counts.clone(),
            next_link: carried.counters.next_link,
            next_request: carried.counters.next_request,
            pending: BTreeMap::new(),
            client_limits,
            clients: BTreeMap::new(),
            auth,
            cmd: tx.downgrade(),
            auth_tasks: JoinSet::new(),
            auth_inflight: BTreeMap::new(),
            lookup,
            webirc,
            lookup_inflight: BTreeMap::new(),
            webirc_inflight: BTreeMap::new(),
            controls,
            oper: OperAuth::default(),
            oper_inflight: BTreeMap::new(),
            transport: transport.clone(),
            network,
            shutdown: shutdown_rx.clone(),
            resumed: JoinSet::new(),
            frozen: false,
            p10: P10Actor {
                links: BTreeMap::new(),
                next: carried.counters.next_p10_link.max(1),
                status: p10_status,
                config: p10_links_rx.clone(),
                me: config.server_name.clone(),
                #[cfg(test)]
                tap: None,
            },
            probes: probes.clone(),
            #[cfg(feature = "test-control")]
            tracer,
        };
        let next_conn = Arc::new(AtomicU64::new(carried.counters.next_conn));
        let mut shared =
            ClientShared::new(tx.clone(), next_conn.clone(), client_limits, setup_ktls);
        shared.allowed_origins = Arc::new(websocket_allowed_origins);
        let handshaking = shared.handshaking.clone();
        let mut timers = Timers::default();
        let mut adopted_links = BTreeMap::new();
        let mut adopted_p10 = None;
        prepare(Assembly {
            actor: &mut actor,
            timers: &mut timers,
            clients: &shared,
            adopted_links: &mut adopted_links,
            adopted_p10: &mut adopted_p10,
        });
        actor.update_p10_gate();

        let actor = tokio::spawn(actor.run(timers, rx));
        let mut tasks = JoinSet::new();
        let mut kept = Vec::new();
        for (l, addr) in client_listeners.into_iter().zip(&client_addrs) {
            info!(
                client = %addr,
                tls = l.tls.is_some(),
                websocket = l.options.websocket,
                proxy = ?l.options.proxy,
                "client listener up"
            );
            let listener = Arc::new(l.listener);
            kept.push((listener.clone(), l.tls.is_some()));
            tasks.spawn(client_accept_loop(
                listener,
                l.tls,
                Arc::new(l.options),
                shared.clone(),
                shutdown_rx.clone(),
                paused_rx.clone(),
            ));
        }
        drop(shared);
        let mesh_listener = Arc::new(listener);
        let (known_tx, known_rx) = watch::channel(Arc::new(admission::literal_sources(
            me,
            &network_rx.borrow(),
            &peers_rx.borrow(),
        )));
        tasks.spawn(admission::source_resolver(
            me,
            network_rx.clone(),
            peers_rx.clone(),
            known_tx,
            shutdown_rx.clone(),
        ));
        tasks.spawn(accept_loop(
            mesh_listener.clone(),
            transport.clone(),
            me,
            network_rx.clone(),
            tx.clone(),
            limits,
            conn_trace.clone(),
            shutdown_rx.clone(),
            paused_rx.clone(),
            known_rx,
        ));
        let p10_ctx = P10Ctx {
            cmd: tx.clone(),
            tls: p10_tls,
            write_timeout: P10_WRITE_TIMEOUT,
            shutdown: shutdown_rx.clone(),
        };
        let p10_listener = p10_listener.map(Arc::new);
        if let Some(l) = &p10_listener {
            info!(p10 = ?p10_addr, "P10 listener up");
            tasks.spawn(p10_accept_loop(
                l.clone(),
                p10_ctx.clone(),
                p10_links_rx.clone(),
                p10_status_rx.clone(),
                paused_rx.clone(),
            ));
        }
        tasks.spawn(p10_dial_loop(
            p10_ctx,
            p10_links_rx,
            p10_status_rx,
            adopted_p10,
            p10_backoff,
        ));
        let dials = DialBook::default();
        tasks.spawn(dial_supervisor(
            transport,
            me,
            network_rx,
            peers_rx,
            tx.clone(),
            limits,
            conn_trace,
            shutdown_rx,
            adopted_links,
            probes,
            dials.clone(),
        ));
        Ok(Runtime {
            handle: RuntimeHandle {
                tx,
                clock,
                counts,
                dials,
                #[cfg(feature = "test-control")]
                trace,
            },
            local_addr,
            client_addrs,
            incarnation,
            shutdown,
            paused,
            actor: Some(actor),
            tasks,
            mesh_listener,
            client_listeners: kept,
            next_conn,
            last_upgrade: carried.last_upgrade,
            handshaking,
            controls: controls_rx,
            peers,
            p10_links,
            p10_listener,
            p10_addr,
        })
    }

    pub fn handle(&self) -> RuntimeHandle {
        self.handle.clone()
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Local addresses of the client listeners, in [`Setup::client_listeners`] order.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn client_addrs(&self) -> &[SocketAddr] {
        &self.client_addrs
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn incarnation(&self) -> Incarnation {
        self.incarnation
    }

    /// The upgrade that started this runtime, if it adopted a predecessor's state.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn last_upgrade(&self) -> Option<LastUpgrade> {
        self.last_upgrade
    }

    /// Resolves if a runtime task (actor, acceptor or dialer) ends before [`Runtime::shutdown`]
    /// is called, e.g. because it panicked. The node is unusable afterwards. Cancel-safe.
    pub async fn failed(&mut self) -> RuntimeFailure {
        let (actor, tasks) = (&mut self.actor, &mut self.tasks);
        let ended = tokio::select! {
            r = async {
                match actor.as_mut() {
                    Some(h) => h.await.map(|_| ()),
                    None => std::future::pending().await,
                }
            } => Some(r),
            r = async {
                match tasks.join_next().await {
                    Some(r) => r,
                    None => std::future::pending().await,
                }
            } => {
                // A task that ended cleanly may only have seen the actor go (its channel closes while the actor
                // unwinds): report the actor's panic, if that is what happened, rather than the task's end.
                if matches!(r, Ok(()))
                    && let Some(h) = actor.as_mut()
                    && let Ok(Err(e)) = tokio::time::timeout(Duration::from_millis(200), h).await
                {
                    *actor = None;
                    return RuntimeFailure::from_join(Err(e));
                }
                return RuntimeFailure::from_join(r);
            }
        };
        self.actor = None;
        RuntimeFailure::from_join(ended.unwrap_or(Ok(())))
    }

    /// Replaces the members this server dials (an operator's `REHASH` of `[[peer]]`): loops for new peers start
    /// at once, a removed peer is no longer redialled, and links that are up stay until they drop (or an operator
    /// `SQUIT`s them).
    pub fn set_peers(&self, peers: Vec<Peer>) {
        self.peers.send_if_modified(|current| {
            let changed = *current != peers;
            *current = peers;
            changed
        });
    }

    /// Replaces the `[[p10_link]]` entries (an operator's `REHASH`): the dial loop and the acceptor follow the new
    /// ones from their next dial or connection; a P10 link that is up stays until it drops.
    pub fn set_p10_links(&self, links: Vec<crate::config::P10LinkConfig>) {
        self.p10_links.send_if_modified(|current| {
            let changed = *current != links;
            *current = links;
            changed
        });
    }

    /// The local address of `p10_listen`, if bound.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn p10_addr(&self) -> Option<SocketAddr> {
        self.p10_addr
    }

    /// Where operators' requests (`REHASH`, `RESTART`, `DIE`) arrive, for the main loop; taken once (a second call
    /// gets a closed channel).
    pub fn take_controls(&mut self) -> mpsc::UnboundedReceiver<OperControl> {
        let (_, closed) = mpsc::unbounded_channel();
        std::mem::replace(&mut self.controls, closed)
    }

    /// Stops all tasks and closes every connection and the listener. The node first says goodbye on every mesh
    /// link (`Input::Shutdown`, so the neighbours split it off for their clients at once instead of after their
    /// stage 2 timer), and the links get [`SHUTDOWN_FLUSH`] to carry it.
    pub async fn shutdown(mut self) {
        let (reply, said) = oneshot::channel();
        if self
            .handle
            .tx
            .send(Command::Goodbye { reply })
            .await
            .is_ok()
        {
            let deadline = Instant::now() + SHUTDOWN_FLUSH;
            let _ = tokio::time::timeout_at(deadline, said).await;
            while Instant::now() < deadline {
                let (up, down) = self.handle.link_counts();
                if up <= down {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
        let _ = self.shutdown.send(true);
        if let Some(actor) = self.actor.take()
            && let Err(e) = actor.await
        {
            warn!(error = %e, "runtime actor failed");
        }
        while let Some(result) = self.tasks.join_next().await {
            if let Err(e) = result {
                warn!(error = %e, "runtime task failed");
            }
        }
        let (up, down) = self.handle.link_counts();
        info!(links_up = up, links_down = down, "node stopped");
    }
}

#[cfg(test)]
mod tests;
