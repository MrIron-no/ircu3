//! The border's P10 links (p10-border.md): dialling and accepting them, TLS with a pinned certificate
//! (`crate::tls::p10`), framing lines, the read/write pump, the SendQ, ping timeouts and redials. What is said on a
//! link is the server's (`ircu3_irc::p10link`, the border glue of): the actor feeds it `P10Input`s and carries
//! out its `P10Output`s, as it does for clients.
//!
//! - **Who links**: only the member the applied signed network config names as its P10 border
//!   (`NetConfig::p10.gateway`), and only while the node's link gate is open (`Node::p10_link_gate`: a hub confirms
//!   its lease, no handoff is pending) ([`P10Gate`]). Another node loads its
//!   `[[p10_link]]` entries and ignores them (logged). When the node stops being the border (a new config), every P10
//!   link is closed.
//! - **One link at a time** (a P10 tree must not get a loop, p10-border.md §2): the actor refuses a second
//!   connection while one is up, the dial loop dials only while none is up, and the acceptor drops connections
//!   meanwhile.
//! - **Dialling** ([`p10_dial_loop`]): the `autoconnect` entries in file order, each resolved at every dial, within
//!   [`CONNECT_TIMEOUT`] (TCP and TLS). After a round that linked nothing, or after a link ended, it waits a backoff
//!   ([`P10Backoff`]: from [`P10Setup::backoff_initial`] doubling up to the entry's `connect_freq`; reset only by a
//!   link that stayed up longer than [`P10_STABLE`]).
//! - **Accepting** ([`p10_accept_loop`], on `p10_listen`): the first entry whose `accept_from` holds the source
//!   address; TLS with its pin when the entry has TLS.
//! - **Lines** ([`P10Conn`]): the bytes are cut with `ircu3_p10::wire::Framer`; each line is cut at
//!   [`MAX_LINE_BODY`] (510) bytes, as ircu2's `server_dopacket` keeps a 512-byte line, decoded lossily as UTF-8, and
//!   fed as `P10Input::Line`. A `P10Output::Send` line is cut at the first CR or LF and at 510 bytes, and CR LF is
//!   appended.
//! - **SendQ**: more than the entry's `sendq` queued closes the link without flushing ("Max SendQ exceeded", IRCu's
//!   `dead_link`). **Ping timeout**: nothing received for twice `ping_freq` closes it ("Ping timeout"); sending the
//!   `PING`s that keep a quiet link alive is the server's.
//! - **Accounting** as for mesh links: the server sees one `LinkUp` (or `Adopted`) and one `LinkDown` per link.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use ircu3_core::state::State;
use ircu3_irc::p10link::{MAX_LINE_BODY, P10Input, P10LinkId, P10LinkInfo, P10Output};
use ircu3_irc::server::{ServerInput, ServerTimer};
use ircu3_p10::wire::Framer;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;
use tracing::{debug, info, warn};

use super::link::{read_failed, write_failed};
use super::pump::{self, LinkCtl, Parked, PumpState};
use super::{
    ACCEPT_TIMEOUT, Actor, CONNECT_TIMEOUT, Command, ConnEnds, ConnSide, ConnStream, LinkEntry,
    LinkPorts, READ_BUF, Timers, accept_unless_paused, channels, wait_shutdown,
};
use crate::config::P10LinkConfig;
use crate::tls::p10::P10Tls;

/// A link that stayed up longer than this resets the dial backoff (a peer refusing our `SERVER` drops us at once).
pub const P10_STABLE: Duration = Duration::from_secs(60);
/// Default [`P10Setup::backoff_initial`].
pub const P10_BACKOFF_INITIAL: Duration = Duration::from_secs(1);
/// Close reason of a link whose SendQ overflowed (IRCu's `dead_link`).
pub const REASON_P10_SENDQ: &str = "Max SendQ exceeded";
/// Close reason of a link that received nothing for twice its ping frequency.
pub const REASON_PING_TIMEOUT: &str = "Ping timeout";

/// What a runtime's P10 links start from.
pub struct P10Setup {
    /// `[[p10_link]]` (replaced by [`super::Runtime::set_p10_links`]).
    pub links: Vec<P10LinkConfig>,
    /// Bound `p10_listen`, if any.
    pub listener: Option<TcpListener>,
    /// Our TLS identity on P10 links; needed by every entry with `tls`.
    pub tls: Option<Arc<P10Tls>>,
    /// The first redial delay.
    pub backoff_initial: Duration,
}

impl Default for P10Setup {
    fn default() -> Self {
        P10Setup {
            links: Vec::new(),
            listener: None,
            tls: None,
            backoff_initial: P10_BACKOFF_INITIAL,
        }
    }
}

/// Whether this node may link to P10.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum P10Gate {
    /// The applied network config has no `p10` table (or names no member as border).
    NoBorder,
    /// Another member is the border.
    OtherBorder(String),
    /// This node is the border, but the node's link gate is closed (`Node::p10_link_gate`: no hub confirms its
    /// lease, or a handoff from the previous gateway is pending), with the gate's reason.
    Waiting(&'static str),
    Active,
}

/// [`P10Gate`] of the node `me` (its member name) under `state`.
pub fn p10_gate(state: &State, me: &str) -> P10Gate {
    let Some(border) = state.network.as_ref().and_then(|n| n.p10_gateway()) else {
        return P10Gate::NoBorder;
    };
    if border.name != me {
        return P10Gate::OtherBorder(border.name.clone());
    }
    P10Gate::Active
}

/// What the dial loop and the acceptor follow: the gate, and whether a P10 link is up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct P10Status {
    pub(super) gate: P10Gate,
    pub(super) up: bool,
}

/// Redial delays of the P10 dial loop: from `initial` doubling, at most `max` (the entry's `connect_freq`).
#[derive(Debug, Clone)]
pub struct P10Backoff {
    initial: Duration,
    next: Duration,
}

impl P10Backoff {
    pub fn new(initial: Duration) -> P10Backoff {
        P10Backoff {
            initial,
            next: initial,
        }
    }

    pub fn next_delay(&mut self, max: Duration) -> Duration {
        let d = self.next.min(max);
        self.next = (self.next * 2).min(max.max(self.initial));
        d
    }

    /// A link that was up for `up_for` ended: only one that stayed up longer than [`P10_STABLE`] resets the delay.
    pub fn link_ended(&mut self, up_for: Duration) {
        if up_for > P10_STABLE {
            self.next = self.initial;
        }
    }
}

/// The actor's view of one P10 link.
pub(super) struct P10Conn {
    pub(super) io: LinkEntry,
    pub(super) info: P10LinkInfo,
    /// The `[[p10_link]] sendq`.
    pub(super) sendq: usize,
    /// Cuts received bytes into lines; a partial line waits here (and travels in a handover).
    pub(super) framer: Framer,
    pub(super) ends: ConnEnds,
    /// Why the actor closed the link, once it did; reported as the reason it went down.
    pub(super) closing: Option<String>,
}

/// The actor's P10 state.
pub(super) struct P10Actor {
    pub(super) links: std::collections::BTreeMap<P10LinkId, P10Conn>,
    pub(super) next: u64,
    pub(super) status: watch::Sender<P10Status>,
    /// The configured links, for an adoption (password, ping frequency, SendQ by name).
    pub(super) config: watch::Receiver<Vec<P10LinkConfig>>,
    /// The node's member name (the gate compares it with the border's).
    pub(super) me: String,
    /// Tests: every P10 input fed to the server.
    #[cfg(test)]
    pub(super) tap: Option<mpsc::UnboundedSender<P10Input>>,
}

impl P10Actor {
    fn up(&self) -> bool {
        self.links.values().any(|c| c.io.writer.is_some())
    }
}

/// The P10 commands of the actor.
pub(super) enum P10Command {
    /// A connection is ready (TCP, and TLS with the pin): a new link unless the gate is closed or one is up
    /// (dropping `reply` refuses it; the task closes the connection).
    Up {
        cfg: Box<P10LinkConfig>,
        ends: ConnEnds,
        cert_sha256: Option<String>,
        ports: LinkPorts,
        reply: oneshot::Sender<P10LinkId>,
    },
    Bytes {
        link: P10LinkId,
        data: Vec<u8>,
    },
    Down {
        link: P10LinkId,
        reason: String,
    },
    /// Tests: carry `outputs` out as if the server had returned them.
    #[cfg(test)]
    Outputs(Vec<P10Output>),
    /// Tests: every P10 input fed to the server from now on goes to `tx` too.
    #[cfg(test)]
    Tap(mpsc::UnboundedSender<P10Input>),
}

impl std::fmt::Debug for P10Command {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            P10Command::Up { cfg, ends, .. } => {
                write!(f, "P10Up({}, {})", cfg.name, ends.side.as_str())
            }
            P10Command::Bytes { link, data } => write!(f, "P10Bytes({}, {})", link.0, data.len()),
            P10Command::Down { link, reason } => write!(f, "P10Down({}, {reason})", link.0),
            #[cfg(test)]
            P10Command::Outputs(o) => write!(f, "P10Outputs({})", o.len()),
            #[cfg(test)]
            P10Command::Tap(_) => write!(f, "P10Tap"),
        }
    }
}

/// The P10 link info of `cfg` for a connection with `ends` and the peer certificate `cert_sha256`.
pub(super) fn link_info(
    cfg: &P10LinkConfig,
    ends: &ConnEnds,
    cert_sha256: Option<String>,
) -> P10LinkInfo {
    P10LinkInfo {
        name: cfg.name.clone(),
        password: cfg.password.clone(),
        outbound: ends.side == ConnSide::Dial,
        remote: ends.remote.clone(),
        cert_sha256,
        ping_freq_ms: u64::try_from(cfg.ping_freq.as_millis()).unwrap_or(u64::MAX),
    }
}

/// `line` as sent: cut at the first CR or LF and at [`MAX_LINE_BODY`] bytes, then CR LF.
pub(super) fn wire_line(line: &str) -> Vec<u8> {
    let body = line.split(['\r', '\n']).next().unwrap_or("");
    let body = &body.as_bytes()[..body.len().min(MAX_LINE_BODY)];
    let mut out = Vec::with_capacity(body.len() + 2);
    out.extend_from_slice(body);
    out.extend_from_slice(b"\r\n");
    out
}

/// A received line as fed: cut at [`MAX_LINE_BODY`] bytes, decoded lossily.
pub(super) fn received_line(raw: &[u8]) -> String {
    String::from_utf8_lossy(&raw[..raw.len().min(MAX_LINE_BODY)]).into_owned()
}

impl Actor {
    pub(super) fn on_p10(&mut self, cmd: P10Command, timers: &mut Timers<ServerTimer>) {
        match cmd {
            P10Command::Up {
                cfg,
                ends,
                cert_sha256,
                ports,
                reply,
            } => {
                let gate = self.p10.status.borrow().gate.clone();
                if gate != P10Gate::Active {
                    info!(p10 = %cfg.name, remote = %ends.remote, ?gate, "P10 connection refused: not the P10 border");
                    return;
                }
                if self.p10.up() {
                    info!(p10 = %cfg.name, remote = %ends.remote, "P10 connection refused: a P10 link is already up");
                    return;
                }
                let link = P10LinkId(self.p10.next);
                self.p10.next += 1;
                if reply.send(link).is_err() {
                    return;
                }
                let info = link_info(&cfg, &ends, cert_sha256);
                info!(
                    p10_link = link.0,
                    p10 = %cfg.name,
                    dir = ends.side.as_str(),
                    remote = %ends.remote,
                    tls = info.tls(),
                    "P10 link up"
                );
                self.p10.links.insert(
                    link,
                    P10Conn {
                        io: LinkEntry::new(ports),
                        info: info.clone(),
                        sendq: cfg.sendq,
                        framer: Framer::default(),
                        ends,
                        closing: None,
                    },
                );
                self.publish_p10();
                self.feed_p10(P10Input::LinkUp { link, info }, timers);
            }
            P10Command::Bytes { link, data } => {
                let Some(conn) = self.p10.links.get_mut(&link) else {
                    return;
                };
                // Bytes still in flight from a link the server closed are dropped.
                if conn.io.writer.is_none() {
                    return;
                }
                let lines: Vec<String> = conn
                    .framer
                    .push(&data)
                    .iter()
                    .map(|l| received_line(l))
                    .collect();
                for line in lines {
                    // A line may have closed the link.
                    if !self
                        .p10
                        .links
                        .get(&link)
                        .is_some_and(|c| c.io.writer.is_some())
                    {
                        break;
                    }
                    self.feed_p10(P10Input::Line { link, line }, timers);
                }
            }
            P10Command::Down { link, reason } => {
                // Already reported if the actor dropped the link itself.
                if let Some(conn) = self.p10.links.remove(&link) {
                    let reason = conn.closing.unwrap_or(reason);
                    info!(p10_link = link.0, p10 = %conn.info.name, %reason, "P10 link down");
                    self.publish_p10();
                    self.feed_p10(P10Input::LinkDown { link, reason }, timers);
                }
            }
            #[cfg(test)]
            P10Command::Outputs(outputs) => {
                let outputs = outputs
                    .into_iter()
                    .map(ircu3_irc::server::ServerOutput::P10)
                    .collect();
                self.apply(outputs, timers);
            }
            #[cfg(test)]
            P10Command::Tap(tx) => self.p10.tap = Some(tx),
        }
    }

    pub(super) fn feed_p10(&mut self, input: P10Input, timers: &mut Timers<ServerTimer>) {
        #[cfg(test)]
        if let Some(tap) = &self.p10.tap {
            let _ = tap.send(input.clone());
        }
        self.feed(ServerInput::P10(input), timers);
    }

    /// Carries out one P10 output; a link whose SendQ overflowed is returned (dropped already, its `LinkDown` is
    /// for the caller to feed).
    pub(super) fn apply_p10(&mut self, out: P10Output) -> Option<P10LinkId> {
        match out {
            P10Output::Send { link, line } => {
                let conn = self.p10.links.get_mut(&link)?;
                let limit = conn.sendq;
                if let Err(queued) = conn.io.enqueue(wire_line(&line), limit) {
                    warn!(p10_link = link.0, p10 = %conn.info.name, queued, limit, "{REASON_P10_SENDQ}; dropping P10 link");
                    conn.io.signal(LinkCtl::Abort);
                    self.p10.links.remove(&link);
                    self.publish_p10();
                    return Some(link);
                }
                None
            }
            P10Output::Close { link, reason } => {
                if let Some(conn) = self.p10.links.get_mut(&link)
                    && conn.io.writer.is_some()
                {
                    info!(p10_link = link.0, p10 = %conn.info.name, %reason, "closing P10 link");
                    // Dropping the writer lets the task drain what is queued.
                    conn.io.writer = None;
                    conn.closing = Some(reason);
                    conn.io.signal(LinkCtl::Close);
                    self.publish_p10();
                }
                None
            }
        }
    }

    /// Recomputes the gate after the state may have changed; closes every P10 link when it closed.
    pub(super) fn update_p10_gate(&mut self) {
        let mut gate = p10_gate(self.server.node().state(), &self.p10.me);
        if gate == P10Gate::Active
            && let Some(why) = self.server.node().p10_link_gate(self.clock.now()).reason()
        {
            gate = P10Gate::Waiting(why);
        }
        if self.p10.status.borrow().gate == gate {
            return;
        }
        if gate != P10Gate::Active {
            let reason = format!("no longer the P10 border ({gate:?})");
            for (link, conn) in &mut self.p10.links {
                if conn.io.writer.is_some() {
                    info!(p10_link = link.0, %reason, "closing P10 link");
                    conn.io.writer = None;
                    conn.closing = Some(reason.clone());
                    conn.io.signal(LinkCtl::Close);
                }
            }
        }
        let up = self.p10.up();
        self.p10.status.send_replace(P10Status { gate, up });
    }

    pub(super) fn publish_p10(&mut self) {
        let up = self.p10.up();
        self.p10.status.send_if_modified(|s| {
            let changed = s.up != up;
            s.up = up;
            changed
        });
    }
}

/// Sends the actor a P10 command; `false` once it is gone.
async fn send(cmd: &mpsc::Sender<Command>, c: P10Command) -> bool {
    cmd.send(Command::P10(c)).await.is_ok()
}

/// Shared by the P10 dial loop and acceptor.
#[derive(Clone)]
pub(super) struct P10Ctx {
    pub(super) cmd: mpsc::Sender<Command>,
    pub(super) tls: Option<Arc<P10Tls>>,
    pub(super) write_timeout: Duration,
    pub(super) shutdown: watch::Receiver<bool>,
}

impl P10Ctx {
    /// TLS with `cfg`'s pin when `cfg` has TLS (`outbound`: we dial); within `deadline`.
    async fn secure(
        &self,
        cfg: &P10LinkConfig,
        tcp: TcpStream,
        outbound: bool,
        deadline: Instant,
    ) -> Result<(ConnStream, Option<String>), String> {
        if !cfg.tls {
            return Ok((ConnStream::Plain(tcp), None));
        }
        let pin = &crate::tls::p10::LinkPins {
            cert_sha256: &cfg.cert_sha256,
            key_sha256: &cfg.key_sha256,
        };
        let Some(tls) = &self.tls else {
            return Err("no TLS identity for P10 links".into());
        };
        let hs = if outbound {
            tokio::time::timeout_at(deadline, tls.connect(&cfg.name, pin, tcp)).await
        } else {
            tokio::time::timeout_at(deadline, tls.accept(pin, tcp)).await
        };
        match hs {
            Ok(Ok(p)) => Ok((p.stream, Some(p.cert_sha256))),
            Ok(Err(e)) => Err(format!("TLS: {e}")),
            Err(_) => Err("TLS handshake timed out".into()),
        }
    }

    /// Registers a connection with the actor and pumps it until it ends. `None` if the actor refused it; else how
    /// long it was up. A parked link lives on elsewhere: this waits until it ends there (or shutdown).
    async fn run(
        &self,
        cfg: &P10LinkConfig,
        stream: ConnStream,
        ends: ConnEnds,
        cert_sha256: Option<String>,
    ) -> Option<Duration> {
        let (ports, task) = channels(0);
        let (reply, link) = oneshot::channel();
        let up = P10Command::Up {
            cfg: Box::new(cfg.clone()),
            ends,
            cert_sha256,
            ports,
            reply,
        };
        if !send(&self.cmd, up).await {
            return None;
        }
        // The reply is awaited alongside shutdown: a command queued as the actor stops can stay in the queue with
        // its reply handle for good, and a task waiting on it would keep a hot reload's export waiting too.
        let mut stop = self.shutdown.clone();
        let link = tokio::select! {
            r = link => r.ok()?,
            () = super::wait_shutdown(&mut stop) => return None,
        };
        let since = Instant::now();
        let (alive, ended) = oneshot::channel::<()>();
        let state = task.pump(stream, Vec::new(), Vec::new(), Some(Box::new(alive)));
        let limits = P10PumpLimits {
            write_timeout: self.write_timeout,
            idle: cfg.ping_freq * 2,
        };
        let mut shutdown = self.shutdown.clone();
        if pump_p10(self.cmd.clone(), link, state, limits, shutdown.clone()).await {
            tokio::select! {
                _ = ended => {}
                () = wait_shutdown(&mut shutdown) => {}
            }
        }
        Some(since.elapsed())
    }
}

/// Waits `delay`; `false` on shutdown.
async fn sleep_or_stop(delay: Duration, shutdown: &mut watch::Receiver<bool>) -> bool {
    tokio::select! {
        () = tokio::time::sleep(delay) => true,
        () = wait_shutdown(shutdown) => false,
    }
}

/// Dials one P10 server; `None` if TCP or TLS failed (logged).
async fn dial(ctx: &P10Ctx, cfg: &P10LinkConfig) -> Option<(ConnStream, ConnEnds, Option<String>)> {
    let address = cfg.address.as_deref()?;
    let deadline = Instant::now() + CONNECT_TIMEOUT;
    let tcp = match tokio::time::timeout_at(deadline, TcpStream::connect(address)).await {
        Ok(Ok(tcp)) => tcp,
        Ok(Err(e)) => {
            info!(p10 = %cfg.name, %address, error = %e, "P10 dial failed");
            return None;
        }
        Err(_) => {
            info!(p10 = %cfg.name, %address, "P10 dial timed out");
            return None;
        }
    };
    let ends = ConnEnds {
        side: ConnSide::Dial,
        local: tcp.local_addr().ok(),
        remote: tcp
            .peer_addr()
            .map_or_else(|_| address.to_string(), |a| a.to_string()),
    };
    match ctx.secure(cfg, tcp, true, deadline).await {
        Ok((stream, cert)) => Some((stream, ends, cert)),
        Err(why) => {
            info!(p10 = %cfg.name, remote = %ends.remote, "P10 dial failed: {why}");
            None
        }
    }
}

/// Keeps one P10 link up while this node is the border: dials the `autoconnect` entries in order while no link is up
/// (see the module docs). `adopted`: a link a hot reload carried over; nothing is dialled until it ends.
pub(super) async fn p10_dial_loop(
    ctx: P10Ctx,
    mut links: watch::Receiver<Vec<P10LinkConfig>>,
    mut status: watch::Receiver<P10Status>,
    adopted: Option<oneshot::Receiver<()>>,
    initial: Duration,
) {
    let mut shutdown = ctx.shutdown.clone();
    if let Some(ended) = adopted {
        tokio::select! {
            _ = ended => {}
            () = wait_shutdown(&mut shutdown) => return,
        }
    }
    let mut backoff = P10Backoff::new(initial);
    let mut logged: Option<(P10Gate, usize)> = None;
    loop {
        // Wait until this node is the border, no link is up and something is to be dialled.
        let targets = loop {
            let s = status.borrow_and_update().clone();
            let configured = links.borrow_and_update().clone();
            if !configured.is_empty() && s.gate != P10Gate::Active {
                let now = (s.gate.clone(), configured.len());
                if logged.as_ref() != Some(&now) {
                    info!(gate = ?s.gate, links = configured.len(), "[[p10_link]] ignored: this server is not the P10 border");
                    logged = Some(now);
                }
            } else {
                logged = None;
            }
            let targets: Vec<P10LinkConfig> =
                configured.into_iter().filter(|l| l.autoconnect).collect();
            if s.gate == P10Gate::Active && !s.up && !targets.is_empty() {
                break targets;
            }
            tokio::select! {
                r = status.changed() => if r.is_err() { return },
                r = links.changed() => if r.is_err() { return },
                () = wait_shutdown(&mut shutdown) => return,
            }
        };
        let cap = targets[0].connect_freq;
        let mut linked = false;
        for cfg in &targets {
            let dialled = tokio::select! {
                d = dial(&ctx, cfg) => d,
                () = wait_shutdown(&mut shutdown) => return,
            };
            let Some((stream, ends, cert)) = dialled else {
                continue;
            };
            if let Some(up_for) = ctx.run(cfg, stream, ends, cert).await {
                linked = true;
                backoff.link_ended(up_for);
                break;
            }
        }
        if !linked {
            debug!("no P10 server linked this round");
        }
        if !sleep_or_stop(backoff.next_delay(cap), &mut shutdown).await {
            return;
        }
    }
}

/// Accepts P10 servers on `p10_listen` while this node is the border and no link is up (see the module docs).
pub(super) async fn p10_accept_loop(
    listener: Arc<TcpListener>,
    ctx: P10Ctx,
    links: watch::Receiver<Vec<P10LinkConfig>>,
    status: watch::Receiver<P10Status>,
    mut paused: watch::Receiver<bool>,
) {
    let mut shutdown = ctx.shutdown.clone();
    let mut conns = JoinSet::new();
    loop {
        let Some(accepted) = accept_unless_paused(&listener, &mut paused, &mut shutdown).await
        else {
            break;
        };
        while conns.try_join_next().is_some() {}
        let (tcp, from): (TcpStream, SocketAddr) = match accepted {
            Ok(a) => a,
            Err(e) => {
                warn!(error = %e, "P10 accept failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let s = status.borrow().clone();
        if s.gate != P10Gate::Active {
            info!(%from, gate = ?s.gate, "P10 connection dropped: not the P10 border");
            continue;
        }
        if s.up {
            info!(%from, "P10 connection dropped: a P10 link is already up");
            continue;
        }
        let Some(cfg) = links
            .borrow()
            .iter()
            .find(|l| l.accepts(from.ip()))
            .cloned()
        else {
            info!(%from, "P10 connection dropped: no [[p10_link]] accepts this address");
            continue;
        };
        let ctx = ctx.clone();
        conns.spawn(async move {
            let ends = ConnEnds {
                side: ConnSide::Accept,
                local: tcp.local_addr().ok(),
                remote: from.to_string(),
            };
            let deadline = Instant::now() + ACCEPT_TIMEOUT;
            let mut shutdown = ctx.shutdown.clone();
            let secured = tokio::select! {
                r = ctx.secure(&cfg, tcp, false, deadline) => r,
                () = wait_shutdown(&mut shutdown) => return,
            };
            match secured {
                Ok((stream, cert)) => {
                    ctx.run(&cfg, stream, ends, cert).await;
                }
                Err(why) => info!(%from, p10 = %cfg.name, "P10 connection refused: {why}"),
            }
        });
    }
    drop(listener);
    while conns.join_next().await.is_some() {}
}

/// Per-link pump limits.
#[derive(Debug, Clone, Copy)]
pub(super) struct P10PumpLimits {
    pub(super) write_timeout: Duration,
    /// Nothing received for this long closes the link ([`REASON_PING_TIMEOUT`]).
    pub(super) idle: Duration,
}

/// How a P10 pump's main phase stopped.
enum Stop {
    End { reason: String, graceful: bool },
    Flush,
    Park(oneshot::Sender<Parked>),
}

fn end(reason: impl Into<String>) -> Stop {
    Stop::End {
        reason: reason.into(),
        graceful: false,
    }
}

/// Pumps bytes of P10 `link` until it ends, then reports its `Down` with the reason; true if it was parked instead
/// (the connection lives on).
pub(super) async fn pump_p10(
    cmd: mpsc::Sender<Command>,
    link: P10LinkId,
    mut state: PumpState,
    limits: P10PumpLimits,
    mut shutdown: watch::Receiver<bool>,
) -> bool {
    let what = format!("P10 link {}", link.0);
    let reason = loop {
        let (mut reader, mut writer, mut ctl, guard) = pump::split(state, READ_BUF);
        // Milliseconds since `base` at the last read.
        let base = Instant::now();
        let last_read = Arc::new(AtomicU64::new(0));
        let stop = {
            let write = writer.run(limits.write_timeout);
            tokio::pin!(write);
            let seen = last_read.clone();
            let read = reader.run(&cmd, move |data| {
                let ms = u64::try_from(base.elapsed().as_millis()).unwrap_or(u64::MAX);
                seen.store(ms, Ordering::Relaxed);
                Command::P10(P10Command::Bytes { link, data })
            });
            tokio::pin!(read);
            let idle = tokio::time::sleep(limits.idle);
            tokio::pin!(idle);
            let stop = loop {
                break tokio::select! {
                    r = &mut write => match r {
                        Ok(()) => Stop::End { reason: "closed".into(), graceful: true },
                        Err(e) => end(write_failed(&what, e)),
                    },
                    r = &mut read => end(read_failed(&what, r)),
                    () = &mut idle => {
                        let last = base + Duration::from_millis(last_read.load(Ordering::Relaxed));
                        if last.elapsed() >= limits.idle {
                            end(REASON_PING_TIMEOUT)
                        } else {
                            idle.as_mut().reset(last + limits.idle);
                            continue;
                        }
                    }
                    ctl = ctl.recv() => match ctl {
                        Some(LinkCtl::Close) => Stop::Flush,
                        Some(LinkCtl::Abort) => end("aborted"),
                        Some(LinkCtl::Park(reply)) => Stop::Park(reply),
                        Some(LinkCtl::PauseRead | LinkCtl::ResumeRead) => continue,
                        None => end("runtime stopped"),
                    },
                    () = wait_shutdown(&mut shutdown) => end("shutdown"),
                };
            };
            match stop {
                // The server closed the link: give queued data one write timeout to drain.
                Stop::Flush => tokio::select! {
                    r = tokio::time::timeout(limits.write_timeout, &mut write) => match r {
                        Ok(Ok(())) => Stop::End { reason: "closed".into(), graceful: true },
                        Ok(Err(_)) => end("closed"),
                        Err(_) => end("closed; flush stalled"),
                    },
                    Some(LinkCtl::Park(reply)) = ctl.recv() => Stop::Park(reply),
                    () = wait_shutdown(&mut shutdown) => end("closed"),
                },
                stop => stop,
            }
        };
        match stop {
            Stop::Park(reply) => {
                let parked = pump::park(reader, writer, ctl, guard);
                match pump::hand_over(reply, parked) {
                    None => return true,
                    Some(back) => state = back,
                }
            }
            Stop::End { reason, graceful } => {
                if graceful {
                    writer.shutdown(limits.write_timeout).await;
                }
                drop(guard);
                break reason;
            }
            Stop::Flush => break "closed".to_string(),
        }
    };
    let _ = send(&cmd, P10Command::Down { link, reason }).await;
    false
}

#[cfg(test)]
mod tests;
