//! Freezing, thawing, exporting and adopting a runtime (hot reload;
//! `docs/design/hot-reload.md`). Here connections travel as stream objects; between two processes
//! they travel as descriptors (`handover::transfer`, driven by `handover::upgrade`).
//!
//! - [`Runtime::freeze`] pauses the acceptors (new connections wait in the backlog) and asks
//!   every link and client task to park ([`LinkCtl::Park`]). Each stops reading and stops at a
//!   write boundary, handing back its stream, the rest of a partly written chunk and anything it
//!   read but had not handed over. The actor takes what it had still queued for the task, stops
//!   firing timers and stops processing commands. A task that does not park by the deadline
//!   (`max_freeze_ms`) aborts the freeze: parked tasks are resumed, the others carry on by
//!   themselves, and nothing is lost.
//! - [`Frozen::thaw`] resumes every connection where it stopped and the actor where it stopped
//!   (commands that arrived meanwhile are processed in order).
//! - [`Frozen::export`] feeds the server what the tasks had handed over before parking (their
//!   queued bytes and closes), so nothing received is left behind; output for a parked
//!   connection goes to its `unsent`. Running SASL verifications are aborted and recorded to run
//!   again; admin requests in flight are dropped (their callers see the runtime stop); a mesh
//!   connection still being registered is dropped (the dialler redials); a client connection
//!   registered meanwhile is parked too. The old runtime's acceptors and dialers then stop and its
//!   listeners are handed over. Nothing is written to any connection and nothing is closed.
//! - [`Runtime::adopt`] restores the server on the new configuration (`Server::restore`),
//!   continues the clock ([`Clock::with_origin`]), the id counters, the link counts and the
//!   timers, starts a task per connection (writing `unsent` first, handing `unread` to the actor
//!   first), runs the recorded SASL verifications again, and starts acceptors and dialers. A dial
//!   loop for a peer whose link was adopted waits for that link to end before dialling. Unless it
//!   rolls back, it tells the server it was hot reloaded (`ServerInput::HotReloaded`: the build and
//!   the freeze, a server notice for the network's operators).

use std::io;
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::time::Duration;

use ircu3_irc::p10link::{P10Input, P10LinkId};
use ircu3_irc::server::{ConnId, RestoreError, Server, ServerInput};
use ircu3_node::io::LinkId;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::time::Instant;
use tracing::{debug, info, warn};

use super::client::pump_client;
use super::p10::{P10Conn, P10PumpLimits, link_info, pump_p10};
use super::pump::{LinkCtl, Parked, PumpState};
use super::{
    Actor, ActorExit, Carried, Clock, Command, ConnEnds, ConnSide, ConnStream, FrozenActor,
    LinkEntry, MeshLink, Runtime, Setup, Timers, channels, pump_link, unix_ms,
};
use crate::handover::state::{
    ClientRecord, ClockOrigin, HandoverState, LastUpgrade, LinkRecord, ListenerKind,
    ListenerRecord, MAX_GAP_MS, P10LinkRecord, PendingAuth, PendingLookup, PendingOper,
    PendingWebirc, RuntimeCounters, TimerRecord,
};

/// Longest wait for a client connection registered during the freeze to park at export.
const LATE_PARK_WAIT: Duration = Duration::from_millis(100);
/// How often a drain looks at the handshakes in progress.
const DRAIN_POLL: Duration = Duration::from_millis(5);

/// How [`Runtime::adopt_with`] restores a state.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AdoptOptions {
    /// Accept a `max_rules_version` below the one the predecessor advertised (never below the active one):
    /// `[upgrade] allow_rules_downgrade` or `ircd upgrade --allow-rules-downgrade`.
    pub allow_rules_downgrade: bool,
    /// The exporting process takes its own state back (a handover rolled back after the export): the previous
    /// `last_upgrade` stays, no new upgrade is recorded.
    pub rollback: bool,
}

/// Milliseconds between an export at `origin` and now: on the shared monotonic clock when the origin carries a
/// reading of it, else on the wall clock; at most [`MAX_GAP_MS`].
fn clock_gap_ms(origin: &ClockOrigin) -> u64 {
    let gap = match origin.raw_ns {
        Some(raw) => ircu3_platform::monotonic_raw_ns().saturating_sub(raw) / 1_000_000,
        None => unix_ms().saturating_sub(origin.unix_ms),
    };
    gap.min(MAX_GAP_MS)
}

/// Why a freeze did not happen (the runtime runs on).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FreezeError {
    #[error("freeze aborted: {waiting} connections not parked within the deadline")]
    Timeout { waiting: usize },
    #[error("runtime stopped")]
    Stopped,
}

/// Why an export failed.
#[derive(Debug, thiserror::Error)]
pub enum ExportError {
    #[error("a listener is still in use")]
    ListenerInUse,
}

/// Why an adoption failed.
#[derive(Debug, thiserror::Error)]
pub enum AdoptError {
    #[error(transparent)]
    Restore(#[from] RestoreError),
    #[error("no transport handle {0}")]
    MissingHandle(u32),
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// The transport handles that travel next to a [`HandoverState`]: in one process the stream
/// objects and listeners themselves.
pub struct Handles {
    /// Indexed by the records' `handle`.
    pub streams: Vec<ConnStream>,
    pub mesh_listener: TcpListener,
    /// In the order of the old runtime's client listeners (`ListenerRecord::handle` - 1).
    pub client_listeners: Vec<TcpListener>,
    /// `p10_listen`, if bound (its record's handle follows the client listeners').
    pub p10_listener: Option<TcpListener>,
}

impl std::fmt::Debug for Handles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Handles")
            .field("streams", &self.streams.len())
            .field("client_listeners", &self.client_listeners.len())
            .finish_non_exhaustive()
    }
}

/// A runtime whose connections are all parked: thaw it, or export it.
pub struct Frozen {
    runtime: Runtime,
    actor: Box<FrozenActor>,
    /// Monotonic time the freeze began.
    frozen_at_mono_ns: u64,
}

/// A connection the actor tracks.
#[derive(Debug, Clone, Copy)]
enum Endpoint {
    Link(LinkId),
    Client(ConnId),
    P10(P10LinkId),
}

impl Actor {
    fn entry_mut(&mut self, ep: Endpoint) -> Option<&mut LinkEntry> {
        match ep {
            Endpoint::Link(link) => self.links.get_mut(&link).map(|m| &mut m.io),
            Endpoint::Client(conn) => self.clients.get_mut(&conn),
            Endpoint::P10(link) => self.p10.links.get_mut(&link).map(|c| &mut c.io),
        }
    }

    /// Asks every connection's task to park and waits until all did, or `deadline`. On timeout
    /// every connection runs on (see the module docs).
    pub(super) async fn park_all(&mut self, deadline: Instant) -> Result<(), FreezeError> {
        let mut waits = Vec::new();
        let links = self.links.iter().map(|(&l, m)| (Endpoint::Link(l), &m.io));
        let clients = self.clients.iter().map(|(&c, e)| (Endpoint::Client(c), e));
        let p10 = self
            .p10
            .links
            .iter()
            .map(|(&l, c)| (Endpoint::P10(l), &c.io));
        for (ep, entry) in links.chain(clients).chain(p10) {
            let Some(ctl) = &entry.ctl else {
                continue;
            };
            let (tx, rx) = oneshot::channel();
            if ctl.send(LinkCtl::Park(tx)).is_ok() {
                waits.push((ep, rx));
            }
        }
        let total = waits.len();
        for (done, (ep, rx)) in waits.into_iter().enumerate() {
            match tokio::time::timeout_at(deadline, rx).await {
                Ok(Ok(parked)) => self.take_parked(ep, parked),
                // The task ended on its own; its report is in the queue.
                Ok(Err(_)) => {}
                Err(_) => {
                    // The receivers still waiting are dropped here: those tasks carry on.
                    self.resume_parked();
                    return Err(FreezeError::Timeout {
                        waiting: total - done,
                    });
                }
            }
        }
        Ok(())
    }

    fn take_parked(&mut self, ep: Endpoint, mut parked: Parked) {
        parked.drain_outgoing();
        if let Some(entry) = self.entry_mut(ep) {
            entry.parked = Some(parked);
        }
    }

    /// Restarts a task for every parked connection, where it stopped.
    pub(super) fn resume_parked(&mut self) {
        let Some(cmd) = self.cmd.upgrade() else {
            return;
        };
        for (&link, mesh) in &mut self.links {
            if let Some(parked) = mesh.io.parked.take() {
                let (cmd, shutdown) = (cmd.clone(), self.shutdown.clone());
                let state = PumpState::from(parked);
                let limits = self.limits;
                self.resumed.spawn(async move {
                    pump_link(cmd, link, state, limits, shutdown).await;
                });
            }
        }
        for (&link, conn) in &mut self.p10.links {
            if let Some(parked) = conn.io.parked.take() {
                let (cmd, shutdown) = (cmd.clone(), self.shutdown.clone());
                let state = PumpState::from(parked);
                let limits = p10_limits(super::P10_WRITE_TIMEOUT, conn);
                self.resumed.spawn(async move {
                    pump_p10(cmd, link, state, limits, shutdown).await;
                });
            }
        }
        for (&conn, entry) in &mut self.clients {
            if let Some(parked) = entry.parked.take() {
                let (cmd, shutdown) = (cmd.clone(), self.shutdown.clone());
                let state = PumpState::from(parked);
                let limits = self.client_limits;
                // A throttled client's new task starts paused.
                let paused = self.server.read_paused(conn);
                let ws = entry.ws.as_ref().map(|c| c.encoder.mode);
                self.resumed
                    .spawn(pump_client(cmd, conn, state, limits, shutdown, paused, ws));
            }
        }
    }
}

impl Runtime {
    /// The drain before a freeze: stops accepting (new connections wait in the backlog) and waits up to `max`
    /// (`drain_ms`) for client TLS handshakes in progress to finish, so they are handed over registered rather than
    /// dropped. Returns how many were still running at the deadline (those are dropped by the export). Mesh
    /// handshakes are not waited for: their peers redial. [`Runtime::resume_accepting`] undoes it.
    pub async fn drain(&self, max: Duration) -> usize {
        self.paused.send_replace(true);
        let deadline = Instant::now() + max;
        loop {
            let running = self.handshaking.load(Ordering::SeqCst);
            if running == 0 || Instant::now() >= deadline {
                return running;
            }
            tokio::time::sleep(DRAIN_POLL).await;
        }
    }

    /// Accepts connections again after a [`Runtime::drain`] (a handover abandoned before its freeze).
    pub fn resume_accepting(&self) {
        self.paused.send_replace(false);
    }

    /// Freezes the runtime for a handover: stops accepting, parks every connection and stops the
    /// actor, all within `max` (`max_freeze_ms`). On failure the runtime is handed back running,
    /// unchanged for its clients and peers.
    // The runtime itself comes back on failure; this runs once per upgrade.
    #[allow(clippy::result_large_err)]
    pub async fn freeze(mut self, max: Duration) -> Result<Frozen, (Runtime, FreezeError)> {
        let deadline = Instant::now() + max;
        let frozen_at_mono_ns = self.handle.clock.now().mono_ns;
        self.paused.send_replace(true);
        let (reply, answer) = oneshot::channel();
        let sent = self
            .handle
            .tx
            .send(Command::Freeze { deadline, reply })
            .await
            .is_ok();
        let result = match answer.await {
            Ok(r) if sent => r,
            _ => Err(FreezeError::Stopped),
        };
        if let Err(e) = result {
            self.paused.send_replace(false);
            warn!(error = %e, "freeze failed; running on");
            return Err((self, e));
        }
        let exit = match self.actor.take() {
            Some(actor) => actor.await,
            None => return Err((self, FreezeError::Stopped)),
        };
        match exit {
            Ok(ActorExit::Frozen(actor)) => {
                info!(
                    links = actor.actor.links.len(),
                    clients = actor.actor.clients.len(),
                    "frozen"
                );
                Ok(Frozen {
                    runtime: self,
                    actor,
                    frozen_at_mono_ns,
                })
            }
            Ok(ActorExit::Stopped) | Err(_) => Err((self, FreezeError::Stopped)),
        }
    }

    /// Starts a runtime from a predecessor's exported `state` and its transport `handles`'
    /// streams, on the freshly loaded configuration in `setup` (whose listeners are normally the
    /// handed-over ones). Clients and peers see no restart: same incarnation, same connections,
    /// same link counts.
    // The binary always adopts with options (`adopt_with`); the tests mostly with the defaults.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn adopt(
        setup: Setup,
        state: HandoverState,
        streams: Vec<ConnStream>,
    ) -> Result<Runtime, AdoptError> {
        Runtime::adopt_with(setup, state, streams, AdoptOptions::default())
    }

    /// [`Runtime::adopt`] with [`AdoptOptions`].
    pub fn adopt_with(
        setup: Setup,
        state: HandoverState,
        streams: Vec<ConnStream>,
        options: AdoptOptions,
    ) -> Result<Runtime, AdoptError> {
        let HandoverState {
            server,
            clients,
            links,
            p10_links,
            listeners: _,
            counters,
            timers,
            pending_auth,
            pending_lookups,
            pending_webirc,
            pending_oper,
            clock: origin,
            incarnation,
            frozen_at_mono_ns,
            last_upgrade: previous_upgrade,
        } = state;
        let mut server = Server::restore_with(
            server,
            setup.node.clone(),
            setup.server.clone(),
            options.allow_rules_downgrade,
        )?;
        // The blob carries the Hydra token seed; one from a build before Hydra has none yet.
        if !server.hydra_seed_set() {
            server.set_hydra_seed(super::hydra_seed()?);
        }
        debug_assert_eq!(server.node().origin().incarnation, incarnation);
        let mut streams: Vec<Option<ConnStream>> = streams.into_iter().map(Some).collect();
        let mut take = |handle: u32| {
            usize::try_from(handle)
                .ok()
                .and_then(|i| streams.get_mut(i))
                .and_then(Option::take)
                .ok_or(AdoptError::MissingHandle(handle))
        };
        let mut link_streams = Vec::new();
        for record in links {
            let stream = take(record.handle)?;
            link_streams.push((record, stream));
        }
        let mut client_streams = Vec::new();
        for record in clients {
            let stream = take(record.handle)?;
            client_streams.push((record, stream));
        }
        let mut p10_streams = Vec::new();
        for record in p10_links {
            let stream = take(record.handle)?;
            p10_streams.push((record, stream));
        }
        let gap_ms = clock_gap_ms(&origin);
        let clock = Clock::with_origin(
            origin
                .mono_ns
                .saturating_add(gap_ms.saturating_mul(1_000_000)),
        );
        clock
            .offset()
            .store(origin.wall_offset_ms, Ordering::Relaxed);
        let freeze_ms = clock.now().mono_ns.saturating_sub(frozen_at_mono_ns) / 1_000_000;
        let carried = Carried {
            counters,
            last_upgrade: if options.rollback {
                previous_upgrade
            } else {
                Some(LastUpgrade {
                    unix_ms: unix_ms(),
                    freeze_ms,
                })
            },
            adopted: true,
        };
        let runtime = Runtime::assemble(setup, server, clock, carried, |a| {
            for r in &timers {
                let at = a.actor.clock.deadline(r.at_mono_ns);
                a.timers.set(r.timer, at);
            }
            for (record, stream) in link_streams {
                let (alive, ended) = oneshot::channel::<()>();
                // A dial loop for this peer (if this server dials it) waits for the adopted link to end.
                a.adopted_links.insert(record.peer, ended);
                a.actor.adopt_link(record, stream, Box::new(alive));
            }
            for (record, stream) in p10_streams {
                let (alive, ended) = oneshot::channel::<()>();
                // The P10 dial loop waits for the adopted link to end.
                *a.adopted_p10 = Some(ended);
                a.actor.adopt_p10(record, stream, Box::new(alive), a.timers);
            }
            for (record, stream) in client_streams {
                let ip = record.peer_ip.parse::<IpAddr>().ok();
                let slots = a.clients.adopt_slots(ip);
                a.actor.adopt_client(record, stream, slots);
            }
            for p in pending_auth {
                a.actor.spawn_auth(p.conn, p.attempt, p.request);
            }
            for p in pending_lookups {
                a.actor.spawn_lookup(p.conn, p.attempt, p.request);
            }
            for p in pending_webirc {
                a.actor.spawn_webirc(p.conn, p.attempt, p.request);
            }
            for p in pending_oper {
                a.actor.spawn_oper(p.conn, p.attempt, p.request);
            }
            if !options.rollback {
                // Operators network-wide hear of it (`SNO_NETWORK`; a `ServerReloaded` event).
                let build = crate::handover::upgrade::BUILD.to_string();
                a.actor
                    .feed(ServerInput::HotReloaded { build, freeze_ms }, a.timers);
            }
        })?;
        if options.rollback {
            info!(freeze_ms, "rolled back: resumed from the exported state");
        } else {
            info!(freeze_ms, "adopted the handed-over state");
        }
        Ok(runtime)
    }
}

impl Actor {
    fn adopt_link(&mut self, record: LinkRecord, stream: ConnStream, guard: super::Guard) {
        let (ports, task) = channels(record.unsent.len());
        let mut io = LinkEntry::new(ports);
        if record.closing.is_some() {
            // Write what is left, then end.
            io.writer = None;
        }
        let ends = ConnEnds {
            side: if record.dialled {
                ConnSide::Dial
            } else {
                ConnSide::Accept
            },
            local: None,
            remote: record.remote,
        };
        let mesh = MeshLink {
            io,
            peer: record.peer,
            closing: record.closing,
            ends,
        };
        self.links.insert(record.link, mesh);
        let state = task.pump(stream, record.unsent, record.unread, Some(guard));
        if let Some(cmd) = self.cmd.upgrade() {
            let (link, limits, shutdown) = (record.link, self.limits, self.shutdown.clone());
            self.resumed.spawn(async move {
                pump_link(cmd, link, state, limits, shutdown).await;
            });
        }
    }

    /// Adopts a P10 link: its `[[p10_link]]` entry of the same name gives the password, ping frequency and SendQ (the
    /// record's when the entry is gone); the server gets it back with its protocol state (`P10Input::Adopted`).
    fn adopt_p10(
        &mut self,
        record: P10LinkRecord,
        stream: ConnStream,
        guard: super::Guard,
        timers: &mut super::Timers<ircu3_irc::server::ServerTimer>,
    ) {
        let (ports, task) = channels(record.unsent.len());
        let mut io = LinkEntry::new(ports);
        if record.closing.is_some() {
            io.writer = None;
        }
        let ends = ConnEnds {
            side: if record.dialled {
                ConnSide::Dial
            } else {
                ConnSide::Accept
            },
            local: None,
            remote: record.remote,
        };
        let configured = self
            .p10
            .config
            .borrow()
            .iter()
            .find(|c| c.name.eq_ignore_ascii_case(&record.name))
            .cloned();
        let (info, sendq) = match &configured {
            Some(cfg) => (link_info(cfg, &ends, record.cert_sha256), cfg.sendq),
            None => {
                warn!(p10 = %record.name, "adopted a P10 link whose [[p10_link]] is gone");
                let info = ircu3_irc::p10link::P10LinkInfo {
                    name: record.name,
                    password: String::new(),
                    outbound: record.dialled,
                    remote: ends.remote.clone(),
                    cert_sha256: record.cert_sha256,
                    ping_freq_ms: record.ping_freq_ms,
                };
                (info, usize::try_from(record.sendq).unwrap_or(usize::MAX))
            }
        };
        let conn = P10Conn {
            io,
            info: info.clone(),
            sendq,
            framer: record.framer,
            ends,
            closing: record.closing,
        };
        let limits = p10_limits(super::P10_WRITE_TIMEOUT, &conn);
        self.p10.links.insert(record.link, conn);
        self.publish_p10();
        let state = task.pump(stream, record.unsent, record.unread, Some(guard));
        if let Some(cmd) = self.cmd.upgrade() {
            let (link, shutdown) = (record.link, self.shutdown.clone());
            self.resumed.spawn(async move {
                pump_p10(cmd, link, state, limits, shutdown).await;
            });
        }
        let input = P10Input::Adopted {
            link: record.link,
            info,
            state: record.state,
        };
        self.feed_p10(input, timers);
    }

    fn adopt_client(&mut self, record: ClientRecord, stream: ConnStream, guard: super::Guard) {
        let (ports, task) = channels(record.unsent.len());
        let mut entry = LinkEntry::new(ports);
        if record.closing {
            entry.writer = None;
        }
        let ws = record.ws.as_ref().map(|c| c.encoder.mode);
        entry.ws = record.ws;
        self.clients.insert(record.conn, entry);
        let state = task.pump(stream, record.unsent, record.unread, Some(guard));
        if let Some(cmd) = self.cmd.upgrade() {
            let (limits, shutdown) = (self.client_limits, self.shutdown.clone());
            // The flood throttle's pause is the server's state (it came over in the blob): the task starts paused.
            let paused = self.server.read_paused(record.conn);
            self.resumed.spawn(pump_client(
                cmd,
                record.conn,
                state,
                limits,
                shutdown,
                paused,
                ws,
            ));
        }
    }
}

impl Frozen {
    /// Resumes the runtime where it stopped (rollback of a handover): every connection carries on
    /// with what it had queued, the actor with its queue and timers, the acceptors accept again.
    // An upgrade gives up before its freeze or once the export is done (it then resumes from the exported state),
    // so only the tests thaw.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn thaw(self) -> Runtime {
        let Frozen {
            mut runtime, actor, ..
        } = self;
        let FrozenActor {
            mut actor,
            timers,
            rx,
        } = *actor;
        actor.resume_parked();
        runtime.actor = Some(tokio::spawn(actor.run(timers, rx)));
        runtime.paused.send_replace(false);
        info!("thawed");
        runtime
    }

    /// Ends this runtime's hold on its connections and hands them over: the state for the
    /// successor and the transport handles (see the module docs). The old runtime is gone
    /// afterwards; nothing was written to or closed on any connection.
    pub async fn export(self) -> Result<(HandoverState, Handles), ExportError> {
        let Frozen {
            runtime,
            actor,
            frozen_at_mono_ns,
        } = self;
        let FrozenActor {
            mut actor,
            mut timers,
            mut rx,
        } = *actor;
        actor.frozen = true;
        actor.auth_tasks.abort_all();
        for inflight in actor.auth_inflight.values_mut() {
            inflight.task = None;
        }
        for l in actor.lookup_inflight.values_mut() {
            l.tasks.clear();
        }
        for w in actor.webirc_inflight.values_mut() {
            w.task = None;
        }
        for o in actor.oper_inflight.values_mut() {
            o.task = None;
        }
        // What the tasks handed over before parking, in order.
        while let Ok(cmd) = rx.try_recv() {
            actor.settle(cmd, &mut timers).await;
        }
        actor.drop_unparked(&mut timers);
        let clock = actor.clock.clone();
        let mut streams = Vec::new();
        let mut links = Vec::new();
        for (link, mesh) in std::mem::take(&mut actor.links) {
            let Some(parked) = mesh.io.parked else {
                continue;
            };
            let handle = u32::try_from(streams.len()).unwrap_or(u32::MAX);
            links.push(LinkRecord {
                link,
                peer: mesh.peer,
                handle,
                transport: parked.stream.transport_kind(),
                dialled: mesh.ends.side == ConnSide::Dial,
                remote: mesh.ends.remote,
                secrets: parked.stream.ktls_secrets(),
                unsent: parked.unsent,
                unread: parked.unread,
                closing: mesh
                    .io
                    .writer
                    .is_none()
                    .then(|| mesh.closing.unwrap_or_else(|| "closed by node".to_string())),
                key_update_pending: false,
            });
            streams.push(parked.stream);
        }
        let mut p10_links = Vec::new();
        for (link, conn) in std::mem::take(&mut actor.p10.links) {
            let Some(parked) = conn.io.parked else {
                continue;
            };
            let handle = u32::try_from(streams.len()).unwrap_or(u32::MAX);
            p10_links.push(P10LinkRecord {
                link,
                name: conn.info.name,
                handle,
                transport: parked.stream.transport_kind(),
                dialled: conn.ends.side == ConnSide::Dial,
                remote: conn.ends.remote,
                cert_sha256: conn.info.cert_sha256,
                ping_freq_ms: conn.info.ping_freq_ms,
                sendq: u64::try_from(conn.sendq).unwrap_or(u64::MAX),
                secrets: parked.stream.ktls_secrets(),
                unsent: parked.unsent,
                unread: parked.unread,
                framer: conn.framer,
                closing: conn
                    .io
                    .writer
                    .is_none()
                    .then(|| conn.closing.unwrap_or_else(|| "closed".to_string())),
                key_update_pending: false,
                state: actor.server.p10_link_state(link),
            });
            streams.push(parked.stream);
        }
        let mut clients = Vec::new();
        for (conn, entry) in std::mem::take(&mut actor.clients) {
            let Some(parked) = entry.parked else {
                continue;
            };
            let peer = actor.server.client(conn).map(|c| c.peer.clone());
            let handle = u32::try_from(streams.len()).unwrap_or(u32::MAX);
            clients.push(ClientRecord {
                conn,
                handle,
                transport: parked.stream.transport_kind(),
                peer_ip: peer.map(|p| p.ip).unwrap_or_default(),
                secrets: parked.stream.ktls_secrets(),
                unsent: parked.unsent,
                unread: parked.unread,
                closing: entry.writer.is_none(),
                key_update_pending: false,
                ws: entry.ws,
            });
            streams.push(parked.stream);
        }
        let pending_auth = std::mem::take(&mut actor.auth_inflight)
            .into_iter()
            .map(|(conn, a)| PendingAuth {
                conn,
                attempt: a.attempt,
                request: a.request,
            })
            .collect();
        let pending_lookups = std::mem::take(&mut actor.lookup_inflight)
            .into_iter()
            .map(|(conn, l)| PendingLookup {
                conn,
                attempt: l.attempt,
                request: l.request,
            })
            .collect();
        let pending_webirc = std::mem::take(&mut actor.webirc_inflight)
            .into_iter()
            .map(|(conn, w)| PendingWebirc {
                conn,
                attempt: w.attempt,
                request: w.request,
            })
            .collect();
        let pending_oper = std::mem::take(&mut actor.oper_inflight)
            .into_iter()
            .map(|(conn, o)| PendingOper {
                conn,
                attempt: o.attempt,
                request: o.request,
            })
            .collect();
        let timers = timers
            .armed()
            .map(|(timer, at)| TimerRecord {
                timer,
                at_mono_ns: clock.mono_at(at),
            })
            .collect();
        let counts = runtime.handle.link_counts();
        let counters = RuntimeCounters {
            next_link: actor.next_link,
            next_request: actor.next_request,
            next_conn: runtime.next_conn.load(Ordering::Relaxed),
            links_up: counts.0,
            links_down: counts.1,
            next_p10_link: actor.p10.next,
        };
        let now = clock.now();
        let mut listeners = vec![ListenerRecord {
            kind: ListenerKind::Mesh,
            addr: runtime.local_addr.to_string(),
            handle: 0,
        }];
        for (i, (addr, (_, tls))) in runtime
            .client_addrs
            .iter()
            .zip(&runtime.client_listeners)
            .enumerate()
        {
            listeners.push(ListenerRecord {
                kind: ListenerKind::Client { tls: *tls },
                addr: addr.to_string(),
                handle: u32::try_from(i + 1).unwrap_or(u32::MAX),
            });
        }
        if let Some(addr) = runtime.p10_addr {
            listeners.push(ListenerRecord {
                kind: ListenerKind::P10,
                addr: addr.to_string(),
                handle: u32::try_from(listeners.len()).unwrap_or(u32::MAX),
            });
        }
        let incarnation = runtime.incarnation;
        let last_upgrade = runtime.last_upgrade;
        // Nothing of the old actor may touch a connection any more.
        let Actor {
            server,
            pending,
            mut resumed,
            ..
        } = actor;
        drop(pending);
        drop(rx);
        while resumed.join_next().await.is_some() {}
        let handles = runtime.stop_for_export().await?;
        let state = HandoverState {
            server,
            clients,
            links,
            p10_links,
            listeners,
            counters,
            timers,
            pending_auth,
            pending_lookups,
            pending_webirc,
            pending_oper,
            clock: ClockOrigin {
                mono_ns: now.mono_ns,
                unix_ms: unix_ms(),
                wall_offset_ms: runtime_offset(&clock),
                raw_ns: Some(ircu3_platform::monotonic_raw_ns()),
            },
            incarnation,
            frozen_at_mono_ns,
            last_upgrade,
        };
        Ok((state, Handles { streams, ..handles }))
    }
}

/// The pump limits of P10 link `conn`.
fn p10_limits(write_timeout: Duration, conn: &P10Conn) -> P10PumpLimits {
    P10PumpLimits {
        write_timeout,
        idle: Duration::from_millis(conn.info.ping_freq_ms.saturating_mul(2)),
    }
}

fn runtime_offset(clock: &Clock) -> i64 {
    clock.offset().load(Ordering::Relaxed)
}

impl Runtime {
    /// Stops the acceptors and dialers of an exported runtime and takes its listeners back.
    async fn stop_for_export(mut self) -> Result<Handles, ExportError> {
        let _ = self.shutdown.send(true);
        while self.tasks.join_next().await.is_some() {}
        let mesh_listener = std::sync::Arc::try_unwrap(self.mesh_listener)
            .map_err(|_| ExportError::ListenerInUse)?;
        let mut client_listeners = Vec::new();
        for (l, _) in self.client_listeners {
            client_listeners
                .push(std::sync::Arc::try_unwrap(l).map_err(|_| ExportError::ListenerInUse)?);
        }
        let p10_listener = self
            .p10_listener
            .map(|l| std::sync::Arc::try_unwrap(l).map_err(|_| ExportError::ListenerInUse))
            .transpose()?;
        Ok(Handles {
            streams: Vec::new(),
            mesh_listener,
            client_listeners,
            p10_listener,
        })
    }
}

impl Actor {
    /// Handles a command that arrived while frozen, at export: what connection tasks reported
    /// before they parked is fed to the server; everything else is dropped.
    async fn settle(&mut self, cmd: Command, timers: &mut Timers<ircu3_irc::server::ServerTimer>) {
        match cmd {
            Command::Bytes { .. }
            | Command::ClientBytes { .. }
            | Command::LinkDown { .. }
            | Command::ClientDown { .. }
            | Command::P10(super::P10Command::Bytes { .. } | super::P10Command::Down { .. }) => {
                self.on_command(cmd, timers)
            }
            Command::ClientUp {
                conn,
                peer,
                ports,
                ws,
            } => {
                // Registered while frozen: park it too.
                let (tx, rx) = oneshot::channel();
                if ports.ctl.send(LinkCtl::Park(tx)).is_err() {
                    return;
                }
                let Ok(Ok(mut parked)) = tokio::time::timeout(LATE_PARK_WAIT, rx).await else {
                    debug!(conn = conn.0, "late client did not park; dropped");
                    return;
                };
                parked.drain_outgoing();
                let mut entry = LinkEntry::new(ports);
                entry.parked = Some(parked);
                entry.ws = ws.map(crate::ws::Codec::new);
                self.clients.insert(conn, entry);
                self.feed(ServerInput::ClientOpen { conn, peer }, timers);
            }
            // Already recorded for reissue (`auth_inflight`, `lookup_inflight`, `webirc_inflight`, `oper_inflight`), or
            // stale.
            Command::AuthDone { .. }
            | Command::LookupDone { .. }
            | Command::WebircDone { .. }
            | Command::OperDone { .. } => {}
            // A mesh connection still registering: dropped, the dialler redials.
            Command::LinkUp { .. } => {}
            // Admin requests in flight: the caller sees the runtime stop.
            _ => {}
        }
    }

    /// Connections whose task ended instead of parking (and whose report did not arrive): they
    /// go down now.
    fn drop_unparked(&mut self, timers: &mut Timers<ircu3_irc::server::ServerTimer>) {
        let links: Vec<LinkId> = self
            .links
            .iter()
            .filter(|(_, m)| m.io.parked.is_none())
            .map(|(&l, _)| l)
            .collect();
        for link in links {
            self.links.remove(&link);
            self.link_down(link, "ended during freeze", timers);
        }
        let p10: Vec<P10LinkId> = self
            .p10
            .links
            .iter()
            .filter(|(_, c)| c.io.parked.is_none())
            .map(|(&l, _)| l)
            .collect();
        for link in p10 {
            self.p10.links.remove(&link);
            let reason = "ended during freeze".to_string();
            self.feed_p10(P10Input::LinkDown { link, reason }, timers);
        }
        let conns: Vec<ConnId> = self
            .clients
            .iter()
            .filter(|(_, e)| e.parked.is_none())
            .map(|(&c, _)| c)
            .collect();
        for conn in conns {
            self.clients.remove(&conn);
            self.cancel_auth(conn);
            self.feed(ServerInput::ClientClosed { conn }, timers);
        }
    }
}

#[cfg(test)]
mod tests;
