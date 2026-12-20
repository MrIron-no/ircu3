//! The tokio runner: drives a [`Host`] (a [`ServiceCore`], or for tests and tools a plain [`ServerHost`]) over real
//! mesh links and timers.
//!
//! - **Links.** The runner dials the members its host names ([`Host::dial_targets`]) through a [`Connector`] (TLS
//!   with pinned certificates in production: [`crate::tls::TlsConnector`]; an in-memory pipe in tests), redials one
//!   that drops or fails after [`REDIAL_MS`], and takes inbound links handed to it ([`RunnerHandle::incoming`]). Each
//!   link gets a reader and a writer task; bytes go through the host unchanged (the node frames them).
//! - **Timers.** [`Action::SetTimer`] deadlines, kept per timer, on tokio's clock.
//! - **The service.** Every [`Event`] goes to the callback given to [`Runner::run`], with the host, so the service
//!   answers right there; other tasks reach the host with [`RunnerHandle::call`].

// The runner is the shell: it reads the clock (only here; `ServiceCore` is sans-IO), as the ircd does.
#![allow(clippy::disallowed_types, clippy::disallowed_methods)]

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ircu3_core::ids::{ServerId, Time};
use ircu3_core::netconfig::ChainEntry;
use ircu3_irc::server::{Server, ServerInput, ServerOutput, ServerTimer};
use ircu3_node::config::{Member, NetworkConfig};
use ircu3_node::io::{Input, LinkId, Output};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::bootstrap::{CACHE_REFRESH, NetworkCache};
use crate::core::{Action, Event, ServiceCore};

/// How long after a failed or dropped link the runner dials it again.
pub const REDIAL_MS: u64 = 1_000;
/// How long the links get at shutdown to carry the member's goodbye (`Frame::Bye`) before they are dropped, as for an
/// ircd.
pub const SHUTDOWN_FLUSH: Duration = Duration::from_millis(500);

/// A mesh link's byte stream, its peer already authenticated.
pub trait LinkStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> LinkStream for T {}

/// A boxed [`LinkStream`].
pub type BoxStream = Box<dyn LinkStream>;

/// A boxed future, for [`Connector::connect`].
pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// Opens authenticated mesh links.
pub trait Connector: Send + Sync + 'static {
    /// A link to member `peer` at `address`, its identity verified (the stream is the member's or an error).
    fn connect(&self, peer: &Member, address: &str) -> BoxFuture<io::Result<BoxStream>>;

    /// The membership changed (re-pin certificates). Default: nothing.
    fn network_changed(&self, _network: &NetworkConfig) {}
}

/// What a runner drives.
pub trait Host: Send + 'static {
    fn link_up(&mut self, now: Time, link: LinkId, peer: ServerId);
    fn link_down(&mut self, now: Time, link: LinkId);
    fn bytes(&mut self, now: Time, link: LinkId, data: Vec<u8>);
    fn timer(&mut self, now: Time, timer: ServerTimer);
    fn take_actions(&mut self) -> Vec<Action>;
    /// The members this host dials, with their addresses.
    fn dial_targets(&self) -> Vec<(Member, String)>;
    /// The signed network config chain the host runs (`State::network_chain`), for
    /// [`Runner::keep_network_cache`]. Default: none.
    fn network_chain(&self) -> &[ChainEntry] {
        &[]
    }
    /// The member is stopping: it says goodbye on its links (`Input::Shutdown`), so its neighbours split it off for
    /// their clients at once instead of after their stage 2 timer. No default: a host that forgot it would leave
    /// silently, and the network would keep its users for the stage 2 timer.
    fn shutdown(&mut self, now: Time);
}

impl Host for ServiceCore {
    fn link_up(&mut self, now: Time, link: LinkId, peer: ServerId) {
        ServiceCore::link_up(self, now, link, peer);
    }
    fn link_down(&mut self, now: Time, link: LinkId) {
        ServiceCore::link_down(self, now, link);
    }
    fn bytes(&mut self, now: Time, link: LinkId, data: Vec<u8>) {
        ServiceCore::bytes(self, now, link, data);
    }
    fn timer(&mut self, now: Time, timer: ServerTimer) {
        ServiceCore::timer(self, now, timer);
    }
    fn take_actions(&mut self) -> Vec<Action> {
        ServiceCore::take_actions(self)
    }
    fn dial_targets(&self) -> Vec<(Member, String)> {
        self.dial_peers().clone()
    }
    fn network_chain(&self) -> &[ChainEntry] {
        &self.state().network_chain
    }
    fn shutdown(&mut self, now: Time) {
        ServiceCore::shutdown(self, now);
    }
}

impl ServiceCore {
    /// Every link neighbour of this member with an address: a service dials its hubs (nobody dials a service).
    pub fn dial_peers(&self) -> &Vec<(Member, String)> {
        &self.dial
    }
}

/// An ordinary member's `Server` under the runner (for tests and tools): it dials the link neighbours `dial` names
/// and accepts the links handed to it; client outputs are dropped.
pub struct ServerHost {
    pub server: Server,
    pub dial: Vec<(Member, String)>,
    /// Every message the node delivered here (`Output::Deliver`), in order.
    pub delivered: Vec<ircu3_node::io::Message>,
    actions: Vec<Action>,
}

impl ServerHost {
    pub fn new(server: Server, out: Vec<ServerOutput>, dial: Vec<(Member, String)>) -> ServerHost {
        let mut h = ServerHost {
            server,
            dial,
            delivered: Vec::new(),
            actions: Vec::new(),
        };
        h.absorb(out);
        h
    }

    /// Hands `input` to the server; its outputs become actions (and returns them too, for inspection).
    pub fn handle(&mut self, now: Time, input: ServerInput) -> Vec<ServerOutput> {
        let out = self.server.handle(now, input);
        self.absorb(out.clone());
        out
    }

    fn input(&mut self, now: Time, input: ServerInput) {
        let out = self.server.handle(now, input);
        self.absorb(out);
    }

    fn absorb(&mut self, out: Vec<ServerOutput>) {
        for o in out {
            if let ServerOutput::Node(Output::Deliver { message, .. }) = &o {
                self.delivered.push(message.clone());
            }
            let action = match o {
                ServerOutput::Node(Output::Send { link, data }) => Action::Send { link, data },
                ServerOutput::Node(Output::Close { link, reason }) => {
                    Action::Close { link, reason }
                }
                ServerOutput::Node(Output::SetTimer { timer, at_mono_ns }) => Action::SetTimer {
                    timer: ServerTimer::Node(timer),
                    at_mono_ns,
                },
                ServerOutput::Node(Output::NetworkChanged { config }) => {
                    Action::NetworkChanged { network: config }
                }
                ServerOutput::SetSweep { at_mono_ns } => Action::SetTimer {
                    timer: ServerTimer::Sweep,
                    at_mono_ns,
                },
                _ => continue,
            };
            self.actions.push(action);
        }
    }
}

impl Host for ServerHost {
    fn link_up(&mut self, now: Time, link: LinkId, peer: ServerId) {
        self.input(now, ServerInput::Node(Input::LinkUp { link, peer }));
    }
    fn link_down(&mut self, now: Time, link: LinkId) {
        self.input(now, ServerInput::Node(Input::LinkDown { link }));
    }
    fn bytes(&mut self, now: Time, link: LinkId, data: Vec<u8>) {
        self.input(now, ServerInput::Node(Input::Bytes { link, data }));
    }
    fn timer(&mut self, now: Time, timer: ServerTimer) {
        let input = match timer {
            ServerTimer::Node(timer) => ServerInput::Node(Input::TimerFired { timer }),
            ServerTimer::Sweep => ServerInput::Sweep,
        };
        self.input(now, input);
    }
    fn take_actions(&mut self) -> Vec<Action> {
        std::mem::take(&mut self.actions)
    }
    fn dial_targets(&self) -> Vec<(Member, String)> {
        self.dial.clone()
    }
    fn network_chain(&self) -> &[ChainEntry] {
        &self.server.state().network_chain
    }
    fn shutdown(&mut self, now: Time) {
        self.input(now, ServerInput::Node(Input::Shutdown));
    }
}

/// Wall and monotonic time for the host.
///
/// `mono_ns` is `origin` plus the time since the clock was made: 0 for [`Clock::new`], the frozen member's time for a
/// restored one ([`Clock::with_origin`], [`crate::Frozen::resume_clock`]), so deadlines carried over stay valid.
#[derive(Debug, Clone, Copy)]
pub struct Clock {
    start: Instant,
    start_tokio: tokio::time::Instant,
    /// `mono_ns` at `start`.
    origin_ns: u64,
}

impl Clock {
    pub fn new() -> Clock {
        Clock::with_origin(0)
    }

    /// A clock whose monotonic time is `mono_ns` now and runs on from there.
    pub fn with_origin(mono_ns: u64) -> Clock {
        Clock {
            start: Instant::now(),
            start_tokio: tokio::time::Instant::now(),
            origin_ns: mono_ns,
        }
    }

    /// Now, as the host takes it.
    pub fn now(&self) -> Time {
        let wall_ms = unix_ms();
        let elapsed = u64::try_from(self.start.elapsed().as_nanos()).unwrap_or(u64::MAX);
        Time {
            wall_ms,
            mono_ns: self.origin_ns.saturating_add(elapsed),
        }
    }

    /// The instant `at_mono_ns` is reached (the clock's start, for a time before it).
    fn deadline(&self, at_mono_ns: u64) -> tokio::time::Instant {
        self.start_tokio + Duration::from_nanos(at_mono_ns.saturating_sub(self.origin_ns))
    }
}

/// The wall clock in ms since the Unix epoch.
pub(crate) fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

impl Default for Clock {
    fn default() -> Clock {
        Clock::new()
    }
}

type Call<H> = Box<dyn FnOnce(&mut H, Time) + Send>;

enum Msg<H> {
    Incoming(ServerId, BoxStream),
    Dialled(ServerId, io::Result<BoxStream>),
    Bytes(LinkId, Vec<u8>),
    Down(LinkId),
    Call(Call<H>),
    Stop,
    Shutdown,
}

/// Reaches a running [`Runner`] from other tasks.
pub struct RunnerHandle<H> {
    tx: mpsc::UnboundedSender<Msg<H>>,
}

impl<H> Clone for RunnerHandle<H> {
    fn clone(&self) -> Self {
        RunnerHandle {
            tx: self.tx.clone(),
        }
    }
}

impl<H: Send + 'static> RunnerHandle<H> {
    /// An inbound link from member `peer` (authenticated by the caller).
    pub fn incoming(&self, peer: ServerId, stream: BoxStream) {
        let _ = self.tx.send(Msg::Incoming(peer, stream));
    }

    /// Runs `f` on the host inside the runner (its actions are carried out after it).
    pub fn call(&self, f: impl FnOnce(&mut H, Time) + Send + 'static) {
        let _ = self.tx.send(Msg::Call(Box::new(f)));
    }

    /// Ends [`Runner::run`] without a word on the links (they are dropped): for a hot upgrade, where the member goes
    /// on in its successor ([`ServiceCore::freeze`]). A member that leaves uses [`RunnerHandle::shutdown`].
    pub fn stop(&self) {
        let _ = self.tx.send(Msg::Stop);
    }

    /// Ends [`Runner::run`] for a member that leaves the network: the host says goodbye on its links
    /// ([`Host::shutdown`]), which get [`SHUTDOWN_FLUSH`] to carry it, then they are dropped. Its neighbours split
    /// it off for their clients at once, as for an ircd that shuts down, instead of after their stage 2 timer.
    pub fn shutdown(&self) {
        let _ = self.tx.send(Msg::Shutdown);
    }
}

/// Drives a [`Host`].
pub struct Runner<H> {
    host: H,
    connector: Arc<dyn Connector>,
    clock: Clock,
    tx: mpsc::UnboundedSender<Msg<H>>,
    rx: mpsc::UnboundedReceiver<Msg<H>>,
    links: BTreeMap<LinkId, (ServerId, mpsc::UnboundedSender<Vec<u8>>)>,
    /// The links' writer tasks, awaited at shutdown so the goodbye goes out.
    writers: Vec<tokio::task::JoinHandle<()>>,
    next_link: u64,
    timers: BTreeMap<ServerTimer, u64>,
    /// Peers being dialled or linked (not redialled meanwhile), and the redial deadlines.
    dialling: BTreeSet<ServerId>,
    redial: BTreeMap<ServerId, u64>,
    /// The network cache kept from the host's chain, and when it is compared next.
    cache: Option<(NetworkCache, u64)>,
}

impl<H: Host> Runner<H> {
    pub fn new(host: H, connector: Arc<dyn Connector>) -> Runner<H> {
        Runner::with_clock(host, connector, Clock::new())
    }

    /// [`Runner::new`] on `clock`: the clock the host was created with, so its monotonic time goes on from there.
    pub fn with_clock(host: H, connector: Arc<dyn Connector>, clock: Clock) -> Runner<H> {
        let (tx, rx) = mpsc::unbounded_channel();
        Runner {
            host,
            connector,
            clock,
            tx,
            rx,
            links: BTreeMap::new(),
            writers: Vec::new(),
            next_link: 0,
            timers: BTreeMap::new(),
            dialling: BTreeSet::new(),
            redial: BTreeMap::new(),
            cache: None,
        }
    }

    /// Keeps `cache` (a service started from a seed: [`crate::ServiceConfig::network_cache`]) current while running:
    /// it is rewritten from the host's chain ([`Host::network_chain`]) whenever a newer config applies, checked when
    /// the membership changes and every [`CACHE_REFRESH`], so the next start pins the members of the config the
    /// service runs then.
    pub fn keep_network_cache(&mut self, cache: NetworkCache) {
        self.cache = Some((cache, self.clock.now().mono_ns));
    }

    /// Compares the chain with the cache now, and next after [`CACHE_REFRESH`].
    fn refresh_cache(&mut self, now_ns: u64) {
        if let Some((cache, at)) = &mut self.cache {
            cache.keep(self.host.network_chain());
            let every = u64::try_from(CACHE_REFRESH.as_nanos()).unwrap_or(u64::MAX);
            *at = now_ns.saturating_add(every);
        }
    }

    pub fn handle(&self) -> RunnerHandle<H> {
        RunnerHandle {
            tx: self.tx.clone(),
        }
    }

    /// Runs until [`RunnerHandle::stop`] or [`RunnerHandle::shutdown`]; every [`Event`] goes to `on_event` with the host. Returns the host.
    pub async fn run(mut self, mut on_event: impl FnMut(&mut H, Time, Event) + Send) -> H {
        self.redial_all(0);
        self.carry_out(&mut on_event);
        loop {
            let now_ns = self.clock.now().mono_ns;
            let next = self
                .timers
                .values()
                .chain(self.redial.values())
                .chain(self.cache.iter().map(|(_, at)| at))
                .min()
                .copied();
            let sleep = async {
                match next {
                    Some(at) => tokio::time::sleep_until(self.clock.deadline(at)).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                msg = self.rx.recv() => {
                    let Some(msg) = msg else { break };
                    match msg {
                        Msg::Stop => break,
                        Msg::Shutdown => {
                            self.say_goodbye(&mut on_event).await;
                            break;
                        }
                        msg => self.on_msg(msg),
                    }
                }
                () = sleep => {}
            }
            let now = self.clock.now();
            let due: Vec<ServerTimer> = self
                .timers
                .iter()
                .filter(|(_, at)| **at <= now.mono_ns.max(now_ns))
                .map(|(t, _)| *t)
                .collect();
            for t in due {
                self.timers.remove(&t);
                self.host.timer(now, t);
            }
            let redial: Vec<ServerId> = self
                .redial
                .iter()
                .filter(|(_, at)| **at <= now.mono_ns)
                .map(|(p, _)| *p)
                .collect();
            for peer in redial {
                self.redial.remove(&peer);
                self.dial(peer);
            }
            if self
                .cache
                .as_ref()
                .is_some_and(|(_, at)| *at <= now.mono_ns)
            {
                self.refresh_cache(now.mono_ns);
            }
            self.carry_out(&mut on_event);
        }
        self.host
    }

    fn on_msg(&mut self, msg: Msg<H>) {
        let now = self.clock.now();
        match msg {
            Msg::Incoming(peer, stream) => self.link(now, peer, stream),
            Msg::Dialled(peer, Ok(stream)) => self.link(now, peer, stream),
            Msg::Dialled(peer, Err(e)) => {
                tracing::debug!(peer = peer.0, error = %e, "dial failed");
                self.dialling.remove(&peer);
                self.redial
                    .insert(peer, now.mono_ns + REDIAL_MS * 1_000_000);
            }
            Msg::Bytes(link, data) => {
                if self.links.contains_key(&link) {
                    self.host.bytes(now, link, data);
                }
            }
            Msg::Down(link) => self.drop_link(now, link),
            Msg::Call(f) => f(&mut self.host, now),
            Msg::Stop | Msg::Shutdown => {}
        }
    }

    fn link(&mut self, now: Time, peer: ServerId, stream: BoxStream) {
        self.next_link += 1;
        let link = LinkId(self.next_link);
        let (mut read, mut write) = tokio::io::split(stream);
        let (wtx, mut wrx) = mpsc::unbounded_channel::<Vec<u8>>();
        let tx = self.tx.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                match read.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if tx.send(Msg::Bytes(link, buf[..n].to_vec())).is_err() {
                            return;
                        }
                    }
                }
            }
            let _ = tx.send(Msg::Down(link));
        });
        self.writers.retain(|w| !w.is_finished());
        self.writers.push(tokio::spawn(async move {
            while let Some(data) = wrx.recv().await {
                if write.write_all(&data).await.is_err() {
                    break;
                }
            }
            let _ = write.shutdown().await;
        }));
        self.links.insert(link, (peer, wtx));
        self.dialling.insert(peer);
        self.host.link_up(now, link, peer);
    }

    /// [`RunnerHandle::shutdown`]: the host's goodbye is queued on every link, the writers are closed and get
    /// [`SHUTDOWN_FLUSH`] to send what they hold.
    async fn say_goodbye(&mut self, on_event: &mut impl FnMut(&mut H, Time, Event)) {
        let now = self.clock.now();
        self.host.shutdown(now);
        self.carry_out(on_event);
        self.links.clear();
        let writers = std::mem::take(&mut self.writers);
        let _ = tokio::time::timeout(SHUTDOWN_FLUSH, async {
            for w in writers {
                let _ = w.await;
            }
        })
        .await;
    }

    fn drop_link(&mut self, now: Time, link: LinkId) {
        let Some((peer, _)) = self.links.remove(&link) else {
            return;
        };
        self.host.link_down(now, link);
        self.dialling.remove(&peer);
        if self.host.dial_targets().iter().any(|(m, _)| m.id == peer) {
            self.redial
                .insert(peer, now.mono_ns + REDIAL_MS * 1_000_000);
        }
    }

    /// Dials every target not linked or being dialled (at start, and after a membership change).
    fn redial_all(&mut self, delay_ms: u64) {
        let at = self.clock.now().mono_ns + delay_ms * 1_000_000;
        for (m, _) in self.host.dial_targets() {
            if !self.dialling.contains(&m.id) {
                self.redial.entry(m.id).or_insert(at);
            }
        }
    }

    fn dial(&mut self, peer: ServerId) {
        let Some((member, address)) = self
            .host
            .dial_targets()
            .into_iter()
            .find(|(m, _)| m.id == peer)
        else {
            return;
        };
        if !self.dialling.insert(peer) {
            return;
        }
        let connector = self.connector.clone();
        let tx = self.tx.clone();
        tokio::spawn(async move {
            let r = connector.connect(&member, &address).await;
            let _ = tx.send(Msg::Dialled(peer, r));
        });
    }

    fn carry_out(&mut self, on_event: &mut impl FnMut(&mut H, Time, Event)) {
        loop {
            let actions = self.host.take_actions();
            if actions.is_empty() {
                return;
            }
            for a in actions {
                match a {
                    Action::Send { link, data } => {
                        if let Some((_, w)) = self.links.get(&link) {
                            let _ = w.send(data);
                        }
                    }
                    Action::Close { link, reason } => {
                        tracing::debug!(link = link.0, %reason, "link closed");
                        // Dropping the writer ends the stream; the reader reports the link down.
                        if let Some((peer, _)) = self.links.remove(&link) {
                            let now = self.clock.now();
                            self.host.link_down(now, link);
                            self.dialling.remove(&peer);
                            self.redial
                                .insert(peer, now.mono_ns + REDIAL_MS * 1_000_000);
                        }
                    }
                    Action::SetTimer { timer, at_mono_ns } => {
                        self.timers.insert(timer, at_mono_ns);
                    }
                    Action::Dial { peer } => {
                        self.redial.remove(&peer);
                        self.dial(peer);
                    }
                    Action::NetworkChanged { network } => {
                        self.connector.network_changed(&network);
                        self.redial_all(0);
                        self.refresh_cache(self.clock.now().mono_ns);
                    }
                    Action::Event(e) => {
                        let now = self.clock.now();
                        on_event(&mut self.host, now, e);
                    }
                }
            }
        }
    }
}
