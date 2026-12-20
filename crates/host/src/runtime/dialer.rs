//! The dialer: which members this server dials ([`dial_targets_in`]), the redial [`Backoff`], and the dial loops and
//! their supervisor, which follow the network and the `[[peer]]` list as they change. A dial loop also carries out
//! the node's probe dials (`Output::ProbeDial`): a second connection to a peer whose link fell silent, at most one
//! at a time, which supersedes the silent link once its Hello arrives.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ircu3_core::ids::ServerId;
use ircu3_node::config::{DialPlan, DialTarget, NetworkConfig, Peer};
use ircu3_node::frame::DialStep;
use ircu3_node::summary::SummaryDial;
use tokio::net::TcpStream;
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;
use tracing::{debug, warn};

use super::{
    Authenticated, BACKOFF_INITIAL, BACKOFF_MAX, CONNECT_TIMEOUT, Command, ConnEnds, ConnSide,
    ConnTrace, LinkLimits, STABLE_LINK, Transport, run_link, unix_ms, wait_shutdown,
};

/// How often a dial loop whose peer is already linked (it dialled us) checks again.
const LINKED_RECHECK: Duration = BACKOFF_MAX;

/// Why a dial failed: the step and its error, shown as `step: error` (`connect: Connection refused`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct DialError {
    step: DialStep,
    error: String,
}

impl std::fmt::Display for DialError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.step, self.error)
    }
}

/// Tells the node that a dial of `peer` failed (`Some`), or succeeded or is no longer made (`None`), for the link
/// reports in its topology. Never waits: if the actor's queue is full or gone the news is dropped (a later dial
/// brings it again, and an established link clears the node's record anyway).
fn notify_dial(cmd: &mpsc::Sender<Command>, peer: ServerId, failure: Option<&DialError>) {
    let command = match failure {
        Some(e) => Command::DialFailed {
            peer,
            step: e.step,
            error: e.error.clone(),
        },
        None => Command::DialCleared { peer },
    };
    let _ = cmd.try_send(command);
}

/// The dial loops' failing dials, per peer, for `/summary` (`RuntimeHandle::dial_failures`): a peer is listed from
/// its first failed dial until a dial to it succeeds or its loop ends.
#[derive(Debug, Clone, Default)]
pub struct DialBook(Arc<Mutex<BTreeMap<ServerId, SummaryDial>>>);

impl DialBook {
    fn entries(&self) -> std::sync::MutexGuard<'_, BTreeMap<ServerId, SummaryDial>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A dial to `peer` failed with `error` at `now_ms` (wall time).
    pub fn failed(&self, peer: ServerId, error: String, now_ms: u64) {
        let mut entries = self.entries();
        let e = entries.entry(peer).or_insert_with(|| SummaryDial {
            peer,
            failures: 0,
            error: String::new(),
            failing_since_ms: now_ms,
            last_failure_ms: now_ms,
        });
        e.failures = e.failures.saturating_add(1);
        e.error = error;
        e.last_failure_ms = now_ms;
    }

    /// A dial to `peer` succeeded, or `peer` is no longer dialled.
    pub fn clear(&self, peer: ServerId) {
        self.entries().remove(&peer);
    }

    /// Every peer whose dials are failing, by ascending id.
    pub fn failing(&self) -> Vec<SummaryDial> {
        self.entries().values().cloned().collect()
    }
}

/// What `me` dials in `net` with the `[[peer]]` list `peers`: `NetworkConfig::dial_plan`'s targets, in `peers`
/// order; none if `me` is not a member.
pub fn dial_targets_in(me: ServerId, net: &NetworkConfig, peers: &[Peer]) -> Vec<DialTarget> {
    if net.member_by_id(me).is_none() {
        return Vec::new();
    }
    net.dial_plan(me, peers).targets
}

/// Redial delays: 200 ms, doubling, capped at 2,000 ms; reset once a link proved stable.
#[derive(Debug, Clone)]
pub struct Backoff {
    next: Duration,
}

impl Default for Backoff {
    fn default() -> Self {
        Backoff {
            next: BACKOFF_INITIAL,
        }
    }
}

impl Backoff {
    pub fn next_delay(&mut self) -> Duration {
        let d = self.next;
        self.next = (d * 2).min(BACKOFF_MAX);
        d
    }

    pub fn reset(&mut self) {
        self.next = BACKOFF_INITIAL;
    }

    /// A link that was up for `up_for` ended. Only a link that stayed up longer than
    /// [`STABLE_LINK`] resets the backoff, so a peer that accepts and immediately drops us is
    /// redialled with growing delays.
    pub fn link_ended(&mut self, up_for: Duration) {
        if up_for > STABLE_LINK {
            self.reset();
        }
    }
}

/// The network and `[[peer]]` list the dial loops follow.
struct DialInputs {
    net: watch::Receiver<NetworkConfig>,
    peers: watch::Receiver<Vec<Peer>>,
}

impl DialInputs {
    /// The current dial plan of `me` (targets and warnings; none if `me` is not a member), marking both inputs
    /// seen.
    fn plan(&mut self, me: ServerId) -> DialPlan {
        let net = self.net.borrow_and_update().clone();
        if net.member_by_id(me).is_none() {
            return DialPlan::default();
        }
        net.dial_plan(me, &self.peers.borrow_and_update())
    }

    /// Whether `me` still dials `target` (same member entry, same address).
    fn still_dialled(&mut self, me: ServerId, target: &DialTarget) -> bool {
        let net = self.net.borrow_and_update().clone();
        dial_targets_in(me, &net, &self.peers.borrow_and_update())
            .iter()
            .any(|t| t == target)
    }

    /// Resolves once either input changed; `false` once a sender is gone.
    async fn changed(&mut self) -> bool {
        tokio::select! {
            r = self.net.changed() => r.is_ok(),
            r = self.peers.changed() => r.is_ok(),
        }
    }
}

/// Whether the actor has a link to `peer` up; `None` on shutdown. Once the actor no longer answers (it stopped, or a
/// hot reload is exporting the runtime) this waits for the shutdown rather than letting the loop dial for a runtime
/// that is going away.
///
/// The answer is awaited alongside `shutdown` because it may never come: when a hot reload exports the runtime, the
/// adopted link's end wakes this loop while the frozen actor's queue is being dropped. A query that wins its send
/// against the queue's close but lands after the queue was drained stays in the channel, its reply neither sent nor
/// dropped, and the export, which ends this task by shutdown, would wait for it for ever.
async fn linked(
    cmd: &mpsc::Sender<Command>,
    peer: ServerId,
    shutdown: &mut watch::Receiver<bool>,
) -> Option<bool> {
    let (reply, rx) = oneshot::channel();
    if cmd.send(Command::Linked { peer, reply }).await.is_ok() {
        tokio::select! {
            r = rx => if let Ok(up) = r {
                return Some(up);
            },
            () = wait_shutdown(shutdown) => return None,
        }
    }
    wait_shutdown(shutdown).await;
    None
}

/// Dials `target` and authenticates the connection, within [`CONNECT_TIMEOUT`] in total, tracing
/// each step. The step that failed and why if any did (`connect: ...`, `handshake: ...`, `identify: ...`; logged).
/// The address is resolved here, at every dial.
async fn dial(
    transport: &dyn Transport,
    target: &DialTarget,
    trace: &ConnTrace,
) -> Result<(Authenticated, ConnEnds), DialError> {
    let failed = |step: DialStep, error: String| DialError { step, error };
    let peer = &target.member;
    let deadline = Instant::now() + CONNECT_TIMEOUT;
    let mut ends = ConnEnds {
        side: ConnSide::Dial,
        local: None,
        remote: target.address.clone(),
    };
    let name = Some(peer.name.as_str());
    let since = Instant::now();
    let connected =
        tokio::time::timeout_at(deadline, TcpStream::connect(target.address.as_str())).await;
    let tcp = match connected {
        Ok(Ok(tcp)) => tcp,
        Ok(Err(e)) => {
            debug!(peer = %peer.name, error = %e, "dial failed");
            let error = e.to_string();
            trace.handshake_failed(name, &ends, "connect", &error, since.elapsed());
            return Err(failed(DialStep::Connect, error));
        }
        Err(_) => {
            debug!(peer = %peer.name, "dial timed out");
            trace.handshake_failed(name, &ends, "connect", "timed out", since.elapsed());
            return Err(failed(DialStep::Connect, "timed out".into()));
        }
    };
    ends.local = tcp.local_addr().ok();
    if let Ok(remote) = tcp.peer_addr() {
        ends.remote = remote.to_string();
    }
    trace.connect(name, &ends, Some(&target.address));
    let since = Instant::now();
    let conn = match tokio::time::timeout_at(deadline, transport.connect(peer, tcp)).await {
        Ok(Ok(conn)) => conn,
        Ok(Err(e)) => {
            debug!(peer = %peer.name, error = %e, "dial failed");
            let error = e.to_string();
            trace.handshake_failed(name, &ends, "handshake", &error, since.elapsed());
            return Err(failed(DialStep::Handshake, error));
        }
        Err(_) => {
            debug!(peer = %peer.name, "dial timed out");
            trace.handshake_failed(name, &ends, "handshake", "timed out", since.elapsed());
            return Err(failed(DialStep::Handshake, "timed out".into()));
        }
    };
    trace.handshake(&conn.peer, &ends, conn.tls.as_ref(), since.elapsed());
    if conn.peer != peer.name {
        warn!(expected = %peer.name, got = %conn.peer, "dialled peer identified as another member");
        let error = format!("dialled {} but the peer is {}", peer.name, conn.peer);
        trace.handshake_failed(name, &ends, "identify", &error, since.elapsed());
        return Err(failed(DialStep::Identify, error));
    }
    Ok((conn, ends))
}

/// The next probe dial request for `peer`; never once the actor is gone.
async fn next_probe(probes: &mut broadcast::Receiver<ServerId>, peer: ServerId) {
    loop {
        match probes.recv().await {
            Ok(p) if p == peer => return,
            Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
            Err(broadcast::error::RecvError::Closed) => std::future::pending::<()>().await,
        }
    }
}

/// What a dial loop needs to run a probe dial of its peer.
struct Prober {
    transport: Arc<dyn Transport>,
    target: DialTarget,
    cmd: mpsc::Sender<Command>,
    limits: LinkLimits,
    trace: ConnTrace,
    shutdown: watch::Receiver<bool>,
    /// The probe in flight (dialling, or running the link it made).
    running: Option<tokio::task::JoinHandle<()>>,
}

impl Prober {
    /// Dials the peer once more, alongside the link that is up, unless a probe is still in flight: if it links, the
    /// node closes the silent link. The probe's link runs in its own task until it ends.
    fn probe(&mut self) {
        if self.running.as_ref().is_some_and(|h| !h.is_finished()) {
            return;
        }
        let (transport, target, cmd, limits, trace, shutdown) = (
            self.transport.clone(),
            self.target.clone(),
            self.cmd.clone(),
            self.limits,
            self.trace.clone(),
            self.shutdown.clone(),
        );
        debug!(peer = %target.member.name, "probe dial");
        self.running = Some(tokio::spawn(async move {
            if let Ok((conn, ends)) = dial(&*transport, &target, &trace).await {
                run_link(cmd, conn, target.member.id, ends, limits, shutdown).await;
            }
        }));
    }
}

/// Waits `delay`; `false` on shutdown or once `target` is no longer a dial target (re-checked at every change of
/// the network or the peers, so a removed peer is not waited for).
async fn wait_or_stop(
    delay: Duration,
    me: ServerId,
    target: &DialTarget,
    inputs: &mut DialInputs,
    shutdown: &mut watch::Receiver<bool>,
) -> bool {
    let sleep = tokio::time::sleep(delay);
    tokio::pin!(sleep);
    loop {
        tokio::select! {
            () = &mut sleep => return true,
            () = wait_shutdown(shutdown) => return false,
            alive = inputs.changed() => {
                if !alive || !inputs.still_dialled(me, target) {
                    debug!(peer = %target.member.name, "no longer a dial target");
                    return false;
                }
            }
        }
    }
}

/// Keeps one link to `target` up, redialling with backoff, while it stays one of `me`'s dial
/// targets. Returns on shutdown, or before a (re)dial once `target` is no longer a target; a link
/// that is up is left alone (it stays until it drops; the node closes links to removed members).
/// A peer that is already linked (it dialled us) is not dialled again: the loop checks every
/// [`LINKED_RECHECK`]. `adopted` signals the end of a link to the peer this runtime adopted (hot
/// reload): the loop dials only once it ended. While a link to the peer is up, a probe dial request
/// for it (`probes`) opens a second connection ([`Prober::probe`]). Failed dials go to `book` until one succeeds or
/// the loop ends.
#[allow(clippy::too_many_arguments)]
async fn dial_loop(
    transport: Arc<dyn Transport>,
    me: ServerId,
    target: DialTarget,
    inputs: DialInputs,
    cmd: mpsc::Sender<Command>,
    limits: LinkLimits,
    trace: ConnTrace,
    shutdown: watch::Receiver<bool>,
    adopted: Option<oneshot::Receiver<()>>,
    probes: broadcast::Receiver<ServerId>,
    book: DialBook,
) {
    let peer = target.member.id;
    dial_loop_inner(
        transport,
        me,
        target,
        inputs,
        cmd.clone(),
        limits,
        trace,
        shutdown,
        adopted,
        probes,
        &book,
    )
    .await;
    book.clear(peer);
    notify_dial(&cmd, peer, None);
}

/// [`dial_loop`] without the final clean-up of its [`DialBook`].
#[allow(clippy::too_many_arguments)]
async fn dial_loop_inner(
    transport: Arc<dyn Transport>,
    me: ServerId,
    target: DialTarget,
    mut inputs: DialInputs,
    cmd: mpsc::Sender<Command>,
    limits: LinkLimits,
    trace: ConnTrace,
    mut shutdown: watch::Receiver<bool>,
    mut adopted: Option<oneshot::Receiver<()>>,
    mut probes: broadcast::Receiver<ServerId>,
    book: &DialBook,
) {
    let mut backoff = Backoff::default();
    let peer = target.member.id;
    let mut prober = Prober {
        transport: transport.clone(),
        target: target.clone(),
        cmd: cmd.clone(),
        limits,
        trace: trace.clone(),
        shutdown: shutdown.clone(),
        running: None,
    };
    loop {
        if let Some(mut ended) = adopted.take() {
            loop {
                tokio::select! {
                    _ = &mut ended => break,
                    () = wait_shutdown(&mut shutdown) => return,
                    () = next_probe(&mut probes, peer) => prober.probe(),
                }
            }
            backoff.reset();
        }
        if !inputs.still_dialled(me, &target) {
            debug!(peer = %target.member.name, "no longer a dial target");
            return;
        }
        let Some(is_linked) = linked(&cmd, peer, &mut shutdown).await else {
            return;
        };
        if is_linked {
            let wait = wait_or_stop(LINKED_RECHECK, me, &target, &mut inputs, &mut shutdown);
            tokio::pin!(wait);
            loop {
                tokio::select! {
                    go_on = &mut wait => {
                        if !go_on {
                            return;
                        }
                        break;
                    }
                    () = next_probe(&mut probes, peer) => prober.probe(),
                }
            }
            continue;
        }
        let attempt = tokio::select! {
            r = dial(&*transport, &target, &trace) => r,
            () = wait_shutdown(&mut shutdown) => return,
        };
        let attempt = match attempt {
            Ok(ok) => {
                book.clear(peer);
                notify_dial(&cmd, peer, None);
                Some(ok)
            }
            Err(error) => {
                book.failed(peer, error.to_string(), unix_ms());
                notify_dial(&cmd, peer, Some(&error));
                None
            }
        };
        if let Some((conn, ends)) = attempt {
            let up = Instant::now();
            let run = run_link(cmd.clone(), conn, peer, ends, limits, shutdown.clone());
            tokio::pin!(run);
            loop {
                tokio::select! {
                    () = &mut run => break,
                    () = next_probe(&mut probes, peer) => prober.probe(),
                }
            }
            backoff.link_ended(up.elapsed());
        }
        let delay = backoff.next_delay();
        if !wait_or_stop(delay, me, &target, &mut inputs, &mut shutdown).await {
            return;
        }
    }
}

/// Runs one [`dial_loop`] per dial target of `me` in the current network and `[[peer]]` list, starting loops for
/// targets that appear when either changes, and logging each new set of reasons a peer is not dialled. A loop ends
/// by itself when its peer stops being a target; a target whose loop ended (e.g. its address changed) gets a new
/// loop. `adopted`: the end signals of adopted links, per peer (see [`dial_loop`]).
#[allow(clippy::too_many_arguments)]
pub(super) async fn dial_supervisor(
    transport: Arc<dyn Transport>,
    me: ServerId,
    net: watch::Receiver<NetworkConfig>,
    peers: watch::Receiver<Vec<Peer>>,
    cmd: mpsc::Sender<Command>,
    limits: LinkLimits,
    trace: ConnTrace,
    mut shutdown: watch::Receiver<bool>,
    mut adopted: BTreeMap<ServerId, oneshot::Receiver<()>>,
    probes: broadcast::Sender<ServerId>,
    book: DialBook,
) {
    let mut inputs = DialInputs { net, peers };
    // Name of the member each running loop dials.
    let mut running: BTreeMap<tokio::task::Id, String> = BTreeMap::new();
    let mut loops = JoinSet::new();
    let mut warned: Vec<String> = Vec::new();
    loop {
        let plan = inputs.plan(me);
        if plan.warnings != warned {
            for w in &plan.warnings {
                warn!("[[peer]]: {w}");
            }
            warned = plan.warnings;
        }
        for target in plan.targets {
            if running.values().any(|name| *name == target.member.name) {
                continue;
            }
            let name = target.member.name.clone();
            let peer_id = target.member.id;
            let handle = loops.spawn(dial_loop(
                transport.clone(),
                me,
                target,
                DialInputs {
                    net: inputs.net.clone(),
                    peers: inputs.peers.clone(),
                },
                cmd.clone(),
                limits,
                trace.clone(),
                shutdown.clone(),
                adopted.remove(&peer_id),
                probes.subscribe(),
                book.clone(),
            ));
            running.insert(handle.id(), name);
        }
        tokio::select! {
            () = wait_shutdown(&mut shutdown) => break,
            alive = inputs.changed() => {
                if !alive {
                    break;
                }
            }
            Some(done) = loops.join_next_with_id(), if !loops.is_empty() => {
                let id = match &done {
                    Ok((id, ())) => *id,
                    Err(e) => e.id(),
                };
                running.remove(&id);
            }
        }
    }
    while loops.join_next().await.is_some() {}
}

#[cfg(test)]
mod tests {
    use ircu3_node::config::{LinkSpec, Member, Role, lower_id_peers};

    use super::*;

    fn member(name: &str, id: u32) -> Member {
        Member {
            name: name.into(),
            id: ServerId(id),
            role: Role::Hub,
            address: Some("127.0.0.1:9".into()),
            cert_sha256: vec!["ab".repeat(32)],
            key_sha256: Vec::new(),
            votes: None,
            client_address: None,
        }
    }

    #[cfg(feature = "test-control")]
    fn conn_trace() -> ConnTrace {
        ConnTrace::new("hub1", Arc::new(crate::trace::TraceSwitch::default()))
    }

    #[cfg(not(feature = "test-control"))]
    fn conn_trace() -> ConnTrace {
        ConnTrace
    }

    /// A running dial loop of `hub1` for `hub2` whose adopted link has ended, with what it follows.
    struct AdoptedLoop {
        task: tokio::task::JoinHandle<()>,
        stop: watch::Sender<bool>,
        _inputs: (watch::Sender<NetworkConfig>, watch::Sender<Vec<Peer>>),
        _probes: broadcast::Sender<ServerId>,
    }

    /// Starts an [`AdoptedLoop`] on the actor queue `cmd`.
    fn adopted_dial_loop(cmd: mpsc::Sender<Command>) -> AdoptedLoop {
        let me = ServerId(1);
        let net = NetworkConfig {
            name: "testnet".into(),
            casemapping: "rfc1459".into(),
            members: vec![member("hub1", 1), member("hub2", 2)],
            links: vec![LinkSpec {
                a: "hub1".into(),
                b: "hub2".into(),
            }],
        };
        let peers = lower_id_peers(me, &net);
        let target = dial_targets_in(me, &net, &peers).remove(0);
        let transport: Arc<dyn Transport> =
            Arc::new(super::super::transport::PlainTcp::new(me, net.clone()));
        let (net_tx, net_rx) = watch::channel(net);
        let (peers_tx, peers_rx) = watch::channel(peers);
        let (stop, shutdown) = watch::channel(false);
        // The adopted link has already ended.
        let (_, ended) = oneshot::channel();
        let (probes, _) = broadcast::channel(1);
        let task = tokio::spawn(dial_loop(
            transport,
            me,
            target,
            DialInputs {
                net: net_rx,
                peers: peers_rx,
            },
            cmd,
            LinkLimits::default(),
            conn_trace(),
            shutdown,
            Some(ended),
            probes.subscribe(),
            DialBook::default(),
        ));
        AdoptedLoop {
            task,
            stop,
            _inputs: (net_tx, peers_tx),
            _probes: probes,
        }
    }

    /// A hot reload's export ends the dial loops by shutdown, after the adopted link's end has woken them while the
    /// actor's queue goes away. A loop whose query is stuck in that queue, never answered nor dropped, still ends.
    #[tokio::test]
    async fn a_dial_loop_whose_query_is_never_answered_ends_on_shutdown() {
        let (cmd, mut queue) = mpsc::channel(8);
        let dial = adopted_dial_loop(cmd);
        // Taken off the queue and kept: never answered, never dropped.
        let query = tokio::time::timeout(Duration::from_secs(5), queue.recv())
            .await
            .expect("the loop asks whether the peer is linked")
            .expect("query");
        assert!(matches!(query, Command::Linked { .. }));
        dial.stop.send_replace(true);
        let ended = tokio::time::timeout(Duration::from_secs(5), dial.task).await;
        assert!(ended.is_ok(), "the dial loop did not end on shutdown");
        drop(query);
    }

    /// A dial loop whose query the actor drops unanswered (the export drops what it finds in the frozen actor's
    /// queue) neither dials nor asks again: its runtime is going away. It ends on shutdown.
    #[tokio::test]
    async fn a_dial_loop_whose_query_is_dropped_waits_for_shutdown_without_dialling() {
        let (cmd, mut queue) = mpsc::channel(8);
        let dial = adopted_dial_loop(cmd);
        let query = tokio::time::timeout(Duration::from_secs(5), queue.recv())
            .await
            .expect("the loop asks whether the peer is linked")
            .expect("query");
        drop(query);
        // A failed dial would be followed by the next query after the first backoff delay.
        tokio::time::sleep(BACKOFF_INITIAL * 3).await;
        assert!(
            queue.try_recv().is_err(),
            "the loop dialled and asked again"
        );
        assert!(!dial.task.is_finished());
        dial.stop.send_replace(true);
        let ended = tokio::time::timeout(Duration::from_secs(5), dial.task).await;
        assert!(ended.is_ok(), "the dial loop did not end on shutdown");
    }

    /// A dial that fails is recorded with its step and error, counted while it keeps failing, and forgotten when the
    /// loop ends.
    #[tokio::test]
    async fn failed_dials_are_recorded_until_the_loop_ends() {
        // Nothing listens there: a free port, bound and released.
        let free = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = free.local_addr().expect("addr");
        drop(free);
        let book = DialBook::default();
        let (cmd, mut queue) = mpsc::channel(8);
        let me = ServerId(1);
        let mut hub2 = member("hub2", 2);
        hub2.address = Some(addr.to_string());
        let net = NetworkConfig {
            name: "testnet".into(),
            casemapping: "rfc1459".into(),
            members: vec![member("hub1", 1), hub2],
            links: vec![LinkSpec {
                a: "hub1".into(),
                b: "hub2".into(),
            }],
        };
        let peers = lower_id_peers(me, &net);
        let target = dial_targets_in(me, &net, &peers).remove(0);
        let transport: Arc<dyn Transport> =
            Arc::new(super::super::transport::PlainTcp::new(me, net.clone()));
        let (_net_tx, net_rx) = watch::channel(net);
        let (_peers_tx, peers_rx) = watch::channel(peers);
        let (stop, shutdown) = watch::channel(false);
        let (probes, _) = broadcast::channel(1);
        let task = tokio::spawn(dial_loop(
            transport,
            me,
            target,
            DialInputs {
                net: net_rx,
                peers: peers_rx,
            },
            cmd,
            LinkLimits::default(),
            conn_trace(),
            shutdown,
            None,
            probes.subscribe(),
            book.clone(),
        ));
        // Answer "not linked" twice: two dials, both refused, each told to the node.
        let mut told = 0;
        let mut asked = 0;
        while asked < 2 || told < 2 {
            let command = tokio::time::timeout(Duration::from_secs(5), queue.recv())
                .await
                .expect("the loop asks whether the peer is linked, or tells a failure")
                .expect("command");
            match command {
                Command::Linked { reply, .. } => {
                    asked += 1;
                    let _ = reply.send(false);
                }
                Command::DialFailed { peer, step, .. } => {
                    assert_eq!((peer, step), (ServerId(2), DialStep::Connect));
                    told += 1;
                }
                other => panic!("unexpected command {other:?}"),
            }
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while book.failing().first().is_none_or(|d| d.failures < 2) {
            assert!(Instant::now() < deadline, "{:?}", book.failing());
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let failing = book.failing();
        assert_eq!(failing.len(), 1);
        assert_eq!(failing[0].peer, ServerId(2));
        assert!(failing[0].error.starts_with("connect: "), "{failing:?}");
        assert!(failing[0].failing_since_ms <= failing[0].last_failure_ms);
        stop.send_replace(true);
        let ended = tokio::time::timeout(Duration::from_secs(5), task).await;
        assert!(ended.is_ok(), "the dial loop did not end on shutdown");
        assert!(book.failing().is_empty(), "forgotten when the loop ends");
        let mut cleared = false;
        while let Ok(command) = queue.try_recv() {
            cleared |= matches!(command, Command::DialCleared { peer } if peer == ServerId(2));
        }
        assert!(cleared, "the node is told the peer is no longer dialled");
    }
}
