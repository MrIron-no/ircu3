use std::future::Future;
use std::sync::atomic::Ordering;

use ircu3_node::config::{DialTarget, LinkSpec, Member, Peer, Role, lower_id_peers};
use ircu3_node::io::TimerId;
use tokio::net::TcpStream;

use super::admission::{MESH_FIRST_BYTE_TIMEOUT, MESH_HANDSHAKES_PER_SOURCE};
use super::dialer::{Backoff, dial_targets_in};
use super::*;

fn member(name: &str, id: u32, address: &str) -> Member {
    Member {
        name: name.into(),
        id: ServerId(id),
        role: if id < 100 { Role::Hub } else { Role::Leaf },
        address: Some(address.into()),
        cert_sha256: vec!["ab".repeat(32)],
        key_sha256: Vec::new(),
        votes: None,
        client_address: None,
    }
}

fn link(a: &str, b: &str) -> LinkSpec {
    LinkSpec {
        a: a.into(),
        b: b.into(),
    }
}

fn network(members: Vec<Member>, links: Vec<LinkSpec>) -> NetworkConfig {
    NetworkConfig {
        name: "testnet".into(),
        casemapping: "rfc1459".into(),
        members,
        links,
    }
}

fn mesh() -> NetworkConfig {
    network(
        vec![
            member("hub1", 1, "hub1:7000"),
            member("hub2", 2, "hub2:7000"),
            member("hub3", 3, "hub3:7000"),
            member("leaf1", 101, "leaf1:7000"),
        ],
        vec![
            link("hub1", "hub2"),
            link("hub3", "hub1"),
            link("hub2", "hub3"),
            link("leaf1", "hub1"),
            link("hub2", "leaf1"),
        ],
    )
}

/// The targets of the test networks' `[[peer]]` rule (`lower_id_peers`).
fn dial_targets(cfg: &NodeConfig) -> Vec<DialTarget> {
    let peers = lower_id_peers(cfg.server_id, &cfg.network);
    dial_targets_in(cfg.server_id, &cfg.network, &peers)
}

fn names(targets: &[DialTarget]) -> Vec<&str> {
    targets.iter().map(|t| t.member.name.as_str()).collect()
}

#[test]
fn lower_id_dials() {
    let cfg = |name: &str, id: u32| NodeConfig::with_defaults(name, ServerId(id), mesh());
    assert_eq!(
        names(&dial_targets(&cfg("hub1", 1))),
        ["hub2", "hub3", "leaf1"]
    );
    assert_eq!(names(&dial_targets(&cfg("hub2", 2))), ["hub3", "leaf1"]);
    // hub3 is linked to hub1 and hub2 (both lower) and to nobody higher.
    assert!(dial_targets(&cfg("hub3", 3)).is_empty());
    // The leaf has the highest id: it only accepts.
    assert!(dial_targets(&cfg("leaf1", 101)).is_empty());
}

#[test]
fn unlinked_members_are_not_dialled() {
    let net = network(
        vec![member("hub1", 1, "a:1"), member("hub2", 2, "b:1")],
        vec![],
    );
    let cfg = NodeConfig::with_defaults("hub1", ServerId(1), net);
    assert!(dial_targets(&cfg).is_empty());
}

#[test]
fn backoff_sequence() {
    let mut b = Backoff::default();
    let got: Vec<u64> = (0..7)
        .map(|_| u64::try_from(b.next_delay().as_millis()).expect("ms"))
        .collect();
    assert_eq!(got, [200, 400, 800, 1600, 2000, 2000, 2000]);
    b.reset();
    assert_eq!(b.next_delay(), Duration::from_millis(200));
    assert_eq!(b.next_delay(), Duration::from_millis(400));
}

/// Polls `fut` with a timeout; `None` if it did not complete.
async fn within<F: Future>(d: Duration, fut: F) -> Option<F::Output> {
    tokio::time::timeout(d, fut).await.ok()
}

#[tokio::test(start_paused = true)]
async fn timer_replacement_keeps_latest() {
    let start = Instant::now();
    let mut timers = Timers::default();
    timers.set(TimerId::Beacon, start + Duration::from_millis(100));
    timers.set(TimerId::Beacon, start + Duration::from_millis(300));
    assert_eq!(timers.len(), 1);
    // The replaced 100 ms deadline never fires.
    assert_eq!(
        within(Duration::from_millis(250), timers.expired()).await,
        None
    );
    assert_eq!(timers.expired().await, TimerId::Beacon);
    assert_eq!(start.elapsed(), Duration::from_millis(300));
    // Fired timers are gone.
    assert_eq!(
        within(Duration::from_secs(60), timers.expired()).await,
        None
    );
}

#[tokio::test(start_paused = true)]
async fn timer_replacement_can_move_earlier() {
    let start = Instant::now();
    let mut timers = Timers::default();
    timers.set(TimerId::JoinGrace, start + Duration::from_millis(500));
    timers.set(TimerId::JoinGrace, start + Duration::from_millis(50));
    assert_eq!(timers.expired().await, TimerId::JoinGrace);
    assert_eq!(start.elapsed(), Duration::from_millis(50));
    assert_eq!(
        within(Duration::from_secs(60), timers.expired()).await,
        None
    );
}

#[tokio::test(start_paused = true)]
async fn timers_fire_in_deadline_order_then_id_order() {
    let start = Instant::now();
    let mut timers = Timers::default();
    let at = |ms| start + Duration::from_millis(ms);
    timers.set(TimerId::SnapshotTimeout, at(200));
    timers.set(TimerId::AckTimeout { seq: 2 }, at(100));
    timers.set(TimerId::AckTimeout { seq: 1 }, at(100));
    timers.set(TimerId::Beacon, at(300));
    let mut fired = Vec::new();
    for _ in 0..4 {
        fired.push(timers.expired().await);
    }
    assert_eq!(
        fired,
        [
            TimerId::AckTimeout { seq: 1 },
            TimerId::AckTimeout { seq: 2 },
            TimerId::SnapshotTimeout,
            TimerId::Beacon,
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn clock_offset_shifts_wall_time_only() {
    let clock = Clock::new();
    let before = clock.now();
    tokio::time::advance(Duration::from_millis(5)).await;
    clock.offset().store(3_600_000, Ordering::Relaxed);
    let after = clock.now();
    assert!(after.wall_ms >= before.wall_ms + 3_600_000);
    assert!(after.wall_ms < before.wall_ms + 3_600_000 + 60_000);
    assert_eq!(after.mono_ns - before.mono_ns, 5_000_000);
    assert_eq!(clock.deadline(after.mono_ns), Instant::now());
    clock.offset().store(-i64::MAX, Ordering::Relaxed);
    assert_eq!(clock.now().wall_ms, 0);
}

#[tokio::test]
async fn plain_tcp_preamble_identifies_dialer() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr").to_string();
    let net = network(
        vec![member("hub1", 1, "unused:1"), member("hub2", 2, &addr)],
        vec![link("hub1", "hub2")],
    );
    let dialer = PlainTcp::new(ServerId(1), net.clone());
    let acceptor = PlainTcp::new(ServerId(2), net.clone());
    let hub2 = net.member_by_id(ServerId(2)).expect("hub2").clone();
    let tcp = TcpStream::connect(&addr).await.expect("tcp connect");
    let (dialled, accepted) = tokio::join!(dialer.connect(&hub2, tcp), async {
        let (tcp, _) = listener.accept().await.expect("accept");
        acceptor.accept(tcp).await
    });
    let mut dialled = dialled.expect("connect");
    let mut accepted = accepted.expect("accept auth");
    assert_eq!(dialled.peer, "hub2");
    assert_eq!(accepted.peer, "hub1");
    // The preamble is consumed: the stream carries only what follows.
    dialled.stream.write_all(b"frame").await.expect("write");
    let mut buf = [0u8; 5];
    accepted.stream.read_exact(&mut buf).await.expect("read");
    assert_eq!(&buf, b"frame");
}

#[tokio::test]
async fn plain_tcp_rejects_unknown_preamble() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let net = network(
        vec![member("hub1", 1, "unused:1"), member("hub2", 2, "unused:2")],
        vec![],
    );
    let acceptor = PlainTcp::new(ServerId(2), net);
    let mut client = TcpStream::connect(addr).await.expect("connect");
    client.write_all(&99u32.to_be_bytes()).await.expect("write");
    let (tcp, _) = listener.accept().await.expect("accept");
    let err = acceptor.accept(tcp).await.err().expect("rejected");
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(err.to_string().contains("99"), "{err}");
}

// ---- Whole-runtime tests over loopback TCP ----

const WAIT: Duration = Duration::from_secs(5);

fn two_member_network(a1: SocketAddr, a2: SocketAddr) -> NetworkConfig {
    network(
        vec![
            member("hub1", 1, &a1.to_string()),
            member("hub2", 2, &a2.to_string()),
        ],
        vec![link("hub1", "hub2")],
    )
}

fn node_cfg(name: &str, id: u32, net: &NetworkConfig) -> NodeConfig {
    let mut c = NodeConfig::with_defaults(name, ServerId(id), net.clone());
    c.heartbeat_interval_ms = 100;
    c.join_grace_ms = 200;
    c
}

fn start(cfg: NodeConfig, listener: TcpListener) -> Runtime {
    let transport = Arc::new(PlainTcp::new(cfg.server_id, cfg.network.clone()));
    Runtime::start(cfg, listener, transport).expect("start runtime")
}

/// [`start`] dialling exactly `peers` (node.toml `[[peer]]`).
fn start_peers(cfg: NodeConfig, listener: TcpListener, peers: Vec<Peer>) -> Runtime {
    let transport = Arc::new(PlainTcp::new(cfg.server_id, cfg.network.clone()));
    let mut setup = Setup::new(cfg, listener, transport);
    setup.peers = peers;
    Runtime::launch(setup).expect("start runtime")
}

/// Polls `check` against fresh snapshots of `h` until it holds or `WAIT` elapses.
async fn eventually(h: &RuntimeHandle, what: &str, check: impl Fn(&NodeSnapshot) -> bool) {
    let deadline = Instant::now() + WAIT;
    loop {
        let snap = h.snapshot().await.expect("snapshot");
        if check(&snap) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {what}: {snap:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn established_with(snap: &NodeSnapshot, peer: u32) -> bool {
    snap.links
        .iter()
        .any(|l| l.peer == ServerId(peer) && l.established)
}

/// Injects a probe until the node is ready and confirms it; returns the event's origin.
async fn inject_probe(h: &RuntimeHandle, value: u64) -> OriginId {
    let deadline = Instant::now() + WAIT;
    loop {
        match h.inject(InjectOp::Probe { value }).await.expect("inject") {
            InjectOutcome::Confirmed { origin, .. }
            | InjectOutcome::ConfirmTimeout { origin, .. } => return origin,
            InjectOutcome::Refused { reason } => {
                assert!(Instant::now() < deadline, "probe refused: {reason}");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

async fn loopback() -> (TcpListener, SocketAddr) {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let a = l.local_addr().expect("addr");
    (l, a)
}

#[tokio::test]
async fn incarnation_is_unix_ms_at_start() {
    // Design §7.10.10: a restarted node's new incarnation is the Unix time in ms at start,
    // so it is above every earlier incarnation of the same server.
    let ((l1, a1), (_l2, a2)) = (loopback().await, loopback().await);
    let net = two_member_network(a1, a2);
    let before = unix_ms();
    let r = start(node_cfg("hub1", 1, &net), l1);
    let after = unix_ms();
    let inc = r.incarnation().0;
    assert!(
        (before..=after).contains(&inc),
        "{before} <= {inc} <= {after}"
    );
    let snap = r.handle().snapshot().await.expect("snapshot");
    assert_eq!(snap.incarnation, r.incarnation());
    // It starts Joining and, with no ready peer, is Ready at genesis after the grace.
    eventually(&r.handle(), "hub1 ready at genesis", |s| s.ready).await;
}

#[tokio::test]
async fn probe_injected_on_one_runtime_reaches_the_other() {
    let ((l1, a1), (l2, a2)) = (loopback().await, loopback().await);
    let net = two_member_network(a1, a2);
    let r2 = start(node_cfg("hub2", 2, &net), l2);
    let r1 = start(node_cfg("hub1", 1, &net), l1);
    assert_eq!(r1.local_addr(), a1);
    let (h1, h2) = (r1.handle(), r2.handle());
    eventually(&h1, "hub1 linked", |s| established_with(s, 2)).await;
    eventually(&h2, "hub2 linked", |s| established_with(s, 1)).await;

    let origin = inject_probe(&h1, 42).await;
    assert_eq!(origin.server, ServerId(1));
    assert_eq!(origin.incarnation, r1.incarnation());
    eventually(&h2, "probe at hub2", |s| {
        s.state.probes.contains(&(origin, 42))
    })
    .await;

    let audit = h1.audit(0).await.expect("audit");
    assert_eq!(audit.next, 1);
    assert_eq!(audit.events.len(), 1);
    assert_eq!(audit.events[0].origin, origin);
    assert!(h2.audit(0).await.expect("audit").events.is_empty());

    r1.shutdown().await;
    r2.shutdown().await;
    assert_eq!(h1.snapshot().await.err(), Some(RuntimeStopped));
}

/// Log output captured by a test subscriber.
#[cfg(feature = "test-control")]
#[derive(Clone, Default)]
struct Captured(Arc<std::sync::Mutex<Vec<u8>>>);

#[cfg(feature = "test-control")]
impl io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().expect("lock").extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(feature = "test-control")]
impl Captured {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().expect("lock")).into_owned()
    }
}

#[cfg(feature = "test-control")]
#[tokio::test]
async fn traced_runtime_logs_every_frame_until_switched_off() {
    use crate::trace::{TARGET, TraceSettings};
    use tracing_subscriber::Layer;
    use tracing_subscriber::filter::{LevelFilter, Targets};
    use tracing_subscriber::layer::SubscriberExt;

    let log = Captured::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::registry().with(
        tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .with_filter(Targets::new().with_target(TARGET, LevelFilter::TRACE)),
    );
    // The test runtime is single-threaded: every task logs to this subscriber.
    let _guard = tracing::subscriber::set_default(subscriber);

    let ((l1, a1), (l2, a2)) = (loopback().await, loopback().await);
    let net = two_member_network(a1, a2);
    let r2 = start(node_cfg("hub2", 2, &net), l2);
    let transport = Arc::new(PlainTcp::new(ServerId(1), net.clone()));
    let mut setup = Setup::new(node_cfg("hub1", 1, &net), l1, transport);
    setup.trace = TraceSettings {
        frames: true,
        full: false,
    };
    let r1 = Runtime::launch(setup).expect("launch");
    let (h1, h2) = (r1.handle(), r2.handle());
    eventually(&h1, "hub1 linked", |s| established_with(s, 2)).await;
    let origin = inject_probe(&h1, 7).await;
    eventually(&h2, "probe at hub2", |s| {
        s.state.probes.contains(&(origin, 7))
    })
    .await;

    let text = log.text();
    let has = |needle: &str| text.lines().any(|l| l.contains(needle));
    assert!(has("ircu3::s2s: hub1 → hub2 link=1 Hello {"), "{text}");
    assert!(has("ircu3::s2s: hub1 ← hub2 link=1 Hello {"), "{text}");
    assert!(has("ircu3::s2s: hub1 → hub2 link=1 Event {"), "{text}");
    assert!(has("ircu3::s2s: hub1 ← hub2 link=1 Ack {"), "{text}");
    assert!(!has(": hub2 "), "hub2 does not trace: {text}");

    h1.set_trace(TraceSettings::default());
    let before = log.text().len();
    // Heartbeats keep flowing (every 100 ms), untraced.
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(log.text().len(), before, "{}", log.text());
    // Switched on again, tracing resumes at a frame boundary.
    h1.set_trace(TraceSettings {
        frames: true,
        full: false,
    });
    tokio::time::sleep(Duration::from_millis(400)).await;
    let after = log.text();
    let tail = &after[before..];
    assert!(tail.contains("Beacon {"), "{tail}");
    assert!(!tail.contains("Undecodable"), "{tail}");

    r1.shutdown().await;
    r2.shutdown().await;
}

#[tokio::test]
async fn acceptor_closes_authenticated_members_that_are_not_link_neighbours() {
    // hub3 is a member (it authenticates) but has no link to hub2.
    let (l2, a2) = loopback().await;
    let net = network(
        vec![
            member("hub1", 1, "unused:1"),
            member("hub2", 2, &a2.to_string()),
            member("hub3", 3, "unused:3"),
        ],
        vec![link("hub1", "hub2")],
    );
    let r2 = start(node_cfg("hub2", 2, &net), l2);
    let h2 = r2.handle();
    // Identifies as `id`; returns the first read (an accepted link starts with our Hello).
    async fn first_read(addr: SocketAddr, id: u32) -> io::Result<usize> {
        let mut tcp = TcpStream::connect(addr).await?;
        tcp.write_all(&id.to_be_bytes()).await?;
        let mut buf = [0u8; 64];
        tcp.read(&mut buf).await
    }

    let neighbour = within(WAIT, first_read(a2, 1))
        .await
        .expect("hello in time");
    assert!(
        matches!(neighbour, Ok(n) if n > 0),
        "neighbour hub1 must get a Hello: {neighbour:?}"
    );
    let stranger = within(WAIT, first_read(a2, 3))
        .await
        .expect("closed in time");
    assert!(
        matches!(stranger, Ok(0) | Err(_)),
        "non-neighbour hub3 must be closed without a Hello: {stranger:?}"
    );
    let snap = h2.snapshot().await.expect("snapshot");
    assert!(snap.links.iter().all(|l| l.peer != ServerId(3)), "{snap:?}");
    r2.shutdown().await;
}

#[tokio::test]
async fn clock_offset_reaches_event_stamps() {
    let ((l1, a1), (_, a2)) = (loopback().await, loopback().await);
    let net = two_member_network(a1, a2);
    let r1 = start(node_cfg("hub1", 1, &net), l1);
    let h1 = r1.handle();
    let hour: i64 = 3_600_000;
    h1.set_clock_offset_ms(hour);
    assert_eq!(h1.clock_offset_ms(), hour);
    let before = unix_ms();
    inject_probe(&h1, 1).await;
    let ev = &h1.audit(0).await.expect("audit").events[0];
    assert!(ev.stamp.wall_ms >= before + 3_600_000, "{ev:?}");
    r1.shutdown().await;
}

#[tokio::test]
async fn redials_after_accepting_side_restarts() {
    let ((l1, a1), (l2, a2)) = (loopback().await, loopback().await);
    let net = two_member_network(a1, a2);
    let r2 = start(node_cfg("hub2", 2, &net), l2);
    let r1 = start(node_cfg("hub1", 1, &net), l1);
    let h1 = r1.handle();
    eventually(&h1, "first link", |s| established_with(s, 2)).await;
    let first_link = h1.snapshot().await.expect("snapshot").links[0].link;

    // The accepting side goes away: listener and connections close.
    r2.shutdown().await;
    eventually(&h1, "link down", |s| s.links.is_empty()).await;

    // It comes back on the same address with a new incarnation.
    let l2 = TcpListener::bind(a2).await.expect("rebind");
    let r2 = start(node_cfg("hub2", 2, &net), l2);
    let inc2 = r2.incarnation();
    let h2 = r2.handle();
    eventually(&h1, "relink", |s| {
        s.links
            .iter()
            .any(|l| l.peer == ServerId(2) && l.established && l.peer_incarnation == Some(inc2))
    })
    .await;
    // Link ids are never reused.
    let relink = h1.snapshot().await.expect("snapshot").links[0].link;
    assert!(relink > first_link, "{relink:?} <= {first_link:?}");

    let origin = inject_probe(&h1, 7).await;
    eventually(&h2, "probe after relink", |s| {
        s.state.probes.contains(&(origin, 7))
    })
    .await;
    r1.shutdown().await;
    r2.shutdown().await;
}

#[tokio::test]
async fn node_close_drops_the_connection() {
    let ((l1, a1), (_, a2)) = (loopback().await, loopback().await);
    let net = two_member_network(a1, a2);
    let r1 = start(node_cfg("hub1", 1, &net), l1);
    // Pose as hub2, then send a frame with an oversized length prefix.
    let mut client = TcpStream::connect(a1).await.expect("connect");
    client
        .write_all(&2u32.to_be_bytes())
        .await
        .expect("preamble");
    eventually(&r1.handle(), "link up", |s| !s.links.is_empty()).await;
    client.write_all(&[0xff; 8]).await.expect("garbage");
    // The node's Hello may arrive first; then the runtime closes the stream.
    let mut sink = Vec::new();
    let read = within(WAIT, client.read_to_end(&mut sink)).await;
    assert!(read.is_some(), "connection was not closed");
    eventually(&r1.handle(), "link removed", |s| s.links.is_empty()).await;
    r1.shutdown().await;
}

#[tokio::test]
async fn unknown_preamble_is_rejected_without_link() {
    let ((l1, a1), (_, a2)) = (loopback().await, loopback().await);
    let net = two_member_network(a1, a2);
    let r1 = start(node_cfg("hub1", 1, &net), l1);
    let mut client = TcpStream::connect(a1).await.expect("connect");
    client
        .write_all(&77u32.to_be_bytes())
        .await
        .expect("preamble");
    let mut sink = Vec::new();
    let read = within(WAIT, client.read_to_end(&mut sink)).await;
    assert!(read.is_some(), "connection was not closed");
    assert!(sink.is_empty(), "no Hello for a stranger");
    assert!(r1.handle().snapshot().await.expect("snap").links.is_empty());
    r1.shutdown().await;
}

#[test]
fn backoff_resets_only_after_a_stable_link() {
    let mut b = Backoff::default();
    b.next_delay();
    b.next_delay();
    // A link that drops right away does not reset the backoff.
    b.link_ended(Duration::from_millis(100));
    b.link_ended(STABLE_LINK);
    assert_eq!(b.next_delay(), Duration::from_millis(800));
    b.link_ended(STABLE_LINK + Duration::from_millis(1));
    assert_eq!(b.next_delay(), BACKOFF_INITIAL);
}

/// hub1 linked to hub2, whose address does not resolve: hub1's dials fail, so the runtime
/// under test only gets links by accepting hub2 (a link neighbour, so it is admitted).
fn accepting_pair() -> NetworkConfig {
    network(
        vec![member("hub1", 1, "unused:1"), member("hub2", 2, "unused:2")],
        vec![link("hub1", "hub2")],
    )
}

/// Connects to `addr` posing as hub2 over the plain test transport.
async fn pose_as_hub2(addr: SocketAddr) -> TcpStream {
    let mut c = TcpStream::connect(addr).await.expect("connect");
    c.write_all(&2u32.to_be_bytes()).await.expect("preamble");
    c
}

async fn counts_reach(h: &RuntimeHandle, want: (u64, u64)) {
    let deadline = Instant::now() + WAIT;
    while h.link_counts() != want {
        assert!(
            Instant::now() < deadline,
            "link counts {:?}, want {want:?}",
            h.link_counts()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn link_up_and_down_counted_once_per_link() {
    let (l1, a1) = loopback().await;
    let r1 = start(node_cfg("hub1", 1, &accepting_pair()), l1);
    let h = r1.handle();

    // 1. The peer closes.
    let c = pose_as_hub2(a1).await;
    counts_reach(&h, (1, 0)).await;
    drop(c);
    counts_reach(&h, (1, 1)).await;

    // 2. The node emits Close (oversized frame).
    let mut c = pose_as_hub2(a1).await;
    counts_reach(&h, (2, 1)).await;
    c.write_all(&[0xff; 8]).await.expect("garbage");
    counts_reach(&h, (2, 2)).await;
    let mut sink = Vec::new();
    assert!(within(WAIT, c.read_to_end(&mut sink)).await.is_some());
    drop(c);

    // 3. Shutdown with a link open.
    let _c = pose_as_hub2(a1).await;
    counts_reach(&h, (3, 2)).await;
    r1.shutdown().await;
    assert_eq!(h.link_counts(), (3, 3));
    // Nothing is counted twice afterwards either.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(h.link_counts(), (3, 3));
}

#[tokio::test]
async fn shutdown_is_prompt_with_a_hung_handshake() {
    let (l1, a1) = loopback().await;
    let r1 = start(node_cfg("hub1", 1, &accepting_pair()), l1);
    // Connects but never sends its preamble.
    let _hung = TcpStream::connect(a1).await.expect("connect");
    tokio::time::sleep(Duration::from_millis(100)).await;
    let began = Instant::now();
    r1.shutdown().await;
    assert!(
        began.elapsed() < Duration::from_secs(1),
        "shutdown took {:?}",
        began.elapsed()
    );
}

/// Opens `n` connections to `addr` that send one byte and then nothing, and one more; whether that one was closed
/// within a second while the first `n` are still open.
async fn extra_is_dropped_after(addr: SocketAddr, n: usize) -> bool {
    let mut hung = Vec::new();
    for _ in 0..n {
        let mut c = TcpStream::connect(addr).await.expect("connect");
        c.write_all(&[0]).await.expect("first byte");
        hung.push(c);
    }
    // Let the acceptor pick all of them up.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut extra = TcpStream::connect(addr).await.expect("connect");
    extra.write_all(&[0]).await.expect("first byte");
    let mut sink = Vec::new();
    let closed = within(Duration::from_secs(1), extra.read_to_end(&mut sink))
        .await
        .is_some();
    // The ones within the cap are still waiting (ACCEPT_TIMEOUT is 5 s).
    let mut byte = [0u8; 1];
    let first_open = within(Duration::from_millis(100), hung[0].read(&mut byte))
        .await
        .is_none();
    closed && first_open
}

#[tokio::test]
async fn an_unknown_source_gets_two_pending_handshakes() {
    // hub2's address does not resolve: 127.0.0.1 is no member's.
    let (l1, a1) = loopback().await;
    let r1 = start(node_cfg("hub1", 1, &accepting_pair()), l1);
    assert!(extra_is_dropped_after(a1, MESH_HANDSHAKES_PER_SOURCE).await);
    r1.shutdown().await;
}

#[tokio::test]
async fn a_known_member_address_gets_two_pending_handshakes_per_member() {
    // Three other members at 127.0.0.1: six handshakes from there.
    let net = network(
        vec![
            member("hub1", 1, "unused:1"),
            member("hub2", 2, "127.0.0.1:1"),
            member("hub3", 3, "127.0.0.1:2"),
            member("hub4", 4, "127.0.0.1:3"),
        ],
        vec![link("hub1", "hub2")],
    );
    let (l1, a1) = loopback().await;
    let r1 = start(node_cfg("hub1", 1, &net), l1);
    assert!(extra_is_dropped_after(a1, 3 * MESH_HANDSHAKES_PER_SOURCE).await);
    r1.shutdown().await;
}

#[tokio::test]
async fn a_silent_mesh_connection_is_dropped_at_the_first_byte_deadline() {
    let (l1, a1) = loopback().await;
    let r1 = start(node_cfg("hub1", 1, &accepting_pair()), l1);
    let began = Instant::now();
    let mut silent = TcpStream::connect(a1).await.expect("connect");
    let mut sink = Vec::new();
    assert!(
        within(Duration::from_secs(4), silent.read_to_end(&mut sink))
            .await
            .is_some(),
        "dropped before ACCEPT_TIMEOUT (5 s)"
    );
    assert!(began.elapsed() >= MESH_FIRST_BYTE_TIMEOUT - Duration::from_millis(100));
    r1.shutdown().await;
}

/// Accepts any TCP connection as hub2 and hands the runtime one end of an in-memory pipe
/// with a one-byte buffer; the test keeps the other end and never reads it unless it says so.
struct PipeTransport {
    far_ends: std::sync::Mutex<Vec<tokio::io::DuplexStream>>,
}

impl PipeTransport {
    fn new() -> Arc<PipeTransport> {
        Arc::new(PipeTransport {
            far_ends: std::sync::Mutex::new(Vec::new()),
        })
    }

    fn take_far_end(&self) -> Option<tokio::io::DuplexStream> {
        self.far_ends.lock().expect("lock").pop()
    }
}

impl Transport for PipeTransport {
    fn connect<'a>(
        &'a self,
        _: &'a Member,
        _: TcpStream,
    ) -> BoxFuture<'a, io::Result<Authenticated>> {
        Box::pin(async { Err(io::Error::other("PipeTransport does not dial")) })
    }

    fn accept(&self, _tcp: TcpStream) -> BoxFuture<'_, io::Result<Authenticated>> {
        Box::pin(async move {
            let (near, far) = tokio::io::duplex(1);
            self.far_ends.lock().expect("lock").push(far);
            Ok(Authenticated {
                stream: ConnStream::Pipe(Box::new(near)),
                peer: "hub2".into(),
                tls: None,
            })
        })
    }
}

async fn start_piped(limits: LinkLimits) -> (Runtime, Arc<PipeTransport>, TcpStream) {
    let (l1, a1) = loopback().await;
    let pipes = PipeTransport::new();
    let r = Runtime::start_with(
        node_cfg("hub1", 1, &accepting_pair()),
        l1,
        pipes.clone(),
        limits,
    )
    .expect("start");
    let mut trigger = TcpStream::connect(a1).await.expect("connect");
    // The acceptor waits for a first byte before the transport's handshake.
    trigger.write_all(b"x").await.expect("first byte");
    (r, pipes, trigger)
}

/// Waits until `far` reports end of stream (the runtime dropped its end).
async fn far_end_closed(far: &mut tokio::io::DuplexStream) {
    let mut sink = Vec::new();
    let done = within(WAIT, far.read_to_end(&mut sink)).await;
    assert!(done.is_some(), "runtime kept the stream open");
}

#[tokio::test]
async fn writer_overflow_closes_the_link() {
    // The Hello alone exceeds the queue limit; the peer never reads.
    let limits = LinkLimits {
        max_queued_bytes: 4,
        write_timeout: Duration::from_secs(60),
    };
    let (r, pipes, _trigger) = start_piped(limits).await;
    let h = r.handle();
    counts_reach(&h, (1, 1)).await;
    eventually(&h, "link removed", |s| s.links.is_empty()).await;
    let mut far = pipes.take_far_end().expect("far end");
    far_end_closed(&mut far).await;
    // The link task's own report is not counted again.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(h.link_counts(), (1, 1));
    r.shutdown().await;
    assert_eq!(h.link_counts(), (1, 1));
}

#[tokio::test]
async fn stalled_writer_drops_the_link() {
    let limits = LinkLimits {
        max_queued_bytes: 1 << 20,
        write_timeout: Duration::from_millis(200),
    };
    let began = Instant::now();
    let (r, pipes, _trigger) = start_piped(limits).await;
    let h = r.handle();
    counts_reach(&h, (1, 1)).await;
    assert!(began.elapsed() >= Duration::from_millis(200));
    let mut far = pipes.take_far_end().expect("far end");
    far_end_closed(&mut far).await;
    r.shutdown().await;
}

#[tokio::test]
async fn close_with_a_non_reading_peer_still_ends_the_link() {
    let limits = LinkLimits {
        max_queued_bytes: 1 << 20,
        write_timeout: Duration::from_secs(1),
    };
    let (r, pipes, _trigger) = start_piped(limits).await;
    let h = r.handle();
    counts_reach(&h, (1, 0)).await;
    let mut far = pipes.take_far_end().expect("far end");
    // The preamble write is stuck in the one-byte pipe. A header that is no preamble makes the
    // node Close (checked as soon as its 6 bytes arrive); the peer still never
    // reads, so the flush cannot finish.
    far.write_all(&[0xff; 6]).await.expect("garbage");
    eventually(&h, "node closed the link", |s| s.links.is_empty()).await;
    assert_eq!(h.link_counts(), (1, 0), "link task still flushing");
    counts_reach(&h, (1, 1)).await;
    far_end_closed(&mut far).await;
    r.shutdown().await;
}

#[tokio::test]
async fn actor_panic_surfaces() {
    let (l1, _) = loopback().await;
    let mut r = start(node_cfg("hub1", 1, &accepting_pair()), l1);
    let h = r.handle();
    h.crash_actor().await;
    let failure = within(WAIT, r.failed()).await.expect("failure reported");
    assert!(failure.0.contains("injected actor panic"), "{failure}");
    assert_eq!(h.snapshot().await.err(), Some(RuntimeStopped));
    let began = Instant::now();
    r.shutdown().await;
    assert!(began.elapsed() < Duration::from_secs(1));
}

#[tokio::test]
async fn failed_stays_pending_while_healthy() {
    let (l1, _) = loopback().await;
    let mut r = start(node_cfg("hub1", 1, &accepting_pair()), l1);
    assert!(
        within(Duration::from_millis(200), r.failed())
            .await
            .is_none()
    );
    r.shutdown().await;
}

#[tokio::test]
async fn inject_within_reports_the_outcome() {
    let (l1, _) = loopback().await;
    let r = start(node_cfg("hub1", 1, &accepting_pair()), l1);
    let h = r.handle();
    let deadline = Instant::now() + WAIT;
    loop {
        match h
            .inject_within(InjectOp::Probe { value: 3 }, Duration::from_secs(3))
            .await
            .expect("inject")
        {
            InjectOutcome::Confirmed { origin, seq }
            | InjectOutcome::ConfirmTimeout { origin, seq } => {
                assert_eq!(origin.server, ServerId(1));
                assert_eq!(seq, 1);
                break;
            }
            InjectOutcome::Refused { reason } => {
                assert!(Instant::now() < deadline, "refused: {reason}");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
    r.shutdown().await;
    assert_eq!(
        h.inject_within(InjectOp::Probe { value: 4 }, Duration::from_secs(1))
            .await
            .err(),
        Some(RuntimeStopped)
    );
}

const ADMIN_SECRET: [u8; 32] = [7; 32];

fn admin_key() -> [u8; 32] {
    ircu3_core::netconfig::public_key(&ADMIN_SECRET)
}

/// `net` as config `version`, signed with `ADMIN_SECRET`.
fn signed(net: &NetworkConfig, version: u64) -> (ircu3_core::netconfig::NetConfig, Vec<u8>) {
    let config = net.to_net_config(version, admin_key());
    let signature = config.sign(&ADMIN_SECRET);
    (config, signature)
}

/// Ready and on the majority side: a proposal can be accepted.
async fn proposable(h: &RuntimeHandle, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let s = h.snapshot().await.expect("snapshot");
        if s.ready && s.majority {
            return;
        }
        assert!(Instant::now() < deadline, "{what} never proposable: {s:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Proposes until the node accepts (it may still be settling); panics on a refusal other
/// than "not ready" / "no majority".
async fn propose_ok(h: &RuntimeHandle, net: &NetworkConfig, version: u64) {
    let (config, signature) = signed(net, version);
    let deadline = Instant::now() + WAIT;
    loop {
        let outcome = h
            .propose_network_within(config.clone(), signature.clone(), WAIT)
            .await
            .expect("propose");
        match outcome {
            InjectOutcome::Confirmed { .. } | InjectOutcome::ConfirmTimeout { .. } => return,
            InjectOutcome::Refused { reason } => {
                assert!(
                    ["not ready", "no majority"].contains(&reason.as_str()),
                    "v{version} refused: {reason}"
                );
                assert!(Instant::now() < deadline, "v{version} refused: {reason}");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

fn admin_cfg(name: &str, id: u32, net: &NetworkConfig) -> NodeConfig {
    let mut c = node_cfg(name, id, net);
    c.admin_key = Some(admin_key());
    c.reachability_timeout_ms = 500;
    c
}

mod clients;
mod network;
mod p10;
mod peers;
mod websocket;
