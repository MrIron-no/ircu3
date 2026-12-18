//! Whole-runtime tests of the border's P10 links (p10-border.md): a fake P10 server over loopback, plain and
//! TLS, exchanging lines through the server interface (`ircu3_irc::p10link`). The tests read what the runtime feeds
//! the server from a tap and make it send with injected outputs; the server's border speaks too (its `PASS`
//! and `SERVER` when it dials, its burst once the peer registers), so the fake server skips those lines.

use std::time::Duration;

use ircu3_core::p10::{P10Config, ServerNumeric};
use ircu3_irc::p10link::{P10Input, P10LinkId, P10LinkState, P10Output};
use ircu3_node::node::P10LinkGate;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use super::super::p10::{P10Command, P10Gate, REASON_P10_SENDQ, REASON_PING_TIMEOUT, p10_gate};
use super::*;
use crate::config::P10LinkConfig;
use crate::handover::codec;
use crate::tls::p10::{P10Tls, test_identity};

const PEER: &str = "hub.p10.example";
const PASSWORD: &str = "linkpass";

/// A `[[p10_link]]` to `PEER`: dialled at `address` when given, accepted from loopback otherwise.
fn link_cfg(address: Option<SocketAddr>, pin: Option<&str>) -> P10LinkConfig {
    P10LinkConfig {
        name: PEER.into(),
        address: address.map(|a| a.to_string()),
        accept_from: if address.is_none() {
            vec![ircu3_irc::ipcheck::IpMask::parse("127.0.0.1").expect("mask")]
        } else {
            Vec::new()
        },
        password: PASSWORD.into(),
        tls: pin.is_some(),
        cert_sha256: pin.map(str::to_string).into_iter().collect(),
        key_sha256: Vec::new(),
        ping_freq: Duration::from_secs(60),
        autoconnect: address.is_some(),
        connect_freq: Duration::from_millis(400),
        sendq: 1 << 20,
    }
}

/// hub2, running: the hub of hub1's side, which holds the votes once hub1 is the gateway and confirms hub1's hub
/// lease, without which the border may not link (`Node::p10_link_gate`).
struct Hub2 {
    a1: SocketAddr,
    a2: SocketAddr,
    net: NetworkConfig,
    _runtime: Runtime,
}

impl Hub2 {
    /// Starts hub2 in the network of hub1 (at `a1`) and hub2.
    async fn start(a1: SocketAddr) -> Hub2 {
        let (l2, a2) = loopback().await;
        let net = hub1_hub2(a1, Some(a2));
        let runtime = start_peers(admin_cfg("hub2", 2, &net), l2, Vec::new());
        Hub2 {
            a1,
            a2,
            net,
            _runtime: runtime,
        }
    }
}

/// hub1's setup in the network of hub1 and `hub2`, with `p10`.
fn border_setup(mesh: TcpListener, hub2: &Hub2, p10: P10Setup) -> Setup {
    border_setup_in(mesh, &hub2.net, p10)
}

/// hub1's setup in `net`, with `p10`. The gate opens as soon as hub2 confirms hub1's lease: these tests are about the
/// runtime's links, not about how long the lease must hold first (`p10_lease_stable_ms`).
fn border_setup_in(mesh: TcpListener, net: &NetworkConfig, p10: P10Setup) -> Setup {
    let mut cfg = admin_cfg("hub1", 1, net);
    cfg.p10_lease_stable_ms = 0;
    let transport = Arc::new(PlainTcp::new(cfg.server_id, cfg.network.clone()));
    let mut setup = Setup::new(cfg, mesh, transport);
    setup.p10 = p10;
    setup
}

fn p10_setup(
    links: Vec<P10LinkConfig>,
    listener: Option<TcpListener>,
    tls: Option<P10Tls>,
) -> P10Setup {
    P10Setup {
        links,
        listener,
        tls: tls.map(Arc::new),
        backoff_initial: Duration::from_millis(50),
    }
}

/// Every P10 input the runtime feeds `h`'s server from now on.
async fn tap(h: &RuntimeHandle) -> mpsc::UnboundedReceiver<P10Input> {
    let (tx, rx) = mpsc::unbounded_channel();
    h.tx.send(Command::P10(P10Command::Tap(tx)))
        .await
        .expect("tap");
    rx
}

/// Carries `outputs` out as if `h`'s server had returned them.
async fn server_says(h: &RuntimeHandle, outputs: Vec<P10Output>) {
    h.tx.send(Command::P10(P10Command::Outputs(outputs)))
        .await
        .expect("outputs");
}

/// hub1 and hub2 (at `a2`, or without an address), linked.
fn hub1_hub2(a1: SocketAddr, a2: Option<SocketAddr>) -> NetworkConfig {
    let mut hub2 = member("hub2", 2, "unused:1");
    hub2.address = a2.map(|a| a.to_string());
    network(
        vec![member("hub1", 1, &a1.to_string()), hub2],
        vec![link("hub1", "hub2")],
    )
}

/// The signed network config naming hub1 the P10 border: hub1 is a gateway member (no votes, no mesh address),
/// linked to hub2, the only hub, which holds the votes. hub2 runs only when `a2` is given.
fn border_config(
    a1: SocketAddr,
    a2: Option<SocketAddr>,
) -> (ircu3_core::netconfig::NetConfig, Vec<u8>) {
    let mut net = hub1_hub2(a1, a2);
    net.members[0].role = Role::Gateway;
    net.members[0].address = None;
    let mut config = net.to_net_config(1, admin_key());
    config.p10 = Some(Box::new(P10Config {
        name: "mesh.p10.example".into(),
        numeric: ServerNumeric(7),
        description: "the mesh".into(),
        gateway: "hub1".into(),
        oper_class: "oper".into(),
        uworld: Vec::new(),
        servers: Vec::new(),
        uplinks: vec![PEER.into()],
        network_features: false,
        network_time: false,
    }));
    let signature = config.sign(&ADMIN_SECRET);
    (config, signature)
}

/// Waits for hub1 to be ready, then makes it the P10 border by a signed config, with `hub2` running.
async fn make_border(h: &RuntimeHandle, hub2: &Hub2) {
    make_border_with(h, hub2.a1, Some(hub2.a2)).await;
}

/// [`make_border`] with hub2 running at `a2`, when given.
async fn make_border_with(h: &RuntimeHandle, a1: SocketAddr, a2: Option<SocketAddr>) {
    eventually(h, "ready", |s| s.ready).await;
    if a2.is_some() {
        proposable(h, "hub1 with hub2").await;
    }
    let (config, signature) = border_config(a1, a2);
    let deadline = Instant::now() + WAIT;
    loop {
        let outcome = h
            .propose_network_within(
                config.clone(),
                signature.clone(),
                Duration::from_millis(300),
            )
            .await
            .expect("propose");
        match outcome {
            InjectOutcome::Confirmed { .. } | InjectOutcome::ConfirmTimeout { .. } => break,
            InjectOutcome::Refused { reason } => {
                assert!(Instant::now() < deadline, "border config refused: {reason}");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
    eventually(h, "hub1 is the P10 border", |s| {
        p10_gate(&s.state, "hub1") == P10Gate::Active
    })
    .await;
    if a2.is_some() {
        // The node's link gate: caught up since its start, and hub2 confirms its hub lease.
        eventually(h, "hub1 may link", |s| s.p10_link == P10LinkGate::Open).await;
    }
}

/// The next P10 input of `rx`.
async fn next(rx: &mut mpsc::UnboundedReceiver<P10Input>) -> P10Input {
    tokio::time::timeout(WAIT, rx.recv())
        .await
        .expect("no P10 input in time")
        .expect("tap open")
}

/// The next input, which must be a `LinkUp`: its link and info.
async fn link_up(
    rx: &mut mpsc::UnboundedReceiver<P10Input>,
) -> (P10LinkId, ircu3_irc::p10link::P10LinkInfo) {
    match next(rx).await {
        P10Input::LinkUp { link, info } => (link, info),
        other => panic!("expected LinkUp, got {other:?}"),
    }
}

async fn line(rx: &mut mpsc::UnboundedReceiver<P10Input>) -> (P10LinkId, String) {
    match next(rx).await {
        P10Input::Line { link, line } => (link, line),
        other => panic!("expected a line, got {other:?}"),
    }
}

async fn link_down(rx: &mut mpsc::UnboundedReceiver<P10Input>) -> (P10LinkId, String) {
    match next(rx).await {
        P10Input::LinkDown { link, reason } => (link, reason),
        other => panic!("expected LinkDown, got {other:?}"),
    }
}

/// The fake P10 server's next line from us.
async fn peer_line<R: tokio::io::AsyncBufRead + Unpin>(r: &mut R) -> String {
    let mut s = String::new();
    let n = tokio::time::timeout(WAIT, r.read_line(&mut s))
        .await
        .expect("no line in time")
        .expect("read");
    assert!(n > 0, "closed");
    s
}

/// Reads the fake P10 server's lines until `want` (with CR LF): the border's own lines before it are skipped.
async fn until_line<R: tokio::io::AsyncBufRead + Unpin>(r: &mut R, want: &str) {
    let mut seen = Vec::new();
    for _ in 0..64 {
        let l = peer_line(r).await;
        if l == want {
            return;
        }
        seen.push(l);
    }
    panic!("no {want:?} after {seen:?}");
}

/// Whether `r` sees the connection close within `WAIT` (reading everything until then).
async fn closes<R: tokio::io::AsyncRead + Unpin>(r: &mut R) -> bool {
    let mut buf = [0u8; 1024];
    let deadline = Instant::now() + WAIT;
    loop {
        match tokio::time::timeout_at(deadline, r.read(&mut buf)).await {
            Ok(Ok(0) | Err(_)) => return true,
            Ok(Ok(_)) => {}
            Err(_) => return false,
        }
    }
}

/// The border dials the fake server, lines go both ways through the interface (framed, cut at 510 bytes), a
/// `Close` flushes and ends the link, and the dial loop links again after its backoff.
#[tokio::test]
async fn a_dialled_link_carries_lines_both_ways_and_redials_after_a_close() {
    let ((l1, a1), (peer, pa)) = (loopback().await, loopback().await);
    let hub2 = Hub2::start(a1).await;
    let setup = border_setup(
        l1,
        &hub2,
        p10_setup(vec![link_cfg(Some(pa), None)], None, None),
    );
    let r = Runtime::launch(setup).expect("launch");
    let h = r.handle();
    let mut rx = tap(&h).await;
    make_border(&h, &hub2).await;

    let (tcp, _) = tokio::time::timeout(WAIT, peer.accept())
        .await
        .expect("dialled")
        .expect("accept");
    let (link, info) = link_up(&mut rx).await;
    assert_eq!(info.name, PEER);
    assert_eq!(info.password, PASSWORD);
    assert!(info.outbound);
    assert!(!info.tls());
    assert_eq!(info.ping_freq_ms, 60_000);
    let (rd, mut wr) = tcp.into_split();
    let mut rd = BufReader::new(rd);

    // In: framed on LF (CR dropped), split across writes, an over-long line cut at 510 bytes.
    wr.write_all(b"PASS :linkpass\r\nSERVER hub.p10.example 1 1767225000 1767225600 J10 AB]]] +h6 :x\r\nAB G !1")
        .await
        .expect("write");
    assert_eq!(line(&mut rx).await, (link, "PASS :linkpass".to_string()));
    assert_eq!(
        line(&mut rx).await.1,
        "SERVER hub.p10.example 1 1767225000 1767225600 J10 AB]]] +h6 :x"
    );
    wr.write_all(b"23 mesh.p10.example\n").await.expect("write");
    assert_eq!(line(&mut rx).await.1, "AB G !123 mesh.p10.example");
    let long = format!("AB P #c :{}\r\n", "y".repeat(600));
    wr.write_all(long.as_bytes()).await.expect("write");
    assert_eq!(line(&mut rx).await.1.len(), 510);

    // Out: one line each, CR LF added, a smuggled second line cut.
    server_says(
        &h,
        vec![
            P10Output::Send {
                link,
                line: "PASS :linkpass".into(),
            },
            P10Output::Send {
                link,
                line: "SERVER mesh.p10.example 1 0 0 J10 AH]]] +h6 :the mesh\r\nAH SQ x".into(),
            },
        ],
    )
    .await;
    until_line(
        &mut rd,
        "SERVER mesh.p10.example 1 0 0 J10 AH]]] +h6 :the mesh\r\n",
    )
    .await;

    // Close: what was queued goes out first, then the connection ends and the server hears LinkDown.
    server_says(
        &h,
        vec![
            P10Output::Send {
                link,
                line: "ERROR :Closing Link".into(),
            },
            P10Output::Close {
                link,
                reason: "test close".into(),
            },
        ],
    )
    .await;
    assert_eq!(peer_line(&mut rd).await, "ERROR :Closing Link\r\n");
    assert!(closes(&mut rd).await);
    assert_eq!(link_down(&mut rx).await, (link, "test close".to_string()));

    // Redialled: a new link with a new id.
    let (_tcp, _) = tokio::time::timeout(WAIT, peer.accept())
        .await
        .expect("redialled")
        .expect("accept");
    let (again, _) = link_up(&mut rx).await;
    assert!(again > link, "{again:?} after {link:?}");
    r.shutdown().await;
}

/// A peer that refuses (closes at once) is redialled with a growing delay, and nothing is dialled while a link is up
/// or before the node is the border.
#[tokio::test]
async fn dials_wait_for_the_border_and_back_off() {
    let ((l1, a1), (peer, pa)) = (loopback().await, loopback().await);
    let hub2 = Hub2::start(a1).await;
    let setup = border_setup(
        l1,
        &hub2,
        p10_setup(vec![link_cfg(Some(pa), None)], None, None),
    );
    let r = Runtime::launch(setup).expect("launch");
    let h = r.handle();
    let mut rx = tap(&h).await;
    // Not the border yet: no dial.
    eventually(&h, "ready", |s| s.ready).await;
    let early = tokio::time::timeout(Duration::from_millis(300), peer.accept()).await;
    assert!(early.is_err(), "dialled before being the border");
    make_border(&h, &hub2).await;

    // Refused three times: each dial a LinkUp and a LinkDown, further apart each time (50, 100, 200 ms...).
    let mut at = Vec::new();
    for _ in 0..3 {
        let (tcp, _) = tokio::time::timeout(WAIT, peer.accept())
            .await
            .expect("dialled")
            .expect("accept");
        at.push(Instant::now());
        let (link, _) = link_up(&mut rx).await;
        drop(tcp);
        // `eof`, or a reset when the border's PASS and SERVER were left unread.
        assert_eq!(link_down(&mut rx).await.0, link);
    }
    assert!(at[2] - at[1] > at[1] - at[0], "{at:?}");

    // While a link is up nothing more is dialled.
    let (tcp, _) = tokio::time::timeout(WAIT, peer.accept())
        .await
        .expect("dialled")
        .expect("accept");
    let _ = link_up(&mut rx).await;
    let more = tokio::time::timeout(Duration::from_millis(600), peer.accept()).await;
    assert!(more.is_err(), "dialled while a link is up");
    drop(tcp);
    r.shutdown().await;
}

/// Accepted links: from an address an entry accepts; one at a time; a peer the gate does not allow is dropped.
#[tokio::test]
async fn an_accepted_link_is_one_at_a_time() {
    let ((l1, a1), (pl, pa)) = (loopback().await, loopback().await);
    let hub2 = Hub2::start(a1).await;
    let setup = border_setup(
        l1,
        &hub2,
        p10_setup(vec![link_cfg(None, None)], Some(pl), None),
    );
    let r = Runtime::launch(setup).expect("launch");
    assert_eq!(r.p10_addr(), Some(pa));
    let h = r.handle();
    let mut rx = tap(&h).await;
    // Before the node is the border a connection is dropped.
    eventually(&h, "ready", |s| s.ready).await;
    let mut early = TcpStream::connect(pa).await.expect("connect");
    assert!(closes(&mut early).await);
    make_border(&h, &hub2).await;

    let mut first = TcpStream::connect(pa).await.expect("connect");
    let (link, info) = link_up(&mut rx).await;
    assert!(!info.outbound);
    first.write_all(b"PASS :theirs\r\n").await.expect("write");
    assert_eq!(line(&mut rx).await, (link, "PASS :theirs".to_string()));
    // A second P10 server while one is linked: dropped.
    let mut second = TcpStream::connect(pa).await.expect("connect");
    assert!(closes(&mut second).await);
    // The first link is untouched.
    server_says(
        &h,
        vec![P10Output::Send {
            link,
            line: "PASS :linkpass".into(),
        }],
    )
    .await;
    let mut rd = BufReader::new(first);
    assert_eq!(peer_line(&mut rd).await, "PASS :linkpass\r\n");
    r.shutdown().await;
}

/// TLS both ways, pinned: the dialled server's certificate and the accepted server's client certificate.
#[tokio::test]
async fn tls_links_pin_the_peer_certificate() {
    let (us, our_pin) = test_identity("mesh.example");
    let (them, their_pin) = test_identity(PEER);
    let ((l1, a1), (peer, pa)) = (loopback().await, loopback().await);
    let hub2 = Hub2::start(a1).await;
    let setup = border_setup(
        l1,
        &hub2,
        p10_setup(vec![link_cfg(Some(pa), Some(&their_pin))], None, Some(us)),
    );
    let r = Runtime::launch(setup).expect("launch");
    let h = r.handle();
    let mut rx = tap(&h).await;
    make_border(&h, &hub2).await;
    let (tcp, _) = tokio::time::timeout(WAIT, peer.accept())
        .await
        .expect("dialled")
        .expect("accept");
    let ours = [our_pin.clone()];
    let pins = crate::tls::p10::LinkPins {
        cert_sha256: &ours,
        key_sha256: &[],
    };
    let mut tls = them.accept(&pins, tcp).await.expect("pinned handshake");
    assert_eq!(tls.cert_sha256, our_pin);
    let (link, info) = link_up(&mut rx).await;
    assert_eq!(info.cert_sha256.as_deref(), Some(their_pin.as_str()));
    tls.stream
        .write_all(b"PASS :theirs\r\n")
        .await
        .expect("write");
    assert_eq!(line(&mut rx).await, (link, "PASS :theirs".to_string()));
    server_says(
        &h,
        vec![P10Output::Send {
            link,
            line: "PASS :linkpass".into(),
        }],
    )
    .await;
    let mut rd = BufReader::new(tls.stream);
    assert_eq!(peer_line(&mut rd).await, "PASS :linkpass\r\n");
    r.shutdown().await;

    // A server whose certificate is not the pinned one never gets a link.
    let (impostor, _) = test_identity(PEER);
    let ((l1, a1), (peer, pa)) = (loopback().await, loopback().await);
    let hub2 = Hub2::start(a1).await;
    let (us, our_pin) = test_identity("mesh.example");
    let setup = border_setup(
        l1,
        &hub2,
        p10_setup(vec![link_cfg(Some(pa), Some(&their_pin))], None, Some(us)),
    );
    let r = Runtime::launch(setup).expect("launch");
    let h = r.handle();
    let mut rx = tap(&h).await;
    make_border(&h, &hub2).await;
    let (tcp, _) = tokio::time::timeout(WAIT, peer.accept())
        .await
        .expect("dialled")
        .expect("accept");
    let ours = [our_pin.clone()];
    let pins = crate::tls::p10::LinkPins {
        cert_sha256: &ours,
        key_sha256: &[],
    };
    let _ = impostor.accept(&pins, tcp).await;
    let none = tokio::time::timeout(Duration::from_millis(300), rx.recv()).await;
    assert!(none.is_err(), "an unpinned server got a link: {none:?}");
    r.shutdown().await;
}

/// A link whose SendQ overflows is dropped without flushing (IRCu's `dead_link`).
#[tokio::test]
async fn a_sendq_overflow_closes_the_link() {
    let ((l1, a1), (peer, pa)) = (loopback().await, loopback().await);
    let hub2 = Hub2::start(a1).await;
    let mut cfg = link_cfg(Some(pa), None);
    cfg.sendq = 100;
    let setup = border_setup(l1, &hub2, p10_setup(vec![cfg], None, None));
    let r = Runtime::launch(setup).expect("launch");
    let h = r.handle();
    let mut rx = tap(&h).await;
    make_border(&h, &hub2).await;

    let (_tcp, _) = tokio::time::timeout(WAIT, peer.accept())
        .await
        .expect("dialled")
        .expect("accept");
    let (link, _) = link_up(&mut rx).await;
    let burst = (0..10)
        .map(|i| P10Output::Send {
            link,
            line: format!("AB P #c :{i:040}"),
        })
        .collect();
    server_says(&h, burst).await;
    assert_eq!(
        link_down(&mut rx).await,
        (link, REASON_P10_SENDQ.to_string())
    );
    r.shutdown().await;
}

/// A link that receives nothing for twice its ping frequency times out.
#[tokio::test]
async fn a_silent_link_times_out() {
    let ((l1, a1), (peer, pa)) = (loopback().await, loopback().await);
    let hub2 = Hub2::start(a1).await;
    let mut cfg = link_cfg(Some(pa), None);
    cfg.ping_freq = Duration::from_millis(300);
    let setup = border_setup(l1, &hub2, p10_setup(vec![cfg], None, None));
    let r = Runtime::launch(setup).expect("launch");
    let h = r.handle();
    let mut rx = tap(&h).await;
    make_border(&h, &hub2).await;

    // The peer says one line and then nothing.
    let (mut tcp, _) = tokio::time::timeout(WAIT, peer.accept())
        .await
        .expect("dialled")
        .expect("accept");
    tcp.write_all(b"PASS :theirs\r\n").await.expect("write");
    let (link, _) = link_up(&mut rx).await;
    assert_eq!(line(&mut rx).await.0, link);
    let since = Instant::now();
    assert_eq!(
        link_down(&mut rx).await,
        (link, REASON_PING_TIMEOUT.to_string())
    );
    assert!(
        since.elapsed() >= Duration::from_millis(450),
        "{:?}",
        since.elapsed()
    );
    assert!(closes(&mut tcp).await);
    r.shutdown().await;
}

/// A hot reload carries the link over: same connection, same link id, the partial line and the border's opaque
/// state with it; nothing is redialled meanwhile.
#[tokio::test]
async fn a_handover_keeps_the_link_its_partial_line_and_the_state_blob() {
    let ((l1, a1), (peer, pa)) = (loopback().await, loopback().await);
    let hub2 = Hub2::start(a1).await;
    let links = vec![link_cfg(Some(pa), None)];
    let r = Runtime::launch(border_setup(
        l1,
        &hub2,
        p10_setup(links.clone(), None, None),
    ))
    .expect("launch");
    let h = r.handle();
    let mut rx = tap(&h).await;
    make_border(&h, &hub2).await;
    let (tcp, _) = tokio::time::timeout(WAIT, peer.accept())
        .await
        .expect("dialled")
        .expect("accept");
    let (link, _) = link_up(&mut rx).await;
    let (rd, mut wr) = tcp.into_split();
    let mut rd = BufReader::new(rd);
    wr.write_all(b"PASS :theirs\r\nAB G !1 mesh.p10")
        .await
        .expect("write");
    assert_eq!(line(&mut rx).await, (link, "PASS :theirs".to_string()));
    // Let the partial line reach the actor's framer.
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Export; the border's state (the mirror, numnicks, …) rides in the record.
    let frozen = r
        .freeze(Duration::from_millis(500))
        .await
        .map_err(|(_, e)| e)
        .expect("freeze");
    let (mut state, handles) = frozen.export().await.expect("export");
    assert_eq!(state.p10_links.len(), 1);
    let record = &mut state.p10_links[0];
    assert_eq!(record.link, link);
    assert_eq!(record.name, PEER);
    assert!(record.dialled);
    let blob: P10LinkState = record.state.clone().expect("the border's state");
    let encoded = codec::encode(&state).expect("encode");
    let state = codec::decode(&encoded).expect("decode");
    let setup = border_setup(
        handles.mesh_listener,
        &hub2,
        p10_setup(links.clone(), None, None),
    );
    let r = Runtime::adopt(setup, state, handles.streams).expect("adopt");
    let h = r.handle();
    let mut rx = tap(&h).await;

    // The rest of the partial line completes it, on the same link.
    wr.write_all(b".example\r\n").await.expect("write");
    assert_eq!(
        line(&mut rx).await,
        (link, "AB G !1 mesh.p10.example".to_string())
    );
    server_says(
        &h,
        vec![P10Output::Send {
            link,
            line: "AH Z AB !1".into(),
        }],
    )
    .await;
    until_line(&mut rd, "AH Z AB !1\r\n").await;
    // No redial while the adopted link is up.
    let redial = tokio::time::timeout(Duration::from_millis(400), peer.accept()).await;
    assert!(redial.is_err(), "redialled an adopted link");

    // The border hands the adopted state back: a second handover carries it again.
    let frozen = r
        .freeze(Duration::from_millis(500))
        .await
        .map_err(|(_, e)| e)
        .expect("freeze");
    let (state, handles) = frozen.export().await.expect("export");
    assert_eq!(state.p10_links.len(), 1);
    assert_eq!(state.p10_links[0].state.as_ref(), Some(&blob));
    assert_eq!(state.counters.next_p10_link, link.0 + 1);
    let setup = border_setup(handles.mesh_listener, &hub2, p10_setup(links, None, None));
    let r = Runtime::adopt(setup, state, handles.streams).expect("adopt");
    let h = r.handle();
    let mut rx = tap(&h).await;
    // When the adopted link ends, the dial loop links again.
    drop(wr);
    drop(rd);
    assert_eq!(link_down(&mut rx).await.0, link);
    let (_tcp, _) = tokio::time::timeout(WAIT, peer.accept())
        .await
        .expect("redialled")
        .expect("accept");
    assert!(link_up(&mut rx).await.0 > link);
    r.shutdown().await;
}

/// The P10 listener crosses a handover with the runtime (in one process: as a listener object).
#[tokio::test]
async fn the_p10_listener_is_handed_over() {
    let ((l1, a1), (pl, pa)) = (loopback().await, loopback().await);
    let hub2 = Hub2::start(a1).await;
    let links = vec![link_cfg(None, None)];
    let r = Runtime::launch(border_setup(
        l1,
        &hub2,
        p10_setup(links.clone(), Some(pl), None),
    ))
    .expect("launch");
    let h = r.handle();
    make_border(&h, &hub2).await;
    let frozen = r
        .freeze(Duration::from_millis(500))
        .await
        .map_err(|(_, e)| e)
        .expect("freeze");
    let (state, handles) = frozen.export().await.expect("export");
    assert!(
        state.listeners.iter().any(
            |l| l.kind == crate::handover::state::ListenerKind::P10 && l.addr == pa.to_string()
        ),
        "{:?}",
        state.listeners
    );
    let p10 = handles.p10_listener.expect("p10 listener");
    let setup = border_setup(
        handles.mesh_listener,
        &hub2,
        p10_setup(links, Some(p10), None),
    );
    let r = Runtime::adopt(setup, state, handles.streams).expect("adopt");
    let h = r.handle();
    let mut rx = tap(&h).await;
    let _conn = TcpStream::connect(pa).await.expect("connect");
    let (_, info) = link_up(&mut rx).await;
    assert!(!info.outbound);
    r.shutdown().await;
}

/// A hot reload to another process: the P10 link and `p10_listen` travel as descriptors.
#[tokio::test]
async fn the_p10_link_and_listener_cross_as_descriptors() {
    use std::os::fd::AsFd;

    use crate::handover::state::ListenerKind;
    use crate::handover::transfer;

    let ((l1, a1), (peer, pa), (pl, pla)) = (loopback().await, loopback().await, loopback().await);
    let hub2 = Hub2::start(a1).await;
    let links = vec![link_cfg(Some(pa), None)];
    let r = Runtime::launch(border_setup(
        l1,
        &hub2,
        p10_setup(links.clone(), Some(pl), None),
    ))
    .expect("launch");
    let h = r.handle();
    let mut rx = tap(&h).await;
    make_border(&h, &hub2).await;
    let (tcp, _) = tokio::time::timeout(WAIT, peer.accept())
        .await
        .expect("dialled")
        .expect("accept");
    let (link, _) = link_up(&mut rx).await;

    let frozen = r
        .freeze(Duration::from_millis(500))
        .await
        .map_err(|(_, e)| e)
        .expect("freeze");
    let (mut state, handles) = frozen.export().await.expect("export");
    let detached = transfer::detach(&mut state, handles, None).expect("detach");
    assert_eq!(detached.layout.listeners, 2, "mesh and p10_listen");
    assert_eq!(
        detached.layout.streams, 2,
        "the mesh link to hub2 and the P10 link"
    );
    let (ours, theirs) = std::os::unix::net::UnixStream::pair().expect("socketpair");
    let borrowed: Vec<_> = detached.fds.iter().map(|f| f.as_fd()).collect();
    ircu3_platform::send_fds(&ours, &borrowed).expect("send");
    drop(borrowed);
    drop(detached.fds);
    let fds = ircu3_platform::recv_fds(&theirs, detached.layout.total()).expect("recv");
    let state = codec::decode(&codec::encode(&state).expect("encode")).expect("decode");
    let attached = transfer::attach(&state, detached.layout, fds).expect("attach");
    let (mut mesh, mut p10) = (None, None);
    for (record, l) in attached.listeners {
        let l = TcpListener::from_std(l).expect("listener");
        match record.kind {
            ListenerKind::Mesh => mesh = Some(l),
            ListenerKind::P10 => p10 = Some(l),
            ListenerKind::Client { .. } => panic!("no client listener"),
        }
    }
    let p10 = p10.expect("p10 listener");
    assert_eq!(p10.local_addr().expect("addr"), pla);
    let setup = border_setup(
        mesh.expect("mesh"),
        &hub2,
        p10_setup(links, Some(p10), None),
    );
    let r = Runtime::adopt(setup, state, attached.streams).expect("adopt");
    let h = r.handle();
    let mut rx = tap(&h).await;
    let (rd, mut wr) = tcp.into_split();
    wr.write_all(b"AB G !1 mesh.p10.example\r\n")
        .await
        .expect("write");
    assert_eq!(
        line(&mut rx).await,
        (link, "AB G !1 mesh.p10.example".to_string())
    );
    server_says(
        &h,
        vec![P10Output::Send {
            link,
            line: "AH Z AB !1".into(),
        }],
    )
    .await;
    until_line(&mut BufReader::new(rd), "AH Z AB !1\r\n").await;
    r.shutdown().await;
}

/// A config that makes another member (or nobody) the border closes the link, and nothing is dialled again.
#[tokio::test]
async fn losing_the_border_closes_the_link() {
    let ((l1, a1), (l2, a2), (peer, pa)) = (loopback().await, loopback().await, loopback().await);
    // hub2 holds the votes once hub1 is the gateway: it must run for config v2 to pass.
    let net = hub1_hub2(a1, Some(a2));
    let r2 = start_peers(admin_cfg("hub2", 2, &net), l2, Vec::new());
    let links = vec![link_cfg(Some(pa), None)];
    let r =
        Runtime::launch(border_setup_in(l1, &net, p10_setup(links, None, None))).expect("launch");
    let h = r.handle();
    let mut rx = tap(&h).await;
    make_border_with(&h, a1, Some(a2)).await;
    let (mut tcp, _) = tokio::time::timeout(WAIT, peer.accept())
        .await
        .expect("dialled")
        .expect("accept");
    let (link, _) = link_up(&mut rx).await;
    // Config v2: no P10 table.
    propose_ok(&h, &net, 2).await;
    let (down, reason) = link_down(&mut rx).await;
    assert_eq!(down, link);
    // The runtime's reason, or the border's own close (it sees the config first).
    assert!(
        reason
            .to_ascii_lowercase()
            .starts_with("no longer the p10 border")
            || reason == "No P10 border configured",
        "{reason}"
    );
    assert!(closes(&mut tcp).await);
    let again = tokio::time::timeout(Duration::from_millis(400), peer.accept()).await;
    assert!(again.is_err(), "dialled without being the border");
    r.shutdown().await;
    r2.shutdown().await;
}
