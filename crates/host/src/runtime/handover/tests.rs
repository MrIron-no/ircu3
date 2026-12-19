//! Freeze, thaw, export and adopt within one test process.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ircu3_core::ids::ServerId;
use ircu3_irc::sasl::{AuthRequest, AuthResult};
use ircu3_irc::server::{ConnId, PeerInfo};
use ircu3_node::config::{LinkSpec, Member, NetworkConfig, NodeConfig, Role};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::time::Instant;

use super::super::test_client::{TestClient, command};
use super::super::{
    BoxFuture, ClientListener, Command, LinkCtl, LinkPorts, PlainTcp, Runtime, RuntimeHandle, Setup,
};
use crate::auth::{AuthBackend, AuthContext};
use crate::handover::codec;

const WAIT: Duration = Duration::from_secs(10);
/// Longest gap between two lines a chatting client accepts before reporting itself silent.
const QUIET_LIMIT: Duration = Duration::from_secs(60);
const MAX_FREEZE: Duration = Duration::from_millis(500);

fn member(name: &str, id: u32, address: SocketAddr) -> Member {
    Member {
        name: name.into(),
        id: ServerId(id),
        role: Role::Hub,
        address: Some(address.to_string()),
        cert_sha256: vec!["ab".repeat(32)],
        key_sha256: Vec::new(),
        votes: None,
        client_address: None,
    }
}

/// Hubs `hub1..` on `addrs`, fully meshed.
fn mesh(addrs: &[SocketAddr]) -> NetworkConfig {
    let names: Vec<String> = (1..=addrs.len()).map(|i| format!("hub{i}")).collect();
    let mut links = Vec::new();
    for a in 0..names.len() {
        for b in a + 1..names.len() {
            links.push(LinkSpec {
                a: names[a].clone(),
                b: names[b].clone(),
            });
        }
    }
    NetworkConfig {
        name: "testnet".into(),
        casemapping: "rfc1459".into(),
        members: names
            .iter()
            .zip(addrs)
            .zip(1u32..)
            .map(|((n, a), id)| member(n, id, *a))
            .collect(),
        links,
    }
}

fn node_cfg(id: u32, net: &NetworkConfig) -> NodeConfig {
    let mut c = NodeConfig::with_defaults(&format!("hub{id}"), ServerId(id), net.clone());
    c.heartbeat_interval_ms = 100;
    c.join_grace_ms = 200;
    // Peers must not see a hub frozen for up to `MAX_FREEZE` as gone: past the reachability
    // timeout they would split from it, hide its users and drop its messages (no retransmission).
    // Same ratio as the defaults (`max_freeze_ms` is a quarter of the reachability timeout), which
    // also absorbs scheduling stalls on a loaded machine.
    c.reachability_timeout_ms = 4 * u64::try_from(MAX_FREEZE.as_millis()).expect("ms");
    c
}

async fn loopback() -> (TcpListener, SocketAddr) {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let a = l.local_addr().expect("addr");
    (l, a)
}

/// The setup of `hub<id>` on `mesh_listener` with one plaintext client listener.
fn setup(
    id: u32,
    net: &NetworkConfig,
    mesh_listener: TcpListener,
    client_listener: TcpListener,
    auth: Option<Arc<dyn AuthBackend>>,
) -> Setup {
    let cfg = node_cfg(id, net);
    let transport = Arc::new(PlainTcp::new(cfg.server_id, cfg.network.clone()));
    let mut setup = Setup::new(cfg, mesh_listener, transport);
    // Test clients send many lines at once; IRCu's input lag is tested in the irc crate.
    setup.server.flood.client_throttle = false;
    // Every test client connects from 127.0.0.1.
    setup.client_limits.max_clients_per_ip = 1024;
    setup.client_listeners = vec![ClientListener::new(client_listener, None)];
    if let Some(auth) = auth {
        setup.auth = auth;
    }
    setup
}

/// Polls `check` until it holds or [`WAIT`] elapses.
async fn until<F: std::future::Future<Output = bool>>(what: &str, check: impl Fn() -> F) {
    let deadline = Instant::now() + WAIT;
    while !check().await {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Channels exist once the highest rules version this node is configured for is active (the
/// configured `max_rules_version`, which may be below `SUPPORTED_MAX_RULES`).
async fn rules_active(h: &RuntimeHandle) -> bool {
    h.snapshot()
        .await
        .is_ok_and(|s| s.ready && s.state.rules_version == s.max_rules_version)
}

async fn established(h: &RuntimeHandle, peers: usize) -> bool {
    h.snapshot()
        .await
        .is_ok_and(|s| s.links.iter().filter(|l| l.established).count() == peers)
}

async fn users_in(h: &RuntimeHandle, channel: &str) -> usize {
    h.snapshot()
        .await
        .ok()
        .and_then(|s| s.state.channels.get(channel).map(|c| c.members.len()))
        .unwrap_or(0)
}

/// Exports `frozen`, sends the state through the blob codec and adopts it on `hub<id>`'s
/// freshly built setup (same config) with the handed-over listeners.
async fn hand_over(frozen: super::Frozen, id: u32, net: &NetworkConfig) -> Runtime {
    let (state, handles) = frozen.export().await.expect("export");
    let blob = codec::encode(&state).expect("encode");
    let state = codec::decode(&blob).expect("decode");
    let mut clients = handles.client_listeners.into_iter();
    let client_listener = clients.next().expect("client listener");
    let setup = setup(id, net, handles.mesh_listener, client_listener, None);
    Runtime::adopt(setup, state, handles.streams).expect("adopt")
}

/// One chatting client: a writer task and a reader collecting the channel messages it gets.
struct Chatter {
    nick: String,
    send: tokio::task::JoinHandle<()>,
    /// Every `PRIVMSG` text received, and how the connection ended (`None`: still open).
    recv: tokio::task::JoinHandle<(Vec<String>, Option<String>)>,
}

type Lines = tokio::io::Lines<BufReader<OwnedReadHalf>>;

/// Registers `nick` on `addr` and joins `#load`; returns the connection after the `JOIN` echo.
async fn join(addr: SocketAddr, nick: &str) -> (Lines, OwnedWriteHalf) {
    let tcp = TcpStream::connect(addr).await.expect("connect");
    let (rd, mut wr) = tcp.into_split();
    let hello = format!("NICK {nick}\r\nUSER {nick} 0 * :{nick}\r\n");
    wr.write_all(hello.as_bytes()).await.expect("register");
    let mut lines = BufReader::new(rd).lines();
    let joined = format!(":{nick}!");
    loop {
        let line = tokio::time::timeout(WAIT, lines.next_line())
            .await
            .expect("no line in time")
            .expect("read")
            .expect("open");
        if line.contains(" 001 ") {
            wr.write_all(b"JOIN #load\r\n").await.expect("join");
        }
        if line.starts_with(&joined) && line.contains(" JOIN ") {
            return (lines, wr);
        }
    }
}

/// Starts `nick` sending `count` numbered messages to `#load`, `gap` apart, and collecting what
/// it receives until it has `expect` messages (or `WAIT` passes without one).
fn chat(
    nick: &str,
    conn: (Lines, OwnedWriteHalf),
    count: u32,
    gap: Duration,
    expect: usize,
) -> Chatter {
    let (mut lines, mut wr) = conn;
    let me = nick.to_string();
    let send = tokio::spawn(async move {
        for i in 0..count {
            let line = format!("PRIVMSG #load :{me} {i}\r\n");
            if wr.write_all(line.as_bytes()).await.is_err() {
                return;
            }
            tokio::time::sleep(gap).await;
        }
        // Keep the write half open (dropping it would half-close the connection).
        tokio::time::sleep(WAIT * 3).await;
        drop(wr);
    });
    let recv = tokio::spawn(async move {
        let mut got = Vec::new();
        while got.len() < expect {
            // Silence is only a failure after a long gap: on a heavily loaded machine (parallel
            // builds) a burst can stall for seconds. A real disconnect shows as EOF or ERROR, and
            // lost messages as a short count, both still caught.
            match tokio::time::timeout(QUIET_LIMIT, lines.next_line()).await {
                Ok(Ok(Some(line))) => {
                    if let Some((_, text)) = line.split_once(" PRIVMSG #load :") {
                        got.push(text.to_string());
                    } else if line.starts_with("ERROR") {
                        return (got, Some(line));
                    }
                }
                Ok(Ok(None)) => return (got, Some("eof".into())),
                Ok(Err(e)) => return (got, Some(e.to_string())),
                Err(_) => return (got, Some("silent".into())),
            }
        }
        (got, None)
    });
    Chatter {
        nick: nick.to_string(),
        send,
        recv,
    }
}

/// The messages `c<n> <i>` (`n < clients`, `i < messages`) of senders other than `me` not in
/// `got`, as `sender:first..=last(count)`.
fn missing(me: &str, got: &[String], clients: usize, messages: u32) -> String {
    let mut out = Vec::new();
    for from in (0..clients).map(|n| format!("c{n}")).filter(|f| f != me) {
        let lost: Vec<u32> = (0..messages)
            .filter(|i| !got.contains(&format!("{from} {i}")))
            .collect();
        if let (Some(first), Some(last)) = (lost.first(), lost.last()) {
            out.push(format!("{from}:{first}..={last}({})", lost.len()));
        }
    }
    out.join(" ")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn adopting_a_hub_while_fifty_clients_chat_loses_nothing() {
    let (mut mesh_l, mut client_l, mut addrs) = (Vec::new(), Vec::new(), Vec::new());
    for _ in 0..3 {
        let (l, a) = loopback().await;
        mesh_l.push(l);
        addrs.push(a);
        client_l.push(loopback().await);
    }
    let net = mesh(&addrs);
    let mut client_addrs = Vec::new();
    let mut runtimes = Vec::new();
    for (i, (ml, (cl, ca))) in mesh_l.into_iter().zip(client_l).enumerate() {
        let id = u32::try_from(i + 1).expect("id");
        runtimes.push(Some(
            Runtime::launch(setup(id, &net, ml, cl, None)).expect("launch"),
        ));
        client_addrs.push(ca);
    }
    let handles: Vec<RuntimeHandle> = runtimes.iter().flatten().map(Runtime::handle).collect();
    for h in &handles {
        until("full mesh", || established(h, 2)).await;
        until("rules active", || rules_active(h)).await;
    }

    // 50 clients: 20 on hub1 (handed over), 20 on hub2, 10 on hub3.
    const CLIENTS: usize = 50;
    const MESSAGES: u32 = 40;
    let mut conns = Vec::new();
    for n in 0..CLIENTS {
        let hub = match n {
            0..20 => 0,
            20..40 => 1,
            _ => 2,
        };
        let nick = format!("c{n}");
        conns.push((nick.clone(), join(client_addrs[hub], &nick).await));
    }
    for h in &handles {
        until("everyone in #load", || async {
            users_in(h, "#load").await == CLIENTS
        })
        .await;
    }
    let counts_before: Vec<(u64, u64)> = handles.iter().map(RuntimeHandle::link_counts).collect();
    let incarnation = runtimes[0].as_ref().expect("hub1").incarnation();

    let expect = (CLIENTS - 1) * usize::try_from(MESSAGES).expect("count");
    let chatters: Vec<Chatter> = conns
        .into_iter()
        .map(|(nick, conn)| chat(&nick, conn, MESSAGES, Duration::from_millis(10), expect))
        .collect();
    tokio::time::sleep(Duration::from_millis(150)).await;

    let hub1 = runtimes[0].take().expect("hub1");
    let frozen = match hub1.freeze(MAX_FREEZE).await {
        Ok(f) => f,
        Err((_, e)) => panic!("freeze: {e}"),
    };
    let adopted = hand_over(frozen, 1, &net).await;
    let upgrade = adopted.last_upgrade().expect("adopted");
    eprintln!("hub1 handed over: {upgrade:?}");
    assert!(upgrade.freeze_ms < 2_000, "{upgrade:?}");
    assert_eq!(adopted.incarnation(), incarnation, "same incarnation");
    let new_hub1 = adopted.handle();

    let mut seen_total = 0;
    for c in chatters {
        let (got, ended) = c.recv.await.expect("reader");
        c.send.abort();
        // A reader still short of `expect` when its writer half-closes (after `WAIT * 3`) sees
        // the server close the connection: say which messages never came.
        assert_eq!(
            ended,
            None,
            "{} ended after {} messages; missing {}",
            c.nick,
            got.len(),
            missing(&c.nick, &got, CLIENTS, MESSAGES)
        );
        // Every other client's messages exactly once, in order per sender.
        let mut next: BTreeMap<String, u32> = BTreeMap::new();
        for text in &got {
            let (from, i) = text.split_once(' ').expect("nick and number");
            let i: u32 = i.parse().expect("number");
            let want = next.entry(from.to_string()).or_insert(0);
            assert_eq!(i, *want, "{} got {from} {i}, expected {want}", c.nick);
            *want += 1;
        }
        assert_eq!(next.len(), CLIENTS - 1, "{}", c.nick);
        assert!(
            next.values().all(|&n| n == MESSAGES),
            "{}: {next:?}",
            c.nick
        );
        seen_total += got.len();
    }
    assert_eq!(seen_total, CLIENTS * expect);

    // Peers saw no link go down or come up; neither did hub1's successor.
    assert_eq!(new_hub1.link_counts(), counts_before[0]);
    assert_eq!(handles[1].link_counts(), counts_before[1]);
    assert_eq!(handles[2].link_counts(), counts_before[2]);
    assert!(established(&new_hub1, 2).await);

    adopted.shutdown().await;
    for r in runtimes.into_iter().flatten() {
        r.shutdown().await;
    }
}

/// A hub frozen for as long as an upgrade allows (`MAX_FREEZE`) stays reachable for its peer
/// (no netsplit), and messages sent either way across the freeze are delivered after the
/// adoption.
#[tokio::test]
async fn a_freeze_of_max_freeze_splits_nothing() {
    let (mut mesh_l, mut client_l, mut addrs) = (Vec::new(), Vec::new(), Vec::new());
    for _ in 0..2 {
        let (l, a) = loopback().await;
        mesh_l.push(l);
        addrs.push(a);
        client_l.push(loopback().await);
    }
    let net = mesh(&addrs);
    let (mut runtimes, mut client_addrs) = (Vec::new(), Vec::new());
    for (i, (ml, (cl, ca))) in mesh_l.into_iter().zip(client_l).enumerate() {
        let id = u32::try_from(i + 1).expect("id");
        runtimes.push(Runtime::launch(setup(id, &net, ml, cl, None)).expect("launch"));
        client_addrs.push(ca);
    }
    let handles: Vec<RuntimeHandle> = runtimes.iter().map(Runtime::handle).collect();
    for h in &handles {
        until("mesh", || established(h, 1)).await;
        until("rules active", || rules_active(h)).await;
    }
    let mut alice = TestClient::plain(client_addrs[0]).await;
    alice.register("alice").await;
    alice.send("JOIN #c").await;
    alice.expect("JOIN").await;
    let mut bob = TestClient::plain(client_addrs[1]).await;
    bob.register("bob").await;
    bob.send("JOIN #c").await;
    bob.expect("JOIN").await;
    alice.expect("JOIN").await;
    for h in &handles {
        until("both in #c", || async { users_in(h, "#c").await == 2 }).await;
    }
    let (alice_from, bob_from) = (alice.seen.len(), bob.seen.len());

    let mut runtimes = runtimes.into_iter();
    let hub1 = runtimes.next().expect("hub1");
    let hub2 = runtimes.next().expect("hub2");
    let frozen = match hub1.freeze(MAX_FREEZE).await {
        Ok(f) => f,
        Err((_, e)) => panic!("freeze: {e}"),
    };
    bob.send("PRIVMSG #c :while frozen").await;
    tokio::time::sleep(MAX_FREEZE).await;
    let adopted = hand_over(frozen, 1, &net).await;
    alice.send("PRIVMSG #c :after").await;

    let got = alice.expect("PRIVMSG").await;
    assert!(got.ends_with("PRIVMSG #c :while frozen"), "{got}");
    let got = bob.expect("PRIVMSG").await;
    assert!(got.ends_with("PRIVMSG #c :after"), "{got}");
    // A netsplit would have shown as a QUIT (and a JOIN on the heal) on either side.
    for (who, seen) in [
        ("alice", &alice.seen[alice_from..]),
        ("bob", &bob.seen[bob_from..]),
    ] {
        let split: Vec<&String> = seen
            .iter()
            .filter(|l| matches!(command(l), "QUIT" | "JOIN"))
            .collect();
        assert!(split.is_empty(), "{who} saw a split: {split:?}");
    }
    adopted.shutdown().await;
    hub2.shutdown().await;
}

#[tokio::test]
async fn freeze_then_thaw_is_invisible_to_clients() {
    let ((ml, ma), (cl, ca)) = (loopback().await, loopback().await);
    let net = mesh(&[ma]);
    let r = Runtime::launch(setup(1, &net, ml, cl, None)).expect("launch");
    let h = r.handle();
    until("rules active", || rules_active(&h)).await;
    let mut alice = TestClient::plain(ca).await;
    alice.register("alice").await;
    alice.send("JOIN #c").await;
    alice.expect("JOIN").await;
    let mut bob = TestClient::plain(ca).await;
    bob.register("bob").await;
    bob.send("JOIN #c").await;
    bob.expect("JOIN").await;
    alice.expect("JOIN").await;
    // A partial line in the server when it freezes.
    alice.stream_write(b"PRIVMSG #c :hel").await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let clients_before = h.clients().await.expect("clients");
    let counts_before = h.link_counts();

    let frozen = match r.freeze(MAX_FREEZE).await {
        Ok(f) => f,
        Err((_, e)) => panic!("freeze: {e}"),
    };
    // Sent while frozen: waits in the socket.
    alice.stream_write(b"lo\r\n").await;
    let carol = TcpStream::connect(ca).await.expect("backlog accepts");
    let quiet = Instant::now() + Duration::from_millis(200);
    while let Ok(line) = tokio::time::timeout_at(quiet, bob.line()).await {
        let line = line.expect("open");
        assert!(!line.contains("PRIVMSG"), "processed while frozen: {line}");
    }
    let r = frozen.thaw();

    let got = bob.expect("PRIVMSG").await;
    assert!(got.ends_with("PRIVMSG #c :hello"), "{got}");
    let mut carol = TestClient::new(Box::new(carol));
    carol.register("carol").await;
    let clients = h.clients().await.expect("clients");
    assert_eq!(&clients[..2], &clients_before[..], "same connections");
    assert_eq!(h.link_counts(), counts_before);
    bob.send("PRIVMSG #c :still here").await;
    let echo = alice.expect("PRIVMSG").await;
    assert!(echo.ends_with(":still here"), "{echo}");
    // A second round trip works as well.
    let r = match r.freeze(MAX_FREEZE).await {
        Ok(f) => f.thaw(),
        Err((_, e)) => panic!("second freeze: {e}"),
    };
    alice.send("PING :x").await;
    alice.expect("PONG").await;
    r.shutdown().await;
}

#[tokio::test]
async fn a_task_that_does_not_park_in_time_aborts_the_freeze() {
    let ((ml, ma), (cl, ca)) = (loopback().await, loopback().await);
    let net = mesh(&[ma]);
    let r = Runtime::launch(setup(1, &net, ml, cl, None)).expect("launch");
    let h = r.handle();
    until("rules active", || rules_active(&h)).await;
    let mut alice = TestClient::plain(ca).await;
    alice.register("alice").await;
    alice.send("JOIN #c").await;
    alice.expect("JOIN").await;
    let mut bob = TestClient::plain(ca).await;
    bob.register("bob").await;
    bob.send("JOIN #c").await;
    bob.expect("JOIN").await;
    // A connection whose task never answers.
    let (writer, _outgoing) = mpsc::unbounded_channel();
    let (ctl, mut stuck) = mpsc::unbounded_channel();
    let ports = LinkPorts {
        writer,
        queued: Arc::default(),
        ctl,
    };
    let peer = PeerInfo {
        ip: "192.0.2.99".into(),
        tls: false,
        cert_sha256: None,
        ..PeerInfo::default()
    };
    let conn = ConnId(1_000);
    h.send(Command::ClientUp {
        conn,
        peer,
        ports,
        ws: None,
    })
    .await
    .expect("register");
    until("three clients", || async {
        h.clients().await.is_ok_and(|c| c.len() == 3)
    })
    .await;

    let began = Instant::now();
    let r = match r.freeze(Duration::from_millis(200)).await {
        Ok(_) => panic!("froze with a task that never parks"),
        Err((r, e)) => {
            assert_eq!(e, super::FreezeError::Timeout { waiting: 1 });
            r
        }
    };
    assert!(
        began.elapsed() < Duration::from_secs(1),
        "{:?}",
        began.elapsed()
    );
    // The stuck task's park request finds nobody waiting: it would carry on.
    match stuck.recv().await {
        Some(LinkCtl::Park(reply)) => assert!(reply.is_closed()),
        _ => panic!("expected a park request"),
    }
    // Everyone else carries on.
    alice.send("PRIVMSG #c :after").await;
    let got = bob.expect("PRIVMSG").await;
    assert!(got.ends_with(":after"), "{got}");
    let mut carol = TestClient::plain(ca).await;
    carol.register("carol").await;
    h.send(Command::ClientDown { conn }).await.expect("down");
    // Without the stuck task, the next freeze succeeds.
    let r = match r.freeze(MAX_FREEZE).await {
        Ok(f) => f.thaw(),
        Err((_, e)) => panic!("freeze: {e}"),
    };
    bob.send("PRIVMSG #c :thawed").await;
    let got = alice.expect("PRIVMSG").await;
    assert!(got.ends_with(":thawed"), "{got}");
    r.shutdown().await;
}

/// Answers PLAIN with success after `delay`; reports each request id as it starts.
struct SlowAuth {
    delay: Duration,
    started: mpsc::UnboundedSender<String>,
}

impl AuthBackend for SlowAuth {
    fn authenticate(&self, req: AuthRequest, ctx: AuthContext) -> BoxFuture<'static, AuthResult> {
        let delay = self.delay;
        let _ = self.started.send(ctx.request_id);
        Box::pin(async move {
            tokio::time::sleep(delay).await;
            match req {
                AuthRequest::Plain { authcid, .. } => AuthResult::Success {
                    account: authcid,
                    account_id: 0,
                    account_flags: 0,
                    oper: None,
                },
                _ => AuthResult::Failure,
            }
        })
    }
}

/// alice is paused by the flood throttle if `h` lists her so, and stays so: more bytes (which would complete her
/// over-long line, `417`, and go past the hard cap, `Excess Flood`, if read) get no answer.
async fn assert_still_paused(h: &RuntimeHandle, alice: &mut TestClient, what: &str) {
    let mut more = b"\r\n".to_vec();
    more.extend(std::iter::repeat_n(b'y', 50_000));
    let _ = tokio::time::timeout(Duration::from_millis(500), alice.stream_write(&more)).await;
    let quiet = Instant::now() + Duration::from_millis(500);
    while let Ok(line) = tokio::time::timeout_at(quiet, alice.line()).await {
        let line = line.unwrap_or_else(|| panic!("{what}: alice closed"));
        assert!(
            !matches!(command(&line), "417" | "ERROR"),
            "{what}: alice was read: {line}"
        );
    }
    let clients = h.clients().await.expect("clients");
    assert!(
        clients
            .iter()
            .any(|c| c.nick.as_deref() == Some("alice") && c.read_paused),
        "{what}: {clients:?}"
    );
}

/// A connection the flood throttle paused is paused again after a thaw and after an adoption (the pause is the
/// server's state, carried in the blob; the actor re-applies it to the new task).
#[tokio::test]
async fn a_paused_client_stays_paused_across_thaw_and_adoption() {
    let ((ml, ma), (cl, ca)) = (loopback().await, loopback().await);
    let net = mesh(&[ma]);
    let r = Runtime::launch(setup(1, &net, ml, cl, None)).expect("launch");
    let h = r.handle();
    until("rules active", || rules_active(&h)).await;
    let mut alice = TestClient::plain(ca).await;
    alice.register("alice").await;
    // A partial line over the default class's 1024 bytes: it never drains, so the throttle holds.
    alice
        .stream_write(format!("PRIVMSG #c :{}", "x".repeat(1_500)).as_bytes())
        .await;
    until("alice paused", || async {
        h.clients()
            .await
            .is_ok_and(|cs| cs.iter().any(|c| c.read_paused))
    })
    .await;

    let r = match r.freeze(MAX_FREEZE).await {
        Ok(f) => f.thaw(),
        Err((_, e)) => panic!("freeze: {e}"),
    };
    assert_still_paused(&h, &mut alice, "after a thaw").await;

    let frozen = match r.freeze(MAX_FREEZE).await {
        Ok(f) => f,
        Err((_, e)) => panic!("second freeze: {e}"),
    };
    let r = hand_over(frozen, 1, &net).await;
    let h = r.handle();
    assert_still_paused(&h, &mut alice, "after an adoption").await;
    r.shutdown().await;
}

#[tokio::test]
async fn a_running_sasl_verification_is_run_again_after_adoption() {
    let ((ml, ma), (cl, ca)) = (loopback().await, loopback().await);
    let net = mesh(&[ma]);
    let (started, mut started_rx) = mpsc::unbounded_channel();
    let auth = Arc::new(SlowAuth {
        delay: Duration::from_millis(300),
        started: started.clone(),
    });
    let r = Runtime::launch(setup(1, &net, ml, cl, Some(auth))).expect("launch");
    let mut c = TestClient::plain(ca).await;
    c.send("CAP LS 302").await;
    c.expect("CAP").await;
    c.send("CAP REQ :sasl").await;
    c.expect("CAP").await;
    c.send("AUTHENTICATE PLAIN").await;
    c.expect("AUTHENTICATE").await;
    // `\0alice\0pw`
    c.send("AUTHENTICATE AGFsaWNlAHB3").await;
    let first_id = started_rx.recv().await.expect("verification started");
    assert!(first_id.ends_with("-1"), "{first_id}");
    let frozen = match r.freeze(MAX_FREEZE).await {
        Ok(f) => f,
        Err((_, e)) => panic!("freeze: {e}"),
    };
    let (state, handles) = frozen.export().await.expect("export");
    assert_eq!(state.pending_auth.len(), 1);
    let mut listeners = handles.client_listeners.into_iter();
    let auth = Arc::new(SlowAuth {
        delay: Duration::from_millis(10),
        started,
    });
    let setup = setup(
        1,
        &net,
        handles.mesh_listener,
        listeners.next().expect("client listener"),
        Some(auth),
    );
    let r = Runtime::adopt(setup, state, handles.streams).expect("adopt");
    let done = c.expect("903").await;
    assert!(done.contains("SASL authentication successful"), "{done}");
    // The reissued request keeps its id (the policy service may see it twice).
    let again = started_rx.recv().await.expect("verification reissued");
    assert_eq!(again, first_id);
    c.send("CAP END").await;
    let welcome = c.register("alice").await;
    assert!(welcome.contains(" 001 alice "), "{welcome}");
    r.shutdown().await;
}

#[tokio::test]
async fn drain_stops_accepting_until_resumed() {
    let ((ml, ma), (cl, ca)) = (loopback().await, loopback().await);
    let net = mesh(&[ma]);
    let r = Runtime::launch(setup(1, &net, ml, cl, None)).expect("launch");
    let h = r.handle();
    until("rules active", || rules_active(&h)).await;
    let mut alice = TestClient::plain(ca).await;
    alice.register("alice").await;

    let began = Instant::now();
    assert_eq!(r.drain(Duration::from_secs(1)).await, 0, "no handshakes");
    assert!(began.elapsed() < Duration::from_millis(500));
    // A new connection waits in the backlog; the existing one is served.
    let late = TcpStream::connect(ca).await.expect("backlog accepts");
    let mut late = TestClient::new(Box::new(late));
    late.send("NICK late").await;
    late.send("USER late 0 * :late").await;
    alice.send("PING :drained").await;
    alice.expect("PONG").await;
    let quiet = tokio::time::timeout(Duration::from_millis(200), late.line()).await;
    assert!(quiet.is_err(), "served while draining: {quiet:?}");
    r.resume_accepting();
    late.expect("001").await;
    r.shutdown().await;
}

/// Exports a hub with clients, moves every handle through descriptors (as to another process) and adopts the
/// result: once as the successor would, once as the exporting process rolling back.
#[tokio::test]
async fn descriptors_carry_a_plaintext_hub_forward_and_back() {
    use std::os::fd::AsFd;

    use crate::handover::transfer;

    for rollback in [false, true] {
        let ((ml, ma), (cl, ca)) = (loopback().await, loopback().await);
        let net = mesh(&[ma]);
        let r = Runtime::launch(setup(1, &net, ml, cl, None)).expect("launch");
        let h = r.handle();
        until("rules active", || rules_active(&h)).await;
        let mut alice = TestClient::plain(ca).await;
        alice.register("alice").await;
        alice.send("JOIN #c").await;
        alice.expect("JOIN").await;
        let mut bob = TestClient::plain(ca).await;
        bob.register("bob").await;
        bob.send("JOIN #c").await;
        bob.expect("JOIN").await;
        alice.expect("JOIN").await;
        alice.stream_write(b"PRIVMSG #c :par").await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let incarnation = r.incarnation();
        let previous = r.last_upgrade();

        let frozen = match r.freeze(MAX_FREEZE).await {
            Ok(f) => f,
            Err((_, e)) => panic!("freeze: {e}"),
        };
        let (mut state, handles) = frozen.export().await.expect("export");
        let detached = transfer::detach(&mut state, handles, None).expect("detach");
        assert_eq!(detached.layout.listeners, 2);
        assert_eq!(detached.layout.streams, 2);
        let fds = if rollback {
            detached.fds
        } else {
            let (ours, theirs) = std::os::unix::net::UnixStream::pair().expect("socketpair");
            let borrowed: Vec<_> = detached.fds.iter().map(|f| f.as_fd()).collect();
            ircu3_platform::send_fds(&ours, &borrowed).expect("send");
            drop(borrowed);
            drop(detached.fds);
            ircu3_platform::recv_fds(&theirs, detached.layout.total()).expect("recv")
        };
        let blob = codec::encode(&state).expect("encode");
        let state = codec::decode(&blob).expect("decode");
        let attached = transfer::attach(&state, detached.layout, fds).expect("attach");
        let mut listeners = attached
            .listeners
            .into_iter()
            .map(|(_, l)| TcpListener::from_std(l).expect("listener"));
        let mesh_l = listeners.next().expect("mesh");
        let client_l = listeners.next().expect("client");
        let setup = setup(1, &net, mesh_l, client_l, None);
        let options = super::AdoptOptions {
            rollback,
            ..Default::default()
        };
        let r = Runtime::adopt_with(setup, state, attached.streams, options).expect("adopt");
        assert_eq!(r.incarnation(), incarnation);
        if rollback {
            assert_eq!(r.last_upgrade(), previous, "a rollback records no upgrade");
        } else {
            assert!(r.last_upgrade().is_some());
        }
        alice.stream_write(b"t\r\n").await;
        let got = bob.expect("PRIVMSG").await;
        assert!(got.ends_with("PRIVMSG #c :part"), "{got}");
        let mut carol = TestClient::plain(ca).await;
        carol.register("carol").await;
        r.shutdown().await;
    }
}

/// A WebSocket client crosses a handover as descriptors with its framing state: half a frame received before the
/// freeze is completed after the adoption, and the client keeps getting frames (`ClientRecord::ws`).
#[tokio::test]
async fn a_websocket_client_crosses_a_handover_mid_frame() {
    use std::os::fd::AsFd;

    use super::super::test_client::{MASK, WsClient};
    use crate::handover::transfer;

    let ws_setup = |mesh: TcpListener, client: TcpListener, net: &NetworkConfig| {
        let mut s = setup(1, net, mesh, client, None);
        for l in &mut s.client_listeners {
            l.options.websocket = true;
        }
        s
    };
    let ((ml, ma), (cl, ca)) = (loopback().await, loopback().await);
    let net = mesh(&[ma]);
    let r = Runtime::launch(ws_setup(ml, cl, &net)).expect("launch");
    let h = r.handle();
    until("rules active", || rules_active(&h)).await;
    let (mut alice, _) = WsClient::plain(ca, "Sec-WebSocket-Protocol: binary.ircv3.net\r\n").await;
    alice.register("alice").await;
    alice.send("JOIN #c").await;
    alice.expect("JOIN").await;
    let (mut bob, _) = WsClient::plain(ca, "").await;
    bob.register("bob").await;
    bob.send("JOIN #c").await;
    bob.expect("JOIN").await;
    alice.expect("JOIN").await;
    // Half a frame: its header and the start of the payload.
    let frame = crate::ws::client_frame(true, 0x1, b"PRIVMSG #c :across the handover", MASK);
    let (head, tail) = frame.split_at(12);
    alice.raw(head).await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    let frozen = match r.freeze(MAX_FREEZE).await {
        Ok(f) => f,
        Err((_, e)) => panic!("freeze: {e}"),
    };
    let (mut state, handles) = frozen.export().await.expect("export");
    assert_eq!(state.clients.len(), 2);
    assert!(
        state.clients.iter().all(|c| c.ws.is_some()),
        "both carry their framing state"
    );
    let detached = transfer::detach(&mut state, handles, None).expect("detach");
    let (ours, theirs) = std::os::unix::net::UnixStream::pair().expect("socketpair");
    let borrowed: Vec<_> = detached.fds.iter().map(|f| f.as_fd()).collect();
    ircu3_platform::send_fds(&ours, &borrowed).expect("send");
    drop(borrowed);
    drop(detached.fds);
    let fds = ircu3_platform::recv_fds(&theirs, detached.layout.total()).expect("recv");
    let blob = codec::encode(&state).expect("encode");
    let state = codec::decode(&blob).expect("decode");
    let attached = transfer::attach(&state, detached.layout, fds).expect("attach");
    let mut listeners = attached
        .listeners
        .into_iter()
        .map(|(_, l)| TcpListener::from_std(l).expect("listener"));
    let mesh_l = listeners.next().expect("mesh");
    let client_l = listeners.next().expect("client");
    let r =
        Runtime::adopt(ws_setup(mesh_l, client_l, &net), state, attached.streams).expect("adopt");

    alice.raw(tail).await;
    let got = bob.expect("PRIVMSG").await;
    assert!(got.ends_with("PRIVMSG #c :across the handover"), "{got}");
    // Both directions still framed: alice (binary) gets bob's message as a binary frame.
    bob.send("PRIVMSG #c :hello again").await;
    let got = alice.expect("PRIVMSG").await;
    assert!(got.ends_with(":hello again"), "{got}");
    assert!(alice.data_opcodes.iter().all(|&op| op == 0x2));
    // New WebSocket clients are accepted by the successor.
    let (mut carol, _) = WsClient::plain(ca, "").await;
    carol.register("carol").await;
    r.shutdown().await;
}
