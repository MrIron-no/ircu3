//! Whole-runtime tests of client connections: registration, SASL, SendQ and connection limits, shutdown,
//! DNS, ident and WEBIRC lookups, and Hydra.

use super::test_client::{TestClient, command, tls_acceptor};
use super::*;
use crate::auth::{AuthContext, NoSasl};
use crate::policy::fake::{FakeAccount, policy_auth};

// ---- Clients ----

#[test]
fn host_request_ids_keep_the_high_bit_clear() {
    assert_eq!(host_request(1), RequestId(1));
    let last = (1u64 << 63) - 1;
    assert_eq!(host_request(last), RequestId(last));
    assert!(!is_server_request(host_request(last)));
}

#[test]
#[should_panic(expected = "collides with the server's id space")]
fn host_request_with_the_high_bit_panics() {
    host_request(1 << 63);
}

/// A single-member runtime (Ready at genesis, holds the majority alone, so it activates the
/// highest rules version) with a plaintext client listener, its SASL backend a fake policy service with `accounts`.
async fn start_irc(
    accounts: Vec<FakeAccount>,
    client_limits: ClientLimits,
) -> (Runtime, SocketAddr) {
    start_irc_with(policy_auth(accounts).await, client_limits).await
}

async fn start_irc_with(
    auth: Arc<dyn AuthBackend>,
    client_limits: ClientLimits,
) -> (Runtime, SocketAddr) {
    start_irc_server(auth, client_limits, |_| {}).await
}

/// As [`start_irc_with`], with `server` adjusting the server config.
async fn start_irc_server(
    auth: Arc<dyn AuthBackend>,
    client_limits: ClientLimits,
    server: impl FnOnce(&mut ServerConfig),
) -> (Runtime, SocketAddr) {
    let (l1, _) = loopback().await;
    let (cl, ca) = loopback().await;
    let alone = network(vec![member("hub1", 1, "unused:1")], vec![]);
    let mut cfg = node_cfg("hub1", 1, &alone);
    cfg.reachability_timeout_ms = 200;
    let transport = Arc::new(PlainTcp::new(cfg.server_id, cfg.network.clone()));
    let mut setup = Setup::new(cfg, l1, transport);
    setup.auth = auth;
    setup.client_limits = client_limits;
    // Test clients send many lines at once; IRCu's input lag is tested in the irc crate.
    setup.server.flood.client_throttle = false;
    server(&mut setup.server);
    setup.client_listeners = vec![ClientListener::new(cl, None)];
    let r = Runtime::launch(setup).expect("launch");
    assert_eq!(r.client_addrs(), [ca]);
    (r, ca)
}

async fn clients_reach(h: &RuntimeHandle, what: &str, check: impl Fn(&[ClientInfo]) -> bool) {
    let deadline = Instant::now() + WAIT;
    loop {
        let clients = h.clients().await.expect("clients");
        if check(&clients) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {what}: {clients:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn has_nick(snap: &NodeSnapshot, nick: &str) -> bool {
    snap.state.users.values().any(|u| u.nick == nick)
}

#[tokio::test]
async fn plaintext_client_registers_and_is_listed() {
    let (r, ca) = start_irc(vec![], ClientLimits::default()).await;
    let h = r.handle();
    let mut c = TestClient::plain(ca).await;
    let welcome = c.register("alice").await;
    assert!(
        welcome.starts_with(":hub1.testnet 001 alice :"),
        "{welcome}"
    );
    assert!(welcome.contains("testnet"), "{welcome}");
    // The welcome burst names this build's version.
    c.expect("004").await;
    assert!(
        c.seen.iter().any(|l| l.contains(crate::config::VERSION)
            || l.contains(ircu3_irc::config::DEFAULT_VERSION)),
        "{:?}",
        c.seen
    );
    clients_reach(&h, "alice registered", |cs| {
        cs.len() == 1
            && cs[0].registered
            && cs[0].nick.as_deref() == Some("alice")
            && cs[0].ip == "127.0.0.1"
            && !cs[0].tls
    })
    .await;
    eventually(&h, "alice in state", |s| has_nick(s, "alice")).await;
    // Commands round-trip through the server.
    c.send("PING :token-1").await;
    let pong = c.expect("PONG").await;
    assert!(pong.ends_with(":token-1"), "{pong}");
    r.shutdown().await;
}

#[tokio::test]
async fn conn_ids_are_monotonic_and_never_reused() {
    let (r, ca) = start_irc(vec![], ClientLimits::default()).await;
    let h = r.handle();
    let a = TestClient::plain(ca).await;
    clients_reach(&h, "first", |cs| cs.len() == 1).await;
    let b = TestClient::plain(ca).await;
    clients_reach(&h, "second", |cs| cs.len() == 2).await;
    let ids: Vec<u64> = h
        .clients()
        .await
        .expect("clients")
        .iter()
        .map(|c| c.conn.0)
        .collect();
    assert_eq!(ids, [1, 2]);
    drop(a);
    clients_reach(&h, "first gone", |cs| cs.len() == 1).await;
    let _c = TestClient::plain(ca).await;
    clients_reach(&h, "third", |cs| cs.len() == 2).await;
    let ids: Vec<u64> = h
        .clients()
        .await
        .expect("clients")
        .iter()
        .map(|c| c.conn.0)
        .collect();
    assert_eq!(ids, [2, 3]);
    drop(b);
    r.shutdown().await;
}

#[tokio::test]
async fn quit_closes_without_error_and_removes_the_user() {
    let (r, ca) = start_irc(vec![], ClientLimits::default()).await;
    let h = r.handle();
    let mut c = TestClient::plain(ca).await;
    c.register("alice").await;
    eventually(&h, "alice in state", |s| has_nick(s, "alice")).await;
    c.send("QUIT :bye now").await;
    // IRCu sends nothing to a client on its own QUIT (`s_misc.c` 421-422); the connection just closes.
    let rest = c.closed().await;
    assert!(
        !rest.iter().any(|l| command(l) == "ERROR"),
        "ERROR on the client's own QUIT: {rest:?}"
    );
    clients_reach(&h, "client gone", <[ClientInfo]>::is_empty).await;
    eventually(&h, "alice quit", |s| !has_nick(s, "alice")).await;
    r.shutdown().await;
}

#[tokio::test]
async fn disconnect_without_quit_removes_the_user() {
    let (r, ca) = start_irc(vec![], ClientLimits::default()).await;
    let h = r.handle();
    let mut c = TestClient::plain(ca).await;
    c.register("alice").await;
    eventually(&h, "alice in state", |s| has_nick(s, "alice")).await;
    drop(c);
    clients_reach(&h, "client gone", <[ClientInfo]>::is_empty).await;
    eventually(&h, "alice quit", |s| !has_nick(s, "alice")).await;
    r.shutdown().await;
}

fn alice_account() -> Vec<FakeAccount> {
    vec![FakeAccount::new("alice", "wonderland")]
}

#[tokio::test]
async fn sasl_plain_success_logs_in() {
    let (r, ca) = start_irc(alice_account(), ClientLimits::default()).await;
    let h = r.handle();
    let mut c = TestClient::plain(ca).await;
    let done = c.sasl_plain("alice", "wonderland").await;
    assert_eq!(command(&done), "903", "{done}");
    // Below rules version 3 a session is a legacy `connect` without an account.
    eventually(&h, "rules activated", |s| {
        s.ready && s.rules_version == s.max_rules_version
    })
    .await;
    c.send("CAP END").await;
    c.register("alice").await;
    clients_reach(&h, "logged in", |cs| {
        cs.len() == 1 && cs[0].account.as_deref() == Some("alice")
    })
    .await;
    eventually(&h, "account in state", |s| {
        s.state
            .users
            .values()
            .any(|u| u.nick == "alice" && u.account.as_deref() == Some("alice"))
    })
    .await;
    r.shutdown().await;
}

#[tokio::test]
async fn sasl_plain_bad_password_fails() {
    let (r, ca) = start_irc(alice_account(), ClientLimits::default()).await;
    let h = r.handle();
    let mut c = TestClient::plain(ca).await;
    let done = c.sasl_plain("alice", "looking-glass").await;
    assert_eq!(command(&done), "904", "{done}");
    c.send("CAP END").await;
    c.register("alice").await;
    clients_reach(&h, "registered without account", |cs| {
        cs.len() == 1 && cs[0].registered && cs[0].account.is_none()
    })
    .await;
    r.shutdown().await;
}

/// A backend that never answers and counts its live requests (futures not yet dropped).
#[derive(Default)]
struct Stalling {
    live: Arc<AtomicUsize>,
    max_live: Arc<AtomicUsize>,
    started: Arc<AtomicUsize>,
}

impl AuthBackend for Stalling {
    fn authenticate(&self, _req: AuthRequest, _ctx: AuthContext) -> BoxFuture<'static, AuthResult> {
        let now = self.live.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_live.fetch_max(now, Ordering::SeqCst);
        self.started.fetch_add(1, Ordering::SeqCst);
        let live = Live(Arc::clone(&self.live));
        Box::pin(async move {
            let _live = live;
            std::future::pending::<AuthResult>().await
        })
    }
}

struct Live(Arc<AtomicUsize>);

impl Drop for Live {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

async fn until(what: &str, check: impl Fn() -> bool) {
    let deadline = Instant::now() + WAIT;
    while !check() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn a_client_flooding_its_receive_queue_is_closed_with_excess_flood() {
    // IRCu's behaviour (`[flood] overflow = "kill"`; the default throttles, below).
    let auth = Arc::new(NoSasl);
    let (r, ca) = start_irc_server(auth, ClientLimits::default(), |s| {
        s.flood.overflow = ircu3_irc::config::FloodOverflow::Kill;
    })
    .await;
    let mut c = TestClient::plain(ca).await;
    c.register("flooder").await;
    // 2000 body bytes without a newline queue up however the reads split them: over CLIENT_FLOOD (1024).
    c.stream_write(format!("PRIVMSG #x :{}", "y".repeat(2000)).as_bytes())
        .await;
    let rest = c.closed().await;
    assert!(
        rest.iter()
            .any(|l| l == "ERROR :Closing Link: flooder by hub1.testnet (Excess Flood)"),
        "{rest:?}"
    );
    r.shutdown().await;
}

#[tokio::test]
async fn sasl_abort_loop_keeps_one_verification_per_connection() {
    let backend = Arc::new(Stalling::default());
    let (live, max_live, started) = (
        Arc::clone(&backend.live),
        Arc::clone(&backend.max_live),
        Arc::clone(&backend.started),
    );
    let (r, ca) = start_irc_with(backend, ClientLimits::default()).await;
    let mut c = TestClient::plain(ca).await;
    c.send("CAP REQ :sasl").await;
    c.expect("CAP").await;
    use base64::Engine as _;
    let payload = base64::engine::general_purpose::STANDARD.encode("\0alice\0pw");
    // Ten rounds: twenty would be over CLIENT_FLOOD if they arrive in one read (Excess Flood).
    for _ in 0..10 {
        c.send("AUTHENTICATE PLAIN").await;
        c.send(&format!("AUTHENTICATE {payload}")).await;
        c.send("AUTHENTICATE *").await;
    }
    // Each abort counts as a failure: the loop ends with the failure cap.
    let rest = c.closed().await;
    assert!(
        rest.iter()
            .any(|l| l.contains("Too many authentication failures")),
        "{rest:?}"
    );
    until("cancelled requests dropped", || {
        live.load(Ordering::SeqCst) == 0
    })
    .await;
    assert_eq!(max_live.load(Ordering::SeqCst), 1, "one at a time");
    assert!(
        started.load(Ordering::SeqCst) <= 2,
        "the failure cap bounds the loop"
    );
    r.shutdown().await;
}

#[tokio::test]
async fn sasl_abort_cancels_and_a_new_exchange_may_follow() {
    let backend = Arc::new(Stalling::default());
    let (live, started) = (Arc::clone(&backend.live), Arc::clone(&backend.started));
    let (r, ca) = start_irc_with(backend, ClientLimits::default()).await;
    let mut c = TestClient::plain(ca).await;
    c.send("CAP REQ :sasl").await;
    c.expect("CAP").await;
    use base64::Engine as _;
    let payload = base64::engine::general_purpose::STANDARD.encode("\0alice\0pw");
    c.send("AUTHENTICATE PLAIN").await;
    c.expect("AUTHENTICATE").await;
    c.send(&format!("AUTHENTICATE {payload}")).await;
    until("request started", || started.load(Ordering::SeqCst) == 1).await;
    c.send("AUTHENTICATE *").await;
    c.expect("906").await;
    until("request dropped", || live.load(Ordering::SeqCst) == 0).await;
    // The runtime answered the cancelled request: a new exchange starts.
    c.send("AUTHENTICATE PLAIN").await;
    c.expect("AUTHENTICATE").await;
    c.send(&format!("AUTHENTICATE {payload}")).await;
    until("second request", || started.load(Ordering::SeqCst) == 2).await;
    // Disconnecting cancels it too.
    drop(c);
    until("dropped on disconnect", || live.load(Ordering::SeqCst) == 0).await;
    r.shutdown().await;
}

/// A client entry whose task never writes (everything handed over stays queued).
fn stalled_client() -> (LinkEntry, mpsc::UnboundedReceiver<Vec<u8>>) {
    let (writer, rx) = mpsc::unbounded_channel();
    let (ctl, _) = mpsc::unbounded_channel();
    let entry = LinkEntry::new(LinkPorts {
        writer,
        queued: Arc::new(AtomicUsize::new(0)),
        ctl,
    });
    (entry, rx)
}

#[test]
fn a_merge_burst_may_fill_twice_the_sendq_until_it_drains() {
    let (mut e, _rx) = stalled_client();
    // Plain sends: up to the limit.
    assert_eq!(e.enqueue_client(vec![0; 60], 100, false), Ok(()));
    assert_eq!(e.enqueue_client(vec![0; 50], 100, false), Err(60));
    // A net merge's burst may go up to twice the limit, and what follows it too while the queue is above it.
    assert_eq!(e.enqueue_client(vec![0; 120], 100, true), Ok(()));
    assert_eq!(e.enqueue_client(vec![0; 20], 100, false), Ok(()));
    assert_eq!(e.enqueue_client(vec![0; 1], 100, true), Err(200));
    // Drained below the limit: the allowance is gone.
    e.queued.store(90, Ordering::Relaxed);
    assert_eq!(e.enqueue_client(vec![0; 20], 100, false), Err(90));
    assert_eq!(e.enqueue_client(vec![0; 10], 100, false), Ok(()));
}

#[tokio::test]
async fn sendq_overflow_drops_the_client() {
    // The welcome burst alone is far larger than this SendQ (the default class's), and it is queued in one go.
    let auth = Arc::new(NoSasl);
    let (r, ca) = start_irc_server(auth, ClientLimits::default(), |s| {
        s.classes = vec![ircu3_irc::config::ConnClass {
            name: "default".into(),
            sendq: 256,
            maxflood: 1024,
            pingfreq_secs: 90,
            maxlinks: 0,
        }];
    })
    .await;
    let h = r.handle();
    // A second client with nothing queued stays connected.
    let _idle = TestClient::plain(ca).await;
    let mut c = TestClient::plain(ca).await;
    c.send("NICK alice").await;
    c.send("USER alice 0 * :alice").await;
    let began = Instant::now();
    let rest = c.closed().await;
    assert!(began.elapsed() < WAIT, "not dropped in time");
    assert!(
        !rest.iter().any(|l| command(l) == "005"),
        "the burst was not cut short: {rest:?}"
    );
    clients_reach(&h, "only the idle client left", |cs| cs.len() == 1).await;
    // The session it registered goes away with it.
    eventually(&h, "alice gone", |s| !has_nick(s, "alice")).await;
    r.shutdown().await;
}

/// alice and bob registered; alice then sends a partial line over the default class's 1024-byte limit, which can
/// never drain (it waits for its newline): the server pauses reading her.
async fn paused_alice(ca: SocketAddr, h: &RuntimeHandle) -> (TestClient, TestClient) {
    let mut alice = TestClient::plain(ca).await;
    alice.register("alice").await;
    let mut bob = TestClient::plain(ca).await;
    bob.register("bob").await;
    alice
        .stream_write(format!("PRIVMSG #c :{}", "x".repeat(1_500)).as_bytes())
        .await;
    clients_reach(h, "alice paused", |cs| {
        cs.iter()
            .any(|c| c.nick.as_deref() == Some("alice") && c.read_paused)
    })
    .await;
    (alice, bob)
}

/// The flood throttle's read gate stops reads: what a paused client sends stays in the socket. Were it read, the
/// over-long line would complete (`417`) and 100 KB more would be far past the hard cap (`Excess Flood`). The other
/// client is unaffected.
#[tokio::test]
async fn a_paused_client_is_not_read_and_others_are_unaffected() {
    let (r, ca) = start_irc(vec![], ClientLimits::default()).await;
    let h = r.handle();
    let (mut alice, mut bob) = paused_alice(ca, &h).await;
    let mut more = b"\r\n".to_vec();
    more.extend(std::iter::repeat_n(b'y', 100_000));
    // Blocks once the socket buffers are full (nobody reads): give up after a while.
    let _ = tokio::time::timeout(Duration::from_secs(1), alice.stream_write(&more)).await;
    let quiet = Instant::now() + Duration::from_millis(800);
    while let Ok(line) = tokio::time::timeout_at(quiet, alice.line()).await {
        let line = line.expect("alice stays connected");
        assert!(
            !matches!(command(&line), "417" | "ERROR"),
            "alice was read: {line}"
        );
    }
    let clients = h.clients().await.expect("clients");
    let a = clients
        .iter()
        .find(|c| c.nick.as_deref() == Some("alice"))
        .expect("alice not closed");
    assert!(a.read_paused);
    // bob still talks to the server.
    bob.send("PING :b").await;
    bob.expect("PONG").await;
    r.shutdown().await;
}

#[tokio::test]
async fn excess_clients_are_dropped() {
    let limits = ClientLimits {
        max_clients: 2,
        ..ClientLimits::default()
    };
    let (r, ca) = start_irc(vec![], limits).await;
    let h = r.handle();
    let mut a = TestClient::plain(ca).await;
    let _b = TestClient::plain(ca).await;
    clients_reach(&h, "two clients", |cs| cs.len() == 2).await;
    let mut extra = TestClient::plain(ca).await;
    assert!(extra.closed().await.is_empty(), "over the cap: no greeting");
    // A slot frees up when a client leaves.
    a.send("QUIT").await;
    a.closed().await;
    clients_reach(&h, "one left", |cs| cs.len() == 1).await;
    let mut again = TestClient::plain(ca).await;
    again.register("carol").await;
    r.shutdown().await;
}

#[tokio::test]
async fn clients_over_the_per_ip_cap_are_dropped() {
    // Off by default, as IRCu (clone limits are services'); an operator may set one.
    assert_eq!(ClientLimits::default().max_clients_per_ip, 65535);
    let limits = ClientLimits {
        max_clients_per_ip: 2,
        ..ClientLimits::default()
    };
    let (r, ca) = start_irc(vec![], limits).await;
    let h = r.handle();
    let mut a = TestClient::plain(ca).await;
    let _b = TestClient::plain(ca).await;
    clients_reach(&h, "two clients", |cs| cs.len() == 2).await;
    let mut extra = TestClient::plain(ca).await;
    assert!(
        extra.closed().await.is_empty(),
        "over the per-IP cap: no greeting"
    );
    // The address gets a slot back when one of its clients leaves.
    a.send("QUIT").await;
    a.closed().await;
    clients_reach(&h, "one left", |cs| cs.len() == 1).await;
    let mut again = TestClient::plain(ca).await;
    again.register("carol").await;
    r.shutdown().await;
}

#[tokio::test]
async fn reconnecting_too_fast_is_throttled() {
    let auth = Arc::new(NoSasl);
    // No grace after start (IRCu throttles only once more than clone_delay seconds passed): the fourth quick
    // connect is refused.
    let (r, ca) = start_irc_server(auth, ClientLimits::default(), |s| {
        s.ipcheck.clone_delay = -1;
    })
    .await;
    let h = r.handle();
    let mut open = Vec::new();
    for n in 0..3 {
        let mut c = TestClient::plain(ca).await;
        c.register(&format!("c{n}")).await;
        open.push(c);
    }
    let mut extra = TestClient::plain(ca).await;
    assert_eq!(
        extra.closed().await,
        vec!["ERROR :Your host is trying to (re)connect too fast -- throttled".to_string()]
    );
    clients_reach(&h, "the three stay", |cs| cs.len() == 3).await;
    r.shutdown().await;
}

#[tokio::test]
async fn shutdown_closes_clients_with_error() {
    let (r, ca) = start_irc(vec![], ClientLimits::default()).await;
    let mut c = TestClient::plain(ca).await;
    c.register("alice").await;
    let mut unregistered = TestClient::plain(ca).await;
    clients_reach(&r.handle(), "two clients", |cs| cs.len() == 2).await;
    let began = Instant::now();
    r.shutdown().await;
    assert!(
        began.elapsed() < Duration::from_secs(2),
        "shutdown took {:?}",
        began.elapsed()
    );
    for client in [&mut c, &mut unregistered] {
        let rest = client.closed().await;
        assert_eq!(
            rest.last().map(String::as_str),
            Some("ERROR :Closing Link: (Server shutting down)"),
            "{rest:?}"
        );
    }
}

#[tokio::test]
async fn inject_through_the_server_still_resolves() {
    // Host request ids pass through the server to the node and back.
    let (r, _) = start_irc(vec![], ClientLimits::default()).await;
    let origin = inject_probe(&r.handle(), 11).await;
    assert_eq!(origin.server, ServerId(1));
    r.shutdown().await;
}

#[tokio::test]
async fn clients_on_linked_runtimes_see_each_others_sessions() {
    let ((l1, a1), (l2, a2)) = (loopback().await, loopback().await);
    let net = two_member_network(a1, a2);
    let mut addrs = Vec::new();
    let mut runtimes = Vec::new();
    for (name, id, l) in [("hub1", 1, l1), ("hub2", 2, l2)] {
        let cfg = node_cfg(name, id, &net);
        let transport = Arc::new(PlainTcp::new(cfg.server_id, cfg.network.clone()));
        let (cl, ca) = loopback().await;
        let mut setup = Setup::new(cfg, l, transport);
        setup.client_listeners = vec![ClientListener::new(cl, None)];
        runtimes.push(Runtime::launch(setup).expect("launch"));
        addrs.push(ca);
    }
    let (h1, h2) = (runtimes[0].handle(), runtimes[1].handle());
    eventually(&h1, "linked", |s| established_with(s, 2)).await;
    let mut alice = TestClient::plain(addrs[0]).await;
    let mut bob = TestClient::plain(addrs[1]).await;
    assert!(
        alice
            .register("alice")
            .await
            .starts_with(":hub1.testnet 001")
    );
    assert!(bob.register("bob").await.starts_with(":hub2.testnet 001"));
    eventually(&h1, "bob at hub1", |s| has_nick(s, "bob")).await;
    eventually(&h2, "alice at hub2", |s| has_nick(s, "alice")).await;
    // The other server's user counts as taken for NICK.
    let mut mallory = TestClient::plain(addrs[1]).await;
    mallory.send("NICK alice").await;
    mallory.send("USER m 0 * :m").await;
    let in_use = mallory.expect("433").await;
    assert!(in_use.contains(" alice "), "{in_use}");
    // Alice disconnecting quits her session everywhere.
    drop(alice);
    eventually(&h2, "alice quit at hub2", |s| !has_nick(s, "alice")).await;
    eventually(&h1, "alice quit at hub1", |s| !has_nick(s, "alice")).await;
    // Bob stays.
    bob.send("PING :still-here").await;
    bob.expect("PONG").await;
    assert!(has_nick(&h1.snapshot().await.expect("snap"), "bob"));
    for r in runtimes {
        r.shutdown().await;
    }
}

/// A member named by its full DNS name is shown by that name, and a short one by `<member>.<network>`, identically
/// from every node: registration and reply prefixes, WHOIS `312`, LINKS, MAP, and remote TIME/VERSION routed by name.
#[tokio::test]
async fn full_dns_member_names_show_identically_from_every_node() {
    const OSLO: &str = "Oslo.NO.EU.UnderNet.org";
    let ((l1, a1), (l2, a2)) = (loopback().await, loopback().await);
    let net = network(
        vec![
            member(OSLO, 1, &a1.to_string()),
            member("hub2", 2, &a2.to_string()),
        ],
        vec![link(OSLO, "hub2")],
    );
    let mut addrs = Vec::new();
    let mut runtimes = Vec::new();
    for (name, id, l) in [(OSLO, 1, l1), ("hub2", 2, l2)] {
        // Remote queries travel the mesh (below, a named server's query is answered locally).
        let cfg = admin_cfg(name, id, &net);
        assert_eq!(node_cfg(name, id, &net).validate(), Ok(()));
        let transport = Arc::new(PlainTcp::new(cfg.server_id, cfg.network.clone()));
        let (cl, ca) = loopback().await;
        let mut setup = Setup::new(cfg, l, transport);
        setup.server.his = ircu3_irc::config::HisConfig::off("testnet");
        setup.client_listeners = vec![ClientListener::new(cl, None)];
        runtimes.push(Runtime::launch(setup).expect("launch"));
        addrs.push(ca);
    }
    let (h1, h2) = (runtimes[0].handle(), runtimes[1].handle());
    eventually(&h1, "linked", |s| established_with(s, 2)).await;
    for h in [&h1, &h2] {
        eventually(h, "ready", |s| s.ready).await;
    }
    let mut alice = TestClient::plain(addrs[0]).await;
    let mut bob = TestClient::plain(addrs[1]).await;
    let welcome = alice.register("alice").await;
    assert!(welcome.starts_with(&format!(":{OSLO} 001")), "{welcome}");
    assert!(bob.register("bob").await.starts_with(":hub2.testnet 001"));
    eventually(&h1, "bob at Oslo", |s| has_nick(s, "bob")).await;
    eventually(&h2, "alice at hub2", |s| has_nick(s, "alice")).await;

    // WHOIS 312 names the user's server the same way on either node.
    for (c, nick) in [(&mut alice, "alice"), (&mut bob, "bob")] {
        c.send("WHOIS alice").await;
        let l = c.expect("312").await;
        assert!(
            l.ends_with(&format!(" 312 {nick} alice {OSLO} :ircu3 mesh server")),
            "{l}"
        );
        c.send("WHOIS bob").await;
        let l = c.expect("312").await;
        assert!(
            l.contains(&format!(" 312 {nick} bob hub2.testnet :")),
            "{l}"
        );
    }
    // LINKS lists both by their client-visible names, from both nodes.
    for (c, me) in [(&mut alice, OSLO), (&mut bob, "hub2.testnet")] {
        c.send("LINKS").await;
        let mut names = Vec::new();
        loop {
            let l = c.line().await.expect("open");
            match command(&l) {
                "364" => {
                    assert!(l.starts_with(&format!(":{me} 364 ")), "{l}");
                    names.push(l.split(' ').nth(3).expect("name").to_string());
                }
                "365" => break,
                _ => {}
            }
        }
        names.sort();
        assert_eq!(
            names,
            vec![OSLO.to_string(), "hub2.testnet".to_string()],
            "{me}"
        );
    }
    // MAP shows the dotted member by its name.
    for c in [&mut alice, &mut bob] {
        c.send("MAP").await;
        let mut map = Vec::new();
        loop {
            let l = c.line().await.expect("open");
            match command(&l) {
                "015" => map.push(l),
                "017" => break,
                _ => {}
            }
        }
        assert!(map.iter().any(|l| l.contains(OSLO)), "{map:?}");
    }
    // Remote queries route by that name, in any case, and the answer comes from the named server.
    bob.send(&format!("TIME {}", OSLO.to_ascii_lowercase()))
        .await;
    let l = bob.expect("391").await;
    assert!(l.starts_with(&format!(":{OSLO} 391 bob {OSLO} ")), "{l}");
    bob.send(&format!("VERSION {OSLO}")).await;
    let l = bob.expect("351").await;
    assert!(l.starts_with(&format!(":{OSLO} 351 bob ")), "{l}");
    alice.send("TIME hub2.testnet").await;
    let l = alice.expect("391").await;
    assert!(
        l.starts_with(":hub2.testnet 391 alice hub2.testnet "),
        "{l}"
    );
    // A short member's bare name is not a client-visible server name.
    alice.send("TIME hub3.testnet").await;
    let l = alice.expect("402").await;
    assert!(
        l.starts_with(&format!(":{OSLO} 402 alice hub3.testnet")),
        "{l}"
    );
    for r in runtimes {
        r.shutdown().await;
    }
}

// ---- DNS, ident and WEBIRC ----

/// Answers every DNS lookup with `client.example` (forward: the client's address) and every ident query with
/// `alice-id`.
struct FakeLookup;

impl LookupBackend for FakeLookup {
    fn dns(&self, ip: std::net::IpAddr) -> BoxFuture<'static, LookupResult> {
        Box::pin(async move {
            LookupResult::Dns {
                hostname: Some("client.example".into()),
                addrs: vec![ip],
            }
        })
    }

    fn ident(&self, _local: SocketAddr, _remote: SocketAddr) -> BoxFuture<'static, LookupResult> {
        Box::pin(async {
            LookupResult::Ident {
                user: Some("alice-id".into()),
            }
        })
    }
}

/// A single-member runtime with lookups on (answered by `lookup`) and `webirc` blocks.
async fn start_irc_lookups(
    lookup: Arc<dyn LookupBackend>,
    webirc: Vec<crate::config::WebircConfig>,
) -> (Runtime, SocketAddr) {
    let (l1, _) = loopback().await;
    let (cl, ca) = loopback().await;
    let alone = network(vec![member("hub1", 1, "unused:1")], vec![]);
    let mut cfg = node_cfg("hub1", 1, &alone);
    cfg.reachability_timeout_ms = 200;
    let transport = Arc::new(PlainTcp::new(cfg.server_id, cfg.network.clone()));
    let mut setup = Setup::new(cfg, l1, transport);
    setup.server.flood.client_throttle = false;
    setup.server.lookup = ircu3_irc::lookup::LookupConfig::IRCU;
    setup.lookup = lookup;
    setup.webirc = Arc::new(WebircAuth::new(webirc));
    setup.client_listeners = vec![ClientListener::new(cl, None)];
    (Runtime::launch(setup).expect("launch"), ca)
}

fn user_of(s: &NodeSnapshot, nick: &str) -> Option<(String, String)> {
    s.state
        .users
        .values()
        .find(|u| u.nick == nick)
        .map(|u| (u.ident.clone(), u.host.clone()))
}

#[tokio::test]
async fn lookups_run_on_the_backend_and_shape_the_user() {
    let (r, ca) = start_irc_lookups(Arc::new(FakeLookup), Vec::new()).await;
    let h = r.handle();
    let mut c = TestClient::plain(ca).await;
    c.register("alice").await;
    // A loopback client gets the server's name without a DNS query; ident still runs.
    assert_eq!(c.seen[0], "NOTICE AUTH :*** Checking Ident", "{:?}", c.seen);
    assert!(
        c.seen
            .iter()
            .any(|l| l == "NOTICE AUTH :*** Got ident response")
    );
    eventually(&h, "alice with her ident", |s| {
        user_of(s, "alice") == Some(("alice-id".into(), "hub1.testnet".into()))
    })
    .await;
    r.shutdown().await;
}

#[tokio::test]
async fn webirc_replaces_address_and_host() {
    let mask = ircu3_irc::ipcheck::IpMask::parse("127.0.0.0/8").expect("mask");
    let blocks = vec![crate::config::WebircConfig {
        hosts: vec![mask],
        password_hash: crate::auth::test_phc("gw-secret"),
        description: Some("test gateway".into()),
    }];
    let (r, ca) = start_irc_lookups(Arc::new(NoLookup), blocks).await;
    let h = r.handle();
    let mut c = TestClient::plain(ca).await;
    c.send("WEBIRC gw-secret gateway user.example.org 203.0.113.9")
        .await;
    c.register("carol").await;
    eventually(&h, "carol from the gateway's user", |s| {
        user_of(s, "carol") == Some(("carol".into(), "user.example.org".into()))
    })
    .await;
    clients_reach(&h, "carol's address", |cs| {
        cs.len() == 1 && cs[0].ip == "203.0.113.9"
    })
    .await;
    let mut bad = TestClient::plain(ca).await;
    bad.send("WEBIRC wrong gateway user.example.org 203.0.113.9")
        .await;
    let rest = bad.closed().await;
    assert!(
        rest.iter().any(|l| l.ends_with("(WEBIRC not authorized)")),
        "{rest:?}"
    );
    r.shutdown().await;
}

// ---- Hydra ----

/// Logs `c` in as alice and enables the Hydra caps.
async fn hydra_login(c: &mut TestClient) {
    let done = c.sasl_plain("alice", "wonderland").await;
    assert_eq!(command(&done), "903", "{done}");
    c.send("CAP REQ :undernet.org/hydra message-tags echo-message server-time")
        .await;
    let ack = c.expect("CAP").await;
    assert!(ack.contains(" ACK "), "{ack}");
}

/// The parameters after `HYDRA <sub>` of a line.
fn hydra_params(line: &str, sub: &str) -> Vec<String> {
    let rest = line
        .split_once(&format!(" HYDRA {sub} "))
        .map_or("", |(_, r)| r);
    rest.split(' ').map(str::to_string).collect()
}

#[tokio::test]
async fn hydra_attach_on_hub2_and_handoff_when_the_primary_closes() {
    let ((l1, a1), (l2, a2)) = (loopback().await, loopback().await);
    let net = two_member_network(a1, a2);
    let mut addrs = Vec::new();
    let mut runtimes = Vec::new();
    for (name, id, l) in [("hub1", 1, l1), ("hub2", 2, l2)] {
        let cfg = admin_cfg(name, id, &net);
        let transport = Arc::new(PlainTcp::new(cfg.server_id, cfg.network.clone()));
        let (cl, ca) = loopback().await;
        let mut setup = Setup::new(cfg, l, transport);
        setup.auth = policy_auth(alice_account()).await;
        setup.server.flood.client_throttle = false;
        // Hydra is offered only over TLS.
        setup.client_listeners = vec![ClientListener::new(cl, Some(tls_acceptor()))];
        runtimes.push(Runtime::launch(setup).expect("launch"));
        addrs.push(ca);
    }
    let (h1, h2) = (runtimes[0].handle(), runtimes[1].handle());
    for h in [&h1, &h2] {
        eventually(h, "ready", |s| s.ready).await;
    }
    propose_ok(&h1, &net, 1).await;
    eventually(&h2, "network config", |s| s.state.network.is_some()).await;

    // alice, the primary, on hub1; bob observes on hub2.
    let mut alice = TestClient::tls(addrs[0]).await;
    hydra_login(&mut alice).await;
    alice.send("CAP END").await;
    alice.register("alice").await;
    // The session starts with the registration: SESSION, PRIMARY and TOKEN right after the welcome burst.
    let session = alice.expect("HYDRA").await;
    alice.expect("HYDRA").await;
    let token = alice.expect("HYDRA").await;
    alice.send("JOIN #c").await;
    alice.expect("366").await;
    let mut bob = TestClient::tls(addrs[1]).await;
    bob.register("bob").await;
    bob.send("JOIN #c").await;
    bob.expect("366").await;
    let (sid, token) = (
        hydra_params(&session, "SESSION")[0].clone(),
        hydra_params(&token, "TOKEN")[1].clone(),
    );
    eventually(&h2, "the session at hub2", |s| {
        s.state.users.values().any(|u| u.hydra.is_some())
    })
    .await;

    // The standby attaches on hub2: 001 with alice's nick, the channel, HYDRA STANDBY.
    let mut standby = TestClient::tls(addrs[1]).await;
    hydra_login(&mut standby).await;
    standby.send(&format!("HYDRA ATTACH {sid} {token}")).await;
    standby.send("CAP END").await;
    let welcome = standby.expect("001").await;
    assert!(welcome.contains(" 001 alice "), "{welcome}");
    standby.expect("JOIN").await;
    let announced = standby.expect("HYDRA").await;
    assert!(announced.contains(" HYDRA STANDBY 0 "), "{announced}");
    eventually(&h1, "the standby acknowledged", |s| {
        s.state.users.values().any(|u| {
            u.hydra
                .as_ref()
                .is_some_and(|h| h.standbys.len() == 1 && h.standbys.values().all(|s| s.acked))
        })
    })
    .await;
    clients_reach(&h2, "the standby listed", |cs| {
        cs.iter()
            .any(|c| c.hydra_role.as_deref() == Some("standby") && c.hydra_generation == Some(0))
    })
    .await;

    // The primary's connection drops: the standby takes over, bob sees no QUIT.
    drop(alice);
    let primary = standby.expect("HYDRA").await;
    assert!(primary.contains(" HYDRA PRIMARY 1"), "{primary}");
    let token = standby.expect("HYDRA").await;
    assert!(token.contains(" HYDRA TOKEN 1 1."), "{token}");
    standby.send("PRIVMSG #c :still here").await;
    let heard = bob.expect("PRIVMSG").await;
    assert!(
        heard.starts_with(":alice!") && heard.ends_with(":still here"),
        "{heard}"
    );
    assert!(
        !bob.seen.iter().any(|l| command(l) == "QUIT"),
        "{:?}",
        bob.seen
    );
    eventually(&h1, "owned by hub2", |s| {
        s.state
            .users
            .values()
            .any(|u| u.nick == "alice" && u.owner.server == ServerId(2))
    })
    .await;
    for r in runtimes {
        r.shutdown().await;
    }
}
