//! Whole-runtime tests of WebSocket and proxy client listeners over loopback (`[[port]]`: `websocket`, `proxy`,
//! `mask`). TLS variants (WSS, PROXY before TLS) are in `crate::tls`'s tests.

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::test_client::{MASK, TestClient, WsClient, proxy_v1, proxy_v2};
use super::*;
use crate::config::{ListenerOptions, ProxyMode};
use crate::ws::client_frame;

/// Answers DNS with `client.example` (forward: the client's address) and ident with `ident-user`, counting ident
/// queries.
struct CountingLookup(Arc<AtomicUsize>);

impl LookupBackend for CountingLookup {
    fn dns(&self, ip: std::net::IpAddr) -> BoxFuture<'static, LookupResult> {
        Box::pin(async move {
            LookupResult::Dns {
                hostname: Some("client.example".into()),
                addrs: vec![ip],
            }
        })
    }

    fn ident(&self, _local: SocketAddr, _remote: SocketAddr) -> BoxFuture<'static, LookupResult> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            LookupResult::Ident {
                user: Some("ident-user".into()),
            }
        })
    }
}

/// A single-member runtime with one plaintext client listener of `options`; `setup` adjusts the rest.
async fn start(options: ListenerOptions, adjust: impl FnOnce(&mut Setup)) -> (Runtime, SocketAddr) {
    let (l1, _) = loopback().await;
    let (cl, ca) = loopback().await;
    let alone = network(vec![member("hub1", 1, "unused:1")], vec![]);
    let mut cfg = node_cfg("hub1", 1, &alone);
    cfg.reachability_timeout_ms = 200;
    let transport = Arc::new(PlainTcp::new(cfg.server_id, cfg.network.clone()));
    let mut setup = Setup::new(cfg, l1, transport);
    setup.server.flood.client_throttle = false;
    setup.client_limits.max_clients_per_ip = 64;
    let mut l = ClientListener::new(cl, None);
    l.options = options;
    setup.client_listeners = vec![l];
    adjust(&mut setup);
    (Runtime::launch(setup).expect("launch"), ca)
}

fn websocket() -> ListenerOptions {
    ListenerOptions {
        websocket: true,
        ..ListenerOptions::default()
    }
}

fn proxy(mode: ProxyMode, websocket: bool) -> ListenerOptions {
    ListenerOptions {
        websocket,
        proxy: mode,
        mask: Vec::new(),
    }
}

/// Lookups on, answered by a [`CountingLookup`] whose ident counter is returned.
fn with_lookups(setup: &mut Setup) -> Arc<AtomicUsize> {
    let idents = Arc::new(AtomicUsize::new(0));
    setup.server.lookup = ircu3_irc::lookup::LookupConfig::IRCU;
    setup.lookup = Arc::new(CountingLookup(idents.clone()));
    idents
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

fn user_of(s: &NodeSnapshot, nick: &str) -> Option<(String, String)> {
    s.state
        .users
        .values()
        .find(|u| u.nick == nick)
        .map(|u| (u.ident.clone(), u.host.clone()))
}

/// Reads until the peer closes; what it sent (a silent close sends nothing).
async fn read_to_close(tcp: &mut TcpStream, within: Duration) -> Vec<u8> {
    let mut got = Vec::new();
    let r = tokio::time::timeout(within, tcp.read_to_end(&mut got)).await;
    assert!(r.is_ok(), "still open after {within:?}: {got:?}");
    got
}

#[tokio::test]
async fn a_websocket_client_registers_with_one_line_per_text_frame() {
    let (r, ca) = start(websocket(), |_| {}).await;
    let h = r.handle();
    let (mut c, head) = WsClient::plain(ca, "Sec-WebSocket-Protocol: text.ircv3.net\r\n").await;
    assert!(
        head.contains("Sec-WebSocket-Protocol: text.ircv3.net"),
        "{head}"
    );
    assert!(
        head.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
        "{head}"
    );
    let welcome = c.register("alice").await;
    assert!(
        welcome.starts_with(":hub1.testnet 001 alice :"),
        "{welcome}"
    );
    assert!(c.data_opcodes.iter().all(|&op| op == 0x1), "text frames");
    clients_reach(&h, "alice", |cs| {
        cs.len() == 1 && cs[0].registered && cs[0].ip == "127.0.0.1" && !cs[0].tls
    })
    .await;
    // A fragmented message with a ping between its fragments.
    let mut msg = client_frame(false, 0x1, b"PING :frag", MASK);
    msg.extend(client_frame(true, 0x9, b"keepalive", MASK));
    msg.extend(client_frame(true, 0x0, b"mented", MASK));
    c.raw(&msg).await;
    let pong = c.expect("PONG").await;
    assert!(pong.ends_with(":fragmented"), "{pong}");
    assert_eq!(
        c.control,
        vec![(0xA, b"keepalive".to_vec())],
        "Pong with the ping's data"
    );
    // Close: answered with a Close, the client is gone.
    c.raw(&client_frame(true, 0x8, &1000u16.to_be_bytes(), MASK))
        .await;
    c.closed().await;
    assert_eq!(c.control.last().map(|f| f.0), Some(0x8));
    clients_reach(&h, "alice gone", |cs| cs.is_empty()).await;
    eventually(&h, "alice quit", |s| user_of(s, "alice").is_none()).await;
    r.shutdown().await;
}

#[tokio::test]
async fn binary_or_no_subprotocol() {
    let (r, ca) = start(websocket(), |_| {}).await;
    let h = r.handle();
    eventually(&h, "rules active", |s| {
        s.ready && s.rules_version == s.max_rules_version
    })
    .await;
    let (mut b, head) = WsClient::plain(
        ca,
        "Sec-WebSocket-Protocol: binary.ircv3.net, text.ircv3.net\r\n",
    )
    .await;
    assert!(
        head.contains("Sec-WebSocket-Protocol: binary.ircv3.net"),
        "{head}"
    );
    b.register("bin").await;
    assert!(b.data_opcodes.iter().all(|&op| op == 0x2), "binary frames");
    let (mut t, head) = WsClient::plain(ca, "").await;
    assert!(!head.contains("Sec-WebSocket-Protocol"), "{head}");
    t.register("txt").await;
    assert!(
        t.data_opcodes.iter().all(|&op| op == 0x1),
        "text frames without a subprotocol"
    );
    // Latin-1 from the binary client reaches the text client as valid UTF-8 (U+FFFD).
    b.send("JOIN #c").await;
    b.expect("JOIN").await;
    t.send("JOIN #c").await;
    t.expect("JOIN").await;
    b.raw(&client_frame(true, 0x2, b"PRIVMSG #c :caf\xe9", MASK))
        .await;
    let got = t.expect("PRIVMSG").await;
    assert!(got.ends_with("PRIVMSG #c :caf\u{FFFD}"), "{got}");
    r.shutdown().await;
}

#[tokio::test]
async fn a_bad_upgrade_gets_400_and_an_unmasked_frame_a_protocol_error() {
    let (r, ca) = start(websocket(), |_| {}).await;
    let h = r.handle();
    // Plain IRC on a WebSocket port.
    let mut tcp = TcpStream::connect(ca).await.expect("connect");
    tcp.write_all(b"NICK x\r\nUSER x 0 * :x\r\n\r\n")
        .await
        .expect("write");
    let got = read_to_close(&mut tcp, WAIT).await;
    assert!(got.starts_with(b"HTTP/1.1 400 Bad Request\r\n"), "{got:?}");
    // A wrong version.
    let tcp = TcpStream::connect(ca).await.expect("connect");
    let refused = WsClient::upgrade(Box::new(tcp), "Sec-WebSocket-Version: 8\r\n").await;
    // (two version headers: the last one counts)
    assert!(refused.is_err_and(|head| head.starts_with("HTTP/1.1 400")));
    // An unmasked frame: Close 1002 and the connection ends.
    let (mut c, _) = WsClient::plain(ca, "").await;
    c.register("bob").await;
    c.raw(b"\x81\x06QUIT x").await;
    c.closed().await;
    assert_eq!(
        c.control.last(),
        Some(&(0x8, 1002u16.to_be_bytes().to_vec()))
    );
    clients_reach(&h, "bob gone", |cs| cs.is_empty()).await;
    r.shutdown().await;
}

#[tokio::test]
async fn a_closed_websocket_client_gets_a_close_frame() {
    let (r, ca) = start(websocket(), |_| {}).await;
    let (mut c, _) = WsClient::plain(ca, "").await;
    c.register("carol").await;
    c.send("QUIT :bye").await;
    // IRCu sends nothing on the client's own QUIT; the WebSocket still gets its Close.
    let rest = c.closed().await;
    assert!(!rest.iter().any(|l| l.starts_with("ERROR")), "{rest:?}");
    assert_eq!(
        c.control.last(),
        Some(&(0x8, 1000u16.to_be_bytes().to_vec()))
    );
    // Shutdown: the final ERROR framed, then a Close (going away).
    let (mut d, _) = WsClient::plain(ca, "").await;
    d.register("dave").await;
    r.shutdown().await;
    let rest = d.closed().await;
    assert_eq!(
        rest.last().map(String::as_str),
        Some("ERROR :Closing Link: (Server shutting down)"),
        "{rest:?}"
    );
    assert_eq!(
        d.control.last(),
        Some(&(0x8, 1001u16.to_be_bytes().to_vec()))
    );
}

#[tokio::test]
async fn cf_connecting_ip_is_ignored_on_a_plain_websocket_port() {
    let (r, ca) = start(websocket(), |s| {
        with_lookups(s);
    })
    .await;
    let h = r.handle();
    let (mut c, _) = WsClient::plain(ca, "CF-Connecting-IP: 203.0.113.66\r\n").await;
    c.register("eve").await;
    clients_reach(&h, "eve from loopback", |cs| {
        cs.len() == 1 && cs[0].ip == "127.0.0.1"
    })
    .await;
    // Ident runs as on any direct connection.
    assert!(
        c.seen.iter().any(|l| l.contains("Checking Ident")),
        "{:?}",
        c.seen
    );
    r.shutdown().await;
}

#[tokio::test]
async fn proxy_cloudflare_trusts_cf_connecting_ip_and_skips_ident() {
    let mut idents = None;
    let (r, ca) = start(proxy(ProxyMode::Cloudflare, true), |s| {
        idents = Some(with_lookups(s));
    })
    .await;
    let idents = idents.expect("lookups");
    let h = r.handle();
    let (mut c, _) = WsClient::plain(ca, "CF-Connecting-IP: 203.0.113.7\r\n").await;
    c.register("frank").await;
    clients_reach(&h, "frank from his address", |cs| {
        cs.len() == 1 && cs[0].ip == "203.0.113.7"
    })
    .await;
    eventually(&h, "frank's host and unverified user", |s| {
        user_of(s, "frank") == Some(("~frank".into(), "client.example".into()))
    })
    .await;
    assert!(!c.seen.iter().any(|l| l.contains("Ident")), "{:?}", c.seen);
    assert_eq!(
        idents.load(Ordering::SeqCst),
        0,
        "no ident query to a proxy"
    );
    // Without the header: refused.
    let tcp = TcpStream::connect(ca).await.expect("connect");
    let refused = WsClient::upgrade(Box::new(tcp), "").await;
    assert!(refused.is_err_and(|head| head.starts_with("HTTP/1.1 400")));
    r.shutdown().await;
}

#[tokio::test]
async fn proxy_cloudflare_admits_on_the_forwarded_address() {
    let (r, ca) = start(proxy(ProxyMode::Cloudflare, true), |s| {
        s.client_limits.max_clients_per_ip = 1;
    })
    .await;
    // Two clients through the same edge (one TCP peer) from two addresses: both get in.
    let (mut a, _) = WsClient::plain(ca, "CF-Connecting-IP: 198.51.100.1\r\n").await;
    a.register("a1").await;
    let (mut b, _) = WsClient::plain(ca, "CF-Connecting-IP: 198.51.100.2\r\n").await;
    b.register("b1").await;
    // A second one from the first address is over its cap.
    let tcp = TcpStream::connect(ca).await.expect("connect");
    let refused = WsClient::upgrade(Box::new(tcp), "CF-Connecting-IP: 198.51.100.1\r\n").await;
    assert!(refused.is_err_and(|head| head.starts_with("HTTP/1.1 400")));
    r.shutdown().await;
}

#[tokio::test]
async fn proxy_protocol_gives_the_clients_address_without_ident() {
    let mut idents = None;
    let (r, ca) = start(proxy(ProxyMode::Protocol, false), |s| {
        idents = Some(with_lookups(s));
    })
    .await;
    let idents = idents.expect("lookups");
    let h = r.handle();
    // v1, with the first IRC line in the same write: it is not eaten by the header.
    let mut c = TestClient::plain(ca).await;
    let mut first = proxy_v1("198.51.100.20", 51000);
    first.extend_from_slice(b"NICK gina\r\n");
    c.stream_write(&first).await;
    c.send("USER gina 0 * :g").await;
    c.expect("001").await;
    clients_reach(&h, "gina", |cs| {
        cs.len() == 1 && cs[0].ip == "198.51.100.20"
    })
    .await;
    eventually(&h, "gina's host and unverified user", |s| {
        user_of(s, "gina") == Some(("~gina".into(), "client.example".into()))
    })
    .await;
    assert_eq!(idents.load(Ordering::SeqCst), 0);
    // v2 PROXY, and v2 LOCAL (a health check keeps the socket's address).
    let mut c2 = TestClient::plain(ca).await;
    c2.stream_write(&proxy_v2(Some(([203, 0, 113, 30], 4000))))
        .await;
    c2.register("hank").await;
    let mut c3 = TestClient::plain(ca).await;
    c3.stream_write(&proxy_v2(None)).await;
    c3.register("ivan").await;
    clients_reach(&h, "hank and ivan", |cs| {
        cs.iter()
            .any(|c| c.nick.as_deref() == Some("hank") && c.ip == "203.0.113.30")
            && cs
                .iter()
                .any(|c| c.nick.as_deref() == Some("ivan") && c.ip == "127.0.0.1")
    })
    .await;
    r.shutdown().await;
}

#[tokio::test]
async fn proxy_protocol_refusals_close_without_a_word() {
    let (r, ca) = start(proxy(ProxyMode::Protocol, false), |_| {}).await;
    let h = r.handle();
    for bad in [
        &b"NICK x\r\n"[..],
        b"PROXY UNKNOWN\r\n",
        b"PROXY TCP4 0.0.0.0 127.0.0.1 1 6667\r\n",
        b"PROXY TCP4 198.51.100.1 127.0.0.1 1 6667 extra\r\n",
        b"\r\n\r\n\0\r\nQUIT\n\x21\x31\x00\x00",
    ] {
        let mut tcp = TcpStream::connect(ca).await.expect("connect");
        tcp.write_all(bad).await.expect("write");
        let got = read_to_close(&mut tcp, WAIT).await;
        assert!(got.is_empty(), "{bad:?}: {got:?}");
    }
    // A v2 header announcing more than 1024 bytes is refused before it arrives.
    let mut tcp = TcpStream::connect(ca).await.expect("connect");
    tcp.write_all(b"\r\n\r\n\0\r\nQUIT\n\x21\x11\x04\x00")
        .await
        .expect("write");
    assert!(read_to_close(&mut tcp, WAIT).await.is_empty());
    // Nothing within 5 s.
    let mut tcp = TcpStream::connect(ca).await.expect("connect");
    let started = Instant::now();
    assert!(
        read_to_close(&mut tcp, Duration::from_secs(8))
            .await
            .is_empty()
    );
    assert!(
        started.elapsed() >= Duration::from_secs(4),
        "{:?}",
        started.elapsed()
    );
    assert!(h.clients().await.expect("clients").is_empty());
    r.shutdown().await;
}

#[tokio::test]
async fn proxy_protocol_admits_and_throttles_on_the_headers_address() {
    let (r, ca) = start(proxy(ProxyMode::Protocol, false), |s| {
        s.client_limits.max_clients_per_ip = 1;
    })
    .await;
    let h = r.handle();
    let mut a = TestClient::plain(ca).await;
    a.stream_write(&proxy_v1("198.51.100.1", 1)).await;
    a.register("one").await;
    let mut b = TestClient::plain(ca).await;
    b.stream_write(&proxy_v1("198.51.100.2", 1)).await;
    b.register("two").await;
    // The first address again: over its cap, closed without a word.
    let mut tcp = TcpStream::connect(ca).await.expect("connect");
    tcp.write_all(&proxy_v1("198.51.100.1", 2))
        .await
        .expect("write");
    assert!(read_to_close(&mut tcp, WAIT).await.is_empty());
    clients_reach(&h, "two clients", |cs| cs.len() == 2).await;
    r.shutdown().await;
}

#[tokio::test]
async fn proxy_protocol_then_a_websocket_upgrade() {
    let (r, ca) = start(proxy(ProxyMode::Protocol, true), |_| {}).await;
    let h = r.handle();
    let mut tcp = TcpStream::connect(ca).await.expect("connect");
    tcp.write_all(&proxy_v1("2001:db8::77", 9))
        .await
        .expect("write");
    // CF-Connecting-IP means nothing here: the PROXY header gave the address.
    let (mut c, _) = WsClient::upgrade(Box::new(tcp), "CF-Connecting-IP: 198.51.100.99\r\n")
        .await
        .expect("upgrade");
    c.register("judy").await;
    clients_reach(&h, "judy", |cs| cs.len() == 1 && cs[0].ip == "2001:db8::77").await;
    r.shutdown().await;
}

#[tokio::test]
async fn a_mask_is_checked_against_the_tcp_peer() {
    let outside = ListenerOptions {
        proxy: ProxyMode::Protocol,
        mask: vec![ircu3_irc::ipcheck::IpMask::parse("192.0.2.0/24").expect("mask")],
        ..ListenerOptions::default()
    };
    let (r, ca) = start(outside, |_| {}).await;
    let mut tcp = TcpStream::connect(ca).await.expect("connect");
    // Even a valid header from outside the mask: closed at once.
    tcp.write_all(&proxy_v1("192.0.2.5", 1)).await.ok();
    assert!(read_to_close(&mut tcp, WAIT).await.is_empty());
    r.shutdown().await;
    let inside = ListenerOptions {
        proxy: ProxyMode::Protocol,
        mask: vec![ircu3_irc::ipcheck::IpMask::parse("127.0.0.0/8").expect("mask")],
        ..ListenerOptions::default()
    };
    let (r, ca) = start(inside, |_| {}).await;
    let mut c = TestClient::plain(ca).await;
    c.stream_write(&proxy_v1("192.0.2.5", 1)).await;
    c.register("kate").await;
    clients_reach(&r.handle(), "kate", |cs| {
        cs.len() == 1 && cs[0].ip == "192.0.2.5"
    })
    .await;
    r.shutdown().await;
}

#[tokio::test]
async fn origins_are_checked_when_configured() {
    let (r, ca) = start(websocket(), |s| {
        s.websocket_allowed_origins = vec!["https://web.example".into()];
    })
    .await;
    let (mut ok, _) = WsClient::plain(ca, "Origin: https://web.example\r\n").await;
    ok.register("leo").await;
    let tcp = TcpStream::connect(ca).await.expect("connect");
    let refused = WsClient::upgrade(Box::new(tcp), "Origin: https://evil.example\r\n").await;
    assert!(refused.is_err_and(|head| head.starts_with("HTTP/1.1 400")));
    r.shutdown().await;
}

#[tokio::test]
async fn an_upgrade_that_never_ends_is_dropped() {
    let (r, ca) = start(websocket(), |_| {}).await;
    let mut tcp = TcpStream::connect(ca).await.expect("connect");
    let mut pad = b"GET / HTTP/1.1\r\nX-Pad: ".to_vec();
    pad.resize(crate::ws::HANDSHAKE_MAX + 10, b'a');
    let _ = tcp.write_all(&pad).await;
    let got = read_to_close(&mut tcp, WAIT).await;
    assert!(got.starts_with(b"HTTP/1.1 400"), "{got:?}");
    r.shutdown().await;
}
