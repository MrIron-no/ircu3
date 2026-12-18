use std::sync::Arc;

use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

use super::*;

const T: Duration = Duration::from_secs(5);

/// A scripted fake server: the client's lines as read, one connection.
struct Fake<S> {
    lines: tokio::io::Lines<BufReader<tokio::io::ReadHalf<S>>>,
    wr: tokio::io::WriteHalf<S>,
}

impl<S: AsyncRead + AsyncWrite> Fake<S> {
    fn new(stream: S) -> Self {
        let (rd, wr) = tokio::io::split(stream);
        Self {
            lines: BufReader::new(rd).lines(),
            wr,
        }
    }

    async fn recv(&mut self) -> String {
        tokio::time::timeout(T, self.lines.next_line())
            .await
            .expect("client line in time")
            .expect("read")
            .expect("client line")
    }

    async fn send(&mut self, line: &str) {
        self.wr
            .write_all(format!("{line}\r\n").as_bytes())
            .await
            .expect("write");
    }
}

async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = l.local_addr().expect("addr").to_string();
    (l, addr)
}

async fn accept(l: &TcpListener) -> Fake<tokio::net::TcpStream> {
    Fake::new(l.accept().await.expect("accept").0)
}

#[test]
fn sasl_plain_payload_is_base64_of_nul_separated_fields() {
    // base64("alice\0alice\0pw")
    assert_eq!(sasl_plain_payload("alice", "pw"), "YWxpY2UAYWxpY2UAcHc=");
}

#[test]
fn cap_names_strip_values() {
    let names = cap_names("message-tags sasl=PLAIN,EXTERNAL server-time");
    assert_eq!(
        names.into_iter().collect::<Vec<_>>(),
        ["message-tags", "sasl", "server-time"]
    );
}

#[test]
fn connect_opts_builders() {
    let o = IrcConnectOpts::new("bob");
    assert!(!o.tls && !o.caps && o.sasl.is_none());
    let o = IrcConnectOpts::new("alice")
        .tls(TlsVersion::Tls12)
        .sasl("alice", "pw");
    assert!(o.tls && o.caps);
    assert_eq!(o.tls_version, TlsVersion::Tls12);
    assert_eq!(o.sasl, Some(("alice".into(), "pw".into())));
}

#[tokio::test]
async fn plain_registration_collects_lines_and_answers_ping() {
    let (l, addr) = listener().await;
    let server = tokio::spawn(async move {
        let mut s = accept(&l).await;
        assert_eq!(s.recv().await, "NICK bob");
        assert_eq!(s.recv().await, "USER bob 0 * :ircu3 test client");
        s.send("PING :tok").await;
        assert_eq!(s.recv().await, "PONG :tok");
        s.send(":srv 001 bob :Welcome").await;
        s.send(":bob!~bob@h JOIN #c").await;
        s.send(":srv 353 bob = #c :@alice bob").await;
        s.send(":srv 366 bob #c :End of /NAMES list.").await;
        assert_eq!(s.recv().await, "PRIVMSG #c :hi");
        s.send("@msgid=1;time=2026-01-01T00:00:00.000Z :alice!~a@h PRIVMSG #c :yo")
            .await;
        s
    });
    let c = IrcClient::connect(&addr, None, "bob")
        .await
        .expect("connect");
    assert_eq!(c.tls_version(), None);
    let reg = c
        .register(&IrcConnectOpts::new("bob"), T)
        .await
        .expect("register");
    assert_eq!(reg.nick, "bob");
    assert!(reg.caps.is_empty());
    assert_eq!(reg.sasl, None);
    c.expect_command("366", T).await.expect("names end");
    c.send("PRIVMSG #c :hi").expect("send");
    let msg = c.expect_command("PRIVMSG", T).await.expect("privmsg");
    assert_eq!(msg.tags.get("msgid"), Some(&Some("1".to_string())));
    assert_eq!(msg.params, ["#c", "yo"]);

    let lines = c.take_lines();
    assert_eq!(lines.first().map(String::as_str), Some("PING :tok"));
    assert_eq!(lines.len(), 6, "{lines:?}");
    assert!(c.take_lines().is_empty(), "drained");
    assert_eq!(c.transcript().len(), 6);

    let model = c.model();
    assert_eq!(model.nick, "bob");
    let members: Vec<_> = model.channels["#c"]
        .members
        .iter()
        .map(|(n, m)| (n.clone(), m.op))
        .collect();
    assert_eq!(members, [("alice".into(), true), ("bob".into(), false)]);
    assert_eq!(c.model_ignored(), 0);

    let mut s = server.await.expect("server");
    c.close().await;
    // The server sees EOF.
    assert!(
        tokio::time::timeout(T, s.lines.next_line())
            .await
            .expect("eof in time")
            .expect("read")
            .is_none()
    );
}

#[tokio::test]
async fn cap_and_sasl_registration() {
    let (l, addr) = listener().await;
    let server = tokio::spawn(async move {
        let mut s = accept(&l).await;
        assert_eq!(s.recv().await, "CAP LS 302");
        assert_eq!(s.recv().await, "NICK alice");
        assert!(s.recv().await.starts_with("USER alice "));
        s.send(":srv CAP * LS * :message-tags server-time").await;
        s.send(":srv CAP * LS :sasl=PLAIN multi-prefix").await;
        assert_eq!(
            s.recv().await,
            "CAP REQ :message-tags server-time multi-prefix sasl"
        );
        s.send(":srv CAP * ACK :message-tags server-time multi-prefix sasl")
            .await;
        assert_eq!(s.recv().await, "AUTHENTICATE PLAIN");
        s.send("AUTHENTICATE +").await;
        assert_eq!(
            s.recv().await,
            format!("AUTHENTICATE {}", sasl_plain_payload("alice", "pw"))
        );
        s.send(":srv 903 * :SASL authentication successful").await;
        assert_eq!(s.recv().await, "CAP END");
        s.send(":srv 001 alice :Welcome").await;
        s
    });
    let c = IrcClient::connect(&addr, None, "alice")
        .await
        .expect("connect");
    let reg = c
        .register(&IrcConnectOpts::new("alice").sasl("alice", "pw"), T)
        .await
        .expect("register");
    assert_eq!(reg.sasl, Some(SaslOutcome::Success));
    assert_eq!(
        reg.caps.iter().map(String::as_str).collect::<Vec<_>>(),
        ["message-tags", "multi-prefix", "sasl", "server-time"]
    );
    drop(server.await.expect("server"));
}

#[test]
fn extra_caps_and_hydra_attach_widen_the_request() {
    let o = IrcConnectOpts::new("alice");
    assert_eq!(wanted_caps(&o), WANTED_CAPS);
    let o = IrcConnectOpts::new("alice")
        .sasl("alice", "pw")
        .extra_caps(&[HYDRA_CAP]);
    assert_eq!(
        wanted_caps(&o),
        [
            "message-tags",
            "server-time",
            "multi-prefix",
            "sasl",
            HYDRA_CAP,
            "echo-message"
        ]
    );
    let o = IrcConnectOpts::new("alice")
        .sasl("alice", "pw")
        .hydra_attach("5a1f", "0.9f2c");
    assert!(o.caps);
    assert_eq!(o.hydra_attach, Some(("5a1f".into(), "0.9f2c".into())));
    assert_eq!(o.from_ip, None);
    assert_eq!(
        o.clone().from_ip("192.0.2.7").from_ip.as_deref(),
        Some("192.0.2.7")
    );
    // The attach asks for the Hydra cap once, even when also named as an extra.
    let o = o.extra_caps(&[HYDRA_CAP]);
    assert_eq!(
        wanted_caps(&o),
        [
            "message-tags",
            "server-time",
            "multi-prefix",
            "sasl",
            HYDRA_CAP,
            "echo-message"
        ]
    );
}

#[tokio::test]
async fn hydra_attach_goes_between_sasl_and_cap_end() {
    let (l, addr) = listener().await;
    let server = tokio::spawn(async move {
        let mut s = accept(&l).await;
        for _ in 0..3 {
            s.recv().await;
        }
        s.send(":srv CAP * LS :sasl message-tags undernet.org/hydra")
            .await;
        assert_eq!(
            s.recv().await,
            "CAP REQ :message-tags sasl undernet.org/hydra"
        );
        s.send(":srv CAP * ACK :message-tags sasl undernet.org/hydra")
            .await;
        assert_eq!(s.recv().await, "AUTHENTICATE PLAIN");
        s.send("AUTHENTICATE +").await;
        s.recv().await;
        s.send(":srv 903 * :SASL authentication successful").await;
        assert_eq!(s.recv().await, "HYDRA ATTACH 5a1f 0.9f2c");
        assert_eq!(s.recv().await, "CAP END");
        s.send(":srv 001 alice :Welcome").await;
        s.send(":srv HYDRA STANDBY 0 2:1/17").await;
        s
    });
    let c = IrcClient::connect(&addr, None, "alice")
        .await
        .expect("connect");
    let reg = c
        .register(
            &IrcConnectOpts::new("alice")
                .sasl("alice", "pw")
                .hydra_attach("5a1f", "0.9f2c"),
            T,
        )
        .await
        .expect("register");
    assert!(reg.caps.contains(HYDRA_CAP));
    c.expect_command("HYDRA", T).await.expect("standby");
    drop(server.await.expect("server"));
}

#[tokio::test]
async fn failed_sasl_still_registers_and_reports_failure() {
    let (l, addr) = listener().await;
    let server = tokio::spawn(async move {
        let mut s = accept(&l).await;
        for _ in 0..3 {
            s.recv().await;
        }
        s.send(":srv CAP * LS :sasl").await;
        assert_eq!(s.recv().await, "CAP REQ :sasl");
        s.send(":srv CAP * ACK :sasl").await;
        assert_eq!(s.recv().await, "AUTHENTICATE PLAIN");
        s.send("AUTHENTICATE +").await;
        s.recv().await;
        s.send(":srv 904 * :SASL authentication failed").await;
        assert_eq!(s.recv().await, "CAP END");
        s.send(":srv 001 eve :Welcome").await;
        s
    });
    let c = IrcClient::connect(&addr, None, "eve")
        .await
        .expect("connect");
    let reg = c
        .register(&IrcConnectOpts::new("eve").sasl("alice", "wrong"), T)
        .await
        .expect("register");
    assert_eq!(reg.sasl, Some(SaslOutcome::Failure));
    drop(server.await.expect("server"));
}

#[tokio::test]
async fn nick_in_use_fails_registration() {
    let (l, addr) = listener().await;
    let server = tokio::spawn(async move {
        let mut s = accept(&l).await;
        s.recv().await;
        s.recv().await;
        s.send(":srv 433 * bob :Nickname is already in use.").await;
        s
    });
    let c = IrcClient::connect(&addr, None, "bob")
        .await
        .expect("connect");
    let err = c
        .register(&IrcConnectOpts::new("bob"), T)
        .await
        .expect_err("433");
    assert!(format!("{err:#}").contains("433"), "{err:#}");
    drop(server.await.expect("server"));
}

#[tokio::test]
async fn closed_connection_fails_expect_and_registration() {
    let (l, addr) = listener().await;
    let server = tokio::spawn(async move {
        let (tcp, _) = l.accept().await.expect("accept");
        drop(tcp);
    });
    let c = IrcClient::connect(&addr, None, "bob")
        .await
        .expect("connect");
    server.await.expect("server");
    let err = c
        .register(&IrcConnectOpts::new("bob"), T)
        .await
        .expect_err("closed");
    assert!(format!("{err:#}").contains("closed"), "{err:#}");
    assert!(c.is_closed());
    assert_eq!(c.closed_reason().as_deref(), Some("connection closed"));
    assert!(!c.received_any());
}

#[tokio::test]
async fn expect_times_out_with_the_lines_seen() {
    let (l, addr) = listener().await;
    let server = tokio::spawn(async move {
        let mut s = accept(&l).await;
        s.send(":srv NOTICE * :hello").await;
        s
    });
    let c = IrcClient::connect(&addr, None, "x").await.expect("connect");
    let err = c
        .expect_command("001", Duration::from_millis(200))
        .await
        .expect_err("timeout");
    assert!(format!("{err:#}").contains("hello"), "{err:#}");
    // A matched line is not matched again.
    c.expect_command("NOTICE", T).await.expect("notice");
    assert!(
        c.expect_command("NOTICE", Duration::from_millis(100))
            .await
            .is_err()
    );
    drop(server.await.expect("server"));
}

#[tokio::test]
async fn overlong_partial_line_fails_the_client() {
    let (l, addr) = listener().await;
    let server = tokio::spawn(async move {
        let mut s = accept(&l).await;
        s.send(":srv NOTICE * :first").await;
        let junk = vec![b'x'; MAX_PARTIAL_LINE + 1];
        s.wr.write_all(&junk).await.expect("write");
        s
    });
    let c = IrcClient::connect(&addr, None, "x").await.expect("connect");
    let err = c.expect_command("001", T).await.expect_err("client failed");
    assert!(format!("{err:#}").contains("line too long"), "{err:#}");
    assert!(c.is_closed());
    assert!(
        c.closed_reason()
            .is_some_and(|r| r.contains("line too long")),
        "{:?}",
        c.closed_reason()
    );
    // Complete lines before the overlong one are kept.
    assert_eq!(c.transcript(), vec![":srv NOTICE * :first".to_string()]);
    drop(server.await.expect("server"));
}

#[test]
fn transcript_keeps_the_last_lines_and_cursors_follow() {
    let mut g = Inner::new("x");
    for i in 0..5 {
        g.push_line(format!("l{i}"), 3);
    }
    assert_eq!(g.lines, ["l2", "l3", "l4"]);
    // Cursors behind the dropped lines restart at the oldest kept line.
    assert_eq!(g.drained, 0);
    g.drained = 2;
    g.expect_from = 3;
    g.push_line("l5".into(), 3);
    assert_eq!(g.lines, ["l3", "l4", "l5"]);
    assert_eq!((g.drained, g.expect_from), (1, 2));
}

#[test]
fn send_refuses_line_breaks() {
    let rt = tokio::runtime::Runtime::new().expect("rt");
    rt.block_on(async {
        let (l, addr) = listener().await;
        let c = IrcClient::connect(&addr, None, "x").await.expect("connect");
        let _s = accept(&l).await;
        assert!(c.send("PRIVMSG #c :a\r\nQUIT").is_err());
    });
}

/// A TLS acceptor with a fresh self-signed certificate, speaking only `version`.
fn acceptor(version: &'static rustls::SupportedProtocolVersion) -> tokio_rustls::TlsAcceptor {
    use rustls::pki_types::PrivateKeyDer;
    use rustls::pki_types::pem::PemObject;
    let cert = crate::certs::generate_member_cert("hub1");
    let der = CertificateDer::from_pem_slice(cert.cert_pem.as_bytes()).expect("cert pem");
    let key = PrivateKeyDer::from_pem_slice(cert.key_pem.as_bytes()).expect("key pem");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[version])
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(vec![der], key)
        .expect("server config");
    tokio_rustls::TlsAcceptor::from(Arc::new(config))
}

#[tokio::test]
async fn tls_registration_with_each_version_and_any_certificate() {
    for (server_version, client_version, want) in [
        (
            &rustls::version::TLS12,
            TlsVersion::Any,
            rustls::ProtocolVersion::TLSv1_2,
        ),
        (
            &rustls::version::TLS13,
            TlsVersion::Any,
            rustls::ProtocolVersion::TLSv1_3,
        ),
        (
            &rustls::version::TLS12,
            TlsVersion::Tls12,
            rustls::ProtocolVersion::TLSv1_2,
        ),
        (
            &rustls::version::TLS13,
            TlsVersion::Tls13,
            rustls::ProtocolVersion::TLSv1_3,
        ),
    ] {
        let (l, addr) = listener().await;
        let acc = acceptor(server_version);
        let server = tokio::spawn(async move {
            let (tcp, _) = l.accept().await.expect("accept");
            let mut s = Fake::new(acc.accept(tcp).await.expect("tls accept"));
            assert_eq!(s.recv().await, "NICK t");
            s.recv().await;
            s.send(":srv 001 t :Welcome").await;
            s
        });
        let c = IrcClient::connect(&addr, Some(client_version), "t")
            .await
            .expect("connect");
        assert_eq!(c.tls_version(), Some(want));
        c.register(&IrcConnectOpts::new("t"), T)
            .await
            .expect("register");
        drop(server.await.expect("server"));
    }
}

#[tokio::test]
async fn tls13_only_client_fails_against_tls12_only_server() {
    let (l, addr) = listener().await;
    let acc = acceptor(&rustls::version::TLS12);
    let server = tokio::spawn(async move {
        let (tcp, _) = l.accept().await.expect("accept");
        acc.accept(tcp).await.is_err()
    });
    assert!(
        IrcClient::connect(&addr, Some(TlsVersion::Tls13), "t")
            .await
            .is_err()
    );
    assert!(server.await.expect("server"));
}

#[tokio::test]
async fn resume_goes_before_cap_end_and_registers_as_the_session() {
    let (l, addr) = listener().await;
    let server = tokio::spawn(async move {
        let mut s = accept(&l).await;
        for _ in 0..3 {
            s.recv().await;
        }
        s.send(":srv CAP * LS :message-tags undernet.org/resume")
            .await;
        assert_eq!(s.recv().await, "CAP REQ :message-tags undernet.org/resume");
        s.send(":srv CAP * ACK :message-tags undernet.org/resume")
            .await;
        s.send(":srv RESUME TOKEN newtoken").await;
        assert_eq!(s.recv().await, "RESUME oldtoken");
        assert_eq!(s.recv().await, "CAP END");
        s.send(":srv RESUME SUCCESS alice").await;
        s.send(":srv 001 alice :Welcome").await;
        s
    });
    let c = IrcClient::connect(&addr, None, "backup")
        .await
        .expect("connect");
    let reg = c
        .register(&IrcConnectOpts::new("backup").resume("oldtoken"), T)
        .await
        .expect("register");
    assert_eq!(reg.nick, "alice");
    assert!(reg.caps.contains(RESUME_CAP));
    let token = c
        .transcript()
        .iter()
        .find_map(|l| parse(l.as_bytes()).ok().and_then(|l| resume_token(&l)));
    assert_eq!(token.as_deref(), Some("newtoken"));
    drop(server.await.expect("server"));
}
