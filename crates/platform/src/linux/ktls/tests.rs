//! Linux kTLS tests: real loopback connections with a userspace rustls peer (or kTLS on both ends).
//!
//! Without kTLS (no `tls` module) every test is skipped with a message, unless `IRCU3_REQUIRE_KTLS=1`, which turns
//! the skip into a failure. The rekey tests also need kernel ≥ 6.14; below it they are skipped unless
//! `IRCU3_REQUIRE_KTLS_REKEY=1`.

use std::os::fd::AsFd;
use std::os::unix::net::UnixStream as StdUnixStream;
use std::time::Duration;

use rustls::SupportedCipherSuite;
use rustls::crypto::aws_lc_rs::cipher_suite as cs;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::*;
use crate::secrets::tests::test_configs;

const WAIT: Duration = Duration::from_secs(10);

type Peer = tokio_rustls::client::TlsStream<TcpStream>;

/// kTLS works here; otherwise skip (or fail with `IRCU3_REQUIRE_KTLS=1`).
fn ktls_or_skip(test: &str) -> bool {
    let caps = caps();
    if caps.ktls {
        return true;
    }
    if std::env::var("IRCU3_REQUIRE_KTLS").as_deref() == Ok("1") {
        panic!(
            "{test}: kTLS required (IRCU3_REQUIRE_KTLS=1) but unavailable: {}",
            caps.summary()
        );
    }
    eprintln!("SKIP {test}: kTLS unavailable: {}", caps.summary());
    false
}

/// The kernel can rekey; otherwise skip (or fail with `IRCU3_REQUIRE_KTLS_REKEY=1`).
fn rekey_or_skip(test: &str) -> bool {
    if !ktls_or_skip(test) {
        return false;
    }
    let caps = caps();
    if caps.rekey {
        return true;
    }
    if std::env::var("IRCU3_REQUIRE_KTLS_REKEY").as_deref() == Ok("1") {
        panic!(
            "{test}: kTLS rekey required (IRCU3_REQUIRE_KTLS_REKEY=1) but unavailable: {}",
            caps.summary()
        );
    }
    eprintln!(
        "SKIP {test}: kTLS rekey needs Linux >= {REKEY_MIN_KERNEL}: {}",
        caps.summary()
    );
    false
}

/// A kTLS server and a userspace rustls client, handshaken over loopback.
async fn ktls_server_rustls_client(
    versions: &[&'static rustls::SupportedProtocolVersion],
    suites: &[SupportedCipherSuite],
) -> (Handshaken, Peer) {
    let (server, client) = test_configs(versions, suites);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let accept = async {
        let (tcp, _) = listener.accept().await.expect("accept");
        accept_ktls(&server, tcp).await.expect("kTLS accept")
    };
    let connect = async {
        let tcp = TcpStream::connect(addr).await.expect("connect");
        tokio_rustls::TlsConnector::from(client)
            .connect(ServerName::try_from("localhost").expect("name"), tcp)
            .await
            .expect("client handshake")
    };
    tokio::time::timeout(WAIT, async { tokio::join!(accept, connect) })
        .await
        .expect("handshake hung")
}

/// Sends `line` from `a`, reads it at `b`, sends it back and reads it at `a`.
async fn echo<A, B>(a: &mut A, b: &mut B, line: &str)
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let run = async {
        a.write_all(line.as_bytes()).await.expect("write a");
        a.flush().await.expect("flush a");
        let mut got = vec![0u8; line.len()];
        b.read_exact(&mut got).await.expect("read b");
        assert_eq!(got, line.as_bytes());
        b.write_all(&got).await.expect("write b");
        b.flush().await.expect("flush b");
        let mut back = vec![0u8; line.len()];
        a.read_exact(&mut back).await.expect("read a");
        assert_eq!(back, line.as_bytes());
    };
    tokio::time::timeout(WAIT, run).await.expect("echo hung");
}

#[tokio::test]
async fn tls13_install_echo_and_fd_handover() {
    if !ktls_or_skip("tls13_install_echo_and_fd_handover") {
        return;
    }
    for suite in [
        cs::TLS13_AES_128_GCM_SHA256,
        cs::TLS13_AES_256_GCM_SHA384,
        cs::TLS13_CHACHA20_POLY1305_SHA256,
    ] {
        let before = crate::stats();
        let (server, mut peer) =
            ktls_server_rustls_client(&[&rustls::version::TLS13], &[suite]).await;
        assert_eq!(server.version, ProtocolVersion::TLSv1_3);
        assert_eq!(server.suite, suite.suite());
        assert!(crate::stats().installed > before.installed);
        let mut stream = server.stream;
        assert_eq!(tcp_ulp(stream.get_ref().as_raw_fd()).expect("ulp"), "tls");
        assert!(stream.secrets().is_tls13());
        for i in 0..5 {
            echo(&mut peer, &mut stream, &format!("{suite:?} line {i}\n")).await;
            echo(&mut stream, &mut peer, &format!("{suite:?} back {i}\n")).await;
        }
        // Hand the descriptor over a socketpair, as to the next process.
        let secrets = stream.secrets().clone();
        let (fd, handoff) = stream.into_parts().expect("into_parts");
        let (a, b) = StdUnixStream::pair().expect("socketpair");
        crate::send_fds(&a, &[fd.as_fd()]).expect("send");
        drop(fd);
        let mut got = crate::recv_fds(&b, 1).expect("recv");
        let mut adopted = KtlsStream::from_parts(got.remove(0), handoff).expect("from_parts");
        assert_eq!(adopted.secrets(), &secrets);
        for i in 0..5 {
            echo(&mut peer, &mut adopted, &format!("after handover {i}\n")).await;
            echo(
                &mut adopted,
                &mut peer,
                &format!("after handover back {i}\n"),
            )
            .await;
        }
    }
}

#[tokio::test]
async fn ktls_on_both_ends() {
    if !ktls_or_skip("ktls_on_both_ends") {
        return;
    }
    let (server, client) = test_configs(
        &[&rustls::version::TLS13],
        &[cs::TLS13_CHACHA20_POLY1305_SHA256],
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (a, b) = tokio::join!(
        async {
            let (tcp, _) = listener.accept().await.expect("accept");
            accept_ktls(&server, tcp).await.expect("server")
        },
        async {
            let tcp = TcpStream::connect(addr).await.expect("connect");
            connect_ktls(
                &client,
                ServerName::try_from("localhost").expect("name"),
                tcp,
            )
            .await
            .expect("client")
        }
    );
    assert!(b.peer_certificates.as_ref().is_some_and(|c| c.len() == 1));
    assert!(
        a.peer_certificates.is_none(),
        "no client certificate was asked for"
    );
    let (mut a, mut b) = (a.stream, b.stream);
    // Our sending secret is the peer's receiving one.
    let (sa, sb) = (a.secrets().clone(), b.secrets().clone());
    let ((a_tx, a_rx), (b_tx, b_rx)) =
        (sa.current_keys().expect("a"), sb.current_keys().expect("b"));
    assert_eq!((&a_tx.key, a_tx.iv), (&b_rx.key, b_rx.iv));
    assert_eq!((&a_rx.key, a_rx.iv), (&b_tx.key, b_tx.iv));
    // More than one record each way, through small and large reads.
    let big: String = (0..40_000)
        .map(|i| char::from(b'a' + (i % 26) as u8))
        .collect();
    echo(&mut a, &mut b, &format!("{big}\n")).await;
    echo(&mut b, &mut a, "x\n").await;
}

#[tokio::test]
async fn tls12_install_and_echo() {
    if !ktls_or_skip("tls12_install_and_echo") {
        return;
    }
    for suite in [
        cs::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        cs::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        cs::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    ] {
        let (server, mut peer) =
            ktls_server_rustls_client(&[&rustls::version::TLS12], &[suite]).await;
        assert_eq!(server.version, ProtocolVersion::TLSv1_2);
        let mut stream = server.stream;
        assert!(!stream.secrets().is_tls13());
        for i in 0..3 {
            echo(&mut peer, &mut stream, &format!("{suite:?} {i}\n")).await;
        }
    }
}

#[tokio::test]
async fn close_notify_both_ways() {
    if !ktls_or_skip("close_notify_both_ways") {
        return;
    }
    // We close: the rustls peer sees a clean end of stream (not an unexpected EOF).
    let (server, mut peer) = ktls_server_rustls_client(&[&rustls::version::TLS13], &[]).await;
    let mut stream = server.stream;
    echo(&mut peer, &mut stream, "hello\n").await;
    stream.write_all(b"bye\n").await.expect("write");
    stream.shutdown().await.expect("shutdown");
    let mut rest = Vec::new();
    tokio::time::timeout(WAIT, peer.read_to_end(&mut rest))
        .await
        .expect("hung")
        .expect("clean close_notify");
    assert_eq!(rest, b"bye\n");

    // The peer closes: we read end of stream.
    let (server, mut peer) = ktls_server_rustls_client(&[&rustls::version::TLS13], &[]).await;
    let mut stream = server.stream;
    peer.write_all(b"last\n").await.expect("write");
    peer.shutdown().await.expect("peer close_notify");
    let mut rest = Vec::new();
    tokio::time::timeout(WAIT, stream.read_to_end(&mut rest))
        .await
        .expect("hung")
        .expect("end of stream");
    assert_eq!(rest, b"last\n");
}

#[tokio::test]
async fn end_of_stream_and_fatal_alerts() {
    if !ktls_or_skip("end_of_stream_and_fatal_alerts") {
        return;
    }
    // The peer vanishes without close_notify: plain end of stream.
    let (server, peer) = ktls_server_rustls_client(&[&rustls::version::TLS13], &[]).await;
    let mut stream = server.stream;
    drop(peer);
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(WAIT, stream.read(&mut buf))
        .await
        .expect("hung")
        .expect("eof");
    assert_eq!(n, 0);

    // A kTLS peer sends a fatal alert (handshake_failure, 40): the connection ends with it.
    let (server, client) = test_configs(&[&rustls::version::TLS13], &[]);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (a, b) = tokio::join!(
        async {
            let (tcp, _) = listener.accept().await.expect("accept");
            accept_ktls(&server, tcp).await.expect("server")
        },
        async {
            let tcp = TcpStream::connect(addr).await.expect("connect");
            connect_ktls(
                &client,
                ServerName::try_from("localhost").expect("name"),
                tcp,
            )
            .await
            .expect("client")
        }
    );
    let (mut a, b) = (a.stream, b.stream);
    send_record(b.get_ref().as_raw_fd(), CONTENT_ALERT, &[2, 40]).expect("send alert");
    let err = tokio::time::timeout(WAIT, a.read(&mut buf))
        .await
        .expect("hung")
        .expect_err("alert");
    assert_eq!(KtlsClosed::of(&err), Some(&KtlsClosed::Alert(40)), "{err}");
    assert!(
        a.write_all(b"x").await.is_err(),
        "writes fail after a fatal alert too"
    );
}

/// The peer (rustls) sends a KeyUpdate asking for ours, then more data.
async fn peer_key_update(peer: &mut Peer) {
    peer.get_mut().1.refresh_traffic_keys().expect("refresh");
    peer.flush().await.expect("flush KeyUpdate");
}

#[tokio::test]
async fn key_update_is_followed_on_new_kernels() {
    if !rekey_or_skip("key_update_is_followed_on_new_kernels") {
        return;
    }
    for suite in [
        cs::TLS13_AES_128_GCM_SHA256,
        cs::TLS13_CHACHA20_POLY1305_SHA256,
    ] {
        let before = crate::stats();
        let (server, mut peer) =
            ktls_server_rustls_client(&[&rustls::version::TLS13], &[suite]).await;
        let mut stream = server.stream;
        echo(&mut peer, &mut stream, "before\n").await;
        for round in 0..3 {
            peer_key_update(&mut peer).await;
            echo(&mut peer, &mut stream, &format!("after update {round}\n")).await;
            echo(&mut stream, &mut peer, &format!("and back {round}\n")).await;
        }
        assert_eq!(stream.secrets().generations(), (3, 3));
        let after = crate::stats();
        assert!(after.rx_rekeyed >= before.rx_rekeyed + 3);
        assert!(after.tx_rekeyed >= before.tx_rekeyed + 3);
    }
}

#[tokio::test]
async fn key_update_closes_cleanly_without_rekey() {
    if !ktls_or_skip("key_update_closes_cleanly_without_rekey") {
        return;
    }
    let (server, mut peer) = ktls_server_rustls_client(&[&rustls::version::TLS13], &[]).await;
    let mut stream = server.stream;
    // What a kernel < 6.14 gets (forced off on newer kernels).
    stream.set_rekey(false);
    echo(&mut peer, &mut stream, "before\n").await;
    let before = crate::stats();
    peer_key_update(&mut peer).await;
    peer.write_all(b"under the new key\n").await.expect("write");
    peer.flush().await.expect("flush");
    let mut buf = [0u8; 64];
    let err = tokio::time::timeout(WAIT, stream.read(&mut buf))
        .await
        .expect("hung")
        .expect_err("closed on KeyUpdate");
    assert_eq!(KtlsClosed::of(&err), Some(&KtlsClosed::KeyUpdate), "{err}");
    assert_eq!(err.to_string(), "TLS key update not supported");
    assert!(crate::stats().keyupdate_closed > before.keyupdate_closed);
    // Every later read fails the same way; the peer got a close_notify.
    let again = stream.read(&mut buf).await.expect_err("still closed");
    assert_eq!(KtlsClosed::of(&again), Some(&KtlsClosed::KeyUpdate));
    drop(stream);
    let mut rest = Vec::new();
    tokio::time::timeout(WAIT, peer.read_to_end(&mut rest))
        .await
        .expect("hung")
        .expect("clean close_notify");
    assert!(rest.is_empty());
}

/// Runs in a child process ([`secrets_survive_a_handover_to_another_process`]): takes a kTLS connection from the
/// socket at fd 3 and echoes lines until the peer closes.
#[test]
#[ignore = "helper: run by secrets_survive_a_handover_to_another_process"]
fn handover_child() {
    use std::io::Read;
    use std::os::fd::{FromRawFd, OwnedFd};
    if std::env::var_os("IRCU3_KTLS_CHILD").is_none() {
        return;
    }
    // SAFETY: the parent put the handover socket at descriptor 3 for us alone.
    let sock = StdUnixStream::from(unsafe { OwnedFd::from_raw_fd(3) });
    let mut fds = crate::recv_fds(&sock, 1).expect("child recv fd");
    let mut len = [0u8; 4];
    (&sock).read_exact(&mut len).expect("blob length");
    let mut blob = vec![0u8; u32::from_be_bytes(len) as usize];
    (&sock).read_exact(&mut blob).expect("blob");
    let handoff: KtlsHandoff = rmp_serde::from_slice(&blob).expect("decode handoff");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(async {
        let mut stream = KtlsStream::from_parts(fds.remove(0), handoff).expect("from_parts");
        let mut buf = vec![0u8; 4096];
        loop {
            let n = stream.read(&mut buf).await.expect("child read");
            if n == 0 {
                break;
            }
            stream.write_all(&buf[..n]).await.expect("child write");
        }
        let (tx, rx) = stream.secrets().generations();
        println!("CHILD generations {tx} {rx}");
        stream.shutdown().await.expect("child close_notify");
    });
}

#[tokio::test]
async fn secrets_survive_a_handover_to_another_process() {
    if !ktls_or_skip("secrets_survive_a_handover_to_another_process") {
        return;
    }
    let rekey = caps().rekey;
    if !rekey {
        eprintln!(
            "NOTE secrets_survive_a_handover_to_another_process: kernel < {REKEY_MIN_KERNEL}, the KeyUpdate after \
             the handover is skipped ({})",
            caps().summary()
        );
        if std::env::var("IRCU3_REQUIRE_KTLS_REKEY").as_deref() == Ok("1") {
            panic!(
                "kTLS rekey required (IRCU3_REQUIRE_KTLS_REKEY=1): {}",
                caps().summary()
            );
        }
    }
    let (server, mut peer) = ktls_server_rustls_client(
        &[&rustls::version::TLS13],
        &[cs::TLS13_CHACHA20_POLY1305_SHA256],
    )
    .await;
    let mut stream = server.stream;
    echo(&mut peer, &mut stream, "in the parent\n").await;
    let (fd, handoff) = stream.into_parts().expect("into_parts");
    let blob = rmp_serde::to_vec_named(&handoff).expect("encode handoff");
    let back: KtlsHandoff = rmp_serde::from_slice(&blob).expect("decode");
    assert_eq!(back, handoff, "secrets survive serialisation");

    let (ours, theirs) = StdUnixStream::pair().expect("socketpair");
    let mut cmd = std::process::Command::new(std::env::current_exe().expect("exe"));
    cmd.args(["handover_child", "--ignored", "--nocapture"])
        .env("IRCU3_KTLS_CHILD", "1")
        .stdout(std::process::Stdio::piped());
    let child = crate::spawn_with_fd(&mut cmd, theirs.as_fd(), 3).expect("spawn child");
    drop(theirs);
    crate::send_fds(&ours, &[fd.as_fd()]).expect("send fd");
    drop(fd);
    {
        use std::io::Write;
        let mut w = &ours;
        w.write_all(&u32::try_from(blob.len()).expect("len").to_be_bytes())
            .expect("send length");
        w.write_all(&blob).expect("send blob");
    }
    for i in 0..3 {
        let line = format!("child line {i}\n");
        peer.write_all(line.as_bytes()).await.expect("write");
        peer.flush().await.expect("flush");
        let mut got = vec![0u8; line.len()];
        tokio::time::timeout(WAIT, peer.read_exact(&mut got))
            .await
            .expect("child echo hung")
            .expect("child echo");
        assert_eq!(got, line.as_bytes());
    }
    let expected = if rekey {
        peer_key_update(&mut peer).await;
        let line = "after a KeyUpdate in the child\n";
        peer.write_all(line.as_bytes()).await.expect("write");
        peer.flush().await.expect("flush");
        let mut got = vec![0u8; line.len()];
        tokio::time::timeout(WAIT, peer.read_exact(&mut got))
            .await
            .expect("child echo hung")
            .expect("child echo after KeyUpdate");
        assert_eq!(got, line.as_bytes());
        "CHILD generations 1 1"
    } else {
        "CHILD generations 0 0"
    };
    peer.shutdown().await.expect("close_notify");
    let mut rest = Vec::new();
    tokio::time::timeout(WAIT, peer.read_to_end(&mut rest))
        .await
        .expect("hung")
        .expect("child closed cleanly");
    let out = tokio::task::spawn_blocking(move || child.wait_with_output())
        .await
        .expect("join")
        .expect("child output");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "child failed: {stdout}");
    assert!(stdout.contains(expected), "{stdout}");
}
