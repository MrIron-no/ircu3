use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::*;

const WAIT: Duration = Duration::from_secs(5);

/// `dialer` connects to `acceptor` over loopback, each pinning the certificate pin given.
async fn handshake(
    dialer: &P10Tls,
    dial_pin: &str,
    acceptor: &P10Tls,
    accept_pin: &str,
) -> (io::Result<Pinned>, io::Result<Pinned>) {
    let (dial, accept) = ([dial_pin.to_string()], [accept_pin.to_string()]);
    let pins = |certs| LinkPins {
        cert_sha256: certs,
        key_sha256: &[],
    };
    handshake_pins(dialer, pins(&dial), acceptor, pins(&accept)).await
}

/// `dialer` connects to `acceptor` over loopback, each pinning the pins given.
async fn handshake_pins(
    dialer: &P10Tls,
    dial_pins: LinkPins<'_>,
    acceptor: &P10Tls,
    accept_pins: LinkPins<'_>,
) -> (io::Result<Pinned>, io::Result<Pinned>) {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = l.local_addr().expect("addr");
    let both = async {
        let tcp = TcpStream::connect(addr).await.expect("connect");
        tokio::join!(dialer.connect("hub.p10.example", &dial_pins, tcp), async {
            let (tcp, _) = l.accept().await.expect("accept");
            acceptor.accept(&accept_pins, tcp).await
        })
    };
    tokio::time::timeout(WAIT, both)
        .await
        .expect("handshake hung")
}

#[tokio::test]
async fn both_ends_pin_each_other_and_carry_bytes() {
    let (us, our_pin) = test_identity("mesh.example");
    let (peer, peer_pin) = test_identity("hub.p10.example");
    let (dialled, accepted) = handshake(&us, &peer_pin, &peer, &our_pin).await;
    let (mut a, mut b) = (dialled.expect("dial"), accepted.expect("accept"));
    assert_eq!(a.cert_sha256, peer_pin);
    assert_eq!(b.cert_sha256, our_pin);
    a.stream.write_all(b"PASS :x\r\n").await.expect("write");
    let mut got = [0u8; 9];
    b.stream.read_exact(&mut got).await.expect("read");
    assert_eq!(&got, b"PASS :x\r\n");
}

#[tokio::test]
async fn a_wrong_pin_is_refused_either_way() {
    let (us, our_pin) = test_identity("mesh.example");
    let (peer, _) = test_identity("hub.p10.example");
    let (_, other_pin) = test_identity("other.example");
    // We dial a peer whose certificate is not the pinned one.
    let (dialled, _) = handshake(&us, &other_pin, &peer, &our_pin).await;
    assert!(dialled.is_err());
    // A peer connects with a certificate that is not the pinned one.
    let (_, accepted) = handshake(&peer, &our_pin, &us, &other_pin).await;
    assert!(accepted.is_err());
    // A malformed pin refuses before any handshake.
    let tcp_pin = "not hex";
    let (dialled, _) = handshake(&us, tcp_pin, &peer, &our_pin).await;
    assert!(dialled.is_err());
}

/// Key pins: a renewed certificate with the same key is accepted where a certificate pin would refuse it; with pins of
/// both kinds either matches, both ways; no pin at all refuses before any handshake.
#[tokio::test]
async fn key_pins_accept_a_renewal_and_either_kind_matches() {
    use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256};
    let (us, our_pin) = test_identity("mesh.example");
    let ours = [our_pin.clone()];
    let by_cert = LinkPins {
        cert_sha256: &ours,
        key_sha256: &[],
    };
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("keygen");
    let ((peer, peer_cert), peer_key) = test_identity_with_key("hub.p10.example", &key);
    let ((renewed, _), renewed_key) = test_identity_with_key("hub.p10.example", &key);
    assert_eq!(renewed_key, peer_key, "the same key");
    let keys = [peer_key.clone()];
    let by_key = LinkPins {
        cert_sha256: &[],
        key_sha256: &keys,
    };
    let (dialled, accepted) = handshake_pins(&us, by_key, &renewed, by_cert).await;
    assert!(
        dialled.is_ok() && accepted.is_ok(),
        "renewed certificate, same key"
    );
    let (dialled, _) = handshake(&us, &peer_cert, &renewed, &our_pin).await;
    assert!(dialled.is_err(), "a certificate pin names one certificate");

    let ((other, other_cert), _) = test_identity_with_key(
        "hub.p10.example",
        &KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("keygen"),
    );
    let certs = [other_cert];
    let both = LinkPins {
        cert_sha256: &certs,
        key_sha256: &keys,
    };
    for p in [&peer, &other] {
        let (dialled, _) = handshake_pins(&us, both, p, by_cert).await;
        assert!(dialled.is_ok(), "dialled, matched by either kind");
        let (_, accepted) = handshake_pins(p, by_cert, &us, both).await;
        assert!(accepted.is_ok(), "accepted, matched by either kind");
    }
    let none = LinkPins {
        cert_sha256: &[],
        key_sha256: &[],
    };
    let (dialled, _) = handshake_pins(&us, none, &peer, by_cert).await;
    assert!(dialled.is_err());
}
