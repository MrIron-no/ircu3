//! Whole-runtime tests of per-node dialling (`[[peer]]`): a server dials exactly its peers, at the network config's
//! address or else its own, crossed dials keep one link, and `REHASH` (`Runtime::set_peers`) adds and removes peers.

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;

fn peer(name: &str, address: Option<SocketAddr>) -> Peer {
    Peer {
        name: name.into(),
        address: address.map(|a| a.to_string()),
    }
}

fn link_ups(h: &RuntimeHandle) -> u64 {
    h.link_counts().0
}

/// Links to `peer` in a snapshot.
fn links_to(snap: &NodeSnapshot, peer: u32) -> usize {
    snap.links
        .iter()
        .filter(|l| l.peer == ServerId(peer))
        .count()
}

/// The higher id dials when its `[[peer]]` says so; the lower id, with no peers, only accepts.
#[tokio::test]
async fn the_server_with_the_peer_dials_in_either_direction() {
    let ((l1, a1), (l2, a2)) = (loopback().await, loopback().await);
    let net = two_member_network(a1, a2);
    let r1 = start_peers(node_cfg("hub1", 1, &net), l1, vec![]);
    let r2 = start_peers(node_cfg("hub2", 2, &net), l2, vec![peer("hub1", None)]);
    eventually(&r1.handle(), "hub1-hub2", |s| established_with(s, 2)).await;
    for r in [r1, r2] {
        r.shutdown().await;
    }
}

/// No peers anywhere: nobody dials, so the configured link stays down.
#[tokio::test]
async fn no_peers_no_dials() {
    let ((l1, a1), (l2, a2)) = (loopback().await, loopback().await);
    let net = two_member_network(a1, a2);
    let r1 = start_peers(node_cfg("hub1", 1, &net), l1, vec![]);
    let r2 = start_peers(node_cfg("hub2", 2, &net), l2, vec![]);
    tokio::time::sleep(BACKOFF_MAX).await;
    assert_eq!(link_ups(&r1.handle()) + link_ups(&r2.handle()), 0);
    for r in [r1, r2] {
        r.shutdown().await;
    }
}

/// A network config without addresses: the dialling node's own `[[peer]] address` is used.
#[tokio::test]
async fn peer_address_is_used_when_the_network_has_none() {
    let ((l1, a1), (l2, _)) = (loopback().await, loopback().await);
    let mut net = two_member_network(a1, "127.0.0.1:9".parse().expect("addr"));
    for m in &mut net.members {
        m.address = None;
    }
    let r1 = start_peers(node_cfg("hub1", 1, &net), l1, vec![]);
    let r2 = start_peers(node_cfg("hub2", 2, &net), l2, vec![peer("hub1", Some(a1))]);
    eventually(&r1.handle(), "hub1-hub2", |s| established_with(s, 2)).await;
    for r in [r1, r2] {
        r.shutdown().await;
    }
}

/// The network config's address wins over the `[[peer]]` one: a wrong peer address does not matter.
#[tokio::test]
async fn network_address_wins_over_the_peer_address() {
    let ((l1, a1), (l2, a2)) = (loopback().await, loopback().await);
    let net = two_member_network(a1, a2);
    let nowhere: SocketAddr = "127.0.0.1:9".parse().expect("addr");
    let r1 = start_peers(
        node_cfg("hub1", 1, &net),
        l1,
        vec![peer("hub2", Some(nowhere))],
    );
    let r2 = start_peers(node_cfg("hub2", 2, &net), l2, vec![]);
    eventually(&r1.handle(), "hub1-hub2", |s| established_with(s, 2)).await;
    for r in [r1, r2] {
        r.shutdown().await;
    }
}

/// Both ends list each other: they settle on one link (the one the lower id dialled) and stop dialling.
#[tokio::test]
async fn crossed_dials_settle_on_one_link() {
    let ((l1, a1), (l2, a2)) = (loopback().await, loopback().await);
    let net = two_member_network(a1, a2);
    let r1 = start_peers(node_cfg("hub1", 1, &net), l1, vec![peer("hub2", None)]);
    let r2 = start_peers(node_cfg("hub2", 2, &net), l2, vec![peer("hub1", None)]);
    let (h1, h2) = (r1.handle(), r2.handle());
    eventually(&h1, "hub1-hub2", |s| established_with(s, 2)).await;
    eventually(&h2, "hub2-hub1", |s| established_with(s, 1)).await;
    // Past a redial and a linked re-check: still one link each, and no new connections.
    tokio::time::sleep(BACKOFF_MAX).await;
    let ups = (link_ups(&h1), link_ups(&h2));
    tokio::time::sleep(BACKOFF_MAX + Duration::from_millis(500)).await;
    assert_eq!((link_ups(&h1), link_ups(&h2)), ups, "dials kept coming");
    let (s1, s2) = (
        h1.snapshot().await.expect("snap"),
        h2.snapshot().await.expect("snap"),
    );
    assert_eq!(
        (links_to(&s1, 2), links_to(&s2, 1)),
        (1, 1),
        "{s1:?} {s2:?}"
    );
    assert!(established_with(&s1, 2) && established_with(&s2, 1));
    for r in [r1, r2] {
        r.shutdown().await;
    }
}

/// Reads `s` until EOF (or an error) within [`WAIT`]; the bytes read before it.
async fn until_closed(s: &mut TcpStream) -> usize {
    let mut total = 0;
    let mut buf = [0u8; 4096];
    loop {
        match within(WAIT, s.read(&mut buf))
            .await
            .expect("connection not closed")
        {
            Ok(0) | Err(_) => return total,
            Ok(n) => total += n,
        }
    }
}

/// A raw connection posing as member `id` (the `PlainTcp` preamble) to `addr`.
async fn pose_as(id: u32, addr: SocketAddr) -> TcpStream {
    let mut s = TcpStream::connect(addr).await.expect("connect");
    s.write_all(&id.to_be_bytes()).await.expect("preamble");
    s
}

/// Crossed dials, deterministically: each end keeps the link the lower id dialled. hub1 (the lower id) refuses
/// hub2's dial while its own is up; hub2 closes its own dial ("duplicate link") once hub1's arrives.
#[tokio::test]
async fn crossed_dials_keep_the_lower_ids_dial() {
    // hub1 dialled "hub2" (a stand-in listener); hub2's crossing dial is refused before the node sees it.
    let ((l1, a1), (fake2, f2)) = (loopback().await, loopback().await);
    let net = two_member_network(a1, f2);
    let r1 = start_peers(node_cfg("hub1", 1, &net), l1, vec![peer("hub2", None)]);
    let h1 = r1.handle();
    let (_dialled, _) = within(WAIT, fake2.accept())
        .await
        .expect("hub1 dials")
        .expect("accept");
    eventually(&h1, "hub1's dial is up", |s| links_to(s, 2) == 1).await;
    let mut crossing = pose_as(2, a1).await;
    assert_eq!(
        until_closed(&mut crossing).await,
        0,
        "the crossing dial got data"
    );
    assert_eq!(link_ups(&h1), 1);
    assert_eq!(links_to(&h1.snapshot().await.expect("snap"), 2), 1);
    r1.shutdown().await;

    // hub2 dialled "hub1"; hub1's crossing dial replaces it.
    let ((fake1, f1), (l2, a2)) = (loopback().await, loopback().await);
    let net = two_member_network(f1, a2);
    let r2 = start_peers(node_cfg("hub2", 2, &net), l2, vec![peer("hub1", None)]);
    let h2 = r2.handle();
    let (mut dialled, _) = within(WAIT, fake1.accept())
        .await
        .expect("hub2 dials")
        .expect("accept");
    eventually(&h2, "hub2's dial is up", |s| links_to(s, 1) == 1).await;
    let mut crossing = pose_as(1, a2).await;
    until_closed(&mut dialled).await;
    let mut hello = [0u8; 1];
    let n = within(WAIT, crossing.read(&mut hello))
        .await
        .expect("hub2 speaks on the kept link")
        .expect("read");
    assert_eq!(n, 1, "the crossing dial was kept");
    eventually(&h2, "one link to hub1", |s| links_to(s, 1) == 1).await;
    // hub2 does not redial: hub1 is linked.
    tokio::time::sleep(BACKOFF_MAX + Duration::from_millis(500)).await;
    assert_eq!(link_ups(&h2), 2);
    r2.shutdown().await;
}

/// REHASH: a peer added is dialled at once; a peer removed keeps its link until it drops, and is not redialled.
#[tokio::test]
async fn rehash_adds_and_removes_peers() {
    let ((l1, a1), (l2, a2)) = (loopback().await, loopback().await);
    let net = two_member_network(a1, a2);
    let r1 = start_peers(node_cfg("hub1", 1, &net), l1, vec![]);
    let r2 = start_peers(node_cfg("hub2", 2, &net), l2, vec![]);
    let h1 = r1.handle();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(link_ups(&h1), 0);

    r1.set_peers(vec![peer("hub2", None)]);
    eventually(&h1, "hub1 dialled hub2", |s| established_with(s, 2)).await;

    // Removed: the link stays up.
    r1.set_peers(vec![]);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(established_with(&h1.snapshot().await.expect("snap"), 2));

    // Once it drops (hub2 restarts), hub1 does not dial again.
    r2.shutdown().await;
    eventually(&h1, "link to hub2 gone", |s| links_to(s, 2) == 0).await;
    let l2 = TcpListener::bind(a2).await.expect("rebind");
    let r2 = start_peers(node_cfg("hub2", 2, &net), l2, vec![]);
    let ups = link_ups(&h1);
    tokio::time::sleep(BACKOFF_MAX + Duration::from_millis(500)).await;
    assert_eq!(link_ups(&h1), ups, "hub1 redialled a removed peer");
    for r in [r1, r2] {
        r.shutdown().await;
    }
}
