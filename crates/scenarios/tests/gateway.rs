//! The P10 gateway in Docker with a scripted P10 server (`ircu3_harness::p10_peer`) instead of GNUWorld: the
//! `gateway` topology (quick plus `gw1` and `gw2`, gateway members linked to every hub, running `ircu3-gateway`), the
//! signed config naming `gw1` the gateway, and the peer linking to `gw1`'s published `p10_listen` port as GNUWorld
//! does. It checks the burst both ways, the flat tree the P10 side sees (every member that carries users a server of
//! its own under the gateway's, numeric `p10.numeric + id`, and the Hydra server at `+ 1023`), a message from a mesh
//! client to a P10 user, the stage-2 netsplit of a leaf as one `SQUIT` and its netjoin at the heal, and a handoff to
//! `gw2` (a new signed config) that keeps the mesh users' numnicks.
//!
//! Docker only: without `IRCU3_DOCKER=1` it prints a SKIP line. The image (`IRCU3_IMAGE`) must have `ircu3-gateway`
//! (`just docker-build`). Run: `IRCU3_DOCKER=1 cargo nextest run -p ircu3-scenarios --test gateway`.

use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use ircu3_harness::p10_peer::{P10Peer, command, server_intro};
use ircu3_harness::topology::{P10_NAME, P10_NUMERIC, P10_PORT};
use ircu3_harness::{DockerBackend, InjectResult, IrcConnectOpts, Network, Topology};
use ircu3_scenarios::{GATEWAY_PASSWORD, GATEWAY_PEER, TopologyKind};

/// The scripted peer's numeric (`Az`, 51: GNUWorld's usual one).
const PEER_NUMERIC: &str = "Az";
const READY: Duration = Duration::from_secs(120);
/// How long the gateway may take to accept the link: the hub lease must hold for `p10_lease_stable_secs` (15 s)
/// after start, and a handoff waits for the old gateway to report the move.
const LINKED: Duration = Duration::from_secs(120);
const LINE: Duration = Duration::from_secs(30);
/// A heal can wait for the link damping hold (up to twice `ping_freq`).
const HEAL: Duration = Duration::from_secs(240);

/// ircu2's base64 server numeric (`inttobase64`, 2 characters).
fn yy(n: u32) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789[]";
    let hi = usize::try_from(n / 64).unwrap_or(0) % 64;
    let lo = usize::try_from(n % 64).unwrap_or(0);
    format!("{}{}", ALPHABET[hi] as char, ALPHABET[lo] as char)
}

fn topology() -> Topology {
    TopologyKind::Gateway.topology()
}

#[test]
fn a_p10_peer_sees_a_flat_tree_a_split_and_a_handoff() {
    let name = "a_p10_peer_sees_a_flat_tree_a_split_and_a_handoff";
    if std::env::var("IRCU3_DOCKER").ok().as_deref() != Some("1") {
        eprintln!("SKIP {name}: IRCU3_DOCKER is not 1");
        return;
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let mut net = DockerBackend::new().unwrap_or_else(|e| panic!("{name}: docker backend: {e:#}"));
    let run = net.run_id().to_string();
    let outcome = rt.block_on(scenario(&mut net));
    let teardown = rt.block_on(net.teardown());
    if let Err(e) = outcome {
        panic!("SCENARIO FAILURE scenario={name} backend=docker run_id={run}\n{e:#}");
    }
    teardown.unwrap_or_else(|e| panic!("{name}: teardown: {e:#}"));
}

/// Signs config `version` of every member with `gateway` the P10 gateway and proposes it until a hub takes it.
async fn sign(net: &mut DockerBackend, version: u64, gateway: &str) -> anyhow::Result<()> {
    let admin = net.network_admin()?;
    let members: Vec<String> = topology().members().into_iter().map(|m| m.name).collect();
    let mut config = admin.config(&members, version)?;
    config.p10.as_mut().context("[p10] table")?.gateway = gateway.to_string();
    let signed = admin.sign(config);
    let deadline = tokio::time::Instant::now() + LINE * 2;
    loop {
        match net.propose_network_config("hub1", signed.clone()).await? {
            InjectResult::Confirmed { .. } | InjectResult::Unconfirmed { .. } => return Ok(()),
            InjectResult::Refused { reason } if tokio::time::Instant::now() < deadline => {
                eprintln!("config {version} refused ({reason}), retrying");
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            InjectResult::Refused { reason } => bail!("config {version} refused: {reason}"),
        }
    }
}

/// Links the scripted peer to `gateway`, retrying while the gateway refuses (its link gate still closed).
async fn link(net: &DockerBackend, gateway: &str) -> anyhow::Result<P10Peer> {
    let cluster = net.cluster().context("cluster")?;
    let deadline = tokio::time::Instant::now() + LINKED;
    loop {
        let addr = cluster.p10_addr(gateway, P10_PORT).await?;
        let attempt = async {
            let mut peer =
                P10Peer::connect(&addr, GATEWAY_PEER, PEER_NUMERIC, GATEWAY_PASSWORD).await?;
            peer.until("the gateway's SERVER", Duration::from_secs(5), |l| {
                command(l) == Some("SERVER")
            })
            .await?;
            anyhow::Ok(peer)
        };
        match attempt.await {
            Ok(mut peer) => {
                // `until` consumed the SERVER line: `burst` starts from it again.
                peer.rewind();
                return Ok(peer);
            }
            Err(e) if tokio::time::Instant::now() < deadline => {
                eprintln!("{gateway} does not take the P10 link yet ({e:#}), retrying");
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            Err(e) => bail!("{gateway} never took the P10 link: {e:#}"),
        }
    }
}

/// The scripted services: X, as GNUWorld introduces it.
fn our_burst() -> Vec<String> {
    vec![format!(
        "{PEER_NUMERIC} N X 1 31337 cservice undernet.org +iodk AAAAAA {PEER_NUMERIC}AAA :For help type: /msg X help"
    )]
}

/// The numnick of `nick`'s `N` line in `lines`.
fn numnick_of(lines: &[String], nick: &str) -> Option<String> {
    lines
        .iter()
        .find(|l| l.split(' ').nth(2) == Some(nick) && command(l) == Some("N"))
        .and_then(|l| l.split(" :").next())
        .and_then(|head| head.split(' ').next_back())
        .map(str::to_string)
}

/// Checks the gateway's burst: the gateway's own `SERVER`, then exactly the member servers and the Hydra server,
/// each directly under the gateway, and `nick` introduced from its member's server.
fn check_tree(burst: &[String], alice_home: &str) -> anyhow::Result<()> {
    let ours = yy(u32::from(P10_NUMERIC));
    let intros: Vec<_> = burst.iter().filter_map(|l| server_intro(l)).collect();
    let first = intros.first().context("no SERVER line")?;
    ensure!(
        first.uplink.is_none() && first.name == P10_NAME && first.numeric == ours,
        "the gateway's SERVER: {first:?}"
    );
    let mut want: BTreeMap<String, String> = topology()
        .members()
        .into_iter()
        .filter(|m| !topology().is_gateway(&m.name))
        .map(|m| {
            (
                format!("{}.testnet", m.name),
                yy(u32::from(P10_NUMERIC) + m.id),
            )
        })
        .collect();
    want.insert(
        format!("hydra.{P10_NAME}"),
        yy(u32::from(P10_NUMERIC) + 1023),
    );
    let got: BTreeMap<String, String> = intros[1..]
        .iter()
        .map(|s| (s.name.clone(), s.numeric.clone()))
        .collect();
    ensure!(got == want, "servers {got:?}, expected {want:?}");
    for s in &intros[1..] {
        ensure!(
            s.uplink.as_deref() == Some(ours.as_str()) && s.hops == 2,
            "{} is not directly under the gateway: {s:?}",
            s.name
        );
    }
    let alice = burst
        .iter()
        .find(|l| l.split(' ').nth(2) == Some("alice") && command(l) == Some("N"))
        .context("alice is not introduced")?;
    ensure!(
        alice.starts_with(&format!("{alice_home} N alice ")),
        "alice not from her member's server {alice_home}: {alice}"
    );
    Ok(())
}

async fn scenario(net: &mut DockerBackend) -> anyhow::Result<()> {
    let t = topology();
    net.start(&t, BTreeMap::new()).await.context("start")?;
    let nodes = net.nodes();
    for node in &nodes {
        net.wait_ready(node, READY).await?;
    }
    sign(net, 1, "gw1").await?;
    let alice = net
        .irc_connect("hub1", IrcConnectOpts::new("alice"))
        .await
        .context("alice registers on hub1")?;
    let hub1 = t
        .members()
        .into_iter()
        .find(|m| m.name == "hub1")
        .context("hub1")?;
    let alice_home = yy(u32::from(P10_NUMERIC) + hub1.id);

    // Burst both ways and the flat tree.
    let mut peer = link(net, "gw1").await?;
    let burst = peer.burst(&our_burst(), LINE).await?;
    check_tree(&burst, &alice_home)?;
    let numnick = numnick_of(&burst, "alice").context("alice's numnick")?;
    eprintln!("gw1 burst: {} lines, alice is {numnick}", burst.len());
    let deadline = tokio::time::Instant::now() + LINE;
    loop {
        let st = net.state("leaf1").await?.state;
        if st.p10.servers.values().any(|s| s.name == GATEWAY_PEER) && st.nicks.contains_key("x") {
            break;
        }
        ensure!(
            tokio::time::Instant::now() < deadline,
            "leaf1 never saw the P10 server and X"
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    net.irc_send(alice, "PRIVMSG X :hello X").await?;
    peer.until("alice's message to X", LINE, |l| {
        l == format!("{numnick} P {PEER_NUMERIC}AAA :hello X")
    })
    .await?;

    // A stage-2 split of leaf2: one SQUIT of its server, nothing per user; its netjoin at the heal.
    let leaf2 = t
        .members()
        .into_iter()
        .find(|m| m.name == "leaf2")
        .context("leaf2")?;
    let leaf2_yy = yy(u32::from(P10_NUMERIC) + leaf2.id);
    let rest: Vec<String> = nodes.iter().filter(|n| *n != "leaf2").cloned().collect();
    let bob = net
        .irc_connect("leaf2", IrcConnectOpts::new("bob"))
        .await
        .context("bob registers on leaf2")?;
    peer.until("bob's introduction", LINE, |l| {
        l.starts_with(&format!("{leaf2_yy} N bob "))
    })
    .await?;
    net.partition(vec![vec!["leaf2".to_string()], rest]).await?;
    peer.until("the SQUIT of leaf2's server", LINE, |l| {
        command(l) == Some("SQ") && l.split(' ').nth(2) == Some("leaf2.testnet")
    })
    .await?;
    let after = peer.drain(Duration::from_secs(5)).await?;
    let squits = peer
        .seen
        .iter()
        .filter(|l| command(l) == Some("SQ"))
        .count();
    ensure!(squits == 1, "{squits} SQUITs: {:?}", peer.seen);
    ensure!(
        !after
            .iter()
            .chain(&peer.seen)
            .any(|l| l.starts_with(leaf2_yy.as_str()) && command(l) == Some("Q")),
        "a QUIT per user of the split server: {after:?}"
    );
    net.heal().await?;
    peer.until("leaf2's netjoin", HEAL, |l| {
        server_intro(l).is_some_and(|s| s.name == "leaf2.testnet")
    })
    .await?;
    peer.until("bob back", LINE, |l| {
        l.starts_with(&format!("{leaf2_yy} N bob "))
    })
    .await?;
    let _ = bob;

    // Handoff to gw2: the old link closes, gw2 links and bursts the same numnicks.
    sign(net, 2, "gw2").await?;
    let deadline = tokio::time::Instant::now() + LINE;
    while !peer.is_closed() {
        peer.drain(Duration::from_secs(1)).await?;
        ensure!(
            tokio::time::Instant::now() < deadline,
            "gw1 kept the P10 link after the move"
        );
    }
    let closing = peer
        .seen
        .iter()
        .rev()
        .find(|l| command(l) == Some("ERROR"))
        .cloned()
        .unwrap_or_default();
    eprintln!("gw1 closed the link: {closing}");
    let mut peer = link(net, "gw2").await?;
    let burst = peer.burst(&our_burst(), LINE).await?;
    check_tree(&burst, &alice_home)?;
    let again = numnick_of(&burst, "alice").context("alice's numnick on gw2")?;
    ensure!(
        again == numnick,
        "alice renumbered by the handoff: {numnick} -> {again}"
    );
    eprintln!("gw2 burst: {} lines, alice still {again}", burst.len());
    net.irc_close(alice).await?;
    Ok(())
}
