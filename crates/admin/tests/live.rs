//! `ircu3-admin` against live nodes: hub1 and hub2 run in-process (plain TCP mesh links), hub3 is configured but
//! never started. The app polls hub1's real admin API and must show hub1 – hub2 up, the links to hub3 as links to a
//! member that is down, and hub1's failing dials to hub3 with the error.

#![allow(clippy::disallowed_types, clippy::disallowed_methods)]

use std::io;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use ircu3_admin::{App, AppConfig};
use ircu3_core::ids::ServerId;
use ircu3_host::runtime::{Authenticated, BoxFuture, ConnStream, Runtime, Setup, Transport};
use ircu3_node::config::{LinkSpec, Member, NetworkConfig, NodeConfig, Role, lower_id_peers};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const ADMIN_SECRET: [u8; 32] = [42; 32];

/// Unauthenticated plain TCP for the test mesh: the dialler sends its id as 4 bytes.
struct Plain {
    me: ServerId,
    network: RwLock<NetworkConfig>,
}

impl Transport for Plain {
    fn connect<'a>(
        &'a self,
        peer: &'a Member,
        mut tcp: TcpStream,
    ) -> BoxFuture<'a, io::Result<Authenticated>> {
        Box::pin(async move {
            tcp.write_all(&self.me.0.to_be_bytes()).await?;
            Ok(Authenticated {
                stream: ConnStream::Plain(tcp),
                peer: peer.name.clone(),
                tls: None,
            })
        })
    }

    fn accept(&self, mut tcp: TcpStream) -> BoxFuture<'_, io::Result<Authenticated>> {
        Box::pin(async move {
            let mut id = [0u8; 4];
            tcp.read_exact(&mut id).await?;
            let id = ServerId(u32::from_be_bytes(id));
            let name = self
                .network
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .member_by_id(id)
                .map(|m| m.name.clone())
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "unknown id"))?;
            Ok(Authenticated {
                stream: ConnStream::Plain(tcp),
                peer: name,
                tls: None,
            })
        })
    }

    fn set_network(&self, network: &NetworkConfig) {
        *self.network.write().unwrap_or_else(|e| e.into_inner()) = network.clone();
    }
}

fn member(name: &str, id: u32, address: &str) -> Member {
    Member {
        name: name.into(),
        id: ServerId(id),
        role: Role::Hub,
        address: Some(address.into()),
        cert_sha256: vec!["ab".repeat(32)],
        key_sha256: Vec::new(),
        votes: None,
        client_address: None,
    }
}

fn start(name: &str, id: u32, net: &NetworkConfig, listener: TcpListener) -> Runtime {
    let mut cfg = NodeConfig::with_defaults(name, ServerId(id), net.clone());
    cfg.admin_key = Some(ircu3_core::netconfig::public_key(&ADMIN_SECRET));
    // A peer is reachable while its last beacon is at most the timeout old as of the latest tick, and ticks come
    // once per heartbeat: the timeout must leave room for several heartbeats, or the peer (and with it the
    // majority) comes and goes with scheduling jitter.
    cfg.heartbeat_interval_ms = 100;
    cfg.reachability_timeout_ms = 500;
    let transport = Arc::new(Plain {
        me: ServerId(id),
        network: RwLock::new(net.clone()),
    });
    let mut setup = Setup::new(cfg, listener, transport);
    setup.peers = lower_id_peers(ServerId(id), net);
    Runtime::launch(setup).expect("start runtime")
}

async fn get(http: &reqwest::Client, url: &str) -> Value {
    http.get(url)
        .send()
        .await
        .expect("GET")
        .json()
        .await
        .expect("JSON")
}

fn link<'a>(map: &'a Value, a: &str, b: &str) -> Option<&'a Value> {
    map["links"]
        .as_array()?
        .iter()
        .find(|l| l["a"]["name"] == a && l["b"]["name"] == b)
}

#[tokio::test]
async fn the_app_serves_the_map_of_a_live_mesh() {
    let l1 = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let l2 = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    // hub3's address: a port nothing listens on.
    let free = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let a3 = free.local_addr().expect("addr");
    drop(free);
    let net = NetworkConfig {
        name: "testnet".into(),
        casemapping: "rfc1459".into(),
        members: vec![
            member("hub1", 1, &l1.local_addr().expect("addr").to_string()),
            member("hub2", 2, &l2.local_addr().expect("addr").to_string()),
            member("hub3", 3, &a3.to_string()),
        ],
        links: [("hub1", "hub2"), ("hub1", "hub3"), ("hub2", "hub3")]
            .iter()
            .map(|(a, b)| LinkSpec {
                a: (*a).into(),
                b: (*b).into(),
            })
            .collect(),
    };
    let r1 = start("hub1", 1, &net, l1);
    let _r2 = start("hub2", 2, &net, l2);

    // hub1's admin API, as ircd serves it.
    let admin = ircu3_host::admin::harden(ircu3_host::admin::router(
        ircu3_host::admin::LiveNode::new(r1.handle()),
        2_000,
    ));
    let admin_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let hub_url = format!("http://{}", admin_listener.local_addr().expect("addr"));
    tokio::spawn(async move { axum::serve(admin_listener, admin).await });

    // The signed config names the links (the map's configured links come from it).
    let signed = ircu3_host::netadmin::sign(
        net.to_net_config(1, ircu3_core::netconfig::public_key(&ADMIN_SECRET)),
        &ADMIN_SECRET,
    )
    .expect("sign");
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("client");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let resp = http
            .post(format!("{hub_url}/network-config"))
            .json(&signed)
            .send()
            .await
            .expect("POST /network-config");
        if resp.status().is_success() {
            break;
        }
        // Not ready or no majority yet: hub1 and hub2 are still linking.
        assert!(
            tokio::time::Instant::now() < deadline,
            "config refused: {}",
            resp.text().await.unwrap_or_default()
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    let app = App::new(AppConfig::local(&hub_url, None)).expect("app");
    let ui = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let ui_url = format!("http://{}", ui.local_addr().expect("addr"));
    tokio::spawn(ircu3_admin::serve::serve(ui, app.router(), None));

    let last = loop {
        app.poll_once().await;
        let v = get(&http, &format!("{ui_url}/api/map")).await;
        let map = &v["map"];
        let ready = map["config"]["version"] == 1
            && link(map, "hub1", "hub2").is_some_and(|l| l["status"] == "up")
            && link(map, "hub1", "hub3").is_some_and(|l| {
                l["a"]["reasons"]
                    .as_array()
                    .is_some_and(|r| r.iter().any(|r| r["kind"] == "dial_failing"))
            })
            && link(map, "hub2", "hub3").is_some_and(|l| {
                l["a"]["reasons"]
                    .as_array()
                    .is_some_and(|r| r.iter().any(|r| r["kind"] == "dial_failing"))
            });
        if ready {
            break v;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the map never showed the mesh: {v}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    let map = &last["map"];
    assert_eq!(last["status"]["hub_error"], Value::Null);
    assert_eq!(map["network"], "testnet");
    assert_eq!(map["hub"]["name"], "hub1");

    let l13 = link(map, "hub1", "hub3").expect("hub1-hub3");
    assert_eq!(l13["status"], "member_down");
    assert_eq!(l13["configured"], true);
    let reason = &l13["a"]["reasons"][0];
    assert_eq!(reason["kind"], "dial_failing");
    assert!(
        reason["text"]
            .as_str()
            .is_some_and(|t| t.starts_with("dial failing: connect: ")),
        "{reason}"
    );
    assert_eq!(l13["b"]["up"], false);
    assert_eq!(l13["b"]["reasons"][0]["kind"], "never_heard");
    let l23 = link(map, "hub2", "hub3").expect("hub2-hub3");
    assert_eq!(l23["status"], "member_down");
    // hub2's failing dials reach hub1 in its link reports (mesh protocol 5).
    let reason = &l23["a"]["reasons"][0];
    assert_eq!(reason["kind"], "dial_failing", "{l23}");
    assert!(
        reason["text"]
            .as_str()
            .is_some_and(|t| t.starts_with("dial failing: connect: ")),
        "{reason}"
    );
    // The link up has an exact since: when hub1 and hub2 established it.
    let l12 = link(map, "hub1", "hub2").expect("hub1-hub2");
    assert_eq!(l12["since_exact"], true, "{l12}");
    assert!(
        l12["a"]["since_ms"].is_u64() && l12["b"]["since_ms"].is_u64(),
        "{l12}"
    );

    let t = &map["tiles"];
    assert_eq!(t["members"], 3);
    assert_eq!(t["reachable"], 2);
    assert_eq!(t["links"], 3);
    assert_eq!(t["links_up"], 1);
    assert_eq!(t["links_member_down"], 2);
    assert_eq!(t["links_broken"], 0);
    assert_eq!(t["majority"], true);
    assert_eq!(
        (t["votes_reachable"].as_u64(), t["votes_total"].as_u64()),
        (Some(2), Some(3))
    );
    let hub2 = map["members"]
        .as_array()
        .expect("members")
        .iter()
        .find(|m| m["name"] == "hub2")
        .expect("hub2");
    assert_eq!(hub2["reach"], "direct");
    assert_eq!(
        hub2["address"],
        net.members[1].address.clone().expect("address")
    );

    // The diagnostics view comes from the same poll.
    let mesh = get(&http, &format!("{ui_url}/api/mesh")).await;
    assert_eq!(mesh["source"], "hub1");
    assert_eq!(mesh["nodes"].as_array().map(Vec::len), Some(3));
}
