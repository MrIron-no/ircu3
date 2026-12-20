//! The config editor against live nodes: hub1 and hub2 run in-process (plain TCP mesh links), and two ircu3-admins
//! (each with its own drafts, as two admins would have) talk to hub1's real admin API. One applies a change with
//! `If-Match`; the other, edited from the same base, gets `412`, rebases its draft onto the new head and applies it;
//! the history then shows both versions, their diff and their `network.toml`.

#![allow(clippy::disallowed_types, clippy::disallowed_methods)]

use std::io;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use ircu3_admin::{App, AppConfig};
use ircu3_core::ids::ServerId;
use ircu3_core::netconfig::{ChainEntry, NetConfig};
use ircu3_host::runtime::{Authenticated, BoxFuture, ConnStream, Runtime, Setup, Transport};
use ircu3_node::config::{LinkSpec, Member, NetworkConfig, NodeConfig, Role, lower_id_peers};
use serde_json::{Value, json};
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

fn http() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .expect("client")
}

/// One ircu3-admin in the open mode (no logins, writable), as the harness runs it with `IRCU3_ADMIN=rw`.
struct Admin {
    url: String,
    csrf: String,
}

impl Admin {
    async fn start(hub_url: &str, key: &std::path::Path) -> Admin {
        let mut cfg = AppConfig::local(hub_url, None);
        cfg.read_only = false;
        cfg.network_admin_key = Some(key.to_path_buf());
        let app = App::new(cfg).expect("app");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        tokio::spawn(ircu3_admin::serve::serve(listener, app.router(), None));
        let s: Value = http()
            .get(format!("{url}/api/session"))
            .send()
            .await
            .expect("session")
            .json()
            .await
            .expect("json");
        Admin {
            url,
            csrf: s["csrf"].as_str().expect("csrf").to_string(),
        }
    }

    async fn get(&self, path: &str) -> Value {
        let resp = http()
            .get(format!("{}{path}", self.url))
            .send()
            .await
            .expect("get");
        assert!(resp.status().is_success(), "{path}: {}", resp.status());
        resp.json().await.expect("json")
    }

    async fn post(&self, path: &str, body: Value) -> (reqwest::StatusCode, Value) {
        let resp = http()
            .post(format!("{}{path}", self.url))
            .header("x-csrf-token", &self.csrf)
            .json(&body)
            .send()
            .await
            .expect("post");
        let status = resp.status();
        (status, resp.json().await.unwrap_or(Value::Null))
    }

    async fn ok(&self, path: &str, body: Value) -> Value {
        let (status, v) = self.post(path, body).await;
        assert!(status.is_success(), "{path}: {status} {v}");
        v
    }

    async fn apply(&self) -> (reqwest::StatusCode, Value) {
        let review = self.get("/api/network/review").await;
        assert_eq!(review["problems"], json!([]), "{review}");
        assert_eq!(review["apply"]["enabled"], true, "{review}");
        self.post(
            "/api/network/apply",
            json!({"digest": review["digest"], "confirm_danger": false}),
        )
        .await
    }
}

async fn hub_config(hub_url: &str) -> (String, NetConfig) {
    let v: Value = http()
        .get(format!("{hub_url}/network-config"))
        .send()
        .await
        .expect("GET /network-config")
        .json()
        .await
        .expect("json");
    (
        v["head"].as_str().expect("head").to_string(),
        serde_json::from_value(v["config"].clone()).expect("config"),
    )
}

async fn hub_chain(hub_url: &str) -> Vec<ChainEntry> {
    let bytes = http()
        .get(format!("{hub_url}/network-chain"))
        .send()
        .await
        .expect("GET /network-chain")
        .bytes()
        .await
        .expect("body");
    ircu3_host::netverify::parse_chain(&bytes).expect("chain")
}

#[tokio::test]
async fn two_admins_edit_from_one_base_the_second_gets_412_rebases_and_applies() {
    let l1 = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let l2 = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let net = NetworkConfig {
        name: "testnet".into(),
        casemapping: "rfc1459".into(),
        members: vec![
            member("hub1", 1, &l1.local_addr().expect("addr").to_string()),
            member("hub2", 2, &l2.local_addr().expect("addr").to_string()),
        ],
        links: vec![LinkSpec {
            a: "hub1".into(),
            b: "hub2".into(),
        }],
    };
    let r1 = start("hub1", 1, &net, l1);
    let _r2 = start("hub2", 2, &net, l2);
    let admin = ircu3_host::admin::harden(ircu3_host::admin::router(
        ircu3_host::admin::LiveNode::new(r1.handle()),
        2_000,
    ));
    let admin_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let hub_url = format!("http://{}", admin_listener.local_addr().expect("addr"));
    tokio::spawn(async move { axum::serve(admin_listener, admin).await });

    // The network's first config, signed with the CLI's code.
    let signed = ircu3_host::netadmin::sign(
        net.to_net_config(1, ircu3_core::netconfig::public_key(&ADMIN_SECRET)),
        &ADMIN_SECRET,
    )
    .expect("sign");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let resp = http()
            .post(format!("{hub_url}/network-config"))
            .json(&signed)
            .send()
            .await
            .expect("POST /network-config");
        if resp.status().is_success() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "config refused: {}",
            resp.text().await.unwrap_or_default()
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let (base_head, _) = loop {
        let resp = http()
            .get(format!("{hub_url}/network-config"))
            .send()
            .await
            .expect("get");
        if resp.status().is_success() {
            break hub_config(&hub_url).await;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };

    let dir = std::env::temp_dir().join(format!("ircu3-admin-live-config-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let key = dir.join("admin.key");
    ircu3_host::netadmin::write_secret(&key, &ADMIN_SECRET).expect("key");
    let a = Admin::start(&hub_url, &key).await;
    let b = Admin::start(&hub_url, &key).await;

    // Both start from the same head.
    for admin in [&a, &b] {
        let v = admin.ok("/api/network/draft/start", json!({})).await;
        assert_eq!(v["draft"]["base_head"], base_head.as_str());
        assert_eq!(v["apply"]["enabled"], true, "{v}");
    }
    a.ok(
        "/api/network/draft/edit",
        json!({"edit": {"op": "set", "section": "jupe", "value": {"nick": ["Spammer"]}}}),
    )
    .await;
    let mut settings = b.get("/api/network/editor").await["draft"]["doc"]["settings"].clone();
    settings["hidden_host"] = json!("users.testnet");
    b.ok(
        "/api/network/draft/edit",
        json!({"edit": {"op": "set", "section": "settings", "value": settings}}),
    )
    .await;

    // The first applies: If-Match holds.
    let (status, v) = a.apply().await;
    assert_eq!(status, reqwest::StatusCode::OK, "{v}");
    assert_eq!(v["outcome"], "applied", "{v}");
    let version_a = v["version"].as_u64().expect("version");
    let (head_a, config) = hub_config(&hub_url).await;
    assert_eq!(v["head"], head_a.as_str());
    assert_eq!(config.version, version_a);
    assert_eq!(config.nick_jupes, ["Spammer"]);
    assert!(
        v["confirmed"]["members"].as_u64().is_some_and(|n| n >= 1),
        "{v}"
    );
    let chain = hub_chain(&hub_url).await;
    match chain.last() {
        Some(ChainEntry::Signed { parent, .. }) => {
            assert_eq!(parent.map(|p| hex::encode(p.0)), Some(base_head.clone()))
        }
        other => panic!("{other:?}"),
    }

    // The second was edited from the same base: the node refuses it as stale.
    let (status, v) = b.apply().await;
    assert_eq!(status, reqwest::StatusCode::PRECONDITION_FAILED, "{v}");
    assert_eq!(v["outcome"], "stale");
    assert_eq!(v["head"], head_a.as_str());
    let theirs: Vec<&str> = v["theirs"]["changes"]
        .as_array()
        .expect("theirs")
        .iter()
        .filter_map(|c| c["path"].as_str())
        .collect();
    assert!(theirs.iter().any(|p| p.starts_with("nick_jupes")), "{v}");
    assert_eq!(v["ours"]["changes"][0]["path"], "settings.hidden_host");
    assert_eq!(hub_config(&hub_url).await.0, head_a, "nothing applied");

    // Rebased onto the new head, it applies, keeping the first admin's change.
    let v = b.ok("/api/network/draft/rebase", json!({})).await;
    assert_eq!(v["conflicts"], json!([]));
    let (status, v) = b.apply().await;
    assert_eq!(status, reqwest::StatusCode::OK, "{v}");
    assert_eq!(v["outcome"], "applied", "{v}");
    let (head_b, config) = hub_config(&hub_url).await;
    assert_eq!(config.nick_jupes, ["Spammer"]);
    assert_eq!(config.settings.hidden_host, "users.testnet");
    assert!(config.version > version_a);

    // The history: three versions, newest first, with diffs and exports.
    let h = a.get("/api/network/chain").await;
    let entries = h["entries"].as_array().expect("entries");
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0]["id"], head_b.as_str());
    assert_eq!(entries[1]["id"], head_a.as_str());
    let d = a
        .get(&format!(
            "/api/network/chain/diff?from={base_head}&to={head_b}"
        ))
        .await;
    let paths: Vec<&str> = d["diff"]["changes"]
        .as_array()
        .expect("changes")
        .iter()
        .filter_map(|c| c["path"].as_str())
        .collect();
    assert!(paths.contains(&"settings.hidden_host"), "{d}");
    assert!(paths.iter().any(|p| p.starts_with("nick_jupes")), "{d}");
    let t = a.get(&format!("/api/network/chain/{head_a}/toml")).await;
    assert!(
        t["toml"].as_str().is_some_and(|t| t.contains("Spammer")),
        "{t}"
    );
    std::fs::remove_dir_all(&dir).expect("cleanup");
}
