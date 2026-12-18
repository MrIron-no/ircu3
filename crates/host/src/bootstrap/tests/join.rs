//! Whole-runtime join: three hubs run a signed network; the admin signs leaf1 in; leaf1, with only the admin key and
//! two seeds in its node.toml, fetches and verifies the config, starts from the cache and dials its seeds (no hub has
//! a `[[peer]]` for it), links and catches up; a newer config reaches the cache. A restart from the cache, with the
//! first seed gone, links too.

use std::time::Duration;

use ircu3_core::netconfig::NetConfig;
use ircu3_node::config::NodeConfig;
use ircu3_node::io::NodeSnapshot;
use tokio::time::Instant;

use super::*;
use crate::config;
use crate::runtime::{InjectOutcome, Runtime, RuntimeHandle, Setup};

const WAIT: Duration = Duration::from_secs(20);

async fn eventually(h: &RuntimeHandle, what: &str, check: impl Fn(&NodeSnapshot) -> bool) {
    let deadline = Instant::now() + WAIT;
    loop {
        let snap = h.snapshot().await.expect("snapshot");
        if check(&snap) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {what}: {snap:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn linked(s: &NodeSnapshot, peer: u32) -> bool {
    s.links
        .iter()
        .any(|l| l.peer == ServerId(peer) && l.established)
}

fn has_version(s: &NodeSnapshot, v: u64) -> bool {
    s.state.network.as_ref().is_some_and(|c| c.version == v)
}

fn tuned(mut c: NodeConfig) -> NodeConfig {
    c.heartbeat_interval_ms = 100;
    c.join_grace_ms = 200;
    c.reachability_timeout_ms = 1_000;
    c.admin_key = Some(public_key(&ADMIN));
    c
}

async fn propose(h: &RuntimeHandle, config: &NetConfig) {
    let signature = config.sign(&ADMIN);
    let deadline = Instant::now() + WAIT;
    loop {
        match h
            .propose_network_within(config.clone(), signature.clone(), WAIT)
            .await
            .expect("propose")
        {
            InjectOutcome::Confirmed { .. } | InjectOutcome::ConfirmTimeout { .. } => return,
            InjectOutcome::Refused { reason } => {
                assert!(Instant::now() < deadline, "refused: {reason}");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

/// Starts the seed-mode leaf from `dir/node.toml` and its cache, as `ircd` does after a bootstrap.
fn start_leaf(dir: &Path, leaf: &TestCert, listener: TcpListener) -> Runtime {
    let cfg = config::load(&dir.join("node.toml"), crate::launch::Profile::Server)
        .expect("seed-mode node.toml loads");
    assert!(cfg.seed_mode.is_some());
    let transport = TlsTransport::new(
        &cfg.node.network,
        vec![leaf.der.clone()],
        leaf.key.clone_key(),
    )
    .expect("transport");
    let mut setup = Setup::new(tuned(cfg.node), listener, Arc::new(transport));
    setup.peers = cfg.peers;
    Runtime::launch(setup).expect("leaf runtime")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_leaf_with_only_the_admin_key_and_seeds_joins_and_links() {
    let certs: Vec<TestCert> = ["hub1", "hub2", "hub3"].iter().map(|n| cert(n)).collect();
    let leaf = cert("leaf1");
    let mut listeners = Vec::new();
    let mut addrs = Vec::new();
    for _ in 0..4 {
        let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        addrs.push(l.local_addr().expect("addr").to_string());
        listeners.push(l);
    }
    let leaf_listener = listeners.pop().expect("leaf listener");
    let leaf_mesh = addrs[3].clone();
    // hub2 is pinned by its public key, the others by their certificates.
    let hub = |i: usize| {
        let mut m = Member {
            address: Some(addrs[i].clone()),
            ..member(
                &format!("hub{}", i + 1),
                i as u32 + 1,
                Role::Hub,
                &certs[i].sha256,
            )
        };
        if i == 1 {
            m.cert_sha256.clear();
            m.key_sha256 = vec![certs[i].key_sha256.clone()];
        }
        m
    };
    let hubs_only = NetworkConfig {
        name: "testnet".into(),
        casemapping: "rfc1459".into(),
        members: (0..3).map(hub).collect(),
        links: vec![
            link("hub1", "hub2"),
            link("hub1", "hub3"),
            link("hub2", "hub3"),
        ],
    };
    let mut full = hubs_only.clone();
    // The leaf's address is not in the config: nobody dials it. It is pinned by its public key.
    full.members.push(Member {
        cert_sha256: Vec::new(),
        key_sha256: vec![leaf.key_sha256.clone()],
        ..member("leaf1", 101, Role::Leaf, &leaf.sha256)
    });
    full.links.push(link("hub1", "leaf1"));
    full.links.push(link("hub2", "leaf1"));

    // The hubs run from a network.toml without the leaf and dial one another only (lower id dials).
    let mut hubs = Vec::new();
    for (i, l) in listeners.into_iter().enumerate() {
        let name = format!("hub{}", i + 1);
        let node = tuned(NodeConfig::with_defaults(
            &name,
            ServerId(i as u32 + 1),
            hubs_only.clone(),
        ));
        let transport = TlsTransport::new(
            &hubs_only,
            vec![certs[i].der.clone()],
            certs[i].key.clone_key(),
        )
        .expect("transport");
        hubs.push(Runtime::start(node, l, Arc::new(transport)).expect("hub runtime"));
    }
    let handles: Vec<RuntimeHandle> = hubs.iter().map(Runtime::handle).collect();
    eventually(&handles[0], "a proposable hub1", |s| {
        s.ready && s.majority && linked(s, 2) && linked(s, 3)
    })
    .await;

    // Before the admin signs it in, no hub pins the leaf: both seeds refuse it.
    let dir = std::env::temp_dir().join(format!("ircd-bootstrap-join-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let node_toml = format!(
        "server_name = \"leaf1\"\nserver_id = 101\nmesh_listen = \"{leaf_mesh}\"\ncert = \"leaf1.crt\"\n\
         key = \"leaf1.key\"\nnetwork_admin_key = \"{}\"\n\n[[seed]]\naddress = \"{}\"\n\n[[seed]]\naddress = \"{}\"\n",
        hex::encode(public_key(&ADMIN)),
        addrs[0],
        addrs[1],
    );
    std::fs::write(dir.join("node.toml"), node_toml).expect("node.toml");
    let plan = config::seed_plan(&dir.join("node.toml"), crate::launch::Profile::Server)
        .expect("plan")
        .expect("a bootstrap is due");
    let c = connector(vec![leaf.der.clone()], leaf.key.clone_key()).expect("connector");
    let own = CertHashes {
        cert_sha256: &leaf.sha256,
        key_sha256: &leaf.key_sha256,
    };
    let refused = attempt(&plan, &c, own).await.expect_err("not a member yet");
    assert_eq!(refused.len(), 2, "{refused:?}");

    // The admin signs the leaf in on hub1; once the hubs pin it, the seeds answer.
    propose(&handles[0], &full.to_net_config(1, public_key(&ADMIN))).await;
    for h in &handles[1..] {
        eventually(h, "v1 on every hub", |s| has_version(s, 1)).await;
    }
    let deadline = Instant::now() + WAIT;
    let cache = loop {
        match attempt(&plan, &c, own).await {
            Ok(cache) => break cache,
            Err(why) => assert!(Instant::now() < deadline, "no seed answered: {why:?}"),
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert_eq!(
        cache.seeds,
        vec![
            SeedMember {
                address: addrs[0].clone(),
                name: "hub1".into()
            },
            SeedMember {
                address: addrs[1].clone(),
                name: "hub2".into()
            },
        ]
    );
    cache.write(&plan.cache).expect("write cache");
    assert_eq!(
        config::seed_plan(&dir.join("node.toml"), crate::launch::Profile::Server).expect("plan"),
        None
    );

    let leaf_rt = start_leaf(&dir, &leaf, leaf_listener);
    let lh = leaf_rt.handle();
    eventually(&lh, "leaf1 linked to both seeds", |s| {
        s.ready && linked(s, 1) && linked(s, 2)
    })
    .await;
    eventually(&lh, "leaf1 runs v1", |s| has_version(s, 1)).await;
    eventually(&handles[0], "hub1 sees leaf1", |s| linked(s, 101)).await;

    // A newer config reaches the cache while the leaf runs (`ircd` polls every `CACHE_REFRESH`).
    let mut v2 = full.clone();
    v2.links.push(link("hub3", "leaf1"));
    propose(&handles[0], &v2.to_net_config(2, public_key(&ADMIN))).await;
    eventually(&lh, "leaf1 runs v2", |s| has_version(s, 2)).await;
    let mode = config::load(&dir.join("node.toml"), crate::launch::Profile::Server)
        .expect("loads")
        .seed_mode
        .expect("seed mode");
    keep_cache(&lh, &mode, "leaf1", ServerId(101)).await;
    let cached = Cache::read(&plan.cache).expect("read").expect("cache");
    assert_eq!(cached.chain.last().map(ChainEntry::version), Some(2));
    assert_eq!(cached.seeds, cache.seeds, "the verified seeds are kept");

    // Restart from the cache with hub1 (the first seed) gone: no seed is contacted, hub2 links.
    leaf_rt.shutdown().await;
    let mut hubs = hubs.into_iter();
    hubs.next().expect("hub1").shutdown().await;
    let l = TcpListener::bind(&leaf_mesh).await.expect("rebind");
    let leaf_rt = start_leaf(&dir, &leaf, l);
    let lh = leaf_rt.handle();
    eventually(&lh, "restarted leaf1 linked to hub2", |s| {
        linked(s, 2) && has_version(s, 2)
    })
    .await;

    leaf_rt.shutdown().await;
    for r in hubs {
        r.shutdown().await;
    }
    let _ = std::fs::remove_dir_all(&dir);
}
