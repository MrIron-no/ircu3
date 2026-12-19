//! A service member that joins from a seed (docs/design/seed-bootstrap.md): `service.toml` pins only the admin key
//! and names a `[[seed]]`. The seed here is the ircd's own mesh acceptor answering the bootstrap request.
//!
//! - With no cache the service fetches and verifies the chain, writes the cache (owner-only) and dials the seed;
//!   restarted with the seed down, it starts from the cache.
//! - Refused: a chain not under the admin key, a config that does not list this member as a service with its
//!   certificate, a seed whose certificate is no member's pin. Nothing is cached then.
//! - The runner rewrites the cache when a newer config applies.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ircu3_core::ids::{Incarnation, ServerId, Time};
use ircu3_core::netconfig::{
    ChainEntry, NetConfig, NetRole, SignedNetConfig, linear_chain, public_key,
};
use ircu3_core::service::{Scope, ServiceGrant};
use ircu3_host::runtime::Transport;
use ircu3_host::tls::TlsTransport;
use ircu3_irc::config::ServerConfig;
use ircu3_irc::server::{Server, ServerInput};
use ircu3_node::config::{LinkSpec, Member, NetworkConfig, NodeConfig, Role};
use ircu3_node::io::{Input, RequestId};
use ircu3_service::bootstrap::{self, Cache, SeedMember};
use ircu3_service::runner::Host;
use ircu3_service::runner::{BoxFuture, BoxStream, Clock};
use ircu3_service::{Connector, Runner, RunnerHandle, ServerHost, ServiceConfig, ServiceCore};
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;

const ADMIN: [u8; 32] = [7; 32];
const OTHER_ADMIN: [u8; 32] = [9; 32];
const WAIT: Duration = Duration::from_secs(20);

struct TestCert {
    der: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    pem: String,
    key_pem: String,
    sha256: String,
    /// SHA-256 of the public key (a `key_sha256` pin).
    key_sha256: String,
}

fn cert(san: &str) -> TestCert {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("keygen");
    let cert = CertificateParams::new(vec![san.to_string()])
        .expect("params")
        .self_signed(&key)
        .expect("self-sign");
    let der = CertificateDer::from(cert.der().to_vec());
    TestCert {
        sha256: hex::encode(Sha256::digest(der.as_ref())),
        key_sha256: hex::encode(Sha256::digest(
            rcgen::PublicKeyData::subject_public_key_info(&key),
        )),
        pem: cert.pem(),
        key_pem: key.serialize_pem(),
        der,
        key: PrivateKeyDer::try_from(key.serialize_der()).expect("pkcs8"),
    }
}

fn member(name: &str, id: u32, role: Role, sha: &str) -> Member {
    Member {
        name: name.into(),
        id: ServerId(id),
        role,
        address: None,
        cert_sha256: vec![sha.into()],
        key_sha256: Vec::new(),
        votes: None,
        client_address: None,
    }
}

/// hub1 and the service member x (role `x_role`, pinned to `x_sha`), linked.
fn network(hub_sha: &str, x_role: Role, x_sha: &str) -> NetworkConfig {
    NetworkConfig {
        name: "testnet".into(),
        casemapping: "rfc1459".into(),
        members: vec![
            member("hub1", 1, Role::Hub, hub_sha),
            member("x", 900, x_role, x_sha),
        ],
        links: vec![LinkSpec {
            a: "x".into(),
            b: "hub1".into(),
        }],
    }
}

/// `net` as config `version` under `admin`'s key, with x's grant (`nicks`) when x is a service member.
fn config(net: &NetworkConfig, version: u64, admin: &[u8; 32], nicks: &[&str]) -> NetConfig {
    let mut c = net.to_net_config(version, public_key(admin));
    if c.members.iter().any(|m| m.role == NetRole::Service) {
        c.services = vec![ServiceGrant {
            nicks: nicks.iter().map(|n| (*n).to_string()).collect(),
            ..ServiceGrant::new("x", &[Scope::Pseudo])
        }];
    }
    assert_eq!(c.check(), Ok(()));
    c
}

fn signed(c: NetConfig, admin: &[u8; 32]) -> SignedNetConfig {
    SignedNetConfig {
        signature: c.sign(admin),
        config: c,
        votes: 1,
    }
}

fn scratch(test: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("ircu3-service-seed-{test}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    dir
}

/// x's certificate and key in `dir` (the key owner-only).
fn write_identity(dir: &Path, x: &TestCert) {
    std::fs::write(dir.join("x.crt"), &x.pem).expect("cert");
    std::fs::write(dir.join("x.key"), &x.key_pem).expect("key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.join("x.key"), std::fs::Permissions::from_mode(0o600))
            .expect("chmod");
    }
}

/// `service.toml` in seed form, with `seeds` (`(address, name)`).
fn write_service_toml(dir: &Path, seeds: &[(&str, Option<&str>)]) -> PathBuf {
    let mut text = format!(
        "server_name = \"x\"\nserver_id = 900\ncert = \"x.crt\"\nkey = \"x.key\"\nnetwork_admin_key = \"{}\"\n",
        hex::encode(public_key(&ADMIN))
    );
    for (address, name) in seeds {
        text.push_str(&format!("\n[[seed]]\naddress = \"{address}\"\n"));
        if let Some(name) = name {
            text.push_str(&format!("name = \"{name}\"\n"));
        }
    }
    let path = dir.join("service.toml");
    std::fs::write(&path, text).expect("service.toml");
    path
}

/// A seed: the ircd's mesh acceptor with `seed`'s certificate, pinning `pinned`, answering every bootstrap request
/// with `chain`. Returns its address; the task ends when aborted.
async fn seed(
    seed: &TestCert,
    pinned: &[(&str, &TestCert)],
    chain: Vec<ChainEntry>,
) -> (String, tokio::task::JoinHandle<()>) {
    let net = NetworkConfig {
        name: "testnet".into(),
        casemapping: "rfc1459".into(),
        members: pinned
            .iter()
            .enumerate()
            .map(|(i, (name, c))| member(name, i as u32 + 1, Role::Hub, &c.sha256))
            .collect(),
        links: vec![],
    };
    let transport =
        TlsTransport::new(&net, vec![seed.der.clone()], seed.key.clone_key()).expect("transport");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr").to_string();
    let task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let Ok(mut conn) = transport.accept(tcp).await else {
                continue;
            };
            assert_eq!(
                conn.tls.as_ref().and_then(|t| t.alpn.as_deref()),
                Some(bootstrap::ALPN)
            );
            let _ = bootstrap::serve(&mut conn.stream, &chain).await;
        }
    });
    (addr, task)
}

#[tokio::test]
async fn a_service_bootstraps_from_a_seed_and_restarts_from_the_cache() {
    let (hub, x) = (cert("hub1"), cert("x"));
    let dir = scratch("join");
    write_identity(&dir, &x);
    let net = network(&hub.sha256, Role::Service, &x.sha256);
    let chain = linear_chain(vec![signed(config(&net, 1, &ADMIN, &[]), &ADMIN)]);
    let (addr, seed_task) = seed(&hub, &[("hub1", &hub), ("x", &x)], chain.clone()).await;
    let path = write_service_toml(&dir, &[(&addr, None)]);

    // No cache yet: loading without the network says so; a bootstrap is planned.
    let e = ServiceConfig::load(&path)
        .expect_err("no cache yet")
        .to_string();
    assert!(e.contains("no network config yet"), "{e}");
    let plan = ServiceConfig::seed_plan(&path)
        .expect("plan")
        .expect("a bootstrap");
    assert_eq!(plan.cache, dir.join("network-cache.json"));

    let cfg = tokio::time::timeout(WAIT, ServiceConfig::load_or_bootstrap(&path))
        .await
        .expect("bootstrapped in time")
        .expect("bootstrapped");
    assert_eq!(cfg.node.network.members.len(), 2);
    assert_eq!(cfg.node.admin_key, Some(public_key(&ADMIN)));
    // The seed, verified as hub1, is a dial peer.
    assert_eq!(cfg.peers.get("hub1"), Some(&addr));
    let mode = cfg.seed_mode.clone().expect("seed mode");
    assert_eq!(mode.cache, plan.cache);
    let cached = Cache::read(&mode.cache).expect("read").expect("cache");
    assert_eq!(cached.chain, chain);
    assert_eq!(
        cached.seeds,
        [SeedMember {
            address: addr.clone(),
            name: "hub1".into()
        }]
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&mode.cache)
            .expect("stat")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    // The core started from it dials the seed.
    let core = ServiceCore::with_peers(
        cfg.node.clone(),
        cfg.peers.clone(),
        Incarnation(1),
        Clock::new().now(),
    );
    assert_eq!(
        core.dial_peers()
            .iter()
            .map(|(m, a)| (m.name.as_str(), a.as_str()))
            .collect::<Vec<_>>(),
        [("hub1", addr.as_str())]
    );

    // Restart with the seed down: the cache is enough.
    seed_task.abort();
    let _ = seed_task.await;
    assert!(ServiceConfig::seed_plan(&path).expect("plan").is_none());
    let again = tokio::time::timeout(
        Duration::from_secs(5),
        ServiceConfig::load_or_bootstrap(&path),
    )
    .await
    .expect("no seed contacted")
    .expect("loads from the cache");
    assert_eq!(again.node.network, cfg.node.network);
    assert_eq!(again.peers, cfg.peers);
    let _ = std::fs::remove_dir_all(&dir);
}

/// One bootstrap round of x against a seed serving `chain` with `seed_cert`; the errors, and that nothing was cached.
async fn refused(test: &str, seed_cert: &TestCert, x: &TestCert, chain: Vec<ChainEntry>) -> String {
    let hub = cert("hub1");
    let dir = scratch(test);
    write_identity(&dir, x);
    let (addr, task) = seed(seed_cert, &[("hub1", &hub), ("x", x)], chain).await;
    let path = write_service_toml(&dir, &[(&addr, None)]);
    let plan = ServiceConfig::seed_plan(&path)
        .expect("plan")
        .expect("a bootstrap");
    let errors = bootstrap::attempt(&plan)
        .await
        .expect_err("refused")
        .join("\n");
    assert!(!plan.cache.exists(), "nothing cached");
    task.abort();
    let _ = std::fs::remove_dir_all(&dir);
    errors
}

#[tokio::test]
async fn a_chain_not_signed_by_the_admin_key_is_refused() {
    let (hub, x) = (cert("hub1"), cert("x"));
    let net = network(&hub.sha256, Role::Service, &x.sha256);
    let chain = linear_chain(vec![signed(
        config(&net, 1, &OTHER_ADMIN, &[]),
        &OTHER_ADMIN,
    )]);
    let e = refused("admin", &hub, &x, chain).await;
    assert!(
        e.contains("root config not under the pinned admin key"),
        "{e}"
    );
}

#[tokio::test]
async fn a_config_without_this_service_member_is_refused() {
    let (hub, x) = (cert("hub1"), cert("x"));
    // x listed as a leaf.
    let net = network(&hub.sha256, Role::Leaf, &x.sha256);
    let chain = linear_chain(vec![signed(config(&net, 1, &ADMIN, &[]), &ADMIN)]);
    let e = refused("role", &hub, &x, chain).await;
    assert!(e.contains("lists x with role leaf, not service"), "{e}");
    // x pinned to another certificate.
    let other = cert("x");
    let net = network(&hub.sha256, Role::Service, &other.sha256);
    let chain = linear_chain(vec![signed(config(&net, 1, &ADMIN, &[]), &ADMIN)]);
    let e = refused("cert", &hub, &x, chain).await;
    assert!(
        e.contains(&format!("pins x to cert_sha256 [{}]", other.sha256)),
        "{e}"
    );
}

/// The service member and the seed pinned by their public keys (`key_sha256`) only: the round verifies.
#[tokio::test]
async fn key_pins_identify_the_service_and_the_seed() {
    let (hub, x) = (cert("hub1"), cert("x"));
    let mut net = network(&hub.sha256, Role::Service, &x.sha256);
    for (m, c) in net.members.iter_mut().zip([&hub, &x]) {
        m.cert_sha256.clear();
        m.key_sha256 = vec![c.key_sha256.clone()];
    }
    let chain = linear_chain(vec![signed(config(&net, 1, &ADMIN, &[]), &ADMIN)]);
    let dir = scratch("keys");
    write_identity(&dir, &x);
    let (addr, task) = seed(&hub, &[("hub1", &hub), ("x", &x)], chain.clone()).await;
    let path = write_service_toml(&dir, &[(&addr, None)]);
    let plan = ServiceConfig::seed_plan(&path)
        .expect("plan")
        .expect("a bootstrap");
    let cache = bootstrap::attempt(&plan).await.expect("verified");
    assert_eq!(cache.chain, chain);
    assert_eq!(cache.seeds[0].name, "hub1");
    task.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_seed_whose_certificate_is_no_member_pin_is_refused() {
    let (hub, x, rogue) = (cert("hub1"), cert("x"), cert("hub1"));
    let net = network(&hub.sha256, Role::Service, &x.sha256);
    let chain = linear_chain(vec![signed(config(&net, 1, &ADMIN, &[]), &ADMIN)]);
    let e = refused("pin", &rogue, &x, chain).await;
    assert!(
        e.contains(&format!(
            "the seed's certificate {} is not pinned",
            rogue.sha256
        )),
        "{e}"
    );
    assert!(e.contains("seed abandoned"), "{e}");
}

/// In-memory links: a dial hands the far end to the hub's runner as an inbound link from `me`.
struct MemConnector {
    me: ServerId,
    hub: RunnerHandle<ServerHost>,
}

impl Connector for MemConnector {
    fn connect(&self, _peer: &Member, _address: &str) -> BoxFuture<io::Result<BoxStream>> {
        let hub = self.hub.clone();
        let me = self.me;
        Box::pin(async move {
            let (a, b) = tokio::io::duplex(1 << 20);
            hub.incoming(me, Box::new(b));
            Ok(Box::new(a) as BoxStream)
        })
    }
}

async fn ask<H: Send + 'static, T: Send + 'static>(
    handle: &RunnerHandle<H>,
    f: impl FnOnce(&mut H, Time) -> T + Send + 'static,
) -> T {
    let (tx, rx) = tokio::sync::oneshot::channel();
    handle.call(move |h, now| {
        let _ = tx.send(f(h, now));
    });
    rx.await.expect("runner alive")
}

/// Proposes `c` on the hub until it applies there (a node refuses proposals until it is ready).
async fn propose(hub: &RunnerHandle<ServerHost>, c: NetConfig) {
    let signature = c.sign(&ADMIN);
    let deadline = tokio::time::Instant::now() + WAIT;
    for request in 1.. {
        let (c, signature, version) = (c.clone(), signature.clone(), c.version);
        let applied = ask(hub, move |h: &mut ServerHost, now| {
            h.handle(
                now,
                ServerInput::Node(Input::ProposeNetworkConfig {
                    request: RequestId(request),
                    config: c,
                    signature,
                    expect_head: None,
                }),
            );
            h.network_chain().last().map(ChainEntry::version) == Some(version)
        })
        .await;
        if applied {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "v{version} not applied"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
        let v = ask(hub, |h: &mut ServerHost, _| {
            h.network_chain().last().map(ChainEntry::version)
        })
        .await;
        if v == Some(version) {
            return;
        }
    }
}

fn cached_version(path: &Path) -> u64 {
    Cache::read(path)
        .ok()
        .flatten()
        .and_then(|c| c.chain.last().map(ChainEntry::version))
        .unwrap_or(0)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_runner_rewrites_the_cache_when_a_newer_config_applies() {
    let dir = scratch("refresh");
    let x = cert("x");
    write_identity(&dir, &x);
    let net = network(&format!("{:064x}", 1), Role::Service, &x.sha256);
    let v1 = config(&net, 1, &ADMIN, &[]);
    let v2 = config(&net, 2, &ADMIN, &["Echo"]);
    let path = write_service_toml(&dir, &[("hub1:7000", Some("hub1"))]);
    let cache_file = dir.join("network-cache.json");
    Cache {
        chain: linear_chain(vec![signed(v1.clone(), &ADMIN)]),
        seeds: vec![SeedMember {
            address: "hub1:7000".into(),
            name: "hub1".into(),
        }],
    }
    .write(&cache_file)
    .expect("cache");

    // The service starts from the cache; its keeper follows the node's chain.
    let cfg = ServiceConfig::load(&path).expect("loads from the cache");
    let keeper = cfg.network_cache().expect("seed mode keeps a cache");
    assert_eq!(keeper.path(), cache_file);
    assert_eq!(cfg.peers.get("hub1").map(String::as_str), Some("hub1:7000"));

    let clock = Clock::new();
    let now = clock.now();
    let mut hub_node = NodeConfig::with_defaults("hub1", ServerId(1), net.clone());
    hub_node.admin_key = Some(public_key(&ADMIN));
    let (server, out) = Server::new(
        hub_node,
        ServerConfig::new("hub1.testnet", "testnet"),
        Incarnation(now.wall_ms + 1),
        now,
    );
    let hub = Runner::with_clock(
        ServerHost::new(server, out, Vec::new()),
        Arc::new(NoDial),
        clock,
    );
    let hub_handle = hub.handle();
    tokio::spawn(hub.run(|_, _, _| {}));
    // The network runs v1, the config of the cache, when x starts.
    propose(&hub_handle, v1).await;

    let core = ServiceCore::with_peers(cfg.node, cfg.peers, Incarnation(now.wall_ms + 900), now);
    let mut x_runner = Runner::with_clock(
        core,
        Arc::new(MemConnector {
            me: ServerId(900),
            hub: hub_handle.clone(),
        }),
        clock,
    );
    x_runner.keep_network_cache(keeper);
    let x_handle = x_runner.handle();
    tokio::spawn(x_runner.run(|_, _, _| {}));

    wait_for(&x_handle, "v1 on x", 1).await;
    assert_eq!(cached_version(&cache_file), 1);
    propose(&hub_handle, v2).await;
    wait_for(&x_handle, "v2 on x", 2).await;
    let deadline = tokio::time::Instant::now() + WAIT;
    while cached_version(&cache_file) != 2 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the cache was not rewritten"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let cached = Cache::read(&cache_file).expect("read").expect("cache");
    assert_eq!(cached.chain.len(), 2);
    assert_eq!(cached.seeds.len(), 1, "the seeds are kept");
    // The rewritten cache is still a valid start.
    let restarted = ServiceConfig::load(&path).expect("loads from the rewritten cache");
    assert_eq!(restarted.node.network.members.len(), 2);
    x_handle.stop();
    hub_handle.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Waits until the chain `handle`'s host runs reaches `version`.
async fn wait_for<H: Host>(handle: &RunnerHandle<H>, what: &str, version: u64) {
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let v = ask(handle, |h: &mut H, _| {
            h.network_chain().last().map_or(0, ChainEntry::version)
        })
        .await;
        if v >= version {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A hub dials nobody here.
struct NoDial;

impl Connector for NoDial {
    fn connect(&self, _peer: &Member, _address: &str) -> BoxFuture<io::Result<BoxStream>> {
        Box::pin(async { Err(io::Error::other("no dialling")) })
    }
}
