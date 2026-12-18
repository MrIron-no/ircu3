//! Docker adversarial integration suite, written from the design: faults on real
//! containers (`docker pause`, partition + netem delay, rolling kill/restart under load), a peer
//! with an unpinned certificate, the admin API on a release build and with malformed input, and
//! hostile IRC clients.
//!
//! Docker only: every test returns at once, printing a note, unless `IRCU3_DOCKER=1`. Scenarios
//! run on one `DockerBackend` through `run_one` (no simulator seeds). They need the test image
//! (`just docker-build`); the release-build probe uses `IRCU3_RELEASE_IMAGE` (default
//! `ircu3:release`) and builds it with `docker build -f docker/Dockerfile` when it is missing.
//!
//! Run: `IRCU3_DOCKER=1 IRCU3_TOPOLOGY=full cargo nextest run -p ircu3-scenarios --test
//! docker_adversarial --test-threads 1`.

#![allow(clippy::disallowed_types, clippy::disallowed_methods)]

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, ensure};
use ircu3_harness::docker::{
    DockerCluster, container_name, host_ip_from, network_name, new_run_id,
};
use ircu3_harness::docker_backend::image_from;
use ircu3_harness::irc::line::parse;
use ircu3_harness::network::InjectOp;
use ircu3_harness::topology::Role;
use ircu3_harness::{DockerBackend, IrcConnectOpts, NodeOverrides, Topology};
use ircu3_scenarios::{Ctx, IrcLines, run_one, seed_from_run_id, split_groups, topology};
use ircu3_sim::workload::WorkloadConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;

const READY: Duration = Duration::from_secs(60);
const LINE: Duration = Duration::from_secs(10);
/// The one PRIVMSG the raw attacker sends as a genuine separate command.
const LEGIT: &str = "pwned-lf";

fn docker_enabled() -> bool {
    std::env::var("IRCU3_DOCKER").is_ok_and(|v| v == "1")
}

/// Runs `f` on a fresh Docker backend and topology (from `IRCU3_TOPOLOGY`), or skips.
fn run_docker<F>(name: &str, f: F)
where
    F: AsyncFn(&mut Ctx) -> anyhow::Result<()> + Sync,
{
    if !docker_enabled() {
        eprintln!("{name}: skipped (IRCU3_DOCKER is not 1)");
        return;
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let backend = DockerBackend::new().unwrap_or_else(|e| panic!("{name}: docker backend: {e:#}"));
    let seed = seed_from_run_id(backend.run_id());
    let run = backend.run_id().to_string();
    if let Err(text) = rt.block_on(run_one(Box::new(backend), topology(), seed, &f)) {
        panic!("SCENARIO FAILURE scenario={name} backend=docker run_id={run}\n{text}");
    }
}

/// Runs `f` on a plain runtime, or skips (tests that manage their own containers).
fn run_plain<F>(name: &str, f: F)
where
    F: std::future::Future<Output = anyhow::Result<()>>,
{
    if !docker_enabled() {
        eprintln!("{name}: skipped (IRCU3_DOCKER is not 1)");
        return;
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    if let Err(e) = rt.block_on(f) {
        panic!("SCENARIO FAILURE scenario={name} backend=docker\n{e:#}");
    }
}

fn workload(ops: usize) -> WorkloadConfig {
    WorkloadConfig {
        ops,
        ..WorkloadConfig::default()
    }
}

async fn start(ctx: &mut Ctx) -> anyhow::Result<()> {
    ctx.start().await?;
    ctx.wait_ready().await
}

fn run_id_of(ctx: &Ctx) -> anyhow::Result<String> {
    ctx.net
        .label()
        .split_once("run=")
        .map(|(_, id)| id.trim().to_string())
        .context("backend label has no run id")
}

fn names(ctx: &Ctx, role: Role) -> Vec<String> {
    ctx.topology
        .members()
        .into_iter()
        .filter(|m| m.role == role)
        .map(|m| m.name)
        .collect()
}

fn without(all: &[String], gone: &str) -> Vec<String> {
    all.iter().filter(|n| *n != gone).cloned().collect()
}

async fn docker_cli(args: &[&str]) -> anyhow::Result<(bool, String)> {
    let out = tokio::process::Command::new("docker")
        .args(args)
        .output()
        .await
        .with_context(|| format!("running docker {args:?}"))?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok((out.status.success(), text))
}

async fn docker_ok(args: &[&str]) -> anyhow::Result<String> {
    let (ok, text) = docker_cli(args).await?;
    ensure!(ok, "docker {args:?} failed: {text}");
    Ok(text)
}

/// `host:port` the container's `port` (e.g. `8080/tcp`) is published on.
async fn published(run_id: &str, node: &str, port: &str) -> anyhow::Result<String> {
    let text = docker_ok(&["port", &container_name(run_id, node), port]).await?;
    let first = text.lines().next().context("no published port")?;
    let port = first.rsplit(':').next().context("malformed port line")?;
    let host = host_ip_from(std::env::var("IRCU3_HOST_IP").ok().as_deref());
    Ok(format!("{host}:{port}"))
}

/// Minimal HTTP/1.1 client: `(status, body)`. Sends the harness admin token (ircd refuses the API without it on a
/// non-loopback listener).
async fn http(
    addr: &str,
    method: &str,
    path: &str,
    content_type: &str,
    body: &[u8],
) -> anyhow::Result<(u16, String)> {
    let io = async {
        let mut s = TcpStream::connect(addr).await?;
        let head = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nAuthorization: Bearer {}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n",
            ircu3_harness::admin_auth::admin_token(),
            body.len()
        );
        s.write_all(head.as_bytes()).await?;
        // A server may answer and close before reading a huge body.
        let _ = s.write_all(body).await;
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw).await;
        anyhow::Ok(raw)
    };
    let raw = tokio::time::timeout(Duration::from_secs(20), io)
        .await
        .context("http timeout")??;
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| text.strip_prefix("HTTP/1.0 "))
        .and_then(|r| r.get(..3))
        .and_then(|c| c.parse().ok())
        .with_context(|| format!("no HTTP status in {text:?}"))?;
    let body = text
        .split_once("\r\n\r\n")
        .map_or("", |(_, b)| b)
        .to_string();
    Ok((status, body))
}

// ---------------------------------------------------------------------------------------------
// Faults

/// `docker pause` a hub for 10 s while the others carry load, then unpause.
async fn pause_hub_under_load(ctx: &mut Ctx) -> anyhow::Result<()> {
    start(ctx).await?;
    let all = ctx.net.nodes();
    let hub = names(ctx, Role::Hub)
        .get(1)
        .cloned()
        .context("need two hubs")?;
    let others = without(&all, &hub);
    ctx.run_workload(&all, &workload(40)).await?;
    ctx.net.pause(&hub).await?;
    let paused_at = Instant::now();
    loop {
        ctx.run_workload(&others, &workload(15)).await?;
        if paused_at.elapsed() >= Duration::from_secs(10) {
            break;
        }
    }
    ctx.net.resume(&hub).await?;
    ctx.net.wait_ready(&hub, READY).await?;
    ctx.run_workload(&all, &workload(40)).await?;
    ensure!(
        !ctx.history.confirmed().is_empty(),
        "no injection was confirmed"
    );
    let (report, _) = ctx.converge_and_check().await?;
    ensure!(
        report.nodes == all,
        "not all nodes converged: {:?}",
        report.nodes
    );
    Ok(())
}

#[test]
fn pause_hub_10s_under_load_converges() {
    run_docker("pause_hub_10s_under_load_converges", pause_hub_under_load);
}

/// A partition and 200 ms of netem delay on every node at once; load on both sides; heal while
/// the delay is still on, converge, then clear the delay and converge again.
async fn partition_with_delay(ctx: &mut Ctx) -> anyhow::Result<()> {
    start(ctx).await?;
    let all = ctx.net.nodes();
    let [a, b] = split_groups(&ctx.topology);
    for n in &all {
        ctx.net.delay(n, 200).await?;
    }
    ctx.net.partition(vec![a.clone(), b.clone()]).await?;
    ctx.run_workload(&a, &workload(30)).await?;
    ctx.run_workload(&b, &workload(30)).await?;
    ctx.sleep(3_000).await?;
    ctx.net.heal().await?;
    ctx.run_workload(&all, &workload(20)).await?;
    ensure!(
        !ctx.history.confirmed().is_empty(),
        "no injection was confirmed"
    );
    let (report, _) = ctx.converge_and_check().await?;
    ensure!(report.nodes == all, "not all nodes converged (delay on)");
    for n in &all {
        ctx.net.delay(n, 0).await?;
    }
    ctx.run_workload(&all, &workload(10)).await?;
    let (report, _) = ctx.converge_and_check().await?;
    ensure!(report.nodes == all, "not all nodes converged (delay off)");
    Ok(())
}

#[test]
fn partition_plus_200ms_delay_converges() {
    run_docker("partition_plus_200ms_delay_converges", partition_with_delay);
}

/// Every node is killed and restarted in turn, with load before, during and after each outage,
/// and `wait_ready` between. One crash at a time.
async fn rolling_restart(ctx: &mut Ctx) -> anyhow::Result<()> {
    start(ctx).await?;
    let all = ctx.net.nodes();
    for victim in &all {
        ctx.run_workload(&all, &workload(10)).await?;
        let before = ctx.net.state(victim).await?.incarnation;
        ctx.net.kill(victim).await?;
        let rest = without(&all, victim);
        ctx.run_workload(&rest, &workload(10)).await?;
        ctx.net.restart(victim, NodeOverrides::default()).await?;
        ctx.net.wait_ready(victim, READY).await?;
        let after = ctx.net.state(victim).await?.incarnation;
        ensure!(after > before, "{victim}: incarnation did not advance");
    }
    ctx.run_workload(&all, &workload(30)).await?;
    ensure!(
        !ctx.history.confirmed().is_empty(),
        "no injection was confirmed"
    );
    let (report, _) = ctx.converge_and_check().await?;
    ensure!(
        report.nodes == all,
        "not all nodes converged: {:?}",
        report.nodes
    );
    Ok(())
}

#[test]
fn rolling_restart_of_every_node_under_load() {
    run_docker("rolling_restart_of_every_node_under_load", rolling_restart);
}

// ---------------------------------------------------------------------------------------------
// Unpinned certificate

/// Removes the impostor container (and its temp dir) on every exit path.
struct Impostor {
    name: String,
    dir: PathBuf,
}

impl Drop for Impostor {
    fn drop(&mut self) {
        let _ = std::process::Command::new("docker")
            .args(["rm", "-f", &self.name])
            .output();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Established peers of `node`, as sorted debug strings.
async fn established_peers(ctx: &mut Ctx, node: &str) -> anyhow::Result<Vec<String>> {
    let s = ctx.net.state(node).await?;
    let mut v: Vec<String> = s
        .links
        .iter()
        .filter(|l| l.established)
        .map(|l| format!("{:?}", l.peer))
        .collect();
    v.sort();
    Ok(v)
}

/// A container that answers to a killed member's name but presents a fresh, unpinned
/// certificate must never get a link, from either direction, and must not disturb the others.
async fn unpinned_certificate_refused(ctx: &mut Ctx) -> anyhow::Result<()> {
    start(ctx).await?;
    let run = run_id_of(ctx)?;
    let all = ctx.net.nodes();
    let victim = names(ctx, Role::Leaf)
        .last()
        .cloned()
        .context("need a leaf")?;
    let victim_id = format!("{:?}", ctx.net.state(&victim).await?.server_id);
    let live = without(&all, &victim);
    let mut before = Vec::new();
    for n in &live {
        let peers = established_peers(ctx, n).await?;
        before.push(
            peers
                .into_iter()
                .filter(|p| *p != victim_id)
                .collect::<Vec<_>>(),
        );
    }

    // Config of the impostor: the real network.toml and the victim's node.toml (both copied
    // from the containers), with a fresh certificate generated now.
    let dir = std::env::temp_dir().join(format!("ircu3-impostor-{run}"));
    let etc = dir.join("etc");
    std::fs::create_dir_all(etc.join("certs"))?;
    let hub = names(ctx, Role::Hub).first().cloned().context("hub")?;
    let src = |n: &str, f: &str| format!("{}:/etc/ircu3/{f}", container_name(&run, n));
    docker_ok(&[
        "cp",
        &src(&hub, "network.toml"),
        etc.join("network.toml").to_str().context("path")?,
    ])
    .await?;
    docker_ok(&[
        "cp",
        &src(&victim, "node.toml"),
        etc.join("node.toml").to_str().context("path")?,
    ])
    .await?;
    let fresh = ircu3_harness::certs::generate_member_cert(&victim);
    std::fs::write(etc.join(format!("certs/{victim}.crt")), &fresh.cert_pem)?;
    std::fs::write(etc.join(format!("certs/{victim}.key")), &fresh.key_pem)?;
    let real = std::fs::read_to_string(etc.join("network.toml"))?;
    ensure!(
        !real.contains(&fresh.sha256_hex),
        "fresh certificate is pinned?"
    );

    ctx.net.kill(&victim).await?;
    let name = format!("{}-impostor", container_name(&run, &victim));
    let guard = Impostor {
        name: name.clone(),
        dir: dir.clone(),
    };
    let image = image_from(std::env::var("IRCU3_IMAGE").ok().as_deref());
    let label = format!("ircu3.run_id={run}");
    let net = network_name(&run);
    docker_ok(&[
        "create",
        "--name",
        &name,
        "--label",
        &label,
        "--network",
        &net,
        "--network-alias",
        &victim,
        "--hostname",
        &victim,
        &image,
    ])
    .await?;
    docker_ok(&[
        "cp",
        &format!("{}/.", etc.display()),
        &format!("{name}:/etc/ircu3/"),
    ])
    .await?;
    docker_ok(&["start", &name]).await?;

    // Give both sides several connection attempts.
    ctx.sleep(12_000).await?;
    let running = docker_ok(&["inspect", "-f", "{{.State.Running}}", &name]).await?;
    ensure!(
        running.trim() == "true",
        "impostor is not running (invalid test setup): {}",
        docker_ok(&["logs", &name]).await.unwrap_or_default()
    );
    for (n, was) in live.iter().zip(&before) {
        let now = established_peers(ctx, n).await?;
        ensure!(
            !now.contains(&victim_id),
            "{n} established a link to the impostor presenting an unpinned certificate"
        );
        ensure!(
            now == *was,
            "{n}: links changed while the impostor knocked: {was:?} -> {now:?}"
        );
    }

    // Positive control: the real member comes back and links normally.
    docker_ok(&["rm", "-f", &name]).await?;
    drop(guard);
    ctx.net.restart(&victim, NodeOverrides::default()).await?;
    ctx.net.wait_ready(&victim, READY).await?;
    ctx.wait_linked().await?;
    ctx.run_workload(&all, &workload(20)).await?;
    ctx.converge_and_check().await?;
    Ok(())
}

#[test]
fn peer_with_unpinned_certificate_is_refused() {
    run_docker(
        "peer_with_unpinned_certificate_is_refused",
        unpinned_certificate_refused,
    );
}

// ---------------------------------------------------------------------------------------------
// Admin API

/// Release image: test-control endpoints are not compiled in, so they answer 404.
async fn release_probe() -> anyhow::Result<()> {
    let image = std::env::var("IRCU3_RELEASE_IMAGE").unwrap_or_else(|_| "ircu3:release".into());
    let (have, _) = docker_cli(&["image", "inspect", &image]).await?;
    if !have {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let out = tokio::process::Command::new("docker")
            .args(["build", "-f", "docker/Dockerfile", "-t", &image, "."])
            .current_dir(&root)
            .output()
            .await?;
        ensure!(
            out.status.success(),
            "docker build of {image} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let topo = Topology::custom(1, 0, 0)?;
    let run = new_run_id();
    let cluster = DockerCluster::create(&run, &topo, &image).await?;
    let result = async {
        cluster.start_all().await?;
        let base = cluster.admin_url("hub1").await?;
        let addr = base.trim_start_matches("http://").to_string();
        // /state is served (the node is up), then every test-control path is absent.
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Ok((200, _)) = http(&addr, "GET", "/state", "", b"").await {
                break;
            }
            ensure!(
                Instant::now() < deadline,
                "release node never served /state: {}",
                cluster.logs("hub1").await.unwrap_or_default()
            );
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        let probes: [(&str, &str, &[u8]); 11] = [
            ("POST", "/inject", br#"{"op":"probe","value":1}"#),
            ("POST", "/inject", b"{not json"),
            ("GET", "/inject", b""),
            ("GET", "/audit?since=0", b""),
            ("POST", "/clock", br#"{"offset_ms":5}"#),
            ("GET", "/clients", b""),
            ("GET", "/clients/", b""),
            ("GET", "/trace", b""),
            ("POST", "/trace", br#"{"frames":true}"#),
            ("POST", "/links/drop", br#"{"peer":"hub2"}"#),
            ("POST", "/links/drop", b""),
        ];
        for (method, path, body) in probes {
            let (status, resp) = http(&addr, method, path, "application/json", body).await?;
            ensure!(
                status == 404,
                "{method} {path} on release build: {status} {resp}"
            );
        }
        let (status, _) = http(&addr, "GET", "/state", "", b"").await?;
        ensure!(status == 200, "/state after probes: {status}");
        ensure!(
            cluster.is_running("hub1").await?,
            "release node died after probes"
        );
        anyhow::Ok(())
    }
    .await;
    let _ = cluster.destroy().await;
    result
}

#[test]
fn test_control_endpoints_absent_on_release_build() {
    run_plain(
        "test_control_endpoints_absent_on_release_build",
        release_probe(),
    );
}

/// Malformed `/inject` bodies get a 4xx, never kill or wedge the node.
async fn malformed_inject(ctx: &mut Ctx) -> anyhow::Result<()> {
    start(ctx).await?;
    let run = run_id_of(ctx)?;
    let node = "hub1";
    let addr = published(&run, node, "8080/tcp").await?;
    let incarnation = ctx.net.state(node).await?.incarnation;
    let nested = "[".repeat(200_000);
    let big = vec![b'a'; 3 * 1024 * 1024];
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("truncated", b"{".to_vec()),
        ("empty", Vec::new()),
        ("null", b"null".to_vec()),
        ("array", b"[]".to_vec()),
        ("missing field", br#"{"op":"probe"}"#.to_vec()),
        ("negative", br#"{"op":"probe","value":-1}"#.to_vec()),
        ("string value", br#"{"op":"probe","value":"x"}"#.to_vec()),
        (
            "u64 overflow",
            br#"{"op":"probe","value":18446744073709551616}"#.to_vec(),
        ),
        ("float", br#"{"op":"probe","value":1e999}"#.to_vec()),
        ("unknown op", br#"{"op":"rm_rf"}"#.to_vec()),
        ("no op", br#"{"value":1}"#.to_vec()),
        (
            "bad session",
            br#"{"op":"quit","session":"zz","reason":"x"}"#.to_vec(),
        ),
        ("invalid utf-8", vec![0xff, 0xfe, 0xfd, b'{', 0x80]),
        ("deep nesting", nested.into_bytes()),
        ("oversized", big),
    ];
    for (what, body) in &cases {
        let (status, resp) = http(&addr, "POST", "/inject", "application/json", body).await?;
        ensure!(
            (400..500).contains(&status),
            "{what}: expected 4xx, got {status} {resp:?}"
        );
        let (s, _) = http(&addr, "GET", "/state", "", b"").await?;
        ensure!(s == 200, "{what}: /state returned {s} afterwards");
    }
    let (status, _) = http(&addr, "GET", "/inject", "", b"").await?;
    ensure!(
        (400..500).contains(&status),
        "GET /inject: expected 4xx, got {status}"
    );
    ensure!(
        ctx.net.state(node).await?.incarnation == incarnation,
        "{node} restarted while handling malformed input"
    );
    // The node still works: a real injection is confirmed and the network converges.
    let results = ctx.run_workload(&ctx.net.nodes(), &workload(15)).await?;
    ensure!(
        results.iter().any(|r| r.is_confirmed()),
        "no injection confirmed after the malformed bodies"
    );
    ctx.converge_and_check().await?;
    Ok(())
}

#[test]
fn malformed_inject_json_is_4xx_and_node_survives() {
    run_docker(
        "malformed_inject_json_is_4xx_and_node_survives",
        malformed_inject,
    );
}

// ---------------------------------------------------------------------------------------------
// IRC adversaries

/// `PING`s `client` and reports whether a `PONG` came back (the connection is alive).
async fn alive(
    ctx: &mut Ctx,
    lines: &mut IrcLines,
    client: ircu3_harness::ClientId,
    token: &str,
) -> bool {
    if ctx
        .net
        .irc_send(client, &format!("PING :{token}"))
        .await
        .is_err()
    {
        return false;
    }
    let t = token.to_string();
    lines
        .expect(
            ctx.net.as_mut(),
            client,
            "PONG",
            Duration::from_secs(4),
            move |l| l.command == "PONG" && l.params.last().is_some_and(|p| *p == t),
        )
        .await
        .is_ok()
}

/// A 10 KB line is answered with 417 or the connection is dropped; nothing of it reaches the
/// channel and other clients keep working.
async fn irc_oversized_line(ctx: &mut Ctx) -> anyhow::Result<()> {
    start(ctx).await?;
    let leaf = names(ctx, Role::Leaf).last().cloned().context("leaf")?;
    let mut lines = IrcLines::new();
    let net = ctx.net.as_mut();
    let evil = net.irc_connect("hub1", IrcConnectOpts::new("evil")).await?;
    let b = net.irc_connect(&leaf, IrcConnectOpts::new("bob")).await?;
    let c = net
        .irc_connect("hub1", IrcConnectOpts::new("carol"))
        .await?;
    for (id, nick) in [(evil, "evil"), (b, "bob"), (c, "carol")] {
        net.irc_send(id, "JOIN #big").await?;
        lines
            .expect(net, id, "own JOIN", LINE, move |l| {
                l.command == "JOIN" && l.prefix.as_deref().is_some_and(|p| p.starts_with(nick))
            })
            .await?;
    }
    // Drain everything so far for the bystanders.
    lines.all(net, b).await?;
    lines.all(net, c).await?;

    net.irc_send(evil, &format!("PRIVMSG #big :{}", "x".repeat(10 * 1024)))
        .await?;
    // 417, or the server drops the connection.
    let got_417 = lines
        .expect(net, evil, "417", Duration::from_secs(5), |l| {
            l.command == "417"
        })
        .await
        .is_ok();
    let evil_alive = alive(ctx, &mut lines, evil, "t1").await;
    ensure!(
        got_417 || !evil_alive,
        "10 KB line: neither 417 nor a dropped connection (alive={evil_alive})"
    );

    // Bystanders are unaffected: bob talks, carol hears it, and nobody saw the payload.
    let net = ctx.net.as_mut();
    net.irc_send(b, "PRIVMSG #big :still-here").await?;
    lines
        .expect(net, c, "bob's message", LINE, |l| {
            l.command == "PRIVMSG" && l.params.last().is_some_and(|t| t == "still-here")
        })
        .await?;
    for (id, who) in [(b, "bob"), (c, "carol")] {
        for l in lines.all(net, id).await? {
            ensure!(
                !l.contains("xxxxxxxxxxxxxxxxxxxx"),
                "{who} received part of the oversized line: {:.80}",
                l
            );
        }
    }

    // A far larger blob without a newline closes only the sender.
    let evil2 = net
        .irc_connect("hub1", IrcConnectOpts::new("evil2"))
        .await?;
    let _ = net.irc_send(evil2, &"y".repeat(200 * 1024)).await;
    let evil2_alive = alive(ctx, &mut lines, evil2, "t2").await;
    ensure!(
        !evil2_alive,
        "a 200 KB line without newline kept the connection open"
    );
    let net = ctx.net.as_mut();
    net.irc_send(c, "PRIVMSG #big :after-blob").await?;
    lines
        .expect(net, b, "carol's message", LINE, |l| {
            l.command == "PRIVMSG" && l.params.last().is_some_and(|t| t == "after-blob")
        })
        .await?;
    ctx.converge_and_check().await?;
    Ok(())
}

#[test]
fn irc_oversized_line_dropped_or_417_without_collateral() {
    run_docker(
        "irc_oversized_line_dropped_or_417_without_collateral",
        irc_oversized_line,
    );
}

/// A client floods PRIVMSG. The design records that there is no client flood control yet
/// (risks), so this asserts what must hold regardless: the server survives, other
/// clients keep being served promptly, the mesh converges, and the flood is bounded by what was
/// sent. How much of it was delivered is printed.
async fn irc_privmsg_flood(ctx: &mut Ctx) -> anyhow::Result<()> {
    const SENT: usize = 1_500;
    start(ctx).await?;
    let leaf = names(ctx, Role::Leaf).last().cloned().context("leaf")?;
    let mut lines = IrcLines::new();
    let net = ctx.net.as_mut();
    let flooder = net
        .irc_connect("hub1", IrcConnectOpts::new("flooder"))
        .await?;
    let obs = net.irc_connect(&leaf, IrcConnectOpts::new("obs")).await?;
    let by = net
        .irc_connect("hub1", IrcConnectOpts::new("bystander"))
        .await?;
    for (id, nick) in [(flooder, "flooder"), (obs, "obs")] {
        net.irc_send(id, "JOIN #flood").await?;
        lines
            .expect(net, id, "own JOIN", LINE, move |l| {
                l.command == "JOIN" && l.prefix.as_deref().is_some_and(|p| p.starts_with(nick))
            })
            .await?;
    }
    let started = Instant::now();
    for i in 0..SENT {
        if net
            .irc_send(
                flooder,
                &format!("PRIVMSG #flood :flood-{i} {}", "z".repeat(100)),
            )
            .await
            .is_err()
        {
            eprintln!("flooder was disconnected after {i} messages");
            break;
        }
    }
    eprintln!("flood sent in {:?}", started.elapsed());
    // A bystander on the flooded server is still served while the flood is processed.
    let t = Instant::now();
    net.irc_send(by, "PRIVMSG obs :ping-from-bystander").await?;
    lines
        .expect(
            net,
            obs,
            "bystander message",
            Duration::from_secs(20),
            |l| {
                l.command == "PRIVMSG"
                    && l.params.last().is_some_and(|t| t == "ping-from-bystander")
            },
        )
        .await?;
    eprintln!("bystander message delivered in {:?}", t.elapsed());
    ctx.sleep(3_000).await?;
    let net = ctx.net.as_mut();
    let got = lines
        .all(net, obs)
        .await?
        .iter()
        .filter(|l| l.contains(" PRIVMSG #flood :flood-"))
        .count();
    eprintln!("observer received {got} of {SENT} flood messages");
    ensure!(got <= SENT, "more flood messages than were sent: {got}");
    for n in ctx.net.nodes() {
        let s = ctx.net.state(&n).await?;
        ensure!(
            s.ready && s.halted.is_none(),
            "{n} not healthy after the flood"
        );
    }
    ctx.converge_and_check().await?;
    Ok(())
}

#[test]
fn irc_privmsg_flood_does_not_hurt_others() {
    run_docker("irc_privmsg_flood_does_not_hurt_others", irc_privmsg_flood);
}

/// Reads from `stream` until `done` matches a received line or `timeout` passes.
async fn read_until(
    stream: &mut TcpStream,
    acc: &mut Vec<u8>,
    timeout: Duration,
    done: impl Fn(&str) -> bool,
) -> bool {
    let end = Instant::now() + timeout;
    let mut buf = [0u8; 4096];
    loop {
        if String::from_utf8_lossy(acc).lines().any(&done) {
            return true;
        }
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return false;
        }
        match tokio::time::timeout(left, stream.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => {
                acc.extend_from_slice(&buf[..n]);
                // Answer PINGs so registration completes.
                for l in String::from_utf8_lossy(&buf[..n]).lines() {
                    if let Some(t) = l.strip_prefix("PING ") {
                        let _ = stream.write_all(format!("PONG {t}\r\n").as_bytes()).await;
                    }
                }
            }
            _ => return false,
        }
    }
}

/// Lines `victim` received that are not plain protocol lines: a line that has a CR/NUL inside,
/// or that is a PRIVMSG/NOTICE that is not the expected one. A server's own NOTICE (a prefix
/// without `!`, e.g. the welcome's `Highest connection count`) is not a forgery: a line split out
/// of a topic has no prefix or a user's.
fn forged(lines: &[String], allowed_privmsg: &[&str]) -> Vec<String> {
    lines
        .iter()
        .filter(|raw| {
            if raw.contains(['\r', '\0']) {
                return true;
            }
            match parse(raw.as_bytes()) {
                Ok(l)
                    if l.command == "NOTICE"
                        && l.prefix.as_deref().is_some_and(|p| !p.contains('!')) =>
                {
                    false
                }
                Ok(l) if l.command == "PRIVMSG" || l.command == "NOTICE" => !l
                    .params
                    .last()
                    .is_some_and(|t| allowed_privmsg.contains(&t.as_str())),
                Ok(_) => false,
                Err(_) => true,
            }
        })
        .cloned()
        .collect()
}

/// CR/LF in a topic (typed by a raw client with a bare CR, and injected by a mesh peer with
/// CRLF, as is possible from a hostile server) must never split into extra lines that other
/// clients receive. Peer strings are untrusted at render time (notes).
async fn irc_crlf_injection_via_topic(ctx: &mut Ctx) -> anyhow::Result<()> {
    start(ctx).await?;
    let run = run_id_of(ctx)?;
    let leaf = names(ctx, Role::Leaf).last().cloned().context("leaf")?;
    let mut lines = IrcLines::new();
    let net = ctx.net.as_mut();
    let victim = net
        .irc_connect(&leaf, IrcConnectOpts::new("victim"))
        .await?;
    net.irc_send(victim, "JOIN #crlf").await?;
    lines
        .expect(net, victim, "own JOIN", LINE, |l| l.command == "JOIN")
        .await?;

    // Raw attacker on hub1: bare CR (and CR NUL) inside the topic text.
    let addr = published(&run, "hub1", "6667/tcp").await?;
    let mut s = TcpStream::connect(&addr).await?;
    let mut acc = Vec::new();
    s.write_all(b"NICK evil\r\nUSER evil 0 * :evil\r\n").await?;
    ensure!(
        read_until(&mut s, &mut acc, LINE, |l| l.contains(" 001 ")).await,
        "attacker did not register: {}",
        String::from_utf8_lossy(&acc)
    );
    s.write_all(b"JOIN #crlf\r\n").await?;
    ensure!(
        read_until(&mut s, &mut acc, LINE, |l| l.contains(" JOIN ")).await,
        "attacker did not join"
    );
    s.write_all(b"TOPIC #crlf :hi\rPRIVMSG #crlf :pwned-cr\r\n")
        .await?;
    s.write_all(b"TOPIC #crlf :hi\r\0PRIVMSG #crlf :pwned-nul\r\n")
        .await?;
    // Two commands in one write: the second is the attacker's own, legitimate PRIVMSG (LEGIT).
    // It is sent as its own line, so it is not an injection.
    s.write_all(b"TOPIC #crlf :real\nPRIVMSG #crlf :pwned-lf\r\n")
        .await?;

    // A hostile mesh peer: topic and nick with CRLF, injected on another node.
    let hub2 = "hub2";
    let sess = ctx.session_id();
    let sess2 = ctx.session_id();
    ctx.inject(
        hub2,
        InjectOp::Register {
            session: sess,
            nick: "mal".into(),
            ident: "mal".into(),
            host: "evil.example".into(),
            realname: "mal".into(),
            account: None,
            invisible: false,
        },
    )
    .await?;
    ctx.inject(
        hub2,
        InjectOp::Register {
            session: sess2,
            nick: "bad\r\nPRIVMSG #crlf :pwned-nick".into(),
            ident: "x\r\nPRIVMSG #crlf :pwned-ident".into(),
            host: "h\r\nPRIVMSG #crlf :pwned-host".into(),
            realname: "r\r\nPRIVMSG #crlf :pwned-real".into(),
            account: None,
            invisible: false,
        },
    )
    .await?;
    for sid in [sess, sess2] {
        ctx.inject(
            hub2,
            InjectOp::Join {
                session: sid,
                channel: "#crlf".into(),
                key: None,
            },
        )
        .await?;
    }
    ctx.inject(
        hub2,
        InjectOp::Topic {
            session: sess,
            channel: "#crlf".into(),
            text: "a\r\nPRIVMSG #crlf :pwned-topic\r\nQUIT :x".into(),
        },
    )
    .await?;
    ctx.inject(
        hub2,
        InjectOp::Part {
            session: sess2,
            channel: "#crlf".into(),
            reason: "bye\r\nPRIVMSG #crlf :pwned-part".into(),
        },
    )
    .await?;
    ctx.inject(
        hub2,
        InjectOp::Quit {
            session: sess,
            reason: "q\r\nPRIVMSG #crlf :pwned-quit".into(),
        },
    )
    .await?;

    // A late joiner gets the topic and names rendered too.
    ctx.converge_and_check().await?;
    let net = ctx.net.as_mut();
    let late = net.irc_connect("hub1", IrcConnectOpts::new("late")).await?;
    net.irc_send(late, "JOIN #crlf").await?;
    ctx.sleep(1_500).await?;
    let net = ctx.net.as_mut();
    let seen_victim = lines.all(net, victim).await?;
    let seen_late = lines.all(net, late).await?;
    // The raw attacker's own view is not a victim, but the server must not have crashed.
    drop(s);
    let bad = forged(&seen_victim, &[LEGIT]);
    ensure!(bad.is_empty(), "victim received forged lines: {bad:#?}");
    let bad = forged(&seen_late, &[LEGIT]);
    ensure!(
        bad.is_empty(),
        "late joiner received forged lines: {bad:#?}"
    );
    for n in ctx.net.nodes() {
        let st = ctx.net.state(&n).await?;
        ensure!(
            st.ready && st.halted.is_none(),
            "{n} unhealthy after CRLF abuse"
        );
    }
    Ok(())
}

#[test]
fn irc_crlf_in_topic_cannot_inject_lines() {
    run_docker(
        "irc_crlf_in_topic_cannot_inject_lines",
        irc_crlf_injection_via_topic,
    );
}

// ---------------------------------------------------------------------------------------------
// Flood throttle (throttle instead of kill, the default)

/// `GET /clients` of `node`: for each client the server lists, `(nick, read_paused)`.
async fn read_pauses(run: &str, node: &str) -> anyhow::Result<Vec<(String, bool)>> {
    let addr = published(run, node, "8080/tcp").await?;
    let (status, body) = http(&addr, "GET", "/clients", "", b"").await?;
    ensure!(status == 200, "GET /clients: {status} {body}");
    Ok(body
        .split('}')
        .filter_map(|obj| {
            let nick = obj.split("\"nick\":\"").nth(1)?.split('"').next()?;
            Some((nick.to_string(), obj.contains("\"read_paused\":true")))
        })
        .collect())
}

/// A flooding client is throttled, not killed. The flooder writes 66 KB of lines in one go, so every read the
/// server makes (16 KiB) is far over the 1024-byte receive-queue limit: IRCu (and `overflow = "kill"`) closes it
/// `Excess Flood` at once; the throttle pauses reading until the queue drains and goes on. (The test nodes run
/// without the input lag, so the queue drains at once and every line arrives.) A client on the same server is
/// served meanwhile, and the flooder is still connected afterwards.
async fn irc_flooder_throttled(ctx: &mut Ctx) -> anyhow::Result<()> {
    const SENT: usize = 600;
    start(ctx).await?;
    let run = run_id_of(ctx)?;
    let leaf = names(ctx, Role::Leaf).last().cloned().context("leaf")?;
    let mut lines = IrcLines::new();
    let net = ctx.net.as_mut();
    let calm = net.irc_connect("hub1", IrcConnectOpts::new("calm")).await?;
    let obs = net.irc_connect(&leaf, IrcConnectOpts::new("obs")).await?;
    for (id, nick) in [(calm, "calm"), (obs, "obs")] {
        net.irc_send(id, "JOIN #thr").await?;
        lines
            .expect(net, id, "own JOIN", LINE, move |l| {
                l.command == "JOIN" && l.prefix.as_deref().is_some_and(|p| p.starts_with(nick))
            })
            .await?;
    }
    let addr = published(&run, "hub1", "6667/tcp").await?;
    let mut s = TcpStream::connect(&addr).await?;
    let mut acc = Vec::new();
    s.write_all(b"NICK flooder\r\nUSER flooder 0 * :flooder\r\n")
        .await?;
    ensure!(
        read_until(&mut s, &mut acc, LINE, |l| l.contains(" 001 ")).await,
        "flooder did not register: {}",
        String::from_utf8_lossy(&acc)
    );
    s.write_all(b"JOIN #thr\r\n").await?;
    ensure!(
        read_until(&mut s, &mut acc, LINE, |l| l.contains(" JOIN ")).await,
        "flooder did not join"
    );
    let net = ctx.net.as_mut();
    lines.all(net, obs).await?;
    let flood: String = (0..SENT)
        .map(|i| format!("PRIVMSG #thr :flood-{i} {}\r\n", "z".repeat(100)))
        .collect();
    s.write_all(flood.as_bytes()).await?;
    // The neighbour is served meanwhile.
    let t = Instant::now();
    net.irc_send(calm, "PRIVMSG #thr :calm-here").await?;
    lines
        .expect(net, obs, "calm's message", Duration::from_secs(5), |l| {
            l.command == "PRIVMSG" && l.params.last().is_some_and(|t| t == "calm-here")
        })
        .await?;
    eprintln!("neighbour's message delivered in {:?}", t.elapsed());
    // Every flood line arrives; the flooder is never closed.
    let mut got = 0;
    let deadline = Instant::now() + Duration::from_secs(30);
    while got < SENT && Instant::now() < deadline {
        ctx.sleep(500).await?;
        got += lines
            .all(ctx.net.as_mut(), obs)
            .await?
            .iter()
            .filter(|l| l.contains(" PRIVMSG #thr :flood-"))
            .count();
    }
    ensure!(got == SENT, "observer received {got} of {SENT} flood lines");
    ensure!(
        !read_until(&mut s, &mut acc, Duration::from_secs(2), |l| l
            .contains("Excess Flood"))
        .await,
        "the flooder was killed: {}",
        String::from_utf8_lossy(&acc)
    );
    s.write_all(b"PING :still\r\n").await?;
    ensure!(
        read_until(&mut s, &mut acc, LINE, |l| l.contains("PONG")
            && l.contains("still"))
        .await,
        "the flooder is not served after its flood"
    );
    let pauses = read_pauses(&run, "hub1").await?;
    ensure!(
        pauses.iter().any(|(n, p)| n == "flooder" && !*p),
        "the flooder is gone or still paused: {pauses:?}"
    );
    for n in ctx.net.nodes() {
        let st = ctx.net.state(&n).await?;
        ensure!(st.ready && st.halted.is_none(), "{n} unhealthy");
    }
    Ok(())
}

#[test]
fn irc_flooder_is_throttled_not_killed() {
    run_docker("irc_flooder_is_throttled_not_killed", irc_flooder_throttled);
}

/// Slowloris-style: connections from one address each park a partial line over the receive-queue limit (it can never
/// drain, so each stays paused). `max_throttled_per_ip` (2) allows two; the third is closed `Excess Flood` at once,
/// like IRCu.
async fn irc_paused_connections_capped_per_ip(ctx: &mut Ctx) -> anyhow::Result<()> {
    start(ctx).await?;
    let run = run_id_of(ctx)?;
    let addr = published(&run, "hub1", "6667/tcp").await?;
    let mut conns = Vec::new();
    for i in 0..3 {
        let mut s = TcpStream::connect(&addr).await?;
        let mut acc = Vec::new();
        s.write_all(format!("NICK slow{i}\r\nUSER slow{i} 0 * :slow\r\n").as_bytes())
            .await?;
        ensure!(
            read_until(&mut s, &mut acc, LINE, |l| l.contains(" 001 ")).await,
            "slow{i} did not register: {}",
            String::from_utf8_lossy(&acc)
        );
        conns.push((s, acc));
    }
    // From the containers' point of view all three come from the same address (the published port's gateway).
    let partial = format!("PRIVMSG #x :{}", "s".repeat(2_000));
    for (i, (s, acc)) in conns.iter_mut().enumerate().take(2) {
        s.write_all(partial.as_bytes()).await?;
        let deadline = Instant::now() + LINE;
        let nick = format!("slow{i}");
        loop {
            let pauses = read_pauses(&run, "hub1").await?;
            if pauses.iter().any(|(n, p)| *n == nick && *p) {
                break;
            }
            ensure!(
                Instant::now() < deadline,
                "{nick} never paused: {pauses:?} {}",
                String::from_utf8_lossy(acc)
            );
            ctx.sleep(200).await?;
        }
    }
    let (s, acc) = conns.get_mut(2).context("third")?;
    s.write_all(partial.as_bytes()).await?;
    ensure!(
        read_until(s, acc, LINE, |l| l.contains("Excess Flood")).await,
        "the third paused connection was not killed: {}",
        String::from_utf8_lossy(acc)
    );
    let pauses = read_pauses(&run, "hub1").await?;
    for nick in ["slow0", "slow1"] {
        ensure!(
            pauses.iter().any(|(n, p)| n == nick && *p),
            "{nick} not paused any more: {pauses:?}"
        );
    }
    ensure!(
        !pauses.iter().any(|(n, _)| n == "slow2"),
        "slow2 still listed: {pauses:?}"
    );
    Ok(())
}

#[test]
fn irc_third_paused_connection_from_one_ip_is_killed() {
    run_docker(
        "irc_third_paused_connection_from_one_ip_is_killed",
        irc_paused_connections_capped_per_ip,
    );
}
