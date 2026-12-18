//! Registration checks against the real GNUWorld `mod.ccontrol` behind the P10 border (opt-in): the acceptance test of the limits check with Undernet's own services, not a fake.
//!
//! The cluster (2 hubs, a gateway member and a leaf) gives the gateway, leaf1, a P10 listener for `services.testnet`
//! (`Topology::set_gateway`, `Topology::set_p10_link`): its container runs `ircu3-gateway` on `gateway.toml`, and it
//! takes no clients. The signed config names leaf1 the border (`p10.gateway`, with `services.testnet` its uplink) and
//! has one registration check, `limits`, a
//! `dronecheck` against `services.testnet`. Next to the cluster, on its Docker network, the test runs GNUWorld's
//! Postgres (initialised by `contrib/gnuworld-link/dbinit` from the gnuworld source tree) and GNUWorld itself (image
//! `ircu3-gw/gnuworld:latest`, `contrib/gnuworld-link`'s config templates) dialling leaf1. ccontrol answers a `CHECK`
//! from its own view of the network (`ccontrol::iauthXQCheck` → `isIpLClientAllowed`, `mod.ccontrol/ccontrol.cc`
//! 6139-6213, 5502): the test seeds its database with an ISP `ircu3-harness` (`ipLISPs`: clones per /32, limit
//! [`LIMIT`], no G-lines) for the private ranges every test client comes from (`ipLNetblocks`), so the
//! [`LIMIT`]+1st client from the Docker host is refused with ccontrol's `NO Connection limit exceeded from <ip>.
//! Visit https://www.undernet.org/gline#ex-conn for more information.` (`url_excessive_conn` of
//! `contrib/gnuworld-link/etc/gnuworld/ccontrol.conf`), on the hub the border links to and on another member, and a
//! normal client registers.
//!
//! Every test prints a SKIP line and returns unless `IRCU3_DOCKER=1`, `IRCU3_CCONTROL=1`, the images are there
//! (`IRCU3_GNUWORLD_IMAGE`, default `ircu3-gw/gnuworld:latest`, built by `contrib/gnuworld-link`; `postgres:17-trixie`)
//! and the gnuworld source tree is (`IRCU3_GNUWORLD_SRC`, default `~/Code/gnuworld`). The server image must have the
//! registration checks and `ircu3-gateway` (`IRCU3_IMAGE`, `just docker-build`). The extra containers are named
//! `ircu3-rc-<run id>-{gwdb,gnuworld}` and removed at the end. Run (with `DOCKER_CONTEXT` set as for the docker CLI):
//! `IRCU3_DOCKER=1 IRCU3_CCONTROL=1 cargo nextest run -p ircu3-scenarios --test ccontrol`.

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use ircu3_core::p10::{P10Config, ServerNumeric};
use ircu3_core::regcheck::{CheckHold, CheckKind, OnUnreachable, RegCheck};
use ircu3_harness::docker::network_name;
use ircu3_harness::topology::{P10LinkSection, Topology};
use ircu3_harness::{DockerBackend, InjectResult, IrcConnectOpts};
use ircu3_scenarios::{Ctx, run_one, seed_from_run_id};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

/// Env var switching the suite on.
const ENV: &str = "IRCU3_CCONTROL";
/// Env var naming the GNUWorld image, and its default (`contrib/gnuworld-link`).
const IMAGE_ENV: &str = "IRCU3_GNUWORLD_IMAGE";
const DEFAULT_IMAGE: &str = "ircu3-gw/gnuworld:latest";
/// GNUWorld's database image (`contrib/gnuworld-link/docker-compose.yml`).
const DB_IMAGE: &str = "postgres:17-trixie";
/// Env var naming the gnuworld source tree (its `doc/*.sql` initialise the database).
const SRC_ENV: &str = "IRCU3_GNUWORLD_SRC";
/// GNUWorld's P10 identity and link (the defaults of `contrib/gnuworld-link`).
const SERVICES: &str = "services.testnet";
const SERVICES_NUMERIC: &str = "51";
const PASSWORD: &str = "gnuworld-link-dev";
const P10_PORT: u16 = 4400;
/// The border (a gateway member on hub1, no clients), and the members the clients use.
const BORDER: &str = "leaf1";
const HUB: &str = "hub1";
const OTHER: &str = "hub2";
const LEAF: &str = "leaf2";
/// Clients per address ccontrol allows (the seeded ISP's `maxlimit`).
const LIMIT: u32 = 2;
/// How long GNUWorld may take to start, link and burst.
const LINKED: Duration = Duration::from_secs(180);
/// Budget of one expected line or verdict.
const LINE: Duration = Duration::from_secs(20);
/// How long a proposed config may be refused while the mesh settles.
const PROPOSE: Duration = Duration::from_secs(60);

fn gnuworld_src() -> PathBuf {
    match std::env::var(SRC_ENV) {
        Ok(v) if !v.trim().is_empty() => PathBuf::from(v.trim()),
        _ => PathBuf::from(std::env::var("HOME").unwrap_or_default()).join("Code/gnuworld"),
    }
}

fn image() -> String {
    std::env::var(IMAGE_ENV)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_IMAGE.to_string())
}

/// `contrib/gnuworld-link` of this checkout.
fn contrib() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../contrib/gnuworld-link")
}

async fn docker(args: &[&str]) -> anyhow::Result<String> {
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
    ensure!(out.status.success(), "docker {args:?} failed: {text}");
    Ok(text)
}

/// Why the suite cannot run here, if it cannot.
async fn unavailable() -> Option<String> {
    if std::env::var("IRCU3_DOCKER").ok().as_deref() != Some("1") {
        return Some("IRCU3_DOCKER is not 1".into());
    }
    if std::env::var(ENV).ok().as_deref() != Some("1") {
        return Some(format!("{ENV} is not 1"));
    }
    for (image, how) in [
        (image(), "contrib/gnuworld-link: docker compose build"),
        (DB_IMAGE.to_string(), "docker pull"),
    ] {
        if docker(&["image", "inspect", &image]).await.is_err() {
            return Some(format!("image {image} missing ({how})"));
        }
    }
    let sql = gnuworld_src().join("doc/ccontrol.sql");
    if !sql.is_file() {
        return Some(format!(
            "{} not found (set {SRC_ENV} to a gnuworld checkout)",
            sql.display()
        ));
    }
    None
}

/// 2 hubs, leaf1 (on hub1) a gateway member that accepts GNUWorld, and leaf2 (on hub2).
fn topology() -> Topology {
    let mut t = Topology::custom(2, 2, 1).expect("topology");
    t.set_gateway(BORDER, true).expect("gateway");
    t.set_p10_link(Some((
        BORDER,
        P10LinkSection {
            name: SERVICES.into(),
            password: PASSWORD.into(),
            accept_from: vec![
                "172.16.0.0/12".into(),
                "10.0.0.0/8".into(),
                "192.168.0.0/16".into(),
            ],
            port: P10_PORT,
        },
    )))
    .expect("p10 link");
    t
}

fn run<F>(name: &str, f: F)
where
    F: AsyncFn(&mut Ctx) -> anyhow::Result<()> + Sync,
{
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    if let Some(why) = rt.block_on(unavailable()) {
        eprintln!("SKIP {name}: {why}");
        return;
    }
    let backend = DockerBackend::new().unwrap_or_else(|e| panic!("{name}: docker backend: {e:#}"));
    let seed = seed_from_run_id(backend.run_id());
    let run = backend.run_id().to_string();
    let outcome = rt.block_on(run_one(Box::new(backend), topology(), seed, &f));
    // GNUWorld and its database are not the backend's: removed here, whatever happened.
    rt.block_on(remove_services(&run));
    if let Err(text) = outcome {
        panic!("SCENARIO FAILURE scenario={name} backend=docker run_id={run}\n{text}");
    }
}

fn services_names(run_id: &str) -> (String, String) {
    (
        format!("ircu3-rc-{run_id}-gwdb"),
        format!("ircu3-rc-{run_id}-gnuworld"),
    )
}

async fn remove_services(run_id: &str) {
    let (db, gw) = services_names(run_id);
    for c in [gw, db] {
        let _ = docker(&["rm", "-f", "-v", &c]).await;
    }
}

fn run_id_of(ctx: &Ctx) -> anyhow::Result<String> {
    ctx.net
        .label()
        .split_once("run=")
        .map(|(_, id)| id.trim().to_string())
        .context("backend label has no run id")
}

/// ccontrol's limits check, as the signed config names it.
fn limits_check() -> RegCheck {
    RegCheck {
        name: "limits".into(),
        server: SERVICES.into(),
        kind: CheckKind::Dronecheck,
        hold: CheckHold::Soft,
        timeout_ms: 5_000,
        wait_for_sasl: true,
        on_unreachable: OnUnreachable::Accept,
        query: None,
    }
}

/// Signs config 1 of every member with the P10 table (leaf1 the border, GNUWorld its uplink and U:lined services)
/// and the limits check, and proposes it until leaf1 takes it.
async fn sign_config(ctx: &mut Ctx) -> anyhow::Result<()> {
    let members: Vec<String> = ctx
        .topology
        .initial_members()
        .into_iter()
        .map(|m| m.name)
        .collect();
    let admin = ctx.net.network_admin()?;
    let mut config = admin.config(&members, 1)?;
    config.p10 = Some(Box::new(P10Config {
        name: "mesh.testnet".into(),
        numeric: ServerNumeric(1),
        description: "ircu3 mesh".into(),
        gateway: BORDER.into(),
        oper_class: "oper".into(),
        uworld: vec![SERVICES.into()],
        servers: Vec::new(),
        uplinks: vec![SERVICES.into()],
        network_features: false,
        network_time: false,
    }));
    config.registration_checks = vec![limits_check()];
    let signed = admin.sign(config);
    let deadline = tokio::time::Instant::now() + PROPOSE;
    loop {
        match ctx
            .net
            .propose_network_config(BORDER, signed.clone())
            .await?
        {
            InjectResult::Confirmed { .. } | InjectResult::Unconfirmed { .. } => return Ok(()),
            InjectResult::Refused { reason } if tokio::time::Instant::now() < deadline => {
                eprintln!("config refused ({reason}), retrying");
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            InjectResult::Refused { reason } => bail!("config refused: {reason}"),
        }
    }
}

/// GNUWorld's Postgres on the cluster's network (alias `db`, as the conf templates expect), initialised by
/// `contrib/gnuworld-link/dbinit`, then seeded with the test's limits.
async fn start_db(run_id: &str) -> anyhow::Result<()> {
    let (db, _) = services_names(run_id);
    let net = network_name(run_id);
    let dbinit = format!(
        "{}:/docker-entrypoint-initdb.d:ro",
        contrib().join("dbinit").display()
    );
    let src = format!("{}:/gnuworld:ro", gnuworld_src().display());
    docker(&[
        "run",
        "-d",
        "--name",
        &db,
        "--network",
        &net,
        "--network-alias",
        "db",
        "-e",
        "POSTGRES_DB=cservice",
        "-e",
        "POSTGRES_USER=cservice",
        "-e",
        "POSTGRES_PASSWORD=cservice",
        "-e",
        "POSTGRES_INITDB_ARGS=-E SQL_ASCII",
        "-e",
        "LANG=C",
        "-v",
        &dbinit,
        "-v",
        &src,
        DB_IMAGE,
    ])
    .await?;
    let deadline = tokio::time::Instant::now() + LINKED;
    loop {
        if docker(&["exec", &db, "/docker-entrypoint-initdb.d/healthcheck.sh"])
            .await
            .is_ok()
        {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            let logs = docker(&["logs", &db]).await.unwrap_or_default();
            bail!("GNUWorld's database did not initialise:\n{logs}");
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    // ccontrol's limits (`ccontrol::loadExceptions`): an ISP counting clones per /32, at most `LIMIT`, never
    // G-lining, for the private ranges the test clients (the Docker host) come from.
    let seed = format!(
        "INSERT INTO ipLISPs (id, name, email, clonecidr, maxlimit, maxidentlimit, forcecount, glunidented, \
         active, nogline, isgroup, addedby, addedon, lastmodby, lastmodon) VALUES (100, 'ircu3-harness', \
         'ircu3@test', 32, {LIMIT}, 0, 0, 0, 1, 1, 0, 'ircu3', 0, 'ircu3', 0); \
         INSERT INTO ipLNetblocks (ispid, cidr, addedby, addedon) VALUES \
         (100, '172.16.0.0/12', 'ircu3', 0), (100, '10.0.0.0/8', 'ircu3', 0), (100, '192.168.0.0/16', 'ircu3', 0);"
    );
    docker(&[
        "exec",
        &db,
        "psql",
        "-v",
        "ON_ERROR_STOP=1",
        "-U",
        "cservice",
        "-d",
        "ccontrol",
        "-c",
        &seed,
    ])
    .await?;
    Ok(())
}

/// GNUWorld (cservice, ccontrol, openchanfix, dronescan) dialling the border's P10 listener.
async fn start_gnuworld(run_id: &str) -> anyhow::Result<()> {
    let (_, gw) = services_names(run_id);
    let net = network_name(run_id);
    let templates = format!(
        "{}:/gnuworld/etc-template:ro",
        contrib().join("etc/gnuworld").display()
    );
    let image = image();
    let envs = [
        format!("GW_UPLINK_HOST={BORDER}"),
        format!("GW_UPLINK_PORT={P10_PORT}"),
        format!("GW_UPLINK_PASSWORD={PASSWORD}"),
        "GW_TLS=no".to_string(),
        format!("GW_SERVER_NAME={SERVICES}"),
        "GW_SERVER_DESC=ircu3 test services".to_string(),
        format!("GW_NUMERIC={SERVICES_NUMERIC}"),
        "GW_HIDDEN_HOST_SUFFIX=.users.undernet.org".to_string(),
        "GNUWORLD_CERT_BASENAME=services".to_string(),
        format!("GNUWORLD_TLS_CN={SERVICES}"),
    ];
    let mut args: Vec<&str> = vec![
        "run",
        "-d",
        "--name",
        &gw,
        "--network",
        &net,
        "--hostname",
        SERVICES,
        "-v",
        &templates,
    ];
    for e in &envs {
        args.push("-e");
        args.push(e);
    }
    args.push(&image);
    docker(&args).await?;
    Ok(())
}

/// Waits until `node` sees GNUWorld's server and ccontrol's `UWorld` (GNUWorld linked and burst).
async fn wait_linked(ctx: &mut Ctx, node: &str, run_id: &str) -> anyhow::Result<()> {
    let deadline = tokio::time::Instant::now() + LINKED;
    loop {
        let state = ctx.net.state(node).await?.state;
        let server = state.p10.servers.values().any(|s| s.name == SERVICES);
        let uworld = state.users.values().any(|u| u.nick == "UWorld");
        if server && uworld {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            let (_, gw) = services_names(run_id);
            let logs = docker(&["logs", "--tail", "80", &gw])
                .await
                .unwrap_or_default();
            bail!(
                "{node}: GNUWorld not linked (server {server}, UWorld {uworld}); GNUWorld's log:\n{logs}"
            );
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// A plaintext client `nick` on `node` that registers or is refused: every line up to `001` or the end of the
/// connection.
async fn try_register(ctx: &Ctx, node: &str, nick: &str) -> anyhow::Result<Vec<String>> {
    let addr = ctx.net.irc_addr(node, false).await?;
    let stream = tokio::net::TcpStream::connect(&addr)
        .await
        .with_context(|| format!("connecting to {addr}"))?;
    let (rd, mut wr) = stream.into_split();
    wr.write_all(format!("NICK {nick}\r\nUSER {nick} 0 * :ircu3 test {nick}\r\n").as_bytes())
        .await?;
    let mut rd = BufReader::new(rd);
    let mut lines = Vec::new();
    let deadline = tokio::time::Instant::now() + LINE;
    loop {
        let mut line = String::new();
        let n = match tokio::time::timeout_at(deadline, rd.read_line(&mut line)).await {
            Ok(r) => r?,
            Err(_) => bail!("{nick} on {node}: neither registered nor refused: {lines:?}"),
        };
        if n == 0 {
            return Ok(lines);
        }
        let line = line.trim_end().to_string();
        if let Some(token) = line.strip_prefix("PING ") {
            wr.write_all(format!("PONG {token}\r\n").as_bytes()).await?;
        }
        let done = line.split(' ').nth(1) == Some("001");
        lines.push(line);
        if done {
            return Ok(lines);
        }
    }
}

/// The refusal ccontrol gives a client over its limit, as the client sees it.
fn assert_refused(lines: &[String], nick: &str, node: &str) -> anyhow::Result<String> {
    let error = lines
        .iter()
        .find(|l| l.starts_with("ERROR :Closing Link: "))
        .with_context(|| format!("{nick} on {node} was not refused: {lines:?}"))?;
    ensure!(
        error.contains("(Connection limit exceeded from ")
            && error
                .contains("Visit https://www.undernet.org/gline#ex-conn for more information.)"),
        "{nick} on {node}: not ccontrol's reason: {error}"
    );
    ensure!(
        lines.iter().all(|l| l.split(' ').nth(1) != Some("001")),
        "{nick} on {node} registered: {lines:?}"
    );
    Ok(error.clone())
}

/// ccontrol's limit through the border: [`LIMIT`] clients register (one on a hub, one on a leaf), the next is refused
/// with ccontrol's `NO` reason on the border's hub and on another member, and once one quits a new client registers
/// again.
async fn ccontrol_limits(ctx: &mut Ctx) -> anyhow::Result<()> {
    let run_id = run_id_of(ctx)?;
    let outcome = limits_scenario(ctx, &run_id).await;
    // Before the backend's teardown, which removes the network they are attached to.
    remove_services(&run_id).await;
    outcome
}

async fn limits_scenario(ctx: &mut Ctx, run_id: &str) -> anyhow::Result<()> {
    let run_id = run_id.to_string();
    ctx.start().await?;
    ctx.wait_ready().await?;
    sign_config(ctx).await?;
    start_db(&run_id).await?;
    start_gnuworld(&run_id).await?;
    for node in [BORDER, OTHER, LEAF] {
        wait_linked(ctx, node, &run_id).await?;
    }
    let net = ctx.net.as_mut();
    let alice = net
        .irc_connect(OTHER, IrcConnectOpts::new("alice"))
        .await
        .context("alice registers")?;
    let _bob = net
        .irc_connect(LEAF, IrcConnectOpts::new("bob"))
        .await
        .context("bob registers")?;
    // ccontrol counts the users the border introduces to it.
    tokio::time::sleep(Duration::from_secs(3)).await;
    for (node, nick) in [(HUB, "carol"), (OTHER, "dave")] {
        let got = try_register(ctx, node, nick).await?;
        let error = assert_refused(&got, nick, node)?;
        eprintln!("{nick} on {node} refused by ccontrol: {error}");
    }
    ctx.net.irc_close(alice).await?;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let got = try_register(ctx, HUB, "erin").await?;
    ensure!(
        got.iter().any(|l| l.split(' ').nth(1) == Some("001")),
        "erin was not registered after alice left: {got:?}"
    );
    eprintln!(
        "erin on {HUB} registered: {}",
        got.last().map_or("", String::as_str)
    );
    // The counters of the check, as an operator sees them, are covered by the unit tests; the log shows ccontrol
    // got the queries.
    let (_, gw) = services_names(&run_id);
    let socket = docker(&[
        "exec",
        &gw,
        "sh",
        "-c",
        "grep -c ' XQ ' /gnuworld/log/socket.log || true",
    ])
    .await
    .unwrap_or_default();
    eprintln!("XQ lines in GNUWorld's socket.log: {}", socket.trim());
    Ok(())
}

#[test]
fn ccontrol_limits_through_the_border() {
    run("ccontrol_limits_through_the_border", ccontrol_limits);
}
