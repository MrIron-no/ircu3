//! Joining from a seed (docs/design/seed-bootstrap.md), on Docker: the last leaf is a spare whose container has no
//! `network.toml`; its `node.toml` pins the network admin key and names its uplink hubs as `[[seed]]`s, and no hub
//! lists it as a `[[peer]]`.
//!
//! - `seed_join_links_and_restarts_from_the_cache`: the admin signs a config adding the leaf (proposed on hub1); the
//!   leaf starts, fetches and verifies the config from a seed, writes `/etc/ircu3/network-cache.json`, dials its
//!   seeds and links to every uplink. Then its first seed is killed and the leaf restarted: it starts from the cache
//!   without contacting a seed and links to the uplink still up.
//!
//! Docker only (ircd's config files and processes are what is tested): every test returns at once, printing a note,
//! unless `IRCU3_DOCKER=1`. Run: `IRCU3_DOCKER=1 cargo nextest run -p ircu3-scenarios --test seed_join`.

#![allow(clippy::disallowed_types, clippy::disallowed_methods)]

use std::time::Duration;

use anyhow::{Context, bail, ensure};
use ircu3_harness::docker::container_name;
use ircu3_harness::netconfig::propose_members;
use ircu3_harness::network::NodeState;
use ircu3_harness::topology::Role;
use ircu3_harness::{DockerBackend, InjectResult, NodeOverrides};
use ircu3_scenarios::{Ctx, run_one, seed_from_run_id, topology};

/// Budget for a started node to finish joining.
const READY: Duration = Duration::from_secs(60);
/// Budget of a state condition polled with [`until`].
const UNTIL_MS: u64 = 30_000;
const POLL_MS: u64 = 250;
/// Where the joiner keeps the verified config (the default `network_cache`, next to node.toml).
const CACHE: &str = "/etc/ircu3/network-cache.json";
/// What ircd logs when it has to fetch the config from a seed.
const BOOTSTRAPPING: &str = "no network config yet: bootstrapping from the seeds";

fn docker_enabled() -> bool {
    std::env::var("IRCU3_DOCKER").is_ok_and(|v| v == "1")
}

async fn docker(args: &[&str]) -> anyhow::Result<(bool, String)> {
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

fn run_id_of(ctx: &Ctx) -> anyhow::Result<String> {
    ctx.net
        .label()
        .split_once("run=")
        .map(|(_, id)| id.trim().to_string())
        .context("backend label has no run id")
}

/// Polls `node`'s state until `check` holds.
async fn until(
    ctx: &mut Ctx,
    node: &str,
    what: &str,
    check: impl Fn(&NodeState) -> bool,
) -> anyhow::Result<NodeState> {
    let mut waited = 0;
    loop {
        let last = match ctx.net.state(node).await {
            Ok(s) if check(&s) => return Ok(s),
            Ok(s) => format!("{s:?}"),
            Err(e) => format!("{e:#}"),
        };
        if waited >= UNTIL_MS {
            bail!("{node}: timed out waiting for {what}; last: {last}");
        }
        ctx.sleep(POLL_MS).await?;
        waited += POLL_MS;
    }
}

fn linked_to(s: &NodeState, ids: &[u32]) -> bool {
    ids.iter()
        .all(|id| s.links.iter().any(|l| l.established && l.peer.0 == *id))
}

fn runs_version(s: &NodeState, version: u64) -> bool {
    s.state
        .network
        .as_ref()
        .is_some_and(|c| c.version == version)
}

async fn seed_join(ctx: &mut Ctx) -> anyhow::Result<()> {
    let members = ctx.topology.members();
    let leaf = members
        .iter()
        .rfind(|m| m.role == Role::Leaf)
        .context("a leaf")?
        .clone();
    let uplinks = ctx.topology.peers(&leaf.name);
    ensure!(uplinks.len() >= 2, "{} needs two uplinks", leaf.name);
    let id_of = |name: &str| {
        members
            .iter()
            .find(|m| m.name == name)
            .map(|m| m.id)
            .context("member")
    };
    let uplink_ids: Vec<u32> = uplinks
        .iter()
        .map(|u| id_of(u))
        .collect::<anyhow::Result<_>>()?;
    ctx.start().await?;
    ctx.wait_ready().await?;
    let run = run_id_of(ctx)?;
    let joiner = container_name(&run, &leaf.name);

    // The joiner has no network.toml; no hub dials it.
    let (present, _) = docker(&["exec", &joiner, "test", "-e", "/etc/ircu3/network.toml"]).await?;
    ensure!(!present, "{}: has a network.toml", leaf.name);
    for hub in &uplinks {
        let (_, text) = docker(&[
            "exec",
            &container_name(&run, hub),
            "cat",
            "/etc/ircu3/node.toml",
        ])
        .await?;
        ensure!(
            !text.contains(&format!("name = \"{}\"", leaf.name)),
            "{hub} lists {} as a [[peer]]:\n{text}",
            leaf.name
        );
    }

    // The admin signs the joiner in.
    let all: Vec<String> = members.iter().map(|m| m.name.clone()).collect();
    let mut waited = 0;
    loop {
        match propose_members(ctx.net.as_mut(), "hub1", &all, 1).await? {
            InjectResult::Confirmed { .. } | InjectResult::Unconfirmed { .. } => break,
            InjectResult::Refused { reason }
                if waited < UNTIL_MS && (reason == "no majority" || reason == "not ready") =>
            {
                ctx.sleep(POLL_MS).await?;
                waited += POLL_MS;
            }
            InjectResult::Refused { reason } => bail!("config v1 refused: {reason}"),
        }
    }
    for hub in &uplinks {
        until(ctx, hub, "config v1", |s| runs_version(s, 1)).await?;
    }

    // It joins from its seeds.
    ctx.net
        .restart(&leaf.name, NodeOverrides::default())
        .await?;
    ctx.net.wait_ready(&leaf.name, READY).await?;
    until(ctx, &leaf.name, "linked to every uplink", |s| {
        linked_to(s, &uplink_ids) && runs_version(s, 1)
    })
    .await?;
    let (ok, cache) = docker(&["exec", &joiner, "cat", CACHE]).await?;
    ensure!(ok && cache.contains("\"chain\""), "no cache: {cache}");
    for hub in &uplinks {
        ensure!(
            cache.contains(&format!("\"name\": \"{hub}\"")),
            "seed {hub} not verified in the cache: {cache}"
        );
    }
    let (_, logs) = docker(&["logs", &joiner]).await?;
    ensure!(
        logs.matches(BOOTSTRAPPING).count() == 1,
        "expected one bootstrap:\n{logs}"
    );

    // Its first seed goes away; restarted, it starts from the cache and links to the other uplink.
    let gone = &uplinks[0];
    ctx.net.kill(gone).await?;
    ctx.net
        .restart(&leaf.name, NodeOverrides::default())
        .await?;
    ctx.net.wait_ready(&leaf.name, READY).await?;
    until(ctx, &leaf.name, "linked to the uplinks still up", |s| {
        linked_to(s, &uplink_ids[1..]) && runs_version(s, 1)
    })
    .await?;
    let (_, logs) = docker(&["logs", &joiner]).await?;
    ensure!(
        logs.matches(BOOTSTRAPPING).count() == 1,
        "the restart bootstrapped again instead of using the cache:\n{logs}"
    );
    Ok(())
}

#[test]
fn seed_join_links_and_restarts_from_the_cache() {
    let name = "seed_join_links_and_restarts_from_the_cache";
    if !docker_enabled() {
        eprintln!("{name}: skipped (IRCU3_DOCKER is not 1)");
        return;
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let mut topology = topology();
    let leaf = topology
        .members()
        .into_iter()
        .rfind(|m| m.role == Role::Leaf)
        .expect("a leaf")
        .name;
    topology.set_spare(&leaf, true).expect("spare");
    topology.set_seed_join(&leaf, true).expect("seed join");
    let backend = DockerBackend::new().unwrap_or_else(|e| panic!("{name}: docker backend: {e:#}"));
    let seed = seed_from_run_id(backend.run_id());
    let run = backend.run_id().to_string();
    if let Err(text) = rt.block_on(run_one(Box::new(backend), topology, seed, &seed_join)) {
        panic!("SCENARIO FAILURE scenario={name} backend=docker run_id={run}\n{text}");
    }
}
