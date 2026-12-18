//! Membership changes by signed network config, on the simulator and
//! Docker: the harness signs a config of a subset of the topology's members with the network's
//! admin key (`Network::network_admin`) and proposes it on one node
//! (`Network::propose_network_config`; Docker: `POST /network-config`).
//!
//! - `membership_remove_killed_leaf`: a killed leaf is voted out by the majority; the rest
//!   converge on the new config, the leaf's IRC users are gone, and the leaf, restarted from its
//!   old `network.toml`, cannot link again.
//! - `membership_minority_proposal_refused`: during a split the minority side refuses a
//!   proposal ("no majority"); the majority side accepts one, and the minority adopts it after
//!   the heal.
//! - `membership_add_member`: a spare (the last leaf: created, never started, left out of the
//!   initial `network.toml`) is added by a config, started, links to its uplinks and converges;
//!   an IRC client on it sees a channel created before it existed.
//! - `membership_add_member_later`: the same, but config v1 leaves the spare out and v2 adds it,
//!   so the spare replays a config without itself before the one that adds it.

use std::time::Duration;

use anyhow::{Context, bail, ensure};
use ircu3_core::ids::ServerId;
use ircu3_harness::irc::line::IrcLine;
use ircu3_harness::netconfig::propose_members;
use ircu3_harness::network::NodeState;
use ircu3_harness::topology::Role;
use ircu3_harness::{ClientId, IrcConnectOpts};
use ircu3_harness::{InjectResult, NodeOverrides};
use ircu3_scenarios::{Ctx, IrcLines, expected_degrees, prefix_nick, scenario, split_groups};

/// Budget of one expected IRC line.
const LINE: Duration = Duration::from_secs(10);
/// Budget for a started node to finish joining.
const READY: Duration = Duration::from_secs(60);
/// Budget of a state condition polled with [`until`].
const UNTIL: Duration = Duration::from_secs(30);
/// How long a removed member is watched for links after its restart: virtual time on the sim
/// (cheap, so many redial rounds), real time on Docker.
const REMOVED_WATCH_SIM_MS: u64 = 20_000;
const REMOVED_WATCH_DOCKER_MS: u64 = 6_000;
/// Poll interval while watching it (Docker polls every node over HTTP).
const WATCH_POLL_SIM_MS: u64 = 100;
const WATCH_POLL_DOCKER_MS: u64 = 250;
const POLL_MS: u64 = 100;
/// More than one heartbeat (500 ms in harness configs).
const TICK_MS: u64 = 1_000;

fn leaves(ctx: &Ctx) -> Vec<String> {
    ctx.topology
        .members()
        .into_iter()
        .filter(|m| m.role == Role::Leaf)
        .map(|m| m.name)
        .collect()
}

fn server_id(ctx: &Ctx, name: &str) -> anyhow::Result<ServerId> {
    ctx.topology
        .members()
        .into_iter()
        .find(|m| m.name == name)
        .map(|m| ServerId(m.id))
        .with_context(|| format!("{name} is not a member"))
}

/// Starts the topology and waits until it is ready.
async fn start(ctx: &mut Ctx) -> anyhow::Result<()> {
    ctx.start().await?;
    ctx.wait_ready().await
}

/// Polls `node`'s state every [`POLL_MS`] of backend time until `check` holds.
async fn until(
    ctx: &mut Ctx,
    node: &str,
    what: &str,
    check: impl Fn(&NodeState) -> bool,
) -> anyhow::Result<NodeState> {
    let budget = u64::try_from(UNTIL.as_millis()).unwrap_or(u64::MAX);
    let mut waited = 0;
    loop {
        let last = match ctx.net.state(node).await {
            Ok(s) if check(&s) => return Ok(s),
            Ok(s) => format!(
                "ready {} majority {} rules v{} network {:?} links {:?}",
                s.ready,
                s.majority,
                s.rules_version,
                s.state.network.as_ref().map(|c| c.version),
                s.links
            ),
            Err(e) => format!("{e:#}"),
        };
        if waited >= budget {
            bail!("{node}: not {what} after {UNTIL:?}: {last}");
        }
        ctx.sleep(POLL_MS).await?;
        waited += POLL_MS;
    }
}

/// Proposes config `version` of `members` on `node` until the node takes it; a node still
/// settling after a fault may briefly answer "no majority" or "not ready".
async fn propose_accepted(
    ctx: &mut Ctx,
    node: &str,
    members: &[String],
    version: u64,
) -> anyhow::Result<()> {
    let budget = u64::try_from(UNTIL.as_millis()).unwrap_or(u64::MAX);
    let mut waited = 0;
    loop {
        match propose_members(ctx.net.as_mut(), node, members, version).await? {
            InjectResult::Confirmed { .. } | InjectResult::Unconfirmed { .. } => return Ok(()),
            InjectResult::Refused { reason }
                if waited < budget && (reason == "no majority" || reason == "not ready") =>
            {
                ctx.sleep(POLL_MS).await?;
                waited += POLL_MS;
            }
            InjectResult::Refused { reason } => {
                bail!("{node}: config v{version} refused: {reason}")
            }
        }
    }
}

/// `wait_converged`, then the state invariants of every live node. (The oracle is not used: the
/// users here come from IRC clients, not from recorded injections.)
async fn converge(ctx: &mut Ctx) -> anyhow::Result<ircu3_harness::ConvergedReport> {
    let report = ctx.wait_converged().await?;
    for (name, s) in &report.states {
        let failures = ircu3_sim::state_invariant_failures(&s.state);
        ensure!(
            failures.is_empty(),
            "{name}: state invariants: {failures:?}"
        );
    }
    Ok(report)
}

/// Every live node of `report` applied config `version` with exactly `members` (any order).
fn assert_config(
    states: &[(String, NodeState)],
    version: u64,
    members: &[ServerId],
) -> anyhow::Result<()> {
    let mut members = members.to_vec();
    members.sort();
    for (name, s) in states {
        let c = s
            .state
            .network
            .as_ref()
            .with_context(|| format!("{name}: no network config applied"))?;
        let ids: Vec<ServerId> = c.members.iter().map(|m| m.id).collect();
        ensure!(
            c.version == version && ids == members,
            "{name}: config v{} with {ids:?}, want v{version} with {members:?}",
            c.version
        );
    }
    Ok(())
}

fn user_cmd(command: &'static str, nick: &'static str) -> impl Fn(&IrcLine) -> bool {
    move |l| l.command == command && prefix_nick(l).is_some_and(|n| n.eq_ignore_ascii_case(nick))
}

scenario!(
    seeds = 100,
    /// The first leaf (alice's server) is killed and voted out on the first hub; bob on that hub
    /// sees alice leave and the leaf's users disappear from every state; restarted from its old
    /// `network.toml`, the leaf stays unlinked.
    async fn membership_remove_killed_leaf(ctx: &mut Ctx) -> anyhow::Result<()> {
        start(ctx).await?;
        let victim = leaves(ctx).first().cloned().context("a leaf")?;
        let victim_id = server_id(ctx, &victim)?;
        let hub = "hub1".to_string();
        let mut lines = IrcLines::new();

        let net = ctx.net.as_mut();
        let alice = net
            .irc_connect(&victim, IrcConnectOpts::new("alice"))
            .await?;
        net.irc_send(alice, "JOIN #members").await?;
        lines
            .expect(net, alice, "own JOIN", LINE, user_cmd("JOIN", "alice"))
            .await?;
        until(ctx, &hub, "aware of alice in #members", |s| {
            s.state
                .users
                .values()
                .any(|u| u.nick == "alice" && u.channels.contains("#members"))
        })
        .await?;
        let net = ctx.net.as_mut();
        let bob = net.irc_connect(&hub, IrcConnectOpts::new("bob")).await?;
        net.irc_send(bob, "JOIN #members").await?;
        lines
            .expect(net, bob, "alice's NAMES", LINE, |l| {
                l.command == "353" && l.params.last().is_some_and(|n| n.contains("alice"))
            })
            .await?;

        net.kill(&victim).await?;
        lines
            .expect(net, bob, "alice's QUIT", LINE, user_cmd("QUIT", "alice"))
            .await?;

        let members: Vec<String> = ctx
            .topology
            .initial_members()
            .into_iter()
            .map(|m| m.name)
            .filter(|n| *n != victim)
            .collect();
        propose_accepted(ctx, &hub, &members, 1).await?;
        let report = ctx.wait_converged().await?;
        let ids: Vec<ServerId> = members
            .iter()
            .map(|m| server_id(ctx, m))
            .collect::<anyhow::Result<_>>()?;
        assert_config(&report.states, 1, &ids)?;
        for (name, s) in &report.states {
            let stale: Vec<&str> = s
                .state
                .users
                .values()
                .filter(|u| u.owner.server == victim_id)
                .map(|u| u.nick.as_str())
                .collect();
            ensure!(
                stale.is_empty(),
                "{name} still has {victim}'s users {stale:?}"
            );
        }
        // bob's view: alice is gone from #members.
        let net = ctx.net.as_mut();
        net.irc_send(bob, "NAMES #members").await?;
        let names = lines
            .expect(net, bob, "NAMES #members", LINE, |l| l.command == "353")
            .await?;
        ensure!(
            !names.params.last().is_some_and(|n| n.contains("alice")),
            "alice still listed: {names:?}"
        );

        // The removed leaf restarts with its old network.toml: nobody dials or accepts it.
        // Polled over the whole window, so a link that comes up and is closed again in between
        // is caught too.
        ctx.net.restart(&victim, NodeOverrides::default()).await?;
        let (window, poll) = if ctx.is_sim() {
            (REMOVED_WATCH_SIM_MS, WATCH_POLL_SIM_MS)
        } else {
            (REMOVED_WATCH_DOCKER_MS, WATCH_POLL_DOCKER_MS)
        };
        let mut watched = 0;
        while watched < window {
            let s = ctx.net.state(&victim).await?;
            ensure!(
                s.links.iter().all(|l| !l.established),
                "removed {victim} linked again after {watched} ms: {:?}",
                s.links
            );
            for node in &members {
                let s = ctx.net.state(node).await?;
                ensure!(
                    s.links
                        .iter()
                        .all(|l| l.peer != victim_id || !l.established),
                    "{node} linked to removed {victim} after {watched} ms: {:?}",
                    s.links
                );
            }
            ctx.sleep(poll).await?;
            watched += poll;
        }
        ctx.net.kill(&victim).await?;
        let report = converge(ctx).await?;
        assert_config(&report.states, 1, &ids)
    }
);

scenario!(
    seeds = 100,
    /// During a split, a hub on the minority side refuses a config ("no majority") and a hub on
    /// the majority side accepts one; after the heal every node has the majority's config.
    async fn membership_minority_proposal_refused(ctx: &mut Ctx) -> anyhow::Result<()> {
        start(ctx).await?;
        let [a, b] = split_groups(&ctx.topology);
        let hub_a = a.first().cloned().context("side A has a hub")?;
        let hub_b = b
            .iter()
            .find(|n| n.starts_with("hub"))
            .cloned()
            .context("side B has a hub")?;
        let members: Vec<String> = ctx.net.nodes();
        ctx.net.partition(vec![a.clone(), b.clone()]).await?;
        until(ctx, &hub_b, "on the minority side", |s| !s.majority).await?;
        until(ctx, &hub_a, "on the majority side", |s| s.majority).await?;
        // `/state` computes `majority` afresh; the proposal check uses the value of the node's
        // last tick. Let one heartbeat pass.
        ctx.sleep(TICK_MS).await?;

        let r = propose_members(ctx.net.as_mut(), &hub_b, &members, 1).await?;
        ensure!(
            r == InjectResult::Refused {
                reason: "no majority".into()
            },
            "minority {hub_b} answered {r:?}"
        );
        propose_accepted(ctx, &hub_a, &members, 1).await?;
        until(ctx, &hub_a, "on config v1", |s| {
            s.state.network.as_ref().is_some_and(|c| c.version == 1)
        })
        .await?;
        let s = ctx.net.state(&hub_b).await?;
        ensure!(
            s.state.network.is_none(),
            "minority {hub_b} has a config during the split: {:?}",
            s.state.network
        );

        ctx.net.heal().await?;
        ctx.wait_linked().await?;
        let report = converge(ctx).await?;
        ensure!(report.states.len() == members.len(), "every node is live");
        let ids: Vec<ServerId> = members
            .iter()
            .map(|m| server_id(ctx, m))
            .collect::<anyhow::Result<_>>()?;
        assert_config(&report.states, 1, &ids)
    }
);

scenario!(
    seeds = 100,
    /// The last leaf is a spare: it is added by config v1, started, links to its uplinks and
    /// converges; its IRC client sees the channel carol created before it existed.
    async fn membership_add_member(ctx: &mut Ctx) -> anyhow::Result<()> {
        let spare = leaves(ctx).last().cloned().context("a leaf")?;
        ctx.topology.set_spare(&spare, true)?;
        start(ctx).await?;
        let mut lines = IrcLines::new();
        let carol = carol_in_grow(ctx, &mut lines).await?;
        add_spare(ctx, &spare, 1, carol, &mut lines).await
    }
);

scenario!(
    seeds = 100,
    /// As `membership_add_member`, but config v1 leaves the spare out and v2 adds it: the spare
    /// replays a history with a config that does not list it before the one that does, and must
    /// not take the first for its own removal.
    async fn membership_add_member_later(ctx: &mut Ctx) -> anyhow::Result<()> {
        let spare = leaves(ctx).last().cloned().context("a leaf")?;
        ctx.topology.set_spare(&spare, true)?;
        start(ctx).await?;
        let initial: Vec<String> = ctx
            .topology
            .initial_members()
            .into_iter()
            .map(|m| m.name)
            .collect();
        propose_accepted(ctx, "hub1", &initial, 1).await?;
        // Some history between the two configs.
        let mut lines = IrcLines::new();
        let carol = carol_in_grow(ctx, &mut lines).await?;
        add_spare(ctx, &spare, 2, carol, &mut lines).await
    }
);

/// carol on hub1, in #grow.
async fn carol_in_grow(ctx: &mut Ctx, lines: &mut IrcLines) -> anyhow::Result<ClientId> {
    let net = ctx.net.as_mut();
    let carol = net
        .irc_connect("hub1", IrcConnectOpts::new("carol"))
        .await?;
    net.irc_send(carol, "JOIN #grow").await?;
    lines
        .expect(net, carol, "own JOIN", LINE, user_cmd("JOIN", "carol"))
        .await?;
    Ok(carol)
}

/// Adds `spare` with config `version` of every member (proposed on hub1), starts it, and checks
/// it links to every uplink, converges, and that its client dave and carol (`carol_in_grow`)
/// see each other in #grow.
async fn add_spare(
    ctx: &mut Ctx,
    spare: &str,
    version: u64,
    carol: ClientId,
    lines: &mut IrcLines,
) -> anyhow::Result<()> {
    let hub = "hub1".to_string();
    let all: Vec<String> = ctx.topology.members().into_iter().map(|m| m.name).collect();
    propose_accepted(ctx, &hub, &all, version).await?;
    ctx.net.restart(spare, NodeOverrides::default()).await?;
    ctx.net.wait_ready(spare, READY).await?;
    let mut full = ctx.topology.clone();
    full.set_spare(spare, false)?;
    let uplinks = expected_degrees(&full)[spare];
    until(ctx, spare, "linked to every uplink", |s| {
        s.links.iter().filter(|l| l.established).count() == uplinks
    })
    .await?;
    let report = converge(ctx).await?;
    ensure!(report.states.len() == all.len(), "every node is live");
    let ids: Vec<ServerId> = all
        .iter()
        .map(|m| server_id(ctx, m))
        .collect::<anyhow::Result<_>>()?;
    assert_config(&report.states, version, &ids)?;

    // Clients see users of visible servers only (reachable and caught up, per tick).
    let hub_id = server_id(ctx, &hub)?;
    until(ctx, spare, "showing hub1's users", |s| {
        s.visible.contains(&hub_id)
    })
    .await?;
    let net = ctx.net.as_mut();
    let dave = net.irc_connect(spare, IrcConnectOpts::new("dave")).await?;
    net.irc_send(dave, "JOIN #grow").await?;
    let names = lines
        .expect(net, dave, "NAMES #grow", LINE, |l| l.command == "353")
        .await?;
    ensure!(
        names.params.last().is_some_and(|n| n.contains("carol")),
        "carol missing from #grow on {spare}: {names:?}"
    );
    lines
        .expect(net, carol, "dave's JOIN", LINE, user_cmd("JOIN", "dave"))
        .await?;
    Ok(())
}
