//! Hot reload scenarios (`docs/design/hot-reload.md`), on the simulator and Docker.
//!
//! Every scenario runs the quick topology (3 hubs, 2 leaves) whatever `IRCU3_TOPOLOGY` says, with
//! [`ChatLoad`]: TLS 1.3, TLS 1.2 and plaintext clients on every node chatting with sequence-numbered messages
//! while nodes are upgraded. On Docker an upgrade is `POST /upgrade` to the real binary, which starts the image's
//! other ircd build (`ircd` ↔ `ircd-next`); on the sim it is `World::handover` through the real codec, with the
//! fault hooks' outcomes emulated (`SimBackend` docs), so freeze times exist on Docker only.
//!
//! On Docker the scenarios skip, with a `SKIP` line naming the reason, when the host lacks kTLS or the image lacks
//! `ircd-next` (`preflight::upgrade_check`).

use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::{Context, ensure};
use ircu3_core::event::Event;
use ircu3_harness::network::{
    CRASH_FAULT, ROLLBACK_FAULTS, TAKEOVER_FAULT, UpgradeOpts, UpgradeOutcome,
};
use ircu3_harness::{NodeOverrides, Topology};
use ircu3_scenarios::upgrade::{
    ChatLoad, FreezeStats, MeshSnapshot, ensure_kept, ensure_no_restart_or_partition_since,
    ensure_switched, skip_without_upgrades, upgrade_count, upgrade_while_chatting,
};
use ircu3_scenarios::{Ctx, assert_identical_states, scenario};

/// Chat between two upgrades.
const GAP_MS: u64 = 500;
/// Chat before the first upgrade.
const WARMUP_MS: u64 = 1_000;
/// p99 freeze budget (design: < 100 ms).
const FREEZE_P99_MS: u64 = 100;
/// Budget for clients to see a crashed node's users quit (reachability timeout 2 s, then the split).
const QUIT_TIMEOUT: Duration = Duration::from_secs(20);
/// Budget for a restarted node to finish joining, or a rules version to activate.
const READY_TIMEOUT: Duration = Duration::from_secs(30);

/// Starts the quick topology (with `overrides`), waits for every node to be ready and connects the load.
async fn start(
    ctx: &mut Ctx,
    overrides: BTreeMap<String, NodeOverrides>,
) -> anyhow::Result<ChatLoad> {
    let mut topology = Topology::quick();
    // A crashed server's users quit at once, as the scenarios expect of a netsplit (not after the stage 2 timer).
    topology.set_netsplit_delay(Some(0));
    start_on(ctx, topology, overrides).await
}

/// [`start`] on `topology`.
async fn start_on(
    ctx: &mut Ctx,
    topology: Topology,
    overrides: BTreeMap<String, NodeOverrides>,
) -> anyhow::Result<ChatLoad> {
    ctx.topology = topology;
    ctx.start_with(overrides).await?;
    ctx.wait_ready().await?;
    let nodes = ctx.net.nodes();
    let mut load = ChatLoad::connect(ctx.net.as_mut(), &nodes).await?;
    load.chat_for(ctx.net.as_mut(), WARMUP_MS).await?;
    load.check()?;
    Ok(load)
}

/// Settles the load, then checks it, the mesh against `before`, the audit and convergence.
async fn finish(
    ctx: &mut Ctx,
    load: &mut ChatLoad,
    before: &MeshSnapshot,
    baseline: &[Event],
) -> anyhow::Result<()> {
    load.settle(ctx.net.as_mut()).await?;
    load.check()?;
    let nodes = ctx.net.nodes();
    MeshSnapshot::take(ctx.net.as_mut(), &nodes)
        .await?
        .ensure_same(before)?;
    ensure_no_restart_or_partition_since(baseline, &ctx.net.audit_all().await?)?;
    let report = ctx.wait_converged().await?;
    assert_identical_states(&report)?;
    eprintln!(
        "{}: {} messages delivered exactly once, in order",
        ctx.net.label(),
        load.delivered
    );
    Ok(())
}

fn fault(f: &str) -> UpgradeOpts {
    UpgradeOpts {
        fault: Some(f.to_string()),
        ..UpgradeOpts::default()
    }
}

fn max_rules(v: u16) -> NodeOverrides {
    NodeOverrides {
        max_rules_version: Some(v),
        ..NodeOverrides::default()
    }
}

scenario!(
    seeds = 20,
    /// Every node upgraded in turn, [`upgrade_count`] upgrades in all, under load: no client disconnects or sees
    /// ERROR/QUIT, every message arrives exactly once and in per-sender order, no ServerRestarted or Partition
    /// event, incarnations and link ids unchanged, the process and build switch with every upgrade, p99 freeze
    /// below 100 ms (Docker), and the nodes converge to identical states.
    async fn upgrade_under_load(ctx: &mut Ctx) -> anyhow::Result<()> {
        if skip_without_upgrades(ctx, "upgrade_under_load").await {
            return Ok(());
        }
        let mut load = start(ctx, BTreeMap::new()).await?;
        let nodes = ctx.net.nodes();
        let before = MeshSnapshot::take(ctx.net.as_mut(), &nodes).await?;
        let baseline = ctx.net.audit_all().await?;
        let mut freezes = Vec::new();
        let mut elapsed = Vec::new();
        let count = upgrade_count();
        for i in 0..count {
            let node = &nodes[i % nodes.len()];
            let report =
                upgrade_while_chatting(ctx.net.as_mut(), &mut load, node, UpgradeOpts::default())
                    .await?;
            ensure!(
                report.outcome == UpgradeOutcome::Succeeded,
                "upgrade {i} of {node}: {report:?}"
            );
            ensure_switched(&report)?;
            freezes.extend(report.freeze_ms);
            elapsed.push(report.elapsed_ms);
            load.chat_for(ctx.net.as_mut(), GAP_MS).await?;
            load.check()
                .with_context(|| format!("after upgrade {i} of {node}"))?;
        }
        finish(ctx, &mut load, &before, &baseline).await?;
        let stats = FreezeStats::new(freezes);
        eprintln!(
            "{}: {count} upgrades, freeze {}; all: {:?}",
            ctx.net.label(),
            stats.summary(),
            stats.sorted
        );
        // How long the upgrades took from the request to the status saying so (same nearest-rank summary).
        eprintln!(
            "{}: upgrade durations {}",
            ctx.net.label(),
            FreezeStats::new(elapsed).summary()
        );
        if !ctx.is_sim() {
            ensure!(
                stats.sorted.len() == count,
                "freeze_ms reported by {} of {count} upgrades",
                stats.sorted.len()
            );
            let p99 = stats.percentile(99).unwrap_or(0);
            ensure!(
                p99 < FREEZE_P99_MS,
                "p99 freeze {p99} ms >= {FREEZE_P99_MS} ms ({})",
                stats.summary()
            );
        }
        Ok(())
    }
);

scenario!(
    seeds = 20,
    /// Each fault hook under load. Every fault before Commit rolls back with no client impact and the old
    /// process running on; `kill_old_after_ready` lets the successor take over; an upgrade afterwards succeeds.
    /// Then `crash_after_commit` on leaf2 is an ordinary crash: its clients are disconnected, the others see them
    /// quit, and a restart rejoins with a new incarnation.
    async fn upgrade_faults(ctx: &mut Ctx) -> anyhow::Result<()> {
        if skip_without_upgrades(ctx, "upgrade_faults").await {
            return Ok(());
        }
        let mut load = start(ctx, BTreeMap::new()).await?;
        let nodes = ctx.net.nodes();
        let before = MeshSnapshot::take(ctx.net.as_mut(), &nodes).await?;
        let baseline = ctx.net.audit_all().await?;
        for (i, f) in ROLLBACK_FAULTS.iter().enumerate() {
            let node = &nodes[i % nodes.len()];
            let report =
                upgrade_while_chatting(ctx.net.as_mut(), &mut load, node, fault(f)).await?;
            ensure!(
                matches!(report.outcome, UpgradeOutcome::Failed { .. }),
                "{f} on {node}: {report:?}"
            );
            ensure_kept(&report)?;
            eprintln!("{f} on {node}: {:?}", report.outcome);
            load.chat_for(ctx.net.as_mut(), GAP_MS).await?;
            load.check()
                .with_context(|| format!("after {f} on {node}"))?;
        }
        for (node, opts) in [
            ("hub2", fault(TAKEOVER_FAULT)),
            ("hub1", UpgradeOpts::default()),
        ] {
            let report = upgrade_while_chatting(ctx.net.as_mut(), &mut load, node, opts).await?;
            ensure!(
                report.outcome == UpgradeOutcome::Succeeded,
                "{node}: {report:?}"
            );
            ensure_switched(&report)?;
            load.chat_for(ctx.net.as_mut(), GAP_MS).await?;
            load.check()
                .with_context(|| format!("after upgrading {node}"))?;
        }
        finish(ctx, &mut load, &before, &baseline).await?;

        let victim = "leaf2";
        let old = ctx.net.state(victim).await?.incarnation;
        let gone = load.drop_node(victim);
        let report = ctx
            .net
            .upgrade(
                victim,
                fault(CRASH_FAULT),
                ircu3_scenarios::upgrade::UPGRADE_TIMEOUT,
            )
            .await?;
        ensure!(
            matches!(report.outcome, UpgradeOutcome::Gone { .. }),
            "{CRASH_FAULT} on {victim}: {report:?}"
        );
        for c in load.clients.iter().filter(|c| c.node == victim) {
            ensure!(
                ctx.net.irc_closed(c.id).await?.is_some(),
                "{} still connected to the crashed {victim}",
                c.nick
            );
        }
        load.wait_quits(ctx.net.as_mut(), &gone, QUIT_TIMEOUT)
            .await?;
        load.check()?;
        ctx.net.restart(victim, NodeOverrides::default()).await?;
        ctx.net.wait_ready(victim, READY_TIMEOUT).await?;
        let new = ctx.net.state(victim).await?.incarnation;
        ensure!(new > old, "{victim}: incarnation {old:?} -> {new:?}");
        ctx.wait_linked().await?;
        load.chat_for(ctx.net.as_mut(), GAP_MS).await?;
        load.settle(ctx.net.as_mut()).await?;
        load.check()?;
        let report = ctx.wait_converged().await?;
        assert_identical_states(&report)
    }
);

scenario!(
    seeds = 20,
    /// A rollout that raises `max_rules_version` from the released rules to the next (unreleased) version by hot
    /// reload: each node's successor loads the new config and advertises it, the network stays on the released rules
    /// until the last node is upgraded, then activates the next; lowering it below the active version afterwards is
    /// refused (rolled back). Under load, with the same checks as `upgrade_under_load`.
    async fn upgrade_rules(ctx: &mut Ctx) -> anyhow::Result<()> {
        if skip_without_upgrades(ctx, "upgrade_rules").await {
            return Ok(());
        }
        let (released, next) = (
            ircu3_core::rules::SUPPORTED_MAX_RULES,
            ircu3_core::rules::UNRELEASED_MAX_RULES,
        );
        let mut topology = Topology::quick();
        topology.set_netsplit_delay(Some(0));
        topology.set_unreleased_rules(Some(next));
        let overrides = topology
            .members()
            .into_iter()
            .map(|m| (m.name, max_rules(released)))
            .collect();
        let mut load = start_on(ctx, topology, overrides).await?;
        let nodes = ctx.net.nodes();
        let before = MeshSnapshot::take(ctx.net.as_mut(), &nodes).await?;
        let baseline = ctx.net.audit_all().await?;
        let raise = UpgradeOpts {
            overrides: Some(max_rules(next)),
            ..UpgradeOpts::default()
        };
        for (i, node) in nodes.iter().enumerate() {
            let report =
                upgrade_while_chatting(ctx.net.as_mut(), &mut load, node, raise.clone()).await?;
            ensure!(
                report.outcome == UpgradeOutcome::Succeeded,
                "{node}: {report:?}"
            );
            ensure_switched(&report)?;
            let s = ctx.net.state(node).await?;
            ensure!(
                s.max_rules_version == next,
                "{node} advertises v{}",
                s.max_rules_version
            );
            load.chat_for(ctx.net.as_mut(), GAP_MS).await?;
            if i + 1 < nodes.len() {
                for n in &nodes {
                    let v = ctx.net.state(n).await?.rules_version;
                    ensure!(
                        v == released,
                        "{n} on rules v{v} with {node} upgraded, not all"
                    );
                }
            }
        }
        let budget = u64::try_from(READY_TIMEOUT.as_millis()).unwrap_or(u64::MAX);
        let mut waited = 0;
        loop {
            let mut behind = Vec::new();
            for n in &nodes {
                let v = ctx.net.state(n).await?.rules_version;
                if v < next {
                    behind.push(format!("{n} v{v}"));
                }
            }
            if behind.is_empty() {
                break;
            }
            ensure!(
                waited < budget,
                "rules v{next} not active after {READY_TIMEOUT:?}: {}",
                behind.join(", ")
            );
            load.chat_for(ctx.net.as_mut(), GAP_MS).await?;
            waited += GAP_MS;
        }
        let lower = UpgradeOpts {
            overrides: Some(max_rules(released)),
            allow_rules_downgrade: true,
            ..UpgradeOpts::default()
        };
        let report = upgrade_while_chatting(ctx.net.as_mut(), &mut load, "hub1", lower).await?;
        ensure!(
            matches!(report.outcome, UpgradeOutcome::Failed { .. }),
            "below the active rules: {report:?}"
        );
        ensure_kept(&report)?;
        ensure!(ctx.net.state("hub1").await?.max_rules_version == next);
        finish(ctx, &mut load, &before, &baseline).await
    }
);
