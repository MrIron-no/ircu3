//! Edge-case campaign (opt-in: `IRCU3_CAMPAIGN=1`; without it every case returns at once so the default gates stay
//! green). Reproduces the HISTORY of the dev network, not just its topology, then injects one fault and asserts the
//! liveness invariants of Hydra and of the partition machinery. Runs on the sim (many seeds) and on Docker
//! (`IRCU3_DOCKER=1`); see docs/testing.md "Edge-case campaign".
//!
//! History (`History`): start the network, hot-reload every node (the POST /upgrade path), plain users connected before the activation, an idle member (`tap`: in the signed config, not started with
//! the network) started, killed and restarted, an external member (`leaf4`, linked to hub1 and hub2, dialled by them)
//! added by a later signed config, optionally tiny replay buffers so history is pruned.
//!
//! Liveness invariants checked after each fault (bounds in `bounds`):
//!   I1 a member unreachable for longer than reachability + settle + margin gets a `Partition` on the hubs' side;
//!   I2 a Hydra session whose owner leaf is dead, with an acked standby on the hubs' side, is promoted within the bound;
//!   I3 the session is never removed while an eligible standby exists, also when the owner restarts;
//!   I4 lines the client sends after the promotion reach the observer exactly once; the observer never sees a
//!      QUIT/JOIN of the session's user.
//! Except where hydra.md "Owner-uplink domain" forbids a migration (no side holds the whole domain: a hub split that
//! cuts the owner leaf off from both uplinks, `HubSplit`; the owner leaf dying while one of its uplinks is dead,
//! `domain_blocked`): then no node may promote (no second owner), the session ends cleanly (nobody holds alice after
//! the recovery, the observer sees her split QUIT and nothing after it) and the standby is told `HYDRA DETACHED SPLIT`.
//! Each case prints `CAMPAIGN ...` metric lines (and appends them to `IRCU3_CAMPAIGN_OUT`).
#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]

use std::time::Duration;

use anyhow::{Context, ensure};
use ircu3_harness::hydra::{
    self, CHANNEL, DemoOpts, HYDRA_NICK, Mode, OBSERVER_LEAF, OBSERVER_NICK, PRIMARY_LEAF,
    STANDBY_LEAF, membership_violations, password,
};
use ircu3_harness::irc::line::{IrcLine, parse};
use ircu3_harness::irc_client::HYDRA_CAP;
use ircu3_harness::{ClientId, IrcConnectOpts, TlsVersion};
use ircu3_scenarios::{Ctx, IrcLines, assert_identical_states, prefix_nick, scenario};

/// Budget of one expected line.
const LINE: Duration = Duration::from_secs(10);
/// Budget of a promotion after a fault: reachability timeout + partition settle + margin (backend time).
const TAKEOVER: Duration = Duration::from_secs(20);
/// Budget of starting and preparing the network.
const READY: Duration = Duration::from_secs(90);
/// Sim seeds per scenario: each run spans tens of seconds of virtual time.
const SEEDS: u64 = 20;
/// alice's client host on the sim (Hydra checks a standby comes from the session's address; on Docker every client
/// comes from the Docker host).
const ALICE_IP: &str = "192.0.2.7";

/// One Hydra session and its observer.
struct Session {
    primary: ClientId,
    standby: ClientId,
    bob: ClientId,
    id: String,
    lines: IrcLines,
    /// bob's lines from this index on must not show alice leave or come back.
    watch_from: usize,
}

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::time::Instant;

use ircu3_core::event::Payload;
use ircu3_core::ids::ServerId;
use ircu3_harness::netconfig::propose_members;
use ircu3_harness::network::{NodeState, UpgradeOpts, UpgradeOutcome};
use ircu3_harness::topology::{Checkpoints, ResumeSection, Topology};
use ircu3_harness::{InjectResult, NodeOverrides};
use ircu3_scenarios::upgrade::skip_without_upgrades;

/// The rules every node runs (a hot reload keeps them: the campaign runs one rules version).
const RULES: u16 = ircu3_core::rules::SUPPORTED_MAX_RULES;
/// Replay buffer of `prune` histories: small enough that churn prunes the log (`log_len` 0 and snapshot joins).
const PRUNE_BUFFER: u64 = 300;
const SPARE_SMALL: &str = "leaf4";
const SPARE_BIG: &str = "leaf7";
const TAP: &str = "tap";

fn enabled() -> bool {
    std::env::var("IRCU3_CAMPAIGN").is_ok_and(|v| !v.is_empty() && v != "0")
}

/// Which pieces of the dev network's history a case reproduces.
#[derive(Debug, Clone, Copy)]
struct History {
    /// Hot-reload every node after the start (the POST /upgrade path).
    activate: bool,
    /// An idle member `tap` (in the signed config, not started with the network): started, killed, restarted.
    tap: bool,
    /// An external member (`leaf4`, linked to hub1+hub2, dialled by them) added by a later signed config.
    spare: bool,
    /// Tiny replay buffers plus churn: pruned logs.
    prune: bool,
    /// Plain users connected before the activation.
    pre_users: bool,
    /// 5 hubs + 6 leaves (+ the external member) instead of 3 + 3.
    big: bool,
    /// Leave the hot reloads to the caller (activation faults).
    defer: bool,
    /// With `spare`: the external member is started BEFORE the signed config adding it (longer than `join_grace_ms`
    /// before, so it finds no member willing to link), and the config is proposed while it keeps dialling: it links
    /// within the same second (the dev incident, an external member).
    early: bool,
}

const FRESH: History = History {
    activate: false,
    tap: false,
    spare: false,
    prune: false,
    pre_users: false,
    big: false,
    defer: false,
    early: false,
};
const ACTIVATED: History = History {
    activate: true,
    pre_users: true,
    ..FRESH
};
const DEV: History = History {
    activate: true,
    tap: true,
    spare: true,
    prune: false,
    pre_users: true,
    big: false,
    defer: false,
    early: false,
};
const DEV_BIG: History = History { big: true, ..DEV };
const DEV_PRUNED: History = History { prune: true, ..DEV };
/// A long-lived pruned network (no hot reloads), an external member started before the config
/// adding it and linked within the same second as the config applies.
const EARLY_EXT_PRUNED: History = History {
    spare: true,
    prune: true,
    early: true,
    pre_users: true,
    ..FRESH
};

impl History {
    fn name(self) -> String {
        let mut s = String::new();
        for (on, n) in [
            (self.activate, "act"),
            (self.tap, "tap"),
            (self.spare, "ext"),
            (self.prune, "prune"),
            (self.pre_users, "pre"),
            (self.big, "big"),
            (self.early, "early"),
        ] {
            if on {
                s.push_str(n);
                s.push('+');
            }
        }
        if s.is_empty() {
            "fresh".into()
        } else {
            s.pop();
            s
        }
    }
}

fn max_rules(v: u16, prune: bool) -> NodeOverrides {
    NodeOverrides {
        max_rules_version: Some(v),
        replay_buffer_max_events: prune.then_some(PRUNE_BUFFER),
    }
}

/// Liveness bounds (backend time from the fault): reachability 2 s + partition settle 2 s + margin.
struct Bounds {
    partition_ms: u64,
    promote_ms: u64,
    /// A restarted member is merged back (every live node sees it, every partitioned state holds it) within this
    /// long after it is ready: it partitions alone first (its log holds the hubs' Partition without it), then the
    /// branches merge (reachability 2 s + partition settle 2 s + merge settle 2 s + the offer round). Measured
    /// 6.25-7.5 s on the sim (5 rejoin cases x 20 seeds); see docs/testing.md "Edge-case campaign".
    rejoin_ms: u64,
}

fn bounds(ctx: &Ctx) -> Bounds {
    if ctx.is_sim() {
        Bounds {
            partition_ms: 7_000,
            promote_ms: 10_000,
            rejoin_ms: 10_000,
        }
    } else {
        Bounds {
            partition_ms: 10_000,
            promote_ms: 15_000,
            rejoin_ms: 15_000,
        }
    }
}

struct Timer {
    clock0: u64,
    real: Instant,
}

impl Timer {
    fn start(ctx: &Ctx) -> Timer {
        Timer {
            clock0: ctx.clock_ms,
            real: Instant::now(),
        }
    }
    fn ms(&self, ctx: &Ctx) -> u64 {
        if ctx.is_sim() {
            ctx.clock_ms - self.clock0
        } else {
            u64::try_from(self.real.elapsed().as_millis()).unwrap_or(u64::MAX)
        }
    }
}

/// The network under test.
struct Wd {
    s: Option<Session>,
    h: History,
    started: BTreeSet<String>,
    dead: BTreeSet<String>,
    paused: BTreeSet<String>,
    isolated: BTreeSet<String>,
    cfg: u64,
    violations: Vec<String>,
    case: String,
}

impl Wd {
    fn spare(&self) -> &'static str {
        if self.h.big { SPARE_BIG } else { SPARE_SMALL }
    }
    fn live(&self) -> Vec<String> {
        self.started
            .iter()
            .filter(|n| !self.dead.contains(*n) && !self.paused.contains(*n))
            .cloned()
            .collect()
    }
    /// Live nodes that are not cut off.
    fn side(&self, without: &[&str]) -> Vec<String> {
        self.live()
            .into_iter()
            .filter(|n| !self.isolated.contains(n) && !without.contains(&n.as_str()))
            .collect()
    }
    fn fail(&mut self, what: impl Into<String>) {
        self.violations.push(what.into());
    }
    fn s(&mut self) -> &mut Session {
        self.s.as_mut().expect("session")
    }
}

/// Appends a metric to `IRCU3_CAMPAIGN_OUT` (when set) and prints it.
fn record(ctx: &Ctx, w: &Wd, key: &str, value: impl std::fmt::Display) {
    let line = format!(
        "CAMPAIGN {} case={} history={} {key}={value} seed={}",
        ctx.net.label(),
        w.case,
        w.h.name(),
        ctx.seed
    );
    eprintln!("{line}");
    if let Ok(path) = std::env::var("IRCU3_CAMPAIGN_OUT")
        && let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
    {
        let _ = writeln!(f, "{line}");
    }
}

fn sid(ctx: &Ctx, name: &str) -> anyhow::Result<ServerId> {
    ctx.topology
        .members()
        .into_iter()
        .find(|m| m.name == name)
        .map(|m| ServerId(m.id))
        .with_context(|| format!("{name} is not a member"))
}

/// Proposes config `version` of `members` on `node` until the node takes it.
async fn propose_accepted(
    ctx: &mut Ctx,
    node: &str,
    members: &[String],
    version: u64,
) -> anyhow::Result<()> {
    let mut waited = 0;
    loop {
        match propose_members(ctx.net.as_mut(), node, members, version).await? {
            InjectResult::Confirmed { .. } | InjectResult::Unconfirmed { .. } => return Ok(()),
            InjectResult::Refused { reason }
                if waited < 30_000 && (reason == "no majority" || reason == "not ready") =>
            {
                ctx.sleep(100).await?;
                waited += 100;
            }
            InjectResult::Refused { reason } => {
                anyhow::bail!("{node}: config v{version} refused: {reason}")
            }
        }
    }
}

async fn wait_ready_all(ctx: &mut Ctx, nodes: &[String]) -> anyhow::Result<()> {
    for n in nodes {
        ctx.net.wait_ready(n, READY).await?;
    }
    Ok(())
}

/// Builds the network of `h`; with `session`, a Hydra session (alice primary on leaf1, standby on leaf2, bob on leaf3).
async fn build(ctx: &mut Ctx, h: History, with_session: bool, case: &str) -> anyhow::Result<Wd> {
    let (hubs, leaves) = if h.big { (5, 6) } else { (3, 3) };
    let spare_name = if h.big { SPARE_BIG } else { SPARE_SMALL };
    let mut t = Topology::custom(hubs, leaves + u32::from(h.spare), 2)?;
    // Frequent growth checkpoints on both backends: `IRCU3_CHECKPOINT_MS`, `IRCU3_CHECKPOINT_MAX_EVENTS` (node.toml
    // `[test]`, test-control builds).
    t.set_checkpoints(Checkpoints::from_env());
    t.set_resume(Some(ResumeSection {
        tls_only: true,
        ..ResumeSection::test()
    }));
    if h.spare {
        t.set_spare(spare_name, true)?;
    }
    if h.tap {
        t.set_tap(Some("hub1"))?;
    }
    ctx.topology = t;
    let v0 = RULES;
    let overrides: BTreeMap<String, NodeOverrides> = ctx
        .topology
        .members()
        .into_iter()
        .map(|m| (m.name, max_rules(v0, h.prune)))
        .collect();
    // `Ctx::start_with` waits for every member, the idle tap included, which Docker does not start.
    ctx.net
        .start(&ctx.topology, overrides)
        .await
        .context("start")?;
    let booted: BTreeSet<String> = ctx
        .topology
        .members()
        .into_iter()
        .map(|m| m.name)
        .filter(|n| ctx.topology.starts_at_boot(n))
        .collect();
    let mut booted_list: Vec<String> = booted.iter().cloned().collect();
    if h.tap {
        // The idle member comes up with the others: every member of the network must advertise a rules version
        // before it activates (Docker does not start the idle tap itself).
        ctx.net.restart(TAP, max_rules(v0, h.prune)).await?;
        booted_list.push(TAP.to_string());
    }
    hydra::wait_all(ctx.net.as_mut(), &booted_list, "ready", READY, |_, s| {
        s.ready
    })
    .await?;
    hydra::wait_all(
        ctx.net.as_mut(),
        &booted_list,
        &format!("at rules v{v0}"),
        READY,
        |_, s| s.rules_version >= v0,
    )
    .await?;
    let mut w = Wd {
        s: None,
        h,
        started: ctx
            .topology
            .members()
            .into_iter()
            .map(|m| m.name)
            .filter(|n| ctx.topology.starts_at_boot(n))
            .collect(),
        dead: BTreeSet::new(),
        paused: BTreeSet::new(),
        isolated: BTreeSet::new(),
        cfg: 1,
        violations: Vec::new(),
        case: case.to_string(),
    };
    let initial: Vec<String> = ctx
        .topology
        .initial_members()
        .into_iter()
        .map(|m| m.name)
        .collect();
    propose_accepted(ctx, "hub1", &initial, 1)
        .await
        .context("config v1")?;
    let live = w.live();
    hydra::wait_all(
        ctx.net.as_mut(),
        &live,
        "holding config v1",
        READY,
        |_, s| s.state.network.is_some(),
    )
    .await?;

    if h.tap {
        w.started.insert(TAP.into());
    }
    let live = w.live();
    if h.pre_users {
        for (nick, node) in [("carol", "hub1"), ("dave", "hub2"), ("erin", "leaf3")] {
            let c = ctx.net.irc_connect(node, IrcConnectOpts::new(nick)).await?;
            ctx.net.irc_send(c, "JOIN #pre").await?;
        }
    }
    if h.activate && !h.defer {
        let order = shuffled(ctx, &live);
        upgrade_nodes(ctx, &w, &order).await?;
        wait_rules_live(ctx, &w, RULES).await.context("rules")?;
    }
    if h.prune {
        churn(ctx).await?;
    }
    if h.tap {
        // An idle member killed and restarted.
        ctx.net.kill(TAP).await?;
        ctx.sleep(3_000).await?;
        ctx.net.restart(TAP, max_rules(RULES, h.prune)).await?;
        ctx.net.wait_ready(TAP, READY).await?;
    }
    if h.spare {
        let all: Vec<String> = ctx.topology.members().into_iter().map(|m| m.name).collect();
        w.cfg = 2;
        if h.early {
            // Started first: no member links to it yet (it is not in their config), its join grace runs out.
            ctx.net
                .restart(spare_name, max_rules(RULES, h.prune))
                .await?;
            ctx.sleep(5_000).await?;
            let early = ctx.net.state(spare_name).await?;
            record(
                ctx,
                &w,
                "early_spare",
                format!("ready:{},rules:{}", early.ready, early.rules_version),
            );
        }
        propose_accepted(ctx, "hub1", &all, 2)
            .await
            .context("config v2")?;
        if !h.early {
            ctx.net
                .restart(spare_name, max_rules(RULES, h.prune))
                .await?;
        }
        ctx.net.wait_ready(spare_name, READY).await?;
        w.started.insert(spare_name.into());
        let live = w.live();
        hydra::wait_all(
            ctx.net.as_mut(),
            &live,
            "holding config v2",
            READY,
            |_, s| s.state.network.as_ref().is_some_and(|c| c.version == 2),
        )
        .await?;
        if h.early {
            // It was Ready on its own genesis before the config (no member linked to it): holding config v2 means it
            // went back to joining and joined the network's history instead of keeping its own (rules v1, no config).
            let s = ctx.net.state(spare_name).await?;
            record(
                ctx,
                &w,
                "genesis_rejoins",
                format!(
                    "{},snapshot_joins:{},rules:{}",
                    s.counters.genesis_rejoins, s.counters.snapshot_joins, s.rules_version
                ),
            );
        }
    }
    ctx.wait_converged().await.context("history converged")?;
    // Settled means every live member sees every other: a member that joined a branch by snapshot (the spare after
    // a checkpoint) is outside the branch side, invisible and needs no Partition when it dies, until the leader's
    // growth checkpoint takes it in. The faults start from a settled mesh.
    let live = w.live();
    let ids: Vec<ServerId> = live
        .iter()
        .map(|n| sid(ctx, n))
        .collect::<anyhow::Result<_>>()?;
    hydra::wait_all(
        ctx.net.as_mut(),
        &live,
        "seeing every live member",
        READY,
        |_, s| ids.iter().all(|id| s.visible.contains(id)),
    )
    .await
    .context("history settled")?;
    if with_session {
        let (s, _) = session(ctx).await?;
        w.s = Some(s);
        wait_acked(ctx, &w).await?;
    }
    Ok(w)
}

async fn wait_rules_live(ctx: &mut Ctx, w: &Wd, v: u16) -> anyhow::Result<()> {
    let live = w.live();
    hydra::wait_all(
        ctx.net.as_mut(),
        &live,
        &format!("at rules v{v}"),
        READY,
        |_, s| s.rules_version >= v,
    )
    .await
}

fn shuffled(ctx: &mut Ctx, nodes: &[String]) -> Vec<String> {
    let mut order = nodes.to_vec();
    for i in (1..order.len()).rev() {
        let j = usize::try_from(ctx.rng.next_u64() % (i as u64 + 1)).unwrap_or(0);
        order.swap(i, j);
    }
    order
}

/// Hot reload of each node, in order.
async fn upgrade_nodes(ctx: &mut Ctx, w: &Wd, nodes: &[String]) -> anyhow::Result<()> {
    for node in nodes {
        let r = ctx
            .net
            .upgrade(
                node,
                UpgradeOpts {
                    overrides: Some(max_rules(RULES, w.h.prune)),
                    ..UpgradeOpts::default()
                },
                Duration::from_secs(60),
            )
            .await
            .with_context(|| format!("upgrade {node}"))?;
        ensure!(
            r.outcome == UpgradeOutcome::Succeeded,
            "upgrade {node}: {r:?}"
        );
    }
    Ok(())
}

/// Churn that overflows `PRUNE_BUFFER`: short-lived users on hub2.
async fn churn(ctx: &mut Ctx) -> anyhow::Result<()> {
    let n = if ctx.is_sim() { 200 } else { 120 };
    for i in 0..n {
        let c = ctx
            .net
            .irc_connect("hub2", IrcConnectOpts::new(&format!("ch{i}")))
            .await?;
        ctx.net.irc_send(c, "JOIN #churn").await?;
        ctx.net.irc_send(c, "QUIT :bye").await?;
        ctx.net.irc_close(c).await.ok();
    }
    Ok(())
}

async fn wait_acked(ctx: &mut Ctx, w: &Wd) -> anyhow::Result<()> {
    let nodes = w.live();
    hydra::wait_all(
        ctx.net.as_mut(),
        &nodes,
        "holding an acked standby",
        LINE,
        |_, st| {
            st.state.users.values().any(|u| {
                u.hydra
                    .as_ref()
                    .is_some_and(|h| h.standbys.values().any(|sb| sb.acked))
            })
        },
    )
    .await
}

/// `(owner server, generation, has hydra)` of every alice a node holds.
fn alices(s: &NodeState) -> Vec<(u32, u32, bool)> {
    s.state
        .users
        .values()
        .filter(|u| u.nick.eq_ignore_ascii_case(HYDRA_NICK))
        .map(|u| (u.owner.server.0, u.generation.0, u.hydra.is_some()))
        .collect()
}

async fn snap(ctx: &mut Ctx, nodes: &[String]) -> BTreeMap<String, NodeState> {
    let mut out = BTreeMap::new();
    for n in nodes {
        if let Ok(s) = ctx.net.state(n).await {
            out.insert(n.clone(), s);
        }
    }
    out
}

/// After a member's restart: waits until every live node sees every live node (`visible`) and every partitioned state
/// holds them all (`state.side`): the rejoined member is merged back. Records `rejoin_ms` (from ready); a violation
/// past `Bounds::rejoin_ms`.
async fn wait_rejoined(ctx: &mut Ctx, w: &mut Wd, who: &str) {
    let live = w.live();
    let mut ids: BTreeSet<u32> = BTreeSet::new();
    for n in &live {
        if let Ok(id) = sid(ctx, n) {
            ids.insert(id.0);
        }
    }
    let t = Timer::start(ctx);
    let limit = bounds(ctx).rejoin_ms;
    loop {
        let snaps = snap(ctx, &live).await;
        let done = snaps.len() == live.len()
            && snaps.values().all(|s| {
                let vis: BTreeSet<u32> = s.visible.iter().map(|x| x.0).collect();
                ids.is_subset(&vis)
                    && s.state
                        .side
                        .as_ref()
                        .is_none_or(|x| ids.iter().all(|i| x.contains(&ServerId(*i))))
            });
        if done {
            record(ctx, w, &format!("rejoin_ms[{who}]"), t.ms(ctx));
            return;
        }
        if t.ms(ctx) > limit {
            let d = diag(ctx, w, who).await;
            w.fail(format!(
                "{who} not merged back {limit} ms after it was ready\n{d}"
            ));
            return;
        }
        let _ = ctx.sleep(250).await;
    }
}

/// What every live node thinks, for a failure message: where it stalls.
async fn diag(ctx: &mut Ctx, w: &Wd, victim: &str) -> String {
    let vid = sid(ctx, victim).ok();
    let mut out = String::new();
    let events = ctx.net.audit_all().await.unwrap_or_default();
    let parts: Vec<String> = events
        .iter()
        .filter_map(|e| match &e.payload {
            Payload::Partition { side, .. } => Some(format!(
                "Partition@{}:{} side={:?}",
                e.origin.server.0,
                e.seq,
                side.iter().map(|s| s.0).collect::<Vec<_>>()
            )),
            Payload::ServerRestarted { server, .. } if Some(*server) == vid => Some(format!(
                "ServerRestarted({})@{}:{}",
                server.0, e.origin.server.0, e.seq
            )),
            Payload::Exclude { .. } => Some(format!("Exclude@{}:{}", e.origin.server.0, e.seq)),
            Payload::HydraPromote { .. } => {
                Some(format!("HydraPromote@{}:{}", e.origin.server.0, e.seq))
            }
            _ => None,
        })
        .collect();
    out.push_str(&format!("  events: {parts:?}\n"));
    let live = w.live();
    for (n, s) in snap(ctx, &live).await {
        let up: Vec<u32> = s
            .links
            .iter()
            .filter(|l| l.established)
            .map(|l| l.peer.0)
            .collect();
        out.push_str(&format!(
            "  {n}: ready={} rules=v{} majority={} reachable={:?} visible={:?} links_up={up:?} alice={:?} cfg={:?} phase={:?} halted={:?} log_len={} side={:?}\n",
            s.ready,
            s.rules_version,
            s.majority,
            s.reachable.iter().map(|x| x.0).collect::<Vec<_>>(),
            s.visible.iter().map(|x| x.0).collect::<Vec<_>>(),
            alices(&s),
            s.state.network.as_ref().map(|c| c.version),
            s.phase,
            s.halted,
            s.log_len,
            s.state.side.as_ref().map(|x| x.iter().map(|y| y.0).collect::<Vec<_>>()),
        ));
    }
    out
}

async fn partitions_without(ctx: &mut Ctx, victim: &str) -> anyhow::Result<usize> {
    let vid = sid(ctx, victim)?;
    let events = ctx.net.audit_all().await?;
    Ok(events
        .iter()
        .filter(|e| matches!(&e.payload, Payload::Partition { side, .. } if !side.contains(&vid)))
        .count())
}

/// I1: a Partition without `victim` appears (beyond `before`) within the bound.
async fn expect_partition(ctx: &mut Ctx, w: &mut Wd, victim: &str, before: usize, t: &Timer) {
    let b = bounds(ctx);
    loop {
        match partitions_without(ctx, victim).await {
            Ok(n) if n > before => {
                let ms = t.ms(ctx);
                record(ctx, w, &format!("partition_ms[{victim}]"), ms);
                // The Partition must also take effect in every live node's state (state.side loses the victim).
                let vid = sid(ctx, victim).map(|x| x.0).unwrap_or(0);
                let side = w.side(&[victim]);
                let mut waited = 0;
                loop {
                    let bad: Vec<String> = snap(ctx, &side)
                        .await
                        .into_iter()
                        .filter(|(_, s)| {
                            s.state
                                .side
                                .as_ref()
                                .is_none_or(|x| x.iter().any(|y| y.0 == vid))
                        })
                        .map(|(n, _)| n)
                        .collect();
                    if bad.is_empty() {
                        break;
                    }
                    // The victim is back (restarted after its Partition, e.g. `KillOwner(Some(5_000))`): a branch
                    // that took it in again (a growth checkpoint, a heal) rightly holds it; nothing left to judge.
                    if w.live().iter().any(|n| n == victim) && !w.isolated.contains(victim) {
                        break;
                    }
                    if waited >= 3_000 {
                        let d = diag(ctx, w, victim).await;
                        w.fail(format!(
                            "I1b a Partition without {victim} exists but state.side of {bad:?} still holds it (ignored by apply)\n{d}"
                        ));
                        break;
                    }
                    let _ = ctx.sleep(100).await;
                    waited += 100;
                }
                return;
            }
            _ => {}
        }
        if t.ms(ctx) > b.partition_ms {
            let d = diag(ctx, w, victim).await;
            w.fail(format!(
                "I1 no Partition without {victim} within {} ms of the fault\n{d}",
                b.partition_ms
            ));
            return;
        }
        let _ = ctx.sleep(100).await;
    }
}

/// I2/I3: every node on `nodes` holds exactly one alice owned by `owner` at generation >= `gen`; a node that
/// loses alice entirely while the session has an eligible standby is a lost session (I3).
async fn expect_owner(
    ctx: &mut Ctx,
    w: &mut Wd,
    nodes: &[String],
    owner: &str,
    gen_min: u32,
    victim: &str,
    t: &Timer,
    why: &str,
) -> Option<u64> {
    let b = bounds(ctx);
    let owner_id = sid(ctx, owner).map(|s| s.0).unwrap_or(0);
    loop {
        let states = snap(ctx, nodes).await;
        let mut ok = states.len() == nodes.len();
        let mut lost = Vec::new();
        for (n, s) in &states {
            let a = alices(s);
            if a.is_empty() {
                lost.push(n.clone());
            }
            if !(a.len() == 1 && a[0].0 == owner_id && a[0].1 >= gen_min && a[0].2) {
                ok = false;
            }
        }
        if ok {
            let ms = t.ms(ctx);
            record(ctx, w, &format!("owner_ms[{why}]"), ms);
            return Some(ms);
        }
        if t.ms(ctx) > b.promote_ms {
            let d = diag(ctx, w, victim).await;
            let kind = if lost.is_empty() {
                "I2 no promotion".to_string()
            } else {
                format!("I3 session REMOVED on {lost:?}")
            };
            w.fail(format!(
                "{kind} to {owner} (gen>={gen_min}) within {} ms [{why}]\n{d}",
                b.promote_ms
            ));
            return None;
        }
        let _ = ctx.sleep(100).await;
    }
}

/// I4: the client's lines sent on `conn` reach bob exactly once and bob never saw alice leave or come back.
async fn expect_traffic(ctx: &mut Ctx, w: &mut Wd, use_standby: bool, tag: &str) {
    let (conn, bob) = {
        let s = w.s();
        (if use_standby { s.standby } else { s.primary }, s.bob)
    };
    for i in 0..5 {
        let line = format!("PRIVMSG {CHANNEL} :{tag}-{i}");
        if let Err(e) = ctx.net.irc_send(conn, &line).await {
            w.fail(format!("I4 cannot send on the live connection: {e:#}"));
            return;
        }
        let _ = ctx.sleep(50).await;
    }
    let mut waited = 0;
    let counts = loop {
        let all = match w.s().lines.all(ctx.net.as_mut(), bob).await {
            Ok(a) => a,
            Err(e) => {
                w.fail(format!("I4 bob unreadable: {e:#}"));
                return;
            }
        };
        let counts: Vec<usize> = (0..5)
            .map(|i| {
                let needle = format!("{tag}-{i}");
                all.iter()
                    .filter(|raw| {
                        parse(raw.as_bytes()).is_ok_and(|l| {
                            l.command == "PRIVMSG" && l.params.get(1).is_some_and(|t| *t == needle)
                        })
                    })
                    .count()
            })
            .collect();
        if counts.iter().all(|c| *c >= 1) || waited >= 10_000 {
            break counts;
        }
        let _ = ctx.sleep(100).await;
        waited += 100;
    };
    // Duplicates would arrive soon after.
    let _ = ctx.sleep(500).await;
    let all = w
        .s()
        .lines
        .all(ctx.net.as_mut(), bob)
        .await
        .unwrap_or_default();
    let counts2: Vec<usize> = (0..5)
        .map(|i| {
            let needle = format!("{tag}-{i}");
            all.iter()
                .filter(|raw| {
                    parse(raw.as_bytes()).is_ok_and(|l| {
                        l.command == "PRIVMSG" && l.params.get(1).is_some_and(|t| *t == needle)
                    })
                })
                .count()
        })
        .collect();
    let _ = counts;
    if counts2.iter().any(|c| *c != 1) {
        w.fail(format!(
            "I4 bob got {counts2:?} copies of the 5 lines sent as {tag} (want exactly 1 each)"
        ));
    }
}

async fn expect_no_quit(ctx: &mut Ctx, w: &mut Wd) {
    let s = w.s();
    let from = s.watch_from;
    match s.lines.all(ctx.net.as_mut(), s.bob).await {
        Ok(all) => {
            let bad = membership_violations(&all[from..], HYDRA_NICK);
            if !bad.is_empty() {
                w.fail(format!("I4 bob saw alice leave or come back: {bad:?}"));
            }
        }
        Err(e) => w.fail(format!("I4 bob unreadable: {e:#}")),
    }
}

// ---------------------------------------------------------------------------------------------
// Faults
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
enum Fault {
    /// SIGKILL the owner leaf; restart after `ms` (`None`: after the checks).
    KillOwner(Option<u64>),
    /// Cut the owner leaf off; heal after the checks.
    PartitionOwner,
    /// `docker pause` the owner leaf; resume after the checks.
    PauseOwner,
    /// Cut the owner leaf off and heal it `n` times, `ms` apart (below the reachability timeout nothing may happen).
    FlapOwner(u32, u64),
    KillStandby,
    KillHub(&'static str),
    /// All three hubs apart: `[hub1] | [hub2] | [hub3 + every leaf]`. leaf1 links only to hub1 and hub2, so it is cut
    /// off alone with no hub of alice's domain {hub1 hub2}, and no side holds the whole domain: the primary is killed
    /// `ISOLATED`, no side may promote, the session ends (hydra.md "Owner-uplink domain", Partition and Lease).
    HubSplit,
    /// A hub split that keeps one of the owner's uplinks with it: `[hub1 leaf1 tap ext] | [hub2] | [the rest]`. The
    /// session stays on the primary's side and works (lease through hub1, no kill), the far sides remove it as a split
    /// user, at the heal it reappears, owned by leaf1 as before.
    HubSplitKeepsOwner,
    KillIdle,
    KillExternal,
    /// Owner killed, hub2 hot-reloaded right after.
    KillOwnerReloadHub,
    /// The owner's own hot reload crashes after the commit.
    CrashOwnerInReload,
    /// Owner cut off, a signed config proposed on the hubs' side meanwhile.
    ConfigDuringSplit,
    /// Owner killed, then voted out by a signed config.
    ConfigRemoveDeadOwner,
    /// Another member killed, then the owner `ms` later. When the member is one of the owner's uplinks the domain is
    /// cut and the session ends as a split user (no migration, see `domain_blocked`).
    KillThenOwner(&'static str, u64),
    /// One of the owner's uplinks killed and partitioned off, then removed from the network config by a signed config
    /// (the operators drop the dead hub); the domain drops it and a later owner failure migrates again.
    KillHubRemoveThenOwner(&'static str),
    /// Another member killed for `ms`, started again (it rejoins by snapshot when logs are pruned), settled for
    /// 6 s; then the owner killed (the growth-checkpoint incident).
    RejoinThenOwner(&'static str, u64),
}

use Fault::*;

fn owner_dies(f: Fault) -> bool {
    matches!(
        f,
        KillOwner(_)
            | PartitionOwner
            | PauseOwner
            | KillOwnerReloadHub
            | CrashOwnerInReload
            | ConfigDuringSplit
            | ConfigRemoveDeadOwner
            | KillThenOwner(..)
            | RejoinThenOwner(..)
            | KillHubRemoveThenOwner(_)
    )
}

/// The hubs the owner leaf links to in the signed config: the Hydra session's domain (hydra.md "Owner-uplink domain":
/// a leaf declares its hub link neighbours).
fn owner_uplinks(ctx: &Ctx) -> Vec<String> {
    uplinks_of(ctx, PRIMARY_LEAF)
}

/// The hubs `leaf` links to in the signed config.
fn uplinks_of(ctx: &Ctx, leaf: &str) -> Vec<String> {
    ctx.topology
        .links()
        .into_iter()
        .filter_map(|(a, b)| {
            if b == leaf {
                Some(a)
            } else if a == leaf {
                Some(b)
            } else {
                None
            }
        })
        .collect()
}

/// The standby's leaf was cut off from every uplink before the owner died (`bg` dead and the other member down at the
/// same time, e.g. hub3 and hub2 for leaf2): its side removed the session and closed the standby (`HYDRA DETACHED
/// SPLIT`), the hubs' side dropped the standby from the record (hydra.md "Owner-uplink domain", Partition: standbys
/// outside the side go), and the campaign's client does not attach again. With no standby left the owner's death ends
/// the session (no eligible standby, no promotion).
fn standby_lost(ctx: &Ctx, f: Fault, bg: Option<&str>) -> bool {
    let other = match f {
        KillThenOwner(o, _) | RejoinThenOwner(o, _) => Some(o),
        _ => None,
    };
    let dead: Vec<&str> = bg.into_iter().chain(other).collect();
    let up = uplinks_of(ctx, STANDBY_LEAF);
    owner_dies(f) && !up.is_empty() && up.iter().all(|h| dead.contains(&h.as_str()))
}

/// The owner leaf fails while one of its uplinks is dead (`KillThenOwner` of a domain hub, or a domain hub as the
/// background victim): per hydra.md "Owner-uplink domain" (Partition: promote only if `D ⊆ S`; Availability: "with
/// such a hub dead, a leaf failure does not migrate until the heal (or until the dead hub is removed from the
/// config while whole)") the hubs' side cannot tell the dead uplink from one that is with the owner, so it removes
/// the session as a split user. A member that rejoined before the owner died (`RejoinThenOwner`) blocks nothing.
fn domain_blocked(ctx: &Ctx, f: Fault, bg: Option<&str>) -> bool {
    let up = owner_uplinks(ctx);
    let dead_uplink = |n: &str| up.iter().any(|h| h == n);
    owner_dies(f)
        && (matches!(f, KillThenOwner(other, _) if dead_uplink(other))
            || bg.is_some_and(dead_uplink))
}

/// How the session must end after recovery (`finish`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    /// Promoted to the standby leaf: one Hydra alice owned by it.
    Migrated,
    /// Still one Hydra alice (owner not checked).
    Kept,
    /// Still one Hydra alice, owned by the original primary's leaf, and it speaks to bob after the heal.
    KeptByOwner,
    /// The session ended (no side could promote it): nobody holds alice, bob saw her split QUIT and nothing else
    /// (no JOIN/QUIT blip at the recovery).
    Ended,
}

async fn restart_node(ctx: &mut Ctx, w: &mut Wd, n: &str) -> anyhow::Result<()> {
    ctx.net.restart(n, max_rules(RULES, w.h.prune)).await?;
    w.dead.remove(n);
    Ok(())
}

async fn kill_node(ctx: &mut Ctx, w: &mut Wd, n: &str) -> anyhow::Result<()> {
    ctx.net.kill(n).await?;
    w.dead.insert(n.to_string());
    Ok(())
}

/// Runs one case: history, fault, invariants, recovery, final checks.
async fn run_case(ctx: &mut Ctx, h: History, f: Fault, case: &str) -> anyhow::Result<()> {
    if !enabled() {
        return Ok(());
    }
    if h.activate && skip_without_upgrades(ctx, case).await {
        return Ok(());
    }
    if !ctx.is_sim() && matches!(f, CrashOwnerInReload) {
        eprintln!("SKIP {case}: crash during hot reload is sim-only (audit of a vanished process)");
        return Ok(());
    }
    let mut w = build(ctx, h, true, case).await?;
    fault_phase(ctx, &mut w, f, None).await
}

/// The fault, the invariants, the recovery. `bg`: a member killed first and left dead until the recovery.
async fn fault_phase(ctx: &mut Ctx, w: &mut Wd, f: Fault, bg: Option<&str>) -> anyhow::Result<()> {
    if !ctx.is_sim() && matches!(f, CrashOwnerInReload) {
        // The Docker backend cannot collect the audit of a process that vanished inside an upgrade.
        eprintln!(
            "SKIP {}: crash during hot reload is sim-only (audit of a vanished process)",
            w.case
        );
        return Ok(());
    }
    let h = w.h;
    let spare = w.spare();
    let w = &mut *w;
    if let Some(n) = bg {
        kill_node(ctx, w, n).await?;
        ctx.sleep(500).await?;
    }
    let leaf = PRIMARY_LEAF;
    let standby = STANDBY_LEAF;
    let blocked = domain_blocked(ctx, f, bg) || standby_lost(ctx, f, bg);
    let migrates = owner_dies(f) && !blocked;
    // The nodes on the owner's side of `HubSplitKeepsOwner`.
    let mut keep_side: Vec<String> = Vec::new();
    let mut part_victim: Option<String> = None;
    let mut before = {
        let v = match f {
            KillStandby => standby,
            KillHub(n) => n,
            KillIdle => TAP,
            KillExternal => spare,
            _ => leaf,
        };
        if matches!(f, KillIdle) && !h.tap || matches!(f, KillExternal) && !h.spare {
            record(ctx, w, "result", "n/a (history lacks the member)");
            return Ok(());
        }
        partitions_without(ctx, v).await?
    };
    let mut t = Timer::start(ctx);
    let b = bounds(ctx);
    let mut owner_victim = leaf.to_string();
    match f {
        KillOwner(down) => {
            kill_node(ctx, w, leaf).await?;
            part_victim = Some(leaf.into());
            if let Some(ms) = down {
                ctx.sleep(ms).await?;
                restart_node(ctx, w, leaf).await?;
                if ms < 4_500 {
                    part_victim = None; // back before the reachability timeout: ServerRestarted, not Partition
                }
            }
        }
        PartitionOwner => {
            ctx.net.partition(vec![vec![leaf.to_string()]]).await?;
            w.isolated.insert(leaf.into());
            part_victim = Some(leaf.into());
        }
        PauseOwner => {
            ctx.net.pause(leaf).await?;
            w.paused.insert(leaf.into());
            part_victim = Some(leaf.into());
        }
        FlapOwner(n, ms) => {
            for _ in 0..n {
                ctx.net.partition(vec![vec![leaf.to_string()]]).await?;
                ctx.sleep(ms).await?;
                ctx.net.heal().await?;
                ctx.sleep(ms).await?;
            }
        }
        KillStandby => {
            kill_node(ctx, w, standby).await?;
            part_victim = Some(standby.into());
        }
        KillHub(n) => {
            kill_node(ctx, w, n).await?;
            part_victim = Some(n.into());
            owner_victim = n.into();
        }
        HubSplit => {
            ctx.net
                .partition(vec![vec!["hub1".into()], vec!["hub2".into()]])
                .await?;
        }
        HubSplitKeepsOwner => {
            // The owner's first uplink stays with it (with the members linked to that hub only: the tap, and the
            // external member when linked there), its second uplink is split off alone, the rest (standby and
            // observer) form the third side.
            let up = owner_uplinks(ctx);
            let (kept, cut) = (up[0].clone(), up[1].clone());
            let links = ctx.topology.links();
            let linked_to = |n: &str, hub: &str| {
                links
                    .iter()
                    .any(|(a, b)| (a == n && b == hub) || (a == hub && b == n))
            };
            keep_side = vec![kept.clone(), leaf.to_string()];
            for n in [TAP, spare] {
                if w.started.contains(n) && linked_to(n, &kept) {
                    keep_side.push(n.to_string());
                }
            }
            ctx.net
                .partition(vec![keep_side.clone(), vec![cut]])
                .await?;
        }
        KillIdle => {
            kill_node(ctx, w, TAP).await?;
            part_victim = Some(TAP.into());
        }
        KillExternal => {
            kill_node(ctx, w, spare).await?;
            part_victim = Some(spare.into());
        }
        KillOwnerReloadHub => {
            kill_node(ctx, w, leaf).await?;
            part_victim = Some(leaf.into());
            let r = ctx
                .net
                .upgrade(
                    "hub2",
                    UpgradeOpts {
                        overrides: Some(max_rules(RULES, h.prune)),
                        ..UpgradeOpts::default()
                    },
                    Duration::from_secs(60),
                )
                .await;
            if let Err(e) = r {
                w.fail(format!(
                    "hot reload of hub2 during the leaf kill failed: {e:#}"
                ));
            }
        }
        CrashOwnerInReload => {
            let r = ctx
                .net
                .upgrade(
                    leaf,
                    UpgradeOpts {
                        overrides: Some(max_rules(RULES, h.prune)),
                        fault: Some(ircu3_harness::network::CRASH_FAULT.into()),
                        ..UpgradeOpts::default()
                    },
                    Duration::from_secs(60),
                )
                .await?;
            ensure!(
                matches!(r.outcome, UpgradeOutcome::Gone { .. }),
                "crash hook: {r:?}"
            );
            w.dead.insert(leaf.into());
            part_victim = Some(leaf.into());
        }
        ConfigDuringSplit => {
            ctx.net.partition(vec![vec![leaf.to_string()]]).await?;
            w.isolated.insert(leaf.into());
            part_victim = Some(leaf.into());
            let all: Vec<String> = ctx.topology.members().into_iter().map(|m| m.name).collect();
            let v = ctx
                .net
                .state("hub1")
                .await?
                .state
                .network
                .as_ref()
                .map_or(1, |c| c.version)
                + 1;
            w.cfg = v;
            propose_accepted(ctx, "hub1", &all, v).await?;
        }
        ConfigRemoveDeadOwner => {
            kill_node(ctx, w, leaf).await?;
            part_victim = Some(leaf.into());
            let rest: Vec<String> = ctx
                .topology
                .members()
                .into_iter()
                .map(|m| m.name)
                .filter(|n| n != leaf)
                .collect();
            let v = ctx
                .net
                .state("hub1")
                .await?
                .state
                .network
                .as_ref()
                .map_or(1, |c| c.version)
                + 1;
            w.cfg = v;
            propose_accepted(ctx, "hub1", &rest, v).await?;
            // Voted out: the leaf stays dead and out of the network (restarted, it would halt as removed), so the
            // recovery does not restart it. The config promotes alice to the standby (hydra.md "A dead owner voted
            // out"), with or without a `Partition` first.
            w.dead.remove(leaf);
            w.started.remove(leaf);
        }
        RejoinThenOwner(other, ms) => {
            kill_node(ctx, w, other).await?;
            ctx.sleep(ms).await?;
            restart_node(ctx, w, other).await?;
            ctx.net.wait_ready(other, READY).await?;
            // The rejoined member is merged back first (`rejoin_ms`, bounded in `wait_rejoined`); the owner's
            // fault and its bounds start from there: the rejoin's own Partition (its side alone) lacks the owner,
            // and the outage of `other` is not part of the promotion latency.
            wait_rejoined(ctx, w, other).await;
            before = partitions_without(ctx, leaf).await?;
            t = Timer::start(ctx);
            kill_node(ctx, w, leaf).await?;
            part_victim = Some(leaf.into());
        }
        KillThenOwner(other, ms) => {
            kill_node(ctx, w, other).await?;
            ctx.sleep(ms).await?;
            t = Timer::start(ctx);
            kill_node(ctx, w, leaf).await?;
            part_victim = Some(leaf.into());
        }
        KillHubRemoveThenOwner(hub) => {
            // The uplink dies and is partitioned off (alone it would block a migration, see `domain_blocked`) ...
            let hb = partitions_without(ctx, hub).await?;
            let th = Timer::start(ctx);
            kill_node(ctx, w, hub).await?;
            expect_partition(ctx, w, hub, hb, &th).await;
            // ... then the operators sign a config without it, on a live hub. Applied while the branch is whole under
            // the new config, it drops the hub from every domain (hydra.md "Owner-uplink domain", Config).
            let proposer = ctx
                .topology
                .members()
                .into_iter()
                .map(|m| m.name)
                .find(|n| n.starts_with("hub") && n != hub)
                .context("a live hub")?;
            let rest: Vec<String> = ctx
                .topology
                .members()
                .into_iter()
                .map(|m| m.name)
                .filter(|n| n != hub)
                .collect();
            let v = ctx
                .net
                .state(&proposer)
                .await?
                .state
                .network
                .as_ref()
                .map_or(1, |c| c.version)
                + 1;
            w.cfg = v;
            propose_accepted(ctx, &proposer, &rest, v).await?;
            let hid = sid(ctx, hub)?;
            let live = w.live();
            let r = hydra::wait_all(
                ctx.net.as_mut(),
                &live,
                &format!("holding config v{v} and alice's domain without {hub}"),
                TAKEOVER,
                |_, s| {
                    s.state.network.as_ref().is_some_and(|c| c.version == v)
                        && s.state.users.values().any(|u| {
                            u.nick.eq_ignore_ascii_case(HYDRA_NICK)
                                && u.hydra.as_ref().is_some_and(|h| {
                                    !h.domain.is_empty() && !h.domain.contains(&hid)
                                })
                        })
                },
            )
            .await;
            if let Err(e) = r {
                let d = diag(ctx, w, hub).await;
                w.fail(format!("config without {hub} not applied: {e:#}\n{d}"));
            }
            // The hub stays dead and out of the network: the recovery does not restart it.
            w.dead.remove(hub);
            w.started.remove(hub);
            before = partitions_without(ctx, leaf).await?;
            t = Timer::start(ctx);
            kill_node(ctx, w, leaf).await?;
            part_victim = Some(leaf.into());
        }
    }
    let mut victims: Vec<&str> = vec![];
    if owner_dies(f) {
        victims.push(leaf);
    }
    if let Some(v) = &part_victim {
        victims.push(v.as_str());
    }
    if let KillThenOwner(other, _) = f {
        victims.push(other);
    }
    let side = w.side(&victims);
    if migrates {
        let ms = expect_owner(ctx, w, &side, standby, 1, &owner_victim, &t, "promotion").await;
        if ms.is_some() {
            // The standby's client was told and speaks.
            let s = w.s();
            let r = s
                .lines
                .expect(
                    ctx.net.as_mut(),
                    s.standby,
                    "HYDRA PRIMARY",
                    LINE,
                    hydra("PRIMARY"),
                )
                .await;
            if let Err(e) = r {
                w.fail(format!(
                    "I2 the standby client never got HYDRA PRIMARY: {e:#}"
                ));
            }
            expect_traffic(ctx, w, true, "post").await;
        }
    } else if blocked || matches!(f, HubSplit) {
        // No side may promote: the session ends as a split user on the hubs' side (and, in the hub split, on every
        // side: the cut-off primary is killed `ISOLATED`).
        let isolated = matches!(f, HubSplit);
        let nodes = w.side(&victims);
        expect_ended(ctx, w, &nodes, &t, isolated).await;
    } else if matches!(f, HubSplitKeepsOwner) {
        let live = w.live();
        let kept: Vec<String> = keep_side
            .iter()
            .filter(|n| live.contains(*n))
            .cloned()
            .collect();
        expect_owner(ctx, w, &kept, leaf, 0, leaf, &t, "split-keeps").await;
        let far: Vec<String> = live.into_iter().filter(|n| !kept.contains(n)).collect();
        expect_ended_on(ctx, w, &far, &t).await;
        // Past the isolation grace (reachability + settle, 4 s) the primary still runs: it leases through its kept
        // uplink and is never killed.
        let grace = 4_000 + b.partition_ms;
        let at = t.ms(ctx);
        if at < grace {
            ctx.sleep(grace - at).await?;
        }
        expect_owner(ctx, w, &kept, leaf, 0, leaf, &t, "split-keeps-after-grace").await;
        let s = w.s();
        let all = s
            .lines
            .all(ctx.net.as_mut(), s.primary)
            .await
            .unwrap_or_default();
        let detached: Vec<&String> = all
            .iter()
            .filter(|l| l.contains("HYDRA DETACHED"))
            .collect();
        if !detached.is_empty() {
            let msg = format!(
                "the primary on the side holding its uplink was detached in a hub split: {detached:?}"
            );
            w.fail(msg);
        }
    } else if !matches!(f, HubSplit | FlapOwner(..)) {
        // The session stays where it is.
        expect_owner(ctx, w, &side, leaf, 0, &owner_victim, &t, "stays").await;
        expect_traffic(ctx, w, false, "stay").await;
    }
    if let Some(v) = part_victim
        .as_ref()
        .filter(|_| !matches!(f, ConfigRemoveDeadOwner))
    {
        // I1 holds while the member is still unreachable.
        let dead_long = match f {
            KillOwner(Some(ms)) => ms >= 4_500,
            _ => true,
        };
        if dead_long {
            // `expect_partition` measures from `t`; the fault is still in force.
            let timer_left = t.ms(ctx);
            if timer_left <= b.partition_ms + 200 {
                expect_partition(ctx, w, v, before, &t).await;
            } else if partitions_without(ctx, v).await? <= before {
                let d = diag(ctx, w, v).await;
                w.fail(format!(
                    "I1 no Partition without {v} at {timer_left} ms\n{d}"
                ));
            }
        }
    }
    // Hold the fault a while longer (a long outage), then recover.
    let hold = if ctx.is_sim() { 30_000 } else { 20_000 };
    let held = t.ms(ctx);
    if held < hold {
        ctx.sleep(hold - held).await?;
    }
    recover(ctx, w).await?;
    let quiet = !blocked && !matches!(f, HubSplit | HubSplitKeepsOwner | FlapOwner(_, 3_000));
    let outcome = if migrates {
        Outcome::Migrated
    } else if blocked || matches!(f, HubSplit) {
        Outcome::Ended
    } else if matches!(f, HubSplitKeepsOwner) {
        Outcome::KeptByOwner
    } else {
        Outcome::Kept
    };
    finish(ctx, w, outcome, quiet, &t).await
}

/// No side promotes and the session ends: see `expect_ended_on`. The standby's client is told `HYDRA DETACHED SPLIT`;
/// with `isolated`, the primary's client `HYDRA DETACHED ISOLATED`.
async fn expect_ended(ctx: &mut Ctx, w: &mut Wd, nodes: &[String], t: &Timer, isolated: bool) {
    expect_ended_on(ctx, w, nodes, t).await;
    let s = w.s();
    let r = s
        .lines
        .expect(
            ctx.net.as_mut(),
            s.standby,
            "HYDRA DETACHED SPLIT",
            LINE,
            |l| hydra("DETACHED")(l) && l.params.get(1).is_some_and(|r| r == "SPLIT"),
        )
        .await;
    if let Err(e) = r {
        w.fail(format!(
            "the standby's client was not detached SPLIT: {e:#}"
        ));
    }
    if isolated {
        let s = w.s();
        let r = s
            .lines
            .expect(
                ctx.net.as_mut(),
                s.primary,
                "HYDRA DETACHED ISOLATED",
                LINE,
                |l| hydra("DETACHED")(l) && l.params.get(1).is_some_and(|r| r == "ISOLATED"),
            )
            .await;
        if let Err(e) = r {
            w.fail(format!(
                "the cut-off primary was not killed ISOLATED: {e:#}"
            ));
        }
    }
}

/// Every node of `nodes` drops alice within the promotion bound, and none ever holds her owned by another server than
/// the primary's leaf (a promotion although no side holds her whole domain would be a second owner).
async fn expect_ended_on(ctx: &mut Ctx, w: &mut Wd, nodes: &[String], t: &Timer) {
    let b = bounds(ctx);
    let owner = sid(ctx, PRIMARY_LEAF).map(|s| s.0).unwrap_or(0);
    loop {
        let states = snap(ctx, nodes).await;
        let foreign: Vec<String> = states
            .iter()
            .flat_map(|(n, s)| {
                alices(s)
                    .into_iter()
                    .filter(|a| a.0 != owner)
                    .map(move |a| format!("{n}: {a:?}"))
            })
            .collect();
        if !foreign.is_empty() {
            let d = diag(ctx, w, PRIMARY_LEAF).await;
            w.fail(format!(
                "I3 alice promoted although no side holds her whole domain (double ownership): {foreign:?}\n{d}"
            ));
            return;
        }
        if states.len() == nodes.len() && states.values().all(|s| alices(s).is_empty()) {
            record(ctx, w, "ended_ms", t.ms(ctx));
            return;
        }
        if t.ms(ctx) > b.promote_ms {
            let d = diag(ctx, w, PRIMARY_LEAF).await;
            w.fail(format!(
                "I3 the session was not removed from {nodes:?} within {} ms\n{d}",
                b.promote_ms
            ));
            return;
        }
        let _ = ctx.sleep(100).await;
    }
}

/// Heals, resumes and restarts everything.
async fn recover(ctx: &mut Ctx, w: &mut Wd) -> anyhow::Result<()> {
    ctx.net.heal().await?;
    w.isolated.clear();
    let paused: Vec<String> = w.paused.iter().cloned().collect();
    for n in paused {
        ctx.net.resume(&n).await?;
        w.paused.remove(&n);
    }
    let dead: Vec<String> = w.dead.iter().cloned().collect();
    for n in dead {
        restart_node(ctx, w, &n).await?;
    }
    let live = w.live();
    for n in &live {
        if let Err(e) = ctx.net.wait_ready(n, READY).await {
            let d = diag(ctx, w, n).await;
            w.fail(format!("{n} not ready after recovery: {e:#}\n{d}"));
        }
    }
    Ok(())
}

/// After recovery: one converged state, one alice (session never lost, never duplicated).
async fn finish(
    ctx: &mut Ctx,
    w: &mut Wd,
    outcome: Outcome,
    quiet: bool,
    t: &Timer,
) -> anyhow::Result<()> {
    let migrated = outcome == Outcome::Migrated;
    let b = bounds(ctx);
    let live = w.live();
    let report = match ctx.wait_converged().await {
        Ok(r) => r,
        Err(e) => {
            let d = diag(ctx, w, PRIMARY_LEAF).await;
            w.fail(format!("convergence after recovery failed: {e:#}\n{d}"));
            return conclude(w);
        }
    };
    if let Err(e) = assert_identical_states(&report) {
        w.fail(format!("states differ after recovery: {e:#}"));
    }
    for (name, s) in &report.states {
        let f = ircu3_sim::state_invariant_failures(&s.state);
        if !f.is_empty() {
            w.fail(format!("{name}: state invariants: {f:?}"));
        }
        let a = alices(s);
        if outcome == Outcome::Ended {
            if !a.is_empty() {
                w.fail(format!(
                    "I3 {name} holds alice as {a:?} after recovery (want none: the session ended, no ghost)"
                ));
            }
        } else if a.len() != 1 || !a[0].2 {
            w.fail(format!(
                "I3 {name} holds alice as {a:?} after recovery (want exactly one Hydra session)"
            ));
        }
    }
    if outcome == Outcome::KeptByOwner
        && let Some((_, s)) = report.states.first()
    {
        let a = alices(s);
        let l1 = sid(ctx, PRIMARY_LEAF)?.0;
        if a.len() == 1 && (a[0].0 != l1 || a[0].1 != 0) {
            w.fail(format!(
                "alice ended owned by server {} generation {} (want {PRIMARY_LEAF}={l1} generation 0: nothing \
                 migrates across a hub split)",
                a[0].0, a[0].1
            ));
        }
        expect_traffic(ctx, w, false, "healed").await;
    }
    // I4 for the cases where bob may see alice leave (`quiet` covers the others: nothing at all). What IRCu shows and
    // nothing more: no JOIN/QUIT blip of a user that never came back (or never really left).
    let want: Option<&[&str]> = match outcome {
        // The session ended: her split QUIT and nothing after it. Before the stale-branch fix (split-semantics.md "A
        // stale branch at a heal") the restarted owner leaf's branch brought her back promoted to the closed standby
        // attachment at the heal, and leaf2 ended her at once: a JOIN and a `QUIT :Connection closed` at the
        // recovery (`kill_hub*_then_owner_8s_*`).
        Outcome::Ended => Some(&["QUIT"]),
        // bob is on the far side of the hub split: her split QUIT, then the IRCu net-join at the heal.
        Outcome::KeptByOwner => Some(&["QUIT", "JOIN"]),
        _ => None,
    };
    if !quiet {
        let s = w.s();
        let from = s.watch_from;
        match s.lines.all(ctx.net.as_mut(), s.bob).await {
            Ok(all) => {
                let seen = membership_violations(&all[from..], HYDRA_NICK);
                let kinds: Vec<String> = seen
                    .iter()
                    .filter_map(|l| parse(l.as_bytes()).ok().map(|l| l.command))
                    .collect();
                if let Some(want) = want
                    && kinds != want
                {
                    w.fail(format!(
                        "I4 bob saw {seen:?} of alice (want exactly {want:?}: no QUIT/JOIN blip at the recovery)"
                    ));
                }
                let seen = if kinds.is_empty() {
                    "none".to_string()
                } else {
                    kinds.join(",")
                };
                record(ctx, w, "alice_seen", seen);
            }
            Err(e) => w.fail(format!("I4 bob unreadable: {e:#}")),
        }
    }
    let _ = (live, t, b, migrated);
    // The session ended where it should: the promoted standby's server after a migration.
    if migrated && let Some((_, s)) = report.states.first() {
        let a = alices(s);
        let l2 = sid(ctx, STANDBY_LEAF)?.0;
        if a.len() == 1 && a[0].0 != l2 {
            w.fail(format!(
                "I2 alice ended owned by server {} (want {STANDBY_LEAF}={l2}), generation {}",
                a[0].0, a[0].1
            ));
        }
    }
    if quiet {
        expect_no_quit(ctx, w).await;
    }
    conclude(w)
}

fn conclude(w: &mut Wd) -> anyhow::Result<()> {
    ensure!(
        w.violations.is_empty(),
        "case {} history {}: {} violation(s):\n{}",
        w.case,
        w.h.name(),
        w.violations.len(),
        w.violations.join("\n")
    );
    Ok(())
}

macro_rules! case {
    ($name:ident, $h:expr, $f:expr) => {
        scenario!(
            seeds = 3,
            async fn $name(ctx: &mut Ctx) -> anyhow::Result<()> {
                run_case(ctx, $h, $f, stringify!($name)).await
            }
        );
    };
}

// Owner-leaf failures x histories (the incident: kill leaf1, no Partition, no migration, session gone after restart).
case!(kill_owner_fresh, FRESH, KillOwner(None));
case!(kill_owner_activated, ACTIVATED, KillOwner(None));
case!(kill_owner_dev, DEV, KillOwner(None));
case!(kill_owner_dev_pruned, DEV_PRUNED, KillOwner(None));
case!(kill_owner_restart_fast_dev, DEV, KillOwner(Some(1_500)));
case!(kill_owner_restart_5s_dev, DEV, KillOwner(Some(5_000)));
case!(kill_owner_restart_long_dev, DEV, KillOwner(Some(60_000)));
case!(
    kill_owner_restart_long_fresh,
    FRESH,
    KillOwner(Some(60_000))
);
case!(partition_owner_dev, DEV, PartitionOwner);
case!(partition_owner_fresh, FRESH, PartitionOwner);
case!(pause_owner_dev, DEV, PauseOwner);
case!(flap_owner_dev, DEV, FlapOwner(5, 1_200));
case!(flap_owner_slow_dev, DEV, FlapOwner(3, 3_000));
case!(flap_owner_fresh, FRESH, FlapOwner(5, 1_200));
// Cuts just long enough for the owner leaf's own Partition, the hubs' landing about when the links return: what the
// 1.2 s and 3 s flaps above are on Docker, where each cut also lasts the heal's `docker exec`s (split-semantics.md "A
// split-off server's tail"; before the fix sim, resp. 9, lost the session).
case!(flap_owner_borderline_dev, DEV, FlapOwner(3, 4_000));
case!(flap_owner_borderline_fresh, FRESH, FlapOwner(3, 3_600));
case!(kill_owner_reload_hub_dev, DEV, KillOwnerReloadHub);
case!(crash_owner_in_reload_dev, DEV, CrashOwnerInReload);
case!(config_during_split_dev, DEV, ConfigDuringSplit);
// The dead owner voted out by a signed config, possibly before its Partition: promoted all the same.
case!(config_remove_dead_owner_dev, DEV, ConfigRemoveDeadOwner);
case!(kill_hub_then_owner_dev, DEV, KillThenOwner("hub2", 1_000));
// Other members dying: a Partition on the hubs' side, the session untouched.
case!(kill_standby_dev, DEV, KillStandby);
case!(
    rejoin_tap_then_owner_pruned,
    DEV_PRUNED,
    RejoinThenOwner("tap", 20_000)
);
case!(
    rejoin_tap_then_owner_dev,
    DEV,
    RejoinThenOwner("tap", 20_000)
);
case!(
    rejoin_external_then_owner_pruned,
    DEV_PRUNED,
    RejoinThenOwner("leaf4", 20_000)
);
case!(
    rejoin_hub_then_owner_pruned,
    DEV_PRUNED,
    RejoinThenOwner("hub2", 20_000)
);
case!(
    rejoin_hub_then_owner_fresh,
    FRESH,
    RejoinThenOwner("hub3", 8_000)
);
case!(kill_hub1_dev, DEV, KillHub("hub1"));
case!(kill_hub2_dev, DEV, KillHub("hub2"));
case!(kill_hub3_fresh, FRESH, KillHub("hub3"));
case!(hub_split_dev, DEV, HubSplit);
case!(hub_split_fresh, FRESH, HubSplit);
// A hub split that keeps one of the owner's uplinks on its side: no kill, no migration, back at the heal.
case!(hub_split_keeps_owner_dev, DEV, HubSplitKeepsOwner);
case!(hub_split_keeps_owner_fresh, FRESH, HubSplitKeepsOwner);
// A dead uplink removed from the config by the operators: a later owner failure migrates again.
case!(
    kill_hub_remove_then_owner_fresh,
    FRESH,
    KillHubRemoveThenOwner("hub1")
);
// hub2, not hub1: the dev history's tap links only to hub1.
case!(
    kill_hub_remove_then_owner_dev,
    DEV,
    KillHubRemoveThenOwner("hub2")
);
case!(kill_hub3_then_owner_dev, DEV, KillThenOwner("hub3", 1_000));
case!(
    kill_hub_then_owner_fresh,
    FRESH,
    KillThenOwner("hub2", 1_000)
);
case!(
    kill_hub_then_owner_8s_fresh,
    FRESH,
    KillThenOwner("hub2", 8_000)
);
case!(
    kill_hub1_then_owner_8s_fresh,
    FRESH,
    KillThenOwner("hub1", 8_000)
);
case!(
    kill_hub3_then_owner_8s_fresh,
    FRESH,
    KillThenOwner("hub3", 8_000)
);
case!(kill_tap_then_owner_8s_dev, DEV, KillThenOwner("tap", 8_000));
case!(
    kill_external_then_owner_8s_dev,
    DEV,
    KillThenOwner("leaf4", 8_000)
);
case!(kill_tap_then_owner_1s_dev, DEV, KillThenOwner("tap", 1_000));
case!(
    kill_hub_then_owner_8s_dev,
    DEV,
    KillThenOwner("hub2", 8_000)
);
case!(
    kill_hub_then_owner_activated,
    ACTIVATED,
    KillThenOwner("hub2", 1_000)
);
case!(config_remove_dead_owner_fresh, FRESH, ConfigRemoveDeadOwner);
case!(pause_owner_fresh, FRESH, PauseOwner);
case!(crash_owner_in_reload_fresh, FRESH, CrashOwnerInReload);
case!(kill_owner_reload_hub_fresh, FRESH, KillOwnerReloadHub);
case!(config_during_split_fresh, FRESH, ConfigDuringSplit);
case!(kill_standby_fresh, FRESH, KillStandby);
case!(kill_hub1_fresh, FRESH, KillHub("hub1"));
case!(kill_idle_member_dev, DEV, KillIdle);
case!(kill_external_member_dev, DEV, KillExternal);
// The external member started before the config adding it, linked within the same second; long-lived pruned network
// (an external member started before its config): it must join the network's history, not start its own.
case!(
    kill_owner_early_ext_pruned,
    EARLY_EXT_PRUNED,
    KillOwner(None)
);
case!(
    kill_external_member_early_ext_pruned,
    EARLY_EXT_PRUNED,
    KillExternal
);

// Larger topology: 5 hubs + 6 leaves (+ the external member).
case!(kill_owner_dev_big, DEV_BIG, KillOwner(None));
case!(
    kill_owner_restart_long_dev_big,
    DEV_BIG,
    KillOwner(Some(60_000))
);
case!(partition_owner_dev_big, DEV_BIG, PartitionOwner);
case!(kill_standby_dev_big, DEV_BIG, KillStandby);
case!(kill_hub1_dev_big, DEV_BIG, KillHub("hub1"));
case!(
    kill_hub_then_owner_dev_big,
    DEV_BIG,
    KillThenOwner("hub2", 1_000)
);

// ---------------------------------------------------------------------------------------------
// Randomised campaign: history and faults drawn from the seed
// ---------------------------------------------------------------------------------------------

fn pick<T: Copy>(ctx: &mut Ctx, items: &[T]) -> T {
    items[usize::try_from(ctx.rng.next_u64() % items.len() as u64).unwrap_or(0)]
}

fn chance(ctx: &mut Ctx, one_in: u64) -> bool {
    ctx.rng.next_u64().is_multiple_of(one_in)
}

/// A random history (every piece of the dev network's past on or off, big topology one time in four), a random
/// fault (kill with a random downtime from 1 s to 90 s, cut off, frozen, flapping, a hub or another member
/// dying, hot reload or config change meanwhile) and sometimes another member dead already.
async fn random_case(ctx: &mut Ctx) -> anyhow::Result<()> {
    if !enabled() {
        return Ok(());
    }
    let h = History {
        activate: chance(ctx, 4) || chance(ctx, 2),
        tap: chance(ctx, 2),
        spare: chance(ctx, 2),
        prune: chance(ctx, 5),
        pre_users: chance(ctx, 2),
        big: chance(ctx, 4),
        defer: false,
        early: false,
    };
    let down = pick(ctx, &[1_000, 1_500, 2_500, 3_500, 6_000, 30_000, 90_000]);
    let f = pick(
        ctx,
        &[
            KillOwner(None),
            KillOwner(Some(down)),
            KillOwner(Some(down)),
            PartitionOwner,
            PauseOwner,
            FlapOwner(4, 1_200),
            FlapOwner(3, 3_000),
            KillStandby,
            KillHub("hub1"),
            KillHub("hub2"),
            HubSplit,
            KillIdle,
            KillExternal,
            KillOwnerReloadHub,
            CrashOwnerInReload,
            ConfigDuringSplit,
            KillThenOwner("hub2", 1_000),
            KillThenOwner("hub2", 8_000),
            RejoinThenOwner("hub3", 15_000),
            RejoinThenOwner("hub2", 30_000),
        ],
    );
    if h.activate && skip_without_upgrades(ctx, "campaign_random").await {
        return Ok(());
    }
    let mut w = build(ctx, h, true, &format!("random[{f:?}]")).await?;
    let owner_family = owner_dies(f) || matches!(f, KillStandby);
    let bg = if owner_family && !matches!(f, KillThenOwner(..)) && chance(ctx, 3) {
        let spare = w.spare();
        let mut options = vec!["hub3"];
        if h.tap {
            options.push(TAP);
        }
        if h.spare {
            options.push(spare);
        }
        Some(pick(ctx, &options))
    } else {
        None
    };
    let plan = format!("history={} fault={f:?} bg={bg:?}", h.name());
    fault_phase(ctx, &mut w, f, bg)
        .await
        .with_context(|| format!("plan[{plan}]"))
}

scenario!(
    seeds = 200,
    /// A random history and fault per seed (see `random_case`).
    async fn campaign_random(ctx: &mut Ctx) -> anyhow::Result<()> {
        random_case(ctx).await
    }
);

/// `IRCU3_CAMPAIGN_SWEEP=<n>` (with `IRCU3_CAMPAIGN=1`): runs `random_case` on `n` sim seeds from `SIM_SEED_BASE`
/// without stopping at the first failure, `IRCU3_CAMPAIGN_JOBS` (default 6) at a time, and prints a table of the
/// failures (seed, plan, first violation); results also go to `IRCU3_CAMPAIGN_OUT`. Fails if any seed failed.
#[test]
fn campaign_random_sweep() {
    let n: u64 = std::env::var("IRCU3_CAMPAIGN_SWEEP")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    if !enabled() || n == 0 {
        return;
    }
    let base: u64 = std::env::var("SIM_SEED_BASE")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let jobs: usize = std::env::var("IRCU3_CAMPAIGN_JOBS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(6);
    let next = std::sync::atomic::AtomicU64::new(0);
    let results = std::sync::Mutex::new(Vec::<(u64, Result<(), String>)>::new());
    std::thread::scope(|scope| {
        for _ in 0..jobs {
            scope.spawn(|| {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("runtime");
                loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if i >= n {
                        break;
                    }
                    let seed = base + i;
                    let net = Box::new(ircu3_harness::SimBackend::new(seed));
                    let r = rt.block_on(ircu3_scenarios::run_one(
                        net,
                        ircu3_scenarios::topology(),
                        seed,
                        &async |ctx: &mut Ctx| random_case(ctx).await,
                    ));
                    results.lock().expect("lock").push((seed, r));
                }
            });
        }
    });
    let mut results = results.into_inner().expect("lock");
    results.sort_by_key(|(s, _)| *s);
    let failed: Vec<_> = results.iter().filter(|(_, r)| r.is_err()).collect();
    let mut out = String::new();
    for (seed, r) in &results {
        match r {
            Ok(()) => out.push_str(&format!("SWEEP seed={seed} PASS\n")),
            Err(e) => {
                let first: Vec<&str> = e.lines().take(4).collect();
                out.push_str(&format!("SWEEP seed={seed} FAIL {}\n", first.join(" | ")));
            }
        }
    }
    eprintln!("{out}");
    if let Ok(path) = std::env::var("IRCU3_CAMPAIGN_OUT")
        && let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
    {
        let _ = f.write_all(out.as_bytes());
    }
    assert!(
        failed.is_empty(),
        "{} of {} seeds failed (see SWEEP lines)",
        failed.len(),
        results.len()
    );
}

// ---------------------------------------------------------------------------------------------
// Faults during the rules activation itself
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
enum Act {
    /// Killed after the first reloads, restarted with the edited node.toml after `ms`.
    KillRestartNew(u64),
    /// Killed, restarted with the old node.toml, hot-reloaded later.
    KillRestartOld(u64),
    /// Its own reload crashes after the commit; restarted with the edited node.toml.
    CrashInReload,
    /// Cut off during the reloads, healed after `ms`.
    SplitDuring(u64),
}

use Act::*;

async fn activation_case(
    ctx: &mut Ctx,
    victim: &'static str,
    act: Act,
    case: &str,
) -> anyhow::Result<()> {
    if !enabled() {
        return Ok(());
    }
    if skip_without_upgrades(ctx, case).await {
        return Ok(());
    }
    if !ctx.is_sim() && matches!(act, CrashInReload) {
        eprintln!("SKIP {case}: crash during hot reload is sim-only (audit of a vanished process)");
        return Ok(());
    }
    let h = History { defer: true, ..DEV };
    let mut w = build(ctx, h, false, case).await?;
    let all = w.live();
    let mut order = shuffled(ctx, &all);
    order.retain(|n| n != victim);
    let (first, rest) = order.split_at(order.len() / 2);
    upgrade_nodes(ctx, &w, first).await?;
    let t = Timer::start(ctx);
    match act {
        KillRestartNew(ms) | KillRestartOld(ms) => {
            kill_node(ctx, &mut w, victim).await?;
            upgrade_nodes(ctx, &w, rest).await?;
            ctx.sleep(ms).await?;
            ctx.net.restart(victim, max_rules(RULES, h.prune)).await?;
            w.dead.remove(victim);
            ctx.net.wait_ready(victim, READY).await?;
            if matches!(act, KillRestartOld(_)) {
                // Stale node.toml: hot-reloaded later, as the others were.
                ctx.sleep(3_000).await?;
                let r = ctx.net.state(victim).await?;
                record(ctx, &w, "rules_after_stale_restart", r.rules_version);
                upgrade_nodes(ctx, &w, &[victim.to_string()]).await?;
            }
        }
        CrashInReload => {
            let r = ctx
                .net
                .upgrade(
                    victim,
                    UpgradeOpts {
                        overrides: Some(max_rules(RULES, h.prune)),
                        fault: Some(ircu3_harness::network::CRASH_FAULT.into()),
                        ..UpgradeOpts::default()
                    },
                    Duration::from_secs(60),
                )
                .await?;
            ensure!(matches!(r.outcome, UpgradeOutcome::Gone { .. }), "{r:?}");
            w.dead.insert(victim.into());
            upgrade_nodes(ctx, &w, rest).await?;
            ctx.sleep(2_000).await?;
            restart_node(ctx, &mut w, victim).await?;
            ctx.net.wait_ready(victim, READY).await?;
        }
        SplitDuring(ms) => {
            ctx.net.partition(vec![vec![victim.to_string()]]).await?;
            w.isolated.insert(victim.into());
            upgrade_nodes(ctx, &w, rest).await?;
            ctx.sleep(ms).await?;
            ctx.net.heal().await?;
            w.isolated.clear();
            upgrade_nodes(ctx, &w, &[victim.to_string()]).await?;
        }
    }
    if let Err(e) = wait_rules_live(ctx, &w, RULES).await {
        let d = diag(ctx, &w, victim).await;
        w.fail(format!(
            "the rules were never active after the fault: {e:#}\n{d}"
        ));
        return conclude(&mut w);
    }
    record(ctx, &w, "activated_ms", t.ms(ctx));
    // Whatever happened, the network must work afterwards: a Hydra session, a leaf failure, a promotion.
    match ctx.wait_converged().await {
        Ok(r) => {
            if let Err(e) = assert_identical_states(&r) {
                w.fail(format!("states differ after the activation: {e:#}"));
            }
        }
        Err(e) => w.fail(format!("no convergence after the activation: {e:#}")),
    }
    if !w.violations.is_empty() {
        return conclude(&mut w);
    }
    let (s, _) = session(ctx).await?;
    w.s = Some(s);
    wait_acked(ctx, &w).await?;
    fault_phase(ctx, &mut w, KillOwner(None), None).await
}

macro_rules! act_case {
    ($name:ident, $victim:expr, $act:expr) => {
        scenario!(
            seeds = 3,
            async fn $name(ctx: &mut Ctx) -> anyhow::Result<()> {
                activation_case(ctx, $victim, $act, stringify!($name)).await
            }
        );
    };
}

act_case!(activation_kill_hub_new, "hub2", Act::KillRestartNew(4_000));
act_case!(activation_kill_hub_old, "hub2", Act::KillRestartOld(4_000));
act_case!(
    activation_kill_leaf_new,
    "leaf2",
    Act::KillRestartNew(4_000)
);
act_case!(
    activation_kill_leaf_old,
    "leaf3",
    Act::KillRestartOld(8_000)
);
act_case!(activation_kill_tap_old, "tap", Act::KillRestartOld(4_000));
act_case!(
    activation_kill_external_new,
    "leaf4",
    Act::KillRestartNew(4_000)
);
act_case!(activation_crash_hub_in_reload, "hub3", Act::CrashInReload);
act_case!(activation_crash_leaf_in_reload, "leaf2", Act::CrashInReload);
act_case!(activation_split_hub, "hub2", Act::SplitDuring(10_000));
act_case!(activation_split_leaf, "leaf3", Act::SplitDuring(10_000));

// ---------------------------------------------------------------------------------------------
// The Python Hydra client (real sockets: Docker only) on the dev network's history
// ---------------------------------------------------------------------------------------------

async fn python_case(ctx: &mut Ctx, h: History, mode: Mode, case: &str) -> anyhow::Result<()> {
    if !enabled() {
        return Ok(());
    }
    if ctx.is_sim() || hydra::python3_version().is_none() {
        eprintln!("SKIP {case}: needs Docker (IRCU3_DOCKER=1) and python3");
        return Ok(());
    }
    if h.activate && skip_without_upgrades(ctx, case).await {
        return Ok(());
    }
    let w = build(ctx, h, false, case).await?;
    let mut opts = DemoOpts::new(mode);
    opts.warmup = Duration::from_secs(4);
    opts.hold = Duration::from_secs(8);
    opts.after = Duration::from_secs(4);
    let name = case.to_string();
    let mut log = move |line: &str| eprintln!("{name}: {line}");
    let report = hydra::run_demo(ctx.net.as_mut(), &opts, &mut log).await?;
    eprintln!("{}", report.render());
    let failures = report.failures();
    record(ctx, &w, "python_failures", failures.len());
    ensure!(failures.is_empty(), "{failures:#?}\n{}", report.render());
    Ok(())
}

macro_rules! py_case {
    ($name:ident, $h:expr, $mode:expr) => {
        scenario!(
            seeds = 1,
            async fn $name(ctx: &mut Ctx) -> anyhow::Result<()> {
                python_case(ctx, $h, $mode, stringify!($name)).await
            }
        );
    };
}

py_case!(python_kill_dev, DEV, Mode::Kill);
py_case!(python_split_dev, DEV, Mode::Split);
py_case!(python_handoff_dev, DEV, Mode::Handoff);
py_case!(python_resume_dev, DEV, Mode::Resume);
py_case!(python_kill_fresh, FRESH, Mode::Kill);

scenario!(
    seeds = 1,
    /// The dev incident, symptom 2, with the real Python client (`--raw`): the primary's leaf is SIGKILLed, stays down
    /// for `IRCU3_INCIDENT_DOWN_S` (default 130) seconds, is started again; the session must have been promoted and
    /// must still exist, and the client must re-attach on the old leaf. Docker only. Prints the client's raw output
    /// (`client: ` prefix) and every node's state afterwards.
    async fn incident_long_kill_python(ctx: &mut Ctx) -> anyhow::Result<()> {
        if !enabled() {
            return Ok(());
        }
        if ctx.is_sim() || hydra::python3_version().is_none() {
            eprintln!("SKIP incident_long_kill_python: needs Docker (IRCU3_DOCKER=1) and python3");
            return Ok(());
        }
        if skip_without_upgrades(ctx, "incident_long_kill_python").await {
            return Ok(());
        }
        let down: u64 = std::env::var("IRCU3_INCIDENT_DOWN_S")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(130);
        let w = build(ctx, DEV, false, "incident_long_kill_python").await?;
        let mut opts = DemoOpts::new(Mode::Kill);
        opts.warmup = Duration::from_secs(5);
        opts.hold = Duration::from_secs(down);
        opts.after = Duration::from_secs(10);
        opts.wait = Duration::from_secs(120);
        opts.raw = true;
        opts.echo = Some("client: ".into());
        let mut log = |line: &str| eprintln!("incident: {line}");
        let report = hydra::run_demo(ctx.net.as_mut(), &opts, &mut log).await?;
        eprintln!("{}", report.render());
        let live = w.live();
        let d = diag(ctx, &w, PRIMARY_LEAF).await;
        eprintln!("INCIDENT nodes after the run ({} live):\n{d}", live.len());
        // (alice is gone from every node by now: the client quit at the end of the run.)
        let failures = report.failures();
        record(ctx, &w, "python_failures", failures.len());
        ensure!(
            failures.is_empty() && w.violations.is_empty(),
            "{failures:#?}\n{:#?}\n{}",
            w.violations,
            report.render()
        );
        Ok(())
    }
);

fn hydra(sub: &'static str) -> impl Fn(&IrcLine) -> bool {
    move |l| l.command == "HYDRA" && l.params.first().is_some_and(|s| s == sub)
}

fn from(nick: &'static str, command: &'static str) -> impl Fn(&IrcLine) -> bool {
    move |l| l.command == command && prefix_nick(l).is_some_and(|n| n.eq_ignore_ascii_case(nick))
}

fn says(nick: &'static str, text: &'static str) -> impl Fn(&IrcLine) -> bool {
    move |l| from(nick, "PRIVMSG")(l) && l.params.get(1).is_some_and(|t| t == text)
}

/// `(generation, token)` of the next `HYDRA TOKEN` of `client`.
async fn token(ctx: &mut Ctx, lines: &mut IrcLines, client: ClientId) -> anyhow::Result<String> {
    let t = lines
        .expect(
            ctx.net.as_mut(),
            client,
            "HYDRA TOKEN",
            LINE,
            hydra("TOKEN"),
        )
        .await?;
    t.params.get(2).cloned().context("token")
}

/// alice (SASL, the Hydra caps) on leaf1 joins `#hydra` and enables Hydra; bob on leaf3 joins; a standby attaches on
/// leaf2 with the token.
async fn session(ctx: &mut Ctx) -> anyhow::Result<(Session, String)> {
    let mut lines = IrcLines::new();
    let alice_opts = || -> anyhow::Result<IrcConnectOpts> {
        Ok(IrcConnectOpts::new(HYDRA_NICK)
            .sasl(HYDRA_NICK, password(HYDRA_NICK)?)
            .from_ip(ALICE_IP)
            .tls(TlsVersion::Any))
    };
    let primary = ctx
        .net
        .irc_connect(PRIMARY_LEAF, alice_opts()?.extra_caps(&[HYDRA_CAP]))
        .await?;
    // The session starts with the registration.
    let s = lines
        .expect(
            ctx.net.as_mut(),
            primary,
            "HYDRA SESSION",
            LINE,
            hydra("SESSION"),
        )
        .await?;
    ensure!(s.params.get(2).is_some_and(|g| g == "0"), "{s:?}");
    let id = s.params.get(1).cloned().context("session id")?;
    let token = token(ctx, &mut lines, primary).await?;
    ctx.net
        .irc_send(primary, &format!("JOIN {CHANNEL}"))
        .await?;
    lines
        .expect(ctx.net.as_mut(), primary, "366", LINE, |l| {
            l.command == "366"
        })
        .await?;

    let bob = ctx
        .net
        .irc_connect(
            OBSERVER_LEAF,
            IrcConnectOpts::new(OBSERVER_NICK).sasl(OBSERVER_NICK, password(OBSERVER_NICK)?),
        )
        .await?;
    ctx.net.irc_send(bob, &format!("JOIN {CHANNEL}")).await?;
    lines
        .expect(ctx.net.as_mut(), bob, "366", LINE, |l| l.command == "366")
        .await?;

    // The attach needs the session replicated to leaf2 (else UNKNOWN_SESSION).
    hydra::wait_all(
        ctx.net.as_mut(),
        &[STANDBY_LEAF.to_string()],
        "holding the Hydra session",
        LINE,
        |_, st| st.state.users.values().any(|u| u.hydra.is_some()),
    )
    .await?;
    let standby = ctx
        .net
        .irc_connect(STANDBY_LEAF, alice_opts()?.hydra_attach(&id, &token))
        .await?;
    let sb = lines
        .expect(
            ctx.net.as_mut(),
            standby,
            "HYDRA STANDBY",
            LINE,
            hydra("STANDBY"),
        )
        .await?;
    ensure!(sb.params.get(1).is_some_and(|g| g == "0"), "{sb:?}");
    // bob sees alice in the channel (her JOIN, or NAMES if she was there first); from here on he must never see
    // her leave or come back.
    let budget = u64::try_from(LINE.as_millis()).unwrap_or(u64::MAX);
    let mut waited = 0;
    let watch_from = loop {
        let all = lines.all(ctx.net.as_mut(), bob).await?;
        let seen = all.iter().any(|raw| {
            parse(raw.as_bytes()).is_ok_and(|l| {
                from(HYDRA_NICK, "JOIN")(&l)
                    || l.command == "353"
                        && l.params.last().is_some_and(|names| {
                            names.split(' ').any(|n| {
                                n.trim_start_matches(['@', '+'])
                                    .eq_ignore_ascii_case(HYDRA_NICK)
                            })
                        })
            })
        });
        if seen {
            break all.len();
        }
        ensure!(waited < budget, "bob never saw alice: {all:?}");
        ctx.net.sleep(100).await?;
        waited += 100;
    };
    Ok((
        Session {
            primary,
            standby,
            bob,
            id,
            lines,
            watch_from,
        },
        token,
    ))
}

/// bob saw alice neither leave nor come back since she was set up.
async fn no_quit_or_join(ctx: &mut Ctx, s: &mut Session) -> anyhow::Result<()> {
    let all = s.lines.all(ctx.net.as_mut(), s.bob).await?;
    let bad = membership_violations(&all[s.watch_from..], HYDRA_NICK);
    ensure!(bad.is_empty(), "bob saw alice leave or come back: {bad:?}");
    Ok(())
}

/// Polls until every live node holds exactly one alice owned by `owner` at `generation`.
async fn wait_owner(
    ctx: &mut Ctx,
    nodes: &[&str],
    owner: &str,
    generation: u32,
) -> anyhow::Result<()> {
    let owner_id = ctx
        .topology
        .members()
        .into_iter()
        .find(|m| m.name == owner)
        .map(|m| m.id)
        .context("owner")?;
    let nodes: Vec<String> = nodes.iter().map(|n| (*n).to_string()).collect();
    hydra::wait_all(
        ctx.net.as_mut(),
        &nodes,
        &format!("holding alice owned by {owner} at generation {generation}"),
        TAKEOVER,
        |_, s| {
            let alices: Vec<_> = s
                .state
                .users
                .values()
                .filter(|u| u.nick.eq_ignore_ascii_case(HYDRA_NICK))
                .collect();
            alices.len() == 1
                && alices[0].owner.server.0 == owner_id
                && alices[0].generation.0 == generation
                && alices[0].hydra.is_some()
        },
    )
    .await
}

/// The nodes of the Hydra topology.
fn all_nodes(ctx: &Ctx) -> Vec<String> {
    ctx.topology.members().into_iter().map(|m| m.name).collect()
}
