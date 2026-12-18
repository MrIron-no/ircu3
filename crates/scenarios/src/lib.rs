//! Acceptance scenarios, written once and run on both the simulator and Docker backends.
//!
//! A scenario is an async fn over a [`Ctx`]; [`scenario!`] turns it into a `#[test]` that runs it
//! on every backend from [`plan`]:
//!
//! - default: one `SimBackend` per seed in `SIM_SEED_BASE..SIM_SEED_BASE+SIM_SEEDS`
//!   (`SIM_SEEDS` defaults to the scenario's `seeds = N`, else [`DEFAULT_SIM_SEEDS`]; seeds run
//!   in parallel threads);
//! - `IRCU3_DOCKER=1`: one `DockerBackend`, then the sim seeds, with `SIM_SEEDS` defaulting to
//!   [`DEFAULT_DOCKER_MODE_SIM_SEEDS`].
//!
//! The topology comes from `IRCU3_TOPOLOGY` (`quick`, the default, `full`, or `gateway`: quick plus two P10
//! gateway members, for the gateway scenarios). Every backend is
//! torn down after its run, even when the scenario panics. A failure panics with a message that
//! starts `SCENARIO FAILURE scenario=<name> backend=sim seed=<n>` or
//! `SCENARIO FAILURE scenario=<name> backend=docker run_id=<id> seed=<n>`.

#![allow(clippy::disallowed_types, clippy::disallowed_methods)]

use std::collections::{BTreeMap, BTreeSet};
use std::panic::AssertUnwindSafe;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use futures::FutureExt;
use ircu3_core::event::Event;
use ircu3_core::ids::{OriginId, SessionId};
use ircu3_harness::history::History;
use ircu3_harness::irc::line::{IrcLine, parse};
use ircu3_harness::irc_client::ClientId;
use ircu3_harness::network::InjectOp;
use ircu3_harness::oracle::Oracle;
use ircu3_harness::topology::Role;
use ircu3_harness::{
    ConvergedReport, DockerBackend, InjectResult, Network, NodeOverrides, SimBackend, Topology,
};
use ircu3_sim::faults::{self, FaultConfig, FaultKind};
use ircu3_sim::workload::{self, WorkloadConfig};

pub mod upgrade;

/// Sim seeds per scenario when `SIM_SEEDS` is unset and Docker mode is off (as in `ircu3-sim`).
pub const DEFAULT_SIM_SEEDS: u64 = 1_000;

/// Sim seeds per scenario when `SIM_SEEDS` is unset and `IRCU3_DOCKER=1`.
pub const DEFAULT_DOCKER_MODE_SIM_SEEDS: u64 = 20;

/// Default time budget of [`Ctx::wait_converged`]: 30 s, plus the longest heal damping hold (`ping_freq`, 90 s at the
/// default), which delays the heal of a server cut off again and again (split-semantics.md, "Stage 2 and the link
/// timers").
pub const CONVERGE_TIMEOUT: Duration = Duration::from_secs(30 + 2 * 90);

/// Which backend one scenario run uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendSpec {
    Sim { seed: u64 },
    Docker,
}

/// Which topology the scenarios start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TopologyKind {
    Quick,
    Full,
    /// [`TopologyKind::Quick`] plus two gateway members (`gw1`, `gw2`, linked to every hub) accepting the P10 server
    /// [`GATEWAY_PEER`] with [`GATEWAY_PASSWORD`] (`Topology::set_gateways`). The gateways take no clients: the
    /// scenarios that connect clients to every node are not meant for it.
    Gateway,
}

/// The P10 server the gateways of [`TopologyKind::Gateway`] accept.
pub const GATEWAY_PEER: &str = ircu3_harness::topology::P10_SERVICES;
/// The P10 link password of [`TopologyKind::Gateway`] (a test network's).
pub const GATEWAY_PASSWORD: &str = "scenario-p10-pass";

impl TopologyKind {
    pub fn name(self) -> &'static str {
        match self {
            TopologyKind::Quick => "quick",
            TopologyKind::Full => "full",
            TopologyKind::Gateway => "gateway",
        }
    }

    /// The topology, its soft splits ending right after their `Partition`: the scenarios check what clients see of
    /// a netsplit (IRCu's outcome), not the stage 2 timer.
    pub fn topology(self) -> Topology {
        let mut t = match self {
            TopologyKind::Quick => Topology::quick(),
            TopologyKind::Full => Topology::full(),
            TopologyKind::Gateway => {
                let mut t = Topology::quick();
                t.set_gateways(Some(ircu3_harness::topology::GatewaySetup::services(
                    2,
                    GATEWAY_PASSWORD,
                )))
                .expect("gateway members");
                t
            }
        };
        t.set_netsplit_delay(Some(0));
        t
    }
}

/// Every backend a scenario runs on, and the topology.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// `Docker` (if any) first, then sim seeds ascending.
    pub backends: Vec<BackendSpec>,
    pub topology: TopologyKind,
}

impl Plan {
    pub fn sim_seeds(&self) -> Vec<u64> {
        self.backends
            .iter()
            .filter_map(|b| match b {
                BackendSpec::Sim { seed } => Some(*seed),
                BackendSpec::Docker => None,
            })
            .collect()
    }

    pub fn has_docker(&self) -> bool {
        self.backends.contains(&BackendSpec::Docker)
    }
}

/// The plan from explicit values of `IRCU3_DOCKER`, `IRCU3_TOPOLOGY`, `SIM_SEEDS` and
/// `SIM_SEED_BASE`.
pub fn plan_from(
    docker: Option<&str>,
    topology: Option<&str>,
    seeds: Option<&str>,
    base: Option<&str>,
) -> anyhow::Result<Plan> {
    plan_from_with_default(docker, topology, seeds, base, None)
}

/// [`plan_from`] for a scenario with its own default seed count (`scenario!(seeds = N, ...)`).
///
/// When `SIM_SEEDS` is unset or empty, `scenario_default` replaces [`DEFAULT_SIM_SEEDS`] and caps
/// [`DEFAULT_DOCKER_MODE_SIM_SEEDS`]. An explicit `SIM_SEEDS` always wins.
pub fn plan_from_with_default(
    docker: Option<&str>,
    topology: Option<&str>,
    seeds: Option<&str>,
    base: Option<&str>,
    scenario_default: Option<u64>,
) -> anyhow::Result<Plan> {
    let docker = match docker.map(str::trim) {
        None | Some("") | Some("0") => false,
        Some("1") => true,
        Some(other) => bail!("IRCU3_DOCKER={other:?}: expected 1 or 0"),
    };
    let topology = match topology.map(str::trim) {
        None | Some("") | Some("quick") => TopologyKind::Quick,
        Some("full") => TopologyKind::Full,
        Some("gateway") => TopologyKind::Gateway,
        Some(other) => bail!("IRCU3_TOPOLOGY={other:?}: expected quick, full or gateway"),
    };
    let parse = |var: &str, v: Option<&str>, default: u64| -> anyhow::Result<u64> {
        match v.map(str::trim) {
            None | Some("") => Ok(default),
            Some(s) => s
                .parse::<u64>()
                .with_context(|| format!("{var}={s:?} is not a u64")),
        }
    };
    let default_seeds = match (docker, scenario_default) {
        (true, Some(n)) => n.min(DEFAULT_DOCKER_MODE_SIM_SEEDS),
        (true, None) => DEFAULT_DOCKER_MODE_SIM_SEEDS,
        (false, Some(n)) => n,
        (false, None) => DEFAULT_SIM_SEEDS,
    };
    let count = parse("SIM_SEEDS", seeds, default_seeds)?;
    let base = parse("SIM_SEED_BASE", base, 0)?;
    let mut backends = Vec::new();
    if docker {
        backends.push(BackendSpec::Docker);
    }
    backends.extend((base..base.saturating_add(count)).map(|seed| BackendSpec::Sim { seed }));
    Ok(Plan { backends, topology })
}

/// The plan from the environment. Panics on a malformed variable.
pub fn plan() -> Plan {
    plan_with_default(None)
}

/// [`plan`] for a scenario with its own default seed count (see [`plan_from_with_default`]).
pub fn plan_with_default(scenario_default: Option<u64>) -> Plan {
    let var = |k: &str| std::env::var(k).ok();
    plan_from_with_default(
        var("IRCU3_DOCKER").as_deref(),
        var("IRCU3_TOPOLOGY").as_deref(),
        var("SIM_SEEDS").as_deref(),
        var("SIM_SEED_BASE").as_deref(),
        scenario_default,
    )
    .unwrap_or_else(|e| panic!("scenario configuration: {e:#}"))
}

/// The topology from `IRCU3_TOPOLOGY`.
pub fn topology() -> Topology {
    plan().topology.topology()
}

/// One unstarted backend per entry of [`plan`]: a `DockerBackend` in Docker mode, then a
/// `SimBackend` per seed.
pub fn backends() -> Vec<Box<dyn Network>> {
    plan()
        .backends
        .into_iter()
        .map(|spec| {
            build(spec)
                .unwrap_or_else(|e| panic!("creating backend {spec:?}: {e:#}"))
                .net
        })
        .collect()
}

/// A built backend with what a failure report names.
struct Built {
    net: Box<dyn Network>,
    seed: u64,
    describe: String,
}

fn build(spec: BackendSpec) -> anyhow::Result<Built> {
    Ok(match spec {
        BackendSpec::Sim { seed } => Built {
            net: Box::new(SimBackend::new(seed)),
            seed,
            describe: format!("backend=sim seed={seed}"),
        },
        BackendSpec::Docker => {
            let docker = DockerBackend::new()?;
            let seed = seed_from_run_id(docker.run_id());
            let describe = format!("backend=docker run_id={} seed={seed}", docker.run_id());
            Built {
                net: Box::new(docker),
                seed,
                describe,
            }
        }
    })
}

/// A stable 64-bit seed for a Docker run (FNV-1a of its run id), so scenario randomness there is
/// reported and reproducible from the failure message.
pub fn seed_from_run_id(run_id: &str) -> u64 {
    run_id.bytes().fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// SplitMix64: a tiny deterministic generator, enough for scenario choices.
#[derive(Debug, Clone)]
pub struct ScenarioRng(u64);

impl ScenarioRng {
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A random session id; distinct ids per call for all practical purposes.
    pub fn session_id(&mut self) -> SessionId {
        let hi = u128::from(self.next_u64());
        let lo = u128::from(self.next_u64());
        SessionId((hi << 64) | lo)
    }
}

/// Clock faults added to every sim run by [`Ctx::sim_noise`].
pub const SIM_NOISE_CLOCK_FAULTS: usize = 4;

/// What a scenario fn gets: the backend, the topology, seeded randomness, and the history of
/// injections made through [`Ctx::inject`].
pub struct Ctx {
    pub net: Box<dyn Network>,
    pub topology: Topology,
    pub seed: u64,
    pub rng: ScenarioRng,
    pub history: History,
    /// Backend time spent in [`Ctx::sleep`] (injections and waits are not counted).
    pub clock_ms: u64,
}

impl Ctx {
    pub fn new(net: Box<dyn Network>, topology: Topology, seed: u64) -> Self {
        Self {
            net,
            topology,
            seed,
            rng: ScenarioRng::new(seed),
            history: History::new(),
            clock_ms: 0,
        }
    }

    /// Starts the topology without overrides, waits until every configured link is established
    /// (see [`Ctx::wait_linked`]), then until every node is ready and agrees.
    pub async fn start(&mut self) -> anyhow::Result<ConvergedReport> {
        self.start_with(BTreeMap::new()).await
    }

    /// [`Ctx::start`] with per-node overrides.
    pub async fn start_with(
        &mut self,
        overrides: BTreeMap<String, NodeOverrides>,
    ) -> anyhow::Result<ConvergedReport> {
        self.net
            .start(&self.topology, overrides)
            .await
            .context("start")?;
        self.wait_linked().await?;
        self.wait_converged().await.context("initial convergence")
    }

    /// Whether this run is on the simulator.
    pub fn is_sim(&self) -> bool {
        self.net.label().starts_with("sim")
    }

    /// Sim runs only (Docker runs use scripted faults only): random clock skews and jumps from
    /// `sim::faults` for this seed, applied at once. Clock faults never lose state, so they
    /// compose with any scripted fault. Returns the faults applied.
    pub async fn sim_noise(&mut self) -> anyhow::Result<Vec<String>> {
        if !self.is_sim() {
            return Ok(Vec::new());
        }
        let schedule = faults::generate(
            self.seed,
            &self.net.nodes(),
            &self.topology.links(),
            1,
            &FaultConfig::clocks_only(SIM_NOISE_CLOCK_FAULTS),
        );
        let mut offsets: BTreeMap<String, i64> = BTreeMap::new();
        let mut applied = Vec::new();
        for f in schedule {
            let (node, ms) = match &f.kind {
                FaultKind::ClockSkew { node, skew_ms } => (node.clone(), *skew_ms),
                FaultKind::ClockJump { node, delta_ms } => {
                    let now = offsets.get(node).copied().unwrap_or(0);
                    (node.clone(), now + delta_ms)
                }
                _ => continue,
            };
            self.net.set_clock_offset(&node, ms).await?;
            offsets.insert(node, ms);
            applied.push(f.kind.to_string());
        }
        Ok(applied)
    }

    /// Sleeps `ms` of backend time and advances [`Ctx::clock_ms`].
    pub async fn sleep(&mut self, ms: u64) -> anyhow::Result<()> {
        self.net.sleep(ms).await?;
        self.clock_ms += ms;
        Ok(())
    }

    /// Injects `op` on `node` and records it in [`Ctx::history`].
    pub async fn inject(&mut self, node: &str, op: InjectOp) -> anyhow::Result<InjectResult> {
        let result = self
            .net
            .inject(node, op.clone())
            .await
            .with_context(|| format!("inject {op:?} on {node}"))?;
        self.history.record(self.clock_ms, node, op, result.clone());
        Ok(result)
    }

    /// Generates a seeded `sim::workload` of `config` over `nodes` and injects it in order (each
    /// op on its node, recorded in the history). Returns the results.
    pub async fn run_workload(
        &mut self,
        nodes: &[String],
        config: &WorkloadConfig,
    ) -> anyhow::Result<Vec<InjectResult>> {
        let seed = self.rng.next_u64();
        let ops = workload::generate(seed, nodes, 1_000, config);
        let mut out = Vec::with_capacity(ops.len());
        for w in ops {
            out.push(self.inject(&w.node, w.op).await?);
        }
        Ok(out)
    }

    /// Fetches every created event and runs [`Oracle::check`] on `report`'s live nodes against
    /// the confirmed injections of [`Ctx::history`]. Returns the oracle.
    pub async fn check_oracle(&mut self, report: &ConvergedReport) -> anyhow::Result<Oracle> {
        let oracle = Oracle::from_audit(self.net.audit_all().await?);
        oracle
            .check(&report.states, &self.history.confirmed())
            .into_result()?;
        Ok(oracle)
    }

    /// [`Ctx::wait_converged`], then [`Ctx::check_oracle`] and the state invariants of every
    /// live node.
    pub async fn converge_and_check(&mut self) -> anyhow::Result<(ConvergedReport, Oracle)> {
        let report = self.wait_converged().await?;
        let oracle = self.check_oracle(&report).await?;
        for (name, s) in &report.states {
            let failures = ircu3_sim::state_invariant_failures(&s.state);
            ensure!(
                failures.is_empty(),
                "{name}: state invariants: {failures:?}"
            );
        }
        Ok((report, oracle))
    }

    /// Waits up to [`CONVERGE_TIMEOUT`] (virtual on the sim) until every node of the initial
    /// network has an established link for each initial link it is an end of (spares, which
    /// backends do not start, are left out).
    ///
    /// `wait_converged` alone does not imply this: nodes with no events agree trivially before
    /// their links come up, and on Docker the last containers link seconds after the first.
    pub async fn wait_linked(&mut self) -> anyhow::Result<()> {
        const POLL_MS: u64 = 100;
        let want = expected_degrees(&self.topology);
        let budget = u64::try_from(CONVERGE_TIMEOUT.as_millis()).unwrap_or(u64::MAX);
        let mut waited = 0;
        loop {
            let mut missing = Vec::new();
            for (node, &need) in &want {
                let s = self.net.state(node).await?;
                let up = s.links.iter().filter(|l| l.established).count();
                if up < need {
                    missing.push(format!("{node} {up}/{need}"));
                }
            }
            if missing.is_empty() {
                return Ok(());
            }
            ensure!(
                waited < budget,
                "links not established after {budget} ms: {}",
                missing.join(", ")
            );
            self.net.sleep(POLL_MS).await?;
            waited += POLL_MS;
        }
    }

    /// Waits up to [`CONVERGE_TIMEOUT`] until every node (spares left out) is ready and sees every other one visible
    /// (reachable and caught up), so a node's claimed votes for a config it proposes are the whole network's.
    pub async fn wait_ready(&mut self) -> anyhow::Result<()> {
        const POLL_MS: u64 = 100;
        let budget = u64::try_from(CONVERGE_TIMEOUT.as_millis()).unwrap_or(u64::MAX);
        let mut waited = 0;
        loop {
            let mut snaps = Vec::new();
            for node in self.net.nodes() {
                if !self.topology.is_spare(&node) {
                    snaps.push((node.clone(), self.net.state(&node).await?));
                }
            }
            let ids: Vec<_> = snaps.iter().map(|(_, s)| s.server_id).collect();
            let behind: Vec<String> = snaps
                .iter()
                .filter(|(_, s)| !s.ready || !ids.iter().all(|id| s.visible.contains(id)))
                .map(|(n, s)| format!("{n} ready {} visible {:?}", s.ready, s.visible))
                .collect();
            if behind.is_empty() {
                return Ok(());
            }
            ensure!(
                waited < budget,
                "not ready with every member visible after {budget} ms: {}",
                behind.join(", ")
            );
            self.net.sleep(POLL_MS).await?;
            waited += POLL_MS;
        }
    }

    /// `wait_converged` with [`CONVERGE_TIMEOUT`].
    pub async fn wait_converged(&mut self) -> anyhow::Result<ConvergedReport> {
        self.net.wait_converged(CONVERGE_TIMEOUT).await
    }

    /// Waits up to [`CONVERGE_TIMEOUT`] until every node (spares left out) is ready and reports
    /// `rules_version >= version` (injects before a node is ready are refused).
    pub async fn wait_rules(&mut self, version: u16) -> anyhow::Result<()> {
        self.wait_rules_within(version, CONVERGE_TIMEOUT).await
    }

    /// [`Ctx::wait_rules`] with an explicit budget of backend time.
    pub async fn wait_rules_within(
        &mut self,
        version: u16,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        const POLL_MS: u64 = 100;
        let budget = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
        let mut waited = 0;
        loop {
            let mut behind = Vec::new();
            for node in self.net.nodes() {
                if self.topology.is_spare(&node) {
                    continue;
                }
                let s = self.net.state(&node).await?;
                if !s.ready || s.rules_version < version {
                    behind.push(format!("{node} v{} ready {}", s.rules_version, s.ready));
                }
            }
            if behind.is_empty() {
                return Ok(());
            }
            ensure!(
                waited < budget,
                "rules v{version} not active and ready after {budget} ms: {}",
                behind.join(", ")
            );
            self.net.sleep(POLL_MS).await?;
            waited += POLL_MS;
        }
    }

    /// The event an inject created (looked up in `audit_all`); `Err` for a refused inject.
    pub async fn created_event(&mut self, result: &InjectResult) -> anyhow::Result<Event> {
        let Some((origin, seq)) = result.id() else {
            bail!("inject created no event: {result:?}");
        };
        self.net
            .audit_all()
            .await?
            .into_iter()
            .find(|e| e.origin == origin && e.seq == seq)
            .with_context(|| format!("event {origin:?} seq {seq} not in the audit"))
    }

    pub fn session_id(&mut self) -> SessionId {
        self.rng.session_id()
    }

    /// Injects `ops` in order, the i-th on node `nodes()[i % n]`.
    pub async fn inject_round_robin(
        &mut self,
        ops: Vec<InjectOp>,
    ) -> anyhow::Result<Vec<(String, InjectResult)>> {
        inject_round_robin(self.net.as_mut(), ops).await
    }
}

/// The two sides of a split scenario, each connected on its own: side A holds the first
/// `ceil(hubs / 2)` hubs, side B the other hubs; each leaf joins the side of its last uplink hub.
/// Members are listed hubs first, then leaves, in id order.
///
/// - quick (3 hubs, 2 leaves): A = {hub1, hub2, leaf1}, B = {hub3, leaf2};
/// - full (5 hubs, 10 leaves): A = {hub1-3, leaf1, leaf4, leaf5, leaf6, leaf9, leaf10},
///   B = {hub4, hub5, leaf2, leaf3, leaf7, leaf8}.
pub fn split_groups(topology: &Topology) -> [Vec<String>; 2] {
    let members = topology.members();
    let hubs: Vec<&str> = members
        .iter()
        .filter(|m| m.role == Role::Hub)
        .map(|m| m.name.as_str())
        .collect();
    let side_a: BTreeSet<&str> = hubs[..hubs.len().div_ceil(2)].iter().copied().collect();
    // `links()` lists each leaf's uplinks as (hub, leaf) in uplink order: the last one wins.
    let mut last_uplink: BTreeMap<String, String> = BTreeMap::new();
    for (hub, leaf) in topology.links() {
        if leaf.starts_with("leaf") {
            last_uplink.insert(leaf, hub);
        }
    }
    let (mut a, mut b) = (Vec::new(), Vec::new());
    for m in &members {
        let hub = match m.role {
            Role::Hub => m.name.as_str(),
            Role::Leaf => last_uplink.get(&m.name).map_or("", String::as_str),
        };
        if side_a.contains(hub) {
            a.push(m.name.clone());
        } else {
            b.push(m.name.clone());
        }
    }
    [a, b]
}

/// Why IRC scenarios cannot run on `net`, if they cannot: the backend does not implement the
/// `Network` IRC methods (their provided defaults fail with "irc not supported"). Probes with
/// `irc_lines` of a client that does not exist, which a supporting backend answers with an
/// "unknown client" error instead.
pub async fn irc_unsupported(net: &mut dyn Network) -> Option<String> {
    match net.irc_lines(ClientId(u64::MAX)).await {
        Err(e) if e.to_string().contains("not supported") => Some(format!("{e:#}")),
        _ => None,
    }
}

/// What each IRC client received, read through `Network::irc_lines`: keeps every line, so
/// several waits can search the same lines, each [`IrcLines::expect`] continuing after its own
/// previous match for that client.
#[derive(Debug, Default)]
pub struct IrcLines {
    /// Per client: every line drained so far, and the index after the last match.
    seen: BTreeMap<ClientId, (Vec<String>, usize)>,
}

/// Poll interval of [`IrcLines::expect`] (backend time).
pub const IRC_POLL_MS: u64 = 50;

impl IrcLines {
    pub fn new() -> Self {
        Self::default()
    }

    async fn pull(&mut self, net: &mut dyn Network, client: ClientId) -> anyhow::Result<()> {
        let new = net.irc_lines(client).await?;
        self.seen.entry(client).or_default().0.extend(new);
        Ok(())
    }

    /// Every line `client` received so far.
    pub async fn all(
        &mut self,
        net: &mut dyn Network,
        client: ClientId,
    ) -> anyhow::Result<Vec<String>> {
        self.pull(net, client).await?;
        Ok(self
            .seen
            .get(&client)
            .map(|s| s.0.clone())
            .unwrap_or_default())
    }

    /// Waits up to `timeout` (backend time) for the first line of `client` after its previous
    /// match that parses and satisfies `pred`; `Err` names `what` and the lines searched.
    pub async fn expect(
        &mut self,
        net: &mut dyn Network,
        client: ClientId,
        what: &str,
        timeout: Duration,
        pred: impl Fn(&IrcLine) -> bool,
    ) -> anyhow::Result<IrcLine> {
        let budget = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
        let mut waited = 0;
        loop {
            self.pull(net, client).await?;
            let (lines, from) = self.seen.entry(client).or_default();
            let hit = lines[*from..].iter().enumerate().find_map(|(i, raw)| {
                parse(raw.as_bytes())
                    .ok()
                    .filter(|l| pred(l))
                    .map(|l| (*from + i, l))
            });
            if let Some((i, line)) = hit {
                *from = i + 1;
                return Ok(line);
            }
            ensure!(
                waited < budget,
                "{client:?}: no {what} within {timeout:?}; lines since last match: {:#?}",
                &lines[*from..]
            );
            net.sleep(IRC_POLL_MS).await?;
            waited += IRC_POLL_MS;
        }
    }

    /// [`IrcLines::expect`] for several lines in any order: waits until each `(what, pred)` is
    /// satisfied by some line of `client` after its previous match, then continues after the
    /// latest of these matches. Returns the matched lines in the order of `wants`.
    pub async fn expect_each(
        &mut self,
        net: &mut dyn Network,
        client: ClientId,
        timeout: Duration,
        wants: Vec<(String, LinePred)>,
    ) -> anyhow::Result<Vec<IrcLine>> {
        let budget = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
        let mut waited = 0;
        loop {
            self.pull(net, client).await?;
            let (lines, from) = self.seen.entry(client).or_default();
            let parsed: Vec<(usize, IrcLine)> = lines[*from..]
                .iter()
                .enumerate()
                .filter_map(|(i, raw)| parse(raw.as_bytes()).ok().map(|l| (*from + i, l)))
                .collect();
            let hits: Vec<Option<&(usize, IrcLine)>> = wants
                .iter()
                .map(|(_, pred)| parsed.iter().find(|(_, l)| pred(l)))
                .collect();
            if hits.iter().all(Option::is_some) {
                let hits: Vec<&(usize, IrcLine)> = hits.into_iter().flatten().collect();
                *from = hits.iter().map(|(i, _)| i + 1).max().unwrap_or(*from);
                return Ok(hits.into_iter().map(|(_, l)| l.clone()).collect());
            }
            if waited >= budget {
                let missing: Vec<&str> = wants
                    .iter()
                    .zip(&hits)
                    .filter(|(_, h)| h.is_none())
                    .map(|((what, _), _)| what.as_str())
                    .collect();
                bail!(
                    "{client:?}: missing {missing:?} within {timeout:?}; lines since last match: {:#?}",
                    &lines[*from..]
                );
            }
            net.sleep(IRC_POLL_MS).await?;
            waited += IRC_POLL_MS;
        }
    }
}

/// A predicate over a received line, for [`IrcLines::expect_each`].
pub type LinePred = Box<dyn Fn(&IrcLine) -> bool + Send + Sync>;

/// Nick of a `nick!user@host` prefix; `None` for a server prefix (no `!`) or no prefix.
pub fn prefix_nick(line: &IrcLine) -> Option<&str> {
    line.prefix
        .as_deref()
        .and_then(|p| p.split_once('!'))
        .map(|(n, _)| n)
}

/// Whether `line` comes from a server (a prefix without `!`).
pub fn from_server(line: &IrcLine) -> bool {
    line.prefix.as_deref().is_some_and(|p| !p.contains('!'))
}

/// The changes of a channel `MODE` line as `(sign, mode, argument)`. `o`, `v`, `b`, `e` and `k`
/// take an argument with either sign, `l` only when set (the server's 005
/// `CHANMODES=be,k,l,imnpst`).
pub fn mode_changes(line: &IrcLine) -> Vec<(char, char, Option<String>)> {
    let mut args = line.params.iter().skip(2);
    let mut out = Vec::new();
    let mut sign = '+';
    for c in line.params.get(1).map_or("", String::as_str).chars() {
        match c {
            '+' | '-' => sign = c,
            'o' | 'v' | 'b' | 'e' | 'k' => out.push((sign, c, args.next().cloned())),
            'l' if sign == '+' => out.push((sign, c, args.next().cloned())),
            _ => out.push((sign, c, None)),
        }
    }
    out
}

/// Number of initial links each member of the initial network is an end of (spares and their
/// links left out).
pub fn expected_degrees(topology: &Topology) -> BTreeMap<String, usize> {
    let mut degrees: BTreeMap<String, usize> = topology
        .initial_members()
        .into_iter()
        .map(|m| (m.name, 0))
        .collect();
    for (a, b) in topology.initial_links() {
        *degrees.entry(a).or_default() += 1;
        *degrees.entry(b).or_default() += 1;
    }
    degrees
}

/// Injects `ops` in order, the i-th on node `net.nodes()[i % n]`; returns each node and result.
pub async fn inject_round_robin(
    net: &mut dyn Network,
    ops: Vec<InjectOp>,
) -> anyhow::Result<Vec<(String, InjectResult)>> {
    let nodes = net.nodes();
    ensure!(!nodes.is_empty(), "network has no nodes");
    let mut out = Vec::with_capacity(ops.len());
    for (i, op) in ops.into_iter().enumerate() {
        let node = nodes[i % nodes.len()].clone();
        let result = net
            .inject(&node, op.clone())
            .await
            .with_context(|| format!("inject {op:?} on {node}"))?;
        out.push((node, result));
    }
    Ok(out)
}

/// Collects the ids of confirmed injects: events that must survive every fault.
#[derive(Debug, Default, Clone)]
pub struct Confirmed {
    ids: BTreeSet<(OriginId, u64)>,
}

impl Confirmed {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records `result` if it is confirmed; returns whether it was.
    pub fn record(&mut self, result: &InjectResult) -> bool {
        match result {
            InjectResult::Confirmed { origin, seq } => {
                self.ids.insert((*origin, *seq));
                true
            }
            _ => false,
        }
    }

    pub fn record_all<'a>(&mut self, results: impl IntoIterator<Item = &'a InjectResult>) {
        for r in results {
            self.record(r);
        }
    }

    pub fn ids(&self) -> &BTreeSet<(OriginId, u64)> {
        &self.ids
    }

    pub fn len(&self) -> usize {
        self.ids.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }
}

/// Asserts every node in `report` has the same state and `state_hash` as the first.
pub fn assert_identical_states(report: &ConvergedReport) -> anyhow::Result<()> {
    let Some((first_name, first)) = report.states.first() else {
        bail!("converged report has no node states");
    };
    for (name, s) in &report.states {
        ensure!(
            s.state_hash == first.state_hash,
            "{name} state_hash {} != {first_name} state_hash {}",
            s.state_hash,
            first.state_hash
        );
        ensure!(
            s.state == first.state,
            "{name} state differs from {first_name} despite equal hashes"
        );
    }
    Ok(())
}

/// The panic message prefix for a failed run.
pub fn failure_prefix(scenario: &str, describe: &str, topology: TopologyKind) -> String {
    format!(
        "SCENARIO FAILURE scenario={scenario} {describe} topology={}",
        topology.name()
    )
}

fn panic_text(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic payload".to_string()
    }
}

/// Runs `f` on a started-or-not `net` and always tears it down. Returns the failure text (the
/// scenario's error or panic, and any teardown error) on failure.
pub async fn run_one<F>(
    net: Box<dyn Network>,
    topology: Topology,
    seed: u64,
    f: &F,
) -> Result<(), String>
where
    F: AsyncFn(&mut Ctx) -> anyhow::Result<()>,
{
    let mut ctx = Ctx::new(net, topology, seed);
    let outcome = AssertUnwindSafe(f(&mut ctx)).catch_unwind().await;
    let mut failure = match outcome {
        Ok(Ok(())) => None,
        Ok(Err(e)) => Some(format!("error: {e:#}")),
        Err(payload) => Some(format!("panic: {}", panic_text(payload.as_ref()))),
    };
    if let Some(f) = &mut failure
        && let Some(note) = ctx.net.capture_failure().await
    {
        f.push_str(&format!("\n{note}"));
    }
    let teardown = ctx.net.teardown().await;
    if let Err(e) = teardown {
        let t = format!("teardown failed: {e:#}");
        failure = Some(match failure {
            Some(f) => format!("{f}\n{t}"),
            None => t,
        });
    }
    failure.map_or(Ok(()), Err)
}

/// Runs scenario `f` on every backend of [`plan`]; panics on the first failure with
/// [`failure_prefix`] and the failure text.
///
/// The Docker backend (if any) runs first on a multi-threaded tokio runtime. Sim seeds then run
/// in parallel, one current-thread runtime per worker; on failure the lowest failing seed seen
/// is reported.
pub fn run_scenario<F>(name: &str, f: F)
where
    F: AsyncFn(&mut Ctx) -> anyhow::Result<()> + Sync,
{
    run_scenario_with_seeds(name, None, f);
}

/// [`run_scenario`] with the scenario's own default seed count (see [`plan_from_with_default`]).
pub fn run_scenario_with_seeds<F>(name: &str, default_seeds: Option<u64>, f: F)
where
    F: AsyncFn(&mut Ctx) -> anyhow::Result<()> + Sync,
{
    let plan = plan_with_default(default_seeds);
    if plan.has_docker() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        let built = build(BackendSpec::Docker)
            .unwrap_or_else(|e| panic!("SCENARIO FAILURE scenario={name} backend=docker: {e:#}"));
        let describe = built.describe.clone();
        let result = rt.block_on(run_one(built.net, plan.topology.topology(), built.seed, &f));
        if let Err(text) = result {
            panic!("{}\n{text}", failure_prefix(name, &describe, plan.topology));
        }
    }
    run_sim_seeds(name, &plan, &f);
}

fn run_sim_seeds<F>(name: &str, plan: &Plan, f: &F)
where
    F: AsyncFn(&mut Ctx) -> anyhow::Result<()> + Sync,
{
    let seeds = plan.sim_seeds();
    if seeds.is_empty() {
        return;
    }
    let workers = std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .min(seeds.len());
    let next = AtomicU64::new(0);
    let stop = AtomicBool::new(false);
    let failures: Mutex<BTreeMap<u64, String>> = Mutex::new(BTreeMap::new());
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("tokio runtime");
                while !stop.load(Ordering::Relaxed) {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(&seed) = usize::try_from(i).ok().and_then(|i| seeds.get(i)) else {
                        break;
                    };
                    let built = build(BackendSpec::Sim { seed }).expect("sim backend");
                    if let Err(text) =
                        rt.block_on(run_one(built.net, plan.topology.topology(), seed, f))
                    {
                        failures
                            .lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .insert(seed, format!("{}\n{text}", built.describe));
                        stop.store(true, Ordering::Relaxed);
                    }
                }
            });
        }
    });
    let failures = failures.into_inner().unwrap_or_else(|p| p.into_inner());
    if let Some((_, text)) = failures.into_iter().next() {
        let (describe, rest) = text.split_once('\n').unwrap_or((&text, ""));
        panic!("{}\n{rest}", failure_prefix(name, describe, plan.topology));
    }
}

/// Declares a `#[test]` named after an async scenario fn that runs it on every backend:
///
/// ```ignore
/// scenario!(
///     async fn probes_converge(ctx: &mut Ctx) -> anyhow::Result<()> {
///         ctx.start().await?;
///         Ok(())
///     }
/// );
/// ```
///
/// `scenario!(seeds = N, async fn ...)` sets the scenario's default seed count, used when
/// `SIM_SEEDS` is unset (see [`plan_from_with_default`]).
///
/// Failures panic with `SCENARIO FAILURE scenario=<name> backend=... seed=...`.
#[macro_export]
macro_rules! scenario {
    (seeds = $seeds:expr, $(#[$meta:meta])* async fn $name:ident($ctx:ident : &mut $cty:ty) -> $ret:ty $body:block) => {
        $(#[$meta])*
        #[test]
        fn $name() {
            async fn scenario_body($ctx: &mut $cty) -> $ret $body
            $crate::run_scenario_with_seeds(
                ::std::stringify!($name),
                ::std::option::Option::Some($seeds),
                scenario_body,
            );
        }
    };
    ($(#[$meta:meta])* async fn $name:ident($ctx:ident : &mut $cty:ty) -> $ret:ty $body:block) => {
        $(#[$meta])*
        #[test]
        fn $name() {
            async fn scenario_body($ctx: &mut $cty) -> $ret $body
            $crate::run_scenario(::std::stringify!($name), scenario_body);
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seeds(p: &Plan) -> Vec<u64> {
        p.sim_seeds()
    }

    fn line(raw: &str) -> IrcLine {
        parse(raw.as_bytes()).expect("parse")
    }

    #[test]
    fn mode_changes_pair_arguments_with_modes() {
        let l = line(":hub1.testnet MODE #d -ok+ol-l a1 key zed 5");
        assert_eq!(
            mode_changes(&l),
            [
                ('-', 'o', Some("a1".into())),
                ('-', 'k', Some("key".into())),
                ('+', 'o', Some("zed".into())),
                ('+', 'l', Some("5".into())),
                ('-', 'l', None),
            ]
        );
        assert_eq!(
            mode_changes(&line(":s MODE #d +nt")),
            [('+', 'n', None), ('+', 't', None)]
        );
    }

    #[test]
    fn prefixes_tell_users_from_servers() {
        let user = line(":alice!~alice@h PRIVMSG #c :hi");
        assert_eq!(prefix_nick(&user), Some("alice"));
        assert!(!from_server(&user));
        let server = line(":hub1.testnet MODE #c +o alice");
        assert_eq!(prefix_nick(&server), None);
        assert!(from_server(&server));
        assert!(!from_server(&line("PING :x")));
    }

    #[tokio::test]
    async fn sim_backend_supports_irc() {
        let mut net = SimBackend::new(1);
        assert_eq!(irc_unsupported(&mut net).await, None);
    }

    #[test]
    fn default_plan_is_quick_sim_only_with_default_seed_count() {
        let p = plan_from(None, None, None, None).expect("plan");
        assert!(!p.has_docker());
        assert_eq!(p.topology, TopologyKind::Quick);
        assert_eq!(seeds(&p), (0..DEFAULT_SIM_SEEDS).collect::<Vec<_>>());
    }

    #[test]
    fn sim_seeds_and_base_come_from_env_values() {
        let p = plan_from(None, None, Some("3"), Some("42")).expect("plan");
        assert_eq!(seeds(&p), vec![42, 43, 44]);
    }

    #[test]
    fn docker_mode_runs_docker_first_then_twenty_sim_seeds() {
        let p = plan_from(Some("1"), None, None, None).expect("plan");
        assert_eq!(p.backends[0], BackendSpec::Docker);
        assert_eq!(p.backends.len(), 1 + 20);
        assert_eq!(seeds(&p), (0..20).collect::<Vec<_>>());
    }

    #[test]
    fn scenario_default_replaces_the_default_seed_count_only_when_sim_seeds_is_unset() {
        let p = plan_from_with_default(None, None, None, None, Some(20)).expect("plan");
        assert_eq!(seeds(&p), (0..20).collect::<Vec<_>>());
        let p = plan_from_with_default(None, None, Some(""), Some("5"), Some(3)).expect("plan");
        assert_eq!(seeds(&p), vec![5, 6, 7]);
        let p = plan_from_with_default(None, None, Some("2"), None, Some(20)).expect("plan");
        assert_eq!(seeds(&p), vec![0, 1]);
        let p = plan_from_with_default(None, None, None, None, None).expect("plan");
        assert_eq!(seeds(&p).len() as u64, DEFAULT_SIM_SEEDS);
    }

    #[test]
    fn scenario_default_caps_the_docker_mode_default() {
        let p = plan_from_with_default(Some("1"), None, None, None, Some(5)).expect("plan");
        assert_eq!(p.backends.len(), 1 + 5);
        let p = plan_from_with_default(Some("1"), None, None, None, Some(200)).expect("plan");
        assert_eq!(seeds(&p).len() as u64, DEFAULT_DOCKER_MODE_SIM_SEEDS);
    }

    #[test]
    fn docker_mode_respects_explicit_sim_seeds() {
        let p = plan_from(Some("1"), None, Some("0"), None).expect("plan");
        assert_eq!(p.backends, vec![BackendSpec::Docker]);
    }

    #[test]
    fn docker_zero_or_empty_means_sim_only() {
        for v in ["0", ""] {
            assert!(
                !plan_from(Some(v), None, None, None)
                    .expect("plan")
                    .has_docker()
            );
        }
    }

    #[test]
    fn topology_full_and_rejects_unknown() {
        let p = plan_from(None, Some("full"), None, None).expect("plan");
        assert_eq!(p.topology, TopologyKind::Full);
        assert_eq!(p.topology.topology().members().len(), 15);
        let p = plan_from(None, Some("gateway"), None, None).expect("plan");
        assert_eq!(p.topology, TopologyKind::Gateway);
        let t = p.topology.topology();
        assert_eq!(t.gateway_members(), ["gw1", "gw2"]);
        assert_eq!(t.members().len(), 7);
        let err = plan_from(None, Some("huge"), None, None).expect_err("bad topology");
        assert!(err.to_string().contains("IRCU3_TOPOLOGY"), "{err}");
    }

    #[test]
    fn bad_values_are_errors_naming_the_variable() {
        let e = plan_from(Some("yes"), None, None, None).expect_err("bad docker");
        assert!(e.to_string().contains("IRCU3_DOCKER"), "{e}");
        let e = plan_from(None, None, Some("many"), None).expect_err("bad seeds");
        assert!(e.to_string().contains("SIM_SEEDS"), "{e}");
        let e = plan_from(None, None, None, Some("-1")).expect_err("bad base");
        assert!(e.to_string().contains("SIM_SEED_BASE"), "{e}");
    }

    #[test]
    fn failure_prefix_names_scenario_backend_and_seed() {
        let p = failure_prefix("probes", "backend=sim seed=42", TopologyKind::Quick);
        assert_eq!(
            p,
            "SCENARIO FAILURE scenario=probes backend=sim seed=42 topology=quick"
        );
    }

    #[test]
    fn rng_is_deterministic_per_seed_and_sessions_differ() {
        let mut a = ScenarioRng::new(7);
        let mut b = ScenarioRng::new(7);
        let mut c = ScenarioRng::new(8);
        let (sa, sb, sc) = (a.session_id(), b.session_id(), c.session_id());
        assert_eq!(sa, sb);
        assert_ne!(sa, sc);
        assert_ne!(a.session_id(), sa);
    }

    #[test]
    fn run_id_seed_is_stable() {
        assert_eq!(seed_from_run_id("abc"), seed_from_run_id("abc"));
        assert_ne!(seed_from_run_id("abc"), seed_from_run_id("abd"));
    }

    #[test]
    fn confirmed_records_only_confirmed_results() {
        use ircu3_core::ids::{Incarnation, ServerId};
        let origin = OriginId {
            server: ServerId(1),
            incarnation: Incarnation(1),
        };
        let mut c = Confirmed::new();
        assert!(c.record(&InjectResult::Confirmed { origin, seq: 1 }));
        assert!(!c.record(&InjectResult::Unconfirmed { origin, seq: 2 }));
        assert!(!c.record(&InjectResult::Refused { reason: "x".into() }));
        assert_eq!(
            c.ids().iter().copied().collect::<Vec<_>>(),
            vec![(origin, 1)]
        );
    }

    fn quick_sim(seed: u64) -> Box<dyn Network> {
        Box::new(SimBackend::new(seed))
    }

    #[tokio::test]
    async fn inject_round_robin_cycles_through_sorted_nodes() {
        let mut ctx = Ctx::new(quick_sim(1), Topology::quick(), 1);
        ctx.start().await.expect("start");
        let ops = (0..7).map(|value| InjectOp::Probe { value }).collect();
        let results = ctx.inject_round_robin(ops).await.expect("inject");
        let nodes = ctx.net.nodes();
        let used: Vec<_> = results.iter().map(|(n, _)| n.clone()).collect();
        let expected: Vec<_> = (0..7).map(|i| nodes[i % nodes.len()].clone()).collect();
        assert_eq!(used, expected);
    }

    #[tokio::test]
    async fn start_returns_with_every_configured_link_established() {
        for seed in 0..20 {
            let mut ctx = Ctx::new(quick_sim(seed), Topology::full(), seed);
            ctx.start().await.expect("start");
            let want = expected_degrees(&ctx.topology);
            for node in ctx.net.nodes() {
                let s = ctx.net.state(&node).await.expect("state");
                let up = s.links.iter().filter(|l| l.established).count();
                assert_eq!(up, want[&node], "seed {seed}: {node} links {:?}", s.links);
            }
        }
    }

    fn names(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn split_groups_of_quick_and_full() {
        assert_eq!(
            split_groups(&Topology::quick()),
            [names(&["hub1", "hub2", "leaf1"]), names(&["hub3", "leaf2"])]
        );
        assert_eq!(
            split_groups(&Topology::full()),
            [
                names(&[
                    "hub1", "hub2", "hub3", "leaf1", "leaf4", "leaf5", "leaf6", "leaf9", "leaf10"
                ]),
                names(&["hub4", "hub5", "leaf2", "leaf3", "leaf7", "leaf8"])
            ]
        );
    }

    #[test]
    fn split_groups_cover_every_member_and_each_is_connected() {
        for t in [
            Topology::quick(),
            Topology::full(),
            Topology::custom(4, 7, 2).expect("topology"),
        ] {
            let [a, b] = split_groups(&t);
            let mut all: Vec<String> = a.iter().chain(&b).cloned().collect();
            all.sort();
            let mut members: Vec<String> = t.members().into_iter().map(|m| m.name).collect();
            members.sort();
            assert_eq!(all, members);
            for g in [&a, &b] {
                // Flood from the first member over links inside the group.
                let mut reached = BTreeSet::from([g[0].clone()]);
                loop {
                    let before = reached.len();
                    for (x, y) in t.links() {
                        if g.contains(&x) && g.contains(&y) {
                            if reached.contains(&x) {
                                reached.insert(y.clone());
                            }
                            if reached.contains(&y) {
                                reached.insert(x);
                            }
                        }
                    }
                    if reached.len() == before {
                        break;
                    }
                }
                assert_eq!(reached.len(), g.len(), "{g:?} is not connected in {t:?}");
            }
        }
    }

    #[tokio::test]
    async fn wait_rules_returns_once_every_node_runs_the_default() {
        let default = ircu3_node::config::DEFAULT_MAX_RULES_VERSION;
        let mut ctx = Ctx::new(quick_sim(3), Topology::quick(), 3);
        ctx.start().await.expect("start");
        ctx.wait_rules(default).await.expect("default rules");
        for node in ctx.net.nodes() {
            let s = ctx.net.state(&node).await.expect("state");
            assert_eq!(s.rules_version, default, "{node}");
        }
        let err = ctx
            .wait_rules(default + 1)
            .await
            .expect_err("no node supports more");
        assert!(
            err.to_string().contains(&format!("rules v{}", default + 1)),
            "{err}"
        );
    }

    #[tokio::test]
    async fn created_event_finds_the_injected_event() {
        let mut ctx = Ctx::new(quick_sim(4), Topology::quick(), 4);
        ctx.start().await.expect("start");
        let r = ctx
            .net
            .inject("hub2", InjectOp::Probe { value: 77 })
            .await
            .expect("inject");
        let e = ctx.created_event(&r).await.expect("event");
        assert_eq!(Some((e.origin, e.seq)), r.id());
        assert_eq!(e.payload, ircu3_core::event::Payload::Probe { value: 77 });
        let refused = InjectResult::Refused { reason: "x".into() };
        assert!(ctx.created_event(&refused).await.is_err());
    }

    #[tokio::test]
    async fn workload_is_recorded_and_oracle_passes() {
        let mut ctx = Ctx::new(quick_sim(5), Topology::quick(), 5);
        ctx.start().await.expect("start");
        ctx.wait_ready().await.expect("ready");
        let nodes = ctx.net.nodes();
        let config = WorkloadConfig {
            ops: 30,
            ..WorkloadConfig::default()
        };
        let results = ctx.run_workload(&nodes, &config).await.expect("workload");
        assert_eq!(results.len(), 30);
        assert_eq!(ctx.history.entries().len(), 30);
        assert!(!ctx.history.confirmed().is_empty());
        let (report, oracle) = ctx.converge_and_check().await.expect("oracle");
        assert!(!oracle.is_empty());
        assert_eq!(report.nodes, nodes);
    }

    #[tokio::test]
    async fn sim_noise_skews_clocks_on_sim_only() {
        let mut ctx = Ctx::new(quick_sim(6), Topology::quick(), 6);
        ctx.start().await.expect("start");
        assert!(ctx.is_sim());
        let applied = ctx.sim_noise().await.expect("noise");
        assert_eq!(applied.len(), SIM_NOISE_CLOCK_FAULTS, "{applied:?}");
        ctx.sleep(250).await.expect("sleep");
        assert_eq!(ctx.clock_ms, 250);
        ctx.converge_and_check()
            .await
            .expect("converges under skew");
    }

    #[test]
    fn expected_degrees_count_both_ends() {
        let d = expected_degrees(&Topology::quick());
        assert_eq!(d["hub2"], 4);
        assert_eq!(d["leaf1"], 2);
        // Spares and their links are not part of the initial network.
        let mut t = Topology::quick();
        t.set_spare("leaf2", true).expect("member");
        let d = expected_degrees(&t);
        assert!(!d.contains_key("leaf2"));
        assert_eq!(d["hub2"], 3);
    }

    #[tokio::test]
    async fn run_one_reports_errors_and_panics() {
        let err = run_one(
            quick_sim(1),
            Topology::quick(),
            1,
            &async |_ctx: &mut Ctx| bail!("boom"),
        )
        .await
        .expect_err("error");
        assert!(err.contains("error: boom"), "{err}");

        let err = run_one(
            quick_sim(1),
            Topology::quick(),
            1,
            &async |_ctx: &mut Ctx| panic!("kaboom"),
        )
        .await
        .expect_err("panic");
        assert!(err.contains("panic: kaboom"), "{err}");

        run_one(
            quick_sim(1),
            Topology::quick(),
            1,
            &async |_ctx: &mut Ctx| Ok(()),
        )
        .await
        .expect("ok");
    }
}
