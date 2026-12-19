//! `SimBackend`: the `Network` trait over the in-process seeded simulator (`ircu3_sim::World`).
//!
//! Shared semantics (both backends; the shared helpers live in [`crate::backend_common`]):
//! - `Err` only for an unknown node, a call before `start`, or infrastructure failure.
//! - A killed node: `inject` → `Refused("node is down")`; `state`/`audit` → `Err`;
//!   `kill`/`pause`/`resume` → no-op.
//! - A paused node: `inject` → `Refused("node is paused")`; `state`/`audit` → `Err` (a frozen
//!   process cannot answer); `pause` → no-op.
//! - Partitions, delays and clock offsets are remembered per node and survive kill/restart.
//! - A delay slows only what the node sends (its egress), in both backends.
//! - `restart` replaces the node's overrides with the given ones.
//! - `restart` gives a new incarnation, but its clock differs: the sim uses the node's *skewed*
//!   wall clock, `max(now + skew, old + 1)`; ircd uses the host's real wall clock at process start
//!   (`unix_ms()`, before the clock offset is re-applied over `/clock`).
//!
//! Signed network configs: the admin key is [`sim_admin_secret`] of the
//! seed, pinned in every node's config. Spares (`Topology::set_spare`) are booted with the world
//! and killed at once, before any time passes; `restart` starts them. A proposal is fed as
//! `Input::ProposeNetworkConfig` with a request id from [`PROPOSE_REQUEST_BASE`] up and awaited
//! like an injection. The world's dial set stays the full static topology: a removed member's
//! redials are closed by the nodes, an added member's links come up once the nodes accept it.
//!
//! IRC clients (`irc_*`) are the world's simulated client connections (`World::client_open`),
//! registered like [`IrcClient::register`](crate::irc_client::IrcClient::register): `CAP LS 302`
//! and `CAP REQ` for [`WANTED_CAPS`] when asked, `NICK`/`USER`, SASL PLAIN against the world's
//! accounts (`ircu3_sim::world::DEFAULT_ACCOUNTS`, the same as `TEST_ACCOUNTS`; the world's deterministic stand-in
//! for the policy service), all in virtual
//! time within `IrcConnectOpts::timeout`. There is no TLS in the sim: with `tls` the server sees a
//! client on TLS (`PeerInfo::tls`, which Hydra needs), `tls_version` is ignored, and every node accepts clients. While clients
//! exist, time advances in steps of at most [`IRC_PUMP_MS`]; after each step every client's
//! lines are collected, fed to its `ClientModel`, and a `PING` is answered with `PONG`.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use futures::FutureExt;
use futures::future::BoxFuture;
use ircu3_core::event::Event;
use ircu3_core::ids::ServerId;
use ircu3_irc::client_model::{ClientModel, ComparableView};
use ircu3_irc::line::{IrcLine, parse};
use ircu3_irc::server::ConnId;
use ircu3_node::config::NodeConfig;
use ircu3_node::io::{Input, Output, RequestId};
use ircu3_sim::world::{InjectOutcome, SimNodeSpec, World};

use crate::backend_common::{
    ConvergeTracker, INJECT_GRACE_MS, NodeStatus, complete_groups, converge_gap_ms,
    converged_report, converged_view, describe_nodes, node_configs, with_overrides, zero_certs,
};
pub use crate::backend_common::{REFUSED_DOWN, REFUSED_PAUSED, node_config_for};
use crate::irc_client::{
    ClientId, IrcConnectOpts, SaslOutcome, cap_names, ends_registration, hydra_attach_line, is_cap,
    is_sasl_end, resume_line, sasl_plain_payload, wanted_caps,
};
use crate::netconfig::{NetworkAdmin, SignedNetConfig, sim_admin_secret};
use crate::network::{
    AuditPage, CRASH_FAULT, ConvergedReport, InjectOp, InjectResult, Network, NodeState,
    ROLLBACK_FAULTS, TAKEOVER_FAULT, UpgradeOpts, UpgradeOutcome, UpgradeProgress, UpgradeReport,
    UpgradeTicket,
};
use crate::topology::{NodeOverrides, Topology};

/// First request id of network config proposals: clear of the world's injection ids (counted
/// from 1) and of the servers' ids (high bit set).
pub const PROPOSE_REQUEST_BASE: u64 = 1 << 62;

/// Virtual poll cadence of `SimBackend::wait_converged`.
const SIM_POLL_MS: u64 = 100;
/// Largest virtual time step while IRC clients exist (see module docs).
pub const IRC_PUMP_MS: u64 = 100;
/// Virtual poll cadence of IRC registration.
const IRC_REGISTER_POLL_MS: u64 = 10;

/// One simulated IRC client.
struct SimIrc {
    conn: ConnId,
    model: ClientModel,
    /// Every line received, in order.
    lines: Vec<String>,
    /// Index of the first line `irc_lines` has not returned.
    drained: usize,
}

// ---------------------------------------------------------------------------------------------
// SimBackend
// ---------------------------------------------------------------------------------------------

struct Started {
    world: World,
    topology: Topology,
    configs: BTreeMap<String, NodeConfig>,
    paused: BTreeSet<String>,
    irc: BTreeMap<ClientId, SimIrc>,
    next_client: u64,
    admin: NetworkAdmin,
    next_propose: u64,
    /// Finished upgrades by id (an upgrade is done when it is started).
    upgrades: BTreeMap<String, UpgradeReport>,
    next_upgrade: u64,
}

impl Started {
    /// Advances virtual time by `ms`, pumping IRC clients (see module docs).
    fn advance(&mut self, ms: u64) {
        if self.irc.is_empty() {
            self.world.run_for_ms(ms);
            return;
        }
        let mut left = ms;
        loop {
            self.pump();
            if left == 0 {
                return;
            }
            let step = left.min(IRC_PUMP_MS);
            self.world.run_for_ms(step);
            left -= step;
        }
    }

    /// Collects every client's new lines: feeds its model and answers `PING`.
    fn pump(&mut self) {
        for c in self.irc.values_mut() {
            for raw in self.world.client_take_lines(c.conn) {
                if raw.is_empty() {
                    continue;
                }
                if let Ok(l) = parse(raw.as_bytes()) {
                    if l.command == "PING" {
                        let token = l.params.first().map_or("", String::as_str);
                        self.world
                            .client_send(c.conn, format!("PONG :{token}\r\n").as_bytes());
                    }
                    c.model.apply(&l);
                }
                c.lines.push(raw);
            }
        }
    }

    /// Advances virtual time until `request` (an injection or proposal on `node`) has its final
    /// word, at most `ack_timeout_ms` + [`INJECT_GRACE_MS`]; then, like ircd's `inject_within`,
    /// a created event is unconfirmed and anything else refused.
    fn await_outcome(&mut self, node: &str, request: RequestId) -> InjectResult {
        let wait_ms = self.configs[node]
            .ack_timeout_ms
            .saturating_add(INJECT_GRACE_MS);
        let mut waited = 0;
        loop {
            if let Some(outcome) = self.world.inject_outcome(request) {
                return match outcome {
                    InjectOutcome::Confirmed { origin, seq } => {
                        InjectResult::Confirmed { origin, seq }
                    }
                    InjectOutcome::Timeout { origin, seq } => {
                        InjectResult::Unconfirmed { origin, seq }
                    }
                    InjectOutcome::Refused { reason } => InjectResult::Refused { reason },
                };
            }
            if waited >= wait_ms {
                break;
            }
            self.advance(1);
            waited += 1;
        }
        let created = self
            .world
            .outputs_for(request)
            .iter()
            .find_map(|o| match o {
                Output::Created { origin, seq, .. } => Some((*origin, *seq)),
                _ => None,
            });
        match created {
            Some((origin, seq)) => InjectResult::Unconfirmed { origin, seq },
            None => InjectResult::Refused {
                reason: format!("no result within {wait_ms} ms"),
            },
        }
    }

    fn irc(&mut self, client: ClientId) -> anyhow::Result<&mut SimIrc> {
        self.irc
            .get_mut(&client)
            .with_context(|| format!("unknown IRC client {client:?}"))
    }

    fn irc_send(&mut self, client: ClientId, line: &str) -> anyhow::Result<()> {
        ensure!(
            !line.contains(['\r', '\n']),
            "line contains CR or LF: {line:?}"
        );
        let conn = self.irc(client)?.conn;
        if let Some(why) = self.world.client_closed(conn) {
            bail!("connection closed ({why})");
        }
        self.world
            .client_send(conn, format!("{line}\r\n").as_bytes());
        self.pump();
        Ok(())
    }

    /// Waits up to `*budget_ms` (virtual, decremented) for the first line of `client` at or after
    /// `*from` satisfying `pred`; moves `*from` past it.
    fn expect(
        &mut self,
        client: ClientId,
        from: &mut usize,
        budget_ms: &mut u64,
        pred: impl Fn(&IrcLine) -> bool,
    ) -> anyhow::Result<IrcLine> {
        loop {
            self.pump();
            let c = self.irc(client)?;
            let conn = c.conn;
            let start = *from;
            let hit = c.lines[start..].iter().enumerate().find_map(|(i, raw)| {
                parse(raw.as_bytes())
                    .ok()
                    .filter(|l| pred(l))
                    .map(|l| (start + i, l))
            });
            if let Some((i, line)) = hit {
                *from = i + 1;
                return Ok(line);
            }
            let seen = c.lines[start..].to_vec();
            if let Some(why) = self.world.client_closed(conn) {
                bail!("connection closed ({why}); lines since last match: {seen:?}");
            }
            if *budget_ms == 0 {
                bail!("no matching line in time; lines since last match: {seen:?}");
            }
            let step = IRC_REGISTER_POLL_MS.min(*budget_ms);
            self.world.run_for_ms(step);
            *budget_ms -= step;
        }
    }

    /// Registers `client` as `opts` asks (as `IrcClient::register`).
    fn register(&mut self, client: ClientId, opts: &IrcConnectOpts) -> anyhow::Result<()> {
        let mut budget = u64::try_from(opts.timeout.as_millis()).unwrap_or(u64::MAX);
        let mut from = 0;
        let nick = &opts.nick;
        let caps = opts.caps || opts.sasl.is_some();
        if caps {
            self.irc_send(client, "CAP LS 302")?;
        }
        self.irc_send(client, &format!("NICK {nick}"))?;
        self.irc_send(client, &format!("USER {nick} 0 * :ircu3 test client"))?;
        if caps {
            let mut offered = BTreeSet::new();
            loop {
                let l = self.expect(client, &mut from, &mut budget, is_cap("LS"))?;
                let more = l.params.len() >= 4 && l.params[2] == "*";
                offered.extend(cap_names(l.params.last().map_or("", String::as_str)));
                if !more {
                    break;
                }
            }
            let req: Vec<String> = wanted_caps(opts)
                .into_iter()
                .filter(|c| offered.contains(c))
                .collect();
            let mut acked = BTreeSet::new();
            if !req.is_empty() {
                self.irc_send(client, &format!("CAP REQ :{}", req.join(" ")))?;
                let l = self.expect(client, &mut from, &mut budget, |l| {
                    is_cap("ACK")(l) || is_cap("NAK")(l)
                })?;
                if l.params.get(1).is_some_and(|s| s == "ACK") {
                    acked = cap_names(l.params.last().map_or("", String::as_str));
                }
            }
            if let Some((account, password)) = &opts.sasl
                && acked.contains("sasl")
            {
                // The outcome (903 or 904) stays in the lines; a failure still registers.
                let _: SaslOutcome =
                    self.sasl_plain(client, &mut from, &mut budget, account, password)?;
            }
            if let Some(attach) = hydra_attach_line(opts) {
                self.irc_send(client, &attach)?;
            }
            if let Some(resume) = resume_line(opts) {
                self.irc_send(client, &resume)?;
            }
            self.irc_send(client, "CAP END")?;
        }
        let welcome = self.expect(client, &mut from, &mut budget, ends_registration)?;
        ensure!(
            welcome.command == "001",
            "registration as {nick} refused: {welcome:?}"
        );
        Ok(())
    }

    fn sasl_plain(
        &mut self,
        client: ClientId,
        from: &mut usize,
        budget: &mut u64,
        account: &str,
        password: &str,
    ) -> anyhow::Result<SaslOutcome> {
        self.irc_send(client, "AUTHENTICATE PLAIN")?;
        let l = self.expect(client, from, budget, |l| {
            l.command == "AUTHENTICATE" || is_sasl_end(l)
        })?;
        if l.command != "AUTHENTICATE" {
            return Ok(SaslOutcome::Failure);
        }
        let payload = sasl_plain_payload(account, password);
        self.irc_send(client, &format!("AUTHENTICATE {payload}"))?;
        let l = self.expect(client, from, budget, is_sasl_end)?;
        Ok(if l.command == "903" {
            SaslOutcome::Success
        } else {
            SaslOutcome::Failure
        })
    }
}

/// The `Network` trait over the seeded simulator; all time is virtual.
pub struct SimBackend {
    seed: u64,
    started: Option<Started>,
}

impl SimBackend {
    pub fn new(seed: u64) -> Self {
        Self {
            seed,
            started: None,
        }
    }

    pub fn seed(&self) -> u64 {
        self.seed
    }

    /// The underlying world, once started (for sim-only assertions such as `trace_hash`).
    pub fn world(&self) -> Option<&World> {
        self.started.as_ref().map(|s| &s.world)
    }

    fn started(&mut self) -> anyhow::Result<&mut Started> {
        self.started
            .as_mut()
            .context("sim backend not started; call start first")
    }

    /// The started state, after checking `node` is a member.
    fn member(&mut self, node: &str) -> anyhow::Result<&mut Started> {
        let s = self.started()?;
        ensure!(s.configs.contains_key(node), "unknown node {node:?}");
        Ok(s)
    }

    fn do_start(
        &mut self,
        topology: &Topology,
        overrides: BTreeMap<String, NodeOverrides>,
    ) -> anyhow::Result<()> {
        ensure!(self.started.is_none(), "sim backend already started");
        let mut topology = with_overrides(topology, &overrides)?;
        let secret = sim_admin_secret(self.seed);
        topology.set_admin_key(Some(ircu3_core::netconfig::public_key(&secret)));
        let configs = node_configs(&topology)?;
        let specs = configs
            .iter()
            .map(|(name, config)| SimNodeSpec {
                name: name.clone(),
                config: config.clone(),
            })
            .collect();
        let (oper, oper_password) = crate::topology::TEST_OPER;
        let options = ircu3_sim::WorldOptions {
            resume: topology.resume().map(|r| r.config()).unwrap_or_default(),
            // The `[[oper]]` block every Docker node.toml gets (the sim compares the password verbatim).
            opers: vec![ircu3_irc::oper::OperBlock {
                name: oper.to_string(),
                password_hash: oper_password.to_string(),
                hosts: vec!["*@*".to_string()],
                class: crate::topology::TEST_OPER_CLASS.to_string(),
                scope: None,
                cert_sha256: Vec::new(),
            }],
            // As every Docker node.toml (`config_opercmds = true`).
            config_opercmds: true,
            ..ircu3_sim::WorldOptions::default()
        };
        // The sim connects the pairs of the rendered `[[peer]]` lists (`Topology::dial_pairs`), as ircd dials them.
        let mut world = World::with_options(self.seed, specs, topology.dial_pairs(), options);
        // Spares are not part of the initial network: down until restarted.
        for spare in topology.spares() {
            world.kill(&spare);
        }
        let fingerprints = zero_certs(&topology)
            .into_iter()
            .map(|(name, c)| (name, c.sha256_hex))
            .collect();
        let admin = NetworkAdmin::new(secret, topology.clone(), fingerprints);
        self.started = Some(Started {
            world,
            topology,
            configs,
            paused: BTreeSet::new(),
            irc: BTreeMap::new(),
            next_client: 1,
            admin,
            next_propose: PROPOSE_REQUEST_BASE,
            upgrades: BTreeMap::new(),
            next_upgrade: 1,
        });
        Ok(())
    }

    fn do_propose(&mut self, node: &str, signed: SignedNetConfig) -> anyhow::Result<InjectResult> {
        let s = self.member(node)?;
        if !s.world.is_alive(node) {
            return Ok(InjectResult::Refused {
                reason: REFUSED_DOWN.into(),
            });
        }
        if s.paused.contains(node) {
            return Ok(InjectResult::Refused {
                reason: REFUSED_PAUSED.into(),
            });
        }
        let signature = signed.signature_bytes()?;
        let request = RequestId(s.next_propose);
        s.next_propose += 1;
        let input = Input::ProposeNetworkConfig {
            request,
            config: signed.config,
            signature,
            expect_head: None,
        };
        s.world.input(node, input)?;
        Ok(s.await_outcome(node, request))
    }

    fn do_irc_connect(&mut self, node: &str, opts: IrcConnectOpts) -> anyhow::Result<ClientId> {
        let s = self.member(node)?;
        let conn = s
            .world
            .client_open_with(node, opts.from_ip.as_deref(), opts.tls);
        let id = ClientId(s.next_client);
        s.next_client += 1;
        s.irc.insert(
            id,
            SimIrc {
                conn,
                model: ClientModel::new(&opts.nick),
                lines: Vec::new(),
                drained: 0,
            },
        );
        if let Err(e) = s.register(id, &opts) {
            s.world.client_close(conn);
            s.irc.remove(&id);
            return Err(e.context(format!(
                "{node}: no IRC registration as {} within {:?}",
                opts.nick, opts.timeout
            )));
        }
        Ok(id)
    }

    fn do_irc_lines(&mut self, client: ClientId) -> anyhow::Result<Vec<String>> {
        let s = self.started()?;
        s.pump();
        let c = s.irc(client)?;
        let out = c.lines[c.drained..].to_vec();
        c.drained = c.lines.len();
        Ok(out)
    }

    fn do_irc_model(&mut self, client: ClientId) -> anyhow::Result<ComparableView> {
        let s = self.started()?;
        s.pump();
        Ok(s.irc(client)?.model.comparable())
    }

    fn do_irc_close(&mut self, client: ClientId) -> anyhow::Result<()> {
        let s = self.started()?;
        let c = s
            .irc
            .remove(&client)
            .with_context(|| format!("unknown IRC client {client:?}"))?;
        s.world.client_close(c.conn);
        Ok(())
    }

    fn do_inject(&mut self, node: &str, op: InjectOp) -> anyhow::Result<InjectResult> {
        let s = self.member(node)?;
        if !s.world.is_alive(node) {
            return Ok(InjectResult::Refused {
                reason: REFUSED_DOWN.into(),
            });
        }
        if s.paused.contains(node) {
            return Ok(InjectResult::Refused {
                reason: REFUSED_PAUSED.into(),
            });
        }
        let request = s.world.inject(node, op)?;
        Ok(s.await_outcome(node, request))
    }

    fn do_state(&mut self, node: &str) -> anyhow::Result<NodeState> {
        let s = self.member(node)?;
        ensure!(!s.paused.contains(node), "{node} is paused");
        s.world
            .snapshot(node)
            .with_context(|| format!("{node} is down"))
    }

    fn do_audit(&mut self, node: &str, since: u64) -> anyhow::Result<AuditPage> {
        let s = self.member(node)?;
        ensure!(!s.paused.contains(node), "{node} is paused");
        s.world
            .audit(node, since)
            .with_context(|| format!("{node} is down"))
    }

    fn do_kill(&mut self, node: &str) -> anyhow::Result<()> {
        let s = self.member(node)?;
        if s.world.is_alive(node) {
            s.world.kill(node);
        }
        s.paused.remove(node);
        Ok(())
    }

    fn do_restart(&mut self, node: &str, overrides: NodeOverrides) -> anyhow::Result<()> {
        let s = self.member(node)?;
        s.topology.set_overrides(node, overrides)?;
        let config = node_config_for(&s.topology, node, &overrides);
        s.configs.insert(node.to_string(), config.clone());
        s.world.restart(node, config);
        s.paused.remove(node);
        Ok(())
    }

    fn do_pause(&mut self, node: &str) -> anyhow::Result<()> {
        let s = self.member(node)?;
        if s.world.is_alive(node) && s.paused.insert(node.to_string()) {
            s.world.pause(node);
        }
        Ok(())
    }

    fn do_resume(&mut self, node: &str) -> anyhow::Result<()> {
        let s = self.member(node)?;
        if s.paused.remove(node) {
            s.world.resume(node);
        }
        Ok(())
    }

    fn do_partition(&mut self, groups: Vec<Vec<String>>) -> anyhow::Result<()> {
        let s = self.started()?;
        let members: Vec<String> = s.configs.keys().cloned().collect();
        let groups = complete_groups(&members, groups)?;
        s.world.partition(&groups);
        Ok(())
    }

    /// Upgrades `node` at once (see the module docs): `World::handover_with` on the node's config with
    /// `opts.overrides`, or the emulated outcome of `opts.fault`.
    fn do_upgrade_start(&mut self, node: &str, opts: UpgradeOpts) -> anyhow::Result<UpgradeTicket> {
        let s = self.member(node)?;
        ensure!(s.world.is_alive(node), "{node} is down");
        ensure!(!s.paused.contains(node), "{node} is paused");
        let fault = opts.fault.as_deref();
        ensure!(
            fault.is_none_or(|f| {
                ROLLBACK_FAULTS.contains(&f) || f == TAKEOVER_FAULT || f == CRASH_FAULT
            }),
            "unknown upgrade fault {fault:?}"
        );
        let id = format!("sim-{}", s.next_upgrade);
        s.next_upgrade += 1;
        let outcome = match fault {
            Some(f) if ROLLBACK_FAULTS.contains(&f) => UpgradeOutcome::Failed {
                phase: Some(f.to_string()),
                error: Some(format!(
                    "fault {f}: rolled back (emulated by the sim backend)"
                )),
            },
            Some(f) if f == CRASH_FAULT => {
                s.world.kill(node);
                UpgradeOutcome::Gone {
                    detail: format!("fault {f}: both processes gone (emulated by the sim backend)"),
                }
            }
            // No fault, or the successor taking over without `Commit`: the same handover here.
            _ => {
                let overrides = opts.overrides.unwrap_or_else(|| s.topology.overrides(node));
                let config = node_config_for(&s.topology, node, &overrides);
                match s
                    .world
                    .handover_with(node, config.clone(), opts.allow_rules_downgrade)
                {
                    Ok(_) => {
                        s.topology.set_overrides(node, overrides)?;
                        s.configs.insert(node.to_string(), config);
                        UpgradeOutcome::Succeeded
                    }
                    Err(e) => UpgradeOutcome::Failed {
                        phase: Some("compat".to_string()),
                        error: Some(e.to_string()),
                    },
                }
            }
        };
        let report = UpgradeReport {
            node: node.to_string(),
            id: id.clone(),
            outcome,
            freeze_ms: None,
            build_before: None,
            build_after: None,
            pid_before: None,
            pid_after: None,
            elapsed_ms: 0,
        };
        s.upgrades.insert(id.clone(), report);
        Ok(UpgradeTicket {
            node: node.to_string(),
            id,
        })
    }

    fn do_upgrade_poll(&mut self, ticket: &UpgradeTicket) -> anyhow::Result<UpgradeProgress> {
        let s = self.started()?;
        s.upgrades
            .get(&ticket.id)
            .cloned()
            .map(UpgradeProgress::Done)
            .with_context(|| format!("unknown upgrade {:?}", ticket.id))
    }

    /// Live (alive, not paused) nodes with their snapshots, sorted by name, and the server ids
    /// of killed nodes.
    fn live_states(s: &Started) -> (Vec<(String, NodeState)>, BTreeSet<ServerId>) {
        let mut live = Vec::new();
        let mut killed = BTreeSet::new();
        for (name, cfg) in &s.configs {
            match s.world.snapshot(name) {
                None => {
                    killed.insert(cfg.server_id);
                }
                Some(_) if s.paused.contains(name) => {}
                Some(snap) => live.push((name.clone(), snap)),
            }
        }
        (live, killed)
    }

    fn statuses(s: &Started) -> Vec<(String, NodeStatus)> {
        s.configs
            .keys()
            .map(|name| {
                let status = match s.world.snapshot(name) {
                    None => NodeStatus::Killed,
                    Some(_) if s.paused.contains(name) => NodeStatus::Paused,
                    Some(snap) => NodeStatus::Up(Box::new(snap)),
                };
                (name.clone(), status)
            })
            .collect()
    }

    fn do_wait_converged(&mut self, timeout: Duration) -> anyhow::Result<ConvergedReport> {
        let seed = self.seed;
        let s = self.started()?;
        let timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
        let mut tracker = ConvergeTracker::new(converge_gap_ms(&s.configs));
        let mut elapsed = 0;
        let mut last_reason;
        loop {
            let (live, killed) = Self::live_states(s);
            let poll = converged_view(&live, &killed);
            last_reason = poll.as_ref().err().cloned();
            if tracker.observe(elapsed, poll.clone())
                && let Ok(agreement) = poll
            {
                return Ok(converged_report(elapsed, agreement, live));
            }
            if elapsed >= timeout_ms {
                break;
            }
            let step = SIM_POLL_MS.min(timeout_ms - elapsed);
            s.advance(step);
            elapsed += step;
        }
        bail!(
            "sim seed={}: not converged after {timeout_ms} virtual ms ({})\n{}",
            seed,
            last_reason.unwrap_or_else(|| "agreement not yet stable".into()),
            describe_nodes(&Self::statuses(s))
        )
    }
}

fn ready<'a, T: Send + 'a>(r: anyhow::Result<T>) -> BoxFuture<'a, anyhow::Result<T>> {
    futures::future::ready(r).boxed()
}

impl Network for SimBackend {
    fn label(&self) -> String {
        format!("sim seed={}", self.seed)
    }

    fn nodes(&self) -> Vec<String> {
        self.started
            .as_ref()
            .map(|s| s.configs.keys().cloned().collect())
            .unwrap_or_default()
    }

    fn start<'a>(
        &'a mut self,
        topology: &'a Topology,
        overrides: BTreeMap<String, NodeOverrides>,
    ) -> BoxFuture<'a, anyhow::Result<()>> {
        ready(self.do_start(topology, overrides))
    }

    fn partition(&mut self, groups: Vec<Vec<String>>) -> BoxFuture<'_, anyhow::Result<()>> {
        ready(self.do_partition(groups))
    }

    fn heal(&mut self) -> BoxFuture<'_, anyhow::Result<()>> {
        ready(self.started().map(|s| s.world.heal()))
    }

    fn delay<'a>(&'a mut self, node: &'a str, ms: u64) -> BoxFuture<'a, anyhow::Result<()>> {
        ready(self.member(node).map(|s| s.world.set_delay(node, ms)))
    }

    fn kill<'a>(&'a mut self, node: &'a str) -> BoxFuture<'a, anyhow::Result<()>> {
        ready(self.do_kill(node))
    }

    fn restart<'a>(
        &'a mut self,
        node: &'a str,
        overrides: NodeOverrides,
    ) -> BoxFuture<'a, anyhow::Result<()>> {
        ready(self.do_restart(node, overrides))
    }

    fn pause<'a>(&'a mut self, node: &'a str) -> BoxFuture<'a, anyhow::Result<()>> {
        ready(self.do_pause(node))
    }

    fn resume<'a>(&'a mut self, node: &'a str) -> BoxFuture<'a, anyhow::Result<()>> {
        ready(self.do_resume(node))
    }

    fn inject<'a>(
        &'a mut self,
        node: &'a str,
        op: InjectOp,
    ) -> BoxFuture<'a, anyhow::Result<InjectResult>> {
        ready(self.do_inject(node, op))
    }

    fn state<'a>(&'a mut self, node: &'a str) -> BoxFuture<'a, anyhow::Result<NodeState>> {
        ready(self.do_state(node))
    }

    fn audit<'a>(
        &'a mut self,
        node: &'a str,
        since: u64,
    ) -> BoxFuture<'a, anyhow::Result<AuditPage>> {
        ready(self.do_audit(node, since))
    }

    fn audit_all(&mut self) -> BoxFuture<'_, anyhow::Result<Vec<Event>>> {
        ready(self.started().map(|s| s.world.created_events().to_vec()))
    }

    fn set_clock_offset<'a>(
        &'a mut self,
        node: &'a str,
        ms: i64,
    ) -> BoxFuture<'a, anyhow::Result<()>> {
        ready(self.member(node).map(|s| s.world.set_skew(node, ms)))
    }

    fn sleep(&mut self, ms: u64) -> BoxFuture<'_, anyhow::Result<()>> {
        ready(self.started().map(|s| s.advance(ms)))
    }

    fn wait_converged(
        &mut self,
        timeout: Duration,
    ) -> BoxFuture<'_, anyhow::Result<ConvergedReport>> {
        ready(self.do_wait_converged(timeout))
    }

    fn teardown(&mut self) -> BoxFuture<'_, anyhow::Result<()>> {
        if let Some(s) = self.started.as_mut() {
            for (_, c) in std::mem::take(&mut s.irc) {
                s.world.client_close(c.conn);
            }
        }
        ready(Ok(()))
    }

    fn irc_connect<'a>(
        &'a mut self,
        node: &'a str,
        opts: IrcConnectOpts,
    ) -> BoxFuture<'a, anyhow::Result<ClientId>> {
        ready(self.do_irc_connect(node, opts))
    }

    fn irc_send<'a>(
        &'a mut self,
        client: ClientId,
        line: &'a str,
    ) -> BoxFuture<'a, anyhow::Result<()>> {
        ready(self.started().and_then(|s| s.irc_send(client, line)))
    }

    fn irc_lines(&mut self, client: ClientId) -> BoxFuture<'_, anyhow::Result<Vec<String>>> {
        ready(self.do_irc_lines(client))
    }

    fn irc_model(&mut self, client: ClientId) -> BoxFuture<'_, anyhow::Result<ComparableView>> {
        ready(self.do_irc_model(client))
    }

    fn irc_close(&mut self, client: ClientId) -> BoxFuture<'_, anyhow::Result<()>> {
        ready(self.do_irc_close(client))
    }

    fn irc_closed(&mut self, client: ClientId) -> BoxFuture<'_, anyhow::Result<Option<String>>> {
        let r = self.started().and_then(|s| {
            let conn = s.irc(client)?.conn;
            Ok(s.world.client_closed(conn).map(str::to_string))
        });
        ready(r)
    }

    fn upgrade_start<'a>(
        &'a mut self,
        node: &'a str,
        opts: UpgradeOpts,
    ) -> BoxFuture<'a, anyhow::Result<UpgradeTicket>> {
        ready(self.do_upgrade_start(node, opts))
    }

    fn upgrade_poll<'a>(
        &'a mut self,
        ticket: &'a UpgradeTicket,
    ) -> BoxFuture<'a, anyhow::Result<UpgradeProgress>> {
        ready(self.do_upgrade_poll(ticket))
    }

    fn network_admin(&self) -> anyhow::Result<NetworkAdmin> {
        self.started
            .as_ref()
            .map(|s| s.admin.clone())
            .context("sim backend not started; call start first")
    }

    fn propose_network_config<'a>(
        &'a mut self,
        node: &'a str,
        signed: SignedNetConfig,
    ) -> BoxFuture<'a, anyhow::Result<InjectResult>> {
        ready(self.do_propose(node, signed))
    }
}

#[cfg(test)]
mod tests;
