//! Building blocks of the hot reload scenarios (`tests/upgrade.rs`, `docs/design/hot-reload.md`).
//!
//! - [`ChatLoad`]: three IRC clients per node (TLS 1.3, TLS 1.2, plaintext; the sim has no TLS, so all three are
//!   plaintext there) in one channel. Every [`ChatLoad::round`] each active client sends one sequence-numbered
//!   `PRIVMSG` (`<nick> <seq>`), and every received line is checked as it is drained: each sender's messages must
//!   arrive at every other client exactly once and in order, and no client may see `ERROR`, `KILL` or a `QUIT` (only
//!   the `QUIT`s of clients [`ChatLoad::drop_node`] expects to go), nor have its connection closed.
//! - [`MeshSnapshot`]: every node's incarnation and its established links' ids. Link ids are never reused in a
//!   node's life, so an unchanged snapshot means no restart and no link went down or up (the runtime's link up/down
//!   counters are not in `/state`; the ids say the same and exist on both backends).
//! - [`upgrade_while_chatting`]: an upgrade started while the load keeps chatting until it is done.
//! - [`FreezeStats`]: the distribution of the successors' `freeze_ms` (nearest-rank percentiles).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use ircu3_core::event::{Event, Payload};
use ircu3_core::ids::{Incarnation, ServerId};
use ircu3_harness::irc::line::parse;
use ircu3_harness::network::{UpgradeOpts, UpgradeProgress, UpgradeReport};
use ircu3_harness::{ClientId, IrcConnectOpts, Network, TlsVersion};

use crate::{Ctx, prefix_nick};

/// The channel the load chats in.
pub const CHANNEL: &str = "#load";
/// Backend time between two rounds of the load.
pub const ROUND_MS: u64 = 50;
/// Budget of one upgrade, from the request to its end.
pub const UPGRADE_TIMEOUT: Duration = Duration::from_secs(30);
/// Budget for every message to arrive once the load stops sending.
pub const SETTLE_TIMEOUT: Duration = Duration::from_secs(30);
/// Budget for every client to see every other one in the channel.
const JOIN_TIMEOUT: Duration = Duration::from_secs(30);

/// Number of upgrades of `upgrade_under_load`: `IRCU3_UPGRADES` if set, else 100 in a full run
/// (`IRCU3_TOPOLOGY=full`) and 10 in a quick one. Panics on a malformed value.
pub fn upgrade_count() -> usize {
    upgrade_count_from(
        std::env::var("IRCU3_UPGRADES").ok().as_deref(),
        crate::plan().topology,
    )
    .unwrap_or_else(|e| panic!("scenario configuration: {e:#}"))
}

/// [`upgrade_count`] from explicit values.
pub fn upgrade_count_from(value: Option<&str>, kind: crate::TopologyKind) -> anyhow::Result<usize> {
    match value.map(str::trim) {
        None | Some("") => Ok(match kind {
            crate::TopologyKind::Full => 100,
            crate::TopologyKind::Quick | crate::TopologyKind::Gateway => 10,
        }),
        Some(s) => s
            .parse()
            .with_context(|| format!("IRCU3_UPGRADES={s:?} is not a count")),
    }
}

/// Whether the backend cannot run upgrades (Docker host without kTLS, image without `ircd-next`): prints why
/// and returns `true`, so the scenario passes as skipped.
pub async fn skip_without_upgrades(ctx: &mut Ctx, scenario: &str) -> bool {
    match ctx.net.upgrade_preflight().await {
        Some(reason) => {
            eprintln!(
                "SKIP scenario={scenario} {}: upgrades cannot run here: {reason}",
                ctx.net.label()
            );
            true
        }
        None => false,
    }
}

/// One client of the load.
#[derive(Debug, Clone)]
pub struct Chatter {
    pub id: ClientId,
    pub nick: String,
    pub node: String,
    /// Messages sent so far (the next one has this sequence number + 1).
    pub sent: u64,
    /// Still part of the load (see [`ChatLoad::drop_node`]).
    pub active: bool,
}

/// Sequence-numbered chat between clients on every node (see the module docs).
#[derive(Debug, Default)]
pub struct ChatLoad {
    pub clients: Vec<Chatter>,
    /// Per receiver (index into `clients`): the last sequence number received from each sender nick.
    seen: Vec<BTreeMap<String, u64>>,
    /// Per receiver: the `QUIT`s of departed clients it saw.
    quits: Vec<BTreeSet<String>>,
    /// Nicks of clients whose departure is expected.
    departed: BTreeSet<String>,
    /// Everything that broke the rules, in the order found.
    pub violations: Vec<String>,
    /// Messages received in total.
    pub delivered: u64,
}

/// The client kinds per node: nick suffix and TLS version (`None`: plaintext).
const KINDS: [(&str, Option<TlsVersion>); 3] = [
    ("t3", Some(TlsVersion::Tls13)),
    ("t2", Some(TlsVersion::Tls12)),
    ("p", None),
];

impl ChatLoad {
    /// Connects three clients to each of `nodes`, joins them to [`CHANNEL`] and waits until every client
    /// sees all of them there.
    pub async fn connect(net: &mut dyn Network, nodes: &[String]) -> anyhow::Result<ChatLoad> {
        let mut load = ChatLoad::default();
        for node in nodes {
            for (suffix, tls) in KINDS {
                let nick = format!("{node}{suffix}");
                let mut opts = IrcConnectOpts::new(&nick);
                if let Some(v) = tls {
                    opts = opts.tls(v);
                }
                let id = net
                    .irc_connect(node, opts)
                    .await
                    .with_context(|| format!("connecting {nick} to {node}"))?;
                net.irc_send(id, &format!("JOIN {CHANNEL}")).await?;
                load.clients.push(Chatter {
                    id,
                    nick,
                    node: node.clone(),
                    sent: 0,
                    active: true,
                });
                load.seen.push(BTreeMap::new());
                load.quits.push(BTreeSet::new());
            }
        }
        load.wait_joined(net).await?;
        // The join bursts are not part of the load.
        for c in &load.clients {
            net.irc_lines(c.id).await?;
        }
        Ok(load)
    }

    async fn wait_joined(&self, net: &mut dyn Network) -> anyhow::Result<()> {
        let want: BTreeSet<String> = self.clients.iter().map(|c| c.nick.clone()).collect();
        let budget = u64::try_from(JOIN_TIMEOUT.as_millis()).unwrap_or(u64::MAX);
        let mut waited = 0;
        loop {
            let mut missing = Vec::new();
            for c in &self.clients {
                let view = net.irc_model(c.id).await?;
                let members: BTreeSet<String> = view
                    .channels
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case(CHANNEL))
                    .map(|(_, ch)| ch.members.keys().cloned().collect())
                    .unwrap_or_default();
                if members != want {
                    missing.push(format!("{} sees {}", c.nick, members.len()));
                }
            }
            if missing.is_empty() {
                return Ok(());
            }
            ensure!(
                waited < budget,
                "not every client sees all {} in {CHANNEL} after {JOIN_TIMEOUT:?}: {}",
                want.len(),
                missing.join(", ")
            );
            net.sleep(100).await?;
            waited += 100;
        }
    }

    /// Every active client sends its next message, then everything received is drained and checked.
    pub async fn round(&mut self, net: &mut dyn Network) -> anyhow::Result<()> {
        for c in self.clients.iter_mut().filter(|c| c.active) {
            let seq = c.sent + 1;
            match net
                .irc_send(c.id, &format!("PRIVMSG {CHANNEL} :{} {seq}", c.nick))
                .await
            {
                Ok(()) => c.sent = seq,
                Err(e) => self
                    .violations
                    .push(format!("{} could not send #{seq}: {e:#}", c.nick)),
            }
        }
        self.drain(net).await
    }

    /// Reads and checks what every active client received since the last drain.
    pub async fn drain(&mut self, net: &mut dyn Network) -> anyhow::Result<()> {
        for i in 0..self.clients.len() {
            if !self.clients[i].active {
                continue;
            }
            let id = self.clients[i].id;
            for raw in net.irc_lines(id).await? {
                self.check_line(i, &raw);
            }
            if let Some(reason) = net.irc_closed(id).await? {
                let nick = self.clients[i].nick.clone();
                self.violations
                    .push(format!("{nick} disconnected: {reason}"));
                self.clients[i].active = false;
            }
        }
        Ok(())
    }

    fn check_line(&mut self, receiver: usize, raw: &str) {
        let me = self.clients[receiver].nick.clone();
        let Ok(line) = parse(raw.as_bytes()) else {
            return;
        };
        let from = prefix_nick(&line).map(str::to_string);
        match line.command.as_str() {
            "PRIVMSG"
                if line
                    .params
                    .first()
                    .is_some_and(|t| t.eq_ignore_ascii_case(CHANNEL)) =>
            {
                let Some(sender) = from else {
                    self.violations
                        .push(format!("{me}: PRIVMSG without a nick prefix: {raw}"));
                    return;
                };
                let text = line.params.get(1).map_or("", String::as_str);
                let parsed = text
                    .split_once(' ')
                    .filter(|(n, _)| *n == sender)
                    .and_then(|(_, s)| s.parse::<u64>().ok());
                let Some(seq) = parsed else {
                    self.violations
                        .push(format!("{me}: unexpected message from {sender}: {raw}"));
                    return;
                };
                let last = self.seen[receiver].entry(sender.clone()).or_insert(0);
                if seq != *last + 1 {
                    let what = if seq <= *last {
                        "again or late"
                    } else {
                        "early"
                    };
                    self.violations.push(format!(
                        "{me}: {sender} #{seq} arrived {what} (last was #{last})"
                    ));
                }
                *last = (*last).max(seq);
                self.delivered += 1;
            }
            "QUIT" if from.as_ref().is_some_and(|n| self.departed.contains(n)) => {
                if let Some(n) = from {
                    self.quits[receiver].insert(n);
                }
            }
            "ERROR" | "KILL" | "QUIT" => {
                self.violations.push(format!("{me} received {raw}"));
            }
            _ => {}
        }
    }

    /// Rounds for `ms` of backend time, [`ROUND_MS`] apart.
    pub async fn chat_for(&mut self, net: &mut dyn Network, ms: u64) -> anyhow::Result<()> {
        let mut waited = 0;
        while waited < ms {
            self.round(net).await?;
            net.sleep(ROUND_MS).await?;
            waited += ROUND_MS;
        }
        Ok(())
    }

    /// Stops sending and waits until every active client has every message of every other active client.
    pub async fn settle(&mut self, net: &mut dyn Network) -> anyhow::Result<()> {
        let budget = u64::try_from(SETTLE_TIMEOUT.as_millis()).unwrap_or(u64::MAX);
        let mut waited = 0;
        loop {
            self.drain(net).await?;
            let missing = self.missing();
            if missing.is_empty() {
                return Ok(());
            }
            ensure!(
                waited < budget,
                "messages missing after {SETTLE_TIMEOUT:?}: {}",
                missing.join("; ")
            );
            net.sleep(ROUND_MS).await?;
            waited += ROUND_MS;
        }
    }

    /// `receiver: sender last/sent` for every active pair still short of messages.
    fn missing(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (r, rc) in self.clients.iter().enumerate().filter(|(_, c)| c.active) {
            for s in self
                .clients
                .iter()
                .filter(|s| s.active && s.nick != rc.nick)
            {
                let got = self.seen[r].get(&s.nick).copied().unwrap_or(0);
                if got < s.sent {
                    out.push(format!("{}: {} {got}/{}", rc.nick, s.nick, s.sent));
                }
            }
        }
        out
    }

    /// `Err` listing every violation found so far.
    pub fn check(&self) -> anyhow::Result<()> {
        if self.violations.is_empty() {
            return Ok(());
        }
        let shown: Vec<&str> = self
            .violations
            .iter()
            .take(20)
            .map(String::as_str)
            .collect();
        bail!(
            "{} load violation(s), first {}:\n{}",
            self.violations.len(),
            shown.len(),
            shown.join("\n")
        )
    }

    /// The clients of `node` leave the load (their server is going away): their connections may close and
    /// the others may see them `QUIT`. Returns their nicks.
    pub fn drop_node(&mut self, node: &str) -> Vec<String> {
        let mut gone = Vec::new();
        for c in self.clients.iter_mut().filter(|c| c.node == node) {
            c.active = false;
            self.departed.insert(c.nick.clone());
            gone.push(c.nick.clone());
        }
        gone
    }

    /// Waits until every active client saw each of `nicks` quit, draining as it goes.
    pub async fn wait_quits(
        &mut self,
        net: &mut dyn Network,
        nicks: &[String],
        timeout: Duration,
    ) -> anyhow::Result<()> {
        let budget = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
        let mut waited = 0;
        loop {
            self.drain(net).await?;
            let mut missing = Vec::new();
            for (i, c) in self.clients.iter().enumerate().filter(|(_, c)| c.active) {
                for n in nicks.iter().filter(|n| !self.quits[i].contains(*n)) {
                    missing.push(format!("{} has no QUIT of {n}", c.nick));
                }
            }
            if missing.is_empty() {
                return Ok(());
            }
            ensure!(
                waited < budget,
                "QUITs missing after {timeout:?}: {}",
                missing.join(", ")
            );
            net.sleep(ROUND_MS).await?;
            waited += ROUND_MS;
        }
    }
}

/// Starts upgrading `node` and keeps `load` chatting until the upgrade is done ([`UPGRADE_TIMEOUT`]).
pub async fn upgrade_while_chatting(
    net: &mut dyn Network,
    load: &mut ChatLoad,
    node: &str,
    opts: UpgradeOpts,
) -> anyhow::Result<UpgradeReport> {
    let ticket = net
        .upgrade_start(node, opts)
        .await
        .with_context(|| format!("starting an upgrade of {node}"))?;
    let budget = u64::try_from(UPGRADE_TIMEOUT.as_millis()).unwrap_or(u64::MAX);
    let mut waited = 0;
    loop {
        load.round(net).await?;
        if let UpgradeProgress::Done(report) = net.upgrade_poll(&ticket).await? {
            return Ok(report);
        }
        ensure!(
            waited < budget,
            "upgrade {} of {node} not done after {UPGRADE_TIMEOUT:?}",
            ticket.id
        );
        net.sleep(ROUND_MS).await?;
        waited += ROUND_MS;
    }
}

/// On backends that report them (Docker): the process and the build changed with a successful upgrade.
pub fn ensure_switched(report: &UpgradeReport) -> anyhow::Result<()> {
    if let (Some(before), Some(after)) = (report.pid_before, report.pid_after) {
        ensure!(
            before != after,
            "{}: pid {before} unchanged: {report:?}",
            report.node
        );
    }
    if let (Some(before), Some(after)) = (&report.build_before, &report.build_after) {
        ensure!(
            before != after,
            "{}: build {before:?} unchanged",
            report.node
        );
    }
    Ok(())
}

/// On backends that report them (Docker): the old process runs on with its build after a rollback.
pub fn ensure_kept(report: &UpgradeReport) -> anyhow::Result<()> {
    if let (Some(before), Some(after)) = (report.pid_before, report.pid_after) {
        ensure!(
            before == after,
            "{}: pid {before} -> {after}: {report:?}",
            report.node
        );
    }
    if let (Some(before), Some(after)) = (&report.build_before, &report.build_after) {
        ensure!(
            before == after,
            "{}: build {before:?} -> {after:?}",
            report.node
        );
    }
    Ok(())
}

/// Every node's incarnation and the `(peer, link id)` of its established links.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshSnapshot(pub BTreeMap<String, (Incarnation, BTreeSet<(ServerId, u64)>)>);

impl MeshSnapshot {
    pub async fn take(net: &mut dyn Network, nodes: &[String]) -> anyhow::Result<MeshSnapshot> {
        let mut out = BTreeMap::new();
        for node in nodes {
            let s = net.state(node).await?;
            let links = s
                .links
                .iter()
                .filter(|l| l.established)
                .map(|l| (l.peer, l.link.0))
                .collect();
            out.insert(node.clone(), (s.incarnation, links));
        }
        Ok(MeshSnapshot(out))
    }

    /// `Err` naming every node whose incarnation or links differ from `before`.
    pub fn ensure_same(&self, before: &MeshSnapshot) -> anyhow::Result<()> {
        let diffs: Vec<String> = before
            .0
            .iter()
            .filter(|(n, v)| self.0.get(*n) != Some(*v))
            .map(|(n, v)| format!("{n}: {v:?} -> {:?}", self.0.get(n)))
            .collect();
        ensure!(
            diffs.is_empty(),
            "incarnations or links changed: {}",
            diffs.join("; ")
        );
        Ok(())
    }
}

/// `Err` if any event is a `ServerRestarted` or a `Partition`.
pub fn ensure_no_restart_or_partition(events: &[Event]) -> anyhow::Result<()> {
    ensure_no_restart_or_partition_since(&[], events)
}

/// [`ensure_no_restart_or_partition`] for the events of `events` not already in `baseline` (the audit log taken
/// before the upgrades): a mesh can start as several branches that merge (a server that heard from no ready peer
/// in time starts on its own), and those events are not the upgrades' doing.
pub fn ensure_no_restart_or_partition_since(
    baseline: &[Event],
    events: &[Event],
) -> anyhow::Result<()> {
    let bad: Vec<String> = events
        .iter()
        .filter(|e| {
            !baseline
                .iter()
                .any(|b| b.origin == e.origin && b.seq == e.seq)
        })
        .filter(|e| {
            matches!(
                e.payload,
                Payload::ServerRestarted { .. } | Payload::Partition { .. }
            )
        })
        .map(|e| format!("{:?} seq {}: {:?}", e.origin, e.seq, e.payload))
        .collect();
    ensure!(
        bad.is_empty(),
        "{} ServerRestarted/Partition event(s): {}",
        bad.len(),
        bad.join("; ")
    );
    Ok(())
}

/// The distribution of freeze times, in ms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreezeStats {
    /// Ascending.
    pub sorted: Vec<u64>,
}

impl FreezeStats {
    pub fn new(mut samples: Vec<u64>) -> FreezeStats {
        samples.sort_unstable();
        FreezeStats { sorted: samples }
    }

    /// Nearest-rank `p`th percentile (`1..=100`); `None` without samples.
    pub fn percentile(&self, p: usize) -> Option<u64> {
        let rank = (p.clamp(1, 100) * self.sorted.len()).div_ceil(100);
        self.sorted.get(rank.checked_sub(1)?).copied()
    }

    pub fn max(&self) -> Option<u64> {
        self.sorted.last().copied()
    }

    /// `n=… min=… p50=… p90=… p99=… max=…` (or `n=0`).
    pub fn summary(&self) -> String {
        let (Some(min), Some(max)) = (self.sorted.first(), self.max()) else {
            return "n=0".to_string();
        };
        let p = |q| self.percentile(q).unwrap_or(0);
        format!(
            "n={} min={min} p50={} p90={} p99={} max={max} (ms)",
            self.sorted.len(),
            p(50),
            p(90),
            p(99)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TopologyKind;

    #[test]
    fn upgrade_count_defaults_by_topology_and_reads_the_variable() {
        assert_eq!(upgrade_count_from(None, TopologyKind::Full).ok(), Some(100));
        assert_eq!(
            upgrade_count_from(Some(""), TopologyKind::Quick).ok(),
            Some(10)
        );
        assert_eq!(
            upgrade_count_from(Some(" 7 "), TopologyKind::Full).ok(),
            Some(7)
        );
        assert!(upgrade_count_from(Some("x"), TopologyKind::Quick).is_err());
    }

    #[test]
    fn freeze_percentiles_are_nearest_rank() {
        let s = FreezeStats::new((1..=100).rev().collect());
        assert_eq!(s.percentile(50), Some(50));
        assert_eq!(s.percentile(99), Some(99));
        assert_eq!(s.percentile(100), Some(100));
        assert_eq!(s.max(), Some(100));
        let few = FreezeStats::new(vec![9, 3, 5]);
        assert_eq!(few.percentile(50), Some(5));
        assert_eq!(few.percentile(99), Some(9));
        assert_eq!(few.summary(), "n=3 min=3 p50=5 p90=9 p99=9 max=9 (ms)");
        assert_eq!(FreezeStats::new(vec![]).percentile(50), None);
        assert_eq!(FreezeStats::new(vec![]).summary(), "n=0");
    }

    fn load(nicks: &[&str]) -> ChatLoad {
        let mut l = ChatLoad::default();
        for (i, n) in nicks.iter().enumerate() {
            l.clients.push(Chatter {
                id: ClientId(i as u64),
                nick: (*n).to_string(),
                node: format!("node{}", i / 2),
                sent: 0,
                active: true,
            });
            l.seen.push(BTreeMap::new());
            l.quits.push(BTreeSet::new());
        }
        l
    }

    #[test]
    fn lines_are_checked_for_order_duplicates_and_departures() {
        let mut l = load(&["a", "b", "c"]);
        l.clients[1].sent = 2;
        l.check_line(0, ":b!b@h PRIVMSG #load :b 1");
        l.check_line(0, ":b!b@h PRIVMSG #LOAD :b 2");
        assert!(l.violations.is_empty(), "{:?}", l.violations);
        assert_eq!(l.delivered, 2);
        assert!(l.missing().contains(&"c: b 0/2".to_string()));
        l.check_line(0, ":b!b@h PRIVMSG #load :b 2");
        l.check_line(0, ":b!b@h PRIVMSG #load :b 4");
        l.check_line(0, ":b!b@h PRIVMSG #load :c 5");
        assert_eq!(l.violations.len(), 3, "{:?}", l.violations);
        assert!(l.violations[0].contains("again or late"));
        assert!(l.violations[1].contains("early"));
        assert!(l.violations[2].contains("unexpected"));
        // Unrelated lines are ignored; ERROR and QUITs are not.
        l.violations.clear();
        l.check_line(0, ":srv NOTICE a :hello");
        l.check_line(0, "PING :x");
        assert!(l.violations.is_empty());
        l.check_line(0, "ERROR :Closing Link");
        l.check_line(0, ":c!c@h QUIT :bye");
        assert_eq!(l.violations.len(), 2, "{:?}", l.violations);
        // A departed client's QUIT is expected.
        l.violations.clear();
        assert_eq!(l.drop_node("node1"), vec!["c".to_string()]);
        l.check_line(0, ":c!c@h QUIT :*.net *.split");
        assert!(l.violations.is_empty(), "{:?}", l.violations);
        assert!(l.quits[0].contains("c"));
    }

    #[test]
    fn mesh_snapshots_and_audit_checks() {
        let a = MeshSnapshot(BTreeMap::from([(
            "hub1".to_string(),
            (Incarnation(1), BTreeSet::from([(ServerId(2), 3)])),
        )]));
        assert!(a.ensure_same(&a.clone()).is_ok());
        let mut b = a.clone();
        b.0.get_mut("hub1").expect("hub1").1 = BTreeSet::from([(ServerId(2), 4)]);
        let err = b.ensure_same(&a).expect_err("link changed");
        assert!(err.to_string().contains("hub1"), "{err}");
        assert!(ensure_no_restart_or_partition(&[]).is_ok());
    }
}
