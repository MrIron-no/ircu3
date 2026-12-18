//! The async `Network` trait shared by the simulator and Docker backends.
//!
//! Methods return `BoxFuture` so the trait stays dyn-compatible (`Box<dyn Network>`); `async fn`
//! in traits is not.

use std::collections::BTreeMap;
use std::time::Duration;

use futures::FutureExt;
use futures::future::BoxFuture;
use ircu3_core::event::Event;
use ircu3_core::ids::OriginId;
use ircu3_irc::client_model::ComparableView;
pub use ircu3_node::io::{AuditPage, InjectOp, NodeSnapshot};

use crate::irc_client::{ClientId, IrcConnectOpts};
use crate::netconfig::{NetworkAdmin, SignedNetConfig};
use crate::topology::{NodeOverrides, Topology};

/// Exactly the `/state` JSON.
pub type NodeState = NodeSnapshot;

/// Result of `Network::inject`, mirroring the admin `/inject` status codes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InjectResult {
    /// HTTP 200.
    Confirmed { origin: OriginId, seq: u64 },
    /// HTTP 202 (ack timeout).
    Unconfirmed { origin: OriginId, seq: u64 },
    /// HTTP 503.
    Refused { reason: String },
}

impl InjectResult {
    /// `(origin, seq)` of the created event, if one was created.
    pub fn id(&self) -> Option<(OriginId, u64)> {
        match self {
            InjectResult::Confirmed { origin, seq } | InjectResult::Unconfirmed { origin, seq } => {
                Some((*origin, *seq))
            }
            InjectResult::Refused { .. } => None,
        }
    }

    pub fn is_confirmed(&self) -> bool {
        matches!(self, InjectResult::Confirmed { .. })
    }
}

/// Options of [`Network::upgrade_start`] (a hot reload, `docs/design/hot-reload.md`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UpgradeOpts {
    /// Overrides the successor loads (Docker: rendered into `node.toml` before the request; sim: the node
    /// config the server is restored on). Kept for later restarts once the upgrade succeeded. `None` keeps the
    /// node's.
    pub overrides: Option<NodeOverrides>,
    /// `POST /upgrade` `allow_rules_downgrade`: accept a successor advertising lower rules than the running
    /// process (never below the active rules).
    pub allow_rules_downgrade: bool,
    /// Test-control fault hook of the successor (`IRCU3_HANDOVER_FAULT`): `crash_after_hello`,
    /// `crash_mid_fds`, `hang_before_ready`, `corrupt_blob`, `decline`, `crash_after_commit`,
    /// `kill_old_after_ready`.
    pub fault: Option<String>,
}

/// Fault hooks after which the old process rolls back and runs on.
pub const ROLLBACK_FAULTS: [&str; 5] = [
    "crash_after_hello",
    "crash_mid_fds",
    "hang_before_ready",
    "corrupt_blob",
    "decline",
];
/// Fault hook after which the successor takes over without the old process's `Commit`.
pub const TAKEOVER_FAULT: &str = "kill_old_after_ready";
/// Fault hook after which both processes are gone (an ordinary crash).
pub const CRASH_FAULT: &str = "crash_after_commit";

/// How an upgrade ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpgradeOutcome {
    /// The successor serves.
    Succeeded,
    /// Rolled back: the old process runs on. `phase` and `error` as `GET /upgrade/status` reports them.
    Failed {
        phase: Option<String>,
        error: Option<String>,
    },
    /// No process is left (`crash_after_commit`): the node is down, as after `kill`.
    Gone { detail: String },
}

/// A finished upgrade.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeReport {
    pub node: String,
    pub id: String,
    pub outcome: UpgradeOutcome,
    /// How long clients and links were frozen (`last_upgrade.freeze_ms` of the successor); `None` where it is
    /// not measured (the sim hands over between two steps) or the upgrade did not succeed.
    pub freeze_ms: Option<u64>,
    /// `build` and `pid` of `GET /upgrade/status` before and after (Docker only).
    pub build_before: Option<String>,
    pub build_after: Option<String>,
    pub pid_before: Option<u32>,
    pub pid_after: Option<u32>,
    /// Backend time from the request to the observed end.
    pub elapsed_ms: u64,
}

/// A started upgrade, for [`Network::upgrade_poll`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeTicket {
    pub node: String,
    pub id: String,
}

/// [`Network::upgrade_poll`]'s answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpgradeProgress {
    Running,
    Done(UpgradeReport),
}

/// Poll interval of the provided [`Network::upgrade`] (backend time).
pub const UPGRADE_POLL_MS: u64 = 50;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConvergedReport {
    /// Virtual ms (sim) or wall ms (docker).
    pub elapsed_ms: u64,
    pub state_hash: String,
    /// Live nodes included, sorted.
    pub nodes: Vec<String>,
    pub seq_vector: BTreeMap<OriginId, u64>,
    /// For `Oracle::check`.
    pub states: Vec<(String, NodeState)>,
}

/// A test network: the sim backend and the Docker backend implement it identically.
/// `Err` is only for infrastructure failure or an unknown node.
pub trait Network: Send {
    /// "sim seed=42" | "docker run=`<id>`".
    fn label(&self) -> String;

    /// All topology members, sorted.
    fn nodes(&self) -> Vec<String>;

    fn start<'a>(
        &'a mut self,
        topology: &'a Topology,
        overrides: BTreeMap<String, NodeOverrides>,
    ) -> BoxFuture<'a, anyhow::Result<()>>;

    /// Every node not listed forms one extra group. Replaces any previous partition.
    fn partition(&mut self, groups: Vec<Vec<String>>) -> BoxFuture<'_, anyhow::Result<()>>;

    /// Partitions only; delays unchanged.
    fn heal(&mut self) -> BoxFuture<'_, anyhow::Result<()>>;

    /// Extra latency on every link of `node`; 0 clears.
    fn delay<'a>(&'a mut self, node: &'a str, ms: u64) -> BoxFuture<'a, anyhow::Result<()>>;

    fn kill<'a>(&'a mut self, node: &'a str) -> BoxFuture<'a, anyhow::Result<()>>;

    /// New incarnation `max(now_ms, old + 1)`.
    fn restart<'a>(
        &'a mut self,
        node: &'a str,
        overrides: NodeOverrides,
    ) -> BoxFuture<'a, anyhow::Result<()>>;

    fn pause<'a>(&'a mut self, node: &'a str) -> BoxFuture<'a, anyhow::Result<()>>;

    fn resume<'a>(&'a mut self, node: &'a str) -> BoxFuture<'a, anyhow::Result<()>>;

    /// A non-ready node yields `Ok(InjectResult::Refused)`, not `Err`.
    fn inject<'a>(
        &'a mut self,
        node: &'a str,
        op: InjectOp,
    ) -> BoxFuture<'a, anyhow::Result<InjectResult>>;

    /// `Err` for a killed or paused node: a frozen process cannot answer (the sim mirrors
    /// this even though it could snapshot a paused node). The same holds for `audit`.
    fn state<'a>(&'a mut self, node: &'a str) -> BoxFuture<'a, anyhow::Result<NodeState>>;

    fn audit<'a>(
        &'a mut self,
        node: &'a str,
        since: u64,
    ) -> BoxFuture<'a, anyhow::Result<AuditPage>>;

    /// Every event created by any node/incarnation since start, including killed ones (oracle input).
    fn audit_all(&mut self) -> BoxFuture<'_, anyhow::Result<Vec<Event>>>;

    fn set_clock_offset<'a>(
        &'a mut self,
        node: &'a str,
        ms: i64,
    ) -> BoxFuture<'a, anyhow::Result<()>>;

    /// Virtual (sim) or real (docker).
    fn sleep(&mut self, ms: u64) -> BoxFuture<'_, anyhow::Result<()>>;

    fn wait_converged(
        &mut self,
        timeout: Duration,
    ) -> BoxFuture<'_, anyhow::Result<ConvergedReport>>;

    fn teardown(&mut self) -> BoxFuture<'_, anyhow::Result<()>>;

    /// Waits until `node`'s `/state` says `ready` (a restarted node joins before it accepts
    /// injections). Polls `state` every `WAIT_READY_POLL_MS` of backend time
    /// (`sleep`: virtual in the sim, real in Docker). `Err` for an unknown node at once, and
    /// on timeout (a killed or paused node, or one that never finishes joining) with the last
    /// state error or phase. Shared by both backends.
    fn wait_ready<'a>(
        &'a mut self,
        node: &'a str,
        timeout: Duration,
    ) -> BoxFuture<'a, anyhow::Result<()>> {
        async move {
            anyhow::ensure!(
                self.nodes().iter().any(|n| n == node),
                "{}: unknown node {node}",
                self.label()
            );
            let limit = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
            let mut waited = 0u64;
            loop {
                let last = match self.state(node).await {
                    Ok(s) if s.ready => return Ok(()),
                    Ok(s) => format!("phase {:?}, halted {:?}", s.phase, s.halted),
                    Err(e) => format!("{e:#}"),
                };
                if waited >= limit {
                    anyhow::bail!(
                        "{}: {node} not ready after {timeout:?}: {last}",
                        self.label()
                    );
                }
                self.sleep(WAIT_READY_POLL_MS).await?;
                waited += WAIT_READY_POLL_MS;
            }
        }
        .boxed()
    }

    // IRC clients. Provided methods fail with [`irc_unsupported`] so a backend
    // without IRC support compiles unchanged; backends that host `irc::Server` override all five.

    /// Connects a client to `node`'s client listener and registers it (`opts`); returns once
    /// `001` arrived. Lines received while registering stay available to `irc_lines`.
    fn irc_connect<'a>(
        &'a mut self,
        node: &'a str,
        opts: IrcConnectOpts,
    ) -> BoxFuture<'a, anyhow::Result<ClientId>> {
        let _ = (node, opts);
        async move { Err(irc_unsupported(&self.label())) }.boxed()
    }

    /// Sends one raw line (no CR/LF) from `client`.
    fn irc_send<'a>(
        &'a mut self,
        client: ClientId,
        line: &'a str,
    ) -> BoxFuture<'a, anyhow::Result<()>> {
        let _ = (client, line);
        async move { Err(irc_unsupported(&self.label())) }.boxed()
    }

    /// Drains the lines `client` received since the previous call (all of them the first time).
    fn irc_lines(&mut self, client: ClientId) -> BoxFuture<'_, anyhow::Result<Vec<String>>> {
        let _ = client;
        async move { Err(irc_unsupported(&self.label())) }.boxed()
    }

    /// `client`'s `ClientModel`, fed every line it received, in comparison form.
    fn irc_model(&mut self, client: ClientId) -> BoxFuture<'_, anyhow::Result<ComparableView>> {
        let _ = client;
        async move { Err(irc_unsupported(&self.label())) }.boxed()
    }

    /// Closes `client`'s connection without `QUIT` (the server sees it drop).
    fn irc_close(&mut self, client: ClientId) -> BoxFuture<'_, anyhow::Result<()>> {
        let _ = client;
        async move { Err(irc_unsupported(&self.label())) }.boxed()
    }

    /// Why `client`'s connection is closed (by the server, or as it failed), or `None` while it is open.
    fn irc_closed(&mut self, client: ClientId) -> BoxFuture<'_, anyhow::Result<Option<String>>> {
        let _ = client;
        async move { Err(irc_unsupported(&self.label())) }.boxed()
    }

    /// `host:port` an IRC client outside the harness (e.g. the Hydra demo client) connects to for `node`'s TLS or
    /// plaintext client listener. Docker: the published port, looked up on every call (it changes when a container
    /// restarts unless `IRCU3_PORT_BASE` fixes it). Fails on backends without real sockets (the sim).
    fn irc_addr<'a>(&'a self, node: &'a str, tls: bool) -> BoxFuture<'a, anyhow::Result<String>> {
        let _ = (node, tls);
        let err = irc_unsupported(&self.label());
        async move { Err(err) }.boxed()
    }

    /// A scenario failed and the backend is still up: keeps what explains it (Docker: every node's logs,
    /// state, upgrade status and processes, the audit and the upgrades' polls, under the artifacts dir) and
    /// returns a note saying where. `None` (the default) when the backend keeps nothing.
    fn capture_failure(&mut self) -> BoxFuture<'_, Option<String>> {
        async { None }.boxed()
    }

    // Hot reload (hot-reload.md). Provided methods fail with [`upgrade_unsupported`]; the sim and
    // Docker backends override `upgrade_start` and `upgrade_poll`.

    /// Why upgrades cannot run on this backend's host, checked before `start`: `Some(reason)` makes the
    /// upgrade scenarios skip (Docker: the host lacks the kernel `tls` module, or the image lacks
    /// `ircd-next`). `None` by default.
    fn upgrade_preflight(&mut self) -> BoxFuture<'_, Option<String>> {
        async { None }.boxed()
    }

    /// Requests a hot reload of `node` (Docker: `POST /upgrade`, after rendering `opts.overrides` and the
    /// other binary into its `node.toml`; sim: `World::handover` at once, fault hooks emulated). `Err` for an
    /// unknown, killed or paused node, a refused request, or infrastructure failure.
    fn upgrade_start<'a>(
        &'a mut self,
        node: &'a str,
        opts: UpgradeOpts,
    ) -> BoxFuture<'a, anyhow::Result<UpgradeTicket>> {
        let _ = (node, opts);
        async move { Err(upgrade_unsupported(&self.label())) }.boxed()
    }

    /// Where a started upgrade stands (Docker: `GET /upgrade/status`, retried while the processes change
    /// hands; a stopped container is `Gone` and the node counts as killed from then on).
    fn upgrade_poll<'a>(
        &'a mut self,
        ticket: &'a UpgradeTicket,
    ) -> BoxFuture<'a, anyhow::Result<UpgradeProgress>> {
        let _ = ticket;
        async move { Err(upgrade_unsupported(&self.label())) }.boxed()
    }

    /// [`Network::upgrade_start`], then [`Network::upgrade_poll`] every [`UPGRADE_POLL_MS`] of backend time
    /// until it is done; `Err` after `timeout`.
    fn upgrade<'a>(
        &'a mut self,
        node: &'a str,
        opts: UpgradeOpts,
        timeout: Duration,
    ) -> BoxFuture<'a, anyhow::Result<UpgradeReport>> {
        async move {
            let ticket = self.upgrade_start(node, opts).await?;
            let limit = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
            let mut waited = 0u64;
            loop {
                if let UpgradeProgress::Done(report) = self.upgrade_poll(&ticket).await? {
                    return Ok(report);
                }
                anyhow::ensure!(
                    waited < limit,
                    "{}: upgrade {} of {node} not done after {timeout:?}",
                    self.label(),
                    ticket.id
                );
                self.sleep(UPGRADE_POLL_MS).await?;
                waited += UPGRADE_POLL_MS;
            }
        }
        .boxed()
    }

    // Signed network config. Provided methods fail with
    // [`netconfig_unsupported`]; the sim and Docker backends override both.

    /// The started network's admin: its key (pinned in every `node.toml`), topology and
    /// certificate fingerprints, to build and sign configs with.
    fn network_admin(&self) -> anyhow::Result<NetworkAdmin> {
        Err(netconfig_unsupported(&self.label()))
    }

    /// Proposes `signed` on `node` (`Input::ProposeNetworkConfig`; Docker: `POST
    /// /network-config`), waiting `ack_timeout_ms` + 500 ms like `inject`. A node that accepts
    /// it answers `Confirmed`/`Unconfirmed`, one that refuses it `Refused` with the node's
    /// reason; a killed or paused node `Refused` as for `inject`.
    fn propose_network_config<'a>(
        &'a mut self,
        node: &'a str,
        signed: SignedNetConfig,
    ) -> BoxFuture<'a, anyhow::Result<InjectResult>> {
        let _ = (node, signed);
        async move { Err(netconfig_unsupported(&self.label())) }.boxed()
    }
}

/// The error of the provided IRC methods on a backend without IRC support.
pub fn irc_unsupported(label: &str) -> anyhow::Error {
    let backend = label.split_whitespace().next().unwrap_or(label);
    anyhow::anyhow!("irc not supported on {backend} backend yet")
}

/// The error of the provided upgrade methods on a backend without them.
pub fn upgrade_unsupported(label: &str) -> anyhow::Error {
    let backend = label.split_whitespace().next().unwrap_or(label);
    anyhow::anyhow!("upgrade not supported on {backend} backend")
}

/// The error of the provided network config methods on a backend without them.
pub fn netconfig_unsupported(label: &str) -> anyhow::Error {
    let backend = label.split_whitespace().next().unwrap_or(label);
    anyhow::anyhow!("network config not supported on {backend} backend")
}

/// `Network::wait_ready` poll interval.
pub const WAIT_READY_POLL_MS: u64 = 50;

#[cfg(test)]
mod tests {
    use super::*;
    use futures::FutureExt;
    use ircu3_core::ids::{Incarnation, ServerId};

    fn origin() -> OriginId {
        OriginId {
            server: ServerId(1),
            incarnation: Incarnation(2),
        }
    }

    #[test]
    fn inject_result_accessors() {
        let c = InjectResult::Confirmed {
            origin: origin(),
            seq: 3,
        };
        let u = InjectResult::Unconfirmed {
            origin: origin(),
            seq: 4,
        };
        let r = InjectResult::Refused {
            reason: "not ready".into(),
        };
        assert_eq!(c.id(), Some((origin(), 3)));
        assert_eq!(u.id(), Some((origin(), 4)));
        assert_eq!(r.id(), None);
        assert!(c.is_confirmed());
        assert!(!u.is_confirmed());
        assert!(!r.is_confirmed());
    }

    /// Minimal backend proving the trait is dyn-compatible and `Send` as `Box<dyn Network>`.
    struct Null;

    fn ok<'a, T: Send + 'a>(v: T) -> BoxFuture<'a, anyhow::Result<T>> {
        async move { Ok(v) }.boxed()
    }

    impl Network for Null {
        fn label(&self) -> String {
            "null".into()
        }
        fn nodes(&self) -> Vec<String> {
            vec!["hub1".into()]
        }
        fn start<'a>(
            &'a mut self,
            _: &'a Topology,
            _: BTreeMap<String, NodeOverrides>,
        ) -> BoxFuture<'a, anyhow::Result<()>> {
            ok(())
        }
        fn partition(&mut self, _: Vec<Vec<String>>) -> BoxFuture<'_, anyhow::Result<()>> {
            ok(())
        }
        fn heal(&mut self) -> BoxFuture<'_, anyhow::Result<()>> {
            ok(())
        }
        fn delay<'a>(&'a mut self, _: &'a str, _: u64) -> BoxFuture<'a, anyhow::Result<()>> {
            ok(())
        }
        fn kill<'a>(&'a mut self, _: &'a str) -> BoxFuture<'a, anyhow::Result<()>> {
            ok(())
        }
        fn restart<'a>(
            &'a mut self,
            _: &'a str,
            _: NodeOverrides,
        ) -> BoxFuture<'a, anyhow::Result<()>> {
            ok(())
        }
        fn pause<'a>(&'a mut self, _: &'a str) -> BoxFuture<'a, anyhow::Result<()>> {
            ok(())
        }
        fn resume<'a>(&'a mut self, _: &'a str) -> BoxFuture<'a, anyhow::Result<()>> {
            ok(())
        }
        fn inject<'a>(
            &'a mut self,
            _: &'a str,
            _: InjectOp,
        ) -> BoxFuture<'a, anyhow::Result<InjectResult>> {
            ok(InjectResult::Refused {
                reason: "not ready".into(),
            })
        }
        fn state<'a>(&'a mut self, node: &'a str) -> BoxFuture<'a, anyhow::Result<NodeState>> {
            async move { Err(anyhow::anyhow!("unknown node {node}")) }.boxed()
        }
        fn audit<'a>(
            &'a mut self,
            _: &'a str,
            since: u64,
        ) -> BoxFuture<'a, anyhow::Result<AuditPage>> {
            ok(AuditPage {
                next: since,
                events: vec![],
            })
        }
        fn audit_all(&mut self) -> BoxFuture<'_, anyhow::Result<Vec<Event>>> {
            ok(vec![])
        }
        fn set_clock_offset<'a>(
            &'a mut self,
            _: &'a str,
            _: i64,
        ) -> BoxFuture<'a, anyhow::Result<()>> {
            ok(())
        }
        fn sleep(&mut self, _: u64) -> BoxFuture<'_, anyhow::Result<()>> {
            ok(())
        }
        fn wait_converged(
            &mut self,
            _: Duration,
        ) -> BoxFuture<'_, anyhow::Result<ConvergedReport>> {
            ok(ConvergedReport {
                elapsed_ms: 0,
                state_hash: String::new(),
                nodes: vec![],
                seq_vector: BTreeMap::new(),
                states: vec![],
            })
        }
        fn teardown(&mut self) -> BoxFuture<'_, anyhow::Result<()>> {
            ok(())
        }
    }

    fn assert_send<T: Send>(_: &T) {}

    #[tokio::test]
    async fn network_is_dyn_compatible_and_send() -> anyhow::Result<()> {
        let mut net: Box<dyn Network> = Box::new(Null);
        assert_send(&net);
        assert_eq!(net.label(), "null");
        net.heal().await?;
        let r = net.inject("hub1", InjectOp::Probe { value: 1 }).await?;
        assert_eq!(r.id(), None);
        assert!(net.state("nope").await.is_err());
        assert_eq!(net.audit("hub1", 5).await?.next, 5);
        // The provided IRC methods fail without IRC support.
        let err = net
            .irc_connect("hub1", IrcConnectOpts::new("alice"))
            .await
            .expect_err("no irc");
        assert_eq!(err.to_string(), "irc not supported on null backend yet");
        assert!(net.irc_send(ClientId(1), "PING x").await.is_err());
        assert!(net.irc_lines(ClientId(1)).await.is_err());
        assert!(net.irc_model(ClientId(1)).await.is_err());
        assert!(net.irc_close(ClientId(1)).await.is_err());
        assert!(net.irc_closed(ClientId(1)).await.is_err());
        assert!(net.irc_addr("hub1", false).await.is_err());
        // So do the upgrade methods, but the preflight finds nothing against them.
        assert_eq!(net.upgrade_preflight().await, None);
        let err = net
            .upgrade("hub1", UpgradeOpts::default(), Duration::from_secs(1))
            .await
            .expect_err("no upgrade");
        assert_eq!(err.to_string(), "upgrade not supported on null backend");
        let ticket = UpgradeTicket {
            node: "hub1".into(),
            id: "u".into(),
        };
        assert!(net.upgrade_poll(&ticket).await.is_err());
        // So do the network config methods.
        let err = net.network_admin().expect_err("no admin");
        assert_eq!(
            err.to_string(),
            "network config not supported on null backend"
        );
        let signed = crate::netconfig::NetworkAdmin::new(
            [1; 32],
            Topology::quick(),
            crate::backend_common::zero_certs(&Topology::quick())
                .into_iter()
                .map(|(n, c)| (n, c.sha256_hex))
                .collect(),
        )
        .signed(&["hub1".to_string()], 1)
        .expect("signed");
        assert!(net.propose_network_config("hub1", signed).await.is_err());
        net.teardown().await
    }
}
