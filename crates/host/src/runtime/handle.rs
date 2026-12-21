//! [`RuntimeHandle`]: cloneable access to a running node for the admin API and tests (injections, snapshots,
//! reconfiguration, test control), and its result types.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use ircu3_core::ids::OriginId;
use ircu3_core::netconfig::{ChainEntry, EntryId, NetConfig};
use ircu3_irc::config::ServerConfig;
use ircu3_irc::server::ClientInfo;
use ircu3_node::io::{AuditPage, ExpectHead, InjectOp, NodeSnapshot};
use tokio::sync::{mpsc, oneshot};

use super::{Clock, Command, DialBook, LinkCounts};
#[cfg(feature = "test-control")]
use crate::trace::{TraceSettings, TraceSwitch};

/// The running network config and the chain entry it is the config of (`GET /network-config`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkHead {
    /// The id of the last entry of `State::network_chain`.
    pub head: EntryId,
    /// `State::network`: the config of that entry (recomputed for a merge entry).
    pub config: NetConfig,
}

/// Final result of an injection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InjectOutcome {
    /// At least one peer acked the event.
    Confirmed { origin: OriginId, seq: u64 },
    /// No ack within `ack_timeout_ms`; the event is not withdrawn.
    ConfirmTimeout { origin: OriginId, seq: u64 },
    /// The node did not create an event ("not ready", "halted: …").
    Refused { reason: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("runtime stopped")]
pub struct RuntimeStopped;

/// A link closed by [`RuntimeHandle::drop_links`].
#[cfg(feature = "test-control")]
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct DroppedLink {
    pub link: u64,
    /// Member name of the peer.
    pub peer: String,
}

/// Why the actor closes a link dropped through test control (traced as its `LinkDown` reason).
#[cfg(feature = "test-control")]
pub const REASON_DROPPED: &str = "dropped by test control";

/// Cloneable access to a running node for the admin API.
#[derive(Debug, Clone)]
pub struct RuntimeHandle {
    pub(super) tx: mpsc::Sender<Command>,
    pub(super) clock: Clock,
    pub(super) counts: Arc<LinkCounts>,
    /// The dial loops' failing dials.
    pub(super) dials: DialBook,
    /// Mesh frame tracing, read by the actor on every frame.
    #[cfg(feature = "test-control")]
    pub(super) trace: Arc<TraceSwitch>,
}

// Most of the handle is consumed by the admin API (`admin.rs`), and by tests.
#[cfg_attr(not(test), allow(dead_code))]
impl RuntimeHandle {
    /// The configured link neighbours this server dials and has failed to reach since its last link to them
    /// (`Summary::dials`), by ascending peer id.
    pub fn dial_failures(&self) -> Vec<ircu3_node::summary::SummaryDial> {
        self.dials.failing()
    }

    /// Injects `op` and waits for the node's final word on it.
    pub async fn inject(&self, op: InjectOp) -> Result<InjectOutcome, RuntimeStopped> {
        let (reply, rx) = oneshot::channel();
        let (created, _) = oneshot::channel();
        self.send(Command::Inject { op, reply, created }).await?;
        rx.await.map_err(|_| RuntimeStopped)
    }

    /// Injects `op` and waits at most `wait` for the node's final word. If none arrives in
    /// time, an event the node did create is reported as `ConfirmTimeout`; otherwise the
    /// injection is reported as `Refused`.
    pub async fn inject_within(
        &self,
        op: InjectOp,
        wait: Duration,
    ) -> Result<InjectOutcome, RuntimeStopped> {
        self.request_within(wait, |reply, created| Command::Inject {
            op,
            reply,
            created,
        })
        .await
    }

    /// Proposes a signed network config (`Input::ProposeNetworkConfig`) and waits at most
    /// `wait` for the node's final word, as [`RuntimeHandle::inject_within`].
    pub async fn propose_network_within(
        &self,
        config: NetConfig,
        signature: Vec<u8>,
        wait: Duration,
    ) -> Result<InjectOutcome, RuntimeStopped> {
        self.propose_network_expecting(config, signature, None, wait)
            .await
    }

    /// [`RuntimeHandle::propose_network_within`] with a precondition on the chain head: the node refuses the config
    /// as "stale" unless its chain head is `expect_head` (`Input::ProposeNetworkConfig::expect_head`).
    pub async fn propose_network_expecting(
        &self,
        config: NetConfig,
        signature: Vec<u8>,
        expect_head: Option<ExpectHead>,
        wait: Duration,
    ) -> Result<InjectOutcome, RuntimeStopped> {
        self.request_within(wait, |reply, created| Command::ProposeNetwork {
            config: Box::new(config),
            signature,
            expect_head,
            reply,
            created,
        })
        .await
    }

    async fn request_within(
        &self,
        wait: Duration,
        command: impl FnOnce(
            oneshot::Sender<InjectOutcome>,
            oneshot::Sender<(OriginId, u64)>,
        ) -> Command,
    ) -> Result<InjectOutcome, RuntimeStopped> {
        let (reply, rx) = oneshot::channel();
        let (created, mut created_rx) = oneshot::channel();
        self.send(command(reply, created)).await?;
        match tokio::time::timeout(wait, rx).await {
            Ok(outcome) => outcome.map_err(|_| RuntimeStopped),
            Err(_) => Ok(match created_rx.try_recv() {
                Ok((origin, seq)) => InjectOutcome::ConfirmTimeout { origin, seq },
                Err(_) => InjectOutcome::Refused {
                    reason: format!("no result within {} ms", wait.as_millis()),
                },
            }),
        }
    }

    /// Reload the client-facing settings (an operator's `REHASH`, `OperControl::Rehash`).
    pub async fn reconfigure(
        &self,
        cfg: ServerConfig,
        motd_only: bool,
    ) -> Result<(), RuntimeStopped> {
        self.send(Command::Reconfigure {
            cfg: Box::new(cfg),
            motd_only,
        })
        .await
    }

    pub async fn snapshot(&self) -> Result<NodeSnapshot, RuntimeStopped> {
        let (reply, rx) = oneshot::channel();
        self.send(Command::Snapshot { reply }).await?;
        rx.await.map_err(|_| RuntimeStopped)
    }

    /// The node's summary and overview (`Node::overview`), built from its state without copying it; with `lists`,
    /// the summary carries the user and channel lists.
    pub async fn overview(
        &self,
        lists: bool,
    ) -> Result<ircu3_node::summary::Overview, RuntimeStopped> {
        let (reply, rx) = oneshot::channel();
        self.send(Command::Overview { lists, reply }).await?;
        rx.await.map_err(|_| RuntimeStopped)
    }

    /// Answers an admin API lookup from the node's state, without copying it.
    pub async fn lookup(
        &self,
        query: crate::admin::lookup::Lookup,
    ) -> Result<crate::admin::lookup::LookupAnswer, RuntimeStopped> {
        let (reply, rx) = oneshot::channel();
        self.send(Command::Lookup { query, reply }).await?;
        rx.await.map_err(|_| RuntimeStopped)
    }

    /// The node's signed network config chain (`State::network_chain`).
    pub async fn network_chain(&self) -> Result<Vec<ChainEntry>, RuntimeStopped> {
        let (reply, rx) = oneshot::channel();
        self.send(Command::NetworkChain { reply }).await?;
        rx.await.map_err(|_| RuntimeStopped)
    }

    /// The applied network config and its chain head id, read together; `None` before any config was signed.
    pub async fn network_head(&self) -> Result<Option<NetworkHead>, RuntimeStopped> {
        let (reply, rx) = oneshot::channel();
        self.send(Command::NetworkHead { reply }).await?;
        rx.await.map_err(|_| RuntimeStopped)
    }

    /// Events this process created, from index `since`.
    pub async fn audit(&self, since: u64) -> Result<AuditPage, RuntimeStopped> {
        let (reply, rx) = oneshot::channel();
        self.send(Command::Audit { since, reply }).await?;
        rx.await.map_err(|_| RuntimeStopped)
    }

    /// Every client connection the server knows about.
    pub async fn clients(&self) -> Result<Vec<ClientInfo>, RuntimeStopped> {
        let (reply, rx) = oneshot::channel();
        self.send(Command::Clients { reply }).await?;
        rx.await.map_err(|_| RuntimeStopped)
    }

    /// The server's `LUSERS` counts: local clients, directly linked servers and the network totals as clients see
    /// them.
    pub async fn lusers(&self) -> Result<ircu3_irc::conn::Lusers, RuntimeStopped> {
        let (reply, rx) = oneshot::channel();
        self.send(Command::Lusers { reply }).await?;
        rx.await.map_err(|_| RuntimeStopped)
    }

    /// Sets the offset added to the wall clock passed into the node.
    pub fn set_clock_offset_ms(&self, offset_ms: i64) {
        self.clock.offset().store(offset_ms, Ordering::Relaxed);
    }

    pub fn clock_offset_ms(&self) -> i64 {
        self.clock.offset().load(Ordering::Relaxed)
    }

    /// The current mesh frame tracing settings.
    #[cfg(feature = "test-control")]
    pub fn trace(&self) -> TraceSettings {
        self.trace.get()
    }

    /// Switches mesh frame tracing; takes effect from each link's next frame.
    #[cfg(feature = "test-control")]
    pub fn set_trace(&self, settings: TraceSettings) {
        self.trace.set(settings);
    }

    /// Closes the links to `peer` (every link if `None`) without flushing, so that the dialling
    /// side redials them with a fresh handshake; returns the links closed.
    #[cfg(feature = "test-control")]
    pub async fn drop_links(
        &self,
        peer: Option<String>,
    ) -> Result<Vec<DroppedLink>, RuntimeStopped> {
        let (reply, rx) = oneshot::channel();
        self.send(Command::DropLinks { peer, reply }).await?;
        rx.await.map_err(|_| RuntimeStopped)
    }

    /// `(LinkUp, LinkDown)` inputs fed to the node so far.
    pub fn link_counts(&self) -> (u64, u64) {
        (
            self.counts.up.load(Ordering::Relaxed),
            self.counts.down.load(Ordering::Relaxed),
        )
    }

    #[cfg(test)]
    pub(super) async fn crash_actor(&self) {
        let _ = self.send(Command::Panic).await;
    }

    pub(super) async fn send(&self, cmd: Command) -> Result<(), RuntimeStopped> {
        self.tx.send(cmd).await.map_err(|_| RuntimeStopped)
    }
}
