//! The simulated host side of the border's P10 link (p10-border.md `runtime/p10.rs`): one
//! [`SimP10Peer`] attached to the world, linked to whichever live node the applied signed config names the border.
//!
//! As ircd's runtime: the link is dialled (outbound, so the border speaks first) only by a node whose link gate is
//! open (`Node::p10_may_link`: the configured gateway, with its hub lease, past any handoff fence), one link at a
//! time; when the gate closes (the node is no longer the border, or no hub confirms it) the link is closed and the
//! server gets `LinkDown`; a killed node's link is simply gone (the peer sees the connection drop); after a link ends
//! the next dial waits [`P10_REDIAL_MS`]. Lines travel with a fixed latency ([`P10_LATENCY_MS`], plus any
//! [`World::set_p10_lag`]) in order, no randomness drawn, so attaching a peer changes no other draw of the world.
//!
//! The border runs with its step check on (`Server::set_p10_step_check`).
//!
//! **Oracle: one live link.** After every step the world checks that at most one live node holds the link or has
//! its gate open ([`World::p10_link_violations`]): one host links one node at a time by construction, so the check
//! is on what each node would do with its own uplink, as several gateways of a real network would.

use ircu3_irc::p10link::{P10Input, P10LinkId, P10LinkInfo, P10Output};
use ircu3_irc::server::ServerInput;

use super::{Scheduled, World};
use crate::p10peer::SimP10Peer;

/// One-way latency of a P10 line.
pub const P10_LATENCY_MS: u64 = 1;
/// Delay before the host dials again after a link ended (ircd starts its backoff at 1 s).
pub const P10_REDIAL_MS: u64 = 1_000;
/// The `ping_freq` the simulated `[[p10_link]]` gives the border.
pub const P10_PING_FREQ_MS: u64 = 90_000;

/// The attached peer and its link.
#[derive(Debug)]
pub(crate) struct P10Host {
    pub(crate) peer: SimP10Peer,
    /// The current link: the border node's name and the link id.
    link: Option<(String, P10LinkId)>,
    next_link: u64,
    /// The host may dial (`p10_set_enabled`).
    enabled: bool,
    /// A dial is scheduled.
    dial_pending: bool,
    /// No dial before this (mono ns).
    earliest_dial_ns: u64,
    /// Instants at which more than one node held the link or had its gate open.
    violations: Vec<String>,
    /// Extra one-way latency of every P10 line, both directions (`set_p10_lag`).
    lag_ms: u64,
    /// Latest scheduled delivery towards the peer and towards the node: lines stay in order when the lag drops.
    last_to_peer_ns: u64,
    last_to_node_ns: u64,
}

impl World {
    /// Attaches the scripted P10 tree: from now on the configured border's node links to it.
    pub fn attach_p10_peer(&mut self, peer: SimP10Peer) {
        self.p10 = Some(Box::new(P10Host {
            peer,
            link: None,
            next_link: 1,
            enabled: true,
            dial_pending: false,
            earliest_dial_ns: 0,
            violations: Vec::new(),
            lag_ms: 0,
            last_to_peer_ns: 0,
            last_to_node_ns: 0,
        }));
        self.reconcile_p10();
    }

    /// Adds `ms` of one-way latency to every P10 line from now on, both directions (0 clears). Lines keep their
    /// order: one sent after a drop of the lag waits for those sent before it.
    pub fn set_p10_lag(&mut self, ms: u64) {
        if let Some(h) = self.p10.as_deref_mut() {
            h.lag_ms = ms;
        }
    }

    /// Delivery time of a P10 line sent now, towards the peer or towards the node, in order per direction.
    fn p10_line_at(&mut self, to_peer: bool) -> u64 {
        let now = self.now_ns;
        let Some(h) = self.p10.as_deref_mut() else {
            return now + P10_LATENCY_MS * 1_000_000;
        };
        let at = now + (P10_LATENCY_MS + h.lag_ms) * 1_000_000;
        let last = if to_peer {
            &mut h.last_to_peer_ns
        } else {
            &mut h.last_to_node_ns
        };
        *last = (*last).max(at);
        *last
    }

    /// The attached peer.
    pub fn p10_peer(&self) -> Option<&SimP10Peer> {
        self.p10.as_deref().map(|h| &h.peer)
    }

    /// Runs `f` on the attached peer (with the world's wall time in seconds), then sends what it queued. Panics
    /// without a peer.
    pub fn with_p10_peer<R>(&mut self, f: impl FnOnce(&mut SimP10Peer, u64) -> R) -> R {
        let now = self.now().wall_ms / 1000;
        let clock_ms = self.now().mono_ns / 1_000_000;
        let host = self.p10.as_deref_mut().expect("no P10 peer attached");
        host.peer.clock_ms = clock_ms;
        let r = f(&mut host.peer, now);
        self.p10_flush_peer();
        r
    }

    /// Every instant so far at which more than one live node held the P10 link or had its link gate open (each with
    /// the nodes), at most the first 16.
    pub fn p10_link_violations(&self) -> &[String] {
        self.p10.as_deref().map_or(&[], |h| h.violations.as_slice())
    }

    /// The live, unpaused nodes whose link gate is open now.
    pub fn p10_open_gates(&self) -> Vec<String> {
        let now = self.now();
        self.nodes
            .iter()
            .filter(|(_, sn)| {
                !sn.paused
                    && sn
                        .server
                        .as_ref()
                        .is_some_and(|s| s.node().p10_may_link(now))
            })
            .map(|(n, _)| n.clone())
            .collect()
    }

    /// The oracle (module docs): the linked node and the nodes whose gate is open are at most one.
    pub(super) fn check_p10_links(&mut self) {
        let Some(h) = self.p10.as_deref() else {
            return;
        };
        let linked = h.link.as_ref().map(|(n, _)| n.clone());
        let mut holders = self.p10_open_gates();
        if let Some(n) = linked.clone()
            && !holders.contains(&n)
        {
            holders.push(n);
        }
        if holders.len() <= 1
            || self
                .p10
                .as_deref()
                .is_some_and(|h| h.violations.len() >= 16)
        {
            return;
        }
        // Each holder's view: its gate, applied config version, phase and fence.
        let now = self.now();
        let views: Vec<String> = holders
            .iter()
            .map(|n| {
                let Some(node) = self.nodes.get(n).and_then(|sn| sn.server.as_ref()) else {
                    return format!("{n}: dead");
                };
                let node = node.node();
                let state = node.state();
                format!(
                    "{n}: gate={:?} config={:?} phase={:?} fence={:?} linked={}",
                    node.p10_link_gate(now),
                    state.network.as_ref().map(|c| c.version),
                    node.phase(),
                    state.p10.previous_gateways,
                    linked.as_deref() == Some(n.as_str()),
                )
            })
            .collect();
        let ms = self.now_ns / 1_000_000;
        if let Some(h) = self.p10.as_deref_mut() {
            h.violations
                .push(format!("at {ms} ms: {}", views.join("; ")));
        }
    }

    /// The node holding the P10 link, if one is up.
    pub fn p10_linked_node(&self) -> Option<&str> {
        self.p10
            .as_deref()
            .and_then(|h| h.link.as_ref())
            .map(|(n, _)| n.as_str())
    }

    /// Administratively allows or forbids the P10 link (false closes it now, as a cut cable: the server gets
    /// `LinkDown`, the peer loses the mesh).
    pub fn p10_set_enabled(&mut self, enabled: bool) {
        let Some(h) = self.p10.as_deref_mut() else {
            return;
        };
        h.enabled = enabled;
        if !enabled {
            self.p10_tear_down("Connection reset by peer");
        }
        self.reconcile_p10();
    }

    /// The server `name` output `o` for a P10 link.
    pub(super) fn p10_output(&mut self, name: &str, o: P10Output) {
        let Some(h) = self.p10.as_deref() else {
            return;
        };
        let current = h.link.as_ref().map(|(n, l)| (n.clone(), *l));
        let at = self.p10_line_at(true);
        match o {
            P10Output::Send { link, line } => {
                if current == Some((name.to_string(), link)) {
                    self.schedule(at, Scheduled::P10ToPeer { link, line });
                }
            }
            P10Output::Close { link, reason } => {
                if current == Some((name.to_string(), link)) {
                    // What is queued is written first (same latency, queued earlier), then the link closes.
                    self.schedule(at, Scheduled::P10Close { link, reason });
                }
            }
        }
    }

    /// A line arrives at the peer.
    pub(super) fn p10_to_peer(&mut self, link: P10LinkId, line: &str) {
        let now = self.now().wall_ms / 1000;
        let clock_ms = self.now().mono_ns / 1_000_000;
        let Some(h) = self.p10.as_deref_mut() else {
            return;
        };
        if h.link.as_ref().map(|(_, l)| *l) != Some(link) {
            return;
        }
        h.peer.clock_ms = clock_ms;
        h.peer.receive(line, now);
        self.p10_flush_peer();
    }

    /// The server closed the link (its `Close` was carried out).
    pub(super) fn p10_closed(&mut self, link: P10LinkId, reason: &str) {
        if self
            .p10
            .as_deref()
            .and_then(|h| h.link.as_ref())
            .is_some_and(|(_, l)| *l == link)
        {
            self.p10_tear_down(reason);
        }
    }

    /// Sends the peer's queued lines on the link, and closes it if the peer asked.
    fn p10_flush_peer(&mut self) {
        let at = self.p10_line_at(false);
        let Some(h) = self.p10.as_deref_mut() else {
            return;
        };
        let lines = h.peer.take_outbox();
        let close = h.peer.take_close();
        let Some((node, link)) = h.link.clone() else {
            return;
        };
        for line in lines {
            self.schedule(
                at,
                Scheduled::Client {
                    node: node.clone(),
                    input: ServerInput::P10(P10Input::Line { link, line }),
                },
            );
        }
        if let Some(reason) = close {
            self.schedule(at, Scheduled::P10Close { link, reason });
        }
    }

    /// Ends the current link: the server (if alive) gets `LinkDown`, the peer loses the mesh.
    fn p10_tear_down(&mut self, reason: &str) {
        let redial = self.now_ns + P10_REDIAL_MS * 1_000_000;
        let Some(h) = self.p10.as_deref_mut() else {
            return;
        };
        let Some((node, link)) = h.link.take() else {
            return;
        };
        h.peer.link_down();
        h.earliest_dial_ns = redial;
        // Lines in flight on the link are lost.
        self.queue.retain(|_, item| match item {
            Scheduled::P10ToPeer { link: l, .. } | Scheduled::P10Close { link: l, .. } => {
                *l != link
            }
            Scheduled::Client {
                input: ServerInput::P10(P10Input::Line { link: l, .. }),
                ..
            } => *l != link,
            _ => true,
        });
        self.deliver(
            &node,
            ServerInput::P10(P10Input::LinkDown {
                link,
                reason: reason.to_string(),
            }),
        );
    }

    /// The node `name` was killed: its link is gone without a word.
    pub(super) fn p10_node_killed(&mut self, name: &str) {
        let Some(h) = self.p10.as_deref() else {
            return;
        };
        if h.link.as_ref().is_some_and(|(n, _)| n == name) {
            // `deliver` to a dead node is a no-op: only the peer notices.
            self.p10_tear_down("Connection reset by peer");
        }
    }

    /// Brings the link in line with the gate (ircd's `p10_gate`): the configured border, alive and not paused, with
    /// the host enabled.
    pub(super) fn reconcile_p10(&mut self) {
        let Some(h) = self.p10.as_deref() else {
            return;
        };
        if let Some((node, _)) = &h.link {
            let now = self.now();
            let gate = self
                .nodes
                .get(node)
                .and_then(|sn| sn.server.as_ref())
                .map(|s| s.node().p10_link_gate(now));
            let why = match gate {
                Some(g) if h.enabled => g.reason(),
                _ => Some("No longer the P10 border"),
            };
            if let Some(why) = why {
                self.p10_tear_down(why);
            }
            return;
        }
        if !h.enabled || h.dial_pending || self.p10_border_node().is_none() {
            return;
        }
        let at = self.now_ns.max(h.earliest_dial_ns);
        if let Some(h) = self.p10.as_deref_mut() {
            h.dial_pending = true;
        }
        self.schedule(at, Scheduled::P10Dial);
    }

    /// The live, unpaused node whose link gate is open (the first, should the oracle fail).
    fn p10_border_node(&self) -> Option<String> {
        self.p10_open_gates().into_iter().next()
    }

    /// A scheduled dial: links the border, if there still is one.
    pub(super) fn p10_dial(&mut self) {
        if let Some(h) = self.p10.as_deref_mut() {
            h.dial_pending = false;
        }
        let Some(h) = self.p10.as_deref() else {
            return;
        };
        if h.link.is_some() || !h.enabled {
            return;
        }
        let Some(node) = self.p10_border_node() else {
            return;
        };
        let Some(h) = self.p10.as_deref_mut() else {
            return;
        };
        let link = P10LinkId(h.next_link);
        h.next_link += 1;
        h.link = Some((node.clone(), link));
        h.peer.link_up();
        let info = P10LinkInfo {
            name: h.peer.name.clone(),
            password: h.peer.password.clone(),
            outbound: true,
            remote: "192.0.2.10:4400".into(),
            cert_sha256: Some("0".repeat(64)),
            ping_freq_ms: P10_PING_FREQ_MS,
        };
        self.p10_step_check(&node);
        self.deliver(&node, ServerInput::P10(P10Input::LinkUp { link, info }));
    }

    /// Turns on the border's step check on `name` (`Server::set_p10_step_check`): every change it sends one by one is
    /// compared with a whole diff, and every outbound pass must leave nothing to send.
    fn p10_step_check(&mut self, name: &str) {
        if let Some(server) = self.nodes.get_mut(name).and_then(|sn| sn.server.as_mut()) {
            server.set_p10_step_check(true);
        }
    }

    /// The link of `name` before a hot reload: its id, the server's protocol state for it and its info.
    pub(super) fn p10_export(
        &self,
        name: &str,
    ) -> Option<(P10LinkId, Option<ircu3_irc::p10link::P10LinkState>)> {
        let h = self.p10.as_deref()?;
        let (node, link) = h.link.as_ref()?;
        if node != name {
            return None;
        }
        let server = self.nodes.get(name)?.server.as_ref()?;
        Some((*link, server.p10_link_state(*link)))
    }

    /// Hands the link back to the successor after a hot reload (`P10Input::Adopted`).
    pub(super) fn p10_adopt(
        &mut self,
        name: &str,
        link: P10LinkId,
        state: Option<ircu3_irc::p10link::P10LinkState>,
    ) {
        let Some(h) = self.p10.as_deref() else {
            return;
        };
        let info = P10LinkInfo {
            name: h.peer.name.clone(),
            password: h.peer.password.clone(),
            outbound: true,
            remote: "192.0.2.10:4400".into(),
            cert_sha256: Some("0".repeat(64)),
            ping_freq_ms: P10_PING_FREQ_MS,
        };
        self.p10_step_check(name);
        self.deliver(
            name,
            ServerInput::P10(P10Input::Adopted { link, info, state }),
        );
    }
}
