//! Rules gate wiring (`rules_gate.rs`): network-wide rules activation and the halt on an unknown rules version.

use ircu3_core::event::Payload;

use crate::io::Phase;
use crate::rules_gate::{self};

use super::Node;

impl Node {
    /// Tick step 6: the lowest reachable member activates the highest rules
    /// version every member of the network config advertises (service members excepted: they never count and never
    /// activate, service-members.md), once it is above the active one.
    /// Only a Ready, non-halted node whose own origin is not excluded acts, and only once a
    /// reachability timeout has passed since it started (before that its reachable set may not
    /// have heard a lower member yet). Peers on established links count as reachable too.
    pub(super) fn emit_activation(&mut self) {
        let settle_ns = self.cfg.reachability_timeout_ms.saturating_mul(1_000_000);
        if self.phase != Phase::Ready
            || self.halted.is_some()
            || self.log.state().excluded.contains_key(&self.me)
            || self.now.mono_ns < self.started_mono_ns.saturating_add(settle_ns)
            // A service member never activates a version (service-members.md).
            || self.network.service_ids().contains(&self.me.server)
        {
            return;
        }
        // A peer whose link is established counts as well (its beacons may not have arrived yet), unless the link
        // has fallen silent: it stays up until the Ping timeout, long after the peer stopped being reachable.
        let mut reachable = self.liveness.reachable().clone();
        reachable.extend(
            self.links
                .iter()
                .filter(|(link, l)| l.hello.is_some() && !self.link_silent(**link))
                .map(|(_, l)| l.peer),
        );
        // Service members neither count for the common version nor for "lowest reachable".
        let services = self.network.service_ids();
        reachable.retain(|s| !services.contains(s));
        let candidate = self.rules.activation_candidate(
            self.me.server,
            self.cfg.max_rules_version,
            &self.network.activation_ids(),
            &reachable,
            self.log.state().rules_version,
        );
        if let Some(version) = candidate
            && self.create_event(Payload::ActivateRules { version }, None, None)
        {
            self.rules.emitted(version);
        }
    }

    /// Design §8.3: after every log insert, a rules version above this node's maximum halts
    /// it (the active version never goes down) until a hot reload raises the maximum to the
    /// active version (`Node::replace_config`) or the node restarts with such a config. A halted
    /// node creates no events and refuses injections, but still ingests, relays, acks and serves
    /// replays and snapshots.
    pub(super) fn check_halt(&mut self) {
        if self.halted.is_none() {
            self.halted =
                rules_gate::check_halt(self.log.state().rules_version, self.cfg.max_rules_version);
        }
    }
}
