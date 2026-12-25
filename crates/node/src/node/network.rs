//! Signed network config: proposing a config and following the applied
//! one (the effective network, `NetworkChanged`, closing links to removed members).

use ircu3_core::event::Payload;
use ircu3_core::ids::ServerId;
use ircu3_core::netconfig::{self, NetConfig, Rejection};

use super::{Node, sum_log_counters};
use crate::config::NetworkConfig;
use crate::io::{ExpectHead, LinkId, Output, Phase, RequestId};
use crate::rebase;

impl Node {
    /// `Input::ProposeNetworkConfig`: checks, then the `NetworkConfig` event and one `Exclude`
    /// per removed member's current origin (at this node's contiguous seq for it), with the
    /// votes and lowest hub of the network the change is decided in.
    pub(super) fn on_propose_network(
        &mut self,
        request: RequestId,
        config: NetConfig,
        signature: Vec<u8>,
        expect_head: Option<ExpectHead>,
    ) {
        if let Some(reason) = self.propose_refusal(&config, &signature, expect_head) {
            self.out.push(Output::Refused { request, reason });
            return;
        }
        let (votes, lowest_hub) = self.liveness.votes(&self.network.votes());
        let removed: Vec<ServerId> = self
            .network
            .member_ids()
            .into_iter()
            .filter(|&s| config.member(s).is_none())
            .collect();
        let payload = Payload::NetworkConfig {
            config,
            signature,
            votes,
        };
        if !self.create_event(payload, None, Some(request)) {
            return;
        }
        for server in removed {
            // This node's own origin is never excluded by itself; nor is a server never heard of.
            if server == self.me.server {
                continue;
            }
            let Some(origin) = self.liveness.current_origin(server) else {
                continue;
            };
            let cutoff_seq = self.delivery.contig(origin);
            let payload = Payload::Exclude {
                origin,
                cutoff_seq,
                votes,
                lowest_hub,
            };
            self.create_event(payload, None, None);
        }
    }

    /// Why a proposal is refused, if it is. The `expect_head` check runs in the same `handle` call that creates the
    /// event, so no other proposal can come between them at this node.
    fn propose_refusal(
        &self,
        config: &NetConfig,
        signature: &[u8],
        expect_head: Option<ExpectHead>,
    ) -> Option<String> {
        let state = self.log.state();
        if self.phase != Phase::Ready {
            return Some("not ready".into());
        }
        if let Some(msg) = &self.halted {
            return Some(format!("halted: {msg}"));
        }
        if state.excluded.contains_key(&self.me) {
            return Some("excluded".into());
        }
        if !self.majority() {
            return Some("no majority".into());
        }
        if let Some(expected) = expect_head {
            let head = netconfig::chain_head_id(&state.network_chain);
            let holds = match expected {
                ExpectHead::Entry(id) => head == Some(id),
                ExpectHead::NoConfig => head.is_none(),
            };
            if !holds {
                return Some("stale".into());
            }
        }
        // First use: only the pinned admin key may start the signed chain.
        if state.network.is_none() {
            match self.cfg.admin_key {
                None => return Some("no admin key configured".into()),
                Some(key) if key != config.admin_key => {
                    return Some("admin key mismatch".into());
                }
                Some(_) => {}
            }
        }
        let (votes, _) = self.liveness.votes(&self.network.votes());
        match netconfig::accepts(
            state.network.as_ref(),
            config,
            signature,
            votes,
            state.rules_version,
        ) {
            Ok(()) => None,
            Err(Rejection::NotNewer) => Some("not newer".into()),
            Err(Rejection::NoMajority) => Some("no majority".into()),
            Err(e) => Some(e.to_string()),
        }
    }

    /// End of `handle`: if `state.network` differs from the config the effective network was
    /// derived from, re-derive it, remember its members as known, close every link whose
    /// peer is no longer a member, and push `NetworkChanged`.
    ///
    /// A config is adopted only if `state.network_chain` backs it: the chain verifies
    /// (`netconfig::verify_chain`), ends at `state.network`, and every root of it (not only the
    /// first) carries the pinned `NodeConfig::admin_key` (`rebase::rooted_at`, i.e.
    /// `netconfig::verify_chain_rooted`). Otherwise the node halts and does not adopt it; with no
    /// config adopted before, `applied_network` stays `None`, so nothing of that chain is adopted
    /// later either. Since the pinned key is the genesis `State::admin_root`, `apply` never
    /// builds such a chain on a log that started here; the halt is a backstop. A config
    /// going to a lower version (or to none) without a rewind or a rule-R rebuild since the last
    /// call is counted in `network_downgrades` (L2). Whether this node's own server is still a
    /// member is decided by [`Node::check_own_membership`], not here: a joining node may pass
    /// through configs that predate its addition.
    pub(super) fn sync_network(&mut self) {
        // Rewinds and rule-R rebuilds so far: either may legitimately take the config back.
        let reorders = sum_log_counters(self.carried, self.log.counters()).rewinds
            + self.counters.history_rebuilds;
        let reordered = std::mem::replace(&mut self.reorders_at_sync, reorders) < reorders;
        if self.log.state().network == self.applied_network {
            return;
        }
        if let Some(reason) = self.unbacked_network() {
            self.halt(reason);
            return;
        }
        let version = |c: &Option<NetConfig>| c.as_ref().map_or(0, |c| c.version);
        if !reordered && version(&self.log.state().network) < version(&self.applied_network) {
            // L2: nothing but a rewind or a rebuild should take the config back (snapshot
            // adoption refuses it). Counted, so `/state` shows it; adopted all the same, since
            // the state is what every node with these events computes.
            self.counters.network_downgrades += 1;
        }
        self.applied_network = self.log.state().network.clone();
        self.network = match &self.applied_network {
            Some(c) => NetworkConfig::from(c),
            None => self.cfg.network.clone(),
        };
        self.known_servers.extend(self.network.member_ids());
        let gone: Vec<LinkId> = self
            .links
            .iter()
            .filter(|(_, l)| self.network.member_by_id(l.peer).is_none())
            .map(|(&link, _)| link)
            .collect();
        for link in gone {
            self.close(link, "removed from network".into());
        }
        self.out.push(Output::NetworkChanged {
            config: self.network.clone(),
        });
    }

    /// Why `state.network` must not be adopted, if it must not. `None` (back to the start-up
    /// network) needs no backing.
    ///
    /// Fail-closed, and the halt is permanent. A chain rooted at another key is never adopted:
    /// on first use that is "signed by unpinned key"; after a config was adopted it is a rewind
    /// that swapped the chain without passing through `None` ("replaced by another chain"),
    /// whatever its version. Neither can come from `apply` on a log started from this node's
    /// genesis (its `admin_root` is the pinned key, so a v1 config under another key is a
    /// no-op), nor can a chain that does not verify; both would take a foreign snapshot base,
    /// which `rebase::load` already refuses. Backstops only.
    fn unbacked_network(&self) -> Option<&'static str> {
        let state = self.log.state();
        state.network.as_ref()?;
        if !matches!(netconfig::verify_chain(&state.network_chain, state.rules_version), Ok(last) if last.as_ref() == state.network.as_ref())
        {
            return Some("network config chain does not verify");
        }
        if !rebase::rooted_at(state, self.cfg.admin_key) {
            return Some(if self.applied_network.is_none() {
                "network config signed by unpinned key"
            } else {
                "network config replaced by another chain"
            });
        }
        None
    }

    /// End of `handle`, after [`Node::sync_network`]: a Ready node whose own server is not a
    /// member of the applied config halts for good ("removed from network"). A joining node
    /// (replay or snapshot) is not judged until it is Ready, i.e. caught up: a member added by a
    /// later config passes through earlier configs without it while it replays, and halting on
    /// those would keep it out for good.
    pub(super) fn check_own_membership(&mut self) {
        if self.phase == Phase::Ready
            && self.applied_network.is_some()
            && self.network.member_by_id(self.me.server).is_none()
        {
            self.halt("removed from network");
        }
    }

    /// Halts for good with `msg`, unless already halted (the first reason stays).
    fn halt(&mut self, msg: &str) {
        if self.halted.is_none() {
            self.halted = Some(msg.into());
        }
    }
}
