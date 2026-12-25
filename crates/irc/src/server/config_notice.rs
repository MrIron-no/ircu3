//! Server notices about the signed network config (docs/operating.md "Network config notices").
//!
//! - **A change.** When the head of the config chain this server applies changes (a config applied from the log, one
//!   adopted with a merge of split sides, a snapshot or rebuild carrying a newer chain: the node's
//!   `Output::NetworkChanged`), this server tells its own operators in one line on `SNO_NETWORK`: the version, the
//!   head entry's first 12 hex digits, where it came from (`proposed at <member>`, the origin of the config event;
//!   `adopted at merge`; neither when no event is at hand, as for a snapshot), the number of changes from the config
//!   applied before ([`netdiff`], the version itself not counted; the first config is compared with the start-up
//!   network) and, when the diff marks a change dangerous, `DANGER:` with the first and `+<n> more`. A dangerous
//!   change goes to `SNO_OLDSNO` too, so the default operator mask sees it. Every member applies the same chain, so
//!   each tells only its own operators: nothing crosses the mesh and nobody gets the same notice twice.
//! - **A refusal.** A config event that this server's apply refused (bad signature, another admin key or network, an
//!   invalid config, proposed at a server that is not a member or is excluded) is a `SNO_OLDSNO` notice with the
//!   reason: this server is now out of step. One that is merely not newer than the config applied (a stale duplicate,
//!   the losing one of two concurrent posts) changed nothing anywhere and is not noticed, as the admin API's refused
//!   posts are not.
//! - **A halt.** A node that halts rather than adopt the config its log holds (a chain that does not verify or is
//!   rooted at another key) is a `SNO_OLDSNO` notice with the halt's reason.
//!
//! The last config noticed is not handed over by a hot reload: the new process starts from the config it holds.

use ircu3_core::encoding::hex32;
use ircu3_core::event::{Event, Payload};
use ircu3_core::netconfig::{self, ChainEntry, EntryId, NetConfig, Rejection};
use ircu3_core::netdiff;
use ircu3_core::state::State;

use super::Server;
use crate::snomask::text::{self, ConfigSource};
use crate::snomask::{SNO_NETWORK, SNO_OLDSNO};

/// What this server last noticed of the network config.
#[derive(Debug, Clone, Default)]
pub(crate) struct ConfigSeen {
    /// The chain head and the config it stands for.
    head: Option<EntryId>,
    config: Option<NetConfig>,
    /// The node had halted.
    halted: bool,
}

impl ConfigSeen {
    /// The config `state` holds now, nothing to notice.
    pub(crate) fn of(state: &State, halted: bool) -> ConfigSeen {
        ConfigSeen {
            head: netconfig::chain_head_id(&state.network_chain),
            config: state.network.clone(),
            halted,
        }
    }
}

/// The first 12 hex digits of a chain entry id, as notices and `STATS` show it.
pub(crate) fn head12(id: &EntryId) -> String {
    hex32(&id.0)[..12].to_string()
}

/// What one node call did that may be noticed.
#[derive(Debug, Default)]
pub(super) struct ConfigCall {
    /// The node pushed `NetworkChanged`.
    pub(super) changed: bool,
    /// A `Merge` was among the inserted events.
    pub(super) merged: bool,
    /// The `NetworkConfig` events among the inserted ones.
    pub(super) events: Vec<Event>,
}

impl ConfigCall {
    /// Note the events of a `StateChanged`.
    pub(super) fn inserted(&mut self, inserted: &[Event]) {
        for e in inserted {
            match &e.payload {
                Payload::NetworkConfig { .. } => self.events.push(e.clone()),
                Payload::Merge { .. } => self.merged = true,
                _ => {}
            }
        }
    }
}

impl Server {
    /// The notices of one node call (see the module docs).
    pub(super) fn notice_config(&mut self, call: ConfigCall) {
        if call.changed {
            self.notice_config_change(&call);
        }
        self.notice_config_refusals(&call.events);
        let halted = self.node.halted().map(str::to_string);
        if halted.is_some() != self.config_seen.halted {
            self.config_seen.halted = halted.is_some();
            let state = self.node.state();
            let head = netconfig::chain_head_id(&state.network_chain);
            // A halt with the config adopted (this server removed from the network) was noticed as that change.
            if let (Some(reason), Some(id), Some(config)) = (halted, head, state.network.as_ref())
                && head != self.config_seen.head
            {
                let t = text::config_halted(config.version, &head12(&id), &reason);
                self.snotice(SNO_OLDSNO, &t);
            }
        }
    }

    fn notice_config_change(&mut self, call: &ConfigCall) {
        let state = self.node.state();
        let head = netconfig::chain_head_id(&state.network_chain);
        if head == self.config_seen.head {
            return;
        }
        let (Some(id), Some(config)) = (head, state.network.clone()) else {
            // Back to no config (a rewind): nothing to tell.
            self.config_seen = ConfigSeen::of(state, self.config_seen.halted);
            return;
        };
        let proposer = match state.network_chain.last() {
            Some(ChainEntry::Signed { signed, .. }) => call
                .events
                .iter()
                .find(|e| signature_of(e) == Some(signed.signature.as_slice()))
                .map(|e| self.server_name_of(e.origin.server)),
            _ => None,
        };
        let merged = matches!(state.network_chain.last(), Some(ChainEntry::Merged { .. }));
        let source = match &proposer {
            Some(at) => ConfigSource::Proposed(at),
            None if merged || call.merged => ConfigSource::Merge,
            None => ConfigSource::Applied,
        };
        let base = match &self.config_seen.config {
            Some(c) => c.clone(),
            None => self
                .node
                .config()
                .network
                .to_net_config(0, config.admin_key),
        };
        let diff = netdiff::diff(&base, &config);
        let dangers: Vec<&str> = diff.dangers().map(|w| w.summary.as_str()).collect();
        let t = text::config_changed(
            config.version,
            source,
            &head12(&id),
            diff.content_changes(),
            &dangers,
        );
        let mask = if dangers.is_empty() {
            SNO_NETWORK
        } else {
            SNO_NETWORK | SNO_OLDSNO
        };
        self.config_seen.head = head;
        self.config_seen.config = Some(config);
        self.snotice(mask, &t);
    }

    /// A refusal notice for each config event of the call that the chain does not hold and that this server refused.
    fn notice_config_refusals(&mut self, events: &[Event]) {
        let mut notices = Vec::new();
        for e in events {
            let Payload::NetworkConfig {
                config, signature, ..
            } = &e.payload
            else {
                continue;
            };
            let state = self.node.state();
            let held = state.network_chain.iter().any(|entry| {
                matches!(entry, ChainEntry::Signed { signed, .. } if signed.signature == *signature)
            });
            if held {
                continue;
            }
            if let Some(reason) = refusal(state, e, config, signature) {
                let at = self.server_name_of(e.origin.server);
                notices.push(text::config_refused(config.version, &at, &reason));
            }
        }
        for t in notices {
            self.snotice(SNO_OLDSNO, &t);
        }
    }
}

/// The admin signature a `NetworkConfig` event carries.
fn signature_of(event: &Event) -> Option<&[u8]> {
    match &event.payload {
        Payload::NetworkConfig { signature, .. } => Some(signature),
        _ => None,
    }
}

/// Why apply refused config event `event` on `state` (the state after it), if that can be told from the config and
/// the state alone; `None` for a config that is not newer, and for one held back or refused by quorum, which only
/// the state at its place in the log could tell.
fn refusal(state: &State, event: &Event, config: &NetConfig, signature: &[u8]) -> Option<String> {
    if let Some(ex) = state.excluded.get(&event.origin)
        && event.seq > ex.cutoff_seq
        && event.seq > ex.readmitted_to
    {
        return Some("proposed at an excluded server".into());
    }
    match &state.network {
        Some(net) if net.member(event.origin.server).is_none() => {
            return Some("proposed at a server that is not a member".into());
        }
        None if state.admin_root != Some(config.admin_key) => {
            return Some("not under the pinned admin key".into());
        }
        _ => {}
    }
    match netconfig::accepts_signed(
        state.network.as_ref(),
        config,
        signature,
        state.rules_version,
    ) {
        Err(Rejection::NotNewer) | Ok(()) => None,
        Err(e) => Some(e.to_string()),
    }
}

#[cfg(test)]
mod tests;
