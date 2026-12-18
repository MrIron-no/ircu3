//! Network-wide rules-version activation gate.
//!
//! Every node advertises its `max_rules_version` in `Hello` and `Beacon`. The gate keeps the
//! latest value per member (from the member's newest incarnation) and decides when the lowest
//! reachable member activates the highest version every member of the network config supports.
//! Activation is an ordinary `ActivateRules` event, so it lands at one position of the total
//! order on every node; `apply` takes the max, so duplicates from a race are harmless.
//!
//! The version picked is `min` over all members of their advertised maximum: the highest
//! version all of them support. A fresh network of nodes that all support v3 therefore goes
//! from v1 straight to v3 with a single event; there is no intermediate v2 activation.

use std::collections::{BTreeMap, BTreeSet};

use ircu3_core::ids::{Incarnation, ServerId};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct RulesGate {
    /// Latest advertised `max_rules_version` per server, with the incarnation that advertised
    /// it. A value from an older incarnation never replaces a newer one's (a stale relayed
    /// beacon must not undo an upgrade or a downgrade).
    advertised: BTreeMap<ServerId, (Incarnation, u16)>,
    /// Versions this node has created an `ActivateRules` for. Each version is emitted at most
    /// once per node: an own event is placed at once (or held behind a stalled Readmit and
    /// applied when the stall clears), so re-emitting would only add duplicates. A version whose
    /// creation the log withheld is not recorded and is tried again on the next tick.
    emitted: BTreeSet<u16>,
}

impl RulesGate {
    /// Records `server`'s advertised maximum from a Hello or Beacon of `incarnation`.
    pub(crate) fn note(&mut self, server: ServerId, incarnation: Incarnation, max: u16) {
        match self.advertised.get(&server) {
            Some(&(known, _)) if incarnation < known => {}
            _ => {
                self.advertised.insert(server, (incarnation, max));
            }
        }
    }

    /// The highest version every member supports: `min` over `members` of the advertised
    /// maximum, with `own_max` for `me`. `None` while any member has not advertised yet.
    pub(crate) fn common_max(
        &self,
        me: ServerId,
        own_max: u16,
        members: &BTreeSet<ServerId>,
    ) -> Option<u16> {
        members
            .iter()
            .map(|&m| {
                if m == me {
                    Some(own_max)
                } else {
                    self.advertised.get(&m).map(|&(_, v)| v)
                }
            })
            .try_fold(own_max, |acc, v| v.map(|v| acc.min(v)))
    }

    /// Design §8.3: the version this node should activate now, if any: the common maximum is
    /// above the active version, this node is the lowest reachable member, and it has not
    /// emitted that version yet. The caller checks Ready, not halted and not excluded.
    pub(crate) fn activation_candidate(
        &self,
        me: ServerId,
        own_max: u16,
        members: &BTreeSet<ServerId>,
        reachable: &BTreeSet<ServerId>,
        active: u16,
    ) -> Option<u16> {
        let v = self.common_max(me, own_max, members)?;
        let lowest = reachable.iter().next().copied().unwrap_or(me).min(me);
        (v > active && lowest == me && !self.emitted.contains(&v)).then_some(v)
    }

    /// The `ActivateRules{version}` was created.
    pub(crate) fn emitted(&mut self, version: u16) {
        self.emitted.insert(version);
    }
}

const UNSUPPORTED: &str = "unsupported rules version ";

/// The halt message once the active version is above what this node supports.
pub(crate) fn check_halt(active: u16, own_max: u16) -> Option<String> {
    (active > own_max).then(|| format!("{UNSUPPORTED}{active}"))
}

/// Whether a halt with `msg` is lifted by running with `own_max` while `active` is the active version: it was the
/// rules halt (`check_halt`), and the new maximum supports the active version. The other halts ("removed from
/// network", an unbacked network config) are not lifted by a config change.
pub(crate) fn halt_lifted(msg: &str, active: u16, own_max: u16) -> bool {
    msg.starts_with(UNSUPPORTED) && active <= own_max
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(list: &[u32]) -> BTreeSet<ServerId> {
        list.iter().map(|&s| ServerId(s)).collect()
    }

    fn gate(entries: &[(u32, u16)]) -> RulesGate {
        let mut g = RulesGate::default();
        for &(s, v) in entries {
            g.note(ServerId(s), Incarnation(1), v);
        }
        g
    }

    #[test]
    fn no_activation_while_any_member_lacks_support() {
        let members = ids(&[1, 2, 3]);
        let reach = ids(&[1, 2, 3]);
        // Member 3 never advertised: unknown blocks activation.
        let g = gate(&[(2, 3)]);
        assert_eq!(g.common_max(ServerId(1), 3, &members), None);
        assert_eq!(
            g.activation_candidate(ServerId(1), 3, &members, &reach, 1),
            None
        );
        // Member 3 supports only v1 (the active version): nothing to activate.
        let g = gate(&[(2, 3), (3, 1)]);
        assert_eq!(
            g.activation_candidate(ServerId(1), 3, &members, &reach, 1),
            None
        );
        // Own config lacks support.
        let g = gate(&[(2, 3), (3, 3)]);
        assert_eq!(
            g.activation_candidate(ServerId(1), 1, &members, &reach, 1),
            None
        );
    }

    #[test]
    fn activation_picks_max_common_version() {
        let members = ids(&[1, 2, 3]);
        let reach = ids(&[1, 2, 3]);
        let g = gate(&[(2, 3), (3, 3)]);
        assert_eq!(
            g.activation_candidate(ServerId(1), 3, &members, &reach, 1),
            Some(3),
            "straight from v1 to v3"
        );
        let g = gate(&[(2, 2), (3, 3)]);
        assert_eq!(
            g.activation_candidate(ServerId(1), 3, &members, &reach, 1),
            Some(2)
        );
        // Already active: nothing more.
        assert_eq!(
            g.activation_candidate(ServerId(1), 3, &members, &reach, 2),
            None
        );
    }

    #[test]
    fn lowest_reachable_id_activates() {
        let members = ids(&[1, 2, 3]);
        let g = gate(&[(1, 3), (2, 3), (3, 3)]);
        // 1 is reachable from 2: only 1 activates.
        assert_eq!(
            g.activation_candidate(ServerId(2), 3, &members, &ids(&[1, 2, 3]), 1),
            None
        );
        assert_eq!(
            g.activation_candidate(ServerId(1), 3, &members, &ids(&[1, 2, 3]), 1),
            Some(3)
        );
        // 1 is unreachable (stale advertisement still counts): 2 is the lowest reachable.
        assert_eq!(
            g.activation_candidate(ServerId(2), 3, &members, &ids(&[2, 3]), 1),
            Some(3)
        );
        assert_eq!(
            g.activation_candidate(ServerId(3), 3, &members, &ids(&[2, 3]), 1),
            None
        );
        // `me` counts as reachable even if absent from the set.
        assert_eq!(
            g.activation_candidate(ServerId(2), 3, &members, &ids(&[3]), 1),
            Some(3)
        );
    }

    #[test]
    fn each_version_is_emitted_once() {
        let members = ids(&[1, 2]);
        let reach = ids(&[1, 2]);
        let mut g = gate(&[(2, 3)]);
        assert_eq!(
            g.activation_candidate(ServerId(1), 3, &members, &reach, 1),
            Some(3)
        );
        g.emitted(3);
        assert_eq!(
            g.activation_candidate(ServerId(1), 3, &members, &reach, 1),
            None
        );
    }

    #[test]
    fn newer_incarnation_replaces_older_and_not_the_reverse() {
        let members = ids(&[1, 2]);
        let mut g = RulesGate::default();
        g.note(ServerId(2), Incarnation(5), 2);
        assert_eq!(g.common_max(ServerId(1), 3, &members), Some(2));
        // Upgraded restart.
        g.note(ServerId(2), Incarnation(6), 3);
        assert_eq!(g.common_max(ServerId(1), 3, &members), Some(3));
        // A stale beacon of the old incarnation is ignored.
        g.note(ServerId(2), Incarnation(5), 2);
        assert_eq!(g.common_max(ServerId(1), 3, &members), Some(3));
        // Same incarnation re-advertising (e.g. Hello then Beacon) updates.
        g.note(ServerId(2), Incarnation(6), 2);
        assert_eq!(g.common_max(ServerId(1), 3, &members), Some(2));
    }

    #[test]
    fn halt_on_unsupported_version() {
        assert_eq!(check_halt(1, 2), None);
        assert_eq!(check_halt(2, 2), None);
        assert_eq!(
            check_halt(3, 2).as_deref(),
            Some("unsupported rules version 3")
        );
    }
}
