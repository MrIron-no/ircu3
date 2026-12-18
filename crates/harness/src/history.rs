//! Recorded history of a scenario run's injections and their results.
//!
//! Each entry carries the backend time at which it was recorded as the caller knows it
//! (`at_ms`: virtual ms on the sim, wall ms since the run started on Docker); the `Network`
//! trait has no clock of its own, so the scenario context keeps one.

use std::collections::BTreeSet;

use ircu3_core::ids::OriginId;

use crate::network::{InjectOp, InjectResult};

/// One `inject` call and its result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Injection {
    pub at_ms: u64,
    pub node: String,
    pub op: InjectOp,
    pub result: InjectResult,
}

/// Every injection of a run, in call order.
#[derive(Debug, Clone, Default)]
pub struct History {
    entries: Vec<Injection>,
}

impl History {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(&mut self, at_ms: u64, node: &str, op: InjectOp, result: InjectResult) {
        self.entries.push(Injection {
            at_ms,
            node: node.to_string(),
            op,
            result,
        });
    }

    pub fn entries(&self) -> &[Injection] {
        &self.entries
    }

    /// Ids of confirmed injections: events that must survive every fault.
    pub fn confirmed(&self) -> BTreeSet<(OriginId, u64)> {
        self.entries
            .iter()
            .filter_map(|e| match e.result {
                InjectResult::Confirmed { origin, seq } => Some((origin, seq)),
                _ => None,
            })
            .collect()
    }

    /// Ids of every injection that created an event (confirmed or not).
    pub fn created(&self) -> BTreeSet<(OriginId, u64)> {
        self.entries.iter().filter_map(|e| e.result.id()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ircu3_core::ids::{Incarnation, ServerId};

    #[test]
    fn confirmed_lists_only_confirmed_and_created_lists_unconfirmed_too() {
        let o = OriginId {
            server: ServerId(1),
            incarnation: Incarnation(1),
        };
        let mut h = History::new();
        let op = InjectOp::Probe { value: 1 };
        h.record(
            5,
            "hub1",
            op.clone(),
            InjectResult::Confirmed { origin: o, seq: 1 },
        );
        h.record(
            6,
            "hub1",
            op.clone(),
            InjectResult::Unconfirmed { origin: o, seq: 2 },
        );
        h.record(7, "hub2", op, InjectResult::Refused { reason: "x".into() });
        assert_eq!(h.confirmed(), BTreeSet::from([(o, 1)]));
        assert_eq!(h.created(), BTreeSet::from([(o, 1), (o, 2)]));
        assert_eq!(h.entries().len(), 3);
        assert_eq!(h.entries()[2].node, "hub2");
        assert_eq!(h.entries()[1].at_ms, 6);
    }
}
