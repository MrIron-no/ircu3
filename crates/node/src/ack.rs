//! Peer acknowledgement before confirmation, with confirm timeouts.
//!
//! Every own event is tracked from creation until the first `Ack` for it arrives from any
//! direct peer. A receiver acks an event to the link it arrived on once it accepts the event
//! contiguously (design C16), so an ack means a peer holds the event in its log. The first ack
//! confirms the event; `ack_timeout_ms` without one reports a confirm timeout. An ack that
//! arrives after the timeout still confirms the event, once (design C17).
//!
//! `Acks` only keeps the bookkeeping; `node.rs` sends acks, arms the timers and pushes the
//! `Confirmed` / `ConfirmTimeout` outputs.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::io::RequestId;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct AckState {
    /// `None` for node-internal events (design C9).
    request: Option<RequestId>,
    /// The ack timeout already fired and reported `ConfirmTimeout`.
    timed_out: bool,
}

/// Own events awaiting their first peer ack, by seq.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct Acks {
    outstanding: BTreeMap<u64, AckState>,
}

impl Acks {
    /// Starts tracking own event `seq`, created for `request`.
    pub(crate) fn track(&mut self, seq: u64, request: Option<RequestId>) {
        let previous = self.outstanding.insert(
            seq,
            AckState {
                request,
                timed_out: false,
            },
        );
        debug_assert!(previous.is_none(), "own seq {seq} tracked twice");
    }

    /// A peer acked own event `seq`. `Some(request)` if this is the first ack (the event is now
    /// confirmed, even after a timeout); `None` for a repeated ack or a seq never tracked.
    pub(crate) fn on_ack(&mut self, seq: u64) -> Option<Option<RequestId>> {
        self.outstanding.remove(&seq).map(|s| s.request)
    }

    /// Every own event up to `seq` reached another node by other means than an ack (a `Merge` by another member
    /// covers it). The events still awaiting their first ack, as `(seq, request)` in seq order; they are confirmed
    /// now, and a later ack for them is a repeated one.
    pub(crate) fn confirm_through(&mut self, seq: u64) -> Vec<(u64, Option<RequestId>)> {
        let rest = self.outstanding.split_off(&seq.saturating_add(1));
        std::mem::replace(&mut self.outstanding, rest)
            .into_iter()
            .map(|(seq, s)| (seq, s.request))
            .collect()
    }

    /// The ack timeout for `seq` fired. `Some(request)` if the event is still unacked and had
    /// not timed out before; `None` otherwise (already confirmed, already reported, unknown).
    pub(crate) fn on_timeout(&mut self, seq: u64) -> Option<Option<RequestId>> {
        let state = self.outstanding.get_mut(&seq)?;
        if state.timed_out {
            return None;
        }
        state.timed_out = true;
        Some(state.request)
    }

    /// Own events still awaiting their first ack.
    #[cfg(test)]
    pub(crate) fn outstanding(&self) -> usize {
        self.outstanding.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_ack_confirms_and_later_acks_are_ignored() {
        let mut a = Acks::default();
        a.track(1, Some(RequestId(7)));
        assert_eq!(a.on_ack(1), Some(Some(RequestId(7))));
        assert_eq!(a.on_ack(1), None);
        assert_eq!(a.outstanding(), 0);
    }

    #[test]
    fn timeout_reports_once_and_a_late_ack_still_confirms_once() {
        let mut a = Acks::default();
        a.track(3, Some(RequestId(1)));
        assert_eq!(a.on_timeout(3), Some(Some(RequestId(1))));
        assert_eq!(a.on_timeout(3), None, "a timeout is reported once");
        assert_eq!(a.on_ack(3), Some(Some(RequestId(1))));
        assert_eq!(a.on_ack(3), None);
        assert_eq!(a.on_timeout(3), None, "no timeout after confirmation");
    }

    #[test]
    fn timeout_after_ack_is_a_noop() {
        let mut a = Acks::default();
        a.track(2, None);
        assert_eq!(a.on_ack(2), Some(None));
        assert_eq!(a.on_timeout(2), None);
    }

    #[test]
    fn unknown_seqs_are_ignored() {
        let mut a = Acks::default();
        a.track(1, None);
        assert_eq!(a.on_ack(9), None);
        assert_eq!(a.on_timeout(9), None);
        assert_eq!(a.outstanding(), 1);
    }

    #[test]
    fn confirm_through_takes_every_outstanding_seq_up_to_it_once() {
        let mut a = Acks::default();
        a.track(1, Some(RequestId(1)));
        a.track(2, None);
        a.track(4, Some(RequestId(4)));
        assert_eq!(a.on_ack(1), Some(Some(RequestId(1))));
        assert_eq!(a.confirm_through(3), vec![(2, None)]);
        assert_eq!(a.confirm_through(3), vec![]);
        assert_eq!(a.on_ack(2), None, "already confirmed");
        assert_eq!(a.outstanding(), 1);
        assert_eq!(a.confirm_through(u64::MAX), vec![(4, Some(RequestId(4)))]);
    }

    #[test]
    fn internal_events_are_tracked_without_request() {
        let mut a = Acks::default();
        a.track(1, None);
        assert_eq!(a.on_timeout(1), Some(None));
        assert_eq!(a.on_ack(1), Some(None));
    }
}
