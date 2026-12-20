//! The numnicks of mesh users that the P10 peer knows, on one link (p10-border.md "Numnicks").
//!
//! The numnicks themselves are replicated (`ircu3_core::numnick`, `State::numnicks`): [`crate::project`] reads them,
//! so every gateway shows a user under the same numnick. This table keeps, per link, which session each numnick the
//! peer knows belongs to: the translator resolves the peer's lines about our users with it, and [`crate::diff`] the
//! users the mesh no longer holds (their quit reasons are keyed by session). It follows the [`Target`] the last diff
//! went to ([`NumnickTable::advance`]), and keeps the numnicks of users that left for [`GONE_KEEP_SECS`]: a line of
//! the peer that crossed their departure (a collision `KILL` of a user the mesh removed by the same collision) still
//! names their session.

use std::collections::{BTreeMap, BTreeSet};

use ircu3_core::ids::SessionId;
use serde::{Deserialize, Serialize};

use crate::base64::ClientNumeric;
use crate::project::Target;

/// How long the numnick of a user that left stays known (seconds), for the peer's lines that crossed its departure.
pub const GONE_KEEP_SECS: u64 = 60;

/// The sessions of our users the peer knows, by numnick, and back.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NumnickTable {
    by_session: BTreeMap<SessionId, ClientNumeric>,
    by_numeric: BTreeMap<ClientNumeric, SessionId>,
    /// Numnicks of users that left: the session and until when (seconds) it is kept.
    #[serde(default)]
    gone: BTreeMap<ClientNumeric, (SessionId, u64)>,
}

impl NumnickTable {
    pub fn new() -> NumnickTable {
        NumnickTable::default()
    }

    /// The session's numnick, if the peer knows it.
    pub fn get(&self, session: SessionId) -> Option<ClientNumeric> {
        self.by_session.get(&session).copied()
    }

    /// The session holding numnick `n`, or that held it until it left less than [`GONE_KEEP_SECS`] ago.
    pub fn session(&self, n: ClientNumeric) -> Option<SessionId> {
        self.by_numeric
            .get(&n)
            .or_else(|| self.gone.get(&n).map(|(s, _)| s))
            .copied()
    }

    /// Records `session` as numnick `n` (a numnick or session it replaces is forgotten).
    pub fn insert(&mut self, session: SessionId, n: ClientNumeric) {
        self.release(session);
        if let Some(old) = self.by_numeric.insert(n, session) {
            self.by_session.remove(&old);
        }
        self.by_session.insert(session, n);
    }

    /// Forgets the session's numnick.
    pub fn release(&mut self, session: SessionId) {
        if let Some(n) = self.by_session.remove(&session) {
            self.by_numeric.remove(&n);
        }
    }

    /// Moves to `target` (a diff brought the peer there) at `now` (seconds): its users are the ones known; those that
    /// left are kept as gone until [`GONE_KEEP_SECS`] later, unless their numnick is taken again.
    pub fn advance(&mut self, target: &Target, now: u64) {
        let next = NumnickTable::of_target(target);
        let mut gone = std::mem::take(&mut self.gone);
        for (n, s) in &self.by_numeric {
            if next.by_session.get(s) != Some(n) {
                gone.insert(*n, (*s, now.saturating_add(GONE_KEEP_SECS)));
            }
        }
        gone.retain(|n, (_, until)| *until > now && !next.by_numeric.contains_key(n));
        *self = NumnickTable { gone, ..next };
    }

    /// [`NumnickTable::advance`] for a scoped diff ([`crate::diff::diff_scoped`]) to the scoped projection `target`:
    /// only the `users` named move (to their numnick in `target`, or gone); the others keep theirs. Gone numnicks
    /// past [`GONE_KEEP_SECS`], or taken again, are forgotten as in a whole advance.
    pub fn advance_scoped(&mut self, target: &Target, users: &BTreeSet<SessionId>, now: u64) {
        for s in users {
            let next = target
                .sessions
                .get(s)
                .filter(|n| target.users.contains_key(n))
                .copied();
            let old = self.get(*s);
            if old == next {
                continue;
            }
            if let Some(old) = old {
                self.release(*s);
                self.gone
                    .insert(old, (*s, now.saturating_add(GONE_KEEP_SECS)));
            }
            if let Some(n) = next {
                if let Some(holder) = self.by_numeric.get(&n).copied() {
                    // The numnick was another session's: that one is gone (as a whole advance finds it).
                    self.release(holder);
                }
                self.insert(*s, n);
            }
        }
        let by_numeric = &self.by_numeric;
        self.gone
            .retain(|n, (_, until)| *until > now && !by_numeric.contains_key(n));
    }

    /// The table of `target`'s users: what the peer knows once a diff brought it there.
    pub fn of_target(target: &Target) -> NumnickTable {
        let mut t = NumnickTable::default();
        for (session, n) in &target.sessions {
            if target.users.contains_key(n) {
                t.insert(*session, *n);
            }
        }
        t
    }

    /// Sessions holding a numnick.
    pub fn sessions(&self) -> impl Iterator<Item = (SessionId, ClientNumeric)> + '_ {
        self.by_session.iter().map(|(s, n)| (*s, *n))
    }

    pub fn len(&self) -> usize {
        self.by_session.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_session.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::base64::ServerNumeric;

    fn n(server: u16, client: u32) -> ClientNumeric {
        ClientNumeric::new(ServerNumeric::new(server).expect("server"), client).expect("client")
    }

    #[test]
    fn a_numnick_maps_both_ways_and_is_replaced() {
        let mut t = NumnickTable::new();
        t.insert(SessionId(1), n(10, 5));
        assert_eq!(t.get(SessionId(1)), Some(n(10, 5)));
        assert_eq!(t.session(n(10, 5)), Some(SessionId(1)));
        // The same session on another server (a resume on another member).
        t.insert(SessionId(1), n(11, 7));
        assert_eq!(t.session(n(10, 5)), None);
        // Another session taking a numnick: the old holder is forgotten.
        t.insert(SessionId(2), n(11, 7));
        assert_eq!(t.get(SessionId(1)), None);
        assert_eq!(t.len(), 1);
        t.release(SessionId(2));
        assert!(t.is_empty());
    }

    #[test]
    fn a_user_that_left_stays_known_for_a_while() {
        let mut target = Target::default();
        target.sessions.insert(SessionId(1), n(10, 5));
        target
            .users
            .insert(n(10, 5), crate::project::tests::mesh_muser("a"));
        let mut t = NumnickTable::new();
        t.advance(&target, 100);
        assert_eq!(t.session(n(10, 5)), Some(SessionId(1)));
        // Gone from the mesh: still known (a crossing KILL names it), not as a live numnick.
        t.advance(&Target::default(), 101);
        assert_eq!(t.get(SessionId(1)), None);
        assert_eq!(t.session(n(10, 5)), Some(SessionId(1)));
        // Taken by another session: the new one.
        let mut again = Target::default();
        again.sessions.insert(SessionId(2), n(10, 5));
        again
            .users
            .insert(n(10, 5), crate::project::tests::mesh_muser("b"));
        let mut t2 = t.clone();
        t2.advance(&again, 102);
        assert_eq!(t2.session(n(10, 5)), Some(SessionId(2)));
        // Forgotten after GONE_KEEP_SECS.
        t.advance(&Target::default(), 101 + GONE_KEEP_SECS);
        assert_eq!(t.session(n(10, 5)), None);
    }
}
