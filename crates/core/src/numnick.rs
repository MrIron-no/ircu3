//! The P10 client numerics ("numnicks") of mesh users, replicated (`State::numnicks`; p10-border.md "Presentation
//! to P10").
//!
//! A P10 numnick is the user's server numeric and a client numeric on that server (`YYXXX`). On the P10 side every
//! member that carries users is a server of its own, and every Hydra session sits on one virtual server, so a user's
//! server follows from the replicated state: its [`NumnickHome`]. The client part is chosen when the user gets its
//! home and kept for as long as the home holds, so every gateway projects the same numnicks: a new gateway taking
//! over the P10 link introduces every user under the numnick the old one used.
//!
//! **Choice.** The client numeric of a session is the first free one, scanning upwards (wrapping) from a value
//! derived from the `SessionId` ([`first_candidate`]). It depends only on the session and on the numnicks already
//! held in the same home, which every node holds alike, so it is deterministic. Spreading the start over the whole
//! space keeps two sides of a split from picking the same numbers, and keeps a numeric just freed from being handed
//! out again at once (ircu2's round-robin `SetLocalNumNick` has the same aim).
//!
//! **When it changes.** A user introduced gets one ([`Numnicks::sync`]); a user that leaves frees it. The home of an
//! ordinary user is its owner's server, so a resume on another member moves the user to that member's P10 server
//! with a new numnick (in P10 a user cannot change servers; IRCu shows a reconnect the same way); a resume on the
//! same member keeps it. A Hydra session's home is the virtual Hydra server whatever its primary, so promotions and
//! handoffs keep it. A `Merge` keeps each user's numnick unless two sides chose the same one, in which case the side
//! holding the P10 link keeps its own ([`Numnicks::merged`]).
//!
//! Foreign (P10) users have their numerics in `State::p10` and no entry here.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::ids::{ServerId, SessionId};
use crate::p10::{ClientNumeric, MAX_CLIENT_NUMERIC};
use crate::state::User;

/// The P10 server a mesh user appears on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NumnickHome {
    /// The member's own P10 server (an ordinary user of that member, or a service member's pseudo-user).
    Member(ServerId),
    /// The virtual server of Hydra sessions.
    Hydra,
}

impl NumnickHome {
    /// The home `user` belongs on: the Hydra server for a Hydra session, else its owner's server.
    pub fn of(user: &User) -> NumnickHome {
        if user.hydra.is_some() {
            NumnickHome::Hydra
        } else {
            NumnickHome::Member(user.owner.server)
        }
    }
}

/// A mesh user's numnick: its home and its client numeric there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Numnick {
    pub home: NumnickHome,
    pub client: ClientNumeric,
}

/// The numnicks of the mesh users. Encoded as the map by session; the index by `(home, client)` is rebuilt when
/// read.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "NumnicksFields")]
pub struct Numnicks {
    pub by_session: BTreeMap<SessionId, Numnick>,
    /// `(home, client)` -> session: the reverse of `by_session` (derived, not encoded).
    #[serde(skip_serializing)]
    by_slot: BTreeMap<(NumnickHome, ClientNumeric), SessionId>,
}

/// What [`Numnicks`] encodes.
#[derive(Deserialize)]
struct NumnicksFields {
    by_session: BTreeMap<SessionId, Numnick>,
}

impl From<NumnicksFields> for Numnicks {
    fn from(f: NumnicksFields) -> Numnicks {
        let mut n = Numnicks::default();
        for (session, numnick) in f.by_session {
            n.insert(session, numnick);
        }
        n
    }
}

/// Number of client numerics on one P10 server.
const SLOTS: u32 = MAX_CLIENT_NUMERIC + 1;

/// Where the scan for `session`'s client numeric starts: its 128 bits folded to 32, modulo the client space.
pub fn first_candidate(session: SessionId) -> u32 {
    let v = session.0;
    let folded = (v ^ (v >> 32) ^ (v >> 64) ^ (v >> 96)) as u32;
    folded % SLOTS
}

impl Numnicks {
    /// The numnick of `session`, if it has one.
    pub fn get(&self, session: SessionId) -> Option<Numnick> {
        self.by_session.get(&session).copied()
    }

    /// The session holding `client` in `home`.
    pub fn session(&self, home: NumnickHome, client: ClientNumeric) -> Option<SessionId> {
        self.by_slot.get(&(home, client)).copied()
    }

    pub fn len(&self) -> usize {
        self.by_session.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_session.is_empty()
    }

    fn insert(&mut self, session: SessionId, numnick: Numnick) {
        self.by_slot.insert((numnick.home, numnick.client), session);
        self.by_session.insert(session, numnick);
    }

    /// Frees `session`'s numnick.
    pub fn remove(&mut self, session: SessionId) {
        if let Some(n) = self.by_session.remove(&session)
            && self.by_slot.get(&(n.home, n.client)) == Some(&session)
        {
            self.by_slot.remove(&(n.home, n.client));
        }
    }

    /// The first free client numeric in `home` from `session`'s [`first_candidate`] on; `None` when the server is
    /// full.
    fn free_slot(&self, home: NumnickHome, session: SessionId) -> Option<ClientNumeric> {
        let start = first_candidate(session);
        (0..SLOTS)
            .map(|i| ClientNumeric((start + i) % SLOTS))
            .find(|c| !self.by_slot.contains_key(&(home, *c)))
    }

    /// Gives `session` (a mesh user whose home is now `home`) a numnick there: kept when it already has one in that
    /// home, else a free one ([`Numnicks::free_slot`]). Every place that introduces a mesh user or changes what its
    /// home is calls this (and code building a state by hand, such as tests).
    pub fn sync(&mut self, session: SessionId, home: NumnickHome) {
        if self.get(session).is_some_and(|n| n.home == home) {
            return;
        }
        self.remove(session);
        if let Some(client) = self.free_slot(home, session) {
            self.insert(session, Numnick { home, client });
        }
    }

    /// The numnicks of a merged state whose mesh users are `users` (each with the home it belongs on, sorted by
    /// session). `sides` are the merged sides' numnicks, the one holding the P10 link first (its numnicks are what
    /// P10 sees), then the others in the merge's order: a user keeps the numnick of the first side that gave it one
    /// in its current home, unless that numeric is taken already; users left over get a free one, in session order.
    pub(crate) fn merged(
        sides: &[&Numnicks],
        users: &BTreeMap<SessionId, NumnickHome>,
    ) -> Numnicks {
        let mut out = Numnicks::default();
        for side in sides {
            for (sid, n) in &side.by_session {
                if users.get(sid) == Some(&n.home)
                    && !out.by_session.contains_key(sid)
                    && !out.by_slot.contains_key(&(n.home, n.client))
                {
                    out.insert(*sid, *n);
                }
            }
        }
        for (sid, home) in users {
            if !out.by_session.contains_key(sid) {
                out.sync(*sid, *home);
            }
        }
        out
    }

    /// Consistent with `users`: exactly the mesh users (`mesh(sid)`) have a numnick, each in the home it belongs
    /// on, and no numeric is held twice in a home.
    pub(crate) fn consistent(
        &self,
        users: &BTreeMap<SessionId, User>,
        mesh: impl Fn(&SessionId) -> bool,
    ) -> bool {
        let entries_ok = self.by_session.iter().all(|(sid, n)| {
            users
                .get(sid)
                .is_some_and(|u| mesh(sid) && NumnickHome::of(u) == n.home)
                && self.by_slot.get(&(n.home, n.client)) == Some(sid)
        });
        let complete = users
            .keys()
            .filter(|sid| mesh(sid))
            .all(|sid| self.by_session.contains_key(sid));
        entries_ok && complete && self.by_slot.len() == self.by_session.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn home(n: u32) -> NumnickHome {
        NumnickHome::Member(ServerId(n))
    }

    /// A session whose first candidate is `c` (the fold of a value below 2^32 is the value).
    fn at(c: u32) -> SessionId {
        SessionId(u128::from(c))
    }

    #[test]
    fn a_session_starts_at_its_candidate_and_keeps_it() {
        let mut n = Numnicks::default();
        n.sync(at(7), home(1));
        assert_eq!(n.get(at(7)).map(|x| x.client), Some(ClientNumeric(7)));
        n.sync(at(7), home(1));
        assert_eq!(n.get(at(7)).map(|x| x.client), Some(ClientNumeric(7)));
        assert_eq!(n.session(home(1), ClientNumeric(7)), Some(at(7)));
    }

    #[test]
    fn a_taken_numeric_moves_on_and_wraps() {
        let mut n = Numnicks::default();
        n.sync(at(MAX_CLIENT_NUMERIC), home(1));
        // Another session with the same candidate (the fold of a high bit pattern adds nothing below).
        let twin = SessionId(u128::from(MAX_CLIENT_NUMERIC) | (1u128 << 64) | (1u128 << 96));
        assert_eq!(first_candidate(twin), MAX_CLIENT_NUMERIC);
        n.sync(twin, home(1));
        assert_eq!(n.get(twin).map(|x| x.client), Some(ClientNumeric(0)));
        // Another home has its own space.
        n.sync(
            SessionId(u128::from(MAX_CLIENT_NUMERIC) | (1u128 << 33) | (1u128 << 1)),
            home(2),
        );
        assert_eq!(n.by_slot.len(), 3);
    }

    #[test]
    fn a_new_home_gives_a_new_numeric_and_frees_the_old() {
        let mut n = Numnicks::default();
        n.sync(at(5), home(1));
        n.sync(at(5), NumnickHome::Hydra);
        assert_eq!(n.get(at(5)).map(|x| x.home), Some(NumnickHome::Hydra));
        assert_eq!(n.session(home(1), ClientNumeric(5)), None);
        n.remove(at(5));
        assert!(n.is_empty() && n.by_slot.is_empty());
    }

    #[test]
    fn a_merge_keeps_the_first_sides_numerics() {
        let (a, b) = (at(10), SessionId(10 | (1u128 << 64) | (1u128 << 96)));
        let mut linked = Numnicks::default();
        linked.sync(a, NumnickHome::Hydra);
        let mut other = Numnicks::default();
        other.sync(b, NumnickHome::Hydra);
        // Both chose 10; the linked side keeps it, the other session moves on.
        let users = BTreeMap::from([(a, NumnickHome::Hydra), (b, NumnickHome::Hydra)]);
        let m = Numnicks::merged(&[&linked, &other], &users);
        assert_eq!(m.get(a).map(|x| x.client), Some(ClientNumeric(10)));
        assert_eq!(m.get(b).map(|x| x.client), Some(ClientNumeric(11)));
        let m2 = Numnicks::merged(&[&other, &linked], &users);
        assert_eq!(m2.get(b).map(|x| x.client), Some(ClientNumeric(10)));
        // A user gone from the merge is dropped; one without a numnick gets one.
        let c = at(99);
        let m3 = Numnicks::merged(&[&linked], &BTreeMap::from([(c, home(3))]));
        assert_eq!(m3.len(), 1);
        assert_eq!(m3.get(c).map(|x| x.client), Some(ClientNumeric(99)));
    }

    #[test]
    fn the_index_is_rebuilt_when_read() {
        let mut n = Numnicks::default();
        n.sync(at(3), home(1));
        n.sync(at(4), NumnickHome::Hydra);
        let bytes = crate::encoding::encode(&n);
        let back: Numnicks = crate::encoding::decode(&bytes).expect("decode");
        assert_eq!(back, n);
        assert_eq!(
            back.session(NumnickHome::Hydra, ClientNumeric(4)),
            Some(at(4))
        );
    }
}
