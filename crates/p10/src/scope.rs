//! What one mesh change may have changed in the peer's view: the part of the state a scoped projection
//! ([`crate::project::project_scoped`]) and a scoped diff ([`crate::diff::diff_scoped`]) look at, so that the border
//! can send a live change on its own, in log order, without projecting the whole state.
//!
//! A [`DiffScope`] names users, channels and jupes. The mesh's P10 servers are always compared whole (they are few).
//! The scoped diff of a change equals the whole diff when everything the change may have altered is in the scope and
//! the rest of the peer's view already equals the projection, which the border keeps true after every pass. The
//! scope is built in two steps around the change:
//! - before it is applied, the users the change names are recorded with what the peer knows of them
//!   ([`DiffScope::note_before`]): their numeric (a user the change removes is still found in the peer's view) and
//!   their channels;
//! - after it ([`DiffScope::close`]), the actors of its hints are added (a `KICK` or `MODE` names its source by
//!   numeric), and so is every channel of a user whose numeric changed or went away (its quit, a numnick given anew,
//!   a nick too long for P10), since the peer sees that user leave or join all of them;
//! - for each peer view ([`DiffScope::close_for`]), every channel of a named user of ours that the view does not hold
//!   under its numnick (the peer's line removed it and the mesh refused that), since the diff introduces it again
//!   with its channels.
//!
//! A channel in the scope brings its members' numerics (the projection gives the channel whole), without making them
//! named users.

use std::collections::{BTreeMap, BTreeSet};

use ircu3_core::ids::SessionId;
use ircu3_core::state::State;

use crate::base64::ClientNumeric;
use crate::diff::{Hints, Killer};
use crate::mirror::Mirror;
use crate::numnick::NumnickTable;
use crate::project::{Foreign, mesh_servers, shown_numeric};

/// What a change may have altered in the peer's view (see the module docs). Channel keys are casefolded names
/// (`State::channels` keys), jupe keys lowercased server names (`Jupe::key`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiffScope {
    pub users: BTreeSet<SessionId>,
    pub channels: BTreeSet<String>,
    pub jupes: BTreeSet<String>,
    /// For users recorded before the change: what the peer knew of them then.
    before: BTreeMap<SessionId, Before>,
}

/// A user as the projection showed it before a change.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Before {
    /// Its numeric (a numnick of ours, or the P10 server's numeric of a foreign user); `None` if it was not shown.
    numeric: Option<ClientNumeric>,
    /// Its global channels.
    channels: BTreeSet<String>,
}

impl DiffScope {
    pub fn new() -> DiffScope {
        DiffScope::default()
    }

    /// Nothing is named.
    pub fn is_empty(&self) -> bool {
        self.users.is_empty() && self.channels.is_empty() && self.jupes.is_empty()
    }

    /// Records every named user not recorded yet as `state` shows it, before the change is applied to it.
    pub fn note_before(&mut self, state: &State, foreign: &impl Foreign) {
        let servers = mesh_servers(state);
        for s in &self.users {
            if self.before.contains_key(s) {
                continue;
            }
            let Some(u) = state.users.get(s) else {
                self.before.insert(*s, Before::default());
                continue;
            };
            self.before.insert(
                *s,
                Before {
                    numeric: shown_numeric(state, foreign, &servers, *s, u),
                    channels: global_channels(state, &u.channels),
                },
            );
        }
    }

    /// After the change is applied to `state`: the actors of its `hints`, and every channel of a user recorded
    /// before whose numeric changed or went away, before and after the change.
    pub fn close(&mut self, state: &State, foreign: &impl Foreign, hints: &Hints) {
        self.users
            .extend(hints.kicks.values().filter_map(|(by, _)| *by));
        self.users.extend(hints.mode_actors.values());
        self.users.extend(hints.topic_actors.values());
        self.users
            .extend(hints.kills.values().filter_map(|k| match k.by {
                Some(Killer::User(s)) => Some(s),
                _ => None,
            }));
        let servers = mesh_servers(state);
        for (s, before) in &self.before {
            if !self.users.contains(s) {
                continue;
            }
            let user = state.users.get(s);
            let now = user.and_then(|u| shown_numeric(state, foreign, &servers, *s, u));
            if now == before.numeric {
                continue;
            }
            self.channels.extend(before.channels.iter().cloned());
            if let Some(u) = user {
                self.channels.extend(global_channels(state, &u.channels));
            }
        }
    }

    /// For one peer view (`mirror`, and the numnicks it knows of our users): every channel of a named user of ours
    /// that it does not hold under the numnick the user has in `state` (one the peer's own line removed and the mesh
    /// keeps, which the diff introduces again with its channels).
    pub fn close_for(
        &mut self,
        mirror: &Mirror,
        numnicks: &NumnickTable,
        state: &State,
        foreign: &impl Foreign,
    ) {
        let servers = mesh_servers(state);
        let mut add = BTreeSet::new();
        for s in &self.users {
            let Some(u) = state.users.get(s) else {
                continue;
            };
            if foreign.foreign_numeric(*s, u).is_some() {
                continue;
            }
            let now = shown_numeric(state, foreign, &servers, *s, u);
            let held = numnicks.get(*s).filter(|n| mirror.users.contains_key(n));
            if now == held {
                continue;
            }
            add.extend(global_channels(state, &u.channels));
            if let Some(b) = self.before.get(s) {
                add.extend(b.channels.iter().cloned());
            }
        }
        self.channels.extend(add);
    }

    /// Records `numeric` as the one the peer may hold for `session`, a user the change introduces (a P10 `NICK`,
    /// which the peer's view holds already, whether or not the mesh takes it).
    pub fn note_numeric(&mut self, session: SessionId, numeric: ClientNumeric) {
        self.users.insert(session);
        let b = self.before.entry(session).or_default();
        b.numeric.get_or_insert(numeric);
    }

    /// Whether `session` was recorded before the change ([`DiffScope::note_before`]).
    pub fn noted(&self, session: SessionId) -> bool {
        self.before.contains_key(&session)
    }

    /// The numerics the peer may hold for the named users: the numeric each had before the change.
    pub fn numerics_before(&self) -> impl Iterator<Item = ClientNumeric> + '_ {
        self.users
            .iter()
            .filter_map(|s| self.before.get(s).and_then(|b| b.numeric))
    }

    /// Adds everything `other` names (what was recorded before a change stays the earliest record).
    pub fn merge(&mut self, other: DiffScope) {
        self.users.extend(other.users);
        self.channels.extend(other.channels);
        self.jupes.extend(other.jupes);
        for (s, b) in other.before {
            self.before.entry(s).or_insert(b);
        }
    }

    /// Splits off what `keep_out` refuses: the part returned names the users, channels and jupes `keep_out` is true
    /// for, and this scope keeps the rest.
    pub fn split_off(&mut self, keep_out: &Exclude<'_>) -> DiffScope {
        let users: BTreeSet<SessionId> = self
            .users
            .iter()
            .filter(|s| (keep_out.user)(**s))
            .copied()
            .collect();
        let channels: BTreeSet<String> = self
            .channels
            .iter()
            .filter(|c| (keep_out.channel)(c))
            .cloned()
            .collect();
        let jupes: BTreeSet<String> = self
            .jupes
            .iter()
            .filter(|j| (keep_out.jupe)(j))
            .cloned()
            .collect();
        self.users.retain(|s| !users.contains(s));
        self.channels.retain(|c| !channels.contains(c));
        self.jupes.retain(|j| !jupes.contains(j));
        let before = users
            .iter()
            .filter_map(|s| self.before.get(s).map(|b| (*s, b.clone())))
            .collect();
        DiffScope {
            users,
            channels,
            jupes,
            before,
        }
    }
}

/// What [`DiffScope::split_off`] takes out.
pub struct Exclude<'a> {
    pub user: &'a dyn Fn(SessionId) -> bool,
    pub channel: &'a dyn Fn(&str) -> bool,
    pub jupe: &'a dyn Fn(&str) -> bool,
}

/// The keys of `channels` that are global channels in `state` (`#`), the ones the projection shows.
fn global_channels(state: &State, channels: &BTreeSet<String>) -> BTreeSet<String> {
    channels
        .iter()
        .filter(|k| {
            state
                .channels
                .get(*k)
                .is_some_and(|c| c.name.starts_with('#'))
        })
        .cloned()
        .collect()
}
