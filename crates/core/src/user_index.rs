//! The users by IP address and by host, and the number of users per owner ([`crate::state::State::user_index`]):
//! derived from `State::users`, never encoded, so that a new G-line finds the users it matches without testing every
//! user, and a status view counts the users of each server without walking them all.
//!
//! Apply keeps it in step where a user enters, leaves, changes address or host, or changes owner (a Hydra promotion,
//! a resume). Anything that sets the users some other way (a decoded state, a merge, a test) leaves it behind;
//! [`UserIndex::sync`] rebuilds it when its size disagrees, and callers test every candidate against the user record,
//! so an entry left over never causes a match. An entry is only ever made for a user present and dropped with it, so
//! an index that holds as many users as the state holds exactly those users.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use crate::ids::{OriginId, SessionId};
use crate::ipmask::{self, IpMask};
use crate::rules;
use crate::state::User;

#[derive(Clone, Default)]
pub struct UserIndex {
    inner: Arc<Inner>,
}

#[derive(Clone, Default)]
struct Inner {
    /// Users with a parsable address, by address (as one 128-bit number, first word on top).
    by_addr: BTreeSet<(u128, SessionId)>,
    /// Users without one.
    unknown: BTreeSet<SessionId>,
    /// Users by their casefolded host reversed, so the hosts with a given suffix are one range.
    by_host: BTreeSet<(Box<str>, SessionId)>,
    /// Every user's indexed address and reversed host.
    of: BTreeMap<SessionId, (Option<u128>, Box<str>)>,
    /// Every user's owner (`User::owner`).
    owner: BTreeMap<SessionId, OriginId>,
    /// The number of users of each owner; an owner without users has no entry.
    per_owner: BTreeMap<OriginId, usize>,
}

fn parse(ip: &str) -> Option<u128> {
    ipmask::parse_addr(ip).map(|a| a.iter().fold(0, |acc, w| (acc << 16) | u128::from(*w)))
}

/// The casefolded `host`, reversed.
fn reversed(host: &str) -> Box<str> {
    rules::casefold_rfc1459(host).chars().rev().collect()
}

impl UserIndex {
    /// Indexes `session` at `ip` and `host` (as `User::ip` and `User::host` hold them), replacing what it had.
    pub(crate) fn set(&mut self, session: SessionId, ip: &str, host: &str) {
        let entry = (parse(ip), reversed(host));
        if self.inner.of.get(&session) == Some(&entry) {
            return;
        }
        Arc::make_mut(&mut self.inner).set(session, entry);
    }

    /// Records `owner` as the owner of `session` (as `User::owner` holds it), replacing what it had.
    pub(crate) fn set_owner(&mut self, session: SessionId, owner: OriginId) {
        if self.inner.owner.get(&session) == Some(&owner) {
            return;
        }
        Arc::make_mut(&mut self.inner).set_owner(session, owner);
    }

    pub(crate) fn remove(&mut self, session: SessionId) {
        if self.inner.of.contains_key(&session) || self.inner.owner.contains_key(&session) {
            let inner = Arc::make_mut(&mut self.inner);
            inner.unset(session);
            inner.unset_owner(session);
        }
    }

    /// Rebuilt from `users`.
    pub(crate) fn rebuild(&mut self, users: &BTreeMap<SessionId, User>) {
        let mut inner = Inner::default();
        for (sid, u) in users {
            inner.set(*sid, (parse(&u.ip), reversed(&u.host)));
            inner.set_owner(*sid, u.owner);
        }
        self.inner = Arc::new(inner);
    }

    /// Rebuilt from `users` unless it indexes as many users (see the module docs).
    pub fn sync(&mut self, users: &BTreeMap<SessionId, User>) {
        if self.inner.of.len() != users.len() || self.inner.owner.len() != users.len() {
            self.rebuild(users);
        }
    }

    /// Indexes exactly `users` at their addresses, hosts and owners.
    pub(crate) fn follows(&self, users: &BTreeMap<SessionId, User>) -> bool {
        self.inner.of.len() == users.len()
            && self.inner.owner.len() == users.len()
            && users.iter().all(|(sid, u)| {
                self.inner.of.get(sid) == Some(&(parse(&u.ip), reversed(&u.host)))
                    && self.inner.owner.get(sid) == Some(&u.owner)
            })
            && self.inner.per_owner.values().sum::<usize>() == users.len()
    }

    /// The number of users of each owner, by owner, if the index is in step with `users` (it records an owner for as
    /// many users); `None` while it is behind (see the module docs), and the caller counts `users` itself.
    pub fn users_by_owner(
        &self,
        users: &BTreeMap<SessionId, User>,
    ) -> Option<&BTreeMap<OriginId, usize>> {
        (self.inner.owner.len() == users.len()).then_some(&self.inner.per_owner)
    }

    /// The users whose address `mask` contains, in address order.
    pub(crate) fn within(&self, mask: &IpMask) -> impl Iterator<Item = SessionId> + '_ {
        let addr = mask
            .addr
            .iter()
            .fold(0, |acc, w| (acc << 16) | u128::from(*w));
        let host_bits = 128 - u32::from(mask.bits.min(128));
        let span = u128::MAX
            .checked_shr(128 - host_bits)
            .filter(|_| host_bits > 0)
            .unwrap_or(0);
        let low = addr & !span;
        let high = low | span;
        self.inner
            .by_addr
            .range((low, SessionId(0))..=(high, SessionId(u128::MAX)))
            .map(|(_, sid)| *sid)
    }

    /// The users without a parsable address.
    pub(crate) fn unknown(&self) -> impl Iterator<Item = SessionId> + '_ {
        self.inner.unknown.iter().copied()
    }

    /// The users whose casefolded host is `folded`.
    pub(crate) fn host_is(&self, folded: &str) -> impl Iterator<Item = SessionId> + '_ {
        let key: Box<str> = folded.chars().rev().collect();
        self.with_reversed_prefix(key)
            .filter_map(|(rev, sid)| rev.then_some(sid))
    }

    /// The users whose casefolded host ends with `folded`.
    pub(crate) fn host_ends_with(&self, folded: &str) -> impl Iterator<Item = SessionId> + '_ {
        let key: Box<str> = folded.chars().rev().collect();
        self.with_reversed_prefix(key).map(|(_, sid)| sid)
    }

    /// The users whose reversed host starts with `prefix`, each with whether it is exactly `prefix`.
    fn with_reversed_prefix(
        &self,
        prefix: Box<str>,
    ) -> impl Iterator<Item = (bool, SessionId)> + '_ {
        let len = prefix.len();
        self.inner
            .by_host
            .range((prefix.clone(), SessionId(0))..)
            .take_while(move |(rev, _)| rev.starts_with(&*prefix))
            .map(move |(rev, sid)| (rev.len() == len, *sid))
    }
}

impl Inner {
    fn set(&mut self, session: SessionId, entry: (Option<u128>, Box<str>)) {
        self.unset(session);
        match entry.0 {
            Some(a) => self.by_addr.insert((a, session)),
            None => self.unknown.insert(session),
        };
        self.by_host.insert((entry.1.clone(), session));
        self.of.insert(session, entry);
    }

    fn unset(&mut self, session: SessionId) {
        let Some((addr, host)) = self.of.remove(&session) else {
            return;
        };
        match addr {
            Some(a) => self.by_addr.remove(&(a, session)),
            None => self.unknown.remove(&session),
        };
        self.by_host.remove(&(host, session));
    }

    fn set_owner(&mut self, session: SessionId, owner: OriginId) {
        self.unset_owner(session);
        self.owner.insert(session, owner);
        *self.per_owner.entry(owner).or_default() += 1;
    }

    fn unset_owner(&mut self, session: SessionId) {
        let Some(owner) = self.owner.remove(&session) else {
            return;
        };
        if let Some(n) = self.per_owner.get_mut(&owner) {
            *n -= 1;
            if *n == 0 {
                self.per_owner.remove(&owner);
            }
        }
    }
}

/// Derived data: every index equals every other, so `State` compares by its replicated fields alone.
impl PartialEq for UserIndex {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for UserIndex {}

impl fmt::Debug for UserIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "UserIndex({} users)", self.inner.of.len())
    }
}

#[cfg(test)]
mod tests;
