//! What one client has been shown: `ShownView`, and `project`, the view a client should see of the merged state.

use std::collections::{BTreeMap, BTreeSet};

use ircu3_core::apply::attached;
use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{ServerId, SessionId};
use ircu3_core::netconfig::NetSettings;
use ircu3_core::rules;
use ircu3_core::state::{Channel, ChannelModes, Membership, State, Topic, User};
use serde::{Deserialize, Serialize};

use crate::conn::is_valid_nick;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShownView {
    pub me: SessionId,
    pub users: BTreeMap<SessionId, ShownUser>,
    /// Keyed like `State::channels` (casefolded name).
    pub channels: BTreeMap<String, ShownChannel>,
}

/// A user as a client was shown it. The fields after `server` are serde defaults, so views from before (in a
/// hot-reload blob) still read: such a view differs from the projection only in what the next flush then tells.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShownUser {
    pub nick: String,
    pub ident: String,
    /// The displayed host (`rules::displayed_host`: `<account>.<hidden host>` with `+x` and an account).
    pub host: String,
    /// The user's server when it was shown (`User::owner.server`): names the split in the `QUIT` of a user a
    /// `Partition` removed before the client was told (`None` in views from before).
    #[serde(default)]
    pub server: Option<ServerId>,
    /// For `account-notify`, `extended-join` and `account-tag`.
    #[serde(default)]
    pub account: Option<String>,
    /// For `away-notify`.
    #[serde(default)]
    pub away: Option<String>,
    /// For `extended-join`.
    #[serde(default)]
    pub realname: String,
    /// An operator (`+o` `User::oper`).
    #[serde(default)]
    pub oper: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShownChannel {
    /// Display name.
    pub name: String,
    pub created: Stamp,
    /// Shown members with their status. `Membership::delayed` can be set only for the client itself (its `+D` join
    /// is not revealed yet): other delayed members are not shown at all.
    pub members: BTreeMap<SessionId, Membership>,
    pub modes: ChannelModes,
    pub topic: Option<Topic>,
    /// Display masks (`ListEntry::mask`).
    pub bans: BTreeSet<String>,
    /// Display masks (`ListEntry::mask`).
    pub excepts: BTreeSet<String>,
    /// IRCu's derived `+d` (`MODE_WASDELJOINS`): not `+D`, but some joins are still delayed.
    #[serde(default)]
    pub was_deljoins: bool,
    /// IRCu's derived `+z` (`MODE_TLSINSECURE`): `+Z`, but some member is not on TLS. Shown as `z` instead of `Z`.
    #[serde(default)]
    pub tls_insecure: bool,
}

/// The view `me` should have of `state` when only the users of servers in `visible` are shown (the server passes
/// `Node::shown`: the branch side and the servers of a soft split).
///
/// `None` if `me` is not in `state`. Channels: those containing `me` (found via `User::channels`, checked against
/// `Channel::members`). Members: users
/// [`reachable`] through `visible` whose join is not delayed (`+D`: IRCu shows a delayed member to nobody until it is
/// revealed, which a client then sees as its `JOIN`), plus `me` always. Users: those members plus `me`, with their
/// displayed host (`rules::displayed_host`). Channel modes, topic and bans are not filtered; exceptions are shown only
/// while the network enables them ([`rules::ban_exceptions`]). The derived modes: `+d` while the channel is not `+D`
/// but has delayed members, `+z` while it is `+Z` and a member (any, shown or not) is not on TLS.
pub fn project(state: &State, visible: &BTreeSet<ServerId>, me: SessionId) -> Option<ShownView> {
    let me_user = state.users.get(&me)?;
    let exceptions = rules::ban_exceptions(state);
    let settings = rules::settings(state);

    let mut users = BTreeMap::new();
    users.insert(me, shown_user(me_user, &settings));
    let mut channels = BTreeMap::new();
    for key in &me_user.channels {
        let Some(chan) = state.channels.get(key) else {
            continue;
        };
        if !chan.members.contains_key(&me) {
            continue;
        }
        let members: BTreeMap<SessionId, Membership> = chan
            .members
            .iter()
            .filter(|(id, m)| member_shown(state, visible, me, **id, m))
            .map(|(id, m)| (*id, *m))
            .collect();
        for id in members.keys() {
            if let Some(u) = state.users.get(id) {
                users.entry(*id).or_insert_with(|| shown_user(u, &settings));
            }
        }
        let (was_deljoins, tls_insecure) = derived_modes(state, chan);
        channels.insert(
            key.clone(),
            ShownChannel {
                members,
                was_deljoins,
                tls_insecure,
                ..channel_header(chan, exceptions)
            },
        );
    }
    Some(ShownView {
        me,
        users,
        channels,
    })
}

/// Whether the client `me` is shown the member `id` (with membership `m`) of a channel it is in: itself always,
/// others while their join is not delayed and they are [`reachable`].
pub(crate) fn member_shown(
    state: &State,
    visible: &BTreeSet<ServerId>,
    me: SessionId,
    id: SessionId,
    m: &Membership,
) -> bool {
    id == me || (!m.delayed && state.users.get(&id).is_some_and(|u| reachable(u, visible)))
}

/// What [`project`] shows of `chan` besides its members and derived modes (those left empty and off).
pub(crate) fn channel_header(chan: &Channel, exceptions: bool) -> ShownChannel {
    ShownChannel {
        name: chan.name.clone(),
        created: chan.created,
        members: BTreeMap::new(),
        modes: chan.modes.clone(),
        topic: chan.topic.clone(),
        bans: chan.bans.values().map(|e| e.mask.clone()).collect(),
        // Kept in the state but not shown while the network has ban exceptions off.
        excepts: if exceptions {
            chan.excepts.values().map(|e| e.mask.clone()).collect()
        } else {
            BTreeSet::new()
        },
        was_deljoins: false,
        tls_insecure: false,
    }
}

/// The derived modes of `chan` (the same for every member): `+d` while the channel is not `+D` but has delayed
/// members, `+z` while it is `+Z` and a member (any, shown or not) is not on TLS.
pub(crate) fn derived_modes(state: &State, chan: &Channel) -> (bool, bool) {
    let was_deljoins = !chan.modes.del_joins && chan.members.values().any(|m| m.delayed);
    let tls_insecure = chan.modes.tls_only
        && chan
            .members
            .keys()
            .any(|id| state.users.get(id).is_some_and(|u| !u.umodes.tls));
    (was_deljoins, tls_insecure)
}

/// Whether a client sees `user` while only `visible` is reachable: `apply::attached` (its owner's server is
/// visible, or the server of one of its eligible Hydra standbys is, so observers on the side that will
/// keep a Hydra session see no `QUIT` before the `Partition` promotes it) and its nick passes [`is_valid_nick`] (a
/// peer-supplied `@eve` is hidden like a split-hidden user).
pub fn reachable(user: &User, visible: &BTreeSet<ServerId>) -> bool {
    attached(user, visible) && is_valid_nick(&user.nick)
}

/// `u` as a client is shown it under the network `settings`.
pub fn shown_user(u: &User, settings: &NetSettings) -> ShownUser {
    ShownUser {
        nick: u.nick.clone(),
        ident: u.ident.clone(),
        host: rules::displayed_host(u, settings).into_owned(),
        server: Some(u.owner.server),
        account: u.account.clone(),
        away: u.away.clone(),
        realname: u.realname.clone(),
        oper: u.shows_oper(),
    }
}

pub(crate) mod scope;

#[cfg(test)]
mod tests;
