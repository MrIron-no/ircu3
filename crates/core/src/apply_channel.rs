//! Channel apply rules (design). Ban exceptions (`+e`) count only while the applied network config
//! enables them ([`rules::ban_exceptions`]). Called from `apply` once the generation fence has passed.
//!
//! "Last writer wins" means last applied in total order: there are no per-field stamps. An op,
//! kick or mode is valid only if the actor held op at that point of the order, so a log rewind
//! voids everything that relied on an op that no longer exists, transitively.

use std::collections::BTreeSet;

use crate::event::{ChanFlag, Event, ModeChange, UserModeChange};
use crate::ids::SessionId;
use crate::rules;
use crate::state::{Channel, ListEntry, Membership, State, Topic};

/// Removes `session` from every channel in `channels` (its `User::channels`), deleting channels
/// left empty. The caller removes the user itself.
pub(crate) fn leave_all(state: &mut State, session: SessionId, channels: &BTreeSet<String>) {
    for key in channels {
        remove_member(state, key, session);
    }
}

pub(crate) fn join(
    state: &mut State,
    event: &Event,
    session: SessionId,
    name: &str,
    key: Option<&str>,
) {
    let Some(user) = state.users.get(&session) else {
        return;
    };
    if !rules::valid_channel_name(name) {
        return;
    }
    // An active BADCHAN G-line keeps everyone but operators out (ircu2 `m_join.c` 170-175).
    if user.oper.is_none()
        && state
            .glines
            .find_channel(name, event.stamp.wall_ms)
            .is_some()
    {
        return;
    }
    let exceptions = rules::ban_exceptions(state);
    let settings = rules::settings(state).into_owned();
    let folded = rules::casefold_rfc1459(name);
    // A service member's pseudo-user joins as a user of a U-lined server over P10. A channel it creates gives it
    // ops, as a services `CREATE` does (ircu2 `m_create.c`: the creator joins with `CHFL_CHANOP`). With the grant's
    // `channel.join` (at this point of the log) the join checks of an existing channel are skipped, as `ms_join`
    // (`m_join.c`) never runs them. Channel name validity and BADCHAN are kept as above.
    let service = crate::service::authoring_grant(state, event)
        .filter(|_| user.owner.server == event.origin.server);
    let unchecked = service.is_some_and(|g| g.has(crate::service::Scope::ChannelJoin));
    match state.channels.get_mut(&folded) {
        None => {
            state.channels.insert(
                folded.clone(),
                Channel {
                    name: name.to_owned(),
                    created: event.stamp,
                    members: [(
                        session,
                        Membership {
                            op: true,
                            voice: false,
                            delayed: false,
                        },
                    )]
                    .into(),
                    modes: rules::DEFAULT_CHANNEL_MODES,
                    topic: None,
                    bans: Default::default(),
                    excepts: Default::default(),
                    invites: Default::default(),
                },
            );
        }
        // An existing channel never gives op on join, even if every member is split-hidden.
        Some(chan) => {
            if chan.members.contains_key(&session) {
                return;
            }
            let invited = chan.invites.remove(&session);
            if !unchecked
                && rules::can_join(chan, user, key, invited, &settings, exceptions).is_err()
            {
                return;
            }
            // A join to a `+D` channel is delayed (ircu2 `channel.c` 3705).
            let delayed = chan.modes.del_joins;
            chan.members.insert(
                session,
                Membership {
                    delayed,
                    ..Membership::default()
                },
            );
        }
    }
    if let Some(user) = state.users.get_mut(&session) {
        user.channels.insert(folded);
    }
}

/// The `State::channels` key of `name` (casefolded) for `actor`, or `None` if `actor` is not a user.
pub(crate) fn key_for(state: &State, actor: SessionId, name: &str) -> Option<String> {
    state
        .users
        .contains_key(&actor)
        .then(|| rules::casefold_rfc1459(name))
}

pub(crate) fn part(state: &mut State, session: SessionId, name: &str) {
    if let Some(key) = key_for(state, session, name) {
        remove_member(state, &key, session);
    }
}

/// The actor must be an op and the target a member. A channel service (`+k`) cannot be kicked (ircu2
/// `m_kick.c` 133-135, `ERR_ISCHANSERVICE`).
pub(crate) fn kick(state: &mut State, actor: SessionId, name: &str, target: SessionId) {
    let Some(folded) = key_for(state, actor, name) else {
        return;
    };
    if is_channel_service(state, target) {
        return;
    }
    let Some(chan) = state.channels.get(&folded) else {
        return;
    };
    if is_op(chan, actor) && chan.members.contains_key(&target) {
        remove_member(state, &folded, target);
    }
}

/// The actor must be a member, an op under `+t`, and able to send to the channel ([`rules::member_can_send`]), with or
/// without `+t` (IRCu `m_topic`). A delayed member who changes the topic is revealed (ircu2 `m_topic.c` 84-87).
pub(crate) fn topic(state: &mut State, event: &Event, actor: SessionId, name: &str, text: &str) {
    let Some(user) = state.users.get(&actor) else {
        return;
    };
    let exceptions = rules::ban_exceptions(state);
    let settings = rules::settings(state).into_owned();
    let Some(chan) = state.channels.get_mut(&rules::casefold_rfc1459(name)) else {
        return;
    };
    let Some(&m) = chan.members.get(&actor) else {
        return;
    };
    if chan.modes.topic_ops && !m.op {
        return;
    }
    if !rules::member_can_send(chan, m, user, &settings, exceptions) {
        return;
    }
    // IRCu's `newtopic` (`ircd_strncmp`, case-insensitive): re-setting the same topic reveals nobody.
    let old = chan.topic.as_ref().map_or("", |t| t.text.as_str());
    let changed = rules::casefold_rfc1459(old) != rules::casefold_rfc1459(text);
    if changed && let Some(mem) = chan.members.get_mut(&actor) {
        mem.delayed = false;
    }
    chan.topic = (!text.is_empty()).then(|| Topic {
        text: text.to_owned(),
        set_by: format!("{}!{}@{}", user.nick, user.ident, user.host),
        set_at: event.stamp,
    });
}

/// The actor must be an op, with or without `+i` (IRCu `m_invite`).
pub(crate) fn invite(state: &mut State, actor: SessionId, name: &str, target: SessionId) {
    if !state.users.contains_key(&target) {
        return;
    }
    let Some(key) = key_for(state, actor, name) else {
        return;
    };
    let Some(chan) = state.channels.get_mut(&key) else {
        return;
    };
    if !is_op(chan, actor) {
        return;
    }
    if !chan.members.contains_key(&target) {
        chan.invites.insert(target);
    }
}

/// All-or-nothing on the actor's op, checked once before any change; each change then applies in
/// order (an actor may de-op itself and still apply the rest of the event). `+R`/`-R` is not a user's to
/// change (ircu2 `channel.c` 3347-3350, only `OperMode` may) and is skipped, and so is the `-o` of a channel service
/// (`+k`, `channel.c` 3241-3256: only a forced deop, `OperMode`, goes through).
pub(crate) fn mode(
    state: &mut State,
    event: &Event,
    actor: SessionId,
    name: &str,
    changes: &[ModeChange],
) {
    let Some(setter) = state.users.get(&actor).map(|u| u.nick.clone()) else {
        return;
    };
    let exceptions = rules::ban_exceptions(state);
    let services: Vec<SessionId> = changes
        .iter()
        .filter_map(|c| match c {
            ModeChange::Op { target, on: false } if is_channel_service(state, *target) => {
                Some(*target)
            }
            _ => None,
        })
        .collect();
    let Some(chan) = state.channels.get_mut(&rules::casefold_rfc1459(name)) else {
        return;
    };
    if !is_op(chan, actor) {
        return;
    }
    for change in changes {
        let skip = match change {
            ModeChange::Flag {
                flag: ChanFlag::Registered,
                ..
            } => true,
            ModeChange::Op { target, on: false } => services.contains(target),
            _ => false,
        };
        if skip {
            continue;
        }
        apply_change(chan, event, &setter, change, exceptions);
    }
}

/// `exceptions`: ban exceptions are enabled ([`rules::ban_exceptions`]); while they are not, `+e`/`-e` change nothing.
/// A ban or except list keeps at most [`rules::LIST_CEILING`] entries, whatever the source.
pub(crate) fn apply_change(
    chan: &mut Channel,
    event: &Event,
    setter: &str,
    change: &ModeChange,
    exceptions: bool,
) {
    let m = &mut chan.modes;
    match change {
        ModeChange::Flag { flag, on } => match flag {
            ChanFlag::InviteOnly => {
                // `mode_parse` (ircu2 `channel.c`) drops the invites when `+i` goes off.
                if m.invite_only && !*on {
                    chan.invites.clear();
                }
                chan.modes.invite_only = *on;
            }
            ChanFlag::Moderated => m.moderated = *on,
            ChanFlag::NoExternal => m.no_external = *on,
            ChanFlag::TopicOps => m.topic_ops = *on,
            ChanFlag::Secret => {
                m.secret = *on;
                if *on {
                    m.private = false;
                }
            }
            ChanFlag::Private => {
                m.private = *on;
                if *on {
                    m.secret = false;
                }
            }
            ChanFlag::RegOnly => m.reg_only = *on,
            ChanFlag::DelJoins => m.del_joins = *on,
            ChanFlag::Registered => m.registered = *on,
            ChanFlag::NoColour => m.no_colour = *on,
            ChanFlag::NoCtcp => m.no_ctcp = *on,
            ChanFlag::NoPartMsgs => m.no_part_msgs = *on,
            ChanFlag::ModerateNoReg => m.moderate_noreg = *on,
            ChanFlag::TlsOnly => m.tls_only = *on,
        },
        ModeChange::Key(key) => m.key = key.clone(),
        ModeChange::Limit(Some(0)) => {}
        ModeChange::Limit(limit) => m.limit = *limit,
        ModeChange::Op { target, on } => {
            if let Some(mem) = chan.members.get_mut(target) {
                mem.op = *on;
                // Op or voice reveals a delayed member (ircu2 `RevealDelayedJoin`).
                mem.delayed &= !*on;
            }
        }
        ModeChange::Voice { target, on } => {
            if let Some(mem) = chan.members.get_mut(target) {
                mem.voice = *on;
                mem.delayed &= !*on;
            }
        }
        ModeChange::Ban { mask, on } => {
            set_list_entry(&mut chan.bans, event, setter, mask, *on);
        }
        ModeChange::Except { .. } if !exceptions => {}
        ModeChange::Except { mask, on } => {
            set_list_entry(&mut chan.excepts, event, setter, mask, *on);
        }
    }
}

/// On: insert under the casefolded mask if absent and the list holds fewer than [`rules::LIST_CEILING`]. Off: remove.
fn set_list_entry(
    list: &mut std::collections::BTreeMap<String, ListEntry>,
    event: &Event,
    setter: &str,
    mask: &str,
    on: bool,
) {
    let key = rules::casefold_rfc1459(mask);
    if !on {
        list.remove(&key);
    } else if !list.contains_key(&key) && list.len() < rules::LIST_CEILING {
        list.insert(
            key,
            ListEntry {
                mask: mask.to_owned(),
                set_by: setter.to_owned(),
                set_at: event.stamp,
            },
        );
    }
}

/// Each change in order, if the user exists. `Invisible` is set here; every other variant goes to
/// `apply_user::mode_change`.
pub(crate) fn user_mode(
    state: &mut State,
    event: &Event,
    session: SessionId,
    changes: &[UserModeChange],
) {
    for change in changes {
        match change {
            UserModeChange::Invisible { on } => {
                if let Some(user) = state.users.get_mut(&session) {
                    user.invisible = *on;
                }
            }
            _ => crate::apply_user::mode_change(state, event, session, change),
        }
    }
}

/// `ChannelReveal`: the delayed member `session` of the channel becomes visible (IRCu's
/// `RevealDelayedJoin`). The member's server emits it before relaying a message from a delayed member (ircu2
/// `ircd_relay.c` `RevealDelayedJoinIfNeeded`), so receivers apply it before they see the message.
pub(crate) fn reveal(state: &mut State, session: SessionId, name: &str) {
    let Some(key) = key_for(state, session, name) else {
        return;
    };
    if let Some(m) = state
        .channels
        .get_mut(&key)
        .and_then(|c| c.members.get_mut(&session))
    {
        m.delayed = false;
    }
}

pub(crate) fn away(state: &mut State, session: SessionId, message: Option<&str>) {
    if let Some(user) = state.users.get_mut(&session) {
        user.away = message.map(str::to_owned);
    }
}

/// `session` is a channel service (`+k`, IRCu `IsChannelService`).
fn is_channel_service(state: &State, session: SessionId) -> bool {
    state.users.get(&session).is_some_and(|u| u.umodes.chserv)
}

pub(crate) fn is_op(chan: &Channel, session: SessionId) -> bool {
    chan.members.get(&session).is_some_and(|m| m.op)
}

/// Removes `session` from the channel under folded `key` (if a member), updates the reverse
/// index and deletes the channel when it becomes empty.
pub(crate) fn remove_member(state: &mut State, key: &str, session: SessionId) {
    let Some(chan) = state.channels.get_mut(key) else {
        return;
    };
    if chan.members.remove(&session).is_none() {
        return;
    }
    if chan.members.is_empty() {
        state.channels.remove(key);
    }
    if let Some(user) = state.users.get_mut(&session) {
        user.channels.remove(key);
    }
}
