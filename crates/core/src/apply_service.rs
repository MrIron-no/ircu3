//! Service members (docs/design/service-members.md): apply of the events a service member's origin authors.
//! `apply` calls [`apply`] for every such event, after the generation fence, the rules-version gates and membership,
//! before the owner's-server check (a scoped act may name a user the service does not own: `account.set`,
//! `user.mode`).
//!
//! [`crate::service::check`] decides first, against the grant of the config applied at this point of the log. A
//! refused event changes nothing. An `Ordinary` event goes through the ordinary path (`super::apply` with the service
//! check done); a `Forced` one applies here with the scope's authority instead of the actor's channel operator or
//! operator status, with IRCu's other rules kept (a channel service `+k` is never kicked or killed; G-line and jupe
//! lifecycles are `apply_ban`'s, but a service's jupe deactivation never creates an inactive jupe).
//!
//! A server-sourced act (`Payload::ServiceAct`) names the service's server as its setter (a ban's, a G-line's, a
//! jupe's, a topic's, an S-line's), as IRCu records a server's; one with a source pseudo-user (`by`) applies as that
//! pseudo-user's forced event (`Event::presented`), which names the pseudo-user.

use crate::apply;
use crate::apply_ban;
use crate::apply_channel;
use crate::apply_oper;
use crate::apply_p10;
use crate::apply_user;
use crate::event::{ChanFlag, Event, ModeChange, Payload, ServiceAct};
use crate::ids::SessionId;
use crate::p10::strict::{self, BurstChannel};
use crate::rules;
use crate::service::{self, Authority, Scope, ServiceGrant};
use crate::state::{Channel, ChannelModes, Membership, State, Topic};

/// What `apply` does with a service member's event after the service check.
pub(crate) enum Outcome {
    /// Refused or applied here: done.
    Done,
    /// Apply it on the ordinary path (the owner's-server check and the payload's own rules).
    Ordinary,
}

/// The service check of `event` (authored by the service whose grant is `grant`), and a forced act applied.
pub(crate) fn apply(state: &mut State, grant: &ServiceGrant, event: &Event) -> Outcome {
    match service::check(state, grant, event) {
        Err(_) => Outcome::Done,
        Ok(Authority::Ordinary) => Outcome::Ordinary,
        Ok(Authority::Forced) => {
            forced(state, grant, event);
            Outcome::Done
        }
    }
}

fn forced(state: &mut State, grant: &ServiceGrant, event: &Event) {
    if let Payload::ServiceAct {
        act: ServiceAct::ModeTs { channel, ts, .. } | ServiceAct::OpModeTs { channel, ts, .. },
        ..
    } = &event.payload
    {
        adopt_mode_ts(state, event, channel, *ts);
    }
    match &event.payload {
        Payload::UserMode { session, changes } => {
            apply_channel::user_mode(state, event, *session, changes);
        }
        Payload::ChannelKick {
            session,
            channel,
            target,
            ..
        } => {
            if !state.users.contains_key(session)
                || state.users.get(target).is_some_and(|t| t.umodes.chserv)
            {
                return;
            }
            let key = rules::casefold_rfc1459(channel);
            if state
                .channels
                .get(&key)
                .is_some_and(|c| c.members.contains_key(target))
            {
                apply_channel::remove_member(state, &key, *target);
            }
        }
        Payload::ChannelTopic {
            session,
            channel,
            text,
        } => {
            let Some(user) = state.users.get(session) else {
                return;
            };
            let set_by = format!("{}!{}@{}", user.nick, user.ident, user.host);
            if let Some(chan) = state.channels.get_mut(&rules::casefold_rfc1459(channel)) {
                chan.topic = (!text.is_empty()).then(|| Topic {
                    text: text.clone(),
                    set_by,
                    set_at: event.stamp,
                });
            }
        }
        Payload::ChannelMode {
            session,
            channel,
            changes,
        }
        | Payload::OperMode {
            session,
            channel,
            changes,
        } => {
            let register = grant.has(Scope::ChannelRegister);
            let kept: Vec<ModeChange> = changes
                .iter()
                .filter(|c| {
                    register
                        || !matches!(
                            c,
                            ModeChange::Flag {
                                flag: ChanFlag::Registered,
                                ..
                            }
                        )
                })
                .cloned()
                .collect();
            apply_oper::forced_mode(state, event, *session, channel, &kept);
        }
        Payload::ClearMode {
            session,
            channel,
            modes,
        } => {
            if !state.users.contains_key(session) {
                return;
            }
            if let Some(chan) = state.channels.get_mut(&rules::casefold_rfc1459(channel)) {
                apply_oper::clear_letters(chan, modes);
            }
        }
        Payload::UserAccount {
            session,
            account,
            id,
            flags,
        } => apply_user::account(state, *session, account, *id, *flags),
        Payload::UserKill {
            session,
            target,
            reason,
        } => {
            if state.users.contains_key(session) && state.users.contains_key(target) {
                apply::kill_user(state, *target, reason);
            }
        }
        Payload::GlineSet {
            session,
            mask,
            reason,
            expire_ms,
            lifetime_ms,
            active,
        } => {
            let Some(user) = state.users.get(session) else {
                return;
            };
            let Some(given) = rules::make_gline(
                mask,
                reason,
                *expire_ms,
                *lifetime_ms,
                active.unwrap_or(true),
                &user.nick,
                event.stamp,
            ) else {
                return;
            };
            apply_ban::gline_apply(state, event.stamp.wall_ms, given, *active);
        }
        Payload::JupeSet {
            session,
            server,
            reason,
            expire_ms,
            active,
        } => {
            let Some(nick) = state.users.get(session).map(|u| u.nick.clone()) else {
                return;
            };
            jupe(state, event, &nick, server, reason, *expire_ms, *active);
        }
        Payload::ChannelInvite {
            session,
            channel,
            target,
        } => {
            if state.users.contains_key(session) {
                invite(state, channel, *target);
            }
        }
        Payload::ServiceAct {
            act:
                ServiceAct::BurstJoin {
                    channel,
                    ts,
                    modes,
                    op,
                    voice,
                },
            by: Some(by),
        } => burst_join(state, event, *by, channel, *ts, modes, (*op, *voice)),
        // With a source pseudo-user, as that pseudo-user's forced event (its setter is the pseudo-user).
        Payload::ServiceAct { act, by: Some(by) } if act.as_pseudo_user(*by).is_some() => {
            forced(state, grant, &event.presented());
        }
        Payload::ServiceAct { act, .. } => server_act(state, grant, event, act),
        // `service::check` forces nothing else.
        _ => {}
    }
}

/// An act of the service's server: the scope stands in for the actor, the server's client-facing name is the setter
/// IRCu shows (a ban's, a G-line's, a topic's); a user `OPMODE +o` grants a class of the grant's `oper_classes`.
fn server_act(state: &mut State, grant: &ServiceGrant, event: &Event, act: &ServiceAct) {
    let setter = state
        .network
        .as_ref()
        .and_then(|n| n.member(event.origin.server).map(|m| n.client_name(m)))
        .unwrap_or_default();
    match act {
        ServiceAct::Mode { channel, changes }
        | ServiceAct::OpMode { channel, changes }
        | ServiceAct::ModeTs {
            channel, changes, ..
        }
        | ServiceAct::OpModeTs {
            channel, changes, ..
        } => {
            apply_oper::forced_mode_as(state, event, &setter, channel, changes);
        }
        ServiceAct::ClearMode { channel, modes } => {
            if let Some(chan) = state.channels.get_mut(&rules::casefold_rfc1459(channel)) {
                apply_oper::clear_letters(chan, modes);
            }
        }
        ServiceAct::Kill { target, reason } => {
            if state.users.contains_key(target) {
                apply::kill_user(state, *target, reason);
            }
        }
        ServiceAct::Gline {
            mask,
            reason,
            expire_ms,
            lifetime_ms,
            active,
        } => {
            let Some(given) = rules::make_gline(
                mask,
                reason,
                *expire_ms,
                *lifetime_ms,
                active.unwrap_or(true),
                &setter,
                event.stamp,
            ) else {
                return;
            };
            apply_ban::gline_apply(state, event.stamp.wall_ms, given, *active);
        }
        ServiceAct::Jupe {
            server,
            reason,
            expire_ms,
            active,
        } => jupe(state, event, &setter, server, reason, *expire_ms, *active),
        ServiceAct::Kick {
            channel, target, ..
        } => {
            if state.users.get(target).is_some_and(|t| t.umodes.chserv) {
                return;
            }
            let key = rules::casefold_rfc1459(channel);
            if state
                .channels
                .get(&key)
                .is_some_and(|c| c.members.contains_key(target))
            {
                apply_channel::remove_member(state, &key, *target);
            }
        }
        ServiceAct::Topic { channel, text } => {
            if let Some(chan) = state.channels.get_mut(&rules::casefold_rfc1459(channel)) {
                chan.topic = (!text.is_empty()).then(|| Topic {
                    text: text.clone(),
                    set_by: setter,
                    set_at: event.stamp,
                });
            }
        }
        ServiceAct::Invite { channel, target } => invite(state, channel, *target),
        ServiceAct::UserOpMode {
            target,
            mode,
            class,
        } => {
            // `service::check` refused a `+o` whose class the grant does not allow.
            let class = grant.oper_class_for(class.as_deref()).unwrap_or_default();
            let given = crate::oper::OperGrant::ServiceMember {
                class: class.to_owned(),
                by: event.origin.server,
            };
            apply_user::user_opmode(state, event, *target, *mode, given);
        }
        // A pseudo-user's only (`service::check`), applied by `burst_join`.
        ServiceAct::BurstJoin { .. } => {}
        ServiceAct::Sline {
            pattern,
            active,
            expire,
            types,
        } => {
            crate::sline::apply(
                state,
                event.stamp.wall_ms,
                crate::sline::Sline {
                    pattern: pattern.clone(),
                    active: *active,
                    lastmod: event.stamp,
                    expire: *expire,
                    types: *types,
                    set_by: setter,
                },
            );
        }
    }
}

/// The timestamp of a service's channel `MODE` (`ServiceAct::ModeTs`'s `ts`, which `service::check` refused when newer
/// than the channel's): an older one becomes the channel's, as a P10 server's `MODE` timestamp (`apply_p10`'s `mode`,
/// [`strict::mode_ts`]), and nothing is wiped.
fn adopt_mode_ts(state: &mut State, event: &Event, channel: &str, ts: u64) {
    if let Some(chan) = state.channels.get_mut(&rules::casefold_rfc1459(channel))
        && let strict::ModeTs::Adopt(t) = strict::mode_ts(strict::ts_of(chan.created), Some(ts))
    {
        chan.created = apply_p10::ts_stamp(event.origin, t);
    }
}

/// `ServiceAct::BurstJoin` of pseudo-user `by`: one member of an ircu2 `BURST` (`m_burst.c` `ms_burst`, core's
/// [`strict::burst`]) whose TS is `ts`, clamped to the channel's as GNUWorld clamps it (`server.cc` 1452-1458), with
/// `modes` and no bans: a missing channel is created at `ts` (none: the event's stamp) with `modes`; the channel's TS
/// merges the modes and adds the status; an older one wipes the channel's modes, bans, ban exceptions, topic and
/// every member's status first (`service::check` asked for `channel.burst.ts`), and with net-ride modes (`+i`, `+k`
/// with another key, `+r`, `+Z`) the mesh's members they would not have let in are kicked as Net Riders (`m_burst.c`
/// 290-321, [`apply_p10::rider_traits`]): ircu2 servers kick only their own users, so the P10 side's members stay
/// until their servers' `KICK`s come back, and the pseudo-user itself is never one. The pseudo-user's `+D` join is
/// delayed without a status, as a bursted member is (`write_back` in `apply_p10`).
fn burst_join(
    state: &mut State,
    event: &Event,
    by: SessionId,
    name: &str,
    ts: Option<u64>,
    modes: &ChannelModes,
    (op, voice): (bool, bool),
) {
    if !state.users.contains_key(&by) || !rules::valid_channel_name(name) {
        return;
    }
    let ts = ts.filter(|t| *t != 0);
    let key = rules::casefold_rfc1459(name);
    let mut chan = match state.channels.get(&key) {
        Some(chan) => chan.clone(),
        None => Channel {
            name: name.to_owned(),
            created: ts.map_or(event.stamp, |t| apply_p10::ts_stamp(event.origin, t)),
            members: Default::default(),
            modes: modes.clone(),
            topic: None,
            bans: Default::default(),
            excepts: Default::default(),
            invites: Default::default(),
        },
    };
    if !chan.members.is_empty() {
        let chan_ts = strict::ts_of(chan.created);
        let ours = BurstChannel {
            ts: chan_ts,
            modes: chan.modes.clone(),
            members: chan
                .members
                .iter()
                .map(|(s, m)| (*s, (m.op, m.voice)))
                .collect(),
            bans: chan.bans.keys().cloned().collect(),
        };
        let theirs = BurstChannel {
            ts: ts.map_or(chan_ts, |t| t.min(chan_ts)),
            modes: modes.clone(),
            members: [(by, (op, voice))].into(),
            bans: Default::default(),
        };
        // The joining pseudo-user is the burst's own member, never a rider.
        let out = strict::burst(&ours, &theirs, |sid| {
            (*sid != by)
                .then(|| apply_p10::rider_traits(state, *sid))
                .flatten()
        });
        for rider in &out.riders {
            chan.members.remove(rider);
            if let Some(u) = state.users.get_mut(rider) {
                u.channels.remove(&key);
            }
        }
        if out.channel.ts != chan_ts {
            chan.created = apply_p10::ts_stamp(event.origin, out.channel.ts);
        }
        if out.wiped {
            chan.topic = None;
            chan.excepts.clear();
        }
        if out.net_ride {
            chan.invites.clear();
        }
        chan.modes = out.channel.modes;
        chan.bans.retain(|k, _| out.channel.bans.contains(k));
        for (sid, (op, voice)) in &out.channel.members {
            if let Some(m) = chan.members.get_mut(sid) {
                m.op = *op;
                m.voice = *voice;
                m.delayed &= !(*op || *voice);
            }
        }
    }
    if !chan.members.contains_key(&by) {
        chan.members.insert(
            by,
            Membership {
                op,
                voice,
                delayed: chan.modes.del_joins && !op && !voice,
            },
        );
    }
    chan.invites.remove(&by);
    state.channels.insert(key.clone(), chan);
    if let Some(u) = state.users.get_mut(&by) {
        u.channels.insert(key);
    }
}

/// A service's jupe change (`apply_ban::jupe_apply`'s rules), except that deactivating a server without a live jupe
/// changes nothing: a service's deactivation is a removal, never a new inactive jupe.
#[allow(clippy::too_many_arguments)]
fn jupe(
    state: &mut State,
    event: &Event,
    set_by: &str,
    server: &str,
    reason: &str,
    expire_ms: u64,
    active: bool,
) {
    let now = event.stamp.wall_ms;
    let live = state
        .jupes
        .get(&server.to_ascii_lowercase())
        .is_some_and(|j| j.expire_ms > now);
    if !active && !live {
        return;
    }
    apply_ban::jupe_apply(
        state,
        now,
        event.stamp,
        set_by,
        server,
        reason,
        expire_ms,
        active,
    );
}

/// A forced invite of `target` to `channel` (IRCu's invite list, which lets it join past `+i`): the channel exists and
/// the target is a user not on it.
fn invite(state: &mut State, channel: &str, target: crate::ids::SessionId) {
    if !state.users.contains_key(&target) {
        return;
    }
    if let Some(chan) = state.channels.get_mut(&rules::casefold_rfc1459(channel))
        && !chan.members.contains_key(&target)
    {
        chan.invites.insert(target);
    }
}
