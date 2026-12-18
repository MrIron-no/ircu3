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
use crate::apply_user;
use crate::event::{ChanFlag, Event, ModeChange, Payload, ServiceAct};
use crate::rules;
use crate::service::{self, Authority, Scope, ServiceGrant};
use crate::state::{State, Topic};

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
        ServiceAct::Mode { channel, changes } | ServiceAct::OpMode { channel, changes } => {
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
