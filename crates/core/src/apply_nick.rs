//! Users and nicks: `UserConnect`/`UserRegister` (and through `apply_user::introduce` `UserIntroduce`), `NickChange`
//! and `UserQuit` (`remove_user`), with the nick-collision rule (guest nick, then the 32-hex fallback). Called from
//! `apply::apply_with` once the generation fence, the rules-version gates and membership have passed.

use std::collections::BTreeSet;

use crate::apply_channel;
use crate::event::Event;
use crate::ids::{Generation, SessionId};
use crate::rules;
use crate::state::{State, User};

/// `UserConnect` (legacy: empty realname, no account) and `UserRegister` (and, with what it adds,
/// `UserIntroduce`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn user_connect(
    state: &mut State,
    event: &Event,
    session: SessionId,
    nick: &str,
    ident: &str,
    host: &str,
    realname: &str,
    account: Option<&str>,
    invisible: bool,
) {
    // [C6] Late UserConnect from an incarnation that has since restarted.
    // Quirk: `restarted` saturates at u64::MAX, so after a restart of incarnation u64::MAX a late
    // connect from that same incarnation is not `<` and is accepted. Unreachable in practice.
    if state
        .restarted
        .get(&event.origin.server)
        .is_some_and(|r| event.origin.incarnation < *r)
    {
        return;
    }
    if state.users.contains_key(&session) {
        return;
    }
    let display = choose_nick(state, session, nick);
    state
        .nicks
        .insert(rules::casefold_rfc1459(&display), session);
    state.users.insert(
        session,
        User {
            nick: display,
            ident: ident.to_owned(),
            host: host.to_owned(),
            owner: event.origin,
            generation: event.session.map_or(Generation(0), |(_, g)| g),
            realname: realname.to_owned(),
            account: account.map(str::to_owned),
            away: None,
            channels: BTreeSet::new(),
            invisible,
            nick_ts: event.stamp,
            hydra: None,
            ip: String::new(),
            umodes: Default::default(),
            oper: None,
            silence: Vec::new(),
            resume: None,
            bot: false,
            account_meta: Default::default(),
            connected_ms: event.stamp.wall_ms,
        },
    );
    state.user_index.set(session, "", host);
    state.numnicks.sync(
        session,
        crate::numnick::NumnickHome::Member(event.origin.server),
    );
}

pub(crate) fn nick_change(state: &mut State, event: &Event, session: SessionId, nick: &str) {
    let Some(old) = state.users.get(&session).map(|u| u.nick.clone()) else {
        return;
    };
    remove_mapping(state, &old, session);
    let display = choose_nick(state, session, nick);
    state
        .nicks
        .insert(rules::casefold_rfc1459(&display), session);
    if let Some(user) = state.users.get_mut(&session) {
        user.nick = display;
        user.nick_ts = event.stamp;
    }
}

/// Display nick `session` ends up with when asking for `nick`: the nick itself if its casefolded
/// form is not held by another session and is not another session's reserved fallback, else the
/// guest nick, else the 32-hex fallback.
fn choose_nick(state: &State, session: SessionId, nick: &str) -> String {
    if !held_by_other(state, nick, session) && !rules::is_foreign_fallback(nick, session) {
        return nick.to_owned();
    }
    let guest = rules::guest_nick(session);
    if !held_by_other(state, &guest, session) {
        return guest;
    }
    // Collision-free by construction: a fallback can only be held by its own session, because
    // requested nicks that are another session's fallback are refused above, and guest nicks
    // (12 hex) never have the 32-hex shape.
    rules::guest_nick_fallback(session)
}

fn held_by_other(state: &State, nick: &str, session: SessionId) -> bool {
    state
        .nicks
        .get(&rules::casefold_rfc1459(nick))
        .is_some_and(|holder| *holder != session)
}

/// Removes the mapping of `nick` only if it belongs to `session`.
fn remove_mapping(state: &mut State, nick: &str, session: SessionId) {
    let key = rules::casefold_rfc1459(nick);
    if state.nicks.get(&key) == Some(&session) {
        state.nicks.remove(&key);
    }
}

/// Removes the user (from its channels and the nick index) and its P10 record.
pub(crate) fn remove_user(state: &mut State, session: SessionId) {
    if let Some(user) = state.users.remove(&session) {
        state.user_index.remove(session);
        apply_channel::leave_all(state, session, &user.channels);
        remove_mapping(state, &user.nick, session);
        state.p10.remove_user(session);
        state.numnicks.remove(session);
    }
}

/// Removes `target` for a `KILL` with `reason`. A soft user (`rules::is_soft`) also leaves a tombstone in
/// `State::soft_kills`, so the kill stands when its own side merges back with a copy of it.
pub(crate) fn kill_user(state: &mut State, target: SessionId, reason: &str) {
    if let Some(u) = state.users.get(&target)
        && rules::is_soft(state, u)
    {
        let server = u.owner.server;
        state.soft_kills.insert(
            target,
            crate::state::SoftKill {
                server,
                reason: reason.to_owned(),
            },
        );
    }
    remove_user(state, target);
}

/// `session` takes `nick` (the caller settled any collision) with the nick TS `nick_ts` (P10 nick changes).
pub(crate) fn rename(
    state: &mut State,
    session: SessionId,
    nick: &str,
    nick_ts: crate::hlc::Stamp,
) {
    let Some(old) = state.users.get(&session).map(|u| u.nick.clone()) else {
        return;
    };
    remove_mapping(state, &old, session);
    state.nicks.insert(rules::casefold_rfc1459(nick), session);
    if let Some(user) = state.users.get_mut(&session) {
        user.nick = nick.to_owned();
        user.nick_ts = nick_ts;
    }
}
