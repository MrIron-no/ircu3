//! Users and nicks: `UserConnect`/`UserRegister` (and through `apply_user::introduce` `UserIntroduce`), `NickChange`
//! and `UserQuit` (`remove_user`), with IRCu's nick-collision rule ([`claim_nick`]), which the P10 border's `NICK`s
//! use too. Called from `apply::apply_with` once the generation fence, the rules-version gates and membership have
//! passed.

use std::collections::BTreeSet;

use crate::apply_channel;
use crate::event::Event;
use crate::ids::{Generation, SessionId};
use crate::merge::KillReason;
use crate::p10::strict::{self, Collision, NickClaim};
use crate::rules;
use crate::state::{State, User};

/// `UserConnect` (legacy: empty realname, no account, no IP) and `UserRegister` (and, with what it adds,
/// `UserIntroduce`, which passes the user's `ip`). A nick another session holds collides ([`claim_nick`]).
#[allow(clippy::too_many_arguments)]
pub(crate) fn user_connect(
    state: &mut State,
    event: &Event,
    session: SessionId,
    nick: &str,
    ident: &str,
    host: &str,
    ip: &str,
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
    let claim = NickClaim {
        ts: strict::ts_of(event.stamp),
        ident,
        ip,
    };
    if !claim_nick(state, session, nick, claim, false) {
        return;
    }
    state.nicks.insert(rules::casefold_rfc1459(nick), session);
    state.users.insert(
        session,
        User {
            nick: nick.to_owned(),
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
            ip: ip.to_owned(),
            umodes: Default::default(),
            oper: None,
            silence: Vec::new(),
            resume: None,
            bot: false,
            account_meta: Default::default(),
            connected_ms: event.stamp.wall_ms,
        },
    );
    state.user_index.set(session, ip, host);
    state.user_index.set_owner(session, event.origin);
    state.numnicks.sync(
        session,
        crate::numnick::NumnickHome::Member(event.origin.server),
    );
}

/// `NickChange`: a change of case applies; a nick another session holds collides ([`claim_nick`]), which may kill
/// the changer, the holder or both. The nick TS becomes the event's stamp.
pub(crate) fn nick_change(state: &mut State, event: &Event, session: SessionId, nick: &str) {
    let Some(u) = state.users.get(&session) else {
        return;
    };
    let (ident, ip) = (u.ident.clone(), u.ip.clone());
    let claim = NickClaim {
        ts: strict::ts_of(event.stamp),
        ident: &ident,
        ip: &ip,
    };
    if claim_nick(state, session, nick, claim, false) {
        rename(state, session, nick, event.stamp);
    }
}

/// The nick collision of `session`'s `claim` for `nick` (a new user's introduction, or a user's nick change), as
/// ircu2's `ms_nick` (`m_nick.c` 408-497) between two servers: when another session holds `nick` (casefolded),
/// [`strict::nick_collision`] decides by nick TS (seconds) and whether user name or IP differ, and the losers are
/// killed ([`kill_collided`]) with IRCu's reason (`m_nick.c` 436): `overruled by older nick` when they differ,
/// `nick collision from same user@host` when not. A losing user goes; a losing new user is never added. True when
/// `session` may take the nick (no holder, or the holder died alone). `at_p10`: the claim is a P10 `NICK`.
///
/// A Hydra session is one user whatever its connections: a collision kills it whole, as a `KILL` does.
pub(crate) fn claim_nick(
    state: &mut State,
    session: SessionId,
    nick: &str,
    claim: NickClaim,
    at_p10: bool,
) -> bool {
    let Some(holder) = state
        .nicks
        .get(&rules::casefold_rfc1459(nick))
        .copied()
        .filter(|h| *h != session)
    else {
        return true;
    };
    let Some(h) = state.users.get(&holder) else {
        return true;
    };
    let held = NickClaim {
        ts: strict::ts_of(h.nick_ts),
        ident: &h.ident,
        ip: &h.ip,
    };
    let reason = if strict::differ(claim, held) {
        KillReason::OverruledByOlderNick
    } else {
        KillReason::SameUserHost
    };
    match strict::nick_collision(claim, held) {
        Collision::NewDies => {
            kill_collided(state, session, reason, at_p10);
            false
        }
        Collision::OldDies => {
            kill_collided(state, holder, reason, at_p10);
            true
        }
        Collision::BothDie => {
            kill_collided(state, holder, reason.clone(), at_p10);
            kill_collided(state, session, reason, at_p10);
            false
        }
    }
}

/// Removes `session`, a nick collision's loser, and records why in `State::nick_kills`. A new user that loses never
/// becomes a user, so only the record says it was killed. A soft user leaves a tombstone, as for a `KILL`
/// ([`kill_user`]).
fn kill_collided(state: &mut State, session: SessionId, reason: KillReason, at_p10: bool) {
    if state.users.contains_key(&session) {
        kill_user(state, session, reason.text());
    }
    state.nick_kills.record(session, reason, at_p10);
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
        state.tls_fingerprints.remove(&session);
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
