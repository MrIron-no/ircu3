//! Resume apply rules (resume.md): a session with a resume token can be **held** (zero attachments, a
//! replicated deadline) and **taken** by any server whose client presents the token, through the same ownership and
//! generation path as a Hydra promotion. Called from `apply` after
//! the generation fence has passed.
//!
//! Every resume payload carries its session with the session's current generation in `Event::session` (the node
//! stamps it). `ResumeToken` and `ResumeHold` come from the owner's server; `ResumeTake` and `ResumeExpire` from any
//! member server. The deadline is checked against the event's own stamp: a take needs `stamp < until`, an expiry
//! `stamp >= until`, and the total order is by stamp, so exactly one of a racing take and expiry applies.

use crate::apply;
use crate::event::{Event, Payload};
use crate::hlc::Stamp;
use crate::ids::{AttachId, Generation, SessionId};
use crate::state::{Held, ResumeState, State, User};

/// The QUIT reason of an orphaned hold (a `Partition` or `ServerRestarted` lost the session's owner): IRCu's
/// head-in-sand split reason.
pub const ORPHAN_QUIT: &str = "*.net *.split";

/// The user has a resume token: it can be held and resumed.
pub fn resumable(user: &User) -> bool {
    user.resume.is_some()
}

/// The user's hold, if it is held.
pub fn held(user: &User) -> Option<&Held> {
    user.resume.as_ref().and_then(|r| r.held.as_ref())
}

/// The user is held as an orphan (by a `Partition` or `ServerRestarted`, not by its owner).
pub fn orphaned(user: &User) -> bool {
    held(user).is_some_and(|h| h.orphan)
}

/// Applies a resume payload; anything else is ignored.
pub(crate) fn apply(state: &mut State, event: &Event) {
    match &event.payload {
        Payload::ResumeToken {
            session,
            token_hash,
            tls,
            hold_ms,
        } => token(state, event, *session, *token_hash, *tls, *hold_ms),
        Payload::ResumeHold {
            session,
            until_ms,
            quit,
            away,
        } => hold(state, event, *session, *until_ms, quit, away.as_deref()),
        Payload::ResumeTake {
            session,
            old_hash,
            token_hash,
            tls,
        } => take(state, event, *session, old_hash, *token_hash, *tls),
        Payload::ResumeExpire { session, .. } => {
            let Some(user) = current(state, event, *session) else {
                return;
            };
            if held(user).is_some_and(|h| event.stamp.wall_ms >= h.until_ms) {
                apply::remove_user(state, *session);
            }
        }
        _ => {}
    }
}

/// The user `session` names, if the event carries exactly that session at its current generation.
fn current<'a>(state: &'a State, event: &Event, session: SessionId) -> Option<&'a User> {
    let user = state.users.get(&session)?;
    (event.session == Some((session, user.generation))).then_some(user)
}

/// `ResumeToken`: by the owner's server, not while held. `Some` sets the token (keeping nothing of an earlier one),
/// `None` makes the session not resumable.
fn token(
    state: &mut State,
    event: &Event,
    session: SessionId,
    token_hash: Option<[u8; 32]>,
    tls: bool,
    hold_ms: u64,
) {
    let Some(user) = current(state, event, session) else {
        return;
    };
    if user.owner.server != event.origin.server || held(user).is_some() {
        return;
    }
    if let Some(user) = state.users.get_mut(&session) {
        user.resume = token_hash.map(|token_hash| ResumeState {
            token_hash,
            tls,
            hold_ms,
            held: None,
        });
    }
}

/// `ResumeHold`: by the owner's server, for a resumable session not held yet. `away` (BRB's reason) replaces the
/// away message, which a resume restores.
fn hold(
    state: &mut State,
    event: &Event,
    session: SessionId,
    until_ms: u64,
    quit: &str,
    away: Option<&str>,
) {
    let Some(user) = current(state, event, session) else {
        return;
    };
    if user.owner.server != event.origin.server || user.resume.is_none() || held(user).is_some() {
        return;
    }
    let Some(user) = state.users.get_mut(&session) else {
        return;
    };
    let prev_away = away.and(user.away.clone());
    if let Some(a) = away {
        user.away = Some(a.to_owned());
    }
    if let Some(r) = user.resume.as_mut() {
        r.held = Some(Held {
            until_ms,
            quit: quit.to_owned(),
            brb: away.is_some(),
            prev_away,
            orphan: false,
        });
    }
}

/// `ResumeTake`: from any member server of a current incarnation, for a resumable session whose token hash is
/// `old_hash`, before the hold's deadline if held. The origin becomes the owner (generation + 1), the hold ends (a
/// BRB's away restored), the new token's hash replaces the old; a Hydra session's primary becomes this event's
/// attachment and its standbys go. An operator's grant stays with the session.
fn take(
    state: &mut State,
    event: &Event,
    session: SessionId,
    old_hash: &[u8; 32],
    token_hash: [u8; 32],
    tls: bool,
) {
    if state
        .restarted
        .get(&event.origin.server)
        .is_some_and(|r| event.origin.incarnation < *r)
    {
        return;
    }
    let Some(user) = current(state, event, session) else {
        return;
    };
    let Some(r) = &user.resume else {
        return;
    };
    if r.token_hash != *old_hash
        || r.held
            .as_ref()
            .is_some_and(|h| event.stamp.wall_ms >= h.until_ms)
    {
        return;
    }
    let Some(user) = state.users.get_mut(&session) else {
        return;
    };
    if let Some(r) = user.resume.as_mut() {
        if let Some(h) = r.held.take()
            && h.brb
        {
            user.away = h.prev_away;
        }
        r.token_hash = token_hash;
        r.tls = tls;
    }
    user.owner = event.origin;
    user.generation = Generation(user.generation.0.saturating_add(1));
    if let Some(h) = user.hydra.as_mut() {
        h.primary = AttachId {
            origin: event.origin,
            n: event.seq,
        };
        h.standbys.clear();
    }
    // A resume on another member moves an ordinary user to that member's P10 server (p10-border.md "Numnicks").
    let home = crate::numnick::NumnickHome::of(user);
    state.numnicks.sync(session, home);
    state.user_index.set_owner(session, event.origin);
}

/// Holds `user` as an orphan at `stamp` (a `Partition` without its owner, or its owner's restart): an existing hold
/// keeps its deadline and becomes an orphan; otherwise the hold lasts the session's `hold_ms` and quits with
/// [`ORPHAN_QUIT`]. Does nothing to a user without a resume token.
pub(crate) fn orphan(user: &mut User, stamp: Stamp) {
    let Some(r) = user.resume.as_mut() else {
        return;
    };
    match r.held.as_mut() {
        Some(h) => h.orphan = true,
        None => {
            r.held = Some(Held {
                until_ms: stamp.wall_ms.saturating_add(r.hold_ms),
                quit: ORPHAN_QUIT.to_owned(),
                brb: false,
                prev_away: None,
                orphan: true,
            });
        }
    }
}
