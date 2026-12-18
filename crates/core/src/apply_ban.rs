//! Global bans: `GlineSet` and `JupeSet`, and the enforcement of G-lines
//! in apply.
//!
//! The setter needs IRCu's privilege (`m_gline.c`, `m_jupe.c`): `GLINE` (`BADCHAN` for a channel mask), `JUPE`. Times
//! are wall milliseconds compared with event stamps (no `SETTIME`); the event's stamp is IRCu's `TStime()` and its
//! `lastmod`, so the log's total order is IRCu's `lastmod` order and a later event always modifies.
//!
//! **G-line lifecycle** (ircu2 `gline.c` `gline_add` 518-660, `gline_modify` 818-985, `gliter` 88-104). A `GlineSet`
//! whose mask has no record adds one (`gline_add`): it needs an expiry in `(now, now + GLINE_MAX_EXPIRE]` and a reason
//! (`mo_gline` 615-619: else `ERR_NOSUCHGLINE`), and its lifetime defaults to the expiry. One whose mask has a record
//! modifies it (`gline_modify`): an expiry of 0 or an empty reason means "not given"; a given expiry outside the range
//! drops the whole change (`ERR_BADEXPIRE`); the lifetime only grows, to at least the expiry; an activity of `None`
//! (IRCu's `GLINE_MODIFY`) leaves the activity as the record has it now, so a concurrent (de)activation is kept, and a
//! new G-line is then added active (`ms_gline` 275-277); an expired G-line cannot be (de)activated; a change that
//! changes nothing is dropped (`lastmod` kept). Whenever G-lines are set, records past their lifetime, or expired and
//! unchanged for a month, are forgotten. An active (non-BADCHAN) G-line removes every user it matches after an add or
//! modify (`do_gline`; operators are not exempt).
//!
//! **Jupes** (ircu2 `jupe.c` `jupe_add` 134-177, `jupe_activate`/`jupe_deactivate` 179-290, `jupe_find` 292-311): a
//! `JupeSet` for a server without a live jupe adds one (expiry in `(now, now + JUPE_MAX_EXPIRE]`, else dropped); one
//! with a live jupe only activates or deactivates it (its expiry and reason stay). Either way the record keeps the
//! operator's nick (`set_by`), which IRCu's notices name. Jupes take effect at the P10 border; a mesh member
//! cannot be juped.

use std::collections::BTreeSet;

use crate::apply;
use crate::event::Event;
use crate::ids::SessionId;
use crate::oper::Target;
use crate::privs::Priv;
use crate::rules;
use crate::state::{Gline, Jupe, State};

/// `GlineSet` by `actor` (see the module docs): parsed by [`rules::make_gline`] (an unparsable mask changes nothing),
/// added or modified under its key, then enforced.
#[allow(clippy::too_many_arguments)]
pub(crate) fn gline_set(
    state: &mut State,
    event: &Event,
    actor: SessionId,
    mask: &str,
    reason: &str,
    expire_ms: u64,
    lifetime_ms: u64,
    active: Option<bool>,
) {
    let Some(user) = state.users.get(&actor) else {
        return;
    };
    let Some(oper) = rules::oper_authority(state, user) else {
        return;
    };
    let Some(given) = rules::make_gline(
        mask,
        reason,
        expire_ms,
        lifetime_ms,
        active.unwrap_or(true),
        &user.nick,
        event.stamp,
    ) else {
        return;
    };
    let needed = if given.badchan {
        Priv::Badchan
    } else {
        Priv::Gline
    };
    if !oper.may(needed, Target::Network) {
        return;
    }
    gline_apply(state, event.stamp.wall_ms, given, active);
}

/// A G-line change `given` (built by [`rules::make_gline`]) with the requested activity, at `now`, once its setter's
/// authority is settled: added or modified under its key, then enforced (the module docs). Also the P10 border's
/// `GL` (`apply_p10`).
pub(crate) fn gline_apply(state: &mut State, now: u64, given: Gline, active: Option<bool>) {
    state.glines.retain_alive(now);
    let key = given.key();
    let gline = match state.glines.get(&key) {
        None => gline_add(given, now),
        Some(old) => gline_modify(old, given, active, now),
    };
    let Some(gline) = gline else {
        return;
    };
    let enforce = rules::gline_active(&gline, now) && !gline.badchan;
    let victims = if enforce {
        victims(state, &gline)
    } else {
        BTreeSet::new()
    };
    state.glines.insert(key, gline);
    for sid in victims {
        apply::remove_user(state, sid);
    }
}

/// The users `gline` (not BADCHAN) matches ([`rules::gline_matches`]). Only candidates from the user index
/// ([`crate::user_index::UserIndex`]) are tested: for an IP mask the users whose address it contains and those without
/// an address (matched by host); for a host mask without wildcards the users of that host, for `*<suffix>` the users
/// whose host ends so. Realname masks and other host masks test every user.
fn victims(state: &mut State, gline: &Gline) -> BTreeSet<SessionId> {
    state.user_index.sync(&state.users);
    debug_assert!(
        state.user_index.follows(&state.users),
        "the user index follows the users"
    );
    let state = &*state;
    let index = &state.user_index;
    let matches = |sid: &SessionId| {
        state
            .users
            .get(sid)
            .is_some_and(|u| rules::gline_matches(gline, u))
    };
    let everyone = || {
        state
            .users
            .keys()
            .filter(|sid| matches(sid))
            .copied()
            .collect()
    };
    if gline.realname {
        return everyone();
    }
    if let Some(mask) = gline.addr {
        let unknown = gline.host.is_some().then(|| index.unknown());
        return index
            .within(&mask)
            .chain(unknown.into_iter().flatten())
            .filter(matches)
            .collect();
    }
    let Some(host) = &gline.host else {
        return BTreeSet::new();
    };
    let host = rules::casefold_rfc1459(host);
    let wild = |s: &str| s.contains(['*', '?']);
    if !wild(&host) {
        return index.host_is(&host).filter(matches).collect();
    }
    match host.strip_prefix('*') {
        Some(suffix) if !wild(suffix) => index.host_ends_with(suffix).filter(matches).collect(),
        _ => everyone(),
    }
}

/// ircu2 `gline_add`: a new G-line needs a reason and an expiry in `(now, now + GLINE_MAX_EXPIRE]`; its lifetime is
/// the one given, else the expiry.
fn gline_add(mut gline: Gline, now: u64) -> Option<Gline> {
    if gline.reason.is_empty() || !expire_ok(gline.expire_ms, now, rules::GLINE_MAX_EXPIRE_MS) {
        return None;
    }
    if gline.lifetime_ms == 0 {
        gline.lifetime_ms = gline.expire_ms;
    }
    Some(gline)
}

/// ircu2 `gline_modify` against the record `old`: `given` holds the requested expiry (0: none), lifetime (0: none),
/// reason (empty: none), setter and `lastmod`; `active` the requested activity (`None`: `GLINE_MODIFY`, none). `None`
/// when nothing changes.
fn gline_modify(old: &Gline, given: Gline, active: Option<bool>, now: u64) -> Option<Gline> {
    let expire = match given.expire_ms {
        0 => None,
        e if !expire_ok(e, now, rules::GLINE_MAX_EXPIRE_MS) => return None,
        e if e == old.expire_ms => None,
        e => Some(e),
    };
    let lifetime = match given.lifetime_ms {
        0 => old.lifetime_ms,
        l => l,
    }
    .max(expire.unwrap_or(0));
    let lifetime = (old.lifetime_ms != 0 && lifetime > old.lifetime_ms).then_some(lifetime);
    let reason = (!given.reason.is_empty()
        && !rules::casefold_rfc1459(&given.reason).eq(&rules::casefold_rfc1459(&old.reason)))
    .then_some(given.reason);
    // "can't activate an expired G-line" (`IRCD_MAX(gl_expire, expire) <= TStime()`).
    let live = old.expire_ms.max(expire.unwrap_or(0)) > now;
    let activity = active.filter(|a| *a != old.active && live);
    if expire.is_none() && lifetime.is_none() && reason.is_none() && activity.is_none() {
        return None;
    }
    let mut g = old.clone();
    g.lastmod = given.lastmod;
    g.set_by = given.set_by;
    if let Some(e) = expire {
        g.expire_ms = e;
    }
    if let Some(l) = lifetime {
        g.lifetime_ms = l;
    }
    if let Some(r) = reason {
        g.reason = r;
    }
    if let Some(a) = activity {
        g.active = a;
    }
    Some(g)
}

/// An expiry IRCu accepts from an operator: after `now`, at most `max` later.
fn expire_ok(expire_ms: u64, now: u64, max: u64) -> bool {
    expire_ms > now && expire_ms <= now.saturating_add(max)
}

/// `JupeSet` by `actor` (`JUPE` privilege; see the module docs). A mesh member cannot be juped.
pub(crate) fn jupe_set(
    state: &mut State,
    event: &Event,
    actor: SessionId,
    server: &str,
    reason: &str,
    expire_ms: u64,
    active: bool,
) {
    let Some(user) = state.users.get(&actor) else {
        return;
    };
    let Some(oper) = rules::oper_authority(state, user) else {
        return;
    };
    let nick = user.nick.clone();
    if !oper.may(Priv::Jupe, Target::Network) {
        return;
    }
    let now = event.stamp.wall_ms;
    jupe_apply(
        state,
        now,
        event.stamp,
        &nick,
        server,
        reason,
        expire_ms,
        active,
    );
}

/// A jupe change by `set_by` with `lastmod`, at `now`, once its setter's authority is settled (the module docs). Also
/// the P10 border's `JU` (`apply_p10`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn jupe_apply(
    state: &mut State,
    now: u64,
    lastmod: crate::hlc::Stamp,
    set_by: &str,
    server: &str,
    reason: &str,
    expire_ms: u64,
    active: bool,
) {
    if server.is_empty() {
        return;
    }
    let nick = set_by.to_owned();
    let member = state.network.as_ref().is_some_and(|n| {
        n.members
            .iter()
            .any(|m| m.name.eq_ignore_ascii_case(server))
    });
    if member {
        return;
    }
    // `jupe_find`: expired jupes are freed.
    state.jupes.retain(|_, j| j.expire_ms > now);
    let key = server.to_ascii_lowercase();
    let jupe = match state.jupes.get(&key) {
        // `jupe_activate`/`jupe_deactivate`: only the activity and `lastmod` change.
        Some(old) => Jupe {
            active,
            lastmod,
            set_by: nick,
            ..old.clone()
        },
        None => {
            if !expire_ok(expire_ms, now, rules::JUPE_MAX_EXPIRE_MS) {
                return;
            }
            Jupe {
                server: server.to_owned(),
                reason: reason.to_owned(),
                expire_ms,
                lastmod,
                active,
                set_by: nick,
            }
        }
    };
    state.jupes.insert(key, jupe);
}

#[cfg(test)]
mod tests;
