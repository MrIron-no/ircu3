//! Operator commands applied to the state (the client layer builds the commands): `UserKill`,
//! `OperMode` (`OPMODE`) and `ClearMode` (`CLEARMODE`).
//!
//! Authority is checked here, against the actor's replicated grant resolved live (authority checked in apply:
//! `rules::oper_authority`), so every node agrees whether the command took effect. KILL: the class must hold `KILL`
//! (`m_kill.c`) and the scope cover the victim's server. `OperMode`/`ClearMode` (forced channel modes, `m_opmode.c`,
//! `m_clearmode.c`): `OPMODE` with a network-wide scope (see [`may_force`]).

use crate::apply;
use crate::apply_channel;
use crate::event::{Event, ModeChange};
use crate::ids::SessionId;
use crate::oper::Target;
use crate::privs::Priv;
use crate::rules;
use crate::state::{Channel, State, User};

/// `UserKill`: `killer` needs `KILL` with a scope covering the target's server; a channel service (`+k`) cannot be
/// killed (ircu2 `m_kill.c` `ERR_ISCHANSERVICE`). The target is removed as by a quit (`apply::kill_user`).
pub(crate) fn kill(state: &mut State, killer: SessionId, target: SessionId, reason: &str) {
    let (Some(k), Some(t)) = (state.users.get(&killer), state.users.get(&target)) else {
        return;
    };
    let Some(oper) = rules::oper_authority(state, k) else {
        return;
    };
    let allowed = oper.may(Priv::Kill, Target::Server(t.owner.server));
    if allowed && !t.umodes.chserv {
        apply::kill_user(state, target, reason);
    }
}

/// `actor` may force modes on `_chan` (`OperMode`, `ClearMode`): the `OPMODE` privilege (IRCu's for both) with a
/// network-wide scope. Channels are network-wide (there are no `&` channels). Apply does not look at `features.opmode`: the client command is gated where it is issued
/// (the irc layer and the node), and a forced mode change stays a network operation (P10's `OM`) for services later.
pub(crate) fn may_force(state: &State, actor: &User, _chan: &Channel) -> bool {
    rules::oper_authority(state, actor).is_some_and(|o| o.may(Priv::Opmode, Target::Network))
}

/// `OperMode`: the changes apply as a channel operator's would (`apply_channel::apply_change`), without the actor
/// being one.
pub(crate) fn oper_mode(
    state: &mut State,
    event: &Event,
    actor: SessionId,
    name: &str,
    changes: &[ModeChange],
) {
    let Some(user) = state.users.get(&actor) else {
        return;
    };
    let key = rules::casefold_rfc1459(name);
    if !state
        .channels
        .get(&key)
        .is_some_and(|chan| may_force(state, user, chan))
    {
        return;
    }
    forced_mode(state, event, actor, name, changes);
}

/// The changes of an `OperMode` (or a service's forced mode, `apply_service`) once its authority is settled.
pub(crate) fn forced_mode(
    state: &mut State,
    event: &Event,
    actor: SessionId,
    name: &str,
    changes: &[ModeChange],
) {
    let Some(setter) = state.users.get(&actor).map(|u| u.nick.clone()) else {
        return;
    };
    forced_mode_as(state, event, &setter, name, changes);
}

/// The changes of a forced mode with `setter` as the list entries' setter (a user's nick, or a server's name for a
/// service member's server-sourced act).
pub(crate) fn forced_mode_as(
    state: &mut State,
    event: &Event,
    setter: &str,
    name: &str,
    changes: &[ModeChange],
) {
    let exceptions = rules::ban_exceptions(state);
    let key = rules::casefold_rfc1459(name);
    let Some(chan) = state.channels.get_mut(&key) else {
        return;
    };
    for change in changes {
        apply_channel::apply_change(chan, event, setter, change, exceptions);
    }
}

/// `ClearMode`: removes what the letters of `modes` name (ircu2 `m_clearmode.c` `do_clearmode` 113-131): `o` and `v`
/// from every member, the flags `psmtinrDcCuMZ`, `k`, `l`, every ban `b`; clearing `i` drops the invites. Other
/// letters are ignored.
pub(crate) fn clear_mode(state: &mut State, actor: SessionId, name: &str, modes: &str) {
    let Some(user) = state.users.get(&actor) else {
        return;
    };
    let key = rules::casefold_rfc1459(name);
    if !state
        .channels
        .get(&key)
        .is_some_and(|chan| may_force(state, user, chan))
    {
        return;
    }
    if let Some(chan) = state.channels.get_mut(&key) {
        clear_letters(chan, modes);
    }
}

/// `do_clearmode` on `chan` for the letters of `modes`, once the authority is settled (also the P10 border's `CM`).
pub(crate) fn clear_letters(chan: &mut Channel, modes: &str) {
    for c in modes.chars() {
        let m = &mut chan.modes;
        match c {
            'o' => chan.members.values_mut().for_each(|mem| mem.op = false),
            'v' => chan.members.values_mut().for_each(|mem| mem.voice = false),
            'p' => m.private = false,
            's' => m.secret = false,
            'm' => m.moderated = false,
            't' => m.topic_ops = false,
            'i' => {
                m.invite_only = false;
                chan.invites.clear();
            }
            'n' => m.no_external = false,
            'k' => m.key = None,
            'b' => chan.bans.clear(),
            'l' => m.limit = None,
            'r' => m.reg_only = false,
            'D' => m.del_joins = false,
            'c' => m.no_colour = false,
            'C' => m.no_ctcp = false,
            'u' => m.no_part_msgs = false,
            'M' => m.moderate_noreg = false,
            'Z' => m.tls_only = false,
            _ => {}
        }
    }
}
