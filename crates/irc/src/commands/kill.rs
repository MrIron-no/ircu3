//! `KILL <nick> :<reason>` — IRCu `m_kill.c` `mo_kill` (line 239): disconnects a user.
//!
//! Operator-only (`m_not_oper`'s `481`); `461` without a nick or an empty reason; `401` for a nick that is no visible
//! user (IRCu also follows a recent nick change through the WHOWAS history; not ported), `481` without `KILL` or with
//! a scope not covering the victim's server (the scope covers where the command takes effect), then `483` for a
//! server's name, `484 KILL <nick>` for a channel service (`+k`). Otherwise a `UserKill` event (`InjectOp::Kill`),
//! whose authority core apply checks again against the replicated grant resolved live, so every server agrees whether
//! it took effect.
//!
//! Effects, derived on every server from the applied event (`server/oper.rs`): the victim quits with `Killed (<who>
//! (<reason>))`, `<who>` being the killer's nick or, with `HIS_KILLWHO`, the hidden server name; the victim's own
//! server sends it `:<who> KILL <nick> :<who> (<reason>)` and `ERROR :Closing Link: <nick> by <who> (Killed …)` and
//! closes it (a Hydra session ends with its standbys; a held resumable session ends too: core removes the user);
//! operators with `SNO_OPERKILL` get `Received KILL message for …`. The reason is cut to `TOPICLEN` (160) as IRCu's.

use ircu3_core::oper::Target;
use ircu3_core::privs::Priv;
use ircu3_node::io::InjectOp;

use crate::commands::common::names;
use crate::line::{IrcLine, truncate_to_fit};
use crate::numeric;
use crate::server::{ConnId, Server};

/// IRCu `TOPICLEN`: the longest kill reason kept.
pub(crate) const KILL_REASON_LEN: usize = 160;

/// `KILL`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    let (s, nick) = names(server, conn);
    let Some(oper) = server.oper_of(conn) else {
        server.reply(conn, vec![numeric::err_noprivileges(&s, &nick)]);
        return;
    };
    let (Some(me), Some(target), Some(reason)) = (
        server.session_of(conn),
        line.params.first().filter(|_| line.params.len() >= 2),
        line.params.last().filter(|r| !r.is_empty()),
    ) else {
        server.reply(conn, vec![numeric::err_needmoreparams(&s, &nick, "KILL")]);
        return;
    };
    let Some(victim) = server.find_user(target) else {
        // `m_kill.c` 262-266: the privilege first, then `483`.
        let reply = if let Some(id) = server.find_server(target) {
            if oper.may(Priv::Kill, Target::Server(id)) {
                numeric::err_cantkillserver(&s, &nick)
            } else {
                numeric::err_noprivileges(&s, &nick)
            }
        } else {
            numeric::err_nosuchnick(&s, &nick, target)
        };
        server.reply(conn, vec![reply]);
        return;
    };
    let Some(user) = server.state().users.get(&victim) else {
        return;
    };
    if !oper.may(Priv::Kill, Target::Server(user.owner.server)) {
        server.reply(conn, vec![numeric::err_noprivileges(&s, &nick)]);
        return;
    }
    if user.umodes.chserv {
        let victim_nick = user.nick.clone();
        let reply = numeric::err_ischanservice(&s, &nick, "KILL", &victim_nick);
        server.reply(conn, vec![reply]);
        return;
    }
    let victim_nick = user.nick.clone();
    let op = InjectOp::Kill {
        session: me,
        target: victim,
        reason: truncate_to_fit(reason, KILL_REASON_LEN).to_string(),
    };
    server.inject(conn, &victim_nick, op);
}

#[cfg(test)]
mod tests;
