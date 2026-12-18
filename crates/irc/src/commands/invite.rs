//! `INVITE` — IRCu `m_invite.c` `m_invite` (line 118).
//!
//! Pre-validated against the merged state so the client gets IRCu's immediate numerics; a command that passes is
//! injected as a state op and core `apply` still decides. Nothing here echoes a change: the line comes from the view
//! diff once the event is applied. `341` (and `301`) are answered directly.
//!
//! Right after the target is found (`m_invite.c` 142-146): `477` when the target has `+R` and the
//! inviter no account, and nothing at all when the target silences the inviter (its replicated SILENCE list, checked
//! here at the inviter's server).
//!
//! State: `InjectOp::Invite`, applied by core `apply` (`ChannelInvite`); the target's `INVITE` line is rendered by
//! the target's server (`server/delivery.rs`).

use ircu3_core::rules;
use ircu3_node::io::InjectOp;

use crate::commands::common::{Ctx, find_channel, is_op};
use crate::commands::relay::err_blocked_unauth;
use crate::flood::TargetKey;
use crate::line::IrcLine;
use crate::numeric;
use crate::server::{ConnId, Server};

/// `346 RPL_INVITELIST`.
pub(crate) const RPL_INVITELIST: &str = "346";
/// `347 RPL_ENDOFINVITELIST`.
pub(crate) const RPL_ENDOFINVITELIST: &str = "347";

/// `INVITE`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    invite(server, conn, line);
}

/// `INVITE <nick> <#c>`: `341` (and `301` if the target is away) to the inviter. Op is needed on every channel
/// (IRCu `m_invite`, as core apply). The target's `INVITE` line is rendered by the target's server from the applied `ChannelInvite`
/// (`server/delivery.rs`), for local and remote inviters alike.
fn invite(server: &mut Server, conn: ConnId, line: &IrcLine) {
    let Some(cx) = Ctx::of(server, conn) else {
        return;
    };
    if line.params.is_empty() {
        invite_list(server, conn, &cx);
        return;
    }
    let (Some(who), Some(name)) = (
        line.params.first(),
        line.params.get(1).filter(|p| !p.is_empty()),
    ) else {
        server.reply(conn, vec![cx.need_more_params("INVITE")]);
        return;
    };
    let Some(target) = server.find_user(who) else {
        server.reply(conn, vec![cx.no_such_nick(who)]);
        return;
    };
    let (tnick, taway) = {
        let u = &server.state().users[&target];
        (u.nick.clone(), u.away.clone())
    };
    {
        let state = server.state();
        let (me, dest) = (&state.users[&cx.me], &state.users[&target]);
        if rules::blocks_unauth(cx.me, me, target, dest) {
            let reply = err_blocked_unauth(&cx.server, &cx.nick, &tnick);
            server.reply(conn, vec![reply]);
            return;
        }
        if rules::is_silenced(me, dest, &rules::settings(state)) {
            return;
        }
    }
    let checked = match find_channel(server, cx.me, name) {
        None => Err(cx.no_such_channel(name)),
        Some(chan) if !chan.members.contains_key(&cx.me) => Err(cx.not_on_channel(&chan.name)),
        Some(chan) if chan.members.contains_key(&target) => Err(numeric::err_useronchannel(
            &cx.server, &cx.nick, &tnick, &chan.name,
        )),
        // Ops only, with or without +i (IRCu `m_invite`).
        Some(chan) if !is_op(chan, cx.me) => Err(cx.chanop_needed(&chan.name)),
        Some(chan) => Ok(chan.name.clone()),
    };
    match checked {
        Err(line) => server.reply(conn, vec![line]),
        // IRCu's target-change limit: the 439, if any, went out with the check.
        Ok(_) if server.target_limited(conn, TargetKey::user(target), &tnick, false) => {}
        Ok(display) => {
            let op = InjectOp::Invite {
                session: cx.me,
                channel: display.clone(),
                target,
            };
            server.inject(conn, &display, op);
            let mut lines = vec![numeric::rpl_inviting(
                &cx.server, &cx.nick, &tnick, &display,
            )];
            if let Some(away) = taway {
                lines.push(numeric::rpl_away(&cx.server, &cx.nick, &tnick, &away));
            }
            server.reply(conn, lines);
        }
    }
}

/// `INVITE` without parameters: a `346` per channel the client holds an invite to (by channel key), then `347` (IRCu's
/// `m_invite` with `parc < 2`).
fn invite_list(server: &mut Server, conn: ConnId, cx: &Ctx) {
    let mut lines: Vec<IrcLine> = server
        .state()
        .channels
        .values()
        .filter(|chan| chan.invites.contains(&cx.me))
        .map(|chan| cx.text(RPL_INVITELIST, &[], &chan.name))
        .collect();
    lines.push(cx.text(RPL_ENDOFINVITELIST, &[], "End of Invite List"));
    server.reply(conn, lines);
}

#[cfg(test)]
mod tests;
