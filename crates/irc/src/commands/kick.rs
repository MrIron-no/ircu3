//! `KICK` — IRCu `m_kick.c` `m_kick` (line 107).
//!
//! Pre-validated against the merged state so the client gets IRCu's immediate numerics; a command that passes is
//! injected as a state op and core `apply` still decides. Nothing here echoes a change: the line comes from the view
//! diff once the event is applied.
//!
//! A channel service (`+k`) is `484 ERR_ISCHANSERVICE` (`m_kick.c` 133-135); apply refuses it too.
//!
//! State: `InjectOp::Kick`, applied by core `apply` (`ChannelKick`).

use ircu3_node::io::InjectOp;

use crate::commands::common::{Ctx, clean, find_channel, is_op};
use crate::isupport::KICKLEN;
use crate::line::IrcLine;
use crate::numeric;
use crate::server::{ConnId, Server};

/// `KICK`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    kick(server, conn, line);
}

/// `KICK <#c> <nick> [:<reason>]` (one target, as IRCu); the reason is the last parameter, so the target as typed
/// when none is given, and the kicker's nick when it is empty.
fn kick(server: &mut Server, conn: ConnId, line: &IrcLine) {
    let Some(cx) = Ctx::of(server, conn) else {
        return;
    };
    let (Some(name), Some(who)) = (
        line.params.first().filter(|p| !p.is_empty()),
        line.params.get(1),
    ) else {
        server.reply(conn, vec![cx.need_more_params("KICK")]);
        return;
    };
    let reply = match find_channel(server, cx.me, name) {
        None => Err(cx.no_such_channel(name)),
        Some(chan) if !is_op(chan, cx.me) => Err(cx.chanop_needed(&chan.name)),
        // `m_kick.c`: `find_chasing` follows a recent nick change.
        Some(chan) => match server.find_chasing(who) {
            None => Err(cx.no_such_nick(who)),
            // `m_kick.c` 133-135: a channel service (`+k`) cannot be kicked, member or not.
            Some(target) if server.state().users[&target].umodes.chserv => {
                let tnick = server.state().users[&target].nick.clone();
                Err(numeric::err_ischanservice(
                    &cx.server, &cx.nick, &tnick, &chan.name,
                ))
            }
            Some(target) if !chan.members.contains_key(&target) => {
                let tnick = server.state().users[&target].nick.clone();
                Err(numeric::err_usernotinchannel(
                    &cx.server, &cx.nick, &tnick, &chan.name,
                ))
            }
            Some(target) => Ok((chan.name.clone(), target)),
        },
    };
    match reply {
        Err(line) => server.reply(conn, vec![line]),
        Ok((display, target)) => {
            // `m_kick.c`: the last parameter (the target itself when no reason is given); the kicker's nick for an
            // empty one.
            let reason = line
                .params
                .last()
                .filter(|r| !r.is_empty())
                .map_or_else(|| cx.nick.clone(), |r| clean(r, KICKLEN));
            let op = InjectOp::Kick {
                session: cx.me,
                channel: display.clone(),
                target,
                reason,
            };
            server.inject(conn, &display, op);
        }
    }
}

#[cfg(test)]
mod tests;
