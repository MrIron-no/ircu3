//! `CPRIVMSG <nick> <channel> :<text>` — IRCu `m_cprivmsg.c` `m_cprivmsg` (line 102) and `s_user.c` `whisper`
//! (763-825): a PRIVMSG to a member of a channel where the sender is voiced or an operator, exempt from the
//! target-change limit. CNOTICE ([`super::cnotice`]) shares [`whisper`].
//!
//! In `whisper`'s order: `461`, `401` (no such nick),
//! `403` (no such channel), `442` (the sender is not on it), `489` (neither voiced nor operator there), `441` (the
//! target is not on it), then the target's `+R` (`477`, nothing for CNOTICE) and SILENCE (dropped silently), and `301`
//! for an away target (CPRIVMSG only). No `+c` check: the two share the channel. The message itself is an ordinary
//! PRIVMSG/NOTICE to the user (`Server::submit_message_as` with `whisper`), checked again by the target's server.
//!
//! State: none replicated; a message.

use ircu3_node::io::{MsgKind, MsgTarget};

use crate::commands::common::{Ctx, find_channel};
use crate::commands::relay::client_tags;
use crate::line::IrcLine;
use crate::numeric;
use crate::server::{CannotSend, ConnId, Server};

/// `489 ERR_VOICENEEDED` (ircu2 `s_err.c` 1013).
pub(crate) const ERR_VOICENEEDED: &str = "489";

/// `CPRIVMSG`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    whisper(server, conn, line, MsgKind::Privmsg);
}

/// CPRIVMSG (`kind` PRIVMSG) and CNOTICE (`kind` NOTICE): `m_cprivmsg`/`m_cnotice`, then `whisper`.
pub(crate) fn whisper(server: &mut Server, conn: ConnId, line: &IrcLine, kind: MsgKind) {
    let Some(cx) = Ctx::of(server, conn) else {
        return;
    };
    let command = if kind == MsgKind::Privmsg {
        "CPRIVMSG"
    } else {
        "CNOTICE"
    };
    let (Some(nick), Some(channel), Some(text)) = (
        line.params.first(),
        line.params.get(1),
        line.params.get(2).filter(|t| !t.is_empty()),
    ) else {
        server.reply(conn, vec![cx.need_more_params(command)]);
        return;
    };
    // IRCu's `FEAT_IDLE_FROM_MSG`: CPRIVMSG resets the idle time, CNOTICE does not.
    if kind == MsgKind::Privmsg {
        server.touch(conn);
    }
    let Some(dest) = server.find_user(nick) else {
        server.reply(conn, vec![cx.no_such_nick(nick)]);
        return;
    };
    let checked = match find_channel(server, cx.me, channel) {
        None => Err(cx.no_such_channel(channel)),
        Some(chan) => match chan.members.get(&cx.me) {
            None => Err(cx.not_on_channel(&chan.name)),
            Some(m) if !(m.op || m.voice) => Err(cx.text(
                ERR_VOICENEEDED,
                &[&chan.name],
                "You're neither voiced nor channel operator",
            )),
            Some(_) if !chan.members.contains_key(&dest) => {
                let dnick = server.state().users[&dest].nick.clone();
                Err(numeric::err_usernotinchannel(
                    &cx.server, &cx.nick, &dnick, &chan.name,
                ))
            }
            Some(_) => Ok(()),
        },
    };
    if let Err(reply) = checked {
        server.reply(conn, vec![reply]);
        return;
    }
    let tags = client_tags(server, conn, line);
    let target = MsgTarget::User(dest);
    let (dnick, away) = {
        let u = &server.state().users[&dest];
        (u.nick.clone(), u.away.clone())
    };
    match server.submit_message_as(conn, target, kind, text.clone(), tags, true) {
        Ok(()) => {
            if kind == MsgKind::Privmsg
                && let Some(away) = away
            {
                let reply = numeric::rpl_away(&cx.server, &cx.nick, &dnick, &away);
                server.reply(conn, vec![reply]);
            }
        }
        Err(CannotSend::TargetLimited | CannotSend::Dropped | CannotSend::Held) => {}
        Err(CannotSend::NeedAccount) if kind == MsgKind::Notice => {}
        Err(e) => server.reply(conn, vec![e.reply(&cx.server, &cx.nick, &dnick)]),
    }
}

#[cfg(test)]
mod tests;
