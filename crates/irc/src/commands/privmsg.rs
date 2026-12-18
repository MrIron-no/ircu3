//! `PRIVMSG` — IRCu `m_privmsg.c` `m_privmsg` (line 103). The relay itself is shared with the other message commands ([`super::relay`]).

use ircu3_node::io::MsgKind;

use crate::commands::relay::message;
use crate::line::IrcLine;
use crate::server::{ConnId, Server};

/// `PRIVMSG <target>{,<target>} :<text>`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    // IRCu's `FEAT_IDLE_FROM_MSG` (on by default): only PRIVMSG resets the idle time (`m_privmsg`).
    server.touch(conn);
    message(server, conn, line, MsgKind::Privmsg);
}

#[cfg(test)]
mod tests;
