//! `TAGMSG` — the fork's `m_tagmsg.c` `m_tagmsg` (line 39). The relay itself is shared with the other message commands ([`super::relay`]).

use ircu3_node::io::MsgKind;

use crate::commands::relay::message;
use crate::line::IrcLine;
use crate::server::{ConnId, Server};

/// `TAGMSG <target>{,<target>}`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    message(server, conn, line, MsgKind::Tagmsg);
}

#[cfg(test)]
mod tests;
