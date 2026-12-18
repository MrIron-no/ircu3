//! `AWAY [:message]` — IRCu `m_away.c` `m_away` (line 154): an `Away` inject (message cut to [`AWAYLEN`]) and
//! `306`, or `305` without a message.
//!
//! State: `InjectOp::Away`, applied by core `apply` (`Away`).

use ircu3_node::io::InjectOp;

use crate::commands::common::names;
use crate::isupport::AWAYLEN;
use crate::line::{IrcLine, truncate_to_fit};
use crate::numeric;
use crate::server::{ConnId, Server};

/// `AWAY`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    away(server, conn, line);
}

fn away(server: &mut Server, conn: ConnId, line: &IrcLine) {
    let (s, me) = names(server, conn);
    let Some(session) = server.session_of(conn) else {
        return;
    };
    let message = line
        .params
        .first()
        .filter(|m| !m.is_empty())
        .map(|m| truncate_to_fit(m, AWAYLEN).to_string());
    let reply = if message.is_some() {
        numeric::rpl_nowaway(&s, &me)
    } else {
        numeric::rpl_unaway(&s, &me)
    };
    server.inject(conn, "AWAY", InjectOp::Away { session, message });
    server.reply(conn, vec![reply]);
}

#[cfg(test)]
mod tests;
