//! `LUSERS [<mask> [<server>]]` — IRCu `m_lusers.c` `m_lusers` (line 107) and `ms_lusers` (line 143). The counts are
//! [`Server::lusers`] (visible servers and users, invisible users apart, every channel but the split-only ones,
//! secret ones too); the lines are built by [`crate::conn::luser_lines`], shared with the registration burst. The mask is
//! ignored, as in IRCu. The server form (the second parameter) is IRCu's `hunt_server_cmd` with `MustBeOper` =
//! `HIS_REMOTE` (`481` for anyone but an operator while it is on), `402` for a target that does not exist, else
//! answered here or by that server over the mesh ([`crate::remote`]). IRCu's `longoutput`: `252` and `254` only for
//! the server's own client or an operator.

use crate::commands::common::hunt_query;
use crate::conn::{Lusers, luser_lines};
use crate::line::IrcLine;
use crate::remote::ServerQuery;
use crate::server::{ConnId, Server};

/// `LUSERS`: `251`–`255`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    if let Some(to) = line.params.get(1) {
        let must_be_oper = server.config().his.remote;
        if !hunt_query(server, conn, to, must_be_oper, ServerQuery::Lusers) {
            return;
        }
    }
    let lines = report(server, server.nick_of(conn), true);
    server.reply(conn, lines);
}

/// `251`–`255` for `nick`; `long_output` (IRCu: `MyUser(sptr) || IsOper(sptr)`) adds `252` and `254`.
pub(crate) fn report(server: &Server, nick: &str, long_output: bool) -> Vec<IrcLine> {
    let mut counts: Lusers = server.lusers();
    if !long_output {
        counts.opers = 0;
        counts.channels = 0;
    }
    luser_lines(&server.config().server_name, nick, &counts)
}

#[cfg(test)]
mod tests;
