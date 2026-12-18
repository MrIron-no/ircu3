//! `MOTD [<server>]` — IRCu `m_motd.c` `m_motd` (line 117). The lines are built by [`crate::conn::motd_lines`],
//! shared with the registration burst. The server form is IRCu's `hunt_server_cmd` with `MustBeOper` = `HIS_REMOTE`
//! (`481` for anyone but an operator while it is on), `402` for a target that does not exist, else answered here or by
//! that server over the mesh ([`crate::remote`]). ircu3 has one MOTD: a remote asker gets it too (IRCu sends its
//! `remote.motd` there).

use crate::commands::common::{first, hunt_query};
use crate::conn::motd_lines;
use crate::line::IrcLine;
use crate::remote::ServerQuery;
use crate::server::{ConnId, Server};

/// `MOTD`: `375`/`372`/`376`, or `422` without a MOTD.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    let must_be_oper = server.config().his.remote;
    if !hunt_query(
        server,
        conn,
        first(&line.params),
        must_be_oper,
        ServerQuery::Motd,
    ) {
        return;
    }
    let lines = report(server, server.nick_of(conn));
    server.reply(conn, lines);
}

/// IRCu's `motd_send` for `nick`.
pub(crate) fn report(server: &Server, nick: &str) -> Vec<IrcLine> {
    motd_lines(
        &server.config().server_name,
        nick,
        server.config().motd.as_deref(),
    )
}

#[cfg(test)]
mod tests;
