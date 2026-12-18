//! `TIME [<server>]` — IRCu `m_time.c` `m_time` (line 105): `391` with this server's time (UTC). The server form is
//! IRCu's `hunt_server_cmd` with `MustBeOper` = `HIS_REMOTE` (IRCu's default: on, so `481` for anyone but an
//! operator): `402` for a target that does not exist, answered here when it names this server, else asked of that
//! server over the mesh ([`crate::remote`], `402` when it does not answer).

use crate::commands::common::{date, first, hunt_query};
use crate::line::IrcLine;
use crate::numeric;
use crate::remote::ServerQuery;
use crate::server::{ConnId, Server};

/// `TIME`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    let must_be_oper = server.config().his.remote;
    if !hunt_query(
        server,
        conn,
        first(&line.params),
        must_be_oper,
        ServerQuery::Time,
    ) {
        return;
    }
    let lines = report(server, server.nick_of(conn));
    server.reply(conn, lines);
}

/// `391 <server> <unix time> 0 :<date>` for `nick` (IRCu's `m_time` once the query is this server's).
pub(crate) fn report(server: &Server, nick: &str) -> Vec<IrcLine> {
    let now = server.now_unix();
    vec![numeric::rpl_time(
        &server.config().server_name,
        nick,
        now,
        0,
        &date(now),
    )]
}

#[cfg(test)]
mod tests;
