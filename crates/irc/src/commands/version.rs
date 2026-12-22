//! `VERSION [<server>]` — IRCu `m_version.c` `m_version` (line 110): `351`, then for this server's own client the
//! `005` (ISUPPORT) lines (`MyUser`). The server form is IRCu's `hunt_server_cmd` with `MustBeOper` = `HIS_REMOTE`
//! (`481` for anyone but an operator while it is on), `402` for a target that does not exist, else answered by that
//! server over the mesh ([`crate::remote`]): `351` alone.

use ircu3_core::rules;

use crate::commands::common::{first, hunt_query};
use crate::commands::query::SERVER_INFO;
use crate::isupport::isupport_lines;
use crate::line::IrcLine;
use crate::numeric;
use crate::remote::ServerQuery;
use crate::server::{ConnId, Server};

/// `351` debug level.
const DEBUG_LEVEL: &str = "0";

/// `VERSION`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    let must_be_oper = server.config().his.remote;
    if !hunt_query(
        server,
        conn,
        first(&line.params),
        must_be_oper,
        ServerQuery::Version,
    ) {
        return;
    }
    let lines = report(server, server.nick_of(conn), true);
    server.reply(conn, lines);
}

/// `351` of another member's server `name`, whose version string is `version`, for `nick`: what that member's own
/// [`report`] gives (the P10 border answers a P10 user's `VERSION` of it so).
pub(crate) fn member_report(name: &str, nick: &str, version: &str) -> Vec<IrcLine> {
    vec![numeric::rpl_version(
        name,
        nick,
        version,
        DEBUG_LEVEL,
        SERVER_INFO,
    )]
}

/// `351` for `nick`, then the `005` lines when `my_user` (IRCu's `m_version` once the query is this server's).
pub(crate) fn report(server: &Server, nick: &str, my_user: bool) -> Vec<IrcLine> {
    let cfg = server.config();
    let s = cfg.server_name.as_str();
    let mut out = vec![numeric::rpl_version(
        s,
        nick,
        &cfg.version,
        DEBUG_LEVEL,
        SERVER_INFO,
    )];
    if my_user {
        out.extend(isupport_lines(
            s,
            nick,
            &cfg.network_name,
            rules::features(server.state()),
            rules::nicklen(server.state()),
        ));
    }
    out
}

#[cfg(test)]
mod tests;
