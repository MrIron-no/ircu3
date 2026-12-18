//! `ADMIN [<server>]` — IRCu `m_admin.c` `m_admin` (line 118), `mo_admin` (line 135) and `ms_admin` (line 152):
//! `256`–`259` from this server's `[admin]` block ([`crate::config::ServerConfig::admin`]). A client that is not an
//! operator gets `m_admin`: a server mask that does not match this server's name is `481`. An operator gets
//! `mo_admin`'s `hunt_server_cmd`: `402` for a target that does not exist, else answered here or by that server over
//! the mesh ([`crate::remote`]).

use ircu3_core::rules::{casefold_rfc1459, mask_matches_folded};

use crate::commands::common::{first, hunt_query};
use crate::line::IrcLine;
use crate::numeric;
use crate::remote::ServerQuery;
use crate::server::{ConnId, Server};

/// `ADMIN`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    let p = &line.params;
    if server.is_oper(conn) {
        let must_be_oper = server.config().his.remote;
        if !hunt_query(server, conn, first(p), must_be_oper, ServerQuery::Admin) {
            return;
        }
    } else if let Some(mask) = p.first() {
        let (s, nick) = (server.config().server_name.as_str(), server.nick_of(conn));
        if !mask_matches_folded(&casefold_rfc1459(mask), &casefold_rfc1459(s)) {
            let line = numeric::err_noprivileges(s, nick);
            server.reply(conn, vec![line]);
            return;
        }
    }
    let lines = report(server, server.nick_of(conn));
    server.reply(conn, lines);
}

/// IRCu's `send_admin_info` for `nick`.
pub(crate) fn report(server: &Server, nick: &str) -> Vec<IrcLine> {
    let s = server.config().server_name.as_str();
    let a = &server.config().admin;
    vec![
        numeric::rpl_adminme(s, nick),
        numeric::rpl_adminloc1(s, nick, &a.location1),
        numeric::rpl_adminloc2(s, nick, &a.location2),
        numeric::rpl_adminemail(s, nick, &a.contact),
    ]
}

#[cfg(test)]
mod tests;
