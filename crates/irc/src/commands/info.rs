//! `INFO [<server>]` — IRCu `m_info.c` `m_info` (line 108): the ircu3 text (`371`), birth date and version, start
//! time, `374`. The server form is operator-only in IRCu (`hunt_server_cmd` with `MustBeOper`): `481`; for an operator
//! `402` for a target that does not exist, else answered here or by that server over the mesh ([`crate::remote`],
//! `ms_info` line 135). Dates are UTC: IRCu prints local time, and ircu3 servers run on UTC.

use crate::commands::common::{ctime, first, hunt_query};
use crate::line::IrcLine;
use crate::numeric;
use crate::remote::ServerQuery;
use crate::server::{ConnId, Server};

/// INFO's text before the dates (IRCu's `infotext` up to `Sources:`).
pub(crate) const INFO_TEXT: [&str; 9] = [
    "IRC --",
    "ircu3: an IRCu-compatible IRC server on a replicated mesh.",
    "This program is free software; see LICENSE in the distribution",
    "",
    "Based on the Undernet IRC daemon, ircu2, and on the original code",
    "written by Jarkko Oikarinen, version 2.6:",
    "Wiz          Jarkko Oikarinen         <jto@tolsun.oulu.fi>",
    "",
    "Thanks goes to all other people who contributed to any version.",
];

/// `INFO`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    if !hunt_query(server, conn, first(&line.params), true, ServerQuery::Info) {
        return;
    }
    let lines = report(server, server.nick_of(conn));
    server.reply(conn, lines);
}

/// The INFO text for `nick` (IRCu's `m_info`/`ms_info` once the query is this server's).
pub(crate) fn report(server: &Server, nick: &str) -> Vec<IrcLine> {
    let cfg = server.config();
    let s = cfg.server_name.as_str();
    let mut out: Vec<IrcLine> = INFO_TEXT
        .iter()
        .map(|t| numeric::rpl_info(s, nick, t))
        .collect();
    out.push(numeric::rpl_info(
        s,
        nick,
        &format!("Birth Date: {}, compile # {}", cfg.created, cfg.version),
    ));
    out.push(numeric::rpl_info(
        s,
        nick,
        &format!("On-line since {}", ctime(server.started_unix())),
    ));
    out.push(numeric::rpl_endofinfo(s, nick));
    out
}

#[cfg(test)]
mod tests;
