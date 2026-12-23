//! `SQUIT <server> [:<comment>]` — IRCu `m_squit.c` `mo_squit` (line 114): disconnect a server.
//!
//! Operator-only (`m_not_oper`'s `481`); `461` without a server; `402` for a name (wildcards allowed) that is no
//! other server; `481` unless the operator holds `SQUIT` and its scope covers this server (the link
//! dropped is this server's; the privilege since a security fix). In the mesh SQUIT
//! drops this server's direct link to the server and holds it down for [`SQUIT_HOLD_MS`] (`LinkDrop`; a
//! `CONNECT` ends the hold): the server stays a member and stays reachable through other links, so nothing like
//! IRCu's net break of its users follows unless this was the only path. Other operators get IRCu's `Local SQUIT by
//! <nick> [<server>]:` (`SNO_OLDSNO`); the link's end is noticed as `Link with <server> closed: link dropped by
//! operator.` (`SNO_NETWORK`). A refusal (not a configured link) is noticed `*** SQUIT of <server> failed: <reason>`.
//! The comment (default: the operator's nick) is not sent anywhere: mesh links carry no SQUIT message.

use ircu3_core::oper::Target;
use ircu3_core::privs::Priv;

use crate::commands::common::names;
use crate::line::IrcLine;
use crate::numeric;
use crate::server::{ConnId, Server};
use crate::snomask::{SNO_OLDSNO, text};

/// How long a SQUIT holds the link down (five minutes; `CONNECT` ends it sooner).
pub(crate) const SQUIT_HOLD_MS: u64 = 300_000;

/// `SQUIT`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    let (s, nick) = names(server, conn);
    let Some(oper) = server.oper_of(conn) else {
        server.reply(conn, vec![numeric::err_noprivileges(&s, &nick)]);
        return;
    };
    let Some(target) = line.params.first().filter(|p| !p.is_empty()) else {
        server.reply(conn, vec![numeric::err_needmoreparams(&s, &nick, "SQUIT")]);
        return;
    };
    let me = server.node().origin().server;
    let Some(peer) = server.find_server(target).filter(|id| *id != me) else {
        server.reply(conn, vec![numeric::err_nosuchserver(&s, &nick, target)]);
        return;
    };
    if !oper.may(Priv::Squit, Target::Server(me)) {
        server.reply(conn, vec![numeric::err_noprivileges(&s, &nick)]);
        return;
    }
    let name = server.server_name_of(peer);
    server.snotice_butone(conn, SNO_OLDSNO, &text::local_squit(&nick, &s));
    server.link_control(Some(conn), peer, &name, Some(SQUIT_HOLD_MS));
}

#[cfg(test)]
mod tests;
