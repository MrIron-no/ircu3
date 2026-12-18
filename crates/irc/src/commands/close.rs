//! `CLOSE` — IRCu `m_close.c` `mo_close` (line 98) → `s_bsd.c` `net_close_unregistered_connections` (line 524):
//! close every connection that has not registered.
//!
//! Operator-only (`m_not_oper`'s `481`), for an operator holding `CLOSE` whose scope covers this server (
//! Operator classes; the privilege since a security fix). Each unregistered connection is answered `362 <name>:Operator enforced
//! Close` (IRCu names the operator, `get_client_name(source, HIDE_IP)`, in each) and closed `Oper Closing`; then `363
//! <count> :Connections Closed`. Hydra standby connections are registered (they hold a session) and stay.

use ircu3_core::privs::Priv;

use crate::commands::common::names;
use crate::line::IrcLine;
use crate::numeric;
use crate::server::{ConnId, Server};

/// `CLOSE`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, _line: &IrcLine) {
    let (s, nick) = names(server, conn);
    if !server.may_here(conn, Priv::Close) {
        server.reply(conn, vec![numeric::err_noprivileges(&s, &nick)]);
        return;
    }
    let unregistered: Vec<ConnId> = server
        .clients()
        .into_iter()
        .filter(|c| !c.registered && c.conn != conn)
        .map(|c| c.conn)
        .collect();
    let mut lines = Vec::new();
    for c in &unregistered {
        lines.push(numeric::rpl_closing(&s, &nick, &nick));
        server.close_client(*c, "Oper Closing");
    }
    lines.push(numeric::rpl_closeend(&s, &nick, unregistered.len()));
    server.reply(conn, lines);
}

#[cfg(test)]
mod tests;
