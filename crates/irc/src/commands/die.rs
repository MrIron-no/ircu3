//! `DIE` — IRCu `m_die.c` `mo_die` (line 101) → `ircd.c` `server_die`: stop the server.
//!
//! Operator-only (`m_not_oper`'s `481`), needs `PRIV_DIE` (`481`). Every local client is told `NOTICE <nick> :Server
//! Terminating. <operator>` (IRCu's text; mesh links carry no `ERROR :Terminated by`), then the host is asked to stop
//! ([`ServerOutput::Die`]); the mesh sees the server leave as any stopped server.

use ircu3_core::privs::Priv;

use crate::commands::common::names;
use crate::line::IrcLine;
use crate::numeric;
use crate::server::{ConnId, Server, ServerOutput, server_notice};

/// `DIE`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, _line: &IrcLine) {
    let (s, nick) = names(server, conn);
    if !server.may_here(conn, Priv::Die) {
        server.reply(conn, vec![numeric::err_noprivileges(&s, &nick)]);
        return;
    }
    let clients: Vec<(ConnId, String)> = server
        .clients()
        .into_iter()
        .filter(|c| c.registered)
        .map(|c| (c.conn, c.nick.unwrap_or_default()))
        .collect();
    for (c, target) in clients {
        let line = server_notice(&s, &target, &format!("Server Terminating. {nick}"));
        server.reply(c, vec![line]);
    }
    server.host_control(ServerOutput::Die { by: nick });
}

// Tests: `rehash/tests.rs`.
