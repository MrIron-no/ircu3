//! `GET <feature>` — IRCu `m_get.c` `mo_get` (line 100) → `ircd_features.c` `feature_get` (line 732): shows a
//! feature's value.
//!
//! Operator-only (`m_not_oper`'s `481`); `461` without a name; `493` for an unknown one; else `284 :Boolean value of
//! <name>: TRUE|FALSE`, `:String value of <name>: <value>` or `:String value for <name> not set`. The features are
//! SET's table (`set.rs`): this server's local ones and the signed network config's.

use crate::commands::common::names;
use crate::commands::set::report;
use crate::line::IrcLine;
use crate::numeric;
use crate::server::{ConnId, Server};

/// `GET`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    let (s, nick) = names(server, conn);
    if !server.is_oper(conn) {
        server.reply(conn, vec![numeric::err_noprivileges(&s, &nick)]);
        return;
    }
    let Some(name) = line.params.first().filter(|p| !p.is_empty()) else {
        server.reply(conn, vec![numeric::err_needmoreparams(&s, &nick, "GET")]);
        return;
    };
    let lines = report(server, conn, name);
    server.reply(conn, lines);
}
