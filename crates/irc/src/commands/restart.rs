//! `RESTART` — IRCu `m_restart.c` `mo_restart` (line 99) → `ircd.c` `server_restart`: restart the server.
//!
//! Operator-only (`m_not_oper`'s `481`), needs `PRIV_RESTART` (`481`). Notices `Restarting server: received RESTART`
//! (`SNO_OLDSNO`) and asks the host to restart ([`ServerOutput::Restart`]): with `[upgrade] enabled` the ircd shell
//! runs a hot-reload upgrade to its own binary (no client or mesh link is dropped; IRCu re-executes itself and
//! drops everything); without it the process exits with a failure for its supervisor to start it again.

use ircu3_core::privs::Priv;

use crate::commands::common::names;
use crate::line::IrcLine;
use crate::numeric;
use crate::server::{ConnId, Server, ServerOutput};
use crate::snomask::{SNO_OLDSNO, text};

/// `RESTART`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, _line: &IrcLine) {
    let (s, nick) = names(server, conn);
    if !server.may_here(conn, Priv::Restart) {
        server.reply(conn, vec![numeric::err_noprivileges(&s, &nick)]);
        return;
    }
    server.snotice(SNO_OLDSNO, &text::restarting("received RESTART"));
    server.host_control(ServerOutput::Restart { by: nick });
}

// Tests: `rehash/tests.rs`.
