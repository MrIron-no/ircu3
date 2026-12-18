//! IRCu's `m_ignore` (`parse.c`'s `msgtab`): `POST` (`m_quit` before registration, in `conn.rs`), the server-to-server
//! commands (`BURST`, `CREATE`, `DESTRUCT`, `END_OF_BURST`, `EOB_ACK`, `ERROR`, `RPONG`) and the services commands
//! (`ACCOUNT`, `CONFIG`, `SLINE`, `XQUERY`, `XREPLY`) a client may send are dropped without a reply. `XQUERY`
//! from an operator is IRCu's `mo_xquery`, which ircu3 does not port: `421`.

use crate::commands::common::not_implemented;
use crate::line::IrcLine;
use crate::server::{ConnId, Server};

/// `m_ignore`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    if line.command == "XQUERY" && server.is_oper(conn) {
        not_implemented(server, conn, line);
    }
}
