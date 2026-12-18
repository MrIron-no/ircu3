//! `QUIT [:<reason>]` of a registered client — IRCu `m_quit.c` `m_quit` (line 104). The quit itself is the
//! server's ([`Server::quit_command`] in `server.rs`); before registration QUIT is the connection's (`conn.rs`).

use crate::line::IrcLine;
use crate::server::{ConnId, Server};

/// `QUIT`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    server.quit_command(conn, line);
}

#[cfg(test)]
mod tests;
