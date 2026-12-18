//! `OPER <name> <password>` — IRCu `m_oper.c` `m_oper` (line 135). The check (oper blocks, the asynchronous
//! password verification, the commands held behind it) is the server's: [`Server::oper_command`] in
//! `server/oper.rs`, with the oper blocks and user modes in [`crate::oper`].

use crate::line::IrcLine;
use crate::server::{ConnId, Server};

/// `OPER`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    server.oper_command(conn, &line.params);
}

#[cfg(test)]
mod tests;
