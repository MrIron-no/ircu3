//! `HYDRA` of a registered client (ircu3's own command, no IRCu counterpart): the Hydra multi-connection
//! session commands, [`Server::hydra_command`] in `server/hydra.rs` (protocol in [`crate::hydra`]). Before
//! registration only `HYDRA ATTACH` is taken, by the connection (`conn.rs` `ClientConn::on_hydra`).

use crate::line::IrcLine;
use crate::server::{ConnId, Server};

/// `HYDRA`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    server.hydra_command(conn, line);
}
