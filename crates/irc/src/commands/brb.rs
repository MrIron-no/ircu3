//! `BRB <reason>` of a registered client (IRCv3 resume, `draft/resume-0.6` as `undernet.org/resume`; no IRCu
//! counterpart): hold the session for a resume and close the connection, [`Server::brb_command`] in
//! `server/resume.rs`.

use crate::line::IrcLine;
use crate::server::{ConnId, Server};

/// `BRB`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    server.brb_command(conn, line);
}
