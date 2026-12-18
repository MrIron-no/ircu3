//! `WALLUSERS :<text>` — IRCu `m_wallusers.c` `mo_wallusers` (line 118): a message to every `+w` user.
//!
//! Operator-only (`m_not_oper`'s `481`; operator classes: an operator whose scope is the network), `461` without text. As WALLOPS (`wallops.rs` `wall`): network-wide
//! (`MsgKind::Wallusers`), `:<nick>!<user>@<host> WALLOPS :$ <text>` to every `+w` client.

use ircu3_node::io::MsgKind;

use crate::commands::wallops::wall;
use crate::line::IrcLine;
use crate::server::{ConnId, Server};

/// `WALLUSERS`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    wall(server, conn, line, MsgKind::Wallusers);
}

#[cfg(test)]
mod tests;
