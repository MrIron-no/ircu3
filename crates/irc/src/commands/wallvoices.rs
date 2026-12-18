//! `WALLVOICES <channel> :<text>` — IRCu `m_wallvoices.c` `m_wallvoices` (line 102): a NOTICE to a channel's voiced
//! users and operators.
//!
//! As WALLCHOPS ([`super::wallchops::wall_channel`]) with the `MsgKind::Wallvoices`: every server delivers
//! `:<sender> NOTICE @<channel> :+ <text>` to its own operators and voiced members that are not deaf (IRCu's
//! `SKIP_NONVOICES | SKIP_DEAF`); the `echo-message` copy names `@<channel>` too, as IRCu's.

use ircu3_node::io::MsgKind;

use crate::commands::wallchops::wall_channel;
use crate::line::IrcLine;
use crate::server::{ConnId, Server};

/// `WALLVOICES`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    wall_channel(server, conn, line, MsgKind::Wallvoices);
}
