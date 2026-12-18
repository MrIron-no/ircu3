//! `CNOTICE <nick> <channel> :<text>` — IRCu `m_cprivmsg.c` `m_cnotice` (line 124): a NOTICE to a channel member,
//! exempt from target limits. As CPRIVMSG ([`super::cprivmsg::whisper`]), without `301` and without `477` for a `+R`
//! target (no automatic replies to a NOTICE).

use ircu3_node::io::MsgKind;

use crate::commands::cprivmsg::whisper;
use crate::line::IrcLine;
use crate::server::{ConnId, Server};

/// `CNOTICE`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    whisper(server, conn, line, MsgKind::Notice);
}
