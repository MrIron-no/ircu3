//! `NOTICE` — IRCu `m_notice.c` `m_notice` (line 106). The relay itself is shared with the other message commands ([`super::relay`]).
//!
//! A target list starting `@#` (or `@&`) is a WALLCHOPS to the rest of it (`m_notice.c` 124-127), after
//! NOTICE's own `411`/`412`.

use ircu3_node::io::MsgKind;

use crate::commands::relay::{client_tags, message};
use crate::commands::wallchops;
use crate::line::IrcLine;
use crate::server::{ConnId, Server};

/// `NOTICE <target>{,<target>} :<text>`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    if let Some(channel) = line.params.first().and_then(|t| t.strip_prefix('@'))
        && server.is_channel_name(channel)
        && let Some(text) = line
            .params
            .last()
            .filter(|t| line.params.len() >= 2 && !t.is_empty())
    {
        let tags = client_tags(server, conn, line);
        wallchops::send(server, conn, channel, text, tags, MsgKind::Wallchops);
        return;
    }
    message(server, conn, line, MsgKind::Notice);
}

#[cfg(test)]
mod tests;
