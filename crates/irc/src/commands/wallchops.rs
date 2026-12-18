//! `WALLCHOPS <channel> :<text>` — IRCu `m_wallchops.c` `m_wallchops` (line 103): a NOTICE to a channel's operators.
//! Also `NOTICE @<channel> :<text>` (`m_notice.c` 124-127). WALLVOICES ([`super::wallvoices`]) shares [`wall_channel`].
//!
//! `411`/`412`, `403` for a channel that does not exist,
//! `404` when the sender may not send to it (`client_can_send_to_channel`; no `+c`/`+C` check here), the target-change
//! limit of a `+n` channel; a delayed member is revealed first. The message is the `MsgKind::Wallchops` to the
//! channel: every server delivers `:<sender> NOTICE @<channel> :@ <text>` to its own channel operators that are not
//! deaf (`server/delivery.rs`, IRCu's `SKIP_NONOPS | SKIP_DEAF`), and with `echo-message` the sender gets the same.
//!
//! State: none replicated; a message (`Server::submit_message`).

use ircu3_core::rules;
use ircu3_node::io::{MsgKind, MsgTarget};

use crate::commands::common::names;
use crate::commands::relay::client_tags;
use crate::line::IrcLine;
use crate::numeric;
use crate::server::{CannotSend, ConnId, Server};

/// `WALLCHOPS`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    wall_channel(server, conn, line, MsgKind::Wallchops);
}

/// WALLCHOPS and WALLVOICES (`m_wallchops`, `m_wallvoices`): `<channel> :<text>` in `line`'s parameters.
pub(crate) fn wall_channel(server: &mut Server, conn: ConnId, line: &IrcLine, kind: MsgKind) {
    let command = if kind == MsgKind::Wallchops {
        "WALLCHOPS"
    } else {
        "WALLVOICES"
    };
    let (s, me) = names(server, conn);
    let Some(name) = line.params.first().filter(|t| !t.is_empty()) else {
        server.reply(conn, vec![numeric::err_norecipient(&s, &me, command)]);
        return;
    };
    let Some(text) = line
        .params
        .last()
        .filter(|t| line.params.len() >= 2 && !t.is_empty())
    else {
        server.reply(conn, vec![numeric::err_notexttosend(&s, &me)]);
        return;
    };
    send(
        server,
        conn,
        name,
        text,
        client_tags(server, conn, line),
        kind,
    );
}

/// Send `text` to the channel `name` as `kind` (WALLCHOPS or WALLVOICES), with IRCu's replies.
pub(crate) fn send(
    server: &mut Server,
    conn: ConnId,
    name: &str,
    text: &str,
    tags: std::collections::BTreeMap<String, String>,
    kind: MsgKind,
) {
    let (s, me) = names(server, conn);
    if !server.is_channel_name(name) {
        server.reply(conn, vec![numeric::err_nosuchchannel(&s, &me, name)]);
        return;
    }
    let target = MsgTarget::Channel(rules::casefold_rfc1459(name));
    match server.submit_message(conn, target, kind, text.to_string(), tags) {
        // The 439, if any, went out with the check; a held message is answered by its verdict.
        Ok(()) | Err(CannotSend::TargetLimited | CannotSend::Held) => {}
        // IRCu names the channel as the client wrote it.
        Err(e) => server.reply(conn, vec![e.reply(&s, &me, name)]),
    }
}

#[cfg(test)]
mod tests;
