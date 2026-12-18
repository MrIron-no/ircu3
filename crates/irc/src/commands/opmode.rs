//! `OPMODE <#chan> <modes> [<params>…]` — IRCu `m_opmode.c` `mo_opmode` (line 251): an operator changes a channel's
//! modes without being a channel operator.
//!
//! An opt-in network feature: unless the signed network config has `[features] opmode =
//! true`, OPMODE answers `421 OPMODE :Unknown command` (and the node refuses a client's `OperMode`); CLEARMODE is not
//! gated. Operator-only (`m_not_oper`'s `481`). `517 OPMODE :Command disabled.` unless `CONFIG_OPERCMDS` (IRCu's default:
//! off; `config_opercmds` in node.toml); `461` with fewer than two parameters; a leading `!` (forcing past a
//! quarantine, which ircu3 does not have) needs `FORCE_OPMODE`, and every OPMODE (and CLEARMODE) needs `OPMODE`,
//! each with a network-wide scope (operator classes; local OPMODE is gone with `&` channels): else `481`;
//! `403` for no such channel. The modes are parsed as a channel operator's MODE (`MODE_PARSE_FORCE`:
//! `commands/mode.rs` `parse_modes`, with its `472`/`461`/`401`/`441`/`467`/`525`/`478` notes) and injected as
//! `OperMode`, whose authority core apply checks against the replicated grant resolved live. Members see the `MODE` from the server under `HIS_MODEWHO` (IRCu's default), else from the operator
//! (`diff.rs` `Hints::hide_oper_modes`).

use ircu3_core::oper::Target;
use ircu3_core::privs::Priv;
use ircu3_node::io::InjectOp;

use crate::commands::common::{Ctx, find_channel};
use crate::commands::mode::{ModeNote, parse_modes_as};
use crate::line::IrcLine;
use crate::numeric;
use crate::server::{ConnId, Server};

/// `OPMODE`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    // An opt-in network feature: off, OPMODE is an unknown command.
    if !ircu3_core::rules::features(server.state()).opmode {
        crate::commands::common::not_implemented(server, conn, line);
        return;
    }
    let Some(cx) = Ctx::of(server, conn) else {
        return;
    };
    let Some(chname) = forced_channel(server, conn, &cx, line, "OPMODE", 2) else {
        return;
    };
    let Some(chan) = find_channel(server, cx.me, chname).filter(|_| is_channel_name(chname)) else {
        server.reply(conn, vec![cx.no_such_channel(chname)]);
        return;
    };
    let display = chan.name.clone();
    let resolve = |nick: &str| {
        let sid = server.find_user(nick)?;
        Some((sid, server.state().users[&sid].nick.clone()))
    };
    let parsed = parse_modes_as(
        chan,
        true,
        server.ban_exceptions(),
        Some(ircu3_core::rules::LIST_CEILING),
        &line.params[1..],
        resolve,
    );
    let lines = notes(&cx, &display, &parsed.notes);
    if !lines.is_empty() {
        server.reply(conn, lines);
    }
    if !parsed.changes.is_empty() {
        server.notice_forced_modes(&cx.nick, &cx.server, &display, &parsed.changes);
        let op = InjectOp::OperMode {
            session: cx.me,
            channel: display.clone(),
            changes: parsed.changes,
        };
        server.inject(conn, &display, op);
    }
}

/// The checks OPMODE and CLEARMODE share (`mo_opmode`, `mo_clearmode`): operator, `CONFIG_OPERCMDS`, at least
/// `min_params`, the `!` force privilege and the (local) opmode privilege. The channel name without `!`, or `None`
/// once answered.
pub(crate) fn forced_channel<'a>(
    server: &mut Server,
    conn: ConnId,
    cx: &Ctx,
    line: &'a IrcLine,
    command: &str,
    min_params: usize,
) -> Option<&'a str> {
    let (s, n) = (cx.server.as_str(), cx.nick.as_str());
    let Some(oper) = server.oper_of(conn) else {
        server.reply(conn, vec![numeric::err_noprivileges(s, n)]);
        return None;
    };
    if !server.config().config_opercmds {
        server.reply(conn, vec![numeric::err_disabled(s, n, command)]);
        return None;
    }
    if line.params.len() < min_params || line.params[0].is_empty() {
        server.reply(conn, vec![cx.need_more_params(command)]);
        return None;
    }
    let mut chname = line.params[0].as_str();
    if let Some(rest) = chname.strip_prefix('!') {
        chname = rest;
        if !oper.may(Priv::ForceOpmode, Target::Network) {
            server.reply(conn, vec![numeric::err_noprivileges(s, n)]);
            return None;
        }
    }
    // Operator classes: channels are network-wide, so the scope must be the network.
    if !oper.may(Priv::Opmode, Target::Network) {
        server.reply(conn, vec![numeric::err_noprivileges(s, n)]);
        return None;
    }
    Some(chname)
}

/// IRCu `IsChannelName`: `#` or `&`.
pub(crate) fn is_channel_name(name: &str) -> bool {
    name.starts_with('#') || name.starts_with('&')
}

/// The replies to `notes` (`MODE`'s, but a forced change is never denied).
fn notes(cx: &Ctx, display: &str, notes: &[ModeNote]) -> Vec<IrcLine> {
    let (s, n) = (cx.server.as_str(), cx.nick.as_str());
    let mut lines = Vec::new();
    for note in notes {
        match note {
            ModeNote::Unknown(c) => lines.push(cx.text(
                crate::commands::mode::ERR_UNKNOWNMODE,
                &[&c.to_string()],
                "is unknown mode char to me",
            )),
            ModeNote::NeedMoreParams(cmd) => lines.push(cx.need_more_params(cmd)),
            ModeNote::NoSuchNick(nick) => lines.push(cx.no_such_nick(nick)),
            ModeNote::NotOnChannel(nick) => {
                lines.push(numeric::err_usernotinchannel(s, n, nick, display));
            }
            ModeNote::KeySet => lines.push(cx.text(
                crate::commands::mode::ERR_KEYSET,
                &[display],
                "Channel key already set",
            )),
            ModeNote::InvalidKey => lines.push(cx.text(
                crate::commands::mode::ERR_INVALIDKEY,
                &[display],
                "Key is not well-formed",
            )),
            ModeNote::ListFull(mask) => lines.push(cx.text(
                crate::commands::mode::ERR_BANLISTFULL,
                &[display, mask],
                "Channel ban/ignore list is full",
            )),
            // A list query (`OPMODE #c b`) lists nothing in IRCu (`MODE_PARSE_FORCE` without `MODE_PARSE_SET` of a
            // list); `Denied` cannot happen for a forced change.
            ModeNote::Denied | ModeNote::ListBans | ModeNote::ListExcepts => {}
        }
    }
    lines
}

#[cfg(test)]
mod tests;
