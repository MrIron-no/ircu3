//! `CLEARMODE <#chan> [<modes>]` — IRCu `m_clearmode.c` `mo_clearmode` (line 280): an operator clears a channel's
//! modes.
//!
//! The checks are OPMODE's (`opmode.rs` `forced_channel`: `481`, `517 CLEARMODE` unless `CONFIG_OPERCMDS`, `461`
//! without a channel, `!` and the opmode privileges), then `403` for a name that is not `#`/`&` or no such channel.
//! The control string defaults to `ovpsmikbl`; the letters are injected as `ClearMode` and core apply does
//! `do_clearmode` (`apply_oper.rs`). Members see the resulting `MODE` from the server under `HIS_MODEWHO`, else from
//! the operator.

use ircu3_node::io::InjectOp;

use crate::commands::common::{Ctx, find_channel};
use crate::commands::opmode::{forced_channel, is_channel_name};
use crate::line::IrcLine;
use crate::server::{ConnId, Server};

/// `mo_clearmode`'s default control string.
pub(crate) const DEFAULT_CONTROL: &str = "ovpsmikbl";

/// `CLEARMODE`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    let Some(cx) = Ctx::of(server, conn) else {
        return;
    };
    let Some(chname) = forced_channel(server, conn, &cx, line, "CLEARMODE", 1) else {
        return;
    };
    let Some(chan) = find_channel(server, cx.me, chname).filter(|_| is_channel_name(chname)) else {
        server.reply(conn, vec![cx.no_such_channel(chname)]);
        return;
    };
    let display = chan.name.clone();
    let modes = line
        .params
        .get(1)
        .cloned()
        .unwrap_or_else(|| DEFAULT_CONTROL.to_string());
    server.notice_clearmode(&cx.nick, &display, &modes);
    let op = InjectOp::ClearMode {
        session: cx.me,
        channel: display.clone(),
        modes,
    };
    server.inject(conn, &display, op);
}

#[cfg(test)]
mod tests;
