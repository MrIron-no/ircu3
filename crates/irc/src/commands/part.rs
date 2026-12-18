//! `PART` — IRCu `m_part.c` `m_part` (line 107).
//!
//! Pre-validated against the merged state so the client gets IRCu's immediate numerics; a command that passes is
//! injected as a state op and core `apply` still decides. Nothing here echoes a change: the line comes from the view
//! diff once the event is applied.
//!
//! State: `InjectOp::Part`, applied by core `apply` (`ChannelPart`).

use ircu3_core::sline::SlineTypes;
use ircu3_node::io::InjectOp;

use crate::commands::common::{Ctx, clean, find_channel, split_list};
use crate::isupport::KICKLEN;
use crate::line::IrcLine;
use crate::server::{ConnId, Server};

/// Longest PART reason (as KICKLEN).
pub(crate) const PARTLEN: usize = KICKLEN;

/// `PART`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    part(server, conn, line);
}

/// `PART <#c>[,<#c>…] [:<reason>]`.
fn part(server: &mut Server, conn: ConnId, line: &IrcLine) {
    let Some(cx) = Ctx::of(server, conn) else {
        return;
    };
    let Some(list) = line.params.first().filter(|l| !l.is_empty()) else {
        server.reply(conn, vec![cx.need_more_params("PART")]);
        return;
    };
    let reason = line
        .params
        .get(1)
        .map_or_else(String::new, |r| clean(r, PARTLEN));
    // IRCu's `colors`: a `^C` or ESC in the reason.
    let colours = reason.bytes().any(|b| b == 3 || b == 27);
    // S-lines of type `L` (`m_part.c` 138): a matching reason is dropped on every channel.
    let slined = !reason.is_empty() && server.sline_strips(conn, SlineTypes::PART, &reason);
    for name in split_list(list) {
        let found = find_channel(server, cx.me, name).map(|c| {
            // `+u` drops every reason, `+c` a coloured one (`m_part.c` 163-166).
            let filtered = slined || c.modes.no_part_msgs || (c.modes.no_colour && colours);
            (
                c.name.clone(),
                c.members.contains_key(&cx.me),
                server.member_can_speak(cx.me, c) && !filtered,
            )
        });
        match found {
            None => server.reply(conn, vec![cx.no_such_channel(name)]),
            Some((display, false, _)) => server.reply(conn, vec![cx.not_on_channel(&display)]),
            Some((display, true, can_speak)) => {
                // IRCu's m_part: a member who may not speak (`+m` unvoiced, or banned) parts without a reason; so does one
                // whose delayed target is still without a free target, and one on a `+u` channel or with
                // colours on a `+c` one. The target check always runs (it spends a target).
                let target_limited = server.part_target_limited(conn, &display);
                let op = InjectOp::Part {
                    session: cx.me,
                    channel: display.clone(),
                    reason: if can_speak && !target_limited {
                        reason.clone()
                    } else {
                        String::new()
                    },
                };
                server.inject(conn, &display, op);
            }
        }
    }
}

#[cfg(test)]
mod tests;
