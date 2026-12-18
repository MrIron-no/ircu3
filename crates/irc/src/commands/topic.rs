//! `TOPIC` — IRCu `m_topic.c` `m_topic` (line 112). TOPIC has no `404` in core `apply` (IRCu sends one).
//!
//! Pre-validated against the merged state so the client gets IRCu's immediate numerics; a command that passes is
//! injected as a state op and core `apply` still decides. Nothing here echoes a change: the line comes from the view
//! diff once the event is applied. A query (`TOPIC #c`) is answered directly.
//!
//! State: `InjectOp::Topic`, applied by core `apply` (`ChannelTopic`; a delayed member who changes the
//! topic is revealed there, `m_topic.c` 84-87).

use ircu3_core::ids::SessionId;
use ircu3_core::state::Channel;
use ircu3_node::io::InjectOp;

use crate::commands::common::{Ctx, clean, find_channel, is_op, split_list};
use crate::isupport::TOPICLEN;
use crate::line::IrcLine;
use crate::numeric;
use crate::render::is_token;
use crate::server::{ConnId, Server};

/// `TOPIC`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    topic(server, conn, line);
}

/// `TOPIC <#c>[,<#c>…] [:<text>]`: query (`331` or `332`+`333`) or set (empty text clears).
fn topic(server: &mut Server, conn: ConnId, line: &IrcLine) {
    let Some(cx) = Ctx::of(server, conn) else {
        return;
    };
    let Some(list) = line.params.first().filter(|l| !l.is_empty()) else {
        server.reply(conn, vec![cx.need_more_params("TOPIC")]);
        return;
    };
    let text = line.params.get(1).map(|t| clean(t, TOPICLEN));
    for name in split_list(list) {
        let mut lines = Vec::new();
        let mut set = None;
        // RFC 2811 §4.2.6: a `+s` channel the client is not on does not exist for TOPIC (IRCu answers 442).
        let found = find_channel(server, cx.me, name)
            .filter(|c| !c.modes.secret || c.members.contains_key(&cx.me));
        match found {
            None => lines.push(cx.no_such_channel(name)),
            Some(chan) => {
                let member = chan.members.contains_key(&cx.me);
                if text.is_some() && !member {
                    lines.push(cx.not_on_channel(&chan.name));
                } else if let Some(text) = &text {
                    // IRCu `m_topic`: `482` under +t, then `404` if the member cannot send (+m, banned).
                    if chan.modes.topic_ops && !is_op(chan, cx.me) {
                        lines.push(cx.chanop_needed(&chan.name));
                    } else if !can_send_as_member(server, chan, cx.me) {
                        lines.push(numeric::err_cannotsendtochan(
                            &cx.server, &cx.nick, &chan.name,
                        ));
                    } else {
                        set = Some((chan.name.clone(), text.clone()));
                    }
                } else if let Some(t) = &chan.topic {
                    lines.push(numeric::rpl_topic(
                        &cx.server, &cx.nick, &chan.name, &t.text,
                    ));
                    // A setter that cannot be one parameter (peer-supplied) leaves out 333, as the join burst does.
                    if is_token(numeric::topic_setter(&t.set_by)) {
                        lines.push(numeric::rpl_topicwhotime(
                            &cx.server,
                            &cx.nick,
                            &chan.name,
                            &t.set_by,
                            t.set_at.wall_ms / 1000,
                        ));
                    }
                } else {
                    lines.push(numeric::rpl_notopic(&cx.server, &cx.nick, &chan.name));
                }
            }
        }
        if !lines.is_empty() {
            server.reply(conn, lines);
        }
        if let Some((display, text)) = set {
            let op = InjectOp::Topic {
                session: cx.me,
                channel: display.clone(),
                text,
            };
            server.inject(conn, &display, op);
        }
    }
}

/// `me`, a member of `chan`, may send to it ([`Server::member_can_speak`]: `rules::member_can_send`, with `+M`, `+r`
/// and `+Z`).
fn can_send_as_member(server: &Server, chan: &Channel, me: SessionId) -> bool {
    server.member_can_speak(me, chan)
}

#[cfg(test)]
mod tests;
