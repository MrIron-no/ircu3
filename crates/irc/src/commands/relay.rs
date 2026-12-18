//! The message relay shared by PRIVMSG, NOTICE and TAGMSG — IRCu `ircd_relay.c` (`relay_channel_message`,
//! `relay_private_message`, … and the fork's `relay_channel_tagmsg`/`relay_private_tagmsg`).
//!
//! `<target>{,<target>}`: at most [`MAX_TARGETS`] distinct targets (casefolded); further ones are ignored silently,
//! as IRCu's `unique_name_vector`. `411`/`412` (also for NOTICE, as IRCu); per target `401`/`403`/`404` except for
//! NOTICE, which never answers about its targets. `417` and the rate-limit notice are sent for every kind. A target
//! over IRCu's target-change limit (a user, or a `+n` channel) gets `439` or nothing (`server/flood.rs`). `301` for a
//! PRIVMSG or TAGMSG to an away user. TAGMSG needs `message-tags` (`421` without). Client-only (`+`) tags are
//! forwarded only from `message-tags` clients; every other tag is dropped.
//!
//! A user target: `477` if it has `+R` and the sender no account (PRIVMSG only; nothing for a NOTICE,
//! TAGMSG is not checked, as ircu2's `relay_private_tagmsg`); dropped silently, without `301`, if it silences the
//! sender or has `+c` and shares no channel with it (`relay_private_message`). Its server checks again at delivery.
//!
//! `nick[%host]@server` (`relay_directed_message`/`relay_directed_tagmsg`): only towards a P10
//! service server (`+s`), else `401`; submitted as a `Directed` target carrying the name as written, without the
//! target-change limit and the user filters, so the P10 border sends `P <nick@server> :text` (a secure message to
//! GNUWorld). `Server::find_message_target`.
//!
//! `$<server mask>` and `$@<host mask>` from an operator (`mo_privmsg`/`mo_notice` → `relay_masked_message`,
//! `relay_masked_notice`): `413` without a dot in the mask, `414` with a wildcard after its last dot; otherwise
//! submitted as a `Broadcast` tagged with the mask (`border::TAG_MASK`), and every server delivers it to its clients
//! that match (`sendcmdto_match_butone`, `match_it`: their server's name, or their displayed or real host), within
//! the operator's scope; the P10 border passes it on when a P10 user matches. No target-change limit, no S-line
//! check, and no user filter (SILENCE, `+d`), as in IRCu. From anyone else the target is a nick (`401`).
//!
//! State: none replicated; a message is submitted to the mesh (`Server::submit_message`) and delivered by
//! `server/delivery.rs`.

use std::collections::BTreeMap;

use ircu3_core::rules::casefold_rfc1459;
use ircu3_node::io::{MsgKind, MsgTarget};

use crate::caps::Cap;
use crate::commands::common::names;
use crate::isupport::MAX_TARGETS;
use crate::line::IrcLine;
use crate::numeric;
use crate::server::{CannotSend, ConnId, Server};

pub(crate) fn message(server: &mut Server, conn: ConnId, line: &IrcLine, kind: MsgKind) {
    let (s, me) = names(server, conn);
    let tags_cap = server
        .client(conn)
        .is_some_and(|c| c.caps().has(Cap::MessageTags));
    let command = line.command.as_str();
    if kind == MsgKind::Tagmsg && !tags_cap {
        server.reply(conn, vec![numeric::err_unknowncommand(&s, &me, command)]);
        return;
    }
    let Some(targets) = line.params.first().filter(|t| !t.is_empty()) else {
        server.reply(conn, vec![numeric::err_norecipient(&s, &me, command)]);
        return;
    };
    let text = if kind == MsgKind::Tagmsg {
        String::new()
    } else {
        match line.params.last().filter(|_| line.params.len() >= 2) {
            Some(text) if !text.is_empty() => text.clone(),
            _ => {
                server.reply(conn, vec![numeric::err_notexttosend(&s, &me)]);
                return;
            }
        }
    };
    let tags = client_tags(server, conn, line);
    for name in unique_targets(targets, MAX_TARGETS) {
        if name.starts_with('$') && kind != MsgKind::Tagmsg && server.is_oper(conn) {
            masked(server, conn, name, kind, &text, &tags);
            continue;
        }
        let (target, display) = if server.is_channel_name(name) {
            let key = casefold_rfc1459(name);
            let display = server
                .state()
                .channels
                .get(&key)
                .map_or_else(|| name.to_string(), |c| c.name.clone());
            (MsgTarget::Channel(key), display)
        } else {
            match server.find_message_target(name) {
                Some(target) => (target, name.to_string()),
                // `<name>@<service member>` with no such pseudo-user goes to the service, which decides
                // (stealth modules; `server/service.rs`).
                None if kind != MsgKind::Tagmsg && server.stealth_target(name).is_some() => {
                    if let Some(to) = server.stealth_target(name) {
                        server.stealth_send(conn, to, name, kind, text.clone(), tags.clone());
                    }
                    continue;
                }
                None => {
                    if kind != MsgKind::Notice {
                        let reply = CannotSend::NoSuchNick.reply(&s, &me, name);
                        server.reply(conn, vec![reply]);
                    }
                    continue;
                }
            }
        };
        match server.submit_message(conn, target.clone(), kind, text.clone(), tags.clone()) {
            Ok(()) => {
                if let MsgTarget::User(sid) = target
                    && kind != MsgKind::Notice
                    && let Some(u) = server.state().users.get(&sid)
                    && let Some(away) = &u.away
                {
                    let reply = numeric::rpl_away(&s, &me, &u.nick, away);
                    server.reply(conn, vec![reply]);
                }
            }
            // The 439, if any, went out with the check; a silenced or `+c` drop is not answered, nor is a message an
            // S-line holds (its verdict may answer later, `server/sline.rs`).
            Err(CannotSend::TargetLimited | CannotSend::Dropped | CannotSend::Held) => {}
            Err(e) => {
                let about_target = matches!(
                    e,
                    CannotSend::NoSuchNick
                        | CannotSend::NoSuchChannel
                        | CannotSend::CannotSendToChan
                        | CannotSend::NeedAccount
                );
                if kind == MsgKind::Notice && about_target {
                    continue;
                }
                server.reply(conn, vec![e.reply(&s, &me, &display)]);
            }
        }
    }
}

/// An operator's PRIVMSG or NOTICE to `$<server mask>` or `$@<host mask>` (`relay_masked_message`).
fn masked(
    server: &mut Server,
    conn: ConnId,
    mask: &str,
    kind: MsgKind,
    text: &str,
    tags: &BTreeMap<String, String>,
) {
    let (s, me) = names(server, conn);
    match toplevel(mask) {
        Toplevel::Missing => {
            server.reply(conn, vec![numeric::err_notoplevel(&s, &me, mask)]);
            return;
        }
        Toplevel::Wild => {
            server.reply(conn, vec![numeric::err_wildtoplevel(&s, &me, mask)]);
            return;
        }
        Toplevel::Ok => {}
    }
    let mut tags = tags.clone();
    tags.insert(crate::server::TAG_MASK.to_string(), mask.to_string());
    let sent = server.submit_message(conn, MsgTarget::Broadcast, kind, text.to_string(), tags);
    if let Err(e) = sent
        && !matches!(e, CannotSend::TargetLimited | CannotSend::Held)
    {
        server.reply(conn, vec![e.reply(&s, &me, mask)]);
    }
}

/// The top-level label of a `$` mask, as `relay_masked_message` checks it.
#[derive(Debug, PartialEq, Eq)]
enum Toplevel {
    /// No dot: `413 ERR_NOTOPLEVEL`.
    Missing,
    /// A `*` or `?` after the last dot: `414 ERR_WILDTOPLEVEL`.
    Wild,
    Ok,
}

fn toplevel(mask: &str) -> Toplevel {
    match mask.rsplit_once('.') {
        None => Toplevel::Missing,
        Some((_, tld)) if tld.contains(['*', '?']) => Toplevel::Wild,
        Some(_) => Toplevel::Ok,
    }
}

/// The client-only (`+`) tags of `line` a message carries: only from a client with `message-tags`.
pub(crate) fn client_tags(
    server: &Server,
    conn: ConnId,
    line: &IrcLine,
) -> BTreeMap<String, String> {
    let tags_cap = server
        .client(conn)
        .is_some_and(|c| c.caps().has(Cap::MessageTags));
    if !tags_cap {
        return BTreeMap::new();
    }
    line.tags
        .iter()
        .filter(|(k, _)| k.starts_with('+'))
        .map(|(k, v)| (k.clone(), v.clone().unwrap_or_default()))
        .collect()
}

/// 477 `<nick> :You need to be identified to a registered account to contact this user -- you can obtain an account
/// from <URLREG>` (ircu2 `s_user.c` `send_reply_blocked_unauth_user` 847-852).
pub(crate) fn err_blocked_unauth(server: &str, nick: &str, target: &str) -> IrcLine {
    let mut line = numeric::numeric(
        server,
        numeric::ERR_NEEDREGGEDNICK,
        nick,
        vec![target.to_string()],
    );
    numeric::push_text(
        &mut line,
        &format!(
            "You need to be identified to a registered account to contact this user -- you can obtain an \
             account from {}",
            numeric::URLREG
        ),
    );
    line
}

/// IRCu `unique_name_vector`: the non-empty comma-separated names, without casefolded duplicates, at most `max`.
fn unique_targets(list: &str, max: usize) -> Vec<&str> {
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for name in list.split(',').filter(|n| !n.is_empty()) {
        if out.len() == max {
            break;
        }
        if seen.insert(casefold_rfc1459(name)) {
            out.push(name);
        }
    }
    out
}

#[cfg(test)]
mod tests;
