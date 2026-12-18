//! `NICK` after registration — IRCu `m_nick.c` `m_nick` (line 143). Before registration NICK is the
//! connection's (`conn.rs` `ClientConn::on_nick`).
//!
//! `431` without a nick, `432` if no valid nick prefix remains, `433` for a nick jupe of the network (IRCu `m_nick.c`
//! 184-191, before anything else: also to operators, and for the user's own nick), silently ignored if unchanged,
//! `433` if held by anyone else in the state (split-hidden users included), `437` while neither op nor voice on a
//! channel that bans the user or silences it (`+m`, or `+M`/`+r` without an account; IRCu
//! `find_no_nickchange_channel`), `438` (and the old nick bounced back) when changing faster than IRCu's `NICK_DELAY` allows (`server/flood.rs`),
//! else a `NickChange` inject. The client sees its own `NICK` through the view diff, like everyone sharing a channel.
//!
//! State: `InjectOp::NickChange`, applied by core `apply` (`NickChange`).

use ircu3_core::ids::SessionId;
use ircu3_core::rules::{self, casefold_rfc1459};
use ircu3_node::io::InjectOp;

use crate::commands::common::names;
use crate::conn::parse_nick;
use crate::line::{IrcLine, truncate_to_fit};
use crate::numeric;
use crate::server::{ConnId, Server};

/// `NICK`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    nick(server, conn, line);
}

fn nick(server: &mut Server, conn: ConnId, line: &IrcLine) {
    let (s, me) = names(server, conn);
    let Some(session) = server.session_of(conn) else {
        return;
    };
    let Some(arg) = line.params.first().filter(|a| !a.is_empty()) else {
        server.reply(conn, vec![numeric::err_nonicknamegiven(&s, &me)]);
        return;
    };
    // The network's nick length (IRCu `FEAT_NICKLEN`), from the replicated state.
    let nicklen = rules::nicklen(server.state());
    let Some(wanted) = parse_nick(arg, nicklen) else {
        server.reply(
            conn,
            vec![numeric::err_erroneusnickname(
                &s,
                &me,
                &echo_nick(arg, nicklen),
            )],
        );
        return;
    };
    if rules::is_nick_juped(server.state(), &wanted) {
        server.reply(conn, vec![numeric::err_nicknameinuse(&s, &me, &wanted)]);
        return;
    }
    let current = server.state().users.get(&session).map(|u| u.nick.clone());
    if current.as_deref() == Some(wanted.as_str()) {
        // `:old NICK old`: nothing to do.
        return;
    }
    let held_by_other = server
        .state()
        .nicks
        .get(&casefold_rfc1459(&wanted))
        .is_some_and(|holder| *holder != session);
    if held_by_other {
        server.reply(conn, vec![numeric::err_nicknameinuse(&s, &me, &wanted)]);
        return;
    }
    if let Some(channel) = no_nick_change_channel(server, session) {
        server.reply(conn, vec![numeric::err_bannickchange(&s, &me, &channel)]);
        return;
    }
    if server.nick_change_too_fast(conn, &wanted) {
        return;
    }
    server.inject(
        conn,
        &wanted,
        InjectOp::NickChange {
            session,
            nick: wanted.clone(),
        },
    );
}

/// The attempted nick as a `432` token: first word, cut at `~` and to the nick length `nicklen` (as IRCu), `*` if
/// nothing is left.
fn echo_nick(arg: &str, nicklen: usize) -> String {
    let word = arg.split([' ', '~']).next().unwrap_or("");
    let word = truncate_to_fit(word.trim_start_matches(':'), nicklen);
    if word.is_empty() {
        "*".to_string()
    } else {
        word.to_string()
    }
}

/// IRCu `find_no_nickchange_channel` (`channel.c`): a channel where `session` is neither op nor voice and which is
/// `+m`, or `+M` or `+r` while the user has no account, or bans it by IRCu's full `find_ban` ([`rules::is_banned_v2`]:
/// addresses, CIDR, displayed and hidden host) (display name).
fn no_nick_change_channel(server: &Server, session: SessionId) -> Option<String> {
    let state = server.state();
    let user = state.users.get(&session)?;
    let settings = rules::settings(state);
    let exceptions = rules::ban_exceptions(state);
    user.channels
        .iter()
        .filter_map(|key| state.channels.get(key))
        .find(|chan| {
            let Some(m) = chan.members.get(&session) else {
                return false;
            };
            let modes = &chan.modes;
            !(m.op || m.voice)
                && (modes.moderated
                    || ((modes.moderate_noreg || modes.reg_only) && user.account.is_none())
                    || rules::is_banned_v2(chan, user, &settings, exceptions))
        })
        .map(|chan| chan.name.clone())
}

#[cfg(test)]
mod tests;
