//! `JOIN` — IRCu `m_join.c` `m_join` (line 122).
//!
//! An `&` name is a channel name that is always refused with 403 (no local channels: `m_join.c` 178-181 with
//! `FEAT_LOCAL_CHANNELS` off), and the refusals follow IRCu's `+r` (477) and `+Z` (469) too ([`rules::can_join`]).
//!
//! Pre-validated against the merged state so the client gets IRCu's immediate numerics; a command that passes is
//! injected as a state op and core `apply` still decides. Nothing here echoes a change: the line comes from the view
//! diff once the event is applied. (A join's 332/333/353/366 burst too.)
//!
//! State: `InjectOp::Join`, applied by core `apply` (`ChannelJoin`); `JOIN 0` injects an `InjectOp::Part` per channel.

use ircu3_core::ids::SessionId;
use ircu3_core::privs::Priv;
use ircu3_core::rules::{self, JoinRefusal};
use ircu3_core::state::{Channel, State};
use ircu3_node::io::InjectOp;

use crate::commands::common::{Ctx, split_list};
use crate::isupport::MAX_CHANNELS;
use crate::line::IrcLine;
use crate::numeric;
use crate::server::{ConnId, Server};

/// `405 ERR_TOOMANYCHANNELS`.
pub(crate) const ERR_TOOMANYCHANNELS: &str = "405";
/// Reason of the parts of `JOIN 0` (IRCu's `JOINBUF_TYPE_PARTALL` comment).
pub(crate) const PART_ALL_REASON: &str = "Left all channels";

/// `JOIN`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    join(server, conn, line);
}

/// Why a join would be refused by apply: [`rules::can_join`] (`m_join.c` 214-228: `+i`, `+l`, `+r` 477, ban, `+k`,
/// `+Z` 469).
fn join_refusal(
    state: &State,
    chan: &Channel,
    me: SessionId,
    key: Option<&str>,
) -> Option<JoinRefusal> {
    let user = state.users.get(&me)?;
    let invited = chan.invites.contains(&me);
    let exceptions = rules::ban_exceptions(state);
    let settings = rules::settings(state);
    rules::can_join(chan, user, key, invited, &settings, exceptions).err()
}

/// The numeric for `refusal` (`s_err.c` texts).
fn refusal_reply(cx: &Ctx, refusal: JoinRefusal, channel: &str) -> IrcLine {
    let (s, n) = (cx.server.as_str(), cx.nick.as_str());
    match refusal {
        JoinRefusal::InviteOnly => numeric::err_inviteonlychan(s, n, channel),
        JoinRefusal::Full => numeric::err_channelisfull(s, n, channel),
        JoinRefusal::NeedReggedNick => numeric::err_needreggednick(s, n, channel),
        JoinRefusal::Banned => numeric::err_bannedfromchan(s, n, channel),
        JoinRefusal::BadKey => numeric::err_badchannelkey(s, n, channel),
        JoinRefusal::TlsOnly => numeric::err_tlsonlychan(s, n, channel),
    }
}

/// `JOIN <#c>[,<#c>…] [<key>[,<key>…]]`; `0` in the list parts every channel first (IRCu's `last0`: only the names
/// after the last `0` are joined, and the keys line up with them).
fn join(server: &mut Server, conn: ConnId, line: &IrcLine) {
    let Some(cx) = Ctx::of(server, conn) else {
        return;
    };
    let Some(list) = line.params.first().filter(|l| !l.is_empty()) else {
        server.reply(conn, vec![cx.need_more_params("JOIN")]);
        return;
    };
    let mut names = split_list(list);
    if let Some(zero) = names.iter().rposition(|n| *n == "0") {
        names.drain(..=zero);
        part_all(server, conn, &cx);
    }
    let mut keys = line
        .params
        .get(1)
        .map(|k| k.split(',').collect::<Vec<_>>())
        .unwrap_or_default()
        .into_iter();
    for name in names {
        // Empty keys are the same as no keys.
        let key = keys.next().filter(|k| !k.is_empty());
        // IRCu's `IsChannelName`: an `&` name is a channel name, refused below (after the BADCHAN check) as there are
        // no local channels (`m_join.c` 178-181, `FEAT_LOCAL_CHANNELS` off).
        let local = name
            .strip_prefix('&')
            .is_some_and(|rest| rules::valid_channel_name(&format!("#{rest}")));
        if !local && !rules::valid_channel_name(name) {
            server.reply(conn, vec![cx.no_such_channel(name)]);
            continue;
        }
        // Re-read per name: an accepted join is applied (and the state refreshed) before the next one.
        let state = server.state();
        let Some(user) = state.users.get(&cx.me) else {
            return;
        };
        // `m_join.c` 162-166: `CHAN_LIMIT` lifts the limit.
        if user.channels.len() >= MAX_CHANNELS
            && !server.oper_of(conn).is_some_and(|o| o.has(Priv::ChanLimit))
        {
            let reply = cx.text(
                ERR_TOOMANYCHANNELS,
                &[name],
                "You have joined too many channels",
            );
            server.reply(conn, vec![reply]);
            break;
        }
        // An active BADCHAN G-line keeps everyone but operators out (`m_join.c` 170-175: `474`).
        if user.oper.is_none() && server.badchan_in_force(name) {
            server.reply(
                conn,
                vec![numeric::err_bannedfromchan(&cx.server, &cx.nick, name)],
            );
            continue;
        }
        if local {
            server.reply(conn, vec![cx.no_such_channel(name)]);
            continue;
        }
        let folded = rules::casefold_rfc1459(name);
        let invited = match state.channels.get(&folded) {
            Some(chan) if chan.members.contains_key(&cx.me) => continue,
            Some(chan) => chan.invites.contains(&cx.me),
            None => false,
        };
        // IRCu checks the target before the join rules; without a free target the join still goes ahead.
        server.join_target(conn, name, invited);
        let state = server.state();
        if let Some(chan) = state.channels.get(&folded)
            && let Some(refusal) = join_refusal(state, chan, cx.me, key)
        {
            let reply = refusal_reply(&cx, refusal, &chan.name);
            server.reply(conn, vec![reply]);
            continue;
        }
        let op = InjectOp::Join {
            session: cx.me,
            channel: name.to_string(),
            key: key.map(str::to_string),
        };
        server.inject(conn, name, op);
    }
}

/// `JOIN 0`: part every channel.
fn part_all(server: &mut Server, conn: ConnId, cx: &Ctx) {
    let state = server.state();
    let Some(user) = state.users.get(&cx.me) else {
        return;
    };
    let names: Vec<String> = user
        .channels
        .iter()
        .filter_map(|key| state.channels.get(key).map(|c| c.name.clone()))
        .collect();
    for name in names {
        let op = InjectOp::Part {
            session: cx.me,
            channel: name.clone(),
            reason: PART_ALL_REASON.to_string(),
        };
        server.inject(conn, &name, op);
    }
}

#[cfg(test)]
mod tests;
