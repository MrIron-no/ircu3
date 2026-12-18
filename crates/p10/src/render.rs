//! Typed P10 messages to wire lines, in the forms ircu2 sends (the `sendcmdto_*` format strings cited per body),
//! and BURST packing (`ircd/channel.c:1014-1222` `send_channel_modes`).
//!
//! Prefixed messages use tokens; the unprefixed link-setup lines (`PASS`, `SERVER`, `ERROR`) use long names.
//! [`render`] refuses a message that would not parse back to itself (a parameter with a blank or CR/LF, a line
//! over 510 bytes): callers building messages from free text pass it through [`crate::wire::sanitize_text`] and
//! cut it to fit first.

use crate::base64::{self, ServerNumeric};
use crate::parse::{Body, Burst, BurstMember, BurstModes, ChanModeChange, MAX_OPLEVEL, Message};
use crate::tokens::Command;
use crate::wire::{Line, MAX_BODY_BYTES, WireError};

/// `NUMNICKLEN + 3 + MAXOPLEVELDIGITS` (`ircd/channel.c:1077`): room kept for one more BURST member, `,YYXXX:v999`.
const MEMBER_ROOM: usize = 5 + 3 + 3;

/// Renders a message as a line. Prefixed messages use tokens; unprefixed ones the long name.
pub fn render(m: &Message) -> Result<Line, WireError> {
    let prefix = m.source.map(|s| s.to_string());
    let cmd = |c: Command| -> String {
        if m.source.is_some() {
            c.token().to_string()
        } else {
            c.name().to_string()
        }
    };
    let s = |v: &str| v.to_string();
    let n = |v: u64| v.to_string();
    let line = |c: Command, params: Vec<String>| Line {
        prefix: prefix.clone(),
        command: cmd(c),
        params,
        trailing: false,
    };
    let out = match &m.body {
        Body::Pass { password } => line(Command::Pass, vec![password.clone()]).with_trailing(),
        Body::Server(si) => {
            // "SERVER %s 1 %Tu %Tu J%s %s%s +%s6 :%s" (ircd/s_serv.c:131-136) and
            // "%s %d 0 %Tu %s%u %s%s +%s%s%s%s :%s" (ircd/s_serv.c:241-246).
            line(
                Command::Server,
                vec![
                    si.name.clone(),
                    si.hops.to_string(),
                    n(si.start_ts),
                    n(si.link_ts),
                    format!("{}{}", if si.bursting { 'J' } else { 'P' }, si.protocol),
                    base64::format_server_yxx(si.numeric, si.capacity),
                    format!("+{}", si.flags.letters()),
                    si.description.clone(),
                ],
            )
            .with_trailing()
        }
        Body::Error { message } => line(Command::Error, vec![message.clone()]).with_trailing(),
        Body::Nick(ni) => {
            // "%s %d %Tu %s %s %s%s%s%s %s%s :%s" (ircd/s_serv.c:254-262).
            let mut params = vec![
                ni.nick.clone(),
                ni.hops.to_string(),
                n(ni.ts),
                ni.user.clone(),
                ni.host.clone(),
            ];
            if !ni.umodes.is_empty() {
                params.push(format!("+{}", ni.umodes.letters()));
                // Arguments in userModeList order: `r` then `z` (ircd/s_user.c:1352-1390).
                if ni.umodes.has('r') {
                    match &ni.account {
                        Some(a) => params.push(a.to_wire()),
                        None => return Err(WireError::BadParam),
                    }
                }
                if let (true, Some(fp)) = (ni.umodes.has('z'), &ni.fingerprint) {
                    params.push(fp.clone());
                }
            }
            params.push(base64::encode_ip(ni.ip));
            params.push(ni.numeric.to_string());
            params.push(ni.realname.clone());
            line(Command::Nick, params).with_trailing()
        }
        Body::NickChange { nick, ts } => line(Command::Nick, vec![nick.clone(), n(*ts)]),
        Body::Quit { reason } => line(Command::Quit, vec![reason.clone()]).with_trailing(),
        Body::Kill {
            target,
            path,
            reason,
        } => {
            // "%C :%s!%s %s" (ircd/m_kill.c:134): path and reason share the trailing parameter on P10.
            let last = match reason {
                Some(r) => format!("{path} {r}"),
                None => path.clone(),
            };
            line(Command::Kill, vec![target.to_string(), last]).with_trailing()
        }
        Body::Squit {
            server,
            link_ts,
            reason,
        } => line(
            Command::Squit,
            vec![server.clone(), n(*link_ts), reason.clone()],
        )
        .with_trailing(),
        Body::EndOfBurst => line(Command::EndOfBurst, vec![]),
        Body::EobAck => line(Command::EobAck, vec![]),
        Body::Ping { params } => line(Command::Ping, params.clone()),
        Body::Pong { params } => line(Command::Pong, params.clone()),
        Body::Away { message } => match message {
            // ":%s" / "" (ircd/m_away.c:166-173).
            Some(msg) => line(Command::Away, vec![msg.clone()]).with_trailing(),
            None => line(Command::Away, vec![]),
        },
        Body::Account {
            target,
            account,
            id,
            flags,
        } => {
            // "%C %s %qu %qu" / "%C %s %qu" / "%C %s" (ircd/m_account.c:199-204).
            let mut params = vec![target.to_string(), account.clone()];
            match (id, flags) {
                (None, None) => {}
                (Some(id), None) => params.push(n(*id)),
                (id, Some(flags)) => {
                    params.push(n(id.unwrap_or(0)));
                    params.push(n(*flags));
                }
            }
            line(Command::Account, params)
        }
        Body::UserMode { nick, modes } => {
            line(Command::Mode, vec![nick.clone(), modes.clone()]).with_trailing()
        }
        Body::UserOpmode { target, mode } => {
            line(Command::Opmode, vec![target.to_string(), mode.clone()])
        }
        Body::Burst(b) => {
            // " :%" before the bans (ircd/channel.c:1196-1197).
            let l = line(Command::Burst, burst_params(b)?);
            if b.bans.is_empty() {
                l
            } else {
                l.with_trailing()
            }
        }
        Body::Create { channels, ts } => line(Command::Create, vec![channels.join(","), n(*ts)]),
        Body::Join { channels, ts } => {
            let mut params = vec![channels.join(",")];
            params.extend(ts.map(n));
            line(Command::Join, params)
        }
        Body::Part { channels, reason } => match reason {
            Some(r) => line(Command::Part, vec![channels.join(","), r.clone()]).with_trailing(),
            None => line(Command::Part, vec![channels.join(",")]),
        },
        Body::Kick {
            channel,
            target,
            reason,
        } => line(
            Command::Kick,
            vec![channel.clone(), target.to_string(), reason.clone()],
        )
        .with_trailing(),
        Body::Topic {
            channel,
            chan_ts,
            topic_ts,
            setter,
            text,
        } => {
            // "%H %Tu %Tu %s :%s" (ircd/m_topic.c:78). Earlier fields are written as 0 when a later one is given.
            let mut params = vec![channel.clone()];
            let depth = match (chan_ts, topic_ts, setter) {
                (_, _, Some(_)) => 3,
                (_, Some(_), None) => 2,
                (Some(_), None, None) => 1,
                (None, None, None) => 0,
            };
            if depth >= 1 {
                params.push(n(chan_ts.unwrap_or(0)));
            }
            if depth >= 2 {
                params.push(n(topic_ts.unwrap_or(0)));
            }
            if let (3, Some(who)) = (depth, setter) {
                params.push(who.clone());
            }
            params.push(text.clone());
            line(Command::Topic, params).with_trailing()
        }
        Body::Mode {
            channel,
            changes,
            ts,
        } => {
            // "%H %s%s%s%s%s%s%s%s %Tu" (ircd/channel.c:2040-2045).
            let mut params = vec![channel.clone()];
            params.extend(mode_params(changes)?);
            params.extend(ts.map(n));
            line(Command::Mode, params)
        }
        Body::Opmode { channel, changes } => {
            let mut params = vec![channel.clone()];
            params.extend(mode_params(changes)?);
            line(Command::Opmode, params)
        }
        Body::Clearmode { channel, letters } => {
            line(Command::Clearmode, vec![channel.clone(), letters.clone()])
        }
        Body::Destruct { channel, ts } => line(Command::Destruct, vec![channel.clone(), n(*ts)]),
        Body::Invite { nick, channel, ts } => {
            let mut params = vec![nick.clone(), channel.clone()];
            params.extend(ts.map(n));
            line(Command::Invite, params)
        }
        Body::Privmsg { target, text } => {
            line(Command::Privmsg, vec![target.clone(), text.clone()]).with_trailing()
        }
        Body::Notice { target, text } => {
            line(Command::Notice, vec![target.clone(), text.clone()]).with_trailing()
        }
        Body::Wallchops { channel, text } => {
            line(Command::Wallchops, vec![channel.clone(), text.clone()]).with_trailing()
        }
        Body::Wallvoices { channel, text } => {
            line(Command::Wallvoices, vec![channel.clone(), text.clone()]).with_trailing()
        }
        Body::Wallops { text } => line(Command::Wallops, vec![s(text)]).with_trailing(),
        Body::Wallusers { text } => line(Command::Wallusers, vec![s(text)]).with_trailing(),
        Body::Desynch { text } => line(Command::Desynch, vec![s(text)]).with_trailing(),
        Body::Silence { target, masks } => {
            line(Command::Silence, vec![target.clone(), masks.clone()])
        }
        Body::Gline(g) => {
            let action = match g.action {
                crate::parse::GlineAction::Activate => "+",
                crate::parse::GlineAction::Deactivate => "-",
                crate::parse::GlineAction::LocalActivate => ">",
                crate::parse::GlineAction::LocalDeactivate => "<",
                crate::parse::GlineAction::Modify => "",
            };
            let mut params = vec![
                g.target.clone(),
                format!("{}{action}{}", if g.force { "!" } else { "" }, g.mask),
            ];
            match (g.expire, g.lastmod) {
                (Some(e), Some(l)) => {
                    params.push(n(e));
                    params.push(n(l));
                    params.extend(g.lifetime.map(n));
                    params.extend(g.reason.clone());
                }
                (None, Some(l)) => params.push(n(l)),
                _ => {}
            }
            let mut l = line(Command::Gline, params);
            l.trailing = g.reason.is_some() && g.expire.is_some() && g.lastmod.is_some();
            l
        }
        Body::Jupe(j) => line(
            Command::Jupe,
            vec![
                j.target.clone(),
                format!("{}{}", if j.active { '+' } else { '-' }, j.server),
                n(j.expire),
                n(j.lastmod),
                j.reason.clone(),
            ],
        )
        .with_trailing(),
        Body::Sline(l) => line(
            Command::Sline,
            vec![
                if l.active { "+" } else { "-" }.to_string(),
                n(l.lastmod),
                n(l.expire),
                l.types.letters(),
                l.pattern.clone(),
            ],
        )
        .with_trailing(),
        Body::Config { ts, key, value } => {
            let mut params = vec![n(*ts), key.clone()];
            match value {
                Some(v) => {
                    params.push(v.clone());
                    line(Command::Config, params).with_trailing()
                }
                None => line(Command::Config, params),
            }
        }
        Body::Settime { ts, target } => {
            let mut params = vec![n(*ts)];
            params.extend(target.clone());
            line(Command::Settime, params)
        }
        Body::Numeric { code, target, rest } => Line {
            prefix: prefix.clone(),
            command: format!("{code:03}"),
            params: vec![target.clone(), rest.clone()],
            trailing: false,
        },
        Body::Other { command, params } => line(*command, params.clone()),
    };
    Ok(out)
}

/// [`render`] then [`Line::to_wire`]: the line body without CRLF.
pub fn to_wire(m: &Message) -> Result<String, WireError> {
    render(m)?.to_wire()
}

/// A mode string and its arguments, writing a sign whenever the sense changes (the parser reads any mix).
fn mode_params(changes: &[ChanModeChange]) -> Result<Vec<String>, WireError> {
    if changes.is_empty() {
        return Err(WireError::BadParam);
    }
    let mut modes = String::new();
    let mut args = Vec::new();
    let mut sense = None;
    for c in changes {
        if sense != Some(c.add) {
            modes.push(if c.add { '+' } else { '-' });
            sense = Some(c.add);
        }
        modes.push(c.mode.letter());
        args.extend(c.mode.arg());
    }
    let mut out = vec![modes];
    out.extend(args);
    Ok(out)
}

/// The mode block of a BURST's first line: `+<flags>[l][k][A][U]` and the arguments in that order
/// (`ircd/channel.c:909-975`). Empty when there is nothing to send (`modebuf[1]` check, :1056).
fn burst_mode_params(m: &BurstModes) -> Vec<String> {
    let mut letters = m.flags.clone();
    let mut args = Vec::new();
    if let Some(l) = m.limit {
        letters.push('l');
        args.push(l.to_string());
    }
    for (c, v) in [('k', &m.key), ('A', &m.apass), ('U', &m.upass)] {
        if let Some(v) = v {
            letters.push(c);
            args.push(v.clone());
        }
    }
    if letters.is_empty() {
        return Vec::new();
    }
    let mut out = vec![format!("+{letters}")];
    out.extend(args);
    out
}

/// The parameters of one BURST line; members are put in canonical order first.
fn burst_params(b: &Burst) -> Result<Vec<String>, WireError> {
    let b = b.clone().canonical();
    let mut params = vec![b.channel.clone(), b.ts.to_string()];
    if let Some(m) = &b.modes {
        params.extend(burst_mode_params(m));
    }
    if !b.members.is_empty() {
        let send_levels = b
            .members
            .iter()
            .any(|m| m.op.is_some_and(|l| l < MAX_OPLEVEL));
        params.push(member_list(&b.members, send_levels));
    }
    if !b.bans.is_empty() {
        params.push(format!("%{}", b.bans.join(" ")));
    }
    Ok(params)
}

/// The member list of one BURST line, from canonically ordered members, with `send_channel_modes`'s specifiers
/// (`ircd/channel.c:1084-1131`): a specifier at the first member of each status group (and of the line), with the
/// absolute op level when `send_levels`, else `o`; later level changes in an op group as positive increments.
fn member_list(members: &[BurstMember], send_levels: bool) -> String {
    let mut out = String::new();
    let mut last_group = 0u8;
    let mut last_level = 0u16;
    for (i, m) in members.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&m.numeric.to_string());
        let level = m.op.unwrap_or(MAX_OPLEVEL);
        if m.group() != last_group {
            out.push(':');
            if m.voice {
                out.push('v');
            }
            if m.op.is_some() {
                if send_levels {
                    out.push_str(&level.to_string());
                } else {
                    out.push('o');
                }
            }
            last_group = m.group();
            last_level = level;
        } else if send_levels && m.op.is_some() && level != last_level {
            out.push(':');
            out.push_str(&level.saturating_sub(last_level).to_string());
            last_level = level;
        }
    }
    out
}

/// One channel's BURST lines as `send_channel_modes` packs them (`ircd/channel.c:1014-1222`): the first line
/// carries the mode block; members follow in canonical order while at least [`MEMBER_ROOM`] bytes are left in the
/// 510-byte body; then bans (`:%` before the first) while they fit; whatever does not fit continues on further
/// lines with the same channel and timestamp and no mode block. A channel with no members, modes or bans is one
/// three-parameter line (a zannel).
pub fn pack_burst(
    server: ServerNumeric,
    channel: &str,
    ts: u64,
    modes: &BurstModes,
    members: &[BurstMember],
    bans: &[String],
) -> Vec<Message> {
    let ordered = Burst {
        channel: channel.to_string(),
        ts,
        modes: None,
        members: members.to_vec(),
        bans: Vec::new(),
    }
    .canonical()
    .members;
    let send_levels = ordered
        .iter()
        .any(|m| m.op.is_some_and(|l| l < MAX_OPLEVEL));
    let head = format!("{server} B {channel} {ts}");
    // A ban too long for a line of its own can never be sent (ircu2 would loop sending empty lines).
    let bans: Vec<&String> = bans
        .iter()
        .filter(|b| head.len() + 3 + b.len() <= MAX_BODY_BYTES)
        .collect();
    let mode_block = burst_mode_params(modes).join(" ");
    let mut out = Vec::new();
    let (mut mi, mut bi) = (0usize, 0usize);
    let mut first = true;
    loop {
        let mut len = head.len();
        let line_modes = if first && !mode_block.is_empty() {
            len += 1 + mode_block.len();
            Some(modes.clone())
        } else {
            None
        };
        let start = mi;
        while mi < ordered.len() && MAX_BODY_BYTES.saturating_sub(len) >= MEMBER_ROOM {
            // The worst case is what counts for the fit; the rendered specifier is never longer.
            len += 1 + 5 + spec_len(&ordered, mi, start, send_levels);
            mi += 1;
        }
        let line_members = ordered[start..mi].to_vec();
        let mut line_bans = Vec::new();
        if mi == ordered.len() {
            while bi < bans.len() {
                let extra = if line_bans.is_empty() { 2 } else { 0 };
                if MAX_BODY_BYTES.saturating_sub(len) < bans[bi].len() + 1 + extra {
                    break;
                }
                len += bans[bi].len() + 1 + extra;
                line_bans.push(bans[bi].to_string());
                bi += 1;
            }
        }
        out.push(Message::new(
            crate::parse::Source::Server(server),
            Body::Burst(Burst {
                channel: channel.to_string(),
                ts,
                modes: line_modes,
                members: line_members,
                bans: line_bans,
            }),
        ));
        first = false;
        if mi == ordered.len() && bi == bans.len() {
            break;
        }
    }
    out
}

/// Length of member `i`'s specifier on a line whose first member is `start` (see [`member_list`]).
fn spec_len(members: &[BurstMember], i: usize, start: usize, send_levels: bool) -> usize {
    let m = &members[i];
    let level = m.op.unwrap_or(MAX_OPLEVEL);
    let prev = (i > start).then(|| &members[i - 1]);
    let prev_group = prev.map_or(0, |p| p.group());
    if m.group() != prev_group {
        let mut n = 1 + usize::from(m.voice);
        if m.op.is_some() {
            n += if send_levels {
                level.to_string().len()
            } else {
                1
            };
        }
        n
    } else if send_levels && m.op.is_some() && Some(level) != prev.and_then(|p| p.op) {
        1 + level
            .saturating_sub(prev.and_then(|p| p.op).unwrap_or(0))
            .to_string()
            .len()
    } else {
        0
    }
}

#[cfg(test)]
mod tests;
