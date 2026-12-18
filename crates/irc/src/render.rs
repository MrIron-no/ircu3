//! `ClientLine` → wire lines.
//!
//! Formats follow IRCu: `:n!u@h JOIN #c`, `:n!u@h PART #c [:reason]`, `:n!u@h KICK #c victim :reason`,
//! `:n!u@h QUIT :reason`, `:old!u@h NICK new`, `:src MODE #c +o-v a b`, `:src TOPIC #c :text`; a self join is the JOIN
//! followed by 332/333 (if a topic), 353… and 366.
//!
//! The client's capabilities ([`RenderCtx::caps`]) shape the lines as IRCu's (ircu2 `send.c`, `s_user.c`,
//! `msg_tag.c`): `extended-join` (`JOIN #c <account>|* :<realname>`), `away-notify` (`AWAY` lines, and one after the
//! `JOIN` of an away user), `account-notify` (`ACCOUNT`), `chghost` (`CHGHOST`, else `QUIT :Registered` and a rejoin),
//! `userhost-in-names` (`353` entries `nick!ident@host`), `multi-prefix`, `server-time` (`@time=`) and `account-tag`
//! (`@account=` on every line from a logged-in user, also with `message-tags`, as IRCu's `msg_tag_wants_account`).
//!
//! Peer-supplied strings are untrusted: free text (reasons, topics) is sanitized and
//! cut to fit; tokens (nicks, masks, keys) that cannot be one parameter are left out of NAMES and MODE lines; anything
//! else malformed makes the checked [`IrcLine::format`] refuse the line in [`to_wire`], which drops it and reports it.
//!
//! Nicks follow the local rules ([`is_valid_nick`]) everywhere, so a peer-supplied `@eve` or `+eve` can never pass for
//! channel status in NAMES or for another user. The policy is to skip, never to rewrite: such users are hidden from the
//! client view like split-hidden users (`crate::view::project`, `Server::is_visible`), and here, as a second line of
//! defence, NAMES leaves them out, a `MODE` drops the `+o`/`+v` changes naming them, a `KICK` of such a nick and a `NICK`
//! to one are not sent, and a line whose source is such a user is dropped ([`user_prefix`] refuses it). Only an actor
//! (the source of `KICK`, `MODE` and `TOPIC`) is shown as the server instead, so the client still learns what happened.

use ircu3_core::event::ChanFlag;
use ircu3_core::state::{ChannelModes, Membership};

use crate::caps::{Cap, CapSet};
use crate::conn::is_valid_nick;
use crate::diff::{ClientLine, DerivedMode, NamesEntry, Prefix, ShownModeChange};
use crate::line::{FormatError, IrcLine};
use crate::numeric;
use crate::view::ShownChannel;

/// At most this many mode parameters per MODE line (ISUPPORT `MODES=6`).
pub const MAX_MODE_PARAMS: usize = 6;

/// Per-client rendering options.
#[derive(Debug, Clone, Copy)]
pub struct RenderCtx<'a> {
    /// Client-facing server name: the prefix of server lines and numerics.
    pub server_name: &'a str,
    /// The client's current nick, the target of numerics not tied to a `SelfJoin`.
    pub nick: &'a str,
    /// The client's enabled capabilities: `server-time` adds `@time=` to every line, `multi-prefix` makes NAMES show
    /// `@+` for op and voice (else only the highest, `@`), and the others as the module docs say.
    pub caps: CapSet,
    /// The source of a server's `KICK` and `MODE` (a merge's Net Rider kicks, mode wipe and burst): IRCu's
    /// head-in-sand server name with `HIS_MODEWHO`, else `server_name`.
    pub actor_server: &'a str,
    /// The source of a server's `TOPIC` (a merge's topic clear): the head-in-sand server name with `HIS_BANWHO`
    /// (`m_topic.c` `do_settopic`), else `server_name`.
    pub topic_server: &'a str,
}

/// Wire bytes for some lines, and the lines [`IrcLine::format`] refused.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Wire {
    pub bytes: Vec<u8>,
    pub dropped: Vec<(IrcLine, FormatError)>,
}

/// Format `lines`; a line that fails the checked format is dropped (and listed in `dropped`), never sent.
pub fn to_wire(lines: &[IrcLine]) -> Wire {
    let mut wire = Wire::default();
    for line in lines {
        match line.format() {
            Ok(bytes) => wire.bytes.extend_from_slice(&bytes),
            Err(e) => wire.dropped.push((line.clone(), e)),
        }
    }
    wire
}

impl RenderCtx<'_> {
    fn has(&self, cap: Cap) -> bool {
        self.caps.contains(cap)
    }

    /// IRCu's `msg_tag_wants_account`: `account-tag` or `message-tags`.
    fn wants_account(&self) -> bool {
        self.has(Cap::AccountTag) || self.has(Cap::MessageTags)
    }
}

/// Render every line in order.
pub fn render_all(lines: &[ClientLine], ctx: &RenderCtx) -> Vec<IrcLine> {
    lines.iter().flat_map(|l| render(l, ctx)).collect()
}

/// Wire lines for one client line, `@time` tagged with `server-time`.
pub fn render(line: &ClientLine, ctx: &RenderCtx) -> Vec<IrcLine> {
    let mut out = match line {
        ClientLine::Nick { who, new_nick, .. } if is_valid_nick(new_nick) => {
            vec![cmd(ctx, who, "NICK", vec![new_nick.clone()])]
        }
        ClientLine::Nick { .. } => Vec::new(),
        ClientLine::Join {
            who,
            channel,
            account,
            realname,
            away,
            ..
        } => join_lines(
            ctx,
            who,
            channel,
            account.as_deref(),
            realname,
            away.as_deref(),
        ),
        ClientLine::SelfJoin {
            who,
            channel,
            secret,
            private,
            topic,
            members,
            account,
            realname,
            ..
        } => {
            let nick = match who {
                Prefix::User { nick, .. } => nick.as_str(),
                Prefix::Server => ctx.nick,
            };
            let mut v = vec![join_line(ctx, who, channel, account.as_deref(), realname)];
            if let Some(t) = topic {
                v.push(numeric::rpl_topic(ctx.server_name, nick, channel, &t.text));
                if is_token(numeric::topic_setter(&t.set_by)) {
                    v.push(numeric::rpl_topicwhotime(
                        ctx.server_name,
                        nick,
                        channel,
                        &t.set_by,
                        t.set_at.wall_ms / 1000,
                    ));
                }
            }
            let symbol = if *secret {
                '@'
            } else if *private {
                '*'
            } else {
                '='
            };
            v.extend(names_lines(ctx, nick, symbol, channel, members));
            v.push(numeric::rpl_endofnames(ctx.server_name, nick, channel));
            v
        }
        ClientLine::Part {
            who,
            channel,
            reason,
            ..
        } => {
            let mut l = cmd(ctx, who, "PART", vec![channel.clone()]);
            if !reason.is_empty() {
                numeric::push_text(&mut l, reason);
            }
            vec![l]
        }
        ClientLine::Kick {
            by,
            channel,
            target,
            reason,
            ..
        } if is_valid_nick(target) => {
            let mut l = actor_cmd(
                ctx,
                ctx.actor_server,
                by,
                "KICK",
                vec![channel.clone(), target.clone()],
            );
            numeric::push_text(&mut l, reason);
            vec![l]
        }
        ClientLine::Kick { .. } => Vec::new(),
        ClientLine::Quit { who, reason, .. } => {
            let mut l = cmd(ctx, who, "QUIT", vec![]);
            numeric::push_text(&mut l, reason);
            vec![l]
        }
        ClientLine::Mode {
            by,
            channel,
            changes,
            ..
        } => mode_lines(ctx, by, channel, changes),
        ClientLine::Topic {
            by, channel, text, ..
        } => {
            let mut l = actor_cmd(ctx, ctx.topic_server, by, "TOPIC", vec![channel.clone()]);
            numeric::push_text(&mut l, text);
            vec![l]
        }
        ClientLine::Account { who, account, .. } if ctx.has(Cap::AccountNotify) => {
            let account = account.as_deref().filter(|a| is_token(a)).unwrap_or("*");
            vec![cmd(ctx, who, "ACCOUNT", vec![account.to_string()])]
        }
        ClientLine::Account { .. } => Vec::new(),
        ClientLine::Away { who, message, .. } if ctx.has(Cap::AwayNotify) => {
            vec![away_line(ctx, who, message.as_deref())]
        }
        ClientLine::Away { .. } => Vec::new(),
        ClientLine::Realname { who, realname, .. } if ctx.has(Cap::Setname) => {
            let mut l = cmd(ctx, who, "SETNAME", vec![]);
            numeric::push_text(&mut l, realname);
            vec![l]
        }
        ClientLine::Realname { .. } => Vec::new(),
        ClientLine::HostChange {
            who,
            ident,
            host,
            me,
            rejoin,
            account,
            realname,
            away,
            ..
        } => host_change_lines(
            ctx,
            HostChange {
                who,
                ident,
                host,
                me: *me,
                rejoin,
                account: account.as_deref(),
                realname,
                away: away.as_deref(),
            },
        ),
    };
    if ctx.has(Cap::ServerTime) {
        let time = iso8601_ms(line.at_ms());
        for l in &mut out {
            l.tags.insert("time".to_string(), Some(time.clone()));
        }
    }
    out
}

/// The fields of a [`ClientLine::HostChange`].
struct HostChange<'a> {
    who: &'a Prefix,
    ident: &'a str,
    host: &'a str,
    me: bool,
    rejoin: &'a [crate::diff::Rejoin],
    account: Option<&'a str>,
    realname: &'a str,
    away: Option<&'a str>,
}

/// IRCu's `hide_hostmask`: `CHGHOST` for `chghost` clients; for others `QUIT :Registered` (not to the user itself,
/// which gets `396` instead), then per channel the `JOIN` under the new prefix (with `AWAY` for `away-notify`) and
/// the server's `MODE +o`/`+v`/`+ov` for its status (not to the user itself).
fn host_change_lines(ctx: &RenderCtx, h: HostChange) -> Vec<IrcLine> {
    let Prefix::User { nick, account, .. } = h.who else {
        return Vec::new();
    };
    if ctx.has(Cap::Chghost) {
        if !is_token(h.ident) || !is_token(h.host) {
            return Vec::new();
        }
        return vec![cmd(
            ctx,
            h.who,
            "CHGHOST",
            vec![h.ident.to_string(), h.host.to_string()],
        )];
    }
    let new = Prefix::User {
        nick: nick.clone(),
        ident: h.ident.to_string(),
        host: h.host.to_string(),
        account: account.clone(),
    };
    let mut out = Vec::new();
    if h.me {
        if is_token(h.host) {
            out.push(numeric::rpl_hosthidden(ctx.server_name, ctx.nick, h.host));
        }
    } else {
        let mut quit = cmd(ctx, h.who, "QUIT", vec![]);
        numeric::push_text(&mut quit, "Registered");
        out.push(quit);
    }
    for r in h.rejoin {
        out.extend(join_lines(
            ctx, &new, &r.channel, h.account, h.realname, h.away,
        ));
        if h.me || !is_valid_nick(nick) {
            continue;
        }
        let changes: Vec<ShownModeChange> = [(r.status.op, true), (r.status.voice, false)]
            .into_iter()
            .filter(|(on, _)| *on)
            .map(|(_, op)| {
                if op {
                    ShownModeChange::Op {
                        nick: nick.clone(),
                        on: true,
                    }
                } else {
                    ShownModeChange::Voice {
                        nick: nick.clone(),
                        on: true,
                    }
                }
            })
            .collect();
        out.extend(mode_lines(ctx, &Prefix::Server, &r.channel, &changes));
    }
    out
}

/// A user's `JOIN` (extended for `extended-join` clients), then its `AWAY` for `away-notify` clients when it is away
/// (IRCu's `joinbuf_join` and `hide_hostmask`).
fn join_lines(
    ctx: &RenderCtx,
    who: &Prefix,
    channel: &str,
    account: Option<&str>,
    realname: &str,
    away: Option<&str>,
) -> Vec<IrcLine> {
    let mut out = vec![join_line(ctx, who, channel, account, realname)];
    if let Some(away) = away.filter(|_| ctx.has(Cap::AwayNotify)) {
        out.push(away_line(ctx, who, Some(away)));
    }
    out
}

/// `:who JOIN #c`, or with `extended-join` `:who JOIN #c <account>|* :<realname>` (IRCu's `sendjointo_one`).
fn join_line(
    ctx: &RenderCtx,
    who: &Prefix,
    channel: &str,
    account: Option<&str>,
    realname: &str,
) -> IrcLine {
    if !ctx.has(Cap::ExtendedJoin) {
        return cmd(ctx, who, "JOIN", vec![channel.to_string()]);
    }
    let account = account.filter(|a| is_token(a)).unwrap_or("*");
    let mut l = cmd(
        ctx,
        who,
        "JOIN",
        vec![channel.to_string(), account.to_string()],
    );
    l.trailing = crate::line::Trailing::Always;
    numeric::push_text(&mut l, realname);
    l
}

/// `:who AWAY :<message>`, or `:who AWAY` when back.
fn away_line(ctx: &RenderCtx, who: &Prefix, message: Option<&str>) -> IrcLine {
    let mut l = cmd(ctx, who, "AWAY", vec![]);
    if let Some(m) = message {
        numeric::push_text(&mut l, m);
    }
    l
}

/// Replies to `MODE #c`, `MODE #c b` and `MODE #c e` for a member: 324, 329, 367…, 368, 348…, 349. Not time-tagged.
/// The key is shown only with `show_key` (IRCu shows it to channel operators), else `*`.
pub fn mode_query_replies(chan: &ShownChannel, ctx: &RenderCtx, show_key: bool) -> Vec<IrcLine> {
    let (s, n, c) = (ctx.server_name, ctx.nick, chan.name.as_str());
    let (modes, params) = channel_mode_string(chan, show_key);
    let mut out = vec![
        numeric::rpl_channelmodeis(s, n, c, &modes, &params),
        numeric::rpl_creationtime(s, n, c, chan.created.wall_ms / 1000),
    ];
    out.extend(
        chan.bans
            .iter()
            .filter(|m| is_token(m))
            .map(|m| numeric::rpl_banlist(s, n, c, m, None)),
    );
    out.push(numeric::rpl_endofbanlist(s, n, c));
    out.extend(
        chan.excepts
            .iter()
            .filter(|m| is_token(m))
            .map(|m| numeric::rpl_exceptlist(s, n, c, m)),
    );
    out.push(numeric::rpl_endofexceptlist(s, n, c));
    out
}

/// `+<flags>[l][k]` and their parameters, as in 324. Without `show_key` the key parameter is `*` (as IRCu for anyone
/// but a channel operator); a key that cannot be one parameter is left out entirely.
pub fn mode_string(modes: &ChannelModes, show_key: bool) -> (String, Vec<String>) {
    channel_modes(modes, false, false, show_key)
}

/// [`mode_string`] of a channel as a client is shown it: with the derived `+d`, and `+Z` shown as `+z` while some
/// member is not on TLS (IRCu's `channel_modes` for a local client).
pub fn channel_mode_string(chan: &ShownChannel, show_key: bool) -> (String, Vec<String>) {
    channel_modes(&chan.modes, chan.was_deljoins, chan.tls_insecure, show_key)
}

/// IRCu's `channel_modes` (`channel.c` 909-966) for a local client: the letters in its order, `s` or else `p`, `m t i
/// n r`, `D` or else the derived `d` (`was_deljoins`), `R c C u M`, the derived `z` (`+Z` while `tls_insecure`) or
/// else `Z`; then `l` and `k` with their parameters.
pub fn channel_modes(
    modes: &ChannelModes,
    was_deljoins: bool,
    tls_insecure: bool,
    show_key: bool,
) -> (String, Vec<String>) {
    let mut s = String::from("+");
    if modes.secret {
        s.push('s');
    } else if modes.private {
        s.push('p');
    }
    for (on, letter) in [
        (modes.moderated, 'm'),
        (modes.topic_ops, 't'),
        (modes.invite_only, 'i'),
        (modes.no_external, 'n'),
        (modes.reg_only, 'r'),
    ] {
        if on {
            s.push(letter);
        }
    }
    if modes.del_joins {
        s.push('D');
    } else if was_deljoins {
        s.push('d');
    }
    for (on, letter) in [
        (modes.registered, 'R'),
        (modes.no_colour, 'c'),
        (modes.no_ctcp, 'C'),
        (modes.no_part_msgs, 'u'),
        (modes.moderate_noreg, 'M'),
    ] {
        if on {
            s.push(letter);
        }
    }
    if modes.tls_only {
        s.push(if tls_insecure { 'z' } else { 'Z' });
    }
    key_limit(modes, show_key, s)
}

/// The letter of a derived mode.
pub fn derived_letter(mode: DerivedMode) -> char {
    match mode {
        DerivedMode::WasDelJoins => 'd',
        DerivedMode::TlsInsecure => 'z',
    }
}

/// Appends `l` and `k` to `s`, with their parameters, in IRCu's order (`channel.c` `channel_modes`): the key itself
/// with `show_key` (a channel operator asking), else `*`.
fn key_limit(modes: &ChannelModes, show_key: bool, mut s: String) -> (String, Vec<String>) {
    let mut params = Vec::new();
    if let Some(l) = modes.limit {
        s.push('l');
        params.push(l.to_string());
    }
    if let Some(k) = &modes.key {
        if !show_key {
            s.push('k');
            params.push("*".to_string());
        } else if is_token(k) {
            s.push('k');
            params.push(k.clone());
        }
    }
    (s, params)
}

/// Mode letter of a boolean flag.
pub fn flag_letter(flag: ChanFlag) -> char {
    match flag {
        ChanFlag::InviteOnly => 'i',
        ChanFlag::Moderated => 'm',
        ChanFlag::NoExternal => 'n',
        ChanFlag::TopicOps => 't',
        ChanFlag::Secret => 's',
        ChanFlag::Private => 'p',
        ChanFlag::RegOnly => 'r',
        ChanFlag::DelJoins => 'D',
        ChanFlag::Registered => 'R',
        ChanFlag::NoColour => 'c',
        ChanFlag::NoCtcp => 'C',
        ChanFlag::NoPartMsgs => 'u',
        ChanFlag::ModerateNoReg => 'M',
        ChanFlag::TlsOnly => 'Z',
    }
}

/// Nick prefix characters for NAMES.
pub fn status_prefix(m: Membership, multi_prefix: bool) -> &'static str {
    match (m.op, m.voice, multi_prefix) {
        (true, true, true) => "@+",
        (true, _, _) => "@",
        (false, true, _) => "+",
        (false, false, _) => "",
    }
}

/// `YYYY-MM-DDThh:mm:ss.sssZ` (UTC) for the IRCv3 `time` tag.
pub fn iso8601_ms(at_ms: u64) -> String {
    let secs = at_ms / 1000;
    let (y, m, d) = civil_from_days(secs / 86_400);
    let rem = secs % 86_400;
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60,
        at_ms % 1000
    )
}

/// Days since → (year, month, day), proleptic Gregorian (H. Hinnant's algorithm).
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + u64::from(m <= 2);
    (y, m, d)
}

/// Usable as one middle parameter: non-empty, no space/CR/LF/NUL, not starting with `:`.
pub fn is_token(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with(':')
        && !s.bytes().any(|b| matches!(b, 0 | b'\r' | b'\n' | b' '))
}

/// `nick!ident@host`, or `None` if the parts could make a client read another identity out of it: a nick that fails
/// [`is_valid_nick`] (which also rules out `!`, `@`, `:` and `+`); an ident or host that is empty or contains `!` or
/// `@`; or any part containing a space, CR, LF or NUL. Peer-supplied nicks are stored verbatim by core, so a nick like
/// `alice!~a@trusted` or `@eve` must not reach the wire. Hosts may contain `:` (IPv6).
pub fn user_prefix(nick: &str, ident: &str, host: &str) -> Option<String> {
    let clean = |s: &str, extra: &[char]| {
        !s.is_empty()
            && !s
                .chars()
                .any(|c| matches!(c, '!' | '@' | ' ' | '\r' | '\n' | '\0') || extra.contains(&c))
    };
    (is_valid_nick(nick) && clean(nick, &[':']) && clean(ident, &[]) && clean(host, &[]))
        .then(|| format!("{nick}!{ident}@{host}"))
}

/// The source of a line; `None` for a user prefix [`user_prefix`] refuses.
fn prefix_string(ctx: &RenderCtx, p: &Prefix) -> Option<String> {
    match p {
        Prefix::Server => Some(ctx.server_name.to_string()),
        Prefix::User {
            nick, ident, host, ..
        } => user_prefix(nick, ident, host),
    }
}

/// The `account` tag of a line from `p` for this client (`account-tag` or `message-tags`, a logged-in user).
fn account_tag(ctx: &RenderCtx, p: &Prefix, line: &mut IrcLine) {
    if let Prefix::User {
        account: Some(account),
        ..
    } = p
        && ctx.wants_account()
        && is_token(account)
    {
        line.tags
            .insert("account".to_string(), Some(account.clone()));
    }
}

/// A `KICK`, `MODE` or `TOPIC` from `by`: a user whose nick fails [`is_valid_nick`] is shown as the server, and the
/// server as `server` ([`RenderCtx::actor_server`], or [`RenderCtx::topic_server`] for a `TOPIC`).
fn actor_cmd(
    ctx: &RenderCtx,
    server: &str,
    by: &Prefix,
    command: &str,
    params: Vec<String>,
) -> IrcLine {
    match by {
        Prefix::User { nick, .. } if is_valid_nick(nick) => cmd(ctx, by, command, params),
        _ => IrcLine {
            prefix: Some(server.to_string()),
            command: command.to_string(),
            params,
            ..IrcLine::default()
        },
    }
}

/// A line from `src`. An unusable source leaves the prefix empty, which the checked format refuses
/// ([`FormatError::BadPrefix`]), so [`to_wire`] drops and reports the line without the forged identity.
fn cmd(ctx: &RenderCtx, src: &Prefix, command: &str, params: Vec<String>) -> IrcLine {
    let mut line = IrcLine {
        prefix: Some(prefix_string(ctx, src).unwrap_or_default()),
        command: command.to_string(),
        params,
        ..IrcLine::default()
    };
    account_tag(ctx, src, &mut line);
    line
}

/// The checked format's verdict; callers only act on [`FormatError::TooLong`].
fn body_fits(line: &IrcLine) -> Result<(), FormatError> {
    line.format().map(|_| ())
}

/// 353 lines holding as many names as fit in 512 bytes each. Names that fail [`is_valid_nick`] are left out.
fn names_lines(
    ctx: &RenderCtx,
    nick: &str,
    symbol: char,
    channel: &str,
    members: &[NamesEntry],
) -> Vec<IrcLine> {
    let uhnames = ctx.has(Cap::UserhostInNames);
    let entries: Vec<String> = members
        .iter()
        .filter(|e| is_valid_nick(&e.nick))
        .map(|e| {
            let status = status_prefix(e.status, ctx.has(Cap::MultiPrefix));
            match user_prefix(&e.nick, &e.ident, &e.host).filter(|_| uhnames) {
                Some(full) => format!("{status}{full}"),
                None => format!("{status}{}", e.nick),
            }
        })
        .collect();
    let make = |names: &str| numeric::rpl_namreply(ctx.server_name, nick, symbol, channel, names);
    let mut out = Vec::new();
    let mut cur = String::new();
    for e in entries {
        let candidate = if cur.is_empty() {
            e.clone()
        } else {
            format!("{cur} {e}")
        };
        if cur.is_empty() || body_fits(&make(&candidate)) != Err(FormatError::TooLong) {
            cur = candidate;
        } else {
            out.push(make(&cur));
            cur = e;
        }
    }
    if !cur.is_empty() || out.is_empty() {
        out.push(make(&cur));
    }
    out
}

/// (sign, letter, parameter) of one change; `None` if its parameter cannot be sent.
fn change_parts(c: &ShownModeChange) -> Option<Part> {
    let (on, letter, param) = match c {
        ShownModeChange::Flag { flag, on } => (*on, flag_letter(*flag), None),
        ShownModeChange::Key { key, on } => (*on, 'k', Some(key.clone())),
        ShownModeChange::Limit(Some(n)) => (true, 'l', Some(n.to_string())),
        ShownModeChange::Limit(None) => (false, 'l', None),
        ShownModeChange::Op { nick, on } => (*on, 'o', Some(nick.clone())),
        ShownModeChange::Voice { nick, on } => (*on, 'v', Some(nick.clone())),
        ShownModeChange::Ban { mask, on } => (*on, 'b', Some(mask.clone())),
        ShownModeChange::Except { mask, on } => (*on, 'e', Some(mask.clone())),
        ShownModeChange::Derived { mode, on } => (*on, derived_letter(*mode), None),
    };
    match &param {
        Some(p) if !is_token(p) => None,
        Some(p) if matches!(letter, 'o' | 'v') && !is_valid_nick(p) => None,
        _ => Some((on, letter, param)),
    }
}

/// One change as sent: (addition, letter, parameter).
type Part = (bool, char, Option<String>);

/// The flags of ircu2's mode buffer in the order it writes them (`channel.c` `modebuf_flush_int` 1640-1660), `l`
/// standing for `-l` (a removed limit has no parameter, so ircu2 keeps it with the flags).
const MODEBUF_FLAGS: &str = "psmtinrDRcCuMZl";
/// ircu2's local-display flags, written after the parameter modes (`channel.c` 1662-1666).
const MODEBUF_LOCAL_FLAGS: &str = "dz";
/// Where ircu2's mode buffer writes the flag `letter` among the flags ([`MODEBUF_FLAGS`], then
/// [`MODEBUF_LOCAL_FLAGS`]).
pub(crate) fn modebuf_flag_rank(letter: char) -> usize {
    MODEBUF_FLAGS
        .chars()
        .chain(MODEBUF_LOCAL_FLAGS.chars())
        .position(|c| c == letter)
        .unwrap_or(usize::MAX)
}

/// Where ircu2's `mode_parse` queues a change with a parameter, by letter (`channel.c` 3594-3617): the limit and key
/// while parsing (0), then the bans (1), then the member changes (2).
pub(crate) fn mode_parse_rank(letter: char) -> u8 {
    match letter {
        'b' | 'e' => 1,
        'o' | 'v' => 2,
        _ => 0,
    }
}

/// The bytes of parameters ircu2 puts on one MODE line: `BUFSIZE - 200` (`channel.c` 1702).
const MODEBUF_PARAM_BUDGET: usize = 512 - 200;

/// One MODE line as ircu2's `modebuf_flush_int` writes it to a channel (`channel.c` 1856-1931): `-` and the removed
/// flags in [`MODEBUF_FLAGS`] order, the removed parameter modes in the order queued and the removed local flags; `+`
/// and the same for the additions; then the removals' parameters and the additions'. `flags` are the changes without
/// a parameter, `params` the others.
fn mode_line(
    ctx: &RenderCtx,
    by: &Prefix,
    channel: &str,
    flags: &[Part],
    params: &[Part],
) -> IrcLine {
    let mut modes = String::new();
    let mut args = vec![channel.to_string()];
    for on in [false, true] {
        let mut letters = String::new();
        for table in [MODEBUF_FLAGS, MODEBUF_LOCAL_FLAGS] {
            let set: Vec<char> = table
                .chars()
                .filter(|c| flags.iter().any(|f| f.0 == on && f.1 == *c))
                .collect();
            letters.extend(set);
            if table == MODEBUF_FLAGS {
                letters.extend(params.iter().filter(|p| p.0 == on).map(|p| p.1));
            }
        }
        if !letters.is_empty() {
            modes.push(if on { '+' } else { '-' });
            modes.push_str(&letters);
        }
    }
    for on in [false, true] {
        args.extend(
            params
                .iter()
                .filter(|p| p.0 == on)
                .filter_map(|p| p.2.clone()),
        );
    }
    args.insert(1, modes);
    actor_cmd(ctx, ctx.actor_server, by, "MODE", args)
}

/// The MODE lines of `changes`, split as ircu2's mode buffer splits them (`channel.c` `modebuf_mode_*` 2155-2225 and
/// `modebuf_flush_int`): the parameter changes are queued in order and the buffer is flushed whenever it holds
/// [`MAX_MODE_PARAMS`]; a flush sends what fits in [`MODEBUF_PARAM_BUDGET`] (a nick counting at least 9 bytes) and
/// keeps the rest, in order, at the head of the buffer. The flags go on the first line. A line must also fit in 512
/// bytes here; a change too long for a line of its own is dropped.
fn mode_lines(
    ctx: &RenderCtx,
    by: &Prefix,
    channel: &str,
    changes: &[ShownModeChange],
) -> Vec<IrcLine> {
    let (mut flags, params): (Vec<Part>, Vec<Part>) = changes
        .iter()
        .filter_map(change_parts)
        .partition(|p| p.2.is_none());
    let mut out = Vec::new();
    let mut queued = Vec::new();
    for part in params {
        queued.push(part);
        if queued.len() >= MAX_MODE_PARAMS {
            flush_modes(ctx, by, channel, &mut flags, &mut queued, &mut out);
        }
    }
    while !flags.is_empty() || !queued.is_empty() {
        flush_modes(ctx, by, channel, &mut flags, &mut queued, &mut out);
    }
    out
}

/// One flush of [`mode_lines`]: a line with `flags` and what of `queued` fits; `queued` keeps the rest.
fn flush_modes(
    ctx: &RenderCtx,
    by: &Prefix,
    channel: &str,
    flags: &mut Vec<Part>,
    queued: &mut Vec<Part>,
    out: &mut Vec<IrcLine>,
) {
    let mut budget = MODEBUF_PARAM_BUDGET;
    let mut sent: Vec<Part> = Vec::new();
    let mut saved = Vec::new();
    for part in queued.drain(..) {
        let len = part.2.as_ref().map_or(0, String::len);
        let cost = if matches!(part.1, 'o' | 'v') {
            len.max(9)
        } else {
            len
        };
        sent.push(part);
        let fits = budget > cost
            && body_fits(&mode_line(ctx, by, channel, flags, &sent)) != Err(FormatError::TooLong);
        if fits {
            budget -= cost + 1;
        } else {
            saved.extend(sent.pop());
        }
    }
    if flags.is_empty() && sent.is_empty() {
        // Not even the first change fits on a line of its own.
        saved.remove(0);
    } else {
        out.push(mode_line(ctx, by, channel, flags, &sent));
    }
    flags.clear();
    *queued = saved;
}

#[cfg(test)]
mod tests;
