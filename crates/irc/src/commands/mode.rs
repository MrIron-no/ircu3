//! `MODE` — IRCu `m_mode.c` `m_mode` (line 106): channel modes (`channel.c` `mode_parse`, line 3388) and user
//! modes (`s_user.c` `set_user_mode`, line 1024).
//!
//! **Channel MODE** (`MODE #c …`): pre-validated against the merged state, then injected as a state op that core
//! `apply` still decides; the change line comes from the view diff. Mode queries (`MODE #c`, `MODE #c b`,
//! `MODE #c e`) answer a client whose shown view has the channel from that view, so the reply agrees with the lines it
//! was sent even while a view flush is deferred; a non-member is answered from the merged state as
//! [`Server::channel_visible_to`] lets it see the channel. A ban the shown view lists keeps its setter and time when
//! the merged state still has it. The flags `r D R c C u M Z` parse too (`R` is OPMODE's only), and
//! `324` shows IRCu's derived `d` and `z` (`channel_modes`). A local client's `-o` of a channel service (`+k`) is
//! `484` and dropped (`channel.c` 3241-3256).
//!
//! **User MODE** (`MODE <nick> …`): IRCu's `set_user_mode` for every user mode of `userModeList` (`o O i w s d k g R
//! x z I c`, `crate::umode`): the replicated ones in one `UserMode` inject, so WHO, NAMES and LUSERS on every server
//! see them, as in IRCu. `403` for an unknown nick (as IRCu), `502` for someone else, `221` (and `008` when the mask
//! is not the default) without a mode string, `501` per unknown flag, `008` when a mask was given, the change echoed
//! in IRCu's `send_umode` form (`:me MODE me :+w-i`), and `396` when `+x` hides the host.
//!
//! State: `InjectOp::Mode` (core `apply`: `ChannelMode`) and `InjectOp::UserMode` (`UserMode`).

use ircu3_core::event::{ChanFlag, ModeChange};
use ircu3_core::ids::SessionId;
use std::collections::{BTreeMap, BTreeSet};

use ircu3_core::chanlist;
use ircu3_core::rules::{self, MAX_NICKLEN, casefold_rfc1459};
use ircu3_core::state::{Channel, ChannelModes, ListEntry, Membership};
use ircu3_node::io::InjectOp;

use crate::commands::common::{Ctx, find_channel, is_op, names};
use crate::conn::USERLEN;
use crate::diff::FLAG_ORDER;
use crate::line::{IrcLine, truncate_to_fit};
use crate::numeric;
use crate::oper::LocalModes;
use crate::render::{MAX_MODE_PARAMS, flag_letter, is_token, user_prefix};
use crate::server::{ConnId, Server};
use crate::snomask::{SNO_DEFAULT, SNO_OPERDEFAULT, rpl_snomask};
use crate::umode;
use crate::view::ShownChannel;

/// `467 ERR_KEYSET`.
pub(crate) const ERR_KEYSET: &str = "467";
/// `472 ERR_UNKNOWNMODE`.
pub(crate) const ERR_UNKNOWNMODE: &str = "472";
/// `478 ERR_BANLISTFULL`.
pub(crate) const ERR_BANLISTFULL: &str = "478";
/// `525 ERR_INVALIDKEY`.
pub(crate) const ERR_INVALIDKEY: &str = "525";

/// Longest host part of a ban or except mask (IRCu `HOSTLEN`); [`pretty_mask`] cuts a longer one.
pub(crate) const HOSTLEN: usize = 63;
/// Longest channel key (IRCu `KEYLEN`).
pub(crate) const KEYLEN: usize = 23;
/// `501 ERR_UMODEUNKNOWNFLAG` (not among the shared numerics).
pub const ERR_UMODEUNKNOWNFLAG: &str = "501";
/// `502 ERR_USERSDONTMATCH` (not among the shared numerics).
pub const ERR_USERSDONTMATCH: &str = "502";

/// `MODE`: a user mode for a nick target, else (a channel, or no target: `461`) a channel mode.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    if is_user_target(line) {
        user_mode(server, conn, line);
    } else {
        mode(server, conn, line);
    }
}

/// `MODE <nick>` is a user mode; `MODE #c`, `MODE &c` and a bare `MODE` are the channel MODE's (an `&` name gets
/// the channel MODE's `403`).
pub(crate) fn is_user_target(line: &IrcLine) -> bool {
    line.params
        .first()
        .is_some_and(|t| !t.starts_with('#') && !t.starts_with('&'))
}

// ---- channel MODE ----

/// What parsing a channel MODE produced besides the changes, in order: replies and list queries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ModeNote {
    /// `472 <char>`.
    Unknown(char),
    /// `461 <command>` (`MODE +k`, `MODE -l`, …).
    NeedMoreParams(&'static str),
    /// The client may not change modes: `482` if a member, `442` if not. At most once.
    Denied,
    /// `401 <nick>` for `+o`/`+v`.
    NoSuchNick(String),
    /// `441 <nick>` for `+o`/`+v` of a non-member.
    NotOnChannel(String),
    /// `467`: `+k` with a key set, or `-k` with the wrong key.
    KeySet,
    /// `525`: a key that is not one clean word of at most [`KEYLEN`] bytes.
    InvalidKey,
    /// `478 <mask>`: the ban or except list is full.
    ListFull(String),
    /// `367…368`.
    ListBans,
    /// `348…349`.
    ListExcepts,
}

/// The result of [`parse_modes`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ParsedModes {
    pub(crate) changes: Vec<ModeChange>,
    pub(crate) notes: Vec<ModeNote>,
}

/// The mode letters of the boolean flags, `r D R c C u M Z` included (`channel.c` `mode_parse` 3392-3417).
fn flag_of(c: char) -> Option<ChanFlag> {
    FLAG_ORDER.iter().copied().find(|f| flag_letter(*f) == c)
}

fn flag_is_set(chan: &Channel, flag: ChanFlag) -> bool {
    crate::diff::flag_value(&chan.modes, flag)
}

/// IRCu's `is_clean_key`: one word without control chars, space, `,` or a leading `:`, at most [`KEYLEN`] bytes. An
/// empty key is `461` (and so `+k ""` is never sent to the mesh).
fn check_key(key: &str, command: &'static str) -> Result<(), ModeNote> {
    if key.is_empty() {
        return Err(ModeNote::NeedMoreParams(command));
    }
    if key.starts_with(':') || key.len() > KEYLEN || key.bytes().any(|b| b <= b' ' || b == b',') {
        return Err(ModeNote::InvalidKey);
    }
    Ok(())
}

/// IRCu's `pretty_mask` (`channel.c`), byte for byte:
///
/// 1. `xxx` → `nick!*@*`
/// 2. `xxx.xxx` (a `.` or `:` and neither `!` nor `@`) → `*!*@host`
/// 3. `xxx!yyy` → `nick!user@*`
/// 4. `xxx@yyy` → `*!user@host`
/// 5. `xxx!yyy@zzz` → `nick!user@host`
///
/// The user starts after the first `!` seen before any `@`, the host after the last `@`; `@host` has an empty user
/// (`*!@host`), as in IRCu. A nick longer than [`MAX_NICKLEN`] (IRCu's compiled-in `NICKLEN`, not the network's current limit) is cut to it; a user or host longer than [`USERLEN`] or
/// [`HOSTLEN`] keeps its last bytes, the first kept one replaced by `*` (whole UTF-8 characters only).
pub(crate) fn pretty_mask(mask: &str) -> String {
    let b = mask.as_bytes();
    // Start offsets; `None` is `*`.
    let mut nick = Some(0);
    let mut user = None;
    let mut host = None;
    let mut dotted = false;
    for (i, &c) in b.iter().enumerate() {
        match c {
            b'!' => {
                user = Some(i + 1);
                host = None;
            }
            b'@' => {
                nick = None;
                user = Some(0);
                host = Some(i + 1);
            }
            b'.' | b':' => {
                dotted = true;
                continue;
            }
            _ => continue,
        }
        if let Some(at) = b[i + 1..].iter().rposition(|&c| c == b'@') {
            host = Some(i + 1 + at + 1);
        }
        break;
    }
    if user.is_none() && dotted {
        nick = None;
        host = Some(0);
    }
    let end = b.len();
    let nick = nick.map_or("*", |n| {
        truncate_to_fit(
            &mask[n..user.map_or(end, |u| u - 1)],
            usize::from(MAX_NICKLEN),
        )
    });
    let user = user.map_or_else(
        || "*".to_string(),
        |u| keep_tail(&mask[u..host.map_or(end, |h| h - 1)], USERLEN),
    );
    let host = host.map_or_else(|| "*".to_string(), |h| keep_tail(&mask[h..], HOSTLEN));
    format!("{nick}!{user}@{host}")
}

/// `s` if at most `max` bytes, else `*` and the longest tail of `s` (whole characters) that keeps it within `max`.
fn keep_tail(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut start = s.len() - (max - 1);
    while !s.is_char_boundary(start) {
        start += 1;
    }
    format!("*{}", &s[start..])
}

/// IRCu's `collapse` (`match.c`): in each run of `*` and `?` the `?`s come first and the `*`s become one. Only a `*`
/// followed by `*` or `?`, and not escaped (`\*`, `\?`), starts the rewrite; from there to the end of the mask every
/// run is rewritten (an escaped character is copied with its `\`).
pub(crate) fn collapse(mask: &str) -> String {
    let b = mask.as_bytes();
    let wild = |i: usize| matches!(b.get(i), Some(b'*' | b'?'));
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'*' && wild(i + 1) {
            break;
        }
        if b[i] == b'\\' && wild(i + 1) {
            i += 1;
        }
        i += 1;
    }
    if i >= b.len() {
        return mask.to_string();
    }
    let mut out = b[..i].to_vec();
    let mut star = false;
    while i < b.len() {
        let c = b[i];
        if c == b'*' {
            star = true;
        } else {
            if star && c != b'?' {
                out.push(b'*');
                star = false;
            }
            out.push(c);
            if c == b'\\' && wild(i + 1) {
                i += 1;
                out.push(b[i]);
            }
        }
        i += 1;
    }
    if star {
        out.push(b'*');
    }
    // Only ASCII bytes moved, so the bytes are still UTF-8.
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

/// Parse `MODE <#c> <params…>` (`params` after the channel) as IRCu's `mode_parse` for a local client: `+`/`-` switch
/// direction; `o v b e k l` take a parameter, `l` only when adding; `b`/`e` without one list; without `exceptions`
/// (the network's opt-in `+e`, [`rules::ban_exceptions`]) `e` is an unknown mode char (`472`), as in IRCu; at most
/// [`MAX_MODE_PARAMS`] parameters are used (later ones and the letters needing them are dropped); a parameter left
/// over starts a new mode string. Changes are built only if `op`; otherwise the first change attempt is
/// [`ModeNote::Denied`]. Flag changes that change nothing are dropped and come last (removals, then additions), as
/// IRCu's modebuf; `+s` and `+p` exclude each other. `resolve` finds a visible user by nick. The flags
/// `r D R c C u M Z` parse too, and `R` (registration) is skipped silently for a local user after the op check
/// (`mode_parse_mode`, `channel.c` 3336-3350: only OPMODE or a server may change it); `A` and `U` are ignored without
/// a parameter (OPLEVELS off). The bans and excepts of the
/// command are processed as IRCu's `mode_process_bans` ([`chanlist::update`]: overlapping masks, `-b` taking every
/// ban it covers, and a local user's limits, `MAXBANS` entries and `AVBANLEN * MAXBANS` bytes, past which an addition
/// is `478`); their changes take the place of the command's first `b`/`e` change.
pub(crate) fn parse_modes(
    chan: &Channel,
    op: bool,
    exceptions: bool,
    params: &[String],
    resolve: impl Fn(&str) -> Option<(SessionId, String)>,
) -> ParsedModes {
    parse_modes_as(chan, op, exceptions, None, params, resolve)
}

/// [`parse_modes`] for OPMODE (`force`, IRCu's `MODE_PARSE_FORCE`, with apply's list cap [`rules::LIST_CEILING`]): `R` is
/// then kept, as only `OperMode` may set it, and the list limits of a local user do not apply (`channel.c` 3076:
/// not for `MODEBUF_DEST_OPMODE`); an addition past the cap, which apply would drop, is `478`.
pub(crate) fn parse_modes_as(
    chan: &Channel,
    op: bool,
    exceptions: bool,
    force: Option<usize>,
    params: &[String],
    resolve: impl Fn(&str) -> Option<(SessionId, String)>,
) -> ParsedModes {
    let mut out = ParsedModes::default();
    let mut denied = false;
    let mut deny = |notes: &mut Vec<ModeNote>| {
        if !denied {
            denied = true;
            notes.push(ModeNote::Denied);
        }
    };
    let mut args = params.iter();
    let Some(first) = args.next() else {
        return out;
    };
    let mut max_args = MAX_MODE_PARAMS;
    let mut add = true;
    // Working copies: IRCu applies each change in place as it parses.
    let mut key = chan.modes.key.clone();
    let mut limit = chan.modes.limit;
    let (mut key_added, mut key_removed, mut limit_done) = (false, false, false);
    let (mut listed_bans, mut listed_excepts) = (false, false);
    // The list changes, processed after the parse (`mode_process_bans`), and where they go.
    let mut ban_ops: Vec<(String, bool)> = Vec::new();
    let mut except_ops: Vec<(String, bool)> = Vec::new();
    let mut lists_at: Option<usize> = None;
    let mut flags_add: Vec<ChanFlag> = Vec::new();
    let mut flags_del: Vec<ChanFlag> = Vec::new();
    let mut modestr = first.as_str();
    loop {
        for c in modestr.chars() {
            match c {
                '+' => add = true,
                '-' => add = false,
                'o' | 'v' => {
                    if max_args == 0 {
                        continue;
                    }
                    let Some(arg) = args.next() else {
                        continue;
                    };
                    max_args -= 1;
                    if !op {
                        deny(&mut out.notes);
                        continue;
                    }
                    let Some((target, nick)) = resolve(arg) else {
                        out.notes.push(ModeNote::NoSuchNick(arg.clone()));
                        continue;
                    };
                    let Some(m) = chan.members.get(&target) else {
                        out.notes.push(ModeNote::NotOnChannel(nick));
                        continue;
                    };
                    let current = if c == 'o' { m.op } else { m.voice };
                    if current == add {
                        continue;
                    }
                    out.changes.push(if c == 'o' {
                        ModeChange::Op { target, on: add }
                    } else {
                        ModeChange::Voice { target, on: add }
                    });
                }
                'b' | 'e' if c == 'b' || exceptions => {
                    let is_ban = c == 'b';
                    if args.len() == 0 {
                        let listed = if is_ban {
                            &mut listed_bans
                        } else {
                            &mut listed_excepts
                        };
                        if !*listed {
                            *listed = true;
                            out.notes.push(if is_ban {
                                ModeNote::ListBans
                            } else {
                                ModeNote::ListExcepts
                            });
                        }
                        continue;
                    }
                    if max_args == 0 {
                        continue;
                    }
                    let Some(arg) = args.next() else {
                        continue;
                    };
                    max_args -= 1;
                    if !op {
                        deny(&mut out.notes);
                        continue;
                    }
                    if arg.is_empty() || arg.starts_with(':') {
                        out.notes
                            .push(ModeNote::NeedMoreParams(match (is_ban, add) {
                                (true, true) => "MODE +b",
                                (true, false) => "MODE -b",
                                (false, true) => "MODE +e",
                                (false, false) => "MODE -e",
                            }));
                        continue;
                    }
                    // IRCu cuts the argument at its first space, then canonifies it.
                    let word = arg.split(' ').next().unwrap_or(arg);
                    let mask = collapse(&pretty_mask(word));
                    // A control char: skipped silently, so a mask always renders as one clean word. A leading `:`
                    // was answered `461` above.
                    if mask.bytes().any(|b| b < b' ' || b == 0x7f) {
                        continue;
                    }
                    lists_at.get_or_insert(out.changes.len());
                    if is_ban {
                        &mut ban_ops
                    } else {
                        &mut except_ops
                    }
                    .push((mask, add));
                }
                'k' => {
                    if max_args == 0 {
                        continue;
                    }
                    let command = if add { "MODE +k" } else { "MODE -k" };
                    let Some(arg) = args.next() else {
                        out.notes.push(ModeNote::NeedMoreParams(command));
                        continue;
                    };
                    max_args -= 1;
                    if !op {
                        deny(&mut out.notes);
                        continue;
                    }
                    // Removing then adding is allowed, adding then removing is not.
                    if add {
                        if key_added {
                            continue;
                        }
                        key_added = true;
                    } else {
                        if key_added || key_removed {
                            continue;
                        }
                        key_removed = true;
                    }
                    if let Err(note) = check_key(arg, command) {
                        out.notes.push(note);
                        continue;
                    }
                    let wrong = if add {
                        key.is_some()
                    } else {
                        key.as_deref()
                            .is_none_or(|k| casefold_rfc1459(k) != casefold_rfc1459(arg))
                    };
                    if wrong {
                        out.notes.push(ModeNote::KeySet);
                        continue;
                    }
                    key = add.then(|| arg.clone());
                    out.changes.push(ModeChange::Key(key.clone()));
                }
                'l' => {
                    let new = if add {
                        if max_args == 0 {
                            continue;
                        }
                        let Some(arg) = args.next() else {
                            out.notes.push(ModeNote::NeedMoreParams("MODE +l"));
                            continue;
                        };
                        max_args -= 1;
                        let value = parse_limit(arg);
                        // Negative (as a C int), 0 and the current limit are ignored silently.
                        match value {
                            Some(v) if v != 0 && Some(v) != limit => Some(v),
                            _ => continue,
                        }
                    } else {
                        None
                    };
                    if !op {
                        deny(&mut out.notes);
                        continue;
                    }
                    if (!add && limit.is_none()) || limit_done {
                        continue;
                    }
                    limit_done = true;
                    limit = new;
                    out.changes.push(ModeChange::Limit(new));
                }
                // `channel.c` `mode_parse`: with OPLEVELS off, a client's `A` (Apass) and `U` (Upass) are known
                // letters that are ignored, taking no parameter.
                'A' | 'U' => {}
                _ => {
                    let Some(flag) = flag_of(c) else {
                        out.notes.push(ModeNote::Unknown(c));
                        continue;
                    };
                    if !op {
                        deny(&mut out.notes);
                        continue;
                    }
                    if flag == ChanFlag::Registered && force.is_none() {
                        continue;
                    }
                    flags_add.retain(|f| *f != flag);
                    flags_del.retain(|f| *f != flag);
                    if add {
                        flags_add.push(flag);
                        let other = match flag {
                            ChanFlag::Secret => Some(ChanFlag::Private),
                            ChanFlag::Private => Some(ChanFlag::Secret),
                            _ => None,
                        };
                        if let Some(other) = other {
                            flags_add.retain(|f| *f != other);
                            if !flags_del.contains(&other) {
                                flags_del.push(other);
                            }
                        }
                    } else {
                        flags_del.push(flag);
                    }
                }
            }
        }
        // A parameter left over starts a new mode string, unless the parameter budget is spent.
        if max_args == 0 {
            break;
        }
        match args.next() {
            Some(next) => modestr = next,
            None => break,
        }
    }
    if let Some(at) = lists_at {
        let limits = force.map_or(chanlist::Limits::LOCAL, chanlist::Limits::unlimited);
        let bans = chanlist::update(
            chanlist::listed(&chan.bans)
                .into_iter()
                .map(|e| e.mask.as_str()),
            &ban_ops,
            limits,
        );
        let excepts = chanlist::update(
            chanlist::listed(&chan.excepts)
                .into_iter()
                .map(|e| e.mask.as_str()),
            &except_ops,
            limits,
        );
        let changes = bans
            .changes
            .into_iter()
            .map(|(mask, on)| ModeChange::Ban { mask, on })
            .chain(
                excepts
                    .changes
                    .into_iter()
                    .map(|(mask, on)| ModeChange::Except { mask, on }),
            );
        out.changes.splice(at..at, changes);
        out.notes.extend(
            bans.full
                .into_iter()
                .chain(excepts.full)
                .map(ModeNote::ListFull),
        );
    }
    for flag in flags_del {
        if flag_is_set(chan, flag) {
            out.changes.push(ModeChange::Flag { flag, on: false });
        }
    }
    for flag in flags_add {
        if !flag_is_set(chan, flag) {
            out.changes.push(ModeChange::Flag { flag, on: true });
        }
    }
    out
}

/// The `324` mode string ([`crate::render::mode_string`]) with IRCu's derived letters for a local client (`channel_modes`,
/// `channel.c` 931-950): `d` in `D`'s place while the channel is `-D` and a member is still delayed
/// ([`rules::was_del_joins`]), `z` instead of `Z` while a member is not on TLS ([`rules::tls_insecure`]).
pub(crate) fn channel_mode_string(
    server: &Server,
    modes: &ChannelModes,
    members: &BTreeMap<SessionId, Membership>,
    show_key: bool,
) -> (String, Vec<String>) {
    let users = &server.state().users;
    let was_del_joins = !modes.del_joins && members.values().any(|m| m.delayed);
    let insecure = modes.tls_only
        && members
            .keys()
            .any(|id| users.get(id).is_some_and(|u| !u.umodes.tls));
    crate::render::channel_modes(modes, was_del_joins, insecure, show_key)
}

/// C `strtoul` then the `(int) < 0` check: leading digits (none = 0), `None` if over `i32::MAX`.
fn parse_limit(arg: &str) -> Option<u32> {
    let digits: String = arg
        .trim_start()
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    if digits.is_empty() {
        return Some(0);
    }
    digits
        .parse::<u64>()
        .ok()
        .filter(|v| *v <= i32::MAX as u64)
        .map(|v| v as u32)
}

/// `MODE <#c> [<modes> [<params>…]]`.
fn mode(server: &mut Server, conn: ConnId, line: &IrcLine) {
    let Some(cx) = Ctx::of(server, conn) else {
        return;
    };
    let Some(name) = line.params.first().filter(|p| !p.is_empty()) else {
        server.reply(conn, vec![cx.need_more_params("MODE")]);
        return;
    };
    // What the client was shown of the channel, if it is a member there: queries are answered from it.
    let shown: Option<ShownChannel> = server
        .client(conn)
        .and_then(|c| c.shown.as_ref())
        .and_then(|v| v.channels.get(&rules::casefold_rfc1459(name)))
        .cloned();
    let (s, n) = (cx.server.as_str(), cx.nick.as_str());
    if line.params.len() < 2
        && let Some(sc) = &shown
    {
        // With the derived `+d` and `+z`; the key only to a channel operator (`channel.c` `channel_modes`).
        let op = sc.members.get(&cx.me).is_some_and(|m| m.op);
        let (modes, params) = crate::render::channel_mode_string(sc, op);
        let lines = vec![
            numeric::rpl_channelmodeis(s, n, &sc.name, &modes, &params),
            numeric::rpl_creationtime(s, n, &sc.name, sc.created.wall_ms / 1000),
        ];
        server.reply(conn, lines);
        return;
    }
    let Some(chan) = find_channel(server, cx.me, name) else {
        server.reply(conn, vec![cx.no_such_channel(name)]);
        return;
    };
    let display = chan.name.clone();
    if line.params.len() < 2 {
        let show_key = chan.members.get(&cx.me).is_some_and(|m| m.op);
        let (modes, params) = channel_mode_string(server, &chan.modes, &chan.members, show_key);
        let lines = vec![
            numeric::rpl_channelmodeis(s, n, &display, &modes, &params),
            numeric::rpl_creationtime(s, n, &display, chan.created.wall_ms / 1000),
        ];
        server.reply(conn, lines);
        return;
    }
    let member = chan.members.contains_key(&cx.me) || shown.is_some();
    // `channel.c` `mode_parse_client`: `+o`/`+v` targets are found by `find_chasing`.
    let resolve = |nick: &str| {
        let sid = server.find_chasing(nick)?;
        Some((sid, server.state().users[&sid].nick.clone()))
    };
    let exceptions = server.ban_exceptions();
    let mut parsed = parse_modes(
        chan,
        is_op(chan, cx.me),
        exceptions,
        &line.params[1..],
        resolve,
    );
    // `channel.c` 3241-3256, after the parse: a local client's `-o` of a channel service (`+k`) is `484`
    // and dropped; core `apply` drops it as well.
    let mut services = Vec::new();
    let users = &server.state().users;
    parsed.changes.retain(|c| match c {
        ModeChange::Op { target, on: false } => match users.get(target) {
            Some(u) if u.umodes.chserv => {
                services.push(numeric::err_ischanservice(s, n, &u.nick, &display));
                false
            }
            _ => true,
        },
        _ => true,
    });
    // Ban and except lists are answered to anyone, `+s`/`+p` or not (IRCu's send_ban_list).
    let mut lines = Vec::new();
    for note in &parsed.notes {
        match note {
            ModeNote::Unknown(c) => {
                lines.push(cx.text(
                    ERR_UNKNOWNMODE,
                    &[&c.to_string()],
                    "is unknown mode char to me",
                ));
            }
            ModeNote::NeedMoreParams(cmd) => lines.push(cx.need_more_params(cmd)),
            ModeNote::Denied if member => lines.push(cx.chanop_needed(&display)),
            ModeNote::Denied => lines.push(cx.not_on_channel(&display)),
            ModeNote::NoSuchNick(nick) => lines.push(cx.no_such_nick(nick)),
            ModeNote::NotOnChannel(nick) => {
                lines.push(numeric::err_usernotinchannel(s, n, nick, &display));
            }
            ModeNote::KeySet => {
                lines.push(cx.text(ERR_KEYSET, &[&display], "Channel key already set"))
            }
            ModeNote::InvalidKey => {
                lines.push(cx.text(ERR_INVALIDKEY, &[&display], "Key is not well-formed"))
            }
            ModeNote::ListFull(mask) => {
                lines.push(cx.text(
                    ERR_BANLISTFULL,
                    &[&display, mask],
                    "Channel ban/ignore list is full",
                ));
            }
            ModeNote::ListBans => {
                let entries = list_shown(&chan.bans, shown.as_ref().map(|sc| &sc.bans));
                lines.extend(entries.into_iter().map(|(mask, e)| match e {
                    Some(e) => numeric::rpl_banlist_entry(s, n, &display, e),
                    None => numeric::rpl_banlist(s, n, &display, mask, None),
                }));
                lines.push(numeric::rpl_endofbanlist(s, n, &display));
            }
            ModeNote::ListExcepts => {
                let entries = list_shown(&chan.excepts, shown.as_ref().map(|sc| &sc.excepts));
                lines.extend(
                    entries
                        .into_iter()
                        .map(|(m, _)| m)
                        .filter(|m| is_token(m))
                        .map(|m| numeric::rpl_exceptlist(s, n, &display, m)),
                );
                lines.push(numeric::rpl_endofexceptlist(s, n, &display));
            }
        }
    }
    lines.extend(services);
    if !lines.is_empty() {
        server.reply(conn, lines);
    }
    if !parsed.changes.is_empty() {
        let op = InjectOp::Mode {
            session: cx.me,
            channel: display.clone(),
            changes: parsed.changes,
        };
        server.inject(conn, &display, op);
    }
}

/// The masks a `MODE #c b` (or `e`) query shows of `list`, in IRCu's list order ([`chanlist::listed`]), each with
/// its entry while the state still has it. A member is shown its view (`shown`, the masks it was shown): the masks the
/// state still has, in that order, then those whose removal it has not been shown yet.
fn list_shown<'a>(
    list: &'a BTreeMap<String, ListEntry>,
    shown: Option<&'a BTreeSet<String>>,
) -> Vec<(&'a String, Option<&'a ListEntry>)> {
    let listed = chanlist::listed(list);
    let Some(shown) = shown else {
        return listed.into_iter().map(|e| (&e.mask, Some(e))).collect();
    };
    let known: BTreeSet<&String> = listed.iter().map(|e| &e.mask).collect();
    listed
        .into_iter()
        .filter(|e| shown.contains(&e.mask))
        .map(|e| (&e.mask, Some(e)))
        .chain(
            shown
                .iter()
                .filter(|m| !known.contains(m))
                .map(|m| (m, None)),
        )
        .collect()
}

// ---- user MODE ----

/// `false` for channel targets (the channel module's).
fn user_mode(server: &mut Server, conn: ConnId, line: &IrcLine) -> bool {
    let (s, me) = names(server, conn);
    let Some(target) = line.params.first() else {
        server.reply(conn, vec![numeric::err_needmoreparams(&s, &me, "MODE")]);
        return true;
    };
    if target.starts_with('#') || target.starts_with('&') {
        return false;
    }
    let Some(session) = server.session_of(conn) else {
        return true;
    };
    match server.find_user(target) {
        None => {
            server.reply(conn, vec![numeric::err_nosuchchannel(&s, &me, target)]);
            return true;
        }
        Some(sid) if sid != session => {
            server.reply(conn, vec![err_usersdontmatch(&s, &me)]);
            return true;
        }
        Some(_) => {}
    }
    user_mode_set(server, conn, session, &line.params[1..]);
    true
}

/// User MODE: IRCu's `set_user_mode` for every user mode ([`umode::set_user_mode`]). The replicated
/// changes (`i w d k g R x I c`) go out as one `UserMode` inject; `s` and its mask stay per connection, and `w`/`g`
/// are mirrored there (WALLOPS and the notices read them); `o` is OPER's or services' (`O` is unknown). Replies in IRCu's order: `501`
/// per unknown letter, `008` when a mask was given, `396` when `+x` hides the host now (the user has an account:
/// `hide_hostmask`), then the change echoed from the new identity.
fn user_mode_set(server: &mut Server, conn: ConnId, session: SessionId, words: &[String]) {
    let (s, me) = names(server, conn);
    let modes = server.local_modes(conn);
    let state = server.state();
    let Some(user) = state.users.get(&session) else {
        return;
    };
    let settings = rules::settings(state).into_owned();
    let before = umode::Flags::of(user, &modes);
    if words.is_empty() {
        let mut lines = vec![numeric::rpl_umodeis(&s, &me, &before.to_mode_string())];
        let default = if before.oper {
            SNO_OPERDEFAULT
        } else {
            SNO_DEFAULT
        };
        if modes.servnotice && modes.snomask != default {
            lines.push(rpl_snomask(&s, &me, modes.snomask));
        }
        server.reply(conn, lines);
        return;
    }
    let bot_mode = rules::features(state).bot_mode;
    let his = &server.config().his;
    let oper_only = umode::OperOnly {
        snotices: his.snotices_oper_only,
        debug: his.debug_oper_only,
    };
    let out = umode::set_user_mode(
        before,
        modes.snomask,
        words,
        settings.host_hiding,
        bot_mode,
        oper_only,
    );
    let mut lines: Vec<IrcLine> = out
        .unknown
        .iter()
        .map(|c| err_umodeunknownflag(&s, &me, *c))
        .collect();
    let changes = umode::replicated_changes(&before, &out.after);
    let newly_hidden = (!before.hidden_host && out.after.hidden_host)
        .then_some(user.account.as_ref())
        .flatten()
        .map(|account| format!("{account}.{}", settings.hidden_host));
    let host = newly_hidden
        .clone()
        .unwrap_or_else(|| rules::displayed_host(user, &settings).into_owned());
    let prefix = user_prefix(&user.nick, &user.ident, &host).unwrap_or_else(|| me.clone());
    if !changes.is_empty() {
        server.inject(conn, &me, InjectOp::UserMode { session, changes });
    }
    let new_modes = LocalModes {
        oper: modes.oper.clone().filter(|_| out.after.any_oper()),
        wallops: out.after.wallops,
        servnotice: out.after.servnotice,
        debug: out.after.debug,
        snomask: out.snomask,
    };
    server.set_local_modes(conn, new_modes);
    if out.show_snomask {
        lines.push(rpl_snomask(&s, &me, out.snomask));
    }
    let change = umode::umode_change(&before, &out.after);
    if !change.is_empty() {
        lines.push(umode::mode_line(prefix, &me, &change));
    }
    server.reply(conn, lines);
}

/// 501 `<flag> :Unknown user MODE flag`.
fn err_umodeunknownflag(server: &str, nick: &str, flag: char) -> IrcLine {
    let mut line = numeric::numeric(server, ERR_UMODEUNKNOWNFLAG, nick, vec![flag.to_string()]);
    numeric::push_text(&mut line, "Unknown user MODE flag");
    line
}

/// 502 `:Cant change mode for other users`.
fn err_usersdontmatch(server: &str, nick: &str) -> IrcLine {
    let mut line = numeric::numeric(server, ERR_USERSDONTMATCH, nick, Vec::new());
    numeric::push_text(&mut line, "Cant change mode for other users");
    line
}

#[cfg(test)]
mod tests;
