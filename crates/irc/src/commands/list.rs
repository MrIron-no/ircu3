//! `LIST` — IRCu `m_list.c` `m_list` (line 353) and `hash.c` `list_next_channels`: filters, `334` usage, `LIST STOP` and paging.
//!
//! - **Filters** (`param_parse`), space- or comma-separated, in any number of parameters: `<n`/`>n` users, `C<m`/`C>m`
//!   minutes since creation, `T<m`/`T>m` minutes since the topic was set (only channels with a topic), one channel
//!   name pattern (`*`/`?`, `!` negates; it must start with `*`, `?`, `#` or `&`). A minute count of 80000000 or more
//!   is a Unix time. An operator holding `LIST_CHAN` may add `S` (secret channels too) and `M` (each channel's modes,
//!   as `channel_modes` shows them to a non-member). Anything else answers the `334 RPL_LISTUSAGE` lines (with the `S`
//!   and `M` lines for any operator) and nothing more. A single parameter naming channels (no wildcard) lists those;
//!   with `LIST_CHAN` an operator is shown secret ones too.
//! - **No parameter** uses `DEFAULT_LIST_PARAM` ([`crate::config::ServerConfig::default_list_param`]; a value with
//!   an error lists everything, as IRCu recovers from a bad default). IRCu parses the default once, when the feature
//!   is set; here it is parsed at each LIST, so `C`/`T` minutes count from the LIST.
//! - **Paging**: a filtered listing is sent [`LIST_STEP_BYTES`] at a time, in channel key order: the first step at
//!   once, the next at each sweep, then `323`. IRCu continues whenever the client's send queue is less than half
//!   full; the sans-IO server does not see its send queue. A LIST while one is in progress ends it with `323`;
//!   `LIST` alone or `LIST STOP` only stops it (without a listing, `STOP` is a bad parameter, as in IRCu).
//! - Counts and visibility are the query rules ([`super::query`]): visible members only, `+s`/`+p` channels for members.
//!   With `M`, IRCu writes an empty parameter list as an empty word (`#c 3 +nt  :topic`); here the empty word is left
//!   out, which every client parses the same.

use std::ops::Bound;

use ircu3_core::privs::Priv;
use ircu3_core::rules::{casefold_rfc1459, mask_matches_folded};
use ircu3_core::state::Channel;
use serde::{Deserialize, Serialize};

use crate::commands::query::Query;
use crate::line::IrcLine;
use crate::numeric;
use crate::server::{ConnId, Server};

/// Bytes of `322` lines sent per paging step (about IRCu's half of a client send queue).
pub(crate) const LIST_STEP_BYTES: usize = 20_000;
/// IRCu `CHANNELLEN`: the pattern keeps at most `CHANNELLEN - 1` bytes.
const CHANNELLEN: usize = 200;

/// IRCu's `struct ListingArgs` (times in Unix seconds).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ListArgs {
    max_time: i64,
    min_time: i64,
    max_users: u32,
    min_users: u32,
    /// `T` filters were given: only channels with a topic.
    topic_limits: bool,
    negate_wildcard: bool,
    max_topic_time: i64,
    min_topic_time: i64,
    /// Casefolded; empty for none.
    wildcard: String,
    /// `S`: secret and private channels too (IRCu's `LISTARG_SHOWSECRET`).
    #[serde(default)]
    show_secret: bool,
    /// `M`: each channel's modes (IRCu's `LISTARG_SHOWMODES`).
    #[serde(default)]
    show_modes: bool,
}

impl ListArgs {
    /// IRCu's `la_init`.
    pub(crate) fn init() -> ListArgs {
        ListArgs {
            max_time: 2_147_483_647,
            min_time: 0,
            max_users: u32::MAX,
            min_users: 0,
            topic_limits: false,
            negate_wildcard: false,
            max_topic_time: 2_147_483_647,
            min_topic_time: 0,
            wildcard: String::new(),
            show_secret: false,
            show_modes: false,
        }
    }

    /// IRCu's sanity check before listing (`max_users > min_users + 1`, in unsigned arithmetic, …).
    fn sane(&self) -> bool {
        self.max_users > self.min_users.wrapping_add(1)
            && self.max_time > self.min_time
            && self.max_topic_time > self.min_topic_time
    }

    /// `list_next_channels`' test of one channel with `users` visible members.
    fn accepts(&self, chan: &Channel, users: u64) -> bool {
        let created = i64::try_from(chan.created.wall_ms / 1000).unwrap_or(i64::MAX);
        let name_hit = || mask_matches_folded(&self.wildcard, &casefold_rfc1459(&chan.name));
        let topic_ok = || match &chan.topic {
            Some(t) if !t.text.is_empty() => {
                let at = i64::try_from(t.set_at.wall_ms / 1000).unwrap_or(i64::MAX);
                at > self.min_topic_time && at < self.max_topic_time
            }
            _ => false,
        };
        users > u64::from(self.min_users)
            && users < u64::from(self.max_users)
            && created > self.min_time
            && created < self.max_time
            && (self.wildcard.is_empty() || (name_hit() != self.negate_wildcard))
            && (!self.topic_limits || topic_ok())
    }
}

/// What one parameter of LIST turned out to be (IRCu's `LPARAM_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Lparam {
    /// Bad syntax: the usage is the answer.
    Error,
    Success,
    /// A channel name: list the named channels.
    Channel,
}

/// IRCu's `param_parse` of one LIST parameter into `args`; `now` converts minutes to times. `S` and `M` are taken
/// only with `list_chan` (an operator holding `LIST_CHAN`).
pub(crate) fn param_parse(
    param: &str,
    args: &mut ListArgs,
    permit_chan: bool,
    list_chan: bool,
    now: i64,
) -> Lparam {
    let b = param.as_bytes();
    let at = |p: usize| b.get(p).copied().unwrap_or(0);
    let mut pos = 0usize;
    // As in IRCu, not reset between the filters of one parameter: after a `C` filter, `<`/`>` filters of the same
    // parameter are taken as creation times, and a `T` filter (2 more) sets nothing but the topic requirement.
    let mut is_time = 0u8;
    loop {
        match at(pos) {
            c @ (b'T' | b't' | b'C' | b'c' | b'<' | b'>') => {
                if matches!(c, b'T' | b't') {
                    is_time = is_time.saturating_add(1);
                    args.topic_limits = true;
                }
                if matches!(c, b'T' | b't' | b'C' | b'c') {
                    is_time = is_time.saturating_add(1);
                    pos += 1;
                    if at(pos) != b'<' && at(pos) != b'>' {
                        return Lparam::Error;
                    }
                }
                let mut dir = at(pos);
                pos += 1;
                if !at(pos).is_ascii_digit() {
                    return Lparam::Error;
                }
                let start = pos;
                while at(pos).is_ascii_digit() {
                    pos += 1;
                }
                let mut val = strtol_u32(&param[start..pos]);
                if !matches!(at(pos), b',' | b' ' | 0) {
                    return Lparam::Error;
                }
                if is_time > 0 && val < 80_000_000 {
                    // Minutes ago to a time (IRCu's unsigned arithmetic), and the direction reversed.
                    val = now.wrapping_sub(i64::from(val.wrapping_mul(60))) as u32;
                    dir = if dir == b'>' { b'<' } else { b'>' };
                }
                let val64 = i64::from(val);
                match (is_time, dir) {
                    (0, b'<') => args.max_users = val,
                    (0, _) => args.min_users = val,
                    (1, b'<') => args.max_time = val64,
                    (1, _) => args.min_time = val64,
                    (2, b'<') => args.max_topic_time = val64,
                    (2, _) => args.min_topic_time = val64,
                    _ => {}
                }
            }
            c @ (b'S' | b's' | b'M' | b'm') => {
                if !list_chan {
                    return Lparam::Error;
                }
                if matches!(c, b'S' | b's') {
                    args.show_secret = true;
                } else {
                    args.show_modes = true;
                }
                pos += 1;
                if !matches!(at(pos), b',' | b' ' | 0) {
                    return Lparam::Error;
                }
            }
            _ => {
                let rest = &param[pos..];
                if rest.contains(['*', '?']) {
                    let mut rest = rest;
                    if let Some(r) = rest.strip_prefix('!') {
                        rest = r;
                        args.negate_wildcard = true;
                    }
                    if !args.wildcard.is_empty() {
                        return Lparam::Error;
                    }
                    if !rest.starts_with(['*', '?', '#', '&']) {
                        return Lparam::Error;
                    }
                    let (pattern, more) = match rest.find([',', ' ']) {
                        Some(i) => (&rest[..i], Some(&rest[i + 1..])),
                        None => (rest, None),
                    };
                    let cut = truncate_bytes(pattern, CHANNELLEN - 1);
                    args.wildcard = casefold_rfc1459(cut);
                    match more {
                        None => return Lparam::Success,
                        Some(more) => {
                            pos = param.len() - more.len();
                            continue;
                        }
                    }
                }
                if !permit_chan || !rest.starts_with(['#', '&']) {
                    return Lparam::Error;
                }
                return Lparam::Channel;
            }
        }
        if at(pos) == 0 {
            break;
        }
        pos += 1;
    }
    Lparam::Success
}

/// C's `strtol` of digits stored in an `unsigned int`: saturates at `LONG_MAX`, then keeps the low 32 bits.
fn strtol_u32(digits: &str) -> u32 {
    let mut v: i64 = 0;
    for d in digits.bytes() {
        v = v.saturating_mul(10).saturating_add(i64::from(d - b'0'));
    }
    v as u32
}

/// At most `max` bytes of `s`, cut at a character boundary.
fn truncate_bytes(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// IRCu's `show_usage` for a client that is not an operator, byte for byte (`\x02` bold, `\x1f` underline); an
/// operator's has [`OPER_USAGE`] before the last line.
pub(crate) const USAGE: [&str; 12] = [
    "Usage: \x02/QUOTE LIST\x02 \x1fparameters\x1f",
    "Where \x1fparameters\x1f is a space or comma separated list of one or more of:",
    " \x02<\x02\x1fmax_users\x1f    ; Show all channels with less than \x1fmax_users\x1f.",
    " \x02>\x02\x1fmin_users\x1f    ; Show all channels with more than \x1fmin_users\x1f.",
    " \x02C<\x02\x1fmax_minutes\x1f ; Channels that exist less than \x1fmax_minutes\x1f.",
    " \x02C>\x02\x1fmin_minutes\x1f ; Channels that exist more than \x1fmin_minutes\x1f.",
    " \x02T<\x02\x1fmax_minutes\x1f ; Channels with a topic last set less than \x1fmax_minutes\x1f ago.",
    " \x02T>\x02\x1fmin_minutes\x1f ; Channels with a topic last set more than \x1fmin_minutes\x1f ago.",
    " \x1fpattern\x1f       ; Channels with names matching \x1fpattern\x1f. ",
    " !\x1fpattern\x1f      ; Channels with names not matching \x1fpattern\x1f. ",
    "Note: Patterns may contain * and ?. You may only give one pattern match constraint.",
    "Example: LIST <3,>1,C<10,T>0,#a*  ; 2 users, younger than 10 min., topic set., starts with #a",
];

/// The usage lines IRCu shows an operator before the example.
pub(crate) const OPER_USAGE: [&str; 2] = [
    " \x02S\x02             ; Show secret channels.",
    " \x02M\x02             ; Show channel modes.",
];

/// A LIST in progress (IRCu's `cli_listing`): the filters and the last channel key sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Listing {
    args: ListArgs,
    /// Casefolded key of the last channel looked at; the next step starts after it.
    after: Option<String>,
}

/// `LIST`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    list(server, conn, &line.params);
}

impl<'a> Query<'a> {
    /// `322` of `chan`, visible members counted.
    fn list_entry(&self, chan: &Channel) -> IrcLine {
        self.list_entry_with(chan, self.members(chan).count() as u64, false)
    }

    /// `322` of `chan` with `users` members; with `modes`, its modes and their parameters after the count (IRCu's
    /// `channel_modes` for a client with no membership: the key is `*` unless the asker is a channel operator).
    fn list_entry_with(&self, chan: &Channel, users: u64, modes: bool) -> IrcLine {
        let topic = chan.topic.as_ref().map_or("", |t| t.text.as_str());
        let mut line = numeric::rpl_list(self.s, self.nick, &chan.name, users, topic);
        if modes {
            let op = self
                .me
                .and_then(|me| chan.members.get(&me))
                .is_some_and(|m| m.op);
            let (flags, params) = crate::commands::mode::channel_mode_string(
                self.server,
                &chan.modes,
                &chan.members,
                op,
            );
            let at = line.params.len() - 1;
            line.params
                .splice(at..at, std::iter::once(flags).chain(params));
        }
        line
    }

    /// The asker is an operator holding `LIST_CHAN` (IRCu `IsAnOper(sptr) && HasPriv(sptr, PRIV_LIST_CHAN)`).
    fn list_chan(&self) -> bool {
        self.oper && self.has_priv(Priv::ListChan)
    }
}

/// `LIST [<params>…]` of the registered client `conn` (IRCu's `m_list`).
pub(crate) fn list(server: &mut Server, conn: ConnId, p: &[String]) {
    let (s, nick) = (
        server.config().server_name.clone(),
        server.nick_of(conn).to_string(),
    );
    if let Some(slot) = server.listing_mut(conn)
        && slot.take().is_some()
    {
        server.reply(conn, vec![numeric::rpl_listend(&s, &nick)]);
        if p.first().is_none_or(|a| casefold_rfc1459(a) == "stop") {
            return;
        }
    }
    let now = server.now_unix();
    let (oper, list_chan) = {
        let q = Query::new(server, conn);
        (q.oper, q.list_chan())
    };
    let mut show_channels = false;
    let args = if p.is_empty() {
        let mut args = ListArgs::init();
        if let Some(default) = server.config().default_list_param.clone()
            && param_parse(&default, &mut args, false, false, now) != Lparam::Success
        {
            args = ListArgs::init();
        }
        args
    } else {
        let mut args = ListArgs::init();
        for param in p {
            match param_parse(param, &mut args, p.len() == 1, list_chan, now) {
                Lparam::Error => {
                    let (example, lines) = USAGE.split_last().expect("usage lines");
                    let oper_lines = OPER_USAGE.iter().filter(|_| oper);
                    let usage = lines
                        .iter()
                        .chain(oper_lines)
                        .chain(std::iter::once(example))
                        .map(|t| numeric::rpl_listusage(&s, &nick, t))
                        .collect();
                    server.reply(conn, usage);
                    return;
                }
                Lparam::Channel => show_channels = true,
                Lparam::Success => {}
            }
        }
        args
    };
    let mut out = vec![numeric::rpl_liststart(&s, &nick)];
    if show_channels {
        let q = Query::new(server, conn);
        for name in p[0].split(',').filter(|n| !n.is_empty()) {
            if let Some(chan) = q
                .channel(name)
                .filter(|c| q.show_channel(c) || q.list_chan())
            {
                out.push(q.list_entry(chan));
            }
        }
        out.push(numeric::rpl_listend(&s, &nick));
        server.reply(conn, out);
        return;
    }
    if !args.sane() {
        out.push(numeric::rpl_listend(&s, &nick));
        server.reply(conn, out);
        return;
    }
    server.reply(conn, out);
    if let Some(slot) = server.listing_mut(conn) {
        *slot = Some(Listing { args, after: None });
    }
    // A labeled LIST streams its listing in a batch opened now (ircu2 labeled-response `m_list.c` 455-470).
    server.label_stream_active(conn);
    list_next_channels(server, conn);
}

/// Send the next [`LIST_STEP_BYTES`] of `conn`'s listing; at the end, `323` and the listing is done.
pub(crate) fn list_next_channels(server: &mut Server, conn: ConnId) {
    let Some(Some(listing)) = server.listing_mut(conn).map(|l| l.clone()) else {
        return;
    };
    let (lines, after) = {
        let q = Query::new(server, conn);
        let start = match &listing.after {
            Some(key) => Bound::Excluded(key.as_str()),
            None => Bound::Unbounded,
        };
        let mut lines: Vec<IrcLine> = Vec::new();
        let mut bytes = 0usize;
        let mut after = None;
        for (key, chan) in q
            .server
            .state()
            .channels
            .range::<str, _>((start, Bound::Unbounded))
        {
            if !q.has_members(chan) || !(listing.args.show_secret || q.show_channel(chan)) {
                continue;
            }
            let users = q.members(chan).count() as u64;
            if !listing.args.accepts(chan, users) {
                continue;
            }
            let line = q.list_entry_with(chan, users, listing.args.show_modes);
            bytes += line.format().map_or(0, |b| b.len());
            lines.push(line);
            if bytes >= LIST_STEP_BYTES {
                after = Some(key.clone());
                break;
            }
        }
        (lines, after)
    };
    let done = after.is_none();
    if let Some(Some(l)) = server.listing_mut(conn) {
        l.after = after;
    }
    server.reply(conn, lines);
    if done {
        if let Some(slot) = server.listing_mut(conn) {
            *slot = None;
        }
        let end = numeric::rpl_listend(&server.config().server_name, server.nick_of(conn));
        server.reply(conn, vec![end]);
    }
}

/// One paging step for every listing in progress (at each sweep).
pub(crate) fn continue_listings(server: &mut Server) {
    for conn in server.listing_conns() {
        // A labeled LIST's continuation goes into its capture (`server/label.rs`).
        let labeled = server.label_listing_open(conn);
        list_next_channels(server, conn);
        if labeled {
            server.label_listing_done(conn);
        }
    }
}

#[cfg(test)]
mod tests;
