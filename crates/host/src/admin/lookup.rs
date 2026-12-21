//! The admin API's lookups (`GET /lookup/users`, `/lookup/channels`, `/lookup/channel`): a page of the users or
//! channels matching a mask, and one channel with a page of its members, read from the node's state in place.
//!
//! Every lookup walks the state's casefolded index (`State::nicks`, `State::channels`) in key order from the cursor,
//! stops after `limit` matches or after [`MAX_SCAN`] entries, whichever comes first, and names the key to resume
//! after as the next cursor. A mask whose leading part has no wildcard starts at that prefix and stops past it, so
//! `alice*` reads only the nicks that start with `alice`. Nothing is copied but the entries returned.
//!
//! Masks are matched as WHO and G-lines match them ([`mask_matches_casefold`]: `*`, `?`, `\` escapes, rfc1459
//! casefolding). A user mask without `!` or `@` is matched against the nick alone; otherwise it is completed to
//! `nick!user@host` (`user@host` → `*!user@host`, `nick!user` → `nick!user@*`) and matched against the shown host
//! and, unless the caller asks for the shown host only, the real host and the IP address.

use std::collections::BTreeMap;
use std::ops::Bound;

use ircu3_core::ids::{ServerId, SessionId};
use ircu3_core::rules::{self, casefold_rfc1459, mask_matches_casefold};
use ircu3_core::state::{Channel, State, User};
use ircu3_irc::oper::LocalModes;
use ircu3_irc::render;
use ircu3_irc::umode::Flags;
use serde::Serialize;

/// Results per page when the request names no `limit`.
pub const DEFAULT_LIMIT: usize = 50;
/// The largest `limit` a request may ask for.
pub const MAX_LIMIT: usize = 200;
/// Index entries one request reads at most; a page that stops here has a cursor to go on from.
pub const MAX_SCAN: usize = 10_000;
/// The longest query (mask or channel name) accepted, in bytes.
pub const MAX_QUERY: usize = 512;
/// Channels of a user listed by name (`channels.first`); the rest are only counted.
pub const FIRST_CHANNELS: usize = 5;

/// One lookup, as the admin API received it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    Users(UserQuery),
    Channels(ChannelQuery),
    Channel(MemberQuery),
}

/// `GET /lookup/users`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserQuery {
    pub mask: String,
    pub limit: usize,
    /// The casefolded nick to resume after.
    pub after: Option<String>,
    /// Also match a `nick!user@host` mask against the real host and the IP address.
    pub match_real: bool,
}

/// `GET /lookup/channels`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelQuery {
    pub mask: String,
    pub limit: usize,
    /// The casefolded channel name to resume after.
    pub after: Option<String>,
}

/// `GET /lookup/channel`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberQuery {
    pub name: String,
    pub limit: usize,
    /// The casefolded nick of the member to resume after.
    pub after: Option<String>,
}

/// The answer to a [`Lookup`] of the same kind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum LookupAnswer {
    Users(UserPage),
    Channels(ChannelPage),
    /// `None`: no such channel.
    Channel(Option<ChannelDetail>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UserPage {
    pub users: Vec<UserEntry>,
    /// The cursor of the next page; `None` when the walk reached the end.
    pub next: Option<String>,
    /// Index entries read for this page.
    pub scanned: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UserEntry {
    pub nick: String,
    /// The ident (`user` of `nick!user@host`).
    pub user: String,
    /// The host other users see (`<account>.<hidden host>` under `+x`).
    pub host: String,
    pub real_host: String,
    /// `""` when unknown.
    pub ip: String,
    pub realname: String,
    pub account: Option<String>,
    /// The server the user is on: its id, and its member name (or P10 server name) when known.
    pub server: ServerId,
    pub server_name: Option<String>,
    /// `+` and the user's modes in IRCu's order (`221`, without the per-connection `s`).
    pub umodes: String,
    pub oper: bool,
    pub channels: ChannelCount,
    /// Wall time the user connected (ms); 0 when unknown.
    pub connected_ms: u64,
    pub away: Option<String>,
    /// Hydra sessions only.
    pub hydra: Option<HydraEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChannelCount {
    pub count: usize,
    /// The first [`FIRST_CHANNELS`] channel names, by casefolded name.
    pub first: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HydraEntry {
    /// Promotions so far.
    pub generation: u32,
    /// The servers of the standby attachments, ascending.
    pub standbys: Vec<ServerId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChannelPage {
    pub channels: Vec<ChannelEntry>,
    pub next: Option<String>,
    pub scanned: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChannelEntry {
    pub name: String,
    pub members: usize,
    pub ops: usize,
    pub voices: usize,
    /// As a non-operator sees them in `324`: letters, then the limit and `*` for the key.
    pub modes: String,
    pub topic: Option<TopicEntry>,
    /// The channel's P10 timestamp (seconds) and its creation time (ms).
    pub ts: u64,
    pub created_ms: u64,
    pub bans: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TopicEntry {
    pub text: String,
    /// `nick!user@host` of the setter.
    pub set_by: String,
    pub set_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChannelDetail {
    pub channel: ChannelEntry,
    /// A page of the members, by casefolded nick.
    pub members: Vec<MemberEntry>,
    pub next: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MemberEntry {
    pub nick: String,
    /// `@` for op, then `+` for voice.
    pub prefixes: String,
    /// Joined under `+D` and not yet shown.
    pub delayed: bool,
    pub user: String,
    /// The shown host.
    pub host: String,
    pub account: Option<String>,
}

/// Answers `lookup` from `state` on server `me` (named `me_name`).
pub fn answer(state: &State, me: ServerId, me_name: &str, lookup: &Lookup) -> LookupAnswer {
    match lookup {
        Lookup::Users(q) => LookupAnswer::Users(users(state, me, me_name, q)),
        Lookup::Channels(q) => LookupAnswer::Channels(channels(state, q)),
        Lookup::Channel(q) => LookupAnswer::Channel(channel(state, q)),
    }
}

/// The literal, casefolded start of `mask`: everything before its first wildcard or escape.
fn literal_prefix(mask: &str) -> String {
    let end = mask.find(['*', '?', '\\']).unwrap_or(mask.len());
    casefold_rfc1459(&mask[..end])
}

/// Walks `index` in key order from after `after` (or from `prefix`), only over keys starting with `prefix`, calling
/// `hit` on each entry until it has accepted `limit` or [`MAX_SCAN`] entries were read. Returns the next cursor (the
/// last key read, when the walk stopped early) and the number of entries read.
fn walk<V>(
    index: &BTreeMap<String, V>,
    prefix: &str,
    after: Option<&str>,
    limit: usize,
    mut hit: impl FnMut(&str, &V) -> bool,
) -> (Option<String>, usize) {
    let start = match after {
        Some(a) if a >= prefix => Bound::Excluded(a),
        _ => Bound::Included(prefix),
    };
    let mut found = 0;
    let mut scanned = 0;
    let mut iter = index
        .range::<str, _>((start, Bound::Unbounded))
        .take_while(|(k, _)| k.starts_with(prefix))
        .peekable();
    while let Some((key, value)) = iter.next() {
        scanned += 1;
        if hit(key, value) {
            found += 1;
        }
        if (found == limit || scanned == MAX_SCAN) && iter.peek().is_some() {
            return (Some(key.clone()), scanned);
        }
    }
    (None, scanned)
}

/// How a user mask is matched.
enum UserMask {
    /// Against the nick alone.
    Nick(String),
    /// Against `nick!user@host`.
    Full(String),
}

impl UserMask {
    fn parse(mask: &str) -> UserMask {
        match (mask.find('!'), mask.find('@')) {
            (None, None) => UserMask::Nick(mask.to_string()),
            (None, Some(_)) => UserMask::Full(format!("*!{mask}")),
            (Some(_), None) => UserMask::Full(format!("{mask}@*")),
            (Some(_), Some(_)) => UserMask::Full(mask.to_string()),
        }
    }

    /// The literal start of the nick part.
    fn nick_prefix(&self) -> String {
        match self {
            UserMask::Nick(m) => literal_prefix(m),
            UserMask::Full(m) => literal_prefix(&m[..m.find('!').unwrap_or(m.len())]),
        }
    }
}

fn users(state: &State, me: ServerId, me_name: &str, q: &UserQuery) -> UserPage {
    let settings = rules::settings(state);
    let mask = UserMask::parse(&q.mask);
    let mut subject = String::new();
    let mut matches = |u: &User| -> bool {
        match &mask {
            UserMask::Nick(m) => mask_matches_casefold(m, &u.nick),
            UserMask::Full(m) => {
                let shown = rules::displayed_host(u, &settings);
                let real = q.match_real.then_some(u.host.as_str());
                let ip = (q.match_real && !u.ip.is_empty()).then_some(u.ip.as_str());
                [Some(shown.as_ref()), real, ip]
                    .into_iter()
                    .flatten()
                    .any(|host| {
                        subject.clear();
                        subject.push_str(&u.nick);
                        subject.push('!');
                        subject.push_str(&u.ident);
                        subject.push('@');
                        subject.push_str(host);
                        mask_matches_casefold(m, &subject)
                    })
            }
        }
    };
    let mut out = Vec::new();
    let (next, scanned) = walk(
        &state.nicks,
        &mask.nick_prefix(),
        q.after.as_deref(),
        q.limit,
        |_, sid| {
            let Some(u) = state.users.get(sid) else {
                return false;
            };
            if !matches(u) {
                return false;
            }
            out.push(user_entry(state, me, me_name, *sid, u, &settings));
            true
        },
    );
    UserPage {
        users: out,
        next,
        scanned,
    }
}

fn user_entry(
    state: &State,
    me: ServerId,
    me_name: &str,
    sid: SessionId,
    u: &User,
    settings: &ircu3_core::netconfig::NetSettings,
) -> UserEntry {
    let server = u.owner.server;
    let p10 = state
        .p10
        .users
        .get(&sid)
        .and_then(|f| state.p10.servers.get(&f.server));
    let server_name = match p10 {
        Some(s) => Some(s.name.clone()),
        None => state
            .network
            .as_ref()
            .and_then(|n| n.member(server))
            .map(|m| m.name.clone())
            .or_else(|| (server == me).then(|| me_name.to_string())),
    };
    let flags = Flags::of(u, &LocalModes::default());
    UserEntry {
        nick: u.nick.clone(),
        user: u.ident.clone(),
        host: rules::displayed_host(u, settings).into_owned(),
        real_host: u.host.clone(),
        ip: u.ip.clone(),
        realname: u.realname.clone(),
        account: u.account.clone(),
        server,
        server_name,
        umodes: flags.to_mode_string(),
        oper: u.shows_oper(),
        channels: ChannelCount {
            count: u.channels.len(),
            first: u
                .channels
                .iter()
                .take(FIRST_CHANNELS)
                .map(|f| state.channels.get(f).map_or(f, |c| &c.name).clone())
                .collect(),
        },
        connected_ms: u.connected_ms,
        away: u.away.clone(),
        hydra: u.hydra.as_ref().map(|h| {
            let mut standbys: Vec<ServerId> = h.standbys.keys().map(|a| a.origin.server).collect();
            standbys.sort();
            standbys.dedup();
            HydraEntry {
                generation: u.generation.0,
                standbys,
            }
        }),
    }
}

fn channels(state: &State, q: &ChannelQuery) -> ChannelPage {
    let mut out = Vec::new();
    let (next, scanned) = walk(
        &state.channels,
        &literal_prefix(&q.mask),
        q.after.as_deref(),
        q.limit,
        |key, c| {
            if !mask_matches_casefold(&q.mask, key) {
                return false;
            }
            out.push(channel_entry(state, c));
            true
        },
    );
    ChannelPage {
        channels: out,
        next,
        scanned,
    }
}

fn channel_entry(state: &State, c: &Channel) -> ChannelEntry {
    let (letters, params) = render::channel_modes(
        &c.modes,
        rules::was_del_joins(c),
        rules::tls_insecure(c, &state.users),
        false,
    );
    let modes = std::iter::once(letters)
        .chain(params)
        .collect::<Vec<_>>()
        .join(" ");
    ChannelEntry {
        name: c.name.clone(),
        members: c.members.len(),
        ops: c.members.values().filter(|m| m.op).count(),
        voices: c.members.values().filter(|m| m.voice).count(),
        modes,
        topic: c.topic.as_ref().map(|t| TopicEntry {
            text: t.text.clone(),
            set_by: t.set_by.clone(),
            set_at_ms: t.set_at.wall_ms,
        }),
        ts: c.created.wall_ms / 1000,
        created_ms: c.created.wall_ms,
        bans: c.bans.len(),
    }
}

fn channel(state: &State, q: &MemberQuery) -> Option<ChannelDetail> {
    let c = state.channels.get(&casefold_rfc1459(&q.name))?;
    let settings = rules::settings(state);
    // Members are keyed by session; order the ones after the cursor by casefolded nick.
    let mut after: Vec<(String, &User, &ircu3_core::state::Membership)> = c
        .members
        .iter()
        .filter_map(|(sid, m)| {
            let u = state.users.get(sid)?;
            let folded = casefold_rfc1459(&u.nick);
            q.after
                .as_deref()
                .is_none_or(|a| folded.as_str() > a)
                .then_some((folded, u, m))
        })
        .collect();
    after.sort_by(|a, b| a.0.cmp(&b.0));
    let limit = q.limit.max(1);
    let next = (after.len() > limit).then(|| after[limit - 1].0.clone());
    let members = after
        .into_iter()
        .take(limit)
        .map(|(_, u, m)| MemberEntry {
            nick: u.nick.clone(),
            prefixes: format!(
                "{}{}",
                if m.op { "@" } else { "" },
                if m.voice { "+" } else { "" }
            ),
            delayed: m.delayed,
            user: u.ident.clone(),
            host: rules::displayed_host(u, &settings).into_owned(),
            account: u.account.clone(),
        })
        .collect();
    Some(ChannelDetail {
        channel: channel_entry(state, c),
        members,
        next,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeSet;

    use ircu3_core::hlc::Stamp;
    use ircu3_core::ids::{Generation, Incarnation, OriginId};
    use ircu3_core::state::{ChannelModes, Membership, Topic, UserModes};

    use super::*;

    fn stamp(wall_ms: u64) -> Stamp {
        Stamp {
            wall_ms,
            counter: 0,
            server: ServerId(1),
            incarnation: Incarnation(1),
        }
    }

    fn user(nick: &str, server: u32, host: &str, ip: &str) -> User {
        User {
            nick: nick.into(),
            ident: format!("~{}", nick.to_lowercase()),
            host: host.into(),
            owner: OriginId {
                server: ServerId(server),
                incarnation: Incarnation(1),
            },
            generation: Generation(0),
            realname: format!("{nick} real"),
            account: None,
            away: None,
            channels: BTreeSet::new(),
            invisible: false,
            nick_ts: stamp(1),
            hydra: None,
            ip: ip.into(),
            umodes: UserModes::default(),
            oper: None,
            silence: Vec::new(),
            resume: None,
            bot: false,
            account_meta: Default::default(),
            connected_ms: 42,
        }
    }

    fn add_user(state: &mut State, sid: u128, u: User) {
        state
            .nicks
            .insert(casefold_rfc1459(&u.nick), SessionId(sid));
        state.users.insert(SessionId(sid), u);
    }

    fn join(state: &mut State, chan: &str, sid: u128, op: bool, voice: bool) {
        let folded = casefold_rfc1459(chan);
        let c = state.channels.entry(folded.clone()).or_insert(Channel {
            name: chan.into(),
            created: stamp(1_700_000_000_123),
            members: BTreeMap::new(),
            modes: ChannelModes::default(),
            topic: None,
            bans: BTreeMap::new(),
            excepts: BTreeMap::new(),
            invites: BTreeSet::new(),
        });
        c.members.insert(
            SessionId(sid),
            Membership {
                op,
                voice,
                delayed: false,
            },
        );
        if let Some(u) = state.users.get_mut(&SessionId(sid)) {
            u.channels.insert(folded);
        }
    }

    /// alice, Bob (+x with account bob), carol on server 2, and `n0`..`n299` on server 1; alice and Bob in #Chat.
    pub(crate) fn state() -> State {
        let mut s = State::genesis(None);
        add_user(&mut s, 1, user("alice", 1, "home.example.org", "192.0.2.1"));
        let mut bob = user("Bob", 1, "real.example.net", "198.51.100.7");
        bob.account = Some("bob".into());
        bob.umodes.hidden_host = true;
        bob.away = Some("lunch".into());
        add_user(&mut s, 2, bob);
        add_user(&mut s, 3, user("carol", 2, "c.example.com", ""));
        for i in 0..300 {
            add_user(
                &mut s,
                100 + i,
                user(&format!("n{i}"), 1, "bulk.example", ""),
            );
        }
        join(&mut s, "#Chat", 1, true, false);
        join(&mut s, "#Chat", 2, false, true);
        let c = s.channels.get_mut("#chat").expect("#chat");
        c.modes.no_external = true;
        c.modes.topic_ops = true;
        c.modes.key = Some("sekrit".into());
        c.modes.limit = Some(10);
        c.topic = Some(Topic {
            text: "hello".into(),
            set_by: "alice!~alice@home.example.org".into(),
            set_at: stamp(5_000),
        });
        join(&mut s, "#other", 3, false, false);
        s
    }

    fn users_of(
        state: &State,
        mask: &str,
        limit: usize,
        after: Option<&str>,
        real: bool,
    ) -> UserPage {
        let q = UserQuery {
            mask: mask.into(),
            limit,
            after: after.map(Into::into),
            match_real: real,
        };
        users(state, ServerId(1), "hub1", &q)
    }

    fn nicks(p: &UserPage) -> Vec<&str> {
        p.users.iter().map(|u| u.nick.as_str()).collect()
    }

    #[test]
    fn nick_masks_match_casefolded_with_wildcards() {
        let s = state();
        assert_eq!(nicks(&users_of(&s, "BOB", 50, None, true)), ["Bob"]);
        assert_eq!(nicks(&users_of(&s, "?lic*", 50, None, true)), ["alice"]);
        assert_eq!(nicks(&users_of(&s, "c*", 50, None, true)), ["carol"]);
        assert!(users_of(&s, "nobody", 50, None, true).users.is_empty());
    }

    #[test]
    fn a_literal_prefix_reads_only_its_range() {
        let s = state();
        let p = users_of(&s, "alice", 50, None, true);
        assert_eq!(nicks(&p), ["alice"]);
        assert_eq!(p.scanned, 1);
        let p = users_of(&s, "n29*", 50, None, true);
        assert_eq!(p.users.len(), 11, "n29 and n290..n299");
        assert_eq!(p.scanned, 11);
    }

    #[test]
    fn full_masks_match_the_shown_host_and_optionally_the_real_one() {
        let s = state();
        assert_eq!(
            nicks(&users_of(&s, "*@bob.users.undernet.org", 50, None, false)),
            ["Bob"]
        );
        assert!(
            users_of(&s, "*@real.example.net", 50, None, false)
                .users
                .is_empty()
        );
        assert_eq!(
            nicks(&users_of(&s, "*@real.example.net", 50, None, true)),
            ["Bob"]
        );
        assert_eq!(
            nicks(&users_of(&s, "*!*@198.51.100.*", 50, None, true)),
            ["Bob"]
        );
        assert!(
            users_of(&s, "*!*@198.51.100.*", 50, None, false)
                .users
                .is_empty()
        );
        assert_eq!(
            nicks(&users_of(&s, "alice!~ALICE", 50, None, false)),
            ["alice"]
        );
    }

    #[test]
    fn a_user_entry_has_hosts_modes_channels_and_server() {
        let s = state();
        let p = users_of(&s, "bob", 50, None, true);
        let b = &p.users[0];
        assert_eq!(b.host, "bob.users.undernet.org");
        assert_eq!(b.real_host, "real.example.net");
        assert_eq!(b.ip, "198.51.100.7");
        assert_eq!(b.account.as_deref(), Some("bob"));
        assert_eq!(b.umodes, "+x");
        assert_eq!(b.channels.count, 1);
        assert_eq!(b.channels.first, ["#Chat"]);
        assert_eq!(b.away.as_deref(), Some("lunch"));
        assert_eq!(b.server_name.as_deref(), Some("hub1"));
        assert_eq!(b.connected_ms, 42);
        let c = &users_of(&s, "carol", 50, None, true).users[0];
        assert_eq!((c.server, c.server_name.as_deref()), (ServerId(2), None));
    }

    #[test]
    fn pages_follow_the_cursor_without_gaps_or_repeats() {
        let s = state();
        let mut seen = Vec::new();
        let mut after: Option<String> = None;
        let mut pages = 0;
        loop {
            let p = users_of(&s, "n*", 64, after.as_deref(), true);
            assert!(p.users.len() <= 64);
            seen.extend(p.users.iter().map(|u| u.nick.clone()));
            pages += 1;
            match p.next {
                Some(n) => after = Some(n),
                None => break,
            }
        }
        assert_eq!(pages, 5);
        assert_eq!(seen.len(), 300);
        let unique: BTreeSet<_> = seen.iter().collect();
        assert_eq!(unique.len(), 300);
    }

    #[test]
    fn a_full_page_ending_at_the_last_entry_has_no_cursor() {
        let s = state();
        let p = users_of(&s, "c*", 1, None, true);
        assert_eq!(nicks(&p), ["carol"]);
        assert_eq!(p.next, None);
    }

    #[test]
    fn a_walk_stops_after_max_scan_entries_with_a_cursor() {
        let mut s = State::genesis(None);
        for i in 0..(MAX_SCAN as u128 + 5) {
            add_user(&mut s, i, user(&format!("u{i:06}"), 1, "h", ""));
        }
        let p = users_of(&s, "*zzz*", 50, None, true);
        assert!(p.users.is_empty());
        assert_eq!(p.scanned, MAX_SCAN);
        let next = p.next.expect("a cursor");
        let rest = users_of(&s, "*zzz*", 50, Some(&next), true);
        assert_eq!(rest.scanned, 5);
        assert_eq!(rest.next, None);
    }

    #[test]
    fn channel_lookup_hides_the_key_and_counts() {
        let s = state();
        let q = ChannelQuery {
            mask: "#CH*".into(),
            limit: 50,
            after: None,
        };
        let p = channels(&s, &q);
        assert_eq!(p.channels.len(), 1);
        let c = &p.channels[0];
        assert_eq!(c.name, "#Chat");
        assert_eq!(c.modes, "+tnlk 10 *");
        assert!(!c.modes.contains("sekrit"));
        assert_eq!((c.members, c.ops, c.voices), (2, 1, 1));
        assert_eq!(c.ts, 1_700_000_000);
        let t = c.topic.as_ref().expect("topic");
        assert_eq!((t.text.as_str(), t.set_at_ms), ("hello", 5_000));
        let all = channels(
            &s,
            &ChannelQuery {
                mask: "*".into(),
                limit: 1,
                after: None,
            },
        );
        assert_eq!(all.channels[0].name, "#Chat");
        let rest = channels(
            &s,
            &ChannelQuery {
                mask: "*".into(),
                limit: 1,
                after: all.next,
            },
        );
        assert_eq!(rest.channels[0].name, "#other");
        assert_eq!(rest.next, None);
    }

    #[test]
    fn one_channel_lists_members_by_nick_in_pages() {
        let mut s = state();
        for i in 0..5 {
            join(&mut s, "#chat", 100 + i, false, false);
        }
        let q = |after: Option<String>| MemberQuery {
            name: "#CHAT".into(),
            limit: 4,
            after,
        };
        let first = channel(&s, &q(None)).expect("#chat");
        let names: Vec<_> = first
            .members
            .iter()
            .map(|m| (m.nick.as_str(), m.prefixes.as_str()))
            .collect();
        assert_eq!(
            names,
            [("alice", "@"), ("Bob", "+"), ("n0", ""), ("n1", "")]
        );
        assert_eq!(first.members[1].host, "bob.users.undernet.org");
        let second = channel(&s, &q(first.next)).expect("#chat");
        let names: Vec<_> = second.members.iter().map(|m| m.nick.as_str()).collect();
        assert_eq!(names, ["n2", "n3", "n4"]);
        assert_eq!(second.next, None);
        assert!(
            channel(
                &s,
                &MemberQuery {
                    name: "#nope".into(),
                    limit: 4,
                    after: None
                }
            )
            .is_none()
        );
    }
}
