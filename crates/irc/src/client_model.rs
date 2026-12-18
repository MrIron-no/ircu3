//! `ClientModel`: what a client knows after reading server→client lines. Pure; used by tests and the harness to check
//! that the lines a client received add up to the view it should have.
//!
//! The model tracks only what a client can learn from the wire:
//! - its own nick (`001`, own `NICK`);
//! - channels it is in (own `JOIN`/`PART`/`KICK`), their members and status (`JOIN`, `PART`, `KICK`, `QUIT`, `NICK`,
//!   `MODE +o/+v`, `353`…`366`, with or without multi-prefix);
//! - topic text (`TOPIC`, `332`);
//! - boolean modes (with the derived `+d` and `+z`), key and limit (`MODE`, `324`), bans (`MODE ±b`, `367`…`368`) and
//!   excepts (`MODE ±e`, `348`…`349`);
//! - what the client's capabilities ([`ClientModel::with_caps`]) let it learn of users: ident and host
//!   (prefixes, `userhost-in-names`, `CHGHOST`, the rejoin after `QUIT :Registered`), the account (`extended-join`,
//!   `ACCOUNT`; kept only with `account-notify`, without which it may go stale), the away message (`away-notify`: a
//!   `JOIN` says "not away" unless an `AWAY` follows) and the realname (`extended-join`). [`ClientModel::check_facts`]
//!   compares what it knows with a view.
//!
//! A channel the client joined starts with no modes and empty lists, as the JOIN burst carries none; a real client asks
//! (`MODE #c`, `MODE #c b`, `MODE #c e`) and the replies fill them in.
//!
//! Nicks are matched rfc1459-casefolded. If two known users briefly share a nick (the nick-swap fallback of `diff`), a
//! line's prefix is matched by ident/host first, then the user who has held the nick longest wins; this is exactly
//! the user `diff` names next. Users in no tracked channel are forgotten.

use std::collections::{BTreeMap, BTreeSet};

use ircu3_core::rules::casefold_rfc1459;
use ircu3_core::state::{ChannelModes, Membership};

use crate::caps::{Cap, CapSet};
use crate::line::{IrcLine, parse};
use crate::view::ShownView;

/// The comparison form of a client view: what a client can learn of a [`ShownView`] from the wire.
///
/// Compared: own nick; per channel (keyed by casefolded name) members by nick with status, topic text (none = empty;
/// casefolded, as IRCu does not show a change of case alone to the channel), boolean modes, key (whether set: its
/// text is shown to channel operators only), limit, bans and excepts (display masks). Not compared: channel display
/// name and creation time, topic setter and time, users' ident/host and session ids.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ComparableView {
    pub nick: String,
    pub channels: BTreeMap<String, ComparableChannel>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ComparableChannel {
    /// Nick (as shown) -> status (`delayed` is never set: a client cannot see it).
    pub members: BTreeMap<String, Membership>,
    pub topic: Option<String>,
    pub modes: ChannelModes,
    pub bans: BTreeSet<String>,
    pub excepts: BTreeSet<String>,
    /// The derived `+d`.
    pub was_deljoins: bool,
    /// The derived `+z` (only with `+Z`).
    pub tls_insecure: bool,
}

impl From<&ShownView> for ComparableView {
    fn from(v: &ShownView) -> ComparableView {
        let nick = v
            .users
            .get(&v.me)
            .map(|u| u.nick.clone())
            .unwrap_or_default();
        let channels = v
            .channels
            .iter()
            .map(|(key, c)| {
                let members = c
                    .members
                    .iter()
                    .filter_map(|(id, m)| v.users.get(id).map(|u| (u.nick.clone(), visible(*m))))
                    .collect();
                let chan = ComparableChannel {
                    members,
                    topic: c
                        .topic
                        .as_ref()
                        .map(|t| casefold_rfc1459(&t.text))
                        .filter(|t| !t.is_empty()),
                    modes: comparable_modes(&c.modes),
                    bans: c.bans.clone(),
                    excepts: c.excepts.clone(),
                    was_deljoins: c.was_deljoins,
                    tls_insecure: c.modes.tls_only && c.tls_insecure,
                };
                (key.clone(), chan)
            })
            .collect();
        ComparableView { nick, channels }
    }
}

/// Channel modes as compared: the key by presence only (`*`), as IRCu's `324` shows its text to channel operators
/// alone (`channel.c` `channel_modes`), so a member's knowledge of it depends on what it was shown before.
fn comparable_modes(modes: &ChannelModes) -> ChannelModes {
    ChannelModes {
        key: modes.key.as_ref().map(|_| "*".to_string()),
        ..modes.clone()
    }
}

/// A membership as a client can see it: without `delayed`.
fn visible(m: Membership) -> Membership {
    Membership {
        delayed: false,
        ..m
    }
}

/// Internal user handle; `SELF` is the client.
type Uid = u64;
const SELF: Uid = 0;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ModelUser {
    nick: String,
    ident: Option<String>,
    host: Option<String>,
    /// Model clock when this user took its current nick (lower = held longer).
    since: u64,
    /// `None`: not known (see the module docs).
    account: Option<Option<String>>,
    away: Option<Option<String>>,
    realname: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ModelChannel {
    members: BTreeMap<Uid, Membership>,
    topic: Option<String>,
    modes: ChannelModes,
    was_deljoins: bool,
    tls_insecure: bool,
    bans: BTreeSet<String>,
    excepts: BTreeSet<String>,
    /// 353 entries until 366.
    names: Option<BTreeMap<Uid, Membership>>,
    /// 367 entries until 368.
    ban_list: Option<BTreeSet<String>>,
    /// 348 entries until 349.
    except_list: Option<BTreeSet<String>>,
}

/// Pure parser of server→client lines (see module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientModel {
    users: BTreeMap<Uid, ModelUser>,
    /// Casefolded channel name -> channel.
    channels: BTreeMap<String, ModelChannel>,
    next_uid: Uid,
    clock: u64,
    /// See [`ClientModel::ignored`].
    ignored: usize,
    /// The client's capabilities: what it can learn of users.
    caps: CapSet,
}

impl From<&ShownView> for ClientModel {
    /// A model that already knows everything in `v` (no capabilities).
    fn from(v: &ShownView) -> ClientModel {
        ClientModel::from_view(v, CapSet::EMPTY)
    }
}

impl ClientModel {
    /// A model of a client with `caps` that already knows everything in `v` those capabilities let it follow.
    pub fn from_view(v: &ShownView, caps: CapSet) -> ClientModel {
        let mut m = ClientModel::with_caps("", caps);
        let mut uids = BTreeMap::new();
        for (id, u) in &v.users {
            let uid = if *id == v.me { SELF } else { m.alloc() };
            uids.insert(*id, uid);
            m.users.insert(
                uid,
                ModelUser {
                    nick: u.nick.clone(),
                    ident: Some(u.ident.clone()),
                    host: Some(u.host.clone()),
                    since: 0,
                    account: caps.contains(Cap::AccountNotify).then(|| u.account.clone()),
                    // A client is not told its own away changes (IRCu sends `AWAY` to the others).
                    away: (caps.contains(Cap::AwayNotify) && *id != v.me).then(|| u.away.clone()),
                    realname: caps.contains(Cap::ExtendedJoin).then(|| u.realname.clone()),
                },
            );
        }
        for (key, c) in &v.channels {
            m.channels.insert(
                key.clone(),
                ModelChannel {
                    members: c
                        .members
                        .iter()
                        .filter_map(|(id, ms)| uids.get(id).map(|u| (*u, visible(*ms))))
                        .collect(),
                    topic: c
                        .topic
                        .as_ref()
                        .map(|t| t.text.clone())
                        .filter(|t| !t.is_empty()),
                    modes: c.modes.clone(),
                    was_deljoins: c.was_deljoins,
                    tls_insecure: c.modes.tls_only && c.tls_insecure,
                    bans: c.bans.clone(),
                    excepts: c.excepts.clone(),
                    ..ModelChannel::default()
                },
            );
        }
        m
    }

    /// A client named `nick` in no channel.
    pub fn new(nick: &str) -> ClientModel {
        ClientModel::with_caps(nick, CapSet::EMPTY)
    }

    /// A client named `nick` in no channel, with the capabilities `caps`.
    pub fn with_caps(nick: &str, caps: CapSet) -> ClientModel {
        ClientModel {
            users: BTreeMap::from([(
                SELF,
                ModelUser {
                    nick: nick.to_string(),
                    ..ModelUser::default()
                },
            )]),
            channels: BTreeMap::new(),
            next_uid: 1,
            clock: 0,
            ignored: 0,
            caps,
        }
    }

    /// Every fact the model knows of a user (ident, host, account, away message, realname) agrees with `v`, the
    /// users matched by nick. `Err` names the first disagreement. Users `v` does not have are not checked (the
    /// structural comparison, [`ClientModel::comparable`], covers membership).
    pub fn check_facts(&self, v: &ShownView) -> Result<(), String> {
        let by_nick: BTreeMap<String, &crate::view::ShownUser> = v
            .users
            .values()
            .map(|u| (casefold_rfc1459(&u.nick), u))
            .collect();
        for u in self.users.values() {
            let Some(want) = by_nick.get(&casefold_rfc1459(&u.nick)) else {
                continue;
            };
            let bad = |what: &str, have: &dyn std::fmt::Debug, want: &dyn std::fmt::Debug| {
                Err(format!(
                    "{}: {what} is {have:?}, the view has {want:?}",
                    u.nick
                ))
            };
            if let Some(ident) = &u.ident
                && *ident != want.ident
            {
                return bad("ident", ident, &want.ident);
            }
            if let Some(host) = &u.host
                && *host != want.host
            {
                return bad("host", host, &want.host);
            }
            if let Some(account) = &u.account
                && *account != want.account
            {
                return bad("account", account, &want.account);
            }
            if let Some(away) = &u.away
                && *away != want.away
            {
                return bad("away", away, &want.away);
            }
            if let Some(realname) = &u.realname
                && *realname != want.realname
            {
                return bad("realname", realname, &want.realname);
            }
        }
        Ok(())
    }

    /// The client's current nick.
    pub fn nick(&self) -> &str {
        self.users.get(&SELF).map_or("", |u| u.nick.as_str())
    }

    /// The comparison form (see [`ComparableView`]).
    pub fn comparable(&self) -> ComparableView {
        let channels = self
            .channels
            .iter()
            .map(|(key, c)| {
                let members = c
                    .members
                    .iter()
                    .filter_map(|(uid, m)| self.users.get(uid).map(|u| (u.nick.clone(), *m)))
                    .collect();
                let chan = ComparableChannel {
                    members,
                    topic: c.topic.as_deref().map(casefold_rfc1459),
                    modes: comparable_modes(&c.modes),
                    bans: c.bans.clone(),
                    excepts: c.excepts.clone(),
                    was_deljoins: c.was_deljoins,
                    tls_insecure: c.tls_insecure,
                };
                (key.clone(), chan)
            })
            .collect();
        ComparableView {
            nick: self.nick().to_string(),
            channels,
        }
    }

    /// Apply raw wire bytes (CRLF/LF separated); returns how many lines failed to parse (they are skipped).
    pub fn feed(&mut self, data: &[u8]) -> usize {
        let mut bad = 0;
        for raw in data.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
            match parse(raw) {
                Ok(line) => self.apply(&line),
                Err(_) => bad += 1,
            }
        }
        bad
    }

    /// Apply one server→client line. Lines the model does not track (`PRIVMSG`, user modes, other numerics…) are
    /// skipped; a tracked line that names an unknown user or channel, or lacks a parameter, is skipped and counted in
    /// [`ClientModel::ignored`].
    pub fn apply(&mut self, line: &IrcLine) {
        if !self.apply_tracked(line) {
            self.ignored += 1;
        }
    }

    /// Tracked lines skipped because they named an unknown user or channel or lacked a parameter. A client fed exactly
    /// what it should see never has any.
    pub fn ignored(&self) -> usize {
        self.ignored
    }

    /// `false` if a tracked line could not be applied.
    fn apply_tracked(&mut self, line: &IrcLine) -> bool {
        let p = &line.params;
        let arg = |i: usize| p.get(i).map(String::as_str);
        let prefix = line.prefix.as_deref().unwrap_or("");
        match line.command.as_str() {
            "001" => {
                if let (Some(nick), Some(me)) = (arg(0), self.users.get_mut(&SELF)) {
                    me.nick = nick.to_string();
                }
                true
            }
            "NICK" => {
                let (Some(uid), Some(new)) = (self.resolve_prefix(prefix), arg(0)) else {
                    return false;
                };
                self.clock += 1;
                let clock = self.clock;
                if let Some(u) = self.users.get_mut(&uid) {
                    u.nick = new.to_string();
                    u.since = clock;
                }
                true
            }
            "JOIN" => arg(0).is_some_and(|chan| self.on_join(prefix, chan, arg(1), arg(2))),
            "ACCOUNT" => match (self.resolve_prefix(prefix), arg(0)) {
                (Some(uid), Some(account)) => {
                    let account = (account != "*").then(|| account.to_string());
                    if let Some(u) = self.users.get_mut(&uid) {
                        u.account = Some(account);
                    }
                    true
                }
                _ => false,
            },
            "AWAY" => match self.resolve_prefix(prefix) {
                // Its own away state is not followed (IRCu sends no `AWAY` of a change to the user itself).
                Some(SELF) => true,
                Some(uid) => {
                    let message = arg(0).map(str::to_string);
                    if let Some(u) = self.users.get_mut(&uid) {
                        u.away = Some(message);
                    }
                    true
                }
                None => false,
            },
            // `RPL_HOSTHIDDEN`: the client's own new host.
            "396" => {
                if let (Some(host), Some(me)) = (arg(1), self.users.get_mut(&SELF)) {
                    me.host = Some(host.to_string());
                }
                true
            }
            "CHGHOST" => match (self.resolve_prefix(prefix), arg(0), arg(1)) {
                (Some(uid), Some(ident), Some(host)) => {
                    if let Some(u) = self.users.get_mut(&uid) {
                        u.ident = Some(ident.to_string());
                        u.host = Some(host.to_string());
                    }
                    true
                }
                _ => false,
            },
            "PART" => match (self.resolve_prefix(prefix), arg(0)) {
                (Some(uid), Some(chan)) => self.remove_member(chan, uid),
                _ => false,
            },
            "KICK" => {
                let (Some(chan), Some(target)) = (arg(0), arg(1)) else {
                    return false;
                };
                match self.resolve_in_channel(chan, target) {
                    Some(uid) => self.remove_member(chan, uid),
                    None => false,
                }
            }
            "QUIT" => match self.resolve_prefix(prefix) {
                // The client's own QUIT echo changes nothing it tracks.
                Some(SELF) => true,
                Some(uid) => {
                    for c in self.channels.values_mut() {
                        c.members.remove(&uid);
                    }
                    self.users.remove(&uid);
                    true
                }
                None => false,
            },
            "TOPIC" => match (arg(0), arg(1)) {
                (Some(chan), Some(text)) => self.set_topic(chan, text),
                _ => false,
            },
            "332" => match (arg(1), arg(2)) {
                (Some(chan), Some(text)) => self.set_topic(chan, text),
                _ => false,
            },
            "MODE" => match (arg(0), arg(1)) {
                // User modes (target is the client's nick) are not tracked.
                (Some(target), _) if self.is_own_nick(target) => true,
                (Some(chan), Some(modes)) => self.apply_modes(chan, modes, &p[2..], false),
                _ => false,
            },
            "324" => match (arg(1), arg(2)) {
                (Some(chan), Some(modes)) => self.apply_modes(chan, modes, &p[3..], true),
                _ => false,
            },
            "353" => match (arg(2), arg(3)) {
                (Some(chan), Some(names)) => self.on_names(chan, names),
                _ => false,
            },
            "366" => {
                let Some(c) = arg(1).and_then(|c| self.chan_mut(c)) else {
                    return false;
                };
                if let Some(names) = c.names.take() {
                    c.members = names;
                    self.gc();
                }
                true
            }
            "367" | "348" => {
                let (Some(chan), Some(mask)) = (arg(1), arg(2)) else {
                    return false;
                };
                let Some(c) = self.chan_mut(chan) else {
                    return false;
                };
                let list = if line.command == "367" {
                    &mut c.ban_list
                } else {
                    &mut c.except_list
                };
                list.get_or_insert_default().insert(mask.to_string());
                true
            }
            "368" | "349" => {
                let Some(c) = arg(1).and_then(|c| self.chan_mut(c)) else {
                    return false;
                };
                if line.command == "368" {
                    c.bans = c.ban_list.take().unwrap_or_default();
                } else {
                    c.excepts = c.except_list.take().unwrap_or_default();
                }
                true
            }
            _ => true,
        }
    }

    fn is_own_nick(&self, name: &str) -> bool {
        casefold_rfc1459(name) == casefold_rfc1459(self.nick())
    }

    fn alloc(&mut self) -> Uid {
        let uid = self.next_uid;
        self.next_uid += 1;
        uid
    }

    fn chan_mut(&mut self, name: &str) -> Option<&mut ModelChannel> {
        self.channels.get_mut(&casefold_rfc1459(name))
    }

    /// Among `candidates`, the one holding its nick longest (then lowest uid).
    fn oldest(&self, candidates: impl Iterator<Item = Uid>) -> Option<Uid> {
        candidates.min_by_key(|uid| (self.users.get(uid).map_or(u64::MAX, |u| u.since), *uid))
    }

    /// The user a `nick!ident@host` prefix names, among users with that casefolded nick: those with the same
    /// ident/host first, then those whose ident/host is unknown (a user known with another ident/host is someone
    /// else); the longest holder among them. A prefix without `!` matches by nick only. `None` for a server prefix or an
    /// unknown user.
    fn resolve_prefix(&self, prefix: &str) -> Option<Uid> {
        let (nick, userhost) = match prefix.split_once('!') {
            Some((n, uh)) => (n, uh.split_once('@')),
            None => (prefix, None),
        };
        let folded = casefold_rfc1459(nick);
        let by_nick: Vec<(Uid, &ModelUser)> = self
            .users
            .iter()
            .filter(|(_, u)| casefold_rfc1459(&u.nick) == folded)
            .map(|(uid, u)| (*uid, u))
            .collect();
        let pick = |keep: &dyn Fn(&ModelUser) -> bool| {
            self.oldest(by_nick.iter().filter(|(_, u)| keep(u)).map(|(uid, _)| *uid))
        };
        let Some((ident, host)) = userhost else {
            return pick(&|_| true);
        };
        pick(&|u| u.ident.as_deref() == Some(ident) && u.host.as_deref() == Some(host))
            .or_else(|| pick(&|u| u.ident.is_none() || u.host.is_none()))
    }

    /// The member of `chan` called `nick` (longest holder on a tie).
    fn resolve_in_channel(&self, chan: &str, nick: &str) -> Option<Uid> {
        let c = self.channels.get(&casefold_rfc1459(chan))?;
        let folded = casefold_rfc1459(nick);
        self.oldest(c.members.keys().copied().filter(|uid| {
            self.users
                .get(uid)
                .is_some_and(|u| casefold_rfc1459(&u.nick) == folded)
        }))
    }

    /// Known user by nick, else a new one.
    fn user_for_nick(&mut self, nick: &str) -> Uid {
        if let Some(uid) = self.resolve_prefix(nick) {
            return uid;
        }
        let uid = self.alloc();
        self.users.insert(
            uid,
            ModelUser {
                nick: nick.to_string(),
                since: self.clock,
                ..ModelUser::default()
            },
        );
        uid
    }

    /// `false` for another user joining a channel the client is not in. `account` and `realname` are the
    /// `extended-join` parameters. The client's own JOIN to a channel it is in (IRCu's rejoin after a host change or a
    /// reveal) changes nothing but what the prefix tells.
    fn on_join(
        &mut self,
        prefix: &str,
        chan: &str,
        account: Option<&str>,
        realname: Option<&str>,
    ) -> bool {
        let (nick, userhost) = prefix.split_once('!').unwrap_or((prefix, ""));
        let key = casefold_rfc1459(chan);
        let is_self = self.resolve_prefix(prefix) == Some(SELF);
        if !is_self && !self.channels.contains_key(&key) {
            return false;
        }
        let uid = self
            .resolve_prefix(prefix)
            .unwrap_or_else(|| self.user_for_nick(nick));
        let (account_notify, away_notify) = (
            self.caps.contains(Cap::AccountNotify),
            self.caps.contains(Cap::AwayNotify),
        );
        if let Some(u) = self.users.get_mut(&uid) {
            if let Some((ident, host)) = userhost.split_once('@') {
                u.ident = Some(ident.to_string());
                u.host = Some(host.to_string());
            }
            if let (Some(account), Some(realname)) = (account, realname) {
                if account_notify {
                    u.account = Some((account != "*").then(|| account.to_string()));
                }
                u.realname = Some(realname.to_string());
            }
            // An `AWAY` follows the JOIN of an away user.
            if away_notify && uid != SELF {
                u.away = Some(None);
            }
        }
        if uid == SELF {
            self.channels.entry(key).or_insert_with(|| {
                let mut c = ModelChannel::default();
                c.members.insert(SELF, Membership::default());
                c
            });
        } else if let Some(c) = self.channels.get_mut(&key) {
            c.members.entry(uid).or_default();
        }
        true
    }

    /// `false` if `uid` is not a member of `chan`.
    fn remove_member(&mut self, chan: &str, uid: Uid) -> bool {
        let key = casefold_rfc1459(chan);
        let removed = match self.channels.get_mut(&key) {
            Some(c) if c.members.contains_key(&uid) => {
                if uid == SELF {
                    self.channels.remove(&key);
                } else {
                    c.members.remove(&uid);
                }
                true
            }
            _ => false,
        };
        self.gc();
        removed
    }

    /// Forget users in no tracked channel (a client cannot follow them).
    fn gc(&mut self) {
        let listed: BTreeSet<Uid> = self
            .channels
            .values()
            .flat_map(|c| {
                c.members
                    .keys()
                    .chain(c.names.iter().flat_map(|n| n.keys()))
            })
            .copied()
            .collect();
        self.users
            .retain(|uid, _| *uid == SELF || listed.contains(uid));
    }

    fn set_topic(&mut self, chan: &str, text: &str) -> bool {
        let Some(c) = self.chan_mut(chan) else {
            return false;
        };
        c.topic = Some(text.to_string()).filter(|t| !t.is_empty());
        true
    }

    fn on_names(&mut self, chan: &str, names: &str) -> bool {
        if !self.channels.contains_key(&casefold_rfc1459(chan)) {
            return false;
        }
        let mut entries = Vec::new();
        for name in names.split(' ').filter(|n| !n.is_empty()) {
            let full = name.trim_start_matches(['@', '+']);
            let status = &name[..name.len() - full.len()];
            let m = Membership {
                op: status.contains('@'),
                voice: status.contains('+'),
                delayed: false,
            };
            // `userhost-in-names`: `nick!ident@host`.
            let (nick, userhost) = match full.split_once('!') {
                Some((n, uh)) => (n, uh.split_once('@')),
                None => (full, None),
            };
            let uid = self.user_for_nick(nick);
            if let Some((ident, host)) = userhost
                && let Some(u) = self.users.get_mut(&uid)
            {
                u.ident = Some(ident.to_string());
                u.host = Some(host.to_string());
            }
            entries.push((uid, m));
        }
        if let Some(c) = self.chan_mut(chan) {
            c.names.get_or_insert_default().extend(entries);
        }
        true
    }

    /// Apply a channel mode string. `reset` (324) clears flags, key and limit first. `false` if the channel is unknown,
    /// a parameter is missing or a status change names a non-member (the rest of the string still applies).
    fn apply_modes(&mut self, chan: &str, modes: &str, params: &[String], reset: bool) -> bool {
        let key = casefold_rfc1459(chan);
        if !self.channels.contains_key(&key) {
            return false;
        }
        let mut complete = true;
        let mut params = params.iter();
        let mut on = true;
        let mut status: Vec<(String, char, bool)> = Vec::new();
        let Some(c) = self.channels.get_mut(&key) else {
            return false;
        };
        if reset {
            c.modes = ChannelModes::default();
            c.was_deljoins = false;
            c.tls_insecure = false;
        }
        for letter in modes.chars() {
            match letter {
                '+' => on = true,
                '-' => on = false,
                'i' => c.modes.invite_only = on,
                'm' => c.modes.moderated = on,
                'n' => c.modes.no_external = on,
                't' => c.modes.topic_ops = on,
                's' => c.modes.secret = on,
                'p' => c.modes.private = on,
                'r' => c.modes.reg_only = on,
                'D' => c.modes.del_joins = on,
                'd' => c.was_deljoins = on,
                'R' => c.modes.registered = on,
                'c' => c.modes.no_colour = on,
                'C' => c.modes.no_ctcp = on,
                'u' => c.modes.no_part_msgs = on,
                'M' => c.modes.moderate_noreg = on,
                // `+z` is `+Z` shown while some member is not on TLS: `-Z+z` and `-z+Z` switch between them.
                'Z' => {
                    c.modes.tls_only = on;
                    c.tls_insecure = false;
                }
                'z' => {
                    c.modes.tls_only = on;
                    c.tls_insecure = on;
                }
                'k' => {
                    let param = params.next();
                    c.modes.key = if on { param.cloned() } else { None };
                }
                'l' => {
                    c.modes.limit = if on {
                        params.next().and_then(|n| n.parse().ok())
                    } else {
                        None
                    };
                }
                'b' | 'e' => {
                    let Some(mask) = params.next() else {
                        complete = false;
                        continue;
                    };
                    let list = if letter == 'b' {
                        &mut c.bans
                    } else {
                        &mut c.excepts
                    };
                    let folded = casefold_rfc1459(mask);
                    if on {
                        if !list.iter().any(|m| casefold_rfc1459(m) == folded) {
                            list.insert(mask.clone());
                        }
                    } else {
                        list.retain(|m| casefold_rfc1459(m) != folded);
                    }
                }
                'o' | 'v' => match params.next() {
                    Some(nick) => status.push((nick.clone(), letter, on)),
                    None => complete = false,
                },
                _ => {}
            }
        }
        // Status changes after the borrow of the channel ends; order within one line does not matter for distinct
        // (nick, letter) pairs, and repeated pairs apply in order.
        for (nick, letter, on) in status {
            let Some(uid) = self.resolve_in_channel(chan, &nick) else {
                complete = false;
                continue;
            };
            if let Some(m) = self.chan_mut(chan).and_then(|c| c.members.get_mut(&uid)) {
                if letter == 'o' {
                    m.op = on;
                } else {
                    m.voice = on;
                }
            }
        }
        complete
    }
}

#[cfg(test)]
mod tests;
