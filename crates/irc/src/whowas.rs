//! WHOWAS history (IRCu's `whowas.c`): the last [`NICKNAMEHISTORYLENGTH`] nicks that were given up, newest first.
//!
//! IRCu records a user in `add_history` when it changes its nick and when it leaves the network (quit, kill, or a
//! netsplit's exits). ircu3 has no exit path to hook: the history is filled from the merged state. After each state
//! or visibility change the server calls [`Whowas::observe`] with the users its clients can see now
//! ([`crate::server::Server::is_visible`]), and the ring records, against the users seen last time:
//!
//! - a user whose nick changed: the old nick, with the user's details as they were;
//! - a user no longer seen (quit, killed, or on a server that is no longer visible: a split quit): its last details.
//!
//! The ring is node-local (decision the WHOWAS ring): each server keeps what it saw. It is part of the serialized
//! [`crate::server::Server`] (handover), with the users last seen.
//!
//! Hidden hosts (IRCu `add_history`, `whowas.c` 275-276): an entry keeps the host others saw (`hostname`: the hidden
//! host for `+x` with an account) and, for such a hidden user only, the real host (`realhost`), which WHOWAS shows to
//! operators alone (`338`). A ring from an older build kept the real host as `hostname`: it is dropped
//! ([`Whowas::hidden_hosts`]).

use std::borrow::Cow;

use std::collections::{BTreeMap, VecDeque};

use ircu3_core::ids::{ServerId, SessionId};
use ircu3_core::rules::casefold_rfc1459;
use serde::{Deserialize, Serialize};

/// IRCu's `NICKNAMEHISTORYLENGTH` default: entries kept.
pub const NICKNAMEHISTORYLENGTH: usize = 800;

/// One given-up nick (IRCu's `struct Whowas`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhowasEntry {
    pub name: String,
    pub username: String,
    /// The host others saw (the hidden host of a hidden user).
    pub hostname: String,
    /// The real host of a user whose host was hidden (IRCu's `realhost`), else `None`.
    #[serde(default)]
    pub realhost: Option<String>,
    /// The client-facing name of the user's server when the entry was made.
    pub servername: String,
    pub realname: String,
    pub away: Option<String>,
    /// When the nick was given up, in Unix seconds (IRCu's `logoff`).
    pub logoff: i64,
    /// The user that gave the nick up by changing it, still online under another nick (IRCu's `online`); `None`
    /// for a user that left.
    #[serde(default)]
    pub online: Option<SessionId>,
}

/// A user as the history needs it, borrowed from the state.
#[derive(Debug, Clone)]
pub struct UserNow<'a> {
    pub nick: &'a str,
    pub ident: &'a str,
    /// The displayed host (`rules::displayed_host`).
    pub host: Cow<'a, str>,
    /// The real host when it is hidden (`HasHiddenHost`), else `None`.
    pub real_host: Option<&'a str>,
    pub server: ServerId,
    pub realname: &'a str,
    pub away: Option<&'a str>,
}

/// A user as last observed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Seen {
    nick: String,
    ident: String,
    host: String,
    #[serde(default)]
    real_host: Option<String>,
    server: ServerId,
    realname: String,
    away: Option<String>,
    /// The [`Whowas::round`] that last saw the user.
    round: u64,
}

impl Seen {
    fn new(u: &UserNow, round: u64) -> Seen {
        Seen {
            nick: u.nick.to_string(),
            ident: u.ident.to_string(),
            host: u.host.to_string(),
            real_host: u.real_host.map(str::to_string),
            server: u.server,
            realname: u.realname.to_string(),
            away: u.away.map(str::to_string),
            round,
        }
    }

    /// Take `u`'s details, allocating only for what changed.
    fn refresh(&mut self, u: &UserNow, round: u64) {
        fn set(slot: &mut String, v: &str) {
            if slot != v {
                *slot = v.to_string();
            }
        }
        set(&mut self.nick, u.nick);
        set(&mut self.ident, u.ident);
        set(&mut self.host, &u.host);
        if self.real_host.as_deref() != u.real_host {
            self.real_host = u.real_host.map(str::to_string);
        }
        set(&mut self.realname, u.realname);
        if self.away.as_deref() != u.away {
            self.away = u.away.map(str::to_string);
        }
        self.server = u.server;
        self.round = round;
    }

    fn entry(&self, logoff: i64, servername: String, online: Option<SessionId>) -> WhowasEntry {
        WhowasEntry {
            name: self.nick.clone(),
            username: self.ident.clone(),
            hostname: self.host.clone(),
            realhost: self.real_host.clone(),
            servername,
            realname: self.realname.clone(),
            away: self.away.clone(),
            logoff,
            online,
        }
    }
}

/// The history ring and the users seen at the last [`Whowas::observe`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Whowas {
    /// Newest first.
    entries: VecDeque<WhowasEntry>,
    seen: BTreeMap<SessionId, Seen>,
    round: u64,
    capacity: usize,
    /// The entries and seen users keep the displayed host apart from the real one. `false` for a ring decoded from an
    /// older build, whose `hostname` was the real host even for a hidden user: [`Whowas::observe`] drops its entries
    /// and seen users, and [`Whowas::lookup`] finds none until then, so no real host is ever shown from it.
    #[serde(default)]
    hidden_hosts: bool,
}

impl Default for Whowas {
    fn default() -> Whowas {
        Whowas::new(NICKNAMEHISTORYLENGTH)
    }
}

impl Whowas {
    pub fn new(capacity: usize) -> Whowas {
        Whowas {
            entries: VecDeque::new(),
            seen: BTreeMap::new(),
            round: 0,
            capacity,
            hidden_hosts: true,
        }
    }

    /// Record `entry` as the newest (IRCu's `add_history`), dropping the oldest past the capacity.
    pub fn add(&mut self, entry: WhowasEntry) {
        if self.capacity == 0 {
            return;
        }
        while self.entries.len() >= self.capacity {
            self.entries.pop_back();
        }
        self.entries.push_front(entry);
    }

    /// Compare the users seen now with those seen last time (see the module docs). `now` is the Unix time in
    /// seconds; `server_name` names a user's server in the entries made.
    pub fn observe<'a>(
        &mut self,
        now: i64,
        users: impl Iterator<Item = (SessionId, UserNow<'a>)>,
        server_name: impl Fn(ServerId) -> String,
    ) {
        if !self.hidden_hosts {
            self.entries.clear();
            self.seen.clear();
            self.hidden_hosts = true;
        }
        self.round = self.round.wrapping_add(1);
        let round = self.round;
        let mut made = Vec::new();
        for (id, u) in users {
            match self.seen.get_mut(&id) {
                Some(s) => {
                    if s.nick != u.nick {
                        made.push(s.entry(now, server_name(s.server), Some(id)));
                    }
                    s.refresh(&u, round);
                }
                None => {
                    self.seen.insert(id, Seen::new(&u, round));
                }
            }
        }
        self.seen.retain(|_, s| {
            if s.round == round {
                return true;
            }
            made.push(s.entry(now, server_name(s.server), None));
            false
        });
        for e in made {
            self.add(e);
        }
    }

    /// The entries for `nick` (compared casefolded, as IRCu's `ircd_strcmp`), newest first.
    pub fn lookup<'s>(&'s self, nick: &str) -> impl Iterator<Item = &'s WhowasEntry> + 's {
        let folded = casefold_rfc1459(nick);
        let usable = self.hidden_hosts;
        self.entries
            .iter()
            .filter(move |e| usable && casefold_rfc1459(&e.name) == folded)
    }

    /// IRCu's `get_history`: the user that gave `nick` up less than `limit` seconds before `now` by a nick change,
    /// from the newest entry for `nick` (a quit's names nobody). `find_chasing` follows it for MODE and KICK.
    pub fn chase(&self, nick: &str, now: i64, limit: i64) -> Option<SessionId> {
        self.lookup(nick)
            .find(|e| e.logoff > now - limit)
            .and_then(|e| e.online)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(nick: &str) -> UserNow<'_> {
        UserNow {
            nick,
            ident: "~u",
            host: Cow::Borrowed("h.example"),
            real_host: None,
            server: ServerId(2),
            realname: "Real",
            away: None,
        }
    }

    fn name(id: ServerId) -> String {
        format!("hub{}.testnet", id.0)
    }

    fn entry(nick: &str, logoff: i64) -> WhowasEntry {
        WhowasEntry {
            name: nick.into(),
            username: "~u".into(),
            hostname: "h.example".into(),
            realhost: None,
            servername: "hub2.testnet".into(),
            realname: "Real".into(),
            away: None,
            logoff,
            online: None,
        }
    }

    #[test]
    fn first_observation_records_nothing() {
        let mut w = Whowas::default();
        w.observe(10, [(SessionId(1), user("alice"))].into_iter(), name);
        assert!(w.is_empty());
    }

    #[test]
    fn nick_change_records_the_old_nick() {
        let mut w = Whowas::default();
        w.observe(10, [(SessionId(1), user("alice"))].into_iter(), name);
        let mut away = user("alice2");
        away.away = Some("gone");
        w.observe(20, [(SessionId(1), away)].into_iter(), name);
        assert_eq!(
            w.lookup("ALICE").cloned().collect::<Vec<_>>(),
            vec![WhowasEntry {
                online: Some(SessionId(1)),
                ..entry("alice", 20)
            }]
        );
        assert_eq!(w.lookup("alice2").count(), 0);
        // The details as they were at the change; the away message is the new one only from now on.
        w.observe(30, std::iter::empty(), name);
        let gone: Vec<_> = w.lookup("alice2").cloned().collect();
        assert_eq!(
            gone,
            vec![WhowasEntry {
                away: Some("gone".into()),
                ..entry("alice2", 30)
            }]
        );
    }

    #[test]
    fn users_no_longer_seen_are_recorded_newest_first() {
        let mut w = Whowas::default();
        w.observe(10, [(SessionId(1), user("bob"))].into_iter(), name);
        w.observe(11, std::iter::empty(), name);
        w.observe(12, [(SessionId(2), user("bob"))].into_iter(), name);
        w.observe(13, std::iter::empty(), name);
        let logoffs: Vec<i64> = w.lookup("bob").map(|e| e.logoff).collect();
        assert_eq!(logoffs, vec![13, 11]);
    }

    #[test]
    fn ring_keeps_the_newest_capacity_entries() {
        let mut w = Whowas::new(3);
        for i in 0..5 {
            w.add(entry(&format!("n{i}"), i));
        }
        assert_eq!(w.len(), 3);
        assert_eq!(w.lookup("n0").count(), 0);
        assert_eq!(w.lookup("n4").count(), 1);
        assert_eq!(Whowas::default().capacity, NICKNAMEHISTORYLENGTH);
    }

    /// A hidden user's entry keeps the displayed host and the real one apart (IRCu's `hostname` and `realhost`).
    #[test]
    fn hidden_users_keep_the_real_host_apart() {
        let mut w = Whowas::default();
        let hidden = UserNow {
            host: Cow::Owned("Acct.users.undernet.org".into()),
            real_host: Some("h.example"),
            ..user("hid")
        };
        w.observe(10, [(SessionId(1), hidden)].into_iter(), name);
        w.observe(11, std::iter::empty(), name);
        let e = w.lookup("hid").next().expect("entry");
        assert_eq!(e.hostname, "Acct.users.undernet.org");
        assert_eq!(e.realhost.as_deref(), Some("h.example"));
    }

    /// A ring from a build that kept the real host as `hostname` (no `hidden_hosts`, `realhost` or `real_host`
    /// fields) still decodes, but shows nothing and records nothing from what it had: a hidden user's real host in it
    /// cannot be told apart.
    #[test]
    fn a_ring_from_an_older_build_is_dropped() {
        // The shape of the older build's ring.
        #[derive(Serialize)]
        struct OldEntry {
            name: String,
            username: String,
            hostname: String,
            servername: String,
            realname: String,
            away: Option<String>,
            logoff: i64,
        }
        #[derive(Serialize)]
        struct OldSeen {
            nick: String,
            ident: String,
            host: String,
            server: ServerId,
            realname: String,
            away: Option<String>,
            round: u64,
        }
        #[derive(Serialize)]
        struct OldWhowas {
            entries: VecDeque<OldEntry>,
            seen: BTreeMap<SessionId, OldSeen>,
            round: u64,
            capacity: usize,
        }
        let old = OldWhowas {
            entries: [OldEntry {
                name: "dave".into(),
                username: "~u".into(),
                hostname: "real.example".into(),
                servername: "hub2.testnet".into(),
                realname: "Real".into(),
                away: None,
                logoff: 5,
            }]
            .into(),
            seen: [(
                SessionId(1),
                OldSeen {
                    nick: "carl".into(),
                    ident: "~u".into(),
                    host: "real.example".into(),
                    server: ServerId(2),
                    realname: "Real".into(),
                    away: None,
                    round: 1,
                },
            )]
            .into(),
            round: 1,
            capacity: NICKNAMEHISTORYLENGTH,
        };
        let blob = crate::handover::encode(&old).expect("encode");
        let mut old: Whowas = crate::handover::decode(&blob).expect("decode");
        assert_eq!(old.len(), 1);
        assert_eq!(old.lookup("dave").count(), 0, "not shown");
        old.observe(20, std::iter::empty(), name);
        assert!(
            old.is_empty(),
            "carl's quit is not recorded from the old ring"
        );
        old.observe(30, [(SessionId(2), user("erin"))].into_iter(), name);
        old.observe(40, std::iter::empty(), name);
        assert_eq!(old.lookup("erin").count(), 1, "recording goes on");
    }

    /// IRCu's `get_history`: the newest entry for a nick given up less than `KILLCHASETIMELIMIT` seconds ago names the
    /// user that still holds it under another nick; a quit's entry names nobody.
    #[test]
    fn chase_follows_a_recent_nick_change() {
        let mut w = Whowas::default();
        w.observe(10, [(SessionId(1), user("alice"))].into_iter(), name);
        w.observe(20, [(SessionId(1), user("alicia"))].into_iter(), name);
        assert_eq!(w.chase("ALICE", 49, 30), Some(SessionId(1)));
        assert_eq!(w.chase("alice", 50, 30), None, "30 seconds on");
        assert_eq!(w.chase("alicia", 21, 30), None, "not given up");
        w.observe(30, [(SessionId(2), user("alice"))].into_iter(), name);
        w.observe(31, std::iter::empty(), name);
        assert_eq!(w.chase("alice", 32, 30), None, "the newest entry is a quit");
    }

    #[test]
    fn serde_roundtrip_keeps_entries_and_seen_users() {
        let mut w = Whowas::default();
        w.observe(10, [(SessionId(1), user("carl"))].into_iter(), name);
        w.add(entry("dave", 5));
        let json = serde_json::to_string(&w).expect("json");
        let mut back: Whowas = serde_json::from_str(&json).expect("parse");
        assert_eq!(back, w);
        back.observe(20, std::iter::empty(), name);
        assert_eq!(back.lookup("carl").count(), 1, "seen users survive");
    }
}
