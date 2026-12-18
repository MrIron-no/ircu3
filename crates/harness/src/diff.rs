//! Structural diff of node states, for failure messages.
//!
//! [`diff`] compares an expected (left) and an actual (right) `State` and returns one line per
//! difference, e.g. `users[<sid>].nick: "alice" != "Guest-1a2b3c4d"`, `nicks: missing "bob"`,
//! `rules_version: 1 != 2`. "missing" means present on the left only, "unexpected" on the right
//! only. Equal states give no lines.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{Debug, Display};

use ircu3_core::state::{State, User};

/// Every difference between `left` (expected) and `right` (actual), one line each.
pub fn diff(left: &State, right: &State) -> Vec<String> {
    let mut out = Vec::new();
    if left.rules_version != right.rules_version {
        out.push(format!(
            "rules_version: {} != {}",
            left.rules_version, right.rules_version
        ));
    }
    users(&left.users, &right.users, &mut out);
    map("nicks", &left.nicks, &right.nicks, &mut out);
    set("probes", &left.probes, &right.probes, &mut out);
    map("excluded", &left.excluded, &right.excluded, &mut out);
    map("restarted", &left.restarted, &right.restarted, &mut out);
    map("channels", &left.channels, &right.channels, &mut out);
    out
}

/// At most `limit` lines of [`diff`], with a count of the rest; "(no difference)" when equal.
pub fn summary(left: &State, right: &State, limit: usize) -> String {
    let lines = diff(left, right);
    if lines.is_empty() {
        return "(no difference)".into();
    }
    let mut text: Vec<String> = lines.iter().take(limit).cloned().collect();
    if lines.len() > limit {
        text.push(format!("... and {} more", lines.len() - limit));
    }
    text.join("\n")
}

fn users<K: Ord + Display>(
    left: &BTreeMap<K, User>,
    right: &BTreeMap<K, User>,
    out: &mut Vec<String>,
) {
    for (k, l) in left {
        let Some(r) = right.get(k) else {
            out.push(format!("users: missing {k}"));
            continue;
        };
        let mut field = |name: &str, a: &dyn Debug, b: &dyn Debug| {
            let (a, b) = (format!("{a:?}"), format!("{b:?}"));
            if a != b {
                out.push(format!("users[{k}].{name}: {a} != {b}"));
            }
        };
        field("nick", &l.nick, &r.nick);
        field("ident", &l.ident, &r.ident);
        field("host", &l.host, &r.host);
        field("owner", &l.owner, &r.owner);
        field("generation", &l.generation, &r.generation);
        field("realname", &l.realname, &r.realname);
        field("account", &l.account, &r.account);
        field("away", &l.away, &r.away);
        field("channels", &l.channels, &r.channels);
    }
    for k in right.keys().filter(|k| !left.contains_key(*k)) {
        out.push(format!("users: unexpected {k}"));
    }
}

fn map<K: Ord + Debug, V: PartialEq + Debug>(
    name: &str,
    left: &BTreeMap<K, V>,
    right: &BTreeMap<K, V>,
    out: &mut Vec<String>,
) {
    for (k, l) in left {
        match right.get(k) {
            None => out.push(format!("{name}: missing {k:?}")),
            Some(r) if r != l => out.push(format!("{name}[{k:?}]: {l:?} != {r:?}")),
            Some(_) => {}
        }
    }
    for k in right.keys().filter(|k| !left.contains_key(*k)) {
        out.push(format!("{name}: unexpected {k:?}"));
    }
}

fn set<K: Ord + Debug>(name: &str, left: &BTreeSet<K>, right: &BTreeSet<K>, out: &mut Vec<String>) {
    for k in left.difference(right) {
        out.push(format!("{name}: missing {k:?}"));
    }
    for k in right.difference(left) {
        out.push(format!("{name}: unexpected {k:?}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ircu3_core::ids::{Generation, Incarnation, OriginId, ServerId, SessionId};

    fn origin() -> OriginId {
        OriginId {
            server: ServerId(1),
            incarnation: Incarnation(1),
        }
    }

    fn user(nick: &str) -> User {
        User {
            nick: nick.into(),
            ident: "a".into(),
            host: "h".into(),
            owner: origin(),
            generation: Generation(0),
            realname: String::new(),
            account: None,
            away: None,
            channels: BTreeSet::new(),
            invisible: false,
            nick_ts: ircu3_core::hlc::Stamp::ZERO,
            hydra: None,
            ip: String::new(),
            umodes: Default::default(),
            oper: None,
            silence: Vec::new(),
            resume: None,
            bot: false,
            account_meta: Default::default(),
            connected_ms: 0,
        }
    }

    #[test]
    fn diff_empty_for_equal_states() {
        let mut s = State::new();
        s.users.insert(SessionId(1), user("alice"));
        s.nicks.insert("alice".into(), SessionId(1));
        assert!(diff(&s, &s.clone()).is_empty());
        assert_eq!(summary(&s, &s, 5), "(no difference)");
    }

    #[test]
    fn diff_reports_nick_difference() {
        let sid = SessionId(1);
        let mut a = State::new();
        a.users.insert(sid, user("alice"));
        a.nicks.insert("alice".into(), sid);
        a.nicks.insert("bob".into(), SessionId(2));
        let mut b = State::new();
        b.users.insert(sid, user("Guest-1a2b3c4d"));
        b.nicks.insert("guest-1a2b3c4d".into(), sid);
        b.rules_version = a.rules_version + 1;
        let lines = diff(&a, &b);
        assert!(
            lines.contains(&format!(
                "users[{sid}].nick: \"alice\" != \"Guest-1a2b3c4d\""
            )),
            "{lines:?}"
        );
        assert!(
            lines.contains(&"nicks: missing \"bob\"".to_string()),
            "{lines:?}"
        );
        assert!(
            lines.contains(&"nicks: unexpected \"guest-1a2b3c4d\"".to_string()),
            "{lines:?}"
        );
        assert!(
            lines.contains(&format!(
                "rules_version: {} != {}",
                a.rules_version, b.rules_version
            )),
            "{lines:?}"
        );
    }

    #[test]
    fn diff_reports_missing_users_and_probes_and_summary_truncates() {
        let mut a = State::new();
        a.users.insert(SessionId(1), user("alice"));
        a.probes.insert((origin(), 7));
        let mut b = State::new();
        b.users.insert(SessionId(2), user("bob"));
        let lines = diff(&a, &b);
        assert!(lines.contains(&format!("users: missing {}", SessionId(1))));
        assert!(lines.contains(&format!("users: unexpected {}", SessionId(2))));
        assert!(lines.iter().any(|l| l.starts_with("probes: missing")));
        let s = summary(&a, &b, 1);
        assert!(s.ends_with("... and 2 more"), "{s}");
    }
}
