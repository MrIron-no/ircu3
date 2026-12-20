//! Field-by-field difference of two network configs, with warnings about the changes that cost something: what
//! `ircd network diff` prints, and what an admin should read before signing a config.
//!
//! Entries are matched by key, not by position: members by id, links as unordered pairs, operator classes by name,
//! registration checks by name, service grants by member, nick jupes as a set. A list whose items are the same but
//! whose order differs is reported once as a change of the whole list (the order is signed, and for registration
//! checks it is the order they run in). Paths name entries by member, class, check or link name, e.g.
//! `members[leaf1].address`, `links[hub1~leaf2]`, `oper_classes[admin].privs`. Values are the JSON forms of the admin
//! API, except operator class privileges and scopes, which are given by name.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::encoding::hex32;
use crate::netconfig::{NetConfig, NetMember, NetRole};
use crate::oper::{OperClass, OperScope};
use serde::Serialize;
use serde_json::{Value, json};

/// What changed from one config to another, and what of it deserves a warning.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ConfigDiff {
    pub changes: Vec<Change>,
    pub warnings: Vec<Warning>,
}

impl ConfigDiff {
    pub fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }

    /// The changes other than the version, which every new config changes: what an operator notice counts.
    pub fn content_changes(&self) -> usize {
        self.changes.iter().filter(|c| c.path != "version").count()
    }

    /// The [`Level::Danger`] warnings, in the order found.
    pub fn dangers(&self) -> impl Iterator<Item = &Warning> {
        self.warnings.iter().filter(|w| w.level == Level::Danger)
    }
}

/// One changed field or entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Change {
    /// Where, e.g. `members[leaf1].address`.
    pub path: String,
    pub kind: ChangeKind,
    /// The value in the base config; `None` for an addition.
    pub before: Option<Value>,
    /// The value in the new config; `None` for a removal.
    pub after: Option<Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ChangeKind {
    Added,
    Removed,
    Changed,
}

/// A change worth a second look before signing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Warning {
    pub level: Level,
    pub message: String,
    /// The change in a few words, for one-line operator notices, e.g. `member leaf3.testnet removed` (members by
    /// their client-facing names). Not part of the admin API's JSON.
    #[serde(skip)]
    pub summary: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    /// Disruptive or hard to undo: users are dropped, the network refuses the config, or the admin key moves.
    Danger,
    /// Changes how the network links or behaves; fine when intended.
    Caution,
}

/// The difference from `base` to `new`.
pub fn diff(base: &NetConfig, new: &NetConfig) -> ConfigDiff {
    let mut d = Differ::default();
    d.scalar("version", json!(base.version), json!(new.version));
    if base.name != new.name {
        d.scalar("name", json!(base.name), json!(new.name));
        d.warn(
            Level::Danger,
            "network name changed".into(),
            format!(
                "the network name changes from {:?} to {:?}: every member refuses a config of another network",
                base.name, new.name
            ),
        );
    }
    if base.admin_key != new.admin_key {
        d.scalar(
            "admin_key",
            json!(hex32(&base.admin_key)),
            json!(hex32(&new.admin_key)),
        );
        d.warn(
            Level::Danger,
            "admin_key changed".into(),
            format!(
                "admin_key changes: the next config must be signed by key {}, not by the key that signs this one",
                hex32(&new.admin_key)
            ),
        );
    }
    d.members(base, new);
    d.links(base, new);
    d.features(base, new);
    d.object("limits", value(&base.limits), value(&new.limits));
    d.object("quorum", value(&base.quorum), value(&new.quorum));
    d.object("settings", value(&base.settings), value(&new.settings));
    d.nick_jupes(base, new);
    d.oper_classes(base, new);
    d.p10(base, new);
    d.keyed(
        "registration_checks",
        &base.registration_checks,
        &new.registration_checks,
        |c| c.name.clone(),
    );
    d.optional("sline", base.sline.as_ref(), new.sline.as_ref());
    d.keyed("services", &base.services, &new.services, |g| {
        g.member.clone()
    });
    d.out
}

/// The diff as text, one line per change (`+` added, `-` removed, `~` changed) and per warning; "no changes" when
/// there are none.
pub fn render(diff: &ConfigDiff) -> String {
    let compact = |v: &Option<Value>| v.as_ref().map_or_else(String::new, Value::to_string);
    let mut out = String::new();
    for c in &diff.changes {
        let _ = match c.kind {
            ChangeKind::Added => writeln!(out, "+ {}: {}", c.path, compact(&c.after)),
            ChangeKind::Removed => writeln!(out, "- {}: {}", c.path, compact(&c.before)),
            ChangeKind::Changed => writeln!(
                out,
                "~ {}: {} -> {}",
                c.path,
                compact(&c.before),
                compact(&c.after)
            ),
        };
    }
    if diff.changes.is_empty() {
        out.push_str("no changes\n");
    }
    for w in &diff.warnings {
        let level = match w.level {
            Level::Danger => "DANGER",
            Level::Caution => "caution",
        };
        let _ = writeln!(out, "{level}: {}", w.message);
    }
    out
}

fn value<T: Serialize>(v: &T) -> Value {
    serde_json::to_value(v).unwrap_or(Value::Null)
}

#[derive(Default)]
struct Differ {
    out: ConfigDiff,
}

impl Differ {
    fn push(
        &mut self,
        path: String,
        kind: ChangeKind,
        before: Option<Value>,
        after: Option<Value>,
    ) {
        self.out.changes.push(Change {
            path,
            kind,
            before,
            after,
        });
    }

    fn warn(&mut self, level: Level, summary: String, message: String) {
        self.out.warnings.push(Warning {
            level,
            message,
            summary,
        });
    }

    fn scalar(&mut self, path: &str, before: Value, after: Value) {
        if before != after {
            self.push(path.into(), ChangeKind::Changed, Some(before), Some(after));
        }
    }

    /// Field by field when both are JSON objects (a field missing on one side is added or removed), else as one
    /// value.
    fn object(&mut self, path: &str, before: Value, after: Value) {
        let (Value::Object(b), Value::Object(a)) = (&before, &after) else {
            self.scalar(path, before, after);
            return;
        };
        let keys: BTreeSet<&String> = b.keys().chain(a.keys()).collect();
        for key in keys {
            let field = format!("{path}.{key}");
            match (b.get(key), a.get(key)) {
                (Some(x), Some(y)) if x != y => {
                    self.push(field, ChangeKind::Changed, Some(x.clone()), Some(y.clone()));
                }
                (Some(x), None) => self.push(field, ChangeKind::Removed, Some(x.clone()), None),
                (None, Some(y)) => self.push(field, ChangeKind::Added, None, Some(y.clone())),
                _ => {}
            }
        }
    }

    /// An optional table: added, removed, or changed field by field.
    fn optional<T: Serialize>(&mut self, path: &str, before: Option<&T>, after: Option<&T>) {
        match (before, after) {
            (None, None) => {}
            (Some(b), None) => self.push(path.into(), ChangeKind::Removed, Some(value(b)), None),
            (None, Some(a)) => self.push(path.into(), ChangeKind::Added, None, Some(value(a))),
            (Some(b), Some(a)) => self.object(path, value(b), value(a)),
        }
    }

    /// Entries matched by `key`: added, removed, changed field by field, and the order when only it differs.
    fn keyed<T: Serialize>(
        &mut self,
        path: &str,
        before: &[T],
        after: &[T],
        key: impl Fn(&T) -> String,
    ) {
        let b: BTreeMap<String, Value> = before.iter().map(|x| (key(x), value(x))).collect();
        let a: BTreeMap<String, Value> = after.iter().map(|x| (key(x), value(x))).collect();
        self.matched(path, &b, &a);
        let order = |list: &[T]| list.iter().map(&key).collect::<Vec<String>>();
        let (ob, oa) = (order(before), order(after));
        let same_set = ob.iter().collect::<BTreeSet<_>>() == oa.iter().collect::<BTreeSet<_>>();
        if same_set && ob != oa {
            self.push(
                format!("{path} (order)"),
                ChangeKind::Changed,
                Some(json!(ob)),
                Some(json!(oa)),
            );
        }
    }

    fn matched(&mut self, path: &str, b: &BTreeMap<String, Value>, a: &BTreeMap<String, Value>) {
        let keys: BTreeSet<&String> = b.keys().chain(a.keys()).collect();
        for k in keys {
            let entry = format!("{path}[{k}]");
            match (b.get(k), a.get(k)) {
                (Some(x), Some(y)) => self.object(&entry, x.clone(), y.clone()),
                (Some(x), None) => self.push(entry, ChangeKind::Removed, Some(x.clone()), None),
                (None, Some(y)) => self.push(entry, ChangeKind::Added, None, Some(y.clone())),
                (None, None) => {}
            }
        }
    }

    fn members(&mut self, base: &NetConfig, new: &NetConfig) {
        let name = |m: &NetMember| m.name.clone();
        for b in &base.members {
            let path = format!("members[{}]", b.name);
            let Some(a) = new.member(b.id) else {
                self.push(path, ChangeKind::Removed, Some(value(b)), None);
                self.warn(
                    Level::Danger,
                    format!("member {} removed", shown(base, &b.name)),
                    format!(
                        "member {} (id {}) is removed: its users are dropped and the server is excluded from the \
                         network",
                        b.name, b.id.0
                    ),
                );
                continue;
            };
            self.object(&path, value(b), value(a));
            if b.cert_sha256 != a.cert_sha256 || b.key_sha256 != a.key_sha256 {
                self.warn(
                    Level::Caution,
                    format!("member {} re-pinned", shown(new, &a.name)),
                    format!(
                        "member {} is re-pinned: it links only with a certificate matching the new pins",
                        name(a)
                    ),
                );
            }
            if b.role != a.role {
                self.warn(
                    Level::Caution,
                    format!(
                        "member {} role {} -> {}",
                        shown(new, &a.name),
                        role(b.role),
                        role(a.role)
                    ),
                    format!(
                        "member {} changes role from {} to {}: it must run the program of its new role",
                        name(a),
                        role(b.role),
                        role(a.role)
                    ),
                );
            }
        }
        for a in &new.members {
            if base.member(a.id).is_none() {
                self.push(
                    format!("members[{}]", a.name),
                    ChangeKind::Added,
                    None,
                    Some(value(a)),
                );
            }
        }
        if base.total_votes() != new.total_votes() {
            self.warn(
                Level::Caution,
                format!(
                    "vote total {} -> {}",
                    base.total_votes(),
                    new.total_votes()
                ),
                format!(
                    "the vote total changes from {} to {}: check that the servers that link now still hold more \
                     than half of the votes",
                    base.total_votes(),
                    new.total_votes()
                ),
            );
        }
    }

    fn links(&mut self, base: &NetConfig, new: &NetConfig) {
        let pairs = |c: &NetConfig| -> Vec<String> {
            c.links
                .iter()
                .map(|l| {
                    let (x, y) = if l.a <= l.b {
                        (&l.a, &l.b)
                    } else {
                        (&l.b, &l.a)
                    };
                    format!("{x}~{y}")
                })
                .collect()
        };
        let (b, a) = (pairs(base), pairs(new));
        let (sb, sa): (BTreeSet<&String>, BTreeSet<&String>) =
            (b.iter().collect(), a.iter().collect());
        for gone in sb.difference(&sa) {
            self.push(
                format!("links[{gone}]"),
                ChangeKind::Removed,
                Some(json!(gone)),
                None,
            );
            self.warn(
                Level::Caution,
                format!("link {gone} removed"),
                format!("link {gone} is removed: those two servers no longer link directly"),
            );
        }
        for added in sa.difference(&sb) {
            self.push(
                format!("links[{added}]"),
                ChangeKind::Added,
                None,
                Some(json!(added)),
            );
        }
        let written = |c: &NetConfig| value(&c.links);
        if sb == sa && written(base) != written(new) {
            self.push(
                "links (order)".into(),
                ChangeKind::Changed,
                Some(written(base)),
                Some(written(new)),
            );
        }
    }

    fn features(&mut self, base: &NetConfig, new: &NetConfig) {
        let (Value::Object(b), Value::Object(a)) = (value(&base.features), value(&new.features))
        else {
            return;
        };
        for (name, before) in &b {
            let after = a.get(name).cloned().unwrap_or(Value::Bool(false));
            if *before == after {
                continue;
            }
            self.push(
                format!("features.{name}"),
                ChangeKind::Changed,
                Some(before.clone()),
                Some(after.clone()),
            );
            if after == Value::Bool(true) {
                self.warn(
                    Level::Caution,
                    format!("feature {name} on"),
                    format!(
                        "feature {name} is switched on: a server whose build does not know it cannot read this \
                         config; upgrade every server first"
                    ),
                );
            } else {
                self.warn(
                    Level::Caution,
                    format!("feature {name} off"),
                    format!("feature {name} is switched off"),
                );
            }
        }
    }

    fn nick_jupes(&mut self, base: &NetConfig, new: &NetConfig) {
        let (b, a): (BTreeSet<&String>, BTreeSet<&String>) = (
            base.nick_jupes.iter().collect(),
            new.nick_jupes.iter().collect(),
        );
        for gone in b.difference(&a) {
            self.push(
                format!("nick_jupes[{gone}]"),
                ChangeKind::Removed,
                Some(json!(gone)),
                None,
            );
        }
        for added in a.difference(&b) {
            self.push(
                format!("nick_jupes[{added}]"),
                ChangeKind::Added,
                None,
                Some(json!(added)),
            );
        }
        if a == b && base.nick_jupes != new.nick_jupes {
            self.push(
                "nick_jupes (order)".into(),
                ChangeKind::Changed,
                Some(json!(base.nick_jupes)),
                Some(json!(new.nick_jupes)),
            );
        }
    }

    fn oper_classes(&mut self, base: &NetConfig, new: &NetConfig) {
        let view = |c: &NetConfig| -> BTreeMap<String, Value> {
            c.oper_classes
                .iter()
                .map(|class| (class.name.clone(), class_view(c, class)))
                .collect()
        };
        self.matched("oper_classes", &view(base), &view(new));
    }

    fn p10(&mut self, base: &NetConfig, new: &NetConfig) {
        self.optional("p10", base.p10.as_deref(), new.p10.as_deref());
        match (base.p10.as_deref(), new.p10.as_deref()) {
            (Some(_), None) => self.warn(
                Level::Danger,
                "P10 border removed".into(),
                "the P10 border is removed: the link to the P10 network closes and its users and channels \
                 leave the mesh"
                    .into(),
            ),
            (Some(b), Some(a)) if b.gateway != a.gateway => self.warn(
                Level::Caution,
                format!("P10 gateway {} -> {}", b.gateway, a.gateway),
                format!(
                    "the P10 gateway moves from {} to {}: the P10 link is closed and made again from the new \
                     gateway",
                    b.gateway, a.gateway
                ),
            ),
            _ => {}
        }
    }
}

/// An operator class with privileges and scope by name.
fn class_view(config: &NetConfig, class: &OperClass) -> Value {
    let privs: Vec<String> = class
        .privs
        .iter()
        .map(|p| p.name().to_ascii_lowercase())
        .collect();
    let scope = match &class.scope {
        OperScope::Network => json!("network"),
        OperScope::Servers(ids) => json!(
            ids.iter()
                .map(|&id| config
                    .member(id)
                    .map_or_else(|| format!("#{}", id.0), |m| m.name.clone()))
                .collect::<Vec<_>>()
        ),
    };
    json!({ "privs": privs, "scope": scope })
}

/// A member's client-facing name in `config`'s network.
fn shown(config: &NetConfig, member: &str) -> String {
    crate::netconfig::client_server_name(member, &config.name)
}

fn role(r: NetRole) -> &'static str {
    match r {
        NetRole::Hub => "hub",
        NetRole::Leaf => "leaf",
        NetRole::Service => "service",
        NetRole::Gateway => "gateway",
    }
}

#[cfg(test)]
mod tests {
    use crate::ids::ServerId;
    use crate::netconfig::{NetLink, NetQuorum};
    use crate::privs::Priv;

    use super::*;

    /// hub1, hub2 and leaf3 (on hub1), version 1.
    fn base() -> NetConfig {
        let member = |id: u32, name: &str, role: NetRole, votes: u16| NetMember {
            id: ServerId(id),
            name: name.into(),
            role,
            votes,
            address: Some(format!("{name}:7000")),
            cert_sha256: vec![format!("{id}").repeat(64)],
            key_sha256: Vec::new(),
            client_address: None,
        };
        let link = |a: &str, b: &str| NetLink {
            a: a.into(),
            b: b.into(),
        };
        NetConfig {
            version: 1,
            name: "testnet".into(),
            admin_key: [1; 32],
            members: vec![
                member(1, "hub1", NetRole::Hub, 1),
                member(2, "hub2", NetRole::Hub, 1),
                member(3, "leaf3", NetRole::Leaf, 0),
            ],
            links: vec![link("hub1", "hub2"), link("hub1", "leaf3")],
            features: Default::default(),
            limits: Default::default(),
            quorum: NetQuorum::default(),
            settings: Default::default(),
            nick_jupes: vec!["X".into(), "W".into()],
            oper_classes: crate::oper::default_oper_classes(),
            p10: None,
            registration_checks: Vec::new(),
            sline: None,
            services: Vec::new(),
        }
    }

    fn paths(d: &ConfigDiff) -> Vec<(&str, ChangeKind)> {
        d.changes
            .iter()
            .map(|c| (c.path.as_str(), c.kind))
            .collect()
    }

    fn warned(d: &ConfigDiff, level: Level, needle: &str) -> bool {
        d.warnings
            .iter()
            .any(|w| w.level == level && w.message.contains(needle))
    }

    #[test]
    fn identical_configs_have_no_changes() {
        let d = diff(&base(), &base());
        assert!(d.is_empty() && d.warnings.is_empty(), "{d:?}");
        assert_eq!(render(&d), "no changes\n");
    }

    #[test]
    fn member_fields_are_diffed_by_id() {
        let mut new = base();
        new.version = 2;
        new.members[2].address = Some("leaf3.example.net:7000".into());
        new.members[2].client_address = Some("irc.example.net:6697".into());
        new.members[1].key_sha256 = vec!["e".repeat(64)];
        let d = diff(&base(), &new);
        assert_eq!(
            paths(&d),
            [
                ("version", ChangeKind::Changed),
                ("members[hub2].key_sha256", ChangeKind::Added),
                ("members[leaf3].address", ChangeKind::Changed),
                ("members[leaf3].client_address", ChangeKind::Changed),
            ]
        );
        let address = &d.changes[2];
        assert_eq!(address.before, Some(json!("leaf3:7000")));
        assert_eq!(address.after, Some(json!("leaf3.example.net:7000")));
        assert!(warned(&d, Level::Caution, "member hub2 is re-pinned"));
        assert_eq!(d.warnings.len(), 1, "{:?}", d.warnings);
        let text = render(&d);
        assert!(
            text.contains(
                "~ members[leaf3].address: \"leaf3:7000\" -> \"leaf3.example.net:7000\"\n"
            ),
            "{text}"
        );
        assert!(text.contains("caution: member hub2 is re-pinned"), "{text}");
    }

    #[test]
    fn removing_a_member_and_its_link_warns() {
        let mut new = base();
        new.members.retain(|m| m.name != "leaf3");
        new.links.retain(|l| l.b != "leaf3");
        let d = diff(&base(), &new);
        assert_eq!(
            paths(&d),
            [
                ("members[leaf3]", ChangeKind::Removed),
                ("links[hub1~leaf3]", ChangeKind::Removed),
            ]
        );
        assert!(warned(&d, Level::Danger, "member leaf3 (id 3) is removed"));
        assert!(warned(&d, Level::Caution, "link hub1~leaf3 is removed"));
        assert!(render(&d).contains("DANGER: member leaf3"));
        // What an operator notice says of it: the count without the version, the dangers in a few words.
        assert_eq!(d.content_changes(), 2);
        let dangers: Vec<&str> = d.dangers().map(|w| w.summary.as_str()).collect();
        assert_eq!(dangers, ["member leaf3.testnet removed"]);
        let mut bumped = new.clone();
        bumped.version = 2;
        let d = diff(&base(), &bumped);
        assert_eq!((d.changes.len(), d.content_changes()), (3, 2));
    }

    #[test]
    fn adding_a_member_and_votes_changes() {
        let mut new = base();
        let mut leaf4 = new.members[2].clone();
        leaf4.id = ServerId(4);
        leaf4.name = "leaf4".into();
        leaf4.votes = 1;
        new.members.push(leaf4);
        new.links.push(NetLink {
            a: "leaf4".into(),
            b: "hub2".into(),
        });
        let d = diff(&base(), &new);
        assert_eq!(
            paths(&d),
            [
                ("members[leaf4]", ChangeKind::Added),
                ("links[hub2~leaf4]", ChangeKind::Added),
            ]
        );
        assert_eq!(
            d.changes[0].after.as_ref().map(|v| &v["id"]),
            Some(&json!(4))
        );
        assert!(warned(&d, Level::Caution, "vote total changes from 2 to 3"));
    }

    /// Links are unordered pairs: a link written the other way round is the same link, only reordered.
    #[test]
    fn links_are_unordered_pairs() {
        let mut new = base();
        new.links[1] = NetLink {
            a: "leaf3".into(),
            b: "hub1".into(),
        };
        let d = diff(&base(), &new);
        assert_eq!(paths(&d), [("links (order)", ChangeKind::Changed)]);
        assert!(d.warnings.is_empty());
    }

    #[test]
    fn admin_key_and_name_changes_are_dangerous() {
        let mut new = base();
        new.admin_key = [2; 32];
        new.name = "othernet".into();
        let d = diff(&base(), &new);
        assert_eq!(
            paths(&d),
            [
                ("name", ChangeKind::Changed),
                ("admin_key", ChangeKind::Changed)
            ]
        );
        assert!(warned(&d, Level::Danger, &hex32(&[2u8; 32])));
        assert!(warned(&d, Level::Danger, "network name changes"));
        let dangers: Vec<&str> = d.dangers().map(|w| w.summary.as_str()).collect();
        assert_eq!(dangers, ["network name changed", "admin_key changed"]);
    }

    #[test]
    fn features_switched_on_and_off_warn() {
        let mut old = base();
        old.features.monitor = true;
        let mut new = base();
        new.features.setname = true;
        let d = diff(&old, &new);
        assert_eq!(
            paths(&d),
            [
                ("features.monitor", ChangeKind::Changed),
                ("features.setname", ChangeKind::Changed),
            ]
        );
        assert!(warned(
            &d,
            Level::Caution,
            "feature monitor is switched off"
        ));
        assert!(warned(&d, Level::Caution, "feature setname is switched on"));
    }

    #[test]
    fn settings_limits_quorum_and_jupes() {
        let mut new = base();
        new.limits.nicklen = 15;
        new.quorum.floor_votes = 2;
        new.settings.hidden_host = "users.example.net".into();
        new.nick_jupes = vec!["W".into(), "Y".into()];
        let d = diff(&base(), &new);
        assert_eq!(
            paths(&d),
            [
                ("limits.nicklen", ChangeKind::Changed),
                ("quorum.floor_votes", ChangeKind::Changed),
                ("settings.hidden_host", ChangeKind::Changed),
                ("nick_jupes[X]", ChangeKind::Removed),
                ("nick_jupes[Y]", ChangeKind::Added),
            ]
        );
        let mut reordered = base();
        reordered.nick_jupes.reverse();
        assert_eq!(
            paths(&diff(&base(), &reordered)),
            [("nick_jupes (order)", ChangeKind::Changed)]
        );
    }

    /// Operator classes by name, with privileges and scopes by name.
    #[test]
    fn oper_classes_by_name() {
        let mut new = base();
        new.oper_classes.retain(|c| c.name != "helper");
        let oper = new
            .oper_classes
            .iter_mut()
            .find(|c| c.name == "oper")
            .expect("oper");
        oper.privs.clear(Priv::Kill);
        new.oper_classes.push(OperClass {
            name: "zlocal".into(),
            privs: [Priv::Kill].into_iter().collect(),
            scope: OperScope::Servers(vec![ServerId(1), ServerId(3)]),
        });
        let d = diff(&base(), &new);
        assert_eq!(
            paths(&d),
            [
                ("oper_classes[helper]", ChangeKind::Removed),
                ("oper_classes[oper].privs", ChangeKind::Changed),
                ("oper_classes[zlocal]", ChangeKind::Added),
            ]
        );
        assert_eq!(
            d.changes[2].after,
            Some(json!({"privs": ["kill"], "scope": ["hub1", "leaf3"]}))
        );
        let before = d.changes[1].before.as_ref().expect("before");
        assert!(
            before
                .as_array()
                .is_some_and(|p| p.contains(&json!("kill")))
        );
    }

    #[test]
    fn optional_tables_and_keyed_lists() {
        let mut new = base();
        new.sline = Some(crate::sline::SlineConfig::default());
        new.services = vec![crate::service::ServiceGrant::new("x", &[])];
        let d = diff(&base(), &new);
        assert_eq!(
            paths(&d),
            [
                ("sline", ChangeKind::Added),
                ("services[x]", ChangeKind::Added),
            ]
        );
        let mut changed = new.clone();
        changed.sline = Some(crate::sline::SlineConfig {
            hold_timeout: 30,
            hold_timeout_block: true,
        });
        changed.services[0].max_pseudo_users = 9;
        let d = diff(&new, &changed);
        assert_eq!(
            paths(&d),
            [
                ("sline.hold_timeout", ChangeKind::Changed),
                ("services[x].max_pseudo_users", ChangeKind::Changed),
            ]
        );
        let d = diff(&new, &base());
        assert_eq!(
            paths(&d),
            [
                ("sline", ChangeKind::Removed),
                ("services[x]", ChangeKind::Removed),
            ]
        );
    }

    #[test]
    fn p10_gateway_move_and_removal_warn() {
        let p10 = crate::p10::P10Config {
            name: "mesh.example.net".into(),
            numeric: crate::p10::ServerNumeric(1),
            description: "the mesh".into(),
            gateway: "gw1".into(),
            oper_class: "oper".into(),
            uworld: Vec::new(),
            servers: Vec::new(),
            uplinks: vec!["services.example.net".into()],
            network_features: false,
            network_time: false,
        };
        let mut old = base();
        old.p10 = Some(Box::new(p10.clone()));
        let mut moved = old.clone();
        moved.p10 = Some(Box::new(crate::p10::P10Config {
            gateway: "gw2".into(),
            ..p10
        }));
        let d = diff(&old, &moved);
        assert_eq!(paths(&d), [("p10.gateway", ChangeKind::Changed)]);
        assert!(warned(&d, Level::Caution, "gateway moves from gw1 to gw2"));
        let d = diff(&old, &base());
        assert_eq!(paths(&d), [("p10", ChangeKind::Removed)]);
        assert!(warned(&d, Level::Danger, "P10 border is removed"));
        assert_eq!(d.warnings[0].summary, "P10 border removed");
    }

    #[test]
    fn the_diff_serializes_for_the_admin_api() {
        let mut new = base();
        new.members.pop();
        let v = serde_json::to_value(diff(&base(), &new)).expect("json");
        assert_eq!(v["changes"][0]["path"], "members[leaf3]");
        assert_eq!(v["changes"][0]["kind"], "removed");
        assert_eq!(v["changes"][0]["after"], Value::Null);
        assert_eq!(v["warnings"][0]["level"], "danger");
        assert!(v["warnings"][0].get("summary").is_none(), "notices only");
    }
}
