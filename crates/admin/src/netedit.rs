//! Editing the network config: the draft's document form, form edits, the free-text paste, the three-way merge of a
//! rebase, the outcome of an apply read from the chain, and the chain's history.
//!
//! **The document.** A draft is edited as its `network.toml` tables ([`Doc`]), the form `ircd network sign` reads:
//! every edit and every paste changes the document, and the document is read back with the CLI's parser
//! (`netadmin::net_config_from_toml`), so the UI accepts exactly what the CLI accepts and reports the same errors.
//! [`to_doc`] writes every table out, the ones at their defaults included (`[features]`, `[limits]`, `[quorum]`,
//! `[settings]`, `[oper_class.*]`), so that a form always has the values to show and an edit of one entry never
//! drops the defaults around it.
//!
//! **Sections** ([`SECTIONS`]) are the top-level tables. Keyed ones hold entries: members by id, links by their
//! unordered pair (`a~b`), operator classes by name, service grants by member, registration checks by name.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::Context;
use ircu3_core::netconfig::{self, ChainEntry, EntryId, NetConfig};
use ircu3_core::oper::OperScope;
use ircu3_host::config::ConfigError;
use ircu3_host::netadmin;
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;
use toml::Value;

mod lists;
pub use lists::{NickJupes, normalize_edit, parse_list, parse_nick_jupes};

/// A config as its `network.toml` tables.
pub type Doc = toml::Table;

/// The file name errors of the document carry (none reaches the user: [`config_error`] drops it).
const DOC_PATH: &str = "network.toml";

/// How the entries of a keyed section are found and named.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Keyed {
    /// `[[member]]`, by `id`.
    Member,
    /// `[[link]]`, by the unordered pair `a~b`.
    Link,
    /// `[oper_class.<name>]`, by name (an entry's value carries it as `name`).
    OperClass,
    /// `[[service]]`, by `member`.
    Service,
    /// `[[registration.check]]`, by `name`.
    Check,
}

/// One top-level table of `network.toml`.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct Section {
    pub key: &'static str,
    pub title: &'static str,
    pub keyed: Option<Keyed>,
}

/// Every section, in the editor's tab order.
pub const SECTIONS: &[Section] = &[
    Section {
        key: "member",
        title: "Members",
        keyed: Some(Keyed::Member),
    },
    Section {
        key: "link",
        title: "Links",
        keyed: Some(Keyed::Link),
    },
    Section {
        key: "oper_class",
        title: "Operator classes",
        keyed: Some(Keyed::OperClass),
    },
    Section {
        key: "features",
        title: "Features",
        keyed: None,
    },
    Section {
        key: "settings",
        title: "Settings",
        keyed: None,
    },
    Section {
        key: "limits",
        title: "Limits",
        keyed: None,
    },
    Section {
        key: "p10",
        title: "P10",
        keyed: None,
    },
    Section {
        key: "service",
        title: "Services",
        keyed: Some(Keyed::Service),
    },
    Section {
        key: "quorum",
        title: "Quorum",
        keyed: None,
    },
    Section {
        key: "registration",
        title: "Registration checks",
        keyed: Some(Keyed::Check),
    },
    Section {
        key: "jupe",
        title: "Nick jupes",
        keyed: None,
    },
    Section {
        key: "sline",
        title: "S-lines",
        keyed: None,
    },
    Section {
        key: "network",
        title: "Network",
        keyed: None,
    },
];

/// The section named `key`.
pub fn section(key: &str) -> Result<&'static Section, String> {
    SECTIONS
        .iter()
        .find(|s| s.key == key)
        .ok_or_else(|| format!("no section {key:?}"))
}

// ---------------------------------------------------------------------------------------------------------------
// The document

/// `config` as its document: `netadmin::to_network_toml`'s tables plus every table at its default.
pub fn to_doc(config: &NetConfig) -> anyhow::Result<Doc> {
    let text = netadmin::to_network_toml(config)?;
    let mut doc: Doc = toml::from_str(&text).context("the exported network.toml")?;
    doc.insert("features".into(), Value::try_from(config.features)?);
    doc.insert("limits".into(), Value::try_from(config.limits)?);
    doc.insert("quorum".into(), Value::try_from(config.quorum)?);
    doc.insert("settings".into(), Value::try_from(&config.settings)?);
    doc.insert("oper_class".into(), Value::Table(oper_classes(config)?));
    Ok(doc)
}

/// The operator classes as `[oper_class.<name>]` tables (privileges by lowercase name, scope by member names).
fn oper_classes(config: &NetConfig) -> anyhow::Result<Doc> {
    let mut out = Doc::new();
    for class in &config.oper_classes {
        let privs: Vec<Value> = class
            .privs
            .iter()
            .map(|p| Value::String(p.name().to_ascii_lowercase()))
            .collect();
        let scope = match &class.scope {
            OperScope::Network => Value::String("network".into()),
            OperScope::Servers(ids) => Value::Array(
                ids.iter()
                    .map(|&id| {
                        config
                            .member(id)
                            .map(|m| Value::String(m.name.clone()))
                            .with_context(|| {
                                format!("oper_class {}: server {} is no member", class.name, id.0)
                            })
                    })
                    .collect::<anyhow::Result<_>>()?,
            ),
        };
        let mut t = Doc::new();
        t.insert("privs".into(), Value::Array(privs));
        t.insert("scope".into(), scope);
        out.insert(class.name.clone(), Value::Table(t));
    }
    Ok(out)
}

/// The document as `network.toml` text.
pub fn doc_text(doc: &Doc) -> String {
    toml::to_string(doc).unwrap_or_default()
}

/// The config the document describes, as config `version` whose successor `admin_key` signs, read by the CLI's
/// parser. Not checked (`NetConfig::check`): [`problems`] says what a signature would refuse.
pub fn from_doc(doc: &Doc, version: u64, admin_key: [u8; 32]) -> Result<NetConfig, String> {
    netadmin::net_config_from_toml(Path::new(DOC_PATH), &doc_text(doc), version, admin_key)
        .map_err(|e| config_error(&e, 0).1)
}

/// A parser error as `(line, message)`: the line of a syntax or shape error less `offset` (`None` when it falls
/// before the text or is unknown), the message without the file name.
fn config_error(e: &anyhow::Error, offset: usize) -> (Option<usize>, String) {
    match e.downcast_ref::<ConfigError>() {
        Some(ConfigError::Parse { line, message, .. }) => (
            line.and_then(|l| l.checked_sub(offset)).filter(|l| *l > 0),
            message.clone(),
        ),
        Some(ConfigError::Invalid { field, reason, .. }) => (None, format!("{field}: {reason}")),
        _ => (None, format!("{e:#}")),
    }
}

/// What the network would refuse in `config`: `NetConfig::check_at` the network's `rules_version` and the member
/// name checks (as `ircd network sign` refuses them).
pub fn problems(config: &NetConfig, rules_version: u16) -> Vec<String> {
    let mut out = Vec::new();
    if let Err(why) = config.check_at(rules_version) {
        out.push(why.to_string());
    }
    if let Err(why) = config.check_member_names() {
        out.push(why);
    }
    out
}

/// The document as JSON (each section's value as the browser's forms edit it).
pub fn doc_json(doc: &Doc) -> Json {
    serde_json::to_value(doc).unwrap_or(Json::Null)
}

/// Each section as `network.toml` text, for showing and copying. Sections absent from the document are absent.
pub fn section_texts(doc: &Doc) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for s in SECTIONS {
        if let Some(v) = doc.get(s.key) {
            let mut one = Doc::new();
            one.insert(s.key.into(), v.clone());
            let text = toml::to_string(&one).unwrap_or_default();
            if !text.trim().is_empty() {
                out.insert(s.key.to_string(), text);
            }
        }
    }
    out
}

/// A JSON value from the browser as a TOML value: object fields that are `null` are left out (unset); `null` in a
/// list is refused.
pub fn json_to_toml(v: &Json) -> Result<Value, String> {
    Ok(match v {
        Json::Null => return Err("null in a list".into()),
        Json::Bool(b) => Value::Boolean(*b),
        Json::Number(n) => match (n.as_i64(), n.as_u64()) {
            (Some(i), _) => Value::Integer(i),
            (None, Some(_)) => return Err(format!("{n} is out of range")),
            _ => return Err(format!("{n}: only whole numbers")),
        },
        Json::String(s) => Value::String(s.clone()),
        Json::Array(a) => Value::Array(a.iter().map(json_to_toml).collect::<Result<_, _>>()?),
        Json::Object(o) => {
            let mut t = Doc::new();
            for (k, v) in o {
                if !v.is_null() {
                    t.insert(k.clone(), json_to_toml(v)?);
                }
            }
            Value::Table(t)
        }
    })
}

// ---------------------------------------------------------------------------------------------------------------
// Keyed entries

fn str_field<'a>(v: &'a Value, field: &str) -> Option<&'a str> {
    v.get(field).and_then(Value::as_str)
}

/// The unordered pair of a link as its key.
pub fn link_key(a: &str, b: &str) -> String {
    if a <= b {
        format!("{a}~{b}")
    } else {
        format!("{b}~{a}")
    }
}

/// The key of an entry of a `kind` section.
fn entry_key(kind: Keyed, v: &Value) -> Result<String, String> {
    let missing = |f: &str| format!("the entry has no {f}");
    match kind {
        Keyed::Member => v
            .get("id")
            .and_then(Value::as_integer)
            .map(|i| i.to_string())
            .ok_or_else(|| missing("id")),
        Keyed::Link => match (str_field(v, "a"), str_field(v, "b")) {
            (Some(a), Some(b)) => Ok(link_key(a, b)),
            _ => Err(missing("a and b")),
        },
        Keyed::OperClass | Keyed::Check => str_field(v, "name")
            .map(str::to_string)
            .ok_or_else(|| missing("name")),
        Keyed::Service => str_field(v, "member")
            .map(str::to_string)
            .ok_or_else(|| missing("member")),
    }
}

/// The entries of a keyed section, in document order (operator classes: by name, each with its `name`).
pub fn entries(doc: &Doc, kind: Keyed) -> Vec<(String, Value)> {
    let list = |v: Option<&Value>| -> Vec<(String, Value)> {
        v.and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|e| entry_key(kind, e).ok().map(|k| (k, e.clone())))
                    .collect()
            })
            .unwrap_or_default()
    };
    match kind {
        Keyed::Member => list(doc.get("member")),
        Keyed::Link => list(doc.get("link")),
        Keyed::Service => list(doc.get("service")),
        Keyed::Check => list(doc.get("registration").and_then(|r| r.get("check"))),
        Keyed::OperClass => doc
            .get("oper_class")
            .and_then(Value::as_table)
            .map(|t| {
                t.iter()
                    .map(|(name, v)| {
                        let mut v = v.clone();
                        if let Value::Table(t) = &mut v {
                            t.insert("name".into(), Value::String(name.clone()));
                        }
                        (name.clone(), v)
                    })
                    .collect()
            })
            .unwrap_or_default(),
    }
}

/// Replaces the entries of a keyed section (none: the table is left out, except operator classes, where an empty
/// table means "no class" and its absence the default classes).
fn set_entries(doc: &mut Doc, kind: Keyed, list: Vec<(String, Value)>) {
    let values: Vec<Value> = list.into_iter().map(|(_, v)| v).collect();
    match kind {
        Keyed::Member | Keyed::Link | Keyed::Service => {
            let key = match kind {
                Keyed::Member => "member",
                Keyed::Link => "link",
                _ => "service",
            };
            if values.is_empty() && kind != Keyed::Member {
                doc.remove(key);
            } else {
                doc.insert(key.into(), Value::Array(values));
            }
        }
        Keyed::Check => {
            if values.is_empty() {
                doc.remove("registration");
            } else {
                let mut t = Doc::new();
                t.insert("check".into(), Value::Array(values));
                doc.insert("registration".into(), Value::Table(t));
            }
        }
        Keyed::OperClass => {
            let mut t = Doc::new();
            for mut v in values {
                let name = match &mut v {
                    Value::Table(inner) => inner.remove("name"),
                    _ => None,
                };
                if let Some(Value::String(name)) = name {
                    t.insert(name, v);
                }
            }
            doc.insert("oper_class".into(), Value::Table(t));
        }
    }
}

/// A link joins two distinct members of `doc`.
fn check_link(doc: &Doc, link: &Value) -> Result<(), String> {
    let names: BTreeSet<String> = entries(doc, Keyed::Member)
        .iter()
        .filter_map(|(_, v)| str_field(v, "name").map(str::to_string))
        .collect();
    let (a, b) = (
        str_field(link, "a").unwrap_or_default(),
        str_field(link, "b").unwrap_or_default(),
    );
    if a == b {
        return Err(format!("Links: {a} cannot link to itself"));
    }
    for end in [a, b] {
        if !names.contains(end) {
            return Err(format!("Links: {end:?} is no member"));
        }
    }
    Ok(())
}

/// A short human name of an entry, e.g. `hub1 (id 1)`.
fn entry_name(kind: Keyed, key: &str, v: Option<&Value>) -> String {
    match (kind, v) {
        (Keyed::Member, Some(v)) => format!("{} (id {key})", str_field(v, "name").unwrap_or("?")),
        (Keyed::Link, _) => key.replace('~', " ~ "),
        _ => key.to_string(),
    }
}

/// Member names referenced by name elsewhere in the document: renamed along with the member.
fn rename_member(doc: &mut Doc, from: &str, to: &str) {
    let rename = |v: &mut Value, field: &str| {
        if let Some(Value::String(s)) = v.get_mut(field)
            && s == from
        {
            *s = to.to_string();
        }
    };
    for key in ["link", "service"] {
        if let Some(Value::Array(a)) = doc.get_mut(key) {
            for e in a {
                rename(e, "a");
                rename(e, "b");
                rename(e, "member");
            }
        }
    }
    if let Some(Value::Array(a)) = doc.get_mut("registration").and_then(|r| r.get_mut("check")) {
        for e in a {
            rename(e, "server");
        }
    }
    if let Some(Value::Table(classes)) = doc.get_mut("oper_class") {
        for (_, class) in classes.iter_mut() {
            if let Some(Value::Array(names)) = class.get_mut("scope") {
                for n in names {
                    if n.as_str() == Some(from) {
                        *n = Value::String(to.to_string());
                    }
                }
            }
        }
    }
    if let Some(p10) = doc.get_mut("p10") {
        rename(p10, "gateway");
    }
}

/// Removes the links of member `name` and its service grant; what else names it (operator class scopes,
/// registration checks, the P10 gateway) stays, for the parser or the checks to report.
fn drop_member_refs(doc: &mut Doc, name: &str) -> Vec<String> {
    let mut dropped = Vec::new();
    let links: Vec<(String, Value)> = entries(doc, Keyed::Link);
    let (gone, kept): (Vec<_>, Vec<_>) = links
        .into_iter()
        .partition(|(_, v)| str_field(v, "a") == Some(name) || str_field(v, "b") == Some(name));
    dropped.extend(
        gone.iter()
            .map(|(k, _)| format!("link {}", k.replace('~', " ~ "))),
    );
    set_entries(doc, Keyed::Link, kept);
    let services = entries(doc, Keyed::Service);
    if services.iter().any(|(k, _)| k == name) {
        dropped.push(format!("the service grant of {name}"));
        set_entries(
            doc,
            Keyed::Service,
            services.into_iter().filter(|(k, _)| k != name).collect(),
        );
    }
    dropped
}

// ---------------------------------------------------------------------------------------------------------------
// Edits

/// One change of the draft, as the browser sends it.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Edit {
    /// Replaces a whole section with `value` (its `network.toml` table as JSON); `null` removes it.
    Set {
        section: String,
        value: Option<Json>,
    },
    /// Adds an entry to a keyed section (`key` absent) or replaces the entry `key` (which may change its key).
    Put {
        section: String,
        #[serde(default)]
        key: Option<String>,
        value: Json,
    },
    /// Removes the entry `key` (a member with its links and service grant).
    Remove { section: String, key: String },
    /// Puts the entry `key` (or, without `key`, the whole section) back as it is in the draft's base.
    Revert {
        section: String,
        #[serde(default)]
        key: Option<String>,
    },
}

/// `edit` applied to `doc` (`base`: the document of the draft's base, for [`Edit::Revert`]): the new document and
/// a one-line description. List fields given as text are read first ([`normalize_edit`]). The result is not read
/// back yet: the caller does that ([`from_doc`]).
pub fn apply_edit(base: &Doc, doc: &Doc, edit: &Edit) -> Result<(Doc, String), String> {
    let (edit, _) = normalize_edit(edit)?;
    let edit = &edit;
    let mut out = doc.clone();
    match edit {
        Edit::Set {
            section: key,
            value,
        } => {
            let s = section(key)?;
            match value {
                None | Some(Json::Null) => {
                    if matches!(s.key, "network" | "member") {
                        return Err(format!("[{}] cannot be removed", s.key));
                    }
                    out.remove(s.key);
                    Ok((out, format!("{}: removed", s.title)))
                }
                Some(v) => {
                    let value = json_to_toml(v).map_err(|e| format!("{}: {e}", s.title))?;
                    if let Some(kind) = s.keyed {
                        // A whole keyed section: every entry must have its key, and no key twice.
                        let mut tmp = Doc::new();
                        tmp.insert(s.key.into(), value.clone());
                        let list = entries(&tmp, kind);
                        let keys: BTreeSet<&String> = list.iter().map(|(k, _)| k).collect();
                        if keys.len() != list.len() {
                            return Err(format!("{}: an entry is listed twice", s.title));
                        }
                    }
                    out.insert(s.key.into(), value);
                    Ok((out, format!("{}: set", s.title)))
                }
            }
        }
        Edit::Put {
            section: key,
            key: entry,
            value,
        } => {
            let s = section(key)?;
            let kind = s
                .keyed
                .ok_or_else(|| format!("{} has no entries: set it whole", s.title))?;
            let value = json_to_toml(value).map_err(|e| format!("{}: {e}", s.title))?;
            if !value.is_table() {
                return Err(format!("{}: an entry is a table", s.title));
            }
            let new_key = entry_key(kind, &value)?;
            if kind == Keyed::Link {
                check_link(&out, &value)?;
            }
            let mut list = entries(&out, kind);
            let clash = |list: &[(String, Value)], skip: Option<usize>| {
                list.iter()
                    .enumerate()
                    .any(|(i, (k, _))| Some(i) != skip && *k == new_key)
            };
            let name_clash = |list: &[(String, Value)], skip: Option<usize>| {
                let name = str_field(&value, "name");
                kind == Keyed::Member
                    && list.iter().enumerate().any(|(i, (_, v))| {
                        Some(i) != skip && name.is_some() && str_field(v, "name") == name
                    })
            };
            let what = entry_name(kind, &new_key, Some(&value));
            match entry {
                None => {
                    if clash(&list, None) {
                        return Err(format!(
                            "{}: {what} exists already; edit it instead",
                            s.title
                        ));
                    }
                    if name_clash(&list, None) {
                        return Err(format!(
                            "{}: a member named {} exists already",
                            s.title,
                            str_field(&value, "name").unwrap_or_default()
                        ));
                    }
                    list.push((new_key, value));
                    set_entries(&mut out, kind, list);
                    Ok((out, format!("{}: added {what}", s.title)))
                }
                Some(old) => {
                    let at = list
                        .iter()
                        .position(|(k, _)| k == old)
                        .ok_or_else(|| format!("{}: no entry {old:?}", s.title))?;
                    if clash(&list, Some(at)) {
                        return Err(format!("{}: {what} exists already", s.title));
                    }
                    if name_clash(&list, Some(at)) {
                        return Err(format!(
                            "{}: a member named {} exists already",
                            s.title,
                            str_field(&value, "name").unwrap_or_default()
                        ));
                    }
                    let renamed = (kind == Keyed::Member)
                        .then(|| {
                            let from = str_field(&list[at].1, "name")?.to_string();
                            let to = str_field(&value, "name")?.to_string();
                            (from != to).then_some((from, to))
                        })
                        .flatten();
                    list[at] = (new_key, value);
                    set_entries(&mut out, kind, list);
                    if let Some((from, to)) = &renamed {
                        rename_member(&mut out, from, to);
                    }
                    let label = match renamed {
                        Some((from, _)) => format!("{}: {what} changed (was {from})", s.title),
                        None => format!("{}: {what} changed", s.title),
                    };
                    Ok((out, label))
                }
            }
        }
        Edit::Remove {
            section: key,
            key: entry,
        } => {
            let s = section(key)?;
            let kind = s
                .keyed
                .ok_or_else(|| format!("{} has no entries", s.title))?;
            let mut list = entries(&out, kind);
            let at = list
                .iter()
                .position(|(k, _)| k == entry)
                .ok_or_else(|| format!("{}: no entry {entry:?}", s.title))?;
            let (k, v) = list.remove(at);
            let what = entry_name(kind, &k, Some(&v));
            set_entries(&mut out, kind, list);
            let mut label = format!("{}: removed {what}", s.title);
            if kind == Keyed::Member
                && let Some(name) = str_field(&v, "name")
            {
                let dropped = drop_member_refs(&mut out, name);
                if !dropped.is_empty() {
                    label.push_str(&format!(" with {}", dropped.join(", ")));
                }
            }
            Ok((out, label))
        }
        Edit::Revert {
            section: key,
            key: entry,
        } => {
            let s = section(key)?;
            match (entry, s.keyed) {
                (None, _) => {
                    match base.get(s.key) {
                        Some(v) => out.insert(s.key.into(), v.clone()),
                        None => out.remove(s.key),
                    };
                    Ok((out, format!("{}: reverted", s.title)))
                }
                (Some(_), None) => Err(format!("{} has no entries", s.title)),
                (Some(entry), Some(kind)) => {
                    let from_base = entries(base, kind).into_iter().find(|(k, _)| k == entry);
                    let mut list = entries(&out, kind);
                    let at = list.iter().position(|(k, _)| k == entry);
                    let what = entry_name(
                        kind,
                        entry,
                        from_base
                            .as_ref()
                            .map(|(_, v)| v)
                            .or(at.map(|i| &list[i].1)),
                    );
                    match (from_base, at) {
                        (Some(b), Some(i)) => list[i] = b,
                        (Some(b), None) => list.push(b),
                        (None, Some(i)) => {
                            list.remove(i);
                        }
                        (None, None) => return Err(format!("{}: no entry {entry:?}", s.title)),
                    }
                    set_entries(&mut out, kind, list);
                    Ok((out, format!("{}: reverted {what}", s.title)))
                }
            }
        }
    }
}

/// How each entry and section of `doc` differs from `base`: `{section: {"changed": bool, "entries": {key:
/// "added"|"removed"|"changed"|"unchanged"}}}`.
pub fn status(base: &Doc, doc: &Doc) -> Json {
    let mut out = serde_json::Map::new();
    for s in SECTIONS {
        let changed = base.get(s.key) != doc.get(s.key);
        let mut section = serde_json::Map::new();
        section.insert("changed".into(), Json::Bool(changed));
        if let Some(kind) = s.keyed {
            let before: BTreeMap<String, Value> = entries(base, kind).into_iter().collect();
            let after: BTreeMap<String, Value> = entries(doc, kind).into_iter().collect();
            let mut e = serde_json::Map::new();
            for key in before.keys().chain(after.keys()) {
                let st = match (before.get(key), after.get(key)) {
                    (None, Some(_)) => "added",
                    (Some(_), None) => "removed",
                    (Some(a), Some(b)) if a != b => "changed",
                    _ => "unchanged",
                };
                e.insert(key.clone(), Json::String(st.into()));
            }
            section.insert("entries".into(), Json::Object(e));
        }
        out.insert(s.key.into(), Json::Object(section));
    }
    Json::Object(out)
}

// ---------------------------------------------------------------------------------------------------------------
// Free-text paste

/// What a paste does with one table or entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PasteItem {
    /// `added`, `replaced`, `set` (fields of a plain table) or `unchanged`.
    pub action: &'static str,
    pub what: String,
    /// The entry replaced, to tell afterwards whether it really changed.
    #[serde(skip)]
    entry: Option<(Keyed, String)>,
}

impl PasteItem {
    fn new(action: &'static str, what: impl Into<String>) -> PasteItem {
        PasteItem {
            action,
            what: what.into(),
            entry: None,
        }
    }
}

/// Why a paste was refused; `line` (1-based, in the pasted text) where the parser could tell.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PasteError {
    pub line: Option<usize>,
    pub message: String,
}

impl PasteError {
    fn new(message: impl Into<String>) -> PasteError {
        PasteError {
            line: None,
            message: message.into(),
        }
    }
}

/// The pasted tables merged into the draft.
#[derive(Debug, Clone, PartialEq)]
pub struct Pasted {
    pub doc: Doc,
    pub config: NetConfig,
    pub items: Vec<PasteItem>,
}

/// Merges the `network.toml` tables in `text` into `doc` (the draft, config `version` signed next by `admin_key`):
///
/// - `[[member]]`: added; one whose id or name a member has already is refused, unless `replace` (then it replaces
///   that member, which must be the one with both its id and its name);
/// - `[[link]]`: added; one already present is left as it is;
/// - `[[service]]`, `[[registration.check]]`, `[oper_class.<name>]`: added, or replace the entry of the same member
///   or name;
/// - `[features]`, `[limits]`, `[quorum]`, `[settings]`, `[p10]`, `[sline]`, `[network]`: each field given replaces
///   that field;
/// - `[jupe]`: replaces the nick jupes.
///
/// The text is checked with the CLI's parser first, so syntax and shape errors name their line in `text`; the merged
/// document is then read back whole. Nothing is merged unless all of it is.
pub fn paste(
    doc: &Doc,
    text: &str,
    replace: bool,
    version: u64,
    admin_key: [u8; 32],
) -> Result<Pasted, Vec<PasteError>> {
    let fragment: Doc = toml::from_str(text).map_err(|e| {
        let line = e
            .span()
            .map(|s| text[..s.start.min(text.len())].matches('\n').count() + 1);
        vec![PasteError {
            line,
            message: e.message().trim_end().to_string(),
        }]
    })?;
    if fragment.is_empty() {
        return Err(vec![PasteError::new(
            "nothing to merge: paste network.toml tables such as [[member]], [[link]] or [[service]]",
        )]);
    }
    // The fragment alone through the parser, so that shape errors (an unknown field, a wrong type) point at the
    // pasted line. The file needs [network] and a member list: a prelude supplies what the fragment lacks.
    let mut prelude = String::new();
    if !fragment.contains_key("member") {
        prelude.push_str("member = []\n");
    }
    if !fragment.contains_key("network") {
        let name = doc
            .get("network")
            .and_then(|n| str_field(n, "name"))
            .unwrap_or("network");
        prelude.push_str(&format!(
            "[network]\nname = {}\ncasemapping = \"rfc1459\"\n",
            Value::String(name.into())
        ));
    }
    let offset = prelude.matches('\n').count();
    let whole = format!("{prelude}{text}");
    if let Err(e) = ircu3_host::config::parse_network(Path::new(DOC_PATH), &whole) {
        let (line, message) = config_error(&anyhow::Error::new(e), offset);
        return Err(vec![PasteError { line, message }]);
    }

    let mut out = doc.clone();
    let mut items = Vec::new();
    let mut errors = Vec::new();
    for (key, value) in &fragment {
        match key.as_str() {
            "member" => paste_members(&mut out, value, replace, &mut items, &mut errors),
            "link" | "service" => {
                let kind = if key == "link" {
                    Keyed::Link
                } else {
                    Keyed::Service
                };
                paste_entries(&mut out, kind, value, &mut items);
            }
            "registration" => {
                if let Some(checks) = value.get("check") {
                    paste_entries(&mut out, Keyed::Check, checks, &mut items);
                }
            }
            "oper_class" => {
                let list: Vec<Value> = value
                    .as_table()
                    .map(|t| {
                        t.iter()
                            .map(|(name, v)| {
                                let mut v = v.clone();
                                if let Value::Table(inner) = &mut v {
                                    inner.insert("name".into(), Value::String(name.clone()));
                                }
                                v
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                paste_entries(&mut out, Keyed::OperClass, &Value::Array(list), &mut items);
            }
            "jupe" => {
                out.insert(key.clone(), value.clone());
                items.push(PasteItem::new("replaced", "the nick jupes"));
            }
            "features" | "limits" | "quorum" | "settings" | "p10" | "sline" | "network" => {
                let Some(fields) = value.as_table() else {
                    errors.push(PasteError::new(format!("[{key}] is a table")));
                    continue;
                };
                let target = out
                    .entry(key.clone())
                    .or_insert_with(|| Value::Table(Doc::new()));
                if let Value::Table(t) = target {
                    for (field, v) in fields {
                        let action = match t.insert(field.clone(), v.clone()) {
                            Some(old) if old == *v => "unchanged",
                            _ => "set",
                        };
                        items.push(PasteItem::new(action, format!("{key}.{field} = {v}")));
                    }
                }
            }
            other => errors.push(PasteError::new(format!(
                "[{other}] is not a network.toml table"
            ))),
        }
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    let config =
        from_doc(&out, version, admin_key).map_err(|e| vec![PasteError::new(e.to_string())])?;
    // Read back the way the draft keeps it, so that defaults are written out as by `to_doc`.
    let merged = to_doc(&config).map_err(|e| vec![PasteError::new(format!("{e:#}"))])?;
    // A replacement that only spelt out defaults (or the same values) changes nothing.
    for item in &mut items {
        if let Some((kind, key)) = &item.entry {
            let find = |d: &Doc| entries(d, *kind).into_iter().find(|(k, _)| k == key);
            if find(doc) == find(&merged) {
                item.action = "unchanged";
            }
        }
    }
    Ok(Pasted {
        doc: merged,
        config,
        items,
    })
}

fn paste_members(
    doc: &mut Doc,
    value: &Value,
    replace: bool,
    items: &mut Vec<PasteItem>,
    errors: &mut Vec<PasteError>,
) {
    let Some(new) = value.as_array() else {
        errors.push(PasteError::new("member is a list of [[member]] tables"));
        return;
    };
    let mut list = entries(doc, Keyed::Member);
    for m in new {
        let (Ok(key), Some(name)) = (entry_key(Keyed::Member, m), str_field(m, "name")) else {
            errors.push(PasteError::new("a [[member]] needs a name and an id"));
            continue;
        };
        let by_id = list.iter().position(|(k, _)| *k == key);
        let by_name = list
            .iter()
            .position(|(_, v)| str_field(v, "name") == Some(name));
        let what = entry_name(Keyed::Member, &key, Some(m));
        match (by_id, by_name) {
            (None, None) => {
                list.push((key, m.clone()));
                items.push(PasteItem::new("added", format!("member {what}")));
            }
            (Some(i), Some(j)) if i == j && replace => {
                list[i] = (key.clone(), m.clone());
                items.push(PasteItem {
                    entry: Some((Keyed::Member, key)),
                    ..PasteItem::new("replaced", format!("member {what}"))
                });
            }
            (Some(i), Some(j)) if i == j => errors.push(PasteError::new(format!(
                "member {what} exists already: tick \"replace existing members\" to replace it"
            ))),
            (Some(i), _) | (_, Some(i)) => {
                let other = entry_name(Keyed::Member, &list[i].0, Some(&list[i].1));
                errors.push(PasteError::new(if replace {
                    format!(
                        "member {what}: its id or name belongs to member {other}: a replacement keeps both the \
                         id and the name"
                    )
                } else {
                    format!(
                        "member {what}: member {other} has this id or name already; remove or rename that \
                         member first"
                    )
                }));
            }
        }
    }
    set_entries(doc, Keyed::Member, list);
}

fn paste_entries(doc: &mut Doc, kind: Keyed, value: &Value, items: &mut Vec<PasteItem>) {
    let noun = match kind {
        Keyed::Link => "link",
        Keyed::Service => "service grant of",
        Keyed::Check => "registration check",
        Keyed::OperClass => "operator class",
        Keyed::Member => "member",
    };
    let mut list = entries(doc, kind);
    for e in value.as_array().map(Vec::as_slice).unwrap_or_default() {
        // The parser accepted the fragment, so every entry has its key.
        let Ok(key) = entry_key(kind, e) else {
            continue;
        };
        let what = format!("{noun} {}", entry_name(kind, &key, Some(e)));
        match list.iter().position(|(k, _)| *k == key) {
            // A link is its pair: one present already is the same link.
            Some(_) if kind == Keyed::Link => items.push(PasteItem::new("unchanged", what)),
            Some(i) => {
                list[i] = (key.clone(), e.clone());
                items.push(PasteItem {
                    entry: Some((kind, key)),
                    ..PasteItem::new("replaced", what)
                });
            }
            None => {
                list.push((key, e.clone()));
                items.push(PasteItem::new("added", what));
            }
        }
    }
    set_entries(doc, kind, list);
}

// ---------------------------------------------------------------------------------------------------------------
// Rebase: the three-way merge

/// A place where the draft and the new head both changed the base, differently. The draft's value is kept.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Conflict {
    /// E.g. `member[2]`, `features.monitor`, `link[hub1~hub3]`.
    pub path: String,
    pub base: Option<Json>,
    pub ours: Option<Json>,
    pub theirs: Option<Json>,
}

fn pick(
    path: String,
    b: Option<&Value>,
    o: Option<&Value>,
    t: Option<&Value>,
    conflicts: &mut Vec<Conflict>,
) -> Option<Value> {
    if o == b {
        t.cloned()
    } else if t == b || o == t {
        o.cloned()
    } else {
        let j = |v: Option<&Value>| v.and_then(|v| serde_json::to_value(v).ok());
        conflicts.push(Conflict {
            path,
            base: j(b),
            ours: j(o),
            theirs: j(t),
        });
        o.cloned()
    }
}

/// The draft's changes (`base` -> `ours`) applied onto `theirs`: per entry for keyed sections, per field for plain
/// tables. Where both changed the same entry or field differently, the draft's value is kept and the conflict
/// listed.
pub fn merge3(base: &Doc, ours: &Doc, theirs: &Doc) -> (Doc, Vec<Conflict>) {
    let mut out = Doc::new();
    let mut conflicts = Vec::new();
    let keys: BTreeSet<&String> = base
        .keys()
        .chain(ours.keys())
        .chain(theirs.keys())
        .collect();
    for key in keys {
        let keyed = SECTIONS
            .iter()
            .find(|s| s.key == key.as_str())
            .and_then(|s| s.keyed);
        if let Some(kind) = keyed {
            let b: BTreeMap<String, Value> = entries(base, kind).into_iter().collect();
            let o: Vec<(String, Value)> = entries(ours, kind);
            let t: Vec<(String, Value)> = entries(theirs, kind);
            let om: BTreeMap<&String, &Value> = o.iter().map(|(k, v)| (k, v)).collect();
            let tm: BTreeMap<&String, &Value> = t.iter().map(|(k, v)| (k, v)).collect();
            // Theirs' order, then the draft's additions in its order.
            let mut order: Vec<&String> = t.iter().map(|(k, _)| k).collect();
            order.extend(o.iter().map(|(k, _)| k).filter(|k| !tm.contains_key(k)));
            order.extend(
                b.keys()
                    .filter(|k| !tm.contains_key(k) && !om.contains_key(k)),
            );
            let mut list = Vec::new();
            for k in order {
                let path = format!("{key}[{k}]");
                if let Some(v) = pick(
                    path,
                    b.get(k),
                    om.get(k).copied(),
                    tm.get(k).copied(),
                    &mut conflicts,
                ) {
                    list.push((k.clone(), v));
                }
            }
            let present = !list.is_empty()
                || ours.contains_key(key.as_str()) && theirs.contains_key(key.as_str());
            if present || kind == Keyed::Member {
                set_entries(&mut out, kind, list);
            }
            continue;
        }
        let (b, o, t) = (base.get(key), ours.get(key), theirs.get(key));
        match (b, o, t) {
            (Some(Value::Table(bt)), Some(Value::Table(ot)), Some(Value::Table(tt))) => {
                let mut merged = Doc::new();
                let fields: BTreeSet<&String> =
                    bt.keys().chain(ot.keys()).chain(tt.keys()).collect();
                for f in fields {
                    if let Some(v) = pick(
                        format!("{key}.{f}"),
                        bt.get(f),
                        ot.get(f),
                        tt.get(f),
                        &mut conflicts,
                    ) {
                        merged.insert(f.clone(), v);
                    }
                }
                out.insert(key.clone(), Value::Table(merged));
            }
            _ => {
                if let Some(v) = pick(key.clone(), b, o, t, &mut conflicts) {
                    out.insert(key.clone(), v);
                }
            }
        }
    }
    (out, conflicts)
}

/// `ours` (edited from `base`) rebased onto `theirs`: the merged config (with `theirs`' version and admin key) and
/// the conflicts. `Err` when the merge does not read back (say the head removed a member the draft links to).
pub fn rebase(
    base: &NetConfig,
    ours: &NetConfig,
    theirs: &NetConfig,
) -> Result<(NetConfig, Vec<Conflict>), String> {
    let doc = |c: &NetConfig| to_doc(c).map_err(|e| format!("{e:#}"));
    let (merged, conflicts) = merge3(&doc(base)?, &doc(ours)?, &doc(theirs)?);
    let config = from_doc(&merged, theirs.version, theirs.admin_key).map_err(|e| {
        format!("the draft's changes do not fit onto the new head: {e}; discard the draft and start again")
    })?;
    Ok((config, conflicts))
}

// ---------------------------------------------------------------------------------------------------------------
// The outcome of an apply

/// What became of a posted config, read from the chain afterwards (as `ircd network push` does).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum Outcome {
    /// Our entry is in the chain on top of the head we edited.
    Applied { head: String },
    /// Our entry is in the chain, but on top of another config, posted at another member at the same moment: that
    /// change was overwritten. `parent`: the entry ours replaced.
    AppliedOverUnseen {
        head: String,
        parent: Option<String>,
        parent_version: Option<u64>,
    },
    /// Not in the chain, and the head is at or above our version: a config posted elsewhere came first and ours was
    /// refused as not newer.
    Overtaken { head: String, head_version: u64 },
    /// Not in the chain yet, and the head is still below our version.
    Pending { head_version: u64 },
}

impl Outcome {
    pub fn name(&self) -> &'static str {
        match self {
            Outcome::Applied { .. } => "applied",
            Outcome::AppliedOverUnseen { .. } => "applied_over_unseen",
            Outcome::Overtaken { .. } => "overtaken",
            Outcome::Pending { .. } => "pending",
        }
    }
}

/// The outcome of our config (`signature`, `version`), edited against `base_head`, from `chain`.
pub fn classify(
    chain: &[ChainEntry],
    base_head: EntryId,
    signature: &[u8],
    version: u64,
) -> Outcome {
    let head = chain.last();
    let head_version = head.map_or(0, ChainEntry::version);
    let head_hex = head.map(|e| hex::encode(e.id().0)).unwrap_or_default();
    let ours = chain.iter().position(|e| {
        matches!(e, ChainEntry::Signed { signed, .. } if signed.signature == signature && signed.config.version == version)
    });
    let Some(at) = ours else {
        return if head_version >= version {
            Outcome::Overtaken {
                head: head_hex,
                head_version,
            }
        } else {
            Outcome::Pending { head_version }
        };
    };
    let ChainEntry::Signed { parent, .. } = &chain[at] else {
        unreachable!("matched a Signed entry");
    };
    if *parent == Some(base_head) {
        return Outcome::Applied { head: head_hex };
    }
    let parent_version =
        parent.and_then(|p| chain.iter().find(|e| e.id() == p).map(ChainEntry::version));
    Outcome::AppliedOverUnseen {
        head: head_hex,
        parent: parent.map(|p| hex::encode(p.0)),
        parent_version,
    }
}

// ---------------------------------------------------------------------------------------------------------------
// History

/// One chain entry, for the history page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HistoryEntry {
    pub id: String,
    pub version: u64,
    /// `signed` (by the admin) or `merged` (a reconciliation of split sides, recomputed by every node).
    pub kind: &'static str,
    /// The entry it was applied on (`signed`; none for the first config) or the tips it reconciles (`merged`).
    pub parents: Vec<String>,
    /// For a `signed` entry: the servers of the side that applied it (empty: the first config, or an entry without
    /// a recorded quorum).
    pub side: Vec<u32>,
    pub head: bool,
}

/// The chain's entries, newest first.
pub fn history(chain: &[ChainEntry]) -> Vec<HistoryEntry> {
    let last = chain.len().saturating_sub(1);
    let mut out: Vec<HistoryEntry> = chain
        .iter()
        .enumerate()
        .map(|(i, e)| {
            let (kind, parents, side) = match e {
                ChainEntry::Signed { parent, quorum, .. } => (
                    "signed",
                    parent.iter().map(|p| hex::encode(p.0)).collect(),
                    quorum
                        .as_ref()
                        .map(|q| q.side.iter().map(|s| s.0).collect())
                        .unwrap_or_default(),
                ),
                ChainEntry::Merged { parents, .. } => (
                    "merged",
                    parents.iter().map(|p| hex::encode(p.tip.0)).collect(),
                    Vec::new(),
                ),
            };
            HistoryEntry {
                id: hex::encode(e.id().0),
                version: e.version(),
                kind,
                parents,
                side,
                head: i == last,
            }
        })
        .collect();
    out.reverse();
    out
}

/// The config of the entry `id` (hex): stored for a `signed` entry, recomputed for a `merged` one (by verifying the
/// entry with its ancestors, at the highest rules version this build applies).
pub fn config_at(chain: &[ChainEntry], id: &str) -> Result<NetConfig, String> {
    let at = chain
        .iter()
        .position(|e| hex::encode(e.id().0) == id)
        .ok_or_else(|| format!("no chain entry {id}"))?;
    if let Some(c) = chain[at].signed_config() {
        return Ok(c.clone());
    }
    let ids: Vec<EntryId> = chain.iter().map(ChainEntry::id).collect();
    let mut keep = BTreeSet::new();
    let mut todo = vec![at];
    while let Some(i) = todo.pop() {
        if !keep.insert(i) {
            continue;
        }
        let parents: Vec<EntryId> = match &chain[i] {
            ChainEntry::Signed { parent, .. } => parent.iter().copied().collect(),
            ChainEntry::Merged { parents, .. } => parents.iter().map(|p| p.tip).collect(),
        };
        todo.extend(
            parents
                .iter()
                .filter_map(|p| ids.iter().position(|x| x == p)),
        );
    }
    let sub: Vec<ChainEntry> = keep.into_iter().map(|i| chain[i].clone()).collect();
    netconfig::verify_chain(&sub, ircu3_core::rules::SUPPORTED_MAX_RULES)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "empty chain".to_string())
}

#[cfg(test)]
pub(crate) mod tests;
