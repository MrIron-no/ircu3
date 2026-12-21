//! The list fields of the editor's forms as free text.
//!
//! A form sends a list of strings (nick jupes, pins, scopes, uplinks, ...) as the text the user typed or pasted, and
//! it is read leniently here: one entry per line, comma- or whitespace-separated, or quoted, as a TOML array (with
//! comments and line breaks), a whole `network.toml` table such as `[jupe] nick = [...]`, or ircu2's
//! `Jupe { nick = "A,B"; };` block. Quoted text keeps its spaces, so that an entry with one is refused by name rather
//! than split into two.

use std::collections::BTreeSet;

use ircu3_core::netconfig::{MAX_NICK_JUPES, nick_jupe_ok};
use ircu3_core::rules::{MAX_NICKLEN, casefold_rfc1459};
use serde_json::Value as Json;

use super::{Edit, section};

/// The list-of-strings fields of each section, as `(section, field)`.
const LIST_FIELDS: &[(&str, &str)] = &[
    ("member", "cert_sha256"),
    ("member", "key_sha256"),
    ("oper_class", "privs"),
    ("service", "scopes"),
    ("service", "nicks"),
    ("service", "oper_classes"),
    ("p10", "uworld"),
    ("p10", "servers"),
    ("p10", "uplinks"),
    ("jupe", "nick"),
];

/// Stands for a quoted string in the text left outside quotes.
const QUOTE: char = '\0';

/// The entries of a free-text list, in order and without empty ones (duplicates kept).
fn split_list(text: &str) -> Result<Vec<String>, String> {
    let mut quoted: Vec<String> = Vec::new();
    let mut bare = String::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            // A TOML comment: to the end of the line. `#` is no nick, pin or scope character.
            '#' => while chars.next_if(|&n| n != '\n').is_some() {},
            '"' | '\'' => {
                let mut s = String::new();
                while let Some(n) = chars.next() {
                    if n == c {
                        break;
                    }
                    // TOML basic strings escape `"` and `\`; literal strings (`'...'`) have no escapes.
                    if n == '\\'
                        && c == '"'
                        && let Some(e) = chars.next_if(|&e| e == '"' || e == '\\')
                    {
                        s.push(e);
                        continue;
                    }
                    s.push(n);
                }
                quoted.push(s);
                bare.push(QUOTE);
            }
            _ => bare.push(c),
        }
    }
    if quoted.is_empty() {
        return Ok(bare
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect());
    }
    // Quoted entries: what is left outside the quotes must be TOML or ircu2 syntax, never a forgotten entry.
    let mut stray: Vec<&str> = Vec::new();
    for line in bare.lines() {
        let mut t = line.trim();
        if let Some(inner) = t.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
            let inner = inner.trim_start_matches('[').trim_end_matches(']');
            if is_key(inner) {
                continue; // a table header: [jupe], [[service]]
            }
        }
        if let Some((key, rest)) = t.split_once('=')
            && is_key(key.trim())
        {
            t = rest; // a key: nick = ...
        }
        if let Some(head) = t.strip_suffix('{')
            && is_key(head.trim())
        {
            continue; // an ircu2 block: Jupe {
        }
        stray.extend(
            t.split(|c: char| c == QUOTE || "[]{}=,;".contains(c) || c.is_whitespace())
                .filter(|s| !s.is_empty()),
        );
    }
    if !stray.is_empty() {
        return Err(format!(
            "unquoted {} among quoted entries: quote every entry, or none",
            stray.join(", ")
        ));
    }
    Ok(quoted
        .iter()
        .flat_map(|s| s.split(','))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect())
}

/// A TOML bare key, dotted ones included (`nick`, `registration.check`), or an ircu2 block name.
fn is_key(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// `items` without the later ones of those with the same `key`: the kept ones and the dropped ones.
fn dedupe(items: Vec<String>, key: impl Fn(&str) -> String) -> (Vec<String>, Vec<String>) {
    let mut seen = BTreeSet::new();
    items.into_iter().partition(|s| seen.insert(key(s)))
}

/// The entries of a free-text list (see the module documentation), duplicates dropped.
pub fn parse_list(text: &str) -> Result<Vec<String>, String> {
    Ok(dedupe(split_list(text)?, str::to_string).0)
}

/// Nick jupes read from a form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NickJupes {
    pub nicks: Vec<String>,
    /// Duplicates of an earlier nick (rfc1459 casemapping, as `NetConfig::check` compares them), left out.
    pub dropped: Vec<String>,
}

/// Nick jupes from free text, checked as `ircd network sign` checks them: each a nick jupe (`nick_jupe_ok`), at most
/// [`MAX_NICK_JUPES`]. The CLI would refuse duplicates; here they are dropped and reported instead.
pub fn parse_nick_jupes(text: &str) -> Result<NickJupes, String> {
    check_nick_jupes(split_list(text)?)
}

fn check_nick_jupes(items: Vec<String>) -> Result<NickJupes, String> {
    let bad: Vec<String> = items
        .iter()
        .filter(|n| !nick_jupe_ok(n))
        .map(|n| {
            if n.len() > usize::from(MAX_NICKLEN) {
                format!("{n:?} ({} bytes; at most {MAX_NICKLEN})", n.len())
            } else {
                format!("{n:?} (a space, comma or control character)")
            }
        })
        .collect();
    if !bad.is_empty() {
        return Err(format!("not a nick: {}", bad.join(", ")));
    }
    let (nicks, dropped) = dedupe(items, casefold_rfc1459);
    if nicks.len() > MAX_NICK_JUPES {
        return Err(format!(
            "{} nicks: a network takes at most {MAX_NICK_JUPES} nick jupes (IRCu JUPEMAX)",
            nicks.len()
        ));
    }
    Ok(NickJupes { nicks, dropped })
}

fn dropped_note(what: &str, dropped: &[String]) -> Option<String> {
    (!dropped.is_empty()).then(|| {
        format!(
            "{what}: dropped {} duplicate{}: {}",
            dropped.len(),
            if dropped.len() == 1 { "" } else { "s" },
            dropped.join(", ")
        )
    })
}

/// `edit` with the list fields of its value read as lists: a string as free text, and nick jupes checked whether
/// given as text or as a list. Also notes on what was left out (duplicates).
pub fn normalize_edit(edit: &Edit) -> Result<(Edit, Vec<String>), String> {
    let mut out = edit.clone();
    let mut notes = Vec::new();
    let (key, value) = match &mut out {
        Edit::Set {
            section,
            value: Some(v),
        } => (section.as_str(), v),
        Edit::Put { section, value, .. } => (section.as_str(), value),
        _ => return Ok((edit.clone(), notes)),
    };
    // An unknown section is apply_edit's to refuse.
    let (Ok(s), Some(fields)) = (section(key), value.as_object_mut()) else {
        return Ok((edit.clone(), notes));
    };
    for (_, field) in LIST_FIELDS.iter().filter(|(k, _)| *k == s.key) {
        let Some(v) = fields.get_mut(*field) else {
            continue;
        };
        if s.key == "jupe" {
            let items = match v {
                Json::String(text) => split_list(text),
                // A list, as the CLI's parser reads it: each string may hold several, comma-separated.
                Json::Array(list) => list
                    .iter()
                    .map(|x| x.as_str().ok_or("a list of strings"))
                    .collect::<Result<Vec<_>, _>>()
                    .map(|l| {
                        l.iter()
                            .flat_map(|s| s.split(','))
                            .filter(|s| !s.is_empty())
                            .map(String::from)
                            .collect()
                    })
                    .map_err(String::from),
                _ => continue,
            };
            let jupes = items
                .and_then(check_nick_jupes)
                .map_err(|e| format!("{}: {e}", s.title))?;
            notes.extend(dropped_note(s.title, &jupes.dropped));
            *v = Json::from(jupes.nicks);
        } else if let Json::String(text) = v {
            let what = format!("{}, {field}", s.title);
            let (items, dropped) = dedupe(
                split_list(text).map_err(|e| format!("{what}: {e}"))?,
                str::to_string,
            );
            notes.extend(dropped_note(&what, &dropped));
            *v = Json::from(items);
        }
    }
    Ok((out, notes))
}

impl Edit {
    /// The value an edit sets or puts.
    pub fn value(&self) -> Option<&Json> {
        match self {
            Edit::Set { value, .. } => value.as_ref(),
            Edit::Put { value, .. } => Some(value),
            _ => None,
        }
    }
}
