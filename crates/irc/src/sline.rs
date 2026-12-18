//! S-lines on the sender's server (ircu2 `ircd/sline.c`; the replicated records are `ircu3_core::sline`): the regex
//! engine, the captures sent to the spam filter, the hold queue's entries and counters. The server side (when a
//! message is checked, the verdict transport, timeouts, `STATS s`) is `server/sline.rs`.
//!
//! **Regex engine.** ircu2 compiles each pattern with `regcomp(REG_EXTENDED)` (POSIX ERE, case-sensitive, the C
//! library's engine) and takes the first match with `regexec`, leftmost-longest, with up to 16 submatches. ircu3 uses
//! the `regex` crate in bytes mode with Unicode off (`.` and classes are bytes, as in the C locale), compiled with a
//! size limit ([`REGEX_SIZE_LIMIT`], [`REGEX_DFA_LIMIT`], [`REGEX_NEST_LIMIT`]) so that no pattern can take unbounded
//! memory or time (the engine is linear-time; a POSIX backtracking engine is not). Known differences, none of which
//! changes whether a usual spam pattern matches:
//! - **Leftmost-first, not leftmost-longest.** Where a match exists, both find it at the same leftmost position; its
//!   end and the submatches can differ when an alternation or a repetition could match more than one way (`(a|ab)`
//!   on `ab` captures `a` here, `ab` under POSIX). Only the captures sent to the spam filter are affected.
//! - **Patterns ircu2 accepts and this engine refuses** are invalid here (inactive on this node, with an operator
//!   notice, as ircu2's `SLINE_INVALID`): back-references (`\1`, a GNU extension in ERE), and syntax this engine reads
//!   differently from POSIX: `(?` (Perl groups and flags, an error in POSIX ERE) is refused outright, so `(?i)` cannot
//!   turn on case-insensitive matching here while ircu2 refuses the pattern.
//! - **Bracket expressions** are rewritten to POSIX's reading before compiling ([`translate`]): inside one, `\` is a
//!   literal backslash (`[\.]` is a backslash or a dot), a `[` that does not start `[:class:]` is literal, a `]`
//!   first in the list is literal, and `&`, `~` are literal (this engine's set operators `&&`, `~~` are not POSIX).
//!   Character classes (`[[:alpha:]]`, `[[:digit:]]`, …) are kept, as ASCII classes. Equivalence classes and
//!   collating elements (`[[=a=]]`, `[[.hyphen.]]`) are refused (invalid here). A `--` in a list stays this engine's
//!   set difference (POSIX: a range ending at `-`).
//! - **Escapes outside brackets.** `\d`, `\s`, `\w`, `\b` are classes and assertions here (glibc has `\w`, `\s`, `\b`
//!   as extensions, but `\d` is a literal `d` there). `*?`, `+?`, `??` are lazy here; under POSIX the second operator
//!   applies to the first, which matches the same messages (only the captures can differ).

use std::collections::BTreeMap;

use ircu3_core::ids::SessionId;
use ircu3_core::sline::{Sline, SlineTypes};
use ircu3_node::io::{MsgKind, MsgTarget, RequestId};
use regex::bytes::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};

use crate::regcheck::Route;
use crate::server::ConnId;

/// ircu2 `SLINE_MAX_CAPTURES`: submatches looked at, the whole match included (so groups 1 to 15 are sent).
pub const MAX_CAPTURES: usize = 16;
/// The most memory one compiled pattern may take (the `regex` crate's `size_limit`).
pub const REGEX_SIZE_LIMIT: usize = 1 << 20;
/// The most memory one pattern's lazy DFA may take (`dfa_size_limit`).
pub const REGEX_DFA_LIMIT: usize = 1 << 20;
/// The deepest nesting a pattern may have (`nest_limit`).
pub const REGEX_NEST_LIMIT: u32 = 64;

/// Compile `pattern` as this server runs it (see the module docs): `Err` with the reason for a pattern this engine
/// refuses.
pub fn compile(pattern: &str) -> Result<Regex, String> {
    let pattern = translate(pattern)?;
    RegexBuilder::new(&pattern)
        .unicode(false)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_DFA_LIMIT)
        .nest_limit(REGEX_NEST_LIMIT)
        .build()
        .map_err(|e| {
            e.to_string()
                .lines()
                .last()
                .unwrap_or("invalid")
                .trim()
                .to_string()
        })
}

/// `pattern` (POSIX ERE) in this engine's syntax, as far as the two differ in ways a rewrite can bridge (see the
/// module docs): `(?` refused; inside bracket expressions `\`, `[`, `&`, `~` and a leading `]` made literal,
/// `[:class:]` kept, `[=`/`[.` refused. Everything outside brackets is passed on as written.
pub fn translate(pattern: &str) -> Result<String, String> {
    let b = pattern.as_bytes();
    let mut out = String::with_capacity(pattern.len() + 8);
    let mut i = 0;
    // The length of the character at `at` (the cut points are ASCII bytes, so slices stay on boundaries).
    let char_len = |at: usize| pattern[at..].chars().next().map_or(1, char::len_utf8);
    while i < b.len() {
        match b[i] {
            b'\\' => {
                // An escape outside brackets: the backslash and the next character as written.
                let end = if i + 1 < b.len() {
                    i + 1 + char_len(i + 1)
                } else {
                    i + 1
                };
                out.push_str(&pattern[i..end]);
                i = end;
            }
            b'(' if b.get(i + 1) == Some(&b'?') => {
                return Err("(? is not POSIX extended syntax".into());
            }
            b'[' => {
                out.push('[');
                i += 1;
                if b.get(i) == Some(&b'^') {
                    out.push('^');
                    i += 1;
                }
                if b.get(i) == Some(&b']') {
                    out.push_str("\\]");
                    i += 1;
                }
                loop {
                    let Some(&c) = b.get(i) else {
                        return Err("unclosed bracket expression".into());
                    };
                    match c {
                        b']' => {
                            out.push(']');
                            i += 1;
                            break;
                        }
                        b'[' if b.get(i + 1) == Some(&b':') => {
                            let Some(end) = pattern[i + 2..].find(":]") else {
                                return Err("unclosed character class".into());
                            };
                            let end = i + 2 + end + 2;
                            out.push_str(&pattern[i..end]);
                            i = end;
                        }
                        b'[' if matches!(b.get(i + 1), Some(b'=' | b'.')) => {
                            return Err(
                                "equivalence classes and collating elements are not supported"
                                    .into(),
                            );
                        }
                        b'\\' | b'[' | b'&' | b'~' => {
                            out.push('\\');
                            out.push(char::from(c));
                            i += 1;
                        }
                        _ => {
                            let end = i + char_len(i);
                            out.push_str(&pattern[i..end]);
                            i = end;
                        }
                    }
                }
            }
            _ => {
                let end = i + char_len(i);
                out.push_str(&pattern[i..end]);
                i = end;
            }
        }
    }
    Ok(out)
}

/// ircu2 `sline_check_pattern`'s result for a match of `re` in `text`: the submatches 1 to 15 up to the first that
/// did not take part, joined by a space; the whole match when there are none. `None`: no match.
pub fn captures(re: &Regex, text: &str) -> Option<String> {
    let caps = re.captures(text.as_bytes())?;
    let parts: Vec<&[u8]> = (1..MAX_CAPTURES)
        .map_while(|i| caps.get(i).map(|m| m.as_bytes()))
        .collect();
    let bytes = if parts.is_empty() {
        caps.get(0).map_or(Vec::new(), |m| m.as_bytes().to_vec())
    } else {
        parts.join(&b' ')
    };
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// The compiled patterns of this server, by pattern: `None` for one this engine refuses (ircu2's `SLINE_INVALID`).
/// Not in the handover blob: rebuilt from the state on demand.
#[derive(Debug, Clone, Default)]
pub struct Matcher {
    compiled: BTreeMap<String, Option<Regex>>,
}

impl Matcher {
    /// Compile what `slines` has that is not compiled yet and forget what it no longer has; the patterns that failed
    /// now, with the reason.
    pub fn sync(&mut self, slines: &BTreeMap<String, Sline>) -> Vec<(String, String)> {
        self.compiled.retain(|p, _| slines.contains_key(p));
        let mut failed = Vec::new();
        for p in slines.keys() {
            if !self.compiled.contains_key(p) {
                let compiled = compile(p);
                if let Err(why) = &compiled {
                    failed.push((p.clone(), why.clone()));
                }
                self.compiled.insert(p.clone(), compiled.ok());
            }
        }
        failed
    }

    /// `pattern` did not compile here (after [`Matcher::sync`]).
    pub fn is_invalid(&self, pattern: &str) -> bool {
        matches!(self.compiled.get(pattern), Some(None))
    }

    /// `pattern` does not compile here, whether compiled already or not.
    pub fn invalid_now(&self, pattern: &str) -> bool {
        match self.compiled.get(pattern) {
            Some(c) => c.is_none(),
            None => compile(pattern).is_err(),
        }
    }

    /// ircu2 `sline_check_pattern`: the first S-line of `slines` (in pattern order) in force for `types` at `now_ms`
    /// whose regex matches `text`, with its captures. Patterns not compiled yet are compiled first.
    pub fn check(
        &mut self,
        slines: &BTreeMap<String, Sline>,
        types: SlineTypes,
        text: &str,
        now_ms: u64,
    ) -> Option<(String, String)> {
        for (p, s) in slines {
            if !ircu3_core::sline::in_force(s, types, now_ms) {
                continue;
            }
            let re = self
                .compiled
                .entry(p.clone())
                .or_insert_with(|| compile(p).ok());
            if let Some(found) = re.as_ref().and_then(|re| captures(re, text)) {
                return Some((p.clone(), found));
            }
        }
        None
    }
}

/// ircu2's `sline_stats_counters` (`STATS s`), for this server since it started (kept by a hot reload).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlineCounters {
    /// `sline_hits`: messages (and part or quit reasons) an S-line matched.
    pub hits: u64,
    /// `messages_held`.
    pub held: u64,
    /// `messages_released`: delivered after `YES`, a timeout without blocking, or a spam filter found unreachable
    /// after the message was held.
    pub released: u64,
    /// `messages_blocked`: `NO` or a blocking timeout.
    pub blocked: u64,
    /// `xreply_accepted`: `YES` replies.
    pub accepted: u64,
    /// `xreply_rejected`: `NO` replies.
    pub rejected: u64,
    /// `timeout_expired`.
    pub timeouts: u64,
    /// `SL` lines from the P10 side, ignored: there is no P10 spam filter (only on the border).
    #[serde(default)]
    pub p10_ignored: u64,
}

/// One held message (ircu2's `struct HoldQueueEntry`), by its token in [`SlineHolds::held`]. The token names the
/// query to the spam filter; a hot reload keeps it, so a verdict after the reload still finds its message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Held {
    pub conn: ConnId,
    pub session: SessionId,
    /// A user or a channel (folded).
    pub target: MsgTarget,
    /// The target as the reply about it names it (the nick, the channel's display name).
    pub display: String,
    pub kind: MsgKind,
    pub text: String,
    #[serde(default)]
    pub tags: BTreeMap<String, String>,
    /// When (monotonic ns) the hold times out (ircu2: held time plus `sline.hold_timeout`).
    pub deadline: u64,
    /// Where the verdict comes from (the registration checks' transport, `crate::regcheck::Route`).
    pub route: Route,
    /// The query frame to the border awaiting its acknowledgement (a [`Route::Remote`] hold).
    #[serde(default)]
    pub ack: Option<RequestId>,
}

/// The hold queue of this server and its counters (in the handover blob).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SlineHolds {
    /// The last token allocated (seeded from the wall clock at start, so a restarted server's tokens do not repeat).
    pub next_token: u64,
    pub held: BTreeMap<u64, Held>,
    pub counters: SlineCounters,
    /// `sl_count` per pattern: the matches on this server.
    #[serde(default)]
    pub hits: BTreeMap<String, u64>,
    /// The S-lines as last observed, for the operator notices: `(lastmod, active, types, expire)`.
    #[serde(default)]
    pub seen: BTreeMap<String, SeenSline>,
    #[serde(skip)]
    pub matcher: Matcher,
}

/// What the notices compare of an S-line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeenSline {
    pub lastmod: ircu3_core::hlc::Stamp,
    pub active: bool,
    pub types: SlineTypes,
    pub expire: u64,
}

impl SlineHolds {
    /// The next token.
    pub fn token(&mut self) -> u64 {
        self.next_token = self.next_token.wrapping_add(1).max(1);
        self.next_token
    }

    /// The earliest deadline of a held message.
    pub fn next_deadline(&self) -> Option<u64> {
        self.held.values().map(|h| h.deadline).min()
    }
}

/// The verdict of a spam filter's reply (ircu2 `sline_xreply_handler`, case-insensitive): `YES` releases, `NO`
/// blocks; anything else is ignored.
pub fn verdict(reply: &str) -> Option<bool> {
    if reply.eq_ignore_ascii_case("YES") {
        Some(true)
    } else if reply.eq_ignore_ascii_case("NO") {
        Some(false)
    } else {
        None
    }
}

/// Server notice texts (ircu2 `sline.c`, `SNO_GLINE`).
pub mod text {
    /// `sline_add`: `<server> adding SLINE for pattern "<pattern>" (<types or I>) expiring at <expire>`.
    pub fn adding(who: &str, pattern: &str, types: &str, expire: u64) -> String {
        format!("{who} adding SLINE for pattern \"{pattern}\" ({types}) expiring at {expire}")
    }

    /// `sline_modify`: `<server> <activating|deactivating|updating> SLINE for pattern "<pattern>" (<types>)<extra>`,
    /// where `types` is `<old> -> <new>` on a type change and `extra` ` changing expire time to <expire>` on an expiry
    /// change, else ` expiring at <expire>` for an active S-line with one.
    pub fn modifying(who: &str, what: &str, pattern: &str, types: &str, extra: &str) -> String {
        format!("{who} {what} SLINE for pattern \"{pattern}\" ({types}){extra}")
    }

    /// ircu3: why a pattern is invalid on this server (the `adding` notice shows `I`, as ircu2's).
    pub fn invalid(pattern: &str, why: &str) -> String {
        format!("SLINE for pattern \"{pattern}\" is invalid on this server: {why}")
    }
}

#[cfg(test)]
mod tests;
