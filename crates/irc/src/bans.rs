//! Bans as a server checks them: IRCu's G-line mask checks (`gline.c` `gline_checkmask`,
//! `count_users`, `count_realnames`), the last observation of the replicated G-lines and jupes (for the server
//! notices; carried by the hot-reload handover), and the `Client` block check of registration (`s_conf.c`
//! `attach_iline` 489-516).
//!
//! Bans are always network-wide: there are no local G-lines, no
//! local (de)activation of global G-lines, no local jupes and no `Kill` blocks. Per-server configuration is admission
//! (`[[client]]` blocks) and capacity only.
//!
//! The server side (`server/bans.rs`) uses these against the replicated state; the commands are `commands/gline.rs`
//! and `commands/jupe.rs`.

use std::collections::BTreeMap;
use std::fmt;

use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{Generation, OriginId, ServerId};
use ircu3_core::ipmask;
use ircu3_core::rules::mask_matches_casefold;
use ircu3_core::state::{Gline, State, User};
use serde::{Deserialize, Serialize};

use crate::config::ClientBlock;

/// IRCu `FEAT_GLINEMAXUSERCOUNT` (`ircd_features.c` 355): a G-line set by an operator may match fewer users than this
/// without `!` (`PRIV_WIDE_GLINE`).
pub const GLINE_MAX_USER_COUNT: usize = 20;
/// IRCu's `uhmask` buffer, `USERLEN` + `HOSTLEN` + 2: a longer `user@host` G-line mask is `ERR_LONGMASK` (`gline_add`
/// 574-576).
pub const MAX_USERHOST_MASK: usize = 10 + 63 + 2;
/// IRCu `CHANNELLEN` + 6: a BADCHAN mask must be shorter than this (`gline_add` 540).
pub const MAX_BADCHAN_MASK: usize = 200 + 6;
/// IRCu `REALLEN` + 6: a `$R` mask after `$R` must be shorter than this (`gline_add` 551).
pub const MAX_REALNAME_MASK: usize = 50 + 6;

/// `gline_checkmask`'s verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaskCheck {
    /// `CHECK_APPROVED`.
    Approved,
    /// `CHECK_OVERRIDABLE`: wildcards; needs `!` with `PRIV_WIDE_GLINE`.
    Overridable,
    /// `CHECK_REJECTED`: too wide (`ERR_MASKTOOWIDE`).
    Rejected,
}

const MASK_WILD_0: u32 = 0x01;
const MASK_WILD_MASK: u32 = 0x03;
const MASK_WILDS: u32 = 0x10;
const MASK_IP: u32 = 0x20;
const MASK_HALT: u32 = 0x40;

/// IRCu `gline_checkmask` (`gline.c` 351-423) on a G-line's host part: host masks need two non-wild domain fields,
/// IP masks at least 16 bits; any wildcard makes the mask overridable.
pub fn gline_checkmask(mask: &str) -> MaskCheck {
    let bytes = mask.as_bytes();
    let mut flags = MASK_IP;
    let mut dots = 0u32;
    let mut ipmask = 0u64;
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        match c {
            b'.' => {
                flags = (flags & !MASK_WILD_MASK) | ((flags << 1) & MASK_WILD_MASK);
                dots += 1;
                if flags & (MASK_IP | MASK_WILDS) == MASK_IP {
                    ipmask += 8;
                }
            }
            b'*' | b'?' => flags |= MASK_WILD_0 | MASK_WILDS,
            b'/' => {
                let rest = &bytes[i + 1..];
                let digits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
                ipmask = std::str::from_utf8(&rest[..digits])
                    .ok()
                    .and_then(|d| d.parse().ok())
                    .unwrap_or(if digits == 0 { 0 } else { u64::MAX });
                if digits != rest.len() || flags & (MASK_WILDS | MASK_IP) != MASK_IP {
                    return MaskCheck::Rejected;
                }
                if dots == 0 {
                    if ipmask > 128 {
                        return MaskCheck::Rejected;
                    }
                    if ipmask < 128 {
                        flags |= MASK_WILDS;
                    }
                } else {
                    if dots != 3 || ipmask > 32 {
                        return MaskCheck::Rejected;
                    }
                    if ipmask < 32 {
                        flags |= MASK_WILDS;
                    }
                }
                flags |= MASK_HALT;
                break;
            }
            c if !(c.is_ascii_hexdigit() || c == b':' || c == b'.') => {
                flags &= !MASK_IP;
                ipmask = 0;
            }
            _ => {}
        }
        i += 1;
    }
    if dots > 3 || (flags & MASK_WILDS == 0 && dots < 3) {
        flags &= !MASK_IP;
        ipmask = 0;
    }
    if flags & (MASK_IP | MASK_WILDS | MASK_HALT) == MASK_IP {
        ipmask += 8;
    }
    if flags & MASK_WILDS != 0
        && ((flags & MASK_IP == 0 && (dots < 2 || flags & MASK_WILD_MASK != 0))
            || (flags & MASK_IP != 0 && ipmask < 16))
    {
        return MaskCheck::Rejected;
    }
    if flags & MASK_WILDS != 0 {
        MaskCheck::Overridable
    } else {
        MaskCheck::Approved
    }
}

/// `canon_userhost(mask, …, "*")`: `(Some(host))`, or `(mask, None)` for a `$` mask.
pub fn canon_userhost(mask: &str) -> (&str, Option<&str>) {
    if mask.starts_with('$') {
        return (mask, None);
    }
    match mask.split_once('@') {
        Some((u, h)) => (u, Some(h)),
        None => ("*", Some(mask)),
    }
}

/// IRCu `count_users` (`gline.c` 446-478): users matching `uhmask` as `ident@realhost`, `ident@ip`, or by IP mask.
pub fn count_users(state: &State, uhmask: &str) -> usize {
    let ipm = ipmask::ipmask_parse(uhmask).map(|(m, _)| m);
    // One buffer for every `ident@host` and `ident@ip`, matched folding as it goes: no allocation per user.
    let mut subject = String::new();
    let mut matches = |ident: &str, host: &str| {
        subject.clear();
        subject.push_str(ident);
        subject.push('@');
        subject.push_str(host);
        mask_matches_casefold(uhmask, &subject)
    };
    state
        .users
        .values()
        .filter(|u| {
            matches(&u.ident, &u.host)
                || matches(&u.ident, &u.ip)
                || ipm
                    .as_ref()
                    .zip(ipmask::parse_addr(&u.ip))
                    .is_some_and(|(m, ip)| m.contains(&ip))
        })
        .count()
}

/// IRCu `count_realnames` (`gline.c` 485-505): users whose realname matches `mask`.
pub fn count_realnames(state: &State, mask: &str) -> usize {
    state
        .users
        .values()
        .filter(|u| mask_matches_casefold(mask, &u.realname))
        .count()
}

/// What a G-line's records looked like at the last observation (for the server notices).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeenGline {
    pub lastmod: Stamp,
    pub active: bool,
    pub expire_ms: u64,
    pub lifetime_ms: u64,
    pub reason: String,
}

/// The replicated G-lines and jupes as this server last observed them (for the server notices); carried across
/// a hot reload in the handover blob. A blob of a build that had local bans also holds `glines`, `states` and `jupes`
/// (local G-lines, local activation states, local jupes): they are ignored when it is decoded.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ObservedBans {
    /// Global G-lines as last observed, by key.
    pub seen: BTreeMap<String, SeenGline>,
    /// Global jupes as last observed, by key: `(lastmod, active)`.
    pub seen_jupes: BTreeMap<String, (Stamp, bool)>,
    /// The version of the replicated G-lines `seen` equals (`Glines::version`), so the next observation examines
    /// only the G-lines changed since; 0 when unknown. Versions are per process, so it is not carried across a hot
    /// reload: the first observation after one compares every G-line.
    #[serde(skip)]
    pub version: u64,
}

/// A user record of what a connection has told so far, for [`ircu3_core::rules::gline_matches`] at registration.
pub fn candidate(ident: &str, host: &str, ip: &str, realname: &str) -> User {
    User {
        nick: String::new(),
        ident: ident.to_owned(),
        host: host.to_owned(),
        owner: OriginId {
            server: ServerId(0),
            incarnation: ircu3_core::ids::Incarnation(0),
        },
        generation: Generation(0),
        realname: realname.to_owned(),
        account: None,
        away: None,
        channels: Default::default(),
        invisible: false,
        nick_ts: Stamp::ZERO,
        hydra: None,
        ip: ip.to_owned(),
        umodes: Default::default(),
        oper: None,
        silence: Vec::new(),
        resume: None,
        bot: false,
        account_meta: Default::default(),
        connected_ms: 0,
    }
}

fn matches(mask: &str, subject: &str) -> bool {
    mask_matches_casefold(mask, subject)
}

/// IRCu `attach_iline` (`s_conf.c` 489-516): the first `Client` block whose port, username, host and IP masks all
/// match. An empty username mask matches a connection without a verified ident (`~`).
pub fn find_client_block<'a>(
    blocks: &'a [ClientBlock],
    port: u16,
    ident: &str,
    host: &str,
    ip: &str,
) -> Option<&'a ClientBlock> {
    blocks.iter().find(|b| {
        if b.port != 0 && b.port != port {
            return false;
        }
        match b.username.as_deref() {
            Some("") if !ident.starts_with('~') => return false,
            Some(m) if !m.is_empty() && !matches(m, ident) => return false,
            _ => {}
        }
        if b.host.as_deref().is_some_and(|m| !matches(m, host)) {
            return false;
        }
        if let Some(m) = b.ip.as_deref() {
            let hit = match ipmask::ipmask_parse(m) {
                Some((mask, _)) => ipmask::parse_addr(ip).is_some_and(|a| mask.contains(&a)),
                None => matches(m, ip),
            };
            if !hit {
                return false;
            }
        }
        true
    })
}

/// A connection password (`PASS`), kept until registration checks it against a `Client` block; never printed.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Password(pub String);

impl fmt::Debug for Password {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// Server notice texts of, worded as ircu2's `gline.c` and `jupe.c`.
pub mod text {
    /// `<who> adding [deactivated ]global <GLINE|BADCHAN> for <mask>, expiring at <expire>: <reason>`
    /// (`gline_add` 608-620).
    pub fn gline_adding(
        who: &str,
        active: bool,
        badchan: bool,
        mask: &str,
        expire: u64,
        reason: &str,
    ) -> String {
        format!(
            "{who} adding {}global {} for {mask}, expiring at {expire}: {reason}",
            if active { "" } else { "deactivated " },
            kind(badchan)
        )
    }

    /// `<who> modifying global <GLINE|BADCHAN> for <mask>:<changes>` (`gline_modify` 963-970).
    pub fn gline_modifying(who: &str, badchan: bool, mask: &str, changes: &str) -> String {
        format!(
            "{who} modifying global {} for {mask}:{changes}",
            kind(badchan)
        )
    }

    /// `G-line active for <nick>[<user>@<ip>]` (`do_gline` 336-338).
    pub fn gline_active_for(client: &str) -> String {
        format!("G-line active for {client}")
    }

    /// The changes part of [`gline_modifying`], as `gline_modify` 911-961 builds it.
    pub fn modify_changes(
        activity: Option<&str>,
        expire: Option<u64>,
        lifetime: Option<u64>,
        reason: Option<&str>,
    ) -> String {
        let mut buf = String::new();
        if let Some(a) = activity {
            buf.push_str(a);
        }
        if let Some(e) = expire {
            let and = !buf.is_empty() && lifetime.is_none() && reason.is_none();
            let sep = if buf.is_empty() { "" } else { ";" };
            buf.push_str(&format!(
                "{sep}{} changing expiration time to {e}",
                if and { " and" } else { "" }
            ));
        }
        if let Some(l) = lifetime {
            let and = !buf.is_empty() && reason.is_none();
            let sep = if buf.is_empty() { "" } else { ";" };
            buf.push_str(&format!(
                "{sep}{} extending record lifetime to {l}",
                if and { " and" } else { "" }
            ));
        }
        if let Some(r) = reason {
            let (sep, and) = if buf.is_empty() {
                ("", "")
            } else {
                (";", " and")
            };
            buf.push_str(&format!("{sep}{and} changing reason to \"{r}\""));
        }
        buf
    }

    /// `<who> adding JUPE for <server>, expiring at <expire>: <reason>` (`jupe_add` 152-159).
    pub fn jupe_adding(who: &str, server: &str, expire: u64, reason: &str) -> String {
        format!("{who} adding JUPE for {server}, expiring at {expire}: {reason}")
    }

    /// `<who> activating JUPE for …` / `<who> deactivating JUPE for …` (`jupe_activate` 211-218, `jupe_deactivate`
    /// 262-270).
    pub fn jupe_changing(who: &str, what: &str, server: &str, expire: u64, reason: &str) -> String {
        format!("{who} {what} JUPE for {server}, expiring at {expire}: {reason}")
    }

    fn kind(badchan: bool) -> &'static str {
        if badchan { "BADCHAN" } else { "GLINE" }
    }
}

/// A G-line's mask as IRCu prints it: `user@host`, or the channel or `$R` mask.
pub fn gline_mask(g: &Gline) -> String {
    match &g.host {
        Some(h) => format!("{}@{h}", g.user),
        None => g.user.clone(),
    }
}

#[cfg(test)]
mod tests;
