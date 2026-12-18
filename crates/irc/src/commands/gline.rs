//! `GLINE [[!][+|-]<mask> [* [<expire> [:<reason>]]]]` — IRCu `m_gline.c`: `m_gline` (line 652, users: listing only)
//! and `mo_gline` (line 379, operators).
//!
//! G-lines are always network-wide: ircu3 has no local G-lines and
//! no local (de)activation of a global G-line.
//!
//! **Listing** (`gline_list`, `gline.c` 1293-1440): `GLINE` lists every G-line (operators; a user gets `512` with an
//! empty mask), `GLINE <mask>` those matching it: an IP or CIDR mask by numeric containment (anyone), otherwise a
//! pattern over the G-lines' masks (operators) or an exact host (users). `280` per G-line (server `*`), then `281`;
//! nothing found is `512` alone.
//!
//! **Setting** (`mo_gline` 393-650, then `gline_add`/`gline_modify`). The action prefix: `+` activates (adds), `-`
//! deactivates, none modifies. `!` overrides the mask checks with `WIDE_GLINE`. IRCu's parse runs unchanged: `461` for
//! missing parameters, `515 <word> :Bad expire time` for an expiry that is no number, `402` for an unknown target
//! (and for `>`/`<` with `*`). Then a G-line (target `*`; `CONFIG_OPERCMDS` else `517`, `GLINE` else `481`): one that
//! does not exist needs `+`/`-`, an expiry and a reason (else `512`), passes `gline_add`'s checks (`518` too long,
//! `520` too wide unless `!` overrides a wildcard mask, `519 <n>` when it would hit [`GLINE_MAX_USER_COUNT`] users or
//! more without `!`, `515 <expire>` outside `(now, now + 7 days]`) and is submitted as `GlineSet`, which
//! core apply checks and enforces on every server; an existing one is modified the same way (an expiry of 0 and
//! an empty reason mean "not given", `gline_modify`).
//!
//! **Removed local forms**: a target server instead of `*` (`GLINE <mask> <server> <expire> :<reason>`, `GLINE
//! ±<mask> [<server>] <expire> :<reason>`) and `GLINE >mask` / `GLINE <mask` (local activation state) answer `481`
//! `ERR_NOPRIVILEGES` after the parse: what ircu2 answers an operator without `LOCAL_GLINE` (`mo_gline` 584-585,
//! 608-610), a privilege no ircu3 operator holds any more. ircu2 answers `512` for a missing G-line before checking
//! the privilege in the `>`/`<` form, and forwards a change for another server there; ircu3 refuses every local form
//! alike, here.
//!
//! The operator gets no reply on success (IRCu's): the server notices tell (`SNO_GLINE`).

use ircu3_core::hlc::Stamp;
use ircu3_core::ids::ServerId;
use ircu3_core::ipmask;
use ircu3_core::oper::{Authority, Target};
use ircu3_core::privs::Priv;
use ircu3_core::rules::{self, casefold_rfc1459, mask_matches_folded};
use ircu3_core::state::Gline;
use ircu3_node::io::InjectOp;

use crate::bans::{
    self, GLINE_MAX_USER_COUNT, MAX_BADCHAN_MASK, MAX_REALNAME_MASK, MAX_USERHOST_MASK, MaskCheck,
    canon_userhost,
};
use crate::commands::common::names;
use crate::line::IrcLine;
use crate::numeric::{self, GlineEntry};
use crate::server::{ConnId, Server};

/// IRCu's `enum GlineAction`; `LocalActivate`/`LocalDeactivate` (`>`/`<`) are parsed only to be refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    Modify,
    Activate,
    Deactivate,
    LocalActivate,
    LocalDeactivate,
}

impl Action {
    fn from_prefix(c: char) -> Action {
        match c {
            '+' => Action::Activate,
            '-' => Action::Deactivate,
            '>' => Action::LocalActivate,
            '<' => Action::LocalDeactivate,
            _ => Action::Modify,
        }
    }
}

/// The operator setting a G-line, as the checks need it.
struct Setter {
    server: String,
    nick: String,
    oper: Authority,
}

impl Setter {
    fn reply(&self, line: IrcLine) -> Vec<IrcLine> {
        vec![line]
    }

    fn need_more(&self) -> Vec<IrcLine> {
        self.reply(numeric::err_needmoreparams(
            &self.server,
            &self.nick,
            "GLINE",
        ))
    }

    fn no_privileges(&self) -> Vec<IrcLine> {
        self.reply(numeric::err_noprivileges(&self.server, &self.nick))
    }
}

/// `GLINE`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    let (s, nick) = names(server, conn);
    let Some(oper) = server.oper_of(conn) else {
        // `m_gline`: users may only look.
        let lines = match line.params.first() {
            None => vec![numeric::err_nosuchgline(&s, &nick, "")],
            Some(mask) => list(server, &s, &nick, Some(mask), false),
        };
        server.reply(conn, lines);
        return;
    };
    let setter = Setter {
        server: s,
        nick,
        oper,
    };
    let lines = mo_gline(server, conn, &setter, &line.params);
    if !lines.is_empty() {
        server.reply(conn, lines);
    }
}

/// An expiry offset in seconds as IRCu's `strtol(…, &end, 10)` with `*end == '\0'`.
fn parse_expire(word: &str) -> Option<i64> {
    if word.is_empty() {
        return Some(0);
    }
    word.trim_start().parse().ok()
}

/// `mo_gline`.
fn mo_gline(server: &mut Server, conn: ConnId, who: &Setter, p: &[String]) -> Vec<IrcLine> {
    let (s, n) = (who.server.as_str(), who.nick.as_str());
    let Some(first) = p.first() else {
        return list(server, s, n, None, true);
    };
    let mut mask = first.as_str();
    let mut force = false;
    if let Some(m) = mask.strip_prefix('!') {
        mask = m;
        force = who.oper.has(Priv::WideGline);
    }
    let action = mask
        .chars()
        .next()
        .map_or(Action::Modify, Action::from_prefix);
    if action != Action::Modify {
        mask = &mask[1..];
    }
    let parc = p.len() + 1;
    let mut action = action;
    let mut target: Option<&str> = None;
    let mut expire: Option<i64> = None;
    let mut reason: Option<&str> = None;
    let bad_expire = |w: &str| vec![numeric::err_badexpire(s, n, w)];
    match action {
        Action::Modify => {
            if parc == 2 {
                return list(server, s, n, Some(mask), true);
            }
            if parc < 4 {
                return who.need_more();
            }
            target = Some(&p[1]);
            let Some(e) = parse_expire(&p[2]) else {
                return bad_expire(&p[2]);
            };
            expire = Some(e);
            if parc > 4 {
                reason = p.last().map(String::as_str);
            }
            if p[1] != "*" {
                if reason.is_none() {
                    return who.need_more();
                }
                action = Action::Activate;
            }
        }
        Action::LocalActivate | Action::LocalDeactivate => {
            if parc > 2 {
                if p[1] == "*" {
                    return vec![numeric::err_nosuchserver(s, n, &p[1])];
                }
                target = Some(&p[1]);
            }
        }
        Action::Activate | Action::Deactivate => {
            if parc < 3 {
                return who.need_more();
            }
            if parc > 3 {
                reason = p.last().map(String::as_str);
                let word = &p[p.len() - 2];
                let Some(e) = parse_expire(word) else {
                    return bad_expire(word);
                };
                expire = Some(e);
                if parc > 4 {
                    target = Some(&p[1]);
                }
            } else {
                if p[1] != "*" {
                    return who.need_more();
                }
                target = Some(&p[1]);
            }
        }
    }
    if mask.is_empty() {
        return who.need_more();
    }
    // `None`: global (`*`).
    let acptr: Option<ServerId> = match target {
        None => Some(server.node().origin().server),
        Some("*") => None,
        Some(t) => match server.find_server(t) {
            Some(id) => Some(id),
            None => return vec![numeric::err_nosuchserver(s, n, t)],
        },
    };
    if matches!(action, Action::LocalActivate | Action::LocalDeactivate) || acptr.is_some() {
        // A removed local form (see the module docs): ircu2's answer without `LOCAL_GLINE`.
        return who.no_privileges();
    }
    let now_secs = server.now_unix();
    let expire_abs = expire.map(|e| now_secs.saturating_add(e));
    let canon = canonical(mask);
    let now_ms = server.now_ms();
    let key = gline_key(&canon);
    let existing = key
        .as_ref()
        .and_then(|k| server.state().glines.get(k))
        .filter(|g| rules::gline_alive(g, now_ms))
        .cloned();
    if existing.is_none() && (action == Action::Modify || reason.is_none() || expire.is_none()) {
        return vec![numeric::err_nosuchgline(s, n, mask)];
    }
    if !server.config().config_opercmds {
        return vec![numeric::err_disabled(s, n, "GLINE")];
    }
    if !who.oper.may(Priv::Gline, Target::Network) {
        return who.no_privileges();
    }
    if let Some(e) = expire_abs
        && let Some(err) = expire_error(s, n, e, now_secs)
    {
        return vec![err];
    }
    // A change without `+`/`-` leaves the activity to whatever it is when the event applies (`gline_modify`'s
    // `GLINE_MODIFY`), so a concurrent (de)activation elsewhere is not undone.
    let active = match action {
        Action::Activate => Some(true),
        Action::Deactivate => Some(false),
        _ => None,
    };
    if existing.is_none()
        && let Some(err) = add_checks(server, who, &canon, force)
    {
        return err;
    }
    let Some(me_session) = server.session_of(conn) else {
        return Vec::new();
    };
    let op = InjectOp::Gline {
        session: me_session,
        mask: canon.clone(),
        reason: reason.unwrap_or("").to_string(),
        expire_ms: expire_abs.map_or(0, secs_to_ms),
        lifetime_ms: 0,
        active,
    };
    server.inject(conn, &canon, op);
    Vec::new()
}

fn secs_to_ms(secs: i64) -> u64 {
    u64::try_from(secs).unwrap_or(0).saturating_mul(1000)
}

/// `515 <expire> :Bad expire time` unless `expire` is in `(now, now + GLINE_MAX_EXPIRE]` (`gline_add` 590-598).
fn expire_error(s: &str, n: &str, expire: i64, now: i64) -> Option<IrcLine> {
    let max = i64::try_from(rules::GLINE_MAX_EXPIRE_MS / 1000).unwrap_or(i64::MAX);
    (expire <= now || expire > now.saturating_add(max))
        .then(|| numeric::err_badexpire(s, n, &expire.to_string()))
}

/// The mask as stored: `user@host` (a bare host is `*@host`, `canon_userhost`), or a channel or `$` mask as given.
pub(crate) fn canonical(mask: &str) -> String {
    if mask.starts_with(['#', '&', '$']) {
        return mask.to_string();
    }
    match canon_userhost(mask) {
        (u, Some(h)) => format!("{u}@{h}"),
        (u, None) => u.to_string(),
    }
}

/// The state key of `mask` (`None` for a mask no G-line can have).
pub(crate) fn gline_key(mask: &str) -> Option<String> {
    rules::make_gline(mask, "", 0, 0, true, "", Stamp::ZERO).map(|g| g.key())
}

/// `gline_add`'s checks of a new G-line (`gline.c` 536-585) for an operator of this server (IRCu `MyUser`): `518`,
/// `520`, `519`.
fn add_checks(server: &Server, who: &Setter, mask: &str, force: bool) -> Option<Vec<IrcLine>> {
    let (s, n) = (who.server.as_str(), who.nick.as_str());
    if mask.starts_with(['#', '&']) {
        if mask.len() > MAX_BADCHAN_MASK {
            return Some(vec![numeric::err_longmask(s, n)]);
        }
        return None;
    }
    if let Some(rest) = mask.strip_prefix('$') {
        if !rest.starts_with('R') {
            // IRCu notices "smoking the sweet leaf" and drops it; ircu3 answers 512.
            return Some(vec![numeric::err_nosuchgline(s, n, mask)]);
        }
        let real = &rest[1..];
        if real.len() >= MAX_REALNAME_MASK {
            return Some(vec![numeric::err_longmask(s, n)]);
        }
        let count = bans::count_realnames(server.state(), real);
        if count >= GLINE_MAX_USER_COUNT && !force {
            return Some(vec![numeric::err_toomanyusers(s, n, count)]);
        }
        return None;
    }
    if mask.len() > MAX_USERHOST_MASK {
        return Some(vec![numeric::err_longmask(s, n)]);
    }
    let host = canon_userhost(mask).1.unwrap_or("");
    match bans::gline_checkmask(host) {
        MaskCheck::Overridable if force => {}
        MaskCheck::Approved => {}
        _ => return Some(vec![numeric::err_masktoowide(s, n, mask)]),
    }
    let count = bans::count_users(server.state(), mask);
    if count >= GLINE_MAX_USER_COUNT && !force {
        return Some(vec![numeric::err_toomanyusers(s, n, count)]);
    }
    None
}

/// One G-line for `280`/`247`.
pub(crate) fn entry(g: &Gline, now_ms: u64) -> GlineEntry<'_> {
    GlineEntry {
        mask: bans::gline_mask(g),
        expire: g.expire_ms / 1000,
        lastmod: g.lastmod.wall_ms / 1000,
        lifetime: g.lifetime_ms / 1000,
        active: g.active && g.expire_ms > now_ms,
        reason: &g.reason,
    }
}

/// Every G-line kept at `now_ms`.
pub(crate) fn all_glines(server: &Server, now_ms: u64) -> Vec<&Gline> {
    server
        .state()
        .glines
        .values()
        .filter(|g| rules::gline_alive(g, now_ms))
        .collect()
}

/// `gline_list` (see the module docs).
pub(crate) fn list(
    server: &Server,
    s: &str,
    n: &str,
    mask: Option<&str>,
    is_oper: bool,
) -> Vec<IrcLine> {
    let now = server.now_ms();
    let all = all_glines(server, now);
    let fold = |x: &str| casefold_rfc1459(x);
    let pick: Vec<&Gline> = match mask {
        None => all,
        Some(m) if m.starts_with(['#', '&']) => all
            .into_iter()
            .filter(|g| g.badchan)
            .filter(|g| {
                if is_oper {
                    mask_matches_folded(&fold(m), &fold(&g.user))
                } else {
                    fold(m) == fold(&g.user)
                }
            })
            .collect(),
        Some(m) => {
            let (user, host) = canon_userhost(m);
            let numeric = host
                .filter(|h| !h.contains(['*', '?']) && !user.starts_with('$'))
                .and_then(ipmask::ipmask_parse);
            all.into_iter()
                .filter(|g| !g.badchan)
                .filter(|g| {
                    let user_ok = || mask_matches_folded(&fold(user), &fold(&g.user));
                    if let Some((q, _)) = &numeric {
                        return g
                            .addr
                            .as_ref()
                            .is_some_and(|a| a.bits <= q.bits && a.contains(&q.addr))
                            && user_ok();
                    }
                    match (host, &g.host) {
                        (Some(h), Some(gh)) if is_oper => {
                            mask_matches_folded(&fold(h), &fold(gh)) && user_ok()
                        }
                        (Some(h), Some(gh)) => fold(h) == fold(gh) && user_ok(),
                        (None, None) => {
                            if is_oper {
                                user_ok()
                            } else {
                                fold(user) == fold(&g.user)
                            }
                        }
                        _ => false,
                    }
                })
                .collect()
        }
    };
    if let (Some(m), true) = (mask, pick.is_empty()) {
        return vec![numeric::err_nosuchgline(s, n, m)];
    }
    let mut out: Vec<IrcLine> = pick
        .into_iter()
        .map(|g| numeric::rpl_glist(s, n, &entry(g, now)))
        .collect();
    out.push(numeric::rpl_endofglist(s, n));
    out
}

#[cfg(test)]
mod tests;
