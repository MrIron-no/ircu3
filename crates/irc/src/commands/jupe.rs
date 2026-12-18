//! `JUPE [[+|-]<server> * <expire> :<reason>]` — IRCu `m_jupe.c` `mo_jupe` (line 190): lists or sets server jupes.
//!
//! A client that is not an operator gets `m_not_oper`'s `481` (`parse.c` `msgtab`). `JUPE` lists every jupe and `JUPE
//! <server>` (no `+`/`-`) that one (`jupe_list`, `jupe.c` 352-389): `282 <server> <expire> * <+|-> :<reason>` per
//! jupe, then `283`; an unknown one is `514` alone. Setting needs `CONFIG_OPERCMDS` (`517`) and three parameters
//! (`461`): `JUPE ±<server> * <expire> :<reason>` is a jupe of the network (`JUPE`, else `481`), submitted as
//! `JupeSet`, which core apply checks (a mesh member cannot be juped: the node refuses `cannot jupe a mesh
//! member`, answered `437`) and keeps with the operator's nick, which every server's notices name (replicated now,
//! effective at the P10 border). A new jupe's expiry is `(0, 7 days]` from now (`515 <expire>`); an existing one is
//! only (de)activated (`jupe_activate`/`jupe_deactivate`). Notices: `SNO_NETWORK` (`server/bans.rs`).
//!
//! **Removed local forms** (bans are always network-wide): a local jupe, `JUPE ±<server>
//! <expire> :<reason>` (IRCu's `parc == 4` branch) or `JUPE ±<server> <server> <expire> :<reason>` naming this or
//! another server, answers `481` `ERR_NOPRIVILEGES` after the parse (`517`, `461`, `402` for an unknown server):
//! what ircu2 answers an operator without `LOCAL_JUPE` naming this server (`mo_jupe` 236-237), a privilege no ircu3
//! operator holds any more. ircu2's `parc == 4` form checks no privilege and a remote target is forwarded there;
//! ircu3 refuses every local form alike, here.
//!
//! `STATS J` is IRCu's: the network's nick jupes (`commands/stats.rs`); server jupes are listed by `JUPE` only.

use ircu3_core::oper::{Authority, Target};
use ircu3_core::privs::Priv;
use ircu3_core::rules;
use ircu3_node::io::InjectOp;

use crate::commands::common::names;
use crate::line::IrcLine;
use crate::numeric;
use crate::server::{ConnId, Server};

/// `JUPE`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    let (s, n) = names(server, conn);
    let Some(oper) = server.oper_of(conn) else {
        server.reply(conn, vec![numeric::err_noprivileges(&s, &n)]);
        return;
    };
    let lines = mo_jupe(server, conn, &s, &n, oper, &line.params);
    if !lines.is_empty() {
        server.reply(conn, lines);
    }
}

fn mo_jupe(
    server: &mut Server,
    conn: ConnId,
    s: &str,
    n: &str,
    oper: Authority,
    p: &[String],
) -> Vec<IrcLine> {
    let Some(first) = p.first() else {
        return list(server, s, n, None);
    };
    let (active, name) = if let Some(rest) = first.strip_prefix('+') {
        (true, rest)
    } else if let Some(rest) = first.strip_prefix('-') {
        (false, rest)
    } else {
        return list(server, s, n, Some(first));
    };
    if !server.config().config_opercmds {
        return vec![numeric::err_disabled(s, n, "JUPE")];
    }
    let parc = p.len() + 1;
    let (target, expire_word, reason) = match parc {
        4 => (None, p[1].as_str(), p[2].as_str()),
        5.. => (Some(p[1].as_str()), p[2].as_str(), p[3].as_str()),
        _ => return vec![numeric::err_needmoreparams(s, n, "JUPE")],
    };
    // `atoi`: leading digits, else 0.
    let expire: i64 = expire_word
        .trim_start()
        .chars()
        .take_while(char::is_ascii_digit)
        .collect::<String>()
        .parse()
        .unwrap_or(0);
    match target {
        Some("*") => {}
        Some(t) if server.find_server(t).is_none() => {
            return vec![numeric::err_nosuchserver(s, n, t)];
        }
        // A removed local form (see the module docs): ircu2's answer without `LOCAL_JUPE`.
        _ => return vec![numeric::err_noprivileges(s, n)],
    }
    if !oper.may(Priv::Jupe, Target::Network) {
        return vec![numeric::err_noprivileges(s, n)];
    }
    let now = server.now_ms();
    let key = name.to_ascii_lowercase();
    let exists = server
        .state()
        .jupes
        .get(&key)
        .is_some_and(|j| j.expire_ms > now);
    if !exists && let Some(err) = expire_error(s, n, expire) {
        return vec![err];
    }
    if is_member(server, name) {
        return vec![numeric::err_unavailresource(s, n, name, MEMBER)];
    }
    let Some(session) = server.session_of(conn) else {
        return Vec::new();
    };
    let op = InjectOp::Jupe {
        session,
        server: name.to_string(),
        reason: reason.to_string(),
        expire_ms: now.saturating_add(u64::try_from(expire).unwrap_or(0).saturating_mul(1000)),
        active,
    };
    server.inject(conn, name, op);
    Vec::new()
}

/// The node's refusal text for a mesh member (`ParityRefusal::MeshMember`).
const MEMBER: &str = "cannot jupe a mesh member";

/// `name` is a member of the mesh, by member name or client-facing name (core apply checks the signed config's
/// members again).
fn is_member(server: &Server, name: &str) -> bool {
    let network = server.node().network();
    network.members.iter().any(|m| {
        m.name.eq_ignore_ascii_case(name) || server.server_name_of(m.id).eq_ignore_ascii_case(name)
    })
}

/// `515 <expire> :Bad expire time` unless `expire` (seconds from now) is in `(0, JUPE_MAX_EXPIRE]` (`jupe_add`
/// 145-150).
fn expire_error(s: &str, n: &str, expire: i64) -> Option<IrcLine> {
    let max = i64::try_from(rules::JUPE_MAX_EXPIRE_MS / 1000).unwrap_or(i64::MAX);
    (expire <= 0 || expire > max).then(|| numeric::err_badexpire(s, n, &expire.to_string()))
}

/// The `282` lines of every jupe (`JUPE`).
fn jupe_lines(server: &Server, s: &str, n: &str, name: Option<&str>) -> Vec<IrcLine> {
    let now = server.now_ms();
    server
        .state()
        .jupes
        .values()
        .filter(|j| j.expire_ms > now)
        .filter(|j| name.is_none_or(|x| x.eq_ignore_ascii_case(&j.server)))
        .map(|j| {
            numeric::rpl_jupelist(
                s,
                n,
                &j.server,
                j.expire_ms / 1000,
                "*",
                rules::jupe_active(j, now),
                &j.reason,
            )
        })
        .collect()
}

/// `jupe_list`.
fn list(server: &Server, s: &str, n: &str, name: Option<&str>) -> Vec<IrcLine> {
    let mut out = jupe_lines(server, s, n, name);
    if let (Some(name), true) = (name, out.is_empty()) {
        return vec![numeric::err_nosuchjupe(s, n, name)];
    }
    out.push(numeric::rpl_endofjupelist(s, n));
    out
}

#[cfg(test)]
mod tests;
