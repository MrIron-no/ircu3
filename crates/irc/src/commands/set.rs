//! `SET <feature> [<value>]` — IRCu `m_set.c` `mo_set` (line 100) → `ircd_features.c` `feature_set` (line 508); with
//! the feature table GET (`get.rs`), RESET (`reset.rs`) and STATS `f`/`F` (`stats.rs`) share.
//!
//! Operator-only (`m_not_oper`'s `481`); SET and RESET need `PRIV_SET` (`481`), which IRCu's default privileges do
//! not grant (`set = true` in the `[[oper]]` block's privileges). `461` without a feature name; `493 <name> :No such
//! feature` for a name this server does not know (case-sensitive, as IRCu's `strcmp`); a boolean takes IRCu's
//! prefixes of `TRUE`/`YES`/`1`/`ON` and `FALSE`/`NO`/`0`/`OFF` (`494 <value> :Bad value for feature <name>` else);
//! `SET <name>` alone resets it. The answer is GET's `284`.
//!
//! **Local features** are this server's settings from node.toml, changed in memory until the next REHASH or restart
//! re-reads the file (as IRCu's `F:` lines): the `HIS_*` features (`[his]`, IRCu's names and defaults, including
//! `HIS_STATS_<letter>` and `HIS_STATS_IAUTH`), `CONNEXIT_NOTICES` and `CONFIG_OPERCMDS`. **Network features**
//! (`HOST_HIDING`, `HIDDEN_HOST`, `HIDDEN_IP`) come from the signed network config: GET shows them,
//! SET and RESET answer that they are changed with `ircd network sign`.

use ircu3_core::privs::Priv;
use ircu3_core::rules;

use crate::commands::common::names;
use crate::config::{HisConfig, HisStats, ServerConfig};
use crate::line::IrcLine;
use crate::numeric;
use crate::server::{ConnId, Server};

/// A feature's value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Value {
    Bool(bool),
    /// `None`: not set (IRCu's `FEAT_NULL` string).
    Str(Option<String>),
}

/// A boolean feature: its name and where it lives in the server config.
type BoolField = (&'static str, fn(&mut ServerConfig) -> &mut bool);

/// IRCu's boolean features this server has (`HIS_STATS_<letter>` follow `HIS_STATS_IAUTH` in [`feature_names`]).
const BOOLS: [BoolField; 21] = [
    ("CONNEXIT_NOTICES", |c| &mut c.connexit_notices),
    ("CONFIG_OPERCMDS", |c| &mut c.config_opercmds),
    ("HIS_SNOTICES", |c| &mut c.his.snotices),
    ("HIS_SNOTICES_OPER_ONLY", |c| &mut c.his.snotices_oper_only),
    ("HIS_DEBUG_OPER_ONLY", |c| &mut c.his.debug_oper_only),
    ("HIS_WALLOPS", |c| &mut c.his.wallops),
    ("HIS_MAP", |c| &mut c.his.map),
    ("HIS_LINKS", |c| &mut c.his.links),
    ("HIS_TRACE", |c| &mut c.his.trace),
    ("HIS_STATS_IAUTH", |c| &mut c.his.stats.iauth),
    ("HIS_WEBIRC", |c| &mut c.his.webirc),
    ("HIS_WHOIS_SERVERNAME", |c| &mut c.his.whois_servername),
    ("HIS_WHOIS_IDLETIME", |c| &mut c.his.whois_idletime),
    ("HIS_WHO_SERVERNAME", |c| &mut c.his.who_servername),
    ("HIS_WHO_HOPCOUNT", |c| &mut c.his.who_hopcount),
    ("HIS_MODEWHO", |c| &mut c.his.modewho),
    ("HIS_BANWHO", |c| &mut c.his.banwho),
    ("HIS_KILLWHO", |c| &mut c.his.killwho),
    ("HIS_REWRITE", |c| &mut c.his.rewrite),
    ("HIS_REMOTE", |c| &mut c.his.remote),
    ("HIS_NETSPLIT", |c| &mut c.his.netsplit),
];

/// IRCu's string features this server has.
const STRS: [&str; 3] = ["HIS_SERVERNAME", "HIS_SERVERINFO", "HIS_URLSERVERS"];

/// Features of the signed network config.
const NETWORK: [&str; 3] = ["HOST_HIDING", "HIDDEN_HOST", "HIDDEN_IP"];

/// Every local feature name, in table order.
pub(crate) fn feature_names() -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for (name, _) in BOOLS {
        out.push(name.to_string());
        if name == "HIS_STATS_IAUTH" {
            out.extend(HisStats::LETTERS.chars().map(|c| format!("HIS_STATS_{c}")));
        }
    }
    out.extend(STRS.iter().map(|s| s.to_string()));
    out
}

/// The value of the local feature `name` in `cfg`, `None` if there is no such feature.
pub(crate) fn get(cfg: &ServerConfig, name: &str) -> Option<Value> {
    let mut copy = cfg.clone();
    access(&mut copy, name).map(|v| v.get())
}

/// IRCu's default of the local feature `name` (`ircd_features.c`), on the network `network`.
pub(crate) fn default_of(network: &str, name: &str) -> Option<Value> {
    let mut d = ServerConfig::new("", network);
    d.his = HisConfig::ircu(network);
    get(&d, name)
}

/// A local feature's place in the config.
enum Slot<'a> {
    Bool(&'a mut bool),
    StatsLetter(&'a mut HisStats, char),
    Str(&'a mut String),
    OptStr(&'a mut Option<String>),
}

impl Slot<'_> {
    fn get(&self) -> Value {
        match self {
            Slot::Bool(b) => Value::Bool(**b),
            Slot::StatsLetter(s, c) => Value::Bool(s.hides(*c)),
            Slot::Str(s) => Value::Str(Some((**s).clone())),
            Slot::OptStr(s) => Value::Str((**s).clone()),
        }
    }

    fn set(self, value: Value) {
        match (self, value) {
            (Slot::Bool(b), Value::Bool(v)) => *b = v,
            (Slot::StatsLetter(s, c), Value::Bool(v)) => {
                s.set(c, v);
            }
            (Slot::Str(s), Value::Str(Some(v))) => *s = v,
            (Slot::OptStr(s), Value::Str(v)) => *s = v,
            _ => {}
        }
    }
}

fn access<'a>(cfg: &'a mut ServerConfig, name: &str) -> Option<Slot<'a>> {
    if let Some((_, field)) = BOOLS.iter().find(|(n, _)| *n == name) {
        return Some(Slot::Bool(field(cfg)));
    }
    if let Some(letter) = name.strip_prefix("HIS_STATS_")
        && let [c] = letter.chars().collect::<Vec<_>>()[..]
        && HisStats::LETTERS.contains(c)
    {
        return Some(Slot::StatsLetter(&mut cfg.his.stats, c));
    }
    match name {
        "HIS_SERVERNAME" => Some(Slot::Str(&mut cfg.his.servername)),
        "HIS_SERVERINFO" => Some(Slot::Str(&mut cfg.his.serverinfo)),
        "HIS_URLSERVERS" => Some(Slot::OptStr(&mut cfg.his.urlservers)),
        _ => None,
    }
}

/// IRCu `feature_set`'s boolean words: a case-insensitive prefix of `TRUE`, `YES`, `1`, or of `ON` (two letters at
/// least); likewise `FALSE`, `NO`, `0`, `OFF`.
fn parse_bool(word: &str) -> Option<bool> {
    let prefix_of =
        |full: &str| word.len() <= full.len() && full[..word.len()].eq_ignore_ascii_case(word);
    if prefix_of("TRUE")
        || prefix_of("YES")
        || prefix_of("1")
        || (word.len() >= 2 && prefix_of("ON"))
    {
        Some(true)
    } else if prefix_of("FALSE")
        || prefix_of("NO")
        || prefix_of("0")
        || (word.len() >= 2 && prefix_of("OFF"))
    {
        Some(false)
    } else {
        None
    }
}

/// The `284` (or notice) GET answers about `name`, or `493`.
pub(crate) fn report(server: &Server, conn: ConnId, name: &str) -> Vec<IrcLine> {
    let (s, nick) = names(server, conn);
    let value = match get(server.config(), name) {
        Some(v) => v,
        None => match network_value(server, name) {
            Some(v) => v,
            None => return vec![numeric::err_nofeature(&s, &nick, name)],
        },
    };
    let text = match value {
        Value::Bool(b) => format!(
            "Boolean value of {name}: {}",
            if b { "TRUE" } else { "FALSE" }
        ),
        Value::Str(Some(v)) => format!("String value of {name}: {v}"),
        Value::Str(None) => format!("String value for {name} not set"),
    };
    vec![numeric::rpl_feature(&s, &nick, &text)]
}

/// A feature of the signed network config.
fn network_value(server: &Server, name: &str) -> Option<Value> {
    let settings = rules::settings(server.state());
    match name {
        "HOST_HIDING" => Some(Value::Bool(settings.host_hiding)),
        "HIDDEN_HOST" => Some(Value::Str(Some(settings.hidden_host.clone()))),
        "HIDDEN_IP" => Some(Value::Str(Some(settings.hidden_ip.clone()))),
        _ => None,
    }
}

/// SET and RESET's checks: an operator with `PRIV_SET`, and a feature name (`461 <command>`).
fn checked<'a>(
    server: &mut Server,
    conn: ConnId,
    line: &'a IrcLine,
    command: &str,
) -> Option<&'a str> {
    let (s, nick) = names(server, conn);
    if !server.may_here(conn, Priv::Set) {
        server.reply(conn, vec![numeric::err_noprivileges(&s, &nick)]);
        return None;
    }
    match line.params.first().filter(|p| !p.is_empty()) {
        Some(name) => Some(name),
        None => {
            server.reply(conn, vec![numeric::err_needmoreparams(&s, &nick, command)]);
            None
        }
    }
}

/// Set (`Some`) or reset (`None`) the feature `name` for `conn`, answering as IRCu.
pub(crate) fn change(server: &mut Server, conn: ConnId, name: &str, value: Option<&str>) {
    let (s, nick) = names(server, conn);
    if NETWORK.contains(&name) {
        let text = format!(
            "*** {name} comes from the signed network config; change it with ircd network sign"
        );
        let mut lines = vec![crate::server::server_notice(&s, &nick, &text)];
        lines.extend(report(server, conn, name));
        server.reply(conn, lines);
        return;
    }
    let network = server.config().network_name.clone();
    let Some(current) = get(server.config(), name) else {
        server.reply(conn, vec![numeric::err_nofeature(&s, &nick, name)]);
        return;
    };
    let new = match (value, &current) {
        (None, _) => default_of(&network, name),
        (Some(v), Value::Bool(_)) => match parse_bool(v) {
            Some(b) => Some(Value::Bool(b)),
            None => {
                server.reply(conn, vec![numeric::err_badfeatvalue(&s, &nick, v, name)]);
                return;
            }
        },
        // An empty value unsets a string that may be unset (`FEAT_NULL`); the others refuse it as IRCu.
        (Some(""), Value::Str(_)) if name != "HIS_URLSERVERS" => {
            server.reply(
                conn,
                vec![numeric::err_badfeatvalue(&s, &nick, "NULL", name)],
            );
            return;
        }
        (Some(""), Value::Str(_)) => Some(Value::Str(None)),
        (Some(v), Value::Str(_)) => Some(Value::Str(Some(v.to_string()))),
    };
    if let Some(new) = new
        && let Some(slot) = access(server.config_mut(), name)
    {
        slot.set(new);
    }
    let lines = report(server, conn, name);
    server.reply(conn, lines);
}

/// `SET`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    let Some(name) = checked(server, conn, line, "SET") else {
        return;
    };
    let value = line.params.get(1).map(String::as_str);
    change(server, conn, name, value);
}

/// `RESET` (`reset.rs`).
pub(crate) fn reset(server: &mut Server, conn: ConnId, line: &IrcLine) {
    let Some(name) = checked(server, conn, line, "RESET") else {
        return;
    };
    change(server, conn, name, None);
}

#[cfg(test)]
mod tests;
