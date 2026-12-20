//! The `STATS` queries of the signed network config and of the servers this one sees (ircu3; operators only): one
//! `249` line per item with fixed columns, the first token naming the query, `*` for a value that is absent and
//! comma-separated lists; and IRCu's `v`/`V` (`s_stats.c` 453-500 `stats_servers_verbose`, `236`).
//!
//! | Query | Columns |
//! | --- | --- |
//! | `N`, `netconfig` | `N <network> <version> <head12> <signed-unix> <admin-key-fp12> <members> <links> <classes> <services> <on-disk>` |
//! | `M`, `members` | `M <id> <name> <role> <votes> <mesh-address> <client-address> <reachable> <side>` |
//! | `operclasses` | `operclass <name> <scope> <privileges>` |
//! | `settings` [`all`] | `setting <table.key> <value>` |
//! | `limits` | `limit <key> <value> <default>` |
//! | `p10` | `p10 <gateway-member> <peer-name> <uworld> <uplinks> <network-features>` |
//! | `services` | `service <member> <linked> <max-pseudo-users> <umodes> <oper-classes> <nicks> <scopes>` |
//! | `quorum` | `quorum <suspend-ms> <floor-votes> <votes-total> <votes-reachable>` |
//! | `netchain` | `netchain <version> <head12> <parent12> <signed-unix>` |
//!
//! - `<head12>`, `<parent12>`: the first 12 hex digits of a chain entry's id (a merge entry lists each parent).
//!   `<signed-unix>`: the signing time in Unix seconds, read from the version `ircd network sign` gives a config (its
//!   signing time in Unix milliseconds); `*` for a version set by hand (below 10^12) and for a merge entry, which
//!   nobody signed. `<admin-key-fp12>`: the first 12 hex digits of the admin key that must sign the next config.
//!   `<on-disk>`: whether this server's `network.toml` describes the running config (`same`, `differs`; the version
//!   and admin key, which the file does not carry, left aside), `none` without a file.
//! - Without a signed config, `N` and `M` show the start-up network, the operator classes and limits their
//!   defaults.
//! - `M`: the members of the effective config, linked or not, in its order. `<reachable>`: this server hears it
//!   now; `<side>`: `here` while it is on this server's side of a split (every member while none was seen), else
//!   `away`.
//! - `settings`: the signed `[settings]` and this server's `[his]` (`node.toml`, the `HIS_*` features `STATS F`
//!   lists) that differ from the default; `settings all` (short for `settings <server> all`) every value. A string value may hold spaces: it is the last
//!   column.
//! - `services`: `<linked>` is whether the member is visible from here; `<umodes>` the letters its pseudo-users may
//!   carry.
//! - `quorum`: the votes of every member of the effective config, and of those reachable now.
//! - `netchain`: the last ten entries, newest first.
//!
//! **`v`/`V`** list this server, the visible mesh members and the P10 servers behind a visible border, with ircu2's
//! columns, mapped so:
//! - uplink and hops: the walk LINKS shows (`commands::servers::walk`), the P10 tree under its border;
//! - flags: `B` a P10 server still bursting, `A` never (ircu3 does not track a burst acknowledgement), `H` a hub,
//!   `S` a service member or a P10 service, `6` a member whose mesh address is IPv6 or a P10 server flagged so, `Z` a
//!   mesh link (always TLS; not this server itself) or a P10 server flagged so;
//! - numeric: a mesh member's P10 numeric when the network has a P10 border (`*` without), then its mesh id; a P10
//!   server's numeric, then its integer form;
//! - lag: seconds since the member's latest beacon (0 for this server and P10 servers); RTT, Up and Down: 0, as
//!   ircu2 shows them without AsLL, since ircu3 measures no round trip;
//! - users: the visible users of the server; max: the client capacity the mesh announces to P10 (`]]]`, 262143)
//!   for a member, 0 for a P10 server (not kept);
//! - proto: the mesh protocol of this server's direct link to the member (this server's own for itself, 0 for a
//!   member it has no direct link to), a P10 server's `P10`/`J10` number;
//! - link TS: when this server's direct link to the member was established (this server's start for itself, 0
//!   without a direct link), a P10 server's link timestamp;
//! - info: the description LINKS shows.

use std::collections::BTreeMap;

use ircu3_core::encoding::hex32;
use ircu3_core::netconfig::{self, ChainEntry, NetConfig, NetLimits, NetQuorum, NetSettings};
use ircu3_core::oper::OperScope;
use ircu3_core::p10::MAX_CLIENT_NUMERIC;
use ircu3_core::rules;
use ircu3_node::config::Role;

use crate::commands::query::SERVER_INFO;
use crate::commands::servers::{mask_matches_name, mesh, p10_tree, walk};
use crate::line::IrcLine;
use crate::numeric::{self, text_reply};
use crate::server::Server;
use crate::server::config_notice::head12;

/// ircu2's `RPL_STATSVERBOSE` (Undernet, `STATS v`/`V`).
pub(super) const RPL_STATSVERBOSE: &str = "236";

/// How many chain entries `netchain` shows.
const NETCHAIN_ENTRIES: usize = 10;

/// A version from 10^12 on is a signing time in Unix milliseconds (from September 2001).
const SIGNING_TIME_FROM: u64 = 1_000_000_000_000;

fn line(s: &str, n: &str, text: String) -> IrcLine {
    text_reply(s, numeric::RPL_STATSDEBUG, n, &[], &text)
}

/// `items` comma-separated, `*` for none.
fn list<I: IntoIterator<Item = T>, T: AsRef<str>>(items: I) -> String {
    let joined = items
        .into_iter()
        .map(|i| i.as_ref().to_string())
        .collect::<Vec<_>>()
        .join(",");
    if joined.is_empty() {
        "*".into()
    } else {
        joined
    }
}

fn opt(value: Option<&str>) -> &str {
    value.filter(|v| !v.is_empty()).unwrap_or("*")
}

fn yes(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}

/// The signing time a version stands for, in Unix seconds.
fn signed_unix(version: u64) -> String {
    if version >= SIGNING_TIME_FROM {
        (version / 1000).to_string()
    } else {
        "*".into()
    }
}

fn role(r: Role) -> &'static str {
    match r {
        Role::Hub => "hub",
        Role::Leaf => "leaf",
        Role::Service => "service",
        Role::Gateway => "gateway",
    }
}

/// `file` (`network.toml`, which carries no version or admin key) describes `running`.
fn same_as_file(file: &NetConfig, running: &NetConfig) -> bool {
    let mut file = file.clone();
    file.version = running.version;
    file.admin_key = running.admin_key;
    file == *running
}

/// `N`: the config this server runs, in one line.
pub(super) fn netconfig(server: &Server, s: &str, n: &str, out: &mut Vec<IrcLine>) {
    let state = server.state();
    let network = server.node().network();
    let on_disk = match (&server.config().network_file, &state.network) {
        (None, _) => "none",
        (Some(file), Some(running)) if !same_as_file(file, running) => "differs",
        (Some(_), _) => "same",
    };
    let text = match &state.network {
        Some(c) => {
            let head = netconfig::chain_head_id(&state.network_chain).map(|id| head12(&id));
            let signed = match state.network_chain.last() {
                Some(ChainEntry::Signed { .. }) => signed_unix(c.version),
                _ => "*".into(),
            };
            format!(
                "N {} {} {} {signed} {} {} {} {} {} {on_disk}",
                c.name,
                c.version,
                opt(head.as_deref()),
                &hex32(&c.admin_key)[..12],
                c.members.len(),
                c.links.len(),
                c.oper_classes.len(),
                c.services.len(),
            )
        }
        None => format!(
            "N {} * * * * {} {} {} 0 {on_disk}",
            network.name,
            network.members.len(),
            network.links.len(),
            rules::oper_classes(state).len(),
        ),
    };
    out.push(line(s, n, text));
}

/// `M`: one line per member of the effective config.
pub(super) fn members(server: &Server, s: &str, n: &str, out: &mut Vec<IrcLine>) {
    let node = server.node();
    let me = node.origin().server;
    let reachable = node.reachable();
    let side = &server.state().side;
    for m in &node.network().members {
        let here = side.as_ref().is_none_or(|side| side.contains(&m.id));
        out.push(line(
            s,
            n,
            format!(
                "M {} {} {} {} {} {} {} {}",
                m.id.0,
                m.name,
                role(m.role),
                m.votes(),
                opt(m.address.as_deref()),
                opt(m.client_address.as_deref()),
                yes(m.id == me || reachable.contains(&m.id)),
                if here { "here" } else { "away" },
            ),
        ));
    }
}

/// `operclasses`: the operator classes, privileges by name.
pub(super) fn operclasses(server: &Server, s: &str, n: &str, out: &mut Vec<IrcLine>) {
    let state = server.state();
    let network = server.node().network();
    for class in rules::oper_classes(state).iter() {
        let scope = match &class.scope {
            OperScope::Network => "network".to_string(),
            OperScope::Servers(ids) => list(ids.iter().map(|&id| {
                network
                    .member_by_id(id)
                    .map_or_else(|| format!("#{}", id.0), |m| m.name.clone())
            })),
        };
        let privs = list(class.privs.iter().map(|p| p.name().to_ascii_lowercase()));
        out.push(line(
            s,
            n,
            format!("operclass {} {scope} {privs}", class.name),
        ));
    }
}

/// `settings [all]`: the signed `[settings]` and this server's `[his]`, those changed from the default or all.
pub(super) fn settings(
    server: &Server,
    s: &str,
    n: &str,
    param: Option<&str>,
    out: &mut Vec<IrcLine>,
) {
    use crate::commands::set::{Value, default_of, feature_names, get};
    let all = param.is_some_and(|p| p.eq_ignore_ascii_case(super::SETTINGS_ALL));
    let mut rows: Vec<(String, String, bool)> = Vec::new();
    let NetSettings {
        host_hiding,
        hidden_host,
        hidden_ip,
    } = &*rules::settings(server.state());
    let d = NetSettings::default();
    rows.push((
        "settings.host_hiding".into(),
        host_hiding.to_string(),
        *host_hiding != d.host_hiding,
    ));
    rows.push((
        "settings.hidden_host".into(),
        hidden_host.clone(),
        *hidden_host != d.hidden_host,
    ));
    rows.push((
        "settings.hidden_ip".into(),
        hidden_ip.clone(),
        *hidden_ip != d.hidden_ip,
    ));
    let cfg = server.config();
    for name in feature_names() {
        let Some(key) = his_key(&name) else {
            continue;
        };
        let Some(value) = get(cfg, &name) else {
            continue;
        };
        let changed = Some(&value) != default_of(&cfg.network_name, &name).as_ref();
        let shown = match value {
            Value::Bool(b) => b.to_string(),
            Value::Str(v) => opt(v.as_deref()).to_string(),
        };
        rows.push((key, shown, changed));
    }
    for (key, value, changed) in rows {
        if all || changed {
            out.push(line(s, n, format!("setting {key} {value}")));
        }
    }
}

/// The `node.toml` key of a `HIS_*` feature: `HIS_TRACE` is `his.trace`, `HIS_STATS_k` `his.stats.k`,
/// `HIS_STATS_IAUTH` `his.stats.iauth`; `None` for another feature.
fn his_key(feature: &str) -> Option<String> {
    let rest = feature.strip_prefix("HIS_")?;
    Some(match rest.strip_prefix("STATS_") {
        Some("IAUTH") => "his.stats.iauth".into(),
        Some(letter) => format!("his.stats.{letter}"),
        None => format!("his.{}", rest.to_ascii_lowercase()),
    })
}

/// `limits`: each limit, its value and IRCu's default.
pub(super) fn limits(server: &Server, s: &str, n: &str, out: &mut Vec<IrcLine>) {
    let limits = server
        .state()
        .network
        .as_ref()
        .map(|c| c.limits)
        .unwrap_or_default();
    let NetLimits { nicklen } = limits;
    let d = NetLimits::default();
    out.push(line(s, n, format!("limit nicklen {nicklen} {}", d.nicklen)));
}

/// `p10`: the P10 border, in one line (every column `*` without one).
pub(super) fn p10(server: &Server, s: &str, n: &str, out: &mut Vec<IrcLine>) {
    let text = match server.p10_config() {
        Some(p) => format!(
            "p10 {} {} {} {} {}",
            p.gateway,
            p.name,
            list(&p.uworld),
            list(&p.uplinks),
            if p.network_features { "on" } else { "off" },
        ),
        None => "p10 * * * * *".to_string(),
    };
    out.push(line(s, n, text));
}

/// `services`: one line per service grant.
pub(super) fn services(server: &Server, s: &str, n: &str, out: &mut Vec<IrcLine>) {
    let Some(config) = server.state().network.as_ref() else {
        return;
    };
    let network = server.node().network();
    let visible = server.linked_servers();
    for g in &config.services {
        let linked = network
            .member_by_name(&g.member)
            .is_some_and(|m| visible.contains(&m.id));
        out.push(line(
            s,
            n,
            format!(
                "service {} {} {} {} {} {} {}",
                g.member,
                yes(linked),
                g.max_pseudo_users,
                opt(Some(&g.umodes)),
                list(&g.oper_classes),
                list(&g.nicks),
                list(g.scopes.iter().map(|sc| sc.name())),
            ),
        ));
    }
}

/// `quorum`: the recovery parameters and the votes, in one line.
pub(super) fn quorum(server: &Server, s: &str, n: &str, out: &mut Vec<IrcLine>) {
    let NetQuorum {
        suspend_ms,
        floor_votes,
    } = server
        .state()
        .network
        .as_ref()
        .map(|c| c.quorum)
        .unwrap_or_default();
    let node = server.node();
    let network = node.network();
    let me = node.origin().server;
    let reachable = node.reachable();
    let votes_reachable: u32 = network
        .members
        .iter()
        .filter(|m| m.id == me || reachable.contains(&m.id))
        .map(|m| u32::from(m.votes()))
        .sum();
    out.push(line(
        s,
        n,
        format!(
            "quorum {suspend_ms} {floor_votes} {} {votes_reachable}",
            network.total_votes()
        ),
    ));
}

/// `netchain`: the last entries of the config chain, newest first.
pub(super) fn netchain(server: &Server, s: &str, n: &str, out: &mut Vec<IrcLine>) {
    for entry in server
        .state()
        .network_chain
        .iter()
        .rev()
        .take(NETCHAIN_ENTRIES)
    {
        let (parents, signed) = match entry {
            ChainEntry::Signed { parent, .. } => (
                list(parent.iter().map(head12)),
                signed_unix(entry.version()),
            ),
            ChainEntry::Merged { parents, .. } => (
                list(parents.iter().map(|p| head12(&p.tip))),
                "*".to_string(),
            ),
        };
        out.push(line(
            s,
            n,
            format!(
                "netchain {} {} {parents} {signed}",
                entry.version(),
                head12(&entry.id())
            ),
        ));
    }
}

/// One server of `v`/`V` (see the module docs for where each field comes from).
struct Verbose {
    name: String,
    uplink: String,
    flags: [bool; 6],
    hops: u32,
    token: String,
    numeric: u32,
    lag: u64,
    users: u64,
    max: u32,
    proto: u16,
    link_ts: u64,
    info: String,
}

impl Verbose {
    fn flags(&self) -> String {
        "BAHS6Z"
            .chars()
            .zip(self.flags)
            .map(|(c, on)| if on { c } else { '-' })
            .collect()
    }

    /// ircu2's `v` row: `%-20s %-20s %c%c%c%c%c%c %4i %-8s %5i %4i %4i %4i %5i %6i P%-2i    %10Tu %s`, the numeric
    /// as `%s(%u)`.
    fn human(&self) -> String {
        format!(
            "{:<20} {:<20} {} {:>4} {:<8} {:>5} {:>4} {:>4} {:>4} {:>5} {:>6} P{:<2}    {:>10} {}",
            self.name,
            self.uplink,
            self.flags(),
            self.hops,
            format!("{}({})", self.token, self.numeric),
            self.lag,
            0,
            0,
            0,
            self.users,
            self.max,
            self.proto,
            self.link_ts,
            self.info
        )
    }

    /// ircu2's `V` row before the info: `%s %s %c%c%c%c%c%c %i %s %u %i %i %i %i %i %i P%i %Tu`.
    fn machine(&self) -> Vec<String> {
        vec![
            self.name.clone(),
            self.uplink.clone(),
            self.flags(),
            self.hops.to_string(),
            self.token.clone(),
            self.numeric.to_string(),
            self.lag.to_string(),
            "0".into(),
            "0".into(),
            "0".into(),
            self.users.to_string(),
            self.max.to_string(),
            format!("P{}", self.proto),
            self.link_ts.to_string(),
        ]
    }
}

/// ircu2's `v` header: `%-20s %-20s Flags  Hops %-8s %5s %4s %4s %4s %5s %6s %-6s %-10s Info`.
fn verbose_header() -> String {
    format!(
        "{:<20} {:<20} Flags  Hops {:<8} {:>5} {:>4} {:>4} {:>4} {:>5} {:>6} {:<6} {:<10} Info",
        "Servername",
        "Uplink",
        "Numeric",
        "Lag",
        "RTT",
        "Up",
        "Down",
        "Users",
        "Max",
        "Proto",
        "LinkTS"
    )
}

/// `stats_servers_verbose`: `v` (human, with a header) or `V` (machine), the servers whose name matches `param`.
pub(super) fn vservers(
    server: &Server,
    s: &str,
    n: &str,
    human: bool,
    param: Option<&str>,
    out: &mut Vec<IrcLine>,
) {
    if human {
        out.push(text_reply(s, RPL_STATSVERBOSE, n, &[], &verbose_header()));
    }
    for v in verbose_servers(server)
        .into_iter()
        .filter(|v| mask_matches_name(param, &v.name))
    {
        let reply = if human {
            text_reply(s, RPL_STATSVERBOSE, n, &[], &v.human())
        } else {
            let tokens = v.machine();
            let tokens: Vec<&str> = tokens.iter().map(String::as_str).collect();
            text_reply(s, RPL_STATSVERBOSE, n, &tokens, &v.info)
        };
        out.push(reply);
    }
}

fn verbose_servers(server: &Server) -> Vec<Verbose> {
    let node = server.node();
    let network = node.network();
    let me = node.origin().server;
    let mesh = mesh(server);
    let hops = walk(server, &mesh);
    let p10 = server.p10_config();
    let links: BTreeMap<_, _> = node
        .link_infos()
        .into_iter()
        .filter(|l| l.established)
        .map(|l| (l.peer, l))
        .collect();
    let mut out = Vec::new();
    let me_first = mesh
        .ids
        .iter()
        .position(|&id| id == me)
        .into_iter()
        .chain((0..mesh.ids.len()).filter(|&i| mesh.ids[i] != me));
    for i in me_first {
        let (id, ms) = (mesh.ids[i], &mesh.servers[i]);
        if !ms.online && id != me {
            continue;
        }
        let member = network.member_by_id(id);
        let role = member.map(|m| m.role);
        let ipv6 = member
            .and_then(|m| m.address.as_deref())
            .is_some_and(|a| a.starts_with('['));
        let (h, up) = hops[i].unwrap_or((1, usize::MAX));
        let uplink = match up {
            usize::MAX => s_name(server),
            up => mesh.full_names[up].clone(),
        };
        let link = links.get(&id);
        let (proto, link_ts) = if id == me {
            (
                node.protocols().max.0,
                u64::try_from(server.started_unix()).unwrap_or(0),
            )
        } else {
            (
                link.and_then(|l| l.protocol).unwrap_or(0),
                link.and_then(|l| l.established_ms)
                    .map_or(0, |ms| ms / 1000),
            )
        };
        out.push(Verbose {
            name: mesh.full_names[i].clone(),
            uplink,
            flags: [
                false,
                false,
                role == Some(Role::Hub),
                role == Some(Role::Service),
                ipv6,
                id != me,
            ],
            hops: h,
            token: p10
                .and_then(|p| p.member_numeric(id))
                .map_or_else(|| "*".to_string(), |num| p10_token(num.0)),
            numeric: id.0,
            lag: node.heard_ms_ago(id).filter(|_| id != me).unwrap_or(0) / 1000,
            users: ms.users,
            max: MAX_CLIENT_NUMERIC,
            proto,
            link_ts,
            info: SERVER_INFO.to_string(),
        });
    }
    let state = server.state();
    let border_hops = state
        .p10
        .owner
        .and_then(|o| mesh.ids.iter().position(|&id| id == o.server))
        .and_then(|i| hops[i])
        .map_or(1, |(h, _)| h);
    for e in p10_tree(server) {
        let Some(fs) = state.p10.servers.get(&e.numeric) else {
            continue;
        };
        out.push(Verbose {
            name: e.name,
            uplink: e.uplink,
            flags: [
                fs.bursting,
                false,
                fs.flags.hub,
                fs.flags.service,
                fs.flags.ipv6,
                fs.flags.tls,
            ],
            hops: border_hops + e.depth,
            token: p10_token(e.numeric.0),
            numeric: u32::from(e.numeric.0),
            lag: 0,
            users: e.users,
            max: 0,
            proto: fs.protocol,
            link_ts: fs.link_ts,
            info: e.description,
        });
    }
    out
}

fn s_name(server: &Server) -> String {
    server.config().server_name.clone()
}

/// A P10 server numeric's two base64 digits (ircu2 `NumServ`).
fn p10_token(numeric: u16) -> String {
    ircu3_p10::base64::encode(u32::from(numeric), 2)
}

#[cfg(test)]
mod tests;
