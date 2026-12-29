//! `STATS [<query> [<server> [<param>]]]` — IRCu `m_stats.c` `m_stats` (line 118) and `s_stats.c`'s `statsinfo`
//! table (line 591).
//!
//! The query is a letter (case-sensitive or not, per IRCu's `STAT_FLAG_CASESENS`) or a long name (`uptime`,
//! `operators`, …, any case); anything else is `*`, the help. A client that is not an operator gets `481` for an
//! operator-only query (`STAT_FLAG_OPERONLY`) or one whose `HIS_STATS_<letter>` is on (`STAT_FLAG_OPERFEAT`; IRCu's
//! defaults hide every letter but `u` and `w`). A `<server>` is IRCu's `hunt_server_cmd` with `HIS_REMOTE` (`481` for a
//! non-operator under it, `402` for no such server); another server is asked over the query frames
//! (`server/remote.rs`) and answers with its own lines. `nameservers` (`STAT_FLAG_LOCONLY`) is `481` from afar. Every
//! answer ends with `219 <query> :End of /STATS report`.
//!
//! Ported queries: `c` (the mesh links of this server in the network config, `213`), `f`/`F` (SET's features, `238`),
//! `g` (G-lines, `247`), `i` (`[[client]]` blocks, `215`), `J` (the network's nick jupes, `222`), `l` (this server's
//! mesh and P10 links, and with a mask its clients: traffic and time open, `211`), `m` (the commands of registered
//! clients and their bytes, `212`), `o` (`[[oper]]` blocks, `243`), `s` (S-lines, the settings and the hold queue's
//! counters, `240`: `server/sline.rs`), `t` (connection totals, `249`), `u` (uptime and the connection peaks, `242`,
//! `250`), `v`/`V` (the servers seen, ircu2's verbose formats, `236`: `stats/netconf.rs`), `w` (userload, as
//! notices), `y` (connection classes, `218`), `*` (the help, as notices), and ircu3's operator-only `mesh` (`249`
//! lines: node phase, rules version, log size, majority, branch, peers), `b`/`checks` (also answers ircu2's `iauth`:
//! the registration checks and their counters, `249`) and the network config queries `N`/`netconfig`, `M`/`members`,
//! `operclasses`, `settings`, `limits`, `p10`, `services`, `quorum` and `netchain` (`249` lines with fixed columns:
//! `stats/netconf.rs`). What `l`, `m`, `t` and `w` count is `server/local_stats.rs`. The others IRCu has
//! (DNS servers, event engine, histograms, ports, memory, …) have no ircu3 equivalent yet and answer only `219`. `k`/`K` (IRCu's `Kill` blocks) answers only `219` too: bans are network-wide, so ircu3 has no `Kill` blocks.

use std::fmt::Write as _;

use ircu3_core::rules::{casefold_rfc1459, mask_matches_casefold, mask_matches_folded};

use crate::commands::common::{Hunted, hunt_server};
use crate::line::IrcLine;
use crate::numeric::{self, raw_reply, text_reply};
use crate::remote::{P10Query, RemoteRequest};
use crate::server::{Asker, ConnId, Server, server_notice};

const OPERONLY: u8 = 1;
const OPERFEAT: u8 = 2;
const LOCONLY: u8 = 4;
const VARPARAM: u8 = 8;
const CASESENS: u8 = 16;

/// Which `HIS_*` feature hides a query (`sd_control`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Control {
    Letter(char),
    Iauth,
    None,
}

/// One `statsinfo` entry: letter (`' '` for a name only), long name, flags, control, description.
struct StatDesc {
    c: char,
    name: &'static str,
    flags: u8,
    control: Control,
    desc: &'static str,
}

const fn sd(
    c: char,
    name: &'static str,
    flags: u8,
    control: Control,
    desc: &'static str,
) -> StatDesc {
    StatDesc {
        c,
        name,
        flags,
        control,
        desc,
    }
}

use Control::{Iauth, Letter};

/// IRCu's `statsinfo` (without DEBUGMODE's `usage`), sorted by name as `stats_init` sorts it, plus ircu3's `mesh`,
/// `checks` (`b`, a letter ircu2 does not use) and the network config queries (`netconf.rs`; `N` and `M`, letters
/// ircu2 does not use).
const STATSINFO: [StatDesc; 48] = [
    sd(
        'i',
        "access",
        OPERFEAT | VARPARAM,
        Letter('i'),
        "Connection authorization lines.",
    ),
    sd(
        'b',
        "checks",
        OPERONLY | CASESENS,
        Control::None,
        "Registration checks (ircu3).",
    ),
    sd('y', "classes", OPERFEAT, Letter('y'), "Connection classes."),
    sd(
        'm',
        "commands",
        OPERFEAT | CASESENS,
        Letter('m'),
        "Message usage information.",
    ),
    sd(
        'C',
        "config",
        OPERFEAT | CASESENS,
        Letter('C'),
        "Network configuration entries.",
    ),
    sd(
        'c',
        "connect",
        OPERFEAT | CASESENS,
        Letter('c'),
        "Remote server connection lines.",
    ),
    sd(
        'D',
        "crules",
        OPERFEAT | CASESENS,
        Letter('d'),
        "Dynamic routing configuration.",
    ),
    sd(
        'e',
        "engine",
        OPERFEAT,
        Letter('e'),
        "Report server event loop engine.",
    ),
    sd(
        'f',
        "features",
        OPERFEAT | CASESENS,
        Letter('f'),
        "Feature settings.",
    ),
    sd(
        'F',
        "featuresall",
        OPERFEAT | CASESENS,
        Letter('f'),
        "All feature settings, including defaulted values.",
    ),
    sd(
        'g',
        "glines",
        OPERFEAT | VARPARAM,
        Letter('g'),
        "Global bans (G-lines).",
    ),
    sd('*', "help", CASESENS, Control::None, "Send help for stats."),
    sd(
        'j',
        "histogram",
        OPERFEAT | CASESENS,
        Letter('j'),
        "Message length histogram.",
    ),
    sd(
        ' ',
        "iauth",
        OPERFEAT | VARPARAM,
        Iauth,
        "IAuth statistics.",
    ),
    sd(
        ' ',
        "iauthconf",
        OPERFEAT | VARPARAM,
        Iauth,
        "IAuth configuration.",
    ),
    sd(
        'J',
        "jupes",
        OPERFEAT | CASESENS,
        Letter('J'),
        "Nickname jupes.",
    ),
    sd(
        'k',
        "klines",
        OPERFEAT | VARPARAM,
        Letter('k'),
        "Local bans (K-Lines).",
    ),
    sd(
        ' ',
        "limits",
        OPERONLY,
        Control::None,
        "Network limits (ircu3).",
    ),
    sd(
        'l',
        "links",
        OPERFEAT | VARPARAM | CASESENS,
        Letter('l'),
        "Current connections information.",
    ),
    sd(
        't',
        "locals",
        OPERFEAT | CASESENS,
        Letter('t'),
        "Local connection statistics (Total SND/RCV, etc).",
    ),
    sd(
        'R',
        "mappings",
        OPERFEAT | CASESENS,
        Letter('R'),
        "Service mappings.",
    ),
    sd(
        'd',
        "maskrules",
        OPERFEAT | CASESENS,
        Letter('d'),
        "Dynamic routing configuration.",
    ),
    sd(
        'M',
        "members",
        OPERONLY | CASESENS,
        Control::None,
        "Network members (ircu3).",
    ),
    sd(
        'z',
        "memory",
        OPERFEAT,
        Letter('z'),
        "Memory/Structure allocation information.",
    ),
    sd(
        'x',
        "memusage",
        OPERFEAT,
        Letter('x'),
        "List usage information.",
    ),
    sd(
        ' ',
        "mesh",
        OPERONLY,
        Control::None,
        "Mesh node state (ircu3).",
    ),
    sd(
        'L',
        "modules",
        OPERFEAT | CASESENS,
        Letter('L'),
        "Dynamically loaded modules.",
    ),
    sd(
        'T',
        "motds",
        OPERFEAT | CASESENS,
        Letter('T'),
        "Configured Message Of The Day files.",
    ),
    sd(
        'a',
        "nameservers",
        OPERFEAT | LOCONLY,
        Letter('a'),
        "DNS servers.",
    ),
    sd(
        ' ',
        "netchain",
        OPERONLY,
        Control::None,
        "Network config chain (ircu3).",
    ),
    sd(
        ' ',
        "netconf",
        OPERFEAT | CASESENS,
        Letter('C'),
        "Network configuration entries.",
    ),
    sd(
        'N',
        "netconfig",
        OPERONLY | CASESENS,
        Control::None,
        "Network config summary (ircu3).",
    ),
    sd(
        'o',
        "operators",
        OPERFEAT,
        Letter('o'),
        "Operator information.",
    ),
    sd(
        ' ',
        "operclasses",
        OPERONLY,
        Control::None,
        "Operator classes (ircu3).",
    ),
    sd(' ', "p10", OPERONLY, Control::None, "P10 border (ircu3)."),
    sd(
        'p',
        "ports",
        OPERFEAT | VARPARAM,
        Letter('p'),
        "Listening ports.",
    ),
    sd(
        'q',
        "quarantines",
        OPERONLY | VARPARAM,
        Letter('q'),
        "Quarantined channels list.",
    ),
    sd(
        ' ',
        "quorum",
        OPERONLY,
        Control::None,
        "Network quorum (ircu3).",
    ),
    sd(
        'S',
        "sasl",
        OPERFEAT | CASESENS,
        Letter('S'),
        "SASL authentication statistics.",
    ),
    sd(
        ' ',
        "services",
        OPERONLY,
        Control::None,
        "Service member grants (ircu3).",
    ),
    sd(
        ' ',
        "settings",
        OPERONLY | VARPARAM,
        Control::None,
        "Network settings and head-in-sand (ircu3).",
    ),
    sd(
        's',
        "slines",
        OPERFEAT | CASESENS,
        Letter('s'),
        "Regex pattern lines (S-lines).",
    ),
    sd(
        'u',
        "uptime",
        OPERFEAT | CASESENS,
        Letter('u'),
        "Current uptime & highest connection count.",
    ),
    sd(
        'w',
        "userload",
        OPERFEAT | CASESENS,
        Letter('w'),
        "Userload statistics.",
    ),
    sd(
        'U',
        "uworld",
        OPERFEAT | CASESENS,
        Letter('U'),
        "Service server information.",
    ),
    sd(
        'v',
        "vservers",
        OPERFEAT | VARPARAM | CASESENS,
        Letter('v'),
        "Verbose server information.",
    ),
    sd(
        'V',
        "vserversmach",
        OPERFEAT | VARPARAM | CASESENS,
        Letter('v'),
        "Verbose server information.",
    ),
    sd(
        'W',
        "webirc",
        OPERFEAT | CASESENS,
        Letter('W'),
        "WebIRC authorizations.",
    ),
];

/// IRCu `stats_find`: one character through the letter map (both cases unless `CASESENS`), else a long name in any
/// case.
fn stats_find(query: &str) -> Option<&'static StatDesc> {
    let mut chars = query.chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) => STATSINFO.iter().find(|sd| {
            sd.c != ' '
                && if sd.flags & CASESENS != 0 {
                    sd.c == c
                } else {
                    sd.c.eq_ignore_ascii_case(&c)
                }
        }),
        _ => STATSINFO
            .iter()
            .find(|sd| sd.name.eq_ignore_ascii_case(query)),
    }
}

/// The help entry (`*`).
fn help_desc() -> &'static StatDesc {
    STATSINFO
        .iter()
        .find(|sd| sd.name == "help")
        .unwrap_or(&STATSINFO[0])
}

/// The query is hidden from non-operators.
fn oper_only(server: &Server, sd: &StatDesc) -> bool {
    let his = &server.config().his.stats;
    sd.flags & OPERONLY != 0
        || (sd.flags & OPERFEAT != 0
            && match sd.control {
                Letter(c) => his.hides(c),
                Iauth => his.iauth,
                Control::None => false,
            })
}

/// The parameter of `STATS settings` that lists every value.
const SETTINGS_ALL: &str = "all";

/// `STATS`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    let asker = server.asker(conn);
    let s = server.config().server_name.clone();
    let mut query = line.params.first().cloned().unwrap_or_default();
    let sd = match stats_find(&query) {
        Some(sd) => sd,
        None => {
            query = "*".to_string();
            help_desc()
        }
    };
    if !asker.is_oper() && oper_only(server, sd) {
        server.reply(conn, vec![numeric::err_noprivileges(&s, &asker.nick)]);
        return;
    }
    let mut param = line.params.get(2).filter(|p| !p.is_empty()).cloned();
    let mut to = line.params.get(1).map_or("", String::as_str);
    // `STATS settings all` is short for `STATS settings <this server> all`.
    if sd.name == "settings" && line.params.len() == 2 && to.eq_ignore_ascii_case(SETTINGS_ALL) {
        param = Some(SETTINGS_ALL.to_string());
        to = "";
    }
    match hunt_server(server, conn, to, server.config().his.remote) {
        Hunted::Me => {
            let lines = report(server, &asker, &query, param.as_deref());
            server.reply(conn, lines);
        }
        Hunted::Remote(id) => {
            let Some(session) = asker.session else {
                return;
            };
            let request = RemoteRequest::Stats {
                session,
                nick: asker.nick.clone(),
                query,
                param,
            };
            let name = server.server_name_of(id);
            server.remote_query(conn, id, &name, &request);
        }
        Hunted::Refused(reply) => server.reply(conn, vec![reply]),
        Hunted::P10(name) => server.p10_query(conn, &name, P10Query::Stats { query, param }),
    }
}

/// The answer to `STATS <query>` here (also for another server's asker): the query's lines and `219`.
pub(crate) fn report(
    server: &Server,
    asker: &Asker,
    query: &str,
    param: Option<&str>,
) -> Vec<IrcLine> {
    let s = server.config().server_name.clone();
    let n = asker.nick.as_str();
    let (sd, query) = match stats_find(query) {
        Some(sd) => (sd, query),
        None => (help_desc(), "*"),
    };
    let mut out = Vec::new();
    if sd.flags & LOCONLY != 0 && !asker.is_local() {
        out.push(numeric::err_noprivileges(&s, n));
        return out;
    }
    let param = param.filter(|_| sd.flags & VARPARAM != 0);
    match sd.name {
        "connect" => connect_lines(server, &s, n, &mut out),
        "features" | "featuresall" => features(server, &s, n, sd.name == "featuresall", &mut out),
        "glines" => glines(server, &s, n, param, &mut out),
        "jupes" => nick_jupes(server, &s, n, &mut out),
        "access" => access(server, &s, n, param, &mut out),
        "operators" => operators(server, &s, n, &mut out),
        "uptime" => uptime(server, &s, n, &mut out),
        "links" => links(server, asker, &s, n, param, &mut out),
        "classes" => classes(server, &s, n, &mut out),
        "commands" => commands(server, &s, n, &mut out),
        "locals" => locals(server, &s, n, &mut out),
        "userload" => userload(server, &s, n, &mut out),
        "help" => help(asker, &s, &mut out),
        "mesh" => mesh(server, &s, n, &mut out),
        // ircu2's `STATS iauth` shows iauthd's stats, of which the checks are ircu3's built-in counterpart.
        "checks" | "iauth" => out.extend(server.checks_report(&s, n)),
        "slines" => out.extend(server.slines_report(&s, n)),
        "netconfig" => netconf::netconfig(server, &s, n, &mut out),
        "members" => netconf::members(server, &s, n, &mut out),
        "operclasses" => netconf::operclasses(server, &s, n, &mut out),
        "settings" => netconf::settings(server, &s, n, param, &mut out),
        "limits" => netconf::limits(server, &s, n, &mut out),
        "p10" => netconf::p10(server, &s, n, &mut out),
        "services" => netconf::services(server, &s, n, &mut out),
        "quorum" => netconf::quorum(server, &s, n, &mut out),
        "netchain" => netconf::netchain(server, &s, n, &mut out),
        "vservers" | "vserversmach" => {
            netconf::vservers(server, &s, n, sd.name == "vservers", param, &mut out);
        }
        _ => {}
    }
    out.push(numeric::rpl_endofstats(&s, n, query));
    out
}

/// `stats_help`: a notice per query but the help itself, to this server's clients only.
fn help(asker: &Asker, s: &str, out: &mut Vec<IrcLine>) {
    if !asker.is_local() {
        return;
    }
    for sd in STATSINFO.iter().filter(|sd| sd.name != "help") {
        let text = format!("{} ({}) - {}", sd.c, sd.name, sd.desc);
        out.push(server_notice(s, &asker.nick, &text));
    }
}

/// `stats_uptime`: `242 :Server Up <d> days, <h>:<mm>:<ss>`, `250 :Highest connection count: <n> (<m> clients)`.
/// `stats_nickjupes` (`hash.c` 419-425): `222 J <nick>` (`RPL_STATSJLINE`, `s_err.c` 479 `"J %s"`) per nick jupe of
/// the network, in the config's order.
fn nick_jupes(server: &Server, s: &str, n: &str, out: &mut Vec<IrcLine>) {
    for nick in ircu3_core::rules::nick_jupes(server.state()) {
        out.push(raw_reply(
            s,
            numeric::RPL_STATSJLINE,
            n,
            &format!("J {nick}"),
        ));
    }
}

fn uptime(server: &Server, s: &str, n: &str, out: &mut Vec<IrcLine>) {
    let up = server
        .now_unix()
        .saturating_sub(server.started_unix())
        .max(0);
    let text = format!(
        "Server Up {} days, {}:{:02}:{:02}",
        up / 86_400,
        (up / 3600) % 24,
        (up / 60) % 60,
        up % 60
    );
    out.push(text_reply(s, numeric::RPL_STATSUPTIME, n, &[], &text));
    let c = server.counters();
    let text = format!(
        "Highest connection count: {} ({} clients)",
        c.max_connections, c.max_clients
    );
    out.push(text_reply(s, numeric::RPL_STATSCONN, n, &[], &text));
}

/// `stats_configured_links` for `CONF_OPERATOR`: `243 O <user>@<host> * <name> <class>` per host of each `[[oper]]`
/// entry of this node (IRCu keeps one conf item per host; `O`: every operator is network-wide), the class
/// being the operator class the entry grants.
fn operators(server: &Server, s: &str, n: &str, out: &mut Vec<IrcLine>) {
    for block in &server.config().opers {
        for mask in &block.hosts {
            let (user, host) = mask.rsplit_once('@').unwrap_or(("*", mask));
            let body = format!("O {user}@{host} * {} {}", block.name, block.class);
            out.push(raw_reply(s, numeric::RPL_STATSOLINE, n, &body));
        }
    }
}

/// `stats_configured_links` for `CONF_SERVER`: `213 C <name> * <port> <maximum> <class>` for each mesh link of this
/// server in the network config (IRCu's `Connect` blocks; no hub limit, maximum 0, class `default`). The port is the
/// member's address in the network config, 0 when it has none (a `[[peer]]` address is the dialling node's own).
fn connect_lines(server: &Server, s: &str, n: &str, out: &mut Vec<IrcLine>) {
    let me = server.node().origin().server;
    let network = server.node().network();
    for peer in network.neighbours(me) {
        let Some(m) = network.member_by_id(peer) else {
            continue;
        };
        let port = m
            .address
            .as_deref()
            .and_then(|a| a.rsplit_once(':'))
            .map_or("0", |(_, p)| p);
        let body = format!("C {} * {port} 0 default", server.server_name_of(peer));
        out.push(raw_reply(s, numeric::RPL_STATSCLINE, n, &body));
    }
}

/// `feature_report`: `238 <F|f> <name> <value>` for every feature changed from its default (`f`: `F`), or every
/// feature (`F`: `featuresall`, `f` for an unchanged one).
fn features(server: &Server, s: &str, n: &str, all: bool, out: &mut Vec<IrcLine>) {
    use crate::commands::set::{Value, default_of, feature_names, get};
    let network = &server.config().network_name;
    for name in feature_names() {
        let (Some(value), default) = (get(server.config(), &name), default_of(network, &name))
        else {
            continue;
        };
        let changed = Some(&value) != default.as_ref();
        if !changed && !all {
            continue;
        }
        let c = if changed { 'F' } else { 'f' };
        let body = match value {
            Value::Bool(b) => format!("{c} {name} {}", if b { "TRUE" } else { "FALSE" }),
            Value::Str(Some(v)) => format!("{c} {name} {v}"),
            Value::Str(None) => format!("{c} {name}"),
        };
        out.push(raw_reply(s, numeric::RPL_STATSFLINE, n, &body));
    }
}

/// `gline_stats`: `247 G <user>[@<host>] <expire> <lastmod> <lifetime> <+|-> :<reason>` (seconds; IRCu's local state
/// marker before `+`/`-` is never there: G-lines are network-wide) for the G-lines, filtered by `param`
/// (`mmatch`).
fn glines(server: &Server, s: &str, n: &str, param: Option<&str>, out: &mut Vec<IrcLine>) {
    let now = server.now_ms();
    // The parameter folded once, and each G-line's mask (`bans::gline_mask`) written into one buffer and matched
    // folding as it goes: filtering allocates nothing per G-line.
    let param = param.map(casefold_rfc1459);
    let mut mask = String::new();
    for g in crate::commands::gline::all_glines(server, now) {
        if let Some(p) = &param {
            mask.clear();
            mask.push_str(&g.user);
            if let Some(h) = &g.host {
                mask.push('@');
                mask.push_str(h);
            }
            if !mask_matches_casefold(p, &mask) {
                continue;
            }
        }
        let e = crate::commands::gline::entry(g, now);
        let tokens = [
            "G".to_string(),
            e.mask.clone(),
            e.expire.to_string(),
            e.lastmod.to_string(),
            e.lifetime.to_string(),
            (if e.active { "+" } else { "-" }).to_string(),
        ];
        let tokens: Vec<&str> = tokens.iter().map(String::as_str).collect();
        out.push(text_reply(s, numeric::RPL_STATSGLINE, n, &tokens, e.reason));
    }
}

/// `stats_access` (`[[client]]` blocks): `215 I <user>@<host> <maxlinks> <ip> <port> <class>`, with a parameter only
/// those whose host or IP mask matches it.
fn access(server: &Server, s: &str, n: &str, param: Option<&str>, out: &mut Vec<IrcLine>) {
    for b in &server.config().clients {
        let host = b.host.as_deref().unwrap_or("*");
        let ip = b.ip.as_deref().unwrap_or("*");
        if let Some(p) = param {
            let p = casefold_rfc1459(p);
            let hit = [host, ip].iter().any(|m| {
                mask_matches_folded(&casefold_rfc1459(m), &p)
                    || mask_matches_folded(&p, &casefold_rfc1459(m))
            });
            if !hit {
                continue;
            }
        }
        let mut body = String::from("I ");
        if let Some(u) = &b.username {
            let _ = write!(body, "{u}@");
        }
        let _ = write!(body, "{host} {} {ip} {} default", b.maxlinks, b.port);
        out.push(raw_reply(s, numeric::RPL_STATSILINE, n, &body));
    }
}

/// `stats_links`: `211 Connection SendQ SendM SendKBytes RcveM RcveKBytes :Open since`, then per server link (the
/// mesh links up now, the P10 links) `211 <name> 0 <sent> <sent KiB> <received> <received KiB> :<seconds open>`
/// (SendQ is the host's and not known here: 0; a mesh link counts chunks of bytes, a P10 link lines). With a mask,
/// also this server's client connections whose nick (`<unregistered>` before one) matches it: a mask with wildcards
/// skips `+i` users but for an operator or the asker itself; one without matches the name exactly.
fn links(
    server: &Server,
    asker: &Asker,
    s: &str,
    n: &str,
    param: Option<&str>,
    out: &mut Vec<IrcLine>,
) {
    use crate::server::local_stats::Traffic;
    let line = |name: &str, sent: Traffic, recv: Traffic, open: u64| {
        let tokens = [
            name.to_string(),
            "0".to_string(),
            sent.msgs.to_string(),
            (sent.bytes >> 10).to_string(),
            recv.msgs.to_string(),
            (recv.bytes >> 10).to_string(),
        ];
        let tokens: Vec<&str> = tokens.iter().map(String::as_str).collect();
        text_reply(s, numeric::RPL_STATSLINKINFO, n, &tokens, &open.to_string())
    };
    out.push(text_reply(
        s,
        numeric::RPL_STATSLINKINFO,
        n,
        &[
            "Connection",
            "SendQ",
            "SendM",
            "SendKBytes",
            "RcveM",
            "RcveKBytes",
        ],
        "Open since",
    ));
    let wilds = param.is_some_and(|p| p.contains(['*', '?']));
    let folded = param.map(casefold_rfc1459);
    let shown = |name: &str| match &folded {
        None => true,
        Some(p) if wilds => mask_matches_folded(p, &casefold_rfc1459(name)),
        Some(p) => *p == casefold_rfc1459(name),
    };
    let stats = server.local_stats();
    let now = server.now_unix();
    let links = stats.mesh_links.values().chain(stats.p10_links.values());
    for l in links.filter(|l| shown(&l.name)) {
        out.push(line(
            &l.name,
            l.sent,
            l.received,
            now.saturating_sub(l.since).max(0) as u64,
        ));
    }
    if param.is_none() {
        return;
    }
    let state = server.state();
    for (conn, client) in server.local_conns() {
        let user = client.session.and_then(|sid| state.users.get(&sid));
        let name = match (user, client.reg.nick.as_deref()) {
            (Some(u), _) => u.nick.clone(),
            (None, Some(nick)) => nick.to_string(),
            (None, None) => "<unregistered>".to_string(),
        };
        let myself = client.session.is_some() && client.session == asker.session;
        if user.is_some_and(|u| u.invisible) && wilds && !asker.is_oper() && !myself {
            continue;
        }
        if !shown(&name) {
            continue;
        }
        let traffic = stats.conns.get(&conn).copied().unwrap_or_default();
        let open = server.conn_open_secs(conn).unwrap_or_default();
        out.push(line(&name, traffic.sent, traffic.received, open));
    }
}

/// `report_classes`: `218 Y <class> <pingfreq> 0 <maxlinks> <sendq> <maxflood> <clients> +` per `[[class]]` and the
/// built-in default (unless a `[[class]]` replaces it); no connect frequency (ircu3 dials no servers by class) and no
/// class user modes.
fn classes(server: &Server, s: &str, n: &str, out: &mut Vec<IrcLine>) {
    use crate::config::DEFAULT_CLASS;
    let cfg = server.config();
    let mut list = cfg.classes.clone();
    if !list.iter().any(|c| c.name == DEFAULT_CLASS) {
        list.insert(0, cfg.class(None));
    }
    for class in list {
        let members = server
            .local_conns()
            .filter(|(_, c)| c.state == crate::conn::ConnState::Registered)
            .filter(|(conn, _)| server.client_class(*conn).unwrap_or(DEFAULT_CLASS) == class.name)
            .count();
        let body = format!(
            "Y {} {} 0 {} {} {} {members} +",
            class.name, class.pingfreq_secs, class.maxlinks, class.sendq, class.maxflood
        );
        out.push(raw_reply(s, numeric::RPL_STATSYLINE, n, &body));
    }
}

/// `stats_commands`: `212 <command> <count> <bytes>` for every command registered clients used here, in name order.
/// Lines the connection answers itself before registration (`NICK`, `USER`, `CAP`, `PING`, …) are not counted.
fn commands(server: &Server, s: &str, n: &str, out: &mut Vec<IrcLine>) {
    for (name, c) in &server.local_stats().commands {
        let body = format!("{name} {} {}", c.count, c.bytes);
        out.push(raw_reply(s, numeric::RPL_STATSCOMMANDS, n, &body));
    }
}

/// `tstats`: `249` lines of connection totals since the server started, the live connections included: accepted
/// client connections and those refused (IRCu's IPcheck throttle), unknown commands and P10 lines from unknown
/// prefixes or the wrong direction, then per client and server
/// (mesh and P10 links) the connections now, bytes sent and received, and seconds connected.
fn locals(server: &Server, s: &str, n: &str, out: &mut Vec<IrcLine>) {
    let stats = server.local_stats();
    let t = stats.totals;
    let now = server.now_unix();
    let clients: Vec<u64> = server
        .local_conns()
        .filter(|(_, c)| c.state == crate::conn::ConnState::Registered)
        .map(|(conn, _)| server.conn_open_secs(conn).unwrap_or_default())
        .collect();
    let links: Vec<u64> = stats
        .mesh_links
        .values()
        .chain(stats.p10_links.values())
        .map(|l| now.saturating_sub(l.since).max(0) as u64)
        .collect();
    let line = |text: String| text_reply(s, numeric::RPL_STATSDEBUG, n, &[], &text);
    out.push(line(format!(
        "accepts {} refused {}",
        t.accepts,
        server.counters().throttled
    )));
    out.push(line(format!(
        "unknown commands {} prefixes {}",
        t.unknown_commands, t.unknown_prefixes
    )));
    out.push(line(format!("wrong direction {}", t.wrong_direction)));
    out.push(line("Client server".to_string()));
    out.push(line(format!("connected {} {}", clients.len(), links.len())));
    out.push(line(format!(
        "bytes sent {} {}",
        t.client_sent, t.server_sent
    )));
    out.push(line(format!(
        "bytes recv {} {}",
        t.client_received, t.server_received
    )));
    out.push(line(format!(
        "time connected {} {}",
        t.client_secs + clients.iter().sum::<u64>(),
        t.server_secs + links.iter().sum::<u64>()
    )));
}

/// `calc_load`: as notices, the header and per kind the average of the last minute and hour (one decimal) and of
/// today, yesterday and the day before: `local clients` (this server's clients; ircu2 counts those from
/// `DOMAINNAME`, which ircu3 does not have), `total clients` (the network's users) and `total connections` (this
/// server's clients and server links).
fn userload(server: &Server, s: &str, n: &str, out: &mut Vec<IrcLine>) {
    let mut load = server.local_stats().userload.clone();
    load.update(server.now_unix().max(0) as u64, server.load_now());
    out.push(server_notice(
        s,
        n,
        "Minute  Hour    Day   Yest. YYest. Userload for:",
    ));
    let what = ["local clients", "total clients", "total connections"];
    for (row, what) in load.report().iter().zip(what) {
        let text = format!(
            "{:4}.{:1}  {:4}.{:1}  {:4}  {:4}  {:4}   {what}",
            row[0] / 10,
            row[0] % 10,
            row[1] / 10,
            row[1] % 10,
            row[2],
            row[3],
            row[4]
        );
        out.push(server_notice(s, n, &text));
    }
}

/// ircu3's `STATS mesh` (STATS, operator-only): `249` lines about this node.
fn mesh(server: &Server, s: &str, n: &str, out: &mut Vec<IrcLine>) {
    let node = server.node();
    let snap = node.snapshot();
    let line = |text: String| text_reply(s, numeric::RPL_STATSDEBUG, n, &[], &text);
    out.push(line(format!(
        "Node {} (id {}, incarnation {}): phase {:?}, {}",
        snap.server_name,
        snap.server_id.0,
        snap.incarnation.0,
        snap.phase,
        if snap.ready { "ready" } else { "not ready" }
    )));
    out.push(line(format!(
        "Rules version {} (this build up to {})",
        snap.rules_version, snap.max_rules_version
    )));
    out.push(line(format!(
        "Log {} events, archive {}, state {}",
        snap.log_len,
        snap.archive_len,
        &snap.state_hash[..snap.state_hash.len().min(16)]
    )));
    let me = snap.mesh.iter().find(|m| m.server == snap.server_id);
    let branch = me
        .and_then(|m| m.branch)
        .map_or_else(|| "none".to_string(), |b| format!("{b:?}"));
    out.push(line(format!(
        "Majority {}, branch {branch}, {} of {} servers visible",
        if snap.majority { "yes" } else { "no" },
        snap.visible.len(),
        snap.mesh.len()
    )));
    let linked = node.linked_peers();
    for m in snap.mesh.iter().filter(|m| m.server != snap.server_id) {
        let name = server.server_name_of(m.server);
        let link = if linked.contains(&m.server) {
            "linked"
        } else if m.reachable {
            "reachable"
        } else {
            "unreachable"
        };
        let heard = m.heard_ms_ago.map_or_else(
            || "never heard".to_string(),
            |ms| format!("heard {ms} ms ago"),
        );
        out.push(line(format!(
            "Peer {name}: {link}, {heard}, rules up to {}",
            m.max_rules_version
                .map_or_else(|| "?".to_string(), |v| v.to_string())
        )));
    }
}

mod netconf;

#[cfg(test)]
mod tests;
