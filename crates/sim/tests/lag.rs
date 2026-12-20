//! Lagging servers and links (operating.md, "Lagging servers"): one leaf, one hub, two hubs or every link slowed,
//! jittered, lossy, bandwidth-starved or black-holed, from just under the reachability timeout to minutes, under
//! client load. Whatever one server or link does, the rest of the network stays usable:
//!
//! - clients on healthy servers see PRIVMSG, JOIN, MODE and NICK from each other with no added latency (nothing
//!   waits for the lagging server);
//! - the healthy servers' finality watermark W keeps moving (it stalls for at most the time it takes to split the
//!   lagging server off) and their memory (log, archive, pending, held messages, side states) stays bounded;
//! - the lagging server is split off once per episode, not over and over while its lag flickers;
//! - once the lag ends every server converges on one state, and no PRIVMSG between healthy clients is lost or
//!   doubled, except one whose recipient's server had already split from the sender's when it was sent (see
//!   [`Run::check_privmsgs`]).
//!
//! Each test prints one measurement row per scenario (run with `--nocapture`). `SIM_SEEDS` sets the seeds
//! (default [`DEFAULT_SEEDS`]); `SIM_SEED_BASE` the first.

use std::collections::{BTreeMap, BTreeSet};

use ircu3_core::ids::ServerId;
use ircu3_irc::server::ConnId;
use ircu3_node::config::{DEFAULT_MSG_DEP_TIMEOUT_MS, NodeConfig};
use ircu3_node::io::InjectOp;
use ircu3_sim::net::Impairment;
use ircu3_sim::{BOOT_MS, SimNodeSpec, World, mesh_failures, network_config, seed_range_capped};

/// Seeds per scenario when `SIM_SEEDS` is unset.
const DEFAULT_SEEDS: u64 = 2;

/// Hubs h1-h3, fully meshed; leaves l1 and l4 on h1, l2 on h2, l3 on h3.
const NODES: [(&str, u32); 7] = [
    ("h1", 1),
    ("h2", 2),
    ("h3", 3),
    ("l1", 11),
    ("l2", 12),
    ("l3", 13),
    ("l4", 14),
];
const LINKS: [(&str, &str); 7] = [
    ("h1", "h2"),
    ("h1", "h3"),
    ("h2", "h3"),
    ("h1", "l1"),
    ("h1", "l4"),
    ("h2", "l2"),
    ("h3", "l3"),
];

/// Who is on which server: alice (the prober, channel operator of `#c`) on l1; the others watch.
const CLIENTS: [(&str, &str); 4] = [
    ("alice", "l1"),
    ("eve", "l4"),
    ("bob", "l2"),
    ("carol", "l3"),
];

/// Clients taking turns at nick changes: with a probe of each kind every 4 ticks, each changes nick every 32 s.
const NICKERS: usize = 8;
/// Probe period while impaired.
const TICK_MS: u64 = 1_000;
/// Longest wait for one probe to be seen.
const PROBE_WAIT_MS: u64 = 30_000;
/// Time after the impairment ends by which every server must have converged.
const HEAL_BUDGET_MS: u64 = ircu3_node::node::FLAP_HOLD_MAX_MS + 120_000;
/// Checkpoint interval in these tests: often enough that a stalled checkpoint shows within one scenario.
const CHECKPOINT_MS: u64 = 20_000;
/// The stage 2 timer at the default `ping_freq`: a server silent this long is split off for the clients.
const STAGE2_MS: u64 = 2 * ircu3_node::config::DEFAULT_PING_FREQ_MS;

const MS: u64 = 1_000_000;

fn server_id(name: &str) -> ServerId {
    NODES
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, i)| ServerId(*i))
        .expect("known server")
}

fn client_node(nick: &str) -> &'static str {
    CLIENTS
        .iter()
        .find(|(n, _)| *n == nick)
        .map(|(_, node)| *node)
        .expect("known client")
}

fn world(seed: u64, edit: impl Fn(&mut NodeConfig)) -> World {
    let members: Vec<(String, ServerId)> = NODES
        .iter()
        .map(|(n, i)| (n.to_string(), ServerId(*i)))
        .collect();
    let links: Vec<(String, String)> = LINKS
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
    let net = network_config(&members, &links);
    let specs = members
        .iter()
        .map(|(name, id)| {
            let mut config = NodeConfig::with_defaults(name, *id, net.clone());
            config.checkpoint_interval_ms = CHECKPOINT_MS;
            edit(&mut config);
            SimNodeSpec {
                name: name.clone(),
                config,
            }
        })
        .collect();
    let mut w = World::new(seed, specs, links);
    w.run_for_ms(BOOT_MS + 4_000);
    w
}

/// The lines `conn` received since the last call, `PING`s answered and left out.
fn lines(w: &mut World, conn: ConnId) -> Vec<String> {
    let mut out = Vec::new();
    for l in w.client_take_lines(conn) {
        if let Some(token) = l.strip_prefix("PING ") {
            w.client_send(conn, format!("PONG {token}\r\n").as_bytes());
        } else {
            out.push(l);
        }
    }
    out
}

/// One percentile of `v` (sorted in place); 0 for none.
fn pct(v: &mut [u64], p: usize) -> u64 {
    if v.is_empty() {
        return 0;
    }
    v.sort_unstable();
    v[(v.len() - 1) * p / 100]
}

/// Whether a line a watcher (the first argument) received is the probe.
type Matcher = Box<dyn Fn(&str, &str) -> bool>;
/// Sets, and on each tick (with the elapsed ms) varies, a scenario's impairment.
type Apply = Box<dyn FnMut(&mut World, u64)>;

/// The clients, and what was measured.
struct Run {
    conns: BTreeMap<&'static str, ConnId>,
    /// Clients on l1 in `#c` that take turns changing nick (IRCu allows one change per 30 s each), with their
    /// current nicks.
    nickers: Vec<(ConnId, String)>,
    probes: u64,
    /// Per kind of probe: latencies in ms of every healthy watcher seeing it.
    lat: BTreeMap<&'static str, Vec<u64>>,
    /// Probes some healthy watcher never saw within `PROBE_WAIT_MS`.
    lost: u64,
    /// PRIVMSG tags sent to each watcher, and what it received.
    sent: BTreeMap<&'static str, Vec<String>>,
    got: BTreeMap<&'static str, Vec<String>>,
    /// When each PRIVMSG tag was sent, ms.
    sent_at: BTreeMap<String, u64>,
    /// PRIVMSGs (watcher, tag) sent while the watcher's server did not show alice's: it had already split from it.
    split_at_send: BTreeSet<(&'static str, String)>,
    /// PRIVMSGs (watcher, tag) sent while alice's server did not have the watcher's server visible: no path led there
    /// (split-semantics.md).
    no_path_at_send: BTreeSet<(&'static str, String)>,
    /// When alice saw each watcher quit in a netsplit, ms.
    netsplits: BTreeMap<&'static str, Vec<u64>>,
    /// How often alice saw each watcher join `#c` again after it quit in a netsplit (a netjoin).
    netjoins: BTreeMap<&'static str, u64>,
    /// PRIVMSGs lost to a split under way at send time ([`Run::split_off_at_send`]).
    split_lost: u64,
    joined_j: bool,
    voiced: bool,
}

impl Run {
    fn new(w: &mut World) -> Run {
        let mut conns = BTreeMap::new();
        for (nick, node) in CLIENTS {
            let c = w.client_open(node);
            w.client_send(
                c,
                format!("NICK {nick}\r\nUSER {nick} 0 * :{nick}\r\nJOIN #c\r\n").as_bytes(),
            );
            if nick != "alice" {
                w.client_send(c, b"JOIN #j\r\n");
            }
            w.run_for_ms(1_000);
            let got = lines(w, c);
            assert!(got.iter().any(|l| l.contains(" 001 ")), "{nick}: {got:?}");
            conns.insert(nick, c);
        }
        let mut nickers = Vec::new();
        for i in 0..NICKERS {
            let nick = format!("n{i}x0");
            let c = w.client_open("l1");
            w.client_send(
                c,
                format!("NICK {nick}\r\nUSER {nick} 0 * :{nick}\r\nJOIN #c\r\n").as_bytes(),
            );
            nickers.push((c, nick));
        }
        w.run_for_ms(2_000);
        for c in conns
            .values()
            .copied()
            .chain(nickers.iter().map(|(c, _)| *c))
            .collect::<Vec<_>>()
        {
            lines(w, c);
        }
        Run {
            conns,
            nickers,
            probes: 0,
            lat: BTreeMap::new(),
            lost: 0,
            sent: BTreeMap::new(),
            got: BTreeMap::new(),
            sent_at: BTreeMap::new(),
            split_at_send: BTreeSet::new(),
            no_path_at_send: BTreeSet::new(),
            netsplits: BTreeMap::new(),
            netjoins: BTreeMap::new(),
            split_lost: 0,
            joined_j: false,
            voiced: false,
        }
    }

    /// Takes every client's lines, keeping the PRIVMSGs to the watchers and the netsplits alice sees.
    fn drain(&mut self, w: &mut World) {
        let conns: Vec<(&'static str, ConnId)> = self.conns.iter().map(|(n, c)| (*n, *c)).collect();
        for (nick, c) in conns {
            let got = lines(w, c);
            if nick == "alice" {
                self.note_netsplits(w, &got);
            }
            for l in got {
                if l.contains(&format!(" PRIVMSG {nick} :p-")) {
                    self.got.entry(nick).or_default().push(l);
                }
            }
        }
    }

    /// Records the watchers alice saw quit in a netsplit (`QUIT :<server> <server>`) among `got`, her lines, and
    /// the netjoins after them (the watcher's `JOIN #c`).
    fn note_netsplits(&mut self, w: &World, got: &[String]) {
        let now = w.now().mono_ns / MS;
        for l in got {
            if let Some(who) = l
                .strip_prefix(':')
                .and_then(|l| l.split_once('!'))
                .filter(|(_, rest)| rest.ends_with(" JOIN #c") || rest.ends_with(" JOIN :#c"))
                .map(|(who, _)| who)
                && let Some((nick, _)) = CLIENTS.iter().find(|(n, _)| *n == who)
                && self.netsplits.contains_key(nick)
            {
                *self.netjoins.entry(nick).or_default() += 1;
            }
            let Some((who, reason)) = l
                .strip_prefix(':')
                .and_then(|l| l.split_once('!'))
                .and_then(|(who, rest)| rest.split_once(" QUIT :").map(|(_, r)| (who, r)))
            else {
                continue;
            };
            let servers: Vec<&str> = reason.split(' ').collect();
            if servers.len() == 2
                && servers.iter().all(|s| s.ends_with(".simnet"))
                && let Some((nick, _)) = CLIENTS.iter().find(|(n, _)| *n == who)
            {
                self.netsplits.entry(nick).or_default().push(now);
            }
        }
    }

    /// Whether the PRIVMSG `tag` to `to` may have been lost to a split under way when it was sent: `to`'s server did
    /// not show alice's server at the time (it had moved to another branch, or lacked alice's server's latest
    /// events), and alice saw `to` quit in a netsplit before the receiving server's message dependency timeout ran
    /// out (plus a probe tick, as alice's lines are read once per tick). Messages are not retransmitted: the
    /// receiving server holds such a message until it shows the sender's server, and drops it at the dependency
    /// timeout, as ircu2 loses what was sent towards a server that is splitting off. Alice's server accepted it (no
    /// `401`), because it had not split the other side off yet.
    ///
    /// Also when alice's server had no path to `to`'s server at send time: it still shows `to` (a soft split keeps
    /// it until the `Netsplit`), so the message is accepted and flooded into no link that leads there, and lost, as
    /// in ircu2 (split-semantics.md).
    fn split_off_at_send(&self, to: &'static str, tag: &str) -> bool {
        let Some(&at) = self.sent_at.get(tag) else {
            return false;
        };
        if self.no_path_at_send.contains(&(to, tag.to_string())) {
            return true;
        }
        self.split_at_send.contains(&(to, tag.to_string()))
            && self.netsplits.get(to).is_some_and(|t| {
                t.iter()
                    .any(|&t| t >= at && t <= at + DEFAULT_MSG_DEP_TIMEOUT_MS + TICK_MS)
            })
    }

    /// Sends one probe of `kind` from alice and measures how long each of `watchers` takes to see it.
    fn probe(&mut self, w: &mut World, kind: &'static str, watchers: &[&'static str]) {
        self.drain(w);
        self.probes += 1;
        let n = self.probes;
        let alice = self.conns["alice"];
        let mut sender = alice;
        let (line, want): (String, Matcher) = match kind {
            "privmsg" => {
                // One PRIVMSG per watcher, tagged.
                let mut line = String::new();
                let alice_server = server_id(client_node("alice"));
                for &to in watchers {
                    line.push_str(&format!("PRIVMSG {to} :p-{n}\r\n"));
                    self.sent.entry(to).or_default().push(format!("p-{n}"));
                    self.sent_at.insert(format!("p-{n}"), w.now().mono_ns / MS);
                    if w.node(client_node(to))
                        .is_some_and(|node| !node.visible().contains(&alice_server))
                    {
                        self.split_at_send.insert((to, format!("p-{n}")));
                    }
                    if w.node(client_node("alice"))
                        .is_some_and(|node| !node.visible().contains(&server_id(client_node(to))))
                    {
                        self.no_path_at_send.insert((to, format!("p-{n}")));
                    }
                }
                let tag = format!(":p-{n}");
                (line, Box::new(move |_, l: &str| l.ends_with(&tag)))
            }
            "join" => {
                self.joined_j = !self.joined_j;
                let (cmd, verb) = if self.joined_j {
                    ("JOIN #j", "JOIN")
                } else {
                    ("PART #j", "PART")
                };
                let from = ":alice!".to_string();
                (
                    format!("{cmd}\r\n"),
                    Box::new(move |_, l: &str| {
                        l.starts_with(&from) && l.contains(&format!(" {verb} #j"))
                    }),
                )
            }
            "mode" => {
                self.voiced = !self.voiced;
                let sign = if self.voiced { '+' } else { '-' };
                let mut modes = String::new();
                for &to in watchers {
                    modes.push_str(&format!("MODE #c {sign}v {to}\r\n"));
                }
                (
                    modes,
                    Box::new(move |me: &str, l: &str| {
                        l.contains(&format!(" MODE #c {sign}v {me}"))
                    }),
                )
            }
            _ => {
                let i = usize::try_from(n / 4).expect("small") % NICKERS;
                let (conn, nick) = &mut self.nickers[i];
                sender = *conn;
                let old = format!(":{nick}!");
                *nick = format!("n{i}x{n}");
                let new = [format!(" NICK {nick}"), format!(" NICK :{nick}")];
                (
                    format!("NICK {nick}\r\n"),
                    Box::new(move |_, l: &str| {
                        l.starts_with(&old) && new.iter().any(|n| l.ends_with(n.as_str()))
                    }),
                )
            }
        };
        let start = w.now().mono_ns;
        w.client_send(sender, line.as_bytes());
        let mut pending: Vec<&'static str> = watchers.to_vec();
        while !pending.is_empty() && w.now().mono_ns - start < PROBE_WAIT_MS * MS {
            w.run_for_ms(1);
            let elapsed = (w.now().mono_ns - start) / MS;
            let mut k = 0;
            while k < pending.len() {
                let who = pending[k];
                let c = self.conns[who];
                let got = lines(w, c);
                let seen = got.iter().any(|l| want(who, l));
                for l in got {
                    if l.contains(&format!(" PRIVMSG {who} :p-")) {
                        self.got.entry(who).or_default().push(l);
                    }
                }
                if seen {
                    self.lat.entry(kind).or_default().push(elapsed);
                    pending.remove(k);
                } else {
                    k += 1;
                }
            }
            let got = lines(w, alice);
            self.note_netsplits(w, &got);
            lines(w, sender);
        }
        let tag = format!("p-{n}");
        let split = pending
            .iter()
            .filter(|&&to| kind == "privmsg" && self.split_off_at_send(to, &tag))
            .count() as u64;
        self.split_lost += split;
        self.lost += pending.len() as u64 - split;
    }

    /// Every PRIVMSG sent to a watcher arrived exactly once, or, if it was lost to a split under way at send time
    /// ([`Run::split_off_at_send`]), not at all.
    fn check_privmsgs(&self, what: &str) {
        for (to, tags) in &self.sent {
            let got = self.got.get(to).cloned().unwrap_or_default();
            for tag in tags {
                let n = got
                    .iter()
                    .filter(|l| l.ends_with(&format!(":{tag}")))
                    .count();
                if n == 0 && self.split_off_at_send(to, tag) {
                    continue;
                }
                assert_eq!(n, 1, "{what}: PRIVMSG {tag} to {to} received {n} times");
            }
        }
    }
}

/// Sum of the partitions and merges (checkpoints left out) every server emitted.
/// Partitions and merges (checkpoints left out) emitted by `nodes`, and their flap-damping holds.
fn splits(w: &World, nodes: &[&str]) -> (u64, u64, u64) {
    let mut p = 0;
    let mut m = 0;
    let mut h = 0;
    for n in nodes {
        if let Some(s) = w.snapshot(n) {
            p += s.counters.partitions_emitted;
            m += s.counters.merges_emitted;
            h += s.counters.flap_holds;
        }
    }
    (p, m, h)
}

fn all_nodes() -> Vec<&'static str> {
    NODES.iter().map(|(n, _)| *n).collect()
}

fn checkpoints(w: &World, name: &str) -> u64 {
    w.snapshot(name)
        .map_or(0, |s| s.counters.checkpoints_emitted)
}

/// What one node holds that grows with traffic.
fn held(w: &World, name: &str) -> u64 {
    let f = w.node(name).expect("alive").footprint();
    f.log_len + f.archive_len + f.pending + f.msgbuf + f.aside_len + f.blobs
}

/// How far `name`'s finality trails the world's wall clock, ms: its watermark W, or its base frontier (what W
/// already finalized) where W is below it or unknown. W can drop below the base for a moment without undoing
/// anything: a growth checkpoint that takes a server into the side counts that server's latest usable beacon,
/// which predates its rejoin (or there is none yet), until its first beacon on the branch becomes usable.
fn w_lag(w: &World, name: &str) -> u64 {
    let now = w.now().wall_ms;
    let wm = w.snapshot(name).map_or(0, |s| {
        s.watermark.map_or(s.base_frontier.wall_ms, |m| {
            m.wall_ms.max(s.base_frontier.wall_ms)
        })
    });
    now.saturating_sub(wm)
}

/// One scenario.
struct Scenario {
    name: String,
    /// Servers that are impaired or cut off with an impaired one (left out of the healthy measurements).
    away: Vec<&'static str>,
    /// How long the impairment lasts.
    dur_ms: u64,
    /// Sets (and, called every tick with the elapsed ms, varies) the impairment.
    apply: Apply,
    /// Extra events per tick, injected on h1 (load).
    load: u64,
    /// Config edit.
    edit: fn(&mut NodeConfig),
}

/// What one scenario measured.
#[derive(Debug, Default)]
struct Row {
    lat_p50: u64,
    lat_max: u64,
    lost: u64,
    split_lost: u64,
    w_lag_p50: u64,
    w_lag_max: u64,
    held_max: u64,
    held_away_max: u64,
    partitions: u64,
    /// Partitions emitted by healthy servers: how often the healthy part split something off.
    healthy_partitions: u64,
    merges: u64,
    flap_holds: u64,
    checkpoints: u64,
    link_failures: u64,
    backlog_max: u64,
    in_flight_max: u64,
    converge_ms: u64,
    snapshot_joins: u64,
    /// Netsplit QUITs alice saw (of every watcher), and netjoins after them.
    quits: u64,
    netjoins: u64,
}

fn healthy(away: &[&str]) -> Vec<&'static str> {
    NODES
        .iter()
        .map(|(n, _)| *n)
        .filter(|n| !away.contains(n))
        .collect()
}

fn watchers(away: &[&str]) -> Vec<&'static str> {
    CLIENTS
        .iter()
        .filter(|(nick, node)| *nick != "alice" && !away.contains(node))
        .map(|(nick, _)| *nick)
        .collect()
}

fn run_scenario(seed: u64, mut sc: Scenario) -> Row {
    let mut w = world(seed, sc.edit);
    let mut run = Run::new(&mut w);
    let good = healthy(&sc.away);
    let watch = watchers(&sc.away);
    // The leader of the healthy part: its lowest id.
    let leader = good[0];
    let all = all_nodes();
    let (p0, m0, h0) = splits(&w, &all);
    let (hp0, _, _) = splits(&w, &good);
    let mut w_lags = Vec::new();
    let c0 = checkpoints(&w, leader);
    let f0 = w.link_failures();
    let mut row = Row::default();
    let start = w.now().mono_ns;
    let kinds = ["privmsg", "join", "mode", "nick"];
    let mut tick = 0usize;
    let mut injected = 0u64;
    loop {
        let elapsed = (w.now().mono_ns - start) / MS;
        if elapsed >= sc.dur_ms {
            break;
        }
        (sc.apply)(&mut w, elapsed);
        for _ in 0..sc.load {
            injected += 1;
            w.inject("h1", InjectOp::Probe { value: injected })
                .expect("known");
        }
        // carol (possibly on the lagging side) talks too.
        let carol = run.conns["carol"];
        w.client_send(carol, format!("PRIVMSG #c :load {tick}\r\n").as_bytes());
        let t0 = w.now().mono_ns;
        run.probe(&mut w, kinds[tick % kinds.len()], &watch);
        tick += 1;
        let spent = (w.now().mono_ns - t0) / MS;
        if spent < TICK_MS {
            w.run_for_ms(TICK_MS - spent);
        }
        for n in &good {
            w_lags.push(w_lag(&w, n));
            row.held_max = row.held_max.max(held(&w, n));
        }
        for n in &sc.away {
            if w.is_alive(n) {
                row.held_away_max = row.held_away_max.max(held(&w, n));
            }
        }
        row.in_flight_max = row.in_flight_max.max(w.in_flight_bytes());
    }
    let (p1, m1, h1) = splits(&w, &all);
    let (hp1, _, _) = splits(&w, &good);
    row.partitions = p1 - p0;
    row.healthy_partitions = hp1 - hp0;
    row.merges = m1 - m0;
    row.flap_holds = h1 - h0;
    row.w_lag_p50 = pct(&mut w_lags, 50);
    row.w_lag_max = w_lags.last().copied().unwrap_or(0);
    row.checkpoints = checkpoints(&w, leader) - c0;
    row.link_failures = w.link_failures() - f0;
    row.backlog_max = w.max_backlog_bytes();
    let mut all: Vec<u64> = run.lat.values().flatten().copied().collect();
    row.lat_p50 = pct(&mut all, 50);
    row.lat_max = all.last().copied().unwrap_or(0);
    row.lost = run.lost;
    row.split_lost = run.split_lost;
    // The impairment ends.
    w.clear_impairments();
    let healed = w.now().mono_ns;
    let mut converged = None;
    while (w.now().mono_ns - healed) / MS < HEAL_BUDGET_MS {
        w.run_for_ms(500);
        run.drain(&mut w);
        let failures: Vec<String> = mesh_failures(&w)
            .into_iter()
            .filter(|f| !f.contains(" = "))
            .collect();
        if failures.is_empty() {
            converged = Some((w.now().mono_ns - healed) / MS);
            break;
        }
    }
    let what = format!("seed {seed} {}", sc.name);
    let Some(t) = converged else {
        panic!("{what}: no convergence: {:?} {row:?}", mesh_failures(&w));
    };
    row.converge_ms = t;
    w.run_for_ms(5_000);
    run.drain(&mut w);
    run.check_privmsgs(&what);
    row.quits = run.netsplits.values().map(|v| v.len() as u64).sum();
    row.netjoins = run.netjoins.values().sum();
    row.snapshot_joins = w
        .node_names()
        .iter()
        .filter_map(|n| w.snapshot(n))
        .map(|s| s.counters.snapshot_joins)
        .sum();
    eprintln!(
        "| {} | {} | {}/{} | {}/{} | {}/{} | {}/{} | {} | {}/{}/{} | {} | {} | {}/{} | {} | {} | {}/{} |",
        sc.name,
        sc.dur_ms / 1000,
        row.lat_p50,
        row.lat_max,
        row.lost,
        row.split_lost,
        row.w_lag_p50,
        row.w_lag_max,
        row.held_max,
        row.held_away_max,
        row.checkpoints,
        row.healthy_partitions,
        row.partitions,
        row.merges,
        row.flap_holds,
        row.link_failures,
        row.backlog_max,
        row.in_flight_max,
        row.converge_ms,
        row.snapshot_joins,
        row.quits,
        row.netjoins,
    );
    sc.name.clear();
    row
}

fn header() {
    eprintln!(
        "| scenario | s | healthy client latency p50/max ms | lost probes/PRIVMSGs split off at send | W lag p50/max ms | held events healthy/lagged max | checkpoints | partitions healthy/all, merges | flap holds | write-path drops | backlog/in-flight max B | converge ms | snapshot joins | split QUITs/netjoins |"
    );
}

fn delay(ms: u64) -> Impairment {
    Impairment {
        delay_ms: ms,
        ..Impairment::default()
    }
}

/// Scenario with a fixed impairment of `nodes`' links (both directions).
fn fixed(
    name: &str,
    nodes: &'static [&'static str],
    away: Vec<&'static str>,
    imp: Impairment,
    dur_ms: u64,
) -> Scenario {
    let mut set = false;
    Scenario {
        name: name.to_string(),
        away,
        dur_ms,
        apply: Box::new(move |w, _| {
            if !set {
                for n in nodes {
                    w.impair_node(n, imp);
                }
                set = true;
            }
        }),
        load: 2,
        edit: |_| {},
    }
}

/// Bounds one scenario must keep.
struct Bounds {
    /// Most latency a healthy client may see.
    lat_ms: u64,
    /// Most the healthy part's W may trail the clock.
    w_lag_ms: u64,
    /// Most Partitions the healthy part may emit (splitting the lagging part off, again after each hold).
    splits: u64,
    /// Netsplit QUITs a healthy client may see of each lagging watcher: 0 for anything shorter than the stage 2
    /// timer (twice `ping_freq`, 180 s), when the lag stays a soft split.
    quits: u64,
}

/// Healthy clients see no added latency, W keeps moving, memory stays bounded and the healthy part splits the
/// lagging one off at most `bounds.splits` times; every violation is appended to `failures`. Returns the row.
fn check(seed: u64, sc: Scenario, bounds: &Bounds, failures: &mut Vec<String>) -> Row {
    let name = sc.name.clone();
    let dur = sc.dur_ms;
    let sc_away = sc.away.clone();
    let row = run_scenario(seed, sc);
    let what = format!("seed {seed} {name}");
    let mut fail = |ok: bool, why: &str| {
        if !ok {
            failures.push(format!("{what}: {why}: {row:?}"));
        }
    };
    fail(row.lost == 0, "probes lost");
    fail(row.lat_max <= bounds.lat_ms, "healthy client latency");
    fail(row.w_lag_max <= bounds.w_lag_ms, "W lag");
    // Two checkpoint intervals of this test's traffic, plus slack.
    fail(row.held_max <= 2_000, "memory");
    fail(row.healthy_partitions <= bounds.splits, "split churn");
    let away_watchers = CLIENTS
        .iter()
        .filter(|(nick, node)| *nick != "alice" && sc_away.contains(node))
        .count() as u64;
    fail(
        row.quits <= bounds.quits * away_watchers,
        "netsplit QUITs during a soft split",
    );
    if dur >= 4 * CHECKPOINT_MS {
        fail(row.checkpoints >= 1, "checkpoints stalled");
    }
    row
}

/// Fails the test with every violation collected.
fn verdict(failures: &[String]) {
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Bounds for a lag that splits nothing off: no added latency, W trails by a few round trips of the slowest member
/// (a checkpoint waits for every member's side state).
fn steady(lag_ms: u64) -> Bounds {
    Bounds {
        lat_ms: 400,
        w_lag_ms: 6_000 + 6 * lag_ms,
        splits: 1,
        quits: 0,
    }
}

/// Bounds for a lag that splits the lagging part off: W stalls for at most the reachability timeout, the settle
/// time and a few beacons each time, then moves on without it.
fn split_off(splits: u64) -> Bounds {
    Bounds {
        lat_ms: 400,
        w_lag_ms: 20_000,
        splits,
        quits: 0,
    }
}

/// [`split_off`] for an outage that outlasts the stage 2 timer: the clients see one netsplit and one netjoin.
fn split_off_for_good(splits: u64) -> Bounds {
    Bounds {
        quits: 1,
        ..split_off(splits)
    }
}

#[test]
fn baseline() {
    header();
    let mut failures = Vec::new();
    for seed in seed_range_capped(DEFAULT_SEEDS) {
        let sc = fixed("baseline", &[], vec![], Impairment::default(), 60_000);
        let row = check(seed, sc, &steady(0), &mut failures);
        assert_eq!(row.partitions, 0);
    }
    verdict(&failures);
}

/// One leaf, or one hub (with its leaf behind it), with steady one-way latency under the reachability timeout: it
/// stays in the network, the rest sees nothing of it but a W that trails by a few of its round trips.
#[test]
fn lag_under_the_timeout() {
    header();
    let mut failures = Vec::new();
    for seed in seed_range_capped(DEFAULT_SEEDS) {
        for ms in [500, 1_000, 1_500, 1_900] {
            let mut imp = delay(ms);
            imp.jitter_ms = 50;
            let name = format!("leaf l3 {ms} ms +50 jitter");
            let sc = fixed(&name, &["l3"], vec!["l3"], imp, 90_000);
            check(seed, sc, &steady(ms + 50), &mut failures);
            let name = format!("hub h3 {ms} ms +50 jitter");
            let sc = fixed(&name, &["h3"], vec!["h3", "l3"], imp, 90_000);
            // h3's link to l3 lags too: l3 is two lagging hops away.
            check(seed, sc, &steady(2 * (ms + 50)), &mut failures);
        }
    }
    verdict(&failures);
}

/// Every link slowed at once, with jitter, under client load: nothing splits, latency is the path's.
#[test]
fn every_link_lags() {
    header();
    let mut failures = Vec::new();
    for seed in seed_range_capped(DEFAULT_SEEDS) {
        for (ms, jitter) in [(300, 500), (800, 200)] {
            let imp = Impairment {
                delay_ms: ms,
                jitter_ms: jitter,
                ..Impairment::default()
            };
            let mut set = false;
            let sc = Scenario {
                name: format!("all links {ms} ms +{jitter} jitter"),
                away: vec![],
                dur_ms: 90_000,
                apply: Box::new(move |w, _| {
                    if !set {
                        w.impair_all(imp);
                        set = true;
                    }
                }),
                load: 2,
                edit: |_| {},
            };
            // Three hops each way at most: l1 -> h1 -> h2 -> l2.
            let bounds = Bounds {
                lat_ms: 3 * (ms + jitter) + 400,
                w_lag_ms: 6_000 + 6 * (ms + jitter),
                splits: 0,
                quits: 0,
            };
            check(seed, sc, &bounds, &mut failures);
        }
    }
    verdict(&failures);
}

/// Lag flickering around the reachability timeout on a leaf or a hub.
#[test]
fn lag_flickering_around_the_timeout() {
    header();
    let mut failures = Vec::new();
    for seed in seed_range_capped(DEFAULT_SEEDS) {
        for (lo, hi, period) in [
            (1_500, 3_000, 2_000),
            (1_500, 3_000, 7_000),
            (0, 5_000, 6_000),
        ] {
            for node in ["l3", "h3"] {
                let away = if node == "l3" {
                    vec!["l3"]
                } else {
                    vec!["h3", "l3"]
                };
                let mut last = u64::MAX;
                let sc = Scenario {
                    name: format!("{node} flicker {lo}-{hi} ms every {period} ms"),
                    away,
                    dur_ms: 180_000,
                    apply: Box::new(move |w, elapsed| {
                        let phase = (elapsed / period) % 2;
                        if phase != last {
                            last = phase;
                            let ms = if phase == 0 { hi } else { lo };
                            w.impair_node(node, delay(ms));
                        }
                    }),
                    load: 2,
                    edit: |_| {},
                };
                // Split off a few times over three minutes (flap damping), not once per flicker.
                check(seed, sc, &split_off(5), &mut failures);
            }
        }
    }
    verdict(&failures);
}

/// Minutes of latency (a DDoS on a server's uplink) on a leaf, a hub, or two hubs: split off once, back once it
/// ends.
#[test]
fn minutes_of_lag() {
    header();
    let mut failures = Vec::new();
    for seed in seed_range_capped(DEFAULT_SEEDS) {
        for secs in [30, 120, 300] {
            let dur = secs * 1_000 + 30_000;
            // Past the stage 2 timer the clients see the split; before it, nothing.
            let bounds = if secs * 1_000 > STAGE2_MS {
                split_off_for_good(1)
            } else {
                split_off(1)
            };
            let name = format!("leaf l3 {secs} s");
            let sc = fixed(&name, &["l3"], vec!["l3"], delay(secs * 1_000), dur);
            check(seed, sc, &bounds, &mut failures);
            let name = format!("hub h3 {secs} s");
            let sc = fixed(&name, &["h3"], vec!["h3", "l3"], delay(secs * 1_000), dur);
            check(seed, sc, &bounds, &mut failures);
        }
        let away = vec!["h2", "h3", "l2", "l3"];
        let sc = fixed(
            "hubs h2+h3 120 s",
            &["h2", "h3"],
            away,
            delay(120_000),
            150_000,
        );
        check(seed, sc, &split_off(1), &mut failures);
    }
    verdict(&failures);
}

/// Heavy packet loss on a leaf, a hub or two hubs (TCP retransmits: head-of-line stalls of an RTO and more).
#[test]
fn packet_loss() {
    header();
    let mut failures = Vec::new();
    for seed in seed_range_capped(DEFAULT_SEEDS) {
        for loss in [20, 35, 50] {
            let imp = Impairment {
                delay_ms: 20,
                loss_pct: loss,
                ..Impairment::default()
            };
            let name = format!("leaf l3 {loss}% loss");
            let sc = fixed(&name, &["l3"], vec!["l3"], imp, 180_000);
            check(seed, sc, &split_off(5), &mut failures);
            let name = format!("hub h3 {loss}% loss");
            let sc = fixed(&name, &["h3"], vec!["h3", "l3"], imp, 180_000);
            check(seed, sc, &split_off(8), &mut failures);
            check(seed, two_hubs_loss(loss), &split_off(12), &mut failures);
        }
    }
    verdict(&failures);
}

/// Two hubs losing `loss_pct` % of their packets for three minutes.
fn two_hubs_loss(loss_pct: u8) -> Scenario {
    let imp = Impairment {
        delay_ms: 20,
        loss_pct,
        ..Impairment::default()
    };
    let name = format!("hubs h2+h3 {loss_pct}% loss");
    let away = vec!["h2", "h3", "l2", "l3"];
    fixed(&name, &["h2", "h3"], away, imp, 180_000)
}

/// Seeds of [`packet_loss`] that failed before a fix, run whatever `SIM_SEEDS` says.
#[test]
fn packet_loss_regressions() {
    header();
    let cases: [(u64, u8, &str); 1] = [(
        13,
        50,
        "h2 took h1's Partition ahead of h1's events below it, which h1's branch then pruned: h2 never \
         offered, and the heal waited for its group for good (split-semantics.md, \"A stranded server\")",
    )];
    let mut failures = Vec::new();
    for (seed, loss, why) in cases {
        let mut f = Vec::new();
        check(seed, two_hubs_loss(loss), &split_off(12), &mut f);
        failures.extend(f.into_iter().map(|f| format!("{f} ({why})")));
    }
    verdict(&failures);
}

/// A black hole (no RST, no FIN) for minutes, then recovery: detected by the mesh's own link timeout, not TCP's.
#[test]
fn black_hole() {
    header();
    let mut failures = Vec::new();
    for seed in seed_range_capped(DEFAULT_SEEDS) {
        for (secs, nodes, away) in [
            (60, &["l3"][..], vec!["l3"]),
            (120, &["l3"][..], vec!["l3"]),
            (200, &["l3"][..], vec!["l3"]),
            (300, &["l3"][..], vec!["l3"]),
            (60, &["h3"][..], vec!["h3", "l3"]),
            (300, &["h3"][..], vec!["h3", "l3"]),
            (120, &["h2", "h3"][..], vec!["h2", "h3", "l2", "l3"]),
            (200, &["h2", "h3"][..], vec!["h2", "h3", "l2", "l3"]),
        ] {
            let nodes: &'static [&'static str] = nodes;
            let mut set = false;
            let sc = Scenario {
                name: format!("black hole {} {secs} s", nodes.join("+")),
                away,
                dur_ms: secs * 1_000,
                apply: Box::new(move |w, _| {
                    if !set {
                        let imp = Impairment {
                            blackhole_until_ns: w.now().mono_ns + secs * 1_000 * MS,
                            ..Impairment::default()
                        };
                        for n in nodes {
                            w.impair_node(n, imp);
                        }
                        set = true;
                    }
                }),
                load: 2,
                edit: |_| {},
            };
            // Under the stage 2 timer a soft split: no QUIT at all. Past it, exactly one netsplit and one netjoin
            // of each watcher behind the hole.
            if secs * 1_000 > STAGE2_MS {
                let row = check(seed, sc, &split_off_for_good(1), &mut failures);
                let away_watchers = CLIENTS
                    .iter()
                    .filter(|(nick, node)| *nick != "alice" && nodes_away(nodes).contains(node))
                    .count() as u64;
                if row.quits != away_watchers || row.netjoins != away_watchers {
                    failures.push(format!(
                        "seed {seed} black hole {secs} s: want one netsplit and one netjoin each: {row:?}"
                    ));
                }
            } else {
                check(seed, sc, &split_off(1), &mut failures);
            }
        }
    }
    verdict(&failures);
}

/// The servers cut off with the black-holed `nodes`: their leaves behind them.
fn nodes_away(nodes: &[&str]) -> Vec<&'static str> {
    NODES
        .iter()
        .map(|(n, _)| *n)
        .filter(|n| {
            nodes.contains(n)
                || (n.starts_with('l') && nodes.contains(&format!("h{}", &n[1..]).as_str()))
        })
        .collect()
}

/// Short outages and light loss: a stall of 2.5 s (a GC pause, a VM migration) and 5 % loss keep every server in;
/// nobody sees a QUIT.
#[test]
fn short_stalls_and_light_loss() {
    header();
    let mut failures = Vec::new();
    for seed in seed_range_capped(DEFAULT_SEEDS) {
        let cases: [(&'static [&'static str], Vec<&'static str>); 2] =
            [(&["l3"], vec!["l3"]), (&["h3"], vec!["h3", "l3"])];
        for (nodes, away) in cases {
            let node = nodes[0];
            let mut set = false;
            let sc = Scenario {
                name: format!("{node} stall 2.5 s"),
                away: away.clone(),
                dur_ms: 30_000,
                apply: Box::new(move |w, elapsed| {
                    if !set && elapsed >= 5_000 {
                        let imp = Impairment {
                            blackhole_until_ns: w.now().mono_ns + 2_500 * MS,
                            ..Impairment::default()
                        };
                        w.impair_node(node, imp);
                        set = true;
                    }
                }),
                load: 2,
                edit: |_| {},
            };
            check(seed, sc, &split_off(1), &mut failures);
            let imp = Impairment {
                delay_ms: 20,
                loss_pct: 5,
                ..Impairment::default()
            };
            let name = format!("{node} 5% loss");
            let sc = fixed(&name, nodes, away, imp, 120_000);
            check(seed, sc, &split_off(3), &mut failures);
        }
    }
    verdict(&failures);
}

/// A slow reader: the hub-to-leaf direction drips a few bytes per second, or a little more. The hub drops the link
/// once the leaf falls behind (or its write path gives up), so W and the hub's queue stay bounded.
#[test]
fn slow_drip() {
    header();
    let mut failures = Vec::new();
    for seed in seed_range_capped(DEFAULT_SEEDS) {
        for bps in [5, 100, 1_000, 20_000] {
            let mut set = false;
            let sc = Scenario {
                name: format!("h3->l3 drip {bps} B/s"),
                away: vec!["l3"],
                dur_ms: 240_000,
                apply: Box::new(move |w, _| {
                    if !set {
                        let imp = Impairment {
                            rate_bps: bps,
                            ..Impairment::default()
                        };
                        w.impair("h3", "l3", imp);
                        set = true;
                    }
                }),
                load: 2,
                edit: |_| {},
            };
            // Detection takes the slow-reader bound (13 s) and its settle time (4 s), then the split its settle time.
            // The drip outlasts the stage 2 timer: at a few bytes a second l3 hears next to nothing for minutes and
            // splits the rest off on its side (stage 2), so the heal may show the clients elsewhere its users leaving
            // and coming back, once.
            let bounds = Bounds {
                w_lag_ms: 30_000,
                ..split_off_for_good(5)
            };
            let row = check(seed, sc, &bounds, &mut failures);
            if row.backlog_max > 1 << 20 {
                failures.push(format!("seed {seed} drip {bps}: hub queue {row:?}"));
            }
        }
    }
    verdict(&failures);
}

/// A leaf black-holed while the rest creates far more events than `replay_buffer_max_events`: the leaf is split
/// off and comes back by a Merge (O(state)), never by replay, and the hubs stay healthy.
#[test]
fn beyond_the_replay_buffer() {
    header();
    let mut failures = Vec::new();
    for seed in seed_range_capped(DEFAULT_SEEDS) {
        let mut set = false;
        let sc = Scenario {
            name: "leaf l3 black hole 120 s, 50 ev/s, replay buffer 500".into(),
            away: vec!["l3"],
            dur_ms: 120_000,
            apply: Box::new(move |w, _| {
                if !set {
                    let imp = Impairment {
                        blackhole_until_ns: w.now().mono_ns + 120_000 * MS,
                        ..Impairment::default()
                    };
                    w.impair_node("l3", imp);
                    set = true;
                }
            }),
            load: 50,
            edit: |c| c.replay_buffer_max_events = 500,
        };
        let name = sc.name.clone();
        let row = run_scenario(seed, sc);
        if row.lost != 0 || row.lat_max > 400 || row.w_lag_max > 20_000 || row.held_max > 4_000 {
            failures.push(format!("seed {seed} {name}: {row:?}"));
        }
    }
    verdict(&failures);
}

/// Seeds of [`a_lossy_hub_never_splits_off_a_server_the_rest_hears`] when `SIM_SEEDS` is unset: a run takes a few
/// ms, and the bursts that mislead a lossy hub are rare.
const LOSSY_HUB_SEEDS: u64 = 50;

/// Hubs a1-a4: a1 and a4 each linked to a2 and a3, and a2 to a3.
const LOSSY_HUB_LINKS: [(&str, &str); 5] = [
    ("a1", "a2"),
    ("a1", "a3"),
    ("a2", "a3"),
    ("a2", "a4"),
    ("a3", "a4"),
];

/// One hub (a2) loses half its packets, both ways on every link, for three minutes. Its view of the others comes in
/// bursts: a stalled stream delivers old beacons late, so some servers look reachable from a2 and others, no staler,
/// do not. a2 may split itself off, and the others may split it off, but a2 must never split off a server that the
/// rest hears well: the links among a1, a3 and a4 are clean, so at every moment each of them has all three in its
/// branch's side (or never partitioned). A `Partition` of a2 naming a3 and a4 but not a1 would take a3 and a4 away
/// from a1, though their links to a1 are fine.
#[test]
fn a_lossy_hub_never_splits_off_a_server_the_rest_hears() {
    let healthy = [("a1", 1u32), ("a3", 3), ("a4", 4)];
    let rest: BTreeSet<ServerId> = healthy.iter().map(|(_, i)| ServerId(*i)).collect();
    let mut failures = Vec::new();
    for seed in seed_range_capped(LOSSY_HUB_SEEDS) {
        let members: Vec<(String, ServerId)> = ["a1", "a2", "a3", "a4"]
            .iter()
            .zip(1u32..)
            .map(|(n, i)| (n.to_string(), ServerId(i)))
            .collect();
        let links: Vec<(String, String)> = LOSSY_HUB_LINKS
            .iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect();
        let net = network_config(&members, &links);
        let specs = members
            .iter()
            .map(|(name, id)| SimNodeSpec {
                name: name.clone(),
                config: NodeConfig::with_defaults(name, *id, net.clone()),
            })
            .collect();
        let mut w = World::new(seed, specs, links);
        w.run_for_ms(BOOT_MS + 4_000);
        w.impair_node(
            "a2",
            Impairment {
                delay_ms: 100,
                loss_pct: 50,
                ..Impairment::default()
            },
        );
        let mut t = 0;
        'run: while t < 180_000 {
            w.run_for_ms(50);
            t += 50;
            for (n, _) in healthy {
                let side = w.node(n).expect("alive").branch_side();
                if side.is_some_and(|s| !rest.is_subset(s)) {
                    failures.push(format!(
                        "seed {seed}: {t} ms into the loss {n}'s side is {side:?}"
                    ));
                    break 'run;
                }
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}
