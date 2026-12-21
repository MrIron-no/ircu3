//! Scripted IRC clients against the servers the world hosts.
//!
//! Three fully linked hubs, each with one leaf, on a network whose signed config enables ban exceptions (`+e`, an
//! opt-in network feature) so that the scripts exercise them. Every node gets a client at the start; during the run seeded scripts
//! register, JOIN, PART, PRIVMSG (channels and nicks), NICK, MODE, TOPIC, KICK and QUIT (and reconnect) while the
//! fault schedule partitions and flaps links. Now and then a server stalls for a moment and then reads what reached it
//! meanwhile at once (`World::resume_coalesced`), so its clients see many events and messages in one view flush.
//! Every client answers `PING`, asks `MODE #c` / `MODE #c b` / `MODE #c e` after each own `JOIN`, and feeds every
//! line it receives into a `ClientModel`.
//!
//! Checked per seed:
//! - every PRIVMSG a client receives is delivered at most once and in order per sender (each text carries the
//!   sender's connection and a per-connection sequence number; a sender's messages all leave from its one server, so
//!   this is FIFO per origin);
//! - a channel PRIVMSG reaches a client only while its model has it in the channel: never after the `KICK` or `PART`
//!   that took it out (ircu2 relays a channel line to the members it has when it reads it);
//! - no tracked line is ignored by a model (it never names an unknown user or channel);
//! - after the final heal, quiescence and a settle period, each open client's model equals
//!   `ComparableView::from(project(state, visible, session))` on its server;
//! - then a quiet partition splits one hub and its leaf from the rest: every client sees each co-member on the other
//!   side leave with a split `QUIT` (`<own server> <far server>`: the world runs without head-in-sand); after healing
//!   again the models equal the projections once more.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use ircu3_core::ids::ServerId;
use ircu3_core::netconfig;
use ircu3_core::rules::casefold_rfc1459;
use ircu3_irc::client_model::{ClientModel, ComparableView};
use ircu3_irc::diff::SPLIT_REASON;
use ircu3_irc::line::{IrcLine, parse};
use ircu3_irc::server::ConnId;
use ircu3_irc::view::project;
use ircu3_node::config::{NodeConfig, Role};
use ircu3_node::io::{Input, RequestId};
use ircu3_sim::faults::{self, FaultConfig, FaultPlayer};
use ircu3_sim::{QUIESCE_BUDGET_MS, SimNodeSpec, World, network_config, seed_range_capped};
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha8Rng;

const HUBS: [&str; 3] = ["h1", "h2", "h3"];
const LEAVES: [&str; 3] = ["l1", "l2", "l3"];
const CHANNELS: [&str; 3] = ["#a", "#b", "#c"];
const KEY: &str = "k1";
/// Default seed cap without `SIM_SEEDS`.
const CLIENT_SUITE_DEFAULT_SEEDS: u64 = 50;
/// Virtual time between two client polls.
const STEP_MS: u64 = 20;
/// Script and fault window.
const DURATION_MS: u64 = 8_000;
/// Chance per client poll step that one scripted command is sent.
const OP_CHANCE: f64 = 0.4;
/// Most open clients at a time.
const MAX_CLIENTS: usize = 10;
/// Polled virtual time after quiescence before the views are compared (covers the server's settle deferral and the
/// close of clients whose session was lost).
const SETTLE_MS: u64 = 15_000;
/// Polled virtual time of the final quiet partition.
const SPLIT_MS: u64 = 8_000;
/// Numerics answering `MODE #c`, `MODE #c b` and `MODE #c e`.
const QUERY_REPLIES: [&str; 6] = ["324", "329", "367", "368", "348", "349"];
/// Secret key of the network admin every node pins.
const ADMIN: [u8; 32] = [7; 32];
/// Lines kept per client for failure reports.
const RECENT_LINES: usize = 40;
/// Chance per client poll step that a server stalls (when none is stalled).
const STALL_CHANCE: f64 = 0.03;
/// Longest stall: short of what makes the other servers suspect it.
const STALL_MAX_MS: u64 = 200;

/// One scripted client.
struct Client {
    conn: ConnId,
    node: String,
    model: ClientModel,
    registered: bool,
    /// Messages sent (the sequence number of the last one).
    sent: u64,
    /// Per sender connection, the sequence number of the last message received from it.
    last_from: BTreeMap<u64, u64>,
    /// Casefolded nicks seen leaving with a split `QUIT` since the last reset.
    split_quits: BTreeSet<String>,
    /// Casefolded nicks seen killed by a nick collision (`QUIT :Killed (<server> (<IRCu's reason>))`) since the last
    /// reset: a nick race the clients started before a quiet split may still kill a co-member during it.
    collision_quits: BTreeSet<String>,
    /// The last lines sent and received, for failure reports.
    recent: VecDeque<String>,
}

/// Totals over a run, to check the property is exercised.
#[derive(Debug, Default)]
struct Stats {
    ops: u64,
    lines: u64,
    self_joins: u64,
    messages: u64,
    split_quits: u64,
    /// Channel messages received (each checked against the receiver's channels).
    channel_messages: u64,
    /// Server stalls read back at once.
    stalls: u64,
    /// Mode query answers about a channel the client had left again.
    stale_replies: u64,
    compared: u64,
    expected_split_quits: u64,
}

struct Run {
    seed: u64,
    world: World,
    rng: ChaCha8Rng,
    clients: BTreeMap<ConnId, Client>,
    /// World mono time of run time 0.
    t0_ns: u64,
    stats: Stats,
}

fn names() -> Vec<String> {
    HUBS.iter()
        .chain(LEAVES.iter())
        .map(|n| n.to_string())
        .collect()
}

/// Three hubs linked to each other, each with one leaf.
fn topology() -> (Vec<SimNodeSpec>, Vec<(String, String)>) {
    let members: Vec<(String, ServerId)> =
        names().into_iter().zip((1u32..).map(ServerId)).collect();
    let mut links = Vec::new();
    for (i, a) in HUBS.iter().enumerate() {
        for b in &HUBS[i + 1..] {
            links.push((a.to_string(), b.to_string()));
        }
        links.push((a.to_string(), LEAVES[i].to_string()));
    }
    let mut network = network_config(&members, &links);
    for m in &mut network.members {
        if m.name.starts_with('l') {
            m.role = Role::Leaf;
        }
    }
    let specs = members
        .iter()
        .map(|(name, id)| {
            let mut config = NodeConfig::with_defaults(name, *id, network.clone());
            config.admin_key = Some(netconfig::public_key(&ADMIN));
            // What clients see of a split, IRCu's way: the Netsplit right after the Partition (the model expects the
            // split's quits), not after the stage 2 timer.
            config.netsplit_delay_ms = Some(0);
            SimNodeSpec {
                name: name.clone(),
                config,
            }
        })
        .collect();
    (specs, links)
}

/// The nick in a `nick!user@host` prefix.
fn prefix_nick(line: &IrcLine) -> Option<&str> {
    let p = line.prefix.as_deref()?;
    Some(p.split('!').next().unwrap_or(p))
}

impl Run {
    fn new(seed: u64) -> Run {
        let (specs, links) = topology();
        let mut world = World::new(seed, specs, links);
        // Every node ready first.
        for _ in 0..600 {
            let all_ready = names()
                .iter()
                .all(|n| world.node(n).is_some_and(|n| n.ready()));
            if all_ready {
                break;
            }
            world.run_for_ms(100);
        }
        // Every member heard first, so the proposal finds its majority.
        world.run_for_ms(2_000);
        // Then a signed config that turns ban exceptions on.
        let mut config = world
            .node(HUBS[0])
            .expect("alive")
            .network()
            .to_net_config(1, netconfig::public_key(&ADMIN));
        config.features.ban_exceptions = true;
        world
            .input(
                HUBS[0],
                Input::ProposeNetworkConfig {
                    request: RequestId(1 << 40),
                    signature: config.sign(&ADMIN),
                    config,
                    expect_head: None,
                },
            )
            .expect("known node");
        for _ in 0..600 {
            let all_on = names()
                .iter()
                .all(|n| world.server(n).is_some_and(|s| s.ban_exceptions()));
            if all_on {
                break;
            }
            world.run_for_ms(100);
        }
        assert!(
            names()
                .iter()
                .all(|n| world.server(n).is_some_and(|s| s.ban_exceptions())),
            "seed {seed}: ban exceptions not enabled everywhere"
        );
        let t0_ns = world.now().mono_ns;
        let mut rng = ChaCha8Rng::seed_from_u64(seed);
        rng.set_stream(0xc11e);
        let mut run = Run {
            seed,
            world,
            rng,
            clients: BTreeMap::new(),
            t0_ns,
            stats: Stats::default(),
        };
        for name in names() {
            run.connect(&name);
        }
        run
    }

    fn fail(&self, msg: &str) -> ! {
        self.fail_for(None, msg)
    }

    /// Panics with `msg` and, for `conn`, the client's last lines.
    fn fail_for(&self, conn: Option<ConnId>, msg: &str) -> ! {
        let mut text = format!(
            "CLIENTS FAILURE seed={} t={}ms: {msg}",
            self.seed,
            self.world.now().mono_ns.saturating_sub(self.t0_ns) / 1_000_000
        );
        if let Some(c) = conn.and_then(|c| self.clients.get(&c)) {
            text.push_str(&format!("\nlast lines of client {}:\n", c.conn.0));
            for l in &c.recent {
                text.push_str(&format!("  {l}\n"));
            }
        }
        panic!("{text}");
    }

    fn remember(&mut self, conn: ConnId, line: String) {
        if let Some(c) = self.clients.get_mut(&conn) {
            if c.recent.len() == RECENT_LINES {
                c.recent.pop_front();
            }
            c.recent.push_back(line);
        }
    }

    fn at_ns(&self, ms: u64) -> u64 {
        self.t0_ns + ms * 1_000_000
    }

    /// Opens a client on `node` and registers it under a fresh nick.
    fn connect(&mut self, node: &str) {
        let conn = self.world.client_open(node);
        let nick = format!("u{}", conn.0);
        self.clients.insert(
            conn,
            Client {
                conn,
                node: node.to_string(),
                model: ClientModel::new(&nick),
                registered: false,
                sent: 0,
                last_from: BTreeMap::new(),
                split_quits: BTreeSet::new(),
                collision_quits: BTreeSet::new(),
                recent: VecDeque::new(),
            },
        );
        self.send(
            conn,
            &format!("CAP LS 302\r\nNICK {nick}\r\nUSER {nick} 0 * :client {nick}\r\nCAP REQ :multi-prefix\r\nCAP END\r\n"),
        );
    }

    fn send(&mut self, conn: ConnId, text: &str) {
        for l in text.lines() {
            self.remember(conn, format!("> {l}"));
        }
        self.world.client_send(conn, text.as_bytes());
    }

    /// Reads every client's lines until none is left.
    fn poll(&mut self) {
        loop {
            let mut any = false;
            let conns: Vec<ConnId> = self.clients.keys().copied().collect();
            for conn in conns {
                let lines = self.world.client_take_lines(conn);
                any |= !lines.is_empty();
                for raw in lines {
                    self.on_line(conn, &raw);
                }
            }
            if !any {
                return;
            }
        }
    }

    fn on_line(&mut self, conn: ConnId, raw: &str) {
        self.stats.lines += 1;
        self.remember(conn, format!("< {raw}"));
        let Ok(line) = parse(raw.as_bytes()) else {
            self.fail_for(
                Some(conn),
                &format!("client {} got an unparsable line {raw:?}", conn.0),
            );
        };
        let mut reply = String::new();
        let Some(c) = self.clients.get_mut(&conn) else {
            return;
        };
        let own = prefix_nick(&line)
            .is_some_and(|n| casefold_rfc1459(n) == casefold_rfc1459(c.model.nick()));
        match line.command.as_str() {
            "PING" => {
                let token = line.params.first().cloned().unwrap_or_default();
                reply.push_str(&format!("PONG :{token}\r\n"));
            }
            "001" => c.registered = true,
            "433" if !c.registered => {
                reply.push_str(&format!("NICK r{}x{}\r\n", conn.0, c.sent));
                c.sent += 1;
            }
            "JOIN" if own => {
                if let Some(chan) = line.params.first() {
                    self.stats.self_joins += 1;
                    reply.push_str(&format!(
                        "MODE {chan}\r\nMODE {chan} b\r\nMODE {chan} e\r\n"
                    ));
                }
            }
            "QUIT" => {
                // The world shows its servers (no head-in-sand): a split names this server and the far one, as
                // IRCu without `HIS_NETSPLIT`; `*.net *.split` is accepted too.
                let own_server = format!("{}.simnet ", c.node);
                if line
                    .params
                    .first()
                    .is_some_and(|r| r == SPLIT_REASON || r.starts_with(&own_server))
                    && let Some(n) = prefix_nick(&line)
                {
                    self.stats.split_quits += 1;
                    c.split_quits.insert(casefold_rfc1459(n));
                }
                if line.params.first().is_some_and(|r| {
                    r.starts_with("Killed (")
                        && (r.ends_with(" (overruled by older nick))")
                            || r.ends_with(" (nick collision from same user@host))"))
                }) && let Some(n) = prefix_nick(&line)
                {
                    c.collision_quits.insert(casefold_rfc1459(n));
                }
            }
            "PRIVMSG" => {
                let text = line.params.get(1).map_or("", String::as_str);
                if let Some(rest) = text.strip_prefix("m:")
                    && let Some((from, seq)) = rest.split_once(':')
                    && let (Ok(from), Ok(seq)) = (from.parse::<u64>(), seq.parse::<u64>())
                {
                    self.stats.messages += 1;
                    if from == conn.0 {
                        let msg = format!("client {} received its own message {text:?}", conn.0);
                        self.fail_for(Some(conn), &msg);
                    }
                    if let Some(chan) = line.params.first().filter(|t| t.starts_with('#')) {
                        self.stats.channel_messages += 1;
                        if !c
                            .model
                            .comparable()
                            .channels
                            .contains_key(&casefold_rfc1459(chan))
                        {
                            let msg = format!(
                                "client {} ({}) received {text:?} to {chan}, which it is not in",
                                conn.0,
                                c.model.nick()
                            );
                            self.fail_for(Some(conn), &msg);
                        }
                    }
                    let last = c.last_from.insert(from, seq);
                    if last.is_some_and(|l| l >= seq) {
                        let msg = format!(
                            "client {} received m:{from}:{seq} after m:{from}:{} (duplicate or out of order)",
                            conn.0,
                            last.unwrap_or_default()
                        );
                        self.fail_for(Some(conn), &msg);
                    }
                }
            }
            _ => {}
        }
        // The answer to a mode query can arrive after the client left the channel again (the lines that took it out
        // were already on their way); a real client drops it, and so does this one.
        if QUERY_REPLIES.contains(&line.command.as_str())
            && line.params.get(1).is_some_and(|ch| {
                !c.model
                    .comparable()
                    .channels
                    .contains_key(&casefold_rfc1459(ch))
            })
        {
            self.stats.stale_replies += 1;
            if !reply.is_empty() {
                self.send(conn, &reply);
            }
            return;
        }
        let before = c.model.ignored();
        c.model.apply(&line);
        if c.model.ignored() != before {
            let msg = format!(
                "client {} ({}) on {}: model ignored {raw:?}\nmodel: {:?}",
                conn.0,
                c.model.nick(),
                c.node,
                c.model.comparable()
            );
            self.fail_for(Some(conn), &msg);
        }
        if !reply.is_empty() {
            self.send(conn, &reply);
        }
    }

    /// Open, registered clients.
    fn live(&self) -> Vec<ConnId> {
        self.clients
            .values()
            .filter(|c| c.registered && self.world.client_closed(c.conn).is_none())
            .map(|c| c.conn)
            .collect()
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> Option<&'a T> {
        if items.is_empty() {
            None
        } else {
            Some(&items[self.rng.random_range(0..items.len())])
        }
    }

    /// One scripted command from a random client.
    fn op(&mut self) {
        let live = self.live();
        let open = self
            .clients
            .values()
            .filter(|c| self.world.client_closed(c.conn).is_none())
            .count();
        if (live.is_empty() || self.rng.random_bool(0.03)) && open < MAX_CLIENTS {
            let names = names();
            let node = self.pick(&names).cloned().unwrap_or_default();
            self.connect(&node);
            return;
        }
        let Some(&conn) = self.pick(&live) else {
            return;
        };
        self.stats.ops += 1;
        let view = self.clients[&conn].model.comparable();
        let chans: Vec<String> = view.channels.keys().cloned().collect();
        let chan = self.pick(&chans).cloned();
        let members: Vec<String> = chan
            .as_ref()
            .map(|ch| {
                view.channels[ch]
                    .members
                    .keys()
                    .filter(|n| **n != view.nick)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        let member = self.pick(&members).cloned();
        let kind = self.rng.random_range(0..100u32);
        let text = match (kind, chan, member) {
            (0..20, _, _) => {
                let ch = self.pick(&CHANNELS).copied().unwrap_or("#a");
                if self.rng.random_bool(0.2) {
                    format!("JOIN {ch} {KEY}")
                } else {
                    format!("JOIN {ch}")
                }
            }
            (20..26, Some(ch), _) => format!("PART {ch} :bye"),
            (26..44, Some(ch), _) => self.message(conn, &ch),
            (44..50, _, Some(nick)) => self.message(conn, &nick),
            (50..56, _, _) => format!("NICK n{}", self.rng.random_range(0..12u32)),
            (56..80, Some(ch), member) => self.mode(&ch, member.as_deref()),
            (80..88, Some(ch), _) => format!("TOPIC {ch} :t{}", self.rng.random_range(0..5u32)),
            (88..95, Some(ch), Some(nick)) => format!("KICK {ch} {nick} :out"),
            (95..98, _, _) => {
                let node = self.clients[&conn].node.clone();
                self.send(conn, "QUIT :leaving\r\n");
                if self.rng.random_bool(0.7) {
                    self.connect(&node);
                }
                return;
            }
            _ => {
                let ch = self.pick(&CHANNELS).copied().unwrap_or("#a");
                format!("JOIN {ch}")
            }
        };
        self.send(conn, &format!("{text}\r\n"));
    }

    fn message(&mut self, conn: ConnId, target: &str) -> String {
        let c = self.clients.get_mut(&conn).expect("client");
        c.sent += 1;
        format!("PRIVMSG {target} :m:{}:{}", conn.0, c.sent)
    }

    fn mode(&mut self, chan: &str, member: Option<&str>) -> String {
        let mask = format!("x{}!*@*", self.rng.random_range(0..3u32));
        let flag = *self.pick(&['i', 'm', 'n', 't', 's', 'p']).unwrap_or(&'t');
        let sign = if self.rng.random_bool(0.5) { '+' } else { '-' };
        match (self.rng.random_range(0..9u32), member) {
            (0..2, Some(nick)) => format!("MODE {chan} {sign}o {nick}"),
            (2, Some(nick)) => format!("MODE {chan} {sign}v {nick}"),
            (3, _) => format!("MODE {chan} {sign}k {KEY}"),
            (4, _) if sign == '+' => format!("MODE {chan} +l {}", self.rng.random_range(2..9u32)),
            (4, _) => format!("MODE {chan} -l"),
            (5, _) => format!("MODE {chan} {sign}b {mask}"),
            (6, _) => format!("MODE {chan} {sign}e {mask}"),
            (7, Some(nick)) => format!("MODE {chan} {sign}tov {nick} {nick}"),
            _ => format!("MODE {chan} {sign}{flag}"),
        }
    }

    /// Runs to run time `ms`, polling every `STEP_MS`.
    fn run_polled(&mut self, until_ms: u64) {
        while self.world.now().mono_ns < self.at_ns(until_ms) {
            let next = (self.world.now().mono_ns + STEP_MS * 1_000_000).min(self.at_ns(until_ms));
            self.world.run_until(next);
            self.poll();
        }
    }

    /// Heals, waits for quiescence and the settle period, then compares every open client's model with its
    /// projection.
    fn settle_and_check(&mut self, phase: &str) {
        self.world.heal();
        self.poll();
        if !self.world.run_until_quiet(QUIESCE_BUDGET_MS * 1_000_000) {
            self.fail(&format!("{phase}: no quiescence"));
        }
        let now_ms = (self.world.now().mono_ns - self.t0_ns) / 1_000_000;
        self.run_polled(now_ms + SETTLE_MS);
        self.poll();
        self.world.assert_summaries_match();
        let conns: Vec<ConnId> = self.clients.keys().copied().collect();
        for conn in conns {
            if self.world.client_closed(conn).is_some() {
                continue;
            }
            let c = &self.clients[&conn];
            let server = self.world.server(&c.node).expect("no crashes");
            let Some(session) = server.session_of(conn) else {
                self.fail_for(
                    Some(conn),
                    &format!("{phase}: client {} on {} never registered", conn.0, c.node),
                );
            };
            let Some(target) = project(server.state(), server.shown(), session) else {
                self.fail_for(
                    Some(conn),
                    &format!(
                        "{phase}: client {} on {}: own session missing from the state",
                        conn.0, c.node
                    ),
                );
            };
            let want = ComparableView::from(&target);
            let got = c.model.comparable();
            if got != want {
                self.fail_for(Some(conn), &format!(
                    "{phase}: client {} on {}: model != projection\nmodel:  {got:?}\ntarget: {want:?}",
                    conn.0, c.node
                ));
            }
            self.stats.compared += 1;
        }
    }

    /// The member name of the server holding `nick` on `node`'s state.
    fn server_of(&self, node: &str, nick: &str) -> Option<String> {
        let server = self.world.server(node)?;
        let state = server.state();
        let sid = state.nicks.get(&casefold_rfc1459(nick))?;
        let owner = state.users.get(sid)?.owner.server;
        Some(server.node().network().member_by_id(owner)?.name.clone())
    }

    /// Splits one hub and its leaf from the rest with no commands sent; every client must see each co-member on
    /// the other side leave with the split reason, or killed by a nick collision of a race started before the split.
    fn quiet_split(&mut self) {
        let i = self.rng.random_range(0..HUBS.len());
        let side_a = [HUBS[i].to_string(), LEAVES[i].to_string()];
        let mut expected: Vec<(ConnId, String)> = Vec::new();
        for c in self.clients.values_mut() {
            c.split_quits.clear();
            c.collision_quits.clear();
        }
        for c in self.clients.values() {
            if self.world.client_closed(c.conn).is_some() || !c.registered {
                continue;
            }
            let mine = side_a.contains(&c.node);
            let view = c.model.comparable();
            let nicks: BTreeSet<&String> = view
                .channels
                .values()
                .flat_map(|ch| ch.members.keys())
                .filter(|n| **n != view.nick)
                .collect();
            for nick in nicks {
                let Some(home) = self.server_of(&c.node, nick) else {
                    self.fail(&format!(
                        "co-member {nick} of client {} not in state",
                        c.conn.0
                    ));
                };
                if side_a.contains(&home) != mine {
                    expected.push((c.conn, casefold_rfc1459(nick)));
                }
            }
        }
        self.world.partition(&[side_a.to_vec()]);
        let now_ms = (self.world.now().mono_ns - self.t0_ns) / 1_000_000;
        self.run_polled(now_ms + SPLIT_MS);
        for (conn, nick) in &expected {
            let c = &self.clients[conn];
            if !c.split_quits.contains(nick) && !c.collision_quits.contains(nick) {
                self.fail_for(
                    Some(*conn),
                    &format!(
                        "client {} on {} did not see {nick} quit with a split reason",
                        conn.0, self.clients[conn].node
                    ),
                );
            }
        }
        self.stats.expected_split_quits += expected.len() as u64;
    }
}

/// One seed: scripted clients under partitions and flaps, the final heal and check, a quiet split, and the check
/// after healing it.
fn run_clients(seed: u64) -> (Stats, [u8; 32]) {
    let (specs, links) = topology();
    let configs: BTreeMap<String, NodeConfig> = specs
        .iter()
        .map(|n| (n.name.clone(), n.config.clone()))
        .collect();
    let fault_config = FaultConfig {
        count: 6,
        crashes: false,
        clock_jumps: false,
        ..FaultConfig::default()
    };
    let schedule = faults::generate(seed, &names(), &links, DURATION_MS, &fault_config);
    let mut player = FaultPlayer::new(&schedule);
    let mut run = Run::new(seed);
    let mut stall_rng = ChaCha8Rng::seed_from_u64(seed);
    stall_rng.set_stream(0x57a1);
    // The stalled server and the run time it reads again.
    let mut stalled: Option<(String, u64)> = None;
    let mut tick = 0;
    while tick < DURATION_MS {
        tick += STEP_MS;
        while let Some(at) = player.next_at_ms().filter(|&at| at < tick) {
            run.world.run_until(run.at_ns(at));
            player.play_next(&mut run.world, &configs);
        }
        run.world.run_until(run.at_ns(tick));
        run.poll();
        match stalled.take() {
            Some((node, until)) if tick >= until => {
                run.world.resume_coalesced(&node);
                run.stats.stalls += 1;
                run.poll();
            }
            Some(s) => stalled = Some(s),
            None if stall_rng.random_bool(STALL_CHANCE) => {
                let names = names();
                let node = names[stall_rng.random_range(0..names.len())].clone();
                run.world.pause(&node);
                stalled = Some((node, tick + stall_rng.random_range(STEP_MS..=STALL_MAX_MS)));
            }
            None => {}
        }
        if run.rng.random_bool(OP_CHANCE) {
            run.op();
            run.poll();
        }
    }
    if let Some((node, _)) = stalled {
        run.world.resume_coalesced(&node);
        run.stats.stalls += 1;
    }
    player.finish(&mut run.world, &configs);
    run.settle_and_check("after the final heal");
    run.quiet_split();
    run.settle_and_check("after the split heal");
    (run.stats, run.world.trace_hash())
}

#[test]
fn client_models_follow_projection_and_messages_stay_ordered() {
    let seeds = seed_range_capped(CLIENT_SUITE_DEFAULT_SEEDS);
    let mut total = Stats::default();
    for seed in seeds.clone() {
        let (s, _) = run_clients(seed);
        total.ops += s.ops;
        total.lines += s.lines;
        total.self_joins += s.self_joins;
        total.messages += s.messages;
        total.split_quits += s.split_quits;
        total.channel_messages += s.channel_messages;
        total.stalls += s.stalls;
        total.stale_replies += s.stale_replies;
        total.compared += s.compared;
        total.expected_split_quits += s.expected_split_quits;
    }
    eprintln!("clients suite over {seeds:?}: {total:?}");
    if seeds.count() >= 10 {
        assert!(
            total.self_joins > 0
                && total.messages > 0
                && total.channel_messages > 0
                && total.stalls > 0
                && total.compared > 0
                && total.expected_split_quits > 0,
            "property not exercised: {total:?}"
        );
    }
}

#[test]
fn client_runs_are_deterministic() {
    let (_, a) = run_clients(3);
    let (_, b) = run_clients(3);
    assert_eq!(a, b);
}
