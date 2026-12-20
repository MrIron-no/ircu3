//! Conformance of the P10 gateway against a real ircu2 server: the `gateway` topology's mesh (three hubs, two leaves,
//! the gateway member `gw1`) with an ircu2 server (`IRCU3_IRCU2_IMAGE`, default `ircu2:conf`) linked to `gw1`'s
//! `p10_listen` as a P10 hub. Clients on both sides initiate every event the two sides relay (registration, NICK,
//! QUIT, KILL, AWAY, OPER, user modes, JOIN/PART/KICK, channel modes, TOPIC, INVITE, messages, oper broadcasts,
//! WALLOPS, SILENCE, GLINE) and the suite checks the exact line every receiving client sees on the other side (also
//! for several commands of a mesh client in one write, each seen in order), then
//! that the visible state (NAMES, MODE with `329`, TOPIC with `333`, the ban list with setter and time, WHOIS) is the
//! same from a client on every mesh server and on ircu2, and WHO and WHOX replies too ([`who_suite`]). Server-level checks: the flat tree in ircu2's LINKS and MAP,
//! the stage-2 netsplit of a leaf and its netjoin (no server left bursting, the net.burst server notices), and an
//! ircu2 SQUIT and relink of the gateway link.
//!
//! The suite collects every mismatch and prints one table at the end (event, initiated on, observed on, expected,
//! got), also written to `tests-output/gateway-ircu2/<features>.txt` with every check, passed or not. It fails when a
//! check fails that is not a known failure ([`KNOWN`]).
//!
//! After the scripted phases, a soak phase ([`soak`]) drives clients of both sides at random from a seed and compares
//! the full visible state of both sides at settle points (`IRCU3_SOAK_SEED`, `IRCU3_SOAK_OPS`; `IRCU3_SOAK_ONLY=1`
//! skips the scripted phases).
//!
//! Two runs: `[p10] network_features` and ircu2's `FEATURE NETWORK_FEATURES` both off (the production pairing), and
//! both on. Head-in-sand for server names is off on both sides (`HisEntry::OFF`, [`Ircu2Conf::servers_visible`]).
//!
//! Docker only: without `IRCU3_DOCKER=1` it prints a SKIP line. Run with `just gateway-ircu2` (builds the ircu2 image),
//! or `IRCU3_DOCKER=1 cargo nextest run -p ircu3-scenarios --test gateway_ircu2 --test-threads 1`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::time::Duration;
use tokio::time::Instant;

use anyhow::{Context, bail};
use ircu3_harness::irc::line::{IrcLine, parse};
use ircu3_harness::irc_client::IrcClient;
use ircu3_harness::ircu2::{Ircu2Conf, Ircu2Uplink, image_from, render_conf};
use ircu3_harness::topology::{
    GatewaySetup, P10_ACCEPT_FROM, P10_NAME, P10_PORT, P10LinkSection, TEST_OPER,
};
use ircu3_harness::{DockerBackend, InjectResult, IrcConnectOpts, Network, Topology};

#[path = "gateway_ircu2/soak.rs"]
mod soak;

/// The ircu2 server's name: the `[[p10_link]]` name the gateway accepts, and the only `[p10] uplinks` entry.
const IRCU2_NAME: &str = "ircu2.testnet";
/// The ircu2 container's network alias.
const IRCU2_ALIAS: &str = "ircu2";
const IRCU2_DESCRIPTION: &str = "ircu2 conformance peer";
/// ircu2's P10 numeric: free on the P10 side (the mesh takes `1 + member id` and `1 + 1023`).
const IRCU2_NUMERIC: u16 = 60;
const LINK_PASSWORD: &str = "conformance-p10";
/// A soft split of the mesh ends this long after its partition (stage 2): short, so the split shows quickly.
const NETSPLIT_DELAY_MS: u64 = 4000;

const READY: Duration = Duration::from_secs(120);
/// The gateway's link gate opens once a hub has held its lease for 15 s.
const LINKED: Duration = Duration::from_secs(150);
/// How long a receiver may take to see a relayed line.
const SEE: Duration = Duration::from_secs(8);
/// How long a receiver is watched for a line it must not get.
const QUIET: Duration = Duration::from_millis(2500);
/// A heal can wait for the link damping hold.
const HEAL: Duration = Duration::from_secs(240);

/// Known failures: (event prefix, initiated-on side, reason). A failing check whose event starts with the prefix and
/// whose initiator is on that side is reported but does not fail the suite.
const KNOWN: &[(&str, &str, &str)] = &[];

#[test]
fn ircu2_through_the_gateway_network_features_off() {
    run("ircu2_through_the_gateway_network_features_off", false);
}

#[test]
fn ircu2_through_the_gateway_network_features_on() {
    run("ircu2_through_the_gateway_network_features_on", true);
}

fn run(name: &str, features: bool) {
    if std::env::var("IRCU3_DOCKER").ok().as_deref() != Some("1") {
        eprintln!("SKIP {name}: IRCU3_DOCKER is not 1");
        return;
    }
    // The ircu2 image is built from an ircu2 checkout by `just gateway-ircu2`, which sets this; the other Docker
    // runs (CI's included) have no ircu2 to link.
    if std::env::var_os("IRCU3_IRCU2_IMAGE").is_none() {
        eprintln!("SKIP {name}: IRCU3_IRCU2_IMAGE is not set (run it with `just gateway-ircu2`)");
        return;
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let mut net = DockerBackend::new().unwrap_or_else(|e| panic!("{name}: docker backend: {e:#}"));
    let run = net.run_id().to_string();
    let mut report = Report::new(features);
    let outcome = rt.block_on(scenario(&mut net, features, &mut report));
    if let Some(cluster) = net.cluster()
        && let Ok(logs) = rt.block_on(cluster.extra_logs(IRCU2_ALIAS))
    {
        report.ircu2_log = logs;
    }
    let table = report.render();
    let written = report.write();
    let teardown = rt.block_on(net.teardown());
    eprintln!("{table}");
    if let Err(e) = written {
        eprintln!("{name}: writing the report: {e:#}");
    }
    if let Err(e) = outcome {
        panic!("SCENARIO FAILURE scenario={name} backend=docker run_id={run}\n{e:#}\n{table}");
    }
    let failed = report.unexpected_failures();
    if failed > 0 {
        panic!(
            "SCENARIO FAILURE scenario={name} backend=docker run_id={run}\n{failed} checks failed (table above)"
        );
    }
    teardown.unwrap_or_else(|e| panic!("{name}: teardown: {e:#}"));
}

fn topology(features: bool) -> Topology {
    let mut setup = GatewaySetup::new(
        1,
        P10LinkSection {
            name: IRCU2_NAME.to_string(),
            password: LINK_PASSWORD.to_string(),
            accept_from: P10_ACCEPT_FROM.iter().map(|s| s.to_string()).collect(),
            port: P10_PORT,
        },
    );
    // ircu2 is a P10 hub, not services: no U:line on the mesh side.
    setup.p10.uworld.clear();
    setup.p10.network_features = features;
    let mut t = Topology::quick();
    t.set_gateways(Some(setup)).expect("gateway member");
    t.set_netsplit_delay(Some(NETSPLIT_DELAY_MS));
    t
}

// ---------------------------------------------------------------------------------------------------------------
// The report.

/// One check: what `from` did and what `on` saw.
#[derive(Debug, Clone)]
struct Row {
    phase: String,
    event: String,
    from: String,
    on: String,
    expected: String,
    got: String,
    ok: bool,
    known: Option<&'static str>,
}

struct Report {
    features: bool,
    phase: String,
    rows: Vec<Row>,
    notes: Vec<String>,
    ircu2_log: String,
}

impl Report {
    fn new(features: bool) -> Report {
        Report {
            features,
            phase: String::new(),
            rows: Vec::new(),
            notes: Vec::new(),
            ircu2_log: String::new(),
        }
    }

    fn phase(&mut self, p: &str) {
        eprintln!("== phase {p}");
        self.phase = p.to_string();
    }

    fn note(&mut self, n: impl Into<String>) {
        let n = n.into();
        eprintln!("note: {n}");
        self.notes.push(n);
    }

    /// Records a check of `event` initiated by `from` (`side/label`) as seen by `on`.
    fn check(&mut self, event: &str, from: &str, on: &str, expected: &str, got: &str, ok: bool) {
        let side = from.split('/').next().unwrap_or("");
        let known = (!ok)
            .then(|| {
                KNOWN
                    .iter()
                    .find(|(e, s, _)| event.starts_with(e) && *s == side)
                    .map(|(_, _, why)| *why)
            })
            .flatten();
        if !ok {
            eprintln!(
                "MISMATCH {event} from={from} on={on}\n  expected: {expected}\n  got:      {got}"
            );
        }
        self.rows.push(Row {
            phase: self.phase.clone(),
            event: event.to_string(),
            from: from.to_string(),
            on: on.to_string(),
            expected: expected.to_string(),
            got: got.to_string(),
            ok,
            known,
        });
    }

    fn unexpected_failures(&self) -> usize {
        self.rows
            .iter()
            .filter(|r| !r.ok && r.known.is_none())
            .count()
    }

    fn render(&self) -> String {
        let mut out = String::new();
        let failed: Vec<&Row> = self.rows.iter().filter(|r| !r.ok).collect();
        let _ = writeln!(
            out,
            "gateway_ircu2 network_features={}: {} checks, {} passed, {} failed ({} known)",
            self.features,
            self.rows.len(),
            self.rows.len() - failed.len(),
            failed.len(),
            failed.iter().filter(|r| r.known.is_some()).count()
        );
        if !failed.is_empty() {
            let _ = writeln!(
                out,
                "| phase | event | initiated on | observed on | expected | got | known |"
            );
            let _ = writeln!(out, "|---|---|---|---|---|---|---|");
            for r in failed {
                let _ = writeln!(
                    out,
                    "| {} | {} | {} | {} | `{}` | `{}` | {} |",
                    r.phase,
                    r.event,
                    r.from,
                    r.on,
                    r.expected.replace('|', "\\|"),
                    r.got.replace('|', "\\|"),
                    r.known.unwrap_or("")
                );
            }
        }
        for n in &self.notes {
            let _ = writeln!(out, "note: {n}");
        }
        out
    }

    /// Writes every check and the notes to `tests-output/gateway-ircu2/features-<on|off>.txt` (under the workspace).
    fn write(&self) -> anyhow::Result<()> {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests-output/gateway-ircu2");
        std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        let tag = if self.features { "on" } else { "off" };
        let mut all = self.render();
        let _ = writeln!(all, "\nEvery check:");
        for r in &self.rows {
            let _ = writeln!(
                all,
                "{} [{}] {} | from {} | on {} | expected `{}` | got `{}`{}",
                if r.ok { "PASS" } else { "FAIL" },
                r.phase,
                r.event,
                r.from,
                r.on,
                r.expected,
                r.got,
                r.known
                    .map(|k| format!(" | known: {k}"))
                    .unwrap_or_default()
            );
        }
        std::fs::write(dir.join(format!("features-{tag}.txt")), all)?;
        std::fs::write(dir.join(format!("ircu2-{tag}.log")), &self.ircu2_log)?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Clients.

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Side {
    Mesh,
    Ircu2,
}

impl Side {
    fn name(self) -> &'static str {
        match self {
            Side::Mesh => "mesh",
            Side::Ircu2 => "ircu2",
        }
    }
}

/// A test client: its connection, the lines received and not yet matched, and who it is.
struct Cl {
    nick: String,
    /// `nick!user@host` as its own server shows it (`USERHOST`).
    mask: String,
    side: Side,
    /// The server it is connected to (`hub1.testnet`, `ircu2.testnet`, …).
    server: String,
    irc: IrcClient,
    buf: Vec<String>,
}

fn parsed(raw: &str) -> Option<IrcLine> {
    let mut l = parse(raw.as_bytes()).ok()?;
    l.tags.clear();
    Some(l)
}

/// The nick of a line's `nick!user@host` prefix.
fn src_nick(l: &IrcLine) -> &str {
    l.prefix
        .as_deref()
        .map(|p| p.split('!').next().unwrap_or(p))
        .unwrap_or("")
}

fn eq_ic(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// Numerics and commands that end a query.
fn is_error(l: &IrcLine) -> bool {
    l.command.len() == 3
        && l.command.starts_with(['4', '5'])
        && l.command.chars().all(|c| c.is_ascii_digit())
}

impl Cl {
    fn label(&self) -> String {
        format!("{}/{}@{}", self.side.name(), self.nick, self.server)
    }

    fn drain(&mut self) {
        self.buf.extend(self.irc.take_lines());
    }

    fn clear(&mut self) {
        self.drain();
        self.buf.clear();
    }

    fn send(&self, line: &str) {
        if let Err(e) = self.irc.send(line) {
            eprintln!("{}: send {line:?}: {e:#}", self.nick);
        }
    }

    /// The first unmatched line satisfying `pred` within `timeout`, removed from the buffer.
    async fn wait(&mut self, pred: &dyn Fn(&IrcLine) -> bool, timeout: Duration) -> Option<String> {
        let deadline = Instant::now() + timeout;
        loop {
            self.drain();
            if let Some(i) = self.buf.iter().position(|raw| {
                parsed(raw).is_some_and(|l| l.command != "PING" && l.command != "PONG" && pred(&l))
            }) {
                return Some(self.buf.remove(i));
            }
            if Instant::now() >= deadline || self.irc.is_closed() {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    }

    /// Sends `line` and returns the lines received up to and including the first one satisfying `end` (or an error
    /// numeric), within [`SEE`].
    async fn query(&mut self, line: &str, end: &dyn Fn(&IrcLine) -> bool) -> Vec<IrcLine> {
        // Lines that came before the query stay unmatched for later waits.
        self.drain();
        let mut kept: Vec<String> = std::mem::take(&mut self.buf);
        self.send(line);
        let deadline = Instant::now() + SEE;
        let mut out = Vec::new();
        loop {
            self.drain();
            let lines: Vec<String> = std::mem::take(&mut self.buf);
            let mut done = false;
            let mut rest = Vec::new();
            for raw in lines {
                if done {
                    rest.push(raw);
                    continue;
                }
                let Some(l) = parsed(&raw) else { continue };
                if l.command == "PING" || l.command == "PONG" || l.command == "NOTICE" {
                    rest.push(raw);
                    continue;
                }
                // Relayed traffic (a prefix with `!`) is not part of the reply.
                if l.prefix.as_deref().is_some_and(|p| p.contains('!')) {
                    rest.push(raw);
                    continue;
                }
                done = end(&l) || is_error(&l);
                out.push(l);
            }
            kept.extend(rest);
            if done || Instant::now() >= deadline {
                self.buf = kept;
                return out;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    }

    /// Updates `mask` from `USERHOST`.
    async fn refresh_mask(&mut self) {
        let nick = self.nick.clone();
        let reply = self
            .query(&format!("USERHOST {nick}"), &|l| l.command == "302")
            .await;
        if let Some(v) = reply
            .iter()
            .find(|l| l.command == "302")
            .and_then(|l| l.params.last())
        {
            // `nick[*]=[+-]user@host`
            if let Some((n, rest)) = v.trim().split_once('=') {
                let n = n.trim_end_matches('*');
                let uh = rest.trim_start_matches(['+', '-']);
                self.mask = format!("{n}!{uh}");
            }
        }
    }
}

async fn connect(
    addr: &str,
    tls: bool,
    opts: IrcConnectOpts,
    side: Side,
    server: &str,
) -> anyhow::Result<Cl> {
    let irc = IrcClient::connect(
        addr,
        tls.then_some(ircu3_harness::TlsVersion::Any),
        &opts.nick,
    )
    .await?;
    let reg = irc
        .register(&opts, Duration::from_secs(30))
        .await
        .with_context(|| format!("{} registers on {server}", opts.nick))?;
    let mut c = Cl {
        nick: reg.nick,
        mask: String::new(),
        side,
        server: server.to_string(),
        irc,
        buf: Vec::new(),
    };
    // The registration burst ends with the MOTD (or 422 without one).
    c.wait(&|l| l.command == "376" || l.command == "422", SEE)
        .await;
    c.refresh_mask().await;
    if c.mask.is_empty() {
        bail!(
            "{}: no USERHOST reply; transcript {:?}",
            c.nick,
            c.irc.transcript()
        );
    }
    Ok(c)
}

// ---------------------------------------------------------------------------------------------------------------
// The suite.

/// Client indexes.
const A: usize = 0; // mesh hub1, the hub actor
const B: usize = 1; // mesh leaf1, the leaf actor (TLS, logged in)
const C: usize = 2; // ircu2 actor
const D: usize = 3; // mesh hub2 observer
const E: usize = 4; // mesh leaf2 observer (the split leaf)
const F: usize = 5; // ircu2 observer
const G: usize = 6; // mesh operator (hub3)
const H: usize = 7; // ircu2 operator

const ACTORS: [usize; 3] = [A, B, C];
const MEMBERS: [usize; 6] = [A, B, C, D, E, F];

struct Suite<'r> {
    c: Vec<Cl>,
    r: &'r mut Report,
    /// Channel members by channel.
    chans: BTreeMap<String, BTreeSet<usize>>,
}

type Pred = Box<dyn Fn(&IrcLine) -> bool>;

/// A line from `nick` with `command` and first parameter `p0` (case-insensitive).
fn from_cmd(nick: &str, command: &str, p0: Option<&str>) -> Pred {
    let nick = nick.to_string();
    let command = command.to_string();
    let p0 = p0.map(str::to_string);
    Box::new(move |l: &IrcLine| {
        eq_ic(src_nick(l), &nick)
            && l.command == command
            && p0
                .as_deref()
                .is_none_or(|p| l.params.first().is_some_and(|x| eq_ic(x, p)))
    })
}

/// The WHOX fields a `WHO <mask> [<selectors>]%<fields>[,<querytype>]` query asks for, in the order a `354` reply
/// shows them (IRCu's `t c u i h s n f d l a o r`, `whocmds.c` `do_who`, whatever order they are asked in); empty for
/// any other query and for the default `352` reply.
fn whox_fields(query: &str) -> Vec<char> {
    let mut words = query.split_whitespace();
    if !words.next().is_some_and(|w| w.eq_ignore_ascii_case("WHO")) {
        return Vec::new();
    }
    let Some((_, after)) = words.nth(1).and_then(|o| o.split_once('%')) else {
        return Vec::new();
    };
    let asked: BTreeSet<char> = after
        .split(',')
        .next()
        .unwrap_or("")
        .chars()
        .map(|c| c.to_ascii_lowercase())
        .collect();
    "tcuihsnfdlaor"
        .chars()
        .filter(|c| asked.contains(c))
        .collect()
}

fn show(l: &Option<String>) -> String {
    l.clone().unwrap_or_else(|| "<nothing>".to_string())
}

fn same(a: &str, b: &str) -> bool {
    match (parsed(a), parsed(b)) {
        (Some(x), Some(y)) => x == y,
        _ => a == b,
    }
}

impl Suite<'_> {
    fn members(&self, chan: &str) -> BTreeSet<usize> {
        self.chans
            .get(&chan.to_lowercase())
            .cloned()
            .unwrap_or_default()
    }

    fn side_of(&self, i: usize) -> Side {
        self.c[i].side
    }

    /// `from` sends `line`; the line `from` gets back matching `echo` is what every one of `observers` must see.
    /// Returns whether the echo came.
    async fn echoed(
        &mut self,
        event: &str,
        from: usize,
        line: &str,
        echo: &Pred,
        observers: &[usize],
    ) -> bool {
        for &i in observers.iter().chain([&from]) {
            self.c[i].clear();
        }
        self.c[from].send(line);
        let own = self.c[from].wait(echo.as_ref(), SEE).await;
        let from_label = self.c[from].label();
        let Some(expected) = own else {
            self.c[from].drain();
            let got = self.c[from].buf.join(" / ");
            self.r.check(
                event,
                &from_label,
                &from_label,
                &format!("the echo of {line:?}"),
                if got.is_empty() { "<nothing>" } else { &got },
                false,
            );
            for &o in observers {
                let seen = self.c[o].wait(echo.as_ref(), QUIET).await;
                if let Some(seen) = seen {
                    let on = self.c[o].label();
                    self.r
                        .check(event, &from_label, &on, "<nothing>", &seen, false);
                }
            }
            return false;
        };
        for &o in observers {
            let got = self.c[o].wait(echo.as_ref(), SEE).await;
            let ok = got.as_deref().is_some_and(|g| same(g, &expected));
            let on = self.c[o].label();
            self.r
                .check(event, &from_label, &on, &expected, &show(&got), ok);
        }
        true
    }

    /// `from` sends `line`; each of `observers` must see exactly `expected` (matched by `pred`).
    async fn relayed(
        &mut self,
        event: &str,
        from: usize,
        line: &str,
        pred: &Pred,
        expected: &str,
        observers: &[usize],
    ) {
        for &i in observers.iter().chain([&from]) {
            self.c[i].clear();
        }
        self.c[from].send(line);
        let from_label = self.c[from].label();
        for &o in observers {
            let got = self.c[o].wait(pred.as_ref(), SEE).await;
            let ok = got.as_deref().is_some_and(|g| same(g, expected));
            let on = self.c[o].label();
            self.r
                .check(event, &from_label, &on, expected, &show(&got), ok);
        }
    }

    /// `from` sends `line`, which must be refused with numeric `refusal` to `from` and reach none of `observers`.
    async fn refused(
        &mut self,
        event: &str,
        from: usize,
        line: &str,
        refusal: &str,
        pred: &Pred,
        observers: &[usize],
    ) {
        for &i in observers.iter().chain([&from]) {
            self.c[i].clear();
        }
        self.c[from].send(line);
        let from_label = self.c[from].label();
        let refusal_owned = refusal.to_string();
        let got = self.c[from]
            .wait(&move |l: &IrcLine| l.command == refusal_owned, SEE)
            .await;
        self.r.check(
            event,
            &from_label,
            &from_label,
            &format!("numeric {refusal}"),
            &show(&got),
            got.is_some(),
        );
        for &o in observers {
            let got = self.c[o].wait(pred.as_ref(), QUIET).await;
            let on = self.c[o].label();
            self.r.check(
                event,
                &from_label,
                &on,
                "<nothing>",
                &show(&got),
                got.is_none(),
            );
        }
    }

    /// `who` joins `chan`; every member already there sees its JOIN as `who` does.
    async fn join(&mut self, who: usize, chan: &str, key: Option<&str>) -> bool {
        let observers: Vec<usize> = self
            .members(chan)
            .into_iter()
            .filter(|&m| m != who)
            .collect();
        let nick = self.c[who].nick.clone();
        let line = match key {
            Some(k) => format!("JOIN {chan} {k}"),
            None => format!("JOIN {chan}"),
        };
        let ok = self
            .echoed(
                &format!("JOIN {chan}"),
                who,
                &line,
                &from_cmd(&nick, "JOIN", Some(chan)),
                &observers,
            )
            .await;
        if ok {
            self.chans
                .entry(chan.to_lowercase())
                .or_default()
                .insert(who);
        }
        ok
    }

    async fn part(&mut self, who: usize, chan: &str, reason: &str) {
        let observers: Vec<usize> = self
            .members(chan)
            .into_iter()
            .filter(|&m| m != who)
            .collect();
        let nick = self.c[who].nick.clone();
        self.echoed(
            &format!("PART {chan} with reason"),
            who,
            &format!("PART {chan} :{reason}"),
            &from_cmd(&nick, "PART", Some(chan)),
            &observers,
        )
        .await;
        if let Some(m) = self.chans.get_mut(&chan.to_lowercase()) {
            m.remove(&who);
        }
    }

    /// `op` sets `modes` on `chan`; every other member sees the MODE line `op` gets back.
    async fn mode(&mut self, op: usize, chan: &str, modes: &str) {
        let observers: Vec<usize> = self
            .members(chan)
            .into_iter()
            .filter(|&m| m != op)
            .collect();
        let nick = self.c[op].nick.clone();
        self.echoed(
            &format!("MODE {modes}"),
            op,
            &format!("MODE {chan} {modes}"),
            &from_cmd(&nick, "MODE", Some(chan)),
            &observers,
        )
        .await;
    }

    /// A query's reply as `viewer` sees it, normalized for comparing viewers: no source, the viewer's nick as `$me`,
    /// the NAMES and WHOIS channel lists sorted, WHOIS idle seconds dropped.
    async fn view(&mut self, viewer: usize, line: &str, end: &[&str]) -> Vec<String> {
        let end: Vec<String> = end.iter().map(|s| s.to_string()).collect();
        self.view_until(viewer, line, &move |l: &IrcLine| end.contains(&l.command))
            .await
    }

    /// [`Self::view`] up to the first line satisfying `end`.
    async fn view_until(
        &mut self,
        viewer: usize,
        line: &str,
        end: &dyn Fn(&IrcLine) -> bool,
    ) -> Vec<String> {
        let me = self.c[viewer].nick.clone();
        let whox = whox_fields(line);
        let lines = self.c[viewer].query(line, end).await;
        lines
            .into_iter()
            .map(|l| {
                let mut params = l.params.clone();
                if params.first().is_some_and(|p| eq_ic(p, &me)) {
                    params[0] = "$me".to_string();
                }
                match l.command.as_str() {
                    "353" | "319" => {
                        if let Some(last) = params.last_mut() {
                            let mut v: Vec<&str> = last.split_whitespace().collect();
                            v.sort_unstable();
                            *last = v.join(" ");
                        }
                    }
                    "317" if params.len() > 2 => params[2] = "<idle>".to_string(),
                    // `<hops> <realname>`: the hop count depends on where the viewer is.
                    "352" => {
                        if let Some(last) = params.last_mut()
                            && let Some((_, real)) = last.split_once(' ')
                        {
                            *last = format!("<hops> {real}");
                        }
                    }
                    // WHOX: the hop count (`d`) as in `352`; the idle time (`l`) is shown only for the viewer's own
                    // server's users (`whocmds.c` 227-237), so it depends on where the viewer is too.
                    "354" => {
                        for (i, f) in whox.iter().enumerate() {
                            let value = match f {
                                'd' => "<hops>",
                                'l' => "<idle>",
                                _ => continue,
                            };
                            if let Some(p) = params.get_mut(i + 1) {
                                *p = value.to_string();
                            }
                        }
                    }
                    _ => {}
                }
                format!("{} {}", l.command, params.join(" | "))
            })
            .collect()
    }

    /// Compares what each of `viewers` sees for `query` with what `reference` sees.
    async fn same_view(
        &mut self,
        what: &str,
        query: &str,
        end: &[&str],
        reference: usize,
        viewers: &[usize],
    ) -> Vec<String> {
        self.same_view_but(what, query, end, &[], reference, viewers)
            .await
    }

    /// [`Self::same_view`] without the reply lines whose numeric is in `skip` (lines that depend on where the viewer
    /// is, not on the state).
    async fn same_view_but(
        &mut self,
        what: &str,
        query: &str,
        end: &[&str],
        skip: &[&str],
        reference: usize,
        viewers: &[usize],
    ) -> Vec<String> {
        let keep = |lines: Vec<String>| -> Vec<String> {
            lines
                .into_iter()
                .filter(|l| !skip.iter().any(|n| l.starts_with(&format!("{n} "))))
                .collect()
        };
        let want = keep(self.view(reference, query, end).await);
        let ref_label = self.c[reference].label();
        for &v in viewers {
            if v == reference {
                continue;
            }
            let got = keep(self.view(v, query, end).await);
            let on = self.c[v].label();
            self.r.check(
                what,
                &format!("view of {ref_label}"),
                &on,
                &want.join(" ; "),
                &got.join(" ; "),
                got == want,
            );
        }
        want
    }

    /// The visible state of `chan` from every member: NAMES, MODE with 329, TOPIC with 333, the ban list.
    async fn channel_state(&mut self, chan: &str) {
        let viewers: Vec<usize> = self.members(chan).into_iter().collect();
        let Some(&reference) = viewers.iter().find(|&&v| self.side_of(v) == Side::Ircu2) else {
            return;
        };
        self.same_view(
            &format!("state NAMES {chan}"),
            &format!("NAMES {chan}"),
            &["366"],
            reference,
            &viewers,
        )
        .await;
        // IRCu shows the key to channel operators only: compare operators with operators.
        let names = self
            .view(reference, &format!("NAMES {chan}"), &["366"])
            .await;
        let ops: BTreeSet<String> = names
            .iter()
            .filter(|l| l.starts_with("353 "))
            .flat_map(|l| {
                l.rsplit(" | ")
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .map(str::to_string)
                    .collect::<Vec<_>>()
            })
            .filter_map(|n| n.strip_prefix('@').map(str::to_lowercase))
            .collect();
        for group_ops in [true, false] {
            let group: Vec<usize> = viewers
                .iter()
                .copied()
                .filter(|&v| ops.contains(&self.c[v].nick.to_lowercase()) == group_ops)
                .collect();
            let Some(&g_ref) = group
                .iter()
                .find(|&&v| self.side_of(v) == Side::Ircu2)
                .or(group.first())
            else {
                continue;
            };
            let what = format!(
                "state MODE {chan} ({})",
                if group_ops { "chanop" } else { "member" }
            );
            self.same_view(&what, &format!("MODE {chan}"), &["329"], g_ref, &group)
                .await;
        }
        self.same_view(
            &format!("state TOPIC {chan}"),
            &format!("TOPIC {chan}"),
            &["333", "331"],
            reference,
            &viewers,
        )
        .await;
        self.same_view(
            &format!("state bans {chan}"),
            &format!("MODE {chan} +b"),
            &["368"],
            reference,
            &viewers,
        )
        .await;
    }

    /// WHOIS of `target` from every one of `viewers`, against a viewer on the target's own side; also the
    /// two-argument WHOIS (`317` signon from the target's server).
    async fn whois_state(&mut self, target: usize, viewers: &[usize]) {
        let nick = self.c[target].nick.clone();
        let side = self.side_of(target);
        let reference = viewers
            .iter()
            .copied()
            .find(|&v| v != target && self.side_of(v) == side)
            .unwrap_or(viewers[0]);
        let others: Vec<usize> = viewers.iter().copied().filter(|&v| v != target).collect();
        // The one-argument WHOIS shows `317` only to a viewer on the target's own server, in ircu2
        // (`ircd/m_whois.c` 229-233) as on the mesh; the two-argument form below asks that server, so every viewer
        // gets it there.
        let want = self
            .same_view_but(
                &format!("state WHOIS {nick}"),
                &format!("WHOIS {nick}"),
                &["318"],
                &["317"],
                reference,
                &others,
            )
            .await;
        // The reference itself against what the target is.
        let user = self.c[target]
            .mask
            .split_once('!')
            .map(|x| x.1)
            .unwrap_or("");
        let (u, h) = user.split_once('@').unwrap_or(("", ""));
        let want_311 = format!("311 $me | {nick} | {u} | {h} | * | ircu3 test client");
        let got_311 = want.iter().find(|l| l.starts_with("311 ")).cloned();
        let ok = got_311.as_deref() == Some(want_311.as_str());
        let tl = self.c[target].label();
        let rl = self.c[reference].label();
        self.r.check(
            &format!("WHOIS {nick} 311"),
            &tl,
            &rl,
            &want_311,
            &show(&got_311),
            ok,
        );
        let server = self.c[target].server.clone();
        let got_312 = want.iter().find(|l| l.starts_with("312 ")).cloned();
        let ok = got_312
            .as_deref()
            .is_some_and(|l| l.starts_with(&format!("312 $me | {nick} | {server} | ")));
        self.r.check(
            &format!("WHOIS {nick} 312"),
            &tl,
            &rl,
            &format!("312 $me | {nick} | {server} | …"),
            &show(&got_312),
            ok,
        );
        self.same_view(
            &format!("state WHOIS {nick} {nick}"),
            &format!("WHOIS {nick} {nick}"),
            &["318"],
            reference,
            &others,
        )
        .await;
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Setup.

async fn sign(net: &mut DockerBackend, t: &Topology) -> anyhow::Result<()> {
    let admin = net.network_admin()?;
    let members: Vec<String> = t.members().into_iter().map(|m| m.name).collect();
    let signed = admin.sign(admin.config(&members, 1)?);
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        match net.propose_network_config("hub1", signed.clone()).await? {
            InjectResult::Confirmed { .. } | InjectResult::Unconfirmed { .. } => return Ok(()),
            InjectResult::Refused { reason } if Instant::now() < deadline => {
                eprintln!("config refused ({reason}), retrying");
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            InjectResult::Refused { reason } => bail!("config refused: {reason}"),
        }
    }
}

/// The servers of a LINKS reply: name → (uplink, hop count and description).
fn links_of(lines: &[IrcLine]) -> BTreeMap<String, (String, String)> {
    lines
        .iter()
        .filter(|l| l.command == "364" && l.params.len() >= 4)
        .map(|l| {
            (
                l.params[1].to_lowercase(),
                (l.params[2].to_lowercase(), l.params[3].clone()),
            )
        })
        .collect()
}

/// The servers of a MAP reply with their burst flag (`*` bursting, `!` awaiting the ack, empty) and user count.
fn map_of(lines: &[IrcLine]) -> BTreeMap<String, (String, String)> {
    lines
        .iter()
        .filter(|l| l.command == "015")
        .filter_map(|l| {
            let text = l.params.last()?;
            let body = text.trim_start_matches(['|', '`', '-', ' ']);
            let (flag, rest) = match body.chars().next()? {
                c @ ('*' | '!') => (c.to_string(), &body[1..]),
                _ => (String::new(), body),
            };
            let name = rest.split_whitespace().next()?.to_lowercase();
            let users = text
                .rsplit_once('[')
                .map(|(_, u)| u.trim_end_matches(']').to_string())
                .unwrap_or_default();
            Some((name, (flag, users)))
        })
        .collect()
}

/// Operator `op` on ircu2 links it to the gateway (`CONNECT`), retrying until ircu2's LINKS shows every mesh server.
async fn link(s: &mut Suite<'_>, op: usize, mesh_servers: &[String]) -> anyhow::Result<Duration> {
    let started = Instant::now();
    let deadline = started + LINKED;
    loop {
        let links = s.c[op].query("LINKS", &|l| l.command == "365").await;
        let have = links_of(&links);
        if mesh_servers.iter().all(|m| have.contains_key(m)) {
            return Ok(started.elapsed());
        }
        if Instant::now() >= deadline {
            bail!("ircu2 never linked to the gateway; LINKS: {have:?}");
        }
        if !have.contains_key(P10_NAME) {
            s.c[op].send(&format!("CONNECT {P10_NAME}"));
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
}

async fn scenario(net: &mut DockerBackend, features: bool, r: &mut Report) -> anyhow::Result<()> {
    let t = topology(features);
    net.start(&t, BTreeMap::new()).await.context("start")?;
    for node in net.nodes() {
        net.wait_ready(&node, READY).await?;
    }
    sign(net, &t).await?;
    let cluster = net.cluster().context("cluster")?;
    let gw_ip = cluster.container_ip("gw1").await?;
    let conf = render_conf(&Ircu2Conf {
        name: IRCU2_NAME.to_string(),
        numeric: IRCU2_NUMERIC,
        description: IRCU2_DESCRIPTION.to_string(),
        uplink: Ircu2Uplink {
            name: P10_NAME.to_string(),
            host: gw_ip,
            port: P10_PORT,
            password: LINK_PASSWORD.to_string(),
        },
        uworld: vec![P10_NAME.to_string()],
        oper: (TEST_OPER.0.to_string(), TEST_OPER.1.to_string()),
        network: "testnet".to_string(),
        network_features: features,
        servers_visible: true,
    });
    let image = image_from(
        std::env::var(ircu3_harness::ircu2::IMAGE_ENV)
            .ok()
            .as_deref(),
    );
    cluster.add_ircu2(IRCU2_ALIAS, &image, &conf).await?;
    // The first client registering is the sign that ircu2 is up (the published port accepts connections before).
    let (ircu2, mut h) = {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let addr = cluster.extra_client_addr(IRCU2_ALIAS).await;
            let attempt = match &addr {
                Ok(a) => {
                    connect(
                        a,
                        false,
                        IrcConnectOpts::new("twoop"),
                        Side::Ircu2,
                        IRCU2_NAME,
                    )
                    .await
                }
                Err(e) => Err(anyhow::anyhow!("{e:#}")),
            };
            match attempt {
                Ok(cl) => break (addr?, cl),
                Err(e) if Instant::now() >= deadline => bail!(
                    "ircu2 does not take clients: {e:#}; its log:\n{}",
                    cluster.extra_logs(IRCU2_ALIAS).await.unwrap_or_default()
                ),
                Err(_) => tokio::time::sleep(Duration::from_secs(1)).await,
            }
        }
    };
    let plain = |n: &str| {
        let n = n.to_string();
        async move { cluster.client_addr(&n, false).await }
    };
    let opts = IrcConnectOpts::new;
    let mut c = Vec::new();
    // The two operators first: H links ircu2 and watches the server notices of the link.
    h.send(&format!("OPER {} {}", TEST_OPER.0, TEST_OPER.1));
    h.wait(&|l| l.command == "381", SEE)
        .await
        .context("ircu2 OPER")?;
    let mut g = connect(
        &plain("hub3").await?,
        false,
        opts("meshop"),
        Side::Mesh,
        "hub3.testnet",
    )
    .await?;
    g.send(&format!("OPER {} {}", TEST_OPER.0, TEST_OPER.1));
    g.wait(&|l| l.command == "381", SEE)
        .await
        .context("mesh OPER")?;
    for o in [&mut g, &mut h] {
        o.refresh_mask().await;
        o.send(&format!("MODE {} +w", o.nick));
    }

    let member_servers: Vec<String> = t
        .members()
        .into_iter()
        .filter(|m| !t.is_gateway(&m.name))
        .map(|m| format!("{}.testnet", m.name))
        .collect();
    let mut expected_links: BTreeMap<String, String> = member_servers
        .iter()
        .map(|s| (s.clone(), P10_NAME.to_string()))
        .collect();
    expected_links.insert(format!("hydra.{P10_NAME}"), P10_NAME.to_string());
    expected_links.insert(P10_NAME.to_string(), IRCU2_NAME.to_string());
    expected_links.insert(IRCU2_NAME.to_string(), IRCU2_NAME.to_string());

    let mut s = Suite {
        c: Vec::new(),
        r,
        chans: BTreeMap::new(),
    };
    // H alone links ircu2; the other clients connect once the link is up.
    s.r.phase("link");
    let mesh_names: Vec<String> = expected_links
        .keys()
        .filter(|k| *k != IRCU2_NAME)
        .cloned()
        .collect();
    s.c.push(h);
    let took = link(&mut s, 0, &mesh_names).await?;
    s.r.note(format!("ircu2 linked to gw1 after {took:?}"));
    let h = s.c.pop().context("h")?;

    // The other clients.
    c.push(
        connect(
            &plain("hub1").await?,
            false,
            opts("hubby"),
            Side::Mesh,
            "hub1.testnet",
        )
        .await?,
    );
    c.push(
        connect(
            &cluster.client_addr("leaf1", true).await?,
            true,
            opts("leafy").sasl("alice", "alice-secret"),
            Side::Mesh,
            "leaf1.testnet",
        )
        .await?,
    );
    c.push(connect(&ircu2, false, opts("twoey"), Side::Ircu2, IRCU2_NAME).await?);
    c.push(
        connect(
            &plain("hub2").await?,
            false,
            opts("obhub2"),
            Side::Mesh,
            "hub2.testnet",
        )
        .await?,
    );
    c.push(
        connect(
            &plain("leaf2").await?,
            false,
            opts("obleaf2"),
            Side::Mesh,
            "leaf2.testnet",
        )
        .await?,
    );
    c.push(connect(&ircu2, false, opts("obtwo"), Side::Ircu2, IRCU2_NAME).await?);
    c.push(g);
    c.push(h);
    s.c = c;

    // Burst state and the snotices of the link.
    let h_seen: Vec<String> = {
        s.c[H].drain();
        s.c[H].buf.clone()
    };
    let snotice = |lines: &[String], text: &str| lines.iter().any(|l| l.contains(text));
    let want = format!("Completed net.burst from {P10_NAME}.");
    s.r.check(
        "link: net.burst snotice",
        "mesh/gw1",
        &s.c[H].label(),
        &want,
        if snotice(&h_seen, &want) {
            &want
        } else {
            "<not seen>"
        },
        snotice(&h_seen, &want),
    );
    let want = format!("{P10_NAME} acknowledged end of net.burst.");
    s.r.check(
        "link: end of burst ack snotice",
        "mesh/gw1",
        &s.c[H].label(),
        &want,
        if snotice(&h_seen, &want) {
            &want
        } else {
            "<not seen>"
        },
        snotice(&h_seen, &want),
    );
    tree_checks(&mut s, &expected_links, "after link").await;

    let soak_config = soak::SoakConfig::from_env()?;
    if !soak::SoakConfig::only() {
        scripted(&mut s, net, &ircu2, &expected_links, &mesh_names).await?;
    }

    s.r.phase("soak");
    let cluster = net.cluster().context("cluster")?;
    soak::soak(&mut s, cluster, &ircu2, &mesh_names, features, &soak_config).await
}

/// The scripted phases: every event from every side, then the state.
async fn scripted(
    s: &mut Suite<'_>,
    net: &mut DockerBackend,
    ircu2: &str,
    expected_links: &BTreeMap<String, String>,
    mesh_names: &[String],
) -> anyhow::Result<()> {
    // ---- Registration and introduction.
    s.r.phase("introduction");
    for target in [A, B, C, G, H] {
        let viewers: Vec<usize> = MEMBERS.iter().copied().filter(|&v| v != target).collect();
        s.whois_state(target, &viewers).await;
        let nick = s.c[target].nick.clone();
        let reference = viewers
            .iter()
            .copied()
            .find(|&v| s.side_of(v) == s.side_of(target))
            .unwrap_or(viewers[0]);
        s.same_view(
            &format!("state WHO {nick}"),
            &format!("WHO {nick}"),
            &["315"],
            reference,
            &viewers,
        )
        .await;
    }
    // Operators see more: 313 from both sides.
    for (op, target) in [(G, H), (H, G)] {
        let nick = s.c[target].nick.clone();
        let lines = s.view(op, &format!("WHOIS {nick}"), &["318"]).await;
        let ok = lines.iter().any(|l| l.starts_with("313 "));
        let tl = s.c[target].label();
        let ol = s.c[op].label();
        s.r.check(
            "OPER: WHOIS 313",
            &tl,
            &ol,
            "a 313 line",
            &lines.join(" ; "),
            ok,
        );
    }

    // ---- WHO and WHOX, before any other channel exists.
    s.r.phase("who");
    who_suite(s).await;

    // ---- Channels.
    s.r.phase("channels");
    for x in ACTORS {
        channel_suite(s, x).await;
    }
    for x in ACTORS {
        let chan = chan_of(x);
        s.r.phase("channel state");
        s.channel_state(&chan).await;
    }

    // ---- Several commands of a mesh client in one write, seen in order on ircu2.
    s.r.phase("order");
    order_suite(s, net.cluster().context("cluster")?).await?;

    // ---- Messages to users, AWAY, NICK, SILENCE, user modes.
    s.r.phase("users");
    user_suite(s).await;

    // ---- Operators: KILL, QUIT, WALLOPS, $mask, GLINE.
    s.r.phase("operators");
    oper_suite(s, net.cluster().context("cluster")?, ircu2).await?;

    // ---- Netsplit of leaf2 and its netjoin.
    s.r.phase("netsplit");
    netsplit_suite(s, net, expected_links).await?;

    // ---- ircu2 SQUIT and relink.
    s.r.phase("relink");
    relink_suite(s, expected_links, mesh_names).await?;

    s.r.phase("final state");
    for x in ACTORS {
        let chan = chan_of(x);
        s.channel_state(&chan).await;
    }
    for target in [A, B, C] {
        let viewers: Vec<usize> = MEMBERS.iter().copied().filter(|&v| v != target).collect();
        s.whois_state(target, &viewers).await;
    }
    Ok(())
}

/// A line as [`Suite::in_order`] compares it: the command and its parameters, without the prefix (a `QUIT`'s reason
/// left out: each side words it).
fn order_shape(l: &IrcLine) -> String {
    if l.command == "QUIT" {
        return "QUIT".to_string();
    }
    std::iter::once(l.command.as_str())
        .chain(l.params.iter().map(String::as_str))
        .collect::<Vec<_>>()
        .join(" | ")
}

impl Suite<'_> {
    /// `from` sends `lines` in one write; `observer` must see the lines of `from` that `expected` lists (in
    /// [`order_shape`] form), one each, in that order, as ircu2 relays the commands of a client of its own.
    async fn in_order(
        &mut self,
        event: &str,
        from: usize,
        lines: &[&str],
        observer: usize,
        expected: &[String],
    ) {
        for i in [from, observer] {
            self.c[i].clear();
        }
        if let Err(e) = self.c[from].irc.send_lines(lines) {
            eprintln!("{}: send {lines:?}: {e:#}", self.c[from].nick);
        }
        let nick = self.c[from].nick.clone();
        let mut got = Vec::new();
        let deadline = Instant::now() + SEE;
        while got.len() < expected.len() && Instant::now() < deadline {
            let left = deadline.saturating_duration_since(Instant::now());
            let pred = |l: &IrcLine| {
                eq_ic(src_nick(l), &nick)
                    && matches!(
                        l.command.as_str(),
                        "MODE" | "KICK" | "JOIN" | "PART" | "PRIVMSG" | "QUIT" | "TOPIC"
                    )
            };
            match self.c[observer].wait(&pred, left).await {
                Some(raw) => got.extend(parsed(&raw).map(|l| order_shape(&l))),
                None => break,
            }
        }
        let from_label = self.c[from].label();
        let on = self.c[observer].label();
        self.r.check(
            event,
            &from_label,
            &on,
            &expected.join(" ; "),
            &got.join(" ; "),
            got == expected,
        );
    }
}

/// Several commands of a mesh client in one write (one read on its server, its events close together on the
/// gateway): the ircu2 observer sees each change in turn, as ircu2 relays the commands of one of its own clients, not
/// the net change (a mode undone at once, an op and a deop, a join and a part all show; a `KICK` comes after the
/// `MODE -o` before it; a message comes before its sender's `QUIT`).
async fn order_suite(
    s: &mut Suite<'_>,
    cluster: &ircu3_harness::docker::DockerCluster,
) -> anyhow::Result<()> {
    let chan = "#conf-order";
    s.join(A, chan, None).await;
    for m in [D, F] {
        s.join(m, chan, None).await;
    }
    let dn = s.c[D].nick.clone();
    let shape = |parts: &[&str]| parts.join(" | ");
    s.mode(A, chan, "+m").await;
    s.in_order(
        "one write: MODE -m, MODE +m",
        A,
        &[&format!("MODE {chan} -m"), &format!("MODE {chan} +m")],
        F,
        &[shape(&["MODE", chan, "-m"]), shape(&["MODE", chan, "+m"])],
    )
    .await;
    // Moderated, an unvoiced member's message is refused and its part reason dropped (`m_part`, `ircd/m_part.c`).
    s.mode(A, chan, "-m").await;
    s.in_order(
        "one write: MODE +o, MODE -o",
        A,
        &[
            &format!("MODE {chan} +o {dn}"),
            &format!("MODE {chan} -o {dn}"),
        ],
        F,
        &[
            shape(&["MODE", chan, "+o", &dn]),
            shape(&["MODE", chan, "-o", &dn]),
        ],
    )
    .await;
    s.in_order(
        "one write: JOIN, PART",
        B,
        &[&format!("JOIN {chan}"), &format!("PART {chan} :order part")],
        F,
        &[shape(&["JOIN", chan]), shape(&["PART", chan, "order part"])],
    )
    .await;
    s.mode(A, chan, &format!("+o {dn}")).await;
    s.in_order(
        "one write: MODE -o, KICK",
        A,
        &[
            &format!("MODE {chan} -o {dn}"),
            &format!("KICK {chan} {dn} :order kick"),
        ],
        F,
        &[
            shape(&["MODE", chan, "-o", &dn]),
            shape(&["KICK", chan, &dn, "order kick"]),
        ],
    )
    .await;
    if let Some(m) = s.chans.get_mut(chan) {
        m.remove(&D);
    }
    // A client that says something and quits in one write.
    let addr = cluster.client_addr("hub1", false).await?;
    let cl = connect(
        &addr,
        false,
        IrcConnectOpts::new("ordermesh"),
        Side::Mesh,
        "hub1.testnet",
    )
    .await?;
    s.c.push(cl);
    let v = s.c.len() - 1;
    s.join(v, chan, None).await;
    s.in_order(
        "one write: PRIVMSG, QUIT",
        v,
        &[&format!("PRIVMSG {chan} :last words"), "QUIT :order quit"],
        F,
        &[shape(&["PRIVMSG", chan, "last words"]), "QUIT".to_string()],
    )
    .await;
    if let Some(m) = s.chans.get_mut(chan) {
        m.remove(&v);
    }
    Ok(())
}

/// The channel actor `x` creates.
fn chan_of(x: usize) -> String {
    match x {
        A => "#conf-hub",
        B => "#conf-leaf",
        _ => "#conf-two",
    }
    .to_string()
}

/// The two other actors of `x`: one on the other side first.
fn others_of(x: usize) -> (usize, usize) {
    match x {
        A => (C, B),
        B => (C, A),
        _ => (A, B),
    }
}

/// The operator on the other side of `x`.
fn other_oper(s: &Suite<'_>, x: usize) -> usize {
    if s.side_of(x) == Side::Mesh { H } else { G }
}

async fn tree_checks(s: &mut Suite<'_>, expected: &BTreeMap<String, String>, when: &str) {
    let links = s.c[C].query("LINKS", &|l| l.command == "365").await;
    let have = links_of(&links);
    let have_up: BTreeMap<String, String> =
        have.iter().map(|(k, v)| (k.clone(), v.0.clone())).collect();
    let cl = s.c[C].label();
    s.r.check(
        &format!("LINKS on ircu2 ({when})"),
        "mesh/gw1",
        &cl,
        &format!("{expected:?}"),
        &format!("{have_up:?}"),
        &have_up == expected,
    );
    let map = s.c[C].query("MAP", &|l| l.command == "017").await;
    let flags = map_of(&map);
    let bursting: Vec<String> = flags
        .iter()
        .filter(|(_, (f, _))| !f.is_empty())
        .map(|(n, (f, _))| format!("{f}{n}"))
        .collect();
    s.r.check(
        &format!("MAP on ircu2: no server bursting ({when})"),
        "mesh/gw1",
        &cl,
        "no * or ! flags",
        &format!("{bursting:?} of {flags:?}"),
        bursting.is_empty() && flags.len() == expected.len(),
    );
    // User counts per server in ircu2's MAP: the test's clients connected there.
    let al = s.c[A].label();
    for (name, (_, users)) in &flags {
        if name == P10_NAME {
            continue;
        }
        let n =
            s.c.iter()
                .filter(|c| &c.server == name && !c.irc.is_closed())
                .count();
        let want = format!("{n} clients");
        s.r.check(
            &format!("MAP user count of {name} ({when})"),
            "mesh/gw1",
            &cl,
            &want,
            users,
            *users == want,
        );
    }
    let mesh_links = s.c[A].query("LINKS", &|l| l.command == "365").await;
    let ml = links_of(&mesh_links);
    let up = ml.get(IRCU2_NAME).map(|v| v.0.clone());
    s.r.check(
        &format!("LINKS on the mesh: ircu2 behind the gateway ({when})"),
        &cl,
        &al,
        "gw1.testnet",
        &show(&up),
        up.as_deref() == Some("gw1.testnet"),
    );
}

/// Channel events initiated by `x` on its own channel.
async fn channel_suite(s: &mut Suite<'_>, x: usize) {
    let chan = chan_of(x);
    let (y, z) = others_of(x);
    let (xn, yn, zn) = (
        s.c[x].nick.clone(),
        s.c[y].nick.clone(),
        s.c[z].nick.clone(),
    );
    // Creation: the creator gets op.
    s.join(x, &chan, None).await;
    let names = s.view(x, &format!("NAMES {chan}"), &["366"]).await;
    let ok = names
        .iter()
        .any(|l| l.starts_with("353 ") && l.ends_with(&format!("@{xn}")));
    let xl = s.c[x].label();
    s.r.check(
        &format!("JOIN {chan} creates: creator opped"),
        &xl,
        &xl,
        &format!("@{xn}"),
        &names.join(" ; "),
        ok,
    );
    for m in MEMBERS {
        if m != x {
            s.join(m, &chan, None).await;
        }
    }
    // Channel modes, one at a time and combined.
    let modes: Vec<String> = vec![
        "+n".into(),
        "+t".into(),
        format!("+o {yn}"),
        format!("-o {yn}"),
        format!("+v {yn}"),
        format!("-v {yn}"),
        format!("+ov {yn} {zn}"),
        format!("-ov {yn} {zn}"),
        "+b *!*@ban1.example".into(),
        "-b *!*@ban1.example".into(),
        "+k sekrit".into(),
        "-k sekrit".into(),
        "+l 42".into(),
        "-l".into(),
        "+i".into(),
        "-i".into(),
        "+m".into(),
        "-m".into(),
        "+s".into(),
        "-s".into(),
        "+p".into(),
        "-p".into(),
        "+r".into(),
        "-r".into(),
        "+D".into(),
        "-D".into(),
        "+lk 30 multikey".into(),
        "-lk multikey".into(),
        format!("+imv {yn}"),
        format!("-imv {yn}"),
    ];
    for m in &modes {
        s.mode(x, &chan, m).await;
    }
    // Ops from the other side act on the channel too.
    s.mode(x, &chan, &format!("+o {yn}")).await;
    s.mode(y, &chan, "+b *!*@byother.example").await;
    s.mode(y, &chan, "-b *!*@byother.example").await;
    s.mode(y, &chan, &format!("-o {yn}")).await;

    // TOPIC set, unset, set again.
    for text in [
        "first topic of the conformance run",
        "",
        "the topic that stays",
    ] {
        let observers: Vec<usize> = s.members(&chan).into_iter().filter(|&m| m != x).collect();
        s.echoed(
            if text.is_empty() {
                "TOPIC unset"
            } else {
                "TOPIC set"
            },
            x,
            &format!("TOPIC {chan} :{text}"),
            &from_cmd(&xn, "TOPIC", Some(&chan)),
            &observers,
        )
        .await;
    }

    // Messages to the channel.
    let observers: Vec<usize> = s.members(&chan).into_iter().filter(|&m| m != x).collect();
    let xm = s.c[x].mask.clone();
    for (cmd, text) in [
        ("PRIVMSG", "hello channel".to_string()),
        ("NOTICE", "notice to channel".to_string()),
        ("PRIVMSG", "\u{1}ACTION waves\u{1}".to_string()),
    ] {
        let event = if text.starts_with('\u{1}') {
            "CTCP ACTION to channel".to_string()
        } else {
            format!("{cmd} to channel")
        };
        s.relayed(
            &event,
            x,
            &format!("{cmd} {chan} :{text}"),
            &from_cmd(&xn, cmd, Some(&chan)),
            &format!(":{xm} {cmd} {chan} :{text}"),
            &observers,
        )
        .await;
    }

    // +m: an unvoiced member on the other side is refused (404) and nobody gets the message; +n: an outsider.
    s.mode(x, &chan, "+m").await;
    let ym_observers: Vec<usize> = s.members(&chan).into_iter().filter(|&m| m != y).collect();
    s.refused(
        "+m enforcement",
        y,
        &format!("PRIVMSG {chan} :moderated"),
        "404",
        &from_cmd(&yn, "PRIVMSG", Some(&chan)),
        &ym_observers,
    )
    .await;
    s.mode(x, &chan, "-m").await;
    for outsider in [G, H] {
        let on = s.c[outsider].nick.clone();
        let observers: Vec<usize> = s.members(&chan).into_iter().collect();
        s.refused(
            "+n enforcement",
            outsider,
            &format!("PRIVMSG {chan} :from outside"),
            "404",
            &from_cmd(&on, "PRIVMSG", Some(&chan)),
            &observers,
        )
        .await;
    }

    // INVITE to the +i channel: the operator on the other side, who then joins and leaves.
    let inv = other_oper(s, x);
    let invn = s.c[inv].nick.clone();
    s.mode(x, &chan, "+i").await;
    s.c[inv].clear();
    s.c[x].clear();
    s.c[x].send(&format!("INVITE {invn} {chan}"));
    let got341 = s.c[x].wait(&|l| l.command == "341", SEE).await;
    let invl = s.c[inv].label();
    s.r.check(
        "INVITE: 341 to the inviter",
        &xl,
        &xl,
        "341",
        &show(&got341),
        got341.is_some(),
    );
    let got = s.c[inv]
        .wait(from_cmd(&xn, "INVITE", Some(&invn)).as_ref(), SEE)
        .await;
    let want = format!(":{xm} INVITE {invn} {chan}");
    s.r.check(
        "INVITE",
        &xl,
        &invl,
        &want,
        &show(&got),
        got.as_deref().is_some_and(|g| same(g, &want)),
    );
    let joined = {
        let observers: Vec<usize> = s.members(&chan).into_iter().collect();
        for &o in observers.iter().chain([&inv]) {
            s.c[o].clear();
        }
        s.c[inv].send(&format!("JOIN {chan}"));
        let echo = s.c[inv]
            .wait(from_cmd(&invn, "JOIN", Some(&chan)).as_ref(), SEE)
            .await;
        s.r.check(
            "INVITE: the invitee joins the +i channel",
            &xl,
            &invl,
            "its JOIN",
            &show(&echo),
            echo.is_some(),
        );
        if let Some(want) = &echo {
            for o in observers {
                let got = s.c[o]
                    .wait(from_cmd(&invn, "JOIN", Some(&chan)).as_ref(), SEE)
                    .await;
                let ol = s.c[o].label();
                s.r.check(
                    "INVITE: the invitee's JOIN",
                    &xl,
                    &ol,
                    want,
                    &show(&got),
                    got.as_deref().is_some_and(|g| same(g, want)),
                );
            }
            s.chans.entry(chan.to_lowercase()).or_default().insert(inv);
        }
        echo.is_some()
    };
    if joined {
        s.part(inv, &chan, "invited and gone").await;
    }
    s.mode(x, &chan, "-i").await;

    // KICK with reason of the other-side actor and of the same-side actor; no zombie left on ircu2, and both rejoin.
    for victim in [y, z] {
        let vn = s.c[victim].nick.clone();
        let observers: Vec<usize> = s.members(&chan).into_iter().filter(|&m| m != x).collect();
        s.echoed(
            &format!("KICK {} by {}", s.c[victim].side.name(), s.c[x].side.name()),
            x,
            &format!("KICK {chan} {vn} :conformance kick"),
            &from_cmd(&xn, "KICK", Some(&chan)),
            &observers,
        )
        .await;
        if let Some(m) = s.chans.get_mut(&chan.to_lowercase()) {
            m.remove(&victim);
        }
        no_zombie(s, &chan, victim).await;
        s.join(victim, &chan, None).await;
    }

    // PART with reason from the other side, and back.
    s.part(y, &chan, "parting words").await;
    s.join(y, &chan, None).await;

    // The state the channel keeps: a ban, a key, a limit.
    s.mode(x, &chan, "+b *!*@keep.example").await;
    s.mode(x, &chan, &format!("+v {zn}")).await;
    s.mode(x, &chan, "+kl keepkey 77").await;
}

/// The channel of [`who_suite`]: the only channel while it runs, so the channel a reply shows for a user listed by
/// nick or by mask is the same on both sides (with several, ircu2 shows the one joined last, the mesh the first by
/// name: docs/ircu-differences.md).
const WHO_CHAN: &str = "#conf-who";

impl Suite<'_> {
    /// What `viewer` sees for a WHO `query`: [`Self::view`] with the `352`/`354` lines sorted (each side lists in
    /// its own order) and the end lines (`416`, `315`) after them in the order received.
    async fn who_view(&mut self, viewer: usize, query: &str) -> Vec<String> {
        let lines = self.view(viewer, query, &["315"]).await;
        let (mut replies, ends): (Vec<String>, Vec<String>) = lines
            .into_iter()
            .partition(|l| l.starts_with("352 ") || l.starts_with("354 "));
        replies.sort();
        replies.extend(ends);
        replies
    }

    /// Compares the WHO `query` of every one of `viewers` with what `reference` sees ([`Self::who_view`]).
    async fn same_who(&mut self, query: &str, reference: usize, viewers: &[usize]) {
        let want = self.who_view(reference, query).await;
        let ref_label = self.c[reference].label();
        for &v in viewers {
            if v == reference {
                continue;
            }
            let got = self.who_view(v, query).await;
            let on = self.c[v].label();
            self.r.check(
                &format!("WHO: {query}"),
                &format!("view of {ref_label}"),
                &on,
                &want.join(" ; "),
                &got.join(" ; "),
                got == want,
            );
        }
    }

    /// The output cap of `query` as `viewer` sees it: how many replies, then the `416` and the `315` that follow.
    /// `416` is an error numeric, which ends [`Self::view`], so the `315` after it is awaited on its own.
    async fn who_cap_view(&mut self, viewer: usize, query: &str) -> Vec<String> {
        let lines = self.view(viewer, query, &["315"]).await;
        let replies = lines
            .iter()
            .filter(|l| l.starts_with("352 ") || l.starts_with("354 "))
            .count();
        let mut out = vec![format!("{replies} replies")];
        out.extend(
            lines
                .into_iter()
                .filter(|l| !(l.starts_with("352 ") || l.starts_with("354 "))),
        );
        if out.last().is_some_and(|l| l.starts_with("416 ")) {
            let end = self.c[viewer].wait(&|l| l.command == "315", SEE).await;
            let me = self.c[viewer].nick.clone();
            out.push(match end.as_deref().and_then(parsed) {
                Some(mut l) => {
                    if l.params.first().is_some_and(|p| eq_ic(p, &me)) {
                        l.params[0] = "$me".to_string();
                    }
                    format!("{} {}", l.command, l.params.join(" | "))
                }
                None => "<no 315>".to_string(),
            });
        }
        out
    }
}

/// WHO and WHOX as a client on ircu2 and clients on the mesh see them (`ircd/m_who.c`, `ircd/whocmds.c`): the default
/// `352` reply and `354` with field lists (Irssi's join query `%tcuhnfdar,743` and account query `%tna,745`
/// included), query type edge cases, unknown field letters, lists, masks, the `o` and `x` selectors, the end mask of
/// `315`, and the `416` output cap. Only what depends on where the viewer is, not on the state, is normalised: the
/// order of the replies, the hop count (`352`, `%d`) and the idle time (`%l`, shown for the viewer's own server's users
/// only).
async fn who_suite(s: &mut Suite<'_>) {
    // C creates the channel on ircu2 (op); A gets voice and B goes away, so the flags show `@`, `+` and `G`.
    s.join(C, WHO_CHAN, None).await;
    for m in [A, B, D, F] {
        s.join(m, WHO_CHAN, None).await;
    }
    let (an, bn, cn, en) = (
        s.c[A].nick.clone(),
        s.c[B].nick.clone(),
        s.c[C].nick.clone(),
        s.c[E].nick.clone(),
    );
    s.mode(C, WHO_CHAN, &format!("+v {an}")).await;
    s.c[B].clear();
    s.c[B].send("AWAY :out for WHO");
    s.c[B].wait(&|l| l.command == "306", SEE).await;
    tokio::time::sleep(Duration::from_secs(1)).await;

    // Members of the channel: ircu2's against the mesh's.
    let members = [F, A, B, C, D];
    let mut queries: Vec<String> = vec![
        format!("WHO {WHO_CHAN}"),
        format!("WHO {WHO_CHAN} %tcuhnfdar,743"),
        format!("WHO {WHO_CHAN} %cuhsnfdlaor,1"),
        format!("WHO {WHO_CHAN} %tnuhiraf,99"),
        format!("WHO {WHO_CHAN} %tcuihsnfdlaor,777"),
        format!("WHO {WHO_CHAN} %ROALDFNSHIUCT,12"),
        // An unknown field letter: alone it leaves the default reply, among known ones it is ignored.
        format!("WHO {WHO_CHAN} %q"),
        format!("WHO {WHO_CHAN} %nqf"),
        // The query type: none, more than three digits, not digits, empty, and given without the `t` field.
        format!("WHO {WHO_CHAN} %tn"),
        format!("WHO {WHO_CHAN} %tn,1234"),
        format!("WHO {WHO_CHAN} %tn,x1"),
        format!("WHO {WHO_CHAN} %tn,"),
        format!("WHO {WHO_CHAN} %n,5"),
        // The channel name in another case: `315` echoes the mask as given.
        format!("WHO {}", WHO_CHAN.to_uppercase()),
        // Lists: two nicks, a channel and a nick, a nick that does not exist.
        format!("WHO {cn},{an}"),
        format!("WHO {WHO_CHAN},{en}"),
        format!("WHO {an},nobody-here %tnf,2"),
        // Masks and selectors.
        "WHO ob*".to_string(),
        "WHO OB* n%tcnf,4".to_string(),
        "WHO nobody-here*".to_string(),
        "WHO 0 o".to_string(),
        "WHO * o%tnf,3".to_string(),
        "WHO".to_string(),
    ];
    for nick in [&an, &bn, &cn] {
        queries.push(format!("WHO {nick}"));
        queries.push(format!("WHO {nick} %na"));
        queries.push(format!("WHO {nick} %tna,745"));
        queries.push(format!("WHO {nick} %tnfo,6"));
    }
    for q in &queries {
        s.same_who(q, F, &members).await;
    }

    // Operators outside the channel: `x` lifts `+s` and `+i`, and operators see the `i`, `w`, `g` flags.
    for q in [
        "WHO * x".to_string(),
        "WHO 0 o".to_string(),
        format!("WHO {WHO_CHAN} x%tcuihsnfdlaor,7"),
        format!("WHO {WHO_CHAN}"),
        format!("WHO {bn} %tcuihsnfdlaor,8"),
    ] {
        s.same_who(&q, H, &[G]).await;
    }

    // The output cap: 407 field letters leave a budget of 2048 / 411 = 4, so five replies, then `416` before `315`.
    let cap = format!("WHO * %t{},5", "n".repeat(406));
    let want = s.who_cap_view(F, &cap).await;
    let fl = s.c[F].label();
    for v in [A, D, E] {
        let got = s.who_cap_view(v, &cap).await;
        let on = s.c[v].label();
        s.r.check(
            "WHO: output cap (416)",
            &format!("view of {fl}"),
            &on,
            &want.join(" ; "),
            &got.join(" ; "),
            got == want,
        );
    }
    let ok = want.first().map(String::as_str) == Some("5 replies")
        && want.iter().any(|l| l.starts_with("416 "))
        && want.last().is_some_and(|l| l.starts_with("315 "));
    s.r.check(
        "WHO: output cap (416) on ircu2",
        &fl,
        &fl,
        "5 replies ; 416 ; 315",
        &want.join(" ; "),
        ok,
    );

    s.c[B].clear();
    s.c[B].send("AWAY");
    s.c[B].wait(&|l| l.command == "305", SEE).await;
    for m in [A, B, D, F, C] {
        s.part(m, WHO_CHAN, "WHO done").await;
    }
}

/// After `victim` left `chan`, ircu2's clients see it neither in NAMES nor in WHO nor in its WHOIS channels.
async fn no_zombie(s: &mut Suite<'_>, chan: &str, victim: usize) {
    let vn = s.c[victim].nick.clone();
    let vl = s.c[victim].label();
    for viewer in [F, D] {
        let names = s.view(viewer, &format!("NAMES {chan}"), &["366"]).await;
        let listed = names.iter().any(|l| {
            l.starts_with("353 ")
                && l.rsplit(" | ").next().is_some_and(|n| {
                    n.split_whitespace()
                        .any(|x| eq_ic(x.trim_start_matches(['@', '+', '!']), &vn))
                })
        });
        let ol = s.c[viewer].label();
        s.r.check(
            &format!("no zombie after KICK: NAMES {chan}"),
            &vl,
            &ol,
            &format!("no {vn}"),
            &names.join(" ; "),
            !listed,
        );
        let who = s.view(viewer, &format!("WHO {chan}"), &["315"]).await;
        let listed = who
            .iter()
            .any(|l| l.starts_with("352 ") && l.split(" | ").any(|p| eq_ic(p, &vn)));
        s.r.check(
            &format!("no zombie after KICK: WHO {chan}"),
            &vl,
            &ol,
            &format!("no {vn}"),
            &who.join(" ; "),
            !listed,
        );
    }
}

/// Messages to users, AWAY, NICK, SILENCE and user modes.
async fn user_suite(s: &mut Suite<'_>) {
    // PRIVMSG/NOTICE/ACTION between every pair of actors on different sides.
    for (x, y) in [(A, C), (B, C), (C, A), (C, B)] {
        let (xn, yn, xm) = (
            s.c[x].nick.clone(),
            s.c[y].nick.clone(),
            s.c[x].mask.clone(),
        );
        for (cmd, text) in [
            ("PRIVMSG", "private hello".to_string()),
            ("NOTICE", "private notice".to_string()),
            ("PRIVMSG", "\u{1}ACTION nods\u{1}".to_string()),
        ] {
            let event = if text.starts_with('\u{1}') {
                "CTCP ACTION to user".to_string()
            } else {
                format!("{cmd} to user")
            };
            s.relayed(
                &event,
                x,
                &format!("{cmd} {yn} :{text}"),
                &from_cmd(&xn, cmd, Some(&yn)),
                &format!(":{xm} {cmd} {yn} :{text}"),
                &[y],
            )
            .await;
        }
    }

    // AWAY: WHOIS 301 on the other side, 301 to a sender, and back.
    for (x, y) in [(A, C), (B, C), (C, A)] {
        let (xn, yn) = (s.c[x].nick.clone(), s.c[y].nick.clone());
        s.c[x].clear();
        s.c[x].send("AWAY :gone for the conformance run");
        let got = s.c[x].wait(&|l| l.command == "306", SEE).await;
        let xl = s.c[x].label();
        s.r.check("AWAY on: 306", &xl, &xl, "306", &show(&got), got.is_some());
        tokio::time::sleep(Duration::from_millis(500)).await;
        let whois = s.view(y, &format!("WHOIS {xn}"), &["318"]).await;
        let want = format!("301 $me | {xn} | gone for the conformance run");
        let yl = s.c[y].label();
        s.r.check(
            "AWAY on: WHOIS 301",
            &xl,
            &yl,
            &want,
            &whois.join(" ; "),
            whois.contains(&want),
        );
        s.c[y].clear();
        s.c[y].send(&format!("PRIVMSG {xn} :are you there"));
        let got = s.c[y].wait(&|l| l.command == "301", SEE).await;
        let ok = got.as_deref().and_then(parsed).is_some_and(|l| {
            l.params.get(1).is_some_and(|n| eq_ic(n, &xn))
                && l.params.get(2).map(String::as_str) == Some("gone for the conformance run")
        });
        s.r.check(
            "AWAY on: 301 to a sender",
            &xl,
            &yl,
            &format!("301 {yn} {xn} :gone for the conformance run"),
            &show(&got),
            ok,
        );
        s.c[x].clear();
        s.c[x].send("AWAY");
        let got = s.c[x].wait(&|l| l.command == "305", SEE).await;
        s.r.check("AWAY off: 305", &xl, &xl, "305", &show(&got), got.is_some());
        tokio::time::sleep(Duration::from_millis(500)).await;
        let whois = s.view(y, &format!("WHOIS {xn}"), &["318"]).await;
        s.r.check(
            "AWAY off: no WHOIS 301",
            &xl,
            &yl,
            "no 301",
            &whois.join(" ; "),
            !whois.iter().any(|l| l.starts_with("301 ")),
        );
    }

    // SILENCE: the silenced user's messages do not arrive; after removing it they do.
    for (x, y) in [(C, A), (A, C)] {
        let (xn, yn, ym) = (
            s.c[x].nick.clone(),
            s.c[y].nick.clone(),
            s.c[y].mask.clone(),
        );
        s.c[x].clear();
        s.c[x].send(&format!("SILENCE +{yn}!*@*"));
        tokio::time::sleep(Duration::from_millis(1500)).await;
        s.refused_quietly(
            "SILENCE: silenced sender",
            y,
            &format!("PRIVMSG {xn} :you should not see this"),
            &from_cmd(&yn, "PRIVMSG", Some(&xn)),
            x,
        )
        .await;
        s.c[x].send(&format!("SILENCE -{yn}!*@*"));
        tokio::time::sleep(Duration::from_millis(1500)).await;
        s.relayed(
            "SILENCE removed: message arrives",
            y,
            &format!("PRIVMSG {xn} :and now you do"),
            &from_cmd(&yn, "PRIVMSG", Some(&xn)),
            &format!(":{ym} PRIVMSG {xn} :and now you do"),
            &[x],
        )
        .await;
    }

    // NICK: every channel member sees the change as the user does (one change each: NICKDELAY).
    for (x, new) in [(A, "hubby2"), (B, "leafy2"), (C, "twoey2")] {
        let old = s.c[x].nick.clone();
        let observers: Vec<usize> = MEMBERS.iter().copied().filter(|&m| m != x).collect();
        let ok = s
            .echoed(
                "NICK change",
                x,
                &format!("NICK {new}"),
                &from_cmd(&old, "NICK", None),
                &observers,
            )
            .await;
        if ok {
            s.c[x].nick = new.to_string();
            s.c[x].refresh_mask().await;
        }
    }

    // +x on a logged-in mesh user (B): the hidden host everywhere, the real one to operators.
    let bn = s.c[B].nick.clone();
    let observers: Vec<usize> = MEMBERS.iter().copied().filter(|&m| m != B).collect();
    s.c[B].clear();
    for &o in &observers {
        s.c[o].clear();
    }
    s.c[B].send(&format!("MODE {bn} +x"));
    let got = s.c[B]
        .wait(&|l| l.command == "396" || l.command == "MODE", SEE)
        .await;
    let bl = s.c[B].label();
    s.r.note(format!("+x on {bn}: own reply {}", show(&got)));
    tokio::time::sleep(Duration::from_secs(2)).await;
    for &o in &observers {
        s.c[o].drain();
        let lines: Vec<String> = s.c[o]
            .buf
            .iter()
            .filter(|l| parsed(l).is_some_and(|p| eq_ic(src_nick(&p), &bn)))
            .cloned()
            .collect();
        s.c[o].buf.clear();
        let ol = s.c[o].label();
        s.r.check(
            "+x: what channel members see",
            &bl,
            &ol,
            "(recorded)",
            &lines.join(" / "),
            true,
        );
    }
    // The user's own USERHOST shows its real host (IRCu): take the mask others see.
    let seen = s.c[D]
        .query(&format!("USERHOST {bn}"), &|l| l.command == "302")
        .await;
    if let Some(v) = seen
        .iter()
        .find(|l| l.command == "302")
        .and_then(|l| l.params.last())
        && let Some((n, rest)) = v.trim().split_once('=')
    {
        s.c[B].mask = format!(
            "{}!{}",
            n.trim_end_matches('*'),
            rest.trim_start_matches(['+', '-'])
        );
    }
    let host = s.c[B].mask.split('@').nth(1).unwrap_or("").to_string();
    s.r.check(
        "+x: hidden host",
        &bl,
        &bl,
        "alice.users.undernet.org",
        &host,
        host == "alice.users.undernet.org",
    );
    let viewers: Vec<usize> = MEMBERS.iter().copied().filter(|&v| v != B).collect();
    s.whois_state(B, &viewers).await;
    for op in [G, H] {
        let lines = s.view(op, &format!("WHOIS {bn}"), &["318"]).await;
        let real = lines.iter().find(|l| l.starts_with("338 ")).cloned();
        let ol = s.c[op].label();
        s.r.check(
            "+x: WHOIS 338 real host to an operator",
            &bl,
            &ol,
            "338 …",
            &show(&real),
            real.is_some(),
        );
        let acct = lines.iter().find(|l| l.starts_with("330 ")).cloned();
        s.r.check(
            "account: WHOIS 330",
            &bl,
            &ol,
            "330 $me | … | alice | …",
            &show(&acct),
            acct.as_deref().is_some_and(|a| a.contains("| alice |")),
        );
        let secure = lines.iter().find(|l| l.starts_with("671 ")).cloned();
        s.r.check(
            "TLS: WHOIS 671",
            &bl,
            &ol,
            "671 …",
            &show(&secure),
            secure.is_some(),
        );
    }
    // +i and +w: the user's own echo; +i must not hide a user sharing a channel.
    for x in [A, C] {
        let xn = s.c[x].nick.clone();
        for m in ["+i", "+w", "-w"] {
            s.echoed(
                &format!("user MODE {m}"),
                x,
                &format!("MODE {xn} {m}"),
                &from_cmd(&xn, "MODE", Some(&xn)),
                &[],
            )
            .await;
        }
    }
}

impl Suite<'_> {
    /// `from` sends `line`; `to` must not see it within [`QUIET`].
    async fn refused_quietly(
        &mut self,
        event: &str,
        from: usize,
        line: &str,
        pred: &Pred,
        to: usize,
    ) {
        self.c[to].clear();
        self.c[from].send(line);
        let got = self.c[to].wait(pred.as_ref(), QUIET).await;
        let fl = self.c[from].label();
        let tl = self.c[to].label();
        self.r
            .check(event, &fl, &tl, "<nothing>", &show(&got), got.is_none());
    }
}

/// KILL, QUIT, WALLOPS, the operator `$mask` notice and GLINE.
async fn oper_suite(
    s: &mut Suite<'_>,
    cluster: &ircu3_harness::docker::DockerCluster,
    ircu2: &str,
) -> anyhow::Result<()> {
    // QUIT with reason and KILL, of throwaway users on both sides, watched from a shared channel.
    let chan = "#conf-quit";
    for m in [A, C, D, F] {
        s.join(m, chan, None).await;
    }
    let plan: Vec<(&str, Side, Option<usize>)> = vec![
        ("quitmesh", Side::Mesh, None),
        ("quittwo", Side::Ircu2, None),
        ("killmesh", Side::Mesh, Some(H)),
        ("killtwo", Side::Ircu2, Some(G)),
        ("killmesh2", Side::Mesh, Some(G)),
        ("killtwo2", Side::Ircu2, Some(H)),
    ];
    for (nick, side, killer) in plan {
        let (addr, server) = match side {
            Side::Mesh => (cluster.client_addr("leaf1", false).await?, "leaf1.testnet"),
            Side::Ircu2 => (ircu2.to_string(), IRCU2_NAME),
        };
        let cl = connect(&addr, false, IrcConnectOpts::new(nick), side, server).await?;
        s.c.push(cl);
        let v = s.c.len() - 1;
        s.join(v, chan, None).await;
        let observers: Vec<usize> = s.members(chan).into_iter().filter(|&m| m != v).collect();
        for &o in &observers {
            s.c[o].clear();
        }
        let vl = s.c[v].label();
        let event = match killer {
            None => {
                s.c[v].send("QUIT :conformance quit");
                "QUIT with reason".to_string()
            }
            Some(k) => {
                s.c[k].send(&format!("KILL {nick} :conformance kill"));
                format!("KILL by a {} operator", s.c[k].side.name())
            }
        };
        let from = match killer {
            None => vl.clone(),
            Some(k) => s.c[k].label(),
        };
        // The home side's view is the reference for the other side.
        let mut seen: Vec<(usize, Option<String>)> = Vec::new();
        for &o in &observers {
            let got = s.c[o]
                .wait(from_cmd(nick, "QUIT", None).as_ref(), SEE)
                .await;
            seen.push((o, got));
        }
        let reference = seen
            .iter()
            .find(|(o, g)| s.c[*o].side == side && g.is_some())
            .and_then(|(_, g)| g.clone());
        for (o, got) in seen {
            let ol = s.c[o].label();
            let ok = match (&reference, &got) {
                (Some(r), Some(g)) => same(r, g),
                _ => false,
            };
            s.r.check(&event, &from, &ol, &show(&reference), &show(&got), ok);
        }
        if let Some(m) = s.chans.get_mut(chan) {
            m.remove(&v);
        }
        if let Some(k) = killer {
            // The victim's own view of the kill.
            let got = s.c[v]
                .wait(
                    &|l| l.command == "KILL" || l.command == "ERROR",
                    Duration::from_secs(2),
                )
                .await;
            let kl = s.c[k].label();
            s.r.check(
                &format!("{event}: the victim's line"),
                &kl,
                &vl,
                "(recorded)",
                &show(&got),
                true,
            );
        }
    }

    // WALLOPS between the operators (+w).
    for (x, y) in [(G, H), (H, G)] {
        let (xn, xm) = (s.c[x].nick.clone(), s.c[x].mask.clone());
        s.relayed(
            "WALLOPS",
            x,
            "WALLOPS :conformance wallops",
            &from_cmd(&xn, "WALLOPS", None),
            // HIS_WALLOPS (on on both sides): WALLOPS reach operators only, marked `* ` (`send.c`
            // `sendwallto_group_butone`).
            &format!(":{xm} WALLOPS :* conformance wallops"),
            &[y],
        )
        .await;
    }

    // The operator's $mask notice reaches users on every server of the mask.
    for x in [G, H] {
        let (xn, xm) = (s.c[x].nick.clone(), s.c[x].mask.clone());
        s.relayed(
            "NOTICE $*.testnet",
            x,
            "NOTICE $*.testnet :conformance broadcast",
            &from_cmd(&xn, "NOTICE", Some("$*.testnet")),
            &format!(":{xm} NOTICE $*.testnet :conformance broadcast"),
            &[A, B, C, D, E, F],
        )
        .await;
    }

    // GLINE from each side: the other side's STATS g shows the same entry; removal too.
    for (x, y, mask) in [(H, G, "*@192.0.2.1"), (G, H, "*@192.0.2.2")] {
        let xl = s.c[x].label();
        s.c[x].clear();
        // `GLINE +<mask> * <duration> :<reason>`: global (without the `*` target ircu2 adds a local G-line).
        s.c[x].send(&format!("GLINE +{mask} * 3600 :conformance gline"));
        tokio::time::sleep(Duration::from_secs(2)).await;
        s.c[x].drain();
        let replies: Vec<String> = s.c[x]
            .buf
            .drain(..)
            .filter(|l| !l.contains("PING"))
            .collect();
        s.r.note(format!("GLINE +{mask} by {xl}: replies {replies:?}"));
        let mine = s.view(x, "STATS g", &["219"]).await;
        let theirs = s.view(y, "STATS g", &["219"]).await;
        let pick = |v: &[String]| v.iter().find(|l| l.contains(mask)).cloned();
        let yl = s.c[y].label();
        let (want, got) = (pick(&mine), pick(&theirs));
        s.r.check(
            "GLINE add: STATS g",
            &xl,
            &yl,
            &show(&want),
            &show(&got),
            want.is_some() && same_gline(&want, &got),
        );
        s.c[x].send(&format!("GLINE -{mask} *"));
        tokio::time::sleep(Duration::from_secs(2)).await;
        let mine = s.view(x, "STATS g", &["219"]).await;
        let theirs = s.view(y, "STATS g", &["219"]).await;
        let (want, got) = (pick(&mine), pick(&theirs));
        s.r.check(
            "GLINE remove: STATS g",
            &xl,
            &yl,
            &show(&want),
            &show(&got),
            same_gline(&want, &got),
        );
    }
    Ok(())
}

/// Two `STATS g` lines show the same G-line: equal word for word, except that a number may differ by one. P10 carries
/// a G-line's expiry and lifetime as seconds from now (`ircd/m_gline.c`), so each server's absolute times depend on
/// the second it received the line, and two ircu2 servers can differ by one second the same way.
fn same_gline(a: &Option<String>, b: &Option<String>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => {
            let (a, b): (Vec<&str>, Vec<&str>) = (a.split(' ').collect(), b.split(' ').collect());
            a.len() == b.len()
                && a.iter().zip(&b).all(|(x, y)| {
                    x == y
                        || matches!((x.parse::<i64>(), y.parse::<i64>()), (Ok(x), Ok(y)) if (x - y).abs() <= 1)
                })
        }
        _ => false,
    }
}

/// The stage-2 netsplit of leaf2 (E's server) and its netjoin, as ircu2 and the mesh see them.
async fn netsplit_suite(
    s: &mut Suite<'_>,
    net: &mut DockerBackend,
    expected_links: &BTreeMap<String, String>,
) -> anyhow::Result<()> {
    let en = s.c[E].nick.clone();
    let watchers = [A, C, D, F];
    for i in 0..s.c.len() {
        s.c[i].clear();
    }
    let rest: Vec<String> = net.nodes().into_iter().filter(|n| n != "leaf2").collect();
    let t0 = Instant::now();
    net.partition(vec![vec!["leaf2".to_string()], rest]).await?;
    let mut quits = Vec::new();
    for w in watchers {
        let got = s.c[w]
            .wait(
                from_cmd(&en, "QUIT", None).as_ref(),
                Duration::from_secs(60),
            )
            .await;
        quits.push((w, got, t0.elapsed()));
    }
    for (w, got, at) in &quits {
        let wl = s.c[*w].label();
        let want = format!(":{} QUIT :*.net *.split", s.c[E].mask);
        let ok = got.as_deref().is_some_and(|g| same(g, &want));
        s.r.check(
            "netsplit of leaf2: QUIT",
            "mesh/leaf2",
            &wl,
            &want,
            &show(got),
            ok,
        );
        s.r.note(format!("netsplit QUIT of {en} on {wl} after {at:?}"));
    }
    s.c[H].drain();
    let sq: Vec<String> = s.c[H]
        .buf
        .iter()
        .filter(|l| l.contains("leaf2.testnet"))
        .cloned()
        .collect();
    s.r.note(format!("ircu2 operator notices at the split: {sq:?}"));
    let hl = s.c[H].label();
    let net_break = sq.iter().any(|l| l.contains("Net break"));
    s.r.check(
        "netsplit of leaf2: Net break snotice on ircu2",
        "mesh/leaf2",
        &hl,
        "Net break: … leaf2.testnet",
        &format!("{sq:?}"),
        net_break,
    );
    let links = s.c[C].query("LINKS", &|l| l.command == "365").await;
    let gone = !links_of(&links).contains_key("leaf2.testnet");
    let cl = s.c[C].label();
    s.r.check(
        "netsplit of leaf2: gone from ircu2's LINKS",
        "mesh/leaf2",
        &cl,
        "no leaf2.testnet",
        &format!("{:?}", links_of(&links).keys().collect::<Vec<_>>()),
        gone,
    );

    // The heal: leaf2 joins again, ircu2 sees its users rejoin and the burst completed.
    for i in 0..s.c.len() {
        s.c[i].clear();
    }
    net.heal().await?;
    let chans: Vec<String> = s
        .chans
        .iter()
        .filter(|(_, m)| m.contains(&E))
        .map(|(c, _)| c.clone())
        .collect();
    for w in [C, F, A] {
        for chan in &chans {
            let got = s.c[w]
                .wait(from_cmd(&en, "JOIN", Some(chan)).as_ref(), HEAL)
                .await;
            let wl = s.c[w].label();
            let want = format!(":{} JOIN {chan}", s.c[E].mask);
            s.r.check(
                "netjoin of leaf2: JOIN",
                "mesh/leaf2",
                &wl,
                &want,
                &show(&got),
                got.as_deref().is_some_and(|g| same(g, &want)),
            );
        }
    }
    tokio::time::sleep(Duration::from_secs(3)).await;
    s.c[H].drain();
    let notes: Vec<String> = s.c[H]
        .buf
        .iter()
        .filter(|l| l.contains("leaf2.testnet"))
        .cloned()
        .collect();
    s.r.note(format!("ircu2 operator notices at the netjoin: {notes:?}"));
    for want in [
        "Completed net.burst from leaf2.testnet.",
        "leaf2.testnet acknowledged end of net.burst.",
    ] {
        let ok = notes.iter().any(|l| l.contains(want));
        s.r.check(
            "netjoin of leaf2: snotice",
            "mesh/leaf2",
            &hl,
            want,
            &format!("{notes:?}"),
            ok,
        );
    }
    // Modes the netjoin restores (ops and voices of E): whatever ircu2 members saw from leaf2.
    for w in [C, F] {
        s.c[w].drain();
        let modes: Vec<String> = s.c[w]
            .buf
            .iter()
            .filter(|l| l.contains(" MODE "))
            .cloned()
            .collect();
        let wl = s.c[w].label();
        s.r.note(format!("netjoin MODE lines on {wl}: {modes:?}"));
    }
    tree_checks(s, expected_links, "after the netjoin").await;
    for x in ACTORS {
        let chan = chan_of(x);
        s.channel_state(&chan).await;
    }
    Ok(())
}

/// ircu2's operator SQUITs the gateway link and connects it again: everyone sees the other side quit and rejoin, and
/// the state is the same after the reburst.
async fn relink_suite(
    s: &mut Suite<'_>,
    expected_links: &BTreeMap<String, String>,
    mesh_names: &[String],
) -> anyhow::Result<()> {
    for i in 0..s.c.len() {
        s.c[i].clear();
    }
    s.c[H].send(&format!("SQUIT {P10_NAME} :conformance relink"));
    let an = s.c[A].nick.clone();
    let cn = s.c[C].nick.clone();
    let got = s.c[C].wait(from_cmd(&an, "QUIT", None).as_ref(), SEE).await;
    let cl = s.c[C].label();
    let hl = s.c[H].label();
    let want = format!(":{} QUIT :*.net *.split", s.c[A].mask);
    s.r.check(
        "SQUIT of the gateway: mesh user's QUIT on ircu2",
        &hl,
        &cl,
        &want,
        &show(&got),
        got.as_deref().is_some_and(|g| same(g, &want)),
    );
    let got = s.c[A].wait(from_cmd(&cn, "QUIT", None).as_ref(), SEE).await;
    let al = s.c[A].label();
    let want = format!(":{} QUIT :*.net *.split", s.c[C].mask);
    s.r.check(
        "SQUIT of the gateway: ircu2 user's QUIT on the mesh",
        &hl,
        &al,
        &want,
        &show(&got),
        got.as_deref().is_some_and(|g| same(g, &want)),
    );
    tokio::time::sleep(Duration::from_secs(2)).await;
    s.c[G].drain();
    let notes: Vec<String> = s.c[G]
        .buf
        .iter()
        .filter(|l| l.contains(IRCU2_NAME))
        .cloned()
        .collect();
    s.r.note(format!("mesh operator notices at the SQUIT: {notes:?}"));
    let took = link(s, H, mesh_names).await?;
    s.r.note(format!("ircu2 relinked after {took:?}"));
    tokio::time::sleep(Duration::from_secs(3)).await;
    let got = s.c[C].wait(from_cmd(&an, "JOIN", None).as_ref(), SEE).await;
    s.r.check(
        "relink: mesh user's JOIN on ircu2",
        &hl,
        &cl,
        &format!(":{} JOIN …", s.c[A].mask),
        &show(&got),
        got.is_some(),
    );
    let got = s.c[A].wait(from_cmd(&cn, "JOIN", None).as_ref(), SEE).await;
    s.r.check(
        "relink: ircu2 user's JOIN on the mesh",
        &hl,
        &al,
        &format!(":{} JOIN …", s.c[C].mask),
        &show(&got),
        got.is_some(),
    );
    tree_checks(s, expected_links, "after the relink").await;
    Ok(())
}
