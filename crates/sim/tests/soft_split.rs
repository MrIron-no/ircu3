//! A lagging server with the `Netsplit` held back (split-semantics.md, "Soft split"): clients on either side see no
//! `QUIT` while the lag lasts or when it heals, and what the lagging server's users did meanwhile comes at the heal,
//! in order: the `NICK`, then the messages with the new prefix, each once. Messages from the healthy side to them are
//! accepted (no `401`) and come at the heal as well.
//!
//! Topology: hubs h1, h2, h3, fully meshed; alice on h1, bob on h2, carol on h3, all in `#c`. All of h3's links lag
//! for 10 s (a black hole with an end: what is sent meanwhile arrives when it ends, unless the connection closed).
//! Two cases: a reachability timeout of 6 s, so the links outlast the lag (their idle timeout is twice that) and
//! nothing is lost; and the default timeouts, where the links close after 4 s and what was in flight is lost, as on
//! a real network, but the users stay. `SIM_SEEDS` sets the seeds (default [`DEFAULT_SEEDS`]); `SIM_SEED_BASE` the
//! first.

use ircu3_core::ids::ServerId;
use ircu3_irc::server::ConnId;
use ircu3_node::config::NodeConfig;
use ircu3_sim::net::Impairment;
use ircu3_sim::{BOOT_MS, SimNodeSpec, World, network_config, seed_range_capped};

/// Seeds when `SIM_SEEDS` is unset.
const DEFAULT_SEEDS: u64 = 3;

const NODES: [(&str, u32); 3] = [("h1", 1), ("h2", 2), ("h3", 3)];
const LINKS: [(&str, &str); 3] = [("h1", "h2"), ("h1", "h3"), ("h2", "h3")];

/// How long h3's links lag.
const LAG_MS: u64 = 10_000;
/// One message of each kind per step while the lag lasts.
const STEP_MS: u64 = 500;
const STEPS: u64 = 18;

const MS: u64 = 1_000_000;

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
            config.netsplit_delay_ms = Some(u64::MAX);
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

/// `nick` registered on `node`, in `#c`.
fn client(w: &mut World, node: &str, nick: &str) -> ConnId {
    let conn = w.client_open(node);
    w.client_send(
        conn,
        format!("NICK {nick}\r\nUSER {nick} 0 * :{nick}\r\nJOIN #c\r\n").as_bytes(),
    );
    w.run_for_ms(500);
    let got = lines(w, conn);
    assert!(got.iter().any(|l| l.contains(" 001 ")), "{nick}: {got:?}");
    conn
}

/// `(prefix nick, command and parameters)` of a line with a prefix, its trailing `:` dropped.
fn parse(line: &str) -> Option<(String, String)> {
    let (prefix, rest) = line.strip_prefix(':')?.split_once(' ')?;
    let nick = prefix.split('!').next()?.to_string();
    Some((nick, rest.replacen(" :", " ", 1)))
}

/// What `lines` show of carol (as `carol` or `carol2`): `(prefix nick, command and parameters)`.
fn of_carol(lines: &[String]) -> Vec<(String, String)> {
    lines
        .iter()
        .filter_map(|l| parse(l))
        .filter(|(nick, _)| nick.starts_with("carol"))
        .collect()
}

struct Clients {
    alice: ConnId,
    bob: ConnId,
    carol: ConnId,
}

/// Everything each client received over the run, in order.
#[derive(Default)]
struct Got {
    alice: Vec<String>,
    bob: Vec<String>,
    carol: Vec<String>,
}

impl Got {
    fn take(&mut self, w: &mut World, c: &Clients) {
        self.alice.extend(lines(w, c.alice));
        self.bob.extend(lines(w, c.bob));
        self.carol.extend(lines(w, c.carol));
    }
}

/// h3 lags for [`LAG_MS`] while carol renames herself and both sides send; then the network heals. Returns what each
/// client received during the lag and over the whole run.
fn lag_run(seed: u64, edit: impl Fn(&mut NodeConfig)) -> (Got, Got) {
    let mut w = world(seed, edit);
    let c = Clients {
        alice: client(&mut w, "h1", "alice"),
        bob: client(&mut w, "h2", "bob"),
        carol: client(&mut w, "h3", "carol"),
    };
    w.run_for_ms(1_000);
    let mut all = Got::default();
    all.take(&mut w, &c);
    all = Got::default();
    let end = w.now().mono_ns + LAG_MS * MS;
    w.impair_node(
        "h3",
        Impairment {
            blackhole_until_ns: end,
            ..Impairment::default()
        },
    );
    w.client_send(c.carol, b"NICK carol2\r\n");
    for k in 1..=STEPS {
        w.client_send(
            c.carol,
            format!("PRIVMSG alice :c-{k}\r\nPRIVMSG #c :cc-{k}\r\n").as_bytes(),
        );
        w.client_send(c.alice, format!("PRIVMSG carol :a-{k}\r\n").as_bytes());
        w.run_for_ms(STEP_MS);
        all.take(&mut w, &c);
    }
    w.run_until(end - MS);
    all.take(&mut w, &c);
    let during = Got {
        alice: all.alice.clone(),
        bob: all.bob.clone(),
        carol: all.carol.clone(),
    };
    w.run_for_ms(40_000);
    all.take(&mut w, &c);
    for name in ["h1", "h2", "h3"] {
        let n = w.node(name).expect("alive");
        assert!(
            n.state().soft_split.is_empty(),
            "seed {seed}: {name} healed"
        );
        assert_eq!(n.visible().len(), 3, "seed {seed}: {name} shows all");
    }
    (during, all)
}

/// No `QUIT` and no `401`, and nothing of the other side during the lag but carol's own `NICK` echo.
fn check_no_split(seed: u64, during: &Got, all: &Got) {
    for (who, got) in [
        ("alice", &all.alice),
        ("bob", &all.bob),
        ("carol", &all.carol),
    ] {
        assert!(
            !got.iter()
                .any(|l| l.contains(" QUIT ") || l.contains(" 401 ")),
            "seed {seed}: {who} saw a split: {got:?}"
        );
    }
    assert_eq!(of_carol(&during.alice), Vec::new(), "seed {seed}: alice");
    assert_eq!(of_carol(&during.bob), Vec::new(), "seed {seed}: bob");
    assert!(
        !during.carol.iter().any(|l| l.contains("PRIVMSG")),
        "seed {seed}: carol got a message during the lag: {:?}",
        during.carol
    );
}

/// The links outlast the lag: everything sent during it arrives at the heal, once and in order, the `NICK` first.
#[test]
fn a_lag_the_links_outlast_replays_everything_in_order() {
    for seed in seed_range_capped(DEFAULT_SEEDS) {
        let (during, all) = lag_run(seed, |c| c.reachability_timeout_ms = 6_000);
        check_no_split(seed, &during, &all);
        let nick = ("carol".to_string(), "NICK carol2".to_string());
        let mut to_alice = vec![nick.clone()];
        let mut to_bob = vec![nick];
        for k in 1..=STEPS {
            to_alice.push(("carol2".into(), format!("PRIVMSG alice c-{k}")));
            to_alice.push(("carol2".into(), format!("PRIVMSG #c cc-{k}")));
            to_bob.push(("carol2".into(), format!("PRIVMSG #c cc-{k}")));
        }
        assert_eq!(of_carol(&all.alice), to_alice, "seed {seed}: alice");
        assert_eq!(of_carol(&all.bob), to_bob, "seed {seed}: bob");
        let from_alice: Vec<String> = all
            .carol
            .iter()
            .filter_map(|l| parse(l))
            .filter(|(nick, _)| nick == "alice")
            .map(|(_, rest)| rest)
            .collect();
        let want: Vec<String> = (1..=STEPS)
            .map(|k| format!("PRIVMSG carol2 a-{k}"))
            .collect();
        assert_eq!(from_alice, want, "seed {seed}: carol");
    }
}

/// At the default timeouts the links close during the lag and what was in flight is lost, but no client sees a
/// split: the users stay, and the `NICK` comes at the heal before anything carol sent after it.
#[test]
fn a_lag_that_closes_the_links_shows_no_split() {
    for seed in seed_range_capped(DEFAULT_SEEDS) {
        let (during, all) = lag_run(seed, |_| {});
        check_no_split(seed, &during, &all);
        for (who, got) in [("alice", &all.alice), ("bob", &all.bob)] {
            let seen = of_carol(got);
            assert_eq!(
                seen.first(),
                Some(&("carol".to_string(), "NICK carol2".to_string())),
                "seed {seed}: {who}: {seen:?}"
            );
            assert!(
                seen[1..].iter().all(|(nick, _)| nick == "carol2"),
                "seed {seed}: {who}: {seen:?}"
            );
        }
    }
}
