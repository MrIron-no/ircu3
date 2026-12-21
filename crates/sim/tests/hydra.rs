//! Hydra through the node in the simulator (hydra.md; no irc protocol).
//! Enable, attach, ack and promote flow end to end through the nodes' inject
//! ops; every node converges on the same session, the promotion moves the owner and the generation, the new
//! owner's session events (stamped with the new generation) apply and the old owner's do not; a restart of the
//! owner's server promotes the acked standby when it is a leaf and ends the session when it is a hub
//! (`ServerRestarted`, final rule). Each scenario runs over several seeds.
//!
//! The client protocol runs with real IRC clients through the servers: attach on b to a session whose primary
//! is on a, the mirror (both connections get each delivery with the same msgid), a handoff when the primary's
//! socket closes and a promotion when a's server restarts, with no QUIT for an observer on c.
//!
//! Splits (the final rule and the owner-uplink domain), over hubs h1-h3 and leaves l1 (uplinks
//! h1 h2) and l2 (uplinks h2 h3): a leaf failure (the hubs' `Partition` promotes the standby, the observer sees no
//! QUIT/JOIN, the cut-off primary is killed `HYDRA DETACHED ISOLATED`, the heal converges to one session), hub splits
//! (no migration, the primary's side never held, the far side sees the split QUIT and its standby `HYDRA DETACHED
//! SPLIT`, the heal brings the session back and a standby re-attaches), a hub split or a dead hub followed by a leaf
//! failure (migration when the side still holds the owner's uplinks, none until the heal otherwise, or until a dead
//! uplink left the config), handoffs during a hub split and in the whole network (domain inherited or re-derived, the
//! domain fence), the final rule's two residual cases (double membership, partial merge), the isolation grace (a brief
//! lease blip kills nothing; no acked standby, no lease), one-way drops at a leaf and between hubs, a killed or
//! restarted owner with an idle and an extra member configured, all under the safety oracle.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use ircu3_core::event::Payload;
use ircu3_core::ids::{AttachId, Generation, OriginId, ServerId, SessionId};
use ircu3_core::netconfig;
use ircu3_irc::client_model::{ClientModel, ComparableView};
use ircu3_irc::line::parse;
use ircu3_irc::server::ConnId;
use ircu3_irc::view::project;
use ircu3_node::config::{NodeConfig, Role};
use ircu3_node::io::{InjectOp, Input, Output, Phase, RequestId};
use ircu3_sim::faults::{self, FaultConfig, FaultEvent, FaultPlayer};
use ircu3_sim::oracle::{SafetyOracle, accepting, run_observed};
use ircu3_sim::workload::{HydraAction, HydraWorkloadConfig, generate_hydra};
use ircu3_sim::{BOOT_MS, SimNodeSpec, World, WorldOptions, network_config, seed_range_capped};
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha8Rng;

const SECRET: [u8; 32] = [7; 32];
const PROPOSAL: RequestId = RequestId(1 << 40);
const NODES: [&str; 3] = ["a", "b", "c"];
const ALICE: SessionId = SessionId(0xa11ce);
const IP: &str = "192.0.2.7";

fn config(name: &str, id: u32) -> NodeConfig {
    let members: Vec<(String, ServerId)> = NODES
        .iter()
        .zip(1u32..)
        .map(|(n, i)| (n.to_string(), ServerId(i)))
        .collect();
    let mut network = network_config(&members, &links());
    for m in &mut network.members {
        if m.name == "a" {
            m.role = Role::Leaf;
        }
    }
    let mut c = NodeConfig::with_defaults(name, ServerId(id), network);
    c.admin_key = Some(netconfig::public_key(&SECRET));
    // These tests check IRCu's outcome of a split: the Netsplit right after the Partition, not after the stage 2
    // timer (`lag.rs` and `soft_split.rs` cover the timer).
    c.netsplit_delay_ms = Some(0);
    c
}

fn links() -> Vec<(String, String)> {
    [("a", "b"), ("b", "c"), ("a", "c")]
        .iter()
        .map(|(x, y)| (x.to_string(), y.to_string()))
        .collect()
}

/// Leaf a and hubs b, c, fully meshed, booted with the network config applied.
fn world(seed: u64) -> World {
    world_with(seed, WorldOptions::default())
}

/// [`world`] with `options`.
fn world_with(seed: u64, options: WorldOptions) -> World {
    let specs = NODES
        .iter()
        .zip(1u32..)
        .map(|(n, id)| SimNodeSpec {
            name: n.to_string(),
            config: config(n, id),
        })
        .collect();
    let mut w = World::with_options(seed, specs, links(), options);
    w.run_for_ms(BOOT_MS + 4_000);
    let net = config("a", 1)
        .network
        .to_net_config(1, netconfig::public_key(&SECRET));
    w.input(
        "a",
        Input::ProposeNetworkConfig {
            request: PROPOSAL,
            signature: net.sign(&SECRET),
            config: net,
            expect_head: None,
        },
    )
    .expect("a exists");
    w.run_for_ms(1_000);
    for n in NODES {
        assert!(
            w.snapshot(n).expect("alive").state.network.is_some(),
            "seed {seed}: {n}"
        );
    }
    w
}

/// Injects `op` at `node`, runs 500 ms, and returns the created event (panics on a refusal).
fn op(w: &mut World, seed: u64, node: &str, op: InjectOp) -> ircu3_core::event::Event {
    let req = w.inject(node, op.clone()).expect("node exists");
    w.run_for_ms(500);
    w.outputs_for(req)
        .iter()
        .find_map(|o| match o {
            Output::Created { event, .. } => Some(event.clone()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("seed {seed}: {op:?} at {node}: {:?}", w.outputs_for(req)))
}

fn origin_of(w: &World, node: &str) -> OriginId {
    w.node(node).expect("alive").origin()
}

/// alice registered on a with account `acct`, a Hydra session with an acked standby on b (returned).
fn session(w: &mut World, seed: u64) -> AttachId {
    session_on(w, seed, "a", "b")
}

/// alice registered on `owner` with account `acct`, a Hydra session with an acked standby on `on` (returned).
fn session_on(w: &mut World, seed: u64, owner: &str, on: &str) -> AttachId {
    op(
        w,
        seed,
        owner,
        InjectOp::Register {
            session: ALICE,
            nick: "alice".into(),
            ident: "a".into(),
            host: "a.example".into(),
            realname: "Alice".into(),
            account: Some("acct".into()),
            invisible: false,
        },
    );
    op(
        w,
        seed,
        owner,
        InjectOp::HydraEnable {
            session: ALICE,
            token_hash: [1; 32],
            ip: IP.into(),
        },
    );
    let e = op(
        w,
        seed,
        on,
        InjectOp::HydraAttach {
            session: ALICE,
            account: "acct".into(),
            ip: IP.into(),
        },
    );
    let Payload::HydraAttach { attach, .. } = e.payload else {
        panic!("seed {seed}: {e:?}");
    };
    assert_eq!(attach.origin, origin_of(w, on));
    op(
        w,
        seed,
        owner,
        InjectOp::HydraAck {
            session: ALICE,
            attach,
        },
    );
    attach
}

fn assert_converged(w: &World, seed: u64) {
    w.assert_summaries_match();
    let first = w.snapshot("a").expect("alive");
    for n in NODES {
        let snap = w.snapshot(n).expect("alive");
        assert_eq!(
            snap.state_hash, first.state_hash,
            "seed {seed}: {n} diverged"
        );
        assert!(snap.halted.is_none(), "seed {seed}: {n}");
    }
}

#[test]
fn enable_attach_ack_promote_through_the_nodes() {
    for seed in seed_range_capped(5) {
        let mut w = world(seed);
        // Every server holds the lease: the hubs by themselves, leaf a through b's and c's echoes.
        for n in NODES {
            let node = w.node(n).expect("alive");
            assert!(node.hydra_lease_valid(w.now()), "seed {seed}: {n}");
        }
        let standby = session(&mut w, seed);
        assert_converged(&w, seed);
        let snap = w.snapshot("c").expect("alive");
        let h = snap.state.users[&ALICE].hydra.clone().expect("hydra");
        assert_eq!(h.primary.origin, origin_of(&w, "a"));
        assert!(h.standbys[&standby].acked, "seed {seed}");

        let e = op(
            &mut w,
            seed,
            "a",
            InjectOp::HydraPromote {
                session: ALICE,
                to: standby,
                keep_old: true,
            },
        );
        assert_eq!(e.session, Some((ALICE, Generation(0))));
        assert_converged(&w, seed);
        let u = w.snapshot("c").expect("alive").state.users[&ALICE].clone();
        assert_eq!(u.owner, origin_of(&w, "b"), "seed {seed}");
        assert_eq!(u.generation, Generation(1), "seed {seed}");
        assert_eq!(u.hydra.as_ref().map(|h| h.primary), Some(standby));

        // The new owner speaks for the session, stamped with generation 1; the old owner no longer does.
        let e = op(
            &mut w,
            seed,
            "b",
            InjectOp::NickChange {
                session: ALICE,
                nick: "alice2".into(),
            },
        );
        assert_eq!(e.session, Some((ALICE, Generation(1))));
        op(
            &mut w,
            seed,
            "a",
            InjectOp::NickChange {
                session: ALICE,
                nick: "mallory".into(),
            },
        );
        assert_converged(&w, seed);
        assert_eq!(
            w.snapshot("a").expect("alive").state.users[&ALICE].nick,
            "alice2",
            "seed {seed}"
        );
        // The summary shows the standby (the old primary, kept) and the generation.
        let s = ircu3_node::summary::summarize(&w.snapshot("c").expect("alive"));
        let su = s.users.iter().find(|u| u.nick == "alice2").expect("alice2");
        assert_eq!(
            (su.server, su.standbys.clone(), su.generation),
            (ServerId(2), vec![ServerId(1)], 1),
            "seed {seed}"
        );
    }
}

/// The owner's server (leaf a) dies and comes back with a new incarnation: the `ServerRestarted` its restart produces
/// promotes the acked standby on b instead of removing alice.
#[test]
fn a_restart_of_the_owners_server_promotes_the_standby() {
    for seed in seed_range_capped(5) {
        let mut w = world(seed);
        let standby = session(&mut w, seed);
        w.restart("a", config("a", 1));
        w.run_for_ms(10_000);
        assert_converged(&w, seed);
        let u = w.snapshot("c").expect("alive").state.users[&ALICE].clone();
        assert_eq!(u.owner, origin_of(&w, "b"), "seed {seed}");
        assert_eq!(u.generation, Generation(1), "seed {seed}");
        assert_eq!(u.hydra.as_ref().map(|h| h.primary), Some(standby));
        // b carries the session on.
        let e = op(
            &mut w,
            seed,
            "b",
            InjectOp::Join {
                session: ALICE,
                channel: "#hydra".into(),
                key: None,
            },
        );
        assert_eq!(e.session, Some((ALICE, Generation(1))));
        assert_converged(&w, seed);
        assert!(
            w.snapshot("a")
                .expect("alive")
                .state
                .channels
                .contains_key("#hydra"),
            "seed {seed}"
        );
    }
}

/// Final rule: a hub's restart ends its Hydra sessions as in IRCu, even with an acked standby elsewhere;
/// nothing is promoted.
#[test]
fn a_restart_of_a_hub_owners_server_ends_the_session() {
    for seed in seed_range_capped(3) {
        let mut w = world(seed);
        session_on(&mut w, seed, "b", "c");
        w.restart("b", config("b", 2));
        w.run_for_ms(10_000);
        assert_converged(&w, seed);
        for n in NODES {
            assert!(
                !w.snapshot(n)
                    .expect("alive")
                    .state
                    .users
                    .contains_key(&ALICE),
                "seed {seed}: {n} still holds alice"
            );
        }
    }
}

// ---- The client protocol: real IRC clients through the servers ----
// ---- The client protocol: real IRC clients through the servers ----

const HYDRA_CAPS: &str = "undernet.org/hydra message-tags echo-message server-time sasl";

/// A connection from `IP` to `node`, logged in as alice (the world's default accounts) with the Hydra caps; the
/// negotiation is still open.
fn hydra_conn(w: &mut World, node: &str) -> ConnId {
    let c = w.client_open_with(node, Some(IP), true);
    let plain = BASE64.encode("\0alice\0alice-secret");
    w.client_send(
        c,
        format!(
            "CAP LS 302\r\nCAP REQ :{HYDRA_CAPS}\r\nAUTHENTICATE PLAIN\r\nAUTHENTICATE {plain}\r\n"
        )
        .as_bytes(),
    );
    w.run_for_ms(50);
    c
}

fn send(w: &mut World, c: ConnId, text: &str) {
    w.client_send(c, format!("{text}\r\n").as_bytes());
}

/// The parameters after `HYDRA <sub>` of the first such line.
fn hydra_args(lines: &[String], sub: &str) -> Option<Vec<String>> {
    lines.iter().find_map(|l| {
        let (_, rest) = l.split_once(&format!(" HYDRA {sub}"))?;
        Some(rest.split_whitespace().map(str::to_string).collect())
    })
}

/// The `msgid` of the first line containing `needle`.
fn msgid(lines: &[String], needle: &str) -> Option<String> {
    let line = lines.iter().find(|l| l.contains(needle))?;
    let tags = line.strip_prefix('@')?.split(' ').next()?;
    tags.split(';')
        .find_map(|t| t.strip_prefix("msgid=").map(str::to_string))
}

struct Clients {
    primary: ConnId,
    standby: ConnId,
    bob: ConnId,
    session: String,
    /// The token of generation 0.
    token: String,
}

/// alice's primary on a (in `#h`, a Hydra session), bob on c in `#h`, alice's standby attached on b and
/// acknowledged.
fn hydra_clients(w: &mut World, seed: u64) -> Clients {
    let primary = hydra_conn(w, "a");
    send(w, primary, "NICK alice\r\nUSER alice 0 * :Alice\r\nCAP END");
    let bob = w.client_open("c");
    send(w, bob, "NICK bob\r\nUSER bob 0 * :Bob");
    w.run_for_ms(200);
    send(w, primary, "JOIN #h");
    w.run_for_ms(200);
    send(w, bob, "JOIN #h");
    w.run_for_ms(500);
    // The session started with the registration.
    let lines = w.client_take_lines(primary);
    assert!(
        lines.iter().any(|l| l.contains(" JOIN #h")),
        "seed {seed}: {lines:?}"
    );
    let session = hydra_args(&lines, "SESSION").unwrap_or_else(|| panic!("seed {seed}: {lines:?}"));
    let token = hydra_args(&lines, "TOKEN").unwrap_or_else(|| panic!("seed {seed}: {lines:?}"));
    let standby = hydra_conn(w, "b");
    send(
        w,
        standby,
        &format!(
            "NICK ignored\r\nUSER x 0 * :x\r\nHYDRA ATTACH {} {}\r\nCAP END",
            session[0], token[1]
        ),
    );
    w.run_for_ms(1_000);
    let lines = w.client_take_lines(standby);
    assert!(
        lines.iter().any(|l| l.contains(" 001 alice ")),
        "seed {seed}: {lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l.contains(":alice!") && l.contains(" JOIN #h")),
        "seed {seed}: the burst: {lines:?}"
    );
    assert!(
        hydra_args(&lines, "STANDBY").is_some(),
        "seed {seed}: {lines:?}"
    );
    let sid: SessionId = session[0].parse().expect("sid");
    let h = w.snapshot("a").expect("alive").state.users[&sid]
        .hydra
        .clone()
        .expect("hydra");
    assert!(
        h.standbys.len() == 1 && h.standbys.values().all(|s| s.acked),
        "seed {seed}: acked {h:?}"
    );
    w.client_take_lines(bob);
    Clients {
        primary,
        standby,
        bob,
        session: session[0].clone(),
        token: token[1].clone(),
    }
}

/// Both of alice's connections get bob's messages with the same msgid (the client dedupes by it); when the primary's
/// connection closes, the standby on b becomes the primary and bob sees no QUIT.
#[test]
fn irc_clients_attach_mirror_and_hand_off() {
    for seed in seed_range_capped(4) {
        let mut w = world(seed);
        let c = hydra_clients(&mut w, seed);
        send(
            &mut w,
            c.bob,
            "PRIVMSG #h :hello all\r\nPRIVMSG alice :hello alice",
        );
        w.run_for_ms(500);
        let (p, s) = (
            w.client_take_lines(c.primary),
            w.client_take_lines(c.standby),
        );
        for needle in ["PRIVMSG #h :hello all", "PRIVMSG alice :hello alice"] {
            let id = msgid(&p, needle);
            assert!(id.is_some(), "seed {seed}: {needle}: {p:?}");
            assert_eq!(id, msgid(&s, needle), "seed {seed}: {needle}");
        }
        // A deduping client sees each message once over both connections.
        let ids: BTreeSet<String> = p
            .iter()
            .chain(&s)
            .filter(|l| l.contains(" PRIVMSG "))
            .filter_map(|l| msgid(std::slice::from_ref(l), " PRIVMSG "))
            .collect();
        assert_eq!(ids.len(), 2, "seed {seed}");
        // The standby may not speak.
        send(&mut w, c.standby, "PRIVMSG #h :not yet");
        w.run_for_ms(200);
        assert!(
            w.client_take_lines(c.standby)
                .iter()
                .any(|l| l.contains("FAIL PRIVMSG NOT_PRIMARY")),
            "seed {seed}"
        );
        // The primary's socket closes: b takes over.
        w.client_close(c.primary);
        w.run_for_ms(1_000);
        let s = w.client_take_lines(c.standby);
        assert_eq!(
            hydra_args(&s, "PRIMARY"),
            Some(vec!["1".to_string()]),
            "seed {seed}: {s:?}"
        );
        assert!(hydra_args(&s, "TOKEN").is_some(), "seed {seed}");
        send(&mut w, c.standby, "PRIVMSG #h :still here");
        w.run_for_ms(500);
        let b = w.client_take_lines(c.bob);
        assert!(
            !b.iter().any(|l| l.contains(" QUIT ")),
            "seed {seed}: bob saw a QUIT: {b:?}"
        );
        assert!(
            b.iter()
                .any(|l| l.starts_with(":alice!") && l.ends_with("PRIVMSG #h :still here")),
            "seed {seed}: {b:?}"
        );
        assert_converged(&w, seed);
        let sid: SessionId = c.session.parse().expect("sid");
        let u = &w.snapshot("c").expect("alive").state.users[&sid];
        assert_eq!(u.owner, origin_of(&w, "b"), "seed {seed}");
    }
}

/// The primary's server restarts: its `ServerRestarted` promotes the acked standby on b, whose connection is told
/// `HYDRA PRIMARY` with a new token; bob on c sees no QUIT.
#[test]
fn irc_restart_of_the_primarys_server_promotes_the_standby_connection() {
    for seed in seed_range_capped(4) {
        let mut w = world(seed);
        let c = hydra_clients(&mut w, seed);
        w.restart("a", config("a", 1));
        w.run_for_ms(10_000);
        let s = w.client_take_lines(c.standby);
        assert_eq!(
            hydra_args(&s, "PRIMARY"),
            Some(vec!["1".to_string()]),
            "seed {seed}: {s:?}"
        );
        let token = hydra_args(&s, "TOKEN").unwrap_or_else(|| panic!("seed {seed}: {s:?}"));
        assert_eq!(token[0], "1");
        assert!(
            !w.client_take_lines(c.bob)
                .iter()
                .any(|l| l.contains(" QUIT ")),
            "seed {seed}: bob saw a QUIT"
        );
        assert_converged(&w, seed);
        let sid: SessionId = c.session.parse().expect("sid");
        let u = &w.snapshot("c").expect("alive").state.users[&sid];
        assert_eq!(u.owner, origin_of(&w, "b"), "seed {seed}");
        let h = u.hydra.as_ref().expect("hydra");
        assert!(
            h.token_hash == ircu3_irc::hydra::token_hash(&token[1]),
            "seed {seed}: the new token replicated"
        );
        // A new standby attaches on c with the new token.
        let again = hydra_conn(&mut w, "c");
        send(
            &mut w,
            again,
            &format!("HYDRA ATTACH {} {}\r\nCAP END", c.session, token[1]),
        );
        w.run_for_ms(1_000);
        let lines = w.client_take_lines(again);
        assert_eq!(
            hydra_args(&lines, "STANDBY").map(|a| a[0].clone()),
            Some("1".to_string()),
            "seed {seed}: {lines:?}"
        );
    }
}

/// An operator's KILL of a Hydra session ends it with its standbys: the primary's server sends the
/// KILL and `ERROR` and closes it, the standby's server tells it `HYDRA DETACHED SESSION_ENDED`, bob sees the quit.
#[test]
fn an_operators_kill_ends_a_hydra_session_and_its_standbys() {
    for seed in seed_range_capped(2) {
        let options = WorldOptions {
            opers: vec![ircu3_irc::oper::OperBlock {
                name: "admin".into(),
                password_hash: "secret".into(),
                hosts: vec!["*@*".into()],
                class: "oper".into(),
                scope: None,
                cert_sha256: Vec::new(),
            }],
            ..WorldOptions::default()
        };
        let mut w = world_with(seed, options);
        let c = hydra_clients(&mut w, seed);
        let op = w.client_open("c");
        send(
            &mut w,
            op,
            "NICK op\r\nUSER op 0 * :Op\r\nOPER admin secret",
        );
        w.run_for_ms(500);
        w.client_take_lines(op);
        send(&mut w, op, "KILL alice :ended");
        w.run_for_ms(1_000);
        let p = w.client_take_lines(c.primary);
        assert!(
            p.iter()
                .any(|l| l.starts_with("ERROR :Closing Link: alice by op (Killed (op (ended)))")),
            "seed {seed}: primary {p:?}"
        );
        assert!(w.client_closed(c.primary).is_some(), "seed {seed}");
        let s = w.client_take_lines(c.standby);
        assert!(
            hydra_args(&s, "DETACHED").is_some_and(|a| a.iter().any(|x| x == "SESSION_ENDED")),
            "seed {seed}: standby {s:?}"
        );
        let b = w.client_take_lines(c.bob);
        assert!(
            b.iter().any(|l| l.contains(" QUIT :Killed (op (ended))")),
            "seed {seed}: bob {b:?}"
        );
        assert_converged(&w, seed);
        let sid: SessionId = c.session.parse().expect("sid");
        assert!(
            !w.snapshot("a")
                .expect("alive")
                .state
                .users
                .contains_key(&sid)
        );
    }
}

/// Operator classes (supersedes the `+O` rule): an operator whose Hydra session migrates keeps `+o` on every
/// node (the grant is replicated with the session), and its scope still bounds what it may do: alice OPERs on a with
/// an entry scoped to a; after her primary's socket closes and b takes over, she may KILL a user on a but not one on
/// c.
#[test]
fn a_migrating_operator_keeps_its_grant_and_its_scope() {
    for seed in seed_range_capped(2) {
        let options = WorldOptions {
            opers: vec![ircu3_irc::oper::OperBlock {
                name: "aop".into(),
                password_hash: "secret".into(),
                hosts: vec!["*@*".into()],
                class: "oper".into(),
                scope: Some(vec!["a".into()]),
                cert_sha256: Vec::new(),
            }],
            ..WorldOptions::default()
        };
        let mut w = world_with(seed, options);
        let c = hydra_clients(&mut w, seed);
        send(&mut w, c.primary, "OPER aop secret");
        w.run_for_ms(500);
        let p = w.client_take_lines(c.primary);
        assert!(p.iter().any(|l| l.contains(" 381 ")), "seed {seed}: {p:?}");
        let sid: SessionId = c.session.parse().expect("sid");
        let grant = w.snapshot("c").expect("alive").state.users[&sid]
            .oper
            .clone();
        assert!(grant.is_some(), "seed {seed}: replicated");
        let near = w.client_open("a");
        send(&mut w, near, "NICK near\r\nUSER near 0 * :Near");
        w.run_for_ms(300);
        w.client_take_lines(c.standby);
        // The primary's socket closes: b takes over, the grant stays.
        w.client_close(c.primary);
        w.run_for_ms(1_000);
        let s = w.client_take_lines(c.standby);
        assert!(hydra_args(&s, "PRIMARY").is_some(), "seed {seed}: {s:?}");
        assert!(
            !s.iter().any(|l| l.contains(" MODE alice :-")),
            "seed {seed}: no de-oper: {s:?}"
        );
        assert_converged(&w, seed);
        for node in ["a", "b", "c"] {
            let u = &w.snapshot(node).expect("alive").state.users[&sid];
            assert_eq!(u.owner, origin_of(&w, "b"), "seed {seed}: {node}");
            assert_eq!(u.oper, grant, "seed {seed}: {node}");
        }
        // Scope a: bob (on c) may not be killed, near (on a) may.
        send(&mut w, c.standby, "KILL bob :x");
        w.run_for_ms(500);
        let s = w.client_take_lines(c.standby);
        assert!(
            s.iter().any(|l| l.contains(" 481 alice ")),
            "seed {seed}: {s:?}"
        );
        send(&mut w, c.standby, "KILL near :x");
        w.run_for_ms(1_000);
        assert!(w.client_closed(near).is_some(), "seed {seed}: near killed");
        assert!(w.client_closed(c.bob).is_none(), "seed {seed}: bob stays");
    }
}

// ---- Flood rules ----

/// The session of `c` ended with `reason`: bob saw alice quit with it, the standby `standby` was detached
/// `SESSION_ENDED`, and no server holds the session.
fn assert_session_quit(w: &mut World, seed: u64, c: &Clients, standby: ConnId, reason: &str) {
    let b = w.client_take_lines(c.bob);
    assert!(
        b.iter()
            .any(|l| l.starts_with(":alice!") && l.ends_with(&format!(" QUIT :{reason}"))),
        "seed {seed}: bob {b:?}"
    );
    let s = w.client_take_lines(standby);
    assert!(
        hydra_args(&s, "DETACHED").is_some_and(|a| a.iter().any(|x| x == "SESSION_ENDED")),
        "seed {seed}: standby {s:?}"
    );
    assert_converged(w, seed);
    let sid: SessionId = c.session.parse().expect("sid");
    for n in NODES {
        assert!(
            !w.snapshot(n).expect("alive").state.users.contains_key(&sid),
            "seed {seed}: {n}"
        );
    }
}

/// A primary closed `Excess Flood` (here past the throttle's hard cap) quits like any IRCu client: no handoff to
/// its standby, which is detached `SESSION_ENDED`.
#[test]
fn an_excess_flood_primary_quits_without_a_handoff() {
    for seed in seed_range_capped(2) {
        let mut w = world(seed);
        let c = hydra_clients(&mut w, seed);
        let flood: String = (0..2_000)
            .map(|i| format!("PRIVMSG #h :flood {i}\r\n"))
            .collect();
        assert!(flood.len() > ircu3_irc::flood::hard_cap(1024));
        w.client_send(c.primary, flood.as_bytes());
        w.run_for_ms(1_000);
        assert_eq!(
            w.client_closed(c.primary),
            Some("Excess Flood"),
            "seed {seed}"
        );
        let s = w.client_take_lines(c.standby);
        assert!(
            hydra_args(&s, "PRIMARY").is_none(),
            "seed {seed}: promoted {s:?}"
        );
        let b = w.client_take_lines(c.bob);
        assert!(
            b.iter()
                .any(|l| l.starts_with(":alice!") && l.ends_with(" QUIT :Excess Flood")),
            "seed {seed}: bob {b:?}"
        );
        assert!(
            hydra_args(&s, "DETACHED").is_some_and(|a| a.iter().any(|x| x == "SESSION_ENDED")),
            "seed {seed}: standby {s:?}"
        );
        assert_converged(&w, seed);
    }
}

/// A primary dropped for its SendQ hands off (the transport-like loss of IRCu's `dead_link`), but the promoted
/// primary overflowing its SendQ within `[flood] sendq_handoff_window_secs` quits `Max sendQ exceeded` instead of
/// handing off again, though another standby is attached.
#[test]
fn a_sendq_overflow_hands_off_once_then_quits() {
    for seed in seed_range_capped(2) {
        let mut w = world(seed);
        let c = hydra_clients(&mut w, seed);
        w.client_sendq_overflow(c.primary);
        w.run_for_ms(1_000);
        let s = w.client_take_lines(c.standby);
        assert_eq!(
            hydra_args(&s, "PRIMARY"),
            Some(vec!["1".to_string()]),
            "seed {seed}: {s:?}"
        );
        let token = hydra_args(&s, "TOKEN").unwrap_or_else(|| panic!("seed {seed}: {s:?}"));
        assert!(
            !w.client_take_lines(c.bob)
                .iter()
                .any(|l| l.contains(" QUIT ")),
            "seed {seed}: the first overflow hands off"
        );
        // Another standby, on c.
        let again = hydra_conn(&mut w, "c");
        send(
            &mut w,
            again,
            &format!(
                "NICK ignored\r\nUSER x 0 * :x\r\nHYDRA ATTACH {} {}\r\nCAP END",
                c.session, token[1]
            ),
        );
        w.run_for_ms(1_000);
        let l = w.client_take_lines(again);
        assert!(hydra_args(&l, "STANDBY").is_some(), "seed {seed}: {l:?}");
        // The promoted primary overflows too, a few seconds later: the session quits.
        w.run_for_ms(5_000);
        w.client_take_lines(c.bob);
        w.client_sendq_overflow(c.standby);
        w.run_for_ms(1_000);
        assert_session_quit(&mut w, seed, &c, again, "Max sendQ exceeded");
    }
}

// ---- Splits: hubs h1-h3, leaves l1 (on h1, h2) and l2 (on h2, h3) ----

const SPLIT_NODES: [&str; 5] = ["h1", "h2", "h3", "l1", "l2"];

fn split_links() -> Vec<(String, String)> {
    [
        ("h1", "h2"),
        ("h2", "h3"),
        ("h1", "h3"),
        ("h1", "l1"),
        ("h2", "l1"),
        ("h2", "l2"),
        ("h3", "l2"),
    ]
    .iter()
    .map(|(x, y)| (x.to_string(), y.to_string()))
    .collect()
}

fn split_config(name: &str) -> NodeConfig {
    split_config_links(name, &split_links())
}

/// [`split_config`] over the links `links`.
fn split_config_links(name: &str, links: &[(String, String)]) -> NodeConfig {
    let members: Vec<(String, ServerId)> = SPLIT_NODES
        .iter()
        .zip(1u32..)
        .map(|(n, i)| (n.to_string(), ServerId(i)))
        .collect();
    let mut network = network_config(&members, links);
    for m in &mut network.members {
        if m.name.starts_with('l') {
            m.role = Role::Leaf;
        }
        // The public client address `HYDRA SERVERS` advises (the sim's stand-in for a TLS client port).
        m.client_address = Some(format!("{}:6697", m.name));
    }
    let id = members
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, id)| *id)
        .expect("a member");
    let mut c = NodeConfig::with_defaults(name, id, network);
    c.admin_key = Some(netconfig::public_key(&SECRET));
    // These tests check IRCu's outcome of a split: the Netsplit right after the Partition, not after the stage 2
    // timer (`lag.rs` and `soft_split.rs` cover the timer).
    c.netsplit_delay_ms = Some(0);
    c
}

/// The split topology booted with the network config applied (hubs one vote each, leaves none).
fn split_world(seed: u64) -> World {
    split_world_with(seed, |_| {})
}

/// `split_world` with `tweak` applied to the signed network config (e.g. a short `quorum.suspend_ms`).
fn split_world_with(seed: u64, tweak: impl FnOnce(&mut netconfig::NetConfig)) -> World {
    split_world_links(seed, &split_links(), tweak)
}

/// [`split_world_with`] over the links `links`.
fn split_world_links(
    seed: u64,
    links: &[(String, String)],
    tweak: impl FnOnce(&mut netconfig::NetConfig),
) -> World {
    split_world_nodes(seed, links, tweak, |_, _| {})
}

/// [`split_world_links`] with `node` applied to each node's config (by name).
fn split_world_nodes(
    seed: u64,
    links: &[(String, String)],
    tweak: impl FnOnce(&mut netconfig::NetConfig),
    node: impl Fn(&str, &mut NodeConfig),
) -> World {
    let specs = SPLIT_NODES
        .iter()
        .map(|n| {
            let mut config = split_config_links(n, links);
            node(n, &mut config);
            SimNodeSpec {
                name: n.to_string(),
                config,
            }
        })
        .collect();
    let mut w = World::new(seed, specs, links.to_vec());
    w.run_for_ms(BOOT_MS + 4_000);
    let mut net = split_config_links("h1", links)
        .network
        .to_net_config(1, netconfig::public_key(&SECRET));
    tweak(&mut net);
    w.input(
        "h1",
        Input::ProposeNetworkConfig {
            request: PROPOSAL,
            signature: net.sign(&SECRET),
            config: net,
            expect_head: None,
        },
    )
    .expect("h1 exists");
    w.run_for_ms(1_000);
    for n in SPLIT_NODES {
        let snap = w.snapshot(n).expect("alive");
        assert!(snap.state.network.is_some(), "seed {seed}: {n}");
    }
    w
}

fn assert_split_converged(w: &World, seed: u64) {
    let first = w.snapshot("h1").expect("alive").state_hash;
    for n in SPLIT_NODES {
        let snap = w.snapshot(n).expect("alive");
        assert_eq!(snap.state_hash, first, "seed {seed}: {n} diverged");
        assert!(snap.halted.is_none(), "seed {seed}: {n}");
    }
}

/// alice's primary on l1 and standby on l2 (acked), both in `#h` with bob (on `bob_on`).
fn split_clients(w: &mut World, seed: u64, bob_on: &str) -> Clients {
    let primary = hydra_conn(w, "l1");
    send(w, primary, "NICK alice\r\nUSER alice 0 * :Alice\r\nCAP END");
    let bob = w.client_open(bob_on);
    send(w, bob, "NICK bob\r\nUSER bob 0 * :Bob");
    w.run_for_ms(300);
    send(w, primary, "JOIN #h");
    w.run_for_ms(300);
    send(w, bob, "JOIN #h");
    w.run_for_ms(500);
    // The session started with the registration.
    let lines = w.client_take_lines(primary);
    let session = hydra_args(&lines, "SESSION").unwrap_or_else(|| panic!("seed {seed}: {lines:?}"));
    let token = hydra_args(&lines, "TOKEN").unwrap_or_else(|| panic!("seed {seed}: {lines:?}"));
    let standby = hydra_conn(w, "l2");
    send(
        w,
        standby,
        &format!("HYDRA ATTACH {} {}\r\nCAP END", session[0], token[1]),
    );
    w.run_for_ms(1_000);
    let lines = w.client_take_lines(standby);
    assert!(
        hydra_args(&lines, "STANDBY").is_some(),
        "seed {seed}: {lines:?}"
    );
    let sid: SessionId = session[0].parse().expect("sid");
    let h = w.snapshot("h1").expect("alive").state.users[&sid]
        .hydra
        .clone()
        .expect("hydra");
    assert!(
        h.standbys.len() == 1 && h.standbys.values().all(|s| s.acked),
        "seed {seed}: acked {h:?}"
    );
    w.client_take_lines(bob);
    w.client_take_lines(primary);
    Clients {
        primary,
        standby,
        bob,
        session: session[0].clone(),
        token: token[1].clone(),
    }
}

/// Lines about alice (`:alice!…`) that are a QUIT or JOIN.
fn alice_quit_or_join(lines: &[String]) -> Vec<&String> {
    lines
        .iter()
        .filter(|l| {
            let l =
                l.split_once(' ').map_or(
                    l.as_str(),
                    |(tags, rest)| {
                        if tags.starts_with('@') { rest } else { l }
                    },
                );
            l.starts_with(":alice!") && (l.contains(" QUIT ") || l.contains(" JOIN "))
        })
        .collect()
}

/// Leaf failure: leaf l1 (alice's primary) is cut off: [l1] | [h1 h2 h3 l2]. The big side keeps every hub, so its
/// `Partition` promotes the acked standby on l2, within the reachability timeout plus the settle time; bob on h1 sees
/// no QUIT or JOIN for alice, before or after, and alice keeps chatting through l2. On l1 its own `Partition` keeps
/// the session with the old primary, but l1's side holds no hub of alice's domain while her acked standby is outside:
/// the primary is killed at once (`HYDRA DETACHED ISOLATED`: no suspended state) and, with no visible
/// standby, quits on l1's branch. After the heal the higher generation wins: one alice, owned by l2, every node with
/// the same state. The safety oracle watches throughout.
#[test]
fn leaf_partition_migrates_the_session_without_a_quit() {
    for seed in seed_range_capped(4) {
        let mut w = split_world(seed);
        let mut o = SafetyOracle::new();
        let c = split_clients(&mut w, seed, "h1");
        let sid: SessionId = c.session.parse().expect("sid");
        let cfg = split_config("h1");
        let budget = cfg.reachability_timeout_ms + cfg.partition_settle_ms + 1_500;
        w.partition(&[
            vec!["l1".to_string()],
            ["h1", "h2", "h3", "l2"].map(String::from).to_vec(),
        ]);
        let mut promoted_after = None;
        let mut bob_lines = Vec::new();
        for step in 1..=((budget + 3_000) / 100) {
            observe_for(&mut w, &mut o, 100);
            bob_lines.extend(w.client_take_lines(c.bob));
            let s = w.client_take_lines(c.standby);
            if hydra_args(&s, "PRIMARY").is_some() {
                assert_eq!(
                    hydra_args(&s, "PRIMARY"),
                    Some(vec!["1".to_string()]),
                    "seed {seed}: {s:?}"
                );
                promoted_after = Some(step * 100);
                break;
            }
        }
        let after = promoted_after.unwrap_or_else(|| panic!("seed {seed}: no promotion"));
        assert!(
            after <= budget,
            "seed {seed}: promoted after {after} ms (budget {budget})"
        );
        observe_for(&mut w, &mut o, 300);
        send(&mut w, c.standby, "PRIVMSG #h :still here via l2");
        observe_for(&mut w, &mut o, 500);
        bob_lines.extend(w.client_take_lines(c.bob));
        assert!(
            alice_quit_or_join(&bob_lines).is_empty(),
            "seed {seed}: bob saw {:?}",
            alice_quit_or_join(&bob_lines)
        );
        assert!(
            bob_lines
                .iter()
                .any(|l| l.contains(":alice!") && l.ends_with("PRIVMSG #h :still here via l2")),
            "seed {seed}: {bob_lines:?}"
        );
        let u = w.snapshot("h2").expect("alive").state.users[&sid].clone();
        assert_eq!(u.owner, origin_of(&w, "l2"), "seed {seed}");
        assert_eq!(u.generation, Generation(1), "seed {seed}");
        // l1: the isolated primary was killed and quit on l1's branch.
        let p = w.client_take_lines(c.primary);
        assert_eq!(
            hydra_args(&p, "DETACHED"),
            Some(vec!["ISOLATED".to_string()]),
            "seed {seed}: {p:?}"
        );
        assert!(w.client_closed(c.primary).is_some(), "seed {seed}");
        assert!(
            !w.snapshot("l1")
                .expect("alive")
                .state
                .users
                .contains_key(&sid),
            "seed {seed}"
        );

        w.heal();
        observe_for(&mut w, &mut o, 15_000);
        assert_split_converged(&w, seed);
        let st = w.snapshot("l1").expect("alive").state;
        assert_eq!(st.users[&sid].owner, origin_of(&w, "l2"), "seed {seed}");
        assert_eq!(
            st.users.values().filter(|u| u.nick == "alice").count(),
            1,
            "seed {seed}: no duplicate"
        );
        let b = w.client_take_lines(c.bob);
        assert!(
            alice_quit_or_join(&b).is_empty(),
            "seed {seed}: bob saw {:?} at the heal",
            alice_quit_or_join(&b)
        );
        assert_safe(&w, &mut o, seed);
    }
}

/// The same leaf failure seen from the primary: while l1 cannot confirm alice's session (its lease is lost and her
/// acknowledged standby is elsewhere), l1 holds back what its own `Partition` would show her, as it holds her
/// commands. She is isolated, so she is never told that bob (on the far side) quit in a netsplit: bob never left
/// the side the session continues on, and nothing there would re-add him. The roster a client builds from the
/// primary's lines and then the promoted standby's matches the network's.
#[test]
fn an_isolated_primary_is_never_shown_the_split() {
    for seed in seed_range_capped(4) {
        let mut w = split_world(seed);
        let mut o = SafetyOracle::new();
        let c = split_clients(&mut w, seed, "h1");
        w.client_take_lines(c.standby);
        w.partition(&[
            vec!["l1".to_string()],
            ["h1", "h2", "h3", "l2"].map(String::from).to_vec(),
        ]);
        let cfg = split_config("h1");
        let budget = cfg.reachability_timeout_ms + cfg.partition_settle_ms + 3_000;
        let mut primary = Vec::new();
        let mut standby = Vec::new();
        for _ in 0..(budget / 100) {
            observe_for(&mut w, &mut o, 100);
            primary.extend(w.client_take_lines(c.primary));
            standby.extend(w.client_take_lines(c.standby));
            if hydra_args(&standby, "PRIMARY").is_some() && w.client_closed(c.primary).is_some() {
                break;
            }
        }
        assert_eq!(
            hydra_args(&primary, "DETACHED"),
            Some(vec!["ISOLATED".to_string()]),
            "seed {seed}: {primary:?}"
        );
        assert!(hydra_args(&standby, "PRIMARY").is_some(), "seed {seed}");
        // The roster of #h as the client sees it: bob joined before; any QUIT, PART or KICK of bob would drop him.
        let dropped = |lines: &[String]| {
            lines.iter().any(|l| {
                let l = l
                    .split_once(' ')
                    .map_or(l.as_str(), |(t, r)| if t.starts_with('@') { r } else { l });
                (l.starts_with(":bob!") && (l.contains(" QUIT") || l.contains(" PART")))
                    || l.contains(" KICK #h bob")
            })
        };
        assert!(
            !dropped(&primary),
            "seed {seed}: the primary saw {primary:?}"
        );
        assert!(
            !dropped(&standby),
            "seed {seed}: the standby saw {standby:?}"
        );
        let st = w.snapshot("h2").expect("alive").state;
        let bob = st.users.values().find(|u| u.nick == "bob").expect("bob");
        assert!(
            bob.channels.iter().any(|ch| ch.as_str() == "#h"),
            "seed {seed}: bob is in #h"
        );
        assert_safe(&w, &mut o, seed);
    }
}

/// A 3-way hub split [h1 l1] | [h2 l2] | [h3]: no side holds every hub, so nothing migrates. The primary's side keeps
/// the session and alice keeps talking there, never suspended (h1 confirms l1's lease); the standby's side removes it
/// as an ordinary split user and tells the standby `HYDRA DETACHED SPLIT`; bob on h3 sees alice quit with the split
/// reason. At the heal she comes back (bob sees her `JOIN`), still at generation 0 on l1, with equal states.
#[test]
fn three_way_hub_split_keeps_the_session_with_its_primary() {
    for seed in seed_range_capped(4) {
        let mut w = split_world(seed);
        let mut o = SafetyOracle::new();
        let c = split_clients(&mut w, seed, "h3");
        let sid: SessionId = c.session.parse().expect("sid");
        w.partition(&[
            vec!["h1".to_string(), "l1".to_string()],
            vec!["h2".to_string(), "l2".to_string()],
            vec!["h3".to_string()],
        ]);
        let mut primary = Vec::new();
        for k in 0..16 {
            send(&mut w, c.primary, &format!("PRIVMSG #h :split tick {k}"));
            observe_for(&mut w, &mut o, 500);
            primary.extend(w.client_take_lines(c.primary));
        }
        assert!(
            !primary.iter().any(|l| notified(l)),
            "seed {seed}: the primary was told {primary:?}"
        );
        for n in ["h1", "l1"] {
            assert_eq!(
                generation_on(&w, n, sid),
                Some(Generation(0)),
                "seed {seed}"
            );
        }
        for n in ["h2", "l2", "h3"] {
            assert!(
                !w.snapshot(n).expect("alive").state.users.contains_key(&sid),
                "seed {seed}: {n} still holds alice"
            );
        }
        let s = w.client_take_lines(c.standby);
        assert_eq!(
            hydra_args(&s, "DETACHED"),
            Some(vec!["SPLIT".to_string()]),
            "seed {seed}: {s:?}"
        );
        assert!(w.client_closed(c.standby).is_some(), "seed {seed}");
        let b = w.client_take_lines(c.bob);
        assert!(
            b.iter()
                .any(|l| l.contains(":alice!") && l.ends_with("QUIT :h3.simnet l1.simnet")),
            "seed {seed}: {b:?}"
        );
        w.heal();
        observe_for(&mut w, &mut o, 15_000);
        assert_split_converged(&w, seed);
        let u = w.snapshot("h3").expect("alive").state.users[&sid].clone();
        assert_eq!(
            (u.owner, u.generation),
            (origin_of(&w, "l1"), Generation(0)),
            "seed {seed}"
        );
        let b = w.client_take_lines(c.bob);
        assert!(
            b.iter()
                .any(|l| l.contains(":alice!") && l.contains(" JOIN ")),
            "seed {seed}: alice back for bob: {b:?}"
        );
        assert_safe(&w, &mut o, seed);
    }
}

// ---- the sim suite (safety oracle, fault cases, liveness, mixed random runs) ----

const MS: u64 = 1_000_000;

fn names(n: &[&str]) -> Vec<String> {
    n.iter().map(|s| s.to_string()).collect()
}

/// Runs `ms` of virtual time, sampling the safety oracle after every step.
fn observe_for(w: &mut World, o: &mut SafetyOracle, ms: u64) {
    let until = w.now().mono_ns + ms * MS;
    run_observed(w, until, o);
}

/// Every instant two servers would have accepted commands of one session (empty: safe), as text.
fn overlaps(w: &World, o: &mut SafetyOracle) -> Vec<String> {
    o.finish(w.now().mono_ns);
    o.overlaps().iter().map(|x| x.to_string()).collect()
}

fn assert_safe(w: &World, o: &mut SafetyOracle, seed: u64) {
    let found = overlaps(w, o);
    assert!(found.is_empty(), "seed {seed}: SAFETY: {found:#?}");
}

/// The takeover bound: the reachability timeout and the partition settle time (the earliest `Partition` without the
/// old primary's server) plus 1.5 s of slack (beacon phase, the view flush, latency).
fn takeover_budget_ms() -> u64 {
    let cfg = split_config("h1");
    cfg.reachability_timeout_ms + cfg.partition_settle_ms + 1_500
}

/// Observes in 50 ms steps, for at most `max_ms`, until `conn` is told `HYDRA PRIMARY`: the milliseconds that took.
/// Lines `watch` receives meanwhile are appended to `seen`.
fn await_primary(
    w: &mut World,
    o: &mut SafetyOracle,
    conn: ConnId,
    max_ms: u64,
    watch: ConnId,
    seen: &mut Vec<String>,
) -> Option<u64> {
    let mut elapsed = 0;
    while elapsed < max_ms {
        observe_for(w, o, 50);
        elapsed += 50;
        seen.extend(w.client_take_lines(watch));
        if hydra_args(&w.client_take_lines(conn), "PRIMARY").is_some() {
            return Some(elapsed);
        }
    }
    None
}

/// The split world with alice's primary on l1, her acked standby on l2 and bob on `bob_on`, and an oracle watching
/// from here on.
fn p75_setup(seed: u64, bob_on: &str) -> (World, Clients, SessionId, SafetyOracle) {
    let mut w = split_world(seed);
    let c = split_clients(&mut w, seed, bob_on);
    let sid: SessionId = c.session.parse().expect("sid");
    let mut o = SafetyOracle::new();
    observe_for(&mut w, &mut o, 500);
    (w, c, sid, o)
}

fn generation_on(w: &World, node: &str, sid: SessionId) -> Option<Generation> {
    w.snapshot(node)?
        .state
        .users
        .get(&sid)
        .map(|u| u.generation)
}

/// Samples, every 10 ms for `ms`, whether `node` would accept a command of `sid` (`oracle::accepting`, the client
/// layer's gate); returns the longest stretch in ms during which it would not.
fn longest_gap(w: &mut World, o: &mut SafetyOracle, node: &str, sid: SessionId, ms: u64) -> u64 {
    let (mut gap, mut longest) = (0, 0);
    for _ in 0..ms / 10 {
        observe_for(w, o, 10);
        let n = w.node(node).expect("alive");
        if accepting(n, w.now()).contains_key(&sid) {
            gap = 0;
        } else {
            gap += 10;
            longest = longest.max(gap);
        }
    }
    longest
}

/// Hub split with the primary on the small side: [h1 l1] | [h2 h3 l2]. No side holds every hub, so nothing migrates.
/// On the primary's side alice keeps talking (carol on h1 hears every line) and is never suspended: l1's lease holds
/// through h1 across the branch switch, which the test measures as the longest stretch in which l1 would not accept
/// a command (0 ms here). The far side removes alice as an ordinary split user: bob on h3 sees her split `QUIT`, the
/// standby on l2 is told `HYDRA DETACHED SPLIT`. At the heal she reappears for bob (`JOIN`) at generation 0, owned by
/// l1, every node converges, and a new standby attaches on l2 with the generation-0 token.
#[test]
fn hub_split_keeps_the_session_on_the_primarys_side() {
    for seed in seed_range_capped(4) {
        let (mut w, c, sid, mut o) = p75_setup(seed, "h3");
        let carol = w.client_open("h1");
        send(&mut w, carol, "NICK carol\r\nUSER carol 0 * :Carol");
        observe_for(&mut w, &mut o, 300);
        send(&mut w, carol, "JOIN #h");
        observe_for(&mut w, &mut o, 500);
        w.client_take_lines(carol);
        w.partition(&[names(&["h1", "l1"]), names(&["h2", "h3", "l2"])]);
        let gap = longest_gap(&mut w, &mut o, "l1", sid, 8_000);
        eprintln!("seed {seed}: longest acceptance gap on l1 across the hub split: {gap} ms");
        assert_eq!(gap, 0, "seed {seed}: l1 stopped accepting for {gap} ms");
        let mut primary = Vec::new();
        for k in 0..8 {
            send(&mut w, c.primary, &format!("PRIVMSG #h :tick {k}"));
            observe_for(&mut w, &mut o, 250);
            primary.extend(w.client_take_lines(c.primary));
        }
        assert!(
            !primary.iter().any(|l| notified(l)),
            "seed {seed}: the primary was told {primary:?}"
        );
        let heard = w.client_take_lines(carol);
        for k in 0..8 {
            assert!(
                heard
                    .iter()
                    .any(|l| l.ends_with(&format!("PRIVMSG #h :tick {k}"))),
                "seed {seed}: tick {k} missing: {heard:?}"
            );
        }
        let s = w.client_take_lines(c.standby);
        assert_eq!(
            hydra_args(&s, "DETACHED"),
            Some(vec!["SPLIT".to_string()]),
            "seed {seed}: {s:?}"
        );
        assert!(w.client_closed(c.standby).is_some(), "seed {seed}");
        let b = w.client_take_lines(c.bob);
        assert!(
            b.iter()
                .any(|l| l.contains(":alice!") && l.ends_with("QUIT :h3.simnet l1.simnet")),
            "seed {seed}: {b:?}"
        );
        for n in ["h2", "h3", "l2"] {
            assert!(
                !w.snapshot(n).expect("alive").state.users.contains_key(&sid),
                "seed {seed}: {n}"
            );
        }
        w.heal();
        observe_for(&mut w, &mut o, 15_000);
        assert_split_converged(&w, seed);
        for n in SPLIT_NODES {
            assert_eq!(
                generation_on(&w, n, sid),
                Some(Generation(0)),
                "seed {seed}"
            );
        }
        assert_eq!(
            w.snapshot("h3").expect("alive").state.users[&sid].owner,
            origin_of(&w, "l1")
        );
        let b = w.client_take_lines(c.bob);
        assert!(
            b.iter()
                .any(|l| l.contains(":alice!") && l.contains(" JOIN ")),
            "seed {seed}: alice back for bob: {b:?}"
        );
        // The standby re-attaches on l2 with the token of generation 0.
        let again = hydra_conn(&mut w, "l2");
        send(
            &mut w,
            again,
            &format!("HYDRA ATTACH {} {}\r\nCAP END", c.session, c.token),
        );
        observe_for(&mut w, &mut o, 1_000);
        let lines = w.client_take_lines(again);
        assert_eq!(
            hydra_args(&lines, "STANDBY").map(|a| a[0].clone()),
            Some("0".to_string()),
            "seed {seed}: {lines:?}"
        );
        assert_safe(&w, &mut o, seed);
    }
}

/// Hub split cutting off the standby: [h3 l2] | [h1 h2 l1]. The primary's side keeps the session: alice keeps talking
/// through l1 without ever being suspended, generation 0; the standby's side removes it (its primary is outside) and
/// tells the standby `HYDRA DETACHED SPLIT`. Bob on h1 sees every line and no QUIT or JOIN; the heal converges with
/// alice still on l1.
#[test]
fn hub_split_cutting_off_the_standby_keeps_the_primary_talking() {
    for seed in seed_range_capped(4) {
        let (mut w, c, sid, mut o) = p75_setup(seed, "h1");
        w.partition(&[names(&["h3", "l2"]), names(&["h1", "h2", "l1"])]);
        let mut primary = Vec::new();
        for k in 0..16 {
            send(&mut w, c.primary, &format!("PRIVMSG #h :tick {k}"));
            observe_for(&mut w, &mut o, 500);
            primary.extend(w.client_take_lines(c.primary));
        }
        observe_for(&mut w, &mut o, 500);
        assert!(
            !primary.iter().any(|l| notified(l)),
            "seed {seed}: the primary was told {primary:?}"
        );
        let s = w.client_take_lines(c.standby);
        assert_eq!(
            hydra_args(&s, "DETACHED"),
            Some(vec!["SPLIT".to_string()]),
            "seed {seed}: {s:?}"
        );
        let bob = w.client_take_lines(c.bob);
        for k in 0..16 {
            assert!(
                bob.iter()
                    .any(|l| l.ends_with(&format!("PRIVMSG #h :tick {k}"))),
                "seed {seed}: tick {k} missing: {bob:?}"
            );
        }
        assert!(alice_quit_or_join(&bob).is_empty(), "seed {seed}");
        w.heal();
        observe_for(&mut w, &mut o, 15_000);
        assert_split_converged(&w, seed);
        let u = w.snapshot("h3").expect("alive").state.users[&sid].clone();
        assert_eq!(
            (u.owner, u.generation),
            (origin_of(&w, "l1"), Generation(0)),
            "seed {seed}"
        );
        assert!(alice_quit_or_join(&w.client_take_lines(c.bob)).is_empty());
        assert_safe(&w, &mut o, seed);
    }
}

/// The primary's server dies and stays down: the rest (all hub votes) promotes the standby on l2 within the takeover
/// budget, with no QUIT for bob; l1 comes back much later as a new incarnation and the heal converges on l2's session.
#[test]
fn killed_primary_server_without_restart_fails_over_within_the_budget() {
    for seed in seed_range_capped(4) {
        let (mut w, c, sid, mut o) = p75_setup(seed, "h1");
        w.kill("l1");
        let mut bob = Vec::new();
        let budget = takeover_budget_ms();
        let after = await_primary(&mut w, &mut o, c.standby, budget + 3_000, c.bob, &mut bob)
            .unwrap_or_else(|| panic!("seed {seed}: no promotion"));
        assert!(after <= budget, "seed {seed}: took {after} ms > {budget}");
        send(&mut w, c.standby, "PRIVMSG #h :after the crash");
        observe_for(&mut w, &mut o, 10_000);
        bob.extend(w.client_take_lines(c.bob));
        assert!(
            bob.iter()
                .any(|l| l.ends_with("PRIVMSG #h :after the crash")),
            "seed {seed}: {bob:?}"
        );
        w.restart("l1", split_config("l1"));
        observe_for(&mut w, &mut o, 15_000);
        bob.extend(w.client_take_lines(c.bob));
        assert!(
            alice_quit_or_join(&bob).is_empty(),
            "seed {seed}: bob saw {:?}",
            alice_quit_or_join(&bob)
        );
        assert_split_converged(&w, seed);
        assert_eq!(
            w.snapshot("l1").expect("alive").state.users[&sid].owner,
            origin_of(&w, "l2"),
            "seed {seed}"
        );
        assert_safe(&w, &mut o, seed);
    }
}

/// The primary's server crashes and restarts at once: its `ServerRestarted` promotes the standby (no `Partition`
/// needed), within the takeover budget and without a QUIT for bob.
#[test]
fn killed_primary_server_with_restart_promotes_through_server_restarted() {
    for seed in seed_range_capped(4) {
        let (mut w, c, sid, mut o) = p75_setup(seed, "h1");
        w.restart("l1", split_config("l1"));
        let mut bob = Vec::new();
        let budget = takeover_budget_ms();
        let after = await_primary(&mut w, &mut o, c.standby, budget + 3_000, c.bob, &mut bob)
            .unwrap_or_else(|| panic!("seed {seed}: no promotion"));
        assert!(after <= budget, "seed {seed}: took {after} ms > {budget}");
        observe_for(&mut w, &mut o, 10_000);
        bob.extend(w.client_take_lines(c.bob));
        assert!(alice_quit_or_join(&bob).is_empty(), "seed {seed}: {bob:?}");
        assert_split_converged(&w, seed);
        assert_eq!(generation_on(&w, "h1", sid), Some(Generation(1)));
        assert_safe(&w, &mut o, seed);
    }
}

/// Flapping links: both of l1's links go down for 200-600 ms and up again for 0.8-1.5 s, twenty times, well inside the
/// reachability timeout. Nothing promotes (generation 0 everywhere, the standby never hears `HYDRA PRIMARY`), alice's
/// lines (sent 400 ms after the links return) reach bob, who sees no QUIT or JOIN, and the oracle finds no overlap.
#[test]
fn flapping_links_never_promote_spuriously() {
    for seed in seed_range_capped(4) {
        let (mut w, c, sid, mut o) = p75_setup(seed, "h3");
        let mut rng = ChaCha8Rng::seed_from_u64(seed);
        let mut standby = Vec::new();
        for k in 0..20 {
            w.link_down("l1", "h1");
            w.link_down("l1", "h2");
            observe_for(&mut w, &mut o, rng.random_range(200..=600));
            w.link_up("l1", "h1");
            w.link_up("l1", "h2");
            observe_for(&mut w, &mut o, 400);
            send(&mut w, c.primary, &format!("PRIVMSG #h :flap {k}"));
            observe_for(&mut w, &mut o, rng.random_range(400..=1_100));
            standby.extend(w.client_take_lines(c.standby));
        }
        observe_for(&mut w, &mut o, 5_000);
        standby.extend(w.client_take_lines(c.standby));
        assert!(
            hydra_args(&standby, "PRIMARY").is_none(),
            "seed {seed}: spurious promotion"
        );
        for n in SPLIT_NODES {
            assert_eq!(
                generation_on(&w, n, sid),
                Some(Generation(0)),
                "seed {seed}: {n}"
            );
        }
        let bob = w.client_take_lines(c.bob);
        assert!(alice_quit_or_join(&bob).is_empty(), "seed {seed}: {bob:?}");
        assert!(
            bob.iter().any(|l| l.ends_with("PRIVMSG #h :flap 19")),
            "seed {seed}: {bob:?}"
        );
        assert_split_converged(&w, seed);
        assert_safe(&w, &mut o, seed);
    }
}

/// The `Partition`s created from `since` on (an index into `created_events`): (those whose side holds l1, the others).
fn partitions_since(w: &World, since: usize) -> (usize, usize) {
    let l1 = origin_of(w, "l1").server;
    let sides: Vec<bool> = w.created_events()[since..]
        .iter()
        .filter_map(|e| match &e.payload {
            Payload::Partition { side, .. } => Some(side.contains(&l1)),
            _ => None,
        })
        .collect();
    let with = sides.iter().filter(|&&s| s).count();
    (with, sides.len() - with)
}

/// After a cut of l1 that started at `since` (an index into `created_events`) and healed, observed for 15 s: alice's
/// session survived. With no `Partition` at all it never moved (l1, generation 0); otherwise it migrated as in a leaf
/// failure: the standby on l2 was told `HYDRA PRIMARY` and every node holds her owned by l2 at generation 1. Either
/// way bob saw no QUIT or JOIN of alice, every node holds exactly one alice, states converge and the oracle found no
/// overlap.
fn assert_cut_leaf_kept_or_migrated(
    w: &mut World,
    o: &mut SafetyOracle,
    c: &Clients,
    sid: SessionId,
    since: usize,
    seed: u64,
    what: &str,
) {
    let mut standby = Vec::new();
    let mut bob = Vec::new();
    for _ in 0..150 {
        observe_for(w, o, 100);
        standby.extend(w.client_take_lines(c.standby));
        bob.extend(w.client_take_lines(c.bob));
    }
    let migrated = partitions_since(w, since) != (0, 0);
    let (owner, generation) = if migrated {
        assert_eq!(
            hydra_args(&standby, "PRIMARY"),
            Some(vec!["1".to_string()]),
            "{what}: {standby:?}"
        );
        assert!(
            w.client_closed(c.standby).is_none(),
            "{what}: standby closed"
        );
        (origin_of(w, "l2"), Generation(1))
    } else {
        assert!(
            hydra_args(&standby, "PRIMARY").is_none(),
            "{what}: {standby:?}"
        );
        (origin_of(w, "l1"), Generation(0))
    };
    assert!(
        alice_quit_or_join(&bob).is_empty(),
        "{what}: bob saw {:?}",
        alice_quit_or_join(&bob)
    );
    for n in SPLIT_NODES {
        let st = w.snapshot(n).expect("alive").state;
        let alices: Vec<_> = st.users.values().filter(|u| u.nick == "alice").collect();
        assert_eq!(alices.len(), 1, "{what}: {n} holds {alices:?}");
        let u = &st.users[&sid];
        assert_eq!((u.owner, u.generation), (owner, generation), "{what}: {n}");
    }
    assert_split_converged(w, seed);
    assert_safe(w, o, seed);
}

/// A split-off server's tail (split-semantics.md), regression (campaign `flap_owner_*`): l1 (alice's primary) is cut
/// off and the links come back just before l1 and the rest each partition the other off, at the same instant. l1's
/// own `Partition` kills the primary (`ISOLATED`) and it quits on l1's branch. The relinked l1 sent that `Partition`
/// and the `QUIT` to l2 before the rest's `Partition` reached it; l2 applied the `QUIT` (l1's `Partition` is inert on
/// l2's branch), told its standby `HYDRA DETACHED SESSION_ENDED` and closed it, and when the rest's `Partition` arrived
/// and promoted alice to that standby, l2 quit her as an orphan: no node held alice after the heal (cut 3.9-4.2
/// s). Now l2 holds l1's events after l1's own `Partition` back until its branch decides: the rest's `Partition` makes
/// them foreign, and the standby is promoted as in any leaf failure. Cuts of 3.6-4.6 s cover no `Partition`, both
/// after the heal, and both during the cut.
#[test]
fn a_leaf_cut_that_heals_as_both_sides_partition_keeps_the_session() {
    for seed in seed_range_capped(8) {
        for cut in [3_600, 3_800, 4_000, 4_200, 4_400, 4_600] {
            let (mut w, c, sid, mut o) = p75_setup(seed, "h3");
            let since = w.created_events().len();
            w.partition(&[names(&["l1"]), names(&["h1", "h2", "h3", "l2"])]);
            observe_for(&mut w, &mut o, cut);
            w.heal();
            let what = format!("seed {seed} cut {cut}");
            assert_cut_leaf_kept_or_migrated(&mut w, &mut o, &c, sid, since, seed, &what);
        }
    }
}

/// The same with the rest never partitioning l1 off by reachability (campaign `flap_owner_*` on Docker, where the
/// rest's `Partition` came 7.7 s after l1's): the rest settles slower (`partition_settle_ms` 3 s), so l1 partitions
/// within a 4.8 s cut and the rest, healed before its 5 s, does not. The rest only sees l1 report another branch and,
/// to merge it, first partitions its never-partitioned group (split.rs "Offers"). Before, the rest applied l1's `QUIT`
/// at once (bob saw alice quit `Hydra primary isolated`) and that `Partition`'s cut kept it: nothing was promoted. Now
/// the `QUIT` is held back until that `Partition`, which promotes the standby.
#[test]
fn a_leaf_that_alone_partitions_the_rest_off_keeps_the_session() {
    for seed in seed_range_capped(4) {
        let mut w = split_world_nodes(
            seed,
            &split_links(),
            |_| {},
            |n, c| {
                if n != "l1" {
                    c.partition_settle_ms = 3_000;
                }
            },
        );
        let c = split_clients(&mut w, seed, "h3");
        let sid: SessionId = c.session.parse().expect("sid");
        let mut o = SafetyOracle::new();
        observe_for(&mut w, &mut o, 500);
        let since = w.created_events().len();
        w.partition(&[names(&["l1"]), names(&["h1", "h2", "h3", "l2"])]);
        observe_for(&mut w, &mut o, 4_800);
        assert_eq!(
            partitions_since(&w, since),
            (1, 0),
            "seed {seed}: only l1 partitioned during the cut"
        );
        w.heal();
        let what = format!("seed {seed}");
        assert_cut_leaf_kept_or_migrated(&mut w, &mut o, &c, sid, since, seed, &what);
        assert!(
            partitions_since(&w, since).1 >= 1,
            "seed {seed}: the rest partitioned l1 off"
        );
        assert!(
            w.node("h1")
                .expect("alive")
                .snapshot()
                .counters
                .split_tail_deferred
                > 0,
            "seed {seed}: l1's tail held back"
        );
    }
}

/// One-way drop, regression: l1 (alice's primary) hears everyone but nobody hears l1. The rest partitions l1
/// off and promotes the standby on l2 within the takeover budget. l1 still sees every acked server, which took as
/// "nobody can promote" and kept accepting alice's commands next to l2 (the oracle's overlap); now its lease lapses
/// (no echoes of its beacons) and its commands are held silently: nothing it is sent reaches anyone, and past the
/// isolation grace the primary is killed (`HYDRA DETACHED ISOLATED`).
#[test]
fn one_way_mute_primary_server_loses_the_lease_before_the_takeover() {
    for seed in seed_range_capped(4) {
        let (mut w, c, sid, mut o) = p75_setup(seed, "h1");
        w.drop_one_way("l1", "h1");
        w.drop_one_way("l1", "h2");
        let mut bob = Vec::new();
        let budget = takeover_budget_ms();
        let after = await_primary(&mut w, &mut o, c.standby, budget + 3_000, c.bob, &mut bob)
            .unwrap_or_else(|| panic!("seed {seed}: no promotion"));
        assert!(after <= budget, "seed {seed}: took {after} ms > {budget}");
        // The old primary still thinks it owns the session (it hears the others) but is held.
        assert!(
            w.node("l1")
                .is_some_and(|n| n.state().users[&sid].owner == n.origin()),
            "seed {seed}"
        );
        assert!(!w.node("l1").expect("alive").hydra_lease_valid(w.now()));
        send(&mut w, c.primary, "PRIVMSG #h :from the mute side");
        let killed = await_detached(&mut w, &mut o, c.primary, isolation_grace_ms() + 1_000);
        assert_eq!(
            killed.map(|(_, r)| r),
            Some("ISOLATED".to_string()),
            "seed {seed}"
        );
        send(&mut w, c.standby, "PRIVMSG #h :via l2");
        observe_for(&mut w, &mut o, 500);
        w.heal();
        observe_for(&mut w, &mut o, 15_000);
        bob.extend(w.client_take_lines(c.bob));
        assert!(alice_quit_or_join(&bob).is_empty(), "seed {seed}: {bob:?}");
        assert!(bob.iter().any(|l| l.ends_with("PRIVMSG #h :via l2")));
        assert!(
            !bob.iter().any(|l| l.contains("from the mute side")),
            "seed {seed}: a held command of the killed primary ran"
        );
        assert_split_converged(&w, seed);
        assert_eq!(generation_on(&w, "l1", sid), Some(Generation(1)));
        assert_safe(&w, &mut o, seed);
    }
}

/// One-way drop the other way: l1 hears nobody, everyone hears l1. l1's lease lapses (no echoes reach it) and its own
/// `Partition` (alone) keeps the session there, but its side holds no hub of the domain while the acked standby is
/// outside: the primary is killed at once (`HYDRA DETACHED ISOLATED`) and quits on l1's branch. The others still hear
/// l1 but see it report another branch: to merge it they first partition their never-partitioned group (split.rs
/// "Offers"), and that `Partition` (alice's whole domain kept) promotes the standby on l2. Alice carries on through l2
/// without a QUIT for bob; the oracle finds no overlap, and the heal converges on l2's session.
#[test]
fn one_way_deaf_primary_server_is_killed_there_and_the_rest_promotes() {
    for seed in seed_range_capped(4) {
        let (mut w, c, sid, mut o) = p75_setup(seed, "h1");
        w.drop_one_way("h1", "l1");
        w.drop_one_way("h2", "l1");
        let mut bob = Vec::new();
        let after = await_primary(&mut w, &mut o, c.standby, 15_000, c.bob, &mut bob)
            .unwrap_or_else(|| panic!("seed {seed}: no promotion"));
        let p = w.client_take_lines(c.primary);
        assert_eq!(
            hydra_args(&p, "DETACHED"),
            Some(vec!["ISOLATED".to_string()]),
            "seed {seed}: {p:?}"
        );
        assert_eq!(
            generation_on(&w, "l1", sid),
            None,
            "seed {seed}: quit on l1's branch"
        );
        assert!(
            after > takeover_budget_ms() - 1_500,
            "seed {seed}: {after} ms"
        );
        send(&mut w, c.standby, "PRIVMSG #h :via l2");
        observe_for(&mut w, &mut o, 500);
        w.heal();
        observe_for(&mut w, &mut o, 15_000);
        bob.extend(w.client_take_lines(c.bob));
        assert!(alice_quit_or_join(&bob).is_empty(), "seed {seed}: {bob:?}");
        assert!(bob.iter().any(|l| l.ends_with("PRIVMSG #h :via l2")));
        assert_split_converged(&w, seed);
        assert_eq!(generation_on(&w, "l1", sid), Some(Generation(1)));
        assert_safe(&w, &mut o, seed);
    }
}

/// The `Partition` leader's stale view (hydra.md open item 1), regression: l1 (alice's primary) goes mute for
/// 2.6 s, then h1, the lowest hub and so the leader, stops hearing h2 and h3 just as h2 hears l1 again. Still counting
/// h2 and h3 reachable (their last beacons are under a reachability timeout old), h1 partitions l1 off with all hub
/// votes; h2 and h3 apply it and promote the standby on l2, while they hear l1 and echo its beacons. Before those
/// echoes kept l1's lease alive and l1 and l2 both accepted alice's commands for seconds (unbounded while h2 and h3
/// heard l1). Now l1 counts only echoes from its own branch, so its lease runs out once h2 and h3 report the new one,
/// and l2 holds alice's commands behind a takeover fence (`Node::hydra_fence_until`) until the echoes h2 and h3 made
/// on l1's branch have expired: the held line runs then, with no notification in between.
#[test]
fn stale_partition_leader_view_is_fenced_off() {
    for seed in seed_range_capped(4) {
        let (mut w, c, sid, mut o) = p75_setup(seed, "h3");
        w.drop_one_way("l1", "h1");
        w.drop_one_way("l1", "h2");
        observe_for(&mut w, &mut o, 2_600);
        w.drop_one_way("h2", "h1");
        w.drop_one_way("h3", "h1");
        w.restore_one_way("l1", "h2");
        let mut bob = Vec::new();
        await_primary(&mut w, &mut o, c.standby, 8_000, c.bob, &mut bob)
            .unwrap_or_else(|| panic!("seed {seed}: no promotion"));
        assert!(
            w.node("l2")
                .expect("alive")
                .hydra_fence_until(sid, w.now())
                .is_some(),
            "seed {seed}: no fence"
        );
        send(&mut w, c.standby, "PRIVMSG #h :after the fence");
        observe_for(&mut w, &mut o, 300);
        assert!(
            !w.client_take_lines(c.standby).iter().any(|l| notified(l)),
            "seed {seed}: held silently"
        );
        let mut waited = 0;
        while w
            .node("l2")
            .expect("alive")
            .hydra_fence_until(sid, w.now())
            .is_some()
        {
            assert!(waited < 8_000, "seed {seed}: the fence never ended");
            observe_for(&mut w, &mut o, 100);
            waited += 100;
        }
        w.heal();
        observe_for(&mut w, &mut o, 15_000);
        bob.extend(w.client_take_lines(c.bob));
        assert!(
            bob.iter()
                .any(|l| l.ends_with("PRIVMSG #h :after the fence")),
            "seed {seed}: {bob:?}"
        );
        assert!(alice_quit_or_join(&bob).is_empty(), "seed {seed}: {bob:?}");
        assert_split_converged(&w, seed);
        assert_safe(&w, &mut o, seed);
    }
}

/// One-way drop on a single link: l1 -> h1 is lost, but h1 still hears l1 through h2 (beacons flood). Nothing is
/// partitioned, nothing promotes, alice's lease holds and her lines reach bob on h1.
#[test]
fn one_way_drop_on_one_link_is_relayed_and_changes_nothing() {
    for seed in seed_range_capped(4) {
        let (mut w, c, sid, mut o) = p75_setup(seed, "h1");
        w.drop_one_way("l1", "h1");
        let mut primary = Vec::new();
        for k in 0..10 {
            send(&mut w, c.primary, &format!("PRIVMSG #h :relayed {k}"));
            observe_for(&mut w, &mut o, 1_000);
            primary.extend(w.client_take_lines(c.primary));
        }
        assert!(
            !primary.iter().any(|l| notified(l)),
            "seed {seed}: {primary:?}"
        );
        let bob = w.client_take_lines(c.bob);
        assert!(
            bob.iter().any(|l| l.ends_with("PRIVMSG #h :relayed 9")),
            "seed {seed}: {bob:?}"
        );
        assert!(alice_quit_or_join(&bob).is_empty(), "seed {seed}");
        assert!(hydra_args(&w.client_take_lines(c.standby), "PRIMARY").is_none());
        w.heal();
        observe_for(&mut w, &mut o, 10_000);
        assert_split_converged(&w, seed);
        assert_eq!(generation_on(&w, "h1", sid), Some(Generation(0)));
        assert_safe(&w, &mut o, seed);
    }
}

/// The isolation grace used by the client layer: the reachability timeout plus the partition settle time.
fn isolation_grace_ms() -> u64 {
    let cfg = split_config("h1");
    cfg.reachability_timeout_ms + cfg.partition_settle_ms
}

/// Observes in 50 ms steps, for at most `max_ms`, until `conn` is told `HYDRA DETACHED <reason>`: the milliseconds
/// that took and the reason.
fn await_detached(
    w: &mut World,
    o: &mut SafetyOracle,
    conn: ConnId,
    max_ms: u64,
) -> Option<(u64, String)> {
    let mut elapsed = 0;
    while elapsed < max_ms {
        observe_for(w, o, 50);
        elapsed += 50;
        if let Some(args) = hydra_args(&w.client_take_lines(conn), "DETACHED") {
            return Some((elapsed, args[0].clone()));
        }
    }
    None
}

/// The domain the state of `node` holds for `sid`.
fn domain_on(w: &World, node: &str, sid: SessionId) -> BTreeSet<ServerId> {
    w.snapshot(node).expect("alive").state.users[&sid]
        .hydra
        .as_ref()
        .expect("hydra")
        .domain
        .clone()
}

/// h1 = 1, h2 = 2, h3 = 3.
fn hubs(ids: &[u32]) -> BTreeSet<ServerId> {
    ids.iter().copied().map(ServerId).collect()
}

/// Owner-uplink domain: alice's domain is l1's declared uplinks {h1 h2}. A hub split [h3] | [h1 h2 l1 l2] keeps the
/// session on the big side, never held (0 ms gap on l1); then l1 is cut off inside that side, [l1] | [h1 h2 l2]. The
/// side still holds alice's whole domain, so it promotes the standby on l2 within the takeover budget, with no QUIT for
/// bob; the new version's domain is l2's declared uplinks {h2 h3}, and l2 leases through h2 (h3 is away). The cut-off
/// primary is killed (`HYDRA DETACHED ISOLATED`). The heal converges on l2's session.
#[test]
fn h3_split_off_then_leaf_failure_migrates_to_the_standbys_uplinks() {
    for seed in seed_range_capped(4) {
        let (mut w, c, sid, mut o) = p75_setup(seed, "h2");
        assert_eq!(domain_on(&w, "h1", sid), hubs(&[1, 2]), "l1's uplinks");
        w.partition(&[names(&["h3"]), names(&["h1", "h2", "l1", "l2"])]);
        let gap = longest_gap(&mut w, &mut o, "l1", sid, 6_000);
        assert_eq!(gap, 0, "seed {seed}: l1 stopped accepting for {gap} ms");
        w.client_take_lines(c.bob);
        w.partition(&[names(&["h3"]), names(&["l1"]), names(&["h1", "h2", "l2"])]);
        let budget = takeover_budget_ms();
        let mut bob = Vec::new();
        let after = await_primary(&mut w, &mut o, c.standby, budget + 3_000, c.bob, &mut bob)
            .unwrap_or_else(|| panic!("seed {seed}: no promotion"));
        assert!(after <= budget, "seed {seed}: took {after} ms > {budget}");
        assert_eq!(generation_on(&w, "h2", sid), Some(Generation(1)));
        assert_eq!(domain_on(&w, "h2", sid), hubs(&[2, 3]), "l2's uplinks");
        let p = w.client_take_lines(c.primary);
        assert_eq!(
            hydra_args(&p, "DETACHED"),
            Some(vec!["ISOLATED".to_string()]),
            "seed {seed}: {p:?}"
        );
        observe_for(&mut w, &mut o, 2_000);
        send(&mut w, c.standby, "PRIVMSG #h :via l2");
        observe_for(&mut w, &mut o, 1_000);
        bob.extend(w.client_take_lines(c.bob));
        assert!(alice_quit_or_join(&bob).is_empty(), "seed {seed}: {bob:?}");
        assert!(
            bob.iter().any(|l| l.ends_with("PRIVMSG #h :via l2")),
            "seed {seed}: {bob:?}"
        );
        w.heal();
        observe_for(&mut w, &mut o, 20_000);
        assert_split_converged(&w, seed);
        assert_eq!(generation_on(&w, "h3", sid), Some(Generation(1)));
        assert_safe(&w, &mut o, seed);
    }
}

/// Owner-uplink domain: a hub split [h1] | [h2 h3 l1 l2] cuts off h1, one of l1's uplinks; alice keeps talking (l1
/// leases through h2, 0 ms gap). Then l1 is cut off, [h1] | [l1] | [h2 h3 l2]: the side lacks h1, so nothing
/// migrates; it removes alice as a split user (bob sees the split `QUIT`, the standby `HYDRA DETACHED SPLIT`). l1's own
/// side holds no hub of the domain while the acked standby is outside: the primary is killed (`HYDRA DETACHED
/// ISOLATED`) and quits there. Nothing promotes at any point; the heal converges.
#[test]
fn h1_split_off_then_leaf_failure_does_not_migrate_until_the_heal() {
    for seed in seed_range_capped(4) {
        let (mut w, c, sid, mut o) = p75_setup(seed, "h2");
        w.partition(&[names(&["h1"]), names(&["h2", "h3", "l1", "l2"])]);
        let gap = longest_gap(&mut w, &mut o, "l1", sid, 6_000);
        assert_eq!(gap, 0, "seed {seed}: l1 stopped accepting for {gap} ms");
        assert!(
            !w.client_take_lines(c.primary).iter().any(|l| notified(l)),
            "seed {seed}"
        );
        w.client_take_lines(c.bob);
        w.partition(&[names(&["h1"]), names(&["l1"]), names(&["h2", "h3", "l2"])]);
        let mut bob = Vec::new();
        let promoted = await_primary(
            &mut w,
            &mut o,
            c.standby,
            takeover_budget_ms() + 3_000,
            c.bob,
            &mut bob,
        );
        assert_eq!(promoted, None, "seed {seed}: promoted");
        assert_eq!(generation_on(&w, "h2", sid), None, "seed {seed}");
        assert!(
            bob.iter()
                .any(|l| l.contains(":alice!") && l.contains(" QUIT ")),
            "seed {seed}: {bob:?}"
        );
        assert!(w.client_closed(c.standby).is_some(), "seed {seed}: SPLIT");
        let p = w.client_take_lines(c.primary);
        assert_eq!(
            hydra_args(&p, "DETACHED"),
            Some(vec!["ISOLATED".to_string()]),
            "seed {seed}: {p:?}"
        );
        w.heal();
        observe_for(&mut w, &mut o, 20_000);
        assert_split_converged(&w, seed);
        assert_eq!(generation_on(&w, "h1", sid), None, "seed {seed}");
        assert_safe(&w, &mut o, seed);
    }
}

/// Owner-uplink domain: h3 dies (the rest partitions it off; alice, never held, keeps talking). h3 is not one of l1's
/// uplinks, so a leaf failure of l1 then migrates within the takeover budget, without a QUIT for bob; the new domain
/// is l2's uplinks {h2 h3} and l2 leases through h2. h3 comes back and the heal converges on l2's session.
#[test]
fn dead_hub_outside_the_domain_then_leaf_failure_migrates() {
    for seed in seed_range_capped(4) {
        let (mut w, c, sid, mut o) = p75_setup(seed, "h1");
        w.kill("h3");
        let gap = longest_gap(&mut w, &mut o, "l1", sid, 8_000);
        assert_eq!(gap, 0, "seed {seed}: l1 stopped accepting for {gap} ms");
        assert!(
            !side_on(&w, "h1").contains(&ServerId(3)),
            "seed {seed}: h3 partitioned off"
        );
        w.client_take_lines(c.bob);
        w.partition(&[names(&["l1"]), names(&["h1", "h2", "l2"]), names(&["h3"])]);
        let budget = takeover_budget_ms();
        let mut bob = Vec::new();
        let after = await_primary(&mut w, &mut o, c.standby, budget + 3_000, c.bob, &mut bob)
            .unwrap_or_else(|| panic!("seed {seed}: no promotion"));
        assert!(after <= budget, "seed {seed}: took {after} ms > {budget}");
        assert_eq!(domain_on(&w, "h1", sid), hubs(&[2, 3]));
        observe_for(&mut w, &mut o, 2_000);
        send(&mut w, c.standby, "PRIVMSG #h :via l2");
        observe_for(&mut w, &mut o, 1_000);
        bob.extend(w.client_take_lines(c.bob));
        assert!(alice_quit_or_join(&bob).is_empty(), "seed {seed}: {bob:?}");
        assert!(bob.iter().any(|l| l.ends_with("PRIVMSG #h :via l2")));
        w.restart("h3", split_config("h3"));
        w.heal();
        observe_for(&mut w, &mut o, 20_000);
        assert_split_converged(&w, seed);
        assert_eq!(generation_on(&w, "h3", sid), Some(Generation(1)));
        assert_safe(&w, &mut o, seed);
    }
}

/// Owner-uplink domain: h1, one of l1's uplinks, dies. A leaf failure of l1 then does not migrate (the side lacks h1):
/// alice leaves there as a split user, and the isolated primary is killed. h1 comes back, the heal converges.
#[test]
fn dead_domain_hub_then_leaf_failure_does_not_migrate() {
    for seed in seed_range_capped(4) {
        let (mut w, c, sid, mut o) = p75_setup(seed, "h3");
        w.kill("h1");
        let gap = longest_gap(&mut w, &mut o, "l1", sid, 8_000);
        assert_eq!(gap, 0, "seed {seed}: l1 leases through h2");
        assert!(
            !side_on(&w, "h2").contains(&ServerId(1)),
            "seed {seed}: h1 partitioned off"
        );
        w.partition(&[names(&["l1"]), names(&["h2", "h3", "l2"]), names(&["h1"])]);
        let mut bob = Vec::new();
        let promoted = await_primary(
            &mut w,
            &mut o,
            c.standby,
            takeover_budget_ms() + 3_000,
            c.bob,
            &mut bob,
        );
        assert_eq!(promoted, None, "seed {seed}: promoted");
        assert_eq!(generation_on(&w, "h2", sid), None, "seed {seed}");
        let p = w.client_take_lines(c.primary);
        assert_eq!(
            hydra_args(&p, "DETACHED"),
            Some(vec!["ISOLATED".to_string()]),
            "seed {seed}: {p:?}"
        );
        w.restart("h1", split_config("h1"));
        w.heal();
        observe_for(&mut w, &mut o, 20_000);
        assert_split_converged(&w, seed);
        assert_safe(&w, &mut o, seed);
    }
}

/// A dead domain hub, then the owner leaf dies 8 s later (campaign `kill_hub_then_owner_8s_*`): h1 dies and is
/// partitioned off, l1 dies and the hubs' side removes alice as a split user (no migration: h1 of her domain {h1 h2} is
/// gone), the standby on l2 is told `HYDRA DETACHED SPLIT` and closed. Then h1 and l1 restart. The restarted l1's log
/// ends before the `Partition` without it (inert for l1, which is not in its side), so it comes back on the stale
/// branch {h2 h3 l1 l2}, which still holds alice, and the hubs' `ServerRestarted(l1)` promotes her there to the
/// standby attachment on l2. Before the fix the heal merged that branch's state as it was, bringing alice back (owned by
/// l2 at generation 1): bob saw her `JOIN` and, once l2 ended the session it had no connection for, `QUIT` again
///. Now l1 partitions the servers another branch holds off its stale
/// branch before it offers its state: nobody holds alice after the
/// recovery and bob's only sight of her is the split `QUIT`.
#[test]
fn a_stale_branch_does_not_bring_a_split_session_back_at_the_heal() {
    for seed in seed_range_capped(4) {
        let (mut w, c, sid, mut o) = p75_setup(seed, "h3");
        w.kill("h1");
        observe_for(&mut w, &mut o, 8_000);
        assert!(
            !side_on(&w, "h2").contains(&ServerId(1)),
            "seed {seed}: h1 partitioned off"
        );
        w.client_take_lines(c.bob);
        w.kill("l1");
        observe_for(&mut w, &mut o, 10_000);
        assert_eq!(generation_on(&w, "h2", sid), None, "seed {seed}: removed");
        let s = w.client_take_lines(c.standby);
        assert_eq!(
            hydra_args(&s, "DETACHED"),
            Some(vec!["SPLIT".to_string()]),
            "seed {seed}: {s:?}"
        );
        w.restart("h1", split_config("h1"));
        w.restart("l1", split_config("l1"));
        observe_for(&mut w, &mut o, 30_000);
        assert_split_converged(&w, seed);
        for n in SPLIT_NODES {
            let st = w.snapshot(n).expect("alive").state;
            assert!(
                !st.users.contains_key(&sid),
                "seed {seed}: {n} holds a ghost alice: {:?}",
                st.users.get(&sid).map(|u| (u.owner, u.generation))
            );
        }
        let bob = w.client_take_lines(c.bob);
        let seen = alice_quit_or_join(&bob);
        assert!(
            seen.len() == 1 && seen[0].contains(" QUIT "),
            "seed {seed}: want only alice's split QUIT, bob saw {seen:?}"
        );
        assert_safe(&w, &mut o, seed);
    }
}

/// A dead uplink removed from the network config: h1 (one of l1's uplinks, alice's domain {h1 h2}) dies and is
/// partitioned off; the operators sign a config without it. The branch {h2 h3 l1 l2} is then whole under the new
/// config, so alice's domain drops h1 ({h2}) and a leaf failure of l1 migrates to the standby on l2 within the
/// takeover budget, without a QUIT for bob.
#[test]
fn dead_hub_removed_from_the_config_lets_a_leaf_failure_migrate() {
    for seed in seed_range_capped(4) {
        let (mut w, c, sid, mut o) = p75_setup(seed, "h3");
        w.kill("h1");
        observe_for(&mut w, &mut o, 8_000);
        assert!(
            !side_on(&w, "h2").contains(&ServerId(1)),
            "seed {seed}: h1 partitioned off"
        );
        let mut network = split_config("h2").network;
        network.members.retain(|m| m.name != "h1");
        network.links.retain(|l| l.a != "h1" && l.b != "h1");
        let net = network.to_net_config(2, netconfig::public_key(&SECRET));
        w.input(
            "h2",
            Input::ProposeNetworkConfig {
                request: RequestId((1 << 40) + 1),
                signature: net.sign(&SECRET),
                config: net,
                expect_head: None,
            },
        )
        .expect("h2 exists");
        observe_for(&mut w, &mut o, 2_000);
        for n in ["h2", "h3", "l1", "l2"] {
            let st = w.snapshot(n).expect("alive").state;
            assert_eq!(st.network.as_ref().map(|c| c.version), Some(2), "{n}");
            assert_eq!(
                st.users[&sid].hydra.as_ref().expect("hydra").domain,
                BTreeSet::from([ServerId(2)]),
                "seed {seed}: {n}"
            );
        }
        w.client_take_lines(c.bob);
        w.partition(&[names(&["l1"]), names(&["h2", "h3", "l2"]), names(&["h1"])]);
        let budget = takeover_budget_ms();
        let mut bob = Vec::new();
        let after = await_primary(&mut w, &mut o, c.standby, budget + 3_000, c.bob, &mut bob)
            .unwrap_or_else(|| panic!("seed {seed}: no promotion"));
        assert!(after <= budget, "seed {seed}: took {after} ms > {budget}");
        assert_eq!(generation_on(&w, "h2", sid), Some(Generation(1)));
        send(&mut w, c.standby, "PRIVMSG #h :via l2");
        observe_for(&mut w, &mut o, 1_000);
        bob.extend(w.client_take_lines(c.bob));
        assert!(alice_quit_or_join(&bob).is_empty(), "seed {seed}: {bob:?}");
        assert!(bob.iter().any(|l| l.ends_with("PRIVMSG #h :via l2")));
        assert_safe(&w, &mut o, seed);
    }
}

/// Proposes, on `by`, the split network config without the members `gone` as version `version`.
fn propose_without(w: &mut World, by: &str, gone: &[&str], version: u64) {
    let mut network = split_config(by).network;
    network.members.retain(|m| !gone.contains(&m.name.as_str()));
    network
        .links
        .retain(|l| !gone.contains(&l.a.as_str()) && !gone.contains(&l.b.as_str()));
    let net = network.to_net_config(version, netconfig::public_key(&SECRET));
    w.input(
        by,
        Input::ProposeNetworkConfig {
            request: RequestId((1 << 40) + version),
            signature: net.sign(&SECRET),
            config: net,
            expect_head: None,
        },
    )
    .expect("proposer exists");
}

/// The nodes `nodes` hold one state, none halted.
fn assert_converged_on(w: &World, seed: u64, nodes: &[&str]) {
    let first = w.snapshot(nodes[0]).expect("alive").state_hash;
    for n in nodes {
        let snap = w.snapshot(n).expect("alive");
        assert_eq!(snap.state_hash, first, "seed {seed}: {n} diverged");
        assert!(snap.halted.is_none(), "seed {seed}: {n}");
    }
}

/// A dead owner voted out (hydra.md "A dead owner voted out"): l1 dies and a signed config
/// removing it applies on the rest before the `Partition` without l1 (proposed at once, well inside the reachability
/// timeout). The config promotes alice to her acked standby on l2 instead of removing her: the standby is told `HYDRA
/// PRIMARY`, bob sees no QUIT or JOIN, alice keeps talking through l2, and the remaining nodes converge on her
/// generation-1 record owned by l2 with the domain re-derived from l2's uplinks ({h2 h3}). The safety oracle watches.
#[test]
fn a_dead_owner_voted_out_before_its_partition_is_promoted() {
    for seed in seed_range_capped(4) {
        let (mut w, c, sid, mut o) = p75_setup(seed, "h1");
        w.kill("l1");
        observe_for(&mut w, &mut o, 100);
        propose_without(&mut w, "h2", &["l1"], 2);
        let mut bob = Vec::new();
        let after = await_primary(&mut w, &mut o, c.standby, 3_000, c.bob, &mut bob)
            .unwrap_or_else(|| panic!("seed {seed}: no promotion"));
        let st = w.snapshot("h2").expect("alive").state;
        assert_eq!(st.network.as_ref().map(|n| n.version), Some(2));
        assert!(
            st.side.is_none(),
            "seed {seed}: promoted by the config before any Partition without l1 ({after} ms)"
        );
        let u = &st.users[&sid];
        assert_eq!(
            (u.owner, u.generation),
            (origin_of(&w, "l2"), Generation(1))
        );
        assert_eq!(
            u.hydra.as_ref().expect("hydra").domain,
            BTreeSet::from([ServerId(2), ServerId(3)])
        );
        send(&mut w, c.standby, "PRIVMSG #h :voted out, still here");
        observe_for(&mut w, &mut o, 10_000);
        bob.extend(w.client_take_lines(c.bob));
        assert!(alice_quit_or_join(&bob).is_empty(), "seed {seed}: {bob:?}");
        assert!(
            bob.iter()
                .any(|l| l.ends_with("PRIVMSG #h :voted out, still here")),
            "seed {seed}: {bob:?}"
        );
        assert_converged_on(&w, seed, &["h1", "h2", "h3", "l2"]);
        assert_eq!(
            generation_on(&w, "h3", sid),
            Some(Generation(1)),
            "seed {seed}"
        );
        assert_safe(&w, &mut o, seed);
    }
}

/// A live owner voted out: the same config with l1 still running. The rest promotes alice to l2 as above; l1 applies
/// the config (or is cut off by the hubs closing its links), halts as removed from the network, and at no instant do
/// l1 and l2 both accept alice's commands (the safety oracle).
#[test]
fn a_live_owner_voted_out_is_promoted_away_safely() {
    for seed in seed_range_capped(4) {
        let (mut w, c, sid, mut o) = p75_setup(seed, "h1");
        propose_without(&mut w, "h2", &["l1"], 2);
        let mut bob = Vec::new();
        await_primary(&mut w, &mut o, c.standby, 3_000, c.bob, &mut bob)
            .unwrap_or_else(|| panic!("seed {seed}: no promotion"));
        send(&mut w, c.primary, "PRIVMSG #h :from the removed leaf");
        send(&mut w, c.standby, "PRIVMSG #h :from l2");
        observe_for(&mut w, &mut o, 10_000);
        bob.extend(w.client_take_lines(c.bob));
        assert!(
            !bob.iter()
                .any(|l| l.ends_with("PRIVMSG #h :from the removed leaf")),
            "seed {seed}: {bob:?}"
        );
        assert!(
            bob.iter().any(|l| l.ends_with("PRIVMSG #h :from l2")),
            "seed {seed}: {bob:?}"
        );
        assert_converged_on(&w, seed, &["h1", "h2", "h3", "l2"]);
        assert_eq!(generation_on(&w, "h1", sid), Some(Generation(1)));
        assert_safe(&w, &mut o, seed);
    }
}

// ---- Owner-uplink domain: handoffs, later splits, config changes, the isolation grace ----

/// After a migration the session's domain is the new owner's uplinks: a later hub split that keeps one of them on the
/// new owner's side costs nothing. l1 fails ([l1] | rest), the session moves to l2 (domain {h2 h3}); then
/// [l1] | [h3 l2] | [h1 h2]: l2 keeps leasing through h3, the longest stretch in which l2 would not accept is 0 ms.
#[test]
fn a_later_hub_split_after_a_migration_is_a_0_ms_blip() {
    for seed in seed_range_capped(4) {
        let (mut w, c, sid, mut o) = p75_setup(seed, "h3");
        w.partition(&[names(&["l1"]), names(&["h1", "h2", "h3", "l2"])]);
        let mut bob = Vec::new();
        await_primary(
            &mut w,
            &mut o,
            c.standby,
            takeover_budget_ms() + 3_000,
            c.bob,
            &mut bob,
        )
        .unwrap_or_else(|| panic!("seed {seed}: no promotion"));
        assert_eq!(domain_on(&w, "h2", sid), hubs(&[2, 3]));
        observe_for(&mut w, &mut o, 3_000);
        assert!(
            accepting(w.node("l2").expect("alive"), w.now()).contains_key(&sid),
            "seed {seed}: l2 accepts after the takeover"
        );
        w.partition(&[names(&["l1"]), names(&["h3", "l2"]), names(&["h1", "h2"])]);
        let gap = longest_gap(&mut w, &mut o, "l2", sid, 8_000);
        eprintln!("seed {seed}: longest acceptance gap on l2 across the later hub split: {gap} ms");
        assert_eq!(gap, 0, "seed {seed}: l2 stopped accepting for {gap} ms");
        w.heal();
        observe_for(&mut w, &mut o, 20_000);
        assert_split_converged(&w, seed);
        assert_safe(&w, &mut o, seed);
    }
}

/// A voluntary handoff during a hub split that cut off one of the domain's hubs ([h1] | [h2 h3 l1 l2]): the domain
/// {h1 h2} is not on the side, so the new version inherits it (no domain change, no fence): l2 accepts at once and
/// leases through h2. The heal converges on l2's session with the domain still {h1 h2}.
#[test]
fn a_handoff_during_a_hub_split_inherits_the_domain_without_a_fence() {
    for seed in seed_range_capped(4) {
        let (mut w, c, sid, mut o) = p75_setup(seed, "h2");
        w.partition(&[names(&["h1"]), names(&["h2", "h3", "l1", "l2"])]);
        observe_for(&mut w, &mut o, 6_000);
        send(&mut w, c.primary, "HYDRA HANDOFF");
        let mut bob = Vec::new();
        await_primary(&mut w, &mut o, c.standby, 2_000, c.bob, &mut bob)
            .unwrap_or_else(|| panic!("seed {seed}: no handoff"));
        assert_eq!(generation_on(&w, "h2", sid), Some(Generation(1)));
        assert_eq!(domain_on(&w, "h2", sid), hubs(&[1, 2]), "inherited");
        assert!(
            w.node("l2")
                .expect("alive")
                .hydra_fence_until(sid, w.now())
                .is_none(),
            "seed {seed}: no domain fence"
        );
        let gap = longest_gap(&mut w, &mut o, "l2", sid, 2_000);
        assert_eq!(gap, 0, "seed {seed}: l2 waited {gap} ms");
        send(&mut w, c.standby, "PRIVMSG #h :after the handoff");
        observe_for(&mut w, &mut o, 500);
        bob.extend(w.client_take_lines(c.bob));
        assert!(
            bob.iter()
                .any(|l| l.ends_with("PRIVMSG #h :after the handoff")),
            "seed {seed}: {bob:?}"
        );
        w.heal();
        observe_for(&mut w, &mut o, 20_000);
        assert_split_converged(&w, seed);
        assert_eq!(domain_on(&w, "h1", sid), hubs(&[1, 2]));
        assert_safe(&w, &mut o, seed);
    }
}

/// A voluntary handoff in the whole network re-derives the domain from the new owner's uplinks ({h1 h2} -> {h2 h3}).
/// The domain fence waits until every hub of the previous domain has echoed a beacon l2 sent after the promotion
/// from l2's branch: about one beacon round (a branch report alone is not enough, see the and
/// 1609), so l2 holds alice's commands silently for well under a second.
#[test]
fn a_handoff_in_the_whole_network_rederives_the_domain_with_a_short_fence() {
    for seed in seed_range_capped(4) {
        let (mut w, c, sid, mut o) = p75_setup(seed, "h1");
        send(&mut w, c.primary, "HYDRA HANDOFF");
        let mut bob = Vec::new();
        await_primary(&mut w, &mut o, c.standby, 2_000, c.bob, &mut bob)
            .unwrap_or_else(|| panic!("seed {seed}: no handoff"));
        assert_eq!(domain_on(&w, "h1", sid), hubs(&[2, 3]), "re-derived");
        let mut fenced = 0;
        while !accepting(w.node("l2").expect("alive"), w.now()).contains_key(&sid) {
            assert!(fenced < 3_000, "seed {seed}: the domain fence never ended");
            observe_for(&mut w, &mut o, 10);
            fenced += 10;
        }
        eprintln!("seed {seed}: domain fence after a whole-network handoff: {fenced} ms");
        assert!(fenced <= 1_500, "seed {seed}: fenced {fenced} ms");
        let gap = longest_gap(&mut w, &mut o, "l2", sid, 2_000);
        assert_eq!(gap, 0, "seed {seed}: l2 waited {gap} ms");
        let p = w.client_take_lines(c.primary);
        assert!(hydra_args(&p, "STANDBY").is_some(), "seed {seed}: {p:?}");
        assert_safe(&w, &mut o, seed);
    }
}

/// Re-linking during a split: with h1 split off, the operators sign a config that links l1 to h3 too. Links added to
/// the config never join an existing domain (alice's stays {h1 h2}, on every node, also after the heal makes the
/// network whole), and the standby's declared uplinks are unchanged.
#[test]
fn relinking_during_a_split_leaves_the_domain_alone() {
    for seed in seed_range_capped(4) {
        let (mut w, _c, sid, mut o) = p75_setup(seed, "h2");
        w.partition(&[names(&["h1"]), names(&["h2", "h3", "l1", "l2"])]);
        observe_for(&mut w, &mut o, 6_000);
        let mut network = split_config("h2").network;
        network.links.push(ircu3_node::config::LinkSpec {
            a: "h3".into(),
            b: "l1".into(),
        });
        let net = network.to_net_config(2, netconfig::public_key(&SECRET));
        w.input(
            "h2",
            Input::ProposeNetworkConfig {
                request: RequestId((1 << 40) + 2),
                signature: net.sign(&SECRET),
                config: net,
                expect_head: None,
            },
        )
        .expect("h2 exists");
        observe_for(&mut w, &mut o, 2_000);
        for n in ["h2", "h3", "l1", "l2"] {
            let st = w.snapshot(n).expect("alive").state;
            assert_eq!(st.network.as_ref().map(|c| c.version), Some(2), "{n}");
            let h = st.users[&sid].hydra.clone().expect("hydra");
            assert_eq!(h.domain, hubs(&[1, 2]), "seed {seed}: {n}");
            assert!(
                h.standbys.values().all(|s| s.uplinks == hubs(&[2, 3])),
                "seed {seed}: {n}: {h:?}"
            );
        }
        w.heal();
        observe_for(&mut w, &mut o, 20_000);
        assert_split_converged(&w, seed);
        assert_eq!(domain_on(&w, "h1", sid), hubs(&[1, 2]));
        assert_safe(&w, &mut o, seed);
    }
}

/// No acked standby, no lease: a Hydra session whose standby never attached keeps running
/// on its cut-off leaf (carol there hears every line), and its primary is never held or killed.
#[test]
fn a_primary_without_an_acked_standby_keeps_running_when_cut_off() {
    for seed in seed_range_capped(4) {
        let mut w = split_world(seed);
        let mut o = SafetyOracle::new();
        let primary = hydra_conn(&mut w, "l1");
        send(
            &mut w,
            primary,
            "NICK alice\r\nUSER alice 0 * :Alice\r\nCAP END",
        );
        let carol = w.client_open("l1");
        send(&mut w, carol, "NICK carol\r\nUSER carol 0 * :Carol");
        observe_for(&mut w, &mut o, 300);
        send(&mut w, primary, "JOIN #h");
        send(&mut w, carol, "JOIN #h");
        observe_for(&mut w, &mut o, 500);
        let lines = w.client_take_lines(primary);
        assert!(
            hydra_args(&lines, "SESSION").is_some(),
            "seed {seed}: {lines:?}"
        );
        w.client_take_lines(carol);
        w.partition(&[names(&["l1"]), names(&["h1", "h2", "h3", "l2"])]);
        let mut said = Vec::new();
        for k in 0..20 {
            send(&mut w, primary, &format!("PRIVMSG #h :alone {k}"));
            observe_for(&mut w, &mut o, 500);
            said.extend(w.client_take_lines(primary));
        }
        assert!(!said.iter().any(|l| notified(l)), "seed {seed}: {said:?}");
        assert!(w.client_closed(primary).is_none(), "seed {seed}");
        let heard = w.client_take_lines(carol);
        assert!(
            heard.iter().any(|l| l.ends_with("PRIVMSG #h :alone 19")),
            "seed {seed}: {heard:?}"
        );
        w.heal();
        observe_for(&mut w, &mut o, 15_000);
        assert_split_converged(&w, seed);
        assert_safe(&w, &mut o, seed);
    }
}

/// A brief lease blip shorter than the isolation grace: l1 goes mute for 3.4 s (its lease lapses, but no `Partition`
/// drops it: that needs the reachability timeout plus the settle time). A line alice sends meanwhile is held silently
/// and delivered once the lease is back; the primary is never killed and nothing promotes.
#[test]
fn a_brief_lease_blip_kills_nothing_and_delivers_the_held_line() {
    for seed in seed_range_capped(4) {
        let (mut w, c, sid, mut o) = p75_setup(seed, "h1");
        w.drop_one_way("l1", "h1");
        w.drop_one_way("l1", "h2");
        let mut waited = 0;
        while w
            .node("l1")
            .expect("alive")
            .hydra_session_lease_valid(sid, w.now())
        {
            assert!(waited < 3_300, "seed {seed}: the lease never lapsed");
            observe_for(&mut w, &mut o, 20);
            waited += 20;
        }
        send(&mut w, c.primary, "PRIVMSG #h :during the blip");
        observe_for(&mut w, &mut o, 3_400 - waited.min(3_300));
        w.restore_one_way("l1", "h1");
        w.restore_one_way("l1", "h2");
        observe_for(&mut w, &mut o, 6_000);
        let p = w.client_take_lines(c.primary);
        assert!(!p.iter().any(|l| notified(l)), "seed {seed}: {p:?}");
        assert!(w.client_closed(c.primary).is_none(), "seed {seed}");
        let b = w.client_take_lines(c.bob);
        assert!(
            b.iter().any(|l| l.ends_with("PRIVMSG #h :during the blip")),
            "seed {seed}: {b:?}"
        );
        assert!(alice_quit_or_join(&b).is_empty(), "seed {seed}: {b:?}");
        for n in SPLIT_NODES {
            assert_eq!(
                generation_on(&w, n, sid),
                Some(Generation(0)),
                "seed {seed}: {n}"
            );
        }
        assert_safe(&w, &mut o, seed);
    }
}

// ---- A killed or restarted owner with an idle and an extra member configured (dev-network shape) ----

/// The split topology plus two configured leaves: `tap` (linked to h1), idle (stopped after rules activation, as
/// `just irc-up` leaves its tap), and `ext` (linked to h3), running but uninvolved.
const EXTRA_NODES: [&str; 7] = ["h1", "h2", "h3", "l1", "l2", "ext", "tap"];

fn extra_links() -> Vec<(String, String)> {
    let mut links = split_links();
    links.push(("h3".to_string(), "ext".to_string()));
    links.push(("h1".to_string(), "tap".to_string()));
    links
}

fn extra_config(name: &str) -> NodeConfig {
    let members: Vec<(String, ServerId)> = EXTRA_NODES
        .iter()
        .zip(1u32..)
        .map(|(n, i)| (n.to_string(), ServerId(i)))
        .collect();
    let mut network = network_config(&members, &extra_links());
    for m in &mut network.members {
        if !m.name.starts_with('h') {
            m.role = Role::Leaf;
        }
    }
    let id = members
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, id)| *id)
        .expect("a member");
    let mut c = NodeConfig::with_defaults(name, id, network);
    c.admin_key = Some(netconfig::public_key(&SECRET));
    // These tests check IRCu's outcome of a split: the Netsplit right after the Partition, not after the stage 2
    // timer (`lag.rs` and `soft_split.rs` cover the timer).
    c.netsplit_delay_ms = Some(0);
    c
}

/// [`p75_setup`] over the extra-member topology, the tap stopped and partitioned off before alice connects.
fn extra_setup(seed: u64) -> (World, Clients, SessionId, SafetyOracle) {
    let specs = EXTRA_NODES
        .iter()
        .map(|n| SimNodeSpec {
            name: n.to_string(),
            config: extra_config(n),
        })
        .collect();
    let mut w = World::new(seed, specs, extra_links());
    w.run_for_ms(BOOT_MS + 4_000);
    let net = extra_config("h1")
        .network
        .to_net_config(1, netconfig::public_key(&SECRET));
    w.input(
        "h1",
        Input::ProposeNetworkConfig {
            request: PROPOSAL,
            signature: net.sign(&SECRET),
            config: net,
            expect_head: None,
        },
    )
    .expect("h1 exists");
    w.run_for_ms(1_000);
    for n in EXTRA_NODES {
        let st = w.snapshot(n).expect("alive").state;
        assert!(st.network.is_some(), "seed {seed}: {n}");
    }
    w.kill("tap");
    w.run_for_ms(8_000);
    let c = split_clients(&mut w, seed, "h1");
    let sid: SessionId = c.session.parse().expect("sid");
    let mut o = SafetyOracle::new();
    observe_for(&mut w, &mut o, 500);
    (w, c, sid, o)
}

/// Observes `ms` in 100 ms steps, asserting every running node of `nodes` holds alice each time (no session loss).
fn observe_never_lost(
    w: &mut World,
    o: &mut SafetyOracle,
    sid: SessionId,
    nodes: &[&str],
    ms: u64,
    seed: u64,
) {
    for _ in 0..ms / 100 {
        observe_for(w, o, 100);
        for n in nodes {
            if let Some(snap) = w.snapshot(n) {
                assert!(
                    snap.state.users.contains_key(&sid),
                    "seed {seed}: {n} lost alice at {} ms",
                    w.now().mono_ns / MS
                );
            }
        }
    }
}

/// Coordinator case (a): the owner's leaf l1 is killed and stays down, with an idle member and an extra running member
/// configured. The others' `Partition` comes within the reachability timeout plus the settle time and promotes the
/// standby on l2 within the takeover budget; bob sees no QUIT and alice is never missing anywhere.
#[test]
fn killed_owner_leaf_with_idle_and_extra_members_fails_over_by_partition() {
    for seed in seed_range_capped(4) {
        let (mut w, c, sid, mut o) = extra_setup(seed);
        w.kill("l1");
        let mut bob = Vec::new();
        let budget = takeover_budget_ms();
        let after = await_primary(&mut w, &mut o, c.standby, budget + 3_000, c.bob, &mut bob)
            .unwrap_or_else(|| panic!("seed {seed}: no promotion"));
        assert!(after <= budget, "seed {seed}: took {after} ms > {budget}");
        assert!(
            !side_on(&w, "h1").contains(&ServerId(4)),
            "seed {seed}: l1 partitioned off"
        );
        observe_never_lost(
            &mut w,
            &mut o,
            sid,
            &["h1", "h2", "h3", "l2", "ext"],
            5_000,
            seed,
        );
        assert_eq!(generation_on(&w, "ext", sid), Some(Generation(1)));
        bob.extend(w.client_take_lines(c.bob));
        assert!(alice_quit_or_join(&bob).is_empty(), "seed {seed}: {bob:?}");
        assert_safe(&w, &mut o, seed);
    }
}

/// Coordinator case (b): the owner's leaf l1 is killed and restarted after being unreachable for longer than the
/// settle time: after 2 s (no `Partition` yet: its `ServerRestarted` promotes) and after 9 s (the `Partition` promoted
/// already; the restart changes nothing). Either way the standby on l2 is promoted, alice is never missing on any
/// running node, bob sees no QUIT, and every node converges on l2's session.
#[test]
fn restarted_owner_leaf_after_the_settle_time_is_promoted_never_lost() {
    for down_ms in [2_000, 9_000] {
        for seed in seed_range_capped(4) {
            let (mut w, c, sid, mut o) = extra_setup(seed);
            w.kill("l1");
            observe_never_lost(
                &mut w,
                &mut o,
                sid,
                &["h1", "h2", "h3", "l2", "ext"],
                down_ms,
                seed,
            );
            let partitioned = !side_on(&w, "h1").contains(&ServerId(4));
            assert_eq!(
                partitioned,
                down_ms > 5_000,
                "seed {seed}: down {down_ms} ms"
            );
            w.restart("l1", extra_config("l1"));
            observe_never_lost(
                &mut w,
                &mut o,
                sid,
                &["h1", "h2", "h3", "l2", "ext"],
                8_000,
                seed,
            );
            observe_for(&mut w, &mut o, 10_000);
            let u = w.snapshot("h1").expect("alive").state.users[&sid].clone();
            assert_eq!(
                u.owner,
                origin_of(&w, "l2"),
                "seed {seed}: down {down_ms} ms"
            );
            assert!(u.generation >= Generation(1));
            let first = w.snapshot("h1").expect("alive").state_hash;
            for n in ["h2", "h3", "l1", "l2", "ext"] {
                assert_eq!(
                    w.snapshot(n).expect("alive").state_hash,
                    first,
                    "seed {seed}: down {down_ms} ms: {n} diverged"
                );
            }
            let s = w.client_take_lines(c.standby);
            assert!(
                hydra_args(&s, "PRIMARY").is_some(),
                "seed {seed}: down {down_ms} ms: {s:?}"
            );
            let b = w.client_take_lines(c.bob);
            assert!(alice_quit_or_join(&b).is_empty(), "seed {seed}: {b:?}");
            assert_safe(&w, &mut o, seed);
        }
    }
}

// ---- Residual corner cases of the final rule, closed by the session's domain ----

/// The split topology plus a link l1-h3, so the cut-off leaf l1 can meet h3 without h1 and h2.
fn corner_links() -> Vec<(String, String)> {
    let mut links = split_links();
    links.push(("h3".to_string(), "l1".to_string()));
    links
}

/// [`p75_setup`] over [`corner_links`].
fn corner_setup(seed: u64, bob_on: &str) -> (World, Clients, SessionId, SafetyOracle) {
    let mut w = split_world_links(seed, &corner_links(), |_| {});
    let c = split_clients(&mut w, seed, bob_on);
    let sid: SessionId = c.session.parse().expect("sid");
    let mut o = SafetyOracle::new();
    observe_for(&mut w, &mut o, 500);
    (w, c, sid, o)
}

/// Drops everything between `a` and `b`, both ways.
fn cut(w: &mut World, a: &str, b: &str) {
    w.drop_one_way(a, b);
    w.drop_one_way(b, a);
}

/// Ends a [`cut`].
fn uncut(w: &mut World, a: &str, b: &str) {
    w.restore_one_way(a, b);
    w.restore_one_way(b, a);
}

/// The servers of `node`'s current side (every member while it never partitioned).
fn side_on(w: &World, node: &str) -> BTreeSet<ServerId> {
    let n = w.node(node).expect("alive");
    let st = n.state();
    st.side.clone().unwrap_or_else(|| {
        st.network
            .as_ref()
            .map(|net| net.member_ids())
            .unwrap_or_default()
    })
}

/// Residual case (b) of the final rule, the partial merge: a hub split [h1 h2 l1 l2] | [h3] keeps alice (primary l1,
/// standby l2) on the big side and removes her on h3's; then l1 is cut off, [h1 h2 l2] | [l1] | [h3], a leaf failure
/// relative to the side's hubs h1 and h2; then l1 meets h3 alone, [h1 h2 l2] | [l1 h3]. Under the side-relative rule
/// the big side promoted l2 while the merge of l1 with h3 restored l1's record next to a hub, whose echoes gave l1 its
/// lease back: both accepted. With the session's domain (l1's declared uplinks, {h1 h2 h3} over these links) the big
/// side holds only part of it, so it does not promote (alice leaves there as a split user, the standby is detached).
/// l1 alone holds no hub of the domain while the acked standby is outside: its primary is killed at once (`HYDRA
/// DETACHED ISOLATED`, no suspended state) and quits on l1's branch, so the merge with h3 restores nothing: nobody owns
/// alice afterwards, and never two at once.
#[test]
fn partial_merge_of_a_cut_off_leaf_with_another_hub_keeps_one_owner() {
    for seed in seed_range_capped(4) {
        let (mut w, c, sid, mut o) = corner_setup(seed, "h2");
        w.partition(&[names(&["h1", "h2", "l1", "l2"]), names(&["h3"])]);
        observe_for(&mut w, &mut o, 8_000);
        assert!(
            !w.snapshot("h3")
                .expect("alive")
                .state
                .users
                .contains_key(&sid),
            "seed {seed}: h3's side removed alice"
        );
        assert_eq!(generation_on(&w, "h1", sid), Some(Generation(0)));
        w.partition(&[names(&["h1", "h2", "l2"]), names(&["l1"]), names(&["h3"])]);
        observe_for(&mut w, &mut o, takeover_budget_ms() + 3_000);
        w.partition(&[names(&["h1", "h2", "l2"]), names(&["l1", "h3"])]);
        observe_for(&mut w, &mut o, 15_000);
        let found = overlaps(&w, &mut o);
        assert!(found.is_empty(), "seed {seed}: SAFETY: {found:#?}");
        assert_eq!(
            generation_on(&w, "h1", sid),
            None,
            "seed {seed}: the big side holds part of the domain: no promotion"
        );
        let p = w.client_take_lines(c.primary);
        assert_eq!(
            hydra_args(&p, "DETACHED"),
            Some(vec!["ISOLATED".to_string()]),
            "seed {seed}: {p:?}"
        );
        assert!(
            !accepting(w.node("l1").expect("alive"), w.now()).contains_key(&sid),
            "seed {seed}: the killed primary quit on l1's branch"
        );
        let s = w.client_take_lines(c.standby);
        assert_eq!(
            hydra_args(&s, "DETACHED"),
            Some(vec!["SPLIT".to_string()]),
            "seed {seed}: {s:?}"
        );
        w.heal();
        observe_for(&mut w, &mut o, 20_000);
        assert_split_converged(&w, seed);
        assert_eq!(generation_on(&w, "h1", sid), None, "seed {seed}");
        assert_safe(&w, &mut o, seed);
    }
}

/// Residual case (a) of the final rule, double membership: h3 is cut off from everyone; after 2.5 s, while h1's
/// `Partition` candidate {h1 h2 l1 l2} is settling, l1 is cut off from h1 and h2 and meets h3 instead. h1 still counts
/// l1 (its last beacon is under a reachability timeout old) and partitions to {h1 h2 l1 l2}; h3 partitions to {h3 l1},
/// which l1 applies: two sibling sides list l1. The big side then partitions l1 off, a leaf failure relative to its own
/// hubs h1 and h2, and under the side-relative rule promoted l2 while l1 held its lease through h3. With the session's
/// domain (l1's declared uplinks, {h1 h2 h3} over these links) the big side cannot promote (h3 is not on it), and l1
/// keeps the session through h3 (its side holds a hub of the domain: no kill): one owner throughout. The test checks
/// the schedule really produced the double membership.
///
/// A `Partition`'s side keeps only the servers stable at the partitioning node (split-semantics.md, "Stage 2 and the
/// link timers"), and l1 would partition itself off alone before h3's `Partition` reached it. So h3 runs with a
/// partition settle time of 3 s (the half second or so it went without l1 stays under half of it: l1 is stable
/// there), which still partitions before h1 and h2 notice that l1 is gone, and l1 with 12 s (it waits for h3's
/// `Partition`).
#[test]
fn double_membership_after_asymmetric_sibling_partitions_keeps_one_owner() {
    for seed in seed_range_capped(4) {
        let mut w = split_world_nodes(
            seed,
            &corner_links(),
            |_| {},
            |n, c| match n {
                "h3" => c.partition_settle_ms = 3_000,
                "l1" => c.partition_settle_ms = 12_000,
                _ => {}
            },
        );
        let c = split_clients(&mut w, seed, "h2");
        let sid: SessionId = c.session.parse().expect("sid");
        let mut o = SafetyOracle::new();
        observe_for(&mut w, &mut o, 500);
        for other in ["h1", "h2", "l1", "l2"] {
            cut(&mut w, "h3", other);
        }
        observe_for(&mut w, &mut o, 2_500);
        uncut(&mut w, "h3", "l1");
        cut(&mut w, "l1", "h1");
        cut(&mut w, "l1", "h2");
        let (h1, h3, l1) = (ServerId(1), ServerId(3), ServerId(4));
        let mut double = false;
        for _ in 0..400 {
            observe_for(&mut w, &mut o, 50);
            let big = side_on(&w, "h1");
            let small = side_on(&w, "l1");
            if big.contains(&l1)
                && !big.contains(&h3)
                && small.contains(&h3)
                && !small.contains(&h1)
            {
                double = true;
            }
        }
        assert!(double, "seed {seed}: no double membership of l1");
        observe_for(&mut w, &mut o, takeover_budget_ms() + 5_000);
        let found = overlaps(&w, &mut o);
        assert!(found.is_empty(), "seed {seed}: SAFETY: {found:#?}");
        assert_eq!(
            generation_on(&w, "h1", sid),
            None,
            "seed {seed}: the big side holds part of the domain: no promotion"
        );
        assert!(
            accepting(w.node("l1").expect("alive"), w.now()).contains_key(&sid),
            "seed {seed}: l1 accepts through h3"
        );
        w.heal();
        observe_for(&mut w, &mut o, 20_000);
        assert_split_converged(&w, seed);
        let u = w.snapshot("h1").expect("alive").state.users[&sid].clone();
        assert_eq!(
            (u.owner, u.generation),
            (origin_of(&w, "l1"), Generation(0)),
            "seed {seed}"
        );
        assert_safe(&w, &mut o, seed);
    }
}

/// One-way drops between hubs: h1 goes mute (everything it sends to h2, h3 and l1 is lost; it still hears them). The
/// others partition h1 off: a hub split, so nothing migrates; alice (primary on l1) stays at generation 0 everywhere
/// and her lines keep reaching bob on h3. The oracle finds no overlap and the heal converges.
#[test]
fn one_way_mute_hub_is_a_hub_split_without_migration() {
    for seed in seed_range_capped(4) {
        let (mut w, c, sid, mut o) = p75_setup(seed, "h3");
        for to in ["h2", "h3", "l1"] {
            w.drop_one_way("h1", to);
        }
        let mut standby = Vec::new();
        for k in 0..20 {
            send(&mut w, c.primary, &format!("PRIVMSG #h :mute hub {k}"));
            observe_for(&mut w, &mut o, 500);
            standby.extend(w.client_take_lines(c.standby));
        }
        assert!(
            hydra_args(&standby, "PRIMARY").is_none(),
            "seed {seed}: promoted across a hub split"
        );
        let bob = w.client_take_lines(c.bob);
        assert!(
            bob.iter().any(|l| l.ends_with("PRIVMSG #h :mute hub 19")),
            "seed {seed}: {bob:?}"
        );
        assert!(alice_quit_or_join(&bob).is_empty(), "seed {seed}: {bob:?}");
        for n in ["h2", "h3", "l1", "l2"] {
            assert_eq!(
                generation_on(&w, n, sid),
                Some(Generation(0)),
                "seed {seed}: {n}"
            );
        }
        w.heal();
        observe_for(&mut w, &mut o, 15_000);
        assert_split_converged(&w, seed);
        assert_eq!(generation_on(&w, "h1", sid), Some(Generation(0)));
        assert_safe(&w, &mut o, seed);
    }
}

/// One-way drops between hubs on single links (h2 -> h1 and h3 -> h2, relayed by the others): nothing splits, nothing
/// migrates, alice's lines reach bob.
#[test]
fn one_way_drops_between_hubs_are_relayed() {
    for seed in seed_range_capped(4) {
        let (mut w, c, sid, mut o) = p75_setup(seed, "h3");
        w.drop_one_way("h2", "h1");
        w.drop_one_way("h3", "h2");
        for k in 0..10 {
            send(&mut w, c.primary, &format!("PRIVMSG #h :relayed {k}"));
            observe_for(&mut w, &mut o, 1_000);
        }
        let bob = w.client_take_lines(c.bob);
        assert!(
            bob.iter().any(|l| l.ends_with("PRIVMSG #h :relayed 9")),
            "seed {seed}: {bob:?}"
        );
        assert!(alice_quit_or_join(&bob).is_empty(), "seed {seed}");
        w.heal();
        observe_for(&mut w, &mut o, 10_000);
        assert_split_converged(&w, seed);
        assert_eq!(generation_on(&w, "h1", sid), Some(Generation(0)));
        assert_safe(&w, &mut o, seed);
    }
}

/// A voluntary handoff (`HYDRA HANDOFF`) completes in under 200 ms of virtual time: the standby on l2 is told `HYDRA
/// PRIMARY` and the old primary `HYDRA STANDBY`, with no QUIT for bob; and back again.
#[test]
fn voluntary_handoff_takes_under_200_ms() {
    for seed in seed_range_capped(6) {
        let (mut w, c, _sid, mut o) = p75_setup(seed, "h3");
        for (from, to) in [(c.primary, c.standby), (c.standby, c.primary)] {
            send(&mut w, from, "HYDRA HANDOFF");
            let mut elapsed = 0;
            let mut told = false;
            while elapsed < 1_000 && !told {
                observe_for(&mut w, &mut o, 5);
                elapsed += 5;
                told = hydra_args(&w.client_take_lines(to), "PRIMARY").is_some();
            }
            assert!(told, "seed {seed}: no handoff");
            assert!(elapsed < 200, "seed {seed}: handoff took {elapsed} ms");
            observe_for(&mut w, &mut o, 300);
            assert!(hydra_args(&w.client_take_lines(from), "STANDBY").is_some());
        }
        let bob = w.client_take_lines(c.bob);
        assert!(alice_quit_or_join(&bob).is_empty(), "seed {seed}: {bob:?}");
        assert_safe(&w, &mut o, seed);
    }
}

// ---- Mixed random runs: Hydra sessions, plain users and channel traffic under random faults ----

/// Hydra actions fall in `[0, MIXED_MS)` after setup; so do the faults.
const MIXED_MS: u64 = 30_000;
/// Seeds of the mixed suite when `SIM_SEEDS` is unset (eight tests share the seed range).
const MIXED_DEFAULT_SEEDS: u64 = 24;

fn session_ip(i: usize) -> String {
    format!("192.0.2.{}", 10 + i)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MixedRole {
    /// Logging in; `HYDRA ATTACH` follows SASL's 903.
    Authenticating,
    Pending,
    Standby,
    Primary,
    Gone,
}

#[derive(Debug)]
struct MixedConn {
    id: ConnId,
    role: MixedRole,
}

#[derive(Debug, Default)]
struct MixedSession {
    sid: Option<SessionId>,
    token: Option<String>,
    conns: Vec<MixedConn>,
}

struct Plain {
    conn: ConnId,
    node: String,
    model: ClientModel,
}

/// One mixed run: the world, the oracle, the model of each session's connections, the plain users (observers, each
/// feeding a `ClientModel`), and failures found on the way.
struct Mixed {
    w: World,
    o: SafetyOracle,
    sessions: Vec<MixedSession>,
    plain: Vec<Plain>,
    said: u64,
    failures: Vec<String>,
}

impl Mixed {
    fn hydra_conn(&mut self, i: usize, node: &str) -> ConnId {
        let (account, password) = ircu3_sim::DEFAULT_ACCOUNTS[i];
        let c = self.w.client_open_with(node, Some(&session_ip(i)), true);
        let plain = BASE64.encode(format!("\0{account}\0{password}"));
        self.w.client_send(
            c,
            format!(
                "CAP LS 302\r\nCAP REQ :{HYDRA_CAPS}\r\nAUTHENTICATE PLAIN\r\nAUTHENTICATE {plain}\r\n"
            )
            .as_bytes(),
        );
        c
    }

    fn send(&mut self, c: ConnId, text: &str) {
        self.w.client_send(c, format!("{text}\r\n").as_bytes());
    }

    fn run(&mut self, ms: u64) {
        let mut left = ms;
        while left > 0 {
            let step = left.min(100);
            observe_for(&mut self.w, &mut self.o, step);
            left -= step;
            self.poll();
        }
    }

    /// Takes every client's lines: answers `PING`, follows the `HYDRA` notifications, feeds observers' models.
    fn poll(&mut self) {
        for i in 0..self.sessions.len() {
            for k in 0..self.sessions[i].conns.len() {
                let id = self.sessions[i].conns[k].id;
                let lines = self.w.client_take_lines(id);
                for l in &lines {
                    if let Some(token) = l.strip_prefix("PING ") {
                        self.send(id, &format!("PONG {token}"));
                    }
                    let s = &mut self.sessions[i];
                    if let Some(a) = hydra_args(std::slice::from_ref(l), "SESSION") {
                        s.sid = a[0].parse().ok();
                    }
                    if let Some(a) = hydra_args(std::slice::from_ref(l), "TOKEN") {
                        s.token = a.get(1).cloned();
                    }
                    let c = &mut s.conns[k];
                    if c.role == MixedRole::Authenticating && l.contains(" 903 ") {
                        c.role = MixedRole::Pending;
                        let (Some(sid), Some(token)) = (s.sid, s.token.clone()) else {
                            continue;
                        };
                        self.send(id, &format!("HYDRA ATTACH {sid} {token}\r\nCAP END"));
                        continue;
                    }
                    if hydra_args(std::slice::from_ref(l), "PRIMARY").is_some() {
                        c.role = MixedRole::Primary;
                    } else if hydra_args(std::slice::from_ref(l), "STANDBY").is_some() {
                        c.role = MixedRole::Standby;
                    } else if hydra_args(std::slice::from_ref(l), "DETACHED").is_some()
                        || l.contains("FAIL HYDRA")
                    {
                        c.role = MixedRole::Gone;
                    }
                }
                if self.w.client_closed(id).is_some() {
                    self.sessions[i].conns[k].role = MixedRole::Gone;
                }
            }
        }
        for p in 0..self.plain.len() {
            let conn = self.plain[p].conn;
            for l in self.w.client_take_lines(conn) {
                if let Some(token) = l.strip_prefix("PING ") {
                    self.send(conn, &format!("PONG {token}"));
                    continue;
                }
                let Ok(line) = parse(l.as_bytes()) else {
                    self.failures.push(format!("unparsable line {l:?}"));
                    continue;
                };
                let m = &mut self.plain[p].model;
                let before = m.ignored();
                m.apply(&line);
                if m.ignored() != before {
                    self.failures
                        .push(format!("observer {} ignored {l:?}", m.nick()));
                }
            }
        }
    }

    fn primary(&self, i: usize) -> Option<ConnId> {
        self.sessions[i]
            .conns
            .iter()
            .find(|c| c.role == MixedRole::Primary)
            .map(|c| c.id)
    }

    /// A new standby connection of session `i` on `node`: it logs in, then (at SASL's 903, `poll`) sends `HYDRA
    /// ATTACH` with the session's latest token.
    fn attach(&mut self, i: usize, node: &str) {
        if self.sessions[i].token.is_none() || !self.w.is_alive(node) {
            return;
        }
        let c = self.hydra_conn(i, node);
        self.sessions[i].conns.push(MixedConn {
            id: c,
            role: MixedRole::Authenticating,
        });
    }

    fn act(&mut self, action: &HydraAction) {
        match action {
            HydraAction::Say { session, channel } => {
                if let Some(c) = self.primary(*session) {
                    self.said += 1;
                    let n = self.said;
                    self.send(c, &format!("PRIVMSG {channel} :hydra {session} says {n}"));
                }
            }
            HydraAction::PlainSay { user, channel } => {
                self.said += 1;
                let (c, n) = (self.plain[*user].conn, self.said);
                self.send(c, &format!("PRIVMSG {channel} :plain {user} says {n}"));
            }
            HydraAction::Handoff { session } => {
                if let Some(c) = self.primary(*session) {
                    self.send(c, "HYDRA HANDOFF");
                }
            }
            HydraAction::ClosePrimary { session } => {
                if let Some(c) = self.primary(*session) {
                    self.w.client_close(c);
                }
            }
            HydraAction::Attach { session, node } => {
                let s = &self.sessions[*session];
                let here = s.conns.iter().any(|c| {
                    c.role != MixedRole::Gone && self.w.client_node(c.id) == Some(node.as_str())
                });
                if !here {
                    self.attach(*session, node);
                }
            }
            HydraAction::Join { session, channel } => {
                if let Some(c) = self.primary(*session) {
                    self.send(c, &format!("JOIN {channel}"));
                }
            }
            HydraAction::PlainJoin { user, channel } => {
                let c = self.plain[*user].conn;
                self.send(c, &format!("JOIN {channel}"));
            }
        }
    }

    /// Plain observers' models against the projection of their server's state: the members of every channel they
    /// are in. Hydra sessions seen through a standby count as members, as they should.
    fn compare_observers(&mut self) {
        for p in &self.plain {
            if self.w.client_closed(p.conn).is_some() {
                continue;
            }
            let Some(server) = self.w.server(&p.node) else {
                continue;
            };
            let Some(session) = server.session_of(p.conn) else {
                continue;
            };
            let Some(view) = project(server.state(), server.shown(), session) else {
                continue;
            };
            let members = |v: &ComparableView| -> BTreeMap<String, Vec<String>> {
                v.channels
                    .iter()
                    .map(|(k, c)| (k.clone(), c.members.keys().cloned().collect()))
                    .collect()
            };
            let want = members(&ComparableView::from(&view));
            let got = members(&p.model.comparable());
            if got != want {
                self.failures.push(format!(
                    "observer {} on {}: model members {got:?} != projection {want:?}",
                    p.model.nick(),
                    p.node
                ));
            }
        }
    }
}

/// What one mixed run produced.
struct MixedReport {
    trace: [u8; 32],
    failures: Vec<String>,
    /// Sum of the sessions' generations on h1 at the end.
    promotions: u64,
}

/// The fault schedule of a mixed seed: five faults of every ordinary kind plus two one-way drops.
fn mixed_schedule(seed: u64) -> Vec<FaultEvent> {
    let names = names(&SPLIT_NODES);
    let mut schedule = faults::generate(
        seed,
        &names,
        &split_links(),
        MIXED_MS,
        &FaultConfig {
            count: 5,
            ..FaultConfig::default()
        },
    );
    schedule.extend(faults::generate_one_way(seed, &split_links(), MIXED_MS, 2));
    schedule.sort_by_key(|f| f.at_ms);
    schedule
}

/// Setup (sessions with their standbys, plain users, everyone in `#h0`), then the workload's actions and the fault
/// schedule over `MIXED_MS`, the final heal and 30 s to converge. Checks: the oracle; every node alive, not halted,
/// with the same state hash; observers' models never ignore a line and match their projections.
fn run_mixed(seed: u64, schedule: &[FaultEvent]) -> MixedReport {
    let plan = generate_hydra(
        seed,
        &names(&SPLIT_NODES),
        MIXED_MS,
        &HydraWorkloadConfig::default(),
    );
    let mut m = Mixed {
        w: split_world(seed),
        o: SafetyOracle::new(),
        sessions: Vec::new(),
        plain: Vec::new(),
        said: 0,
        failures: Vec::new(),
    };
    for (u, node) in plan.plain.iter().enumerate() {
        let conn = m.w.client_open(node);
        let nick = format!("pu{u}");
        m.send(
            conn,
            &format!("NICK {nick}\r\nUSER {nick} 0 * :{nick}\r\nJOIN #h0"),
        );
        m.plain.push(Plain {
            conn,
            node: node.clone(),
            model: ClientModel::new(&nick),
        });
    }
    for (i, spec) in plan.sessions.iter().enumerate() {
        let c = m.hydra_conn(i, &spec.primary);
        m.run(100);
        let nick = &spec.nick;
        m.send(
            c,
            &format!("NICK {nick}\r\nUSER {nick} 0 * :{nick}\r\nCAP END"),
        );
        m.sessions.push(MixedSession {
            conns: vec![MixedConn {
                id: c,
                role: MixedRole::Primary,
            }],
            ..MixedSession::default()
        });
        m.run(300);
        m.send(c, "JOIN #h0");
        m.run(500);
        for node in &spec.standbys {
            m.attach(i, node);
        }
        m.run(1_000);
    }
    m.run(1_000);
    let configs: BTreeMap<String, NodeConfig> = SPLIT_NODES
        .iter()
        .map(|n| (n.to_string(), split_config(n)))
        .collect();
    let mut player = FaultPlayer::new(schedule);
    let start = w_ms(&m.w);
    let mut ops = plan.ops.iter().peekable();
    loop {
        let next_fault = player.next_at_ms().filter(|&at| at < MIXED_MS);
        let next_op = ops.peek().map(|o| o.at_ms);
        let fault_first = match (next_fault, next_op) {
            (Some(f), Some(o)) => f <= o,
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (None, None) => break,
        };
        let at = if fault_first { next_fault } else { next_op }.unwrap_or_default();
        let now = w_ms(&m.w) - start;
        if at > now {
            m.run(at - now);
        }
        if fault_first {
            player.play_next(&mut m.w, &configs);
        } else if let Some(op) = ops.next() {
            m.act(&op.action);
        }
    }
    let now = w_ms(&m.w) - start;
    m.run(MIXED_MS.saturating_sub(now));
    player.finish(&mut m.w, &configs);
    // Heal damping holds the heal of a server cut off again and again for up to `ping_freq` per heal.
    m.run(30_000 + 2 * ircu3_node::config::DEFAULT_PING_FREQ_MS);

    let mut failures = std::mem::take(&mut m.failures);
    failures.extend(
        overlaps(&m.w, &mut m.o)
            .into_iter()
            .map(|x| format!("SAFETY: {x}")),
    );
    let mut hashes = BTreeSet::new();
    for n in SPLIT_NODES {
        match m.w.snapshot(n) {
            None => failures.push(format!("{n} is not alive")),
            Some(s) => {
                if let Some(h) = &s.halted {
                    failures.push(format!("{n} halted: {h}"));
                }
                // A restarted node behind a pruned horizon joins by snapshot, so every node must be Ready.
                if s.phase != Phase::Ready {
                    failures.push(format!("{n} is still {:?}", s.phase));
                }
                hashes.insert(s.state_hash);
            }
        }
    }
    if hashes.len() > 1 {
        failures.push(format!("no convergence: {} state hashes", hashes.len()));
    }
    m.compare_observers();
    failures.extend(m.failures);
    let promotions = m.w.snapshot("h1").map_or(0, |s| {
        s.state
            .users
            .values()
            .map(|u| u64::from(u.generation.0))
            .sum()
    });
    MixedReport {
        trace: m.w.trace_hash(),
        failures,
        promotions,
    }
}

fn w_ms(w: &World) -> u64 {
    w.now().mono_ns / MS
}

/// Runs mixed seed `seed`: its report and failures. With `twice`, a second run must produce the same trace hash.
fn check_mixed(seed: u64, twice: bool) -> (MixedReport, Vec<String>) {
    let schedule = mixed_schedule(seed);
    let r = run_mixed(seed, &schedule);
    let mut failures = r.failures.clone();
    if twice {
        let again = run_mixed(seed, &schedule);
        if again.trace != r.trace {
            failures.push("nondeterministic: the trace hash differs on a second run".to_string());
        }
    }
    (r, failures)
}

/// Shards of the mixed suite: each test takes every `MIXED_SHARDS`-th seed, so nextest runs them in parallel and each
/// stays under its 10-minute limit at `SIM_SEEDS=2000`.
const MIXED_SHARDS: u64 = 8;

/// The mixed suite's seeds for shard `shard`.
fn mixed_seeds(shard: u64) -> impl Iterator<Item = u64> {
    seed_range_capped(MIXED_DEFAULT_SEEDS).filter(move |s| s % MIXED_SHARDS == shard)
}

/// Every seed of the shard; failing seeds are collected, and the run then panics with all of them and the shrunk
/// fault schedule of the first (`SIM FAILURE`).
fn mixed_shard(shard: u64) {
    let (mut seeds, mut promotions) = (0, 0);
    let mut failed: Vec<(u64, Vec<String>)> = Vec::new();
    for seed in mixed_seeds(shard) {
        // Every sixteenth seed also proves determinism (a second full run).
        let (r, failures) = check_mixed(seed, seed % 16 == shard);
        seeds += 1;
        promotions += r.promotions;
        if !failures.is_empty() {
            failed.push((seed, failures));
        }
    }
    eprintln!(
        "mixed shard {shard}: {seeds} seeds, {} failed, {promotions} promotions in the final states",
        failed.len()
    );
    if let Some((first, _)) = failed.first() {
        let seed = *first;
        let schedule = mixed_schedule(seed);
        let shrunk = faults::shrink(schedule.clone(), |s| {
            !run_mixed(seed, s).failures.is_empty()
        });
        let all: Vec<String> = failed
            .iter()
            .map(|(seed, f)| format!("seed={seed}\n    - {}", f.join("\n    - ")))
            .collect();
        panic!(
            "HYDRA SIM FAILURE ({} of {seeds} seeds)\n  {}\nseed={seed} schedule ({} faults):\n{}\nshrunk ({} faults):\n{}",
            failed.len(),
            all.join("\n  "),
            schedule.len(),
            faults::format_schedule(&schedule),
            shrunk.len(),
            faults::format_schedule(&shrunk)
        );
    }
    if seeds >= 3 {
        assert!(
            promotions > 0,
            "the faults never moved a session: the suite is too weak"
        );
    }
}

/// Hydra sessions, plain users and channel traffic under random partitions, flaps, crashes, clock faults and one-way
/// drops: no two servers ever accept commands of one session at once, every run converges, observers' models follow
/// their projections, and runs are deterministic.
#[test]
fn mixed_random_faults_shard_0() {
    mixed_shard(0);
}

#[test]
fn mixed_random_faults_shard_1() {
    mixed_shard(1);
}

#[test]
fn mixed_random_faults_shard_2() {
    mixed_shard(2);
}

#[test]
fn mixed_random_faults_shard_3() {
    mixed_shard(3);
}

#[test]
fn mixed_random_faults_shard_4() {
    mixed_shard(4);
}

#[test]
fn mixed_random_faults_shard_5() {
    mixed_shard(5);
}

#[test]
fn mixed_random_faults_shard_6() {
    mixed_shard(6);
}

#[test]
fn mixed_random_faults_shard_7() {
    mixed_shard(7);
}

/// Regression (found at `SIM_SEEDS=2000`): leaves l2, the session's old owner, behind on its branch
/// while the others merge; once l2 holds the `Merge` (waiting for side states) its branch id, and so its lease
/// confirmations, are the merged branch's while its state still names it owner. It must hold the session's commands
/// while stalled on a branch fence (`Node::hydra_fence_until`).
#[test]
fn mixed_seed_804_a_stalled_merge_holds_the_old_owner() {
    let (_, failures) = check_mixed(804, false);
    assert!(failures.is_empty(), "{failures:#?}");
}

/// The same mixed seed run twice produces the same trace hash (and different seeds different ones).
#[test]
fn mixed_runs_are_deterministic() {
    let a = run_mixed(7, &mixed_schedule(7));
    let b = run_mixed(7, &mixed_schedule(7));
    assert_eq!(a.trace, b.trace);
    let c = run_mixed(8, &mixed_schedule(8));
    assert_ne!(a.trace, c.trace);
}

/// Runs mixed seed `seed` with its full fault schedule; it must pass.
fn assert_mixed_passes(seed: u64) {
    let (_, failures) = check_mixed(seed, false);
    assert!(failures.is_empty(), "seed {seed}: {failures:#?}");
}

/// Regression (crash-heavy mixed seeds, no convergence): shrinks to two crashes, l1 then l2. The
/// restarted l2 replays a branch its peers had left (their later Partition leaves its server out, so it is inert
/// there) and makes no event of its own (the neighbours recorded its restart). h1 has no link to l2 and a beacon
/// never raises a known incarnation, so l2's new incarnation was never reachable at h1, the heal leader, and no Merge
/// came. Now a beacon of a newer incarnation counts once the state knows the current one dead (an applied
/// `ServerRestarted`, `Liveness::accept_beacon_after`). Seeds 1951 and 615 are the same shape with partitions.
#[test]
fn mixed_seed_157_a_restarted_server_is_heard_without_a_link() {
    let crash = |at_ms, node: &str, restart_after_ms| FaultEvent {
        at_ms,
        kind: faults::FaultKind::Crash {
            node: node.to_string(),
            restart_after_ms,
        },
    };
    let r = run_mixed(
        157,
        &[crash(12_505, "l1", 4_955), crash(19_865, "l2", 3_537)],
    );
    assert!(r.failures.is_empty(), "{:#?}", r.failures);
    for seed in [157, 615, 1951] {
        assert_mixed_passes(seed);
    }
}

/// Regression: a restarted node behind its peers' pruned horizon joins by snapshot.
#[test]
fn mixed_seed_527_a_restarted_node_joins_by_a_snapshot() {
    for seed in [527, 681, 725] {
        assert_mixed_passes(seed);
    }
}

/// Regression: l2 restarted while split away from h1's side; its restart was recorded only on its own branch, so
/// h1's branch kept l2's old incarnation current and never heard the new one. Restart detection now records the
/// restart of a server outside the branch side too (`ServerRestarted` only, no `Exclude`).
#[test]
fn mixed_seed_291_a_restart_on_another_branch_is_recorded() {
    assert_mixed_passes(291);
}

/// Regression: l2's old incarnation never made an event, so h1 knew it only from a first-contact beacon guess, and
/// no event ever replaced the guess; the restarted l2 stayed unreachable at h1. A guess that went silent now takes a
/// newer incarnation's beacon, like a first contact.
#[test]
fn mixed_seed_317_a_silent_guess_takes_the_new_incarnation() {
    for seed in [317, 304] {
        assert_mixed_passes(seed);
    }
}

/// Regression: h1 restarted and joined by snapshot while l2
/// was alone on its own branch. The `ServerRestarted` for h1 applies only on the others' branch, and l2 has no link to
/// h1, so l2 kept h1's old incarnation current, never heard h1 (the heal leader) and never fetched its offer; h1
/// waited for l2 to report holding it. Any server that went silent now takes a newer incarnation's beacon, not only a
/// first-contact guess.
#[test]
fn mixed_seed_354_a_silent_server_takes_the_new_incarnation() {
    for seed in [354, 110, 216] {
        assert_mixed_passes(seed);
    }
}

/// Regression: a restarted hub joined its branch by snapshot from outside the branch side and was the lowest server
/// of a heal; it makes no offer and no Merge, and everyone waited for it as the leader. Heal roles
/// now leave out servers outside their branch's side (`Split::role_groups`).
#[test]
fn mixed_seed_103_a_server_outside_its_side_leads_no_heal() {
    for seed in [103, 676] {
        assert_mixed_passes(seed);
    }
}

/// Regression: l1, restarted twice, joined a branch by snapshot from outside its side; the branch healed before a
/// checkpoint could take l1 in, and l1 (following checkpoints only) stayed behind alone on the old branch for good.
/// It now follows a heal of its branch too. Two more causes followed: its later own Excludes were put in the
/// segment before the heal (`SegStart::joined`; `compaction changed the fence resolution`), and nodes without a
/// link to l1 dropped seq 1 of its third incarnation for good, since the Merge had emptied `excluded`; a dead
/// incarnation no longer takes a slot.
#[test]
fn mixed_seed_800_a_server_outside_its_side_follows_the_heal() {
    assert_mixed_passes(800);
}

/// Regression (found at `SIM_SEEDS=2000`): shrinks to four crashes, l2, h1, then l2 twice. l2's
/// third incarnation joins from genesis and ends on its second incarnation's lone branch, while h1's
/// `ServerRestarted` applies only on the others' branch. It learns h1's old (dead) incarnation from the events it
/// joins with and never hears it, so h1 never went silent there: h1's new incarnation's beacons were refused for
/// good, l2 never saw h1's offer, and h1, the heal leader, never merged. A server that a node has not heard for a
/// full reachability timeout since it started now counts as silent too (`Liveness::recompute`).
#[test]
fn mixed_seed_596_a_restarted_node_takes_a_server_it_never_heard() {
    let crash = |at_ms, node: &str, restart_after_ms| FaultEvent {
        at_ms,
        kind: faults::FaultKind::Crash {
            node: node.to_string(),
            restart_after_ms,
        },
    };
    let r = run_mixed(
        596,
        &[
            crash(10_165, "l2", 3_659),
            crash(20_365, "h1", 2_459),
            crash(22_538, "l2", 4_570),
            crash(27_225, "l2", 4_620),
        ],
    );
    assert!(r.failures.is_empty(), "{:#?}", r.failures);
    assert_mixed_passes(596);
}

// ---- HYDRA SERVERS advice and NOT_REACHABLE (hydra.md "HYDRA SERVERS advice") ----

/// A `HYDRA` line other than the `HYDRA SERVERS` advice (which follows visibility changes).
fn notified(line: &str) -> bool {
    line.contains("HYDRA ") && !line.contains(" HYDRA SERVERS")
}

/// Every `HYDRA SERVERS` advice in `lines`, in order.
fn advices(lines: &[String]) -> Vec<Vec<String>> {
    lines
        .iter()
        .filter_map(|l| {
            let (_, rest) = l.split_once(" HYDRA SERVERS")?;
            Some(rest.split_whitespace().map(str::to_string).collect())
        })
        .collect()
}

/// The node an advised address names (`<node>:6697` in the split topology).
fn node_of(address: &str) -> String {
    address
        .strip_suffix(":6697")
        .expect("a sim client address")
        .to_string()
}

/// An attach on `node` with `token`; the lines once it was answered.
fn attach_on(w: &mut World, node: &str, session: &str, token: &str) -> (ConnId, Vec<String>) {
    let c = hydra_conn(w, node);
    send(w, c, &format!("HYDRA ATTACH {session} {token}\r\nCAP END"));
    w.run_for_ms(1_000);
    let lines = w.client_take_lines(c);
    (c, lines)
}

/// The advice end to end over the split topology (hubs h1-h3, l1 on h1 h2, l2 on h2 h3, every member with a client
/// address): after the session starts on l1 (domain {h1 h2}) the primary is advised h3 first (no shared uplink), then the leaf
/// l2, then h1/h2; the client attaches its standby where advised and the advice drops that server. The leaf failure of
/// l1 promotes the advised standby on h3, which is advised again after its `HYDRA PRIMARY` (the cut-off l1 and its own
/// server left out) and re-attaches a standby from that advice with the new token. Meanwhile an attach on the cut-off
/// l1 (which only knows generation 0, or nothing) fails `NOT_REACHABLE`, not `INVALID_TOKEN`; after the heal l1 is
/// advised again and the same attach succeeds.
#[test]
fn the_advice_places_standbys_and_follows_a_migration() {
    for seed in seed_range_capped(2) {
        let mut w = split_world(seed);
        let primary = hydra_conn(&mut w, "l1");
        send(
            &mut w,
            primary,
            "NICK alice\r\nUSER alice 0 * :Alice\r\nCAP END",
        );
        w.run_for_ms(300);
        send(&mut w, primary, "JOIN #h");
        w.run_for_ms(500);
        let lines = w.client_take_lines(primary);
        let session =
            hydra_args(&lines, "SESSION").unwrap_or_else(|| panic!("seed {seed}: {lines:?}"));
        let token = hydra_args(&lines, "TOKEN").unwrap_or_else(|| panic!("seed {seed}: {lines:?}"));
        let a = advices(&lines);
        assert_eq!(a.len(), 1, "seed {seed}: {lines:?}");
        let first = &a[0];
        assert_eq!(first.len(), 4, "seed {seed}: every other member: {first:?}");
        assert_eq!(
            first[0], "h3:6697",
            "seed {seed}: independent uplinks first"
        );
        assert_eq!(first[1], "l2:6697", "seed {seed}: then leaves");
        let mut rest = first[2..].to_vec();
        rest.sort();
        assert_eq!(rest, ["h1:6697", "h2:6697"], "seed {seed}");
        // The client attaches where advised.
        let target = node_of(&first[0]);
        let (standby, s) = attach_on(&mut w, &target, &session[0], &token[1]);
        assert!(hydra_args(&s, "STANDBY").is_some(), "seed {seed}: {s:?}");
        assert!(
            advices(&s).is_empty(),
            "seed {seed}: standbys are never advised"
        );
        w.run_for_ms(500);
        let p = w.client_take_lines(primary);
        assert_eq!(
            advices(&p).last().map(|a| a.contains(&first[0])),
            Some(false),
            "seed {seed}: re-advised without the attached server: {p:?}"
        );

        // Leaf failure of l1: the standby on h3 is promoted and advised.
        w.partition(&[
            vec!["l1".to_string()],
            ["h1", "h2", "h3", "l2"].map(String::from).to_vec(),
        ]);
        w.run_for_ms(8_000);
        let s = w.client_take_lines(standby);
        assert_eq!(
            hydra_args(&s, "PRIMARY"),
            Some(vec!["1".to_string()]),
            "seed {seed}: {s:?}"
        );
        let primary_at = s.iter().position(|l| l.contains(" HYDRA PRIMARY "));
        let servers_at = s.iter().position(|l| l.contains(" HYDRA SERVERS"));
        assert!(
            servers_at > primary_at,
            "seed {seed}: advised after PRIMARY: {s:?}"
        );
        let advice = advices(&s).last().cloned().expect("advice");
        assert!(
            !advice.iter().any(|x| x == "l1:6697" || x == "h3:6697"),
            "seed {seed}: {advice:?}"
        );
        assert_eq!(advice.len(), 3, "seed {seed}: {advice:?}");
        let new_token = hydra_args(&s, "TOKEN").expect("token")[1].clone();
        // The client re-attaches a standby where advised, with the new token.
        let (_again, lines) = attach_on(&mut w, &node_of(&advice[0]), &session[0], &new_token);
        assert!(
            hydra_args(&lines, "STANDBY").is_some_and(|a| a[0] == "1"),
            "seed {seed}: {lines:?}"
        );
        // The cut-off l1 cannot reach generation 1.
        let (_, lines) = attach_on(&mut w, "l1", &session[0], &new_token);
        assert!(
            lines.iter().any(|l| l.contains("FAIL HYDRA NOT_REACHABLE")),
            "seed {seed}: {lines:?}"
        );

        // Heal: l1 is advised again and takes the same attach.
        w.heal();
        w.run_for_ms(15_000);
        let s = w.client_take_lines(standby);
        assert!(
            advices(&s)
                .last()
                .is_some_and(|a| a.iter().any(|x| x == "l1:6697")),
            "seed {seed}: {s:?}"
        );
        let (_, lines) = attach_on(&mut w, "l1", &session[0], &new_token);
        assert!(
            hydra_args(&lines, "STANDBY").is_some_and(|a| a[0] == "1"),
            "seed {seed}: {lines:?}"
        );
        assert_split_converged(&w, seed);
    }
}
