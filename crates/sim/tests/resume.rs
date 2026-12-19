//! Resume (resume.md, `undernet.org/resume`) with real IRC clients through simulated servers, over hubs h1-h3 and
//! leaves l1, l2 (resume on in every server):
//!
//! - a dropped connection resumed on the same server and on another server: the observer sees no QUIT/JOIN, the
//!   resumed client keeps chatting, every node converges;
//! - `BRB` with its timeout: the observer sees no QUIT until the window closes, then `QUIT :Quit: <reason>`;
//! - resume during a split: the client's leaf is cut off and its connection lost; the hubs' side (a leaf failure,
//!   hydra.md "Owner-uplink domain") holds the session as an orphan (no QUIT), the client resumes on the other leaf, and after
//!   the heal one session remains, owned by the new leaf;
//! - a leaf dies: the hubs' side's `Partition` (a leaf failure) orphans its resumable session, which the client resumes
//!   elsewhere; one nobody resumes expires with the split reason (emitted by the side's lowest server).
//!
//! Each scenario runs over several seeds.

use ircu3_core::ids::{Generation, ServerId, SessionId};
use ircu3_core::netconfig;
use ircu3_irc::config::ResumeConfig;
use ircu3_irc::server::ConnId;
use ircu3_node::config::{NodeConfig, Role};
use ircu3_node::io::{Input, RequestId};
use ircu3_sim::{BOOT_MS, SimNodeSpec, World, WorldOptions, network_config, seed_range_capped};

const SECRET: [u8; 32] = [7; 32];
const PROPOSAL: RequestId = RequestId(1 << 40);
const NODES: [&str; 5] = ["h1", "h2", "h3", "l1", "l2"];
const CAP: &str = "undernet.org/resume";
const HOLD_SECS: u64 = 30;
const BRB_SECS: u64 = 10;

fn links() -> Vec<(String, String)> {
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

fn config(name: &str) -> NodeConfig {
    let members: Vec<(String, ServerId)> = NODES
        .iter()
        .zip(1u32..)
        .map(|(n, i)| (n.to_string(), ServerId(i)))
        .collect();
    let mut network = network_config(&members, &links());
    for m in &mut network.members {
        if m.name.starts_with('l') {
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
    c
}

/// The topology booted with the network config applied and resume on (plaintext allowed: sim clients
/// have no TLS).
fn world(seed: u64) -> World {
    let specs = NODES
        .iter()
        .map(|n| SimNodeSpec {
            name: n.to_string(),
            config: config(n),
        })
        .collect();
    let options = WorldOptions {
        resume: ResumeConfig {
            enabled: true,
            tls_only: false,
            hold_secs: HOLD_SECS,
            brb_secs: BRB_SECS,
            ..ResumeConfig::default()
        },
        ..WorldOptions::default()
    };
    let mut w = World::with_options(seed, specs, links(), options);
    w.run_for_ms(BOOT_MS + 4_000);
    let net = config("h1")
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
    for n in NODES {
        let snap = w.snapshot(n).expect("alive");
        assert!(snap.state.network.is_some(), "seed {seed}: {n}");
    }
    w
}

fn send(w: &mut World, c: ConnId, text: &str) {
    w.client_send(c, format!("{text}\r\n").as_bytes());
}

fn token_in(lines: &[String]) -> Option<String> {
    lines
        .iter()
        .find_map(|l| Some(l.split_once(" RESUME TOKEN ")?.1.to_string()))
}

/// Lines about alice (`:alice!…`) that are a QUIT, JOIN or PART.
fn alice_left_or_joined(lines: &[String]) -> Vec<&String> {
    lines
        .iter()
        .filter(|l| {
            let l = match l.strip_prefix('@') {
                Some(rest) => rest.split_once(' ').map_or("", |(_, r)| r),
                None => l.as_str(),
            };
            l.starts_with(":alice!") && [" QUIT", " JOIN ", " PART "].iter().any(|v| l.contains(v))
        })
        .collect()
}

fn assert_converged(w: &World, seed: u64) {
    let first = w.snapshot("h1").expect("alive").state_hash;
    for n in NODES {
        if let Some(snap) = w.snapshot(n) {
            assert_eq!(snap.state_hash, first, "seed {seed}: {n} diverged");
            assert!(snap.halted.is_none(), "seed {seed}: {n}");
        }
    }
}

struct Clients {
    alice: ConnId,
    token: String,
    bob: ConnId,
    sid: SessionId,
}

/// alice (resumable) on `alice_on` and bob on `bob_on`, both in `#r`.
fn clients(w: &mut World, seed: u64, alice_on: &str, bob_on: &str) -> Clients {
    let alice = w.client_open(alice_on);
    send(
        w,
        alice,
        &format!("CAP LS 302\r\nCAP REQ :{CAP}\r\nNICK alice\r\nUSER alice 0 * :Alice\r\nCAP END"),
    );
    let bob = w.client_open(bob_on);
    send(w, bob, "NICK bob\r\nUSER bob 0 * :Bob");
    w.run_for_ms(300);
    send(w, alice, "JOIN #r");
    w.run_for_ms(300);
    send(w, bob, "JOIN #r");
    w.run_for_ms(800);
    let lines = w.client_take_lines(alice);
    let token = token_in(&lines).unwrap_or_else(|| panic!("seed {seed}: no token: {lines:?}"));
    let sid = *w
        .snapshot("h1")
        .expect("alive")
        .state
        .nicks
        .get("alice")
        .unwrap_or_else(|| panic!("seed {seed}: no alice"));
    w.client_take_lines(bob);
    Clients {
        alice,
        token,
        bob,
        sid,
    }
}

/// A new connection to `node` from the client host of `from` (the connection that held the session, so the
/// session's address does not change) that resumes with `token`; its lines.
fn resume(w: &mut World, node: &str, from: ConnId, token: &str) -> (ConnId, Vec<String>) {
    let ip = ircu3_sim::sim_client_ip(from);
    let c = w.client_open_from(node, Some(&ip));
    send(
        w,
        c,
        &format!(
            "CAP LS 302\r\nNICK backup\r\nUSER b 0 * :b\r\nCAP REQ :{CAP}\r\nRESUME {token}\r\nCAP END"
        ),
    );
    w.run_for_ms(1_000);
    (c, w.client_take_lines(c))
}

/// The connection drops; alice resumes on the same leaf and, in another run, on the other leaf. bob (on h1) sees no
/// QUIT/JOIN; alice chats through the new connection; every node converges.
#[test]
fn drop_and_resume_on_the_same_and_another_server() {
    for seed in seed_range_capped(4) {
        for target in ["l1", "l2"] {
            let mut w = world(seed);
            let c = clients(&mut w, seed, "l1", "h1");
            w.client_close(c.alice);
            w.run_for_ms(2_000);
            assert!(
                w.snapshot("h3").expect("alive").state.users[&c.sid]
                    .resume
                    .as_ref()
                    .is_some_and(|r| r.held.is_some()),
                "seed {seed}: held"
            );
            let (c2, lines) = resume(&mut w, target, c.alice, &c.token);
            assert!(
                lines.iter().any(|l| l.contains("RESUME SUCCESS alice")),
                "seed {seed} {target}: {lines:?}"
            );
            assert!(
                lines.iter().any(|l| l.contains(" JOIN #r")),
                "seed {seed} {target}: {lines:?}"
            );
            send(&mut w, c2, "PRIVMSG #r :back again");
            w.run_for_ms(1_000);
            let b = w.client_take_lines(c.bob);
            assert!(
                alice_left_or_joined(&b).is_empty(),
                "seed {seed} {target}: bob saw {:?}",
                alice_left_or_joined(&b)
            );
            assert!(
                b.iter().any(|l| l.ends_with("PRIVMSG #r :back again")),
                "seed {seed} {target}: {b:?}"
            );
            let u = w.snapshot("h2").expect("alive").state.users[&c.sid].clone();
            assert_eq!(
                u.owner,
                w.node(target).expect("alive").origin(),
                "seed {seed}"
            );
            assert_eq!(u.generation, Generation(1), "seed {seed}");
            assert_converged(&w, seed);
        }
    }
}

/// `BRB :<reason>`: `BRB <secs>` and the connection closes; bob sees no QUIT until the window closes, then
/// `QUIT :Quit: <reason>`.
#[test]
fn brb_expiry_quits_with_the_reason() {
    for seed in seed_range_capped(4) {
        let mut w = world(seed);
        let c = clients(&mut w, seed, "l1", "h1");
        send(&mut w, c.alice, "BRB :Software updates");
        w.run_for_ms(500);
        let lines = w.client_take_lines(c.alice);
        assert!(
            lines
                .iter()
                .any(|l| l.ends_with(&format!(" BRB {BRB_SECS}"))),
            "seed {seed}: {lines:?}"
        );
        assert!(w.client_closed(c.alice).is_some(), "seed {seed}");
        assert_eq!(
            w.snapshot("h1").expect("alive").state.users[&c.sid]
                .away
                .as_deref(),
            Some("Software updates"),
            "seed {seed}"
        );
        w.run_for_ms(BRB_SECS * 1000 - 2_000);
        assert!(
            alice_left_or_joined(&w.client_take_lines(c.bob)).is_empty(),
            "seed {seed}"
        );
        w.run_for_ms(4_000);
        let b = w.client_take_lines(c.bob);
        assert!(
            b.iter()
                .any(|l| l.starts_with(":alice!") && l.ends_with("QUIT :Quit: Software updates")),
            "seed {seed}: {b:?}"
        );
        for n in NODES {
            assert!(
                !w.snapshot(n)
                    .expect("alive")
                    .state
                    .users
                    .contains_key(&c.sid),
                "seed {seed}: {n}"
            );
        }
        assert_converged(&w, seed);
    }
}

/// l1 (alice's leaf) is cut off and alice's connection is lost. The hubs' side (a leaf failure) holds her session as an
/// orphan (bob on h1 sees no QUIT), alice resumes on l2 during the split, chats, and after the heal one alice exists,
/// owned by l2.
#[test]
fn resume_on_the_other_side_of_a_split() {
    for seed in seed_range_capped(4) {
        let mut w = world(seed);
        let c = clients(&mut w, seed, "l1", "h1");
        w.partition(&[
            vec!["l1".to_string()],
            ["h1", "h2", "h3", "l2"].map(String::from).to_vec(),
        ]);
        w.client_close(c.alice);
        let cfg = config("h1");
        w.run_for_ms(cfg.reachability_timeout_ms + cfg.partition_settle_ms + 2_000);
        let u = w.snapshot("h2").expect("alive").state.users[&c.sid].clone();
        assert!(
            u.resume
                .as_ref()
                .and_then(|r| r.held.as_ref())
                .is_some_and(|h| h.orphan),
            "seed {seed}: orphan hold on the hubs' side: {u:?}"
        );
        let (c2, lines) = resume(&mut w, "l2", c.alice, &c.token);
        assert!(
            lines.iter().any(|l| l.contains("RESUME SUCCESS alice")),
            "seed {seed}: {lines:?}"
        );
        send(&mut w, c2, "PRIVMSG #r :resumed across the split");
        w.run_for_ms(1_000);
        let mut b = w.client_take_lines(c.bob);
        assert!(
            b.iter()
                .any(|l| l.ends_with("PRIVMSG #r :resumed across the split")),
            "seed {seed}: {b:?}"
        );
        w.heal();
        w.run_for_ms(15_000);
        b.extend(w.client_take_lines(c.bob));
        assert!(
            alice_left_or_joined(&b).is_empty(),
            "seed {seed}: bob saw {:?}",
            alice_left_or_joined(&b)
        );
        assert_converged(&w, seed);
        let st = w.snapshot("l1").expect("alive").state;
        assert_eq!(
            st.users[&c.sid].owner,
            w.node("l2").expect("alive").origin(),
            "seed {seed}"
        );
        assert_eq!(
            st.users.values().filter(|u| u.nick == "alice").count(),
            1,
            "seed {seed}"
        );
        assert!(
            w.client_closed(c2).is_none(),
            "seed {seed}: the resumed connection stays"
        );
    }
}

/// l1 dies with alice on it. The hubs' side's `Partition` (a leaf failure) orphans her session: bob sees no QUIT, alice
/// resumes on l2.
/// In a second run nobody resumes: the orphan expires with the split reason after the hold.
#[test]
fn a_dead_leafs_session_is_resumed_elsewhere_or_expires() {
    for seed in seed_range_capped(4) {
        for resumes in [true, false] {
            let mut w = world(seed);
            let c = clients(&mut w, seed, "l1", "h1");
            w.kill("l1");
            let cfg = config("h1");
            w.run_for_ms(cfg.reachability_timeout_ms + cfg.partition_settle_ms + 2_000);
            assert!(
                alice_left_or_joined(&w.client_take_lines(c.bob)).is_empty(),
                "seed {seed}"
            );
            if resumes {
                let (_, lines) = resume(&mut w, "l2", c.alice, &c.token);
                assert!(
                    lines.iter().any(|l| l.contains("RESUME SUCCESS alice")),
                    "seed {seed}: {lines:?}"
                );
                w.run_for_ms(HOLD_SECS * 1000);
                assert!(
                    alice_left_or_joined(&w.client_take_lines(c.bob)).is_empty(),
                    "seed {seed}"
                );
                assert!(
                    w.snapshot("h1")
                        .expect("alive")
                        .state
                        .users
                        .contains_key(&c.sid),
                    "seed {seed}"
                );
            } else {
                w.run_for_ms(HOLD_SECS * 1000);
                let b = w.client_take_lines(c.bob);
                assert!(
                    b.iter()
                        .any(|l| l.starts_with(":alice!") && l.ends_with("QUIT :*.net *.split")),
                    "seed {seed}: {b:?}"
                );
                assert!(
                    !w.snapshot("h1")
                        .expect("alive")
                        .state
                        .users
                        .contains_key(&c.sid),
                    "seed {seed}"
                );
            }
        }
    }
}
