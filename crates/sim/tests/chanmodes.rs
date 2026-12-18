//! Channel modes across the simulated mesh: a message from a delayed member (`+D`) is
//! never shown on another server before that server applied the member's reveal (the sender's server injects a
//! `ChannelReveal` the message depends on), and no `&` channel exists on any server. Each scenario runs over several seeds.

use ircu3_core::ids::{ServerId, SessionId};
use ircu3_irc::server::ConnId;
use ircu3_sim::{World, node_specs, seed_range_capped};

const HUBS: [&str; 3] = ["h1", "h2", "h3"];

/// Hubs h1-h3, fully meshed,.
fn world(seed: u64) -> World {
    let members: Vec<(String, ServerId)> = HUBS
        .iter()
        .zip(1u32..)
        .map(|(n, i)| (n.to_string(), ServerId(i)))
        .collect();
    let links: Vec<(String, String)> = [("h1", "h2"), ("h1", "h3"), ("h2", "h3")]
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
    let specs = node_specs(&members, &links);
    let mut w = World::new(seed, specs, links);
    w.run_for_ms(6_000);
    w
}

fn client(w: &mut World, node: &str, nick: &str) -> (ConnId, SessionId) {
    let conn = w.client_open(node);
    w.client_send(
        conn,
        format!("NICK {nick}\r\nUSER {nick} 0 * :Real {nick}\r\n").as_bytes(),
    );
    w.run_for_ms(500);
    let lines = w.client_take_lines(conn);
    assert!(lines.iter().any(|l| l.contains(" 001 ")), "{lines:?}");
    let session = w
        .server(node)
        .and_then(|s| s.session_of(conn))
        .expect("registered");
    (conn, session)
}

fn say(w: &mut World, conn: ConnId, command: &str) {
    w.client_send(conn, format!("{command}\r\n").as_bytes());
}

fn ask(w: &mut World, conn: ConnId, command: &str) -> Vec<String> {
    w.client_take_lines(conn);
    say(w, conn, command);
    w.run_for_ms(500);
    w.client_take_lines(conn)
}

fn has(lines: &[String], needle: &str) -> bool {
    lines.iter().any(|l| l.contains(needle))
}

/// `delayed` of `session` in `#c` as server `node` has it (`None`: not a member there).
fn delayed_on(w: &World, node: &str, session: SessionId) -> Option<bool> {
    let state = w.server(node).expect("alive").state();
    state
        .channels
        .get("#c")
        .and_then(|c| c.members.get(&session))
        .map(|m| m.delayed)
}

/// ircu2 `ircd_relay.c` `RevealDelayedJoinIfNeeded` (and `channel.c` `RevealDelayedJoin`): the JOIN of a delayed
/// member goes out before its first message. Here every observer's server must have applied carol's reveal by the time
/// the message reaches its client, checked after every step of the simulation.
#[test]
fn a_delayed_members_message_never_arrives_before_its_reveal() {
    for seed in seed_range_capped(8) {
        let mut w = world(seed);
        let (a, _) = client(&mut w, "h1", "alice");
        let (b, _) = client(&mut w, "h2", "bob");
        let (c, sc) = client(&mut w, "h3", "carol");
        say(&mut w, a, "JOIN #c");
        w.run_for_ms(500);
        say(&mut w, a, "MODE #c +D");
        say(&mut w, b, "JOIN #c");
        w.run_for_ms(500);
        say(&mut w, c, "JOIN #c");
        w.run_for_ms(1_000);
        for n in HUBS {
            assert_eq!(delayed_on(&w, n, sc), Some(true), "seed {seed}: {n}");
        }
        for conn in [a, b, c] {
            w.client_take_lines(conn);
        }
        say(&mut w, c, "PRIVMSG #c :hello");
        let observers = [(a, "h1"), (b, "h2")];
        let mut seen = [false; 2];
        let end = w.now().mono_ns + 2_000 * 1_000_000;
        while w.now().mono_ns < end && w.step() {
            for (i, (conn, node)) in observers.iter().enumerate() {
                if !seen[i] && has(&w.client_take_lines(*conn), "PRIVMSG #c :hello") {
                    seen[i] = true;
                    assert_eq!(
                        delayed_on(&w, node, sc),
                        Some(false),
                        "seed {seed}: {node} showed the message before carol's reveal"
                    );
                }
            }
        }
        assert_eq!(seen, [true, true], "seed {seed}: both observers got it");
        for n in HUBS {
            assert_eq!(delayed_on(&w, n, sc), Some(false), "seed {seed}: {n}");
        }
    }
}

/// No `&` channel can exist (ircu2 with `FEAT_LOCAL_CHANNELS` off): JOINs of
/// `&foo` on every server are refused with 403 (`m_join.c` 178-181), no server's state ever holds an `&` key, and
/// messages naming it go nowhere (403, `ircd_relay.c` 97-99).
#[test]
fn no_local_channel_exists_on_any_server() {
    for seed in seed_range_capped(4) {
        let mut w = world(seed);
        let conns: Vec<(ConnId, &str, &str)> = [("h1", "alice"), ("h2", "bob"), ("h3", "carol")]
            .into_iter()
            .map(|(n, nick)| (client(&mut w, n, nick).0, n, nick))
            .collect();
        for cmd in ["JOIN &foo", "PRIVMSG &foo :hi"] {
            for (conn, n, nick) in &conns {
                assert_eq!(
                    ask(&mut w, *conn, cmd),
                    vec![format!(":{n}.simnet 403 {nick} &foo :No such channel")],
                    "seed {seed}: {cmd}"
                );
            }
        }
        w.run_for_ms(500);
        for n in HUBS {
            let state = w.server(n).expect("alive").state();
            assert!(
                state.channels.keys().all(|k| !k.starts_with('&')),
                "seed {seed}: {n}"
            );
            assert!(
                state
                    .users
                    .values()
                    .all(|u| u.channels.iter().all(|k| !k.starts_with('&'))),
                "seed {seed}: {n}"
            );
        }
        for (conn, _, _) in &conns {
            assert!(!has(&w.client_take_lines(*conn), "&foo"), "seed {seed}");
        }
    }
}
