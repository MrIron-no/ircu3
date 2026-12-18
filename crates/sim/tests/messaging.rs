//! Messaging extras and SILENCE across the simulated mesh: WALLCHOPS reaches only the
//! channel operators of every server, a SILENCE list set on one server is replicated so the inviter's server drops
//! the INVITE, `+R` refuses an unauthenticated sender of another server, and USERIP answers with a remote user's
//! replicated IP. Each scenario runs over several seeds.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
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

/// Register `nick` on `node` from `ip` with the `sasl` cap; returns the connection and session.
fn client(w: &mut World, node: &str, nick: &str, ip: &str) -> (ConnId, SessionId) {
    let conn = w.client_open_with(node, Some(ip), false);
    w.client_send(
        conn,
        format!("CAP REQ :sasl\r\nNICK {nick}\r\nUSER {nick} 0 * :Real {nick}\r\nCAP END\r\n")
            .as_bytes(),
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

fn ask(w: &mut World, conn: ConnId, command: &str) -> Vec<String> {
    w.client_take_lines(conn);
    w.client_send(conn, format!("{command}\r\n").as_bytes());
    w.run_for_ms(1_000);
    w.client_take_lines(conn)
}

fn has(lines: &[String], needle: &str) -> bool {
    lines.iter().any(|l| l.contains(needle))
}

/// WALLCHOPS from h1: `NOTICE @#c :@ <text>` reaches the operators on h2 and h3, not the voiced or plain members
/// there, nor a deaf operator (`SKIP_NONOPS | SKIP_DEAF`); WALLVOICES reaches the voiced member too.
#[test]
fn wallchops_from_one_server_reaches_only_operators_on_the_others() {
    for seed in seed_range_capped(4) {
        let mut w = world(seed);
        let (op2, _) = client(&mut w, "h2", "optwo", "10.2.0.1");
        ask(&mut w, op2, "JOIN #c");
        let (op3, _) = client(&mut w, "h3", "opthree", "10.3.0.1");
        let (v3, _) = client(&mut w, "h3", "voiced", "10.3.0.2");
        let (p2, _) = client(&mut w, "h2", "plain", "10.2.0.2");
        let (d3, _) = client(&mut w, "h3", "deafop", "10.3.0.3");
        let (s1, _) = client(&mut w, "h1", "sender", "10.1.0.1");
        for c in [op3, v3, p2, d3, s1] {
            ask(&mut w, c, "JOIN #c");
        }
        ask(&mut w, d3, "MODE deafop +d");
        ask(&mut w, op2, "MODE #c +oov opthree deafop voiced");
        for c in [op2, op3, v3, p2, d3, s1] {
            w.client_take_lines(c);
        }
        let lines = ask(&mut w, s1, "WALLCHOPS #c :ops only");
        assert!(lines.is_empty(), "seed {seed}: {lines:?}");
        let want = ":sender!sender@10.1.0.1 NOTICE @#c :@ ops only".to_string();
        assert_eq!(
            w.client_take_lines(op2),
            vec![want.clone()],
            "seed {seed}: h2 op"
        );
        assert_eq!(w.client_take_lines(op3), [want], "seed {seed}: h3 op");
        for (c, who) in [(v3, "voiced"), (p2, "plain"), (d3, "deaf op")] {
            let got = w.client_take_lines(c);
            assert!(got.is_empty(), "seed {seed}: {who}: {got:?}");
        }
        ask(&mut w, s1, "WALLVOICES #c :voices too");
        let want = ":sender!sender@10.1.0.1 NOTICE @#c :+ voices too".to_string();
        for c in [op2, op3, v3] {
            assert_eq!(w.client_take_lines(c), vec![want.clone()], "seed {seed}");
        }
        assert!(w.client_take_lines(p2).is_empty(), "seed {seed}");
        assert!(w.client_take_lines(d3).is_empty(), "seed {seed}");
    }
}

/// bob on h2 silences alice; the list reaches every server, so alice's INVITE from h1 is dropped at h1 (nothing
/// answered, no invite applied) and her PRIVMSG is dropped too; after `SILENCE -` both go through.
#[test]
fn silence_is_replicated_and_refuses_an_invite_at_the_senders_server() {
    for seed in seed_range_capped(4) {
        let mut w = world(seed);
        let (a, _) = client(&mut w, "h1", "alice", "10.1.0.1");
        let (b, sb) = client(&mut w, "h2", "bob", "10.2.0.1");
        ask(&mut w, a, "JOIN #c");
        let lines = ask(&mut w, b, "SILENCE *!*@10.1.0.*");
        assert_eq!(
            lines,
            [":bob!bob@10.2.0.1 SILENCE +*!*@10.1.0.*"],
            "seed {seed}"
        );
        for n in HUBS {
            let state = w.server(n).expect("alive").state();
            assert_eq!(
                state.users[&sb].silence,
                ["*!*@10.1.0.*"],
                "seed {seed}: {n}"
            );
        }
        assert!(ask(&mut w, a, "INVITE bob #c").is_empty(), "seed {seed}");
        assert!(ask(&mut w, a, "PRIVMSG bob :hi").is_empty(), "seed {seed}");
        assert!(w.client_take_lines(b).is_empty(), "seed {seed}");
        for n in HUBS {
            let state = w.server(n).expect("alive").state();
            assert!(
                !state.channels["#c"].invites.contains(&sb),
                "seed {seed}: {n}"
            );
        }
        ask(&mut w, b, "SILENCE -*!*@10.1.0.*");
        let lines = ask(&mut w, a, "INVITE bob #c");
        assert!(has(&lines, " 341 alice bob #c"), "seed {seed}: {lines:?}");
        let got = w.client_take_lines(b);
        assert!(
            has(&got, ":alice!alice@10.1.0.1 INVITE bob :#c"),
            "seed {seed}: {got:?}"
        );
    }
}

/// bob on h3 sets `+R`: carol on h1 without an account gets `477` and bob nothing; after a SASL login her message
/// goes through.
#[test]
fn plus_r_blocks_an_unauthenticated_sender_on_another_server() {
    for seed in seed_range_capped(4) {
        let mut w = world(seed);
        let (c, _) = client(&mut w, "h1", "carol", "10.1.0.1");
        let (b, _) = client(&mut w, "h3", "bob", "10.3.0.1");
        ask(&mut w, b, "MODE bob +R");
        let lines = ask(&mut w, c, "PRIVMSG bob :hello");
        assert_eq!(
            lines,
            [
                ":h1.simnet 477 carol bob :You need to be identified to a registered account to contact this user \
                 -- you can obtain an account from http://cservice.undernet.org/live/"
            ],
            "seed {seed}"
        );
        assert!(
            ask(&mut w, c, "NOTICE bob :hello").is_empty(),
            "seed {seed}"
        );
        assert!(w.client_take_lines(b).is_empty(), "seed {seed}");
        ask(&mut w, c, "AUTHENTICATE PLAIN");
        let plain = BASE64.encode("\0carol\0carol-secret");
        let lines = ask(&mut w, c, &format!("AUTHENTICATE {plain}"));
        assert!(has(&lines, " 903 carol "), "seed {seed}: {lines:?}");
        assert!(
            ask(&mut w, c, "PRIVMSG bob :now?").is_empty(),
            "seed {seed}"
        );
        let got = w.client_take_lines(b);
        assert!(has(&got, "PRIVMSG bob :now?"), "seed {seed}: {got:?}");
    }
}

/// USERIP of a user on another server answers its replicated IP; once it is hidden (`+x` with an account) others
/// see `HIDDEN_IP`.
#[test]
fn userip_of_a_remote_user() {
    for seed in seed_range_capped(4) {
        let mut w = world(seed);
        let (a, _) = client(&mut w, "h1", "alice", "10.1.0.1");
        let (r, _) = client(&mut w, "h3", "remote", "10.3.3.3");
        let lines = ask(&mut w, a, "USERIP remote alice");
        assert_eq!(
            lines,
            [":h1.simnet 340 alice :remote=+remote@10.3.3.3 alice=+alice@10.1.0.1"],
            "seed {seed}"
        );
        ask(&mut w, r, "AUTHENTICATE PLAIN");
        let plain = BASE64.encode("\0bob\0bob-secret");
        ask(&mut w, r, &format!("AUTHENTICATE {plain}"));
        ask(&mut w, r, "MODE remote +x");
        let lines = ask(&mut w, a, "USERIP remote");
        assert_eq!(
            lines,
            [":h1.simnet 340 alice :remote=+remote@127.0.0.1"],
            "seed {seed}"
        );
        let lines = ask(&mut w, r, "USERIP remote");
        assert_eq!(
            lines,
            [":h3.simnet 340 remote :remote=+remote@10.3.3.3"],
            "seed {seed}: itself"
        );
    }
}
