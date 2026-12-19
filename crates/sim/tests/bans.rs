//! Global bans across the simulated mesh: a CIDR G-line set on one server removes the
//! matching users of every server (each victim's own server sends it `465` and `ERROR` and closes it, every node
//! converges), a G-line set on one side of a split removes the matching user of the other side at the merge (G-line enforcement,
//! `merge_sides_at`), and the removed local G-line forms (bans are network-wide) leave a
//! Hydra session and its standby alone.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use ircu3_core::ids::{ServerId, SessionId};
use ircu3_core::netconfig;
use ircu3_irc::oper::OperBlock;
use ircu3_irc::server::ConnId;
use ircu3_node::config::NodeConfig;
use ircu3_node::io::{Input, RequestId};
use ircu3_sim::{BOOT_MS, SimNodeSpec, World, WorldOptions, network_config, seed_range_capped};

const SECRET: [u8; 32] = [7; 32];
const PROPOSAL: RequestId = RequestId(1 << 40);
const NODES: [&str; 3] = ["h1", "h2", "h3"];

fn options() -> WorldOptions {
    WorldOptions {
        opers: vec![OperBlock {
            name: "admin".into(),
            password_hash: "secret".into(),
            hosts: vec!["*@*".into()],
            class: "oper".into(),
            scope: None,
            cert_sha256: Vec::new(),
        }],
        config_opercmds: true,
        ..WorldOptions::default()
    }
}

fn links() -> Vec<(String, String)> {
    [("h1", "h2"), ("h2", "h3"), ("h1", "h3")]
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect()
}

fn config(name: &str, id: u32) -> NodeConfig {
    let members: Vec<(String, ServerId)> = NODES
        .iter()
        .zip(1u32..)
        .map(|(n, i)| (n.to_string(), ServerId(i)))
        .collect();
    let mut c = NodeConfig::with_defaults(name, ServerId(id), network_config(&members, &links()));
    c.admin_key = Some(netconfig::public_key(&SECRET));
    c
}

/// Three fully meshed hubs with the signed network config applied (Hydra needs it).
fn world(seed: u64) -> World {
    let specs = NODES
        .iter()
        .zip(1u32..)
        .map(|(n, id)| SimNodeSpec {
            name: n.to_string(),
            config: config(n, id),
        })
        .collect();
    let mut w = World::with_options(seed, specs, links(), options());
    w.run_for_ms(BOOT_MS + 4_000);
    let net = config("h1", 1)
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

fn client_from(w: &mut World, node: &str, nick: &str, ip: Option<&str>) -> ConnId {
    let conn = w.client_open_from(node, ip);
    send(
        w,
        conn,
        &format!("NICK {nick}\r\nUSER {nick} 0 * :Real {nick}"),
    );
    w.run_for_ms(500);
    let lines = w.client_take_lines(conn);
    assert!(
        lines.iter().any(|l| l.contains(" 001 ")),
        "{nick}: {lines:?}"
    );
    conn
}

fn oper(w: &mut World, node: &str, nick: &str) -> ConnId {
    let conn = client_from(w, node, nick, None);
    send(w, conn, "OPER admin secret");
    w.run_for_ms(500);
    let lines = w.client_take_lines(conn);
    assert!(lines.iter().any(|l| l.contains(" 381 ")), "{lines:?}");
    conn
}

fn has(lines: &[String], needle: &str) -> bool {
    lines.iter().any(|l| l.contains(needle))
}

fn assert_converged(w: &World, seed: u64) {
    let hashes: Vec<String> = NODES
        .iter()
        .filter_map(|n| w.snapshot(n).map(|s| s.state_hash))
        .collect();
    assert!(
        hashes.windows(2).all(|p| p[0] == p[1]),
        "seed {seed}: converged {hashes:?}"
    );
}

fn has_nick(w: &World, node: &str, nick: &str) -> bool {
    w.snapshot(node)
        .expect("alive")
        .state
        .users
        .values()
        .any(|u| u.nick == nick)
}

/// `GLINE +*@198.51.100.0/24` on h1 removes the matching users of h2 and h3; each is told `465` and closed by its own
/// server; others see `G-lined (<reason>)`; every node keeps the G-line and converges.
#[test]
fn a_cidr_gline_removes_matching_users_on_every_server() {
    for seed in seed_range_capped(3) {
        let mut w = world(seed);
        let op = oper(&mut w, "h1", "op");
        let v2 = client_from(&mut w, "h2", "v2", Some("198.51.100.20"));
        let v3 = client_from(&mut w, "h3", "v3", Some("198.51.100.30"));
        let keep = client_from(&mut w, "h3", "keep", Some("198.51.101.1"));
        for c in [v2, v3, keep] {
            send(&mut w, c, "JOIN #c");
        }
        w.run_for_ms(500);
        for c in [op, v2, v3, keep] {
            w.client_take_lines(c);
        }
        // A CIDR mask has wildcards: `!` with `WIDE_GLINE` overrides `gline_checkmask`.
        send(&mut w, op, "GLINE !+*@198.51.100.0/24 * 3600 :cidr ban");
        w.run_for_ms(2_000);
        for (c, nick, server) in [(v2, "v2", "h2"), (v3, "v3", "h3")] {
            let got = w.client_take_lines(c);
            assert!(
                has(&got, &format!(" 465 {nick} :cidr ban")),
                "seed {seed}: {got:?}"
            );
            // ircu2 `gline.c` 335: `exit_client_msg(cptr, acptr, &me, "G-lined (%s)", …)`, so `exit_client`
            // (`s_misc.c` 433-436) names the victim's own server, by its real name.
            assert!(
                got.iter().any(|l| l
                    == &format!(
                        "ERROR :Closing Link: {nick} by {server}.simnet (G-lined (cidr ban))"
                    )),
                "seed {seed}: {got:?}"
            );
            assert!(w.client_closed(c).is_some(), "seed {seed}: {nick} closed");
        }
        let seen = w.client_take_lines(keep);
        assert!(
            has(&seen, ":v3!v3@198.51.100.30 QUIT :G-lined (cidr ban)"),
            "seed {seed}: {seen:?}"
        );
        assert!(has(&seen, "QUIT :G-lined (cidr ban)"), "seed {seed}");
        assert_converged(&w, seed);
        for n in NODES {
            assert!(
                !has_nick(&w, n, "v2") && !has_nick(&w, n, "v3"),
                "seed {seed}: {n}"
            );
            assert!(has_nick(&w, n, "keep"), "seed {seed}: {n}");
            let snap = w.snapshot(n).expect("alive");
            assert!(
                snap.state.glines.contains_key("*@198.51.100.0/24"),
                "seed {seed}: {n} keeps the G-line"
            );
        }
        // Refused on every server while active.
        let again = w.client_open_from("h2", Some("198.51.100.21"));
        send(&mut w, again, "NICK again\r\nUSER again 0 * :Again");
        w.run_for_ms(500);
        let got = w.client_take_lines(again);
        assert!(has(&got, " 465 again :cidr ban."), "seed {seed}: {got:?}");
        assert!(has(&got, "(G-lined)"), "seed {seed}: {got:?}");
    }
}

/// G-line enforcement: a G-line set on h1's side of a split (h1, h2 | h3) cannot reach h3's user then; at the merge
/// (`merge_sides_at` at the Merge's stamp) the user is removed on every node and h3 closes it with `465` and
/// `G-lined (<reason>)`.
#[test]
fn a_gline_set_during_a_split_removes_the_other_sides_user_at_the_merge() {
    for seed in seed_range_capped(3) {
        let mut w = world(seed);
        let op = oper(&mut w, "h1", "op");
        let victim = client_from(&mut w, "h3", "victim", Some("203.0.113.9"));
        let witness = client_from(&mut w, "h1", "witness", None);
        for c in [victim, witness] {
            send(&mut w, c, "JOIN #c");
        }
        w.run_for_ms(500);
        w.partition(&[
            vec!["h1".to_string(), "h2".to_string()],
            vec!["h3".to_string()],
        ]);
        w.run_for_ms(3_000);
        for c in [op, victim, witness] {
            w.client_take_lines(c);
        }
        send(&mut w, op, "GLINE +*@203.0.113.9 * 3600 :split ban");
        w.run_for_ms(1_000);
        assert!(
            w.client_closed(victim).is_none(),
            "seed {seed}: h3 has not seen the G-line"
        );
        assert!(has_nick(&w, "h3", "victim"), "seed {seed}");
        w.heal();
        w.run_for_ms(6_000);
        let got = w.client_take_lines(victim);
        assert!(has(&got, " 465 victim :split ban"), "seed {seed}: {got:?}");
        assert!(has(&got, "(G-lined (split ban))"), "seed {seed}: {got:?}");
        assert!(w.client_closed(victim).is_some(), "seed {seed}: closed");
        let seen = w.client_take_lines(witness);
        assert!(
            !has(&seen, "QUIT :Net merge") || has(&seen, "QUIT :G-lined (split ban)"),
            "seed {seed}: {seen:?}"
        );
        assert_converged(&w, seed);
        for n in NODES {
            assert!(!has_nick(&w, n, "victim"), "seed {seed}: {n}");
        }
    }
}

// ---- Local G-lines and Hydra ----

const HYDRA_CAPS: &str = "undernet.org/hydra message-tags echo-message server-time sasl";
const HYDRA_IP: &str = "192.0.2.7";

fn hydra_conn(w: &mut World, node: &str) -> ConnId {
    let c = w.client_open_with(node, Some(HYDRA_IP), true);
    let plain = BASE64.encode("\0alice\0alice-secret");
    send(
        w,
        c,
        &format!(
            "CAP LS 302\r\nCAP REQ :{HYDRA_CAPS}\r\nAUTHENTICATE PLAIN\r\nAUTHENTICATE {plain}"
        ),
    );
    w.run_for_ms(50);
    c
}

fn hydra_args(lines: &[String], sub: &str) -> Option<Vec<String>> {
    lines.iter().find_map(|l| {
        let (_, rest) = l.split_once(&format!(" HYDRA {sub}"))?;
        Some(rest.split_whitespace().map(str::to_string).collect())
    })
}

/// alice's Hydra session: primary on h1, an acked standby on h2. Returns `(primary, standby, session)`.
fn hydra_session(w: &mut World, seed: u64) -> (ConnId, ConnId, SessionId) {
    let primary = hydra_conn(w, "h1");
    send(w, primary, "NICK alice\r\nUSER alice 0 * :Alice\r\nCAP END");
    w.run_for_ms(1_000);
    // The session started with the registration.
    let lines = w.client_take_lines(primary);
    let session = hydra_args(&lines, "SESSION").unwrap_or_else(|| panic!("seed {seed}: {lines:?}"));
    let token = hydra_args(&lines, "TOKEN").unwrap_or_else(|| panic!("seed {seed}: {lines:?}"));
    let standby = hydra_conn(w, "h2");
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
        hydra_args(&lines, "STANDBY").is_some(),
        "seed {seed}: {lines:?}"
    );
    let sid: SessionId = session[0].parse().expect("sid");
    (primary, standby, sid)
}

fn standbys(w: &World, sid: SessionId) -> usize {
    w.snapshot("h1")
        .expect("alive")
        .state
        .users
        .get(&sid)
        .and_then(|u| u.hydra.as_ref())
        .map_or(0, |h| h.standbys.len())
}

/// The removed local forms on the standby's and on the primary's server (`GLINE <mask> <server> …`, `GLINE >mask`)
/// answer `481` and touch neither the standby nor the primary: no node has a G-line, the session keeps its standby.
#[test]
fn removed_local_gline_forms_leave_a_hydra_session_alone() {
    for seed in seed_range_capped(2) {
        let mut w = world(seed);
        let (primary, standby, sid) = hydra_session(&mut w, seed);
        assert_eq!(standbys(&w, sid), 1, "seed {seed}");
        for node in ["h2", "h1"] {
            let op = oper(&mut w, node, &format!("op{node}"));
            for line in [
                format!("GLINE *@{HYDRA_IP} {node}.simnet 3600 :local only"),
                format!("GLINE >*@{HYDRA_IP}"),
            ] {
                send(&mut w, op, &line);
                w.run_for_ms(500);
                let got = w.client_take_lines(op);
                assert!(has(&got, " 481 "), "seed {seed}: {node} {line}: {got:?}");
            }
        }
        w.run_for_ms(1_000);
        assert!(
            w.client_closed(standby).is_none(),
            "seed {seed}: standby kept"
        );
        assert!(
            w.client_closed(primary).is_none(),
            "seed {seed}: primary kept"
        );
        assert_eq!(standbys(&w, sid), 1, "seed {seed}: still attached");
        assert_converged(&w, seed);
        for n in NODES {
            assert!(
                w.snapshot(n).expect("alive").state.glines.is_empty(),
                "seed {seed}: {n}"
            );
        }
    }
}
