//! User modes, host hiding and accounts across the simulated mesh: a user who logs in
//! after registration and sets `+x` is shown as `<account>.users.undernet.org` by every server while channel bans on
//! its real IP keep matching it, and `+Z` admits TLS clients only now that registration carries TLS
//! (`UserIntroduce`). Each scenario runs over several seeds.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use ircu3_core::ids::{ServerId, SessionId};
use ircu3_core::rules;
use ircu3_core::state::AccountMeta;
use ircu3_irc::server::ConnId;
use ircu3_node::io::InjectOp;
use ircu3_sim::{InjectOutcome, World, node_specs, seed_range_capped};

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

/// Register `nick` on `node` from `ip` (TLS or not) with the `sasl` cap; returns the connection and session.
fn client(w: &mut World, node: &str, nick: &str, ip: &str, tls: bool) -> (ConnId, SessionId) {
    let conn = w.client_open_with(node, Some(ip), tls);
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
    w.run_for_ms(500);
    w.client_take_lines(conn)
}

fn has(lines: &[String], needle: &str) -> bool {
    lines.iter().any(|l| l.contains(needle))
}

/// `session`'s displayed host and IP as server `node` has them.
fn shown_on(w: &World, node: &str, session: SessionId) -> Option<(String, String)> {
    let state = w.server(node).expect("alive").state();
    let user = state.users.get(&session)?;
    let host = rules::displayed_host(user, &rules::settings(state)).into_owned();
    Some((host, user.ip.clone()))
}

/// `AUTHENTICATE` after registration, then `MODE alice +x`: `396` and the hidden host on every server; the
/// real IP stays replicated, so a ban on it set on another server still keeps alice out of the channel.
#[test]
fn plus_x_after_sasl_hides_the_host_everywhere_and_ip_bans_still_match() {
    const IP: &str = "10.7.7.7";
    for seed in seed_range_capped(4) {
        let mut w = world(seed);
        let (c, _) = client(&mut w, "h2", "carol", "10.2.2.2", false);
        ask(&mut w, c, "JOIN #c");
        ask(&mut w, c, &format!("MODE #c +b *!*@{IP}"));
        let (a, sa) = client(&mut w, "h1", "alice", IP, false);

        ask(&mut w, a, "AUTHENTICATE PLAIN");
        let plain = BASE64.encode("\0alice\0alice-secret");
        let lines = ask(&mut w, a, &format!("AUTHENTICATE {plain}"));
        assert!(has(&lines, " 903 alice "), "seed {seed}: {lines:?}");
        assert!(!has(&lines, " 396 "), "seed {seed}: no +x yet: {lines:?}");
        let lines = ask(&mut w, a, "MODE alice +x");
        assert_eq!(
            lines,
            vec![
                ":alice!alice@alice.users.undernet.org MODE alice :+x".to_string(),
                ":h1.simnet 396 alice alice.users.undernet.org :is now your hidden host"
                    .to_string(),
            ],
            "seed {seed}"
        );
        w.run_for_ms(1_000);
        for n in HUBS {
            assert_eq!(
                shown_on(&w, n, sa),
                Some(("alice.users.undernet.org".to_string(), IP.to_string())),
                "seed {seed}: {n}"
            );
        }
        let lines = ask(&mut w, a, "JOIN #c");
        assert!(has(&lines, " 474 alice #c "), "seed {seed}: {lines:?}");
        w.run_for_ms(500);
        for n in HUBS {
            let state = w.server(n).expect("alive").state();
            assert!(
                !state.channels["#c"].members.contains_key(&sa),
                "seed {seed}: {n}"
            );
        }
    }
}

/// `+Z`: a TLS client on another server joins, a plaintext one gets `469`; every server agrees.
#[test]
fn plus_capital_z_admits_tls_users_only() {
    for seed in seed_range_capped(4) {
        let mut w = world(seed);
        let (c, _) = client(&mut w, "h2", "carol", "10.2.2.2", true);
        ask(&mut w, c, "JOIN #z");
        ask(&mut w, c, "MODE #z +Z");
        let (t, st) = client(&mut w, "h3", "tess", "10.3.3.3", true);
        let (p, sp) = client(&mut w, "h1", "pat", "10.1.1.1", false);
        let lines = ask(&mut w, t, "JOIN #z");
        assert!(
            has(&lines, " JOIN #z") || has(&lines, " JOIN :#z"),
            "seed {seed}: {lines:?}"
        );
        let lines = ask(&mut w, p, "JOIN #z");
        assert!(
            has(&lines, " 469 pat #z :Cannot join channel (+Z)"),
            "seed {seed}: {lines:?}"
        );
        w.run_for_ms(1_000);
        for n in HUBS {
            let state = w.server(n).expect("alive").state();
            assert!(state.users[&st].umodes.tls, "seed {seed}: {n}");
            assert!(!state.users[&sp].umodes.tls, "seed {seed}: {n}");
            let members = &state.channels["#z"].members;
            assert!(members.contains_key(&st), "seed {seed}: {n}");
            assert!(!members.contains_key(&sp), "seed {seed}: {n}");
        }
    }
}

/// IRCu's account rules across the mesh (ircu2 `m_account.c` 140-186): alice logs in once; the account's flags (and a first id)
/// update on every server without a word to clients, `account-notify` peers saw only the login, a rename is refused
/// and changes nothing anywhere, and a second login is `907`.
#[test]
fn account_flags_update_everywhere_and_a_rename_changes_nothing() {
    for seed in seed_range_capped(4) {
        let mut w = world(seed);
        let b = w.client_open_with("h3", Some("10.3.3.3"), false);
        w.client_send(
            b,
            b"CAP REQ :account-notify\r\nNICK bob\r\nUSER bob 0 * :Real bob\r\nCAP END\r\n",
        );
        w.run_for_ms(500);
        ask(&mut w, b, "JOIN #a");
        let (a, sa) = client(&mut w, "h1", "alice", "10.1.1.1", false);
        ask(&mut w, a, "JOIN #a");
        w.run_for_ms(500);
        w.client_take_lines(b);

        ask(&mut w, a, "AUTHENTICATE PLAIN");
        let plain = BASE64.encode("\0alice\0alice-secret");
        let lines = ask(&mut w, a, &format!("AUTHENTICATE {plain}"));
        assert!(has(&lines, " 903 alice "), "seed {seed}: {lines:?}");
        w.run_for_ms(1_000);
        assert_eq!(
            w.client_take_lines(b),
            vec![":alice!alice@10.1.1.1 ACCOUNT alice".to_string()],
            "seed {seed}"
        );

        let account = |name: &str, id: u64, flags: Option<u64>| InjectOp::Account {
            session: sa,
            account: name.into(),
            id,
            flags,
        };
        let flags = w.inject("h1", account("alice", 42, Some(3))).expect("h1");
        let rename = w.inject("h1", account("other", 0, Some(5))).expect("h1");
        let remote = w.inject("h2", account("alice", 0, Some(6))).expect("h2");
        w.run_for_ms(1_000);
        assert!(
            matches!(
                w.inject_outcome(flags),
                Some(InjectOutcome::Confirmed { .. })
            ),
            "seed {seed}"
        );
        assert_eq!(
            w.inject_outcome(rename),
            Some(InjectOutcome::Refused {
                reason: "account already set".into()
            }),
            "seed {seed}"
        );
        assert!(
            matches!(
                w.inject_outcome(remote),
                Some(InjectOutcome::Refused { .. })
            ),
            "seed {seed}: only the owner's server changes the account"
        );
        let flags = w.inject("h1", account("alice", 0, Some(9))).expect("h1");
        w.run_for_ms(1_000);
        assert!(
            matches!(
                w.inject_outcome(flags),
                Some(InjectOutcome::Confirmed { .. })
            ),
            "seed {seed}"
        );
        for n in HUBS {
            let state = w.server(n).expect("alive").state();
            let user = &state.users[&sa];
            assert_eq!(user.account.as_deref(), Some("alice"), "seed {seed}: {n}");
            assert_eq!(
                user.account_meta,
                AccountMeta { id: 42, flags: 9 },
                "seed {seed}: {n}"
            );
        }
        assert!(w.client_take_lines(b).is_empty(), "seed {seed}");
        assert!(w.client_take_lines(a).is_empty(), "seed {seed}");
        assert_eq!(
            ask(&mut w, a, "AUTHENTICATE PLAIN"),
            vec![":h1.simnet 907 alice :You have already authenticated using SASL".to_string()],
            "seed {seed}"
        );
    }
}
