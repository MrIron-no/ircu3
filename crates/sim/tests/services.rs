//! Service members over the simulated mesh (docs/design/service-members.md): a `FakeService` on member `x`
//! (role `service`, zero votes, linked to h1) introduces its pseudo-user X, echoes a private message, sets an account,
//! issues a G-line and is refused an out-of-scope jupe; its pseudo-user disappears on the side of a split without it
//! and comes back at the heal; a crash removes it everywhere and a restart re-introduces it. A registration check
//! naming `x` and SASL sent to `x` (PLAIN, EXTERNAL, a wrong password, `x` unreachable, a reply from another member)
//! go through the same member. Runs are deterministic per seed.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use ircu3_core::ids::{ServerId, SessionId};
use ircu3_core::netconfig::{self, NetConfig};
use ircu3_core::regcheck::{CheckHold, CheckKind, OnUnreachable, RegCheck};
use ircu3_core::service::{Scope, ServiceGrant};
use ircu3_core::sline::{SlineConfig, SlineTypes};
use ircu3_core::state::UserModes;
use ircu3_irc::server::{ConnId, ServiceEvent, ServiceInput};
use ircu3_node::config::{LinkSpec, Member, NetworkConfig, NodeConfig, Role};
use std::collections::BTreeMap;

use ircu3_core::event::{ChanFlag, ModeChange, ServiceAct};
use ircu3_node::io::{InjectOp, Input, MsgKind, MsgTarget, Output, RequestId};
use ircu3_sim::net::Impairment;
use ircu3_sim::service::FakeService;
use ircu3_sim::{BOOT_MS, InjectOutcome, SimNodeSpec, World, WorldOptions, seed_range_capped};

const SECRET: [u8; 32] = [7; 32];
const HUBS: [&str; 3] = ["h1", "h2", "h3"];
const X: SessionId = SessionId(0x5e_0001);
const HOUR_MS: u64 = 3_600_000;

fn network() -> NetworkConfig {
    let member = |name: &str, id: u32, role: Role| Member {
        name: name.into(),
        id: ServerId(id),
        role,
        address: (role != Role::Service).then(|| format!("{name}:7000")),
        cert_sha256: vec!["0".repeat(64)],
        key_sha256: Vec::new(),
        votes: None,
        client_address: None,
    };
    let link = |a: &str, b: &str| LinkSpec {
        a: a.into(),
        b: b.into(),
    };
    NetworkConfig {
        name: "simnet".into(),
        casemapping: "rfc1459".into(),
        members: vec![
            member("h1", 1, Role::Hub),
            member("h2", 2, Role::Hub),
            member("h3", 3, Role::Hub),
            member("x", 9, Role::Service),
            member("y", 10, Role::Service),
        ],
        links: vec![
            link("h1", "h2"),
            link("h1", "h3"),
            link("h2", "h3"),
            link("x", "h1"),
            link("y", "h3"),
        ],
    }
}

fn node_config(name: &str, id: u32) -> NodeConfig {
    let mut config = NodeConfig::with_defaults(name, ServerId(id), network());
    config.admin_key = Some(netconfig::public_key(&SECRET));
    // These tests check IRCu's outcome of a split: the Netsplit right after the Partition, not after the stage 2
    // timer (`lag.rs` and `soft_split.rs` cover the timer).
    config.netsplit_delay_ms = Some(0);
    config
}

fn ids() -> [(&'static str, u32); 5] {
    [("h1", 1), ("h2", 2), ("h3", 3), ("x", 9), ("y", 10)]
}

fn x_grant() -> ServiceGrant {
    ServiceGrant {
        nicks: vec!["X".into()],
        gline_max_ms: HOUR_MS,
        umodes: "ik".into(),
        ..ServiceGrant::new(
            "x",
            &[
                Scope::Pseudo,
                Scope::AccountSet,
                Scope::Gline,
                Scope::UserKill,
                Scope::QueryAnswer,
                Scope::SaslAnswer,
                Scope::ChannelOpmode,
                Scope::ChannelClearmode,
                Scope::Wallops,
                Scope::ServerNotice,
            ],
        )
    }
}

/// h1-h3 meshed, services x (on h1) and y (on h3), the signed config with their grants (`checks`: the
/// registration checks it carries).
fn world(seed: u64, options: WorldOptions, checks: Vec<RegCheck>) -> World {
    world_with(seed, options, checks, default_grants(), None)
}

/// The grants of [`world`]: x's, then y's.
fn default_grants() -> Vec<ServiceGrant> {
    vec![
        x_grant(),
        ServiceGrant {
            nicks: vec!["Y".into()],
            ..ServiceGrant::new("y", &[Scope::Pseudo, Scope::SaslAnswer])
        },
    ]
}

/// [`world`] with the grants `grants` (x's first) and the `[sline]` table `sline`.
fn world_with(
    seed: u64,
    options: WorldOptions,
    checks: Vec<RegCheck>,
    grants: Vec<ServiceGrant>,
    sline: Option<SlineConfig>,
) -> World {
    world_configured(seed, options, checks, grants, sline, node_config)
}

/// [`world_with`] with each node's config made by `config` (name, id).
fn world_configured(
    seed: u64,
    options: WorldOptions,
    checks: Vec<RegCheck>,
    grants: Vec<ServiceGrant>,
    sline: Option<SlineConfig>,
    config: fn(&str, u32) -> NodeConfig,
) -> World {
    world_tweaked(seed, options, checks, grants, sline, config, |_| {})
}

/// [`world_configured`] with the signed network config changed by `tweak` before it is proposed.
fn world_tweaked(
    seed: u64,
    options: WorldOptions,
    checks: Vec<RegCheck>,
    grants: Vec<ServiceGrant>,
    sline: Option<SlineConfig>,
    config: fn(&str, u32) -> NodeConfig,
    tweak: fn(&mut NetConfig),
) -> World {
    let specs = ids()
        .iter()
        .map(|(n, id)| SimNodeSpec {
            name: n.to_string(),
            config: config(n, *id),
        })
        .collect();
    let links = network()
        .links
        .iter()
        .map(|l| (l.a.clone(), l.b.clone()))
        .collect();
    let mut w = World::with_options(seed, specs, links, options);
    w.run_for_ms(BOOT_MS + 5_000);
    let mut c: NetConfig = network().to_net_config(1, netconfig::public_key(&SECRET));
    for m in &mut c.members {
        if m.role == netconfig::NetRole::Service {
            m.address = None;
        }
    }
    c.services = grants;
    c.registration_checks = checks;
    c.sline = sline;
    tweak(&mut c);
    assert_eq!(c.check_at(ircu3_core::rules::SUPPORTED_MAX_RULES), Ok(()));
    let request = RequestId(1 << 40);
    w.input(
        "h1",
        Input::ProposeNetworkConfig {
            request,
            signature: c.sign(&SECRET),
            config: c,
            expect_head: None,
        },
    )
    .expect("known node");
    w.run_for_ms(3_000);
    assert!(
        w.outputs_for(request)
            .iter()
            .any(|o| matches!(o, Output::Created { .. })),
        "seed {seed}: {:?}",
        w.outputs_for(request)
    );
    for (n, _) in ids() {
        let server = w.server(n).expect("alive");
        assert_eq!(
            server.is_service(),
            n == "x" || n == "y",
            "seed {seed}: {n}"
        );
    }
    w
}

/// Short partitions, as a test network reported them: h1 and the service member x on one side, h2 and h3 (and y) on
/// the other, cut apart by a firewall (black holes, no reset) for 5 s, five times within 15 minutes. A cut that
/// short closes no link (the Ping timeout is twice `ping_freq`, 180 s), so it never counts for flap damping: after
/// each heal every link carries traffic again within seconds, none is held down, and X, x's pseudo-user, is seen
/// from the far side right away (it stays shown through the soft split and answers again). Before, each cut closed
/// the links as idle, and from the second one on flap damping held them down for minutes, with X gone from the far
/// side meanwhile.
#[test]
fn short_partitions_cutting_off_a_service_member_hold_no_link_down() {
    const MS: u64 = 1_000_000;
    // The stage 2 timer as configured in production (not the immediate netsplit of the other tests here).
    let soft = |name: &str, id: u32| NodeConfig {
        netsplit_delay_ms: None,
        ..node_config(name, id)
    };
    for seed in seed_range_capped(2) {
        let grants = vec![
            x_grant(),
            ServiceGrant {
                nicks: vec!["Y".into()],
                ..ServiceGrant::new("y", &[Scope::Pseudo, Scope::SaslAnswer])
            },
        ];
        let mut w = world_configured(
            seed,
            WorldOptions::default(),
            Vec::new(),
            grants,
            None,
            soft,
        );
        w.attach_fake_service(
            "x",
            FakeService {
                echo: true,
                ..FakeService::default()
            },
        );
        let r = introduce_x(&mut w);
        w.run_for_ms(1_000);
        assert!(confirmed(&w, r), "seed {seed}: {:?}", w.inject_outcome(r));
        let (a, _) = client(&mut w, "h2", "alice", "10.2.2.2");
        let links_up = |w: &World| {
            [("h1", 2), ("h1", 3)].iter().all(|(n, peer)| {
                w.snapshot(n).is_some_and(|s| {
                    s.links
                        .iter()
                        .any(|l| l.peer == ServerId(*peer) && l.established)
                })
            })
        };
        for round in 0..5 {
            let what = format!("seed {seed} round {round}");
            let start = w.now().mono_ns;
            let cut = Impairment {
                blackhole_until_ns: start + 5_000 * MS,
                ..Impairment::default()
            };
            for far in ["h2", "h3"] {
                w.impair_link("h1", far, cut);
            }
            w.run_for_ms(5_000);
            // The black holes end by themselves: within a few seconds the links carry traffic, X answers alice and
            // every hub holds X.
            let mut back = None;
            for step in 1..=20u64 {
                w.run_for_ms(500);
                let lines = ask(&mut w, a, "PRIVMSG X :hello");
                if links_up(&w)
                    && has(&lines, "NOTICE alice :echo: hello")
                    && HUBS.iter().all(|n| knows_x(&w, n))
                {
                    back = Some(step * 1_000);
                    break;
                }
            }
            let back = back.unwrap_or_else(|| panic!("{what}: not back within 20 s"));
            assert!(back <= 10_000, "{what}: back after {back} ms");
            for (n, _) in ids() {
                let c = w.snapshot(n).expect("alive").counters;
                assert_eq!(c.flap_holds, 0, "{what}: {n} held a link down");
                assert_eq!(c.links_held_down, 0, "{what}: {n} refused a link");
            }
            // Five cuts within 15 minutes.
            let spent = (w.now().mono_ns - start) / MS;
            w.run_for_ms(170_000u64.saturating_sub(spent));
        }
    }
}

fn introduce_x(w: &mut World) -> RequestId {
    w.inject("x", introduce_op()).expect("x")
}

/// The introduction of X.
fn introduce_op() -> InjectOp {
    InjectOp::Introduce {
        account_id: 0,
        account_flags: 0,
        tls_fingerprint: None,
        session: X,
        nick: "X".into(),
        ident: "cservice".into(),
        host: "undernet.org".into(),
        ip: "127.0.0.1".into(),
        realname: "For help type: /msg X help".into(),
        account: None,
        umodes: UserModes {
            chserv: true,
            ..UserModes::default()
        },
        // `+z`, as `ServiceCore` introduces a pseudo-user by default.
        tls: true,
        invisible: false,
        hydra: None,
    }
}

fn confirmed(w: &World, r: RequestId) -> bool {
    matches!(w.inject_outcome(r), Some(InjectOutcome::Confirmed { .. }))
}

fn refused(w: &World, r: RequestId) -> Option<String> {
    match w.inject_outcome(r) {
        Some(InjectOutcome::Refused { reason }) => Some(reason),
        _ => None,
    }
}

fn client(w: &mut World, node: &str, nick: &str, ip: &str) -> (ConnId, SessionId) {
    let conn = w.client_open_from(node, Some(ip));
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

fn ask(w: &mut World, conn: ConnId, command: &str) -> Vec<String> {
    w.client_take_lines(conn);
    w.client_send(conn, format!("{command}\r\n").as_bytes());
    w.run_for_ms(500);
    w.assert_summaries_match();
    w.client_take_lines(conn)
}

fn has(lines: &[String], needle: &str) -> bool {
    lines.iter().any(|l| l.contains(needle))
}

fn knows_x(w: &World, node: &str) -> bool {
    w.server(node)
        .is_some_and(|s| s.state().users.contains_key(&X))
}

#[test]
fn a_service_member_acts_within_its_grant_through_splits_and_restarts() {
    for seed in seed_range_capped(3) {
        let mut w = world(seed, WorldOptions::default(), Vec::new());
        w.attach_fake_service(
            "x",
            FakeService {
                echo: true,
                ..FakeService::default()
            },
        );
        // No clients on a service member.
        let c = w.client_open_from("x", Some("10.9.9.9"));
        w.run_for_ms(100);
        assert!(w.client_closed(c).is_some(), "seed {seed}");

        // X arrives everywhere.
        let r = introduce_x(&mut w);
        w.run_for_ms(1_000);
        assert!(confirmed(&w, r), "seed {seed}: {:?}", w.inject_outcome(r));
        for n in HUBS {
            assert!(knows_x(&w, n), "seed {seed}: X on {n}");
        }
        // A nick outside the grant is refused at once.
        let bad = w
            .inject(
                "x",
                InjectOp::NickChange {
                    session: X,
                    nick: "Chanserv".into(),
                },
            )
            .expect("x");
        w.run_for_ms(200);
        assert_eq!(
            refused(&w, bad).as_deref(),
            Some("service: nick not granted"),
            "seed {seed}"
        );

        // A message to X is answered (the echo of the FakeService), plain and in the secure nick@server form.
        let (a, alice) = client(&mut w, "h2", "alice", "10.2.2.2");
        let lines = ask(&mut w, a, "PRIVMSG X :hello");
        assert!(
            has(&lines, "NOTICE alice :echo: hello"),
            "seed {seed}: {lines:?}"
        );
        let lines = ask(&mut w, a, "PRIVMSG X@x.simnet :secret");
        assert!(
            has(&lines, "NOTICE alice :echo: secret"),
            "seed {seed}: {lines:?}"
        );
        assert!(
            w.service_events("x").iter().any(|e| matches!(
                e,
                ServiceEvent::Message { message, .. }
                    if matches!(message.target, ircu3_node::io::MsgTarget::Directed { .. })
            )),
            "seed {seed}"
        );

        // An account name `UserAccount` would not take (longer than ACCOUNTLEN, or outside IRCu's account
        // characters) is refused at once, in a login and in an introduction.
        let long = w
            .inject(
                "x",
                InjectOp::Account {
                    session: alice,
                    account: "abcdefghijklm".into(),
                    id: 7,
                    flags: None,
                },
            )
            .expect("x");
        let mut pseudo = introduce_op();
        if let InjectOp::Introduce {
            session, account, ..
        } = &mut pseudo
        {
            *session = SessionId(0x5e7);
            *account = Some("bad name".into());
        }
        let spaced = w.inject("x", pseudo).expect("x");
        w.run_for_ms(200);
        for r in [long, spaced] {
            assert_eq!(
                refused(&w, r).as_deref(),
                Some(ircu3_node::node::INVALID_ACCOUNT_REFUSED),
                "seed {seed}"
            );
        }
        for n in HUBS {
            let state = w.server(n).expect("alive").state();
            assert_eq!(state.users[&alice].account, None, "seed {seed}: {n}");
            assert!(
                !state.users.contains_key(&SessionId(0x5e7)),
                "seed {seed}: {n}"
            );
        }

        // account.set: alice (a user of h2) gets her account from the service.
        let r = w
            .inject(
                "x",
                InjectOp::Account {
                    session: alice,
                    account: "alice".into(),
                    id: 7,
                    flags: None,
                },
            )
            .expect("x");
        w.run_for_ms(1_000);
        assert!(confirmed(&w, r), "seed {seed}");
        for n in HUBS {
            let user = &w.server(n).expect("alive").state().users[&alice];
            assert_eq!(user.account.as_deref(), Some("alice"), "seed {seed}: {n}");
        }

        // gline within the cap removes a drone; over the cap is refused; a jupe is out of scope.
        let (_, drone) = client(&mut w, "h3", "drone", "10.6.6.6");
        let now = w.node_time("x").expect("x").wall_ms;
        let gline = |expire| InjectOp::Gline {
            session: X,
            mask: "*@10.6.6.6".into(),
            reason: "drones".into(),
            expire_ms: expire,
            lifetime_ms: 0,
            active: Some(true),
        };
        let over = w.inject("x", gline(now + 2 * HOUR_MS)).expect("x");
        let ok = w.inject("x", gline(now + HOUR_MS / 2)).expect("x");
        let jupe = w
            .inject(
                "x",
                InjectOp::Jupe {
                    session: X,
                    server: "evil.example.net".into(),
                    reason: "no".into(),
                    expire_ms: now + HOUR_MS,
                    active: true,
                },
            )
            .expect("x");
        w.run_for_ms(1_000);
        assert_eq!(
            refused(&w, over).as_deref(),
            Some("service: g-line longer than the granted cap"),
            "seed {seed}"
        );
        assert_eq!(
            refused(&w, jupe).as_deref(),
            Some("service: missing scope jupe"),
            "seed {seed}"
        );
        assert!(confirmed(&w, ok), "seed {seed}");
        for n in HUBS {
            let state = w.server(n).expect("alive").state();
            assert!(!state.users.contains_key(&drone), "seed {seed}: {n}");
            assert!(state.jupes.is_empty(), "seed {seed}: {n}");
        }

        // Split with the service on the minority side: X disappears on the other side, and comes back at the heal.
        w.partition(&[
            vec!["h1".to_string(), "x".to_string()],
            vec!["h2".to_string(), "h3".to_string(), "y".to_string()],
        ]);
        w.run_for_ms(15_000);
        assert!(!knows_x(&w, "h2"), "seed {seed}: X split away on h2");
        assert!(knows_x(&w, "h1"), "seed {seed}: X stays with its side");
        w.heal();
        w.run_for_ms(15_000);
        for n in HUBS {
            assert!(knows_x(&w, n), "seed {seed}: X back on {n}");
        }
        let lines = ask(&mut w, a, "PRIVMSG X :again");
        assert!(
            has(&lines, "NOTICE alice :echo: again"),
            "seed {seed}: {lines:?}"
        );

        // A crash: X goes everywhere; the restarted service re-introduces it.
        w.kill("x");
        w.run_for_ms(15_000);
        for n in HUBS {
            assert!(!knows_x(&w, n), "seed {seed}: X gone from {n}");
        }
        w.restart("x", node_config("x", 9));
        w.run_for_ms(10_000);
        let r = introduce_x(&mut w);
        w.run_for_ms(1_000);
        assert!(confirmed(&w, r), "seed {seed}: {:?}", w.inject_outcome(r));
        for n in HUBS {
            assert!(knows_x(&w, n), "seed {seed}: X re-introduced on {n}");
        }
        // Quorum and rules never waited for the services; refusals were counted where the events applied (none
        // reached the log: the node refused them first).
        let counters = w.snapshot("h2").expect("h2").counters;
        assert_eq!(counters.service_refused, 0, "seed {seed}");
    }
}

fn limits_check() -> RegCheck {
    RegCheck {
        name: "drones".into(),
        server: "x.simnet".into(),
        kind: CheckKind::Dronecheck,
        hold: CheckHold::Soft,
        timeout_ms: 5_000,
        wait_for_sasl: true,
        on_unreachable: OnUnreachable::Accept,
        query: None,
    }
}

#[test]
fn a_registration_check_is_answered_by_the_service_member() {
    for seed in seed_range_capped(3) {
        let mut w = world(seed, WorldOptions::default(), vec![limits_check()]);
        w.attach_fake_service(
            "x",
            FakeService {
                check_reply: Some("NO Drones are not welcome".into()),
                ..FakeService::default()
            },
        );
        let c = w.client_open_from("h2", Some("10.6.6.7"));
        w.client_send(c, b"NICK drone\r\nUSER drone 0 * :drone\r\n");
        w.run_for_ms(1_000);
        let lines = w.client_take_lines(c);
        assert!(
            has(&lines, "Drones are not welcome"),
            "seed {seed}: {lines:?}"
        );
        assert!(w.client_closed(c).is_some(), "seed {seed}");
        let query = w.service_events("x").iter().find_map(|e| match e {
            ServiceEvent::Check { query, .. } => Some(query.clone()),
            _ => None,
        });
        assert_eq!(
            query.as_deref(),
            Some("CHECK drone drone 10.6.6.7 10.6.6.7 * :drone"),
            "seed {seed}"
        );
        w.fake_service_mut("x").expect("x").check_reply = Some("OK".into());
        let (_, _) = client(&mut w, "h3", "human", "10.6.6.8");
        // The service gone: the soft check accepts (iauthd-c's unlinked server).
        w.kill("x");
        w.run_for_ms(15_000);
        let (_, _) = client(&mut w, "h2", "later", "10.6.6.9");
    }
}

fn sasl_options() -> WorldOptions {
    WorldOptions {
        sasl_service: Some("x".into()),
        ..WorldOptions::default()
    }
}

fn fake_accounts() -> FakeService {
    let mut f = FakeService::default();
    f.accounts
        .insert("alice".into(), ("alice-secret".into(), 41));
    f.certs.insert("ab".repeat(32), "alice".into());
    f
}

/// `CAP REQ :sasl`, NICK and USER, without `CAP END`.
fn sasl_client(w: &mut World, node: &str, nick: &str, cert: Option<&str>) -> ConnId {
    let c = w.client_open_cert(node, None, cert.is_some(), cert);
    w.client_send(
        c,
        format!("CAP REQ :sasl\r\nNICK {nick}\r\nUSER {nick} 0 * :{nick}\r\n").as_bytes(),
    );
    w.run_for_ms(300);
    w.client_take_lines(c);
    c
}

fn plain(w: &mut World, c: ConnId, user: &str, password: &str) -> Vec<String> {
    ask(w, c, "AUTHENTICATE PLAIN");
    let payload = BASE64.encode(format!("{user}\0{user}\0{password}"));
    w.client_send(c, format!("AUTHENTICATE {payload}\r\n").as_bytes());
    w.run_for_ms(1_000);
    w.client_take_lines(c)
}

#[test]
fn sasl_goes_to_the_service_member_and_fails_closed() {
    for seed in seed_range_capped(3) {
        let mut w = world(seed, sasl_options(), Vec::new());
        w.attach_fake_service("x", fake_accounts());
        // PLAIN, right password: logged in with the service's account (and its id replicated).
        let c = sasl_client(&mut w, "h2", "alice", None);
        let lines = plain(&mut w, c, "alice", "alice-secret");
        assert!(has(&lines, " 903 alice "), "seed {seed}: {lines:?}");
        let lines = ask(&mut w, c, "CAP END");
        // `900` waits for registration (the mask is known then).
        assert!(
            has(&lines, " alice :You are now logged in as alice"),
            "seed {seed}: {lines:?}"
        );
        assert!(has(&lines, " 001 alice "), "seed {seed}: {lines:?}");
        w.run_for_ms(1_000);
        let session = w.server("h2").and_then(|s| s.session_of(c)).expect("alice");
        let user = &w.server("h3").expect("h3").state().users[&session];
        assert_eq!(user.account.as_deref(), Some("alice"), "seed {seed}");
        assert_eq!(user.account_meta.id, 41, "seed {seed}");
        assert!(
            w.service_events("x")
                .iter()
                .any(|e| matches!(e, ServiceEvent::Sasl { .. })),
            "seed {seed}"
        );
        // An empty authzid: refused as the policy backend refuses it, without asking the service.
        let asked = w.service_events("x").len();
        let c = sasl_client(&mut w, "h2", "noauthz", None);
        ask(&mut w, c, "AUTHENTICATE PLAIN");
        let payload = BASE64.encode("\0alice\0alice-secret");
        let lines = ask(&mut w, c, &format!("AUTHENTICATE {payload}"));
        assert!(has(&lines, " 904 noauthz "), "seed {seed}: {lines:?}");
        assert_eq!(w.service_events("x").len(), asked, "seed {seed}");
        // A wrong password: 904.
        let c = sasl_client(&mut w, "h3", "mallory", None);
        let lines = plain(&mut w, c, "alice", "guess");
        assert!(has(&lines, " 904 mallory "), "seed {seed}: {lines:?}");
        // EXTERNAL with the certificate the service knows.
        let cert = "ab".repeat(32);
        let c = sasl_client(&mut w, "h1", "carol", Some(&cert));
        ask(&mut w, c, "AUTHENTICATE EXTERNAL");
        let lines = ask(&mut w, c, "AUTHENTICATE +");
        assert!(has(&lines, " 903 carol "), "seed {seed}: {lines:?}");
        let lines = ask(&mut w, c, "CAP END");
        assert!(
            has(&lines, " alice :You are now logged in"),
            "seed {seed}: {lines:?}"
        );

        // A reply from another member (y, which holds sasl.answer too) is not taken: x stays silent, y answers x's
        // query id, and the client fails at the timeout.
        w.fake_service_mut("x").expect("x").mute_sasl = true;
        let c = sasl_client(&mut w, "h3", "eve", None);
        plain(&mut w, c, "alice", "alice-secret");
        let (from, id) = w
            .service_events("x")
            .iter()
            .rev()
            .find_map(|e| match e {
                ServiceEvent::Sasl { from, id, .. } => Some((*from, *id)),
                _ => None,
            })
            .expect("asked x");
        w.service_input(
            "y",
            ServiceInput::SaslReply {
                to: from,
                id,
                verdict: ircu3_irc::remote::SaslVerdict::Success {
                    account: "alice".into(),
                    account_id: 41,
                    account_flags: 0,
                },
            },
        )
        .expect("y");
        w.run_for_ms(12_000);
        let lines = w.client_take_lines(c);
        assert!(has(&lines, " 904 eve "), "seed {seed}: {lines:?}");
        assert!(!has(&lines, " 903 "), "seed {seed}: {lines:?}");

        // An exchange pending at a hot reload of the asking server goes on in the new process (the blob carries it):
        // x answers after the handover and the client is logged in.
        let c = sasl_client(&mut w, "h3", "dora", None);
        plain(&mut w, c, "alice", "alice-secret");
        let (from, id, request) = w
            .service_events("x")
            .iter()
            .rev()
            .find_map(|e| match e {
                ServiceEvent::Sasl { from, id, request } => Some((*from, *id, request.clone())),
                _ => None,
            })
            .expect("asked x");
        w.handover("h3").expect("handover");
        let verdict = fake_accounts().verdict(&request);
        w.service_input(
            "x",
            ServiceInput::SaslReply {
                to: from,
                id,
                verdict,
            },
        )
        .expect("x");
        w.run_for_ms(1_000);
        let lines = w.client_take_lines(c);
        assert!(has(&lines, " 903 dora "), "seed {seed}: {lines:?}");

        // x unreachable: fail closed, never another backend.
        w.fake_service_mut("x").expect("x").mute_sasl = false;
        w.kill("x");
        w.run_for_ms(15_000);
        let c = sasl_client(&mut w, "h2", "bob", None);
        let lines = plain(&mut w, c, "alice", "alice-secret");
        assert!(has(&lines, " 904 bob "), "seed {seed}: {lines:?}");
    }
}

/// Rules activation never waits for a service member: with x advertising only rules 1 and every other member the
/// next version, h1-h3 still activate the next version.
#[test]
fn a_lagging_service_member_does_not_hold_rules_activation() {
    let next = ircu3_core::rules::UNRELEASED_MAX_RULES;
    let mut specs: Vec<SimNodeSpec> = ids()
        .iter()
        .map(|(n, id)| SimNodeSpec {
            name: n.to_string(),
            config: node_config(n, *id),
        })
        .collect();
    for s in &mut specs {
        if s.name != "x" {
            s.config.allow_unreleased_rules = true;
            s.config.max_rules_version = next;
        } else {
            s.config.max_rules_version = ircu3_core::rules::INITIAL_RULES;
        }
    }
    let links = network()
        .links
        .iter()
        .map(|l| (l.a.clone(), l.b.clone()))
        .collect();
    let mut w = World::new(1, specs, links);
    w.run_for_ms(BOOT_MS + 5_000);
    for n in HUBS {
        assert_eq!(w.snapshot(n).expect("node").rules_version, next, "{n}");
    }
}

/// A member that is down while the others partition it away and apply a config, then starts again: it joins on a
/// branch that never saw that `Partition` and applies the same config event there, with a quorum proof of its own.
/// The heal merges both branches; the config stays one `Signed` entry on its parent, with no `Merged` entry
/// reconciling it with itself. Holds for the service member x as for the hub h2.
#[test]
fn a_config_applied_while_a_member_was_down_stays_one_chain_entry() {
    for seed in seed_range_capped(3) {
        for (down, id) in [("x", 9), ("h2", 2)] {
            let mut w = world(seed, WorldOptions::default(), Vec::new());
            w.kill(down);
            w.run_for_ms(20_000);
            let mut c = w
                .server("h1")
                .and_then(|s| s.state().network.clone())
                .expect("config");
            c.version = 2;
            c.registration_checks = vec![limits_check()];
            let request = RequestId((1 << 40) + 1);
            w.input(
                "h1",
                Input::ProposeNetworkConfig {
                    request,
                    signature: c.sign(&SECRET),
                    config: c.clone(),
                    expect_head: None,
                },
            )
            .expect("h1");
            w.run_for_ms(3_000);
            w.restart(down, node_config(down, id));
            w.run_for_ms(15_000);
            for (n, _) in ids() {
                let state = w.server(n).expect("alive").state();
                let chain: Vec<(u64, bool)> = state
                    .network_chain
                    .iter()
                    .map(|e| {
                        (
                            e.version(),
                            matches!(e, netconfig::ChainEntry::Signed { .. }),
                        )
                    })
                    .collect();
                assert_eq!(
                    chain,
                    [(1, true), (2, true)],
                    "seed {seed}: {down} down, {n}"
                );
                assert_eq!(
                    state.network.as_ref(),
                    Some(&c),
                    "seed {seed}: {down} down, {n}"
                );
            }
        }
    }
}

fn server_act(w: &mut World, node: &str, act: ServiceAct) -> RequestId {
    w.inject(node, InjectOp::ServiceAct { act, by: None })
        .expect("node")
}

/// The service member acts as its server, with no pseudo-user: `OPMODE` and `CLEARMODE` shown from a server name as
/// the border's server-sourced `OPMODE` is (no `nick!user@host`), a refused `MODE` without `channel.mode`, the act
/// refused from an ordinary member; a server `NOTICE` to a user and a server `WALLOPS`, both from `x.simnet`, and a
/// server notice refused to a service without `server.notice`.
#[test]
fn a_service_member_acts_and_speaks_as_its_server() {
    for seed in seed_range_capped(3) {
        let mut w = world(seed, WorldOptions::default(), Vec::new());
        w.attach_fake_service("x", FakeService::default());
        let (a, alice) = client(&mut w, "h2", "alice", "10.2.2.2");
        ask(&mut w, a, "JOIN #chan");
        ask(&mut w, a, "MODE alice +w");
        w.run_for_ms(500);
        w.client_take_lines(a);

        let r = server_act(
            &mut w,
            "x",
            ServiceAct::OpMode {
                channel: "#chan".into(),
                changes: vec![ModeChange::Flag {
                    flag: ChanFlag::Moderated,
                    on: true,
                }],
            },
        );
        w.run_for_ms(1_000);
        assert!(confirmed(&w, r), "seed {seed}: {:?}", w.inject_outcome(r));
        let lines = w.client_take_lines(a);
        let line = lines
            .iter()
            .find(|l| l.contains(" MODE #chan +m"))
            .unwrap_or_else(|| panic!("seed {seed}: {lines:?}"));
        let prefix = line.split(' ').next().unwrap_or_default();
        assert!(
            !prefix.contains('!'),
            "seed {seed}: a server source: {line}"
        );
        assert!(
            w.server("h3").expect("h3").state().channels["#chan"]
                .modes
                .moderated
        );

        let r = server_act(
            &mut w,
            "x",
            ServiceAct::ClearMode {
                channel: "#chan".into(),
                modes: "m".into(),
            },
        );
        w.run_for_ms(1_000);
        assert!(confirmed(&w, r), "seed {seed}");
        assert!(
            !w.server("h3").expect("h3").state().channels["#chan"]
                .modes
                .moderated
        );
        let lines = w.client_take_lines(a);
        assert!(has(&lines, " MODE #chan -m"), "seed {seed}: {lines:?}");

        let r = server_act(
            &mut w,
            "x",
            ServiceAct::Mode {
                channel: "#chan".into(),
                changes: vec![ModeChange::Flag {
                    flag: ChanFlag::InviteOnly,
                    on: true,
                }],
            },
        );
        w.run_for_ms(200);
        assert_eq!(
            refused(&w, r).as_deref(),
            Some("service: missing scope channel.mode"),
            "seed {seed}"
        );
        let r = server_act(
            &mut w,
            "h1",
            ServiceAct::ClearMode {
                channel: "#chan".into(),
                modes: "o".into(),
            },
        );
        w.run_for_ms(200);
        assert_eq!(
            refused(&w, r).as_deref(),
            Some("service: not a service member"),
            "seed {seed}"
        );

        w.service_input(
            "x",
            ServiceInput::ServerSend {
                target: MsgTarget::User(alice),
                kind: MsgKind::Notice,
                text: "hello from the server".into(),
                tags: BTreeMap::new(),
            },
        )
        .expect("x");
        w.service_input(
            "x",
            ServiceInput::ServerSend {
                target: MsgTarget::Broadcast,
                kind: MsgKind::Wallops,
                text: "maintenance".into(),
                tags: BTreeMap::new(),
            },
        )
        .expect("x");
        w.run_for_ms(1_000);
        let lines = w.client_take_lines(a);
        assert!(
            has(&lines, ":x.simnet NOTICE alice :hello from the server"),
            "seed {seed}: {lines:?}"
        );
        assert!(
            has(&lines, ":x.simnet WALLOPS :* maintenance"),
            "seed {seed}: {lines:?}"
        );
        // y has no server.notice.
        w.service_input(
            "y",
            ServiceInput::ServerSend {
                target: MsgTarget::User(alice),
                kind: MsgKind::Notice,
                text: "nope".into(),
                tags: BTreeMap::new(),
            },
        )
        .expect("y");
        w.run_for_ms(500);
        assert!(
            w.service_events("y")
                .iter()
                .any(|e| matches!(e, ServiceEvent::Refused { reason, .. } if reason == "missing scope server.notice")),
            "seed {seed}"
        );
        assert!(!has(&w.client_take_lines(a), "nope"), "seed {seed}");
    }
}

/// `name@x.simnet` with no pseudo-user `name` reaches the service, which decides: a known stealth name takes it
/// silently, an unknown one answers `401`; with the service gone the sender gets `402`; a NOTICE is never answered.
#[test]
fn name_at_a_service_reaches_it_without_a_pseudo_user() {
    for seed in seed_range_capped(3) {
        let mut w = world(seed, WorldOptions::default(), Vec::new());
        let mut fake = FakeService::default();
        fake.stealth.insert("stealth".into());
        w.attach_fake_service("x", fake);
        let (a, alice) = client(&mut w, "h2", "alice", "10.2.2.2");
        let lines = ask(&mut w, a, "PRIVMSG Stealth@x.simnet :secret command");
        assert!(lines.is_empty(), "seed {seed}: {lines:?}");
        let got = w.service_events("x").iter().find_map(|e| match e {
            ServiceEvent::Directed {
                sender,
                nick,
                name,
                kind,
                text,
                ..
            } => Some((*sender, nick.clone(), name.clone(), *kind, text.clone())),
            _ => None,
        });
        assert_eq!(
            got,
            Some((
                alice,
                "alice".to_string(),
                "Stealth@x.simnet".to_string(),
                MsgKind::Privmsg,
                "secret command".to_string()
            )),
            "seed {seed}"
        );
        let lines = ask(&mut w, a, "PRIVMSG nobody@x.simnet :hi");
        assert!(
            has(&lines, " 401 alice nobody@x.simnet :No such nick"),
            "seed {seed}: {lines:?}"
        );
        let lines = ask(&mut w, a, "NOTICE nobody@x.simnet :hi");
        assert!(lines.is_empty(), "seed {seed}: {lines:?}");
        // Not a service: the plain 401 as before.
        let lines = ask(&mut w, a, "PRIVMSG nobody@h1.simnet :hi");
        assert!(has(&lines, " 401 alice "), "seed {seed}: {lines:?}");
        // The service gone.
        w.kill("x");
        w.run_for_ms(15_000);
        w.client_take_lines(a);
        w.client_send(a, b"PRIVMSG stealth@x.simnet :hi\r\n");
        w.run_for_ms(11_000);
        let lines = w.client_take_lines(a);
        assert!(
            has(&lines, " 402 alice x.simnet :No such server"),
            "seed {seed}: {lines:?}"
        );
    }
}

/// x with every scope a channel and operator service uses from its server: kills, G-lines, jupes, kicks, topics,
/// invites, server messages, and the spam filter's `sline`.
fn wide_x_grant() -> ServiceGrant {
    ServiceGrant {
        scopes: x_grant()
            .scopes
            .with(Scope::ChannelKick)
            .with(Scope::ChannelTopic)
            .with(Scope::ChannelInvite)
            .with(Scope::ChannelMode)
            .with(Scope::Jupe)
            .with(Scope::Sline),
        ..x_grant()
    }
}

/// [`world`] with x's wide grant and an `[sline]` table holding messages `hold_timeout` seconds.
fn wide_world(seed: u64, hold_timeout: u32) -> World {
    let grants = vec![
        wide_x_grant(),
        ServiceGrant {
            nicks: vec!["Y".into()],
            ..ServiceGrant::new("y", &[Scope::Pseudo, Scope::SaslAnswer])
        },
    ];
    let sline = SlineConfig {
        hold_timeout,
        hold_timeout_block: true,
    };
    world_with(
        seed,
        WorldOptions::default(),
        Vec::new(),
        grants,
        Some(sline),
    )
}

/// The first line of `lines` holding `needle`, and that its source is a bare server name (no `nick!user@host`).
fn from_a_server<'a>(lines: &'a [String], needle: &str) -> Option<&'a String> {
    lines
        .iter()
        .find(|l| l.contains(needle))
        .filter(|l| !l.split(' ').next().unwrap_or_default().contains('!'))
}

/// The service's server acts with no pseudo-user: `KICK`, `TOPIC` and `INVITE` (the invite lets carol past `+i`),
/// a `NOTICE` to a channel, a `KILL` (the victim's `KILL` and `ERROR`, the others' `QUIT :Killed (…)`), a G-line on
/// an address, a jupe and its deactivation; every line from a server name, and the replicated results alike on every
/// hub. A `+k` pseudo-user is never kicked or killed.
#[test]
fn a_service_server_kicks_kills_and_glines() {
    for seed in seed_range_capped(3) {
        let mut w = wide_world(seed, 60);
        w.attach_fake_service("x", FakeService::default());
        let r = introduce_x(&mut w);
        w.run_for_ms(1_000);
        assert!(confirmed(&w, r), "seed {seed}");
        let (a, alice) = client(&mut w, "h2", "alice", "10.2.2.2");
        let (b, bob) = client(&mut w, "h3", "bob", "10.3.3.3");
        let (c, carol) = client(&mut w, "h1", "carol", "10.1.1.1");
        ask(&mut w, a, "JOIN #chan");
        ask(&mut w, b, "JOIN #chan");
        ask(&mut w, a, "MODE #chan +i");
        w.run_for_ms(500);
        for conn in [a, b, c] {
            w.client_take_lines(conn);
        }

        // KICK.
        let r = server_act(
            &mut w,
            "x",
            ServiceAct::Kick {
                channel: "#chan".into(),
                target: bob,
                reason: "flooding".into(),
            },
        );
        w.run_for_ms(1_000);
        assert!(confirmed(&w, r), "seed {seed}: {:?}", w.inject_outcome(r));
        for conn in [a, b] {
            let lines = w.client_take_lines(conn);
            assert!(
                from_a_server(&lines, " KICK #chan bob :flooding").is_some(),
                "seed {seed}: {lines:?}"
            );
        }
        // Never a channel service.
        let r = server_act(
            &mut w,
            "x",
            ServiceAct::Kill {
                target: X,
                reason: "no".into(),
            },
        );
        w.run_for_ms(200);
        assert_eq!(
            refused(&w, r).as_deref(),
            Some("service: protected target"),
            "seed {seed}"
        );

        // TOPIC and a channel NOTICE from the server.
        let r = server_act(
            &mut w,
            "x",
            ServiceAct::Topic {
                channel: "#chan".into(),
                text: "Welcome to #chan".into(),
            },
        );
        w.service_input(
            "x",
            ServiceInput::ServerSend {
                target: MsgTarget::Channel("#chan".into()),
                kind: MsgKind::Notice,
                text: "channel notice".into(),
                tags: BTreeMap::new(),
            },
        )
        .expect("x");
        w.run_for_ms(1_000);
        assert!(confirmed(&w, r), "seed {seed}");
        let lines = w.client_take_lines(a);
        assert!(
            from_a_server(&lines, " TOPIC #chan :Welcome to #chan").is_some(),
            "seed {seed}: {lines:?}"
        );
        assert!(
            has(&lines, ":x.simnet NOTICE #chan :channel notice"),
            "seed {seed}: {lines:?}"
        );
        for n in HUBS {
            let st = w.server(n).expect("hub").state().clone();
            let topic = st.channels["#chan"].topic.clone().expect("topic");
            assert_eq!(topic.set_by, "x.simnet", "seed {seed}: {n}");
        }

        // INVITE: refused from the server (an invite comes from a user, as ircu2's `ms_invite` has it); carol is
        // still kept out of the `+i` channel until a channel operator invites her.
        let r = server_act(
            &mut w,
            "x",
            ServiceAct::Invite {
                channel: "#chan".into(),
                target: carol,
            },
        );
        w.run_for_ms(1_000);
        assert_eq!(
            refused(&w, r).as_deref(),
            Some(ircu3_node::node::SERVER_INVITE_REFUSED),
            "seed {seed}"
        );
        let lines = w.client_take_lines(c);
        assert!(!has(&lines, " INVITE carol "), "seed {seed}: {lines:?}");
        let lines = ask(&mut w, c, "JOIN #chan");
        assert!(has(&lines, " 473 "), "seed {seed}: {lines:?}");
        ask(&mut w, a, "INVITE carol #chan");
        w.run_for_ms(500);
        let lines = ask(&mut w, c, "JOIN #chan");
        assert!(has(&lines, "JOIN #chan"), "seed {seed}: {lines:?}");
        assert!(!has(&lines, " 473 "), "seed {seed}: {lines:?}");
        w.run_for_ms(500);
        w.client_take_lines(a);

        // KILL.
        let r = server_act(
            &mut w,
            "x",
            ServiceAct::Kill {
                target: carol,
                reason: "drone".into(),
            },
        );
        w.run_for_ms(1_000);
        assert!(confirmed(&w, r), "seed {seed}");
        let lines = w.client_take_lines(c);
        assert!(
            from_a_server(&lines, " KILL carol :").is_some_and(|l| l.ends_with(" (drone)")),
            "seed {seed}: {lines:?}"
        );
        assert!(
            has(&lines, "ERROR :Closing Link: carol by"),
            "seed {seed}: {lines:?}"
        );
        let lines = w.client_take_lines(a);
        assert!(
            has(&lines, "QUIT :Killed (") && has(&lines, " (drone))"),
            "seed {seed}: {lines:?}"
        );
        for n in HUBS {
            assert!(
                !w.server(n).expect("hub").state().users.contains_key(&carol),
                "seed {seed}: {n}"
            );
        }

        // A G-line on bob's address removes him; deactivating keeps the record.
        let now = w.now().wall_ms;
        let gline = |active| ServiceAct::Gline {
            mask: "*@10.3.3.3".into(),
            reason: "open proxy".into(),
            expire_ms: now + HOUR_MS / 2,
            lifetime_ms: 0,
            active,
        };
        let r = server_act(&mut w, "x", gline(Some(true)));
        w.run_for_ms(1_000);
        assert!(confirmed(&w, r), "seed {seed}: {:?}", w.inject_outcome(r));
        let lines = w.client_take_lines(b);
        assert!(
            has(&lines, "ERROR :Closing Link: bob by") && has(&lines, "G-lined (open proxy)"),
            "seed {seed}: {lines:?}"
        );
        for n in HUBS {
            assert!(
                !w.server(n).expect("hub").state().users.contains_key(&bob),
                "seed {seed}: {n}"
            );
        }
        let r = server_act(&mut w, "x", gline(Some(false)));
        w.run_for_ms(1_000);
        assert!(confirmed(&w, r), "seed {seed}");
        for n in HUBS {
            let st = w.server(n).expect("hub").state().clone();
            let g: Vec<_> = st.glines.values().cloned().collect();
            assert_eq!(g.len(), 1, "seed {seed}: {n}");
            assert!(!g[0].active, "seed {seed}: {n}");
            assert_eq!(g[0].set_by, "x.simnet", "seed {seed}: {n}");
        }

        // A jupe, then its deactivation; never of a mesh member.
        let jupe = |server: &str, active| ServiceAct::Jupe {
            server: server.into(),
            reason: "juped".into(),
            expire_ms: now + HOUR_MS,
            active,
        };
        server_act(&mut w, "x", jupe("evil.example.net", true));
        server_act(&mut w, "x", jupe("h2", true));
        w.run_for_ms(1_000);
        server_act(&mut w, "x", jupe("evil.example.net", false));
        w.run_for_ms(1_000);
        for n in HUBS {
            let st = w.server(n).expect("hub").state().clone();
            assert_eq!(st.jupes.len(), 1, "seed {seed}: {n}");
            assert!(!st.jupes["evil.example.net"].active, "seed {seed}: {n}");
        }
        // Without the scope: y may not kill.
        let r = server_act(
            &mut w,
            "y",
            ServiceAct::Kill {
                target: alice,
                reason: "no".into(),
            },
        );
        w.run_for_ms(200);
        assert_eq!(
            refused(&w, r).as_deref(),
            Some("service: missing scope user.kill"),
            "seed {seed}"
        );
    }
}

const SPAM: &str = "buy (cheap|free) ([a-z]+)";

/// The spam filter is the service member holding `sline`: it sets an S-line, which every hub applies; a matching
/// message is held on the sender's server and asked about with its captures only; the filter's `YES` delivers it,
/// its `NO` answers `401`/`404`; with the filter silent the hold times out and blocks; with the filter gone the
/// message is delivered at once. A service without `sline` may not set S-lines.
#[test]
fn the_spam_filter_is_a_service_member() {
    for seed in seed_range_capped(3) {
        let mut w = wide_world(seed, 3);
        w.attach_fake_service(
            "x",
            FakeService {
                spam_refuse: ["free beer".to_string()].into_iter().collect(),
                ..FakeService::default()
            },
        );
        let sline = |pattern: &str| ServiceAct::Sline {
            pattern: pattern.into(),
            active: true,
            expire: 0,
            types: SlineTypes::parse("PC").expect("types"),
        };
        let r = server_act(&mut w, "x", sline(SPAM));
        w.run_for_ms(1_000);
        assert!(confirmed(&w, r), "seed {seed}: {:?}", w.inject_outcome(r));
        for n in HUBS {
            let st = w.server(n).expect("hub").state().clone();
            assert_eq!(
                st.slines.keys().collect::<Vec<_>>(),
                [SPAM],
                "seed {seed}: {n}"
            );
            assert_eq!(st.slines[SPAM].set_by, "x.simnet", "seed {seed}: {n}");
        }
        let r = server_act(&mut w, "y", sline("other"));
        w.run_for_ms(200);
        assert_eq!(
            refused(&w, r).as_deref(),
            Some("service: missing scope sline"),
            "seed {seed}"
        );

        let (a, _) = client(&mut w, "h2", "alice", "10.2.2.2");
        let (b, _) = client(&mut w, "h3", "bob", "10.3.3.3");
        ask(&mut w, a, "JOIN #room");
        ask(&mut w, b, "JOIN #room");
        w.client_take_lines(a);
        w.client_take_lines(b);

        // Allowed, refused to a user (401), refused to a channel (404), unmatched at once.
        w.client_send(a, b"PRIVMSG bob :buy cheap pills\r\n");
        w.run_for_ms(1_500);
        assert!(
            has(&w.client_take_lines(b), "PRIVMSG bob :buy cheap pills"),
            "seed {seed}"
        );
        w.client_send(a, b"PRIVMSG bob :buy free beer\r\n");
        w.run_for_ms(1_500);
        assert!(!has(&w.client_take_lines(b), "free beer"), "seed {seed}");
        let lines = w.client_take_lines(a);
        assert!(has(&lines, " 401 alice bob "), "seed {seed}: {lines:?}");
        w.client_send(b, b"PRIVMSG #room :buy free beer\r\n");
        w.run_for_ms(1_500);
        assert!(!has(&w.client_take_lines(a), "free beer"), "seed {seed}");
        let lines = w.client_take_lines(b);
        assert!(has(&lines, " 404 bob #room "), "seed {seed}: {lines:?}");
        w.client_send(b, b"PRIVMSG alice :hello there\r\n");
        w.run_for_ms(500);
        assert!(has(&w.client_take_lines(a), "hello there"), "seed {seed}");
        let asked: Vec<String> = w
            .fake_service("x")
            .expect("x")
            .seen
            .iter()
            .filter_map(|e| match e {
                ServiceEvent::Spam { captures, .. } => Some(captures.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(
            asked,
            ["cheap pills", "free beer", "free beer"],
            "seed {seed}"
        );

        // Silent: the hold times out after 3 s and blocks.
        w.fake_service_mut("x").expect("x").mute_spam = true;
        w.client_send(a, b"PRIVMSG bob :buy cheap pills\r\n");
        w.run_for_ms(1_500);
        assert!(w.client_take_lines(a).is_empty(), "seed {seed}: still held");
        assert_eq!(w.server("h2").expect("h2").slines_held(), 1, "seed {seed}");
        w.run_for_ms(3_000);
        let lines = w.client_take_lines(a);
        assert!(has(&lines, " 401 alice bob "), "seed {seed}: {lines:?}");
        assert!(!has(&w.client_take_lines(b), "buy cheap"), "seed {seed}");

        // The filter gone: delivered at once (ircu2's fail-open), the S-line stays.
        w.kill("x");
        w.run_for_ms(3_000);
        w.client_send(a, b"PRIVMSG bob :buy free beer\r\n");
        w.run_for_ms(1_500);
        assert!(
            has(&w.client_take_lines(b), "PRIVMSG bob :buy free beer"),
            "seed {seed}"
        );
        assert_eq!(
            w.server("h3").expect("h3").state().slines.len(),
            1,
            "seed {seed}"
        );
    }
}

/// A service's server makes a user on another server an operator of its grant's class (`OPMODE alice +o`, as a
/// uworld server's): the user sees the `MODE` change, `381` and the class notice, every hub holds the service grant,
/// `WHOIS` shows `313` and the user may `KILL`; a second `+o` naming `helper` re-classes it (`KILL` refused again);
/// `-o` removes it (`MODE alice :-o` from alice's server). The service's own pseudo-users, a class the grant does not
/// list and a service without `user.opmode` are refused.
#[test]
fn a_service_server_opers_and_deopers_a_user() {
    use ircu3_core::oper::OperGrant;
    use ircu3_core::p10::UserOpMode;
    for seed in seed_range_capped(3) {
        let grants = vec![
            ServiceGrant {
                scopes: x_grant().scopes.with(Scope::UserOpmode),
                oper_classes: vec!["oper".into(), "helper".into()],
                ..x_grant()
            },
            ServiceGrant {
                nicks: vec!["Y".into()],
                ..ServiceGrant::new("y", &[Scope::Pseudo, Scope::SaslAnswer])
            },
        ];
        let mut w = world_with(seed, WorldOptions::default(), Vec::new(), grants, None);
        w.attach_fake_service("x", FakeService::default());
        let r = introduce_x(&mut w);
        w.run_for_ms(1_000);
        assert!(confirmed(&w, r), "seed {seed}");
        let (a, alice) = client(&mut w, "h2", "alice", "10.2.2.2");
        let (b, _bob) = client(&mut w, "h3", "bob", "10.3.3.3");
        let (c, carol) = client(&mut w, "h3", "carol", "10.3.3.4");
        let lines = ask(&mut w, a, "KILL carol :no");
        assert!(has(&lines, " 481 "), "seed {seed}: {lines:?}");

        let opmode_class = |w: &mut World, node: &str, target, mode, class: Option<&str>| {
            let class = class.map(str::to_string);
            server_act(
                w,
                node,
                ServiceAct::UserOpMode {
                    target,
                    mode,
                    class,
                },
            )
        };
        let opmode =
            |w: &mut World, node: &str, target, mode| opmode_class(w, node, target, mode, None);
        let x_id = w
            .server("h1")
            .and_then(|s| s.state().network.as_ref())
            .and_then(|n| n.members.iter().find(|m| m.name == "x"))
            .map(|m| m.id)
            .expect("x is a member");
        let given = |class: &str| {
            Some(OperGrant::ServiceMember {
                class: class.into(),
                by: x_id,
            })
        };
        let r = opmode(&mut w, "x", alice, UserOpMode::Oper);
        w.run_for_ms(1_000);
        assert!(confirmed(&w, r), "seed {seed}: {:?}", w.inject_outcome(r));
        let lines = w.client_take_lines(a);
        assert!(
            lines
                .iter()
                .any(|l| l.contains(" MODE alice :+") && l.contains('o')),
            "seed {seed}: {lines:?}"
        );
        assert!(has(&lines, " 381 alice "), "seed {seed}: {lines:?}");
        for n in HUBS {
            let st = w.server(n).expect("hub").state().clone();
            assert_eq!(st.users[&alice].oper, given("oper"), "seed {seed}: {n}");
        }
        let lines = ask(&mut w, b, "WHOIS alice");
        assert!(has(&lines, " 313 bob alice "), "seed {seed}: {lines:?}");
        let lines = ask(&mut w, a, "KILL carol :bye");
        assert!(!has(&lines, " 481 "), "seed {seed}: {lines:?}");
        w.run_for_ms(1_000);
        for n in HUBS {
            assert!(
                !w.server(n).expect("hub").state().users.contains_key(&carol),
                "seed {seed}: {n}"
            );
        }
        w.client_take_lines(c);

        // Re-class to `helper` (no KILL); `admin` is no class of the grant.
        let r = opmode_class(&mut w, "x", alice, UserOpMode::Oper, Some("admin"));
        w.run_for_ms(200);
        assert_eq!(
            refused(&w, r).as_deref(),
            Some("service: operator class not granted"),
            "seed {seed}"
        );
        let r = opmode_class(&mut w, "x", alice, UserOpMode::Oper, Some("helper"));
        w.run_for_ms(1_000);
        assert!(confirmed(&w, r), "seed {seed}: {:?}", w.inject_outcome(r));
        for n in HUBS {
            let st = w.server(n).expect("hub").state().clone();
            assert_eq!(st.users[&alice].oper, given("helper"), "seed {seed}: {n}");
        }
        let lines = ask(&mut w, a, "KILL bob :no");
        assert!(has(&lines, " 481 "), "seed {seed}: {lines:?}");

        let r = opmode(&mut w, "x", alice, UserOpMode::Deoper);
        w.run_for_ms(1_000);
        assert!(confirmed(&w, r), "seed {seed}");
        let lines = w.client_take_lines(a);
        assert!(
            has(&lines, ":h2.simnet MODE alice :-o"),
            "seed {seed}: {lines:?}"
        );
        for n in HUBS {
            let st = w.server(n).expect("hub").state().clone();
            assert_eq!(st.users[&alice].oper, None, "seed {seed}: {n}");
        }
        let lines = ask(&mut w, a, "KILL bob :no");
        assert!(has(&lines, " 481 "), "seed {seed}: {lines:?}");

        let r = opmode(&mut w, "x", X, UserOpMode::Oper);
        w.run_for_ms(200);
        assert_eq!(
            refused(&w, r).as_deref(),
            Some("service: own pseudo-user"),
            "seed {seed}"
        );
        let r = opmode(&mut w, "y", alice, UserOpMode::Oper);
        w.run_for_ms(200);
        assert_eq!(
            refused(&w, r).as_deref(),
            Some("service: missing scope user.opmode"),
            "seed {seed}"
        );
    }
}

/// From rules 2 a `user.opmode` grant may list no operator classes: on a network running rules 2 such a config
/// applies, the service's `+x` hides a logged-in user's host and its `-o` removes an `OPER` grant on every hub, and
/// its `+o` is refused (`service: operator class not granted`).
#[test]
fn a_service_without_oper_classes_hides_hosts_and_deopers_from_rules_2() {
    use ircu3_core::p10::UserOpMode;
    use ircu3_irc::oper::OperBlock;
    for seed in seed_range_capped(3) {
        let grants = vec![
            ServiceGrant {
                scopes: x_grant().scopes.with(Scope::UserOpmode),
                oper_classes: Vec::new(),
                ..x_grant()
            },
            ServiceGrant {
                nicks: vec!["Y".into()],
                ..ServiceGrant::new("y", &[Scope::Pseudo, Scope::SaslAnswer])
            },
        ];
        let options = WorldOptions {
            opers: vec![OperBlock {
                name: "admin".into(),
                password_hash: "secret".into(),
                hosts: vec!["*@*".into()],
                class: "oper".into(),
                scope: None,
                cert_sha256: Vec::new(),
            }],
            ..WorldOptions::default()
        };
        let mut w = world_with(seed, options, Vec::new(), grants, None);
        for n in HUBS {
            let st = w.server(n).expect("hub").state();
            assert_eq!(st.rules_version, 2, "seed {seed}: {n}");
            let grant = &st.network.as_ref().expect("config").services[0];
            assert!(
                grant.has(Scope::UserOpmode) && grant.oper_classes.is_empty(),
                "seed {seed}: {n}"
            );
        }
        w.attach_fake_service("x", FakeService::default());
        let r = introduce_x(&mut w);
        w.run_for_ms(1_000);
        assert!(confirmed(&w, r), "seed {seed}");
        let (a, alice) = client(&mut w, "h2", "alice", "10.2.2.2");
        let opmode = |w: &mut World, mode| {
            server_act(
                w,
                "x",
                ServiceAct::UserOpMode {
                    target: alice,
                    mode,
                    class: None,
                },
            )
        };

        let r = opmode(&mut w, UserOpMode::Oper);
        w.run_for_ms(200);
        assert_eq!(
            refused(&w, r).as_deref(),
            Some("service: operator class not granted"),
            "seed {seed}"
        );

        // +x for a logged-in user.
        let r = w
            .inject(
                "x",
                InjectOp::Account {
                    session: alice,
                    account: "alice".into(),
                    id: 7,
                    flags: None,
                },
            )
            .expect("x");
        w.run_for_ms(1_000);
        assert!(confirmed(&w, r), "seed {seed}");
        let r = opmode(&mut w, UserOpMode::HideHost);
        w.run_for_ms(1_000);
        assert!(confirmed(&w, r), "seed {seed}: {:?}", w.inject_outcome(r));
        for n in HUBS {
            let st = w.server(n).expect("hub").state();
            assert!(st.users[&alice].umodes.hidden_host, "seed {seed}: {n}");
        }

        // -o of an OPER grant.
        let lines = ask(&mut w, a, "OPER admin secret");
        assert!(has(&lines, " 381 alice "), "seed {seed}: {lines:?}");
        w.run_for_ms(1_000);
        for n in HUBS {
            let st = w.server(n).expect("hub").state();
            assert!(st.users[&alice].oper.is_some(), "seed {seed}: {n}");
        }
        let r = opmode(&mut w, UserOpMode::Deoper);
        w.run_for_ms(1_000);
        assert!(confirmed(&w, r), "seed {seed}: {:?}", w.inject_outcome(r));
        for n in HUBS {
            let st = w.server(n).expect("hub").state();
            assert_eq!(st.users[&alice].oper, None, "seed {seed}: {n}");
        }
    }
}

/// The introduction of pseudo-user `session` `nick` on service `node` with `umodes`, on TLS (`+z`, `ServiceCore`'s
/// default).
fn introduce_pseudo(
    w: &mut World,
    node: &str,
    session: SessionId,
    nick: &str,
    umodes: UserModes,
) -> RequestId {
    introduce_pseudo_tls(w, node, session, nick, umodes, true)
}

/// [`introduce_pseudo`] with `tls` chosen: `false` is a service opting out of `+z`.
fn introduce_pseudo_tls(
    w: &mut World,
    node: &str,
    session: SessionId,
    nick: &str,
    umodes: UserModes,
    tls: bool,
) -> RequestId {
    w.inject(
        node,
        InjectOp::Introduce {
            account_id: 0,
            account_flags: 0,
            tls_fingerprint: None,
            session,
            nick: nick.into(),
            ident: "clone".into(),
            host: "services.simnet".into(),
            ip: "127.0.0.1".into(),
            realname: "clone".into(),
            account: None,
            umodes,
            tls,
            invisible: false,
            hydra: None,
        },
    )
    .expect("service")
}

/// A burst of operator clones: x introduces many pseudo-users `+o` in one go (its grant lists `o`), one event each;
/// every hub shows them as operators (WHOIS `313`, WHO `*`, LUSERS `252`), with no operator grant and no privilege:
/// without `user.kill` a clone's KILL is refused. y, whose grant lacks `o`, may not introduce one.
#[test]
fn a_burst_of_operator_clones_is_shown_as_operators_everywhere() {
    const CLONES: u128 = 30;
    for seed in seed_range_capped(3) {
        let grants = vec![
            ServiceGrant {
                nicks: vec!["X".into(), "Clone*".into()],
                max_pseudo_users: 64,
                umodes: "iko".into(),
                scopes: x_grant().scopes.without(Scope::UserKill),
                ..x_grant()
            },
            ServiceGrant {
                nicks: vec!["Y*".into()],
                ..ServiceGrant::new("y", &[Scope::Pseudo, Scope::SaslAnswer])
            },
        ];
        let mut w = world_with(seed, WorldOptions::default(), Vec::new(), grants, None);
        w.attach_fake_service("x", FakeService::default());
        let r = introduce_x(&mut w);
        w.run_for_ms(1_000);
        assert!(confirmed(&w, r), "seed {seed}");
        let (a, alice) = client(&mut w, "h2", "alice", "10.2.2.2");
        let (b, _bob) = client(&mut w, "h3", "bob", "10.3.3.3");
        let oper = UserModes {
            pseudo_oper: true,
            ..UserModes::default()
        };
        let clone = |i: u128| SessionId(0x5e_1000 + i);
        let requests: Vec<RequestId> = (0..CLONES)
            .map(|i| introduce_pseudo(&mut w, "x", clone(i), &format!("Clone{i}"), oper))
            .collect();
        w.run_for_ms(2_000);
        for r in &requests {
            assert!(confirmed(&w, *r), "seed {seed}: {:?}", w.inject_outcome(*r));
        }
        for n in HUBS {
            let st = w.server(n).expect("hub").state().clone();
            for i in 0..CLONES {
                let u = &st.users[&clone(i)];
                assert!(u.shows_oper(), "seed {seed}: {n} Clone{i}");
                assert_eq!(u.oper, None, "seed {seed}: {n} Clone{i}");
            }
            assert!(!st.users[&X].shows_oper(), "seed {seed}: {n}");
        }
        let lines = ask(&mut w, b, "WHOIS Clone7");
        assert!(has(&lines, " 313 bob Clone7 "), "seed {seed}: {lines:?}");
        let lines = ask(&mut w, a, "WHO Clone3");
        assert!(
            lines
                .iter()
                .any(|l| l.contains(" 352 alice ") && l.contains(" Clone3 H*")),
            "seed {seed}: {lines:?}"
        );
        let lines = ask(&mut w, a, "LUSERS");
        assert!(
            has(&lines, &format!(" 252 alice {CLONES} ")),
            "seed {seed}: {lines:?}"
        );
        let lines = ask(&mut w, a, "WHOIS X");
        assert!(!has(&lines, " 313 "), "seed {seed}: {lines:?}");

        // No privilege: the clone's KILL needs the grant's `user.kill`, which x lacks.
        let r = w
            .inject(
                "x",
                InjectOp::Kill {
                    session: clone(0),
                    target: alice,
                    reason: "no".into(),
                },
            )
            .expect("x");
        w.run_for_ms(200);
        assert_eq!(
            refused(&w, r).as_deref(),
            Some("service: missing scope user.kill"),
            "seed {seed}"
        );

        // y's grant has no `o`.
        let r = introduce_pseudo(&mut w, "y", SessionId(0x5f_0001), "Y1", oper);
        w.run_for_ms(200);
        assert_eq!(
            refused(&w, r).as_deref(),
            Some("service: user mode not granted"),
            "seed {seed}"
        );
    }
}

/// A pseudo-user is on TLS unless its service opts out: on every hub WHOIS shows `671` and WHO the `z` flag, and a
/// `+Z` channel admits it on the ordinary path (no `channel.join` scope); one introduced without TLS shows neither
/// and stays out.
#[test]
fn a_pseudo_user_is_tls_unless_its_service_opts_out() {
    for seed in seed_range_capped(3) {
        let grants = vec![
            ServiceGrant {
                nicks: vec!["X".into(), "Plain".into()],
                ..x_grant()
            },
            ServiceGrant::new("y", &[Scope::Pseudo, Scope::SaslAnswer]),
        ];
        let mut w = world_with(seed, WorldOptions::default(), Vec::new(), grants, None);
        w.attach_fake_service("x", FakeService::default());
        let plain = SessionId(0x5e_2001);
        let r = introduce_x(&mut w);
        let rp = introduce_pseudo_tls(&mut w, "x", plain, "Plain", UserModes::default(), false);
        w.run_for_ms(1_000);
        assert!(confirmed(&w, r) && confirmed(&w, rp), "seed {seed}");
        for n in HUBS {
            let st = w.server(n).expect("hub").state().clone();
            assert!(st.users[&X].umodes.tls, "seed {seed}: {n}");
            assert!(!st.users[&plain].umodes.tls, "seed {seed}: {n}");
        }
        let mut conns = Vec::new();
        for (n, nick, ip) in [("h1", "alice", "10.1.1.1"), ("h3", "bob", "10.3.3.3")] {
            let (c, _) = client(&mut w, n, nick, ip);
            conns.push((c, nick));
        }
        let who_flags = |lines: &[String], target: &str| {
            lines
                .iter()
                .map(|l| l.split(' ').collect::<Vec<_>>())
                .find(|f| f.get(1) == Some(&"352") && f.get(7) == Some(&target))
                .and_then(|f| f.get(8).map(|s| s.to_string()))
        };
        for &(c, nick) in &conns {
            let lines = ask(&mut w, c, "WHOIS X");
            assert!(
                has(
                    &lines,
                    &format!(" 671 {nick} X :is using a secure connection")
                ),
                "seed {seed}: {lines:?}"
            );
            let lines = ask(&mut w, c, "WHOIS Plain");
            assert!(has(&lines, " 311 "), "seed {seed}: {lines:?}");
            assert!(!has(&lines, " 671 "), "seed {seed}: {lines:?}");
            let lines = ask(&mut w, c, "WHO X");
            let flags = who_flags(&lines, "X").expect("352 for X");
            assert!(flags.contains('z'), "seed {seed}: {lines:?}");
            let lines = ask(&mut w, c, "WHO Plain");
            let flags = who_flags(&lines, "Plain").expect("352 for Plain");
            assert!(!flags.contains('z'), "seed {seed}: {lines:?}");
        }
        let (a, _) = conns[0];
        ask(&mut w, a, "JOIN #tls");
        ask(&mut w, a, "MODE #tls +Z");
        w.run_for_ms(500);
        for session in [X, plain] {
            w.inject(
                "x",
                InjectOp::Join {
                    session,
                    channel: "#tls".into(),
                    key: None,
                },
            )
            .expect("x");
        }
        w.run_for_ms(1_000);
        for n in HUBS {
            let st = w.server(n).expect("hub").state().clone();
            let chan = &st.channels["#tls"];
            assert!(chan.modes.tls_only, "seed {seed}: {n}");
            assert!(chan.members.contains_key(&X), "seed {seed}: {n}");
            assert!(!chan.members.contains_key(&plain), "seed {seed}: {n}");
        }
    }
}

/// A service act with a source pseudo-user: x's KILL, MODE, INVITE and G-line come from X (`:X!cservice@undernet.org`),
/// with X as the killer in the quit reason and the G-line's setter on every hub; authorised by x's scopes alone; a
/// `by` that is not one of x's pseudo-users is refused.
#[test]
fn a_pseudo_user_acts_for_its_service() {
    for seed in seed_range_capped(3) {
        let mut w = wide_world(seed, 60);
        w.attach_fake_service("x", FakeService::default());
        let r = introduce_x(&mut w);
        w.run_for_ms(1_000);
        assert!(confirmed(&w, r), "seed {seed}");
        let (a, alice) = client(&mut w, "h2", "alice", "10.2.2.2");
        let (b, bob) = client(&mut w, "h3", "bob", "10.3.3.3");
        let (c, carol) = client(&mut w, "h1", "carol", "10.1.1.1");
        ask(&mut w, a, "JOIN #chan");
        ask(&mut w, c, "JOIN #chan");
        w.run_for_ms(500);
        for conn in [a, b, c] {
            w.client_take_lines(conn);
        }
        let act_by = |w: &mut World, by: SessionId, act: ServiceAct| {
            w.inject("x", InjectOp::ServiceAct { act, by: Some(by) })
                .expect("x")
        };

        // MODE from X.
        let r = act_by(
            &mut w,
            X,
            ServiceAct::Mode {
                channel: "#chan".into(),
                changes: vec![ModeChange::Flag {
                    flag: ChanFlag::Moderated,
                    on: true,
                }],
            },
        );
        w.run_for_ms(1_000);
        assert!(confirmed(&w, r), "seed {seed}: {:?}", w.inject_outcome(r));
        let lines = w.client_take_lines(a);
        assert!(
            has(&lines, ":X!cservice@undernet.org MODE #chan +m"),
            "seed {seed}: {lines:?}"
        );

        // KILL from X.
        let r = act_by(
            &mut w,
            X,
            ServiceAct::Kill {
                target: carol,
                reason: "drone".into(),
            },
        );
        w.run_for_ms(1_000);
        assert!(confirmed(&w, r), "seed {seed}: {:?}", w.inject_outcome(r));
        let lines = w.client_take_lines(c);
        assert!(
            has(&lines, ":X!cservice@undernet.org KILL carol :") && has(&lines, " (drone)"),
            "seed {seed}: {lines:?}"
        );
        let lines = w.client_take_lines(a);
        assert!(
            has(&lines, " QUIT :Killed (X (drone))"),
            "seed {seed}: {lines:?}"
        );
        for n in HUBS {
            assert!(
                !w.server(n).expect("hub").state().users.contains_key(&carol),
                "seed {seed}: {n}"
            );
        }

        // INVITE from X to a channel without `+i`: bob sees it as IRCu renders it, and joins.
        let r = act_by(
            &mut w,
            X,
            ServiceAct::Invite {
                channel: "#chan".into(),
                target: bob,
            },
        );
        w.run_for_ms(1_000);
        assert!(confirmed(&w, r), "seed {seed}: {:?}", w.inject_outcome(r));
        let lines = w.client_take_lines(b);
        assert!(
            has(&lines, ":X!cservice@undernet.org INVITE bob :#chan"),
            "seed {seed}: {lines:?}"
        );
        let lines = ask(&mut w, b, "JOIN #chan");
        assert!(has(&lines, " JOIN #chan"), "seed {seed}: {lines:?}");

        // A G-line set by X.
        let now = w.now().wall_ms;
        let r = act_by(
            &mut w,
            X,
            ServiceAct::Gline {
                mask: "*@10.3.3.3".into(),
                reason: "open proxy".into(),
                expire_ms: now + HOUR_MS / 2,
                lifetime_ms: 0,
                active: Some(true),
            },
        );
        w.run_for_ms(1_000);
        assert!(confirmed(&w, r), "seed {seed}: {:?}", w.inject_outcome(r));
        for n in HUBS {
            let st = w.server(n).expect("hub").state().clone();
            assert!(!st.users.contains_key(&bob), "seed {seed}: {n}");
            let g: Vec<_> = st.glines.values().cloned().collect();
            assert_eq!(g.len(), 1, "seed {seed}: {n}");
            assert_eq!(g[0].set_by, "X", "seed {seed}: {n}");
        }

        // Not one of x's pseudo-users.
        let r = act_by(
            &mut w,
            alice,
            ServiceAct::Topic {
                channel: "#chan".into(),
                text: "no".into(),
            },
        );
        w.run_for_ms(200);
        assert_eq!(
            refused(&w, r).as_deref(),
            Some("service: not an own pseudo-user"),
            "seed {seed}"
        );
    }
}

/// The casefolded masks of `#chan`'s bans (`excepts`: its exceptions) on every hub, which agree.
fn chan_list(w: &World, excepts: bool) -> Vec<String> {
    let lists: Vec<Vec<String>> = HUBS
        .iter()
        .map(|n| {
            let st = w.server(n).expect("hub").state();
            let chan = &st.channels["#chan"];
            let list = if excepts { &chan.excepts } else { &chan.bans };
            list.keys().cloned().collect()
        })
        .collect();
    assert!(lists.windows(2).all(|p| p[0] == p[1]), "{lists:?}");
    lists.into_iter().next().unwrap_or_default()
}

/// A service member's `MODE` names masks, as a channel operator's does, and changes the ban and exception lists as
/// IRCu's `apply_ban` would: `-b *!*@*` from x's server, its `OPMODE`, its pseudo-user X (as a service act and as
/// X's own `MODE`) removes every ban it covers, and members see each one removed (`-bb …`); a `+b` an existing ban
/// covers is dropped; a `+b` covering bans replaces them; `-e` likewise for exceptions.
#[test]
fn a_service_mode_changes_the_lists_as_ircu_does() {
    for seed in seed_range_capped(3) {
        let grants = vec![
            wide_x_grant(),
            ServiceGrant {
                nicks: vec!["Y".into()],
                ..ServiceGrant::new("y", &[Scope::Pseudo])
            },
        ];
        let mut w = world_tweaked(
            seed,
            WorldOptions::default(),
            Vec::new(),
            grants,
            None,
            node_config,
            |c| c.features.ban_exceptions = true,
        );
        w.attach_fake_service("x", FakeService::default());
        let r = introduce_x(&mut w);
        w.run_for_ms(1_000);
        assert!(confirmed(&w, r), "seed {seed}");
        let (a, _) = client(&mut w, "h2", "alice", "10.2.2.2");
        ask(&mut w, a, "JOIN #chan");
        let ban = |mask: &str, on| ModeChange::Ban {
            mask: mask.into(),
            on,
        };
        let mode = |changes| ServiceAct::Mode {
            channel: "#chan".into(),
            changes,
        };

        // x's server: `-b *!*@*` takes both bans.
        ask(&mut w, a, "MODE #chan +bb *!*@spec.example nick!*@*");
        assert_eq!(chan_list(&w, false).len(), 2, "seed {seed}");
        let r = server_act(&mut w, "x", mode(vec![ban("*!*@*", false)]));
        w.run_for_ms(1_000);
        assert!(confirmed(&w, r), "seed {seed}: {:?}", w.inject_outcome(r));
        assert!(chan_list(&w, false).is_empty(), "seed {seed}");
        let lines = w.client_take_lines(a);
        let line = from_a_server(&lines, " MODE #chan -bb ")
            .unwrap_or_else(|| panic!("seed {seed}: {lines:?}"));
        assert!(
            line.contains("*!*@spec.example") && line.contains("nick!*@*"),
            "seed {seed}: {line}"
        );

        // A `+b` an existing ban covers is dropped; one that covers bans replaces them (here by `OPMODE`).
        ask(&mut w, a, "MODE #chan +b *!*@*.example");
        let r = server_act(&mut w, "x", mode(vec![ban("x!*@a.example", true)]));
        w.run_for_ms(1_000);
        assert!(confirmed(&w, r), "seed {seed}: {:?}", w.inject_outcome(r));
        assert_eq!(chan_list(&w, false), ["*!*@*.example"], "seed {seed}");
        assert!(!has(&w.client_take_lines(a), " MODE "), "seed {seed}");
        let r = server_act(
            &mut w,
            "x",
            ServiceAct::OpMode {
                channel: "#chan".into(),
                changes: vec![ban("*!*@*", true)],
            },
        );
        w.run_for_ms(1_000);
        assert!(confirmed(&w, r), "seed {seed}: {:?}", w.inject_outcome(r));
        assert_eq!(chan_list(&w, false), ["*!*@*"], "seed {seed}");
        let lines = w.client_take_lines(a);
        assert!(
            from_a_server(&lines, " MODE #chan -b+b *!*@*.example *!*@*").is_some(),
            "seed {seed}: {lines:?}"
        );

        // X, as a service act: `-e *!*@*` takes both exceptions.
        ask(&mut w, a, "MODE #chan +ee a!*@* b!*@*");
        assert_eq!(chan_list(&w, true).len(), 2, "seed {seed}");
        let r = w
            .inject(
                "x",
                InjectOp::ServiceAct {
                    act: mode(vec![ModeChange::Except {
                        mask: "*!*@*".into(),
                        on: false,
                    }]),
                    by: Some(X),
                },
            )
            .expect("x");
        w.run_for_ms(1_000);
        assert!(confirmed(&w, r), "seed {seed}: {:?}", w.inject_outcome(r));
        assert!(chan_list(&w, true).is_empty(), "seed {seed}");
        let lines = w.client_take_lines(a);
        assert!(
            has(
                &lines,
                ":X!cservice@undernet.org MODE #chan -ee a!*@* b!*@*"
            ),
            "seed {seed}: {lines:?}"
        );

        // X's own `MODE`: a mask covering no ban changes nothing; `-b *!*@*` takes every ban it covers.
        let x_mode = |w: &mut World, mask: &str| {
            w.inject(
                "x",
                InjectOp::Mode {
                    session: X,
                    channel: "#chan".into(),
                    changes: vec![ban(mask, false)],
                },
            )
            .expect("x")
        };
        let r = x_mode(&mut w, "*!*@*.example");
        w.run_for_ms(1_000);
        assert!(confirmed(&w, r), "seed {seed}: {:?}", w.inject_outcome(r));
        assert_eq!(chan_list(&w, false), ["*!*@*"], "seed {seed}");
        let r = x_mode(&mut w, "*!*@*");
        w.run_for_ms(1_000);
        assert!(confirmed(&w, r), "seed {seed}: {:?}", w.inject_outcome(r));
        assert!(chan_list(&w, false).is_empty(), "seed {seed}");
        ask(&mut w, a, "MODE #chan +bb c!*@* d!*@*");
        let r = x_mode(&mut w, "*!*@*");
        w.run_for_ms(1_000);
        assert!(confirmed(&w, r), "seed {seed}: {:?}", w.inject_outcome(r));
        assert!(chan_list(&w, false).is_empty(), "seed {seed}");
        let lines = w.client_take_lines(a);
        assert!(
            has(
                &lines,
                ":X!cservice@undernet.org MODE #chan -bb c!*@* d!*@*"
            ),
            "seed {seed}: {lines:?}"
        );
    }
}

/// `channel.join`: x's pseudo-user joins a channel that keeps everyone else out (`+i`, `+k`, `+l` full, `+r`, `+Z`
/// and a ban on it), and every hub and the channel's members see the JOIN; y's, without the scope, stays out. A
/// channel a pseudo-user creates gives it ops.
#[test]
fn a_pseudo_user_joins_past_the_channel_checks_with_channel_join() {
    for seed in seed_range_capped(3) {
        let grants = vec![
            ServiceGrant {
                scopes: x_grant().scopes.with(Scope::ChannelJoin),
                ..x_grant()
            },
            ServiceGrant {
                nicks: vec!["Y".into()],
                ..ServiceGrant::new("y", &[Scope::Pseudo, Scope::SaslAnswer])
            },
        ];
        let mut w = world_with(seed, WorldOptions::default(), Vec::new(), grants, None);
        w.attach_fake_service("x", FakeService::default());
        let r = introduce_x(&mut w);
        let y = SessionId(0x5f_0001);
        let ry = introduce_pseudo(&mut w, "y", y, "Y", UserModes::default());
        w.run_for_ms(1_000);
        assert!(confirmed(&w, r) && confirmed(&w, ry), "seed {seed}");
        let (a, _alice) = client(&mut w, "h2", "alice", "10.2.2.2");
        ask(&mut w, a, "JOIN #locked");
        ask(&mut w, a, "MODE #locked +iklrZ sesame 1");
        ask(&mut w, a, "MODE #locked +b *!*@*");
        w.run_for_ms(500);
        w.client_take_lines(a);
        for n in HUBS {
            let st = w.server(n).expect("hub").state().clone();
            let m = &st.channels["#locked"].modes;
            assert!(
                m.invite_only && m.reg_only && m.tls_only && m.limit == Some(1),
                "seed {seed}: {n}"
            );
            assert_eq!(m.key.as_deref(), Some("sesame"), "seed {seed}: {n}");
            assert_eq!(st.channels["#locked"].bans.len(), 1, "seed {seed}: {n}");
        }
        let join = |w: &mut World, node: &str, session, channel: &str| {
            w.inject(
                node,
                InjectOp::Join {
                    session,
                    channel: channel.into(),
                    key: None,
                },
            )
            .expect("service")
        };
        join(&mut w, "x", X, "#locked");
        join(&mut w, "y", y, "#locked");
        w.run_for_ms(1_000);
        let lines = w.client_take_lines(a);
        assert!(
            has(&lines, ":X!cservice@undernet.org JOIN #locked"),
            "seed {seed}: {lines:?}"
        );
        assert!(!has(&lines, ":Y!"), "seed {seed}: {lines:?}");
        for n in HUBS {
            let st = w.server(n).expect("hub").state().clone();
            let chan = &st.channels["#locked"];
            assert_eq!(
                chan.members.get(&X).map(|m| m.op),
                Some(false),
                "seed {seed}: {n}"
            );
            assert!(!chan.members.contains_key(&y), "seed {seed}: {n}");
        }

        // A new channel: its creator is opped, as by a services `CREATE`.
        join(&mut w, "x", X, "#fresh");
        w.run_for_ms(1_000);
        for n in HUBS {
            let st = w.server(n).expect("hub").state().clone();
            let chan = &st.channels["#fresh"];
            assert_eq!(
                chan.members.get(&X).map(|m| m.op),
                Some(true),
                "seed {seed}: {n}"
            );
        }
    }
}

/// The `XQuery` events of service member `name`'s server: `(from, routing, query)`.
fn xqueries(w: &World, name: &str) -> Vec<(String, String, String)> {
    w.service_events(name)
        .iter()
        .filter_map(|e| match e {
            ServiceEvent::XQuery {
                from,
                routing,
                query,
            } => Some((from.clone(), routing.clone(), query.clone())),
            _ => None,
        })
        .collect()
}

/// The `XReply` events of service member `name`'s server: `(request, from, routing, text)`.
fn xreplies(w: &World, name: &str) -> Vec<(RequestId, String, String, String)> {
    w.service_events(name)
        .iter()
        .filter_map(|e| match e {
            ServiceEvent::XReply {
                request,
                from,
                routing,
                text,
            } => Some((*request, from.clone(), routing.clone(), text.clone())),
            _ => None,
        })
        .collect()
}

/// The reasons of `name`'s refused `XQUERY`s, in order.
fn xquery_refusals(w: &World, name: &str) -> Vec<String> {
    w.service_events(name)
        .iter()
        .filter_map(|e| match e {
            ServiceEvent::Refused { what, reason } if what == "xquery" => Some(reason.clone()),
            _ => None,
        })
        .collect()
}

fn ask_xquery(w: &mut World, from: &str, request: u64, server: &str, routing: &str) {
    w.service_input(
        from,
        ServiceInput::XQuery {
            request: RequestId(request),
            server: server.into(),
            routing: routing.into(),
            query: "ISUSER +alice +nobody".into(),
        },
    )
    .expect("known node");
}

/// A service member's `XQUERY` of another (ircu2's `m_xquery.c`/`m_xreply.c` between servers): x (with
/// `query.xquery`) asks y, which gets it as an event and answers with several `XREPLY` lines that come back to x
/// with its routing and request; nothing is replicated. y has no `query.xquery`: its own query is refused, and so is
/// x's to a server that is not a service member. Once x ends the query, later lines are dropped. With y gone, x's
/// query is refused at once (`Server not online`).
#[test]
fn a_service_xquery_of_another_service_member() {
    for seed in seed_range_capped(3) {
        let mut x = x_grant();
        x.scopes = x.scopes.with(Scope::QueryXquery);
        let grants = vec![
            x,
            ServiceGrant {
                nicks: vec!["Y".into()],
                ..ServiceGrant::new("y", &[Scope::Pseudo])
            },
        ];
        let mut w = world_with(seed, WorldOptions::default(), Vec::new(), grants, None);
        let created = w.created_events().len();
        ask_xquery(&mut w, "x", 1, "y.simnet", "cc-1");
        w.run_for_ms(500);
        assert_eq!(
            xqueries(&w, "y"),
            [(
                "x.simnet".to_string(),
                "cc-1".to_string(),
                "ISUSER +alice +nobody".to_string()
            )],
            "seed {seed}"
        );
        for text in ["ISUSER YES 1:alice:0", "ISUSER NO +nobody", "ISUSER EOL"] {
            w.service_input(
                "y",
                ServiceInput::XReply {
                    to: "x.simnet".into(),
                    routing: "cc-1".into(),
                    text: text.into(),
                },
            )
            .expect("y");
        }
        w.run_for_ms(500);
        let got: Vec<String> = xreplies(&w, "x")
            .into_iter()
            .map(|(request, from, routing, text)| {
                assert_eq!(
                    (request, from.as_str(), routing.as_str()),
                    (RequestId(1), "y.simnet", "cc-1"),
                    "seed {seed}"
                );
                text
            })
            .collect();
        assert_eq!(
            got,
            ["ISUSER YES 1:alice:0", "ISUSER NO +nobody", "ISUSER EOL"],
            "seed {seed}"
        );
        assert_eq!(
            w.created_events().len(),
            created,
            "seed {seed}: not replicated"
        );
        // Ended: a later line is dropped.
        w.service_input(
            "x",
            ServiceInput::XQueryDone {
                request: RequestId(1),
            },
        )
        .expect("x");
        w.service_input(
            "y",
            ServiceInput::XReply {
                to: "x".into(),
                routing: "cc-1".into(),
                text: "late".into(),
            },
        )
        .expect("y");
        w.run_for_ms(500);
        assert_eq!(xreplies(&w, "x").len(), 3, "seed {seed}");
        // Refusals: y lacks the scope; h1 is no service member; a malformed routing.
        ask_xquery(&mut w, "y", 2, "x.simnet", "r");
        ask_xquery(&mut w, "x", 3, "h1.simnet", "r");
        ask_xquery(&mut w, "x", 4, "y.simnet", "two words");
        w.run_for_ms(500);
        assert_eq!(
            xquery_refusals(&w, "y"),
            ["missing scope query.xquery"],
            "seed {seed}"
        );
        assert_eq!(
            xquery_refusals(&w, "x"),
            ["no such server", "malformed routing or query"],
            "seed {seed}"
        );
        assert!(xqueries(&w, "x").is_empty(), "seed {seed}");
        // y gone: not online.
        w.kill("y");
        w.run_for_ms(5_000);
        ask_xquery(&mut w, "x", 5, "y.simnet", "cc-2");
        w.run_for_ms(500);
        assert_eq!(
            xquery_refusals(&w, "x").last().map(String::as_str),
            Some("Server not online"),
            "seed {seed}"
        );
    }
}

/// A service member's `XQUERY` of a P10 server (GNUWorld's mod.cservice answering `ISUSER`, `cservice.cc`
/// `doXQIsCheck`): signed config 2 makes h2 the P10 border, linked to a scripted tree with the services server
/// `services.p10.test` (`AC`). x asks it `ISUSER +alice +nobody`: the tree gets `<x's server> XQ AC service:1 :…`
/// (x's P10 server is the mesh's numeric 9 plus its id 9, `AS`), answers with ircu2's `XR` lines, and each reaches
/// x as an `XReply` with x's routing, until `EOL` and beyond (no final reply). A server the tree does not have is
/// refused at once, and so is the services server once it split.
#[test]
fn a_service_xquery_of_a_p10_server_through_the_border() {
    use ircu3_core::p10::P10Config;
    use ircu3_sim::p10peer::SimP10Peer;
    const MESH_NUM: u16 = 9;
    for seed in seed_range_capped(3) {
        let mut x = x_grant();
        x.scopes = x.scopes.with(Scope::QueryXquery);
        let grants = vec![
            x,
            ServiceGrant {
                nicks: vec!["Y".into()],
                ..ServiceGrant::new("y", &[Scope::Pseudo])
            },
        ];
        let mut w = world_with(seed, WorldOptions::default(), Vec::new(), grants, None);
        let mut c = w
            .node("h1")
            .expect("alive")
            .state()
            .network
            .clone()
            .expect("config");
        c.version = 2;
        for m in &mut c.members {
            if m.name == "h2" {
                m.role = netconfig::NetRole::Gateway;
                m.votes = 0;
                m.address = None;
            }
        }
        c.p10 = Some(Box::new(P10Config {
            name: "mesh.p10.test".into(),
            numeric: ircu3_core::p10::ServerNumeric(MESH_NUM),
            description: "the mesh".into(),
            gateway: "h2".into(),
            oper_class: "oper".into(),
            uworld: vec!["services.p10.test".into()],
            servers: Vec::new(),
            uplinks: vec!["hub.p10.test".into()],
            network_features: false,
            network_time: false,
        }));
        assert_eq!(c.check(), Ok(()));
        let request = RequestId(1 << 40 | 2);
        w.input(
            "h1",
            Input::ProposeNetworkConfig {
                request,
                signature: c.sign(&SECRET),
                config: c,
                expect_head: None,
            },
        )
        .expect("known node");
        w.run_for_ms(3_000);
        w.attach_p10_peer(SimP10Peer::new(
            "hub.p10.test",
            1,
            "mesh.p10.test",
            MESH_NUM,
            "linkpass",
        ));
        w.with_p10_peer(|p, now| {
            p.add_server("services.p10.test", 2, None, true, now);
        });
        let mut linked = false;
        for _ in 0..120 {
            w.run_for_ms(500);
            if w.p10_peer().is_some_and(|p| {
                p.registered() && p.got_eob && p.mirror.ours.values().any(|s| s.name == "x.simnet")
            }) && w.server("x").is_some_and(|s| {
                s.state()
                    .p10
                    .servers
                    .values()
                    .any(|s| s.name == "services.p10.test")
            }) {
                linked = true;
                break;
            }
        }
        assert!(linked, "seed {seed}: the border linked and x sees the tree");
        let mark = w.p10_peer().expect("peer").received.len();
        ask_xquery(&mut w, "x", 1, "services.p10.test", "cc-1");
        w.run_for_ms(500);
        let xq: Vec<String> = w.p10_peer().expect("peer").received[mark..]
            .iter()
            .filter(|l| l.contains(" XQ "))
            .cloned()
            .collect();
        assert_eq!(
            xq,
            ["AS XQ AC service:1 :ISUSER +alice +nobody"],
            "seed {seed}"
        );
        // ircu2's `XR`s from the server asked; one from another server is dropped.
        w.with_p10_peer(|p, _| {
            p.send_raw("AB XR AS service:1 :ISUSER YES 1:spoofed:0");
            p.send_raw("AC XR AS service:1 :ISUSER YES 5:alice:0");
            p.send_raw("AC XR AS service:1 :ISUSER NO +nobody");
            p.send_raw("AC XR AS service:1 :ISUSER EOL");
        });
        w.run_for_ms(500);
        assert_eq!(
            xreplies(&w, "x"),
            ["ISUSER YES 5:alice:0", "ISUSER NO +nobody", "ISUSER EOL"]
                .map(|t| (
                    RequestId(1),
                    "services.p10.test".to_string(),
                    "cc-1".to_string(),
                    t.to_string()
                ))
                .to_vec(),
            "seed {seed}"
        );
        assert!(
            !w.service_events("x")
                .iter()
                .any(|e| matches!(e, ServiceEvent::XQueryFailed { .. })),
            "seed {seed}"
        );
        // Not on the tree: refused at once; nothing goes out.
        let mark = w.p10_peer().expect("peer").received.len();
        ask_xquery(&mut w, "x", 2, "nowhere.p10.test", "cc-2");
        w.with_p10_peer(|p, _| {
            p.squit(
                ircu3_p10::base64::ServerNumeric::new(2).expect("numeric"),
                "gone",
                0,
            )
        });
        w.run_for_ms(1_000);
        ask_xquery(&mut w, "x", 3, "services.p10.test", "cc-3");
        w.run_for_ms(500);
        assert_eq!(
            xquery_refusals(&w, "x"),
            ["no such server", "no such server"],
            "seed {seed}"
        );
        assert!(
            w.p10_peer().expect("peer").received[mark..]
                .iter()
                .all(|l| !l.contains(" XQ ")),
            "seed {seed}"
        );
    }
}

/// h2 made the P10 border (signed config 2, mesh numeric 9: x's P10 server is `AS`, y's `AT`, h2's `AJ`) and
/// linked to a scripted ircu2 hub, `hub.p10.test` (`AB`).
fn p10_border(w: &mut World, seed: u64) {
    use ircu3_core::p10::P10Config;
    use ircu3_sim::p10peer::SimP10Peer;
    let mut c = w
        .node("h1")
        .expect("alive")
        .state()
        .network
        .clone()
        .expect("config");
    c.version = 2;
    for m in &mut c.members {
        if m.name == "h2" {
            m.role = netconfig::NetRole::Gateway;
            m.votes = 0;
            m.address = None;
        }
    }
    c.p10 = Some(Box::new(P10Config {
        name: "mesh.p10.test".into(),
        numeric: ircu3_core::p10::ServerNumeric(9),
        description: "the mesh".into(),
        gateway: "h2".into(),
        oper_class: "oper".into(),
        uworld: Vec::new(),
        servers: Vec::new(),
        uplinks: vec!["hub.p10.test".into()],
        network_features: false,
        network_time: false,
    }));
    assert_eq!(c.check(), Ok(()));
    let request = RequestId(1 << 40 | 2);
    w.input(
        "h1",
        Input::ProposeNetworkConfig {
            request,
            signature: c.sign(&SECRET),
            config: c,
            expect_head: None,
        },
    )
    .expect("known node");
    w.run_for_ms(3_000);
    w.attach_p10_peer(SimP10Peer::new(
        "hub.p10.test",
        1,
        "mesh.p10.test",
        9,
        "linkpass",
    ));
    let mut linked = false;
    for _ in 0..120 {
        w.run_for_ms(500);
        if w.p10_peer().is_some_and(|p| {
            p.registered() && p.got_eob && p.mirror.ours.values().any(|s| s.name == "x.simnet")
        }) {
            linked = true;
            break;
        }
    }
    assert!(linked, "seed {seed}: the border linked and shows x");
}

/// The lines the P10 hub received since `mark` that contain `needle`.
fn p10_received(w: &World, mark: usize, needle: &str) -> Vec<String> {
    w.p10_peer().expect("peer").received[mark..]
        .iter()
        .filter(|l| l.contains(needle))
        .cloned()
        .collect()
}

/// The check events of service member `name`'s server: each `Check`'s query, and each `CheckDone` as `None` with its
/// `disconnect`.
fn check_events(w: &World, name: &str) -> Vec<(Option<String>, bool)> {
    w.service_events(name)
        .iter()
        .filter_map(|e| match e {
            ServiceEvent::Check { query, .. } => Some((Some(query.clone()), false)),
            ServiceEvent::CheckDone { disconnect, .. } => Some((None, *disconnect)),
            _ => None,
        })
        .collect()
}

/// An ircu2 server's iauthd asks the service member x its registration checks (iauthd-c's `iauth_xquery` configured
/// with x's server name): the hub sends `AB XQ AS iauth:<routing> :CHECK …` (ircu2's `iauth_cmd_xquery`), x gets it
/// as a check with the line unchanged, and its answer comes back as `AS XR AB iauth:<routing> :<reply>`, which
/// ircu2's `ms_xreply` hands to iauthd. An unanswered check ends when its client registers (the hub's `N` with the
/// check's IP and nick) or when iauthd sends `DISCONNECT`, and x hears it (`CheckDone`). y has no `query.answer`: a
/// check for it is answered `402` at once and never reaches it.
#[test]
fn an_ircu2_servers_iauthd_asks_a_service_member() {
    use ircu3_sim::p10peer::NewUser;
    use std::net::{IpAddr, Ipv4Addr};
    for seed in seed_range_capped(3) {
        let mut w = world(seed, WorldOptions::default(), vec![limits_check()]);
        w.attach_fake_service(
            "x",
            FakeService {
                check_reply: Some("OK".into()),
                ..FakeService::default()
            },
        );
        p10_border(&mut w, seed);
        let drone = "CHECK drone ~drone 10.1.2.3 drone.example * :Drone";
        let mark = w.p10_peer().expect("peer").received.len();
        w.with_p10_peer(|p, _| p.send_raw(&format!("AB XQ AS iauth:5/10.1.2.3/6667 :{drone}")));
        w.run_for_ms(1_000);
        assert_eq!(
            check_events(&w, "x"),
            [(Some(drone.to_string()), false)],
            "seed {seed}"
        );
        assert_eq!(
            p10_received(&w, mark, " XR "),
            ["AS XR AB iauth:5/10.1.2.3/6667 :OK"],
            "seed {seed}"
        );

        // Unanswered: the client registers.
        w.fake_service_mut("x").expect("x").check_reply = None;
        let human = "CHECK human ~human 10.1.2.4 human.example * :Human";
        w.with_p10_peer(|p, _| p.send_raw(&format!("AB XQ AS iauth:6/10.1.2.4/6667 :{human}")));
        w.run_for_ms(1_000);
        w.with_p10_peer(|p, now| {
            p.add_user(
                None,
                &NewUser {
                    ip: IpAddr::V4(Ipv4Addr::new(10, 1, 2, 4)),
                    ..NewUser::plain("human")
                },
                now,
            );
        });
        w.run_for_ms(1_000);
        // Unanswered: the client leaves before registering.
        let gone = "CHECK gone ~gone 10.1.2.5 gone.example * :Gone";
        w.with_p10_peer(|p, _| p.send_raw(&format!("AB XQ AS iauth:7/10.1.2.5/6667 :{gone}")));
        w.run_for_ms(1_000);
        w.with_p10_peer(|p, _| p.send_raw("AB XQ AS iauth:7/10.1.2.5/6667 :DISCONNECT"));
        w.run_for_ms(1_000);
        assert_eq!(
            check_events(&w, "x")[1..],
            [
                (Some(human.to_string()), false),
                (None, false),
                (Some(gone.to_string()), false),
                (None, true),
            ],
            "seed {seed}"
        );

        // y may not answer checks: ircu2's `402` at once, and y hears nothing.
        let mark = w.p10_peer().expect("peer").received.len();
        w.with_p10_peer(|p, _| {
            p.send_raw("AB XQ AT iauth:8/10.1.2.6/6667 :CHECK y y 10.1.2.6 y * :y");
        });
        w.run_for_ms(1_000);
        assert_eq!(
            p10_received(&w, mark, " 402 "),
            ["AJ 402 AB * :Server has disconnected"],
            "seed {seed}"
        );
        assert!(check_events(&w, "y").is_empty(), "seed {seed}");
    }
}

/// The account lookups x's server answered: `(request, name, result)`.
fn account_lookups(
    w: &World,
    name: &str,
) -> Vec<(RequestId, String, ircu3_irc::remote::AccountLookupResult)> {
    w.service_events(name)
        .iter()
        .filter_map(|e| match e {
            ServiceEvent::AccountLookup {
                request,
                name,
                result,
            } => Some((*request, name.clone(), result.clone())),
            _ => None,
        })
        .collect()
}

/// A service member's account lookup through the policy backend of another member (`account.lookup`): h2 has a
/// backend, h1 (asked first, by id) none and says so, so the lookup goes on to h2: a known account comes back as the
/// backend spells it with its id, an unknown one as not found. Without any member with a backend the lookup is
/// unavailable at once; y, without the scope, is refused; nothing is replicated.
#[test]
fn a_service_looks_up_an_account_through_a_member_with_a_policy_backend() {
    use ircu3_irc::remote::AccountLookupResult;
    for seed in seed_range_capped(3) {
        for with_backend in [true, false] {
            let mut x = x_grant();
            x.scopes = x.scopes.with(Scope::AccountLookup);
            let grants = vec![
                x,
                ServiceGrant {
                    nicks: vec!["Y".into()],
                    ..ServiceGrant::new("y", &[Scope::Pseudo])
                },
            ];
            let mut options = WorldOptions::default();
            if with_backend {
                options.account_backends.insert(
                    "h2".into(),
                    BTreeMap::from([("Alice".to_string(), 1), ("bob".to_string(), 2)]),
                );
            }
            let mut w = world_with(seed, options, Vec::new(), grants, None);
            let created = w.created_events().len();
            let lookup = |w: &mut World, from: &str, request: u64, name: &str| {
                w.service_input(
                    from,
                    ServiceInput::AccountLookup {
                        request: RequestId(request),
                        name: name.into(),
                    },
                )
                .expect("known node");
            };
            lookup(&mut w, "x", 1, "alice");
            lookup(&mut w, "x", 2, "mallory");
            lookup(&mut w, "y", 3, "alice");
            w.run_for_ms(1_000);
            let unavailable =
                || AccountLookupResult::Unavailable("no policy backend reachable".into());
            let expected = if with_backend {
                vec![
                    (
                        RequestId(1),
                        "alice".to_string(),
                        AccountLookupResult::Found {
                            name: "Alice".into(),
                            id: 1,
                        },
                    ),
                    (
                        RequestId(2),
                        "mallory".to_string(),
                        AccountLookupResult::NotFound,
                    ),
                ]
            } else {
                vec![
                    (RequestId(1), "alice".to_string(), unavailable()),
                    (RequestId(2), "mallory".to_string(), unavailable()),
                ]
            };
            assert_eq!(account_lookups(&w, "x"), expected, "seed {seed}");
            assert!(account_lookups(&w, "y").is_empty(), "seed {seed}");
            assert!(
                w.service_events("y").iter().any(|e| matches!(
                    e,
                    ServiceEvent::Refused { what, reason }
                        if what == "account lookup" && reason == "missing scope account.lookup"
                )),
                "seed {seed}"
            );
            assert_eq!(
                w.created_events().len(),
                created,
                "seed {seed}: not replicated"
            );
        }
    }
}

/// [`node_config`] held at rules 1.
fn rules1_config(name: &str, id: u32) -> NodeConfig {
    let mut config = node_config(name, id);
    config.max_rules_version = ircu3_core::rules::INITIAL_RULES;
    config
}

/// [`node_config`] advertising rules 2.
fn rules2_config(name: &str, id: u32) -> NodeConfig {
    let mut config = node_config(name, id);
    config.allow_unreleased_rules = true;
    config.max_rules_version = 2;
    config
}

/// GNUWorld's `Mode(chan, "+R", channelTS)` as a server act on rules 2: an older TS becomes the channel's on every hub
/// and `+R` applies, nothing is wiped (alice keeps her op), and clients see the `MODE` only. A newer TS is refused
/// with the reason; on rules 1 any TS is.
#[test]
fn a_service_mode_with_an_older_ts_takes_it_without_a_wipe() {
    for seed in seed_range_capped(3) {
        let grants = vec![
            ServiceGrant {
                scopes: x_grant()
                    .scopes
                    .with(Scope::ChannelMode)
                    .with(Scope::ChannelRegister)
                    .with(Scope::ChannelTs),
                ..x_grant()
            },
            ServiceGrant {
                nicks: vec!["Y".into()],
                ..ServiceGrant::new("y", &[Scope::Pseudo, Scope::SaslAnswer])
            },
        ];
        let mut w = world_configured(
            seed,
            WorldOptions::default(),
            Vec::new(),
            grants,
            None,
            rules2_config,
        );
        w.run_for_ms(5_000);
        for n in HUBS {
            assert_eq!(
                w.snapshot(n).expect("node").rules_version,
                2,
                "seed {seed}: {n}"
            );
        }
        w.attach_fake_service("x", FakeService::default());
        let (a, alice) = client(&mut w, "h2", "alice", "10.2.2.2");
        ask(&mut w, a, "JOIN #chan");
        ask(&mut w, a, "MODE #chan +nt");
        w.run_for_ms(500);
        w.client_take_lines(a);
        let ts = w.server("h1").expect("h1").state().channels["#chan"]
            .created
            .wall_ms
            / 1000;
        let mode = |ts: u64| ServiceAct::ModeTs {
            channel: "#chan".into(),
            changes: vec![ModeChange::Flag {
                flag: ChanFlag::Registered,
                on: true,
            }],
            ts,
        };
        let r = server_act(&mut w, "x", mode(ts + 60));
        w.run_for_ms(200);
        assert_eq!(
            refused(&w, r).as_deref(),
            Some("service: channel timestamp newer than the channel's"),
            "seed {seed}"
        );
        let r = server_act(&mut w, "x", mode(ts - 3600));
        w.run_for_ms(1_000);
        assert!(confirmed(&w, r), "seed {seed}: {:?}", w.inject_outcome(r));
        for n in HUBS {
            let chan = &w.server(n).expect("alive").state().channels["#chan"];
            assert_eq!(chan.created.wall_ms / 1000, ts - 3600, "seed {seed}: {n}");
            assert!(
                chan.modes.registered && chan.modes.topic_ops,
                "seed {seed}: {n}"
            );
            assert!(chan.members[&alice].op, "seed {seed}: {n}");
        }
        let lines = w.client_take_lines(a);
        let modes: Vec<&String> = lines.iter().filter(|l| l.contains(" MODE ")).collect();
        assert_eq!(modes.len(), 1, "seed {seed}: {lines:?}");
        assert!(
            from_a_server(&lines, " MODE #chan +R").is_some(),
            "seed {seed}: {lines:?}"
        );
    }
    // Rules 1: refused.
    let mut w = world_configured(
        0,
        WorldOptions::default(),
        Vec::new(),
        default_grants(),
        None,
        rules1_config,
    );
    w.attach_fake_service("x", FakeService::default());
    let (a, _) = client(&mut w, "h2", "alice", "10.2.2.2");
    ask(&mut w, a, "JOIN #chan");
    w.run_for_ms(500);
    let r = server_act(
        &mut w,
        "x",
        ServiceAct::OpModeTs {
            channel: "#chan".into(),
            changes: Vec::new(),
            ts: 1,
        },
    );
    w.run_for_ms(200);
    assert_eq!(
        refused(&w, r).as_deref(),
        Some("service: needs rules version 2")
    );
    // A pseudo-user has no client certificate: an introduction claiming one is refused.
    let mut op = introduce_op();
    if let InjectOp::Introduce {
        tls_fingerprint, ..
    } = &mut op
    {
        *tls_fingerprint = Some("0f".repeat(32));
    }
    let r = w.inject("x", op).expect("x");
    w.run_for_ms(200);
    assert_eq!(
        refused(&w, r).as_deref(),
        Some("service: not a service payload")
    );
}

/// [`node_config`] advertising the unreleased rules (`allow_unreleased_rules`).
fn unreleased_config(name: &str, id: u32) -> NodeConfig {
    let mut config = node_config(name, id);
    config.allow_unreleased_rules = true;
    config.max_rules_version = ircu3_core::rules::UNRELEASED_MAX_RULES;
    config
}

/// [`unreleased_config`], but h3 is held at the released rules.
fn unreleased_but_h3_config(name: &str, id: u32) -> NodeConfig {
    if name == "h3" {
        node_config(name, id)
    } else {
        unreleased_config(name, id)
    }
}

/// X silences more senders at once than `MAXSILES` allows a user, as ircu2 lets a services server's user do
/// (`forward_silences` checks the limits only `if (MyUser(sptr))`): from rules 3 every node keeps all of X's entries,
/// and a sender silenced past the 25th entry has its message dropped at its own server (X's service never sees it),
/// while an unsilenced sender's message is answered. With h3 held at rules 2 the network stays at rules 2 and X's
/// list is capped at 25, so that sender is answered.
#[test]
fn a_pseudo_user_silences_more_senders_than_maxsiles_from_rules_3() {
    use ircu3_core::event::SilenceChange;
    use ircu3_core::rules;
    assert_eq!(rules::SERVICE_SILENCE_UNCAPPED_RULES, 3);
    let flooders = rules::MAX_SILENCE + 5;
    let late = format!("flood{}", flooders - 1);
    for seed in seed_range_capped(3) {
        for want in [3, 2] {
            let config: fn(&str, u32) -> NodeConfig = if want == 3 {
                unreleased_config
            } else {
                unreleased_but_h3_config
            };
            let mut w = world_configured(
                seed,
                WorldOptions::default(),
                Vec::new(),
                default_grants(),
                None,
                config,
            );
            for n in HUBS {
                let st = w.server(n).expect("hub").state();
                assert_eq!(st.rules_version, want, "seed {seed}: {n}");
            }
            w.attach_fake_service(
                "x",
                FakeService {
                    echo: true,
                    ..FakeService::default()
                },
            );
            let r = introduce_x(&mut w);
            w.run_for_ms(1_000);
            assert!(confirmed(&w, r), "seed {seed}");
            let changes: Vec<SilenceChange> = (0..flooders)
                .map(|i| SilenceChange {
                    mask: format!("flood{i}!*@*"),
                    on: true,
                })
                .collect();
            let r = w
                .inject(
                    "x",
                    InjectOp::Silence {
                        session: X,
                        changes,
                    },
                )
                .expect("x");
            w.run_for_ms(1_000);
            assert!(confirmed(&w, r), "seed {seed}: {:?}", w.inject_outcome(r));
            let held = if want == 3 {
                flooders
            } else {
                rules::MAX_SILENCE
            };
            for n in ["h1", "h2", "h3", "x"] {
                let st = w.server(n).expect("alive").state();
                assert_eq!(st.users[&X].silence.len(), held, "seed {seed}: {n}");
            }

            let (f, _) = client(&mut w, "h2", &late, "10.2.2.3");
            let (a, _) = client(&mut w, "h2", "alice", "10.2.2.2");
            let lines = ask(&mut w, a, "PRIVMSG X :hello");
            assert!(
                has(&lines, "NOTICE alice :echo: hello"),
                "seed {seed}: {lines:?}"
            );
            let lines = ask(&mut w, f, "PRIVMSG X :spam");
            let seen = w.service_events("x").iter().any(
                |e| matches!(e, ServiceEvent::Message { message, .. } if message.text == "spam"),
            );
            if want == 3 {
                assert!(lines.is_empty(), "seed {seed}: {lines:?}");
                assert!(!seen, "seed {seed}: dropped at h2");
            } else {
                assert!(has(&lines, "echo: spam"), "seed {seed}: {lines:?}");
                assert!(seen, "seed {seed}");
            }
        }
    }
}
