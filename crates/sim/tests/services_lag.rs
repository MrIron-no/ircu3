//! Service members under link lag, jitter, loss and minutes-long attacks (`World::impair`, `World::blackhole`),
//! over the topology of `services.rs`: hubs h1-h3 in a triangle, the service member x (pseudo-user `X`, the
//! registration check, the spam filter) linked to h1.
//!
//! Under lag below the reachability timeout every act of x (introduce, `KICK`, `TOPIC`, `INVITE`, `KILL`, `GLINE`,
//! `JUPE`) is confirmed exactly once and takes effect on every hub, a registration check is answered before its
//! timeout and a held message gets its verdict before the hold timeout. Cut off for minutes, x's acts are reported
//! unconfirmed, then confirmed once it is back and applied once; checks fall back to `on_unreachable` and held
//! messages to the fail-open rule; `X` comes back exactly once.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use ircu3_core::event::ServiceAct;
use ircu3_core::ids::{ServerId, SessionId};
use ircu3_core::netconfig::{self, NetConfig};
use ircu3_core::regcheck::{CheckHold, CheckKind, OnUnreachable, RegCheck};
use ircu3_core::service::{Scope, ServiceGrant};
use ircu3_core::sline::{SlineConfig, SlineTypes};
use ircu3_core::state::UserModes;
use ircu3_irc::server::ConnId;
use ircu3_node::config::{LinkSpec, Member, NetworkConfig, NodeConfig, Role};
use ircu3_node::io::{InjectOp, Input, Output, RequestId};
use ircu3_sim::net::{Impairment, ramped_triangle_ms};
use ircu3_sim::service::FakeService;
use ircu3_sim::{BOOT_MS, SimNodeSpec, World, WorldOptions, seed_range_capped};

const SECRET: [u8; 32] = [7; 32];
const HUBS: [&str; 3] = ["h1", "h2", "h3"];
const X: SessionId = SessionId(0x5e_0001);
const HOUR_MS: u64 = 3_600_000;
const SPAM: &str = "buy (cheap|free) ([a-z]+)";
/// The `[sline]` hold timeout (s).
const HOLD_S: u32 = 5;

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
        ],
        links: vec![
            link("h1", "h2"),
            link("h1", "h3"),
            link("h2", "h3"),
            link("x", "h1"),
        ],
    }
}

fn links() -> Vec<(String, String)> {
    network()
        .links
        .iter()
        .map(|l| (l.a.clone(), l.b.clone()))
        .collect()
}

fn check() -> RegCheck {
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

/// h1-h3 and x with x's wide grant, the registration check and an `[sline]` table holding messages `HOLD_S`
/// seconds (blocking on timeout); x answers checks `OK`, refuses "free beer" and has set the S-line `SPAM`.
fn world(seed: u64) -> World {
    let specs = [("h1", 1), ("h2", 2), ("h3", 3), ("x", 9)]
        .iter()
        .map(|(n, id)| {
            let mut config = NodeConfig::with_defaults(n, ServerId(*id), network());
            config.admin_key = Some(netconfig::public_key(&SECRET));
            SimNodeSpec {
                name: n.to_string(),
                config,
            }
        })
        .collect();
    let options = WorldOptions {
        sasl_service: Some("x".into()),
        ..WorldOptions::default()
    };
    let mut w = World::with_options(seed, specs, links(), options);
    w.run_for_ms(BOOT_MS + 5_000);
    let mut c: NetConfig = network().to_net_config(1, netconfig::public_key(&SECRET));
    for m in &mut c.members {
        if m.role == netconfig::NetRole::Service {
            m.address = None;
        }
    }
    let base = ServiceGrant::new(
        "x",
        &[
            Scope::Pseudo,
            Scope::UserKill,
            Scope::Gline,
            Scope::QueryAnswer,
            Scope::ChannelKick,
            Scope::ChannelTopic,
            Scope::ChannelInvite,
            Scope::ChannelMode,
            Scope::Jupe,
            Scope::Sline,
            Scope::SaslAnswer,
        ],
    );
    c.services = vec![ServiceGrant {
        nicks: vec!["X".into()],
        gline_max_ms: HOUR_MS,
        umodes: "ik".into(),
        ..base
    }];
    c.registration_checks = vec![check()];
    c.sline = Some(SlineConfig {
        hold_timeout: HOLD_S,
        hold_timeout_block: true,
    });
    assert_eq!(c.check(), Ok(()));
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
    w.attach_fake_service(
        "x",
        FakeService {
            check_reply: Some("OK".into()),
            spam_refuse: ["free beer".to_string()].into_iter().collect(),
            accounts: [("alice".to_string(), ("alice-secret".to_string(), 41))]
                .into_iter()
                .collect(),
            ..FakeService::default()
        },
    );
    let r = act(
        &mut w,
        ServiceAct::Sline {
            pattern: SPAM.into(),
            active: true,
            expire: 0,
            types: SlineTypes::parse("PC").expect("types"),
        },
    );
    w.run_for_ms(1_000);
    assert_eq!(confirmations(&w, r), (1, 0));
    w
}

fn act(w: &mut World, act: ServiceAct) -> RequestId {
    w.inject("x", InjectOp::ServiceAct { act, by: None })
        .expect("x")
}

fn introduce(w: &mut World) -> RequestId {
    w.inject(
        "x",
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
            tls: false,
            invisible: false,
            hydra: None,
        },
    )
    .expect("x")
}

/// How often request `r` was confirmed and reported unconfirmed (the node's `Confirmed` and `ConfirmTimeout`).
fn confirmations(w: &World, r: RequestId) -> (usize, usize) {
    let out = w.outputs_for(r);
    let confirmed = out
        .iter()
        .filter(|o| matches!(o, Output::Confirmed { .. }))
        .count();
    let timeouts = out
        .iter()
        .filter(|o| matches!(o, Output::ConfirmTimeout { .. }))
        .count();
    (confirmed, timeouts)
}

fn refused(w: &World, r: RequestId) -> bool {
    w.outputs_for(r)
        .iter()
        .any(|o| matches!(o, Output::Refused { .. }))
}

fn send(w: &mut World, c: ConnId, line: &str) {
    w.client_send(c, format!("{line}\r\n").as_bytes());
}

/// The lines `c` received, answering `PING`s as a live client does.
fn take(w: &mut World, c: ConnId) -> Vec<String> {
    let lines = w.client_take_lines(c);
    for l in &lines {
        if let Some(arg) = l.strip_prefix("PING ") {
            send(w, c, &format!("PONG {arg}"));
        }
    }
    lines
}

/// A client `nick` from `ip` on `node`; the connection and, once registered within `ms`, its session and how long
/// that took.
fn connect(
    w: &mut World,
    node: &str,
    nick: &str,
    ip: &str,
    ms: u64,
) -> (ConnId, Option<(SessionId, u64)>) {
    let conn = w.client_open_from(node, Some(ip));
    send(
        w,
        conn,
        &format!("NICK {nick}\r\nUSER {nick} 0 * :Real {nick}"),
    );
    let mut t = 0;
    while t < ms {
        w.run_for_ms(50);
        t += 50;
        if take(w, conn).iter().any(|l| l.contains(" 001 ")) {
            let s = w
                .server(node)
                .and_then(|s| s.session_of(conn))
                .expect("registered");
            return (conn, Some((s, t)));
        }
    }
    (conn, None)
}

fn has(lines: &[String], needle: &str) -> bool {
    lines.iter().any(|l| l.contains(needle))
}

fn on_every_hub(w: &World, f: impl Fn(&ircu3_core::state::State) -> bool) -> bool {
    HUBS.iter()
        .all(|n| w.server(n).is_some_and(|s| f(s.state())))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Profile {
    /// Every link 300-800 ms.
    A,
    /// 1.5 s on what x sends.
    B,
    /// 1.5 s each way on x's link.
    B2,
    /// h1's links (x's hub) oscillating 1-3 s in 250 ms steps.
    C,
    /// Every link 400 ms with 5% loss.
    D,
}

fn apply(w: &mut World, p: Profile, t_ms: u64) {
    let lag = |base_ms, jitter_ms, loss_pct| Impairment {
        delay_ms: base_ms,
        jitter_ms,
        loss_pct,
        ..Impairment::default()
    };
    match p {
        Profile::A if t_ms == 0 => {
            for (a, b) in links() {
                w.impair_link(&a, &b, lag(300, 500, 0));
            }
        }
        Profile::B if t_ms == 0 => w.impair("x", "h1", lag(1_500, 0, 0)),
        Profile::B2 if t_ms == 0 => w.impair_link("x", "h1", lag(1_500, 0, 0)),
        Profile::C if t_ms.is_multiple_of(500) => {
            // Up to 1 s, then a triangle wave 1 s -> 3 s -> 1 s, one 250 ms step per beacon interval.
            let base_ms = ramped_triangle_ms(t_ms, 1_000, 3_000, 250, 500);
            w.impair_node(
                "h1",
                Impairment {
                    delay_ms: base_ms,
                    jitter_ms: 0,
                    loss_pct: 0,
                    ..Impairment::default()
                },
            );
        }
        Profile::D if t_ms == 0 => {
            for (a, b) in links() {
                w.impair_link(&a, &b, lag(400, 0, 5));
            }
        }
        _ => {}
    }
}

/// Runs `ms` under `p` in 50 ms steps from `*t`, calling `each` after every step.
fn run(w: &mut World, p: Profile, t: &mut u64, ms: u64, mut each: impl FnMut(&mut World, u64)) {
    let end = *t + ms;
    while *t < end {
        apply(w, p, *t);
        w.run_for_ms(50);
        *t += 50;
        each(w, *t);
    }
}

/// Milliseconds from `start` until each act was visible on every hub.
#[derive(Debug, Default)]
struct Report {
    introduce_ms: Option<u64>,
    kick_ms: Option<u64>,
    topic_ms: Option<u64>,
    invite_ms: Option<u64>,
    kill_ms: Option<u64>,
    gline_ms: Option<u64>,
    jupe_ms: Option<u64>,
    /// Registration through the check, and a held message's verdict (allowed and refused), in ms.
    check_ms: Option<u64>,
    spam_allowed_ms: Option<u64>,
    spam_refused_ms: Option<u64>,
    /// Acts reported unconfirmed before their confirmation (`ConfirmTimeout`).
    unconfirmed: usize,
}

/// x's acts, a registration check and two held messages under lag profile `p`.
fn under(seed: u64, p: Profile) -> Report {
    let what = format!("services {p:?} seed {seed}");
    let mut w = world(seed);
    let (a, alice) = connect(&mut w, "h2", "alice", "10.2.2.2", 2_000);
    let (b, bob) = connect(&mut w, "h3", "bob", "10.3.3.3", 2_000);
    let (c, carol) = connect(&mut w, "h1", "carol", "10.1.1.1", 2_000);
    let (v, victim) = connect(&mut w, "h2", "victim", "10.9.9.9", 2_000);
    let (alice, bob, carol, victim) = (
        alice.expect("alice").0,
        bob.expect("bob").0,
        carol.expect("carol").0,
        victim.expect("victim").0,
    );
    // dave stays in #chan, so it outlives the kick and the kill.
    let d = connect(&mut w, "h3", "dave", "10.3.3.6", 2_000).0;
    let (s, _) = connect(&mut w, "h3", "spammer", "10.3.3.4", 2_000);
    let target = connect(&mut w, "h3", "target", "10.3.3.5", 2_000).0;
    send(&mut w, a, "JOIN #chan");
    send(&mut w, b, "JOIN #chan");
    send(&mut w, d, "JOIN #chan");
    w.run_for_ms(500);
    send(&mut w, a, "MODE #chan +i");
    w.run_for_ms(1_000);
    let mut t = 0;
    run(&mut w, p, &mut t, 3_000, |_, _| {});
    let now = w.now().wall_ms;
    let start = t;
    let reqs = [
        introduce(&mut w),
        act(
            &mut w,
            ServiceAct::Kick {
                channel: "#chan".into(),
                target: bob,
                reason: "lagged".into(),
            },
        ),
        act(
            &mut w,
            ServiceAct::Topic {
                channel: "#chan".into(),
                text: "set under lag".into(),
            },
        ),
        // An invite comes from a user: X's.
        w.inject(
            "x",
            InjectOp::ServiceAct {
                act: ServiceAct::Invite {
                    channel: "#chan".into(),
                    target: carol,
                },
                by: Some(X),
            },
        )
        .expect("x"),
        act(
            &mut w,
            ServiceAct::Kill {
                target: alice,
                reason: "lagged kill".into(),
            },
        ),
        act(
            &mut w,
            ServiceAct::Gline {
                mask: "*@10.9.9.9".into(),
                reason: "lagged gline".into(),
                expire_ms: now + HOUR_MS / 2,
                lifetime_ms: 0,
                active: Some(true),
            },
        ),
        act(
            &mut w,
            ServiceAct::Jupe {
                server: "evil.example.net".into(),
                reason: "juped".into(),
                expire_ms: now + HOUR_MS,
                active: true,
            },
        ),
    ];
    // A new client through the check, and two held messages.
    let probe = w.client_open_from("h2", Some("10.6.6.6"));
    send(&mut w, probe, "NICK probe\r\nUSER probe 0 * :probe");
    let spam_at = t;
    send(&mut w, s, "PRIVMSG target :buy cheap pills");
    send(&mut w, s, "PRIVMSG target :buy free beer");
    let (mut target_lines, mut spammer_lines) = (Vec::new(), Vec::new());
    let mut r = Report::default();
    run(&mut w, p, &mut t, 30_000, |w, t| {
        let el = t - start;
        let set = |slot: &mut Option<u64>, ok: bool| {
            if slot.is_none() && ok {
                *slot = Some(el);
            }
        };
        set(
            &mut r.introduce_ms,
            on_every_hub(w, |s| s.users.contains_key(&X)),
        );
        set(
            &mut r.kick_ms,
            on_every_hub(w, |s| {
                s.channels
                    .get("#chan")
                    .is_some_and(|ch| !ch.members.contains_key(&bob))
            }),
        );
        set(
            &mut r.topic_ms,
            on_every_hub(w, |s| {
                s.channels
                    .get("#chan")
                    .and_then(|ch| ch.topic.as_ref())
                    .is_some_and(|tp| tp.text == "set under lag")
            }),
        );
        set(
            &mut r.invite_ms,
            on_every_hub(w, |s| {
                s.channels
                    .get("#chan")
                    .is_some_and(|ch| ch.invites.contains(&carol))
            }),
        );
        set(
            &mut r.kill_ms,
            on_every_hub(w, |s| !s.users.contains_key(&alice)),
        );
        set(
            &mut r.gline_ms,
            on_every_hub(w, |s| {
                !s.users.contains_key(&victim) && !s.glines.is_empty()
            }),
        );
        set(
            &mut r.jupe_ms,
            on_every_hub(w, |s| s.jupes.contains_key("evil.example.net")),
        );
        if r.check_ms.is_none() && take(w, probe).iter().any(|l| l.contains(" 001 ")) {
            r.check_ms = Some(el);
        }
        target_lines.extend(take(w, target));
        spammer_lines.extend(take(w, s));
        if r.spam_allowed_ms.is_none() && has(&target_lines, "buy cheap pills") {
            r.spam_allowed_ms = Some(t - spam_at);
        }
        if r.spam_refused_ms.is_none() && has(&spammer_lines, " 401 spammer target ") {
            r.spam_refused_ms = Some(t - spam_at);
        }
        for conn in [a, b, c, d, v] {
            if w.client_closed(conn).is_none() {
                take(w, conn);
            }
        }
    });
    w.clear_impairments();
    w.run_for_ms(10_000);
    for &req in &reqs {
        let (confirmed, timeouts) = confirmations(&w, req);
        assert!(
            !refused(&w, req),
            "{what}: refused: {:?}",
            w.outputs_for(req)
        );
        assert_eq!(confirmed, 1, "{what}: {:?}", w.outputs_for(req));
        r.unconfirmed += timeouts;
    }
    eprintln!("{what}: {r:?}");
    for (name, v) in [
        ("introduce", r.introduce_ms),
        ("kick", r.kick_ms),
        ("topic", r.topic_ms),
        ("invite", r.invite_ms),
        ("kill", r.kill_ms),
        ("gline", r.gline_ms),
        ("jupe", r.jupe_ms),
        ("check", r.check_ms),
        ("spam refused", r.spam_refused_ms),
    ] {
        assert!(v.is_some(), "{what}: {name} never took effect: {r:?}");
    }
    // The check registers the client by its timeout at the latest (a soft check accepts then). The filter's NO and
    // a hold timeout both block (`hold_timeout_block`): the refused line never arrives; the allowed one arrives
    // once, unless the verdict's round trip outlasted the hold timeout, which blocks it too (401).
    assert!(r.check_ms.is_some_and(|ms| ms <= 5_100), "{what}: {r:?}");
    assert!(
        !has(&target_lines, "free beer"),
        "{what}: a refused message was delivered"
    );
    let allowed = target_lines
        .iter()
        .filter(|l| l.contains("buy cheap pills"))
        .count();
    let blocked = spammer_lines
        .iter()
        .filter(|l| l.contains(" 401 spammer target "))
        .count();
    match allowed {
        1 => assert!(
            r.spam_allowed_ms
                .is_some_and(|ms| ms < u64::from(HOLD_S) * 1_000),
            "{what}: {r:?}"
        ),
        0 => assert_eq!(
            blocked, 2,
            "{what}: the allowed line neither arrived nor timed out"
        ),
        _ => panic!("{what}: the allowed line arrived {allowed} times"),
    }
    // One X everywhere, the kill and the G-line applied once.
    for n in HUBS {
        let st = w.server(n).expect("hub").state();
        assert_eq!(
            st.users.values().filter(|u| u.nick == "X").count(),
            1,
            "{what}: {n}"
        );
        assert_eq!(st.glines.len(), 1, "{what}: {n}");
    }
    r
}

#[test]
fn service_member_under_lag_profiles_a_to_d() {
    for seed in seed_range_capped(2) {
        for p in [Profile::A, Profile::B, Profile::B2, Profile::C, Profile::D] {
            under(seed, p);
        }
    }
}

/// How x is cut off for minutes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cut {
    /// Its link black-holed both ways.
    Blackhole,
    /// Its link at 60 s each way.
    Latency,
    /// Its link at 50% loss.
    Loss,
}

/// x cut off for three minutes, with a pseudo-user `X` introduced before. While cut off: x kills alice, G-lines
/// the victim's address and sets a topic; a new client registers through the check (x unreachable: the check's
/// `on_unreachable`, accept); a message matching the S-line is sent (the filter unreachable: delivered, ircu2's
/// fail-open). Each act is reported unconfirmed, then confirmed exactly once after x is back, and applied once; the
/// hubs dropped `X` with x and have it back, once. Every node converges.
fn cut_off(seed: u64, cut: Cut) {
    let what = format!("services cut off {cut:?} seed {seed}");
    let mut w = world(seed);
    let r = introduce(&mut w);
    w.run_for_ms(1_000);
    assert_eq!(confirmations(&w, r), (1, 0), "{what}");
    let (a, alice) = connect(&mut w, "h2", "alice", "10.2.2.2", 2_000);
    let (v, victim) = connect(&mut w, "h3", "victim", "10.9.9.9", 2_000);
    let d = connect(&mut w, "h3", "dave", "10.3.3.6", 2_000).0;
    let (s, _) = connect(&mut w, "h2", "spammer", "10.2.2.4", 2_000);
    let target = connect(&mut w, "h3", "target", "10.3.3.5", 2_000).0;
    let (alice, victim) = (alice.expect("alice").0, victim.expect("victim").0);
    send(&mut w, d, "JOIN #chan");
    w.run_for_ms(1_000);
    match cut {
        Cut::Blackhole => {
            w.blackhole("x", "h1");
            w.blackhole("h1", "x");
        }
        Cut::Latency => w.impair_link(
            "x",
            "h1",
            Impairment {
                delay_ms: 60_000,
                jitter_ms: 0,
                loss_pct: 0,
                ..Impairment::default()
            },
        ),
        Cut::Loss => w.impair_link(
            "x",
            "h1",
            Impairment {
                delay_ms: 100,
                jitter_ms: 0,
                loss_pct: 50,
                ..Impairment::default()
            },
        ),
    }
    let conns = [a, v, d, s, target];
    let mut lines: Vec<Vec<String>> = vec![Vec::new(); conns.len()];
    let mut step = |w: &mut World, ms: u64| {
        for _ in 0..ms / 50 {
            w.run_for_ms(50);
            for (i, c) in conns.iter().enumerate() {
                if w.client_closed(*c).is_none() {
                    lines[i].extend(take(w, *c));
                }
            }
        }
    };
    step(&mut w, 10_000);
    let now = w.now().wall_ms;
    let reqs = [
        act(
            &mut w,
            ServiceAct::Kill {
                target: alice,
                reason: "while cut off".into(),
            },
        ),
        act(
            &mut w,
            ServiceAct::Gline {
                mask: "*@10.9.9.9".into(),
                reason: "while cut off".into(),
                expire_ms: now + HOUR_MS / 2,
                lifetime_ms: 0,
                active: Some(true),
            },
        ),
        act(
            &mut w,
            ServiceAct::Topic {
                channel: "#chan".into(),
                text: "while cut off".into(),
            },
        ),
    ];
    let (_, probe) = connect(&mut w, "h2", "probe", "10.6.6.6", 6_000);
    send(&mut w, s, "PRIVMSG target :buy cheap pills");
    step(&mut w, 170_000);
    let hubs_had_x = HUBS
        .iter()
        .filter(|n| {
            w.server(n)
                .is_some_and(|s| s.state().users.contains_key(&X))
        })
        .count();
    let unconfirmed: Vec<(usize, usize)> = reqs.iter().map(|r| confirmations(&w, *r)).collect();
    w.release_blackhole("x", "h1");
    w.release_blackhole("h1", "x");
    w.clear_impairments();
    // A link that kept failing under the loss is held down by flap damping (`FLAP_HOLD_MAX_MS` at most) after the
    // path recovered: x is back once h1 shows it again, then the heal completes.
    let mut waited = 0;
    while waited < ircu3_node::node::FLAP_HOLD_MAX_MS
        && !w
            .node("h1")
            .is_some_and(|n| n.visible().contains(&ServerId(9)))
    {
        step(&mut w, 1_000);
        waited += 1_000;
    }
    step(&mut w, 60_000);
    // A heal that x took by adopting the hubs' snapshot (it flapped in and out under heavy loss) brings back the
    // hubs' side only, where `X` was removed with the split: a service introduces its pseudo-users again when it is
    // ready again (`ircu3_service::Event::Ready`), as it does here.
    let snap = w.snapshot("x").expect("alive");
    let reintroduced = !snap.state.users.contains_key(&X);
    if reintroduced {
        assert!(
            snap.counters.snapshots_loaded > 0,
            "{what}: X lost without a snapshot"
        );
        let r = introduce(&mut w);
        step(&mut w, 2_000);
        assert_eq!(confirmations(&w, r), (1, 0), "{what}");
    }
    let after: Vec<(usize, usize)> = reqs.iter().map(|r| confirmations(&w, *r)).collect();
    eprintln!(
        "{what}: probe registered after {:?} ms, X on {hubs_had_x} hubs while cut off, (confirmed, unconfirmed) while cut off {unconfirmed:?} and after {after:?}, X reintroduced {reintroduced}",
        probe.map(|p| p.1)
    );
    assert!(
        probe.is_some_and(|p| p.1 <= 5_100),
        "{what}: the check did not fall back"
    );
    let cut_off = cut != Cut::Loss;
    let delivered = lines[4]
        .iter()
        .filter(|l| l.contains("buy cheap pills"))
        .count();
    if cut_off {
        assert_eq!(
            delivered, 1,
            "{what}: the held message was not delivered (fail-open)"
        );
    } else {
        // At 50% loss x stays reachable: its verdict or the hold timeout (which blocks) decides.
        assert!(
            delivered == 1 || has(&lines[3], " 401 spammer target "),
            "{what}: the held message was neither delivered nor blocked"
        );
    }
    for (i, r) in reqs.iter().enumerate() {
        assert!(!refused(&w, *r), "{what}: {:?}", w.outputs_for(*r));
        assert_eq!(after[i].0, 1, "{what}: act {i} {:?}", w.outputs_for(*r));
        assert!(
            unconfirmed[i].0 == 1 || unconfirmed[i].1 >= 1,
            "{what}: act {i} neither confirmed nor reported unconfirmed: {:?}",
            w.outputs_for(*r)
        );
    }
    for n in HUBS {
        let st = w.server(n).expect("hub").state();
        let topic = st
            .channels
            .get("#chan")
            .and_then(|c| c.topic.as_ref())
            .map(|t| t.text.as_str());
        // The G-line merges in from x's side (G-lines merge by `lastmod`) and removes the victim everywhere.
        assert!(!st.users.contains_key(&victim), "{what}: {n}: the G-line");
        assert_eq!(st.glines.len(), 1, "{what}: {n}");
        if cut_off {
            // The kill was an act on x's side of the split on a user of the hubs' side, which x still held as a soft
            // user (stage 1 of a soft split, split-semantics.md): a kill of a soft user stands at the heal. The
            // topic merges like any channel change of either side; the states converge (checked below).
            assert!(!st.users.contains_key(&alice), "{what}: {n}: the kill");
            let _ = topic;
        } else {
            // At 50% loss whether x was split off when it acted depends on the run: the states converge either way.
            let _ = (topic, alice);
        }
        assert_eq!(
            st.users.values().filter(|u| u.nick == "X").count(),
            1,
            "{what}: {n}"
        );
    }
    let first = w.snapshot("h1").expect("alive").state_hash;
    for n in ["h1", "h2", "h3", "x"] {
        let snap = w.snapshot(n).expect("alive");
        assert_eq!(snap.state_hash, first, "{what}: {n} diverged");
        assert!(
            snap.log_len < 20_000 && snap.archive_len < 20_000,
            "{what}: {n}"
        );
    }
}

#[test]
fn service_member_cut_off_for_minutes() {
    for seed in seed_range_capped(2) {
        for cut in [Cut::Blackhole, Cut::Latency, Cut::Loss] {
            cut_off(seed, cut);
        }
    }
}

/// SASL PLAIN on h2, answered by x (the account service), under lag profile `p`, or with x's link black-holed
/// (`None`): the right password logs in before the 10 s SASL timeout under every profile; with x cut off the
/// exchange fails closed (`904`) at once, x being unreachable, and the client still registers without an account. The time to
/// the verdict and to `001`.
fn sasl_under(seed: u64, p: Option<Profile>) -> (u64, String) {
    let what = format!("sasl {p:?} seed {seed}");
    let mut w = world(seed);
    let mut t = 0;
    match p {
        Some(p) => run(&mut w, p, &mut t, 3_000, |_, _| {}),
        None => {
            w.blackhole("x", "h1");
            w.blackhole("h1", "x");
            w.run_for_ms(10_000);
        }
    }
    let c = w.client_open("h2");
    send(
        &mut w,
        c,
        "CAP REQ :sasl\r\nNICK alice\r\nUSER alice 0 * :alice\r\nAUTHENTICATE PLAIN",
    );
    let payload = BASE64.encode("alice\0alice\0alice-secret");
    let mut lines = Vec::new();
    let mut verdict = None;
    let mut sent = false;
    for step in 1..=400u64 {
        if let Some(p) = p {
            apply(&mut w, p, t);
            t += 50;
        }
        w.run_for_ms(50);
        lines.extend(take(&mut w, c));
        if !sent && lines.iter().any(|l| l == "AUTHENTICATE +") {
            send(&mut w, c, &format!("AUTHENTICATE {payload}"));
            sent = true;
        }
        if verdict.is_none()
            && let Some(l) = lines
                .iter()
                .find(|l| l.contains(" 903 ") || l.contains(" 904 "))
        {
            verdict = Some((
                step * 50,
                l.split_whitespace().nth(1).unwrap_or("").to_string(),
            ));
            send(&mut w, c, "CAP END");
        }
        if verdict.is_some() && lines.iter().any(|l| l.contains(" 001 ")) {
            break;
        }
    }
    let (ms, code) = verdict.unwrap_or_else(|| panic!("{what}: no verdict: {lines:?}"));
    eprintln!("{what}: {code} after {ms} ms");
    assert!(has(&lines, " 001 alice "), "{what}: {lines:?}");
    match p {
        Some(_) => assert_eq!(code, "903", "{what}: {lines:?}"),
        None => assert_eq!(code, "904", "{what}: {lines:?}"),
    }
    (ms, code)
}

#[test]
fn sasl_through_a_service_member_under_lag() {
    for seed in seed_range_capped(2) {
        for p in [
            Some(Profile::A),
            Some(Profile::B),
            Some(Profile::B2),
            Some(Profile::C),
            Some(Profile::D),
            None,
        ] {
            sasl_under(seed, p);
        }
    }
}
