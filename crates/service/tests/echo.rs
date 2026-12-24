//! The echo service of the README against a small in-process mesh: hubs h1 and h2 (each an ircu3 `Server` under the
//! same tokio runner) and the service member x linked to h1, over in-memory links. Once the signed config with x's
//! grant applies, the service introduces its pseudo-user `Echo`; a user of h2 messages it and gets the echo back;
//! a nick outside the grant is refused at once with a clear error; a user `OPMODE` from x's server opers and de-opers
//! alice on every hub.

use std::collections::BTreeMap;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ircu3_core::ids::{Incarnation, ServerId, SessionId, Time};
use ircu3_core::netconfig;
use ircu3_core::oper::OperGrant;
use ircu3_core::p10::UserOpMode;
use ircu3_core::rules;
use ircu3_core::service::{Scope, ServiceGrant};
use ircu3_core::state::UserModes;
use ircu3_irc::config::ServerConfig;
use ircu3_irc::conn::PeerInfo;
use ircu3_irc::server::{ConnId, Server, ServerInput, ServerOutput};
use ircu3_node::config::{LinkSpec, Member, NetworkConfig, NodeConfig, Role};
use ircu3_node::io::{InjectOp, Input, MsgKind, MsgTarget, RequestId};
use ircu3_service::runner::{BoxFuture, BoxStream, Clock};
use ircu3_service::{
    Connector, Event, PseudoUser, Runner, RunnerHandle, ServerHost, ServiceCore, SubmitError,
};

const SECRET: [u8; 32] = [7; 32];
const ALICE: SessionId = SessionId(0xa11ce);

fn network() -> NetworkConfig {
    let member = |name: &str, id: u32, role: Role| Member {
        name: name.into(),
        id: ServerId(id),
        role,
        address: (role != Role::Service).then(|| format!("{name}:7000")),
        cert_sha256: vec![format!("{id:0>64}")],
        key_sha256: Vec::new(),
        votes: None,
        client_address: None,
    };
    let link = |a: &str, b: &str| LinkSpec {
        a: a.into(),
        b: b.into(),
    };
    NetworkConfig {
        name: "testnet".into(),
        casemapping: "rfc1459".into(),
        members: vec![
            member("h1", 1, Role::Hub),
            member("h2", 2, Role::Hub),
            member("x", 9, Role::Service),
        ],
        links: vec![link("h1", "h2"), link("x", "h1")],
    }
}

fn node_config(name: &str, id: u32) -> NodeConfig {
    let mut c = NodeConfig::with_defaults(name, ServerId(id), network());
    c.max_rules_version = rules::UNRELEASED_MAX_RULES;
    c.allow_unreleased_rules = true;
    c.admin_key = Some(netconfig::public_key(&SECRET));
    c
}

/// In-memory links: a dial hands the far end to the dialled hub's runner as an inbound link from `me`.
struct MemConnector {
    me: ServerId,
    hubs: BTreeMap<ServerId, RunnerHandle<ServerHost>>,
}

impl Connector for MemConnector {
    fn connect(&self, peer: &Member, _address: &str) -> BoxFuture<io::Result<BoxStream>> {
        let hub = self.hubs.get(&peer.id).cloned();
        let me = self.me;
        Box::pin(async move {
            let hub = hub.ok_or_else(|| io::Error::other("no such hub"))?;
            let (a, b) = tokio::io::duplex(1 << 20);
            hub.incoming(me, Box::new(b));
            Ok(Box::new(a) as BoxStream)
        })
    }
}

/// The README's echo service: one pseudo-user, `Echo`, that answers every private message with a notice.
#[derive(Default)]
struct Echo {
    me: Option<SessionId>,
    log: Arc<Mutex<Vec<String>>>,
    /// Events that became final, and resyncs, as the service heard them.
    finals: Arc<Mutex<(usize, usize)>>,
}

impl Echo {
    fn on_event(&mut self, core: &mut ServiceCore, now: Time, event: Event) {
        match event {
            Event::Final { events, .. } => self.finals.lock().expect("finals").0 += events.len(),
            Event::FinalReset { .. } => self.finals.lock().expect("finals").1 += 1,
            // After a restore the pseudo-user is still there.
            Event::Ready if self.me.is_none() && !core.pseudo_users().is_empty() => {
                self.me = core
                    .pseudo_users()
                    .into_iter()
                    .find(|(_, nick)| nick == "Echo")
                    .map(|(s, _)| s);
            }
            Event::Ready if self.me.is_none() => {
                // Echo on TLS (`+z`, the default); Plain opts out.
                let user = PseudoUser {
                    umodes: UserModes {
                        chserv: true,
                        pseudo_oper: true,
                        ..UserModes::default()
                    },
                    ..PseudoUser::new("Echo", "echo", "services.testnet", "Echo service")
                };
                match core.introduce(now, user) {
                    Ok(session) => self.me = Some(session),
                    Err(e) => self.log(format!("introduce: {e}")),
                }
                let plain = PseudoUser {
                    tls: false,
                    ..PseudoUser::new("Plain", "plain", "services.testnet", "Plain")
                };
                if let Err(e) = core.introduce(now, plain) {
                    self.log(format!("introduce Plain: {e}"));
                }
            }
            Event::Message {
                message,
                recipients,
            } if message.kind == MsgKind::Privmsg
                && recipients.contains(&self.me.unwrap_or(SessionId(0))) =>
            {
                let text = format!("echo: {}", message.text);
                if let Err(e) = core.send(
                    now,
                    self.me.unwrap_or(SessionId(0)),
                    MsgTarget::User(message.from),
                    MsgKind::Notice,
                    &text,
                ) {
                    self.log(format!("send: {e}"));
                }
            }
            _ => {}
        }
    }

    fn log(&self, line: String) {
        self.log.lock().expect("log").push(line);
    }
}

fn hub(name: &str, id: u32, dial: Vec<(Member, String)>, now: Time) -> ServerHost {
    let node = node_config(name, id);
    let cfg = ServerConfig::new(&format!("{name}.testnet"), "testnet");
    let (server, out) = Server::new(node, cfg, Incarnation(now.wall_ms + u64::from(id)), now);
    ServerHost::new(server, out, dial)
}

/// The text a server's outputs send its clients.
fn client_text(out: Vec<ServerOutput>) -> String {
    out.into_iter()
        .filter_map(|o| match o {
            ServerOutput::ClientSend { data, .. } => {
                Some(String::from_utf8_lossy(&data).into_owned())
            }
            _ => None,
        })
        .collect()
}

/// Runs `f` on a runner's host and returns its result.
async fn ask<H: Send + 'static, T: Send + 'static>(
    handle: &RunnerHandle<H>,
    f: impl FnOnce(&mut H, Time) -> T + Send + 'static,
) -> T {
    let (tx, rx) = tokio::sync::oneshot::channel();
    handle.call(move |h, now| {
        let _ = tx.send(f(h, now));
    });
    rx.await.expect("runner alive")
}

async fn wait_until<H: Send + 'static>(
    handle: &RunnerHandle<H>,
    what: &str,
    f: impl Fn(&mut H) -> bool + Send + Sync + Clone + 'static,
) {
    for _ in 0..600 {
        let g = f.clone();
        if ask(handle, move |h, _| g(h)).await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timed out waiting for {what}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_echo_service_answers_a_message_over_an_in_process_mesh() {
    let clock = Clock::new();
    let now = clock.now();
    let net = network();
    let h1_member = net.member_by_name("h1").expect("h1").clone();

    let h1 = Runner::with_clock(
        hub("h1", 1, Vec::new(), now),
        Arc::new(MemConnector {
            me: ServerId(1),
            hubs: BTreeMap::new(),
        }),
        clock,
    );
    let h1_handle = h1.handle();
    let hubs = BTreeMap::from([(ServerId(1), h1_handle.clone())]);
    let h2 = Runner::with_clock(
        hub("h2", 2, vec![(h1_member, "h1:7000".into())], now),
        Arc::new(MemConnector {
            me: ServerId(2),
            hubs: hubs.clone(),
        }),
        clock,
    );
    let h2_handle = h2.handle();
    tokio::spawn(h1.run(|_, _, _| {}));
    tokio::spawn(h2.run(|_, _, _| {}));

    let mut core = ServiceCore::new(node_config("x", 9), Incarnation(now.wall_ms + 9), now);
    // The library's version until the service sets its own, which every hub then shows for x.
    assert_eq!(core.version(), ircu3_service::VERSION);
    assert!(core.set_version("echo service 1").is_err(), "one token");
    core.set_version("echo-1.0").expect("a version");
    let x = Runner::with_clock(
        core,
        Arc::new(MemConnector {
            me: ServerId(9),
            hubs,
        }),
        clock,
    );
    let x_handle = x.handle();
    let log = Arc::new(Mutex::new(Vec::new()));
    let finals = Arc::new(Mutex::new((0, 0)));
    let mut echo = Echo {
        me: None,
        log: log.clone(),
        finals: finals.clone(),
    };
    let x_task = tokio::spawn(x.run(move |core, now, event| echo.on_event(core, now, event)));

    // The mesh activates the next rules version (the service never holds activation back).
    wait_until(&h2_handle, "the next rules on h2", |h: &mut ServerHost| {
        h.server.state().rules_version >= rules::UNRELEASED_MAX_RULES
    })
    .await;
    wait_until(&x_handle, "the next rules on x", |c: &mut ServiceCore| {
        c.state().rules_version >= rules::UNRELEASED_MAX_RULES
    })
    .await;

    // The signed config makes x a service member with its grant.
    let mut c = net.to_net_config(1, netconfig::public_key(&SECRET));
    for m in &mut c.members {
        if m.role == netconfig::NetRole::Service {
            m.address = None;
        }
    }
    c.services = vec![ServiceGrant {
        nicks: vec!["Echo".into(), "Plain".into()],
        umodes: "ko".into(),
        oper_classes: vec!["helper".into(), "admin".into()],
        ..ServiceGrant::new("x", &[Scope::Pseudo, Scope::UserOpmode])
    }];
    assert_eq!(c.check(), Ok(()));
    let signature = c.sign(&SECRET);
    ask(&h1_handle, move |h: &mut ServerHost, now| {
        h.handle(
            now,
            ServerInput::Node(Input::ProposeNetworkConfig {
                request: RequestId(1),
                config: c,
                signature,
                expect_head: None,
            }),
        );
    })
    .await;

    // x becomes ready and introduces Echo, which every hub sees.
    wait_until(&h2_handle, "Echo on h2", |h: &mut ServerHost| {
        h.server.find_user("Echo").is_some()
    })
    .await;
    // h2 hears x only through h1, and knows its version.
    wait_until(&h2_handle, "x's version on h2", |h: &mut ServerHost| {
        h.server
            .node()
            .server_version(ServerId(9))
            .map(|v| v.as_str())
            == Some("echo-1.0")
    })
    .await;
    let echo_session = ask(&h2_handle, |h: &mut ServerHost, _| {
        h.server.find_user("Echo")
    })
    .await
    .expect("Echo");

    // Echo was introduced `+o` (the grant lists `o`): shown as an operator, with no operator grant. A client of h2
    // sees `313` in its WHOIS, and `671`: a pseudo-user is on TLS (`+z`) by default.
    let shown = ask(&h2_handle, move |h: &mut ServerHost, _| {
        let u = &h.server.state().users[&echo_session];
        (u.shows_oper(), u.oper.clone())
    })
    .await;
    assert_eq!(shown, (true, None));
    let bob = ConnId(77);
    ask(&h2_handle, move |h: &mut ServerHost, now| {
        h.handle(
            now,
            ServerInput::ClientOpen {
                conn: bob,
                peer: PeerInfo {
                    ip: "192.0.2.7".into(),
                    ..PeerInfo::default()
                },
            },
        );
        h.handle(
            now,
            ServerInput::ClientBytes {
                conn: bob,
                data: b"NICK bob\r\nUSER bob 0 * :Bob\r\n".to_vec(),
            },
        );
    })
    .await;
    wait_until(
        &h2_handle,
        "bob registered on h2",
        move |h: &mut ServerHost| h.server.session_of(bob).is_some(),
    )
    .await;
    let whois = ask(&h2_handle, move |h: &mut ServerHost, now| {
        client_text(h.handle(
            now,
            ServerInput::ClientBytes {
                conn: bob,
                data: b"WHOIS Echo\r\n".to_vec(),
            },
        ))
    })
    .await;
    assert!(whois.contains(" 313 bob Echo "), "{whois}");
    assert!(
        whois.contains(" 671 bob Echo :is using a secure connection"),
        "{whois}"
    );
    // Plain opted out of TLS: no `+z`, no `671`.
    wait_until(&h2_handle, "Plain on h2", |h: &mut ServerHost| {
        h.server.find_user("Plain").is_some()
    })
    .await;
    let whois = ask(&h2_handle, move |h: &mut ServerHost, now| {
        let plain = h.server.find_user("Plain").expect("Plain");
        assert!(!h.server.state().users[&plain].umodes.tls);
        client_text(h.handle(
            now,
            ServerInput::ClientBytes {
                conn: bob,
                data: b"WHOIS Plain\r\n".to_vec(),
            },
        ))
    })
    .await;
    assert!(whois.contains(" 311 bob Plain "), "{whois}");
    assert!(!whois.contains(" 671 "), "{whois}");

    // alice on h2 messages Echo.
    ask(&h2_handle, |h: &mut ServerHost, now| {
        h.handle(
            now,
            ServerInput::Node(Input::Inject {
                request: RequestId(2),
                op: InjectOp::Introduce {
                    account_id: 0,
                    account_flags: 0,
                    tls_fingerprint: None,
                    session: ALICE,
                    nick: "alice".into(),
                    ident: "alice".into(),
                    host: "alice.example".into(),
                    ip: "192.0.2.1".into(),
                    realname: "Alice".into(),
                    account: None,
                    umodes: UserModes::default(),
                    tls: false,
                    invisible: false,
                    hydra: None,
                },
            }),
        );
    })
    .await;
    wait_until(&x_handle, "alice on x", |c: &mut ServiceCore| {
        c.state().users.contains_key(&ALICE)
    })
    .await;
    ask(&h2_handle, move |h: &mut ServerHost, now| {
        h.handle(
            now,
            ServerInput::Node(Input::SendMessage {
                from: ALICE,
                target: MsgTarget::User(echo_session),
                kind: MsgKind::Privmsg,
                text: "hello".into(),
                tags: BTreeMap::new(),
            }),
        );
    })
    .await;
    wait_until(&h2_handle, "the echo", move |h: &mut ServerHost| {
        h.delivered.iter().any(|m| {
            m.from == echo_session
                && m.target == MsgTarget::User(ALICE)
                && m.kind == MsgKind::Notice
                && m.text == "echo: hello"
        })
    })
    .await;

    // Out of scope: a nick the grant does not allow, a G-line without the scope.
    let refused = ask(&x_handle, move |c: &mut ServiceCore, now| {
        let nick = c.submit(
            now,
            InjectOp::NickChange {
                session: echo_session,
                nick: "Chanserv".into(),
            },
        );
        let gline = c.submit(
            now,
            InjectOp::Gline {
                session: echo_session,
                mask: "*@bad.example".into(),
                reason: "no".into(),
                expire_ms: now.wall_ms + 60_000,
                lifetime_ms: 0,
                active: Some(true),
            },
        );
        (nick, gline)
    })
    .await;
    assert_eq!(
        refused.0,
        Err(SubmitError::Refused("service: nick not granted".into()))
    );
    assert_eq!(
        refused.1,
        Err(SubmitError::Refused("service: missing scope gline".into()))
    );
    assert!(log.lock().expect("log").is_empty(), "{:?}", log.lock());

    // A user `OPMODE` from x's server: alice becomes an operator of the grant's default class on every hub, is
    // re-classed to `admin`, and loses it again; Echo, x's own pseudo-user, and a class the grant does not list are
    // refused.
    let opered = ask(&x_handle, move |c: &mut ServiceCore, now| {
        (
            c.set_user_opmode(now, ALICE, UserOpMode::Oper, None),
            c.set_user_opmode(now, echo_session, UserOpMode::Oper, None),
            c.set_user_opmode(now, ALICE, UserOpMode::Oper, Some("oper".into())),
        )
    })
    .await;
    assert!(opered.0.is_ok(), "{:?}", opered.0);

    // An act with a source pseudo-user: never alice; Echo's KILL needs `user.kill`, which its `+o` does not give.
    let by = ask(&x_handle, move |c: &mut ServiceCore, now| {
        let kill = ircu3_core::event::ServiceAct::Kill {
            target: ALICE,
            reason: "no".into(),
        };
        (
            c.pseudo_act(now, ALICE, kill.clone()),
            c.pseudo_act(now, echo_session, kill),
        )
    })
    .await;
    assert_eq!(
        by.0,
        Err(SubmitError::Refused(
            "service: not an own pseudo-user".into()
        ))
    );
    assert_eq!(
        by.1,
        Err(SubmitError::Refused(
            "service: missing scope user.kill".into()
        ))
    );
    // A burst join needs `channel.burst`, which x's grant lacks.
    let burst = ask(&x_handle, move |c: &mut ServiceCore, now| {
        c.burst_join(
            now,
            echo_session,
            "#echo",
            None,
            ircu3_core::state::ChannelModes::default(),
            true,
            false,
        )
    })
    .await;
    assert_eq!(
        burst,
        Err(SubmitError::Refused(
            "service: missing scope channel.burst".into()
        ))
    );
    assert_eq!(
        opered.1,
        Err(SubmitError::Refused("service: own pseudo-user".into()))
    );
    assert_eq!(
        opered.2,
        Err(SubmitError::Refused(
            "service: operator class not granted".into()
        ))
    );
    let given = |class: &str| {
        Some(OperGrant::ServiceMember {
            class: class.into(),
            by: ServerId(9),
        })
    };
    let helper = given("helper");
    wait_until(
        &h2_handle,
        "alice opered on h2",
        move |h: &mut ServerHost| h.server.state().users[&ALICE].oper == helper,
    )
    .await;
    let reclassed = ask(&x_handle, move |c: &mut ServiceCore, now| {
        c.set_user_opmode(now, ALICE, UserOpMode::Oper, Some("admin".into()))
    })
    .await;
    assert!(reclassed.is_ok(), "{reclassed:?}");
    let admin = given("admin");
    wait_until(
        &h2_handle,
        "alice re-classed on h2",
        move |h: &mut ServerHost| h.server.state().users[&ALICE].oper == admin,
    )
    .await;
    let deopered = ask(&x_handle, move |c: &mut ServiceCore, now| {
        c.set_user_opmode(now, ALICE, UserOpMode::Deoper, None)
    })
    .await;
    assert!(deopered.is_ok(), "{deopered:?}");
    wait_until(&h2_handle, "alice deopered on h2", |h: &mut ServerHost| {
        h.server.state().users[&ALICE].oper.is_none()
    })
    .await;

    // The final history: Echo reaches the final state, and the service heard the events become final.
    wait_until(&x_handle, "Echo final on x", move |c: &mut ServiceCore| {
        c.final_state().users.contains_key(&echo_session)
    })
    .await;
    let (final_events, resets) = *finals.lock().expect("finals");
    assert!(final_events > 0 && resets <= 1, "{final_events} {resets}");

    // A hot upgrade of the service: stop, freeze, restore in a "new process"; Echo never quits.
    x_handle.stop();
    let core = x_task.await.expect("x stopped");
    let frozen_at = clock.now();
    let bytes = core
        .freeze(frozen_at)
        .expect("freeze")
        .to_bytes()
        .expect("bytes");
    let frozen = ircu3_service::Frozen::from_bytes(&bytes).expect("decode");
    assert_eq!(frozen.mono_ns(), frozen_at.mono_ns);
    // The new process runs on a clock that goes on from the old one's.
    let clock = frozen.resume_clock();
    assert!(clock.now().mono_ns >= frozen_at.mono_ns);
    let core = ServiceCore::restore(frozen, node_config("x", 9), clock.now()).expect("restore");
    assert!(core.pseudo_users().contains_key(&echo_session));
    let x = Runner::with_clock(
        core,
        Arc::new(MemConnector {
            me: ServerId(9),
            hubs: BTreeMap::from([(ServerId(1), h1_handle.clone())]),
        }),
        clock,
    );
    let x_handle = x.handle();
    let mut echo = Echo {
        me: None,
        log: log.clone(),
        finals: finals.clone(),
    };
    tokio::spawn(x.run(move |core, now, event| echo.on_event(core, now, event)));
    wait_until(&x_handle, "x linked again", |c: &mut ServiceCore| {
        c.is_ready() && c.linked_peers().contains(&ServerId(1))
    })
    .await;
    ask(&h2_handle, move |h: &mut ServerHost, now| {
        h.handle(
            now,
            ServerInput::Node(Input::SendMessage {
                from: ALICE,
                target: MsgTarget::User(echo_session),
                kind: MsgKind::Privmsg,
                text: "again".into(),
                tags: BTreeMap::new(),
            }),
        );
    })
    .await;
    wait_until(
        &h2_handle,
        "the echo after the upgrade",
        move |h: &mut ServerHost| {
            h.delivered
                .iter()
                .any(|m| m.from == echo_session && m.text == "echo: again")
        },
    )
    .await;
    assert_eq!(
        ask(&h2_handle, |h: &mut ServerHost, _| h
            .server
            .find_user("Echo"))
        .await,
        Some(echo_session),
        "Echo never quit"
    );
    assert!(log.lock().expect("log").is_empty(), "{:?}", log.lock());
    x_handle.stop();
    h1_handle.stop();
    h2_handle.stop();
}

/// A freeze carries the member's monotonic time and its pending timers; the restored core requests the same timers
/// again, with the same deadlines, and the resumed clock never runs behind the old one.
#[test]
fn freeze_carries_the_clock_and_pending_timers() {
    let clock = Clock::new();
    std::thread::sleep(Duration::from_millis(5));
    let now = clock.now();
    let mut core = ServiceCore::new(node_config("x", 9), Incarnation(now.wall_ms + 9), now);
    let timers = |actions: Vec<ircu3_service::Action>| -> BTreeMap<_, _> {
        actions
            .into_iter()
            .filter_map(|a| match a {
                ircu3_service::Action::SetTimer { timer, at_mono_ns } => Some((timer, at_mono_ns)),
                _ => None,
            })
            .collect()
    };
    let before = timers(core.take_actions());
    assert!(!before.is_empty(), "a fresh member requests its timers");

    let frozen_at = clock.now();
    let bytes = core
        .freeze(frozen_at)
        .expect("freeze")
        .to_bytes()
        .expect("bytes");
    let frozen = ircu3_service::Frozen::from_bytes(&bytes).expect("decode");
    assert_eq!(frozen.mono_ns(), frozen_at.mono_ns);
    assert_eq!(frozen.wall_ms(), frozen_at.wall_ms);
    let resumed = frozen.resume_clock();
    assert!(resumed.now().mono_ns >= frozen_at.mono_ns);

    let mut core =
        ServiceCore::restore(frozen, node_config("x", 9), resumed.now()).expect("restore");
    let after = timers(core.take_actions());
    for (timer, at) in &before {
        assert_eq!(after.get(timer), Some(at), "{timer:?} carried over");
    }
}
