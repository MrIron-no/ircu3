//! A service introduces a pseudo-user, sends one `NOTICE` from it and quits it at once, with no gap: a user of
//! another hub receives the `NOTICE`, as IRCu delivers what was sent before the `QUIT`. Over a small in-process
//! mesh (hubs h1 and h2, the service member x linked to h1): the introduction, the `NOTICE` and the `QUIT` travel
//! back to back and can reach h2 in one read, where they are applied together.

use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ircu3_core::ids::{Incarnation, ServerId, SessionId, Time};
use ircu3_core::netconfig;
use ircu3_core::rules;
use ircu3_core::service::{Scope, ServiceGrant};
use ircu3_irc::config::ServerConfig;
use ircu3_irc::server::{ConnId, PeerInfo, Server, ServerInput, ServerOutput, ServerTimer};
use ircu3_node::config::{LinkSpec, Member, NetworkConfig, NodeConfig, Role};
use ircu3_node::io::{Input, LinkId, MsgKind, MsgTarget, RequestId};
use ircu3_service::runner::{BoxFuture, BoxStream, Clock};
use ircu3_service::{
    Action, Connector, Host, PseudoUser, Runner, RunnerHandle, ServerHost, ServiceCore,
};

const SECRET: [u8; 32] = [7; 32];
const BOB: ConnId = ConnId(1);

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

/// In-memory links: a dial hands the far end to h1's runner as an inbound link from `me` (only h1 is dialled).
struct MemConnector {
    me: ServerId,
    h1: Option<RunnerHandle<ServerHost>>,
}

impl Connector for MemConnector {
    fn connect(&self, peer: &Member, _address: &str) -> BoxFuture<io::Result<BoxStream>> {
        let hub = self.h1.clone().filter(|_| peer.id == ServerId(1));
        let me = self.me;
        Box::pin(async move {
            let hub = hub.ok_or_else(|| io::Error::other("no such hub"))?;
            let (a, b) = tokio::io::duplex(1 << 20);
            hub.incoming(me, Box::new(b));
            Ok(Box::new(a) as BoxStream)
        })
    }
}

/// A hub that keeps what it sends its clients (a [`ServerHost`] drops it).
struct ClientHost {
    host: ServerHost,
    lines: Arc<Mutex<Vec<String>>>,
}

impl ClientHost {
    fn handle(&mut self, now: Time, input: ServerInput) {
        for o in self.host.handle(now, input) {
            if let ServerOutput::ClientSend { data, .. } = o {
                let text = String::from_utf8_lossy(&data).into_owned();
                let mut lines = self.lines.lock().expect("lines");
                lines.extend(
                    text.split("\r\n")
                        .filter(|l| !l.is_empty())
                        .map(str::to_string),
                );
            }
        }
    }
}

impl Host for ClientHost {
    fn link_up(&mut self, now: Time, link: LinkId, peer: ServerId) {
        self.handle(now, ServerInput::Node(Input::LinkUp { link, peer }));
    }
    fn link_down(&mut self, now: Time, link: LinkId) {
        self.handle(now, ServerInput::Node(Input::LinkDown { link }));
    }
    fn bytes(&mut self, now: Time, link: LinkId, data: Vec<u8>) {
        self.handle(now, ServerInput::Node(Input::Bytes { link, data }));
    }
    fn timer(&mut self, now: Time, timer: ServerTimer) {
        let input = match timer {
            ServerTimer::Node(timer) => ServerInput::Node(Input::TimerFired { timer }),
            ServerTimer::Sweep => ServerInput::Sweep,
        };
        self.handle(now, input);
    }
    fn take_actions(&mut self) -> Vec<Action> {
        self.host.take_actions()
    }
    fn dial_targets(&self) -> Vec<(Member, String)> {
        self.host.dial_targets()
    }
    fn shutdown(&mut self, now: Time) {
        self.host.shutdown(now);
    }
}

fn hub(name: &str, id: u32, dial: Vec<(Member, String)>, now: Time) -> ServerHost {
    let node = node_config(name, id);
    let cfg = ServerConfig::new(&format!("{name}.testnet"), "testnet");
    let (server, out) = Server::new(node, cfg, Incarnation(now.wall_ms + u64::from(id)), now);
    ServerHost::new(server, out, dial)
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
async fn a_notice_between_introduction_and_quit_reaches_a_user_of_another_hub() {
    let clock = Clock::new();
    let now = clock.now();
    let net = network();
    let h1_member = net.member_by_name("h1").expect("h1").clone();

    let h1 = Runner::with_clock(
        hub("h1", 1, Vec::new(), now),
        Arc::new(MemConnector {
            me: ServerId(1),
            h1: None,
        }),
        clock,
    );
    let h1_handle = h1.handle();
    let lines = Arc::new(Mutex::new(Vec::new()));
    let h2 = Runner::with_clock(
        ClientHost {
            host: hub("h2", 2, vec![(h1_member, "h1:7000".into())], now),
            lines: lines.clone(),
        },
        Arc::new(MemConnector {
            me: ServerId(2),
            h1: Some(h1_handle.clone()),
        }),
        clock,
    );
    let h2_handle = h2.handle();
    tokio::spawn(h1.run(|_, _, _| {}));
    tokio::spawn(h2.run(|_, _, _| {}));

    let core = ServiceCore::new(node_config("x", 9), Incarnation(now.wall_ms + 9), now);
    let x = Runner::with_clock(
        core,
        Arc::new(MemConnector {
            me: ServerId(9),
            h1: Some(h1_handle.clone()),
        }),
        clock,
    );
    let x_handle = x.handle();
    tokio::spawn(x.run(|_, _, _| {}));

    wait_until(&h2_handle, "the next rules on h2", |h: &mut ClientHost| {
        h.host.server.state().rules_version >= rules::UNRELEASED_MAX_RULES
    })
    .await;
    wait_until(&x_handle, "the next rules on x", |c: &mut ServiceCore| {
        c.state().rules_version >= rules::UNRELEASED_MAX_RULES
    })
    .await;

    // The signed config makes x a service member that may introduce `Greeter`.
    let mut c = net.to_net_config(1, netconfig::public_key(&SECRET));
    for m in &mut c.members {
        if m.role == netconfig::NetRole::Service {
            m.address = None;
        }
    }
    c.services = vec![ServiceGrant {
        nicks: vec!["Greeter".into()],
        ..ServiceGrant::new("x", &[Scope::Pseudo])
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
    wait_until(
        &x_handle,
        "x ready with its grant",
        |c: &mut ServiceCore| {
            c.is_ready()
                && c.state()
                    .network
                    .as_ref()
                    .is_some_and(|n| n.service_grant(ServerId(9)).is_some())
        },
    )
    .await;

    // bob registers on h2.
    ask(&h2_handle, |h: &mut ClientHost, now| {
        h.handle(
            now,
            ServerInput::ClientOpen {
                conn: BOB,
                peer: PeerInfo {
                    ip: "192.0.2.2".into(),
                    ..PeerInfo::default()
                },
            },
        );
        h.handle(
            now,
            ServerInput::ClientBytes {
                conn: BOB,
                data: b"NICK bob\r\nUSER bob 0 * :Bob\r\n".to_vec(),
            },
        );
    })
    .await;
    wait_until(&x_handle, "bob on x", |c: &mut ServiceCore| {
        c.state().users.values().any(|u| u.nick == "bob")
    })
    .await;
    let bob: SessionId = ask(&x_handle, |c: &mut ServiceCore, _| {
        c.state()
            .users
            .iter()
            .find(|(_, u)| u.nick == "bob")
            .map(|(s, _)| *s)
    })
    .await
    .expect("bob");

    // Introduce, NOTICE and quit, back to back.
    let sent = ask(&x_handle, move |c: &mut ServiceCore, now| {
        let greeter = c
            .introduce(
                now,
                PseudoUser::new("Greeter", "greet", "services.testnet", "Greeter"),
            )
            .map_err(|e| format!("introduce: {e}"))?;
        c.send(
            now,
            greeter,
            MsgTarget::User(bob),
            MsgKind::Notice,
            "welcome",
        )
        .map_err(|e| format!("send: {e}"))?;
        c.quit(now, greeter, "done")
            .map_err(|e| format!("quit: {e}"))?;
        Ok::<_, String>(greeter)
    })
    .await;
    let greeter = sent.expect("introduce, NOTICE and quit");

    wait_until(
        &h2_handle,
        "Greeter gone on h2",
        move |h: &mut ClientHost| {
            h.host.delivered.iter().any(|m| m.from == greeter)
                && !h.host.server.state().users.contains_key(&greeter)
        },
    )
    .await;
    // The flush that renders the delivery runs in the same call; give the runner a moment all the same.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let got = lines.lock().expect("lines").clone();
    assert!(
        got.iter()
            .any(|l| l == ":Greeter!greet@services.testnet NOTICE bob :welcome"),
        "{got:?}"
    );
    x_handle.stop();
    h1_handle.stop();
    h2_handle.stop();
}
