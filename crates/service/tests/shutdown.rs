//! A service member that stops says goodbye on its links, as an ircd does at shutdown: its hub splits it off for the
//! clients within seconds instead of after the stage 2 timer (twice `ping_freq`, 180 s at the defaults), and its
//! pseudo-users quit. Over a small in-process mesh (hubs h1 and h2, the service member x linked to h1).

use std::io;
use std::sync::Arc;
use std::time::Duration;

use ircu3_core::ids::{Incarnation, ServerId, Time};
use ircu3_core::netconfig;
use ircu3_core::rules;
use ircu3_core::service::{Scope, ServiceGrant};
use ircu3_irc::config::ServerConfig;
use ircu3_irc::server::{Server, ServerInput};
use ircu3_node::config::{LinkSpec, Member, NetworkConfig, NodeConfig, Role};
use ircu3_node::io::{Input, RequestId};
use ircu3_service::runner::{BoxFuture, BoxStream, Clock};
use ircu3_service::{Connector, PseudoUser, Runner, RunnerHandle, ServerHost, ServiceCore};

const SECRET: [u8; 32] = [7; 32];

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
async fn a_stopping_service_member_is_split_off_at_once() {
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
    let h2 = Runner::with_clock(
        hub("h2", 2, vec![(h1_member, "h1:7000".into())], now),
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
    let x_done = tokio::spawn(x.run(|_, _, _| {}));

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
    let greeter = ask(&x_handle, |c: &mut ServiceCore, now| {
        c.introduce(
            now,
            PseudoUser::new("Greeter", "greet", "services.testnet", "Greeter"),
        )
    })
    .await
    .expect("introduce Greeter");
    wait_until(&h1_handle, "Greeter on h1", move |h: &mut ServerHost| {
        h.server.state().users.contains_key(&greeter)
    })
    .await;

    x_handle.shutdown();
    x_done.await.expect("x's runner");
    // Without the goodbye, h1 would keep x and Greeter (a soft split) until its stage 2 timer.
    let mut gone = false;
    for _ in 0..200 {
        let still = ask(&h1_handle, move |h: &mut ServerHost, _| {
            h.server.state().users.contains_key(&greeter) || h.server.shown().contains(&ServerId(9))
        })
        .await;
        if !still {
            gone = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(gone, "x or Greeter still on h1 20 s after x stopped");
    h1_handle.stop();
    h2_handle.stop();
}
