//! `XQUERY`/`XREPLY` between two service members through `ServiceCore` (ircu2's `m_xquery.c`/`m_xreply.c` between
//! servers): the hub h1 and the services x and y linked to it over in-memory links. x holds `query.xquery` and asks
//! y; y's service hears the query as `Event::XQuery` and answers with several lines, which reach x as
//! `Event::XReply` with x's routing and request. y, without the scope, is refused at once; so is x's query of a
//! server that is no service member.

use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ircu3_core::ids::{Incarnation, ServerId, SessionId, Time};
use ircu3_core::netconfig;
use ircu3_core::rules;
use ircu3_core::service::{Scope, ServiceGrant};
use ircu3_irc::config::ServerConfig;
use ircu3_irc::server::{Server, ServerInput};
use ircu3_node::config::{LinkSpec, Member, NetworkConfig, NodeConfig, Role};
use ircu3_node::io::{Input, RequestId};
use ircu3_service::runner::{BoxFuture, BoxStream, Clock};
use ircu3_service::{Connector, Event, Runner, RunnerHandle, ServerHost, ServiceCore, SubmitError};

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
            member("x", 9, Role::Service),
            member("y", 10, Role::Service),
        ],
        links: vec![link("x", "h1"), link("y", "h1")],
    }
}

fn node_config(name: &str, id: u32) -> NodeConfig {
    let mut c = NodeConfig::with_defaults(name, ServerId(id), network());
    c.max_rules_version = rules::UNRELEASED_MAX_RULES;
    c.allow_unreleased_rules = true;
    c.admin_key = Some(netconfig::public_key(&SECRET));
    c
}

/// In-memory links: a dial hands the far end to the hub's runner as an inbound link from `me`.
struct MemConnector {
    me: ServerId,
    hub: RunnerHandle<ServerHost>,
}

impl Connector for MemConnector {
    fn connect(&self, _peer: &Member, _address: &str) -> BoxFuture<io::Result<BoxStream>> {
        let hub = self.hub.clone();
        let me = self.me;
        Box::pin(async move {
            let (a, b) = tokio::io::duplex(1 << 20);
            hub.incoming(me, Box::new(b));
            Ok(Box::new(a) as BoxStream)
        })
    }
}

/// What a service heard of `XQUERY`s: queries to it, reply lines to its own, failures.
type Heard = Arc<Mutex<Vec<Event>>>;

/// y's service: answers every `XQUERY` like GNUWorld's `ISUSER`, one line per word and an `EOL`.
fn answer(core: &mut ServiceCore, now: Time, event: &Event) {
    if let Event::XQuery {
        from,
        routing,
        query,
    } = event
    {
        for word in query.split(' ').skip(1) {
            let text = format!("ISUSER NO {word}");
            core.xreply(now, from, routing, &text).expect("xreply");
        }
        core.xreply(now, from, routing, "ISUSER EOL")
            .expect("xreply");
    }
}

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

fn service(
    name: &str,
    id: u32,
    hub: &RunnerHandle<ServerHost>,
    clock: Clock,
    heard: Heard,
) -> RunnerHandle<ServiceCore> {
    let now = clock.now();
    let core = ServiceCore::new(
        node_config(name, id),
        Incarnation(now.wall_ms + u64::from(id)),
        now,
    );
    let runner = Runner::with_clock(
        core,
        Arc::new(MemConnector {
            me: ServerId(id),
            hub: hub.clone(),
        }),
        clock,
    );
    let handle = runner.handle();
    tokio::spawn(runner.run(move |core, now, event| {
        answer(core, now, &event);
        if matches!(
            event,
            Event::XQuery { .. } | Event::XReply { .. } | Event::XQueryFailed { .. }
        ) {
            heard.lock().expect("heard").push(event);
        }
    }));
    handle
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_service_member_queries_another_with_xquery() {
    let clock = Clock::new();
    let now = clock.now();
    let (server, out) = Server::new(
        node_config("h1", 1),
        ServerConfig::new("h1.testnet", "testnet"),
        Incarnation(now.wall_ms + 1),
        now,
    );
    let h1 = Runner::with_clock(
        ServerHost::new(server, out, Vec::new()),
        Arc::new(NoDial),
        clock,
    );
    let h1_handle = h1.handle();
    tokio::spawn(h1.run(|_, _, _| {}));
    let x_heard = Heard::default();
    let y_heard = Heard::default();
    let x = service("x", 9, &h1_handle, clock, x_heard.clone());
    let y = service("y", 10, &h1_handle, clock, y_heard.clone());

    wait_until(&h1_handle, "the next rules on h1", |h: &mut ServerHost| {
        h.server.state().rules_version >= rules::UNRELEASED_MAX_RULES
    })
    .await;
    let mut c = network().to_net_config(1, netconfig::public_key(&SECRET));
    for m in &mut c.members {
        if m.role == netconfig::NetRole::Service {
            m.address = None;
        }
    }
    c.services = vec![
        ServiceGrant::new("x", &[Scope::QueryXquery, Scope::UserTlsFingerprint]),
        ServiceGrant::new("y", &[Scope::Pseudo]),
    ];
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
    for (handle, what) in [(&x, "x ready"), (&y, "y ready")] {
        wait_until(handle, what, |c: &mut ServiceCore| {
            c.is_ready() && c.linked_peers().contains(&ServerId(1))
        })
        .await;
    }
    // y lacks query.xquery; x may not ask a hub.
    let refused = ask(&y, |c: &mut ServiceCore, now| {
        c.xquery(now, "x.testnet", "r", "ISUSER +alice")
    })
    .await;
    assert_eq!(refused, Err(SubmitError::Scope(Scope::QueryXquery)));
    // Nor has it account.lookup.
    let refused = ask(&y, |c: &mut ServiceCore, now| {
        c.account_lookup(now, "alice")
    })
    .await;
    assert_eq!(refused, Err(SubmitError::Scope(Scope::AccountLookup)));
    // Nor user.tls.fingerprint, which x holds: a session nobody has has no fingerprint.
    let refused = ask(&y, |c: &mut ServiceCore, _| {
        c.tls_fingerprint(SessionId(1))
            .map(|f| f.map(str::to_owned))
    })
    .await;
    assert_eq!(refused, Err(SubmitError::Scope(Scope::UserTlsFingerprint)));
    let none = ask(&x, |c: &mut ServiceCore, _| {
        c.tls_fingerprint(SessionId(1))
            .map(|f| f.map(str::to_owned))
    })
    .await;
    assert_eq!(none, Ok(None));
    let refused = ask(&x, |c: &mut ServiceCore, now| {
        c.xquery(now, "h1.testnet", "r", "ISUSER +alice")
    })
    .await;
    assert_eq!(refused, Err(SubmitError::Refused("no such server".into())));

    // x asks y; y's service answers with three lines.
    let mut request = None;
    for _ in 0..100 {
        match ask(&x, |c: &mut ServiceCore, now| {
            c.xquery(now, "y.testnet", "cc-1", "ISUSER +alice +bob")
        })
        .await
        {
            Ok(r) => {
                request = Some(r);
                break;
            }
            // y is not linked as x sees it yet.
            Err(SubmitError::Refused(reason)) if reason == "Server not online" => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(e) => panic!("xquery: {e}"),
        }
    }
    let request = request.expect("y online");
    for _ in 0..100 {
        if x_heard.lock().expect("heard").len() >= 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let y_got = y_heard.lock().expect("heard").clone();
    assert_eq!(
        y_got,
        [Event::XQuery {
            from: "x.testnet".into(),
            routing: "cc-1".into(),
            query: "ISUSER +alice +bob".into(),
        }]
    );
    let x_got = x_heard.lock().expect("heard").clone();
    let line = |text: &str| Event::XReply {
        request,
        from: "y.testnet".into(),
        routing: "cc-1".into(),
        text: text.into(),
    };
    assert_eq!(
        x_got,
        [
            line("ISUSER NO +alice"),
            line("ISUSER NO +bob"),
            line("ISUSER EOL")
        ]
    );
    ask(&x, move |c: &mut ServiceCore, now| {
        c.xquery_done(now, request)
    })
    .await
    .expect("done");
}

/// h1 dials nobody: the services dial it.
struct NoDial;

impl Connector for NoDial {
    fn connect(&self, _peer: &Member, _address: &str) -> BoxFuture<io::Result<BoxStream>> {
        Box::pin(async { Err(io::Error::other("h1 dials nobody")) })
    }
}
