//! The outcome of a pseudo-user introduction, over a small in-process mesh (hubs h1 and h2, the service member x
//! linked to h1): every introduction gets one `Event::Confirmed`, with live events on and off, and also after a
//! restart while the network had split x off, when x rejoins on its own side and only the hubs' `Merge` takes its
//! events in (no peer acknowledges them).

// The test measures how long each confirmation takes on the real clock, as the runner it drives does.
#![allow(clippy::disallowed_types, clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ircu3_core::ids::{Incarnation, ServerId, SessionId, Time};
use ircu3_core::netconfig;
use ircu3_core::rules;
use ircu3_core::service::{Scope, ServiceGrant};
use ircu3_core::state::UserModes;
use ircu3_irc::config::ServerConfig;
use ircu3_irc::server::{Server, ServerInput};
use ircu3_node::config::{LinkSpec, Member, NetworkConfig, NodeConfig, Role};
use ircu3_node::io::{InjectOp, Input, RequestId};
use ircu3_service::runner::{BoxFuture, BoxStream, Clock};
use ircu3_service::{Connector, Event, Runner, RunnerHandle, ServerHost, ServiceCore};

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
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

/// What one run of the service submitted and heard.
#[derive(Default)]
struct Seen {
    /// The introductions: when, the request, the nick and the session.
    submitted: Vec<(Instant, RequestId, &'static str, SessionId)>,
    /// The outcome events, with when they came.
    outcomes: Vec<(Instant, Event)>,
}

type Shared = Arc<Mutex<Seen>>;

/// The service: on its first `Ready` it introduces `UWorld` (`+ik`) and `rwdebug` (no modes) as RustWorld does, with
/// its own sessions and `submit`, so it holds each `RequestId`.
fn on_event(seen: &Shared, introduced: &mut bool, core: &mut ServiceCore, now: Time, event: Event) {
    match event {
        Event::Ready if !*introduced => {
            *introduced = true;
            let uworld = UserModes {
                chserv: true,
                ..UserModes::default()
            };
            for (nick, umodes, invisible) in [
                ("UWorld", uworld, true),
                ("rwdebug", UserModes::default(), false),
            ] {
                let session = core.new_session();
                let request = core
                    .submit(
                        now,
                        InjectOp::Introduce {
                            account_id: 0,
                            account_flags: 0,
                            tls_fingerprint: None,
                            session,
                            nick: nick.into(),
                            ident: nick.to_lowercase(),
                            host: "services.testnet".into(),
                            ip: "127.0.0.1".into(),
                            realname: format!("{nick} service"),
                            account: None,
                            umodes,
                            tls: false,
                            invisible,
                            hydra: None,
                        },
                    )
                    .unwrap_or_else(|e| panic!("introduce {nick}: {e}"));
                let mut seen = seen.lock().expect("seen");
                seen.submitted
                    .push((Instant::now(), request, nick, session));
            }
        }
        e @ (Event::Accepted { .. }
        | Event::Confirmed { .. }
        | Event::Unconfirmed { .. }
        | Event::Refused { .. }) => {
            seen.lock()
                .expect("seen")
                .outcomes
                .push((Instant::now(), e));
        }
        _ => {}
    }
}

struct Mesh {
    clock: Clock,
    h1: RunnerHandle<ServerHost>,
    h2: RunnerHandle<ServerHost>,
    live: bool,
}

impl Mesh {
    /// Hubs h1 and h2, linked, with the next rules active and x's grant applied (x not started).
    async fn start(live: bool) -> Mesh {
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
        let h2 = Runner::with_clock(
            hub("h2", 2, vec![(h1_member, "h1:7000".into())], now),
            Arc::new(MemConnector {
                me: ServerId(2),
                hubs: BTreeMap::from([(ServerId(1), h1_handle.clone())]),
            }),
            clock,
        );
        let h2_handle = h2.handle();
        tokio::spawn(h1.run(|_, _, _| {}));
        tokio::spawn(h2.run(|_, _, _| {}));
        wait_until(&h2_handle, "the next rules on h2", |h: &mut ServerHost| {
            h.server.state().rules_version >= rules::UNRELEASED_MAX_RULES
        })
        .await;

        let mut c = net.to_net_config(1, netconfig::public_key(&SECRET));
        for m in &mut c.members {
            if m.role == netconfig::NetRole::Service {
                m.address = None;
            }
        }
        c.services = vec![ServiceGrant {
            nicks: vec!["UWorld".into(), "A".into(), "rwdebug".into()],
            umodes: "ik".into(),
            max_pseudo_users: 4,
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
        wait_until(&h2_handle, "x's grant on h2", |h: &mut ServerHost| {
            h.server
                .state()
                .network
                .as_ref()
                .is_some_and(|n| !n.services.is_empty())
        })
        .await;
        Mesh {
            clock,
            h1: h1_handle,
            h2: h2_handle,
            live,
        }
    }

    /// Starts x as a new incarnation; it introduces its pseudo-users on `Ready`.
    fn start_x(&self) -> (RunnerHandle<ServiceCore>, Shared) {
        let now = self.clock.now();
        let mut core = ServiceCore::new(node_config("x", 9), Incarnation(now.wall_ms), now);
        core.set_live_events(self.live);
        let x = Runner::with_clock(
            core,
            Arc::new(MemConnector {
                me: ServerId(9),
                hubs: BTreeMap::from([(ServerId(1), self.h1.clone())]),
            }),
            self.clock,
        );
        let handle = x.handle();
        let seen = Shared::default();
        let s = seen.clone();
        let mut introduced = false;
        tokio::spawn(x.run(move |core, now, event| {
            on_event(&s, &mut introduced, core, now, event);
        }));
        (handle, seen)
    }

    /// Waits until both introductions are confirmed and returns the slowest confirmation; asserts that each request
    /// is confirmed once, never refused, and that both pseudo-users are on h2 by then.
    async fn confirmed(&self, seen: &Shared, within: Duration) -> Duration {
        let started = Instant::now();
        let slowest = loop {
            {
                let seen = seen.lock().expect("seen");
                let confirmed_at = |r: RequestId| {
                    seen.outcomes
                        .iter()
                        .find(|(_, e)| *e == Event::Confirmed { request: r })
                        .map(|(at, _)| *at)
                };
                if seen.submitted.len() == 2 {
                    let times: Option<Vec<Duration>> = seen
                        .submitted
                        .iter()
                        .map(|(at, r, _, _)| confirmed_at(*r).map(|c| c.duration_since(*at)))
                        .collect();
                    if let Some(times) = times {
                        break times.into_iter().max().expect("two");
                    }
                }
            }
            if started.elapsed() >= within {
                let seen = seen.lock().expect("seen");
                panic!(
                    "live={}: introductions not confirmed within {within:?}: {:?} {:?}",
                    self.live, seen.submitted, seen.outcomes,
                );
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        let (requests, sessions): (Vec<RequestId>, Vec<SessionId>) = {
            let seen = seen.lock().expect("seen");
            for (_, e) in &seen.outcomes {
                assert!(!matches!(e, Event::Refused { .. }), "{e:?}");
            }
            seen.submitted.iter().map(|(_, r, _, s)| (*r, *s)).unzip()
        };
        // A late peer acknowledgement after the confirmation brings no second one.
        tokio::time::sleep(Duration::from_millis(500)).await;
        for r in requests {
            let n = seen
                .lock()
                .expect("seen")
                .outcomes
                .iter()
                .filter(|(_, e)| *e == Event::Confirmed { request: r })
                .count();
            assert_eq!(n, 1, "{r:?} confirmed once");
        }
        wait_until(
            &self.h2,
            "the pseudo-users on h2",
            move |h: &mut ServerHost| {
                sessions
                    .iter()
                    .all(|s| h.server.state().users.contains_key(s))
            },
        )
        .await;
        slowest
    }

    fn stop(&self) {
        self.h1.stop();
        self.h2.stop();
    }
}

async fn introductions_are_confirmed_promptly(live: bool) {
    let mesh = Mesh::start(live).await;
    let (x, seen) = mesh.start_x();
    let slowest = mesh.confirmed(&seen, Duration::from_secs(5)).await;
    assert!(slowest < Duration::from_secs(1), "live={live}: {slowest:?}");
    let unconfirmed = seen
        .lock()
        .expect("seen")
        .outcomes
        .iter()
        .any(|(_, e)| matches!(e, Event::Unconfirmed { .. }));
    assert!(!unconfirmed, "live={live}: a peer acknowledged them");
    x.stop();
    mesh.stop();
}

/// x stops, the hubs split it off (`Partition`), and x restarts: it rejoins on its own side, so its introductions are
/// foreign to the hubs (never acknowledged) until h1's `Merge` takes them in. The `Merge` confirms them.
async fn introductions_after_a_restart_split_off_are_confirmed(live: bool) {
    let mesh = Mesh::start(live).await;
    let (x, seen) = mesh.start_x();
    mesh.confirmed(&seen, Duration::from_secs(5)).await;
    x.stop();
    wait_until(&mesh.h1, "h1 splits x off", |h: &mut ServerHost| {
        h.server.node().snapshot().counters.partitions_emitted > 0
    })
    .await;

    let (x, seen) = mesh.start_x();
    // The split heals within seconds (partition settle, then the Merge); well within a service's 10 s outcome wait.
    let slowest = mesh.confirmed(&seen, Duration::from_secs(9)).await;
    assert!(slowest < Duration::from_secs(9), "live={live}: {slowest:?}");
    x.stop();
    mesh.stop();
}

/// x stops and starts again at once, before the hubs split it off: its old incarnation's pseudo-users are still in
/// the state when the new incarnation has caught up. `Ready` waits until the old incarnation's `ServerRestarted` has
/// removed them, so the new introductions get their own nicks rather than colliding with the old ones.
async fn a_quick_restart_introduces_the_same_nicks_again(live: bool) {
    let mesh = Mesh::start(live).await;
    let (x, seen) = mesh.start_x();
    mesh.confirmed(&seen, Duration::from_secs(5)).await;
    x.stop();
    tokio::time::sleep(Duration::from_millis(5)).await;

    let (x, seen) = mesh.start_x();
    mesh.confirmed(&seen, Duration::from_secs(5)).await;
    let wanted: Vec<(SessionId, &'static str)> = seen
        .lock()
        .expect("seen")
        .submitted
        .iter()
        .map(|(_, _, nick, session)| (*session, *nick))
        .collect();
    let nicks = ask(&mesh.h2, move |h: &mut ServerHost, _| {
        wanted
            .iter()
            .map(|(s, _)| h.server.state().users.get(s).map(|u| u.nick.clone()))
            .collect::<Vec<_>>()
    })
    .await;
    assert_eq!(
        nicks,
        vec![Some("UWorld".to_string()), Some("rwdebug".to_string())],
        "live={live}"
    );
    x.stop();
    mesh.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_quick_restart_introduces_the_same_nicks_again_with_live_events() {
    a_quick_restart_introduces_the_same_nicks_again(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_quick_restart_introduces_the_same_nicks_again_without_live_events() {
    a_quick_restart_introduces_the_same_nicks_again(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn introductions_are_confirmed_promptly_with_live_events() {
    introductions_are_confirmed_promptly(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn introductions_are_confirmed_promptly_without_live_events() {
    introductions_are_confirmed_promptly(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn introductions_after_a_restart_split_off_are_confirmed_with_live_events() {
    introductions_after_a_restart_split_off_are_confirmed(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn introductions_after_a_restart_split_off_are_confirmed_without_live_events() {
    introductions_after_a_restart_split_off_are_confirmed(false).await;
}
