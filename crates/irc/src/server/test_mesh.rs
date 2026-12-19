//! A small mesh of real `Server`s for tests (hubs fully meshed, fast timers), driven over client bytes: links
//! that can be cut and healed, timers run in time order, client connections and their output.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use ircu3_core::ids::{Incarnation, ServerId, Time};
use ircu3_core::netconfig;
use ircu3_node::config::{LinkSpec, Member, NetworkConfig, NodeConfig, Role};
use ircu3_node::io::{Input, LinkId, Output, RequestId};

use super::*;
use crate::config::{HisConfig, ServerConfig};
use crate::conn::PeerInfo;
use crate::oper::{OperBlock, OperResult};
use crate::sasl::{AuthRequest, AuthResult};
use crate::server::{ServerInput, ServerOutput, ServerTimer};

pub(crate) const T0: u64 = 1_767_225_600_000;
pub(crate) const ADMIN: [u8; 32] = [7; 32];
/// The address every Hydra test client connects from (one client, several connections).
pub(crate) const IP: &str = "192.0.2.10";
pub(crate) const PASSWORD: &str = "pw";

pub(crate) fn t(ms: u64) -> Time {
    Time {
        wall_ms: T0 + ms,
        mono_ns: ms * MS,
    }
}

/// The public client address of server `id` in the test network (`NetMember::client_address`).
pub(crate) fn client_addr(id: u32) -> String {
    format!("192.0.2.{}:6697", 100 + id)
}

/// Members hub1..hubN (ids 1..N, client addresses [`client_addr`]), fully meshed; the servers of the indices `leaves` (0-based) in the leaf role (names
/// unchanged).
pub(crate) fn network_with(n: usize, leaves: &[usize]) -> NetworkConfig {
    let members = (1..=n)
        .map(|i| Member {
            name: format!("hub{i}"),
            id: ServerId(i as u32),
            role: if leaves.contains(&(i - 1)) {
                Role::Leaf
            } else {
                Role::Hub
            },
            address: Some(format!("hub{i}:7000")),
            cert_sha256: vec!["0".repeat(64)],
            key_sha256: Vec::new(),
            votes: None,
            client_address: Some(client_addr(i as u32)),
        })
        .collect();
    let mut links = Vec::new();
    for a in 1..=n {
        for b in a + 1..=n {
            links.push(LinkSpec {
                a: format!("hub{a}"),
                b: format!("hub{b}"),
            });
        }
    }
    NetworkConfig {
        name: "testnet".into(),
        casemapping: "rfc1459".into(),
        members,
        links,
    }
}

pub(crate) fn node_cfg(n: usize, i: usize, leaves: &[usize]) -> NodeConfig {
    let mut cfg = NodeConfig::with_defaults(
        &format!("hub{i}"),
        ServerId(i as u32),
        network_with(n, leaves),
    );
    cfg.admin_key = Some(netconfig::public_key(&ADMIN));
    cfg.join_grace_ms = 10;
    cfg.heartbeat_interval_ms = 50;
    cfg.reachability_timeout_ms = 100;
    // The lease's config bound (hydra_lease_ms + margin <= reachability timeout + settle): a cut-off primary's lease
    // lapses before any side's Partition can promote its standby.
    cfg.partition_settle_ms = 4_000;
    // These tests check what clients see of a split (IRCu's outcome): the Netsplit right after the Partition, not
    // after the stage 2 timer. Tests of the soft split itself set it back.
    cfg.netsplit_delay_ms = Some(0);
    cfg
}

/// An `[[oper]]` entry of class `oper`; `local`: scoped to hub1 (what a local operator was before operator classes).
pub(crate) fn oper_block(name: &str, local: bool) -> OperBlock {
    OperBlock {
        name: name.into(),
        password_hash: "secret".into(),
        hosts: vec!["*@*".into()],
        class: "oper".into(),
        scope: local.then(|| vec!["hub1".into()]),
        cert_sha256: Vec::new(),
    }
}

pub(crate) fn server_cfg(i: usize) -> ServerConfig {
    let mut cfg = ServerConfig::new(&format!("hub{i}.testnet"), "testnet");
    cfg.his = HisConfig::off("testnet");
    cfg.flood.client_throttle = false;
    cfg.sweep_interval_ms = 250;
    cfg.opers = vec![oper_block("global", false), oper_block("local", true)];
    cfg
}

pub(crate) struct Hub {
    pub(crate) server: Server,
    pub(crate) timers: BTreeMap<ServerTimer, u64>,
}

// `Client` carries a whole `ServerInput`; a queue entry's size does not matter in this test mesh.
#[allow(clippy::large_enum_variant)]
pub(crate) enum Item {
    Bytes {
        to: usize,
        from: usize,
        data: Vec<u8>,
    },
    LinkUp {
        at: usize,
        peer: usize,
    },
    Client {
        hub: usize,
        input: ServerInput,
    },
}

/// Servers hub1..hubN (indices 0..N), links delivered after 1 ms.
pub(crate) struct Mesh {
    pub(crate) hubs: Vec<Hub>,
    pub(crate) now_ms: u64,
    pub(crate) queue: BTreeMap<(u64, u64), Item>,
    pub(crate) seq: u64,
    /// Cut links (unordered pairs, lower index first).
    pub(crate) down: BTreeSet<(usize, usize)>,
    /// Lagging links (unordered pairs, lower index first): what is sent on them waits in `parked` until
    /// [`Mesh::resume`], while the links stay up.
    pub(crate) paused: BTreeSet<(usize, usize)>,
    /// Bytes held on paused links, in the order they were sent: `(to, from, data)`.
    pub(crate) parked: Vec<(usize, usize, Vec<u8>)>,
    pub(crate) next_conn: u64,
    pub(crate) conn_hub: BTreeMap<ConnId, usize>,
    pub(crate) rx: BTreeMap<ConnId, Vec<u8>>,
    pub(crate) closed: BTreeMap<ConnId, String>,
    /// The last `HYDRA SESSION` and `HYDRA TOKEN` each connection was sent, whether or not a test took its lines since.
    pub(crate) hydra_seen: BTreeMap<ConnId, HydraSeen>,
}

/// The parameters of the last `HYDRA SESSION` and `HYDRA TOKEN` lines a connection was sent.
#[derive(Default)]
pub(crate) struct HydraSeen {
    pub(crate) session: Option<Vec<String>>,
    pub(crate) token: Option<Vec<String>>,
}

impl Mesh {
    /// `n` hubs with the network config applied.
    pub(crate) fn new(n: usize) -> Mesh {
        Mesh::with(n, |_, _| {})
    }

    pub(crate) fn with(n: usize, tweak: impl Fn(usize, &mut ServerConfig)) -> Mesh {
        Mesh::build(n, &[], tweak)
    }

    /// `n` servers with the network config applied, those of the indices `leaves` in the leaf role.
    pub(crate) fn with_leaves(n: usize, leaves: &[usize]) -> Mesh {
        Mesh::build(n, leaves, |_, _| {})
    }

    /// `n` hubs that never get a signed network config.
    pub(crate) fn unconfigured(n: usize) -> Mesh {
        Mesh::build_opt(n, &[], |_, _| {}, false)
    }

    pub(crate) fn build(
        n: usize,
        leaves: &[usize],
        tweak: impl Fn(usize, &mut ServerConfig),
    ) -> Mesh {
        Mesh::build_opt(n, leaves, tweak, true)
    }

    pub(crate) fn build_opt(
        n: usize,
        leaves: &[usize],
        tweak: impl Fn(usize, &mut ServerConfig),
        configure: bool,
    ) -> Mesh {
        Mesh::build_all(n, leaves, tweak, |_, _| {}, configure)
    }

    /// `n` servers, those of the indices `leaves` in the leaf role, each server's config changed by `tweak` and
    /// its node's by `node_tweak` (1-based index); the network config applied if `configure`.
    pub(crate) fn build_all(
        n: usize,
        leaves: &[usize],
        tweak: impl Fn(usize, &mut ServerConfig),
        node_tweak: impl Fn(usize, &mut NodeConfig),
        configure: bool,
    ) -> Mesh {
        let hubs = (1..=n)
            .map(|i| {
                let mut cfg = server_cfg(i);
                tweak(i, &mut cfg);
                let mut node = node_cfg(n, i, leaves);
                node_tweak(i, &mut node);
                let (mut server, out) = Server::new(node, cfg, Incarnation(100 + i as u64), t(0));
                server.set_hydra_seed(HydraSeed([i as u8; 32]));
                (
                    Hub {
                        server,
                        timers: BTreeMap::new(),
                    },
                    out,
                )
            })
            .collect::<Vec<_>>();
        let mut mesh = Mesh {
            hubs: Vec::new(),
            now_ms: 0,
            queue: BTreeMap::new(),
            seq: 0,
            down: BTreeSet::new(),
            paused: BTreeSet::new(),
            parked: Vec::new(),
            next_conn: 0,
            conn_hub: BTreeMap::new(),
            rx: BTreeMap::new(),
            closed: BTreeMap::new(),
            hydra_seen: BTreeMap::new(),
        };
        let mut outs = Vec::new();
        for (hub, out) in hubs {
            mesh.hubs.push(hub);
            outs.push(out);
        }
        for (i, out) in outs.into_iter().enumerate() {
            mesh.absorb(i, out);
        }
        for a in 0..n {
            for b in a + 1..n {
                mesh.schedule(0, Item::LinkUp { at: a, peer: b });
                mesh.schedule(0, Item::LinkUp { at: b, peer: a });
            }
        }
        mesh.advance(1_500);
        if !configure {
            assert!(mesh.hubs.iter().all(|h| h.server.ready()));
            return mesh;
        }
        let config = network_with(n, leaves).to_net_config(1, netconfig::public_key(&ADMIN));
        mesh.input(
            0,
            ServerInput::Node(Input::ProposeNetworkConfig {
                request: RequestId(1),
                signature: config.sign(&ADMIN),
                config,
                expect_head: None,
            }),
        );
        mesh.advance(mesh.now_ms + 500);
        for h in &mesh.hubs {
            assert!(h.server.state().network.is_some(), "network config applied");
            assert!(h.server.ready());
        }
        mesh
    }

    pub(crate) fn schedule(&mut self, at_ms: u64, item: Item) {
        self.seq += 1;
        self.queue.insert((at_ms * MS, self.seq), item);
    }

    pub(crate) fn cut(&self, a: usize, b: usize) -> bool {
        self.down.contains(&(a.min(b), a.max(b)))
    }

    pub(crate) fn absorb(&mut self, hub: usize, out: Vec<ServerOutput>) {
        for o in out {
            match o {
                ServerOutput::Node(Output::SetTimer { timer, at_mono_ns }) => {
                    self.hubs[hub]
                        .timers
                        .insert(ServerTimer::Node(timer), at_mono_ns);
                }
                ServerOutput::Node(Output::Send { link, data }) => {
                    let peer = link.0 as usize - 1;
                    if !self.cut(hub, peer) {
                        self.schedule(
                            self.now_ms + 1,
                            Item::Bytes {
                                to: peer,
                                from: hub,
                                data,
                            },
                        );
                    }
                }
                ServerOutput::Node(Output::Close { link, .. }) => {
                    let peer = link.0 as usize - 1;
                    self.schedule(
                        self.now_ms + 1,
                        Item::Client {
                            hub: peer,
                            input: ServerInput::Node(Input::LinkDown {
                                link: LinkId(hub as u64 + 1),
                            }),
                        },
                    );
                    if !self.cut(hub, peer) {
                        self.schedule(self.now_ms + 200, Item::LinkUp { at: hub, peer });
                        self.schedule(
                            self.now_ms + 200,
                            Item::LinkUp {
                                at: peer,
                                peer: hub,
                            },
                        );
                    }
                }
                ServerOutput::Node(_) => {}
                ServerOutput::SetSweep { at_mono_ns } => {
                    self.hubs[hub].timers.insert(ServerTimer::Sweep, at_mono_ns);
                }
                ServerOutput::ClientSend { conn, data, .. } => {
                    assert!(!self.closed.contains_key(&conn), "send after close");
                    let lines: Vec<String> = String::from_utf8_lossy(&data)
                        .split("\r\n")
                        .map(str::to_string)
                        .collect();
                    let seen = self.hydra_seen.entry(conn).or_default();
                    if let Some(p) = hydra_args(&lines, "SESSION") {
                        seen.session = Some(p);
                    }
                    if let Some(p) = hydra_args(&lines, "TOKEN") {
                        seen.token = Some(p);
                    }
                    self.rx.entry(conn).or_default().extend(data);
                }
                ServerOutput::ClientClose { conn, error } => {
                    self.closed.insert(conn, error);
                }
                ServerOutput::AuthRequest {
                    conn,
                    attempt,
                    request,
                } => {
                    let result = match request {
                        AuthRequest::Plain {
                            authcid, password, ..
                        } if password == PASSWORD => AuthResult::Success {
                            account: authcid,
                            account_id: 0,
                            account_flags: 0,
                            oper: None,
                        },
                        _ => AuthResult::Failure,
                    };
                    self.schedule(
                        self.now_ms,
                        Item::Client {
                            hub,
                            input: ServerInput::AuthResult {
                                conn,
                                attempt,
                                result,
                            },
                        },
                    );
                }
                ServerOutput::OperRequest { conn, attempt, .. } => {
                    self.schedule(
                        self.now_ms,
                        Item::Client {
                            hub,
                            input: ServerInput::OperResult {
                                conn,
                                attempt,
                                result: OperResult::Match,
                            },
                        },
                    );
                }
                ServerOutput::AuthCancel { .. }
                | ServerOutput::ClientReadGate { .. }
                | ServerOutput::LookupRequest { .. }
                | ServerOutput::LookupCancel { .. }
                | ServerOutput::WebircRequest { .. }
                | ServerOutput::Rehash { .. }
                | ServerOutput::Restart { .. }
                | ServerOutput::Die { .. }
                | ServerOutput::Service(_)
                | ServerOutput::AccountLookup { .. }
                | ServerOutput::P10(_)
                | ServerOutput::Warning { .. }
                | ServerOutput::Log { .. } => {}
            }
        }
    }

    pub(crate) fn input(&mut self, hub: usize, input: ServerInput) {
        let out = self.hubs[hub].server.handle(t(self.now_ms), input);
        self.absorb(hub, out);
    }

    /// Run everything due up to `ms`, in time order.
    pub(crate) fn advance(&mut self, ms: u64) {
        let target = ms * MS;
        loop {
            let queued = self
                .queue
                .keys()
                .next()
                .copied()
                .filter(|(at, _)| *at <= target);
            let timer = self
                .hubs
                .iter()
                .enumerate()
                .flat_map(|(i, h)| h.timers.iter().map(move |(k, at)| (*at, i, *k)))
                .filter(|(at, _, _)| *at <= target)
                .min();
            match (queued, timer) {
                (Some((qat, seq)), t) if t.is_none_or(|(tat, _, _)| qat <= tat) => {
                    let item = self.queue.remove(&(qat, seq)).expect("queued");
                    self.now_ms = self.now_ms.max(qat / MS);
                    match item {
                        Item::Bytes { to, from, data } => {
                            if self.paused.contains(&(to.min(from), to.max(from))) {
                                self.parked.push((to, from, data));
                            } else if !self.cut(to, from) {
                                self.input(
                                    to,
                                    ServerInput::Node(Input::Bytes {
                                        link: LinkId(from as u64 + 1),
                                        data,
                                    }),
                                );
                            }
                        }
                        Item::LinkUp { at, peer } => {
                            if !self.cut(at, peer) {
                                self.input(
                                    at,
                                    ServerInput::Node(Input::LinkUp {
                                        link: LinkId(peer as u64 + 1),
                                        peer: ServerId(peer as u32 + 1),
                                    }),
                                );
                            }
                        }
                        Item::Client { hub, input } => self.input(hub, input),
                    }
                }
                (_, Some((at, hub, timer))) => {
                    self.hubs[hub].timers.remove(&timer);
                    self.now_ms = self.now_ms.max(at / MS);
                    let input = match timer {
                        ServerTimer::Node(timer) => ServerInput::Node(Input::TimerFired { timer }),
                        ServerTimer::Sweep => ServerInput::Sweep,
                    };
                    self.input(hub, input);
                }
                (None, None) => break,
                (Some(_), None) => unreachable!(),
            }
        }
        self.now_ms = self.now_ms.max(ms);
    }

    /// Let `ms` pass.
    pub(crate) fn run(&mut self, ms: u64) {
        self.advance(self.now_ms + ms);
    }

    /// Cut (or heal) the link between two hubs: both sides see it go down.
    pub(crate) fn set_link(&mut self, a: usize, b: usize, up: bool) {
        let key = (a.min(b), a.max(b));
        if up {
            self.down.remove(&key);
            self.schedule(self.now_ms, Item::LinkUp { at: a, peer: b });
            self.schedule(self.now_ms, Item::LinkUp { at: b, peer: a });
        } else {
            self.down.insert(key);
            for (x, y) in [(a, b), (b, a)] {
                self.input(
                    x,
                    ServerInput::Node(Input::LinkDown {
                        link: LinkId(y as u64 + 1),
                    }),
                );
            }
        }
    }

    /// The link between two hubs lags: nothing sent on it arrives until [`Mesh::resume`], but it stays up (until a
    /// node closes it).
    pub(crate) fn pause(&mut self, a: usize, b: usize) {
        self.paused.insert((a.min(b), a.max(b)));
    }

    /// The lag on the link between two hubs ends: what was sent meanwhile arrives now, in order.
    pub(crate) fn resume(&mut self, a: usize, b: usize) {
        let key = (a.min(b), a.max(b));
        self.paused.remove(&key);
        let (due, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut self.parked)
            .into_iter()
            .partition(|(to, from, _)| (*to.min(from), *to.max(from)) == key);
        self.parked = kept;
        for (to, from, data) in due {
            self.schedule(self.now_ms, Item::Bytes { to, from, data });
        }
    }

    /// The lag on the link between `from` and `to` ends: what `from` sent `to` meanwhile arrives in one `Bytes` input
    /// (one read: the node takes it in one call), what went the other way arrives as sent; the mesh runs on.
    pub(crate) fn resume_in_one_read(&mut self, from: usize, to: usize) {
        let key = (from.min(to), from.max(to));
        self.paused.remove(&key);
        let mut data = Vec::new();
        for (t, f, d) in std::mem::take(&mut self.parked) {
            if (t, f) == (to, from) {
                data.extend(d);
            } else if (t.min(f), t.max(f)) == key {
                self.schedule(
                    self.now_ms,
                    Item::Bytes {
                        to: t,
                        from: f,
                        data: d,
                    },
                );
            } else {
                self.parked.push((t, f, d));
            }
        }
        assert!(!data.is_empty(), "something was parked");
        self.input(
            to,
            ServerInput::Node(Input::Bytes {
                link: LinkId(from as u64 + 1),
                data,
            }),
        );
        self.run(100);
    }

    pub(crate) fn server(&self, hub: usize) -> &Server {
        &self.hubs[hub].server
    }

    pub(crate) fn server_mut(&mut self, hub: usize) -> &mut Server {
        &mut self.hubs[hub].server
    }

    /// A connection over TLS (Hydra is offered on nothing else).
    pub(crate) fn open(&mut self, hub: usize, ip: &str) -> ConnId {
        self.open_tls(hub, ip, true)
    }

    pub(crate) fn open_tls(&mut self, hub: usize, ip: &str, tls: bool) -> ConnId {
        self.next_conn += 1;
        let conn = ConnId(self.next_conn);
        self.conn_hub.insert(conn, hub);
        self.input(
            hub,
            ServerInput::ClientOpen {
                conn,
                peer: PeerInfo {
                    ip: ip.to_string(),
                    tls,
                    ..PeerInfo::default()
                },
            },
        );
        conn
    }

    pub(crate) fn send(&mut self, conn: ConnId, text: &str) {
        let hub = self.conn_hub[&conn];
        self.input(
            hub,
            ServerInput::ClientBytes {
                conn,
                data: text.as_bytes().to_vec(),
            },
        );
        self.advance(self.now_ms);
    }

    /// The transport closed `conn`.
    pub(crate) fn drop_conn(&mut self, conn: ConnId) {
        let hub = self.conn_hub[&conn];
        self.input(hub, ServerInput::ClientClosed { conn });
        self.closed.entry(conn).or_insert_with(|| "dropped".into());
        self.advance(self.now_ms);
    }

    pub(crate) fn take(&mut self, conn: ConnId) -> Vec<String> {
        let data = self.rx.remove(&conn).unwrap_or_default();
        let text = String::from_utf8(data).expect("utf8");
        text.split("\r\n")
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect()
    }

    /// A registered plain client (no caps).
    pub(crate) fn plain(&mut self, hub: usize, ip: &str, nick: &str) -> ConnId {
        let conn = self.open(hub, ip);
        self.send(conn, &format!("NICK {nick}\r\nUSER {nick} 0 * :{nick}\r\n"));
        let lines = self.take(conn);
        assert!(lines.iter().any(|l| l.contains(" 001 ")), "{lines:?}");
        conn
    }

    /// Negotiate `caps` and log in as `account` (SASL PLAIN), negotiation still open.
    pub(crate) fn login(&mut self, hub: usize, ip: &str, caps: &str, account: &str) -> ConnId {
        let conn = self.open(hub, ip);
        self.send(
            conn,
            &format!("CAP LS 302\r\nCAP REQ :{caps} sasl\r\nAUTHENTICATE PLAIN\r\n"),
        );
        let b64 = BASE64.encode(format!("\0{account}\0{PASSWORD}"));
        self.send(conn, &format!("AUTHENTICATE {b64}\r\n"));
        let lines = self.take(conn);
        assert!(lines.iter().any(|l| l.contains(" 903 ")), "{lines:?}");
        conn
    }

    /// A registered client with the Hydra caps, logged in as `account`: a Hydra session from its registration.
    pub(crate) fn hydra_client(&mut self, hub: usize, nick: &str, account: &str) -> ConnId {
        let conn = self.login(hub, IP, HYDRA_CAPS, account);
        self.send(
            conn,
            &format!("NICK {nick}\r\nUSER {nick} 0 * :{nick}\r\nCAP END\r\n"),
        );
        let lines = self.take(conn);
        assert!(lines.iter().any(|l| l.contains(" 001 ")), "{lines:?}");
        assert!(has(&lines, " HYDRA SESSION "), "{lines:?}");
        conn
    }

    /// The Hydra session `conn` was last told of (`HYDRA SESSION`, at registration or a resume) and its last token.
    pub(crate) fn started(&mut self, conn: ConnId) -> Started {
        let seen = self.hydra_seen.get(&conn);
        let session = seen
            .and_then(|s| s.session.clone())
            .unwrap_or_else(|| panic!("no HYDRA SESSION on {conn:?}"));
        let token = seen
            .and_then(|s| s.token.clone())
            .unwrap_or_else(|| panic!("no HYDRA TOKEN on {conn:?}"));
        assert_eq!(session[1], token[0], "same generation");
        Started {
            session: session[0].clone(),
            attach: session[2].clone(),
            token: token[1].clone(),
        }
    }

    /// An attach attempt on `hub` from `ip` (a fresh connection logged in as `account`); returns the connection and
    /// the lines it got once the flush ran.
    pub(crate) fn attach_from(
        &mut self,
        hub: usize,
        ip: &str,
        account: &str,
        session: &str,
        token: &str,
    ) -> (ConnId, Vec<String>) {
        let conn = self.login(hub, ip, HYDRA_CAPS, account);
        self.send(
            conn,
            &format!(
                "NICK ignored\r\nUSER x 0 * :x\r\nHYDRA ATTACH {session} {token}\r\nCAP END\r\n"
            ),
        );
        self.run(300);
        let lines = self.take(conn);
        (conn, lines)
    }

    pub(crate) fn attach(&mut self, hub: usize, e: &Started) -> (ConnId, Vec<String>) {
        self.attach_from(hub, IP, "acct", &e.session, &e.token)
    }

    /// The Hydra session record of `session` as `hub` holds it.
    pub(crate) fn session(
        &self,
        hub: usize,
        session: &str,
    ) -> Option<ircu3_core::state::HydraSession> {
        let sid: SessionId = session.parse().expect("sid");
        self.server(hub).state().users.get(&sid)?.hydra.clone()
    }
}

pub(crate) const HYDRA_CAPS: &str = "undernet.org/hydra message-tags echo-message server-time";

pub(crate) struct Started {
    pub(crate) session: String,
    pub(crate) attach: String,
    pub(crate) token: String,
}

/// The parameters after `HYDRA <sub>` of the first such line.
pub(crate) fn hydra_args(lines: &[String], sub: &str) -> Option<Vec<String>> {
    lines.iter().find_map(|l| {
        let mut words = l.split(' ').skip_while(|w| *w != "HYDRA");
        words.next()?;
        (words.next()? == sub).then(|| words.map(str::to_string).collect())
    })
}

pub(crate) fn has(lines: &[String], needle: &str) -> bool {
    lines.iter().any(|l| l.contains(needle))
}
