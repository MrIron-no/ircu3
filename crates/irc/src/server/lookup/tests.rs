//! DNS, ident and `WEBIRC` flows of a `Server` around a real single-member `Node`, with the host's answers scripted.

use std::collections::BTreeMap;

use ircu3_core::ids::{Incarnation, ServerId, Time};
use ircu3_core::netconfig;
use ircu3_node::config::{Member, NetworkConfig, NodeConfig, Role};
use ircu3_node::io::{Input, Output};

use super::super::{ConnId, PeerInfo, Server, ServerInput, ServerOutput, ServerTimer};
use crate::config::ServerConfig;
use crate::lookup::{LookupConfig, LookupRequest, LookupResult, WebircRequest, WebircResult};

const S: &str = "hub1.testnet";
const MS: u64 = 1_000_000;

fn t(ms: u64) -> Time {
    Time {
        wall_ms: 1_767_225_600_000 + ms,
        mono_ns: ms * MS,
    }
}

fn node_cfg() -> NodeConfig {
    let network = NetworkConfig {
        name: "testnet".into(),
        casemapping: "rfc1459".into(),
        members: vec![Member {
            name: "hub1".into(),
            id: ServerId(1),
            role: Role::Hub,
            address: Some("hub1:7000".into()),
            cert_sha256: vec!["0".repeat(64)],
            key_sha256: Vec::new(),
            votes: None,
            client_address: None,
        }],
        links: Vec::new(),
    };
    let mut cfg = NodeConfig::with_defaults("hub1", ServerId(1), network);
    cfg.admin_key = Some(netconfig::public_key(&[7; 32]));
    cfg.join_grace_ms = 10;
    cfg.heartbeat_interval_ms = 50;
    cfg.reachability_timeout_ms = 100;
    cfg
}

/// The server and a scripted host: lookup and `WEBIRC` requests are collected, not answered.
struct H {
    server: Server,
    now_ms: u64,
    timers: BTreeMap<ServerTimer, u64>,
    rx: BTreeMap<ConnId, Vec<u8>>,
    closed: BTreeMap<ConnId, String>,
    lookups: Vec<(ConnId, u64, LookupRequest)>,
    cancels: Vec<(ConnId, u64)>,
    webirc: Vec<(ConnId, u64, WebircRequest)>,
}

impl H {
    /// Ready, with `lookup`.
    fn new(lookup: LookupConfig) -> H {
        let mut cfg = ServerConfig::new(S, "testnet");
        cfg.lookup = lookup;
        cfg.flood.client_throttle = false;
        let (server, out) = Server::new(node_cfg(), cfg, Incarnation(7), t(0));
        let mut h = H {
            server,
            now_ms: 0,
            timers: BTreeMap::new(),
            rx: BTreeMap::new(),
            closed: BTreeMap::new(),
            lookups: Vec::new(),
            cancels: Vec::new(),
            webirc: Vec::new(),
        };
        h.absorb(out);
        h.advance(300);
        assert!(h.server.node().ready());
        h
    }

    fn absorb(&mut self, out: Vec<ServerOutput>) {
        for o in out {
            match o {
                ServerOutput::Node(Output::SetTimer { timer, at_mono_ns }) => {
                    self.timers.insert(ServerTimer::Node(timer), at_mono_ns);
                }
                ServerOutput::SetSweep { at_mono_ns } => {
                    self.timers.insert(ServerTimer::Sweep, at_mono_ns);
                }
                ServerOutput::ClientSend { conn, data, .. } => {
                    assert!(!self.closed.contains_key(&conn), "send after close");
                    self.rx.entry(conn).or_default().extend(data);
                }
                ServerOutput::ClientClose { conn, error } => {
                    self.closed.insert(conn, error);
                }
                ServerOutput::LookupRequest {
                    conn,
                    attempt,
                    request,
                } => self.lookups.push((conn, attempt, request)),
                ServerOutput::LookupCancel { conn, attempt } => self.cancels.push((conn, attempt)),
                ServerOutput::WebircRequest {
                    conn,
                    attempt,
                    request,
                } => self.webirc.push((conn, attempt, request)),
                _ => {}
            }
        }
    }

    fn input(&mut self, input: ServerInput) {
        let out = self.server.handle(t(self.now_ms), input);
        self.absorb(out);
    }

    fn advance(&mut self, ms: u64) {
        let target = ms * MS;
        loop {
            let next = self
                .timers
                .iter()
                .filter(|(_, at)| **at <= target)
                .min_by_key(|(_, at)| **at)
                .map(|(k, at)| (*k, *at));
            let Some((timer, at)) = next else {
                break;
            };
            self.timers.remove(&timer);
            self.now_ms = self.now_ms.max(at / MS);
            let input = match timer {
                ServerTimer::Node(timer) => ServerInput::Node(Input::TimerFired { timer }),
                ServerTimer::Sweep => ServerInput::Sweep,
            };
            self.input(input);
        }
        self.now_ms = ms;
    }

    fn open_from(&mut self, id: u64, ip: &str) -> ConnId {
        let conn = ConnId(id);
        self.input(ServerInput::ClientOpen {
            conn,
            peer: PeerInfo {
                ip: ip.to_string(),
                port: 40_000 + id as u16,
                local_ip: "198.51.100.1".into(),
                local_port: 6667,
                ..PeerInfo::default()
            },
        });
        conn
    }

    fn open(&mut self, id: u64) -> ConnId {
        self.open_from(id, &format!("192.0.2.{id}"))
    }

    fn send(&mut self, conn: ConnId, text: &str) {
        self.input(ServerInput::ClientBytes {
            conn,
            data: text.as_bytes().to_vec(),
        });
    }

    fn take(&mut self, conn: ConnId) -> Vec<String> {
        let data = self.rx.remove(&conn).unwrap_or_default();
        let text = String::from_utf8(data).expect("utf8");
        text.split("\r\n")
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect()
    }

    fn answer(&mut self, conn: ConnId, result: LookupResult) {
        let attempt = self.attempt_of(conn);
        self.input(ServerInput::LookupResult {
            conn,
            attempt,
            result,
        });
    }

    fn attempt_of(&self, conn: ConnId) -> u64 {
        self.lookups
            .iter()
            .rev()
            .find(|(c, _, _)| *c == conn)
            .map(|(_, a, _)| *a)
            .expect("a lookup request")
    }

    fn webirc_answer(&mut self, conn: ConnId, result: WebircResult) {
        let attempt = self
            .webirc
            .iter()
            .rev()
            .find(|(c, _, _)| *c == conn)
            .map(|(_, a, _)| *a)
            .expect("a webirc request");
        self.input(ServerInput::WebircResult {
            conn,
            attempt,
            result,
        });
    }

    fn register(&mut self, conn: ConnId, nick: &str, user: &str) {
        self.send(
            conn,
            &format!("NICK {nick}\r\nUSER {user} 0 * :Real {nick}\r\n"),
        );
    }

    /// `(ident, host)` of the registered user on `conn`.
    fn identity(&self, conn: ConnId) -> (String, String) {
        let session = self.server.session_of(conn).expect("registered");
        let u = &self.server.state().users[&session];
        (u.ident.clone(), u.host.clone())
    }
}

fn dns(name: &str, addrs: &[&str]) -> LookupResult {
    LookupResult::Dns {
        hostname: Some(name.to_string()),
        addrs: addrs.iter().map(|a| a.parse().expect("ip")).collect(),
    }
}

fn ident(user: Option<&str>) -> LookupResult {
    LookupResult::Ident {
        user: user.map(str::to_string),
    }
}

fn welcomed(lines: &[String]) -> bool {
    lines.iter().any(|l| l.contains(" 001 "))
}

const DO_DNS: &str = "NOTICE AUTH :*** Looking up your hostname";
const FIN_DNS: &str = "NOTICE AUTH :*** Found your hostname";
const FAIL_DNS: &str = "NOTICE AUTH :*** Couldn't look up your hostname";
const DO_ID: &str = "NOTICE AUTH :*** Checking Ident";
const FIN_ID: &str = "NOTICE AUTH :*** Got ident response";
const FAIL_ID: &str = "NOTICE AUTH :*** No ident response";
const MISMATCH: &str =
    "NOTICE AUTH :*** Your forward and reverse DNS do not match, ignoring hostname.";
const INVAL_DNS: &str = "NOTICE AUTH :*** Invalid hostname";

// ---- lookups ----

/// ircu2 `s_auth.c` 528-545: with `DoIdentLookups` off no `~` is prepended; the cleaned `USER` name stays.
#[test]
fn lookups_off_register_at_once_without_tilde_and_with_ip() {
    let mut h = H::new(LookupConfig::OFF);
    let c = h.open(1);
    assert!(h.lookups.is_empty());
    assert!(h.take(c).is_empty(), "no AUTH notices");
    h.register(c, "alice", "al!ce@x");
    assert!(welcomed(&h.take(c)));
    assert_eq!(h.identity(c), ("al_ce".into(), "192.0.2.1".into()));
}

#[test]
fn dns_and_ident_success_registers_with_name_and_verified_user() {
    let mut h = H::new(LookupConfig::IRCU);
    let c = h.open(1);
    assert_eq!(h.take(c), vec![DO_DNS, DO_ID]);
    let (_, _, req) = h.lookups[0].clone();
    assert_eq!(
        req,
        LookupRequest {
            ip: "192.0.2.1".parse().expect("ip"),
            local_ip: Some("198.51.100.1".parse().expect("ip")),
            local_port: 6667,
            remote_port: 40_001,
            dns: true,
            ident: true,
        }
    );
    h.register(c, "alice", "whatever");
    assert!(!welcomed(&h.take(c)), "registration waits for the lookups");
    h.answer(c, dns("alice.example.net", &["192.0.2.1"]));
    assert_eq!(h.take(c), vec![FIN_DNS]);
    h.answer(c, ident(Some("alice")));
    let lines = h.take(c);
    assert_eq!(lines[0], FIN_ID);
    assert!(welcomed(&lines), "{lines:?}");
    assert_eq!(h.identity(c), ("alice".into(), "alice.example.net".into()));
    // Answers again (or late) change nothing.
    h.answer(c, dns("other.example", &["192.0.2.1"]));
    assert!(h.take(c).is_empty());
}

#[test]
fn ident_may_answer_before_dns() {
    let mut h = H::new(LookupConfig::IRCU);
    let c = h.open(1);
    h.take(c);
    h.register(c, "alice", "alice");
    h.answer(c, ident(Some("root")));
    assert_eq!(h.take(c), vec![FIN_ID]);
    h.answer(c, dns("a.example", &["192.0.2.1"]));
    let lines = h.take(c);
    assert_eq!(lines[0], FIN_DNS);
    assert!(welcomed(&lines));
    assert_eq!(h.identity(c), ("root".into(), "a.example".into()));
}

#[test]
fn forward_mismatch_keeps_the_ip() {
    let mut h = H::new(LookupConfig::IRCU);
    let c = h.open(1);
    h.take(c);
    h.register(c, "alice", "alice");
    h.answer(c, dns("spoof.example", &["192.0.2.99"]));
    assert_eq!(h.take(c), vec![MISMATCH]);
    h.answer(c, ident(None));
    let lines = h.take(c);
    assert_eq!(lines[0], FAIL_ID);
    assert!(welcomed(&lines));
    assert_eq!(h.identity(c), ("~alice".into(), "192.0.2.1".into()));
}

#[test]
fn forward_mismatch_is_an_ip_mismatch_server_notice() {
    let mut h = H::new(LookupConfig::IRCU);
    let op = h.open(2);
    h.register(op, "op", "op");
    h.answer(op, dns("op.example", &["192.0.2.2"]));
    h.answer(op, ident(None));
    assert!(welcomed(&h.take(op)));
    h.server.set_local_modes(
        op,
        crate::oper::LocalModes {
            servnotice: true,
            snomask: crate::snomask::SNO_IPMISMATCH,
            ..crate::oper::LocalModes::default()
        },
    );
    let c = h.open(1);
    h.answer(c, dns("spoof.example", &["192.0.2.99", "192.0.2.98"]));
    assert_eq!(
        h.take(op),
        vec![format!(
            ":{S} NOTICE * :*** Notice -- IP# Mismatch: 192.0.2.1 != spoof.example[192.0.2.99]"
        )]
    );
}

#[test]
fn invalid_hostname_keeps_the_ip() {
    let mut h = H::new(LookupConfig::IRCU);
    let c = h.open(1);
    h.take(c);
    h.answer(c, dns("bad!name.example", &["192.0.2.1"]));
    assert_eq!(h.take(c), vec![INVAL_DNS]);
    let long = format!("{}.example", "a".repeat(60));
    let c2 = h.open(2);
    h.take(c2);
    h.answer(c2, dns(&long, &["192.0.2.2"]));
    assert_eq!(h.take(c2), vec![INVAL_DNS], "over HOSTLEN");
    h.answer(c, ident(None));
    h.register(c, "alice", "alice");
    assert!(welcomed(&h.take(c)));
    assert_eq!(h.identity(c).1, "192.0.2.1");
}

#[test]
fn no_ptr_name_cannot_look_up() {
    let mut h = H::new(LookupConfig::IRCU);
    let c = h.open(1);
    h.take(c);
    h.answer(
        c,
        LookupResult::Dns {
            hostname: None,
            addrs: Vec::new(),
        },
    );
    assert_eq!(h.take(c), vec![FAIL_DNS]);
}

#[test]
fn timeout_reports_ident_then_dns_and_registers() {
    let mut h = H::new(LookupConfig::IRCU);
    let c = h.open(1);
    h.take(c);
    let opened = h.now_ms;
    h.register(c, "alice", "alice");
    h.advance(opened + 8_000);
    assert!(h.take(c).is_empty(), "still waiting");
    h.advance(opened + 10_000);
    let lines = h.take(c);
    assert_eq!(&lines[..2], &[FAIL_ID, FAIL_DNS]);
    assert!(welcomed(&lines));
    assert_eq!(h.cancels, vec![(c, h.attempt_of(c))]);
    assert_eq!(h.identity(c), ("~alice".into(), "192.0.2.1".into()));
    // A late answer is ignored.
    h.answer(c, ident(Some("alice")));
    assert!(h.take(c).is_empty());
}

#[test]
fn timeout_reports_only_what_is_missing() {
    let mut h = H::new(LookupConfig::IRCU);
    let c = h.open(1);
    h.take(c);
    let opened = h.now_ms;
    h.answer(c, dns("a.example", &["192.0.2.1"]));
    h.take(c);
    h.advance(opened + 10_000);
    assert_eq!(h.take(c), vec![FAIL_ID]);
    h.register(c, "alice", "alice");
    assert!(welcomed(&h.take(c)));
    assert_eq!(h.identity(c), ("~alice".into(), "a.example".into()));
}

#[test]
fn ident_reply_is_cleaned_and_cut_to_userlen_without_tilde() {
    let mut h = H::new(LookupConfig {
        dns: false,
        ..LookupConfig::IRCU
    });
    let c = h.open(1);
    assert_eq!(h.take(c), vec![DO_ID], "no DNS notice with DNS off");
    h.answer(c, ident(Some("~abcdefghijklmn")));
    h.register(c, "alice", "alice");
    assert!(welcomed(&h.take(c)));
    assert_eq!(h.identity(c).0, "_abcdefghi", "a ~ from an identd is no ~");
    let c2 = h.open(2);
    h.take(c2);
    h.answer(c2, ident(Some("verylongusername")));
    h.register(c2, "bob", "bob");
    h.take(c2);
    assert_eq!(h.identity(c2).0, "verylongus");
}

#[test]
fn no_ident_gives_tilde_and_user_name_cut_to_userlen() {
    let mut h = H::new(LookupConfig {
        dns: false,
        ..LookupConfig::IRCU
    });
    let c = h.open(1);
    h.take(c);
    h.answer(c, ident(None));
    assert_eq!(h.take(c), vec![FAIL_ID]);
    h.register(c, "alice", "abcdefghijklmn");
    assert!(welcomed(&h.take(c)));
    assert_eq!(h.identity(c).0, "~abcdefghi");
}

#[test]
fn loopback_takes_the_server_name_without_a_query() {
    let mut h = H::new(LookupConfig::IRCU);
    let c = h.open_from(1, "127.0.0.1");
    assert_eq!(h.take(c), vec![DO_ID]);
    assert!(!h.lookups[0].2.dns && h.lookups[0].2.ident);
    h.answer(c, ident(None));
    h.register(c, "alice", "alice");
    assert!(welcomed(&h.take(c)));
    assert_eq!(h.identity(c).1, S);
}

/// A connection whose address came from a proxy (a PROXY header, or Cloudflare's `CF-Connecting-IP`; ircu2
/// `feat/proxy-protocol` `start_dns_ident_queries`): DNS on that address, no ident query (the TCP peer is the
/// proxy), and the `~` of an unverified user name while ident lookups are on.
#[test]
fn proxied_connections_get_dns_but_no_ident_and_a_tilde() {
    let mut h = H::new(LookupConfig::IRCU);
    let c = ConnId(1);
    h.input(ServerInput::ClientOpen {
        conn: c,
        peer: PeerInfo {
            ip: "203.0.113.5".into(),
            port: 40_001,
            local_ip: "198.51.100.1".into(),
            local_port: 6667,
            proxied: true,
            ..PeerInfo::default()
        },
    });
    assert_eq!(h.take(c), vec![DO_DNS], "no *** Checking Ident");
    let (_, _, req) = h.lookups[0].clone();
    assert!(req.dns && !req.ident, "{req:?}");
    assert_eq!(
        req.ip,
        "203.0.113.5".parse::<std::net::IpAddr>().expect("ip")
    );
    h.register(c, "alice", "alice");
    h.answer(c, dns("alice.example.net", &["203.0.113.5"]));
    let lines = h.take(c);
    assert_eq!(lines[0], FIN_DNS);
    assert!(welcomed(&lines), "{lines:?}");
    assert_eq!(h.identity(c), ("~alice".into(), "alice.example.net".into()));
    // With ident lookups off no `~`, as on any port.
    let mut h = H::new(LookupConfig::OFF);
    h.input(ServerInput::ClientOpen {
        conn: c,
        peer: PeerInfo {
            ip: "203.0.113.5".into(),
            proxied: true,
            ..PeerInfo::default()
        },
    });
    h.register(c, "alice", "alice");
    assert!(welcomed(&h.take(c)));
    assert_eq!(h.identity(c), ("alice".into(), "203.0.113.5".into()));
}

#[test]
fn dns_only_with_ident_off() {
    let mut h = H::new(LookupConfig {
        ident: false,
        ..LookupConfig::IRCU
    });
    let c = h.open(1);
    assert_eq!(h.take(c), vec![DO_DNS]);
    h.register(c, "alice", "alice");
    h.answer(c, dns("a.example", &["192.0.2.1"]));
    let lines = h.take(c);
    assert_eq!(lines[0], FIN_DNS);
    assert!(welcomed(&lines));
    // Ident off: no `~` (ircu2 `s_auth.c` 528-545).
    assert_eq!(h.identity(c), ("alice".into(), "a.example".into()));
}

// ---- WEBIRC ----

#[test]
fn webirc_accepted_replaces_ip_and_host_and_trusts_the_user_name() {
    let mut h = H::new(LookupConfig::IRCU);
    let c = h.open(1);
    h.take(c);
    h.send(c, "WEBIRC secret gateway user.example.org 203.0.113.5\r\n");
    let (_, _, req) = h.webirc[0].clone();
    assert_eq!(req.peer_ip, "192.0.2.1");
    assert_eq!(req.password, "secret");
    h.register(c, "alice", "alice");
    assert!(!welcomed(&h.take(c)), "waits for the WEBIRC verdict");
    h.webirc_answer(
        c,
        WebircResult::Authorized {
            description: Some("Kiwi".into()),
        },
    );
    let lines = h.take(c);
    assert!(welcomed(&lines), "{lines:?}");
    assert!(
        !lines.iter().any(|l| l.contains("NOTICE AUTH")),
        "the gateway's lookups end silently: {lines:?}"
    );
    assert_eq!(h.cancels.len(), 1, "the gateway's lookup is cancelled");
    assert_eq!(
        h.identity(c),
        ("alice".into(), "user.example.org".into()),
        "trusted user name, no ~"
    );
    let info = h.server.webirc_of(c).expect("webirc info");
    assert_eq!(info.gateway_ip, "192.0.2.1");
    assert_eq!(info.description.as_deref(), Some("Kiwi"));
    let client = &h.server.clients()[0];
    assert_eq!(client.ip, "203.0.113.5");
    // The gateway's own lookup answers are ignored.
    h.answer(c, dns("gw.example", &["192.0.2.1"]));
    assert!(h.take(c).is_empty());
}

/// A WebIRC client does not inherit the gateway's TLS state or client certificate.
/// The certificate is always dropped (it is the gateway's); TLS (`+z`) stays only when the gateway says the client is
/// on TLS (the IRCv3 WEBIRC option `secure`; ircu2's WEBIRC has no options) and the gateway's own link is TLS.
#[test]
fn webirc_drops_the_gateways_tls_and_certificate_unless_secure() {
    for (id, line, gateway_tls, tls) in [
        (
            1,
            "WEBIRC secret gateway user.example.org 203.0.113.5",
            true,
            false,
        ),
        (
            2,
            "WEBIRC secret gateway user.example.org 203.0.113.5 :secure",
            true,
            true,
        ),
        (
            3,
            "WEBIRC secret gateway user.example.org 203.0.113.5 :remote-port=5 secure",
            true,
            true,
        ),
        (
            4,
            "WEBIRC secret gateway user.example.org 203.0.113.5 :secure",
            false,
            false,
        ),
        (
            5,
            "WEBIRC secret gateway user.example.org 203.0.113.5 :insecure",
            true,
            false,
        ),
    ] {
        let mut h = H::new(LookupConfig::IRCU);
        let conn = ConnId(id);
        h.input(ServerInput::ClientOpen {
            conn,
            peer: PeerInfo {
                ip: "192.0.2.1".into(),
                tls: gateway_tls,
                cert_sha256: Some("ab".repeat(32)),
                ..PeerInfo::default()
            },
        });
        h.take(conn);
        h.send(conn, &format!("{line}\r\n"));
        h.register(conn, "alice", "alice");
        h.webirc_answer(conn, WebircResult::Authorized { description: None });
        assert!(welcomed(&h.take(conn)), "{line}");
        let peer = &h.server.client(conn).expect("connection").peer;
        assert_eq!(peer.cert_sha256, None, "{line}: the gateway's certificate");
        assert_eq!(peer.tls, tls, "{line} (gateway on TLS: {gateway_tls})");
    }
}

/// Hydra is offered only over TLS: a client that enabled it over its gateway's TLS link loses it when the gateway
/// does not mark it secure.
#[test]
fn webirc_without_secure_takes_hydra_away() {
    for (id, options, keeps) in [(1, "", false), (2, " :secure", true)] {
        let mut h = H::new(LookupConfig::IRCU);
        let conn = ConnId(id);
        h.input(ServerInput::ClientOpen {
            conn,
            peer: PeerInfo {
                ip: "192.0.2.1".into(),
                tls: true,
                ..PeerInfo::default()
            },
        });
        h.send(
            conn,
            &format!(
                "CAP REQ :undernet.org/hydra message-tags\r\n\
                 WEBIRC secret gateway user.example.org 203.0.113.5{options}\r\n"
            ),
        );
        h.webirc_answer(conn, WebircResult::Authorized { description: None });
        let caps = h.server.client(conn).expect("connection").caps();
        assert_eq!(caps.has(crate::caps::Cap::Hydra), keeps, "{options:?}");
        assert!(caps.has(crate::caps::Cap::MessageTags));
    }
}

/// WHOIS `320` (`m_whois.c` 250-256): a WebIRC user's gateway description (or IRCu's placeholder), to the user itself
/// (and operators); others only in the remote form with `HIS_WEBIRC` off.
#[test]
fn whois_shows_the_webirc_gateway() {
    let mut h = H::new(LookupConfig::IRCU);
    let webirc = |h: &mut H, id: u64, nick: &str, description: Option<&str>| {
        let c = h.open(id);
        h.send(c, "WEBIRC secret gateway user.example.org 203.0.113.5\r\n");
        h.register(c, nick, nick);
        h.webirc_answer(
            c,
            WebircResult::Authorized {
                description: description.map(str::to_string),
            },
        );
        assert!(welcomed(&h.take(c)));
        c
    };
    let a = webirc(&mut h, 1, "alice", Some("Kiwi"));
    let b = webirc(&mut h, 2, "bob", None);
    h.send(a, "WHOIS alice\r\n");
    let lines = h.take(a);
    assert!(
        lines
            .iter()
            .any(|l| l.ends_with(" 320 alice alice :is connected via Kiwi")),
        "{lines:?}"
    );
    h.send(b, "WHOIS bob\r\n");
    let unspecified = " 320 bob bob :is connected via (unspecified WebIRC proxy)";
    assert!(h.take(b).iter().any(|l| l.ends_with(unspecified)));
    h.send(b, "WHOIS alice alice\r\n");
    assert!(!h.take(b).iter().any(|l| l.contains(" 320 ")), "HIS_WEBIRC");
}

#[test]
fn webirc_with_nick_and_user_in_one_read_waits_for_the_verdict() {
    let mut h = H::new(LookupConfig::OFF);
    let c = h.open(1);
    h.send(
        c,
        "WEBIRC pw gw user.example.org 203.0.113.5\r\nNICK alice\r\nUSER alice 0 * :A\r\n",
    );
    assert!(h.take(c).is_empty(), "not registered from the gateway");
    assert!(h.server.session_of(c).is_none());
    h.webirc_answer(c, WebircResult::Authorized { description: None });
    assert!(welcomed(&h.take(c)));
    assert_eq!(h.identity(c), ("alice".into(), "user.example.org".into()));
}

#[test]
fn webirc_refused_closes_not_authorized() {
    let mut h = H::new(LookupConfig::OFF);
    let c = h.open(1);
    h.send(c, "WEBIRC wrong gateway user.example.org 203.0.113.5\r\n");
    h.webirc_answer(c, WebircResult::Refused);
    let lines = h.take(c);
    assert_eq!(
        lines,
        vec!["ERROR :Closing Link:  by hub1.testnet (WEBIRC not authorized)"]
    );
    assert_eq!(h.closed[&c], "WEBIRC not authorized");
}

#[test]
fn webirc_invalid_spoof_closes() {
    let mut h = H::new(LookupConfig::OFF);
    let c = h.open(1);
    h.send(c, "WEBIRC pw gw bad!host 203.0.113.5\r\n");
    h.webirc_answer(c, WebircResult::Authorized { description: None });
    assert_eq!(h.closed[&c], "WEBIRC invalid spoof");
    let c2 = h.open(2);
    h.send(c2, "WEBIRC pw gw good.example not-an-ip\r\n");
    h.webirc_answer(c2, WebircResult::Authorized { description: None });
    assert_eq!(h.closed[&c2], "WEBIRC invalid spoof");
}

#[test]
fn webirc_parameter_and_order_errors() {
    let mut h = H::new(LookupConfig::OFF);
    let c = h.open(1);
    h.send(c, "WEBIRC pw gw host\r\n");
    assert_eq!(
        h.take(c),
        vec![format!(":{S} 461 * WEBIRC :Not enough parameters")]
    );
    h.send(c, "WEBIRC pw gw host :\r\n");
    assert_eq!(h.closed[&c], "WEBIRC needs IP address");

    let c2 = h.open(2);
    h.send(c2, "USER a 0 * :A\r\nWEBIRC pw gw host 203.0.113.5\r\n");
    assert_eq!(h.closed[&c2], "Use a different port", "WEBIRC after USER");

    let c3 = h.open(3);
    h.send(c3, "WEBIRC pw gw host 203.0.113.5\r\n");
    h.send(c3, "WEBIRC pw gw host 203.0.113.5\r\n");
    assert_eq!(h.closed[&c3], "Use a different port", "WEBIRC twice");
    assert!(h.webirc.iter().all(|(c, _, _)| *c != ConnId(2)));
}

#[test]
fn webirc_after_registration_is_462() {
    let mut h = H::new(LookupConfig::OFF);
    let c = h.open(1);
    h.register(c, "alice", "alice");
    h.take(c);
    h.send(c, "WEBIRC pw gw host 203.0.113.5\r\n");
    assert_eq!(
        h.take(c),
        vec![format!(":{S} 462 alice :You may not reregister")]
    );
}

#[test]
fn webirc_moves_the_ip_registry_count_to_the_given_address() {
    let mut h = H::new(LookupConfig::OFF);
    let c = h.open(1);
    h.send(c, "WEBIRC pw gw host.example 203.0.113.5\r\n");
    h.webirc_answer(c, WebircResult::Authorized { description: None });
    let gateway: std::net::IpAddr = "192.0.2.1".parse().expect("ip");
    let given: std::net::IpAddr = "203.0.113.5".parse().expect("ip");
    assert_eq!(h.server.ipcheck.connected(gateway), 0);
    assert_eq!(h.server.ipcheck.connected(given), 1);
}

// ---- the cap on lookups in flight ----

/// IRCu's lookups with at most `max` connections being looked up at once.
fn capped(max: usize) -> LookupConfig {
    LookupConfig {
        max_inflight: max,
        ..LookupConfig::IRCU
    }
}

#[test]
fn default_cap_is_256() {
    assert_eq!(LookupConfig::IRCU.max_inflight, 256);
    assert_eq!(LookupConfig::OFF.max_inflight, 256);
}

#[test]
fn over_the_cap_a_connection_skips_its_lookups_and_registers_at_once() {
    let mut h = H::new(capped(1));
    let c1 = h.open(1);
    assert_eq!(h.take(c1), vec![DO_DNS, DO_ID]);
    let c2 = h.open(2);
    assert_eq!(h.lookups.len(), 1, "no request for the second connection");
    assert_eq!(
        h.take(c2),
        vec![DO_DNS, DO_ID, FAIL_ID, FAIL_DNS],
        "a timeout's notices, at once"
    );
    h.register(c2, "bob", "bob");
    assert!(welcomed(&h.take(c2)), "nothing holds registration");
    assert_eq!(h.identity(c2), ("~bob".into(), "192.0.2.2".into()));
    assert_eq!(h.server.counters().lookups_skipped, 1);
    assert!(h.cancels.is_empty(), "nothing to cancel");
}

#[test]
fn over_the_cap_only_the_enabled_checks_are_reported() {
    let mut h = H::new(LookupConfig {
        dns: false,
        ..capped(1)
    });
    let c1 = h.open(1);
    h.take(c1);
    let c2 = h.open(2);
    assert_eq!(h.take(c2), vec![DO_ID, FAIL_ID]);
    // A loopback peer needs no DNS query: with ident off it takes no slot at all.
    let mut h = H::new(LookupConfig {
        ident: false,
        ..capped(1)
    });
    let c1 = h.open(1);
    h.take(c1);
    let lo = h.open_from(2, "127.0.0.1");
    assert!(h.take(lo).is_empty());
    h.register(lo, "lo", "lo");
    assert!(welcomed(&h.take(lo)));
    assert_eq!(h.identity(lo).1, S);
    assert_eq!(h.server.counters().lookups_skipped, 0);
}

#[test]
fn one_connection_takes_one_slot_for_dns_and_ident() {
    let mut h = H::new(capped(2));
    h.open(1);
    h.open(2);
    assert_eq!(h.lookups.len(), 2);
    h.open(3);
    assert_eq!(h.lookups.len(), 2);
    assert_eq!(h.server.counters().lookups_skipped, 1);
}

#[test]
fn the_slot_is_freed_when_both_answers_are_in() {
    let mut h = H::new(capped(1));
    let c1 = h.open(1);
    h.answer(c1, dns("a.example", &["192.0.2.1"]));
    h.open(2);
    assert_eq!(h.lookups.len(), 1, "one answer still out");
    h.answer(c1, ident(None));
    let c3 = h.open(3);
    assert_eq!(h.lookups.len(), 2);
    assert_eq!(h.lookups[1].0, c3);
}

#[test]
fn the_slot_is_freed_by_the_timeout() {
    let mut h = H::new(capped(1));
    let opened = h.now_ms;
    h.open(1);
    h.advance(opened + 10_000);
    assert_eq!(h.cancels.len(), 1);
    let c2 = h.open(2);
    assert_eq!(h.lookups.len(), 2);
    assert_eq!(h.lookups[1].0, c2);
}

#[test]
fn the_slot_is_freed_when_the_client_goes_away() {
    let mut h = H::new(capped(1));
    let c1 = h.open(1);
    h.input(ServerInput::ClientClosed { conn: c1 });
    let c2 = h.open(2);
    assert_eq!(h.lookups.len(), 2);
    assert_eq!(h.lookups[1].0, c2);
    // Closed by the server (QUIT before registration) too.
    h.send(c2, "QUIT\r\n");
    assert!(h.closed.contains_key(&c2));
    h.open(3);
    assert_eq!(h.lookups.len(), 3);
    assert_eq!(h.server.counters().lookups_skipped, 0);
}

#[test]
fn the_slot_is_freed_when_webirc_cancels_the_lookup() {
    let mut h = H::new(capped(1));
    let c1 = h.open(1);
    h.send(c1, "WEBIRC pw gw user.example.org 203.0.113.5\r\n");
    h.webirc_answer(c1, WebircResult::Authorized { description: None });
    assert_eq!(h.cancels.len(), 1);
    let c2 = h.open(2);
    assert_eq!(h.lookups.len(), 2);
    assert_eq!(h.lookups[1].0, c2);
}

#[test]
fn lookups_in_flight_survive_a_handover() {
    let mut h = H::new(capped(2));
    let c1 = h.open(1);
    h.open(2);
    let blob = crate::handover::encode(&h.server).expect("encode");
    let node = h.server.node().config().clone();
    let cfg = h.server.config().clone();
    h.server = Server::restore(crate::handover::decode(&blob).expect("decode"), node, cfg)
        .expect("restore");
    h.open(3);
    assert_eq!(h.lookups.len(), 2, "both slots are still taken");
    assert_eq!(h.server.counters().lookups_skipped, 1);
    h.answer(c1, dns("a.example", &["192.0.2.1"]));
    h.answer(c1, ident(None));
    h.open(4);
    assert_eq!(h.lookups.len(), 3, "the restored lookup's slot is freed");
}

// ---- lines pipelined behind registration ----

#[test]
fn pipelined_lines_wait_for_the_lookups_then_run_after_the_welcome() {
    let mut h = H::new(LookupConfig::IRCU);
    let bob = h.open(2);
    h.register(bob, "bob", "bob");
    h.answer(bob, dns("bob.example", &["192.0.2.2"]));
    h.answer(bob, ident(Some("bob")));
    assert!(welcomed(&h.take(bob)));
    let c = h.open(1);
    assert_eq!(h.take(c), vec![DO_DNS, DO_ID]);
    // A PING with nothing waiting ahead of it is handled during the lookups, as an unregistered client's (`451`); the
    // PRIVMSG and JOIN wait, and so does the PING behind them, answered once registered.
    h.send(
        c,
        "NICK alice\r\nUSER alice 0 * :A\r\nPING one\r\nPRIVMSG bob :hi\r\nJOIN #c\r\nPING two\r\n",
    );
    assert_eq!(
        h.take(c),
        vec![format!(":{S} 451 alice :You have not registered")]
    );
    h.send(c, "PRIVMSG bob :again\r\n");
    assert!(h.take(c).is_empty());
    assert!(h.take(bob).is_empty());
    h.answer(c, dns("alice.example", &["192.0.2.1"]));
    assert_eq!(h.take(c), vec![FIN_DNS]);
    assert!(h.take(bob).is_empty());
    h.answer(c, ident(Some("alice")));
    let lines = h.take(c);
    assert!(!lines.iter().any(|l| l.contains(" 451 ")), "{lines:?}");
    let welcome = lines.iter().position(|l| l.contains(" 001 alice "));
    let join = lines
        .iter()
        .position(|l| l == ":alice!alice@alice.example JOIN #c");
    let pong = lines
        .iter()
        .position(|l| l.ends_with("PONG hub1.testnet :two"));
    assert!(
        matches!((welcome, join, pong), (Some(w), Some(j), Some(p)) if w < j && j < p),
        "{lines:?}"
    );
    assert_eq!(
        h.take(bob),
        vec![
            ":alice!alice@alice.example PRIVMSG bob :hi".to_string(),
            ":alice!alice@alice.example PRIVMSG bob :again".to_string(),
        ]
    );
}

#[test]
fn pipelined_lines_wait_for_a_webirc_verdict() {
    let mut h = H::new(LookupConfig::OFF);
    let c = h.open(1);
    h.send(
        c,
        "WEBIRC pw gw user.example.org 203.0.113.5\r\nNICK alice\r\nUSER alice 0 * :A\r\nJOIN #c\r\n",
    );
    assert!(h.take(c).is_empty());
    h.webirc_answer(c, WebircResult::Authorized { description: None });
    let lines = h.take(c);
    assert!(!lines.iter().any(|l| l.contains(" 451 ")), "{lines:?}");
    let welcome = lines.iter().position(|l| l.contains(" 001 alice "));
    let join = lines
        .iter()
        .position(|l| l == ":alice!alice@user.example.org JOIN #c");
    assert!(
        matches!((welcome, join), (Some(w), Some(j)) if w < j),
        "{lines:?}"
    );
}
