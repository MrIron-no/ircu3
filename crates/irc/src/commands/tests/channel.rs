//! Channel commands on a `Server` around a real single-member `Node`, driven over client bytes; plus the pure mode
//! parser.

use crate::commands::common::{clean, split_list};
use crate::commands::join::PART_ALL_REASON;
use crate::commands::part::PARTLEN;
use crate::isupport::KICKLEN;
use crate::server::{ConnId, Server};
use ircu3_core::ids::SessionId;
use ircu3_core::rules::{self, MAX_NICKLEN};
use ircu3_core::state::Channel;
use ircu3_node::io::InjectOp;

use std::collections::BTreeMap;

use ircu3_core::ids::{Incarnation, ServerId, Time};

use ircu3_core::netconfig::{self, NetConfig};

use ircu3_node::config::{Member, NetworkConfig, NodeConfig, Role};

use ircu3_node::io::{Input, Output, RequestId};

use crate::config::ServerConfig;

use crate::server::{PeerInfo, ServerInput, ServerOutput, ServerTimer};

/// `pretty_mask` cuts a nick to IRCu's compiled-in `NICKLEN`.
pub(crate) const NICKLEN: usize = MAX_NICKLEN as usize;

pub(crate) const S: &str = "hub1.testnet";

pub(crate) const T0: u64 = 1_767_225_600_000;

pub(crate) const MS: u64 = 1_000_000;

pub(crate) fn t(ms: u64) -> Time {
    Time {
        wall_ms: T0 + ms,
        mono_ns: ms * MS,
    }
}

pub(crate) fn node_cfg() -> NodeConfig {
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
    // What clients see of a split, IRCu's way: the Netsplit right after the Partition.
    cfg.netsplit_delay_ms = Some(0);
    cfg.admin_key = Some(netconfig::public_key(&ADMIN));
    cfg.join_grace_ms = 10;
    cfg.heartbeat_interval_ms = 50;
    cfg.reachability_timeout_ms = 100;
    cfg
}

/// Secret key of the network admin the node pins.
pub(crate) const ADMIN: [u8; 32] = [7; 32];

/// Signed network config `version` of the single-member network, ban exceptions on or off.
pub(crate) fn feature_config(version: u64, ban_exceptions: bool) -> NetConfig {
    let mut config = node_cfg()
        .network
        .to_net_config(version, netconfig::public_key(&ADMIN));
    config.features.ban_exceptions = ban_exceptions;
    config
}

/// The server plus a tiny host: timers and per-connection output.
pub(crate) struct H {
    pub(crate) server: Server,
    pub(crate) now_ms: u64,
    pub(crate) timers: BTreeMap<ServerTimer, u64>,
    pub(crate) rx: BTreeMap<ConnId, Vec<u8>>,
    pub(crate) next_host_request: u64,
}

impl H {
    /// Ready with the default rules active.
    pub(crate) fn ready() -> H {
        let h = H::ready_with(node_cfg());
        assert_eq!(
            h.server.state().rules_version,
            ircu3_node::config::DEFAULT_MAX_RULES_VERSION
        );
        h
    }

    fn ready_with(node: NodeConfig) -> H {
        let (server, out) = Server::new(
            node,
            crate::config::unthrottled(ServerConfig::new(S, "testnet")),
            Incarnation(7),
            t(0),
        );
        let mut h = H {
            server,
            now_ms: 0,
            timers: BTreeMap::new(),
            rx: BTreeMap::new(),
            next_host_request: 0,
        };
        h.absorb(out);
        h.advance(300);
        h
    }

    pub(crate) fn absorb(&mut self, out: Vec<ServerOutput>) {
        for o in out {
            match o {
                ServerOutput::Node(Output::SetTimer { timer, at_mono_ns }) => {
                    self.timers.insert(ServerTimer::Node(timer), at_mono_ns);
                }
                ServerOutput::SetSweep { at_mono_ns } => {
                    self.timers.insert(ServerTimer::Sweep, at_mono_ns);
                }
                ServerOutput::ClientSend { conn, data, .. } => {
                    self.rx.entry(conn).or_default().extend(data);
                }
                _ => {}
            }
        }
    }

    pub(crate) fn input(&mut self, input: ServerInput) {
        let out = self.server.handle(t(self.now_ms), input);
        self.absorb(out);
    }

    /// Fire every timer due up to `ms`, in time order.
    pub(crate) fn advance(&mut self, ms: u64) {
        let target = ms * MS;
        while let Some((timer, at)) = self
            .timers
            .iter()
            .filter(|(_, at)| **at <= target)
            .min_by_key(|(_, at)| **at)
            .map(|(k, at)| (*k, *at))
        {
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

    pub(crate) fn send(&mut self, conn: ConnId, text: &str) {
        let data = format!("{text}\r\n").into_bytes();
        self.input(ServerInput::ClientBytes { conn, data });
    }

    /// Every complete line received on `conn` since the last call.
    pub(crate) fn take(&mut self, conn: ConnId) -> Vec<String> {
        let data = self.rx.remove(&conn).unwrap_or_default();
        let text = String::from_utf8(data).expect("utf8");
        text.split("\r\n")
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect()
    }

    /// Open and register `nick` (from 192.0.2.<id>); the welcome burst is consumed.
    pub(crate) fn client(&mut self, id: u64, nick: &str) -> (ConnId, SessionId) {
        let conn = ConnId(id);
        self.input(ServerInput::ClientOpen {
            conn,
            peer: PeerInfo {
                ip: format!("192.0.2.{id}"),
                tls: false,
                cert_sha256: None,
                ..PeerInfo::default()
            },
        });
        self.send(
            conn,
            &format!("NICK {nick}\r\nUSER {nick} 0 * :Real {nick}"),
        );
        let lines = self.take(conn);
        assert!(has(&lines, " 001 "), "no welcome: {lines:?}");
        (conn, self.server.session_of(conn).expect("registered"))
    }

    /// [`H::client`] after `CAP LS 302` and `CAP REQ :<caps>`.
    pub(crate) fn client_caps(&mut self, id: u64, nick: &str, caps: &str) -> (ConnId, SessionId) {
        let conn = ConnId(id);
        self.input(ServerInput::ClientOpen {
            conn,
            peer: PeerInfo {
                ip: format!("192.0.2.{id}"),
                tls: false,
                cert_sha256: None,
                ..PeerInfo::default()
            },
        });
        self.send(
            conn,
            &format!("CAP LS 302\r\nCAP REQ :{caps}\r\nNICK {nick}\r\nUSER {nick} 0 * :Real {nick}\r\nCAP END"),
        );
        let lines = self.take(conn);
        assert!(has(&lines, " ACK "), "caps refused: {lines:?}");
        assert!(has(&lines, " 001 "), "no welcome: {lines:?}");
        (conn, self.server.session_of(conn).expect("registered"))
    }

    /// Propose and apply signed network config `version` with the optional `features`.
    pub(crate) fn set_features(&mut self, version: u64, features: netconfig::NetFeatures) {
        let mut config = feature_config(version, false);
        config.features = features;
        self.next_host_request += 1;
        let request = RequestId(self.next_host_request);
        self.input(ServerInput::Node(Input::ProposeNetworkConfig {
            request,
            signature: config.sign(&ADMIN),
            config,
            expect_head: None,
        }));
        assert_eq!(rules::features(self.server.state()), features);
    }

    /// `send` then `take`.
    pub(crate) fn cmd(&mut self, conn: ConnId, text: &str) -> Vec<String> {
        self.send(conn, text);
        self.take(conn)
    }

    /// A host (not server) injection through the node.
    pub(crate) fn host_inject(&mut self, op: InjectOp) {
        self.next_host_request += 1;
        let request = RequestId(self.next_host_request);
        self.input(ServerInput::Node(Input::Inject { request, op }));
    }

    pub(crate) fn chan(&self, name: &str) -> Option<&Channel> {
        self.server
            .state()
            .channels
            .get(&rules::casefold_rfc1459(name))
    }

    pub(crate) fn member(&self, name: &str, session: SessionId) -> bool {
        self.chan(name)
            .is_some_and(|c| c.members.contains_key(&session))
    }

    /// Propose and apply signed network config `version` with ban exceptions on or off.
    pub(crate) fn set_exceptions(&mut self, version: u64, on: bool) {
        let config = feature_config(version, on);
        self.next_host_request += 1;
        let request = RequestId(self.next_host_request);
        self.input(ServerInput::Node(Input::ProposeNetworkConfig {
            request,
            signature: config.sign(&ADMIN),
            config,
            expect_head: None,
        }));
        assert_eq!(self.server.ban_exceptions(), on);
    }

    /// Propose and apply signed network config `version` with nick length `nicklen`.
    pub(crate) fn set_nicklen(&mut self, version: u64, nicklen: u8) {
        let mut config = feature_config(version, false);
        config.limits.nicklen = nicklen;
        self.next_host_request += 1;
        let request = RequestId(self.next_host_request);
        self.input(ServerInput::Node(Input::ProposeNetworkConfig {
            request,
            signature: config.sign(&ADMIN),
            config,
            expect_head: None,
        }));
        assert_eq!(rules::nicklen(self.server.state()), usize::from(nicklen));
    }

    /// alice (op) and bob in `#c`; output consumed.
    pub(crate) fn pair() -> (H, ConnId, SessionId, ConnId, SessionId) {
        H::pair_on(H::ready())
    }

    fn pair_on(mut h: H) -> (H, ConnId, SessionId, ConnId, SessionId) {
        let (a, sa) = h.client(1, "alice");
        let (b, sb) = h.client(2, "bob");
        h.cmd(a, "JOIN #c");
        h.cmd(b, "JOIN #c");
        h.take(a);
        assert!(h.member("#c", sa) && h.member("#c", sb));
        (h, a, sa, b, sb)
    }
}

pub(crate) fn has(lines: &[String], needle: &str) -> bool {
    lines.iter().any(|l| l.contains(needle))
}

pub(crate) fn codes(lines: &[String]) -> Vec<String> {
    lines
        .iter()
        .filter_map(|l| {
            let mut words = l.split(' ');
            words.next();
            words
                .next()
                .filter(|c| c.len() == 3 && c.bytes().all(|b| b.is_ascii_digit()))
                .map(str::to_string)
        })
        .collect()
}

pub(crate) const A: &str = ":alice!alice@192.0.2.1";

pub(crate) const B: &str = ":bob!bob@192.0.2.2";

// ---- secret and private channels ----

#[test]
fn secret_channel_for_non_members_follows_rfc2811_and_ircu() {
    let (mut h, a, _, b, _) = H::pair();
    let (c, _) = h.client(3, "carol");
    h.cmd(a, "TOPIC #c :t");
    h.cmd(a, "MODE #c +s");
    h.cmd(a, "MODE #c +b bad!*@*");
    h.take(a);
    h.take(b);
    // RFC 2811 §4.2.6: TOPIC, NAMES and LIST act as if the channel did not exist.
    let nosuch = vec![format!(":{S} 403 carol #c :No such channel")];
    assert_eq!(h.cmd(c, "TOPIC #c"), nosuch);
    assert_eq!(h.cmd(c, "TOPIC #c :x"), nosuch);
    assert_eq!(codes(&h.cmd(c, "NAMES #c")), vec!["366"]);
    assert_eq!(codes(&h.cmd(c, "LIST #c")), vec!["321", "323"]);
    assert_eq!(codes(&h.cmd(c, "LIST")), vec!["321", "323"]);
    // Everything else answers as IRCu does for a channel the client is not on.
    for (cmd, want) in [
        ("KICK #c bob", vec!["482"]),
        ("INVITE alice #c", vec!["442"]),
        ("PART #c", vec!["442"]),
        ("MODE #c", vec!["324", "329"]),
        ("MODE #c +m", vec!["442"]),
        ("MODE #c b", vec!["367", "368"]),
    ] {
        assert_eq!(codes(&h.cmd(c, cmd)), want, "{cmd}");
    }
    // The mode query hides the key from non-members, as for any channel.
    h.cmd(a, "MODE #c +k sesame");
    h.take(a);
    h.take(b);
    let modes = h.cmd(c, "MODE #c");
    assert!(!has(&modes, "sesame"), "{modes:?}");
    // With +n an outsider's message is refused; without it the message reaches the members (IRCu's
    // client_can_send_to_channel). New channels have no modes, so +n is set here.
    h.cmd(a, "MODE #c +n");
    h.take(a);
    h.take(b);
    assert_eq!(codes(&h.cmd(c, "PRIVMSG #c :hi")), vec!["404"], "+n");
    h.cmd(a, "MODE #c -n");
    h.take(a);
    h.take(b);
    assert_eq!(h.cmd(c, "PRIVMSG #c :hi"), Vec::<String>::new(), "-n");
    assert_eq!(
        h.take(a),
        vec![":carol!carol@192.0.2.3 PRIVMSG #c :hi".to_string()]
    );
    h.cmd(a, "MODE #c +m");
    h.take(a);
    h.take(b);
    assert_eq!(codes(&h.cmd(c, "PRIVMSG #c :hi")), vec!["404"], "+m");
    // Members are unaffected.
    assert_eq!(codes(&h.cmd(b, "TOPIC #c")), vec!["332", "333"]);
    assert_eq!(codes(&h.cmd(b, "MODE #c")), vec!["324", "329"]);
    assert_eq!(codes(&h.cmd(b, "MODE #c b")), vec!["367", "368"]);
    assert_eq!(codes(&h.cmd(b, "KICK #c alice")), vec!["482"]);
    assert_eq!(codes(&h.cmd(b, "PRIVMSG #c :hi")), vec!["404"], "+m");
}

/// The `004`/`005` lines of a new client named `nick` (conn `id`).
pub(crate) fn welcome_modes(h: &mut H, id: u64, nick: &str) -> (String, String) {
    let conn = ConnId(id);
    h.input(ServerInput::ClientOpen {
        conn,
        peer: PeerInfo {
            ip: format!("192.0.2.{id}"),
            tls: false,
            cert_sha256: None,
            ..PeerInfo::default()
        },
    });
    h.send(
        conn,
        &format!("NICK {nick}\r\nUSER {nick} 0 * :Real {nick}"),
    );
    let lines = h.take(conn);
    let myinfo = lines.iter().find(|l| l.contains(" 004 ")).expect("004");
    let isupport = lines
        .iter()
        .filter(|l| l.contains(" 005 "))
        .cloned()
        .collect::<Vec<_>>()
        .join("\n");
    (myinfo.clone(), isupport)
}

#[test]
fn nick_length_follows_the_signed_network_config() {
    let (mut h, a, sa, _, _) = H::pair();
    // IRCu defaults: NICKLEN=12, MAXNICKLEN=15; longer nicks are cut, at registration and on NICK.
    let (_, isupport) = welcome_modes(&mut h, 3, "carolinecarolinecaroline");
    // The two tokens may fall on different 005 lines.
    assert!(
        isupport.contains(" NICKLEN=12 ") && isupport.contains(" MAXNICKLEN=15 "),
        "{isupport}"
    );
    assert!(h.server.find_user("carolinecaro").is_some());
    h.cmd(a, "NICK abcdefghijklmnopq");
    assert_eq!(h.server.state().users[&sa].nick, "abcdefghijkl");

    // A signed config raises it to MAXNICKLEN for the whole network.
    h.set_nicklen(1, 15);
    let (_, isupport) = welcome_modes(&mut h, 4, "dave");
    // The two tokens may fall on different 005 lines.
    assert!(
        isupport.contains(" NICKLEN=15 ") && isupport.contains(" MAXNICKLEN=15 "),
        "{isupport}"
    );
    assert!(has(&h.cmd(a, "VERSION"), " NICKLEN=15 "));
    h.cmd(a, "NICK abcdefghijklmnopq");
    assert_eq!(h.server.state().users[&sa].nick, "abcdefghijklmno");

    // Lowered again: the 15-byte nick stays (and stays visible); new nicks are cut to 9.
    h.set_nicklen(2, 9);
    assert!(has(&h.cmd(a, "NAMES #c"), "abcdefghijklmno"));
    // Past IRCu's nick change throttle (`438`).
    h.advance(60_000);
    h.cmd(a, "NICK zyxwvutsrqpo");
    assert_eq!(h.server.state().users[&sa].nick, "zyxwvutsr");
}

#[test]
fn cleaned_reasons() {
    assert_eq!(clean("a\0b", 10), "a b");
    assert_eq!(clean(&"é".repeat(100), 5), "éé");
    assert_eq!(split_list(",#a,,#b,"), vec!["#a", "#b"]);
    assert_eq!(PARTLEN, KICKLEN);
    let _ = (S, PART_ALL_REASON);
}

// ---- reasons of members who cannot speak ----

/// alice (op) and bob in `#c` (`+m`), `#d` (bob banned) and `#e` (`+m`, bob voiced).
pub(crate) fn muted_bob() -> (H, ConnId, ConnId) {
    let (mut h, a, _, b, _) = H::pair();
    for chan in ["#d", "#e"] {
        h.cmd(a, &format!("JOIN {chan}"));
        h.cmd(b, &format!("JOIN {chan}"));
    }
    h.cmd(a, "MODE #c +m");
    h.cmd(a, "MODE #d +b bob!*@*");
    h.cmd(a, "MODE #e +mv bob");
    h.take(a);
    h.take(b);
    (h, a, b)
}
