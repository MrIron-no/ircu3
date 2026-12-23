use std::collections::BTreeSet;

use ircu3_core::ids::{Generation, Incarnation, OriginId, SessionId, Time};
use ircu3_core::netconfig::{NetConfig, NetLink, NetMember};
use ircu3_core::state::User;
use ircu3_node::config::{Member, NetworkConfig, NodeConfig, Role};
use ircu3_node::frame::PeerLink;
use ircu3_node::io::{LinkId, LinkInfo, MeshServer, NodeSnapshot, SoftSplit};
use ircu3_node::node::Node;

use super::*;

#[test]
fn label_values_escape_backslash_quote_and_line_feed() {
    assert_eq!(escape_label("plain.example.net"), "plain.example.net");
    assert_eq!(escape_label(r#"a\b"c"#), r#"a\\b\"c"#);
    assert_eq!(escape_label("two\nlines"), "two\\nlines");
    // Other characters pass as they are (UTF-8 is allowed in label values).
    assert_eq!(escape_label("tab\there é"), "tab\there é");
}

#[test]
fn help_text_escapes_backslash_and_line_feed_but_not_quotes() {
    assert_eq!(escape_help(r#"say "hi"\now"#), r#"say "hi"\\now"#);
    assert_eq!(escape_help("a\nb"), "a\\nb");
}

#[test]
fn a_family_is_help_then_type_then_its_samples() {
    let mut e = Exposition::new();
    e.family("ircu3_things", Kind::Gauge, "Things.\nTwo lines.");
    e.sample("ircu3_things", &[], 3u64);
    e.sample(
        "ircu3_things",
        &[("member", "hub\"1"), ("role", "hub")],
        true,
    );
    e.single("ircu3_seen_total", Kind::Counter, "Seen.", 7u64);
    assert_eq!(
        e.finish(),
        "# HELP ircu3_things Things.\\nTwo lines.\n\
         # TYPE ircu3_things gauge\n\
         ircu3_things 3\n\
         ircu3_things{member=\"hub\\\"1\",role=\"hub\"} 1\n\
         # HELP ircu3_seen_total Seen.\n\
         # TYPE ircu3_seen_total counter\n\
         ircu3_seen_total 7\n"
    );
}

#[test]
fn float_values_use_the_text_formats_spelling() {
    let mut e = Exposition::new();
    e.family("x", Kind::Gauge, "x");
    for v in [1.5, f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 0.25e3] {
        e.sample("x", &[], v);
    }
    assert_eq!(
        e.finish().lines().skip(2).collect::<Vec<_>>(),
        ["x 1.5", "x NaN", "x +Inf", "x -Inf", "x 250"]
    );
}

#[test]
fn metric_names_are_checked() {
    assert!(valid_name("ircu3_up"));
    assert!(valid_name("_a:b9"));
    assert!(!valid_name("9a"));
    assert!(!valid_name("a-b"));
    assert!(!valid_name(""));
}

fn member(id: u32, name: &str, role: NetRole, votes: u16) -> NetMember {
    NetMember {
        id: ServerId(id),
        name: name.into(),
        role,
        votes,
        address: None,
        cert_sha256: vec!["ab".repeat(32)],
        key_sha256: Vec::new(),
        client_address: None,
    }
}

fn origin(server: u32, incarnation: u64) -> OriginId {
    OriginId {
        server: ServerId(server),
        incarnation: Incarnation(incarnation),
    }
}

fn user(nick: &str, owner: OriginId) -> User {
    User {
        nick: nick.into(),
        ident: "u".into(),
        host: "h".into(),
        owner,
        generation: Generation(0),
        realname: String::new(),
        account: None,
        away: None,
        channels: BTreeSet::new(),
        invisible: false,
        nick_ts: ircu3_core::hlc::Stamp::ZERO,
        hydra: None,
        ip: "192.0.2.7".into(),
        umodes: Default::default(),
        oper: None,
        silence: Vec::new(),
        resume: None,
        bot: false,
        account_meta: Default::default(),
        connected_ms: 0,
    }
}

fn mesh(id: u32, reachable: bool, links: &[(u32, bool)]) -> MeshServer {
    MeshServer {
        server: ServerId(id),
        name: None,
        incarnation: Some(Incarnation(10)),
        reachable,
        heard_ms_ago: None,
        interval_ms: None,
        branch: None,
        max_rules_version: None,
        state: None,
        links: Some(
            links
                .iter()
                .map(|&(peer, established)| PeerLink {
                    peer: ServerId(peer),
                    established,
                })
                .collect(),
        ),
        hears: None,
        link_reports: None,
        version: None,
    }
}

/// hub1 (this node) in a network of hub1, hub2, leaf3 and gw4, links hub1-hub2, hub1-leaf3, hub2-gw4; hub1-hub2 is
/// up, hub1-leaf3 is reported by hub1 only (leaf3 is unreachable), hub2-gw4 is in its handshake. leaf3 is cut off
/// by a split; users alice on hub1 and bob, carol on hub2.
fn snapshot() -> NodeSnapshot {
    let network = NetworkConfig {
        name: "testnet".into(),
        casemapping: "rfc1459".into(),
        members: vec![Member {
            name: "hub1".into(),
            id: ServerId(1),
            role: Role::Hub,
            address: Some("hub1:7000".into()),
            cert_sha256: vec!["ab".repeat(32)],
            key_sha256: Vec::new(),
            votes: None,
            client_address: None,
        }],
        links: vec![],
    };
    let cfg = NodeConfig::with_defaults("hub1", ServerId(1), network);
    let now = Time {
        wall_ms: 1_000,
        mono_ns: 0,
    };
    let mut s = Node::new(cfg, Incarnation(1_000), now).0.snapshot();
    s.state.network = Some(NetConfig {
        version: 42,
        name: "testnet".into(),
        admin_key: [0; 32],
        members: vec![
            member(1, "hub1", NetRole::Hub, 1),
            member(2, "hub2", NetRole::Hub, 1),
            member(3, "leaf3", NetRole::Leaf, 1),
            member(4, "gw4", NetRole::Gateway, 0),
        ],
        links: vec![
            NetLink {
                a: "hub2".into(),
                b: "hub1".into(),
            },
            NetLink {
                a: "hub1".into(),
                b: "leaf3".into(),
            },
            NetLink {
                a: "hub2".into(),
                b: "gw4".into(),
            },
        ],
        features: Default::default(),
        limits: Default::default(),
        quorum: Default::default(),
        settings: Default::default(),
        nick_jupes: Vec::new(),
        oper_classes: ircu3_core::oper::default_oper_classes(),
        p10: None,
        registration_checks: Vec::new(),
        sline: None,
        services: Vec::new(),
    });
    s.links = vec![LinkInfo {
        link: LinkId(1),
        peer: ServerId(2),
        peer_incarnation: Some(Incarnation(10)),
        established: true,
        protocol: Some(3),
        established_ms: None,
        synced_ms: None,
        peer_synced_ms: None,
    }];
    s.reachable = vec![ServerId(2), ServerId(4)];
    s.majority = true;
    s.state.side = Some([1, 2, 4].map(ServerId).into_iter().collect());
    s.soft_split = vec![SoftSplit {
        server: ServerId(3),
        since_ms: 1,
        netsplit_in_ms: None,
    }];
    s.mesh = vec![
        mesh(1, true, &[(2, true), (3, true)]),
        mesh(2, true, &[(1, true), (4, false)]),
        mesh(3, false, &[(1, true)]),
        mesh(4, true, &[(2, false)]),
    ];
    for (sid, nick, owner) in [
        (1u128, "alice", origin(1, 1_000)),
        (2, "bob", origin(2, 10)),
        (3, "carol", origin(2, 10)),
    ] {
        s.state.users.insert(SessionId(sid), user(nick, owner));
    }
    s.counters.events_applied = 17;
    s.counters.msg_overflow = 2;
    s.counters.protocol_mismatches = 1;
    s
}

fn inputs(snapshot: &NodeSnapshot, profile: Profile) -> Inputs {
    Inputs {
        overview: Overview::of_snapshot(snapshot, false),
        lusers: Lusers {
            local_clients: 5,
            ..Lusers::default()
        },
        upgrades: UpgradeOutcomes {
            succeeded: 1,
            failed: 2,
        },
        upgrade_freeze_ms: Some(120),
        profile,
        started_unix_secs: 1_700_000_000.5,
    }
}

/// Every family has exactly one `# HELP` and one `# TYPE` line, before its samples, and every sample belongs to the
/// family declared last. Returns the samples by line.
fn check_well_formed(text: &str) -> BTreeSet<String> {
    let mut declared: BTreeSet<String> = BTreeSet::new();
    let mut current: Option<String> = None;
    let mut samples = BTreeSet::new();
    let mut lines = text.lines().peekable();
    while let Some(line) = lines.next() {
        if let Some(rest) = line.strip_prefix("# HELP ") {
            let name = rest.split(' ').next().expect("name").to_string();
            assert!(declared.insert(name.clone()), "{name} declared twice");
            let ty = lines.next().expect("TYPE after HELP");
            let kind = ty
                .strip_prefix(&format!("# TYPE {name} "))
                .unwrap_or_else(|| panic!("TYPE of {name}: {ty}"));
            assert!(matches!(kind, "gauge" | "counter"), "{ty}");
            if kind == "counter" {
                assert!(name.ends_with("_total"), "{name}");
            }
            current = Some(name);
            continue;
        }
        assert!(!line.starts_with('#'), "{line}");
        let name = line.split(['{', ' ']).next().expect("name");
        assert_eq!(Some(name), current.as_deref(), "{line}");
        let value = line.rsplit(' ').next().expect("value");
        assert!(value.parse::<f64>().is_ok(), "{line}");
        assert!(samples.insert(line.to_string()), "duplicate sample {line}");
    }
    assert!(text.ends_with('\n'));
    samples
}

#[test]
fn the_exposition_shows_the_node_and_the_mesh_as_it_sees_them() {
    let snap = snapshot();
    let text = render(&inputs(&snap, Profile::Server));
    let samples = check_well_formed(&text);
    for want in [
        "ircu3_up 1",
        "ircu3_process_start_time_seconds 1700000000.5",
        "ircu3_server_info{member=\"hub1\",id=\"1\",program=\"ircd\"} 1",
        "ircu3_ready 0",
        "ircu3_halted 0",
        "ircu3_majority 1",
        "ircu3_network_config_version 42",
        "ircu3_member_info{member=\"hub1\",id=\"1\",role=\"hub\"} 1",
        "ircu3_member_info{member=\"leaf3\",id=\"3\",role=\"leaf\"} 1",
        "ircu3_member_info{member=\"gw4\",id=\"4\",role=\"gateway\"} 1",
        "ircu3_member_votes{member=\"gw4\"} 0",
        "ircu3_member_votes{member=\"hub2\"} 1",
        "ircu3_member_reachable{member=\"hub1\"} 1",
        "ircu3_member_reachable{member=\"hub2\"} 1",
        "ircu3_member_reachable{member=\"leaf3\"} 0",
        "ircu3_member_on_side{member=\"hub2\"} 1",
        "ircu3_member_on_side{member=\"leaf3\"} 0",
        // Links by name, the first name sorting first, whichever way network.toml lists them.
        "ircu3_link_configured{a=\"hub1\",b=\"hub2\"} 1",
        "ircu3_link_configured{a=\"hub1\",b=\"leaf3\"} 1",
        "ircu3_link_configured{a=\"gw4\",b=\"hub2\"} 1",
        "ircu3_link_up{a=\"hub1\",b=\"hub2\"} 1",
        "ircu3_link_up{a=\"hub1\",b=\"leaf3\"} 0",
        "ircu3_link_up{a=\"gw4\",b=\"hub2\"} 0",
        "ircu3_soft_split_servers 1",
        "ircu3_users{member=\"hub1\"} 1",
        "ircu3_users{member=\"hub2\"} 2",
        "ircu3_users{member=\"leaf3\"} 0",
        "ircu3_users_total 3",
        "ircu3_channels_total 0",
        "ircu3_local_clients 5",
        "ircu3_server_links 1",
        "ircu3_events_applied_total 17",
        "ircu3_protocol_mismatches_total 1",
        "ircu3_messages_dropped_total{reason=\"overflow\"} 2",
        "ircu3_messages_dropped_total{reason=\"stale\"} 0",
        "ircu3_events_dropped_total{reason=\"duplicate\"} 0",
        "ircu3_upgrades_total{outcome=\"succeeded\"} 1",
        "ircu3_upgrades_total{outcome=\"failed\"} 2",
        "ircu3_upgrade_freeze_seconds 0.12",
    ] {
        assert!(samples.contains(want), "missing {want:?} in\n{text}");
    }
    let build = format!(
        "ircu3_build_info{{version=\"{}\",build=\"{}\"}} 1",
        ircu3_version::VERSION,
        escape_label(BUILD)
    );
    assert!(samples.contains(&build), "{text}");
    // No P10 families on an ircd.
    assert!(!text.contains("ircu3_p10_"), "{text}");
}

/// No user, channel, address or key pin ever appears.
#[test]
fn no_user_address_or_pin_is_exported() {
    let snap = snapshot();
    let text = render(&inputs(&snap, Profile::Server));
    for secret in ["alice", "bob", "carol", "192.0.2.7", &"ab".repeat(32)] {
        assert!(!text.contains(secret), "{secret} in\n{text}");
    }
    let labels: BTreeSet<&str> = text
        .lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.split_once('{'))
        .flat_map(|(_, rest)| rest.split(',').filter_map(|kv| kv.split_once('=')))
        .map(|(k, _)| k)
        .collect();
    let allowed: BTreeSet<&str> = [
        "version", "build", "member", "id", "program", "role", "a", "b", "reason", "outcome",
    ]
    .into_iter()
    .collect();
    assert!(labels.is_subset(&allowed), "{labels:?}");
}

#[test]
fn a_gateway_adds_its_p10_link() {
    let mut snap = snapshot();
    snap.p10_link = P10LinkGate::Open;
    let text = render(&inputs(&snap, Profile::Gateway));
    let samples = check_well_formed(&text);
    for want in [
        "ircu3_server_info{member=\"hub1\",id=\"1\",program=\"ircu3-gateway\"} 1",
        "ircu3_p10_link_open 1",
        "ircu3_p10_link_up 0",
        "ircu3_p10_servers 0",
        "ircu3_p10_users 0",
    ] {
        assert!(samples.contains(want), "missing {want:?} in\n{text}");
    }
    // The P10 side is this incarnation's own: the link is up.
    snap.state.p10.owner = Some(origin(1, 1_000));
    let text = render(&inputs(&snap, Profile::Gateway));
    assert!(text.contains("\nircu3_p10_link_up 1\n"), "{text}");
    // An older incarnation's P10 side is not a link of this process.
    snap.state.p10.owner = Some(origin(1, 999));
    let text = render(&inputs(&snap, Profile::Gateway));
    assert!(text.contains("\nircu3_p10_link_up 0\n"), "{text}");
}

/// Before any signed config: no members, no links, no version; the rest is there.
#[test]
fn without_a_network_config_the_member_families_are_empty() {
    let mut snap = snapshot();
    snap.state.network = None;
    snap.mesh = Vec::new();
    let text = render(&inputs(&snap, Profile::Server));
    let samples = check_well_formed(&text);
    assert!(!text.contains("ircu3_network_config_version "), "{text}");
    assert!(!samples.iter().any(|s| s.starts_with("ircu3_member_")));
    assert!(!samples.iter().any(|s| s.starts_with("ircu3_link_")));
    assert!(text.contains("# TYPE ircu3_member_info gauge"));
    assert!(samples.contains("ircu3_users_total 3"));
}

/// A link only the mesh reports (not in the config) is exported as up or down, but not as configured.
#[test]
fn a_reported_link_outside_the_config_is_up_but_not_configured() {
    let mut snap = snapshot();
    snap.mesh[1] = mesh(2, true, &[(1, true), (4, false), (3, true)]);
    snap.mesh[2] = mesh(3, true, &[(1, true), (2, true)]);
    let text = render(&inputs(&snap, Profile::Server));
    let samples = check_well_formed(&text);
    assert!(samples.contains("ircu3_link_up{a=\"hub2\",b=\"leaf3\"} 1"));
    assert!(samples.contains("ircu3_link_up{a=\"hub1\",b=\"leaf3\"} 1"));
    assert!(!text.contains("ircu3_link_configured{a=\"hub2\",b=\"leaf3\"}"));
    let configured = samples
        .iter()
        .filter(|s| s.starts_with("ircu3_link_configured"))
        .count();
    assert_eq!(configured, 3);
}

/// A scrape reads the overview the node builds in place; it renders as the overview of the node's snapshot does.
#[test]
fn the_live_overview_renders_as_the_snapshot_does() {
    let network = NetworkConfig {
        name: "testnet".into(),
        casemapping: "rfc1459".into(),
        members: vec![Member {
            name: "hub1".into(),
            id: ServerId(1),
            role: Role::Hub,
            address: Some("hub1:7000".into()),
            cert_sha256: vec!["ab".repeat(32)],
            key_sha256: Vec::new(),
            votes: None,
            client_address: None,
        }],
        links: vec![],
    };
    let cfg = NodeConfig::with_defaults("hub1", ServerId(1), network);
    let now = Time {
        wall_ms: 1_000,
        mono_ns: 0,
    };
    let node = Node::new(cfg, Incarnation(1_000), now).0;
    for profile in [Profile::Server, Profile::Gateway] {
        let live = Inputs {
            overview: node.overview(false),
            ..inputs(&node.snapshot(), profile)
        };
        assert_eq!(render(&live), render(&inputs(&node.snapshot(), profile)));
    }
}
