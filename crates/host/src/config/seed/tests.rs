use ircu3_core::netconfig::{ChainEntry, SignedNetConfig, linear_chain, public_key};
use ircu3_node::config::{LinkSpec, Member, Peer, Role};

use super::*;
use crate::bootstrap::SeedMember;
use crate::config::load;

const ADMIN: [u8; 32] = [7; 32];

fn key_hex() -> String {
    hex::encode(public_key(&ADMIN))
}

/// leaf1's node.toml without `network_config`, with `extra` appended.
fn node_toml(extra: &str) -> String {
    format!(
        r#"
server_name = "leaf1"
server_id = 101
mesh_listen = "0.0.0.0:7000"
cert = "/etc/ircu3/certs/leaf1.crt"
key = "/etc/ircu3/certs/leaf1.key"
network_admin_key = "{}"
{extra}
"#,
        key_hex()
    )
}

const SEEDS: &str = r#"
[[seed]]
address = "hub1.example.net:7000"

[[seed]]
address = "10.0.0.2:7000"
name = "hub2"

[[seed]]
address = "hub3.example.net:7000"
"#;

/// A fresh directory for one test's files.
fn dir(test: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ircd-seed-{}-{test}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("mkdir");
    d
}

fn member(name: &str, id: u32, role: Role) -> Member {
    Member {
        name: name.into(),
        id: ServerId(id),
        role,
        address: None,
        cert_sha256: vec![format!("{id:064x}")],
        key_sha256: Vec::new(),
        votes: None,
        client_address: None,
    }
}

/// hub1..hub3 and leaf1 (linked to hub1 and hub2), signed as v1.
fn chain() -> Vec<ChainEntry> {
    let net = NetworkConfig {
        name: "testnet".into(),
        casemapping: "rfc1459".into(),
        members: vec![
            member("hub1", 1, Role::Hub),
            member("hub2", 2, Role::Hub),
            member("hub3", 3, Role::Hub),
            member("leaf1", 101, Role::Leaf),
        ],
        links: vec![
            LinkSpec {
                a: "hub1".into(),
                b: "leaf1".into(),
            },
            LinkSpec {
                a: "hub2".into(),
                b: "leaf1".into(),
            },
        ],
    };
    let config = net.to_net_config(1, public_key(&ADMIN));
    linear_chain(vec![SignedNetConfig {
        signature: config.sign(&ADMIN),
        config,
        votes: 1,
    }])
}

fn cache() -> Cache {
    Cache {
        chain: chain(),
        seeds: vec![SeedMember {
            address: "hub1.example.net:7000".into(),
            name: "hub1".into(),
        }],
    }
}

#[test]
fn a_node_with_network_config_needs_no_bootstrap() {
    let d = dir("file-mode");
    let path = d.join("node.toml");
    std::fs::write(
        &path,
        node_toml("network_config = \"/etc/ircu3/network.toml\""),
    )
    .expect("write");
    assert_eq!(seed_plan(&path, Profile::Server).expect("plan"), None);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn seeds_without_a_cache_plan_a_bootstrap() {
    let d = dir("plan");
    let path = d.join("node.toml");
    std::fs::write(&path, node_toml(SEEDS)).expect("write");
    let plan = seed_plan(&path, Profile::Server)
        .expect("plan")
        .expect("bootstrap needed");
    assert_eq!(plan.server_name, "leaf1");
    assert_eq!(plan.server_id, ServerId(101));
    assert_eq!(plan.admin_key, public_key(&ADMIN));
    assert_eq!(plan.cache, d.join(DEFAULT_CACHE));
    assert_eq!(plan.cert, PathBuf::from("/etc/ircu3/certs/leaf1.crt"));
    assert_eq!(
        plan.seeds,
        vec![
            Seed {
                address: "hub1.example.net:7000".into(),
                name: None
            },
            Seed {
                address: "10.0.0.2:7000".into(),
                name: Some("hub2".into())
            },
            Seed {
                address: "hub3.example.net:7000".into(),
                name: None
            },
        ]
    );
    // A relative network_cache is next to node.toml; an absolute one is kept.
    std::fs::write(
        &path,
        node_toml(&format!("network_cache = \"state/net.json\"\n{SEEDS}")),
    )
    .expect("write");
    let plan = seed_plan(&path, Profile::Server)
        .expect("plan")
        .expect("bootstrap needed");
    assert_eq!(plan.cache, d.join("state/net.json"));
    // Once the cache exists, the node starts from it.
    cache().write(&d.join("state-net.json")).expect("write");
    std::fs::write(
        &path,
        node_toml(&format!(
            "network_cache = \"{}\"\n{SEEDS}",
            d.join("state-net.json").display()
        )),
    )
    .expect("write");
    assert_eq!(seed_plan(&path, Profile::Server).expect("plan"), None);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_seed_node_needs_the_admin_key_and_a_seed() {
    let d = dir("required");
    let path = d.join("node.toml");
    let no_key: String = node_toml(SEEDS)
        .lines()
        .filter(|l| !l.starts_with("network_admin_key"))
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(&path, &no_key).expect("write");
    let e = seed_plan(&path, Profile::Server)
        .expect_err("no key")
        .to_string();
    assert!(e.contains("network_admin_key"), "{e}");
    let e = load(&path, Profile::Server)
        .expect_err("no key")
        .to_string();
    assert!(e.contains("network_admin_key"), "{e}");

    std::fs::write(&path, node_toml("")).expect("write");
    let e = seed_plan(&path, Profile::Server)
        .expect_err("no seed")
        .to_string();
    assert!(e.contains("[[seed]]"), "{e}");

    std::fs::write(&path, node_toml("[[seed]]\naddress = \"hub1\"\n")).expect("write");
    let e = seed_plan(&path, Profile::Server)
        .expect_err("bad address")
        .to_string();
    assert!(e.contains("seed.address"), "{e}");
    let twice = "[[seed]]\naddress = \"hub1:7000\"\n[[seed]]\naddress = \"hub1:7000\"\n";
    std::fs::write(&path, node_toml(twice)).expect("write");
    let e = seed_plan(&path, Profile::Server)
        .expect_err("twice")
        .to_string();
    assert!(e.contains("listed twice"), "{e}");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn seed_keys_are_refused_next_to_network_config() {
    let d = dir("refused");
    std::fs::write(d.join("network.toml"), "").expect("write");
    let path = d.join("node.toml");
    for extra in [SEEDS, "network_cache = \"x.json\""] {
        std::fs::write(
            &path,
            node_toml(&format!("network_config = \"network.toml\"\n{extra}")),
        )
        .expect("write");
        let e = load(&path, Profile::Server)
            .expect_err("refused")
            .to_string();
        assert!(e.contains("only for a node without network_config"), "{e}");
    }
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn the_cache_is_the_network_and_verified_seeds_are_dialled() {
    let d = dir("load");
    let path = d.join("node.toml");
    let extra = format!("{SEEDS}\n[[peer]]\nname = \"hub2\"\naddress = \"hub2.lan:7000\"\n");
    std::fs::write(&path, node_toml(&extra)).expect("write");
    let e = load(&path, Profile::Server)
        .expect_err("no cache yet")
        .to_string();
    assert!(e.contains("no network config yet"), "{e}");

    cache().write(&d.join(DEFAULT_CACHE)).expect("write");
    let c = load(&path, Profile::Server).expect("loads");
    let head = chain()[0].signed_config().expect("signed").clone();
    assert_eq!(c.node.network, NetworkConfig::from(&head));
    assert_eq!(c.node.admin_key, Some(public_key(&ADMIN)));
    assert_eq!(
        c.seed_mode,
        Some(SeedMode {
            cache: d.join(DEFAULT_CACHE),
            admin_key: public_key(&ADMIN),
        })
    );
    // [[peer]] first; hub1 matched through the cache; hub2's seed yields to its [[peer]]; hub3 was never verified.
    assert_eq!(
        c.peers,
        vec![
            Peer {
                name: "hub2".into(),
                address: Some("hub2.lan:7000".into())
            },
            Peer {
                name: "hub1".into(),
                address: Some("hub1.example.net:7000".into())
            },
        ]
    );
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_cache_that_does_not_verify_is_refused() {
    let d = dir("bad-cache");
    let path = d.join("node.toml");
    std::fs::write(&path, node_toml(SEEDS)).expect("write");
    // Signed by another admin key.
    let mut c = cache();
    let other = [9u8; 32];
    if let ChainEntry::Signed { signed, .. } = &mut c.chain[0] {
        signed.config.admin_key = public_key(&other);
        signed.signature = signed.config.sign(&other);
    }
    c.write(&d.join(DEFAULT_CACHE)).expect("write");
    let e = load(&path, Profile::Server)
        .expect_err("foreign")
        .to_string();
    assert!(e.contains("not the pinned network_admin_key"), "{e}");
    assert!(e.contains("delete it"), "{e}");
    // A config that does not list this server.
    std::fs::write(&path, node_toml(SEEDS).replace("leaf1", "leaf2")).expect("write");
    cache().write(&d.join(DEFAULT_CACHE)).expect("write");
    let e = load(&path, Profile::Server)
        .expect_err("not a member")
        .to_string();
    assert!(e.contains("not a member"), "{e}");
    std::fs::write(d.join(DEFAULT_CACHE), "garbage").expect("write");
    std::fs::write(&path, node_toml(SEEDS)).expect("write");
    let e = load(&path, Profile::Server)
        .expect_err("corrupt")
        .to_string();
    assert!(e.contains("cannot read"), "{e}");
    let _ = std::fs::remove_dir_all(&d);
}
