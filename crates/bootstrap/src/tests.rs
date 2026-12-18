//! The parts shared beyond the ircd's own use (crates/host/src/bootstrap/tests.rs covers fetching, verifying and
//! choosing): seed keys, the cache path and file mode, the role check and keeping the cache.

use ircu3_core::netconfig::{SignedNetConfig, linear_chain, public_key};
use ircu3_core::service::{Scope, ServiceGrant};
use ircu3_node::config::{LinkSpec, Member, NetworkConfig, Role};

use super::*;

const ADMIN: [u8; 32] = [7; 32];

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

/// hub1 and the service member x, with x's role `x_role`.
fn network(x_role: Role, extra: bool) -> NetworkConfig {
    let mut members = vec![member("hub1", 1, Role::Hub), member("x", 900, x_role)];
    let mut links = vec![LinkSpec {
        a: "x".into(),
        b: "hub1".into(),
    }];
    if extra {
        members.insert(1, member("hub2", 2, Role::Hub));
        links.push(LinkSpec {
            a: "hub2".into(),
            b: "hub1".into(),
        });
    }
    NetworkConfig {
        name: "testnet".into(),
        casemapping: "rfc1459".into(),
        members,
        links,
    }
}

/// `net` as config `version`, with a grant for x when it is a service member.
fn signed(net: &NetworkConfig, version: u64) -> SignedNetConfig {
    let mut config = net.to_net_config(version, public_key(&ADMIN));
    if config.members.iter().any(|m| m.role == NetRole::Service) {
        config.services = vec![ServiceGrant::new("x", &[Scope::Pseudo])];
    }
    SignedNetConfig {
        signature: config.sign(&ADMIN),
        config,
        votes: 1,
    }
}

fn x<'a>() -> Joiner<'a> {
    Joiner {
        name: "x",
        id: ServerId(900),
        cert_sha256: None,
    }
}

fn scratch(test: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ircu3-bootstrap-{test}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    dir
}

#[test]
fn seed_keys_are_checked() {
    let seed = |address: &str, name: Option<&str>| Seed {
        address: address.into(),
        name: name.map(Into::into),
    };
    assert_eq!(
        check_seeds(&[seed("hub1:7000", None), seed("10.0.0.2:7000", Some("hub2"))]),
        Ok(())
    );
    let e = check_seeds(&[seed("hub1", None)]).expect_err("no port");
    assert_eq!(e.field, "seed.address");
    assert!(e.reason.contains("not host:port"), "{e:?}");
    let e = check_seeds(&[seed("hub1:7000", Some(""))]).expect_err("empty name");
    assert_eq!(
        (e.field, e.reason.as_str()),
        ("seed.name", "must not be empty")
    );
    let e = check_seeds(&[seed("hub1:7000", None), seed("hub1:7000", Some("hub1"))])
        .expect_err("twice");
    assert!(e.reason.contains("listed twice"), "{e:?}");
}

#[test]
fn the_cache_path_is_relative_to_the_config_file() {
    let config = Path::new("/etc/x/service.toml");
    assert_eq!(
        cache_path(config, None),
        PathBuf::from("/etc/x/network-cache.json")
    );
    assert_eq!(
        cache_path(config, Some(Path::new("state/cache.json"))),
        PathBuf::from("/etc/x/state/cache.json")
    );
    assert_eq!(
        cache_path(config, Some(Path::new("/var/lib/x/cache.json"))),
        PathBuf::from("/var/lib/x/cache.json")
    );
}

#[cfg(unix)]
#[test]
fn the_cache_file_is_owner_only_and_replaced_atomically() {
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch("mode");
    let path = dir.join("network-cache.json");
    // A temporary file left behind with a loose mode does not loosen the cache.
    let tmp = dir.join("network-cache.json.tmp");
    std::fs::write(&tmp, "stale").expect("write");
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    let cache = Cache {
        chain: linear_chain(vec![signed(&network(Role::Service, false), 1)]),
        seeds: Vec::new(),
    };
    cache.write(&path).expect("write");
    let mode = std::fs::metadata(&path).expect("stat").permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    assert!(
        !tmp.exists(),
        "the temporary file is renamed over the cache"
    );
    assert_eq!(Cache::read(&path).expect("read"), Some(cache));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_role_must_match() {
    let chain = linear_chain(vec![signed(&network(Role::Service, false), 1)]);
    let head = verify_chain_for(&chain, &admin(), &x()).expect("verifies");
    assert_eq!(check_role(&head, &x(), NetRole::Service), Ok(()));
    let chain = linear_chain(vec![signed(&network(Role::Leaf, false), 1)]);
    let head = verify_chain_for(&chain, &admin(), &x()).expect("verifies");
    let e = check_role(&head, &x(), NetRole::Service).expect_err("a leaf");
    assert_eq!(
        e.to_string(),
        "network config v1 lists x with role leaf, not service"
    );
    let stranger = Joiner {
        name: "y",
        id: ServerId(901),
        cert_sha256: None,
    };
    assert!(matches!(
        check_role(&head, &stranger, NetRole::Service),
        Err(Refusal::NotMember { id: 901, .. })
    ));
}

fn admin() -> [u8; 32] {
    public_key(&ADMIN)
}

#[test]
fn keep_cache_with_follows_newer_chains_only() {
    let dir = scratch("keep");
    let mode = SeedMode {
        cache: dir.join("network-cache.json"),
        admin_key: admin(),
    };
    let v1 = signed(&network(Role::Service, false), 1);
    let v2 = signed(&network(Role::Service, true), 2);
    let old = linear_chain(vec![v1.clone()]);
    let new = linear_chain(vec![v1, v2]);
    Cache {
        chain: old.clone(),
        seeds: vec![SeedMember {
            address: "hub1:7000".into(),
            name: "hub1".into(),
        }],
    }
    .write(&mode.cache)
    .expect("write");

    // Nothing new: the file stays.
    assert!(!keep_cache_with(&old, &mode, "x", ServerId(900)));
    assert!(!keep_cache_with(&[], &mode, "x", ServerId(900)));
    // A chain that does not list this member (another id) is not taken.
    assert!(!keep_cache_with(&new, &mode, "x", ServerId(901)));
    // The newer chain is, and the seeds are kept.
    assert!(keep_cache_with(&new, &mode, "x", ServerId(900)));
    let cached = Cache::read(&mode.cache).expect("read").expect("cache");
    assert_eq!(cached.chain, new);
    assert_eq!(cached.seed_name("hub1:7000"), Some("hub1"));
    // An older chain does not take the cache back.
    assert!(!keep_cache_with(&old, &mode, "x", ServerId(900)));
    assert_eq!(
        Cache::read(&mode.cache)
            .expect("read")
            .expect("cache")
            .chain,
        new
    );
    let _ = std::fs::remove_dir_all(&dir);
}
