use std::collections::BTreeSet;

use ircu3_core::netconfig::{MergeParent, SignedNetConfig, linear_chain, merge_chains, public_key};
use ircu3_node::config::{LinkSpec, Member, NetworkConfig, Role};
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;

use super::*;
use crate::runtime::Transport;
use crate::tls::TlsTransport;

mod join;

const ADMIN: [u8; 32] = [7; 32];
const OTHER_ADMIN: [u8; 32] = [9; 32];
const HUB1_SHA: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const LEAF_SHA: &str = "2222222222222222222222222222222222222222222222222222222222222222";
/// A public key hash no test pins.
const NO_KEY: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

/// The hashes of a certificate whose SHA-256 is `cert` and whose key no member pins.
fn h(cert: &str) -> CertHashes<'_> {
    CertHashes {
        cert_sha256: cert,
        key_sha256: NO_KEY,
    }
}

fn member(name: &str, id: u32, role: Role, sha: &str) -> Member {
    Member {
        name: name.into(),
        id: ServerId(id),
        role,
        address: None,
        cert_sha256: vec![sha.into()],
        key_sha256: Vec::new(),
        votes: None,
        client_address: None,
    }
}

fn link(a: &str, b: &str) -> LinkSpec {
    LinkSpec {
        a: a.into(),
        b: b.into(),
    }
}

/// hub1 and, with `leaf`, leaf1 linked to it.
fn network(leaf: bool) -> NetworkConfig {
    let mut members = vec![member("hub1", 1, Role::Hub, HUB1_SHA)];
    let mut links = vec![];
    if leaf {
        members.push(member("leaf1", 101, Role::Leaf, LEAF_SHA));
        links.push(link("hub1", "leaf1"));
    }
    NetworkConfig {
        name: "testnet".into(),
        casemapping: "rfc1459".into(),
        members,
        links,
    }
}

/// `net` as config `version` under `secret`'s key, signed with `signer`.
fn signed_by(
    net: &NetworkConfig,
    version: u64,
    secret: &[u8; 32],
    signer: &[u8; 32],
) -> SignedNetConfig {
    let config = net.to_net_config(version, public_key(secret));
    SignedNetConfig {
        signature: config.sign(signer),
        config,
        votes: 1,
    }
}

fn signed(net: &NetworkConfig, version: u64) -> SignedNetConfig {
    signed_by(net, version, &ADMIN, &ADMIN)
}

/// v1 without leaf1, v2 adding it.
fn chain() -> Vec<ChainEntry> {
    linear_chain(vec![signed(&network(false), 1), signed(&network(true), 2)])
}

fn leaf<'a>() -> Joiner<'a> {
    Joiner {
        name: "leaf1",
        id: ServerId(101),
        cert_sha256: Some(h(LEAF_SHA)),
    }
}

fn admin() -> [u8; 32] {
    public_key(&ADMIN)
}

#[test]
fn a_chain_that_lists_the_joiner_verifies() {
    let head = verify_chain_for(&chain(), &admin(), &leaf()).expect("verifies");
    assert_eq!(head.version, 2);
    // The certificate check is case-insensitive, and skipped without one.
    let upper = LEAF_SHA.to_uppercase();
    let me = Joiner {
        cert_sha256: Some(h(&upper)),
        ..leaf()
    };
    assert!(verify_chain_for(&chain(), &admin(), &me).is_ok());
    let me = Joiner {
        cert_sha256: None,
        ..leaf()
    };
    assert!(verify_chain_for(&chain(), &admin(), &me).is_ok());
}

/// Members pinned by their public keys (`key_sha256`) only, or by both kinds: the joiner and a seed are recognised by
/// any pin of either kind.
#[test]
fn key_pins_identify_the_joiner_and_the_seed() {
    let (leaf_key, hub_key) = ("4".repeat(64), "5".repeat(64));
    let mut net = network(true);
    net.members[0].key_sha256 = vec![hub_key.clone()];
    net.members[1].cert_sha256.clear();
    net.members[1].key_sha256 = vec![leaf_key.clone()];
    let chain = linear_chain(vec![signed(&net, 1)]);
    fn by_key<'a>(cert: &'a str, key: &'a str) -> Joiner<'a> {
        Joiner {
            cert_sha256: Some(CertHashes {
                cert_sha256: cert,
                key_sha256: key,
            }),
            ..leaf()
        }
    }
    // The joiner's certificate changed (a renewal) but its key did not.
    let renewed = "6".repeat(64);
    assert!(verify_chain_for(&chain, &admin(), &by_key(&renewed, &leaf_key)).is_ok());
    assert!(matches!(
        verify_chain_for(&chain, &admin(), &by_key(LEAF_SHA, NO_KEY)),
        Err(Refusal::WrongCert { .. })
    ));
    // hub1 has both kinds: either identifies it.
    let config = net.to_net_config(1, admin());
    for seed in [
        h(HUB1_SHA),
        CertHashes {
            cert_sha256: &renewed,
            key_sha256: &hub_key,
        },
    ] {
        assert_eq!(
            identify_seed(&config, "leaf1", seed, None).as_deref(),
            Ok("hub1")
        );
    }
    assert!(matches!(
        identify_seed(&config, "leaf1", h(&renewed), None),
        Err(Refusal::SeedNotPinned { .. })
    ));
}

#[test]
fn a_chain_under_another_admin_key_is_refused() {
    let e = verify_chain_for(&chain(), &public_key(&OTHER_ADMIN), &leaf()).expect_err("refused");
    assert_eq!(
        e,
        Refusal::WrongRoot {
            index: 0,
            found: hex::encode(admin())
        }
    );
    // A chain wholly signed by another key, the joiner pinning ours.
    let foreign = linear_chain(vec![signed_by(
        &network(true),
        1,
        &OTHER_ADMIN,
        &OTHER_ADMIN,
    )]);
    assert!(matches!(
        verify_chain_for(&foreign, &admin(), &leaf()),
        Err(Refusal::WrongRoot { index: 0, .. })
    ));
}

#[test]
fn a_forged_entry_is_refused() {
    // v2 carries our key but is signed by another one.
    let forged = linear_chain(vec![
        signed(&network(false), 1),
        signed_by(&network(true), 2, &ADMIN, &OTHER_ADMIN),
    ]);
    let e = verify_chain_for(&forged, &admin(), &leaf()).expect_err("refused");
    assert!(
        matches!(
            e,
            Refusal::Chain(ChainError {
                index: 1,
                rejection: netconfig::Rejection::BadSignature
            })
        ),
        "{e}"
    );
    // A config altered after signing: the member list was edited.
    let mut tampered = signed(&network(false), 1);
    tampered.config = network(true).to_net_config(1, admin());
    let e =
        verify_chain_for(&linear_chain(vec![tampered]), &admin(), &leaf()).expect_err("refused");
    assert!(matches!(e, Refusal::Chain(_)), "{e}");
}

#[test]
fn an_unsigned_chain_is_refused() {
    let mut unsigned = signed(&network(true), 1);
    unsigned.signature = Vec::new();
    let e =
        verify_chain_for(&linear_chain(vec![unsigned]), &admin(), &leaf()).expect_err("refused");
    assert!(matches!(e, Refusal::Chain(_)), "{e}");
    assert_eq!(
        verify_chain_for(&[], &admin(), &leaf()),
        Err(Refusal::Empty)
    );
}

#[test]
fn a_foreign_root_merged_in_is_refused() {
    // Our v1 and an unrelated v1 under another key, reconciled by a hand-built merge entry: the first root is ours,
    // the second not.
    let ours = linear_chain(vec![signed(&network(true), 1)]);
    let theirs = linear_chain(vec![signed_by(
        &network(true),
        1,
        &OTHER_ADMIN,
        &OTHER_ADMIN,
    )]);
    let mut parents = vec![
        MergeParent {
            tip: ours[0].id(),
            side: BTreeSet::from([ServerId(1)]),
        },
        MergeParent {
            tip: theirs[0].id(),
            side: BTreeSet::from([ServerId(101)]),
        },
    ];
    parents.sort_by_key(|p| p.tip);
    let mut merged = vec![
        ours[0].clone(),
        theirs[0].clone(),
        ChainEntry::Merged {
            parents,
            version: 2,
        },
    ];
    merged.sort_by_key(|e| (e.version(), e.id()));
    assert!(
        netconfig::verify_chain(&merged, ircu3_core::rules::INITIAL_RULES).is_err(),
        "a merge of unrelated roots does not verify"
    );
    assert!(matches!(
        verify_chain_for(&merged, &admin(), &leaf()),
        Err(Refusal::WrongRoot { .. })
    ));
    // `merge_chains` rooted at the pinned key drops the foreign chain: what is left is ours, and it verifies.
    let (reconciled, head) = merge_chains(
        &[
            (&ours, BTreeSet::from([ServerId(1)])),
            (&theirs, BTreeSet::from([ServerId(101)])),
        ],
        Some(admin()),
        ircu3_core::rules::INITIAL_RULES,
    );
    assert_eq!(reconciled, ours);
    assert_eq!(head.as_ref(), ours[0].signed_config());
    assert!(verify_chain_for(&reconciled, &admin(), &leaf()).is_ok());
}

#[test]
fn a_joiner_that_is_not_a_member_is_refused() {
    let only_v1 = linear_chain(vec![signed(&network(false), 1)]);
    assert_eq!(
        verify_chain_for(&only_v1, &admin(), &leaf()),
        Err(Refusal::NotMember {
            name: "leaf1".into(),
            id: 101,
            version: 1
        })
    );
    let me = Joiner {
        id: ServerId(102),
        ..leaf()
    };
    assert!(matches!(
        verify_chain_for(&chain(), &admin(), &me),
        Err(Refusal::WrongId { listed: 101, .. })
    ));
    // Listed, but pinned to another certificate than the one this server holds.
    let me = Joiner {
        cert_sha256: Some(h(HUB1_SHA)),
        ..leaf()
    };
    assert!(matches!(
        verify_chain_for(&chain(), &admin(), &me),
        Err(Refusal::WrongCert { .. })
    ));
}

#[test]
fn a_seed_must_be_pinned_by_the_verified_config() {
    let head = verify_chain_for(&chain(), &admin(), &leaf()).expect("verifies");
    assert_eq!(
        identify_seed(&head, "leaf1", h(HUB1_SHA), None).as_deref(),
        Ok("hub1")
    );
    assert_eq!(
        identify_seed(&head, "leaf1", h(&HUB1_SHA.to_uppercase()), Some("hub1")).as_deref(),
        Ok("hub1")
    );
    let stranger = "33".repeat(32);
    assert_eq!(
        identify_seed(&head, "leaf1", h(&stranger), None),
        Err(Refusal::SeedNotPinned {
            found: stranger.clone(),
            version: 2
        })
    );
    assert!(matches!(
        identify_seed(&head, "leaf1", h(HUB1_SHA), Some("hub2")),
        Err(Refusal::SeedNameMismatch { .. })
    ));
    assert_eq!(
        identify_seed(&head, "leaf1", h(LEAF_SHA), None),
        Err(Refusal::SeedIsSelf)
    );
}

#[test]
fn the_cache_follows_newer_verified_chains_only() {
    let v2 = chain();
    let cached = Cache {
        chain: v2[..1].to_vec(),
        seeds: vec![SeedMember {
            address: "hub1:7000".into(),
            name: "hub1".into(),
        }],
    };
    let me = Joiner {
        cert_sha256: None,
        ..leaf()
    };
    let only_v1 = linear_chain(vec![signed(&network(false), 1)]);
    // v1 does not list leaf1: never written.
    assert_eq!(refreshed(&cached, &only_v1, &admin(), &me), None);
    let cached = Cache {
        chain: v2.clone(),
        ..cached
    };
    assert_eq!(refreshed(&cached, &v2, &admin(), &me), None, "unchanged");
    assert_eq!(refreshed(&cached, &[], &admin(), &me), None, "nothing yet");
    let mut net3 = network(true);
    net3.members[1].address = Some("leaf1:7000".into());
    let mut v3 = v2.clone();
    v3.extend(
        linear_chain(vec![signed(&net3, 3)])
            .into_iter()
            .map(|e| match e {
                ChainEntry::Signed { signed, quorum, .. } => ChainEntry::Signed {
                    parent: netconfig::chain_head_id(&v2),
                    signed,
                    quorum,
                },
                merged => merged,
            }),
    );
    let next = refreshed(&cached, &v3, &admin(), &me).expect("newer");
    assert_eq!(next.chain, v3);
    assert_eq!(next.seeds, cached.seeds, "the seeds are kept");
    // Going back to an older chain is not written.
    let newer = Cache {
        chain: v3,
        ..cached.clone()
    };
    assert_eq!(refreshed(&newer, &v2, &admin(), &me), None);
    // Nor a chain under another key.
    let foreign = linear_chain(vec![signed_by(&net3, 1, &OTHER_ADMIN, &OTHER_ADMIN)]);
    assert_eq!(refreshed(&cached, &foreign, &admin(), &me), None);
}

// ---- Rollback: every seed is asked, the newest verified head wins ----

const HUB2_SHA: &str = "4444444444444444444444444444444444444444444444444444444444444444";

/// The members `names` of hub1, hub2 and leaf1 (leaf1 linked to each hub listed).
fn net_of(names: &[&str]) -> NetworkConfig {
    let mut members = Vec::new();
    let mut links = Vec::new();
    for name in names {
        match *name {
            "hub1" => members.push(member("hub1", 1, Role::Hub, HUB1_SHA)),
            "hub2" => members.push(member("hub2", 2, Role::Hub, HUB2_SHA)),
            _ => members.push(member("leaf1", 101, Role::Leaf, LEAF_SHA)),
        }
    }
    let hubs: Vec<&str> = names
        .iter()
        .copied()
        .filter(|n| n.starts_with("hub"))
        .collect();
    if names.contains(&"leaf1") {
        for hub in &hubs {
            links.push(link(hub, "leaf1"));
        }
    }
    if hubs.len() == 2 {
        links.push(link("hub1", "hub2"));
    }
    NetworkConfig {
        name: "testnet".into(),
        casemapping: "rfc1459".into(),
        members,
        links,
    }
}

/// The chain of configs v1..=n, config `i` holding `versions[i - 1]`'s members.
fn chain_of(versions: &[&[&str]]) -> Vec<ChainEntry> {
    let mut links: Vec<SignedNetConfig> = Vec::new();
    for (names, v) in versions.iter().zip(1..) {
        let mut next = signed(&net_of(names), v);
        // Every vote of the config it replaces.
        if let Some(prev) = links.last() {
            next.votes = u16::try_from(prev.config.total_votes()).expect("small");
        }
        links.push(next);
    }
    linear_chain(links)
}

fn answer<'a>(address: &'a str, chain: Vec<ChainEntry>, cert: &str) -> Answer<'a> {
    Answer {
        address,
        name: None,
        fetched: Ok(Fetched {
            chain,
            cert_sha256: cert.to_string(),
            key_sha256: NO_KEY.to_string(),
        }),
    }
}

#[test]
fn the_newest_verified_head_of_any_seed_wins() {
    let v2 = chain_of(&[&["hub1", "hub2"], &["hub1", "hub2", "leaf1"]]);
    let v3 = chain_of(&[
        &["hub1", "hub2"],
        &["hub1", "hub2", "leaf1"],
        &["hub1", "hub2", "leaf1"],
    ]);
    // The stale seed answers first: the newer head of the second still wins.
    let cache = choose(
        &leaf(),
        &admin(),
        vec![
            answer("hub1:7000", v2.clone(), HUB1_SHA),
            answer("hub2:7000", v3.clone(), HUB2_SHA),
        ],
    )
    .expect("verified");
    assert_eq!(cache.chain, v3);
    assert_eq!(
        cache.seeds,
        [
            SeedMember {
                address: "hub1:7000".into(),
                name: "hub1".into()
            },
            SeedMember {
                address: "hub2:7000".into(),
                name: "hub2".into()
            }
        ]
    );
    // A seed that failed or sent nothing usable is reported; the others still give the config.
    let cache = choose(
        &leaf(),
        &admin(),
        vec![
            Answer {
                address: "hub1:7000",
                name: None,
                fetched: Err("connection refused".into()),
            },
            answer("hub2:7000", v2.clone(), HUB2_SHA),
        ],
    )
    .expect("verified");
    assert_eq!(cache.chain, v2);
}

/// A seed removed by a newer config another seed served is abandoned with its (older) head, even if that head
/// lists the joiner and the seed answered first.
#[test]
fn a_seed_removed_by_a_newer_config_is_abandoned() {
    let old = chain_of(&[&["hub1", "hub2"], &["hub1", "hub2", "leaf1"]]);
    let new = chain_of(&[
        &["hub1", "hub2"],
        &["hub1", "hub2", "leaf1"],
        &["hub2", "leaf1"],
    ]);
    let cache = choose(
        &leaf(),
        &admin(),
        vec![
            answer("hub1:7000", old, HUB1_SHA),
            answer("hub2:7000", new.clone(), HUB2_SHA),
        ],
    )
    .expect("verified");
    assert_eq!(cache.chain, new);
    assert_eq!(
        cache.seeds,
        [SeedMember {
            address: "hub2:7000".into(),
            name: "hub2".into()
        }]
    );
}

/// When the newest verified head does not list the joiner (it was removed), an older head that still does is not
/// taken: the bootstrap fails and retries.
#[test]
fn an_older_head_is_not_taken_when_the_newest_removed_the_joiner() {
    let old = chain_of(&[&["hub1", "hub2"], &["hub1", "hub2", "leaf1"]]);
    let new = chain_of(&[
        &["hub1", "hub2"],
        &["hub1", "hub2", "leaf1"],
        &["hub1", "hub2"],
    ]);
    let failures = choose(
        &leaf(),
        &admin(),
        vec![
            answer("hub1:7000", old, HUB1_SHA),
            answer("hub2:7000", new, HUB2_SHA),
        ],
    )
    .expect_err("refused");
    assert!(
        failures.iter().any(|f| f.contains("not a member")),
        "{failures:?}"
    );
}

#[test]
fn the_cache_round_trips_through_its_file() {
    let dir = std::env::temp_dir().join(format!("ircu3-bootstrap-cache-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let path = dir.join("network-cache.json");
    let _ = std::fs::remove_file(&path);
    assert!(Cache::read(&path).expect("read").is_none());
    let cache = Cache {
        chain: chain(),
        seeds: vec![SeedMember {
            address: "hub1:7000".into(),
            name: "hub1".into(),
        }],
    };
    cache.write(&path).expect("write");
    let back = Cache::read(&path).expect("read").expect("present");
    assert_eq!(back, cache);
    assert_eq!(back.seed_name("hub1:7000"), Some("hub1"));
    assert_eq!(back.seed_name("hub2:7000"), None);
    // The signatures survive the JSON round trip.
    assert!(verify_chain_for(&back.chain, &admin(), &leaf()).is_ok());
    std::fs::write(&path, "{not json").expect("write");
    assert_eq!(
        Cache::read(&path).expect_err("corrupt").kind(),
        io::ErrorKind::InvalidData
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_reply_frame_round_trips_and_is_bounded() {
    let (mut a, mut b) = tokio::io::duplex(1 << 20);
    let chain = chain();
    let sent = chain.clone();
    let writer = tokio::spawn(async move { serve(&mut a, &sent).await });
    let reply = read_reply(&mut b).await.expect("reply");
    writer.await.expect("join").expect("serve");
    assert_eq!(reply.chain, chain);

    let (mut a, mut b) = tokio::io::duplex(64);
    a.write_all(&(MAX_REPLY_BYTES + 1).to_be_bytes())
        .await
        .expect("write");
    let e = read_reply(&mut b).await.expect_err("too large");
    assert!(e.to_string().contains("larger than"), "{e}");
}

struct TestCert {
    der: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    sha256: String,
    key_sha256: String,
}

fn cert(san: &str) -> TestCert {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("keygen");
    let cert = CertificateParams::new(vec![san.to_string()])
        .expect("params")
        .self_signed(&key)
        .expect("self-sign");
    let der = CertificateDer::from(cert.der().to_vec());
    TestCert {
        sha256: hex::encode(Sha256::digest(der.as_ref())),
        key_sha256: hex::encode(Sha256::digest(
            rcgen::PublicKeyData::subject_public_key_info(&key),
        )),
        der,
        key: PrivateKeyDer::try_from(key.serialize_der()).expect("pkcs8"),
    }
}

/// A seed's mesh acceptor (pinning `pinned`) that answers one bootstrap request with `chain`; returns its address.
async fn seed(seed: &TestCert, pinned: &[(&str, &TestCert)], chain: Vec<ChainEntry>) -> String {
    let net = NetworkConfig {
        name: "testnet".into(),
        casemapping: "rfc1459".into(),
        members: pinned
            .iter()
            .enumerate()
            .map(|(i, (name, c))| member(name, i as u32 + 1, Role::Hub, &c.sha256))
            .collect(),
        links: vec![],
    };
    let transport =
        TlsTransport::new(&net, vec![seed.der.clone()], seed.key.clone_key()).expect("transport");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr").to_string();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let Ok(mut conn) = transport.accept(tcp).await else {
            return;
        };
        assert_eq!(
            conn.tls.as_ref().and_then(|t| t.alpn.as_deref()),
            Some(ALPN)
        );
        serve(&mut conn.stream, &chain).await.expect("serve");
    });
    addr
}

#[tokio::test]
async fn a_member_fetches_the_chain_and_the_seed_certificate() {
    let (hub, joiner) = (cert("hub1"), cert("leaf1"));
    let addr = seed(&hub, &[("hub1", &hub), ("leaf1", &joiner)], chain()).await;
    let c = connector(vec![joiner.der.clone()], joiner.key.clone_key()).expect("connector");
    let fetched = fetch(&c, &addr, None).await.expect("fetch");
    assert_eq!(fetched.chain, chain());
    assert_eq!(fetched.cert_sha256, hub.sha256);
    assert_eq!(fetched.key_sha256, hub.key_sha256);
}

#[tokio::test]
async fn a_server_the_seed_does_not_pin_gets_nothing() {
    let (hub, joiner) = (cert("hub1"), cert("leaf1"));
    let addr = seed(&hub, &[("hub1", &hub)], chain()).await;
    let c = connector(vec![joiner.der.clone()], joiner.key.clone_key()).expect("connector");
    assert!(fetch(&c, &addr, None).await.is_err());
}

#[test]
fn the_server_name_comes_from_the_seed() {
    assert_eq!(
        format!("{:?}", server_name("hub1.example.net:7000", None)),
        format!(
            "{:?}",
            ServerName::try_from("hub1.example.net").expect("name")
        )
    );
    assert_eq!(
        format!("{:?}", server_name("10.0.0.1:7000", Some("hub1"))),
        format!("{:?}", ServerName::try_from("hub1").expect("name"))
    );
    assert_eq!(
        format!("{:?}", server_name("[::1]:7000", None)),
        format!("{:?}", ServerName::try_from("::1").expect("ip"))
    );
}
