use std::collections::BTreeSet;

use ircu3_core::ids::ServerId;
use ircu3_core::netconfig::{merge_chains, public_key};
use ircu3_node::config::{LinkSpec, Member, NetworkConfig, Role};

use super::*;

const ADMIN: [u8; 32] = [7; 32];
const OTHER_ADMIN: [u8; 32] = [9; 32];
const HUB1_SHA: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const HUB2_SHA: &str = "3333333333333333333333333333333333333333333333333333333333333333";
const LEAF_SHA: &str = "2222222222222222222222222222222222222222222222222222222222222222";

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

/// hub1, hub2 (linked) and, with `leaf`, leaf1 under hub1.
fn network(leaf: bool) -> NetworkConfig {
    let mut members = vec![
        member("hub1", 1, Role::Hub, HUB1_SHA),
        member("hub2", 2, Role::Hub, HUB2_SHA),
    ];
    let mut links = vec![LinkSpec {
        a: "hub1".into(),
        b: "hub2".into(),
    }];
    if leaf {
        members.push(member("leaf1", 101, Role::Leaf, LEAF_SHA));
        links.push(LinkSpec {
            a: "hub1".into(),
            b: "leaf1".into(),
        });
    }
    NetworkConfig {
        name: "testnet".into(),
        casemapping: "rfc1459".into(),
        members,
        links,
    }
}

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
        votes: 2,
    }
}

fn signed(net: &NetworkConfig, version: u64) -> SignedNetConfig {
    signed_by(net, version, &ADMIN, &ADMIN)
}

/// v1 without leaf1, v2 adding it.
fn chain() -> Vec<ChainEntry> {
    linear_chain(vec![signed(&network(false), 1), signed(&network(true), 2)])
}

fn root() -> [u8; 32] {
    public_key(&ADMIN)
}

#[test]
fn a_valid_chain_verifies_and_is_summarized() {
    let chain = chain();
    let v = verify(&chain, &root()).expect("verifies");
    assert_eq!(v.head.version, 2);
    assert_eq!(v.head.name, "testnet");
    assert_eq!((v.signed, v.merged), (2, 0));
    assert_eq!(Some(v.head_id), netconfig::chain_head_id(&chain));
    let text = summary(&v);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        lines[0],
        format!(
            "verified: network testnet rooted at admin key {}",
            hex::encode(root())
        )
    );
    assert_eq!(
        lines[1],
        format!(
            "head: version 2, entry {}; chain entries: 2 (2 signed, 0 merged)",
            hex::encode(v.head_id.0)
        )
    );
    assert_eq!(
        lines[2],
        format!(
            "next config must be signed by admin key {}",
            hex::encode(root())
        )
    );
    assert_eq!(lines[3], "members: 3 (total votes 2)");
    assert_eq!(
        lines[4],
        format!("  hub1 id 1 hub votes 1 cert_sha256 {HUB1_SHA} (client name hub1.testnet)")
    );
    assert_eq!(
        lines[6],
        format!("  leaf1 id 101 leaf votes 0 cert_sha256 {LEAF_SHA} (client name leaf1.testnet)")
    );
    assert_eq!(lines.len(), 7, "{text}");
}

#[test]
fn a_chain_with_a_merge_counts_it() {
    // v1, then two sides each signing their own v2 (hub1's side adds leaf1, hub2's side a nick jupe): the reconciled
    // chain ends in a merged entry.
    let v1 = signed(&network(false), 1);
    let a = linear_chain(vec![v1.clone(), signed(&network(true), 2)]);
    let mut juped = network(false).to_net_config(2, root());
    juped.nick_jupes = vec!["X".into()];
    let b = linear_chain(vec![
        v1,
        SignedNetConfig {
            signature: juped.sign(&ADMIN),
            config: juped,
            votes: 2,
        },
    ]);
    let side = |id: u32| BTreeSet::from([ServerId(id)]);
    let (merged, head) = merge_chains(
        &[(&a, side(1)), (&b, side(2))],
        Some(root()),
        ircu3_core::rules::INITIAL_RULES,
    );
    let head = head.expect("a head");
    let v = verify(&merged, &root()).expect("verifies");
    assert_eq!(v.head, head);
    assert_eq!((v.signed, v.merged), (3, 1));
    assert!(summary(&v).contains("chain entries: 4 (3 signed, 1 merged)"));
}

#[test]
fn another_root_key_is_refused() {
    let e = verify(&chain(), &public_key(&OTHER_ADMIN)).expect_err("wrong root");
    assert_eq!(
        e,
        VerifyError::WrongRoot {
            index: 0,
            found: hex::encode(root())
        }
    );
    assert!(e.to_string().contains("not the given admin key"), "{e}");
}

#[test]
fn a_tampered_entry_is_refused() {
    // The member list of v2 edited after signing: leaf1's pin swapped for another certificate.
    let mut chain = chain();
    let ChainEntry::Signed { signed, .. } = &mut chain[1] else {
        panic!("signed");
    };
    signed.config.members[2].cert_sha256 = vec!["4".repeat(64)];
    assert_eq!(
        verify(&chain, &root()),
        Err(VerifyError::Chain(ChainError {
            index: 1,
            rejection: Rejection::BadSignature
        }))
    );
}

#[test]
fn a_tampered_blob_is_refused() {
    // The same, done to the JSON on the wire.
    let json = serde_json::to_string(&serde_json::json!({ "chain": chain() })).expect("json");
    assert!(json.contains(LEAF_SHA));
    let tampered = json.replace(LEAF_SHA, &"4".repeat(64));
    let chain = parse_chain(tampered.as_bytes()).expect("still a chain");
    assert!(matches!(
        verify(&chain, &root()),
        Err(VerifyError::Chain(ChainError {
            rejection: Rejection::BadSignature,
            ..
        }))
    ));
    // A signature byte flipped.
    let mut chain = parse_chain(json.as_bytes()).expect("chain");
    let ChainEntry::Signed { signed, .. } = &mut chain[0] else {
        panic!("signed");
    };
    signed.signature[0] ^= 1;
    assert!(matches!(
        verify(&chain, &root()),
        Err(VerifyError::Chain(ChainError {
            index: 0,
            rejection: Rejection::BadSignature
        }))
    ));
}

#[test]
fn a_forged_entry_is_refused() {
    // v2 carries our key but is signed by another one.
    let forged = linear_chain(vec![
        signed(&network(false), 1),
        signed_by(&network(true), 2, &ADMIN, &OTHER_ADMIN),
    ]);
    assert_eq!(
        verify(&forged, &root()),
        Err(VerifyError::Chain(ChainError {
            index: 1,
            rejection: Rejection::BadSignature
        }))
    );
}

#[test]
fn a_broken_chain_is_refused() {
    // v1 dropped: v2 names a parent that is not there.
    let full = chain();
    assert_eq!(
        verify(&full[1..], &root()),
        Err(VerifyError::Chain(ChainError {
            index: 0,
            rejection: Rejection::BadParent
        }))
    );
    // Out of order: v2 before the v1 it names.
    let reversed: Vec<ChainEntry> = full.iter().rev().cloned().collect();
    assert!(verify(&reversed, &root()).is_err());
    // An entry repeated.
    let repeated = vec![full[0].clone(), full[0].clone(), full[1].clone()];
    assert_eq!(
        verify(&repeated, &root()),
        Err(VerifyError::Chain(ChainError {
            index: 1,
            rejection: Rejection::NotCanonical
        }))
    );
    // Two heads: a second v2 on v1 appended after the first.
    let mut two_heads = full.clone();
    let mut other = network(true);
    other.links.pop();
    let parent = netconfig::chain_head_id(&full[..1]);
    two_heads.push(ChainEntry::Signed {
        parent,
        signed: signed(&other, 3),
        quorum: None,
    });
    assert!(verify(&two_heads, &root()).is_err());
    // Nothing signed yet.
    assert_eq!(verify(&[], &root()), Err(VerifyError::Empty));
}

#[test]
fn chain_documents_are_parsed() {
    let chain = chain();
    let doc = serde_json::json!({ "chain": chain });
    assert_eq!(
        parse_chain(doc.to_string().as_bytes()).expect("chain"),
        chain
    );
    // A network cache: its seeds are ignored.
    let cache =
        serde_json::json!({ "chain": chain, "seeds": [{"address": "hub1:7000", "name": "hub1"}] });
    assert_eq!(
        parse_chain(cache.to_string().as_bytes()).expect("cache"),
        chain
    );
    // `ircd network sign` output: a chain of one entry, which verifies as a first config (any version from 1).
    for version in [1, 1_765_000_000_000] {
        let one = crate::netadmin::sign(network(true).to_net_config(version, root()), &ADMIN)
            .expect("sign");
        let parsed =
            parse_chain(serde_json::to_string(&one).expect("json").as_bytes()).expect("one");
        assert_eq!(parsed.len(), 1);
        assert_eq!(verify(&parsed, &root()).expect("first").head, one.config);
    }
    // Version 0 is not signed by the tool; a hand-made one is refused.
    let zero = network(true).to_net_config(0, root());
    let signature = zero.sign(&ADMIN);
    let parsed = linear_chain(vec![SignedNetConfig {
        config: zero,
        signature,
        votes: 0,
    }]);
    assert_eq!(
        verify(&parsed, &root()),
        Err(VerifyError::Chain(ChainError {
            index: 0,
            rejection: Rejection::NotFirst
        }))
    );
    for bad in [
        "",
        "[]",
        "{}",
        "{\"chain\": 5}",
        "{\"config\": 1}",
        "not json",
    ] {
        assert!(parse_chain(bad.as_bytes()).is_err(), "{bad:?}");
    }
}

#[test]
fn root_keys_and_pin_formats_parse() {
    let hex = hex::encode(root());
    assert_eq!(parse_root_key(&format!(" {hex}\n")).expect("key"), root());
    for bad in ["", "abc", &hex[..62], &format!("{hex}00"), &"zz".repeat(32)] {
        assert!(parse_root_key(bad).is_err(), "{bad:?}");
    }
    assert_eq!("yaml".parse(), Ok(PinsFormat::Yaml));
    assert_eq!("json".parse(), Ok(PinsFormat::Json));
    assert!("toml".parse::<PinsFormat>().is_err());
}

#[test]
fn member_pins_are_cservice_apis_block() {
    let v = verify(&chain(), &root()).expect("verifies");
    let yaml = member_pins(&v.head, PinsFormat::Yaml).expect("yaml");
    assert_eq!(
        yaml,
        format!(
            "irc:\n  member_pins:\n\
             \x20   - name: \"hub1\"\n      cert_sha256: \"{HUB1_SHA}\"\n\
             \x20   - name: \"hub2\"\n      cert_sha256: \"{HUB2_SHA}\"\n\
             \x20   - name: \"leaf1\"\n      cert_sha256: \"{LEAF_SHA}\"\n"
        )
    );
    let json = member_pins(&v.head, PinsFormat::Json).expect("json");
    assert!(json.ends_with("}\n"));
    let value: serde_json::Value = serde_json::from_str(&json).expect("JSON");
    assert_eq!(
        value,
        serde_json::json!({ "irc": { "member_pins": [
            { "name": "hub1", "cert_sha256": HUB1_SHA },
            { "name": "hub2", "cert_sha256": HUB2_SHA },
            { "name": "leaf1", "cert_sha256": LEAF_SHA },
        ]}})
    );
}

/// Key pins next to certificate pins: each kind a string when one, a list when several, left out when none.
#[test]
fn member_pins_carry_both_kinds() {
    let mut net = network(true);
    let (k1, k2) = ("AB".repeat(32), "cd".repeat(32));
    net.members[1].key_sha256 = vec![k1.clone()];
    net.members[2].cert_sha256.clear();
    net.members[2].key_sha256 = vec![k1.to_ascii_lowercase().replace("ab", "ef"), k2.clone()];
    let config = net.to_net_config(1, root());
    let yaml = member_pins(&config, PinsFormat::Yaml).expect("yaml");
    assert!(
        yaml.ends_with(&format!(
            "    - name: \"hub2\"\n      cert_sha256: \"{HUB2_SHA}\"\n      key_sha256: \"{}\"\n\
             \x20   - name: \"leaf1\"\n      key_sha256:\n        - \"{}\"\n        - \"{k2}\"\n",
            k1.to_ascii_lowercase(),
            "ef".repeat(32)
        )),
        "{yaml}"
    );
    let json = member_pins(&config, PinsFormat::Json).expect("json");
    let value: serde_json::Value = serde_json::from_str(&json).expect("JSON");
    assert_eq!(
        value["irc"]["member_pins"][2],
        serde_json::json!({ "name": "leaf1", "key_sha256": ["ef".repeat(32), k2] })
    );
}

#[test]
fn duplicate_pins_are_refused() {
    let mut net = network(true);
    net.members[2].cert_sha256 = vec![HUB1_SHA.into()];
    let config = net.to_net_config(1, root());
    let e = format!(
        "{:#}",
        member_pins(&config, PinsFormat::Yaml).expect_err("duplicate")
    );
    assert!(e.contains("hub1 and leaf1 share cert_sha256"), "{e}");
}

#[test]
fn run_prints_the_summary_or_the_pins_and_fails_on_anything_unverified() {
    let json = serde_json::json!({ "chain": chain() }).to_string();
    let plain = run(json.as_bytes(), &root(), None).expect("verifies");
    assert!(
        plain.stdout.starts_with("verified: network testnet"),
        "{plain:?}"
    );
    assert!(plain.stderr.is_empty());
    let pins = run(json.as_bytes(), &root(), Some(PinsFormat::Yaml)).expect("verifies");
    assert!(
        pins.stdout.starts_with("irc:\n  member_pins:\n"),
        "{pins:?}"
    );
    assert_eq!(pins.stderr, plain.stdout, "the summary moves to stderr");
    let wrong = run(
        json.as_bytes(),
        &public_key(&OTHER_ADMIN),
        Some(PinsFormat::Yaml),
    );
    assert!(format!("{:#}", wrong.expect_err("wrong root")).contains("admin key"));
    let tampered = json.replace(LEAF_SHA, &"4".repeat(64));
    let e = format!(
        "{:#}",
        run(tampered.as_bytes(), &root(), None).expect_err("tampered")
    );
    assert!(e.contains("bad signature"), "{e}");
    let empty = run(b"{\"chain\": []}", &root(), None).expect_err("empty");
    assert!(format!("{empty:#}").contains("empty"));
    assert!(run(b"garbage", &root(), None).is_err());
}
