//! Cross-language test vectors of the chain verifier (`testdata/netchain/`): signed network config chains (linear, a
//! key rotation, member key pins, a rich config, merges, hand-written JSON with defaults left out, registration checks, the `[sline]`
//! table, service members and their grants) and tampered or malformed variants, with `cases.json` recording what [`verify`] and [`member_pins`] make of each. cservice-api keeps a copy and checks
//! that its Go verifier accepts and refuses them identically, with the same head and pins. The cases are verified at
//! rules 1 ([`verify_at`] [`ircu3_core::rules::INITIAL_RULES`]): from rules 2 a `user.opmode` grant without
//! `oper_classes` (`services-opmode-no-class`) is well formed.
//!
//! The files are generated here, deterministically (ed25519 signatures and entry ids are). The test fails when the
//! committed files differ from what this module generates, and checks every committed case against the verifier.
//! Regenerate with `IRCU3_WRITE_NETCHAIN_VECTORS=1 cargo nextest run -p ircu3-host netverify::vectors`, then copy the
//! directory to cservice-api's `internal/irc/netchain/testdata/`.

use std::collections::BTreeSet;
use std::path::PathBuf;

use ircu3_core::encoding;
use ircu3_core::ids::ServerId;
use ircu3_core::netconfig::{
    ChainEntry, NetConfig, NetFeatures, NetLimits, NetLink, NetMember, NetQuorum, NetRole,
    NetSettings, QuorumProof, SignedNetConfig, chain_head_id, linear_chain, merge_chains,
    public_key,
};
use ircu3_core::oper::{OperClass, OperScope, default_oper_classes};
use ircu3_core::p10::{P10Config, ServerNumeric};
use ircu3_core::privs::{Priv, Privs};
use ircu3_core::regcheck::{CheckHold, CheckKind, OnUnreachable, RegCheck};
use ircu3_core::service::{Scope, Scopes, ServiceGrant};
use ircu3_core::sline::SlineConfig;
use serde_json::{Value, json};

use super::*;

const ADMIN: [u8; 32] = [7; 32];
const ROTATED: [u8; 32] = [11; 32];
const OTHER: [u8; 32] = [9; 32];

fn sha(c: char) -> String {
    c.to_string().repeat(64)
}

fn member(id: u32, name: &str, role: NetRole, votes: u16, cert: char) -> NetMember {
    NetMember {
        id: ServerId(id),
        name: name.into(),
        role,
        votes,
        address: Some(format!("{name}:7000")),
        cert_sha256: vec![sha(cert)],
        key_sha256: Vec::new(),
        client_address: None,
    }
}

/// A gateway member: role `gateway`, no votes, no address.
fn gateway(id: u32, name: &str, cert: char) -> NetMember {
    NetMember {
        address: None,
        ..member(id, name, NetRole::Gateway, 0, cert)
    }
}

fn link(a: &str, b: &str) -> NetLink {
    NetLink {
        a: a.into(),
        b: b.into(),
    }
}

/// hub1, hub2 (1 vote each, linked), administered by `key`.
fn base(version: u64, key: &[u8; 32]) -> NetConfig {
    NetConfig {
        version,
        name: "testnet".into(),
        admin_key: public_key(key),
        members: vec![
            member(1, "hub1", NetRole::Hub, 1, '1'),
            member(2, "hub2", NetRole::Hub, 1, '2'),
        ],
        links: vec![link("hub1", "hub2")],
        features: NetFeatures::default(),
        limits: NetLimits::default(),
        quorum: NetQuorum::default(),
        settings: NetSettings::default(),
        nick_jupes: Vec::new(),
        oper_classes: default_oper_classes(),
        p10: None,
        registration_checks: Vec::new(),
        sline: None,
        services: Vec::new(),
    }
}

fn with_leaf(mut c: NetConfig) -> NetConfig {
    c.members.push(member(101, "leaf1", NetRole::Leaf, 0, 'a'));
    c.links.push(link("hub1", "leaf1"));
    c
}

fn sign(config: NetConfig, signer: &[u8; 32], votes: u16) -> SignedNetConfig {
    SignedNetConfig {
        signature: config.sign(signer),
        config,
        votes,
    }
}

fn entry(
    parent: Option<&ChainEntry>,
    signed: SignedNetConfig,
    quorum: Option<QuorumProof>,
) -> ChainEntry {
    ChainEntry::Signed {
        parent: parent.map(ChainEntry::id),
        signed,
        quorum,
    }
}

fn proof(side: &[u32], side_votes: u32, eff_total: u32) -> QuorumProof {
    QuorumProof {
        side: side.iter().map(|i| ServerId(*i)).collect(),
        side_votes,
        eff_total,
    }
}

fn side(ids: &[u32]) -> BTreeSet<ServerId> {
    ids.iter().map(|i| ServerId(*i)).collect()
}

fn linear() -> Vec<ChainEntry> {
    linear_chain(vec![
        sign(base(1, &ADMIN), &ADMIN, 2),
        sign(with_leaf(base(2, &ADMIN)), &ADMIN, 2),
    ])
}

/// v1 under ADMIN, v2 hands the key to ROTATED (signed by ADMIN), v3 signed by ROTATED adds leaf1.
fn rotation() -> Vec<ChainEntry> {
    linear_chain(vec![
        sign(base(1, &ADMIN), &ADMIN, 2),
        sign(base(2, &ROTATED), &ADMIN, 2),
        sign(with_leaf(base(3, &ROTATED)), &ROTATED, 2),
    ])
}

/// Every optional table set: dotted member names, client addresses, features, limits, quorum, settings, nick jupes,
/// a scoped operator class and a P10 border on one of two gateway members; v2 (with a quorum proof) drops a jupe and
/// moves the border to the other gateway.
fn rich() -> Vec<ChainEntry> {
    let mut c = NetConfig {
        version: 1,
        name: "example.net".into(),
        admin_key: public_key(&ADMIN),
        members: vec![
            member(1, "hub1.example.net", NetRole::Hub, 2, 'b'),
            member(7, "hub7.example.net", NetRole::Hub, 1, 'c'),
            member(300, "Leaf.EU.example.net", NetRole::Leaf, 0, 'd'),
            gateway(400, "gw1.example.net", 'f'),
            gateway(401, "gw7.example.net", '0'),
        ],
        links: vec![
            link("gw1.example.net", "hub1.example.net"),
            link("gw7.example.net", "hub7.example.net"),
            link("hub1.example.net", "hub7.example.net"),
            link("hub7.example.net", "Leaf.EU.example.net"),
        ],
        features: NetFeatures {
            setname: true,
            monitor: true,
            opmode: true,
            ..NetFeatures::default()
        },
        limits: NetLimits { nicklen: 15 },
        quorum: NetQuorum {
            suspend_ms: 7_200_000,
            floor_votes: 2,
        },
        settings: NetSettings {
            host_hiding: false,
            hidden_host: "users.example.net".into(),
            hidden_ip: "::ffff:10.0.0.1".into(),
        },
        nick_jupes: vec!["X".into(), "[Chan]Serv".into(), "W".into()],
        oper_classes: default_oper_classes(),
        p10: Some(Box::new(P10Config {
            name: "mesh.example.net".into(),
            numeric: ServerNumeric(3000),
            description: "ircu3 mesh — €".into(),
            gateway: "gw1.example.net".into(),
            oper_class: "oper".into(),
            uworld: vec!["services.example.net".into()],
            servers: vec!["*.example.net".into(), "x?.example.org".into()],
            uplinks: vec!["services.example.net".into(), "x1.example.org".into()],
            network_features: true,
            network_time: false,
        })),
        registration_checks: Vec::new(),
        sline: None,
        services: Vec::new(),
    };
    c.members[0].client_address = Some("irc.example.net:6697".into());
    c.members[2].address = None;
    c.oper_classes.push(OperClass {
        name: "zlocal".into(),
        privs: [Priv::Kill, Priv::Gline, Priv::Display]
            .into_iter()
            .collect::<Privs>(),
        scope: OperScope::Servers(vec![ServerId(7), ServerId(300)]),
    });
    let v1 = entry(None, sign(c.clone(), &ADMIN, 3), None);
    c.version = 2;
    c.nick_jupes.remove(1);
    if let Some(p10) = c.p10.as_mut() {
        p10.gateway = "gw7.example.net".into();
    }
    let v2 = entry(Some(&v1), sign(c, &ADMIN, 0), Some(proof(&[1, 7], 3, 3)));
    vec![v1, v2]
}

/// A split: hub1 + hub2 (2 of 3 votes) add leaf1; hub3 alone (the others suspended) changes hub1's pin
/// (foreign: hub1 was not on its side, so Rule V drops it) and adds a nick jupe. The merge keeps leaf1 and the jupe;
/// v4, signed on top of the merged entry, raises the nick length.
fn merge_split() -> (Vec<ChainEntry>, BTreeSet<ServerId>, BTreeSet<ServerId>) {
    let mut c1 = base(1, &ADMIN);
    c1.members.push(member(3, "hub3", NetRole::Hub, 1, '3'));
    c1.links.push(link("hub2", "hub3"));
    let v1 = entry(None, sign(c1.clone(), &ADMIN, 0), None);
    let mut a = with_leaf(c1.clone());
    a.version = 2;
    let va = entry(Some(&v1), sign(a, &ADMIN, 0), Some(proof(&[1, 2], 2, 3)));
    let mut b = c1;
    b.version = 2;
    b.members[0].cert_sha256 = vec![sha('9')];
    b.nick_jupes = vec!["Juped".into()];
    let vb = entry(Some(&v1), sign(b, &ADMIN, 0), Some(proof(&[3], 1, 1)));
    let (sa, sb) = (side(&[1, 2]), side(&[3]));
    let (chain, _) = merge_chains(
        &[
            (&[v1.clone(), va][..], sa.clone()),
            (&[v1, vb][..], sb.clone()),
        ],
        Some(public_key(&ADMIN)),
        ircu3_core::rules::INITIAL_RULES,
    );
    (chain, sa, sb)
}

fn merge_split_extended() -> Vec<ChainEntry> {
    let (mut chain, _, _) = merge_split();
    let head = verify(&chain, &public_key(&ADMIN))
        .expect("merge verifies")
        .head;
    let mut next = head;
    next.version += 1;
    next.limits.nicklen = 9;
    let e = entry(
        chain.last(),
        sign(next, &ADMIN, 0),
        Some(proof(&[1, 2, 3], 3, 3)),
    );
    chain.push(e);
    chain
}

/// Split: hub1 and hub2 each sign their own v2 with another nick jupe; equal weights, so the conflict rule
/// falls to the lower config hash.
fn merge_conflict() -> Vec<ChainEntry> {
    let v1 = sign(base(1, &ADMIN), &ADMIN, 2);
    let mut a = base(2, &ADMIN);
    a.nick_jupes = vec!["Alpha".into()];
    let mut b = base(2, &ADMIN);
    b.nick_jupes = vec!["Beta".into()];
    b.settings.hidden_host = "hidden.testnet".into();
    let ca = linear_chain(vec![v1.clone(), sign(a, &ADMIN, 2)]);
    let cb = linear_chain(vec![v1, sign(b, &ADMIN, 2)]);
    merge_chains(
        &[(&ca[..], side(&[1])), (&cb[..], side(&[2]))],
        Some(public_key(&ADMIN)),
        ircu3_core::rules::INITIAL_RULES,
    )
    .0
}

/// A registration check with the defaults (soft hold, 5 s, waits for SASL, an unreachable server accepts).
fn reg_check(name: &str, server: &str, kind: CheckKind, query: Option<&str>) -> RegCheck {
    RegCheck {
        name: name.into(),
        server: server.into(),
        kind,
        hold: CheckHold::Soft,
        timeout_ms: 5000,
        wait_for_sasl: true,
        on_unreachable: OnUnreachable::Accept,
        query: query.map(str::to_string),
    }
}

fn dronecheck() -> RegCheck {
    reg_check(
        "limits",
        "ccontrol.undernet.org",
        CheckKind::Dronecheck,
        None,
    )
}

/// Every non-default setting: hard hold, a short timeout, no wait for SASL, an unreachable server rejects.
fn verify_check() -> RegCheck {
    RegCheck {
        hold: CheckHold::Hard,
        timeout_ms: 100,
        wait_for_sasl: false,
        on_unreachable: OnUnreachable::Reject,
        ..reg_check("verify", "verify.undernet.org", CheckKind::Verify, None)
    }
}

/// A `custom` check: every placeholder, escaped braces and non-ASCII text in its template.
fn custom_check() -> RegCheck {
    RegCheck {
        timeout_ms: 60_000,
        ..reg_check(
            "x_custom-1",
            "x.undernet.org",
            CheckKind::Custom,
            Some("XQ {ip} {{x}} {nick}!{user}@{host} {account|*} :{realname} — €"),
        )
    }
}

/// linear with `checks` in v2: v1 plain, v2 adds leaf1 and the checks.
fn with_checks(checks: Vec<RegCheck>) -> Vec<ChainEntry> {
    let mut c = with_leaf(base(2, &ADMIN));
    c.registration_checks = checks;
    linear_chain(vec![sign(base(1, &ADMIN), &ADMIN, 2), sign(c, &ADMIN, 2)])
}

/// rich (a `p10` table) whose v3 adds checks; v4 drops them again.
fn rich_checks() -> Vec<ChainEntry> {
    let mut chain = rich();
    let head = verify(&chain, &public_key(&ADMIN))
        .expect("rich verifies")
        .head;
    let mut v3 = head.clone();
    v3.version = 3;
    v3.registration_checks = vec![dronecheck(), verify_check(), custom_check()];
    let e3 = entry(
        chain.last(),
        sign(v3, &ADMIN, 0),
        Some(proof(&[1, 7], 3, 3)),
    );
    chain.push(e3);
    let mut v4 = head;
    v4.version = 4;
    let e4 = entry(
        chain.last(),
        sign(v4, &ADMIN, 0),
        Some(proof(&[1, 7], 3, 3)),
    );
    chain.push(e4);
    chain
}

/// The `[sline]` table of the S-line cases: ircu2's defaults unless changed.
fn sline_table(hold_timeout: u32, hold_timeout_block: bool) -> SlineConfig {
    SlineConfig {
        hold_timeout,
        hold_timeout_block,
    }
}

/// linear with an `[sline]` table (and `checks`) in v2.
fn with_sline(sline: SlineConfig, checks: Vec<RegCheck>) -> Vec<ChainEntry> {
    let mut c = with_leaf(base(2, &ADMIN));
    c.registration_checks = checks;
    c.sline = Some(sline);
    linear_chain(vec![sign(base(1, &ADMIN), &ADMIN, 2), sign(c, &ADMIN, 2)])
}

/// rich (a `p10` table) whose v3 adds an `[sline]` table and checks; v4 keeps the table without checks; v5 drops it.
fn rich_sline() -> Vec<ChainEntry> {
    let mut chain = rich();
    let head = verify(&chain, &public_key(&ADMIN))
        .expect("rich verifies")
        .head;
    for (version, sline, checks) in [
        (3, Some(sline_table(60, true)), vec![dronecheck()]),
        (4, Some(sline_table(5, false)), Vec::new()),
        (5, None, Vec::new()),
    ] {
        let mut c = head.clone();
        c.version = version;
        c.sline = sline;
        c.registration_checks = checks;
        let e = entry(chain.last(), sign(c, &ADMIN, 0), Some(proof(&[1, 7], 3, 3)));
        chain.push(e);
    }
    chain
}

/// A split as in merge_split, the hub1 + hub2 side adding a dronecheck and the hub3 side a verify check: the
/// conflict rule picks one side's checks.
fn merge_checks() -> Vec<ChainEntry> {
    let mut c1 = base(1, &ADMIN);
    c1.members.push(member(3, "hub3", NetRole::Hub, 1, '3'));
    c1.links.push(link("hub2", "hub3"));
    let v1 = entry(None, sign(c1.clone(), &ADMIN, 0), None);
    let mut a = c1.clone();
    a.version = 2;
    a.registration_checks = vec![dronecheck()];
    let va = entry(Some(&v1), sign(a, &ADMIN, 0), Some(proof(&[1, 2], 2, 3)));
    let mut b = c1;
    b.version = 2;
    b.registration_checks = vec![verify_check()];
    let vb = entry(Some(&v1), sign(b, &ADMIN, 0), Some(proof(&[3], 1, 1)));
    merge_chains(
        &[
            (&[v1.clone(), va][..], side(&[1, 2])),
            (&[v1, vb][..], side(&[3])),
        ],
        Some(public_key(&ADMIN)),
        ircu3_core::rules::INITIAL_RULES,
    )
    .0
}

/// A service member `x.example.net` (role `service`, no votes, no address) linked to hub1 with its grant.
fn add_service(c: &mut NetConfig) {
    let mut x = member(900, "x.example.net", NetRole::Service, 0, 'e');
    x.address = None;
    c.members.push(x);
    c.links.push(link("x.example.net", "hub1"));
    c.services = vec![ServiceGrant {
        nicks: vec!["X".into(), "X-?*".into()],
        max_pseudo_users: 8,
        umodes: "dik".into(),
        gline_max_ms: 3_600_000,
        ..ServiceGrant::new(
            "x.example.net",
            &[
                Scope::Pseudo,
                Scope::ChannelMode,
                Scope::ChannelRegister,
                Scope::AccountSet,
                Scope::Gline,
                Scope::QueryAnswer,
                Scope::SaslAnswer,
            ],
        )
    }];
}

/// linear whose v2 adds leaf1 and a service member with its grant; `checks` too when given.
fn with_services(checks: Vec<RegCheck>) -> Vec<ChainEntry> {
    let mut c = with_leaf(base(2, &ADMIN));
    add_service(&mut c);
    c.registration_checks = checks;
    linear_chain(vec![sign(base(1, &ADMIN), &ADMIN, 2), sign(c, &ADMIN, 2)])
}

fn doc(chain: &[ChainEntry]) -> Value {
    json!({ "chain": chain })
}

fn signed_mut(e: &mut Value) -> &mut Value {
    &mut e["Signed"]["signed"]
}

/// One vector: the chain document, the root it is verified under, and (for the generator's own check) what must come
/// out: `Ok(())` or the error's tag.
struct Case {
    name: &'static str,
    doc: Value,
    root: [u8; 32],
    expect: Result<(), &'static str>,
}

fn ok(name: &'static str, doc: Value) -> Case {
    Case {
        name,
        doc,
        root: public_key(&ADMIN),
        expect: Ok(()),
    }
}

fn bad(name: &'static str, doc: Value, expect: &'static str) -> Case {
    Case {
        name,
        doc,
        root: public_key(&ADMIN),
        expect: Err(expect),
    }
}

fn cases() -> Vec<Case> {
    let (m, _, _) = merge_split();
    let mut out = vec![
        ok("linear", doc(&linear())),
        ok("rotation", doc(&rotation())),
        // linear, then v3 removing leaf1 again: its pin is gone from the head.
        ok(
            "member-removed",
            doc(&linear_chain(vec![
                sign(base(1, &ADMIN), &ADMIN, 2),
                sign(with_leaf(base(2, &ADMIN)), &ADMIN, 2),
                sign(base(3, &ADMIN), &ADMIN, 2),
            ])),
        ),
        ok("rich", doc(&rich())),
        ok("merge-split", doc(&m)),
        ok("merge-split-extended", doc(&merge_split_extended())),
        ok("merge-conflict", doc(&merge_conflict())),
        // Versions as `ircd network sign` stamps them, the signing time in Unix milliseconds: a first config may
        // take any version from 1, and the next only needs to be above it.
        ok(
            "signing-time-versions",
            doc(&linear_chain(vec![
                sign(base(1_765_000_000_000, &ADMIN), &ADMIN, 2),
                sign(with_leaf(base(1_765_000_360_000, &ADMIN)), &ADMIN, 2),
            ])),
        ),
    ];

    // Hand-written JSON: the optional tables left out read as their defaults (as signed).
    let mut d = doc(&linear_chain(vec![sign(base(1, &ADMIN), &ADMIN, 2)]));
    let config = &mut signed_mut(&mut d["chain"][0])["config"];
    for key in [
        "features",
        "limits",
        "quorum",
        "settings",
        "nick_jupes",
        "oper_classes",
    ] {
        config
            .as_object_mut()
            .expect("config object")
            .remove(key)
            .expect("key present");
    }
    for m in config["members"].as_array_mut().expect("members") {
        m.as_object_mut().expect("member").remove("client_address");
    }
    config["unknown_extra_key"] = json!("ignored");
    out.push(ok("defaults-omitted", d));

    // A quorum side given unsorted and with a repeat: a set, so the same entry (and id).
    let mut d = doc(&rich());
    d["chain"][1]["Signed"]["quorum"]["side"] = json!([7, 1, 7]);
    out.push(ok("quorum-side-unsorted", d));

    // Two members sharing a certificate: the chain verifies, the pins are refused.
    let mut dup = with_leaf(base(1, &ADMIN));
    dup.members[2].cert_sha256 = vec![sha('1')];
    out.push(ok(
        "duplicate-pins",
        doc(&linear_chain(vec![sign(dup, &ADMIN, 0)])),
    ));
    // Two members sharing a key pin.
    let mut dup = with_leaf(base(1, &ADMIN));
    dup.members[0].key_sha256 = vec![sha('5')];
    dup.members[2].key_sha256 = vec![sha('5')];
    out.push(ok(
        "duplicate-key-pins",
        doc(&linear_chain(vec![sign(dup, &ADMIN, 0)])),
    ));

    // Key pins: a member with key pins only (two, a rotation), one with both kinds.
    let mut keys = with_leaf(base(1, &ADMIN));
    keys.members[1].cert_sha256.clear();
    keys.members[1].key_sha256 = vec![sha('5'), sha('6')];
    keys.members[2].key_sha256 = vec![sha('7')];
    out.push(ok(
        "key-pins",
        doc(&linear_chain(vec![sign(keys, &ADMIN, 0)])),
    ));

    out.push(Case {
        name: "wrong-root",
        doc: doc(&linear()),
        root: public_key(&OTHER),
        expect: Err("wrong_root"),
    });
    out.push(bad(
        "foreign-root",
        doc(&linear_chain(vec![sign(base(1, &OTHER), &OTHER, 2)])),
        "wrong_root",
    ));
    out.push(bad("empty", json!({ "chain": [] }), "empty"));

    let mut d = doc(&linear());
    signed_mut(&mut d["chain"][1])["config"]["members"][2]["cert_sha256"] = json!(sha('4'));
    out.push(bad("tampered-cert", d, "BadSignature"));

    let mut d = doc(&linear());
    let first = signed_mut(&mut d["chain"][0])["signature"][0]
        .as_u64()
        .expect("byte");
    signed_mut(&mut d["chain"][0])["signature"][0] = json!(first ^ 1);
    out.push(bad("flipped-signature", d, "BadSignature"));

    out.push(bad(
        "forged-signer",
        doc(&linear_chain(vec![
            sign(base(1, &ADMIN), &ADMIN, 2),
            sign(with_leaf(base(2, &ADMIN)), &OTHER, 2),
        ])),
        "BadSignature",
    ));
    let mut r = rotation();
    if let ChainEntry::Signed { signed, .. } = &mut r[2] {
        signed.signature = signed.config.sign(&ADMIN);
    }
    out.push(bad("rotation-old-key", doc(&r), "BadSignature"));

    out.push(bad("missing-root", doc(&linear()[1..]), "BadParent"));
    let l = linear();
    out.push(bad(
        "repeated-entry",
        doc(&[l[0].clone(), l[0].clone(), l[1].clone()]),
        "NotCanonical",
    ));
    out.push(bad(
        "reordered",
        doc(&l.iter().rev().cloned().collect::<Vec<_>>()),
        "BadParent",
    ));
    let mut two = linear();
    let mut other = with_leaf(base(3, &ADMIN));
    other.links.pop();
    two.push(entry(Some(&l[0]), sign(other, &ADMIN, 2), None));
    out.push(bad("two-heads", doc(&two), "NotCanonical"));

    let (m, _, _) = merge_split();
    let mut d = doc(&m);
    let last = m.len() - 1;
    let v = d["chain"][last]["Merged"]["version"]
        .as_u64()
        .expect("version");
    d["chain"][last]["Merged"]["version"] = json!(v + 1);
    out.push(bad("merge-wrong-version", d, "BadMerge"));
    let mut d = doc(&m);
    d["chain"][last]["Merged"]["parents"]
        .as_array_mut()
        .expect("parents")
        .reverse();
    out.push(bad("merge-unsorted-parents", d, "BadParent"));
    let mut d = doc(&m);
    d["chain"][last]["Merged"]["parents"]
        .as_array_mut()
        .expect("parents")
        .pop();
    out.push(bad("merge-single-parent", d, "BadParent"));
    // The merged entry's sides swapped: Rule V now keeps hub3's change to hub1 instead.
    let mut d = doc(&m);
    let parents = d["chain"][last]["Merged"]["parents"]
        .as_array_mut()
        .expect("parents");
    let s0 = parents[0]["side"].clone();
    parents[0]["side"] = parents[1]["side"].clone();
    parents[1]["side"] = s0;
    out.push(ok("merge-sides-swapped", d));

    let v1 = entry(None, sign(base(1, &ADMIN), &ADMIN, 2), None);
    let v2 = entry(
        Some(&v1),
        sign(with_leaf(base(2, &ADMIN)), &ADMIN, 0),
        Some(proof(&[1], 2, 2)),
    );
    out.push(bad("bad-quorum", doc(&[v1.clone(), v2]), "BadQuorum"));
    let mut renamed = base(2, &ADMIN);
    renamed.name = "othernet".into();
    out.push(bad(
        "other-network",
        doc(&[v1.clone(), entry(Some(&v1), sign(renamed, &ADMIN, 2), None)]),
        "OtherNetwork",
    ));
    let mut no_hub = base(2, &ADMIN);
    for m in &mut no_hub.members {
        m.role = NetRole::Leaf;
    }
    out.push(bad(
        "invalid-no-hub",
        doc(&[v1.clone(), entry(Some(&v1), sign(no_hub, &ADMIN, 2), None)]),
        "Invalid",
    ));
    let mut no_pin = base(2, &ADMIN);
    no_pin.members[1].cert_sha256.clear();
    out.push(bad(
        "invalid-no-pin",
        doc(&[v1.clone(), entry(Some(&v1), sign(no_pin, &ADMIN, 2), None)]),
        "Invalid",
    ));
    let mut many_keys = base(2, &ADMIN);
    many_keys.members[1].key_sha256 = ['5', '6', '7', '8', '9'].map(sha).to_vec();
    out.push(bad(
        "invalid-too-many-key-pins",
        doc(&[
            v1.clone(),
            entry(Some(&v1), sign(many_keys, &ADMIN, 2), None),
        ]),
        "Invalid",
    ));
    let mut bad_ip = base(2, &ADMIN);
    bad_ip.settings.hidden_ip = "1.2.3".into();
    out.push(bad(
        "invalid-hidden-ip",
        doc(&[v1.clone(), entry(Some(&v1), sign(bad_ip, &ADMIN, 2), None)]),
        "Invalid",
    ));
    out.push(bad(
        "not-first",
        doc(&[entry(None, sign(base(0, &ADMIN), &ADMIN, 2), None)]),
        "NotFirst",
    ));
    // A config of its parent's version. Entries of one version are ordered by id, so the config is varied (by a nick
    // jupe) until its entry sorts after v1's: otherwise the chain is refused as not canonical before the version
    // is looked at.
    let same_version = (0..)
        .map(|i| {
            let mut c = with_leaf(base(1, &ADMIN));
            if i > 0 {
                c.nick_jupes = vec![format!("Same{i}")];
            }
            entry(Some(&v1), sign(c, &ADMIN, 2), None)
        })
        .find(|e| e.id() > v1.id())
        .expect("a variant sorts after v1");
    out.push(bad(
        "not-newer",
        doc(&[v1.clone(), same_version]),
        "NotNewer",
    ));
    out.push(bad(
        "too-many-votes",
        doc(&[
            v1.clone(),
            entry(Some(&v1), sign(base(2, &ADMIN), &ADMIN, 3), None),
        ]),
        "TooManyVotes",
    ));
    out.push(bad(
        "no-majority",
        doc(&[
            v1.clone(),
            entry(Some(&v1), sign(base(2, &ADMIN), &ADMIN, 1), None),
        ]),
        "NoMajority",
    ));

    // Malformed JSON: refused before verification.
    let mut d = doc(&linear());
    let key = signed_mut(&mut d["chain"][0])["config"]["admin_key"]
        .as_str()
        .expect("key")
        .to_uppercase();
    signed_mut(&mut d["chain"][0])["config"]["admin_key"] = json!(key);
    out.push(bad("parse-uppercase-key", d, "parse"));
    let mut d = doc(&linear());
    signed_mut(&mut d["chain"][0])["config"]["features"]["no_such_feature"] = json!(true);
    out.push(bad("parse-unknown-feature", d, "parse"));
    let mut d = doc(&linear());
    signed_mut(&mut d["chain"][0])["signature"][0] = json!(256);
    out.push(bad("parse-signature-byte", d, "parse"));
    let mut d = doc(&linear());
    signed_mut(&mut d["chain"][0])["config"]["members"][0]["role"] = json!("Hub");
    out.push(bad("parse-role-case", d, "parse"));
    out.push(bad("parse-no-chain", json!({ "entries": [] }), "parse"));

    // Registration checks.
    out.push(ok(
        "checks-dronecheck",
        doc(&with_checks(vec![dronecheck()])),
    ));
    out.push(ok("checks-verify", doc(&with_checks(vec![verify_check()]))));
    out.push(ok("checks-custom", doc(&with_checks(vec![custom_check()]))));
    out.push(ok(
        "checks-several",
        doc(&with_checks(vec![
            custom_check(),
            dronecheck(),
            verify_check(),
            reg_check("z", "a.b", CheckKind::Custom, Some("Z :{realname}")),
        ])),
    ));
    out.push(ok("checks-p10", doc(&rich_checks())));
    out.push(ok("checks-merge", doc(&merge_checks())));
    // Hand-written JSON: a check's defaults left out (a built-in kind's query too).
    let mut d = doc(&with_checks(vec![dronecheck()]));
    let check = &mut signed_mut(&mut d["chain"][1])["config"]["registration_checks"][0];
    for key in [
        "hold",
        "timeout_ms",
        "wait_for_sasl",
        "on_unreachable",
        "query",
    ] {
        check
            .as_object_mut()
            .expect("check object")
            .remove(key)
            .expect("key present");
    }
    out.push(ok("checks-defaults-omitted", d));
    let mut d = doc(&with_checks(vec![dronecheck(), verify_check()]));
    signed_mut(&mut d["chain"][1])["config"]["registration_checks"][1]["timeout_ms"] = json!(101);
    out.push(bad("checks-tampered", d, "BadSignature"));
    let mut bad_name = dronecheck();
    bad_name.name = "Limits".into();
    out.push(bad(
        "checks-invalid-name",
        doc(&with_checks(vec![bad_name])),
        "Invalid",
    ));
    let mut d = doc(&with_checks(vec![dronecheck()]));
    signed_mut(&mut d["chain"][1])["config"]["registration_checks"][0]["kind"] =
        json!("Dronecheck");
    out.push(bad("checks-parse-kind-case", d, "parse"));

    // S-lines: the `[sline]` table.
    out.push(ok(
        "sline",
        doc(&with_sline(sline_table(60, true), Vec::new())),
    ));
    out.push(ok(
        "sline-checks",
        doc(&with_sline(
            sline_table(30, false),
            vec![dronecheck(), verify_check()],
        )),
    ));
    out.push(ok("sline-p10", doc(&rich_sline())));
    // Hand-written JSON: the timeout settings left out (ircu2's defaults, 60 s and blocking).
    let mut d = doc(&with_sline(sline_table(60, true), Vec::new()));
    let table = &mut signed_mut(&mut d["chain"][1])["config"]["sline"];
    for key in ["hold_timeout", "hold_timeout_block"] {
        table
            .as_object_mut()
            .expect("sline object")
            .remove(key)
            .expect("key present");
    }
    out.push(ok("sline-defaults-omitted", d));
    let mut d = doc(&with_sline(sline_table(60, true), Vec::new()));
    signed_mut(&mut d["chain"][1])["config"]["sline"]["hold_timeout_block"] = json!(false);
    out.push(bad("sline-tampered", d, "BadSignature"));
    out.push(bad(
        "sline-invalid-timeout",
        doc(&with_sline(sline_table(0, true), Vec::new())),
        "Invalid",
    ));
    let mut d = doc(&with_sline(sline_table(60, true), Vec::new()));
    // The spam filter is a service member's `sline` scope; a `server` key in the table is unknown.
    signed_mut(&mut d["chain"][1])["config"]["sline"]["server"] = json!("x.y");
    out.push(bad("sline-parse-unknown-key", d, "parse"));
    // Service members: role `service` and `[[service]]` grants.
    out.push(ok("services", doc(&with_services(Vec::new()))));
    out.push(ok(
        "services-checks",
        doc(&with_services(vec![reg_check(
            "drones",
            "x.example.net",
            CheckKind::Dronecheck,
            None,
        )])),
    ));
    // Hand-written JSON: a grant's defaults left out (here none of them is set).
    let mut c = with_leaf(base(2, &ADMIN));
    add_service(&mut c);
    c.services[0] = ServiceGrant::new("x.example.net", &[Scope::Pseudo]);
    let mut d = doc(&linear_chain(vec![
        sign(base(1, &ADMIN), &ADMIN, 2),
        sign(c, &ADMIN, 2),
    ]));
    let grant = &mut signed_mut(&mut d["chain"][1])["config"]["services"][0];
    for key in [
        "nicks",
        "max_pseudo_users",
        "umodes",
        "gline_max_ms",
        "oper_classes",
    ] {
        grant
            .as_object_mut()
            .expect("grant object")
            .remove(key)
            .expect("key present");
    }
    out.push(ok("services-defaults-omitted", d));
    let mut d = doc(&with_services(Vec::new()));
    signed_mut(&mut d["chain"][1])["config"]["services"][0]["max_pseudo_users"] = json!(9);
    out.push(bad("services-tampered", d, "BadSignature"));
    let mut c = with_leaf(base(2, &ADMIN));
    add_service(&mut c);
    c.members[3].votes = 1;
    out.push(bad(
        "services-invalid-votes",
        doc(&linear_chain(vec![
            sign(base(1, &ADMIN), &ADMIN, 2),
            sign(c, &ADMIN, 2),
        ])),
        "Invalid",
    ));
    let mut d = doc(&with_services(Vec::new()));
    signed_mut(&mut d["chain"][1])["config"]["services"][0]["scopes"][0] = json!("Pseudo");
    out.push(bad("services-parse-unknown-scope", d, "parse"));
    // A user `OPMODE` grant: `user.opmode` with `oper_classes` of the config, the first the default; an empty list
    // (at rules 1, the rules the cases are verified at), a name that is no class and a class named twice are refused.
    let opmode_chain = |classes: &[&str]| {
        let mut c = with_leaf(base(2, &ADMIN));
        add_service(&mut c);
        c.services[0].scopes = c.services[0].scopes.with(Scope::UserOpmode);
        c.services[0].oper_classes = classes.iter().map(|c| c.to_string()).collect();
        doc(&linear_chain(vec![
            sign(base(1, &ADMIN), &ADMIN, 2),
            sign(c, &ADMIN, 2),
        ]))
    };
    out.push(ok("services-opmode", opmode_chain(&["helper"])));
    out.push(ok(
        "services-opmode-classes",
        opmode_chain(&["oper", "admin", "helper"]),
    ));
    out.push(bad(
        "services-opmode-no-class",
        opmode_chain(&[]),
        "Invalid",
    ));
    out.push(bad(
        "services-opmode-unknown-class",
        opmode_chain(&["helper", "nope"]),
        "Invalid",
    ));
    out.push(bad(
        "services-opmode-duplicate-class",
        opmode_chain(&["helper", "admin", "helper"]),
        "Invalid",
    ));
    // Pseudo-users shown as operators (`o` in `umodes`) and joining past the channel checks (`channel.join`); `z` is
    // never grantable.
    let umodes_chain = |umodes: &str| {
        let mut c = with_leaf(base(2, &ADMIN));
        add_service(&mut c);
        c.services[0].scopes = c.services[0].scopes.with(Scope::ChannelJoin);
        c.services[0].umodes = umodes.into();
        doc(&linear_chain(vec![
            sign(base(1, &ADMIN), &ADMIN, 2),
            sign(c, &ADMIN, 2),
        ]))
    };
    out.push(ok("services-pseudo-oper-join", umodes_chain("odik")));
    out.push(bad(
        "services-umodes-not-grantable",
        umodes_chain("dikz"),
        "Invalid",
    ));
    // The spam filter: a service member with `sline` (and the 25 scopes of rules version 1) beside an `[sline]`
    // table; two members holding `sline` are refused.
    out.push(ok(
        "services-sline",
        doc(&with_spam_filter(false, RULES_1_SCOPES)),
    ));
    out.push(bad(
        "services-sline-twice",
        doc(&with_spam_filter(true, RULES_1_SCOPES)),
        "Invalid",
    ));
    // Every scope, rules version 2's `channel.ts` and `user.tls.fingerprint` included.
    out.push(ok(
        "services-every-scope",
        doc(&with_spam_filter(false, &ircu3_core::service::SCOPES)),
    ));
    // Gateway members: rich v2 as a first config verifies; a gateway with votes, one linked to a leaf, and a `p10`
    // table without uplinks are refused.
    let gateway_chain = |f: &dyn Fn(&mut NetConfig)| {
        let mut c = rich()
            .last()
            .and_then(|e| match e {
                ChainEntry::Signed { signed, .. } => Some(signed.config.clone()),
                ChainEntry::Merged { .. } => None,
            })
            .expect("rich v2");
        c.version = 1;
        f(&mut c);
        doc(&linear_chain(vec![sign(c, &ADMIN, 3)]))
    };
    out.push(ok("gateway", gateway_chain(&|_| {})));
    out.push(bad(
        "gateway-invalid-votes",
        gateway_chain(&|c| c.members[3].votes = 1),
        "Invalid",
    ));
    out.push(bad(
        "gateway-invalid-link",
        gateway_chain(&|c| c.links.push(link("gw7.example.net", "Leaf.EU.example.net"))),
        "Invalid",
    ));
    out.push(bad(
        "gateway-invalid-uplinks",
        gateway_chain(&|c| {
            if let Some(p10) = c.p10.as_mut() {
                p10.uplinks.clear();
            }
        }),
        "Invalid",
    ));
    out
}

/// The scopes of rules version 1, the first 25 bits.
const RULES_1_SCOPES: &[Scope] = ircu3_core::service::SCOPES.split_at(25).0;

/// linear whose v2 adds leaf1, the service member `x.example.net` holding `scopes` (the spam filter's `sline`
/// among them, `user.opmode` with class `oper`) and an `[sline]` table; with `twice` a second service member
/// `y.example.net` also holds `sline`.
fn with_spam_filter(twice: bool, scopes: &[Scope]) -> Vec<ChainEntry> {
    let mut c = with_leaf(base(2, &ADMIN));
    add_service(&mut c);
    c.services[0].scopes = Scopes::of(scopes);
    c.services[0].oper_classes = vec!["oper".into()];
    c.sline = Some(sline_table(30, true));
    if twice {
        let mut y = member(901, "y.example.net", NetRole::Service, 0, 'f');
        y.address = None;
        c.members.push(y);
        c.links.push(link("y.example.net", "hub1"));
        c.services
            .push(ServiceGrant::new("y.example.net", &[Scope::Sline]));
    }
    linear_chain(vec![sign(base(1, &ADMIN), &ADMIN, 2), sign(c, &ADMIN, 2)])
}

/// What the verifier makes of `case`: the manifest entry.
fn outcome(case: &Case, bytes: &[u8]) -> (Value, &'static str) {
    let chain = match parse_chain(bytes) {
        Ok(c) => c,
        Err(_) => {
            return (
                json!({ "ok": false, "error": { "kind": "parse" } }),
                "parse",
            );
        }
    };
    match verify_at(&chain, &case.root, ircu3_core::rules::INITIAL_RULES) {
        Ok(v) => {
            let mut m = json!({
                "ok": true,
                "network": v.head.name,
                "head_version": v.head.version,
                "head_id": hex::encode(v.head_id.0),
                "head_hash": hex::encode(encoding::canonical_hash(&v.head)),
                "next_admin_key": hex::encode(v.head.admin_key),
                "signed": v.signed,
                "merged": v.merged,
            });
            match member_pins(&v.head, PinsFormat::Json) {
                Ok(pins) => {
                    let pins: Value = serde_json::from_str(&pins).expect("pins JSON");
                    m["pins"] = pins["irc"]["member_pins"].clone();
                }
                Err(_) => m["pins_error"] = json!("duplicate pin"),
            }
            (m, "ok")
        }
        Err(VerifyError::Empty) => (
            json!({ "ok": false, "error": { "kind": "empty" } }),
            "empty",
        ),
        Err(VerifyError::WrongRoot { index, .. }) => (
            json!({ "ok": false, "error": { "kind": "wrong_root", "index": index } }),
            "wrong_root",
        ),
        Err(VerifyError::Chain(e)) => {
            let (tag, detail) = match e.rejection {
                Rejection::Invalid(why) => ("Invalid", Some(why)),
                Rejection::NotFirst => ("NotFirst", None),
                Rejection::NotNewer => ("NotNewer", None),
                Rejection::BadSignature => ("BadSignature", None),
                Rejection::TooManyVotes => ("TooManyVotes", None),
                Rejection::NoMajority => ("NoMajority", None),
                Rejection::BadQuorum => ("BadQuorum", None),
                Rejection::BadParent => ("BadParent", None),
                Rejection::NotCanonical => ("NotCanonical", None),
                Rejection::BadMerge => ("BadMerge", None),
                Rejection::WrongRoot => ("WrongRoot", None),
                Rejection::OtherNetwork => ("OtherNetwork", None),
            };
            let mut err = json!({ "kind": "chain", "index": e.index, "rejection": tag });
            if let Some(d) = detail {
                err["detail"] = json!(d);
            }
            (json!({ "ok": false, "error": err }), tag)
        }
    }
}

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/netchain")
}

/// The files of every case and the manifest, by file name.
fn generate() -> Vec<(String, String)> {
    let mut files = Vec::new();
    let mut manifest = Vec::new();
    for case in cases() {
        let body = format!(
            "{}\n",
            serde_json::to_string_pretty(&case.doc).expect("JSON")
        );
        let (mut m, tag) = outcome(&case, body.as_bytes());
        match case.expect {
            Ok(()) => assert_eq!(tag, "ok", "{}: {m}", case.name),
            Err(want) => assert_eq!(tag, want, "{}: {m}", case.name),
        }
        let file = format!("{}.json", case.name);
        let entry = m.as_object_mut().expect("object");
        entry.insert("name".into(), json!(case.name));
        entry.insert("file".into(), json!(file));
        entry.insert("root".into(), json!(hex::encode(case.root)));
        manifest.push(m);
        files.push((file, body));
    }
    let manifest = json!({
        "comment": "Generated by ircu3 crates/host/src/netverify/vectors.rs: each file verified with \
                    `ircd network verify --admin-key <root>`; `ok` cases give the head and the member pins \
                    (`--member-pins json`), the others the error.",
        "cases": manifest,
    });
    files.push((
        "cases.json".into(),
        format!(
            "{}\n",
            serde_json::to_string_pretty(&manifest).expect("JSON")
        ),
    ));
    files.push((
        "checks.json".into(),
        format!(
            "{}\n",
            serde_json::to_string_pretty(&checks()).expect("JSON")
        ),
    ));
    files
}

/// Inputs to the field checks of `NetConfig::check` whose parsers a port must match exactly, with ircu3's verdicts:
/// `hidden_ip` (IRCu's `ipmask_parse` as `ipmask::parse_addr`), member and client addresses, the IP literal test of
/// member names (Rust's `IpAddr` parser) and nick jupes.
fn checks() -> Value {
    let ips = [
        "127.0.0.1",
        "1.2.3",
        "1.2.3.4.5",
        "256.1.1.1",
        "01.2.3.4",
        "1.2.3.04",
        "a.b.c.d",
        "1..2.3",
        ".1.2.3",
        "1.2.3.4.",
        "::",
        "::1",
        "1::",
        "::ffff:10.0.0.1",
        "1:2:3:4:5:6:7:8",
        "1:2:3:4:5:6:7:8:",
        "1:2:3:4:5:6:7",
        "1:2:3:4:5:6:1.2.3.4",
        "1:2:3:4:5:6:7:1.2.3.4",
        ":::",
        ":1::",
        "1:::2",
        "12345::",
        "fe80::1%eth0",
        "FE80::ABCD",
        "::1.2.3.4",
        "1::2::3",
        "",
        " 1.2.3.4",
        "1.2.3.4 ",
        "[::1]",
        "0.0.0.0",
        "1:2::3:.4",
        "1:2:3:4:5:6:7::",
        "::2:3:4:5:6:7:8",
        "1.2.3.4/32",
        "1.2.*",
    ];
    let addresses = [
        "hub1:7000",
        "hub1:+7000",
        "hub1:0",
        "hub1:65535",
        "hub1:65536",
        ":7000",
        "hub1",
        "hub1:",
        "hub 1:7000",
        "hub1:7000\t",
        "[::1]:7000",
        "::1:7000",
        "hub1:07000",
        "h\u{a0}b:1",
        "hub1:7000,x:1",
        ":a:7000",
        "a:-1",
        "a:++1",
        "\u{e9}t\u{e9}:6697",
    ];
    let names = [
        "1.2.3.4",
        "01.2.3.4",
        "::1",
        "fe80::1%eth0",
        "hub1",
        "1.2.3",
        "::ffff:1.2.3.4",
        "1:2:3:4:5:6:7:8",
        "256.0.0.1",
        "0x1.2.3.4",
        "1.2.3.4.",
    ];
    let jupes = [
        "X",
        "",
        "abcdefghijklmno",
        "abcdefghijklmnop",
        "a,b",
        "a b",
        "a\u{7}",
        "\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}",
        "\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}",
        "a\u{85}",
    ];
    let table = |inputs: &[&str], f: &dyn Fn(&str) -> bool| -> Value {
        Value::Array(
            inputs
                .iter()
                .map(|s| json!({ "input": s, "ok": f(s) }))
                .collect(),
        )
    };
    json!({
        "hidden_ip": table(&ips, &|s| ircu3_core::ipmask::parse_addr(s).is_some()),
        "address": table(&addresses, &|s| ircu3_core::netconfig::address_ok(s)),
        "client_address": table(&addresses, &|s| ircu3_core::netconfig::client_address_ok(s)),
        "ip_literal_name": table(&names, &|s| s.parse::<std::net::IpAddr>().is_ok()),
        "nick_jupe": table(&jupes, &|s| ircu3_core::netconfig::nick_jupe_ok(s)),
    })
}

#[test]
fn netchain_vectors_are_current_and_verify_as_recorded() {
    let files = generate();
    let dir = dir();
    if std::env::var_os("IRCU3_WRITE_NETCHAIN_VECTORS").is_some() {
        std::fs::create_dir_all(&dir).expect("mkdir");
        for (name, body) in &files {
            std::fs::write(dir.join(name), body).expect("write");
        }
    }
    let names: BTreeSet<String> = std::fs::read_dir(&dir)
        .expect("testdata/netchain (IRCU3_WRITE_NETCHAIN_VECTORS=1 writes it)")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    let want: BTreeSet<String> = files.iter().map(|(n, _)| n.clone()).collect();
    assert_eq!(names, want, "stale files in {}", dir.display());
    for (name, body) in &files {
        let committed = std::fs::read_to_string(dir.join(name)).expect("read");
        assert!(
            committed == *body,
            "{name} differs from the generator; regenerate with IRCU3_WRITE_NETCHAIN_VECTORS=1"
        );
    }
    // The committed files, independently of the generator: every case as recorded.
    let manifest: Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("cases.json")).expect("read"))
            .expect("manifest");
    let cases = manifest["cases"].as_array().expect("cases");
    assert!(cases.len() >= 30);
    for want in cases {
        let file = want["file"].as_str().expect("file");
        let bytes = std::fs::read(dir.join(file)).expect("case file");
        let root = parse_root_key(want["root"].as_str().expect("root")).expect("root");
        let case = Case {
            name: "",
            doc: Value::Null,
            root,
            expect: Ok(()),
        };
        let (mut got, _) = outcome(&case, &bytes);
        for k in ["name", "file", "root"] {
            got[k] = want[k].clone();
        }
        assert_eq!(&got, want, "{file}");
    }
    // The merges really are merges, and chain_head_id names the last entry.
    let (m, _, _) = merge_split();
    assert!(matches!(m.last(), Some(ChainEntry::Merged { .. })));
    assert_eq!(chain_head_id(&m), m.last().map(ChainEntry::id));
}

/// The vectors are rules-1 outcomes: `services-opmode-no-class` is refused there, and verifies from rules 2
/// (`rules::OPMODE_WITHOUT_CLASS_RULES`), as `ircd network verify` checks it at the highest rules version this build
/// applies.
#[test]
fn opmode_without_class_verifies_from_rules_2() {
    let bytes = std::fs::read(dir().join("services-opmode-no-class.json")).expect("case file");
    let chain = parse_chain(&bytes).expect("parses");
    let root = public_key(&ADMIN);
    assert!(matches!(
        verify_at(&chain, &root, ircu3_core::rules::INITIAL_RULES),
        Err(VerifyError::Chain(_))
    ));
    let v = verify_at(&chain, &root, ircu3_core::rules::OPMODE_WITHOUT_CLASS_RULES)
        .expect("verifies at rules 2");
    assert!(v.head.services[0].oper_classes.is_empty());
    assert_eq!(
        verify(&chain, &root).map(|v| v.head),
        Ok(v.head),
        "verify is at the highest rules version this build applies"
    );
}
