use super::*;
use crate::snomask::{SNO_CONNEXIT, SNO_MESH, SNO_NETWORK};
use ircu3_core::ids::{Generation, Incarnation, OriginId, ServerId};
use ircu3_core::oper::OperGrant;
use ircu3_core::state::User;
use serde::Serialize;

fn grant(class: &str) -> OperGrant {
    OperGrant::Oper {
        class: class.into(),
        scope: None,
        entry: "admin".into(),
        node: ServerId(1),
    }
}

fn status(class: &str) -> LocalModes {
    LocalModes {
        oper: Some(grant(class)),
        ..LocalModes::default()
    }
}

fn replicated(oper: Option<OperGrant>) -> User {
    User {
        nick: "alice".into(),
        ident: "~al".into(),
        host: "host".into(),
        owner: OriginId {
            server: ServerId(1),
            incarnation: Incarnation(1),
        },
        generation: Generation(0),
        realname: String::new(),
        account: None,
        away: None,
        channels: Default::default(),
        invisible: false,
        nick_ts: ircu3_core::hlc::Stamp::ZERO,
        hydra: None,
        ip: String::new(),
        umodes: Default::default(),
        oper,
        silence: Vec::new(),
        resume: None,
        bot: false,
        account_meta: Default::default(),
        connected_ms: 0,
    }
}

/// The operator grant is the replicated `User.oper`, whatever the connection holds.
#[test]
fn oper_grant_is_the_replicated_one() {
    let user = replicated(Some(grant("helper")));
    assert_eq!(oper_grant(Some(&user)), Some(&grant("helper")));
    assert_eq!(oper_grant(Some(&replicated(None))), None);
    assert_eq!(oper_grant(None), None);
}

/// A hot-reload blob of a build before operator classes (the `OperStatus {name, global, privs}`) reads as no grant;
/// the rest of the modes read as written.
#[test]
fn an_old_oper_status_reads_as_no_grant() {
    #[derive(Serialize)]
    struct OldStatus {
        name: String,
        global: bool,
        privs: std::collections::BTreeMap<String, bool>,
    }
    #[derive(Serialize)]
    struct OldModes {
        oper: Option<OldStatus>,
        wallops: bool,
        servnotice: bool,
        debug: bool,
        snomask: u32,
    }
    let old = OldModes {
        oper: Some(OldStatus {
            name: "admin".into(),
            global: true,
            privs: Default::default(),
        }),
        wallops: true,
        servnotice: true,
        debug: false,
        snomask: 5,
    };
    let bytes = rmp_serde::to_vec_named(&old).expect("encode");
    let back: LocalModes = rmp_serde::from_slice(&bytes).expect("decode");
    assert_eq!(back.oper, None);
    assert!(back.wallops && back.servnotice && back.snomask == 5);
    let now = status("oper");
    let bytes = rmp_serde::to_vec_named(&now).expect("encode");
    assert_eq!(
        rmp_serde::from_slice::<LocalModes>(&bytes).expect("decode"),
        now
    );
}

fn block(hosts: &[&str]) -> OperBlock {
    OperBlock {
        name: "admin".into(),
        password_hash: "x".into(),
        hosts: hosts.iter().map(|h| h.to_string()).collect(),
        class: "oper".into(),
        scope: None,
        cert_sha256: Vec::new(),
    }
}

fn words(s: &str) -> Vec<String> {
    s.split(' ').map(str::to_string).collect()
}

fn ip(s: &str) -> Option<IpAddr> {
    s.parse().ok()
}

#[test]
fn host_masks_match_user_host_and_cidr() {
    let b = block(&["*@*.example.org", "~op@192.0.2.0/24", "2001:db8::/32"]);
    assert!(b.matches_host("~al", "shell.EXAMPLE.org", ip("203.0.113.1")));
    assert!(b.matches_host("~op", "nowhere", ip("192.0.2.77")));
    assert!(
        !b.matches_host("~al", "nowhere", ip("192.0.2.77")),
        "user part"
    );
    assert!(
        b.matches_host("anyone", "nowhere", ip("2001:db8::1")),
        "bare host"
    );
    assert!(!b.matches_host("~al", "nowhere", ip("198.51.100.1")));
    assert!(
        !b.matches_host("~op", "nowhere", None),
        "IP mask needs an IP"
    );
    assert!(block(&["*@*"]).matches_host("u", "h", None));
}

#[test]
fn find_block_matches_name_case_insensitively_then_host() {
    let mut other = block(&["*@trusted.example"]);
    other.name = "Admin".into();
    other.class = "admin".into();
    let blocks = vec![other, block(&["*@*"])];
    let b = find_block(&blocks, "ADMIN", "~u", "trusted.example", None).expect("first");
    assert_eq!(b.class, "admin");
    let b = find_block(&blocks, "admin", "~u", "elsewhere", None).expect("second");
    assert_eq!(b.class, "oper");
    assert!(find_block(&blocks, "root", "~u", "elsewhere", None).is_none());
}

#[test]
fn fingerprints_compare_hex_without_case_or_colons() {
    let mut b = block(&["*@*"]);
    assert!(b.fingerprint_ok(None), "no fingerprint required");
    b.cert_sha256 = vec!["AB:CD:01".into(), "ef02".into()];
    assert!(b.fingerprint_ok(Some("abcd01")));
    assert!(b.fingerprint_ok(Some("EF02")), "any one of the list");
    assert!(!b.fingerprint_ok(Some("abcd02")));
    assert!(!b.fingerprint_ok(None), "a required second factor");
}

#[test]
fn debug_redacts_secrets() {
    let d = format!("{:?}", block(&["*@*"]));
    assert!(!d.contains("\"x\""), "{d}");
    let r = OperRequest {
        password: "secret".into(),
        password_hash: "$argon2id$".into(),
    };
    let d = format!("{r:?}");
    assert!(!d.contains("secret") && !d.contains("argon2"), "{d}");
}

#[test]
fn mode_strings_follow_ircus_list_order() {
    let all = Umodes {
        oper: true,
        invisible: true,
        wallops: true,
        servnotice: true,
        debug: true,
    };
    assert_eq!(all.to_mode_string(), "+oiwsg");
    assert_eq!(Umodes::default().to_mode_string(), "+");
    let before = Umodes {
        invisible: true,
        ..Umodes::default()
    };
    let after = Umodes {
        invisible: false,
        ..all
    };
    assert_eq!(umode_change(&before, &after), "+o-i+wsg");
    assert_eq!(umode_change(&after, &after), "");
}

#[test]
fn users_cannot_set_o_or_get_s_and_g_without_being_operators() {
    let out = set_user_mode(Umodes::default(), 0, &words("+oOswgi"));
    assert_eq!(
        out.after,
        Umodes {
            invisible: true,
            wallops: true,
            ..Umodes::default()
        }
    );
    assert_eq!(out.snomask, 0);
    assert_eq!(out.unknown, vec!['O'], "no local operators");
}

#[test]
fn unknown_flags_are_listed_in_order() {
    let out = set_user_mode(Umodes::default(), 0, &words("+xq-z"));
    assert_eq!(out.unknown, vec!['x', 'q', 'z']);
}

fn oper() -> Umodes {
    Umodes {
        oper: true,
        wallops: true,
        servnotice: true,
        debug: true,
        ..Umodes::default()
    }
}

#[test]
fn operators_set_masks() {
    // A mask word after the `s` word sets, adds or removes.
    let out = set_user_mode(oper(), SNO_OPERDEFAULT, &words("+s 1024"));
    assert_eq!((out.snomask, out.show_snomask), (1024, true));
    let out = set_user_mode(oper(), 1024, &words("+s +16384"));
    assert_eq!(out.snomask, 1024 | SNO_CONNEXIT);
    let out = set_user_mode(oper(), 1024 | SNO_CONNEXIT, &words("-s 1024"));
    assert_eq!(out.snomask, SNO_CONNEXIT);
    assert!(out.after.servnotice);
    // `+s` alone: the operator default, no 008.
    let out = set_user_mode(oper(), 1, &words("+s"));
    assert_eq!((out.snomask, out.show_snomask), (SNO_OPERDEFAULT, false));
    // `-s` alone clears.
    let out = set_user_mode(oper(), 1, &words("-s"));
    assert_eq!(out.snomask, 0);
    assert!(!out.after.servnotice);
    // The mask word is consumed even when other letters follow the `s`.
    let out = set_user_mode(oper(), 0, &words("+sw-g 1048576"));
    assert_eq!(out.snomask, SNO_MESH);
    assert!(out.after.wallops && !out.after.debug);
    assert!(out.unknown.is_empty());
}

#[test]
fn users_keep_only_user_bits() {
    let user = Umodes {
        servnotice: true,
        ..Umodes::default()
    };
    let out = set_user_mode(user, SNO_NETWORK, &words("+s +16384"));
    assert_eq!(out.snomask, SNO_NETWORK, "connexit is operator-only");
    assert!(!out.show_snomask || out.snomask != 0);
}

#[test]
fn deoper_drops_o_and_the_operator_bits_and_o_capital_is_unknown() {
    let out = set_user_mode(oper(), SNO_OPERDEFAULT | SNO_CONNEXIT, &words("-o"));
    assert!(!out.after.any_oper());
    assert_eq!(
        out.snomask, SNO_OPERDEFAULT,
        "connexit dropped, the rest kept"
    );
    assert!(out.after.servnotice && out.after.wallops && out.after.debug);
    let out = set_user_mode(oper(), 1, &words("-O"));
    assert!(out.after.any_oper(), "-O is no mode");
    assert_eq!(out.unknown, vec!['O']);
}
