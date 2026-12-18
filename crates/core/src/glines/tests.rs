use std::collections::{BTreeMap, BTreeSet};

use proptest::prelude::*;

use super::*;
use crate::hlc::Stamp;
use crate::ids::{Incarnation, ServerId};
use crate::rules::mask_matches_casefold;

const DAY: u64 = 86_400_000;
const T0: u64 = 100 * DAY;

fn stamp(wall_ms: u64) -> Stamp {
    Stamp {
        wall_ms,
        counter: 0,
        server: ServerId(1),
        incarnation: Incarnation(1),
    }
}

/// The matcher without the index, straight from the records: the reference.
fn reference_matches(gline: &Gline, user: &User) -> bool {
    if gline.badchan {
        return false;
    }
    if gline.realname {
        let mask = gline.user.get(2..).unwrap_or_default();
        return mask_matches_casefold(mask, &user.realname);
    }
    if !mask_matches_casefold(&gline.user, &user.ident) {
        return false;
    }
    match (&gline.addr, ipmask::parse_addr(&user.ip), &gline.host) {
        (Some(m), Some(ip), _) => m.contains(&ip),
        (_, _, Some(h)) => mask_matches_casefold(h, &user.host),
        (_, _, None) => false,
    }
}

fn reference_matches_channel(gline: &Gline, name: &str) -> bool {
    gline.badchan && mask_matches_casefold(&gline.user, name)
}

/// The linear scan the index replaces: `find` over the map in key order.
fn reference_find_user<'a>(
    map: &'a BTreeMap<String, Gline>,
    user: &User,
    now: u64,
) -> Option<&'a String> {
    map.iter()
        .find(|(_, g)| rules::gline_active(g, now) && reference_matches(g, user))
        .map(|(k, _)| k)
}

fn reference_find_channel<'a>(
    map: &'a BTreeMap<String, Gline>,
    name: &str,
    now: u64,
) -> Option<&'a String> {
    map.iter()
        .find(|(_, g)| reference_matches_channel(g, name) && rules::gline_active(g, now))
        .map(|(k, _)| k)
}

fn user(ident: &str, host: &str, ip: &str, realname: &str) -> User {
    User {
        nick: "n".into(),
        ident: ident.into(),
        host: host.into(),
        owner: crate::ids::OriginId {
            server: ServerId(1),
            incarnation: Incarnation(1),
        },
        generation: crate::ids::Generation(0),
        realname: realname.into(),
        account: None,
        away: None,
        channels: Default::default(),
        invisible: false,
        nick_ts: Stamp::ZERO,
        hydra: None,
        ip: ip.into(),
        umodes: Default::default(),
        oper: None,
        silence: Vec::new(),
        resume: None,
        bot: false,
        account_meta: Default::default(),
        connected_ms: 0,
    }
}

/// Every lookup of `glines` at `now` equals the reference scan of its map.
fn assert_lookups(glines: &Glines, users: &[User], channels: &[String], now: u64) {
    let map: &BTreeMap<String, Gline> = glines;
    for u in users {
        assert_eq!(
            glines.find_user(u, now).map(|(k, _)| k),
            reference_find_user(map, u, now),
            "user {}@{} ip {:?} realname {:?} at {now}",
            u.ident,
            u.host,
            u.ip,
            u.realname
        );
        for g in map.values() {
            assert_eq!(rules::gline_matches(g, u), reference_matches(g, u));
        }
    }
    for name in channels {
        assert_eq!(
            glines.find_channel(name, now).map(|(k, _)| k),
            reference_find_channel(map, name, now),
            "channel {name} at {now}"
        );
    }
}

fn ident() -> impl Strategy<Value = String> {
    prop::sample::select(vec![
        "*", "~u1", "~U1", "u1", "~u?", "*1", "~*", "U[1]", "u{1}", "x*y", "é", "É*", "x\\\\1y",
        "x|1y",
    ])
    .prop_map(String::from)
}

fn host() -> impl Strategy<Value = String> {
    prop::sample::select(vec![
        "a.example",
        "A.Example",
        "b.a.example",
        "x.b.a.example",
        "a.EXAMPLE",
        "c.example",
        "[a].example",
        "{a}.example",
        "host",
        "10.0.0.1",
        "2001:db8::1",
        "é.example",
        "a\\b.example",
    ])
    .prop_map(String::from)
}

fn host_mask() -> impl Strategy<Value = String> {
    prop_oneof![
        host(),
        prop::sample::select(vec![
            "*",
            "*.example",
            "*.a.example",
            "*.A.EXAMPLE",
            "*a.example",
            "?.example",
            "*.b.*",
            "b.*",
            "*.",
            "**.example",
            "*example",
            "*.[a].example",
            "*.é.example",
            "a\\\\b.example",
            "*.a\\\\b.example",
            "a|b.example",
            "\\*.example",
        ])
        .prop_map(String::from),
    ]
}

fn ip_mask() -> impl Strategy<Value = String> {
    prop_oneof![
        (0u8..4, 0u8..4).prop_map(|(c, d)| format!("10.0.{c}.{d}")),
        (
            0u8..4,
            prop::sample::select(vec![8u8, 16, 23, 24, 30, 31, 32])
        )
            .prop_map(|(c, b)| format!("10.0.{c}.0/{b}")),
        Just("10.0.*".to_string()),
        Just("10.*".to_string()),
        (0u8..4).prop_map(|d| format!("2001:db8::{d}")),
        prop::sample::select(vec![0u8, 1, 16, 32, 64, 96, 104, 127, 128])
            .prop_map(|b| format!("2001:db8::/{b}")),
        Just("2001:db8:*".to_string()),
        Just("::ffff:10.0.0.0/120".to_string()),
        Just("0.0.0.0/0".to_string()),
    ]
}

/// A G-line mask of any kind: `user@host`, `user@ip`, a bare host, `$R`, BADCHAN.
fn mask() -> impl Strategy<Value = String> {
    prop_oneof![
        4 => (ident(), host_mask()).prop_map(|(u, h)| format!("{u}@{h}")),
        4 => (ident(), ip_mask()).prop_map(|(u, h)| format!("{u}@{h}")),
        1 => host_mask(),
        1 => prop::sample::select(vec!["$R*bot*", "$RReal*", "$Rreal name", "$R*", "$R?eal*"])
            .prop_map(String::from),
        1 => prop::sample::select(vec!["#a", "#A", "#a*", "#[x]", "#{x}", "&b", "#*", "#a?", "#é", "#a\\\\b", "#a\\*"])
            .prop_map(String::from),
    ]
}

fn ip() -> impl Strategy<Value = String> {
    prop_oneof![
        (0u8..4, 0u8..4).prop_map(|(c, d)| format!("10.0.{c}.{d}")),
        (0u8..4).prop_map(|d| format!("2001:db8::{d}")),
        Just("2001:db9::1".to_string()),
        Just("::ffff:10.0.0.1".to_string()),
        Just(String::new()),
        Just("bogus".to_string()),
    ]
}

fn a_user() -> impl Strategy<Value = User> {
    (
        prop::sample::select(vec![
            "u1", "~u1", "~U1", "U{1}", "x1y", "é", "other", "x\\1y",
        ]),
        host(),
        ip(),
        prop::sample::select(vec!["Real Name", "a bot here", "real name", "", "X"]),
    )
        .prop_map(|(i, h, ip, r)| user(i, &h, &ip, r))
}

/// A change: set (add or replace) a G-line from a mask with these times and activity, or remove the `n`th key.
#[derive(Debug, Clone)]
enum Op {
    Set {
        mask: String,
        expire: u64,
        lifetime: u64,
        lastmod: u64,
        active: bool,
    },
    Remove(usize),
    Deactivate(usize),
    Expire(u64),
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        8 => (mask(), 0u64..6, 0u64..8, 0u64..40, any::<bool>()).prop_map(
            |(mask, e, l, m, active)| Op::Set {
                mask,
                expire: T0 + e * DAY - DAY,
                lifetime: if l == 0 { 0 } else { T0 + l * DAY },
                lastmod: T0 - m * DAY,
                active,
            }
        ),
        1 => any::<usize>().prop_map(Op::Remove),
        1 => any::<usize>().prop_map(Op::Deactivate),
        1 => (0u64..80).prop_map(|d| Op::Expire(T0 + d * DAY)),
    ]
}

fn run_ops(glines: &mut Glines, ops: &[Op]) {
    for op in ops {
        match op {
            Op::Set {
                mask,
                expire,
                lifetime,
                lastmod,
                active,
            } => {
                if let Some(g) = rules::make_gline(
                    mask,
                    "reason",
                    *expire,
                    *lifetime,
                    *active,
                    "op",
                    stamp(*lastmod),
                ) {
                    glines.insert(g.key(), g);
                }
            }
            Op::Remove(n) => {
                if let Some(k) = glines.keys().nth(n % glines.len().max(1)).cloned() {
                    glines.remove(&k);
                }
            }
            Op::Deactivate(n) => {
                if let Some(k) = glines.keys().nth(n % glines.len().max(1)).cloned()
                    && let Some(mut g) = glines.get_mut(&k)
                {
                    g.active = !g.active;
                }
            }
            Op::Expire(now) => {
                let mut want: BTreeMap<String, Gline> = (**glines).clone();
                want.retain(|_, g| rules::gline_alive(g, *now));
                glines.retain_alive(*now);
                assert_eq!(**glines, want, "retain_alive at {now}");
            }
        }
    }
}

const CHANNELS: [&str; 11] = [
    "#a", "#A", "#ab", "#[x]", "#{X}", "&b", "#b", "#é", "#É", "#a\\b", "#a*",
];

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Index lookups equal the linear scan they replace, the matching G-line included, after any changes; and the
    /// index of the changed G-lines equals one built afresh from their map.
    #[test]
    fn index_lookups_equal_the_linear_scan(
        ops in prop::collection::vec(op(), 0..40),
        users in prop::collection::vec(a_user(), 1..12),
        nows in prop::collection::vec(0u64..10, 1..4),
    ) {
        let mut glines = Glines::new();
        run_ops(&mut glines, &ops);
        let rebuilt = Glines::from((*glines).clone());
        let channels: Vec<String> = CHANNELS.iter().map(|c| c.to_string()).collect();
        for d in nows {
            let now = T0 + d * DAY - DAY / 2;
            assert_lookups(&glines, &users, &channels, now);
            assert_lookups(&rebuilt, &users, &channels, now);
        }
    }

    /// `changed_since` names exactly the keys changed since a version, across clones.
    #[test]
    fn changed_since_names_the_changed_keys(
        before in prop::collection::vec(op(), 0..10),
        after in prop::collection::vec(op(), 0..10),
    ) {
        let mut glines = Glines::new();
        run_ops(&mut glines, &before);
        let version = glines.version();
        let snapshot: BTreeMap<String, Gline> = (*glines).clone();
        let mut later = glines.clone();
        run_ops(&mut later, &after);
        let changed = later.changed_since(version).expect("within the journal");
        for key in snapshot.keys().chain(later.keys()) {
            if snapshot.get(key) != later.get(key) {
                prop_assert!(changed.contains(key.as_str()), "{key} changed");
            }
        }
        prop_assert_eq!(glines.changed_since(version), Some(BTreeSet::new()));
        if !changed.is_empty() {
            prop_assert!(glines.changed_since(later.version()).is_none());
        }
    }
}

#[test]
fn the_first_matching_key_wins() {
    let mut glines = Glines::new();
    for mask in [
        "*@10.0.0.0/8",
        "*@*",
        "~u@10.0.0.1",
        "$R*",
        "*@a.example",
        "*@*.example",
    ] {
        let g = rules::make_gline(mask, "r", T0 + DAY, 0, true, "op", stamp(T0)).expect("mask");
        glines.insert(g.key(), g);
    }
    let u = user("~u", "a.example", "10.0.0.1", "real");
    assert_eq!(
        glines.find_user(&u, T0).map(|(k, _)| k.as_str()),
        Some("$r*")
    );
    glines.remove("$r*");
    assert_eq!(
        glines.find_user(&u, T0).map(|(k, _)| k.as_str()),
        Some("*@*")
    );
    glines.remove("*@*");
    assert_eq!(
        glines.find_user(&u, T0).map(|(k, _)| k.as_str()),
        Some("*@*.example")
    );
    // An IP-mask G-line matches a user with an address by the address only.
    glines.remove("*@*.example");
    glines.remove("*@a.example");
    assert_eq!(
        glines.find_user(&u, T0).map(|(k, _)| k.as_str()),
        Some("*@10.0.0.0/8")
    );
    // Without an address the host text of IP masks is matched instead.
    let no_ip = user("~u", "10.0.0.1", "", "real");
    assert_eq!(
        glines.find_user(&no_ip, T0).map(|(k, _)| k.as_str()),
        Some("^u@10.0.0.1")
    );
    // Inactive and expired G-lines do not match.
    glines.get_mut("^u@10.0.0.1").expect("gline").active = false;
    assert_eq!(glines.find_user(&no_ip, T0), None);
    assert_eq!(glines.find_user(&u, T0 + DAY), None);
}

#[test]
fn glines_encode_as_their_map() {
    let mut glines = Glines::new();
    let g =
        rules::make_gline("*@a.example", "r", T0 + DAY, 0, true, "op", stamp(T0)).expect("mask");
    glines.insert(g.key(), g);
    let map: BTreeMap<String, Gline> = (*glines).clone();
    assert_eq!(
        crate::encoding::encode(&glines),
        crate::encoding::encode(&map)
    );
    let back: Glines = crate::encoding::decode(&crate::encoding::encode(&glines)).expect("decode");
    assert_eq!(back, glines);
    let u = user("x", "a.example", "", "");
    assert!(back.find_user(&u, T0).is_some());
}
