//! Fake-clock tests of the IP registry: every `now` is an explicit number of seconds.

use super::*;

/// Started long ago: throttling is active.
const STARTED: i64 = 0;
const NOW: i64 = 10_000;

fn ip(s: &str) -> IpAddr {
    s.parse().expect("ip")
}

fn cfg() -> IpCheckConfig {
    IpCheckConfig::default()
}

#[test]
fn defaults_are_ircu_features() {
    let c = cfg();
    assert_eq!(
        (
            c.clone_limit,
            c.clone_period,
            c.clone_48_limit,
            c.clone_48_period,
            c.clone_delay
        ),
        (4, 40, 50, 10, 600)
    );
    assert!(c.except.is_empty());
}

#[test]
fn the_fourth_quick_connect_is_refused() {
    let mut r = IpRegistry::new();
    let a = ip("192.0.2.1");
    assert_eq!(
        r.local_connect(a, NOW, STARTED, &cfg()),
        Admission::Counted { next_target: None }
    );
    for n in 1..3 {
        assert!(
            matches!(
                r.local_connect(a, NOW + n, STARTED, &cfg()),
                Admission::Counted {
                    next_target: Some(_)
                }
            ),
            "attempt {}",
            n + 1
        );
    }
    assert_eq!(
        r.local_connect(a, NOW + 3, STARTED, &cfg()),
        Admission::Refused
    );
    assert_eq!(r.connected(a), 3, "a refused connection is not counted");
    // Each attempt restarts the period: still refused 40 seconds after the last one.
    assert_eq!(
        r.local_connect(a, NOW + 43, STARTED, &cfg()),
        Admission::Refused
    );
    // More than 40 seconds after the last attempt the count starts over.
    assert!(matches!(
        r.local_connect(a, NOW + 84, STARTED, &cfg()),
        Admission::Counted { .. }
    ));
    // Other addresses are counted on their own.
    assert!(matches!(
        r.local_connect(ip("192.0.2.2"), NOW + 3, STARTED, &cfg()),
        Admission::Counted { .. }
    ));
}

#[test]
fn nothing_is_refused_during_the_clone_delay_after_start() {
    let mut r = IpRegistry::new();
    let a = ip("192.0.2.1");
    let started = NOW - 600;
    for _ in 0..10 {
        assert!(matches!(
            r.local_connect(a, NOW, started, &cfg()),
            Admission::Counted { .. }
        ));
    }
    assert_eq!(r.connected(a), 10);
    assert_eq!(
        r.local_connect(a, NOW + 1, started, &cfg()),
        Admission::Refused
    );
}

#[test]
fn ipv6_is_grouped_by_64_and_ipv4_mapped_by_address() {
    let mut r = IpRegistry::new();
    r.local_connect(ip("2001:db8:1:2::1"), NOW, STARTED, &cfg());
    r.local_connect(ip("2001:db8:1:2:ffff::9"), NOW, STARTED, &cfg());
    assert_eq!(r.connected(ip("2001:db8:1:2::abc")), 2);
    assert_eq!(r.connected(ip("2001:db8:1:3::1")), 0);
    r.local_connect(ip("::ffff:192.0.2.1"), NOW, STARTED, &cfg());
    assert_eq!(r.connected(ip("192.0.2.1")), 1);
    assert_eq!(r.connected(ip("192.0.2.2")), 0);
    // A 6to4 address is grouped by its /48, which is the IPv4 address it embeds.
    assert_eq!(r.connected(ip("2002:c000:0201:5::1")), 1);
}

#[test]
fn an_ipv6_48_is_throttled_at_its_own_limit() {
    let mut r = IpRegistry::new();
    let c = IpCheckConfig {
        clone_48_limit: 3,
        ..cfg()
    };
    // Different /64s in one /48: each address is fine on its own.
    assert!(matches!(
        r.local_connect(ip("2001:db8:1:1::1"), NOW, STARTED, &c),
        Admission::Counted { .. }
    ));
    assert!(matches!(
        r.local_connect(ip("2001:db8:1:2::1"), NOW, STARTED, &c),
        Admission::Counted { .. }
    ));
    assert_eq!(
        r.local_connect(ip("2001:db8:1:3::1"), NOW + 5, STARTED, &c),
        Admission::Refused
    );
    assert_eq!(r.connected(ip("2001:db8:1:3::1")), 0);
    // More than the period later the /48 count starts over.
    assert!(matches!(
        r.local_connect(ip("2001:db8:1:3::1"), NOW + 16, STARTED, &c),
        Admission::Counted { .. }
    ));
}

#[test]
fn exempt_addresses_are_neither_checked_nor_recorded() {
    let mut r = IpRegistry::new();
    let c = IpCheckConfig {
        except: vec![
            IpMask::parse("192.0.2.0/24").expect("mask"),
            IpMask::parse("2001:db8::/32").expect("mask"),
        ],
        ..cfg()
    };
    for n in 0..10 {
        assert_eq!(
            r.local_connect(ip("192.0.2.9"), NOW + n, STARTED, &c),
            Admission::Exempt
        );
        assert_eq!(
            r.local_connect(ip("2001:db8:5::1"), NOW + n, STARTED, &c),
            Admission::Exempt
        );
    }
    assert!(r.is_empty());
    assert!(matches!(
        r.local_connect(ip("198.51.100.1"), NOW, STARTED, &c),
        Admission::Counted { .. }
    ));
}

#[test]
fn masks_parse_and_match() {
    let m = |s: &str| IpMask::parse(s);
    assert!(m("192.0.2.0/24").expect("v4").contains(ip("192.0.2.200")));
    assert!(!m("192.0.2.0/24").expect("v4").contains(ip("192.0.3.1")));
    assert!(
        m("192.0.2.0/24")
            .expect("v4")
            .contains(ip("::ffff:192.0.2.7"))
    );
    assert!(m("0.0.0.0/0").expect("all v4").contains(ip("203.0.113.9")));
    assert!(!m("0.0.0.0/0").expect("all v4").contains(ip("2001:db8::1")));
    assert!(m("::/0").expect("all v6").contains(ip("2001:db8::1")));
    assert!(m("10.1.2.3").expect("host").contains(ip("10.1.2.3")));
    assert!(!m("10.1.2.3").expect("host").contains(ip("10.1.2.4")));
    assert!(
        m("::ffff:10.0.0.0/104")
            .expect("mapped")
            .contains(ip("10.9.9.9"))
    );
    assert_eq!(m("10.0.0.0/33"), None);
    assert_eq!(m("::/129"), None);
    assert_eq!(m("nonsense"), None);
    assert_eq!(m("10.0.0.0/x"), None);
    assert_eq!(m("192.0.2.0/24").expect("v4").to_string(), "192.0.2.0/24");
}

#[test]
fn the_registration_notice_reports_the_address() {
    let mut r = IpRegistry::new();
    let a = ip("192.0.2.1");
    r.local_connect(a, NOW, STARTED, &cfg());
    let w = r.connect_succeeded(a, &cfg()).expect("known");
    assert_eq!(w.notice, "on 1 ca 1(4) ft 10(10)");
    assert_eq!(w.targets, None);
    r.local_connect(a, NOW + 1, STARTED, &cfg());
    assert_eq!(
        r.connect_succeeded(a, &cfg()).expect("known").notice,
        "on 2 ca 2(4) ft 10(10)"
    );
    assert_eq!(r.connect_succeeded(ip("192.0.2.2"), &cfg()), None);
}

#[test]
fn free_targets_carry_over_to_the_next_connection() {
    let mut r = IpRegistry::new();
    let a = ip("192.0.2.1");
    r.local_connect(a, NOW, STARTED, &cfg());
    // The client used all its free targets and left at once.
    let mut t = Targets::at_connect(NOW);
    for n in 1..=10u64 {
        t.check(
            crate::flood::TargetKey::channel(&format!("#{n}")),
            NOW,
            false,
        );
    }
    assert_eq!(t.free_at(NOW), 0);
    r.disconnect(a, &t, NOW, NOW, &cfg());
    assert_eq!(r.connected(a), 0);
    // Reconnecting right away: no free target, the next one in a second (IRCu: `now - (0 * DELAY - 1)`).
    let next = match r.local_connect(a, NOW + 1, STARTED, &cfg()) {
        Admission::Counted { next_target } => next_target,
        other => panic!("{other:?}"),
    };
    assert_eq!(next, Some(NOW + 2));
    let w = r.connect_succeeded(a, &cfg()).expect("known");
    assert_eq!(w.notice, "on 1 ca 2(4) ft 0(10) tr");
    assert_eq!(w.targets, Some(t.recent()));
    // The targets come back with time: one per TARGET_DELAY since the last connection.
    let mut t2 = Targets::with_next_target(NOW + 2);
    t2.set_recent(t.recent());
    r.disconnect(a, &t2, NOW + 1, NOW + 1, &cfg());
    let next = match r.local_connect(a, NOW + 1 + 3 * TARGET_DELAY, STARTED, &cfg()) {
        Admission::Counted { next_target } => next_target,
        other => panic!("{other:?}"),
    };
    let now = NOW + 1 + 3 * TARGET_DELAY;
    assert_eq!(next, Some(now - (3 * TARGET_DELAY - 1)));
    assert_eq!(
        Targets::with_next_target(next.expect("set")).free_at(now),
        3
    );
}

#[test]
fn a_long_stay_earns_bonus_targets_on_leaving() {
    let mut r = IpRegistry::new();
    let a = ip("192.0.2.1");
    r.local_connect(a, NOW, STARTED, &cfg());
    // No free target at the end, but online 600 + 4 * 128 seconds: four free targets are stored.
    let end = NOW + 600 + 4 * TARGET_DELAY;
    let t = Targets::with_next_target(end + 50);
    r.disconnect(a, &t, NOW, end, &cfg());
    let w = r.connect_succeeded(a, &cfg()).expect("known");
    // Leaving long after connecting also forgave the attempt.
    assert_eq!(w.notice, "on 0 ca 0(4) ft 4(10) tr");
}

#[test]
fn idle_addresses_lose_targets_then_are_forgotten() {
    let mut r = IpRegistry::new();
    let a = ip("192.0.2.1");
    let b = ip("192.0.2.2");
    r.local_connect(a, NOW, STARTED, &cfg());
    r.local_connect(b, NOW, STARTED, &cfg());
    r.disconnect(a, &Targets::at_connect(NOW), NOW, NOW, &cfg());
    r.expire(NOW + 120);
    assert!(
        r.connect_succeeded(a, &cfg())
            .expect("kept")
            .targets
            .is_some()
    );
    r.expire(NOW + 121);
    assert!(
        r.connect_succeeded(a, &cfg())
            .expect("kept")
            .targets
            .is_none()
    );
    r.expire(NOW + 601);
    assert_eq!(r.connect_succeeded(a, &cfg()), None, "forgotten");
    assert_eq!(r.connected(b), 1, "connected addresses stay");
    assert_eq!(r.len(), 1);
}

#[test]
fn attempts_are_forgiven_after_a_long_idle_disconnect() {
    let mut r = IpRegistry::new();
    let a = ip("192.0.2.1");
    for n in 0..3 {
        r.local_connect(a, NOW + n, STARTED, &cfg());
    }
    let t = Targets::at_connect(NOW);
    r.disconnect(a, &t, NOW, NOW + 10, &cfg());
    r.disconnect(a, &t, NOW, NOW + 11, &cfg());
    // The last one leaves more than limit * period (160 s) after the last connect: attempts reset.
    r.disconnect(a, &t, NOW, NOW + 200, &cfg());
    for n in 0..3 {
        assert!(matches!(
            r.local_connect(a, NOW + 201 + n, STARTED, &cfg()),
            Admission::Counted { .. }
        ));
    }
}
