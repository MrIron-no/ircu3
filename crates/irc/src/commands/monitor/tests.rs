//! MONITOR (IRCv3 `MONITOR`) on the `channel` harness. Expected lines are the spec's
//! (<https://ircv3.net/specs/extensions/monitor>): `730 <me> :nick!user@host[,…]`, `731 <me> :nick[,…]`,
//! `732 <me> :nick[,…]`, `733 <me> :End of MONITOR list`, `734 <me> <limit> <targets> :Monitor list is full.`;
//! `421` while the network has the feature off.

use ircu3_core::netconfig::NetFeatures;

use crate::commands::tests::channel::*;
use crate::isupport::MAX_MONITOR;

fn h_on() -> H {
    let mut h = H::ready();
    h.set_features(
        1,
        NetFeatures {
            monitor: true,
            ..NetFeatures::default()
        },
    );
    h
}

#[test]
fn monitor_is_unknown_while_the_feature_is_off() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    assert_eq!(
        h.cmd(a, "MONITOR + bob"),
        [format!(":{S} 421 alice MONITOR :Unknown command")]
    );
    let v = h.cmd(a, "VERSION");
    assert!(!v.iter().any(|l| l.contains("MONITOR=")), "{v:?}");
}

#[test]
fn monitor_add_list_status_remove_clear() {
    let mut h = h_on();
    let (a, _) = h.client(1, "alice");
    let v = h.cmd(a, "VERSION");
    assert!(v.iter().any(|l| l.contains(" MONITOR=100 ")), "{v:?}");
    h.client(2, "bob");
    assert_eq!(
        h.cmd(a, "MONITOR + Bob,carol"),
        [
            format!(":{S} 730 alice :bob!bob@192.0.2.2"),
            format!(":{S} 731 alice :carol"),
        ]
    );
    assert_eq!(
        h.cmd(a, "MONITOR L"),
        [
            format!(":{S} 732 alice :Bob,carol"),
            format!(":{S} 733 alice :End of MONITOR list"),
        ]
    );
    assert_eq!(
        h.cmd(a, "MONITOR S"),
        [
            format!(":{S} 730 alice :bob!bob@192.0.2.2"),
            format!(":{S} 731 alice :carol"),
        ]
    );
    assert!(h.cmd(a, "MONITOR - BOB").is_empty());
    assert_eq!(
        h.cmd(a, "MONITOR L"),
        [
            format!(":{S} 732 alice :carol"),
            format!(":{S} 733 alice :End of MONITOR list"),
        ]
    );
    assert!(h.cmd(a, "MONITOR C").is_empty());
    assert_eq!(
        h.cmd(a, "MONITOR L"),
        [format!(":{S} 733 alice :End of MONITOR list")]
    );
    assert_eq!(
        h.cmd(a, "MONITOR"),
        [format!(":{S} 461 alice MONITOR :Not enough parameters")]
    );
    assert_eq!(
        h.cmd(a, "MONITOR +"),
        [format!(":{S} 461 alice MONITOR :Not enough parameters")]
    );
}

/// Sign-on, nick changes and quits of monitored nicks are told as they happen.
#[test]
fn monitor_notifies_online_and_offline() {
    let mut h = h_on();
    let (a, _) = h.client(1, "alice");
    assert_eq!(
        h.cmd(a, "MONITOR + bob,robert"),
        [format!(":{S} 731 alice :bob,robert")]
    );
    let (b, _) = h.client(2, "bob");
    assert_eq!(h.take(a), [format!(":{S} 730 alice :bob!bob@192.0.2.2")]);
    h.cmd(b, "NICK robert");
    assert_eq!(
        h.take(a),
        [
            format!(":{S} 730 alice :robert!bob@192.0.2.2"),
            format!(":{S} 731 alice :bob"),
        ]
    );
    h.cmd(b, "QUIT :bye");
    assert_eq!(h.take(a), [format!(":{S} 731 alice :robert")]);
}

#[test]
fn monitor_list_is_limited() {
    let mut h = h_on();
    let (a, _) = h.client(1, "alice");
    let first: Vec<String> = (0..MAX_MONITOR - 1).map(|i| format!("n{i}")).collect();
    h.cmd(a, &format!("MONITOR + {}", first.join(",")));
    assert_eq!(
        h.cmd(a, "MONITOR + last,over1,over2"),
        [
            format!(":{S} 731 alice :last"),
            format!(":{S} 734 alice 100 over1,over2 :Monitor list is full."),
        ]
    );
    // Already present: no room needed.
    assert_eq!(h.cmd(a, "MONITOR + n0"), [format!(":{S} 731 alice :n0")]);
}
