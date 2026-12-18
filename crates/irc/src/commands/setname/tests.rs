//! SETNAME (IRCv3 `setname`) on the `channel` harness. Expected lines are the spec's
//! (<https://ircv3.net/specs/extensions/setname>): `:nick!user@host SETNAME :realname` to the client and its channels'
//! users with the capability, `FAIL SETNAME INVALID_REALNAME :Realname is not valid`, silence to a client without the
//! capability; `421` while the network has the feature off.

use ircu3_core::netconfig::NetFeatures;

use crate::commands::tests::channel::*;

fn on() -> NetFeatures {
    NetFeatures {
        setname: true,
        ..NetFeatures::default()
    }
}

#[test]
fn setname_is_unknown_while_the_feature_is_off() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    assert_eq!(
        h.cmd(a, "SETNAME :New Name"),
        [format!(":{S} 421 alice SETNAME :Unknown command")]
    );
    // Off by default: not offered either.
    let lines = h.cmd(a, "CAP LS 302");
    assert!(!lines[0].contains("setname"), "{lines:?}");
}

#[test]
fn setname_changes_the_realname_and_tells_cap_holders() {
    let mut h = H::ready();
    h.set_features(1, on());
    let (a, sa) = h.client_caps(1, "alice", "setname");
    let (b, _) = h.client_caps(2, "bob", "setname");
    let (c, _) = h.client(3, "carol");
    for x in [a, b, c] {
        h.cmd(x, "JOIN #c");
    }
    for x in [a, b, c] {
        h.take(x);
    }
    assert_eq!(
        h.cmd(a, "SETNAME :Alice Liddell"),
        [":alice!alice@192.0.2.1 SETNAME :Alice Liddell"]
    );
    assert_eq!(h.take(b), [":alice!alice@192.0.2.1 SETNAME :Alice Liddell"]);
    assert!(h.take(c).is_empty(), "no line without the capability");
    assert_eq!(
        h.server.state().users[&sa].realname,
        "Alice Liddell",
        "replicated"
    );
    // WHOIS shows the new realname.
    let whois = h.cmd(c, "WHOIS alice");
    assert!(
        has(&whois, " 311 carol alice alice 192.0.2.1 * :Alice Liddell"),
        "{whois:?}"
    );
}

#[test]
fn setname_refuses_invalid_realnames() {
    let mut h = H::ready();
    h.set_features(1, on());
    let (a, sa) = h.client_caps(1, "alice", "setname");
    let fail = format!(":{S} FAIL SETNAME INVALID_REALNAME :Realname is not valid");
    assert_eq!(h.cmd(a, "SETNAME :"), std::slice::from_ref(&fail));
    assert_eq!(
        h.cmd(a, &format!("SETNAME :{}", "r".repeat(51))),
        std::slice::from_ref(&fail)
    );
    assert_eq!(
        h.cmd(a, "SETNAME"),
        [format!(":{S} 461 alice SETNAME :Not enough parameters")]
    );
    // NAMELEN (50) itself is fine.
    let fifty = "r".repeat(50);
    assert_eq!(
        h.cmd(a, &format!("SETNAME :{fifty}")),
        [format!(":alice!alice@192.0.2.1 SETNAME :{fifty}")]
    );
    assert_eq!(h.server.state().users[&sa].realname, fifty);
}

#[test]
fn setname_without_the_capability_is_silent() {
    let mut h = H::ready();
    h.set_features(1, on());
    let (a, sa) = h.client(1, "alice");
    assert!(h.cmd(a, "SETNAME :Quiet").is_empty());
    assert_eq!(h.server.state().users[&sa].realname, "Quiet");
    assert!(h.cmd(a, "SETNAME :").is_empty(), "no FAIL either");
}

/// `005` advertises `NAMELEN=50` with the feature (the spec: "servers MUST include a `NAMELEN` token").
#[test]
fn namelen_is_advertised_with_the_feature() {
    let mut h = H::ready();
    h.set_features(1, on());
    let (a, _) = h.client(1, "alice");
    let lines = h.cmd(a, "VERSION");
    assert!(
        lines.iter().any(|l| l.contains(" NAMELEN=50 ")),
        "{lines:?}"
    );
}
