use super::*;
fn wire(line: &IrcLine) -> String {
    String::from_utf8(line.format().expect("formats")).expect("utf8")
}

#[test]
fn masks_are_ircus() {
    assert_eq!(SNO_DEFAULT, 0x604);
    assert_eq!(SNO_OPERDEFAULT, 0x170d);
    assert_eq!(SNO_OPER & 0x3ffff, SNO_CONNEXIT | SNO_OLDREALOP | SNO_AUTH);
    assert_eq!(
        SNO_USER & 0x3ffff,
        0x2ffff & !(SNO_CONNEXIT | SNO_OLDREALOP | SNO_AUTH)
    );
    for bit in [SNO_NICKCHG, SNO_REMOTECONNEXIT, SNO_MESH] {
        assert_eq!(bit & 0x3ffff, 0, "past IRCu's bits");
        assert_ne!(SNO_OPER & bit, 0, "operator-only");
        assert_eq!(SNO_OPERDEFAULT & bit, 0, "opt-in");
    }
}

#[test]
fn is_snomask_needs_a_digit_before_any_letter() {
    assert!(is_snomask("1024"));
    assert!(is_snomask("+1024"));
    assert!(is_snomask("-4"));
    assert!(!is_snomask("+w"));
    assert!(!is_snomask("a1"));
    assert!(!is_snomask(""));
    assert!(!is_snomask("+-"));
}

#[test]
fn make_snomask_sets_adds_and_removes() {
    // +s 1024 sets, +s +4 adds, +s -4 removes, -s 4 removes, -s -4 adds.
    assert_eq!(make_snomask(0x1, "1024", true), 1024);
    assert_eq!(make_snomask(0x1, "+4", true), 0x5);
    assert_eq!(make_snomask(0x5, "-4", true), 0x1);
    assert_eq!(make_snomask(0x5, "4", false), 0x1);
    assert_eq!(make_snomask(0x1, "-4", false), 0x5);
    // atoi stops at the first non-digit.
    assert_eq!(make_snomask(0, "12abc", true), 12);
    assert_eq!(make_snomask(0, "+x", true), 0);
}

#[test]
fn rpl_snomask_is_ircus() {
    assert_eq!(
        wire(&rpl_snomask("hub1.testnet", "alice", 0x170d)),
        ":hub1.testnet 008 alice 5901 :: Server notice mask (0x170d)\r\n"
    );
}

#[test]
fn notice_line_is_ircus() {
    assert_eq!(
        wire(&notice_line("hub1.testnet", "Net junction: a b")),
        ":hub1.testnet NOTICE * :*** Notice -- Net junction: a b\r\n"
    );
}

#[test]
fn texts() {
    assert_eq!(
        text::client_connecting(
            "al",
            "~al",
            "h.example",
            "192.0.2.1",
            "users",
            "Real Al",
            "00ab"
        ),
        "Client connecting: al (~al@h.example) [192.0.2.1] {users} [Real Al] <00ab>"
    );
    assert_eq!(
        text::client_exiting("al", "~al", "h.example", "Quit: bye", "192.0.2.1", "00ab"),
        "Client exiting: al (~al@h.example) [Quit: bye] [192.0.2.1] <00ab>"
    );
    assert_eq!(
        text::failed_oper("al", "~al", "h.example"),
        "Failed OPER attempt by al (~al@h.example)"
    );
    assert_eq!(
        text::now_operator("al", "~al", "h"),
        "al (~al@h) is now operator"
    );
    assert_eq!(
        text::oper_grant_refused("al", "~al", "h", "no class x"),
        "Operator grant for al (~al@h) refused: no class x"
    );
    assert_eq!(
        text::net_junction("a.net", "b.net"),
        "Net junction: a.net b.net"
    );
    assert_eq!(
        text::net_break("a.net", "b.net"),
        "Net break: a.net b.net (no longer visible)"
    );
    assert_eq!(
        text::nick_change("al", "bo", "~al", "h", "s.net"),
        "Nick change: From al to bo [~al@h] <s.net>"
    );
    assert_eq!(
        text::network_config(3, &["h4".into()], &[]),
        "Network config version 3 applied; members added: h4"
    );
    assert_eq!(
        text::network_config(4, &[], &["h4".into(), "h5".into()]),
        "Network config version 4 applied; members removed: h4 h5"
    );
}
