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

/// The network config notices (`server/config_notice.rs`): applied from the log, adopted at a merge, applied without
/// its event (a snapshot), with one or several dangerous changes; a refusal and a halt.
#[test]
fn network_config_change_texts() {
    use text::ConfigSource;
    assert_eq!(
        text::config_changed(
            1797776817549,
            ConfigSource::Proposed("hub1.testnet"),
            "545356e4dad4",
            3,
            &[]
        ),
        "Network config version 1797776817549 applied (head 545356e4dad4, proposed at hub1.testnet): 3 changes"
    );
    assert_eq!(
        text::config_changed(
            1797779000000,
            ConfigSource::Proposed("hub2.testnet"),
            "0b1c2d3e4f50",
            2,
            &["member tap.testnet removed"]
        ),
        "Network config version 1797779000000 applied (head 0b1c2d3e4f50, proposed at hub2.testnet): 2 changes, \
         DANGER: member tap.testnet removed"
    );
    assert_eq!(
        text::config_changed(1797779000000, ConfigSource::Merge, "0b1c2d3e4f50", 2, &[]),
        "Network config version 1797779000000 adopted at merge (head 0b1c2d3e4f50): 2 changes"
    );
    assert_eq!(
        text::config_changed(
            7,
            ConfigSource::Applied,
            "0b1c2d3e4f50",
            1,
            &["member tap.testnet removed", "admin_key changed"]
        ),
        "Network config version 7 applied (head 0b1c2d3e4f50): 1 change, DANGER: member tap.testnet removed, +1 more"
    );
    assert_eq!(
        text::config_refused(5, "hub2.testnet", "bad signature"),
        "Network config version 5 proposed at hub2.testnet not applied: bad signature"
    );
    assert_eq!(
        text::config_halted(5, "0b1c2d3e4f50", "network config chain does not verify"),
        "Network config version 5 (head 0b1c2d3e4f50) not applied: halted: network config chain does not verify"
    );
}

#[test]
fn link_stage_texts() {
    assert_eq!(
        text::link_established("hub2"),
        "Link with hub2 established."
    );
    assert_eq!(
        text::link_handshake("hub2", 2, 1, true),
        "Handshake with hub2 complete: protocol 2, rules 1, hub2 is ready."
    );
    assert_eq!(
        text::link_handshake("hub2", 3, 4, false),
        "Handshake with hub2 complete: protocol 3, rules 4, hub2 is joining."
    );
    assert_eq!(
        text::link_refused("hub2", "hello timeout"),
        "Link with hub2 refused: hello timeout."
    );
    assert_eq!(text::link_closed("hub2", None), "Link with hub2 closed.");
    assert_eq!(
        text::link_closed("hub2", Some("Ping timeout")),
        "Link with hub2 closed: Ping timeout."
    );
    assert_eq!(
        text::synced_from("hub2", 1842, 640),
        "Synced from hub2: 1842 events in 0.6 s."
    );
    assert_eq!(
        text::synced_from("hub2", 1, 12_345),
        "Synced from hub2: 1 event in 12.3 s."
    );
    assert_eq!(
        text::synced_to("hub2", 0, 0),
        "hub2 synced from us: 0 events in 0.0 s."
    );
    assert_eq!(
        text::link_protocol("hub2", 3),
        "Link with hub2 now on protocol 3."
    );
    assert_eq!(
        text::server_ready(6, 2_345, false),
        "This server is ready: joined with 6 linked servers in 2.3 s."
    );
    assert_eq!(
        text::server_ready(1, 100, false),
        "This server is ready: joined with 1 linked server in 0.1 s."
    );
    assert_eq!(
        text::server_ready(0, 5_000, true),
        "This server is ready: no ready server answered, started on its own in 5.0 s."
    );
    assert_eq!(
        text::server_not_ready("halted: removed from network"),
        "This server is no longer ready: halted: removed from network."
    );
    assert_eq!(text::held_back(3, 74_100), " (3 more in the last 75 s)");
}
