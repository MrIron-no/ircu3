use super::*;

fn ip(s: &str) -> IpAddr {
    s.parse().expect("ip")
}

#[test]
fn notices_are_ircu2_header_messages_verbatim() {
    let wire = |r: Report| {
        let bytes = r.line().format().expect("format");
        String::from_utf8(bytes)
            .expect("utf8")
            .trim_end_matches("\r\n")
            .to_string()
    };
    assert_eq!(
        wire(Report::DoDns),
        "NOTICE AUTH :*** Looking up your hostname"
    );
    assert_eq!(wire(Report::FinDns), "NOTICE AUTH :*** Found your hostname");
    assert_eq!(
        wire(Report::FailDns),
        "NOTICE AUTH :*** Couldn't look up your hostname"
    );
    assert_eq!(wire(Report::DoId), "NOTICE AUTH :*** Checking Ident");
    assert_eq!(wire(Report::FinId), "NOTICE AUTH :*** Got ident response");
    assert_eq!(wire(Report::FailId), "NOTICE AUTH :*** No ident response");
    assert_eq!(
        wire(Report::IpMismatch),
        "NOTICE AUTH :*** Your forward and reverse DNS do not match, ignoring hostname."
    );
    assert_eq!(wire(Report::InvalDns), "NOTICE AUTH :*** Invalid hostname");
}

#[test]
fn defaults_are_off_and_ircu_is_on_with_nine_seconds() {
    assert_eq!(LookupConfig::default(), LookupConfig::OFF);
    let (off, ircu) = (LookupConfig::OFF, LookupConfig::IRCU);
    assert_eq!((off.dns, off.ident), (false, false));
    assert_eq!((ircu.dns, ircu.ident), (true, true));
    assert_eq!(ircu.timeout_ms, 9_000);
}

#[test]
fn hostname_validity_follows_ircu_host_chars_and_hostlen() {
    assert!(valid_hostname("host-1.example.net"));
    assert!(valid_hostname("under_score.example"));
    assert!(valid_hostname("2001:db8::1"));
    assert!(valid_hostname(&"a".repeat(HOSTLEN)));
    assert!(!valid_hostname(&"a".repeat(HOSTLEN + 1)));
    assert!(!valid_hostname(""));
    assert!(!valid_hostname("bad host"));
    assert!(!valid_hostname("bad!host"));
    assert!(!valid_hostname("bad@host"));
    assert!(
        !valid_hostname("::1"),
        "a leading ':' is no middle parameter"
    );
    assert!(!valid_hostname("h\u{e9}.example"));
}

#[test]
fn dns_outcome_confirms_forward_then_checks_the_name() {
    let peer = ip("192.0.2.7");
    assert_eq!(
        dns_outcome(peer, Some("a.example"), &[ip("192.0.2.9"), peer]),
        (Report::FinDns, Some("a.example".into()))
    );
    assert_eq!(dns_outcome(peer, None, &[]), (Report::FailDns, None));
    assert_eq!(
        dns_outcome(peer, Some("a.example"), &[]),
        (Report::FailDns, None),
        "the forward lookup found nothing"
    );
    assert_eq!(
        dns_outcome(peer, Some("a.example"), &[ip("192.0.2.8")]),
        (Report::IpMismatch, None)
    );
    // The mismatch is reported before the name is judged, as ircu2 does.
    assert_eq!(
        dns_outcome(peer, Some("bad name"), &[ip("192.0.2.8")]),
        (Report::IpMismatch, None)
    );
    assert_eq!(
        dns_outcome(peer, Some("bad name"), &[peer]),
        (Report::InvalDns, None)
    );
    // An IPv4-mapped peer matches its IPv4 record.
    assert_eq!(
        dns_outcome(ip("::ffff:192.0.2.7"), Some("a.example"), &[peer]),
        (Report::FinDns, Some("a.example".into()))
    );
}

#[test]
fn clean_username_keeps_user_chars_and_userlen() {
    assert_eq!(clean_username("alice"), "alice");
    assert_eq!(clean_username("a~b$c"), "a_b_c");
    assert_eq!(clean_username("~alice"), "_alice", "no ~ from an identd");
    assert_eq!(clean_username("abcdefghijklmnop"), "abcdefghij");
    assert_eq!(
        clean_username("abc\x01def"),
        "abc",
        "cut at a control character"
    );
    assert_eq!(username_from_user("bob@host"), "bob");
    assert_eq!(username_from_user(""), "NoUser");
    assert_eq!(username_from_user("@x"), "NoUser");
}

#[test]
fn webirc_request_debug_hides_the_password() {
    let r = WebircRequest {
        peer_ip: "192.0.2.1".into(),
        password: "hunter2".into(),
    };
    let text = format!("{r:?}");
    assert!(!text.contains("hunter2"), "{text}");
    assert!(text.contains("192.0.2.1"));
}
