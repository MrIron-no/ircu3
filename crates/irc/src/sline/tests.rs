use super::*;
use ircu3_core::hlc::Stamp;

fn caps(pattern: &str, text: &str) -> Option<String> {
    captures(&compile(pattern).expect(pattern), text)
}

/// Conformance with ircu2's `regcomp(REG_EXTENDED)` + `regexec` + `sline_check_pattern` on realistic spam patterns:
/// what matches, and the captures sent to the spam filter (groups 1-15 up to the first that did not take part, joined
/// by a space; the whole match without any).
#[test]
fn realistic_patterns_and_their_captures() {
    // A URL, captured.
    assert_eq!(
        caps(
            "(https?://[^ ]+)",
            "join my channel https://spam.example.com/x?a=1 now"
        )
        .as_deref(),
        Some("https://spam.example.com/x?a=1")
    );
    // Two groups: both, space-separated.
    assert_eq!(
        caps(
            "(bit\\.ly|tinyurl\\.com)/([A-Za-z0-9]+)",
            "free stuff at tinyurl.com/Ab12cd !!"
        )
        .as_deref(),
        Some("tinyurl.com Ab12cd")
    );
    // No group: the whole match.
    assert_eq!(
        caps("[Vv]iagra [0-9]+mg", "cheap Viagra 100mg here").as_deref(),
        Some("Viagra 100mg")
    );
    // POSIX classes, anchors, intervals.
    assert_eq!(
        caps("^!([[:alpha:]]+) ([[:digit:]]{2,4})$", "!list 2024").as_deref(),
        Some("list 2024")
    );
    assert_eq!(caps("^!([[:alpha:]]+)$", "x !list"), None);
    assert_eq!(caps("ab{2,3}c", "abbbbc"), None);
    assert_eq!(caps("ab{2,3}c", "xabbbc").as_deref(), Some("abbbc"));
    // Case-sensitive, as `regcomp` without `REG_ICASE`.
    assert_eq!(caps("spam", "SPAM"), None);
    // A group that did not take part ends the list (`matches[i].rm_so == -1`): the first one alone gives the whole
    // match, a later one cuts the list there.
    assert_eq!(caps("(foo)|(bar)", "xbarx").as_deref(), Some("bar"));
    assert_eq!(caps("(a)(b)?(c)", "ac").as_deref(), Some("a"));
    // An empty group takes part: an empty capture.
    assert_eq!(caps("x(y*)z", "xz").as_deref(), Some(""));
    // At most 15 groups.
    let sixteen = "(a)".repeat(16);
    let text = "a".repeat(16);
    assert_eq!(
        caps(&sixteen, &text).as_deref(),
        Some(vec!["a"; 15].join(" ").as_str())
    );
    // Bytes, as the C locale: `.` is one byte, a multibyte character is several (the capture is shown lossily).
    assert_eq!(caps("caf(.)", "café").as_deref(), Some("\u{fffd}"));
    assert_eq!(caps("(é+)", "caféé").as_deref(), Some("éé"));
    // The empty text of a TAGMSG matches only patterns that match the empty string (ircu2 checks "").
    assert_eq!(caps("^$", "").as_deref(), Some(""));
    assert_eq!(caps("spam", ""), None);
    // Mirc colour codes and CTCP bytes are ordinary bytes.
    assert_eq!(
        caps("\x01DCC SEND ([^ ]+)", "\x01DCC SEND evil.exe 1 2 3\x01").as_deref(),
        Some("evil.exe")
    );
}

/// The documented difference: leftmost-first, where POSIX is leftmost-longest. The match position is the same; the
/// submatch of an alternation can be shorter.
#[test]
fn leftmost_first_differs_only_in_submatches() {
    assert_eq!(caps("(a|ab)", "xab").as_deref(), Some("a"));
    assert!(compile("(a|ab)c").expect("compiles").is_match(b"abc"));
}

/// Bracket expressions read as POSIX reads them ([`translate`]).
#[test]
fn bracket_expressions_follow_posix() {
    // `\` is literal inside brackets: `[\.]` is a backslash or a dot, not an escaped dot.
    assert_eq!(translate("a[\\.]b").as_deref(), Ok("a[\\\\.]b"));
    assert_eq!(caps("a[\\.]b", "a\\b").as_deref(), Some("a\\b"));
    assert_eq!(caps("a[\\.]b", "a.b").as_deref(), Some("a.b"));
    // A leading `]` and a `[` are literal; classes stay.
    assert_eq!(caps("[]x]+", "a]x]b").as_deref(), Some("]x]"));
    assert_eq!(caps("[^]a]+", "]]bcd").as_deref(), Some("bcd"));
    assert_eq!(caps("[[]", "x[y").as_deref(), Some("["));
    assert_eq!(
        caps("([[:upper:]][[:digit:]]+)", "x A42 y").as_deref(),
        Some("A42")
    );
    // `&&`, `~~` are no set operators.
    assert_eq!(caps("[a&&b]+", "x&&y").as_deref(), Some("&&"));
    assert_eq!(caps("[~]", "a~b").as_deref(), Some("~"));
    // Outside brackets, escapes pass as written; non-ASCII is kept.
    assert_eq!(translate("\\[é\\]").as_deref(), Ok("\\[é\\]"));
    assert_eq!(caps("\\[(spam)\\]", "[spam]").as_deref(), Some("spam"));
    assert!(translate("[abc").is_err());
    assert!(translate("[[:alpha:]").is_err());
}

/// Patterns this engine refuses are invalid here (inactive, `SLINE_INVALID`), with the reason.
#[test]
fn invalid_patterns() {
    for p in [
        "(unclosed",
        "back(ref)\\1",
        "(?i)spam",
        "(?:x)",
        "[[=a=]]",
        "a{1000}{1000}{1000}",
        "*lead",
    ] {
        assert!(compile(p).is_err(), "{p}");
    }
    assert!(compile("a{2}").is_ok());
}

fn sl(pattern: &str, types: SlineTypes) -> Sline {
    Sline {
        pattern: pattern.into(),
        active: true,
        lastmod: Stamp::ZERO,
        expire: 0,
        types,
        set_by: "spam.example.net".into(),
    }
}

/// `sline_check_pattern`: active, alive, of the type, compiled; the first in pattern order wins.
#[test]
fn matcher_checks_types_state_and_validity() {
    let mut slines = BTreeMap::new();
    for s in [
        sl("b(ad)", SlineTypes::CHANNEL),
        sl("a(ny)", SlineTypes::ALL),
        sl("(unclosed", SlineTypes::ALL),
        sl("q(uit)", SlineTypes::QUIT),
    ] {
        slines.insert(s.pattern.clone(), s);
    }
    let mut m = Matcher::default();
    let failed = m.sync(&slines);
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0].0, "(unclosed");
    assert!(m.is_invalid("(unclosed"));
    assert!(!m.is_invalid("a(ny)"));
    let check =
        |m: &mut Matcher, slines: &BTreeMap<String, Sline>, t, text| m.check(slines, t, text, 0);
    assert_eq!(
        check(&mut m, &slines, SlineTypes::PRIVATE, "bad any"),
        Some(("a(ny)".into(), "ny".into()))
    );
    // `(unclosed` sorts first but is invalid; `a(ny)` sorts before `b(ad)`.
    assert_eq!(
        check(&mut m, &slines, SlineTypes::CHANNEL, "bad any"),
        Some(("a(ny)".into(), "ny".into()))
    );
    assert_eq!(
        check(&mut m, &slines, SlineTypes::CHANNEL, "bad"),
        Some(("b(ad)".into(), "ad".into()))
    );
    assert_eq!(check(&mut m, &slines, SlineTypes::PRIVATE, "bad"), None);
    assert_eq!(
        check(&mut m, &slines, SlineTypes::QUIT, "quit"),
        Some(("q(uit)".into(), "uit".into()))
    );
    // Inactive and expired ones are skipped.
    slines.get_mut("q(uit)").expect("q").active = false;
    assert_eq!(check(&mut m, &slines, SlineTypes::QUIT, "quit"), None);
    slines.get_mut("a(ny)").expect("a").expire = 10;
    assert_eq!(m.check(&slines, SlineTypes::PRIVATE, "any", 11_000), None);
    assert!(
        m.check(&slines, SlineTypes::PRIVATE, "any", 10_000)
            .is_some()
    );
    // A matcher rebuilt (after a hot reload) compiles on demand; a removed pattern is forgotten at the next sync.
    let mut fresh = Matcher::default();
    assert!(
        fresh
            .check(&slines, SlineTypes::CHANNEL, "bad", 0)
            .is_some()
    );
    slines.remove("b(ad)");
    fresh.sync(&slines);
    assert!(!fresh.compiled.contains_key("b(ad)"));
}

#[test]
fn verdicts_and_caps() {
    assert_eq!(verdict("YES"), Some(true));
    assert_eq!(verdict("yes"), Some(true));
    assert_eq!(verdict("No"), Some(false));
    assert_eq!(verdict("MAYBE"), None);
    assert_eq!(verdict(""), None);
    let mut h = SlineHolds::default();
    let held = |conn: u64, deadline: u64| Held {
        conn: ConnId(conn),
        session: SessionId(1),
        target: MsgTarget::User(SessionId(2)),
        display: "bob".into(),
        kind: MsgKind::Privmsg,
        text: "t".into(),
        tags: BTreeMap::new(),
        deadline,
        route: Route::Service {
            member: ircu3_core::ids::ServerId(9),
        },
        ack: None,
    };
    // No cap on the queue, as ircu2's: the earliest deadline is the next wake-up.
    for i in 0..5000u64 {
        let t = h.token();
        h.held.insert(t, held(1 + i % 3, 100 + i));
    }
    assert_eq!(h.held.len(), 5000);
    assert_eq!(h.next_deadline(), Some(100));
}

#[test]
fn notice_texts_are_ircu2s() {
    assert_eq!(
        text::adding("spam.example.net", "a(b)", "PC", 0),
        "spam.example.net adding SLINE for pattern \"a(b)\" (PC) expiring at 0"
    );
    assert_eq!(
        text::modifying(
            "spam.example.net",
            "updating",
            "a(b)",
            "PC -> A",
            " changing expire time to 99"
        ),
        "spam.example.net updating SLINE for pattern \"a(b)\" (PC -> A) changing expire time to 99"
    );
}
