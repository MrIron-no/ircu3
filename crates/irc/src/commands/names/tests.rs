//! `NAMES` tests, on the `query` harness ([`crate::commands::tests::query`]).

use crate::commands::tests::query::*;
use ircu3_core::event::{ChanFlag, ModeChange};
use ircu3_core::ids::SessionId;

#[test]
fn names_for_a_member() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    let (_, sb) = h.client(2, "bob");
    h.join(sa, "#c");
    h.join(sb, "#c");
    let lines = h.ask(a, "NAMES #C");
    assert_eq!(lines.len(), 2, "{lines:?}");
    let names = lines[0]
        .strip_prefix(&format!(":{S} 353 alice = #c :"))
        .expect("353");
    let mut names: Vec<&str> = names.split(' ').collect();
    names.sort();
    assert_eq!(names, vec!["@alice", "bob"]);
    assert_eq!(lines[1], format!(":{S} 366 alice #c :End of /NAMES list."));
}

#[test]
fn names_multi_prefix_on_and_off() {
    let mut h = H::ready();
    let (a, sa) = h.client_caps(1, "alice", Some("multi-prefix"));
    let (b, sb) = h.client(2, "bob");
    h.join(sa, "#c");
    h.join(sb, "#c");
    h.mode(
        sa,
        "#c",
        vec![
            ModeChange::Voice {
                target: sa,
                on: true,
            },
            ModeChange::Voice {
                target: sb,
                on: true,
            },
        ],
    );
    let lines = h.ask(a, "NAMES #c");
    assert!(has(&lines, "@+alice"), "{lines:?}");
    assert!(has(&lines, "+bob"), "{lines:?}");
    let lines = h.ask(b, "NAMES #c");
    assert!(
        has(&lines, "@alice") && !has(&lines, "@+alice"),
        "{lines:?}"
    );
}

#[test]
fn names_symbols_for_secret_and_private() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    h.join(sa, "#s");
    h.flag(sa, "#s", ChanFlag::Secret);
    h.join(sa, "#p");
    h.flag(sa, "#p", ChanFlag::Private);
    assert!(has(&h.ask(a, "NAMES #s"), " 353 alice @ #s :@alice"));
    assert!(has(&h.ask(a, "NAMES #p"), " 353 alice * #p :@alice"));
}

#[test]
fn names_hides_secret_and_private_channels_from_outsiders() {
    let mut h = H::ready();
    let (_, sa) = h.client(1, "alice");
    let (b, _) = h.client(2, "bob");
    h.join(sa, "#s");
    h.flag(sa, "#s", ChanFlag::Secret);
    h.join(sa, "#p");
    h.flag(sa, "#p", ChanFlag::Private);
    // Same answer as for a channel that does not exist.
    assert_eq!(
        h.ask(b, "NAMES #s"),
        vec![format!(":{S} 366 bob #s :End of /NAMES list.")]
    );
    assert_eq!(
        h.ask(b, "NAMES #p"),
        vec![format!(":{S} 366 bob #p :End of /NAMES list.")]
    );
    assert_eq!(
        h.ask(b, "NAMES #nowhere"),
        vec![format!(":{S} 366 bob #nowhere :End of /NAMES list.")]
    );
}

#[test]
fn names_for_outsiders_omit_invisible_members() {
    let mut h = H::ready();
    let (_, sa) = h.client(1, "alice");
    let (c, sc) = h.client(3, "carol");
    let (d, _) = h.client(4, "dave");
    h.join(sa, "#c");
    h.join(sc, "#c");
    h.invisible(c);
    assert_eq!(
        h.ask(d, "NAMES #c"),
        vec![
            format!(":{S} 353 dave = #c :@alice"),
            format!(":{S} 366 dave #c :End of /NAMES list."),
        ]
    );
}

#[test]
fn names_without_channel_is_366_star() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    assert_eq!(
        h.ask(a, "NAMES"),
        vec![format!(":{S} 366 alice * :End of /NAMES list.")]
    );
}

#[test]
fn names_list_of_channels() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    h.join(sa, "#c");
    h.join(sa, "#d");
    let lines = h.ask(a, "NAMES #c,#x,#d");
    assert_eq!(codes(&lines), vec!["353", "366", "366", "353", "366"]);
    assert!(has(&lines, " 366 alice #x "));
}

#[test]
fn names_zero_lists_visible_channels_and_channelless_users() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    let (_, sb) = h.client(2, "bob");
    let (c, _) = h.client(3, "carol");
    let (_, sd) = h.client(4, "dave");
    h.client(5, "eve");
    h.join(sa, "#c");
    h.join(sb, "#s");
    h.flag(sb, "#s", ChanFlag::Secret);
    h.join(sd, "#d");
    h.invisible(c);
    let lines = h.ask(a, "NAMES 0");
    assert!(has(&lines, " 353 alice = #c :@alice"), "{lines:?}");
    assert!(has(&lines, " 353 alice = #d :@dave"), "{lines:?}");
    assert!(!has(&lines, "#s"), "{lines:?}");
    // bob is only in a secret channel, eve in none; carol is invisible.
    let rest = lines
        .iter()
        .find(|l| l.contains(" 353 alice * * :"))
        .expect("rest line");
    let mut rest: Vec<&str> = rest.rsplit(':').next().expect("names").split(' ').collect();
    rest.sort();
    assert_eq!(rest, vec!["bob", "eve"]);
    assert_eq!(
        lines.last().expect("366"),
        &format!(":{S} 366 alice * :End of /NAMES list.")
    );
}

#[test]
fn names_splits_long_lists() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    h.join(sa, "#c");
    for i in 0..60u64 {
        let sid = SessionId(1000 + u128::from(i));
        h.register(sid, &format!("member{i:02}{}", "x".repeat(7)), None);
        h.join(sid, "#c");
    }
    let lines = h.ask(a, "NAMES #c");
    let names: Vec<&String> = lines.iter().filter(|l| l.contains(" 353 ")).collect();
    assert!(names.len() > 1, "{lines:?}");
    let total: usize = names
        .iter()
        .map(|l| l.rsplit(':').next().expect("names").split(' ').count())
        .sum();
    assert_eq!(total, 61);
    for l in &lines {
        assert!(l.len() + 2 <= 512, "{} bytes", l.len());
    }
}

#[test]
fn names_hide_split_users() {
    let (mut h, _p, a, _) = with_peer();
    assert!(has(&h.ask(a, "NAMES #c"), "far"));
    split(&mut h);
    let lines = h.ask(a, "NAMES #c");
    assert!(!has(&lines, "far"), "{lines:?}");
    assert!(has(&lines, "@alice"), "{lines:?}");
}

#[test]
fn names_answers_each_channel_once() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    h.join(sa, "#c");
    let lines = h.ask(a, "NAMES #c,#C,#c,#nope,#nope");
    assert_eq!(codes(&lines), vec!["353", "366", "366"], "{lines:?}");
}
