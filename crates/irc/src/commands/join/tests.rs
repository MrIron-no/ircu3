//! `JOIN` tests, on the `channel` harness ([`crate::commands::tests::channel`]).

use super::*;
use crate::commands::tests::channel::*;

#[test]
fn join_creates_and_is_echoed_by_the_view_diff() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    let l = h.cmd(a, "JOIN #c");
    assert_eq!(l[0], format!("{A} JOIN #c"));
    assert!(has(&l, " 353 alice = #c :@alice"), "{l:?}");
    assert!(has(&l, " 366 alice #c "), "{l:?}");
    assert!(h.chan("#c").expect("#c").members[&sa].op);
}

#[test]
fn two_clients_see_each_others_join_and_part() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    let (b, sb) = h.client(2, "bob");
    h.cmd(a, "JOIN #c");
    let lb = h.cmd(b, "JOIN #C");
    assert_eq!(lb[0], format!("{B} JOIN #c"));
    assert_eq!(h.take(a), vec![format!("{B} JOIN #c")]);
    assert!(
        !h.chan("#c").expect("#c").members[&sb].op,
        "existing channel gives no op"
    );
    assert_eq!(
        h.cmd(b, "PART #c :see ya"),
        vec![format!("{B} PART #c :see ya")]
    );
    assert_eq!(h.take(a), vec![format!("{B} PART #c :see ya")]);
}

#[test]
fn join_needs_a_channel() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    assert_eq!(
        h.cmd(a, "JOIN"),
        vec![format!(":{S} 461 alice JOIN :Not enough parameters")]
    );
    assert_eq!(codes(&h.cmd(a, "JOIN :")), vec!["461"]);
}

#[test]
fn join_lists_with_keys() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    let (b, sb) = h.client(2, "bob");
    h.cmd(a, "JOIN #k1,#k2");
    h.cmd(a, "MODE #k1 +k one");
    h.cmd(a, "MODE #k2 +k two");
    // Keys line up with names; an empty key is no key.
    let l = h.cmd(b, "JOIN #k1,#open,#k2 one,,two");
    assert_eq!(codes(&l).iter().filter(|c| *c == "366").count(), 3, "{l:?}");
    for c in ["#k1", "#open", "#k2"] {
        assert!(h.member(c, sb), "{c}");
    }
    h.cmd(b, "PART #k1,#k2");
    let l = h.cmd(b, "JOIN #k1,#k2 nope");
    assert_eq!(codes(&l), vec!["475", "475"]);
    assert_eq!(l[0], format!(":{S} 475 bob #k1 :Cannot join channel (+k)"));
    assert!(!h.member("#k1", sb) && !h.member("#k2", sb));
}

#[test]
fn join_0_parts_everything_first() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    h.cmd(a, "JOIN #a,#b");
    let l = h.cmd(a, "JOIN 0");
    assert!(
        l.contains(&format!("{A} PART #a :Left all channels")),
        "{l:?}"
    );
    assert!(
        l.contains(&format!("{A} PART #b :Left all channels")),
        "{l:?}"
    );
    assert!(h.server.state().users[&sa].channels.is_empty());
    // Only the names after the last 0 are joined.
    h.cmd(a, "JOIN #a");
    let l = h.cmd(a, "JOIN #x,0,#z");
    assert!(has(&l, "PART #a"), "{l:?}");
    assert!(has(&l, "JOIN #z"), "{l:?}");
    assert!(!h.member("#x", sa) && h.member("#z", sa));
}

#[test]
fn join_bad_names() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    assert_eq!(
        h.cmd(a, "JOIN foo"),
        vec![format!(":{S} 403 alice foo :No such channel")]
    );
    let long = format!("#{}", "x".repeat(200));
    assert_eq!(
        h.cmd(a, &format!("JOIN {long}")),
        vec![format!(":{S} 403 alice {long} :No such channel")]
    );
    // IRCu's m_join answers every bad name 403 (never 476).
    assert_eq!(
        codes(&h.cmd(a, "JOIN &local,#a\x01b,#a\x07b")),
        vec!["403", "403", "403"]
    );
    assert!(h.server.state().channels.is_empty());
}

#[test]
fn join_twice_is_silent() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    h.cmd(a, "JOIN #c");
    assert_eq!(h.cmd(a, "JOIN #c"), Vec::<String>::new());
}

#[test]
fn join_more_than_maxchannels_is_405_and_stops() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    let names: Vec<String> = (0..12).map(|i| format!("#c{i}")).collect();
    let l = h.cmd(a, &format!("JOIN {}", names.join(",")));
    assert_eq!(
        l.iter().filter(|l| l.contains(" 405 ")).collect::<Vec<_>>(),
        vec![&format!(
            ":{S} 405 alice #c10 :You have joined too many channels"
        )]
    );
    assert_eq!(h.server.state().users[&sa].channels.len(), MAX_CHANNELS);
    assert!(
        h.chan("#c11").is_none(),
        "processing stops at the first 405"
    );
}

#[test]
fn join_restrictions() {
    let (mut h, a, _, b, sb) = H::pair();
    h.cmd(b, "PART #c");
    h.take(a);
    let (c, sc) = h.client(3, "carol");
    h.cmd(a, "MODE #c +i");
    assert_eq!(
        h.cmd(b, "JOIN #c"),
        vec![format!(":{S} 473 bob #c :Cannot join channel (+i)")]
    );
    h.cmd(a, "MODE #c -i+l 1");
    assert_eq!(
        h.cmd(b, "JOIN #c"),
        vec![format!(":{S} 471 bob #c :Cannot join channel (+l)")]
    );
    h.cmd(a, "MODE #c -l+b bob");
    assert_eq!(
        h.cmd(b, "JOIN #c"),
        vec![format!(":{S} 474 bob #c :Cannot join channel (+b)")]
    );
    // Ban exceptions are off by default: `+e` is an unknown mode and the ban holds.
    assert_eq!(
        h.cmd(a, "MODE #c +e *!*@192.0.2.2")[0],
        format!(":{S} 472 alice e :is unknown mode char to me")
    );
    assert_eq!(codes(&h.cmd(b, "JOIN #c")), vec!["474"]);
    // Enabled by the network config, an except overrides the ban.
    h.set_exceptions(1, true);
    h.cmd(a, "MODE #c +e *!*@192.0.2.2");
    assert!(has(&h.cmd(b, "JOIN #c"), "JOIN #c"));
    assert!(h.member("#c", sb));
    h.cmd(a, "MODE #c +k key");
    assert_eq!(
        h.cmd(c, "JOIN #c"),
        vec![format!(":{S} 475 carol #c :Cannot join channel (+k)")]
    );
    assert!(has(&h.cmd(c, "JOIN #c key"), "JOIN #c"));
    assert!(h.member("#c", sc));
}

/// `m_join.c` 162-166: an operator holding `CHAN_LIMIT` may join more than `MAXCHANNELS` channels.
#[test]
fn chan_limit_lifts_maxchannels() {
    use crate::commands::tests::oper::{H, has, server_cfg};
    let mut h = H::ready(server_cfg());
    let o = h.oper(1, "op");
    let names: Vec<String> = (0..12).map(|i| format!("#c{i}")).collect();
    let lines = h.ask(o, &format!("JOIN {}", names.join(",")));
    assert!(!has(&lines, " 405 "), "{lines:?}");
    let session = h.server.session_of(o).expect("registered");
    assert_eq!(h.server.state().users[&session].channels.len(), 12);
}
