//! `KICK` tests, on the `channel` harness ([`crate::commands::tests::channel`]).

use crate::commands::tests::channel::*;

#[test]
fn kick_is_seen_by_both() {
    let (mut h, a, _, b, sb) = H::pair();
    assert_eq!(
        h.cmd(a, "KICK #c bob :bye"),
        vec![format!("{A} KICK #c bob :bye")]
    );
    assert_eq!(h.take(b), vec![format!("{A} KICK #c bob :bye")]);
    assert!(!h.member("#c", sb));
}

/// `m_kick.c`: the reason is `parv[parc-1]`, so without one it is the target as typed; only an empty trailing reason
/// falls back to the kicker's nick.
#[test]
fn kick_reason_defaults_to_the_last_parameter() {
    let (mut h, a, _, b, _) = H::pair();
    assert_eq!(
        h.cmd(a, "KICK #c BOB"),
        vec![format!("{A} KICK #c bob :BOB")]
    );
    h.take(b);
    h.cmd(a, "JOIN #d");
    h.cmd(b, "JOIN #d");
    h.take(a);
    h.take(b);
    assert_eq!(
        h.cmd(a, "KICK #d bob :"),
        vec![format!("{A} KICK #d bob :alice")]
    );
}

/// `channel.c` `find_chasing`: a nick given up by a nick change less than `KILLCHASETIMELIMIT` (30 s) ago names the
/// user that changed it, for KICK and for MODE `+o`/`+v`; later it is `401`.
#[test]
fn kick_and_mode_chase_a_recent_nick_change() {
    let (mut h, a, _, b, sb) = H::pair();
    h.cmd(b, "NICK robert");
    h.take(a);
    assert_eq!(
        h.cmd(a, "MODE #c +v bob"),
        vec![format!("{A} MODE #c +v robert")]
    );
    assert_eq!(
        h.cmd(a, "KICK #c bob :out"),
        vec![format!("{A} KICK #c robert :out")]
    );
    assert!(!h.member("#c", sb));
    h.cmd(b, "JOIN #c");
    h.take(a);
    let later = h.now_ms + 30_000;
    h.advance(later);
    assert_eq!(codes(&h.cmd(a, "MODE #c +o bob")), vec!["401"]);
    assert_eq!(codes(&h.cmd(a, "KICK #c bob")), vec!["401"]);
}

#[test]
fn kick_by_non_op_is_482() {
    let (mut h, a, sa, b, _) = H::pair();
    assert_eq!(
        h.cmd(b, "KICK #c alice"),
        vec![format!(":{S} 482 bob #c :You're not channel operator")]
    );
    let (c, _) = h.client(3, "carol");
    assert_eq!(codes(&h.cmd(c, "KICK #c alice")), vec!["482"], "non-member");
    assert!(h.member("#c", sa));
    assert_eq!(h.take(a), Vec::<String>::new());
}

#[test]
fn kick_errors() {
    let (mut h, a, _, _, _) = H::pair();
    h.client(3, "carol");
    assert_eq!(codes(&h.cmd(a, "KICK")), vec!["461"]);
    assert_eq!(codes(&h.cmd(a, "KICK #c")), vec!["461"]);
    assert_eq!(
        h.cmd(a, "KICK #nope bob"),
        vec![format!(":{S} 403 alice #nope :No such channel")]
    );
    assert_eq!(
        h.cmd(a, "KICK #c zed"),
        vec![format!(":{S} 401 alice zed :No such nick")]
    );
    assert_eq!(
        h.cmd(a, "KICK #c Carol"),
        vec![format!(
            ":{S} 441 alice carol #c :They aren't on that channel"
        )]
    );
}
