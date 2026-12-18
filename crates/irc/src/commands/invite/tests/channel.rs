//! `INVITE` tests on the `channel` harness.

use super::super::*;
use crate::commands::tests::channel::*;

#[test]
fn invite_then_join_invite_only() {
    let (mut h, a, _, b, sb) = H::pair();
    h.cmd(b, "PART #c");
    h.cmd(a, "MODE #c +i");
    h.take(a);
    assert_eq!(
        h.cmd(a, "INVITE bob #C"),
        vec![format!(":{S} 341 alice bob #c")]
    );
    assert!(h.chan("#c").expect("#c").invites.contains(&sb));
    assert_eq!(h.take(b), vec![format!("{A} INVITE bob :#c")]);
    let l = h.cmd(b, "JOIN #c");
    assert_eq!(l[0], format!("{B} JOIN #c"));
    assert!(h.member("#c", sb));
    assert!(
        h.chan("#c").expect("#c").invites.is_empty(),
        "invite used up"
    );
}

#[test]
fn invite_is_sent_to_a_local_target() {
    let (mut h, a, _, b, _) = H::pair();
    h.cmd(b, "PART #c");
    h.take(a);
    assert_eq!(
        h.cmd(a, "INVITE bob #C"),
        vec![format!(":{S} 341 alice bob #c")]
    );
    assert_eq!(h.take(b), vec![format!("{A} INVITE bob :#c")]);
}

#[test]
fn invite_refused_by_apply_is_not_sent() {
    let (mut h, a, _, b, sb) = H::pair();
    let (c, sc) = h.client(3, "carol");
    let _ = (a, b);
    // bob is not op: apply drops the invite (the command would have answered 482 first).
    h.host_inject(InjectOp::Invite {
        session: sb,
        channel: "#c".into(),
        target: sc,
    });
    assert!(!h.chan("#c").expect("#c").invites.contains(&sc));
    assert_eq!(h.take(c), Vec::<String>::new());
}

#[test]
fn invite_bypasses_key_limit_and_ban() {
    let (mut h, a, _, b, sb) = H::pair();
    h.cmd(b, "PART #c");
    h.cmd(a, "MODE #c +klb k 1 bob");
    h.cmd(a, "INVITE bob #c");
    assert!(has(&h.cmd(b, "JOIN #c"), "JOIN #c"));
    assert!(h.member("#c", sb));
}

#[test]
fn invite_reports_away() {
    let (mut h, a, _, b, sb) = H::pair();
    h.cmd(b, "PART #c");
    h.host_inject(InjectOp::Away {
        session: sb,
        message: Some("lunch".into()),
    });
    h.take(a);
    assert_eq!(
        h.cmd(a, "INVITE bob #c"),
        vec![
            format!(":{S} 341 alice bob #c"),
            format!(":{S} 301 alice bob :lunch"),
        ]
    );
}

#[test]
fn invite_errors() {
    let (mut h, a, _, b, _) = H::pair();
    let (c, _) = h.client(3, "carol");
    assert_eq!(codes(&h.cmd(a, "INVITE bob")), vec!["461"]);
    assert_eq!(codes(&h.cmd(a, "INVITE bob :")), vec!["461"]);
    assert_eq!(
        h.cmd(a, "INVITE zed #c"),
        vec![format!(":{S} 401 alice zed :No such nick")]
    );
    assert_eq!(
        h.cmd(a, "INVITE carol #nope"),
        vec![format!(":{S} 403 alice #nope :No such channel")]
    );
    assert_eq!(
        h.cmd(c, "INVITE alice #c"),
        vec![format!(":{S} 442 carol #c :You're not on that channel")]
    );
    assert_eq!(
        h.cmd(a, "INVITE bob #c"),
        vec![format!(":{S} 443 alice bob #c :is already on channel")]
    );
    // Only ops may invite, with or without +i (IRCu `m_invite`, as core apply).
    assert_eq!(
        h.cmd(b, "INVITE carol #c"),
        vec![format!(":{S} 482 bob #c :You're not channel operator")]
    );
    h.cmd(a, "MODE #c +i");
    h.take(b);
    assert_eq!(
        h.cmd(b, "INVITE carol #c"),
        vec![format!(":{S} 482 bob #c :You're not channel operator")]
    );
    assert!(h.chan("#c").expect("#c").invites.is_empty());
    assert_eq!(codes(&h.cmd(a, "INVITE carol #c")), vec!["341"]);
}

#[test]
fn invite_without_arguments_lists_pending_invites() {
    let (mut h, a, _, _, _) = H::pair();
    let (c, _) = h.client(3, "carol");
    assert_eq!(
        h.cmd(c, "INVITE"),
        vec![format!(":{S} 347 carol :End of Invite List")]
    );
    h.cmd(a, "JOIN #d");
    h.cmd(a, "MODE #d +s");
    h.cmd(a, "INVITE carol #d");
    h.cmd(a, "INVITE carol #c");
    h.take(c);
    assert_eq!(
        h.cmd(c, "INVITE"),
        vec![
            format!(":{S} 346 carol :#c"),
            format!(":{S} 346 carol :#d"),
            format!(":{S} 347 carol :End of Invite List"),
        ]
    );
    // Joining uses up the invite.
    h.cmd(c, "JOIN #c");
    h.take(c);
    assert_eq!(codes(&h.cmd(c, "INVITE")), vec!["346", "347"]);
}
