//! `TOPIC` tests, on the `channel` harness ([`crate::commands::tests::channel`]).

use super::*;
use crate::commands::tests::channel::*;

#[test]
fn topic_query_and_set() {
    let (mut h, a, _, b, _) = H::pair();
    assert_eq!(
        h.cmd(b, "TOPIC #c"),
        vec![format!(":{S} 331 bob #c :No topic is set.")]
    );
    assert_eq!(
        h.cmd(a, "TOPIC #c :hello world"),
        vec![format!("{A} TOPIC #c :hello world")]
    );
    assert_eq!(h.take(b), vec![format!("{A} TOPIC #c :hello world")]);
    let l = h.cmd(b, "TOPIC #c");
    assert_eq!(l[0], format!(":{S} 332 bob #c :hello world"));
    let set_at = h
        .chan("#c")
        .expect("#c")
        .topic
        .as_ref()
        .expect("topic")
        .set_at
        .wall_ms
        / 1000;
    assert_eq!(l[1], format!(":{S} 333 bob #c alice {set_at}"));
    assert_eq!(l.len(), 2);
    // An empty text clears the topic.
    h.cmd(a, "TOPIC #c :");
    h.take(b);
    assert!(h.chan("#c").expect("#c").topic.is_none());
    assert_eq!(codes(&h.cmd(b, "TOPIC #c")), vec!["331"]);
}

#[test]
fn topic_with_t_needs_op() {
    let (mut h, a, _, b, _) = H::pair();
    h.cmd(a, "MODE #c +t");
    h.take(b);
    assert_eq!(
        h.cmd(b, "TOPIC #c :mine"),
        vec![format!(":{S} 482 bob #c :You're not channel operator")]
    );
    assert!(h.chan("#c").expect("#c").topic.is_none());
    h.cmd(a, "MODE #c -t");
    h.take(b);
    assert_eq!(
        h.cmd(b, "TOPIC #c :mine"),
        vec![format!("{B} TOPIC #c :mine")]
    );
    assert_eq!(h.take(a), vec![format!("{B} TOPIC #c :mine")]);
}

#[test]
fn topic_by_a_member_who_cannot_send_is_404() {
    // IRCu `m_topic`: `482` under +t first, then `404` if the member cannot send, with or without +t.
    let (mut h, a, _, b, _) = H::pair();
    h.cmd(a, "MODE #c +m");
    h.take(b);
    assert_eq!(
        h.cmd(b, "TOPIC #c :mine"),
        vec![format!(":{S} 404 bob #c :Cannot send to channel")]
    );
    h.cmd(a, "MODE #c +t");
    h.take(b);
    assert_eq!(codes(&h.cmd(b, "TOPIC #c :mine")), vec!["482"], "+t first");
    h.cmd(a, "MODE #c -tm+b bob!*@*");
    h.take(b);
    assert_eq!(
        h.cmd(b, "TOPIC #c :mine"),
        vec![format!(":{S} 404 bob #c :Cannot send to channel")],
        "banned"
    );
    assert!(h.chan("#c").expect("#c").topic.is_none());
    h.cmd(a, "MODE #c +v bob");
    h.take(b);
    assert_eq!(
        h.cmd(b, "TOPIC #c :voiced"),
        vec![format!("{B} TOPIC #c :voiced")]
    );
}

#[test]
fn topic_errors() {
    let (mut h, a, _, _, _) = H::pair();
    let (c, _) = h.client(3, "carol");
    h.cmd(a, "TOPIC #c :t");
    assert_eq!(codes(&h.cmd(a, "TOPIC")), vec!["461"]);
    assert_eq!(
        h.cmd(a, "TOPIC #nope"),
        vec![format!(":{S} 403 alice #nope :No such channel")]
    );
    // A non-member may read the topic of a public channel but not set it.
    assert_eq!(codes(&h.cmd(c, "TOPIC #c")), vec!["332", "333"]);
    assert_eq!(
        h.cmd(c, "TOPIC #c :x"),
        vec![format!(":{S} 442 carol #c :You're not on that channel")]
    );
    h.cmd(a, "MODE #c +s");
    assert_eq!(codes(&h.cmd(c, "TOPIC #c")), vec!["403"], "secret");
    assert_eq!(codes(&h.cmd(c, "TOPIC #c :x")), vec!["403"], "secret");
    assert_eq!(codes(&h.cmd(c, "TOPIC #c,#nope")), vec!["403", "403"]);
}

#[test]
fn topic_is_cut_to_topiclen() {
    let (mut h, a, _, _, _) = H::pair();
    h.cmd(a, &format!("TOPIC #c :{}", "x".repeat(300)));
    let topic = h.chan("#c").expect("#c").topic.clone().expect("topic");
    assert_eq!(topic.text.len(), TOPICLEN);
}

/// `m_topic.c` `do_settopic`: a topic equal to the old one but for case (`ircd_strncmp`) is not sent to the channel;
/// only the setter gets its `TOPIC` back, with the new text, so it knows it went through.
#[test]
fn a_topic_unchanged_but_for_case_is_echoed_to_the_setter_only() {
    let (mut h, a, _, b, _) = H::pair();
    h.cmd(a, "TOPIC #c :Hello");
    h.take(b);
    assert_eq!(
        h.cmd(a, "TOPIC #c :hello"),
        vec![format!("{A} TOPIC #c :hello")]
    );
    assert_eq!(h.take(b), Vec::<String>::new());
    assert_eq!(
        h.cmd(a, "TOPIC #c :hello"),
        vec![format!("{A} TOPIC #c :hello")],
        "an identical topic too"
    );
    assert_eq!(h.take(b), Vec::<String>::new());
    // The text kept is the new one.
    let l = h.cmd(b, "TOPIC #c");
    assert_eq!(l[0], format!(":{S} 332 bob #c :hello"));
}
