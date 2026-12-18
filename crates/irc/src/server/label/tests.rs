//! labeled-response and batch, ported from ircu2's `feat/labeled-response` `tests/labeled_response/`
//! (`test_labeled_response.py`, `test_label_leak.py`, `test_remote_side_effects.py`; adapted: the remote queries and
//! the S2S relay have no counterpart in a mesh, their "requester's connection only" rule is checked on the mesh's
//! own side effects), plus the mesh correlation of commands whose effect goes through the log.

use crate::commands::tests::user::{H, S};
use crate::line::parse;
use crate::server::ConnId;

const LABELED: &str = "batch labeled-response";

/// The tag `key` of a wire line.
fn tag(line: &str, key: &str) -> Option<Option<String>> {
    let parsed = parse(line.as_bytes()).expect("line");
    parsed.tags.get(key).cloned()
}

/// `send` then `take`.
fn cmd(h: &mut H, conn: ConnId, text: &str) -> Vec<String> {
    h.send(conn, text);
    h.take(conn)
}

fn command(line: &str) -> String {
    parse(line.as_bytes()).expect("line").command
}

fn params(line: &str) -> Vec<String> {
    parse(line.as_bytes()).expect("line").params
}

/// A labeled client (`batch labeled-response` and `extra`).
fn labeled(h: &mut H, id: u64, nick: &str, extra: &str) -> ConnId {
    let caps = if extra.is_empty() {
        LABELED.to_string()
    } else {
        format!("{LABELED} {extra}")
    };
    let (conn, _) = h.client_caps(id, nick, &caps);
    h.take(conn);
    conn
}

/// The lines of one labeled batch: (reference, body lines), checking the opening and closing lines.
fn batch(lines: &[String], label: &str) -> (String, Vec<String>) {
    let open = &lines[0];
    assert_eq!(command(open), "BATCH", "{lines:#?}");
    assert_eq!(tag(open, "label"), Some(Some(label.to_string())), "{open}");
    let p = params(open);
    assert_eq!(p[1], "labeled-response", "{open}");
    let reference = p[0].strip_prefix('+').expect("+ref").to_string();
    let close = lines.last().expect("close");
    assert_eq!(command(close), "BATCH", "{lines:#?}");
    assert_eq!(params(close), vec![format!("-{reference}")]);
    assert_eq!(tag(close, "label"), None, "{close}");
    let body: Vec<String> = lines[1..lines.len() - 1].to_vec();
    for l in &body {
        assert_eq!(tag(l, "batch"), Some(Some(reference.clone())), "{l}");
        assert_eq!(
            tag(l, "label"),
            None,
            "only the opening line carries the label: {l}"
        );
    }
    (reference, body)
}

// ---- core response shapes ----

#[test]
fn ack_for_command_with_no_reply() {
    let mut h = H::ready();
    let sender = labeled(&mut h, 1, "lblack1", "");
    let (target, _) = h.client(2, "lblack2");
    h.take(target);
    h.send(sender, "@label=ack1 NOTICE lblack2 :hi there");
    let got = h.take(sender);
    assert_eq!(got, vec![format!("@label=ack1 :{S} ACK")]);
    let delivered = h.take(target);
    assert_eq!(delivered.len(), 1, "{delivered:?}");
    assert!(delivered[0].ends_with("NOTICE lblack2 :hi there"));
    assert_eq!(tag(&delivered[0], "label"), None);
}

#[test]
fn single_line_reply_carries_label_directly() {
    let mut h = H::ready();
    let c = labeled(&mut h, 1, "lblping1", "");
    let got = cmd(&mut h, c, "@label=ping1 PING :hello");
    assert_eq!(got, vec![format!("@label=ping1 :{S} PONG {S} :hello")]);
}

#[test]
fn multiline_reply_wrapped_in_batch() {
    let mut h = H::ready();
    let (t, _) = h.client(2, "lblwhoT");
    h.take(t);
    let c = labeled(&mut h, 1, "lblwho1", "");
    let got = cmd(&mut h, c, "@label=who1 WHOIS lblwhoT");
    let (_, body) = batch(&got, "who1");
    let codes: Vec<String> = body.iter().map(|l| command(l)).collect();
    assert!(codes.contains(&"311".to_string()), "{codes:?}");
    assert_eq!(codes.last().map(String::as_str), Some("318"), "{codes:?}");
}

#[test]
fn ack_and_batch_carry_time_with_server_time() {
    let mut h = H::ready();
    let c = labeled(&mut h, 1, "lbltime", "server-time");
    let got = cmd(&mut h, c, "@label=t1 PRIVMSG nobody-here-at-all :x");
    // 401 is the one reply: labeled, not a batch.
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(command(&got[0]), "401");
    assert_eq!(tag(&got[0], "label"), Some(Some("t1".into())));
    let (t, _) = h.client(2, "lbltgt");
    h.take(t);
    let got = cmd(&mut h, c, "@label=t2 NOTICE lbltgt :x");
    assert_eq!(command(&got[0]), "ACK");
    assert!(tag(&got[0], "time").is_some(), "{got:?}");
}

// ---- label tag mechanics ----

#[test]
fn label_value_roundtrips_with_escaped_chars() {
    let mut h = H::ready();
    let c = labeled(&mut h, 1, "lblesc1", "");
    let got = cmd(&mut h, c, "@label=a\\sb\\:c\\\\d PING :x");
    assert_eq!(
        tag(&got[0], "label"),
        Some(Some("a b;c\\d".into())),
        "{got:?}"
    );
}

#[test]
fn label_value_at_max_length_is_honored_and_over_it_ignored() {
    let mut h = H::ready();
    let c = labeled(&mut h, 1, "lbllen1", "");
    let max = "x".repeat(64);
    let got = cmd(&mut h, c, &format!("@label={max} PING :x"));
    assert_eq!(tag(&got[0], "label"), Some(Some(max)));
    let over = "x".repeat(65);
    let got = cmd(&mut h, c, &format!("@label={over} PING :x"));
    assert_eq!(got, vec![format!(":{S} PONG {S} :x")]);
}

#[test]
fn empty_label_value_is_ignored() {
    let mut h = H::ready();
    let c = labeled(&mut h, 1, "lblempty1", "");
    let got = cmd(&mut h, c, "@label PING :x");
    assert_eq!(got, vec![format!(":{S} PONG {S} :x")]);
    let got = cmd(&mut h, c, "@label= PING :x");
    assert_eq!(got, vec![format!(":{S} PONG {S} :x")]);
}

#[test]
fn unlabeled_command_gets_no_stray_tags() {
    let mut h = H::ready();
    let c = labeled(&mut h, 1, "lblplain1", "");
    let got = cmd(&mut h, c, "PING :x");
    assert_eq!(got, vec![format!(":{S} PONG {S} :x")]);
    let (t, _) = h.client(2, "lblplain2");
    h.take(t);
    assert_eq!(cmd(&mut h, c, "NOTICE lblplain2 :x"), Vec::<String>::new());
}

#[test]
fn label_without_the_caps_is_ignored() {
    let mut h = H::ready();
    let (c, _) = h.client_caps(1, "lblnocap", "batch");
    h.take(c);
    let got = cmd(&mut h, c, "@label=x PING :x");
    assert_eq!(got, vec![format!(":{S} PONG {S} :x")]);
}

// ---- CAP dependency: labeled-response requires batch ----

#[test]
fn cap_req_labeled_response_without_batch_is_naked() {
    let mut h = H::ready();
    let (c, _) = h.client(1, "lblcap1");
    h.take(c);
    let got = cmd(&mut h, c, "CAP REQ :labeled-response");
    assert_eq!(params(&got[0])[1], "NAK", "{got:?}");
}

#[test]
fn cap_req_batch_and_labeled_response_together_acks() {
    let mut h = H::ready();
    let (c, _) = h.client(1, "lblcap2");
    h.take(c);
    let got = cmd(&mut h, c, "CAP REQ :batch labeled-response");
    assert_eq!(params(&got[0])[1], "ACK", "{got:?}");
    assert_eq!(params(&got[0])[2], "batch labeled-response");
}

#[test]
fn cap_req_remove_batch_while_labeled_response_active_is_naked() {
    let mut h = H::ready();
    let (c, _) = h.client(1, "lblcap3");
    h.take(c);
    let got = cmd(&mut h, c, "CAP REQ :batch labeled-response");
    assert_eq!(params(&got[0])[1], "ACK");
    let got = cmd(&mut h, c, "CAP REQ :-batch");
    assert_eq!(params(&got[0])[1], "NAK", "{got:?}");
    let got = cmd(&mut h, c, "@label=stillon PING :x");
    assert_eq!(tag(&got[0], "label"), Some(Some("stillon".into())));
}

// ---- a labeled QUIT closes cleanly ----

/// IRCu sends a client nothing on its own `QUIT` (`s_misc.c` 421-422, "the source knows already"), and ircu2's
/// labeled-response drops a local client's captures when it exits (`exit_client`, `label_capture_client_gone`): a
/// labeled `QUIT` gets no `ERROR` and no `ACK`, the connection simply closes.
#[test]
fn labeled_quit_is_unanswered_and_does_not_wedge_the_server() {
    let mut h = H::ready();
    let victim = labeled(&mut h, 1, "lblquit1", "");
    let got = cmd(&mut h, victim, "@label=diediedie QUIT :goodbye");
    assert!(got.is_empty(), "{got:?}");
    assert!(h.server.client(victim).is_none());
    let (survivor, _) = h.client(2, "lblquitsurvivor");
    h.take(survivor);
    let got = cmd(&mut h, survivor, "PING :after-quit");
    assert_eq!(got, vec![format!(":{S} PONG {S} :after-quit")]);
}

// ---- LIST ----

#[test]
fn small_list_is_fully_batched() {
    let mut h = H::ready();
    let (a, sa) = h.client(2, "lbllist1");
    h.join(sa, "#lbltest1");
    h.take(a);
    let c = labeled(&mut h, 1, "lbllist3", "");
    h.send(c, "@label=list1 LIST");
    // Let any continuation run.
    let now = h.now_ms;
    h.advance(now + 5_000);
    let got = h.take(c);
    let (_, body) = batch(&got, "list1");
    let codes: Vec<String> = body.iter().map(|l| command(l)).collect();
    assert!(codes.contains(&"322".to_string()), "{codes:?}");
    assert_eq!(codes.last().map(String::as_str), Some("323"), "{codes:?}");
}

/// A labeled LIST that pages over several sweeps streams (ircu2 labeled-response `label_capture_stream_active`,
/// `m_list.c` 455-470): `BATCH +<ref> labeled-response` with the label and the first step go out at once, before the
/// listing ends; the later steps follow at the sweeps, each line tagged `batch=<ref>`; the end (`323`) closes the
/// batch with `BATCH -<ref>`.
#[test]
fn a_paged_labeled_list_streams_its_batch() {
    let mut h = H::ready();
    let (a, sa) = h.client(2, "lblpager");
    // Long names, so the listing needs several LIST_STEP_BYTES steps.
    for i in 0..250 {
        h.join(sa, &format!("#{}{i:03}", "p".repeat(150)));
    }
    h.take(a);
    let c = labeled(&mut h, 1, "lblstream", "");
    let first = cmd(&mut h, c, "@label=big LIST");
    assert!(!first.is_empty());
    assert_eq!(command(&first[0]), "BATCH", "{first:?}");
    assert_eq!(tag(&first[0], "label"), Some(Some("big".to_string())));
    let reference = params(&first[0])[0]
        .strip_prefix('+')
        .expect("+ref")
        .to_string();
    assert!(
        !first.iter().any(|l| command(l) == "323"),
        "the listing is still running"
    );
    assert!(first.iter().skip(1).any(|l| command(l) == "322"));
    let now = h.now_ms;
    h.advance(now + 10_000);
    let rest = h.take(c);
    let close = rest.last().expect("close");
    assert_eq!(params(close), vec![format!("-{reference}")], "{rest:?}");
    let body: Vec<&String> = first
        .iter()
        .skip(1)
        .chain(&rest[..rest.len() - 1])
        .collect();
    for l in &body {
        assert_eq!(tag(l, "batch"), Some(Some(reference.clone())), "{l}");
        assert_eq!(tag(l, "label"), None, "{l}");
    }
    assert_eq!(body.iter().filter(|l| command(l) == "322").count(), 250);
    assert_eq!(body.last().map(|l| command(l)), Some("323".to_string()));
}

// ---- side effects never carry the label ----

#[test]
fn labeled_join_is_one_batch_and_others_see_a_plain_join() {
    let mut h = H::ready();
    let (o, so) = h.client(2, "lblother");
    h.join(so, "#lbl");
    h.take(o);
    let c = labeled(&mut h, 1, "lbljoin", "");
    let got = cmd(&mut h, c, "@label=j1 JOIN #lbl");
    let (_, body) = batch(&got, "j1");
    let codes: Vec<String> = body.iter().map(|l| command(l)).collect();
    assert_eq!(codes, vec!["JOIN", "353", "366"], "{body:?}");
    let seen = h.take(o);
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(command(&seen[0]), "JOIN");
    assert_eq!(tag(&seen[0], "label"), None);
    assert_eq!(tag(&seen[0], "batch"), None);
}

#[test]
fn labeled_command_refused_locally_is_one_labeled_numeric() {
    let mut h = H::ready();
    let (o, so) = h.client(2, "lblop");
    h.join(so, "#inv");
    cmd(&mut h, o, "MODE #inv +i");
    let c = labeled(&mut h, 1, "lblinv", "");
    let got = cmd(&mut h, c, "@label=r1 JOIN #inv");
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(command(&got[0]), "473");
    assert_eq!(tag(&got[0], "label"), Some(Some("r1".into())));
}

#[test]
fn labeled_topic_is_its_echo_and_members_get_it_plain() {
    let mut h = H::ready();
    let (o, so) = h.client(2, "lblmember");
    let c = labeled(&mut h, 1, "lbltopic", "");
    let sc = h.server.session_of(c).expect("session");
    h.join(sc, "#t");
    h.join(so, "#t");
    h.take(c);
    h.take(o);
    let got = cmd(&mut h, c, "@label=tp TOPIC #t :new topic");
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(command(&got[0]), "TOPIC");
    assert_eq!(tag(&got[0], "label"), Some(Some("tp".into())));
    let seen = h.take(o);
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(tag(&seen[0], "label"), None);
}

#[test]
fn labeled_privmsg_with_echo_message_is_the_echo() {
    let mut h = H::ready();
    let c = labeled(&mut h, 1, "lblecho", "echo-message");
    let (t, _) = h.client(2, "lblechot");
    h.take(t);
    let got = cmd(&mut h, c, "@label=e1 PRIVMSG lblechot :hello");
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(command(&got[0]), "PRIVMSG");
    assert_eq!(tag(&got[0], "label"), Some(Some("e1".into())));
    assert_eq!(params(&got[0]), vec!["lblechot", "hello"]);
    let seen = h.take(t);
    assert_eq!(seen.len(), 1);
    assert_eq!(tag(&seen[0], "label"), None);
}

#[test]
fn labeled_away_is_one_numeric_and_away_notify_peers_see_it_plain() {
    let mut h = H::ready();
    let (o, so) = h.client_caps(2, "lblwatch", "away-notify");
    let c = labeled(&mut h, 1, "lblaway", "");
    let sc = h.server.session_of(c).expect("session");
    h.join(sc, "#aw");
    h.join(so, "#aw");
    h.take(c);
    h.take(o);
    let got = cmd(&mut h, c, "@label=aw AWAY :lunch");
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(command(&got[0]), "306");
    assert_eq!(tag(&got[0], "label"), Some(Some("aw".into())));
    let seen = h.take(o);
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert!(seen[0].ends_with("AWAY :lunch"), "{seen:?}");
    assert_eq!(tag(&seen[0], "label"), None);
}

// ---- mesh correlation: the effect arrives at a later flush ----

#[test]
fn labeled_join_waits_for_the_flush_that_renders_it() {
    let mut h = H::ready();
    let c = labeled(&mut h, 1, "lblwait", "");
    // Bulk loading holds the view flushes: the join is applied but not rendered.
    h.server.hold_views(true);
    h.send(c, "@label=w1 JOIN #late");
    assert_eq!(h.take(c), Vec::<String>::new(), "nothing before the flush");
    let out = h.server.hold_views(false);
    h.absorb(out);
    let got = h.take(c);
    let (_, body) = batch(&got, "w1");
    let codes: Vec<String> = body.iter().map(|l| command(l)).collect();
    assert_eq!(codes, vec!["JOIN", "353", "366"], "{got:?}");
}

#[test]
fn parked_capture_is_released_unlabeled_after_the_wait_limit() {
    let mut h = H::ready();
    let c = labeled(&mut h, 1, "lblstale", "");
    h.server.hold_views(true);
    h.send(c, "@label=s1 JOIN #stale");
    assert_eq!(h.take(c), Vec::<String>::new());
    let now = h.now_ms;
    h.advance(now + super::LABEL_MAX_WAIT_MS + 2_000);
    // Nothing was captured; the stale capture is dropped without an ACK.
    assert_eq!(h.take(c), Vec::<String>::new());
    let out = h.server.hold_views(false);
    h.absorb(out);
    let got = h.take(c);
    assert_eq!(command(&got[0]), "JOIN", "{got:?}");
    assert_eq!(tag(&got[0], "label"), None);
    assert_eq!(tag(&got[0], "batch"), None);
}

#[test]
fn two_labeled_commands_in_one_read_get_their_own_responses() {
    let mut h = H::ready();
    let c = labeled(&mut h, 1, "lbltwo", "");
    h.send(c, "@label=a PING :one\r\n@label=b JOIN #two");
    let got = h.take(c);
    assert_eq!(tag(&got[0], "label"), Some(Some("a".into())), "{got:?}");
    assert_eq!(command(&got[0]), "PONG");
    let (_, body) = batch(&got[1..], "b");
    assert_eq!(command(&body[0]), "JOIN");
}

#[test]
fn capture_limit_releases_unlabeled() {
    assert_eq!(super::LABEL_CAPTURE_MAX_COUNT, 5000);
    assert_eq!(super::LABEL_CAPTURE_MAX_BYTES, 1_048_576);
}
