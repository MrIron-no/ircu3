//! SILENCE on the `user` harness. Expected lines are IRCu's `m_silence.c` (`m_silence` 281-298,
//! `forward_silences` 117-188, `apply_silence` 62-104) and `s_err.c` 577-579, 1057, 1075.

use ircu3_core::event::UserModeChange;
use ircu3_core::rules;
use ircu3_node::io::InjectOp;

use crate::commands::tests::user::*;
use crate::server::ConnId;

fn cmd(h: &mut H, conn: ConnId, text: &str) -> Vec<String> {
    h.send(conn, text);
    h.take(conn)
}

const NONE: [&str; 0] = [];
const ME: &str = ":alice!alice@192.0.2.1";

fn list_of(h: &H, conn: ConnId) -> Vec<String> {
    let sid = h.server.session_of(conn).expect("registered");
    h.server.state().users[&sid].silence.clone()
}

/// Masks are normalised (`pretty_mask`), echoed with their sign and replicated (`UserSilence`); the list answers
/// `271`s and `272`.
#[test]
fn add_list_remove() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    assert_eq!(
        cmd(&mut h, a, "SILENCE"),
        [format!(":{S} 272 alice alice :End of Silence List")]
    );
    assert_eq!(
        cmd(&mut h, a, "SILENCE bob,+*.example.com,~friend!*@*"),
        [format!(
            "{ME} SILENCE +bob!*@*,+*!*@*.example.com,+~friend!*@*"
        )]
    );
    assert_eq!(
        list_of(&h, a),
        ["bob!*@*", "*!*@*.example.com", "~friend!*@*"]
    );
    assert_eq!(
        cmd(&mut h, a, "SILENCE"),
        [
            format!(":{S} 271 alice alice bob!*@*"),
            format!(":{S} 271 alice alice *!*@*.example.com"),
            format!(":{S} 271 alice alice ~friend!*@*"),
            format!(":{S} 272 alice alice :End of Silence List"),
        ]
    );
    // Covered by an entry: nothing changes, nothing is echoed. A wider mask replaces what it covers.
    assert_eq!(cmd(&mut h, a, "SILENCE +*!*@a.example.com"), NONE);
    assert_eq!(
        cmd(&mut h, a, "SILENCE *!*@*.com"),
        [format!("{ME} SILENCE -*!*@*.example.com,+*!*@*.com")]
    );
    assert_eq!(
        cmd(&mut h, a, "SILENCE -bob,-nobody"),
        [format!("{ME} SILENCE -bob!*@*")]
    );
    assert_eq!(list_of(&h, a), ["~friend!*@*", "*!*@*.com"]);
}

/// `SILENCE <nick>`: another user's list is shown only for a channel service (`+k`); `272` names the user.
#[test]
fn list_of_another_user() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    let (b, sb) = h.client(2, "bob");
    cmd(&mut h, b, "SILENCE *!*@spam");
    assert_eq!(
        cmd(&mut h, a, "SILENCE Bob"),
        [format!(":{S} 272 alice bob :End of Silence List")]
    );
    h.host_inject(InjectOp::UserMode {
        session: sb,
        changes: vec![UserModeChange::ChServ { on: true }],
    });
    assert_eq!(
        cmd(&mut h, a, "SILENCE bob"),
        [
            format!(":{S} 271 alice bob *!*@spam"),
            format!(":{S} 272 alice bob :End of Silence List"),
        ]
    );
}

/// `MAXSILES` 25: `511` for each addition past it; `520` for an IP mask wider than IRCu allows a local user.
#[test]
fn full_list_and_too_wide_masks() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    let masks: Vec<String> = (0..rules::MAX_SILENCE)
        .map(|i| format!("*!*@h{i}"))
        .collect();
    let lines = cmd(&mut h, a, &format!("SILENCE {}", masks[..15].join(",")));
    assert_eq!(lines.len(), 1);
    // MAXPARA: at most 15 changes per command.
    let lines = cmd(&mut h, a, &format!("SILENCE {}", masks[15..].join(",")));
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(list_of(&h, a).len(), rules::MAX_SILENCE);
    assert_eq!(
        cmd(&mut h, a, "SILENCE +*!*@new,+*!*@new2"),
        [
            format!(":{S} 511 alice *!*@new :Your silence list is full"),
            format!(":{S} 511 alice *!*@new2 :Your silence list is full"),
        ]
    );
    assert_eq!(list_of(&h, a).len(), rules::MAX_SILENCE);
    assert_eq!(
        cmd(&mut h, a, "SILENCE -*!*@h0,*!*@10.0.0.0/8,*!*@10.1.0.0/16"),
        [
            format!(":{S} 520 alice *!*@10.0.0.0/8 :Mask is too wide"),
            format!("{ME} SILENCE -*!*@h0,+*!*@10.1.0.0/16"),
        ]
    );
}

/// Silenced: PRIVMSG, NOTICE and TAGMSG are dropped without a reply (no `301` either); an exception lets one through.
#[test]
fn silenced_messages_are_dropped() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    let (b, _) = h.client_caps(2, "bob", "message-tags");
    cmd(&mut h, a, "AWAY :gone");
    cmd(&mut h, a, "SILENCE *!*@192.0.2.*,~carol!*@*");
    h.take(a);
    for line in [
        "PRIVMSG alice :hi",
        "NOTICE alice :hi",
        "@+typing=active TAGMSG alice",
    ] {
        assert_eq!(cmd(&mut h, b, line), NONE, "{line}");
    }
    assert_eq!(h.take(a), NONE);
    let (c, _) = h.client(3, "carol");
    assert_eq!(
        cmd(&mut h, c, "PRIVMSG alice :hi"),
        [format!(":{S} 301 carol alice :gone")]
    );
    assert_eq!(h.take(a), [":carol!carol@192.0.2.3 PRIVMSG alice :hi"]);
}

/// `m_invite.c` 142-146: an INVITE to a user who silences the inviter is dropped silently, after `401`, before the
/// channel checks; `+R` refuses it with `477`.
#[test]
fn invite_checks_plus_r_and_silence() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    let (b, _) = h.client(2, "bob");
    cmd(&mut h, a, "JOIN #c");
    cmd(&mut h, b, "SILENCE alice!*@*");
    h.take(a);
    h.take(b);
    assert_eq!(cmd(&mut h, a, "INVITE bob #c"), NONE);
    assert_eq!(cmd(&mut h, a, "INVITE bob #nope"), NONE, "before 403");
    assert_eq!(h.take(b), NONE);
    cmd(&mut h, b, "SILENCE -alice!*@*");
    cmd(&mut h, b, "MODE bob +R");
    h.take(b);
    assert_eq!(
        cmd(&mut h, a, "INVITE bob #c"),
        [format!(
            ":{S} 477 alice bob :You need to be identified to a registered account to contact this user -- you can \
             obtain an account from http://cservice.undernet.org/live/"
        )]
    );
    cmd(&mut h, b, "MODE bob -R");
    h.take(b);
    assert_eq!(
        cmd(&mut h, a, "INVITE bob #c"),
        [format!(":{S} 341 alice bob #c")]
    );
    assert_eq!(h.take(b), [":alice!alice@192.0.2.1 INVITE bob :#c"]);
}
