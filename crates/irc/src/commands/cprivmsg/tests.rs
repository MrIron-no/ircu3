//! CPRIVMSG and CNOTICE on the `user` harness. Expected lines are IRCu's `s_user.c` `whisper`
//! (763-825) and `m_cprivmsg.c` 102-131.

use crate::commands::tests::user::*;
use crate::server::ConnId;

fn cmd(h: &mut H, conn: ConnId, text: &str) -> Vec<String> {
    h.send(conn, text);
    h.take(conn)
}

const NONE: [&str; 0] = [];

/// `#c`: alice (op), bob (voiced), carol; dave on `#d` only. Output consumed.
fn setup() -> (H, [ConnId; 4]) {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    let (b, _) = h.client(2, "bob");
    let (c, _) = h.client(3, "carol");
    let (d, _) = h.client(4, "dave");
    cmd(&mut h, a, "JOIN #c");
    cmd(&mut h, b, "JOIN #c");
    cmd(&mut h, c, "JOIN #c");
    cmd(&mut h, d, "JOIN #d");
    cmd(&mut h, a, "MODE #c +v bob");
    for x in [a, b, c, d] {
        h.take(x);
    }
    (h, [a, b, c, d])
}

#[test]
fn cprivmsg_and_cnotice_from_an_op_or_a_voiced_member() {
    let (mut h, [a, b, c, _]) = setup();
    assert_eq!(cmd(&mut h, a, "CPRIVMSG carol #c :hi there"), NONE);
    assert_eq!(
        h.take(c),
        [":alice!alice@192.0.2.1 PRIVMSG carol :hi there"]
    );
    assert_eq!(cmd(&mut h, b, "CNOTICE carol #C :psst"), NONE);
    assert_eq!(h.take(c), [":bob!bob@192.0.2.2 NOTICE carol :psst"]);
    // `301` for CPRIVMSG only.
    cmd(&mut h, c, "AWAY :out");
    assert_eq!(
        cmd(&mut h, a, "CPRIVMSG carol #c :x"),
        [format!(":{S} 301 alice carol :out")]
    );
    assert_eq!(cmd(&mut h, a, "CNOTICE carol #c :x"), NONE);
}

/// `s_user.c` `whisper` (ircu2 d62e82b): a sender with `echo-message` gets its CPRIVMSG and CNOTICE back as the
/// PRIVMSG and NOTICE the target got.
#[test]
fn cprivmsg_and_cnotice_are_echoed_with_echo_message() {
    let mut h = H::ready();
    let (a, _) = h.client_caps(1, "alice", "echo-message");
    let (c, _) = h.client(3, "carol");
    cmd(&mut h, a, "JOIN #c");
    cmd(&mut h, c, "JOIN #c");
    h.take(a);
    h.take(c);
    assert_eq!(
        cmd(&mut h, a, "CPRIVMSG carol #c :hi there"),
        [":alice!alice@192.0.2.1 PRIVMSG carol :hi there"]
    );
    assert_eq!(
        h.take(c),
        [":alice!alice@192.0.2.1 PRIVMSG carol :hi there"]
    );
    assert_eq!(
        cmd(&mut h, a, "CNOTICE carol #c :psst"),
        [":alice!alice@192.0.2.1 NOTICE carol :psst"]
    );
    assert_eq!(h.take(c), [":alice!alice@192.0.2.1 NOTICE carol :psst"]);
    // A refused whisper is not echoed.
    assert_eq!(
        cmd(&mut h, a, "CPRIVMSG nobody #c :x"),
        [format!(":{S} 401 alice nobody :No such nick")]
    );
}

/// `whisper`'s refusals in its order, for both commands (CNOTICE answers them too).
#[test]
fn whisper_refusals() {
    let (mut h, [a, _, c, d]) = setup();
    for command in ["CPRIVMSG", "CNOTICE"] {
        let cases = [
            (
                format!("{command} carol #c"),
                c,
                format!(":{S} 461 carol {command} :Not enough parameters"),
            ),
            (
                format!("{command} carol #c :"),
                c,
                format!(":{S} 461 carol {command} :Not enough parameters"),
            ),
            (
                format!("{command} nobody #c :x"),
                a,
                format!(":{S} 401 alice nobody :No such nick"),
            ),
            (
                format!("{command} carol #nope :x"),
                a,
                format!(":{S} 403 alice #nope :No such channel"),
            ),
            (
                format!("{command} carol #c :x"),
                d,
                format!(":{S} 442 dave #c :You're not on that channel"),
            ),
            (
                format!("{command} alice #c :x"),
                c,
                format!(":{S} 489 carol #c :You're neither voiced nor channel operator"),
            ),
            (
                format!("{command} dave #c :x"),
                a,
                format!(":{S} 441 alice dave #c :They aren't on that channel"),
            ),
        ];
        for (line, from, want) in cases {
            assert_eq!(cmd(&mut h, from, &line), [want], "{line}");
        }
    }
    assert_eq!(h.take(c), NONE);
}

/// CPRIVMSG skips the target-change limit (`whisper` never calls `check_target_limit`): an op reaches more members
/// at once than PRIVMSG's ten free targets would allow.
#[test]
fn cprivmsg_bypasses_the_target_limit() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    cmd(&mut h, a, "JOIN #c");
    let members: Vec<ConnId> = (2..=16)
        .map(|i| {
            let (c, _) = h.client(i, &format!("u{i}"));
            cmd(&mut h, c, "JOIN #c");
            c
        })
        .collect();
    for &c in &members {
        h.take(c);
    }
    h.take(a);
    for i in 2..=16 {
        assert_eq!(
            cmd(&mut h, a, &format!("CPRIVMSG u{i} #c :x")),
            NONE,
            "u{i}"
        );
    }
    for c in members {
        assert_eq!(h.take(c).len(), 1);
    }
    // PRIVMSG to new targets right after is still limited.
    let (z, _) = h.client(30, "z30");
    let mut throttled = false;
    for i in 31..=45 {
        h.client(i, &format!("z{i}"));
        throttled |= cmd(&mut h, a, &format!("PRIVMSG z{i} :x"))
            .iter()
            .any(|l| l.contains(" 439 "));
    }
    assert!(throttled, "PRIVMSG keeps IRCu's limit");
    h.take(z);
}

/// The target's `+R` (`477` to CPRIVMSG, nothing to CNOTICE) and SILENCE (dropped) still apply.
#[test]
fn whisper_respects_plus_r_and_silence() {
    let (mut h, [a, b, c, _]) = setup();
    cmd(&mut h, c, "MODE carol +R");
    assert_eq!(
        cmd(&mut h, a, "CPRIVMSG carol #c :x"),
        [format!(
            ":{S} 477 alice carol :You need to be identified to a registered account to contact this user -- you \
             can obtain an account from http://cservice.undernet.org/live/"
        )]
    );
    assert_eq!(cmd(&mut h, a, "CNOTICE carol #c :x"), NONE);
    assert_eq!(h.take(c), NONE);
    cmd(&mut h, c, "MODE carol -R");
    cmd(&mut h, c, "SILENCE bob!*@*");
    h.take(c);
    assert_eq!(cmd(&mut h, b, "CPRIVMSG carol #c :x"), NONE);
    assert_eq!(h.take(c), NONE);
    assert_eq!(cmd(&mut h, a, "CPRIVMSG carol #c :y"), NONE);
    assert_eq!(h.take(c), [":alice!alice@192.0.2.1 PRIVMSG carol :y"]);
}
