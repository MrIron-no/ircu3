//! IRCv3 bot mode (<https://ircv3.net/specs/extensions/bot-mode>) across MODE, `004`/`005`, WHOIS, WHO
//! and message delivery, on the `channel` harness; and WHO's `d`/`x`/`z` flags from the replicated user
//! modes (ircu2 `whocmds.c` 198-212).

use ircu3_core::ids::SessionId;
use ircu3_core::netconfig::NetFeatures;
use ircu3_core::state::UserModes;
use ircu3_node::io::InjectOp;

use crate::commands::tests::channel::*;

fn bot_mode() -> NetFeatures {
    NetFeatures {
        bot_mode: true,
        ..NetFeatures::default()
    }
}

/// Off (the default): `B` is unknown (`501`, as IRCu has no `B`), `004` and `005` do not name it.
#[test]
fn bot_mode_is_unknown_while_the_feature_is_off() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    assert_eq!(
        h.cmd(a, "MODE alice +B"),
        [format!(":{S} 501 alice B :Unknown user MODE flag")]
    );
    let v = h.cmd(a, "VERSION");
    assert!(!v.iter().any(|l| l.contains("BOT=")), "{v:?}");
    let (myinfo, _) = welcome_modes(&mut h, 9, "dave");
    assert!(
        myinfo.ends_with(" dioswkgxczIR biklmnopstvrDdRcCuMZz bklov"),
        "{myinfo}"
    );
}

#[test]
fn a_bot_is_shown_as_one() {
    let mut h = H::ready();
    h.set_features(1, bot_mode());
    let (a, sa) = h.client(1, "robo");
    let (b, _) = h.client_caps(2, "bob", "message-tags");
    let (c, _) = h.client(3, "carol");
    let v = h.cmd(a, "VERSION");
    assert!(v.iter().any(|l| l.contains(" BOT=B ")), "{v:?}");
    let (myinfo, _) = welcome_modes(&mut h, 9, "dave");
    assert!(
        myinfo.ends_with(" dioswkgxczIRB biklmnopstvrDdRcCuMZz bklov"),
        "{myinfo}"
    );
    assert_eq!(
        h.cmd(a, "MODE robo +B"),
        [":robo!robo@192.0.2.1 MODE robo :+B"]
    );
    assert!(h.server.state().users[&sa].bot);
    assert_eq!(h.cmd(a, "MODE robo"), [format!(":{S} 221 robo +B")]);
    let whois = h.cmd(c, "WHOIS robo");
    assert!(
        whois.contains(&format!(":{S} 335 carol robo :is a Bot on testnet")),
        "{whois:?}"
    );
    for x in [a, b, c] {
        h.cmd(x, "JOIN #c");
    }
    h.take(a);
    h.take(b);
    let who = h.cmd(c, "WHO #c");
    assert!(
        who.iter()
            .any(|l| l.contains(" 352 carol #c robo 192.0.2.1 ") && l.contains(" H@B :")),
        "{who:?}"
    );
    // The valueless `bot` tag to `message-tags` clients only.
    h.cmd(a, "PRIVMSG #c :beep");
    let got = h.take(b);
    assert_eq!(got.len(), 1, "{got:?}");
    assert!(
        got[0].starts_with("@bot;msgid=")
            && got[0].ends_with(" :robo!robo@192.0.2.1 PRIVMSG #c :beep"),
        "{got:?}"
    );
    assert_eq!(h.take(c), [":robo!robo@192.0.2.1 PRIVMSG #c :beep"]);
    // `-B` clears it.
    assert_eq!(
        h.cmd(a, "MODE robo -B"),
        [":robo!robo@192.0.2.1 MODE robo :-B"]
    );
    assert!(!h.server.state().users[&sa].bot);
}

/// `d` for a deaf user and `x` for a hidden host (`+x` with an account) from the replicated modes, `z` from the
/// replicated `+z`, after the channel status (ircu2 `whocmds.c` 198-212).
#[test]
fn who_shows_deaf_hidden_and_tls_flags() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    let (c, _) = h.client(2, "carol");
    h.cmd(a, "MODE alice +d");
    h.cmd(a, "JOIN #c");
    h.cmd(c, "JOIN #c");
    let who = h.cmd(c, "WHO #c");
    assert!(
        who.iter()
            .any(|l| l.contains(" alice ") && l.contains(" H@d :")),
        "{who:?}"
    );
    let whox = h.cmd(c, "WHO #c %nf");
    assert!(
        whox.contains(&format!(":{S} 354 carol alice H@d")),
        "{whox:?}"
    );
    // A user of another server (no connection here): `x` and `z` come from the replicated modes.
    h.host_inject(InjectOp::Introduce {
        account_id: 0,
        account_flags: 0,
        tls_fingerprint: None,
        session: SessionId(900),
        nick: "far".into(),
        ident: "~f".into(),
        host: "far.example".into(),
        ip: "198.51.100.9".into(),
        realname: "Far".into(),
        account: Some("acct".into()),
        umodes: UserModes {
            hidden_host: true,
            ..UserModes::default()
        },
        tls: true,
        invisible: false,
        hydra: None,
    });
    let whox = h.cmd(c, "WHO far %nf");
    assert!(
        whox.contains(&format!(":{S} 354 carol far Hxz")),
        "{whox:?}"
    );
}
