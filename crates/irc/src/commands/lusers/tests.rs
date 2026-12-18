//! `LUSERS` tests, on the `query` harness ([`crate::commands::tests::query`]).

use crate::commands::tests::query::*;
use ircu3_core::event::{ChanFlag, ModeChange, Payload};

#[test]
fn lusers_counts() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    h.client(2, "bob");
    h.join(sa, "#c");
    let lines = h.ask(a, "LUSERS");
    assert_eq!(
        codes(&lines),
        vec!["251", "254", "255", "NOTICE"],
        "{lines:?}"
    );
    assert!(
        has(&lines, ":Highest connection count: 2 (2 clients)"),
        "{lines:?}"
    );
    assert!(has(&lines, ":There are 2 users"), "{lines:?}");
}

#[test]
fn lusers_counts_invisible_users_apart() {
    // IRCu 251: users without +i, then those with it.
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    let (b, _) = h.client(2, "bob");
    h.client(3, "carol");
    h.invisible(b);
    assert!(
        has(
            &h.ask(a, "LUSERS"),
            ":There are 2 users and 1 invisible on 1 servers"
        ),
        "{:?}",
        h.ask(a, "LUSERS")
    );
}

/// `m_lusers.c` 124-125: `254` is `UserStats.channels`, every channel `get_channel` created (`channel.c` 1374),
/// secret ones included. A channel held only by split-hidden users is gone, as IRCu's split removes those users.
#[test]
fn lusers_counts_secret_but_not_split_only_channels() {
    let (mut h, mut p, a, sa) = with_peer();
    h.join(sa, "#pub");
    h.join(sa, "#sec");
    h.mode(
        sa,
        "#sec",
        vec![ModeChange::Flag {
            flag: ChanFlag::Secret,
            on: true,
        }],
    );
    p.event(
        &mut h,
        Payload::ChannelJoin {
            session: FAR,
            channel: "#far".into(),
            key: None,
        },
    );
    let until = h.now_ms + 100;
    p.live_until(&mut h, until);
    // #c, #pub, #sec and #far.
    assert!(has(&h.ask(a, "LUSERS"), &format!(":{S} 254 alice 4 ")));
    split(&mut h);
    // #far is held only by a split-hidden user now.
    assert!(has(&h.ask(a, "LUSERS"), &format!(":{S} 254 alice 3 ")));
}

/// `m_lusers.c` 110-113: the second parameter is the server (`hunt_server_cmd` with `MustBeOper` = `HIS_REMOTE`);
/// the first, a mask, is ignored.
#[test]
fn lusers_server_form_follows_his_remote() {
    use crate::config::{HisConfig, ServerConfig};
    let mut h = H::ready_with(ServerConfig::new(S, "testnet"));
    let (a, _) = h.client(1, "alice");
    let here = h.ask(a, "LUSERS");
    assert_eq!(h.ask(a, "LUSERS nomatch*"), here, "the mask is ignored");
    assert_eq!(
        h.ask(a, &format!("LUSERS * {S}")),
        vec![format!(
            ":{S} 481 alice :Permission Denied: Insufficient privileges"
        )]
    );
    h.server.set_his(HisConfig::off("testnet"));
    assert_eq!(h.ask(a, &format!("LUSERS * {S}")), here);
    assert_eq!(
        h.ask(a, "LUSERS * nowhere"),
        vec![format!(":{S} 402 alice nowhere :No such server")]
    );
}
