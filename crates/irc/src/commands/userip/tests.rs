//! USERIP on the `user` harness. Expected lines are IRCu's `m_userip.c` `userip_formatter` (96-111) and
//! `s_user.c` `send_user_info` (885-911): `340 <me> :<nick>[*]=<+|-><user>@<ip> …`, five nicks at most.

use ircu3_core::event::UserModeChange;
use ircu3_core::ids::SessionId;
use ircu3_core::state::UserModes;
use ircu3_node::io::InjectOp;

use crate::commands::tests::user::*;
use crate::server::ConnId;

fn cmd(h: &mut H, conn: ConnId, text: &str) -> Vec<String> {
    h.send(conn, text);
    h.take(conn)
}

/// A user with no connection here, introduced with its IP (`UserIntroduce`) and an account.
fn introduce(h: &mut H, session: SessionId, nick: &str, ip: &str, account: Option<&str>) {
    h.host_inject(InjectOp::Introduce {
        account_id: 0,
        account_flags: 0,
        tls_fingerprint: None,
        session,
        nick: nick.into(),
        ident: "~r".into(),
        host: "remote.example".into(),
        ip: ip.into(),
        realname: "R".into(),
        account: account.map(str::to_owned),
        umodes: UserModes::default(),
        tls: false,
        invisible: false,
        hydra: None,
    });
    assert!(h.server.state().users.contains_key(&session));
}

#[test]
fn userip_answers_340_with_replicated_ips() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    introduce(&mut h, SessionId(900), "far", "2001:db8::7", None);
    cmd(&mut h, a, "AWAY :x");
    assert_eq!(
        cmd(&mut h, a, "USERIP alice far nobody"),
        [format!(
            ":{S} 340 alice :alice=-alice@192.0.2.1 far=+~r@2001:db8::7"
        )]
    );
    assert_eq!(
        cmd(&mut h, a, "USERIP"),
        [format!(":{S} 461 alice USERIP :Not enough parameters")]
    );
    assert_eq!(
        cmd(&mut h, a, "USERIP nobody"),
        [format!(":{S} 340 alice :")]
    );
    // Five nicks at most.
    assert_eq!(
        cmd(&mut h, a, "USERIP x x x x x alice"),
        [format!(":{S} 340 alice :")]
    );
}

/// A hidden user (`+x` with an account) shows `HIDDEN_IP` to everyone but itself, operators included.
#[test]
fn hidden_users_show_hidden_ip() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    let hid = SessionId(901);
    introduce(&mut h, hid, "hid", "198.51.100.9", Some("acct"));
    h.host_inject(InjectOp::UserMode {
        session: hid,
        changes: vec![UserModeChange::HiddenHost { on: true }],
    });
    assert!(h.server.state().users[&hid].umodes.hidden_host);
    assert_eq!(
        cmd(&mut h, a, "USERIP hid"),
        [format!(":{S} 340 alice :hid=+~r@127.0.0.1")]
    );
    // `+x` without an account hides nothing (`HasHiddenHost`).
    let plain = SessionId(902);
    introduce(&mut h, plain, "plain", "198.51.100.10", None);
    h.host_inject(InjectOp::UserMode {
        session: plain,
        changes: vec![UserModeChange::HiddenHost { on: true }],
    });
    assert_eq!(
        cmd(&mut h, a, "USERIP plain"),
        [format!(":{S} 340 alice :plain=+~r@198.51.100.10")]
    );
}
