//! User modes, host hiding and accounts on the `channel` harness: registration by
//! `UserIntroduce` (IP, TLS, `USER` modes, SASL account), `set_user_mode` (`221`, `501`, `008`, the echo), `+x` and
//! `396` (`hide_hostmask`), SASL after registration, `+k` (`484`), and what `+x` leaves of channel bans. Expected
//! lines are IRCu's, from the ircu2 lines cited per test.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use ircu3_core::event::UserModeChange;
use ircu3_core::rules;
use ircu3_node::io::InjectOp;

use crate::commands::tests::channel::*;
use crate::sasl::{AuthRequest, AuthResult};
use crate::server::{ConnId, PeerInfo, ServerInput, ServerOutput};

/// Feed `input`; the auth requests it caused, the rest absorbed as usual.
fn input_auth(h: &mut H, input: ServerInput) -> Vec<(ConnId, u64, AuthRequest)> {
    let out = h.server.handle(t(h.now_ms), input);
    let mut auth = Vec::new();
    let mut rest = Vec::new();
    for o in out {
        match o {
            ServerOutput::AuthRequest {
                conn,
                attempt,
                request,
            } => auth.push((conn, attempt, request)),
            o => rest.push(o),
        }
    }
    h.absorb(rest);
    auth
}

fn send_auth(h: &mut H, conn: ConnId, text: &str) -> Vec<(ConnId, u64, AuthRequest)> {
    let data = format!("{text}\r\n").into_bytes();
    input_auth(h, ServerInput::ClientBytes { conn, data })
}

/// `AUTHENTICATE PLAIN` for `account` (the `sasl` cap already on), answered with success.
fn sasl_login(h: &mut H, conn: ConnId, account: &str) {
    assert!(send_auth(h, conn, "AUTHENTICATE PLAIN").is_empty());
    let payload = BASE64.encode(format!("\0{account}\0secret"));
    let auth = send_auth(h, conn, &format!("AUTHENTICATE {payload}"));
    let [(c, attempt, _)] = auth[..] else {
        panic!("one auth request: {auth:?}");
    };
    assert_eq!(c, conn);
    input_auth(
        h,
        ServerInput::AuthResult {
            conn,
            attempt,
            result: AuthResult::Success {
                account: account.to_string(),
                account_id: 0,
                account_flags: 0,
                oper: None,
            },
        },
    );
}

/// Open `nick` from 192.0.2.<id> (TLS or not), negotiate `sasl`, log in to `account` if any, and register with
/// `USER <nick> <modes> * :…`. Returns the connection and every line it got.
fn open(
    h: &mut H,
    id: u64,
    nick: &str,
    tls: bool,
    modes: &str,
    account: Option<&str>,
) -> (ConnId, Vec<String>) {
    let conn = ConnId(id);
    h.input(ServerInput::ClientOpen {
        conn,
        peer: PeerInfo {
            ip: format!("192.0.2.{id}"),
            tls,
            ..PeerInfo::default()
        },
    });
    h.send(conn, "CAP REQ :sasl");
    if let Some(account) = account {
        sasl_login(h, conn, account);
    }
    h.send(
        conn,
        &format!("NICK {nick}\r\nUSER {nick} {modes} * :Real {nick}\r\nCAP END"),
    );
    let lines = h.take(conn);
    assert!(has(&lines, " 001 "), "no welcome: {lines:?}");
    (conn, lines)
}

fn session(h: &H, conn: ConnId) -> ircu3_core::ids::SessionId {
    h.server.session_of(conn).expect("registered")
}

fn shown_host(h: &H, conn: ConnId) -> String {
    let state = h.server.state();
    let user = &state.users[&session(h, conn)];
    rules::displayed_host(user, &rules::settings(state)).into_owned()
}

/// Registration introduces the user with its IP, TLS and the modes `USER` asked for (`m_user.c`), and ends with
/// IRCu's `register_user` lines after the MOTD: `396` once `+x` and the SASL account hide the host (436-442), then the
/// modes from none (`send_umode`, 488-501) from the hidden identity.
#[test]
fn registration_introduces_ip_tls_modes_and_account() {
    let mut h = H::ready();
    let (a, lines) = open(&mut h, 1, "alice", true, "+ixwRc", Some("Alice"));
    let me = session(&h, a);
    let user = h.server.state().users[&me].clone();
    assert_eq!(user.ip, "192.0.2.1");
    assert_eq!(user.account.as_deref(), Some("Alice"));
    assert!(user.invisible && user.umodes.tls && user.umodes.hidden_host);
    assert!(user.umodes.wallops && user.umodes.block_unauth && user.umodes.common_chans);
    assert!(!user.umodes.deaf);
    assert_eq!(user.host, "192.0.2.1", "the real host is kept");
    // After the MOTD and IPcheck's notice (`IPcheck_connect_succeeded`, earlier in `register_user`).
    let motd_end = lines
        .iter()
        .position(|l| l.contains(" 376 ") || l.contains(" 422 "))
        .expect("end of MOTD");
    assert!(
        lines[motd_end + 1].contains(" NOTICE alice :on 1 ca "),
        "{lines:?}"
    );
    assert_eq!(
        lines[motd_end + 2..],
        [
            format!(":{S} 396 alice Alice.users.undernet.org :is now your hidden host"),
            ":alice!alice@Alice.users.undernet.org MODE alice :+iwRxzc".to_string(),
        ]
    );
    assert!(
        has(&lines, " 900 alice alice!alice@192.0.2.1 Alice "),
        "900 before registration names the real host: {lines:?}"
    );

    // Plaintext, mode bits 8 and 4 (`+i`, `+w`), no account: no 396, the modes alone.
    let (_, lines) = open(&mut h, 2, "bob", false, "12", None);
    assert_eq!(
        lines.last().map(String::as_str),
        Some(":bob!bob@192.0.2.2 MODE bob :+iw")
    );
    // No mode at all: no mode line.
    let (_, lines) = open(&mut h, 3, "carol", false, "0", None);
    assert!(
        !has(&lines, " MODE carol ") && !has(&lines, " 396 "),
        "{lines:?}"
    );
}

/// `set_user_mode` (`s_user.c` 1024-1300) for the letters `d w R I c i` set and clear, replicated; `k`, `z`,
/// `r`, `o`, `O` and (not an operator) `g` and `s` change nothing silently; unknown letters are `501`; the echo is
/// `send_umode` in `userModeList` order.
#[test]
fn user_modes_set_replicate_and_echo() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    let me = session(&h, a);
    assert_eq!(h.cmd(a, "MODE alice"), vec![format!(":{S} 221 alice +")]);
    assert_eq!(
        h.cmd(a, "MODE alice +dwRIci"),
        vec![format!("{A} MODE alice :+iwdRIc")]
    );
    let m = h.server.state().users[&me].umodes;
    assert!(m.deaf && m.wallops && m.block_unauth && m.hide_idle && m.common_chans);
    assert!(h.server.state().users[&me].invisible);
    assert_eq!(
        h.cmd(a, "MODE alice"),
        vec![format!(":{S} 221 alice +iwdRIc")]
    );
    assert!(
        h.cmd(a, "MODE alice +kzgso").is_empty(),
        "server-only and operator-only modes"
    );
    assert_eq!(
        h.cmd(a, "MODE alice +O"),
        vec![format!(":{S} 501 alice O :Unknown user MODE flag")],
        "no local operators"
    );
    assert!(h.cmd(a, "MODE alice +r account").is_empty());
    assert_eq!(
        h.cmd(a, "MODE alice +qd-cY"),
        vec![
            format!(":{S} 501 alice q :Unknown user MODE flag"),
            format!(":{S} 501 alice Y :Unknown user MODE flag"),
            format!("{A} MODE alice :-c"),
        ]
    );
    assert_eq!(
        h.cmd(a, "MODE alice -dwRIi"),
        vec![format!("{A} MODE alice :-iwdRI")]
    );
    let m = h.server.state().users[&me].umodes;
    assert!(!(m.deaf || m.wallops || m.block_unauth || m.hide_idle || m.common_chans));
    assert_eq!(h.cmd(a, "MODE alice"), vec![format!(":{S} 221 alice +")]);
}

/// `+x` without an account sets the flag only; with one it hides the host at once: `396` before the echo, which
/// comes from the hidden identity (`hide_hostmask` 961-979 runs before `send_umode_out`). There is no `-x`.
#[test]
fn plus_x_hides_the_host_with_an_account() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    assert_eq!(
        h.cmd(a, "MODE alice +x"),
        vec![format!("{A} MODE alice :+x")]
    );
    assert_eq!(shown_host(&h, a), "192.0.2.1");
    assert!(h.cmd(a, "MODE alice -x").is_empty(), "no -x");

    let (b, _) = open(&mut h, 2, "bob", false, "0", Some("Bob"));
    assert_eq!(
        h.cmd(b, "MODE bob +x"),
        vec![
            ":bob!bob@Bob.users.undernet.org MODE bob :+x".to_string(),
            format!(":{S} 396 bob Bob.users.undernet.org :is now your hidden host"),
        ]
    );
    assert_eq!(shown_host(&h, b), "Bob.users.undernet.org");
    assert_eq!(
        h.cmd(b, "MODE bob"),
        vec![format!(":{S} 221 bob +x")],
        "r is never listed"
    );
}

/// With the network's `HOST_HIDING` off, `+x` changes nothing (`hide_hostmask` 940-942).
#[test]
fn plus_x_needs_host_hiding() {
    let mut h = H::ready();
    let mut config = feature_config(1, false);
    config.settings.host_hiding = false;
    h.next_host_request += 1;
    h.input(ServerInput::Node(
        ircu3_node::io::Input::ProposeNetworkConfig {
            request: ircu3_node::io::RequestId(h.next_host_request),
            signature: config.sign(&ADMIN),
            config,
            expect_head: None,
        },
    ));
    assert!(!rules::settings(h.server.state()).host_hiding);
    let (a, _) = open(&mut h, 1, "alice", false, "+x", Some("Alice"));
    assert!(!h.server.state().users[&session(&h, a)].umodes.hidden_host);
    assert!(h.cmd(a, "MODE alice +x").is_empty());
    assert_eq!(shown_host(&h, a), "192.0.2.1");
}

/// SASL after registration (the IRCu fork's `sasl.c` 380-398): a registered client may log in; the account
/// replicates, a `+x` user's host is hidden then (`396`), and `900` names the new identity before `903`. A second
/// login is `907`.
#[test]
fn sasl_after_registration_sets_the_account_and_hides_the_host() {
    let mut h = H::ready();
    let (a, _) = open(&mut h, 1, "alice", false, "+x", None);
    assert_eq!(shown_host(&h, a), "192.0.2.1");
    sasl_login(&mut h, a, "Alice");
    assert_eq!(
        h.take(a),
        vec![
            "AUTHENTICATE +".to_string(),
            format!(
                ":{S} 900 alice alice!alice@Alice.users.undernet.org Alice :You are now logged in as Alice"
            ),
            format!(":{S} 903 alice :SASL authentication successful"),
            format!(":{S} 396 alice Alice.users.undernet.org :is now your hidden host"),
        ]
    );
    let me = session(&h, a);
    assert_eq!(
        h.server.state().users[&me].account.as_deref(),
        Some("Alice")
    );
    assert_eq!(shown_host(&h, a), "Alice.users.undernet.org");
    assert_eq!(
        h.cmd(a, "AUTHENTICATE PLAIN"),
        vec![format!(
            ":{S} 907 alice :You have already authenticated using SASL"
        )]
    );

    // Without +x: no 396, the real host in 900.
    let (b, _) = open(&mut h, 2, "bob", false, "0", None);
    sasl_login(&mut h, b, "Bob");
    let lines = h.take(b);
    assert!(!has(&lines, " 396 "), "{lines:?}");
    assert!(has(&lines, " 900 bob bob!bob@192.0.2.2 Bob "), "{lines:?}");
}

/// `m_kick.c` 133-135 and `channel.c` 3241-3256: a channel service (`+k`) cannot be kicked or deopped by a channel
/// operator (`484`); `-v` goes through.
#[test]
fn channel_services_answer_484() {
    let (mut h, a, _, b, sb) = H::pair();
    h.cmd(a, "MODE #c +ov bob bob");
    h.take(b);
    h.host_inject(InjectOp::UserMode {
        session: sb,
        changes: vec![UserModeChange::ChServ { on: true }],
    });
    assert!(h.server.state().users[&sb].umodes.chserv);
    assert_eq!(
        h.cmd(a, "KICK #c bob :out"),
        vec![format!(
            ":{S} 484 alice bob #c :Cannot kill, kick or deop a network service"
        )]
    );
    assert_eq!(
        h.cmd(a, "MODE #c -ov bob bob"),
        vec![
            format!(":{S} 484 alice bob #c :Cannot kill, kick or deop a network service"),
            format!("{A} MODE #c -v bob"),
        ]
    );
    let m = h.chan("#c").expect("#c").members[&sb];
    assert!(m.op && !m.voice);
    h.take(b);
    // A client may drop its own +k (only setting it is refused).
    assert_eq!(h.cmd(b, "MODE bob -k"), vec![format!("{B} MODE bob :-k")]);
    assert_eq!(
        h.cmd(a, "KICK #c bob :out"),
        vec![format!("{A} KICK #c bob :out")]
    );
    assert!(!h.member("#c", sb));
}

/// A `+Z` channel admits a TLS client and refuses a plaintext one (`469`), now that registration carries TLS.
#[test]
fn plus_capital_z_admits_tls_clients() {
    let mut h = H::ready();
    let (a, _) = open(&mut h, 1, "alice", true, "0", None);
    h.cmd(a, "JOIN #z");
    h.cmd(a, "MODE #z +Z");
    let (t, _) = open(&mut h, 2, "tess", true, "0", None);
    let (p, _) = open(&mut h, 3, "pat", false, "0", None);
    h.cmd(t, "JOIN #z");
    assert!(h.member("#z", session(&h, t)));
    assert_eq!(
        h.cmd(p, "JOIN #z"),
        vec![format!(":{S} 469 pat #z :Cannot join channel (+Z)")]
    );
}

/// `find_ban` after `+x`: bans on the real IP, a CIDR, the real host and the hidden host keep a hidden user out
/// (`474`); an unrelated one does not.
#[test]
fn bans_on_the_real_ip_still_match_a_hidden_user() {
    for (mask, banned) in [
        ("*!*@192.0.2.2", true),
        ("*!*@192.0.2.0/24", true),
        ("*!*@Bob.users.undernet.org", true),
        ("*!*@*.example.net", false),
    ] {
        let mut h = H::ready();
        let (a, _) = h.client(1, "alice");
        h.cmd(a, "JOIN #c");
        h.cmd(a, &format!("MODE #c +b {mask}"));
        let (b, _) = open(&mut h, 2, "bob", false, "+x", Some("Bob"));
        assert_eq!(shown_host(&h, b), "Bob.users.undernet.org");
        let lines = h.cmd(b, "JOIN #c");
        assert_eq!(codes(&lines) == ["474"], banned, "{mask}: {lines:?}");
    }
}

/// Open `nick` from 192.0.2.<id> with the caps `caps` and register (no SASL). Returns the connection.
fn open_caps(h: &mut H, id: u64, nick: &str, caps: &str) -> ConnId {
    let conn = ConnId(id);
    h.input(ServerInput::ClientOpen {
        conn,
        peer: PeerInfo {
            ip: format!("192.0.2.{id}"),
            ..PeerInfo::default()
        },
    });
    h.send(conn, &format!("CAP REQ :{caps}"));
    h.send(
        conn,
        &format!("NICK {nick}\r\nUSER {nick} 0 * :Real {nick}\r\nCAP END"),
    );
    let lines = h.take(conn);
    assert!(has(&lines, " 001 "), "no welcome: {lines:?}");
    conn
}

fn account_op(
    session: ircu3_core::ids::SessionId,
    name: &str,
    id: u64,
    flags: Option<u64>,
) -> InjectOp {
    InjectOp::Account {
        session,
        account: name.into(),
        id,
        flags,
    }
}

/// IRCu's account rules, ircu2 `m_sasl.c` 165-166: `AUTHENTICATE` from a client with an account (`FLAG_SASL` or `FLAG_ACCOUNT`)
/// is `ERR_SASLALREADY` (`s_err.c` 1849, `907 <nick> :You have already authenticated using SASL`) and reaches no
/// auth backend: whether the account came by SASL before registration or from the services afterwards.
#[test]
fn authenticate_with_an_account_is_907() {
    let mut h = H::ready();
    let (a, _) = open(&mut h, 1, "alice", false, "0", Some("Alice"));
    assert!(send_auth(&mut h, a, "AUTHENTICATE PLAIN").is_empty());
    assert_eq!(
        h.take(a),
        vec![format!(
            ":{S} 907 alice :You have already authenticated using SASL"
        )]
    );
    let (b, _) = open(&mut h, 2, "bob", false, "0", None);
    let sb = session(&h, b);
    h.host_inject(account_op(sb, "Bob", 0, None));
    assert_eq!(h.server.state().users[&sb].account.as_deref(), Some("Bob"));
    h.take(b);
    assert!(send_auth(&mut h, b, "AUTHENTICATE PLAIN").is_empty());
    assert_eq!(
        h.take(b),
        vec![format!(
            ":{S} 907 bob :You have already authenticated using SASL"
        )]
    );
}

/// IRCu's account rules: an account the services set while the client's own login was at the backend stays; the login's success
/// is answered `907` (no `900`/`903`) and renames nothing.
#[test]
fn a_login_racing_an_account_is_907_and_renames_nothing() {
    let mut h = H::ready();
    let (b, _) = open(&mut h, 2, "bob", false, "0", None);
    let sb = session(&h, b);
    assert!(send_auth(&mut h, b, "AUTHENTICATE PLAIN").is_empty());
    let payload = BASE64.encode("\0Other\0secret");
    let auth = send_auth(&mut h, b, &format!("AUTHENTICATE {payload}"));
    let [(_, attempt, _)] = auth[..] else {
        panic!("one auth request: {auth:?}");
    };
    h.host_inject(account_op(sb, "Svc", 0, None));
    h.take(b);
    input_auth(
        &mut h,
        ServerInput::AuthResult {
            conn: b,
            attempt,
            result: AuthResult::Success {
                account: "Other".into(),
                account_id: 0,
                account_flags: 0,
                oper: None,
            },
        },
    );
    assert_eq!(
        h.take(b),
        vec![format!(
            ":{S} 907 bob :You have already authenticated using SASL"
        )]
    );
    assert_eq!(h.server.state().users[&sb].account.as_deref(), Some("Svc"));
}

/// A login before registration whose account is longer than ACCOUNTLEN fails (`904`), and the user is introduced
/// without an account: the introduction never carries a name `UserAccount` would refuse.
#[test]
fn an_account_longer_than_12_before_registration_introduces_no_account() {
    let mut h = H::ready();
    let (a, lines) = open(&mut h, 1, "alice", false, "0", Some("abcdefghijklm"));
    assert!(
        has(&lines, &format!(":{S} 904 * :SASL authentication failed")),
        "{lines:?}"
    );
    assert!(!has(&lines, " 900 "), "{lines:?}");
    let user = &h.server.state().users[&session(&h, a)];
    assert_eq!(user.account, None);
    assert_eq!(user.account_meta, Default::default());
}

/// ACCOUNTLEN is 12 (ircu2 `include/ircd_defs.h:71`): a longer account from the auth backend fails the login after
/// registration as before it (`904 <nick> :SASL authentication failed`), as ircu2's iauth refuses one (`s_auth.c`
/// 2363-2366).
#[test]
fn an_account_longer_than_12_fails_the_login() {
    let mut h = H::ready();
    let (a, _) = open(&mut h, 1, "alice", false, "0", None);
    sasl_login(&mut h, a, "abcdefghijklm");
    assert_eq!(
        h.take(a),
        vec![
            "AUTHENTICATE +".to_string(),
            format!(":{S} 904 alice :SASL authentication failed"),
        ]
    );
    assert_eq!(h.server.state().users[&session(&h, a)].account, None);
    sasl_login(&mut h, a, "abcdefghijkl");
    let lines = h.take(a);
    assert!(has(&lines, " 903 alice "), "{lines:?}");
    assert_eq!(
        h.server.state().users[&session(&h, a)].account.as_deref(),
        Some("abcdefghijkl")
    );
}

/// ircu2 `m_account.c` 140-186: once set, only the account's id and flags change; a flags update replicates without a
/// word to clients (`account-notify` only for the first login, 177-178), and a rename is refused and shows nothing.
#[test]
fn account_flags_update_is_silent_and_a_rename_is_refused() {
    let mut h = H::ready();
    let (a, _) = open(&mut h, 1, "alice", false, "0", None);
    let b = open_caps(&mut h, 2, "bob", "account-notify");
    h.cmd(a, "JOIN #c");
    h.cmd(b, "JOIN #c");
    h.take(a);
    h.take(b);
    let sa = session(&h, a);
    h.host_inject(account_op(sa, "Alice", 42, Some(1)));
    assert_eq!(
        h.take(b),
        vec![":alice!alice@192.0.2.1 ACCOUNT Alice".to_string()]
    );
    h.host_inject(account_op(sa, "Alice", 0, Some(5)));
    h.host_inject(account_op(sa, "Other", 0, Some(9)));
    assert!(h.take(b).is_empty());
    assert!(h.take(a).is_empty());
    let user = &h.server.state().users[&sa];
    assert_eq!(user.account.as_deref(), Some("Alice"));
    assert_eq!(user.account_meta.id, 42);
    assert_eq!(user.account_meta.flags, 5);
}
