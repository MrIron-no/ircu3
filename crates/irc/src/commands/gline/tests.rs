//! GLINE (`m_gline.c` `m_gline`/`mo_gline`, `gline.c`) on one server: numerics, setting, listing,
//! enforcement on this server's clients and at registration, the removed local forms, BADCHAN, expiry, and the server
//! notices. Across servers and splits: `crates/sim/tests/bans.rs`.

use crate::commands::tests::oper::*;
use crate::config::ServerConfig;

/// IRCu's `GLINE` needs `CONFIG_OPERCMDS` (off by default); these tests turn it on.
fn cfg() -> ServerConfig {
    let mut cfg = server_cfg();
    cfg.config_opercmds = true;
    cfg
}

/// The `G-line` notices `conn` received.
fn gnotices(h: &mut H, conn: crate::server::ConnId) -> Vec<String> {
    notices(&h.take(conn))
}

/// `text` from the operator `conn`, which gets no reply but server notices (IRCu answers a successful GLINE with
/// nothing): the notices.
fn act(h: &mut H, conn: crate::server::ConnId, text: &str) -> Vec<String> {
    let lines = h.ask(conn, text);
    let replies: Vec<&String> = lines
        .iter()
        .filter(|l| !l.contains(" NOTICE * :*** Notice -- "))
        .collect();
    assert!(replies.is_empty(), "{text}: {replies:?}");
    notices(&lines)
}

#[test]
fn users_may_only_list() {
    let mut h = H::ready(cfg());
    let u = h.client(1, "user");
    // `m_gline` 654-655 sends `ERR_NOSUCHGLINE` with an empty mask: `"%s :No such gline"` (`s_err.c` 1059) renders
    // two spaces before the text.
    assert_eq!(
        h.ask(u, "GLINE"),
        vec![format!(":{S} 512 user  :No such gline")]
    );
    assert_eq!(
        h.ask(u, "GLINE *@x.example"),
        vec![format!(":{S} 512 user *@x.example :No such gline")]
    );
    assert_eq!(
        h.ask(u, "GLINE +*@x.example * 3600 :spam"),
        vec![format!(":{S} 512 user +*@x.example :No such gline")],
        "m_gline lists whatever the user gives"
    );
}

#[test]
fn numerics_follow_mo_gline() {
    let mut h = H::ready(cfg());
    let o = h.oper(1, "op");
    let e = |code: &str, rest: &str| vec![format!(":{S} {code} op {rest}")];
    assert_eq!(
        h.ask(o, "GLINE +*@198.51.100.7"),
        e("461", "GLINE :Not enough parameters")
    );
    assert_eq!(
        h.ask(o, "GLINE *@198.51.100.7 *"),
        e("461", "GLINE :Not enough parameters")
    );
    assert_eq!(
        h.ask(o, "GLINE +*@198.51.100.7 * 3600"),
        e("515", "* :Bad expire time"),
        "mo_gline 548-552: the word before the reason is the expiry"
    );
    assert_eq!(
        h.ask(o, "GLINE +*@198.51.100.7 * soon :spam"),
        e("515", "soon :Bad expire time")
    );
    assert_eq!(
        h.ask(o, "GLINE +*@198.51.100.7 nowhere 3600 :spam"),
        e("402", "nowhere :No such server")
    );
    assert_eq!(
        h.ask(o, "GLINE -*@198.51.100.7 *"),
        e("512", "*@198.51.100.7 :No such gline")
    );
    assert_eq!(
        h.ask(o, "GLINE *@198.51.100.7 * 3600 :spam"),
        e("512", "*@198.51.100.7 :No such gline"),
        "a modification of a G-line that does not exist"
    );
    assert_eq!(
        h.ask(o, "GLINE >*@198.51.100.7 *"),
        e("402", "* :No such server")
    );
    // gline_add's checks.
    assert_eq!(
        h.ask(o, "GLINE +*@* * 3600 :spam"),
        e("520", "*@* :Mask is too wide")
    );
    assert_eq!(
        h.ask(o, "GLINE +*@198.51.100.* * 3600 :spam"),
        e("520", "*@198.51.100.* :Mask is too wide"),
        "overridable only with !"
    );
    let now = (T0 / 1000) as i64 + (h.now_ms / 1000) as i64;
    assert_eq!(
        h.ask(o, "GLINE +*@198.51.100.7 * 604801 :spam"),
        e("515", &format!("{} :Bad expire time", now + 604_801))
    );
    assert_eq!(
        h.ask(o, "GLINE +*@198.51.100.7 * 0 :spam"),
        e("515", &format!("{now} :Bad expire time"))
    );
    let long = format!("+*@{}.example", "a".repeat(70));
    assert_eq!(
        h.ask(o, &format!("GLINE {long} * 3600 :spam")),
        e("518", ":Mask is too long")
    );
    // A user mask matching 20 users or more needs `!` (`GLINEMAXUSERCOUNT`).
    for i in 0..20 {
        h.client(100 + i, &format!("u{i}"));
    }
    assert_eq!(
        h.ask(o, "GLINE +$RReal?u* * 3600 :spam"),
        e("519", "20 :Too many users affected by mask")
    );
    act(&mut h, o, "GLINE +$RReal?u1* * 3600 :spam");
    // Without CONFIG_OPERCMDS: 517.
    let mut h = H::ready(server_cfg());
    let o = h.oper(1, "op");
    assert_eq!(
        h.ask(o, "GLINE +*@198.51.100.7 * 3600 :spam"),
        e("517", "GLINE :Command disabled.")
    );
    // A local operator lacks GLINE (client.c 223-231).
    let mut h = H::ready(cfg());
    let l = h.client(1, "lop");
    assert!(has(&h.ask(l, "OPER local secret"), " 381 "));
    assert_eq!(
        h.ask(l, "GLINE +*@198.51.100.7 * 3600 :spam"),
        vec![format!(
            ":{S} 481 lop :Permission Denied: Insufficient privileges"
        )]
    );
}

/// Set, enforce, list, deactivate, reactivate, and refuse at registration (`gline_add`, `do_gline`).
#[test]
fn a_global_gline_lifecycle() {
    let mut h = H::ready(cfg());
    let o = h.oper(1, "op");
    let v = h.client(3, "victim");
    let w = h.client(4, "witness");
    h.ask(v, "JOIN #c");
    h.ask(w, "JOIN #c");
    h.take(o);
    h.take(w);
    h.take(v);
    let expire = T0 / 1000 + h.now_ms / 1000 + 3600;
    let n_set = act(&mut h, o, "GLINE +*@192.0.2.3 * 3600 :spamming");
    // do_gline: 465 with the reason, then the close.
    assert_eq!(
        h.take(v),
        vec![
            format!(":{S} 465 victim :spamming"),
            "ERROR :Closing Link: victim by hub1.testnet (G-lined (spamming))".to_string(),
        ]
    );
    assert!(has(
        &h.take(w),
        ":victim!victim@192.0.2.3 QUIT :G-lined (spamming)"
    ));
    let n = n_set;
    assert!(
        n.contains(&format!(
            "op adding global GLINE for *@192.0.2.3, expiring at {expire}: spamming"
        )),
        "{n:?}"
    );
    assert!(
        n.contains(&"G-line active for victim[victim@192.0.2.3]".to_string()),
        "{n:?}"
    );
    // Listing: 280 then 281; STATS g: 247.
    let lastmod = T0 / 1000 + h.now_ms / 1000;
    let glist = h.ask(o, "GLINE *@192.0.2.3");
    assert_eq!(
        glist,
        vec![
            format!(":{S} 280 op *@192.0.2.3 {expire} {lastmod} {expire} * + :spamming"),
            format!(":{S} 281 op :End of G-line List"),
        ]
    );
    assert_eq!(h.ask(o, "GLINE").len(), 2);
    let u = h.client(5, "looker");
    assert_eq!(
        h.ask(u, "GLINE *@192.0.2.3")[0],
        glist[0].replace(" op ", " looker "),
        "a user may look an exact host up"
    );
    assert!(
        has(&h.ask(u, "GLINE *@192.0.2.*"), " 512 "),
        "no wildcard search for users"
    );
    assert!(has(
        &h.ask(o, "STATS g"),
        &format!(" 247 op G *@192.0.2.3 {expire} {lastmod} {expire} + :spamming")
    ));
    // Refused at registration while active (`465 :<reason>.`, exit `G-lined`).
    let again = h.open(13, "192.0.2.3", None);
    h.send(again, "NICK back\r\nUSER back 0 * :Back");
    assert_eq!(
        h.take(again),
        vec![
            format!(":{S} 465 back :spamming."),
            "ERROR :Closing Link: back by hub1.testnet (G-lined)".to_string(),
        ]
    );
    // Deactivate: the notice, `-` in the list, and registration works again.
    h.advance(h.now_ms + 1000);
    h.take(o);
    let n = act(&mut h, o, "GLINE -*@192.0.2.3 *");
    assert_eq!(
        n,
        vec!["op modifying global GLINE for *@192.0.2.3: globally deactivating G-line".to_string()]
    );
    assert!(has(&h.ask(o, "GLINE *@192.0.2.3"), " * - :spamming"));
    h.client(23, "fresh");
    let fresh = h.open(33, "192.0.2.3", None);
    h.register(fresh, "fresh2");
    // Reactivate with a new reason: both changes in one notice; the client is G-lined again.
    h.take(o);
    let n = act(&mut h, o, "GLINE +*@192.0.2.3 * 3600 :again");
    assert!(
        n[0].starts_with(
            "op modifying global GLINE for *@192.0.2.3: globally activating G-line; changing expiration time to "
        ) && n[0].ends_with("; and changing reason to \"again\""),
        "{n:?}"
    );
    assert!(has(&h.take(fresh), "G-lined (again)"));
}

/// Event-stamp expiry: a G-line past its expiry no longer refuses. Its expiry is silent, as IRCu's (`gline.c` `gliter` 88-104
/// frees expired G-lines without a notice).
#[test]
fn an_expired_gline_does_not_refuse() {
    let mut h = H::ready(cfg());
    let o = h.oper(1, "op");
    h.ask(o, "GLINE +*@192.0.2.3 * 10 :short");
    h.take(o);
    let early = h.open(3, "192.0.2.3", None);
    h.send(early, "NICK early\r\nUSER early 0 * :Early");
    assert!(has(&h.take(early), "(G-lined)"));
    h.advance(h.now_ms + 11_000);
    assert_eq!(
        gnotices(&mut h, o),
        Vec::<String>::new(),
        "no expiry notice"
    );
    let late = h.open(13, "192.0.2.3", None);
    h.register(late, "late");
}

/// The removed local forms (bans are network-wide): a target server instead of `*`, no
/// target with `+`/`-`, and `>`/`<`, answer `481` after IRCu's parse (`461`, `402` still first), set nothing and touch
/// nobody; with or without `CONFIG_OPERCMDS`, for global and local operators alike.
#[test]
fn removed_local_forms_answer_481() {
    let denied = |nick: &str| {
        vec![format!(
            ":{S} 481 {nick} :Permission Denied: Insufficient privileges"
        )]
    };
    for config_opercmds in [true, false] {
        let mut c = server_cfg();
        c.config_opercmds = config_opercmds;
        let mut h = H::ready(c);
        let o = h.oper(1, "op");
        let v = h.client(4, "victim");
        h.take(v);
        for line in [
            format!("GLINE *@192.0.2.4 {S} 3600 :local"),
            format!("GLINE +*@192.0.2.4 {S} 3600 :local"),
            format!("GLINE -*@192.0.2.4 {S} 0 :x"),
            format!("GLINE !+*@192.0.2.* {S} 3600 :wide"),
            "GLINE +*@192.0.2.4 3600 :local".to_string(),
            "GLINE -*@192.0.2.4 0 :x".to_string(),
            "GLINE >*@192.0.2.4".to_string(),
            "GLINE <*@192.0.2.4".to_string(),
            format!("GLINE >*@192.0.2.4 {S}"),
            format!("GLINE <*@192.0.2.4 {S}"),
            "GLINE >#warez".to_string(),
        ] {
            assert_eq!(h.ask(o, &line), denied("op"), "{line}");
        }
        // IRCu's parse comes first.
        assert_eq!(
            h.ask(o, &format!("GLINE *@192.0.2.4 {S} 3600")),
            vec![format!(":{S} 461 op GLINE :Not enough parameters")]
        );
        assert_eq!(
            h.ask(o, "GLINE *@192.0.2.4 nowhere 3600 :x"),
            vec![format!(":{S} 402 op nowhere :No such server")]
        );
        assert_eq!(
            h.ask(o, "GLINE >*@192.0.2.4 *"),
            vec![format!(":{S} 402 op * :No such server")]
        );
        assert!(h.server.state().glines.is_empty(), "nothing set");
        assert_eq!(h.take(v), Vec::<String>::new(), "nobody touched");
        let l = h.client(2, "lop");
        assert!(has(&h.ask(l, "OPER local secret"), " 381 "));
        assert_eq!(
            h.ask(l, &format!("GLINE *@192.0.2.4 {S} 3600 :local")),
            denied("lop")
        );
        assert_eq!(h.ask(l, "GLINE >*@192.0.2.4"), denied("lop"));
        let back = h.open(14, "192.0.2.4", None);
        h.register(back, "back");
    }
    // `>`/`<` of an existing G-line change nothing either: it stays in force here.
    let mut h = H::ready(cfg());
    let o = h.oper(1, "op");
    act(&mut h, o, "GLINE +*@192.0.2.7 * 3600 :global");
    assert_eq!(h.ask(o, "GLINE <*@192.0.2.7"), denied("op"));
    assert!(has(&h.ask(o, "GLINE *@192.0.2.7"), " * + :global"));
    let again = h.open(7, "192.0.2.7", None);
    h.send(again, "NICK again\r\nUSER again 0 * :Again");
    assert!(has(&h.take(again), "(G-lined)"));
}

/// A BADCHAN keeps non-operators out with `474` (`m_join.c` 170-175); it needs `BADCHAN`.
#[test]
fn badchan_glines_block_joins() {
    let mut cfg = cfg();
    // The default `admin` class holds BADCHAN.
    cfg.opers[0].class = "admin".into();
    let mut h = H::ready(cfg);
    let o = h.oper(1, "op");
    let u = h.client(2, "user");
    act(&mut h, o, "GLINE +#warez* * 3600 :no warez");
    assert_eq!(
        h.ask(u, "JOIN #warez"),
        vec![format!(":{S} 474 user #warez :Cannot join channel (+b)")]
    );
    assert!(has(&h.ask(o, "JOIN #warez"), " JOIN "), "operators pass");
    assert!(has(&h.ask(o, "GLINE #warez*"), " 280 op #warez* "));
}

/// `m_join.c` 170-181: the BADCHAN check comes before the refusal of an `&` name (no local channels), so a BADCHANed `&` name is `474` for a user and `403` for an operator.
#[test]
fn badchan_comes_before_the_local_channel_refusal() {
    let mut cfg = cfg();
    cfg.opers[0].class = "admin".into();
    let mut h = H::ready(cfg);
    let o = h.oper(1, "op");
    let u = h.client(2, "user");
    act(&mut h, o, "GLINE +&warez* * 3600 :no warez");
    assert_eq!(
        h.ask(u, "JOIN &warez"),
        vec![format!(":{S} 474 user &warez :Cannot join channel (+b)")]
    );
    assert_eq!(
        h.ask(o, "JOIN &warez"),
        vec![format!(":{S} 403 op &warez :No such channel")]
    );
}

/// Client blocks (`attach_iline`, `preregister_user`): no match, `maxlinks`, the password.
#[test]
fn client_blocks_admit_or_refuse() {
    let block = |ip: &str, maxlinks: u32, pw: Option<&str>| crate::config::ClientBlock {
        class: None,
        username: None,
        host: None,
        ip: Some(ip.into()),
        password_hash: pw.map(str::to_string),
        maxlinks,
        port: 0,
    };
    let mut cfg = server_cfg();
    cfg.clients = vec![
        block("192.0.2.0/25", 1, None),
        block("192.0.2.128/25", 10, Some("letmein")),
    ];
    let mut h = H::ready(cfg);
    h.client(1, "one");
    let two = h.open(2, "192.0.2.1", None);
    h.send(two, "NICK two\r\nUSER two 0 * :Two");
    assert_eq!(
        h.take(two),
        vec![
            "ERROR :Closing Link: two by hub1.testnet (Too many connections from your host)"
                .to_string()
        ]
    );
    let out = h.open(3, "198.51.100.1", None);
    h.send(out, "NICK out\r\nUSER out 0 * :Out");
    assert_eq!(
        h.take(out),
        vec![
            "ERROR :Closing Link: out by hub1.testnet (No Authorization - use another server)"
                .to_string()
        ]
    );
    let nopass = h.open(4, "192.0.2.200", None);
    h.send(nopass, "NICK np\r\nUSER np 0 * :Np");
    assert_eq!(
        h.take(nopass),
        vec![
            format!(":{S} 464 np :Password Incorrect"),
            "ERROR :Closing Link: np by hub1.testnet (Bad Password)".to_string(),
        ]
    );
    let wrong = h.open(5, "192.0.2.201", None);
    h.send(wrong, "PASS nope\r\nNICK wp\r\nUSER wp 0 * :Wp");
    assert!(has(&h.take(wrong), "(Bad Password)"));
    let right = h.open(6, "192.0.2.202", None);
    h.send(right, "PASS letmein\r\nNICK rp\r\nUSER rp 0 * :Rp");
    assert!(has(&h.take(right), " 001 rp "));
}
