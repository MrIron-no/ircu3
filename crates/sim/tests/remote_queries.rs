//! The remote forms across three simulated servers, with IRCu's head-in-sand defaults: `WHOIS nick
//! nick` asks the user's own server, which alone knows the idle time (`317`); the `<server>` forms of VERSION, TIME,
//! MOTD, ADMIN, INFO, LUSERS, LINKS and WHOWAS are answered by the named server over the mesh's query frames; a user
//! who is not an operator gets `481` under `HIS_REMOTE`, and its remote numerics come from its own server
//! (`HIS_REWRITE`); a server cut off by a split is `402`.

use ircu3_core::ids::ServerId;
use ircu3_irc::oper::OperBlock;
use ircu3_irc::server::ConnId;
use ircu3_node::config::NodeConfig;
use ircu3_sim::{BOOT_MS, SimNodeSpec, World, WorldOptions, network_config};

/// h1, h2, h3 fully meshed, IRCu's head-in-sand on, one global operator block `admin`/`secret`.
fn world(seed: u64) -> World {
    let names = ["h1", "h2", "h3"];
    let members: Vec<(String, ServerId)> = names
        .iter()
        .zip(1u32..)
        .map(|(n, i)| (n.to_string(), ServerId(i)))
        .collect();
    let links: Vec<(String, String)> = [("h1", "h2"), ("h2", "h3"), ("h1", "h3")]
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
    let net = network_config(&members, &links);
    let specs = members
        .iter()
        .map(|(name, id)| {
            let mut config = NodeConfig::with_defaults(name, *id, net.clone());
            // What clients see of a split, IRCu's way: the Netsplit right after the Partition, not after the stage 2 timer.
            config.netsplit_delay_ms = Some(0);
            SimNodeSpec {
                name: name.clone(),
                config,
            }
        })
        .collect();
    let options = WorldOptions {
        his: true,
        opers: vec![OperBlock {
            name: "admin".into(),
            password_hash: "secret".into(),
            hosts: vec!["*@*".into()],
            class: "oper".into(),
            scope: None,
            cert_sha256: Vec::new(),
        }],
        ..WorldOptions::default()
    };
    let mut w = World::with_options(seed, specs, links, options);
    w.run_for_ms(BOOT_MS + 4_000);
    w
}

fn client(w: &mut World, node: &str, nick: &str) -> ConnId {
    let conn = w.client_open(node);
    w.client_send(
        conn,
        format!("NICK {nick}\r\nUSER {nick} 0 * :Real {nick}\r\n").as_bytes(),
    );
    w.run_for_ms(500);
    let lines = w.client_take_lines(conn);
    assert!(lines.iter().any(|l| l.contains(" 001 ")), "{lines:?}");
    conn
}

fn oper(w: &mut World, node: &str, nick: &str) -> ConnId {
    let conn = client(w, node, nick);
    w.client_send(conn, b"OPER admin secret\r\n");
    w.run_for_ms(500);
    let lines = w.client_take_lines(conn);
    assert!(lines.iter().any(|l| l.contains(" 381 ")), "{lines:?}");
    conn
}

/// `text` from `conn`, a while, then what `conn` received.
fn ask(w: &mut World, conn: ConnId, text: &str) -> Vec<String> {
    w.client_take_lines(conn);
    w.client_send(conn, format!("{text}\r\n").as_bytes());
    w.run_for_ms(500);
    w.client_take_lines(conn)
}

fn has(lines: &[String], needle: &str) -> bool {
    lines.iter().any(|l| l.contains(needle))
}

#[test]
fn whois_nick_nick_shows_a_remote_users_idle_time() {
    let mut w = world(31);
    let alice = client(&mut w, "h1", "alice");
    let bob = client(&mut w, "h3", "bob");
    w.run_for_ms(5_000);
    // One parameter: h1 does not know bob's idle time (`MyConnect`), and HIS_WHOIS_IDLETIME hides it anyway.
    let lines = ask(&mut w, alice, "WHOIS bob");
    assert!(has(&lines, ":h1.simnet 311 alice bob bob "), "{lines:?}");
    assert!(!has(&lines, " 317 "), "{lines:?}");
    // `WHOIS bob bob` (HIS_REMOTE aims it at bob's server): h3 answers with `317`; HIS_REWRITE makes every line come
    // from h1, and HIS_WHOIS_SERVERNAME hides h3 in `312`.
    let lines = ask(&mut w, alice, "WHOIS bob bob");
    assert!(
        has(&lines, ":h1.simnet 312 alice bob *.simnet :"),
        "{lines:?}"
    );
    let idle = lines
        .iter()
        .find(|l| l.contains(" 317 alice bob "))
        .unwrap_or_else(|| panic!("no 317: {lines:?}"));
    assert!(idle.starts_with(":h1.simnet 317 alice bob "), "{idle}");
    let secs: u64 = idle
        .split(' ')
        .nth(4)
        .and_then(|s| s.parse().ok())
        .expect("idle");
    assert!((5..=8).contains(&secs), "{idle}");
    assert!(has(&lines, ":h1.simnet 318 alice bob :End of /WHOIS list."));
    assert!(!lines.iter().any(|l| l.contains("h3.simnet")), "{lines:?}");
    // bob speaks: h3 resets the idle time.
    w.client_send(bob, b"PRIVMSG alice :hi\r\n");
    w.run_for_ms(200);
    let lines = ask(&mut w, alice, "WHOIS h3.simnet bob");
    assert!(has(&lines, " 317 alice bob 0 "), "{lines:?}");
}

#[test]
fn an_operator_asks_another_server_for_version_time_motd_and_more() {
    let mut w = world(32);
    let op = oper(&mut w, "h1", "op");
    client(&mut w, "h3", "bob");
    // A global operator's remote numerics keep their server (HIS_REWRITE spares `IsOper`).
    let lines = ask(&mut w, op, "VERSION h3.simnet");
    assert!(has(&lines, ":h3.simnet 351 op "), "{lines:?}");
    assert!(
        !has(&lines, " 005 "),
        "no ISUPPORT for a remote user: {lines:?}"
    );
    let lines = ask(&mut w, op, "TIME bob");
    assert!(has(&lines, ":h3.simnet 391 op h3.simnet "), "{lines:?}");
    let lines = ask(&mut w, op, "MOTD h3*");
    assert!(
        has(&lines, ":h3.simnet 422 op :MOTD File is missing"),
        "{lines:?}"
    );
    let lines = ask(&mut w, op, "ADMIN h3.simnet");
    assert!(has(&lines, ":h3.simnet 256 op "), "{lines:?}");
    let lines = ask(&mut w, op, "INFO h3.simnet");
    assert!(
        has(&lines, ":h3.simnet 374 op :End of /INFO list."),
        "{lines:?}"
    );
    let lines = ask(&mut w, op, "LUSERS * h3.simnet");
    assert!(has(&lines, ":h3.simnet 252 op 1 "), "{lines:?}");
    assert!(
        has(&lines, ":h3.simnet 255 op :I have 1 clients"),
        "{lines:?}"
    );
    let lines = ask(&mut w, op, "LINKS h3.simnet h1*");
    assert!(
        has(&lines, ":h3.simnet 364 op h1.simnet h3.simnet :1 "),
        "{lines:?}"
    );
    let lines = ask(&mut w, op, "WHOIS h3.simnet bob");
    assert!(has(&lines, ":h3.simnet 317 op bob "), "{lines:?}");
    let bob = client(&mut w, "h3", "carol");
    ask(&mut w, bob, "NICK dave");
    let lines = ask(&mut w, op, "WHOWAS carol 5 h3.simnet");
    assert!(has(&lines, ":h3.simnet 314 op carol carol "), "{lines:?}");
    assert!(
        has(&lines, ":h3.simnet 369 op carol :End of WHOWAS"),
        "{lines:?}"
    );
}

#[test]
fn users_get_481_for_server_forms_under_his_remote() {
    let mut w = world(33);
    let alice = client(&mut w, "h1", "alice");
    client(&mut w, "h3", "bob");
    let denied = ":h1.simnet 481 alice :Permission Denied: Insufficient privileges";
    for cmd in [
        "VERSION h3.simnet",
        "TIME h3.simnet",
        "MOTD h3.simnet",
        "INFO h3.simnet",
        "LUSERS * h3.simnet",
        "ADMIN h3.simnet",
        "WHOWAS bob 1 h3.simnet",
    ] {
        assert_eq!(ask(&mut w, alice, cmd), vec![denied.to_string()], "{cmd}");
    }
    // Without a server they are answered here.
    assert!(has(
        &ask(&mut w, alice, "TIME"),
        ":h1.simnet 391 alice h1.simnet "
    ));
}

#[test]
fn a_server_cut_off_by_a_split_is_402() {
    let mut w = world(34);
    let op = oper(&mut w, "h1", "op");
    let alice = client(&mut w, "h1", "alice");
    client(&mut w, "h3", "bob");
    w.partition(&[
        vec!["h1".to_string(), "h2".to_string()],
        vec!["h3".to_string()],
    ]);
    w.run_for_ms(3_000);
    for cmd in ["VERSION h3.simnet", "TIME h3.simnet", "MOTD h3.simnet"] {
        w.client_take_lines(op);
        w.client_send(op, format!("{cmd}\r\n").as_bytes());
        w.run_for_ms(12_000);
        let lines = w.client_take_lines(op);
        assert!(
            has(&lines, " 402 op h3.simnet :No such server"),
            "{cmd}: {lines:?}"
        );
    }
    // bob is split-hidden: `WHOIS bob bob` finds no such user.
    let lines = ask(&mut w, alice, "WHOIS bob bob");
    assert!(has(&lines, " 401 alice bob :No such nick"), "{lines:?}");
    // After the heal the server answers again.
    w.heal();
    w.run_for_ms(5_000);
    let lines = ask(&mut w, op, "TIME h3.simnet");
    assert!(has(&lines, ":h3.simnet 391 op h3.simnet "), "{lines:?}");
}

/// A labeled remote query (labeled-response) is answered inside its labeled batch: `WHOIS bob bob` asks h3, and h3's
/// lines (rewritten to come from h1) arrive between `BATCH +<ref> labeled-response` and `BATCH -<ref>`, each tagged
/// `batch=<ref>`, not after an `ACK`. A labeled query of a server cut off by a split gets its `402` with the label.
#[test]
fn a_labeled_remote_query_is_answered_in_its_batch() {
    let mut w = world(34);
    let alice = w.client_open("h1");
    w.client_send(
        alice,
        b"CAP LS 302\r\nCAP REQ :batch labeled-response\r\nNICK alice\r\nUSER alice 0 * :Alice\r\nCAP END\r\n",
    );
    w.run_for_ms(500);
    let welcome = w.client_take_lines(alice);
    assert!(has(&welcome, " 001 "), "{welcome:?}");
    client(&mut w, "h3", "bob");
    w.run_for_ms(1_000);
    let lines = ask(&mut w, alice, "@label=q1 WHOIS bob bob");
    let open = lines.first().expect("lines");
    assert!(
        open.starts_with("@label=q1 :h1.simnet BATCH +") && open.ends_with(" labeled-response"),
        "{lines:?}"
    );
    let reference = open
        .split(' ')
        .nth(3)
        .and_then(|r| r.strip_prefix('+'))
        .expect("reference")
        .to_string();
    let close = lines.last().expect("lines");
    assert_eq!(
        close,
        &format!(":h1.simnet BATCH -{reference}"),
        "{lines:?}"
    );
    let inner = &lines[1..lines.len() - 1];
    assert!(
        inner
            .iter()
            .all(|l| l.starts_with(&format!("@batch={reference} "))),
        "{lines:?}"
    );
    assert!(has(inner, " 311 alice bob "), "{lines:?}");
    assert!(has(inner, " 317 alice bob "), "h3's own line: {lines:?}");
    assert!(has(inner, " 318 alice bob "), "{lines:?}");
    // Split away: the query times out (or is refused) into `402`, labeled.
    w.partition(&[
        vec!["h1".to_string(), "h2".to_string()],
        vec!["h3".to_string()],
    ]);
    w.run_for_ms(5_000);
    w.client_take_lines(alice);
    w.client_send(alice, b"@label=q2 TIME h3.simnet\r\n");
    w.run_for_ms(12_000);
    let lines = w.client_take_lines(alice);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].starts_with("@label=q2 :h1.simnet 481 alice ")
            || lines[0].starts_with("@label=q2 :h1.simnet 402 alice h3.simnet "),
        "{lines:?}"
    );
}

/// IRCu's `mo_ping`: an operator's `PING <origin> <server>` is answered by that server (`PONG <server> <origin>`,
/// the origin cut at 64 bytes; the answer's lines are formatted again on the way); an unknown server is `402`; the operator's own server, or a user's `PING` with any
/// destination (`m_ping`), is answered here.
#[test]
fn an_operators_ping_is_answered_by_the_named_server() {
    let mut w = world(35);
    let op = oper(&mut w, "h1", "op");
    let alice = client(&mut w, "h1", "alice");
    let lines = ask(&mut w, op, "PING tok h3.simnet");
    assert_eq!(
        lines,
        vec![":h3.simnet PONG h3.simnet tok".to_string()],
        "{lines:?}"
    );
    let long = "x".repeat(80);
    let lines = ask(&mut w, op, &format!("PING {long} h2.simnet"));
    assert_eq!(
        lines,
        vec![format!(":h2.simnet PONG h2.simnet {}", &long[..64])],
        "{lines:?}"
    );
    let lines = ask(&mut w, op, "PING tok h1.simnet");
    assert_eq!(lines, vec![":h1.simnet PONG h1.simnet :tok".to_string()]);
    let lines = ask(&mut w, op, "PING tok nowhere.simnet");
    assert_eq!(
        lines,
        vec![":h1.simnet 402 op nowhere.simnet :No such server".to_string()]
    );
    // A mask or a nick names no server here (`FindServer`).
    let lines = ask(&mut w, op, "PING tok h3*");
    assert!(has(&lines, " 402 op h3* :No such server"), "{lines:?}");
    let lines = ask(&mut w, alice, &format!("PING {long} h3.simnet"));
    assert_eq!(
        lines,
        vec![format!(":h1.simnet PONG h1.simnet :{long}")],
        "{lines:?}"
    );
}

/// IRCu's `m_names` with a server (`hunt_server_cmd` with `MustBeOper`): an operator's `NAMES #c <server>` is
/// answered by that server, `NAMES -D #c <server>` too; anyone else gets `481`.
#[test]
fn names_with_a_server_is_an_operators_remote_query() {
    let mut w = world(36);
    let op = oper(&mut w, "h1", "op");
    let alice = client(&mut w, "h1", "alice");
    let bob = client(&mut w, "h3", "bob");
    ask(&mut w, bob, "JOIN #c");
    w.run_for_ms(500);
    let lines = ask(&mut w, op, "NAMES #c h3.simnet");
    assert!(has(&lines, ":h3.simnet 353 op = #c @bob"), "{lines:?}");
    assert!(
        has(&lines, ":h3.simnet 366 op #c :End of /NAMES list."),
        "{lines:?}"
    );
    let lines = ask(&mut w, op, "NAMES -D #c h3.simnet");
    assert!(
        has(&lines, ":h3.simnet 366 op #c :End of /NAMES list."),
        "{lines:?}"
    );
    let lines = ask(&mut w, op, "NAMES #c nowhere.simnet");
    assert!(
        has(&lines, " 402 op nowhere.simnet :No such server"),
        "{lines:?}"
    );
    let denied = ":h1.simnet 481 alice :Permission Denied: Insufficient privileges";
    for cmd in [
        "NAMES #c h3.simnet",
        "NAMES #c h1.simnet",
        "NAMES -D #c h3.simnet",
    ] {
        assert_eq!(ask(&mut w, alice, cmd), vec![denied.to_string()], "{cmd}");
    }
    let lines = ask(&mut w, alice, "NAMES #c");
    assert!(has(&lines, ":h1.simnet 353 alice = #c :@bob"), "{lines:?}");
}

/// `STATS l` lists this server's mesh links with their traffic; `STATS w` and `STATS t` answer for another server too.
#[test]
fn stats_links_userload_and_totals() {
    let mut w = world(37);
    let op = oper(&mut w, "h1", "op");
    client(&mut w, "h3", "bob");
    let lines = ask(&mut w, op, "STATS l");
    assert!(
        has(
            &lines,
            ":h1.simnet 211 op Connection SendQ SendM SendKBytes RcveM RcveKBytes :Open since"
        ),
        "{lines:?}"
    );
    for peer in ["h2.simnet", "h3.simnet"] {
        let line = lines
            .iter()
            .find(|l| l.contains(&format!(" 211 op {peer} 0 ")))
            .unwrap_or_else(|| panic!("{peer}: {lines:?}"));
        let sent: u64 = line
            .split(' ')
            .nth(5)
            .and_then(|v| v.parse().ok())
            .expect("SendM");
        assert!(sent > 0, "{line}");
    }
    let lines = ask(&mut w, op, "STATS w h3.simnet");
    assert!(
        has(&lines, ":h3.simnet NOTICE op :Minute  Hour"),
        "{lines:?}"
    );
    let lines = ask(&mut w, op, "STATS t h3.simnet");
    assert!(has(&lines, ":h3.simnet 249 op :connected 1 2"), "{lines:?}");
}
