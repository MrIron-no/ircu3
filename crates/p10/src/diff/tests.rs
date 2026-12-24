use super::*;
use crate::base64::ServerNumeric;
use crate::mirror::MModes;
use crate::parse::{AccountArg, Umodes, parse_server, parse_unregistered};
use proptest::prelude::*;
use std::net::{IpAddr, Ipv4Addr};

const NOW: u64 = 1_800_000_000;

fn sn(s: &str) -> ServerNumeric {
    ServerNumeric::parse(s).expect("server")
}

fn cn(s: &str) -> ClientNumeric {
    ClientNumeric::parse(s).expect("client")
}

/// Foreign sessions: `AFxxx` is session 1000 + xxx.
struct Foreigners;

impl ForeignSessions for Foreigners {
    fn session_of(&self, n: ClientNumeric) -> Option<SessionId> {
        (n.server == sn("AF")).then(|| SessionId(1000 + u128::from(n.client)))
    }
}

/// We are AB (mesh.example.net), linked to hub AF.
fn mirror() -> Mirror {
    let mut m = Mirror::new(sn("AB"), "mesh.example.net");
    m.apply(
        &parse_unregistered(b"SERVER hub.example.net 1 947901540 947958150 J10 AF]]] +h6 :hub")
            .expect("server"),
        NOW,
    );
    m
}

fn run(m: &mut Mirror, line: &str) {
    m.apply(&parse_server(line.as_bytes()).expect("parse"), NOW);
}

fn muser(nick: &str, ts: u64) -> MUser {
    MUser {
        nick: nick.into(),
        ts,
        user: "~u".into(),
        host: "h.example".into(),
        ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 5)),
        umodes: Umodes::default(),
        account: None,
        realname: "real".into(),
        away: None,
        channels: BTreeSet::new(),
        silence: Vec::new(),
    }
}

fn op() -> MMember {
    MMember {
        op: Some(MAX_OPLEVEL),
        voice: false,
    }
}

fn chan(name: &str, ts: u64, members: &[(ClientNumeric, MMember)]) -> MChannel {
    MChannel {
        name: name.into(),
        ts,
        modes: MModes::default(),
        members: members.iter().copied().collect(),
        zombies: Default::default(),
        zombie_ops: Default::default(),
        bans: vec![],
        topic: None,
    }
}

/// A target with our users and channels; sessions: `ABxxx` is session xxx + 1, `AFxxx` 1000 + xxx.
fn target(users: &[(&str, MUser)], channels: &[MChannel], foreign: &[&str]) -> Target {
    let mut t = Target::default();
    for (n, u) in users {
        let n = cn(n);
        t.sessions.insert(SessionId(u128::from(n.client) + 1), n);
        t.users.insert(n, u.clone());
    }
    for f in foreign {
        let n = cn(f);
        t.sessions.insert(SessionId(1000 + u128::from(n.client)), n);
    }
    for c in channels {
        let key = casefold_rfc1459(&c.name);
        for n in c.members.keys() {
            if let Some(u) = t.users.get_mut(n) {
                u.channels.insert(key.clone());
            }
        }
        t.channels.insert(key, c.clone());
    }
    t
}

/// The numnick table of `t`'s users: `ABxxx` for session xxx + 1, as `target` assigns.
fn numnicks(t: &Target) -> NumnickTable {
    NumnickTable::of_target(t)
}

fn wires(lines: &[Message]) -> Vec<String> {
    lines.iter().map(|m| to_wire(m).expect("render")).collect()
}

fn run_diff(m: &mut Mirror, t: &Target, hints: &Hints) -> Vec<String> {
    let nn = numnicks(t);
    wires(&diff(m, t, hints, &nn, &Foreigners, NOW))
}

// ---- burst: ircu2 ircd/s_serv.c:205-279 server_estab order ----

#[test]
fn burst_order_and_forms() {
    let mut alice = muser("Alice", 1000);
    alice.umodes = Umodes::from_letters("ix");
    alice.away = Some("lunch".into());
    let bob = muser("Bob", 1001);
    let mut c = chan(
        "#c",
        500,
        &[
            (cn("ABAAA"), op()),
            (cn("ABAAB"), MMember::default()),
            (cn("AFAAA"), op()),
        ],
    );
    c.modes.flags = BTreeSet::from(['n', 't']);
    c.bans = vec!["*!*@bad.example".into()];
    c.topic = Some(MTopic {
        text: "hi".into(),
        setter: "Alice".into(),
        ts: 600,
    });
    let mut t = target(&[("ABAAA", alice), ("ABAAB", bob)], &[c], &["AFAAA"]);
    t.glines.insert(
        "*@bad.example".into(),
        MGline {
            mask: "*@bad.example".into(),
            active: true,
            expire: NOW + 3600,
            lastmod: 1000,
            lifetime: Some(NOW + 7200),
            reason: "bad".into(),
        },
    );
    let mut m = mirror();
    let lines = wires(&burst(&mut m, &t, NOW));
    assert_eq!(
        lines,
        vec![
            format!("AB GL * +*@bad.example 3600 1000 {} :bad", NOW + 7200),
            "AB N Alice 1 1000 ~u h.example +ix DAAAIF ABAAA :real".to_string(),
            "ABAAA A :lunch".to_string(),
            "AB N Bob 1 1001 ~u h.example DAAAIF ABAAB :real".to_string(),
            // Only our members: the peer's are its own (send_channel_modes, ircd/channel.c:1014).
            "AB B #c 500 +tn ABAAB,ABAAA:o :%*!*@bad.example".to_string(),
            "AB T #c 500 600 Alice :hi".to_string(),
            "AB EB".to_string(),
        ]
    );
    assert_eq!(m.users[&cn("ABAAA")].away.as_deref(), Some("lunch"));
}

#[test]
fn burst_then_diff_is_quiet() {
    let mut c = chan("#c", 500, &[(cn("ABAAA"), op())]);
    c.modes.flags = BTreeSet::from(['n', 't']);
    c.modes.key = Some("k".into());
    let t = target(&[("ABAAA", muser("Alice", 1000))], &[c], &[]);
    let mut m = mirror();
    burst(&mut m, &t, NOW);
    assert_eq!(
        run_diff(&mut m, &t, &Hints::default()),
        Vec::<String>::new()
    );
}

// ---- users ----

#[test]
fn new_user_quit_and_kill() {
    let mut m = mirror();
    run(&mut m, "AF N Xavier 1 900 x x.example B]AAAB AFAAA :x");
    let t = target(&[("ABAAA", muser("Alice", 1000))], &[], &["AFAAA"]);
    assert_eq!(
        run_diff(&mut m, &t, &Hints::default()),
        vec!["AB N Alice 1 1000 ~u h.example DAAAIF ABAAA :real"]
    );
    // Alice quits with a reason: the table of what the peer knew names her session.
    let t2 = target(&[], &[], &["AFAAA"]);
    let hints = Hints {
        quits: BTreeMap::from([(SessionId(1), "bye now".to_string())]),
        ..Hints::default()
    };
    let nn = numnicks(&t);
    let lines = wires(&diff(&mut m, &t2, &hints, &nn, &Foreigners, NOW));
    assert_eq!(lines, vec!["ABAAA Q :bye now"]);
    // A mesh oper kills the P10 user: "%C :%s!%s %s" (ircd/m_kill.c:134) from the oper.
    run_diff(&mut m, &t, &Hints::default());
    let hints = Hints {
        kills: BTreeMap::from([(
            SessionId(1000),
            KillHint {
                by: Some(Killer::User(SessionId(1))),
                path: Some("mesh.example.net!h.example!Alice".into()),
                reason: "spam".into(),
            },
        )]),
        ..Hints::default()
    };
    let t3 = target(&[("ABAAA", muser("Alice", 1000))], &[], &[]);
    assert_eq!(
        run_diff(&mut m, &t3, &hints),
        vec!["ABAAA D AFAAA :mesh.example.net!h.example!Alice (spam)"]
    );
    assert!(!m.users.contains_key(&cn("AFAAA")));
}

/// The replicated state no longer knows the P10 users the mesh removed; the border's translator does.
struct Gone;

impl ForeignSessions for Gone {
    fn session_of(&self, _: ClientNumeric) -> Option<SessionId> {
        None
    }
}

/// A member server shown behind ours (`AK`, a service member's).
fn member_server() -> MServer {
    MServer {
        name: "x.example.net".into(),
        uplink: Some(sn("AB")),
        hops: 2,
        link_ts: 0,
        protocol: 10,
        flags: Default::default(),
        bursting: false,
        description: "the mesh".into(),
    }
}

fn kill_hint(victim: u128, by: Option<Killer>, path: Option<&str>, reason: &str) -> Hints {
    Hints {
        kills: BTreeMap::from([(
            SessionId(victim),
            KillHint {
                by,
                path: path.map(str::to_string),
                reason: reason.into(),
            },
        )]),
        ..Hints::default()
    }
}

/// Mesh kills of P10 users as ircu2 relays a remote kill (`ircd/m_kill.c` 134, `"%C :%s!%s %s"`): from the operator's
/// or the pseudo-user's numnick, or from a service member's server, with the hint's path; the peer quits the victim
/// with `Killed (<source's name> <reason>)` (`m_kill.c` 157). The victim's session is found after the state dropped it.
#[test]
fn mesh_kills_of_p10_users_come_from_the_killer() {
    let mut m = mirror();
    for nick in ["Xavier", "Yves", "Zoe", "Walt"] {
        let n = m.users.len();
        run(
            &mut m,
            &format!(
                "AF N {nick} 1 900 x x.example B]AAAB AFAA{} :x",
                ["A", "B", "C", "D"][n]
            ),
        );
    }
    let mut t = target(
        &[
            ("ABAAA", muser("Oper", 1000)),
            ("ABAAB", muser("Clone1", 1000)),
        ],
        &[],
        &["AFAAA", "AFAAB", "AFAAC", "AFAAD"],
    );
    t.servers.insert(sn("AK"), member_server());
    run_diff(&mut m, &t, &Hints::default());
    let nn = numnicks(&t);
    let mut kill = |m: &mut Mirror, victim: &str, hints: &Hints| {
        let n = cn(victim);
        t.sessions.retain(|_, v| *v != n);
        let lookup = (&Gone, &Foreigners);
        wires(&diff(m, &t, hints, &nn, &lookup, NOW))
    };
    // An operator.
    let hints = kill_hint(
        1000,
        Some(Killer::User(SessionId(1))),
        Some("hub2.example.net!h.example!Oper"),
        "spam",
    );
    assert_eq!(
        kill(&mut m, "AFAAA", &hints),
        ["ABAAA D AFAAA :hub2.example.net!h.example!Oper (spam)"]
    );
    // A service's pseudo-user.
    let hints = kill_hint(
        1001,
        Some(Killer::User(SessionId(2))),
        Some("x.example.net!services.example!Clone1"),
        "drone",
    );
    assert_eq!(
        kill(&mut m, "AFAAB", &hints),
        ["ABAAB D AFAAB :x.example.net!services.example!Clone1 (drone)"]
    );
    // A service member's server.
    let hints = kill_hint(
        1002,
        Some(Killer::Server(sn("AK"))),
        Some("x.example.net!x.example.net"),
        "drone",
    );
    assert_eq!(
        kill(&mut m, "AFAAC", &hints),
        ["AK D AFAAC :x.example.net!x.example.net (drone)"]
    );
    // A killer the peer does not know: our server's kill.
    let hints = kill_hint(
        1003,
        Some(Killer::Server(sn("AL"))),
        Some("y.example.net!y.example.net"),
        "gone",
    );
    assert_eq!(
        kill(&mut m, "AFAAD", &hints),
        ["AB D AFAAD :mesh.example.net (gone)"]
    );
    assert!(m.users.keys().all(|n| m.is_ours(*n)));
}

#[test]
fn nick_changes_and_swaps() {
    let mut m = mirror();
    let t = target(
        &[
            ("ABAAA", muser("Alice", 1000)),
            ("ABAAB", muser("Bob", 1000)),
        ],
        &[],
        &[],
    );
    run_diff(&mut m, &t, &Hints::default());
    let t2 = target(
        &[
            ("ABAAA", muser("Carol", 1100)),
            ("ABAAB", muser("Alice", 1101)),
        ],
        &[],
        &[],
    );
    // Alice -> Carol must go first so Bob -> Alice does not collide.
    assert_eq!(
        run_diff(&mut m, &t2, &Hints::default()),
        vec!["ABAAA N Carol 1100", "ABAAB N Alice 1101"]
    );
    // A swap is a cycle: one side quits and comes back.
    let t3 = target(
        &[
            ("ABAAA", muser("Alice", 1200)),
            ("ABAAB", muser("Carol", 1201)),
        ],
        &[],
        &[],
    );
    let lines = run_diff(&mut m, &t3, &Hints::default());
    assert_eq!(
        lines,
        vec![
            "ABAAA Q :Nick change",
            "ABAAB N Carol 1201",
            "AB N Alice 1 1200 ~u h.example DAAAIF ABAAA :real",
        ]
    );
    assert_eq!(m.find_nick("alice"), Some(cn("ABAAA")));
}

#[test]
fn modes_account_and_away() {
    let mut m = mirror();
    let t = target(&[("ABAAA", muser("Alice", 1000))], &[], &[]);
    run_diff(&mut m, &t, &Hints::default());
    let mut u = muser("Alice", 1000);
    u.umodes = Umodes::from_letters("iwr");
    u.account = Some(AccountArg {
        name: "alice".into(),
        id: Some(7),
        flags: None,
    });
    u.away = Some("away".into());
    let t2 = target(&[("ABAAA", u)], &[], &[]);
    assert_eq!(
        run_diff(&mut m, &t2, &Hints::default()),
        vec!["ABAAA M Alice :+iw", "AB AC ABAAA alice 7", "ABAAA A :away"]
    );
    assert_eq!(
        run_diff(&mut m, &t2, &Hints::default()),
        Vec::<String>::new()
    );
}

/// A mesh user's SILENCE list goes to the peer in full (`<user> U * <updates>`, removals first), each change once,
/// and the peer's copy (the mirror, `forward_silences` for a remote user) ends equal to the mesh's.
#[test]
fn silence_lists_follow_the_mesh() {
    let mut m = mirror();
    let mut u = muser("Alice", 1000);
    u.silence = vec!["*!*@a.example".into(), "~*!*@friend.example".into()];
    let t = target(&[("ABAAA", u.clone())], &[], &[]);
    let lines = run_diff(&mut m, &t, &Hints::default());
    assert_eq!(
        lines[1..],
        ["ABAAA U * +*!*@a.example,+~*!*@friend.example"]
    );
    assert_eq!(m.users[&cn("ABAAA")].silence, u.silence);
    assert_eq!(
        run_diff(&mut m, &t, &Hints::default()),
        Vec::<String>::new()
    );
    // A covering ban replaces the one it covers; the exception goes.
    u.silence = vec!["*!*@*.example".into()];
    let t = target(&[("ABAAA", u.clone())], &[], &[]);
    assert_eq!(
        run_diff(&mut m, &t, &Hints::default()),
        ["ABAAA U * -*!*@a.example,-~*!*@friend.example,+*!*@*.example"]
    );
    assert_eq!(m.users[&cn("ABAAA")].silence, u.silence);
    // The net burst carries the list after the user.
    let mut fresh = mirror();
    let b = wires(&burst(&mut fresh, &t, NOW));
    assert!(b.contains(&"ABAAA U * +*!*@*.example".to_string()), "{b:?}");
    assert_eq!(fresh.users[&cn("ABAAA")].silence, u.silence);
}

/// The peer's `U` updates its user's list as `forward_silences` does for a remote user: no limits, `+` by default.
#[test]
fn silence_from_the_peer_updates_its_user() {
    let mut m = mirror();
    run(&mut m, "AF N Xavier 1 900 x x.example B]AAAB AFAAA :x");
    run(&mut m, "AFAAA U * *!*@a.example,+~*!*@b.example");
    assert_eq!(
        m.users[&cn("AFAAA")].silence,
        vec!["*!*@a.example".to_string(), "~*!*@b.example".to_string()]
    );
    run(&mut m, "AFAAA U ABAAA -*!*@a.example");
    assert_eq!(
        m.users[&cn("AFAAA")].silence,
        vec!["~*!*@b.example".to_string()]
    );
    for i in 0..40 {
        run(&mut m, &format!("AFAAA U * +*!*@x{i}.example"));
    }
    assert_eq!(
        m.users[&cn("AFAAA")].silence.len(),
        41,
        "no limit for a remote user"
    );
}

// ---- channels ----

#[test]
fn create_join_part_and_kick() {
    let mut m = mirror();
    run(&mut m, "AF N Xavier 1 900 x x.example B]AAAB AFAAA :x");
    let users = [
        ("ABAAA", muser("Alice", 1000)),
        ("ABAAB", muser("Bob", 1000)),
    ];
    let t = target(
        &users,
        &[chan(
            "#new",
            2000,
            &[(cn("ABAAA"), op()), (cn("ABAAB"), MMember::default())],
        )],
        &["AFAAA"],
    );
    let lines = run_diff(&mut m, &t, &Hints::default());
    assert_eq!(
        &lines[2..],
        &[
            "ABAAA C #new 2000".to_string(),
            "ABAAB J #new 2000".to_string()
        ]
    );
    // Xavier joins from the P10 side; Alice kicks him in the mesh; Bob parts.
    run(&mut m, "AFAAA J #new 2000");
    let t2 = target(
        &users,
        &[chan("#new", 2000, &[(cn("ABAAA"), op())])],
        &["AFAAA"],
    );
    let hints = Hints {
        kicks: BTreeMap::from([(
            ("#new".to_string(), SessionId(1000)),
            (Some(SessionId(1)), "out".to_string()),
        )]),
        parts: BTreeMap::from([(("#new".to_string(), SessionId(2)), "later".to_string())]),
        ..Hints::default()
    };
    assert_eq!(
        run_diff(&mut m, &t2, &hints),
        vec!["ABAAB L #new :later", "ABAAA K #new AFAAA :out"]
    );
}

#[test]
fn mode_diff_uses_actor_when_opped_else_server() {
    let mut m = mirror();
    run(&mut m, "AF N Xavier 1 900 x x.example B]AAAB AFAAA :x");
    let users = [
        ("ABAAA", muser("Alice", 1000)),
        ("ABAAB", muser("Bob", 1000)),
    ];
    let base = chan(
        "#c",
        2000,
        &[
            (cn("ABAAA"), op()),
            (cn("ABAAB"), MMember::default()),
            (cn("AFAAA"), MMember::default()),
        ],
    );
    let t = target(&users, std::slice::from_ref(&base), &["AFAAA"]);
    run_diff(&mut m, &t, &Hints::default());
    run(&mut m, "AFAAA J #c 2000");
    let mut c = base.clone();
    c.modes.flags = BTreeSet::from(['m', 'n']);
    c.modes.limit = Some(10);
    c.bans = vec!["*!*@x".into()];
    c.members.insert(cn("AFAAA"), op());
    let t2 = target(&users, &[c.clone()], &["AFAAA"]);
    let hints = Hints {
        mode_actors: BTreeMap::from([("#c".to_string(), SessionId(1))]),
        ..Hints::default()
    };
    // "%H %s%s%s%s%s%s%s%s %Tu" (ircd/channel.c:2040-2045): removals, then additions, then the channel TS.
    assert_eq!(
        run_diff(&mut m, &t2, &hints),
        vec!["ABAAA M #c +mnlbo 10 *!*@x AFAAA 2000"]
    );
    // A non-op actor would be bounced: the server sends it.
    let mut c3 = c.clone();
    c3.modes.flags.remove(&'m');
    let t3 = target(&users, &[c3], &["AFAAA"]);
    let hints = Hints {
        mode_actors: BTreeMap::from([("#c".to_string(), SessionId(2))]),
        ..Hints::default()
    };
    assert_eq!(run_diff(&mut m, &t3, &hints), vec!["AB M #c -m 2000"]);
}

/// Member changes go in the order the mesh's mode events made them (ircu2 sends a `MODE`'s member changes in the
/// order `mode_parse` queued them, `channel.c` 3215-3330), not in numeric order.
#[test]
fn mode_diff_sends_member_changes_in_event_order() {
    let mut m = mirror();
    let users = [
        ("ABAAA", muser("Alice", 1000)),
        ("ABAAB", muser("Bob", 1000)),
        ("ABAAC", muser("Carol", 1000)),
    ];
    let base = chan(
        "#c",
        2000,
        &[
            (cn("ABAAA"), op()),
            (cn("ABAAB"), MMember::default()),
            (cn("ABAAC"), MMember::default()),
        ],
    );
    let t = target(&users, std::slice::from_ref(&base), &[]);
    run_diff(&mut m, &t, &Hints::default());
    let mut c = base.clone();
    c.members.insert(cn("ABAAC"), op());
    c.members.insert(
        cn("ABAAB"),
        MMember {
            op: None,
            voice: true,
        },
    );
    let t2 = target(&users, &[c], &[]);
    // `MODE #c +ov Carol Bob` (Carol's numeric is above Bob's).
    let hints = Hints {
        mode_actors: BTreeMap::from([("#c".to_string(), SessionId(1))]),
        member_modes: BTreeMap::from([(
            "#c".to_string(),
            vec![(SessionId(3), 'o'), (SessionId(2), 'v')],
        )]),
        ..Hints::default()
    };
    assert_eq!(
        run_diff(&mut m, &t2, &hints),
        vec!["ABAAA M #c +ov ABAAC ABAAB 2000"]
    );
}

/// The key and the limit go in the order the mode event made them: ircu2 queues both while parsing, in command order
/// (`mode_parse_limit` and `mode_parse_key`, `channel.c`), so `MODE #c +kl key 30` reaches every server as `+kl`.
#[test]
fn key_and_limit_keep_the_order_they_were_made_in() {
    let mut m = mirror();
    let users = [("ABAAA", muser("Alice", 1000))];
    let base = chan("#c", 2000, &[(cn("ABAAA"), op())]);
    let t = target(&users, std::slice::from_ref(&base), &[]);
    run_diff(&mut m, &t, &Hints::default());
    let mut c = base.clone();
    c.modes.key = Some("key".into());
    c.modes.limit = Some(30);
    let made = |order: &[char]| Hints {
        mode_actors: BTreeMap::from([("#c".to_string(), SessionId(1))]),
        param_modes: BTreeMap::from([("#c".to_string(), order.to_vec())]),
        ..Hints::default()
    };
    let t2 = target(&users, std::slice::from_ref(&c), &[]);
    assert_eq!(
        run_diff(&mut m, &t2, &made(&['k', 'l'])),
        vec!["ABAAA M #c +kl key 30 2000"]
    );
    // `MODE #c -lk key`, then `MODE #c +lk 30 key`.
    let t3 = target(&users, std::slice::from_ref(&base), &[]);
    assert_eq!(
        run_diff(&mut m, &t3, &made(&['l', 'k'])),
        vec!["ABAAA M #c -lk key 2000"]
    );
    assert_eq!(
        run_diff(&mut m, &t2, &made(&['l', 'k'])),
        vec!["ABAAA M #c +lk 30 key 2000"]
    );
}

#[test]
fn mode_lines_carry_at_most_six_arguments() {
    let mut m = mirror();
    let users: Vec<(String, MUser)> = (0..8)
        .map(|i| {
            (
                ClientNumeric::new(sn("AB"), i).expect("n").to_string(),
                muser(&format!("u{i}"), 1000),
            )
        })
        .collect();
    let users_ref: Vec<(&str, MUser)> =
        users.iter().map(|(n, u)| (n.as_str(), u.clone())).collect();
    let plain: Vec<(ClientNumeric, MMember)> = users
        .iter()
        .map(|(n, _)| (cn(n), MMember::default()))
        .collect();
    let t = target(&users_ref, &[chan("#c", 2000, &plain)], &[]);
    run_diff(&mut m, &t, &Hints::default());
    let opped: Vec<(ClientNumeric, MMember)> = users.iter().map(|(n, _)| (cn(n), op())).collect();
    let t2 = target(&users_ref, &[chan("#c", 2000, &opped)], &[]);
    let lines = run_diff(&mut m, &t2, &Hints::default());
    // MAXMODEPARAMS 6 (include/channel.h:44).
    assert_eq!(
        lines,
        vec![
            "AB M #c +oooooo ABAAA ABAAB ABAAC ABAAD ABAAE ABAAF 2000",
            "AB M #c +oo ABAAG ABAAH 2000"
        ]
    );
}

#[test]
fn older_mesh_timestamp_is_sent_as_a_mode_then_corrected() {
    // The peer has #c at 3000 with its op; the mesh merged it at 1000 and kept Xavier opped. A BURST with the older
    // TS would wipe the peer's modes and Xavier's op (m_burst.c:281-360); a server MODE carrying it wipes nothing
    // (channel.c:3516-3526), so the mode changes go with it and Alice joins and is opped explicitly.
    let mut m = mirror();
    run(&mut m, "AF N Xavier 1 900 x x.example B]AAAB AFAAA :x");
    run(&mut m, "AF B #c 3000 +n AFAAA:o");
    let users = [("ABAAA", muser("Alice", 1000))];
    let mut c = chan("#c", 1000, &[(cn("ABAAA"), op()), (cn("AFAAA"), op())]);
    c.modes.flags = BTreeSet::from(['t']);
    let t = target(&users, &[c], &["AFAAA"]);
    let lines = run_diff(&mut m, &t, &Hints::default());
    assert_eq!(
        &lines[1..],
        &[
            "AB M #c -n+t 1000".to_string(),
            "ABAAA J #c 1000".to_string(),
            "AB M #c +o ABAAA 1000".to_string(),
        ]
    );
    assert!(lines.iter().all(|l| !l.contains(" B #c")), "{lines:?}");
    let mc = m.channel("#c").expect("c");
    assert_eq!(mc.ts, 1000);
    assert_eq!(mc.modes.flags, BTreeSet::from(['t']));
    assert!(mc.members[&cn("AFAAA")].op.is_some());
    assert!(run_diff(&mut m, &t, &Hints::default()).is_empty());
}

/// A lowered TS with real removals: the peer's op, voice, ban and key the mesh's channel no longer has go explicitly,
/// the first line carrying the older TS; nothing is wiped by a BURST.
#[test]
fn older_mesh_timestamp_sends_removals_explicitly() {
    let mut m = mirror();
    run(&mut m, "AF N Xavier 1 900 x x.example B]AAAB AFAAA :x");
    run(&mut m, "AF N Yann 1 900 y y.example B]AAAB AFAAB :y");
    run(
        &mut m,
        "AF B #c 3000 +ntk sekrit AFAAA:o,AFAAB:v :%*!*@bad.example",
    );
    let mut c = chan(
        "#c",
        1000,
        &[
            (cn("AFAAA"), MMember::default()),
            (cn("AFAAB"), MMember::default()),
        ],
    );
    c.modes.flags = BTreeSet::from(['n', 't']);
    let t = target(&[], &[c], &["AFAAA", "AFAAB"]);
    let lines = run_diff(&mut m, &t, &Hints::default());
    assert_eq!(
        lines,
        vec!["AB M #c -kbov sekrit *!*@bad.example AFAAA AFAAB 1000".to_string()]
    );
    let mc = m.channel("#c").expect("c");
    assert_eq!(mc.ts, 1000);
    assert!(mc.bans.is_empty() && mc.modes.key.is_none());
    assert!(run_diff(&mut m, &t, &Hints::default()).is_empty());
}

/// The peer's limit equal to the mesh's and nothing else to change: the older TS goes with `+l` of that same limit,
/// which the peer ignores (channel.c:2436-2438) after taking the TS.
#[test]
fn older_mesh_timestamp_with_nothing_to_change_keeps_the_limit() {
    let mut m = mirror();
    run(&mut m, "AF N Xavier 1 900 x x.example B]AAAB AFAAA :x");
    run(&mut m, "AF B #c 3000 +l 20 AFAAA");
    let mut c = chan("#c", 1000, &[(cn("AFAAA"), MMember::default())]);
    c.modes.limit = Some(20);
    let t = target(&[], &[c], &["AFAAA"]);
    let lines = run_diff(&mut m, &t, &Hints::default());
    assert_eq!(lines, vec!["AB M #c +l 20 1000".to_string()]);
    let mc = m.channel("#c").expect("c");
    assert_eq!((mc.ts, mc.modes.limit), (1000, Some(20)));
    assert!(run_diff(&mut m, &t, &Hints::default()).is_empty());
}

#[test]
fn older_mesh_timestamp_without_mesh_members_is_sent_as_a_mode() {
    // A mesh merge left #c older (1000) than the peer's (1003) with only P10 members and no modes: a BURST would be a
    // zannel (three parameters), which the peer ignores within four seconds of its own TS (m_burst.c:233-258), so the
    // timestamps would stay apart. A server MODE carries the older TS instead (channel.c:3516-3523); `-l` changes
    // nothing on a channel without a limit. Found by the sim.
    let mut m = mirror();
    run(&mut m, "AF N Xavier 1 900 x x.example B]AAAB AFAAA :x");
    run(&mut m, "AF B #c 1003 AFAAA");
    let c = chan("#c", 1000, &[(cn("AFAAA"), MMember::default())]);
    let t = target(&[], &[c], &["AFAAA"]);
    let lines = run_diff(&mut m, &t, &Hints::default());
    assert_eq!(lines, vec!["AB M #c -l 1000".to_string()]);
    assert_eq!(m.channel("#c").expect("c").ts, 1000);
    assert!(run_diff(&mut m, &t, &Hints::default()).is_empty());
}

#[test]
fn topic_changes() {
    let mut m = mirror();
    let users = [("ABAAA", muser("Alice", 1000))];
    let t = target(&users, &[chan("#c", 2000, &[(cn("ABAAA"), op())])], &[]);
    run_diff(&mut m, &t, &Hints::default());
    let mut c = chan("#c", 2000, &[(cn("ABAAA"), op())]);
    c.topic = Some(MTopic {
        text: "news".into(),
        setter: "Alice".into(),
        ts: 2100,
    });
    let t2 = target(&users, &[c], &[]);
    let hints = Hints {
        topic_actors: BTreeMap::from([("#c".to_string(), SessionId(1))]),
        ..Hints::default()
    };
    assert_eq!(
        run_diff(&mut m, &t2, &hints),
        vec!["ABAAA T #c 2000 2100 Alice :news"]
    );
    // The same text set again later is a topic change too (its `topic_time`), and nothing more once sent.
    let mut c = chan("#c", 2000, &[(cn("ABAAA"), op())]);
    c.topic = Some(MTopic {
        text: "news".into(),
        setter: "Alice".into(),
        ts: 2200,
    });
    let t3 = target(&users, &[c], &[]);
    assert_eq!(
        run_diff(&mut m, &t3, &hints),
        vec!["ABAAA T #c 2000 2200 Alice :news"]
    );
    assert!(run_diff(&mut m, &t3, &hints).is_empty());
    // Cleared in the mesh: an empty topic from the server.
    assert_eq!(
        run_diff(&mut m, &t, &Hints::default()),
        vec![format!("AB T #c 2000 {NOW} mesh.example.net :")]
    );
}

#[test]
fn long_reasons_are_cut_to_fit() {
    let mut m = mirror();
    let t = target(&[("ABAAA", muser("Alice", 1000))], &[], &[]);
    run_diff(&mut m, &t, &Hints::default());
    let hints = Hints {
        quits: BTreeMap::from([(SessionId(1), "x\r\n".repeat(400))]),
        ..Hints::default()
    };
    let nn = numnicks(&t);
    let lines = wires(&diff(
        &mut m,
        &target(&[], &[], &[]),
        &hints,
        &nn,
        &Foreigners,
        NOW,
    ));
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0].len(), 510);
    assert!(!lines[0].contains('\r'));
}

// ---- convergence: diff after diff is quiet and the mirror holds the target ----

fn arb_target() -> impl Strategy<Value = Target> {
    // A nick's timestamp follows from the nick, as for one session: the same nick never changes timestamp.
    let users =
        proptest::collection::btree_map(0u32..12, ("[a-z]{1,8}", Just(0u64), "[iwdx]{0,3}"), 0..10);
    let chans = proptest::collection::vec(
        (
            "#[a-z]{1,4}",
            1000u64..1010,
            "[nmtisp]{0,3}",
            proptest::option::of(1u32..50),
            proptest::collection::btree_map(0u32..12, (any::<bool>(), any::<bool>()), 0..6),
            proptest::collection::vec("\\*!\\*@[a-z]{1,4}", 0..3),
        ),
        0..4,
    );
    (users, chans).prop_map(|(users, chans)| {
        let mut t = Target::default();
        let mut taken = BTreeSet::new();
        for (i, (nick, ts, modes)) in users {
            let nick = format!("{nick}{i}");
            if !taken.insert(casefold_rfc1459(&nick)) {
                continue;
            }
            let n = ClientNumeric::new(sn("AB"), i).expect("n");
            let ts = ts + 1000 + nick.bytes().map(u64::from).sum::<u64>();
            let mut u = muser(&nick, ts);
            u.umodes = Umodes::from_letters(&modes);
            t.sessions.insert(SessionId(u128::from(i) + 1), n);
            t.users.insert(n, u);
        }
        for (name, ts, flags, limit, members, bans) in chans {
            let key = casefold_rfc1459(&name);
            let members: BTreeMap<ClientNumeric, MMember> = members
                .into_iter()
                .filter_map(|(i, (o, v))| {
                    let n = ClientNumeric::new(sn("AB"), i)?;
                    t.users.contains_key(&n).then_some((
                        n,
                        MMember {
                            op: o.then_some(MAX_OPLEVEL),
                            voice: v,
                        },
                    ))
                })
                .collect();
            if members.is_empty() || t.channels.contains_key(&key) {
                continue;
            }
            for n in members.keys() {
                if let Some(u) = t.users.get_mut(n) {
                    u.channels.insert(key.clone());
                }
            }
            let mut fl: BTreeSet<char> = flags.chars().collect();
            if fl.contains(&'s') {
                fl.remove(&'p');
            }
            t.channels.insert(
                key,
                MChannel {
                    name,
                    ts,
                    modes: MModes {
                        flags: fl,
                        limit,
                        ..MModes::default()
                    },
                    members,
                    zombies: Default::default(),
                    zombie_ops: Default::default(),
                    bans,
                    topic: None,
                },
            );
        }
        t
    })
}

/// The mirror's channels restricted to what the target holds, for comparison.
fn mirror_channels(m: &Mirror) -> BTreeMap<String, MChannel> {
    m.channels.clone()
}

proptest! {
    #[test]
    fn prop_diff_converges(a in arb_target(), b in arb_target()) {
        let mut m = mirror();
        let nn = NumnickTable::of_target(&a);
        // From an empty peer view to `a` by a burst, then to `b` by a diff, then nothing more.
        burst(&mut m, &a, NOW);
        prop_assert_eq!(wires(&diff(&mut m, &a, &Hints::default(), &nn, &Foreigners, NOW)), Vec::<String>::new());
        diff(&mut m, &b, &Hints::default(), &nn, &Foreigners, NOW);
        let nn2 = NumnickTable::of_target(&b);
        let again = wires(&diff(&mut m, &b, &Hints::default(), &nn2, &Foreigners, NOW));
        prop_assert_eq!(again, Vec::<String>::new());
        let ours: BTreeMap<ClientNumeric, MUser> = m.users.clone();
        prop_assert_eq!(ours, b.users.clone());
        let chans = mirror_channels(&m);
        for (k, c) in &b.channels {
            let mc = chans.get(k).expect("channel in mirror");
            prop_assert_eq!(&mc.members, &c.members);
            prop_assert_eq!(&mc.modes, &c.modes);
            let mut mb: Vec<String> = mc.bans.iter().map(|x| casefold_rfc1459(x)).collect();
            let mut tb: Vec<String> = c.bans.iter().map(|x| casefold_rfc1459(x)).collect();
            mb.sort();
            mb.dedup();
            tb.sort();
            tb.dedup();
            prop_assert_eq!(mb, tb);
            prop_assert!(mc.ts <= c.ts);
        }
        prop_assert_eq!(chans.len(), b.channels.len());
    }
}

// ---- scoped diffs (crate::scope): equal to the whole diff when the differences lie inside the scope ----

/// Everything that differs between `a` and `b`: users whose numeric or record (channels included) differ, channels
/// that differ, and every channel of a user that comes or goes.
fn differences(a: &Target, b: &Target) -> DiffScope {
    let mut scope = DiffScope::new();
    let sessions: BTreeSet<SessionId> = a
        .sessions
        .keys()
        .chain(b.sessions.keys())
        .copied()
        .collect();
    for s in sessions {
        let ua = a.sessions.get(&s).map(|n| (*n, a.users.get(n)));
        let ub = b.sessions.get(&s).map(|n| (*n, b.users.get(n)));
        if ua == ub {
            continue;
        }
        scope.users.insert(s);
        if ua.map(|(n, _)| n) != ub.map(|(n, _)| n) {
            for (_, u) in ua.into_iter().chain(ub) {
                scope
                    .channels
                    .extend(u.into_iter().flat_map(|u| u.channels.iter().cloned()));
            }
        }
    }
    let keys: BTreeSet<&String> = a.channels.keys().chain(b.channels.keys()).collect();
    for k in keys {
        if a.channels.get(k) != b.channels.get(k) {
            scope.channels.insert(k.clone());
        }
    }
    scope
}

/// `t` as [`crate::project::project_scoped`] would give it for `scope`.
fn restrict(t: &Target, scope: &DiffScope) -> Target {
    let mut r = Target {
        servers: t.servers.clone(),
        ..Target::default()
    };
    for s in &scope.users {
        if let Some(n) = t.sessions.get(s) {
            r.sessions.insert(*s, *n);
            if let Some(u) = t.users.get(n) {
                r.users.insert(*n, u.clone());
            }
        }
    }
    for k in &scope.channels {
        if let Some(c) = t.channels.get(k) {
            for n in c.members.keys() {
                if let Some((s, _)) = t.sessions.iter().find(|(_, m)| *m == n) {
                    r.sessions.insert(*s, *n);
                }
            }
            r.channels.insert(k.clone(), c.clone());
        }
    }
    r
}

fn sessions_of(t: &NumnickTable) -> Vec<(SessionId, ClientNumeric)> {
    t.sessions().collect()
}

proptest! {
    #[test]
    fn prop_scoped_diff_equals_the_whole_diff(a in arb_target(), b in arb_target()) {
        let mut whole = mirror();
        burst(&mut whole, &a, NOW);
        let mut scoped = whole.clone();
        let mut nn_whole = NumnickTable::of_target(&a);
        let mut nn_scoped = nn_whole.clone();
        let expected = wires(&diff(&mut whole, &b, &Hints::default(), &nn_whole, &Foreigners, NOW));
        let scope = differences(&a, &b);
        let part = restrict(&b, &scope);
        let got = wires(&diff_scoped(
            &mut scoped,
            &part,
            Some(&scope),
            &Hints::default(),
            &nn_scoped,
            &Foreigners,
            NOW,
            NetworkFeatures::default(),
        ));
        prop_assert_eq!(got, expected);
        prop_assert_eq!(&scoped, &whole);
        nn_whole.advance(&b, NOW);
        nn_scoped.advance_scoped(&part, &scope.users, NOW);
        prop_assert_eq!(sessions_of(&nn_scoped), sessions_of(&nn_whole));
    }
}

/// The scoped diff of a change inside the scope, with its hints: only that change, and the same lines as the whole
/// diff; what lies outside the scope is not looked at.
#[test]
fn a_scoped_diff_looks_only_at_its_scope() {
    let alice = muser("Alice", 1000);
    let bob = muser("Bob", 1001);
    let carol = muser("Carol", 1002);
    let before = target(
        &[
            ("ABAAA", alice.clone()),
            ("ABAAB", bob.clone()),
            ("ABAAC", carol.clone()),
        ],
        &[
            chan("#a", 900, &[(cn("ABAAA"), op()), (cn("ABAAB"), op())]),
            chan("#b", 900, &[(cn("ABAAC"), op())]),
        ],
        &[],
    );
    let mut m = mirror();
    burst(&mut m, &before, NOW);
    let nn = numnicks(&before);
    // Alice deops Bob, then kicks him: one step each, Alice (the actor) named by the hints.
    let mut deop = target(
        &[
            ("ABAAA", alice.clone()),
            ("ABAAB", bob.clone()),
            ("ABAAC", carol.clone()),
        ],
        &[
            chan(
                "#a",
                900,
                &[(cn("ABAAA"), op()), (cn("ABAAB"), MMember::default())],
            ),
            chan("#b", 900, &[(cn("ABAAC"), op())]),
        ],
        &[],
    );
    let mut hints = Hints::default();
    hints.mode_actors.insert("#a".into(), SessionId(1));
    let mut scope = DiffScope::new();
    scope.users.extend([SessionId(1), SessionId(2)]);
    scope.channels.insert("#a".into());
    let mut whole = m.clone();
    let expected = wires(&diff(&mut whole, &deop, &hints, &nn, &Foreigners, NOW));
    let got = wires(&diff_scoped(
        &mut m,
        &restrict(&deop, &scope),
        Some(&scope),
        &hints,
        &nn,
        &Foreigners,
        NOW,
        NetworkFeatures::default(),
    ));
    assert_eq!(got, expected);
    assert_eq!(got, ["ABAAA M #a -o ABAAB 900"]);
    // Something outside the scope (Carol's away) is not seen by a scoped diff.
    deop.users.get_mut(&cn("ABAAC")).expect("carol").away = Some("out".into());
    deop.channels
        .get_mut("#a")
        .expect("#a")
        .members
        .remove(&cn("ABAAB"));
    let mut hints = Hints::default();
    hints.kicks.insert(
        ("#a".into(), SessionId(2)),
        (Some(SessionId(1)), "out".into()),
    );
    let got = wires(&diff_scoped(
        &mut m,
        &restrict(&deop, &scope),
        Some(&scope),
        &hints,
        &nn,
        &Foreigners,
        NOW,
        NetworkFeatures::default(),
    ));
    assert_eq!(got, ["ABAAA K #a ABAAB :out"]);
}

// ---- the mesh's servers: a flat tree behind ours (p10-border.md "Presentation to P10") ----

/// A server of ours behind AB.
fn our_server(name: &str) -> MServer {
    MServer {
        name: name.into(),
        uplink: Some(sn("AB")),
        hops: 2,
        link_ts: 0,
        protocol: 10,
        flags: crate::parse::ServerFlags {
            ipv6: true,
            ..Default::default()
        },
        bursting: false,
        description: "the mesh".into(),
    }
}

/// A target with servers AC (hub1.net) and AD (hub2.net) behind AB, Alice on AC and Bob on AD (sessions: `ACxxx` is
/// xxx + 1, `ADxxx` 100 + xxx).
fn tree_target(with_ad: bool) -> Target {
    let mut t = Target::default();
    t.servers.insert(sn("AC"), our_server("hub1.net"));
    t.users.insert(cn("ACAAA"), muser("Alice", 1000));
    t.sessions.insert(SessionId(1), cn("ACAAA"));
    if with_ad {
        t.servers.insert(sn("AD"), our_server("hub2.net"));
        let mut bob = muser("Bob", 1001);
        bob.channels.insert("#c".into());
        t.users.insert(cn("ADAAA"), bob);
        t.sessions.insert(SessionId(100), cn("ADAAA"));
        t.channels
            .insert("#c".into(), chan("#c", 500, &[(cn("ADAAA"), op())]));
    }
    t
}

#[test]
fn the_burst_introduces_our_servers_then_their_users() {
    let mut m = mirror();
    let lines = wires(&burst(&mut m, &tree_target(true), NOW));
    assert_eq!(
        lines,
        vec![
            format!("AB S hub1.net 2 0 {NOW} P10 AC]]] +6 :the mesh"),
            format!("AB S hub2.net 2 0 {NOW} P10 AD]]] +6 :the mesh"),
            "AC N Alice 1 1000 ~u h.example DAAAIF ACAAA :real".to_string(),
            "AD N Bob 1 1001 ~u h.example DAAAIF ADAAA :real".to_string(),
            "AB B #c 500 ADAAA:o".to_string(),
            "AB EB".to_string(),
        ]
    );
    assert!(m.is_ours(cn("ADAAA")) && m.ours.contains_key(&sn("AD")));
}

/// A member that joins the mesh while the link is up is introduced as ircu2 relays a server linking behind it
/// (`ms_server`, then `ms_end_of_burst` and `ms_end_of_burst_ack` passing the new server's `EB` and `EA` on): `S` as
/// bursting, its users and channels, its `EB`, then its `EA`. The peer, which set the server's `FLAG_BURST` at the
/// `S`, clears it at the `EB` and the `FLAG_BURST_ACK` that sets at the `EA`; nothing is left awaiting an ack.
#[test]
fn a_new_member_is_a_netjoin_ended_by_its_eb_and_ea() {
    let mut m = mirror();
    let one = tree_target(false);
    burst(&mut m, &one, NOW);
    let both = tree_target(true);
    let later = NOW + 5;
    let lines = wires(&diff(
        &mut m,
        &both,
        &Hints::default(),
        &NumnickTable::of_target(&one),
        &Foreigners,
        later,
    ));
    assert_eq!(
        lines,
        vec![
            format!("AB S hub2.net 2 0 {later} J10 AD]]] +6 :the mesh"),
            "AD N Bob 1 1001 ~u h.example DAAAIF ADAAA :real".to_string(),
            "AD B #c 500 ADAAA:o".to_string(),
            "AD EB".to_string(),
            "AD EA".to_string(),
        ]
    );
    assert!(!m.ours[&sn("AD")].bursting);
}

/// A member that (re)joins brings its users' memberships as its own burst, as an ircu2 hub relays the `BURST` of a
/// server linking behind it (`ms_burst` relays from the linking server, `m_burst.c`; packed as `send_channel_modes`,
/// `channel.c`): `<member> B #c <ts> <members>` before its `EB`, ops and voices in the member list, with the
/// channel's modes and bans only where the peer takes them from the burst (no channel there, or an older TS). A user
/// joining later still goes as `J` and a server `M`.
#[test]
fn a_joining_member_bursts_its_memberships_before_its_eb() {
    let mut m = mirror();
    let one = tree_target(false);
    burst(&mut m, &one, NOW);
    run(&mut m, "AF N Fred 1 900 ~f f.example DAAAIF AFAAA :fred");
    run(&mut m, "AFAAA C #c 500");
    run(&mut m, "AF M #c +nt 500");
    let mut both = tree_target(true);
    let mut carol = muser("Carol", 1002);
    carol.channels.insert("#c".into());
    both.users.insert(cn("ADAAB"), carol);
    both.sessions.insert(SessionId(101), cn("ADAAB"));
    both.sessions.insert(SessionId(1000), cn("AFAAA"));
    let mut c = chan(
        "#c",
        500,
        &[
            (cn("ADAAA"), op()),
            (
                cn("ADAAB"),
                MMember {
                    op: None,
                    voice: true,
                },
            ),
            (cn("AFAAA"), op()),
        ],
    );
    c.modes.flags = BTreeSet::from(['n', 't']);
    both.channels.insert("#c".into(), c);
    let mut new = chan("#new", 700, &[(cn("ADAAA"), op())]);
    new.modes.flags = BTreeSet::from(['s']);
    new.bans = vec!["*!*@bad.example".into()];
    both.channels.insert("#new".into(), new);
    both.users
        .get_mut(&cn("ADAAA"))
        .expect("bob")
        .channels
        .insert("#new".into());
    let later = NOW + 5;
    let lines = wires(&diff(
        &mut m,
        &both,
        &Hints::default(),
        &NumnickTable::of_target(&one),
        &Foreigners,
        later,
    ));
    assert_eq!(
        lines,
        vec![
            format!("AB S hub2.net 2 0 {later} J10 AD]]] +6 :the mesh"),
            "AD N Bob 1 1001 ~u h.example DAAAIF ADAAA :real".to_string(),
            "AD N Carol 1 1002 ~u h.example DAAAIF ADAAB :real".to_string(),
            "AD B #c 500 ADAAB:v,ADAAA:o".to_string(),
            "AD B #new 700 +s ADAAA:o :%*!*@bad.example".to_string(),
            "AD EB".to_string(),
            "AD EA".to_string(),
        ]
    );
    assert_eq!(m.channels["#c"].members[&cn("ADAAA")], op());
    assert!(m.channels["#c"].members[&cn("ADAAB")].voice);
    assert_eq!(m.channels["#c"].members[&cn("AFAAA")], op());
    assert_eq!(
        run_diff(&mut m, &both, &Hints::default()),
        Vec::<String>::new()
    );
    // A later arrival of a user of the member, now past its EB: JOIN and a server MODE.
    let mut later_t = both.clone();
    later_t
        .channels
        .get_mut("#new")
        .expect("#new")
        .members
        .insert(cn("ADAAB"), op());
    later_t
        .users
        .get_mut(&cn("ADAAB"))
        .expect("carol")
        .channels
        .insert("#new".into());
    assert_eq!(
        run_diff(&mut m, &later_t, &Hints::default()),
        vec![
            "ADAAB J #new 700".to_string(),
            "AB M #new +o ADAAB 700".to_string()
        ]
    );
}

/// A service's burst join after its server's `EB` (a [`Hints::burst_joins`] hint naming the service's P10 server)
/// goes as GNUWorld's `xServer::JoinChannel` sends it past its burst (`server.cc` 1478-1497): the pseudo-user's `J`
/// with the channel's TS, then `<its server> M #c +o <pseudo> <ts>`; an older TS as a `BURST` from that server, which
/// ircu2 takes outside a net burst (`m_burst.c` 203-206) and applies with its TS rules, wiping the peer's side.
#[test]
fn a_burst_join_after_the_burst_is_a_join_and_a_server_mode() {
    let mut m = mirror();
    let both = tree_target(true);
    burst(&mut m, &both, NOW);
    run(&mut m, "AF N Fred 1 900 ~f f.example DAAAIF AFAAA :fred");
    run(&mut m, "AFAAA J #c 500");
    run(&mut m, "AF M #c +o AFAAA 500");
    let mut t = both.clone();
    t.sessions.insert(SessionId(1000), cn("AFAAA"));
    t.channels
        .get_mut("#c")
        .expect("#c")
        .members
        .insert(cn("AFAAA"), op());
    t.channels
        .get_mut("#c")
        .expect("#c")
        .members
        .insert(cn("ACAAA"), op());
    t.users
        .get_mut(&cn("ACAAA"))
        .expect("alice")
        .channels
        .insert("#c".into());
    let hints = Hints {
        burst_joins: BTreeMap::from([("#c".to_string(), sn("AC"))]),
        ..Hints::default()
    };
    let nn = numnicks(&t);
    assert_eq!(
        wires(&diff(&mut m, &t, &hints, &nn, &Foreigners, NOW)),
        vec![
            "ACAAA J #c 500".to_string(),
            "AC M #c +o ACAAA 500".to_string()
        ]
    );
    // An older TS: the mesh wiped its side and took it; a BURST from the service's server makes the peer do the same.
    let mut older = t.clone();
    let c = older.channels.get_mut("#c").expect("#c");
    c.ts = 400;
    c.modes.flags = BTreeSet::from(['s']);
    for (n, member) in c.members.iter_mut() {
        if *n != cn("ACAAA") {
            *member = MMember::default();
        }
    }
    assert_eq!(
        wires(&diff(&mut m, &older, &hints, &nn, &Foreigners, NOW)),
        vec![
            "AC B #c 400 +s ADAAA,ACAAA:o".to_string(),
            // A member the peer had already joined keeps its op through an older BURST (`m_burst.c` 559-567).
            "AC M #c -o ADAAA 400".to_string(),
        ]
    );
    let pc = &m.channels["#c"];
    assert_eq!(pc.ts, 400);
    assert!(pc.members[&cn("ACAAA")].op.is_some());
    assert!(pc.members[&cn("AFAAA")].op.is_none() && pc.members[&cn("ADAAA")].op.is_none());
    assert_eq!(
        run_diff(&mut m, &older, &Hints::default()),
        Vec::<String>::new()
    );
}

/// An older burst join with net-ride modes: the mesh kicked its riders; the peer gets the `BURST`, then each rider's
/// own server's `K :Net Rider` (`m_burst.c` 316), as every ircu2 server kicks its own. The peer's users are its own
/// servers' to kick: nothing is sent for them.
#[test]
fn a_burst_joins_net_riders_are_kicked_by_their_servers() {
    let mut m = mirror();
    let both = tree_target(true);
    burst(&mut m, &both, NOW);
    run(&mut m, "AF N Fred 1 900 ~f f.example DAAAIF AFAAA :fred");
    run(&mut m, "AFAAA J #c 500");
    let mut t = both.clone();
    t.sessions.insert(SessionId(1000), cn("AFAAA"));
    let c = t.channels.get_mut("#c").expect("#c");
    c.members.insert(cn("AFAAA"), MMember::default());
    c.members.remove(&cn("ADAAA"));
    c.members.insert(cn("ACAAA"), op());
    c.ts = 400;
    c.modes.flags = BTreeSet::from(['i']);
    t.users
        .get_mut(&cn("ACAAA"))
        .expect("alice")
        .channels
        .insert("#c".into());
    t.users
        .get_mut(&cn("ADAAA"))
        .expect("ADAAA")
        .channels
        .remove("#c");
    let hints = Hints {
        burst_joins: BTreeMap::from([("#c".to_string(), sn("AC"))]),
        net_rides: BTreeSet::from(["#c".to_string()]),
        ..Hints::default()
    };
    let nn = numnicks(&t);
    assert_eq!(
        wires(&diff(&mut m, &t, &hints, &nn, &Foreigners, NOW)),
        vec![
            "AC B #c 400 +i ACAAA:o".to_string(),
            "AD K #c ADAAA :Net Rider".to_string(),
        ]
    );
    let pc = &m.channels["#c"];
    assert!(!pc.members.contains_key(&cn("ADAAA")) && pc.zombies.is_empty());
    assert!(pc.members.contains_key(&cn("AFAAA")));
}

/// A member split off for good goes with one SQUIT (no QUIT per user); when it comes back it is introduced as a
/// netjoin: `S` as bursting, its users and channels, its `EB` and its `EA`.
#[test]
fn a_split_member_is_one_squit_and_comes_back_as_a_netjoin() {
    let mut m = mirror();
    let both = tree_target(true);
    burst(&mut m, &both, NOW);
    let one = tree_target(false);
    let lines = wires(&diff(
        &mut m,
        &one,
        &Hints::default(),
        &NumnickTable::of_target(&both),
        &Foreigners,
        NOW,
    ));
    assert_eq!(lines, vec![format!("AB SQ hub2.net {NOW} :{SPLIT_REASON}")]);
    assert!(!m.users.contains_key(&cn("ADAAA")) && !m.channels.contains_key("#c"));
    let later = NOW + 60;
    let lines = wires(&diff(
        &mut m,
        &both,
        &Hints::default(),
        &NumnickTable::of_target(&one),
        &Foreigners,
        later,
    ));
    assert_eq!(
        lines,
        vec![
            format!("AB S hub2.net 2 0 {later} J10 AD]]] +6 :the mesh"),
            "AD N Bob 1 1001 ~u h.example DAAAIF ADAAA :real".to_string(),
            "AD B #c 500 ADAAA:o".to_string(),
            "AD EB".to_string(),
            "AD EA".to_string(),
        ]
    );
    assert_eq!(
        run_diff(&mut m, &both, &Hints::default()),
        Vec::<String>::new()
    );
}

/// A numnick the mesh gave another session since the last diff: the old user leaves, the new one is introduced.
#[test]
fn a_numnick_given_to_another_session_is_a_quit_and_an_introduction() {
    let mut m = mirror();
    let t = tree_target(false);
    burst(&mut m, &t, NOW);
    let mut t2 = Target {
        servers: t.servers.clone(),
        ..Target::default()
    };
    t2.users.insert(cn("ACAAA"), muser("Carol", 1005));
    t2.sessions.insert(SessionId(7), cn("ACAAA"));
    let lines = wires(&diff(
        &mut m,
        &t2,
        &Hints::default(),
        &NumnickTable::of_target(&t),
        &Foreigners,
        NOW,
    ));
    assert_eq!(
        lines,
        vec![
            "ACAAA Q :Signed off".to_string(),
            "AC N Carol 1 1005 ~u h.example DAAAIF ACAAA :real".to_string(),
        ]
    );
}

/// The peer squits one of our servers (an operator's `SQUIT`): the mirror drops it with its users, and the next
/// diff brings it back, as the mesh never split.
#[test]
fn a_squit_of_our_server_by_the_peer_is_undone() {
    let mut m = mirror();
    let t = tree_target(true);
    burst(&mut m, &t, NOW);
    run(&mut m, &format!("AF SQ hub2.net {NOW} :oper said so"));
    assert!(!m.ours.contains_key(&sn("AD")) && !m.users.contains_key(&cn("ADAAA")));
    let lines = run_diff(&mut m, &t, &Hints::default());
    assert_eq!(
        lines[0],
        format!("AB S hub2.net 2 0 {NOW} J10 AD]]] +6 :the mesh")
    );
    assert_eq!(
        lines[lines.len() - 2..],
        ["AD EB".to_string(), "AD EA".to_string()]
    );
    // A peer server taking one of our numerics or names is refused.
    run(&mut m, "AF S x.example.net 2 0 1 P10 ADAAA + :x");
    run(&mut m, "AF S hub1.net 2 0 1 P10 AXAAA + :x");
    assert!(!m.servers.contains_key(&sn("AD")) && !m.servers.contains_key(&sn("AX")));
}

// ---- NETWORK_FEATURES: the gated extensions (ircu2 doc/readme.features) ----

const FEATURES_ON: NetworkFeatures = NetworkFeatures {
    network_features: true,
    network_time: true,
};

/// A TLS user logged in as `acct` (id 7).
fn tls_user() -> MUser {
    let mut u = muser("Alice", 1000);
    u.umodes = Umodes::from_letters("irz");
    u.account = Some(AccountArg {
        name: "acct".into(),
        id: Some(7),
        flags: None,
    });
    u
}

/// Off (the default): `+z` goes without the fingerprint argument, as releases before NETWORK_FEATURES parse it; on:
/// `_` follows, as ircu2 `main` sends for a user without a certificate.
#[test]
fn nick_z_fingerprint_only_with_network_features() {
    let t = target(&[("ABAAA", tls_user())], &[], &[]);
    let off = wires(&burst(&mut mirror(), &t, NOW));
    assert_eq!(
        off[0],
        "AB N Alice 1 1000 ~u h.example +irz acct:7 DAAAIF ABAAA :real"
    );
    let on = wires(&burst_with(&mut mirror(), &t, NOW, FEATURES_ON));
    assert_eq!(
        on[0],
        "AB N Alice 1 1000 ~u h.example +irz acct:7 _ DAAAIF ABAAA :real"
    );
    // The same through the steady-state diff (a user introduced after the burst).
    let nn = numnicks(&t);
    let empty = target(&[], &[], &[]);
    let mut m = mirror();
    burst(&mut m, &empty, NOW);
    let lines = wires(&diff(&mut m, &t, &Hints::default(), &nn, &Foreigners, NOW));
    assert!(lines.contains(&off[0]), "{lines:?}");
    let mut m = mirror();
    burst(&mut m, &empty, NOW);
    let lines = wires(&diff_with(
        &mut m,
        &t,
        &Hints::default(),
        &nn,
        &Foreigners,
        NOW,
        FEATURES_ON,
    ));
    assert!(lines.contains(&on[0]), "{lines:?}");
}

/// The mesh's fingerprint of a user (rules 2) follows `+z` with NETWORK_FEATURES, as ircu2 `main` sends
/// `cli_tls_fingerprint` (s_user.c:1377-1390); without them `+z` still goes alone. A fingerprint that changes after
/// the introduction sends nothing: P10 has no line to update one.
#[test]
fn nick_z_carries_the_mesh_fingerprint_with_network_features() {
    let fp = "0f".repeat(32);
    let mut t = target(&[("ABAAA", tls_user())], &[], &[]);
    t.fingerprints.insert(cn("ABAAA"), fp.clone());
    let on = wires(&burst_with(&mut mirror(), &t, NOW, FEATURES_ON));
    assert_eq!(
        on[0],
        format!("AB N Alice 1 1000 ~u h.example +irz acct:7 {fp} DAAAIF ABAAA :real")
    );
    let off = wires(&burst(&mut mirror(), &t, NOW));
    assert_eq!(
        off[0],
        "AB N Alice 1 1000 ~u h.example +irz acct:7 DAAAIF ABAAA :real"
    );
    let mut m = mirror();
    burst_with(&mut m, &t, NOW, FEATURES_ON);
    let mut changed = t.clone();
    changed.fingerprints.insert(cn("ABAAA"), "1e".repeat(32));
    let nn = numnicks(&changed);
    let lines = wires(&diff_with(
        &mut m,
        &changed,
        &Hints::default(),
        &nn,
        &Foreigners,
        NOW,
        FEATURES_ON,
    ));
    assert!(lines.is_empty(), "{lines:?}");
}

/// Off, the burst is what a production P10 server parses: no `@` tag prefix, no `TM`, no fingerprint, and every
/// `N` has exactly its umode arguments (`+r` an account, nothing for `+z`).
#[test]
fn the_burst_without_network_features_is_production_p10() {
    let mut c = chan("#c", 500, &[(cn("ABAAA"), op()), (cn("ABAAB"), op())]);
    c.modes.flags = BTreeSet::from(['n', 't']);
    let mut bob = muser("Bob", 1001);
    bob.umodes = Umodes::from_letters("z");
    let t = target(&[("ABAAA", tls_user()), ("ABAAB", bob)], &[c], &[]);
    let lines = wires(&burst(&mut mirror(), &t, NOW));
    assert_eq!(
        lines,
        [
            "AB N Alice 1 1000 ~u h.example +irz acct:7 DAAAIF ABAAA :real",
            "AB N Bob 1 1001 ~u h.example +z DAAAIF ABAAB :real",
            "AB B #c 500 +tn ABAAA:o,ABAAB",
            "AB EB",
        ]
    );
    for l in &lines {
        assert!(!l.starts_with('@'), "{l}");
        assert_ne!(l.split(' ').nth(1), Some("TM"), "{l}");
        let m = parse_server(l.as_bytes()).expect("parses");
        if let Body::Nick(n) = m.body {
            assert_eq!(n.fingerprint, None, "{l}");
        }
    }
}

/// A second `ACCOUNT` for a user the peer knows logged in (new flags, or an id it lacks) goes only with
/// NETWORK_FEATURES; the first always goes; a rename or a different id never (ircu2 refuses both).
#[test]
fn account_updates_only_with_network_features() {
    let mut before = tls_user();
    before.account = Some(AccountArg {
        name: "acct".into(),
        id: None,
        flags: None,
    });
    let first = target(&[("ABAAA", before.clone())], &[], &[]);
    let mut after = before.clone();
    after.account = Some(AccountArg {
        name: "acct".into(),
        id: Some(7),
        flags: Some(3),
    });
    let updated = target(&[("ABAAA", after)], &[], &[]);
    let nn = numnicks(&updated);
    let accounts = |lines: &[String]| -> Vec<String> {
        lines
            .iter()
            .filter(|l| l.split(' ').nth(1) == Some("AC"))
            .cloned()
            .collect()
    };
    let on = |m: &mut Mirror, t: &Target| {
        wires(&diff_with(
            m,
            t,
            &Hints::default(),
            &nn,
            &Foreigners,
            NOW,
            FEATURES_ON,
        ))
    };
    // Off: nothing for the update.
    let mut m = mirror();
    burst(&mut m, &first, NOW);
    let off = wires(&diff(
        &mut m,
        &updated,
        &Hints::default(),
        &nn,
        &Foreigners,
        NOW,
    ));
    assert_eq!(accounts(&off), Vec::<String>::new());
    // On: the update, once.
    let mut m = mirror();
    burst_with(&mut m, &first, NOW, FEATURES_ON);
    assert_eq!(accounts(&on(&mut m, &updated)), ["AB AC ABAAA acct 7 3"]);
    assert_eq!(accounts(&on(&mut m, &updated)), Vec::<String>::new());
    // A rename and a different id are never sent.
    for account in [
        AccountArg {
            name: "other".into(),
            id: Some(7),
            flags: Some(3),
        },
        AccountArg {
            name: "acct".into(),
            id: Some(8),
            flags: Some(4),
        },
    ] {
        let mut u = before.clone();
        u.account = Some(account);
        let t = target(&[("ABAAA", u)], &[], &[]);
        let mut m2 = m.clone();
        assert_eq!(accounts(&on(&mut m2, &t)), Vec::<String>::new());
    }
    // A first ACCOUNT goes without the features.
    let mut m = mirror();
    let mut plain = muser("Alice", 1000);
    plain.umodes = Umodes::from_letters("iz");
    burst(&mut m, &target(&[("ABAAA", plain)], &[], &[]), NOW);
    let login = wires(&diff(
        &mut m,
        &first,
        &Hints::default(),
        &nn,
        &Foreigners,
        NOW,
    ));
    assert_eq!(accounts(&login), ["AB AC ABAAA acct"]);
}

/// Inbound, the extensions are accepted whatever the settings: an IRCv3 tag prefix, a `+z` fingerprint and `TM`.
#[test]
fn inbound_extensions_always_parse() {
    let tagged =
        parse_server(b"@time=2026-01-01T00:00:00.000Z AFAAA P #c :hi").expect("tagged line");
    assert!(matches!(tagged.body, Body::Privmsg { .. }), "{tagged:?}");
    let mut m = mirror();
    run(
        &mut m,
        "AF N Carol 1 1000 ~c h.example +z 0123abcd DAAAIF AFAAA :real",
    );
    let carol = m.users.get(&cn("AFAAA")).expect("Carol");
    assert!(carol.umodes.has('z'));
    let fp = parse_server(b"AF N Dave 1 1000 ~d h.example +z 0123abcd DAAAIF AFAAB :real")
        .expect("fingerprint");
    match fp.body {
        Body::Nick(n) => assert_eq!(n.fingerprint.as_deref(), Some("0123abcd")),
        other => panic!("{other:?}"),
    }
    assert!(parse_server(b"@+typing=active AFAAA TM #c").is_ok());
}
