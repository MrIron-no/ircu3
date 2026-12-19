use super::*;
use crate::parse::{parse_server, parse_unregistered};

const NOW: u64 = 1_800_000_000;

fn sn(s: &str) -> ServerNumeric {
    ServerNumeric::parse(s).expect("server")
}

fn cn(s: &str) -> ClientNumeric {
    ClientNumeric::parse(s).expect("client")
}

/// A mirror where we are `AB` (mesh.example.net) and the peer `AF` (hub) with `AZ` (services) behind it.
fn mirror() -> Mirror {
    let mut m = Mirror::new(sn("AB"), "mesh.example.net");
    let fx = m.apply(
        &parse_unregistered(
            b"SERVER hub.example.net 1 947901540 947958150 J10 AF]]] +h6 :Example hub",
        )
        .expect("server"),
        NOW,
    );
    assert!(fx.is_empty());
    run(
        &mut m,
        "AF S services.example.net 2 0 947957585 P10 AZ]]] +s :Services",
    );
    m
}

fn run(m: &mut Mirror, line: &str) -> Vec<Effect> {
    m.apply(
        &parse_server(line.as_bytes()).unwrap_or_else(|e| panic!("{line}: {e:?}")),
        NOW,
    )
}

fn user(m: &mut Mirror, num: &str, nick: &str, ts: u64, ident: &str, ip: &str) -> Vec<Effect> {
    run(
        m,
        &format!(
            "{} N {nick} 1 {ts} {ident} host.example {ip} {num} :real",
            &num[..2]
        ),
    )
}

fn removed(fx: &[Effect]) -> Vec<ClientNumeric> {
    fx.iter()
        .filter_map(|e| match e {
            Effect::Removed { numeric, .. } => Some(*numeric),
            _ => None,
        })
        .collect()
}

// ---- servers: P11.md §4.4, §4.7, §6.1 ----

#[test]
fn servers_and_squit_remove_the_subtree_and_its_users() {
    let mut m = mirror();
    assert_eq!(m.peer, Some(sn("AF")));
    assert_eq!(m.servers[&sn("AZ")].uplink, Some(sn("AF")));
    run(
        &mut m,
        "AZ S jupe.example.net 3 0 947957600 P10 AY]]] + :behind X",
    );
    user(&mut m, "AYAAA", "Fake", 100, "u", "B]AAAB");
    user(&mut m, "AZAAA", "X", 100, "cservice", "AAAAAA");
    user(&mut m, "AFAAA", "Client1", 100, "u", "B]AAAC");
    run(&mut m, "AZAAA J #c 1000");
    // A stale link timestamp is a duplicate and ignored (P11.md §6.1).
    let fx = run(&mut m, "AF SQ services.example.net 1 :stale");
    assert_eq!(
        fx,
        vec![Effect::Ignored("squit with a stale link timestamp")]
    );
    let fx = run(
        &mut m,
        "AF SQ services.example.net 947957585 :Services restarting",
    );
    let mut gone = removed(&fx);
    gone.sort();
    assert_eq!(gone, vec![cn("AYAAA"), cn("AZAAA")]);
    assert!(
        fx.contains(&Effect::ServerGone(sn("AZ"))) && fx.contains(&Effect::ServerGone(sn("AY")))
    );
    assert!(m.users.contains_key(&cn("AFAAA")));
    assert!(
        m.channel("#c").is_none(),
        "the channel emptied with its last member"
    );
    assert_eq!(m.find_nick("x"), None);
}

#[test]
fn squit_of_our_own_server_closes_the_link() {
    // A SQUIT naming us reverses: the link closes (P11.md §6.1).
    let mut m = mirror();
    assert_eq!(
        run(&mut m, "AF SQ mesh.example.net 0 :bye"),
        vec![Effect::LinkSquit]
    );
}

#[test]
fn server_collisions_are_refused() {
    // check_loop_and_lh (ircd/m_server.c:123-433): our name or numeric, a numeric used by another name.
    let mut m = mirror();
    let fx = run(
        &mut m,
        "AF S mesh.example.net 2 0 947957600 P10 AX]]] + :dup",
    );
    assert_eq!(fx, vec![Effect::Ignored("server collides with us")]);
    let fx = run(
        &mut m,
        "AF S other.example.net 2 0 947957600 P10 AB]]] + :dup",
    );
    assert_eq!(fx, vec![Effect::Ignored("server collides with us")]);
    let fx = run(
        &mut m,
        "AF S other.example.net 2 0 947957600 P10 AZ]]] + :dup",
    );
    assert_eq!(fx, vec![Effect::Ignored("numeric collision")]);
}

// ---- nick collisions: ircu2 ircd/m_nick.c:408-495, P11.md §14.1 ----

#[test]
fn collision_rule_table() {
    // ircu2 m_nick.c:446-497. Existing ABAAA "Foo" (ts 100, user "me", 127.0.0.1); incoming AFAAA "foo".
    // (incoming ts, user, IP) -> (incoming dies, existing dies).
    let mapped = crate::base64::encode_ip("::ffff:127.0.0.1".parse().expect("ip"));
    let cases = [
        (200, "you", "B]AAAB", (true, false)), // different: younger incoming dies
        (50, "you", "B]AAAB", (false, true)),  // different: younger existing dies
        (200, "ME", "B]AAAB", (false, true)),  // same (ircd_strcmp): older existing dies
        (50, "me", "B]AAAB", (true, false)),   // same: older incoming dies
        (100, "you", "B]AAAB", (true, true)),  // equal: both
        (100, "me", "B]AAAB", (true, true)),   // equal: both
        (200, "me", "B]AAAC", (true, false)),  // another IP differs
        (200, "me", mapped.as_str(), (false, true)), // ::ffff:127.0.0.1 is 127.0.0.1 (core's rule)
    ];
    for (ts, ident, ip, (new_dies, old_dies)) in cases {
        let mut m = mirror();
        user(&mut m, "ABAAA", "Foo", 100, "me", "B]AAAB");
        let fx = user(&mut m, "AFAAA", "foo", ts, ident, ip);
        let r = removed(&fx);
        assert_eq!(
            (r.contains(&cn("AFAAA")), r.contains(&cn("ABAAA"))),
            (new_dies, old_dies),
            "{ts} {ident} {ip}"
        );
    }
    // Unknown IPs (AAAAAA) are one address: the same user, so the older existing one dies.
    let mut m = mirror();
    user(&mut m, "ABAAA", "Foo", 100, "me", "AAAAAA");
    let fx = user(&mut m, "AFAAA", "foo", 200, "me", "AAAAAA");
    assert_eq!(removed(&fx), vec![cn("ABAAA")]);
}

#[test]
fn nick_introduction_collisions() {
    let mut m = mirror();
    user(&mut m, "ABAAA", "Foo", 100, "me", "B]AAAB");
    // Different user@IP, the incoming one is younger: it is not created (KILL back to its link).
    let fx = user(&mut m, "AFAAA", "foo", 200, "you", "B]AAAC");
    assert_eq!(removed(&fx), vec![cn("AFAAA")]);
    assert_eq!(m.find_nick("FOO"), Some(cn("ABAAA")));
    // Same user@IP (ident compared casefolded), the incoming one is newer: the old one dies.
    let fx = user(&mut m, "AFAAB", "Foo", 300, "ME", "B]AAAB");
    assert_eq!(removed(&fx), vec![cn("ABAAA")]);
    assert_eq!(m.find_nick("foo"), Some(cn("AFAAB")));
    // Equal timestamps: both die.
    let fx = user(&mut m, "ABAAB", "Foo", 300, "x", "B]AAAD");
    let mut r = removed(&fx);
    r.sort();
    assert_eq!(r, vec![cn("ABAAB"), cn("AFAAB")]);
    assert_eq!(m.find_nick("foo"), None);
}

#[test]
fn nick_change_collisions() {
    let mut m = mirror();
    user(&mut m, "ABAAA", "Foo", 100, "me", "B]AAAB");
    user(&mut m, "AFAAA", "Bar", 50, "you", "B]AAAC");
    // AFAAA changes to Foo at 150: different user@IP, the changer is younger and dies (m_nick.c:448-470).
    let fx = run(&mut m, "AFAAA N Foo 150");
    assert_eq!(removed(&fx), vec![cn("AFAAA")]);
    assert!(m.users.contains_key(&cn("ABAAA")));
    // A plain change and a case change.
    run(&mut m, "ABAAA N Baz 160");
    assert_eq!(m.find_nick("baz"), Some(cn("ABAAA")));
    assert_eq!(m.find_nick("foo"), None);
    run(&mut m, "ABAAA N BAZ 170");
    assert_eq!(m.users[&cn("ABAAA")].nick, "BAZ");
    assert_eq!(m.users[&cn("ABAAA")].ts, 170);
}

#[test]
fn numeric_reuse_exits_the_ghost() {
    // SetRemoteNumNick (ircd/numnicks.c:340-350).
    let mut m = mirror();
    user(&mut m, "AFAAA", "One", 100, "u", "B]AAAB");
    let fx = user(&mut m, "AFAAA", "Two", 100, "u", "B]AAAB");
    assert_eq!(
        fx,
        vec![Effect::Removed {
            numeric: cn("AFAAA"),
            reason: "Numeric nick collision (Ghost)".into()
        }]
    );
    assert_eq!(m.find_nick("one"), None);
    assert_eq!(m.users[&cn("AFAAA")].nick, "Two");
}

// ---- BURST: ircu2 ircd/m_burst.c:208-560, P11.md §8.1, §14.2 ----

fn chan_with_ops(m: &mut Mirror) {
    user(m, "ABAAA", "a", 100, "a", "B]AAAB");
    user(m, "ABAAB", "b", 100, "b", "B]AAAB");
    user(m, "AFAAA", "c", 100, "c", "B]AAAB");
    user(m, "AFAAB", "d", 100, "d", "B]AAAB");
    run(
        m,
        "AB B #c 2000 +ntl 10 ABAAB,ABAAA:o :%*!*@a.example *!*@b.example",
    );
    run(m, "AB T #c 2000 2001 a :our topic");
}

#[test]
fn burst_with_older_timestamp_wipes_and_adopts() {
    let mut m = mirror();
    chan_with_ops(&mut m);
    run(&mut m, "AF B #c 1000 +i AFAAA:o,AFAAB :%*!*@*.example");
    let c = m.channel("#c").expect("channel");
    assert_eq!(c.ts, 1000);
    assert_eq!(c.modes.flags, BTreeSet::from(['i']));
    assert_eq!(c.modes.limit, None);
    // Our ops are wiped; theirs are kept (m_burst.c:525-536).
    assert_eq!(c.members[&cn("ABAAA")], MMember::default());
    assert_eq!(c.members[&cn("AFAAA")].op, Some(999));
    // Old bans are wiped; the topic is cleared (m_burst.c:350-357).
    assert_eq!(c.bans, vec!["*!*@*.example".to_string()]);
    assert_eq!(c.topic, None);
}

#[test]
fn burst_with_equal_timestamp_merges() {
    let mut m = mirror();
    chan_with_ops(&mut m);
    run(
        &mut m,
        "AF B #c 2000 +ml 5 AFAAA:o :%*!*@*.example *!*@c.example",
    );
    let c = m.channel("#c").expect("channel");
    assert_eq!(c.ts, 2000);
    assert_eq!(c.modes.flags, BTreeSet::from(['m', 'n', 't']));
    // A lower limit wins (channel.c:2452-2456).
    assert_eq!(c.modes.limit, Some(5));
    assert_eq!(c.members[&cn("ABAAA")].op, Some(999));
    assert_eq!(c.members[&cn("AFAAA")].op, Some(999));
    // `*!*@*.example` covers both old bans, which are removed (BAN_OVERLAPPED, m_burst.c:395-397).
    assert_eq!(
        c.bans,
        vec!["*!*@*.example".to_string(), "*!*@c.example".to_string()]
    );
    assert!(c.topic.is_some());
    // An equal-timestamp key that sorts later loses (channel.c:2565-2570).
    run(&mut m, "AF B #c 2000 +k zzz");
    run(&mut m, "AF B #c 2000 +k aaa");
    assert_eq!(
        m.channel("#c").and_then(|c| c.modes.key.clone()),
        Some("aaa".into())
    );
}

/// IRCu's `MAXBANS` limits no server: 150 bursted bans are all kept. The bans a channel keeps are capped as core caps
/// them (`rules::LIST_CEILING`, docs/ircu-differences.md), over any number of BURST lines and `MODE +b`; a removal
/// makes room again.
#[test]
fn burst_and_mode_bans_are_capped_at_the_ceiling() {
    let cap = ircu3_core::rules::LIST_CEILING;
    let mut m = mirror();
    chan_with_ops(&mut m);
    let before = m.channel("#c").expect("channel").bans.len();
    // 30 bans of at most 11 bytes a line, within the 512 bytes of a P10 line.
    for line in 0..5 {
        let bans: Vec<String> = (0..30).map(|i| format!("*!*@{line}-{i}.x")).collect();
        run(&mut m, &format!("AF B #c 2000 AFAAA :%{}", bans.join(" ")));
    }
    assert_eq!(m.channel("#c").expect("channel").bans.len(), before + 150);
    for line in 5..40 {
        let bans: Vec<String> = (0..30).map(|i| format!("*!*@{line}-{i}.x")).collect();
        run(&mut m, &format!("AF B #c 2000 AFAAA :%{}", bans.join(" ")));
        assert!(m.channel("#c").expect("channel").bans.len() <= cap);
    }
    assert_eq!(m.channel("#c").expect("channel").bans.len(), cap);
    run(&mut m, "AF M #c +b *!*@more.example 2000");
    assert_eq!(m.channel("#c").expect("channel").bans.len(), cap);
    assert!(
        !m.channel("#c")
            .expect("channel")
            .bans
            .iter()
            .any(|b| b == "*!*@more.example")
    );
    run(&mut m, "AF M #c -b+b *!*@0-0.X *!*@more.example 2000");
    let c = m.channel("#c").expect("channel");
    assert_eq!(c.bans.len(), cap);
    assert!(c.bans.iter().any(|b| b == "*!*@more.example"));
    assert!(!c.bans.iter().any(|b| b == "*!*@0-0.x"));
}

#[test]
fn burst_ban_covered_by_existing_is_dropped() {
    let mut m = mirror();
    chan_with_ops(&mut m);
    run(&mut m, "AB M #c +b *!*@*.example 2000");
    run(&mut m, "AF B #c 2000 AFAAA :%*!*@x.example");
    let c = m.channel("#c").expect("channel");
    assert!(!c.bans.iter().any(|b| b == "*!*@x.example"));
}

#[test]
fn burst_with_newer_timestamp_adds_members_only() {
    let mut m = mirror();
    chan_with_ops(&mut m);
    run(&mut m, "AF B #c 3000 +ims AFAAA:o :%*!*@z.example");
    let c = m.channel("#c").expect("channel");
    assert_eq!(c.ts, 2000);
    assert_eq!(c.modes.flags, BTreeSet::from(['n', 't']));
    assert_eq!(c.members[&cn("AFAAA")], MMember::default());
    assert!(!c.bans.iter().any(|b| b == "*!*@z.example"));
}

#[test]
fn zannel_window() {
    let mut m = mirror();
    chan_with_ops(&mut m);
    // A zannel burst up to 4 seconds older than a channel with users keeps our timestamp (m_burst.c:255-261).
    run(&mut m, "AF B #c 1997");
    assert_eq!(m.channel("#c").map(|c| c.ts), Some(2000));
    assert_eq!(
        m.channel("#c").and_then(|c| c.members[&cn("ABAAA")].op),
        Some(999)
    );
    // Five seconds is outside the window: wipe.
    run(&mut m, "AF B #c 1995");
    assert_eq!(m.channel("#c").map(|c| c.ts), Some(1995));
    assert_eq!(
        m.channel("#c").and_then(|c| c.members[&cn("ABAAA")].op),
        None
    );
}

#[test]
fn crossing_bursts_converge_in_either_order() {
    // Our B at 2000 and theirs at 1000 give the same mirror whichever is applied first.
    let lines = ["AB B #x 2000 +n ABAAA:o", "AF B #x 1000 +t AFAAA:o"];
    let mut a = mirror();
    let mut b = mirror();
    for m in [&mut a, &mut b] {
        user(m, "ABAAA", "a", 100, "a", "B]AAAB");
        user(m, "AFAAA", "c", 100, "c", "B]AAAB");
    }
    run(&mut a, lines[0]);
    run(&mut a, lines[1]);
    run(&mut b, lines[1]);
    run(&mut b, lines[0]);
    assert_eq!(a.channel("#x"), b.channel("#x"));
    let c = a.channel("#x").expect("x");
    assert_eq!((c.ts, c.members[&cn("ABAAA")].op), (1000, None));
}

// ---- CREATE / JOIN: ircu2 ircd/m_create.c:150-260, ircd/m_join.c:318-440 ----

#[test]
fn create_and_join() {
    let mut m = mirror();
    user(&mut m, "ABAAA", "a", 100, "a", "B]AAAB");
    user(&mut m, "AFAAA", "c", 100, "c", "B]AAAB");
    run(&mut m, &format!("AFAAA C #new {}", NOW - 10));
    assert_eq!(
        m.channel("#new")
            .map(|c| (c.ts, c.members[&cn("AFAAA")].op)),
        Some((NOW - 10, Some(999)))
    );
    // A CREATE newer than a non-empty channel: the op is bounced, the user joins plain.
    let fx = run(&mut m, &format!("ABAAA C #new {}", NOW - 5));
    assert!(fx.contains(&Effect::Ignored("create op bounced")));
    assert_eq!(
        m.channel("#new").map(|c| c.members[&cn("ABAAA")].op),
        Some(None)
    );
    // A JOIN with an older timestamp wipes modes and ops (m_join.c:400-440).
    run(&mut m, "AFAAA M #new +s");
    run(&mut m, "ABAAA L #new");
    run(&mut m, &format!("ABAAA J #new {}", NOW - 100));
    let c = m.channel("#new").expect("new");
    assert_eq!(c.ts, NOW - 100);
    assert!(c.modes.flags.is_empty());
    assert_eq!(c.members[&cn("AFAAA")].op, None);
    // JOIN 0 parts everything.
    run(&mut m, "ABAAA J 0");
    assert!(m.users[&cn("ABAAA")].channels.is_empty());
    // A CREATE more than a day old is bounced (TS_LAG_TIME, m_create.c:172).
    let fx = run(
        &mut m,
        &format!("ABAAA C #new {}", NOW - strict::TS_LAG_TIME - 1),
    );
    assert!(fx.contains(&Effect::Ignored("create op bounced")));
}

// ---- MODE / KICK / TOPIC: P11.md §8.5-§8.7 ----

#[test]
fn modes_by_non_ops_are_bounced_and_servers_force() {
    let mut m = mirror();
    chan_with_ops(&mut m);
    let fx = run(&mut m, "ABAAB M #c +m 2000");
    assert_eq!(fx, vec![Effect::Ignored("mode by a non-op is bounced")]);
    run(&mut m, "ABAAA M #c +mo ABAAB 2000");
    let c = m.channel("#c").expect("c");
    assert!(c.modes.flags.contains(&'m'));
    assert_eq!(c.members[&cn("ABAAB")].op, Some(999));
    // A newer channel timestamp is bounced; an older one is adopted.
    let fx = run(&mut m, "AF M #c +i 2500");
    assert_eq!(
        fx,
        vec![Effect::Ignored(
            "mode with a newer channel timestamp is bounced"
        )]
    );
    run(&mut m, "AF M #c +i 1500");
    assert_eq!(m.channel("#c").map(|c| c.ts), Some(1500));
    // +s and +p exclude each other.
    run(&mut m, "AF M #c +p");
    run(&mut m, "AF M #c +s");
    assert!(
        m.channel("#c")
            .is_some_and(|c| c.modes.flags.contains(&'s') && !c.modes.flags.contains(&'p'))
    );
    run(&mut m, "AF M #c -l+k-b key *!*@a.example");
    let c = m.channel("#c").expect("c");
    assert_eq!((c.modes.limit, c.modes.key.as_deref()), (None, Some("key")));
    assert!(!c.bans.iter().any(|b| b == "*!*@a.example"));
    // CLEARMODE (ircd/m_clearmode.c).
    run(&mut m, "AZ CM #c ovk");
    let c = m.channel("#c").expect("c");
    assert!(c.members.values().all(|x| x.op.is_none() && !x.voice));
    assert_eq!(c.modes.key, None);
}

#[test]
fn kicks_by_non_ops_are_bounced() {
    let mut m = mirror();
    chan_with_ops(&mut m);
    run(&mut m, "AFAAA J #c 2000");
    // Theirs, from our non-op: the peer bounces it (`ms_kick`, `m_kick.c` 236-260).
    let fx = run(&mut m, "ABAAB K #c AFAAA :no");
    assert_eq!(fx, vec![Effect::Ignored("kick by a non-op is bounced")]);
    run(&mut m, "ABAAA K #c AFAAA :yes");
    assert!(
        !m.channel("#c")
            .is_some_and(|c| c.members.contains_key(&cn("AFAAA")))
    );
    assert!(!m.users[&cn("AFAAA")].channels.contains("#c"));
    run(&mut m, "AF K #c ABAAB :Net Rider");
    assert!(
        !m.channel("#c")
            .is_some_and(|c| c.members.contains_key(&cn("ABAAB")))
    );
}

/// `ms_kick` bounces only a victim from another direction than the kick's (`m_kick.c:236-237`): a non-op peer user
/// kicking another user behind the peer's link goes (the mirror ignored it while the mesh
/// applied it, and the diff kicked the victim a second time).
#[test]
fn a_non_ops_kick_of_a_user_behind_its_own_link_goes() {
    let mut m = mirror();
    chan_with_ops(&mut m);
    run(&mut m, "AFAAA J #c 2000");
    run(&mut m, "AFAAB J #c 2000");
    let fx = run(&mut m, "AFAAA K #c AFAAB :behind my link");
    assert!(fx.is_empty(), "{fx:?}");
    assert!(
        !m.channel("#c")
            .is_some_and(|c| c.members.contains_key(&cn("AFAAB")))
    );
}

/// A line of the peer's own is what the peer applied before it sent it: its server relays a user's `KICK` or `MODE`
/// only once it took it (`ms_kick` and `ms_mode` bounce one by a non-op instead of relaying it, `m_kick.c` 236-260,
/// `m_mode.c` 232-242), so the user was an operator there, whatever our lines on the way changed since. The peer's
/// state has the change, and a refusal by the mesh is bounced by the diff, as ircu2 bounces it (the kicked member
/// back with a `JOIN`, the mode reversed). Before, the mirror refused it as our own server would, the mesh refused
/// it too, and nothing went back: the peer kept the change.
#[test]
fn the_peers_kicks_and_modes_apply_as_the_peer_applied_them() {
    let mut m = mirror();
    chan_with_ops(&mut m);
    run(&mut m, "AFAAA J #c 2000");
    // A kick of ours by the peer's user, deopped by a line of ours it had not seen: our member is a zombie there.
    let fx = run(&mut m, "AFAAA K #c ABAAA :crossed");
    assert!(fx.is_empty(), "{fx:?}");
    let c = m.channel("#c").expect("c");
    assert!(!c.members.contains_key(&cn("ABAAA")));
    assert!(c.zombies.contains(&cn("ABAAA")));
    // The zombie keeps its op for its own lines: its mode crossing the kick is taken, not bounced.
    let fx = run(&mut m, "ABAAA M #c +v ABAAB 2000");
    assert!(fx.is_empty(), "{fx:?}");
    assert!(
        m.channel("#c")
            .is_some_and(|c| c.members[&cn("ABAAB")].voice)
    );
    // Its mode likewise, also from a user not on the channel (a channel service or not: ircu2 checks neither).
    let fx = run(&mut m, "AFAAA M #c +m 2000");
    assert!(fx.is_empty(), "{fx:?}");
    let fx = run(&mut m, "AFAAB M #c +i 2000");
    assert!(fx.is_empty(), "{fx:?}");
    let c = m.channel("#c").expect("c");
    assert!(c.modes.flags.contains(&'m') && c.modes.flags.contains(&'i'));
    // A newer channel timestamp still loses: the peer's change is wiped by our older channel.
    let fx = run(&mut m, "AFAAA M #c +s 2500");
    assert_eq!(
        fx,
        vec![Effect::Ignored(
            "mode with a newer channel timestamp is bounced"
        )]
    );
}

#[test]
fn topic_timestamps() {
    // ms_topic (ircd/m_topic.c:203-212).
    let mut m = mirror();
    chan_with_ops(&mut m);
    let fx = run(&mut m, "AFAAA T #c 2500 3000 c :from a younger channel");
    assert_eq!(fx, vec![Effect::Ignored("topic from a younger channel")]);
    let fx = run(&mut m, "AFAAA T #c 2000 1999 c :older topic");
    assert_eq!(fx, vec![Effect::Ignored("older topic")]);
    run(&mut m, "AFAAA T #c 2000 2002 c :newer topic");
    assert_eq!(
        m.channel("#c").and_then(|c| c.topic.clone()),
        Some(MTopic {
            text: "newer topic".into(),
            setter: "c".into(),
            ts: 2002
        })
    );
}

// ---- users ----

#[test]
fn account_away_and_umodes() {
    let mut m = mirror();
    user(&mut m, "AFAAA", "c", 100, "c", "B]AAAB");
    run(&mut m, "AZ AC AFAAA foo 42");
    assert_eq!(
        m.users[&cn("AFAAA")]
            .account
            .as_ref()
            .map(|a| (a.name.as_str(), a.id)),
        Some(("foo", Some(42)))
    );
    assert!(m.users[&cn("AFAAA")].umodes.has('r'));
    // The name never changes (ircd/m_account.c:133-138); flags update.
    let fx = run(&mut m, "AZ AC AFAAA bar");
    assert_eq!(fx, vec![Effect::Ignored("account rename")]);
    run(&mut m, "AZ AC AFAAA foo 42 7");
    assert_eq!(
        m.users[&cn("AFAAA")].account.as_ref().and_then(|a| a.flags),
        Some(7)
    );
    run(&mut m, "AFAAA A :gone");
    assert_eq!(m.users[&cn("AFAAA")].away.as_deref(), Some("gone"));
    run(&mut m, "AFAAA A");
    assert_eq!(m.users[&cn("AFAAA")].away, None);
    run(&mut m, "AFAAA M c :+iw");
    run(&mut m, "AFAAA M c :-w");
    assert_eq!(m.users[&cn("AFAAA")].umodes.letters(), "ir");
    // Nobody removes +r or +z.
    run(&mut m, "AFAAA M c :-rz");
    assert!(m.users[&cn("AFAAA")].umodes.has('r'));
    // Another user's modes are refused.
    user(&mut m, "AFAAB", "d", 100, "d", "B]AAAB");
    let fx = run(&mut m, "AFAAB M c :+d");
    assert_eq!(fx, vec![Effect::Ignored("mode for another user")]);
    run(&mut m, "AZ OM AFAAA +o");
    assert!(m.users[&cn("AFAAA")].umodes.has('o'));
    run(&mut m, "AFAAA Q :bye");
    assert!(!m.users.contains_key(&cn("AFAAA")));
}

// ---- G-lines, jupes, config: P11.md §10 ----

#[test]
fn glines_jupes_and_config_follow_lastmod() {
    let mut m = mirror();
    run(&mut m, "AF GL * +*@bad.example 3600 1000 5000 :bad");
    let g = m.glines.get("*@bad.example").expect("gline");
    assert_eq!((g.active, g.expire, g.lastmod), (true, NOW + 3600, 1000));
    let fx = run(&mut m, "AF GL * -*@bad.example 3600 1000 5000 :bad");
    assert_eq!(fx, vec![Effect::Ignored("gline not newer")]);
    run(&mut m, "AF GL * -*@bad.example 3600 1001 5000 :bad");
    assert!(!m.glines["*@bad.example"].active);
    assert_eq!(
        run(&mut m, "AF GL AB +*@x 10 1 :local"),
        vec![Effect::Ignored("local gline")]
    );
    run(&mut m, "AF JU * +juped.example 60 10 :juped");
    assert!(m.jupes["juped.example"].active);
    run(&mut m, "AF CF 10 sasl.server :AZ");
    assert_eq!(m.config["sasl.server"], (10, "AZ".to_string()));
    run(&mut m, "AF CF 11 sasl.server");
    assert!(!m.config.contains_key("sasl.server"));
}

/// A `KICK` of one of our members leaves a zombie unless it comes from the member's own server (`make_zombie`): the
/// zombie is no member but keeps the channel and its timestamp, and its `PART`, `QUIT` or `JOIN` takes it off. A
/// `CREATE` by a user of one of our servers still bursting then joins the zombie-kept channel without op and without a
/// bounce (`m_create.c` 210-217).
#[test]
fn kicked_members_of_ours_stay_zombies_until_they_leave() {
    let mut m = mirror();
    run(
        &mut m,
        "AB S one.mesh.example.net 2 0 947957600 P10 AC]]] + :one",
    );
    run(
        &mut m,
        "AB S two.mesh.example.net 2 0 947957600 P10 AD]]] + :two",
    );
    user(&mut m, "ACAAA", "iron", 100, "i", "B]AAAB");
    user(&mut m, "ADAAA", "bot", 100, "b", "B]AAAC");
    run(&mut m, &format!("ACAAA C #c {}", NOW - 100));
    run(&mut m, &format!("ADAAA J #c {}", NOW - 100));
    // From our server: a zombie until its PART.
    run(&mut m, "AB K #c ACAAA :out");
    let c = m.channel("#c").expect("#c");
    assert!(!c.members.contains_key(&cn("ACAAA")));
    assert_eq!(c.zombies, BTreeSet::from([cn("ACAAA")]));
    run(&mut m, "ACAAA L #c");
    assert!(m.channel("#c").expect("#c").zombies.is_empty());
    // From the member's own server: gone at once.
    run(&mut m, &format!("ACAAA J #c {}", NOW - 100));
    run(&mut m, "AC K #c ACAAA :out");
    let c = m.channel("#c").expect("#c");
    assert!(c.zombies.is_empty() && !c.members.contains_key(&cn("ACAAA")));
    // The zombie keeps the channel when its last member quits.
    run(&mut m, &format!("ACAAA J #c {}", NOW - 100));
    run(&mut m, "AB K #c ACAAA :out");
    run(&mut m, "ADAAA Q :bye");
    let c = m.channel("#c").expect("kept by the zombie");
    assert_eq!((c.ts, c.members.len()), (NOW - 100, 0));
    // A CREATE from a bursting server of ours: no op, no bounce.
    run(
        &mut m,
        "AB S three.mesh.example.net 2 0 947957600 J10 AE]]] + :three",
    );
    user(&mut m, "AEAAA", "bot", 100, "b", "B]AAAC");
    let fx = run(&mut m, &format!("AEAAA C #c {NOW}"));
    assert_eq!(
        fx,
        vec![Effect::Ignored("create op dropped during the burst")]
    );
    let c = m.channel("#c").expect("#c");
    assert_eq!((c.ts, c.members[&cn("AEAAA")].op), (NOW - 100, None));
    // The zombie's JOIN takes it off and joins it plain.
    run(&mut m, &format!("ACAAA J #c {NOW}"));
    let c = m.channel("#c").expect("#c");
    assert!(c.zombies.is_empty());
    assert_eq!(c.members[&cn("ACAAA")].op, None);
    // Kicked as the last member that is not a zombie: gone at once (`channel_all_zombies`); the older zombie stays
    // until its PART.
    run(&mut m, "AB K #c AEAAA :out");
    run(&mut m, "AB K #c ACAAA :out");
    let c = m.channel("#c").expect("#c");
    assert_eq!(c.zombies, BTreeSet::from([cn("AEAAA")]));
    assert!(!m.users[&cn("ACAAA")].channels.contains("#c"));
    run(&mut m, "AEAAA L #c");
    assert!(m.channel("#c").is_none());
}
