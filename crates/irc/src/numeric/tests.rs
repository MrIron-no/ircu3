use super::*;
use ircu3_core::hlc::Stamp;

const S: &str = "irc.example.net";

fn wire(line: &IrcLine) -> String {
    String::from_utf8(line.format().expect("format")).expect("utf8")
}

fn wires(lines: &[IrcLine]) -> Vec<String> {
    lines.iter().map(wire).collect()
}

/// Every helper against the `s_err.c` format string it ports (format string quoted in the comment).
#[test]
fn golden_strings_match_ircu() {
    let cases: Vec<(IrcLine, &str)> = vec![
        // "001": ":Welcome to the %s IRC Network%s%s, %s" (no provider)
        (
            rpl_welcome(S, "me", "ircu3net"),
            ":irc.example.net 001 me :Welcome to the ircu3net IRC Network, me\r\n",
        ),
        // "002": ":Your host is %s, running version %s"
        (
            rpl_yourhost(S, "me", "u3.0.1"),
            ":irc.example.net 002 me :Your host is irc.example.net, running version u3.0.1\r\n",
        ),
        // "003": ":This server was created %s"
        (
            rpl_created(S, "me", "Sat Dec 12 2026 at 10:00:00 UTC"),
            ":irc.example.net 003 me :This server was created Sat Dec 12 2026 at 10:00:00 UTC\r\n",
        ),
        // "004": "%s %s %s %s %s"
        (
            rpl_myinfo(S, "me", "u3.0.1", "i", "beiklmnopstv", "bklov"),
            ":irc.example.net 004 me irc.example.net u3.0.1 i beiklmnopstv bklov\r\n",
        ),
        // "221": "%s"
        (rpl_umodeis(S, "me", "+i"), ":irc.example.net 221 me +i\r\n"),
        // "251": ":There are %u users and %u invisible on %u servers"
        (
            rpl_luserclient(S, "me", 3, 1, 2),
            ":irc.example.net 251 me :There are 3 users and 1 invisible on 2 servers\r\n",
        ),
        // "252": "%u :operator(s) online"
        (
            rpl_luserop(S, "me", 0),
            ":irc.example.net 252 me 0 :operator(s) online\r\n",
        ),
        // "253": "%u :unknown connection(s)"
        (
            rpl_luserunknown(S, "me", 1),
            ":irc.example.net 253 me 1 :unknown connection(s)\r\n",
        ),
        // "254": "%u :channels formed"
        (
            rpl_luserchannels(S, "me", 7),
            ":irc.example.net 254 me 7 :channels formed\r\n",
        ),
        // "255": ":I have %u clients and %u servers"
        (
            rpl_luserme(S, "me", 4, 1),
            ":irc.example.net 255 me :I have 4 clients and 1 servers\r\n",
        ),
        // "301": "%s :%s"
        (
            rpl_away(S, "me", "bob", "afk"),
            ":irc.example.net 301 me bob :afk\r\n",
        ),
        // "305": ":You are no longer marked as being away"
        (
            rpl_unaway(S, "me"),
            ":irc.example.net 305 me :You are no longer marked as being away\r\n",
        ),
        // "306": ":You have been marked as being away"
        (
            rpl_nowaway(S, "me"),
            ":irc.example.net 306 me :You have been marked as being away\r\n",
        ),
        // "311": "%s %s %s * :%s"
        (
            rpl_whoisuser(S, "me", "bob", "~bob", "10.0.0.2", "Bob B"),
            ":irc.example.net 311 me bob ~bob 10.0.0.2 * :Bob B\r\n",
        ),
        // "312": "%s %s :%s"
        (
            rpl_whoisserver(S, "me", "bob", "leaf2.ircu3net", "leaf 2"),
            ":irc.example.net 312 me bob leaf2.ircu3net :leaf 2\r\n",
        ),
        // "315": "%s :End of /WHO list."
        (
            rpl_endofwho(S, "me", "#c"),
            ":irc.example.net 315 me #c :End of /WHO list.\r\n",
        ),
        (
            rpl_endofwho(S, "me", ""),
            ":irc.example.net 315 me * :End of /WHO list.\r\n",
        ),
        // "318": "%s :End of /WHOIS list."
        (
            rpl_endofwhois(S, "me", "bob"),
            ":irc.example.net 318 me bob :End of /WHOIS list.\r\n",
        ),
        // "321": "Channel :Users  Name"
        (
            rpl_liststart(S, "me"),
            ":irc.example.net 321 me Channel :Users  Name\r\n",
        ),
        // "322": "%s %u :%s"
        (
            rpl_list(S, "me", "#c", 3, "the topic"),
            ":irc.example.net 322 me #c 3 :the topic\r\n",
        ),
        (
            rpl_list(S, "me", "#c", 1, ""),
            ":irc.example.net 322 me #c 1 :\r\n",
        ),
        // "015": ":%s%s%s %s [%u clients]" (ircu3: one free-text line of the MAP matrix)
        (
            rpl_map(S, "me", "hub1*  2u   -    o"),
            ":irc.example.net 015 me :hub1*  2u   -    o\r\n",
        ),
        // "017": ":End of /%s"
        (
            rpl_mapend(S, "me"),
            ":irc.example.net 017 me :End of /MAP\r\n",
        ),
        // "364": "%s %s :%u P%u %s" (ircu3: no protocol token)
        (
            rpl_links(
                S,
                "me",
                "hub2.testnet",
                "hub1.testnet",
                1,
                "ircu3 mesh server",
            ),
            ":irc.example.net 364 me hub2.testnet hub1.testnet :1 ircu3 mesh server\r\n",
        ),
        // "365": "%s :End of /LINKS list."
        (
            rpl_endoflinks(S, "me", "*"),
            ":irc.example.net 365 me * :End of /LINKS list.\r\n",
        ),
        // "323": ":End of /LIST"
        (
            rpl_listend(S, "me"),
            ":irc.example.net 323 me :End of /LIST\r\n",
        ),
        // "330": "%s %s :is logged in as"
        (
            rpl_whoisaccount(S, "me", "bob", "bobacct"),
            ":irc.example.net 330 me bob bobacct :is logged in as\r\n",
        ),
        // "331": "%s :No topic is set."
        (
            rpl_notopic(S, "me", "#c"),
            ":irc.example.net 331 me #c :No topic is set.\r\n",
        ),
        // "341": "%s %s"
        (
            rpl_inviting(S, "me", "bob", "#c"),
            ":irc.example.net 341 me bob #c\r\n",
        ),
        // "351": "%s.%s %s :%s"
        (
            rpl_version(S, "me", "u3.0.1", "0", "mesh"),
            ":irc.example.net 351 me u3.0.1.0 irc.example.net :mesh\r\n",
        ),
        // "352": "%s" built by whocmds.c do_who: "chan user host server nick flags :hops realname"
        (
            rpl_whoreply(
                S,
                "me",
                &WhoReply {
                    channel: Some("#c"),
                    user: "~bob",
                    host: "10.0.0.2",
                    server: "leaf2.ircu3net",
                    nick: "bob",
                    flags: "H@",
                    hops: 0,
                    realname: "Bob B",
                },
            ),
            ":irc.example.net 352 me #c ~bob 10.0.0.2 leaf2.ircu3net bob H@ :0 Bob B\r\n",
        ),
        (
            rpl_whoreply(
                S,
                "me",
                &WhoReply {
                    channel: None,
                    user: "~a",
                    host: "h",
                    server: "s",
                    nick: "a",
                    flags: "G",
                    hops: 3,
                    realname: "",
                },
            ),
            ":irc.example.net 352 me * ~a h s a G :3 \r\n",
        ),
        // "372": ":- %s"
        (
            rpl_motd(S, "me", "hello"),
            ":irc.example.net 372 me :- hello\r\n",
        ),
        // "375": ":- %s Message of the Day - "
        (
            rpl_motdstart(S, "me"),
            ":irc.example.net 375 me :- irc.example.net Message of the Day - \r\n",
        ),
        // "376": ":End of /MOTD command."
        (
            rpl_endofmotd(S, "me"),
            ":irc.example.net 376 me :End of /MOTD command.\r\n",
        ),
        // "422": ":MOTD File is missing"
        (
            err_nomotd(S, "me"),
            ":irc.example.net 422 me :MOTD File is missing\r\n",
        ),
        // "401": "%s :No such nick"
        (
            err_nosuchnick(S, "me", "ghost"),
            ":irc.example.net 401 me ghost :No such nick\r\n",
        ),
        // "403": "%s :No such channel"
        (
            err_nosuchchannel(S, "me", "#x"),
            ":irc.example.net 403 me #x :No such channel\r\n",
        ),
        // "404": "%s :Cannot send to channel"
        (
            err_cannotsendtochan(S, "me", "#c"),
            ":irc.example.net 404 me #c :Cannot send to channel\r\n",
        ),
        // "411": ":No recipient given (%s)"
        (
            err_norecipient(S, "me", "PRIVMSG"),
            ":irc.example.net 411 me :No recipient given (PRIVMSG)\r\n",
        ),
        // "412": ":No text to send"
        (
            err_notexttosend(S, "me"),
            ":irc.example.net 412 me :No text to send\r\n",
        ),
        // "417": ":Input line was too long"
        (
            err_inputtoolong(S, "me"),
            ":irc.example.net 417 me :Input line was too long\r\n",
        ),
        // "421": "%s :Unknown command"
        (
            err_unknowncommand(S, "me", "FOO"),
            ":irc.example.net 421 me FOO :Unknown command\r\n",
        ),
        // "431": ":No nickname given"
        (
            err_nonicknamegiven(S, "*"),
            ":irc.example.net 431 * :No nickname given\r\n",
        ),
        // "432": "%s :Erroneous Nickname"
        (
            err_erroneusnickname(S, "*", "1abc"),
            ":irc.example.net 432 * 1abc :Erroneous Nickname\r\n",
        ),
        // "433": "%s :Nickname is already in use."
        (
            err_nicknameinuse(S, "*", "bob"),
            ":irc.example.net 433 * bob :Nickname is already in use.\r\n",
        ),
        // "437": "%s :Cannot change nickname while banned on channel or channel is moderated"
        (
            err_bannickchange(S, "me", "#c"),
            ":irc.example.net 437 me #c :Cannot change nickname while banned on channel or channel is moderated\r\n",
        ),
        (
            err_unavailresource(S, "me", "#c", "Channels are not available yet"),
            ":irc.example.net 437 me #c :Channels are not available yet\r\n",
        ),
        // "441": "%s %s :They aren't on that channel"
        (
            err_usernotinchannel(S, "me", "bob", "#c"),
            ":irc.example.net 441 me bob #c :They aren't on that channel\r\n",
        ),
        // "442": "%s :You're not on that channel"
        (
            err_notonchannel(S, "me", "#c"),
            ":irc.example.net 442 me #c :You're not on that channel\r\n",
        ),
        // "443": "%s %s :is already on channel"
        (
            err_useronchannel(S, "me", "bob", "#c"),
            ":irc.example.net 443 me bob #c :is already on channel\r\n",
        ),
        // "451": ":You have not registered"
        (
            err_notregistered(S, "*"),
            ":irc.example.net 451 * :You have not registered\r\n",
        ),
        // "461": "%s :Not enough parameters"
        (
            err_needmoreparams(S, "me", "JOIN"),
            ":irc.example.net 461 me JOIN :Not enough parameters\r\n",
        ),
        // IRCu writes `MODE +k` as two words.
        (
            err_needmoreparams(S, "me", "MODE +k"),
            ":irc.example.net 461 me MODE +k :Not enough parameters\r\n",
        ),
        // "462": ":You may not reregister"
        (
            err_alreadyregistred(S, "me"),
            ":irc.example.net 462 me :You may not reregister\r\n",
        ),
        // "471"/"473"/"474"/"475": "%s :Cannot join channel (+l|+i|+b|+k)"
        (
            err_channelisfull(S, "me", "#c"),
            ":irc.example.net 471 me #c :Cannot join channel (+l)\r\n",
        ),
        (
            err_inviteonlychan(S, "me", "#c"),
            ":irc.example.net 473 me #c :Cannot join channel (+i)\r\n",
        ),
        (
            err_bannedfromchan(S, "me", "#c"),
            ":irc.example.net 474 me #c :Cannot join channel (+b)\r\n",
        ),
        (
            err_badchannelkey(S, "me", "#c"),
            ":irc.example.net 475 me #c :Cannot join channel (+k)\r\n",
        ),
        // "482": "%s :You're not channel operator"
        (
            err_chanoprivsneeded(S, "me", "#c"),
            ":irc.example.net 482 me #c :You're not channel operator\r\n",
        ),
        // Channel replies (existing helpers).
        (
            rpl_topic(S, "me", "#c", "hello world"),
            ":irc.example.net 332 me #c :hello world\r\n",
        ),
        // "332": "%s :%s" — the ':' is written even for a one-word topic.
        (
            rpl_topic(S, "me", "#c", "hi"),
            ":irc.example.net 332 me #c :hi\r\n",
        ),
        (
            rpl_topicwhotime(S, "me", "#c", "bob!~b@h", 1_700_000_000),
            ":irc.example.net 333 me #c bob 1700000000\r\n",
        ),
        // "353": "%s %s :%s"
        (
            rpl_namreply(S, "me", '=', "#c", "@me +bob carol"),
            ":irc.example.net 353 me = #c :@me +bob carol\r\n",
        ),
        (
            rpl_namreply(S, "me", '@', "#c", "@me"),
            ":irc.example.net 353 me @ #c :@me\r\n",
        ),
        (
            rpl_endofnames(S, "me", "#c"),
            ":irc.example.net 366 me #c :End of /NAMES list.\r\n",
        ),
        (
            rpl_channelmodeis(S, "me", "#c", "+ntkl", &["key".into(), "10".into()]),
            ":irc.example.net 324 me #c +ntkl key 10\r\n",
        ),
        (
            rpl_creationtime(S, "me", "#c", 12),
            ":irc.example.net 329 me #c 12\r\n",
        ),
        // "367": "%s %s %s %Tu"
        (
            rpl_banlist(S, "me", "#c", "*!*@bad", Some(("op", 5))),
            ":irc.example.net 367 me #c *!*@bad op 5\r\n",
        ),
        (
            rpl_endofbanlist(S, "me", "#c"),
            ":irc.example.net 368 me #c :End of Channel Ban List\r\n",
        ),
        (
            rpl_exceptlist(S, "me", "#c", "*!*@good"),
            ":irc.example.net 348 me #c *!*@good\r\n",
        ),
        (
            rpl_endofexceptlist(S, "me", "#c"),
            ":irc.example.net 349 me #c :End of Channel Exception List\r\n",
        ),
    ];
    for (line, expected) in cases {
        assert_eq!(wire(&line), expected);
    }
}

/// The numerics against their `s_err.c` format strings (quoted in the comments).
#[test]
fn p81_golden_strings_match_ircu() {
    let cases: Vec<(IrcLine, &str)> = vec![
        // "256": ":Administrative info about %s"
        (
            rpl_adminme(S, "me"),
            ":irc.example.net 256 me :Administrative info about irc.example.net\r\n",
        ),
        // "257"/"258"/"259": ":%s"
        (
            rpl_adminloc1(S, "me", "Somewhere"),
            ":irc.example.net 257 me :Somewhere\r\n",
        ),
        (
            rpl_adminloc2(S, "me", "Else"),
            ":irc.example.net 258 me :Else\r\n",
        ),
        (
            rpl_adminemail(S, "me", "admin@example.net"),
            ":irc.example.net 259 me :admin@example.net\r\n",
        ),
        (rpl_adminloc1(S, "me", ""), ":irc.example.net 257 me :\r\n"),
        // "314": "%s %s %s * :%s"
        (
            rpl_whowasuser(S, "me", "bob", "~b", "b.example", "Real Bob"),
            ":irc.example.net 314 me bob ~b b.example * :Real Bob\r\n",
        ),
        // "317": "%s %ld %ld :seconds idle, signon time"
        (
            rpl_whoisidle(S, "me", "bob", 42, 1_767_225_600),
            ":irc.example.net 317 me bob 42 1767225600 :seconds idle, signon time\r\n",
        ),
        // "320": "%s :is connected via %s" (`s_err.c` 675)
        (
            rpl_whoiswebirc(S, "me", "bob", "(unspecified WebIRC proxy)"),
            ":irc.example.net 320 me bob :is connected via (unspecified WebIRC proxy)\r\n",
        ),
        // "338": "%s %s@%s %s :Actual user@host, Actual IP" (`s_err.c` 711)
        (
            rpl_whoisactually(S, "me", "bob", "~b", "b.example", "192.0.2.7"),
            ":irc.example.net 338 me bob ~b@b.example 192.0.2.7 :Actual user@host, Actual IP\r\n",
        ),
        // "334": ":%s"
        (
            rpl_listusage(S, "me", "Usage: \x02/QUOTE LIST\x02 \x1fparameters\x1f"),
            ":irc.example.net 334 me :Usage: \x02/QUOTE LIST\x02 \x1fparameters\x1f\r\n",
        ),
        // "354": "%s" (with and without the realname field)
        (
            rpl_whospcrpl(S, "me", vec!["7".into(), "bob".into()], Some("Real Bob")),
            ":irc.example.net 354 me 7 bob :Real Bob\r\n",
        ),
        (
            rpl_whospcrpl(S, "me", vec!["#c".into(), "bob".into(), "H@".into()], None),
            ":irc.example.net 354 me #c bob H@\r\n",
        ),
        // "369": "%s :End of WHOWAS"
        (
            rpl_endofwhowas(S, "me", "bob,carl"),
            ":irc.example.net 369 me bob,carl :End of WHOWAS\r\n",
        ),
        // "371": ":%s"
        (
            rpl_info(S, "me", "IRC --"),
            ":irc.example.net 371 me :IRC --\r\n",
        ),
        // "374": ":End of /INFO list."
        (
            rpl_endofinfo(S, "me"),
            ":irc.example.net 374 me :End of /INFO list.\r\n",
        ),
        // "391": "%s %Tu %ld :%s"
        (
            rpl_time(
                S,
                "me",
                1_767_225_600,
                0,
                "Thursday January 1 2026 -- 00:00 +00:00",
            ),
            ":irc.example.net 391 me irc.example.net 1767225600 0 :Thursday January 1 2026 -- 00:00 +00:00\r\n",
        ),
        // "402": "%s :No such server"
        (
            err_nosuchserver(S, "me", "nowhere.net"),
            ":irc.example.net 402 me nowhere.net :No such server\r\n",
        ),
        // "406": "%s :There was no such nickname"
        (
            err_wasnosuchnick(S, "me", "ghost"),
            ":irc.example.net 406 me ghost :There was no such nickname\r\n",
        ),
        // "481": ":Permission Denied: Insufficient privileges"
        (
            err_noprivileges(S, "me"),
            ":irc.example.net 481 me :Permission Denied: Insufficient privileges\r\n",
        ),
        // "671": "%s :is using a secure connection%s" (ircu3 never appends " (secure network path)")
        (
            rpl_whoissecure(S, "me", "bob"),
            ":irc.example.net 671 me bob :is using a secure connection\r\n",
        ),
    ];
    for (line, expected) in cases {
        assert_eq!(wire(&line), expected);
    }
}

/// The numerics against ircu2's `s_err.c` (format strings quoted): `221` with the letters, `008`
/// (`snomask.rs`), `396` and `484`.
#[test]
fn p83_golden_strings_match_ircu() {
    let cases: Vec<(IrcLine, &str)> = vec![
        // "221": "%s"
        (
            rpl_umodeis(S, "me", "+iwdRxzIc"),
            ":irc.example.net 221 me +iwdRxzIc\r\n",
        ),
        // "008": "%d :: Server notice mask (%#x)"
        (
            crate::snomask::rpl_snomask(S, "me", 1024),
            ":irc.example.net 008 me 1024 :: Server notice mask (0x400)\r\n",
        ),
        // "396": "%s :is now your hidden host"
        (
            rpl_hosthidden(S, "me", "Alice.users.undernet.org"),
            ":irc.example.net 396 me Alice.users.undernet.org :is now your hidden host\r\n",
        ),
        // "484": "%s %s :Cannot kill, kick or deop a network service"
        (
            err_ischanservice(S, "me", "X", "#c"),
            ":irc.example.net 484 me X #c :Cannot kill, kick or deop a network service\r\n",
        ),
    ];
    for (line, expected) in cases {
        assert_eq!(wire(&line), expected);
    }
    assert_eq!(RPL_HOSTHIDDEN, "396");
    assert_eq!(ERR_ISCHANSERVICE, "484");
}

#[test]
fn codes_match_constants() {
    assert_eq!(rpl_welcome(S, "me", "n").command, RPL_WELCOME);
    assert_eq!(
        rpl_whoreply(
            S,
            "me",
            &WhoReply {
                channel: None,
                user: "u",
                host: "h",
                server: "s",
                nick: "n",
                flags: "H",
                hops: 0,
                realname: "r",
            }
        )
        .command,
        RPL_WHOREPLY
    );
    assert_eq!(err_bannickchange(S, "me", "#c").command, "437");
    assert_eq!(err_unavailresource(S, "me", "#c", "x").command, "437");
}

#[test]
fn banlist_entry_renders_setter_and_time() {
    let entry = ListEntry {
        mask: "*!*@Bad".into(),
        set_by: "alice".into(),
        set_at: Stamp {
            wall_ms: 1_700_000_000_999,
            ..Stamp::ZERO
        },
    };
    assert_eq!(
        wire(&rpl_banlist_entry(S, "me", "#c", &entry)),
        ":irc.example.net 367 me #c *!*@Bad alice 1700000000\r\n"
    );
    // A setter that is not a token (stored verbatim from a peer) is left out with the time.
    for bad in ["", "a b", ":x", "a\r\nQUIT"] {
        let e = ListEntry {
            set_by: bad.into(),
            ..entry.clone()
        };
        assert_eq!(
            wire(&rpl_banlist_entry(S, "me", "#c", &e)),
            ":irc.example.net 367 me #c *!*@Bad\r\n",
            "{bad:?}"
        );
    }
}

#[test]
fn userhost_and_ison_golden() {
    // userhost_formatter: "%s%s=%c%s@%s"; send_user_info joins entries with one space.
    let entries = vec![
        userhost_entry("bob", false, false, "~bob", "10.0.0.2"),
        userhost_entry("op", true, true, "~o", "h"),
    ];
    assert_eq!(entries, ["bob=+~bob@10.0.0.2", "op*=-~o@h"]);
    assert_eq!(
        wires(&rpl_userhost(S, "me", &entries)),
        [":irc.example.net 302 me :bob=+~bob@10.0.0.2 op*=-~o@h\r\n"]
    );
    assert_eq!(
        wires(&rpl_userhost(S, "me", &entries[..1])),
        [":irc.example.net 302 me :bob=+~bob@10.0.0.2\r\n"]
    );
    assert_eq!(
        wires(&rpl_userhost(S, "me", &[])),
        [":irc.example.net 302 me :\r\n"]
    );
    // At most five entries, as IRCu.
    let many: Vec<String> = (0..7).map(|i| format!("n{i}=+u@h")).collect();
    assert_eq!(
        wires(&rpl_userhost(S, "me", &many)),
        [":irc.example.net 302 me :n0=+u@h n1=+u@h n2=+u@h n3=+u@h n4=+u@h\r\n"]
    );
    assert_eq!(ERR_UNAVAILRESOURCE, "437");
    assert_eq!(
        wires(&[err_unavailresource(S, "me", "#c", "busy")]),
        [":irc.example.net 437 me #c :busy\r\n"]
    );
    // m_ison: "%s " per nick, so a trailing space.
    assert_eq!(
        wires(&rpl_ison(S, "me", &["bob".into(), "carol".into()])),
        [":irc.example.net 303 me :bob carol \r\n"]
    );
    assert_eq!(
        wires(&rpl_ison(S, "me", &[])),
        [":irc.example.net 303 me :\r\n"]
    );
}

#[test]
fn whoischannels_golden_and_split() {
    assert_eq!(
        wires(&rpl_whoischannels(
            S,
            "me",
            "bob",
            &["@#a".into(), "+#b".into(), "#c".into()]
        )),
        [":irc.example.net 319 me bob :@#a +#b #c \r\n"]
    );
    assert!(rpl_whoischannels(S, "me", "bob", &[]).is_empty());
    let many: Vec<String> = (0..60).map(|i| format!("#channel-{i:03}")).collect();
    let lines = rpl_whoischannels(S, "me", "bob", &many);
    assert!(lines.len() > 1);
    let mut seen = Vec::new();
    for l in &lines {
        let w = l.format().expect("fits");
        assert!(w.len() <= MAX_BODY_BYTES);
        seen.extend(
            l.params
                .last()
                .expect("text")
                .split(' ')
                .filter(|s| !s.is_empty())
                .map(str::to_string),
        );
    }
    assert_eq!(seen, many);
    // Lines before the last are packed: the next entry would not have fit.
    let first = lines[0].format().expect("fits").len();
    assert!(first + "#channel-000 ".len() > MAX_BODY_BYTES);
}

#[test]
fn ison_splits_and_drops_oversized_items() {
    let many: Vec<String> = (0..100).map(|i| format!("nick{i:026}")).collect();
    let lines = rpl_ison(S, "me", &many);
    assert!(lines.len() >= 2);
    let total: usize = lines
        .iter()
        .map(|l| {
            assert!(l.format().expect("fits").len() <= MAX_BODY_BYTES);
            l.params[1].split(' ').filter(|s| !s.is_empty()).count()
        })
        .sum();
    assert_eq!(total, 100);
    let huge = vec!["x".repeat(600), "ok".to_string()];
    assert_eq!(
        wires(&rpl_ison(S, "me", &huge)),
        [":irc.example.net 303 me :ok \r\n"]
    );
    // An oversized item in the middle does not split the line.
    let huge = vec!["a".to_string(), "x".repeat(600), "b".to_string()];
    assert_eq!(
        wires(&rpl_ison(S, "me", &huge)),
        [":irc.example.net 303 me :a b \r\n"]
    );
}

#[test]
fn hostile_text_is_one_line() {
    let line = rpl_topic("s", "me", "#c", "a\r\nQUIT :pwned\0x");
    assert_eq!(wire(&line), ":s 332 me #c :a  QUIT :pwned x\r\n");
    let line = rpl_away("s", "me", "bob", "\r\nPRIVMSG #c :x");
    assert_eq!(wire(&line), ":s 301 me bob :  PRIVMSG #c :x\r\n");
    let line = rpl_whoisuser("s", "me", "bob", "~b", "h", "real\nname");
    assert_eq!(wire(&line), ":s 311 me bob ~b h * :real name\r\n");
    let entries = vec!["a\r\nb".to_string()];
    assert_eq!(
        wires(&rpl_ison("s", "me", &entries)),
        [":s 303 me :a  b \r\n"]
    );
}

#[test]
fn long_text_is_cut_to_exactly_fit() {
    for line in [
        rpl_topic("s", "me", "#c", &"é".repeat(400)),
        rpl_motd("s", "me", &"x".repeat(600)),
        rpl_whoisuser("s", "me", "bob", "~b", "h", &"r".repeat(600)),
        rpl_list("s", "me", "#c", 1, &"t".repeat(600)),
    ] {
        let len = line.format().expect("format").len();
        assert!(len <= MAX_BODY_BYTES);
        assert!(len >= MAX_BODY_BYTES - 1, "{len}");
    }
}

#[test]
fn malformed_tokens_are_refused_not_sent() {
    // Middle tokens: the checked format refuses them.
    for bad in ["", "a b", ":x", "a\r\nQUIT"] {
        assert!(err_nosuchnick(S, "me", bad).format().is_err(), "{bad:?}");
        assert!(rpl_whoisuser(S, "me", bad, "u", "h", "r").format().is_err());
        assert!(err_usernotinchannel(S, "me", "bob", bad).format().is_err());
    }
    // Last tokens of token-only replies: refused too, never turned into trailing text.
    for bad in ["", "a b", ":x"] {
        for line in [
            rpl_inviting(S, "me", "bob", bad),
            rpl_umodeis(S, "me", bad),
            rpl_exceptlist(S, "me", "#c", bad),
            rpl_banlist(S, "me", "#c", bad, None),
            rpl_creationtime(S, bad, "#c", 1),
            rpl_myinfo(S, "me", "v", "i", "b", bad),
        ] {
            assert!(
                matches!(line.format(), Err(FormatError::BadParam(_))),
                "{line:?}"
            );
        }
    }
}

#[test]
fn text_replies_always_use_trailing_and_token_replies_never() {
    assert_eq!(rpl_topic(S, "me", "#c", "x").trailing, Trailing::Always);
    assert_eq!(err_nomotd(S, "me").trailing, Trailing::Always);
    assert_eq!(rpl_inviting(S, "me", "b", "#c").trailing, Trailing::Never);
    assert_eq!(rpl_umodeis(S, "me", "+i").trailing, Trailing::Never);
}
