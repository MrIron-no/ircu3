//! `005 RPL_ISUPPORT`: the tokens this server advertises and their split over reply lines.
//!
//! IRCu's `send_supported` writes its tokens in two fixed lines (`include/supported.h`) of at most 13 tokens (`nick` +
//! 13 + text stays within 15 parameters), each ending with `:are supported by this server`; lines also stay within
//! 512 bytes. The token set and its lines are IRCu's ([`parity_groups`]).

use ircu3_core::netconfig::NetFeatures;
use ircu3_core::rules::{MAX_CHANNEL_NAME_BYTES, MAX_LIST_ENTRIES, MAX_NICKLEN, MAX_SILENCE};

use crate::line::{FormatError, IrcLine, Trailing};
use crate::numeric::{RPL_ISUPPORT, numeric};
use crate::render::MAX_MODE_PARAMS;

/// At most this many tokens per 005 line (IRCu).
pub const MAX_TOKENS_PER_LINE: usize = 13;
/// Trailing text of every 005 line.
pub const ISUPPORT_TEXT: &str = "are supported by this server";

/// `MAXCHANNELS`: channels one client may be in.
pub const MAX_CHANNELS: usize = 10;
/// `CHANNELLEN`.
pub const CHANNELLEN: usize = MAX_CHANNEL_NAME_BYTES;
/// `TOPICLEN`.
pub const TOPICLEN: usize = 160;
/// `AWAYLEN`.
pub const AWAYLEN: usize = 160;
/// `KICKLEN`.
pub const KICKLEN: usize = 160;
/// Targets of one PRIVMSG/NOTICE/TAGMSG (IRCu's `MAXTARGETS`), advertised as `TARGMAX`.
pub const MAX_TARGETS: usize = 20;
/// `MONITOR=`: nicks one client may monitor (IRCv3 `MONITOR`,; the spec's example value).
pub const MAX_MONITOR: usize = 100;
/// `NAMELEN=`: the longest realname (IRCu's `REALLEN`), advertised with IRCv3 `setname`.
pub const NAMELEN: usize = crate::conn::REALLEN;

/// The advertised tokens, flattened from [`token_groups`].
pub fn tokens(network: &str, features: NetFeatures, nicklen: usize) -> Vec<String> {
    token_groups(network, features, nicklen)
        .into_iter()
        .flatten()
        .collect()
}

/// The advertised tokens in groups that each start a new `005` line: IRCu's `005` (`include/supported.h`, `FEAT_LOCAL_CHANNELS` off, `FEAT_OPLEVELS` off), in its order and lines:
///
/// 1. `WHOX WALLCHOPS WALLVOICES USERIP CPRIVMSG CNOTICE SILENCE=25 MODES=6 MAXCHANNELS=10 MAXBANS=100
///    NICKLEN=<nicklen>`
/// 2. `MAXNICKLEN=15 TOPICLEN=160 AWAYLEN=160 KICKLEN=160 CHANNELLEN=200 MAXCHANNELLEN=200 CHANTYPES=#
///    PREFIX=(ov)@+ STATUSMSG=@+ CHANMODES=b,k,l,imnpstrDdRcCuMZ CASEMAPPING=rfc1459 NETWORK=<name>
///    CLIENTTAGDENY=*`
/// 3. ircu3's additions: with `ban_exceptions` `EXCEPTS=e MAXLIST=e:100` (and `CHANMODES=be,…` in line 2); the
///    IRCv3 extras of the network switched on: `BOT=B` (bot mode), `MONITOR=100`, `NAMELEN=50` (`setname`:
///    "servers MUST include a `NAMELEN` token"); then `TARGMAX=PRIVMSG:20,NOTICE:20,TAGMSG:20` (kept,
///    decisions).
///
/// `CHANNELLEN` is IRCu's `FEAT_CHANNELLEN` and `MAXCHANNELLEN` the compiled-in `CHANNELLEN`; both are
/// [`MAX_CHANNEL_NAME_BYTES`] here. `MAXBANS` is ircu3's list cap (IRCu's `FEAT_MAXBANS` defaults to 45). The network
/// name is escaped as an ISUPPORT value (`\xHH` for space, `\`, `=` and control characters).
pub fn token_groups(network: &str, features: NetFeatures, nicklen: usize) -> Vec<Vec<String>> {
    let ban_exceptions = features.ban_exceptions;
    let lists = if ban_exceptions { "be" } else { "b" };
    let first = vec![
        "WHOX".to_string(),
        "WALLCHOPS".to_string(),
        "WALLVOICES".to_string(),
        "USERIP".to_string(),
        "CPRIVMSG".to_string(),
        "CNOTICE".to_string(),
        format!("SILENCE={MAX_SILENCE}"),
        format!("MODES={MAX_MODE_PARAMS}"),
        format!("MAXCHANNELS={MAX_CHANNELS}"),
        format!("MAXBANS={MAX_LIST_ENTRIES}"),
        format!("NICKLEN={nicklen}"),
    ];
    let second = vec![
        format!("MAXNICKLEN={MAX_NICKLEN}"),
        format!("TOPICLEN={TOPICLEN}"),
        format!("AWAYLEN={AWAYLEN}"),
        format!("KICKLEN={KICKLEN}"),
        format!("CHANNELLEN={CHANNELLEN}"),
        format!("MAXCHANNELLEN={MAX_CHANNEL_NAME_BYTES}"),
        // `supported.h` 69 with `FEAT_LOCAL_CHANNELS` off: there are no `&` channels.
        "CHANTYPES=#".to_string(),
        "PREFIX=(ov)@+".to_string(),
        "STATUSMSG=@+".to_string(),
        format!("CHANMODES={lists},k,l,imnpstrDdRcCuMZ"),
        "CASEMAPPING=rfc1459".to_string(),
        format!("NETWORK={}", escape_value(network)),
        "CLIENTTAGDENY=*".to_string(),
    ];
    let mut third = Vec::new();
    if ban_exceptions {
        third.push("EXCEPTS=e".to_string());
        third.push(format!("MAXLIST=e:{MAX_LIST_ENTRIES}"));
    }
    if features.bot_mode {
        third.push("BOT=B".to_string());
    }
    if features.monitor {
        third.push(format!("MONITOR={MAX_MONITOR}"));
    }
    if features.setname {
        third.push(format!("NAMELEN={NAMELEN}"));
    }
    third.push(targmax());
    vec![first, second, third]
}

/// `TARGMAX=PRIVMSG:20,NOTICE:20,TAGMSG:20`.
fn targmax() -> String {
    format!("TARGMAX=PRIVMSG:{MAX_TARGETS},NOTICE:{MAX_TARGETS},TAGMSG:{MAX_TARGETS}")
}

/// The 005 lines for `network`: each of [`token_groups`] split by [`rpl_isupport`].
pub fn isupport_lines(
    server: &str,
    nick: &str,
    network: &str,
    features: NetFeatures,
    nicklen: usize,
) -> Vec<IrcLine> {
    token_groups(network, features, nicklen)
        .iter()
        .flat_map(|group| rpl_isupport(server, nick, group))
        .collect()
}

/// `005 <nick> <token>… :are supported by this server`, at most [`MAX_TOKENS_PER_LINE`] tokens and 512 bytes per
/// line, tokens in order. A token too long for a line of its own is left out; a malformed one (space, leading `:`)
/// makes the checked format refuse its line.
pub fn rpl_isupport(server: &str, nick: &str, tokens: &[String]) -> Vec<IrcLine> {
    let make = |toks: &[String]| {
        let mut line = numeric(server, RPL_ISUPPORT, nick, toks.to_vec());
        line.params.push(ISUPPORT_TEXT.to_string());
        line.trailing = Trailing::Always;
        line
    };
    let too_long = |toks: &[String]| make(toks).format() == Err(FormatError::TooLong);
    let mut out = Vec::new();
    let mut cur: Vec<String> = Vec::new();
    for token in tokens {
        let mut candidate = cur.clone();
        candidate.push(token.clone());
        if candidate.len() <= MAX_TOKENS_PER_LINE && !too_long(&candidate) {
            cur = candidate;
            continue;
        }
        let alone = vec![token.clone()];
        if too_long(&alone) {
            continue;
        }
        if !cur.is_empty() {
            out.push(make(&cur));
        }
        cur = alone;
    }
    if !cur.is_empty() {
        out.push(make(&cur));
    }
    out
}

/// ISUPPORT value escaping: `\xHH` for space, `\`, `=` and ASCII control characters.
pub fn escape_value(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for c in v.chars() {
        if matches!(c, ' ' | '\\' | '=') || c.is_ascii_control() {
            out.push_str(&format!("\\x{:02X}", u32::from(c)));
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::line::{MAX_BODY_BYTES, parse};

    /// Only ban exceptions switched, as `b`.
    fn ex(b: bool) -> NetFeatures {
        NetFeatures {
            ban_exceptions: b,
            ..NetFeatures::default()
        }
    }

    fn wire(line: &IrcLine) -> String {
        String::from_utf8(line.format().expect("format")).expect("utf8")
    }

    /// IRCu's `send_supported` lines (`include/supported.h` `FEATURES1`, `FEATURES2`), then ircu3's `TARGMAX`.
    #[test]
    fn lines_golden_are_ircu_shaped() {
        let lines: Vec<String> = isupport_lines("irc.example.net", "me", "ircu3net", ex(false), 12)
            .iter()
            .map(wire)
            .collect();
        assert_eq!(
            lines,
            [
                ":irc.example.net 005 me WHOX WALLCHOPS WALLVOICES USERIP CPRIVMSG CNOTICE SILENCE=25 MODES=6 \
                 MAXCHANNELS=10 MAXBANS=100 NICKLEN=12 :are supported by this server\r\n",
                ":irc.example.net 005 me MAXNICKLEN=15 TOPICLEN=160 AWAYLEN=160 KICKLEN=160 CHANNELLEN=200 \
                 MAXCHANNELLEN=200 CHANTYPES=# PREFIX=(ov)@+ STATUSMSG=@+ CHANMODES=b,k,l,imnpstrDdRcCuMZ \
                 CASEMAPPING=rfc1459 NETWORK=ircu3net CLIENTTAGDENY=* :are supported by this server\r\n",
                ":irc.example.net 005 me TARGMAX=PRIVMSG:20,NOTICE:20,TAGMSG:20 :are supported by this server\r\n",
            ]
        );
    }

    /// With ban exceptions: `CHANMODES=be,…`, and `EXCEPTS=e MAXLIST=e:100` on ircu3's own line.
    #[test]
    fn lines_with_ban_exceptions() {
        let lines: Vec<String> = isupport_lines("irc.example.net", "me", "ircu3net", ex(true), 15)
            .iter()
            .map(wire)
            .collect();
        assert_eq!(lines.len(), 3, "{lines:?}");
        assert!(lines[0].contains(" NICKLEN=15 :"), "{}", lines[0]);
        assert!(
            lines[1].contains(" CHANMODES=be,k,l,imnpstrDdRcCuMZ "),
            "{}",
            lines[1]
        );
        assert_eq!(
            lines[2],
            ":irc.example.net 005 me EXCEPTS=e MAXLIST=e:100 TARGMAX=PRIVMSG:20,NOTICE:20,TAGMSG:20 \
             :are supported by this server\r\n"
        );
    }

    /// The IRCv3 extras add their tokens to the third line, before `TARGMAX`, only when switched on: `BOT=B`
    /// (<https://ircv3.net/specs/extensions/bot-mode>), `MONITOR=100` (<https://ircv3.net/specs/extensions/monitor>),
    /// `NAMELEN=50` (`setname`: "servers MUST include a `NAMELEN` token", IRCu's `REALLEN` 50).
    #[test]
    fn ircv3_extras_add_their_tokens_when_on() {
        let all = NetFeatures {
            ban_exceptions: false,
            setname: true,
            bot_mode: true,
            monitor: true,
            standard_replies: true,
            sts: true,
            opmode: false,
        };
        let groups = token_groups("n", all, 12);
        assert_eq!(
            groups[2].join(" "),
            "BOT=B MONITOR=100 NAMELEN=50 TARGMAX=PRIVMSG:20,NOTICE:20,TAGMSG:20"
        );
        assert_eq!(groups[..2], token_groups("n", ex(false), 12)[..2]);
    }

    /// A network name too long for IRCu's second line moves to a line of its own; nothing is lost.
    #[test]
    fn long_network_name_still_fits() {
        let lines = isupport_lines("irc.example.net", "me", &"n".repeat(300), ex(true), 12);
        for l in &lines {
            assert!(l.format().expect("fits").len() <= MAX_BODY_BYTES);
        }
        assert_eq!(
            lines.iter().map(|l| l.params.len() - 2).sum::<usize>(),
            tokens("n", ex(true), 12).len()
        );
    }

    #[test]
    fn at_most_13_tokens_per_line_in_order() {
        let many: Vec<String> = (0..40).map(|i| format!("T{i}")).collect();
        let lines = rpl_isupport("s", "me", &many);
        assert_eq!(lines.len(), 4);
        let mut seen = Vec::new();
        for l in &lines {
            // nick + tokens + text
            let toks = &l.params[1..l.params.len() - 1];
            assert!(toks.len() <= MAX_TOKENS_PER_LINE);
            assert_eq!(l.params.last().map(String::as_str), Some(ISUPPORT_TEXT));
            seen.extend(toks.iter().cloned());
        }
        assert_eq!(seen, many);
        assert_eq!(
            lines.iter().map(|l| l.params.len() - 2).collect::<Vec<_>>(),
            [13, 13, 13, 1]
        );
    }

    #[test]
    fn splits_on_512_bytes() {
        let long: Vec<String> = (0..13)
            .map(|i| format!("TOKEN{i}={}", "v".repeat(60)))
            .collect();
        let lines = rpl_isupport("irc.example.net", "somenick", &long);
        assert!(lines.len() >= 2);
        let mut seen = Vec::new();
        for l in &lines {
            let w = l.format().expect("fits");
            assert!(w.len() <= MAX_BODY_BYTES);
            assert!(w.ends_with(b" :are supported by this server\r\n"));
            seen.extend(l.params[1..l.params.len() - 1].iter().cloned());
        }
        assert_eq!(seen, long);
        // Packed: the first line could not take the next token.
        let first = lines[0].format().expect("fits").len();
        let next = &lines[1].params[1];
        assert!(first + 1 + next.len() > MAX_BODY_BYTES);
    }

    #[test]
    fn oversized_token_is_left_out() {
        let toks = vec!["A=1".to_string(), "X".repeat(600), "B=2".to_string()];
        let lines: Vec<String> = rpl_isupport("s", "me", &toks).iter().map(wire).collect();
        assert_eq!(
            lines,
            [":s 005 me A=1 B=2 :are supported by this server\r\n"]
        );
    }

    #[test]
    fn network_value_is_escaped() {
        assert_eq!(escape_value("My Net"), "My\\x20Net");
        assert_eq!(escape_value("a=b\\c"), "a\\x3Db\\x5Cc");
        assert_eq!(escape_value("x\r\n\0"), "x\\x0D\\x0A\\x00");
        let lines = isupport_lines("s", "me", "Evil Net :x\r\nQUIT", ex(false), 12);
        let w = lines
            .iter()
            .map(wire)
            .find(|w| w.contains("NETWORK="))
            .expect("NETWORK line");
        assert!(w.contains(" CASEMAPPING=rfc1459 NETWORK=Evil\\x20Net\\x20:x\\x0D\\x0AQUIT "));
        assert_eq!(w.matches('\n').count(), 1);
        let back = parse(w.as_bytes()).expect("parse");
        assert!(
            back.params
                .contains(&"NETWORK=Evil\\x20Net\\x20:x\\x0D\\x0AQUIT".to_string())
        );
    }

    #[test]
    fn empty_token_list_gives_no_lines() {
        assert!(rpl_isupport("s", "me", &[]).is_empty());
    }
}
