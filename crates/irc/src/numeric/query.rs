//! Query numerics: AWAY, USERHOST, ISON, WHOIS, WHO and WHOX, LIST, WHOWAS.

use super::*;

pub const RPL_AWAY: &str = "301";
pub const RPL_USERHOST: &str = "302";
pub const RPL_ISON: &str = "303";
pub const RPL_UNAWAY: &str = "305";
pub const RPL_NOWAWAY: &str = "306";
pub const RPL_WHOISUSER: &str = "311";
pub const RPL_WHOISSERVER: &str = "312";
pub const RPL_WHOISOPERATOR: &str = "313";
/// IRCv3 bot mode.
pub const RPL_WHOISBOT: &str = "335";
pub const RPL_ENDOFWHO: &str = "315";
pub const RPL_ENDOFWHOIS: &str = "318";
pub const RPL_WHOISCHANNELS: &str = "319";
pub const RPL_LISTSTART: &str = "321";
pub const RPL_LIST: &str = "322";
pub const RPL_LISTEND: &str = "323";
pub const RPL_WHOISACCOUNT: &str = "330";
pub const RPL_WHOREPLY: &str = "352";
pub const RPL_WHOWASUSER: &str = "314";
pub const RPL_WHOISIDLE: &str = "317";
pub const RPL_WHOISWEBIRC: &str = "320";
pub const RPL_WHOISACTUALLY: &str = "338";
pub const RPL_LISTUSAGE: &str = "334";
pub const RPL_WHOSPCRPL: &str = "354";
pub const RPL_ENDOFWHOWAS: &str = "369";
pub const ERR_WASNOSUCHNICK: &str = "406";
pub const RPL_WHOISSECURE: &str = "671";

/// 301 `<target> :<away message>`.
pub fn rpl_away(server: &str, nick: &str, target: &str, message: &str) -> IrcLine {
    with_text(server, RPL_AWAY, nick, &[target], message)
}

/// 305 `:You are no longer marked as being away`.
pub fn rpl_unaway(server: &str, nick: &str) -> IrcLine {
    with_text(
        server,
        RPL_UNAWAY,
        nick,
        &[],
        "You are no longer marked as being away",
    )
}

/// 306 `:You have been marked as being away`.
pub fn rpl_nowaway(server: &str, nick: &str) -> IrcLine {
    with_text(
        server,
        RPL_NOWAWAY,
        nick,
        &[],
        "You have been marked as being away",
    )
}

/// One USERHOST entry, as IRCu's `userhost_formatter`: `<nick>[*]=<+|-><user>@<host>` (`*` for an IRC operator, `-`
/// if away).
pub fn userhost_entry(nick: &str, oper: bool, away: bool, user: &str, host: &str) -> String {
    let star = if oper { "*" } else { "" };
    let sign = if away { '-' } else { '+' };
    format!("{nick}{star}={sign}{user}@{host}")
}

/// Most entries one `302` carries (IRCu's `USERHOST` limit).
pub const USERHOST_MAX_ENTRIES: usize = 5;

/// 302 `:<entry> <entry>…` (entries from [`userhost_entry`], at most 5 as IRCu; empty text if none found).
pub fn rpl_userhost(server: &str, nick: &str, entries: &[String]) -> Vec<IrcLine> {
    let entries = &entries[..entries.len().min(USERHOST_MAX_ENTRIES)];
    packed(server, RPL_USERHOST, nick, &[], entries, false, true)
}

/// 303 `:<nick> <nick> … ` (each nick followed by a space, as IRCu; empty text if none online), split to fit.
pub fn rpl_ison(server: &str, nick: &str, online: &[String]) -> Vec<IrcLine> {
    packed(server, RPL_ISON, nick, &[], online, true, true)
}

/// 311 `<target> <user> <host> * :<realname>`.
pub fn rpl_whoisuser(
    server: &str,
    nick: &str,
    target: &str,
    user: &str,
    host: &str,
    realname: &str,
) -> IrcLine {
    with_text(
        server,
        RPL_WHOISUSER,
        nick,
        &[target, user, host, "*"],
        realname,
    )
}

/// 312 `<target> <server name> :<server info>`.
pub fn rpl_whoisserver(
    server: &str,
    nick: &str,
    target: &str,
    target_server: &str,
    info: &str,
) -> IrcLine {
    with_text(
        server,
        RPL_WHOISSERVER,
        nick,
        &[target, target_server],
        info,
    )
}

/// 319 `<target> :<chan> <chan> … ` (each entry, e.g. `@#c`, followed by a space as IRCu), split to fit; no line for
/// no channels.
pub fn rpl_whoischannels(
    server: &str,
    nick: &str,
    target: &str,
    channels: &[String],
) -> Vec<IrcLine> {
    packed(
        server,
        RPL_WHOISCHANNELS,
        nick,
        &[target],
        channels,
        true,
        false,
    )
}

/// 330 `<target> <account> :is logged in as`.
/// 313 `<target> :is an IRC Operator`.
pub fn rpl_whoisoperator(server: &str, nick: &str, target: &str) -> IrcLine {
    with_text(
        server,
        RPL_WHOISOPERATOR,
        nick,
        &[target],
        "is an IRC Operator",
    )
}

/// 335 `<target> :is a Bot on <network>` (IRCv3 bot mode `RPL_WHOISBOT`, the spec's example text).
pub fn rpl_whoisbot(server: &str, nick: &str, target: &str, network: &str) -> IrcLine {
    with_text(
        server,
        RPL_WHOISBOT,
        nick,
        &[target],
        &format!("is a Bot on {network}"),
    )
}

pub fn rpl_whoisaccount(server: &str, nick: &str, target: &str, account: &str) -> IrcLine {
    with_text(
        server,
        RPL_WHOISACCOUNT,
        nick,
        &[target, account],
        "is logged in as",
    )
}

/// 318 `<target> :End of /WHOIS list.`
pub fn rpl_endofwhois(server: &str, nick: &str, target: &str) -> IrcLine {
    with_text(
        server,
        RPL_ENDOFWHOIS,
        nick,
        &[target],
        "End of /WHOIS list.",
    )
}

/// One WHO reply in IRCu's default format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WhoReply<'a> {
    /// A channel the user shares with the asker, or `None` (`*`).
    pub channel: Option<&'a str>,
    pub user: &'a str,
    pub host: &'a str,
    pub server: &'a str,
    pub nick: &'a str,
    /// `H`/`G` (here/gone), then `*` for an operator, then `@`/`+` for channel status.
    pub flags: &'a str,
    pub hops: u32,
    pub realname: &'a str,
}

/// 352 `<channel|*> <user> <host> <server> <nick> <flags> :<hops> <realname>`.
pub fn rpl_whoreply(server: &str, nick: &str, who: &WhoReply) -> IrcLine {
    with_text(
        server,
        RPL_WHOREPLY,
        nick,
        &[
            who.channel.unwrap_or("*"),
            who.user,
            who.host,
            who.server,
            who.nick,
            who.flags,
        ],
        &format!("{} {}", who.hops, who.realname),
    )
}

/// 315 `<mask> :End of /WHO list.` (`*` for an empty mask, as IRCu).
pub fn rpl_endofwho(server: &str, nick: &str, mask: &str) -> IrcLine {
    let mask = if mask.is_empty() { "*" } else { mask };
    with_text(server, RPL_ENDOFWHO, nick, &[mask], "End of /WHO list.")
}

/// 321 `Channel :Users  Name` (two spaces, as IRCu).
pub fn rpl_liststart(server: &str, nick: &str) -> IrcLine {
    with_text(server, RPL_LISTSTART, nick, &["Channel"], "Users  Name")
}

/// 322 `<channel> <users> :<topic>`.
pub fn rpl_list(server: &str, nick: &str, channel: &str, users: u64, topic: &str) -> IrcLine {
    let n = users.to_string();
    with_text(server, RPL_LIST, nick, &[channel, &n], topic)
}

/// 323 `:End of /LIST`.
pub fn rpl_listend(server: &str, nick: &str) -> IrcLine {
    with_text(server, RPL_LISTEND, nick, &[], "End of /LIST")
}

/// 354 `<fields…>`: a WHOX reply (`whocmds.c` `do_who` with fields). `tokens` are the fields before the realname;
/// `realname` (WHOX `r`) is written last with `:`, and the line has no trailing parameter without it.
pub fn rpl_whospcrpl(
    server: &str,
    nick: &str,
    tokens: Vec<String>,
    realname: Option<&str>,
) -> IrcLine {
    match realname {
        Some(r) => {
            let mut line = numeric(server, RPL_WHOSPCRPL, nick, tokens);
            push_text(&mut line, r);
            line
        }
        None => tokens_only(server, RPL_WHOSPCRPL, nick, tokens),
    }
}

/// 317 `<target> <idle> <signon> :seconds idle, signon time`.
pub fn rpl_whoisidle(server: &str, nick: &str, target: &str, idle: i64, signon: i64) -> IrcLine {
    let (idle, signon) = (idle.to_string(), signon.to_string());
    with_text(
        server,
        RPL_WHOISIDLE,
        nick,
        &[target, &idle, &signon],
        "seconds idle, signon time",
    )
}

/// 320 `<target> :is connected via <description>` (`s_err.c` 675, `RPL_WHOISWEBIRC`).
pub fn rpl_whoiswebirc(server: &str, nick: &str, target: &str, description: &str) -> IrcLine {
    with_text(
        server,
        RPL_WHOISWEBIRC,
        nick,
        &[target],
        &format!("is connected via {description}"),
    )
}

/// 338 `<target> <user>@<real host> <ip> :Actual user@host, Actual IP` (`s_err.c` 711, `RPL_WHOISACTUALLY`).
pub fn rpl_whoisactually(
    server: &str,
    nick: &str,
    target: &str,
    user: &str,
    host: &str,
    ip: &str,
) -> IrcLine {
    let userhost = format!("{user}@{host}");
    with_text(
        server,
        RPL_WHOISACTUALLY,
        nick,
        &[target, &userhost, ip],
        "Actual user@host, Actual IP",
    )
}

/// 671 `<target> :is using a secure connection`. ircu2 appends ` (secure network path)` when every server link between
/// the asker and the target is TLS (`m_whois.c` 213, `is_secure_path`); every mesh link is mutual TLS, so the suffix would
/// always hold and ircu3 leaves it out.
pub fn rpl_whoissecure(server: &str, nick: &str, target: &str) -> IrcLine {
    with_text(
        server,
        RPL_WHOISSECURE,
        nick,
        &[target],
        "is using a secure connection",
    )
}

/// 334 `:<text>`: one line of LIST's usage.
pub fn rpl_listusage(server: &str, nick: &str, text: &str) -> IrcLine {
    with_text(server, RPL_LISTUSAGE, nick, &[], text)
}

/// 314 `<target> <user> <host> * :<realname>`.
pub fn rpl_whowasuser(
    server: &str,
    nick: &str,
    target: &str,
    user: &str,
    host: &str,
    realname: &str,
) -> IrcLine {
    with_text(
        server,
        RPL_WHOWASUSER,
        nick,
        &[target, user, host, "*"],
        realname,
    )
}

/// 369 `<nicks> :End of WHOWAS`.
pub fn rpl_endofwhowas(server: &str, nick: &str, target: &str) -> IrcLine {
    with_text(server, RPL_ENDOFWHOWAS, nick, &[target], "End of WHOWAS")
}

/// 406 `<nick> :There was no such nickname`.
pub fn err_wasnosuchnick(server: &str, nick: &str, target: &str) -> IrcLine {
    with_text(
        server,
        ERR_WASNOSUCHNICK,
        nick,
        &[target],
        "There was no such nickname",
    )
}
