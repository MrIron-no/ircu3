//! Server information numerics: LUSERS, MOTD, VERSION, MAP, LINKS, ADMIN, INFO, TIME.

use super::*;

pub const RPL_MAP: &str = "015";
pub const RPL_MAPEND: &str = "017";
pub const RPL_LUSERCLIENT: &str = "251";
pub const RPL_LUSEROP: &str = "252";
pub const RPL_LUSERUNKNOWN: &str = "253";
pub const RPL_LUSERCHANNELS: &str = "254";
pub const RPL_LUSERME: &str = "255";
pub const RPL_VERSION: &str = "351";
pub const RPL_LINKS: &str = "364";
pub const RPL_ENDOFLINKS: &str = "365";
pub const RPL_MOTD: &str = "372";
pub const RPL_MOTDSTART: &str = "375";
pub const RPL_ENDOFMOTD: &str = "376";
pub const ERR_NOMOTD: &str = "422";
pub const RPL_ADMINME: &str = "256";
pub const RPL_ADMINLOC1: &str = "257";
pub const RPL_ADMINLOC2: &str = "258";
pub const RPL_ADMINEMAIL: &str = "259";
pub const RPL_INFO: &str = "371";
pub const RPL_ENDOFINFO: &str = "374";
pub const RPL_TIME: &str = "391";

/// 251 `:There are <users> users and <invisible> invisible on <servers> servers`.
pub fn rpl_luserclient(
    server: &str,
    nick: &str,
    users: u64,
    invisible: u64,
    servers: u64,
) -> IrcLine {
    let text = format!("There are {users} users and {invisible} invisible on {servers} servers");
    with_text(server, RPL_LUSERCLIENT, nick, &[], &text)
}

/// 252 `<count> :operator(s) online`.
pub fn rpl_luserop(server: &str, nick: &str, count: u64) -> IrcLine {
    let n = count.to_string();
    with_text(server, RPL_LUSEROP, nick, &[&n], "operator(s) online")
}

/// 253 `<count> :unknown connection(s)`.
pub fn rpl_luserunknown(server: &str, nick: &str, count: u64) -> IrcLine {
    let n = count.to_string();
    with_text(
        server,
        RPL_LUSERUNKNOWN,
        nick,
        &[&n],
        "unknown connection(s)",
    )
}

/// 254 `<count> :channels formed`.
pub fn rpl_luserchannels(server: &str, nick: &str, count: u64) -> IrcLine {
    let n = count.to_string();
    with_text(server, RPL_LUSERCHANNELS, nick, &[&n], "channels formed")
}

/// 255 `:I have <clients> clients and <servers> servers`.
pub fn rpl_luserme(server: &str, nick: &str, clients: u64, servers: u64) -> IrcLine {
    let text = format!("I have {clients} clients and {servers} servers");
    with_text(server, RPL_LUSERME, nick, &[], &text)
}

/// 375 `:- <server> Message of the Day - `.
pub fn rpl_motdstart(server: &str, nick: &str) -> IrcLine {
    let text = format!("- {server} Message of the Day - ");
    with_text(server, RPL_MOTDSTART, nick, &[], &text)
}

/// 372 `:- <line>`.
pub fn rpl_motd(server: &str, nick: &str, line: &str) -> IrcLine {
    with_text(server, RPL_MOTD, nick, &[], &format!("- {line}"))
}

/// 376 `:End of /MOTD command.`
pub fn rpl_endofmotd(server: &str, nick: &str) -> IrcLine {
    with_text(server, RPL_ENDOFMOTD, nick, &[], "End of /MOTD command.")
}

/// 422 `:MOTD File is missing`.
pub fn err_nomotd(server: &str, nick: &str) -> IrcLine {
    with_text(server, ERR_NOMOTD, nick, &[], "MOTD File is missing")
}

/// 351 `<version>.<debug level> <server> :<comments>`.
pub fn rpl_version(
    server: &str,
    nick: &str,
    version: &str,
    debug_level: &str,
    comments: &str,
) -> IrcLine {
    let v = format!("{version}.{debug_level}");
    with_text(server, RPL_VERSION, nick, &[&v, server], comments)
}

/// 015 `:<text>`: one line of the mesh map (IRCu's tree line `%s%s%s %s [%u clients]` is replaced by a line of
/// ircu3's link matrix, built by the MAP command).
pub fn rpl_map(server: &str, nick: &str, text: &str) -> IrcLine {
    with_text(server, RPL_MAP, nick, &[], text)
}

/// 017 `:End of /MAP`.
pub fn rpl_mapend(server: &str, nick: &str) -> IrcLine {
    with_text(server, RPL_MAPEND, nick, &[], "End of /MAP")
}

/// 364 `<server> <uplink> :<hops> <info>` (IRCu adds a `P<protocol>` token after the hops; ircu3 has none).
pub fn rpl_links(
    server: &str,
    nick: &str,
    name: &str,
    uplink: &str,
    hops: u32,
    info: &str,
) -> IrcLine {
    with_text(
        server,
        RPL_LINKS,
        nick,
        &[name, uplink],
        &format!("{hops} {info}"),
    )
}

/// 365 `<mask> :End of /LINKS list.`
pub fn rpl_endoflinks(server: &str, nick: &str, mask: &str) -> IrcLine {
    let mask = if mask.is_empty() { "*" } else { mask };
    with_text(server, RPL_ENDOFLINKS, nick, &[mask], "End of /LINKS list.")
}

/// 256 `:Administrative info about <server>`.
pub fn rpl_adminme(server: &str, nick: &str) -> IrcLine {
    let text = format!("Administrative info about {server}");
    with_text(server, RPL_ADMINME, nick, &[], &text)
}

/// 257 `:<location 1>`.
pub fn rpl_adminloc1(server: &str, nick: &str, text: &str) -> IrcLine {
    with_text(server, RPL_ADMINLOC1, nick, &[], text)
}

/// 258 `:<location 2>`.
pub fn rpl_adminloc2(server: &str, nick: &str, text: &str) -> IrcLine {
    with_text(server, RPL_ADMINLOC2, nick, &[], text)
}

/// 259 `:<contact>`.
pub fn rpl_adminemail(server: &str, nick: &str, text: &str) -> IrcLine {
    with_text(server, RPL_ADMINEMAIL, nick, &[], text)
}

/// 371 `:<text>`.
pub fn rpl_info(server: &str, nick: &str, text: &str) -> IrcLine {
    with_text(server, RPL_INFO, nick, &[], text)
}

/// 374 `:End of /INFO list.`
pub fn rpl_endofinfo(server: &str, nick: &str) -> IrcLine {
    with_text(server, RPL_ENDOFINFO, nick, &[], "End of /INFO list.")
}

/// 391 `<server> <unix time> <offset> :<date>`.
pub fn rpl_time(server: &str, nick: &str, unix: i64, offset: i64, date: &str) -> IrcLine {
    let (unix, offset) = (unix.to_string(), offset.to_string());
    with_text(server, RPL_TIME, nick, &[server, &unix, &offset], date)
}
