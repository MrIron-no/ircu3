//! Registration burst numerics: `001`–`004` (the `005` lines are built by `crate::isupport`).

use super::*;

pub const RPL_WELCOME: &str = "001";
pub const RPL_YOURHOST: &str = "002";
pub const RPL_CREATED: &str = "003";
pub const RPL_MYINFO: &str = "004";
pub const RPL_ISUPPORT: &str = "005";

/// 001 `:Welcome to the <network> IRC Network, <nick>`.
pub fn rpl_welcome(server: &str, nick: &str, network: &str) -> IrcLine {
    let text = format!("Welcome to the {network} IRC Network, {nick}");
    with_text(server, RPL_WELCOME, nick, &[], &text)
}

/// 002 `:Your host is <server>, running version <version>`.
pub fn rpl_yourhost(server: &str, nick: &str, version: &str) -> IrcLine {
    let text = format!("Your host is {server}, running version {version}");
    with_text(server, RPL_YOURHOST, nick, &[], &text)
}

/// 003 `:This server was created <created>` (a human-readable date).
pub fn rpl_created(server: &str, nick: &str, created: &str) -> IrcLine {
    let text = format!("This server was created {created}");
    with_text(server, RPL_CREATED, nick, &[], &text)
}

/// 004 `<server> <version> <user modes> <channel modes> <channel modes with a parameter>`.
pub fn rpl_myinfo(
    server: &str,
    nick: &str,
    version: &str,
    user_modes: &str,
    chan_modes: &str,
    chan_modes_with_param: &str,
) -> IrcLine {
    tokens_only(
        server,
        RPL_MYINFO,
        nick,
        owned(&[
            server,
            version,
            user_modes,
            chan_modes,
            chan_modes_with_param,
        ]),
    )
}
