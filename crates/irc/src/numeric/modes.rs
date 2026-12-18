//! User and channel mode numerics: `221`, `324`, `329`; `355`, `469`, `477`, `396`.

use super::*;

pub const RPL_UMODEIS: &str = "221";
pub const RPL_CHANNELMODEIS: &str = "324";
pub const RPL_CREATIONTIME: &str = "329";

/// 221 `<user modes>` (e.g. `+i`).
pub fn rpl_umodeis(server: &str, nick: &str, modes: &str) -> IrcLine {
    tokens_only(server, RPL_UMODEIS, nick, owned(&[modes]))
}

/// 324 `<channel> <modes> [<params>…]`.
pub fn rpl_channelmodeis(
    server: &str,
    nick: &str,
    channel: &str,
    modes: &str,
    params: &[String],
) -> IrcLine {
    let mut p = vec![channel.to_string(), modes.to_string()];
    p.extend(params.iter().cloned());
    tokens_only(server, RPL_CHANNELMODEIS, nick, p)
}

/// 329 `<channel> <created seconds>`.
pub fn rpl_creationtime(server: &str, nick: &str, channel: &str, created_secs: u64) -> IrcLine {
    tokens_only(
        server,
        RPL_CREATIONTIME,
        nick,
        vec![channel.to_string(), created_secs.to_string()],
    )
}

// ---- Channel modes ----

/// `355 RPL_DELNAMREPLY` (QuakeNet's, in ircu2 `include/numeric.h`): `NAMES -D`, the delayed members.
pub const RPL_DELNAMREPLY: &str = "355";
/// `469 ERR_TLSONLYCHAN`: JOIN of a `+Z` channel without TLS (ircu2 `s_err.c` 973).
pub const ERR_TLSONLYCHAN: &str = "469";
/// `477 ERR_NEEDREGGEDNICK`: JOIN of a `+r` channel without an account (ircu2 `s_err.c` 989).
pub const ERR_NEEDREGGEDNICK: &str = "477";
/// IRCu's `FEAT_URLREG` default (`ircd_features.c` 467), named by [`err_needreggednick`].
pub const URLREG: &str = "http://cservice.undernet.org/live/";

/// 469 `<channel> :Cannot join channel (+Z)`.
pub fn err_tlsonlychan(server: &str, nick: &str, channel: &str) -> IrcLine {
    with_text(
        server,
        ERR_TLSONLYCHAN,
        nick,
        &[channel],
        "Cannot join channel (+Z)",
    )
}

/// 477 `<channel> :Cannot join channel (+r): this channel requires authentication -- you can obtain an account from
/// <URLREG>`.
pub fn err_needreggednick(server: &str, nick: &str, channel: &str) -> IrcLine {
    let text = format!(
        "Cannot join channel (+r): this channel requires authentication -- you can obtain an account from {URLREG}"
    );
    with_text(server, ERR_NEEDREGGEDNICK, nick, &[channel], &text)
}

/// 355 `<symbol> <channel> :<names>` (as 353, for `NAMES -D`).
pub fn rpl_delnamreply(
    server: &str,
    nick: &str,
    symbol: char,
    channel: &str,
    names: &str,
) -> IrcLine {
    IrcLine {
        trailing: Trailing::Always,
        ..numeric(
            server,
            RPL_DELNAMREPLY,
            nick,
            vec![symbol.to_string(), channel.to_string(), names.to_string()],
        )
    }
}

// ---- User modes ----

/// `396 RPL_HOSTHIDDEN`: the client's host is now hidden (`+x` with an account, ircu2 `s_user.c` `hide_hostmask`).
pub const RPL_HOSTHIDDEN: &str = "396";

/// 396 `<host> :is now your hidden host`.
pub fn rpl_hosthidden(server: &str, nick: &str, host: &str) -> IrcLine {
    with_text(
        server,
        RPL_HOSTHIDDEN,
        nick,
        &[host],
        "is now your hidden host",
    )
}
