//! Ban and exception list numerics (`367` `368` `348` `349`), and the G-line, jupe and connection-refusal numerics of
//!  (`280`-`283`, `464`, `465`, `512`, `514`, `515`, `518`-`520`), worded as IRCu's `s_err.c`.

use super::*;

pub const RPL_EXCEPTLIST: &str = "348";
pub const RPL_ENDOFEXCEPTLIST: &str = "349";
pub const RPL_BANLIST: &str = "367";
pub const RPL_ENDOFBANLIST: &str = "368";
pub const RPL_GLIST: &str = "280";
pub const RPL_ENDOFGLIST: &str = "281";
pub const RPL_JUPELIST: &str = "282";
pub const RPL_ENDOFJUPELIST: &str = "283";
pub const ERR_PASSWDMISMATCH: &str = "464";
pub const ERR_YOUREBANNEDCREEP: &str = "465";
pub const ERR_NOSUCHGLINE: &str = "512";
pub const ERR_NOSUCHJUPE: &str = "514";
pub const ERR_BADEXPIRE: &str = "515";
pub const ERR_LONGMASK: &str = "518";
pub const ERR_TOOMANYUSERS: &str = "519";
pub const ERR_MASKTOOWIDE: &str = "520";

/// 280 `<user>[@<host>] <expire> <lastmod> <lifetime> * <+|-> :<reason>` (`RPL_GLIST`; times in seconds). IRCu's
/// server field (its name for a local G-line) and local state marker (`>`/`<`) have no ircu3 counterpart: G-lines are
/// network-wide, so the field is always `*` and the marker empty.
pub fn rpl_glist(server: &str, nick: &str, entry: &GlineEntry<'_>) -> IrcLine {
    let tokens = [
        entry.mask.to_string(),
        entry.expire.to_string(),
        entry.lastmod.to_string(),
        entry.lifetime.to_string(),
        "*".to_string(),
        (if entry.active { "+" } else { "-" }).to_string(),
    ];
    let tokens: Vec<&str> = tokens.iter().map(String::as_str).collect();
    with_text(server, RPL_GLIST, nick, &tokens, entry.reason)
}

/// One G-line as `280` and `247` show it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlineEntry<'a> {
    /// `user@host`, or the channel or `$R` mask.
    pub mask: String,
    pub expire: u64,
    pub lastmod: u64,
    pub lifetime: u64,
    pub active: bool,
    pub reason: &'a str,
}

/// 281 `:End of G-line List`.
pub fn rpl_endofglist(server: &str, nick: &str) -> IrcLine {
    with_text(server, RPL_ENDOFGLIST, nick, &[], "End of G-line List")
}

/// 282 `<server> <expire> <server|*> <+|-> :<reason>` (`RPL_JUPELIST`; the expiry in seconds).
pub fn rpl_jupelist(
    server: &str,
    nick: &str,
    juped: &str,
    expire: u64,
    scope: &str,
    active: bool,
    reason: &str,
) -> IrcLine {
    let expire = expire.to_string();
    let flag = if active { "+" } else { "-" };
    with_text(
        server,
        RPL_JUPELIST,
        nick,
        &[juped, &expire, scope, flag],
        reason,
    )
}

/// 283 `:End of Jupe List`.
pub fn rpl_endofjupelist(server: &str, nick: &str) -> IrcLine {
    with_text(server, RPL_ENDOFJUPELIST, nick, &[], "End of Jupe List")
}

/// 464 `:Password Incorrect`.
pub fn err_passwdmismatch(server: &str, nick: &str) -> IrcLine {
    with_text(server, ERR_PASSWDMISMATCH, nick, &[], "Password Incorrect")
}

/// 465 `:<text>` (`ERR_YOUREBANNEDCREEP` sent `SND_EXPLICIT`: the G-line reason).
pub fn err_yourebannedcreep(server: &str, nick: &str, text: &str) -> IrcLine {
    with_text(server, ERR_YOUREBANNEDCREEP, nick, &[], text)
}

/// 512 `<mask> :No such gline`; an empty mask is written as nothing, as IRCu's ([`Trailing::AlwaysEmptyMiddle`]).
pub fn err_nosuchgline(server: &str, nick: &str, mask: &str) -> IrcLine {
    let line = with_text(server, ERR_NOSUCHGLINE, nick, &[mask], "No such gline");
    if mask.is_empty() {
        // IRCu's `m_gline` (`m_gline.c` 654-655) sends it with an empty mask: two spaces before the text.
        return IrcLine {
            trailing: Trailing::AlwaysEmptyMiddle,
            ..line
        };
    }
    line
}

/// 514 `<server> :No such jupe`.
pub fn err_nosuchjupe(server: &str, nick: &str, juped: &str) -> IrcLine {
    with_text(server, ERR_NOSUCHJUPE, nick, &[juped], "No such jupe")
}

/// 515 `<expire> :Bad expire time` (the absolute expiry IRCu computed, or the operator's word when it is no number).
pub fn err_badexpire(server: &str, nick: &str, expire: &str) -> IrcLine {
    with_text(server, ERR_BADEXPIRE, nick, &[expire], "Bad expire time")
}

/// 518 `:Mask is too long`.
pub fn err_longmask(server: &str, nick: &str) -> IrcLine {
    with_text(server, ERR_LONGMASK, nick, &[], "Mask is too long")
}

/// 519 `<count> :Too many users affected by mask`.
pub fn err_toomanyusers(server: &str, nick: &str, count: usize) -> IrcLine {
    let count = count.to_string();
    with_text(
        server,
        ERR_TOOMANYUSERS,
        nick,
        &[&count],
        "Too many users affected by mask",
    )
}

/// 520 `<mask> :Mask is too wide`.
pub fn err_masktoowide(server: &str, nick: &str, mask: &str) -> IrcLine {
    with_text(server, ERR_MASKTOOWIDE, nick, &[mask], "Mask is too wide")
}

/// 367 `<channel> <mask> [<set_by> <set_at seconds>]`.
pub fn rpl_banlist(
    server: &str,
    nick: &str,
    channel: &str,
    mask: &str,
    set: Option<(&str, u64)>,
) -> IrcLine {
    let mut p = vec![channel.to_string(), mask.to_string()];
    if let Some((by, at)) = set {
        p.push(by.to_string());
        p.push(at.to_string());
    }
    tokens_only(server, RPL_BANLIST, nick, p)
}

/// 367 for a full ban entry, as IRCu (`%s %s %s %Tu`): `<channel> <mask> <set_by> <set_at seconds>`. A setter that
/// cannot be one parameter (peer-supplied, stored verbatim) is left out with the time, so the mask is still listed.
pub fn rpl_banlist_entry(server: &str, nick: &str, channel: &str, entry: &ListEntry) -> IrcLine {
    let set =
        is_token(&entry.set_by).then_some((entry.set_by.as_str(), entry.set_at.wall_ms / 1000));
    rpl_banlist(server, nick, channel, &entry.mask, set)
}

/// 368 `<channel> :End of Channel Ban List`.
pub fn rpl_endofbanlist(server: &str, nick: &str, channel: &str) -> IrcLine {
    with_text(
        server,
        RPL_ENDOFBANLIST,
        nick,
        &[channel],
        "End of Channel Ban List",
    )
}

/// 348 `<channel> <mask>`.
pub fn rpl_exceptlist(server: &str, nick: &str, channel: &str, mask: &str) -> IrcLine {
    tokens_only(server, RPL_EXCEPTLIST, nick, owned(&[channel, mask]))
}

/// 349 `<channel> :End of Channel Exception List`.
pub fn rpl_endofexceptlist(server: &str, nick: &str, channel: &str) -> IrcLine {
    with_text(
        server,
        RPL_ENDOFEXCEPTLIST,
        nick,
        &[channel],
        "End of Channel Exception List",
    )
}
