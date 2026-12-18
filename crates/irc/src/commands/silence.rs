//! `SILENCE [<nick> | {+|-}[~]<mask>[,…]]` — IRCu `m_silence.c` `m_silence` (line 281): lists or edits the silence
//! list.
//!
//! Without a parameter, or with a visible user's
//! nick: `271 <nick> <entry>` per entry when the user is the client itself or a channel service (`+k`), then `272
//! <nick> :End of Silence List`. Otherwise the parameter is a comma-separated list of changes (at most `MAXPARA` 15;
//! `+` or nothing adds, `-` removes, `~` marks an exception), each mask normalised by `pretty_mask`
//! (`apply_silence`); an IP mask wider than `/16` (IPv4) or `/32` (IPv6) is `520 <mask> :Mask is too wide`. The
//! changes go through IRCu's `apply_ban` and the `MAXSILES` (25) and byte limits (`ircu3_core::silence::update`):
//! `511 <mask> :Your silence list is full` per addition refused, then the echo `:<me> SILENCE <+|-><entry>,…` of what
//! changed (lines of at most 400 bytes of entries, as IRCu) and a `UserSilence` inject with the same changes, which
//! apply works out the same way on every node.
//!
//! The list is replicated: the target's server checks it when delivering a PRIVMSG/NOTICE/TAGMSG
//! (`server/delivery.rs`), the sender's server too and for INVITE (`m_invite.c` 145).

use ircu3_core::event::SilenceChange;
use ircu3_core::ipmask;
use ircu3_core::rules;
use ircu3_core::silence::update;
use ircu3_node::io::InjectOp;

use crate::commands::common::Ctx;
use crate::commands::mode::pretty_mask;
use crate::line::IrcLine;
use crate::numeric;
use crate::render::user_prefix;
use crate::server::{ConnId, Server};

/// `271 RPL_SILELIST`.
pub(crate) const RPL_SILELIST: &str = "271";
/// `272 RPL_ENDOFSILELIST`.
pub(crate) const RPL_ENDOFSILELIST: &str = "272";
/// `511 ERR_SILELISTFULL`.
pub(crate) const ERR_SILELISTFULL: &str = "511";
/// `520 ERR_MASKTOOWIDE`.
pub(crate) const ERR_MASKTOOWIDE: &str = "520";

/// IRCu's `MAXPARA`: `forward_silences` takes at most this many changes.
const MAX_CHANGES: usize = 15;

/// IRCu packs the echo into lines of at most this many bytes of entries (`m_silence.c` 182).
const ECHO_BYTES: usize = 400;

/// `SILENCE`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    let Some(cx) = Ctx::of(server, conn) else {
        return;
    };
    let param = line.params.first().map(String::as_str).unwrap_or_default();
    if param.is_empty() {
        list(server, conn, &cx, cx.me);
        return;
    }
    if let Some(sid) = server.find_user(param) {
        list(server, conn, &cx, sid);
        return;
    }
    edit(server, conn, &cx, param);
}

/// `271`s of `sid`'s list (only the client's own or a channel service's), then `272`.
fn list(server: &mut Server, conn: ConnId, cx: &Ctx, sid: ircu3_core::ids::SessionId) {
    let Some(user) = server.state().users.get(&sid) else {
        return;
    };
    let mut lines: Vec<IrcLine> = Vec::new();
    if sid == cx.me || user.umodes.chserv {
        lines.extend(user.silence.iter().map(|entry| IrcLine {
            trailing: crate::line::Trailing::Never,
            ..numeric::numeric(
                &cx.server,
                RPL_SILELIST,
                &cx.nick,
                vec![user.nick.clone(), entry.clone()],
            )
        }));
    }
    lines.push(cx.text(RPL_ENDOFSILELIST, &[&user.nick], "End of Silence List"));
    server.reply(conn, lines);
}

/// `apply_silence` for one item: the change, or the mask as written for `520` (an IP mask too wide).
fn parse_change(item: &str) -> Result<SilenceChange, String> {
    let (on, rest) = match item.as_bytes().first() {
        Some(b'-') => (false, &item[1..]),
        Some(b'+') => (true, &item[1..]),
        _ => (true, item),
    };
    let (exception, orig) = match rest.strip_prefix('~') {
        Some(m) => (true, m),
        None => (false, rest),
    };
    let mask = pretty_mask(orig);
    let too_wide = mask
        .rsplit_once('@')
        .and_then(|(_, host)| ipmask::ipmask_parse(host))
        .is_some_and(|(m, _)| {
            let min = if ipmask::is_ipv4(&m.addr) { 112 } else { 32 };
            m.bits > 0 && m.bits < min
        });
    if too_wide {
        return Err(orig.to_string());
    }
    let mask = if exception { format!("~{mask}") } else { mask };
    Ok(SilenceChange { mask, on })
}

/// `forward_silences` for the client's own list.
fn edit(server: &mut Server, conn: ConnId, cx: &Ctx, param: &str) {
    let mut lines = Vec::new();
    let mut changes = Vec::new();
    for item in param.split(',').filter(|i| !i.is_empty()).take(MAX_CHANGES) {
        match parse_change(item) {
            Ok(c) => changes.push(c),
            Err(orig) => lines.push(cx.text(ERR_MASKTOOWIDE, &[&orig], "Mask is too wide")),
        }
    }
    let state = server.state();
    let Some(user) = state.users.get(&cx.me) else {
        return;
    };
    let outcome = update(&user.silence, &changes);
    lines.extend(
        outcome
            .full
            .iter()
            .map(|mask| cx.text(ERR_SILELISTFULL, &[mask], "Your silence list is full")),
    );
    let host = rules::displayed_host(user, &rules::settings(state));
    let prefix = user_prefix(&user.nick, &user.ident, &host).unwrap_or_else(|| cx.nick.clone());
    for chunk in echo_chunks(&outcome.echo) {
        lines.push(IrcLine {
            prefix: Some(prefix.clone()),
            command: "SILENCE".to_string(),
            params: vec![chunk],
            ..IrcLine::default()
        });
    }
    let changed = !outcome.echo.is_empty();
    server.reply(conn, lines);
    if changed {
        let op = InjectOp::Silence {
            session: cx.me,
            changes,
        };
        server.inject(conn, &cx.nick, op);
    }
}

/// The echo's entries joined by `,`, a new line before an entry would take a line past [`ECHO_BYTES`].
fn echo_chunks(entries: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for e in entries {
        if !cur.is_empty() && cur.len() + e.len() + 4 > ECHO_BYTES {
            out.push(std::mem::take(&mut cur));
        }
        if !cur.is_empty() {
            cur.push(',');
        }
        cur.push_str(e);
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

#[cfg(test)]
mod tests;
