//! `SETNAME:<realname>` — IRCv3 `setname` (<https://ircv3.net/specs/extensions/setname>),; no ircu2
//! branch has it, so it is opt-in: only while the signed network config has `features.setname`, else
//! `421` as any unknown command.
//!
//! `461` without a parameter. A realname that is empty, longer than `NAMELEN` (IRCu's `REALLEN`, 50 bytes) or holds a
//! control character is refused with `FAIL SETNAME INVALID_REALNAME :Realname is not valid`. Otherwise a `Realname`
//! inject; the change is shown by the view diff, as `:<nick>!<user>@<host> SETNAME :<realname>` to the client itself
//! and to the users of its channels, each only with the `setname` capability (`render.rs`). A client without the
//! capability gets no reply at all ("the server SHOULD handle it silently, with no response"), not even a `FAIL`.
//!
//! State: `InjectOp::Realname`, applied by core `apply_user::realname` (`UserRealname`).

use ircu3_core::rules;
use ircu3_node::io::InjectOp;

use crate::caps::Cap;
use crate::commands::common::{names, not_implemented};
use crate::isupport::NAMELEN;
use crate::line::IrcLine;
use crate::numeric;
use crate::server::{ConnId, Server};

/// `FAIL SETNAME INVALID_REALNAME`'s text (the spec's).
pub(crate) const INVALID_REALNAME_TEXT: &str = "Realname is not valid";

/// `SETNAME`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    let state = server.state();
    if !rules::features(state).setname {
        not_implemented(server, conn, line);
        return;
    }
    let (s, me) = names(server, conn);
    let Some(session) = server.session_of(conn) else {
        return;
    };
    let cap = server
        .client(conn)
        .is_some_and(|c| c.caps().has(Cap::Setname));
    let Some(realname) = line.params.first() else {
        server.reply(conn, vec![numeric::err_needmoreparams(&s, &me, "SETNAME")]);
        return;
    };
    if !valid_realname(realname) {
        if cap {
            server.reply(conn, vec![invalid_realname(&s)]);
        }
        return;
    }
    server.inject(
        conn,
        "SETNAME",
        InjectOp::Realname {
            session,
            realname: realname.clone(),
        },
    );
}

/// 1 to [`NAMELEN`] bytes without control characters.
fn valid_realname(realname: &str) -> bool {
    (1..=NAMELEN).contains(&realname.len()) && !realname.chars().any(char::is_control)
}

/// `:<server> FAIL SETNAME INVALID_REALNAME :Realname is not valid`.
fn invalid_realname(server: &str) -> IrcLine {
    let mut line = IrcLine {
        prefix: Some(server.to_string()),
        command: "FAIL".to_string(),
        params: vec!["SETNAME".to_string(), "INVALID_REALNAME".to_string()],
        ..IrcLine::default()
    };
    numeric::push_text(&mut line, INVALID_REALNAME_TEXT);
    line
}

#[cfg(test)]
mod tests;
