//! `PING <origin> <server>` of a registered client — IRCu `m_ping.c` `m_ping` (line 159) and `mo_ping` (line 178).
//!
//! The connection answers every `PING` itself (`conn.rs`) unless it names another server; only that form gets here.
//! A user who is not an operator is answered here all the same (`m_ping` ignores the destination). An operator's
//! origin is cut at 64 bytes, and the destination is looked up by name (`FindServer`: a visible mesh member or a P10
//! server, no masks and no nicks): `402` if there is none, else that server answers `PONG <server> :<origin>` over
//! the mesh's query frames ([`crate::remote::ServerQuery::Ping`]) or, for a P10 server, over the border's link.

use ircu3_core::rules::casefold_rfc1459;

use crate::conn::pong;
use crate::line::IrcLine;
use crate::numeric;
use crate::remote::{P10Query, RemoteRequest, ServerQuery};
use crate::server::{ConnId, Server};

/// IRCu's limit on the origin of an operator's `PING` ("historically, the text here was truncated to 64 bytes").
pub(crate) const MAX_ORIGIN: usize = 64;

/// `PING <origin> <server>`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    let s = server.config().server_name.clone();
    let nick = server.nick_of(conn).to_string();
    let (Some(origin), Some(to)) = (line.params.first(), line.params.get(1)) else {
        server.reply(conn, vec![pong(&s, &nick, &line.params)]);
        return;
    };
    if !server.is_oper(conn) {
        server.reply(conn, vec![pong(&s, &nick, &line.params)]);
        return;
    }
    let origin = cut(origin, MAX_ORIGIN).to_string();
    let query = ServerQuery::Ping {
        origin: origin.clone(),
    };
    let folded = casefold_rfc1459(to);
    let me = server.node().origin().server;
    let member = server
        .linked_servers()
        .iter()
        .copied()
        .chain(std::iter::once(me))
        .find(|id| casefold_rfc1459(&server.server_name_of(*id)) == folded);
    match member {
        Some(id) if id == me => server.reply(conn, vec![pong(&s, &nick, &[origin])]),
        Some(id) => {
            if let Some(session) = server.session_of(conn) {
                let request = RemoteRequest::Server {
                    session,
                    nick,
                    query,
                };
                server.remote_query(conn, id, to, &request);
            }
        }
        None => match server.p10_server_named(to).map(|p| p.name.clone()) {
            Some(name) => server.p10_query(conn, &name, P10Query::Server(query)),
            None => server.reply(conn, vec![numeric::err_nosuchserver(&s, &nick, to)]),
        },
    }
}

/// The answer of the server `name` to a `PING` from `origin` (`ms_ping`, then `ms_pong` at the asker's server):
/// `:<name> PONG <name> :<origin>`.
pub(crate) fn report(name: &str, origin: &str) -> Vec<IrcLine> {
    vec![pong(name, "", &[origin.to_string()])]
}

/// `text` cut to at most `max` bytes, at a character boundary.
fn cut(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

#[cfg(test)]
mod tests {
    use super::cut;

    #[test]
    fn the_origin_is_cut_at_a_character_boundary() {
        assert_eq!(cut("abc", 64), "abc");
        assert_eq!(cut(&"x".repeat(70), 64).len(), 64);
        let s = format!("{}é", "x".repeat(63));
        assert_eq!(cut(&s, 64), "x".repeat(63));
    }
}
