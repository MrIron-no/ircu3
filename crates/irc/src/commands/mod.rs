//! Command dispatch for registered clients: one file per command, named after IRCu's
//! `ircd/m_<command>.c`, and [`COMMANDS`], the single table listing every command a registered client can send (as
//! IRCu's `msgtab` in `parse.c`).
//!
//! The connection answers some commands itself before a line gets here (`conn.rs` `ClientConn::on_line`): `CAP`,
//! `AUTHENTICATE`, `PING` (but one naming another server: [`ping`]), `PONG`, and `PASS`/`USER`/`WEBIRC` (`462` once registered); before registration also
//! `NICK`, `USER`, `PASS`, `WEBIRC`, `QUIT` and `HYDRA ATTACH`. Every other line of a registered client goes through
//! [`dispatch`]; a command [`COMMANDS`] does not list gets `421 ERR_UNKNOWNCOMMAND`.
//!
//! IRCu's server-to-server and services commands are dropped without a reply ([`ignore`], IRCu's `m_ignore`); the
//! commands of IRCu that ircu3 does not port (`SETTIME`, `RPING`, `UPING`, `ASLL`, `DESYNCH`, `PROTO`, `HASH`)
//! are unknown (`421`, [`common::not_implemented`]).
//!
//! Shared helpers: [`common`] (channel command context, `hunt_server`, dates, stubs), [`query`] (the query context and
//! visibility rules of WHO/WHOIS/WHOWAS/NAMES/LIST/ISON/USERHOST), [`relay`] (PRIVMSG/NOTICE/TAGMSG), [`servers`]
//! (the mesh model of MAP/LINKS). See `docs/CODEMAP.md` for the full map.

pub(crate) mod admin;
pub(crate) mod away;
pub(crate) mod brb;
pub(crate) mod clearmode;
pub(crate) mod close;
pub(crate) mod cnotice;
pub(crate) mod common;
pub(crate) mod connect;
pub(crate) mod cprivmsg;
pub(crate) mod die;
pub(crate) mod get;
pub(crate) mod gline;
pub(crate) mod help;
pub(crate) mod hydra;
pub(crate) mod ignore;
pub(crate) mod info;
pub(crate) mod invite;
pub(crate) mod ison;
pub(crate) mod join;
pub(crate) mod jupe;
pub(crate) mod kick;
pub(crate) mod kill;
pub(crate) mod links;
pub(crate) mod list;
pub(crate) mod lusers;
pub(crate) mod map;
pub(crate) mod mode;
pub(crate) mod monitor;
pub(crate) mod motd;
pub(crate) mod names;
pub(crate) mod nick;
pub(crate) mod notice;
pub(crate) mod oper;
pub(crate) mod opmode;
pub(crate) mod part;
pub(crate) mod ping;
pub(crate) mod privmsg;
pub(crate) mod privs;
pub(crate) mod query;
pub(crate) mod quit;
pub(crate) mod rehash;
pub(crate) mod relay;
pub(crate) mod reset;
pub(crate) mod restart;
pub(crate) mod servers;
pub(crate) mod set;
pub(crate) mod setname;
pub(crate) mod silence;
pub(crate) mod squit;
pub(crate) mod stats;
pub(crate) mod tagmsg;
pub(crate) mod time;
pub(crate) mod topic;
pub(crate) mod trace;
pub(crate) mod userhost;
pub(crate) mod userip;
pub(crate) mod version;
pub(crate) mod wallchops;
pub(crate) mod wallops;
pub(crate) mod wallusers;
pub(crate) mod wallvoices;
pub(crate) mod who;
pub(crate) mod whois;
pub(crate) mod whowas;

#[cfg(test)]
pub(crate) mod tests;

use crate::line::IrcLine;
use crate::server::{ConnId, Server};

/// A command handler: answers one command of a registered client.
pub(crate) type Handler = fn(&mut Server, ConnId, &IrcLine);

/// Every command of a registered client and its handler, sorted by name. Each entry names its file and the IRCu
/// source it follows.
pub(crate) const COMMANDS: [(&str, Handler); 72] = [
    // ignore.rs ← parse.c m_ignore
    ("ACCOUNT", ignore::handle),
    // admin.rs ← m_admin.c
    ("ADMIN", admin::handle),
    // away.rs ← m_away.c
    ("AWAY", away::handle),
    // brb.rs ← resume spec `draft/resume-0.6` (server/resume.rs)
    (crate::resume::BRB, brb::handle),
    // ignore.rs ← parse.c m_ignore
    ("BURST", ignore::handle),
    // clearmode.rs ← m_clearmode.c
    ("CLEARMODE", clearmode::handle),
    // close.rs ← m_close.c
    ("CLOSE", close::handle),
    // cnotice.rs ← m_cprivmsg.c
    ("CNOTICE", cnotice::handle),
    // ignore.rs ← parse.c m_ignore
    ("CONFIG", ignore::handle),
    // connect.rs ← m_connect.c
    ("CONNECT", connect::handle),
    // cprivmsg.rs ← m_cprivmsg.c
    ("CPRIVMSG", cprivmsg::handle),
    // ignore.rs ← parse.c m_ignore
    ("CREATE", ignore::handle),
    // ignore.rs ← parse.c m_ignore
    ("DESTRUCT", ignore::handle),
    // die.rs ← m_die.c
    ("DIE", die::handle),
    // ignore.rs ← parse.c m_ignore
    ("END_OF_BURST", ignore::handle),
    // ignore.rs ← parse.c m_ignore
    ("EOB_ACK", ignore::handle),
    // ignore.rs ← parse.c m_ignore
    ("ERROR", ignore::handle),
    // get.rs ← m_get.c
    ("GET", get::handle),
    // gline.rs ← m_gline.c
    ("GLINE", gline::handle),
    // help.rs ← m_help.c
    ("HELP", help::handle),
    // hydra.rs ← ircu3's own (server/hydra.rs)
    (crate::hydra::COMMAND, hydra::handle),
    // info.rs ← m_info.c
    ("INFO", info::handle),
    // invite.rs ← m_invite.c
    ("INVITE", invite::handle),
    // ison.rs ← m_ison.c
    ("ISON", ison::handle),
    // join.rs ← m_join.c
    ("JOIN", join::handle),
    // jupe.rs ← m_jupe.c
    ("JUPE", jupe::handle),
    // kick.rs ← m_kick.c
    ("KICK", kick::handle),
    // kill.rs ← m_kill.c
    ("KILL", kill::handle),
    // links.rs ← m_links.c
    ("LINKS", links::handle),
    // list.rs ← m_list.c
    ("LIST", list::handle),
    // lusers.rs ← m_lusers.c
    ("LUSERS", lusers::handle),
    // map.rs ← m_map.c
    ("MAP", map::handle),
    // mode.rs ← m_mode.c (channel.c mode_parse, s_user.c set_user_mode)
    ("MODE", mode::handle),
    // monitor.rs ← IRCv3 MONITOR (no ircu2 source; network feature)
    ("MONITOR", monitor::handle),
    // motd.rs ← m_motd.c
    ("MOTD", motd::handle),
    // names.rs ← m_names.c
    ("NAMES", names::handle),
    // nick.rs ← m_nick.c
    ("NICK", nick::handle),
    // notice.rs ← m_notice.c (relay.rs ← ircd_relay.c)
    ("NOTICE", notice::handle),
    // oper.rs ← m_oper.c (server/oper.rs)
    ("OPER", oper::handle),
    // opmode.rs ← m_opmode.c
    ("OPMODE", opmode::handle),
    // part.rs ← m_part.c
    ("PART", part::handle),
    // ping.rs ← m_ping.c mo_ping (the connection answers every other PING: conn.rs)
    ("PING", ping::handle),
    // ignore.rs ← parse.c m_ignore (unregistered: m_quit, conn.rs)
    ("POST", ignore::handle),
    // privmsg.rs ← m_privmsg.c (relay.rs ← ircd_relay.c)
    ("PRIVMSG", privmsg::handle),
    // privs.rs ← m_privs.c
    ("PRIVS", privs::handle),
    // quit.rs ← m_quit.c (server.rs)
    ("QUIT", quit::handle),
    // rehash.rs ← m_rehash.c
    ("REHASH", rehash::handle),
    // reset.rs ← m_reset.c
    ("RESET", reset::handle),
    // restart.rs ← m_restart.c
    ("RESTART", restart::handle),
    // ignore.rs ← parse.c m_ignore
    ("RPONG", ignore::handle),
    // set.rs ← m_set.c
    ("SET", set::handle),
    // setname.rs ← IRCv3 setname (no ircu2 source; network feature)
    ("SETNAME", setname::handle),
    // silence.rs ← m_silence.c
    ("SILENCE", silence::handle),
    // ignore.rs ← parse.c m_ignore
    ("SLINE", ignore::handle),
    // squit.rs ← m_squit.c
    ("SQUIT", squit::handle),
    // stats.rs ← m_stats.c, s_stats.c
    ("STATS", stats::handle),
    // tagmsg.rs ← m_tagmsg.c (relay.rs ← ircd_relay.c)
    ("TAGMSG", tagmsg::handle),
    // time.rs ← m_time.c
    ("TIME", time::handle),
    // topic.rs ← m_topic.c
    ("TOPIC", topic::handle),
    // trace.rs ← m_trace.c
    ("TRACE", trace::handle),
    // userhost.rs ← m_userhost.c
    ("USERHOST", userhost::handle),
    // userip.rs ← m_userip.c
    ("USERIP", userip::handle),
    // version.rs ← m_version.c
    ("VERSION", version::handle),
    // wallchops.rs ← m_wallchops.c
    ("WALLCHOPS", wallchops::handle),
    // wallops.rs ← m_wallops.c
    ("WALLOPS", wallops::handle),
    // wallusers.rs ← m_wallusers.c
    ("WALLUSERS", wallusers::handle),
    // wallvoices.rs ← m_wallvoices.c
    ("WALLVOICES", wallvoices::handle),
    // who.rs ← m_who.c, whocmds.c (who/whox.rs)
    ("WHO", who::handle),
    // whois.rs ← m_whois.c
    ("WHOIS", whois::handle),
    // whowas.rs ← m_whowas.c
    ("WHOWAS", whowas::handle),
    // ignore.rs ← parse.c m_ignore
    ("XQUERY", ignore::handle),
    // ignore.rs ← parse.c m_ignore
    ("XREPLY", ignore::handle),
];

/// The handler of `command`, if [`COMMANDS`] lists it.
pub(crate) fn find(command: &str) -> Option<Handler> {
    COMMANDS
        .iter()
        .find(|(name, _)| *name == command)
        .map(|(_, handler)| *handler)
}

/// Answer one command of the registered client `conn`.
pub(crate) fn dispatch(server: &mut Server, conn: ConnId, line: &IrcLine) {
    match find(&line.command) {
        Some(handler) => handler(server, conn, line),
        None => common::not_implemented(server, conn, line),
    }
}
