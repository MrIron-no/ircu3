//! The query context shared by WHO, WHOIS, WHOWAS, NAMES, LIST, ISON and USERHOST ([`Query`]): one query of one
//! client and IRCu's visibility rules.
//!
//! Answers come from the merged state as of the last refresh, with IRCu's visibility rules (`m_who.c`, `whocmds.c`,
//! `m_whois.c`, `m_whowas.c`, `m_names.c`, `m_list.c`, `m_ison.c`, `m_userhost.c`):
//!
//! - **Split-hidden users** (owner server not visible) do not exist for queries: they are `401` to WHOIS, absent from
//!   ISON/USERHOST/WHO/NAMES and not counted by LIST. A channel whose members are all hidden does not exist either.
//! - **`+s`/`+p` channels** are shown to their members only (IRCu's `ShowChannel`) in NAMES, LIST and WHOIS `319`; WHO
//!   on a channel only refuses `+s` (IRCu's `SEE_CHANNEL`). NAMES of a hidden channel answers `366` alone, as for a
//!   channel that does not exist (IRCu sends nothing at all).
//! - **`+i` users** (replicated: any server's users can have it, as in IRCu) are left out of WHO and NAMES for
//!   anyone not sharing a channel with them; a user always sees themself.
//! - **Head-in-sand** ([`crate::config::HisConfig`], IRCu's defaults hide) applies per command; an operator sees
//!   through it.

use std::collections::BTreeMap;

use ircu3_core::ids::SessionId;
use ircu3_core::oper::Authority;
use ircu3_core::privs::Priv;
use ircu3_core::rules;
use ircu3_core::state::{Channel, Membership, User};

use crate::caps::Cap;
use crate::config::HisConfig;
use crate::line::IrcLine;
use crate::numeric;
use crate::server::Asker;
use crate::server::{ConnId, LocalUser, Server};

/// Server description of `312` and comment of `351`, the same for every member; the P10 border shows members'
/// servers with it.
pub const SERVER_INFO: &str = ircu3_p10::project::MEMBER_DESCRIPTION;

/// One query of one client, with what the visibility rules need.
pub(crate) struct Query<'a> {
    pub(crate) server: &'a Server,
    /// Our client-facing server name: the prefix of every reply.
    pub(crate) s: &'a str,
    /// The asker's nick, the first parameter of every reply.
    pub(crate) nick: &'a str,
    pub(crate) me: Option<SessionId>,
    /// The asker's connection (IRCu `MyUser`); `None` for another server's user asking over a remote query.
    pub(crate) conn: Option<ConnId>,
    /// This server's registered clients: TLS (WHO flag `z`, `671`), address (`%i`), idle time (`%l`, `317`),
    /// operator status and modes (`313`, WHO flags `*`, `w`, `g`).
    pub(crate) local: BTreeMap<SessionId, LocalUser>,
    pub(crate) multi_prefix: bool,
    /// Head-in-sand as it applies to the asker (an operator sees through it).
    pub(crate) his: HisConfig,
    /// The asker's operator authority (IRCu `IsAnOper`: `is_some`; its privileges, resolved live).
    pub(crate) oper_state: Option<Authority>,
    /// The asker is an operator (IRCu `IsAnOper`; every operator is network-wide, IRCu's `IsOper`).
    pub(crate) oper: bool,
}

impl<'a> Query<'a> {
    pub(crate) fn new(server: &'a Server, conn: ConnId) -> Query<'a> {
        let oper_state = server.oper_of(conn);
        Query {
            server,
            s: &server.config().server_name,
            nick: server.nick_of(conn),
            me: server.session_of(conn),
            conn: Some(conn),
            local: server.local_users(),
            multi_prefix: server
                .client(conn)
                .is_some_and(|c| c.caps().has(Cap::MultiPrefix)),
            his: server.his_for(conn),
            oper: oper_state.is_some(),
            oper_state,
        }
    }

    /// The query of `asker`, another server's user asking over a remote query (or this server's client).
    pub(crate) fn for_asker(server: &'a Server, asker: &'a Asker) -> Query<'a> {
        if let Some(conn) = asker.conn {
            return Query::new(server, conn);
        }
        Query {
            server,
            s: &server.config().server_name,
            nick: &asker.nick,
            me: asker.session,
            conn: None,
            local: server.local_users(),
            multi_prefix: false,
            his: server.his_as(asker.is_oper()),
            oper_state: asker.oper.clone(),
            oper: asker.is_oper(),
        }
    }

    /// IRCu `SeeOper`: `id` is an operator. The status is replicated, so every server knows it, and IRCu's privilege
    /// test applies: the operator has `DISPLAY` or the asker `SEE_OPERS`. A service's pseudo-user shown `+o`
    /// (`UserModes::pseudo_oper`, no privileges) is always seen, as services' clones are over P10.
    pub(crate) fn sees_oper(&self, id: SessionId) -> bool {
        let state = self.server.state();
        let Some(user) = state.users.get(&id) else {
            return false;
        };
        let Some(oper) = rules::oper_authority(state, user) else {
            return user.umodes.pseudo_oper;
        };
        oper.has(Priv::Display)
            || self
                .oper_state
                .as_ref()
                .is_some_and(|o| o.has(Priv::SeeOpers))
    }

    /// IRCu `HasPriv(sptr, priv)`: the asker is an operator holding `p`.
    pub(crate) fn has_priv(&self, p: Priv) -> bool {
        self.oper_state.as_ref().is_some_and(|o| o.has(p))
    }

    // ---- visibility ----

    /// `id` exists for this client: its server is visible, or it is the client itself.
    pub(crate) fn seen(&self, id: SessionId) -> bool {
        Some(id) == self.me || self.server.is_visible(id)
    }

    /// The user `id`, if it exists for this client.
    pub(crate) fn user(&self, id: SessionId) -> Option<&'a User> {
        let server = self.server;
        server.state().users.get(&id).filter(|_| self.seen(id))
    }

    /// The visible user holding `nick`.
    pub(crate) fn find(&self, nick: &str) -> Option<(SessionId, &'a User)> {
        let id = self.server.find_user(nick)?;
        Some((id, self.user(id)?))
    }

    /// IRCu's `IS_VISIBLE_USER`: not `+i` (replicated, so remote users count too), or the client itself.
    pub(crate) fn plainly_visible(&self, id: SessionId) -> bool {
        Some(id) == self.me
            || !self
                .server
                .state()
                .users
                .get(&id)
                .is_some_and(|u| u.invisible)
    }

    pub(crate) fn is_member(&self, chan: &Channel) -> bool {
        self.me.is_some_and(|me| chan.members.contains_key(&me))
    }

    /// IRCu's `ShowChannel`: neither `+s` nor `+p`, or the client is a member.
    pub(crate) fn show_channel(&self, chan: &Channel) -> bool {
        public(chan) || self.is_member(chan)
    }

    /// The channel `name` (casefolded) as this client may see it ([`Server::channel_visible_to`]): it has a member
    /// this client sees. `+s` is checked by the callers (`show_channel`, WHO's `SEE_CHANNEL`).
    pub(crate) fn channel(&self, name: &str) -> Option<&'a Channel> {
        let server = self.server;
        let folded = rules::casefold_rfc1459(name);
        match self.me {
            Some(me) => server.channel_visible_to(me, &folded),
            None => server
                .state()
                .channels
                .get(&folded)
                .filter(|c| self.has_members(c) && !c.modes.secret),
        }
    }

    pub(crate) fn has_members(&self, chan: &Channel) -> bool {
        chan.members.keys().any(|id| self.seen(*id))
    }

    /// Every channel with a member this client sees, in key order.
    pub(crate) fn channels(&self) -> impl Iterator<Item = &'a Channel> + '_ {
        let server = self.server;
        server
            .state()
            .channels
            .values()
            .filter(|c| self.has_members(c))
    }

    /// The members of `chan` this client sees.
    pub(crate) fn members<'c>(
        &'c self,
        chan: &'c Channel,
    ) -> impl Iterator<Item = (SessionId, &'a User, Membership)> + 'c {
        chan.members
            .iter()
            .filter_map(|(id, m)| self.user(*id).map(|u| (*id, u, *m)))
    }

    /// `@`/`+` channel status: both with `multi-prefix`, else the highest.
    pub(crate) fn prefix(&self, m: Membership) -> String {
        match (m.op, m.voice) {
            (true, true) if self.multi_prefix => "@+".to_string(),
            (true, _) => "@".to_string(),
            (false, true) => "+".to_string(),
            (false, false) => String::new(),
        }
    }

    pub(crate) fn need_more_params(&self, command: &str) -> Vec<IrcLine> {
        vec![numeric::err_needmoreparams(self.s, self.nick, command)]
    }
}

/// `416 ERR_QUERYTOOLONG`.
pub(crate) const ERR_QUERYTOOLONG: &str = "416";

/// `416 <mask> :Too many lines in the output, restrict your query`.
pub(crate) fn err_querytoolong(server: &str, nick: &str, mask: &str) -> IrcLine {
    let mut line = numeric::numeric(server, ERR_QUERYTOOLONG, nick, vec![mask.to_string()]);
    numeric::push_text(
        &mut line,
        "Too many lines in the output, restrict your query",
    );
    line
}

/// IRCu's `PubChannel`: neither `+s` nor `+p`.
pub(crate) fn public(chan: &Channel) -> bool {
    !(chan.modes.secret || chan.modes.private)
}
