//! `WHO` — IRCu `m_who.c` `m_who` (line 139) and `whocmds.c` `do_who`. Answered from the merged state with the query visibility rules ([`super::query`]).
//!
//! WHO takes IRCu's match selectors (`n`, `u`, `h`, `i`, `s`, `r`, `a`; default `nuhs`), `o` (only users the asker
//! sees as operators), `d` (a channel's delayed `+D` members too; they are otherwise listed to themselves only, and
//! flagged `<`), `x` (for an operator holding `WHOX`: `+i` users with `SHOW_INVIS`/`SHOW_ALL_INVIS`, `+s` channels'
//! members with `SEE_CHAN`), `e` (ircu2 PR #98: for an operator holding `WHOX`, the real user name and host in the
//! user and host fields; an `x` or `e` that counts is logged as ircu2's `LS_WHO`: `<nick>!<user>@<host> WHO <mask> <options>`, [`crate::server::ServerOutput::Log`]) and WHOX fields `%tcuihsnfdlaor[,<querytype>]` answered with `354` in IRCu's field order
//! ([`whox`]). Output is capped by IRCu's budget of `2048 / (n + 4)` replies, `n` the number of field letters (7 for
//! the default reply: at most 187 shown, then `416 ERR_QUERYTOOLONG` before `315`), unless the asker holds
//! `UNLIMIT_QUERY`; members of the client's own channel listed by name are not counted. The default reply's flags and
//! NAMES prefixes show every channel status with `multi-prefix` (WHOX flags always do, as IRCu). Only this server's
//! clients are known to use TLS (flag `z`) and to have an idle time (`%l`; others `0`, and a `+I` user's is `0` but to
//! itself and operators). Addresses (`%i` and the `i` selector) are replicated; a user with a hidden host (`+x` with an
//! account) shows the network's `HIDDEN_IP` and its displayed host, and is matched by the displayed host only, except
//! by an operator. Flags `d` (deaf) and `x` (hidden host) follow the replicated user modes; `%o` is `999` for a
//! channel operator of the channel the reply is about (IRCu's `MAXOPLEVEL`: oplevels are off), else `n/a`; a user listed
//! by nick or by a mask outside the asker's channels is about a channel only when the reply shows one (no fields, `c`
//! or `f`) and the user is no channel service (`+k`). Head-in-sand: WHO shows the hidden server
//! name, hop count 0 (self) or 3, no idle time of others and ignores `s`.

pub(crate) mod whox;

use std::collections::BTreeSet;
use std::net::IpAddr;

use ircu3_core::ids::SessionId;
use ircu3_core::privs::Priv;
use ircu3_core::rules::{self, casefold_rfc1459, mask_matches_folded};
use ircu3_core::state::{Channel, Membership, User};

use crate::commands::query::{Query, err_querytoolong, public};
use crate::line::IrcLine;
use crate::numeric::{self, WhoReply};
use crate::server::{ConnId, Server};
use whox::{HIDDEN_IP, WhoArgs, field, in_addr, ipmask_check, ipmask_parse, ircd_ntoa};

/// `WHO`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    let q = Query::new(server, conn);
    let lines = q.who(&line.params);
    let logged = q.who_log(&line.params);
    if let Some(text) = logged {
        server.log_info(text);
    }
    server.reply(conn, lines);
}

impl<'a> Query<'a> {
    /// WHO's user flags after the channel status, as IRCu's `do_who` (`whocmds.c` 198-212): `d` for a deaf user,
    /// `i`, `w`, `g` for an operator asking, `x` for a hidden host (`HasHiddenHost`: `+x` with an account), `z` for a
    /// TLS client; then ircu3's `B` for a bot (IRCv3 bot mode: the `BOT` ISUPPORT value character, only while the
    /// network has `features.bot_mode`). The modes are the replicated ones (`User::umodes`), so a remote user's show
    /// too; `w`, `g` and `z` of this server's clients are also known from the connection.
    fn who_user_flags(&self, id: SessionId, user: &User, flags: &mut String) {
        let local = self.local.get(&id);
        let m = &user.umodes;
        if m.deaf {
            flags.push('d');
        }
        if self.oper {
            if user.invisible {
                flags.push('i');
            }
            if m.wallops || local.is_some_and(|l| l.modes.wallops) {
                flags.push('w');
            }
            if m.debug || local.is_some_and(|l| l.modes.debug) {
                flags.push('g');
            }
        }
        if m.hidden_host && user.account.is_some() {
            flags.push('x');
        }
        if m.tls || local.is_some_and(|l| l.tls) {
            flags.push('z');
        }
        if user.bot && rules::features(self.server.state()).bot_mode {
            flags.push('B');
        }
    }

    /// `m_who.c` 186-193 (and PR #98's `e`): a WHO whose `x` or `e` counts is logged, `<nick>!<user>@<host> WHO <mask>
    /// <options>` (`%#C WHO %s %s`), the mask being the third parameter if given, else the first.
    fn who_log(&self, p: &[String]) -> Option<String> {
        let args = self.who_args(p);
        if !(args.sel.extra || args.sel.real) {
            return None;
        }
        let me = self.user(self.me?)?;
        let mask = p.get(2).or(p.first()).map_or("", String::as_str);
        let options = p.get(1).map_or("", String::as_str);
        Some(format!(
            "{}!{}@{} WHO {mask} {options}",
            me.nick, me.ident, me.host
        ))
    }

    /// WHO's second parameter with the selectors the asker may use: `x` and `e` for an operator holding `WHOX`; the
    /// server is not matched under `HIS_WHO_SERVERNAME`.
    fn who_args(&self, p: &[String]) -> WhoArgs {
        let mut args = WhoArgs::parse(p.get(1).map_or("", String::as_str));
        // HIS_WHO_SERVERNAME: the server is not matched (with nothing else selected, no user matches).
        if self.his.who_servername {
            args.sel.server = false;
        }
        // `m_who.c` 188-193: `x` counts only for an operator holding WHOX; PR #98's `e` likewise.
        let whox = self.oper && self.has_priv(Priv::Whox);
        args.sel.extra &= whox;
        args.sel.real &= whox;
        args
    }

    /// The host WHO shows for `user`: the displayed one, or with `e` the real one.
    fn who_host(&self, user: &'a User, args: &WhoArgs) -> String {
        if args.sel.real {
            user.host.clone()
        } else {
            rules::displayed_host(user, &rules::settings(self.server.state())).into_owned()
        }
    }

    /// The address of `user` (`id`), replicated for every user (`User.ip`), or this server's client's own; `None` when
    /// unknown or not parseable.
    fn user_ip(&self, id: SessionId, user: &User) -> Option<IpAddr> {
        user.ip
            .parse()
            .ok()
            .or_else(|| self.local.get(&id).and_then(|l| l.ip.parse().ok()))
    }

    /// IRCu `HasHiddenHost(acptr) && !IsAnOper(sptr)`: the user's real host and IP are hidden from this asker.
    fn hides_real_host(&self, user: &User) -> bool {
        !self.oper && user.umodes.hidden_host && user.account.is_some()
    }

    // ---- WHO ----

    /// `WHO [<mask>[,<mask>…] [<selectors>[%<fields>[,<querytype>]]]]`, IRCu's `m_who`: a comma list (or any mask
    /// while nicks are selected) is first taken as channels and exact nicks; a mask without commas is then matched
    /// against the users sharing a channel with the client and every other user who is not `+i`. Each user is listed
    /// once. Output is limited by IRCu's budget ([`WhoBudget`]); members of a channel the client is on, listed by
    /// channel name, do not spend it.
    fn who(&self, p: &[String]) -> Vec<IrcLine> {
        let raw = p.get(2).or(p.first()).map(String::as_str);
        let mask = raw.filter(|m| !(m.is_empty() || *m == "0" || *m == "*"));
        let args = self.who_args(p);
        let mut out = Vec::new();
        let mut shown = BTreeSet::new();
        let mut budget = WhoBudget::new(args.counter, self.has_priv(Priv::UnlimitQuery));
        let commas = mask.is_some_and(|m| m.contains(','));
        if let Some(list) = mask.filter(|_| commas || args.sel.nick) {
            for item in list.split(',').filter(|i| !i.is_empty()) {
                self.who_item(item, &args, &mut shown, &mut budget, &mut out);
            }
        }
        if !commas && !budget.spent() && args.sel.matches_any() {
            self.who_match(mask, &args, &mut shown, &mut budget, &mut out);
        }
        let end = mask.map_or("*", |m| m.split(' ').next().unwrap_or(m));
        if budget.overrun() {
            out.push(err_querytoolong(self.s, self.nick, end));
        }
        out.push(numeric::rpl_endofwho(self.s, self.nick, end));
        out
    }

    /// IRCu's `SEE_USER` (`whocmds.h`): `id` is plainly visible, or the `x` selector lets an operator see `+i` users,
    /// this server's with `SHOW_INVIS` and everyone with `SHOW_ALL_INVIS`.
    fn see_user(&self, id: SessionId, args: &WhoArgs) -> bool {
        self.plainly_visible(id)
            || (args.sel.extra
                && (self.has_priv(Priv::ShowAllInvis)
                    || (self.local.contains_key(&id) && self.has_priv(Priv::ShowInvis))))
    }

    /// IRCu's `SEE_CHANNEL`: not `+s`, or the `x` selector and `SEE_CHAN`.
    fn see_channel(&self, chan: &Channel, args: &WhoArgs) -> bool {
        !chan.modes.secret || (args.sel.extra && self.has_priv(Priv::SeeChan))
    }

    /// The `o` selector lets `id` through: not given, or the asker sees `id` as an operator (IRCu's `SeeOper`).
    fn oper_selected(&self, id: SessionId, args: &WhoArgs) -> bool {
        !args.sel.oper || self.sees_oper(id)
    }

    /// The membership `m` of `id` is shown: not a delayed (`+D`) join, or the asker's own, or the `d` selector.
    fn membership_shown(&self, id: SessionId, m: Membership, args: &WhoArgs) -> bool {
        !m.delayed || Some(id) == self.me || args.sel.delay
    }

    /// One element of a WHO list: a channel's members, or a user by exact nick.
    fn who_item(
        &self,
        item: &str,
        args: &WhoArgs,
        shown: &mut BTreeSet<SessionId>,
        budget: &mut WhoBudget,
        out: &mut Vec<IrcLine>,
    ) {
        if self.server.is_channel_name(item)
            && let Some(chan) = self.channel(item)
        {
            let member = self.is_member(chan);
            if !(member || self.see_channel(chan, args)) {
                return;
            }
            for (id, user, m) in self.members(chan) {
                if !(self.oper_selected(id, args)
                    && self.membership_shown(id, m, args)
                    && (member || self.see_user(id, args))
                    && shown.insert(id))
                {
                    continue;
                }
                if !(member || budget.show_more()) {
                    break;
                }
                out.push(self.who_reply(id, user, Some((chan, m)), args));
            }
        } else if let Some((id, user)) = self.find(item)
            && self.oper_selected(id, args)
            && shown.insert(id)
            && budget.show_more()
        {
            let chan = self.public_channel_of(id, user, args);
            out.push(self.who_reply(id, user, chan, args));
        }
    }

    /// The mask pass: users sharing a channel with the client, then everyone else not `+i`. The `i` selector applies
    /// only when the mask is an IP mask (IRCu's `ipmask_parse`), and matches this server's clients only.
    fn who_match(
        &self,
        mask: Option<&str>,
        args: &WhoArgs,
        shown: &mut BTreeSet<SessionId>,
        budget: &mut WhoBudget,
        out: &mut Vec<IrcLine>,
    ) {
        let sel = args.sel;
        let folded = mask.map(casefold_rfc1459);
        let ipmask = mask.filter(|_| sel.ip).and_then(ipmask_parse);
        let settings = rules::settings(self.server.state());
        let matches = |id: SessionId, user: &User| -> bool {
            let Some(folded) = folded.as_deref() else {
                return true;
            };
            let hit = |field: &str| mask_matches_folded(folded, &casefold_rfc1459(field));
            // `m_who.c` 421-427: an operator matches a hidden user's real host and IP too; others neither.
            let ip_hit = || {
                !self.hides_real_host(user)
                    && ipmask.is_some_and(|(m, bits)| {
                        self.user_ip(id, user)
                            .is_some_and(|ip| ipmask_check(&in_addr(ip), &m, bits))
                    })
            };
            let host_hit = || {
                hit(&rules::displayed_host(user, &settings))
                    || (self.oper && user.umodes.hidden_host && hit(&user.host))
            };
            (sel.nick && hit(&user.nick))
                || (sel.user && hit(&user.ident))
                || (sel.host && host_hit())
                || (sel.server && hit(&self.server.user_server(id, user).0))
                || (sel.realname && hit(&user.realname))
                || (sel.ip && ip_hit())
                || (sel.account && user.account.as_deref().is_some_and(hit))
        };
        if let Some(me) = self.me.and_then(|me| self.user(me)) {
            for chan in me.channels.iter().filter_map(|key| self.channel(key)) {
                for (id, user, m) in self.members(chan) {
                    if shown.contains(&id)
                        || !self.oper_selected(id, args)
                        || !self.membership_shown(id, m, args)
                        || !matches(id, user)
                    {
                        continue;
                    }
                    shown.insert(id);
                    if !budget.show_more() {
                        break;
                    }
                    out.push(self.who_reply(id, user, Some((chan, m)), args));
                }
            }
        }
        if budget.spent() {
            return;
        }
        let server = self.server;
        for (&id, user) in &server.state().users {
            if !(self.seen(id)
                && self.oper_selected(id, args)
                && self.see_user(id, args)
                && !shown.contains(&id)
                && matches(id, user))
            {
                continue;
            }
            shown.insert(id);
            if !budget.show_more() {
                break;
            }
            let chan = self.public_channel_of(id, user, args);
            out.push(self.who_reply(id, user, chan, args));
        }
    }

    /// The first channel of `user` that is neither `+s` nor `+p` (IRCu's `do_who` without a channel), skipping a
    /// delayed membership the asker may not see ([`Query::membership_shown`]). As `do_who` (`whocmds.c` 91-97), none
    /// is looked for unless the reply shows it (the default reply, or the `c` or `f` field), nor for a channel
    /// service (`+k`): the oplevel field then has no channel either.
    fn public_channel_of(
        &self,
        id: SessionId,
        user: &User,
        args: &WhoArgs,
    ) -> Option<(&'a Channel, Membership)> {
        let shown = args.fields == 0 || args.fields & (field::CHA | field::FLA) != 0;
        if !shown || user.umodes.chserv {
            return None;
        }
        let server = self.server;
        user.channels.iter().find_map(|key| {
            let chan = server.state().channels.get(key)?;
            let m = *chan.members.get(&id)?;
            (public(chan) && self.membership_shown(id, m, args)).then_some((chan, m))
        })
    }

    /// WHO's server column: the hidden name with `HIS_WHO_SERVERNAME`.
    fn who_server(&self, id: SessionId, user: &User) -> String {
        let his = &self.his;
        if his.who_servername {
            his.servername.clone()
        } else {
            self.server.user_server(id, user).0
        }
    }

    /// WHO's hop count: 0 for the client itself and 3 for others with `HIS_WHO_HOPCOUNT`, else 0 for this server's
    /// users and 1 for the rest (every server is one mesh hop away).
    fn who_hops(&self, id: SessionId, user: &User) -> u32 {
        if self.his.who_hopcount {
            if Some(id) == self.me { 0 } else { 3 }
        } else if user.owner.server == self.server.node().origin().server
            && self.server.state().p10.user(id).is_none()
        {
            0
        } else {
            1
        }
    }

    /// One WHO reply: `352` in IRCu's default format, or `354` with WHOX fields ([`Query::whox_reply`]). Flags:
    /// `G`/`H` (away or here), the channel status, `z` for a TLS client (local clients only: the state does not carry
    /// remote users' transports).
    fn who_reply(
        &self,
        id: SessionId,
        user: &User,
        chan: Option<(&Channel, Membership)>,
        args: &WhoArgs,
    ) -> IrcLine {
        if args.fields != 0 {
            return self.whox_reply(id, user, chan, args);
        }
        let mut flags = String::from(if user.away.is_some() { "G" } else { "H" });
        if self.sees_oper(id) {
            flags.push('*');
        }
        if let Some((_, m)) = chan {
            flags.push_str(&self.prefix(m));
            // `whocmds.c` 190-199: `<` for a delayed member without a higher status.
            if m.delayed && !(m.op || m.voice) {
                flags.push('<');
            }
        }
        self.who_user_flags(id, user, &mut flags);
        let server = self.who_server(id, user);
        let host = self.who_host(user, args);
        numeric::rpl_whoreply(
            self.s,
            self.nick,
            &WhoReply {
                channel: chan.map(|(c, _)| c.name.as_str()),
                user: &user.ident,
                host: &host,
                server: &server,
                nick: &user.nick,
                flags: &flags,
                hops: self.who_hops(id, user),
                realname: &user.realname,
            },
        )
    }

    /// `354` with the WHOX fields of `args`, in IRCu's order `t c u i h s n f d l a o r` (`whocmds.c` `do_who`).
    fn whox_reply(
        &self,
        id: SessionId,
        user: &User,
        chan: Option<(&Channel, Membership)>,
        args: &WhoArgs,
    ) -> IrcLine {
        let f = args.fields;
        let on = |bit: u16| f & bit != 0;
        let mut t: Vec<String> = Vec::new();
        if on(field::QTY) {
            let qrt = args.qrt.as_deref().filter(|q| !q.is_empty());
            t.push(qrt.unwrap_or("0").to_string());
        }
        if on(field::CHA) {
            t.push(chan.map_or("*", |(c, _)| c.name.as_str()).to_string());
        }
        if on(field::UID) {
            t.push(user.ident.clone());
        }
        if on(field::NIP) {
            // `whocmds.c` 130-137: `HIDDEN_IP` for a hidden user unless the asker is an operator; an address not known
            // here shows IRCu's default `HIDDEN_IP` too.
            let ip = if self.hides_real_host(user) {
                rules::settings(self.server.state()).hidden_ip.clone()
            } else {
                self.user_ip(id, user)
                    .map_or_else(|| HIDDEN_IP.to_string(), ircd_ntoa)
            };
            t.push(ip);
        }
        if on(field::HOS) {
            t.push(self.who_host(user, args));
        }
        if on(field::SER) {
            t.push(self.who_server(id, user));
        }
        if on(field::NIC) {
            t.push(user.nick.clone());
        }
        if on(field::FLA) {
            let mut flags = String::from(if user.away.is_some() { "G" } else { "H" });
            if self.sees_oper(id) {
                flags.push('*');
            }
            // With fields, every channel status (IRCu: "you know how to parse multiple channel status flags").
            if let Some((_, m)) = chan {
                if m.op {
                    flags.push('@');
                }
                if m.voice {
                    flags.push('+');
                }
                if m.delayed {
                    flags.push('<');
                }
            }
            self.who_user_flags(id, user, &mut flags);
            t.push(flags);
        }
        if on(field::DIS) {
            t.push(self.who_hops(id, user).to_string());
        }
        if on(field::IDL) {
            // `whocmds.c` 227-237: `MyUser(acptr)`, `HIS_WHO_SERVERNAME` (an operator sees through it) and `+I`.
            let myself = Some(id) == self.me;
            let idle = self
                .local
                .get(&id)
                .filter(|_| !self.his.who_servername || myself)
                .filter(|_| !user.umodes.hide_idle || myself || self.oper)
                .map_or(0, |l| l.idle);
            t.push(idle.to_string());
        }
        if on(field::ACC) {
            t.push(user.account.clone().unwrap_or_else(|| "0".to_string()));
        }
        if on(field::OPL) {
            // `whocmds.c` 250-264: a channel operator's oplevel, `n/a` for anyone else. OPLEVELS is off, so every
            // channel operator's is `MAXOPLEVEL`.
            t.push(match chan {
                Some((_, m)) if m.op => MAXOPLEVEL.to_string(),
                _ => "n/a".to_string(),
            });
        }
        let realname = on(field::REN).then_some(user.realname.as_str());
        numeric::rpl_whospcrpl(self.s, self.nick, t, realname)
    }
}

/// IRCu's `MAXOPLEVEL` (`channel.h`): the oplevel of every channel operator while OPLEVELS is off.
const MAXOPLEVEL: u32 = 999;

/// IRCu's WHO output budget (`m_who.c`): `2048 / (counter + 4)`, `counter` being the number of WHOX field letters
/// or 7 for the default reply (so 186 replies). `SHOW_MORE` allows a reply while the budget is not negative and spends
/// one either way; an operator holding `UNLIMIT_QUERY` is never limited and spends nothing.
#[derive(Debug, Clone, Copy)]
struct WhoBudget {
    left: i64,
    unlimited: bool,
}

impl WhoBudget {
    fn new(counter: i64, unlimited: bool) -> WhoBudget {
        WhoBudget {
            left: 2048 / (counter + 4),
            unlimited,
        }
    }

    /// IRCu's `SHOW_MORE`.
    fn show_more(&mut self) -> bool {
        if self.unlimited {
            return true;
        }
        let more = self.left >= 0;
        self.left -= 1;
        more
    }

    /// No pass starts once the budget is below 1.
    fn spent(&self) -> bool {
        self.left < 1
    }

    /// The budget went negative: `416` before `315`.
    fn overrun(&self) -> bool {
        self.left < 0
    }
}

#[cfg(test)]
mod tests;
