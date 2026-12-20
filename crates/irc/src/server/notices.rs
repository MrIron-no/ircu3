//! Server notices (see [`crate::snomask`]): delivery to the local clients whose mask asks for them, and the notices
//! this node derives from what it sees of the mesh. Server notices do not cross the mesh, with one exception: those
//! of the P10 gateway (below).
//!
//! Most notices come from comparing what the node sees now with what it saw at the last observation, at each view
//! flush with a state or visibility change (like WHOWAS), so changes between two flushes are seen as one:
//! - **Servers** (`Node::linked_servers`): one that is newly linked is `Net junction: <me> <server>`, one that is no
//!   longer `Net break: <me> <server> (no longer visible)` (`SNO_NETWORK`). A server that only lags, or is cut off
//!   until a heal (a soft split), stays linked: the break comes at the `Netsplit` that removes its users.
//! - **Held messages** (`SNO_NETWORK`): the node dropped messages held for a cut-off server at its hold cap
//!   (`Output::HeldMessagesDropped`, once per hold).
//! - **Users** (`SNO_REMOTECONNEXIT`, `SNO_NICKCHG`): a user of another server that appeared while its server was
//!   visible before is a remote connect, one that vanished while its server stays visible a remote exit (with the
//!   quit reason when the quit event was seen); users coming and going with their server are part of the junction or
//!   break. A changed nick of any visible user is a nick change.
//! - **Mesh** (`SNO_MESH`): the branch's side shrinking (a `Partition`) or growing (a `Merge`), a server's new
//!   incarnation (`ServerRestarted`), a newer signed network config (members added and removed).
//! - **Rules** (`SNO_NETWORK`, with the junctions and breaks, so operators see it by default): a higher rules version
//!   is `Network rules version <n> activated`, on every server from its own state (nothing crosses the mesh).
//!
//! Links are compared after every node call: a peer whose link gained its `Hello` is `Link with <server>
//! established.`, one whose established link went away `Link with <server> closed.` (`SNO_MESH`).
//!
//! `HACK(4)` notices (`SNO_HACK4`) of forced channel mode changes are given where the change enters the network,
//! before it applies, as only then is it known what it changes: the operator's server for `OPMODE` and `CLEARMODE`,
//! the P10 border for a P10 `OPMODE`, `CLEARMODE` or uworld server's `MODE`.
//!
//! **Gateway notices.** The P10 border runs on a gateway member, which takes no clients, so the notices only it can
//! give (the `HACK(4)` notices of the P10 side, its nick collisions, protocol violations, burst and `SQUIT` notices,
//! its link closing) go to every server ([`Server::snotice_network`]): a mesh message from the gateway, a `NOTICE` to
//! the broadcast target from no user ([`SERVER_SENDER`]), whose internal tag [`TAG_SNOTICE`] carries the notice mask
//! in decimal. A receiver shows it, as a notice of its own, to its clients whose mask asks for it, if it came from a
//! member of role `gateway` in the applied network config; else it is dropped and counted
//! (`network_notices_dropped`). Delivery is best effort, as for any mesh message: a server cut off from the gateway
//! misses what was sent meanwhile. Tags without `+` never come from clients (`commands::relay::client_tags`), such a
//! message reaches no client as a message, and the border does not relay it to the P10 side. A build that does not
//! know the tag finds no user as the sender and drops it.
//!
//! The observation runs only while some local client has a server notice mask; the first one after that records
//! without notices, so turning `+s` on does not replay the network.

use std::collections::{BTreeMap, BTreeSet};

use ircu3_core::event::{Event, Payload};
use ircu3_core::ids::{Incarnation, ServerId, SessionId};
use ircu3_core::netconfig::NetRole;
use ircu3_node::io::{Input, Message, MsgKind, MsgTarget};
use serde::{Deserialize, Serialize};

use super::border::SERVER_SENDER;
use super::{ConnId, Server};
use crate::conn::ConnState;
use crate::snomask::{
    SNO_CONNEXIT, SNO_HACK4, SNO_MESH, SNO_NETWORK, SNO_NICKCHG, SNO_REMOTECONNEXIT, notice_line,
    text,
};

/// Internal tag of a gateway member's server notice for every server (module docs, "Gateway notices"): its value is
/// the notice mask in decimal.
pub(crate) const TAG_SNOTICE: &str = "ircu3/snotice";

/// One user as the last observation saw it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SeenUser {
    nick: String,
    ident: String,
    host: String,
    /// The hidden host others see (`+x` with an account), if any: for the notices a non-operator may get.
    #[serde(default)]
    hidden_host: Option<String>,
    server: ServerId,
    realname: String,
    /// The replicated operator status (`Some(true)` for an operator; before operator classes `Some(global)`).
    #[serde(default)]
    oper: Option<bool>,
    /// A P10 user's P10 server numeric.
    #[serde(default)]
    p10: Option<u16>,
}

/// What the last observation saw.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct MeshSeen {
    /// Something was recorded since the last time no client listened.
    #[serde(default)]
    primed: bool,
    #[serde(default)]
    visible: BTreeSet<ServerId>,
    #[serde(default)]
    users: BTreeMap<SessionId, SeenUser>,
    #[serde(default)]
    rules_version: u16,
    /// Version and member names of the applied network config.
    #[serde(default)]
    network: Option<(u64, BTreeSet<String>)>,
    #[serde(default)]
    side: Option<BTreeSet<ServerId>>,
    #[serde(default)]
    restarted: BTreeMap<ServerId, Incarnation>,
    /// Peers with an established link, and whether they were recorded (links are watched apart from the rest).
    #[serde(default)]
    links: Option<BTreeSet<ServerId>>,
    /// The P10 servers behind a visible border, by numeric: their name and their uplink's.
    #[serde(default)]
    p10_servers: BTreeMap<u16, (String, String)>,
}

impl Server {
    /// Send `text` as a server notice to every local client whose mask has a bit of `mask`.
    pub(crate) fn snotice(&mut self, mask: u32, text: &str) {
        let line = notice_line(&self.cfg.server_name, text);
        let targets: Vec<ConnId> = self
            .conns
            .iter()
            .filter(|(_, c)| c.conn.state == ConnState::Registered && c.modes.wants(mask))
            .map(|(&id, _)| id)
            .collect();
        for conn in targets {
            self.send_lines(conn, std::slice::from_ref(&line));
        }
    }

    /// [`Server::snotice`] to everyone but `but` (IRCu's `sendto_opmask_butone(one, …)`).
    pub(crate) fn snotice_butone(&mut self, but: ConnId, mask: u32, text: &str) {
        let line = notice_line(&self.cfg.server_name, text);
        let targets: Vec<ConnId> = self
            .conns
            .iter()
            .filter(|(id, c)| {
                **id != but && c.conn.state == ConnState::Registered && c.modes.wants(mask)
            })
            .map(|(&id, _)| id)
            .collect();
        for conn in targets {
            self.send_lines(conn, std::slice::from_ref(&line));
        }
    }

    /// A server notice for every server's clients whose mask has a bit of `mask` (see the module docs, "Gateway
    /// notices"). On a gateway member it goes out as a tagged mesh message; elsewhere it is a local [`Server::snotice`].
    pub(crate) fn snotice_network(&mut self, mask: u32, text: &str) {
        if !self.is_gateway() {
            self.snotice(mask, text);
            return;
        }
        let text = ircu3_p10::wire::truncate_bytes(text, ircu3_node::io::MAX_MSG_TEXT_BYTES);
        let tags = BTreeMap::from([(TAG_SNOTICE.to_string(), mask.to_string())]);
        self.node_input(Input::SendMessage {
            from: SERVER_SENDER,
            target: MsgTarget::Broadcast,
            kind: MsgKind::Notice,
            text: text.to_string(),
            tags,
        });
    }

    /// A delivered mesh message tagged [`TAG_SNOTICE`]: shown as this server's notice if a gateway member sent it,
    /// else dropped and counted.
    pub(super) fn network_snotice(&mut self, message: &Message) {
        let from_gateway = self
            .node
            .state()
            .network
            .as_ref()
            .and_then(|n| n.member(message.origin.server))
            .is_some_and(|m| m.role == NetRole::Gateway);
        let mask = message
            .tags
            .get(TAG_SNOTICE)
            .and_then(|m| m.parse::<u32>().ok())
            .filter(|m| *m != 0);
        let shaped = message.from == SERVER_SENDER
            && message.kind == MsgKind::Notice
            && message.target == MsgTarget::Broadcast
            && message.tags.len() == 1;
        match mask {
            Some(mask)
                if from_gateway && shaped && self.node.shown().contains(&message.origin.server) =>
            {
                self.snotice(mask, &message.text);
            }
            _ => self.counters.network_notices_dropped += 1,
        }
    }

    /// The node dropped messages held for `server` at the hold cap (`Output::HeldMessagesDropped`, once per hold):
    /// a server notice and a log warning. Clients of the far side lose those messages, so it is not left to
    /// counters alone.
    pub(super) fn notice_held_dropped(&mut self, server: ServerId, dropped: u64, cap_bytes: u64) {
        let name = self.server_name_of(server);
        let text = text::held_messages_dropped(&name, cap_bytes);
        self.snotice(SNO_NETWORK, &text);
        self.out.push(super::ServerOutput::Warning {
            text: format!("{text}; {dropped} dropped so far"),
        });
    }

    /// Close the client `conn` with `reason` (`ERROR :Closing Link: …`), as IRCu's `exit_client` (CLOSE).
    pub(crate) fn close_client(&mut self, conn: ConnId, reason: &str) {
        self.close_conn(conn, reason);
    }

    /// Some local client receives server notices. Cached ([`Server::listeners`]) since links are compared after
    /// every node call.
    fn has_listeners(&mut self) -> bool {
        if let Some(known) = self.listeners {
            return known;
        }
        let any = self
            .conns
            .values()
            .any(|c| c.modes.servnotice && c.modes.snomask != 0);
        self.listeners = Some(any);
        any
    }

    /// IRCu's `Client connecting` notice for the local client `conn`, just registered (with `CONNEXIT_NOTICES`).
    pub(super) fn notice_connect(&mut self, conn: ConnId) {
        self.count_peaks();
        if !self.cfg.connexit_notices {
            return;
        }
        let Some(c) = self.conns.get(&conn) else {
            return;
        };
        let Some(session) = c.conn.session else {
            return;
        };
        let Some(u) = self.node.state().users.get(&session) else {
            return;
        };
        let t = text::client_connecting(
            &u.nick,
            &u.ident,
            &u.host,
            &c.conn.peer.ip,
            c.class.as_deref().unwrap_or(crate::config::DEFAULT_CLASS),
            &u.realname,
            &session.to_string(),
        );
        self.snotice(SNO_CONNEXIT, &t);
    }

    /// IRCu's `Client exiting` notice for a registered local client leaving with `reason` (with
    /// `CONNEXIT_NOTICES`); `ip` is its address.
    pub(super) fn notice_exit(&mut self, session: SessionId, ip: &str, reason: &str) {
        if !self.cfg.connexit_notices {
            return;
        }
        let Some(u) = self.node.state().users.get(&session) else {
            return;
        };
        let t = text::client_exiting(&u.nick, &u.ident, &u.host, reason, ip, &session.to_string());
        self.snotice(SNO_CONNEXIT, &t);
    }

    /// STATS u's `250` (IRCu `max_connection_count`, `max_client_count`): the most connections (clients and mesh
    /// links) and registered clients seen at once, counted when a client registers.
    fn count_peaks(&mut self) {
        let clients = self
            .conns
            .values()
            .filter(|c| c.conn.state == ConnState::Registered)
            .count() as u64;
        let connections = self.conns.len() as u64 + self.node.established_links();
        let c = &mut self.counters;
        c.max_clients = c.max_clients.max(clients);
        c.max_connections = c.max_connections.max(connections);
    }

    /// Record what the node sees now if a client just started listening (no notices for what was there before).
    pub(super) fn prime_observers(&mut self) {
        if !self.has_listeners() {
            return;
        }
        if self.seen.links.is_none() {
            self.seen.links = Some(self.node.linked_peers());
        }
        if !self.seen.primed {
            let links = self.seen.links.take();
            self.seen = MeshSeen {
                links,
                ..self.mesh_now()
            };
        }
    }

    /// Compare the established links with the last call's (see the module docs).
    pub(super) fn observe_links(&mut self) {
        if !self.has_listeners() {
            self.seen.links = None;
            return;
        }
        let now = self.node.linked_peers();
        let Some(before) = self.seen.links.replace(now.clone()) else {
            return;
        };
        for id in now.difference(&before) {
            let t = text::link_established(&self.server_name_of(*id));
            self.snotice(SNO_MESH, &t);
        }
        for id in before.difference(&now) {
            let t = text::link_closed(&self.server_name_of(*id));
            self.snotice(SNO_MESH, &t);
        }
    }

    /// Compare what the node sees with the last observation (see the module docs); `events` are the events inserted
    /// since, for quit reasons.
    pub(super) fn observe_mesh(&mut self, events: &[Event]) {
        if !self.has_listeners() {
            let links = self.seen.links.take();
            self.seen = MeshSeen {
                links,
                ..MeshSeen::default()
            };
            return;
        }
        let now = self.mesh_now();
        let before = std::mem::replace(&mut self.seen, now.clone());
        self.seen.links = before.links.clone();
        if !before.primed {
            return;
        }
        let mut notices: Vec<(u32, String)> = Vec::new();
        let me = self.node.origin().server;
        let my_name = self.cfg.server_name.clone();
        for id in now.visible.difference(&before.visible) {
            notices.push((
                SNO_NETWORK,
                text::net_junction(&my_name, &self.server_name_of(*id)),
            ));
        }
        for id in before.visible.difference(&now.visible) {
            notices.push((
                SNO_NETWORK,
                text::net_break(&my_name, &self.server_name_of(*id)),
            ));
        }
        // P10 servers behind the border: IRCu's own junction and break notices.
        for (n, (name, uplink)) in &now.p10_servers {
            if !before.p10_servers.contains_key(n) {
                notices.push((SNO_NETWORK, text::net_junction(uplink, name)));
            }
        }
        let squits = p10_squit_reasons(events);
        for (n, (name, uplink)) in &before.p10_servers {
            if !now.p10_servers.contains_key(n) {
                let reason = squits
                    .get(n)
                    .or(squits.get(&u16::MAX))
                    .map_or(crate::diff::SPLIT_REASON, String::as_str);
                notices.push((SNO_NETWORK, text::p10_net_break(uplink, name, reason)));
            }
        }
        let mut reasons: BTreeMap<SessionId, String> = events
            .iter()
            .filter_map(|e| match &e.payload {
                Payload::UserQuit { session, reason } => Some((*session, reason.clone())),
                _ => None,
            })
            .collect();
        let victims: BTreeMap<SessionId, (String, Option<String>)> = self
            .applied_kills(events)
            .iter()
            .filter_map(|k| {
                let u = before.users.get(&k.target)?;
                let addr = self
                    .conn_of(k.target)
                    .and_then(|c| self.conns.get(&c))
                    .map(|c| format!("{}@{}", u.ident, c.conn.peer.ip));
                Some((k.target, (u.nick.clone(), addr)))
            })
            .collect();
        for (victim, mask, notice, reason) in self.kill_notices(events, &victims) {
            reasons.insert(victim, reason);
            notices.push((mask, notice));
        }
        // A P10 user is a remote user even on the border, named after its P10 server; one that came with its server's
        // junction (or during its burst) is part of it.
        let p10_name = |seen: &MeshSeen, s: u16| seen.p10_servers.get(&s).map(|(n, _)| n.clone());
        for (id, u) in &now.users {
            match before.users.get(id) {
                None if u.p10.is_some() => {
                    let s = u.p10.unwrap_or_default();
                    let bursting = self
                        .node
                        .state()
                        .p10
                        .servers
                        .get(&ircu3_core::p10::ServerNumeric(s))
                        .is_none_or(|f| f.bursting);
                    if before.p10_servers.contains_key(&s) && !bursting {
                        let server = p10_name(&now, s).unwrap_or_default();
                        let t = text::remote_connecting(
                            &u.nick,
                            &u.ident,
                            &u.host,
                            &u.realname,
                            &server,
                        );
                        notices.push((SNO_REMOTECONNEXIT, t));
                    }
                }
                None if u.server != me && before.visible.contains(&u.server) => {
                    let t = text::remote_connecting(
                        &u.nick,
                        &u.ident,
                        &u.host,
                        &u.realname,
                        &self.server_name_of(u.server),
                    );
                    notices.push((SNO_REMOTECONNEXIT, t));
                }
                Some(old) if old.oper != u.oper => {
                    let server = self.server_name_of(u.server);
                    // The displayed host: a notice mask may be held by non-operators.
                    let shown = u.hidden_host.as_deref().unwrap_or(&u.host);
                    // IRCu notices only its own clients' `OPER` (`server/oper.rs` here), and never an operator
                    // losing `+o`; those, and another server's user, are ircu3 extras on the opt-in
                    // `SNO_REMOTECONNEXIT`.
                    let remote = u.server != me;
                    match u.oper {
                        Some(_) if remote => notices.push((
                            SNO_REMOTECONNEXIT,
                            text::remote_now_operator(&u.nick, &u.ident, shown, &server),
                        )),
                        Some(_) => {}
                        None => notices.push((
                            SNO_REMOTECONNEXIT,
                            text::no_longer_operator(&u.nick, &u.ident, shown, &server),
                        )),
                    }
                    if old.nick != u.nick {
                        let t = text::nick_change(&old.nick, &u.nick, &u.ident, &u.host, &server);
                        notices.push((SNO_NICKCHG, t));
                    }
                }
                Some(old) if old.nick != u.nick => {
                    let t = text::nick_change(
                        &old.nick,
                        &u.nick,
                        &u.ident,
                        &u.host,
                        &self.server_name_of(u.server),
                    );
                    notices.push((SNO_NICKCHG, t));
                }
                _ => {}
            }
        }
        for (id, u) in &before.users {
            if now.users.contains_key(id) {
                continue;
            }
            let server = match u.p10 {
                // Gone with its P10 server: part of the break.
                Some(s) if !now.p10_servers.contains_key(&s) => continue,
                Some(s) => p10_name(&before, s).unwrap_or_default(),
                None if u.server == me || !now.visible.contains(&u.server) => continue,
                None => self.server_name_of(u.server),
            };
            let reason = reasons.get(id).map_or("Quit", String::as_str);
            let t = text::remote_exiting(&u.nick, &u.ident, &u.host, reason, &server);
            notices.push((SNO_REMOTECONNEXIT, t));
        }
        if now.side != before.side
            && let Some(side) = &now.side
        {
            let names = self.member_names(side);
            let shrunk = before.side.as_ref().is_none_or(|b| side.is_subset(b));
            let t = if shrunk {
                text::partition(&names)
            } else {
                text::merge(&names)
            };
            notices.push((SNO_MESH, t));
        }
        for (id, inc) in &now.restarted {
            if before.restarted.get(id) != Some(inc) {
                notices.push((SNO_MESH, text::server_restarted(&self.server_name_of(*id))));
            }
        }
        if let Some((version, members)) = &now.network
            && before.network.as_ref().is_none_or(|(v, _)| v != version)
        {
            let empty = BTreeSet::new();
            let old = before.network.as_ref().map_or(&empty, |(_, m)| m);
            let added: Vec<String> = members.difference(old).cloned().collect();
            let removed: Vec<String> = old.difference(members).cloned().collect();
            notices.push((SNO_MESH, text::network_config(*version, &added, &removed)));
        }
        if now.rules_version > before.rules_version {
            notices.push((SNO_NETWORK, text::rules_activated(now.rules_version)));
        }
        for (mask, t) in notices {
            self.snotice(mask, &t);
        }
    }

    /// What the node sees now.
    fn mesh_now(&self) -> MeshSeen {
        let state = self.node.state();
        let settings = ircu3_core::rules::settings(state);
        let users = state
            .users
            .iter()
            .filter(|(id, _)| self.is_visible(**id))
            .map(|(&id, u)| {
                let shown = ircu3_core::rules::displayed_host(u, &settings);
                let seen = SeenUser {
                    nick: u.nick.clone(),
                    ident: u.ident.clone(),
                    hidden_host: (*shown != u.host).then(|| shown.into_owned()),
                    host: u.host.clone(),
                    server: u.owner.server,
                    realname: u.realname.clone(),
                    oper: u.oper.as_ref().map(|_| true),
                    p10: state.p10.user(id).map(|f| f.server.0),
                };
                (id, seen)
            })
            .collect();
        MeshSeen {
            primed: true,
            visible: self.node.linked_servers().clone(),
            users,
            rules_version: state.rules_version,
            network: state.network.as_ref().map(|n| {
                let members = n.members.iter().map(|m| m.name.clone()).collect();
                (n.version, members)
            }),
            side: state.side.clone(),
            restarted: state.restarted.clone(),
            links: None,
            p10_servers: self.p10_seen(),
        }
    }

    /// The P10 servers behind a visible border, with their uplinks' names (the border's for its peer).
    fn p10_seen(&self) -> BTreeMap<u16, (String, String)> {
        crate::commands::servers::p10_tree(self)
            .into_iter()
            .map(|e| (e.numeric.0, (e.name, e.uplink)))
            .collect()
    }

    /// Client-facing names of `ids`, sorted.
    fn member_names(&self, ids: &BTreeSet<ServerId>) -> Vec<String> {
        let mut names: Vec<String> = ids.iter().map(|id| self.server_name_of(*id)).collect();
        names.sort();
        names
    }
}

/// One channel mode change of a `HACK(4)` notice: added or removed, the letter, its argument.
type Hack4Change = (bool, char, Option<String>);

/// ircu2 `MAXMODEPARAMS`: a mode buffer is flushed, and so a `HACK(4)` notice written, every six arguments.
const MAX_MODE_PARAMS: usize = 6;

impl Server {
    /// The source a `HACK(4)` notice names (ircu2 `modebuf_flush_int`): `source` under `HIS_SNOTICES`, else the
    /// hidden server name under `HIS_MODEWHO` (every `HACK(4)` change is an `OPMODE` or a server's), else `source`.
    fn hack4_source(&self, source: &str) -> String {
        let his = &self.cfg.his;
        if his.modewho && !his.snotices {
            his.servername.clone()
        } else {
            source.to_string()
        }
    }

    /// `HACK(4): <source> MODE <channel> <modes> [<ts>]` (`SNO_HACK4`, ircu2 `modebuf_flush_int`) for the forced
    /// changes of an `OPMODE`, a P10 `OPMODE` or a uworld server's `MODE` of `channel`, as they change the channel now
    /// (call it before they apply): what would change nothing is left out, as ircu2's mode buffer leaves it out. A
    /// forced deop of a channel service (`+k`) is also `Deop of +k user on <channel> by <server>` (ircu2
    /// `mode_parse_client`), `deop_server` being the source's server.
    pub(crate) fn notice_forced_modes(
        &mut self,
        source: &str,
        deop_server: &str,
        channel: &str,
        changes: &[ircu3_core::event::ModeChange],
    ) {
        for t in self.forced_modes_notices(source, deop_server, channel, changes) {
            self.snotice(SNO_HACK4, &t);
        }
    }

    /// The texts of [`Server::notice_forced_modes`].
    pub(crate) fn forced_modes_notices(
        &self,
        source: &str,
        deop_server: &str,
        channel: &str,
        changes: &[ircu3_core::event::ModeChange],
    ) -> Vec<String> {
        use ircu3_core::event::ModeChange;
        let state = self.node.state();
        let Some(chan) = state
            .channels
            .get(&ircu3_core::rules::casefold_rfc1459(channel))
        else {
            return Vec::new();
        };
        let nick = |s: &SessionId| state.users.get(s).map(|u| u.nick.clone());
        let mut out: Vec<Hack4Change> = Vec::new();
        let mut deops = Vec::new();
        for change in changes {
            match change {
                ModeChange::Flag { flag, on } => {
                    if chan_flag(&chan.modes, *flag) != *on {
                        out.push((*on, crate::render::flag_letter(*flag), None));
                    }
                }
                ModeChange::Key(Some(key)) => out.push((true, 'k', Some(key.clone()))),
                ModeChange::Key(None) => {
                    if let Some(key) = &chan.modes.key {
                        out.push((false, 'k', Some(key.clone())));
                    }
                }
                ModeChange::Limit(Some(l)) if *l > 0 => out.push((true, 'l', Some(l.to_string()))),
                ModeChange::Limit(_) => {
                    if chan.modes.limit.is_some() {
                        out.push((false, 'l', None));
                    }
                }
                ModeChange::Op { target, on } | ModeChange::Voice { target, on } => {
                    let op = matches!(change, ModeChange::Op { .. });
                    let Some(m) = chan.members.get(target) else {
                        continue;
                    };
                    if (if op { m.op } else { m.voice }) == *on {
                        continue;
                    }
                    let Some(n) = nick(target) else {
                        continue;
                    };
                    if op && !*on && state.users.get(target).is_some_and(|u| u.umodes.chserv) {
                        deops.push(format!("Deop of +k user on {} by {deop_server}", chan.name));
                    }
                    out.push((*on, if op { 'o' } else { 'v' }, Some(n)));
                }
                ModeChange::Ban { mask, on } | ModeChange::Except { mask, on } => {
                    let (list, letter) = match change {
                        ModeChange::Ban { .. } => (&chan.bans, 'b'),
                        _ => (&chan.excepts, 'e'),
                    };
                    let present = list.contains_key(&ircu3_core::rules::casefold_rfc1459(mask));
                    if present != *on {
                        out.push((*on, letter, Some(mask.clone())));
                    }
                }
            }
        }
        deops.extend(hack4_texts(&self.hack4_source(source), chan, &out));
        deops
    }

    /// The `HACK(4)` notice of a `CLEARMODE` (an operator's or a P10 server's) of `channel` for the letters of `modes`,
    /// with what it clears now (call it before it applies; ircu2 `do_clearmode`): the flags, the key and the limit
    /// set, every ban, every op and voice.
    pub(crate) fn notice_clearmode(&mut self, source: &str, channel: &str, modes: &str) {
        for t in self.clearmode_notices(source, channel, modes) {
            self.snotice(SNO_HACK4, &t);
        }
    }

    /// The texts of [`Server::notice_clearmode`].
    pub(crate) fn clearmode_notices(
        &self,
        source: &str,
        channel: &str,
        modes: &str,
    ) -> Vec<String> {
        let state = self.node.state();
        let Some(chan) = state
            .channels
            .get(&ircu3_core::rules::casefold_rfc1459(channel))
        else {
            return Vec::new();
        };
        let m = &chan.modes;
        let mut out: Vec<Hack4Change> = Vec::new();
        for c in modes.chars() {
            let set = match c {
                'p' => m.private,
                's' => m.secret,
                'm' => m.moderated,
                't' => m.topic_ops,
                'i' => m.invite_only,
                'n' => m.no_external,
                'r' => m.reg_only,
                'D' => m.del_joins,
                'c' => m.no_colour,
                'C' => m.no_ctcp,
                'u' => m.no_part_msgs,
                'M' => m.moderate_noreg,
                'Z' => m.tls_only,
                'l' => m.limit.is_some(),
                _ => false,
            };
            if set {
                out.push((false, c, None));
            }
        }
        if modes.contains('k')
            && let Some(key) = &m.key
        {
            out.push((false, 'k', Some(key.clone())));
        }
        if modes.contains('b') {
            // From the head of the list (`m_clearmode.c` 184-194).
            out.extend(
                ircu3_core::chanlist::listed(&chan.bans)
                    .into_iter()
                    .map(|b| (false, 'b', Some(b.mask.clone()))),
            );
        }
        for (sid, mem) in &chan.members {
            let Some(user) = state.users.get(sid) else {
                continue;
            };
            if mem.op && modes.contains('o') {
                out.push((false, 'o', Some(user.nick.clone())));
            }
            if mem.voice && modes.contains('v') {
                out.push((false, 'v', Some(user.nick.clone())));
            }
        }
        hack4_texts(&self.hack4_source(source), chan, &out)
    }
}

/// Whether the boolean mode `flag` is set in `modes`.
fn chan_flag(modes: &ircu3_core::state::ChannelModes, flag: ircu3_core::event::ChanFlag) -> bool {
    use ircu3_core::event::ChanFlag;
    match flag {
        ChanFlag::InviteOnly => modes.invite_only,
        ChanFlag::Moderated => modes.moderated,
        ChanFlag::NoExternal => modes.no_external,
        ChanFlag::TopicOps => modes.topic_ops,
        ChanFlag::Secret => modes.secret,
        ChanFlag::Private => modes.private,
        ChanFlag::RegOnly => modes.reg_only,
        ChanFlag::DelJoins => modes.del_joins,
        ChanFlag::Registered => modes.registered,
        ChanFlag::NoColour => modes.no_colour,
        ChanFlag::NoCtcp => modes.no_ctcp,
        ChanFlag::NoPartMsgs => modes.no_part_msgs,
        ChanFlag::ModerateNoReg => modes.moderate_noreg,
        ChanFlag::TlsOnly => modes.tls_only,
    }
}

/// The `HACK(4)` texts of `changes` of `chan`: ircu2's `%s%s%s%s%s%s` of removed and added letters, then removed and
/// added arguments, a new notice every [`MAX_MODE_PARAMS`] arguments as the mode buffer flushes; the letters without
/// an argument go in the first, in the mode buffer's order, before the others in the order `mode_parse` queues them
/// (`channel.c` `modebuf_flush_int`).
fn hack4_texts(
    source: &str,
    chan: &ircu3_core::state::Channel,
    changes: &[Hack4Change],
) -> Vec<String> {
    use crate::render::{mode_parse_rank, modebuf_flag_rank};
    let ts = chan.created.wall_ms / 1000;
    let (mut plain, mut with_args): (Vec<&Hack4Change>, Vec<&Hack4Change>) =
        changes.iter().partition(|c| c.2.is_none());
    plain.sort_by_key(|c| modebuf_flag_rank(c.1));
    with_args.sort_by_key(|c| mode_parse_rank(c.1));
    let mut chunks: Vec<Vec<&Hack4Change>> = with_args
        .chunks(MAX_MODE_PARAMS)
        .map(<[&Hack4Change]>::to_vec)
        .collect();
    if chunks.is_empty() {
        chunks.push(Vec::new());
    }
    chunks[0].splice(0..0, plain);
    chunks
        .into_iter()
        .filter(|c| !c.is_empty())
        .map(|chunk| {
            let (mut rem, mut add, mut rem_args, mut add_args) =
                (String::new(), String::new(), String::new(), String::new());
            for (on, letter, arg) in chunk {
                let (letters, args) = if *on {
                    (&mut add, &mut add_args)
                } else {
                    (&mut rem, &mut rem_args)
                };
                letters.push(*letter);
                if let Some(a) = arg {
                    args.push(' ');
                    args.push_str(a);
                }
            }
            let rem = if rem.is_empty() {
                rem
            } else {
                format!("-{rem}")
            };
            let add = if add.is_empty() {
                add
            } else {
                format!("+{add}")
            };
            format!(
                "HACK(4): {source} MODE {} {rem}{add}{rem_args}{add_args} [{ts}]",
                chan.name
            )
        })
        .collect()
}

/// The reasons of the P10 `SQUIT`s among `events`, by server numeric; a `SQUIT` of the mesh's own numeric (the whole
/// P10 side) under `u16::MAX`.
fn p10_squit_reasons(events: &[Event]) -> BTreeMap<u16, String> {
    let mut out = BTreeMap::new();
    for e in events {
        let Payload::P10Ops { ops } = &e.payload else {
            continue;
        };
        for op in ops {
            if let ircu3_core::p10::P10Op::Squit { numeric, reason } = op {
                out.insert(numeric.0, reason.clone());
                out.insert(u16::MAX, reason.clone());
            }
        }
    }
    out
}
