//! `Summary`: the compact `/summary` view of a [`NodeSnapshot`], cheap to poll every second.
//!
//! Keeps identity, health, the mesh view (links, reachable/visible/excluded servers), the
//! network config's version, members and links, and a flat projection of users and channels.
//! Leaves out the heavy parts of `/state`: full state internals, the network config chain, seq
//! vectors, frontiers, the archive and counters.
//!
//! Adds the mesh as this node hears it through beacon digests (`mesh`): every server's direct links,
//! whom it hears, its branch, rules version, state digest and how long ago it was heard. One node's summary is
//! enough to draw the whole mesh and to see whether every server's state agrees.
//!
//! A running node builds it in place ([`Node::summary`], [`Node::overview`]) from its live state, without the copy
//! of the whole state a snapshot makes; [`summarize`] builds the same summary from a snapshot.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use ircu3_core::ids::{Incarnation, OriginId, ServerId};
use ircu3_core::netconfig::NetRole;
use ircu3_core::rules::casefold_rfc1459;
use ircu3_core::state::{Channel, ChannelModes, State};
use serde::{Deserialize, Serialize};

use crate::frame::{DialReport, HoldReport};
use crate::io::{Counters, LinkHold, LinkInfo, MeshServer, NodeSnapshot, Phase, SoftSplit};
use crate::node::{Node, P10LinkGate};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    pub server_name: String,
    pub server_id: ServerId,
    pub incarnation: Incarnation,
    /// This server's version string, as its IRC `351` reply and every other server show it (`ircu3-v0.1.0`,
    /// `ircu3-5f40bb6942d2-dirty`); `None` from a server that reports none.
    #[serde(default)]
    pub version: Option<String>,
    pub ready: bool,
    pub halted: Option<String>,
    pub stalled: bool,
    pub phase: Phase,
    pub rules_version: u16,
    pub majority: bool,
    /// The accepted network config's version; `None` before the first one applies.
    pub net_version: Option<u64>,
    /// Members of the accepted network config, by ascending id; empty without one.
    pub net_members: Vec<SummaryMember>,
    /// Links of the accepted network config, by member name; empty without one.
    pub net_links: Vec<(String, String)>,
    pub state_hash: String,
    pub log_len: u64,
    pub links: Vec<SummaryLink>,
    pub reachable: Vec<ServerId>,
    pub visible: Vec<ServerId>,
    /// No reachable server is known not to show this one (`unseen_by` is empty). A Ready node that stays false is
    /// a silent outage: its users are hidden elsewhere and, while it is outside its branch's side, registrations on it
    /// are not applied (split-semantics.md, "Visible to the network").
    #[serde(default = "default_true")]
    pub visible_to_network: bool,
    /// Reachable servers that, as far as this node can tell, do not show it (`Node::unseen_by`).
    #[serde(default)]
    pub unseen_by: Vec<ServerId>,
    /// Reachable servers this node does not show (`reachable ∖ visible`). Non-empty for long: the other side of the
    /// same outage, seen from here.
    #[serde(default)]
    pub hidden_reachable: Vec<ServerId>,
    /// The soft split (split-semantics.md, "Soft split"): servers a `Partition` cut off whose users clients still
    /// see until a `Netsplit` or a heal, each with the wall time (ms) of that `Partition`. Messages from them are
    /// held until the heal.
    #[serde(default)]
    pub soft_split: Vec<SoftSplit>,
    pub user_count: usize,
    pub channel_count: usize,
    /// Every server this node knows of (see [`summarize`]), by ascending id.
    pub servers: Vec<SummaryServer>,
    /// By casefolded nick.
    pub users: Vec<SummaryUser>,
    /// By casefolded name.
    pub channels: Vec<SummaryChannel>,
    /// Every server as this node hears it through beacon digests, by ascending id (self included).
    /// Empty from older nodes.
    #[serde(default)]
    pub mesh: Vec<SummaryMeshServer>,
    /// This server's P10 link gate (`NodeSnapshot::p10_link`): `open` while it may hold a P10 link.
    #[serde(default)]
    pub p10_link: P10LinkGate,
    /// This server's link hold-downs (`NodeSnapshot::link_holds`): operator `SQUIT`s and flap damping.
    #[serde(default)]
    pub link_holds: Vec<LinkHold>,
    /// Configured link neighbours this server dials and has failed to reach since its last link to them, by
    /// ascending peer id. The node does not know about dials: [`summarize`] leaves it empty and the host fills it in
    /// (`ircu3_host::admin`). Empty from older servers.
    #[serde(default)]
    pub dials: Vec<SummaryDial>,
}

/// A peer this server dials and has not reached since its last link to it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SummaryDial {
    pub peer: ServerId,
    /// Dial attempts that failed in a row.
    pub failures: u32,
    /// Why the latest attempt failed (`connect: Connection refused`, `handshake: ...`, `connect: timed out`).
    pub error: String,
    /// Wall time (ms since the epoch) of the first failure of the run.
    pub failing_since_ms: u64,
    /// Wall time (ms since the epoch) of the latest failure.
    pub last_failure_ms: u64,
}

/// One server in the mesh section (`io::MeshServer` for JSON readers).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SummaryMeshServer {
    pub id: ServerId,
    /// From the network config (or this node's own name); `None` if unknown.
    pub name: Option<String>,
    /// The incarnation its latest beacon came from; `None`: never heard.
    pub incarnation: Option<Incarnation>,
    pub reachable: bool,
    /// Ms since its latest beacon arrived; `None` for the summarised node itself and servers never heard.
    pub heard_ms_ago: Option<u64>,
    /// Its announced beacon interval (2000 while idle).
    pub interval_ms: Option<u64>,
    /// `server:incarnation/seq` of its last effective Partition or Merge; `None` while it never partitioned (or
    /// never heard).
    pub branch: Option<String>,
    pub max_rules_version: Option<u16>,
    /// The rules version active on it.
    pub rules_version: Option<u16>,
    /// The first 8 bytes of its state hash, hex.
    pub state_digest: Option<String>,
    /// Events applied to its state (the sum of its applied seq vector): with equal digests, servers agree; with
    /// different counts, one is behind.
    pub applied: Option<u64>,
    /// Its direct links, from its latest report (kept while it is unreachable); `None` if none was heard.
    pub links: Option<Vec<SummaryPeer>>,
    /// The servers it hears.
    pub hears: Option<Vec<ServerId>>,
    /// Its account of each of its link neighbours, from its latest report; `None` if no report with them was heard.
    #[serde(default)]
    pub link_reports: Option<Vec<SummaryLinkReport>>,
    /// Its version string, as its IRC `351` reply shows it (`ircu3-v0.1.0`, `ircu3-5f40bb6942d2`), from its latest
    /// report (this server's own for itself). `None`: unknown, until a topology of the server arrives, or for a server
    /// that reports no version.
    #[serde(default)]
    pub version: Option<String>,
}

/// What a server reports about one of its link neighbours. Times are wall times in ms since the
/// epoch on that server's clock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SummaryLinkReport {
    pub peer: ServerId,
    /// Since when the link is in the state the server's `links` give it: established (or TLS up) since then, or,
    /// without a link, down since then. `None`: not linked since the server started.
    pub since_ms: Option<u64>,
    /// The server holds the link down (an operator `SQUIT` or flap damping) until `until_ms`.
    pub hold: Option<HoldReport>,
    /// The server dials the peer and its dials are failing.
    pub dial: Option<DialReport>,
}

/// A direct link in a mesh report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SummaryPeer {
    pub peer: ServerId,
    pub state: LinkState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SummaryMember {
    pub id: ServerId,
    pub name: String,
    pub role: NetRole,
    pub votes: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LinkState {
    /// TLS up, hello not yet received.
    Handshake,
    Established,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SummaryLink {
    pub peer: ServerId,
    pub peer_incarnation: Option<Incarnation>,
    pub state: LinkState,
    /// The mesh protocol version negotiated with the peer; `None` while its preamble is awaited.
    #[serde(default)]
    pub protocol: Option<u16>,
    /// Wall time (ms since the epoch) the link was established; `None` while it is not (or not recorded).
    #[serde(default)]
    pub established_ms: Option<u64>,
    /// Wall time (ms) the server came to hold everything the peer held at the handshake; `None` before.
    #[serde(default)]
    pub synced_ms: Option<u64>,
    /// Wall time (ms) the peer came to hold what the server replayed to it at the handshake; `None` before.
    #[serde(default)]
    pub peer_synced_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SummaryServer {
    pub id: ServerId,
    /// From the network config (or this node's own name); `None` if unknown.
    pub name: Option<String>,
    /// The highest incarnation this node has seen for the server, if any.
    pub incarnation: Option<Incarnation>,
    pub reachable: bool,
    pub visible: bool,
    /// That highest incarnation is excluded.
    pub excluded: bool,
    pub member: bool,
    /// Users on the server. Absent from older nodes (0).
    #[serde(default)]
    pub users: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SummaryUser {
    pub nick: String,
    pub server: ServerId,
    pub account: Option<String>,
    /// Hydra: the servers of the session's standby attachments, ascending; empty for other users and from
    /// older nodes.
    #[serde(default)]
    pub standbys: Vec<ServerId>,
    /// Hydra: the session's generation (promotions so far); 0 for other users and from older nodes.
    #[serde(default)]
    pub generation: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SummaryChannel {
    pub name: String,
    /// `@` for op, then `+` for voice, then the nick; by casefolded nick.
    pub members: Vec<String>,
    /// Flag letters, e.g. `+ntk` (the key itself is left out).
    pub modes: String,
    pub limit: Option<u32>,
    pub topic: Option<String>,
}

/// `visible_to_network` of a summary from a node that did not report it: nothing known against it.
fn default_true() -> bool {
    true
}

/// A summary with what a metrics scrape needs beyond it: the node's counters, the state's side and the P10 side.
/// Built by [`Node::overview`] straight from the live node, or from a snapshot ([`Overview::of_snapshot`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Overview {
    pub summary: Summary,
    pub counters: Counters,
    /// `State::side`: the servers on this node's side of the last split; `None` while the state never partitioned.
    pub side: Option<BTreeSet<ServerId>>,
    /// `P10State::owner`: the origin holding the P10 side, if any.
    pub p10_owner: Option<OriginId>,
    /// Servers of the P10 side.
    pub p10_servers: usize,
    /// Users of the P10 side.
    pub p10_users: usize,
}

impl Overview {
    /// The overview of `snap`; with `lists`, its summary carries the user and channel lists.
    pub fn of_snapshot(snap: &NodeSnapshot, lists: bool) -> Overview {
        Overview::of(&Source::of_snapshot(snap), snap.counters, lists)
    }

    fn of(src: &Source<'_>, counters: Counters, lists: bool) -> Overview {
        let state = src.state;
        Overview {
            summary: build(src, lists),
            counters,
            side: state.side.clone(),
            p10_owner: state.p10.owner,
            p10_servers: state.p10.servers.len(),
            p10_users: state.p10.users.len(),
        }
    }
}

/// What a summary is built from, borrowed from a [`NodeSnapshot`] or straight from a live node, so both give the
/// same summary.
struct Source<'a> {
    server_name: &'a str,
    server_id: ServerId,
    incarnation: Incarnation,
    ready: bool,
    halted: Option<&'a str>,
    stalled: bool,
    phase: Phase,
    rules_version: u16,
    majority: bool,
    state_hash: Cow<'a, str>,
    log_len: u64,
    /// The state, read in place: only the parts a summary shows are copied.
    state: &'a State,
    links: Cow<'a, [LinkInfo]>,
    reachable: Cow<'a, [ServerId]>,
    visible: Cow<'a, [ServerId]>,
    unseen_by: Cow<'a, [ServerId]>,
    soft_split: Cow<'a, [SoftSplit]>,
    mesh: Cow<'a, [MeshServer]>,
    p10_link: P10LinkGate,
    link_holds: Cow<'a, [LinkHold]>,
}

impl<'a> Source<'a> {
    fn of_snapshot(snap: &'a NodeSnapshot) -> Source<'a> {
        Source {
            server_name: &snap.server_name,
            server_id: snap.server_id,
            incarnation: snap.incarnation,
            ready: snap.ready,
            halted: snap.halted.as_deref(),
            stalled: snap.stalled,
            phase: snap.phase,
            rules_version: snap.rules_version,
            majority: snap.majority,
            state_hash: Cow::Borrowed(&snap.state_hash),
            log_len: snap.log_len,
            state: &snap.state,
            links: Cow::Borrowed(&snap.links),
            reachable: Cow::Borrowed(&snap.reachable),
            visible: Cow::Borrowed(&snap.visible),
            unseen_by: Cow::Borrowed(&snap.unseen_by),
            soft_split: Cow::Borrowed(&snap.soft_split),
            mesh: Cow::Borrowed(&snap.mesh),
            p10_link: snap.p10_link,
            link_holds: Cow::Borrowed(&snap.link_holds),
        }
    }

    /// `node` as [`Node::snapshot`] would describe it, without copying its state.
    fn of_node(node: &'a Node) -> Source<'a> {
        let view = node.status_view();
        Source {
            server_name: &node.config().server_name,
            server_id: view.server_id,
            incarnation: view.incarnation,
            ready: view.ready,
            halted: view.halted,
            stalled: view.stalled,
            phase: view.phase,
            rules_version: node.state().rules_version,
            majority: view.majority,
            state_hash: Cow::Owned(view.state_hash),
            log_len: view.log_len,
            state: node.state(),
            links: Cow::Owned(view.links),
            reachable: Cow::Owned(view.reachable),
            visible: Cow::Owned(view.visible),
            unseen_by: Cow::Owned(view.unseen_by),
            soft_split: Cow::Owned(view.soft_split),
            mesh: Cow::Owned(view.mesh),
            p10_link: view.p10_link,
            link_holds: Cow::Owned(view.link_holds),
        }
    }
}

impl Node {
    /// The `/summary` view of this node, built from its live state without copying it: [`summarize`] of
    /// [`Node::snapshot`], at a fraction of the cost. Without `lists`, as [`summarize_brief`]: its cost then does not
    /// grow with the number of users or channels (the users per server come from `State::user_index`).
    pub fn summary(&self, lists: bool) -> Summary {
        build(&Source::of_node(self), lists)
    }

    /// [`Node::summary`] with the counters, the side and the P10 side: what a metrics scrape reads.
    pub fn overview(&self, lists: bool) -> Overview {
        Overview::of(&Source::of_node(self), self.counters(), lists)
    }
}

/// The `/summary` view of `snap`.
///
/// Known servers: the network config's members, this node, link peers, reachable and visible
/// servers, owners of users and excluded or restarted servers. A server's incarnation is the
/// highest one seen in any of those (this node's own is exact).
pub fn summarize(snap: &NodeSnapshot) -> Summary {
    build(&Source::of_snapshot(snap), true)
}

/// [`summarize`] without the `users` and `channels` lists (their counts, and the users per server, are kept): what a
/// poller that draws the mesh needs every second. A running node builds it in place ([`Node::summary`] without the
/// lists), at a cost that does not grow with the number of users.
pub fn summarize_brief(snap: &NodeSnapshot) -> Summary {
    build(&Source::of_snapshot(snap), false)
}

/// The number of users of each owner: from the state's user index while it is in step with the users, else counted.
fn users_by_owner(state: &State) -> Cow<'_, BTreeMap<OriginId, usize>> {
    if let Some(counts) = state.user_index.users_by_owner(&state.users) {
        return Cow::Borrowed(counts);
    }
    let mut counts: BTreeMap<OriginId, usize> = BTreeMap::new();
    for u in state.users.values() {
        *counts.entry(u.owner).or_default() += 1;
    }
    Cow::Owned(counts)
}

fn build(src: &Source<'_>, lists: bool) -> Summary {
    let state = src.state;
    let net = state.network.as_ref();
    let reachable: BTreeSet<ServerId> = src.reachable.iter().copied().collect();
    let visible: BTreeSet<ServerId> = src.visible.iter().copied().collect();

    let mut incarnations: BTreeMap<ServerId, Option<Incarnation>> = BTreeMap::new();
    let mut see = |s: ServerId, inc: Option<Incarnation>| {
        let e = incarnations.entry(s).or_default();
        *e = (*e).max(inc);
    };
    for m in net.map(|n| n.members.as_slice()).unwrap_or_default() {
        see(m.id, None);
    }
    for &s in reachable.iter().chain(&visible) {
        see(s, None);
    }
    for l in src.links.iter() {
        see(l.peer, l.peer_incarnation);
    }
    let mut per_server: BTreeMap<ServerId, usize> = BTreeMap::new();
    for (o, &n) in users_by_owner(state).iter() {
        see(o.server, Some(o.incarnation));
        *per_server.entry(o.server).or_default() += n;
    }
    for o in state.excluded.keys() {
        see(o.server, Some(o.incarnation));
    }
    for (&s, &inc) in &state.restarted {
        see(s, Some(inc));
    }
    incarnations.insert(src.server_id, Some(src.incarnation));

    let servers = incarnations
        .into_iter()
        .map(|(id, incarnation)| {
            let member = net.and_then(|n| n.member(id));
            let name = member
                .map(|m| m.name.clone())
                .or_else(|| (id == src.server_id).then(|| src.server_name.to_owned()));
            let excluded = incarnation.is_some_and(|incarnation| {
                state
                    .excluded
                    .keys()
                    .any(|o| o.server == id && o.incarnation == incarnation)
            });
            SummaryServer {
                id,
                name,
                incarnation,
                reachable: reachable.contains(&id),
                visible: visible.contains(&id),
                excluded,
                member: member.is_some(),
                users: per_server.get(&id).copied().unwrap_or_default(),
            }
        })
        .collect();

    // Without the lists, the users and channels are not walked at all.
    let (users, channels) = if lists {
        (user_list(state), channel_list(state))
    } else {
        (Vec::new(), Vec::new())
    };

    let mesh: Vec<SummaryMeshServer> = src.mesh.iter().map(|m| mesh_server(src, m)).collect();
    Summary {
        server_name: src.server_name.to_owned(),
        server_id: src.server_id,
        incarnation: src.incarnation,
        version: mesh
            .iter()
            .find(|m| m.id == src.server_id)
            .and_then(|m| m.version.clone()),
        ready: src.ready,
        halted: src.halted.map(str::to_owned),
        stalled: src.stalled,
        phase: src.phase,
        rules_version: src.rules_version,
        majority: src.majority,
        net_version: net.map(|n| n.version),
        net_members: net
            .map(|n| {
                n.members
                    .iter()
                    .map(|m| SummaryMember {
                        id: m.id,
                        name: m.name.clone(),
                        role: m.role,
                        votes: m.votes,
                    })
                    .collect()
            })
            .unwrap_or_default(),
        net_links: net
            .map(|n| n.links.iter().map(|l| (l.a.clone(), l.b.clone())).collect())
            .unwrap_or_default(),
        state_hash: src.state_hash.clone().into_owned(),
        log_len: src.log_len,
        links: src
            .links
            .iter()
            .map(|l| SummaryLink {
                peer: l.peer,
                peer_incarnation: l.peer_incarnation,
                protocol: l.protocol,
                established_ms: l.established_ms,
                synced_ms: l.synced_ms,
                peer_synced_ms: l.peer_synced_ms,
                state: if l.established {
                    LinkState::Established
                } else {
                    LinkState::Handshake
                },
            })
            .collect(),
        visible_to_network: src.unseen_by.is_empty(),
        unseen_by: src.unseen_by.to_vec(),
        hidden_reachable: reachable.difference(&visible).copied().collect(),
        soft_split: src.soft_split.to_vec(),
        reachable: reachable.into_iter().collect(),
        visible: visible.into_iter().collect(),
        user_count: state.users.len(),
        channel_count: state.channels.len(),
        servers,
        users,
        channels,
        mesh,
        p10_link: src.p10_link,
        link_holds: src.link_holds.to_vec(),
        dials: Vec::new(),
    }
}

/// Every user, by casefolded nick.
fn user_list(state: &State) -> Vec<SummaryUser> {
    let mut users: Vec<SummaryUser> = state
        .users
        .values()
        .map(|u| SummaryUser {
            nick: u.nick.clone(),
            server: u.owner.server,
            account: u.account.clone(),
            standbys: u
                .hydra
                .as_ref()
                .map(|h| {
                    let servers: BTreeSet<ServerId> =
                        h.standbys.keys().map(|a| a.origin.server).collect();
                    servers.into_iter().collect()
                })
                .unwrap_or_default(),
            generation: u.generation.0,
        })
        .collect();
    users.sort_by_cached_key(|u| casefold_rfc1459(&u.nick));
    users
}

/// Every channel, by casefolded name (the state keys them so already).
fn channel_list(state: &State) -> Vec<SummaryChannel> {
    state.channels.values().map(|c| channel(state, c)).collect()
}

fn mesh_server(src: &Source<'_>, m: &MeshServer) -> SummaryMeshServer {
    let name = src
        .state
        .network
        .as_ref()
        .and_then(|n| n.member(m.server))
        .map(|mb| mb.name.clone())
        .or_else(|| m.name.clone())
        .or_else(|| (m.server == src.server_id).then(|| src.server_name.to_owned()));
    SummaryMeshServer {
        id: m.server,
        name,
        incarnation: m.incarnation,
        reachable: m.reachable,
        heard_ms_ago: m.heard_ms_ago,
        interval_ms: m.interval_ms,
        branch: m
            .branch
            .map(|(o, seq)| format!("{}:{}/{seq}", o.server.0, o.incarnation.0)),
        max_rules_version: m.max_rules_version,
        rules_version: m.state.map(|d| d.rules_version),
        state_digest: m
            .state
            .map(|d| d.hash.iter().map(|b| format!("{b:02x}")).collect()),
        applied: m.state.map(|d| d.applied),
        links: m.links.as_ref().map(|links| {
            links
                .iter()
                .map(|l| SummaryPeer {
                    peer: l.peer,
                    state: if l.established {
                        LinkState::Established
                    } else {
                        LinkState::Handshake
                    },
                })
                .collect()
        }),
        hears: m.hears.clone(),
        link_reports: m.link_reports.as_ref().map(|reports| {
            reports
                .iter()
                .map(|r| SummaryLinkReport {
                    peer: r.peer,
                    since_ms: (r.since_ms != 0).then_some(r.since_ms),
                    hold: r.hold,
                    dial: r.dial.clone(),
                })
                .collect()
        }),
        version: m.version.as_ref().map(|v| v.as_str().to_owned()),
    }
}

fn channel(state: &State, c: &Channel) -> SummaryChannel {
    let mut members: Vec<(String, String)> = c
        .members
        .iter()
        .filter_map(|(sid, m)| {
            let nick = &state.users.get(sid)?.nick;
            let prefix = match (m.op, m.voice) {
                (true, true) => "@+",
                (true, false) => "@",
                (false, true) => "+",
                (false, false) => "",
            };
            Some((casefold_rfc1459(nick), format!("{prefix}{nick}")))
        })
        .collect();
    members.sort();
    SummaryChannel {
        name: c.name.clone(),
        members: members.into_iter().map(|(_, m)| m).collect(),
        modes: mode_flags(&c.modes),
        limit: c.modes.limit,
        topic: c.topic.as_ref().map(|t| t.text.clone()),
    }
}

/// `+` and the set flags in `imnpstkl` order.
fn mode_flags(m: &ChannelModes) -> String {
    let flags = [
        (m.invite_only, 'i'),
        (m.moderated, 'm'),
        (m.no_external, 'n'),
        (m.private, 'p'),
        (m.secret, 's'),
        (m.topic_ops, 't'),
        (m.key.is_some(), 'k'),
        (m.limit.is_some(), 'l'),
    ];
    std::iter::once('+')
        .chain(flags.iter().filter(|(on, _)| *on).map(|&(_, f)| f))
        .collect()
}

#[cfg(test)]
mod tests {
    use ircu3_core::hlc::Stamp;
    use ircu3_core::ids::{Generation, OriginId, SessionId, Time};
    use ircu3_core::netconfig::{NetConfig, NetLink, NetMember};
    use ircu3_core::state::{Exclusion, Membership, Topic, User};

    use super::*;
    use crate::config::{Member, NetworkConfig, NodeConfig, Role};
    use crate::io::{LinkId, LinkInfo};
    use crate::node::Node;

    fn origin(server: u32, inc: u64) -> OriginId {
        OriginId {
            server: ServerId(server),
            incarnation: Incarnation(inc),
        }
    }

    fn snapshot() -> NodeSnapshot {
        let network = NetworkConfig {
            name: "testnet".into(),
            casemapping: "rfc1459".into(),
            members: vec![Member {
                name: "hub1".into(),
                id: ServerId(1),
                role: Role::Hub,
                address: Some("hub1:7000".into()),
                cert_sha256: vec!["ab".repeat(32)],
                key_sha256: Vec::new(),
                votes: None,
                client_address: None,
            }],
            links: vec![],
        };
        let cfg = NodeConfig::with_defaults("hub1", ServerId(1), network);
        let now = Time {
            wall_ms: 1_000,
            mono_ns: 0,
        };
        Node::new(cfg, Incarnation(1_000), now).0.snapshot()
    }

    fn user(nick: &str, owner: OriginId, account: Option<&str>, channels: &[&str]) -> User {
        User {
            nick: nick.into(),
            ident: "u".into(),
            host: "h".into(),
            owner,
            generation: Generation(0),
            realname: String::new(),
            account: account.map(Into::into),
            away: None,
            channels: channels.iter().map(|c| c.to_string()).collect(),
            invisible: false,
            nick_ts: ircu3_core::hlc::Stamp::ZERO,
            hydra: None,
            ip: String::new(),
            umodes: Default::default(),
            oper: None,
            silence: Vec::new(),
            resume: None,
            bot: false,
            account_meta: Default::default(),
            connected_ms: 0,
        }
    }

    fn net_member(id: u32, name: &str, role: NetRole) -> NetMember {
        NetMember {
            id: ServerId(id),
            name: name.into(),
            role,
            votes: 1,
            address: Some(format!("{name}:7000")),
            cert_sha256: vec!["ab".repeat(32)],
            key_sha256: Vec::new(),
            client_address: None,
        }
    }

    /// hub1 (self) with members hub1, hub2, leaf3; linked to hub2; leaf3 excluded at
    /// incarnation 7; users alice@hub1 (op+voice), Bob@hub2 (voice) and carol@leaf3 in #Chat.
    fn rich() -> NodeSnapshot {
        let mut s = snapshot();
        s.state.network = Some(NetConfig {
            version: 4,
            name: "testnet".into(),
            admin_key: [0; 32],
            members: vec![
                net_member(1, "hub1", NetRole::Hub),
                net_member(2, "hub2", NetRole::Hub),
                net_member(3, "leaf3", NetRole::Leaf),
            ],
            links: vec![NetLink {
                a: "hub1".into(),
                b: "hub2".into(),
            }],
            features: Default::default(),
            limits: Default::default(),
            quorum: Default::default(),
            settings: Default::default(),
            nick_jupes: Vec::new(),
            oper_classes: ircu3_core::oper::default_oper_classes(),
            p10: None,
            registration_checks: Vec::new(),
            sline: None,
            services: Vec::new(),
        });
        s.links = vec![
            LinkInfo {
                link: LinkId(1),
                peer: ServerId(2),
                peer_incarnation: Some(Incarnation(20)),
                established: true,
                protocol: Some(3),
                established_ms: Some(1_767_225_600_000),
                synced_ms: None,
                peer_synced_ms: None,
            },
            LinkInfo {
                link: LinkId(2),
                peer: ServerId(3),
                peer_incarnation: None,
                established: false,
                protocol: None,
                established_ms: None,
                synced_ms: None,
                peer_synced_ms: None,
            },
        ];
        s.reachable = vec![ServerId(2), ServerId(1)];
        s.visible = vec![ServerId(1)];
        s.state.excluded.insert(
            origin(3, 7),
            Exclusion {
                cutoff_seq: 1,
                readmitted_to: 0,
                votes: 2,
                lowest_hub: ServerId(1),
                stamp: Stamp::ZERO,
                by: origin(1, 1_000),
                by_seq: 1,
            },
        );
        let users = [
            (
                1u128,
                user("alice", origin(1, 1_000), Some("alice"), &["#chat"]),
            ),
            (2, user("Bob", origin(2, 20), None, &["#chat"])),
            (3, user("carol", origin(3, 7), None, &["#chat"])),
        ];
        let mut ch = Channel {
            name: "#Chat".into(),
            created: Stamp::ZERO,
            members: BTreeMap::new(),
            modes: ChannelModes {
                no_external: true,
                topic_ops: true,
                key: Some("sekrit".into()),
                limit: Some(10),
                ..ChannelModes::default()
            },
            topic: Some(Topic {
                text: "hello".into(),
                set_by: "alice!u@h".into(),
                set_at: Stamp::ZERO,
            }),
            bans: BTreeMap::new(),
            excepts: BTreeMap::new(),
            invites: BTreeSet::new(),
        };
        for (sid, m) in [
            (1u128, (true, true)),
            (2, (false, true)),
            (3, (false, false)),
        ] {
            ch.members.insert(
                SessionId(sid),
                Membership {
                    op: m.0,
                    voice: m.1,
                    delayed: false,
                },
            );
        }
        for (sid, u) in users {
            s.state
                .nicks
                .insert(casefold_rfc1459(&u.nick), SessionId(sid));
            s.state.users.insert(SessionId(sid), u);
        }
        s.state.channels.insert("#chat".into(), ch);
        s
    }

    #[test]
    fn copies_identity_and_health() {
        let snap = rich();
        let s = summarize(&snap);
        assert_eq!(s.server_name, "hub1");
        assert_eq!(s.server_id, ServerId(1));
        assert_eq!(s.incarnation, Incarnation(1_000));
        assert_eq!(s.ready, snap.ready);
        assert_eq!(s.halted, None);
        assert_eq!(s.stalled, snap.stalled);
        assert_eq!(s.phase, snap.phase);
        assert_eq!(s.rules_version, snap.rules_version);
        assert_eq!(s.state_hash, snap.state_hash);
        assert_eq!(s.log_len, snap.log_len);
        assert_eq!(s.user_count, 3);
        assert_eq!(s.channel_count, 1);
    }

    #[test]
    fn network_config_version_members_and_links() {
        let s = summarize(&rich());
        assert_eq!(s.net_version, Some(4));
        let names: Vec<_> = s.net_members.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(names, ["hub1", "hub2", "leaf3"]);
        assert_eq!(s.net_members[2].role, NetRole::Leaf);
        assert_eq!(s.net_links, [("hub1".to_string(), "hub2".to_string())]);
    }

    #[test]
    fn without_network_config_lists_are_empty() {
        let s = summarize(&snapshot());
        assert_eq!(s.net_version, None);
        assert!(s.net_members.is_empty() && s.net_links.is_empty());
        // Self is always known.
        assert_eq!(s.servers.len(), 1);
        assert_eq!(s.servers[0].name.as_deref(), Some("hub1"));
        assert_eq!(s.servers[0].incarnation, Some(Incarnation(1_000)));
        assert!(!s.servers[0].member);
    }

    #[test]
    fn links_carry_peer_and_state() {
        let s = summarize(&rich());
        assert_eq!(
            s.links,
            [
                SummaryLink {
                    peer: ServerId(2),
                    peer_incarnation: Some(Incarnation(20)),
                    state: LinkState::Established,
                    protocol: Some(3),
                    established_ms: Some(1_767_225_600_000),
                    synced_ms: None,
                    peer_synced_ms: None,
                },
                SummaryLink {
                    peer: ServerId(3),
                    peer_incarnation: None,
                    state: LinkState::Handshake,
                    protocol: None,
                    established_ms: None,
                    synced_ms: None,
                    peer_synced_ms: None,
                },
            ]
        );
        assert_eq!(s.reachable, [ServerId(1), ServerId(2)]);
        assert_eq!(s.visible, [ServerId(1)]);
        assert_eq!(s.hidden_reachable, [ServerId(2)]);
        assert!(s.visible_to_network && s.unseen_by.is_empty());
    }

    #[test]
    fn link_holds_are_copied_and_dials_left_to_the_host() {
        let mut snap = rich();
        let hold = crate::io::LinkHold {
            peer: ServerId(2),
            cause: crate::io::HoldCause::Operator,
            remaining_ms: 1_500,
        };
        snap.link_holds = vec![hold];
        let s = summarize(&snap);
        assert_eq!(s.link_holds, [hold]);
        assert!(s.dials.is_empty());
        // A summary from a server that predates both fields parses with both empty.
        let mut v = serde_json::to_value(&s).expect("json");
        let obj = v.as_object_mut().expect("object");
        obj.remove("link_holds");
        obj.remove("dials");
        let back: Summary = serde_json::from_value(v).expect("parse");
        assert!(back.link_holds.is_empty() && back.dials.is_empty());
    }

    #[test]
    fn a_server_unseen_by_others_is_not_visible_to_the_network() {
        let mut snap = rich();
        snap.unseen_by = vec![ServerId(2)];
        let s = summarize(&snap);
        assert!(!s.visible_to_network);
        assert_eq!(s.unseen_by, [ServerId(2)]);
        // A summary from a node that predates the field parses as visible.
        let mut v = serde_json::to_value(summarize(&rich())).expect("json");
        let obj = v.as_object_mut().expect("object");
        obj.remove("visible_to_network");
        obj.remove("unseen_by");
        obj.remove("hidden_reachable");
        let back: Summary = serde_json::from_value(v).expect("parse");
        assert!(back.visible_to_network && back.unseen_by.is_empty());
    }

    #[test]
    fn servers_show_reachability_and_exclusion() {
        let s = summarize(&rich());
        let by_id: BTreeMap<u32, &SummaryServer> =
            s.servers.iter().map(|sv| (sv.id.0, sv)).collect();
        assert_eq!(by_id.keys().copied().collect::<Vec<_>>(), [1, 2, 3]);
        let hub2 = by_id[&2];
        assert_eq!(hub2.name.as_deref(), Some("hub2"));
        assert_eq!(hub2.incarnation, Some(Incarnation(20)));
        assert!(hub2.reachable && !hub2.visible && !hub2.excluded && hub2.member);
        let leaf3 = by_id[&3];
        assert_eq!(leaf3.incarnation, Some(Incarnation(7)));
        assert!(!leaf3.reachable && leaf3.excluded);
    }

    #[test]
    fn exclusion_of_an_older_incarnation_does_not_count() {
        let mut snap = rich();
        snap.links[1].peer_incarnation = Some(Incarnation(9));
        let s = summarize(&snap);
        let leaf3 = s
            .servers
            .iter()
            .find(|sv| sv.id == ServerId(3))
            .expect("leaf3");
        assert_eq!(leaf3.incarnation, Some(Incarnation(9)));
        assert!(!leaf3.excluded);
    }

    #[test]
    fn users_by_casefolded_nick_with_home_and_account() {
        let s = summarize(&rich());
        assert_eq!(
            s.users,
            [
                SummaryUser {
                    nick: "alice".into(),
                    server: ServerId(1),
                    account: Some("alice".into()),
                    standbys: Vec::new(),
                    generation: 0,
                },
                SummaryUser {
                    nick: "Bob".into(),
                    server: ServerId(2),
                    account: None,
                    standbys: Vec::new(),
                    generation: 0,
                },
                SummaryUser {
                    nick: "carol".into(),
                    server: ServerId(3),
                    account: None,
                    standbys: Vec::new(),
                    generation: 0,
                },
            ]
        );
    }

    #[test]
    fn brief_summary_keeps_counts_but_not_the_lists() {
        let snap = rich();
        let brief = summarize_brief(&snap);
        assert!(brief.users.is_empty());
        assert!(brief.channels.is_empty());
        let full = summarize(&snap);
        assert_eq!((brief.user_count, brief.channel_count), (3, 1));
        assert_eq!(brief.servers, full.servers);
        let per_server: Vec<(u32, usize)> =
            full.servers.iter().map(|s| (s.id.0, s.users)).collect();
        assert!(
            per_server.contains(&(1, 1))
                && per_server.contains(&(2, 1))
                && per_server.contains(&(3, 1))
        );
        assert_eq!(
            Summary {
                users: full.users.clone(),
                channels: full.channels.clone(),
                ..brief
            },
            full
        );
    }

    /// Hydra: a session's standby servers (ascending) and its generation, for `nick @leaf1 (+leaf2) g2`.
    #[test]
    fn hydra_users_show_standbys_and_generation() {
        use ircu3_core::ids::AttachId;
        use ircu3_core::state::{HydraSession, Standby};
        let mut snap = rich();
        let alice = snap
            .state
            .users
            .values_mut()
            .find(|u| u.nick == "alice")
            .expect("alice");
        alice.generation = Generation(2);
        let standby = |s: u32, n: u64| {
            (
                AttachId {
                    origin: origin(s, 5),
                    n,
                },
                Standby {
                    acked: s == 3,
                    since: Stamp::ZERO,
                    uplinks: Default::default(),
                },
            )
        };
        alice.hydra = Some(HydraSession {
            primary: AttachId {
                origin: origin(1, 1_000),
                n: 1,
            },
            standbys: [standby(3, 4), standby(2, 9)].into_iter().collect(),
            token_hash: [0; 32],
            ip: "192.0.2.1".into(),
            acked_servers: BTreeSet::from([ServerId(3)]),
            domain: BTreeSet::new(),
        });
        let s = summarize(&snap);
        assert_eq!(s.users[0].standbys, [ServerId(2), ServerId(3)]);
        assert_eq!(s.users[0].generation, 2);
        assert!(s.users[1].standbys.is_empty());
        // Older JSON without the fields still parses.
        let mut v = serde_json::to_value(&s.users[1]).expect("json");
        let obj = v.as_object_mut().expect("object");
        obj.remove("standbys");
        obj.remove("generation");
        let back: SummaryUser = serde_json::from_value(v).expect("parse");
        assert_eq!(back, s.users[1]);
    }

    #[test]
    fn channels_with_prefixed_members_modes_and_topic() {
        let s = summarize(&rich());
        assert_eq!(
            s.channels,
            [SummaryChannel {
                name: "#Chat".into(),
                members: vec!["@+alice".into(), "+Bob".into(), "carol".into()],
                modes: "+ntkl".into(),
                limit: Some(10),
                topic: Some("hello".into()),
            }]
        );
        let json = serde_json::to_string(&s).expect("json");
        assert!(!json.contains("sekrit"), "channel key leaked: {json}");
    }

    #[test]
    fn mesh_section_names_servers_and_renders_digests_and_branches() {
        use crate::frame::{
            DialReport, DialStep, HoldReport, LinkReport, PeerLink, ServerVersion, StateDigest,
        };
        use crate::io::HoldCause;
        let reports = vec![
            LinkReport {
                peer: ServerId(2),
                since_ms: 1_767_225_600_000,
                hold: None,
                dial: None,
            },
            LinkReport {
                peer: ServerId(3),
                since_ms: 0,
                hold: Some(HoldReport {
                    cause: HoldCause::Flapping,
                    until_ms: 1_767_225_660_000,
                }),
                dial: Some(DialReport {
                    step: DialStep::Identify,
                    error: "dialled leaf3 but the peer is hub2".into(),
                    failures: 2,
                    failing_since_ms: 1_767_225_590_000,
                }),
            },
        ];
        let mut snap = rich();
        snap.mesh = vec![
            MeshServer {
                server: ServerId(1),
                name: None,
                incarnation: Some(Incarnation(1_000)),
                reachable: true,
                heard_ms_ago: None,
                interval_ms: Some(500),
                branch: Some((origin(1, 1_000), 42)),
                max_rules_version: Some(4),
                state: Some(StateDigest {
                    hash: [0xab, 0xcd, 0, 1, 2, 3, 4, 5],
                    applied: 99,
                    rules_version: 4,
                }),
                links: Some(vec![
                    PeerLink {
                        peer: ServerId(2),
                        established: true,
                    },
                    PeerLink {
                        peer: ServerId(3),
                        established: false,
                    },
                ]),
                hears: Some(vec![ServerId(2)]),
                link_reports: Some(reports),
                version: ServerVersion::new("ircu3-v0.1.0"),
            },
            MeshServer {
                server: ServerId(3),
                name: None,
                incarnation: Some(Incarnation(7)),
                reachable: false,
                heard_ms_ago: Some(12_345),
                interval_ms: Some(2_000),
                branch: None,
                max_rules_version: Some(3),
                state: None,
                links: Some(vec![PeerLink {
                    peer: ServerId(1),
                    established: true,
                }]),
                hears: None,
                link_reports: None,
                version: None,
            },
            MeshServer {
                server: ServerId(9),
                name: None,
                incarnation: None,
                reachable: false,
                heard_ms_ago: None,
                interval_ms: None,
                branch: None,
                max_rules_version: None,
                state: None,
                links: None,
                hears: None,
                link_reports: None,
                version: None,
            },
        ];
        let s = summarize(&snap);
        assert_eq!(s.mesh.len(), 3);
        let me = &s.mesh[0];
        assert_eq!(me.name.as_deref(), Some("hub1"));
        assert_eq!(me.branch.as_deref(), Some("1:1000/42"));
        assert_eq!(me.state_digest.as_deref(), Some("abcd000102030405"));
        assert_eq!((me.applied, me.rules_version), (Some(99), Some(4)));
        assert_eq!(
            me.links,
            Some(vec![
                SummaryPeer {
                    peer: ServerId(2),
                    state: LinkState::Established
                },
                SummaryPeer {
                    peer: ServerId(3),
                    state: LinkState::Handshake
                },
            ])
        );
        // Its link reports, an unknown `since` as none.
        let reports = me.link_reports.as_ref().expect("link reports");
        assert_eq!(reports[0].since_ms, Some(1_767_225_600_000));
        assert_eq!(reports[1].since_ms, None);
        assert_eq!(
            reports[1].hold.map(|h| (h.cause, h.until_ms)),
            Some((HoldCause::Flapping, 1_767_225_660_000))
        );
        assert_eq!(
            reports[1].dial.as_ref().map(|d| (d.step, d.failures)),
            Some((DialStep::Identify, 2))
        );
        // An unreachable server keeps its last known links.
        let leaf3 = &s.mesh[1];
        assert_eq!(leaf3.name.as_deref(), Some("leaf3"));
        assert!(!leaf3.reachable);
        assert_eq!(leaf3.heard_ms_ago, Some(12_345));
        assert_eq!(leaf3.links.as_ref().map(Vec::len), Some(1));
        assert_eq!((leaf3.state_digest.clone(), leaf3.applied), (None, None));
        // Not a member and never heard: no name, nothing known.
        assert_eq!(s.mesh[2].name, None);
        assert_eq!(s.mesh[2].links, None);
        let v = serde_json::to_value(&s).expect("json");
        assert_eq!(v["mesh"][0]["links"][1]["state"], "handshake");
        let r = &v["mesh"][0]["link_reports"][1];
        assert_eq!(r["since_ms"], serde_json::Value::Null);
        assert_eq!(r["hold"]["cause"], "flapping");
        assert_eq!(r["dial"]["step"], "identify");
        assert_eq!(r["dial"]["error"], "dialled leaf3 but the peer is hub2");
        assert_eq!(v["mesh"][1]["link_reports"], serde_json::Value::Null);
        // Versions: the one reported, none from a server that reports none.
        assert_eq!(me.version.as_deref(), Some("ircu3-v0.1.0"));
        assert_eq!(
            s.version.as_deref(),
            Some("ircu3-v0.1.0"),
            "this server's, at the top"
        );
        assert_eq!(v["version"], "ircu3-v0.1.0");
        assert_eq!(leaf3.version, None);
        assert_eq!(v["mesh"][0]["version"], "ircu3-v0.1.0");
        assert_eq!(v["mesh"][1]["version"], serde_json::Value::Null);
        assert_eq!(
            summarize_brief(&snap).mesh[0].version.as_deref(),
            Some("ircu3-v0.1.0")
        );
        assert_eq!(v["links"][0]["established_ms"], 1_767_225_600_000u64);
        let back: Summary = serde_json::from_value(v).expect("round trip");
        assert_eq!(back, s);
    }

    /// A real node's summary describes itself in the mesh section.
    #[test]
    fn a_node_describes_itself_in_the_mesh_section() {
        let s = summarize(&snapshot());
        assert_eq!(s.mesh.len(), 1);
        let me = &s.mesh[0];
        assert_eq!(me.id, ServerId(1));
        assert!(me.reachable && me.heard_ms_ago.is_none());
        assert_eq!(me.links, Some(vec![]));
        assert!(me.state_digest.as_ref().is_some_and(|d| d.len() == 16));
    }

    #[test]
    fn json_round_trips() {
        let s = summarize(&rich());
        let v = serde_json::to_value(&s).expect("json");
        assert_eq!(v["phase"], serde_json::to_value(s.phase).expect("phase"));
        assert_eq!(v["links"][0]["state"], "established");
        assert_eq!(v["net_links"][0], serde_json::json!(["hub1", "hub2"]));
        let back: Summary = serde_json::from_value(v).expect("round trip");
        assert_eq!(back, s);
    }
}
