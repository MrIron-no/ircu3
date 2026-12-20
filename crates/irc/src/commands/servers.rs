//! The mesh model shared by MAP ([`super::map`]) and LINKS ([`super::links`]) (IRCu's `m_map.c`, `m_links.c`), from\n//! this server's view of the mesh.
//!
//! The servers are the members of the node's effective network config (the applied signed config, else node.toml),
//! the links its configured links. A server is **online** when it is visible ([`Server::visible`]: reachable and caught
//! up), the set LUSERS counts; its users are the visible users it owns. What this node knows of a link:
//!
//! - a link of this server is up when its mesh connection is established (the peer's `Hello` was received);
//! - any other configured link is shown up when both its ends are online. This node cannot see that link itself, so
//!   "up" means "both ends reachable from here", and down means at least one end is not.
//!
//! **MAP** is a matrix, not IRCu's spanning tree (the mesh has none): hubs are the columns (by member name), every
//! server a row (hubs, then leaves, each by member name). A row shows the member name (`*` for this server), its user
//! count (`12u`; `-` when offline) and `(offline)`; a cell is `o` (link up), `x` (configured, down), `.` (no link) or
//! `-` (the row's own column). Links between two non-column servers (leaf to leaf) follow the matrix as
//! `leaf1 <-> leaf3 o`. Each line is a `015`, then `017`. A mask (`MAP <mask>`) keeps the rows whose client-facing name
//! matches it. A network config with no hub (not accepted by the signed config check, but possible in node.toml)
//! takes every server that has a link as a column.
//!
//! **LINKS** lists the online servers (by client-facing name) as `364 <server> <uplink> :<hops> <info>`: hops and
//! uplink come from a breadth-first walk from this server over the links shown up (neighbours by member name), the
//! uplink being the previous server on that path (this server for itself and its neighbours). An online server the
//! walk does not reach (no configured path of up links) is shown at one hop behind this server. IRCu's `P<protocol>`
//! token is left out. `LINKS [<remote>] <mask>` matches the mask; the remote server is ignored.
//!
//! Head-in-sand ([`crate::config::HisConfig`], on by default as in IRCu): with `HIS_MAP` MAP answers only IRCu's
//! notice that it is disabled; with `HIS_LINKS` LINKS answers `365` (echoing its first parameter) and that notice.
//! An operator on this server sees through both (IRCu's `IsAnOper` checks).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use ircu3_core::ids::ServerId;
use ircu3_core::rules::{casefold_rfc1459, mask_matches_folded};
use ircu3_node::config::Role;

use crate::line::IrcLine;
use crate::numeric;
use crate::server::{ConnId, Server};

/// IRCu's notice for a command head-in-sand disables (`m_map.c`, `m_links.c`), byte for byte (`%s %s` after a text
/// ending in a space); without `HIS_URLSERVERS` the pointer is left out.
pub(crate) fn disabled(server: &Server, conn: ConnId, command: &str) -> IrcLine {
    let text = match &server.config().his.urlservers {
        Some(url) => format!("/{command} has been disabled, from CFV-165.  Visit  {url}"),
        None => format!("/{command} has been disabled, from CFV-165."),
    };
    let mut line = IrcLine {
        prefix: Some(server.config().server_name.clone()),
        command: "NOTICE".to_string(),
        params: vec![server.nick_of(conn).to_string()],
        ..IrcLine::default()
    };
    numeric::push_text(&mut line, &text);
    line
}

/// One server as MAP shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MapServer {
    /// Member name.
    pub(crate) name: String,
    pub(crate) hub: bool,
    /// This server.
    pub(crate) me: bool,
    pub(crate) online: bool,
    pub(crate) users: u64,
    /// Shown as a row (the MAP mask matches it).
    pub(crate) listed: bool,
}

/// One configured link between two [`MapServer`]s (indices), up as far as this server knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MapLink {
    pub(crate) a: usize,
    pub(crate) b: usize,
    pub(crate) up: bool,
}

/// The mesh as this server sees it.
pub(crate) struct Mesh {
    pub(crate) servers: Vec<MapServer>,
    /// Client-facing names, by the index of `servers`.
    pub(crate) full_names: Vec<String>,
    pub(crate) ids: Vec<ServerId>,
    pub(crate) links: Vec<MapLink>,
}

pub(crate) fn mesh(server: &Server) -> Mesh {
    let network = server.node().network();
    let me = server.node().origin().server;
    let visible = server.linked_servers();
    let peers = server.node().linked_peers();
    let mut users: BTreeMap<ServerId, u64> = BTreeMap::new();
    // P10 users are owned by the gateway's origin but counted on their P10 servers (`p10_tree`).
    for (&sid, user) in &server.state().users {
        if server.is_visible(sid) && server.state().p10.user(sid).is_none() {
            *users.entry(user.owner.server).or_default() += 1;
        }
    }
    let mut members: Vec<_> = network.members.iter().collect();
    members.sort_by(|a, b| (a.role != Role::Hub, &a.name).cmp(&(b.role != Role::Hub, &b.name)));
    let servers: Vec<MapServer> = members
        .iter()
        .map(|m| {
            let online = visible.contains(&m.id);
            MapServer {
                name: m.name.clone(),
                hub: m.role == Role::Hub,
                me: m.id == me,
                online,
                users: if online {
                    users.get(&m.id).copied().unwrap_or(0)
                } else {
                    0
                },
                listed: true,
            }
        })
        .collect();
    let index: BTreeMap<&str, usize> = members
        .iter()
        .enumerate()
        .map(|(i, m)| (m.name.as_str(), i))
        .collect();
    let mut seen = BTreeSet::new();
    let mut links = Vec::new();
    for l in &network.links {
        let (Some(&a), Some(&b)) = (index.get(l.a.as_str()), index.get(l.b.as_str())) else {
            continue;
        };
        if a == b || !seen.insert((a.min(b), a.max(b))) {
            continue;
        }
        let (ma, mb) = (members[a], members[b]);
        let up = if ma.id == me {
            peers.contains(&mb.id)
        } else if mb.id == me {
            peers.contains(&ma.id)
        } else {
            visible.contains(&ma.id) && visible.contains(&mb.id)
        };
        links.push(MapLink {
            a: a.min(b),
            b: a.max(b),
            up,
        });
    }
    links.sort_by_key(|l| (l.a, l.b));
    Mesh {
        full_names: members
            .iter()
            .map(|m| server.server_name_of(m.id))
            .collect(),
        ids: members.iter().map(|m| m.id).collect(),
        servers,
        links,
    }
}

/// One P10 server behind the border (p10-border.md §4.5: LINKS and MAP list the P10 tree under the border).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct P10Entry {
    pub(crate) numeric: ircu3_core::p10::ServerNumeric,
    pub(crate) name: String,
    /// Its uplink's client-facing name: the border's for the border's peer.
    pub(crate) uplink: String,
    /// Hops behind the border (1 for the peer).
    pub(crate) depth: u32,
    pub(crate) users: u64,
    pub(crate) description: String,
}

/// The P10 servers the border's side holds, depth first from the border (siblings by name), while the border is
/// visible. Empty without a P10 side.
pub(crate) fn p10_tree(server: &Server) -> Vec<P10Entry> {
    let state = server.state();
    let p10 = &state.p10;
    let (Some(owner), Some(cfg)) = (
        p10.owner.filter(|o| server.shown().contains(&o.server)),
        server.p10_config(),
    ) else {
        return Vec::new();
    };
    let mut users: BTreeMap<ircu3_core::p10::ServerNumeric, u64> = BTreeMap::new();
    for f in p10.users.values() {
        *users.entry(f.server).or_default() += 1;
    }
    let mut out = Vec::new();
    // (uplink numeric, uplink name, depth of its children)
    let mut stack = vec![(cfg.numeric, server.server_name_of(owner.server), 1u32)];
    while let Some((up, up_name, depth)) = stack.pop() {
        let mut children: Vec<_> = p10
            .servers
            .iter()
            .filter(|(n, s)| s.uplink == up && **n != up && depth <= 64)
            .collect();
        // Popped in name order.
        children.sort_by(|a, b| b.1.name.cmp(&a.1.name));
        let at = out.len();
        let mut mine = Vec::new();
        for (n, s) in children {
            mine.push(P10Entry {
                numeric: *n,
                name: s.name.clone(),
                uplink: up_name.clone(),
                depth,
                users: users.get(n).copied().unwrap_or(0),
                description: s.description.clone(),
            });
            stack.push((*n, s.name.clone(), depth + 1));
        }
        mine.reverse();
        // A server's children follow it: insert them after their uplink's entry (or at the end for the border's).
        let pos = out
            .iter()
            .position(|e: &P10Entry| e.name == up_name)
            .map_or(at, |i| i + 1);
        for (i, e) in mine.into_iter().enumerate() {
            out.insert(pos + i, e);
        }
    }
    out
}

/// The walk LINKS shows: breadth-first from this server over the up links between online servers, neighbours by
/// member name; per server (by the index of `mesh.servers`) its hops and the previous server on the path (itself for
/// this server), `None` for one the walk does not reach.
pub(crate) fn walk(server: &Server, mesh: &Mesh) -> Vec<Option<(u32, usize)>> {
    let me = server.node().origin().server;
    let n = mesh.servers.len();
    // Breadth-first over the up links between online servers, neighbours by member name (servers are in name order
    // within each role; sort the neighbour lists by name).
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    for l in mesh.links.iter().filter(|l| l.up) {
        if mesh.servers[l.a].online && mesh.servers[l.b].online {
            adj[l.a].push(l.b);
            adj[l.b].push(l.a);
        }
    }
    for list in &mut adj {
        list.sort_by(|&a, &b| mesh.servers[a].name.cmp(&mesh.servers[b].name));
    }
    let mut hops: Vec<Option<(u32, usize)>> = vec![None; n];
    let mut queue = VecDeque::new();
    if let Some(root) = mesh.ids.iter().position(|&id| id == me) {
        hops[root] = Some((0, root));
        queue.push_back(root);
        while let Some(cur) = queue.pop_front() {
            let (h, _) = hops[cur].unwrap_or((0, cur));
            for &next in &adj[cur] {
                if hops[next].is_none() {
                    hops[next] = Some((h + 1, cur));
                    queue.push_back(next);
                }
            }
        }
    }
    hops
}

/// `mask` (if any) matches the client-facing name `name`.
pub(crate) fn mask_matches_name(mask: Option<&str>, name: &str) -> bool {
    mask.is_none_or(|m| mask_matches_folded(&casefold_rfc1459(m), &casefold_rfc1459(name)))
}
