//! The diagnostics model of the admin UI: one [`MeshView`] — node rows, the link graph, disagreements between
//! nodes and the users and channels. Pure: no HTTP (see [`crate::poller`] for the polling). Two modes:
//!
//! - **One server** ([`build_one`], the default): one node's `/summary` is enough. Its mesh section,
//!   learnt from the beacon digests, holds every server's direct links, whom it hears, its branch, rules version,
//!   state digest and when it was last heard; the rows, the graph and the disagreements come from there.
//! - **All servers** ([`build`]): merges every node's `/summary` (or why it could not be fetched), to compare the
//!   nodes' own views (e.g. during a split, when they differ). Only the test harness polls every node
//!   ([`crate::App::set_compare`]); `ircu3-admin` itself talks to one hub.
//!
//! In both, a server that is offline (unreachable) keeps the links it last reported, drawn as down.

use std::collections::{BTreeMap, BTreeSet};

use ircu3_core::ids::{Incarnation, ServerId};
use ircu3_core::rules::casefold_rfc1459;
use ircu3_node::io::Phase;
use ircu3_node::summary::{LinkState, Summary, SummaryChannel, SummaryMeshServer, SummaryUser};
use serde::Serialize;

/// One node's poll: its `/summary`, or the reason it could not be fetched (offline).
#[derive(Debug, Clone)]
pub struct Probe {
    pub name: String,
    pub result: Result<Summary, String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MeshView {
    /// `one` (one server's view, through its beacon digests) or `all` (every server polled).
    pub mode: Mode,
    /// The node whose mesh section the view shows (one-server mode: the polled node; all-servers mode: the first
    /// online node); `None` if none answered.
    pub source: Option<String>,
    pub nodes: Vec<NodeRow>,
    pub edges: Vec<Edge>,
    pub disagreements: Vec<Disagreement>,
    /// The channels and users of the summaries polled: empty from the brief summary `ircu3-admin` polls (the
    /// diagnostics page looks them up on demand); every node's lists when the test harness compares them.
    pub channels: Vec<Merged<SummaryChannel>>,
    pub users: Vec<Merged<SummaryUser>>,
    /// The source's mesh section: every server as it hears it through beacon digests.
    pub mesh: Vec<SummaryMeshServer>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    One,
    All,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct NodeRow {
    pub name: String,
    pub online: bool,
    /// Why `/summary` could not be fetched; `None` when online.
    pub error: Option<String>,
    /// `None` when offline, and in one-server mode for every server but the polled one (`mesh` describes it).
    pub info: Option<NodeInfo>,
    /// Online and its `state_hash` is not the one most online nodes share (every online node
    /// when there is no single most common hash).
    pub hash_mismatch: bool,
    /// How many *other* online nodes count this node's server as reachable.
    pub reachable_by: usize,
    /// One-server mode: what the polled node hears about this server.
    pub mesh: Option<SummaryMeshServer>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct NodeInfo {
    pub server_id: ServerId,
    pub incarnation: Incarnation,
    pub ready: bool,
    pub halted: Option<String>,
    pub stalled: bool,
    pub phase: Phase,
    pub majority: bool,
    pub rules_version: u16,
    pub net_version: Option<u64>,
    pub log_len: u64,
    pub state_hash: String,
    pub user_count: usize,
    pub channel_count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum EdgeState {
    /// Both ends report the link established.
    Up,
    /// Only one end reports it, or one end is still in the handshake.
    Partial,
    /// In a network config, but no online end reports it.
    Down,
}

/// A link between two nodes, by name (`a < b`).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Edge {
    pub a: String,
    pub b: String,
    pub state: EdgeState,
    /// Listed in some online node's network config.
    pub expected: bool,
    /// What `a` reports about the link (`None`: no link, or `a` offline).
    pub a_side: Option<LinkState>,
    pub b_side: Option<LinkState>,
}

/// Online nodes do not all see `subject` the same way: each group is one value and the nodes
/// that report it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Disagreement {
    /// `state_hash`, `rules_version`, `net_config`, `reachable`, `excluded` or `incarnation`.
    pub kind: String,
    /// `network`, or the server it is about.
    pub subject: String,
    pub groups: Vec<Group>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Group {
    pub value: String,
    pub nodes: Vec<String>,
}

/// One user or channel across the online nodes.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Merged<T> {
    /// Casefolded nick or channel name.
    pub key: String,
    /// Every online node holds the same value.
    pub consistent: bool,
    /// Distinct values (`None`: the nodes that do not have it), in first-seen node order.
    pub variants: Vec<Variant<T>>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Variant<T> {
    pub value: Option<T>,
    pub nodes: Vec<String>,
}

/// Builds the view from one poll of every node (all-servers mode).
pub fn build(probes: &[Probe]) -> MeshView {
    let online: Vec<(&str, &Summary)> = probes
        .iter()
        .filter_map(|p| p.result.as_ref().ok().map(|s| (p.name.as_str(), s)))
        .collect();
    let names = server_names(&online);
    let name_of = |id: ServerId| {
        names
            .get(&id)
            .cloned()
            .unwrap_or_else(|| format!("#{}", id.0))
    };

    let hashes = groups(online.iter().map(|(n, s)| (*n, s.state_hash.clone())));
    let common_hash = most_common(&hashes);

    let nodes = probes
        .iter()
        .map(|p| match &p.result {
            Ok(s) => NodeRow {
                name: p.name.clone(),
                online: true,
                error: None,
                hash_mismatch: common_hash != Some(s.state_hash.as_str()),
                reachable_by: online
                    .iter()
                    .filter(|(n, o)| *n != p.name && o.reachable.contains(&s.server_id))
                    .count(),
                info: Some(NodeInfo {
                    server_id: s.server_id,
                    incarnation: s.incarnation,
                    ready: s.ready,
                    halted: s.halted.clone(),
                    stalled: s.stalled,
                    phase: s.phase,
                    majority: s.majority,
                    rules_version: s.rules_version,
                    net_version: s.net_version,
                    log_len: s.log_len,
                    state_hash: s.state_hash.clone(),
                    user_count: s.user_count,
                    channel_count: s.channel_count,
                }),
                mesh: None,
            },
            Err(e) => NodeRow {
                name: p.name.clone(),
                online: false,
                error: Some(e.clone()),
                info: None,
                hash_mismatch: false,
                reachable_by: 0,
                mesh: None,
            },
        })
        .collect();
    let source = online.first().map(|(n, s)| (n.to_string(), *s));
    let offline: BTreeSet<String> = probes
        .iter()
        .filter(|p| p.result.is_err())
        .map(|p| p.name.clone())
        .collect();
    let mut edges = edges(&online, &name_of);
    if let Some((_, s)) = &source {
        down_links_of(&mut edges, &s.mesh, &offline, &name_of);
    }

    MeshView {
        mode: Mode::All,
        source: source.as_ref().map(|(n, _)| n.clone()),
        mesh: source
            .map(|(_, s)| named(&s.mesh, &name_of))
            .unwrap_or_default(),
        nodes,
        edges,
        disagreements: disagreements(&online, &hashes, &name_of),
        channels: merge(&online, |s| {
            s.channels
                .iter()
                .map(|c| (casefold_rfc1459(&c.name), c.clone()))
                .collect()
        }),
        users: merge(&online, |s| {
            s.users
                .iter()
                .map(|u| (casefold_rfc1459(&u.nick), u.clone()))
                .collect()
        }),
    }
}

/// Adds, as down, every link an offline server last reported (`mesh`, a source's mesh section) that no online end
/// reports: the old dashboard dropped them, so a dead node's links vanished instead of showing as down.
fn down_links_of(
    edges: &mut Vec<Edge>,
    mesh: &[SummaryMeshServer],
    offline: &BTreeSet<String>,
    name_of: &dyn Fn(ServerId) -> String,
) {
    for m in mesh {
        let name = name_of(m.id);
        if !offline.contains(&name) {
            continue;
        }
        for l in m.links.iter().flatten() {
            let peer = name_of(l.peer);
            let (a, b) = if name <= peer {
                (name.clone(), peer)
            } else {
                (peer, name.clone())
            };
            if !edges.iter().any(|e| e.a == a && e.b == b) {
                edges.push(Edge {
                    a,
                    b,
                    state: EdgeState::Down,
                    expected: false,
                    a_side: None,
                    b_side: None,
                });
            }
        }
    }
    edges.sort_by(|x, y| (&x.a, &x.b).cmp(&(&y.a, &y.b)));
}

/// `mesh` with every server named (`name_of`).
fn named(
    mesh: &[SummaryMeshServer],
    name_of: &dyn Fn(ServerId) -> String,
) -> Vec<SummaryMeshServer> {
    mesh.iter()
        .map(|m| SummaryMeshServer {
            name: Some(m.name.clone().unwrap_or_else(|| name_of(m.id))),
            ..m.clone()
        })
        .collect()
}

/// Builds the view from one node's `/summary` (one-server mode): the whole mesh as that node hears it
/// through the beacon digests. A server it does not hear is offline, with the links it last reported shown down.
pub fn build_one(probe: &Probe) -> MeshView {
    let s = match &probe.result {
        Ok(s) => s,
        Err(e) => {
            return MeshView {
                mode: Mode::One,
                source: None,
                nodes: vec![NodeRow {
                    name: probe.name.clone(),
                    online: false,
                    error: Some(e.clone()),
                    info: None,
                    hash_mismatch: false,
                    reachable_by: 0,
                    mesh: None,
                }],
                edges: Vec::new(),
                disagreements: Vec::new(),
                channels: Vec::new(),
                users: Vec::new(),
                mesh: Vec::new(),
            };
        }
    };
    let names = server_names(&[(probe.name.as_str(), s)]);
    let name_of = |id: ServerId| {
        names
            .get(&id)
            .cloned()
            .unwrap_or_else(|| format!("#{}", id.0))
    };
    let mesh = named(&s.mesh, &name_of);
    let reachable: Vec<&SummaryMeshServer> = mesh.iter().filter(|m| m.reachable).collect();
    // A state digest is the hash prefix and the applied count: equal ones agree.
    let digest = |m: &SummaryMeshServer| {
        format!(
            "{}@{}",
            m.state_digest.as_deref().unwrap_or("?"),
            m.applied.map_or("?".to_string(), |a| a.to_string())
        )
    };
    let digests = groups(
        reachable
            .iter()
            .map(|m| (m.name.as_deref().unwrap_or(""), digest(m))),
    );
    let common = most_common(&digests).map(str::to_string);
    let nodes = mesh
        .iter()
        .map(|m| {
            let name = m.name.clone().unwrap_or_else(|| name_of(m.id));
            let me = m.id == s.server_id;
            NodeRow {
                online: m.reachable,
                error: (!m.reachable).then(|| match m.heard_ms_ago {
                    Some(ago) => format!("not heard by {} for {} s", probe.name, ago / 1_000),
                    None => format!("never heard by {}", probe.name),
                }),
                info: me.then(|| info_of(s)),
                hash_mismatch: m.reachable && common.as_deref() != Some(digest(m).as_str()),
                reachable_by: reachable
                    .iter()
                    .filter(|o| o.id != m.id && o.hears.iter().flatten().any(|h| *h == m.id))
                    .count(),
                mesh: Some(m.clone()),
                name,
            }
        })
        .collect();
    let edges = mesh_edges(s, &mesh, &name_of);
    let one = [(probe.name.as_str(), s)];
    MeshView {
        mode: Mode::One,
        source: Some(probe.name.clone()),
        nodes,
        edges,
        disagreements: mesh_disagreements(&mesh, &digests, &name_of),
        channels: merge(&one, |s| {
            s.channels
                .iter()
                .map(|c| (casefold_rfc1459(&c.name), c.clone()))
                .collect()
        }),
        users: merge(&one, |s| {
            s.users
                .iter()
                .map(|u| (casefold_rfc1459(&u.nick), u.clone()))
                .collect()
        }),
        mesh,
    }
}

fn info_of(s: &Summary) -> NodeInfo {
    NodeInfo {
        server_id: s.server_id,
        incarnation: s.incarnation,
        ready: s.ready,
        halted: s.halted.clone(),
        stalled: s.stalled,
        phase: s.phase,
        majority: s.majority,
        rules_version: s.rules_version,
        net_version: s.net_version,
        log_len: s.log_len,
        state_hash: s.state_hash.clone(),
        user_count: s.user_count,
        channel_count: s.channel_count,
    }
}

/// The link graph from every server's reported links (one-server mode): established at both reachable ends is up,
/// reported by one reachable end (or still in the handshake) partial, and a link only an unreachable server reports,
/// or only the network config lists, down.
fn mesh_edges(
    s: &Summary,
    mesh: &[SummaryMeshServer],
    name_of: &dyn Fn(ServerId) -> String,
) -> Vec<Edge> {
    let pair = |x: String, y: String| if x <= y { (x, y) } else { (y, x) };
    let expected: BTreeSet<(String, String)> = s
        .net_links
        .iter()
        .map(|(a, b)| pair(a.clone(), b.clone()))
        .collect();
    let mut sides: BTreeMap<(String, String), [Option<LinkState>; 2]> = BTreeMap::new();
    let mut known: BTreeSet<(String, String)> = expected.clone();
    for m in mesh {
        let me = name_of(m.id);
        for l in m.links.iter().flatten() {
            let key = pair(me.clone(), name_of(l.peer));
            known.insert(key.clone());
            if !m.reachable {
                continue;
            }
            let idx = usize::from(key.0 != me);
            let side = &mut sides.entry(key).or_default()[idx];
            if *side != Some(LinkState::Established) {
                *side = Some(l.state);
            }
        }
    }
    known
        .into_iter()
        .map(|(a, b)| {
            let [a_side, b_side] = sides
                .get(&(a.clone(), b.clone()))
                .copied()
                .unwrap_or_default();
            let up = |x: Option<LinkState>| x == Some(LinkState::Established);
            let state = if up(a_side) && up(b_side) {
                EdgeState::Up
            } else if a_side.is_some() || b_side.is_some() {
                EdgeState::Partial
            } else {
                EdgeState::Down
            };
            Edge {
                expected: expected.contains(&(a.clone(), b.clone())),
                a,
                b,
                state,
                a_side,
                b_side,
            }
        })
        .collect()
}

/// Disagreements among the reachable servers of one node's mesh section: state digests, branches, rules versions,
/// and for every server, which reachable servers hear it and which do not.
fn mesh_disagreements(
    mesh: &[SummaryMeshServer],
    digests: &BTreeMap<String, Vec<String>>,
    name_of: &dyn Fn(ServerId) -> String,
) -> Vec<Disagreement> {
    let mut out = Vec::new();
    let mut push = |kind: &str, subject: String, g: BTreeMap<String, Vec<String>>| {
        if g.len() > 1 {
            out.push(Disagreement {
                kind: kind.into(),
                subject,
                groups: g
                    .into_iter()
                    .map(|(value, nodes)| Group { value, nodes })
                    .collect(),
            });
        }
    };
    let reachable: Vec<&SummaryMeshServer> = mesh.iter().filter(|m| m.reachable).collect();
    let name = |m: &SummaryMeshServer| m.name.clone().unwrap_or_else(|| name_of(m.id));
    push("state_digest", "network".into(), digests.clone());
    push(
        "branch",
        "network".into(),
        groups_owned(reachable.iter().map(|m| {
            (
                name(m),
                m.branch
                    .clone()
                    .unwrap_or_else(|| "never partitioned".into()),
            )
        })),
    );
    push(
        "rules_version",
        "network".into(),
        groups_owned(
            reachable
                .iter()
                .filter_map(|m| m.rules_version.map(|v| (name(m), format!("v{v}")))),
        ),
    );
    for subject in mesh {
        push(
            "reachable",
            name(subject),
            groups_owned(
                reachable
                    .iter()
                    .filter(|m| m.id != subject.id && m.hears.is_some())
                    .map(|m| {
                        let hears = m.hears.iter().flatten().any(|h| *h == subject.id);
                        (
                            name(m),
                            if hears { "reachable" } else { "unreachable" }.to_string(),
                        )
                    }),
            ),
        );
    }
    out
}

/// [`groups`] over owned names.
fn groups_owned(items: impl Iterator<Item = (String, String)>) -> BTreeMap<String, Vec<String>> {
    let mut g: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (node, value) in items {
        g.entry(value).or_default().push(node);
    }
    g
}

/// Server id → name: each online node's own name first, then network config members.
fn server_names(online: &[(&str, &Summary)]) -> BTreeMap<ServerId, String> {
    let mut names = BTreeMap::new();
    for (_, s) in online {
        for m in &s.net_members {
            names.entry(m.id).or_insert_with(|| m.name.clone());
        }
        for m in &s.mesh {
            if let Some(n) = &m.name {
                names.entry(m.id).or_insert_with(|| n.clone());
            }
        }
    }
    for (n, s) in online {
        names.insert(s.server_id, n.to_string());
    }
    names
}

fn edges(online: &[(&str, &Summary)], name_of: &dyn Fn(ServerId) -> String) -> Vec<Edge> {
    let pair = |x: String, y: String| if x <= y { (x, y) } else { (y, x) };
    let mut expected = BTreeSet::new();
    // (pair) -> (side reported by pair.0, side reported by pair.1)
    let mut sides: BTreeMap<(String, String), [Option<LinkState>; 2]> = BTreeMap::new();
    for (n, s) in online {
        for (a, b) in &s.net_links {
            expected.insert(pair(a.clone(), b.clone()));
        }
        for l in &s.links {
            let peer = name_of(l.peer);
            let key = pair(n.to_string(), peer);
            let idx = usize::from(key.0 != *n);
            let side = &mut sides.entry(key).or_default()[idx];
            // A node with two links to the same peer: the better one counts.
            if *side != Some(LinkState::Established) {
                *side = Some(l.state);
            }
        }
    }
    for key in &expected {
        sides.entry(key.clone()).or_default();
    }
    sides
        .into_iter()
        .map(|((a, b), [a_side, b_side])| {
            let up = |s: Option<LinkState>| s == Some(LinkState::Established);
            let state = if up(a_side) && up(b_side) {
                EdgeState::Up
            } else if a_side.is_some() || b_side.is_some() {
                EdgeState::Partial
            } else {
                EdgeState::Down
            };
            Edge {
                expected: expected.contains(&(a.clone(), b.clone())),
                a,
                b,
                state,
                a_side,
                b_side,
            }
        })
        .collect()
}

fn disagreements(
    online: &[(&str, &Summary)],
    hashes: &BTreeMap<String, Vec<String>>,
    name_of: &dyn Fn(ServerId) -> String,
) -> Vec<Disagreement> {
    let mut out = Vec::new();
    let mut push = |kind: &str, subject: String, g: BTreeMap<String, Vec<String>>| {
        if g.len() > 1 {
            out.push(Disagreement {
                kind: kind.into(),
                subject,
                groups: g
                    .into_iter()
                    .map(|(value, nodes)| Group { value, nodes })
                    .collect(),
            });
        }
    };
    push("state_hash", "network".into(), hashes.clone());
    push(
        "rules_version",
        "network".into(),
        groups(
            online
                .iter()
                .map(|(n, s)| (*n, format!("v{}", s.rules_version))),
        ),
    );
    push(
        "net_config",
        "network".into(),
        groups(online.iter().map(|(n, s)| (*n, net_config_label(s)))),
    );
    let servers: BTreeSet<ServerId> = online
        .iter()
        .flat_map(|(_, s)| s.servers.iter().map(|sv| sv.id))
        .collect();
    for id in servers {
        let view = |n: &str, s: &Summary| {
            (
                n.to_string(),
                s.servers.iter().find(|v| v.id == id).cloned(),
            )
        };
        let views: Vec<_> = online.iter().map(|(n, s)| view(n, s)).collect();
        let flag =
            |on: bool, yes: &str, no: &str| if on { yes.to_string() } else { no.to_string() };
        push(
            "reachable",
            name_of(id),
            groups(views.iter().map(|(n, v)| {
                let r = v.as_ref().is_some_and(|v| v.reachable);
                (n.as_str(), flag(r, "reachable", "unreachable"))
            })),
        );
        push(
            "excluded",
            name_of(id),
            groups(views.iter().map(|(n, v)| {
                let x = v.as_ref().is_some_and(|v| v.excluded);
                (n.as_str(), flag(x, "excluded", "not excluded"))
            })),
        );
        push(
            "incarnation",
            name_of(id),
            groups(views.iter().filter_map(|(n, v)| {
                let inc = v.as_ref()?.incarnation?;
                Some((n.as_str(), inc.0.to_string()))
            })),
        );
    }
    out
}

/// `none`, or `v<version>: <member>,…`.
fn net_config_label(s: &Summary) -> String {
    match s.net_version {
        None => "none".into(),
        Some(v) => {
            let members: Vec<&str> = s.net_members.iter().map(|m| m.name.as_str()).collect();
            format!("v{v}: {}", members.join(","))
        }
    }
}

/// Value → nodes reporting it (in the order given).
fn groups<'a>(items: impl Iterator<Item = (&'a str, String)>) -> BTreeMap<String, Vec<String>> {
    let mut g: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (node, value) in items {
        g.entry(value).or_default().push(node.to_string());
    }
    g
}

/// The value held by strictly more nodes than any other; `None` on a tie or with no values.
fn most_common(g: &BTreeMap<String, Vec<String>>) -> Option<&str> {
    let max = g.values().map(Vec::len).max()?;
    let mut top = g.iter().filter(|(_, n)| n.len() == max);
    let (value, _) = top.next()?;
    top.next().is_none().then_some(value.as_str())
}

fn merge<T: Clone + PartialEq>(
    online: &[(&str, &Summary)],
    items: impl Fn(&Summary) -> BTreeMap<String, T>,
) -> Vec<Merged<T>> {
    let per_node: Vec<(&str, BTreeMap<String, T>)> =
        online.iter().map(|(n, s)| (*n, items(s))).collect();
    let keys: BTreeSet<&String> = per_node.iter().flat_map(|(_, m)| m.keys()).collect();
    keys.into_iter()
        .map(|key| {
            let mut variants: Vec<Variant<T>> = Vec::new();
            for (node, m) in &per_node {
                let value = m.get(key);
                match variants.iter_mut().find(|v| v.value.as_ref() == value) {
                    Some(v) => v.nodes.push(node.to_string()),
                    None => variants.push(Variant {
                        value: value.cloned(),
                        nodes: vec![node.to_string()],
                    }),
                }
            }
            Merged {
                key: key.clone(),
                consistent: variants.len() == 1,
                variants,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use ircu3_core::netconfig::NetRole;
    use ircu3_node::summary::{SummaryLink, SummaryMember, SummaryPeer, SummaryServer};

    use super::*;

    const NAMES: [&str; 3] = ["hub1", "hub2", "hub3"];

    fn server(id: u32, reachable: bool) -> SummaryServer {
        SummaryServer {
            id: ServerId(id),
            name: Some(NAMES[id as usize - 1].into()),
            incarnation: Some(Incarnation(u64::from(id) * 10)),
            reachable,
            visible: reachable,
            excluded: false,
            member: true,
            users: 0,
        }
    }

    fn link(peer: u32, state: LinkState) -> SummaryLink {
        SummaryLink {
            peer: ServerId(peer),
            peer_incarnation: Some(Incarnation(u64::from(peer) * 10)),
            state,
            protocol: (state == LinkState::Established).then_some(3),
            established_ms: None,
            synced_ms: None,
            peer_synced_ms: None,
        }
    }

    fn user(nick: &str, server: u32) -> SummaryUser {
        SummaryUser {
            nick: nick.into(),
            server: ServerId(server),
            account: None,
            standbys: Vec::new(),
            generation: 0,
        }
    }

    fn chan(name: &str, members: &[&str]) -> SummaryChannel {
        SummaryChannel {
            name: name.into(),
            members: members.iter().map(|m| m.to_string()).collect(),
            modes: "+nt".into(),
            limit: None,
            topic: None,
        }
    }

    /// What every hub of the healthy network reports through its beacons: triangle links, hears the others,
    /// state digest `d1`, 42 events applied.
    fn mesh_entry(id: u32) -> SummaryMeshServer {
        let others: Vec<u32> = (1..=3).filter(|&p| p != id).collect();
        SummaryMeshServer {
            id: ServerId(id),
            name: Some(NAMES[id as usize - 1].into()),
            incarnation: Some(Incarnation(u64::from(id) * 10)),
            reachable: true,
            heard_ms_ago: Some(100),
            interval_ms: Some(500),
            branch: None,
            max_rules_version: Some(3),
            rules_version: Some(3),
            state_digest: Some("d1".into()),
            applied: Some(42),
            links: Some(
                others
                    .iter()
                    .map(|&p| SummaryPeer {
                        peer: ServerId(p),
                        state: LinkState::Established,
                    })
                    .collect(),
            ),
            hears: Some(others.iter().map(|&p| ServerId(p)).collect()),
            link_reports: None,
            version: None,
        }
    }

    /// Server `id` of a fully meshed, healthy 3-hub network (net config v1, triangle links),
    /// seeing every hub reachable, with alice@hub1 in #a.
    fn summary(id: u32) -> Summary {
        let others: Vec<u32> = (1..=3).filter(|&p| p != id).collect();
        Summary {
            server_name: NAMES[id as usize - 1].into(),
            server_id: ServerId(id),
            incarnation: Incarnation(u64::from(id) * 10),
            version: None,
            ready: true,
            halted: None,
            stalled: false,
            phase: Phase::Ready,
            rules_version: 3,
            majority: true,
            net_version: Some(1),
            net_members: (1..=3)
                .map(|m| SummaryMember {
                    id: ServerId(m),
                    name: NAMES[m as usize - 1].into(),
                    role: NetRole::Hub,
                    votes: 1,
                })
                .collect(),
            net_links: vec![
                ("hub1".into(), "hub2".into()),
                ("hub2".into(), "hub3".into()),
                ("hub1".into(), "hub3".into()),
            ],
            state_hash: "h1".into(),
            log_len: 5,
            links: others
                .iter()
                .map(|&p| link(p, LinkState::Established))
                .collect(),
            reachable: vec![ServerId(1), ServerId(2), ServerId(3)],
            visible: vec![ServerId(1), ServerId(2), ServerId(3)],
            visible_to_network: true,
            unseen_by: Vec::new(),
            hidden_reachable: Vec::new(),
            soft_split: Vec::new(),
            user_count: 1,
            channel_count: 1,
            servers: (1..=3).map(|s| server(s, true)).collect(),
            users: vec![user("alice", 1)],
            channels: vec![chan("#a", &["@alice"])],
            mesh: (1..=3).map(mesh_entry).collect(),
            p10_link: ircu3_node::node::P10LinkGate::NoGateway,
            link_holds: Vec::new(),
            dials: Vec::new(),
        }
    }

    fn probe(name: &str, s: Summary) -> Probe {
        Probe {
            name: name.into(),
            result: Ok(s),
        }
    }

    fn healthy() -> Vec<Probe> {
        (1..=3)
            .map(|i| probe(NAMES[i - 1], summary(i as u32)))
            .collect()
    }

    fn edge<'a>(v: &'a MeshView, a: &str, b: &str) -> &'a Edge {
        v.edges
            .iter()
            .find(|e| e.a == a && e.b == b)
            .unwrap_or_else(|| panic!("no edge {a}-{b}: {:?}", v.edges))
    }

    #[test]
    fn healthy_network_has_no_disagreements() {
        let v = build(&healthy());
        assert_eq!(v.nodes.len(), 3);
        assert!(v.nodes.iter().all(|n| n.online && !n.hash_mismatch));
        assert!(v.nodes.iter().all(|n| n.reachable_by == 2));
        assert_eq!(v.edges.len(), 3);
        assert!(
            v.edges
                .iter()
                .all(|e| e.state == EdgeState::Up && e.expected)
        );
        assert!(v.disagreements.is_empty(), "{:?}", v.disagreements);
        assert_eq!(v.channels.len(), 1);
        assert!(v.channels[0].consistent);
        assert_eq!(v.users.len(), 1);
        assert!(v.users[0].consistent);
        let info = v.nodes[1].info.as_ref().expect("info");
        assert_eq!(info.server_id, ServerId(2));
        assert_eq!(info.net_version, Some(1));
    }

    #[test]
    fn offline_node_is_marked_and_its_links_judged_by_the_other_side() {
        let mut probes = healthy();
        probes[2].result = Err("connection refused".into());
        for p in &mut probes[..2] {
            let s = p.result.as_mut().expect("online");
            s.links.retain(|l| l.peer != ServerId(3));
            s.reachable.retain(|&r| r != ServerId(3));
            s.servers[2].reachable = false;
        }
        // hub1 still holds a half-open link to hub3.
        probes[0]
            .result
            .as_mut()
            .expect("online")
            .links
            .push(link(3, LinkState::Handshake));
        let v = build(&probes);
        let hub3 = &v.nodes[2];
        assert!(!hub3.online && hub3.info.is_none());
        assert_eq!(hub3.error.as_deref(), Some("connection refused"));
        assert!(!hub3.hash_mismatch);
        assert_eq!(edge(&v, "hub1", "hub2").state, EdgeState::Up);
        let e13 = edge(&v, "hub1", "hub3");
        assert_eq!(e13.state, EdgeState::Partial);
        assert_eq!(e13.a_side, Some(LinkState::Handshake));
        assert_eq!(e13.b_side, None);
        assert_eq!(edge(&v, "hub2", "hub3").state, EdgeState::Down);
        // Both online nodes agree hub3 is unreachable: no disagreement.
        assert!(v.disagreements.is_empty(), "{:?}", v.disagreements);
        // Merged items only count online nodes.
        assert!(v.users[0].consistent);
    }

    #[test]
    fn state_hash_minority_is_flagged() {
        let mut probes = healthy();
        probes[1].result.as_mut().expect("online").state_hash = "h2".into();
        let v = build(&probes);
        let flagged: Vec<bool> = v.nodes.iter().map(|n| n.hash_mismatch).collect();
        assert_eq!(flagged, [false, true, false]);
        let d = &v.disagreements[0];
        assert_eq!(
            (d.kind.as_str(), d.subject.as_str()),
            ("state_hash", "network")
        );
        assert_eq!(
            d.groups,
            [
                Group {
                    value: "h1".into(),
                    nodes: vec!["hub1".into(), "hub3".into()],
                },
                Group {
                    value: "h2".into(),
                    nodes: vec!["hub2".into()],
                },
            ]
        );
    }

    #[test]
    fn state_hash_tie_flags_every_online_node() {
        let mut probes = healthy();
        probes[1].result.as_mut().expect("online").state_hash = "h2".into();
        probes[2].result = Err("timeout".into());
        let v = build(&probes);
        let flagged: Vec<bool> = v.nodes.iter().map(|n| n.hash_mismatch).collect();
        assert_eq!(flagged, [true, true, false]);
    }

    #[test]
    fn asymmetric_reachability_is_a_disagreement() {
        let mut probes = healthy();
        let s = probes[0].result.as_mut().expect("online");
        s.servers[2].reachable = false;
        s.reachable.retain(|&r| r != ServerId(3));
        let v = build(&probes);
        let d: Vec<_> = v
            .disagreements
            .iter()
            .map(|d| (d.kind.as_str(), d.subject.as_str()))
            .collect();
        assert_eq!(d, [("reachable", "hub3")]);
        let groups = &v.disagreements[0].groups;
        assert_eq!(groups[0].value, "reachable");
        assert_eq!(groups[0].nodes, ["hub2", "hub3"]);
        assert_eq!(groups[1].value, "unreachable");
        assert_eq!(groups[1].nodes, ["hub1"]);
        assert_eq!(v.nodes[2].reachable_by, 1);
    }

    #[test]
    fn net_config_rules_exclusion_and_incarnation_disagreements() {
        let mut probes = healthy();
        let s = probes[2].result.as_mut().expect("online");
        s.net_version = Some(2);
        s.net_members.pop();
        s.rules_version = 2;
        s.servers[0].excluded = true;
        s.servers[0].incarnation = Some(Incarnation(11));
        let v = build(&probes);
        let kinds: Vec<_> = v
            .disagreements
            .iter()
            .map(|d| (d.kind.as_str(), d.subject.as_str()))
            .collect();
        assert_eq!(
            kinds,
            [
                ("rules_version", "network"),
                ("net_config", "network"),
                ("excluded", "hub1"),
                ("incarnation", "hub1"),
            ]
        );
        let net = &v.disagreements[1].groups;
        assert_eq!(net[0].value, "v1: hub1,hub2,hub3");
        assert_eq!(net[1].value, "v2: hub1,hub2");
    }

    #[test]
    fn unknown_server_ids_get_a_placeholder_name() {
        let mut probes = healthy();
        let s = probes[0].result.as_mut().expect("online");
        s.links.push(link(9, LinkState::Handshake));
        let v = build(&probes);
        let e = edge(&v, "#9", "hub1");
        assert_eq!(e.state, EdgeState::Partial);
        assert!(!e.expected);
        assert_eq!(e.b_side, Some(LinkState::Handshake));
    }

    #[test]
    fn items_not_seen_identically_are_flagged() {
        let mut probes = healthy();
        let s = probes[1].result.as_mut().expect("online");
        s.channels[0].members.push("bob".into());
        s.users.push(user("Bob", 2));
        let v = build(&probes);
        let ch = &v.channels[0];
        assert_eq!(ch.key, "#a");
        assert!(!ch.consistent);
        assert_eq!(ch.variants.len(), 2);
        assert_eq!(ch.variants[0].nodes, ["hub1", "hub3"]);
        assert_eq!(ch.variants[1].nodes, ["hub2"]);
        let bob = v.users.iter().find(|u| u.key == "bob").expect("bob");
        assert!(!bob.consistent);
        assert_eq!(bob.variants[0].value, None);
        assert_eq!(bob.variants[0].nodes, ["hub1", "hub3"]);
        assert_eq!(bob.variants[1].value, Some(user("Bob", 2)));
        assert!(
            v.users
                .iter()
                .find(|u| u.key == "alice")
                .expect("alice")
                .consistent
        );
    }

    /// The bug of the old dashboard: without a network config naming its links, an offline node's links vanished.
    /// The first online node's mesh section still holds the links it last reported: drawn as down.
    #[test]
    fn links_of_an_offline_node_show_as_down_not_vanish() {
        let mut probes = healthy();
        probes[2].result = Err("connection refused".into());
        for p in &mut probes[..2] {
            let s = p.result.as_mut().expect("online");
            s.net_links.clear();
            s.links.retain(|l| l.peer != ServerId(3));
            s.mesh[2].reachable = false;
        }
        let v = build(&probes);
        assert_eq!(v.mode, Mode::All);
        assert_eq!(v.source.as_deref(), Some("hub1"));
        assert_eq!(v.edges.len(), 3, "{:?}", v.edges);
        assert_eq!(edge(&v, "hub1", "hub2").state, EdgeState::Up);
        for (a, b) in [("hub1", "hub3"), ("hub2", "hub3")] {
            let e = edge(&v, a, b);
            assert_eq!(e.state, EdgeState::Down);
            assert!(!e.expected);
        }
    }

    #[test]
    fn one_server_mode_draws_the_whole_mesh_from_one_summary() {
        let v = build_one(&probe("hub1", summary(1)));
        assert_eq!(v.mode, Mode::One);
        assert_eq!(v.source.as_deref(), Some("hub1"));
        let names: Vec<&str> = v.nodes.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(names, NAMES);
        assert!(v.nodes.iter().all(|n| n.online && !n.hash_mismatch));
        assert!(v.nodes.iter().all(|n| n.reachable_by == 2));
        // Full details for the polled node, the beacon view for the others.
        assert!(v.nodes[0].info.is_some());
        assert!(v.nodes[1].info.is_none());
        assert_eq!(v.nodes[1].mesh.as_ref().and_then(|m| m.applied), Some(42));
        assert_eq!(v.edges.len(), 3);
        assert!(
            v.edges
                .iter()
                .all(|e| e.state == EdgeState::Up && e.expected)
        );
        assert!(v.disagreements.is_empty(), "{:?}", v.disagreements);
        assert_eq!(v.users.len(), 1);
        assert_eq!(v.mesh.len(), 3);
    }

    #[test]
    fn one_server_mode_shows_an_unheard_server_offline_with_its_links_down() {
        let mut s = summary(1);
        s.net_links.clear();
        s.mesh[2].reachable = false;
        s.mesh[2].heard_ms_ago = Some(9_500);
        for m in &mut s.mesh[..2] {
            m.hears
                .as_mut()
                .expect("hears")
                .retain(|&h| h != ServerId(3));
            m.links
                .as_mut()
                .expect("links")
                .retain(|l| l.peer != ServerId(3));
        }
        let v = build_one(&probe("hub1", s));
        let hub3 = &v.nodes[2];
        assert!(!hub3.online);
        assert_eq!(hub3.error.as_deref(), Some("not heard by hub1 for 9 s"));
        assert_eq!(hub3.reachable_by, 0);
        assert_eq!(edge(&v, "hub1", "hub2").state, EdgeState::Up);
        assert_eq!(edge(&v, "hub1", "hub3").state, EdgeState::Down);
        assert_eq!(edge(&v, "hub2", "hub3").state, EdgeState::Down);
        // The reachable servers agree that hub3 is gone.
        assert!(v.disagreements.is_empty(), "{:?}", v.disagreements);
    }

    #[test]
    fn one_server_mode_flags_digests_branches_and_one_sided_reachability() {
        let mut s = summary(1);
        s.mesh[1].state_digest = Some("d2".into());
        s.mesh[2].branch = Some("3:30/7".into());
        // hub2 does not hear hub3, hub1 does: hub2 has only an outgoing handshake to hub3.
        s.mesh[1].hears = Some(vec![ServerId(1)]);
        s.mesh[1].links = Some(vec![
            SummaryPeer {
                peer: ServerId(1),
                state: LinkState::Established,
            },
            SummaryPeer {
                peer: ServerId(3),
                state: LinkState::Handshake,
            },
        ]);
        s.mesh[2].links = Some(vec![SummaryPeer {
            peer: ServerId(1),
            state: LinkState::Established,
        }]);
        let v = build_one(&probe("hub1", s));
        let kinds: Vec<(&str, &str)> = v
            .disagreements
            .iter()
            .map(|d| (d.kind.as_str(), d.subject.as_str()))
            .collect();
        assert_eq!(
            kinds,
            [
                ("state_digest", "network"),
                ("branch", "network"),
                ("reachable", "hub3")
            ]
        );
        let flagged: Vec<bool> = v.nodes.iter().map(|n| n.hash_mismatch).collect();
        assert_eq!(flagged, [false, true, false]);
        assert_eq!(v.disagreements[0].groups[0].value, "d1@42");
        let e23 = edge(&v, "hub2", "hub3");
        assert_eq!(e23.state, EdgeState::Partial);
        assert_eq!(e23.a_side, Some(LinkState::Handshake));
        assert_eq!(v.nodes[2].reachable_by, 1);
    }

    #[test]
    fn one_server_mode_with_the_polled_node_down() {
        let v = build_one(&Probe {
            name: "hub1".into(),
            result: Err("timeout".into()),
        });
        assert_eq!(v.source, None);
        assert_eq!(v.nodes.len(), 1);
        assert!(!v.nodes[0].online);
        assert!(v.edges.is_empty() && v.mesh.is_empty());
    }

    #[test]
    fn json_shape() {
        let v = serde_json::to_value(build(&healthy())).expect("json");
        for key in [
            "mode",
            "source",
            "mesh",
            "nodes",
            "edges",
            "disagreements",
            "channels",
            "users",
        ] {
            assert!(v.get(key).is_some(), "{key}");
        }
        assert_eq!(v["edges"][0]["state"], "up");
        assert_eq!(v["nodes"][0]["info"]["phase"], "ready");
        assert_eq!(v["channels"][0]["variants"][0]["value"]["name"], "#a");
    }
}
