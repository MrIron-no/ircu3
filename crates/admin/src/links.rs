//! The mesh map's model: every member, every link with its state as both ends report it, and the status tiles, all
//! from the one hub's `/summary` (and its running config, for addresses and the P10 border).
//!
//! The hub hears every server's latest topology report through the beacon digests (`Summary::mesh`): its direct
//! links (established, or TLS up and the Hello awaited) and the servers it hears. A configured link is
//!
//! - **up** when both ends report it established;
//! - **asymmetric** when only one end does;
//! - **broken** when both ends are up (the hub hears both, possibly through others) but neither reports the link:
//!   for example hub2 cannot reach hub3 while both are reachable through hub1;
//! - **member down** when an end is not reachable from the hub.
//!
//! Each end carries the reasons the data has: an end the hub does not hear (no beacon for how long), a handshake in
//! progress, its hold-downs (operator `SQUIT`, flap damping) and failing dials with the error. For the hub's own end
//! these come from its summary (`Summary::link_holds`, `Summary::dials`); for another server's end from the link
//! reports in its topology (`SummaryMeshServer::link_reports`), with times on that server's clock. For the end of a
//! server whose link reports the hub has not heard the reason is "not in its link report". How long a link has been in its state comes from that evidence where there is some
//! (last beacon, first failed dial, the time an end established the link or lost it), else from when this process
//! saw it change ([`History`]).

use std::collections::{BTreeMap, BTreeSet};

use ircu3_core::ids::ServerId;
use ircu3_core::netconfig::NetConfig;
use ircu3_node::io::HoldCause;
use ircu3_node::summary::{LinkState, Summary, SummaryLinkReport, SummaryMeshServer};
use serde::Serialize;

/// Everything the map page draws.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MapView {
    /// The hub this view comes from.
    pub hub: HubInfo,
    /// The network's name, from the running config.
    pub network: Option<String>,
    /// The running config's version and chain head.
    pub config: Option<ConfigRef>,
    pub tiles: Tiles,
    /// By ascending id.
    pub members: Vec<MapMember>,
    /// By names (`a < b`).
    pub links: Vec<MapLink>,
    /// How many members run each version, most first ([`versions`]).
    pub versions: Vec<VersionCount>,
}

/// The members that run one version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VersionCount {
    /// The version string; `None` for members whose version the hub does not know (servers of mesh protocol 1, or
    /// heard over protocol 1 links only).
    pub version: Option<String>,
    /// By name.
    pub members: Vec<String>,
    /// The version most members run (ties: the hub's): the one the others are compared to.
    pub common: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct HubInfo {
    pub name: String,
    pub id: u32,
    pub ready: bool,
    pub phase: String,
    pub halted: Option<String>,
    pub stalled: bool,
    pub rules_version: u16,
    pub user_count: usize,
    pub channel_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConfigRef {
    pub version: u64,
    pub head: String,
}

/// How the hub reaches a member.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reach {
    /// The hub itself.
    Hub,
    /// Over a direct link of the hub.
    Direct,
    /// Heard, but over other members only.
    ThroughOthers,
    /// Not heard any more.
    Down,
    /// Never heard by the hub.
    NeverHeard,
}

impl Reach {
    pub fn reachable(self) -> bool {
        matches!(self, Reach::Hub | Reach::Direct | Reach::ThroughOthers)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MapMember {
    pub id: u32,
    pub name: String,
    /// `hub`, `leaf`, `gateway`, `service`; `None` for a server outside the config.
    pub role: Option<String>,
    pub votes: u16,
    /// Listed in the running config.
    pub member: bool,
    /// Its mesh address in the config.
    pub address: Option<String>,
    /// Its public client address in the config: set, it takes clients.
    pub client_address: Option<String>,
    pub reach: Reach,
    /// [`Reach::ThroughOthers`]: the reachable members it is linked to.
    pub via: Vec<String>,
    /// Not reachable from the hub, but reachable members still hear it.
    pub heard_by: Vec<String>,
    /// Ms since the hub last heard it; `None` for the hub and servers never heard.
    pub heard_ms_ago: Option<u64>,
    pub incarnation: Option<u64>,
    pub rules_version: Option<u16>,
    /// `<state digest>@<events applied>`.
    pub state: Option<String>,
    /// Reachable, and its state differs from what most reachable members hold.
    pub state_differs: bool,
    pub branch: Option<String>,
    /// Its version string (release tag or git revision, as its IRC `351` shows it), from its latest topology
    /// report; `None` while unknown (a server of mesh protocol 1, or one heard over protocol 1 links only).
    pub version: Option<String>,
    /// Its version is known and is not the one most members run (ties: the hub's).
    pub version_differs: bool,
    /// Users on it, as the hub's state has them.
    pub users: usize,
    pub links_up: usize,
    pub links_total: usize,
}

/// The state of a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkStatus {
    Up,
    /// One end reports it established, the other does not.
    Asymmetric,
    /// Both ends are up, neither reports the link established.
    Broken,
    /// An end is down.
    MemberDown,
}

/// What one end of a link reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EndReport {
    Established,
    /// TLS up, its Hello not received yet.
    Handshake,
    /// Its latest link report does not have the link.
    Absent,
    /// No report: the end is down, or never reported its links.
    Unknown,
}

/// Why an end is not linked, as far as the data says.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Reason {
    /// `no_beacon`, `never_heard`, `handshake`, `held_down`, `flapping`, `dial_failing`, `not_linked`.
    pub kind: &'static str,
    /// For people.
    pub text: String,
    /// Wall time (ms) it started, where known.
    pub since_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LinkEnd {
    pub name: String,
    /// Reachable from the hub (or the hub itself).
    pub up: bool,
    pub report: EndReport,
    pub reasons: Vec<Reason>,
    /// Wall time (ms) since which the end reports the link as it does (established, in its handshake, or without
    /// it), where the end says: the hub's own links and the other servers' link reports.
    pub since_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MapLink {
    pub a: LinkEnd,
    pub b: LinkEnd,
    pub status: LinkStatus,
    /// Listed in the running config.
    pub configured: bool,
    /// Wall time (ms) it has been in this state since.
    pub since_ms: u64,
    /// `since_ms` is known (evidence, or a change this process saw); otherwise it is only a lower bound: when this
    /// process first saw the link.
    pub since_exact: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Tiles {
    /// Members of the running config (servers heard outside it are not counted).
    pub members: usize,
    pub reachable: usize,
    pub direct: usize,
    pub through_others: usize,
    pub down: usize,
    /// Configured links, by state.
    pub links: usize,
    pub links_up: usize,
    pub links_broken: usize,
    pub links_asymmetric: usize,
    pub links_member_down: usize,
    /// Links reported established that the config does not list.
    pub links_unconfigured: usize,
    pub majority: bool,
    pub votes_reachable: u32,
    pub votes_total: u32,
    /// Reachable members whose state differs from the most common one.
    pub state_differs: usize,
    pub p10: P10Tile,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct P10Tile {
    /// The config has a `[p10]` table.
    pub configured: bool,
    /// The mesh's P10 server name.
    pub name: Option<String>,
    pub gateway: Option<String>,
    pub gateway_reachable: Option<bool>,
    /// The hub's own P10 gate (`no_gateway` unless the hub is the gateway).
    pub hub_gate: String,
    pub uplinks: Vec<String>,
}

/// When each link entered its state, as this process saw it.
#[derive(Debug, Clone, Default)]
pub struct History {
    /// Wall time (ms) of the first view.
    started_ms: Option<u64>,
    links: BTreeMap<(String, String), (LinkStatus, u64, bool)>,
}

impl History {
    /// The state of `key` now, and when it entered it (`exact`: seen changing).
    fn track(&mut self, key: &(String, String), status: LinkStatus, now_ms: u64) -> (u64, bool) {
        let first = self.started_ms.is_none_or(|s| s == now_ms);
        let e = self
            .links
            .entry(key.clone())
            .or_insert((status, now_ms, !first));
        if e.0 != status {
            *e = (status, now_ms, true);
        }
        (e.1, e.2)
    }
}

/// Short, rounded durations: `850 ms`, `12 s`, `4 min`, `3 h 5 min`, `2 d`.
pub fn duration_text(ms: u64) -> String {
    let s = ms / 1_000;
    match s {
        0 => format!("{ms} ms"),
        1..=119 => format!("{s} s"),
        120..=3_599 => format!("{} min", s / 60),
        3_600..=172_799 => {
            let m = (s % 3_600) / 60;
            if m == 0 {
                format!("{} h", s / 3_600)
            } else {
                format!("{} h {m} min", s / 3_600)
            }
        }
        _ => format!("{} d", s / 86_400),
    }
}

/// Builds the map from the hub's `summary` and its running `config` at wall time `now_ms`, updating `history`.
pub fn build(
    summary: &Summary,
    config: Option<(&NetConfig, &str)>,
    history: &mut History,
    now_ms: u64,
) -> MapView {
    history.started_ms.get_or_insert(now_ms);
    let cfg = config.map(|(c, _)| c);
    let hub = summary.server_id;

    // Names: the config, the summary's members and mesh section, the hub's own.
    let mut names: BTreeMap<ServerId, String> = BTreeMap::new();
    for m in cfg.map(|c| c.members.as_slice()).unwrap_or_default() {
        names.insert(m.id, m.name.clone());
    }
    for m in &summary.net_members {
        names.entry(m.id).or_insert_with(|| m.name.clone());
    }
    for m in &summary.mesh {
        if let Some(n) = &m.name {
            names.entry(m.id).or_insert_with(|| n.clone());
        }
    }
    names.insert(hub, summary.server_name.clone());
    let name_of = |id: ServerId| {
        names
            .get(&id)
            .cloned()
            .unwrap_or_else(|| format!("#{}", id.0))
    };

    let mesh: BTreeMap<ServerId, &SummaryMeshServer> =
        summary.mesh.iter().map(|m| (m.id, m)).collect();
    // What each server says about its link to a peer (its link reports; the hub's own included).
    let link_report = |me: ServerId, peer: ServerId| -> Option<&SummaryLinkReport> {
        mesh.get(&me)?
            .link_reports
            .as_ref()?
            .iter()
            .find(|r| r.peer == peer)
    };
    let has_link_reports =
        |me: ServerId| me == hub || mesh.get(&me).is_some_and(|m| m.link_reports.is_some());
    let mut ids: BTreeSet<ServerId> = names.keys().copied().collect();
    ids.extend(mesh.keys().copied());

    // What each server reports about its links: the hub from its own summary, the others from their beacons.
    let mut reports: BTreeMap<ServerId, BTreeMap<ServerId, LinkState>> = BTreeMap::new();
    for m in &summary.mesh {
        if m.id == hub {
            continue;
        }
        if let Some(links) = &m.links {
            let r = reports.entry(m.id).or_default();
            for l in links {
                better(r, l.peer, l.state);
            }
        }
    }
    let own = reports.entry(hub).or_default();
    for l in &summary.links {
        better(own, l.peer, l.state);
    }

    let direct: BTreeSet<ServerId> = summary
        .links
        .iter()
        .filter(|l| l.state == LinkState::Established)
        .map(|l| l.peer)
        .collect();
    let reachable_set: BTreeSet<ServerId> = summary.reachable.iter().copied().collect();
    let is_reachable = |id: ServerId| {
        id == hub || reachable_set.contains(&id) || mesh.get(&id).is_some_and(|m| m.reachable)
    };
    let established = |x: ServerId, y: ServerId| {
        reports
            .get(&x)
            .and_then(|r| r.get(&y))
            .is_some_and(|s| *s == LinkState::Established)
    };

    // State digests of the reachable servers: the most common one is "in sync".
    let digest = |m: &SummaryMeshServer| {
        m.state_digest.as_ref().map(|d| {
            format!(
                "{d}@{}",
                m.applied.map_or("?".to_string(), |a| a.to_string())
            )
        })
    };
    let mut digest_counts: BTreeMap<String, usize> = BTreeMap::new();
    for m in summary.mesh.iter().filter(|m| is_reachable(m.id)) {
        if let Some(d) = digest(m) {
            *digest_counts.entry(d).or_default() += 1;
        }
    }
    let common_digest = {
        let max = digest_counts.values().copied().max().unwrap_or(0);
        let top: Vec<&String> = digest_counts
            .iter()
            .filter(|(_, n)| **n == max)
            .map(|(d, _)| d)
            .collect();
        (top.len() == 1).then(|| top[0].clone())
    };

    let mut members: Vec<MapMember> = ids
        .iter()
        .map(|&id| {
            let m = mesh.get(&id).copied();
            let cm = cfg.and_then(|c| c.member(id));
            let sm = summary.net_members.iter().find(|s| s.id == id);
            let role = cm
                .map(|c| c.role)
                .or(sm.map(|s| s.role))
                .map(|r| format!("{r:?}").to_ascii_lowercase());
            let reach = if id == hub {
                Reach::Hub
            } else if is_reachable(id) {
                if direct.contains(&id) {
                    Reach::Direct
                } else {
                    Reach::ThroughOthers
                }
            } else if m.is_some_and(|m| m.incarnation.is_some() || m.heard_ms_ago.is_some()) {
                Reach::Down
            } else {
                Reach::NeverHeard
            };
            let via = if reach == Reach::ThroughOthers {
                ids.iter()
                    .copied()
                    .filter(|&o| o != id && is_reachable(o))
                    .filter(|&o| established(o, id) || established(id, o))
                    .map(name_of)
                    .collect()
            } else {
                Vec::new()
            };
            let heard_by = if reach.reachable() {
                Vec::new()
            } else {
                summary
                    .mesh
                    .iter()
                    .filter(|o| o.id != id && is_reachable(o.id))
                    .filter(|o| o.hears.iter().flatten().any(|h| *h == id))
                    .map(|o| name_of(o.id))
                    .collect()
            };
            let state = m.and_then(digest);
            MapMember {
                id: id.0,
                name: name_of(id),
                role,
                votes: cm.map(|c| c.votes).or(sm.map(|s| s.votes)).unwrap_or(0),
                member: cm.is_some() || sm.is_some(),
                address: cm.and_then(|c| c.address.clone()),
                client_address: cm.and_then(|c| c.client_address.clone()),
                reach,
                via,
                heard_by,
                heard_ms_ago: m.and_then(|m| m.heard_ms_ago),
                incarnation: m.and_then(|m| m.incarnation).map(|i| i.0),
                rules_version: m.and_then(|m| m.rules_version),
                state_differs: reach.reachable()
                    && state.is_some()
                    && common_digest.is_some()
                    && state != common_digest,
                state,
                branch: m.and_then(|m| m.branch.clone()),
                version: if id == hub {
                    summary
                        .version
                        .clone()
                        .or_else(|| m.and_then(|m| m.version.clone()))
                } else {
                    m.and_then(|m| m.version.clone())
                },
                version_differs: false,
                // A brief summary counts them per server; an older hub's only lists them.
                users: summary
                    .servers
                    .iter()
                    .find(|s| s.id == id)
                    .map_or(0, |s| s.users)
                    .max(summary.users.iter().filter(|u| u.server == id).count()),
                links_up: 0,
                links_total: 0,
            }
        })
        .collect();

    // Link pairs: the configured ones, and any a server reports.
    let id_of: BTreeMap<String, ServerId> = names.iter().map(|(i, n)| (n.clone(), *i)).collect();
    let pair = |x: ServerId, y: ServerId| {
        let (nx, ny) = (name_of(x), name_of(y));
        if nx <= ny { (x, y) } else { (y, x) }
    };
    let mut configured: BTreeSet<(ServerId, ServerId)> = BTreeSet::new();
    let config_links: Vec<(String, String)> = match cfg {
        Some(c) => c.links.iter().map(|l| (l.a.clone(), l.b.clone())).collect(),
        None => summary.net_links.clone(),
    };
    for (a, b) in &config_links {
        if let (Some(&x), Some(&y)) = (id_of.get(a), id_of.get(b)) {
            configured.insert(pair(x, y));
        }
    }
    let mut pairs = configured.clone();
    for (&x, r) in &reports {
        for &y in r.keys() {
            pairs.insert(pair(x, y));
        }
    }

    let member_of = |id: ServerId| members.iter().find(|m| m.id == id.0);
    let reach_of = |id: ServerId| member_of(id).map_or(Reach::NeverHeard, |m| m.reach);
    let end = |me: ServerId, peer: ServerId| -> LinkEnd {
        let up = reach_of(me).reachable();
        let report = if !up {
            EndReport::Unknown
        } else {
            match reports.get(&me) {
                None => EndReport::Unknown,
                Some(r) => match r.get(&peer) {
                    Some(LinkState::Established) => EndReport::Established,
                    Some(LinkState::Handshake) => EndReport::Handshake,
                    None => EndReport::Absent,
                },
            }
        };
        let lr = link_report(me, peer);
        let mut reasons = Vec::new();
        if !up {
            match mesh.get(&me).and_then(|m| m.heard_ms_ago) {
                Some(ago) => reasons.push(Reason {
                    kind: "no_beacon",
                    text: format!("no beacon for {}", duration_text(ago)),
                    since_ms: Some(now_ms.saturating_sub(ago)),
                }),
                None => reasons.push(Reason {
                    kind: "never_heard",
                    text: "never heard".into(),
                    since_ms: None,
                }),
            }
        } else if report == EndReport::Handshake {
            reasons.push(Reason {
                kind: "handshake",
                text: "TLS up, waiting for its Hello".into(),
                since_ms: lr.and_then(|r| r.since_ms),
            });
        } else if report != EndReport::Established {
            if me == hub {
                for h in summary.link_holds.iter().filter(|h| h.peer == peer) {
                    reasons.push(hold_reason(h.cause, h.remaining_ms));
                }
                for d in summary.dials.iter().filter(|d| d.peer == peer) {
                    reasons.push(dial_reason(&d.error, d.failures, d.failing_since_ms));
                }
            } else if let Some(r) = lr {
                if let Some(h) = r.hold.filter(|h| h.until_ms > now_ms) {
                    reasons.push(hold_reason(h.cause, h.until_ms - now_ms));
                }
                if let Some(d) = &r.dial {
                    let error = format!("{}: {}", d.step, d.error);
                    reasons.push(dial_reason(&error, d.failures, d.failing_since_ms));
                }
            }
            if reasons.is_empty() {
                reasons.push(Reason {
                    kind: "not_linked",
                    text: if has_link_reports(me) {
                        "no link".into()
                    } else {
                        "not in its link report".into()
                    },
                    since_ms: lr.and_then(|r| r.since_ms),
                });
            }
        }
        // Since when the end reports the link as it does: the hub's own established link from its links, else the
        // end's link report.
        let own_established = || {
            summary
                .links
                .iter()
                .filter(|l| l.peer == peer && l.state == LinkState::Established)
                .filter_map(|l| l.established_ms)
                .min()
        };
        let since_ms = if !up {
            None
        } else if me == hub && report == EndReport::Established {
            own_established().or_else(|| lr.and_then(|r| r.since_ms))
        } else {
            lr.and_then(|r| r.since_ms)
        };
        LinkEnd {
            name: name_of(me),
            up,
            report,
            reasons,
            since_ms,
        }
    };

    let mut links: Vec<MapLink> = Vec::new();
    for &(x, y) in &pairs {
        let (mut a, mut b) = (end(x, y), end(y, x));
        let est = |e: &LinkEnd| e.report == EndReport::Established;
        let status = if !a.up || !b.up {
            LinkStatus::MemberDown
        } else if est(&a) && est(&b) {
            LinkStatus::Up
        } else if est(&a) || est(&b) {
            LinkStatus::Asymmetric
        } else {
            LinkStatus::Broken
        };
        if status == LinkStatus::MemberDown {
            // The down end explains it; "not in its link report" at the end that is up adds nothing.
            for e in [&mut a, &mut b] {
                e.reasons.retain(|r| r.kind != "not_linked");
            }
        }
        let is_configured = configured.contains(&(x, y));
        // A link nobody configured and nobody reachable reports established is an old report: leave it out.
        if !is_configured && status != LinkStatus::Up && status != LinkStatus::Asymmetric {
            let reported_by_down_end = (!a.up
                && reports.get(&x).is_some_and(|r| r.contains_key(&y)))
                || (!b.up && reports.get(&y).is_some_and(|r| r.contains_key(&x)));
            if !reported_by_down_end {
                continue;
            }
        }
        // Evidence for how long: for a link up, the later of the times its ends established it; else the earliest
        // start among the reasons; else what this process saw.
        let evidence = if status == LinkStatus::Up {
            a.since_ms.into_iter().chain(b.since_ms).max()
        } else {
            a.reasons
                .iter()
                .chain(&b.reasons)
                .filter_map(|r| r.since_ms)
                .min()
        };
        let key = (a.name.clone(), b.name.clone());
        let (seen, exact) = history.track(&key, status, now_ms);
        let (since_ms, since_exact) = match evidence {
            Some(t) => (t, true),
            None => (seen, exact),
        };
        links.push(MapLink {
            a,
            b,
            status,
            configured: is_configured,
            since_ms,
            since_exact,
        });
    }
    let live: BTreeSet<(String, String)> = links
        .iter()
        .map(|l| (l.a.name.clone(), l.b.name.clone()))
        .collect();
    history.links.retain(|k, _| live.contains(k));

    for m in &mut members {
        let mine = links
            .iter()
            .filter(|l| l.configured && (l.a.name == m.name || l.b.name == m.name));
        let (up, total) = mine.fold((0, 0), |(u, t), l| {
            (u + usize::from(l.status == LinkStatus::Up), t + 1)
        });
        m.links_up = up;
        m.links_total = total;
    }

    let versions = versions(&mut members, &name_of(hub));

    let in_config: Vec<&MapMember> = members.iter().filter(|m| m.member).collect();
    let count = |f: &dyn Fn(&MapMember) -> bool| in_config.iter().filter(|m| f(m)).count();
    let configured_links: Vec<&MapLink> = links.iter().filter(|l| l.configured).collect();
    let link_count = |s: LinkStatus| configured_links.iter().filter(|l| l.status == s).count();
    let p10 = cfg.and_then(|c| c.p10.as_deref());
    let gateway_id = p10.and_then(|p| id_of.get(&p.gateway).copied());
    let tiles = Tiles {
        members: in_config.len(),
        reachable: count(&|m| m.reach.reachable()),
        direct: count(&|m| m.reach == Reach::Direct),
        through_others: count(&|m| m.reach == Reach::ThroughOthers),
        down: count(&|m| !m.reach.reachable()),
        links: configured_links.len(),
        links_up: link_count(LinkStatus::Up),
        links_broken: link_count(LinkStatus::Broken),
        links_asymmetric: link_count(LinkStatus::Asymmetric),
        links_member_down: link_count(LinkStatus::MemberDown),
        links_unconfigured: links
            .iter()
            .filter(|l| !l.configured && l.status != LinkStatus::MemberDown)
            .count(),
        majority: summary.majority,
        votes_reachable: in_config
            .iter()
            .filter(|m| m.reach.reachable())
            .map(|m| u32::from(m.votes))
            .sum(),
        votes_total: in_config.iter().map(|m| u32::from(m.votes)).sum(),
        state_differs: members.iter().filter(|m| m.state_differs).count(),
        p10: P10Tile {
            configured: p10.is_some(),
            name: p10.map(|p| p.name.clone()),
            gateway: p10.map(|p| p.gateway.clone()),
            gateway_reachable: gateway_id.map(is_reachable),
            hub_gate: serde_json::to_value(summary.p10_link)
                .ok()
                .and_then(|v| v.as_str().map(str::to_string))
                .unwrap_or_default(),
            uplinks: p10.map(|p| p.uplinks.clone()).unwrap_or_default(),
        },
    };

    MapView {
        hub: HubInfo {
            name: summary.server_name.clone(),
            id: hub.0,
            ready: summary.ready,
            phase: serde_json::to_value(summary.phase)
                .ok()
                .and_then(|v| v.as_str().map(str::to_string))
                .unwrap_or_default(),
            halted: summary.halted.clone(),
            stalled: summary.stalled,
            rules_version: summary.rules_version,
            user_count: summary.user_count,
            channel_count: summary.channel_count,
        },
        network: cfg.map(|c| c.name.clone()),
        config: config.map(|(c, head)| ConfigRef {
            version: c.version,
            head: head.to_string(),
        }),
        tiles,
        members,
        links,
        versions,
    }
}

/// The versions of the members the hub has heard (and itself): known ones by count, most first (on a tie the hub's,
/// then by version), unknown last. Sets each member's `version_differs` against the first, the most common known
/// version. Members never heard are left out.
fn versions(members: &mut [MapMember], hub: &str) -> Vec<VersionCount> {
    let mut by_version: BTreeMap<Option<String>, Vec<String>> = BTreeMap::new();
    for m in members.iter().filter(|m| m.reach != Reach::NeverHeard) {
        by_version
            .entry(m.version.clone())
            .or_default()
            .push(m.name.clone());
    }
    let hub_version = members
        .iter()
        .find(|m| m.name == hub)
        .and_then(|m| m.version.clone());
    let mut counts: Vec<VersionCount> = by_version
        .into_iter()
        .map(|(version, mut names)| {
            names.sort();
            VersionCount {
                version,
                members: names,
                common: false,
            }
        })
        .collect();
    counts.sort_by(|x, y| {
        y.version
            .is_some()
            .cmp(&x.version.is_some())
            .then(y.members.len().cmp(&x.members.len()))
            .then((y.version == hub_version).cmp(&(x.version == hub_version)))
            .then(x.version.cmp(&y.version))
    });
    // Known versions come first, the most common (on a tie, the hub's) at the head.
    let common = counts.first().and_then(|c| c.version.clone());
    for c in &mut counts {
        c.common = c.version.is_some() && c.version == common;
    }
    for m in members.iter_mut() {
        m.version_differs = common.is_some() && m.version.is_some() && m.version != common;
    }
    counts
}

/// The reason for a hold-down of `cause` that lasts `remaining_ms` more.
fn hold_reason(cause: HoldCause, remaining_ms: u64) -> Reason {
    let (kind, what) = match cause {
        HoldCause::Operator => ("held_down", "held down by SQUIT"),
        HoldCause::Flapping => ("flapping", "held down by flap damping"),
    };
    Reason {
        kind,
        text: format!("{what}, {} left", duration_text(remaining_ms)),
        since_ms: None,
    }
}

/// The reason for dials failing `failures` times in a row since `failing_since_ms`, the latest with `error`
/// (`step: error`).
fn dial_reason(error: &str, failures: u32, failing_since_ms: u64) -> Reason {
    let tries = if failures == 1 {
        "1 attempt".to_string()
    } else {
        format!("{failures} attempts")
    };
    Reason {
        kind: "dial_failing",
        text: format!("dial failing: {error} ({tries})"),
        since_ms: Some(failing_since_ms),
    }
}

/// Records `state` for `peer` in `r` unless an established link is already there (two links to one peer: the better
/// one counts).
fn better(r: &mut BTreeMap<ServerId, LinkState>, peer: ServerId, state: LinkState) {
    let e = r.entry(peer).or_insert(state);
    if state == LinkState::Established {
        *e = state;
    }
}

#[cfg(test)]
mod tests {
    use ircu3_core::ids::Incarnation;
    use ircu3_core::netconfig::{NetLink, NetMember, NetRole};
    use ircu3_node::io::{HoldCause, LinkHold, Phase};
    use ircu3_node::summary::{SummaryDial, SummaryLink, SummaryMember, SummaryPeer, SummaryUser};

    use super::*;

    /// `(id, name, role)` of the test network: hub1, hub2, hub3 in a triangle, leaf1 on hub1 and hub2.
    const MEMBERS: [(u32, &str, NetRole); 4] = [
        (1, "hub1", NetRole::Hub),
        (2, "hub2", NetRole::Hub),
        (3, "hub3", NetRole::Hub),
        (101, "leaf1", NetRole::Leaf),
    ];
    const LINKS: [(&str, &str); 5] = [
        ("hub1", "hub2"),
        ("hub1", "hub3"),
        ("hub2", "hub3"),
        ("hub1", "leaf1"),
        ("hub2", "leaf1"),
    ];
    const NOW: u64 = 1_800_000_000_000;

    fn id(name: &str) -> u32 {
        MEMBERS
            .iter()
            .find(|(_, n, _)| *n == name)
            .map(|(i, _, _)| *i)
            .unwrap_or_else(|| panic!("{name}"))
    }

    fn config() -> NetConfig {
        NetConfig {
            version: 7,
            name: "testnet".into(),
            admin_key: [0; 32],
            members: MEMBERS
                .iter()
                .map(|&(id, name, role)| NetMember {
                    id: ServerId(id),
                    name: name.into(),
                    role,
                    votes: u16::from(role == NetRole::Hub),
                    address: Some(format!("{name}:7000")),
                    cert_sha256: vec!["ab".repeat(32)],
                    key_sha256: Vec::new(),
                    client_address: None,
                })
                .collect(),
            links: LINKS
                .iter()
                .map(|(a, b)| NetLink {
                    a: (*a).into(),
                    b: (*b).into(),
                })
                .collect(),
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
        }
    }

    /// The healthy network as hub1 sees it: every configured link established at both ends, everyone heard.
    fn summary() -> Summary {
        let peers_of = |me: &str| -> Vec<u32> {
            LINKS
                .iter()
                .filter_map(|(a, b)| {
                    if *a == me {
                        Some(id(b))
                    } else if *b == me {
                        Some(id(a))
                    } else {
                        None
                    }
                })
                .collect()
        };
        let all: Vec<ServerId> = MEMBERS.iter().map(|m| ServerId(m.0)).collect();
        Summary {
            server_name: "hub1".into(),
            server_id: ServerId(1),
            incarnation: Incarnation(10),
            version: Some(V1.into()),
            ready: true,
            halted: None,
            stalled: false,
            phase: Phase::Ready,
            rules_version: 1,
            majority: true,
            net_version: Some(7),
            net_members: MEMBERS
                .iter()
                .map(|&(id, name, role)| SummaryMember {
                    id: ServerId(id),
                    name: name.into(),
                    role,
                    votes: u16::from(role == NetRole::Hub),
                })
                .collect(),
            net_links: LINKS
                .iter()
                .map(|(a, b)| ((*a).into(), (*b).into()))
                .collect(),
            state_hash: "ab".into(),
            log_len: 1,
            links: peers_of("hub1")
                .into_iter()
                .map(|p| SummaryLink {
                    peer: ServerId(p),
                    peer_incarnation: Some(Incarnation(1)),
                    state: LinkState::Established,
                    protocol: Some(4),
                    established_ms: None,
                    synced_ms: None,
                    peer_synced_ms: None,
                })
                .collect(),
            reachable: all.clone(),
            visible: all.clone(),
            visible_to_network: true,
            unseen_by: Vec::new(),
            hidden_reachable: Vec::new(),
            soft_split: Vec::new(),
            user_count: 2,
            channel_count: 0,
            servers: Vec::new(),
            users: vec![
                SummaryUser {
                    nick: "alice".into(),
                    server: ServerId(101),
                    account: None,
                    standbys: Vec::new(),
                    generation: 0,
                },
                SummaryUser {
                    nick: "bob".into(),
                    server: ServerId(101),
                    account: None,
                    standbys: Vec::new(),
                    generation: 0,
                },
            ],
            channels: Vec::new(),
            mesh: MEMBERS
                .iter()
                .map(|&(mid, name, _)| SummaryMeshServer {
                    id: ServerId(mid),
                    name: Some(name.into()),
                    incarnation: Some(Incarnation(u64::from(mid))),
                    reachable: true,
                    heard_ms_ago: (mid != 1).then_some(200),
                    interval_ms: Some(500),
                    branch: None,
                    max_rules_version: Some(1),
                    rules_version: Some(1),
                    state_digest: Some("d1".into()),
                    applied: Some(42),
                    links: Some(
                        peers_of(name)
                            .into_iter()
                            .map(|p| SummaryPeer {
                                peer: ServerId(p),
                                state: LinkState::Established,
                            })
                            .collect(),
                    ),
                    hears: Some(all.iter().copied().filter(|s| s.0 != mid).collect()),
                    link_reports: None,
                    version: Some(V1.into()),
                })
                .collect(),
            p10_link: Default::default(),
            link_holds: Vec::new(),
            dials: Vec::new(),
        }
    }

    /// The version every server of [`summary`] runs.
    const V1: &str = "ircu3-v0.1.0";

    fn versions_of(map: &MapView) -> Vec<(Option<&str>, Vec<&str>, bool)> {
        map.versions
            .iter()
            .map(|c| {
                let names = c.members.iter().map(String::as_str).collect();
                (c.version.as_deref(), names, c.common)
            })
            .collect()
    }

    fn differs(map: &MapView) -> Vec<&str> {
        map.members
            .iter()
            .filter(|m| m.version_differs)
            .map(|m| m.name.as_str())
            .collect()
    }

    /// Every member's version, counted per version; a member on another version than most is marked, one whose
    /// version is unknown (protocol 1) is counted apart and not marked.
    #[test]
    fn versions_are_counted_and_the_odd_one_marked() {
        let cfg = config();
        let map = build(&summary(), Some((&cfg, "h")), &mut History::default(), NOW);
        assert_eq!(
            versions_of(&map),
            [(Some(V1), vec!["hub1", "hub2", "hub3", "leaf1"], true)]
        );
        assert!(differs(&map).is_empty());
        assert_eq!(map.members[0].version.as_deref(), Some(V1));

        let mut s = summary();
        mesh_mut(&mut s, "hub3").version = Some("ircu3-5f40bb6942d2".into());
        mesh_mut(&mut s, "leaf1").version = None;
        let map = build(&s, Some((&cfg, "h")), &mut History::default(), NOW);
        assert_eq!(
            versions_of(&map),
            [
                (Some(V1), vec!["hub1", "hub2"], true),
                (Some("ircu3-5f40bb6942d2"), vec!["hub3"], false),
                (None, vec!["leaf1"], false),
            ]
        );
        assert_eq!(differs(&map), ["hub3"]);
        let json = serde_json::to_value(&map).expect("json");
        assert_eq!(json["versions"][2]["version"], serde_json::Value::Null);
        assert_eq!(json["members"][2]["version_differs"], true);
    }

    /// Two versions with as many members each: the hub's is the one the others are compared to.
    #[test]
    fn a_tie_of_versions_goes_to_the_hubs() {
        let cfg = config();
        let mut s = summary();
        s.version = Some("ircu3-v0.2.0".into());
        mesh_mut(&mut s, "hub1").version = Some("ircu3-v0.2.0".into());
        mesh_mut(&mut s, "hub2").version = Some("ircu3-v0.2.0".into());
        let map = build(&s, Some((&cfg, "h")), &mut History::default(), NOW);
        assert_eq!(
            versions_of(&map),
            [
                (Some("ircu3-v0.2.0"), vec!["hub1", "hub2"], true),
                (Some(V1), vec!["hub3", "leaf1"], false),
            ]
        );
        assert_eq!(differs(&map), ["hub3", "leaf1"]);
        // A member never heard is not counted.
        let mut s = summary();
        let leaf = mesh_mut(&mut s, "leaf1");
        leaf.reachable = false;
        leaf.incarnation = None;
        leaf.heard_ms_ago = None;
        s.reachable.retain(|r| r.0 != 101);
        let map = build(&s, Some((&cfg, "h")), &mut History::default(), NOW);
        assert_eq!(
            versions_of(&map),
            [(Some(V1), vec!["hub1", "hub2", "hub3"], true)]
        );
    }

    fn mesh_mut<'a>(s: &'a mut Summary, name: &str) -> &'a mut SummaryMeshServer {
        let i = id(name);
        s.mesh.iter_mut().find(|m| m.id.0 == i).expect("mesh entry")
    }

    /// `name` no longer reports a link to `peer`.
    fn drop_report(s: &mut Summary, name: &str, peer: &str) {
        let p = ServerId(id(peer));
        if name == "hub1" {
            s.links.retain(|l| l.peer != p);
        }
        mesh_mut(s, name)
            .links
            .as_mut()
            .expect("links")
            .retain(|l| l.peer != p);
    }

    /// `name` is not heard any more (last beacon `ago_ms` ago); its last report stays.
    fn down(s: &mut Summary, name: &str, ago_ms: u64) {
        let i = ServerId(id(name));
        s.reachable.retain(|r| *r != i);
        let m = mesh_mut(s, name);
        m.reachable = false;
        m.heard_ms_ago = Some(ago_ms);
        for m in &mut s.mesh {
            if let Some(h) = m.hears.as_mut() {
                h.retain(|x| *x != i);
            }
        }
    }

    fn view(s: &Summary) -> MapView {
        let c = config();
        build(s, Some((&c, "head")), &mut History::default(), NOW)
    }

    #[test]
    fn members_carry_their_client_address() {
        let mut c = config();
        c.members
            .iter_mut()
            .find(|m| m.name == "leaf1")
            .expect("leaf1")
            .client_address = Some("irc.leaf1:6697".into());
        let v = build(&summary(), Some((&c, "head")), &mut History::default(), NOW);
        assert_eq!(
            member(&v, "leaf1").client_address.as_deref(),
            Some("irc.leaf1:6697")
        );
        assert_eq!(member(&v, "hub1").client_address, None);
    }

    fn link<'a>(v: &'a MapView, a: &str, b: &str) -> &'a MapLink {
        v.links
            .iter()
            .find(|l| l.a.name == a && l.b.name == b)
            .unwrap_or_else(|| panic!("no link {a}-{b}: {:?}", v.links))
    }

    fn member<'a>(v: &'a MapView, name: &str) -> &'a MapMember {
        v.members.iter().find(|m| m.name == name).expect("member")
    }

    #[test]
    fn a_brief_summary_counts_users_per_server() {
        let mut s = summary();
        s.users.clear();
        s.servers.push(ircu3_node::summary::SummaryServer {
            id: ServerId(101),
            name: Some("leaf1".into()),
            incarnation: None,
            reachable: true,
            visible: true,
            excluded: false,
            member: true,
            users: 2,
        });
        assert_eq!(member(&view(&s), "leaf1").users, 2);
    }

    #[test]
    fn healthy_network_is_all_up() {
        let v = view(&summary());
        assert_eq!(v.links.len(), 5);
        assert!(
            v.links
                .iter()
                .all(|l| l.status == LinkStatus::Up && l.configured)
        );
        let t = &v.tiles;
        assert_eq!(
            (t.members, t.reachable, t.direct, t.through_others, t.down),
            (4, 4, 3, 0, 0)
        );
        assert_eq!(
            (
                t.links,
                t.links_up,
                t.links_broken,
                t.links_asymmetric,
                t.links_member_down
            ),
            (5, 5, 0, 0, 0)
        );
        assert_eq!((t.votes_reachable, t.votes_total), (3, 3));
        assert!(t.majority && t.state_differs == 0);
        assert_eq!(member(&v, "hub1").reach, Reach::Hub);
        assert_eq!(member(&v, "leaf1").users, 2);
        assert_eq!(member(&v, "leaf1").address.as_deref(), Some("leaf1:7000"));
        assert_eq!(member(&v, "hub2").links_up, 3);
        assert_eq!(
            v.config,
            Some(ConfigRef {
                version: 7,
                head: "head".into()
            })
        );
        assert_eq!(v.network.as_deref(), Some("testnet"));
    }

    /// The case the map exists for: hub2 cannot reach hub3 though both are up and reachable through hub1.
    #[test]
    fn a_link_down_between_two_reachable_members_is_broken() {
        let mut s = summary();
        drop_report(&mut s, "hub2", "hub3");
        drop_report(&mut s, "hub3", "hub2");
        let v = view(&s);
        let l = link(&v, "hub2", "hub3");
        assert_eq!(l.status, LinkStatus::Broken);
        assert!(l.a.up && l.b.up);
        assert_eq!(
            (l.a.report, l.b.report),
            (EndReport::Absent, EndReport::Absent)
        );
        assert_eq!(l.a.reasons[0].text, "not in its link report");
        assert_eq!(v.tiles.links_broken, 1);
        assert_eq!(v.tiles.links_up, 4);
        // Both are still reached directly by hub1.
        assert_eq!(member(&v, "hub3").reach, Reach::Direct);
    }

    #[test]
    fn one_end_only_is_asymmetric() {
        let mut s = summary();
        drop_report(&mut s, "hub3", "hub2");
        let v = view(&s);
        let l = link(&v, "hub2", "hub3");
        assert_eq!(l.status, LinkStatus::Asymmetric);
        assert_eq!(
            (l.a.report, l.b.report),
            (EndReport::Established, EndReport::Absent)
        );
        assert_eq!(v.tiles.links_asymmetric, 1);
        // A handshake at the other end is still one end only, with that reason.
        mesh_mut(&mut s, "hub3")
            .links
            .as_mut()
            .expect("links")
            .push(SummaryPeer {
                peer: ServerId(2),
                state: LinkState::Handshake,
            });
        let v = view(&s);
        let l = link(&v, "hub2", "hub3");
        assert_eq!(l.status, LinkStatus::Asymmetric);
        assert_eq!(l.b.report, EndReport::Handshake);
        assert_eq!(l.b.reasons[0].kind, "handshake");
    }

    #[test]
    fn links_to_a_down_member_and_its_last_beacon() {
        let mut s = summary();
        down(&mut s, "hub3", 95_000);
        drop_report(&mut s, "hub1", "hub3");
        drop_report(&mut s, "hub2", "hub3");
        let v = view(&s);
        for (a, b) in [("hub1", "hub3"), ("hub2", "hub3")] {
            let l = link(&v, a, b);
            assert_eq!(l.status, LinkStatus::MemberDown, "{a}-{b}");
            assert!(!l.b.up);
            assert_eq!(l.b.report, EndReport::Unknown);
            assert_eq!(l.b.reasons[0].kind, "no_beacon");
            assert_eq!(l.b.reasons[0].text, "no beacon for 95 s");
            // Since its last beacon.
            assert_eq!(l.since_ms, NOW - 95_000);
            assert!(l.since_exact);
            // The end that is up adds no "not in its link report".
            assert!(l.a.reasons.is_empty(), "{:?}", l.a.reasons);
        }
        assert_eq!(member(&v, "hub3").reach, Reach::Down);
        let t = &v.tiles;
        assert_eq!(
            (t.links_member_down, t.links_broken, t.reachable, t.down),
            (2, 0, 3, 1)
        );
        assert_eq!((t.votes_reachable, t.votes_total), (2, 3));
    }

    #[test]
    fn a_member_reached_through_others() {
        let mut s = summary();
        // hub1 lost its link to leaf1; leaf1 still talks to hub2.
        drop_report(&mut s, "hub1", "leaf1");
        drop_report(&mut s, "leaf1", "hub1");
        let v = view(&s);
        let leaf = member(&v, "leaf1");
        assert_eq!(leaf.reach, Reach::ThroughOthers);
        assert_eq!(leaf.via, ["hub2"]);
        assert_eq!(v.tiles.through_others, 1);
        assert_eq!(link(&v, "hub1", "leaf1").status, LinkStatus::Broken);
        assert_eq!(link(&v, "hub2", "leaf1").status, LinkStatus::Up);
    }

    #[test]
    fn the_hubs_own_end_names_holds_and_failing_dials() {
        let mut s = summary();
        drop_report(&mut s, "hub1", "hub3");
        drop_report(&mut s, "hub3", "hub1");
        s.link_holds = vec![LinkHold {
            peer: ServerId(3),
            cause: HoldCause::Operator,
            remaining_ms: 250_000,
        }];
        let v = view(&s);
        let l = link(&v, "hub1", "hub3");
        assert_eq!(l.status, LinkStatus::Broken);
        assert_eq!(l.a.reasons.len(), 1);
        assert_eq!(l.a.reasons[0].kind, "held_down");
        assert_eq!(l.a.reasons[0].text, "held down by SQUIT, 4 min left");
        assert_eq!(l.b.reasons[0].text, "not in its link report");

        s.link_holds.clear();
        s.dials = vec![SummaryDial {
            peer: ServerId(3),
            failures: 4,
            error: "connect: Connection refused (os error 111)".into(),
            failing_since_ms: NOW - 30_000,
            last_failure_ms: NOW - 1_000,
        }];
        let v = view(&s);
        let l = link(&v, "hub1", "hub3");
        assert_eq!(l.a.reasons[0].kind, "dial_failing");
        assert_eq!(
            l.a.reasons[0].text,
            "dial failing: connect: Connection refused (os error 111) (4 attempts)"
        );
        assert_eq!((l.since_ms, l.since_exact), (NOW - 30_000, true));
    }

    /// `name`'s link reports: every peer it reports linked since `NOW - 60 s`.
    fn with_link_reports(s: &mut Summary, name: &str) {
        let m = mesh_mut(s, name);
        let reports = m
            .links
            .iter()
            .flatten()
            .map(|l| SummaryLinkReport {
                peer: l.peer,
                since_ms: Some(NOW - 60_000),
                hold: None,
                dial: None,
            })
            .collect();
        m.link_reports = Some(reports);
    }

    fn link_report<'a>(s: &'a mut Summary, name: &str, peer: &str) -> &'a mut SummaryLinkReport {
        let p = ServerId(id(peer));
        let reports = mesh_mut(s, name).link_reports.get_or_insert_with(Vec::new);
        if !reports.iter().any(|r| r.peer == p) {
            reports.push(SummaryLinkReport {
                peer: p,
                since_ms: None,
                hold: None,
                dial: None,
            });
        }
        reports
            .iter_mut()
            .find(|r| r.peer == p)
            .expect("just added")
    }

    /// A server's end of a link names its hold-down and failing dials from its link reports; the end of a server
    /// whose reports were not heard stays "not in its link report".
    #[test]
    fn remote_ends_name_their_holds_and_failing_dials() {
        use ircu3_node::frame::{DialReport, DialStep, HoldReport};
        let mut s = summary();
        drop_report(&mut s, "hub2", "hub3");
        drop_report(&mut s, "hub3", "hub2");
        with_link_reports(&mut s, "hub2");
        let r = link_report(&mut s, "hub2", "hub3");
        r.since_ms = Some(NOW - 300_000);
        r.hold = Some(HoldReport {
            cause: HoldCause::Flapping,
            until_ms: NOW + 120_000,
        });
        r.dial = Some(DialReport {
            step: DialStep::Handshake,
            error: "timed out".into(),
            failures: 7,
            failing_since_ms: NOW - 200_000,
        });
        let v = view(&s);
        let l = link(&v, "hub2", "hub3");
        assert_eq!(l.status, LinkStatus::Broken);
        let texts: Vec<(&str, &str)> =
            l.a.reasons
                .iter()
                .map(|r| (r.kind, r.text.as_str()))
                .collect();
        assert_eq!(
            texts,
            [
                ("flapping", "held down by flap damping, 2 min left"),
                (
                    "dial_failing",
                    "dial failing: handshake: timed out (7 attempts)"
                ),
            ]
        );
        assert_eq!(l.a.since_ms, Some(NOW - 300_000));
        assert_eq!(
            l.b.reasons[0].text, "not in its link report",
            "no reports heard from hub3"
        );
        assert_eq!(l.b.since_ms, None);
        assert_eq!((l.since_ms, l.since_exact), (NOW - 200_000, true));
        // A hold that ended by the time of the poll is not named; without one, "no link" since the end lost it.
        let r = link_report(&mut s, "hub2", "hub3");
        r.hold = Some(HoldReport {
            cause: HoldCause::Operator,
            until_ms: NOW - 1,
        });
        r.dial = None;
        let v = view(&s);
        let l = link(&v, "hub2", "hub3");
        assert_eq!(l.a.reasons.len(), 1);
        assert_eq!(
            (l.a.reasons[0].kind, l.a.reasons[0].text.as_str()),
            ("not_linked", "no link")
        );
        assert_eq!(l.a.reasons[0].since_ms, Some(NOW - 300_000));
        assert_eq!((l.since_ms, l.since_exact), (NOW - 300_000, true));
        // An operator hold of the remote end.
        link_report(&mut s, "hub2", "hub3").hold = Some(HoldReport {
            cause: HoldCause::Operator,
            until_ms: NOW + 30_000,
        });
        let v = view(&s);
        assert_eq!(
            link(&v, "hub2", "hub3").a.reasons[0].text,
            "held down by SQUIT, 30 s left"
        );
    }

    /// A link up has an exact since from the times its ends established it: the hub's own links and the link
    /// reports; the later of the two ends counts.
    #[test]
    fn up_links_are_up_since_their_ends_established_them() {
        let mut s = summary();
        for l in &mut s.links {
            l.established_ms = Some(NOW - 90_000);
        }
        with_link_reports(&mut s, "hub2");
        link_report(&mut s, "hub2", "hub1").since_ms = Some(NOW - 80_000);
        let v = view(&s);
        let l = link(&v, "hub1", "hub2");
        assert_eq!(l.status, LinkStatus::Up);
        assert_eq!(
            (l.a.since_ms, l.b.since_ms),
            (Some(NOW - 90_000), Some(NOW - 80_000))
        );
        assert_eq!((l.since_ms, l.since_exact), (NOW - 80_000, true));
        // hub1-hub3: only the hub's end says.
        let l = link(&v, "hub1", "hub3");
        assert_eq!((l.since_ms, l.since_exact), (NOW - 90_000, true));
        // hub2-hub3: hub2 says; hub3 (no reports heard) does not.
        let l = link(&v, "hub2", "hub3");
        assert_eq!((l.since_ms, l.since_exact), (NOW - 60_000, true));
        // Nobody says: what this process saw.
        assert!(!link(&view(&summary()), "hub2", "leaf1").since_exact);
    }

    #[test]
    fn since_is_tracked_across_polls() {
        let c = config();
        let mut h = History::default();
        let mut s = summary();
        let v = build(&s, Some((&c, "h")), &mut h, NOW);
        // First sight: only a lower bound.
        assert_eq!(
            (
                link(&v, "hub2", "hub3").since_ms,
                link(&v, "hub2", "hub3").since_exact
            ),
            (NOW, false)
        );
        drop_report(&mut s, "hub2", "hub3");
        drop_report(&mut s, "hub3", "hub2");
        let v = build(&s, Some((&c, "h")), &mut h, NOW + 5_000);
        let l = link(&v, "hub2", "hub3");
        assert_eq!(
            (l.status, l.since_ms, l.since_exact),
            (LinkStatus::Broken, NOW + 5_000, true)
        );
        let v = build(&s, Some((&c, "h")), &mut h, NOW + 9_000);
        assert_eq!(
            link(&v, "hub2", "hub3").since_ms,
            NOW + 5_000,
            "unchanged state keeps its start"
        );
        // Unchanged links seen at the first poll keep the lower bound.
        assert_eq!(
            (
                link(&v, "hub1", "hub2").since_ms,
                link(&v, "hub1", "hub2").since_exact
            ),
            (NOW, false)
        );
    }

    #[test]
    fn unconfigured_links_and_state_differences() {
        let mut s = summary();
        // hub3 and leaf1 linked without the config listing it.
        for (me, peer) in [("hub3", 101), ("leaf1", 3)] {
            mesh_mut(&mut s, me)
                .links
                .as_mut()
                .expect("links")
                .push(SummaryPeer {
                    peer: ServerId(peer),
                    state: LinkState::Established,
                });
        }
        mesh_mut(&mut s, "hub2").state_digest = Some("d2".into());
        let v = view(&s);
        let l = link(&v, "hub3", "leaf1");
        assert_eq!(l.status, LinkStatus::Up);
        assert!(!l.configured);
        assert_eq!(v.tiles.links_unconfigured, 1);
        assert_eq!(v.tiles.links, 5);
        assert!(member(&v, "hub2").state_differs);
        assert!(!member(&v, "hub1").state_differs);
        assert_eq!(v.tiles.state_differs, 1);
    }

    #[test]
    fn without_a_config_the_summary_names_the_members_and_links() {
        let s = summary();
        let v = build(&s, None, &mut History::default(), NOW);
        assert_eq!(v.links.len(), 5);
        assert!(v.links.iter().all(|l| l.configured));
        assert_eq!(v.tiles.members, 4);
        assert!(v.config.is_none() && v.network.is_none());
        assert_eq!(member(&v, "hub2").address, None);
    }

    #[test]
    fn durations_read_well() {
        assert_eq!(duration_text(850), "850 ms");
        assert_eq!(duration_text(12_400), "12 s");
        assert_eq!(duration_text(250_000), "4 min");
        assert_eq!(duration_text(3 * 3_600_000), "3 h");
        assert_eq!(duration_text(3 * 3_600_000 + 5 * 60_000), "3 h 5 min");
        assert_eq!(duration_text(3 * 86_400_000), "3 d");
    }

    #[test]
    fn json_shape() {
        let mut s = summary();
        drop_report(&mut s, "hub2", "hub3");
        drop_report(&mut s, "hub3", "hub2");
        let v = serde_json::to_value(view(&s)).expect("json");
        assert_eq!(v["links"][0]["status"], "up");
        let broken = v["links"]
            .as_array()
            .expect("links")
            .iter()
            .find(|l| l["status"] == "broken")
            .expect("broken");
        assert_eq!(broken["a"]["name"], "hub2");
        assert_eq!(broken["a"]["report"], "absent");
        assert_eq!(v["members"][0]["reach"], "hub");
        assert_eq!(v["tiles"]["links_broken"], 1);
        assert_eq!(v["tiles"]["p10"]["hub_gate"], "no_gateway");
        assert_eq!(v["hub"]["phase"], "ready");
    }
}
