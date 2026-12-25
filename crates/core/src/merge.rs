//! Burst merge of branch states (split-semantics.md §2, §4 and Addendum A).
//!
//! [`merge_sides`] is what applying a `Payload::Merge` does to the state: a pure, n-ary function of the merging
//! sides' states, independent of their order (the blobs are sorted by hash and deduplicated first). It follows what
//! an IRCu server does when two nets burst into each other (ircu2 `m_burst.c`, `m_nick.c`, `channel.c`), with the
//! three-way improvement for equal-TS channels the user chose as the default (Addendum A4).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::apply_hydra;
use crate::apply_resume;
use crate::encoding;
use crate::hlc::Stamp;
use crate::ids::{Incarnation, OriginId, ServerId, SessionId};
use crate::netconfig::{self, NetRole};
use crate::numnick::{NumnickHome, Numnicks};
use crate::p10::P10State;
use crate::p10::strict;
use crate::rules;
use crate::state::{Channel, ChannelBase, ForkBase, ListEntry, Membership, State, Topic, User};

/// One side's state as a `Merge` blob. Its hash (what `SideRef::hash` names) is the blake3 of its canonical
/// encoding, which is the side state's encoding (`State::hash`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SideState {
    pub state: State,
}

impl SideState {
    pub fn hash(&self) -> [u8; 32] {
        encoding::canonical_hash(self)
    }
}

/// Why a nick collision killed a user (ircu2 `m_nick.c` 436). The client layer shows it as
/// `Killed (<HIS servername> (<text>))`, e.g. `Killed (*.net (overruled by older nick))` (`m_nick.c` 465-467).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum KillReason {
    /// User name or IP differ: the newer nick loses (both on equal TS).
    OverruledByOlderNick,
    /// Same user name and IP: the older nick loses (the user reconnected elsewhere; both on equal TS).
    SameUserHost,
    /// A side killed the user while it was soft there (`State::soft_kills`), with the killer's reason.
    Killed(String),
}

impl KillReason {
    /// IRCu's `type` string, or the killer's reason.
    pub fn text(&self) -> &str {
        match self {
            KillReason::OverruledByOlderNick => "overruled by older nick",
            KillReason::SameUserHost => "nick collision from same user@host",
            KillReason::Killed(reason) => reason,
        }
    }
}

/// The merged state and what clients must be told beyond the state difference (renders it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeOutcome {
    pub state: State,
    /// Users removed by a nick collision.
    pub kills: BTreeMap<SessionId, KillReason>,
    /// `(folded channel, session)`: members of a newer channel instance kicked as "Net Rider" (`m_burst.c` 290-321).
    pub net_riders: BTreeSet<(String, SessionId)>,
    /// Sessions seen on two or more sides with the same generation but different records, at least one a
    /// Hydra session (counted once per further differing record; the existing rule picked one). A counter for
    /// operators: no client is told.
    pub hydra_merge_conflict: u64,
    /// Users removed because an active G-line matched them at the merge's stamp, with the G-line's key
    /// (`State::glines`). The client layer shows IRCu's `G-lined (<reason>)` quit.
    pub glined: BTreeMap<SessionId, String>,
    /// Users some side held soft that the merged state lacks for another reason than a kill or a G-line (their own
    /// side had them gone): to that side's clients they left with the split, so the client layer shows the split
    /// reason.
    pub soft_gone: BTreeSet<SessionId>,
}

/// Merges side states into one (split-semantics.md §4 "Apply Merge"). In order:
/// 1. Lattice fields: `rules_version` max; `probes` union; `restarted` per-server max; `admin_root` the sides'
///    common one (`None` if they differ).
///    `excluded` is empty: each side's exclusions belong to its own branch's fence resolution, and a Merge of two
///    or more sides starts a new fence segment in the Log, resolved over the fences placed after it only
///    (`log/resolve.rs`), so the merged state carries none (`state.excluded` mirrors the resolution). Old
///    incarnations still around are excluded again on the merged branch (restart detection).
/// 2. Network config: `netconfig::merge_chains` over every side's chain rooted at that `admin_root` (Addendum A2; a
///    side's chain that does not verify rooted there is dropped), before users and channels so
///    they see the final membership. `side` becomes the union of the sides (`None` if any side never partitioned);
///    `absent_since` loses every server of a merging side and keeps the earliest mark of the others.
/// 3. Users: union by `SessionId` (the same session on two sides is one user: the record with the later `nick_ts`
///    keeps its nick, generations take the max; a record of a higher generation wins whole and equal
///    generations follow that rule, counting `hydra_merge_conflict`); users of servers outside the merged config or
///    of an incarnation older than `restarted` are dropped, and so are Hydra standbys of such servers (a Hydra
///    session of a restarted owner is first promoted to its best eligible standby left, as the
///    `ServerRestarted` another side applied would have done, and dropped only without one; a held resumable
///    record of such an owner is kept as an orphan hold, resume.md); at equal generations a record held as an orphan
///    loses to one that is not (resume.md) and the winner keeps the union of their hub domains; nick collisions
///    follow `m_nick.c` 408-497 ([`collision_losers`]), and a killed Hydra session goes whole. An account any side's
///    record has (a soft copy's included) stays on the merged user: accounts are set once (`m_account.c` 140-186). A whole merged state
///    drops hubs its config no longer has from every domain (`apply_hydra::refresh_domains`).
///    Soft users (split-semantics.md, "Soft split"): a side's copy of one of its soft users gives way when the user's
///    own server is among the merging sides; copies soft on every side stay, their servers in `soft_split` from the
///    earliest stamp. Every side's `soft_kills` remove their users ([`KillReason::Killed`]); a tombstone stays until
///    its server's side merges.
/// 4. Channels per §2 ([`merge_channel`]), with what each side did to its soft members (`soft_kicks`).
/// 5. `fork_base`: each side's bases below the one used here; the common prefix of those survives.
///
/// A single side (after deduplication) is returned unchanged: a checkpoint merges nothing.
///
/// `glines`, `jupes` and `slines` are lattices too (per key the record with the later `lastmod`, ties to
/// the smaller encoding hash); user fields travel with the user record. This form has no stamp, so it enforces no
/// G-line: `apply` uses [`merge_sides_at`].
///
/// The P10 side is the one of the side holding the border (`merge_p10`). Each ban and except list keeps at most
/// [`rules::LIST_CEILING`] entries.
pub fn merge_sides(sides: &[SideState]) -> MergeOutcome {
    merge_sides_at(sides, None)
}

/// [`merge_sides`] at the Merge event's stamp `at`: after the users are merged, every user an active
/// G-line of the merged state matches at `at` is removed (G-line enforcement; what IRCu's servers do to a G-lined client a burst
/// brings in), reported in [`MergeOutcome::glined`]; G-line records past their lifetime are dropped. With or without
/// a stamp, the `OPER` grants of classes the merged config no longer defines are removed (operator classes,
/// `apply_user::sweep_oper_grants`).
pub fn merge_sides_at(sides: &[SideState], at: Option<Stamp>) -> MergeOutcome {
    let mut blobs: Vec<(&State, [u8; 32])> = sides.iter().map(|s| (&s.state, s.hash())).collect();
    blobs.sort_by_key(|a| a.1);
    blobs.dedup_by(|a, b| a.1 == b.1);
    let blobs: Vec<&State> = blobs.into_iter().map(|(s, _)| s).collect();
    let mut out = State::default();
    let mut kills = BTreeMap::new();
    let mut net_riders = BTreeSet::new();
    // One side alone is a checkpoint: its state unchanged. Nothing merges, so no rule may touch it
    // (step 5 would drop the fork base the side's later heal needs).
    if let [only] = blobs.as_slice() {
        return MergeOutcome {
            state: (*only).clone(),
            kills,
            net_riders,
            hydra_merge_conflict: 0,
            glined: BTreeMap::new(),
            soft_gone: BTreeSet::new(),
        };
    }
    if blobs.is_empty() {
        return MergeOutcome {
            state: out,
            kills,
            net_riders,
            hydra_merge_conflict: 0,
            glined: BTreeMap::new(),
            soft_gone: BTreeSet::new(),
        };
    }

    // 1. Lattice fields.
    out.rules_version = blobs
        .iter()
        .map(|s| s.rules_version)
        .max()
        .unwrap_or(rules::INITIAL_RULES);
    // The genesis root the sides share; sides of different roots (never from one network: apply refuses such a
    // Merge, `apply_split::merge`) merge to none, so no config chain survives below.
    let first_root = blobs[0].admin_root;
    out.admin_root = first_root.filter(|_| blobs.iter().all(|s| s.admin_root == first_root));
    let mut glines = BTreeMap::new();
    for s in &blobs {
        out.probes.extend(s.probes.iter().copied());
        for (server, inc) in &s.restarted {
            let e = out.restarted.entry(*server).or_insert(*inc);
            *e = (*e).max(*inc);
        }
        for (key, g) in &s.glines {
            latest(&mut glines, key, g, |g| g.lastmod);
        }
        for (key, j) in &s.jupes {
            latest(&mut out.jupes, key, j, |j| j.lastmod);
        }
        // S-lines by `lastmod` as G-lines.
        for (key, l) in &s.slines {
            latest(&mut out.slines, key, l, |l| l.lastmod);
        }
    }
    // Indexed once, whole.
    out.glines = glines.into();
    if let Some(at) = at {
        out.glines.retain_alive(at.wall_ms);
        out.slines.retain(|_, l| crate::sline::alive(l, at.wall_ms));
    }

    // 2. Config, side, absence.
    let sides_of: Vec<BTreeSet<ServerId>> = blobs.iter().map(|s| side_of(s)).collect();
    let union: BTreeSet<ServerId> = sides_of.iter().flatten().copied().collect();
    let chains: Vec<(&[netconfig::ChainEntry], BTreeSet<ServerId>)> = blobs
        .iter()
        .zip(&sides_of)
        .map(|(s, side)| (s.network_chain.as_slice(), side.clone()))
        .collect();
    let (chain, network) = netconfig::merge_chains(&chains, out.admin_root, out.rules_version);
    out.network_chain = chain;
    out.network = network;
    out.side = if blobs.iter().any(|s| s.side.is_none()) {
        None
    } else {
        Some(union.clone())
    };
    for s in &blobs {
        for (server, since) in &s.absent_since {
            if union.contains(server) {
                continue;
            }
            let e = out.absent_since.entry(*server).or_insert(*since);
            *e = (*e).min(*since);
        }
        // A soft split stays for the servers none of the merging sides holds, from its earliest Partition.
        for (server, since) in &s.soft_split {
            if union.contains(server) {
                continue;
            }
            let e = out.soft_split.entry(*server).or_insert(*since);
            *e = (*e).min(*since);
        }
    }
    // The soft users of each side, and those whose own side is among the merging ones (settled here).
    let soft: Vec<BTreeSet<SessionId>> = blobs.iter().map(|s| soft_sessions(s)).collect();
    let mut settled: BTreeSet<SessionId> = BTreeSet::new();
    for (s, soft) in blobs.iter().zip(&soft) {
        settled.extend(
            soft.iter()
                .filter(|sid| union.contains(&s.users[*sid].owner.server)),
        );
    }

    // Fork bases: the one each side merges across, and what stays below it.
    let chosen: Vec<Option<usize>> = blobs
        .iter()
        .map(|s| chosen_base(&s.fork_base, &union))
        .collect();
    out.fork_base = common_prefix(
        blobs
            .iter()
            .zip(&chosen)
            .map(|(s, c)| &s.fork_base[..c.unwrap_or(s.fork_base.len())])
            .collect(),
    );
    let bases: Vec<Option<&ForkBase>> = blobs
        .iter()
        .zip(&chosen)
        .map(|(s, c)| c.and_then(|i| s.fork_base.get(i)))
        .collect();

    // 3. Users.
    // A merge-time promotion re-derives the domain only when the old one lies wholly on the merged side (hydra.md
    // "Owner-uplink domain").
    let merged_side = apply_hydra::current_side(&out);
    let mut hydra_merge_conflict = 0;
    let mut users: BTreeMap<SessionId, User> = BTreeMap::new();
    // Every side's account of each user, with its id (soft copies' too: see below the loop).
    let mut accounts: BTreeMap<SessionId, BTreeSet<(String, u64)>> = BTreeMap::new();
    for (s, soft) in blobs.iter().zip(&soft) {
        for (sid, u) in &s.users {
            if let Some(name) = &u.account {
                accounts
                    .entry(*sid)
                    .or_default()
                    .insert((name.clone(), u.account_meta.id));
            }
            // A soft copy gives way to the user's own side when that side merges too: it holds the user as it is.
            if soft.contains(sid) && settled.contains(sid) {
                continue;
            }
            let member = out
                .network
                .as_ref()
                .is_none_or(|n| n.member(u.owner.server).is_some());
            let current = out
                .restarted
                .get(&u.owner.server)
                .is_none_or(|r| u.owner.incarnation >= *r);
            // A Hydra record may be promoted below, and a held resumable one stays held (resume.md).
            let held = apply_resume::held(u).is_some();
            if !member || (!current && u.hydra.is_none() && !held) {
                continue;
            }
            let mut u = u.clone();
            u.channels.clear();
            if let Some(h) = u.hydra.as_mut() {
                h.standbys.retain(|a, _| {
                    let member = out
                        .network
                        .as_ref()
                        .is_none_or(|n| n.member(a.origin.server).is_some());
                    let current = out
                        .restarted
                        .get(&a.origin.server)
                        .is_none_or(|r| a.origin.incarnation >= *r);
                    member && current
                });
            }
            // Another side saw the owner's incarnation restart; promote as its `ServerRestarted`
            // would have (only a leaf's sessions), or drop the record without an eligible standby.
            let leaf_owner = out
                .network
                .as_ref()
                .and_then(|n| n.member(u.owner.server))
                .is_some_and(|m| m.role == NetRole::Leaf);
            if !current && !apply_hydra::promote_at_merge(*sid, &mut u, leaf_owner, &merged_side) {
                if !held {
                    continue;
                }
                // Resume: the owner's incarnation is dead, so the hold is an orphan's (as `ServerRestarted` makes it).
                if let Some(h) = u.resume.as_mut().and_then(|r| r.held.as_mut()) {
                    h.orphan = true;
                }
            }
            // Records of one generation (hydra.md "Owner-uplink domain") keep the union of their domains
            // (each is the version's domain less hubs a config dropped while whole), whichever record wins.
            let domain: Option<std::collections::BTreeSet<ServerId>> = users
                .get(sid)
                .filter(|cur| cur.generation == u.generation)
                .and_then(|cur| match (&cur.hydra, &u.hydra) {
                    (Some(a), Some(b)) => Some(a.domain.union(&b.domain).copied().collect()),
                    _ => None,
                });
            match users.get_mut(sid) {
                None => {
                    users.insert(*sid, u);
                }
                // The record of the higher generation wins whole (it saw every promotion the other did).
                Some(cur) if cur.generation != u.generation => {
                    if u.generation > cur.generation {
                        *cur = u;
                    }
                }
                // Resume: at equal generations a record held as an orphan loses to one its owner's side kept.
                Some(cur) if apply_resume::orphaned(cur) != apply_resume::orphaned(&u) => {
                    if apply_resume::orphaned(cur) {
                        *cur = u;
                    }
                }
                Some(cur) => {
                    if *cur != u && (cur.hydra.is_some() || u.hydra.is_some()) {
                        hydra_merge_conflict += 1;
                    }
                    let generation = cur.generation.max(u.generation);
                    if (u.nick_ts, encoding::canonical_hash(&u))
                        > (cur.nick_ts, encoding::canonical_hash(&*cur))
                    {
                        *cur = u;
                    }
                    cur.generation = generation;
                }
            }
            if let Some(domain) = domain
                && let Some(h) = users.get_mut(sid).and_then(|c| c.hydra.as_mut())
            {
                h.domain = domain;
            }
        }
    }
    // An account is set once and never cleared or renamed (`m_account.c` 140-186): one any side gave the user (a soft
    // copy's too, which services may log in on the far side of a split) stays whichever record won; a winner without
    // one takes the smallest name the sides have, and the account gets the first non-zero id a side has for it.
    for (sid, names) in &accounts {
        let Some(u) = users.get_mut(sid) else {
            continue;
        };
        if u.account.is_none() {
            u.account = names.first().map(|(name, _)| name.clone());
        }
        if u.account_meta.id == 0
            && let Some(name) = &u.account
        {
            u.account_meta.id = names
                .iter()
                .find(|(n, id)| n == name && *id != 0)
                .map_or(0, |(_, id)| *id);
        }
    }
    // Kills of soft users stand: the tombstones of every side, the first in blob order for a session.
    for s in &blobs {
        for (sid, k) in &s.soft_kills {
            out.soft_kills.entry(*sid).or_insert_with(|| k.clone());
        }
    }
    for (sid, k) in &out.soft_kills {
        if users.remove(sid).is_some() {
            kills.insert(*sid, KillReason::Killed(k.reason.clone()));
        }
    }
    // A tombstone is settled once the killed user's own side merged; until then it stays for that heal.
    out.soft_kills.retain(|_, k| !union.contains(&k.server));
    let mut by_nick: BTreeMap<String, Vec<SessionId>> = BTreeMap::new();
    for (sid, u) in &users {
        by_nick
            .entry(rules::casefold_rfc1459(&u.nick))
            .or_default()
            .push(*sid);
    }
    for holders in by_nick.values() {
        for (sid, reason) in collision_losers(holders, &users) {
            kills.insert(sid, reason);
        }
    }
    for sid in kills.keys() {
        users.remove(sid);
    }
    let mut glined = BTreeMap::new();
    if let Some(at) = at {
        for (sid, u) in &users {
            if let Some((key, _)) = out.glines.find_user(u, at.wall_ms) {
                glined.insert(*sid, key.clone());
            }
        }
        for sid in glined.keys() {
            users.remove(sid);
        }
    }
    // The P10 side of the side holding the border (p10-border.md).
    out.p10 = merge_p10(&blobs, &sides_of, &out, &mut users);
    out.p10.previous_gateways = merge_previous_gateways(&blobs, &out, at);
    for (sid, u) in &users {
        out.nicks.insert(rules::casefold_rfc1459(&u.nick), *sid);
    }

    // 4. Channels.
    let mut names: BTreeSet<&String> = BTreeSet::new();
    for s in &blobs {
        names.extend(s.channels.keys());
    }
    for key in names {
        let mut kicks = BTreeSet::new();
        let instances: Vec<Instance> = blobs
            .iter()
            .zip(&bases)
            .zip(&soft)
            .filter_map(|((s, base), soft)| {
                let base = base.and_then(|b| b.channels.get(key));
                let chan = s.channels.get(key);
                if let Some(base) = base {
                    kicks.extend(soft_kicks(base, chan, soft));
                }
                chan.map(|chan| Instance { chan, base, soft })
            })
            .collect();
        let instances: Vec<Instance> = instances
            .iter()
            .filter(|i| !i.shadow(&settled, &instances))
            .copied()
            .collect();
        let (chan, riders) = merge_channel(&instances, &users, &settled, &kicks, out.rules_version);
        net_riders.extend(riders.into_iter().map(|sid| (key.clone(), sid)));
        if let Some(mut chan) = chan {
            // The lists' hard ceiling holds for a union of sides too.
            keep_first(&mut chan.bans, rules::LIST_CEILING);
            keep_first(&mut chan.excepts, rules::LIST_CEILING);
            for sid in chan.members.keys() {
                if let Some(u) = users.get_mut(sid) {
                    u.channels.insert(key.clone());
                }
            }
            out.channels.insert(key.clone(), chan);
        }
    }
    let soft_gone: BTreeSet<SessionId> = soft
        .iter()
        .flatten()
        .filter(|sid| {
            !users.contains_key(sid) && !kills.contains_key(sid) && !glined.contains_key(sid)
        })
        .copied()
        .collect();
    out.users = users;
    out.tls_fingerprints = merge_fingerprints(&blobs, &sides_of, &out.users);
    out.user_index.rebuild(&out.users);
    // Numnicks: the side holding the P10 link keeps the ones P10 knows (crate::numnick).
    let homes: BTreeMap<SessionId, NumnickHome> = out
        .users
        .iter()
        .filter(|(sid, _)| out.p10.user(**sid).is_none())
        .map(|(sid, u)| (*sid, NumnickHome::of(u)))
        .collect();
    let linked = |s: &State| s.p10.owner.is_some() && s.p10.owner == out.p10.owner;
    let order: Vec<&Numnicks> = blobs
        .iter()
        .filter(|s| linked(s))
        .chain(blobs.iter().filter(|s| !linked(s)))
        .map(|s| &s.numnicks)
        .collect();
    out.numnicks = Numnicks::merged(&order, &homes);
    // The merged config may have lost a class; its `OPER` grants go (service grants stay).
    crate::apply_user::sweep_oper_grants(&mut out);
    // A whole merged state drops the hubs a config removed meanwhile from every domain.
    apply_hydra::refresh_domains(&mut out);
    MergeOutcome {
        state: out,
        kills,
        net_riders,
        hydra_merge_conflict,
        glined,
        soft_gone,
    }
}

/// The soft users of side state `s` (`rules::is_soft`).
fn soft_sessions(s: &State) -> BTreeSet<SessionId> {
    s.users
        .iter()
        .filter(|(_, u)| rules::is_soft(s, u))
        .map(|(sid, _)| *sid)
        .collect()
}

/// The merged P10 side. Only a side that holds the merged config's border, linked by a current (not
/// restarted) incarnation of it, keeps its P10 side: with a single border at most one side can, since a
/// `Partition` without the border removes it (`apply_p10::partition`). Should two qualify, the newer incarnation wins,
/// then the smaller encoding hash, so the result does not depend on the order of the sides. The P10 users of every
/// other side's P10 side are removed from `users`, and the kept side keeps only its users still present (a nick
/// collision may have removed some).
fn merge_p10(
    blobs: &[&State],
    sides_of: &[BTreeSet<ServerId>],
    out: &State,
    users: &mut BTreeMap<SessionId, User>,
) -> P10State {
    let border = out
        .network
        .as_ref()
        .and_then(|n| n.p10_gateway())
        .map(|m| m.id);
    let chosen = blobs
        .iter()
        .zip(sides_of)
        .filter_map(|(s, side)| {
            let o = s.p10.owner?;
            let current = out
                .restarted
                .get(&o.server)
                .is_none_or(|r| o.incarnation >= *r);
            (Some(o.server) == border && side.contains(&o.server) && current).then_some(&s.p10)
        })
        .max_by_key(|p| {
            (
                p.owner.map(|o| o.incarnation),
                std::cmp::Reverse(encoding::canonical_hash(*p)),
            )
        });
    let mut kept = P10State::default();
    if let Some(p) = chosen {
        kept.owner = p.owner;
        kept.servers = p.servers.clone();
        for (sid, f) in &p.users {
            if users.get(sid).is_some_and(|u| Some(u.owner) == p.owner) {
                kept.insert_user(*sid, *f);
            }
        }
    }
    for s in blobs {
        for sid in s.p10.users.keys() {
            if !kept.users.contains_key(sid) {
                users.remove(sid);
            }
        }
    }
    if kept.servers.is_empty() {
        kept = P10State::default();
    }
    kept
}

/// The merged handoff fence ([`P10State::previous_gateways`]), with `out`'s config, side and restarts merged. The
/// candidates are each side's own fences, and, at a Merge's stamp `at`, the gateway of each side's config that the
/// merged config no longer names: that side may hold it linked until it applies the Merge. A candidate on the merged
/// gateway itself, or whose incarnation restarted, fences nothing. One cut off from every other hub of the merged
/// side is kept: a hub of that side may not have applied the Merge yet (the link gate judges it).
/// The candidates of one server combine to the highest incarnation and the latest stamp, so the order of the sides
/// does not matter and no side's fence is weakened.
fn merge_previous_gateways(
    blobs: &[&State],
    out: &State,
    at: Option<Stamp>,
) -> BTreeMap<ServerId, (Incarnation, Stamp)> {
    let gateway = out
        .network
        .as_ref()
        .and_then(|n| n.p10_gateway())
        .map(|m| m.id);
    let mut candidates: Vec<(OriginId, Stamp)> = Vec::new();
    for s in blobs {
        candidates.extend(s.p10.fenced());
        if let Some(at) = at
            && let Some(theirs) = s.network.as_ref().and_then(|n| n.p10_gateway())
        {
            let o = OriginId {
                server: theirs.id,
                incarnation: crate::apply_p10::known_incarnation(s, theirs.id),
            };
            candidates.push((o, at));
        }
    }
    let mut merged: BTreeMap<ServerId, (Incarnation, Stamp)> = BTreeMap::new();
    for (o, stamp) in candidates.into_iter().filter(|(o, _)| {
        Some(o.server) != gateway
            && out
                .restarted
                .get(&o.server)
                .is_none_or(|r| o.incarnation >= *r)
    }) {
        let e = merged.entry(o.server).or_insert((o.incarnation, stamp));
        e.0 = e.0.max(o.incarnation);
        e.1 = e.1.max(stamp);
    }
    merged
}

/// Lattice join of one keyed record: the one with the later `lastmod`, ties to the smaller encoding hash, so the
/// result does not depend on the order of the sides.
fn latest<T: Clone + Serialize>(
    map: &mut BTreeMap<String, T>,
    key: &str,
    v: &T,
    lastmod: fn(&T) -> Stamp,
) {
    let rank = |x: &T| (lastmod(x), std::cmp::Reverse(encoding::canonical_hash(x)));
    match map.get_mut(key) {
        None => {
            map.insert(key.to_owned(), v.clone());
        }
        Some(cur) => {
            if rank(v) > rank(cur) {
                *cur = v.clone();
            }
        }
    }
}

/// The servers of a side: its `side`, or (never partitioned) the members of its config, else the servers of its
/// users.
/// The TLS fingerprints of the merged `users` (`State::tls_fingerprints`, rules version 2): each user's from the
/// side whose record of it is the newest, the highest generation (a takeover sends the new fingerprint right after
/// it) and, at equal generations, a side holding the owner's server (only the owner's server changes it); the first
/// such side in blob order. An entry of a session no merged user has (recorded for an introduction that has not
/// come) is dropped.
fn merge_fingerprints(
    blobs: &[&State],
    sides_of: &[BTreeSet<ServerId>],
    users: &BTreeMap<SessionId, User>,
) -> BTreeMap<SessionId, String> {
    if blobs.iter().all(|s| s.tls_fingerprints.is_empty()) {
        return BTreeMap::new();
    }
    let mut out = BTreeMap::new();
    for (sid, u) in users {
        let best = blobs
            .iter()
            .zip(sides_of)
            .enumerate()
            .filter_map(|(i, (s, side))| {
                let theirs = s.users.get(sid)?;
                Some((
                    theirs.generation,
                    side.contains(&u.owner.server),
                    std::cmp::Reverse(i),
                    *s,
                ))
            })
            .max_by(|a, b| (a.0, a.1, a.2).cmp(&(b.0, b.1, b.2)));
        if let Some(f) = best.and_then(|(_, _, _, s)| s.tls_fingerprints.get(sid))
            && u.umodes.tls
        {
            out.insert(*sid, f.clone());
        }
    }
    out
}

fn side_of(s: &State) -> BTreeSet<ServerId> {
    match (&s.side, &s.network) {
        (Some(side), _) => side.clone(),
        (None, Some(n)) => n.member_ids(),
        (None, None) => s.users.values().map(|u| u.owner.server).collect(),
    }
}

/// The latest base whose partition split a set holding every merging server (`before` is `None` or a superset of
/// `union`): the fork these sides merge across.
fn chosen_base(stack: &[ForkBase], union: &BTreeSet<ServerId>) -> Option<usize> {
    stack.iter().rposition(|b| {
        b.before
            .as_ref()
            .is_none_or(|before| before.is_superset(union))
    })
}

fn common_prefix(stacks: Vec<&[ForkBase]>) -> Vec<ForkBase> {
    let Some(first) = stacks.first() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (i, base) in first.iter().enumerate() {
        if stacks.iter().all(|s| s.get(i) == Some(base)) {
            out.push(base.clone());
        } else {
            break;
        }
    }
    out
}

/// Sessions among `holders` (same casefolded nick) that lose a collision, with why: ircu2's `ms_nick` (`m_nick.c`
/// 408-497, [`strict::nick_collision`]) for every pair, the same rule as a nick claim in the log and a P10 `NICK`
/// (`apply_nick::claim_nick`): nick TS in seconds, and user name (`ircd_strcmp`) and IP compared. Equal TS kills both;
/// otherwise, if user name or IP differ the newer nick dies, if both match the older one dies. A user survives only
/// if it loses no pair, so at most one survives and the outcome does not depend on order.
pub fn collision_losers(
    holders: &[SessionId],
    users: &BTreeMap<SessionId, User>,
) -> BTreeMap<SessionId, KillReason> {
    let mut losers = BTreeMap::new();
    for (i, a) in holders.iter().enumerate() {
        for b in &holders[i + 1..] {
            let (Some(ua), Some(ub)) = (users.get(a), users.get(b)) else {
                continue;
            };
            let new = strict::NickClaim {
                ts: strict::ts_of(ub.nick_ts),
                ident: &ub.ident,
                ip: &ub.ip,
            };
            let old = strict::NickClaim {
                ts: strict::ts_of(ua.nick_ts),
                ident: &ua.ident,
                ip: &ua.ip,
            };
            let reason = if strict::differ(new, old) {
                KillReason::OverruledByOlderNick
            } else {
                KillReason::SameUserHost
            };
            // The rule is symmetric: which of the two counts as the incoming nick does not matter.
            let (new_dies, old_dies) = match strict::nick_collision(new, old) {
                strict::Collision::NewDies => (true, false),
                strict::Collision::OldDies => (false, true),
                strict::Collision::BothDie => (true, true),
            };
            if old_dies {
                losers.entry(*a).or_insert(reason.clone());
            }
            if new_dies {
                losers.entry(*b).or_insert(reason);
            }
        }
    }
    losers
}

/// One side's instance of a channel and its base at the fork being merged across.
#[derive(Debug, Clone, Copy)]
pub struct Instance<'a> {
    pub chan: &'a Channel,
    /// The side's `ChannelBase` of this name at the fork, if it had the channel then.
    pub base: Option<&'a ChannelBase>,
    /// The side's soft users (`rules::is_soft`).
    pub soft: &'a BTreeSet<SessionId>,
}

impl Instance<'_> {
    /// The base, if it is of this very instance (same `created`).
    fn own_base(&self) -> Option<&ChannelBase> {
        self.base.filter(|b| b.created == self.chan.created)
    }

    /// The instance exists on its side only for soft members whose own side merges too (`settled`), and that side
    /// changed nothing in it since the fork: the other sides' instances decide alone, as if the soft members' own
    /// side had been the only one to keep the channel. Not when another instance of the same channel forked from a
    /// different state (`others`): each side records its fork at its own `Partition`, and a change this side took
    /// before its own but after the other side's (a P10 `TOPIC` from the gateway's side, say) is in this side's base
    /// only; the other side never saw it, so this instance is no copy of the other's.
    fn shadow(&self, settled: &BTreeSet<SessionId>, others: &[Instance]) -> bool {
        let Some(base) = self.own_base() else {
            return false;
        };
        let now = ChannelBase::of(self.chan);
        let same_fork = others
            .iter()
            .filter(|o| o.chan.created == self.chan.created)
            .filter_map(Instance::own_base)
            .all(|o| {
                o.modes == base.modes
                    && o.topic == base.topic
                    && o.bans == base.bans
                    && o.excepts == base.excepts
            });
        same_fork
            && self
                .chan
                .members
                .keys()
                .all(|sid| self.soft.contains(sid) && settled.contains(sid))
            && self.chan.members == base.soft_members
            && now.modes == base.modes
            && now.topic == base.topic
            && now.bans == base.bans
            && now.excepts == base.excepts
    }
}

/// The soft users a side kicked from a channel instance, as `(session, created)`: users its fork base `base` recorded
/// as soft members (`ChannelBase::soft_members`) that are still soft users of the side (`soft`) but no longer members
/// of that instance (`chan`, `None` if the side has no such channel any more). A soft user cannot leave on its own and
/// a killed one is no user any more, so only a kick takes it out.
fn soft_kicks<'a>(
    base: &'a ChannelBase,
    chan: Option<&'a Channel>,
    soft: &'a BTreeSet<SessionId>,
) -> impl Iterator<Item = (SessionId, Stamp)> + 'a {
    let instance = chan.filter(|c| c.created == base.created);
    base.soft_members
        .keys()
        .filter(move |sid| {
            soft.contains(sid) && instance.is_none_or(|c| !c.members.contains_key(sid))
        })
        .map(move |sid| (*sid, base.created))
}

/// Merges the instances of one channel (§2 table, Addendum A4). Members are kept only if in `users`. Returns the
/// channel (`None` if no member is left) and the Net Riders kicked.
///
/// Soft members (split-semantics.md, "Soft split"): `kicks` are the `(session, created)` pairs some side kicked a
/// soft user from (`soft_kicks`); such a user is no member of the merged channel if it has that `created`, whatever
/// the other instances hold. For a user in `settled` (its own side merges too) a soft membership counts only for what
/// the soft side changed against the membership its fork base recorded (`ChannelBase::soft_members`, same `created`):
/// whether it is a member comes from the other instances, and an op or voice change merges three-way against the
/// recorded membership (the changed values OR, as for channel flags). A user soft on every side keeps the union.
///
/// - The oldest `created` wins (`m_burst.c` 281). From rules version 2 ([`rules::CHANNEL_TS_SECONDS_RULES`]) the
///   instances compare as ircu2 compares channel TS, in whole seconds: every instance created in the oldest second
///   wins, and the merged channel's `created` is the oldest full stamp among them, so the result does not depend on
///   side order. Below it only instances with the oldest full stamp win, and one created later in the same second
///   loses. A soft kick and a newer member's fork op count for a `created` of the winning TS by the same rule.
///   Instances of that TS merge field by field, three-way against
///   each instance's own fork base: fields no instance changed keep the base; changed values combine by the IRCu
///   burst rule (flags OR, key smaller by `ircd_strcmp` (`channel.c` 2566-2570), limit smaller (`channel.c`
///   2452-2456), bans union without encompassed masks (`m_burst.c` 376-430), newer topic). An instance without a
///   base counts as changed everywhere, which is strict IRCu.
/// - Newer instances lose modes, key, limit, bans and topic (`m_burst.c` 336-360). Their members are kept without
///   op or voice, except members that held op in the winning instance at their side's fork (three-way). If the
///   winner is `+i`, or `+k` with a key other than the newer instance's, they are kicked as Net Riders instead
///   and the newer instance's invites go (`m_burst.c` 281-321, `netride_modes` 110-140).
/// - Net Rider parity (the same lines): the trigger is `+i`, `+k` with a different key, `+r` or `+Z` of the
///   winner. Every newer-side member is kicked on a key mismatch; otherwise only those `+i` does not admit (global
///   operators by the replicated state are exempt), those without an account under `+r` and those not on TLS under
///   `+Z`. The others stay as above. The flags after `+p` merge like the others (OR, three-way); a member's `delayed` is the AND over the instances that have it.
pub fn merge_channel(
    instances: &[Instance],
    users: &BTreeMap<SessionId, User>,
    settled: &BTreeSet<SessionId>,
    kicks: &BTreeSet<(SessionId, Stamp)>,
    rules_version: u16,
) -> (Option<Channel>, BTreeSet<SessionId>) {
    let mut riders = BTreeSet::new();
    // The oldest full stamp. It is of the winning TS under either rule, so it is also the oldest among the winners.
    let Some(created) = instances.iter().map(|i| i.chan.created).min() else {
        return (None, riders);
    };
    let seconds = rules::channel_ts_in_seconds(rules_version);
    // An instance created at `c` is of the winning TS.
    let wins = |c: Stamp| {
        if seconds {
            strict::ts_of(c) == strict::ts_of(created)
        } else {
            c == created
        }
    };
    let (winners, losers): (Vec<&Instance>, Vec<&Instance>) =
        instances.iter().partition(|i| wins(i.chan.created));
    let now: Vec<ChannelBase> = winners.iter().map(|i| ChannelBase::of(i.chan)).collect();
    let fields = |get: &dyn Fn(&ChannelBase) -> Field| -> Vec<(Field, Option<Field>)> {
        winners
            .iter()
            .zip(&now)
            .map(|(i, cur)| (get(cur), i.own_base().map(get)))
            .collect()
    };
    let flag = |get: fn(&ChannelBase) -> bool| -> bool {
        let vals = fields(&|b| Field::Flag(get(b)));
        three_way(&vals, |xs| {
            Field::Flag(xs.iter().any(|x| matches!(x, Field::Flag(true))))
        }) == Field::Flag(true)
    };
    let mut modes = crate::state::ChannelModes {
        invite_only: flag(|b| b.modes.invite_only),
        moderated: flag(|b| b.modes.moderated),
        no_external: flag(|b| b.modes.no_external),
        topic_ops: flag(|b| b.modes.topic_ops),
        secret: flag(|b| b.modes.secret),
        private: flag(|b| b.modes.private),
        reg_only: flag(|b| b.modes.reg_only),
        del_joins: flag(|b| b.modes.del_joins),
        registered: flag(|b| b.modes.registered),
        no_colour: flag(|b| b.modes.no_colour),
        no_ctcp: flag(|b| b.modes.no_ctcp),
        no_part_msgs: flag(|b| b.modes.no_part_msgs),
        moderate_noreg: flag(|b| b.modes.moderate_noreg),
        tls_only: flag(|b| b.modes.tls_only),
        key: match three_way(&fields(&|b| Field::Key(b.modes.key.clone())), |xs| {
            Field::Key(
                xs.iter()
                    .filter_map(|x| match x {
                        Field::Key(k) => k.clone(),
                        _ => None,
                    })
                    .min_by(key_order),
            )
        }) {
            Field::Key(k) => k,
            _ => None,
        },
        limit: match three_way(&fields(&|b| Field::Limit(b.modes.limit)), |xs| {
            Field::Limit(
                xs.iter()
                    .filter_map(|x| match x {
                        Field::Limit(l) => *l,
                        _ => None,
                    })
                    .min(),
            )
        }) {
            Field::Limit(l) => l,
            _ => None,
        },
    };
    // `+s` and `+p` exclude each other (channel.c 3356-3363); a burst can set both: keep the stricter `+s`.
    if modes.secret {
        modes.private = false;
    }
    let topic = match three_way(&fields(&|b| Field::Topic(b.topic.clone())), |xs| {
        Field::Topic(
            xs.iter()
                .filter_map(|x| match x {
                    Field::Topic(t) => t.clone(),
                    _ => None,
                })
                .max_by(|a, b| (a.set_at, &a.text, &a.set_by).cmp(&(b.set_at, &b.text, &b.set_by))),
        )
    }) {
        Field::Topic(t) => t,
        _ => None,
    };
    let bans = merge_list(&winners, |c| &c.bans, |b| &b.bans);
    let excepts = merge_list(&winners, |c| &c.excepts, |b| &b.excepts);

    let mut members: BTreeMap<SessionId, Membership> = BTreeMap::new();
    let mut invites: BTreeSet<SessionId> = BTreeSet::new();
    // The op/voice changes of settled soft members, with their recorded membership.
    let mut soft_changes: BTreeMap<SessionId, Vec<(Membership, Option<Membership>)>> =
        BTreeMap::new();
    for w in &winners {
        let soft_base = w.own_base().map(|b| &b.soft_members);
        for (sid, m) in &w.chan.members {
            if w.soft.contains(sid) && settled.contains(sid) {
                let was = soft_base.and_then(|b| b.get(sid)).copied();
                if was != Some(*m) {
                    soft_changes.entry(*sid).or_default().push((*m, was));
                }
                continue;
            }
            if users.contains_key(sid) {
                let e = members.entry(*sid).or_insert(Membership {
                    delayed: true,
                    ..Membership::default()
                });
                e.op |= m.op;
                e.voice |= m.voice;
                e.delayed &= m.delayed;
            }
        }
        invites.extend(w.chan.invites.iter().copied());
    }
    for (sid, changes) in &soft_changes {
        let Some(e) = members.get_mut(sid) else {
            continue;
        };
        let was = changes.iter().find_map(|(_, was)| *was);
        let flag = |get: fn(&Membership) -> bool, cur: bool| -> bool {
            let mut vals: Vec<(Field, Option<Field>)> = changes
                .iter()
                .map(|(m, w)| (Field::Flag(get(m)), w.as_ref().map(|w| Field::Flag(get(w)))))
                .collect();
            vals.push((Field::Flag(cur), was.as_ref().map(|w| Field::Flag(get(w)))));
            three_way(&vals, |xs| {
                Field::Flag(xs.iter().any(|x| matches!(x, Field::Flag(true))))
            }) == Field::Flag(true)
        };
        e.op = flag(|m| m.op, e.op);
        e.voice = flag(|m| m.voice, e.voice);
    }
    // Members of newer instances, by session: op at the fork of the first instance (in side order) that keeps them,
    // and the AND of `delayed` over those instances.
    let mut newer: BTreeMap<SessionId, (bool, bool)> = BTreeMap::new();
    for l in &losers {
        // netride_modes (m_burst.c 110-140): +i, +k whose key differs from the newer instance's, +r, +Z.
        let key_mismatch = modes
            .key
            .as_ref()
            .is_some_and(|k| l.chan.modes.key.as_ref() != Some(k));
        let net_ride = modes.invite_only || key_mismatch || modes.reg_only || modes.tls_only;
        if !net_ride {
            invites.extend(l.chan.invites.iter().copied());
        }
        for (sid, m) in &l.chan.members {
            let Some(user) = users.get(sid) else {
                continue;
            };
            if l.soft.contains(sid) && settled.contains(sid) {
                continue;
            }
            if members.contains_key(sid) {
                continue;
            }
            // m_burst.c 303-310: who a net ride kicks. `IsAnOper` exempts every operator from the +i
            // kick, local (+O) as well as global (+o).
            let kicked = key_mismatch
                || (modes.invite_only && user.oper.is_none())
                || (modes.reg_only && user.account.is_none())
                || (modes.tls_only && !user.umodes.tls);
            if kicked {
                riders.insert(*sid);
                continue;
            }
            let fork_op = l
                .base
                .is_some_and(|b| wins(b.created) && b.ops.contains(sid));
            let e = newer.entry(*sid).or_insert((fork_op, m.delayed));
            e.1 &= m.delayed;
        }
    }
    for (sid, (op, delayed)) in newer {
        members.insert(
            sid,
            Membership {
                op,
                voice: false,
                delayed,
            },
        );
    }
    members.retain(|sid, _| {
        !kicks
            .range((*sid, Stamp::ZERO)..)
            .take_while(|(k, _)| k == sid)
            .any(|(_, c)| wins(*c))
    });
    // A rider also seen as a member elsewhere (same session on two sides) stays.
    riders.retain(|sid| !members.contains_key(sid));
    if members.is_empty() {
        return (None, riders);
    }
    invites.retain(|sid| users.contains_key(sid) && !members.contains_key(sid));
    let name = winners
        .iter()
        .map(|w| w.chan.name.clone())
        .min()
        .unwrap_or_default();
    (
        Some(Channel {
            name,
            created,
            members,
            modes,
            topic,
            bans,
            excepts,
            invites,
        }),
        riders,
    )
}

/// A channel field, so one three-way routine serves them all.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Field {
    Flag(bool),
    Key(Option<String>),
    Limit(Option<u32>),
    Topic(Option<Topic>),
}

/// `(current, base)` per instance: combine the values of the instances that changed the field (no base counts as
/// changed); if none did, combine the bases (they agree unless the sides forked at slightly different points).
fn three_way(vals: &[(Field, Option<Field>)], combine: impl Fn(&[Field]) -> Field) -> Field {
    let changed: Vec<Field> = vals
        .iter()
        .filter(|(cur, base)| base.as_ref() != Some(cur))
        .map(|(cur, _)| cur.clone())
        .collect();
    if !changed.is_empty() {
        return combine(&changed);
    }
    let bases: Vec<Field> = vals.iter().filter_map(|(_, b)| b.clone()).collect();
    combine(&bases)
}

/// IRCu keeps the key that sorts first under `ircd_strcmp` (case-insensitive, `channel.c` 2566-2570); equal keys
/// in different case tie-break bytewise so the result does not depend on order.
fn key_order(a: &String, b: &String) -> std::cmp::Ordering {
    (rules::casefold_rfc1459(a), a).cmp(&(rules::casefold_rfc1459(b), b))
}

type List = BTreeMap<String, ListEntry>;

/// Three-way merge of a ban (or except) list per mask: with `B` the union of the instances' bases, the result is
/// `B` minus masks some instance removed from its base plus masks some instance added (an instance without a
/// base adds its whole list, strict IRCu). When two or more instances changed the list, masks encompassed by
/// another are dropped (`m_burst.c` 393-404), order-free ([`drop_encompassed`]). The entry of a mask is the one
/// with the earliest `set_at` among the instances.
fn merge_list(
    winners: &[&Instance],
    cur: fn(&Channel) -> &List,
    base: fn(&ChannelBase) -> &List,
) -> List {
    let mut base_union: List = BTreeMap::new();
    let mut removed: BTreeSet<String> = BTreeSet::new();
    let mut added: List = BTreeMap::new();
    let mut changers = 0;
    let earliest = |list: &mut List, k: &String, e: &ListEntry| {
        let slot = list.entry(k.clone()).or_insert_with(|| e.clone());
        if (e.set_at, &e.mask, &e.set_by) < (slot.set_at, &slot.mask, &slot.set_by) {
            *slot = e.clone();
        }
    };
    for w in winners {
        let now = cur(w.chan);
        match w.own_base().map(base) {
            Some(b) => {
                for (k, e) in b {
                    earliest(&mut base_union, k, e);
                    if !now.contains_key(k) {
                        removed.insert(k.clone());
                    }
                }
                for (k, e) in now {
                    if !b.contains_key(k) {
                        earliest(&mut added, k, e);
                    }
                }
                if now != b {
                    changers += 1;
                }
            }
            None => {
                for (k, e) in now {
                    earliest(&mut added, k, e);
                }
                changers += 1;
            }
        }
    }
    let mut out: List = base_union
        .into_iter()
        .filter(|(k, _)| !removed.contains(k))
        .collect();
    for (k, e) in &added {
        earliest(&mut out, k, e);
    }
    if changers >= 2 {
        drop_encompassed(&mut out);
    }
    out
}

/// Keeps the first `cap` entries of `list` (in key order).
fn keep_first(list: &mut List, cap: usize) {
    if let Some(k) = list.keys().nth(cap).cloned() {
        list.split_off(&k);
    }
}

/// Drops every mask another mask of the list encompasses (`mmatch(other, mask)` in `m_burst.c` 399-403), comparing
/// the masks as given so their escapes count. Two masks encompassing each other keep the smaller key. Independent of
/// order.
pub fn drop_encompassed(list: &mut List) {
    let dropped: Vec<String> = list
        .iter()
        .filter(|(b, be)| {
            list.iter().any(|(a, ae)| {
                a != *b
                    && encompasses(&ae.mask, &be.mask)
                    && (!encompasses(&be.mask, &ae.mask) || a < *b)
            })
        })
        .map(|(b, _)| b.clone())
        .collect();
    for k in dropped {
        list.remove(&k);
    }
}

/// IRCu `mmatch(old, new)` == 0: every string `new` matches is matched by `old`. Both are read as
/// [`rules::mask_matches_casefold`] reads a mask (by byte, casefolded, `\*`/`\?`/`\\` literal). `old`'s `*` covers any
/// run of `new`, `?` any one element of `new` except `*`, and a literal only the same literal. Iterative with
/// single-star backtracking.
pub fn encompasses(old: &str, new: &str) -> bool {
    use rules::MaskElem;
    let (p, s) = (old.as_bytes(), new.as_bytes());
    let (mut pi, mut si) = (0, 0);
    // Position in `old` after the last `*` seen and the position in `new` it was tried at.
    let mut star: Option<(usize, usize)> = None;
    while let Some((ne, nnext)) = rules::mask_elem(s, si) {
        let covered = match rules::mask_elem(p, pi) {
            Some((MaskElem::Star, next)) => {
                star = Some((next, si));
                pi = next;
                continue;
            }
            Some((MaskElem::One, next)) => (ne != MaskElem::Star).then_some(next),
            Some((oe, next)) => (oe == ne).then_some(next),
            None => None,
        };
        match (covered, star) {
            (Some(next), _) => {
                pi = next;
                si = nnext;
            }
            // Let the last `*` absorb one more element of `new` and retry after it.
            (None, Some((sp, ss))) => {
                let after = rules::mask_elem(s, ss).map_or(ss + 1, |(_, n)| n);
                star = Some((sp, after));
                pi = sp;
                si = after;
            }
            (None, None) => return false,
        }
    }
    rules::only_stars(p, pi)
}
