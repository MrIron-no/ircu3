//! The network config chain as a DAG, its reconciliation at a merge, and the quorum derived from the state
//! (split-semantics.md Addendum A1, A2).
//!
//! `State::network_chain` holds every applied config entry in canonical order: strictly ascending
//! `(version, id)`, where `id` is the blake3 of the entry's canonical (postcard) encoding (the crate's one hash,
//! [`encoding::canonical_hash`]). A `Signed` entry names its parent entry; a `Merged` entry names the tips it
//! reconciles and carries no config: every node recomputes it with [`merge_configs`], so it is never trusted. The
//! last entry is the head, the config `State::network` holds, and every entry is one of its ancestors.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::{NetConfig, NetMember, Rejection, SignedNetConfig, accepts, accepts_signed};
use crate::encoding;
use crate::hlc::Stamp;
use crate::ids::ServerId;
use crate::state::State;

/// Content address of a [`ChainEntry`]: blake3 of its canonical encoding. JSON: 64 lowercase hex digits.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct EntryId(#[serde(with = "super::key_hex")] pub [u8; 32]);

impl std::fmt::Debug for EntryId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "EntryId({})", encoding::hex32(&self.0))
    }
}

/// The quorum a `NetworkConfig` was applied with, derived from the state ([`quorum`]): the applying side,
/// the votes of its members and the effective (non-suspended) total, all under the parent config's weights.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumProof {
    pub side: BTreeSet<ServerId>,
    pub side_votes: u32,
    pub eff_total: u32,
}

/// One tip a `Merged` entry reconciles, with the servers of the merging side(s) whose config head it was.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeParent {
    pub tip: EntryId,
    pub side: BTreeSet<ServerId>,
}

/// One entry of the config DAG. Variant order is append-only.
// Entries are few (one per applied config) and live in one Vec; boxing the config buys nothing.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChainEntry {
    /// An admin-signed config applied on top of `parent` (`None`: the first config). `quorum` is the quorum apply
    /// derived from the state ([`quorum`]; `None` for the first config, which no quorum admits); the claimed
    /// `signed.votes` are recorded but not relied on.
    Signed {
        parent: Option<EntryId>,
        signed: SignedNetConfig,
        quorum: Option<QuorumProof>,
    },
    /// Reconciliation of two or more diverged tips (sorted by `tip`, distinct). Its config is
    /// `merge_configs(latest common ancestor, tips)`, recomputed, at `version` = max tip version + 1.
    Merged {
        parents: Vec<MergeParent>,
        version: u64,
    },
}

impl ChainEntry {
    /// blake3 of the canonical encoding.
    pub fn id(&self) -> EntryId {
        EntryId(encoding::canonical_hash(self))
    }

    /// The config version the entry stands for.
    pub fn version(&self) -> u64 {
        match self {
            ChainEntry::Signed { signed, .. } => signed.config.version,
            ChainEntry::Merged { version, .. } => *version,
        }
    }

    /// The config of a `Signed` entry (a `Merged` one's is recomputed, see [`verify_chain`]).
    pub fn signed_config(&self) -> Option<&NetConfig> {
        match self {
            ChainEntry::Signed { signed, .. } => Some(&signed.config),
            ChainEntry::Merged { .. } => None,
        }
    }

    fn parent_ids(&self) -> Vec<EntryId> {
        match self {
            ChainEntry::Signed { parent, .. } => parent.iter().copied().collect(),
            ChainEntry::Merged { parents, .. } => parents.iter().map(|p| p.tip).collect(),
        }
    }
}

/// Id of the chain's head (its last entry).
pub fn chain_head_id(chain: &[ChainEntry]) -> Option<EntryId> {
    chain.last().map(ChainEntry::id)
}

/// Why [`verify_chain`] refused a chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("network config chain link {index}: {rejection}")]
pub struct ChainError {
    /// Position of the first entry refused.
    pub index: usize,
    pub rejection: Rejection,
}

/// Entries with their (for `Merged`: recomputed) configs, checked at `rules_version`.
struct Dag<'a> {
    nodes: BTreeMap<EntryId, (&'a ChainEntry, NetConfig)>,
    rules_version: u16,
}

impl<'a> Dag<'a> {
    fn new(rules_version: u16) -> Self {
        Dag {
            nodes: BTreeMap::new(),
            rules_version,
        }
    }

    fn config(&self, id: &EntryId) -> Option<&NetConfig> {
        self.nodes.get(id).map(|(_, c)| c)
    }

    /// `id` and every entry reachable through parent links.
    fn ancestors(&self, id: EntryId) -> BTreeSet<EntryId> {
        let mut seen = BTreeSet::new();
        let mut todo = vec![id];
        while let Some(next) = todo.pop() {
            if !seen.insert(next) {
                continue;
            }
            if let Some((entry, _)) = self.nodes.get(&next) {
                todo.extend(entry.parent_ids());
            }
        }
        seen
    }

    /// Members whose existing entry a `Signed` entry in `branch` changed while they were outside the side that
    /// applied it (Rule V). Entries without a quorum proof carry no side and count as in-side.
    fn foreign_changes(&self, branch: &BTreeSet<EntryId>) -> BTreeSet<ServerId> {
        let mut foreign = BTreeSet::new();
        for id in branch {
            let Some((
                ChainEntry::Signed {
                    parent: Some(parent),
                    signed,
                    quorum: Some(proof),
                },
                _,
            )) = self.nodes.get(id)
            else {
                continue;
            };
            let Some(before) = self.config(parent) else {
                continue;
            };
            for m in &before.members {
                if find_member(&signed.config, m.id) != Some(m) && !proof.side.contains(&m.id) {
                    foreign.insert(m.id);
                }
            }
        }
        foreign
    }

    /// The config of a `Merged` entry with `parents`; `None` if a parent is unknown or the tips share no ancestor.
    ///
    /// Unrelated roots (tips with no common ancestor) are never reconciled: picking one "strongest" tip wholesale
    /// would weigh it by its own config's votes and the side its `MergeParent` claims, both written by whoever built
    /// the entry, so a self-signed foreign root could take the network over (split-semantics.md, "Trust in the config
    /// chain").
    fn merged_config(&self, parents: &[MergeParent]) -> Option<NetConfig> {
        let ancestor_sets: Vec<BTreeSet<EntryId>> =
            parents.iter().map(|p| self.ancestors(p.tip)).collect();
        let mut tips = Vec::with_capacity(parents.len());
        for p in parents {
            tips.push((p, self.config(&p.tip)?.clone()));
        }
        let mut common = ancestor_sets.first().cloned().unwrap_or_default();
        for set in &ancestor_sets[1..] {
            common = common.intersection(set).copied().collect();
        }
        let ancestor = common
            .iter()
            .filter_map(|id| self.nodes.get(id).map(|(e, _)| (e.version(), *id)))
            .max()
            .map(|(_, id)| id)?;
        let base = self.config(&ancestor)?;
        let below = self.ancestors(ancestor);
        let config_tips: Vec<ConfigTip> = tips
            .into_iter()
            .zip(&ancestor_sets)
            .map(|((p, config), set)| ConfigTip {
                config,
                side: p.side.clone(),
                foreign: self.foreign_changes(&set.difference(&below).copied().collect()),
            })
            .collect();
        Some(merge_configs(base, &config_tips, self.rules_version))
    }
}

/// Checks a config DAG the way `apply` and `merge_sides` build it at rules version `rules_version`, returning the
/// head's config (`None` for an empty chain). A chain is checked at the rules version of the state holding it (or, by
/// a tool without one, the highest this build applies): a network's rules version only rises, and a later rules
/// version must accept every config an earlier one accepts, so a chain applied under earlier rules verifies under
/// later ones.
/// - entries in strictly ascending `(version, id)`, every one an ancestor of the last;
/// - `Signed`: its parent an earlier entry (`None` only for a first config: any version from 1, signed by its own key);
///   accepted against the parent config by [`accepts_signed`] plus a quorum proof that holds under the parent's
///   weights, or, for an entry without a proof, by [`accepts`] with the claimed votes;
/// - `Merged`: two or more distinct sorted parents, all earlier entries, and `version` equal to what
///   [`merge_configs`] gives for them (its config is recomputed, never stored).
///
/// A `Merged` entry over tips without a common ancestor (unrelated roots) is refused (`BadParent`), so a chain that
/// verifies has exactly one root. Who may root it is not checked here: [`verify_chain_rooted`] is the trust decision.
pub fn verify_chain(
    chain: &[ChainEntry],
    rules_version: u16,
) -> Result<Option<NetConfig>, ChainError> {
    let mut dag = Dag::new(rules_version);
    let mut previous: Option<(u64, EntryId)> = None;
    for (index, entry) in chain.iter().enumerate() {
        let err = |rejection| ChainError { index, rejection };
        let id = entry.id();
        let key = (entry.version(), id);
        if previous.is_some_and(|p| p >= key) {
            return Err(err(Rejection::NotCanonical));
        }
        previous = Some(key);
        let config = match entry {
            ChainEntry::Signed {
                parent,
                signed,
                quorum,
            } => {
                let current = match parent {
                    None => None,
                    Some(p) => Some(dag.config(p).ok_or(err(Rejection::BadParent))?),
                };
                match quorum {
                    None => accepts(
                        current,
                        &signed.config,
                        &signed.signature,
                        signed.votes,
                        rules_version,
                    ),
                    Some(proof) => {
                        accepts_signed(current, &signed.config, &signed.signature, rules_version)
                            .and_then(|()| match current {
                                Some(c) if !proof_holds(c, proof) => Err(Rejection::BadQuorum),
                                _ => Ok(()),
                            })
                    }
                }
                .map_err(err)?;
                signed.config.clone()
            }
            ChainEntry::Merged { parents, version } => {
                let sorted = parents.windows(2).all(|w| w[0].tip < w[1].tip);
                if parents.len() < 2 || !sorted {
                    return Err(err(Rejection::BadParent));
                }
                let config = dag
                    .merged_config(parents)
                    .ok_or(err(Rejection::BadParent))?;
                if config.version != *version || config.check_at(rules_version).is_err() {
                    return Err(err(Rejection::BadMerge));
                }
                config
            }
        };
        dag.nodes.insert(id, (entry, config));
    }
    let Some((_, head)) = previous else {
        return Ok(None);
    };
    if dag.ancestors(head).len() != chain.len() {
        return Err(ChainError {
            index: chain.len() - 1,
            rejection: Rejection::NotCanonical,
        });
    }
    Ok(dag.config(&head).cloned())
}

/// [`verify_chain`], and every entry without a parent (in a chain that verifies, its one root) carries `root`, the
/// network's genesis admin key (`State::admin_root`, the node's pinned `NodeConfig::admin_key`); with `root` `None` only
/// the empty chain passes. The trust decision for a config chain: every caller that takes a chain it did not build
/// from its own events (a snapshot base, a Merge's side state, a seed's reply, the node's adoption backstop) uses it,
/// so even a compromised member cannot hand over a config the admin did not sign (split-semantics.md, "Trust in the
/// config chain").
pub fn verify_chain_rooted(
    chain: &[ChainEntry],
    root: Option<[u8; 32]>,
    rules_version: u16,
) -> Result<Option<NetConfig>, ChainError> {
    for (index, entry) in chain.iter().enumerate() {
        if let ChainEntry::Signed {
            parent: None,
            signed,
            ..
        } = entry
            && Some(signed.config.admin_key) != root
        {
            return Err(ChainError {
                index,
                rejection: Rejection::WrongRoot,
            });
        }
    }
    verify_chain(chain, rules_version)
}

/// The proof's side votes are at most what its side holds under `parent`, its total at most the parent's total, and
/// the quorum rule holds (`2 * side_votes > eff_total >= floor_votes`). Suspension itself depends on stamps and is
/// not provable from the chain (as claimed votes are not).
fn proof_holds(parent: &NetConfig, proof: &QuorumProof) -> bool {
    u64::from(proof.side_votes) <= side_weight(parent, &proof.side)
        && proof.eff_total <= parent.total_votes()
        && 2 * u64::from(proof.side_votes) > u64::from(proof.eff_total)
        && proof.eff_total >= parent.quorum.floor_votes
}

/// Reconciles the config chains of merging sides (each with its servers) into one canonical chain and its head
/// config. Entries are unioned by id, and entries recording one config applied on the same parent by two branches
/// are collapsed into one ([`collapse_duplicates`]); heads that are ancestors of another head drop out; with two or more heads
/// left a `Merged` entry is appended over them (each with the union of the sides whose head it was). Pure and
/// independent of the order of `chains`.
///
/// Only chains that verify rooted at `root` ([`verify_chain_rooted`], the genesis admin key the merging states share)
/// take part; any other side's chain is dropped whole, so a side state carrying a forged or foreign entry neither
/// brings it in nor leaves an unverifiable chain behind. Chains with different roots (two first configs, both signed
/// by the admin, say on both sides of a split before any config) are not reconciled: the chains rooted at the root of
/// the strongest head (most votes of its side under its own config, then the lower config hash) are kept, the others
/// dropped, and the result verifies. Chains are verified and configs merged at `rules_version`, the merged state's.
pub fn merge_chains(
    chains: &[(&[ChainEntry], BTreeSet<ServerId>)],
    root: Option<[u8; 32]>,
    rules_version: u16,
) -> (Vec<ChainEntry>, Option<NetConfig>) {
    let verified: Vec<(&[ChainEntry], &BTreeSet<ServerId>, Option<NetConfig>)> = chains
        .iter()
        .filter_map(|(chain, side)| {
            verify_chain_rooted(chain, root, rules_version)
                .ok()
                .map(|head| (*chain, side, head))
        })
        .collect();
    // In canonical order a verified chain's first entry is its one root.
    let root_of = |chain: &[ChainEntry]| chain.first().map(ChainEntry::id);
    let kept_root = verified
        .iter()
        .filter_map(|(chain, side, head)| {
            let head = head.as_ref()?;
            Some((
                Reverse(side_weight(head, side)),
                encoding::canonical_hash(head),
                root_of(chain)?,
            ))
        })
        .min()
        .map(|(_, _, r)| r);
    let mut by_id: BTreeMap<EntryId, &ChainEntry> = BTreeMap::new();
    let mut heads: BTreeMap<EntryId, BTreeSet<ServerId>> = BTreeMap::new();
    for (chain, side, _) in &verified {
        if root_of(chain) != kept_root {
            continue;
        }
        for e in chain.iter() {
            by_id.insert(e.id(), e);
        }
        if let Some(head) = chain_head_id(chain) {
            heads.entry(head).or_default().extend(side.iter().copied());
        }
    }
    let mut order: Vec<(u64, EntryId)> = by_id.iter().map(|(id, e)| (e.version(), *id)).collect();
    order.sort();
    let canonical: Vec<&ChainEntry> = order.iter().map(|(_, id)| by_id[id]).collect();
    let (entries, remap) = collapse_duplicates(&canonical);
    let mut by_id: BTreeMap<EntryId, &ChainEntry> = BTreeMap::new();
    for e in &entries {
        by_id.insert(e.id(), e);
    }
    let mut collapsed: BTreeMap<EntryId, BTreeSet<ServerId>> = BTreeMap::new();
    for (head, side) in heads {
        let head = remap.get(&head).copied().unwrap_or(head);
        collapsed.entry(head).or_default().extend(side);
    }
    let mut heads = collapsed;
    let mut order: Vec<(u64, EntryId)> = by_id.iter().map(|(id, e)| (e.version(), *id)).collect();
    order.sort();
    let mut dag = Dag::new(rules_version);
    for (_, id) in &order {
        let entry = by_id[id];
        let config = match entry {
            ChainEntry::Signed { signed, .. } => Some(signed.config.clone()),
            ChainEntry::Merged { parents, .. } => dag.merged_config(parents),
        };
        if let Some(config) = config {
            dag.nodes.insert(*id, (entry, config));
        }
    }
    // Drop heads another head descends from, moving their sides to it.
    let ids: Vec<EntryId> = heads.keys().copied().collect();
    for h in &ids {
        if let Some(over) = ids
            .iter()
            .filter(|o| *o != h)
            .find(|o| dag.ancestors(**o).contains(h))
            && let Some(side) = heads.remove(h)
        {
            heads.entry(*over).or_default().extend(side);
        }
    }
    let mut chain: Vec<ChainEntry> = order.iter().map(|(_, id)| by_id[id].clone()).collect();
    if heads.len() < 2 {
        let head = heads.keys().next().and_then(|h| dag.config(h).cloned());
        return (chain, head);
    }
    let parents: Vec<MergeParent> = heads
        .into_iter()
        .map(|(tip, side)| MergeParent { tip, side })
        .collect();
    let config = dag.merged_config(&parents);
    let version = config.as_ref().map_or(0, |c| c.version);
    chain.push(ChainEntry::Merged { parents, version });
    (chain, config)
}

/// Collapses the entries (in canonical order, parents before children) that record one config applied twice on the
/// same parent, returning the remaining entries and the id each input entry now goes by.
///
/// The same `NetworkConfig` event can be applied on two branches: a server that never saw the `Partition` leaving it
/// out (one that was down, or not yet started, when the others partitioned it away) applies the other side's events on
/// its own branch too. Each branch records the quorum it derived, so the two `Signed` entries differ in their
/// `QuorumProof` and thereby in their ids, though both put the same admin-signed config on the same parent. Merged as
/// distinct tips they would add a `Merged` entry reconciling a config with itself. Here a `Signed` entry whose parent
/// (after collapsing) and config equal those of an earlier one is that one: the entry with the lower id is kept, with
/// its quorum proof. Descendants are rewritten onto the kept entry, which changes their ids; a `Merged` entry left with
/// fewer than two distinct tips is its remaining tip, and every `Merged` entry's version is recomputed from its tips
/// (`merge_configs`: max tip version + 1). Without such duplicates every entry and id is unchanged.
fn collapse_duplicates(entries: &[&ChainEntry]) -> (Vec<ChainEntry>, BTreeMap<EntryId, EntryId>) {
    let mut remap: BTreeMap<EntryId, EntryId> = BTreeMap::new();
    let mut out: BTreeMap<EntryId, ChainEntry> = BTreeMap::new();
    let mut applied: BTreeMap<(Option<EntryId>, [u8; 32]), EntryId> = BTreeMap::new();
    for entry in entries {
        let old = entry.id();
        let rewritten = match entry {
            ChainEntry::Signed {
                parent,
                signed,
                quorum,
            } => {
                let parent = parent.map(|p| remap.get(&p).copied().unwrap_or(p));
                let key = (parent, encoding::canonical_hash(&signed.config));
                if let Some(kept) = applied.get(&key) {
                    remap.insert(old, *kept);
                    continue;
                }
                let e = ChainEntry::Signed {
                    parent,
                    signed: signed.clone(),
                    quorum: quorum.clone(),
                };
                applied.insert(key, e.id());
                e
            }
            ChainEntry::Merged { parents, version } => {
                let mut tips: BTreeMap<EntryId, BTreeSet<ServerId>> = BTreeMap::new();
                for p in parents {
                    let tip = remap.get(&p.tip).copied().unwrap_or(p.tip);
                    tips.entry(tip).or_default().extend(p.side.iter().copied());
                }
                if tips.len() < 2 {
                    if let Some(tip) = tips.keys().next() {
                        remap.insert(old, *tip);
                    }
                    continue;
                }
                let version = tips
                    .keys()
                    .map(|t| out.get(t).map(ChainEntry::version))
                    .collect::<Option<Vec<u64>>>()
                    .and_then(|v| v.into_iter().max())
                    .map_or(*version, |v| v.saturating_add(1));
                ChainEntry::Merged {
                    parents: tips
                        .into_iter()
                        .map(|(tip, side)| MergeParent { tip, side })
                        .collect(),
                    version,
                }
            }
        };
        let new = rewritten.id();
        remap.insert(old, new);
        out.insert(new, rewritten);
    }
    (out.into_values().collect(), remap)
}

/// One side's config at a merge, for [`merge_configs`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigTip {
    /// The side's config head.
    pub config: NetConfig,
    /// The side's servers.
    pub side: BTreeSet<ServerId>,
    /// Existing members this side changed while they were outside the applying side (Rule V).
    pub foreign: BTreeSet<ServerId>,
}

/// Sum of `config`'s votes over the members in `side`.
fn side_weight(config: &NetConfig, side: &BTreeSet<ServerId>) -> u64 {
    config
        .members
        .iter()
        .filter(|m| side.contains(&m.id))
        .map(|m| u64::from(m.votes))
        .sum()
}

fn find_member(config: &NetConfig, id: ServerId) -> Option<&NetMember> {
    config.members.iter().find(|m| m.id == id)
}

/// Three-way reconciliation of diverged configs against their latest common `ancestor` (split-semantics.md
/// Addendum A2). Pure, n-ary, independent of the order of `tips`:
/// - **Rule V:** a change to an existing member `m` counts only if the tip did not make it while `m` was outside
///   its side (`ConfigTip::foreign`), or `m` is in none of the merging sides.
/// - Members added (absent from the ancestor) are kept; one id added with different entries goes to the side
///   containing it, else to the conflict rule.
/// - Links: three-way set merge, then links whose ends are not both members are dropped.
/// - `name`, `admin_key`, `features`, `limits`, `quorum`, `settings`, `nick_jupes` and `oper_classes` (each as one list), each member: a
///   one-sided change is taken; changes that disagree go to the **conflict rule**: the tip whose side has the most ancestor votes wins, a tie to the lower
///   `blake3(encode(config))` (the crate's canonical hash).
/// - `version` = max tip version + 1.
///
/// If the result is not well formed (say both sides removed their own hubs, or two additions share a name), member
/// names are deduplicated (the ancestor's member, else the lowest id, keeps a name); if it still fails `check`, the
/// conflict rule's strongest tip is taken whole at the merged version. Well formed means [`NetConfig::check_at`]
/// `rules_version`, the rules version of the merged state.
pub fn merge_configs(ancestor: &NetConfig, tips: &[ConfigTip], rules_version: u16) -> NetConfig {
    let rank = |t: &ConfigTip| -> Rank {
        (
            Reverse(side_weight(ancestor, &t.side)),
            encoding::canonical_hash(&t.config),
        )
    };
    let all_sides: BTreeSet<ServerId> = tips.iter().flat_map(|t| t.side.iter().copied()).collect();

    let mut ids: BTreeSet<ServerId> = ancestor.member_ids();
    for t in tips {
        ids.extend(t.config.member_ids());
    }
    let mut members: Vec<NetMember> = Vec::new();
    for id in ids {
        let value = match find_member(ancestor, id) {
            Some(base) => {
                let changes: Vec<(&ConfigTip, Option<NetMember>)> = tips
                    .iter()
                    .filter(|t| !t.foreign.contains(&id) || !all_sides.contains(&id))
                    .map(|t| (t, find_member(&t.config, id).cloned()))
                    .filter(|(_, v)| v.as_ref() != Some(base))
                    .collect();
                pick(&changes, &rank).unwrap_or_else(|| Some(base.clone()))
            }
            None => {
                let cands: Vec<(&ConfigTip, NetMember)> = tips
                    .iter()
                    .filter_map(|t| find_member(&t.config, id).map(|m| (t, m.clone())))
                    .collect();
                let containing: Vec<(&ConfigTip, NetMember)> = cands
                    .iter()
                    .filter(|(t, _)| t.side.contains(&id))
                    .cloned()
                    .collect();
                if containing.is_empty() {
                    pick(&cands, &rank)
                } else {
                    pick(&containing, &rank)
                }
            }
        };
        members.extend(value);
    }

    let link_set = |c: &NetConfig| -> BTreeSet<(String, String)> {
        c.links.iter().map(|l| (l.a.clone(), l.b.clone())).collect()
    };
    let base_links = link_set(ancestor);
    let tip_links: Vec<BTreeSet<(String, String)>> =
        tips.iter().map(|t| link_set(&t.config)).collect();
    let mut links: BTreeSet<(String, String)> = base_links
        .iter()
        .filter(|l| tip_links.iter().all(|t| t.contains(*l)))
        .cloned()
        .collect();
    for t in &tip_links {
        links.extend(t.difference(&base_links).cloned());
    }

    let version = tips
        .iter()
        .map(|t| t.config.version)
        .max()
        .unwrap_or(ancestor.version)
        .saturating_add(1);
    let mut merged = NetConfig {
        version,
        name: three_way(&ancestor.name, tips, |c| c.name.clone(), &rank),
        admin_key: three_way(&ancestor.admin_key, tips, |c| c.admin_key, &rank),
        members,
        links: Vec::new(),
        features: three_way(&ancestor.features, tips, |c| c.features, &rank),
        limits: three_way(&ancestor.limits, tips, |c| c.limits, &rank),
        quorum: three_way(&ancestor.quorum, tips, |c| c.quorum, &rank),
        settings: three_way(&ancestor.settings, tips, |c| c.settings.clone(), &rank),
        nick_jupes: three_way(&ancestor.nick_jupes, tips, |c| c.nick_jupes.clone(), &rank),
        oper_classes: three_way(
            &ancestor.oper_classes,
            tips,
            |c| c.oper_classes.clone(),
            &rank,
        ),
        p10: three_way(&ancestor.p10, tips, |c| c.p10.clone(), &rank),
        registration_checks: three_way(
            &ancestor.registration_checks,
            tips,
            |c| c.registration_checks.clone(),
            &rank,
        ),
        sline: three_way(&ancestor.sline, tips, |c| c.sline.clone(), &rank),
        services: three_way(&ancestor.services, tips, |c| c.services.clone(), &rank),
    };
    dedupe_names(&mut merged, ancestor);
    let names: BTreeSet<&str> = merged.members.iter().map(|m| m.name.as_str()).collect();
    merged.links = links
        .into_iter()
        .filter(|(a, b)| names.contains(a.as_str()) && names.contains(b.as_str()))
        .map(|(a, b)| super::NetLink { a, b })
        .collect();
    if merged.check_at(rules_version).is_ok() {
        return merged;
    }
    match tips.iter().min_by_key(|t| rank(t)) {
        Some(best) => NetConfig {
            version,
            ..best.config.clone()
        },
        None => merged,
    }
}

/// Conflict-rule rank of a tip: most ancestor votes, then lower config hash. Smaller is stronger.
type Rank = (Reverse<u64>, [u8; 32]);

/// The agreed value of `cands`, else the strongest proposer's; `None` with no candidates.
fn pick<T: PartialEq + Clone>(
    cands: &[(&ConfigTip, T)],
    rank: &impl Fn(&ConfigTip) -> Rank,
) -> Option<T> {
    let first = &cands.first()?.1;
    if cands.iter().all(|(_, v)| v == first) {
        return Some(first.clone());
    }
    cands
        .iter()
        .min_by_key(|(t, _)| rank(t))
        .map(|(_, v)| v.clone())
}

/// One field, three-way: the base unless some tips changed it, then [`pick`] over the changed values.
fn three_way<T: PartialEq + Clone>(
    base: &T,
    tips: &[ConfigTip],
    get: impl Fn(&NetConfig) -> T,
    rank: &impl Fn(&ConfigTip) -> Rank,
) -> T {
    let changed: Vec<(&ConfigTip, T)> = tips
        .iter()
        .map(|t| (t, get(&t.config)))
        .filter(|(_, v)| v != base)
        .collect();
    pick(&changed, rank).unwrap_or_else(|| base.clone())
}

/// Keeps one member per name: the ancestor's member of that name and id if any, else the lowest id.
fn dedupe_names(config: &mut NetConfig, ancestor: &NetConfig) {
    let mut keep: BTreeMap<String, ServerId> = BTreeMap::new();
    for m in &config.members {
        let in_ancestor = find_member(ancestor, m.id).is_some_and(|a| a.name == m.name);
        keep.entry(m.name.clone())
            .and_modify(|k| {
                let k_in_ancestor = find_member(ancestor, *k).is_some_and(|a| a.name == m.name);
                if in_ancestor && !k_in_ancestor {
                    *k = m.id;
                }
            })
            .or_insert(m.id);
    }
    config.members.retain(|m| keep.get(&m.name) == Some(&m.id));
}

/// The quorum `state` has at stamp `t` under its current config (split-semantics.md Addendum A1), or `None` with no
/// config. A member is suspended when `t.wall_ms - absent_since[s].wall_ms >= quorum.suspend_ms`; `eff_total` sums
/// the votes of the non-suspended members, `side_votes` those of the non-suspended members of `state.side` (every
/// member when the state never partitioned).
pub fn quorum(state: &State, t: Stamp) -> Option<QuorumProof> {
    let config = state.network.as_ref()?;
    let suspended = |s: ServerId| {
        state
            .absent_since
            .get(&s)
            .is_some_and(|a| t.wall_ms.saturating_sub(a.wall_ms) >= config.quorum.suspend_ms)
    };
    let side: BTreeSet<ServerId> = match &state.side {
        Some(side) => side.clone(),
        None => config.member_ids(),
    };
    let live = config.members.iter().filter(|m| !suspended(m.id));
    let eff_total: u32 = live.clone().map(|m| u32::from(m.votes)).sum();
    let side_votes: u32 = live
        .filter(|m| side.contains(&m.id))
        .map(|m| u32::from(m.votes))
        .sum();
    Some(QuorumProof {
        side,
        side_votes,
        eff_total,
    })
}

/// `2 * side_votes > eff_total` and `eff_total >= quorum.floor_votes` for [`quorum`] at `t`; true with no config (the
/// first config needs only the genesis root). Derived from the state, so every node agrees; apply ignores the claimed
/// votes of `Payload::NetworkConfig`.
pub fn quorum_ok(state: &State, t: Stamp) -> bool {
    let (Some(config), Some(q)) = (state.network.as_ref(), quorum(state, t)) else {
        return true;
    };
    2 * u64::from(q.side_votes) > u64::from(q.eff_total) && q.eff_total >= config.quorum.floor_votes
}

/// The chain of `links` applied in order: each a `Signed` entry with the claimed votes (no quorum proof) on top of
/// the one before.
pub fn linear_chain(links: Vec<SignedNetConfig>) -> Vec<ChainEntry> {
    let mut chain: Vec<ChainEntry> = Vec::with_capacity(links.len());
    for signed in links {
        let parent = chain_head_id(&chain);
        chain.push(ChainEntry::Signed {
            parent,
            signed,
            quorum: None,
        });
    }
    chain
}
