//! Hydra in the node (hydra.md): the inject ops' validation, the generation stamped into session events,
//! and the node lease (`lease.rs`).

use std::collections::{BTreeMap, BTreeSet};

use ircu3_core::apply_hydra;
use ircu3_core::event::Payload;
use ircu3_core::ids::{AttachId, Generation, ServerId, SessionId, Time};
use ircu3_core::rules;

use super::Node;
use crate::config::Role;
use crate::io::InjectOp;
use crate::lease;

/// How this server took over a Hydra session ([`Node::track_hydra_owners`]), which decides its fence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TakeoverKind {
    /// Through a `Partition` (the old owner outside our branch side): the takeover fence, the old lease held out.
    Partition,
    /// The old owner's server left the network config (hydra.md "A dead owner voted out"): the removal fence, the
    /// old lease held out once every hub of the previous domain stopped echoing that server.
    Removal,
    /// A handoff, a restart or a merge-time promotion that changed the domain: the domain fence, no hold.
    Domain,
}

/// Why the node refused a Hydra inject op (`Output::Refused` carries its text). Checked against the node's current
/// state; `apply` may still turn an accepted op into a no-op (an event ordered before it changed the session).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HydraRefusal {
    #[error("unknown session")]
    UnknownSession,
    #[error("not the session owner")]
    NotOwner,
    #[error("not a hydra session")]
    NotHydra,
    #[error("already a hydra session")]
    AlreadyHydra,
    #[error("no account")]
    NoAccount,
    #[error("no network config")]
    NoNetworkConfig,
    #[error("too many hydra sessions for the account")]
    TooManySessions,
    #[error("the owner's server cannot attach a standby")]
    OwnersServer,
    #[error("already attached on this server")]
    AlreadyAttached,
    #[error("too many standbys")]
    TooManyStandbys,
    #[error("account mismatch")]
    AccountMismatch,
    #[error("ip mismatch")]
    IpMismatch,
    #[error("unknown attachment")]
    UnknownAttachment,
    #[error("standby not eligible")]
    NotEligible,
    /// `HYDRA ENABLE` on a server that declares no uplink (hydra.md "Owner-uplink domain": a leaf with no hub link
    /// neighbour in the network config): the session's domain would be empty and it could never migrate.
    #[error("no hub uplink in the network config")]
    NoUplinks,
}

/// The Hydra inject ops (`InjectOp::Hydra*`).
pub(super) fn is_hydra_op(op: &InjectOp) -> bool {
    matches!(
        op,
        InjectOp::HydraEnable { .. }
            | InjectOp::HydraAttach { .. }
            | InjectOp::HydraAck { .. }
            | InjectOp::HydraDetach { .. }
            | InjectOp::HydraPromote { .. }
            | InjectOp::HydraRekey { .. }
    )
}

impl Node {
    /// The generation to stamp into a session event for `session` (follow-up): the user's current one, or 0
    /// for a session not in the state (a new connection). Apply drops an event stamped below the
    /// session's generation (the fence), so an event made before a promotion never applies after it.
    pub(super) fn current_generation(&self, session: SessionId) -> Generation {
        self.log
            .state()
            .users
            .get(&session)
            .map_or(Generation(0), |u| u.generation)
    }

    /// The payload of a Hydra inject op, checked against the current state as `apply_hydra` will check it. A new
    /// standby's `AttachId` is `(this origin, n)` with `n` the seq the event is about to get: unique per origin,
    /// never reused (the seq counter is part of the serialised node, so a hot reload continues it) and never equal
    /// to a primary's id of this origin (also an event seq).
    pub(super) fn hydra_payload(&self, op: InjectOp) -> Result<(Payload, SessionId), HydraRefusal> {
        let state = self.log.state();
        let session = match &op {
            InjectOp::HydraEnable { session, .. }
            | InjectOp::HydraAttach { session, .. }
            | InjectOp::HydraAck { session, .. }
            | InjectOp::HydraDetach { session, .. }
            | InjectOp::HydraPromote { session, .. }
            | InjectOp::HydraRekey { session, .. } => *session,
            _ => unreachable!("is_hydra_op checked"),
        };
        let user = state
            .users
            .get(&session)
            .ok_or(HydraRefusal::UnknownSession)?;
        let owner = user.owner == self.me;
        let need_owner = || owner.then_some(()).ok_or(HydraRefusal::NotOwner);
        let hydra = user.hydra.as_ref();
        let need_hydra = || hydra.ok_or(HydraRefusal::NotHydra);
        let payload = match op {
            InjectOp::HydraEnable {
                session,
                token_hash,
                ip,
            } => {
                need_owner()?;
                let account = user.account.as_ref().ok_or(HydraRefusal::NoAccount)?;
                if hydra.is_some() {
                    return Err(HydraRefusal::AlreadyHydra);
                }
                if state.network.is_none() {
                    return Err(HydraRefusal::NoNetworkConfig);
                }
                let sessions = state
                    .users
                    .values()
                    .filter(|u| u.hydra.is_some() && u.account.as_ref() == Some(account))
                    .count();
                if sessions >= rules::MAX_HYDRA_SESSIONS_PER_ACCOUNT {
                    return Err(HydraRefusal::TooManySessions);
                }
                let uplinks = self.hydra_uplinks();
                if uplinks.is_empty() {
                    return Err(HydraRefusal::NoUplinks);
                }
                Payload::HydraEnable {
                    session,
                    token_hash,
                    ip,
                    uplinks,
                }
            }
            InjectOp::HydraAttach {
                session,
                account,
                ip,
            } => {
                let h = need_hydra()?;
                let here = self.me.server;
                if user.owner.server == here {
                    return Err(HydraRefusal::OwnersServer);
                }
                if h.standbys.keys().any(|a| a.origin.server == here) {
                    return Err(HydraRefusal::AlreadyAttached);
                }
                if h.standbys.len() >= rules::MAX_HYDRA_STANDBYS {
                    return Err(HydraRefusal::TooManyStandbys);
                }
                if user.account.as_deref() != Some(account.as_str()) {
                    return Err(HydraRefusal::AccountMismatch);
                }
                if h.ip != ip {
                    return Err(HydraRefusal::IpMismatch);
                }
                Payload::HydraAttach {
                    session,
                    attach: AttachId {
                        origin: self.me,
                        n: self.own.next_seq,
                    },
                    account,
                    ip,
                    uplinks: self.hydra_uplinks(),
                }
            }
            InjectOp::HydraAck { session, attach } => {
                need_owner()?;
                if !need_hydra()?.standbys.contains_key(&attach) {
                    return Err(HydraRefusal::UnknownAttachment);
                }
                Payload::HydraAck {
                    session,
                    attach,
                    server: attach.origin.server,
                }
            }
            InjectOp::HydraDetach {
                session,
                attach,
                reason,
            } => {
                if !need_hydra()?.standbys.contains_key(&attach) {
                    return Err(HydraRefusal::UnknownAttachment);
                }
                if !owner && attach.origin != self.me {
                    return Err(HydraRefusal::NotOwner);
                }
                Payload::HydraDetach {
                    session,
                    attach,
                    reason,
                }
            }
            InjectOp::HydraPromote {
                session,
                to,
                keep_old,
            } => {
                need_owner()?;
                if !need_hydra()?.standbys.contains_key(&to) {
                    return Err(HydraRefusal::UnknownAttachment);
                }
                if !apply_hydra::eligible(user, &to) {
                    return Err(HydraRefusal::NotEligible);
                }
                Payload::HydraPromote {
                    session,
                    to,
                    keep_old,
                }
            }
            InjectOp::HydraRekey {
                session,
                token_hash,
            } => {
                need_owner()?;
                need_hydra()?;
                Payload::HydraRekey {
                    session,
                    token_hash,
                }
            }
            _ => unreachable!("is_hydra_op checked"),
        };
        Ok((payload, session))
    }

    /// The uplinks this server declares in `HydraEnable` and `HydraAttach` (hydra.md "Owner-uplink domain"): itself on
    /// a hub; on a leaf, its link neighbours in the effective network config (the signed `NetConfig` once one applied)
    /// that are hubs. Computed here, from this node's config, and carried in the event: apply stores it as given, so
    /// every branch holds the same value whatever config it has.
    pub fn hydra_uplinks(&self) -> BTreeSet<ServerId> {
        let hubs = self.network.hub_ids();
        if hubs.contains(&self.me.server) {
            return BTreeSet::from([self.me.server]);
        }
        self.network
            .neighbours(self.me.server)
            .intersection(&hubs)
            .copied()
            .collect()
    }

    /// The hubs of this node's current side (hydra.md "Owner-uplink domain"): the members with the hub role in the effective
    /// network config (the signed `NetConfig` once one applied; roles, not vote weights) that are on the state's
    /// side (every member while the state never partitioned).
    pub fn hydra_side_hubs(&self) -> BTreeSet<ServerId> {
        let side = self.log.state().side.as_ref();
        self.network
            .members
            .iter()
            .filter(|m| m.role == Role::Hub && side.is_none_or(|side| side.contains(&m.id)))
            .map(|m| m.id)
            .collect()
    }

    /// The end of the Hydra node lease (`lease.rs`), monotonic ns, for a session whose hub domain holds every hub of
    /// this node's current side ([`Node::hydra_domain_lease_until`] over [`Node::hydra_side_hubs`]); `None` while no
    /// hub of the side confirms it, `u64::MAX` on a hub of its current side. The client layer and the safety oracle
    /// ask per session: [`Node::hydra_session_lease_until`].
    pub fn hydra_lease_until(&self, now: Time) -> Option<u64> {
        self.hydra_domain_lease_until(&self.hydra_side_hubs(), now)
    }

    /// The Hydra session `session`'s hub domain (hydra.md "Owner-uplink domain"), as the state holds it; empty for
    /// an unknown or ordinary session.
    pub fn hydra_domain(&self, session: SessionId) -> BTreeSet<ServerId> {
        self.log
            .state()
            .users
            .get(&session)
            .and_then(|u| u.hydra.as_ref())
            .map(|h| h.domain.clone())
            .unwrap_or_default()
    }

    /// The end of the lease for the commands of Hydra session `session` (hydra.md "Owner-uplink domain"): over the
    /// session's hub domain ([`Node::hydra_domain_lease_until`]). For a session this node does not hold as a Hydra
    /// session, the lease over the hubs of the current side ([`Node::hydra_lease_until`]).
    pub fn hydra_session_lease_until(&self, session: SessionId, now: Time) -> Option<u64> {
        let hydra = self
            .log
            .state()
            .users
            .get(&session)
            .is_some_and(|u| u.hydra.is_some());
        if hydra {
            self.hydra_domain_lease_until(&self.hydra_domain(session), now)
        } else {
            self.hydra_lease_until(now)
        }
    }

    /// [`Node::hydra_session_lease_until`] holds at `now`.
    pub fn hydra_session_lease_valid(&self, session: SessionId, now: Time) -> bool {
        self.hydra_session_lease_until(session, now)
            .is_some_and(|until| now.mono_ns < until)
    }

    /// The lease end (monotonic ns) of a primary whose session has the hub domain `domain`; `None` while no hub of it
    /// confirms. Only the hubs of `domain` that are hubs of this node's current side count ([`Node::hydra_side_hubs`]:
    /// a domain hub outside the side, or no longer a hub of the config, confirms nothing). `u64::MAX` when this
    /// server is one of them: a `Partition` promotes the session only on a side holding the whole domain, so no side
    /// that promotes can leave this server out.
    ///
    /// On a leaf (or a hub outside the domain), each counted hub confirms through its latest
    /// echo (its beacon's `view`, or its immediate `Frame::Echo`) heard from its current origin while it reported this
    /// node's own branch ([`lease::Echoes`],: a hub on another branch may promote one of our standbys however
    /// well it hears us): the own beacon number it echoes, counted from
    /// [`lease::OwnBeacons::base`]. An echo naming a beacon sent after that hub's beacon arrived here is impossible
    /// (it predates this incarnation's numbering, e.g. echoed from before a restart) and ignored. The latest
    /// confirmation of any counted hub counts. A session cut off from every hub of its domain therefore never gets a
    /// confirmation from a hub outside it, however many other hubs its side holds.
    pub fn hydra_domain_lease_until(&self, domain: &BTreeSet<ServerId>, _now: Time) -> Option<u64> {
        let hubs: BTreeSet<ServerId> = self
            .hydra_side_hubs()
            .intersection(domain)
            .copied()
            .collect();
        if hubs.contains(&self.me.server) {
            return Some(u64::MAX);
        }
        let mut bases = Vec::new();
        for server in hubs {
            let Some(heard) = self.liveness.heard(server) else {
                continue;
            };
            let Some(e) = self
                .lease_echoes
                .get(server)
                .filter(|e| e.origin == heard.origin)
            else {
                continue;
            };
            let Some(echo) = e.echo else {
                continue;
            };
            let sent = self.own_beacons.sent_at(echo);
            if sent.is_none_or(|sent| sent > e.at_mono_ns) {
                continue;
            }
            if let Some(base) = self
                .own_beacons
                .base(echo, self.cfg.reachability_timeout_ms)
            {
                bases.push(base);
            }
        }
        lease::lease_until(bases, self.cfg.hydra_lease_ms)
    }

    /// Commands of Hydra session `session`'s primary need the node lease (hydra.md "Owner-uplink domain", and
    /// "Owner-uplink domain"): some server ever acknowledged a standby of it (`acked_servers` is not empty), so a side
    /// holding that server could promote one, and its domain is not empty (a `Partition` promotes only on a side
    /// holding the whole, non-empty domain). With the lease invalid the client layer holds such commands; a session no
    /// server ever acknowledged a standby of (and an unknown or ordinary session) can be promoted nowhere and needs
    /// none.
    ///
    /// What this server hears does not matter: the visible set (or reachability) says that *we* hear a server, not that
    /// it hears us. Under a one-way drop (our beacons lost, theirs arriving) the other side partitions us off and
    /// promotes while every acked server stays visible here, so an exemption for "every acked server visible"
    /// let two servers accept commands of one session at once. Only the echo-based lease covers that.
    pub fn hydra_lease_needed(&self, session: SessionId) -> bool {
        self.log
            .state()
            .users
            .get(&session)
            .and_then(|u| u.hydra.as_ref())
            .is_some_and(|h| !h.acked_servers.is_empty() && !h.domain.is_empty())
    }

    /// After a state change: notes the Hydra sessions this server took over, for [`Node::hydra_fence_until`]
    /// (hydra.md "Owner-uplink domain"). From an owner outside its branch side (a `Partition` promotion): a takeover
    /// over the hubs of the **previous** version's domain, with the old owner's lease held out. Otherwise (a handoff,
    /// whose old owner applied its own `HydraPromote` first; a `ServerRestarted` or merge-time promotion, whose old
    /// incarnation is dead) only when the new version's domain differs from the previous one: the same structure
    /// without the hold (the domain fence), so a branch still holding the previous version cannot confirm anyone
    /// through a hub our fence never waited for. Whole network: every hub already reports our branch (0 ms).
    pub(super) fn track_hydra_owners(&mut self) {
        let me = self.me;
        let side = self.log.branch_side().cloned();
        let mut owners = BTreeMap::new();
        let mut taken = Vec::new();
        for (&session, u) in &self.log.state().users {
            let Some(h) = &u.hydra else {
                continue;
            };
            owners.insert(session, (u.owner, u.generation, h.domain.clone()));
            if u.owner != me {
                continue;
            }
            let Some((before, generation, prev)) = self.hydra_owners.get(&session) else {
                continue;
            };
            if *before == me
                || *generation >= u.generation
                || self
                    .hydra_takeovers
                    .get(&session)
                    .is_some_and(|t| t.generation == u.generation)
            {
                continue;
            }
            let partition = side
                .as_ref()
                .is_some_and(|side| !side.contains(&before.server));
            // A signed config removed the old owner's server (hydra.md "A dead owner voted out"): it may still run
            // with a lease from a hub that has not applied the config yet.
            let removed = self
                .log
                .state()
                .network
                .as_ref()
                .is_some_and(|net| net.member(before.server).is_none());
            let kind = if partition {
                Some(TakeoverKind::Partition)
            } else if removed {
                Some(TakeoverKind::Removal)
            } else if *prev != h.domain {
                Some(TakeoverKind::Domain)
            } else {
                None
            };
            if let Some(kind) = kind {
                taken.push((session, *before, u.generation, prev.clone(), kind));
            }
        }
        for (session, old, generation, prev, kind) in taken {
            if let Some(takeover) = self.new_takeover(old, generation, &prev, kind) {
                self.hydra_takeovers.insert(session, takeover);
            }
        }
        self.hydra_takeovers.retain(|session, t| {
            owners
                .get(session)
                .is_some_and(|(owner, g, _)| *owner == me && *g == t.generation)
        });
        // A handoff of ours is over once our state shows the session moved on, or our `HydraPromote` was applied
        // (possibly as a no-op).
        if !self.hydra_handoffs.is_empty() {
            let applied = self.log.applied_seq_vector().get(&me).copied().unwrap_or(0);
            self.hydra_handoffs.retain(|session, (seq, generation)| {
                *seq > applied
                    && owners
                        .get(session)
                        .is_some_and(|(owner, g, _)| *owner == me && *g == *generation)
            });
        }
        // Generations only grow, but a rewind (an event placed before ones already applied, a `Merge` whose cut
        // leaves out events applied here, re-applied after it) can show an older one for a moment.
        self.hydra_high
            .retain(|session, _| owners.contains_key(session));
        for (&session, (_, generation, _)) in &owners {
            let high = self.hydra_high.entry(session).or_insert(*generation);
            *high = (*high).max(*generation);
        }
        self.hydra_owners = owners;
    }

    /// The takeover fence (hydra.md open item 1): until when (monotonic ns, as known at `now`; past once
    /// over) this server must hold the commands of Hydra session `session`, which it took over through a branch
    /// change, because the previous owner may still hold a valid lease; `None` when there is no fence (`u64::MAX`:
    /// wait, unknown how long). Also `u64::MAX` while a handoff this server created is not in its own state yet, and
    /// while a rewind shows the session at a lower generation than this node already applied (a `Merge` whose cut
    /// leaves out events applied here re-applies them after it: in between, the old owner looks like the owner), and
    /// while the log is stalled on a held branch fence (a `Merge` waiting for its side states: the branch, and so the
    /// lease's confirmations, are the new one's, the owner still the old one's).
    ///
    /// The `Partition` that promoted us was emitted by its side's leader from that leader's view, which may be stale:
    /// a hub of the side may still hear the old owner, echo its beacons and keep its lease alive until it applies the
    /// `Partition` itself. The old (leaf) owner's lease needs one hub of the session's hub domain, on whatever branch
    /// it is, and the promoting side held the whole domain, so the fence waits for **every** hub of the domain
    /// ([`lease::Takeover`], fixed at the takeover): each hub reporting our branch no longer confirms the old
    /// owner, and every confirmation it made before rests on a beacon it had heard by the time its last echo of the
    /// old owner from an earlier branch first reached us (`lease::ViewSeen`). The fence ends at the latest of those
    /// times plus the lease, the old owner's announced back-off and the margin. In a symmetric split the hubs stopped
    /// hearing the old owner a reachability timeout and the settle time before the `Partition`, so the fence is over
    /// as soon as they all report the new branch (a heartbeat). Nothing to wait for if the old owner's server
    /// restarted since (that incarnation is dead).
    pub fn hydra_fence_until(&self, session: SessionId, now: Time) -> Option<u64> {
        self.hydra_fence_end(session, now)
            .filter(|&until| now.mono_ns < until)
    }

    /// [`Node::hydra_fence_until`], also when the fence is already over (for observers that need when it ended).
    pub fn hydra_fence_end(&self, session: SessionId, _now: Time) -> Option<u64> {
        // Our own handoff that our state does not show yet (held behind a stalled `Merge`, foreign to our branch):
        // other servers may already have applied it and promoted the target.
        if self.hydra_handoffs.contains_key(&session) {
            return Some(u64::MAX);
        }
        // A branch fence (a `Merge`, a Readmit) is held but not applied yet: the branch id our lease confirmations
        // are checked against is already the new one, while the state still shows the owner from before it.
        if self.log.stall().is_some() || self.log.blob_stall().is_some() {
            return Some(u64::MAX);
        }
        // A rewind shows an older generation than this node has applied: its owner is not the session's owner.
        if let (Some(high), Some(u)) = (
            self.hydra_high.get(&session),
            self.log.state().users.get(&session),
        ) && u.generation < *high
        {
            return Some(u64::MAX);
        }
        let takeover = self.hydra_takeovers.get(&session)?;
        let old = takeover.old;
        if !takeover.hold {
            return Some(
                takeover
                    .until(0)
                    .map_or(u64::MAX, |end| end.max(takeover.at_ns)),
            );
        }
        if self
            .liveness
            .current_origin(old.server)
            .is_some_and(|o| o.incarnation > old.incarnation)
        {
            return None;
        }
        Some(
            takeover
                .until(self.takeover_hold_ns(old))
                .unwrap_or(u64::MAX),
        )
    }

    /// How long after a hub's bound ([`lease::Takeover`]) the old owner `old`'s lease may still run: the lease, the
    /// margin and the back-off `old` announced (its confirmation counts from `base`, up to `(k - 1)` reachability
    /// timeouts after the beacon echoed).
    fn takeover_hold_ns(&self, old: ircu3_core::ids::OriginId) -> u64 {
        let timeout_ns = self.cfg.reachability_timeout_ms.saturating_mul(1_000_000);
        let idle_stretch = crate::mesh::stretch(
            self.cfg.beacon_idle_interval_ms,
            self.cfg.heartbeat_interval_ms,
        );
        let stretch = self
            .liveness
            .heard(old.server)
            .filter(|h| h.origin == old)
            .map_or(idle_stretch, |h| h.stretch.max(1));
        (self.cfg.hydra_lease_ms + lease::HYDRA_LEASE_MARGIN_MS)
            .saturating_mul(1_000_000)
            .saturating_add(timeout_ns.saturating_mul(stretch - 1))
    }

    /// A takeover from `old` at `generation`, just applied, over the hubs of the previous version's domain `prev`
    /// (hydra.md "Owner-uplink domain": the old owner's lease needs one of them, and a `Partition` promotion held all
    /// of them), those that are hubs of the effective config; a `Partition` takeover of a session without a domain
    /// counts the hubs of the current side, a domain fence without any hub to wait for is none. Hubs already reporting
    /// our branch count as left, this server (if one of them) at once, bounded by when it last heard `old`. `hold`:
    /// the old owner's lease is waited out after the last bound.
    fn new_takeover(
        &self,
        old: ircu3_core::ids::OriginId,
        generation: Generation,
        prev: &BTreeSet<ServerId>,
        kind: TakeoverKind,
    ) -> Option<lease::Takeover> {
        let hold = kind != TakeoverKind::Domain;
        let removed = kind == TakeoverKind::Removal;
        let branch = Some(self.log.branch_id());
        let config_hubs = self.network.hub_ids();
        let mut hubs: BTreeSet<ServerId> = prev.intersection(&config_hubs).copied().collect();
        if hubs.is_empty() {
            if !hold {
                return None;
            }
            hubs = self.hydra_side_hubs();
        }
        let hubs = hubs
            .into_iter()
            .map(|v| {
                let since = if !hold {
                    // The domain fence counts only fresh evidence (`note_takeover_hub`); this server applied the
                    // promotion itself.
                    (v == self.me.server).then_some(self.now.mono_ns)
                } else if v == self.me.server {
                    Some(
                        self.liveness
                            .heard(old.server)
                            .filter(|h| h.origin == old)
                            .map_or(0, |h| h.at_mono_ns),
                    )
                } else if removed {
                    // Its latest beacon already left the removed owner out (on our branch, as `note_takeover_hub`).
                    self.view_seen
                        .dropped(v, old.server)
                        .filter(|_| self.split.reported_branch(v) == branch)
                } else if self.split.reported_branch(v) == branch {
                    Some(self.view_seen.before(v, old.server).unwrap_or(0))
                } else {
                    None
                };
                (v, since)
            })
            .collect();
        Some(lease::Takeover {
            old,
            generation,
            hubs,
            hold,
            at_ns: self.now.mono_ns,
            removed,
        })
    }

    /// A beacon of hub `v` reporting our branch arrived: every pending takeover counts `v` as having left the old
    /// owner's branch ([`lease::Takeover::left`]). A domain fence (`hold == false`) counts `v` only once its beacon
    /// echoes one of our own beacons sent at or after the takeover: `v` heard us on our branch after we applied the
    /// new version. A report of the branch alone is not enough: a handoff applied while our state still shows the
    /// whole network (the `Partition` that splits it pending) shares its branch with hubs already cut off, whose
    /// sibling `Partition` may promote the previous version (hydra.md "Owner-uplink domain", the domain fence).
    ///
    /// A removal fence counts `v` once its beacon `view` no longer echoes the removed old owner's server, with the
    /// bound by which every echo of it that `v` made had arrived here (`ViewSeen::dropped`; 0 if none ever did).
    pub(super) fn note_takeover_hub(&mut self, v: ServerId, view: &BTreeMap<ServerId, u64>) {
        let echoed_at = self
            .lease_echoes
            .get(v)
            .and_then(|e| e.echo)
            .and_then(|n| self.own_beacons.sent_at(n));
        let now = self.now.mono_ns;
        for t in self.hydra_takeovers.values_mut() {
            if !t.hubs.get(&v).is_some_and(Option::is_none) {
                continue;
            }
            if t.removed {
                if !view.contains_key(&t.old.server) {
                    let since = self.view_seen.dropped(v, t.old.server).unwrap_or(0);
                    t.left(v, since);
                }
            } else if t.hold {
                let since = self.view_seen.before(v, t.old.server).unwrap_or(0);
                t.left(v, since);
            } else if echoed_at.is_some_and(|sent| sent >= t.at_ns) {
                t.left(v, now);
            }
        }
    }

    /// The Hydra node lease over the hubs of the current side holds at `now` ([`Node::hydra_lease_until`]). The client
    /// layer checks the session's own lease on every primary command ([`Node::hydra_session_lease_valid`]; no timer on
    /// the safety path).
    pub fn hydra_lease_valid(&self, now: Time) -> bool {
        self.hydra_lease_until(now)
            .is_some_and(|until| now.mono_ns < until)
    }
}
