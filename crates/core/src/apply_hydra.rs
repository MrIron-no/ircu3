//! Hydra apply rules (hydra.md "Owner-uplink domain"): one logical session (`User`) with a primary
//! attachment on its owner's server and passive standbys on other servers, ownership moved only through the total
//! order. Called from `apply` after the generation fence has passed.
//!
//! Every Hydra payload must carry its session with the session's current generation in `Event::session` (the node
//! stamps it), so an event made before a promotion never applies after it. Owner-only payloads must come from the
//! owner's exact origin (`User::owner`, server and incarnation), so `HydraSession::primary.origin == owner` holds.

use std::collections::BTreeSet;

use crate::encoding;
use crate::event::{Event, Payload};
use crate::hlc::Stamp;
use crate::ids::{AttachId, Generation, Incarnation, ServerId, SessionId};
use crate::netconfig::NetRole;
use crate::rules;
use crate::state::{HydraSession, Standby, State, User};

/// `attach` is a standby of `user`'s Hydra session acknowledged by the owner in the current generation: the only
/// standbys a promotion may pick and the only ones that keep the user on a side ([`crate::apply::attached`]).
pub fn eligible(user: &User, attach: &AttachId) -> bool {
    user.hydra
        .as_ref()
        .and_then(|h| h.standbys.get(attach))
        .is_some_and(|s| s.acked)
}

/// `attach` may become the primary of `user`'s session now: it is [`eligible`] and the session is not held. A held
/// session (`BRB`, or a primary lost with nothing to take over) waits for a `RESUME` or its expiry; its standbys stay
/// attached and keep mirroring, but none takes over, so a client that left with `BRB` finds its session where it
/// left it.
pub fn promotable(user: &User, attach: &AttachId) -> bool {
    eligible(user, attach) && crate::apply_resume::held(user).is_none()
}

/// The rendezvous weight of `server` for promoting `session` out of `generation`:
/// `blake3(canonical encoding of (session, generation, server))`. The highest weight wins, which spreads a mass
/// failover over the candidate servers and is the same on every node.
pub fn rendezvous(session: SessionId, generation: Generation, server: ServerId) -> [u8; 32] {
    encoding::canonical_hash(&(session, generation, server))
}

/// Applies a Hydra payload; anything else is ignored.
pub(crate) fn apply(state: &mut State, event: &Event) {
    match &event.payload {
        Payload::HydraEnable {
            session,
            token_hash,
            ip,
            uplinks,
        } => enable(state, event, *session, token_hash, ip, uplinks),
        Payload::HydraAttach {
            session,
            attach,
            account,
            ip,
            uplinks,
        } => attach_standby(state, event, *session, *attach, account, ip, uplinks),
        Payload::HydraAck {
            session,
            attach,
            server,
        } => ack(state, event, *session, *attach, *server),
        Payload::HydraDetach {
            session, attach, ..
        } => detach(state, event, *session, *attach),
        Payload::HydraPromote {
            session,
            to,
            keep_old,
        } => {
            let Some(user) = current(state, event, *session) else {
                return;
            };
            if event.origin == user.owner && promotable(user, to) {
                let side = current_side(state);
                promote(state, *session, *to, *keep_old, event, &side);
            }
        }
        Payload::HydraRekey {
            session,
            token_hash,
        } => {
            if let Some(user) = current(state, event, *session)
                && event.origin == user.owner
                && let Some(h) = hydra_mut(state, *session)
            {
                h.token_hash = *token_hash;
            }
        }
        _ => {}
    }
}

/// The user `session` names, if the event carries exactly that session at its current generation.
fn current<'a>(state: &'a State, event: &Event, session: SessionId) -> Option<&'a User> {
    let user = state.users.get(&session)?;
    (event.session == Some((session, user.generation))).then_some(user)
}

fn hydra_mut(state: &mut State, session: SessionId) -> Option<&mut HydraSession> {
    state.users.get_mut(&session)?.hydra.as_mut()
}

/// `HydraEnable`: by the owner, for a user with an account, once a network config applied, at most
/// [`rules::MAX_HYDRA_SESSIONS_PER_ACCOUNT`] sessions per account. The primary attachment is `(event.origin,
/// event.seq)`; the session's domain is the `uplinks` the owner's server declared, stored as given (hydra.md
/// "Owner-uplink domain": the carried data is the same on every branch, whatever config each branch holds). Also the
/// Hydra part of `HydraIntroduce`, for the user that event has just introduced.
pub(crate) fn enable(
    state: &mut State,
    event: &Event,
    session: SessionId,
    token_hash: &[u8; 32],
    ip: &str,
    uplinks: &BTreeSet<ServerId>,
) {
    let Some(user) = current(state, event, session) else {
        return;
    };
    let Some(account) = &user.account else {
        return;
    };
    if event.origin != user.owner || user.hydra.is_some() || state.network.is_none() {
        return;
    }
    let sessions = state
        .users
        .values()
        .filter(|u| u.hydra.is_some() && u.account.as_ref() == Some(account))
        .count();
    if sessions >= rules::MAX_HYDRA_SESSIONS_PER_ACCOUNT {
        return;
    }
    if let Some(user) = state.users.get_mut(&session) {
        user.hydra = Some(HydraSession {
            primary: AttachId {
                origin: event.origin,
                n: event.seq,
            },
            standbys: Default::default(),
            token_hash: *token_hash,
            ip: ip.to_owned(),
            acked_servers: Default::default(),
            domain: uplinks.clone(),
        });
        state
            .numnicks
            .sync(session, crate::numnick::NumnickHome::Hydra);
    }
}

/// `HydraAttach`: from the standby's own origin (`attach.origin == event.origin`), not of an incarnation that has
/// since restarted, not on the owner's server, at most one attachment per server and
/// [`rules::MAX_HYDRA_STANDBYS`] standbys, same account and IP as the session. A known `attach` is a duplicate. The
/// standby keeps the `uplinks` its server declared (hydra.md "Owner-uplink domain").
fn attach_standby(
    state: &mut State,
    event: &Event,
    session: SessionId,
    attach: AttachId,
    account: &str,
    ip: &str,
    uplinks: &BTreeSet<ServerId>,
) {
    if attach.origin != event.origin
        || state
            .restarted
            .get(&attach.origin.server)
            .is_some_and(|r| attach.origin.incarnation < *r)
    {
        return;
    }
    let Some(user) = current(state, event, session) else {
        return;
    };
    let Some(h) = &user.hydra else {
        return;
    };
    let server = attach.origin.server;
    let ok = user.account.as_deref() == Some(account)
        && h.ip == ip
        && server != user.owner.server
        && h.standbys.len() < rules::MAX_HYDRA_STANDBYS
        && !h.standbys.keys().any(|a| a.origin.server == server);
    if !ok {
        return;
    }
    if let Some(h) = hydra_mut(state, session) {
        h.standbys.insert(
            attach,
            Standby {
                acked: false,
                since: event.stamp,
                uplinks: uplinks.clone(),
            },
        );
    }
}

/// `HydraAck`: by the owner, for a standby of the session on `server` (self-contained: `server` is the standby's).
/// Marks it acked and adds `server` to `acked_servers`.
fn ack(state: &mut State, event: &Event, session: SessionId, attach: AttachId, server: ServerId) {
    let Some(user) = current(state, event, session) else {
        return;
    };
    if event.origin != user.owner || attach.origin.server != server {
        return;
    }
    if let Some(h) = hydra_mut(state, session)
        && let Some(s) = h.standbys.get_mut(&attach)
    {
        s.acked = true;
        h.acked_servers.insert(server);
    }
}

/// `HydraDetach`: by the owner or the standby's own origin; removes the standby (`acked_servers` stays).
fn detach(state: &mut State, event: &Event, session: SessionId, attach: AttachId) {
    let Some(user) = current(state, event, session) else {
        return;
    };
    if event.origin != user.owner && event.origin != attach.origin {
        return;
    }
    if let Some(h) = hydra_mut(state, session) {
        h.standbys.remove(&attach);
    }
}

/// Makes standby `to` the primary of `session`: generation + 1, `owner := to.origin`, every standby unacked (they
/// must be acknowledged again in the new generation), the old primary kept as a standby (`since` = this event)
/// only with `keep_old`, the new version's domain from [`next_domain`] measured against `side` (the current side at
/// the event creating the new version). `acked_servers` is unchanged (monotone). The caller checked `to` is a standby.
pub(crate) fn promote(
    state: &mut State,
    session: SessionId,
    to: AttachId,
    keep_old: bool,
    event: &Event,
    side: &BTreeSet<ServerId>,
) {
    if let Some(user) = state.users.get_mut(&session) {
        promote_user(user, to, keep_old.then_some(event.stamp), side);
        state.user_index.set_owner(session, user.owner);
    }
}

/// The domain of the version a promotion to standby `to` creates (hydra.md "Owner-uplink domain"):
/// `D_{g+1}` = the uplinks `to`'s server declared, if not empty, **only** when the current domain `D_g` lies wholly
/// on `side` (the current side at the event creating `g + 1`); otherwise `D_g` is inherited. A `Partition` promotion
/// always satisfies the condition (it needs `D_g` on its side); a handoff, a leaf's `ServerRestarted` or a merge-time
/// promotion during a split that cut off a hub of `D_g` inherits it, so no branch holding the old version can learn
/// of a domain its own fence never waited for.
pub fn next_domain(
    h: &HydraSession,
    to: &AttachId,
    side: &BTreeSet<ServerId>,
) -> BTreeSet<ServerId> {
    match h.standbys.get(to) {
        Some(s) if !s.uplinks.is_empty() && h.domain.is_subset(side) => s.uplinks.clone(),
        _ => h.domain.clone(),
    }
}

/// [`promote`] on one user record: `keep_old` is the old primary's `since` when it stays as a standby. An operator's
/// grant moves with the session (there are no local operators; its scope still bounds what it may do).
fn promote_user(user: &mut User, to: AttachId, keep_old: Option<Stamp>, side: &BTreeSet<ServerId>) {
    let Some(h) = user.hydra.as_mut() else {
        return;
    };
    let domain = next_domain(h, &to, side);
    if h.standbys.remove(&to).is_none() {
        return;
    }
    h.domain = domain;
    if let Some(since) = keep_old {
        h.standbys.insert(
            h.primary,
            Standby {
                acked: false,
                since,
                uplinks: BTreeSet::new(),
            },
        );
    }
    for s in h.standbys.values_mut() {
        s.acked = false;
    }
    h.primary = to;
    user.owner = to.origin;
    user.generation = Generation(user.generation.0.saturating_add(1));
}

/// `ServerRestarted { server, old }`, before users of the dead incarnations are removed: every standby
/// on `server` of an incarnation `<= old` goes, and, if `server` is a **leaf** of the network config (hydra.md "Final
/// rule"), every Hydra session owned by such an incarnation is promoted to its eligible standby with the highest
/// [`rendezvous`] weight. A hub's restart ends its sessions as in IRCu: they are left to the caller, which removes them
/// (or holds a resumable one as an orphan, resume.md), as are a leaf's sessions without an eligible standby.
pub(crate) fn server_restarted(
    state: &mut State,
    event: &Event,
    server: ServerId,
    old: Incarnation,
) {
    let dead = |origin: crate::ids::OriginId| origin.server == server && origin.incarnation <= old;
    let leaf = is_leaf(state, server);
    let mut promotions = Vec::new();
    for (sid, user) in state.users.iter_mut() {
        let Some(h) = user.hydra.as_mut() else {
            continue;
        };
        h.standbys.retain(|a, _| !dead(a.origin));
        if !leaf || !dead(user.owner) {
            continue;
        }
        if let Some(to) = best_eligible(*sid, user, |_| true) {
            promotions.push((*sid, to));
        }
    }
    let side = current_side(state);
    for (sid, to) in promotions {
        promote(state, sid, to, false, event, &side);
    }
}

/// A signed network config `config` about to replace the state's (hydra.md "A dead owner
/// voted out"): the Hydra sessions it would remove with their owner that are promoted instead, each with its eligible
/// standby of the highest [`rendezvous`] weight on a server that stays a member and is on `side` (the current side
/// before the config applies). Only a session owned by a **leaf** of the current config (a hub's sessions end, as at a
/// hub's restart) and only when its whole, non-empty domain lies on `side` ([`domain_failure`], the owner-uplink
/// domain rule: otherwise it is removed as a split user). The promotion is [`promote`] measured against `side`, so
/// the new domain is derived from the new owner's declared uplinks ([`next_domain`]).
pub(crate) fn removal_promotions(
    state: &State,
    config: &crate::netconfig::NetConfig,
    side: &BTreeSet<ServerId>,
) -> Vec<(SessionId, AttachId)> {
    state
        .users
        .iter()
        .filter(|(_, u)| {
            config.member(u.owner.server).is_none()
                && is_leaf(state, u.owner.server)
                && domain_failure(u, side)
        })
        .filter_map(|(sid, u)| {
            best_eligible(*sid, u, |s| config.member(s).is_some() && side.contains(&s))
                .map(|to| (*sid, to))
        })
        .collect()
}

/// `server` is a leaf (`NetRole::Leaf`) of the state's network config. Without a config, or for a non-member, false.
pub fn is_leaf(state: &State, server: ServerId) -> bool {
    state
        .network
        .as_ref()
        .and_then(|n| n.member(server))
        .is_some_and(|m| m.role == NetRole::Leaf)
}

/// The session's **current side** (hydra.md "Owner-uplink domain"): the servers of this branch (`state.side`), or every member
/// of the network config while the state never partitioned; empty without a config.
pub fn current_side(state: &State) -> BTreeSet<ServerId> {
    match (&state.side, &state.network) {
        (Some(side), _) => side.clone(),
        (None, Some(net)) => net.member_ids(),
        (None, None) => BTreeSet::new(),
    }
}

/// The hubs (`NetRole::Hub` in the signed network config; not vote weights) among `side`.
pub fn hubs_of(state: &State, side: &BTreeSet<ServerId>) -> BTreeSet<ServerId> {
    state.network.as_ref().map_or_else(BTreeSet::new, |net| {
        net.members
            .iter()
            .filter(|m| m.role == NetRole::Hub && side.contains(&m.id))
            .map(|m| m.id)
            .collect()
    })
}

/// A `Partition` from the state's current side to `side` is a **leaf failure** (hydra.md "Owner-uplink domain"): a network
/// config is present, the current side holds at least one hub, and every hub of it is on `side` (the split cut off
/// only leaves). Anything else is a **hub split**. Call before `state.side` is set to `side`. Since the owner-uplink
/// domain this decides only for users without a Hydra session (a resumable user's orphan hold); a Hydra session
/// asks [`domain_failure`].
pub fn leaf_failure(state: &State, side: &BTreeSet<ServerId>) -> bool {
    let hubs = hubs_of(state, &current_side(state));
    state.network.is_some() && !hubs.is_empty() && hubs.is_subset(side)
}

/// Every hub (`NetRole::Hub`) of the state's network config; empty without a config.
pub fn config_hubs(state: &State) -> BTreeSet<ServerId> {
    state.network.as_ref().map_or_else(BTreeSet::new, |net| {
        net.members
            .iter()
            .filter(|m| m.role == NetRole::Hub)
            .map(|m| m.id)
            .collect()
    })
}

/// The state is **whole**: a network config is present and the current side ([`current_side`]) holds every member
/// of it.
pub fn is_whole(state: &State) -> bool {
    state
        .network
        .as_ref()
        .is_some_and(|net| net.member_ids().is_subset(&current_side(state)))
}

/// A `Partition` to `side` is a leaf failure **for `user`'s Hydra session** (hydra.md "Owner-uplink domain"): its
/// domain is not empty and lies wholly on `side`. Only then may the `Partition` promote the session away from an
/// owner outside `side`. Two sides of one split can never both hold a whole domain unless they share its hubs, and
/// the takeover fence waits for every hub of it to report the new branch.
pub fn domain_failure(user: &User, side: &BTreeSet<ServerId>) -> bool {
    user.hydra
        .as_ref()
        .is_some_and(|h| !h.domain.is_empty() && h.domain.is_subset(side))
}

/// The whole-network refresh of every domain (hydra.md "Owner-uplink domain", the parked hub-domain rule), after a
/// network config applied and after a `Merge`: only while the state is [`is_whole`], each domain drops the servers that
/// are no longer hubs of the config; one left empty (every hub of it removed) takes the config's hubs. Never adds a hub
/// otherwise. On a split branch nothing changes, so a hub the config removed meanwhile keeps blocking migration (no
/// side can hold it) until the branch is whole again.
pub(crate) fn refresh_domains(state: &mut State) {
    if !is_whole(state) {
        return;
    }
    let hubs = config_hubs(state);
    for user in state.users.values_mut() {
        if let Some(h) = user.hydra.as_mut() {
            h.domain.retain(|s| hubs.contains(s));
            if h.domain.is_empty() {
                h.domain = hubs.clone();
            }
        }
    }
}

/// The [`promotable`] standby of `user` (session `sid`) on a server `allowed` accepts with the highest
/// [`rendezvous`] weight in the current generation.
fn best_eligible(
    sid: SessionId,
    user: &User,
    allowed: impl Fn(ServerId) -> bool,
) -> Option<AttachId> {
    if crate::apply_resume::held(user).is_some() {
        return None;
    }
    user.hydra
        .as_ref()?
        .standbys
        .iter()
        .filter(|(a, s)| s.acked && allowed(a.origin.server))
        .map(|(a, _)| *a)
        .max_by_key(|a| rendezvous(sid, user.generation, a.origin.server))
}

/// What the `Partition` step does with one user ([`partition_fate`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PartitionFate {
    Keep,
    Remove,
    Promote(AttachId),
    /// Resume (resume.md): a resumable session whose owner a leaf failure cut off is held there as an orphan.
    Orphan,
}

/// The `Partition` step for `user` (hydra.md "Owner-uplink domain" with the owner-uplink domain, superseding the
/// quorum rule of), with `lf` = the `Partition` is a leaf failure relative to the current side's hubs
/// ([`leaf_failure`]) and `configured` = a network config is present (without one nothing migrates). A user whose
/// owner is on the side is kept, Hydra or not. One whose owner is outside: a Hydra session is promoted to its best
/// eligible standby on the side when the side holds its whole domain
/// ([`domain_failure`]), else held as an orphan if resumable under the same condition, else removed; any other user is
/// held as an orphan after a leaf failure (`lf`) if resumable, else removed. A removed user reappears at the heal.
///
/// At most one side of a split promotes a session: a promoting side holds every hub of the session's domain, so no
/// sibling side holds any (and under asymmetric reachability the takeover fence waits for all of them).
pub(crate) fn partition_fate(
    sid: SessionId,
    user: &User,
    side: &BTreeSet<ServerId>,
    lf: bool,
    configured: bool,
) -> PartitionFate {
    if side.contains(&user.owner.server) {
        return PartitionFate::Keep;
    }
    let lf = if user.hydra.is_some() {
        configured && domain_failure(user, side)
    } else {
        lf
    };
    if !lf {
        return PartitionFate::Remove;
    }
    if user.hydra.is_some()
        && let Some(to) = best_eligible(sid, user, |s| side.contains(&s))
    {
        PartitionFate::Promote(to)
    } else if crate::apply_resume::resumable(user) {
        PartitionFate::Orphan
    } else {
        PartitionFate::Remove
    }
}

/// After the removals of the `Partition` step: promotes the sessions [`partition_fate`] chose (generation + 1,
/// the old primary not kept, the domain re-derived from the new owner's declared uplinks: [`next_domain`]), then
/// drops every standby outside `side` and, for a session whose whole domain (before the promotion) is on `side`
/// ([`domain_failure`]), resets `acked_servers` to the servers of the standbys
/// still eligible (a promotion leaves none). Safe there: no other side of this split holds a hub of the domain, so
/// none can promote, and every later branch of this side shares this state. Otherwise `acked_servers` is kept
/// (monotone).
pub(crate) fn partition_finish(
    state: &mut State,
    event: &Event,
    side: &BTreeSet<ServerId>,
    promotions: &[(SessionId, AttachId)],
) {
    // Measured against each session's domain before the promotions re-derive it.
    let configured = state.network.is_some();
    let lf: BTreeSet<SessionId> = state
        .users
        .iter()
        .filter(|(_, u)| configured && domain_failure(u, side))
        .map(|(sid, _)| *sid)
        .collect();
    for (sid, to) in promotions {
        promote(state, *sid, *to, false, event, side);
    }
    for (sid, user) in state.users.iter_mut() {
        let lf = lf.contains(sid);
        let Some(h) = user.hydra.as_mut() else {
            continue;
        };
        h.standbys.retain(|a, _| side.contains(&a.origin.server));
        if lf {
            h.acked_servers = h
                .standbys
                .iter()
                .filter(|(_, s)| s.acked)
                .map(|(a, _)| a.origin.server)
                .collect();
        }
    }
}

/// Merge (the carried item): a Hydra record whose owner's incarnation the merged state knows restarted
/// (another side saw its `ServerRestarted`) is promoted, as that `ServerRestarted` would have done, to its eligible
/// standby with the highest [`rendezvous`] weight among those `live` accepts (a member, of a current incarnation;
/// the caller already dropped the others) — only if the owner is a leaf (`leaf_owner`; a hub's restart ends its
/// sessions). Returns whether it was; without one the caller drops the record.
pub(crate) fn promote_at_merge(
    sid: SessionId,
    user: &mut User,
    leaf_owner: bool,
    side: &BTreeSet<ServerId>,
) -> bool {
    if !leaf_owner {
        return false;
    }
    match best_eligible(sid, user, |_| true) {
        Some(to) => {
            promote_user(user, to, None, side);
            true
        }
        None => false,
    }
}

/// Drops every standby on a server `keep` refuses (a network config that removed its server).
pub(crate) fn retain_standbys(state: &mut State, keep: impl Fn(ServerId) -> bool) {
    for user in state.users.values_mut() {
        if let Some(h) = user.hydra.as_mut() {
            h.standbys.retain(|a, _| keep(a.origin.server));
        }
    }
}
