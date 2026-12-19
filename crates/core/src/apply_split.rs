//! Split and restart apply rules: `Partition` and `Merge` (split-semantics.md), and `ServerRestarted`. Called from
//! `apply::apply_with` once the generation fence and membership have passed.

use std::collections::BTreeSet;

use crate::apply::{BlobSource, MissingBlob, remove_user};
use crate::apply_hydra;
use crate::apply_resume;
use crate::event::{Event, SideRef};
use crate::hlc::Stamp;
use crate::ids::{Incarnation, ServerId, SessionId};
use crate::merge;
use crate::state::{ChannelBase, ForkBase, State};

/// `Partition` (split-semantics.md §4, Addendum A1/A4, "Soft split"): ignored unless `side` holds the emitter and
/// is strictly smaller than the current side. Pushes the channels as they are now as a fork base, marks every network
/// member outside `side` absent since this event (keeping an earlier mark), sets `state.side` and decides every
/// user's fate ([`apply_hydra::partition_fate`], hydra.md "Owner-uplink domain"). A user whose owner is outside `side` is kept
/// as a **soft** user: its server goes into `state.soft_split` with this event's stamp, and the fork base records its
/// memberships (`ChannelBase::soft_members`) so a later merge can tell what this side did to it. Its removal is left
/// to a [`netsplit`] naming its server. When every hub of the current side stays on the new side (a leaf failure), a
/// Hydra session whose owner is cut off is promoted to a standby on the side and a resumable one is held as an orphan,
/// as before. A user already held as an orphan whose owner is cut off is removed at once: no server holds it.
pub(crate) fn partition(state: &mut State, event: &Event, side: &BTreeSet<ServerId>) {
    if !side.contains(&event.origin.server) {
        return;
    }
    let shrinks = match &state.side {
        None => true,
        Some(current) => side.is_subset(current) && side != current,
    };
    if !shrinks {
        return;
    }
    let before_side = apply_hydra::current_side(state);
    state.fork_base.push(ForkBase {
        before: state.side.clone(),
        channels: state
            .channels
            .iter()
            .map(|(key, chan)| (key.clone(), ChannelBase::of(chan)))
            .collect(),
    });
    if let Some(net) = &state.network {
        for m in &net.members {
            if !side.contains(&m.id) {
                state.absent_since.entry(m.id).or_insert(event.stamp);
            }
        }
    }
    // Leaf failure (hydra.md "Owner-uplink domain"): measured against the hubs of the current side, before it changes.
    let lf = apply_hydra::leaf_failure(state, side);
    state.side = Some(side.clone());
    let mut gone = Vec::new();
    let mut soft = Vec::new();
    let mut promotions = Vec::new();
    let mut orphans = Vec::new();
    let configured = state.network.is_some();
    for (sid, u) in &state.users {
        match apply_hydra::partition_fate(*sid, u, side, lf, configured) {
            apply_hydra::PartitionFate::Keep => {}
            apply_hydra::PartitionFate::Remove if apply_resume::orphaned(u) => gone.push(*sid),
            apply_hydra::PartitionFate::Remove => soft.push((*sid, u.owner.server)),
            apply_hydra::PartitionFate::Promote(to) => promotions.push((*sid, to)),
            apply_hydra::PartitionFate::Orphan => orphans.push(*sid),
        }
    }
    for sid in gone {
        remove_user(state, sid);
    }
    for sid in orphans {
        if let Some(u) = state.users.get_mut(&sid) {
            apply_resume::orphan(u, event.stamp);
        }
    }
    let cut_off = before_side
        .iter()
        .copied()
        .chain(soft.iter().map(|(_, server)| *server))
        .filter(|s| !side.contains(s));
    for server in cut_off {
        state.soft_split.entry(server).or_insert(event.stamp);
    }
    if let Some(base) = state.fork_base.last_mut() {
        for (sid, _) in &soft {
            let Some(u) = state.users.get(sid) else {
                continue;
            };
            for key in &u.channels {
                if let (Some(b), Some(m)) = (
                    base.channels.get_mut(key),
                    state.channels.get(key).and_then(|c| c.members.get(sid)),
                ) {
                    b.soft_members.insert(*sid, *m);
                }
            }
        }
    }
    apply_hydra::partition_finish(state, event, side, &promotions);
}

/// `Netsplit` (split-semantics.md, "Soft split"): from a server of the current side, ends the soft split of each of
/// `servers` that is in `state.soft_split`: its soft users are removed (channels left empty go, as after IRCu's
/// `*.net *.split` QUITs), the fork bases forget their memberships, and if it holds the P10 side's link, the P10 side
/// goes (`apply_p10::partition`). A server not in `soft_split` is ignored, so the event is idempotent and changes
/// nothing once a `Merge` took the server's side back in.
pub(crate) fn netsplit(state: &mut State, event: &Event, servers: &BTreeSet<ServerId>) {
    if !apply_hydra::current_side(state).contains(&event.origin.server) {
        return;
    }
    let ended: BTreeSet<ServerId> = servers
        .iter()
        .copied()
        .filter(|s| state.soft_split.contains_key(s))
        .collect();
    if ended.is_empty() {
        return;
    }
    let gone: BTreeSet<SessionId> = state
        .users
        .iter()
        .filter(|(_, u)| ended.contains(&u.owner.server) && !apply_resume::orphaned(u))
        .map(|(sid, _)| *sid)
        .collect();
    for sid in &gone {
        remove_user(state, *sid);
    }
    for base in &mut state.fork_base {
        for chan in base.channels.values_mut() {
            chan.soft_members.retain(|sid, _| !gone.contains(sid));
        }
    }
    for server in &ended {
        state.soft_split.remove(server);
    }
    // The P10 side goes with the server holding its link.
    if state.p10.owner.is_some_and(|o| ended.contains(&o.server)) {
        crate::apply_p10::partition(state, &apply_hydra::current_side(state));
    }
}

/// `Merge`: the state becomes `merge::merge_sides_at` of the referenced side states at the
/// Merge's stamp (which enforces G-lines then), with the servers of its `SideRef`s taken in
/// ([`take_in`]). Every blob must be present under its hash, else nothing changes.
///
/// A side state is whatever bytes hash to its `SideRef`, served by any peer, and any member can emit a Merge (a
/// checkpoint takes its one side state whole). So the Merge is inert (`Ok`, nothing changes) unless every side state
/// carries this state's genesis `admin_root` and a config chain rooted there that ends at its config
/// (`State::chain_rooted_at`): a member cannot hand the network a config the admin did not sign through a Merge
/// (split-semantics.md, "Trust in the config chain"). Every honest side state passes (apply only builds such chains),
/// and the check depends on the blobs and the genesis root alone, so every node decides alike.
pub(crate) fn merge(
    state: &mut State,
    stamp: Stamp,
    sides: &[SideRef],
    blobs: &dyn BlobSource,
) -> Result<(), MissingBlob> {
    let mut found = Vec::with_capacity(sides.len());
    for r in sides {
        match blobs.side_state(&r.hash) {
            Some(blob) if blob.hash() == r.hash => found.push(blob.clone()),
            _ => return Err(MissingBlob { hash: r.hash }),
        }
    }
    if found
        .iter()
        .any(|b| !b.state.chain_rooted_at(state.admin_root))
    {
        return Ok(());
    }
    if !found.is_empty() {
        let outcome = merge::merge_sides_at(&found, Some(stamp));
        let mut kills = std::mem::take(&mut state.nick_kills);
        for (session, reason) in outcome.kills {
            kills.record(session, reason, false);
        }
        *state = outcome.state;
        state.nick_kills = kills;
        take_in(state, sides);
    }
    Ok(())
}

/// After a `Merge`, a partitioned state's `side` is the servers of its `SideRef`s, which is the branch side the Log
/// follows from then on (`log/branch.rs`), and none of them is absent any more. Only a growth checkpoint changes
/// anything here: its single `SideRef` names the branch side plus the servers that joined it by snapshot, while its
/// side state is the leader's state, whose `side` left them out. Before, the state kept that smaller side: a later
/// `Partition` cutting off a server was effective in the Log (a strict subset of the grown branch side) but ignored
/// by apply (not a subset of `state.side`, which lacked the joined server), so the cut-off server's users and Hydra
/// sessions stayed and no standby was promoted. A
/// state that never partitioned keeps `side: None`: apply accepts every `Partition` then, which covers whatever the
/// Log lets through.
fn take_in(state: &mut State, sides: &[SideRef]) {
    if state.side.is_none() {
        return;
    }
    let servers: BTreeSet<ServerId> = sides.iter().flat_map(|r| r.side.iter().copied()).collect();
    state.absent_since.retain(|s, _| !servers.contains(s));
    // A server taken in is no longer split off, so its users are no longer soft, as after any other `Merge`
    // (`merge::merge_sides_at`). Kept, the old soft mark would make the users of a server that restarted and joined
    // by snapshot soft, and the old incarnation's `Netsplit` would remove them while the server is up.
    state.soft_split.retain(|s, _| !servers.contains(s));
    state.side = Some(servers);
}

/// Removes the users of `server`'s incarnations up to `old` and refuses their late connects. A Hydra
/// session of such a user is first promoted to an eligible standby on another server, and standbys
/// of the dead incarnations go (`apply_hydra::server_restarted`).
pub(crate) fn server_restarted(
    state: &mut State,
    event: &Event,
    server: ServerId,
    old: Incarnation,
) {
    apply_hydra::server_restarted(state, event, server, old);
    let gone: Vec<SessionId> = state
        .users
        .iter()
        .filter(|(_, u)| u.owner.server == server && u.owner.incarnation <= old)
        .map(|(sid, _)| *sid)
        .collect();
    for sid in gone {
        // A resumable session (resume.md) is held as an orphan instead, resumable on any server.
        match state.users.get_mut(&sid) {
            Some(u) if apply_resume::resumable(u) => apply_resume::orphan(u, event.stamp),
            _ => remove_user(state, sid),
        }
    }
    // The border's link went with the restarted incarnation.
    crate::apply_p10::server_restarted(state, server, old);
    let next = Incarnation(old.0.saturating_add(1));
    let entry = state.restarted.entry(server).or_insert(next);
    *entry = (*entry).max(next);
}
