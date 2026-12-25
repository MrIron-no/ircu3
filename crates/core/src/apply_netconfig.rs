//! Network membership: the signed network config (`NetworkConfig`) and the `Exclude` fence. Called from
//! `apply::apply_with` once the generation fence and membership have passed.

use crate::apply::remove_user;
use crate::apply_hydra;
use crate::apply_user;
use crate::event::Event;
use crate::ids::{OriginId, ServerId, SessionId};
use crate::netconfig::{self, ChainEntry, NetConfig};
use crate::state::{Exclusion, State};

/// A config passing `netconfig::accepts_signed` at the state's rules version (and, as the first one, carrying the genesis
/// `state.admin_root`) replaces `state.network`, and every user of a server that is not a member of
/// it is removed (on first use, users of servers outside the first config). The config, its
/// signature and votes are appended to `state.network_chain` as a `Signed` entry on top of the
/// current head. The claimed `votes` are ignored: the quorum is derived from the state at the
/// event's stamp (`netconfig::quorum_ok`, Addendum A1) and recorded in the entry. The operator
/// grants of classes the new config no longer defines go (`apply_user::sweep_oper_grants`).
pub(crate) fn network_config(
    state: &mut State,
    event: &Event,
    config: &NetConfig,
    signature: &[u8],
    votes: u16,
) {
    // First use: only the genesis root may start the chain (`accepts` checks the signature
    // against the config's own key).
    if state.network.is_none() && state.admin_root != Some(config.admin_key) {
        return;
    }
    if netconfig::accepts_signed(
        state.network.as_ref(),
        config,
        signature,
        state.rules_version,
    )
    .is_err()
        || !netconfig::quorum_ok(state, event.stamp)
    {
        return;
    }
    let quorum = netconfig::quorum(state, event.stamp);
    // A Hydra session of a leaf the config removes is promoted as at the leaf's restart, under the owner-uplink
    // domain rule (hydra.md "A dead owner voted out"); measured against the side and roles before the config changes
    // them.
    let side = apply_hydra::current_side(state);
    for (sid, to) in apply_hydra::removal_promotions(state, config, &side) {
        apply_hydra::promote(state, sid, to, false, event, &side);
    }
    let gone: Vec<SessionId> = state
        .users
        .iter()
        .filter(|(_, u)| config.member(u.owner.server).is_none())
        .map(|(sid, _)| *sid)
        .collect();
    for sid in gone {
        remove_user(state, sid);
    }
    // A removed server has no users left to hold soft or to settle a kill of.
    state.soft_split.retain(|s, _| config.member(*s).is_some());
    state
        .soft_kills
        .retain(|_, k| config.member(k.server).is_some());
    apply_hydra::retain_standbys(state, |server| config.member(server).is_some());
    let parent = netconfig::chain_head_id(&state.network_chain);
    let before = state.network.replace(config.clone());
    // The P10 side goes when the border, or our P10 server, changes; a moved border is fenced.
    crate::apply_p10::network_config(state, event.stamp, before.as_ref());
    // A hub the config dropped leaves the owner-uplink domains only while whole (hydra.md "Owner-uplink domain").
    apply_hydra::refresh_domains(state);
    state.network_chain.push(ChainEntry::Signed {
        parent,
        signed: netconfig::SignedNetConfig {
            config: config.clone(),
            signature: signature.to_vec(),
            votes,
        },
        quorum,
    });
    apply_user::sweep_oper_grants(state);
}

pub(crate) fn exclude(
    state: &mut State,
    event: &Event,
    target: OriginId,
    cutoff_seq: u64,
    votes: u16,
    lowest_hub: ServerId,
) {
    let fresh = Exclusion {
        cutoff_seq,
        readmitted_to: 0,
        votes,
        lowest_hub,
        stamp: event.stamp,
        by: event.origin,
        by_seq: event.seq,
    };
    match state.excluded.get_mut(&target) {
        None => {
            state.excluded.insert(target, fresh);
        }
        Some(ex) => {
            ex.cutoff_seq = ex.cutoff_seq.min(cutoff_seq);
            if fresh.precedence() < ex.precedence() {
                ex.votes = fresh.votes;
                ex.lowest_hub = fresh.lowest_hub;
                ex.stamp = fresh.stamp;
                ex.by = fresh.by;
                ex.by_seq = fresh.by_seq;
            }
        }
    }
}
