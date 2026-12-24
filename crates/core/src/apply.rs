//! Pure, total `apply(state, event)` for users, nicks, probes, restarts, rules activation, rebase bookkeeping,
//! channels, the signed network config, splits, Hydra sessions, users' IP, modes and operator status, operator
//! commands and global bans, service members and the P10 border.
//!
//! This module is the dispatcher: the generation fence, membership, service grants and the owner's-server
//! check, then one arm per `Payload` variant. The rules live by event family: `apply_nick` (users and nicks),
//! `apply_split` (`Partition`, `Merge`, `ServerRestarted`), `apply_netconfig` (`NetworkConfig`, `Exclude`),
//! `apply_channel`, `apply_hydra`, `apply_resume`, `apply_user`, `apply_oper`, `apply_ban` and `apply_p10`.

use std::collections::BTreeSet;

use crate::apply_ban;
use crate::apply_channel;
use crate::apply_hydra;
use crate::apply_netconfig;
use crate::apply_nick;
use crate::apply_oper;
use crate::apply_p10;
use crate::apply_resume;
use crate::apply_service;
use crate::apply_split;
use crate::apply_user;
use crate::event::{Event, Payload};
use crate::ids::{ServerId, SessionId};
use crate::merge::SideState;
use crate::state::{AccountMeta, State, User};

/// Users and nicks live in `apply_nick`; the other apply modules reach them here.
pub(crate) use crate::apply_nick::{kill_user, remove_user, user_connect};

/// Where apply finds the side states a `Payload::Merge` references, by
/// `SideState::hash`. The Log supplies them (blob transfer is); a Merge whose blobs are
/// not all present changes nothing and reports [`MissingBlob`], so the caller can hold it.
pub trait BlobSource {
    fn side_state(&self, hash: &[u8; 32]) -> Option<&SideState>;
}

/// A [`BlobSource`] with no blobs: what plain [`apply`] uses.
pub struct NoBlobs;

impl BlobSource for NoBlobs {
    fn side_state(&self, _hash: &[u8; 32]) -> Option<&SideState> {
        None
    }
}

impl BlobSource for std::collections::BTreeMap<[u8; 32], SideState> {
    fn side_state(&self, hash: &[u8; 32]) -> Option<&SideState> {
        self.get(hash)
    }
}

/// A `Merge` referenced a side state the [`BlobSource`] does not have (or has under another
/// hash); the state is unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("missing side state blob {}", crate::encoding::hex32(.hash))]
pub struct MissingBlob {
    pub hash: [u8; 32],
}

/// Pure, total, never panics. The Log never passes an inert fence event. A `Merge`
/// needs its side states: use [`apply_with`]; here it changes nothing.
pub fn apply(state: &mut State, event: &Event) {
    // Plain apply has no blobs, so a Merge is a no-op here by construction.
    let _ = apply_with(state, event, &NoBlobs);
}

/// [`apply`] with the side states of a `Merge` taken from `blobs`. Only a `Merge`
/// whose blobs are missing returns an error (state unchanged); every other event applies as in
/// [`apply`]. The result of a Merge depends only on the blobs.
pub fn apply_with(
    state: &mut State,
    event: &Event,
    blobs: &dyn BlobSource,
) -> Result<(), MissingBlob> {
    // 1. Generation fence.
    if let Some((sid, g)) = event.session
        && state.users.get(&sid).is_some_and(|u| u.generation > g)
    {
        return Ok(());
    }
    // 2. Membership: once a network config applied, a server outside it adds
    //    nothing, whatever its incarnation.
    if let Some(net) = &state.network
        && net.member(event.origin.server).is_none()
        && !allowed_from_non_member(&event.payload)
    {
        return Ok(());
    }
    // 3. A service member's event applies only within its grant of the config applied at this point
    //    (service-members.md); a forced act (a scope standing in for channel operator or operator status) applies
    //    there, before the owner's-server check (it may name a user the service does not own).
    if let Some(grant) = crate::service::authoring_grant(state, event) {
        let grant = grant.clone();
        if let apply_service::Outcome::Done = apply_service::apply(state, &grant, event) {
            return Ok(());
        }
    }
    // 4. An existing session acts only through its owner's server, so a standby's or a former
    //    primary's server cannot speak for it (hydra.md).
    if let Some(actor) = session_actor(&event.payload)
        && state
            .users
            .get(&actor)
            .is_some_and(|u| u.owner.server != event.origin.server)
    {
        return Ok(());
    }
    match &event.payload {
        Payload::UserConnect {
            session,
            nick,
            ident,
            host,
        } => user_connect(
            state, event, *session, nick, ident, host, "", "", None, false,
        ),
        Payload::NickChange { session, nick } => {
            apply_nick::nick_change(state, event, *session, nick)
        }
        Payload::UserQuit { session, .. } => remove_user(state, *session),
        Payload::ServerRestarted {
            server,
            old_incarnation,
        } => apply_split::server_restarted(state, event, *server, *old_incarnation),
        Payload::ActivateRules { version } => {
            state.rules_version = state.rules_version.max(*version);
        }
        Payload::Probe { value } => {
            state.probes.insert((event.origin, *value));
        }
        Payload::Exclude {
            origin,
            cutoff_seq,
            votes,
            lowest_hub,
        } => apply_netconfig::exclude(state, event, *origin, *cutoff_seq, *votes, *lowest_hub),
        Payload::Readmit { origin, to_seq, .. } => {
            if let Some(ex) = state.excluded.get_mut(origin) {
                ex.readmitted_to = ex.readmitted_to.max(*to_seq);
            }
        }
        Payload::UserRegister {
            session,
            nick,
            ident,
            host,
            realname,
            account,
            invisible,
        } => user_connect(
            state,
            event,
            *session,
            nick,
            ident,
            host,
            "",
            realname,
            account.as_deref(),
            *invisible,
        ),
        Payload::ChannelJoin {
            session,
            channel,
            key,
        } => apply_channel::join(state, event, *session, channel, key.as_deref()),
        Payload::ChannelPart {
            session, channel, ..
        } => apply_channel::part(state, *session, channel),
        Payload::ChannelKick {
            session,
            channel,
            target,
            ..
        } => apply_channel::kick(state, *session, channel, *target),
        Payload::ChannelMode {
            session,
            channel,
            changes,
        } => apply_channel::mode(state, event, *session, channel, changes),
        Payload::ChannelTopic {
            session,
            channel,
            text,
        } => apply_channel::topic(state, event, *session, channel, text),
        Payload::ChannelInvite {
            session,
            channel,
            target,
        } => apply_channel::invite(state, *session, channel, *target),
        Payload::UserAway { session, message } => {
            apply_channel::away(state, *session, message.as_deref());
        }
        Payload::NetworkConfig {
            config,
            signature,
            votes,
        } => apply_netconfig::network_config(state, event, config, signature, *votes),
        Payload::UserMode { session, changes } => {
            apply_channel::user_mode(state, event, *session, changes);
        }
        Payload::Partition { side, .. } => apply_split::partition(state, event, side),
        Payload::Netsplit { servers } => apply_split::netsplit(state, event, servers),
        Payload::Merge { sides } => return apply_split::merge(state, event.stamp, sides, blobs),
        Payload::HydraEnable { .. }
        | Payload::HydraAttach { .. }
        | Payload::HydraAck { .. }
        | Payload::HydraDetach { .. }
        | Payload::HydraPromote { .. }
        | Payload::HydraRekey { .. } => apply_hydra::apply(state, event),
        Payload::UserIntroduce {
            session,
            nick,
            ident,
            host,
            ip,
            realname,
            account,
            umodes,
            tls,
            invisible,
            account_id,
            account_flags,
        } => apply_user::introduce(
            state,
            event,
            *session,
            nick,
            ident,
            host,
            ip,
            realname,
            account.as_deref().map(|a| {
                (
                    a,
                    AccountMeta {
                        id: *account_id,
                        flags: *account_flags,
                    },
                )
            }),
            *umodes,
            *tls,
            *invisible,
        ),
        Payload::UserAccount {
            session,
            account,
            id,
            flags,
        } => apply_user::account(state, *session, account, *id, *flags),
        Payload::UserKill {
            session,
            target,
            reason,
        } => apply_oper::kill(state, *session, *target, reason),
        Payload::OperMode {
            session,
            channel,
            changes,
        } => apply_oper::oper_mode(state, event, *session, channel, changes),
        Payload::ClearMode {
            session,
            channel,
            modes,
        } => apply_oper::clear_mode(state, *session, channel, modes),
        Payload::GlineSet {
            session,
            mask,
            reason,
            expire_ms,
            lifetime_ms,
            active,
        } => apply_ban::gline_set(
            state,
            event,
            *session,
            mask,
            reason,
            *expire_ms,
            *lifetime_ms,
            *active,
        ),
        Payload::JupeSet {
            session,
            server,
            reason,
            expire_ms,
            active,
        } => apply_ban::jupe_set(state, event, *session, server, reason, *expire_ms, *active),
        Payload::ChannelReveal { session, channel } => {
            apply_channel::reveal(state, *session, channel);
        }
        Payload::UserSilence { session, changes } => {
            apply_user::silence(state, *session, changes);
        }
        Payload::UserRealname { session, realname } => {
            apply_user::realname(state, *session, realname);
        }
        // A notice for the operators (the irc layer's); no state.
        Payload::ServerReloaded { .. } => {}
        Payload::ResumeToken { .. }
        | Payload::ResumeHold { .. }
        | Payload::ResumeTake { .. }
        | Payload::ResumeExpire { .. } => apply_resume::apply(state, event),
        Payload::P10Ops { ops } => apply_p10::apply(state, event, ops),
        Payload::P10HandoffDone {
            gateway,
            incarnation,
            stamp,
        } => apply_p10::handoff_done(state, event, *gateway, *incarnation, *stamp),
        Payload::UserAddress { session, host, ip } => {
            apply_user::address(state, *session, host, ip)
        }
        Payload::UserTlsFingerprint {
            session,
            fingerprint,
        } => apply_user::tls_fingerprint(state, *session, fingerprint.as_deref()),
        // A service member's act was applied (or refused) at step 3b; from any other origin it changes nothing.
        Payload::ServiceAct { .. } => {}
        Payload::HydraIntroduce {
            session,
            nick,
            ident,
            host,
            ip,
            realname,
            account,
            umodes,
            tls,
            invisible,
            token_hash,
            uplinks,
            account_id,
            account_flags,
        } => {
            // Only a user this event introduces becomes a Hydra session; an existing one is left alone.
            if state.users.contains_key(session) {
                return Ok(());
            }
            apply_user::introduce(
                state,
                event,
                *session,
                nick,
                ident,
                host,
                ip,
                realname,
                account.as_deref().map(|a| {
                    (
                        a,
                        AccountMeta {
                            id: *account_id,
                            flags: *account_flags,
                        },
                    )
                }),
                *umodes,
                *tls,
                *invisible,
            );
            if !uplinks.is_empty() {
                apply_hydra::enable(state, event, *session, token_hash, ip, uplinks);
            }
        }
    }
    Ok(())
}

/// The session acting in a session-actor event (the user itself, or the actor of a channel
/// event): what must come from the owner's server. Creating events
/// (`UserConnect`, `UserRegister`) and the Hydra payloads (checked by `apply_hydra`) are not.
fn session_actor(payload: &Payload) -> Option<SessionId> {
    match payload {
        Payload::NickChange { session, .. }
        | Payload::UserQuit { session, .. }
        | Payload::ChannelJoin { session, .. }
        | Payload::ChannelPart { session, .. }
        | Payload::ChannelKick { session, .. }
        | Payload::ChannelMode { session, .. }
        | Payload::ChannelTopic { session, .. }
        | Payload::ChannelInvite { session, .. }
        | Payload::UserAway { session, .. }
        | Payload::UserMode { session, .. }
        | Payload::UserAccount { session, .. }
        | Payload::UserKill { session, .. }
        | Payload::OperMode { session, .. }
        | Payload::ClearMode { session, .. }
        | Payload::GlineSet { session, .. }
        | Payload::JupeSet { session, .. }
        | Payload::ChannelReveal { session, .. }
        | Payload::UserSilence { session, .. }
        | Payload::UserRealname { session, .. }
        | Payload::UserAddress { session, .. }
        | Payload::UserTlsFingerprint { session, .. } => Some(*session),
        _ => None,
    }
}

/// Whether `user` is reachable through the servers `side`: its owner server is in `side`, or
/// (Hydra) the server of one of its [`apply_hydra::eligible`] standbys is. The client
/// layer projects views through it, so in the window before a `Partition` observers on the side
/// that will keep a Hydra session still see it; the `Partition` step decides (leaf failure or hub split) whether
/// such a user is promoted or removed.
///
/// A resumable user (resume.md: it has a resume token) counts as attached everywhere: any server may take
/// it over with a `RESUME`, so until the side's `Partition` decides (an orphan hold after a leaf failure, else removal)
/// observers keep seeing it.
pub fn attached(user: &User, side: &BTreeSet<ServerId>) -> bool {
    apply_resume::resumable(user)
        || side.contains(&user.owner.server)
        || user.hydra.as_ref().is_some_and(|h| {
            h.standbys
                .iter()
                .any(|(a, s)| s.acked && side.contains(&a.origin.server))
        })
}

/// What an origin whose server is not a member of `state.network` may still apply: only the
/// fences `Exclude` and `Readmit`. The Log resolves fences from every origin without looking at
/// the state, and `state.excluded` must mirror that resolution (compaction
/// and the bulk-load conflict check compare the two), so apply folds them regardless of
/// membership. Everything else from a non-member is ignored, including `UserQuit` and
/// `ServerRestarted`: a removed server's new incarnation could otherwise quit a member's users,
/// or claim a member restarted at `u64::MAX` and so wipe its users and refuse its connects for
/// good. A removed server's own users were already removed by the config that removed it.
fn allowed_from_non_member(payload: &Payload) -> bool {
    matches!(payload, Payload::Exclude { .. } | Payload::Readmit { .. })
}

#[cfg(test)]
mod tests;
