//! IRCu parity in the node: the inject ops (`InjectOp::Introduce` … `InjectOp::Silence`, and the
//! `UserModeChange`s of `InjectOp::UserMode` after `Invisible`), checked against the current state as the apply
//! rules (`apply_user`, `apply_oper`, `apply_ban`, `apply_channel`) will check them, so the client layer can
//! answer at once. `apply` keeps the last word: an event ordered before may change what it finds.

use ircu3_core::event::{Payload, UserModeChange};
use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{Generation, SessionId};
use ircu3_core::oper::{Authority, OperGrant, Target};
use ircu3_core::privs::Priv;
use ircu3_core::rules;
use ircu3_core::state::{State, User};

use super::Node;
use crate::io::InjectOp;

/// Why the node refused a parity inject op (`Output::Refused` carries its text).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ParityRefusal {
    #[error("unknown session")]
    UnknownSession,
    #[error("not the session owner")]
    NotOwner,
    #[error("session exists")]
    SessionExists,
    #[error("g-lined")]
    Glined,
    #[error("unknown target")]
    UnknownTarget,
    #[error("no privilege")]
    NoPrivilege,
    #[error("invalid oper grant")]
    InvalidGrant,
    #[error("target is a channel service")]
    ChannelService,
    #[error("no such channel")]
    NoSuchChannel,
    #[error("not on channel")]
    NotOnChannel,
    #[error("invalid mask")]
    InvalidMask,
    #[error("expired")]
    Expired,
    #[error("invalid server name")]
    InvalidServer,
    #[error("cannot jupe a mesh member")]
    MeshMember,
    #[error("invalid account name")]
    InvalidAccount,
    #[error("account already set")]
    AccountSet,
    #[error("account id differs")]
    AccountIdMismatch,
    #[error("host hiding is off")]
    HostHidingOff,
    #[error("feature is off")]
    FeatureOff,
    #[error("invalid address")]
    InvalidAddress,
    #[error("invalid TLS fingerprint")]
    InvalidFingerprint,
    #[error("needs rules version {0}")]
    Rules(u16),
}

/// The TLS fingerprint the introduction of this server's user goes with (a `UserTlsFingerprint` just before it): the
/// connection's, when the network runs `rules::TLS_FINGERPRINT_RULES` and the user is on TLS; `None` otherwise (below
/// it no such event exists).
fn introduction_fingerprint(
    state: &State,
    tls: bool,
    fingerprint: Option<String>,
) -> Option<String> {
    fingerprint.filter(|f| tls && rules::tls_fingerprints(state) && rules::valid_tls_fingerprint(f))
}

/// The account a user of this server is introduced with (`UserIntroduce`, `HydraIntroduce`, `UserRegister`), with
/// its id and flags: only a name `UserAccount` would take ([`rules::valid_account`]: at most ACCOUNTLEN, ircu2
/// `m_account.c` 164-169), as the P10 border keeps an `N`'s account. Any other name is dropped with its id and flags,
/// and the user is introduced without an account, as `UserAccount` ignores such a login.
///
/// Apply still stores an introduction's account as given; checking it there changes replicated behaviour and is
/// left to the next rules version. Until then every node checks at creation: here for its own users, in
/// `service_inject` for a service member.
pub(super) fn introduction_account(
    account: Option<String>,
    id: u64,
    flags: u64,
) -> (Option<String>, u64, u64) {
    match account {
        Some(name) if rules::valid_account(&name) => (Some(name), id, flags),
        _ => (None, 0, 0),
    }
}

/// The parity inject ops of a session.
pub(super) fn is_parity_op(op: &InjectOp) -> bool {
    matches!(
        op,
        InjectOp::Introduce { .. }
            | InjectOp::Account { .. }
            | InjectOp::Kill { .. }
            | InjectOp::OperMode { .. }
            | InjectOp::ClearMode { .. }
            | InjectOp::Gline { .. }
            | InjectOp::Jupe { .. }
            | InjectOp::Reveal { .. }
            | InjectOp::Silence { .. }
            | InjectOp::Realname { .. }
            | InjectOp::Address { .. }
            | InjectOp::TlsFingerprint { .. }
    )
}

/// A `UserMode` op with a change other than `Invisible`, checked by the node first.
pub(super) fn is_parity_user_mode(op: &InjectOp) -> bool {
    matches!(op, InjectOp::UserMode { changes, .. }
        if changes.iter().any(|c| !matches!(c, UserModeChange::Invisible { .. })))
}

/// Some active G-line matches `user` at `now_ms` (as `apply_user::glined`).
fn glined(state: &State, user: &User, now_ms: u64) -> bool {
    state.glines.find_user(user, now_ms).is_some()
}

impl Node {
    /// The user `session`, which must be one of this server's (rule 4 of apply: a session acts through its owner's
    /// server).
    fn own_user(&self, session: SessionId) -> Result<&User, ParityRefusal> {
        let user = self
            .log
            .state()
            .users
            .get(&session)
            .ok_or(ParityRefusal::UnknownSession)?;
        if user.owner.server != self.me.server {
            return Err(ParityRefusal::NotOwner);
        }
        Ok(user)
    }

    /// The operator authority of this server's user `session`, resolved live (`rules::oper_authority`;
    /// `NoPrivilege` without one).
    fn own_oper(&self, session: SessionId) -> Result<(&User, Authority), ParityRefusal> {
        let user = self.own_user(session)?;
        let oper =
            rules::oper_authority(self.log.state(), user).ok_or(ParityRefusal::NoPrivilege)?;
        Ok((user, oper))
    }

    /// Checks the changes after `Invisible` of a `UserMode` op: `Oper` only for a user of this exact origin (the server that
    /// checked `OPER` or took the services' grant; apply ignores it from any other), with a well-formed grant of a class
    /// the network config defines (an `OperGrant::Oper` naming this server), `+x` only with the network's
    /// `HOST_HIDING`, `+B` only with its `features.bot_mode`.
    pub(super) fn check_parity_user_mode(
        &self,
        session: SessionId,
        changes: &[UserModeChange],
    ) -> Result<(), ParityRefusal> {
        let user = self.own_user(session)?;
        let host_hiding = rules::settings(self.log.state()).host_hiding;
        for change in changes {
            match change {
                UserModeChange::Oper { .. } if user.owner != self.me => {
                    return Err(ParityRefusal::NotOwner);
                }
                UserModeChange::Oper { grant } => {
                    let node_ok = match grant {
                        OperGrant::Oper { node, .. } => *node == self.me.server,
                        OperGrant::Service { .. } => true,
                        // Only a service member's user `OPMODE` gives one.
                        OperGrant::ServiceMember { .. } => false,
                    };
                    if !node_ok
                        || !grant.is_well_formed()
                        || !rules::oper_class_exists(self.log.state(), grant.class())
                    {
                        return Err(ParityRefusal::InvalidGrant);
                    }
                }
                UserModeChange::HiddenHost { on: true } if !host_hiding => {
                    return Err(ParityRefusal::HostHidingOff);
                }
                UserModeChange::Bot { on: true } if !rules::features(self.log.state()).bot_mode => {
                    return Err(ParityRefusal::FeatureOff);
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// The payload of a parity inject op, its session and the event that goes just before it (an introduction's
    /// `UserTlsFingerprint`), checked against the current state and the wall clock as
    /// the apply rules check it: the actor is a user of this server; operator commands need IRCu's privilege
    /// (`KILL` for a user of this server, `OPMODE` for a channel, `GLINE` or `BADCHAN`, `JUPE`).
    pub(super) fn parity_payload(
        &self,
        op: InjectOp,
    ) -> Result<(Payload, SessionId, Option<Payload>), ParityRefusal> {
        let state = self.log.state();
        let now_ms = self.now.wall_ms;
        let session = match &op {
            InjectOp::Introduce { session, .. }
            | InjectOp::Account { session, .. }
            | InjectOp::Kill { session, .. }
            | InjectOp::OperMode { session, .. }
            | InjectOp::ClearMode { session, .. }
            | InjectOp::Gline { session, .. }
            | InjectOp::Jupe { session, .. }
            | InjectOp::Reveal { session, .. }
            | InjectOp::Silence { session, .. }
            | InjectOp::Realname { session, .. }
            | InjectOp::Address { session, .. }
            | InjectOp::TlsFingerprint { session, .. } => *session,
            _ => unreachable!("is_parity_op checked"),
        };
        let mut before = None;
        let payload = match op {
            InjectOp::Introduce {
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
                hydra,
                account_id,
                account_flags,
                tls_fingerprint,
            } => {
                if state.users.contains_key(&session) {
                    return Err(ParityRefusal::SessionExists);
                }
                let (account, account_id, account_flags) =
                    introduction_account(account, account_id, account_flags);
                // What `gline_matches` reads: nick, ident, host, IP, realname, account.
                let candidate = User {
                    nick: nick.clone(),
                    ident: ident.clone(),
                    host: host.clone(),
                    owner: self.me,
                    generation: Generation(0),
                    realname: realname.clone(),
                    account: account.clone(),
                    away: None,
                    channels: Default::default(),
                    invisible,
                    nick_ts: Stamp::ZERO,
                    hydra: None,
                    ip: ip.clone(),
                    umodes,
                    oper: None,
                    silence: Vec::new(),
                    resume: None,
                    bot: false,
                    account_meta: Default::default(),
                    connected_ms: 0,
                };
                if glined(state, &candidate, now_ms) {
                    return Err(ParityRefusal::Glined);
                }
                before = introduction_fingerprint(state, tls, tls_fingerprint).map(|fingerprint| {
                    Payload::UserTlsFingerprint {
                        session,
                        fingerprint: Some(fingerprint),
                    }
                });
                match hydra {
                    // A Hydra session from the start (hydra.md "Starting a session"): its domain is this server's
                    // declared uplinks, as for `HydraEnable`.
                    Some(token_hash) => Payload::HydraIntroduce {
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
                        uplinks: self.hydra_uplinks(),
                        account_id,
                        account_flags,
                    },
                    None => Payload::UserIntroduce {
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
                    },
                }
            }
            InjectOp::Account {
                session,
                account,
                id,
                flags,
            } => {
                let user = self.own_user(session)?;
                match &user.account {
                    // ircu2 `m_account.c` 147-150 and 157-160: no rename, no other id.
                    Some(current) if *current != account => return Err(ParityRefusal::AccountSet),
                    Some(_)
                        if id != 0 && user.account_meta.id != 0 && user.account_meta.id != id =>
                    {
                        return Err(ParityRefusal::AccountIdMismatch);
                    }
                    Some(_) => {}
                    // ircu2 `m_account.c` 164-169: at most ACCOUNTLEN.
                    None if !rules::valid_account(&account) => {
                        return Err(ParityRefusal::InvalidAccount);
                    }
                    None => {}
                }
                Payload::UserAccount {
                    session,
                    account,
                    id,
                    flags,
                }
            }
            InjectOp::Kill {
                session,
                target,
                reason,
            } => {
                let (_, oper) = self.own_oper(session)?;
                let victim = state
                    .users
                    .get(&target)
                    .ok_or(ParityRefusal::UnknownTarget)?;
                if !oper.may(Priv::Kill, Target::Server(victim.owner.server)) {
                    return Err(ParityRefusal::NoPrivilege);
                }
                if victim.umodes.chserv {
                    return Err(ParityRefusal::ChannelService);
                }
                Payload::UserKill {
                    session,
                    target,
                    reason,
                }
            }
            InjectOp::OperMode {
                session,
                channel,
                changes,
            } => {
                // The client OPMODE is an opt-in network feature.
                if !rules::features(state).opmode {
                    return Err(ParityRefusal::FeatureOff);
                }
                self.check_force(session, &channel)?;
                Payload::OperMode {
                    session,
                    channel,
                    changes,
                }
            }
            InjectOp::ClearMode {
                session,
                channel,
                modes,
            } => {
                self.check_force(session, &channel)?;
                Payload::ClearMode {
                    session,
                    channel,
                    modes,
                }
            }
            InjectOp::Gline {
                session,
                mask,
                reason,
                expire_ms,
                lifetime_ms,
                active,
            } => {
                let (user, oper) = self.own_oper(session)?;
                let gline = rules::make_gline(
                    &mask,
                    &reason,
                    expire_ms,
                    lifetime_ms,
                    active.unwrap_or(true),
                    &user.nick,
                    Stamp::ZERO,
                )
                .ok_or(ParityRefusal::InvalidMask)?;
                let needed = if gline.badchan {
                    Priv::Badchan
                } else {
                    Priv::Gline
                };
                if !oper.may(needed, Target::Network) {
                    return Err(ParityRefusal::NoPrivilege);
                }
                // A lifetime given and already past (an expiry of 0 modifies without one: `apply_ban`).
                if gline.lifetime_ms != 0 && gline.lifetime_ms <= now_ms {
                    return Err(ParityRefusal::Expired);
                }
                Payload::GlineSet {
                    session,
                    mask,
                    reason,
                    expire_ms,
                    lifetime_ms,
                    active,
                }
            }
            InjectOp::Jupe {
                session,
                server,
                reason,
                expire_ms,
                active,
            } => {
                let (_, oper) = self.own_oper(session)?;
                if !oper.may(Priv::Jupe, Target::Network) {
                    return Err(ParityRefusal::NoPrivilege);
                }
                if server.is_empty() {
                    return Err(ParityRefusal::InvalidServer);
                }
                let member = state.network.as_ref().is_some_and(|n| {
                    n.members
                        .iter()
                        .any(|m| m.name.eq_ignore_ascii_case(&server))
                });
                if member {
                    return Err(ParityRefusal::MeshMember);
                }
                Payload::JupeSet {
                    session,
                    server,
                    reason,
                    expire_ms,
                    active,
                }
            }
            InjectOp::Reveal { session, channel } => {
                self.own_user(session)?;
                let chan = state
                    .channels
                    .get(&rules::casefold_rfc1459(&channel))
                    .ok_or(ParityRefusal::NoSuchChannel)?;
                if !chan.members.contains_key(&session) {
                    return Err(ParityRefusal::NotOnChannel);
                }
                Payload::ChannelReveal { session, channel }
            }
            InjectOp::Silence { session, changes } => {
                self.own_user(session)?;
                Payload::UserSilence { session, changes }
            }
            InjectOp::Realname { session, realname } => {
                self.own_user(session)?;
                if !rules::features(state).setname {
                    return Err(ParityRefusal::FeatureOff);
                }
                Payload::UserRealname { session, realname }
            }
            InjectOp::Address { session, host, ip } => {
                self.own_user(session)?;
                let host_ok = !host.is_empty()
                    && host.len() <= 63
                    && host.bytes().all(|b| {
                        b.is_ascii_graphic() && !matches!(b, b':' | b'!' | b'@' | b'*' | b'?')
                    })
                    || host.parse::<std::net::IpAddr>().is_ok();
                if !host_ok || ip.parse::<std::net::IpAddr>().is_err() {
                    return Err(ParityRefusal::InvalidAddress);
                }
                Payload::UserAddress { session, host, ip }
            }
            InjectOp::TlsFingerprint {
                session,
                fingerprint,
            } => {
                self.own_user(session)?;
                if !rules::tls_fingerprints(state) {
                    return Err(ParityRefusal::Rules(rules::TLS_FINGERPRINT_RULES));
                }
                if fingerprint
                    .as_deref()
                    .is_some_and(|f| !rules::valid_tls_fingerprint(f))
                {
                    return Err(ParityRefusal::InvalidFingerprint);
                }
                Payload::UserTlsFingerprint {
                    session,
                    fingerprint,
                }
            }
            _ => unreachable!("is_parity_op checked"),
        };
        Ok((payload, session, before))
    }

    /// `session` may force modes on `channel` (`OPMODE`, `CLEARMODE`; `apply_oper::may_force`): `OPMODE` with a
    /// network-wide scope.
    fn check_force(&self, session: SessionId, channel: &str) -> Result<(), ParityRefusal> {
        let (_, oper) = self.own_oper(session)?;
        self.log
            .state()
            .channels
            .get(&rules::casefold_rfc1459(channel))
            .ok_or(ParityRefusal::NoSuchChannel)?;
        if oper.may(Priv::Opmode, Target::Network) {
            Ok(())
        } else {
            Err(ParityRefusal::NoPrivilege)
        }
    }
}
