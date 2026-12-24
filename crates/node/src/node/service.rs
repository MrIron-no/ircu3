//! Service members in the node (docs/design/service-members.md).
//!
//! - **Injection.** A node that is a service member of the applied config builds its inject ops into events without
//!   the operator and owner checks of the ordinary path (`node/parity.rs`): its authority is its grant, not an
//!   operator's. The would-be event is checked with [`ircu3_core::service::refusal`] against the current state (the
//!   same check apply runs), so the caller is told at once (`Output::Refused`, "service: <why>"); apply keeps the last
//!   word, as an event ordered before may change what it finds.
//! - **Rules activation.** Service members never count for the gate (`NetworkConfig::activation_ids`) and never
//!   activate a version themselves: a stale service cannot hold the network's rules back (it halts on a version it
//!   does not support, as any node, until it is upgraded).

use ircu3_core::event::{Event, Payload, ServiceAct};
use ircu3_core::ids::SessionId;
use ircu3_core::state::State;
use ircu3_core::{chanlist, rules, service};

use super::{Node, inject, p10, resume};
use crate::io::{InjectOp, Output, RequestId};

impl Node {
    /// This node is a service member of its applied network config.
    pub fn is_service_member(&self) -> bool {
        self.log
            .state()
            .network
            .as_ref()
            .is_some_and(|n| n.is_service(self.me.server))
    }

    /// `Input::Inject` on a service member, once the common gates (ready, not halted) passed: refused when the grant
    /// refuses the event, else created.
    pub(super) fn service_inject(&mut self, request: RequestId, op: InjectOp) {
        let refuse = |node: &mut Node, reason: String| {
            node.out.push(Output::Refused { request, reason });
        };
        if super::hydra::is_hydra_op(&op)
            || resume::is_resume_op(&op)
            || p10::is_p10_op(&op)
            || matches!(
                op,
                InjectOp::Address { .. }
                    | InjectOp::TlsFingerprint { .. }
                    | InjectOp::Introduce {
                        tls_fingerprint: Some(_),
                        ..
                    }
            )
        {
            return refuse(
                self,
                format!("service: {}", service::Refusal::NotForServices),
            );
        }
        // An invite comes from a user, never from a server: ircu2's `ms_invite` refuses a server's
        // (`ircd/m_invite.c`, "Server attempting to invite"), so the P10 side could not be told of it. A service
        // invites through one of its pseudo-users (`by`).
        if matches!(
            op,
            InjectOp::ServiceAct {
                act: ServiceAct::Invite { .. },
                by: None,
            }
        ) {
            return refuse(self, SERVER_INVITE_REFUSED.to_string());
        }
        // A burst join joins one of the service's pseudo-users: there is no server form (GNUWorld's
        // `xServer::JoinChannel` joins an `xClient`).
        if matches!(
            op,
            InjectOp::ServiceAct {
                act: ServiceAct::BurstJoin { .. },
                by: None,
            }
        ) {
            return refuse(self, SERVER_BURST_JOIN_REFUSED.to_string());
        }
        if invalid_account(self.log.state(), &op) {
            return refuse(self, INVALID_ACCOUNT_REFUSED.to_string());
        }
        let (mut payload, session) = service_payload(op);
        expand_lists(self.log.state(), &mut payload);
        let session = session.map(|sid| (sid, self.current_generation(sid)));
        let candidate = Event {
            origin: self.me,
            seq: self.own.next_seq,
            // The stamp `create_event` will give it.
            stamp: self.hlc.clone().now(self.now.wall_ms),
            session,
            payload,
        };
        if let Some(why) = service::refusal(self.log.state(), &candidate) {
            self.counters.service_refused_local += 1;
            return refuse(self, format!("service: {why}"));
        }
        self.create_event(candidate.payload, session, Some(request));
    }
}

/// The refusal of a service member's own `ServiceAct::Invite` without a pseudo-user (`by: None`).
pub const SERVER_INVITE_REFUSED: &str = "service: an invite needs a pseudo-user (by)";

/// The refusal of a service member's own `ServiceAct::BurstJoin` without a pseudo-user (`by: None`).
pub const SERVER_BURST_JOIN_REFUSED: &str = "service: a burst join needs a pseudo-user (by)";

/// The refusal of a service member's introduction or login (`InjectOp::Introduce`, `InjectOp::Account`) whose
/// account name `UserAccount` would not take ([`ircu3_core::rules::valid_account`]).
pub const INVALID_ACCOUNT_REFUSED: &str = "service: invalid account name";

/// `op` names an account `UserAccount` would not take ([`ircu3_core::rules::valid_account`]: at most ACCOUNTLEN,
/// ircu2 `m_account.c` 164-169): an introduction with one, or a login to one. Apply ignores such a login, but still
/// stores an introduction's account as given (checking it there comes with the next rules version), so a service
/// member's is refused here with a clear error. A login naming the user's current account (an id or flags update)
/// is left to apply.
fn invalid_account(state: &State, op: &InjectOp) -> bool {
    match op {
        InjectOp::Introduce {
            account: Some(account),
            ..
        } => !rules::valid_account(account),
        InjectOp::Account {
            session, account, ..
        } => {
            !rules::valid_account(account)
                && state.users.get(session).and_then(|u| u.account.as_deref())
                    != Some(account.as_str())
        }
        _ => false,
    }
}

/// The ban and exception changes of a service member's channel `MODE` (its server's or a pseudo-user's, `OPMODE`
/// too) made explicit against the channel's lists as they are now, as the irc layer makes a client's
/// ([`chanlist::expand`]): a `-b` takes every ban its mask covers, a `+b` an active ban covers is dropped, and one
/// that covers bans removes them. Apply takes each change literally, so a `-b *!*@*` would otherwise remove only an
/// equal ban. Neither a server nor a remote user is held to the list limits a local user is (ircu2
/// `mode_process_bans`, `MyUser`), so only apply's ceiling counts.
fn expand_lists(state: &State, payload: &mut Payload) {
    let (channel, changes) = match payload {
        Payload::ChannelMode {
            channel, changes, ..
        }
        | Payload::OperMode {
            channel, changes, ..
        }
        | Payload::ServiceAct {
            act:
                ServiceAct::Mode { channel, changes }
                | ServiceAct::OpMode { channel, changes }
                | ServiceAct::ModeTs {
                    channel, changes, ..
                }
                | ServiceAct::OpModeTs {
                    channel, changes, ..
                },
            ..
        } => (channel, changes),
        _ => return,
    };
    let chan = state.channels.get(&rules::casefold_rfc1459(channel));
    let listed = |list| chanlist::listed(list).into_iter().map(|e| e.mask.as_str());
    let limits = chanlist::Limits::unlimited(rules::LIST_CEILING);
    *changes = match chan {
        Some(c) => chanlist::expand(
            listed(&c.bans),
            listed(&c.excepts),
            std::mem::take(changes),
            limits,
        ),
        None => chanlist::expand([], [], std::mem::take(changes), limits),
    };
}

/// The event of a service member's inject op, unchecked (apply decides): the ordinary mapping, and the parity ops'
/// payloads without the operator and owner checks of `Node::parity_payload`.
fn service_payload(op: InjectOp) -> (Payload, Option<SessionId>) {
    match op {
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
            account_id,
            account_flags,
            // A pseudo-user is never a Hydra session: a service member introduces it as an ordinary user.
            hydra: _,
            // Refused in `service_inject`: a pseudo-user has no client certificate.
            tls_fingerprint: _,
        } => (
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
            },
            Some(session),
        ),
        InjectOp::Account {
            session,
            account,
            id,
            flags,
        } => (
            Payload::UserAccount {
                session,
                account,
                id,
                flags,
            },
            Some(session),
        ),
        InjectOp::Kill {
            session,
            target,
            reason,
        } => (
            Payload::UserKill {
                session,
                target,
                reason,
            },
            Some(session),
        ),
        InjectOp::OperMode {
            session,
            channel,
            changes,
        } => (
            Payload::OperMode {
                session,
                channel,
                changes,
            },
            Some(session),
        ),
        InjectOp::ClearMode {
            session,
            channel,
            modes,
        } => (
            Payload::ClearMode {
                session,
                channel,
                modes,
            },
            Some(session),
        ),
        InjectOp::Gline {
            session,
            mask,
            reason,
            expire_ms,
            lifetime_ms,
            active,
        } => (
            Payload::GlineSet {
                session,
                mask,
                reason,
                expire_ms,
                lifetime_ms,
                active,
            },
            Some(session),
        ),
        InjectOp::Jupe {
            session,
            server,
            reason,
            expire_ms,
            active,
        } => (
            Payload::JupeSet {
                session,
                server,
                reason,
                expire_ms,
                active,
            },
            Some(session),
        ),
        InjectOp::Reveal { session, channel } => {
            (Payload::ChannelReveal { session, channel }, Some(session))
        }
        InjectOp::Silence { session, changes } => {
            (Payload::UserSilence { session, changes }, Some(session))
        }
        InjectOp::Realname { session, realname } => {
            (Payload::UserRealname { session, realname }, Some(session))
        }
        other => inject::inject_payload(other),
    }
}
