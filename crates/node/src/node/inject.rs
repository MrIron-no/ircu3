//! Inject ops: validation, the event each `InjectOp` becomes (`inject_payload`) and event creation.

use ircu3_core::event::{Event, Payload};
use ircu3_core::ids::{Generation, SessionId};
use ircu3_core::log::InsertOutcome;

use crate::frame::Frame;
use crate::io::{InjectOp, Output, Phase, RequestId, TimerId};

use super::{Node, hydra, parity, resume};

impl Node {
    pub(super) fn on_inject(&mut self, request: RequestId, op: InjectOp) {
        let refuse = if self.phase != Phase::Ready {
            Some("not ready".to_string())
        } else {
            self.halted.as_ref().map(|msg| format!("halted: {msg}"))
        };
        if let Some(reason) = refuse {
            self.out.push(Output::Refused { request, reason });
            return;
        }
        // A service member's authority is its grant (`node/service.rs`).
        if self.is_service_member() {
            return self.service_inject(request, op);
        }
        if matches!(op, InjectOp::ServiceAct { .. }) {
            self.out.push(Output::Refused {
                request,
                reason: "service: not a service member".to_string(),
            });
            return;
        }
        let (payload, session) = if hydra::is_hydra_op(&op) {
            match self.hydra_payload(op) {
                Ok((payload, session)) => (payload, Some(session)),
                Err(why) => {
                    self.out.push(Output::Refused {
                        request,
                        reason: why.to_string(),
                    });
                    return;
                }
            }
        } else if resume::is_resume_op(&op) {
            match self.resume_payload(op) {
                Ok((payload, session)) => (payload, Some(session)),
                Err(why) => {
                    self.out.push(Output::Refused {
                        request,
                        reason: why.to_string(),
                    });
                    return;
                }
            }
        } else if let InjectOp::P10Ops { ops } = op {
            match self.p10_payload(ops) {
                Ok(payload) => (payload, None),
                Err(why) => {
                    self.out.push(Output::Refused {
                        request,
                        reason: why.to_string(),
                    });
                    return;
                }
            }
        } else if parity::is_parity_op(&op) {
            match self.parity_payload(op) {
                Ok((payload, session, before)) => {
                    // An introduction's TLS fingerprint goes just before it, in this origin's order, so every state
                    // that has the user has its fingerprint (rules version 2).
                    if let Some(before) = before
                        && !self.create_event(before, Some((session, Generation(0))), None)
                    {
                        return;
                    }
                    (payload, Some(session))
                }
                Err(why) => {
                    self.out.push(Output::Refused {
                        request,
                        reason: why.to_string(),
                    });
                    return;
                }
            }
        } else {
            if let InjectOp::UserMode { session, changes } = &op
                && parity::is_parity_user_mode(&op)
                && let Err(why) = self.check_parity_user_mode(*session, changes)
            {
                self.out.push(Output::Refused {
                    request,
                    reason: why.to_string(),
                });
                return;
            }
            inject_payload(op)
        };
        // Every session event carries the session's current generation (0 for a new session), so the apply fence drops it if a promotion is ordered before it (hydra.md).
        let session = session.map(|sid| (sid, self.current_generation(sid)));
        let p10_seq = matches!(payload, Payload::P10Ops { .. }).then_some(self.own.next_seq);
        let handoff = matches!(payload, Payload::HydraPromote { .. })
            .then_some(session)
            .flatten()
            .map(|(sid, generation)| (sid, (self.own.next_seq, generation)));
        if !self.create_event(payload, session, Some(request)) {
            return;
        }
        if let Some((sid, pending)) = handoff {
            self.hydra_handoffs.insert(sid, pending);
            self.track_hydra_owners();
        }
        if let Some(seq) = p10_seq {
            self.p10_created(seq);
        }
    }

    /// Creates, stores and floods an own event. Returns false if the log rejected it, which only
    /// a fence can cause (see below): nothing is created then.
    pub(super) fn create_event(
        &mut self,
        payload: Payload,
        session: Option<(SessionId, Generation)>,
        request: Option<RequestId>,
    ) -> bool {
        // A halted node creates nothing; callers check first, this is the backstop.
        if self.halted.is_some() {
            return false;
        }
        let stamp = self.hlc.now(self.now.wall_ms);
        let seq = self.own.next_seq;
        let ev = Event {
            origin: self.me,
            seq,
            stamp,
            session,
            payload,
        };
        let outcome = self.log_insert(&ev);
        match outcome {
            // Once our own origin is excluded an own event is unplaced until a Readmit covers
            // it; behind a stalled Readmit it is held.
            InsertOutcome::Applied
            | InsertOutcome::Rewound { .. }
            | InsertOutcome::Unplaced
            | InsertOutcome::Foreign
            | InsertOutcome::Held => {}
            // A fence of ours that contradicts our own compacted base (
            // §7.10.10): the log rejected it without change. It is withheld (the seq is not used
            // and nothing is sent), and the log is rebuilt from genesis over the full history
            // (rule R), so the base no longer stands in the way: §6.4 / §7.5 emit the fence
            // again on the next tick if it is still due.
            _ if ev.is_fence() => {
                self.counters.fences_withheld += 1;
                if !self.rebuild_from_history(None) {
                    self.enter_adopting(None);
                }
                return false;
            }
            // Any other own event is stamped above everything this node holds, so it is never a
            // duplicate, below the base or on a taken key.
            _ => debug_assert!(false, "own event insert: {outcome:?}"),
        }
        self.own.next_seq += 1;
        self.delivery.accept_own(&ev);
        if self.cfg.audit_own_events {
            self.own.created.push(ev.clone());
        } else {
            // Not audited: nothing kept (a blob of a build that audited may have left some).
            self.own.created.clear();
        }
        self.counters.events_created += 1;
        self.out.push(Output::Created {
            request,
            origin: self.me,
            seq,
            event: ev.clone(),
        });
        // Confirmed on the first peer ack, or reported as timed out.
        self.acks.track(seq, request);
        let at_mono_ns = self
            .now
            .mono_ns
            .saturating_add(self.cfg.ack_timeout_ms.saturating_mul(1_000_000));
        self.out.push(Output::SetTimer {
            timer: TimerId::AckTimeout { seq },
            at_mono_ns,
        });
        self.broadcast(&Frame::Event(ev), None);
        self.check_halt();
        true
    }
}

/// The payload of an inject op and the session it acts for (no validation in
/// the node, except that a registration's account must be valid; `apply` decides).
/// Not for the Hydra ops (`Node::hydra_payload`).
pub(super) fn inject_payload(op: InjectOp) -> (Payload, Option<SessionId>) {
    match op {
        InjectOp::Probe { value } => (Payload::Probe { value }, None),
        InjectOp::Connect {
            session,
            nick,
            ident,
            host,
        } => (
            Payload::UserConnect {
                session,
                nick,
                ident,
                host,
            },
            Some(session),
        ),
        InjectOp::NickChange { session, nick } => {
            (Payload::NickChange { session, nick }, Some(session))
        }
        InjectOp::Quit { session, reason } => {
            (Payload::UserQuit { session, reason }, Some(session))
        }
        InjectOp::Register {
            session,
            nick,
            ident,
            host,
            realname,
            account,
            invisible,
        } => (
            Payload::UserRegister {
                session,
                nick,
                ident,
                host,
                realname,
                // As an introduction's: only a name `UserAccount` would take.
                account: parity::introduction_account(account, 0, 0).0,
                invisible,
            },
            Some(session),
        ),
        InjectOp::Join {
            session,
            channel,
            key,
        } => (
            Payload::ChannelJoin {
                session,
                channel,
                key,
            },
            Some(session),
        ),
        InjectOp::Part {
            session,
            channel,
            reason,
        } => (
            Payload::ChannelPart {
                session,
                channel,
                reason,
            },
            Some(session),
        ),
        InjectOp::Kick {
            session,
            channel,
            target,
            reason,
        } => (
            Payload::ChannelKick {
                session,
                channel,
                target,
                reason,
            },
            Some(session),
        ),
        InjectOp::Mode {
            session,
            channel,
            changes,
        } => (
            Payload::ChannelMode {
                session,
                channel,
                changes,
            },
            Some(session),
        ),
        InjectOp::Topic {
            session,
            channel,
            text,
        } => (
            Payload::ChannelTopic {
                session,
                channel,
                text,
            },
            Some(session),
        ),
        InjectOp::Invite {
            session,
            channel,
            target,
        } => (
            Payload::ChannelInvite {
                session,
                channel,
                target,
            },
            Some(session),
        ),
        InjectOp::Away { session, message } => {
            (Payload::UserAway { session, message }, Some(session))
        }
        InjectOp::UserMode { session, changes } => {
            (Payload::UserMode { session, changes }, Some(session))
        }
        InjectOp::HydraEnable { .. }
        | InjectOp::HydraAttach { .. }
        | InjectOp::HydraAck { .. }
        | InjectOp::HydraDetach { .. }
        | InjectOp::HydraPromote { .. }
        | InjectOp::HydraRekey { .. } => unreachable!("Hydra ops go through Node::hydra_payload"),
        InjectOp::ResumeToken { .. }
        | InjectOp::ResumeHold { .. }
        | InjectOp::ResumeTake { .. }
        | InjectOp::ResumeExpire { .. } => {
            unreachable!("resume ops go through Node::resume_payload")
        }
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
        | InjectOp::TlsFingerprint { .. } => {
            unreachable!("parity ops go through Node::parity_payload")
        }
        InjectOp::Reloaded { build, freeze_ms } => {
            (Payload::ServerReloaded { build, freeze_ms }, None)
        }
        InjectOp::P10Ops { .. } => unreachable!("P10 batches go through Node::p10_payload"),
        InjectOp::ServiceAct { act, by } => (Payload::ServiceAct { act, by }, None),
    }
}
