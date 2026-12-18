//! Resume in the node (resume.md): the inject ops' validation. Like the Hydra ops they are checked
//! against the node's current state as `apply_resume` will check them; `apply` keeps the last word (an event ordered
//! before may change the session, and the deadline is checked against the event's stamp).

use ircu3_core::apply_resume;
use ircu3_core::event::Payload;
use ircu3_core::ids::SessionId;

use super::Node;
use crate::io::InjectOp;

/// Why the node refused a resume inject op (`Output::Refused` carries its text).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ResumeRefusal {
    #[error("unknown session")]
    UnknownSession,
    #[error("not the session owner")]
    NotOwner,
    #[error("not resumable")]
    NotResumable,
    #[error("already held")]
    AlreadyHeld,
    #[error("not held")]
    NotHeld,
    #[error("token mismatch")]
    TokenMismatch,
    #[error("hold expired")]
    Expired,
    #[error("hold not expired")]
    NotExpired,
}

/// The resume inject ops (`InjectOp::Resume*`).
pub(super) fn is_resume_op(op: &InjectOp) -> bool {
    matches!(
        op,
        InjectOp::ResumeToken { .. }
            | InjectOp::ResumeHold { .. }
            | InjectOp::ResumeTake { .. }
            | InjectOp::ResumeExpire { .. }
    )
}

impl Node {
    /// The payload of a resume inject op, checked against the current state and the node's wall clock: `ResumeToken`
    /// and `ResumeHold` only by the owner's server, `ResumeTake` with the current token hash before the hold's
    /// deadline, `ResumeExpire` of a held session after it.
    pub(super) fn resume_payload(
        &self,
        op: InjectOp,
    ) -> Result<(Payload, SessionId), ResumeRefusal> {
        let state = self.log.state();
        let session = match &op {
            InjectOp::ResumeToken { session, .. }
            | InjectOp::ResumeHold { session, .. }
            | InjectOp::ResumeTake { session, .. }
            | InjectOp::ResumeExpire { session, .. } => *session,
            _ => unreachable!("is_resume_op checked"),
        };
        let user = state
            .users
            .get(&session)
            .ok_or(ResumeRefusal::UnknownSession)?;
        let owner = user.owner.server == self.me.server;
        let held = apply_resume::held(user);
        let now = self.now.wall_ms;
        let payload = match op {
            InjectOp::ResumeToken {
                session,
                token_hash,
                tls,
                hold_ms,
            } => {
                if !owner {
                    return Err(ResumeRefusal::NotOwner);
                }
                if held.is_some() {
                    return Err(ResumeRefusal::AlreadyHeld);
                }
                Payload::ResumeToken {
                    session,
                    token_hash,
                    tls,
                    hold_ms,
                }
            }
            InjectOp::ResumeHold {
                session,
                until_ms,
                quit,
                away,
            } => {
                if !owner {
                    return Err(ResumeRefusal::NotOwner);
                }
                if user.resume.is_none() {
                    return Err(ResumeRefusal::NotResumable);
                }
                if held.is_some() {
                    return Err(ResumeRefusal::AlreadyHeld);
                }
                Payload::ResumeHold {
                    session,
                    until_ms,
                    quit,
                    away,
                }
            }
            InjectOp::ResumeTake {
                session,
                old_hash,
                token_hash,
                tls,
            } => {
                let r = user.resume.as_ref().ok_or(ResumeRefusal::NotResumable)?;
                if r.token_hash != old_hash {
                    return Err(ResumeRefusal::TokenMismatch);
                }
                if held.is_some_and(|h| now >= h.until_ms) {
                    return Err(ResumeRefusal::Expired);
                }
                Payload::ResumeTake {
                    session,
                    old_hash,
                    token_hash,
                    tls,
                }
            }
            InjectOp::ResumeExpire { session, reason } => {
                let h = held.ok_or(ResumeRefusal::NotHeld)?;
                if now < h.until_ms {
                    return Err(ResumeRefusal::NotExpired);
                }
                Payload::ResumeExpire { session, reason }
            }
            _ => unreachable!("is_resume_op checked"),
        };
        Ok((payload, session))
    }
}
