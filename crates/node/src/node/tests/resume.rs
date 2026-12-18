//! Resume in the node (resume.md): the inject ops, their validation, the generation
//! stamped into them, and the hold, take and expiry through a 3-hub mesh.

use ircu3_core::event::Payload;
use ircu3_core::ids::Generation;

use super::hydra::{configured_mesh, hinject, refused, register};
use super::*;
use crate::node::ResumeRefusal;

const OLD: [u8; 32] = [0x11; 32];
const NEW: [u8; 32] = [0x22; 32];

fn token(s: u8, hash: Option<[u8; 32]>) -> InjectOp {
    InjectOp::ResumeToken {
        session: sid(s),
        token_hash: hash,
        tls: true,
        hold_ms: 60_000,
    }
}

fn hold(s: u8, until_ms: u64) -> InjectOp {
    InjectOp::ResumeHold {
        session: sid(s),
        until_ms,
        quit: "Connection closed".into(),
        away: Some("brb".into()),
    }
}

fn take(s: u8, old: [u8; 32]) -> InjectOp {
    InjectOp::ResumeTake {
        session: sid(s),
        old_hash: old,
        token_hash: NEW,
        tls: false,
    }
}

fn expire(s: u8) -> InjectOp {
    InjectOp::ResumeExpire {
        session: sid(s),
        reason: "Connection closed".into(),
    }
}

/// Injects `op` at node `at` at test time `ms` and delivers everything.
fn inject_at(m: &mut Mesh, at: usize, req: u64, ms: u64, op: InjectOp) -> Vec<Output> {
    let out = m.nodes[at].handle(
        t(ms),
        Input::Inject {
            request: RequestId(req),
            op,
        },
    );
    m.absorb(at, out.clone());
    m.run();
    out
}

/// alice (sid 1) on hub1 with resume token `OLD`.
fn resumable_mesh() -> Mesh {
    let mut m = configured_mesh();
    register(&mut m, 0, 1, "alice", None);
    let out = hinject(&mut m, 0, 20, token(1, Some(OLD)));
    assert_eq!(refused(&out), None);
    assert_eq!(created_event(&out).session, Some((sid(1), Generation(0))));
    for n in &m.nodes {
        assert_eq!(
            n.state().users[&sid(1)]
                .resume
                .as_ref()
                .map(|r| r.token_hash),
            Some(OLD)
        );
    }
    m
}

#[test]
fn validation_refusals() {
    let mut m = resumable_mesh();
    let cases: Vec<(&str, usize, InjectOp, ResumeRefusal)> = vec![
        (
            "token for an unknown session",
            0,
            token(9, Some(OLD)),
            ResumeRefusal::UnknownSession,
        ),
        (
            "token from another server",
            1,
            token(1, Some(NEW)),
            ResumeRefusal::NotOwner,
        ),
        (
            "hold from another server",
            1,
            hold(1, u64::MAX),
            ResumeRefusal::NotOwner,
        ),
        (
            "take with a wrong token",
            1,
            take(1, NEW),
            ResumeRefusal::TokenMismatch,
        ),
        (
            "expire of a live session",
            1,
            expire(1),
            ResumeRefusal::NotHeld,
        ),
    ];
    for (what, at, op, want) in cases {
        let out = hinject(&mut m, at, 30, op);
        assert_eq!(refused(&out), Some(want.to_string()), "{what}");
    }
    register(&mut m, 0, 2, "bob", None);
    assert_eq!(
        refused(&hinject(&mut m, 0, 31, hold(2, u64::MAX))),
        Some(ResumeRefusal::NotResumable.to_string())
    );
    assert_eq!(
        refused(&hinject(&mut m, 1, 32, take(2, OLD))),
        Some(ResumeRefusal::NotResumable.to_string())
    );
}

/// Hold on hub1, then a take on hub2 before the deadline: every node moves the session to hub2 at generation 1, with
/// the away restored.
#[test]
fn hold_then_take_on_another_server() {
    let mut m = resumable_mesh();
    let until = T0 + 60_000;
    assert_eq!(refused(&hinject(&mut m, 0, 40, hold(1, until))), None);
    assert_eq!(
        refused(&hinject(&mut m, 0, 41, hold(1, until))),
        Some(ResumeRefusal::AlreadyHeld.to_string())
    );
    assert_eq!(
        refused(&hinject(&mut m, 0, 42, token(1, Some(NEW)))),
        Some(ResumeRefusal::AlreadyHeld.to_string())
    );
    for n in &m.nodes {
        let u = &n.state().users[&sid(1)];
        assert_eq!(u.away.as_deref(), Some("brb"));
        assert!(u.resume.as_ref().is_some_and(|r| r.held.is_some()));
    }
    let out = inject_at(&mut m, 1, 43, 5_000, take(1, OLD));
    assert_eq!(refused(&out), None);
    let e = created_event(&out);
    assert_eq!(e.session, Some((sid(1), Generation(0))));
    for n in &m.nodes {
        let u = &n.state().users[&sid(1)];
        assert_eq!(u.owner, origin(2));
        assert_eq!(u.generation, Generation(1));
        assert_eq!(u.away, None);
        assert_eq!(
            u.resume.as_ref().map(|r| (r.token_hash, r.held.is_some())),
            Some((NEW, false))
        );
    }
    // The old token is gone; a second take with it is refused.
    assert_eq!(
        refused(&inject_at(&mut m, 2, 44, 5_000, take(1, OLD))),
        Some(ResumeRefusal::TokenMismatch.to_string())
    );
}

/// The deadline: a take after it is refused, an expiry before it too; after it any server may expire the session.
#[test]
fn expiry_after_the_deadline_from_any_server() {
    let mut m = resumable_mesh();
    let until = T0 + 10_000;
    assert_eq!(refused(&hinject(&mut m, 0, 50, hold(1, until))), None);
    assert_eq!(
        refused(&inject_at(&mut m, 2, 51, 9_000, expire(1))),
        Some(ResumeRefusal::NotExpired.to_string())
    );
    assert_eq!(
        refused(&inject_at(&mut m, 1, 52, 10_000, take(1, OLD))),
        Some(ResumeRefusal::Expired.to_string())
    );
    let out = inject_at(&mut m, 2, 53, 10_000, expire(1));
    assert_eq!(refused(&out), None);
    assert!(matches!(
        created_event(&out).payload,
        Payload::ResumeExpire { .. }
    ));
    for n in &m.nodes {
        assert!(!n.state().users.contains_key(&sid(1)));
    }
}
