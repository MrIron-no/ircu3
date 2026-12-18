//! Failure limits of `OPER` and SASL. A connection is closed after
//! [`MAX_OPER_FAILURES`] failed `OPER`s or [`MAX_SASL_FAILURES`] failed SASL exchanges (that limit existed); an
//! address with
//! [`BACKOFF_AFTER`] failures backs off: its further checks fail at once, without asking the host, until the delay
//! passes.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;

use crate::authfail::{BACKOFF_AFTER, BACKOFF_BASE_MS, MAX_OPER_FAILURES, MAX_SASL_FAILURES};
use crate::commands::tests::oper::*;
use crate::sasl::AuthResult;
use crate::server::{ConnId, ServerInput, ServerOutput};

#[test]
fn oper_closes_the_connection_after_too_many_failures() {
    let mut h = H::ready(server_cfg());
    let a = h.client(2, "alice");
    for _ in 1..MAX_OPER_FAILURES {
        assert!(has(&h.ask(a, "OPER admin wrong"), " 464 alice "));
        assert!(h.server.client(a).is_some());
    }
    let lines = h.ask(a, "OPER nobody secret");
    assert!(has(&lines, " 491 alice "), "{lines:?}");
    assert!(
        has(&lines, "ERROR :Closing Link: ") && has(&lines, "Too many failed OPER attempts"),
        "{lines:?}"
    );
    assert!(h.server.client(a).is_none());
}

/// The address backs off: after `BACKOFF_AFTER` failures (from any of its connections) even the right password fails
/// (`464`, the host is not asked) until the delay passed.
#[test]
fn oper_failures_back_off_per_address() {
    let mut h = H::ready(server_cfg());
    let mut id = 10;
    let mut failures = 0;
    while failures < BACKOFF_AFTER {
        let c = h.open(id, "198.51.100.7", None);
        h.register(c, &format!("u{id}"));
        id += 1;
        for _ in 0..(MAX_OPER_FAILURES - 1).min(BACKOFF_AFTER - failures) {
            assert!(has(&h.ask(c, "OPER admin wrong"), " 464 "));
            failures += 1;
        }
    }
    let c = h.open(id, "198.51.100.7", None);
    h.register(c, "late");
    let out = h.server.handle(
        t(h.now_ms),
        ServerInput::ClientBytes {
            conn: c,
            data: b"OPER admin secret\r\n".to_vec(),
        },
    );
    assert!(
        !out.iter()
            .any(|o| matches!(o, ServerOutput::OperRequest { .. })),
        "no hashing while backing off"
    );
    h.absorb(out);
    assert!(has(&h.take(c), " 464 late "));
    // Another address is not affected.
    let other = h.client(3, "other");
    assert!(has(&h.ask(other, "OPER admin secret"), " 381 "));
    // Once the delay passed the right password works again.
    let now = h.now_ms;
    h.advance(now + BACKOFF_BASE_MS + 1);
    assert!(has(&h.ask(c, "OPER admin secret"), " 381 "));
}

/// `AUTHENTICATE PLAIN` on `conn`; the attempt the host is asked to check, if it is asked.
fn sasl_attempt(h: &mut H, conn: ConnId) -> Option<u64> {
    h.send(conn, "AUTHENTICATE PLAIN");
    let payload = BASE64.encode("\0alice\0guess");
    let out = h.server.handle(
        t(h.now_ms),
        ServerInput::ClientBytes {
            conn,
            data: format!("AUTHENTICATE {payload}\r\n").into_bytes(),
        },
    );
    let attempt = out.iter().find_map(|o| match o {
        ServerOutput::AuthRequest { attempt, .. } => Some(*attempt),
        _ => None,
    });
    h.absorb(out);
    attempt
}

fn sasl_conn(h: &mut H, id: u64, ip: &str) -> ConnId {
    let c = h.open(id, ip, None);
    h.send(c, "CAP REQ :sasl");
    h.take(c);
    c
}

#[test]
fn sasl_closes_the_connection_after_too_many_failures() {
    let mut h = H::ready(server_cfg());
    let c = sasl_conn(&mut h, 1, "192.0.2.50");
    for n in 1..=MAX_SASL_FAILURES {
        let attempt = sasl_attempt(&mut h, c).expect("asks the host");
        h.input(ServerInput::AuthResult {
            conn: c,
            attempt,
            result: AuthResult::Failure,
        });
        let lines = h.take(c);
        assert!(has(&lines, " 904 "), "{lines:?}");
        assert_eq!(
            h.server.client(c).is_some(),
            n < MAX_SASL_FAILURES,
            "after {n}: {lines:?}"
        );
        if n == MAX_SASL_FAILURES {
            assert!(has(&lines, "Too many authentication failures"), "{lines:?}");
        }
    }
}

#[test]
fn sasl_failures_back_off_per_address() {
    let mut h = H::ready(server_cfg());
    let mut id = 1;
    let mut failures = 0;
    while failures < BACKOFF_AFTER {
        let c = sasl_conn(&mut h, id, "198.51.100.8");
        id += 1;
        for _ in 0..(MAX_SASL_FAILURES - 1).min(BACKOFF_AFTER - failures) {
            let attempt = sasl_attempt(&mut h, c).expect("asks the host");
            h.input(ServerInput::AuthResult {
                conn: c,
                attempt,
                result: AuthResult::Failure,
            });
            failures += 1;
        }
    }
    let c = sasl_conn(&mut h, id, "198.51.100.8");
    assert_eq!(
        sasl_attempt(&mut h, c),
        None,
        "no verification while backing off"
    );
    assert!(has(&h.take(c), " 904 "));
    let other = sasl_conn(&mut h, id + 1, "198.51.100.9");
    assert!(
        sasl_attempt(&mut h, other).is_some(),
        "another address is asked"
    );
}
