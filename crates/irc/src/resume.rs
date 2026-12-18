//! Resume's client protocol pieces that need no server state (resume.md, spec `draft/resume-0.6` as the vendor cap
//! `undernet.org/resume`): tokens, the `FAIL RESUME`/`FAIL BRB` codes and the `RESUME`/`BRB` lines. The server side
//! (token issue, holds, takes, expiry, replay) is `server/resume.rs`; `RESUME` before registration is `crate::conn`.
//!
//! **Tokens.** 64 lowercase hex digits: a keyed blake3 PRF over `(context, origin, counter)` under the server's secret
//! seed (the Hydra token seed, [`HydraSeed`]). Only `blake3(token)` ([`token_hash`]) is replicated
//! (`ResumeState::token_hash`). A token names no session: [`find_session`] hashes the presented token once and
//! compares the hash with every resumable session's in constant time.

use ircu3_core::encoding::encode;
use ircu3_core::ids::{OriginId, SessionId};
use ircu3_core::state::State;
use subtle::ConstantTimeEq;

use crate::hydra::HydraSeed;
use crate::line::IrcLine;
use crate::numeric;

/// The client command and server message `RESUME`.
pub const COMMAND: &str = "RESUME";
/// The client command and server message `BRB`.
pub const BRB: &str = "BRB";
/// Domain separation of the token PRF input.
const TOKEN_CONTEXT: &str = "ircu3 resume token v1";
/// Longest token accepted from a client (a minted one is 64 bytes); longer ones are invalid without hashing.
pub const MAX_TOKEN_BYTES: usize = 256;

/// The `counter`-th resume token this server's `origin` issues.
pub fn mint_token(seed: &HydraSeed, origin: OriginId, counter: u64) -> String {
    let input = encode(&(TOKEN_CONTEXT, origin, counter));
    blake3::keyed_hash(&seed.0, &input).to_hex().to_string()
}

/// The hash a token is replicated as.
pub fn token_hash(token: &str) -> [u8; 32] {
    *blake3::hash(token.as_bytes()).as_bytes()
}

/// The resumable session whose current token is `token`: the token's hash compared in constant time with every
/// resumable session's (the scan does not stop at a match).
pub fn find_session(state: &State, token: &str) -> Option<SessionId> {
    if token.is_empty() || token.len() > MAX_TOKEN_BYTES {
        return None;
    }
    let hash = token_hash(token);
    let mut found = None;
    for (sid, user) in &state.users {
        if let Some(r) = &user.resume
            && bool::from(hash.ct_eq(&r.token_hash))
        {
            found = Some(*sid);
        }
    }
    found
}

/// The codes of `FAIL RESUME <code>` and `FAIL BRB <code>` (the spec's tables).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailCode {
    InvalidToken,
    RegistrationIsCompleted,
    SaslFirst,
    CannotResume,
    CannotBrb,
}

impl FailCode {
    pub fn as_str(self) -> &'static str {
        match self {
            FailCode::InvalidToken => "INVALID_TOKEN",
            FailCode::RegistrationIsCompleted => "REGISTRATION_IS_COMPLETED",
            FailCode::SaslFirst => "SASL_FIRST",
            FailCode::CannotResume => "CANNOT_RESUME",
            FailCode::CannotBrb => "CANNOT_BRB",
        }
    }

    /// The command the code belongs to.
    fn command(self) -> &'static str {
        match self {
            FailCode::CannotBrb => BRB,
            _ => COMMAND,
        }
    }
}

/// Why `CANNOT_RESUME` (the spec's "for a different reason described here") or `CANNOT_BRB`.
pub mod why {
    pub const NO_CAP: &str = "the undernet.org/resume capability is required";
    pub const UNAVAILABLE: &str = "resume is not available on this network";
    pub const REGISTERING: &str = "registration is already in progress";
    pub const IN_PROGRESS: &str = "a resume is already in progress";
    pub const TOO_MANY_ATTEMPTS: &str = "too many attempts";
    pub const INSECURE: &str = "the session was not connected with TLS";
    /// A plaintext connection may not take over a session on TLS.
    pub const SECURE: &str = "the session is connected with TLS";
    /// An operator's session needs SASL as its account, which a session without one cannot give.
    pub const OPER_ACCOUNT: &str = "an operator's session without an account cannot be resumed";
    pub const REFUSED: &str = "the network refused it, try again";
    pub const BRB_UNSUPPORTED: &str = "BRB is not supported";
    pub const BRB_UNAVAILABLE: &str = "BRB is unavailable at this time";
}

/// `:<server> FAIL RESUME|BRB <code> :<description>`, with the spec's texts (`why` completes `CANNOT_RESUME` and is
/// `CANNOT_BRB`'s whole text).
pub fn fail(server: &str, code: FailCode, why: &str) -> IrcLine {
    let text = match code {
        FailCode::InvalidToken => "Cannot resume connection, token is not valid".to_string(),
        FailCode::RegistrationIsCompleted => {
            "Cannot resume connection, connection registration has completed".to_string()
        }
        FailCode::SaslFirst => "Cannot resume connection, authenticate with SASL first".to_string(),
        FailCode::CannotResume => format!("Cannot resume connection, {why}"),
        FailCode::CannotBrb => why.to_string(),
    };
    let mut line = IrcLine {
        prefix: Some(server.to_string()),
        command: "FAIL".to_string(),
        params: vec![code.command().to_string(), code.as_str().to_string()],
        ..IrcLine::default()
    };
    numeric::push_text(&mut line, &text);
    line
}

/// `:<server> RESUME TOKEN <token>`.
pub fn token_line(server: &str, token: &str) -> IrcLine {
    line(server, COMMAND, &["TOKEN", token])
}

/// `:<server> RESUME SUCCESS <oldnick>`.
pub fn success_line(server: &str, nick: &str) -> IrcLine {
    line(server, COMMAND, &["SUCCESS", nick])
}

/// `:<server> BRB <timeout>`.
pub fn brb_line(server: &str, secs: u64) -> IrcLine {
    line(server, BRB, &[&secs.to_string()])
}

fn line(server: &str, command: &str, params: &[&str]) -> IrcLine {
    IrcLine {
        prefix: Some(server.to_string()),
        command: command.to_string(),
        params: params.iter().map(|p| (*p).to_string()).collect(),
        ..IrcLine::default()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use ircu3_core::hlc::Stamp;
    use ircu3_core::ids::{Generation, Incarnation, ServerId};
    use ircu3_core::state::{ResumeState, User};

    use super::*;

    fn origin() -> OriginId {
        OriginId {
            server: ServerId(1),
            incarnation: Incarnation(7),
        }
    }

    fn wire(l: IrcLine) -> String {
        String::from_utf8(l.format().expect("format")).expect("utf8")
    }

    #[test]
    fn tokens_are_keyed_distinct_and_opaque() {
        let seed = HydraSeed([3; 32]);
        let t = mint_token(&seed, origin(), 0);
        assert_eq!(t.len(), 64);
        assert!(t.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert_eq!(t, mint_token(&seed, origin(), 0));
        assert_ne!(t, mint_token(&seed, origin(), 1));
        assert_ne!(t, mint_token(&HydraSeed([4; 32]), origin(), 0));
        assert_ne!(
            t,
            crate::hydra::mint_token(&seed, origin(), SessionId(0), Generation(0), 0)[2..]
        );
    }

    #[test]
    fn find_session_by_hash() {
        let mut st = State::new();
        let user = |hash: Option<[u8; 32]>| User {
            nick: "n".into(),
            ident: "i".into(),
            host: "h".into(),
            owner: origin(),
            generation: Generation(0),
            realname: String::new(),
            account: None,
            away: None,
            channels: BTreeSet::new(),
            invisible: false,
            nick_ts: Stamp::ZERO,
            hydra: None,
            ip: String::new(),
            umodes: Default::default(),
            oper: None,
            silence: Vec::new(),
            resume: hash.map(|token_hash| ResumeState {
                token_hash,
                tls: true,
                hold_ms: 1,
                held: None,
            }),
            bot: false,
            account_meta: Default::default(),
            connected_ms: 0,
        };
        st.users.insert(SessionId(1), user(Some(token_hash("a"))));
        st.users.insert(SessionId(2), user(Some(token_hash("b"))));
        st.users.insert(SessionId(3), user(None));
        assert_eq!(find_session(&st, "a"), Some(SessionId(1)));
        assert_eq!(find_session(&st, "b"), Some(SessionId(2)));
        assert_eq!(find_session(&st, "c"), None);
        assert_eq!(find_session(&st, ""), None);
        assert_eq!(find_session(&st, &"a".repeat(MAX_TOKEN_BYTES + 1)), None);
    }

    #[test]
    fn lines_have_the_spec_texts() {
        assert_eq!(
            wire(fail("srv", FailCode::InvalidToken, "")),
            ":srv FAIL RESUME INVALID_TOKEN :Cannot resume connection, token is not valid\r\n"
        );
        assert_eq!(
            wire(fail("srv", FailCode::RegistrationIsCompleted, "")),
            ":srv FAIL RESUME REGISTRATION_IS_COMPLETED :Cannot resume connection, connection registration has completed\r\n"
        );
        assert_eq!(
            wire(fail("srv", FailCode::SaslFirst, "")),
            ":srv FAIL RESUME SASL_FIRST :Cannot resume connection, authenticate with SASL first\r\n"
        );
        assert_eq!(
            wire(fail("srv", FailCode::CannotResume, why::INSECURE)),
            ":srv FAIL RESUME CANNOT_RESUME :Cannot resume connection, the session was not connected with TLS\r\n"
        );
        assert_eq!(
            wire(fail("srv", FailCode::CannotBrb, why::BRB_UNSUPPORTED)),
            ":srv FAIL BRB CANNOT_BRB :BRB is not supported\r\n"
        );
        assert_eq!(wire(token_line("srv", "abc")), ":srv RESUME TOKEN abc\r\n");
        assert_eq!(
            wire(success_line("srv", "dan")),
            ":srv RESUME SUCCESS dan\r\n"
        );
        assert_eq!(wire(brb_line("srv", 60)), ":srv BRB 60\r\n");
    }
}
