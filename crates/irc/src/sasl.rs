//! SASL (`AUTHENTICATE`) state machine, sans-IO.
//!
//! Flow (IRCv3 SASL 3.1): the client picks a mechanism (`AUTHENTICATE PLAIN`), the server answers `AUTHENTICATE +`,
//! the client sends its base64 response in chunks of exactly [`MAX_CHUNK`] bytes, ending with a shorter chunk or with
//! `+` (which alone means an empty response). The decoded response becomes an [`AuthRequest`] tagged with an attempt
//! number; the host checks it asynchronously and feeds the [`AuthResult`] back with the same number.
//!
//! Checks, in the order of the ircu2 IRCv3 fork's `m_sasl.c`:
//! 1. no parameter → `461`;
//! 2. the `sasl` capability is not enabled → ignored silently (fork behaviour);
//! 3. already authenticated → `907`;
//! 4. parameter over 400 bytes → `905` (also ends any exchange in progress);
//! 5. `*` → `906`, ending any exchange in progress (sent even when none is);
//! 6. no exchange: an unknown mechanism → `908` + `904` (the fork sends only `908`; IRCv3 clients wait for `904`);
//!    otherwise the exchange starts;
//! 7. otherwise the parameter is a response chunk.
//!
//! Lines arriving while a request is pending (other than `*` and over-long ones) are ignored. A failed exchange may be
//! retried. Decoding failures (bad base64, malformed PLAIN, an `authzid` that differs from the `authcid`, an EXTERNAL
//! response that is not UTF-8 text without NUL) and EXTERNAL without a client certificate answer `904` without asking
//! the host. An EXTERNAL response (an authorization identity) goes to the backend, which decides.
//!
//! **One verification per connection.** Aborting a pending request (`*`, or [`SaslState::abort`]) returns its attempt
//! in [`SaslStep::cancel`]: the host should stop the verification and must still answer it with
//! [`SaslState::auth_result`] (any verdict; it is ignored). Until that answer arrives the attempt stays
//! [`SaslState::outstanding`] and a new mechanism is refused with `904`, so an `AUTHENTICATE PLAIN` / response / `*`
//! loop never has more than one verification in flight. The outstanding aborted attempt is not serialized: after a
//! restore its verdict can never arrive.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use ircu3_core::state::AccountMeta;
use serde::{Deserialize, Serialize};

use crate::line::IrcLine;
use crate::sasl_relay::{self, RelayConfig, RelayStep};

/// Longest `AUTHENTICATE` parameter; a chunk of exactly this length means more follows.
pub const MAX_CHUNK: usize = 400;
/// Longest base64 response, all chunks together. Longer responses answer `905`.
pub const MAX_PAYLOAD: usize = 2048;

const FAIL_TEXT: &str = "SASL authentication failed";

/// The `sasl` capability value and `908` list: the mechanisms the SASL backend (the policy service) offers. Empty
/// when it offers none (no backend: the capability is not offered then).
pub fn mechanisms(plain: bool, external: bool) -> &'static str {
    match (plain, external) {
        (true, true) => "PLAIN,EXTERNAL",
        (true, false) => "PLAIN",
        (false, true) => "EXTERNAL",
        (false, false) => "",
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Mechanism {
    Plain,
    External,
}

/// What the host must check.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthRequest {
    /// RFC 4616. `authzid` is empty or equal to `authcid`.
    Plain {
        authzid: String,
        authcid: String,
        password: String,
    },
    /// The client certificate's SHA-256 fingerprint as the transport reported it, and the client's response as text
    /// (the authorization identity; empty for the certificate's own account). The policy service follows GNUWorld:
    /// `<username> [<TOTP code>]`.
    External {
        cert_sha256: String,
        #[serde(default)]
        authzid: String,
    },
}

impl fmt::Debug for AuthRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthRequest::Plain {
                authzid, authcid, ..
            } => f
                .debug_struct("Plain")
                .field("authzid", authzid)
                .field("authcid", authcid)
                .field("password", &"<redacted>")
                .finish(),
            AuthRequest::External {
                cert_sha256,
                authzid,
            } => f
                .debug_struct("External")
                .field("cert_sha256", cert_sha256)
                // A TOTP code may follow the name.
                .field("authzid", &authzid.split(' ').next().unwrap_or_default())
                .finish(),
        }
    }
}

/// The host's verdict on an [`AuthRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthResult {
    Success {
        account: String,
        /// The account's id (ircu2 `acc_id`) as the backend knows it; 0 for none. The introduction carries it with
        /// the account, a login after registration its `UserAccount`.
        #[serde(default)]
        account_id: u64,
        /// The account's flags (ircu2 `acc_flags`) as the backend gives them; 0 for none. They go with the id.
        #[serde(default)]
        account_flags: u64,
        /// The account backend (services) makes the user an operator with this grant. Ignored for an
        /// `EXTERNAL` login (SASL EXTERNAL is account login only).
        #[serde(default)]
        oper: Option<ServiceOper>,
    },
    Failure,
}

/// An operator grant from the account backend with a login: a class of the signed network config and,
/// optionally, a scope narrower than the class's, as member server names. The server checks both when it applies the
/// grant (an unknown class or a name that is no member refuses the grant, not the login).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceOper {
    pub class: String,
    #[serde(default)]
    pub scope: Option<Vec<String>>,
}

/// A reply to the client, rendered with [`SaslReply::to_line`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SaslReply {
    /// `461 <nick> AUTHENTICATE :Not enough parameters`
    NeedMoreParams,
    /// `AUTHENTICATE +`: send the response.
    Continue,
    /// `900 <nick> <mask> <account> :You are now logged in as <account>`
    LoggedIn { account: String },
    /// `903 <nick> :SASL authentication successful`
    Success,
    /// `904 <nick> :SASL authentication failed`
    Fail,
    /// `904 <nick> :<text>`: a failure with the relayed services' reason, or the relay's timeout.
    FailText(String),
    /// `904 <nick> :The login server is currently disconnected.  Please excuse the inconvenience.`: no services
    /// server can be asked (the relay backend); not counted as a failed attempt.
    Disconnected,
    /// `AUTHENTICATE <data>`: a challenge the relayed services sent.
    Challenge(String),
    /// `905 <nick> :SASL message too long`
    TooLong,
    /// `906 <nick> :SASL authentication aborted`
    Aborted,
    /// `907 <nick> :You have already authenticated using SASL`
    Already,
    /// `908 <nick> <mechs> :are available SASL mechanisms`
    Mechs(String),
}

impl SaslReply {
    /// The wire line. `nick` is `*` before the client has one; `mask` (`nick!user@host`) is used by `900` only.
    pub fn to_line(&self, server: &str, nick: &str, mask: &str) -> IrcLine {
        let n = nick.to_string();
        let (command, params) = match self {
            SaslReply::Continue | SaslReply::Challenge(_) => {
                let data = match self {
                    SaslReply::Challenge(data) => data.clone(),
                    _ => "+".to_string(),
                };
                return IrcLine {
                    command: "AUTHENTICATE".to_string(),
                    params: vec![data],
                    ..IrcLine::default()
                };
            }
            SaslReply::NeedMoreParams => (
                "461",
                vec![
                    n,
                    "AUTHENTICATE".to_string(),
                    "Not enough parameters".to_string(),
                ],
            ),
            SaslReply::LoggedIn { account } => (
                "900",
                vec![
                    n,
                    mask.to_string(),
                    account.clone(),
                    format!("You are now logged in as {account}"),
                ],
            ),
            SaslReply::Success => ("903", vec![n, "SASL authentication successful".to_string()]),
            SaslReply::Fail => ("904", vec![n, FAIL_TEXT.to_string()]),
            SaslReply::FailText(text) => ("904", vec![n, text.clone()]),
            SaslReply::Disconnected => ("904", vec![n, sasl_relay::DISCONNECTED_TEXT.to_string()]),
            SaslReply::TooLong => ("905", vec![n, "SASL message too long".to_string()]),
            SaslReply::Aborted => ("906", vec![n, "SASL authentication aborted".to_string()]),
            SaslReply::Already => (
                "907",
                vec![n, "You have already authenticated using SASL".to_string()],
            ),
            SaslReply::Mechs(mechs) => (
                "908",
                vec![
                    n,
                    mechs.to_string(),
                    "are available SASL mechanisms".to_string(),
                ],
            ),
        };
        IrcLine {
            prefix: Some(server.to_string()),
            command: command.to_string(),
            params,
            ..IrcLine::default()
        }
    }
}

/// Server-wide settings: the mechanisms the SASL backend (the policy service) offers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SaslConfig {
    /// Offer `PLAIN`.
    pub plain: bool,
    /// Offer `EXTERNAL` (client certificate fingerprints).
    pub external: bool,
}

/// Per-command connection facts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SaslContext<'a> {
    /// The client has the `sasl` capability enabled.
    pub cap_enabled: bool,
    /// SHA-256 fingerprint of the client's TLS certificate, if it presented one.
    pub cert_sha256: Option<&'a str>,
}

/// Outcome of one `AUTHENTICATE` line.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SaslStep {
    pub replies: Vec<SaslReply>,
    /// Ask the host to check this; answer with [`SaslState::auth_result`] and the same attempt number.
    pub request: Option<(u64, AuthRequest)>,
    /// A pending request was aborted: stop verifying this attempt, then answer it anyway (the verdict is ignored).
    pub cancel: Option<u64>,
    /// The relay backend: pass this step of relayed exchange `attempt` to the services.
    pub relay: Option<(u64, RelayStep)>,
    /// The relay backend: relayed exchange `attempt` ended here (aborted, timed out, refused): the services' side
    /// of it can be forgotten.
    pub relay_end: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
enum Phase {
    #[default]
    Idle,
    /// Mechanism chosen, response chunks arriving.
    Collecting { mech: Mechanism, buf: String },
    /// Waiting for the host's [`AuthResult`]; `external` for an `EXTERNAL` request (its verdict grants no operator
    /// status).
    Pending {
        attempt: u64,
        #[serde(default)]
        external: bool,
    },
    /// The relay backend: exchange `attempt` is with the services; every client line goes to them as it is.
    Relay { attempt: u64 },
}

/// Per-connection SASL state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaslState {
    phase: Phase,
    last_attempt: u64,
    account: Option<String>,
    /// An aborted attempt whose verdict has not arrived yet.
    cancelled: Option<u64>,
    /// The operator grant the account backend gave with the login, held until the server applies it (at
    /// registration, or right away for a login after registration).
    #[serde(default)]
    oper: Option<ServiceOper>,
    /// The account id the backend gave with the login (0: none), held until the server replicates it.
    #[serde(default)]
    account_id: u64,
    /// The account flags the backend gave with the login (0: none), held with the id.
    #[serde(default)]
    account_flags: u64,
}

impl SaslState {
    pub fn new() -> SaslState {
        SaslState::default()
    }

    /// The account the client logged in to, once authentication succeeded.
    pub fn account(&self) -> Option<&str> {
        self.account.as_deref()
    }

    /// The user has `account` (set once, never changed), whatever gave it (this login, the services, the
    /// session a `RESUME` took): later `AUTHENTICATE`s are `907`.
    pub fn adopt_account(&mut self, account: &str) {
        self.account = Some(account.to_string());
    }

    /// Take the operator grant the login carried ([`AuthResult::Success`]), if any.
    pub fn take_oper(&mut self) -> Option<ServiceOper> {
        self.oper.take()
    }

    /// Take the account id and flags the login carried ([`AuthResult::Success`]; zero for none).
    pub fn take_account_meta(&mut self) -> AccountMeta {
        AccountMeta {
            id: std::mem::take(&mut self.account_id),
            flags: std::mem::take(&mut self.account_flags),
        }
    }

    /// The account id and flags the login carried, not taken (zero for none).
    pub fn account_meta(&self) -> AccountMeta {
        AccountMeta {
            id: self.account_id,
            flags: self.account_flags,
        }
    }

    /// An exchange has started and not finished.
    pub fn in_progress(&self) -> bool {
        self.phase != Phase::Idle
    }

    /// The attempt whose verdict the host still owes, pending or aborted.
    pub fn outstanding(&self) -> Option<u64> {
        match self.phase {
            Phase::Pending { attempt, .. } => Some(attempt),
            _ => self.cancelled,
        }
    }

    /// End any exchange in progress, e.g. when registration completes mid-exchange: `906` if one was, and the attempt
    /// to cancel if it was waiting for the host.
    pub fn abort(&mut self) -> SaslStep {
        if !self.in_progress() {
            return SaslStep::default();
        }
        let mut step = reply(vec![SaslReply::Aborted]);
        match self.phase {
            Phase::Pending { attempt, .. } => {
                self.cancelled = Some(attempt);
                step.cancel = Some(attempt);
            }
            Phase::Relay { attempt } => step.relay_end = Some(attempt),
            Phase::Idle | Phase::Collecting { .. } => {}
        }
        self.phase = Phase::Idle;
        step
    }

    /// Handle one `AUTHENTICATE` command given its parameters.
    pub fn authenticate(
        &mut self,
        params: &[String],
        ctx: &SaslContext,
        cfg: &SaslConfig,
    ) -> SaslStep {
        let Some(arg) = params.first().filter(|a| !a.is_empty()) else {
            return reply(vec![SaslReply::NeedMoreParams]);
        };
        if !ctx.cap_enabled {
            return SaslStep::default();
        }
        if self.account.is_some() {
            return reply(vec![SaslReply::Already]);
        }
        if arg.len() > MAX_CHUNK {
            let mut step = self.abort();
            step.replies = vec![SaslReply::TooLong];
            return step;
        }
        if arg == "*" {
            let mut step = self.abort();
            // Sent even when nothing was in progress (fork behaviour).
            step.replies = vec![SaslReply::Aborted];
            return step;
        }
        match &mut self.phase {
            // An aborted verification is still running: one at a time per connection.
            Phase::Idle if self.cancelled.is_some() => reply(vec![SaslReply::Fail]),
            Phase::Idle => self.start(arg, ctx, cfg),
            Phase::Pending { .. } => SaslStep::default(),
            // A relayed exchange left by a configuration change: ended.
            Phase::Relay { .. } => {
                let mut step = self.abort();
                step.replies = vec![SaslReply::Fail];
                step
            }
            Phase::Collecting { mech, buf } => {
                let mech = *mech;
                if arg != "+" {
                    if buf.len() + arg.len() > MAX_PAYLOAD {
                        self.phase = Phase::Idle;
                        return reply(vec![SaslReply::TooLong]);
                    }
                    buf.push_str(arg);
                    if arg.len() == MAX_CHUNK {
                        return SaslStep::default();
                    }
                }
                let payload = std::mem::take(buf);
                self.finish(mech, &payload, ctx)
            }
        }
    }

    /// The relayed exchange in progress, if any (the relay backend).
    pub fn relay_attempt(&self) -> Option<u64> {
        match self.phase {
            Phase::Relay { attempt } => Some(attempt),
            _ => None,
        }
    }

    /// Handle one `AUTHENTICATE` command with the relay backend, in the order of ircu2's `m_sasl`: `461`, ignored
    /// without the capability, `907`, `904` while no services server can be asked, `905` over 400 bytes (the exchange
    /// goes on), `*` aborts (`906`). Without an exchange the parameter is the mechanism: one of `relay.mechanisms`
    /// starts an exchange, another is `908` and `904`. Within one, the parameter goes to the services as it is; they
    /// do the chunking. A parameter that is not one printable word ends the exchange with `904`.
    pub fn relay_authenticate(
        &mut self,
        params: &[String],
        ctx: &SaslContext,
        relay: &RelayConfig,
    ) -> SaslStep {
        let Some(arg) = params.first().filter(|a| !a.is_empty()) else {
            return reply(vec![SaslReply::NeedMoreParams]);
        };
        if !ctx.cap_enabled {
            return SaslStep::default();
        }
        if self.account.is_some() {
            return reply(vec![SaslReply::Already]);
        }
        if !relay.available {
            let mut step = self.abort();
            step.replies = vec![SaslReply::Disconnected];
            return step;
        }
        if arg.len() > MAX_CHUNK {
            return reply(vec![SaslReply::TooLong]);
        }
        if arg == "*" {
            let mut step = self.abort();
            step.replies = vec![SaslReply::Aborted];
            return step;
        }
        match self.phase {
            Phase::Relay { attempt } => {
                if !sasl_relay::is_token(arg) {
                    self.phase = Phase::Idle;
                    return SaslStep {
                        replies: vec![SaslReply::Fail],
                        relay_end: Some(attempt),
                        ..SaslStep::default()
                    };
                }
                SaslStep {
                    relay: Some((attempt, RelayStep::Data(arg.clone()))),
                    ..SaslStep::default()
                }
            }
            Phase::Idle if self.cancelled.is_some() => reply(vec![SaslReply::Fail]),
            Phase::Idle => {
                if !sasl_relay::is_token(arg)
                    || !sasl_relay::mechanism_listed(arg, relay.mechanisms)
                {
                    return reply(vec![
                        SaslReply::Mechs(relay.mechanisms.to_string()),
                        SaslReply::Fail,
                    ]);
                }
                self.last_attempt += 1;
                self.phase = Phase::Relay {
                    attempt: self.last_attempt,
                };
                SaslStep {
                    relay: Some((
                        self.last_attempt,
                        RelayStep::Start {
                            mechanism: arg.clone(),
                        },
                    )),
                    ..SaslStep::default()
                }
            }
            // An exchange of another backend left by a configuration change: ended.
            Phase::Collecting { .. } | Phase::Pending { .. } => {
                let mut step = self.abort();
                step.replies = vec![SaslReply::Fail];
                step
            }
        }
    }

    /// The services' challenge `data` in relayed exchange `attempt`: `AUTHENTICATE <data>`. Ignored for another
    /// exchange, and when `data` is not one printable word.
    pub fn relay_challenge(&mut self, attempt: u64, data: &str) -> SaslStep {
        if self.relay_attempt() != Some(attempt) || !sasl_relay::is_token(data) {
            return SaslStep::default();
        }
        reply(vec![SaslReply::Challenge(data.to_string())])
    }

    /// The services refused relayed exchange `attempt`: `904` with their reason (cleaned), or the usual text without
    /// one.
    pub fn relay_failed(&mut self, attempt: u64, reason: &str) -> SaslStep {
        if self.relay_attempt() != Some(attempt) {
            return SaslStep::default();
        }
        self.phase = Phase::Idle;
        let fail = sasl_relay::clean_reason(reason).map_or(SaslReply::Fail, SaslReply::FailText);
        reply(vec![fail])
    }

    /// No services server can be asked for relayed exchange `attempt` any more (the border lost it, or never had
    /// one): `904 :The login server is currently disconnected…`.
    pub fn relay_lost(&mut self, attempt: u64) -> SaslStep {
        if self.relay_attempt() != Some(attempt) {
            return SaslStep::default();
        }
        self.phase = Phase::Idle;
        reply(vec![SaslReply::Disconnected])
    }

    /// The relayed exchange in progress ran past the timeout: `904 :Authentication timed out`.
    pub fn relay_timeout(&mut self) -> SaslStep {
        let Some(attempt) = self.relay_attempt() else {
            return SaslStep::default();
        };
        self.phase = Phase::Idle;
        SaslStep {
            replies: vec![SaslReply::FailText(sasl_relay::TIMEOUT_TEXT.to_string())],
            relay_end: Some(attempt),
            ..SaslStep::default()
        }
    }

    /// The services logged relayed exchange `attempt` in: it becomes a pending verification, to be answered with
    /// [`SaslState::auth_result`] (no operator grant, as for `EXTERNAL`). `false` for another exchange.
    pub fn relay_succeeded(&mut self, attempt: u64) -> bool {
        if self.relay_attempt() != Some(attempt) {
            return false;
        }
        self.phase = Phase::Pending {
            attempt,
            external: true,
        };
        true
    }

    fn start(&mut self, arg: &str, ctx: &SaslContext, cfg: &SaslConfig) -> SaslStep {
        let mech = if cfg.plain && arg.eq_ignore_ascii_case("PLAIN") {
            Mechanism::Plain
        } else if cfg.external && arg.eq_ignore_ascii_case("EXTERNAL") {
            Mechanism::External
        } else {
            return reply(vec![
                SaslReply::Mechs(mechanisms(cfg.plain, cfg.external).to_string()),
                SaslReply::Fail,
            ]);
        };
        if mech == Mechanism::External && ctx.cert_sha256.is_none() {
            return reply(vec![SaslReply::Fail]);
        }
        self.phase = Phase::Collecting {
            mech,
            buf: String::new(),
        };
        reply(vec![SaslReply::Continue])
    }

    /// The whole response arrived: decode it and issue the request, or fail.
    fn finish(&mut self, mech: Mechanism, payload: &str, ctx: &SaslContext) -> SaslStep {
        self.phase = Phase::Idle;
        let request = BASE64.decode(payload).ok().and_then(|raw| match mech {
            Mechanism::Plain => decode_plain(&raw),
            // The authorization identity: empty, or text the backend decides on.
            Mechanism::External => {
                let authzid = String::from_utf8(raw).ok().filter(|t| !t.contains('\0'))?;
                ctx.cert_sha256.map(|c| AuthRequest::External {
                    cert_sha256: c.to_string(),
                    authzid,
                })
            }
        });
        let Some(request) = request else {
            return reply(vec![SaslReply::Fail]);
        };
        self.last_attempt += 1;
        self.phase = Phase::Pending {
            attempt: self.last_attempt,
            external: mech == Mechanism::External,
        };
        SaslStep {
            replies: Vec::new(),
            request: Some((self.last_attempt, request)),
            cancel: None,
            ..SaslStep::default()
        }
    }

    /// The host's verdict for `attempt`. Stale verdicts (aborted or superseded attempts) are ignored; the verdict of
    /// an aborted attempt ends its [`SaslState::outstanding`] status.
    pub fn auth_result(&mut self, attempt: u64, result: AuthResult) -> Vec<SaslReply> {
        if self.cancelled == Some(attempt) {
            self.cancelled = None;
        }
        let Phase::Pending {
            attempt: pending,
            external,
        } = self.phase
        else {
            return Vec::new();
        };
        if pending != attempt {
            return Vec::new();
        }
        self.phase = Phase::Idle;
        match result {
            AuthResult::Success {
                account,
                account_id,
                account_flags,
                oper,
            } => {
                self.account = Some(account.clone());
                self.account_id = account_id;
                self.account_flags = account_flags;
                // Operator classes: SASL EXTERNAL is account login only.
                self.oper = oper.filter(|_| !external);
                vec![SaslReply::LoggedIn { account }, SaslReply::Success]
            }
            AuthResult::Failure => vec![SaslReply::Fail],
        }
    }
}

fn reply(replies: Vec<SaslReply>) -> SaslStep {
    SaslStep {
        replies,
        ..SaslStep::default()
    }
}

/// `authzid NUL authcid NUL password`, UTF-8, non-empty `authcid` and password, `authzid` empty or equal to `authcid`.
fn decode_plain(raw: &[u8]) -> Option<AuthRequest> {
    let text = std::str::from_utf8(raw).ok()?;
    let mut parts = text.split('\0');
    let (authzid, authcid, password) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some()
        || authcid.is_empty()
        || password.is_empty()
        || !(authzid.is_empty() || authzid == authcid)
    {
        return None;
    }
    Some(AuthRequest::Plain {
        authzid: authzid.to_string(),
        authcid: authcid.to_string(),
        password: password.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const CERT: &str = "ab12cd34";
    const ON: SaslContext<'static> = SaslContext {
        cap_enabled: true,
        cert_sha256: None,
    };
    const WITH_CERT: SaslContext<'static> = SaslContext {
        cap_enabled: true,
        cert_sha256: Some(CERT),
    };
    const PLAIN_ONLY: SaslConfig = SaslConfig {
        plain: true,
        external: false,
    };
    const EXTERNAL_ONLY: SaslConfig = SaslConfig {
        plain: false,
        external: true,
    };
    const EXT: SaslConfig = SaslConfig {
        plain: true,
        external: true,
    };

    fn auth(s: &mut SaslState, arg: &str) -> SaslStep {
        s.authenticate(&[arg.to_string()], &ON, &PLAIN_ONLY)
    }

    fn b64(raw: &[u8]) -> String {
        BASE64.encode(raw)
    }

    fn plain(authzid: &str, authcid: &str, password: &str) -> AuthRequest {
        AuthRequest::Plain {
            authzid: authzid.to_string(),
            authcid: authcid.to_string(),
            password: password.to_string(),
        }
    }

    fn only(replies: Vec<SaslReply>) -> SaslStep {
        SaslStep {
            replies,
            ..SaslStep::default()
        }
    }

    fn wire(r: &SaslReply) -> String {
        let l = r.to_line("irc.example.net", "alice", "alice!~alice@10.0.0.1");
        String::from_utf8(l.format().expect("format")).expect("utf8")
    }

    /// Runs the PLAIN exchange up to the request.
    fn plain_request(s: &mut SaslState, payload: &[u8]) -> SaslStep {
        assert_eq!(auth(s, "PLAIN"), only(vec![SaslReply::Continue]));
        auth(s, &b64(payload))
    }

    #[test]
    fn golden_numeric_text() {
        let cases = [
            (SaslReply::Continue, "AUTHENTICATE +\r\n"),
            (
                SaslReply::NeedMoreParams,
                ":irc.example.net 461 alice AUTHENTICATE :Not enough parameters\r\n",
            ),
            (
                SaslReply::LoggedIn {
                    account: "acct".to_string(),
                },
                ":irc.example.net 900 alice alice!~alice@10.0.0.1 acct :You are now logged in as acct\r\n",
            ),
            (
                SaslReply::Success,
                ":irc.example.net 903 alice :SASL authentication successful\r\n",
            ),
            (
                SaslReply::Fail,
                ":irc.example.net 904 alice :SASL authentication failed\r\n",
            ),
            (
                SaslReply::TooLong,
                ":irc.example.net 905 alice :SASL message too long\r\n",
            ),
            (
                SaslReply::Aborted,
                ":irc.example.net 906 alice :SASL authentication aborted\r\n",
            ),
            (
                SaslReply::Already,
                ":irc.example.net 907 alice :You have already authenticated using SASL\r\n",
            ),
            (
                SaslReply::Mechs("PLAIN,EXTERNAL".into()),
                ":irc.example.net 908 alice PLAIN,EXTERNAL :are available SASL mechanisms\r\n",
            ),
        ];
        for (r, text) in cases {
            assert_eq!(wire(&r), text);
        }
    }

    #[test]
    fn mechanisms_list() {
        assert_eq!(mechanisms(true, false), "PLAIN");
        assert_eq!(mechanisms(true, true), "PLAIN,EXTERNAL");
        assert_eq!(mechanisms(false, true), "EXTERNAL");
        assert_eq!(mechanisms(false, false), "");
    }

    /// A backend that offers only `EXTERNAL` (`[policy] sasl_mechanisms = ["EXTERNAL"]`): `PLAIN` is unknown.
    #[test]
    fn plain_is_unknown_unless_offered() {
        let mut s = SaslState::new();
        assert_eq!(
            s.authenticate(&["PLAIN".to_string()], &WITH_CERT, &EXTERNAL_ONLY),
            only(vec![SaslReply::Mechs("EXTERNAL".into()), SaslReply::Fail])
        );
        assert_eq!(
            s.authenticate(&["EXTERNAL".to_string()], &WITH_CERT, &EXTERNAL_ONLY),
            only(vec![SaslReply::Continue])
        );
    }

    /// The backend's account id rides on the login for the server to replicate (taken once); 0 without one.
    #[test]
    fn a_login_holds_the_account_id_and_flags() {
        let mut s = SaslState::new();
        plain_request(&mut s, b"\0alice\0pw");
        s.auth_result(
            1,
            AuthResult::Success {
                account: "alice".into(),
                account_id: 4242,
                account_flags: 6,
                oper: None,
            },
        );
        let meta = AccountMeta { id: 4242, flags: 6 };
        assert_eq!(s.account_meta(), meta);
        assert_eq!(s.take_account_meta(), meta);
        assert_eq!(s.take_account_meta(), AccountMeta::default(), "taken once");
        // An older serialized verdict without the field reads as no id.
        let old: AuthResult = serde_json::from_str(r#"{"Success":{"account":"bob"}}"#).expect("de");
        assert_eq!(
            old,
            AuthResult::Success {
                account: "bob".into(),
                account_id: 0,
                account_flags: 0,
                oper: None
            }
        );
    }

    #[test]
    fn plain_happy_path() {
        let mut s = SaslState::new();
        let step = plain_request(&mut s, b"\0alice\0hunter2");
        assert_eq!(step.replies, vec![]);
        assert_eq!(step.request, Some((1, plain("", "alice", "hunter2"))));
        assert!(s.in_progress());
        assert_eq!(
            s.auth_result(
                1,
                AuthResult::Success {
                    account: "alice".to_string(),
                    account_id: 0,
                    account_flags: 0,
                    oper: None
                }
            ),
            vec![
                SaslReply::LoggedIn {
                    account: "alice".to_string()
                },
                SaslReply::Success
            ]
        );
        assert_eq!(s.account(), Some("alice"));
        assert!(!s.in_progress());
    }

    #[test]
    fn plain_authzid_equal_authcid_accepted() {
        let mut s = SaslState::new();
        let step = plain_request(&mut s, b"alice\0alice\0pw");
        assert_eq!(step.request, Some((1, plain("alice", "alice", "pw"))));
    }

    #[test]
    fn plain_authzid_mismatch_fails() {
        let mut s = SaslState::new();
        assert_eq!(
            plain_request(&mut s, b"bob\0alice\0pw"),
            only(vec![SaslReply::Fail])
        );
        assert!(!s.in_progress());
    }

    #[test]
    fn plain_malformed_fails() {
        for raw in [
            &b"alice\0pw"[..],
            b"\0\0pw",
            b"\0alice\0",
            b"\0alice\0pw\0extra",
            b"\0al\xffice\0pw",
        ] {
            let mut s = SaslState::new();
            assert_eq!(
                plain_request(&mut s, raw),
                only(vec![SaslReply::Fail]),
                "{raw:?}"
            );
        }
    }

    #[test]
    fn mechanism_case_insensitive() {
        let mut s = SaslState::new();
        assert_eq!(auth(&mut s, "plain"), only(vec![SaslReply::Continue]));
    }

    #[test]
    fn bad_base64_fails() {
        for bad in ["!!!!", "AAA", "AA=A", "QUJD\u{e9}"] {
            let mut s = SaslState::new();
            auth(&mut s, "PLAIN");
            assert_eq!(auth(&mut s, bad), only(vec![SaslReply::Fail]), "{bad:?}");
            assert!(!s.in_progress());
        }
    }

    #[test]
    fn chunked_payload_over_400_bytes() {
        let password = "p".repeat(500);
        let payload = format!("\0alice\0{password}");
        let encoded = b64(payload.as_bytes());
        assert!(encoded.len() > MAX_CHUNK && !encoded.len().is_multiple_of(MAX_CHUNK));
        let mut s = SaslState::new();
        auth(&mut s, "PLAIN");
        let chunks: Vec<&str> = encoded
            .as_bytes()
            .chunks(MAX_CHUNK)
            .map(|c| std::str::from_utf8(c).expect("ascii"))
            .collect();
        let (last, full) = chunks.split_last().expect("chunks");
        for c in full {
            assert_eq!(auth(&mut s, c), SaslStep::default());
        }
        let step = auth(&mut s, last);
        assert_eq!(step.request, Some((1, plain("", "alice", &password))));
    }

    #[test]
    fn exact_multiple_of_400_needs_plus_terminator() {
        // 300 raw bytes encode to exactly 400 base64 bytes.
        let password = "q".repeat(300 - "\0alice\0".len());
        let payload = format!("\0alice\0{password}");
        let encoded = b64(payload.as_bytes());
        assert_eq!(encoded.len(), MAX_CHUNK);
        let mut s = SaslState::new();
        auth(&mut s, "PLAIN");
        assert_eq!(auth(&mut s, &encoded), SaslStep::default());
        let step = auth(&mut s, "+");
        assert_eq!(step.request, Some((1, plain("", "alice", &password))));
    }

    #[test]
    fn plus_alone_is_empty_response() {
        let mut s = SaslState::new();
        auth(&mut s, "PLAIN");
        assert_eq!(auth(&mut s, "+"), only(vec![SaslReply::Fail]));
    }

    #[test]
    fn chunk_over_400_is_905_and_ends_exchange() {
        let mut s = SaslState::new();
        auth(&mut s, "PLAIN");
        assert_eq!(
            auth(&mut s, &"A".repeat(401)),
            only(vec![SaslReply::TooLong])
        );
        assert!(!s.in_progress());
        // Also checked before the mechanism step.
        assert_eq!(
            auth(&mut s, &"A".repeat(401)),
            only(vec![SaslReply::TooLong])
        );
    }

    #[test]
    fn total_payload_too_long_is_905() {
        let mut s = SaslState::new();
        auth(&mut s, "PLAIN");
        let chunk = "A".repeat(MAX_CHUNK);
        for _ in 0..MAX_PAYLOAD / MAX_CHUNK {
            assert_eq!(auth(&mut s, &chunk), SaslStep::default());
        }
        assert_eq!(auth(&mut s, &chunk), only(vec![SaslReply::TooLong]));
        assert!(!s.in_progress());
    }

    #[test]
    fn abort_with_star() {
        let mut s = SaslState::new();
        auth(&mut s, "PLAIN");
        assert_eq!(auth(&mut s, "*"), only(vec![SaslReply::Aborted]));
        assert!(!s.in_progress());
        // Sent even with no exchange in progress (fork behaviour).
        assert_eq!(auth(&mut s, "*"), only(vec![SaslReply::Aborted]));
    }

    #[test]
    fn abort_while_pending_ignores_late_result() {
        let mut s = SaslState::new();
        let step = plain_request(&mut s, b"\0alice\0pw");
        let (attempt, _) = step.request.expect("request");
        assert_eq!(auth(&mut s, "*").cancel, Some(attempt));
        assert_eq!(
            s.auth_result(
                attempt,
                AuthResult::Success {
                    account: "alice".to_string(),
                    account_id: 0,
                    account_flags: 0,
                    oper: None
                }
            ),
            vec![]
        );
        assert_eq!(s.account(), None);
    }

    #[test]
    fn abort_while_pending_cancels_and_blocks_new_exchanges_until_the_verdict() {
        let mut s = SaslState::new();
        let (attempt, _) = plain_request(&mut s, b"\0alice\0pw")
            .request
            .expect("request");
        assert_eq!(
            auth(&mut s, "*"),
            SaslStep {
                replies: vec![SaslReply::Aborted],
                request: None,
                cancel: Some(attempt),
                ..SaslStep::default()
            }
        );
        assert!(!s.in_progress());
        assert_eq!(s.outstanding(), Some(attempt));
        // The aborted verification may still be running: a new exchange is refused.
        assert_eq!(auth(&mut s, "PLAIN"), only(vec![SaslReply::Fail]));
        // A second abort has nothing more to cancel.
        assert_eq!(auth(&mut s, "*"), only(vec![SaslReply::Aborted]));
        // The aborted attempt's verdict is ignored but frees the connection.
        assert_eq!(s.auth_result(attempt, AuthResult::Failure), vec![]);
        assert_eq!(s.outstanding(), None);
        assert_eq!(auth(&mut s, "PLAIN"), only(vec![SaslReply::Continue]));
    }

    #[test]
    fn abort_loop_never_has_two_verifications_outstanding() {
        let mut s = SaslState::new();
        let payload = b64(b"\0alice\0pw");
        let mut requests = 0;
        for _ in 0..50 {
            for arg in ["PLAIN", payload.as_str(), "*"] {
                requests += usize::from(auth(&mut s, arg).request.is_some());
            }
        }
        assert_eq!(requests, 1, "only the first exchange reaches the backend");
        assert_eq!(s.outstanding(), Some(1));
    }

    #[test]
    fn outstanding_verification_survives_serialization() {
        // A handover carries the aborted attempt: its verdict is still owed (reissued by the host).
        let mut s = SaslState::new();
        plain_request(&mut s, b"\0alice\0pw");
        auth(&mut s, "*");
        let back: SaslState =
            serde_json::from_str(&serde_json::to_string(&s).expect("ser")).expect("de");
        assert_eq!(back.outstanding(), Some(1));
        assert_eq!(back, s);
    }

    #[test]
    fn abort_method_for_registration() {
        let mut s = SaslState::new();
        assert_eq!(s.abort(), SaslStep::default());
        auth(&mut s, "PLAIN");
        assert_eq!(s.abort(), only(vec![SaslReply::Aborted]));
        assert!(!s.in_progress());
        let (attempt, _) = plain_request(&mut s, b"\0alice\0pw")
            .request
            .expect("request");
        assert_eq!(
            s.abort(),
            SaslStep {
                replies: vec![SaslReply::Aborted],
                request: None,
                cancel: Some(attempt),
                ..SaslStep::default()
            }
        );
        assert_eq!(s.outstanding(), Some(attempt));
    }

    #[test]
    fn lines_while_pending_are_ignored() {
        let mut s = SaslState::new();
        plain_request(&mut s, b"\0alice\0pw");
        assert_eq!(auth(&mut s, "PLAIN"), SaslStep::default());
        assert_eq!(auth(&mut s, "AAAA"), SaslStep::default());
        assert!(s.in_progress());
    }

    #[test]
    fn failure_then_retry_uses_new_attempt() {
        let mut s = SaslState::new();
        let first = plain_request(&mut s, b"\0alice\0wrong");
        assert_eq!(first.request.as_ref().map(|r| r.0), Some(1));
        assert_eq!(s.auth_result(1, AuthResult::Failure), vec![SaslReply::Fail]);
        assert!(!s.in_progress());
        let second = plain_request(&mut s, b"\0alice\0right");
        assert_eq!(second.request, Some((2, plain("", "alice", "right"))));
        // The stale attempt number does nothing.
        assert_eq!(s.auth_result(1, AuthResult::Failure), vec![]);
        assert_eq!(
            s.auth_result(
                2,
                AuthResult::Success {
                    account: "alice".to_string(),
                    account_id: 0,
                    account_flags: 0,
                    oper: None
                }
            )
            .last(),
            Some(&SaslReply::Success)
        );
    }

    #[test]
    fn result_without_request_ignored() {
        let mut s = SaslState::new();
        assert_eq!(s.auth_result(0, AuthResult::Failure), vec![]);
        assert_eq!(
            s.auth_result(
                1,
                AuthResult::Success {
                    account: "x".to_string(),
                    account_id: 0,
                    account_flags: 0,
                    oper: None
                }
            ),
            vec![]
        );
        assert_eq!(s.account(), None);
    }

    #[test]
    fn already_logged_in_is_907() {
        let mut s = SaslState::new();
        plain_request(&mut s, b"\0alice\0pw");
        s.auth_result(
            1,
            AuthResult::Success {
                account: "alice".to_string(),
                account_id: 0,
                account_flags: 0,
                oper: None,
            },
        );
        for arg in ["PLAIN", "*", "+"] {
            assert_eq!(auth(&mut s, arg), only(vec![SaslReply::Already]));
        }
    }

    #[test]
    fn unknown_mechanism_908_then_904() {
        let mut s = SaslState::new();
        assert_eq!(
            auth(&mut s, "SCRAM-SHA-256"),
            only(vec![SaslReply::Mechs("PLAIN".into()), SaslReply::Fail])
        );
        assert!(!s.in_progress());
        // EXTERNAL is unknown unless configured.
        assert_eq!(
            s.authenticate(&["EXTERNAL".to_string()], &WITH_CERT, &PLAIN_ONLY),
            only(vec![SaslReply::Mechs("PLAIN".into()), SaslReply::Fail])
        );
        assert_eq!(
            s.authenticate(&["FOO".to_string()], &WITH_CERT, &EXT),
            only(vec![
                SaslReply::Mechs("PLAIN,EXTERNAL".into()),
                SaslReply::Fail
            ])
        );
    }

    #[test]
    fn external_with_cert() {
        let mut s = SaslState::new();
        assert_eq!(
            s.authenticate(&["EXTERNAL".to_string()], &WITH_CERT, &EXT),
            only(vec![SaslReply::Continue])
        );
        let step = s.authenticate(&["+".to_string()], &WITH_CERT, &EXT);
        assert_eq!(
            step.request,
            Some((
                1,
                AuthRequest::External {
                    cert_sha256: CERT.to_string(),
                    authzid: String::new(),
                }
            ))
        );
        assert_eq!(
            s.auth_result(
                1,
                AuthResult::Success {
                    account: "carol".to_string(),
                    account_id: 0,
                    account_flags: 0,
                    oper: None
                }
            )[0],
            SaslReply::LoggedIn {
                account: "carol".to_string()
            }
        );
    }

    /// Operator classes: a login's operator grant is held for the server (taken once); an `EXTERNAL` login carries none
    /// (SASL EXTERNAL is account login only).
    #[test]
    fn a_plain_login_holds_the_operator_grant_and_external_drops_it() {
        let grant = ServiceOper {
            class: "admin".into(),
            scope: Some(vec!["hub1".into()]),
        };
        let mut s = SaslState::new();
        auth(&mut s, "PLAIN");
        let payload = BASE64.encode("\0alice\0pw");
        assert!(auth(&mut s, &payload).request.is_some());
        s.auth_result(
            1,
            AuthResult::Success {
                account: "alice".into(),
                account_id: 0,
                account_flags: 0,
                oper: Some(grant.clone()),
            },
        );
        assert_eq!(s.take_oper(), Some(grant.clone()));
        assert_eq!(s.take_oper(), None, "taken once");

        let mut s = SaslState::new();
        s.authenticate(&["EXTERNAL".to_string()], &WITH_CERT, &EXT);
        assert!(
            s.authenticate(&["+".to_string()], &WITH_CERT, &EXT)
                .request
                .is_some()
        );
        s.auth_result(
            1,
            AuthResult::Success {
                account: "carol".into(),
                account_id: 0,
                account_flags: 0,
                oper: Some(grant),
            },
        );
        assert_eq!(s.account(), Some("carol"));
        assert_eq!(s.take_oper(), None);
    }

    #[test]
    fn external_without_cert_fails() {
        let mut s = SaslState::new();
        assert_eq!(
            s.authenticate(&["EXTERNAL".to_string()], &ON, &EXT),
            only(vec![SaslReply::Fail])
        );
        assert!(!s.in_progress());
    }

    #[test]
    fn external_with_authzid_asks_the_backend() {
        // GNUWorld's EXTERNAL: `<username> [<TOTP code>]`; the backend decides.
        let mut s = SaslState::new();
        s.authenticate(&["EXTERNAL".to_string()], &WITH_CERT, &EXT);
        assert_eq!(
            s.authenticate(&[b64(b"carol 123456")], &WITH_CERT, &EXT)
                .request,
            Some((
                1,
                AuthRequest::External {
                    cert_sha256: CERT.to_string(),
                    authzid: "carol 123456".to_string(),
                }
            ))
        );
        let dbg = format!("{:?}", s);
        assert!(!dbg.contains("123456"), "{dbg}");
        let req = AuthRequest::External {
            cert_sha256: CERT.to_string(),
            authzid: "carol 123456".to_string(),
        };
        let dbg = format!("{req:?}");
        assert!(dbg.contains("carol") && !dbg.contains("123456"), "{dbg}");
        // Not text: refused without asking.
        for raw in [&b"ca\0rol"[..], b"\xff"] {
            let mut s = SaslState::new();
            s.authenticate(&["EXTERNAL".to_string()], &WITH_CERT, &EXT);
            assert_eq!(
                s.authenticate(&[b64(raw)], &WITH_CERT, &EXT),
                only(vec![SaslReply::Fail])
            );
        }
    }

    #[test]
    fn missing_param_is_461() {
        let mut s = SaslState::new();
        assert_eq!(
            s.authenticate(&[], &ON, &PLAIN_ONLY),
            only(vec![SaslReply::NeedMoreParams])
        );
        assert_eq!(auth(&mut s, ""), only(vec![SaslReply::NeedMoreParams]));
        // Checked before the capability, as in the fork.
        let off = SaslContext::default();
        assert_eq!(
            s.authenticate(&[], &off, &PLAIN_ONLY),
            only(vec![SaslReply::NeedMoreParams])
        );
    }

    #[test]
    fn without_cap_ignored() {
        let mut s = SaslState::new();
        let off = SaslContext::default();
        assert_eq!(
            s.authenticate(&["PLAIN".to_string()], &off, &PLAIN_ONLY),
            SaslStep::default()
        );
        assert!(!s.in_progress());
    }

    const RELAY: RelayConfig<'static> = RelayConfig {
        available: true,
        mechanisms: "PLAIN,EXTERNAL,SCRAM-SHA-256",
        timeout_secs: 30,
    };

    fn relay(s: &mut SaslState, arg: &str) -> SaslStep {
        s.relay_authenticate(&[arg.to_string()], &ON, &RELAY)
    }

    fn relayed(attempt: u64, step: RelayStep) -> SaslStep {
        SaslStep {
            relay: Some((attempt, step)),
            ..SaslStep::default()
        }
    }

    /// The relay backend passes the mechanism and every later parameter on as they are (ircu2's `m_sasl` does no
    /// chunking: the services do), and shows the services' challenges.
    #[test]
    fn relay_passes_every_step_on() {
        let mut s = SaslState::new();
        assert_eq!(
            relay(&mut s, "scram-sha-256"),
            relayed(
                1,
                RelayStep::Start {
                    mechanism: "scram-sha-256".into()
                }
            )
        );
        assert_eq!(s.relay_attempt(), Some(1));
        assert!(s.in_progress());
        assert_eq!(
            s.relay_challenge(1, "+"),
            only(vec![SaslReply::Challenge("+".into())])
        );
        let chunk = "A".repeat(400);
        assert_eq!(
            relay(&mut s, &chunk),
            relayed(1, RelayStep::Data(chunk.clone()))
        );
        assert_eq!(relay(&mut s, "+"), relayed(1, RelayStep::Data("+".into())));
        // Another exchange's challenge, or one that is not a word, is not shown.
        assert_eq!(s.relay_challenge(2, "+"), SaslStep::default());
        assert_eq!(s.relay_challenge(1, "a b"), SaslStep::default());
        assert!(s.relay_succeeded(1));
        assert_eq!(
            s.auth_result(
                1,
                AuthResult::Success {
                    account: "alice".into(),
                    account_id: 7,
                    account_flags: 0,
                    oper: Some(ServiceOper {
                        class: "oper".into(),
                        scope: None
                    }),
                }
            ),
            vec![
                SaslReply::LoggedIn {
                    account: "alice".into()
                },
                SaslReply::Success
            ]
        );
        assert_eq!(s.account(), Some("alice"));
        assert_eq!(s.take_account_meta().id, 7);
        assert_eq!(
            s.take_oper(),
            None,
            "a relayed login grants no operator status"
        );
        assert_eq!(relay(&mut s, "PLAIN"), only(vec![SaslReply::Already]));
    }

    /// ircu2's order: no services server is `904 :The login server is currently disconnected…` before the length and
    /// `*` checks, and ends an exchange in progress.
    #[test]
    fn relay_without_services_is_disconnected() {
        let down = RelayConfig {
            available: false,
            ..RELAY
        };
        let mut s = SaslState::new();
        for arg in ["PLAIN", "*", &"A".repeat(401)] {
            assert_eq!(
                s.relay_authenticate(&[arg.to_string()], &ON, &down),
                only(vec![SaslReply::Disconnected])
            );
        }
        relay(&mut s, "PLAIN");
        let step = s.relay_authenticate(&["+".to_string()], &ON, &down);
        assert_eq!(step.replies, vec![SaslReply::Disconnected]);
        assert_eq!(step.relay_end, Some(1));
        assert!(!s.in_progress());
        assert_eq!(
            wire(&SaslReply::Disconnected),
            ":irc.example.net 904 alice :The login server is currently disconnected.  Please excuse the \
             inconvenience.\r\n"
        );
    }

    /// `905` over 400 bytes keeps the exchange (ircu2); `*` ends it (`906`, also without one); an unknown mechanism
    /// is `908` with the offered list, then `904`; a parameter that is no printable word ends it with `904`.
    #[test]
    fn relay_checks() {
        let mut s = SaslState::new();
        assert_eq!(
            s.relay_authenticate(&[], &ON, &RELAY),
            only(vec![SaslReply::NeedMoreParams])
        );
        let off = SaslContext {
            cap_enabled: false,
            ..ON
        };
        assert_eq!(
            s.relay_authenticate(&["PLAIN".into()], &off, &RELAY),
            SaslStep::default()
        );
        assert_eq!(
            relay(&mut s, "DIGEST-MD5"),
            only(vec![
                SaslReply::Mechs("PLAIN,EXTERNAL,SCRAM-SHA-256".into()),
                SaslReply::Fail
            ])
        );
        assert_eq!(relay(&mut s, "*"), only(vec![SaslReply::Aborted]));
        relay(&mut s, "PLAIN");
        assert_eq!(
            relay(&mut s, &"A".repeat(401)),
            only(vec![SaslReply::TooLong])
        );
        assert_eq!(s.relay_attempt(), Some(1), "the exchange goes on");
        let step = relay(&mut s, "*");
        assert_eq!(step.replies, vec![SaslReply::Aborted]);
        assert_eq!(step.relay_end, Some(1));
        assert_eq!(step.cancel, None, "nothing to verify");
        relay(&mut s, "PLAIN");
        let step = s.relay_authenticate(&["a b".to_string()], &ON, &RELAY);
        assert_eq!(step.replies, vec![SaslReply::Fail]);
        assert_eq!(step.relay_end, Some(2));
        assert!(!s.in_progress());
    }

    /// The services' `NO` is `904` with their reason; a lost services server `904 …disconnected…`; the timeout
    /// `904 :Authentication timed out`; each ends the exchange, after which another may start.
    #[test]
    fn relay_endings() {
        let mut s = SaslState::new();
        relay(&mut s, "PLAIN");
        assert_eq!(
            s.relay_failed(1, "AUTHENTICATION FAILED as alice\r\n"),
            only(vec![SaslReply::FailText(
                "AUTHENTICATION FAILED as alice".into()
            )])
        );
        assert_eq!(s.relay_failed(1, "again"), SaslStep::default());
        relay(&mut s, "PLAIN");
        assert_eq!(s.relay_failed(2, ""), only(vec![SaslReply::Fail]));
        relay(&mut s, "PLAIN");
        assert_eq!(s.relay_lost(3), only(vec![SaslReply::Disconnected]));
        relay(&mut s, "PLAIN");
        let step = s.relay_timeout();
        assert_eq!(
            step.replies,
            vec![SaslReply::FailText("Authentication timed out".into())]
        );
        assert_eq!(step.relay_end, Some(4));
        assert_eq!(s.relay_timeout(), SaslStep::default());
        assert!(!s.relay_succeeded(4));
        // Registration ending the exchange tells the relay too.
        relay(&mut s, "PLAIN");
        let step = s.abort();
        assert_eq!(step.replies, vec![SaslReply::Aborted]);
        assert_eq!(step.relay_end, Some(5));
        assert_eq!(
            wire(&SaslReply::FailText("Authentication timed out".into())),
            ":irc.example.net 904 alice :Authentication timed out\r\n"
        );
        assert_eq!(
            wire(&SaslReply::Challenge("cj1h".into())),
            "AUTHENTICATE cj1h\r\n"
        );
    }

    /// A relayed exchange survives a hot reload.
    #[test]
    fn relay_exchange_survives_serialization() {
        let mut s = SaslState::new();
        relay(&mut s, "PLAIN");
        let json = serde_json::to_string(&s).expect("ser");
        let back: SaslState = serde_json::from_str(&json).expect("de");
        assert_eq!(back.relay_attempt(), Some(1));
    }

    #[test]
    fn debug_redacts_password() {
        let dbg = format!("{:?}", plain("", "alice", "hunter2"));
        assert!(!dbg.contains("hunter2"));
        assert!(dbg.contains("alice"));
    }

    #[test]
    fn serialization_keeps_partial_response() {
        let mut s = SaslState::new();
        auth(&mut s, "PLAIN");
        auth(&mut s, &"Z".repeat(MAX_CHUNK));
        let json = serde_json::to_string(&s).expect("ser");
        let mut back: SaslState = serde_json::from_str(&json).expect("de");
        assert_eq!(back, s);
        // Both continue the exchange the same way.
        assert_eq!(auth(&mut back, "+"), auth(&mut s, "+"));
    }

    proptest! {
        #[test]
        fn arbitrary_lines_never_panic(
            lines in proptest::collection::vec(
                prop_oneof![
                    Just("PLAIN".to_string()),
                    Just("EXTERNAL".to_string()),
                    Just("*".to_string()),
                    Just("+".to_string()),
                    "[A-Za-z0-9+/=]{0,410}",
                    "[ -~]{0,40}",
                ],
                0..12,
            ),
            results in proptest::collection::vec((0u64..4, any::<bool>()), 0..4),
            cap_enabled: bool,
            cert: bool,
            external: bool,
        ) {
            let ctx = SaslContext { cap_enabled, cert_sha256: cert.then_some(CERT) };
            let cfg = SaslConfig { plain: true, external };
            let mut s = SaslState::new();
            let mut last = 0u64;
            for (i, l) in lines.iter().enumerate() {
                let step = s.authenticate(std::slice::from_ref(l), &ctx, &cfg);
                if let Some((attempt, _)) = &step.request {
                    prop_assert!(*attempt > last);
                    last = *attempt;
                    prop_assert!(step.replies.is_empty());
                }
                for r in &step.replies {
                    let wire = r.to_line("irc.example.net", "*", "*!*@*").format();
                    prop_assert!(wire.is_ok());
                }
                if let Some(&(attempt, ok)) = results.get(i) {
                    let result = if ok {
                        AuthResult::Success { account: "acct".to_string(), account_id: 0, account_flags: 0, oper: None }
                    } else {
                        AuthResult::Failure
                    };
                    s.auth_result(attempt, result);
                }
            }
        }

        #[test]
        fn any_plain_credentials_roundtrip(
            authcid in "[^\0]{1,60}",
            password in "[^\0]{1,200}",
            same_authzid: bool,
        ) {
            let authzid = if same_authzid { authcid.clone() } else { String::new() };
            let encoded = b64(format!("{authzid}\0{authcid}\0{password}").as_bytes());
            let mut s = SaslState::new();
            auth(&mut s, "PLAIN");
            let mut step = SaslStep::default();
            for c in encoded.as_bytes().chunks(MAX_CHUNK) {
                step = auth(&mut s, std::str::from_utf8(c).expect("ascii"));
            }
            if encoded.len().is_multiple_of(MAX_CHUNK) {
                step = auth(&mut s, "+");
            }
            prop_assert_eq!(step.request, Some((1, plain(&authzid, &authcid, &password))));
        }
    }
}
