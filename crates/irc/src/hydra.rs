//! Hydra's client protocol pieces that need no server state (hydra.md; the IRCv3 draft `draft/hydra`, offered as
//! `undernet.org/hydra`): attach tokens, the `FAIL HYDRA` codes and the `HYDRA` lines. The server side (roles, attach, handoff, lease) is `server/hydra.rs`.
//!
//! **Tokens.** A token is `<generation>.<64 hex digits>`: the generation it was issued for, then 32 bytes of a keyed
//! blake3 PRF over `(origin, session, generation, counter)` under this server's secret seed ([`HydraSeed`], filled
//! from the OS by the host and carried over a hot reload). Only `blake3(token)` ([`token_hash`]) is replicated
//! (`HydraSession::token_hash`); an attach compares hashes in constant time ([`token_matches`]). The generation prefix
//! tells a token of an earlier generation (`STALE_TOKEN`) from a wrong one (`INVALID_TOKEN`); it is covered by the
//! hash, so it cannot be altered.

use std::collections::BTreeSet;
use std::fmt;

use ircu3_core::encoding::{canonical_hash, encode};
use ircu3_core::ids::{Generation, OriginId, ServerId, SessionId};
use ircu3_core::netconfig::{NetConfig, NetRole};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::caps::{Cap, CapNegotiator};
use crate::line::IrcLine;
use crate::numeric;

/// The command and the `FAIL` command name.
pub const COMMAND: &str = "HYDRA";
/// Domain separation of the token PRF input.
const TOKEN_CONTEXT: &str = "ircu3 hydra attach token v1";

/// The host's secret PRF key for attach tokens. Debug never shows it. All zeros until the host sets one (tests and
/// the simulator may leave it so; `ircd` fills it from the OS at startup).
#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HydraSeed(pub [u8; 32]);

impl HydraSeed {
    /// The seed was never set (all zeros).
    pub fn is_unset(&self) -> bool {
        self.0 == [0; 32]
    }
}

impl fmt::Debug for HydraSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HydraSeed(<redacted>)")
    }
}

/// The `counter`-th token this server issues for `session` in `generation`.
pub fn mint_token(
    seed: &HydraSeed,
    origin: OriginId,
    session: SessionId,
    generation: Generation,
    counter: u64,
) -> String {
    let input = encode(&(TOKEN_CONTEXT, origin, session, generation, counter));
    let mac = blake3::keyed_hash(&seed.0, &input);
    format!("{}.{}", generation.0, mac.to_hex())
}

/// The hash a token is replicated as.
pub fn token_hash(token: &str) -> [u8; 32] {
    *blake3::hash(token.as_bytes()).as_bytes()
}

/// The generation a well-formed token names (`<decimal>.<64 lowercase hex digits>`); `None` if malformed.
pub fn token_generation(token: &str) -> Option<u32> {
    let (generation, mac) = token.split_once('.')?;
    let ok = !generation.is_empty()
        && generation.len() <= 10
        && generation.bytes().all(|b| b.is_ascii_digit())
        && mac.len() == 64
        && mac.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if !ok {
        return None;
    }
    generation.parse().ok()
}

/// `token` hashes to `hash`, compared in constant time.
pub fn token_matches(token: &str, hash: &[u8; 32]) -> bool {
    token_hash(token).ct_eq(hash).into()
}

/// What a token presented for a session at `generation` with replicated hash `hash` is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenCheck {
    Valid,
    /// A well-formed token of an earlier generation.
    Stale,
    /// A well-formed token of a later generation than this server's state shows: the session was promoted on a
    /// branch this server has not merged yet (it is cut off, or behind). Not verifiable here (`NOT_REACHABLE`).
    Later,
    /// Malformed, or of the current generation but not the current token.
    Invalid,
}

pub fn check_token(token: &str, generation: Generation, hash: &[u8; 32]) -> TokenCheck {
    match token_generation(token) {
        Some(g) if g < generation.0 => TokenCheck::Stale,
        Some(g) if g > generation.0 => TokenCheck::Later,
        Some(_) if token_matches(token, hash) => TokenCheck::Valid,
        _ => TokenCheck::Invalid,
    }
}

/// The most servers one `HYDRA SERVERS` advice lists.
pub const MAX_ADVISED_SERVERS: usize = 5;

/// Domain separation of the advice's rendezvous hash.
const ADVICE_CONTEXT: &str = "ircu3 hydra servers advice v1";

/// The `HYDRA SERVERS` advice for `session` (hydra.md "HYDRA SERVERS advice"): the public client addresses
/// (`NetMember::client_address`) of at most [`MAX_ADVISED_SERVERS`] servers a standby of it should attach to, best
/// first. Candidates are the members of `net` in `reachable` (the primary's server's visible servers on its current
/// side) that have a client address, are not `owner` and not in `attached` (servers already holding an attachment of
/// the session). Order: fewest uplinks shared with `domain` (the session's domain, or the owner's uplinks when it is
/// empty: a standby whose uplinks are independent of the primary's survives the failure that would migrate it), then
/// leaves before hubs, then the highest rendezvous weight `blake3(context, session, server)` (spreads sessions over
/// equal candidates), then the lowest server id. Deterministic for a given state; never a server name.
pub fn advise(
    net: &NetConfig,
    session: SessionId,
    owner: ServerId,
    domain: &BTreeSet<ServerId>,
    attached: &BTreeSet<ServerId>,
    reachable: &BTreeSet<ServerId>,
) -> Vec<String> {
    let reference = if domain.is_empty() {
        net.uplinks(owner)
    } else {
        domain.clone()
    };
    let mut candidates: Vec<_> = net
        .members
        .iter()
        .filter(|m| m.id != owner && !attached.contains(&m.id) && reachable.contains(&m.id))
        // A service member takes no clients (service-members.md; its config has no client address either).
        .filter(|m| m.role != NetRole::Service)
        .filter_map(|m| {
            let address = m.client_address.as_deref()?;
            let shared = net.uplinks(m.id).intersection(&reference).count();
            let hub = m.role == NetRole::Hub;
            let weight = canonical_hash(&(ADVICE_CONTEXT, session, m.id));
            Some(((shared, hub, std::cmp::Reverse(weight), m.id), address))
        })
        .collect();
    candidates.sort();
    candidates
        .into_iter()
        .take(MAX_ADVISED_SERVERS)
        .map(|(_, a)| a.to_string())
        .collect()
}

/// The codes of `FAIL HYDRA <code>` (IRCv3 standard replies).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FailCode {
    /// The `undernet.org/hydra`, `message-tags` and `echo-message` caps are all needed (the first is offered only over
    /// TLS): message ids let a client deduplicate across its connections, and the echo on every connection tells it
    /// after a failover whether its last message took effect.
    NeedCaps,
    /// No SASL account (at registration, or for `ATTACH`).
    AccountRequired,
    /// No signed network config, or the node is halted.
    Unavailable,
    /// Missing or malformed parameters.
    InvalidParams,
    /// An unknown `HYDRA` subcommand.
    UnknownSubcommand,
    /// The session is not a Hydra session.
    NotEnabled,
    /// A primary-only subcommand from a standby.
    NotPrimary,
    /// `ATTACH` names no visible Hydra session.
    UnknownSession,
    AccountMismatch,
    IpMismatch,
    /// The token is not the session's current one.
    InvalidToken,
    /// The token is of an earlier generation (the session was promoted since).
    StaleToken,
    /// `ATTACH` (same account) on a server that cannot reach the session's current generation now: the token is of
    /// a later generation than this server's state shows, or the session is unknown here while this server does not
    /// see the whole network (cut off by a split, or behind). Try another server, or this one later. At registration:
    /// this server reaches none of the hubs a session started here would depend on.
    NotReachable,
    /// `ATTACH` on the server that holds the primary.
    PrimaryServer,
    /// The session already has an attachment on this server.
    AlreadyAttached,
    TooManyStandbys,
    /// At registration: the account has the most Hydra sessions it may have.
    TooManySessions,
    /// Too many attach attempts for the account on this server.
    RateLimited,
    /// `HANDOFF` names no attachment of the session.
    UnknownAttachment,
    /// `HANDOFF` to a standby the owner has not acknowledged in this generation, or on a server not visible. At
    /// registration: this server cannot host a Hydra session (no signed network config, or no hub uplink in it).
    NotEligible,
    /// `HANDOFF` without an eligible standby.
    NoStandby,
    /// A second `ATTACH` on one connection.
    AlreadyAttaching,
    /// The network refused for another reason, or is not ready: try again later.
    TryAgain,
}

impl FailCode {
    pub fn as_str(self) -> &'static str {
        match self {
            FailCode::NeedCaps => "NEED_CAPS",
            FailCode::AccountRequired => "ACCOUNT_REQUIRED",
            FailCode::Unavailable => "UNAVAILABLE",
            FailCode::InvalidParams => "INVALID_PARAMS",
            FailCode::UnknownSubcommand => "UNKNOWN_SUBCOMMAND",
            FailCode::NotEnabled => "NOT_ENABLED",
            FailCode::NotPrimary => "NOT_PRIMARY",
            FailCode::UnknownSession => "UNKNOWN_SESSION",
            FailCode::AccountMismatch => "ACCOUNT_MISMATCH",
            FailCode::IpMismatch => "IP_MISMATCH",
            FailCode::InvalidToken => "INVALID_TOKEN",
            FailCode::StaleToken => "STALE_TOKEN",
            FailCode::NotReachable => "NOT_REACHABLE",
            FailCode::PrimaryServer => "PRIMARY_SERVER",
            FailCode::AlreadyAttached => "ALREADY_ATTACHED",
            FailCode::TooManyStandbys => "TOO_MANY_STANDBYS",
            FailCode::TooManySessions => "TOO_MANY_SESSIONS",
            FailCode::RateLimited => "RATE_LIMITED",
            FailCode::UnknownAttachment => "UNKNOWN_ATTACHMENT",
            FailCode::NotEligible => "NOT_ELIGIBLE",
            FailCode::NoStandby => "NO_STANDBY",
            FailCode::AlreadyAttaching => "ALREADY_ATTACHING",
            FailCode::TryAgain => "TRY_AGAIN",
        }
    }

    /// The human-readable description.
    pub fn description(self) -> &'static str {
        match self {
            FailCode::NeedCaps => {
                "The undernet.org/hydra, message-tags and echo-message capabilities are required"
            }
            FailCode::AccountRequired => "You must be logged in with SASL",
            FailCode::Unavailable => "Hydra is not available on this network",
            FailCode::InvalidParams => "Invalid parameters",
            FailCode::UnknownSubcommand => "Unknown HYDRA subcommand",
            FailCode::NotEnabled => "This session is not a Hydra session",
            FailCode::NotPrimary => "Only the primary connection may do this",
            FailCode::UnknownSession => "No such Hydra session",
            FailCode::AccountMismatch => "The session belongs to another account",
            FailCode::IpMismatch => "The session belongs to another address",
            FailCode::InvalidToken => "Invalid attach token",
            FailCode::StaleToken => "The attach token is of an earlier generation",
            FailCode::NotReachable => {
                "The session is not reachable from this server now, try another server or later"
            }
            FailCode::PrimaryServer => "The primary connection is on this server",
            FailCode::AlreadyAttached => "The session is already attached on this server",
            FailCode::TooManyStandbys => "The session has too many standbys",
            FailCode::TooManySessions => "The account has too many Hydra sessions",
            FailCode::RateLimited => "Too many attach attempts, try again later",
            FailCode::UnknownAttachment => "No such attachment",
            FailCode::NotEligible => "That standby cannot take over now",
            FailCode::NoStandby => "No standby can take over now",
            FailCode::AlreadyAttaching => "Only one attach attempt per connection",
            FailCode::TryAgain => "The network cannot do this now, try again later",
        }
    }

    /// The code for a refusal of a Hydra inject op by the node (`Output::Refused` reason, `HydraRefusal` texts).
    pub fn from_refusal(reason: &str) -> FailCode {
        use ircu3_node::node::HydraRefusal as R;
        let table = [
            (R::UnknownSession, FailCode::UnknownSession),
            (R::NotOwner, FailCode::NotPrimary),
            (R::NotHydra, FailCode::NotEnabled),
            (R::NoAccount, FailCode::AccountRequired),
            (R::NoNetworkConfig, FailCode::Unavailable),
            (R::TooManySessions, FailCode::TooManySessions),
            (R::OwnersServer, FailCode::PrimaryServer),
            (R::AlreadyAttached, FailCode::AlreadyAttached),
            (R::TooManyStandbys, FailCode::TooManyStandbys),
            (R::AccountMismatch, FailCode::AccountMismatch),
            (R::IpMismatch, FailCode::IpMismatch),
            (R::UnknownAttachment, FailCode::UnknownAttachment),
            (R::NotEligible, FailCode::NotEligible),
        ];
        if let Some((_, code)) = table.iter().find(|(r, _)| r.to_string() == reason) {
            return *code;
        }
        if reason.starts_with("halted") {
            FailCode::Unavailable
        } else {
            FailCode::TryAgain
        }
    }
}

/// The capabilities every connection of a Hydra session needs (and cannot drop while in one).
pub const SESSION_CAPS: [Cap; 3] = [Cap::Hydra, Cap::MessageTags, Cap::EchoMessage];

/// `caps` has every one of [`SESSION_CAPS`].
pub fn session_caps(caps: &CapNegotiator) -> bool {
    SESSION_CAPS.iter().all(|c| caps.has(*c))
}

/// `:<server> FAIL <command> <code> [<context>…] :<description>`.
pub fn fail_line(server: &str, command: &str, code: FailCode, context: &[&str]) -> IrcLine {
    fail_text(server, command, code, context, code.description())
}

/// `:<server> FAIL <command> <code> [<context>…] :<text>`.
fn fail_text(server: &str, command: &str, code: FailCode, context: &[&str], text: &str) -> IrcLine {
    let mut line = IrcLine {
        prefix: Some(server.to_string()),
        command: "FAIL".to_string(),
        params: vec![command.to_string(), code.as_str().to_string()],
        ..IrcLine::default()
    };
    line.params.extend(context.iter().map(|c| (*c).to_string()));
    numeric::push_text(&mut line, text);
    line
}

/// `:<server> FAIL HYDRA <code> :<description>`.
pub fn fail(server: &str, code: FailCode) -> IrcLine {
    fail_line(server, COMMAND, code, &[])
}

/// `:<server> FAIL HYDRA <code> :<description>` for a session that could not start at registration (hydra.md
/// "Starting a session"): the codes shared with `ATTACH` and `HANDOFF` get a description of this case.
pub fn start_fail(server: &str, code: FailCode) -> IrcLine {
    let text = match code {
        FailCode::NotEligible => "This server cannot host a Hydra session",
        FailCode::NotReachable => {
            "This server cannot reach the network now, try another server or later"
        }
        _ => code.description(),
    };
    fail_text(server, COMMAND, code, &[], text)
}

/// `:<server> HYDRA <params…>` (the last parameter is never trailing-only text, so no `:` is forced).
pub fn line(server: &str, params: &[&str]) -> IrcLine {
    IrcLine {
        prefix: Some(server.to_string()),
        command: COMMAND.to_string(),
        params: params.iter().map(|p| (*p).to_string()).collect(),
        ..IrcLine::default()
    }
}

#[cfg(test)]
mod tests {
    use ircu3_core::ids::{Incarnation, ServerId};

    use super::*;

    fn origin() -> OriginId {
        OriginId {
            server: ServerId(1),
            incarnation: Incarnation(7),
        }
    }

    #[test]
    fn tokens_are_keyed_and_distinct() {
        let seed = HydraSeed([3; 32]);
        let sid = SessionId(42);
        let t = mint_token(&seed, origin(), sid, Generation(2), 0);
        assert!(t.starts_with("2."));
        assert_eq!(t.len(), 2 + 64);
        assert_eq!(token_generation(&t), Some(2));
        assert_eq!(t, mint_token(&seed, origin(), sid, Generation(2), 0));
        assert_ne!(t, mint_token(&seed, origin(), sid, Generation(2), 1));
        assert_ne!(
            t,
            mint_token(&seed, origin(), SessionId(43), Generation(2), 0)
        );
        assert_ne!(
            t,
            mint_token(&HydraSeed([4; 32]), origin(), sid, Generation(2), 0)
        );
        assert_eq!(token_hash(&t), *blake3::hash(t.as_bytes()).as_bytes());
        assert!(token_matches(&t, &token_hash(&t)));
        assert!(!token_matches(&t, &[0; 32]));
        assert_eq!(format!("{seed:?}"), "HydraSeed(<redacted>)");
        assert!(HydraSeed::default().is_unset() && !seed.is_unset());
    }

    #[test]
    fn token_checks() {
        let seed = HydraSeed([3; 32]);
        let t1 = mint_token(&seed, origin(), SessionId(1), Generation(1), 0);
        let h1 = token_hash(&t1);
        assert_eq!(check_token(&t1, Generation(1), &h1), TokenCheck::Valid);
        assert_eq!(check_token(&t1, Generation(2), &h1), TokenCheck::Stale);
        assert_eq!(check_token(&t1, Generation(0), &h1), TokenCheck::Later);
        assert_eq!(
            check_token(&t1, Generation(1), &[9; 32]),
            TokenCheck::Invalid
        );
        for bad in [
            "",
            "1",
            "1.",
            ".aa",
            "x.00",
            &format!("1.{}", "A".repeat(64)),
            &format!("1.{}", "a".repeat(63)),
            &format!("-1.{}", "a".repeat(64)),
            &format!("{}.{}", "9".repeat(11), "a".repeat(64)),
            &format!("{}.{}", "9".repeat(10), "a".repeat(64)),
        ] {
            assert_eq!(token_generation(bad), None, "{bad:?}");
            assert_eq!(check_token(bad, Generation(0), &h1), TokenCheck::Invalid);
        }
    }

    /// Hubs 1-3 (hub 2 without a client address); leaves 11 (on hubs 1, 2), 12 (2, 3), 13 (3, 1), 14 (3).
    fn advice_net() -> NetConfig {
        use ircu3_core::netconfig::{NetLink, NetMember};
        let member = |id: u32, role: NetRole, client: bool| NetMember {
            id: ServerId(id),
            name: format!("srv{id}"),
            role,
            votes: u16::from(role == NetRole::Hub),
            address: None,
            cert_sha256: vec!["ab".repeat(32)],
            key_sha256: Vec::new(),
            client_address: client.then(|| format!("10.0.0.{id}:6697")),
        };
        let link = |a: u32, b: u32| NetLink {
            a: format!("srv{a}"),
            b: format!("srv{b}"),
        };
        NetConfig {
            version: 1,
            name: "net".into(),
            admin_key: [0; 32],
            members: vec![
                member(1, NetRole::Hub, true),
                member(2, NetRole::Hub, false),
                member(3, NetRole::Hub, true),
                member(11, NetRole::Leaf, true),
                member(12, NetRole::Leaf, true),
                member(13, NetRole::Leaf, true),
                member(14, NetRole::Leaf, true),
            ],
            links: vec![
                link(1, 2),
                link(2, 3),
                link(3, 1),
                link(11, 1),
                link(2, 11),
                link(12, 2),
                link(12, 3),
                link(13, 3),
                link(13, 1),
                link(14, 3),
            ],
            features: Default::default(),
            limits: Default::default(),
            quorum: Default::default(),
            settings: Default::default(),
            nick_jupes: Vec::new(),
            oper_classes: ircu3_core::oper::default_oper_classes(),
            p10: None,
            registration_checks: Vec::new(),
            sline: None,
            services: Vec::new(),
        }
    }

    fn ids(v: &[u32]) -> BTreeSet<ServerId> {
        v.iter().map(|&i| ServerId(i)).collect()
    }

    fn addr(id: u32) -> String {
        format!("10.0.0.{id}:6697")
    }

    /// A service member (service-members.md) is never advised, even with a client address in a config that skipped
    /// `NetConfig::check` (which refuses one).
    #[test]
    fn advice_never_names_a_service_member() {
        let mut net = advice_net();
        for m in &mut net.members {
            if m.id == ServerId(14) {
                m.role = NetRole::Service;
                m.votes = 0;
            }
        }
        let all = net.member_ids();
        let advice = advise(
            &net,
            SessionId(42),
            ServerId(11),
            &ids(&[1, 2]),
            &ids(&[]),
            &all,
        );
        assert!(!advice.contains(&addr(14)), "{advice:?}");
        assert_eq!(advice[0], addr(3));
    }

    #[test]
    fn advice_prefers_independent_uplinks_then_leaves_then_rendezvous() {
        let net = advice_net();
        let all = net.member_ids();
        let sid = SessionId(42);
        let advice = advise(&net, sid, ServerId(11), &ids(&[1, 2]), &ids(&[]), &all);
        // 14 and hub 3 share no uplink with {1, 2}; 12 and 13 share one, hub 1 one; hub 2 has no client address
        // and the owner 11 is never advised.
        assert_eq!(advice.len(), 5);
        assert_eq!(advice[0], addr(14));
        assert_eq!(advice[1], addr(3));
        let mut middle = advice[2..4].to_vec();
        middle.sort();
        assert_eq!(middle, vec![addr(12), addr(13)]);
        assert_eq!(advice[4], addr(1));
        assert!(advice.iter().all(|a| !a.contains("srv")), "{advice:?}");
        // Deterministic, and the empty domain falls back to the owner's uplinks (the same here).
        assert_eq!(
            advice,
            advise(&net, sid, ServerId(11), &ids(&[1, 2]), &ids(&[]), &all)
        );
        assert_eq!(
            advice,
            advise(&net, sid, ServerId(11), &ids(&[]), &ids(&[]), &all)
        );
    }

    #[test]
    fn advice_excludes_attached_unreachable_and_addressless_servers() {
        let net = advice_net();
        let sid = SessionId(42);
        let advice = advise(
            &net,
            sid,
            ServerId(11),
            &ids(&[1, 2]),
            &ids(&[14]),
            &ids(&[1, 2, 11, 12, 13, 14]),
        );
        assert!(!advice.contains(&addr(14)) && !advice.contains(&addr(3)));
        assert_eq!(advice.len(), 3);
        assert_eq!(advice[2], addr(1));
        // Nothing to suggest: no candidate is reachable.
        assert!(
            advise(
                &net,
                sid,
                ServerId(11),
                &ids(&[1, 2]),
                &ids(&[]),
                &ids(&[11])
            )
            .is_empty()
        );
        // A domain on hub 3 makes 11 the independent leaf.
        let advice = advise(
            &net,
            sid,
            ServerId(14),
            &ids(&[3]),
            &ids(&[]),
            &net.member_ids(),
        );
        assert_eq!(advice[0], addr(11));
    }

    #[test]
    fn advice_spreads_sessions_over_equal_candidates() {
        let net = advice_net();
        let all = net.member_ids();
        let firsts: BTreeSet<String> = (0..64)
            .map(|s| {
                advise(
                    &net,
                    SessionId(s),
                    ServerId(11),
                    &ids(&[1, 2]),
                    &ids(&[14, 3]),
                    &all,
                )[0]
                .clone()
            })
            .collect();
        assert_eq!(firsts, [addr(12), addr(13)].into_iter().collect());
    }

    #[test]
    fn fail_lines_and_refusal_codes() {
        let l = fail("srv", FailCode::StaleToken).format().expect("format");
        assert_eq!(
            String::from_utf8(l).expect("utf8"),
            "FAIL HYDRA STALE_TOKEN :The attach token is of an earlier generation\r\n"
                .replace("FAIL", ":srv FAIL")
        );
        let l = fail_line("srv", "JOIN", FailCode::NotPrimary, &["x"])
            .format()
            .expect("format");
        assert!(
            String::from_utf8(l)
                .expect("utf8")
                .starts_with(":srv FAIL JOIN NOT_PRIMARY x :")
        );
        assert_eq!(
            FailCode::from_refusal("too many standbys"),
            FailCode::TooManyStandbys
        );
        assert_eq!(FailCode::from_refusal("ip mismatch"), FailCode::IpMismatch);
        assert_eq!(
            FailCode::from_refusal("halted: test"),
            FailCode::Unavailable
        );
        assert_eq!(FailCode::from_refusal("not ready"), FailCode::TryAgain);
        let l = line("srv", &["SESSION", "ab", "0", "1:7/3"])
            .format()
            .expect("format");
        assert_eq!(
            String::from_utf8(l).expect("utf8"),
            ":srv HYDRA SESSION ab 0 1:7/3\r\n"
        );
    }
}
