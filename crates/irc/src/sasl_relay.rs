//! SASL relayed to P10 services (`[sasl] backend = "p10"`): the pure parts shared by the client's server and the P10
//! border, following the ircu2 IRCv3 fork (`ircd/m_sasl.c`, `ircd/sasl.c`).
//!
//! The client's server passes every `AUTHENTICATE` parameter of an exchange to the P10 border, which sends it to the
//! services server named by the P10 network config (`sasl.server`) as `XQ <server> sasl:<cookie> :SASL ...`. The
//! services answer with `XR <us> sasl:<cookie> :<reply>`, where the reply is one of
//! - `SASL <data>`: the next challenge, sent to the client as `AUTHENTICATE <data>`;
//! - `OK [<account>[:<id>[:<flags>]][ <extra>]]`: logged in (`900`, `903`);
//! - `NO <reason>`: failed, `904 :<reason>`.
//!
//! The mechanisms offered (the `sasl` capability value and the `908` list) are the network config's `sasl.mechanisms`,
//! and an exchange ends with `904 :Authentication timed out` after `sasl.timeout` seconds (default 30).

use crate::sasl::MAX_CHUNK;

/// `904` text when no services server can be asked (`m_sasl.c`, also sent when the capability goes away mid-exchange).
pub const DISCONNECTED_TEXT: &str =
    "The login server is currently disconnected.  Please excuse the inconvenience.";
/// `904` text of an exchange that ran past the timeout (`m_sasl.c`'s `sasl_timeout_callback`).
pub const TIMEOUT_TEXT: &str = "Authentication timed out";
/// ircu2's `sasl.timeout` default, in seconds.
pub const DEFAULT_TIMEOUT_SECS: u64 = 30;
/// Longest timeout taken from the network config, in seconds.
pub const MAX_TIMEOUT_SECS: u64 = 600;
/// Longest mechanism name kept from `sasl.mechanisms`.
pub const MAX_MECHANISM_LEN: usize = 32;
/// Longest mechanism list kept from `sasl.mechanisms` (it is shown in `CAP LS` and `908`).
pub const MAX_MECHANISMS_LEN: usize = 200;
/// Longest failure reason passed on to the client.
pub const MAX_REASON_LEN: usize = 300;
/// Longest reply text taken from the services.
pub const MAX_REPLY_LEN: usize = 450;

/// The relay as the client's server knows it now ([`crate::conn::ConnCtx::sasl_relay`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayConfig<'a> {
    /// A services server can be asked (the P10 border reports one linked and configured).
    pub available: bool,
    /// The mechanisms offered, comma-separated ([`normalize_mechanisms`]).
    pub mechanisms: &'a str,
    /// Seconds an exchange may last.
    pub timeout_secs: u64,
}

/// One `AUTHENTICATE` step of a relayed exchange, as the connection hands it to its server.
#[derive(Clone, PartialEq, Eq)]
pub enum RelayStep {
    /// The exchange starts with this mechanism (as the client wrote it).
    Start { mechanism: String },
    /// A response chunk (base64, or `+`).
    Data(String),
}

impl std::fmt::Debug for RelayStep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RelayStep::Start { mechanism } => f
                .debug_struct("Start")
                .field("mechanism", mechanism)
                .finish(),
            // A PLAIN response holds the password.
            RelayStep::Data(_) => f.write_str("Data(<redacted>)"),
        }
    }
}

/// A word that may be relayed: 1 to [`MAX_CHUNK`] printable ASCII bytes, no space (base64, `+`, a mechanism name).
pub fn is_token(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_CHUNK && s.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// `sasl.mechanisms` as offered: the comma-separated names trimmed (ircu2's `mechanism_in_list` trims spaces), each
/// of letters, digits, `-` and `_` and at most [`MAX_MECHANISM_LEN`] long, duplicates dropped, at most
/// [`MAX_MECHANISMS_LEN`] in all. Anything else is left out, so the list is always safe in a `CAP LS` line.
pub fn normalize_mechanisms(raw: &str) -> String {
    let mut out = String::new();
    for name in raw.split(',').map(|m| m.trim_matches(' ')) {
        let valid = !name.is_empty()
            && name.len() <= MAX_MECHANISM_LEN
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !valid || mechanism_listed(name, &out) {
            continue;
        }
        if out.len() + name.len() + 1 > MAX_MECHANISMS_LEN {
            break;
        }
        if !out.is_empty() {
            out.push(',');
        }
        out.push_str(name);
    }
    out
}

/// `mechanism` is in the comma-separated `list`, ignoring case (ircu2's `sasl_mechanism_supported`).
pub fn mechanism_listed(mechanism: &str, list: &str) -> bool {
    !mechanism.is_empty()
        && list
            .split(',')
            .any(|m| m.trim_matches(' ').eq_ignore_ascii_case(mechanism))
}

/// `sasl.timeout` in seconds: ircu2's default (30) when unset, not a number or 0; at most [`MAX_TIMEOUT_SECS`].
pub fn timeout_secs(raw: Option<&str>) -> u64 {
    match raw.and_then(|r| r.trim().parse::<u64>().ok()) {
        Some(0) | None => DEFAULT_TIMEOUT_SECS,
        Some(n) => n.min(MAX_TIMEOUT_SECS),
    }
}

/// The account in an `OK` reply: `<name>[:<id>[:<flags>]]` (ircu2's `auth_set_account`, `s_auth.c` 399-420; any
/// text after a space, such as GNUWorld's ` +x`, is not used).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountInfo {
    pub name: String,
    /// 0 when absent or not a number.
    pub id: u64,
    /// The account flags (ircu2 `acc_flags`); 0 when absent or not a number.
    pub flags: u64,
}

impl AccountInfo {
    /// The `OK` reply naming this account as ircu2 writes an account with its id and flags (`umode_str`, `s_user.c`
    /// 1352-1377): the id when non-zero, the flags only after an id.
    pub fn ok_reply(&self) -> String {
        match (self.id, self.flags) {
            (0, _) => format!("OK {}", self.name),
            (id, 0) => format!("OK {}:{id}", self.name),
            (id, flags) => format!("OK {}:{id}:{flags}", self.name),
        }
    }
}

/// A services reply to a relayed step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XrReply {
    /// `SASL <data>`: the next challenge.
    Challenge(String),
    /// `OK`: logged in, with the account unless the reply names none (a registered user's login, whose account the
    /// services set with `AC` first).
    Ok(Option<AccountInfo>),
    /// `NO <reason>`: failed.
    No(String),
}

/// Parses the reply text of an `XR` (`sasl.c`'s `sasl_send_xreply`): `OK` (uppercase, alone or before a space), then
/// `NO` and `SASL ` in any case. `None`: not a reply of this protocol (ignored, as ircu2 ignores it). A bare `NO`,
/// which ircu2 ignores, is a failure here, so the client is not left waiting for the timeout.
pub fn parse_xr(text: &str) -> Option<XrReply> {
    if text.len() > MAX_REPLY_LEN {
        return None;
    }
    if text == "OK" || text.starts_with("OK ") {
        let info = text.get(3..).unwrap_or_default();
        return Some(XrReply::Ok(account_info(info)));
    }
    let head = text.get(..3).unwrap_or(text);
    if text.eq_ignore_ascii_case("NO") || head.eq_ignore_ascii_case("NO ") {
        return Some(XrReply::No(text.get(3..).unwrap_or_default().to_string()));
    }
    if text
        .get(..5)
        .is_some_and(|h| h.eq_ignore_ascii_case("SASL "))
    {
        return Some(XrReply::Challenge(text[5..].to_string()));
    }
    None
}

fn account_info(info: &str) -> Option<AccountInfo> {
    let head = info.split(' ').next().unwrap_or_default();
    let mut fields = head.split(':');
    let name = fields.next().filter(|n| !n.is_empty())?;
    let id = fields.next().and_then(|i| i.parse().ok()).unwrap_or(0);
    let flags = fields.next().and_then(|f| f.parse().ok()).unwrap_or(0);
    Some(AccountInfo {
        name: name.to_string(),
        id,
        flags,
    })
}

/// A failure reason fit for a `904` line: control characters dropped, at most [`MAX_REASON_LEN`] bytes; `None` when
/// nothing is left.
pub fn clean_reason(reason: &str) -> Option<String> {
    let mut out = String::new();
    for c in reason.chars().filter(|c| !c.is_control()) {
        if out.len() + c.len_utf8() > MAX_REASON_LEN {
            break;
        }
        out.push(c);
    }
    let out = out.trim().to_string();
    (!out.is_empty()).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_printable_words_of_at_most_400_bytes() {
        assert!(is_token("+"));
        assert!(is_token("PLAIN"));
        assert!(is_token(&"A".repeat(400)));
        for bad in ["", "a b", "a\tb", "a\0", "\u{e9}", &"A".repeat(401)] {
            assert!(!is_token(bad), "{bad:?}");
        }
    }

    #[test]
    fn mechanisms_are_trimmed_checked_and_deduplicated() {
        assert_eq!(normalize_mechanisms("PLAIN,EXTERNAL"), "PLAIN,EXTERNAL");
        assert_eq!(
            normalize_mechanisms(" PLAIN , SCRAM-SHA-256,plain,,EXTERNAL "),
            "PLAIN,SCRAM-SHA-256,EXTERNAL"
        );
        assert_eq!(normalize_mechanisms("PLAIN,bad name,EVIL\r\nX"), "PLAIN");
        assert_eq!(normalize_mechanisms(""), "");
        let many: Vec<String> = (0..40).map(|i| format!("MECH{i:02}")).collect();
        let list = normalize_mechanisms(&many.join(","));
        assert!(list.len() <= MAX_MECHANISMS_LEN, "{list}");
        assert!(list.starts_with("MECH00,MECH01"));
    }

    #[test]
    fn mechanisms_match_without_case() {
        assert!(mechanism_listed("plain", "PLAIN,EXTERNAL"));
        assert!(mechanism_listed("EXTERNAL", "PLAIN, EXTERNAL"));
        assert!(!mechanism_listed("SCRAM", "PLAIN,EXTERNAL"));
        assert!(!mechanism_listed("", "PLAIN"));
    }

    #[test]
    fn the_timeout_defaults_to_30_seconds() {
        assert_eq!(timeout_secs(None), 30);
        assert_eq!(timeout_secs(Some("12")), 12);
        assert_eq!(timeout_secs(Some("0")), 30);
        assert_eq!(timeout_secs(Some("soon")), 30);
        assert_eq!(timeout_secs(Some("99999")), MAX_TIMEOUT_SECS);
    }

    /// The reply forms of `sasl_send_xreply` and GNUWorld's `doXQSASL`.
    #[test]
    fn replies_parse_as_ircu2_reads_them() {
        assert_eq!(parse_xr("SASL +"), Some(XrReply::Challenge("+".into())));
        assert_eq!(
            parse_xr("sasl cj1hYmM="),
            Some(XrReply::Challenge("cj1hYmM=".into()))
        );
        assert_eq!(
            parse_xr("OK alice:42:3 +x"),
            Some(XrReply::Ok(Some(AccountInfo {
                name: "alice".into(),
                id: 42,
                flags: 3,
            })))
        );
        assert_eq!(
            parse_xr("OK bob"),
            Some(XrReply::Ok(Some(AccountInfo {
                name: "bob".into(),
                id: 0,
                flags: 0,
            })))
        );
        // ircu2 reads the flags as `strtoul` does: not a number is 0.
        assert_eq!(
            parse_xr("OK carol:7:x"),
            Some(XrReply::Ok(Some(AccountInfo {
                name: "carol".into(),
                id: 7,
                flags: 0,
            })))
        );
        assert_eq!(parse_xr("OK "), Some(XrReply::Ok(None)));
        assert_eq!(parse_xr("OK"), Some(XrReply::Ok(None)));
        assert_eq!(parse_xr("OK :7"), Some(XrReply::Ok(None)));
        assert_eq!(
            parse_xr("NO AUTHENTICATION FAILED as alice"),
            Some(XrReply::No("AUTHENTICATION FAILED as alice".into()))
        );
        assert_eq!(parse_xr("no x"), Some(XrReply::No("x".into())));
        assert_eq!(parse_xr("NO"), Some(XrReply::No(String::new())));
        for other in ["", "ok alice", "OKAY", "NOPE", "SASL", "MORE x", "AGAIN"] {
            assert_eq!(parse_xr(other), None, "{other:?}");
        }
        assert_eq!(parse_xr(&format!("SASL {}", "A".repeat(500))), None);
    }

    #[test]
    fn reasons_are_cleaned() {
        assert_eq!(
            clean_reason("Bad\r\npassword\0"),
            Some("Badpassword".into())
        );
        assert_eq!(clean_reason("  "), None);
        assert_eq!(
            clean_reason(&"x".repeat(1000)).map(|r| r.len()),
            Some(MAX_REASON_LEN)
        );
    }

    #[test]
    fn debug_redacts_response_data() {
        let text = format!("{:?}", RelayStep::Data("AGFsaWNlAHNlY3JldA==".into()));
        assert!(!text.contains("AGFs"), "{text}");
    }
}
