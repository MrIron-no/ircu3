//! The policy service's `authenticate` hook on the wire (`POST <base>/v1/sasl`, docs/design/policy-api.md).
//!
//! Request: `{v:1, request_id, server, conn:{ip, tls?:{cert_sha256?}}, user:{nick}, sasl:{mechanism, step:0,
//! data}}`, `data` being the client's whole SASL response in base64 (as the client sent it, chunks joined). Answer:
//! `{v:1, decision:"allow"|"deny", reason?, set?:{account:{name, id?}, oper?:{class, scope?}}}`. Unknown top-level
//! fields are ignored; an unknown key in `set` (or in `account`/`oper`), another version, another decision (no
//! `challenge` yet), an allow without an account or with an account name ircu3 refuses ([`valid_account`]: at most
//! ACCOUNTLEN 12, ircu2's iauth `E Invalid :Account parameter too long`) invalidate the answer: the login fails.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use ircu3_irc::conn::{ACCOUNTLEN, valid_account};
use ircu3_irc::sasl::{AuthRequest, ServiceOper};
use serde::{Deserialize, Serialize};

use crate::auth::AuthContext;

/// The protocol version both sides speak.
pub const VERSION: u32 = 1;

/// The `authenticate` request body.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct SaslRequest {
    pub v: u32,
    pub request_id: String,
    pub server: String,
    pub conn: ConnInfo,
    pub user: UserInfo,
    pub sasl: SaslStep,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConnInfo {
    pub ip: String,
    /// Present for a TLS connection.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TlsInfo {
    /// Lowercase hex SHA-256 of the client certificate, if one was presented.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UserInfo {
    pub nick: String,
}

/// One SASL step: the mechanism and the client's response (base64). `step` is 0: PLAIN and EXTERNAL take one.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct SaslStep {
    pub mechanism: &'static str,
    pub step: u32,
    pub data: String,
}

impl fmt::Debug for SaslRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SaslRequest")
            .field("v", &self.v)
            .field("request_id", &self.request_id)
            .field("server", &self.server)
            .field("conn", &self.conn)
            .field("user", &self.user)
            .field("sasl", &self.sasl)
            .finish()
    }
}

impl fmt::Debug for SaslStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // PLAIN's response carries the password.
        f.debug_struct("SaslStep")
            .field("mechanism", &self.mechanism)
            .field("step", &self.step)
            .field("data", &"<redacted>")
            .finish()
    }
}

impl SaslRequest {
    /// The request for `req` from the client `ctx` describes, on this node `server`.
    pub fn new(server: &str, req: &AuthRequest, ctx: &AuthContext) -> SaslRequest {
        let (mechanism, data, cert) = match req {
            AuthRequest::Plain {
                authzid,
                authcid,
                password,
            } => (
                "PLAIN",
                BASE64.encode(format!("{authzid}\0{authcid}\0{password}")),
                ctx.cert_sha256.clone(),
            ),
            // The certificate is the credential; the response (GNUWorld: `<username> [<TOTP code>]`) goes as sent,
            // `""` when empty.
            AuthRequest::External {
                cert_sha256,
                authzid,
            } => (
                "EXTERNAL",
                BASE64.encode(authzid),
                Some(cert_sha256.to_ascii_lowercase()),
            ),
        };
        SaslRequest {
            v: VERSION,
            request_id: ctx.request_id.clone(),
            server: server.to_string(),
            conn: ConnInfo {
                ip: ctx.peer.map(|ip| ip.to_string()).unwrap_or_default(),
                tls: (ctx.tls || cert.is_some()).then_some(TlsInfo { cert_sha256: cert }),
            },
            user: UserInfo {
                nick: ctx.nick.clone(),
            },
            sasl: SaslStep {
                mechanism,
                step: 0,
                data,
            },
        }
    }
}

/// The answer as sent.
#[derive(Debug, Deserialize)]
struct Answer {
    v: u32,
    decision: String,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    set: Option<SetEffects>,
}

/// `set`: only what the `authenticate` hook can apply; anything else invalidates the answer.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SetEffects {
    #[serde(default)]
    account: Option<AccountSet>,
    #[serde(default)]
    oper: Option<OperSet>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountSet {
    name: String,
    /// ircu2 `acc_id`; 0 or absent for none.
    #[serde(default)]
    id: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OperSet {
    class: String,
    #[serde(default)]
    scope: Option<ScopeSet>,
}

/// `"network"` (the class's own scope) or member server names.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum ScopeSet {
    Named(String),
    Servers(Vec<String>),
}

/// A valid answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Log in to `account` (with its id, 0 for none), with an operator grant (operator classes; never for `EXTERNAL`).
    Allow {
        account: String,
        id: u64,
        oper: Option<ServiceOper>,
    },
    /// Refused, with the service's reason for the log.
    Deny { reason: Option<String> },
}

/// The verdict in `body`, or why the answer is invalid (for the log; the login fails). `external`: the request was
/// `EXTERNAL`, whose login carries no operator grant (dropped here).
pub fn verdict(body: &[u8], external: bool) -> Result<Verdict, String> {
    let answer: Answer =
        serde_json::from_slice(body).map_err(|e| format!("not a valid decision: {e}"))?;
    if answer.v != VERSION {
        return Err(format!(
            "protocol version {} (expected {VERSION})",
            answer.v
        ));
    }
    match answer.decision.as_str() {
        "allow" => {}
        "deny" => {
            return Ok(Verdict::Deny {
                reason: answer.reason,
            });
        }
        other => return Err(format!("unsupported decision {other:?}")),
    }
    let set = answer.set.unwrap_or(SetEffects {
        account: None,
        oper: None,
    });
    let Some(account) = set.account else {
        return Err("allow without set.account".into());
    };
    if !valid_account(&account.name) {
        return Err(format!(
            "invalid account name {:?} (1 to {ACCOUNTLEN} of [A-Za-z0-9-_.[]\\`^{{}}|])",
            account.name.escape_debug().to_string()
        ));
    }
    let oper = match set.oper {
        Some(_) if external => None,
        Some(OperSet { class, scope }) => Some(ServiceOper {
            class,
            scope: match scope {
                None => None,
                Some(ScopeSet::Named(n)) if n == "network" || n == "global" => None,
                Some(ScopeSet::Named(n)) => {
                    return Err(format!(
                        "set.oper.scope {:?}: \"network\" (or \"global\") or a list of servers",
                        n.escape_debug().to_string()
                    ));
                }
                Some(ScopeSet::Servers(s)) => Some(s),
            },
        }),
        None => None,
    };
    Ok(Verdict::Allow {
        account: account.name,
        id: account.id,
        oper,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> AuthContext {
        AuthContext {
            peer: Some("192.0.2.7".parse().expect("ip")),
            tls: true,
            cert_sha256: Some("ab".repeat(32)),
            request_id: "hub1-5-1".into(),
            nick: "alice".into(),
        }
    }

    #[test]
    fn a_plain_request_carries_the_client_response_in_base64() {
        let req = AuthRequest::Plain {
            authzid: String::new(),
            authcid: "alice".into(),
            password: "hunter2 123456".into(),
        };
        let body = serde_json::to_value(SaslRequest::new("hub1", &req, &ctx())).expect("json");
        assert_eq!(
            body,
            serde_json::json!({
                "v": 1,
                "request_id": "hub1-5-1",
                "server": "hub1",
                "conn": {"ip": "192.0.2.7", "tls": {"cert_sha256": "ab".repeat(32)}},
                "user": {"nick": "alice"},
                "sasl": {"mechanism": "PLAIN", "step": 0, "data": BASE64.encode("\0alice\0hunter2 123456")},
            })
        );
    }

    #[test]
    fn an_external_request_has_an_empty_response_and_the_certificate() {
        let req = AuthRequest::External {
            cert_sha256: "CD".repeat(32),
            authzid: String::new(),
        };
        let plain_ctx = AuthContext {
            tls: false,
            cert_sha256: None,
            ..ctx()
        };
        let body = serde_json::to_value(SaslRequest::new("hub1", &req, &plain_ctx)).expect("json");
        assert_eq!(body["sasl"]["mechanism"], "EXTERNAL");
        assert_eq!(body["sasl"]["data"], "");
        assert_eq!(body["conn"]["tls"]["cert_sha256"], "cd".repeat(32));
        // GNUWorld's EXTERNAL response (`<username> [<TOTP code>]`) goes as the client sent it.
        let req = AuthRequest::External {
            cert_sha256: "cd".repeat(32),
            authzid: "carol 123456".into(),
        };
        let body = serde_json::to_value(SaslRequest::new("hub1", &req, &plain_ctx)).expect("json");
        assert_eq!(body["sasl"]["data"], BASE64.encode("carol 123456"));
        // A plaintext connection without a certificate has no `tls` object.
        let req = AuthRequest::Plain {
            authzid: String::new(),
            authcid: "a".into(),
            password: "b".into(),
        };
        let body = serde_json::to_value(SaslRequest::new("hub1", &req, &plain_ctx)).expect("json");
        assert!(body["conn"].get("tls").is_none(), "{body}");
    }

    #[test]
    fn debug_redacts_the_response() {
        let req = AuthRequest::Plain {
            authzid: String::new(),
            authcid: "alice".into(),
            password: "hunter2".into(),
        };
        let r = SaslRequest::new("hub1", &req, &ctx());
        let dbg = format!("{r:?}");
        assert!(!dbg.contains(&r.sasl.data), "{dbg}");
        assert!(!dbg.contains("hunter2"), "{dbg}");
        assert!(
            dbg.contains("<redacted>") && dbg.contains("hub1-5-1"),
            "{dbg}"
        );
    }

    fn allow(set: &str) -> String {
        format!(r#"{{"v":1,"decision":"allow","set":{set}}}"#)
    }

    #[test]
    fn allow_sets_the_account_id_and_grant() {
        assert_eq!(
            verdict(
                allow(r#"{"account":{"name":"alice","id":42},"oper":{"class":"admin","scope":["hub1"]}}"#)
                    .as_bytes(),
                false
            ),
            Ok(Verdict::Allow {
                account: "alice".into(),
                id: 42,
                oper: Some(ServiceOper {
                    class: "admin".into(),
                    scope: Some(vec!["hub1".into()])
                }),
            })
        );
        assert_eq!(
            verdict(
                allow(r#"{"account":{"name":"bob"},"oper":{"class":"oper","scope":"network"}}"#)
                    .as_bytes(),
                false
            ),
            Ok(Verdict::Allow {
                account: "bob".into(),
                id: 0,
                oper: Some(ServiceOper {
                    class: "oper".into(),
                    scope: None
                }),
            })
        );
        // cservice-api's `oper_grants` write the class's own scope as "global".
        assert!(matches!(
            verdict(
                allow(r#"{"account":{"name":"bob","id":5},"oper":{"class":"netadmin","scope":"global"}}"#)
                    .as_bytes(),
                false
            ),
            Ok(Verdict::Allow { oper: Some(ServiceOper { scope: None, .. }), .. })
        ));
        // Unknown top-level fields are ignored.
        assert!(matches!(
            verdict(
                br#"{"v":1,"decision":"allow","later":true,"set":{"account":{"name":"carol"}}}"#,
                false
            ),
            Ok(Verdict::Allow { .. })
        ));
    }

    /// Operator classes: SASL EXTERNAL is account login only.
    #[test]
    fn an_external_login_carries_no_grant() {
        assert_eq!(
            verdict(
                allow(r#"{"account":{"name":"carol"},"oper":{"class":"admin"}}"#).as_bytes(),
                true
            ),
            Ok(Verdict::Allow {
                account: "carol".into(),
                id: 0,
                oper: None,
            })
        );
    }

    #[test]
    fn deny_keeps_the_reason() {
        assert_eq!(
            verdict(
                br#"{"v":1,"decision":"deny","reason":"account suspended"}"#,
                false
            ),
            Ok(Verdict::Deny {
                reason: Some("account suspended".into())
            })
        );
    }

    #[test]
    fn invalid_answers_are_errors() {
        for (body, why) in [
            ("".to_string(), "empty"),
            ("not json".into(), "garbage"),
            ("[]".into(), "an array"),
            (r#"{"decision":"allow"}"#.into(), "no version"),
            (
                r#"{"v":2,"decision":"allow","set":{"account":{"name":"a"}}}"#.into(),
                "version 2",
            ),
            (r#"{"v":1,"decision":"challenge"}"#.into(), "challenge"),
            (r#"{"v":1,"decision":"ALLOW"}"#.into(), "case"),
            (r#"{"v":1,"decision":"allow"}"#.into(), "no set"),
            (allow("{}"), "no account"),
            (
                allow(r#"{"account":{"name":"a"},"umodes":"+x"}"#),
                "unknown set key",
            ),
            (
                allow(r#"{"account":{"name":"a","flags":1}}"#),
                "unknown account key",
            ),
            (
                allow(r#"{"account":{"name":"a"},"oper":{"class":"x","privs":[]}}"#),
                "unknown oper key",
            ),
            (allow(r#"{"account":{"name":"abcdefghijklm"}}"#), "13 bytes"),
            (allow(r#"{"account":{"name":""}}"#), "empty name"),
            (allow(r#"{"account":{"name":"a b"}}"#), "space"),
            (allow(r#"{"account":{"name":"a","id":-1}}"#), "negative id"),
            (allow(r#"{"account":{"name":"a","id":"1"}}"#), "string id"),
            (
                allow(r#"{"account":{"name":"a"},"oper":{"class":"x","scope":"hub1"}}"#),
                "bad scope",
            ),
        ] {
            assert!(verdict(body.as_bytes(), false).is_err(), "{why}: {body}");
        }
        // ACCOUNTLEN itself is fine.
        assert!(
            verdict(
                allow(r#"{"account":{"name":"abcdefghijkl"}}"#).as_bytes(),
                false
            )
            .is_ok()
        );
    }
}
