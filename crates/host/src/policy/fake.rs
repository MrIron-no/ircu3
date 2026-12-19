//! A fake policy service for whole-runtime tests: the `authenticate` hook of [`super::wire`] on a loopback plain-HTTP
//! listener (a sidecar endpoint, as `[policy]` allows for loopback), deciding from a fixed account table. Tests reach
//! SASL through the production backend, [`PolicyAuth`], exactly as a node with `[policy]` does.
//!
//! Decisions: PLAIN logs in to the account named by the authentication identity (case-insensitive, answered as
//! listed) when the password matches and the authorization identity is empty or the same name; it carries the
//! account's operator grant. EXTERNAL logs in to the account whose certificate SHA-256 the request carries (any hex
//! case) when the authorization identity is empty or the account's name; never with a grant. Everything else is a
//! deny.
//!
//! Account lookups (`GET /irc/v1/account/{name}`): the account named (case-insensitive) as listed, with its id, or
//! `404`.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use ircu3_irc::sasl::ServiceOper;
use serde_json::{Value, json};
use tokio::net::TcpListener;

use super::{PolicyAuth, PolicyConfig, SASL_PATH, endpoint};

/// One account of the fake service.
#[derive(Debug, Clone)]
pub struct FakeAccount {
    pub name: String,
    pub password: String,
    /// Lowercase hex SHA-256 of the account's client certificate (EXTERNAL).
    pub cert_sha256: Option<String>,
    /// The grant a PLAIN login carries.
    pub oper: Option<ServiceOper>,
    /// The account id an account lookup answers (0 by default).
    pub id: u64,
}

impl FakeAccount {
    /// An account with a password only.
    pub fn new(name: &str, password: &str) -> FakeAccount {
        FakeAccount {
            name: name.to_string(),
            password: password.to_string(),
            cert_sha256: None,
            oper: None,
            id: 0,
        }
    }

    /// The account with the client certificate whose SHA-256 is `sha256` (hex).
    pub fn with_cert(mut self, sha256: &str) -> FakeAccount {
        self.cert_sha256 = Some(sha256.to_ascii_lowercase());
        self
    }
}

/// Starts the fake service with `accounts` on the current Tokio runtime (it runs until the runtime ends) and returns
/// the node's backend for it.
pub async fn policy_auth(accounts: Vec<FakeAccount>) -> Arc<PolicyAuth> {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let accounts = Arc::new(accounts);
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let accounts = Arc::clone(&accounts);
            tokio::spawn(async move {
                let service = hyper::service::service_fn(move |req: Request<Incoming>| {
                    let accounts = Arc::clone(&accounts);
                    async move {
                        let path = req.uri().path().to_string();
                        let get = req.method() == hyper::Method::GET;
                        let body = req.into_body().collect().await.expect("body").to_bytes();
                        let lookup =
                            path.strip_prefix(&format!("/irc{}", super::wire::ACCOUNT_PATH));
                        let (status, answer) = if let Some(name) = lookup.filter(|_| get) {
                            lookup_answer(&accounts, name)
                        } else if path == format!("/irc{SASL_PATH}") {
                            match serde_json::from_slice::<Value>(&body) {
                                Ok(request) => (200, decide(&accounts, &request)),
                                Err(e) => (400, json!({"v": 1, "error": e.to_string()})),
                            }
                        } else {
                            (404, json!({"v": 1, "error": "not found"}))
                        };
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(status)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(answer.to_string())))
                                .expect("response"),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), service)
                    .await;
            });
        }
    });
    let cfg = PolicyConfig {
        endpoints: vec![endpoint(&format!("http://127.0.0.1:{port}/irc")).expect("endpoint")],
        // Plain HTTP: no TLS material is loaded.
        client_cert: "unused.crt".into(),
        client_key: "unused.key".into(),
        server_cert_sha256: Vec::new(),
        server_key_sha256: Vec::new(),
        ca_file: None,
        token: None,
        timeout: Duration::from_secs(5),
        max_inflight: super::DEFAULT_MAX_INFLIGHT,
        sasl_plain: true,
        sasl_external: true,
    };
    Arc::new(PolicyAuth::new(&cfg, "hub1").expect("backend"))
}

/// The answer to the account lookup of the percent-encoded `name`.
fn lookup_answer(accounts: &[FakeAccount], name: &str) -> (u16, Value) {
    let name = percent_decode(name);
    match accounts.iter().find(|a| a.name.eq_ignore_ascii_case(&name)) {
        Some(a) => (
            200,
            json!({"v": 1, "account": {"name": a.name, "id": a.id}}),
        ),
        None => (404, json!({"v": 1, "error": "no such account"})),
    }
}

/// `%XX` escapes decoded (an invalid one is kept as written).
pub(crate) fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = b
            .get(i + 1..i + 3)
            .and_then(|h| std::str::from_utf8(h).ok())
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        match (b[i], hex) {
            (b'%', Some(v)) => {
                out.push(v);
                i += 3;
            }
            (c, _) => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The answer to the `authenticate` request `req`.
fn decide(accounts: &[FakeAccount], req: &Value) -> Value {
    let deny = |reason: &str| json!({"v": 1, "decision": "deny", "reason": reason});
    let data = req["sasl"]["data"]
        .as_str()
        .and_then(|d| BASE64.decode(d).ok())
        .and_then(|d| String::from_utf8(d).ok());
    let Some(data) = data else {
        return deny("bad data");
    };
    let (account, grant) = match req["sasl"]["mechanism"].as_str() {
        Some("PLAIN") => {
            let mut parts = data.splitn(3, '\0');
            let (Some(authzid), Some(authcid), Some(password)) =
                (parts.next(), parts.next(), parts.next())
            else {
                return deny("malformed PLAIN");
            };
            let account = accounts
                .iter()
                .find(|a| a.name.eq_ignore_ascii_case(authcid))
                .filter(|a| a.password == password)
                .filter(|_| authzid.is_empty() || authzid == authcid);
            (account, true)
        }
        Some("EXTERNAL") => {
            let cert = req["conn"]["tls"]["cert_sha256"]
                .as_str()
                .map(str::to_ascii_lowercase);
            let account = accounts
                .iter()
                .find(|a| a.cert_sha256.is_some() && a.cert_sha256 == cert)
                .filter(|a| data.is_empty() || data.eq_ignore_ascii_case(&a.name));
            (account, false)
        }
        _ => return deny("unknown mechanism"),
    };
    let Some(account) = account else {
        return deny("bad credentials");
    };
    let mut set = json!({"account": {"name": account.name}});
    if let Some(oper) = account.oper.as_ref().filter(|_| grant) {
        set["oper"] = match &oper.scope {
            Some(scope) => json!({"class": oper.class, "scope": scope}),
            None => json!({"class": oper.class}),
        };
    }
    json!({"v": 1, "decision": "allow", "set": set})
}

#[cfg(test)]
mod tests {
    use ircu3_irc::remote::AccountLookupResult;
    use ircu3_irc::sasl::{AuthRequest, AuthResult};

    use super::*;
    use crate::auth::{AuthBackend, AuthContext};

    fn plain(authzid: &str, authcid: &str, password: &str) -> AuthRequest {
        AuthRequest::Plain {
            authzid: authzid.into(),
            authcid: authcid.into(),
            password: password.into(),
        }
    }

    fn external(cert: &str, authzid: &str) -> AuthRequest {
        AuthRequest::External {
            cert_sha256: cert.into(),
            authzid: authzid.into(),
        }
    }

    fn ok(account: &str, oper: Option<ServiceOper>) -> AuthResult {
        AuthResult::Success {
            account: account.into(),
            account_id: 0,
            account_flags: 0,
            oper,
        }
    }

    /// The decisions the runtime tests rely on, through [`PolicyAuth`].
    #[tokio::test]
    async fn the_fake_service_decides_as_documented() {
        let root = ServiceOper {
            class: "oper".into(),
            scope: Some(vec!["hub1".into()]),
        };
        let cert = "ab".repeat(32);
        let b = policy_auth(vec![
            FakeAccount::new("alice", "wonderland"),
            FakeAccount {
                oper: Some(root.clone()),
                ..FakeAccount::new("Root", "toor").with_cert(&cert)
            },
        ])
        .await;
        let auth = |req| b.authenticate(req, AuthContext::default());
        assert_eq!(
            auth(plain("", "alice", "wonderland")).await,
            ok("alice", None)
        );
        assert_eq!(
            auth(plain("alice", "alice", "wonderland")).await,
            ok("alice", None)
        );
        assert_eq!(
            auth(plain("", "ALICE", "wonderland")).await,
            ok("alice", None)
        );
        assert_eq!(
            auth(plain("", "alice", "looking-glass")).await,
            AuthResult::Failure
        );
        assert_eq!(
            auth(plain("bob", "alice", "wonderland")).await,
            AuthResult::Failure
        );
        assert_eq!(auth(plain("", "mallory", "x")).await, AuthResult::Failure);
        // The grant rides on PLAIN, not on EXTERNAL.
        assert_eq!(
            auth(plain("", "root", "toor")).await,
            ok("Root", Some(root))
        );
        assert_eq!(
            auth(external(&cert.to_uppercase(), "")).await,
            ok("Root", None)
        );
        assert_eq!(auth(external(&cert, "root")).await, ok("Root", None));
        assert_eq!(auth(external(&cert, "alice")).await, AuthResult::Failure);
        assert_eq!(
            auth(external(&"00".repeat(32), "")).await,
            AuthResult::Failure
        );
    }

    /// Account lookups through [`PolicyAuth`]: found (as listed, with its id, any case, a name needing escapes), not
    /// found.
    #[tokio::test]
    async fn the_fake_service_answers_account_lookups() {
        let b = policy_auth(vec![
            FakeAccount {
                id: 7,
                ..FakeAccount::new("Alice", "wonderland")
            },
            FakeAccount {
                id: 9,
                ..FakeAccount::new("a[b]", "x")
            },
        ])
        .await;
        let lookup = |name: &str| b.account_lookup(name.into(), "t-1".into());
        let found = |name: &str, id| AccountLookupResult::Found {
            name: name.into(),
            id,
        };
        assert_eq!(lookup("alice").await, found("Alice", 7));
        assert_eq!(lookup("A[B]").await, found("a[b]", 9));
        assert_eq!(lookup("mallory").await, AccountLookupResult::NotFound);
        assert_eq!(lookup("al ice").await, AccountLookupResult::NotFound);
    }
}
