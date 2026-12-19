//! [`PolicyAuth`] against a mock policy service over mutual TLS (a hyper server on loopback): allow, deny, every way
//! the service can fail (all fail closed), failover, the client certificate, the server pin, the queue bounds and
//! redaction.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use ircu3_irc::sasl::{AuthRequest, AuthResult, ServiceOper};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, Error, SignatureScheme};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use super::*;

/// What the mock answers.
#[derive(Clone)]
enum Behaviour {
    Reply(u16, String),
    /// Never answers.
    Hang,
    /// Answers after a delay.
    Slow(Duration, u16, String),
}

/// One request the mock saw.
#[derive(Debug, Clone)]
struct Seen {
    path: String,
    /// SHA-256 of the client certificate.
    client_cert: Option<String>,
    authorization: Option<String>,
    request_id: Option<String>,
    body: serde_json::Value,
}

struct Mock {
    addr: SocketAddr,
    /// SHA-256 of its certificate.
    pin: [u8; 32],
    /// SHA-256 of its certificate's public key.
    key_pin: [u8; 32],
    seen: Arc<Mutex<Vec<Seen>>>,
    behaviour: Arc<Mutex<Behaviour>>,
    /// Requests being answered now.
    live: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Mock {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Mock {
    fn set(&self, b: Behaviour) {
        *self.behaviour.lock().expect("lock") = b;
    }

    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().expect("lock").clone()
    }
}

/// Any client certificate is required and accepted (the test checks which one came).
#[derive(Debug)]
struct RequireClientCert;

impl ClientCertVerifier for RequireClientCert {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }
    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        Ok(ClientCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// A self-signed certificate for `san`: PEM, key PEM, DER, SHA-256.
struct Cert {
    pem: String,
    key_pem: String,
    der: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    sha: [u8; 32],
}

fn self_signed(san: &str) -> Cert {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("keygen");
    let cert = CertificateParams::new(vec![san.to_string()])
        .expect("params")
        .self_signed(&key)
        .expect("sign");
    finish(cert, key)
}

fn finish(cert: rcgen::Certificate, key: KeyPair) -> Cert {
    let der = CertificateDer::from(cert.der().to_vec());
    Cert {
        pem: cert.pem(),
        key_pem: key.serialize_pem(),
        sha: Sha256::digest(der.as_ref()).into(),
        der,
        key: PrivateKeyDer::try_from(key.serialize_der()).expect("pkcs8"),
    }
}

/// A CA and a leaf for `san` signed by it: (CA, leaf).
fn ca_and_leaf(san: &str) -> (Cert, Cert) {
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("keygen");
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).expect("sign");
    let issuer = Issuer::new(ca_params, ca_key);
    let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("keygen");
    let leaf = CertificateParams::new(vec![san.to_string()])
        .expect("params")
        .signed_by(&leaf_key, &issuer)
        .expect("sign");
    let ca_der = CertificateDer::from(ca_cert.der().to_vec());
    let ca = Cert {
        pem: ca_cert.pem(),
        key_pem: String::new(),
        sha: Sha256::digest(ca_der.as_ref()).into(),
        der: ca_der,
        key: PrivateKeyDer::try_from(KeyPair::generate().expect("k").serialize_der()).expect("k"),
    };
    (ca, finish(leaf, leaf_key))
}

async fn mock(behaviour: Behaviour) -> Mock {
    mock_with(self_signed("localhost"), behaviour).await
}

async fn mock_with(cert: Cert, behaviour: Behaviour) -> Mock {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("versions")
        .with_client_cert_verifier(Arc::new(RequireClientCert))
        .with_single_cert(vec![cert.der.clone()], cert.key.clone_key())
        .expect("server config");
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let behaviour = Arc::new(Mutex::new(behaviour));
    let live = Arc::new(AtomicUsize::new(0));
    let (s, b, l) = (Arc::clone(&seen), Arc::clone(&behaviour), Arc::clone(&live));
    let task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let (acceptor, seen, behaviour, live) = (
                acceptor.clone(),
                Arc::clone(&s),
                Arc::clone(&b),
                Arc::clone(&l),
            );
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let client_cert = tls
                    .get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|c| c.first())
                    .map(|c| hex::encode(Sha256::digest(c.as_ref())));
                let service = hyper::service::service_fn(move |req: Request<Incoming>| {
                    let (seen, behaviour, live, client_cert) = (
                        Arc::clone(&seen),
                        Arc::clone(&behaviour),
                        Arc::clone(&live),
                        client_cert.clone(),
                    );
                    async move {
                        let header = |n: &str| {
                            req.headers()
                                .get(n)
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_string)
                        };
                        let (authorization, request_id) =
                            (header("authorization"), header("x-request-id"));
                        let path = req.uri().path().to_string();
                        let body = req.into_body().collect().await.expect("body").to_bytes();
                        seen.lock().expect("lock").push(Seen {
                            path,
                            client_cert,
                            authorization,
                            request_id,
                            body: serde_json::from_slice(&body).unwrap_or_default(),
                        });
                        live.fetch_add(1, Ordering::SeqCst);
                        let b = behaviour.lock().expect("lock").clone();
                        let (status, text) = match b {
                            Behaviour::Reply(s, t) => (s, t),
                            Behaviour::Slow(d, s, t) => {
                                tokio::time::sleep(d).await;
                                (s, t)
                            }
                            Behaviour::Hang => std::future::pending().await,
                        };
                        live.fetch_sub(1, Ordering::SeqCst);
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(status)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(text)))
                                .expect("response"),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            });
        }
    });
    Mock {
        addr,
        pin: cert.sha,
        key_pin: crate::tls::cert_key_sha256(&cert.der).expect("parses"),
        seen,
        behaviour,
        live,
        task,
    }
}

/// A temp dir with the node's certificate (`node.crt`, `node.key` 0600).
struct Files {
    dir: PathBuf,
    node: Cert,
}

impl Drop for Files {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn files() -> Files {
    static N: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "ircd-policy-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let node = self_signed("hub1");
    std::fs::write(dir.join("node.crt"), &node.pem).expect("write");
    write_private(&dir.join("node.key"), &node.key_pem);
    Files { dir, node }
}

fn write_private(path: &Path, text: &str) {
    std::fs::write(path, text).expect("write");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }
}

fn config(f: &Files, endpoints: &[String], pins: &[[u8; 32]]) -> PolicyConfig {
    PolicyConfig {
        endpoints: endpoints
            .iter()
            .map(|e| endpoint(e).expect("endpoint"))
            .collect(),
        client_cert: f.dir.join("node.crt"),
        client_key: f.dir.join("node.key"),
        server_cert_sha256: pins.to_vec(),
        server_key_sha256: Vec::new(),
        ca_file: None,
        token: None,
        timeout: Duration::from_millis(500),
        max_inflight: 8,
        sasl_plain: true,
        sasl_external: true,
    }
}

fn url(m: &Mock) -> String {
    format!("https://127.0.0.1:{}/irc", m.addr.port())
}

fn backend(f: &Files, m: &Mock) -> PolicyAuth {
    PolicyAuth::new(&config(f, &[url(m)], &[m.pin]), "hub1").expect("backend")
}

fn plain(account: &str, password: &str) -> AuthRequest {
    AuthRequest::Plain {
        authzid: String::new(),
        authcid: account.into(),
        password: password.into(),
    }
}

fn ctx(id: &str) -> AuthContext {
    AuthContext {
        peer: Some("192.0.2.9".parse().expect("ip")),
        tls: true,
        cert_sha256: None,
        request_id: id.into(),
        nick: "alice".into(),
    }
}

fn allow(account: &str) -> Behaviour {
    Behaviour::Reply(
        200,
        format!(
            r#"{{"v":1,"decision":"allow","set":{{"account":{{"name":"{account}","id":7}}}}}}"#
        ),
    )
}

#[tokio::test]
async fn allow_logs_in_with_the_account_id_and_the_request_is_as_specified() {
    let f = files();
    let m = mock(allow("alice")).await;
    let b = backend(&f, &m);
    assert_eq!(
        b.authenticate(plain("alice", "pw 123456"), ctx("hub1-3-1"))
            .await,
        AuthResult::Success {
            account: "alice".into(),
            account_id: 7,
            account_flags: 0,
            oper: None
        }
    );
    let seen = m.seen();
    assert_eq!(seen.len(), 1);
    let s = &seen[0];
    assert_eq!(s.path, "/irc/v1/sasl");
    assert_eq!(s.request_id.as_deref(), Some("hub1-3-1"));
    assert_eq!(s.authorization, None, "no bearer token unless configured");
    // The node authenticated with its own certificate (mutual TLS).
    assert_eq!(
        s.client_cert.as_deref(),
        Some(hex::encode(f.node.sha).as_str())
    );
    assert_eq!(s.body["v"], 1);
    assert_eq!(s.body["request_id"], "hub1-3-1");
    assert_eq!(s.body["server"], "hub1");
    assert_eq!(s.body["conn"]["ip"], "192.0.2.9");
    assert_eq!(s.body["user"]["nick"], "alice");
    assert_eq!(s.body["sasl"]["mechanism"], "PLAIN");
    assert_eq!(s.body["sasl"]["step"], 0);
}

#[tokio::test]
async fn a_grant_rides_on_plain_but_not_on_external() {
    let f = files();
    let m = mock(Behaviour::Reply(
        200,
        r#"{"v":1,"decision":"allow","set":{"account":{"name":"root"},"oper":{"class":"admin"}}}"#
            .into(),
    ))
    .await;
    let b = backend(&f, &m);
    assert_eq!(
        b.authenticate(plain("root", "pw"), ctx("r-1")).await,
        AuthResult::Success {
            account: "root".into(),
            account_id: 0,
            account_flags: 0,
            oper: Some(ServiceOper {
                class: "admin".into(),
                scope: None
            })
        }
    );
    let external = AuthRequest::External {
        cert_sha256: "ab".repeat(32),
        authzid: String::new(),
    };
    assert_eq!(
        b.authenticate(external, ctx("r-2")).await,
        AuthResult::Success {
            account: "root".into(),
            account_id: 0,
            account_flags: 0,
            oper: None
        }
    );
    assert_eq!(m.seen()[1].body["sasl"]["mechanism"], "EXTERNAL");
    assert_eq!(
        m.seen()[1].body["conn"]["tls"]["cert_sha256"],
        "ab".repeat(32)
    );
}

/// Every way the service can fail is a failed login (`904`), never a success.
#[tokio::test]
async fn every_failure_fails_closed() {
    let f = files();
    for (behaviour, why) in [
        (
            Behaviour::Reply(
                200,
                r#"{"v":1,"decision":"deny","reason":"bad password"}"#.into(),
            ),
            "deny",
        ),
        (Behaviour::Reply(500, "{}".into()), "5xx"),
        (
            Behaviour::Reply(503, allow_text("alice")),
            "5xx with an allow body",
        ),
        (
            Behaviour::Reply(403, allow_text("alice")),
            "4xx with an allow body",
        ),
        (Behaviour::Reply(200, "<html>".into()), "bad JSON"),
        (
            Behaviour::Reply(
                200,
                r#"{"v":1,"decision":"allow","set":{"account":{"name":"alice"},"host":"x"}}"#
                    .into(),
            ),
            "unknown set key",
        ),
        (
            Behaviour::Reply(200, allow_text("abcdefghijklm")),
            "13-byte account",
        ),
        (
            Behaviour::Reply(200, "x".repeat(client::MAX_BODY + 1)),
            "over-long body",
        ),
        (Behaviour::Hang, "timeout"),
    ] {
        let m = mock(behaviour).await;
        let b = backend(&f, &m);
        assert_eq!(
            b.authenticate(plain("alice", "pw"), ctx("x-1")).await,
            AuthResult::Failure,
            "{why}"
        );
    }
}

fn allow_text(account: &str) -> String {
    let Behaviour::Reply(_, t) = allow(account) else {
        unreachable!()
    };
    t
}

#[tokio::test]
async fn a_refused_connection_fails_closed() {
    let f = files();
    // A port nobody listens on.
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        l.local_addr().expect("addr").port()
    };
    let b = PolicyAuth::new(
        &config(&f, &[format!("https://127.0.0.1:{port}")], &[[0; 32]]),
        "hub1",
    )
    .expect("backend");
    assert_eq!(
        b.authenticate(plain("alice", "pw"), ctx("x-1")).await,
        AuthResult::Failure
    );
}

/// Endpoints are replicas: a refused connection, a timeout or a 5xx moves on to the next; a 4xx does not.
#[tokio::test]
async fn failover_tries_the_next_endpoint() {
    let f = files();
    let down = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        format!("https://127.0.0.1:{}", l.local_addr().expect("addr").port())
    };
    let broken = mock(Behaviour::Reply(502, String::new())).await;
    let hung = mock(Behaviour::Hang).await;
    let good = mock(allow("alice")).await;
    let cfg = config(
        &f,
        &[down, url(&broken), url(&hung), url(&good)],
        &[broken.pin, hung.pin, good.pin],
    );
    let b = PolicyAuth::new(&cfg, "hub1").expect("backend");
    assert!(matches!(
        b.authenticate(plain("alice", "pw"), ctx("f-1")).await,
        AuthResult::Success { .. }
    ));
    assert_eq!(
        (broken.seen().len(), hung.seen().len(), good.seen().len()),
        (1, 1, 1)
    );

    let refusing = mock(Behaviour::Reply(401, String::new())).await;
    let cfg = config(&f, &[url(&refusing), url(&good)], &[refusing.pin, good.pin]);
    let b = PolicyAuth::new(&cfg, "hub1").expect("backend");
    assert_eq!(
        b.authenticate(plain("alice", "pw"), ctx("f-2")).await,
        AuthResult::Failure
    );
    assert_eq!(good.seen().len(), 1, "a 4xx is final");
}

/// The service is authenticated by its certificate: a certificate whose SHA-256 is not pinned is refused before any
/// request is sent.
#[tokio::test]
async fn a_wrong_server_pin_is_refused() {
    let f = files();
    let m = mock(allow("alice")).await;
    let b = PolicyAuth::new(&config(&f, &[url(&m)], &[[7; 32]]), "hub1").expect("backend");
    assert_eq!(
        b.authenticate(plain("alice", "pw"), ctx("p-1")).await,
        AuthResult::Failure
    );
    assert!(m.seen().is_empty(), "nothing reached the impostor");
}

/// The service pinned by its public key (`server_key_sha256`) alone, or by both kinds, is admitted; a key pin of
/// another key is refused.
#[tokio::test]
async fn a_key_pinned_server_is_admitted() {
    let f = files();
    let m = mock(allow("alice")).await;
    let mut cfg = config(&f, &[url(&m)], &[]);
    cfg.server_key_sha256 = vec![m.key_pin];
    let b = PolicyAuth::new(&cfg, "hub1").expect("backend");
    assert!(matches!(
        b.authenticate(plain("alice", "pw"), ctx("k-1")).await,
        AuthResult::Success { .. }
    ));
    cfg.server_cert_sha256 = vec![[7; 32]];
    let b = PolicyAuth::new(&cfg, "hub1").expect("backend");
    assert!(matches!(
        b.authenticate(plain("alice", "pw"), ctx("k-2")).await,
        AuthResult::Success { .. }
    ));
    cfg.server_key_sha256 = vec![[8; 32]];
    let b = PolicyAuth::new(&cfg, "hub1").expect("backend");
    assert_eq!(
        b.authenticate(plain("alice", "pw"), ctx("k-3")).await,
        AuthResult::Failure
    );
}

/// `ca_file`: the service's chain must lead to the CA and name the endpoint's host.
#[tokio::test]
async fn a_ca_file_verifies_the_chain_and_the_name() {
    let f = files();
    let (ca, leaf) = ca_and_leaf("localhost");
    std::fs::write(f.dir.join("ca.pem"), &ca.pem).expect("write");
    let m = mock_with(leaf, allow("alice")).await;
    let mut cfg = config(
        &f,
        &[format!("https://localhost:{}/irc", m.addr.port())],
        &[],
    );
    cfg.ca_file = Some(f.dir.join("ca.pem"));
    let b = PolicyAuth::new(&cfg, "hub1").expect("backend");
    assert!(matches!(
        b.authenticate(plain("alice", "pw"), ctx("c-1")).await,
        AuthResult::Success { .. }
    ));
    // The same certificate under another name, or another CA, is refused.
    cfg.endpoints = vec![endpoint(&url(&m)).expect("endpoint")];
    let b = PolicyAuth::new(&cfg, "hub1").expect("backend");
    assert_eq!(
        b.authenticate(plain("alice", "pw"), ctx("c-2")).await,
        AuthResult::Failure,
        "127.0.0.1 is not the certificate's name"
    );
    let (other, _) = ca_and_leaf("localhost");
    std::fs::write(f.dir.join("ca.pem"), &other.pem).expect("write");
    cfg.endpoints =
        vec![endpoint(&format!("https://localhost:{}/irc", m.addr.port())).expect("ep")];
    let b = PolicyAuth::new(&cfg, "hub1").expect("backend");
    assert_eq!(
        b.authenticate(plain("alice", "pw"), ctx("c-3")).await,
        AuthResult::Failure,
        "another CA"
    );
    assert_eq!(m.seen().len(), 1);
}

#[tokio::test]
async fn a_bearer_token_is_sent_only_when_configured_and_never_shown() {
    let f = files();
    let m = mock(allow("alice")).await;
    write_private(&f.dir.join("token"), "s3cr3t-token\n");
    let mut cfg = config(&f, &[url(&m)], &[m.pin]);
    cfg.token = Some(read_token(&f.dir.join("token")).expect("token"));
    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains("s3cr3t"), "{dbg}");
    assert!(dbg.contains("<redacted>"), "{dbg}");
    let b = PolicyAuth::new(&cfg, "hub1").expect("backend");
    b.authenticate(plain("alice", "pw"), ctx("t-1")).await;
    assert_eq!(
        m.seen()[0].authorization.as_deref(),
        Some("Bearer s3cr3t-token")
    );
}

/// At most `max_inflight` requests reach the service at once; more wait in the shared queue (bounded, a share per
/// address), and one beyond the queue fails at once.
#[tokio::test]
async fn the_queue_bounds_apply() {
    let f = files();
    let m = mock(Behaviour::Slow(
        Duration::from_millis(300),
        200,
        allow_text("alice"),
    ))
    .await;
    let mut cfg = config(&f, &[url(&m)], &[m.pin]);
    cfg.max_inflight = 2;
    cfg.timeout = Duration::from_secs(5);
    let b = Arc::new(PolicyAuth::new(&cfg, "hub1").expect("backend"));
    let spawn = |ip: &str, id: &str| {
        let b = Arc::clone(&b);
        let ctx = AuthContext {
            peer: Some(ip.parse().expect("ip")),
            ..ctx(id)
        };
        tokio::spawn(async move { b.authenticate(plain("alice", "pw"), ctx).await })
    };
    let mut tasks = Vec::new();
    for n in 0..2 + MAX_WAITING_PER_ADDR {
        tasks.push(spawn("198.51.100.1", &format!("q-{n}")));
    }
    for _ in 0..500 {
        if b.admission().waiting() == MAX_WAITING_PER_ADDR {
            break;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert_eq!(b.admission().waiting(), MAX_WAITING_PER_ADDR);
    assert!(m.live.load(Ordering::SeqCst) <= 2);
    // The address has its share of the queue: refused at once.
    let ctx_busy = AuthContext {
        peer: Some("198.51.100.1".parse().expect("ip")),
        ..ctx("q-busy")
    };
    let busy = tokio::time::timeout(
        Duration::from_millis(200),
        b.authenticate(plain("alice", "pw"), ctx_busy),
    )
    .await
    .expect("answered at once");
    assert_eq!(busy, AuthResult::Failure);
    for t in tasks {
        assert!(matches!(t.await.expect("join"), AuthResult::Success { .. }));
    }
    assert_eq!(b.admission().waiting(), 0);
    assert_eq!(b.admission().free(), 2);
}

/// A cancelled request (`AUTHENTICATE *`, a closed connection) frees its slot.
#[tokio::test]
async fn a_cancelled_request_frees_its_slot() {
    let f = files();
    let m = mock(Behaviour::Hang).await;
    let mut cfg = config(&f, &[url(&m)], &[m.pin]);
    cfg.max_inflight = 1;
    cfg.timeout = Duration::from_secs(30);
    let b = PolicyAuth::new(&cfg, "hub1").expect("backend");
    let first = tokio::spawn(b.authenticate(plain("alice", "pw"), ctx("k-1")));
    for _ in 0..500 {
        if !m.seen().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert_eq!(b.admission().free(), 0);
    first.abort();
    let _ = first.await;
    assert_eq!(b.admission().free(), 1);
    m.set(allow("alice"));
    assert!(matches!(
        b.authenticate(plain("alice", "pw"), ctx("k-2")).await,
        AuthResult::Success { .. }
    ));
}

/// The node's client key must be owner-only, as the mesh key.
#[test]
fn a_loose_client_key_is_refused() {
    let f = files();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            f.dir.join("node.key"),
            std::fs::Permissions::from_mode(0o644),
        )
        .expect("chmod");
        let cfg = config(&f, &["https://127.0.0.1:1".to_string()], &[[0; 32]]);
        let err = PolicyAuth::new(&cfg, "hub1").err().expect("refused");
        assert!(err.to_string().contains("chmod 600"), "{err}");
    }
}

fn file(toml_text: &str) -> PolicyFile {
    toml::from_str(toml_text).expect("toml")
}

fn parse(toml_text: &str) -> Result<PolicyConfig, (&'static str, String)> {
    policy_config(
        file(toml_text),
        Path::new("node.crt"),
        Path::new("node.key"),
    )
}

#[test]
fn the_config_has_defaults_and_validates() {
    let pin = "ab".repeat(32);
    let c = parse(&format!(
        "endpoints = [\"https://api.example.net:8443/irc/\", \"https://[2001:db8::1]/irc\"]\nserver_cert_sha256 = \"{pin}\"\n"
    ))
    .expect("valid");
    assert_eq!(c.endpoints[0].host, "api.example.net");
    assert_eq!(c.endpoints[0].port, 8443);
    assert_eq!(c.endpoints[0].path, "/irc");
    assert_eq!(c.endpoints[1].host, "2001:db8::1");
    assert_eq!(c.endpoints[1].authority(), "[2001:db8::1]:443");
    assert_eq!(c.client_cert, PathBuf::from("node.crt"));
    assert_eq!(c.client_key, PathBuf::from("node.key"));
    assert_eq!(c.timeout, Duration::from_millis(DEFAULT_TIMEOUT_MS));
    assert_eq!(c.max_inflight, DEFAULT_MAX_INFLIGHT);
    assert!(c.sasl_plain && c.sasl_external);
    assert_eq!(c.token, None);

    let c = parse(&format!(
        "endpoints = [\"http://127.0.0.1:8080\"]\nsasl_mechanisms = [\"EXTERNAL\"]\nserver_cert_sha256 = [\"{pin}\", \"{pin}\"]\ntimeout_ms = 250\nmax_inflight = 3\nclient_cert = \"p.crt\"\nclient_key = \"p.key\"\n"
    ))
    .expect("valid");
    assert!(!c.endpoints[0].https);
    assert!(!c.sasl_plain && c.sasl_external);
    assert_eq!(c.server_cert_sha256.len(), 2);
    assert!(c.server_key_sha256.is_empty());
    let k = parse(&format!(
        "endpoints = [\"https://x\"]\nserver_key_sha256 = \"{pin}\"\n"
    ))
    .expect("a key pin alone");
    assert_eq!(
        (k.server_cert_sha256.len(), k.server_key_sha256.len()),
        (0, 1)
    );
    assert_eq!((c.timeout, c.max_inflight), (Duration::from_millis(250), 3));
    assert_eq!(c.client_cert, PathBuf::from("p.crt"));

    for (text, field) in [
        ("endpoints = []".to_string(), "policy.endpoints"),
        ("endpoints = [\"ftp://x\"]".into(), "policy.endpoints"),
        ("endpoints = [\"https://u:p@x\"]".into(), "policy.endpoints"),
        (
            "endpoints = [\"https://x/?a=1\"]".into(),
            "policy.endpoints",
        ),
        (
            "endpoints = [\"https://x\"]".into(),
            "policy.server_cert_sha256",
        ),
        (
            format!(
                "endpoints = [\"https://x\"]\nserver_cert_sha256 = \"{}\"",
                "zz".repeat(32)
            ),
            "policy.server_cert_sha256",
        ),
        (
            format!(
                "endpoints = [\"https://x\"]\nserver_key_sha256 = [\"{}\"]",
                "zz".repeat(32)
            ),
            "policy.server_key_sha256",
        ),
        (
            format!(
                "endpoints = [\"https://x\"]\nserver_key_sha256 = [{}]",
                ["1", "2", "3", "4", "5"]
                    .map(|d| format!("\"{}\"", d.repeat(64)))
                    .join(", ")
            ),
            "policy.server_key_sha256",
        ),
        (
            format!("endpoints = [\"https://x\"]\nserver_cert_sha256 = \"{pin}\"\ntimeout_ms = 0"),
            "policy.timeout_ms",
        ),
        (
            format!(
                "endpoints = [\"https://x\"]\nserver_cert_sha256 = \"{pin}\"\nmax_inflight = 0"
            ),
            "policy.max_inflight",
        ),
        (
            format!(
                "endpoints = [\"https://x\"]\nserver_cert_sha256 = \"{pin}\"\nsasl_mechanisms = []"
            ),
            "policy.sasl_mechanisms",
        ),
        (
            format!(
                "endpoints = [\"https://x\"]\nserver_cert_sha256 = \"{pin}\"\nsasl_mechanisms = [\"SCRAM-SHA-256\"]"
            ),
            "policy.sasl_mechanisms",
        ),
        (
            format!(
                "endpoints = [\"https://x\"]\nserver_cert_sha256 = \"{pin}\"\nclient_cert = \"a\""
            ),
            "policy.client_key",
        ),
        (
            format!(
                "endpoints = [\"https://x\"]\nserver_cert_sha256 = \"{pin}\"\ntoken_file = \"/nonexistent/token\""
            ),
            "policy.token_file",
        ),
    ] {
        assert_eq!(
            parse(&text).map(|_| ()).map_err(|(f, _)| f),
            Err(field),
            "{text}"
        );
    }
    assert!(
        toml::from_str::<PolicyFile>("endpoints = []\nhooks = []").is_err(),
        "unknown key"
    );
}

/// `http://` is for a loopback sidecar; elsewhere only test-control builds (test networks) accept it.
#[test]
fn plain_http_only_to_loopback() {
    for host in ["127.0.0.1", "[::1]", "localhost"] {
        assert!(
            parse(&format!("endpoints = [\"http://{host}:9000\"]")).is_ok(),
            "{host}"
        );
    }
    let remote = parse("endpoints = [\"http://policyd:8080\"]");
    assert_eq!(remote.is_ok(), cfg!(feature = "test-control"), "{remote:?}");
}

#[test]
fn a_loose_token_file_is_refused() {
    let f = files();
    let path = f.dir.join("token");
    std::fs::write(&path, "tok").expect("write");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).expect("chmod");
        assert!(read_token(&path).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }
    assert_eq!(read_token(&path).expect("token").expose(), "tok");
    std::fs::write(&path, "two words").expect("write");
    assert!(read_token(&path).is_err());
}
