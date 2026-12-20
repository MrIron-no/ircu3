//! An async IRC test client: plaintext or TLS, a registration helper with
//! optional IRCv3 capability negotiation and SASL PLAIN, and a background reader that keeps every
//! received line and feeds an [`ircu3_irc::client_model::ClientModel`].
//!
//! - **TLS** trusts any server certificate (test servers use self-signed ones) but still checks
//!   handshake signatures; the protocol version can be pinned ([`TlsVersion`]) to check that a
//!   listener speaks TLS 1.2 and 1.3.
//! - **Lines**: the reader splits on `\n`, drops a trailing `\r` and keeps each line as text (lossy
//!   UTF-8). Every line is fed to the model, so the model reflects everything ever received.
//!   `PING` is answered with `PONG` by the reader itself.
//! - **Bounds**: a partial line longer than [`MAX_PARTIAL_LINE`] bytes fails the client (the
//!   reader stops and the connection counts as closed, with the reason in `expect` errors). The
//!   transcript keeps only the last [`MAX_TRANSCRIPT_LINES`] lines: older ones are dropped, even
//!   if `take_lines` or `expect` have not seen them yet (the model still saw every line).
//! - Two independent cursors read the transcript: [`IrcClient::take_lines`] drains what it has
//!   not returned yet, and [`IrcClient::expect`] searches past its own last match.
//! - **Registration** ([`IrcClient::register`]): with capabilities, `CAP LS 302` first, then
//!   `NICK`/`USER`; `CAP REQ` for the wanted capabilities the server offers (`message-tags`,
//!   `server-time`, `multi-prefix`, and `sasl` when SASL is asked for), SASL PLAIN if acked, then
//!   `CAP END`. A failed SASL login (`904`) does not fail registration: the client registers
//!   without an account, as a real client would, and the outcome is reported.

use std::collections::{BTreeSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, anyhow, bail};
use base64::Engine;
use ircu3_irc::client_model::{ClientModel, ComparableView};
use ircu3_irc::line::{IrcLine, parse};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;

/// Capabilities [`IrcClient::register`] asks for when the server offers them (`sasl` only with
/// SASL credentials).
pub const WANTED_CAPS: [&str; 3] = ["message-tags", "server-time", "multi-prefix"];
/// Default budget of [`IrcClient::register`].
pub const REGISTER_TIMEOUT: Duration = Duration::from_secs(20);
/// Default budget of a whole `Network::irc_connect` (connection retries included).
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// Longest partial line (bytes without `\n`) the reader buffers before failing the client.
pub const MAX_PARTIAL_LINE: usize = 64 * 1024;
/// Lines the transcript keeps; older lines are dropped (see module docs).
pub const MAX_TRANSCRIPT_LINES: usize = 100_000;
/// SNI sent on TLS connections; the server certificate is not checked against it.
const SNI: &str = "ircu3.test";

/// A client handle of `Network::irc_connect`, unique within one network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClientId(pub u64);

/// Protocol versions a TLS client offers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TlsVersion {
    /// TLS 1.2 and 1.3.
    #[default]
    Any,
    /// TLS 1.2 only.
    Tls12,
    /// TLS 1.3 only.
    Tls13,
}

/// How `Network::irc_connect` connects and registers a client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrcConnectOpts {
    /// Requested nick; also the `USER` name.
    pub nick: String,
    /// TLS client port (6697) instead of the plaintext one (6667).
    pub tls: bool,
    /// Versions offered when `tls`.
    pub tls_version: TlsVersion,
    /// Negotiate IRCv3 capabilities ([`WANTED_CAPS`]).
    pub caps: bool,
    /// SASL PLAIN `(account, password)`; implies `caps`.
    pub sasl: Option<(String, String)>,
    /// Budget of the whole connect, connection retries included.
    pub timeout: Duration,
    /// More capabilities to request when offered, after [`WANTED_CAPS`] and `sasl`.
    pub extra_caps: Vec<String>,
    /// `HYDRA ATTACH <session> <token>` after SASL, before `CAP END` (hydra.md): the connection registers as a
    /// standby of the session (`NICK`/`USER` are ignored). Implies `caps` and [`HYDRA_CAP`].
    pub hydra_attach: Option<(String, String)>,
    /// The client's address where the backend chooses it: the sim gives each connection its own unless set (one
    /// client host with several connections, as Hydra's address check wants, sets it). Docker ignores it: every
    /// client connects from the Docker host.
    pub from_ip: Option<String>,
    /// `RESUME <token>` after SASL (and any attach), before `CAP END` (resume.md): the connection resumes the session
    /// the token names, or registers as usual after `FAIL RESUME`. Implies `caps` and [`RESUME_CAP`].
    pub resume: Option<String>,
}

impl IrcConnectOpts {
    /// Plaintext, no capabilities, no SASL.
    pub fn new(nick: &str) -> Self {
        Self {
            nick: nick.to_string(),
            tls: false,
            tls_version: TlsVersion::Any,
            caps: false,
            sasl: None,
            timeout: CONNECT_TIMEOUT,
            extra_caps: Vec::new(),
            hydra_attach: None,
            from_ip: None,
            resume: None,
        }
    }

    /// Resume the session of `token` (see [`IrcConnectOpts::resume`]).
    pub fn resume(mut self, token: &str) -> Self {
        self.caps = true;
        self.resume = Some(token.to_string());
        self
    }

    /// Connect from `ip` where the backend chooses the client's address (see [`IrcConnectOpts::from_ip`]).
    pub fn from_ip(mut self, ip: &str) -> Self {
        self.from_ip = Some(ip.to_string());
        self
    }

    /// Connect with TLS offering `version`.
    pub fn tls(mut self, version: TlsVersion) -> Self {
        self.tls = true;
        self.tls_version = version;
        self
    }

    /// Negotiate [`WANTED_CAPS`].
    pub fn caps(mut self) -> Self {
        self.caps = true;
        self
    }

    /// Log in with SASL PLAIN (and negotiate capabilities).
    pub fn sasl(mut self, account: &str, password: &str) -> Self {
        self.caps = true;
        self.sasl = Some((account.to_string(), password.to_string()));
        self
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Also request `caps` when the server offers them (and negotiate capabilities).
    pub fn extra_caps(mut self, caps: &[&str]) -> Self {
        self.caps = true;
        self.extra_caps
            .extend(caps.iter().map(|c| (*c).to_string()));
        self
    }

    /// Attach as a standby of Hydra session `session` with `token` (see [`IrcConnectOpts::hydra_attach`]);
    /// combine with [`IrcConnectOpts::sasl`] as the session's account.
    pub fn hydra_attach(mut self, session: &str, token: &str) -> Self {
        self.caps = true;
        self.hydra_attach = Some((session.to_string(), token.to_string()));
        self
    }
}

/// The Hydra capability (hydra.md).
pub const HYDRA_CAP: &str = "undernet.org/hydra";
/// The resume capability (resume.md, spec `draft/resume-0.6`).
pub const RESUME_CAP: &str = "undernet.org/resume";

/// The capabilities registration asks for, in order, when offered: [`WANTED_CAPS`], `sasl` with SASL credentials,
/// then `opts.extra_caps` and [`HYDRA_CAP`] for an attach, each once; with [`HYDRA_CAP`] also `echo-message`, which a
/// Hydra session needs on every connection.
pub fn wanted_caps(opts: &IrcConnectOpts) -> Vec<String> {
    let mut want: Vec<String> = WANTED_CAPS.iter().map(|c| (*c).to_string()).collect();
    if opts.sasl.is_some() {
        want.push("sasl".into());
    }
    let hydra = opts.hydra_attach.as_ref().map(|_| HYDRA_CAP.to_string());
    let resume = opts.resume.as_ref().map(|_| RESUME_CAP.to_string());
    for c in opts.extra_caps.iter().cloned().chain(hydra).chain(resume) {
        if !want.contains(&c) {
            want.push(c);
        }
    }
    if want.iter().any(|c| c == HYDRA_CAP) && !want.iter().any(|c| c == "echo-message") {
        want.push("echo-message".into());
    }
    want
}

/// The `HYDRA ATTACH` line of `opts`, if it attaches.
pub fn hydra_attach_line(opts: &IrcConnectOpts) -> Option<String> {
    opts.hydra_attach
        .as_ref()
        .map(|(session, token)| format!("HYDRA ATTACH {session} {token}"))
}

/// The `RESUME` line of `opts`, if it resumes.
pub fn resume_line(opts: &IrcConnectOpts) -> Option<String> {
    opts.resume.as_ref().map(|token| format!("RESUME {token}"))
}

/// The token of a `RESUME TOKEN <token>` line.
pub fn resume_token(l: &IrcLine) -> Option<String> {
    (l.command == "RESUME" && l.params.first().is_some_and(|p| p == "TOKEN"))
        .then(|| l.params.get(1).cloned())
        .flatten()
}

/// Outcome of a SASL exchange during registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaslOutcome {
    /// `903`.
    Success,
    /// `904` (or another failure numeric: 902, 905, 906, 908).
    Failure,
    /// The server did not ack the `sasl` capability.
    NotOffered,
}

/// What [`IrcClient::register`] achieved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registration {
    /// Nick from `001`.
    pub nick: String,
    /// Capabilities the server acked.
    pub caps: BTreeSet<String>,
    /// `None` when no SASL was asked for.
    pub sasl: Option<SaslOutcome>,
}

#[derive(Debug)]
struct Inner {
    /// The last (at most [`MAX_TRANSCRIPT_LINES`]) lines received, in order.
    lines: VecDeque<String>,
    /// Index of the first line [`IrcClient::take_lines`] has not returned.
    drained: usize,
    /// Index after the last [`IrcClient::expect`] match.
    expect_from: usize,
    model: ClientModel,
    /// The connection ended (EOF or error).
    closed: bool,
    /// Why the client failed the connection itself (e.g. an overlong line).
    failure: Option<String>,
}

impl Inner {
    fn new(nick: &str) -> Self {
        Self {
            lines: VecDeque::new(),
            drained: 0,
            expect_from: 0,
            model: ClientModel::new(nick),
            closed: false,
            failure: None,
        }
    }

    /// Appends `line`, keeping at most `max` lines; cursors pointing into dropped lines move to
    /// the oldest kept one.
    fn push_line(&mut self, line: String, max: usize) {
        self.lines.push_back(line);
        let excess = self.lines.len().saturating_sub(max);
        if excess > 0 {
            self.lines.drain(..excess);
            self.drained = self.drained.saturating_sub(excess);
            self.expect_from = self.expect_from.saturating_sub(excess);
        }
    }

    /// How the connection ended, for `expect` errors.
    fn closed_reason(&self) -> String {
        match &self.failure {
            Some(f) => format!("connection closed ({f})"),
            None => "connection closed".to_string(),
        }
    }
}

/// A connected IRC client (see module docs). Dropping it closes the connection.
pub struct IrcClient {
    inner: Arc<Mutex<Inner>>,
    notify: Arc<Notify>,
    tx: Option<mpsc::UnboundedSender<Vec<u8>>>,
    reader: JoinHandle<()>,
    writer: JoinHandle<()>,
    tls_version: Option<rustls::ProtocolVersion>,
}

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

fn lock(m: &Mutex<Inner>) -> std::sync::MutexGuard<'_, Inner> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// A TLS connector trusting any server certificate, offering `version`.
pub fn tls_connector(version: TlsVersion) -> anyhow::Result<TlsConnector> {
    tls_connector_with_cert(version, None)
}

/// [`tls_connector`] presenting `cert` (PEM certificate and PKCS#8 key) as the client certificate, if given.
pub fn tls_connector_with_cert(
    version: TlsVersion,
    cert: Option<&crate::certs::MemberCert>,
) -> anyhow::Result<TlsConnector> {
    use rustls::pki_types::PrivateKeyDer;
    use rustls::pki_types::pem::PemObject as _;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let versions: &[&'static rustls::SupportedProtocolVersion] = match version {
        TlsVersion::Any => &[&rustls::version::TLS12, &rustls::version::TLS13],
        TlsVersion::Tls12 => &[&rustls::version::TLS12],
        TlsVersion::Tls13 => &[&rustls::version::TLS13],
    };
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(versions)
        .context("TLS protocol versions")?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(TrustAnyServer(
            provider.signature_verification_algorithms,
        )));
    let config = match cert {
        None => builder.with_no_client_auth(),
        Some(c) => {
            let chain = vec![
                CertificateDer::from_pem_slice(c.cert_pem.as_bytes())
                    .context("client certificate PEM")?,
            ];
            let key =
                PrivateKeyDer::from_pem_slice(c.key_pem.as_bytes()).context("client key PEM")?;
            builder
                .with_client_auth_cert(chain, key)
                .context("client certificate")?
        }
    };
    Ok(TlsConnector::from(Arc::new(config)))
}

/// Trusts any server certificate but checks handshake signatures.
#[derive(Debug)]
struct TrustAnyServer(WebPkiSupportedAlgorithms);

impl ServerCertVerifier for TrustAnyServer {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_schemes()
    }
}

/// `AUTHENTICATE` payload of SASL PLAIN: base64 of `account NUL account NUL password`.
pub fn sasl_plain_payload(account: &str, password: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(format!("{account}\0{account}\0{password}"))
}

/// Capability names of a `CAP * LS` value (`name` or `name=value`, space separated).
pub fn cap_names(list: &str) -> BTreeSet<String> {
    list.split_whitespace()
        .map(|c| c.split('=').next().unwrap_or(c).to_string())
        .collect()
}

impl IrcClient {
    /// Connects to `addr` (`host:port`), with TLS offering `tls` if given. `nick` seeds the model
    /// until `001` names the registered nick.
    pub async fn connect(addr: &str, tls: Option<TlsVersion>, nick: &str) -> anyhow::Result<Self> {
        let tcp = TcpStream::connect(addr)
            .await
            .with_context(|| format!("connecting to {addr}"))?;
        tcp.set_nodelay(true).ok();
        match tls {
            None => Ok(Self::spawn(Box::new(tcp), None, nick)),
            Some(version) => {
                let name = ServerName::try_from(SNI).context("SNI")?;
                let stream = tls_connector(version)?
                    .connect(name, tcp)
                    .await
                    .with_context(|| format!("TLS handshake with {addr}"))?;
                let negotiated = stream.get_ref().1.protocol_version();
                Ok(Self::spawn(Box::new(stream), negotiated, nick))
            }
        }
    }

    fn spawn(
        stream: Box<dyn Stream>,
        tls_version: Option<rustls::ProtocolVersion>,
        nick: &str,
    ) -> Self {
        let (mut rd, mut wr) = tokio::io::split(stream);
        let inner = Arc::new(Mutex::new(Inner::new(nick)));
        let notify = Arc::new(Notify::new());
        let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let writer = tokio::spawn(async move {
            while let Some(data) = rx.recv().await {
                if wr.write_all(&data).await.is_err() {
                    break;
                }
            }
            let _ = wr.shutdown().await;
        });
        let reader = {
            let inner = inner.clone();
            let notify = notify.clone();
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut buf: Vec<u8> = Vec::new();
                let mut chunk = vec![0u8; 16 * 1024];
                let mut failure = None;
                loop {
                    let n = match rd.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&chunk[..n]);
                    while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                        let raw: Vec<u8> = buf.drain(..=pos).collect();
                        let raw = raw.strip_suffix(b"\n").unwrap_or(&raw);
                        let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
                        if raw.is_empty() {
                            continue;
                        }
                        let parsed = parse(raw).ok();
                        if let Some(l) = parsed.as_ref().filter(|l| l.command == "PING") {
                            let token = l.params.first().map_or("", String::as_str);
                            let _ = tx.send(format!("PONG :{token}\r\n").into_bytes());
                        }
                        let mut g = lock(&inner);
                        if let Some(l) = &parsed {
                            g.model.apply(l);
                        }
                        g.push_line(
                            String::from_utf8_lossy(raw).into_owned(),
                            MAX_TRANSCRIPT_LINES,
                        );
                        drop(g);
                        notify.notify_waiters();
                    }
                    if buf.len() > MAX_PARTIAL_LINE {
                        failure = Some(format!(
                            "line too long: over {MAX_PARTIAL_LINE} bytes without a line end"
                        ));
                        break;
                    }
                }
                let mut g = lock(&inner);
                g.closed = true;
                g.failure = failure;
                drop(g);
                notify.notify_waiters();
            })
        };
        Self {
            inner,
            notify,
            tx: Some(tx),
            reader,
            writer,
            tls_version,
        }
    }

    /// Negotiated TLS version; `None` for plaintext.
    pub fn tls_version(&self) -> Option<rustls::ProtocolVersion> {
        self.tls_version
    }

    /// Sends one line; `\r\n` is appended.
    pub fn send(&self, line: &str) -> anyhow::Result<()> {
        anyhow::ensure!(
            !line.contains(['\r', '\n']),
            "line contains CR or LF: {line:?}"
        );
        self.tx
            .as_ref()
            .context("client closed")?
            .send(format!("{line}\r\n").into_bytes())
            .map_err(|_| anyhow!("connection closed"))
    }

    /// Sends `lines` in one write, each with `\r\n` appended, so the server reads them together (a client that sends
    /// several commands at once).
    pub fn send_lines(&self, lines: &[&str]) -> anyhow::Result<()> {
        anyhow::ensure!(
            !lines.iter().any(|l| l.contains(['\r', '\n'])),
            "a line contains CR or LF: {lines:?}"
        );
        let data: String = lines.iter().map(|l| format!("{l}\r\n")).collect();
        self.tx
            .as_ref()
            .context("client closed")?
            .send(data.into_bytes())
            .map_err(|_| anyhow!("connection closed"))
    }

    /// Lines received since the last call (all of them on the first call).
    pub fn take_lines(&self) -> Vec<String> {
        let mut g = lock(&self.inner);
        let out = g.lines.range(g.drained..).cloned().collect();
        g.drained = g.lines.len();
        out
    }

    /// Every line received so far (the last [`MAX_TRANSCRIPT_LINES`]).
    pub fn transcript(&self) -> Vec<String> {
        lock(&self.inner).lines.iter().cloned().collect()
    }

    /// Whether any line was received.
    pub fn received_any(&self) -> bool {
        !lock(&self.inner).lines.is_empty()
    }

    /// Whether the server closed the connection.
    pub fn is_closed(&self) -> bool {
        lock(&self.inner).closed
    }

    /// How the connection ended (`connection closed`, with the client's own failure if any), or `None`
    /// while it is open.
    pub fn closed_reason(&self) -> Option<String> {
        let g = lock(&self.inner);
        g.closed.then(|| g.closed_reason())
    }

    /// The model's comparison view.
    pub fn model(&self) -> ComparableView {
        lock(&self.inner).model.comparable()
    }

    /// Tracked lines the model could not apply ([`ClientModel::ignored`]).
    pub fn model_ignored(&self) -> usize {
        lock(&self.inner).model.ignored()
    }

    /// Waits for the first line after the previous match that parses and satisfies `pred`.
    /// `Err` on timeout or when the connection closes first, with the lines searched.
    pub async fn expect(
        &self,
        pred: impl Fn(&IrcLine) -> bool,
        timeout: Duration,
    ) -> anyhow::Result<IrcLine> {
        let deadline = Instant::now() + timeout;
        loop {
            // Register interest before checking, so a line arriving in between wakes us.
            let notified = self.notify.notified();
            {
                let mut g = lock(&self.inner);
                let start = g.expect_from;
                let hit = g.lines.range(start..).enumerate().find_map(|(i, raw)| {
                    parse(raw.as_bytes())
                        .ok()
                        .filter(|l| pred(l))
                        .map(|l| (start + i, l))
                });
                if let Some((i, line)) = hit {
                    g.expect_from = i + 1;
                    return Ok(line);
                }
                if g.closed {
                    bail!(
                        "{}; lines since last match: {:?}",
                        g.closed_reason(),
                        g.lines.range(start..).collect::<Vec<_>>()
                    );
                }
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                let g = lock(&self.inner);
                bail!(
                    "no matching line within {timeout:?}; lines since last match: {:?}",
                    g.lines.range(g.expect_from..).collect::<Vec<_>>()
                );
            }
        }
    }

    /// [`IrcClient::expect`] for a line with `command`.
    pub async fn expect_command(
        &self,
        command: &str,
        timeout: Duration,
    ) -> anyhow::Result<IrcLine> {
        self.expect(|l| l.command == command, timeout).await
    }

    /// Registers as `opts.nick` (see module docs) within `timeout`. `Err` if the server refuses
    /// (e.g. `433`), closes the connection, or does not send `001` in time.
    pub async fn register(
        &self,
        opts: &IrcConnectOpts,
        timeout: Duration,
    ) -> anyhow::Result<Registration> {
        tokio::time::timeout(timeout, self.register_inner(opts))
            .await
            .map_err(|_| {
                anyhow!(
                    "registration as {} not done within {timeout:?}; received: {:?}",
                    opts.nick,
                    self.transcript()
                )
            })?
    }

    async fn register_inner(&self, opts: &IrcConnectOpts) -> anyhow::Result<Registration> {
        // Every wait below is bounded by `register`'s timeout.
        const LONG: Duration = Duration::from_secs(3600);
        let nick = &opts.nick;
        let caps = opts.caps || opts.sasl.is_some();
        if caps {
            self.send("CAP LS 302")?;
        }
        self.send(&format!("NICK {nick}"))?;
        self.send(&format!("USER {nick} 0 * :ircu3 test client"))?;
        let mut acked = BTreeSet::new();
        let mut sasl = None;
        if caps {
            let mut offered = BTreeSet::new();
            loop {
                let l = self.expect(is_cap("LS"), LONG).await?;
                // `CAP * LS * :caps` continues; `CAP * LS :caps` ends.
                let more = l.params.len() >= 4 && l.params[2] == "*";
                offered.extend(cap_names(l.params.last().map_or("", String::as_str)));
                if !more {
                    break;
                }
            }
            let req: Vec<String> = wanted_caps(opts)
                .into_iter()
                .filter(|c| offered.contains(c))
                .collect();
            if !req.is_empty() {
                self.send(&format!("CAP REQ :{}", req.join(" ")))?;
                let l = self
                    .expect(|l| is_cap("ACK")(l) || is_cap("NAK")(l), LONG)
                    .await?;
                if l.params.get(1).is_some_and(|s| s == "ACK") {
                    acked = cap_names(l.params.last().map_or("", String::as_str));
                }
            }
            if let Some((account, password)) = &opts.sasl {
                sasl = Some(if acked.contains("sasl") {
                    self.sasl_plain(account, password, LONG).await?
                } else {
                    SaslOutcome::NotOffered
                });
            }
            if let Some(attach) = hydra_attach_line(opts) {
                self.send(&attach)?;
            }
            if let Some(resume) = resume_line(opts) {
                self.send(&resume)?;
            }
            self.send("CAP END")?;
        }
        let welcome = self.expect(ends_registration, LONG).await?;
        if welcome.command != "001" {
            bail!("registration as {nick} refused: {welcome:?}");
        }
        Ok(Registration {
            nick: welcome.params.first().cloned().unwrap_or_default(),
            caps: acked,
            sasl,
        })
    }

    async fn sasl_plain(
        &self,
        account: &str,
        password: &str,
        timeout: Duration,
    ) -> anyhow::Result<SaslOutcome> {
        self.send("AUTHENTICATE PLAIN")?;
        let l = self
            .expect(|l| l.command == "AUTHENTICATE" || is_sasl_end(l), timeout)
            .await?;
        if l.command != "AUTHENTICATE" {
            return Ok(SaslOutcome::Failure);
        }
        self.send(&format!(
            "AUTHENTICATE {}",
            sasl_plain_payload(account, password)
        ))?;
        let l = self.expect(is_sasl_end, timeout).await?;
        Ok(if l.command == "903" {
            SaslOutcome::Success
        } else {
            SaslOutcome::Failure
        })
    }

    /// Closes the connection (without `QUIT`) and stops the background tasks.
    pub async fn close(mut self) {
        // The reader holds a sender for PONGs: stop it so the writer's queue can close; the
        // writer then drains what is queued and shuts the socket down.
        self.tx = None;
        self.reader.abort();
        let _ = (&mut self.reader).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), &mut self.writer).await;
    }
}

impl Drop for IrcClient {
    fn drop(&mut self) {
        self.reader.abort();
        self.writer.abort();
    }
}

/// A line ending registration: `001`, `ERROR` or a refusal (431, 432, 433, 436, 437, 465).
pub(crate) fn ends_registration(l: &IrcLine) -> bool {
    l.command == "001"
        || l.command == "ERROR"
        || ["431", "432", "433", "436", "437", "465"].contains(&l.command.as_str())
}

/// `CAP <target> <sub> …` with subcommand `sub`.
pub(crate) fn is_cap(sub: &'static str) -> impl Fn(&IrcLine) -> bool {
    move |l| l.command == "CAP" && l.params.get(1).is_some_and(|s| s == sub)
}

/// A numeric ending a SASL exchange: 903 success, 902/904/905/906/907/908 failure.
pub(crate) fn is_sasl_end(l: &IrcLine) -> bool {
    ["902", "903", "904", "905", "906", "907", "908"].contains(&l.command.as_str())
}

#[cfg(test)]
mod tests;
