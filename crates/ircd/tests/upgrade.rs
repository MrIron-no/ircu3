//! Hot reload between real processes (`docs/design/hot-reload.md`): `ircd upgrade` replaces a running hub with
//! a new process of the same binary while clients chat and a mesh peer stays linked; injected faults before
//! `Commit` roll back without a disconnect; a refused rules downgrade names the reason.
//!
//! On Linux the hub runs kTLS (`[upgrade] enabled`): TLS 1.3 and TLS 1.2 clients and the mesh link to `hub2` cross
//! the upgrade as descriptors. Elsewhere (macOS) only plaintext connections can be handed over,
//! so the hub runs alone with plaintext clients. The fault tests need the `test-control` feature.

#![cfg(unix)]
#![allow(
    clippy::unwrap_used,
    clippy::disallowed_types,
    clippy::disallowed_methods
)]

use std::fs::File;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener as StdTcpListener, TcpStream as StdTcpStream};
use std::ops::Range;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

const IRCD: &str = env!("CARGO_BIN_EXE_ircd");
const WAIT: Duration = Duration::from_secs(20);
const LINUX: bool = cfg!(target_os = "linux");

/// Whether this host hands TLS connections to the kernel; otherwise the test is skipped (on Linux: fails with
/// `IRCU3_REQUIRE_KTLS=1`). Elsewhere the plaintext variant runs.
fn ktls_ok(test: &str) -> bool {
    if !LINUX {
        return true;
    }
    let caps = ircu3_platform::probe();
    if caps.ktls {
        return true;
    }
    if std::env::var("IRCU3_REQUIRE_KTLS").as_deref() == Ok("1") {
        panic!(
            "{test}: kTLS required (IRCU3_REQUIRE_KTLS=1): {}",
            caps.summary()
        );
    }
    eprintln!("SKIP {test}: kTLS unavailable: {}", caps.summary());
    false
}

/// Where the hubs' ports come from: below the kernel's ephemeral range (Linux 32768-60999, macOS 49152 and up).
const PORTS: Range<u16> = 20000..32768;

/// A port for a hub to listen on, free until this test process exits.
///
/// A port found by binding port 0 goes back to the kernel's pool when the probe closes, and until the hub binds it
/// the kernel may give it to any other `bind(0)` or outgoing connection: a later call here, a test running beside
/// this one, or the hubs themselves. The kernel hands out nothing below the ephemeral range by itself, and a lock
/// file held until the process exits keeps parallel tests (and later calls in this one) off a port once claimed;
/// the probe skips ports that something else listens on.
fn free_port() -> u16 {
    static HELD: Mutex<Vec<File>> = Mutex::new(Vec::new());
    let dir = std::env::temp_dir().join("ircu3-test-ports");
    std::fs::create_dir_all(&dir).unwrap();
    let span = u32::from(PORTS.end - PORTS.start);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .subsec_nanos();
    // Parallel processes start their search in different places.
    let start = std::process::id().wrapping_mul(2_654_435_761) ^ nanos;
    for i in 0..span {
        let port = PORTS.start + u16::try_from(start.wrapping_add(i) % span).unwrap();
        let lock = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join(format!("{port}.lock")))
            .unwrap();
        if lock.try_lock().is_ok() && StdTcpListener::bind(("127.0.0.1", port)).is_ok() {
            HELD.lock().unwrap().push(lock);
            return port;
        }
    }
    panic!("no free port in {PORTS:?}");
}

struct Cert {
    pem: String,
    key: String,
    sha256: String,
}

fn cert(name: &str) -> Cert {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let c = CertificateParams::new(vec![name.to_string()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    Cert {
        sha256: hex::encode(Sha256::digest(c.der().as_ref())),
        pem: c.pem(),
        key: key.serialize_pem(),
    }
}

/// One hub's files and addresses.
struct Hub {
    name: String,
    dir: PathBuf,
    mesh: u16,
    admin: SocketAddr,
    /// `[metrics] listen`: the metrics listener, which a successor binds again after an upgrade.
    metrics: SocketAddr,
    tls: u16,
    plain: u16,
    max_rules: u16,
    allow_rules_downgrade: bool,
    /// The `[[peer]]` this hub dials, if any (hub1 dials hub2).
    peer: Option<String>,
}

impl Hub {
    fn config(&self) -> PathBuf {
        self.dir.join(format!("{}.toml", self.name))
    }

    fn pidfile(&self) -> PathBuf {
        self.dir.join(format!("{}.pid", self.name))
    }

    fn log(&self) -> PathBuf {
        self.dir.join(format!("{}.log", self.name))
    }

    fn write_config(&self, id: u32) {
        let upgrade = if LINUX {
            "enabled = true\nallow_old_kernel = true\n"
        } else {
            "enabled = false\n"
        };
        let toml = format!(
            r#"server_name = "{name}"
server_id = {id}
network_config = "{dir}/network.toml"
mesh_listen = "127.0.0.1:{mesh}"
admin_listen = "{admin}"
cert = "{dir}/{name}.crt"
key = "{dir}/{name}.key"
client_listen = "127.0.0.1:{tls}"
client_listen_plain = "127.0.0.1:{plain}"
max_rules_version = {max_rules}
heartbeat_interval_ms = 200
reachability_timeout_ms = 2000
join_grace_ms = 300

[lookup]
dns = false
ident = false

[flood]
client_throttle = false

[upgrade]
{upgrade}allow_rules_downgrade = {allow}

[metrics]
listen = "{metrics}"
on_admin = true
{unreleased}{peer}"#,
            name = self.name,
            dir = self.dir.display(),
            mesh = self.mesh,
            admin = self.admin,
            metrics = self.metrics,
            tls = self.tls,
            plain = self.plain,
            max_rules = self.max_rules,
            allow = self.allow_rules_downgrade,
            // A version above the released ones needs the test-only key (a `test-control` build).
            unreleased = if self.max_rules > ircu3_core::rules::SUPPORTED_MAX_RULES {
                "\n[test]\nallow_unreleased_rules = true\n"
            } else {
                ""
            },
            peer = self
                .peer
                .as_ref()
                .map(|p| format!("\n[[peer]]\nname = \"{p}\"\n"))
                .unwrap_or_default(),
        );
        let path = self.config();
        std::fs::write(&path, toml).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    /// Starts the hub; its output goes to its log.
    fn start(&self, env: &[(&str, &str)]) -> Child {
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.log())
            .unwrap();
        let mut cmd = Command::new(IRCD);
        cmd.arg("--config")
            .arg(self.config())
            .arg("--pidfile")
            .arg(self.pidfile())
            .env("RUST_LOG", "info")
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log);
        for (k, v) in env {
            cmd.env(k, v);
        }
        cmd.spawn().unwrap()
    }

    fn pid(&self) -> Option<u32> {
        std::fs::read_to_string(self.pidfile())
            .ok()?
            .trim()
            .parse()
            .ok()
    }

    fn get(&self, path: &str) -> Option<Value> {
        serde_json::from_str(&http_get(self.admin, path)?.1).ok()
    }

    /// `GET /metrics` on the metrics listener (`None` while nothing answers there with `200`).
    fn metrics(&self) -> Option<String> {
        http_get(self.metrics, "/metrics")
            .filter(|(head, _)| head.starts_with("HTTP/1.1 200"))
            .map(|(_, body)| body)
    }

    fn state(&self) -> Value {
        self.get("/state")
            .unwrap_or_else(|| panic!("{}: no /state\n{}", self.name, self.tail()))
    }

    fn status(&self) -> Value {
        self.get("/upgrade/status")
            .unwrap_or_else(|| panic!("{}: no /upgrade/status\n{}", self.name, self.tail()))
    }

    /// The end of the hub's log, for failure messages.
    fn tail(&self) -> String {
        let log = std::fs::read_to_string(self.log()).unwrap_or_default();
        let lines: Vec<&str> = log.lines().collect();
        lines[lines.len().saturating_sub(60)..].join("\n")
    }

    /// Runs `ircd upgrade` against the hub.
    fn upgrade(&self, extra: &[&str]) -> Output {
        Command::new(IRCD)
            .arg("upgrade")
            .arg("--config")
            .arg(self.config())
            .args(["--timeout", "30"])
            .args(extra)
            .output()
            .unwrap()
    }

    /// Processes running this hub's config.
    fn processes(&self) -> Option<usize> {
        let out = Command::new("ps")
            .args(["-A", "-ww", "-o", "args="])
            .output()
            .ok()?;
        let config = self.config().display().to_string();
        let text = String::from_utf8_lossy(&out.stdout);
        Some(
            text.lines()
                .filter(|l| l.contains(&config) && l.contains("--pidfile"))
                .count(),
        )
    }
}

/// A test network: `hub1` (upgraded) and, on Linux, its peer `hub2`. Every process is stopped on drop.
/// The response head and body of `GET <path>` at `addr`, if it answers.
fn http_get(addr: SocketAddr, path: &str) -> Option<(String, String)> {
    let mut s = StdTcpStream::connect_timeout(&addr, Duration::from_secs(2)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    write!(
        s,
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    )
    .ok()?;
    let mut resp = String::new();
    s.read_to_string(&mut resp).ok()?;
    let (head, body) = resp.split_once("\r\n\r\n")?;
    Some((head.to_string(), body.to_string()))
}

struct Net {
    dir: PathBuf,
    hubs: Vec<Hub>,
    children: Vec<Child>,
}

impl Net {
    fn new(test: &str, peers: bool, max_rules: &[u16]) -> Net {
        let dir = std::env::temp_dir().join(format!("ircd-upgrade-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let names: Vec<&str> = if peers {
            vec!["hub1", "hub2"]
        } else {
            vec!["hub1"]
        };
        let mut members = String::new();
        let mut hubs = Vec::new();
        for (i, name) in names.iter().enumerate() {
            let c = cert(name);
            let key = dir.join(format!("{name}.key"));
            std::fs::write(dir.join(format!("{name}.crt")), &c.pem).unwrap();
            std::fs::write(&key, &c.key).unwrap();
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
            let hub = Hub {
                name: name.to_string(),
                dir: dir.clone(),
                mesh: free_port(),
                admin: SocketAddr::from(([127, 0, 0, 1], free_port())),
                metrics: SocketAddr::from(([127, 0, 0, 1], free_port())),
                tls: free_port(),
                plain: free_port(),
                max_rules: max_rules[i.min(max_rules.len() - 1)],
                allow_rules_downgrade: false,
                peer: (peers && i == 0).then(|| "hub2".to_string()),
            };
            members.push_str(&format!(
                "\n[[member]]\nname = \"{name}\"\nid = {}\nrole = \"hub\"\naddress = \"127.0.0.1:{}\"\ncert_sha256 = \"{}\"\n",
                i + 1,
                hub.mesh,
                c.sha256
            ));
            hubs.push(hub);
        }
        let links = if peers {
            "\n[[link]]\na = \"hub1\"\nb = \"hub2\"\n"
        } else {
            ""
        };
        std::fs::write(
            dir.join("network.toml"),
            format!("[network]\nname = \"testnet\"\ncasemapping = \"rfc1459\"\n{members}{links}"),
        )
        .unwrap();
        for (i, h) in hubs.iter().enumerate() {
            h.write_config(u32::try_from(i + 1).unwrap());
        }
        Net {
            dir,
            hubs,
            children: Vec::new(),
        }
    }

    fn hub(&self, i: usize) -> &Hub {
        &self.hubs[i]
    }

    /// Starts every hub and waits until each is ready, runs its configured rules and has its links up.
    fn start(&mut self, env: &[(&str, &str)]) {
        for h in &self.hubs {
            self.children.push(h.start(env));
        }
        let peers = self.hubs.len() - 1;
        // The network runs the lowest rules version its members support.
        let rules = self.hubs.iter().map(|h| h.max_rules).min().unwrap_or(1);
        for h in &self.hubs {
            until(&format!("{} ready", h.name), h, || {
                h.get("/state").is_some_and(|s| {
                    s["ready"] == true
                        && s["state"]["rules_version"] == rules
                        && established(&s) == peers
                })
            });
        }
    }

    /// Waits for the first hub's original process to exit.
    fn hub1_exit(&mut self) -> std::process::ExitStatus {
        exited(&mut self.children[0], &self.hubs[0])
    }
}

fn established(s: &Value) -> usize {
    s["links"]
        .as_array()
        .map_or(0, |l| l.iter().filter(|l| l["established"] == true).count())
}

impl Drop for Net {
    fn drop(&mut self) {
        let pids: Vec<u32> = self.hubs.iter().filter_map(Hub::pid).collect();
        for pid in pids {
            let _ = Command::new("kill").arg(pid.to_string()).status();
        }
        for c in &mut self.children {
            let _ = c.kill();
            let _ = c.wait();
        }
        if !std::thread::panicking() {
            let _ = std::fs::remove_dir_all(&self.dir);
        } else {
            eprintln!("logs kept in {}", self.dir.display());
        }
    }
}

fn until(what: &str, hub: &Hub, check: impl Fn() -> bool) {
    let deadline = Instant::now() + WAIT;
    while !check() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {what}\n{}",
            hub.tail()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Waits for `child` to exit.
fn exited(child: &mut Child, hub: &Hub) -> std::process::ExitStatus {
    let deadline = Instant::now() + WAIT;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        assert!(
            Instant::now() < deadline,
            "{} did not exit\n{}",
            hub.name,
            hub.tail()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[derive(Debug)]
struct TrustAny(WebPkiSupportedAlgorithms);

impl ServerCertVerifier for TrustAny {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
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

trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}

/// How a test client connects.
#[derive(Debug, Clone, Copy)]
enum Via {
    Plain,
    Tls13,
    Tls12,
}

async fn connect(hub: &Hub, via: Via) -> Box<dyn Stream> {
    let port = match via {
        Via::Plain => hub.plain,
        Via::Tls13 | Via::Tls12 => hub.tls,
    };
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let version = match via {
        Via::Plain => return Box::new(tcp),
        Via::Tls13 => &rustls::version::TLS13,
        Via::Tls12 => &rustls::version::TLS12,
    };
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[version])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(TrustAny(
            provider.signature_verification_algorithms,
        )))
        .with_no_client_auth();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("hub1").unwrap(), tcp)
        .await
        .unwrap();
    Box::new(tls)
}

type Lines = tokio::io::Lines<BufReader<tokio::io::ReadHalf<Box<dyn Stream>>>>;
type Writer = tokio::io::WriteHalf<Box<dyn Stream>>;

/// A registered client in `#x`.
struct Client {
    nick: String,
    lines: Lines,
    writer: Writer,
}

impl Client {
    async fn join(hub: &Hub, via: Via, nick: &str) -> Client {
        let (rd, mut writer) = tokio::io::split(connect(hub, via).await);
        writer
            .write_all(format!("NICK {nick}\r\nUSER {nick} 0 * :{nick}\r\n").as_bytes())
            .await
            .unwrap();
        let mut c = Client {
            nick: nick.to_string(),
            lines: BufReader::new(rd).lines(),
            writer,
        };
        c.expect(" 001 ").await;
        c.send("JOIN #x").await;
        // Wait for the end of the NAMES reply, which only follows the join. A line with the client's own prefix is
        // no sign of it: a TLS client's registration burst already has one (`MODE <nick> :+z`), and the first
        // message to `#x` could then be handled before the JOIN and never reach this client.
        c.expect(&format!(" 366 {nick} #x ")).await;
        c
    }

    async fn send(&mut self, line: &str) {
        self.writer
            .write_all(format!("{line}\r\n").as_bytes())
            .await
            .unwrap();
    }

    /// The next line containing `want` (answering PINGs).
    async fn expect(&mut self, want: &str) -> String {
        loop {
            let line = tokio::time::timeout(WAIT, self.lines.next_line())
                .await
                .unwrap_or_else(|_| panic!("{}: no {want:?} in time", self.nick))
                .unwrap()
                .unwrap_or_else(|| panic!("{}: closed waiting for {want:?}", self.nick));
            if line.starts_with("PING") {
                let token = line.split_once(' ').map_or("", |(_, t)| t);
                self.send(&format!("PONG {token}")).await;
                continue;
            }
            if line.contains(want) {
                return line;
            }
        }
    }
}

/// Every client sends `count` numbered messages to `#x`, `gap` apart, while `during` runs; returns what `during`
/// returned once every client got every other client's messages (checked: exactly once, in order, no disconnect).
async fn chat_through<T: Send + 'static>(
    clients: Vec<Client>,
    count: usize,
    gap: Duration,
    during: impl FnOnce() -> T + Send + 'static,
) -> (Vec<Client>, T) {
    let nicks: Vec<String> = clients.iter().map(|c| c.nick.clone()).collect();
    let expect = (nicks.len() - 1) * count;
    let mut tasks = Vec::new();
    for c in clients {
        let Client {
            nick,
            mut lines,
            mut writer,
        } = c;
        let me = nick.clone();
        let send = tokio::spawn(async move {
            for i in 0..count {
                writer
                    .write_all(format!("PRIVMSG #x :{me} {i}\r\n").as_bytes())
                    .await
                    .unwrap_or_else(|e| panic!("{me}: write {i}: {e}"));
                tokio::time::sleep(gap).await;
            }
            writer
        });
        let me = nick.clone();
        let recv = tokio::spawn(async move {
            let mut got = Vec::new();
            while got.len() < expect {
                let line = tokio::time::timeout(WAIT, lines.next_line())
                    .await
                    .unwrap_or_else(|_| panic!("{me}: silent after {} messages", got.len()))
                    .unwrap_or_else(|e| panic!("{me}: read: {e}"))
                    .unwrap_or_else(|| panic!("{me}: disconnected after {} messages", got.len()));
                assert!(!line.starts_with("ERROR"), "{me}: {line}");
                if let Some((_, text)) = line.split_once(" PRIVMSG #x :") {
                    got.push(text.to_string());
                }
            }
            (lines, got)
        });
        tasks.push((nick, send, recv));
    }
    let during = tokio::task::spawn_blocking(during);
    let mut back = Vec::new();
    let mut received = Vec::new();
    for (nick, send, recv) in tasks {
        let writer = send.await.unwrap();
        let (lines, got) = recv.await.unwrap();
        received.push((nick.clone(), got));
        back.push(Client {
            nick,
            lines,
            writer,
        });
    }
    for (nick, got) in &received {
        for other in nicks.iter().filter(|n| *n != nick) {
            let from: Vec<&String> = got
                .iter()
                .filter(|t| t.starts_with(&format!("{other} ")))
                .collect();
            let want: Vec<String> = (0..count).map(|i| format!("{other} {i}")).collect();
            assert_eq!(
                from.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
                want.iter().map(String::as_str).collect::<Vec<_>>(),
                "{nick} got {other}'s messages out of order, twice or not at all"
            );
        }
    }
    (back, during.await.unwrap())
}

/// Every client is still connected and served.
async fn all_alive(clients: &mut [Client]) {
    for c in clients.iter_mut() {
        c.send("PING :alive").await;
        c.expect("PONG").await;
    }
}

/// The clients: plaintext everywhere; on Linux also TLS 1.3 and TLS 1.2 on hub1 and a plaintext client on hub2.
async fn clients(net: &Net) -> Vec<Client> {
    let hub1 = net.hub(0);
    let mut v = vec![Client::join(hub1, Via::Plain, "alice").await];
    if LINUX {
        v.push(Client::join(hub1, Via::Tls13, "carol").await);
        v.push(Client::join(hub1, Via::Tls12, "dave").await);
    }
    if net.hubs.len() > 1 {
        v.push(Client::join(net.hub(1), Via::Plain, "bob").await);
    }
    // Everyone sees everyone in the channel before the chat starts.
    let n = v.len();
    until("everyone in #x", hub1, || {
        hub1.get("/state").is_some_and(|s| {
            let m = &s["state"]["channels"]["#x"]["members"];
            m.as_object()
                .map(|m| m.len())
                .or(m.as_array().map(Vec::len))
                == Some(n)
        })
    });
    v
}

fn links_of(s: &Value) -> Vec<(u64, u64, bool)> {
    s["links"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| {
            (
                l["link"].as_u64().unwrap_or_default(),
                l["peer"].as_u64().unwrap_or_default(),
                l["established"] == true,
            )
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upgrade_keeps_every_client_and_the_mesh_link() {
    if !ktls_ok("upgrade_keeps_every_client_and_the_mesh_link") {
        return;
    }
    let mut net = Net::new("keeps", LINUX, &[1]);
    net.start(&[]);
    let mut clients = clients(&net).await;
    let hub1 = net.hub(0);
    let old_pid = hub1.pid().unwrap();
    let before = hub1.state();
    let peer_before = (net.hubs.len() > 1).then(|| links_of(&net.hub(1).state()));
    assert_eq!(hub1.status()["state"], "idle");
    let metrics = hub1
        .metrics()
        .unwrap_or_else(|| panic!("no metrics\n{}", hub1.tail()));
    assert!(metrics.contains("\nircu3_ready 1\n"), "{metrics}");
    assert!(
        metrics.contains("\nircu3_upgrades_total{outcome=\"succeeded\"} 0\n"),
        "{metrics}"
    );

    let config = hub1.config();
    let (back, out) = chat_through(clients, 40, Duration::from_millis(10), move || {
        Command::new(IRCD)
            .args(["upgrade", "--config"])
            .arg(config)
            .output()
            .unwrap()
    })
    .await;
    clients = back;
    let hub1 = net.hub(0);
    assert!(
        out.status.success(),
        "ircd upgrade failed: {}{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
        hub1.tail()
    );
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(said.contains("succeeded"), "{said}");
    let status = net.hub1_exit();
    assert!(status.success(), "the old process exits 0: {status}");
    let hub1 = net.hub(0);
    let new_pid = hub1.pid().unwrap();
    assert_ne!(new_pid, old_pid, "the pidfile names the successor");
    let st = hub1.status();
    assert_eq!(st["state"], "succeeded", "{st}");
    assert_eq!(st["pid"], new_pid);
    assert!(st["last_upgrade"]["freeze_ms"].as_u64().is_some(), "{st}");
    let after = hub1.state();
    assert_eq!(
        after["incarnation"], before["incarnation"],
        "same incarnation"
    );
    assert_eq!(links_of(&after), links_of(&before), "same links");
    if let Some(peer_before) = peer_before {
        assert_eq!(
            links_of(&net.hub(1).state()),
            peer_before,
            "the peer kept its link"
        );
    }
    all_alive(&mut clients).await;
    if let Some(n) = hub1.processes() {
        assert_eq!(n, 1, "one process serves hub1");
    }
    // The successor binds the metrics listener again once its predecessor let go of it; on the admin API too.
    until("metrics from the successor", hub1, || {
        hub1.metrics().is_some_and(|m| {
            m.contains("\nircu3_upgrades_total{outcome=\"succeeded\"} 1\n")
                && m.contains("\nircu3_ready 1\n")
        })
    });
    let (head, on_admin) = http_get(hub1.admin, "/metrics").expect("the admin API answers");
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert!(
        on_admin.contains("\nircu3_upgrade_freeze_seconds "),
        "{on_admin}"
    );

    // And once more: the successor upgrades too, carrying the previous upgrade along.
    let out = hub1.upgrade(&[]);
    assert!(
        out.status.success(),
        "second upgrade: {}\n{}",
        String::from_utf8_lossy(&out.stderr),
        hub1.tail()
    );
    let st = hub1.status();
    assert_eq!(st["state"], "succeeded");
    assert_ne!(st["pid"], new_pid);
    all_alive(&mut clients).await;
}

/// Runs `ircd upgrade --fault <fault>` and checks it was rolled back: the CLI fails naming why, the same process
/// answers with a failed status, the child is gone and every client carries on.
#[cfg(feature = "test-control")]
async fn rolled_back(net: &Net, clients: Vec<Client>, fault: &str, why: &str) -> Vec<Client> {
    let hub1 = net.hub(0);
    let pid = hub1.pid().unwrap();
    let config = hub1.config();
    let f = fault.to_string();
    let (mut clients, out) = chat_through(clients, 10, Duration::from_millis(20), move || {
        Command::new(IRCD)
            .args(["upgrade", "--config"])
            .arg(config)
            .args(["--fault", &f])
            .output()
            .unwrap()
    })
    .await;
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "{fault}: upgrade succeeded?\n{}",
        hub1.tail()
    );
    assert!(err.contains(why), "{fault}: {err}\n{}", hub1.tail());
    let st = hub1.status();
    assert_eq!(st["state"], "failed", "{fault}: {st}");
    assert_eq!(st["pid"], pid, "{fault}: the old process runs on");
    assert_eq!(hub1.pid(), Some(pid));
    if let Some(n) = hub1.processes() {
        assert_eq!(n, 1, "{fault}: the child was killed and reaped");
    }
    all_alive(&mut clients).await;
    clients
}

#[cfg(feature = "test-control")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_fault_before_commit_rolls_back() {
    if !ktls_ok("every_fault_before_commit_rolls_back") {
        return;
    }
    let mut net = Net::new("faults", LINUX, &[1]);
    net.start(&[]);
    let mut clients = clients(&net).await;
    let hub1 = net.hub(0);
    let incarnation = hub1.state()["incarnation"].clone();
    let links = links_of(&hub1.state());
    for (fault, why) in [
        ("crash_after_hello", "failed (compat)"),
        (
            "decline",
            "the new process declined: fault injection: decline",
        ),
        ("crash_mid_fds", "failed ("),
        ("corrupt_blob", "sha256 does not match"),
        ("hang_before_ready", "not ready within max_freeze_ms"),
    ] {
        clients = rolled_back(&net, clients, fault, why).await;
    }
    let hub1 = net.hub(0);
    assert_eq!(hub1.state()["incarnation"], incarnation);
    assert_eq!(links_of(&hub1.state()), links, "no link was re-established");
    // After all that, a real upgrade still works.
    let out = hub1.upgrade(&[]);
    assert!(
        out.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&out.stderr),
        hub1.tail()
    );
    all_alive(&mut clients).await;
}

#[cfg(feature = "test-control")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_successor_whose_predecessor_dies_after_ready_takes_over() {
    if !ktls_ok("a_successor_whose_predecessor_dies_after_ready_takes_over") {
        return;
    }
    let mut net = Net::new("killold", LINUX, &[1]);
    net.start(&[]);
    let mut clients = clients(&net).await;
    let hub1 = net.hub(0);
    let old_pid = hub1.pid().unwrap();
    let out = hub1.upgrade(&["--fault", "kill_old_after_ready"]);
    assert!(
        out.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&out.stderr),
        hub1.tail()
    );
    let status = net.hub1_exit();
    assert!(!status.success(), "the old process was killed: {status}");
    let hub1 = net.hub(0);
    assert_ne!(hub1.pid(), Some(old_pid));
    assert_eq!(hub1.status()["state"], "succeeded");
    all_alive(&mut clients).await;
}

#[cfg(feature = "test-control")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_crash_after_commit_is_an_ordinary_crash() {
    if !ktls_ok("a_crash_after_commit_is_an_ordinary_crash") {
        return;
    }
    let mut net = Net::new("crashcommit", false, &[1]);
    net.start(&[]);
    let mut alice = Client::join(net.hub(0), Via::Plain, "alice").await;
    let _ = net
        .hub(0)
        .upgrade(&["--fault", "crash_after_commit", "--timeout", "3"]);
    let status = net.hub1_exit();
    assert!(status.success(), "the old process committed and exited 0");
    // Both processes are gone: the client's connection ends.
    let end = tokio::time::timeout(WAIT, async {
        loop {
            match alice.lines.next_line().await {
                Ok(Some(_)) => continue,
                _ => return,
            }
        }
    })
    .await;
    assert!(end.is_ok(), "the connection ended");
    assert_eq!(net.hub(0).processes().unwrap_or(0), 0);
}

/// A successor config below the advertised rules version is refused without `--allow-rules-downgrade`, below the
/// active one even with it. Rules 1 stands in for the older release, the build's highest for the newer one.
#[cfg(feature = "test-control")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rules_downgrade_is_refused_with_a_clear_message() {
    if !ktls_ok("a_rules_downgrade_is_refused_with_a_clear_message") {
        return;
    }
    let (released, next) = (
        ircu3_core::rules::INITIAL_RULES,
        ircu3_core::rules::SUPPORTED_MAX_RULES,
    );
    // hub1 supports the next version but hub2 only rules 1: rules 1 runs, the next is advertised.
    let mut net = Net::new("rules", true, &[next, released]);
    net.start(&[]);
    let hub1 = net.hub(0);
    let pid = hub1.pid().unwrap();
    assert_eq!(hub1.state()["state"]["rules_version"], released);
    let mut lower = clone_hub(hub1);
    lower.max_rules = released;
    lower.write_config(1);

    let out = hub1.upgrade(&[]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(
        err.contains(&format!(
            "rules version {next} was advertised but the new config supports at most {released}"
        )) && err.contains("--allow-rules-downgrade"),
        "{err}"
    );
    assert_eq!(hub1.status()["pid"], pid);

    // Down to the active version with the override: the upgrade goes through (the mesh link crosses as kTLS).
    if LINUX {
        let out = hub1.upgrade(&["--allow-rules-downgrade"]);
        assert!(
            out.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&out.stderr),
            hub1.tail()
        );
        assert_eq!(hub1.state()["max_rules_version"], released);
    }

    // Below the active version even the override does not help.
    let mut net = Net::new("rulesactive", true, &[next, next]);
    net.start(&[]);
    let hub1 = net.hub(0);
    let pid = hub1.pid().unwrap();
    assert_eq!(hub1.state()["state"]["rules_version"], next);
    let mut lower = clone_hub(hub1);
    lower.max_rules = released;
    lower.write_config(1);
    let out = hub1.upgrade(&["--allow-rules-downgrade"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(
        err.contains(&format!(
            "rules version {next} is active but the new config supports at most {released}"
        )),
        "{err}"
    );
    assert_eq!(hub1.status()["pid"], pid);
}

/// Without kTLS (`upgrade.enabled = false`, macOS) a TLS connection lives in userspace and cannot leave the process:
/// the upgrade is rolled back after the export and every client, TLS or not, carries on.
#[cfg(not(target_os = "linux"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls_in_userspace_rolls_the_upgrade_back() {
    let mut net = Net::new("userspace", false, &[1]);
    net.start(&[]);
    let hub1 = net.hub(0);
    let pid = hub1.pid().unwrap();
    let clients = vec![
        Client::join(hub1, Via::Plain, "alice").await,
        Client::join(hub1, Via::Tls13, "carol").await,
    ];
    let config = hub1.config();
    let (mut clients, out) = chat_through(clients, 10, Duration::from_millis(20), move || {
        Command::new(IRCD)
            .args(["upgrade", "--config"])
            .arg(config)
            .output()
            .unwrap()
    })
    .await;
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(
        err.contains("use TLS in userspace"),
        "{err}\n{}",
        hub1.tail()
    );
    assert_eq!(hub1.status()["pid"], pid);
    all_alive(&mut clients).await;
}

#[cfg(feature = "test-control")]
fn clone_hub(h: &Hub) -> Hub {
    Hub {
        name: h.name.clone(),
        dir: h.dir.clone(),
        mesh: h.mesh,
        admin: h.admin,
        metrics: h.metrics,
        tls: h.tls,
        plain: h.plain,
        max_rules: h.max_rules,
        allow_rules_downgrade: h.allow_rules_downgrade,
        peer: h.peer.clone(),
    }
}

/// `POST /upgrade` gets its answer even when the upgrade commits before the answer is written (a busy host): the old
/// process answers what is in flight before it exits. It used to exit right at `Commit`, and the client saw its
/// connection closed although the upgrade had succeeded.
#[cfg(feature = "test-control")]
#[test]
fn the_upgrade_request_is_answered_when_the_commit_comes_first() {
    if !ktls_ok("the_upgrade_request_is_answered_when_the_commit_comes_first") {
        return;
    }
    let mut net = Net::new("answered", false, &[1]);
    net.start(&[]);
    let hub1 = net.hub(0);
    let old = hub1.pid().unwrap();
    let body = r#"{"answer_after_ms":500}"#;
    let mut s = StdTcpStream::connect_timeout(&hub1.admin, Duration::from_secs(2)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    write!(
        s,
        "POST /upgrade HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut resp = Vec::new();
    let read = s.read_to_end(&mut resp);
    let resp = String::from_utf8_lossy(&resp);
    assert!(
        read.is_ok() && resp.starts_with("HTTP/1.1 202"),
        "no answer to POST /upgrade ({read:?}): {resp:?}\n{}",
        hub1.tail()
    );
    let (_, answer) = resp.split_once("\r\n\r\n").unwrap();
    let id = serde_json::from_str::<Value>(answer).unwrap()["id"].clone();
    until("the successor", hub1, || {
        hub1.pid().is_some_and(|p| p != old)
            && hub1
                .get("/upgrade/status")
                .is_some_and(|s| s["state"] == "succeeded")
    });
    let st = hub1.status();
    assert_eq!(st["id"], id, "{st}");
    assert_ne!(hub1.pid(), Some(old));
    let status = net.hub1_exit();
    assert!(status.success());
}

#[test]
fn sigusr2_and_the_admin_api_need_no_cli() {
    // The admin API alone: POST /upgrade answers an id, and the status names it.
    if !ktls_ok("sigusr2_and_the_admin_api_need_no_cli") {
        return;
    }
    let mut net = Net::new("sigusr2", false, &[1]);
    net.start(&[]);
    let hub1 = net.hub(0);
    let old = hub1.pid().unwrap();
    let _ = Command::new("kill")
        .args(["-USR2", &old.to_string()])
        .status()
        .unwrap();
    until("the successor", hub1, || {
        hub1.pid().is_some_and(|p| p != old)
            && hub1
                .get("/upgrade/status")
                .is_some_and(|s| s["state"] == "succeeded")
    });
    let status = net.hub1_exit();
    assert!(status.success());
}

/// Under systemd (`Type=notify`) the old process makes the successor the main process before it exits: its
/// `MAINPID=<successor>` and a `BARRIER=1` reach the notification socket while it still runs, and it waits for the
/// barrier to be answered. Here the test binds the socket and plays systemd.
#[cfg(target_os = "linux")]
#[test]
fn the_old_process_hands_the_main_pid_over_before_it_exits() {
    use std::os::unix::net::UnixDatagram;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// A message, whether the old process ran when it arrived, and (for the old process's `MAINPID=`, held for a
    /// while before the barrier is read) whether it still ran after that.
    type Seen = (String, bool, Option<bool>);

    /// Whether `pid` (a child of the test, so a zombie until reaped) is still running.
    fn running(pid: u32) -> bool {
        std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|s| {
                s.rsplit_once(')')
                    .map(|(_, rest)| !rest.trim_start().starts_with('Z'))
            })
            .unwrap_or(false)
    }

    if !ktls_ok("the_old_process_hands_the_main_pid_over_before_it_exits") {
        return;
    }
    let mut net = Net::new("mainpid", false, &[1]);
    let socket = net.dir.join("notify.sock");
    let manager = UnixDatagram::bind(&socket).unwrap();
    manager
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    net.start(&[("NOTIFY_SOCKET", socket.to_str().unwrap())]);
    let hub1 = net.hub(0);
    let old = net.children[0].id();
    assert_eq!(hub1.pid(), Some(old));

    let seen: Arc<Mutex<Vec<Seen>>> = Arc::default();
    let stop = Arc::new(AtomicBool::new(false));
    let reader = {
        let (seen, stop) = (seen.clone(), stop.clone());
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            while !stop.load(Ordering::Relaxed) {
                // A plain recv discards (closes) any descriptor the message carries: that answers a barrier.
                let Ok(n) = manager.recv(&mut buf) else {
                    continue;
                };
                let msg = String::from_utf8_lossy(&buf[..n]).into_owned();
                let ran = running(old);
                let held = (msg.starts_with("MAINPID=") && !msg.contains("READY=1")).then(|| {
                    std::thread::sleep(Duration::from_millis(300));
                    running(old)
                });
                seen.lock().unwrap().push((msg, ran, held));
            }
        })
    };

    let out = hub1.upgrade(&[]);
    assert!(
        out.status.success(),
        "ircd upgrade failed: {}\n{}",
        String::from_utf8_lossy(&out.stderr),
        hub1.tail()
    );
    let status = net.hub1_exit();
    assert!(status.success(), "the old process exits 0: {status}");
    let hub1 = net.hub(0);
    let new = hub1.pid().unwrap();
    assert_ne!(new, old);
    let successor_ready = format!("MAINPID={new}\nREADY=1");
    until("the successor's READY=1", hub1, || {
        seen.lock()
            .unwrap()
            .iter()
            .any(|(m, ..)| *m == successor_ready)
    });
    stop.store(true, Ordering::Relaxed);
    reader.join().unwrap();

    let seen = seen.lock().unwrap().clone();
    let handed = format!("MAINPID={new}");
    let at = seen
        .iter()
        .position(|(m, ..)| *m == handed)
        .unwrap_or_else(|| panic!("no MAINPID={new} from the old process: {seen:?}"));
    let (_, ran, held) = &seen[at];
    assert!(
        *ran,
        "MAINPID= arrived after the old process exited: {seen:?}"
    );
    assert_eq!(
        *held,
        Some(true),
        "the old process waits for the barrier: {seen:?}"
    );
    // The successor writes to the same socket, so its READY=1 may land between the old
    // process's MAINPID= and BARRIER=1; the old process itself sends nothing in between.
    assert_eq!(
        seen[at + 1..]
            .iter()
            .map(|(m, ..)| m.as_str())
            .find(|m| *m != successor_ready),
        Some("BARRIER=1"),
        "{seen:?}"
    );
    let log = std::fs::read_to_string(hub1.log()).unwrap();
    assert!(
        log.contains("systemd: main pid handed to the new process"),
        "the barrier was answered, not timed out\n{}",
        hub1.tail()
    );
}
