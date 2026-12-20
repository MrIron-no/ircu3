//! Hot reload of the gateway between real processes: `ircu3-gateway upgrade` replaces a running gateway with a new
//! process while a P10 server is linked to it. The P10 link crosses as a descriptor with its protocol state, so the
//! P10 side sees no SQUIT and the link answers on afterwards; the successor runs the same incarnation.
//!
//! The network is a hub (`ircd`, which the gateway dials) and the gateway member `gw1`; a signed config posted to the
//! hub names gw1 the P10 border. The gateway holds its P10 link only while its link gate is open, which needs a hub
//! that confirms its hub lease. On Linux the gateway runs kTLS (`[upgrade] enabled`) and its mesh link to the hub
//! crosses the upgrade too. Elsewhere only plaintext connections can be handed over, so the hub is stopped just before
//! the upgrade: the hub lease the gateway holds from the hub's last echo (3 s, carried across the upgrade) outlasts
//! the upgrade and the checks after it, so the gate stays open throughout. Restarting the hub would not help there: a
//! hub's new incarnation confirms nothing until it echoes the gateway, and the gate closes meanwhile.
//!
//! The hub runs the `ircd` binary built next to `ircu3-gateway` (as `cargo test --workspace` builds it); without it
//! the test is skipped.

#![cfg(unix)]
#![allow(
    clippy::unwrap_used,
    clippy::disallowed_types,
    clippy::disallowed_methods
)]

use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener as StdTcpListener, TcpStream};
use std::ops::Range;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
use serde_json::Value;
use sha2::{Digest, Sha256};

const GATEWAY: &str = env!("CARGO_BIN_EXE_ircu3-gateway");
const WAIT: Duration = Duration::from_secs(20);
const LINUX: bool = cfg!(target_os = "linux");
/// The P10 server that links to the gateway, its numeric and the link password.
const SERVICES: &str = "services.testnet";
const SERVICES_NUMERIC: &str = "51";
const PASSWORD: &str = "linkpass";
/// The network admin's secret key: signs the config that makes gw1 the border.
const ADMIN_SECRET: [u8; 32] = [5; 32];

/// The `ircd` binary next to this package's `ircu3-gateway`.
fn ircd() -> PathBuf {
    Path::new(GATEWAY).with_file_name("ircd")
}

/// Whether this host hands TLS connections to the kernel; on Linux without it the test is skipped (or fails with
/// `IRCU3_REQUIRE_KTLS=1`).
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

/// Where the test's ports come from: below the kernel's ephemeral range (Linux 32768-60999, macOS 49152 and up).
const PORTS: Range<u16> = 20000..32768;

/// A port for the test's servers to listen on, free until this test process exits.
///
/// A port found by binding port 0 goes back to the kernel's pool when the probe closes, and until the server binds it
/// the kernel may give it to any other `bind(0)` or outgoing connection: a later call here, a test running beside
/// this one, or the servers themselves. The kernel hands out nothing below the ephemeral range by itself, and a lock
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

fn write_private(path: &Path, text: &str) {
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// A self-signed certificate for `name` in `dir` (`<name>.crt`, `<name>.key`); its SHA-256 pin.
fn cert(dir: &Path, name: &str) -> String {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let c = CertificateParams::new(vec![name.to_string()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    std::fs::write(dir.join(format!("{name}.crt")), c.pem()).unwrap();
    write_private(&dir.join(format!("{name}.key")), &key.serialize_pem());
    hex::encode(Sha256::digest(c.der().as_ref()))
}

/// One server process: its config, pidfile, log and admin address.
struct Server {
    name: &'static str,
    binary: PathBuf,
    dir: PathBuf,
    admin: SocketAddr,
}

impl Server {
    fn config(&self) -> PathBuf {
        self.dir.join(format!("{}.toml", self.name))
    }

    fn pidfile(&self) -> PathBuf {
        self.dir.join(format!("{}.pid", self.name))
    }

    fn log(&self) -> PathBuf {
        self.dir.join(format!("{}.log", self.name))
    }

    fn start(&self) -> Child {
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.log())
            .unwrap();
        Command::new(&self.binary)
            .arg("--config")
            .arg(self.config())
            .arg("--pidfile")
            .arg(self.pidfile())
            .env("RUST_LOG", "info")
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap()
    }

    fn pid(&self) -> Option<u32> {
        std::fs::read_to_string(self.pidfile())
            .ok()?
            .trim()
            .parse()
            .ok()
    }

    /// An admin API request; the JSON body of the answer.
    fn request(&self, method: &str, path: &str, body: Option<&str>) -> Option<Value> {
        let mut s = TcpStream::connect_timeout(&self.admin, Duration::from_secs(2)).ok()?;
        s.set_read_timeout(Some(Duration::from_secs(10))).ok()?;
        let body = body.unwrap_or("");
        write!(
            s,
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .ok()?;
        let mut resp = String::new();
        s.read_to_string(&mut resp).ok()?;
        let (_, body) = resp.split_once("\r\n\r\n")?;
        serde_json::from_str(body).ok()
    }

    fn state(&self) -> Value {
        self.request("GET", "/state", None)
            .unwrap_or_else(|| panic!("{}: no /state\n{}", self.name, self.tail()))
    }

    fn tail(&self) -> String {
        let log = std::fs::read_to_string(self.log()).unwrap_or_default();
        let lines: Vec<&str> = log.lines().collect();
        lines[lines.len().saturating_sub(60)..].join("\n")
    }
}

fn established(s: &Value) -> usize {
    s["links"]
        .as_array()
        .map_or(0, |l| l.iter().filter(|l| l["established"] == true).count())
}

/// The server's P10 link gate is open (`p10_link` in `/state`).
fn gate_open(s: &Server) -> bool {
    s.request("GET", "/state", None)
        .is_some_and(|st| st["p10_link"] == "open")
}

fn until(what: &str, server: &Server, check: impl Fn() -> bool) {
    let deadline = Instant::now() + WAIT;
    while !check() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {what}\n{}",
            server.tail()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The hub and the gateway, stopped on drop.
struct Net {
    dir: PathBuf,
    hub: Server,
    gw: Server,
    p10_port: u16,
    children: Vec<Child>,
}

impl Net {
    fn new(test: &str) -> Net {
        let dir =
            std::env::temp_dir().join(format!("gateway-upgrade-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let hub_pin = cert(&dir, "hub1");
        let gw_pin = cert(&dir, "gw1");
        let hub_mesh = free_port();
        let p10_port = free_port();
        let admin_key = hex::encode(ircu3_core::netconfig::public_key(&ADMIN_SECRET));
        std::fs::write(
            dir.join("network.toml"),
            format!(
                r#"[network]
name = "testnet"
casemapping = "rfc1459"

[[member]]
name = "hub1"
id = 1
role = "hub"
address = "127.0.0.1:{hub_mesh}"
cert_sha256 = "{hub_pin}"

[[member]]
name = "gw1"
id = 201
role = "gateway"
cert_sha256 = "{gw_pin}"

[[link]]
a = "hub1"
b = "gw1"

[p10]
name = "mesh.testnet"
numeric = 1
description = "ircu3 mesh"
gateway = "gw1"
uworld = ["{SERVICES}"]
uplinks = ["{SERVICES}"]
"#
            ),
        )
        .unwrap();
        let upgrade = if LINUX {
            "enabled = true\nallow_old_kernel = true\n"
        } else {
            "enabled = false\n"
        };
        let common = |name: &str, id: u32, mesh: u16, admin: SocketAddr| {
            format!(
                r#"server_name = "{name}"
server_id = {id}
network_config = "{dir}/network.toml"
mesh_listen = "127.0.0.1:{mesh}"
admin_listen = "{admin}"
cert = "{dir}/{name}.crt"
key = "{dir}/{name}.key"
network_admin_key = "{admin_key}"
heartbeat_interval_ms = 200
reachability_timeout_ms = 2000
join_grace_ms = 300
"#,
                dir = dir.display()
            )
        };
        let hub = Server {
            name: "hub1",
            binary: ircd(),
            dir: dir.clone(),
            admin: SocketAddr::from(([127, 0, 0, 1], free_port())),
        };
        let gw = Server {
            name: "gw1",
            binary: PathBuf::from(GATEWAY),
            dir: dir.clone(),
            admin: SocketAddr::from(([127, 0, 0, 1], free_port())),
        };
        write_private(
            &hub.config(),
            &format!(
                "{}\n[lookup]\ndns = false\nident = false\n\n[upgrade]\n{upgrade}",
                common("hub1", 1, hub_mesh, hub.admin)
            ),
        );
        write_private(&dir.join("p10.pass"), &format!("{PASSWORD}\n"));
        write_private(
            &gw.config(),
            &format!(
                r#"{common}p10_listen = "127.0.0.1:{p10_port}"

[upgrade]
{upgrade}
[[peer]]
name = "hub1"

[[p10_link]]
name = "{SERVICES}"
accept_from = ["127.0.0.1"]
password_file = "{dir}/p10.pass"
tls = false
allow_plaintext = true
autoconnect = false
"#,
                common = common("gw1", 201, free_port(), gw.admin),
                dir = dir.display()
            ),
        );
        Net {
            dir,
            hub,
            gw,
            p10_port,
            children: Vec::new(),
        }
    }

    /// Starts both, waits for the mesh link, and has the hub take the signed config naming gw1 the border.
    fn start(&mut self) {
        self.children.push(self.hub.start());
        self.children.push(self.gw.start());
        for s in [&self.hub, &self.gw] {
            until(&format!("{} linked", s.name), s, || {
                s.request("GET", "/state", None)
                    .is_some_and(|st| st["ready"] == true && established(&st) == 1)
            });
        }
        let signed =
            ircu3_host::netadmin::sign_file(&self.dir.join("network.toml"), 1, &ADMIN_SECRET)
                .unwrap();
        let body = serde_json::to_string(&signed).unwrap();
        let answer = self.hub.request("POST", "/network-config", Some(&body));
        assert!(
            answer.as_ref().is_some_and(|a| a["accepted"] == true),
            "signed config refused: {answer:?}\n{}",
            self.hub.tail()
        );
        until("gw1 applies the signed config", &self.gw, || {
            self.gw
                .request("GET", "/state", None)
                .is_some_and(|st| st["state"]["network"]["version"] == 1)
        });
    }
}

impl Drop for Net {
    fn drop(&mut self) {
        for s in [&self.hub, &self.gw] {
            if let Some(pid) = s.pid() {
                let _ = Command::new("kill").arg(pid.to_string()).status();
            }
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

/// The P10 server's end of the link: GNUWorld's handshake on an accepted link.
struct P10Peer {
    reader: BufReader<TcpStream>,
    writer: TcpStream,
    /// Every line the border sent.
    seen: Vec<String>,
}

impl P10Peer {
    fn connect(port: u16) -> P10Peer {
        let s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        P10Peer {
            reader: BufReader::new(s.try_clone().unwrap()),
            writer: s,
            seen: Vec::new(),
        }
    }

    fn send(&mut self, line: &str) {
        self.writer
            .write_all(format!("{line}\r\n").as_bytes())
            .unwrap();
    }

    /// Reads until a line satisfies `want`; panics on a close or after `WAIT`. Every line read is kept in `seen`.
    fn until(&mut self, what: &str, want: impl Fn(&str) -> bool) -> String {
        let deadline = Instant::now() + WAIT;
        loop {
            let mut line = String::new();
            match self.reader.read_line(&mut line) {
                Ok(0) => panic!(
                    "the border closed the P10 link waiting for {what}: {:?}",
                    self.seen
                ),
                Ok(_) => {
                    let line = line.trim_end().to_string();
                    self.seen.push(line.clone());
                    if want(&line) {
                        return line;
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) => {}
                Err(e) => panic!(
                    "P10 link read failed waiting for {what}: {e}: {:?}",
                    self.seen
                ),
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {what}: {:?}",
                self.seen
            );
        }
    }
}

fn command(line: &str) -> Option<&str> {
    line.split(' ').nth(1)
}

#[test]
fn a_gateway_upgrade_keeps_the_p10_link() {
    let test = "a_gateway_upgrade_keeps_the_p10_link";
    if !ircd().exists() {
        eprintln!(
            "SKIP {test}: no ircd binary at {} (cargo build -p ircd)",
            ircd().display()
        );
        return;
    }
    if !ktls_ok(test) {
        return;
    }
    let mut net = Net::new("keeps");
    net.start();
    // The gateway accepts a P10 link only once its link gate opens (hub lease, caught up with the mesh).
    until("gw1's P10 link gate to open", &net.gw, || {
        gate_open(&net.gw)
    });

    // GNUWorld's side: PASS and SERVER, then the border's handshake and burst, our (empty) burst.
    let mut p10 = P10Peer::connect(net.p10_port);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    p10.send(&format!("PASS :{PASSWORD}"));
    p10.send(&format!(
        "SERVER {SERVICES} 1 {now} {now} J10 {SERVICES_NUMERIC}]]] +s6 :test services"
    ));
    p10.until("the border's SERVER", |l| {
        l.starts_with("SERVER mesh.testnet ")
    });
    p10.until("the border's EB", |l| command(l) == Some("EB"));
    p10.send(&format!("{SERVICES_NUMERIC} EB"));
    p10.until("the border's EA", |l| command(l) == Some("EA"));
    let gw = &net.gw;
    until("gw1 sees the P10 server", gw, || {
        gw.request("GET", "/state", None).is_some_and(|st| {
            st["state"]["p10"]["servers"]
                .as_object()
                .is_some_and(|s| s.values().any(|s| s["name"] == SERVICES))
        })
    });

    // SIGHUP reloads gateway.toml (the gateway has no operators to send REHASH).
    let _ = Command::new("kill")
        .args(["-HUP", &gw.pid().unwrap().to_string()])
        .status();
    until("the SIGHUP rehash", gw, || {
        std::fs::read_to_string(gw.log()).is_ok_and(|l| l.contains("SIGHUP: config reloaded"))
    });

    if !LINUX {
        // Userspace TLS cannot be handed over: the mesh link goes first. From here the gateway runs on the hub lease
        // it already holds, which lasts well past the upgrade and the PING below.
        let pid = net.hub.pid().unwrap();
        let _ = Command::new("kill").arg(pid.to_string()).status();
        until("gw1 without its mesh link", gw, || {
            gw.request("GET", "/state", None)
                .is_some_and(|st| established(&st) == 0)
        });
    }
    let before = gw.state();
    let old_pid = gw.pid().unwrap();

    let out = Command::new(GATEWAY)
        .args(["upgrade", "--config"])
        .arg(gw.config())
        .args(["--timeout", "30"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "ircu3-gateway upgrade failed: {}{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
        gw.tail()
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("succeeded"),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    until("the successor's pidfile", gw, || {
        gw.pid().is_some_and(|pid| pid != old_pid)
    });
    let after = gw.state();
    assert_eq!(
        after["incarnation"], before["incarnation"],
        "same incarnation"
    );
    assert_eq!(established(&after), established(&before), "same mesh links");
    assert_eq!(after["p10_link"], "open", "the gate stayed open: {after}");
    assert!(
        after["state"]["p10"]["servers"]
            .as_object()
            .is_some_and(|s| s.values().any(|s| s["name"] == SERVICES)),
        "the P10 server is still linked: {after}"
    );

    // The same TCP connection answers on: a PING from the P10 side gets the successor's PONG.
    p10.send(&format!("{SERVICES_NUMERIC} G :{SERVICES}"));
    p10.until("the PONG after the upgrade", |l| command(l) == Some("Z"));
    let quits: Vec<&String> = p10
        .seen
        .iter()
        .filter(|l| matches!(command(l), Some("SQ" | "ERROR")) || l.starts_with("ERROR"))
        .collect();
    assert!(quits.is_empty(), "the P10 side saw a split: {quits:?}");
}
