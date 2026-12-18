//! kTLS handover spike (throwaway code).
//!
//! Roles, selected by argv[1]:
//! - `server-a`: TLS 1.3 handshake with rustls, installs kTLS TX+RX via the
//!   `ktls` crate, echoes lines 1..=10, then passes the TCP descriptor to
//!   `server-b` over a Unix socket with SCM_RIGHTS and exits.
//! - `server-b`: receives the descriptor and keeps echoing with plain
//!   `recvmsg`/`write` syscalls. It links no TLS code path: the kernel does
//!   all record crypto. It only asks the kernel for the record type cmsg so
//!   it can report what it sees when a non-application-data record arrives.
//! - `client`: plain rustls client. Sends lines 1..=20, then a TLS 1.3
//!   KeyUpdate (`refresh_traffic_keys`), then lines 21..=30, verifying every
//!   echo.
//! - `run` (default): orchestrates all three as child processes and prints
//!   `SPIKE PASS` or `SPIKE FAIL: <reason>`.

use std::io::{IoSlice, IoSliceMut, Read, Write};
use std::net::TcpStream as StdTcpStream;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nix::sys::socket::{
    recvmsg, sendmsg, ControlMessage, ControlMessageOwned, MsgFlags, TlsGetRecordType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

const ADDR: &str = "127.0.0.1:9443";
const WORK_DIR: &str = "/tmp/ktls-spike";
const LINES_A: usize = 10; // echoed by server-a
const LINES_B: usize = 20; // echoed by server-b (10 before + 10 after KeyUpdate)
const TOTAL_LINES: usize = LINES_A + LINES_B;
const KEY_UPDATE_BEFORE_LINE: usize = 21;
const SOL_TCP: libc::c_int = 6;
const TCP_ULP: libc::c_int = 31;

macro_rules! log {
    ($role:expr, $($arg:tt)*) => {{
        println!("[{:<8}] {}", $role, format!($($arg)*));
        let _ = std::io::stdout().flush();
    }};
}

fn main() -> ExitCode {
    let role = std::env::args().nth(1).unwrap_or_else(|| "run".into());
    let dir = PathBuf::from(WORK_DIR);
    let result = match role.as_str() {
        "run" => return run(&dir),
        "server-a" => server_a(&dir),
        "server-b" => server_b(&dir),
        "client" => client(&dir),
        other => Err(format!(
            "unknown role {other:?} (expected run|server-a|server-b|client)"
        )),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            log!(role, "ERROR: {e}");
            let _ = std::fs::write(dir.join(format!("{role}.err")), &e);
            ExitCode::FAILURE
        }
    }
}

fn monotonic_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: valid pointer to a timespec; CLOCK_MONOTONIC is shared by all
    // processes on the host, so values are comparable across our children.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

/// Reads the TCP_ULP name of a socket ("tls" once kTLS is installed).
fn tcp_ulp(fd: RawFd) -> String {
    let mut buf = [0u8; 16];
    let mut len = buf.len() as libc::socklen_t;
    // SAFETY: buffer and length are valid for the duration of the call.
    let rc = unsafe { libc::getsockopt(fd, SOL_TCP, TCP_ULP, buf.as_mut_ptr().cast(), &mut len) };
    if rc != 0 {
        return format!("<getsockopt failed: {}>", std::io::Error::last_os_error());
    }
    let s = &buf[..len as usize];
    String::from_utf8_lossy(s.split(|b| *b == 0).next().unwrap_or(s)).into_owned()
}

fn load_cert(dir: &Path) -> Result<CertificateDer<'static>, String> {
    std::fs::read(dir.join("cert.der"))
        .map(CertificateDer::from)
        .map_err(|e| format!("read cert.der: {e}"))
}

// ---------------------------------------------------------------- server-a

fn server_a(dir: &Path) -> Result<(), String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("tokio runtime: {e}"))?;
    rt.block_on(server_a_async(dir))
}

async fn server_a_async(dir: &Path) -> Result<(), String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    const R: &str = "server-a";

    let cert = load_cert(dir)?;
    let key = std::fs::read(dir.join("key.der")).map_err(|e| format!("read key.der: {e}"))?;
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key));
    let mut config =
        rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .map_err(|e| format!("server config: {e}"))?;
    // Required by ktls: it calls dangerous_extract_secrets() after the handshake.
    config.enable_secret_extraction = true;
    // No NewSessionTicket messages: keep the post-handshake stream pure app data.
    config.send_tls13_tickets = 0;

    let listener = tokio::net::TcpListener::bind(ADDR)
        .await
        .map_err(|e| format!("bind {ADDR}: {e}"))?;
    log!(R, "step 1: listening on {ADDR}");
    let (tcp, peer) = listener
        .accept()
        .await
        .map_err(|e| format!("accept: {e}"))?;
    log!(R, "step 1: accepted {peer}");

    let tls = tokio_rustls::TlsAcceptor::from(Arc::new(config))
        .accept(ktls::CorkStream::new(tcp))
        .await
        .map_err(|e| format!("TLS handshake: {e}"))?;
    {
        let (_, conn) = tls.get_ref();
        log!(
            R,
            "step 1: rustls handshake done: {:?}, {:?}",
            conn.protocol_version(),
            conn.negotiated_cipher_suite().map(|s| s.suite())
        );
    }

    let mut k = ktls::config_ktls_server(tls)
        .await
        .map_err(|e| format!("ktls::config_ktls_server: {e}"))?;
    let fd = k.get_ref().as_raw_fd();
    log!(
        R,
        "step 1: kTLS TX+RX installed via ktls crate, fd {fd}, TCP_ULP={:?}",
        tcp_ulp(fd)
    );

    let mut pending = Vec::new();
    let mut echoed = 0;
    let mut buf = [0u8; 4096];
    while echoed < LINES_A {
        let n = k
            .read(&mut buf)
            .await
            .map_err(|e| format!("kTLS read: {e}"))?;
        if n == 0 {
            return Err(format!("client closed after {echoed} lines"));
        }
        pending.extend_from_slice(&buf[..n]);
        while let Some(pos) = pending.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = pending.drain(..=pos).collect();
            k.write_all(&line)
                .await
                .map_err(|e| format!("kTLS write: {e}"))?;
            echoed += 1;
            log!(
                R,
                "step 1: echoed {:?}",
                String::from_utf8_lossy(&line).trim_end()
            );
        }
    }
    k.flush().await.map_err(|e| format!("flush: {e}"))?;
    if !pending.is_empty() {
        // The client is lock-step, so this would mean we over-read past line 10.
        return Err(format!(
            "{} unexpected buffered bytes before handover",
            pending.len()
        ));
    }

    // ---- step 2: handover. The freeze window starts here.
    let t0 = monotonic_ns();
    let (drained, tcp) = k.into_raw();
    if drained.as_ref().is_some_and(|d| !d.is_empty()) {
        return Err("ktls drain buffer not empty at handover".into());
    }
    let tcp = tcp.into_std().map_err(|e| format!("into_std: {e}"))?;
    let unix = UnixStream::connect(dir.join("handover.sock"))
        .map_err(|e| format!("connect handover.sock: {e}"))?;
    let fds = [tcp.as_raw_fd()];
    let payload = t0.to_le_bytes();
    sendmsg::<()>(
        unix.as_raw_fd(),
        &[IoSlice::new(&payload)],
        &[ControlMessage::ScmRights(&fds)],
        MsgFlags::empty(),
        None,
    )
    .map_err(|e| format!("sendmsg SCM_RIGHTS: {e}"))?;
    log!(
        R,
        "step 2: sent fd {} to server-b via SCM_RIGHTS (+ t0); no TLS secrets or sequence numbers sent (kernel holds them)",
        fds[0]
    );
    // Closing our copy does not shut the connection down: server-b holds a
    // reference to the same open file. We deliberately never call shutdown().
    drop(tcp);
    log!(R, "step 2: exiting");
    Ok(())
}

// ---------------------------------------------------------------- server-b

fn server_b(dir: &Path) -> Result<(), String> {
    const R: &str = "server-b";
    let sock = dir.join("handover.sock");
    let _ = std::fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock).map_err(|e| format!("bind handover.sock: {e}"))?;
    log!(R, "waiting for descriptor on {}", sock.display());
    let (unix, _) = listener.accept().map_err(|e| format!("accept unix: {e}"))?;

    let mut payload = [0u8; 8];
    let mut cmsg = nix::cmsg_space!([RawFd; 1]);
    let fd = {
        let mut iov = [IoSliceMut::new(&mut payload)];
        let msg = recvmsg::<()>(
            unix.as_raw_fd(),
            &mut iov,
            Some(&mut cmsg),
            MsgFlags::empty(),
        )
        .map_err(|e| format!("recvmsg SCM_RIGHTS: {e}"))?;
        let mut fd = None;
        for c in msg.cmsgs().map_err(|e| format!("cmsgs: {e}"))? {
            if let ControlMessageOwned::ScmRights(v) = c {
                fd = v.first().copied();
            }
        }
        fd.ok_or("no SCM_RIGHTS descriptor received")?
    };
    let t0 = u64::from_le_bytes(payload);
    log!(
        R,
        "step 2: received fd {fd}; TCP_ULP={:?} (kTLS state lives in the kernel socket)",
        tcp_ulp(fd)
    );

    // O_NONBLOCK is a file-status flag shared with server-a's (closed) tokio
    // descriptor; switch to blocking I/O.
    // SAFETY: plain fcntl on a descriptor we own.
    unsafe {
        let fl = libc::fcntl(fd, libc::F_GETFL);
        libc::fcntl(fd, libc::F_SETFL, fl & !libc::O_NONBLOCK);
    }
    // SAFETY: fd came from SCM_RIGHTS and is exclusively owned by us now.
    let mut tcp = unsafe { StdTcpStream::from_raw_fd(fd) };

    let mut pending = Vec::new();
    let mut echoed = 0usize;
    let mut first_echo_logged = false;
    loop {
        let mut buf = [0u8; 16384];
        let mut cmsg = nix::cmsg_space!(u8);
        let (n, rtype) = {
            let mut iov = [IoSliceMut::new(&mut buf)];
            match recvmsg::<()>(fd, &mut iov, Some(&mut cmsg), MsgFlags::empty()) {
                Ok(msg) => {
                    let mut rtype = None;
                    if let Ok(it) = msg.cmsgs() {
                        for c in it {
                            if let ControlMessageOwned::TlsGetRecordType(t) = c {
                                rtype = Some(t);
                            }
                        }
                    }
                    (msg.bytes, rtype)
                }
                Err(e) => {
                    return Err(format!(
                        "recvmsg on kTLS socket failed after {echoed} echoes: {e} (errno {})",
                        e as i32
                    ))
                }
            }
        };
        match rtype {
            None | Some(TlsGetRecordType::ApplicationData) => {
                if n == 0 {
                    log!(R, "peer closed (EOF) after {echoed} echoes");
                    break;
                }
                pending.extend_from_slice(&buf[..n]);
                while let Some(pos) = pending.iter().position(|b| *b == b'\n') {
                    let line: Vec<u8> = pending.drain(..=pos).collect();
                    tcp.write_all(&line)
                        .map_err(|e| format!("kTLS write: {e}"))?;
                    echoed += 1;
                    if !first_echo_logged {
                        first_echo_logged = true;
                        let freeze = monotonic_ns().saturating_sub(t0);
                        log!(
                            R,
                            "step 3: FREEZE WINDOW (handover start -> first server-b echo) = {:.3} ms",
                            freeze as f64 / 1e6
                        );
                    }
                    log!(
                        R,
                        "step 3: echoed {:?}",
                        String::from_utf8_lossy(&line).trim_end()
                    );
                }
            }
            Some(other) => {
                let body = &buf[..n];
                let hex: Vec<String> = body.iter().map(|b| format!("{b:02x}")).collect();
                log!(
                    R,
                    "step 4: kernel delivered non-data record {other:?}, {n} bytes: {}",
                    hex.join(" ")
                );
                if other == TlsGetRecordType::Handshake && body.first() == Some(&24) {
                    log!(
                        R,
                        "step 4: that is a TLS 1.3 KeyUpdate (request_update={}); server-b has no TLS state to derive new keys and the kernel did not rekey",
                        body.get(4).copied().unwrap_or(255)
                    );
                }
            }
        }
    }
    if echoed != LINES_B {
        return Err(format!("echoed {echoed} lines, expected {LINES_B}"));
    }
    Ok(())
}

// ------------------------------------------------------------------ client

fn client(dir: &Path) -> Result<(), String> {
    const R: &str = "client";
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(load_cert(dir)?)
        .map_err(|e| format!("root store: {e}"))?;
    let config = rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_root_certificates(roots)
        .with_no_client_auth();

    let deadline = Instant::now() + Duration::from_secs(10);
    let tcp = loop {
        match StdTcpStream::connect(ADDR) {
            Ok(s) => break s,
            Err(e) if Instant::now() < deadline => {
                let _ = e;
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => return Err(format!("connect {ADDR}: {e}")),
        }
    };
    tcp.set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;
    tcp.set_nodelay(true).map_err(|e| e.to_string())?;
    let conn =
        rustls::ClientConnection::new(Arc::new(config), ServerName::try_from("localhost").unwrap())
            .map_err(|e| format!("client conn: {e}"))?;
    let mut s = rustls::StreamOwned::new(conn, tcp);
    while s.conn.is_handshaking() {
        s.conn
            .complete_io(&mut s.sock)
            .map_err(|e| format!("handshake: {e}"))?;
    }
    log!(
        R,
        "handshake done: {:?}, {:?}",
        s.conn.protocol_version(),
        s.conn.negotiated_cipher_suite().map(|c| c.suite())
    );

    let mut rtts = Vec::new();
    for i in 1..=TOTAL_LINES {
        if i == KEY_UPDATE_BEFORE_LINE {
            s.conn
                .refresh_traffic_keys()
                .map_err(|e| format!("refresh_traffic_keys: {e}"))?;
            while s.conn.wants_write() {
                s.conn
                    .write_tls(&mut s.sock)
                    .map_err(|e| format!("write KeyUpdate: {e}"))?;
            }
            log!(R, "step 4: sent TLS 1.3 KeyUpdate (rustls refresh_traffic_keys); client TX now uses new keys");
        }
        let phase = match i {
            1..=10 => "server-a",
            11..=20 => "server-b",
            _ => "server-b, after KeyUpdate",
        };
        let line = format!("line {i}\n");
        let start = Instant::now();
        s.write_all(line.as_bytes())
            .and_then(|_| s.flush())
            .map_err(|e| format!("write line {i} ({phase}): {e}"))?;
        let mut echo = Vec::new();
        let mut byte = [0u8; 1];
        while echo.last() != Some(&b'\n') {
            match s.read(&mut byte) {
                Ok(0) => return Err(format!("EOF waiting for echo of line {i} ({phase})")),
                Ok(_) => echo.push(byte[0]),
                Err(e) => {
                    return Err(format!(
                        "no echo for line {i} ({phase}): {e} (kind {:?})",
                        e.kind()
                    ))
                }
            }
        }
        let rtt = start.elapsed();
        if echo != line.as_bytes() {
            return Err(format!(
                "line {i}: echo mismatch {:?}",
                String::from_utf8_lossy(&echo)
            ));
        }
        rtts.push(rtt);
        log!(
            R,
            "echo ok: line {i:>2} via {phase} (rtt {:.3} ms)",
            rtt.as_secs_f64() * 1e3
        );
    }
    log!(R, "all {TOTAL_LINES} echoes verified");
    s.conn.send_close_notify();
    let _ = s.conn.write_tls(&mut s.sock);
    Ok(())
}

// --------------------------------------------------------------------- run

fn run(dir: &Path) -> ExitCode {
    match run_inner(dir) {
        Ok(()) => {
            println!("SPIKE PASS");
            ExitCode::SUCCESS
        }
        Err(reason) => {
            println!("SPIKE FAIL: {reason}");
            ExitCode::FAILURE
        }
    }
}

fn run_inner(dir: &Path) -> Result<(), String> {
    const R: &str = "run";
    let osrelease = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    log!(R, "kernel (uname -r): {}", osrelease.trim());
    let tls_loaded = Path::new("/sys/module/tls").exists();
    log!(R, "tls kernel module loaded: {tls_loaded}");
    if !tls_loaded {
        return Err(
            "tls kernel module not loaded; on the Docker host run `sudo modprobe tls` \
                    (colima: `colima ssh -- sudo modprobe tls`)"
                .into(),
        );
    }
    print_tls_stat("before");

    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .map_err(|e| format!("rcgen: {e}"))?;
    std::fs::write(dir.join("cert.der"), ck.cert.der()).map_err(|e| e.to_string())?;
    std::fs::write(dir.join("key.der"), ck.signing_key.serialize_der())
        .map_err(|e| e.to_string())?;
    log!(R, "generated self-signed cert for localhost (rcgen)");

    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let spawn = |role: &str| -> Result<Child, String> {
        Command::new(&exe)
            .arg(role)
            .spawn()
            .map_err(|e| format!("spawn {role}: {e}"))
    };

    let mut b = spawn("server-b")?;
    wait_for(&dir.join("handover.sock"), Duration::from_secs(5))?;
    let mut a = spawn("server-a")?;
    let mut c = spawn("client")?;

    let c_ok = wait_child(&mut c, Duration::from_secs(60));
    let a_ok = wait_child(&mut a, Duration::from_secs(5));
    let b_ok = wait_child(&mut b, Duration::from_secs(10));
    print_tls_stat("after");

    let mut failures = Vec::new();
    for (role, ok) in [("client", c_ok), ("server-a", a_ok), ("server-b", b_ok)] {
        if !ok {
            let detail = std::fs::read_to_string(dir.join(format!("{role}.err")))
                .unwrap_or_else(|_| "no error detail".into());
            failures.push(format!("{role}: {detail}"));
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("; "))
    }
}

fn print_tls_stat(when: &str) {
    match std::fs::read_to_string("/proc/net/tls_stat") {
        Ok(s) => {
            let compact: Vec<String> = s
                .lines()
                .filter_map(|l| {
                    let mut it = l.split_whitespace();
                    let (k, v) = (it.next()?, it.next()?);
                    (v != "0").then(|| format!("{k}={v}"))
                })
                .collect();
            log!(
                "run",
                "/proc/net/tls_stat {when} (non-zero): {}",
                compact.join(" ")
            );
        }
        Err(e) => log!("run", "/proc/net/tls_stat unavailable: {e}"),
    }
}

fn wait_for(path: &Path, timeout: Duration) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    while !path.exists() {
        if Instant::now() > deadline {
            return Err(format!("timeout waiting for {}", path.display()));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Ok(())
}

fn wait_child(child: &mut Child, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}
