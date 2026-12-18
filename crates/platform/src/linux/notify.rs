//! systemd service notification (`sd_notify(3)` protocol, without libsystemd): plain messages, messages carrying
//! descriptors, the `BARRIER=1` handshake (`sd_notify_barrier(3)`, systemd ≥ 246) and handing the main pid to
//! another process.

use std::ffi::OsStr;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::time::Duration;

use super::clock::monotonic_raw_ns;

/// Sends `state` (e.g. `"READY=1\nMAINPID=1234"`) to the socket named by `NOTIFY_SOCKET`. `Ok(false)` when the
/// variable is unset (not run by systemd with `Type=notify`); an `@` prefix names an abstract socket.
pub fn sd_notify(state: &str) -> io::Result<bool> {
    sd_notify_with_fds(state, &[])
}

/// [`sd_notify`] with descriptors attached to the message (`SCM_RIGHTS`). They stay open here.
pub fn sd_notify_with_fds(state: &str, fds: &[BorrowedFd<'_>]) -> io::Result<bool> {
    let Some(socket) = std::env::var_os("NOTIFY_SOCKET") else {
        return Ok(false);
    };
    send_to(&socket, state, fds)?;
    Ok(true)
}

/// Waits until the service manager has processed every message this process sent before (`BARRIER=1`): the message
/// carries the write end of a pipe, which the manager closes once it got that far. `Ok(false)` without
/// `NOTIFY_SOCKET`; [`io::ErrorKind::TimedOut`] if the pipe is not closed within `timeout` (a manager without barrier
/// support never closes it before it reads the next message).
pub fn sd_notify_barrier(timeout: Duration) -> io::Result<bool> {
    let Some(socket) = std::env::var_os("NOTIFY_SOCKET") else {
        return Ok(false);
    };
    barrier_to(&socket, timeout)?;
    Ok(true)
}

/// Makes `pid` the service's main process (`MAINPID=<pid>`) and waits, at most `timeout`, until the service manager
/// has processed that ([`sd_notify_barrier`]). A process that is about to exit in favour of another one calls this
/// first, so the manager never sees the main process exit while it still names it. `Ok(false)` without
/// `NOTIFY_SOCKET`.
pub fn sd_notify_main_pid(pid: u32, timeout: Duration) -> io::Result<bool> {
    let Some(socket) = std::env::var_os("NOTIFY_SOCKET") else {
        return Ok(false);
    };
    main_pid_to(&socket, pid, timeout)?;
    Ok(true)
}

fn main_pid_to(socket: &OsStr, pid: u32, timeout: Duration) -> io::Result<()> {
    send_to(socket, &format!("MAINPID={pid}"), &[])?;
    barrier_to(socket, timeout)
}

fn send_to(socket: &OsStr, state: &str, fds: &[BorrowedFd<'_>]) -> io::Result<()> {
    let socket = socket.to_string_lossy();
    let addr = if let Some(name) = socket.strip_prefix('@') {
        use std::os::linux::net::SocketAddrExt;
        SocketAddr::from_abstract_name(name.as_bytes())?
    } else {
        SocketAddr::from_pathname(&*socket)?
    };
    let sock = UnixDatagram::unbound()?;
    sock.connect_addr(&addr)?;
    let raw: Vec<RawFd> = fds.iter().map(AsRawFd::as_raw_fd).collect();
    let sent = super::fdpass::send_with_rights(sock.as_raw_fd(), state.as_bytes(), &raw)?;
    if sent != state.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "notification sent in part",
        ));
    }
    Ok(())
}

fn barrier_to(socket: &OsStr, timeout: Duration) -> io::Result<()> {
    let (read, write) = pipe()?;
    send_to(socket, "BARRIER=1", &[write.as_fd()])?;
    // Only the manager's copy of the write end may keep the pipe open now.
    drop(write);
    wait_hangup(&read, timeout)
}

/// Waits until every write end of the pipe `read` belongs to is closed (`POLLHUP`).
fn wait_hangup(read: &OwnedFd, timeout: Duration) -> io::Result<()> {
    let timeout_ns = u64::try_from(timeout.as_nanos()).unwrap_or(u64::MAX);
    let deadline = monotonic_raw_ns().saturating_add(timeout_ns);
    loop {
        let left = deadline.saturating_sub(monotonic_raw_ns());
        // Rounded up, so a wait never ends just before the deadline and is retried as zero.
        let ms = libc::c_int::try_from(left.div_ceil(1_000_000)).unwrap_or(libc::c_int::MAX);
        let mut pfd = libc::pollfd {
            fd: read.as_raw_fd(),
            events: 0,
            revents: 0,
        };
        // SAFETY: one valid pollfd for the duration of the call.
        let n = unsafe { libc::poll(&mut pfd, 1, ms) };
        if n > 0 {
            return Ok(());
        }
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
        if monotonic_raw_ns() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("no answer to BARRIER=1 within {timeout:?}"),
            ));
        }
    }
}

/// A close-on-exec pipe: (read end, write end).
fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as RawFd; 2];
    // SAFETY: `fds` has room for the two descriptors pipe2 writes.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: pipe2 succeeded, so both are new descriptors owned by nothing else.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// Time since `began` (a [`monotonic_raw_ns`] reading).
    fn since(began: u64) -> Duration {
        Duration::from_nanos(monotonic_raw_ns().saturating_sub(began))
    }

    /// A bound datagram socket standing in for systemd's notification socket.
    struct FakeManager {
        dir: PathBuf,
        path: PathBuf,
        sock: UnixDatagram,
    }

    impl FakeManager {
        fn new(test: &str) -> FakeManager {
            let dir =
                std::env::temp_dir().join(format!("ircu3-notify-{test}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("mkdir");
            let path = dir.join("notify.sock");
            let sock = UnixDatagram::bind(&path).expect("bind");
            FakeManager { dir, path, sock }
        }

        fn socket(&self) -> &OsStr {
            self.path.as_os_str()
        }

        /// The next message and the descriptors it carried.
        fn recv(&self) -> (String, Vec<OwnedFd>) {
            self.sock
                .set_read_timeout(Some(Duration::from_secs(5)))
                .expect("timeout");
            let mut buf = [0u8; 256];
            let (n, fds) = super::super::fdpass::recv_with_rights(self.sock.as_raw_fd(), &mut buf)
                .expect("recv");
            (String::from_utf8_lossy(&buf[..n]).into_owned(), fds)
        }
    }

    impl Drop for FakeManager {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// The env cases run in one test: `NOTIFY_SOCKET` is process-wide. The others name the socket directly.
    #[test]
    fn notifies_path_and_abstract_sockets_and_skips_without_systemd() {
        let manager = FakeManager::new("env");
        // SAFETY: no other test of this binary reads or writes NOTIFY_SOCKET.
        unsafe { std::env::set_var("NOTIFY_SOCKET", manager.socket()) };
        assert!(sd_notify("READY=1\nMAINPID=42").expect("notify"));
        assert_eq!(manager.recv().0, "READY=1\nMAINPID=42");

        use std::os::linux::net::SocketAddrExt;
        let name = format!("ircu3-notify-{}", std::process::id());
        let abs = UnixDatagram::bind_addr(
            &SocketAddr::from_abstract_name(name.as_bytes()).expect("addr"),
        )
        .expect("bind abstract");
        // SAFETY: as above.
        unsafe { std::env::set_var("NOTIFY_SOCKET", format!("@{name}")) };
        assert!(sd_notify("STOPPING=1").expect("notify"));
        let mut buf = [0u8; 64];
        let n = abs.recv(&mut buf).expect("recv");
        assert_eq!(&buf[..n], b"STOPPING=1");

        // Without NOTIFY_SOCKET nothing is sent and nothing waits.
        // SAFETY: as above.
        unsafe { std::env::remove_var("NOTIFY_SOCKET") };
        assert!(!sd_notify("READY=1").expect("no systemd"));
        let began = monotonic_raw_ns();
        assert!(!sd_notify_barrier(Duration::from_secs(5)).expect("no systemd"));
        assert!(!sd_notify_main_pid(4242, Duration::from_secs(5)).expect("no systemd"));
        assert!(since(began) < Duration::from_secs(1));
    }

    #[test]
    fn main_pid_is_handed_over_and_waits_for_the_barrier() {
        let manager = FakeManager::new("mainpid");
        let socket = manager.socket().to_owned();
        let handing =
            std::thread::spawn(move || main_pid_to(&socket, 4242, Duration::from_secs(5)));
        let (msg, fds) = manager.recv();
        assert_eq!(msg, "MAINPID=4242");
        assert!(fds.is_empty());
        let (msg, fds) = manager.recv();
        assert_eq!(msg, "BARRIER=1");
        assert_eq!(fds.len(), 1, "the barrier carries the pipe's write end");
        // Held: the barrier is not passed yet.
        std::thread::sleep(Duration::from_millis(200));
        assert!(!handing.is_finished(), "the barrier waits for the manager");
        drop(fds);
        handing.join().expect("join").expect("barrier released");
    }

    #[test]
    fn closing_the_barrier_descriptor_releases_the_wait() {
        let manager = FakeManager::new("barrier");
        let socket = manager.socket().to_owned();
        let began = monotonic_raw_ns();
        let waiting = std::thread::spawn(move || barrier_to(&socket, Duration::from_secs(5)));
        let (msg, fds) = manager.recv();
        assert_eq!(msg, "BARRIER=1");
        assert_eq!(fds.len(), 1);
        std::thread::sleep(Duration::from_millis(100));
        drop(fds);
        waiting.join().expect("join").expect("released");
        let took = since(began);
        assert!(took >= Duration::from_millis(100), "{took:?}");
        assert!(took < Duration::from_secs(5), "{took:?}");
    }

    #[test]
    fn a_manager_that_never_answers_the_barrier_times_out() {
        let manager = FakeManager::new("silent");
        let began = monotonic_raw_ns();
        let e =
            main_pid_to(manager.socket(), 4242, Duration::from_millis(300)).expect_err("no answer");
        let took = since(began);
        assert_eq!(e.kind(), io::ErrorKind::TimedOut, "{e}");
        assert!(took >= Duration::from_millis(300), "{took:?}");
        assert!(took < Duration::from_secs(2), "{took:?}");
        // Both messages were delivered; the manager just never read them.
        assert_eq!(manager.recv().0, "MAINPID=4242");
        assert_eq!(manager.recv().0, "BARRIER=1");
    }

    #[test]
    fn a_missing_socket_file_is_an_error() {
        let dir = std::env::temp_dir().join(format!("ircu3-notify-none-{}", std::process::id()));
        let socket = dir.join("absent.sock");
        assert!(main_pid_to(socket.as_os_str(), 1, Duration::from_millis(100)).is_err());
    }
}
