//! Spawning the successor with an inherited descriptor, and waiting for a process to exit through a pidfd.

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command};

/// Spawns `cmd` with `fd` available as descriptor `target` in the child (not close-on-exec there); the caller's
/// copy stays open. Every other descriptor of ours stays close-on-exec as usual.
pub fn spawn_with_fd(cmd: &mut Command, fd: BorrowedFd<'_>, target: RawFd) -> io::Result<Child> {
    let src = fd.as_raw_fd();
    // SAFETY: the closure runs in the forked child before exec and only calls dup2/fcntl, which are
    // async-signal-safe; it captures two integers and allocates nothing.
    unsafe {
        cmd.pre_exec(move || {
            if src == target {
                let flags = libc::fcntl(target, libc::F_GETFD);
                if flags < 0 || libc::fcntl(target, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                    return Err(io::Error::last_os_error());
                }
            } else if libc::dup2(src, target) < 0 {
                // dup2 clears close-on-exec on the new descriptor.
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    cmd.spawn()
}

/// Waits up to `timeout` for process `pid` to exit, through a pidfd (no signals, no reaping: a zombie counts as
/// exited). `Ok(true)` once it exited (or no longer exists), `Ok(false)` on timeout.
#[cfg(target_os = "linux")]
pub fn pidfd_wait(pid: u32, timeout: std::time::Duration) -> io::Result<bool> {
    use std::os::fd::{FromRawFd, OwnedFd};

    let pid = libc::pid_t::try_from(pid)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "pid out of range"))?;
    // SAFETY: pidfd_open takes a pid and flags and returns a new descriptor or -1.
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if raw < 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::ESRCH) {
            return Ok(true);
        }
        return Err(e);
    }
    // SAFETY: the syscall returned a fresh descriptor that nothing else owns.
    let pidfd = unsafe { OwnedFd::from_raw_fd(raw as RawFd) };
    let ms = libc::c_int::try_from(timeout.as_millis()).unwrap_or(libc::c_int::MAX);
    loop {
        let mut pfd = libc::pollfd {
            fd: pidfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd for the duration of the call.
        let n = unsafe { libc::poll(&mut pfd, 1, ms) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        return Ok(n > 0);
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::os::fd::{AsFd, FromRawFd, OwnedFd};

    use super::*;

    #[test]
    fn child_gets_the_descriptor_at_the_target_number() {
        let mut fds = [0 as RawFd; 2];
        // SAFETY: `fds` has room for the two descriptors pipe() writes; we own both afterwards.
        let (r, w) = unsafe {
            assert_eq!(libc::pipe(fds.as_mut_ptr()), 0);
            (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]))
        };
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "echo handed-over >&3"]);
        let mut child = spawn_with_fd(&mut cmd, w.as_fd(), 3).expect("spawn");
        drop(w);
        let status = child.wait().expect("wait");
        assert!(status.success());
        let mut out = String::new();
        std::fs::File::from(r)
            .read_to_string(&mut out)
            .expect("read");
        assert_eq!(out, "handed-over\n");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pidfd_wait_sees_exit_and_times_out_while_running() {
        use std::time::Duration;
        let mut sleeper = Command::new("sleep").arg("5").spawn().expect("spawn");
        assert!(!pidfd_wait(sleeper.id(), Duration::from_millis(50)).expect("wait"));
        sleeper.kill().expect("kill");
        // Exited but not reaped yet: a zombie counts as exited.
        assert!(pidfd_wait(sleeper.id(), Duration::from_secs(5)).expect("wait"));
        sleeper.wait().expect("reap");
        let quick = Command::new("/bin/true").spawn().expect("spawn").id();
        assert!(pidfd_wait(quick, Duration::from_secs(5)).expect("wait"));
    }
}
