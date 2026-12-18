//! TCP socket options and probes of the client flood throttle (a paused client socket must still notice its peer
//! going away).

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, RawFd};
use std::time::Duration;

/// `TCP_USER_TIMEOUT`: data written to the socket and not acknowledged by the peer for `timeout` closes the
/// connection (with `ETIMEDOUT`), so a peer that vanished is noticed even while nothing is read from it.
pub fn set_tcp_user_timeout(fd: BorrowedFd<'_>, timeout: Duration) -> io::Result<()> {
    let ms = libc::c_uint::try_from(timeout.as_millis()).unwrap_or(libc::c_uint::MAX);
    let len = libc::socklen_t::try_from(std::mem::size_of::<libc::c_uint>()).unwrap_or(4);
    // SAFETY: `fd` is a valid descriptor for the borrow, and `ms` lives across the call with the length given.
    let r = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_USER_TIMEOUT,
            std::ptr::from_ref(&ms).cast::<libc::c_void>(),
            len,
        )
    };
    if r == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The peer of the socket `fd` closed its side (or the connection failed): `poll` with `POLLRDHUP` (the
/// read-closed readiness of `EPOLLRDHUP`), which reports the peer's FIN even while unread data is queued before it.
/// Never blocks. `fd` must be the open socket of the caller (a closed descriptor reads as an error).
pub fn peer_closed(fd: RawFd) -> io::Result<bool> {
    let mut p = libc::pollfd {
        fd,
        events: libc::POLLRDHUP,
        revents: 0,
    };
    // SAFETY: one valid `pollfd`, a zero timeout.
    let r = unsafe { libc::poll(&raw mut p, 1, 0) };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    if p.revents & libc::POLLNVAL != 0 {
        return Err(io::Error::from_raw_os_error(libc::EBADF));
    }
    Ok(p.revents & (libc::POLLRDHUP | libc::POLLHUP | libc::POLLERR) != 0)
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::os::fd::AsFd;

    use super::*;

    #[test]
    fn user_timeout_is_set_and_a_closed_peer_is_seen_behind_unread_data() {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        let mut far = TcpStream::connect(l.local_addr().expect("addr")).expect("connect");
        let (near, _) = l.accept().expect("accept");
        set_tcp_user_timeout(near.as_fd(), Duration::from_secs(180)).expect("set");
        assert!(!peer_closed(near.as_raw_fd()).expect("poll"));
        far.write_all(b"unread data").expect("write");
        far.shutdown(Shutdown::Both).expect("shutdown");
        drop(far);
        let mut seen = false;
        for _ in 0..100 {
            if peer_closed(near.as_raw_fd()).expect("poll") {
                seen = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(seen, "the FIN is seen though the data was never read");
        let mut buf = [0u8; 32];
        let n = (&near).read(&mut buf).expect("read");
        assert_eq!(&buf[..n], b"unread data");
    }
}
