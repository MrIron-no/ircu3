//! Passing descriptors between processes over a Unix stream socket (`SCM_RIGHTS`).
//!
//! [`send_fds`] sends descriptors in messages of at most [`MAX_FDS_PER_MESSAGE`] (the kernel's `SCM_MAX_FD`); each
//! message carries a 4-byte big-endian count of its descriptors as data, so the receiver can check nothing was
//! dropped. [`recv_fds`] collects a known number of them. Both expect a blocking socket (run them on a blocking
//! thread from async code).

use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};

/// Most descriptors one message carries (`SCM_MAX_FD`).
pub const MAX_FDS_PER_MESSAGE: usize = 253;

const COUNT_LEN: usize = 4;

/// Control buffer large enough for [`MAX_FDS_PER_MESSAGE`] descriptors (aligned like `cmsghdr`).
#[repr(C, align(8))]
struct FdCmsg([u8; 1088]);

const _: () = assert!(16 + MAX_FDS_PER_MESSAGE * 4 <= 1088);

/// Sends `fds` over `sock` (in order, batches of at most [`MAX_FDS_PER_MESSAGE`]). The descriptors stay open here.
pub fn send_fds(sock: impl AsFd, fds: &[BorrowedFd<'_>]) -> io::Result<()> {
    let sock = sock.as_fd().as_raw_fd();
    for batch in fds.chunks(MAX_FDS_PER_MESSAGE) {
        let raw: Vec<RawFd> = batch.iter().map(|f| f.as_raw_fd()).collect();
        let count = u32::try_from(raw.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "too many descriptors"))?
            .to_be_bytes();
        let sent = send_with_rights(sock, &count, &raw)?;
        // The descriptors went with the first byte; the rest of the count follows as plain data.
        write_all(sock, &count[sent..])?;
    }
    Ok(())
}

/// Receives `count` descriptors sent with [`send_fds`] from `sock`. They are close-on-exec.
pub fn recv_fds(sock: impl AsFd, count: usize) -> io::Result<Vec<OwnedFd>> {
    let sock = sock.as_fd().as_raw_fd();
    let mut fds = Vec::with_capacity(count);
    while fds.len() < count {
        let mut header = [0u8; COUNT_LEN];
        let (n, mut got) = recv_with_rights(sock, &mut header)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("socket closed after {} of {count} descriptors", fds.len()),
            ));
        }
        read_exact(sock, &mut header[n..])?;
        let announced = u32::from_be_bytes(header) as usize;
        if announced != got.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "message announced {announced} descriptors, carried {}",
                    got.len()
                ),
            ));
        }
        fds.append(&mut got);
    }
    if fds.len() > count {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected {count} descriptors, received {}", fds.len()),
        ));
    }
    Ok(fds)
}

/// Takes ownership of descriptor `fd`, inherited from the parent process (the handover socket a predecessor puts at a
/// fixed number, `IRCU3_HANDOVER_FD`), and marks it close-on-exec so it does not leak into this process's own
/// children. Fails with `EBADF` if no such descriptor is open.
///
/// Call it once per inherited descriptor, at start-up, before anything else could have opened (and so own) the same
/// number: the returned [`OwnedFd`] closes it when dropped.
pub fn take_inherited_fd(fd: RawFd) -> io::Result<OwnedFd> {
    // SAFETY: F_GETFD only reads the descriptor flags of a number.
    if fd < 0 || unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
        return Err(io::Error::from_raw_os_error(libc::EBADF));
    }
    set_cloexec(fd)?;
    // SAFETY: the descriptor is open (checked above) and, per the contract, owned by nothing else in this process.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

pub(crate) fn send_with_rights(sock: RawFd, data: &[u8], fds: &[RawFd]) -> io::Result<usize> {
    let mut control = FdCmsg([0; 1088]);
    let mut iov = libc::iovec {
        iov_base: data.as_ptr() as *mut libc::c_void,
        iov_len: data.len(),
    };
    let fd_bytes = std::mem::size_of_val(fds);
    let mut retries = 0;
    loop {
        // SAFETY: an all-zero msghdr is valid; every pointer set below outlives the call; the control buffer holds
        // CMSG_SPACE(fd_bytes) (checked against MAX_FDS_PER_MESSAGE above) and the descriptors are copied into
        // CMSG_DATA, which is suitably aligned for the byte copy.
        let n = unsafe {
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            if !fds.is_empty() {
                msg.msg_control = control.0.as_mut_ptr().cast();
                msg.msg_controllen = libc::CMSG_SPACE(fd_bytes as u32) as _;
                let cmsg = libc::CMSG_FIRSTHDR(&msg);
                (*cmsg).cmsg_level = libc::SOL_SOCKET;
                (*cmsg).cmsg_type = libc::SCM_RIGHTS;
                (*cmsg).cmsg_len = libc::CMSG_LEN(fd_bytes as u32) as _;
                std::ptr::copy_nonoverlapping(
                    fds.as_ptr().cast::<u8>(),
                    libc::CMSG_DATA(cmsg),
                    fd_bytes,
                );
            }
            libc::sendmsg(sock, &msg, send_flags())
        };
        if n >= 0 {
            return Ok(n as usize);
        }
        let e = io::Error::last_os_error();
        if e.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if !rights_retry(&e, &mut retries) {
            return Err(e);
        }
    }
}

/// Darwin answers `EMSGSIZE` (not a blocking wait) to a message with `SCM_RIGHTS` while the socket's send buffer
/// (8 KiB for a Unix stream socket) is still full of data the peer has not read, e.g. a handover blob just written:
/// wait for the peer to drain it, at most [`RIGHTS_RETRIES`] times 1 ms.
#[cfg(not(target_os = "linux"))]
fn rights_retry(e: &io::Error, retries: &mut u32) -> bool {
    if e.raw_os_error() != Some(libc::EMSGSIZE) || *retries >= RIGHTS_RETRIES {
        return false;
    }
    *retries += 1;
    std::thread::sleep(std::time::Duration::from_millis(1));
    true
}

#[cfg(target_os = "linux")]
fn rights_retry(_: &io::Error, _: &mut u32) -> bool {
    false
}

/// How often [`rights_retry`] waits (about 5 s).
#[cfg(not(target_os = "linux"))]
const RIGHTS_RETRIES: u32 = 5_000;

pub(crate) fn recv_with_rights(sock: RawFd, data: &mut [u8]) -> io::Result<(usize, Vec<OwnedFd>)> {
    let mut control = FdCmsg([0; 1088]);
    let mut iov = libc::iovec {
        iov_base: data.as_mut_ptr().cast(),
        iov_len: data.len(),
    };
    loop {
        // SAFETY: an all-zero msghdr is valid; every pointer set below outlives the call; cmsgs are read only
        // through the CMSG_* accessors within the length the kernel set, and each received descriptor is owned
        // exactly once.
        let result = unsafe {
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.0.as_mut_ptr().cast();
            msg.msg_controllen = control.0.len() as _;
            let n = libc::recvmsg(sock, &mut msg, recv_flags());
            if n < 0 {
                Err(io::Error::last_os_error())
            } else {
                let mut fds = Vec::new();
                let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
                while !cmsg.is_null() {
                    if (*cmsg).cmsg_level == libc::SOL_SOCKET
                        && (*cmsg).cmsg_type == libc::SCM_RIGHTS
                    {
                        let header = libc::CMSG_LEN(0) as usize;
                        let len = ((*cmsg).cmsg_len as usize).saturating_sub(header);
                        let data = libc::CMSG_DATA(cmsg);
                        for i in 0..len / std::mem::size_of::<RawFd>() {
                            let fd = std::ptr::read_unaligned(data.cast::<RawFd>().add(i));
                            fds.push(OwnedFd::from_raw_fd(fd));
                        }
                    }
                    cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
                }
                if msg.msg_flags & libc::MSG_CTRUNC != 0 {
                    Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "descriptors were truncated (MSG_CTRUNC)",
                    ))
                } else {
                    Ok((n as usize, fds))
                }
            }
        };
        match result {
            Ok((n, fds)) => {
                for fd in &fds {
                    set_cloexec(fd.as_raw_fd())?;
                }
                return Ok((n, fds));
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

#[cfg(target_os = "linux")]
fn send_flags() -> libc::c_int {
    libc::MSG_NOSIGNAL
}

#[cfg(not(target_os = "linux"))]
fn send_flags() -> libc::c_int {
    0
}

#[cfg(target_os = "linux")]
fn recv_flags() -> libc::c_int {
    libc::MSG_CMSG_CLOEXEC
}

#[cfg(not(target_os = "linux"))]
fn recv_flags() -> libc::c_int {
    0
}

fn set_cloexec(fd: RawFd) -> io::Result<()> {
    // SAFETY: plain fcntl calls on a descriptor we own.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags < 0 || libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn write_all(sock: RawFd, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        // SAFETY: `data` is valid for `data.len()` bytes during the call.
        let n = unsafe { libc::send(sock, data.as_ptr().cast(), data.len(), send_flags()) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        data = &data[n as usize..];
    }
    Ok(())
}

fn read_exact(sock: RawFd, mut buf: &mut [u8]) -> io::Result<()> {
    while !buf.is_empty() {
        // SAFETY: `buf` is valid for `buf.len()` bytes during the call.
        let n = unsafe { libc::recv(sock, buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        buf = &mut buf[n as usize..];
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;

    use super::*;

    /// A pipe's write end sent `n` times over a socketpair arrives as `n` working descriptors.
    fn round_trip(n: usize) {
        let (a, b) = UnixStream::pair().expect("socketpair");
        let (r, w) = pipe();
        let writers: Vec<BorrowedFd<'_>> = vec![w.as_fd(); n];
        let received = std::thread::scope(|s| {
            let h = s.spawn(|| send_fds(&a, &writers));
            let got = recv_fds(&b, n).expect("recv");
            h.join().expect("join").expect("send");
            got
        });
        assert_eq!(received.len(), n);
        for (i, fd) in received.into_iter().enumerate() {
            assert_ne!(fd.as_raw_fd(), w.as_raw_fd());
            let mut w = std::fs::File::from(fd);
            w.write_all(&(i as u32).to_be_bytes()).expect("write");
        }
        drop(w);
        let mut all = Vec::new();
        std::fs::File::from(r).read_to_end(&mut all).expect("read");
        let got: Vec<u32> = all
            .chunks(4)
            .map(|c| u32::from_be_bytes(c.try_into().expect("4 bytes")))
            .collect();
        assert_eq!(got, (0..n as u32).collect::<Vec<_>>());
    }

    fn pipe() -> (OwnedFd, OwnedFd) {
        let mut fds = [0 as RawFd; 2];
        // SAFETY: `fds` has room for the two descriptors pipe() writes; we own both afterwards.
        unsafe {
            assert_eq!(libc::pipe(fds.as_mut_ptr()), 0);
            (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]))
        }
    }

    #[test]
    fn passes_one_and_many_descriptors_in_batches() {
        round_trip(0);
        round_trip(1);
        round_trip(MAX_FDS_PER_MESSAGE);
        round_trip(MAX_FDS_PER_MESSAGE * 2 + 7);
    }

    #[test]
    fn received_descriptors_are_close_on_exec() {
        let (a, b) = UnixStream::pair().expect("socketpair");
        let (r, _w) = pipe();
        send_fds(&a, &[r.as_fd()]).expect("send");
        let got = recv_fds(&b, 1).expect("recv");
        // SAFETY: fcntl on a descriptor we own.
        let flags = unsafe { libc::fcntl(got[0].as_raw_fd(), libc::F_GETFD) };
        assert!(flags & libc::FD_CLOEXEC != 0);
    }

    #[test]
    fn an_inherited_descriptor_is_taken_and_made_close_on_exec() {
        let (r, w) = pipe();
        let raw = r.as_raw_fd();
        // As if inherited: nobody owns the number and close-on-exec is clear.
        std::mem::forget(r);
        // SAFETY: plain fcntl calls on a descriptor this test opened.
        unsafe {
            let flags = libc::fcntl(raw, libc::F_GETFD);
            assert_eq!(
                libc::fcntl(raw, libc::F_SETFD, flags & !libc::FD_CLOEXEC),
                0
            );
        }
        let taken = take_inherited_fd(raw).expect("open descriptor");
        assert_eq!(taken.as_raw_fd(), raw);
        // SAFETY: as above.
        let flags = unsafe { libc::fcntl(raw, libc::F_GETFD) };
        assert!(flags & libc::FD_CLOEXEC != 0);
        drop(w);
        drop(taken);
        let e = take_inherited_fd(raw).expect_err("closed now");
        assert_eq!(e.raw_os_error(), Some(libc::EBADF));
        assert!(take_inherited_fd(-1).is_err());
    }

    #[test]
    fn a_closed_socket_is_an_error_not_a_hang() {
        let (a, b) = UnixStream::pair().expect("socketpair");
        drop(a);
        let e = recv_fds(&b, 1).expect_err("eof");
        assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof);
    }
}
