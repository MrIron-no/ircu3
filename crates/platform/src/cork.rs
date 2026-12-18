//! [`Cork`]: a reader that never reads past the end of the current TLS record.
//!
//! rustls reads whatever the socket has. If a peer sends application data right behind its Finished message, a
//! plain read during the handshake would pull those records into rustls, and the kernel would never see them once
//! kTLS takes over. Under a `Cork` every read stops at a record boundary, so when the handshake ends the socket still
//! holds every record after the last handshake one.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const HEADER: usize = 5;

enum State {
    /// Reading the 5-byte record header; `have` bytes so far.
    Header { have: usize },
    /// Passing the complete header on; `emitted` bytes so far.
    EmitHeader { emitted: usize },
    /// Passing on the record body; `left` bytes to go.
    Payload { left: usize },
}

pub(crate) struct Cork<T> {
    io: T,
    header: [u8; HEADER],
    state: State,
}

impl<T> Cork<T> {
    pub(crate) fn new(io: T) -> Cork<T> {
        Cork {
            io,
            header: [0; HEADER],
            state: State::Header { have: 0 },
        }
    }

    /// The wrapped stream. Nothing was read past the last record handed out (a partly read record stays partly
    /// read: the handshake failed in that case anyway).
    pub(crate) fn into_inner(self) -> T {
        self.io
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Cork<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            match this.state {
                State::Header { have } => {
                    let mut part = ReadBuf::new(&mut this.header[have..]);
                    ready!(Pin::new(&mut this.io).poll_read(cx, &mut part))?;
                    let n = part.filled().len();
                    if n == 0 {
                        // End of stream: rustls reports the truncated record.
                        return Poll::Ready(Ok(()));
                    }
                    let have = have + n;
                    this.state = if have == HEADER {
                        State::EmitHeader { emitted: 0 }
                    } else {
                        State::Header { have }
                    };
                }
                State::EmitHeader { emitted } => {
                    let n = (HEADER - emitted).min(buf.remaining());
                    buf.put_slice(&this.header[emitted..emitted + n]);
                    let emitted = emitted + n;
                    this.state = if emitted == HEADER {
                        let len = usize::from(u16::from_be_bytes([this.header[3], this.header[4]]));
                        if len == 0 {
                            State::Header { have: 0 }
                        } else {
                            State::Payload { left: len }
                        }
                    } else {
                        State::EmitHeader { emitted }
                    };
                    return Poll::Ready(Ok(()));
                }
                State::Payload { left } => {
                    let want = left.min(buf.remaining());
                    let mut part = ReadBuf::new(buf.initialize_unfilled_to(want));
                    ready!(Pin::new(&mut this.io).poll_read(cx, &mut part))?;
                    let got = part.filled().len();
                    buf.advance(got);
                    let left = left - got;
                    if got > 0 {
                        this.state = if left == 0 {
                            State::Header { have: 0 }
                        } else {
                            State::Payload { left }
                        };
                    }
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Cork<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    fn record(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut r = vec![kind, 3, 3];
        r.extend_from_slice(&u16::try_from(body.len()).expect("len").to_be_bytes());
        r.extend_from_slice(body);
        r
    }

    #[tokio::test]
    async fn reads_stop_at_record_boundaries() {
        let (mut far, near) = tokio::io::duplex(1024);
        let (a, b) = (record(22, b"hello"), record(23, &[1; 300]));
        let mut all = a.clone();
        all.extend_from_slice(&b);
        far.write_all(&all).await.expect("write");
        let mut cork = Cork::new(near);
        let mut buf = vec![0u8; 4096];
        let mut got = Vec::new();
        // Header, then body: never more than the first record.
        while got.len() < a.len() {
            let n = cork.read(&mut buf).await.expect("read");
            assert!(n > 0);
            got.extend_from_slice(&buf[..n]);
            assert!(got.len() <= a.len(), "read past the first record");
        }
        assert_eq!(got, a);
        let mut inner = cork.into_inner();
        let mut rest = vec![0u8; b.len()];
        inner.read_exact(&mut rest).await.expect("rest");
        assert_eq!(rest, b, "the second record is still in the stream");
    }

    #[tokio::test]
    async fn small_buffers_and_split_headers() {
        let (mut far, near) = tokio::io::duplex(1024);
        let a = record(22, b"0123456789");
        let mut cork = Cork::new(near);
        let reader = tokio::spawn(async move {
            let mut got = Vec::new();
            let mut buf = [0u8; 3];
            while got.len() < 15 {
                let n = cork.read(&mut buf).await.expect("read");
                assert!(n > 0);
                got.extend_from_slice(&buf[..n]);
            }
            got
        });
        for chunk in a.chunks(2) {
            far.write_all(chunk).await.expect("write");
            tokio::task::yield_now().await;
        }
        assert_eq!(reader.await.expect("join"), a);
    }

    #[tokio::test]
    async fn end_of_stream_mid_header_is_eof() {
        let (mut far, near) = tokio::io::duplex(64);
        far.write_all(&[22, 3]).await.expect("write");
        drop(far);
        let mut cork = Cork::new(near);
        let mut buf = [0u8; 16];
        assert_eq!(cork.read(&mut buf).await.expect("read"), 0);
    }
}
