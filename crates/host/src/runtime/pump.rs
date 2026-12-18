//! The byte pump shared by link and client tasks: a reader handing socket bytes to the actor and a writer draining
//! the actor's queue, both stoppable at any `await` without losing a byte, so a task can stop at a write boundary
//! and hand its connection back ([`LinkCtl::Park`], hot reload, `docs/design/hot-reload.md`).
//!
//! - The [`Reader`] keeps bytes it read until the actor's queue has room for them (it reserves a slot, then sends),
//!   so cancelling it never drops input: what was read and not yet handed over is [`Parked::unread`].
//! - The [`Writer`] writes one queued chunk at a time with single `write` calls and remembers how much of it went
//!   out, so cancelling it never splits output: the rest of the chunk is [`Parked::unsent`]. Each chunk must be
//!   written within the write timeout (as `write_all` with a timeout was).

use std::any::Any;
use std::io;
use std::os::fd::RawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;

use super::{Command, ConnStream};

/// Whatever must live as long as the connection wherever its task runs: the client slot permits, or the end
/// signal a dial or accept task waits on. Dropped when the connection ends (or by an export, which ends the process's
/// claim on it).
pub(crate) type Guard = Box<dyn Any + Send>;

/// Instruction from the actor to a link or client task.
pub(crate) enum LinkCtl {
    /// The node (or server) closed the connection: stop reading, flush what is queued, then end.
    Close,
    /// The connection is dead (write queue overflow): end now without flushing.
    Abort,
    /// Stop reading, stop at a write boundary and hand the connection back. If the receiver is gone when the task
    /// answers (the freeze was abandoned), the task takes the connection back and carries on.
    Park(oneshot::Sender<Parked>),
    /// The flood throttle (clients only): stop reading the socket ([`Reader::gate`]); writing goes on.
    PauseRead,
    /// Read the socket again after [`LinkCtl::PauseRead`].
    ResumeRead,
}

/// A connection its task handed back ([`LinkCtl::Park`]): everything needed to resume it in another task (thaw), or
/// in another runtime (adopt).
pub(crate) struct Parked {
    pub(crate) stream: ConnStream,
    /// Bytes queued for the peer and not yet written, in order (the rest of a partly written chunk first). The
    /// actor appends what is still in `outgoing` when it takes the connection.
    pub(crate) unsent: Vec<u8>,
    /// Bytes read from the peer and not yet handed to the actor.
    pub(crate) unread: Vec<u8>,
    /// The actor's queue towards the task.
    pub(crate) outgoing: mpsc::UnboundedReceiver<Vec<u8>>,
    /// The actor's control channel towards the task.
    pub(crate) ctl: mpsc::UnboundedReceiver<LinkCtl>,
    /// Bytes counted as queued for the task (`unsent` and everything in `outgoing`).
    pub(crate) queued: Arc<AtomicUsize>,
    pub(crate) guard: Option<Guard>,
}

impl Parked {
    /// Moves what the actor queued after the task stopped into `unsent`.
    pub(crate) fn drain_outgoing(&mut self) {
        while let Ok(data) = self.outgoing.try_recv() {
            self.unsent.extend_from_slice(&data);
        }
    }
}

/// The parts of a running (or resumed) connection a pump starts from.
pub(crate) struct PumpState {
    pub(crate) stream: ConnStream,
    pub(crate) unsent: Vec<u8>,
    pub(crate) unread: Vec<u8>,
    pub(crate) outgoing: mpsc::UnboundedReceiver<Vec<u8>>,
    pub(crate) ctl: mpsc::UnboundedReceiver<LinkCtl>,
    pub(crate) queued: Arc<AtomicUsize>,
    pub(crate) guard: Option<Guard>,
}

impl From<Parked> for PumpState {
    fn from(p: Parked) -> PumpState {
        PumpState {
            stream: p.stream,
            unsent: p.unsent,
            unread: p.unread,
            outgoing: p.outgoing,
            ctl: p.ctl,
            queued: p.queued,
            guard: p.guard,
        }
    }
}

/// Reads from the peer into the actor.
pub(crate) struct Reader {
    rd: ReadHalf<ConnStream>,
    /// Read and not yet handed to the actor.
    unread: Option<Vec<u8>>,
    buf: Vec<u8>,
    /// `true`: do not read (the flood throttle, [`Reader::gate`]). Without a gate it is a closed channel at `false`.
    gate: watch::Receiver<bool>,
    /// The socket, to notice its peer closing while reading is paused ([`ircu3_platform::peer_closed`]).
    fd: Option<RawFd>,
}

/// While reading is paused, the peer is checked for having closed this often (Linux: read-closed readiness).
const PEER_CLOSE_POLL: Duration = Duration::from_secs(1);

/// Why a [`Reader`] stopped.
pub(crate) enum ReadEnd {
    Eof,
    Error(io::Error),
    /// The actor's queue is closed.
    Stopped,
}

impl Reader {
    /// Forwards everything it reads with `wrap` (which makes the actor command). The future is cancel-safe: bytes
    /// read and not yet forwarded stay in the reader.
    pub(crate) async fn run(
        &mut self,
        cmd: &mpsc::Sender<Command>,
        wrap: impl Fn(Vec<u8>) -> Command,
    ) -> ReadEnd {
        loop {
            if self.unread.is_none() {
                if let Some(end) = self.wait_while_paused().await {
                    return end;
                }
                // A read waiting for data is abandoned when the gate closes (reads are cancel-safe), so nothing
                // more arrives once the server paused the connection.
                let read = tokio::select! {
                    r = self.rd.read(&mut self.buf) => r,
                    () = gate_closes(&mut self.gate) => continue,
                };
                match read {
                    Ok(0) => return ReadEnd::Eof,
                    Ok(n) => self.unread = Some(self.buf[..n].to_vec()),
                    Err(e) => return ReadEnd::Error(e),
                }
            }
            let Ok(permit) = cmd.reserve().await else {
                return ReadEnd::Stopped;
            };
            if let Some(data) = self.unread.take() {
                permit.send(wrap(data));
            }
        }
    }

    /// A gate for this reader, closed (`paused`) or open: while the returned sender says `true` the reader reads
    /// nothing (what it already read is still handed over). Replaces any earlier gate.
    pub(crate) fn gate(&mut self, paused: bool) -> watch::Sender<bool> {
        let (tx, rx) = watch::channel(paused);
        self.gate = rx;
        tx
    }

    /// Waits while the gate is closed. `Some(Eof)`: the peer closed meanwhile (seen by read-closed readiness; Linux
    /// only, elsewhere a paused peer's close is noticed once reading resumes). Cancel-safe.
    async fn wait_while_paused(&mut self) -> Option<ReadEnd> {
        while *self.gate.borrow_and_update() {
            tokio::select! {
                r = self.gate.changed() => {
                    if r.is_err() {
                        // The gate's owner is gone: read again.
                        return None;
                    }
                }
                () = tokio::time::sleep(PEER_CLOSE_POLL), if self.fd.is_some() => {
                    if let Some(fd) = self.fd
                        && ircu3_platform::peer_closed(fd).unwrap_or(false)
                    {
                        return Some(ReadEnd::Eof);
                    }
                }
            }
        }
        None
    }
}

/// Resolves once `gate` turns to paused; never if its owner goes away first.
async fn gate_closes(gate: &mut watch::Receiver<bool>) {
    loop {
        if gate.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
        if *gate.borrow_and_update() {
            return;
        }
    }
}

/// One queued chunk being written.
struct Chunk {
    data: Vec<u8>,
    /// Bytes of `data` already written.
    written: usize,
    /// The chunk must be written by then (set when writing starts).
    deadline: Option<Instant>,
}

/// Writes the actor's queue to the peer.
pub(crate) struct Writer {
    wr: WriteHalf<ConnStream>,
    current: Option<Chunk>,
    outgoing: mpsc::UnboundedReceiver<Vec<u8>>,
    queued: Arc<AtomicUsize>,
}

/// Why a [`Writer`] failed.
pub(crate) enum WriteError {
    Io(io::Error),
    /// A chunk took longer than the write timeout.
    Stalled,
}

impl Writer {
    /// Writes until the queue is closed and everything was written (`Ok`), or a write fails. The future is
    /// cancel-safe: the rest of a partly written chunk stays in the writer.
    pub(crate) async fn run(&mut self, timeout: Duration) -> Result<(), WriteError> {
        loop {
            if self.current.is_none() {
                let Some(data) = self.outgoing.recv().await else {
                    return Ok(());
                };
                self.current = Some(Chunk {
                    data,
                    written: 0,
                    deadline: None,
                });
            }
            let Some(chunk) = self.current.as_mut() else {
                continue;
            };
            if chunk.written == chunk.data.len() {
                self.queued.fetch_sub(chunk.data.len(), Ordering::Relaxed);
                self.current = None;
                continue;
            }
            let deadline = *chunk
                .deadline
                .get_or_insert_with(|| Instant::now() + timeout);
            let rest = &chunk.data[chunk.written..];
            match tokio::time::timeout_at(deadline, self.wr.write(rest)).await {
                Ok(Ok(0)) => return Err(WriteError::Io(io::ErrorKind::WriteZero.into())),
                Ok(Ok(n)) => chunk.written += n,
                Ok(Err(e)) => return Err(WriteError::Io(e)),
                Err(_) => return Err(WriteError::Stalled),
            }
        }
    }

    /// Shuts the write side down (best effort, within `timeout`).
    pub(crate) async fn shutdown(&mut self, timeout: Duration) {
        let _ = tokio::time::timeout(timeout, self.wr.shutdown()).await;
    }

    /// Writes `data` as is, outside the queue (the final `ERROR` of a client), within `timeout`.
    pub(crate) async fn write_final(&mut self, data: &[u8], timeout: Duration) {
        let _ = tokio::time::timeout(timeout, self.wr.write_all(data)).await;
    }
}

/// The reader and writer of `state`'s stream, and its control channel and guard.
pub(crate) fn split(
    state: PumpState,
    read_buf: usize,
) -> (
    Reader,
    Writer,
    mpsc::UnboundedReceiver<LinkCtl>,
    Option<Guard>,
) {
    let fd = state.stream.raw_fd();
    let (rd, wr) = tokio::io::split(state.stream);
    let reader = Reader {
        rd,
        unread: (!state.unread.is_empty()).then_some(state.unread),
        buf: vec![0; read_buf],
        gate: watch::channel(false).1,
        fd,
    };
    let writer = Writer {
        wr,
        current: (!state.unsent.is_empty()).then_some(Chunk {
            data: state.unsent,
            written: 0,
            deadline: None,
        }),
        outgoing: state.outgoing,
        queued: state.queued,
    };
    (reader, writer, state.ctl, state.guard)
}

/// Puts a stopped pump back together as a [`Parked`] connection.
pub(crate) fn park(
    reader: Reader,
    writer: Writer,
    ctl: mpsc::UnboundedReceiver<LinkCtl>,
    guard: Option<Guard>,
) -> Parked {
    let mut unsent = Vec::new();
    if let Some(chunk) = writer.current {
        // The written prefix no longer counts as queued; the rest does until it is written.
        writer.queued.fetch_sub(chunk.written, Ordering::Relaxed);
        unsent.extend_from_slice(&chunk.data[chunk.written..]);
    }
    Parked {
        stream: reader.rd.unsplit(writer.wr),
        unsent,
        unread: reader.unread.unwrap_or_default(),
        outgoing: writer.outgoing,
        ctl,
        queued: writer.queued,
        guard,
    }
}

/// Hands `parked` to `reply`; if nobody waits any more, the connection comes back to carry on with.
pub(crate) fn hand_over(reply: oneshot::Sender<Parked>, parked: Parked) -> Option<PumpState> {
    reply.send(parked).err().map(PumpState::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(stream: ConnStream, unsent: &[u8]) -> (PumpState, mpsc::UnboundedSender<Vec<u8>>) {
        let (tx, outgoing) = mpsc::unbounded_channel();
        let (_ctl_tx, ctl) = mpsc::unbounded_channel();
        let state = PumpState {
            stream,
            unsent: unsent.to_vec(),
            unread: Vec::new(),
            outgoing,
            ctl,
            queued: Arc::new(AtomicUsize::new(unsent.len())),
            guard: None,
        };
        (state, tx)
    }

    #[tokio::test]
    async fn a_cancelled_write_keeps_the_rest_of_its_chunk() {
        // A pipe that takes 4 bytes before it blocks.
        let (near, mut far) = tokio::io::duplex(4);
        let (st, tx) = state(ConnStream::Pipe(Box::new(near)), b"");
        let queued = st.queued.clone();
        let (reader, mut writer, ctl, guard) = split(st, 64);
        queued.fetch_add(10, Ordering::Relaxed);
        tx.send(b"0123456789".to_vec()).expect("queue");
        let r = tokio::time::timeout(
            Duration::from_millis(50),
            writer.run(Duration::from_secs(5)),
        )
        .await;
        assert!(r.is_err(), "blocked on the full pipe");
        let parked = park(reader, writer, ctl, guard);
        assert_eq!(parked.unsent, b"456789");
        assert_eq!(queued.load(Ordering::Relaxed), 6);
        let mut got = [0u8; 4];
        far.read_exact(&mut got).await.expect("read");
        assert_eq!(&got, b"0123");
    }

    #[tokio::test]
    async fn a_resumed_writer_sends_unsent_first_and_counts_it_out() {
        let (near, mut far) = tokio::io::duplex(64);
        let (st, tx) = state(ConnStream::Pipe(Box::new(near)), b"abc");
        let queued = st.queued.clone();
        let (_reader, mut writer, _ctl, _guard) = split(st, 64);
        queued.fetch_add(2, Ordering::Relaxed);
        tx.send(b"de".to_vec()).expect("queue");
        drop(tx);
        writer
            .run(Duration::from_secs(5))
            .await
            .ok()
            .expect("written");
        assert_eq!(queued.load(Ordering::Relaxed), 0);
        let mut got = [0u8; 5];
        far.read_exact(&mut got).await.expect("read");
        assert_eq!(&got, b"abcde");
    }

    #[tokio::test]
    async fn a_cancelled_reader_keeps_what_it_read() {
        let (near, mut far) = tokio::io::duplex(64);
        let (st, _tx) = state(ConnStream::Pipe(Box::new(near)), b"");
        let (mut reader, writer, ctl, guard) = split(st, 64);
        // A full actor queue: the reader cannot hand its bytes over.
        let (cmd, _rx) = mpsc::channel(1);
        cmd.try_send(Command::ClientDown {
            conn: ircu3_irc::server::ConnId(0),
        })
        .expect("fill");
        far.write_all(b"hello").await.expect("write");
        let wrap = |data| Command::ClientBytes {
            conn: ircu3_irc::server::ConnId(1),
            data,
        };
        let r = tokio::time::timeout(Duration::from_millis(50), reader.run(&cmd, wrap)).await;
        assert!(r.is_err(), "waiting for room in the queue");
        let parked = park(reader, writer, ctl, guard);
        assert_eq!(parked.unread, b"hello");
    }

    /// The flood throttle's gate: a paused reader reads nothing (a read already waiting is abandoned), and reads
    /// again once resumed, without losing a byte.
    #[tokio::test]
    async fn a_closed_gate_stops_reading_until_it_opens() {
        let (near, mut far) = tokio::io::duplex(64);
        let (st, _tx) = state(ConnStream::Pipe(Box::new(near)), b"");
        let (mut reader, _writer, _ctl, _guard) = split(st, 64);
        let gate = reader.gate(false);
        let (cmd, mut rx) = mpsc::channel(8);
        let conn = ircu3_irc::server::ConnId(1);
        let wrap = |data| Command::ClientBytes { conn, data };
        let got = |c: Option<Command>| match c {
            Some(Command::ClientBytes { data, .. }) => data,
            _ => panic!("no bytes"),
        };
        let read = reader.run(&cmd, wrap);
        tokio::pin!(read);
        far.write_all(b"one").await.expect("write");
        let r = tokio::time::timeout(Duration::from_millis(50), &mut read).await;
        assert!(r.is_err(), "still reading");
        assert_eq!(got(rx.recv().await), b"one");
        // Paused while a read waits: that read is abandoned.
        gate.send_replace(true);
        let r = tokio::time::timeout(Duration::from_millis(50), &mut read).await;
        assert!(r.is_err());
        far.write_all(b"two").await.expect("write");
        let r = tokio::time::timeout(Duration::from_millis(100), &mut read).await;
        assert!(r.is_err());
        assert!(rx.try_recv().is_err(), "nothing read while paused");
        // Resumed: what waited in the stream arrives.
        gate.send_replace(false);
        let r = tokio::time::timeout(Duration::from_millis(50), &mut read).await;
        assert!(r.is_err());
        assert_eq!(got(rx.recv().await), b"two");
        // The peer closing ends the reader as before.
        drop(far);
        assert!(matches!(read.await, ReadEnd::Eof));
    }

    /// Without a gate (mesh links) the reader is never paused.
    #[tokio::test]
    async fn a_reader_without_a_gate_reads() {
        let (near, mut far) = tokio::io::duplex(64);
        let (st, _tx) = state(ConnStream::Pipe(Box::new(near)), b"");
        let (mut reader, _writer, _ctl, _guard) = split(st, 64);
        let (cmd, mut rx) = mpsc::channel(8);
        far.write_all(b"x").await.expect("write");
        drop(far);
        let wrap = |data| Command::Bytes {
            link: ircu3_node::io::LinkId(1),
            data,
        };
        assert!(matches!(reader.run(&cmd, wrap).await, ReadEnd::Eof));
        assert!(matches!(rx.recv().await, Some(Command::Bytes { .. })));
    }
}
