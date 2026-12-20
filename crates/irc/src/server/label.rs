//! IRCv3 `labeled-response` and `batch` in the server, ported from ircu2's `feat/labeled-response` branch
//! (`label.c`, `m_ack.c`, `parse.c`'s dispatch wrapper), adapted to commands whose effect goes through the mesh log.
//!
//! - **Capture** (ircu2's `label_capture_start` / `label_capture_intercept`): a client line that carries a label
//!   ([`crate::conn::request_label`]: `batch` and `labeled-response` negotiated, a value of 1 to 64 bytes) opens a
//!   capture on its connection ([`ConnEvent::LabelStart`](crate::conn::ConnEvent)); while it is the active window,
//!   every line the server sends that connection is kept in the capture instead of going out. Captures are keyed on
//!   the requesting connection, never on the session or another connection: a Hydra standby mirroring the session,
//!   and every other recipient of the command's side effects, get their lines unlabeled (the branch's "key captures
//!   on the requester, not the S2S link"). A Hydra session's requester is its primary, the only connection whose
//!   commands run.
//! - **Mesh correlation.** A command's effect usually comes back through the view flush: the command injects an op,
//!   the node creates and applies the event, and the flush renders the diff. Every server request allocated while a
//!   capture is the active window belongs to it ([`Server::label_request`]); when the window closes
//!   ([`ConnEvent::LabelEnd`](crate::conn::ConnEvent)) the capture is finished at once if nothing is outstanding, else
//!   parked until: each of its requests was created (and a view flush ran after it: the flush's lines for the
//!   requester go into the capture) or refused (the `437` refusal goes into it), the `OPER` check it started was
//!   answered, and the `LIST` it started ended. In the usual case (the node applies its own event at once and the flush
//!   runs right after the command) all of this happens inside the window.
//! - **Finish** (ircu2's `label_capture_finish`): no line is a bare `:server ACK`; one line gets the `label` tag; more
//!   are wrapped in `BATCH +<ref> labeled-response` (the label on the opening line only) … `BATCH -<ref>`, every line
//!   inside tagged `batch=<ref>`. `@time` on `ACK`/`BATCH` with `server-time`.
//! - **LIST streaming** (ircu2's `label_capture_stream_active`): a labeled `LIST` that starts a paged listing commits
//!   to a batch at once: `BATCH +<ref> labeled-response` (with the label) and what was captured so far go out, every
//!   later line of the listing goes out as it is produced, tagged `batch=<ref>`, and the end of the listing sends
//!   `BATCH -<ref>`. Nothing is buffered, so a long listing is not held in memory nor cut by the capture limits.
//! - **Abort** (ircu2's `label_capture_abort`): a capture over [`LABEL_CAPTURE_MAX_COUNT`] lines or
//!   [`LABEL_CAPTURE_MAX_BYTES`] bytes, a parked one not finished within [`LABEL_MAX_WAIT_MS`], and one whose command is
//!   held for later (behind an `OPER` check, or buffered by a held Hydra primary: the replay is labeled instead)
//!   release what they captured unlabeled, as the spec allows for responses a server cannot label honestly.
//! - **Close.** A connection the server closes (`KILL`, flood) finishes its captures before the close; one the client
//!   closes itself (`QUIT`, which gets no `ERROR`: IRCu `exit_client`) or the transport lost drops them, so a labeled
//!   `QUIT` is not answered (as in ircu2's labeled-response, `label_capture_client_gone`).
//! - **Resume batch** (resume.md, spec `draft/resume-0.6`): a resume's replay, for a client that negotiated `batch`,
//!   is wrapped in `BATCH +<ref> draft/resume-0.6` … `BATCH -<ref>`: the registration burst and own `MODE` when the
//!   take applies, the view burst at the connection's next flush, which closes the batch.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use ircu3_node::io::RequestId;
use serde::{Deserialize, Serialize};

use super::{ConnId, MS, Server, ServerOutput};
use crate::caps::Cap;
use crate::conn::{ConnEvent, request_label};
use crate::line::IrcLine;
use crate::render::iso8601_ms;

/// A capture holding more lines than this is released unlabeled (ircu2's `LABEL_CAPTURE_MAX_COUNT`).
pub const LABEL_CAPTURE_MAX_COUNT: usize = 5000;
/// A capture holding more bytes than this is released unlabeled (ircu2's `LABEL_CAPTURE_MAX_BYTES`).
pub const LABEL_CAPTURE_MAX_BYTES: usize = 1_048_576;
/// A parked capture not finished after this long is released unlabeled (an op held by the node, a flush deferred).
pub const LABEL_MAX_WAIT_MS: u64 = 30_000;
/// The batch type of a labeled response.
pub const BATCH_LABELED_RESPONSE: &str = "labeled-response";
/// The batch type of a resume's replay.
pub const BATCH_RESUME: &str = "draft/resume-0.6";

/// One labeled command's capture.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Capture {
    /// The batch reference, unique per server.
    reference: String,
    label: String,
    /// The captured lines, formatted (CRLF included).
    #[serde(with = "super::handover::byte_lines")]
    lines: VecDeque<Vec<u8>>,
    bytes: usize,
    /// Server requests of the command not created or refused yet.
    requests: BTreeSet<RequestId>,
    /// A request was created and no view flush ran since.
    unflushed: bool,
    /// Waits for the `OPER` check the command started.
    oper: bool,
    /// Waits for the end of the `LIST` the command started.
    listing: bool,
    /// Streaming (a labeled `LIST`'s listing): the batch is open and lines go out as they come.
    #[serde(default)]
    streaming: bool,
    /// When the capture started (monotonic ns).
    since: u64,
}

impl Capture {
    fn waiting(&self) -> bool {
        !self.requests.is_empty() || self.unflushed || self.oper || self.listing
    }
}

/// The server's labeled-response and batch bookkeeping.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Labels {
    /// Outstanding captures per connection, oldest first.
    captures: BTreeMap<ConnId, Vec<Capture>>,
    /// The capture receiving what is sent to its connection now: (connection, reference).
    active: Option<(ConnId, String)>,
    next_ref: u64,
    /// Resume replays waiting for their view burst: the batch reference to close after the next flush.
    resume_batches: BTreeMap<ConnId, String>,
    /// While set, lines sent to the connection carry `batch=<ref>` (a resume replay in progress).
    batch_scope: Option<(ConnId, String)>,
}

impl Labels {
    fn alloc_ref(&mut self) -> String {
        self.next_ref += 1;
        format!("{:x}", self.next_ref)
    }

    fn capture_mut(&mut self, conn: ConnId, reference: &str) -> Option<&mut Capture> {
        self.captures
            .get_mut(&conn)?
            .iter_mut()
            .find(|c| c.reference == reference)
    }

    fn remove(&mut self, conn: ConnId, reference: &str) -> Option<Capture> {
        let list = self.captures.get_mut(&conn)?;
        let at = list.iter().position(|c| c.reference == reference)?;
        let capture = list.remove(at);
        if list.is_empty() {
            self.captures.remove(&conn);
        }
        Some(capture)
    }

    /// The capture a request belongs to.
    fn owner_of(&self, request: RequestId) -> Option<(ConnId, String)> {
        self.captures.iter().find_map(|(conn, list)| {
            list.iter()
                .find(|c| c.requests.contains(&request))
                .map(|c| (*conn, c.reference.clone()))
        })
    }

    fn is_active(&self, conn: ConnId, reference: &str) -> bool {
        self.active
            .as_ref()
            .is_some_and(|(c, r)| *c == conn && r == reference)
    }
}

impl Server {
    /// The events of one client line, with the labeled-response markers when the line carries a usable label: for
    /// lines run again later (a held Hydra primary's buffer).
    pub(super) fn command_events(&self, conn: ConnId, line: IrcLine) -> Vec<ConnEvent> {
        let label = self
            .conns
            .get(&conn)
            .and_then(|c| request_label(c.conn.caps(), &line));
        match label {
            Some(label) => vec![
                ConnEvent::LabelStart(label),
                ConnEvent::Command(line),
                ConnEvent::LabelEnd,
            ],
            None => vec![ConnEvent::Command(line)],
        }
    }

    /// Open a capture on `conn` for `label` and make it the active window.
    pub(super) fn label_start(&mut self, conn: ConnId, label: String) {
        if !self.conns.contains_key(&conn) {
            return;
        }
        // A window left open (it cannot be, but a stale one must not swallow this command's lines) is closed.
        self.label_end_active();
        let reference = self.labels.alloc_ref();
        let listing = self.conns.get(&conn).is_some_and(|c| c.listing.is_some());
        let oper = self
            .conns
            .get(&conn)
            .is_some_and(|c| c.oper_check.is_some());
        self.labels.captures.entry(conn).or_default().push(Capture {
            reference: reference.clone(),
            label,
            since: self.now.mono_ns,
            // Recorded as they were before the command; `label_end` compares.
            listing,
            oper,
            ..Capture::default()
        });
        self.labels.active = Some((conn, reference));
    }

    /// Close the active window of `conn`: finish its capture if nothing is outstanding, else park it.
    pub(super) fn label_end(&mut self, conn: ConnId) {
        let Some((active, reference)) = self.labels.active.clone() else {
            return;
        };
        if active != conn {
            return;
        }
        self.labels.active = None;
        let (listing_now, oper_now) = self.conns.get(&conn).map_or((false, false), |c| {
            (c.listing.is_some(), c.oper_check.is_some())
        });
        let Some(capture) = self.labels.capture_mut(conn, &reference) else {
            return;
        };
        // Started by this command: a LIST still running, an OPER check out (before it, neither was).
        let (listing_before, oper_before) = (capture.listing, capture.oper);
        capture.listing = listing_now && !listing_before;
        capture.oper = oper_now && !oper_before;
        if capture.listing {
            // This LIST superseded any earlier one: those captures end here.
            let others: Vec<String> = self
                .labels
                .captures
                .get(&conn)
                .into_iter()
                .flatten()
                .filter(|c| c.listing && c.reference != reference)
                .map(|c| c.reference.clone())
                .collect();
            for other in others {
                if let Some(c) = self.labels.capture_mut(conn, &other) {
                    c.listing = false;
                }
                self.label_settle(conn, &other);
            }
        }
        self.label_settle(conn, &reference);
    }

    fn label_end_active(&mut self) {
        if let Some((conn, _)) = self.labels.active.clone() {
            self.label_end(conn);
        }
    }

    /// Release the active capture of `conn` unlabeled: its command runs again later and is labeled then (a line held
    /// behind an `OPER` check, a held Hydra primary's buffered command).
    pub(super) fn label_abort_active(&mut self, conn: ConnId) {
        let Some((active, reference)) = self.labels.active.clone() else {
            return;
        };
        if active != conn {
            return;
        }
        self.labels.active = None;
        if let Some(capture) = self.labels.remove(conn, &reference) {
            self.release_unlabeled(conn, capture);
        }
    }

    /// A capture given up: what it holds goes out unlabeled; a streaming one, whose lines already went out in its
    /// batch, closes the batch (ircu2's `label_capture_abort`: "the honest close for a stream … is the same as a clean
    /// finish").
    fn release_unlabeled(&mut self, conn: ConnId, capture: Capture) {
        if capture.streaming {
            let close = self.batch_close(conn, &capture.reference);
            self.emit_raw(conn, close);
        } else {
            self.emit_raw(conn, capture.lines.into_iter().flatten().collect());
        }
    }

    /// `BATCH -<ref>` (with `@time` under `server-time`), formatted.
    fn batch_close(&self, conn: ConnId, reference: &str) -> Vec<u8> {
        let mut close = server_line(
            &self.cfg.server_name,
            "BATCH",
            vec![format!("-{reference}")],
        );
        if let Some(t) = self.client_time(conn) {
            close.tags.insert("time".to_string(), Some(t));
        }
        close.format().unwrap_or_default()
    }

    /// The labeled command of the active capture of `conn` starts a paged `LIST` (ircu2's
    /// `label_capture_stream_active`): open its batch now, send what it captured so far inside it, and let the rest of
    /// the listing go out as it is produced. Nothing happens without an active capture on `conn`.
    pub(crate) fn label_stream_active(&mut self, conn: ConnId) {
        let Some((active, reference)) = self.labels.active.clone() else {
            return;
        };
        if active != conn {
            return;
        }
        let time = self.client_time(conn);
        let server = self.cfg.server_name.clone();
        let Some(c) = self.labels.capture_mut(conn, &reference) else {
            return;
        };
        if c.streaming {
            return;
        }
        c.streaming = true;
        c.bytes = 0;
        let buffered: Vec<Vec<u8>> = c.lines.drain(..).collect();
        let mut open = server_line(
            &server,
            "BATCH",
            vec![format!("+{reference}"), BATCH_LABELED_RESPONSE.to_string()],
        );
        open.tags.insert("label".to_string(), Some(c.label.clone()));
        if let Some(t) = time {
            open.tags.insert("time".to_string(), Some(t));
        }
        let mut out = open.format().unwrap_or_default();
        for line in &buffered {
            out.extend(with_tag(line, "batch", &reference));
        }
        self.emit_raw(conn, out);
    }

    /// A server request allocated now belongs to the active capture.
    pub(super) fn label_request(&mut self, request: RequestId) {
        let Some((conn, reference)) = self.labels.active.clone() else {
            return;
        };
        if let Some(c) = self.labels.capture_mut(conn, &reference) {
            c.requests.insert(request);
        }
    }

    /// Run `f` (the handling of `request`'s creation or refusal) with the capture `request` belongs to as the active
    /// window, so what it sends the requester goes into the capture; then mark the request answered.
    pub(super) fn label_answer(
        &mut self,
        request: RequestId,
        created: bool,
        f: impl FnOnce(&mut Server),
    ) {
        let Some((conn, reference)) = self.labels.owner_of(request) else {
            f(self);
            return;
        };
        let previous = self.labels.active.replace((conn, reference.clone()));
        f(self);
        self.labels.active = previous;
        if let Some(c) = self.labels.capture_mut(conn, &reference) {
            c.requests.remove(&request);
            c.unflushed |= created;
        }
        if !self.labels.is_active(conn, &reference) {
            self.label_settle(conn, &reference);
        }
    }

    /// The parked capture of `conn` whose created requests wait for this flush: made the active window while the flush
    /// sends `conn` its lines. Returns the window to restore.
    pub(super) fn label_flush_open(&mut self, conn: ConnId) -> Option<Option<(ConnId, String)>> {
        let reference = self
            .labels
            .captures
            .get(&conn)?
            .iter()
            .find(|c| c.unflushed && c.requests.is_empty())?
            .reference
            .clone();
        if self.labels.is_active(conn, &reference) {
            return None;
        }
        Some(self.labels.active.replace((conn, reference)))
    }

    /// Close the active capture window for a while (nothing sent meanwhile is captured). Returns the window for
    /// [`Server::labels_restore`].
    pub(super) fn label_window_suspend(&mut self) -> Option<(ConnId, String)> {
        self.labels.active.take()
    }

    /// Put back the window [`Server::label_flush_open`] replaced.
    pub(super) fn labels_restore(&mut self, previous: Option<(ConnId, String)>) {
        self.labels.active = previous;
    }

    /// After a view flush: every capture's created requests were rendered; parked captures that waited only for this
    /// are finished.
    pub(super) fn label_flushed(&mut self) {
        let mut settle = Vec::new();
        for (conn, list) in &mut self.labels.captures {
            for c in list.iter_mut().filter(|c| c.unflushed) {
                c.unflushed = false;
                settle.push((*conn, c.reference.clone()));
            }
        }
        for (conn, reference) in settle {
            if !self.labels.is_active(conn, &reference) {
                self.label_settle(conn, &reference);
            }
        }
    }

    /// Run `f` (the answer to `conn`'s `OPER` check) inside the capture waiting for it, then finish that capture.
    pub(super) fn label_oper_answer(&mut self, conn: ConnId, f: impl FnOnce(&mut Server)) {
        let reference = self
            .labels
            .captures
            .get(&conn)
            .and_then(|list| list.iter().find(|c| c.oper))
            .map(|c| c.reference.clone());
        let Some(reference) = reference else {
            f(self);
            return;
        };
        let previous = self.labels.active.replace((conn, reference.clone()));
        f(self);
        self.labels.active = previous;
        if let Some(c) = self.labels.capture_mut(conn, &reference) {
            c.oper = false;
        }
        self.label_settle(conn, &reference);
    }

    /// Before a `LIST` continuation of `conn`: the capture of the labeled `LIST` becomes the active window. Returns
    /// whether one did ([`Server::label_listing_done`] must follow).
    pub(crate) fn label_listing_open(&mut self, conn: ConnId) -> bool {
        let reference = self
            .labels
            .captures
            .get(&conn)
            .and_then(|list| list.iter().find(|c| c.listing))
            .map(|c| c.reference.clone());
        let Some(reference) = reference else {
            return false;
        };
        self.labels.active = Some((conn, reference));
        true
    }

    /// After a `LIST` continuation opened with [`Server::label_listing_open`]: close the window, and finish the capture
    /// once the listing ended.
    pub(crate) fn label_listing_done(&mut self, conn: ConnId) {
        let Some((active, reference)) = self.labels.active.take() else {
            return;
        };
        if active != conn {
            return;
        }
        let ended = self.conns.get(&conn).is_none_or(|c| c.listing.is_none());
        if ended && let Some(c) = self.labels.capture_mut(conn, &reference) {
            c.listing = false;
        }
        self.label_settle(conn, &reference);
    }

    /// Finish `reference` of `conn` if it waits for nothing more.
    fn label_settle(&mut self, conn: ConnId, reference: &str) {
        if self
            .labels
            .capture_mut(conn, reference)
            .is_some_and(|c| !c.waiting())
        {
            self.label_finish(conn, reference);
        }
    }

    /// The sweep: parked captures waiting longer than [`LABEL_MAX_WAIT_MS`] are released unlabeled.
    pub(super) fn label_sweep(&mut self) {
        let limit = LABEL_MAX_WAIT_MS.saturating_mul(MS);
        let now = self.now.mono_ns;
        let stale: Vec<(ConnId, String)> = self
            .labels
            .captures
            .iter()
            .flat_map(|(conn, list)| {
                list.iter()
                    .filter(|c| now.saturating_sub(c.since) >= limit)
                    .map(|c| (*conn, c.reference.clone()))
            })
            .filter(|(conn, r)| !self.labels.is_active(*conn, r))
            .collect();
        for (conn, reference) in stale {
            if let Some(capture) = self.labels.remove(conn, &reference) {
                self.release_unlabeled(conn, capture);
            }
        }
    }

    /// `conn` goes: with `close` (the server closes it, it can still be written to) its captures are finished; else
    /// (the client quit or the transport lost it) they are dropped. Its resume batch is forgotten.
    pub(super) fn label_conn_gone(&mut self, conn: ConnId, close: bool) {
        if self.labels.active.as_ref().is_some_and(|(c, _)| *c == conn) {
            self.labels.active = None;
        }
        self.labels.resume_batches.remove(&conn);
        if self
            .labels
            .batch_scope
            .as_ref()
            .is_some_and(|(c, _)| *c == conn)
        {
            self.labels.batch_scope = None;
        }
        let references: Vec<String> = self
            .labels
            .captures
            .get(&conn)
            .into_iter()
            .flatten()
            .map(|c| c.reference.clone())
            .collect();
        for reference in references {
            if close {
                self.label_finish(conn, &reference);
            } else {
                self.labels.remove(conn, &reference);
            }
        }
    }

    /// Take `lines` for `conn` into the active capture if it is `conn`'s. A capture that would grow past its limits is
    /// released unlabeled first, and these and later lines go out normally. Returns whether the lines were taken.
    pub(super) fn label_capture(&mut self, conn: ConnId, lines: &[Vec<u8>]) -> bool {
        let Some((active, reference)) = self.labels.active.clone() else {
            return false;
        };
        if active != conn {
            return false;
        }
        let Some(c) = self.labels.capture_mut(conn, &reference) else {
            self.labels.active = None;
            return false;
        };
        if c.streaming {
            let out: Vec<u8> = lines
                .iter()
                .flat_map(|l| with_tag(l, "batch", &reference))
                .collect();
            self.emit_raw(conn, out);
            return true;
        }
        let bytes: usize = lines.iter().map(Vec::len).sum();
        if c.lines.len() + lines.len() > LABEL_CAPTURE_MAX_COUNT
            || c.bytes + bytes > LABEL_CAPTURE_MAX_BYTES
        {
            self.labels.active = None;
            if let Some(capture) = self.labels.remove(conn, &reference) {
                self.release_unlabeled(conn, capture);
            }
            return false;
        }
        c.bytes += bytes;
        c.lines.extend(lines.iter().cloned());
        true
    }

    /// The batch reference lines to `conn` are tagged with now (a resume replay), if any.
    pub(super) fn label_batch_scope(&self, conn: ConnId) -> Option<&str> {
        self.labels
            .batch_scope
            .as_ref()
            .filter(|(c, _)| *c == conn)
            .map(|(_, r)| r.as_str())
    }

    /// Release `reference` of `conn` as its labeled response (see the module docs).
    fn label_finish(&mut self, conn: ConnId, reference: &str) {
        if self.labels.is_active(conn, reference) {
            self.labels.active = None;
        }
        let Some(capture) = self.labels.remove(conn, reference) else {
            return;
        };
        if capture.streaming {
            let close = self.batch_close(conn, reference);
            self.emit_raw(conn, close);
            return;
        }
        let time = self.client_time(conn);
        let server = self.cfg.server_name.clone();
        let tag = |line: &mut IrcLine, key: &str, value: &str| {
            line.tags.insert(key.to_string(), Some(value.to_string()));
        };
        let mut out: Vec<u8> = Vec::new();
        let push = |out: &mut Vec<u8>, line: &IrcLine| {
            if let Ok(bytes) = line.format() {
                out.extend_from_slice(&bytes);
            }
        };
        let lines: Vec<&Vec<u8>> = capture.lines.iter().collect();
        match lines.as_slice() {
            [] => {
                let mut ack = server_line(&server, "ACK", vec![]);
                tag(&mut ack, "label", &capture.label);
                if let Some(t) = &time {
                    tag(&mut ack, "time", t);
                }
                push(&mut out, &ack);
            }
            [one] => out.extend(with_tag(one, "label", &capture.label)),
            many => {
                let mut open = server_line(
                    &server,
                    "BATCH",
                    vec![
                        format!("+{}", capture.reference),
                        BATCH_LABELED_RESPONSE.to_string(),
                    ],
                );
                tag(&mut open, "label", &capture.label);
                if let Some(t) = &time {
                    tag(&mut open, "time", t);
                }
                push(&mut out, &open);
                for line in many {
                    out.extend(with_tag(line, "batch", &capture.reference));
                }
                let mut close =
                    server_line(&server, "BATCH", vec![format!("-{}", capture.reference)]);
                if let Some(t) = &time {
                    tag(&mut close, "time", t);
                }
                push(&mut out, &close);
            }
        }
        self.emit_raw(conn, out);
    }

    /// `@time` for a server-generated line to `conn`, with `server-time`.
    fn client_time(&self, conn: ConnId) -> Option<String> {
        self.conns
            .get(&conn)
            .filter(|c| c.conn.caps().has(Cap::ServerTime))
            .map(|_| iso8601_ms(self.now.wall_ms))
    }

    /// Bytes straight to the connection, past any capture.
    fn emit_raw(&mut self, conn: ConnId, data: Vec<u8>) {
        if data.is_empty() {
            return;
        }
        self.out.push(ServerOutput::ClientSend {
            conn,
            data,
            burst: false,
        });
    }

    // ---- the resume batch ----

    /// A resume's replay starts for `conn`: with `batch`, open its batch (a labeled command's capture on `conn` is
    /// released unlabeled first: the replay is its own batch). Lines sent to `conn` until
    /// [`Server::resume_batch_pause`] carry the batch tag.
    pub(super) fn resume_batch_open(&mut self, conn: ConnId) {
        let batch = self
            .conns
            .get(&conn)
            .is_some_and(|c| c.conn.caps().has(Cap::Batch));
        if !batch {
            return;
        }
        self.label_abort_active(conn);
        let reference = self.labels.alloc_ref();
        let mut open = server_line(
            &self.cfg.server_name,
            "BATCH",
            vec![format!("+{reference}"), BATCH_RESUME.to_string()],
        );
        if let Some(t) = self.client_time(conn) {
            open.tags.insert("time".to_string(), Some(t));
        }
        if let Ok(bytes) = open.format() {
            self.emit_raw(conn, bytes);
        }
        self.labels.batch_scope = Some((conn, reference.clone()));
        self.labels.resume_batches.insert(conn, reference);
    }

    /// The take's part of the replay is sent: lines stop carrying the batch tag until the view burst.
    pub(super) fn resume_batch_pause(&mut self, conn: ConnId) {
        if self
            .labels
            .batch_scope
            .as_ref()
            .is_some_and(|(c, _)| *c == conn)
        {
            self.labels.batch_scope = None;
        }
    }

    /// The view flush is about to send `conn` its lines: a resume batch waiting for them tags them.
    pub(super) fn resume_batch_flush_open(&mut self, conn: ConnId) -> bool {
        let Some(reference) = self.labels.resume_batches.get(&conn).cloned() else {
            return false;
        };
        self.labels.batch_scope = Some((conn, reference));
        true
    }

    /// The view burst of `conn` went out: close its resume batch.
    pub(super) fn resume_batch_close(&mut self, conn: ConnId) {
        self.resume_batch_pause(conn);
        let Some(reference) = self.labels.resume_batches.remove(&conn) else {
            return;
        };
        let mut close = server_line(
            &self.cfg.server_name,
            "BATCH",
            vec![format!("-{reference}")],
        );
        if let Some(t) = self.client_time(conn) {
            close.tags.insert("time".to_string(), Some(t));
        }
        if let Ok(bytes) = close.format() {
            self.emit_raw(conn, bytes);
        }
    }

    /// `conn`'s resume batch is still open (its view burst has not gone out).
    pub(super) fn resume_batch_open_for(&self, conn: ConnId) -> bool {
        self.labels.resume_batches.contains_key(&conn)
    }

    /// Connections whose resume batch waits for the view burst.
    pub(super) fn resume_batch_conns(&self) -> Vec<ConnId> {
        self.labels.resume_batches.keys().copied().collect()
    }
}

/// A formatted line with the tag `key=value` added first, the line otherwise as it was formatted (its trailing
/// syntax included).
fn with_tag(raw: &[u8], key: &str, value: &str) -> Vec<u8> {
    let mut tag = format!("{key}=");
    for c in value.chars() {
        match c {
            ';' => tag.push_str("\\:"),
            ' ' => tag.push_str("\\s"),
            '\\' => tag.push_str("\\\\"),
            '\r' => tag.push_str("\\r"),
            '\n' => tag.push_str("\\n"),
            '\0' => {}
            c => tag.push(c),
        }
    }
    let mut out = Vec::with_capacity(raw.len() + tag.len() + 2);
    match raw.strip_prefix(b"@") {
        Some(rest) => {
            out.push(b'@');
            out.extend_from_slice(tag.as_bytes());
            out.push(b';');
            out.extend_from_slice(rest);
        }
        None => {
            out.push(b'@');
            out.extend_from_slice(tag.as_bytes());
            out.push(b' ');
            out.extend_from_slice(raw);
        }
    }
    out
}

/// `:server <command> <params>`.
fn server_line(server: &str, command: &str, params: Vec<String>) -> IrcLine {
    IrcLine {
        prefix: Some(server.to_string()),
        command: command.to_string(),
        params,
        ..IrcLine::default()
    }
}

#[cfg(test)]
mod tests;
