//! Simulated network: reliable FIFO links with 1-50 ms latency, link down/up, partitions, and per-direction
//! impairments (latency, jitter, loss, bandwidth, black holes: [`Impairment`]).
//!
//! A configured link joins two named nodes. While it is up it carries one connection (`Conn`)
//! with a fresh `LinkId` per side. Each direction is a reliable FIFO byte stream: a chunk sent at
//! `now` is delivered at `max(now + latency, last delivery on that direction)`, and equal delivery
//! times keep send order through the world queue's monotonic sequence number.

use std::collections::{BTreeMap, VecDeque};

use ircu3_node::io::LinkId;
use rand::RngExt;
use rand_chacha::ChaCha8Rng;

/// Lower bound of the per-chunk link latency.
pub const MIN_LATENCY_NS: u64 = 1_000_000;
/// Upper bound (inclusive) of the per-chunk link latency.
pub const MAX_LATENCY_NS: u64 = 50_000_000;
/// After a node closes a link, the sim re-dials it this much later (dialer backoff start).
pub const REDIAL_DELAY_NS: u64 = 200_000_000;

/// A configured link: its two node names in ascending order. Side 0 is `.0`, side 1 is `.1`.
pub type LinkKey = (String, String);

/// The canonical key of the link between `a` and `b`.
pub fn link_key(a: &str, b: &str) -> LinkKey {
    if a <= b {
        (a.to_string(), b.to_string())
    } else {
        (b.to_string(), a.to_string())
    }
}

/// Uniform link latency in `[MIN_LATENCY_NS, MAX_LATENCY_NS]`, drawn from the world RNG.
pub fn sample_latency_ns(rng: &mut ChaCha8Rng) -> u64 {
    rng.random_range(MIN_LATENCY_NS..=MAX_LATENCY_NS)
}

/// A lag schedule for [`Impairment::delay_ms`] at `t_ms`: up from 0 to `low_ms`, then a triangle wave between `low_ms`
/// and `high_ms`, moving by `step_ms` every `every_ms`. A lag that jumps stalls the direction for as long as the jump
/// (nothing sent after it overtakes what was sent before), so the steps are kept small.
pub fn ramped_triangle_ms(
    t_ms: u64,
    low_ms: u64,
    high_ms: u64,
    step_ms: u64,
    every_ms: u64,
) -> u64 {
    let k = t_ms / every_ms.max(1);
    let step_ms = step_ms.max(1);
    let ramp = low_ms.div_ceil(step_ms);
    if k < ramp {
        return (k + 1).saturating_mul(step_ms).min(low_ms);
    }
    let span = high_ms.saturating_sub(low_ms).div_ceil(step_ms).max(1);
    let phase = (k - ramp) % (2 * span);
    let up = if phase < span {
        phase
    } else {
        2 * span - phase
    };
    low_ms
        .saturating_add(up.saturating_mul(step_ms))
        .min(high_ms)
}

/// Most pieces `split_chunks` cuts one send into.
pub const MAX_CHUNKS: usize = 4;

/// Splits `data` into 1-`MAX_CHUNKS` non-empty pieces at seeded random boundaries (fewer when
/// `data` is shorter). Concatenating the pieces yields `data`.
pub fn split_chunks(rng: &mut ChaCha8Rng, data: Vec<u8>) -> Vec<Vec<u8>> {
    let pieces = rng.random_range(1..=MAX_CHUNKS).min(data.len().max(1));
    let mut cuts = std::collections::BTreeSet::new();
    while cuts.len() + 1 < pieces {
        cuts.insert(rng.random_range(1..data.len()));
    }
    let mut out = Vec::with_capacity(pieces);
    let mut start = 0;
    for cut in cuts.into_iter().chain([data.len()]) {
        out.push(data[start..cut].to_vec());
        start = cut;
    }
    out
}

/// Impairment of one direction of a link, as `tc qdisc … netem` on the sender's interface adds it
/// (`World::impair`). The default impairs nothing; an unimpaired direction draws no randomness, so a world that sets
/// none runs exactly as before.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Impairment {
    /// Extra one-way latency.
    pub delay_ms: u64,
    /// Extra latency drawn uniformly from `0..=jitter_ms` per send. The stream stays FIFO (TCP), so a long draw holds
    /// back everything sent after it: arrival gaps grow by up to the jitter.
    pub jitter_ms: u64,
    /// Percent (0-100) of sends lost on the wire. TCP retransmits a lost segment after the retransmission timeout
    /// (at least [`MIN_RTO_NS`] or one round trip, doubling per repeated loss up to [`MAX_RTO_NS`]), so loss shows as
    /// head-of-line delay, never as missing bytes.
    pub loss_pct: u8,
    /// Wire bandwidth in bytes per second; 0: unlimited. A limited direction also models the sender's write path
    /// (the host runtime's link queue and the kernel's send buffer, see [`Backlog`]).
    pub rate_bps: u64,
    /// Until this world time nothing sent gets through and no connection can be opened over the link (a black
    /// hole: no RST, no FIN). Bytes sent meanwhile arrive once it ends, as TCP retransmits them, unless the
    /// connection was closed first. `u64::MAX`: until `World::release_blackhole` (`World::blackhole`).
    pub blackhole_until_ns: u64,
}

impl Impairment {
    /// The one-way latency of one send under this impairment, given its unimpaired `latency_ns`: plus `delay_ms`, a
    /// jitter drawn from `rng`, and a retransmission timeout per lost transmission (the first at least twice the
    /// latency, doubling per repeated loss). Draws nothing for a direction without jitter or loss. Bandwidth and
    /// black holes are the sender's (`World`).
    pub fn latency_ns(&self, latency_ns: u64, rng: &mut ChaCha8Rng) -> u64 {
        let mut latency = latency_ns.saturating_add(self.delay_ms.saturating_mul(1_000_000));
        if self.jitter_ms > 0 {
            latency = latency
                .saturating_add(rng.random_range(0..=self.jitter_ms.saturating_mul(1_000_000)));
        }
        if self.loss_pct > 0 {
            let mut rto = latency.saturating_mul(2).max(MIN_RTO_NS);
            while rng.random_range(0..100u8) < self.loss_pct {
                latency = latency.saturating_add(rto);
                rto = rto.saturating_mul(2).min(MAX_RTO_NS);
            }
        }
        latency
    }
}

/// Smallest TCP retransmission timeout (Linux `TCP_RTO_MIN`).
pub const MIN_RTO_NS: u64 = 200_000_000;
/// Largest TCP retransmission timeout (Linux `TCP_RTO_MAX`).
pub const MAX_RTO_NS: u64 = 120_000_000_000;
/// The kernel's send buffer of a rate-limited direction: what a sender writes without waiting for the wire.
pub const SEND_BUFFER_BYTES: u64 = 128 * 1024;
/// The host runtime's `LinkLimits::write_timeout` at the default `ping_freq`: a write that cannot complete within it
/// kills the link.
pub const WRITE_TIMEOUT_NS: u64 = ircu3_node::config::DEFAULT_PING_FREQ_MS * 1_000_000;
/// The host runtime's `LinkLimits::max_queued_bytes` default: more bytes queued for a link kill it.
pub const MAX_QUEUED_BYTES: u64 = 64 << 20;

/// The sender's write path of one rate-limited direction, as the host runtime drives it: the actor queues each send
/// for the link task, which writes one chunk at a time into the kernel's send buffer ([`SEND_BUFFER_BYTES`]), which
/// drains at the wire rate. A chunk whose write cannot complete within [`WRITE_TIMEOUT_NS`] of its start, or a queue
/// over [`MAX_QUEUED_BYTES`], kills the link (`runtime/pump.rs`, `LinkLimits`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Backlog {
    /// When the wire has sent everything written so far.
    wire_free_ns: u64,
    /// When the last queued chunk is completely in the kernel's buffer.
    written_ns: u64,
    /// Queued chunks not yet completely in the kernel's buffer: (when they will be, length).
    queue: VecDeque<(u64, u64)>,
    queued_bytes: u64,
    /// The link was found over its limits.
    failed: bool,
}

/// What [`Backlog::push`] made of one send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Queued {
    /// When the last byte leaves the sender.
    pub sent_ns: u64,
    /// The link dies at this time (write stalled or queue overflow), if this send kills it.
    pub fails_at_ns: Option<u64>,
}

impl Backlog {
    /// Queues `len` bytes at `now_ns` over a wire of `rate_bps` (> 0).
    pub fn push(&mut self, now_ns: u64, len: u64, rate_bps: u64) -> Queued {
        while self.queue.front().is_some_and(|&(at, _)| at <= now_ns) {
            if let Some((_, n)) = self.queue.pop_front() {
                self.queued_bytes -= n;
            }
        }
        let ns = |bytes: u64| {
            u64::try_from(u128::from(bytes) * 1_000_000_000 / u128::from(rate_bps.max(1)))
                .unwrap_or(u64::MAX)
        };
        let sent = self.wire_free_ns.max(now_ns).saturating_add(ns(len));
        self.wire_free_ns = sent;
        // A chunk is completely in the kernel's buffer once the wire has drained all but a buffer's worth.
        let written = sent.saturating_sub(ns(SEND_BUFFER_BYTES)).max(now_ns);
        let start = self.written_ns.max(now_ns);
        self.written_ns = written;
        self.queue.push_back((written, len));
        self.queued_bytes += len;
        let fails_at_ns = if self.failed {
            None
        } else if self.queued_bytes > MAX_QUEUED_BYTES {
            Some(now_ns)
        } else if written.saturating_sub(start) > WRITE_TIMEOUT_NS {
            Some(start.saturating_add(WRITE_TIMEOUT_NS))
        } else {
            None
        };
        self.failed |= fails_at_ns.is_some();
        Queued {
            sent_ns: sent,
            fails_at_ns,
        }
    }

    /// Bytes queued at the sender and not yet in the kernel's buffer, as of the last push.
    pub fn queued_bytes(&self) -> u64 {
        self.queued_bytes
    }
}

/// One live connection over a configured link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conn {
    /// `ids[side]` is the `LinkId` the node on `side` uses for this connection.
    pub ids: [LinkId; 2],
    /// Latest scheduled delivery time towards each receiving side.
    last_delivery_ns: [u64; 2],
    /// The sender's write path towards each receiving side (used while that direction is rate-limited).
    pub backlog: [Backlog; 2],
}

impl Conn {
    fn new(ids: [LinkId; 2]) -> Conn {
        Conn {
            ids,
            last_delivery_ns: [0, 0],
            backlog: [Backlog::default(), Backlog::default()],
        }
    }

    /// The latest delivery time scheduled in either direction: past `now`, what was sent waits behind a
    /// retransmission back-off or a queue.
    pub fn last_delivery_ns(&self) -> u64 {
        self.last_delivery_ns[0].max(self.last_delivery_ns[1])
    }

    /// The bandwidth limit towards side `to` is lifted at `now_ns`: what its sender queued goes out at once (its
    /// deliveries are rescheduled by the caller), and the direction's write path starts afresh.
    pub fn rate_lifted(&mut self, to: usize, now_ns: u64) {
        self.backlog[to] = Backlog::default();
        self.last_delivery_ns[to] = self.last_delivery_ns[to].min(now_ns);
    }

    /// Delivery time of a chunk sent at `now_ns` towards side `to`, keeping per-direction FIFO.
    pub fn schedule(&mut self, to: usize, now_ns: u64, latency_ns: u64) -> u64 {
        let at = now_ns
            .saturating_add(latency_ns)
            .max(self.last_delivery_ns[to]);
        self.last_delivery_ns[to] = at;
        at
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SimLink {
    /// Administratively down (`World::link_down`).
    pub admin_down: bool,
    /// Blocked by the current partition.
    pub partitioned: bool,
    pub conn: Option<Conn>,
}

impl SimLink {
    pub fn blocked(&self) -> bool {
        self.admin_down || self.partitioned
    }
}

/// Every configured link and the `LinkId` allocator (a world counter starting at 1).
#[derive(Debug, Clone)]
pub struct Net {
    links: BTreeMap<LinkKey, SimLink>,
    /// Live connection endpoints: `LinkId` -> (link, side).
    endpoints: BTreeMap<LinkId, (LinkKey, usize)>,
    next_link_id: u64,
}

impl Net {
    pub fn new(keys: impl IntoIterator<Item = LinkKey>) -> Net {
        Net {
            links: keys.into_iter().map(|k| (k, SimLink::default())).collect(),
            endpoints: BTreeMap::new(),
            next_link_id: 1,
        }
    }

    /// Configured links in ascending key order.
    pub fn keys(&self) -> Vec<LinkKey> {
        self.links.keys().cloned().collect()
    }

    pub fn get(&self, key: &LinkKey) -> Option<&SimLink> {
        self.links.get(key)
    }

    pub fn get_mut(&mut self, key: &LinkKey) -> Option<&mut SimLink> {
        self.links.get_mut(key)
    }

    pub fn links_mut(&mut self) -> impl Iterator<Item = (&LinkKey, &mut SimLink)> {
        self.links.iter_mut()
    }

    /// Opens a connection on `key` with two fresh `LinkId`s (side 0 first). Panics if the link is
    /// not configured or already connected.
    pub fn connect(&mut self, key: &LinkKey) -> [LinkId; 2] {
        let ids = [LinkId(self.next_link_id), LinkId(self.next_link_id + 1)];
        self.next_link_id += 2;
        let link = self
            .links
            .get_mut(key)
            .unwrap_or_else(|| panic!("link {key:?} is not configured"));
        assert!(link.conn.is_none(), "link {key:?} is already connected");
        link.conn = Some(Conn::new(ids));
        for (side, id) in ids.into_iter().enumerate() {
            self.endpoints.insert(id, (key.clone(), side));
        }
        ids
    }

    /// Closes the connection on `key`, if any, and returns it.
    pub fn disconnect(&mut self, key: &LinkKey) -> Option<Conn> {
        let conn = self.links.get_mut(key)?.conn.take()?;
        for id in conn.ids {
            self.endpoints.remove(&id);
        }
        Some(conn)
    }

    /// The link and side that own `link`, while its connection is live.
    pub fn endpoint(&self, link: LinkId) -> Option<(LinkKey, usize)> {
        self.endpoints.get(&link).cloned()
    }

    /// The live connection on `key`.
    pub fn conn_mut(&mut self, key: &LinkKey) -> Option<&mut Conn> {
        self.links.get_mut(key)?.conn.as_mut()
    }
}

#[cfg(test)]
mod tests {
    use rand::SeedableRng;

    use super::*;

    fn key(a: &str, b: &str) -> LinkKey {
        link_key(a, b)
    }

    #[test]
    fn link_key_is_order_independent() {
        assert_eq!(link_key("b", "a"), ("a".to_string(), "b".to_string()));
        assert_eq!(link_key("a", "b"), link_key("b", "a"));
    }

    #[test]
    fn latency_is_within_bounds_and_seeded() {
        let mut r1 = ChaCha8Rng::seed_from_u64(7);
        let mut r2 = ChaCha8Rng::seed_from_u64(7);
        for _ in 0..10_000 {
            let l = sample_latency_ns(&mut r1);
            assert!((MIN_LATENCY_NS..=MAX_LATENCY_NS).contains(&l));
            assert_eq!(l, sample_latency_ns(&mut r2));
        }
    }

    #[test]
    fn split_chunks_reassembles_into_one_to_four_non_empty_pieces() {
        let mut rng = ChaCha8Rng::seed_from_u64(3);
        let data: Vec<u8> = (0..=255).collect();
        let mut counts = [0usize; 5];
        for _ in 0..1_000 {
            let chunks = split_chunks(&mut rng, data.clone());
            assert!((1..=MAX_CHUNKS).contains(&chunks.len()));
            assert!(chunks.iter().all(|c| !c.is_empty()));
            assert_eq!(chunks.concat(), data);
            counts[chunks.len()] += 1;
        }
        assert!(counts[1..].iter().all(|&c| c > 0), "{counts:?}");
        // Too short to split further: at most len pieces, and empty data stays one chunk.
        assert_eq!(split_chunks(&mut rng, vec![9]), vec![vec![9]]);
        assert_eq!(split_chunks(&mut rng, Vec::new()), vec![Vec::<u8>::new()]);
        for _ in 0..100 {
            assert!(split_chunks(&mut rng, vec![1, 2]).len() <= 2);
        }
    }

    #[test]
    fn impairment_adds_delay_jitter_and_retransmissions() {
        let mut rng = ChaCha8Rng::seed_from_u64(11);
        let lag = Impairment {
            delay_ms: 300,
            jitter_ms: 500,
            ..Impairment::default()
        };
        for _ in 0..1_000 {
            let ms = lag.latency_ns(0, &mut rng) / 1_000_000;
            assert!((300..=800).contains(&ms), "{ms}");
        }
        let lossy = Impairment {
            delay_ms: 400,
            loss_pct: 5,
            ..Impairment::default()
        };
        let samples: Vec<u64> = (0..10_000)
            .map(|_| lossy.latency_ns(0, &mut rng) / 1_000_000)
            .collect();
        // Each loss adds a timeout of 800 ms (twice the latency), then 1600 ms, ...
        assert!(samples.iter().all(|ms| *ms == 400 || *ms >= 1_200));
        let lost = samples.iter().filter(|ms| **ms > 400).count();
        assert!((300..700).contains(&lost), "{lost} of 10000 at 5% loss");
        // At least the smallest timeout on a fast path.
        let fast = Impairment {
            loss_pct: 50,
            ..Impairment::default()
        };
        assert!((0..100).all(|_| {
            let ns = fast.latency_ns(MIN_LATENCY_NS, &mut rng);
            ns == MIN_LATENCY_NS || ns >= MIN_LATENCY_NS + MIN_RTO_NS
        }));
        // An unimpaired direction draws nothing.
        let mut a = ChaCha8Rng::seed_from_u64(3);
        let b = a.clone();
        assert_eq!(Impairment::default().latency_ns(7, &mut a), 7);
        assert_eq!(a, b);
    }

    #[test]
    fn ramped_triangle_ramps_up_then_oscillates_in_steps() {
        let at = |t| ramped_triangle_ms(t, 1_000, 3_000, 250, 500);
        let first: Vec<u64> = (0..6).map(|k| at(k * 500)).collect();
        assert_eq!(first, [250, 500, 750, 1_000, 1_000, 1_250]);
        // The peak, then back down to the low point, every 16 steps.
        assert_eq!(at(12 * 500), 3_000);
        assert_eq!(at(20 * 500), 1_000);
        assert_eq!(at(28 * 500), 3_000);
        for k in 0..100 {
            let (a, b) = (at(k * 500), at((k + 1) * 500));
            assert!(a.abs_diff(b) <= 250 && (250..=3_000).contains(&b));
        }
    }

    #[test]
    fn schedule_keeps_fifo_per_direction() {
        let mut net = Net::new([key("a", "b")]);
        net.connect(&key("a", "b"));
        let conn = net.conn_mut(&key("a", "b")).expect("connected");
        let t1 = conn.schedule(1, 0, 40_000_000);
        let t2 = conn.schedule(1, 1_000_000, 2_000_000);
        assert_eq!(t1, 40_000_000);
        assert_eq!(
            t2, 40_000_000,
            "a later send never overtakes an earlier one"
        );
        // The other direction is independent.
        assert_eq!(conn.schedule(0, 1_000_000, 2_000_000), 3_000_000);
    }

    #[test]
    fn connect_allocates_fresh_ids_and_disconnect_clears_endpoints() {
        let mut net = Net::new([key("a", "b"), key("b", "c")]);
        let ab = net.connect(&key("a", "b"));
        let bc = net.connect(&key("b", "c"));
        assert_eq!(ab, [LinkId(1), LinkId(2)]);
        assert_eq!(bc, [LinkId(3), LinkId(4)]);
        assert_eq!(net.endpoint(LinkId(2)), Some((key("a", "b"), 1)));
        let conn = net.disconnect(&key("a", "b")).expect("was connected");
        assert_eq!(conn.ids, ab);
        assert_eq!(net.endpoint(LinkId(1)), None);
        assert_eq!(net.disconnect(&key("a", "b")), None);
        let again = net.connect(&key("a", "b"));
        assert_eq!(again, [LinkId(5), LinkId(6)], "ids are never reused");
    }
}
