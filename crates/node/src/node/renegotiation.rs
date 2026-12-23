//! In-band renegotiation of a link's mesh protocol version (frame kind 13, [`ProtocolFrame`]).
//!
//! A link speaks the version negotiated from the two preambles until both ends agree on a higher one. That becomes
//! possible when an end is hot upgraded: the handover carries each link over with its version, and the successor
//! build may speak a newer one. The link then moves up without being dropped:
//!
//! - **Offer.** On every tick, an end whose range changed since the peer heard it (in its preamble or an earlier
//!   offer) starts a round: while the link runs below this end's highest version, it sends
//!   [`ProtocolFrame::Offer`] with its range, and again after 1, 2, 4 and 8 s while the peer has not answered, at
//!   most [`MAX_OFFERS`] times. A link delivers in order and every build answers, so the retries are a safeguard
//!   bounded in time and bytes, not part of the exchange. A round ends when the peer answers in any way.
//! - **Accept.** A peer that speaks a common version above the link's answers [`ProtocolFrame::Accept`] with the
//!   highest one, `min(max_a, max_b)` as the preamble negotiation picks it, encoded at the link's version. Every frame
//!   it sends after the accept is encoded at the new version; its decoder takes frames of the old version until the
//!   first one of the new version arrives ([`FrameDecoder::expect_switch`](crate::frame::FrameDecoder::expect_switch)).
//!   A peer that cannot go higher answers with an offer of its own range when the offer names a version above its
//!   highest (the offering end then knows not to offer again), and otherwise ignores it.
//! - **Switch.** The offering end reads the accept at the old version and moves its decoder and encoder to the new
//!   one at once: the peer sends nothing at the old version after its accept, and the peer's decoder already takes
//!   the new one. Each frame names its version, so no frame is read in the wrong layout and none is lost.
//! - **Crossing offers.** When both ends offer at once, each accepts the other's offer with the same version (both
//!   compute it from the same two ranges) and reads the other's accept as the end of its switch.
//! - **Never down.** An offer that would not raise the link is not accepted, and an accept below the version this end
//!   encodes at, or of a version it does not speak, closes the link; the next link negotiates from the preambles.
//!
//! A link that drops mid-switch is simply gone; the next one negotiates the highest common version from the
//! preambles. A handover mid-switch carries the decoder's pending switch and the round's state with the link, so the
//! successor completes the switch, or, if it speaks other versions, starts a round of its own (or closes the link at
//! the first frame it cannot read).
//!
//! **Resend.** A protocol whose frames carry more than the one before must also resend, once a link moved to it, what
//! the link carried only in the older layout: `LinkKnown` records what a link carried, not in which layout. Protocol
//! 2's topologies carry the server's version, which protocol 1's leave out, so both ends of a link that moves up
//! forget which topologies it carried ([`LinkKnown::forget_topologies`](crate::mesh::LinkKnown::forget_topologies)):
//! the next digests carry each again, the own one with the next tick and every other origin's with its next beacon.
//! Protocol 3 adds the message stream positions (frame kind 14), sent when the peer's Hello of a link negotiated at
//! 3 arrives: an
//! end whose link moves up to 3 sends its own right after its switch (the accepting end after its accept, the
//! offering end after it read the accept), so the link has them as one negotiated at 3 does.

use serde::{Deserialize, Serialize};

use super::Node;
use crate::frame::{Frame, ProtocolFrame, ProtocolRange};
use crate::io::LinkId;

/// Most offers of one round on a link.
pub(super) const MAX_OFFERS: u32 = 5;
/// The wait after a round's first offer before the next one; it doubles with each further offer.
pub(super) const OFFER_RETRY_MS: u64 = 1_000;

/// A link's renegotiation state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Renegotiation {
    /// This node's protocol range as last told to the peer (its preamble, or the offers of the current round); `None`
    /// for a link handed over by a build that did not record it.
    told: Option<ProtocolRange>,
    /// The current round's offers have had no answer yet.
    unanswered: bool,
    /// Offers sent in the current round.
    offers: u32,
    /// Monotonic time from which the round's next offer may go out.
    next_offer_ns: u64,
}

impl Renegotiation {
    /// The link's preamble told the peer `range`.
    pub(super) fn told_in_preamble(range: ProtocolRange) -> Renegotiation {
        Renegotiation {
            told: Some(range),
            ..Renegotiation::default()
        }
    }
}

impl Node {
    /// Tick: offers this build's range on every established link where a round is due (module docs).
    pub(super) fn offer_higher_protocols(&mut self) {
        let ours = self.protocols;
        let now = self.now.mono_ns;
        let mut due = Vec::new();
        for (&link, l) in &mut self.links {
            if l.hello.is_none() {
                continue;
            }
            let Some(current) = l.send_version() else {
                continue;
            };
            let r = &mut l.renegotiation;
            if r.told != Some(ours) {
                // This build's range changed since the peer heard it: the node was hot upgraded.
                *r = Renegotiation {
                    told: Some(ours),
                    unanswered: true,
                    offers: 0,
                    next_offer_ns: now,
                };
            }
            if r.unanswered && current < ours.max && r.offers < MAX_OFFERS && now >= r.next_offer_ns
            {
                let wait_ms = OFFER_RETRY_MS.saturating_mul(1 << r.offers.min(16));
                r.offers += 1;
                r.next_offer_ns = now.saturating_add(wait_ms.saturating_mul(1_000_000));
                due.push(link);
            }
        }
        for link in due {
            self.send(link, &Frame::Protocol(ProtocolFrame::Offer(ours)));
        }
    }

    /// A renegotiation frame from the peer of `link` (module docs).
    pub(super) fn on_protocol_frame(&mut self, link: LinkId, frame: ProtocolFrame) {
        let ours = self.protocols;
        let Some(l) = self.links.get_mut(&link) else {
            return;
        };
        let Some(current) = l.send_version() else {
            return;
        };
        l.renegotiation.unanswered = false;
        match frame {
            ProtocolFrame::Offer(theirs) => match ours.negotiate(theirs) {
                Ok(version) if version > current => {
                    // The accept goes out at the link's version; everything after it at the new one.
                    self.send(link, &Frame::Protocol(ProtocolFrame::Accept(version)));
                    if let Some(l) = self.links.get_mut(&link) {
                        l.decoder.expect_switch(version);
                        l.known.forget_topologies();
                    }
                    self.counters.protocol_switches += 1;
                    if version.carries_msg_positions() {
                        self.send_msg_positions(link);
                    }
                }
                _ if theirs.max > ours.max => {
                    self.send(link, &Frame::Protocol(ProtocolFrame::Offer(ours)));
                }
                _ => {}
            },
            ProtocolFrame::Accept(version) if version == current => {
                // Crossing offers: this end accepted the same version, and the peer's frames come at it from now on.
                l.decoder.set_version(version);
            }
            ProtocolFrame::Accept(version)
                if version > current && ours.contains(version) && version.is_spoken() =>
            {
                l.decoder.set_version(version);
                l.known.forget_topologies();
                self.counters.protocol_switches += 1;
                if version.carries_msg_positions() {
                    self.send_msg_positions(link);
                }
            }
            ProtocolFrame::Accept(version) => {
                self.close(
                    link,
                    format!(
                        "protocol {version} accepted, but the link speaks {current} and this server {ours}"
                    ),
                );
            }
        }
    }
}
