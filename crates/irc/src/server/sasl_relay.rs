//! SASL relayed to the P10 services (`[sasl] backend = "p10"`, [`crate::sasl_relay`]), on the client's server.
//!
//! - **Steps.** Every `AUTHENTICATE` of a relayed exchange ([`ConnEvent::SaslRelay`](crate::conn::ConnEvent)) goes to
//!   the gateway member hosting the P10 border (the applied network config's `p10.gateway`) as a
//!   [`RemoteRequest::SaslRelay`] query frame, under a key of this server's (one per exchange). The border sends it on
//!   to the services server (`server/border/sasl.rs`) and acknowledges with an [`IauthAck`]: `Unreachable`, a refused
//!   or unanswered query frame, or no gateway at all answers the client `904 :The login server is currently
//!   disconnected.  Please excuse the inconvenience.`, as ircu2 does without a SASL server.
//! - **Replies.** The services' `XR` text comes back as [`RemoteRequest::SaslRelayReply`] queries, taken **only from
//!   the configured gateway**: a challenge, a login (applied as the other backends' logins are: the account, and its
//!   id, in the registration event or as a `UserAccount`), or a refusal (`904` with the services' reason, counted
//!   for the address as a failed login). [`RemoteRequest::SaslRelayLost`] from the gateway: the link or the services
//!   server went (`904 …disconnected…`).
//! - **Ends.** An exchange this server ends (`*`, the timeout, registration, `CAP REQ :-sasl`, the client leaving) is
//!   told to the border with [`RemoteRequest::SaslRelayDone`], which forgets its cookie; the services are told
//!   nothing, as ircu2 tells them nothing.
//! - **Capability.** The `sasl` capability is offered, with the services' mechanisms (`sasl.mechanisms`), while the
//!   border last said a services server can be asked ([`RemoteRequest::SaslRelayInfo`], asked every
//!   [`STATUS_POLL_MS`] by the sweep); the exchange timeout is the network's `sasl.timeout`.
//! - **Handover.** The keys and the last status are part of the server's blob, the exchanges part of each
//!   connection's, the pending query frames part of the node's; the border keeps its cookies in its own blob.

use std::collections::BTreeMap;

use ircu3_node::io::{Input, RequestId};
use serde::{Deserialize, Serialize};

use super::{Client, ConnId, MS, Pending, Server};
use crate::config::ServerConfig;
use crate::conn::ConnState;
use crate::remote::{IauthAck, RemoteReply, RemoteRequest, SaslRelayStatus, SaslRelayStep};
use crate::sasl_relay::{RelayConfig, RelayStep, XrReply, parse_xr};

/// How often the client's server asks the border whether SASL can be relayed.
pub const STATUS_POLL_MS: u64 = 10_000;
/// A status question unanswered this long is asked again (its query frame was lost to a restart).
const STATUS_STALE_MS: u64 = 60_000;

/// This server's side of the relay.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RelayClient {
    /// The last exchange key allocated.
    next_key: u64,
    /// The relayed exchanges in progress: key to connection and attempt.
    exchanges: BTreeMap<u64, (ConnId, u64)>,
    /// What the border last said.
    status: SaslRelayStatus,
    /// When the border was last asked (monotonic ns), and whether that question is still out.
    asked_at: Option<u64>,
    asking: bool,
}

impl RelayClient {
    /// The relay as connections see it, with `cfg`'s backend the relay.
    pub(crate) fn ctx<'a>(&'a self, cfg: &ServerConfig) -> Option<RelayConfig<'a>> {
        cfg.sasl_p10.then(|| RelayConfig {
            available: self.status.available,
            mechanisms: &self.status.mechanisms,
            timeout_secs: self.status.timeout_secs,
        })
    }

    fn key_of(&self, conn: ConnId, attempt: u64) -> Option<u64> {
        self.exchanges
            .iter()
            .find(|(_, e)| **e == (conn, attempt))
            .map(|(k, _)| *k)
    }
}

impl Server {
    /// Step `step` of `conn`'s relayed exchange `attempt`: to the border, or `904 …disconnected…` at once without a
    /// gateway. An address backing off its logins is refused (`904`) at the start, without asking.
    pub(super) fn sasl_relay_step(&mut self, conn: ConnId, attempt: u64, step: RelayStep) {
        let Some(gateway) = self.node.p10_gateway() else {
            self.sasl_relay_status_reset();
            self.sasl_relay_conn_lost(conn, attempt);
            return;
        };
        let Some(c) = self.conns.get(&conn) else {
            return;
        };
        let (key, wire) = match step {
            RelayStep::Start { mechanism } => {
                if self.auth_backing_off(conn) {
                    self.sasl_relay_conn_reply(conn, attempt, XrReply::No(String::new()), false);
                    return;
                }
                let registered = c.conn.state == ConnState::Registered;
                let wire = SaslRelayStep::Start {
                    mechanism,
                    ip: c.conn.peer.ip.clone(),
                    cert_sha256: c.conn.peer.cert_sha256.clone(),
                    session: c.conn.session.filter(|_| registered),
                };
                self.sasl_relay.next_key += 1;
                let key = self.sasl_relay.next_key;
                self.sasl_relay.exchanges.insert(key, (conn, attempt));
                (key, wire)
            }
            RelayStep::Data(data) => {
                let Some(key) = self.sasl_relay.key_of(conn, attempt) else {
                    self.sasl_relay_conn_lost(conn, attempt);
                    return;
                };
                (key, SaslRelayStep::Data { data })
            }
        };
        let id = self.alloc_check_request();
        self.pending.insert(id, Pending::SaslRelayAck { key });
        let payload = RemoteRequest::SaslRelay { key, step: wire }.encode();
        self.node_input(Input::Query {
            id,
            to: gateway,
            payload,
        });
    }

    /// `conn` ended relayed exchange `attempt` itself: the border forgets its cookie.
    pub(super) fn sasl_relay_end(&mut self, conn: ConnId, attempt: u64) {
        if let Some(key) = self.sasl_relay.key_of(conn, attempt) {
            self.sasl_relay.exchanges.remove(&key);
            self.sasl_relay_done(key);
        }
    }

    /// Tell the border exchange `key` is over.
    fn sasl_relay_done(&mut self, key: u64) {
        let Some(gateway) = self.node.p10_gateway() else {
            return;
        };
        let id = self.alloc_check_request();
        self.pending.insert(id, Pending::CheckNote);
        let payload = RemoteRequest::SaslRelayDone { key }.encode();
        self.node_input(Input::Query {
            id,
            to: gateway,
            payload,
        });
    }

    /// `client` (`conn`) is gone: its exchange ends at the border too.
    pub(super) fn sasl_relay_left(&mut self, conn: ConnId, client: &Client) {
        let ended: Vec<u64> = self
            .sasl_relay
            .exchanges
            .iter()
            .filter(|(_, (c, _))| *c == conn)
            .map(|(k, _)| *k)
            .collect();
        let live = client.conn.sasl_relay_attempt();
        for key in ended {
            let attempt = self.sasl_relay.exchanges.remove(&key).map(|(_, a)| a);
            if attempt.is_some() && attempt == live {
                self.sasl_relay_done(key);
            }
        }
    }

    /// The border's acknowledgement of a step of exchange `key` (`None`: refused or unanswered): anything but `Sent`
    /// loses the exchange.
    pub(super) fn sasl_relay_ack(&mut self, key: u64, payload: Option<&[u8]>) {
        if payload.and_then(IauthAck::decode) == Some(IauthAck::Sent) {
            return;
        }
        self.sasl_relay_status_reset();
        if let Some((conn, attempt)) = self.sasl_relay.exchanges.remove(&key) {
            self.sasl_relay_conn_lost(conn, attempt);
        }
    }

    /// No services server for `conn`'s exchange `attempt`.
    fn sasl_relay_conn_lost(&mut self, conn: ConnId, attempt: u64) {
        let ctx = super::conn_ctx_of(
            &self.cfg,
            self.node.state(),
            &self.sasl_relay,
            self.conns.get(&conn),
        );
        let now = self.now.mono_ns;
        if let Some(c) = self.conns.get_mut(&conn) {
            let events = c.conn.on_relay_lost(attempt, now, &ctx);
            self.conn_events(conn, events);
        }
    }

    /// The services' `reply` to `conn`'s exchange `attempt`; with `count_addr` a refusal counts for the address.
    fn sasl_relay_conn_reply(
        &mut self,
        conn: ConnId,
        attempt: u64,
        reply: XrReply,
        count_addr: bool,
    ) {
        let ctx = super::conn_ctx_of(
            &self.cfg,
            self.node.state(),
            &self.sasl_relay,
            self.conns.get(&conn),
        );
        let (now_ns, now) = (self.now.mono_ns, self.auth_clock_ms());
        let refused = count_addr && matches!(reply, XrReply::No(_));
        let Some(c) = self.conns.get_mut(&conn) else {
            return;
        };
        let events = c.conn.on_relay_reply(attempt, reply, now_ns, &ctx);
        let ip = c.conn.peer.ip.clone();
        if refused {
            self.auth_failures.failed(&ip, now);
        }
        self.conn_events(conn, events);
    }

    /// A relay message of the mesh's query frames from `from` (`RemoteRequest::SaslRelay*`): answered here; `false`
    /// for any other request. The client's server takes replies only from the configured gateway; the border
    /// answers steps, ends and status questions.
    pub(super) fn on_sasl_relay_query(
        &mut self,
        from: ircu3_core::ids::OriginId,
        id: RequestId,
        request: &RemoteRequest,
    ) -> bool {
        let from_gateway = self.node.p10_gateway() == Some(from.server);
        let reply = match request {
            RemoteRequest::SaslRelay { key, step } => {
                self.sasl_border_step(from, *key, step).encode()
            }
            RemoteRequest::SaslRelayDone { key } => {
                self.sasl_border_done(from, *key);
                RemoteReply::default().encode()
            }
            RemoteRequest::SaslRelayInfo => self.sasl_border_status().encode(),
            RemoteRequest::SaslRelayReply { key, text } => {
                if from_gateway {
                    self.sasl_relay_reply(*key, text);
                }
                RemoteReply::default().encode()
            }
            RemoteRequest::SaslRelayLost { key } => {
                if from_gateway && let Some((conn, attempt)) = self.sasl_relay.exchanges.remove(key)
                {
                    self.sasl_relay_status_reset();
                    self.sasl_relay_conn_lost(conn, attempt);
                }
                RemoteReply::default().encode()
            }
            _ => return false,
        };
        self.node_input(Input::QueryReply {
            to: from,
            id,
            payload: reply,
        });
        true
    }

    /// The services' `text` for exchange `key`, relayed by the gateway. A final reply (`OK`, `NO`) ends the exchange
    /// here; so does anything that ended it at the connection.
    fn sasl_relay_reply(&mut self, key: u64, text: &str) {
        let Some(&(conn, attempt)) = self.sasl_relay.exchanges.get(&key) else {
            return;
        };
        let Some(reply) = parse_xr(text) else {
            return;
        };
        if !matches!(reply, XrReply::Challenge(_)) {
            self.sasl_relay.exchanges.remove(&key);
        }
        self.sasl_relay_conn_reply(conn, attempt, reply, true);
        let live = self
            .conns
            .get(&conn)
            .and_then(|c| c.conn.sasl_relay_attempt());
        if live != Some(attempt) {
            self.sasl_relay.exchanges.remove(&key);
        }
    }

    /// Every sweep, with the relay backend: ask the border every [`STATUS_POLL_MS`] whether a services server can be
    /// asked; without a gateway none can.
    pub(super) fn sasl_relay_poll(&mut self) {
        if !self.cfg.sasl_p10 {
            return;
        }
        let Some(gateway) = self.node.p10_gateway() else {
            self.sasl_relay_status_reset();
            return;
        };
        // The border itself takes no clients; it knows the answer anyway.
        if gateway == self.node.config().server_id {
            self.sasl_relay.status = self.sasl_border_status();
            return;
        }
        let now = self.now.mono_ns;
        let since = self
            .sasl_relay
            .asked_at
            .map(|at| now.saturating_sub(at) / MS);
        let due = match since {
            None => true,
            Some(ms) if self.sasl_relay.asking => ms >= STATUS_STALE_MS,
            Some(ms) => ms >= STATUS_POLL_MS,
        };
        if !due {
            return;
        }
        self.sasl_relay.asking = true;
        self.sasl_relay.asked_at = Some(now);
        let id = self.alloc_check_request();
        self.pending.insert(id, Pending::SaslRelayStatus);
        self.node_input(Input::Query {
            id,
            to: gateway,
            payload: RemoteRequest::SaslRelayInfo.encode(),
        });
    }

    /// The border's status (`None`: refused or unanswered, so unavailable).
    pub(super) fn sasl_relay_status_reply(&mut self, payload: Option<&[u8]>) {
        self.sasl_relay.asking = false;
        self.sasl_relay.status = payload
            .and_then(SaslRelayStatus::decode)
            .map(|mut s| {
                // Kept safe for `CAP LS` whatever the border sent.
                s.mechanisms = crate::sasl_relay::normalize_mechanisms(&s.mechanisms);
                s.timeout_secs = crate::sasl_relay::timeout_secs(Some(&s.timeout_secs.to_string()));
                s
            })
            .unwrap_or_default();
    }

    /// The border could not relay: unavailable until it says otherwise (asked again at the next poll).
    fn sasl_relay_status_reset(&mut self) {
        self.sasl_relay.status.available = false;
    }
}
