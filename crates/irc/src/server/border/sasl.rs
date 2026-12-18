//! The border's side of the opt-in SASL relay (`[sasl] backend = "p10"` on the client's server,
//! `server/sasl_relay.rs`), speaking the ircu2 IRCv3 fork's protocol (`ircd/m_sasl.c`, `ircd/sasl.c`) to the P10
//! services.
//!
//! - **Services server.** The P10 network config (`CF`, kept in the link's mirror) names it: `sasl.server` is a
//!   server mask (ircu2 `match`), and both it and `sasl.mechanisms` must be set. The first matching server (lowest
//!   numeric) with no server bursting on the path to it is used, as ircu2's `sasl_find_server`; with none, every step
//!   is answered `Unreachable` and the client gets `904 :The login server is currently disconnected…`.
//! - **Steps.** The first step of an exchange gets a cookie (the relay's token counter, shared with the `iauth:`
//!   checks) and goes out as `<us> XQ <server> sasl:<cookie> :SASL <ip> <fingerprint|_> <mechanism>`, or as
//!   `SASL <numnick> <mechanism>` for a registered user the services know (ircu2 `m_sasl.c` 199-209); later ones as
//!   `SASL <data>`. Every word is checked again here (one printable word, at most 400 bytes; an address, a hex
//!   fingerprint), whatever the asking server sent.
//! - **Replies.** `XR <us> sasl:<cookie> :<reply>` is taken only from the server that was asked, while it still
//!   matches `sasl.server`, and goes to the asking member as a [`RemoteRequest::SaslRelayReply`] query. `OK` and `NO`
//!   end the cookie. An `OK` without an account for a registered user (GNUWorld sets it with `AC` first) is completed
//!   with the account the services gave that user, so the client's server need not wait for the `AC` to reach it.
//! - **Losses.** A cookie whose services server or link went is dropped at the next sweep, and its asker told
//!   ([`RemoteRequest::SaslRelayLost`]); one left by its asker ([`RemoteRequest::SaslRelayDone`]) is forgotten; one
//!   idle past the exchange timeout plus a margin is forgotten.
//! - **Handover.** The cookies are tokens of the `XQ` relay, which is part of the server's blob.

use ircu3_core::ids::OriginId;
use ircu3_core::p10::ServerNumeric as CoreNumeric;
use ircu3_node::io::Input;
use ircu3_p10::base64::ServerNumeric;
use ircu3_p10::mirror::Mirror;

use super::xquery::{XqAsker, XqKind, XqToken, xq_line};
use super::{MS, Phase, Server};
use crate::remote::{IauthAck, RemoteRequest, SaslRelayStatus, SaslRelayStep};
use crate::sasl_relay::{self, XrReply};

/// Routing prefix of the relayed SASL exchanges (ircu2's `sasl:`).
pub const ROUTING_PREFIX: &str = "sasl:";
/// A cookie is forgotten this long after the exchange timeout, unless its asker ended it first.
const COOKIE_MARGIN_MS: u64 = 30_000;
/// Longest `sasl.server` mask used (ircu2 treats a longer one as unset).
const MAX_MASK_LEN: usize = 510;

/// A non-empty network config value of `m`.
fn netconf<'a>(m: &'a Mirror, key: &str) -> Option<&'a str> {
    m.config
        .get(key)
        .map(|(_, v)| v.as_str())
        .filter(|v| !v.is_empty())
}

/// `n` or a server on its path to us is still bursting (ircu2 `sasl_path_bursting`).
fn path_bursting(m: &Mirror, mut n: ServerNumeric) -> bool {
    for _ in 0..=m.servers.len() {
        let Some(s) = m.servers.get(&n) else {
            return false;
        };
        if s.bursting {
            return true;
        }
        match s.uplink {
            Some(up) if up != m.our => n = up,
            _ => return false,
        }
    }
    true
}

/// The services server `sasl.server` names in `m`, if one is usable (ircu2 `sasl_find_server`).
fn services_server(m: &Mirror) -> Option<ServerNumeric> {
    let mask = netconf(m, "sasl.server").filter(|v| v.len() <= MAX_MASK_LEN)?;
    netconf(m, "sasl.mechanisms")
        .map(sasl_relay::normalize_mechanisms)
        .filter(|v| !v.is_empty())?;
    m.servers
        .iter()
        .filter(|(_, s)| ircu3_core::rules::mask_matches_casefold(mask, &s.name))
        .map(|(n, _)| *n)
        .find(|n| !path_bursting(m, *n))
}

/// An address as ircu2's `ircd_ntoa` writes it, if `ip` is one.
fn ip_text(ip: &str) -> Option<String> {
    let ip: std::net::IpAddr = ip.parse().ok()?;
    Some(match ip {
        std::net::IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map_or_else(|| v6.to_string(), |v4| v4.to_string()),
        v4 => v4.to_string(),
    })
}

impl Server {
    /// The registered link's mirror, if this server is the border with one.
    fn sasl_mirror(&self) -> Option<&Mirror> {
        if !self.node.is_p10_gateway() {
            return None;
        }
        self.border
            .links
            .values()
            .find(|l| l.proto.phase == Phase::Registered)
            .map(|l| &l.proto.mirror)
    }

    /// Whether SASL can be relayed now, the mechanisms and the timeout ([`RemoteRequest::SaslRelayInfo`]).
    pub(in crate::server) fn sasl_border_status(&self) -> SaslRelayStatus {
        let Some(m) = self.sasl_mirror() else {
            return SaslRelayStatus::default();
        };
        SaslRelayStatus {
            available: services_server(m).is_some(),
            mechanisms: netconf(m, "sasl.mechanisms")
                .map(sasl_relay::normalize_mechanisms)
                .unwrap_or_default(),
            timeout_secs: sasl_relay::timeout_secs(netconf(m, "sasl.timeout")),
        }
    }

    /// Step `step` of `from`'s exchange `key`: `Sent` when the `XQ` went out.
    pub(in crate::server) fn sasl_border_step(
        &mut self,
        from: OriginId,
        key: u64,
        step: &SaslRelayStep,
    ) -> IauthAck {
        if self.sasl_border_send(from, key, step) {
            IauthAck::Sent
        } else {
            IauthAck::Unreachable
        }
    }

    fn sasl_border_send(&mut self, from: OriginId, key: u64, step: &SaslRelayStep) -> bool {
        let asker = XqAsker::Remote(from);
        let Some(m) = self.sasl_mirror() else {
            return false;
        };
        let Some(target) = services_server(m) else {
            return false;
        };
        let timeout_secs = sasl_relay::timeout_secs(netconf(m, "sasl.timeout"));
        let Some((link, ours)) = self.xq_link() else {
            return false;
        };
        let existing = self
            .xq
            .tokens
            .iter()
            .find(|(_, t)| t.kind == XqKind::Sasl && t.asker == asker && t.key == key)
            .map(|(token, t)| (*token, t.server));
        let (token, query, session) = match step {
            SaslRelayStep::Start {
                mechanism,
                ip,
                cert_sha256,
                session,
            } => {
                if existing.is_some() || !sasl_relay::is_token(mechanism) {
                    return false;
                }
                if self.xq.tokens.len() >= super::xquery::MAX_TOKENS {
                    return false;
                }
                // A registered user the services know by numnick; anyone else by address and fingerprint.
                let numnick = session.and_then(|s| {
                    let l = self.border.links.get(&link)?;
                    let n = l.proto.numnicks.get(s)?;
                    l.proto.mirror.users.contains_key(&n).then_some(n)
                });
                let query = match numnick {
                    Some(n) => format!("SASL {n} {mechanism}"),
                    None => {
                        let Some(ip) = ip_text(ip) else {
                            return false;
                        };
                        let fp = cert_sha256
                            .as_deref()
                            .filter(|f| {
                                !f.is_empty()
                                    && f.len() <= 128
                                    && f.bytes().all(|b| b.is_ascii_hexdigit())
                            })
                            .unwrap_or("_");
                        format!("SASL {ip} {fp} {mechanism}")
                    }
                };
                self.xq.next_token += 1;
                (self.xq.next_token, query, numnick.and(*session))
            }
            SaslRelayStep::Data { data } => {
                let Some((token, server)) = existing else {
                    return false;
                };
                // The exchange stays with the server it started with (ircu2 keeps `cli_sasl` on one cookie).
                if server != target.core() || !sasl_relay::is_token(data) {
                    return false;
                }
                (token, format!("SASL {data}"), None)
            }
        };
        let Some(line) = xq_line(ours, target, ROUTING_PREFIX, token, &query) else {
            return false;
        };
        self.p10_send_raw(link, line);
        if matches!(step, SaslRelayStep::Start { .. }) {
            let expires = self.now.mono_ns.saturating_add(
                timeout_secs
                    .saturating_mul(1_000)
                    .saturating_add(COOKIE_MARGIN_MS)
                    .saturating_mul(MS),
            );
            self.xq.tokens.insert(
                token,
                XqToken {
                    kind: XqKind::Sasl,
                    asker,
                    key,
                    server: target.core(),
                    expires,
                    session,
                    routing: String::new(),
                    source: None,
                },
            );
        }
        true
    }

    /// `from` ended its exchange `key`: the cookie is forgotten (the services are told nothing, as in ircu2).
    pub(in crate::server) fn sasl_border_done(&mut self, from: OriginId, key: u64) {
        let asker = XqAsker::Remote(from);
        self.xq
            .tokens
            .retain(|_, t| !(t.kind == XqKind::Sasl && t.asker == asker && t.key == key));
    }

    /// `XR <us> sasl:<token> :<text>` from the P10 server `from`: relayed to the asker when `from` is the server
    /// asked and still the configured services server, and `text` is a reply of the protocol.
    pub(super) fn sasl_border_xr(&mut self, from: CoreNumeric, token: u64, text: &str) {
        let Some(t) = self.xq.tokens.get(&token) else {
            return;
        };
        if t.kind != XqKind::Sasl || t.server != from {
            return;
        }
        let still_configured = self.sasl_mirror().is_some_and(|m| {
            ServerNumeric::from_core(from).is_some_and(|n| {
                m.servers.get(&n).is_some_and(|s| {
                    netconf(m, "sasl.server")
                        .is_some_and(|mask| ircu3_core::rules::mask_matches_casefold(mask, &s.name))
                })
            })
        });
        if !still_configured {
            return;
        }
        let Some(reply) = sasl_relay::parse_xr(text) else {
            return;
        };
        let (asker, key, session) = (t.asker, t.key, t.session);
        let text = match reply {
            XrReply::Challenge(data) if !sasl_relay::is_token(&data) => return,
            XrReply::Challenge(_) => text.to_string(),
            XrReply::No(reason) => {
                self.xq.tokens.remove(&token);
                format!(
                    "NO {}",
                    sasl_relay::clean_reason(&reason).unwrap_or_default()
                )
            }
            XrReply::Ok(info) => {
                self.xq.tokens.remove(&token);
                match info.or_else(|| self.sasl_account_of(session?)) {
                    Some(i) if i.id > 0 => format!("OK {}:{}", i.name, i.id),
                    Some(i) => format!("OK {}", i.name),
                    None => "OK".to_string(),
                }
            }
        };
        let XqAsker::Remote(origin) = asker;
        self.sasl_border_tell(origin, RemoteRequest::SaslRelayReply { key, text });
    }

    /// The account the services gave mesh user `session`, as the P10 side knows it.
    fn sasl_account_of(
        &self,
        session: ircu3_core::ids::SessionId,
    ) -> Option<sasl_relay::AccountInfo> {
        let l = self
            .border
            .links
            .values()
            .find(|l| l.proto.phase == Phase::Registered)?;
        let n = l.proto.numnicks.get(session)?;
        let account = l.proto.mirror.users.get(&n)?.account.as_ref()?;
        Some(sasl_relay::AccountInfo {
            name: account.name.clone(),
            id: account.id.unwrap_or(0),
        })
    }

    /// Send `request` to the member `to` (a note: its answer changes nothing).
    fn sasl_border_tell(&mut self, to: OriginId, request: RemoteRequest) {
        let id = self.alloc_check_request();
        self.pending.insert(id, super::Pending::CheckNote);
        self.node_input(Input::Query {
            id,
            to: to.server,
            payload: request.encode(),
        });
    }

    /// Every sweep: cookies whose services server (or link) went are dropped and their askers told.
    pub(super) fn sasl_border_sweep(&mut self) {
        if !self.xq.tokens.values().any(|t| t.kind == XqKind::Sasl) {
            return;
        }
        let reachable = |m: Option<&Mirror>, server: CoreNumeric| {
            m.zip(ServerNumeric::from_core(server))
                .is_some_and(|(m, n)| m.servers.contains_key(&n))
        };
        let m = self.sasl_mirror();
        let lost: Vec<u64> = self
            .xq
            .tokens
            .iter()
            .filter(|(_, t)| t.kind == XqKind::Sasl && !reachable(m, t.server))
            .map(|(token, _)| *token)
            .collect();
        for token in lost {
            if let Some(t) = self.xq.tokens.remove(&token) {
                let XqAsker::Remote(origin) = t.asker;
                self.sasl_border_tell(origin, RemoteRequest::SaslRelayLost { key: t.key });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_are_written_as_ircu2_does() {
        assert_eq!(ip_text("192.0.2.1").as_deref(), Some("192.0.2.1"));
        assert_eq!(ip_text("2001:db8::1").as_deref(), Some("2001:db8::1"));
        assert_eq!(ip_text("::ffff:192.0.2.7").as_deref(), Some("192.0.2.7"));
        assert_eq!(ip_text("not an ip"), None);
    }
}
