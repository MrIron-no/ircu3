//! Registration checks P10 servers ask service members (p10-border.md "Registration checks"): the other direction
//! of `border/xquery.rs`. An ircu2 server whose iauthd sends its checks to a mesh service member (iauthd-c's
//! `iauth_xquery` configured with the member's server name) passes them on as ircu2's `iauth_cmd_xquery` does:
//! `<asker> XQ <member's numeric> iauth:<routing> :<query>` (`s_auth.c` 2475-2476).
//!
//! - **To the member.** The check goes to the member as the mesh's own checks do (`server/regcheck.rs`): a
//!   [`RemoteRequest::Iauth`] query naming it, with the line unchanged, under a key of the gateway's; its server hands
//!   it to the service as [`crate::server::ServiceEvent::Check`] and acknowledges `Sent`.
//! - **Who may be asked.** Only a service member whose grant holds `query.answer` and which a `[[registration.check]]`
//!   of the signed config names (it is one of the network's check servers): a P10 server cannot query any other mesh
//!   server this way. The query and routing must fit an `XQ` line.
//! - **Replies.** Each [`RemoteRequest::IauthReply`] of that member (`OK`, `NO`, `MORE`, `AGAIN`, `NICK`) goes back as
//!   `<member's numeric> XR <asker> iauth:<routing> :<reply>`, the routing as it came: ircu2's `ms_xreply` hands it to
//!   iauthd as `X <member's server name> <routing> :<reply>` (`m_xreply.c` 129-130, `s_auth.c` 1495-1499). A reply
//!   from any other member is dropped. `OK` and `NO` end the check; `MORE`, `AGAIN` and anything else keep it.
//! - **Cannot be asked.** A target ircu2 could not pass the query on to gets ircu2's `ms_xquery` answer at once:
//!   `<gateway's numeric> 402 <asker> * :Server has disconnected` (`m_xquery.c` 135-137). So does a target that may
//!   not answer (not a service member, without `query.answer`, no check server), and a check the member's server
//!   refuses or does not acknowledge within the mesh query expiry. ircu2 drops a numeric aimed at a server
//!   (`s_numeric.c` 75-81), so the iauthd itself still ends such a check at its own timeout, as it does for a query
//!   ircu2 lost; an unlinked server is what ircu2 tells the iauthd at once (`x … :Server not online`), and a member
//!   that is not linked is not on the P10 side either. A query aimed at the gateway's own server is dropped (ircu2
//!   logs a query to itself).
//! - **The end of a check.** The member is told ([`RemoteRequest::IauthDone`], handed up as `CheckDone`) when the
//!   check is over without a final reply of its own: with `disconnect` when the iauthd sends `DISCONNECT` with the
//!   check's routing (iauthd-c PR #2: the client left before registering); without it when the client registers (its
//!   server's `N` names the IP of the check line and its nick, or is the only client of that IP with a check open
//!   there), when the asking server leaves the P10 side, and when the check is idle for [`TOKEN_IDLE_MS`]. A query
//!   in the iauthd-c `CHECK`/`VERIFY` form carries the nick and IP the registration is matched by; another one ends
//!   only by `DISCONNECT`, its asker leaving or its idle timeout.
//!
//! The open checks are in the handover blob (a field of [`super::XqRelay`]).

use std::collections::BTreeSet;
use std::net::IpAddr;

use ircu3_core::ids::{OriginId, ServerId};
use ircu3_core::p10::{P10Op, ServerNumeric as CoreNumeric};
use ircu3_core::rules::casefold_rfc1459;
use ircu3_core::service::Scope;
use ircu3_node::io::Input;
use ircu3_p10::base64::ServerNumeric;
use ircu3_p10::parse::{Body, Message, Source};
use ircu3_p10::tokens::Command;
use serde::{Deserialize, Serialize};

use super::xquery::{MAX_TOKENS, ROUTING_PREFIX, TOKEN_IDLE_MS};
use super::{MS, P10LinkId, Pending, Server};
use crate::regcheck::CheckReply;
use crate::remote::{IauthAck, RemoteRequest};
use crate::server::service_xquery::{routing_ok, text_ok};

/// What iauthd-c sends with a check's routing when its client left before registering (PR #2).
const DISCONNECT: &str = "DISCONNECT";

/// One registration check a P10 server asked a service member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct P10Check {
    /// The P10 server that asked: the `XR`s name it.
    origin: CoreNumeric,
    /// The service member asked: only its replies count.
    member: ServerId,
    /// The routing as it came (`iauth:<routing>`), given back with each reply.
    routing: String,
    /// The client of a `CHECK`/`VERIFY` query, to see it register.
    client: Option<CheckClient>,
    /// Monotonic ns after which the check is forgotten.
    expires: u64,
}

/// The client a check is about, as its query names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CheckClient {
    /// Casefolded.
    nick: String,
    /// Normalised (`IpAddr` display form).
    ip: String,
}

/// The nick and IP of an iauthd-c `CHECK`/`VERIFY` query (`CHECK <nick> <user> <ip> <host> …`).
fn check_client(query: &str) -> Option<CheckClient> {
    let mut words = query.split(' ');
    if !matches!(words.next()?, "CHECK" | "VERIFY") {
        return None;
    }
    let nick = words.next()?;
    let _user = words.next()?;
    let ip: IpAddr = words.next()?.parse().ok()?;
    Some(CheckClient {
        nick: casefold_rfc1459(nick),
        ip: ip.to_string(),
    })
}

impl Server {
    fn p10_check_deadline(&self) -> u64 {
        self.now
            .mono_ns
            .saturating_add(TOKEN_IDLE_MS.saturating_mul(MS))
    }

    /// An `XQ <target> <routing> :<query>` from the P10 server `from` on `link`: an `iauth:` check for a service
    /// member goes to it; any other routing is ignored.
    pub(super) fn p10_xquery(&mut self, link: P10LinkId, from: CoreNumeric, params: &[String]) {
        let [target, routing, query] = params else {
            return;
        };
        let Some(token) = routing.strip_prefix(ROUTING_PREFIX) else {
            return;
        };
        let Some(l) = self.border.links.get(&link) else {
            return;
        };
        let mirror = &l.proto.mirror;
        let ours = mirror.our;
        if *target == ours.to_string() {
            return;
        }
        let Some(asker) = ServerNumeric::from_core(from) else {
            return;
        };
        let shown = ServerNumeric::parse(target).filter(|n| mirror.ours.contains_key(n));
        if ServerNumeric::parse(target).is_some_and(|n| mirror.servers.contains_key(&n)) {
            // A server of the P10 side: never routed to us.
            return;
        }
        let member = shown.and_then(|n| self.p10_check_member(n.core()));
        if query == DISCONNECT {
            if let Some(key) = member.and_then(|m| self.p10_check_find(from, m, routing)) {
                self.p10_check_done(key, true);
            }
            return;
        }
        let Some(member) = member.filter(|m| self.p10_check_may_answer(*m)) else {
            self.p10_check_refuse(asker);
            return;
        };
        if !routing_ok(token)
            || !text_ok(query)
            || self.xq.tokens.len() + self.xq.inbound.len() >= MAX_TOKENS
        {
            self.p10_check_refuse(asker);
            return;
        }
        // The iauthd asks again with the same routing: the earlier check is over.
        if let Some(old) = self.p10_check_find(from, member, routing) {
            self.p10_check_done(old, false);
        }
        let Some(name) = self
            .node
            .state()
            .network
            .as_ref()
            .and_then(|n| n.member(member))
            .map(|m| m.name.clone())
        else {
            return;
        };
        self.next_check_key += 1;
        let key = self.next_check_key;
        let expires = self.p10_check_deadline();
        // Recorded first: a query the node refuses at once is answered as it is sent.
        self.xq.inbound.insert(
            key,
            P10Check {
                origin: from,
                member,
                routing: routing.clone(),
                client: check_client(query),
                expires,
            },
        );
        let id = self.alloc_check_request();
        self.pending.insert(id, Pending::P10CheckAck { key });
        let payload = RemoteRequest::Iauth {
            key,
            server: name,
            query: query.clone(),
        }
        .encode();
        self.node_input(Input::Query {
            id,
            to: member,
            payload,
        });
    }

    /// The mesh member whose P10 server has the numeric `n`.
    fn p10_check_member(&self, n: CoreNumeric) -> Option<ServerId> {
        self.node
            .state()
            .network
            .as_ref()?
            .p10_member_servers()
            .into_iter()
            .find(|(_, numeric, _)| *numeric == n)
            .map(|(id, _, _)| id)
    }

    /// `member` may answer a P10 server's checks: a service member holding `query.answer` that a check of the
    /// signed config names.
    fn p10_check_may_answer(&self, member: ServerId) -> bool {
        let Some(net) = self.node.state().network.as_ref() else {
            return false;
        };
        net.is_service(member)
            && self.service_may(member, Scope::QueryAnswer)
            && net
                .registration_checks
                .iter()
                .any(|c| net.service_named(&c.server).is_some_and(|m| m.id == member))
    }

    /// The open check of `origin` to `member` with `routing`.
    fn p10_check_find(&self, origin: CoreNumeric, member: ServerId, routing: &str) -> Option<u64> {
        self.xq
            .inbound
            .iter()
            .find(|(_, c)| c.origin == origin && c.member == member && c.routing == routing)
            .map(|(key, _)| *key)
    }

    /// ircu2's `ms_xquery` answer to a query it cannot pass on (`m_xquery.c` 135-137).
    fn p10_check_refuse(&mut self, asker: ServerNumeric) {
        if let Some((link, ours)) = self.xq_link() {
            self.p10_send_raw(
                link,
                format!("{ours} 402 {asker} * :Server has disconnected"),
            );
        }
    }

    /// The member's server acknowledged check `key` (`None`: refused, or no answer): anything but `Sent` ends it
    /// with the `402` of a target that cannot be reached.
    pub(crate) fn p10_check_ack(&mut self, key: u64, payload: Option<&[u8]>) {
        if payload.and_then(IauthAck::decode) == Some(IauthAck::Sent) {
            return;
        }
        let Some(check) = self.xq.inbound.remove(&key) else {
            return;
        };
        if let Some(asker) = ServerNumeric::from_core(check.origin) {
            self.p10_check_refuse(asker);
        }
    }

    /// A reply `text` of member `from` to check `key`: `true` when the check is one a P10 server asked (the reply
    /// went back to it, or was dropped as not the member's).
    pub(crate) fn p10_check_reply(&mut self, from: OriginId, key: u64, text: &str) -> bool {
        let Some(check) = self.xq.inbound.get(&key) else {
            return false;
        };
        if check.member != from.server || !text_ok(text) {
            return true;
        }
        let (origin, member, routing) = (check.origin, check.member, check.routing.clone());
        if CheckReply::parse(text).is_some_and(|r| r.is_final()) {
            self.xq.inbound.remove(&key);
        } else {
            let expires = self.p10_check_deadline();
            if let Some(c) = self.xq.inbound.get_mut(&key) {
                c.expires = expires;
            }
        }
        let Some((link, ours)) = self.xq_link() else {
            return true;
        };
        // From the member's own P10 server, which the iauthd knows by name; ours while the P10 side does not show it.
        let source = self
            .p10_config()
            .and_then(|c| c.member_numeric(member))
            .and_then(ServerNumeric::from_core)
            .filter(|n| {
                self.border
                    .links
                    .get(&link)
                    .is_some_and(|l| l.proto.mirror.ours.contains_key(n))
            })
            .unwrap_or(ours);
        let Some(target) = ServerNumeric::from_core(origin) else {
            return true;
        };
        if let Some(line) = xr_line(source, target, &routing, text) {
            self.p10_send_raw(link, line);
        }
        true
    }

    /// Check `key` is over: forgotten, and its member told (`disconnect`: the client left before registering).
    fn p10_check_done(&mut self, key: u64, disconnect: bool) {
        let Some(check) = self.xq.inbound.remove(&key) else {
            return;
        };
        let id = self.alloc_check_request();
        self.pending.insert(id, Pending::CheckNote);
        let payload = RemoteRequest::IauthDone { key, disconnect }.encode();
        self.node_input(Input::Query {
            id,
            to: check.member,
            payload,
        });
    }

    /// A P10 op from the peer: a user introduced by a server with open checks may be the client they are about.
    pub(super) fn p10_checks_on_op(&mut self, op: &P10Op) {
        if self.xq.inbound.is_empty() {
            return;
        }
        let P10Op::Nick {
            server, nick, ip, ..
        } = op
        else {
            return;
        };
        let Ok(ip) = ip.parse::<IpAddr>() else {
            return;
        };
        let ip = ip.to_string();
        let nick = casefold_rfc1459(nick);
        let same_ip: Vec<(u64, &P10Check, bool)> = self
            .xq
            .inbound
            .iter()
            .filter_map(|(key, c)| {
                let client = c
                    .client
                    .as_ref()
                    .filter(|k| c.origin == *server && k.ip == ip)?;
                Some((*key, c, client.nick == nick))
            })
            .collect();
        // One client's checks share its routing: those of its nick, else those of its IP when they are one client's.
        let mut routings: BTreeSet<&str> = same_ip
            .iter()
            .filter(|(_, _, by_nick)| *by_nick)
            .map(|(_, c, _)| c.routing.as_str())
            .collect();
        if routings.is_empty() {
            routings = same_ip.iter().map(|(_, c, _)| c.routing.as_str()).collect();
            if routings.len() > 1 {
                return;
            }
        }
        let ended: Vec<u64> = same_ip
            .iter()
            .filter(|(_, c, _)| routings.contains(c.routing.as_str()))
            .map(|(key, _, _)| *key)
            .collect();
        for key in ended {
            self.p10_check_done(key, false);
        }
    }

    /// Every sweep: checks idle past [`TOKEN_IDLE_MS`], or whose asking server left the P10 side, are over.
    pub(super) fn p10_checks_expire(&mut self) {
        let now = self.now.mono_ns;
        let ended: Vec<u64> = self
            .xq
            .inbound
            .iter()
            .filter(|(_, c)| {
                c.expires <= now
                    || !ServerNumeric::from_core(c.origin).is_some_and(|n| {
                        self.border
                            .links
                            .values()
                            .any(|l| l.proto.mirror.servers.contains_key(&n))
                    })
            })
            .map(|(key, _)| *key)
            .collect();
        for key in ended {
            self.p10_check_done(key, false);
        }
    }
}

/// `<source> XR <target> <routing> :<text>` (ircu2's `ms_xreply` form, `m_xreply.c` 125-126).
fn xr_line(
    source: ServerNumeric,
    target: ServerNumeric,
    routing: &str,
    text: &str,
) -> Option<String> {
    let m = Message::new(
        Source::Server(source),
        Body::Other {
            command: Command::Xreply,
            params: vec![target.to_string(), routing.to_string(), text.to_string()],
        },
    );
    ircu3_p10::render::render(&m)
        .and_then(|l| l.with_trailing().to_wire())
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_client_of_a_check_query() {
        let c = check_client("CHECK Drone ~drone 127.0.0.1 drone.example * :Drone").expect("check");
        assert_eq!((c.nick.as_str(), c.ip.as_str()), ("drone", "127.0.0.1"));
        let c = check_client("VERIFY a b 2001:db8:0::1 h * :r").expect("verify");
        assert_eq!(c.ip, "2001:db8::1");
        assert_eq!(check_client("LOGIN kev pass"), None);
        assert_eq!(check_client("CHECK a b not-an-ip h * :r"), None);
        assert_eq!(check_client("CHECK a"), None);
    }
}
