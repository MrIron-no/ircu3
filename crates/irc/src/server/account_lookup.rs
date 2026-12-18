//! Account lookups of service members: a service holding `account.lookup` asks the network's policy backend
//! (cservice-api's `GET /irc/v1/account/{name}`) for an account's canonical name and id, e.g. to act on an account
//! whose user is offline.
//!
//! A service member has no policy backend of its own; the members whose host has one (node.toml `[policy]`,
//! [`crate::config::ServerConfig::account_lookup`]) answer for it. **Asking** ([`ServiceInput::AccountLookup`]): the
//! lookup goes as a [`RemoteRequest::AccountLookup`] query to the linked members that are not service members, one at
//! a time, in a fixed order (the member that answered last first, then by id): a member without a backend answers
//! `NoBackend` at once and the next is asked; a refusal or a timeout also moves on. The first backend's answer is the
//! result ([`ServiceEvent::AccountLookup`]); with no member left it is `Unavailable`. **Answering**: a member with a
//! backend hands the name to its host ([`ServerOutput::AccountLookup`]) and sends the host's
//! [`ServerInput::AccountLookupResult`](super::ServerInput::AccountLookupResult) back to the asker, only for a service
//! member whose grant holds `account.lookup`.
//!
//! [`ServiceInput::AccountLookup`]: super::ServiceInput::AccountLookup

use std::collections::BTreeMap;

use ircu3_core::ids::{OriginId, ServerId};
use ircu3_core::service::Scope;
use ircu3_node::io::{Input, RequestId};
use serde::{Deserialize, Serialize};

use super::{MS, Pending, Server, ServerOutput, ServiceEvent};
use crate::remote::{AccountLookupReply, AccountLookupResult, RemoteRequest};

/// Longest account name looked up.
pub const MAX_LOOKUP_NAME_BYTES: usize = 64;
/// Most lookups one member waits for (its own) or has at its host (others').
pub const MAX_ACCOUNT_LOOKUPS: usize = 1024;
/// A lookup at the host without an answer for this long is forgotten (the asker's query has expired).
const HOST_WAIT_MS: u64 = 15_000;

/// The result when no member with a policy backend could be asked.
pub const NO_BACKEND: &str = "no policy backend reachable";

/// The lookups of this server: a service member's own, and those its host answers for others.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct AccountLookups {
    next_key: u64,
    asked: BTreeMap<u64, Asked>,
    /// The member whose backend answered last: asked first.
    preferred: Option<ServerId>,
    next_id: u64,
    /// At the host: by id, the asker, its query and when it came.
    at_host: BTreeMap<u64, AtHost>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Asked {
    request: RequestId,
    name: String,
    /// The member asked now.
    at: ServerId,
    /// The members still to ask, in order.
    remaining: Vec<ServerId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct AtHost {
    to: OriginId,
    query: RequestId,
    since: u64,
}

/// An account name to look up: 1 to [`MAX_LOOKUP_NAME_BYTES`] bytes, no space or control character.
pub(crate) fn lookup_name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_LOOKUP_NAME_BYTES
        && !name.chars().any(|c| c == ' ' || c.is_control())
}

impl Server {
    /// [`ServiceInput::AccountLookup`](super::ServiceInput::AccountLookup): `Err` is the refusal's reason.
    pub(super) fn account_lookup_start(
        &mut self,
        request: RequestId,
        name: &str,
    ) -> Result<(), String> {
        if !self.service_may(self.node.origin().server, Scope::AccountLookup) {
            return Err(format!("missing scope {}", Scope::AccountLookup));
        }
        if !lookup_name_ok(name) {
            return Err("malformed account name".into());
        }
        if self.account_lookups.asked.len() >= MAX_ACCOUNT_LOOKUPS {
            return Err("too many lookups waiting".into());
        }
        let me = self.node.origin().server;
        let network = self.node.state().network.as_ref();
        let mut members: Vec<ServerId> = self
            .linked_servers()
            .iter()
            .copied()
            .filter(|id| *id != me && !network.is_some_and(|n| n.is_service(*id)))
            .collect();
        if let Some(p) = self.account_lookups.preferred
            && let Some(i) = members.iter().position(|m| *m == p)
        {
            members.remove(i);
            members.insert(0, p);
        }
        // Ask the first member; the rest wait their turn, last first.
        members.reverse();
        let Some(at) = members.pop() else {
            self.account_lookup_done(request, name.to_string(), unavailable());
            return Ok(());
        };
        self.account_lookups.next_key += 1;
        let key = self.account_lookups.next_key;
        self.account_lookups.asked.insert(
            key,
            Asked {
                request,
                name: name.to_string(),
                at,
                remaining: members,
            },
        );
        self.account_lookup_send(key, at, name);
        Ok(())
    }

    fn account_lookup_send(&mut self, key: u64, to: ServerId, name: &str) {
        let id = self.alloc_check_request();
        self.pending.insert(id, Pending::AccountLookup { key });
        let payload = RemoteRequest::AccountLookup {
            name: name.to_string(),
        }
        .encode();
        self.node_input(Input::Query { id, to, payload });
    }

    fn account_lookup_done(
        &mut self,
        request: RequestId,
        name: String,
        result: AccountLookupResult,
    ) {
        self.out
            .push(ServerOutput::Service(ServiceEvent::AccountLookup {
                request,
                name,
                result,
            }));
    }

    /// The answer to lookup `key` from the member asked (`None`: refused or timed out): a backend's answer is the
    /// result; anything else asks the next member.
    pub(super) fn account_lookup_reply(&mut self, key: u64, payload: Option<&[u8]>) {
        let Some(mut asked) = self.account_lookups.asked.remove(&key) else {
            return;
        };
        if let Some(AccountLookupReply::Result(result)) =
            payload.and_then(AccountLookupReply::decode)
        {
            self.account_lookups.preferred = Some(asked.at);
            self.account_lookup_done(asked.request, asked.name, result);
            return;
        }
        if self.account_lookups.preferred == Some(asked.at) {
            self.account_lookups.preferred = None;
        }
        let Some(next) = asked.remaining.pop() else {
            self.account_lookup_done(asked.request, asked.name, unavailable());
            return;
        };
        asked.at = next;
        let name = asked.name.clone();
        self.account_lookups.asked.insert(key, asked);
        self.account_lookup_send(key, next, &name);
    }

    /// A service member's [`RemoteRequest::AccountLookup`] (query `query` of `from`): handed to the host when it has
    /// a policy backend and the asker holds `account.lookup`; else answered at once.
    pub(super) fn account_lookup_asked(&mut self, from: OriginId, query: RequestId, name: &str) {
        let answer = if !self.cfg.account_lookup {
            Some(AccountLookupReply::NoBackend)
        } else if !self.service_may(from.server, Scope::AccountLookup) {
            Some(AccountLookupReply::Result(
                AccountLookupResult::Unavailable(format!("missing scope {}", Scope::AccountLookup)),
            ))
        } else if !lookup_name_ok(name) {
            Some(AccountLookupReply::Result(AccountLookupResult::NotFound))
        } else if self.account_lookups.at_host.len() >= MAX_ACCOUNT_LOOKUPS {
            Some(AccountLookupReply::Result(
                AccountLookupResult::Unavailable("too many lookups waiting".into()),
            ))
        } else {
            None
        };
        if let Some(answer) = answer {
            self.node_input(Input::QueryReply {
                to: from,
                id: query,
                payload: answer.encode(),
            });
            return;
        }
        self.account_lookups.next_id += 1;
        let id = self.account_lookups.next_id;
        let since = self.now.mono_ns;
        self.account_lookups.at_host.insert(
            id,
            AtHost {
                to: from,
                query,
                since,
            },
        );
        self.out.push(ServerOutput::AccountLookup {
            id,
            name: name.to_string(),
        });
    }

    /// The host's answer to lookup `id`: back to the member that asked.
    pub(super) fn account_lookup_answered(&mut self, id: u64, result: AccountLookupResult) {
        let Some(at) = self.account_lookups.at_host.remove(&id) else {
            return;
        };
        self.node_input(Input::QueryReply {
            to: at.to,
            id: at.query,
            payload: AccountLookupReply::Result(result).encode(),
        });
    }

    /// Every sweep: lookups the host never answered are forgotten once their asker stopped waiting.
    pub(super) fn account_lookup_sweep(&mut self) {
        let now = self.now.mono_ns;
        let wait = HOST_WAIT_MS.saturating_mul(MS);
        self.account_lookups
            .at_host
            .retain(|_, a| now.saturating_sub(a.since) < wait);
    }
}

fn unavailable() -> AccountLookupResult {
    AccountLookupResult::Unavailable(NO_BACKEND.to_string())
}
