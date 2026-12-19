//! A fake service member for the simulator (docs/design/service-members.md): the host side of a service member's
//! server, answering what its server hands up ([`ServiceEvent`]) the way a small RustWorld service would.
//!
//! Attach one to a sim node whose member is a service (`World::attach_fake_service`); the world calls
//! [`FakeService::react`] for every event and delivers the inputs it returns at once. What the service authors as
//! events (pseudo-users, accounts, G-lines …) tests inject through `World::inject` like any node op.

use std::collections::BTreeMap;

use ircu3_core::ids::SessionId;
use ircu3_core::state::State;
use ircu3_irc::remote::SaslVerdict;
use ircu3_irc::sasl::AuthRequest;
use ircu3_irc::server::{ServiceEvent, ServiceInput};
use ircu3_node::io::{MsgKind, MsgTarget};

/// A scripted service: SASL accounts, an answer to registration checks, spam verdicts, and an echo of private
/// messages.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FakeService {
    /// SASL PLAIN: account -> (password, account id).
    pub accounts: BTreeMap<String, (String, u64)>,
    /// SASL EXTERNAL: certificate fingerprint -> account.
    pub certs: BTreeMap<String, String>,
    /// The reply to every registration check (`OK`, `NO <reason>` …); `None` leaves checks unanswered.
    pub check_reply: Option<String>,
    /// Answer a private message to a pseudo-user with `NOTICE <sender> :echo: <text>` from that pseudo-user.
    pub echo: bool,
    /// Leave SASL exchanges unanswered (the asking node then fails them at its timeout).
    pub mute_sasl: bool,
    /// Names (before the `@`, casefolded) a `name@server` message may reach without a pseudo-user (a stealth module);
    /// any other name is answered as unknown.
    pub stealth: std::collections::BTreeSet<String>,
    /// Leave directed messages unanswered.
    pub mute_directed: bool,
    /// As the spam filter (`sline`): the captures it says `NO` to; any other held message is allowed.
    pub spam_refuse: std::collections::BTreeSet<String>,
    /// Leave held messages unanswered (the asking server then times them out).
    pub mute_spam: bool,
    /// Every event its server handed up, in order (across restarts).
    pub seen: Vec<ServiceEvent>,
}

impl FakeService {
    /// What the service does about `event`, given its server's state.
    pub fn react(&mut self, event: &ServiceEvent, _state: &State) -> Vec<ServiceInput> {
        self.seen.push(event.clone());
        match event {
            ServiceEvent::Message {
                message,
                recipients,
            } if self.echo => {
                let private = matches!(
                    message.target,
                    MsgTarget::User(_) | MsgTarget::Directed { .. }
                );
                match (private, message.kind, recipients.first()) {
                    (true, MsgKind::Privmsg, Some(&me)) => {
                        vec![echo(me, message.from, &message.text)]
                    }
                    _ => Vec::new(),
                }
            }
            ServiceEvent::Check { from, key, .. } => match &self.check_reply {
                Some(text) => vec![ServiceInput::CheckReply {
                    to: *from,
                    key: *key,
                    text: text.clone(),
                }],
                None => Vec::new(),
            },
            ServiceEvent::Directed { from, id, name, .. } if !self.mute_directed => {
                let nick = name.split('@').next().unwrap_or_default();
                vec![ServiceInput::DirectedReply {
                    to: *from,
                    id: *id,
                    known: self
                        .stealth
                        .contains(&ircu3_core::rules::casefold_rfc1459(nick)),
                }]
            }
            ServiceEvent::Spam {
                from,
                key,
                captures,
                ..
            } if !self.mute_spam => vec![ServiceInput::SpamReply {
                to: *from,
                key: *key,
                allow: !self.spam_refuse.contains(captures),
            }],
            ServiceEvent::Sasl { from, id, request } if !self.mute_sasl => {
                vec![ServiceInput::SaslReply {
                    to: *from,
                    id: *id,
                    verdict: self.verdict(request),
                }]
            }
            _ => Vec::new(),
        }
    }

    /// The verdict on `request`, as an account service would give it.
    pub fn verdict(&self, request: &AuthRequest) -> SaslVerdict {
        match request {
            AuthRequest::Plain {
                authcid, password, ..
            } => match self.accounts.get(authcid) {
                Some((p, id)) if p == password => SaslVerdict::Success {
                    account: authcid.clone(),
                    account_id: *id,
                    account_flags: 0,
                },
                _ => SaslVerdict::Failure,
            },
            AuthRequest::External { cert_sha256, .. } => match self.certs.get(cert_sha256) {
                Some(account) => SaslVerdict::Success {
                    account: account.clone(),
                    account_id: self.accounts.get(account).map_or(0, |a| a.1),
                    account_flags: 0,
                },
                None => SaslVerdict::Failure,
            },
        }
    }
}

fn echo(from: SessionId, to: SessionId, text: &str) -> ServiceInput {
    ServiceInput::Send {
        from,
        target: MsgTarget::User(to),
        kind: MsgKind::Notice,
        text: format!("echo: {text}"),
        tags: BTreeMap::new(),
    }
}
