//! What one live event may change in the P10 peer's view, for the border's in-order outbound (`border.rs`, "Outbound"):
//! the users, channels and jupes it names, from which the step's [`DiffScope`] is built.
//!
//! The names of the client views' narrowed flush (`view::scope::Scope`) are the start. The P10 side needs more:
//! - a nick claim (a mesh user's registration or nick change, a P10 `NICK`) may kill the user holding that nick by a
//!   collision: the claimed nick is named, and its holder in the state before the event is added to the scope;
//! - a service member's `MODE`, `OPMODE`, `CLEARMODE` and burst join change the whole channel they name, which the
//!   channel's diff covers;
//! - jupes are named by server; S-lines are never shown;
//! - a G-line removes whoever it matches, so a step that sets one is diffed whole ([`StepKind::Whole`]).
//!
//! Anything else the view's scope does not name (heals, splits, bursts, configs, rules, Hydra) is [`StepKind::Net`]:
//! the pass sends the net change instead.

use std::collections::BTreeSet;

use ircu3_core::event::{Event, Payload, ServiceAct};
use ircu3_core::ids::SessionId;
use ircu3_core::p10::P10Op;
use ircu3_core::rules::casefold_rfc1459;
use ircu3_core::state::State;
use ircu3_p10::base64::ClientNumeric;
use ircu3_p10::scope::DiffScope;

use crate::view::scope::Scope;

/// How a step of the outbound reaches the peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum StepKind {
    /// It may change more than any scope names: the pass sends the net change.
    Net,
    /// It may remove users it does not name: projected and diffed whole, in its place.
    Whole,
    /// What it names.
    Scoped(Names),
}

/// The users, channels and jupes an event names, and the nicks it claims (casefolded).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Names {
    pub(super) users: BTreeSet<SessionId>,
    pub(super) channels: BTreeSet<String>,
    pub(super) jupes: BTreeSet<String>,
    pub(super) nicks: BTreeSet<String>,
    /// Users it may take out of channels it does not name (a P10 `QUIT`, `KILL` or `JOIN 0`).
    pub(super) leaving: BTreeSet<SessionId>,
    /// Channels whose members it may all change (a service's burst join, which kicks its net riders): their members
    /// are named too.
    pub(super) members_of: BTreeSet<String>,
    /// A P10 user it introduces, with its numeric (a P10 `NICK`).
    pub(super) introduced: Option<(SessionId, ClientNumeric)>,
}

impl Names {
    /// The step's scope before the event is applied to `state`: what it names, and the holders of the nicks it
    /// claims, recorded as `state` shows them ([`DiffScope::note_before`]).
    pub(super) fn scope(&self, state: &State) -> DiffScope {
        let mut scope = DiffScope::new();
        scope.users.extend(self.users.iter().copied());
        scope.users.extend(
            self.nicks
                .iter()
                .filter_map(|n| state.nicks.get(n))
                .copied(),
        );
        scope.channels.extend(self.channels.iter().cloned());
        // A user who leaves every channel (a P10 `JOIN 0`) keeps its numeric, so `DiffScope::close` adds none of its
        // channels; yet the peer's line may have left one of them to our members only, which the peer's view then
        // takes as destroyed and created again by our `JOIN` (`left_to_ours` in the translator): the whole channel
        // is the diff's to put right.
        for s in &self.leaving {
            if let Some(u) = state.users.get(s) {
                scope.channels.extend(
                    u.channels
                        .iter()
                        .filter(|k| {
                            state
                                .channels
                                .get(*k)
                                .is_some_and(|c| c.name.starts_with('#'))
                        })
                        .cloned(),
                );
            }
        }
        for key in &self.members_of {
            if let Some(c) = state.channels.get(key) {
                scope.users.extend(c.members.keys().copied());
            }
        }
        scope.jupes.extend(self.jupes.iter().cloned());
        scope.note_before(state, &state.p10);
        if let Some((session, numeric)) = self.introduced {
            scope.note_numeric(session, numeric);
        }
        scope
    }
}

/// What `event` (as the log applied it; a P10 batch of one op) may change in the peer's view.
pub(super) fn step_kind(event: &Event) -> StepKind {
    let mut names = Names::default();
    let view = match &event.payload {
        Payload::GlineSet { .. } => return StepKind::Whole,
        Payload::JupeSet {
            session, server, ..
        } => {
            names.users.insert(*session);
            names.jupes.insert(server.to_ascii_lowercase());
            return StepKind::Scoped(names);
        }
        Payload::UserConnect { nick, .. }
        | Payload::UserRegister { nick, .. }
        | Payload::UserIntroduce { nick, .. }
        | Payload::HydraIntroduce { nick, .. }
        | Payload::NickChange { nick, .. } => {
            names.nicks.insert(casefold_rfc1459(nick));
            Scope::of_events(std::slice::from_ref(event))
        }
        Payload::ServiceAct { act, by } => {
            names.users.extend(*by);
            match act {
                ServiceAct::Gline { .. } => return StepKind::Whole,
                ServiceAct::Jupe { server, .. } => {
                    names.jupes.insert(server.to_ascii_lowercase());
                    return StepKind::Scoped(names);
                }
                ServiceAct::Sline { .. } => return StepKind::Scoped(names),
                ServiceAct::Mode { channel, .. }
                | ServiceAct::OpMode { channel, .. }
                | ServiceAct::ModeTs { channel, .. }
                | ServiceAct::OpModeTs { channel, .. }
                | ServiceAct::ClearMode { channel, .. }
                | ServiceAct::BurstJoin { channel, .. } => {
                    if let ServiceAct::Mode { changes, .. }
                    | ServiceAct::OpMode { changes, .. }
                    | ServiceAct::ModeTs { changes, .. }
                    | ServiceAct::OpModeTs { changes, .. } = act
                    {
                        names.users.extend(changes.iter().filter_map(|c| match c {
                            ircu3_core::event::ModeChange::Op { target, .. }
                            | ircu3_core::event::ModeChange::Voice { target, .. } => Some(*target),
                            _ => None,
                        }));
                    }
                    names.channels.insert(casefold_rfc1459(channel));
                    if matches!(act, ServiceAct::BurstJoin { .. }) {
                        names.members_of.insert(casefold_rfc1459(channel));
                    }
                    return StepKind::Scoped(names);
                }
                _ => Scope::of_events(std::slice::from_ref(event)),
            }
        }
        Payload::P10Ops { ops } => {
            let [op] = ops.as_slice() else {
                // Steps are split one op each; a batch of several is not one step.
                return StepKind::Net;
            };
            match op {
                P10Op::Server { .. }
                | P10Op::Squit { .. }
                | P10Op::EndOfBurst { .. }
                | P10Op::Burst { .. } => return StepKind::Net,
                P10Op::Gline { .. } => return StepKind::Whole,
                P10Op::Jupe { by, server, .. } => {
                    if let ircu3_core::p10::P10Source::User(s) = by {
                        names.users.insert(*s);
                    }
                    names.jupes.insert(server.to_ascii_lowercase());
                    return StepKind::Scoped(names);
                }
                P10Op::Sline { .. } => return StepKind::Scoped(names),
                P10Op::Quit { session, .. } | P10Op::PartAll { session } => {
                    names.leaving.insert(*session);
                    Scope::of_events(std::slice::from_ref(event))
                }
                P10Op::Kill { target, .. } => {
                    names.leaving.insert(*target);
                    Scope::of_events(std::slice::from_ref(event))
                }
                P10Op::Nick {
                    session,
                    nick,
                    server,
                    numeric,
                    ..
                } => {
                    names.users.insert(*session);
                    names.nicks.insert(casefold_rfc1459(nick));
                    names.introduced =
                        ClientNumeric::from_core(*server, *numeric).map(|n| (*session, n));
                    return StepKind::Scoped(names);
                }
                P10Op::NickChange { session, nick, .. } => {
                    names.users.insert(*session);
                    names.nicks.insert(casefold_rfc1459(nick));
                    return StepKind::Scoped(names);
                }
                _ => Scope::of_events(std::slice::from_ref(event)),
            }
        }
        _ => Scope::of_events(std::slice::from_ref(event)),
    };
    let Some(view) = view else {
        return StepKind::Net;
    };
    names.users.extend(view.named);
    names.channels.extend(view.channels.into_keys());
    StepKind::Scoped(names)
}

#[cfg(test)]
mod tests {
    use ircu3_core::hlc::Stamp;
    use ircu3_core::ids::{Incarnation, OriginId, ServerId};

    use super::*;

    fn event(payload: Payload) -> Event {
        Event {
            origin: OriginId {
                server: ServerId(1),
                incarnation: Incarnation(1),
            },
            seq: 1,
            stamp: Stamp::ZERO,
            session: None,
            payload,
        }
    }

    #[test]
    fn a_nick_change_names_the_nick_it_claims() {
        let kind = step_kind(&event(Payload::NickChange {
            session: SessionId(1),
            nick: "Bob[x]".into(),
        }));
        let StepKind::Scoped(names) = kind else {
            panic!("{kind:?}");
        };
        assert_eq!(names.users, BTreeSet::from([SessionId(1)]));
        assert_eq!(names.nicks, BTreeSet::from(["bob{x}".to_string()]));
    }

    #[test]
    fn heals_bursts_and_glines_are_not_scoped() {
        assert_eq!(
            step_kind(&event(Payload::Merge { sides: Vec::new() })),
            StepKind::Net
        );
        assert_eq!(
            step_kind(&event(Payload::P10Ops {
                ops: vec![P10Op::EndOfBurst {
                    numeric: ircu3_core::p10::ServerNumeric(1),
                }],
            })),
            StepKind::Net
        );
        assert_eq!(
            step_kind(&event(Payload::GlineSet {
                session: SessionId(1),
                mask: "*@x".into(),
                reason: "r".into(),
                expire_ms: 1,
                lifetime_ms: 1,
                active: None,
            })),
            StepKind::Whole
        );
    }

    #[test]
    fn a_service_mode_names_its_whole_channel() {
        let kind = step_kind(&event(Payload::ServiceAct {
            act: ServiceAct::ClearMode {
                channel: "#Chan".into(),
                modes: "o".into(),
            },
            by: None,
        }));
        let StepKind::Scoped(names) = kind else {
            panic!("{kind:?}");
        };
        assert_eq!(names.channels, BTreeSet::from(["#chan".to_string()]));
    }
}
