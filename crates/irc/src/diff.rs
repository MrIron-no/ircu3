//! `diff`: the typed client lines that take a client from the view it has been shown to a target view.
//!
//! One pure function serves join echoes, split QUITs and heal reconciliation. Reasons and actors
//! come from [`Hints`] built from the events the change is made of (a whole flush's, or one live event when the
//! flush shows its events one by one, `server/delivery.rs`); without a hint the line uses a generic reason or the
//! server as actor.
//!
//! Fixed order:
//! 1. (none: the client's own nick change is part of step 5);
//! 2. channels left: Kick/Part per hint (a Net Rider kick is the server's), else a server `KICK <me> :Net merge`;
//! 3. per common channel, members gone from it: Kick/Part per hint; without a hint, an empty-reason Part if the user is
//!    still in `target.users` (a user gone from `target.users` without a hint is left to step 4);
//! 4. users gone from `target.users` that are still shown in a common channel: one `Quit` (hint reason, e.g. a merge's
//!    nick-collision kill; else the split reason ([`Netsplit`]) if the user's server is not visible, whether the user
//!    is still in the state (the window before the `Partition`) or a `Partition` removed it, or if a `Partition` among
//!    the events removed it from a visible server (a Hydra session cut off from its standby's side); else
//!    `Net merge`);
//! 5. nick changes of the client and of other users it still sees (members of a common channel in both views), ordered
//!    so no new nick equals a still-shown nick. A cycle among other users falls back to `SessionId` order (briefly two
//!    other users share a nick; never the client's nick). A cycle through the client's own rename, which no client could
//!    follow, is broken by a `Quit :Net merge` of the user holding the client's new nick; that user reappears under its
//!    new nick through the `Join`s (and status `Mode`) of step 7. Users the client no longer sees reappear under their
//!    new nick in steps 6-7. Then, per still-shown user: an account change (`Account`, as IRCu's `m_account`
//!    sends `ACCOUNT` before `hide_hostmask`), a displayed host or ident change (`HostChange`, rendered as `CHGHOST` or
//!    IRCu's `QUIT:Registered` and rejoin), a realname change (`Realname`, IRCv3 `SETNAME`), an away change
//!    (`Away`);
//! 6. channels joined: `SelfJoin`;
//! 7. per common channel: if the client's instance lost to an older one at a merge (the target's `created` is older)
//!    and had a topic, the server clears it first (ircu2 `m_burst.c` 353-359); `Join` for added members (`SessionId`
//!    order; a delayed `+D` member is not shown until revealed, so its reveal is this `Join`, and the client's own
//!    reveal is a `Join` of its own as IRCu's `RevealDelayedJoin` sends one to the whole channel), the `Mode`s: each
//!    change is the actor's of the mode event among the hints that made it ([`ModeHint`]), the rest the server's (a
//!    merge's wipe and burst, a voided change), sent first, then one line per actor; `Topic` if the text changed. The
//!    changes with a parameter are in the order ircu2's mode buffer queues them: an actor's as its event gave them,
//!    the limit and key first, then the bans, then the member changes (`mode_parse`); the server's removals before
//!    its additions, the limit and key, then the member changes, then the bans (`ms_burst`). The line's layout
//!    (flags first, `-` before `+`) is `render`'s.
//!
//! Lines before step 5 name every user, the client included, by its old nick; lines after it by its new nick.
//!
//! JOIN/KICK churn on heal is intended: when a heal rewrites history (an overridden channel, a
//! voided join, a lost nick), the client is told through ordinary lines (a server `KICK … :Net merge` and a `SelfJoin`,
//! members parting and rejoining, server `MODE`s for status) rather than a dedicated resync, so any client can follow.

use std::collections::{BTreeMap, BTreeSet};

use ircu3_core::event::{ChanFlag, Event, ModeChange, Payload, ServiceAct};
use ircu3_core::ids::{ServerId, SessionId};
use ircu3_core::merge::{KillReason, MergeOutcome};
use ircu3_core::p10::{P10Op, P10Source};
use ircu3_core::rules::casefold_rfc1459;
use ircu3_core::state::{ChannelModes, Membership, State, Topic};

use crate::view::{ShownChannel, ShownUser, ShownView};

/// Quit reason for a user hidden because their server is not visible.
pub const SPLIT_REASON: &str = "*.net *.split";
/// Reason for removals the event set does not explain (rewinds, voided joins).
pub const MERGE_REASON: &str = "Net merge";
/// Reason of the server's kick of a newer channel instance's member at a merge (ircu2 `m_burst.c` 317).
pub const NET_RIDER_REASON: &str = "Net Rider";

/// The `QUIT` reason of a user an operator killed, as IRCu's `do_kill` (`m_kill.c`): `Killed (<killer> (<reason>))`,
/// the killer being the HIS server name under `HIS_KILLWHO` (`killer` is whichever applies).
pub fn user_kill_reason(killer: &str, reason: &str) -> String {
    format!("Killed ({killer} ({reason}))")
}

/// The `QUIT` reason of a user a G-line removed, as IRCu's `do_gline` (`gline.c` 335): `G-lined (<reason>)`.
pub fn gline_reason(reason: &str) -> String {
    format!("G-lined ({reason})")
}

/// The `QUIT` reason of a user lost to a nick collision, as IRCu's `exit_client_msg` (ircu2 `m_nick.c`
/// 464, 493): `Killed (<HIS servername> (<reason>))`. A soft user a side killed during the split
/// ([`KillReason::Killed`]) reads the same, the HIS server name standing for the killer as under `HIS_KILLWHO`.
pub fn kill_reason(servername: &str, reason: &KillReason) -> String {
    format!("Killed ({servername} ({}))", reason.text())
}

/// How a split's `QUIT` reason names the servers (IRCu's `HIS_NETSPLIT`, ircu2 `s_misc.c` 476-484).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Netsplit<'a> {
    /// `*.net *.split` ([`SPLIT_REASON`]).
    Hidden,
    /// `<this server> <the user's server>`: IRCu names the uplink and the server that split off; in a mesh the
    /// client's own server stands for the uplink. A server missing from `names` falls back to [`SPLIT_REASON`].
    Named {
        local: &'a str,
        names: &'a BTreeMap<ServerId, String>,
    },
}

impl Netsplit<'_> {
    /// The `QUIT` reason of a user of `server` hidden or removed by a split.
    pub fn reason(&self, server: ServerId) -> String {
        match self {
            Netsplit::Hidden => SPLIT_REASON.to_string(),
            Netsplit::Named { local, names } => names
                .get(&server)
                .map_or_else(|| SPLIT_REASON.to_string(), |far| format!("{local} {far}")),
        }
    }
}

/// A removal reason and when it happened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReasonHint {
    pub reason: String,
    /// `Event::stamp.wall_ms`.
    pub at_ms: u64,
}

/// A kick: who kicked, why, when.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KickHint {
    /// `None`: a server (a Net Rider kick at a merge, a P10 server's or a service member's server's `KICK`).
    pub by: Option<SessionId>,
    pub reason: String,
    pub at_ms: u64,
}

/// The actor of a MODE or TOPIC event and when it happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActorHint {
    pub by: SessionId,
    pub at_ms: u64,
}

/// A channel mode event among the hints (`ChannelMode` `OperMode`/`ClearMode`): its actor and what it
/// changed. A shown mode change is the actor's only if one of these made it; the rest of a channel's mode diff (a
/// merge's wipe and burst, a voided change) is the server's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModeHint {
    pub actor: ActorHint,
    pub made: ModeMade,
    /// An operator's `OPMODE`/`CLEARMODE`: under `HIS_MODEWHO` its changes are the server's
    /// ([`Hints::hide_oper_modes`]).
    pub oper: bool,
}

/// What a [`ModeHint`]'s event changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModeMade {
    /// `ChannelMode`/`OperMode`: these changes.
    Changes(Vec<ModeChange>),
    /// `CLEARMODE` (only removes): every removal.
    Removals,
}

/// Reasons and actors from a set of events. Channel keys are `State::channels` keys (casefolded names). When several events share a key the last one in the
/// slice wins, except in `modes`, which keeps every mode event (each explains the changes it made).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Hints {
    /// `UserQuit` (and `ResumeExpire`) by session.
    pub quits: BTreeMap<SessionId, ReasonHint>,
    /// `ChannelPart` (and a P10 `L`) by (channel, session).
    pub parts: BTreeMap<(String, SessionId), ReasonHint>,
    /// A P10 `JOIN 0` by session: the user left every channel, with IRCu's reason ([`PART_ALL_REASON`]). A
    /// `parts` hint of the same channel comes first.
    ///
    /// [`PART_ALL_REASON`]: crate::commands::join::PART_ALL_REASON
    pub part_all: BTreeMap<SessionId, ReasonHint>,
    /// `ChannelKick` by (channel, target).
    pub kicks: BTreeMap<(String, SessionId), KickHint>,
    /// Channels a `BURST` reached (a P10 `B`, a service's `BurstJoin`), with its time: a member gone from one without
    /// another hint, and still a user, was kicked there as a Net Rider (`m_burst.c` 290-321), which its server shows
    /// as its own `KICK` (316-317).
    pub net_rides: BTreeMap<String, u64>,
    /// Channel mode events by channel, in event order.
    pub modes: BTreeMap<String, Vec<ModeHint>>,
    /// `ChannelTopic` actor by channel.
    pub topic_actor: BTreeMap<String, ActorHint>,
    /// Sessions a nick collision killed (in the log, at a P10 `NICK`, at a merge), with the reason
    /// ([`kill_reason`]); also in `quits`.
    pub kills: BTreeMap<SessionId, String>,
    /// The side of the last `Partition` among the events. A `Partition` may remove a Hydra
    /// session whose server is visible (its eligible standby is on a side that may hold quorum): such a user quits
    /// with the split reason, not `Net merge`.
    pub partition: Option<BTreeSet<ServerId>>,
    /// The servers of the `Netsplit`s among the events: their soft users left the state there. A Hydra session such
    /// an event removed while its standby kept it visible quits with the split reason, as after a `Partition`.
    pub netsplit: BTreeSet<ServerId>,
    /// `UserKill`s by target: the killer and the reason, made a quit reason by [`Hints::resolve_kills`].
    pub user_kills: BTreeMap<SessionId, (SessionId, ReasonHint)>,
    /// `GlineSet`s that activate a G-line (not BADCHAN), in event order: the G-line's key
    /// (`State::glines`) and reason. A user gone without another explanation while one is among the events quits
    /// with IRCu's `G-lined (<reason>)` ([`gline_reason`]): the G-line matching what the client was shown of the user,
    /// else the last one (its IP or real host is not in the view).
    pub glines: Vec<(String, ReasonHint)>,
    /// The border server of a P10 batch with a `SQUIT` among the events: a user of that server gone without
    /// another explanation split away with the P10 server ([`SPLIT_REASON`]).
    pub p10_split: Option<ServerId>,
}

impl Hints {
    /// Hints from `events` in insertion order. Other payloads are ignored.
    pub fn from_events(events: &[Event]) -> Hints {
        let mut hints = Hints::default();
        for ev in events {
            let at_ms = ev.stamp.wall_ms;
            match &ev.payload {
                // A held session's expiry (resume.md) quits like `UserQuit`.
                Payload::UserQuit { session, reason }
                | Payload::ResumeExpire { session, reason } => {
                    hints.quits.insert(
                        *session,
                        ReasonHint {
                            reason: reason.clone(),
                            at_ms,
                        },
                    );
                }
                Payload::ChannelPart {
                    session,
                    channel,
                    reason,
                } => {
                    hints.parts.insert(
                        (casefold_rfc1459(channel), *session),
                        ReasonHint {
                            reason: reason.clone(),
                            at_ms,
                        },
                    );
                }
                Payload::ChannelKick {
                    session,
                    channel,
                    target,
                    reason,
                } => {
                    hints.kicks.insert(
                        (casefold_rfc1459(channel), *target),
                        KickHint {
                            by: Some(*session),
                            reason: reason.clone(),
                            at_ms,
                        },
                    );
                }
                Payload::ChannelMode {
                    session,
                    channel,
                    changes,
                }
                | Payload::OperMode {
                    session,
                    channel,
                    changes,
                } => {
                    hints
                        .modes
                        .entry(casefold_rfc1459(channel))
                        .or_default()
                        .push(ModeHint {
                            actor: ActorHint {
                                by: *session,
                                at_ms,
                            },
                            made: ModeMade::Changes(changes.clone()),
                            oper: matches!(ev.payload, Payload::OperMode { .. }),
                        });
                }
                Payload::ClearMode {
                    session, channel, ..
                } => {
                    hints
                        .modes
                        .entry(casefold_rfc1459(channel))
                        .or_default()
                        .push(ModeHint {
                            actor: ActorHint {
                                by: *session,
                                at_ms,
                            },
                            made: ModeMade::Removals,
                            oper: true,
                        });
                }
                Payload::ChannelTopic {
                    session, channel, ..
                } => {
                    hints.topic_actor.insert(
                        casefold_rfc1459(channel),
                        ActorHint {
                            by: *session,
                            at_ms,
                        },
                    );
                }
                Payload::Partition { side, .. } => hints.partition = Some(side.clone()),
                Payload::Netsplit { servers } => hints.netsplit.extend(servers.iter().copied()),
                Payload::UserKill {
                    session,
                    target,
                    reason,
                } => {
                    hints.user_kills.insert(
                        *target,
                        (
                            *session,
                            ReasonHint {
                                reason: reason.clone(),
                                at_ms,
                            },
                        ),
                    );
                }
                Payload::P10Ops { ops } => hints.add_p10(ev, ops),
                Payload::ServiceAct { act, .. } => hints.add_service_act(at_ms, act),
                Payload::GlineSet {
                    mask,
                    reason,
                    active: Some(true) | None,
                    ..
                } if !mask.starts_with(['#', '&']) => {
                    hints.glines.push((
                        casefold_rfc1459(mask),
                        ReasonHint {
                            reason: reason.clone(),
                            at_ms,
                        },
                    ));
                }
                _ => {}
            }
        }
        hints
    }

    /// The actors and reasons of a P10 batch: P10 users' quits, parts, kicks, modes and topics, as the
    /// mesh events of the same kind; a server source is the server's. KILLs are `Server::applied_kills`'.
    fn add_p10(&mut self, ev: &Event, ops: &[P10Op]) {
        let at_ms = ev.stamp.wall_ms;
        let user = |by: &P10Source| match by {
            P10Source::User(s) => Some(*s),
            P10Source::Server(_) => None,
        };
        for op in ops {
            match op {
                P10Op::Quit { session, reason } => {
                    self.quits.insert(
                        *session,
                        ReasonHint {
                            reason: reason.clone(),
                            at_ms,
                        },
                    );
                }
                P10Op::Part {
                    session,
                    channel,
                    reason,
                } => {
                    self.parts.insert(
                        (casefold_rfc1459(channel), *session),
                        ReasonHint {
                            reason: reason.clone(),
                            at_ms,
                        },
                    );
                }
                P10Op::PartAll { session } => {
                    self.part_all.insert(
                        *session,
                        ReasonHint {
                            reason: crate::commands::join::PART_ALL_REASON.to_string(),
                            at_ms,
                        },
                    );
                }
                P10Op::Kick {
                    by,
                    channel,
                    target,
                    reason,
                } => {
                    self.kicks.insert(
                        (casefold_rfc1459(channel), *target),
                        KickHint {
                            by: user(by),
                            reason: reason.clone(),
                            at_ms,
                        },
                    );
                }
                P10Op::Mode {
                    by,
                    channel,
                    changes,
                    ..
                }
                | P10Op::OpMode {
                    by,
                    channel,
                    changes,
                } => {
                    if let Some(by) = user(by) {
                        self.modes
                            .entry(casefold_rfc1459(channel))
                            .or_default()
                            .push(ModeHint {
                                actor: ActorHint { by, at_ms },
                                made: ModeMade::Changes(changes.clone()),
                                oper: matches!(op, P10Op::OpMode { .. }),
                            });
                    }
                }
                P10Op::ClearMode { by, channel, .. } => {
                    if let Some(by) = user(by) {
                        self.modes
                            .entry(casefold_rfc1459(channel))
                            .or_default()
                            .push(ModeHint {
                                actor: ActorHint { by, at_ms },
                                made: ModeMade::Removals,
                                oper: true,
                            });
                    }
                }
                P10Op::Topic { by, channel, .. } => {
                    if let Some(by) = user(by) {
                        self.topic_actor
                            .insert(casefold_rfc1459(channel), ActorHint { by, at_ms });
                    }
                }
                P10Op::Burst { channel, .. } => {
                    self.net_rides.insert(casefold_rfc1459(channel), at_ms);
                }
                P10Op::Squit { .. } => self.p10_split = Some(ev.origin.server),
                _ => {}
            }
        }
    }

    /// The reasons of a service member's server-sourced act (`Payload::ServiceAct`): its `KICK` is the server's, its
    /// G-line quits whom it removes; its modes and topic are the server's without a hint. KILLs are
    /// `Server::applied_kills`'.
    fn add_service_act(&mut self, at_ms: u64, act: &ServiceAct) {
        match act {
            ServiceAct::Kick {
                channel,
                target,
                reason,
            } => {
                self.kicks.insert(
                    (casefold_rfc1459(channel), *target),
                    KickHint {
                        by: None,
                        reason: reason.clone(),
                        at_ms,
                    },
                );
            }
            ServiceAct::BurstJoin { channel, .. } => {
                self.net_rides.insert(casefold_rfc1459(channel), at_ms);
            }
            ServiceAct::Gline {
                mask,
                reason,
                active: Some(true) | None,
                ..
            } if !mask.starts_with(['#', '&']) => {
                self.glines.push((
                    casefold_rfc1459(mask),
                    ReasonHint {
                        reason: reason.clone(),
                        at_ms,
                    },
                ));
            }
            _ => {}
        }
    }

    /// IRCu's `HIS_MODEWHO`: an operator's `OPMODE`/`CLEARMODE` comes from the server (IRCu's `app_source = &his`
    /// for `MODEBUF_DEST_OPMODE`), so their changes are left to the server's line.
    pub fn hide_oper_modes(&mut self) {
        for hints in self.modes.values_mut() {
            hints.retain(|h| !h.oper);
        }
        self.modes.retain(|_, hints| !hints.is_empty());
    }

    /// Makes each `UserKill` the target's quit reason ([`user_kill_reason`]); `killer` names the killer as the client
    /// sees it (`HIS_KILLWHO`: the HIS server name). A quit hint already there (the same call's `UserQuit`) wins.
    pub fn resolve_kills(&mut self, killer: impl Fn(SessionId) -> String) {
        for (target, (by, hint)) in &self.user_kills {
            self.quits.entry(*target).or_insert_with(|| ReasonHint {
                reason: user_kill_reason(&killer(*by), &hint.reason),
                at_ms: hint.at_ms,
            });
        }
    }

    /// Adds what a `Merge` applied at `at_ms` tells clients beyond the state difference (split-semantics.md
    /// §4 "Client layer"): each nick-collision kill (and kill of a soft user) becomes the user's quit reason
    /// ([`kill_reason`] with `servername`, the HIS server name), each Net Rider a server `KICK #c nick :Net Rider`,
    /// each user a G-line removed at the merge quits with `G-lined (<reason>)` (`reasons` maps the G-line keys of
    /// `MergeOutcome::glined` to their reasons), and each soft user the merge removed otherwise
    /// (`MergeOutcome::soft_gone`) with the split reason ([`SPLIT_REASON`]).
    pub fn add_merge(&mut self, outcome: &MergeOutcome, at_ms: u64, servername: &str) {
        self.add_merge_glines(outcome, at_ms, &BTreeMap::new());
        self.add_merge_rest(outcome, at_ms, servername);
    }

    /// [`Hints::add_merge`] with the G-lines' reasons.
    pub fn add_merge_with_glines(
        &mut self,
        outcome: &MergeOutcome,
        at_ms: u64,
        servername: &str,
        reasons: &BTreeMap<String, String>,
    ) {
        self.add_merge_glines(outcome, at_ms, reasons);
        self.add_merge_rest(outcome, at_ms, servername);
    }

    fn add_merge_glines(
        &mut self,
        outcome: &MergeOutcome,
        at_ms: u64,
        reasons: &BTreeMap<String, String>,
    ) {
        for (session, key) in &outcome.glined {
            let reason = reasons.get(key).map_or(key.as_str(), String::as_str);
            self.quits.insert(
                *session,
                ReasonHint {
                    reason: gline_reason(reason),
                    at_ms,
                },
            );
        }
    }

    /// Adds the nick-collision kills `state` records (`State::nick_kills`: a claim in the log, a P10 `NICK`, a
    /// merge) of users it no longer holds: each becomes the user's quit reason ([`kill_reason`] with `servername`,
    /// the HIS server name) unless another hint explains the quit, and closes the user's own connection with IRCu's
    /// `436` ([`Hints::kills`]).
    pub fn add_nick_kills(&mut self, state: &State, at_ms: u64, servername: &str) {
        for kill in state.nick_kills.iter() {
            if state.users.contains_key(&kill.session) {
                continue;
            }
            let reason = kill_reason(servername, &kill.reason);
            self.quits
                .entry(kill.session)
                .or_insert_with(|| ReasonHint {
                    reason: reason.clone(),
                    at_ms,
                });
            self.kills.entry(kill.session).or_insert(reason);
        }
    }

    fn add_merge_rest(&mut self, outcome: &MergeOutcome, at_ms: u64, servername: &str) {
        for (session, reason) in &outcome.kills {
            let reason = kill_reason(servername, reason);
            self.quits.insert(
                *session,
                ReasonHint {
                    reason: reason.clone(),
                    at_ms,
                },
            );
            self.kills.insert(*session, reason);
        }
        // Users a side held soft that their own side had gone: that side's clients see them leave with the split.
        for session in &outcome.soft_gone {
            self.quits.entry(*session).or_insert_with(|| ReasonHint {
                reason: SPLIT_REASON.to_string(),
                at_ms,
            });
        }
        for (channel, session) in &outcome.net_riders {
            self.kicks.insert(
                (channel.clone(), *session),
                KickHint {
                    by: None,
                    reason: NET_RIDER_REASON.to_string(),
                    at_ms,
                },
            );
        }
    }
}

/// Inputs besides the two views.
#[derive(Debug, Clone, Copy)]
pub struct DiffCtx<'a> {
    /// Merged state the target was projected from; used for split detection and actors not in either view.
    pub state: &'a State,
    pub visible: &'a BTreeSet<ServerId>,
    pub hints: &'a Hints,
    /// Wall clock for lines without a hint.
    pub now_ms: u64,
    /// How split quits name the servers.
    pub split: Netsplit<'a>,
}

/// Source of a client line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Prefix {
    /// The client-facing server name.
    Server,
    User {
        nick: String,
        ident: String,
        /// The displayed host.
        host: String,
        /// The user's account, for the `account` tag of `account-tag` clients.
        account: Option<String>,
    },
}

impl Prefix {
    /// The prefix of a shown user.
    pub fn user(u: &ShownUser) -> Prefix {
        Prefix::User {
            nick: u.nick.clone(),
            ident: u.ident.clone(),
            host: u.host.clone(),
            account: u.account.clone(),
        }
    }

    /// A user prefix without an account (tests, and lines whose source has none).
    pub fn plain(nick: &str, ident: &str, host: &str) -> Prefix {
        Prefix::User {
            nick: nick.to_string(),
            ident: ident.to_string(),
            host: host.to_string(),
            account: None,
        }
    }
}

/// Derived channel modes (IRCu shows them; no client sets them).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DerivedMode {
    /// `+d` ([`ShownChannel::was_deljoins`]).
    WasDelJoins,
    /// `+z` ([`ShownChannel::tls_insecure`]).
    TlsInsecure,
}

/// One `353` entry of a `SelfJoin`: status and nick, with the ident and host `userhost-in-names` shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamesEntry {
    pub status: Membership,
    pub nick: String,
    pub ident: String,
    pub host: String,
}

/// One channel of a `HostChange` that a client without `chghost` sees the user rejoin, with its status there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejoin {
    pub channel: String,
    pub status: Membership,
}

/// One mode change as a client sees it (targets by nick).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShownModeChange {
    Flag {
        flag: ChanFlag,
        on: bool,
    },
    /// `-k` carries the old key, as IRCu.
    Key {
        key: String,
        on: bool,
    },
    /// `Some(n)` is `+l n`, `None` is `-l`.
    Limit(Option<u32>),
    Op {
        nick: String,
        on: bool,
    },
    Voice {
        nick: String,
        on: bool,
    },
    Ban {
        mask: String,
        on: bool,
    },
    Except {
        mask: String,
        on: bool,
    },
    /// `±d` / `±z`.
    Derived {
        mode: DerivedMode,
        on: bool,
    },
}

impl ShownModeChange {
    /// `+` (a removal is `-`; `+l n` is an addition, `-l` a removal).
    pub fn is_addition(&self) -> bool {
        match self {
            ShownModeChange::Flag { on, .. }
            | ShownModeChange::Key { on, .. }
            | ShownModeChange::Op { on, .. }
            | ShownModeChange::Voice { on, .. }
            | ShownModeChange::Ban { on, .. }
            | ShownModeChange::Except { on, .. }
            | ShownModeChange::Derived { on, .. } => *on,
            ShownModeChange::Limit(l) => l.is_some(),
        }
    }
}

/// One typed client line. `at_ms` is the hint's event stamp, else `DiffCtx::now_ms` (server-time).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientLine {
    Nick {
        who: Prefix,
        new_nick: String,
        at_ms: u64,
    },
    /// Another user's join (or the reveal of a delayed join). `account` and `realname` for `extended-join`; `away`
    /// is followed by an `AWAY` for `away-notify` clients (IRCu's `joinbuf_join`).
    Join {
        who: Prefix,
        channel: String,
        account: Option<String>,
        realname: String,
        away: Option<String>,
        at_ms: u64,
    },
    /// The client's own join: JOIN, 332/333 if a topic, 353…, 366. `who` is the client's own (new) prefix; its nick is
    /// the numeric target. `members` in `SessionId` order, the client included. `account` and `realname` are the
    /// client's own, for its `extended-join` JOIN.
    SelfJoin {
        who: Prefix,
        channel: String,
        /// For the 353 channel symbol (`=`, `*` for +p, `@` for +s).
        secret: bool,
        private: bool,
        topic: Option<Topic>,
        members: Vec<NamesEntry>,
        account: Option<String>,
        realname: String,
        at_ms: u64,
    },
    /// A user's account changed (`account-notify`: `ACCOUNT <account>|*`).
    Account {
        who: Prefix,
        account: Option<String>,
        at_ms: u64,
    },
    /// A user went away or came back (`away-notify`: `AWAY [:message]`).
    Away {
        who: Prefix,
        message: Option<String>,
        at_ms: u64,
    },
    /// A user's displayed ident or host changed (IRCu's `hide_hostmask`): `chghost` clients see `CHGHOST <ident>
    /// <host>` from `who` (the old prefix); others see `QUIT :Registered`, then per channel in `rejoin` the user's
    /// `JOIN` (extended, with `AWAY`) and the server's `MODE +o/+v` for its status. The client's own change (`me`)
    /// has no `QUIT` and no `MODE`, and `396` (`RPL_HOSTHIDDEN`) before the `JOIN`s.
    HostChange {
        who: Prefix,
        ident: String,
        host: String,
        me: bool,
        rejoin: Vec<Rejoin>,
        account: Option<String>,
        realname: String,
        away: Option<String>,
        at_ms: u64,
    },
    /// A user's realname changed (IRCv3 `setname`): `SETNAME:<realname>` from `who` to `setname`
    /// clients, the client itself included; nothing to others.
    Realname {
        who: Prefix,
        realname: String,
        at_ms: u64,
    },
    /// Empty `reason` renders without a reason parameter.
    Part {
        who: Prefix,
        channel: String,
        reason: String,
        at_ms: u64,
    },
    Kick {
        by: Prefix,
        channel: String,
        target: String,
        reason: String,
        at_ms: u64,
    },
    Quit {
        who: Prefix,
        reason: String,
        at_ms: u64,
    },
    /// Rendered as one or more MODE lines of at most 6 parameters each.
    Mode {
        by: Prefix,
        channel: String,
        changes: Vec<ShownModeChange>,
        at_ms: u64,
    },
    /// Empty `text` clears the topic.
    Topic {
        by: Prefix,
        channel: String,
        text: String,
        at_ms: u64,
    },
}

impl ClientLine {
    pub fn at_ms(&self) -> u64 {
        match self {
            ClientLine::Nick { at_ms, .. }
            | ClientLine::Join { at_ms, .. }
            | ClientLine::SelfJoin { at_ms, .. }
            | ClientLine::Part { at_ms, .. }
            | ClientLine::Kick { at_ms, .. }
            | ClientLine::Quit { at_ms, .. }
            | ClientLine::Mode { at_ms, .. }
            | ClientLine::Topic { at_ms, .. }
            | ClientLine::Account { at_ms, .. }
            | ClientLine::Away { at_ms, .. }
            | ClientLine::Realname { at_ms, .. }
            | ClientLine::HostChange { at_ms, .. } => *at_ms,
        }
    }
}

/// Lines taking a client from `shown` to `target` (both for the same `me`), in the fixed order of the module docs.
pub fn diff(shown: &ShownView, target: &ShownView, ctx: &DiffCtx) -> Vec<ClientLine> {
    let mut d = Differ {
        shown,
        target,
        ctx,
        rejoining: BTreeSet::new(),
        out: Vec::new(),
    };
    d.channels_left();
    let still_listed = d.members_gone();
    d.quits(&still_listed);
    d.nick_changes();
    d.user_changes();
    d.channels_joined();
    d.common_channel_changes();
    d.out
}

struct Differ<'a> {
    shown: &'a ShownView,
    target: &'a ShownView,
    ctx: &'a DiffCtx<'a>,
    /// Users quit in step 5 to break a rename cycle through the client's own nick; step 7 re-joins them.
    rejoining: BTreeSet<SessionId>,
    out: Vec<ClientLine>,
}

impl Differ<'_> {
    fn me(&self) -> SessionId {
        self.target.me
    }

    /// The client's own prefix after step 5.
    fn me_prefix(&self) -> Prefix {
        self.target
            .users
            .get(&self.me())
            .or_else(|| self.shown.users.get(&self.me()))
            .map_or(Prefix::Server, Prefix::user)
    }

    /// Prefix of `id` (the client included) before step 5: shown nick, else target, else state, else the server.
    fn old_prefix(&self, id: SessionId) -> Prefix {
        if let Some(u) = self
            .shown
            .users
            .get(&id)
            .or_else(|| self.target.users.get(&id))
        {
            return Prefix::user(u);
        }
        self.state_prefix(id)
    }

    /// Prefix of `id` after step 5: target nick, else the server (as the MODE/TOPIC actor rule).
    fn new_prefix(&self, id: SessionId) -> Prefix {
        self.target
            .users
            .get(&id)
            .map_or(Prefix::Server, Prefix::user)
    }

    fn state_prefix(&self, id: SessionId) -> Prefix {
        self.ctx.state.users.get(&id).map_or(Prefix::Server, |u| {
            Prefix::user(&crate::view::shown_user(
                u,
                &ircu3_core::rules::settings(self.ctx.state),
            ))
        })
    }

    fn old_nick(&self, id: SessionId) -> String {
        match self.old_prefix(id) {
            Prefix::User { nick, .. } => nick,
            Prefix::Server => String::new(),
        }
    }

    /// Kick/Part line for `id` leaving channel `key` if a hint explains it.
    fn hinted_removal(&self, key: &str, chan: &ShownChannel, id: SessionId) -> Option<ClientLine> {
        let hk = (key.to_string(), id);
        if let Some(k) = self.ctx.hints.kicks.get(&hk) {
            return Some(ClientLine::Kick {
                by: k.by.map_or(Prefix::Server, |by| self.old_prefix(by)),
                channel: chan.name.clone(),
                target: self.old_nick(id),
                reason: k.reason.clone(),
                at_ms: k.at_ms,
            });
        }
        let part = self.ctx.hints.parts.get(&hk);
        if let Some(p) = part.or_else(|| self.ctx.hints.part_all.get(&id)) {
            return Some(ClientLine::Part {
                who: self.old_prefix(id),
                channel: chan.name.clone(),
                reason: p.reason.clone(),
                at_ms: p.at_ms,
            });
        }
        self.ctx
            .hints
            .net_rides
            .get(key)
            .filter(|_| self.target.users.contains_key(&id))
            .map(|at_ms| ClientLine::Kick {
                by: Prefix::Server,
                channel: chan.name.clone(),
                target: self.old_nick(id),
                reason: NET_RIDER_REASON.to_string(),
                at_ms: *at_ms,
            })
    }

    /// Step 2.
    fn channels_left(&mut self) {
        let me = self.me();
        for (key, chan) in &self.shown.channels {
            if self.target.channels.contains_key(key) {
                continue;
            }
            let line = self
                .hinted_removal(key, chan, me)
                .unwrap_or_else(|| ClientLine::Kick {
                    by: Prefix::Server,
                    channel: chan.name.clone(),
                    target: self.old_nick(me),
                    reason: MERGE_REASON.to_string(),
                    at_ms: self.ctx.now_ms,
                });
            self.out.push(line);
        }
    }

    /// Step 3. Returns the users gone from `target.users` that are still listed in some common channel (no hint
    /// removed them there).
    fn members_gone(&mut self) -> BTreeSet<SessionId> {
        let mut still_listed = BTreeSet::new();
        for (key, old) in &self.shown.channels {
            let Some(new) = self.target.channels.get(key) else {
                continue;
            };
            for id in old.members.keys() {
                if new.members.contains_key(id) || *id == self.me() {
                    continue;
                }
                if let Some(line) = self.hinted_removal(key, old, *id) {
                    self.out.push(line);
                } else if self.target.users.contains_key(id) {
                    self.out.push(ClientLine::Part {
                        who: self.old_prefix(*id),
                        channel: old.name.clone(),
                        reason: String::new(),
                        at_ms: self.ctx.now_ms,
                    });
                } else {
                    still_listed.insert(*id);
                }
            }
        }
        still_listed
    }

    /// Step 4.
    fn quits(&mut self, still_listed: &BTreeSet<SessionId>) {
        for id in still_listed {
            // The user's server: from the state while the user is in it (a split not yet partitioned), else as shown
            // (a `Partition` removed the user before the client was told).
            let server = self
                .ctx
                .state
                .users
                .get(id)
                .map(|u| u.owner.server)
                .or_else(|| self.shown.users.get(id).and_then(|u| u.server));
            let (reason, at_ms) = if let Some(q) = self.ctx.hints.quits.get(id) {
                (q.reason.clone(), q.at_ms)
            } else if let Some(g) = self.glined(*id) {
                (gline_reason(&g.reason), g.at_ms)
            } else if let Some(server) = server.filter(|s| !self.ctx.visible.contains(s)) {
                (self.ctx.split.reason(server), self.ctx.now_ms)
            } else if server.is_some() && server == self.ctx.hints.p10_split {
                // Gone with a P10 server's SQUIT.
                (SPLIT_REASON.to_string(), self.ctx.now_ms)
            } else if let Some(side) = self
                .ctx
                .hints
                .partition
                .as_ref()
                .map(Some)
                .or_else(|| (!self.ctx.hints.netsplit.is_empty()).then_some(None))
                .filter(|_| !self.ctx.state.users.contains_key(id))
            {
                // A Hydra session a Partition or Netsplit removed on its own (visible) server: named after the lowest
                // server the Netsplit names, else the lowest the split left out (`absent_since` holds every one).
                let far = self.ctx.hints.netsplit.first().or_else(|| {
                    self.ctx
                        .state
                        .absent_since
                        .keys()
                        .find(|s| side.is_some_and(|side| !side.contains(s)))
                });
                let reason = match far {
                    Some(far) => self.ctx.split.reason(*far),
                    None => SPLIT_REASON.to_string(),
                };
                (reason, self.ctx.now_ms)
            } else {
                (MERGE_REASON.to_string(), self.ctx.now_ms)
            };
            self.out.push(ClientLine::Quit {
                who: self.old_prefix(*id),
                reason,
                at_ms,
            });
        }
    }

    /// The `GlineSet` among the events that explains `id`'s removal: `id` is gone from the state, from a visible
    /// server, and the G-line matches what the client was shown of it (else the last one).
    fn glined(&self, id: SessionId) -> Option<&ReasonHint> {
        if self.ctx.state.users.contains_key(&id) || self.ctx.hints.glines.is_empty() {
            return None;
        }
        let shown = self.shown.users.get(&id)?;
        if shown.server.is_some_and(|s| !self.ctx.visible.contains(&s)) {
            return None;
        }
        let matching = self.ctx.hints.glines.iter().rev().find(|(key, _)| {
            self.ctx
                .state
                .glines
                .get(key)
                .is_some_and(|g| shown_gline_match(g, shown))
        });
        matching
            .or_else(|| self.ctx.hints.glines.last())
            .map(|(_, h)| h)
    }

    /// Users the client still sees after steps 2-4: itself and members of a common channel in both views.
    fn still_shown(&self) -> BTreeSet<SessionId> {
        let mut still_shown = BTreeSet::from([self.me()]);
        for (key, old) in &self.shown.channels {
            if let Some(new) = self.target.channels.get(key) {
                still_shown.extend(old.members.keys().filter(|id| new.members.contains_key(id)));
            }
        }
        still_shown
    }

    /// Step 5, second part: account, host and away changes of still-shown users (and the client itself).
    fn user_changes(&mut self) {
        let me = self.me();
        for id in self.still_shown() {
            if self.rejoining.contains(&id) {
                continue;
            }
            let (Some(old), Some(new)) = (self.shown.users.get(&id), self.target.users.get(&id))
            else {
                continue;
            };
            let at_ms = self.ctx.now_ms;
            // Lines after the nick change carry the new nick; the account and host change one at a time.
            let mut cur = ShownUser {
                nick: new.nick.clone(),
                ..old.clone()
            };
            if old.account != new.account {
                self.out.push(ClientLine::Account {
                    who: Prefix::user(&cur),
                    account: new.account.clone(),
                    at_ms,
                });
                cur.account = new.account.clone();
            }
            if old.ident != new.ident || old.host != new.host {
                let rejoin = self
                    .target
                    .channels
                    .iter()
                    .filter(|(key, _)| {
                        self.shown
                            .channels
                            .get(*key)
                            .is_some_and(|o| o.members.contains_key(&id))
                    })
                    .filter_map(|(_, c)| {
                        // IRCu sends no JOIN for a delayed membership (only the client's own can be shown).
                        c.members.get(&id).filter(|m| !m.delayed).map(|m| Rejoin {
                            channel: c.name.clone(),
                            status: *m,
                        })
                    })
                    .collect();
                // The rejoin shows the away state as it was; an away change follows as its own line.
                self.out.push(ClientLine::HostChange {
                    who: Prefix::user(&cur),
                    ident: new.ident.clone(),
                    host: new.host.clone(),
                    me: id == me,
                    rejoin,
                    account: cur.account.clone(),
                    realname: new.realname.clone(),
                    away: cur.away.clone(),
                    at_ms,
                });
                cur.ident = new.ident.clone();
                cur.host = new.host.clone();
            }
            if old.realname != new.realname {
                self.out.push(ClientLine::Realname {
                    who: Prefix::user(&cur),
                    realname: new.realname.clone(),
                    at_ms,
                });
            }
            // IRCu sends `AWAY` to the common channels but not to the user itself (`m_away`, `butone`).
            if old.away != new.away && id != me {
                self.out.push(ClientLine::Away {
                    who: Prefix::user(&cur),
                    message: new.away.clone(),
                    at_ms,
                });
            }
        }
    }

    /// Step 5.
    fn nick_changes(&mut self) {
        let me = self.me();
        // Users the client still sees after steps 2-4: itself and members of a common channel in both views. Others
        // (only in channels left, or parted above) are unknown to the client until steps 6-7 show them under their
        // new nick.
        let still_shown = self.still_shown();
        // Folded nick -> holder, for every still-shown user.
        let mut held: BTreeMap<String, SessionId> = BTreeMap::new();
        let mut pending: Vec<(SessionId, &ShownUser, &ShownUser)> = Vec::new();
        for (id, old) in &self.shown.users {
            let Some(new) = self.target.users.get(id) else {
                continue;
            };
            if !still_shown.contains(id) {
                continue;
            }
            held.insert(casefold_rfc1459(&old.nick), *id);
            if old.nick != new.nick {
                pending.push((*id, old, new));
            }
        }
        while !pending.is_empty() {
            let holder = |nick: &str| held.get(&casefold_rfc1459(nick)).copied();
            let free = pending
                .iter()
                .position(|(id, _, new)| holder(&new.nick).is_none_or(|h| h == *id));
            // A cycle. Other users may briefly share a nick (`SessionId` order, pending is sorted), but nobody may
            // take the client's nick and the client may take nobody's.
            let fallback = || {
                pending
                    .iter()
                    .position(|(id, _, new)| *id != me && holder(&new.nick) != Some(me))
            };
            let Some(i) = free.or_else(fallback) else {
                // Every remaining rename is the client's own or onto it: quit the holder of the client's new nick.
                let Some(blocker) = pending
                    .iter()
                    .find(|(id, _, _)| *id == me)
                    .and_then(|(_, _, new)| holder(&new.nick))
                else {
                    // Only an inconsistent target (another user's new nick equal to the client's unchanged nick)
                    // gets here; fall back to `SessionId` order rather than loop.
                    self.rename(&mut held, pending.remove(0));
                    continue;
                };
                self.requeue(&mut held, &mut pending, blocker);
                continue;
            };
            let entry = pending.remove(i);
            self.rename(&mut held, entry);
        }
    }

    /// One NICK line of step 5, updating `held`.
    fn rename(
        &mut self,
        held: &mut BTreeMap<String, SessionId>,
        (id, old, new): (SessionId, &ShownUser, &ShownUser),
    ) {
        let old_key = casefold_rfc1459(&old.nick);
        if held.get(&old_key) == Some(&id) {
            held.remove(&old_key);
        }
        held.insert(casefold_rfc1459(&new.nick), id);
        self.out.push(ClientLine::Nick {
            who: Prefix::user(old),
            new_nick: new.nick.clone(),
            at_ms: self.ctx.now_ms,
        });
    }

    /// Breaks a rename cycle through the client's own nick: `id` quits under the nick it holds now (`Net merge`) and
    /// re-joins in step 7.
    fn requeue(
        &mut self,
        held: &mut BTreeMap<String, SessionId>,
        pending: &mut Vec<(SessionId, &ShownUser, &ShownUser)>,
        id: SessionId,
    ) {
        let Some(key) = held.iter().find(|(_, h)| **h == id).map(|(k, _)| k.clone()) else {
            return;
        };
        held.remove(&key);
        // A user still pending holds its old nick; one already renamed (only with an inconsistent target) its new one.
        let who = if pending.iter().any(|(p, _, _)| *p == id) {
            self.old_prefix(id)
        } else {
            self.new_prefix(id)
        };
        pending.retain(|(p, _, _)| *p != id);
        self.out.push(ClientLine::Quit {
            who,
            reason: MERGE_REASON.to_string(),
            at_ms: self.ctx.now_ms,
        });
        self.rejoining.insert(id);
    }

    /// Step 6.
    fn channels_joined(&mut self) {
        for (key, chan) in &self.target.channels {
            if self.shown.channels.contains_key(key) {
                continue;
            }
            let members = chan
                .members
                .iter()
                .filter_map(|(id, m)| {
                    self.target.users.get(id).map(|u| NamesEntry {
                        status: *m,
                        nick: u.nick.clone(),
                        ident: u.ident.clone(),
                        host: u.host.clone(),
                    })
                })
                .collect();
            let me = self.target.users.get(&self.me());
            self.out.push(ClientLine::SelfJoin {
                who: self.me_prefix(),
                channel: chan.name.clone(),
                secret: chan.modes.secret,
                private: chan.modes.private,
                topic: chan.topic.clone(),
                members,
                account: me.and_then(|u| u.account.clone()),
                realname: me.map(|u| u.realname.clone()).unwrap_or_default(),
                at_ms: self.ctx.now_ms,
            });
        }
    }

    /// Step 7.
    fn common_channel_changes(&mut self) {
        for (key, new) in &self.target.channels {
            let Some(old) = self.shown.channels.get(key) else {
                continue;
            };
            let mut old_text = old.topic.as_ref().map(|t| t.text.as_str());
            let new_text = new.topic.as_ref().map(|t| t.text.as_str());
            // The client's instance lost to an older one at a merge: IRCu clears its topic before the burst's joins.
            // From rules version 2 instances of the same second tie instead (`rules::CHANNEL_TS_SECONDS_RULES`) and
            // the topic only changes.
            let lost = if ircu3_core::rules::channel_ts_in_seconds(self.ctx.state.rules_version) {
                ircu3_core::p10::strict::ts_of(new.created)
                    < ircu3_core::p10::strict::ts_of(old.created)
            } else {
                new.created < old.created
            };
            if lost && old_text.is_some() && old_text != new_text {
                self.out.push(ClientLine::Topic {
                    by: Prefix::Server,
                    channel: new.name.clone(),
                    text: String::new(),
                    at_ms: self.ctx.now_ms,
                });
                old_text = None;
            }
            for (id, m) in &new.members {
                // The client's own reveal (IRCu's `RevealDelayedJoin` sends the JOIN to the whole channel).
                let revealed = *id == self.me()
                    && !m.delayed
                    && old.members.get(id).is_some_and(|o| o.delayed);
                if !old.members.contains_key(id) || self.rejoining.contains(id) || revealed {
                    let user = self.target.users.get(id);
                    self.out.push(ClientLine::Join {
                        who: self.new_prefix(*id),
                        channel: new.name.clone(),
                        account: user.and_then(|u| u.account.clone()),
                        realname: user.map(|u| u.realname.clone()).unwrap_or_default(),
                        away: user.and_then(|u| u.away.clone()),
                        at_ms: self.ctx.now_ms,
                    });
                }
            }
            let changes = self.mode_changes(old, new);
            self.attributed_modes(key, &new.name, changes);
            // IRCu's `do_settopic` (`m_topic.c`): a topic equal to the old one but for case (`ircd_strncmp`) is not
            // sent to the channel; the setter alone gets it back (with the new text) when its topic was applied.
            let actor = self.ctx.hints.topic_actor.get(key);
            let fold = |t: Option<&str>| casefold_rfc1459(t.unwrap_or_default());
            let echo = actor.is_some_and(|a| a.by == self.me()) && old.topic != new.topic;
            if fold(old_text) != fold(new_text) || echo {
                let (by, at_ms) = self.actor(actor);
                self.out.push(ClientLine::Topic {
                    by,
                    channel: new.name.clone(),
                    text: new_text.unwrap_or_default().to_string(),
                    at_ms,
                });
            }
        }
    }

    /// Step 7's `Mode` lines for `changes` of channel `key`. A change is the actor's of the last mode event among the
    /// hints that made it ([`ModeHint`]); the others (a merge's wipe and burst, a voided change) are the server's,
    /// sent first, all removals before all additions as IRCu's mode buffer. Then one line per actor in the order of
    /// its last event, its changes in the order its events queued them (module docs).
    fn attributed_modes(&mut self, key: &str, channel: &str, changes: Vec<ShownModeChange>) {
        if changes.is_empty() {
            return;
        }
        let hints = self.ctx.hints.modes.get(key).map_or(&[][..], Vec::as_slice);
        let mut owners: Vec<Option<usize>> = changes
            .iter()
            .map(|c| hints.iter().rposition(|h| self.made(h, c)))
            .collect();
        // Changes a client applies together stay on one line, the addition's: a replaced key (`-k old +k new`), `Z`
        // and the derived `z`, `D` and `d`, `s` and `p`. Split, a later line's removal could undo an earlier addition.
        for unit in 0..4 {
            let members: Vec<usize> = (0..changes.len())
                .filter(|&i| mode_unit(&changes[i]) == Some(unit))
                .collect();
            let lead = members
                .iter()
                .find(|&&i| changes[i].is_addition())
                .or(members.first());
            if let Some(&lead) = lead {
                for &i in &members {
                    owners[i] = owners[lead];
                }
            }
        }
        let mut server = Vec::new();
        // (actor, index of its last event that made one of its changes, (change, where its event queued it))
        type Queued = (ShownModeChange, (usize, u8, usize));
        let mut actors: Vec<(SessionId, usize, Vec<Queued>)> = Vec::new();
        for (change, owner) in changes.into_iter().zip(owners) {
            let Some(i) = owner else {
                server.push(change);
                continue;
            };
            let by = hints[i].actor.by;
            let at = (
                i,
                user_param_rank(&change),
                self.position(&hints[i], &change),
            );
            match actors.iter_mut().find(|a| a.0 == by) {
                Some(a) => {
                    a.1 = a.1.max(i);
                    a.2.push((change, at));
                }
                None => actors.push((by, i, vec![(change, at)])),
            }
        }
        if !server.is_empty() {
            server.sort_by_key(|c| (c.is_addition(), burst_param_rank(c)));
            self.out.push(ClientLine::Mode {
                by: Prefix::Server,
                channel: channel.to_string(),
                changes: server,
                at_ms: self.ctx.now_ms,
            });
        }
        actors.sort_by_key(|a| a.1);
        for (_, last, mut changes) in actors {
            changes.sort_by_key(|c| c.1);
            let changes = changes.into_iter().map(|c| c.0).collect();
            let (by, at_ms) = self.actor(Some(&hints[last].actor));
            self.out.push(ClientLine::Mode {
                by,
                channel: channel.to_string(),
                changes,
                at_ms,
            });
        }
    }

    /// Whether `hint`'s event made the shown `change`: its own change, or what applying it implies (`+s` clears `+p`
    /// and back, `+k` replaces a key, `±D`/`±Z` change the derived `d`/`z`).
    fn made(&self, hint: &ModeHint, change: &ShownModeChange) -> bool {
        match &hint.made {
            ModeMade::Removals => !change.is_addition(),
            ModeMade::Changes(made) => made.iter().any(|m| self.made_by(m, change)),
        }
    }

    /// Where in `hint`'s event the change that made `change` is (its end if none of them, a `CLEARMODE`'s removals):
    /// the order the event's command gave its changes in.
    fn position(&self, hint: &ModeHint, change: &ShownModeChange) -> usize {
        match &hint.made {
            ModeMade::Removals => usize::MAX,
            ModeMade::Changes(made) => made
                .iter()
                .position(|m| self.made_by(m, change))
                .unwrap_or(usize::MAX),
        }
    }

    /// Whether the event change `m` made the shown `change` ([`Differ::made`]).
    fn made_by(&self, m: &ModeChange, change: &ShownModeChange) -> bool {
        let nick_is =
            |id: &SessionId, nick: &str| self.target.users.get(id).is_some_and(|u| u.nick == nick);
        match (m, change) {
            (ModeChange::Flag { flag, on }, ShownModeChange::Flag { flag: f, on: o }) => {
                (flag == f && on == o)
                    || (*on
                        && !*o
                        && matches!(
                            (flag, f),
                            (ChanFlag::Secret, ChanFlag::Private)
                                | (ChanFlag::Private, ChanFlag::Secret)
                        ))
            }
            (ModeChange::Flag { flag, .. }, ShownModeChange::Derived { mode, .. }) => matches!(
                (flag, mode),
                (ChanFlag::DelJoins, DerivedMode::WasDelJoins)
                    | (ChanFlag::TlsOnly, DerivedMode::TlsInsecure)
            ),
            (ModeChange::Key(k), ShownModeChange::Key { on, .. }) => k.is_some() || !*on,
            (ModeChange::Limit(l), ShownModeChange::Limit(s)) => l.is_some() == s.is_some(),
            (ModeChange::Op { target, on }, ShownModeChange::Op { nick, on: o })
            | (ModeChange::Voice { target, on }, ShownModeChange::Voice { nick, on: o }) => {
                on == o && nick_is(target, nick)
            }
            (ModeChange::Ban { mask, on }, ShownModeChange::Ban { mask: s, on: o })
            | (ModeChange::Except { mask, on }, ShownModeChange::Except { mask: s, on: o }) => {
                on == o && casefold_rfc1459(mask) == casefold_rfc1459(s)
            }
            _ => false,
        }
    }

    /// Hinted actor if in `target.users` (or, for an operator's `OPMODE`/`CLEARMODE` from outside the channel, in the
    /// state), else the server.
    fn actor(&self, hint: Option<&ActorHint>) -> (Prefix, u64) {
        match hint {
            Some(h) => match self.new_prefix(h.by) {
                Prefix::Server => (self.state_prefix(h.by), h.at_ms),
                p => (p, h.at_ms),
            },
            None => (Prefix::Server, self.ctx.now_ms),
        }
    }

    fn mode_changes(&self, old: &ShownChannel, new: &ShownChannel) -> Vec<ShownModeChange> {
        let mut out = Vec::new();
        for (id, m) in &new.members {
            let Some(nick) = self.target.users.get(id).map(|u| u.nick.clone()) else {
                continue;
            };
            let before = if self.rejoining.contains(id) {
                Membership::default()
            } else {
                old.members.get(id).copied().unwrap_or_default()
            };
            if before.op != m.op {
                out.push(ShownModeChange::Op {
                    nick: nick.clone(),
                    on: m.op,
                });
            }
            if before.voice != m.voice {
                out.push(ShownModeChange::Voice { nick, on: m.voice });
            }
        }
        flag_changes(old, new, &mut out);
        // The old key, then the limit and the new key in a burst's order (`+lk`, ircu2 `channel_modes`).
        let key_changed = old.modes.key != new.modes.key;
        if key_changed && let Some(k) = &old.modes.key {
            out.push(ShownModeChange::Key {
                key: k.clone(),
                on: false,
            });
        }
        if old.modes.limit != new.modes.limit {
            out.push(ShownModeChange::Limit(new.modes.limit));
        }
        if key_changed && let Some(k) = &new.modes.key {
            out.push(ShownModeChange::Key {
                key: k.clone(),
                on: true,
            });
        }
        list_changes(&old.bans, &new.bans, &mut out, |mask, on| {
            ShownModeChange::Ban { mask, on }
        });
        list_changes(&old.excepts, &new.excepts, &mut out, |mask, on| {
            ShownModeChange::Except { mask, on }
        });
        out
    }
}

/// Where a user's `MODE` (or `OPMODE`, `CLEARMODE`) queues a change in ircu2's mode buffer, which sends the parameter
/// changes in the order queued: the limit and key while the command is parsed, then the bans (`mode_process_bans`),
/// then the member changes (`mode_process_clients`) (`channel.c` 3594-3617, `m_clearmode.c` 159-214). The boolean
/// flags and `-l` take no parameter: their place is fixed by the mode line's layout (`render::mode_lines`).
fn user_param_rank(change: &ShownModeChange) -> u8 {
    match change {
        ShownModeChange::Ban { .. } | ShownModeChange::Except { .. } => 1,
        ShownModeChange::Op { .. } | ShownModeChange::Voice { .. } => 2,
        _ => 0,
    }
}

/// [`user_param_rank`] for a server's mode change (a merge's wipe and burst): ircu2's `ms_burst` queues the limit and
/// key of the burst's mode string first, then the members' `+o`/`+v` (or the wiped `-o`/`-v`), then the bans
/// (`m_burst.c` 370-628).
fn burst_param_rank(change: &ShownModeChange) -> u8 {
    match change {
        ShownModeChange::Op { .. } | ShownModeChange::Voice { .. } => 1,
        ShownModeChange::Ban { .. } | ShownModeChange::Except { .. } => 2,
        _ => 0,
    }
}

/// The changes a client applies together ([`Differ::attributed_modes`] keeps each unit on one line): 0 the key, 1
/// `Z`/`z`, 2 `D`/`d`, 3 `s`/`p`.
fn mode_unit(change: &ShownModeChange) -> Option<u8> {
    match change {
        ShownModeChange::Key { .. } => Some(0),
        ShownModeChange::Flag {
            flag: ChanFlag::TlsOnly,
            ..
        }
        | ShownModeChange::Derived {
            mode: DerivedMode::TlsInsecure,
            ..
        } => Some(1),
        ShownModeChange::Flag {
            flag: ChanFlag::DelJoins,
            ..
        }
        | ShownModeChange::Derived {
            mode: DerivedMode::WasDelJoins,
            ..
        } => Some(2),
        ShownModeChange::Flag {
            flag: ChanFlag::Secret | ChanFlag::Private,
            ..
        } => Some(3),
        _ => None,
    }
}

/// Boolean mode flags in `ChanFlag` declaration order: IRCu's `imntsp`, then the flags `rDRcCuMZ`. Only an iteration
/// order: MODE lines and `324` write them in IRCu's orders (`render::mode_lines`, `render::channel_modes`).
pub const FLAG_ORDER: [ChanFlag; 14] = [
    ChanFlag::InviteOnly,
    ChanFlag::Moderated,
    ChanFlag::NoExternal,
    ChanFlag::TopicOps,
    ChanFlag::Secret,
    ChanFlag::Private,
    ChanFlag::RegOnly,
    ChanFlag::DelJoins,
    ChanFlag::Registered,
    ChanFlag::NoColour,
    ChanFlag::NoCtcp,
    ChanFlag::NoPartMsgs,
    ChanFlag::ModerateNoReg,
    ChanFlag::TlsOnly,
];

/// Current value of `flag` in `modes`.
pub fn flag_value(modes: &ChannelModes, flag: ChanFlag) -> bool {
    match flag {
        ChanFlag::InviteOnly => modes.invite_only,
        ChanFlag::Moderated => modes.moderated,
        ChanFlag::NoExternal => modes.no_external,
        ChanFlag::TopicOps => modes.topic_ops,
        ChanFlag::Secret => modes.secret,
        ChanFlag::Private => modes.private,
        ChanFlag::RegOnly => modes.reg_only,
        ChanFlag::DelJoins => modes.del_joins,
        ChanFlag::Registered => modes.registered,
        ChanFlag::NoColour => modes.no_colour,
        ChanFlag::NoCtcp => modes.no_ctcp,
        ChanFlag::NoPartMsgs => modes.no_part_msgs,
        ChanFlag::ModerateNoReg => modes.moderate_noreg,
        ChanFlag::TlsOnly => modes.tls_only,
    }
}

/// Whether `chan` shows `flag`: `+Z` shows as `+z` while some member is not on TLS ([`ShownChannel::tls_insecure`]).
pub fn shown_flag(chan: &ShownChannel, flag: ChanFlag) -> bool {
    match flag {
        ChanFlag::TlsOnly => chan.modes.tls_only && !chan.tls_insecure,
        _ => flag_value(&chan.modes, flag),
    }
}

/// Whether `chan` shows the derived `mode`.
pub fn shown_derived(chan: &ShownChannel, mode: DerivedMode) -> bool {
    match mode {
        DerivedMode::WasDelJoins => chan.was_deljoins,
        DerivedMode::TlsInsecure => chan.modes.tls_only && chan.tls_insecure,
    }
}

/// Flag changes, then derived ones; removals of `Z`/`z` before additions (IRCu's `-Z+z` and `-z+Z`).
fn flag_changes(old: &ShownChannel, new: &ShownChannel, out: &mut Vec<ShownModeChange>) {
    for flag in FLAG_ORDER {
        let on = shown_flag(new, flag);
        if shown_flag(old, flag) != on {
            out.push(ShownModeChange::Flag { flag, on });
        }
    }
    for mode in [DerivedMode::WasDelJoins, DerivedMode::TlsInsecure] {
        let on = shown_derived(new, mode);
        if shown_derived(old, mode) != on {
            let change = ShownModeChange::Derived { mode, on };
            // `-z` goes before `+Z`, `-Z` before `+z`.
            match change {
                ShownModeChange::Derived {
                    mode: DerivedMode::TlsInsecure,
                    on: false,
                } => {
                    let at = out
                        .iter()
                        .position(|c| {
                            matches!(
                                c,
                                ShownModeChange::Flag {
                                    flag: ChanFlag::TlsOnly,
                                    on: true
                                }
                            )
                        })
                        .unwrap_or(out.len());
                    out.insert(at, change);
                }
                _ => out.push(change),
            }
        }
    }
}

/// A G-line against what a client was shown of a user (ident, displayed host, realname): IRCu's `gline_find` on the
/// host part without the IP mask (the view has no address).
fn shown_gline_match(g: &ircu3_core::state::Gline, u: &ShownUser) -> bool {
    use ircu3_core::rules::mask_matches_folded;
    if g.badchan {
        return false;
    }
    if g.realname {
        let mask = g.user.get(2..).unwrap_or_default();
        return mask_matches_folded(&casefold_rfc1459(mask), &casefold_rfc1459(&u.realname));
    }
    mask_matches_folded(&casefold_rfc1459(&g.user), &casefold_rfc1459(&u.ident))
        && g.host
            .as_ref()
            .is_some_and(|h| mask_matches_folded(&casefold_rfc1459(h), &casefold_rfc1459(&u.host)))
}

/// Removals, then additions, each in mask order.
fn list_changes(
    old: &BTreeSet<String>,
    new: &BTreeSet<String>,
    out: &mut Vec<ShownModeChange>,
    make: impl Fn(String, bool) -> ShownModeChange,
) {
    out.extend(old.difference(new).map(|m| make(m.clone(), false)));
    out.extend(new.difference(old).map(|m| make(m.clone(), true)));
}

#[cfg(test)]
mod tests;
