//! The P10 border end to end, without I/O: peer lines -> `Translator` (and the `Mirror`) -> core's `P10Op`s applied
//! to a `State` from the border member -> `project` (with `State::p10` as `Foreign`) -> `diff`. The mesh
//! state and the mirror (the peer's view) must agree after every step: the mesh's apply and the mirror decide nick
//! collisions with the same function (core's `strict::nick_collision`), and what one side wiped or merged
//! in a BURST the other did too, so the diff that follows is empty.

use std::collections::BTreeSet;

use ircu3_core::apply::apply;
use ircu3_core::event::{ChanFlag, Event, ModeChange, Payload};
use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{Generation, Incarnation, OriginId, ServerId, SessionId};
use ircu3_core::netconfig::{NetConfig, NetMember, NetRole};
use ircu3_core::p10::P10Config;
use ircu3_core::rules::{self, casefold_rfc1459};
use ircu3_core::state::{State, UserModes};
use ircu3_p10::NetworkFeatures;
use ircu3_p10::base64::{ClientNumeric, ServerNumeric};
use ircu3_p10::diff::{self, Hints};
use ircu3_p10::mirror::Mirror;
use ircu3_p10::numnick::NumnickTable;
use ircu3_p10::parse::{parse_server, parse_unregistered};
use ircu3_p10::project::{ProjectOpts, Target, project, project_scoped};
use ircu3_p10::render::to_wire;
use ircu3_p10::scope::DiffScope;
use ircu3_p10::translate::{Inbound, SessionAlloc, Translator};

/// Wall clock at the start (seconds).
const T: u64 = 1_800_000_000;
/// The border member and a second member that hosts mesh users.
const BORDER: u32 = 1;
const MEMBER: u32 = 2;
/// Mesh sessions.
const ALICE: SessionId = SessionId(1);
const BOB: SessionId = SessionId(2);

fn sn(s: &str) -> ServerNumeric {
    ServerNumeric::parse(s).expect("server numeric")
}

fn network() -> NetConfig {
    NetConfig {
        version: 1,
        name: "net".into(),
        admin_key: [0; 32],
        members: (1..=3)
            .map(|id| NetMember {
                id: ServerId(id),
                name: format!("s{id}"),
                role: NetRole::Hub,
                votes: 1,
                address: None,
                cert_sha256: vec!["ab".repeat(32)],
                key_sha256: Vec::new(),
                client_address: None,
            })
            .collect(),
        links: vec![],
        features: Default::default(),
        limits: Default::default(),
        quorum: Default::default(),
        settings: Default::default(),
        nick_jupes: Vec::new(),
        oper_classes: ircu3_core::oper::default_oper_classes(),
        p10: Some(Box::new(P10Config {
            name: "mesh.example.net".into(),
            numeric: sn("AB").core(),
            description: "the mesh".into(),
            gateway: "s1".into(),
            oper_class: "oper".into(),
            uworld: vec!["services.example.net".into()],
            servers: Vec::new(),
            uplinks: vec!["services.example.net".into()],
            network_features: false,
            network_time: false,
        })),
        registration_checks: Vec::new(),
        sline: None,
        services: Vec::new(),
    }
}

/// Sessions 100, 101,... for P10 users (the border's `derive_session_id` in).
struct Counter(u128);

impl SessionAlloc for Counter {
    fn new_session(&mut self) -> SessionId {
        self.0 += 1;
        SessionId(99 + self.0)
    }
}

/// The mesh (`state`) and the border's P10 side (mirror, numerics, translator) on one virtual clock.
struct Border {
    state: State,
    mirror: Mirror,
    numnicks: NumnickTable,
    tr: Translator,
    alloc: Counter,
    /// Milliseconds; every event advances it.
    clock: u64,
    /// Every event is followed by a check of the state's P10 invariants (off for measurements: it is O(state)).
    checked: bool,
}

impl Border {
    fn new() -> Border {
        Border {
            state: State {
                network: Some(network()),
                ..State::new()
            },
            mirror: Mirror::new(sn("AB"), "mesh.example.net"),
            numnicks: NumnickTable::new(),
            tr: Translator::new(),
            alloc: Counter(0),
            clock: T * 1000,
            checked: true,
        }
    }

    fn event(&mut self, server: u32, session: Option<SessionId>, payload: Payload) {
        self.clock += 10;
        let stamp = Stamp {
            wall_ms: self.clock,
            counter: 0,
            server: ServerId(server),
            incarnation: Incarnation(1),
        };
        let e = Event {
            origin: OriginId {
                server: ServerId(server),
                incarnation: Incarnation(1),
            },
            seq: self.clock,
            stamp,
            session: session.map(|s| (s, Generation(0))),
            payload,
        };
        apply(&mut self.state, &e);
        if self.checked {
            assert_eq!(self.state.p10_invariants(), Ok(()), "after {e:?}");
        }
    }

    /// A mesh event of `sid` on the second member.
    fn mesh(&mut self, sid: SessionId, payload: Payload) {
        self.event(MEMBER, Some(sid), payload);
    }

    /// A mesh user `nick` (user `ident`, IP `ip`) introduced `ago` seconds before the clock.
    fn mesh_user(&mut self, sid: SessionId, nick: &str, ident: &str, ip: &str, ago: u64) {
        let clock = self.clock;
        self.clock -= ago * 1000;
        self.mesh(
            sid,
            Payload::UserIntroduce {
                account_id: 0,
                account_flags: 0,
                session: sid,
                nick: nick.into(),
                ident: ident.into(),
                host: format!("{ident}.mesh.example"),
                ip: ip.into(),
                realname: "mesh user".into(),
                account: None,
                umodes: UserModes::default(),
                tls: false,
                invisible: false,
            },
        );
        self.clock = clock;
    }

    /// One line from the peer: translated (applied to the mirror), its ops applied by the border as one batch.
    fn peer(&mut self, line: &str) -> Inbound {
        let m = if line.starts_with("SERVER ") {
            parse_unregistered(line.as_bytes())
        } else {
            parse_server(line.as_bytes())
        }
        .unwrap_or_else(|e| panic!("{line}: {e:?}"));
        let now = self.clock / 1000;
        let inbound = self
            .tr
            .translate(&mut self.mirror, &self.numnicks, &mut self.alloc, &m, now);
        if !inbound.ops.is_empty() {
            self.event(
                BORDER,
                None,
                Payload::P10Ops {
                    ops: inbound.ops.clone(),
                },
            );
        }
        inbound
    }

    fn project(&mut self) -> Target {
        project(
            &self.state,
            &self.state.p10,
            &ProjectOpts::default(),
            self.clock,
        )
    }

    /// Our BURST to the peer (applied to the mirror).
    fn burst(&mut self) -> Vec<String> {
        let target = self.project();
        let lines = diff::burst(&mut self.mirror, &target, self.clock / 1000);
        self.numnicks.advance(&target, self.clock / 1000);
        lines.iter().map(|m| to_wire(m).expect("render")).collect()
    }

    /// The steady-state diff to the peer (applied to the mirror).
    fn diff(&mut self) -> Vec<String> {
        let target = self.project();
        let lines = diff::diff(
            &mut self.mirror,
            &target,
            &Hints::default(),
            &self.numnicks,
            &self.state.p10,
            self.clock / 1000,
        );
        self.numnicks.advance(&target, self.clock / 1000);
        lines.iter().map(|m| to_wire(m).expect("render")).collect()
    }

    /// One change as the border's outbound steps it (`crates/irc` `border.rs`): a scope of `users` and `channels`
    /// recorded before `change`, closed after it with `hints`, then the scoped projection and diff. The lines (applied
    /// to the mirror) must equal those of a whole diff, on a copy of the mirror; they are returned.
    fn step(
        &mut self,
        users: &[SessionId],
        channels: &[&str],
        hints: &Hints,
        change: impl FnOnce(&mut Border),
    ) -> Vec<String> {
        let mut scope = DiffScope::new();
        scope.users.extend(users.iter().copied());
        scope
            .channels
            .extend(channels.iter().map(|c| casefold_rfc1459(c)));
        scope.note_before(&self.state, &self.state.p10);
        change(self);
        scope.close(&self.state, &self.state.p10, hints);
        scope.close_for(&self.mirror, &self.numnicks, &self.state, &self.state.p10);
        let now = self.clock / 1000;
        let mut whole_mirror = self.mirror.clone();
        let whole_target = self.project();
        let whole = diff::diff(
            &mut whole_mirror,
            &whole_target,
            hints,
            &self.numnicks,
            &self.state.p10,
            now,
        );
        let target = project_scoped(
            &self.state,
            &self.state.p10,
            &ProjectOpts::default(),
            &scope,
        );
        let lines = diff::diff_scoped(
            &mut self.mirror,
            &target,
            Some(&scope),
            hints,
            &self.numnicks,
            &self.state.p10,
            now,
            NetworkFeatures::default(),
        );
        self.numnicks.advance_scoped(&target, &scope.users, now);
        let wires = |lines: &[ircu3_p10::parse::Message]| -> Vec<String> {
            lines.iter().map(|m| to_wire(m).expect("render")).collect()
        };
        assert_eq!(wires(&lines), wires(&whole), "scoped and whole diffs");
        assert_eq!(self.mirror, whole_mirror, "the peer's view after both");
        wires(&lines)
    }

    /// Who holds each nick, on the mesh and in the peer's view: the same numerics (ours from the numnick table,
    /// P10 users' from `State::p10`).
    fn assert_users_agree(&self) {
        let mesh: BTreeSet<(String, ClientNumeric)> = self
            .state
            .users
            .iter()
            .map(|(sid, u)| {
                let n = match self.state.p10.user(*sid) {
                    Some(f) => ClientNumeric::from_core(f.server, f.numeric).expect("numeric"),
                    None => self.numnicks.get(*sid).expect("introduced to the peer"),
                };
                (casefold_rfc1459(&u.nick), n)
            })
            .collect();
        let peer: BTreeSet<(String, ClientNumeric)> = self
            .mirror
            .users
            .iter()
            .map(|(n, u)| (casefold_rfc1459(&u.nick), *n))
            .collect();
        assert_eq!(mesh, peer, "mesh and peer disagree on users");
    }

    /// The peer links: SERVER (unregistered) and its end of burst come later.
    fn link(&mut self) {
        let i = self.peer("SERVER hub.example.net 1 1799990000 1800000000 J10 AF]]] +h6 :hub");
        assert_eq!(i.dropped, None);
        assert_eq!(self.state.p10.servers.len(), 1, "the peer is linked");
    }
}

// ---- nick collisions between mesh and P10 users ----

/// An older P10 nick from another user@IP kills the mesh user (ircu2 `m_nick.c` 446-497): the mirror kills it
/// toward the peer, and core's apply of the same `Nick` removes it from the mesh.
#[test]
fn mesh_user_losing_a_collision_is_killed_on_the_mesh() {
    let mut b = Border::new();
    b.mesh_user(ALICE, "Alice", "alice", "10.0.0.1", 100);
    b.link();
    assert!(!b.burst().is_empty());
    b.assert_users_agree();
    let ts = T - 500;
    let i = b.peer(&format!(
        "AF N alice 1 {ts} other o.example B]AAAC AFAAA :x"
    ));
    let alice = b.numnicks.get(ALICE).expect("alice's numeric");
    assert_eq!(
        i.replies
            .iter()
            .map(|m| to_wire(m).expect("render"))
            .collect::<Vec<_>>(),
        vec![format!(
            "AB D {alice} :mesh.example.net (overruled by older nick)"
        )]
    );
    assert!(
        !b.state.users.contains_key(&ALICE),
        "the mesh user is killed"
    );
    let p = b.state.nicks[&casefold_rfc1459("alice")];
    assert!(b.state.p10.user(p).is_some(), "the P10 user holds the nick");
    b.assert_users_agree();
    assert_eq!(b.diff(), Vec::<String>::new());
}

/// The other outcomes: a younger P10 nick from another user@IP dies alone (the mesh keeps its user and never
/// creates the P10 one); the same user@IP with equal TS kills both.
#[test]
fn collision_outcomes_agree_on_both_sides() {
    // The incoming nick is younger: it dies.
    let mut b = Border::new();
    b.mesh_user(ALICE, "Alice", "alice", "10.0.0.1", 100);
    b.link();
    b.burst();
    b.peer(&format!(
        "AF N ALICE 1 {} other o.example B]AAAC AFAAA :x",
        T + 50
    ));
    assert!(b.state.users.contains_key(&ALICE));
    assert!(b.state.p10.users.is_empty());
    b.assert_users_agree();
    assert_eq!(b.diff(), Vec::<String>::new());

    // Equal TS (the mesh user's nick TS is its introduction, `T - 100` s plus the stamp's milliseconds): both die,
    // whoever they are (m_nick.c 476-495).
    let mut b = Border::new();
    b.mesh_user(ALICE, "Alice", "alice", "10.0.0.1", 100);
    b.link();
    b.burst();
    let ts = b.mirror.users[&b.numnicks.get(ALICE).expect("alice")].ts;
    b.peer(&format!(
        "AF N alice 1 {ts} other o.example B]AAAC AFAAA :x"
    ));
    assert!(b.state.users.is_empty(), "both die");
    b.assert_users_agree();
    assert_eq!(b.diff(), Vec::<String>::new());

    // The same user@IP: the older one dies (here the mesh user, older than the incoming).
    let mut b = Border::new();
    b.mesh_user(ALICE, "Alice", "alice", "10.0.0.1", 100);
    b.link();
    b.burst();
    b.peer(&format!(
        "AF N alice 1 {} ALICE a.example AKAAAB AFAAA :x",
        T
    ));
    assert!(!b.state.users.contains_key(&ALICE));
    assert_eq!(b.state.p10.users.len(), 1);
    b.assert_users_agree();
    assert_eq!(b.diff(), Vec::<String>::new());
}

/// A P10 user changing to a nick a mesh user holds: the younger change dies on both sides (m_nick.c 448-470).
#[test]
fn nick_change_collision_agrees() {
    let mut b = Border::new();
    b.mesh_user(ALICE, "Alice", "alice", "10.0.0.1", 100);
    b.link();
    b.burst();
    b.peer(&format!(
        "AF N Bob 1 {} b b.example B]AAAD AFAAB :b",
        T - 10
    ));
    assert_eq!(b.state.p10.users.len(), 1);
    b.peer(&format!("AFAAB N Alice {}", T));
    assert!(b.state.users.contains_key(&ALICE));
    assert!(b.state.p10.users.is_empty(), "the changer is killed");
    b.assert_users_agree();
    assert_eq!(b.diff(), Vec::<String>::new());
}

// ---- Convergence: the peer's BURST in, then nothing to send ----

/// Both sides burst: our `#c` (mesh TS) meets the peer's older `#c` (wipes our modes and ops, takes theirs) and
/// the peer's `#same` meets ours at the same TS (modes and bans merge, members join with their status). After the
/// peer's burst has been translated and applied, the projection equals the mirror: the diff is empty.
#[test]
fn peer_burst_converges_with_an_empty_diff() {
    let mut b = Border::new();
    b.mesh_user(ALICE, "Alice", "alice", "10.0.0.1", 100);
    b.mesh_user(BOB, "Bob", "bob", "10.0.0.2", 90);
    b.mesh(
        ALICE,
        Payload::ChannelJoin {
            session: ALICE,
            channel: "#c".into(),
            key: None,
        },
    );
    b.mesh(
        ALICE,
        Payload::ChannelMode {
            session: ALICE,
            channel: "#c".into(),
            changes: vec![
                ModeChange::Flag {
                    flag: ChanFlag::Moderated,
                    on: true,
                },
                ModeChange::Ban {
                    mask: "*!*@ours".into(),
                    on: true,
                },
            ],
        },
    );
    b.mesh(
        BOB,
        Payload::ChannelJoin {
            session: BOB,
            channel: "#same".into(),
            key: None,
        },
    );
    let c_ts = rules::casefold_rfc1459("#c");
    let same_ts = b.state.channels["#same"].created.wall_ms / 1000;
    assert!(b.state.channels.contains_key(&c_ts));

    b.link();
    let ours = b.burst();
    assert!(ours.iter().any(|l| l.starts_with("AB B #c ")), "{ours:?}");
    let older = T - 1000;
    for line in [
        format!("AF N Xavier 1 {} x x.example B]AAAC AFAAA :x", T - 800),
        format!("AF N Yves 1 {} y y.example B]AAAD AFAAB :y", T - 800),
        format!("AF B #c {older} +nt AFAAA:o,AFAAB :%*!*@theirs"),
        format!("AF B #same {same_ts} +sl 10 AFAAB:o :%*!*@x"),
        "AF EB".to_string(),
    ] {
        let i = b.peer(&line);
        assert_eq!(i.dropped, None, "{line}");
    }
    // The mesh took the older #c as ircu2 does: their TS, modes and bans; our Alice stays, deopped.
    let c = &b.state.channels["#c"];
    assert_eq!(c.created.wall_ms / 1000, older);
    assert!(c.modes.no_external && c.modes.topic_ops && !c.modes.moderated);
    assert!(!c.members[&ALICE].op);
    assert_eq!(c.members.len(), 3);
    assert!(c.bans.contains_key("*!*@theirs") && !c.bans.contains_key("*!*@ours"));
    // #same merged.
    let s = &b.state.channels["#same"];
    assert!(s.modes.secret && s.modes.limit == Some(10));
    assert!(s.members[&BOB].op);
    b.assert_users_agree();
    assert_eq!(b.diff(), Vec::<String>::new());
}

// ---- Convergence: a mesh change goes out, the mirror follows ----

/// Mesh changes after the link (a new user, a nick change, a join, modes, a topic, a quit) become P10 lines; once
/// they are applied to the mirror, it holds what the projection holds and a second diff is empty.
#[test]
fn mesh_changes_converge_the_mirror() {
    let mut b = Border::new();
    b.mesh_user(ALICE, "Alice", "alice", "10.0.0.1", 100);
    b.link();
    b.burst();
    b.peer(&format!(
        "AF N Xavier 1 {} x x.example B]AAAC AFAAA :x",
        T - 800
    ));
    b.peer(&format!("AFAAA C #p10 {}", T - 700));
    b.peer("AF EB");
    assert_eq!(b.diff(), Vec::<String>::new());

    b.mesh_user(BOB, "Bob", "bob", "10.0.0.2", 0);
    b.mesh(
        ALICE,
        Payload::NickChange {
            session: ALICE,
            nick: "Alicia".into(),
        },
    );
    b.mesh(
        BOB,
        Payload::ChannelJoin {
            session: BOB,
            channel: "#new".into(),
            key: None,
        },
    );
    b.mesh(
        BOB,
        Payload::ChannelMode {
            session: BOB,
            channel: "#new".into(),
            changes: vec![
                ModeChange::Flag {
                    flag: ChanFlag::InviteOnly,
                    on: true,
                },
                ModeChange::Key(Some("sekrit".into())),
            ],
        },
    );
    b.mesh(
        BOB,
        Payload::ChannelTopic {
            session: BOB,
            channel: "#new".into(),
            text: "hello".into(),
        },
    );
    b.mesh(
        ALICE,
        Payload::ChannelJoin {
            session: ALICE,
            channel: "#p10".into(),
            key: None,
        },
    );
    let lines = b.diff();
    assert!(!lines.is_empty());
    let bob = b.numnicks.get(BOB).expect("bob");
    assert!(
        lines.iter().any(|l| l.starts_with("AD N Bob ")),
        "{lines:?}"
    );
    assert!(lines.iter().any(|l| l.contains(" N Alicia ")), "{lines:?}");
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with(&format!("{bob} C #new "))),
        "{lines:?}"
    );
    // The mirror now holds the projection.
    let target = b.project();
    for (key, c) in &target.channels {
        let m = b.mirror.channel(key).expect("channel in the mirror");
        assert_eq!(m.members, c.members, "{key}");
        assert_eq!(m.modes, c.modes, "{key}");
        assert_eq!(m.bans, c.bans, "{key}");
        assert_eq!(
            m.topic.as_ref().map(|t| &t.text),
            c.topic.as_ref().map(|t| &t.text),
            "{key}"
        );
    }
    b.assert_users_agree();
    assert_eq!(b.diff(), Vec::<String>::new());

    // A mesh quit leaves the peer too.
    b.mesh(
        BOB,
        Payload::UserQuit {
            session: BOB,
            reason: "bye".into(),
        },
    );
    let lines = b.diff();
    // Without a hint the reason is the generic one (passes the quit reason as a hint).
    assert_eq!(lines, vec![format!("{bob} Q :Signed off")]);
    b.assert_users_agree();
    assert!(!b.mirror.users.contains_key(&bob));
}

// ---- scoped steps (`ircu3_p10::scope`): one change, its scope closed, equal to the whole diff ----

/// A nick one change frees and the next takes, a step each.
#[test]
fn scoped_steps_of_a_nick_freed_then_taken() {
    let mut b = Border::new();
    b.mesh_user(ALICE, "Alice", "alice", "10.0.0.1", 100);
    b.mesh_user(BOB, "Bob", "bob", "10.0.0.2", 100);
    b.link();
    b.burst();
    b.peer("AF EB");
    let alice = b.numnicks.get(ALICE).expect("alice");
    let bob = b.numnicks.get(BOB).expect("bob");
    let lines = b.step(&[ALICE], &[], &Hints::default(), |b| {
        b.mesh(
            ALICE,
            Payload::NickChange {
                session: ALICE,
                nick: "Carol".into(),
            },
        );
    });
    assert_eq!(lines.len(), 1);
    assert!(
        lines[0].starts_with(&format!("{alice} N Carol ")),
        "{lines:?}"
    );
    let lines = b.step(&[BOB], &[], &Hints::default(), |b| {
        b.mesh(
            BOB,
            Payload::NickChange {
                session: BOB,
                nick: "Alice".into(),
            },
        );
    });
    assert_eq!(lines.len(), 1);
    assert!(
        lines[0].starts_with(&format!("{bob} N Alice ")),
        "{lines:?}"
    );
    b.assert_users_agree();
}

/// A `KICK` whose kicker the scope names only through the step's hints: the line still comes from it.
#[test]
fn a_scoped_kick_comes_from_an_actor_named_by_its_hints() {
    let mut b = Border::new();
    b.mesh_user(ALICE, "Alice", "alice", "10.0.0.1", 100);
    b.mesh_user(BOB, "Bob", "bob", "10.0.0.2", 100);
    for s in [ALICE, BOB] {
        b.mesh(
            s,
            Payload::ChannelJoin {
                session: s,
                channel: "#c".into(),
                key: None,
            },
        );
    }
    b.link();
    b.burst();
    b.peer("AF EB");
    let alice = b.numnicks.get(ALICE).expect("alice");
    let bob = b.numnicks.get(BOB).expect("bob");
    let mut hints = Hints::default();
    hints
        .kicks
        .insert(("#c".into(), BOB), (Some(ALICE), "out".into()));
    let lines = b.step(&[BOB], &["#c"], &hints, |b| {
        b.mesh(
            ALICE,
            Payload::ChannelKick {
                session: ALICE,
                channel: "#c".into(),
                target: BOB,
                reason: "out".into(),
            },
        );
    });
    assert_eq!(lines, [format!("{alice} K #c {bob} :out")]);
}

/// The peer kicks one of our users: the scoped reconciliation of its line sends what the whole diff sends (nothing:
/// both sides took the kick); then the user's quit, a step of its own.
#[test]
fn scoped_steps_of_a_peer_kick_and_a_quit() {
    let mut b = Border::new();
    b.mesh_user(ALICE, "Alice", "alice", "10.0.0.1", 100);
    b.link();
    b.burst();
    b.peer(&format!(
        "AF N Xavier 1 {} x x.example B]AAAC AFAAA :x",
        T - 800
    ));
    b.peer(&format!("AFAAA C #p10 {}", T - 700));
    b.peer("AF EB");
    b.mesh(
        ALICE,
        Payload::ChannelJoin {
            session: ALICE,
            channel: "#p10".into(),
            key: None,
        },
    );
    assert!(!b.diff().is_empty());
    let alice = b.numnicks.get(ALICE).expect("alice");
    let xavier = b.state.nicks[&casefold_rfc1459("xavier")];
    let lines = b.step(&[xavier, ALICE], &["#p10"], &Hints::default(), |b| {
        b.peer(&format!("AFAAA K #p10 {alice} :bye"));
    });
    assert_eq!(lines, Vec::<String>::new());
    let mut hints = Hints::default();
    hints.quits.insert(ALICE, "gone".into());
    let lines = b.step(&[ALICE], &[], &hints, |b| {
        b.mesh(
            ALICE,
            Payload::UserQuit {
                session: ALICE,
                reason: "gone".into(),
            },
        );
    });
    assert_eq!(lines, [format!("{alice} Q :gone")]);
}

/// The cost the border's outbound coalescing (gap 5) weighs: one `project` + `diff` of a whole, unchanged
/// state. `cargo test --release -p ircu3-p10 --test border -- --ignored --nocapture diff_cost`.
#[test]
#[ignore = "a measurement, not a check"]
// A wall-clock measurement: the clock is the point.
#[allow(clippy::disallowed_types, clippy::disallowed_methods)]
fn diff_cost() {
    for users in [1_000u128, 10_000, 30_000] {
        let mut b = Border::new();
        b.checked = false;
        for i in 0..users {
            b.mesh_user(SessionId(1000 + i), &format!("u{i}"), "u", "10.0.0.1", 1);
            b.mesh(
                SessionId(1000 + i),
                Payload::ChannelJoin {
                    session: SessionId(1000 + i),
                    channel: format!("#c{}", i / 10),
                    key: None,
                },
            );
        }
        b.link();
        b.burst();
        let runs = 20u32;
        let start = std::time::Instant::now();
        for _ in 0..runs {
            assert!(b.diff().is_empty());
        }
        let each = start.elapsed() / runs;
        println!(
            "{users} users, {} channels: project+diff {each:?} ({:?} per user)",
            users / 10,
            each / u32::try_from(users).expect("small")
        );
    }
}

/// The cost of one change sent on its own, which sets the border's `MAX_P10_STEPS`: in a state of 50,000 users, a
/// join, a mode and a kick on channels of 10, 100 and 5,000 members, each as the border steps it (apply to its base,
/// scope, scoped projection and diff), and a copy of the state (what a net pass costs on top of its diff).
/// `cargo test --release -p ircu3-p10 --test border -- --ignored --nocapture step_cost`.
#[test]
#[ignore = "a measurement, not a check"]
// A wall-clock measurement: the clock is the point.
#[allow(clippy::disallowed_types, clippy::disallowed_methods)]
fn step_cost() {
    const USERS: u128 = 50_000;
    let mut b = Border::new();
    b.checked = false;
    for i in 0..USERS {
        let s = SessionId(1000 + i);
        b.mesh_user(s, &format!("u{i}"), "u", "10.0.0.1", 1);
        b.mesh(
            s,
            Payload::ChannelJoin {
                session: s,
                channel: format!("#c{}", i / 10),
                key: None,
            },
        );
    }
    let sizes = [("#small", 10u128), ("#mid", 100), ("#big", 5_000)];
    for (chan, members) in sizes {
        for i in 0..members {
            let s = SessionId(1000 + i);
            b.mesh(
                s,
                Payload::ChannelJoin {
                    session: s,
                    channel: chan.into(),
                    key: None,
                },
            );
        }
    }
    b.link();
    b.burst();
    b.peer("AF EB");
    let runs = 20u32;
    let start = std::time::Instant::now();
    for _ in 0..runs {
        std::hint::black_box(b.state.clone());
    }
    println!(
        "{USERS} users: a copy of the state {:?}",
        start.elapsed() / runs
    );
    let op = SessionId(1000);
    let joiner = SessionId(1000 + USERS - 1);
    for (chan, members) in sizes {
        let target = SessionId(1000 + members - 1);
        let timed = |b: &mut Border, what: &str, users: &[SessionId], payloads: [Payload; 2]| {
            let start = std::time::Instant::now();
            for _ in 0..runs {
                for p in payloads.clone() {
                    let actor = match &p {
                        Payload::ChannelJoin { session, .. }
                        | Payload::ChannelPart { session, .. }
                        | Payload::ChannelMode { session, .. }
                        | Payload::ChannelKick { session, .. } => *session,
                        _ => op,
                    };
                    let mut hints = Hints::default();
                    hints.mode_actors.insert(chan.into(), op);
                    let mut scope = DiffScope::new();
                    scope.users.extend(users.iter().copied());
                    scope.channels.insert(chan.into());
                    scope.note_before(&b.state, &b.state.p10);
                    b.mesh(actor, p);
                    scope.close(&b.state, &b.state.p10, &hints);
                    scope.close_for(&b.mirror, &b.numnicks, &b.state, &b.state.p10);
                    let now = b.clock / 1000;
                    let target =
                        project_scoped(&b.state, &b.state.p10, &ProjectOpts::default(), &scope);
                    let lines = diff::diff_scoped(
                        &mut b.mirror,
                        &target,
                        Some(&scope),
                        &hints,
                        &b.numnicks,
                        &b.state.p10,
                        now,
                        NetworkFeatures::default(),
                    );
                    b.numnicks.advance_scoped(&target, &scope.users, now);
                    assert!(!lines.is_empty(), "{what} on {chan}");
                }
            }
            println!(
                "{chan} ({members} members): {what} {:?} per step",
                start.elapsed() / (2 * runs)
            );
        };
        timed(
            &mut b,
            "join/part",
            &[joiner],
            [
                Payload::ChannelJoin {
                    session: joiner,
                    channel: chan.into(),
                    key: None,
                },
                Payload::ChannelPart {
                    session: joiner,
                    channel: chan.into(),
                    reason: String::new(),
                },
            ],
        );
        timed(
            &mut b,
            "mode +v/-v",
            &[op, target],
            [true, false].map(|on| Payload::ChannelMode {
                session: op,
                channel: chan.into(),
                changes: vec![ModeChange::Voice { target, on }],
            }),
        );
        timed(
            &mut b,
            "kick/join",
            &[op, target],
            [
                Payload::ChannelKick {
                    session: op,
                    channel: chan.into(),
                    target,
                    reason: String::new(),
                },
                Payload::ChannelJoin {
                    session: target,
                    channel: chan.into(),
                    key: None,
                },
            ],
        );
    }
}
