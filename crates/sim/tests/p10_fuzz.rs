//! Randomized fuzzing of the P10 border (p10-border.md): per seed, a mesh of four members (h1 the gateway, the hubs
//! h2-h4) and a service member `x` with pseudo-users, linked to a scripted ircu2 tree ([`SimP10Peer`]: its hub, a leaf
//! and a U:lined services server with its bot `X`). A seeded list of operations drives both sides at once, interleaved
//! and concurrent: clients of the mesh and users of the tree connect, quit, change nicks (colliding across the border and between mesh servers),
//! join, create, part, part all, kick, set every channel mode (`+o +v +b +k +l +i +m +n +t +s +p +r`, several per
//! line), topics, invites, away, user modes, SILENCE lists, accounts (`AC` from the services server), kills, G-lines
//! and jupes, and `OPMODE`/`CLEARMODE` from operators and from the services server; only an operator of the tree
//! kicks or sets modes there, as its server refuses a non-op's; the service member's pseudo-users burst-join
//! (equal, older and newer TS, with net-ride modes) and its server kicks, sets modes and topics, kills and G-lines.
//! Faults come between them: mesh partitions healed in stage 1 or after stage 2, member crashes and restarts within and
//! after stage 1, the gateway's P10 link dropped and relinked (a full reburst), a P10 leaf squit and linked again, the
//! hub squitting the mesh, P10 lag, member egress delay, and the gateway reading in bursts (it stalls, then reads
//! what waited on each link at once, so one outbound pass sends several changes in turn).
//!
//! At every settle point among the operations, and at the end, every fault is ended and the world must settle: the
//! mesh checks ([`mesh_failures`]) and the full equal-state P10 oracle ([`p10_failures`]: every node's state as the
//! tree should see it equals what the tree believes, field by field). A failure reports the seed, the operation list
//! shrunk to what still fails, and the differences.
//!
//! `SIM_SEEDS` seeds (default [`DEFAULT_SEEDS`]); `SIM_SEED_BASE` the first. To look into one seed:
//! `SIM_SEEDS=1 SIM_SEED_BASE=<seed> cargo nextest run --release -p ircu3-sim --test p10_fuzz`. `P10_FUZZ_NO_SHRINK`
//! skips the shrinking, `P10_FUZZ_WIRE=<n>` shows the last `n` link lines, `P10_FUZZ_EVENTS` the events the gateway
//! applied.

use std::collections::BTreeMap;

use ircu3_core::event::{ChanFlag, ModeChange, ServiceAct};
use ircu3_core::ids::{ServerId, SessionId};
use ircu3_core::netconfig::{self, NetConfig, NetRole};
use ircu3_core::p10::P10Config;
use ircu3_core::rules;
use ircu3_core::service::{Scope, ServiceGrant};
use ircu3_core::state::{ChannelModes, UserModes};
use ircu3_irc::server::ConnId;
use ircu3_node::config::{NodeConfig, Role};
use ircu3_node::io::{InjectOp, Input, Output, RequestId};
use ircu3_p10::base64::{ClientNumeric, ServerNumeric};
use ircu3_p10::parse::{BurstMember, BurstModes, ChanMode, ChanModeChange, MAX_OPLEVEL, Source};
use ircu3_sim::p10peer::{NewUser, PeerPhase, SimP10Peer, p10_failures};
use ircu3_sim::{
    BOOT_MS, QUIESCE_BUDGET_MS, SimNodeSpec, World, WorldOptions, mesh_failures, network_config,
    seed_range_capped,
};
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha8Rng;

/// Seeds per run when `SIM_SEEDS` is unset.
const DEFAULT_SEEDS: u64 = 24;
/// Operations per seed.
const OPS: usize = 140;
/// The link lines a failure shows (`P10_FUZZ_WIRE` overrides).
const WIRE_TAIL_DEFAULT: usize = 40;
static WIRE_TAIL_CELL: std::sync::LazyLock<usize> = std::sync::LazyLock::new(|| {
    std::env::var("P10_FUZZ_WIRE")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(WIRE_TAIL_DEFAULT)
});

const SECRET: [u8; 32] = [7; 32];
const MESH: &str = "mesh.p10.test";
const MESH_NUM: u16 = 9;
const HUB: &str = "hub.p10.test";
const HUB_NUM: u16 = 1;
const SERVICES: &str = "services.p10.test";
const SERVICES_NUM: u16 = 2;
const LEAF: &str = "leaf.p10.test";
const LEAF_NUM: u16 = 3;
const PASSWORD: &str = "linkpass";
/// The service member and its id.
const SVC: &str = "x";
const SVC_ID: u32 = 9;
/// The soft split's `Netsplit` this long after the `Partition` (stage 2).
const NETSPLIT_DELAY_MS: u64 = 6_000;

const NODES: [&str; 5] = ["h1", "h2", "h3", "h4", SVC];
/// The nodes that take clients.
const CLIENT_NODES: [&str; 3] = ["h2", "h3", "h4"];
const LINKS: [(&str, &str); 6] = [
    ("h1", "h2"),
    ("h1", "h3"),
    ("h2", "h3"),
    ("h2", "h4"),
    ("h3", "h4"),
    (SVC, "h2"),
];
/// One pool for the tree and every mesh server, so nicks collide across the border and between mesh servers (both
/// settled by IRCu's collision rule, `m_nick.c` 408-497).
const NICKS: [&str; 10] = [
    "ann", "bob", "cid", "dee", "eve", "fay", "gus", "hal", "ivy", "jon",
];
const CHANNELS: [&str; 3] = ["#a", "#b", "#c"];
/// The pseudo-users' nicks (the grant allows `svc*`).
const PSEUDO: [&str; 3] = ["svc1", "svc2", "svc3"];

fn members() -> Vec<(String, ServerId)> {
    NODES
        .iter()
        .map(|n| (n.to_string(), ServerId(id_of(n))))
        .collect()
}

fn id_of(name: &str) -> u32 {
    match name {
        SVC => SVC_ID,
        _ => NODES.iter().position(|n| *n == name).expect("node") as u32 + 1,
    }
}

fn links() -> Vec<(String, String)> {
    LINKS
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect()
}

fn node_config(name: &str, net: &ircu3_node::config::NetworkConfig) -> NodeConfig {
    let mut config = NodeConfig::with_defaults(name, ServerId(id_of(name)), net.clone());
    config.admin_key = Some(netconfig::public_key(&SECRET));
    config.p10_lease_stable_ms = 0;
    config.netsplit_delay_ms = Some(NETSPLIT_DELAY_MS);
    config
}

fn sn(v: u16) -> ServerNumeric {
    ServerNumeric::new(v).expect("numeric")
}

/// The grant of the service member: pseudo-users `svc*` (`+k`), and every act the fuzz draws.
fn grant() -> ServiceGrant {
    ServiceGrant {
        nicks: vec!["svc*".into()],
        umodes: "k".into(),
        gline_max_ms: 3_600_000,
        ..ServiceGrant::new(
            SVC,
            &[
                Scope::Pseudo,
                Scope::ChannelMode,
                Scope::ChannelOpmode,
                Scope::ChannelClearmode,
                Scope::ChannelKick,
                Scope::ChannelTopic,
                Scope::ChannelInvite,
                Scope::ChannelJoin,
                Scope::ChannelBurst,
                Scope::ChannelBurstTs,
                Scope::UserKill,
                Scope::Gline,
                Scope::AccountSet,
            ],
        )
    }
}

/// The world: the mesh up, signed config 1 (h1 the gateway, the P10 table, the service grant), the tree linked with
/// its leaf and its services server.
fn world(seed: u64) -> World {
    let mut net = network_config(&members(), &links());
    for m in &mut net.members {
        if m.name == SVC {
            m.role = Role::Service;
            m.address = None;
        }
    }
    let specs = members()
        .iter()
        .map(|(name, _)| SimNodeSpec {
            name: name.clone(),
            config: node_config(name, &net),
        })
        .collect();
    let options = WorldOptions {
        opers: vec![ircu3_irc::oper::OperBlock {
            name: "admin".into(),
            password_hash: "secret".into(),
            hosts: vec!["*@*".into()],
            class: "oper".into(),
            scope: None,
            cert_sha256: Vec::new(),
        }],
        config_opercmds: true,
        ..WorldOptions::default()
    };
    let mut w = World::with_options(seed, specs, links(), options);
    w.run_for_ms(BOOT_MS + 4_000);
    let mut c: NetConfig = w
        .node("h2")
        .expect("alive")
        .network()
        .to_net_config(1, netconfig::public_key(&SECRET));
    for m in &mut c.members {
        if m.name == "h1" {
            m.role = NetRole::Gateway;
            m.votes = 0;
            m.address = None;
        }
    }
    c.p10 = Some(Box::new(P10Config {
        name: MESH.into(),
        numeric: ircu3_core::p10::ServerNumeric(MESH_NUM),
        description: "the mesh".into(),
        gateway: "h1".into(),
        oper_class: "oper".into(),
        uworld: vec![SERVICES.into()],
        servers: Vec::new(),
        uplinks: vec![HUB.into()],
        network_features: false,
        network_time: false,
    }));
    c.services = vec![grant()];
    let request = RequestId(1 << 40);
    w.input(
        "h2",
        Input::ProposeNetworkConfig {
            request,
            signature: c.sign(&SECRET),
            config: c,
            expect_head: None,
        },
    )
    .expect("known node");
    w.run_for_ms(3_000);
    assert!(
        w.outputs_for(request)
            .iter()
            .any(|o| matches!(o, Output::Created { .. })),
        "seed {seed}: the config applies"
    );
    w.attach_p10_peer(SimP10Peer::new(HUB, HUB_NUM, MESH, MESH_NUM, PASSWORD));
    w.with_p10_peer(|p, now| {
        p.add_server(LEAF, LEAF_NUM, None, false, now);
        p.add_server(SERVICES, SERVICES_NUM, None, true, now);
        let mut x = NewUser::plain("X");
        x.umodes = "iodk".into();
        x.host = "channels.p10.test".into();
        p.add_user(Some(sn(SERVICES_NUM)), &x, now)
    });
    w
}

/// A channel mode change as drawn: the sign, the letter and, for a member change, which member (an index into the
/// channel's members when applied).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DrawnMode {
    add: bool,
    letter: char,
    /// The member index (`o`, `v`), the ban mask, key or limit choice.
    arg: u8,
}

/// One operation. Indices (`client`, `user`, `member`, `nick`, …) pick among what exists when the operation runs
/// (modulo its count), so that a shrunk list still runs.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Op {
    /// Let `ms` of virtual time pass.
    Wait(u64),
    /// End every fault, settle and check.
    Settle,
    // ---- mesh clients ----
    Connect {
        node: u8,
        nick: u8,
    },
    Line {
        client: u8,
        line: MeshLine,
    },
    // ---- the service member ----
    PseudoIntro {
        which: u8,
    },
    BurstJoin {
        which: u8,
        chan: u8,
        ts: TsChoice,
        modes: Vec<DrawnMode>,
        op: bool,
    },
    SvcMode {
        chan: u8,
        modes: Vec<DrawnMode>,
    },
    SvcKick {
        chan: u8,
        member: u8,
    },
    SvcTopic {
        chan: u8,
        text: u8,
    },
    SvcKill {
        user: u8,
    },
    SvcGline {
        mask: u8,
        active: bool,
    },
    // ---- the P10 tree ----
    P10User {
        leaf: bool,
        nick: u8,
        older: u16,
        account: bool,
        umodes: u8,
    },
    P10Nick {
        user: u8,
        nick: u8,
    },
    P10Quit {
        user: u8,
    },
    P10Join {
        user: u8,
        chan: u8,
    },
    P10Create {
        user: u8,
        chan: u8,
        older: u16,
    },
    P10Part {
        user: u8,
        chan: u8,
    },
    P10PartAll {
        user: u8,
    },
    P10Kick {
        user: u8,
        chan: u8,
        member: u8,
    },
    P10Mode {
        user: u8,
        chan: u8,
        modes: Vec<DrawnMode>,
    },
    P10Opmode {
        chan: u8,
        modes: Vec<DrawnMode>,
    },
    P10Clearmode {
        chan: u8,
        letters: u8,
    },
    P10Topic {
        user: Option<u8>,
        chan: u8,
        text: u8,
    },
    P10Invite {
        user: u8,
        chan: u8,
        target: u8,
    },
    P10Kill {
        target: u8,
    },
    P10Account {
        target: u8,
    },
    P10Away {
        user: u8,
        away: bool,
    },
    P10Umode {
        user: u8,
        modes: u8,
    },
    P10Gline {
        mask: u8,
        active: bool,
    },
    /// A `SILENCE` update of a user of the tree ([`SILENCES`]).
    P10Silence {
        user: u8,
        change: u8,
    },
    P10Jupe {
        active: bool,
    },
    P10Burst {
        chan: u8,
        ts: TsChoice,
        modes: Vec<DrawnMode>,
    },
    P10SquitLeaf,
    P10LinkLeaf,
    P10SquitMesh,
    // ---- faults ----
    Partition {
        side: u8,
    },
    Heal,
    Crash {
        node: u8,
    },
    Restart,
    LinkDown,
    LinkUp,
    P10Lag {
        ms: u64,
    },
    NodeDelay {
        node: u8,
        ms: u64,
    },
    /// The gateway stops reading: what reaches it waits until [`Op::GatewayRead`].
    GatewayStall,
    /// The stalled gateway reads what waited, each link's bytes in one read (`World::resume_coalesced`).
    GatewayRead,
}

/// A TS relative to the channel's: older by some seconds, the same, newer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TsChoice {
    Older(u16),
    Same,
    Newer(u16),
}

/// A mesh client's command; targets are resolved when it runs.
#[derive(Debug, Clone, PartialEq, Eq)]
enum MeshLine {
    Nick(u8),
    Quit,
    Join(u8),
    Part(u8),
    PartAll,
    Kick {
        chan: u8,
        member: u8,
    },
    Mode {
        chan: u8,
        modes: Vec<DrawnMode>,
    },
    Topic {
        chan: u8,
        text: u8,
    },
    Invite {
        chan: u8,
        target: u8,
    },
    Away(bool),
    Umode(u8),
    Oper,
    Kill(u8),
    Gline {
        mask: u8,
        active: bool,
    },
    Opmode {
        chan: u8,
        modes: Vec<DrawnMode>,
    },
    Clearmode {
        chan: u8,
        letters: u8,
    },
    /// `SILENCE` with one of [`SILENCES`].
    Silence(u8),
}

/// The SILENCE updates drawn, for both sides: bans, a ban covering another, exceptions, removals.
const SILENCES: [&str; 8] = [
    "+*!*@sil0.example",
    "+*!*@sil1.example",
    "-*!*@sil0.example",
    "+*!*@*.example",
    "-*!*@*.example",
    "+~*!*@sil1.example",
    "-~*!*@sil1.example",
    "+bob!*@*",
];

fn silence_of(i: u8) -> &'static str {
    SILENCES[usize::from(i) % SILENCES.len()]
}

fn draw_modes(rng: &mut ChaCha8Rng) -> Vec<DrawnMode> {
    const LETTERS: [char; 12] = ['o', 'v', 'b', 'k', 'l', 'i', 'm', 'n', 't', 's', 'p', 'r'];
    (0..rng.random_range(1..=4))
        .map(|_| DrawnMode {
            add: rng.random_bool(0.65),
            letter: LETTERS[rng.random_range(0..LETTERS.len())],
            arg: rng.random_range(0..8),
        })
        .collect()
}

fn draw_ts(rng: &mut ChaCha8Rng) -> TsChoice {
    match rng.random_range(0..3) {
        0 => TsChoice::Older(rng.random_range(1..400)),
        1 => TsChoice::Same,
        _ => TsChoice::Newer(rng.random_range(1..60)),
    }
}

/// The operations of `seed`.
fn generate(seed: u64) -> Vec<Op> {
    let mut rng = ChaCha8Rng::seed_from_u64(seed ^ 0xb0d3_f022);
    // SILENCE updates come from a stream of their own, between the others, so the rest of a seed's draws stay as
    // they were before them.
    let mut silences = ChaCha8Rng::seed_from_u64(seed ^ 0x5113_7ce0);
    // So do the gateway's stalls (reads in bursts): a stall ends after a few operations.
    let mut stalls = ChaCha8Rng::seed_from_u64(seed ^ 0x57a1_1ed0);
    let mut stall_ops: Option<u32> = None;
    let mut ops = Vec::new();
    // Something on both sides first.
    for i in 0..4u8 {
        ops.push(Op::Connect {
            node: i,
            nick: rng.random_range(0..NICKS.len() as u8),
        });
        ops.push(Op::P10User {
            leaf: i % 2 == 0,
            nick: rng.random_range(0..NICKS.len() as u8),
            older: rng.random_range(0..200),
            account: rng.random_bool(0.3),
            umodes: rng.random(),
        });
    }
    ops.push(Op::PseudoIntro { which: 0 });
    let mut since_settle = 0;
    while ops.len() < OPS {
        let r = rng.random_range(0..100u32);
        let u: u8 = rng.random();
        let v: u8 = rng.random();
        let w: u8 = rng.random();
        let op = match r {
            0..=3 => Op::Connect { node: u, nick: v },
            4..=27 => {
                let line = match rng.random_range(0..32) {
                    0..=1 => MeshLine::Nick(v),
                    2 => MeshLine::Quit,
                    3..=7 => MeshLine::Join(v),
                    8 => MeshLine::Part(v),
                    9 => MeshLine::PartAll,
                    10..=11 => MeshLine::Kick { chan: v, member: w },
                    12..=17 => MeshLine::Mode {
                        chan: v,
                        modes: draw_modes(&mut rng),
                    },
                    18..=19 => MeshLine::Topic { chan: v, text: w },
                    20 => MeshLine::Invite { chan: v, target: w },
                    21 => MeshLine::Away(rng.random_bool(0.6)),
                    22 => MeshLine::Umode(v),
                    23..=24 => MeshLine::Oper,
                    25 => MeshLine::Kill(v),
                    26 => MeshLine::Gline {
                        mask: v,
                        active: rng.random_bool(0.7),
                    },
                    27..=29 => MeshLine::Opmode {
                        chan: v,
                        modes: draw_modes(&mut rng),
                    },
                    _ => MeshLine::Clearmode {
                        chan: v,
                        letters: w,
                    },
                };
                Op::Line { client: u, line }
            }
            28 => Op::PseudoIntro { which: u },
            29..=31 => Op::BurstJoin {
                which: u,
                chan: v,
                ts: draw_ts(&mut rng),
                modes: if rng.random_bool(0.5) {
                    draw_modes(&mut rng)
                        .into_iter()
                        .filter(|m| !matches!(m.letter, 'o' | 'v' | 'b'))
                        .map(|m| DrawnMode { add: true, ..m })
                        .collect()
                } else {
                    Vec::new()
                },
                op: rng.random_bool(0.8),
            },
            32 => Op::SvcMode {
                chan: v,
                modes: draw_modes(&mut rng),
            },
            33 => Op::SvcKick { chan: v, member: w },
            34 => Op::SvcTopic { chan: v, text: w },
            35 => Op::SvcKill { user: v },
            36 => Op::SvcGline {
                mask: v,
                active: rng.random_bool(0.7),
            },
            37..=40 => Op::P10User {
                leaf: rng.random_bool(0.5),
                nick: v,
                older: rng.random_range(0..300),
                account: rng.random_bool(0.3),
                umodes: w,
            },
            41..=42 => Op::P10Nick { user: u, nick: v },
            43 => Op::P10Quit { user: u },
            44..=48 => Op::P10Join { user: u, chan: v },
            49 => Op::P10Create {
                user: u,
                chan: v,
                older: rng.random_range(0..300),
            },
            50 => Op::P10Part { user: u, chan: v },
            51 => Op::P10PartAll { user: u },
            52..=53 => Op::P10Kick {
                user: u,
                chan: v,
                member: w,
            },
            54..=58 => Op::P10Mode {
                user: u,
                chan: v,
                modes: draw_modes(&mut rng),
            },
            59 => Op::P10Opmode {
                chan: v,
                modes: draw_modes(&mut rng),
            },
            60 => Op::P10Clearmode {
                chan: v,
                letters: w,
            },
            61..=62 => Op::P10Topic {
                user: rng.random_bool(0.7).then_some(u),
                chan: v,
                text: w,
            },
            63 => Op::P10Invite {
                user: u,
                chan: v,
                target: w,
            },
            64 => Op::P10Kill { target: u },
            65..=66 => Op::P10Account { target: u },
            67 => Op::P10Away {
                user: u,
                away: rng.random_bool(0.6),
            },
            68 => Op::P10Umode { user: u, modes: v },
            69 => Op::P10Gline {
                mask: v,
                active: rng.random_bool(0.7),
            },
            70 => Op::P10Jupe {
                active: rng.random_bool(0.6),
            },
            71..=72 => Op::P10Burst {
                chan: v,
                ts: draw_ts(&mut rng),
                modes: draw_modes(&mut rng)
                    .into_iter()
                    .filter(|m| !matches!(m.letter, 'o' | 'v' | 'b'))
                    .map(|m| DrawnMode { add: true, ..m })
                    .collect(),
            },
            73 => Op::P10SquitLeaf,
            74 => Op::P10LinkLeaf,
            75 => Op::P10SquitMesh,
            76..=77 => Op::Partition { side: u },
            78..=79 => Op::Heal,
            80 => Op::Crash { node: u },
            81 => Op::Restart,
            82 => Op::LinkDown,
            83 => Op::LinkUp,
            84 => Op::P10Lag {
                ms: [0, 200, 1_500, 4_000][rng.random_range(0..4)],
            },
            85 => Op::NodeDelay {
                node: u,
                ms: [0, 300, 2_000][rng.random_range(0..3)],
            },
            86..=95 => {
                Op::Wait([50, 300, 1_000, 3_000, NETSPLIT_DELAY_MS + 2_000][rng.random_range(0..5)])
            }
            _ => Op::Settle,
        };
        let settle = op == Op::Settle;
        ops.push(op);
        if silences.random_range(0..100u32) < 4 {
            let (who, change): (u8, u8) = (silences.random(), silences.random());
            ops.push(if silences.random_bool(0.5) {
                Op::Line {
                    client: who,
                    line: MeshLine::Silence(change),
                }
            } else {
                Op::P10Silence { user: who, change }
            });
        }
        match stall_ops {
            None if !settle && stalls.random_range(0..100u32) < 4 => {
                ops.push(Op::GatewayStall);
                stall_ops = Some(stalls.random_range(1..=4));
            }
            Some(0) => {
                ops.push(Op::GatewayRead);
                stall_ops = None;
            }
            Some(n) => stall_ops = Some(n - 1),
            None => {}
        }
        if settle {
            stall_ops = None;
        }
        ops.push(Op::Wait(rng.random_range(0..300)));
        since_settle += 1;
        if !settle && since_settle >= 30 {
            ops.push(Op::Settle);
        }
        if settle || since_settle >= 30 {
            since_settle = 0;
        }
    }
    ops.push(Op::Settle);
    ops
}

/// What a run keeps besides the world.
struct Run {
    w: World,
    clients: Vec<ConnId>,
    /// The pseudo-users introduced so far.
    pseudo: Vec<SessionId>,
    next_pseudo: u128,
    dead: Option<String>,
    split: bool,
    /// The leaf is squit (until [`Op::P10LinkLeaf`]).
    leaf_gone: bool,
    /// When each side last changed each channel (world ms), for [`Run::uncross`].
    touched: BTreeMap<(Side, &'static str), u64>,
    /// The P10 lag in force.
    lag_ms: u64,
    /// The gateway is stalled ([`Op::GatewayStall`]): the channels each side changed meanwhile, which reach the other
    /// side only once it reads.
    stall: Option<Vec<(Side, &'static str)>>,
}

/// A side of the border.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Side {
    Mesh,
    P10,
}

/// How long a change of one side may still cross the other side's on the link: the lag, the mesh's own propagation
/// to the border and the border's diff window.
const CROSSING_MS: u64 = 3_000;

/// How long after a split, heal, crash or relink its effects can still come: the stage 2 netsplit
/// ([`NETSPLIT_DELAY_MS`]), a merge, or the net bursts of a P10 link dropped and dialled again (the squit under lag,
/// the gateway's hold before it relinks, the bursts both ways). The crossing guard counts such a fault as a change of
/// every channel at the end of this.
const FAULT_EFFECT_MS: u64 = NETSPLIT_DELAY_MS + 18_000;

/// How long the crossing guard waits at most for a relink's bursts to end ([`Run::await_bursts`]).
const RELINK_WAIT_MS: u64 = 30_000;

fn channel_of(i: u8) -> &'static str {
    CHANNELS[usize::from(i) % CHANNELS.len()]
}

/// The side an operation changes channel state on (members, modes, topic), and which channel (`None`: any, as a user
/// leaving every channel).
fn channel_change(op: &Op) -> Option<(Side, Option<&'static str>)> {
    Some(match op {
        Op::Line { line, .. } => match line {
            MeshLine::Join(chan) | MeshLine::Part(chan) => (Side::Mesh, Some(channel_of(*chan))),
            MeshLine::Kick { chan, .. }
            | MeshLine::Mode { chan, .. }
            | MeshLine::Opmode { chan, .. }
            | MeshLine::Clearmode { chan, .. }
            | MeshLine::Topic { chan, .. } => (Side::Mesh, Some(channel_of(*chan))),
            MeshLine::Quit | MeshLine::PartAll | MeshLine::Kill(_) => (Side::Mesh, None),
            _ => return None,
        },
        Op::BurstJoin { chan, .. }
        | Op::SvcMode { chan, .. }
        | Op::SvcKick { chan, .. }
        | Op::SvcTopic { chan, .. } => (Side::Mesh, Some(channel_of(*chan))),
        Op::SvcKill { .. } => (Side::Mesh, None),
        Op::P10Join { chan, .. }
        | Op::P10Create { chan, .. }
        | Op::P10Kick { chan, .. }
        | Op::P10Mode { chan, .. }
        | Op::P10Opmode { chan, .. }
        | Op::P10Clearmode { chan, .. }
        | Op::P10Topic { chan, .. }
        | Op::P10Burst { chan, .. }
        | Op::P10Part { chan, .. } => (Side::P10, Some(channel_of(*chan))),
        Op::P10Quit { .. } | Op::P10PartAll { .. } | Op::P10Kill { .. } | Op::P10SquitLeaf => {
            (Side::P10, None)
        }
        // Splits, heals, crashes and relinks change every channel at once (netsplit QUITs, a restarted member's users
        // gone, a net burst). Crossing a channel change of the tree, they end differently on two ircu2 servers too
        // (docs/known-issues.md, "Changes that cross on the P10 link"), so they are spaced like the rest.
        Op::Partition { .. }
        | Op::Heal
        | Op::Crash { .. }
        | Op::Restart
        | Op::LinkDown
        | Op::LinkUp
        | Op::P10SquitMesh => (Side::Mesh, None),
        Op::P10LinkLeaf => (Side::P10, None),
        _ => return None,
    })
}

/// A split, heal, crash or relink: its channel changes come later ([`FAULT_EFFECT_MS`]).
fn is_fault(op: &Op) -> bool {
    matches!(
        op,
        Op::Partition { .. }
            | Op::Heal
            | Op::Crash { .. }
            | Op::Restart
            | Op::LinkDown
            | Op::LinkUp
            | Op::P10SquitMesh
            | Op::P10LinkLeaf
    )
}

/// A failure: the index of the operation (the settle point) and what was wrong.
#[derive(Debug, Clone)]
struct Failure {
    at: usize,
    report: Vec<String>,
}

/// The ban mask drawn by `arg`: three plain masks, one covering them all and one the first covers, so that `+b` and
/// `-b` from either side (clients, the tree, the service) overlap entries, as ircu2's `apply_ban` handles them.
fn ban_mask(arg: u8) -> String {
    match arg % 5 {
        3 => "*!*@ban*.example".into(),
        4 => "nick!*@ban0.example".into(),
        n => format!("*!*@ban{n}.example"),
    }
}

fn pick<T: Copy>(v: &[T], i: u8) -> Option<T> {
    (!v.is_empty()).then(|| v[usize::from(i) % v.len()])
}

impl Run {
    fn new(seed: u64) -> Run {
        Run {
            w: world(seed),
            clients: Vec::new(),
            pseudo: Vec::new(),
            next_pseudo: 0,
            dead: None,
            split: false,
            leaf_gone: false,
            touched: BTreeMap::new(),
            lag_ms: 0,
            stall: None,
        }
    }

    /// A live node's state, for resolving targets (h2's when it is up).
    fn state(&self) -> Option<&ircu3_core::state::State> {
        ["h2", "h3", "h4", "h1"]
            .iter()
            .find_map(|n| self.w.node(n))
            .map(|n| n.state())
    }

    fn live_clients(&self) -> Vec<ConnId> {
        self.clients
            .iter()
            .copied()
            .filter(|c| {
                self.w.client_closed(*c).is_none()
                    && self.w.client_node(*c).is_some_and(|n| self.w.is_alive(n))
            })
            .collect()
    }

    /// The nicks of channel `chan`'s members (sorted), or of every user.
    fn member_nicks(&self, chan: Option<&str>) -> Vec<String> {
        let Some(s) = self.state() else {
            return Vec::new();
        };
        match chan {
            Some(c) => s
                .channels
                .get(&rules::casefold_rfc1459(c))
                .map(|c| {
                    c.members
                        .keys()
                        .filter_map(|sid| s.users.get(sid).map(|u| u.nick.clone()))
                        .collect()
                })
                .unwrap_or_default(),
            None => s.users.values().map(|u| u.nick.clone()).collect(),
        }
    }

    fn member_sessions(&self, chan: &str) -> Vec<SessionId> {
        self.state()
            .and_then(|s| s.channels.get(&rules::casefold_rfc1459(chan)))
            .map(|c| c.members.keys().copied().collect())
            .unwrap_or_default()
    }

    fn p10_users(&self) -> Vec<ClientNumeric> {
        let Some(p) = self.w.p10_peer() else {
            return Vec::new();
        };
        p.mirror
            .users
            .keys()
            .filter(|n| !p.mirror.is_ours(**n))
            .copied()
            .collect()
    }

    fn tree_members(&self, chan: &str) -> Vec<ClientNumeric> {
        self.w
            .p10_peer()
            .and_then(|p| p.mirror.channel(chan))
            .map(|c| c.members.keys().copied().collect())
            .unwrap_or_default()
    }

    /// The tree's users opped on `chan` in the tree: only they kick or set modes there (a server refuses a
    /// non-op's, [`SimP10Peer::kick`]).
    fn tree_ops(&self, chan: &str) -> Vec<ClientNumeric> {
        self.w
            .p10_peer()
            .and_then(|p| {
                p.mirror.channel(chan).map(|c| {
                    c.members
                        .iter()
                        .filter(|(n, m)| m.op.is_some() && !p.mirror.is_ours(**n))
                        .map(|(n, _)| *n)
                        .collect()
                })
            })
            .unwrap_or_default()
    }

    fn registered(&self) -> bool {
        self.w.p10_peer().is_some_and(SimP10Peer::registered)
    }

    /// The tree has `chan`: ircu2 drops (and relays nothing of) a `MODE`, `OPMODE`, `CLEARMODE`, `TOPIC` or `KICK`
    /// for a channel it does not have (`ms_mode`, `ms_opmode`, `ms_clearmode`, `ms_topic`, `ms_kick`), so the tree
    /// originates none.
    fn tree_has(&self, chan: &str) -> bool {
        self.w
            .p10_peer()
            .is_some_and(|p| p.mirror.channel(chan).is_some())
    }

    /// The mesh form of drawn modes on `chan`: `MODE` letters and arguments.
    fn mesh_modes(&self, chan: &str, modes: &[DrawnMode]) -> String {
        let members = self.member_nicks(Some(chan));
        let mut letters = String::new();
        let mut args = Vec::new();
        let mut sign = None;
        for m in modes {
            let arg = match m.letter {
                'o' | 'v' => match pick(
                    &members.iter().map(String::as_str).collect::<Vec<_>>(),
                    m.arg,
                ) {
                    Some(n) => Some(n.to_string()),
                    None => continue,
                },
                'b' => Some(ban_mask(m.arg)),
                'k' => Some(format!("key{}", m.arg % 3)),
                'l' if m.add => Some(format!("{}", 5 + m.arg % 4)),
                _ => None,
            };
            if sign != Some(m.add) {
                letters.push(if m.add { '+' } else { '-' });
                sign = Some(m.add);
            }
            letters.push(m.letter);
            args.extend(arg);
        }
        if letters.is_empty() {
            return String::new();
        }
        std::iter::once(letters)
            .chain(args)
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// The P10 form of drawn modes on `chan`.
    fn p10_modes(&self, chan: &str, modes: &[DrawnMode]) -> Vec<ChanModeChange> {
        let members = self.tree_members(chan);
        modes
            .iter()
            .filter_map(|m| {
                let mode = match m.letter {
                    'o' => ChanMode::Op(pick(&members, m.arg)?, None),
                    'v' => ChanMode::Voice(pick(&members, m.arg)?),
                    'b' => ChanMode::Ban(ban_mask(m.arg)),
                    'k' => ChanMode::Key(format!("key{}", m.arg % 3)),
                    'l' => ChanMode::Limit(m.add.then_some(5 + u32::from(m.arg % 4))),
                    c => ChanMode::Flag(c),
                };
                Some(ChanModeChange { add: m.add, mode })
            })
            .collect()
    }

    /// The mesh form of drawn modes for a service act.
    fn core_modes(&self, chan: &str, modes: &[DrawnMode]) -> Vec<ModeChange> {
        let members = self.member_sessions(chan);
        modes
            .iter()
            .filter_map(|m| {
                Some(match m.letter {
                    'o' => ModeChange::Op {
                        target: pick(&members, m.arg)?,
                        on: m.add,
                    },
                    'v' => ModeChange::Voice {
                        target: pick(&members, m.arg)?,
                        on: m.add,
                    },
                    'b' => ModeChange::Ban {
                        mask: ban_mask(m.arg),
                        on: m.add,
                    },
                    'k' => ModeChange::Key(m.add.then(|| format!("key{}", m.arg % 3))),
                    'l' => ModeChange::Limit(m.add.then_some(5 + u32::from(m.arg % 4))),
                    c => ModeChange::Flag {
                        flag: flag_of(c)?,
                        on: m.add,
                    },
                })
            })
            .collect()
    }

    fn channel_modes(modes: &[DrawnMode]) -> ChannelModes {
        let mut out = ChannelModes::default();
        for m in modes {
            match m.letter {
                'k' => out.key = Some(format!("key{}", m.arg % 3)),
                'l' => out.limit = Some(5 + u32::from(m.arg % 4)),
                'i' => out.invite_only = true,
                'm' => out.moderated = true,
                'n' => out.no_external = true,
                't' => out.topic_ops = true,
                's' => out.secret = true,
                'p' => out.private = true,
                'r' => out.reg_only = true,
                _ => {}
            }
        }
        if out.secret {
            out.private = false;
        }
        out
    }

    fn burst_modes(modes: &[DrawnMode]) -> BurstModes {
        let c = Run::channel_modes(modes);
        let mut flags = String::new();
        for (on, ch) in [
            (c.secret, 's'),
            (c.private, 'p'),
            (c.moderated, 'm'),
            (c.topic_ops, 't'),
            (c.invite_only, 'i'),
            (c.no_external, 'n'),
            (c.reg_only, 'r'),
        ] {
            if on {
                flags.push(ch);
            }
        }
        BurstModes {
            flags,
            key: c.key,
            limit: c.limit,
            ..BurstModes::default()
        }
    }

    fn chan_ts(&self, chan: &str) -> Option<u64> {
        self.state()
            .and_then(|s| s.channels.get(&rules::casefold_rfc1459(chan)))
            .map(|c| c.created.wall_ms / 1000)
    }

    fn send(&mut self, c: ConnId, line: &str) {
        self.w.client_send(c, format!("{line}\r\n").as_bytes());
    }

    /// Lets a channel change of one side wait until the other side's last change of that channel can no longer be
    /// on the link: two servers' changes of one channel that cross on a link end differently on the two ends in
    /// ircu2 itself (a `TOPIC` of the same second is taken by both, `ms_topic`, `ircd/m_topic.c` 207; a `MODE` and a
    /// `CLEARMODE` apply in either order; neither carries what the sender had seen). Everything else runs
    /// concurrently. Records the change.
    fn uncross(&mut self, op: &Op) {
        let Some((side, chan)) = channel_change(op) else {
            return;
        };
        let other = match side {
            Side::Mesh => Side::P10,
            Side::P10 => Side::Mesh,
        };
        // A change crossing one the other side made while the gateway is stalled: both would reach it in the same
        // reads, so the gateway reads first.
        if self.stall.as_ref().is_some_and(|changed| {
            changed
                .iter()
                .any(|(s, c)| *s == other && chan.is_none_or(|ch| ch == *c))
        }) {
            self.end_stall();
        }
        let window = self.lag_ms + CROSSING_MS;
        // A relink can begin while this waits: its bursts are then waited for, and the window again after them.
        loop {
            let last = self
                .touched
                .iter()
                .filter(|((s, c), _)| *s == other && chan.is_none_or(|ch| ch == *c))
                .map(|(_, at)| *at)
                .max();
            let now = self.w.now().mono_ns / 1_000_000;
            if let Some(at) = last
                && now < at + window
            {
                self.w.run_for_ms(at + window - now);
            }
            if !self.await_bursts() {
                break;
            }
        }
        let now = self.w.now().mono_ns / 1_000_000;
        // A fault changes channels when its effects land, not when it is made.
        let mark = if is_fault(op) {
            now + FAULT_EFFECT_MS
        } else {
            now
        };
        // A mark only moves later: a fault's lies ahead of the changes made right after it.
        let channels = match chan {
            Some(c) => vec![c],
            None => CHANNELS.to_vec(),
        };
        for c in channels {
            self.touch(side, c, mark);
            if let Some(changed) = self.stall.as_mut() {
                changed.push((side, c));
            }
        }
    }

    /// The stalled gateway reads what waited; the changes made meanwhile reach the other side only now.
    fn end_stall(&mut self) {
        let Some(changed) = self.stall.take() else {
            return;
        };
        self.w.resume_coalesced("h1");
        let now = self.w.now().mono_ns / 1_000_000;
        for (side, c) in changed {
            self.touch(side, c, now);
        }
    }

    fn touch(&mut self, side: Side, chan: &'static str, at: u64) {
        let t = self.touched.entry((side, chan)).or_insert(at);
        *t = (*t).max(at);
    }

    /// While the P10 link is being linked again (its handshake, or either side's net burst not ended yet), runs until
    /// both bursts ended: the tree took the border's `EB`, and the border answered the tree's with `EA`. A channel
    /// change of either side made before then can cross the other side's net burst (the border composes its burst
    /// when the tree's `SERVER` arrives, so a change the tree makes after its own burst is not in it). The end of the
    /// bursts counts as a change of every channel by both sides. Waits at most [`RELINK_WAIT_MS`]; whether it waited
    /// for bursts that then ended.
    fn await_bursts(&mut self) -> bool {
        let bursting = |w: &World| {
            w.p10_peer().is_some_and(|p| {
                p.phase() == PeerPhase::Handshake
                    || (p.registered() && !(p.got_eob && p.got_eob_ack))
            })
        };
        if !bursting(&self.w) {
            return false;
        }
        let until = self.w.now().mono_ns / 1_000_000 + RELINK_WAIT_MS;
        while bursting(&self.w) && self.w.now().mono_ns / 1_000_000 < until {
            self.w.run_for_ms(100);
        }
        let now = self.w.now().mono_ns / 1_000_000;
        for c in CHANNELS {
            self.touch(Side::Mesh, c, now);
            self.touch(Side::P10, c, now);
        }
        !bursting(&self.w)
    }

    fn apply(&mut self, op: &Op) {
        self.uncross(op);
        let chan = |i: u8| CHANNELS[usize::from(i) % CHANNELS.len()];
        let nick = |i: u8| NICKS[usize::from(i) % NICKS.len()];
        match op {
            Op::Wait(ms) => self.w.run_for_ms(*ms),
            Op::Settle => {}
            Op::Connect { node, nick: n } => {
                let index = usize::from(*node) % CLIENT_NODES.len();
                let node = CLIENT_NODES[index];
                if self.live_clients().len() < 10
                    && self.w.is_alive(node)
                    && self.w.server(node).is_some_and(|s| s.takes_clients())
                {
                    let c = self.w.client_open(node);
                    let n = nick(*n);
                    self.w.client_send(
                        c,
                        format!("NICK {n}\r\nUSER {n} 0 * :Real {n}\r\n").as_bytes(),
                    );
                    self.clients.push(c);
                }
            }
            Op::Line { client, line } => {
                let Some(c) = pick(&self.live_clients(), *client) else {
                    return;
                };
                let text = match line {
                    MeshLine::Nick(n) => format!("NICK {}", nick(*n)),
                    MeshLine::Quit => "QUIT :bye".to_string(),
                    MeshLine::Join(ch) => format!("JOIN {} key{}", chan(*ch), ch % 3),
                    MeshLine::Part(ch) => format!("PART {} :later", chan(*ch)),
                    MeshLine::PartAll => "JOIN 0".to_string(),
                    MeshLine::Kick { chan: ch, member } => {
                        let members = self.member_nicks(Some(chan(*ch)));
                        let Some(t) = members.get(usize::from(*member) % members.len().max(1))
                        else {
                            return;
                        };
                        format!("KICK {} {t} :out", chan(*ch))
                    }
                    MeshLine::Mode { chan: ch, modes } | MeshLine::Opmode { chan: ch, modes } => {
                        let m = self.mesh_modes(chan(*ch), modes);
                        if m.is_empty() {
                            return;
                        }
                        let cmd = if matches!(line, MeshLine::Opmode { .. }) {
                            "OPMODE"
                        } else {
                            "MODE"
                        };
                        format!("{cmd} {} {m}", chan(*ch))
                    }
                    MeshLine::Topic { chan: ch, text } => {
                        format!("TOPIC {} :mesh topic {}", chan(*ch), text % 5)
                    }
                    MeshLine::Invite { chan: ch, target } => {
                        let all = self.member_nicks(None);
                        let Some(t) = all.get(usize::from(*target) % all.len().max(1)) else {
                            return;
                        };
                        format!("INVITE {t} {}", chan(*ch))
                    }
                    MeshLine::Away(true) => "AWAY :gone".to_string(),
                    MeshLine::Away(false) => "AWAY".to_string(),
                    MeshLine::Umode(m) => {
                        let modes = ["+i", "-i", "+w", "-w", "+d", "-d", "+x", "+g"];
                        let Some(me) = self.w.client_node(c).and_then(|_| self.nick_of(c)) else {
                            return;
                        };
                        format!("MODE {me} {}", modes[usize::from(*m) % modes.len()])
                    }
                    MeshLine::Oper => "OPER admin secret".to_string(),
                    MeshLine::Kill(t) => {
                        let all = self.member_nicks(None);
                        let Some(t) = all.get(usize::from(*t) % all.len().max(1)) else {
                            return;
                        };
                        format!("KILL {t} :fuzz kill")
                    }
                    MeshLine::Gline { mask, active } => format!(
                        "GLINE {}*@gl{}.example 600 :fuzz gline",
                        if *active { '+' } else { '-' },
                        mask % 3
                    ),
                    MeshLine::Clearmode { chan: ch, letters } => {
                        let l = ["ovbkl", "imnt", "bk", "o"][usize::from(*letters) % 4];
                        format!("CLEARMODE {} {l}", chan(*ch))
                    }
                    MeshLine::Silence(change) => format!("SILENCE {}", silence_of(*change)),
                };
                self.send(c, &text);
            }
            Op::PseudoIntro { which } => {
                let nick = PSEUDO[usize::from(*which) % PSEUDO.len()];
                if !self.w.is_alive(SVC) {
                    return;
                }
                let taken = self
                    .state()
                    .is_some_and(|s| s.users.values().any(|u| u.nick.eq_ignore_ascii_case(nick)));
                if taken {
                    return;
                }
                self.next_pseudo += 1;
                let session = SessionId(0x5e_0000 + self.next_pseudo);
                let op = InjectOp::Introduce {
                    session,
                    nick: nick.into(),
                    ident: "svc".into(),
                    host: "services.simnet".into(),
                    ip: "127.0.0.1".into(),
                    realname: "service".into(),
                    account: None,
                    umodes: UserModes {
                        chserv: true,
                        ..UserModes::default()
                    },
                    tls: true,
                    invisible: false,
                    hydra: None,
                    account_id: 0,
                    account_flags: 0,
                    tls_fingerprint: None,
                };
                if self.w.inject(SVC, op).is_ok() {
                    self.pseudo.push(session);
                }
            }
            Op::BurstJoin {
                which,
                chan: ch,
                ts,
                modes,
                op,
            } => {
                let Some(by) = self.live_pseudo(*which) else {
                    return;
                };
                let ts = self.chan_ts(chan(*ch)).map(|t| match ts {
                    TsChoice::Older(d) => t.saturating_sub(u64::from(*d)),
                    TsChoice::Same => t,
                    TsChoice::Newer(d) => t + u64::from(*d),
                });
                self.service_act(
                    Some(by),
                    ServiceAct::BurstJoin {
                        channel: chan(*ch).into(),
                        ts,
                        modes: Run::channel_modes(modes),
                        op: *op,
                        voice: false,
                    },
                );
            }
            Op::SvcMode { chan: ch, modes } => {
                let changes = self.core_modes(chan(*ch), modes);
                if !changes.is_empty() {
                    self.service_act(
                        None,
                        ServiceAct::Mode {
                            channel: chan(*ch).into(),
                            changes,
                        },
                    );
                }
            }
            Op::SvcKick { chan: ch, member } => {
                if let Some(target) = pick(&self.member_sessions(chan(*ch)), *member) {
                    self.service_act(
                        None,
                        ServiceAct::Kick {
                            channel: chan(*ch).into(),
                            target,
                            reason: "service kick".into(),
                        },
                    );
                }
            }
            Op::SvcTopic { chan: ch, text } => self.service_act(
                None,
                ServiceAct::Topic {
                    channel: chan(*ch).into(),
                    text: format!("service topic {}", text % 5),
                },
            ),
            Op::SvcKill { user } => {
                let users: Vec<SessionId> = self
                    .state()
                    .map(|s| s.users.keys().copied().collect())
                    .unwrap_or_default();
                if let Some(target) = pick(&users, *user) {
                    self.service_act(
                        None,
                        ServiceAct::Kill {
                            target,
                            reason: "service kill".into(),
                        },
                    );
                }
            }
            Op::SvcGline { mask, active } => self.service_act(
                None,
                ServiceAct::Gline {
                    mask: format!("*@sgl{}.example", mask % 3),
                    reason: "service gline".into(),
                    expire_ms: 600_000,
                    lifetime_ms: 0,
                    active: Some(*active),
                },
            ),
            Op::P10User {
                leaf,
                nick: n,
                older,
                account,
                umodes,
            } => {
                if !self.registered() {
                    return;
                }
                let server = (*leaf && !self.leaf_gone).then(|| sn(LEAF_NUM));
                let letters: String = ["i", "w", "d", "x", "o", "g"]
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| umodes & (1 << i) != 0)
                    .map(|(_, l)| *l)
                    .collect();
                let (n, older, account) = (nick(*n).to_string(), u64::from(*older), *account);
                self.w.with_p10_peer(|p, now| {
                    let mut u = NewUser::plain(&n);
                    u.ts = Some(now.saturating_sub(older));
                    u.umodes = letters;
                    if account {
                        u.account = Some(format!("{n}acc"));
                    }
                    p.add_user(server, &u, now);
                });
            }
            _ => self.apply_p10(op),
        }
    }

    fn apply_p10(&mut self, op: &Op) {
        let chan = |i: u8| CHANNELS[usize::from(i) % CHANNELS.len()];
        let nick = |i: u8| NICKS[usize::from(i) % NICKS.len()];
        let svc = sn(SERVICES_NUM);
        let p10 = self.registered();
        let users = self.p10_users();
        match op {
            Op::P10Nick { user, nick: n } if p10 => {
                if let Some(who) = pick(&users, *user) {
                    let n = nick(*n);
                    self.w.with_p10_peer(|p, now| p.nick_change(who, n, now));
                }
            }
            Op::P10Quit { user } if p10 => {
                if let Some(who) = pick(&users, *user) {
                    self.w.with_p10_peer(|p, now| p.quit(who, "p10 quit", now));
                }
            }
            Op::P10Join { user, chan: ch } if p10 => {
                if let Some(who) = pick(&users, *user) {
                    self.w.with_p10_peer(|p, now| {
                        p.join_checked(who, chan(*ch), now);
                    });
                }
            }
            Op::P10Create {
                user,
                chan: ch,
                older,
            } if p10 => {
                if let Some(who) = pick(&users, *user) {
                    let older = u64::from(*older);
                    self.w.with_p10_peer(|p, now| {
                        p.create(who, chan(*ch), now.saturating_sub(older), now)
                    });
                }
            }
            Op::P10Part { user, chan: ch } if p10 => {
                if let Some(who) = pick(&users, *user) {
                    self.w.with_p10_peer(|p, now| p.part(who, chan(*ch), now));
                }
            }
            Op::P10PartAll { user } if p10 => {
                if let Some(who) = pick(&users, *user) {
                    self.w.with_p10_peer(|p, now| p.part_all(who, now));
                }
            }
            Op::P10Kick {
                user,
                chan: ch,
                member,
            } if p10 && self.tree_has(chan(*ch)) => {
                let members = self.tree_members(chan(*ch));
                let ops = self.tree_ops(chan(*ch));
                if let (Some(who), Some(t)) = (pick(&ops, *user), pick(&members, *member)) {
                    self.w.with_p10_peer(|p, now| {
                        p.kick(Source::User(who), chan(*ch), t, "p10 kick", now);
                    });
                }
            }
            Op::P10Mode {
                user,
                chan: ch,
                modes,
            } if p10 && self.tree_has(chan(*ch)) => {
                let changes = self.p10_modes(chan(*ch), modes);
                if let Some(who) = pick(&self.tree_ops(chan(*ch)), *user)
                    && !changes.is_empty()
                {
                    self.w
                        .with_p10_peer(|p, now| p.mode(Source::User(who), chan(*ch), changes, now));
                }
            }
            Op::P10Opmode { chan: ch, modes } if p10 && self.tree_has(chan(*ch)) => {
                let changes = self.p10_modes(chan(*ch), modes);
                if !changes.is_empty() {
                    self.w.with_p10_peer(|p, now| {
                        p.opmode(Source::Server(svc), chan(*ch), changes, now);
                    });
                }
            }
            Op::P10Clearmode { chan: ch, letters } if p10 && self.tree_has(chan(*ch)) => {
                let l = ["ovbkl", "imnt", "bk", "o"][usize::from(*letters) % 4];
                self.w
                    .with_p10_peer(|p, now| p.clearmode(Source::Server(svc), chan(*ch), l, now));
            }
            Op::P10Topic {
                user,
                chan: ch,
                text,
            } if p10 && self.tree_has(chan(*ch)) => {
                let by = match user {
                    Some(u) => match pick(&users, *u) {
                        Some(who) => Source::User(who),
                        None => return,
                    },
                    None => Source::Server(svc),
                };
                let text = format!("p10 topic {}", text % 5);
                self.w
                    .with_p10_peer(|p, now| p.topic(by, chan(*ch), &text, now));
            }
            Op::P10Invite {
                user,
                chan: ch,
                target,
            } if p10 => {
                let all = self.member_nicks(None);
                if let (Some(who), Some(t)) = (
                    pick(&users, *user),
                    all.get(usize::from(*target) % all.len().max(1)).cloned(),
                ) {
                    self.w
                        .with_p10_peer(|p, now| p.invite(who, &t, chan(*ch), now));
                }
            }
            Op::P10Kill { target } if p10 => {
                let all: Vec<ClientNumeric> = self
                    .w
                    .p10_peer()
                    .map(|p| p.mirror.users.keys().copied().collect())
                    .unwrap_or_default();
                if let Some(t) = pick(&all, *target) {
                    self.w.with_p10_peer(|p, now| {
                        p.kill(Source::Server(svc), t, "services kill", now)
                    });
                }
            }
            Op::P10Account { target } if p10 => {
                let all: Vec<ClientNumeric> = self
                    .w
                    .p10_peer()
                    .map(|p| {
                        p.mirror
                            .users
                            .iter()
                            .filter(|(_, u)| u.account.is_none() && !u.umodes.has('k'))
                            .map(|(n, _)| *n)
                            .collect()
                    })
                    .unwrap_or_default();
                if let Some(t) = pick(&all, *target) {
                    self.w.with_p10_peer(|p, now| {
                        let name = p
                            .mirror
                            .users
                            .get(&t)
                            .map(|u| format!("{}acc", u.nick.to_ascii_lowercase()))
                            .unwrap_or_default();
                        p.account(svc, t, &name, now);
                    });
                }
            }
            Op::P10Away { user, away } if p10 => {
                if let Some(who) = pick(&users, *user) {
                    let msg = away.then_some("p10 away");
                    self.w.with_p10_peer(|p, now| p.away(who, msg, now));
                }
            }
            Op::P10Umode { user, modes } if p10 => {
                if let Some(who) = pick(&users, *user) {
                    let m = ["+i", "-i", "+w", "-w", "+d", "-d", "+x", "-o", "+g"]
                        [usize::from(*modes) % 9];
                    self.w.with_p10_peer(|p, now| p.user_mode(who, m, now));
                }
            }
            Op::P10Gline { mask, active } if p10 => {
                let mask = format!("*@pgl{}.example", mask % 3);
                let active = *active;
                self.w.with_p10_peer(|p, now| {
                    p.gline(
                        Source::Server(svc),
                        &mask,
                        active,
                        600,
                        now,
                        "p10 gline",
                        now,
                    );
                });
            }
            Op::P10Silence { user, change } if p10 => {
                if let Some(who) = pick(&users, *user) {
                    self.w
                        .with_p10_peer(|p, now| p.silence(who, silence_of(*change), now));
                }
            }
            Op::P10Jupe { active } if p10 => {
                let active = *active;
                self.w.with_p10_peer(|p, now| {
                    p.jupe(Source::Server(svc), "juped.p10.test", active, 600, now);
                });
            }
            Op::P10Burst {
                chan: ch,
                ts,
                modes,
            } if p10 => {
                let Some(base) = self
                    .w
                    .p10_peer()
                    .and_then(|p| p.mirror.channel(chan(*ch)))
                    .map(|c| c.ts)
                else {
                    return;
                };
                let ts = match ts {
                    TsChoice::Older(d) => base.saturating_sub(u64::from(*d)),
                    TsChoice::Same => base,
                    TsChoice::Newer(d) => base + u64::from(*d),
                };
                let modes = Run::burst_modes(modes);
                self.w.with_p10_peer(|p, now| {
                    if let Some(x) = p.user("X") {
                        p.burst_channel(
                            svc,
                            chan(*ch),
                            ts,
                            modes,
                            vec![BurstMember {
                                numeric: x,
                                op: Some(MAX_OPLEVEL),
                                voice: false,
                            }],
                            vec![],
                            now,
                        );
                    }
                });
            }
            Op::P10SquitLeaf if p10 && !self.leaf_gone => {
                self.w
                    .with_p10_peer(|p, now| p.squit(sn(LEAF_NUM), "leaf gone", now));
                self.leaf_gone = true;
            }
            Op::P10LinkLeaf if p10 && self.leaf_gone => {
                self.w
                    .with_p10_peer(|p, now| p.add_server(LEAF, LEAF_NUM, None, false, now));
                self.leaf_gone = false;
            }
            Op::P10SquitMesh if p10 => self.w.with_p10_peer(|p, _| p.squit_mesh("fuzz squit")),
            Op::Partition { side } if !self.split => {
                let alive: Vec<&str> = NODES
                    .iter()
                    .copied()
                    .filter(|n| self.w.is_alive(n))
                    .collect();
                let group: Vec<String> = alive
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| side & (1 << i) != 0)
                    .map(|(_, n)| n.to_string())
                    .collect();
                if !group.is_empty() && group.len() < alive.len() {
                    self.w.partition(&[group]);
                    self.split = true;
                }
            }
            Op::Heal => {
                self.w.heal();
                self.split = false;
            }
            Op::Crash { node } if self.dead.is_none() => {
                let n = NODES[usize::from(*node) % NODES.len()];
                if self.w.is_alive(n) {
                    self.w.kill(n);
                    self.dead = Some(n.to_string());
                }
            }
            Op::Restart => self.revive(),
            Op::LinkDown => self.w.p10_set_enabled(false),
            Op::LinkUp => self.w.p10_set_enabled(true),
            Op::P10Lag { ms } => {
                self.lag_ms = *ms;
                self.w.set_p10_lag(*ms);
            }
            Op::NodeDelay { node, ms } => {
                let n = NODES[usize::from(*node) % NODES.len()];
                if self.w.is_alive(n) {
                    self.w.set_delay(n, *ms);
                }
            }
            Op::GatewayStall if self.stall.is_none() && self.w.is_alive("h1") => {
                self.w.pause("h1");
                self.stall = Some(Vec::new());
            }
            Op::GatewayRead => self.end_stall(),
            _ => {}
        }
    }

    fn live_pseudo(&self, which: u8) -> Option<SessionId> {
        let s = self.state()?;
        let live: Vec<SessionId> = self
            .pseudo
            .iter()
            .copied()
            .filter(|p| s.users.contains_key(p))
            .collect();
        pick(&live, which)
    }

    fn service_act(&mut self, by: Option<SessionId>, act: ServiceAct) {
        if self.w.is_alive(SVC) {
            let _ = self.w.inject(SVC, InjectOp::ServiceAct { act, by });
        }
    }

    fn nick_of(&self, c: ConnId) -> Option<String> {
        let s = self.state()?;
        let node = self.w.client_node(c)?;
        let server = self.w.server(node)?;
        let session = server.session_of(c)?;
        s.users.get(&session).map(|u| u.nick.clone())
    }

    fn revive(&mut self) {
        if let Some(n) = self.dead.take() {
            let net = NODES
                .iter()
                .find_map(|m| self.w.node(m).map(|n| n.network().clone()))
                .expect("a live node");
            self.w.restart(&n, node_config(&n, &net));
            // A restarted service member forgets its pseudo-users; they go with its restart.
            if n == SVC {
                self.pseudo.clear();
            }
        }
    }

    /// Ends every fault, then runs until the mesh and the P10 oracle hold, for at most the virtual time the simulator
    /// suites give a final heal ([`QUIESCE_BUDGET_MS`]): heal damping can hold a heal for up to `ping_freq` (90 s) after
    /// splits in a row.
    fn settle(&mut self) -> Result<(), Vec<String>> {
        self.end_stall();
        self.w.heal();
        self.split = false;
        self.revive();
        self.w.set_p10_lag(0);
        for n in NODES {
            if self.w.is_alive(n) {
                self.w.set_delay(n, 0);
            }
        }
        self.w.p10_set_enabled(true);
        let mut last = Vec::new();
        for _ in 0..QUIESCE_BUDGET_MS / 500 {
            self.w.run_for_ms(500);
            for c in self.clients.clone() {
                self.w.client_take_lines(c);
            }
            let mut f: Vec<String> = self
                .w
                .p10_link_violations()
                .iter()
                .map(|v| format!("two P10 links {v}"))
                .collect();
            if !f.is_empty() {
                return Err(f);
            }
            f = mesh_failures(&self.w);
            if f.is_empty() {
                let peer = self.w.p10_peer().expect("peer");
                if peer.registered() {
                    f = p10_failures(&self.w, peer, self.w.now().wall_ms);
                } else {
                    f.push(format!("P10 link not registered ({:?})", peer.phase()));
                }
            }
            if f.is_empty() {
                return Ok(());
            }
            last = f;
        }
        // The border node's channels, to follow the differences.
        if let Some(s) = self.w.node("h1").map(|n| n.state()) {
            for c in s.channels.values() {
                let nick = |sid: &SessionId| {
                    s.users
                        .get(sid)
                        .map_or_else(|| format!("{sid:?}"), |u| u.nick.clone())
                };
                last.push(format!(
                    "h1 channel {} ts {} members {:?} invites {:?}",
                    c.name,
                    c.created.wall_ms / 1000,
                    c.members.keys().map(nick).collect::<Vec<_>>(),
                    c.invites.iter().map(nick).collect::<Vec<_>>()
                ));
            }
        }
        // With `P10_FUZZ_EVENTS`, the events the border node applied (in order), to follow the differences.
        if std::env::var_os("P10_FUZZ_EVENTS").is_some() {
            last.extend(
                self.w
                    .take_inserted("h1")
                    .iter()
                    .map(|e| format!("h1 event {} {:?}", e.stamp.wall_ms, e.payload)),
            );
        }
        // The border's link, newest last, to follow the differences.
        if let Some(p) = self.w.p10_peer() {
            let from = p.wire.len().saturating_sub(*WIRE_TAIL_CELL);
            last.extend(p.wire[from..].iter().map(|l| format!("wire {l}")));
        }
        Err(last)
    }
}

/// Runs `ops` on `seed`'s world; the trace hash, or the first settle point that failed.
fn run(seed: u64, ops: &[Op]) -> Result<[u8; 32], Failure> {
    let mut r = Run::new(seed);
    // The tree's initial burst.
    if let Err(report) = r.settle() {
        return Err(Failure { at: 0, report });
    }
    for (i, op) in ops.iter().enumerate() {
        if *op == Op::Settle {
            r.settle().map_err(|report| Failure { at: i, report })?;
        } else {
            r.apply(op);
        }
    }
    Ok(r.w.trace_hash())
}

/// [`run`], a panic counted as a failure.
fn run_caught(seed: u64, ops: &[Op]) -> Result<[u8; 32], Failure> {
    match std::panic::catch_unwind(|| run(seed, ops)) {
        Ok(r) => r,
        Err(e) => Err(Failure {
            at: ops.len(),
            report: vec![format!(
                "panic: {}",
                e.downcast_ref::<String>()
                    .cloned()
                    .or_else(|| e.downcast_ref::<&str>().map(|s| (*s).to_string()))
                    .unwrap_or_default()
            )],
        }),
    }
}

/// The shortest list found that still fails (delta debugging over chunks, then single operations; at most `budget`
/// runs), with its failure.
fn shrink(seed: u64, ops: Vec<Op>, failure: Failure, budget: usize) -> (Vec<Op>, Failure) {
    // Operations after the failing settle point play no part.
    let mut best: Vec<Op> = ops[..=failure.at.min(ops.len() - 1)].to_vec();
    if best.last() != Some(&Op::Settle) {
        best.push(Op::Settle);
    }
    let mut best_failure = failure;
    let mut runs = 0;
    let mut chunk = best.len() / 2;
    while chunk >= 1 && runs < budget {
        let mut i = 0;
        let mut progressed = false;
        while i < best.len() && runs < budget {
            let end = (i + chunk).min(best.len());
            // Keep the final settle point.
            if end == best.len() && best[i..end].contains(&Op::Settle) && end - i == 1 {
                i += chunk;
                continue;
            }
            let mut candidate: Vec<Op> = best[..i].iter().chain(&best[end..]).cloned().collect();
            if candidate.last() != Some(&Op::Settle) {
                candidate.push(Op::Settle);
            }
            runs += 1;
            if let Err(f) = run_caught(seed, &candidate) {
                best = candidate[..=f.at.min(candidate.len() - 1)].to_vec();
                if best.last() != Some(&Op::Settle) {
                    best.push(Op::Settle);
                }
                best_failure = f;
                progressed = true;
            } else {
                i += chunk;
            }
        }
        if !progressed {
            chunk /= 2;
        }
    }
    (best, best_failure)
}

/// Seeds `range`, in parallel; every failing seed's report.
fn fuzz(range: std::ops::Range<u64>) -> Vec<String> {
    let seeds: Vec<u64> = range.collect();
    let threads = std::thread::available_parallelism()
        .map_or(4, std::num::NonZeroUsize::get)
        .min(seeds.len().max(1));
    let chunks: Vec<Vec<u64>> = (0..threads)
        .map(|t| seeds.iter().copied().skip(t).step_by(threads).collect())
        .collect();
    let mut reports: Vec<(u64, String)> = std::thread::scope(|s| {
        let handles: Vec<_> = chunks
            .into_iter()
            .map(|chunk| {
                s.spawn(move || {
                    let mut out = Vec::new();
                    for seed in chunk {
                        let ops = generate(seed);
                        if let Err(f) = run_caught(seed, &ops) {
                            let budget = if std::env::var_os("P10_FUZZ_NO_SHRINK").is_some() { 0 } else { 200 };
                            let (small, f) = shrink(seed, ops, f, budget);
                            let list: Vec<String> =
                                small.iter().map(|o| format!("    {o:?}")).collect();
                            out.push((
                                seed,
                                format!(
                                    "P10 FUZZ FAILURE seed={seed} at settle point {} of the shrunk list ({} ops):\n{}\n  differences:\n    - {}",
                                    f.at,
                                    small.len(),
                                    list.join("\n"),
                                    f.report.join("\n    - ")
                                ),
                            ));
                        }
                    }
                    out
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().expect("fuzz thread"))
            .collect()
    });
    reports.sort_by_key(|(seed, _)| *seed);
    reports.into_iter().map(|(_, r)| r).collect()
}

/// Every seed of `SIM_SEEDS` (default [`DEFAULT_SEEDS`]) settles to equal state across the border at every settle
/// point.
#[test]
fn p10_border_fuzz() {
    let failures = fuzz(seed_range_capped(DEFAULT_SEEDS));
    assert!(
        failures.is_empty(),
        "{} failing seeds:\n{}",
        failures.len(),
        failures.join("\n\n")
    );
}

/// Same seed, same operations, same trace.
#[test]
fn p10_border_fuzz_is_deterministic() {
    for seed in [3, 11] {
        let ops = generate(seed);
        assert_eq!(generate(seed), ops, "seed {seed}: the operations");
        let a = run_caught(seed, &ops).map_err(|f| f.report);
        let b = run_caught(seed, &ops).map_err(|f| f.report);
        assert_eq!(a, b, "seed {seed}: the trace");
    }
}

/// Runs a fixed operation list on `seed`'s world and requires every settle point to hold.
#[track_caller]
fn regression(seed: u64, ops: &[Op]) {
    if let Err(f) = run_caught(seed, ops) {
        panic!(
            "seed {seed}: settle point {} fails:\n    - {}",
            f.at,
            f.report.join("\n    - ")
        );
    }
}

/// Seed 1167: the tree's last member of `#c` leaves it to ours (here `X` parts; the seed had a kick), then the
/// services server clears its modes. The border took `#c` as possibly destroyed and created again by our member's
/// `JOIN` and sent the member's op back, which crossed the `CLEARMODE`: the tree kept the op the mesh had lost. Our
/// member's `JOIN` was long taken (a fence `PING` shows it, `JoinFence`), so nothing is sent now.
#[test]
fn p10_fuzz_seed_1167_left_to_ours_crossing_a_clearmode() {
    let s = |add| DrawnMode {
        add,
        letter: 's',
        arg: 2,
    };
    regression(
        1167,
        &[
            Op::Connect { node: 3, nick: 4 },
            Op::Line {
                client: 0,
                line: MeshLine::Join(149),
            },
            Op::P10Burst {
                chan: 83,
                ts: TsChoice::Newer(14),
                modes: vec![s(true)],
            },
            Op::P10Part { user: 0, chan: 83 },
            Op::P10Clearmode {
                chan: 38,
                letters: 232,
            },
            Op::Settle,
        ],
    );
}

/// Seed 1856: the tree relayed a `MODE` of `X`, not on the channel, which ircu2's hub bounces instead of relaying
/// (`ms_mode`, `ircd/m_mode.c` 232-242: no channel service exception); the mesh bounced it with the channel's old
/// timestamp, which the tree, having destroyed and created the channel again meanwhile, adopted. The tree no longer
/// sends a non-op's `MODE` or `KICK` (a model fix); the mirror's side is
/// `ircu3_p10::mirror` `the_peers_kicks_and_modes_apply_as_the_peer_applied_them`.
#[test]
fn p10_fuzz_seed_1856_relayed_mode_of_a_non_member() {
    regression(
        1856,
        &[
            Op::Connect { node: 1, nick: 9 },
            Op::Line {
                client: 137,
                line: MeshLine::Join(56),
            },
            Op::P10Mode {
                user: 58,
                chan: 23,
                modes: vec![
                    DrawnMode {
                        add: true,
                        letter: 'b',
                        arg: 0,
                    },
                    DrawnMode {
                        add: false,
                        letter: 'k',
                        arg: 3,
                    },
                ],
            },
            Op::P10User {
                leaf: true,
                nick: 151,
                older: 267,
                account: true,
                umodes: 214,
            },
            Op::P10Join { user: 28, chan: 17 },
            Op::Settle,
        ],
    );
}

/// Seed 1402, a crossing two ircu2 servers end differently on too, which the crossing guard must space out. The mesh's
/// stage-2 split takes `svc3` (the last mesh member of `#a`, `+str`) off the tree while the tree's `X` parts all
/// (`J 0`) and joins `#a` again. The tree took `X`'s `JOIN` while `svc3` still held `#a`, so it keeps `+str`; the mesh
/// took the `SQUIT` first, so `X`'s `J 0` emptied and destroyed `#a`, and its `JOIN` created it again without modes
/// (`ms_join` on a channel it lacks, `ircd/m_join.c`). The guard (`Run::uncross`) counts the split as a change of
/// every channel once its effects can have landed (docs/known-issues.md, "Changes that cross on the P10 link").
#[test]
fn p10_fuzz_seed_1402_split_crossing_part_all_and_join() {
    regression(
        1402,
        &[
            Op::PseudoIntro { which: 158 },
            Op::Settle,
            Op::BurstJoin {
                which: 43,
                chan: 6,
                ts: TsChoice::Same,
                modes: ['s', 't', 'r']
                    .map(|letter| DrawnMode {
                        add: true,
                        letter,
                        arg: 3,
                    })
                    .to_vec(),
                op: true,
            },
            Op::Wait(248),
            Op::Partition { side: 98 },
            Op::P10Lag { ms: 4000 },
            Op::P10PartAll { user: 245 },
            Op::NodeDelay {
                node: 243,
                ms: 2000,
            },
            Op::Wait(439),
            Op::P10Join {
                user: 158,
                chan: 219,
            },
            Op::Wait(160),
            Op::Settle,
        ],
    );
}

/// Seed 3668, a crossing two ircu2 servers end differently on too, which the crossing guard must space out. After the hub
/// squit the mesh, the mesh's net burst (`B #b <608> ann:o`) crosses the tree's `C #b <429>`. The tree created `#b`
/// first, so the newer `BURST` joins `ann` without op (`ms_burst`, `ircd/m_burst.c` 281-365); the mesh had `#b` when
/// the `CREATE` came, which lowers the timestamp and keeps `ann`'s op (`ms_create`, `ircd/m_create.c` 160-230). The
/// guard waits for a relink's bursts and counts them as a change of every channel.
#[test]
fn p10_fuzz_seed_3668_relink_burst_crossing_a_create() {
    regression(
        3668,
        &[
            Op::Connect { node: 3, nick: 4 },
            Op::P10Lag { ms: 4000 },
            Op::Line {
                client: 202,
                line: MeshLine::Join(106),
            },
            Op::P10SquitMesh,
            Op::P10Kill { target: 149 },
            Op::Line {
                client: 249,
                line: MeshLine::Join(36),
            },
            Op::P10Create {
                user: 169,
                chan: 241,
                older: 193,
            },
            Op::Settle,
        ],
    );
}

/// Seed 4811: the service member, cut off by a partition, sets `#c` (held only by its pseudo-user) a topic, and the
/// tree sets another a few seconds later, which the gateway's side takes before its own `Partition`. At the heal the
/// gateway's instance of `#c` counted as a shadow of the service member's side (unchanged since its fork), so the
/// mesh kept the service's older topic; the border cannot give the tree a topic older than its own (`ms_topic`,
/// `ircd/m_topic.c` 207-208) and sent the mesh's text with the tree's time: the topic times differed. The merge no
/// longer takes an instance whose fork base differs from the other side's for a shadow (`merge.rs`, `shadow`; core
/// test `a_change_after_the_other_sides_fork_is_no_shadow`), and the newer topic stays, as in IRCu.
#[test]
fn p10_fuzz_seed_4811_merged_topic_older_than_the_trees() {
    regression(
        4811,
        &[
            Op::PseudoIntro { which: 0 },
            Op::Wait(322),
            Op::P10Lag { ms: 200 },
            Op::Wait(203),
            Op::P10Quit { user: 169 },
            Op::Line {
                client: 61,
                line: MeshLine::Mode {
                    chan: 2,
                    modes: vec![
                        DrawnMode {
                            add: true,
                            letter: 'l',
                            arg: 7,
                        },
                        DrawnMode {
                            add: true,
                            letter: 't',
                            arg: 1,
                        },
                    ],
                },
            },
            Op::Wait(46),
            Op::P10SquitMesh,
            Op::Wait(42),
            Op::BurstJoin {
                which: 46,
                chan: 185,
                ts: TsChoice::Same,
                modes: [('t', 0), ('n', 3), ('i', 5)]
                    .map(|(letter, arg)| DrawnMode {
                        add: true,
                        letter,
                        arg,
                    })
                    .to_vec(),
                op: true,
            },
            Op::Wait(207),
            Op::Partition { side: 29 },
            Op::Wait(358),
            Op::SvcTopic {
                chan: 116,
                text: 32,
            },
            Op::P10Topic {
                user: None,
                chan: 161,
                text: 222,
            },
            Op::Wait(291),
            Op::Settle,
        ],
    );
}

/// Seed 3541: four splits in a row, each settled. By the fourth, every node has seen some server cut off three or
/// four times within 15 minutes, and heal damping holds the last heal for 60 s (doubling from 15 s, up to
/// `ping_freq`). The mesh converges once the hold is over; a settle point waits for as long as the longest hold.
#[test]
fn p10_fuzz_seed_3541_heal_damping_holds_the_last_heal() {
    let mode = |add, letter, arg| DrawnMode { add, letter, arg };
    regression(
        3541,
        &[
            Op::Partition { side: 40 },
            Op::P10Mode {
                user: 43,
                chan: 157,
                modes: vec![
                    mode(true, 'k', 6),
                    mode(true, 't', 1),
                    mode(false, 'l', 3),
                    mode(true, 'r', 3),
                ],
            },
            Op::Settle,
            Op::Partition { side: 214 },
            Op::P10Burst {
                chan: 170,
                ts: TsChoice::Same,
                modes: vec![mode(true, 'k', 2), mode(true, 'p', 7)],
            },
            Op::Settle,
            Op::Partition { side: 33 },
            Op::P10Join {
                user: 167,
                chan: 19,
            },
            Op::Settle,
            Op::Partition { side: 163 },
            Op::P10Create {
                user: 220,
                chan: 195,
                older: 198,
            },
            Op::Settle,
        ],
    );
}

/// Seed 4202: a heal under a 2 s egress delay of h2, the producer of its side's offer. The leader (h1) heard the
/// offer late and took it into its `Merge` only after every server held every side state, 12 s after h2 had made
/// it; by then the offer had run out on h2, its frontier cap was gone, and h2 had compacted past the offer's cut,
/// folding the service member's later `TOPIC` into its base. The `Merge` places that event after itself, so it
/// contradicted h2's base, and with its history pruned by the earlier heal's Merge rule R could not rebuild from
/// genesis: h2 adopted a snapshot. A node now keeps its base right after each Merge it folds and rebuilds from there
/// (node `tests/split.rs`, `a_base_conflict_after_a_heal_is_rebuilt_from_the_merges_base`).
#[test]
fn p10_fuzz_seed_4202_merge_of_an_offer_that_ran_out() {
    let mode = |add, letter, arg| DrawnMode { add, letter, arg };
    regression(
        4202,
        &[
            Op::Connect { node: 2, nick: 8 },
            Op::Partition { side: 176 },
            Op::P10Mode {
                user: 101,
                chan: 153,
                modes: vec![
                    mode(false, 'k', 5),
                    mode(true, 't', 5),
                    mode(true, 't', 6),
                    mode(true, 'l', 1),
                ],
            },
            Op::Settle,
            Op::Partition { side: 146 },
            Op::P10Kick {
                user: 191,
                chan: 59,
                member: 164,
            },
            Op::Heal,
            Op::Wait(272),
            Op::NodeDelay { node: 96, ms: 2000 },
            Op::P10Opmode {
                chan: 142,
                modes: vec![mode(true, 'p', 3)],
            },
            Op::Line {
                client: 82,
                line: MeshLine::Oper,
            },
            Op::SvcTopic {
                chan: 220,
                text: 49,
            },
            Op::Wait(8000),
            Op::Settle,
        ],
    );
}

/// Seed 6936, a crossing the guard let through: the hub squits the mesh under 1.5 s of lag, and on the relink the
/// tree bursts `#a +lk 7`, then its user sets `M #a +n-l+s` before the mesh's own net burst (`+plk 7`, composed before
/// it took the `-l`) has arrived. The equal-TS burst merges modes in the tree, so it ends with `+l 7` and the mesh
/// without, as two ircu2 servers would. The guard had counted the relink as a change of the mesh's channels, but the
/// service's `MODE #a` right after the squit replaced that mark with its own, earlier one, and nothing waited for the
/// relink's bursts.
#[test]
fn p10_fuzz_seed_6936_relink_burst_crossing_a_mode() {
    let mode = |add, letter, arg| DrawnMode { add, letter, arg };
    regression(
        6936,
        &[
            Op::PseudoIntro { which: 0 },
            Op::Wait(84),
            Op::BurstJoin {
                which: 12,
                chan: 171,
                ts: TsChoice::Newer(29),
                modes: vec![mode(true, 'k', 4)],
                op: true,
            },
            Op::P10Burst {
                chan: 252,
                ts: TsChoice::Same,
                modes: vec![mode(true, 'l', 2)],
            },
            Op::P10Lag { ms: 1500 },
            Op::P10SquitMesh,
            Op::SvcMode {
                chan: 183,
                modes: vec![mode(true, 'k', 7), mode(true, 'p', 6)],
            },
            Op::P10Mode {
                user: 26,
                chan: 114,
                modes: vec![mode(true, 'n', 2), mode(false, 'l', 2), mode(true, 's', 6)],
            },
            Op::Settle,
        ],
    );
}

/// Seed 1798175827: the services bot `X` creates `#a`, a pseudo-user of the service member burst-joins it and is
/// opped, and under 4 s of lag `X` leaves with `JOIN 0` before the pseudo-user's `JOIN` has reached the tree. The
/// tree destroyed `#a` and the `JOIN` created it again without the op, so the peer's view drops it and the op must be
/// sent again. The step of the `JOIN 0` named only `X`, whose numeric stays, so its scoped diff left `#a` out and
/// differed from the whole diff.
#[test]
fn p10_fuzz_seed_1798175827_part_all_leaves_a_channel_to_ours() {
    regression(
        1798175827,
        &[
            Op::Connect { node: 0, nick: 5 },
            Op::P10User {
                leaf: true,
                nick: 8,
                older: 53,
                account: false,
                umodes: 199,
            },
            Op::Connect { node: 1, nick: 7 },
            Op::P10User {
                leaf: false,
                nick: 2,
                older: 144,
                account: false,
                umodes: 34,
            },
            Op::PseudoIntro { which: 0 },
            Op::Connect {
                node: 144,
                nick: 170,
            },
            Op::Connect {
                node: 46,
                nick: 213,
            },
            Op::P10Create {
                user: 13,
                chan: 3,
                older: 195,
            },
            Op::Wait(231),
            Op::P10Lag { ms: 4000 },
            Op::P10Kill { target: 155 },
            Op::BurstJoin {
                which: 151,
                chan: 110,
                ts: TsChoice::Older(96),
                modes: vec![],
                op: false,
            },
            Op::BurstJoin {
                which: 163,
                chan: 39,
                ts: TsChoice::Newer(35),
                modes: vec![],
                op: true,
            },
            Op::P10PartAll { user: 40 },
            Op::Settle,
        ],
    );
}

/// Seed 1798174241: a mesh user creates `#b`, takes the nick `ann` and sets `+m`, while the gateway is stalled; the
/// tree meanwhile kills it for an older `ann` of its own. The `MODE` reached the tree after the kill, from a source it
/// no longer knew, and was dropped, while the peer's view had taken it: the tree kept `#b` without `+m`. The view now
/// takes back such lines when the peer removes their user before a fence shows them taken, and the diff sends the
/// mode again from our server (seed 1798172070 was the same with a ban).
#[test]
fn p10_fuzz_seed_1798174241_mode_crossing_a_collision_kill() {
    let mode = |add, letter, arg| DrawnMode { add, letter, arg };
    regression(
        1798174241,
        &[
            Op::Connect {
                node: 147,
                nick: 228,
            },
            Op::Line {
                client: 89,
                line: MeshLine::Join(184),
            },
            Op::Line {
                client: 172,
                line: MeshLine::Nick(70),
            },
            Op::P10Join {
                user: 233,
                chan: 31,
            },
            Op::Line {
                client: 161,
                line: MeshLine::Mode {
                    chan: 148,
                    modes: vec![mode(true, 'm', 7)],
                },
            },
            Op::GatewayStall,
            Op::Wait(245),
            Op::P10User {
                leaf: false,
                nick: 90,
                older: 125,
                account: false,
                umodes: 97,
            },
            Op::Settle,
        ],
    );
}

fn flag_of(c: char) -> Option<ChanFlag> {
    Some(match c {
        'i' => ChanFlag::InviteOnly,
        'm' => ChanFlag::Moderated,
        'n' => ChanFlag::NoExternal,
        't' => ChanFlag::TopicOps,
        's' => ChanFlag::Secret,
        'p' => ChanFlag::Private,
        'r' => ChanFlag::RegOnly,
        _ => return None,
    })
}
