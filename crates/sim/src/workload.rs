//! Workload generator: random Connect / NickChange / Quit from a 20-name nick pool, Probe, and
//! channel ops (join, part, kick, mode, topic, invite) over `#c0`-`#c4`.
//!
//! The workload is generated up front from its own ChaCha stream, so it does not depend on the
//! fault schedule or on how the world consumed its RNG. Sessions are tracked as generated, not
//! as confirmed: a `NickChange`, `Quit` or channel op is sent by a session an earlier `Connect`
//! opened on the same node, whatever the node answered. Kick, invite and +o/-o targets are any
//! session ever opened (possibly quit since, on any node). Channel ops are not validated: `apply`
//! voids the ones the rules reject (non-op kicks, wrong keys, ...), and nodes refuse them until
//! they are ready.
//!
//! The Hydra workload (`generate_hydra`) is a plan for real IRC clients rather than inject ops: Hydra
//! sessions (a primary and standbys on other servers), plain users, and timed actions (talk, handoffs, primary socket
//! closes, new attaches, joins). Attaches need tokens only a run produces, so a driver plays it (`tests/hydra.rs`).

use ircu3_core::event::{ChanFlag, ModeChange};
use ircu3_core::ids::SessionId;
use ircu3_node::io::InjectOp;
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha8Rng;

/// ChaCha stream for workloads (the world uses stream 0, faults stream 2).
pub const WORKLOAD_STREAM: u64 = 1;

/// Every nick a workload uses. Twenty names make collisions frequent.
pub const NICK_POOL: [&str; 20] = [
    "alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi", "ivan", "judy", "mallory",
    "niaj", "olivia", "peggy", "rupert", "sybil", "trent", "victor", "walter", "zoe",
];

/// Every channel a workload uses.
pub const CHANNEL_POOL: [&str; 5] = ["#c0", "#c1", "#c2", "#c3", "#c4"];

/// Every channel key a workload sets (`+k`) or joins with.
pub const KEY_POOL: [&str; 2] = ["k1", "k2"];

/// Number of operations and the relative weight of each kind (0 disables a kind).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkloadConfig {
    pub ops: usize,
    pub connect: u32,
    pub nick_change: u32,
    pub quit: u32,
    pub probe: u32,
    pub join: u32,
    pub part: u32,
    pub kick: u32,
    /// One `Mode` event of 1-2 changes: +o/-o, +b/-b, +k/-k, +i/-i.
    pub mode: u32,
    pub topic: u32,
    pub invite: u32,
}

impl Default for WorkloadConfig {
    /// 100 operations: connect 4, nick change 3, quit 2, probe 3, join 3, part 1, kick 1,
    /// mode 2, topic 1, invite 1.
    fn default() -> Self {
        WorkloadConfig {
            ops: 100,
            connect: 4,
            nick_change: 3,
            quit: 2,
            probe: 3,
            join: 3,
            part: 1,
            kick: 1,
            mode: 2,
            topic: 1,
            invite: 1,
        }
    }
}

impl WorkloadConfig {
    /// `ops` probes and nothing else.
    pub fn probes_only(ops: usize) -> WorkloadConfig {
        WorkloadConfig {
            ops,
            probe: 1,
            ..WorkloadConfig::none()
        }
    }

    /// `ops` operations, mostly channel ops: connect 3, nick change 1, quit 1, probe 1, join 6,
    /// part 2, kick 2, mode 4, topic 2, invite 1.
    pub fn channel_heavy(ops: usize) -> WorkloadConfig {
        WorkloadConfig {
            ops,
            connect: 3,
            nick_change: 1,
            quit: 1,
            probe: 1,
            join: 6,
            part: 2,
            kick: 2,
            mode: 4,
            topic: 2,
            invite: 1,
        }
    }

    /// Every weight 0.
    fn none() -> WorkloadConfig {
        WorkloadConfig {
            ops: 0,
            connect: 0,
            nick_change: 0,
            quit: 0,
            probe: 0,
            join: 0,
            part: 0,
            kick: 0,
            mode: 0,
            topic: 0,
            invite: 0,
        }
    }
}

/// One injection `at_ms` virtual milliseconds into the run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkloadOp {
    pub at_ms: u64,
    pub node: String,
    pub op: InjectOp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Connect,
    NickChange,
    Quit,
    Probe,
    Join,
    Part,
    Kick,
    Mode,
    Topic,
    Invite,
}

/// The seeded workload for a run, sorted by `at_ms` (uniform in `[0, duration_ms)`).
///
/// An op that needs a session (everything but `Connect` and `Probe`) drawn while no session is
/// open becomes a `Connect` (if connects are enabled; otherwise it is skipped). Session ids are
/// drawn from the RNG.
pub fn generate(
    seed: u64,
    nodes: &[String],
    duration_ms: u64,
    config: &WorkloadConfig,
) -> Vec<WorkloadOp> {
    let mut nodes = nodes.to_vec();
    nodes.sort();
    nodes.dedup();
    let weights = [
        (Kind::Connect, config.connect),
        (Kind::NickChange, config.nick_change),
        (Kind::Quit, config.quit),
        (Kind::Probe, config.probe),
        (Kind::Join, config.join),
        (Kind::Part, config.part),
        (Kind::Kick, config.kick),
        (Kind::Mode, config.mode),
        (Kind::Topic, config.topic),
        (Kind::Invite, config.invite),
    ];
    let total: u32 = weights.iter().map(|(_, w)| w).sum();
    if nodes.is_empty() || duration_ms == 0 || total == 0 {
        return Vec::new();
    }
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    rng.set_stream(WORKLOAD_STREAM);
    let mut times: Vec<u64> = (0..config.ops)
        .map(|_| rng.random_range(0..duration_ms))
        .collect();
    times.sort_unstable();
    // Open sessions in opening order: (session, home node).
    let mut sessions: Vec<(SessionId, String)> = Vec::new();
    // Every session ever opened: kick, invite and +o/-o targets.
    let mut ever: Vec<SessionId> = Vec::new();
    let mut out = Vec::with_capacity(times.len());
    for at_ms in times {
        let mut pick = rng.random_range(0..total);
        let mut i = 0;
        while pick >= weights[i].1 {
            pick -= weights[i].1;
            i += 1;
        }
        let mut kind = weights[i].0;
        if !matches!(kind, Kind::Connect | Kind::Probe) && sessions.is_empty() {
            if config.connect == 0 {
                continue;
            }
            kind = Kind::Connect;
        }
        let (node, op) = match kind {
            Kind::Connect => {
                let node = nodes[rng.random_range(0..nodes.len())].clone();
                let session = SessionId(rng.random::<u128>());
                sessions.push((session, node.clone()));
                ever.push(session);
                let op = InjectOp::Connect {
                    session,
                    nick: pick_nick(&mut rng),
                    ident: "sim".to_string(),
                    host: format!("client.{node}.sim"),
                };
                (node, op)
            }
            Kind::Quit => {
                let (session, node) = sessions.remove(rng.random_range(0..sessions.len()));
                let op = InjectOp::Quit {
                    session,
                    reason: "bye".to_string(),
                };
                (node, op)
            }
            Kind::Probe => {
                let node = nodes[rng.random_range(0..nodes.len())].clone();
                let op = InjectOp::Probe {
                    value: rng.random::<u64>(),
                };
                (node, op)
            }
            _ => {
                let (session, node) = sessions[rng.random_range(0..sessions.len())].clone();
                (node, session_op(&mut rng, kind, session, &ever))
            }
        };
        out.push(WorkloadOp { at_ms, node, op });
    }
    out
}

/// A nick change or channel op sent by `session`. Targets come from `ever`, which is never empty
/// (it holds `session`).
fn session_op(
    rng: &mut ChaCha8Rng,
    kind: Kind,
    session: SessionId,
    ever: &[SessionId],
) -> InjectOp {
    let target = |rng: &mut ChaCha8Rng| ever[rng.random_range(0..ever.len())];
    match kind {
        Kind::NickChange => InjectOp::NickChange {
            session,
            nick: pick_nick(rng),
        },
        Kind::Join => {
            let channel = pick_channel(rng);
            // One join in four offers a key, which may or may not be the channel's.
            let key = (rng.random_range(0..4) == 0).then(|| pick_key(rng));
            InjectOp::Join {
                session,
                channel,
                key,
            }
        }
        Kind::Part => InjectOp::Part {
            session,
            channel: pick_channel(rng),
            reason: "later".to_string(),
        },
        Kind::Kick => {
            let channel = pick_channel(rng);
            InjectOp::Kick {
                session,
                channel,
                target: target(rng),
                reason: "out".to_string(),
            }
        }
        Kind::Mode => {
            let channel = pick_channel(rng);
            let n = rng.random_range(1..=2);
            let changes = (0..n).map(|_| mode_change(rng, &target)).collect();
            InjectOp::Mode {
                session,
                channel,
                changes,
            }
        }
        Kind::Topic => {
            let channel = pick_channel(rng);
            // One topic in eight is empty: it clears the topic.
            let text = if rng.random_range(0..8) == 0 {
                String::new()
            } else {
                format!("topic {}", rng.random_range(0..100u32))
            };
            InjectOp::Topic {
                session,
                channel,
                text,
            }
        }
        Kind::Invite => {
            let channel = pick_channel(rng);
            InjectOp::Invite {
                session,
                channel,
                target: target(rng),
            }
        }
        Kind::Connect | Kind::Quit | Kind::Probe => {
            unreachable!("{kind:?} is generated by `generate`")
        }
    }
}

/// One of +o/-o (target from `target`), +b/-b, +k/-k, +i/-i.
fn mode_change(rng: &mut ChaCha8Rng, target: &impl Fn(&mut ChaCha8Rng) -> SessionId) -> ModeChange {
    match rng.random_range(0..7) {
        0 => ModeChange::Op {
            target: target(rng),
            on: true,
        },
        1 => ModeChange::Op {
            target: target(rng),
            on: false,
        },
        2 => ModeChange::Ban {
            mask: ban_mask(rng),
            on: true,
        },
        3 => ModeChange::Ban {
            mask: ban_mask(rng),
            on: false,
        },
        4 => ModeChange::Key(Some(pick_key(rng))),
        5 => ModeChange::Key(None),
        _ => ModeChange::Flag {
            flag: ChanFlag::InviteOnly,
            on: rng.random(),
        },
    }
}

fn pick_nick(rng: &mut ChaCha8Rng) -> String {
    NICK_POOL[rng.random_range(0..NICK_POOL.len())].to_string()
}

fn pick_channel(rng: &mut ChaCha8Rng) -> String {
    CHANNEL_POOL[rng.random_range(0..CHANNEL_POOL.len())].to_string()
}

fn pick_key(rng: &mut ChaCha8Rng) -> String {
    KEY_POOL[rng.random_range(0..KEY_POOL.len())].to_string()
}

/// `<nick>!*@*` for a pool nick: it bans whoever holds that nick when they join.
fn ban_mask(rng: &mut ChaCha8Rng) -> String {
    format!("{}!*@*", pick_nick(rng))
}

// ---- Hydra workload (hydra.md) ----

/// ChaCha stream for Hydra workloads (the world uses 0, workloads 1, faults 2, one-way drops 3).
pub const HYDRA_WORKLOAD_STREAM: u64 = 4;

/// Channels a Hydra workload uses; every session and plain user joins the first at setup.
pub const HYDRA_CHANNELS: [&str; 2] = ["#h0", "#h1"];

/// Hydra sessions per workload at most: each logs in with its own `DEFAULT_ACCOUNTS` account.
pub const MAX_HYDRA_WORKLOAD_SESSIONS: usize = 3;

/// A Hydra workload's shape: sessions, plain users, and the weights of the timed actions (0 disables a kind).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HydraWorkloadConfig {
    /// Hydra sessions (at most [`MAX_HYDRA_WORKLOAD_SESSIONS`]).
    pub sessions: usize,
    /// Standbys attached per session at setup: 1 up to this many (at most 3, and one per other server).
    pub max_standbys: usize,
    /// Ordinary (non-Hydra) users.
    pub plain_users: usize,
    /// Timed actions after setup.
    pub ops: usize,
    pub say: u32,
    pub plain_say: u32,
    pub handoff: u32,
    pub close_primary: u32,
    pub attach: u32,
    pub join: u32,
    pub plain_join: u32,
}

impl Default for HydraWorkloadConfig {
    /// Two sessions with up to two standbys, three plain users, 60 actions: say 8, plain say 6, handoff 2, close the
    /// primary 1, attach 2, join 1, plain join 1.
    fn default() -> Self {
        HydraWorkloadConfig {
            sessions: 2,
            max_standbys: 2,
            plain_users: 3,
            ops: 60,
            say: 8,
            plain_say: 6,
            handoff: 2,
            close_primary: 1,
            attach: 2,
            join: 1,
            plain_join: 1,
        }
    }
}

/// One Hydra session of a workload: nick `nick`, primary connection on `primary`, standbys on `standbys` (distinct,
/// none on `primary`). Session `i` logs in as `DEFAULT_ACCOUNTS[i]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HydraSessionSpec {
    pub nick: String,
    pub primary: String,
    pub standbys: Vec<String>,
}

/// A timed action of a Hydra workload. Sessions and users are indices into [`HydraWorkload`]; what an action does
/// depends on the run (the driver sends a session's lines through whichever connection is primary at the time).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HydraAction {
    /// The session's primary says something in `channel`.
    Say { session: usize, channel: String },
    /// Plain user `user` says something in `channel`.
    PlainSay { user: usize, channel: String },
    /// `HYDRA HANDOFF` on the session's primary.
    Handoff { session: usize },
    /// The primary's socket closes (the server hands the session off, or ends it without an eligible standby).
    ClosePrimary { session: usize },
    /// A new standby connection on `node` attaches with the session's latest token.
    Attach { session: usize, node: String },
    /// The session's primary joins `channel`.
    Join { session: usize, channel: String },
    /// Plain user `user` joins `channel`.
    PlainJoin { user: usize, channel: String },
}

/// `action` `at_ms` virtual milliseconds after setup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HydraOp {
    pub at_ms: u64,
    pub action: HydraAction,
}

/// A generated Hydra workload: setup (sessions, plain users' servers) and timed actions sorted by `at_ms`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HydraWorkload {
    pub sessions: Vec<HydraSessionSpec>,
    /// The server of each plain user (nick `pu<i>`).
    pub plain: Vec<String>,
    pub ops: Vec<HydraOp>,
}

/// The seeded Hydra workload over `nodes` (sorted, deduplicated) from its own stream ([`HYDRA_WORKLOAD_STREAM`]).
/// Session `i` is nick `hy<i>` with its primary on a random server and 1..=`max_standbys` standbys on distinct other
/// servers; without a second server there are no sessions. Action times are uniform in `[0, duration_ms)`.
pub fn generate_hydra(
    seed: u64,
    nodes: &[String],
    duration_ms: u64,
    config: &HydraWorkloadConfig,
) -> HydraWorkload {
    let mut nodes = nodes.to_vec();
    nodes.sort();
    nodes.dedup();
    if nodes.is_empty() {
        return HydraWorkload::default();
    }
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    rng.set_stream(HYDRA_WORKLOAD_STREAM);
    let pick =
        |rng: &mut ChaCha8Rng, from: &[String]| from[rng.random_range(0..from.len())].clone();
    let sessions_n = if nodes.len() < 2 {
        0
    } else {
        config.sessions.min(MAX_HYDRA_WORKLOAD_SESSIONS)
    };
    let max_standbys = config.max_standbys.min(3).min(nodes.len() - 1).max(1);
    let sessions: Vec<HydraSessionSpec> = (0..sessions_n)
        .map(|i| {
            let primary = pick(&mut rng, &nodes);
            let mut others: Vec<String> =
                nodes.iter().filter(|n| **n != primary).cloned().collect();
            let count = rng.random_range(1..=max_standbys);
            let mut standbys = Vec::with_capacity(count);
            for _ in 0..count {
                standbys.push(others.remove(rng.random_range(0..others.len())));
            }
            HydraSessionSpec {
                nick: format!("hy{i}"),
                primary,
                standbys,
            }
        })
        .collect();
    let plain: Vec<String> = (0..config.plain_users)
        .map(|_| pick(&mut rng, &nodes))
        .collect();
    let mut weights: Vec<(u8, u32)> = vec![
        (0, config.say),
        (1, config.plain_say),
        (2, config.handoff),
        (3, config.close_primary),
        (4, config.attach),
        (5, config.join),
        (6, config.plain_join),
    ];
    // A kind needs someone to act.
    weights.retain(|&(k, w)| {
        w > 0
            && match k {
                1 | 6 => !plain.is_empty(),
                _ => !sessions.is_empty(),
            }
    });
    let total: u32 = weights.iter().map(|(_, w)| w).sum();
    if duration_ms == 0 || total == 0 {
        return HydraWorkload {
            sessions,
            plain,
            ops: Vec::new(),
        };
    }
    let mut times: Vec<u64> = (0..config.ops)
        .map(|_| rng.random_range(0..duration_ms))
        .collect();
    times.sort_unstable();
    let channel = |rng: &mut ChaCha8Rng| {
        HYDRA_CHANNELS[rng.random_range(0..HYDRA_CHANNELS.len())].to_string()
    };
    let ops = times
        .into_iter()
        .map(|at_ms| {
            let mut p = rng.random_range(0..total);
            let mut i = 0;
            while p >= weights[i].1 {
                p -= weights[i].1;
                i += 1;
            }
            let session = |rng: &mut ChaCha8Rng| rng.random_range(0..sessions.len());
            let user = |rng: &mut ChaCha8Rng| rng.random_range(0..plain.len());
            let action = match weights[i].0 {
                0 => HydraAction::Say {
                    session: session(&mut rng),
                    channel: channel(&mut rng),
                },
                1 => HydraAction::PlainSay {
                    user: user(&mut rng),
                    channel: channel(&mut rng),
                },
                2 => HydraAction::Handoff {
                    session: session(&mut rng),
                },
                3 => HydraAction::ClosePrimary {
                    session: session(&mut rng),
                },
                4 => HydraAction::Attach {
                    session: session(&mut rng),
                    node: pick(&mut rng, &nodes),
                },
                5 => HydraAction::Join {
                    session: session(&mut rng),
                    channel: channel(&mut rng),
                },
                _ => HydraAction::PlainJoin {
                    user: user(&mut rng),
                    channel: channel(&mut rng),
                },
            };
            HydraOp { at_ms, action }
        })
        .collect();
    HydraWorkload {
        sessions,
        plain,
        ops,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::*;
    use ircu3_core::event::{ChanFlag, ModeChange};

    fn nodes() -> Vec<String> {
        ["a", "b", "c"].iter().map(|s| s.to_string()).collect()
    }

    fn wl(seed: u64, ops: usize) -> Vec<WorkloadOp> {
        generate(
            seed,
            &nodes(),
            10_000,
            &WorkloadConfig {
                ops,
                ..WorkloadConfig::default()
            },
        )
    }

    fn nick_of(op: &InjectOp) -> Option<&str> {
        match op {
            InjectOp::Connect { nick, .. } | InjectOp::NickChange { nick, .. } => Some(nick),
            _ => None,
        }
    }

    #[test]
    fn workload_uses_nick_pool() {
        let mut used: BTreeMap<&str, usize> = BTreeMap::new();
        for seed in 0..10 {
            for op in wl(seed, 200) {
                if let Some(nick) = nick_of(&op.op) {
                    let pooled = NICK_POOL
                        .iter()
                        .find(|&&n| n == nick)
                        .unwrap_or_else(|| panic!("{nick:?} is not in the nick pool"));
                    *used.entry(pooled).or_default() += 1;
                }
            }
        }
        assert_eq!(used.len(), NICK_POOL.len(), "every pool nick gets used");
        assert!(used.values().all(|&c| c > 1), "nicks collide: {used:?}");
        assert_eq!(NICK_POOL.iter().collect::<BTreeSet<_>>().len(), 20);
    }

    #[test]
    fn workload_is_seed_deterministic_and_sorted() {
        for seed in 0..20 {
            let w = wl(seed, 150);
            assert_eq!(w, wl(seed, 150), "seed {seed}");
            assert_eq!(w.len(), 150);
            assert!(w.windows(2).all(|p| p[0].at_ms <= p[1].at_ms));
            assert!(w.iter().all(|o| o.at_ms < 10_000));
            assert!(w.iter().all(|o| nodes().contains(&o.node)));
        }
        assert_ne!(wl(1, 50), wl(2, 50));
    }

    #[test]
    fn workload_mixes_every_kind() {
        let w = wl(0, 300);
        let count = |f: fn(&InjectOp) -> bool| w.iter().filter(|o| f(&o.op)).count();
        assert!(count(|o| matches!(o, InjectOp::Connect { .. })) > 0);
        assert!(count(|o| matches!(o, InjectOp::NickChange { .. })) > 0);
        assert!(count(|o| matches!(o, InjectOp::Quit { .. })) > 0);
        assert!(count(|o| matches!(o, InjectOp::Probe { .. })) > 0);
        assert!(count(|o| matches!(o, InjectOp::Join { .. })) > 0);
        assert!(count(|o| matches!(o, InjectOp::Part { .. })) > 0);
        assert!(count(|o| matches!(o, InjectOp::Kick { .. })) > 0);
        assert!(count(|o| matches!(o, InjectOp::Mode { .. })) > 0);
        assert!(count(|o| matches!(o, InjectOp::Topic { .. })) > 0);
        assert!(count(|o| matches!(o, InjectOp::Invite { .. })) > 0);
    }

    fn targets(op: &InjectOp) -> Vec<SessionId> {
        match op {
            InjectOp::Kick { target, .. } | InjectOp::Invite { target, .. } => vec![*target],
            InjectOp::Mode { changes, .. } => changes
                .iter()
                .filter_map(|c| match c {
                    ModeChange::Op { target, .. } => Some(*target),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        }
    }

    fn channel_of(op: &InjectOp) -> Option<&str> {
        match op {
            InjectOp::Join { channel, .. }
            | InjectOp::Part { channel, .. }
            | InjectOp::Kick { channel, .. }
            | InjectOp::Mode { channel, .. }
            | InjectOp::Topic { channel, .. }
            | InjectOp::Invite { channel, .. } => Some(channel),
            _ => None,
        }
    }

    #[test]
    fn channel_ops_use_the_channel_pool_and_every_mode_kind() {
        let mut used = BTreeSet::new();
        let (mut op_on, mut op_off, mut ban, mut unban) = (0, 0, 0, 0);
        let (mut key_set, mut key_clear, mut invite_only, mut keyed_joins) = (0, 0, 0, 0);
        for seed in 0..10 {
            for o in wl(seed, 300) {
                if let Some(ch) = channel_of(&o.op) {
                    assert!(CHANNEL_POOL.contains(&ch), "{ch} not in the pool");
                    used.insert(ch.to_string());
                }
                match &o.op {
                    InjectOp::Join { key: Some(k), .. } => {
                        assert!(KEY_POOL.contains(&k.as_str()));
                        keyed_joins += 1;
                    }
                    InjectOp::Mode { changes, .. } => {
                        assert!((1..=2).contains(&changes.len()), "{changes:?}");
                        for c in changes {
                            match c {
                                ModeChange::Op { on: true, .. } => op_on += 1,
                                ModeChange::Op { on: false, .. } => op_off += 1,
                                ModeChange::Ban { on: true, .. } => ban += 1,
                                ModeChange::Ban { on: false, .. } => unban += 1,
                                ModeChange::Key(Some(k)) => {
                                    assert!(KEY_POOL.contains(&k.as_str()));
                                    key_set += 1;
                                }
                                ModeChange::Key(None) => key_clear += 1,
                                ModeChange::Flag {
                                    flag: ChanFlag::InviteOnly,
                                    ..
                                } => invite_only += 1,
                                other => panic!("unexpected mode change {other:?}"),
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        assert_eq!(used.len(), CHANNEL_POOL.len(), "{used:?}");
        for (what, n) in [
            ("+o", op_on),
            ("-o", op_off),
            ("+b", ban),
            ("-b", unban),
            ("+k", key_set),
            ("-k", key_clear),
            ("+i/-i", invite_only),
            ("keyed join", keyed_joins),
        ] {
            assert!(n > 0, "no {what}");
        }
    }

    #[test]
    fn channel_weights_are_configurable() {
        let only_joins = WorkloadConfig {
            ops: 60,
            connect: 1,
            nick_change: 0,
            quit: 0,
            probe: 0,
            join: 3,
            part: 0,
            kick: 0,
            mode: 0,
            topic: 0,
            invite: 0,
        };
        let w = generate(5, &nodes(), 10_000, &only_joins);
        assert_eq!(w.len(), 60);
        assert!(
            w.iter()
                .all(|o| matches!(o.op, InjectOp::Connect { .. } | InjectOp::Join { .. }))
        );
        assert!(
            w.iter()
                .filter(|o| matches!(o.op, InjectOp::Join { .. }))
                .count()
                > 20
        );
        // The channel-heavy mix is mostly channel ops.
        let heavy = generate(5, &nodes(), 10_000, &WorkloadConfig::channel_heavy(400));
        let chan = heavy.iter().filter(|o| channel_of(&o.op).is_some()).count();
        assert!(chan * 2 > heavy.len(), "{chan} of {}", heavy.len());
    }

    #[test]
    fn sessions_are_rng_drawn_unique_and_used_on_their_home_node() {
        for seed in 0..20 {
            let mut open: BTreeMap<SessionId, String> = BTreeMap::new();
            let mut ever = BTreeSet::new();
            for o in wl(seed, 200) {
                match &o.op {
                    InjectOp::Connect { session, .. } => {
                        assert!(ever.insert(*session), "fresh session id");
                        open.insert(*session, o.node.clone());
                    }
                    InjectOp::NickChange { session, .. } => {
                        assert_eq!(open.get(session), Some(&o.node), "open, same node");
                    }
                    InjectOp::Quit { session, .. } => {
                        assert_eq!(open.remove(session), Some(o.node.clone()));
                    }
                    InjectOp::Probe { .. } => {}
                    InjectOp::Join { session, .. }
                    | InjectOp::Part { session, .. }
                    | InjectOp::Kick { session, .. }
                    | InjectOp::Mode { session, .. }
                    | InjectOp::Topic { session, .. }
                    | InjectOp::Invite { session, .. } => {
                        assert_eq!(open.get(session), Some(&o.node), "actor open, same node");
                    }
                    other => panic!("unexpected op {other:?}"),
                }
                // Kick, invite and +o/-o targets name a session opened earlier (open or quit).
                for target in targets(&o.op) {
                    assert!(ever.contains(&target), "target {target} was opened earlier");
                }
            }
            // Ids come from the RNG, not a counter.
            assert!(ever.iter().any(|s| s.0 > u128::from(u64::MAX)));
        }
    }

    #[test]
    fn probes_only_and_empty_inputs() {
        let w = generate(3, &nodes(), 1_000, &WorkloadConfig::probes_only(40));
        assert_eq!(w.len(), 40);
        assert!(w.iter().all(|o| matches!(o.op, InjectOp::Probe { .. })));
        assert!(generate(3, &[], 1_000, &WorkloadConfig::default()).is_empty());
        assert!(generate(3, &nodes(), 0, &WorkloadConfig::default()).is_empty());
        // Nick changes without connects have no session to name: skipped.
        let no_connect = WorkloadConfig {
            ops: 50,
            connect: 0,
            nick_change: 1,
            quit: 1,
            probe: 0,
            join: 1,
            part: 1,
            kick: 1,
            mode: 1,
            topic: 1,
            invite: 1,
        };
        assert!(generate(3, &nodes(), 1_000, &no_connect).is_empty());
    }

    // ---- Hydra workload ----

    fn hydra(seed: u64) -> HydraWorkload {
        generate_hydra(seed, &nodes(), 20_000, &HydraWorkloadConfig::default())
    }

    #[test]
    fn hydra_workload_is_seed_deterministic_and_sorted() {
        for seed in 0..30 {
            let w = hydra(seed);
            assert_eq!(w, hydra(seed), "seed {seed}");
            assert!(w.ops.windows(2).all(|p| p[0].at_ms <= p[1].at_ms));
            assert!(w.ops.iter().all(|o| o.at_ms < 20_000));
            assert_eq!(w.ops.len(), HydraWorkloadConfig::default().ops);
        }
        assert_ne!(hydra(1), hydra(2));
    }

    #[test]
    fn hydra_sessions_have_distinct_standby_servers_other_than_the_primarys() {
        let cfg = HydraWorkloadConfig::default();
        let mut standby_counts = BTreeSet::new();
        for seed in 0..50 {
            let w = hydra(seed);
            assert_eq!(w.sessions.len(), cfg.sessions);
            assert_eq!(w.plain.len(), cfg.plain_users);
            for s in &w.sessions {
                assert!(nodes().contains(&s.primary));
                assert!((1..=cfg.max_standbys).contains(&s.standbys.len()), "{s:?}");
                let distinct: BTreeSet<&String> = s.standbys.iter().collect();
                assert_eq!(distinct.len(), s.standbys.len(), "{s:?}");
                assert!(!s.standbys.contains(&s.primary), "{s:?}");
                assert!(s.standbys.iter().all(|n| nodes().contains(n)));
                standby_counts.insert(s.standbys.len());
            }
            let nicks: BTreeSet<&String> = w.sessions.iter().map(|s| &s.nick).collect();
            assert_eq!(nicks.len(), w.sessions.len());
            assert!(w.plain.iter().all(|n| nodes().contains(n)));
        }
        assert_eq!(
            standby_counts.len(),
            cfg.max_standbys,
            "every standby count drawn"
        );
    }

    #[test]
    fn hydra_ops_name_known_sessions_users_nodes_and_channels_and_mix_every_kind() {
        let mut kinds = BTreeSet::new();
        for seed in 0..30 {
            let w = hydra(seed);
            for op in &w.ops {
                let (kind, session, user, node, channel) = match &op.action {
                    HydraAction::Say { session, channel } => {
                        ("say", Some(session), None, None, Some(channel))
                    }
                    HydraAction::PlainSay { user, channel } => {
                        ("plain_say", None, Some(user), None, Some(channel))
                    }
                    HydraAction::Handoff { session } => {
                        ("handoff", Some(session), None, None, None)
                    }
                    HydraAction::ClosePrimary { session } => {
                        ("close", Some(session), None, None, None)
                    }
                    HydraAction::Attach { session, node } => {
                        ("attach", Some(session), None, Some(node), None)
                    }
                    HydraAction::Join { session, channel } => {
                        ("join", Some(session), None, None, Some(channel))
                    }
                    HydraAction::PlainJoin { user, channel } => {
                        ("plain_join", None, Some(user), None, Some(channel))
                    }
                };
                kinds.insert(kind);
                assert!(session.is_none_or(|&s| s < w.sessions.len()));
                assert!(user.is_none_or(|&u| u < w.plain.len()));
                assert!(node.is_none_or(|n| nodes().contains(n)));
                assert!(channel.is_none_or(|c| HYDRA_CHANNELS.contains(&c.as_str())));
            }
        }
        assert_eq!(kinds.len(), 7, "{kinds:?}");
    }

    #[test]
    fn hydra_workload_clamps_sessions_and_standbys_and_handles_empty_inputs() {
        let cfg = HydraWorkloadConfig {
            sessions: 9,
            max_standbys: 9,
            ..HydraWorkloadConfig::default()
        };
        let w = generate_hydra(4, &nodes(), 1_000, &cfg);
        assert_eq!(w.sessions.len(), MAX_HYDRA_WORKLOAD_SESSIONS);
        assert!(w.sessions.iter().all(|s| s.standbys.len() <= 3));
        let two = vec!["a".to_string(), "b".to_string()];
        let w = generate_hydra(4, &two, 1_000, &cfg);
        assert!(w.sessions.iter().all(|s| s.standbys.len() == 1));
        assert_eq!(
            generate_hydra(4, &[], 1_000, &cfg),
            HydraWorkload::default()
        );
        let one = vec!["a".to_string()];
        assert!(
            generate_hydra(4, &one, 1_000, &cfg).sessions.is_empty(),
            "no standby server"
        );
        assert!(generate_hydra(4, &nodes(), 0, &cfg).ops.is_empty());
    }
}
