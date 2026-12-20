//! The soak phase: a seeded random driver with clients on both sides of the gateway link, then the full visible state
//! compared between the two sides.
//!
//! Per seed ([`SEED_ENV`], a comma-separated list; [`DEFAULT_SEEDS`] when unset) the driver connects clients on every
//! mesh server that takes clients and on ircu2, creates four channels and draws [`OPS_ENV`] operations
//! ([`DEFAULT_OPS`] when unset): connects, quits, nick changes (to free nicks, and races of two clients on the two
//! sides taking one nick, or registering with it, at the same moment: the collisions ircu2's `ms_nick` settles with
//! kills), joins (with keys, after invites), parts, kicks, channel modes from channel operators (`o v b k l i m n t s
//! p r D`, up to three per line), topics, invites, away, `+i`, operators' `OPMODE`, `CLEARMODE` and `KILL`, and ircu2's
//! operator dropping the gateway link (`SQUIT`) and linking it again, with operations on both sides while it is down
//! (even seeds; odd seeds set `+D` instead, see [`delayed_joins`]).
//! Every nick comes from one small pool, so nicks collide across the border.
//!
//! Observers (one on every mesh server and one on ircu2) sit in two of the channels and never act. Every
//! [`CHECK_EVERY`] operations and at the end, the driver waits for the network to settle and compares, between
//! clients that must see the same thing (per channel: its operators, its other members, and outsiders; for users: the
//! observers, who share their channels):
//!
//! - per channel: `NAMES` with prefixes, `MODE` with its parameters and `329`, `TOPIC` with setter and time (`333`),
//!   the ban list with setter and time, and `WHO` of the channel, in the default reply and as Irssi's WHOX join
//!   query ([`WHOX_IRSSI`]);
//! - per nick of the pool, observer and operator: `WHOIS` (every line but the idle time `317`), so a user one side has
//!   and the other lacks shows as `401` against `311`;
//! - `LIST`, and the global counts of `LUSERS` (`251` without its server count, `252`, `254`).
//!
//! A difference that persists through [`SETTLE_TRIES`] comparisons is a failed check, reported with the seed and a
//! line diff; the operations of each seed are written to `tests-output/gateway-ircu2/soak-<features>-<seed>.log`.
//!
//! The comparison tolerates the documented differences of ban lists ([`ban_lists`]: bans from a burst, the order of
//! one line's bans, set times a second apart) and the limit and key ircu2 may keep after a relink
//! ([`KeptLimitKey`]), and nothing else.
//!
//! Changes of one channel that cross on the P10 link (one made on each side before either saw the other's) can end
//! differently on the two ends between two ircu2 servers too (docs/known-issues.md, "Changes that cross on the P10
//! link"). As in the P10 border fuzz (`crates/sim/tests/p10_fuzz.rs`, `Run::uncross`), the driver spaces a channel
//! change from the other side's last change of that channel by [`CROSSING`], counts a quit or a kill as a change of
//! every channel the user was in, and a link drop or relink as a change of every channel by both sides, once the
//! relink's net bursts have ended. Everything else runs concurrently, including nick changes that collide.
//!
//! The seed fixes the driver's draws; which draw applies to whom follows the clients' view of the network, so a run
//! is reproducible in what it does, not to the millisecond.

use super::*;

/// Env var: the seeds of the soak phase, comma-separated.
pub(super) const SEED_ENV: &str = "IRCU3_SOAK_SEED";
/// Env var: operations per seed (`0` skips the soak).
pub(super) const OPS_ENV: &str = "IRCU3_SOAK_OPS";
/// Env var: `1` runs only the link and the soak, without the scripted phases.
pub(super) const ONLY_ENV: &str = "IRCU3_SOAK_ONLY";
/// One seed that sets `+D` and one that drops the link ([`delayed_joins`]).
const DEFAULT_SEEDS: [u64; 2] = [1, 2];
const DEFAULT_OPS: usize = 200;
/// A settle and a full comparison every this many operations.
const CHECK_EVERY: usize = 100;
/// How long a channel change of one side may still be on the link when the other side changes the channel: the
/// mesh's propagation to the gateway, the gateway's relay, ircu2's; generous against both.
const CROSSING: Duration = Duration::from_secs(3);
/// Comparisons at a settle point before a difference counts: the first after [`SETTLE_FIRST`], the others
/// [`SETTLE_AGAIN`] apart.
const SETTLE_TRIES: usize = 5;
const SETTLE_FIRST: Duration = Duration::from_secs(3);
const SETTLE_AGAIN: Duration = Duration::from_secs(5);
/// How long a relink's net bursts may take to end.
const BURST: Duration = Duration::from_secs(60);
/// Live soak clients per side at most.
const PER_SIDE: usize = 6;
/// Soak clients per side at the start of a seed.
const START_PER_SIDE: usize = 4;
/// One nick pool for both sides: nicks collide across the border.
const NICKS: [&str; 12] = [
    "ann", "bob", "cid", "dee", "eve", "fay", "gus", "hal", "ivy", "jon", "kim", "lou",
];
/// The mesh servers that take clients.
const MESH_SERVERS: [&str; 5] = ["hub1", "hub2", "hub3", "leaf1", "leaf2"];
/// The observers' nicks: one per mesh server (in [`MESH_SERVERS`] order), then the one on ircu2.
const OBSERVERS: [&str; 6] = ["wh1", "wh2", "wh3", "wl1", "wl2", "wtwo"];
/// Channels per seed; the observers sit in the first [`OBSERVED`].
const CHANNELS: usize = 4;
const OBSERVED: usize = 2;
const BAN_MASKS: [&str; 5] = [
    "*!*@ban.example",
    "ann!*@*",
    "*!bob@*",
    "c*!*@*",
    "*!*@*.soak.example",
];
const KEYS: [&str; 3] = ["k1", "k2", "key3"];
/// The WHOX fields and query type Irssi asks for when it joins a channel (`WHOX_CHANNEL_FULL_CMD` in Irssi's
/// `src/irc/core/channels-query.c`); it takes a `354` as its own only with this query type.
const WHOX_IRSSI: &str = "%tcuhnfdar,743";
/// A channel that never exists, named after the channel in each `NAMES` query ([`Soak::names_view`]).
const NAMES_SENTINEL: &str = "#soak-sentinel";

/// The soak knobs from the environment.
pub(super) struct SoakConfig {
    pub seeds: Vec<u64>,
    pub ops: usize,
}

impl SoakConfig {
    pub(super) fn from_env() -> anyhow::Result<SoakConfig> {
        let seeds = match std::env::var(SEED_ENV) {
            Ok(v) if !v.trim().is_empty() => v
                .split(',')
                .map(|s| {
                    s.trim()
                        .parse::<u64>()
                        .with_context(|| format!("{SEED_ENV}: {s:?} is not a seed"))
                })
                .collect::<anyhow::Result<Vec<u64>>>()?,
            _ => DEFAULT_SEEDS.to_vec(),
        };
        let ops = match std::env::var(OPS_ENV) {
            Ok(v) if !v.trim().is_empty() => v
                .trim()
                .parse()
                .with_context(|| format!("{OPS_ENV}: {v:?} is not a count"))?,
            _ => DEFAULT_OPS,
        };
        Ok(SoakConfig { seeds, ops })
    }

    /// Whether only the soak runs (`IRCU3_SOAK_ONLY=1`).
    pub(super) fn only() -> bool {
        std::env::var(ONLY_ENV).ok().as_deref() == Some("1")
    }
}

/// SplitMix64: small, seedable, and the same on every platform.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A number in `0..n` (`n > 0`).
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    /// True with probability `per_mille / 1000`.
    fn chance(&mut self, per_mille: u64) -> bool {
        self.next() % 1000 < per_mille
    }

    fn pick<T: Clone>(&mut self, v: &[T]) -> Option<T> {
        (!v.is_empty()).then(|| v[self.below(v.len())].clone())
    }
}

/// What a soak client believes about itself, from the lines its server sent it.
struct Member {
    /// Index in `Suite::c`.
    idx: usize,
    /// Channels joined (lowercase) and whether opped there.
    chans: BTreeMap<String, bool>,
    /// Channels joined or tried: a superset of what the client may be in, for the crossing guard.
    tried: BTreeSet<String>,
    away: bool,
    invisible: bool,
}

/// One comparison: `what`, the reference viewer's reply and another viewer's.
struct Compared {
    what: String,
    reference: String,
    on: String,
    want: Vec<String>,
    got: Vec<String>,
}

/// The driver of one seed.
struct Soak<'a, 'r> {
    s: &'a mut Suite<'r>,
    seed: u64,
    features: bool,
    rng: Rng,
    started: Instant,
    chans: Vec<String>,
    /// The side that mostly changes each channel for now: it changes now and then, so that both sides act on every
    /// channel without the crossing guard holding every other operation.
    owner: Vec<Side>,
    members: Vec<Member>,
    observers: Vec<usize>,
    /// The operators: on the mesh and on ircu2.
    mesh_oper: usize,
    ircu2_oper: usize,
    /// When each side last changed each channel.
    touched: BTreeMap<(Side, String), Instant>,
    /// Keys seen set on each channel.
    keys: BTreeMap<String, String>,
    link_down: bool,
    mesh_names: Vec<String>,
    mesh_addrs: Vec<(String, String)>,
    ircu2_addr: String,
    serial: u64,
    /// Lines sent and connects tried by the operations so far.
    acts: u64,
    log: Vec<String>,
    failed: usize,
    /// Whether this seed sets `+D` (odd seeds) instead of dropping the link (even seeds), see [`delayed_joins`].
    delayed_joins: bool,
    /// The limits and keys ircu2 may hold without the mesh since the last relink.
    kept: KeptLimitKey,
}

/// Runs the soak for every seed of `config` on the linked network.
pub(super) async fn soak(
    s: &mut Suite<'_>,
    cluster: &ircu3_harness::docker::DockerCluster,
    ircu2_addr: &str,
    mesh_names: &[String],
    features: bool,
    config: &SoakConfig,
) -> anyhow::Result<()> {
    if config.ops == 0 {
        s.r.note("soak: skipped (0 operations)");
        return Ok(());
    }
    let mut mesh_addrs = Vec::new();
    for m in MESH_SERVERS {
        mesh_addrs.push((m.to_string(), cluster.client_addr(m, false).await?));
    }
    for &seed in &config.seeds {
        let base = s.c.len();
        let (outcome, failed) = {
            let mut k = Soak {
                s: &mut *s,
                seed,
                features,
                rng: Rng(seed),
                started: Instant::now(),
                chans: (0..CHANNELS)
                    .map(|i| format!("#soak{seed}-{}", (b'a' + i as u8) as char))
                    .collect(),
                owner: Vec::new(),
                members: Vec::new(),
                observers: Vec::new(),
                mesh_oper: G,
                ircu2_oper: H,
                touched: BTreeMap::new(),
                keys: BTreeMap::new(),
                link_down: false,
                mesh_names: mesh_names.to_vec(),
                mesh_addrs: mesh_addrs.clone(),
                ircu2_addr: ircu2_addr.to_string(),
                serial: 0,
                acts: 0,
                log: Vec::new(),
                failed: 0,
                delayed_joins: delayed_joins(seed),
                kept: KeptLimitKey::default(),
            };
            k.s.r.phase(&format!("soak seed={seed}"));
            let outcome = k.run(config.ops).await;
            k.write_log();
            k.leave().await;
            (outcome, k.failed)
        };
        s.c.truncate(base);
        outcome?;
        s.r.note(format!(
            "soak seed={seed} ops={}: {failed} failed checks{}",
            config.ops,
            if failed > 0 {
                format!(
                    "; again with {SEED_ENV}={seed} {OPS_ENV}={} {ONLY_ENV}=1",
                    config.ops
                )
            } else {
                String::new()
            }
        ));
    }
    Ok(())
}

impl Soak<'_, '_> {
    async fn run(&mut self, ops: usize) -> anyhow::Result<()> {
        for i in 0..CHANNELS {
            self.owner
                .push(if i % 2 == 0 { Side::Mesh } else { Side::Ircu2 });
        }
        // The starting clients, each side's first creating the channels it owns, then the observers.
        for n in 0..START_PER_SIDE {
            for side in [Side::Mesh, Side::Ircu2] {
                let server = if side == Side::Mesh {
                    Some(n % MESH_SERVERS.len())
                } else {
                    None
                };
                self.connect(side, server, None).await;
            }
        }
        for i in 0..CHANNELS {
            let chan = self.chans[i].clone();
            let side = self.owner[i];
            let creators = self.live_on(side);
            if let Some(&m) = creators.first() {
                self.join(m, &chan, None).await;
            }
        }
        // The observers join once the creations reached every server, so that they are plain members.
        tokio::time::sleep(SETTLE_FIRST).await;
        self.observers().await?;
        self.touch_all();
        tokio::time::sleep(SETTLE_FIRST).await;
        // An operation is a draw that sent something: a draw that finds nobody to act (no operator on the channel, no
        // free nick) is drawn again, a bounded number of times.
        let mut n = 0;
        let mut draws = 0;
        while n < ops && draws < ops * 20 {
            draws += 1;
            self.absorb();
            let before = self.acts;
            self.step().await;
            if self.acts == before {
                continue;
            }
            n += 1;
            tokio::time::sleep(Duration::from_millis(self.rng.below(120) as u64)).await;
            if n % CHECK_EVERY == 0 && n < ops {
                self.settle(&format!("after {n} operations")).await?;
            }
        }
        self.settle(&format!("at the end ({n} operations)")).await
    }

    fn log(&mut self, entry: String) {
        let t = self.started.elapsed();
        self.log
            .push(format!("[{:>8.3}s] {entry}", t.as_secs_f64()));
    }

    fn write_log(&self) {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests-output/gateway-ircu2");
        let tag = if self.features { "on" } else { "off" };
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join(format!("soak-features-{tag}-{}.log", self.seed));
        if let Err(e) = std::fs::write(&path, self.log.join("\n") + "\n") {
            eprintln!("soak: writing {}: {e:#}", path.display());
        }
    }

    /// The live soak clients (indexes into `members`) on `side`.
    fn live_on(&self, side: Side) -> Vec<usize> {
        (0..self.members.len())
            .filter(|&m| {
                let c = &self.s.c[self.members[m].idx];
                c.side == side && !c.irc.is_closed()
            })
            .collect()
    }

    fn live(&self) -> Vec<usize> {
        (0..self.members.len())
            .filter(|&m| !self.s.c[self.members[m].idx].irc.is_closed())
            .collect()
    }

    fn nick(&self, m: usize) -> String {
        self.s.c[self.members[m].idx].nick.clone()
    }

    fn side(&self, m: usize) -> Side {
        self.s.c[self.members[m].idx].side
    }

    /// The nicks in use by live soak clients (lowercase).
    fn nicks_in_use(&self) -> BTreeSet<String> {
        self.live()
            .into_iter()
            .map(|m| self.nick(m).to_lowercase())
            .collect()
    }

    fn free_nicks(&self) -> Vec<&'static str> {
        let used = self.nicks_in_use();
        NICKS
            .iter()
            .copied()
            .filter(|n| !used.contains(*n))
            .collect()
    }

    /// Soak clients in `chan` (per their own server), on `side` if given, operators only if `ops`.
    fn in_chan(&self, chan: &str, side: Option<Side>, ops: bool) -> Vec<usize> {
        self.live()
            .into_iter()
            .filter(|&m| side.is_none_or(|s| self.side(m) == s))
            .filter(|&m| {
                self.members[m]
                    .chans
                    .get(chan)
                    .is_some_and(|&op| op || !ops)
            })
            .collect()
    }

    fn not_in_chan(&self, chan: &str, side: Side) -> Vec<usize> {
        self.live_on(side)
            .into_iter()
            .filter(|&m| !self.members[m].chans.contains_key(chan))
            .collect()
    }

    /// Reads every soak client's lines into what it believes about itself, and the keys seen.
    fn absorb(&mut self) {
        for m in 0..self.members.len() {
            let idx = self.members[m].idx;
            self.s.c[idx].drain();
            let lines = std::mem::take(&mut self.s.c[idx].buf);
            for raw in lines {
                let Some(l) = parsed(&raw) else { continue };
                self.apply_line(m, &l);
            }
        }
    }

    fn apply_line(&mut self, m: usize, l: &IrcLine) {
        let idx = self.members[m].idx;
        let me = self.s.c[idx].nick.clone();
        let from_me = eq_ic(src_nick(l), &me);
        let p = |i: usize| {
            l.params
                .get(i)
                .map(|s| s.to_lowercase())
                .unwrap_or_default()
        };
        match l.command.as_str() {
            "JOIN" if from_me => {
                let chan = p(0);
                self.members[m].chans.entry(chan).or_insert(false);
            }
            "PART" if from_me => {
                self.members[m].chans.remove(&p(0));
            }
            "KICK" if eq_ic(&p(1), &me) => {
                self.members[m].chans.remove(&p(0));
            }
            "NICK" if from_me => {
                if let Some(new) = l.params.first() {
                    self.s.c[idx].nick = new.clone();
                }
            }
            "353" => {
                let chan = p(2);
                for entry in l.params.last().map(String::as_str).unwrap_or("").split(' ') {
                    let name = entry.trim_start_matches(['@', '+']);
                    if eq_ic(name, &me) {
                        self.members[m]
                            .chans
                            .insert(chan.clone(), entry.starts_with('@'));
                    }
                }
            }
            "MODE" if l.params.first().is_some_and(|c| c.starts_with('#')) => {
                let chan = p(0);
                let mut plus = true;
                let mut args = l.params.iter().skip(2);
                for ch in l.params.get(1).map(String::as_str).unwrap_or("").chars() {
                    match ch {
                        '+' => plus = true,
                        '-' => plus = false,
                        'o' | 'v' | 'b' | 'k' | 'A' | 'U' => {
                            let arg = args.next().cloned().unwrap_or_default();
                            if ch == 'o' && eq_ic(&arg, &me) {
                                if let Some(op) = self.members[m].chans.get_mut(&chan) {
                                    *op = plus;
                                }
                            } else if ch == 'k' {
                                if plus {
                                    self.keys.insert(chan.clone(), arg);
                                } else {
                                    self.keys.remove(&chan);
                                }
                            }
                        }
                        'l' if plus => {
                            args.next();
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    /// Spaces a change of `chans` by `side` from the other side's last change of them ([`CROSSING`]), then records it.
    async fn guard(&mut self, side: Side, chans: &[String]) {
        let other = match side {
            Side::Mesh => Side::Ircu2,
            Side::Ircu2 => Side::Mesh,
        };
        let last = chans
            .iter()
            .filter_map(|c| self.touched.get(&(other, c.clone())).copied())
            .max();
        if let Some(at) = last {
            let until = at + CROSSING;
            if Instant::now() < until {
                tokio::time::sleep_until(until).await;
            }
        }
        let now = Instant::now();
        for c in chans {
            self.touched.insert((side, c.clone()), now);
        }
    }

    /// Waits until no change of either side can still be on the link, and records a change of every channel by both
    /// sides.
    async fn guard_all(&mut self) {
        if let Some(&at) = self.touched.values().max() {
            let until = at + CROSSING;
            if Instant::now() < until {
                tokio::time::sleep_until(until).await;
            }
        }
        self.touch_all();
    }

    fn touch_all(&mut self) {
        let now = Instant::now();
        for c in self.chans.clone() {
            self.touched.insert((Side::Mesh, c.clone()), now);
            self.touched.insert((Side::Ircu2, c), now);
        }
    }

    fn send(&mut self, m: usize, line: &str) {
        let label = self.s.c[self.members[m].idx].label();
        self.acts += 1;
        self.log(format!("{label}: {line}"));
        self.s.c[self.members[m].idx].send(line);
    }

    fn oper_send(&mut self, side: Side, line: &str) {
        let idx = match side {
            Side::Mesh => self.mesh_oper,
            Side::Ircu2 => self.ircu2_oper,
        };
        let label = self.s.c[idx].label();
        self.acts += 1;
        self.log(format!("{label}: {line}"));
        self.s.c[idx].send(line);
    }

    // -----------------------------------------------------------------------------------------------------------
    // Clients.

    /// The address and server name of a client of `side` (on mesh server `server`, or a random one).
    fn place(&mut self, side: Side, server: Option<usize>) -> (String, String) {
        match side {
            Side::Ircu2 => (self.ircu2_addr.clone(), IRCU2_NAME.to_string()),
            Side::Mesh => {
                let i = server.unwrap_or_else(|| self.rng.below(MESH_SERVERS.len()));
                let (name, addr) = self.mesh_addrs[i].clone();
                (addr, format!("{name}.testnet"))
            }
        }
    }

    /// Connects a soak client on `side` with `nick` (a free one of the pool if `None`).
    async fn connect(&mut self, side: Side, server: Option<usize>, nick: Option<&str>) {
        let nick = match nick {
            Some(n) => n.to_string(),
            None => match self.rng.pick(&self.free_nicks()) {
                Some(n) => n.to_string(),
                None => return,
            },
        };
        let (addr, server) = self.place(side, server);
        self.acts += 1;
        self.log(format!("connect {}/{nick}@{server}", side.name()));
        let attempt = tokio::time::timeout(
            SEE * 2,
            connect(&addr, false, IrcConnectOpts::new(&nick), side, &server),
        )
        .await;
        self.admit(&nick, attempt);
    }

    fn admit(
        &mut self,
        nick: &str,
        attempt: Result<anyhow::Result<Cl>, tokio::time::error::Elapsed>,
    ) {
        match attempt {
            Ok(Ok(cl)) => {
                self.s.c.push(cl);
                self.members.push(Member {
                    idx: self.s.c.len() - 1,
                    chans: BTreeMap::new(),
                    tried: BTreeSet::new(),
                    away: false,
                    invisible: false,
                });
            }
            Ok(Err(e)) => self.log(format!("connect {nick} failed: {}", first_line(&e))),
            Err(_) => self.log(format!("connect {nick} timed out")),
        }
    }

    /// Two clients, one per side, register one free nick at the same moment.
    async fn connect_race(&mut self) {
        let Some(nick) = self.rng.pick(&self.free_nicks()) else {
            return;
        };
        let (ma, ms) = self.place(Side::Mesh, None);
        let (ia, is) = self.place(Side::Ircu2, None);
        self.acts += 1;
        self.log(format!("connect race {nick}: mesh@{ms} and ircu2@{is}"));
        let (a, b) = tokio::join!(
            tokio::time::timeout(
                SEE * 2,
                connect(&ma, false, IrcConnectOpts::new(nick), Side::Mesh, &ms)
            ),
            tokio::time::timeout(
                SEE * 2,
                connect(&ia, false, IrcConnectOpts::new(nick), Side::Ircu2, &is)
            ),
        );
        self.admit(nick, a);
        self.admit(nick, b);
    }

    /// The observers: one per mesh server and one on ircu2, in the observed channels.
    async fn observers(&mut self) -> anyhow::Result<()> {
        for (i, nick) in OBSERVERS.iter().enumerate() {
            let (side, (addr, server)) = if i < MESH_SERVERS.len() {
                (Side::Mesh, self.place(Side::Mesh, Some(i)))
            } else {
                (Side::Ircu2, self.place(Side::Ircu2, None))
            };
            let cl = connect(&addr, false, IrcConnectOpts::new(nick), side, &server)
                .await
                .with_context(|| format!("soak observer {nick} on {server}"))?;
            self.s.c.push(cl);
            let idx = self.s.c.len() - 1;
            self.observers.push(idx);
            for chan in &self.chans[..OBSERVED] {
                self.s.c[idx].send(&format!("JOIN {chan}"));
            }
        }
        Ok(())
    }

    /// Every soak client and observer quits.
    async fn leave(&mut self) {
        let idxs: Vec<usize> = self
            .members
            .iter()
            .map(|m| m.idx)
            .chain(self.observers.iter().copied())
            .collect();
        for idx in idxs {
            if !self.s.c[idx].irc.is_closed() {
                self.s.c[idx].send("QUIT :soak done");
            }
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }

    // -----------------------------------------------------------------------------------------------------------
    // Operations.

    async fn step(&mut self) {
        let r = self.rng.below(1000);
        match r {
            0..=49 => {
                let side = self.random_side();
                if self.live_on(side).len() < PER_SIDE {
                    self.connect(side, None, None).await;
                }
            }
            50..=64 => {
                if self.live_on(Side::Mesh).len() < PER_SIDE
                    && self.live_on(Side::Ircu2).len() < PER_SIDE
                {
                    self.connect_race().await;
                }
            }
            65..=89 => self.quit().await,
            90..=139 => self.nick_change(),
            140..=164 => self.nick_race(),
            165..=194 => self.away_or_invisible(),
            195..=209 => self.kill().await,
            210..=215 if !self.delayed_joins => self.toggle_link().await,
            _ => self.channel_op().await,
        }
    }

    fn random_side(&mut self) -> Side {
        if self.rng.chance(500) {
            Side::Mesh
        } else {
            Side::Ircu2
        }
    }

    async fn quit(&mut self) {
        let Some(m) = self.rng.pick(&self.live()) else {
            return;
        };
        let chans: Vec<String> = self.members[m].tried.iter().cloned().collect();
        let side = self.side(m);
        self.guard(side, &chans).await;
        let n = self.next_serial();
        self.send(m, &format!("QUIT :soak quit {n}"));
    }

    /// A client takes a free nick of the pool; now and then one in use on the other side, which its server refuses
    /// while the link is up and which collides at the relink while it is down.
    fn nick_change(&mut self) {
        let Some(m) = self.rng.pick(&self.live()) else {
            return;
        };
        let other: Vec<String> = self
            .live()
            .into_iter()
            .filter(|&o| self.side(o) != self.side(m))
            .map(|o| self.nick(o))
            .collect();
        let nick = if self.rng.chance(250) && !other.is_empty() {
            self.rng.pick(&other)
        } else {
            self.rng.pick(&self.free_nicks()).map(str::to_string)
        };
        if let Some(nick) = nick {
            self.send(m, &format!("NICK {nick}"));
        }
    }

    /// Two clients, one per side, change to one free nick at the same moment: the changes cross on the link and
    /// collide.
    fn nick_race(&mut self) {
        let (Some(a), Some(b), Some(nick)) = (
            self.rng.pick(&self.live_on(Side::Mesh)),
            self.rng.pick(&self.live_on(Side::Ircu2)),
            self.rng.pick(&self.free_nicks()),
        ) else {
            return;
        };
        self.log(format!("nick race to {nick}"));
        self.send(a, &format!("NICK {nick}"));
        self.send(b, &format!("NICK {nick}"));
    }

    fn away_or_invisible(&mut self) {
        let Some(m) = self.rng.pick(&self.live()) else {
            return;
        };
        if self.rng.chance(600) {
            let away = !self.members[m].away;
            self.members[m].away = away;
            let line = if away {
                format!("AWAY :soak away {}", self.next_serial())
            } else {
                "AWAY".to_string()
            };
            self.send(m, &line);
        } else {
            let inv = !self.members[m].invisible;
            self.members[m].invisible = inv;
            let nick = self.nick(m);
            self.send(m, &format!("MODE {nick} {}i", if inv { '+' } else { '-' }));
        }
    }

    async fn kill(&mut self) {
        let Some(m) = self.rng.pick(&self.live()) else {
            return;
        };
        let side = self.random_side();
        let chans: Vec<String> = self.members[m].tried.iter().cloned().collect();
        self.guard(side, &chans).await;
        let nick = self.nick(m);
        let n = self.next_serial();
        self.oper_send(side, &format!("KILL {nick} :soak kill {n}"));
    }

    /// ircu2's operator drops the gateway link, or links it again.
    async fn toggle_link(&mut self) {
        if self.link_down {
            self.relink().await;
            return;
        }
        self.guard_all().await;
        self.oper_send(Side::Ircu2, &format!("SQUIT {P10_NAME} :soak link drop"));
        let op = self.ircu2_oper;
        let deadline = Instant::now() + SEE;
        loop {
            let links = self.s.c[op].query("LINKS", &|l| l.command == "365").await;
            if !links_of(&links).contains_key(P10_NAME) || Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        self.link_down = true;
        self.touch_all();
    }

    /// Links ircu2 to the gateway again and waits until both net bursts ended.
    async fn relink(&mut self) {
        self.guard_all().await;
        self.acts += 1;
        self.log("relink".to_string());
        let op = self.ircu2_oper;
        let names = self.mesh_names.clone();
        match link(&mut *self.s, op, &names).await {
            Ok(took) => self.log(format!("linked after {took:?}")),
            Err(e) => self.log(format!("relink failed: {e:#}")),
        }
        let deadline = Instant::now() + BURST;
        loop {
            let map = self.s.c[op].query("MAP", &|l| l.command == "017").await;
            let flags = map_of(&map);
            let bursting = flags.values().any(|(f, _)| !f.is_empty());
            if !bursting || Instant::now() >= deadline {
                if bursting {
                    self.log(format!("bursts not ended: {flags:?}"));
                }
                break;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        self.link_down = false;
        self.touch_all();
        let chans = self.chans.clone();
        self.kept.relinked(&chans);
        self.log("relinked: ircu2 may keep every channel's limit and key".to_string());
    }

    /// Records a limit or key change of `chan` from `side` in [`KeptLimitKey`], and in the log when it unmarks one.
    fn limit_key_changed(&mut self, chan: &str, side: Side, forced: bool, change: &str) {
        let letters = mode_letters(change);
        let before: Vec<bool> = ['l', 'k']
            .iter()
            .map(|&c| self.kept.kept(chan, c))
            .collect();
        self.kept.changed(chan, side, forced, &letters);
        for (i, c) in ['l', 'k'].into_iter().enumerate() {
            if before[i] && !self.kept.kept(chan, c) {
                self.log(format!("{chan}: ircu2 and the mesh agree on +{c} again"));
            }
        }
    }

    fn next_serial(&mut self) -> u64 {
        self.serial += 1;
        self.serial
    }

    async fn join(&mut self, m: usize, chan: &str, key: Option<String>) {
        let side = self.side(m);
        self.guard(side, &[chan.to_string()]).await;
        self.members[m].tried.insert(chan.to_string());
        match key {
            Some(k) => self.send(m, &format!("JOIN {chan} {k}")),
            None => self.send(m, &format!("JOIN {chan}")),
        }
    }

    async fn channel_op(&mut self) {
        let i = self.rng.below(CHANNELS);
        if self.rng.chance(150) {
            self.owner[i] = match self.owner[i] {
                Side::Mesh => Side::Ircu2,
                Side::Ircu2 => Side::Mesh,
            };
        }
        let side = self.owner[i];
        let chan = self.chans[i].clone();
        let ops = self.in_chan(&chan, Some(side), true);
        let members = self.in_chan(&chan, Some(side), false);
        let outside = self.not_in_chan(&chan, side);
        let r = self.rng.below(100);
        match r {
            0..=21 => {
                let Some(m) = self.rng.pick(&outside) else {
                    return;
                };
                let key = if self.rng.chance(700) {
                    self.keys.get(&chan).cloned()
                } else if self.rng.chance(300) {
                    self.rng.pick(&KEYS).map(str::to_string)
                } else {
                    None
                };
                self.join(m, &chan, key).await;
            }
            22..=29 => {
                let Some(m) = self.rng.pick(&members) else {
                    return;
                };
                self.guard(side, std::slice::from_ref(&chan)).await;
                let n = self.next_serial();
                self.send(m, &format!("PART {chan} :soak part {n}"));
            }
            30..=61 => {
                // A non-operator now and then: its server refuses, nothing crosses.
                let actor = if ops.is_empty() || self.rng.chance(50) {
                    self.rng.pick(&members)
                } else {
                    self.rng.pick(&ops)
                };
                let Some(m) = actor else {
                    return;
                };
                let change = self.mode_change(&chan);
                self.guard(side, std::slice::from_ref(&chan)).await;
                self.send(m, &format!("MODE {chan} {change}"));
                if self.members[m].chans.get(&chan) == Some(&true) {
                    self.limit_key_changed(&chan, side, false, &change);
                }
            }
            62..=71 => {
                let Some(m) = self.rng.pick(&members) else {
                    return;
                };
                let n = self.next_serial();
                // No clearing while the link is down: a net burst carries no empty topic (`send_channel_modes`,
                // `ircd/channel.c`), so a topic cleared on one side and set earlier on the other stay apart after
                // the relink, between two ircu2 servers too (docs/known-issues.md).
                let text = if !self.link_down && self.rng.chance(150) {
                    String::new()
                } else {
                    format!("soak topic {n}")
                };
                self.guard(side, std::slice::from_ref(&chan)).await;
                self.send(m, &format!("TOPIC {chan} :{text}"));
            }
            72..=79 => {
                let (Some(m), Some(t)) = (
                    self.rng.pick(&ops),
                    self.rng.pick(&self.in_chan(&chan, None, false)),
                ) else {
                    return;
                };
                let target = self.nick(t);
                self.guard(side, std::slice::from_ref(&chan)).await;
                let n = self.next_serial();
                self.send(m, &format!("KICK {chan} {target} :soak kick {n}"));
            }
            80..=87 => self.invite(&chan, &members).await,
            88..=94 => {
                // An operator's OPMODE: mostly opping a member, which keeps channels from staying without operators.
                let change = if self.rng.chance(600) {
                    match self.rng.pick(&self.in_chan(&chan, None, false)) {
                        Some(t) => format!("+o {}", self.nick(t)),
                        None => return,
                    }
                } else {
                    self.mode_change(&chan)
                };
                self.guard(side, std::slice::from_ref(&chan)).await;
                self.oper_send(side, &format!("OPMODE {chan} {change}"));
                self.limit_key_changed(&chan, side, true, &change);
            }
            _ => {
                let all = "ovbklimntspr";
                let modes: String = all.chars().filter(|_| self.rng.chance(400)).collect();
                let modes = if modes.is_empty() {
                    "o".to_string()
                } else {
                    modes
                };
                self.guard(side, std::slice::from_ref(&chan)).await;
                self.oper_send(side, &format!("CLEARMODE {chan} {modes}"));
                self.limit_key_changed(&chan, side, true, &format!("-{modes}"));
            }
        }
    }

    /// A member of `side` invites an outsider (of either side), who joins once the invitation arrives.
    async fn invite(&mut self, chan: &str, members: &[usize]) {
        let outside: Vec<usize> = self
            .live()
            .into_iter()
            .filter(|&o| !self.members[o].chans.contains_key(chan))
            .collect();
        let (Some(m), Some(t)) = (self.rng.pick(members), self.rng.pick(&outside)) else {
            return;
        };
        let target = self.nick(t);
        self.send(m, &format!("INVITE {target} {chan}"));
        let idx = self.members[t].idx;
        let chan_owned = chan.to_string();
        let got = self.s.c[idx]
            .wait(
                &move |l: &IrcLine| {
                    l.command == "INVITE" && l.params.get(1).is_some_and(|c| eq_ic(c, &chan_owned))
                },
                Duration::from_secs(3),
            )
            .await;
        if got.is_some() {
            let key = self.keys.get(chan).cloned();
            self.join(t, chan, key).await;
        }
    }

    /// One to three mode changes on `chan`, as one `MODE` line's modes and parameters.
    fn mode_change(&mut self, chan: &str) -> String {
        let n = 1 + self.rng.below(3);
        let mut modes = String::new();
        let mut args = Vec::new();
        let mut last_sign = ' ';
        let targets = self.in_chan(chan, None, false);
        for _ in 0..n {
            let plus = self.rng.chance(550);
            let sign = if plus { '+' } else { '-' };
            let (letter, arg) = match self.rng.below(16) {
                0..=2 => match self.rng.pick(&targets) {
                    Some(t) => ('o', Some(self.nick(t))),
                    None => continue,
                },
                3..=4 => match self.rng.pick(&targets) {
                    Some(t) => ('v', Some(self.nick(t))),
                    None => continue,
                },
                5..=6 => ('b', self.rng.pick(&BAN_MASKS).map(str::to_string)),
                7 => (
                    'k',
                    self.keys
                        .get(chan)
                        .cloned()
                        .filter(|_| !plus)
                        .or_else(|| self.rng.pick(&KEYS).map(str::to_string)),
                ),
                8 => ('l', plus.then(|| (2 + self.rng.below(6)).to_string())),
                9 => ('i', None),
                10 => ('m', None),
                11 => ('n', None),
                12 => ('t', None),
                13 => (if self.rng.chance(500) { 's' } else { 'p' }, None),
                14 => ('r', None),
                _ => (
                    if self.delayed_joins && self.rng.chance(300) {
                        'D'
                    } else {
                        'm'
                    },
                    None,
                ),
            };
            if sign != last_sign {
                modes.push(sign);
                last_sign = sign;
            }
            modes.push(letter);
            args.extend(arg);
        }
        if modes.is_empty() {
            return "+n".to_string();
        }
        let mut out = modes;
        for a in args {
            out.push(' ');
            out.push_str(&a);
        }
        out
    }

    // -----------------------------------------------------------------------------------------------------------
    // Settling and comparing.

    /// Ends a link drop, waits for the network to settle and compares the visible state; a difference that stays
    /// through [`SETTLE_TRIES`] comparisons fails.
    async fn settle(&mut self, when: &str) -> anyhow::Result<()> {
        if self.link_down {
            self.relink().await;
        }
        self.log(format!("settle {when}"));
        for attempt in 0..SETTLE_TRIES {
            tokio::time::sleep(if attempt == 0 {
                SETTLE_FIRST
            } else {
                SETTLE_AGAIN
            })
            .await;
            self.absorb();
            let compared = self.compare().await;
            let differ = compared.iter().filter(|c| c.want != c.got).count();
            self.log(format!(
                "compare {}: {} views, {differ} differ",
                attempt + 1,
                compared.len()
            ));
            if differ == 0 || attempt + 1 == SETTLE_TRIES {
                self.record(when, &compared);
                return Ok(());
            }
        }
        Ok(())
    }

    fn record(&mut self, when: &str, compared: &[Compared]) {
        let seed = self.seed;
        for c in compared {
            let ok = c.want == c.got;
            if !ok {
                self.failed += 1;
                self.log(format!(
                    "DIFF {} ({} vs {}): {}",
                    c.what,
                    c.reference,
                    c.on,
                    diff(&c.want, &c.got)
                ));
            }
            self.s.r.check(
                &format!("soak seed={seed} {when}: {}", c.what),
                &format!("view of {}", c.reference),
                &c.on,
                &c.want.join(" ; "),
                &if ok {
                    c.got.join(" ; ")
                } else {
                    diff(&c.want, &c.got)
                },
                ok,
            );
        }
    }

    /// Every comparison of one settle point.
    async fn compare(&mut self) -> Vec<Compared> {
        let mut out = Vec::new();
        let viewers: Vec<usize> = self
            .live()
            .into_iter()
            .map(|m| self.members[m].idx)
            .chain(self.observers.iter().copied())
            .filter(|&i| !self.s.c[i].irc.is_closed())
            .collect();
        for chan in self.chans.clone() {
            // Each viewer's standing in the channel, from its own server's NAMES: what it may see depends on it.
            let mut classes: BTreeMap<&'static str, Vec<(usize, Vec<String>)>> = BTreeMap::new();
            for &v in &viewers {
                let names = self.names_view(v, &chan).await;
                let me = self.s.c[v].nick.clone();
                let class = names
                    .iter()
                    .filter(|l| l.starts_with("353 "))
                    .flat_map(|l| {
                        l.rsplit(" | ")
                            .next()
                            .unwrap_or("")
                            .split(' ')
                            .map(str::to_string)
                            .collect::<Vec<_>>()
                    })
                    .find(|e| eq_ic(e.trim_start_matches(['@', '+']), &me))
                    .map(|e| {
                        if e.starts_with('@') {
                            "chanop"
                        } else {
                            "member"
                        }
                    })
                    .unwrap_or("outsider");
                classes.entry(class).or_default().push((v, names));
            }
            for (class, group) in classes {
                let Some(reference) = group
                    .iter()
                    .position(|(v, _)| self.s.c[*v].side == Side::Ircu2)
                    .or((!group.is_empty()).then_some(0))
                else {
                    continue;
                };
                // A member that joined a `+D` channel and has not been revealed sees itself in NAMES and WHO, and
                // nobody else sees it: leave each viewer's own hidden entry out, so that viewers compare what they
                // see of the others.
                let mut group = group;
                let mut whos = Vec::new();
                for (v, names) in &mut group {
                    let mut who = self.soak_view(*v, &format!("WHO {chan}"), &["315"]).await;
                    let mut whox = self
                        .soak_view(*v, &format!("WHO {chan} {WHOX_IRSSI}"), &["315"])
                        .await;
                    let me = self.s.c[*v].nick.clone();
                    // The nick and the flags are the sixth and seventh fields of both replies: `352 <me> <channel>
                    // <user> <host> <server> <nick> <flags>`, and `354 <me> <querytype> <channel> <user> <host>
                    // <nick> <flags>` for Irssi's query.
                    let hidden = |l: &String| {
                        let f: Vec<&str> = l.split(" | ").collect();
                        f.len() > 6
                            && (f[0] == "352 $me" || f[0] == "354 $me")
                            && eq_ic(f[5], &me)
                            && f[6].contains('<')
                    };
                    whox.retain(|l| !hidden(l));
                    if who.iter().any(hidden) {
                        who.retain(|l| !hidden(l));
                        for l in names.iter_mut().filter(|l| l.starts_with("353 ")) {
                            if let Some((head, list)) = l.rsplit_once(" | ") {
                                let others: Vec<&str> = list
                                    .split(' ')
                                    .filter(|e| !eq_ic(e.trim_start_matches(['@', '+']), &me))
                                    .collect();
                                *l = format!("{head} | {}", others.join(" "));
                            }
                        }
                    }
                    whos.push((who, whox));
                }
                let (rv, rnames) = group[reference].clone();
                let (rwho, rwhox) = whos[reference].clone();
                for (i, (v, names)) in group.iter().enumerate() {
                    if *v != rv {
                        out.push(self.compared(
                            format!("NAMES {chan} ({class})"),
                            rv,
                            *v,
                            rnames.clone(),
                            names.clone(),
                        ));
                        out.push(self.compared(
                            format!("WHO {chan} ({class})"),
                            rv,
                            *v,
                            rwho.clone(),
                            whos[i].0.clone(),
                        ));
                        out.push(self.compared(
                            format!("WHOX {chan} ({class})"),
                            rv,
                            *v,
                            rwhox.clone(),
                            whos[i].1.clone(),
                        ));
                    }
                }
                let queries: [(String, String, &[&str]); 3] = [
                    (
                        format!("MODE {chan} ({class})"),
                        format!("MODE {chan}"),
                        &["329"],
                    ),
                    (
                        format!("TOPIC {chan} ({class})"),
                        format!("TOPIC {chan}"),
                        &["333", "331"],
                    ),
                    (
                        format!("bans {chan} ({class})"),
                        format!("MODE {chan} +b"),
                        &["368"],
                    ),
                ];
                for (what, query, end) in queries {
                    let want = self.soak_view(rv, &query, end).await;
                    for (v, _) in &group {
                        if *v == rv {
                            continue;
                        }
                        let got = self.soak_view(*v, &query, end).await;
                        let (want, got) = if query.ends_with(" +b") {
                            ban_lists(&want, &got)
                        } else if query.starts_with("MODE ")
                            && self.s.c[rv].side == Side::Ircu2
                            && self.s.c[*v].side == Side::Mesh
                        {
                            let (limit, key) =
                                (self.kept.kept(&chan, 'l'), self.kept.kept(&chan, 'k'));
                            let relaxed = kept_limit_key(&want, &got, limit, key);
                            if relaxed != want {
                                self.log(format!(
                                    "{what}: ircu2 keeps a limit or key from before the relink, left out"
                                ));
                            }
                            (relaxed, got)
                        } else {
                            (want.clone(), got)
                        };
                        out.push(self.compared(what.clone(), rv, *v, want, got));
                    }
                }
            }
        }
        // Users and global views, from the observers (who share their channels, so they see the same).
        let Some(&reference) = self.observers.last() else {
            return out;
        };
        let mut targets: BTreeSet<String> = NICKS.iter().map(|n| n.to_string()).collect();
        for m in self.live() {
            targets.insert(self.nick(m).to_lowercase());
        }
        for &i in self
            .observers
            .iter()
            .chain([&self.mesh_oper, &self.ircu2_oper])
        {
            targets.insert(self.s.c[i].nick.to_lowercase());
        }
        let mut queries: Vec<(String, String, Vec<&'static str>)> = vec![
            ("LIST".to_string(), "LIST".to_string(), vec!["323"]),
            ("LUSERS".to_string(), "LUSERS".to_string(), vec!["255"]),
        ];
        for t in &targets {
            queries.push((format!("WHOIS {t}"), format!("WHOIS {t}"), vec!["318"]));
        }
        for (what, query, end) in queries {
            let want = self.soak_view(reference, &query, &end).await;
            for &o in &self.observers.clone() {
                if o == reference || self.s.c[o].irc.is_closed() {
                    continue;
                }
                let got = self.soak_view(o, &query, &end).await;
                out.push(self.compared(what.clone(), reference, o, want.clone(), got));
            }
        }
        out
    }

    fn compared(
        &self,
        what: String,
        reference: usize,
        on: usize,
        want: Vec<String>,
        got: Vec<String>,
    ) -> Compared {
        Compared {
            what,
            reference: self.s.c[reference].label(),
            on: self.s.c[on].label(),
            want,
            got,
        }
    }

    /// [`Suite::view`] for comparing: lines that do not depend on the state dropped (`317` idle time; `LUSERS`'s
    /// local counts), and lists whose order is not state sorted (`WHO` of a channel, `LIST`). `LUSERS`'s server count
    /// is left out: each side counts the other's servers as the border presents them (ircu2 the mesh's P10 server,
    /// one server per member and the Hydra server; the mesh its members, the gateway included, and the P10 tree).
    async fn soak_view(&mut self, viewer: usize, query: &str, end: &[&str]) -> Vec<String> {
        self.s.c[viewer].clear();
        let mut lines = self.s.view(viewer, query, end).await;
        lines.retain(|l| !l.starts_with("317 "));
        if query == "LUSERS" {
            lines.retain(|l| ["251 ", "252 ", "254 "].iter().any(|p| l.starts_with(p)));
            for l in &mut lines {
                if l.starts_with("251 ")
                    && let Some((users, _)) = l.split_once(" on ")
                {
                    *l = format!("{users} on <servers> servers");
                }
            }
        }
        // A secret channel the viewer is not on: ircu2 answers `TOPIC` with `442` (`m_topic`), the mesh with `403`
        // as RFC 2811 has it. Neither shows anything of the channel.
        if query.starts_with("TOPIC ") {
            for l in &mut lines {
                if l.starts_with("442 ") || l.starts_with("403 ") {
                    let chan = l.split(" | ").nth(1).unwrap_or("").to_string();
                    *l = format!("<not shown> {chan}");
                }
            }
        }
        if query.starts_with("WHO ") || query == "LIST" {
            lines.sort();
        }
        lines
    }

    /// The `353` lines of `NAMES <chan>` as `viewer` sees them. ircu2 answers nothing at all, not even `366`, for a
    /// secret or private channel the viewer is not on (`do_names` returns before its `RPL_ENDOFNAMES`,
    /// `ircd/m_names.c`), where the mesh ends with `366`: the query names [`NAMES_SENTINEL`] after the channel and
    /// ends at its `366`, and the `366` lines, which carry no state, are left out.
    async fn names_view(&mut self, viewer: usize, chan: &str) -> Vec<String> {
        self.s.c[viewer].clear();
        let mut lines = self
            .s
            .view_until(
                viewer,
                &format!("NAMES {chan},{NAMES_SENTINEL}"),
                &|l: &IrcLine| {
                    l.command == "366" && l.params.get(1).is_some_and(|c| eq_ic(c, NAMES_SENTINEL))
                },
            )
            .await;
        lines.retain(|l| !l.starts_with("366 "));
        lines
    }
}

/// Whether the seed sets `+D` (odd seeds) rather than dropping the gateway link (even seeds). A net burst does not say
/// which members are hidden: the receiving server hides every member without op or voice that a burst brings into a
/// channel it holds as `+D` (`ms_burst`, `ircd/m_burst.c`), whatever the sending side shows, so a relink with hidden
/// or revealed members of a `+D` channel ends with them shown differently on the two sides, as between two ircu2
/// servers (docs/known-issues.md, "What a P10 net burst does not carry").
fn delayed_joins(seed: u64) -> bool {
    seed % 2 == 1
}

fn first_line(e: &anyhow::Error) -> String {
    format!("{e:#}").lines().next().unwrap_or("").to_string()
}

/// The ban lists `want` and `got` with setter and time left out of every ban that either side holds from a net
/// burst (setter `*`): a P10 burst carries ban masks only, and ircu2 records a ban from a burst as set by `*` at the
/// time it arrived (`ms_burst`, `ircd/m_burst.c`), so the two sides of a relink keep different setters and times for
/// it, as two ircu2 servers do. Their order is left out too: a server appends the bans of a burst to its own
/// (`ms_burst`), so each side of a relink lists its own first. They are compared after the other bans, which are
/// compared in order (newest first, as `mode_process_bans` links a ban in at the head of the list).
fn burst_bans(want: &[String], got: &[String]) -> (Vec<String>, Vec<String>) {
    // `367 $me | #chan | mask | setter | time`
    let fields = |l: &str| -> Option<(String, String)> {
        let f: Vec<&str> = l.split(" | ").collect();
        (f.len() == 5 && f[0] == "367 $me").then(|| (f[2].to_string(), f[3].to_string()))
    };
    let from_burst: BTreeSet<String> = want
        .iter()
        .chain(got)
        .filter_map(|l| fields(l))
        .filter(|(_, setter)| setter == "*")
        .map(|(mask, _)| mask)
        .collect();
    let relax = |lines: &[String]| -> Vec<String> {
        let out: Vec<String> = lines
            .iter()
            .map(|l| match fields(l) {
                Some((mask, _)) if from_burst.contains(&mask) => {
                    let f: Vec<&str> = l.split(" | ").collect();
                    format!("{} | {} | {} | <from a burst>", f[0], f[1], f[2])
                }
                _ => l.clone(),
            })
            .collect();
        // The bans from a burst last, in any order; the others keep their order (newest first).
        let (mut tail, mut head): (Vec<String>, Vec<String>) = out
            .into_iter()
            .partition(|l| l.ends_with(" | <from a burst>"));
        tail.sort();
        let end = head
            .iter()
            .position(|l| !l.starts_with("367 $me | "))
            .unwrap_or(head.len());
        head.splice(end..end, tail);
        head
    };
    (relax(want), relax(got))
}

/// The ban lists `want` and `got` as compared: [`burst_bans`], then [`ban_times`] and [`one_line_bans`] on the bans set
/// by a `MODE`.
fn ban_lists(want: &[String], got: &[String]) -> (Vec<String>, Vec<String>) {
    let (want, got) = burst_bans(want, got);
    let got = ban_times(&want, &got);
    (one_line_bans(&want), one_line_bans(&got))
}

/// A `367` line of a ban set by a `MODE` (`367 $me | #chan | mask | setter | time`) as its mask, setter and time.
fn ban_fields(l: &str) -> Option<(&str, &str, i64)> {
    let f: Vec<&str> = l.split(" | ").collect();
    match f.as_slice() {
        ["367 $me", _, mask, setter, time] => Some((mask, setter, time.parse().ok()?)),
        _ => None,
    }
}

/// `got` with the set time of each ban that `want` holds with the same mask and setter and a set time one second
/// apart replaced by `want`'s. A P10 `MODE` carries no time: ircu2 stamps a ban with the second it processes the change
/// (`mode_process_bans`, `ircd/channel.c` 3024), so the two ends of the link can record a second apart, as two ircu2
/// servers do (docs/ircu-differences.md, "Ban list order within one change"; the G-line check's `same_gline` allows
/// the same for G-line times).
fn ban_times(want: &[String], got: &[String]) -> Vec<String> {
    got.iter()
        .map(|g| {
            let Some((mask, setter, time)) = ban_fields(g) else {
                return g.clone();
            };
            let close = want
                .iter()
                .filter_map(|w| ban_fields(w))
                .find(|&(m, s, t)| m == mask && s == setter && t != time && (t - time).abs() <= 1);
            match close {
                Some((_, _, t)) => match g.rsplit_once(" | ") {
                    Some((head, _)) => format!("{head} | {t}"),
                    None => g.clone(),
                },
                None => g.clone(),
            }
        })
        .collect()
}

/// `lines` with each run of adjacent bans that share setter and set time sorted. The bans of one `MODE` line share
/// both; ircu2 lists them last mask first (`mode_process_bans` links each in at the head of the list), the mesh in the
/// order of their casefolded masks (docs/ircu-differences.md, "Ban list order within one change"). Runs of
/// different setters or times keep their order: newest first.
fn one_line_bans(lines: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    let mut start = 0;
    for (i, l) in lines.iter().enumerate() {
        let key = |l: &str| ban_fields(l).map(|(_, s, t)| (s.to_string(), t));
        if i > start && (key(l).is_none() || key(l) != key(&lines[start])) {
            let mut run = lines[start..i].to_vec();
            run.sort();
            out.extend(run);
            start = i;
        }
    }
    let mut run = lines[start..].to_vec();
    run.sort();
    out.extend(run);
    out
}

/// The channel modes of `change` (a `MODE` line's modes, then its parameters) as `(adding, letter)`.
fn mode_letters(change: &str) -> Vec<(bool, char)> {
    let mut plus = true;
    let mut out = Vec::new();
    for ch in change.split(' ').next().unwrap_or("").chars() {
        match ch {
            '+' => plus = true,
            '-' => plus = false,
            _ => out.push((plus, ch)),
        }
    }
    out
}

/// The limits (`l`) and keys (`k`) the ircu2 server may hold without the mesh after a relink (docs/known-issues.md,
/// "What a P10 net burst does not carry", "A limit and key the older burst wipes"): when ircu2 takes a burst's older
/// timestamp it clears its mode flags but keeps its limit and key (`ms_burst`, `ircd/m_burst.c`), where the mesh drops
/// both. Every relink marks every channel's limit and key; a change of one that leaves ircu2 and the mesh agreeing
/// unmarks it.
#[derive(Default)]
struct KeptLimitKey(BTreeSet<(String, char)>);

impl KeptLimitKey {
    /// A relink: ircu2 may have kept the limit and key of each of `chans`.
    fn relinked(&mut self, chans: &[String]) {
        for c in chans {
            self.0.insert((c.clone(), 'l'));
            self.0.insert((c.clone(), 'k'));
        }
    }

    /// The channel modes `letters` of `chan` changed from `side`, by a channel operator's `MODE` or, if `forced`, an
    /// operator's `OPMODE` or `CLEARMODE`. Only a change that leaves both ends with the same limit or key unmarks it:
    ///
    /// - from the mesh, a `+l` or `+k`: the mesh sets it, and ircu2 takes it as forced (`ms_mode`, `ircd/m_mode.c`).
    ///   A removal does not: the mesh sends nothing for a limit or key it does not hold.
    /// - on ircu2, a `-l`, and a forced `-k`: ircu2 clears what it holds. Not a `-k` by a channel operator, which ircu2
    ///   refuses with another key, nor a `+l` or `+k`: ircu2 takes the limit or key it holds as no change and refuses
    ///   a channel operator's `+k` while it holds one (`mode_parse_limit`, `mode_parse_key`, `ircd/channel.c`), and
    ///   then the mesh still lacks it.
    ///
    /// A change made while the link is down is followed by a relink, which marks again.
    fn changed(&mut self, chan: &str, side: Side, forced: bool, letters: &[(bool, char)]) {
        for &(plus, letter) in letters {
            if !matches!(letter, 'l' | 'k') {
                continue;
            }
            let agree = match side {
                Side::Mesh => plus,
                Side::Ircu2 => !plus && (letter == 'l' || forced),
            };
            if agree {
                self.0.remove(&(chan.to_string(), letter));
            }
        }
    }

    /// Whether ircu2 may hold `chan`'s limit (`l`) or key (`k`) without the mesh.
    fn kept(&self, chan: &str, letter: char) -> bool {
        self.0.contains(&(chan.to_string(), letter))
    }
}

/// A channel mode and its parameter, if it takes one and the reply shows it.
type ModeArg = (char, Option<String>);

/// The `324` line of a `MODE` reply (`324 $me | #chan | +modes | parameters…`) as its modes, each with its parameter
/// (the modes `l`, `k`, `A` and `U` take one, as far as the reply shows them), and the line's head.
fn channel_modes(l: &str) -> Option<(String, Vec<ModeArg>)> {
    let f: Vec<&str> = l.split(" | ").collect();
    if f.len() < 3 || f[0] != "324 $me" {
        return None;
    }
    let mut args = f[3..].iter();
    let modes = f[2]
        .chars()
        .filter(|&c| c != '+')
        .map(|c| {
            let arg = matches!(c, 'l' | 'k' | 'A' | 'U')
                .then(|| args.next().map(|a| a.to_string()))
                .flatten();
            (c, arg)
        })
        .collect();
    Some((format!("{} | {}", f[0], f[1]), modes))
}

/// The ircu2 server's `MODE` reply `ircu2` without the limit (if `limit`) and the key (if `key`) when the mesh's reply
/// `mesh` lacks them: those ircu2 may keep after a relink ([`KeptLimitKey`]). Any other difference stays.
fn kept_limit_key(ircu2: &[String], mesh: &[String], limit: bool, key: bool) -> Vec<String> {
    let mesh_has: BTreeSet<char> = mesh
        .iter()
        .filter_map(|l| channel_modes(l))
        .flat_map(|(_, modes)| modes.into_iter().map(|(c, _)| c))
        .collect();
    let drop = |c: char| (c == 'l' && limit || c == 'k' && key) && !mesh_has.contains(&c);
    ircu2
        .iter()
        .map(|l| match channel_modes(l) {
            Some((head, modes)) if modes.iter().any(|&(c, _)| drop(c)) => {
                let kept: Vec<_> = modes.into_iter().filter(|&(c, _)| !drop(c)).collect();
                let letters: String = kept.iter().map(|(c, _)| *c).collect();
                let mut out = format!("{head} | +{letters}");
                for a in kept.iter().filter_map(|(_, a)| a.as_ref()) {
                    out.push_str(" | ");
                    out.push_str(a);
                }
                out
            }
            _ => l.clone(),
        })
        .collect()
}

/// The lines only in `want` (`-`) and only in `got` (`+`).
fn diff(want: &[String], got: &[String]) -> String {
    let mut out = Vec::new();
    for w in want {
        if !got.contains(w) {
            out.push(format!("-{w}"));
        }
    }
    for g in got {
        if !want.contains(g) {
            out.push(format!("+{g}"));
        }
    }
    if out.is_empty() {
        // The same lines in another order.
        out.push(format!("order: {}", got.join(" ; ")));
    }
    out.join(" ; ")
}

/// Bans set by a `MODE` are compared in order; those either side holds from a burst after them, without setter,
/// time or order.
#[test]
fn burst_bans_are_compared_after_the_others() {
    let l = |v: &[&str]| -> Vec<String> { v.iter().map(|s| s.to_string()).collect() };
    let end = "368 $me | #c | End of Channel Ban List";
    let mesh = l(&[
        "367 $me | #c | new!*@* | alice | 30",
        "367 $me | #c | old!*@* | bob | 10",
        "367 $me | #c | b2!*@* | * | 20",
        "367 $me | #c | b1!*@* | * | 20",
        end,
    ]);
    let ircu2 = l(&[
        "367 $me | #c | new!*@* | alice | 30",
        "367 $me | #c | b1!*@* | carol | 5",
        "367 $me | #c | old!*@* | bob | 10",
        "367 $me | #c | b2!*@* | carol | 4",
        end,
    ]);
    let (want, got) = burst_bans(&mesh, &ircu2);
    assert_eq!(want, got);
    assert_eq!(
        want,
        l(&[
            "367 $me | #c | new!*@* | alice | 30",
            "367 $me | #c | old!*@* | bob | 10",
            "367 $me | #c | b1!*@* | <from a burst>",
            "367 $me | #c | b2!*@* | <from a burst>",
            end,
        ])
    );
    // The bans set by a `MODE` in another order differ.
    let swapped = l(&[
        "367 $me | #c | old!*@* | bob | 10",
        "367 $me | #c | new!*@* | alice | 30",
        end,
    ]);
    let (want, got) = burst_bans(&mesh, &swapped);
    assert_ne!(want, got);
}

fn lines(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

/// The bans of one `MODE` line share setter and set time: ircu2 lists them last mask first, the mesh in mask order,
/// and they compare equal. Bans of different lines keep their order.
#[test]
fn bans_of_one_line_are_compared_without_order() {
    let end = "368 $me | #c | End of Channel Ban List";
    let mesh = lines(&[
        "367 $me | #c | a!*@* | alice | 30",
        "367 $me | #c | b!*@* | alice | 30",
        "367 $me | #c | c!*@* | alice | 30",
        "367 $me | #c | old!*@* | bob | 10",
        end,
    ]);
    let ircu2 = lines(&[
        "367 $me | #c | c!*@* | alice | 30",
        "367 $me | #c | b!*@* | alice | 30",
        "367 $me | #c | a!*@* | alice | 30",
        "367 $me | #c | old!*@* | bob | 10",
        end,
    ]);
    let (want, got) = ban_lists(&ircu2, &mesh);
    assert_eq!(want, got);
    // Bans of two lines (another set time) in another order differ.
    let swapped = lines(&[
        "367 $me | #c | old!*@* | bob | 10",
        "367 $me | #c | a!*@* | alice | 30",
        "367 $me | #c | b!*@* | alice | 30",
        "367 $me | #c | c!*@* | alice | 30",
        end,
    ]);
    let (want, got) = ban_lists(&ircu2, &swapped);
    assert_ne!(want, got);
    // As do bans of one second by two setters: they are two lines.
    let two_setters = lines(&[
        "367 $me | #c | a!*@* | alice | 30",
        "367 $me | #c | b!*@* | carol | 30",
        end,
    ]);
    let other_order = lines(&[
        "367 $me | #c | b!*@* | carol | 30",
        "367 $me | #c | a!*@* | alice | 30",
        end,
    ]);
    let (want, got) = ban_lists(&two_setters, &other_order);
    assert_ne!(want, got);
    // A ban one side lacks still differs.
    let fewer = lines(&[
        "367 $me | #c | c!*@* | alice | 30",
        "367 $me | #c | a!*@* | alice | 30",
        "367 $me | #c | old!*@* | bob | 10",
        end,
    ]);
    let (want, got) = ban_lists(&ircu2, &fewer);
    assert_ne!(want, got);
}

/// A ban's set time may differ by one second between the two ends of the link, not by more, and only for the same
/// mask and setter.
#[test]
fn ban_times_may_differ_by_a_second() {
    let end = "368 $me | #c | End of Channel Ban List";
    let ircu2 = lines(&[
        "367 $me | #c | b!*@* | alice | 31",
        "367 $me | #c | a!*@* | alice | 31",
        "367 $me | #c | old!*@* | bob | 10",
        end,
    ]);
    let mesh = lines(&[
        "367 $me | #c | a!*@* | alice | 30",
        "367 $me | #c | b!*@* | alice | 30",
        "367 $me | #c | old!*@* | bob | 11",
        end,
    ]);
    let (want, got) = ban_lists(&ircu2, &mesh);
    assert_eq!(want, got);
    let (want, got) = ban_lists(&mesh, &ircu2);
    assert_eq!(want, got);
    // Two seconds apart differ.
    let late = lines(&[
        "367 $me | #c | a!*@* | alice | 33",
        "367 $me | #c | b!*@* | alice | 33",
        "367 $me | #c | old!*@* | bob | 10",
        end,
    ]);
    let (want, got) = ban_lists(&ircu2, &late);
    assert_ne!(want, got);
    // Another setter a second apart differs.
    let other_setter = lines(&[
        "367 $me | #c | b!*@* | alice | 31",
        "367 $me | #c | a!*@* | alice | 31",
        "367 $me | #c | old!*@* | carol | 11",
        end,
    ]);
    let (want, got) = ban_lists(&ircu2, &other_setter);
    assert_ne!(want, got);
}

/// Every relink marks every channel's limit and key; only a change that leaves both ends agreeing unmarks one.
#[test]
fn kept_limit_key_follows_relinks_and_changes() {
    let chans = vec!["#a".to_string(), "#b".to_string()];
    let mut kept = KeptLimitKey::default();
    // Not before any relink.
    assert!(!kept.kept("#a", 'l') && !kept.kept("#a", 'k'));
    kept.relinked(&chans);
    assert!(kept.kept("#a", 'l') && kept.kept("#a", 'k') && kept.kept("#b", 'l'));
    // A channel operator's +l, +k and -k on ircu2 may leave ircu2's kept ones in place.
    kept.changed("#a", Side::Ircu2, false, &mode_letters("+lk-k 5 k1 k2"));
    assert!(kept.kept("#a", 'l') && kept.kept("#a", 'k'));
    // A removal from the mesh may send nothing to ircu2.
    kept.changed("#a", Side::Mesh, false, &mode_letters("-lk k1"));
    assert!(kept.kept("#a", 'l') && kept.kept("#a", 'k'));
    // -l on ircu2 clears ircu2's limit.
    kept.changed("#a", Side::Ircu2, false, &mode_letters("-l+m"));
    assert!(!kept.kept("#a", 'l') && kept.kept("#a", 'k'));
    // A forced -k on ircu2 (OPMODE, CLEARMODE) clears its key.
    kept.changed("#a", Side::Ircu2, true, &mode_letters("-ovbk"));
    assert!(!kept.kept("#a", 'k'));
    // A +l or +k from the mesh is forced on ircu2.
    kept.changed("#b", Side::Mesh, false, &mode_letters("+kl k1 4"));
    assert!(!kept.kept("#b", 'l') && !kept.kept("#b", 'k'));
    // The next relink marks them again.
    kept.relinked(&chans);
    assert!(kept.kept("#a", 'l') && kept.kept("#b", 'k'));
}

/// ircu2's limit or key that the mesh lacks is left out when it may be kept from before a relink; otherwise, or when
/// the mesh has one too, the difference stays.
#[test]
fn kept_limit_key_is_left_out_only_when_marked() {
    let ircu2 = lines(&["324 $me | #c | +ntlk | 5 | k1", "329 $me | #c | 100"]);
    let mesh = lines(&["324 $me | #c | +nt", "329 $me | #c | 100"]);
    assert_eq!(kept_limit_key(&ircu2, &mesh, true, true), mesh);
    // Only the limit may be kept: the key stays.
    assert_eq!(
        kept_limit_key(&ircu2, &mesh, true, false),
        lines(&["324 $me | #c | +ntk | k1", "329 $me | #c | 100"])
    );
    // Unmarked: unchanged.
    assert_eq!(kept_limit_key(&ircu2, &mesh, false, false), ircu2);
    // The mesh has a limit and a key of its own: a different value is a difference.
    let mesh_own = lines(&["324 $me | #c | +ntlk | 4 | k2", "329 $me | #c | 100"]);
    assert_eq!(kept_limit_key(&ircu2, &mesh_own, true, true), ircu2);
    // Other modes ircu2 holds without the mesh stay.
    let ircu2_m = lines(&["324 $me | #c | +ntml | 5", "329 $me | #c | 100"]);
    assert_eq!(
        kept_limit_key(&ircu2_m, &mesh, true, true),
        lines(&["324 $me | #c | +ntm", "329 $me | #c | 100"])
    );
    // A key the reply hides from a viewer outside the channel goes with its placeholder.
    assert_eq!(
        kept_limit_key(
            &lines(&["324 $me | #c | +tk | *"]),
            &lines(&["324 $me | #c | +t"]),
            false,
            true
        ),
        lines(&["324 $me | #c | +t"])
    );
}
