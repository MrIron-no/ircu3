//! Messages sent across a healing split: none that the sender's server accepted is lost, none is
//! delivered twice (split-semantics.md, "Messages across a heal").
//!
//! IRCu as the reference: what a server sends after the link is up follows its burst on that link,
//! so a message sent once the sender's server shows the target arrives, after the netjoin; one sent
//! while the target is absent gets `401` and never arrives. Here each server makes a healed server
//! visible at its own tick (the caught-up gate, or the Merge) and the links come back
//! one by one, which opened two windows that lost accepted messages:
//!
//! - the sender's server shows the target, the target's server does not show the sender yet: the
//!   message reached the target's server first and was dropped there as split-hidden;
//! - a message over the first path back overtaken by the next one over a shorter path that came up
//!   just after: the overtaking one restarted the origin's message stream and the first was
//!   dropped as a duplicate.
//!
//! Topology: hubs h1, h2 with leaves l1 (on h1) and l2 (on h2); `mesh` adds every other link. The
//! split is `[h1 l1] | [h2 l2]`. alice is on one side, bob on the other, both in `#c`; each step
//! alice sends bob a PRIVMSG and `#c` a message. `SIM_SEEDS` sets the seeds of the randomized test
//! (default [`DEFAULT_SEEDS`]); `SIM_SEED_BASE` the first.

use ircu3_core::ids::ServerId;
use ircu3_irc::server::ConnId;
use ircu3_node::config::NodeConfig;
use ircu3_sim::{BOOT_MS, SimNodeSpec, World, network_config, seed_range_capped};
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha8Rng;

/// Seeds of the randomized test when `SIM_SEEDS` is unset.
const DEFAULT_SEEDS: u64 = 50;

const NODES: [(&str, u32); 4] = [("h1", 1), ("h2", 2), ("l1", 3), ("l2", 4)];
const TREE: [(&str, &str); 3] = [("h1", "h2"), ("h1", "l1"), ("h2", "l2")];
const CROSS: [(&str, &str); 3] = [("h1", "l2"), ("h2", "l1"), ("l1", "l2")];

fn server_id(node: &str) -> ServerId {
    let (_, id) = NODES.iter().find(|(n, _)| *n == node).expect("known node");
    ServerId(*id)
}

/// The four nodes at the default rules, booted.
fn world(seed: u64, mesh: bool) -> World {
    let members: Vec<(String, ServerId)> = NODES
        .iter()
        .map(|(n, i)| (n.to_string(), ServerId(*i)))
        .collect();
    let links: Vec<(String, String)> = TREE
        .iter()
        .chain(if mesh { &CROSS[..] } else { &[] })
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
    let net = network_config(&members, &links);
    let specs = members
        .iter()
        .map(|(name, id)| SimNodeSpec {
            name: name.clone(),
            config: NodeConfig::with_defaults(name, *id, net.clone()),
        })
        .collect();
    let mut w = World::new(seed, specs, links);
    w.run_for_ms(BOOT_MS + 4_000);
    for name in w.node_names() {
        let v = w.node(&name).expect("alive").state().rules_version;
        assert_eq!(
            v,
            ircu3_node::config::DEFAULT_MAX_RULES_VERSION,
            "seed {seed}: {name}"
        );
    }
    w
}

fn split(w: &mut World) {
    w.partition(&[
        vec!["h1".to_string(), "l1".to_string()],
        vec!["h2".to_string(), "l2".to_string()],
    ]);
}

/// The lines `conn` received since the last call, `PING`s answered and left out.
fn lines(w: &mut World, conn: ConnId) -> Vec<String> {
    let mut out = Vec::new();
    for l in w.client_take_lines(conn) {
        if let Some(token) = l.strip_prefix("PING ") {
            w.client_send(conn, format!("PONG {token}\r\n").as_bytes());
        } else {
            out.push(l);
        }
    }
    out
}

/// `nick` registered on `node`, in `#c`.
fn client(w: &mut World, node: &str, nick: &str) -> ConnId {
    let conn = w.client_open(node);
    w.client_send(
        conn,
        format!("NICK {nick}\r\nUSER {nick} 0 * :{nick}\r\nJOIN #c\r\n").as_bytes(),
    );
    w.run_for_ms(500);
    let got = lines(w, conn);
    assert!(got.iter().any(|l| l.contains(" 001 ")), "{nick}: {got:?}");
    conn
}

/// One sender and one receiver, and what the sender sent.
struct Pair {
    from: ConnId,
    from_node: &'static str,
    from_nick: &'static str,
    to: ConnId,
    to_node: &'static str,
    to_nick: &'static str,
    /// Per step: the step's tag, whether the sender's server refused the PRIVMSG (`401`),
    /// whether the receiver's server showed the sender's server when it was sent, and whether the
    /// sender's server had the receiver's in its own visible set (a path to it).
    sent: Vec<(String, bool, bool, bool)>,
    /// What the receiver got, in order.
    got: Vec<String>,
}

impl Pair {
    fn new(
        w: &mut World,
        from: (&'static str, &'static str),
        to: (&'static str, &'static str),
    ) -> Pair {
        let to_conn = client(w, to.0, to.1);
        let from_conn = client(w, from.0, from.1);
        Pair {
            from: from_conn,
            from_node: from.0,
            from_nick: from.1,
            to: to_conn,
            to_node: to.0,
            to_nick: to.1,
            sent: Vec::new(),
            got: Vec::new(),
        }
    }

    /// Sends this step's PRIVMSG and channel message (tag `tag`).
    fn send(&mut self, w: &mut World, tag: &str) {
        let reaches = w
            .node(self.from_node)
            .expect("alive")
            .visible()
            .contains(&server_id(self.to_node));
        let shown = w
            .node(self.to_node)
            .expect("alive")
            .visible()
            .contains(&server_id(self.from_node));
        let text = format!(
            "PRIVMSG {} :p-{tag}\r\nPRIVMSG #c :c-{tag}\r\n",
            self.to_nick
        );
        w.client_send(self.from, text.as_bytes());
        self.sent.push((tag.to_string(), false, shown, reaches));
    }

    /// Takes the lines both clients received; a `401` marks the sender's latest PRIVMSG refused.
    fn collect(&mut self, w: &mut World) {
        let back = lines(w, self.from);
        if back.iter().any(|l| l.contains(" 401 "))
            && let Some(last) = self.sent.last_mut()
        {
            last.1 = true;
        }
        let got = lines(w, self.to);
        self.got.extend(got);
    }

    /// Every PRIVMSG the sender's server accepted arrived exactly once and every refused one never;
    /// each channel message at most once, and exactly once when the PRIVMSG of its step was
    /// accepted (the sender's server showed the receiver); all in the order sent, and after the
    /// netjoin `JOIN` when the receiver had seen the sender quit. Returns how many accepted
    /// PRIVMSGs were sent while the receiver's server did not show the sender's yet.
    fn check(&self, what: &str) -> usize {
        let from = format!(":{}!", self.from_nick);
        let mut order = Vec::new();
        let mut window = 0;
        for (i, (tag, refused, shown, reaches)) in self.sent.iter().enumerate() {
            let p = format!(" PRIVMSG {} :p-{tag}", self.to_nick);
            let c = format!(" PRIVMSG #c :c-{tag}");
            let ps: Vec<usize> = (0..self.got.len())
                .filter(|&k| self.got[k].ends_with(&p))
                .collect();
            let cs: Vec<usize> = (0..self.got.len())
                .filter(|&k| self.got[k].ends_with(&c))
                .collect();
            // Accepted while the sender's server had no path to the receiver's (it still shows the
            // receiver until the Netsplit, split-semantics.md "Soft split"): sent into no link and
            // lost, or delivered once if a path was back in time. Never more than once.
            let lossy = !refused && !reaches;
            let want = if lossy {
                ps.len().min(1)
            } else {
                usize::from(!refused)
            };
            assert_eq!(
                ps.len(),
                want,
                "{what}: step {i} ({tag}) PRIVMSG {} -> {}: refused {refused}, received {}",
                self.from_nick,
                self.to_nick,
                ps.len()
            );
            assert!(
                cs.len() <= 1,
                "{what}: step {i} ({tag}): channel message twice"
            );
            if !refused && !lossy {
                assert_eq!(
                    cs.len(),
                    1,
                    "{what}: step {i} ({tag}): channel message lost"
                );
                window += usize::from(!shown);
            }
            order.extend(ps.iter().chain(&cs).map(|&k| (k, i)));
        }
        order.sort_unstable();
        assert!(
            order.windows(2).all(|p| p[0].1 <= p[1].1),
            "{what}: messages out of order: {order:?}"
        );
        // After a split QUIT, the netjoin JOIN comes before the next message.
        if let Some(quit) = self
            .got
            .iter()
            .position(|l| l.starts_with(&from) && l.contains(" QUIT "))
            && let Some(&(first, _)) = order.iter().find(|(k, _)| *k > quit)
        {
            let joined = self.got[quit..first]
                .iter()
                .any(|l| l.starts_with(&from) && l.contains(" JOIN "));
            assert!(
                joined,
                "{what}: a message before the netjoin: {:?}",
                &self.got[quit..=first]
            );
        }
        window
    }
}

/// Splits `[h1 l1] | [h2 l2]` for `split_ms`, heals, and has alice (on `from`) message bob (on
/// `to`) every `step_ms` for `steps` steps from the heal on. Returns the checked pair's count of
/// accepted PRIVMSGs sent before bob's server showed alice's.
fn heal_run(seed: u64, mesh: bool, from: &'static str, to: &'static str, split_ms: u64) -> usize {
    let mut w = world(seed, mesh);
    let mut pair = Pair::new(&mut w, (from, "alice"), (to, "bob"));
    w.run_for_ms(1_000);
    lines(&mut w, pair.from);
    lines(&mut w, pair.to);
    split(&mut w);
    w.run_for_ms(split_ms);
    pair.collect(&mut w);
    pair.got.clear();
    w.heal();
    for i in 0..1_000 {
        pair.send(&mut w, &i.to_string());
        w.run_for_ms(10);
        pair.collect(&mut w);
    }
    w.run_for_ms(15_000);
    pair.collect(&mut w);
    let what = format!("seed {seed} mesh {mesh} {from}->{to} split {split_ms}ms");
    pair.check(&what)
}

/// A split shorter than `partition_settle_ms` past the reachability timeout: no Partition, the heal
/// is the visibility window's caught-up gate. A PRIVMSG accepted while bob's server did not show
/// alice's yet used to be dropped there as split-hidden.
#[test]
fn a_message_accepted_before_the_receiver_shows_the_sender_arrives_without_a_partition() {
    let mut window = 0;
    for seed in 0..6 {
        for (from, to) in [("l1", "l2"), ("l2", "l1"), ("h2", "l1")] {
            window += heal_run(seed, false, from, to, 2_500);
        }
    }
    assert!(window > 0, "the window never opened");
}

/// A split with a Partition on each side, healed by a Merge: before the Merge reaches the sender's
/// server (401), between the Merge applied there and at the receiver's, and after.
#[test]
fn a_message_accepted_before_the_receiver_applies_the_merge_arrives() {
    for seed in 0..4 {
        for (from, to) in [("l1", "l2"), ("l2", "l1"), ("h2", "l1"), ("l1", "h2")] {
            for mesh in [false, true] {
                heal_run(seed, mesh, from, to, 15_000);
            }
        }
    }
}

/// The links come back one by one: alice's first PRIVMSG after the heal goes over the hubs, the
/// next one over the direct l1-l2 link that came up just after and overtakes it. The first used to
/// be dropped at l2 as below the stream's restart point.
#[test]
fn a_message_overtaken_by_a_link_that_came_up_later_arrives() {
    for d in (0..60).step_by(2) {
        let mut w = world(0, true);
        let mut pair = Pair::new(&mut w, ("l1", "alice"), ("l2", "bob"));
        w.run_for_ms(1_000);
        lines(&mut w, pair.from);
        lines(&mut w, pair.to);
        split(&mut w);
        w.link_down("l1", "l2");
        w.run_for_ms(2_500);
        // Everything but l1-l2 back; wait until alice's server shows bob again.
        w.partition(&[]);
        for _ in 0..4_000 {
            w.client_send(pair.from, b"WHOIS bob\r\n");
            w.run_for_ms(5);
            if !lines(&mut w, pair.from).iter().any(|l| l.contains(" 401 ")) {
                break;
            }
        }
        lines(&mut w, pair.to);
        pair.send(&mut w, "first");
        w.link_up("l1", "l2");
        w.run_for_ms(d);
        pair.collect(&mut w);
        pair.send(&mut w, "second");
        w.run_for_ms(15_000);
        pair.collect(&mut w);
        pair.check(&format!("l1-l2 up {d}ms before the second"));
    }
}

/// Randomized heal windows: topology, split length (with or without a Partition), per-node delays,
/// links coming back in a random order, and messages both ways at random intervals around the heal.
#[test]
fn random_heal_windows_lose_no_accepted_message() {
    let mut window = 0;
    for seed in seed_range_capped(DEFAULT_SEEDS) {
        let mut rng = ChaCha8Rng::seed_from_u64(seed ^ 0x4ea1_3e55);
        let mesh = rng.random_range(0..2) == 0;
        let mut w = world(seed, mesh);
        let left = ["h1", "l1"][rng.random_range(0..2)];
        let right = ["h2", "l2"][rng.random_range(0..2)];
        let mut ab = Pair::new(&mut w, (left, "alice"), (right, "bob"));
        let mut ba = Pair::new(&mut w, (right, "carol"), (left, "dave"));
        w.run_for_ms(1_000);
        for c in [ab.from, ab.to, ba.from, ba.to] {
            lines(&mut w, c);
        }
        let max_delay = [1, 50, 300][rng.random_range(0..3)];
        for (n, _) in NODES {
            w.set_delay(n, rng.random_range(0..max_delay));
        }
        split(&mut w);
        // Long enough to be noticed (the reachability timeout, 2 s): a message sent into a split
        // nobody noticed yet is lost as on IRCu (no retransmission). Half the seeds split for less
        // than about 4 s: no Partition, the heal is the caught-up gate alone.
        let split_ms = if rng.random_range(0..2) == 0 {
            rng.random_range(2_500..4_000)
        } else {
            rng.random_range(4_000..20_000)
        };
        w.run_for_ms(split_ms);
        for p in [&mut ab, &mut ba] {
            p.collect(&mut w);
            p.got.clear();
        }
        // The cross links come back one at a time, in a random order, over up to 3 s.
        let mut down: Vec<(&str, &str)> = [TREE[0]]
            .into_iter()
            .chain(if mesh { CROSS.to_vec() } else { Vec::new() })
            .collect();
        for &(a, b) in &down {
            w.link_down(a, b);
        }
        w.partition(&[]);
        let mut up_at: Vec<u64> = down.iter().map(|_| rng.random_range(0..3_000)).collect();
        let (mut t, end) = (0, rng.random_range(8_000..25_000));
        let mut i = 0;
        while t < end {
            let mut k = 0;
            while k < down.len() {
                if up_at[k] <= t {
                    let (a, b) = down.remove(k);
                    up_at.remove(k);
                    w.link_up(a, b);
                } else {
                    k += 1;
                }
            }
            if rng.random_range(0..2) == 0 {
                ab.send(&mut w, &i.to_string());
            } else {
                ba.send(&mut w, &i.to_string());
            }
            i += 1;
            let dt = rng.random_range(5..60);
            w.run_for_ms(dt);
            t += dt;
            ab.collect(&mut w);
            ba.collect(&mut w);
        }
        w.heal();
        w.run_for_ms(15_000);
        for (p, name) in [(&mut ab, "alice->bob"), (&mut ba, "carol->dave")] {
            p.collect(&mut w);
            let what = format!(
                "seed {seed} mesh {mesh} {name} ({}->{}) split {split_ms}ms",
                p.from_node, p.to_node
            );
            window += p.check(&what);
        }
    }
    eprintln!("accepted while the receiver did not show the sender yet: {window}");
}
