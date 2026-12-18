//! Hydra safety oracle (hydra.md): records, per server and Hydra session, the virtual-time intervals
//! during which the server *would accept a command* of that session, and reports any instant at which two servers
//! would.
//!
//! "Would accept" is the client layer's gate for a primary command (`irc::server::hydra`), read from the node: the
//! server's current state names it (its exact origin) as the session's owner and does not hold it for a resume (a
//! held session has no primary connection), and the command would not be held:
//! the session's lease holds (a hub of its hub domain confirms it, [`Node::hydra_session_lease_until`]) or the
//! session does not need it ([`Node::hydra_lease_needed`]: no server ever acknowledged a standby of it), and no
//! takeover fence holds it ([`Node::hydra_fence_until`]) ([`accepting`]). It is a superset of what the client layer
//! really executes (a connection may be missing, or still suspended until the next flush), so an overlap it does not
//! find cannot happen.
//!
//! The world is sampled after every step ([`run_observed`]): a node's state and lease confirmations change only when
//! it handles an input, so between two samples only time passes. A lease-based acceptance ends at the lease end
//! ([`Node::hydra_session_lease_until`]) even when that falls between samples; one that needs no lease ends at the input
//! that changes the state. Time alone can end a takeover fence; such a start is recorded at the next sample (a step of
//! any node), not when it happened between samples.

use std::collections::BTreeMap;
use std::fmt;

use ircu3_core::ids::{SessionId, Time};
use ircu3_node::node::Node;

use crate::world::World;

/// One closed acceptance interval `[start_ns, end_ns)` of `server` for `session`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interval {
    pub session: SessionId,
    pub server: String,
    pub start_ns: u64,
    pub end_ns: u64,
}

/// Two servers would have accepted commands of one session over a common stretch of virtual time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Overlap {
    pub a: Interval,
    pub b: Interval,
}

impl fmt::Display for Overlap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ms = |ns: u64| ns as f64 / 1e6;
        write!(
            f,
            "session {} accepted by {} [{:.3}, {:.3}) ms and {} [{:.3}, {:.3}) ms",
            self.a.session,
            self.a.server,
            ms(self.a.start_ns),
            ms(self.a.end_ns),
            self.b.server,
            ms(self.b.start_ns),
            ms(self.b.end_ns),
        )
    }
}

/// An open interval: since `start_ns`, ending at the latest at `until_ns` (the lease end) unless a later sample
/// extends it; `None` while it rests on visibility (no time bound).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Open {
    start_ns: u64,
    until_ns: Option<u64>,
}

/// What a server would accept commands of a session for, as of a sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Acceptance {
    /// When it started, if known to be before the sample (a takeover fence that ended in between); the interval
    /// starts there, but not before the server's previous sample.
    pub since_ns: Option<u64>,
    /// Bounded by this time (the lease end) unless a later sample extends it; `None`: no time bound.
    pub until_ns: Option<u64>,
}

impl Acceptance {
    /// From the sample on, until `until_ns`.
    pub fn until(until_ns: Option<u64>) -> Acceptance {
        Acceptance {
            since_ns: None,
            until_ns,
        }
    }
}

/// The oracle's record (module docs).
#[derive(Debug, Clone, Default)]
pub struct SafetyOracle {
    open: BTreeMap<(SessionId, String), Open>,
    closed: Vec<Interval>,
    /// Each server's previous sample time.
    last: BTreeMap<String, u64>,
    samples: u64,
}

impl SafetyOracle {
    pub fn new() -> SafetyOracle {
        SafetyOracle::default()
    }

    /// Samples every node of `world` at its current time (a dead node accepts nothing).
    pub fn observe(&mut self, world: &World) {
        let now_ns = world.now().mono_ns;
        for name in world.node_names() {
            let acc = match (world.node(&name), world.node_time(&name)) {
                (Some(node), Some(t)) => accepting(node, t),
                _ => BTreeMap::new(),
            };
            self.sample(&name, now_ns, &acc);
        }
    }

    /// Records that at `now_ns` `server` would accept commands of exactly the sessions in `acc` (see [`Acceptance`]).
    pub fn sample(&mut self, server: &str, now_ns: u64, acc: &BTreeMap<SessionId, Acceptance>) {
        self.samples += 1;
        let previous = self.last.insert(server.to_string(), now_ns);
        let mine: Vec<SessionId> = self
            .open
            .keys()
            .filter(|(_, s)| s == server)
            .map(|(session, _)| *session)
            .collect();
        for session in mine {
            let key = (session, server.to_string());
            let open = self.open[&key];
            let lapsed = open.until_ns.is_some_and(|u| u <= now_ns);
            match acc.get(&session) {
                Some(a) if !lapsed => {
                    self.open.insert(
                        key,
                        Open {
                            start_ns: open.start_ns,
                            until_ns: a.until_ns,
                        },
                    );
                }
                _ => {
                    let end = open.until_ns.map_or(now_ns, |u| u.min(now_ns));
                    self.close(session, server, open.start_ns, end);
                    self.open.remove(&key);
                }
            }
        }
        for (&session, a) in acc {
            if a.until_ns.is_some_and(|u| u <= now_ns) {
                continue;
            }
            let start_ns = match (a.since_ns, previous) {
                (Some(since), Some(prev)) => since.max(prev).min(now_ns),
                _ => now_ns,
            };
            self.open
                .entry((session, server.to_string()))
                .or_insert(Open {
                    start_ns,
                    until_ns: a.until_ns,
                });
        }
    }

    fn close(&mut self, session: SessionId, server: &str, start_ns: u64, end_ns: u64) {
        if end_ns > start_ns {
            self.closed.push(Interval {
                session,
                server: server.to_string(),
                start_ns,
                end_ns,
            });
        }
    }

    /// Closes every open interval at `now_ns` (or its lease end, if earlier).
    pub fn finish(&mut self, now_ns: u64) {
        for ((session, server), open) in std::mem::take(&mut self.open) {
            let end = open.until_ns.map_or(now_ns, |u| u.min(now_ns));
            self.close(session, &server, open.start_ns, end);
        }
    }

    /// Every closed interval, in closing order.
    pub fn intervals(&self) -> &[Interval] {
        &self.closed
    }

    /// Samples taken (one per server per `observe`).
    pub fn samples(&self) -> u64 {
        self.samples
    }

    /// Every pair of closed intervals of one session on two different servers that intersect.
    pub fn overlaps(&self) -> Vec<Overlap> {
        let mut by_session: BTreeMap<SessionId, Vec<&Interval>> = BTreeMap::new();
        for i in &self.closed {
            by_session.entry(i.session).or_default().push(i);
        }
        let mut out = Vec::new();
        for mut list in by_session.into_values() {
            list.sort_by_key(|i| (i.start_ns, i.end_ns));
            for (k, a) in list.iter().enumerate() {
                for b in &list[k + 1..] {
                    if b.start_ns >= a.end_ns {
                        break;
                    }
                    if a.server != b.server {
                        out.push(Overlap {
                            a: (*a).clone(),
                            b: (*b).clone(),
                        });
                    }
                }
            }
        }
        out
    }
}

/// The Hydra sessions `node` would accept a primary command of at `now` (module docs): bounded by the lease end when
/// it rests on the lease, and since the end of a takeover fence that ended before `now`.
pub fn accepting(node: &Node, now: Time) -> BTreeMap<SessionId, Acceptance> {
    let me = node.origin();
    let mut out = BTreeMap::new();
    for (&session, user) in &node.state().users {
        if user.hydra.is_none() || user.owner != me {
            continue;
        }
        // A held session (resume.md: its primary's connection went, or `BRB`) has no primary to take commands from
        // until a `RESUME` makes a new one, which a server elsewhere may do meanwhile.
        if user.resume.as_ref().is_some_and(|r| r.held.is_some()) {
            continue;
        }
        let fence = node.hydra_fence_end(session, now);
        if fence.is_some_and(|end| now.mono_ns < end) {
            continue;
        }
        if !node.hydra_lease_needed(session) {
            out.insert(
                session,
                Acceptance {
                    since_ns: fence,
                    until_ns: None,
                },
            );
            continue;
        }
        let until = node
            .hydra_session_lease_until(session, now)
            .filter(|&until| now.mono_ns < until);
        if let Some(until) = until {
            out.insert(
                session,
                Acceptance {
                    since_ns: fence,
                    until_ns: Some(until),
                },
            );
        }
    }
    out
}

/// Runs `world` up to `mono_ns` like [`World::run_until`], sampling `oracle` after every step.
pub fn run_observed(world: &mut World, mono_ns: u64, oracle: &mut SafetyOracle) {
    while let Some(at) = world.next_scheduled_ns()
        && at <= mono_ns
    {
        world.step();
        oracle.observe(world);
    }
    world.run_until(mono_ns);
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: SessionId = SessionId(1);
    const B: SessionId = SessionId(2);

    fn acc(entries: &[(SessionId, Option<u64>)]) -> BTreeMap<SessionId, Acceptance> {
        entries
            .iter()
            .map(|&(s, until)| (s, Acceptance::until(until)))
            .collect()
    }

    fn spans(o: &SafetyOracle) -> Vec<(SessionId, &str, u64, u64)> {
        let mut v: Vec<_> = o
            .intervals()
            .iter()
            .map(|i| (i.session, i.server.as_str(), i.start_ns, i.end_ns))
            .collect();
        v.sort();
        v
    }

    #[test]
    fn an_interval_runs_from_the_first_accepting_sample_to_the_first_refusing_one() {
        let mut o = SafetyOracle::new();
        o.sample("a", 10, &acc(&[(A, None)]));
        o.sample("a", 20, &acc(&[(A, None)]));
        o.sample("a", 35, &acc(&[]));
        o.sample("a", 50, &acc(&[]));
        assert_eq!(spans(&o), vec![(A, "a", 10, 35)]);
    }

    #[test]
    fn a_lease_bound_ends_the_interval_between_samples() {
        let mut o = SafetyOracle::new();
        o.sample("a", 10, &acc(&[(A, Some(25))]));
        o.sample("a", 40, &acc(&[]));
        assert_eq!(spans(&o), vec![(A, "a", 10, 25)]);
    }

    #[test]
    fn a_renewed_lease_extends_and_a_lapsed_one_splits_the_interval() {
        let mut o = SafetyOracle::new();
        o.sample("a", 10, &acc(&[(A, Some(25))]));
        o.sample("a", 20, &acc(&[(A, Some(45))]));
        // Lapsed at 45, renewed by the input at 50.
        o.sample("a", 50, &acc(&[(A, Some(70))]));
        o.finish(100);
        assert_eq!(spans(&o), vec![(A, "a", 10, 45), (A, "a", 50, 70)]);
    }

    #[test]
    fn an_already_lapsed_bound_opens_nothing_and_finish_closes_open_intervals() {
        let mut o = SafetyOracle::new();
        o.sample("a", 10, &acc(&[(A, Some(10))]));
        o.sample("b", 10, &acc(&[(B, None)]));
        o.finish(30);
        assert_eq!(spans(&o), vec![(B, "b", 10, 30)]);
        assert_eq!(o.samples(), 2);
    }

    #[test]
    fn a_known_earlier_start_counts_but_not_before_the_previous_sample() {
        let mut o = SafetyOracle::new();
        o.sample("a", 10, &acc(&[]));
        let fenced = |since| {
            BTreeMap::from([(
                A,
                Acceptance {
                    since_ns: Some(since),
                    until_ns: None,
                },
            )])
        };
        // The fence ended at 15, between the samples at 10 and 30.
        o.sample("a", 30, &fenced(15));
        o.sample("a", 40, &acc(&[]));
        // Ended long before the previous sample (at 40): the interval starts there.
        o.sample("a", 60, &fenced(5));
        o.finish(70);
        assert_eq!(spans(&o), vec![(A, "a", 15, 40), (A, "a", 40, 70)]);
        // Without a previous sample the start is the sample itself.
        let mut o = SafetyOracle::new();
        o.sample("b", 30, &fenced(15));
        o.finish(50);
        assert_eq!(spans(&o), vec![(A, "b", 30, 50)]);
    }

    #[test]
    fn overlaps_are_reported_only_across_servers_of_one_session() {
        let mut o = SafetyOracle::new();
        o.sample("a", 0, &acc(&[(A, None), (B, None)]));
        o.sample("a", 100, &acc(&[]));
        // b takes A over exactly when a stops: no overlap. c takes B over early: overlap.
        o.sample("b", 100, &acc(&[(A, None)]));
        o.sample("c", 90, &acc(&[(B, None)]));
        // a again for A later, while b holds it: overlap.
        o.sample("a", 150, &acc(&[(A, Some(160))]));
        o.finish(200);
        let found: Vec<(SessionId, String, String)> = o
            .overlaps()
            .into_iter()
            .map(|x| (x.a.session, x.a.server, x.b.server))
            .collect();
        assert_eq!(
            found,
            vec![
                (A, "b".to_string(), "a".to_string()),
                (B, "a".to_string(), "c".to_string()),
            ]
        );
        let text = o.overlaps()[0].to_string();
        assert!(text.contains("accepted by b"), "{text}");
    }
}
