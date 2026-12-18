//! Hybrid logical clock: `Stamp` with its total order and `Hlc` (`now`, `observe`).

use serde::{Deserialize, Serialize};

use crate::ids::{Incarnation, OriginId, ServerId};

/// Total order: wall_ms, counter, server, incarnation (derive order = field order). Unique per event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Stamp {
    pub wall_ms: u64,
    pub counter: u32,
    pub server: ServerId,
    pub incarnation: Incarnation,
}

impl Stamp {
    /// All fields 0.
    pub const ZERO: Stamp = Stamp {
        wall_ms: 0,
        counter: 0,
        server: ServerId(0),
        incarnation: Incarnation(0),
    };

    /// The origin that produced this stamp.
    pub fn origin(&self) -> OriginId {
        OriginId {
            server: self.server,
            incarnation: self.incarnation,
        }
    }
}

/// Per-origin hybrid logical clock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hlc {
    server: ServerId,
    incarnation: Incarnation,
    wall_ms: u64,
    counter: u32,
}

impl Hlc {
    /// A clock for `(server, incarnation)` with last = (0, 0).
    pub fn new(server: ServerId, incarnation: Incarnation) -> Hlc {
        Hlc {
            server,
            incarnation,
            wall_ms: 0,
            counter: 0,
        }
    }

    /// wall_ms > last.wall -> (wall_ms, 0); else (last.wall, last.counter + 1);
    /// if last.counter == u32::MAX -> (last.wall + 1, 0). Result is strictly greater than every
    /// previously returned or observed (wall, counter). Updates last.
    ///
    /// Counter overflow: an exhausted counter borrows the next millisecond (`(last.wall + 1, 0)`)
    /// instead of wrapping, so stamps keep strictly increasing. The single corner where that is
    /// impossible is `last == (u64::MAX, u32::MAX)`, reachable only by observing a garbage stamp;
    /// no greater pair exists there, so the same pair is returned again rather than panicking.
    pub fn now(&mut self, wall_ms: u64) -> Stamp {
        if wall_ms > self.wall_ms {
            self.wall_ms = wall_ms;
            self.counter = 0;
        } else if self.counter < u32::MAX {
            self.counter += 1;
        } else if self.wall_ms < u64::MAX {
            self.wall_ms += 1;
            self.counter = 0;
        }
        self.last()
    }

    /// last = max(last, (stamp.wall_ms, stamp.counter)). Called on every received event and beacon,
    /// and with the max stamp after loading a snapshot (seeding).
    pub fn observe(&mut self, stamp: &Stamp) {
        if (stamp.wall_ms, stamp.counter) > (self.wall_ms, self.counter) {
            self.wall_ms = stamp.wall_ms;
            self.counter = stamp.counter;
        }
    }

    /// (last.wall, last.counter, own server, own incarnation). No new own stamp will be <= this.
    pub fn last(&self) -> Stamp {
        Stamp {
            wall_ms: self.wall_ms,
            counter: self.counter,
            server: self.server,
            incarnation: self.incarnation,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stamp_json_shape() {
        let s = Stamp {
            wall_ms: 10,
            counter: 2,
            server: ServerId(3),
            incarnation: Incarnation(4),
        };
        assert_eq!(
            serde_json::to_string(&s).ok().as_deref(),
            Some(r#"{"wall_ms":10,"counter":2,"server":3,"incarnation":4}"#)
        );
    }

    #[test]
    fn stamp_zero_is_minimum() {
        let s = Stamp {
            wall_ms: 0,
            counter: 0,
            server: ServerId(0),
            incarnation: Incarnation(1),
        };
        assert!(Stamp::ZERO < s);
    }

    use proptest::prelude::*;

    fn st(wall_ms: u64, counter: u32, server: u32, incarnation: u64) -> Stamp {
        Stamp {
            wall_ms,
            counter,
            server: ServerId(server),
            incarnation: Incarnation(incarnation),
        }
    }

    fn clock() -> Hlc {
        Hlc::new(ServerId(7), Incarnation(42))
    }

    /// `(wall, counter)` of a stamp, for compact assertions.
    fn wc(s: Stamp) -> (u64, u32) {
        (s.wall_ms, s.counter)
    }

    #[test]
    fn origin_is_server_and_incarnation() {
        assert_eq!(
            st(1, 2, 3, 4).origin(),
            OriginId {
                server: ServerId(3),
                incarnation: Incarnation(4)
            }
        );
    }

    #[test]
    fn new_clock_last_is_zero_with_own_ids() {
        assert_eq!(clock().last(), st(0, 0, 7, 42));
    }

    #[test]
    fn now_uses_wall_when_it_advances() {
        let mut h = clock();
        assert_eq!(h.now(100), st(100, 0, 7, 42));
        assert_eq!(h.now(101), st(101, 0, 7, 42));
        assert_eq!(h.last(), st(101, 0, 7, 42));
    }

    #[test]
    fn now_increments_counter_when_wall_equal() {
        let mut h = clock();
        assert_eq!(wc(h.now(100)), (100, 0));
        assert_eq!(wc(h.now(100)), (100, 1));
        assert_eq!(wc(h.now(100)), (100, 2));
    }

    #[test]
    fn now_at_wall_zero_on_fresh_clock_is_counter_one() {
        // last = (0, 0) and 0 is not > 0, so the counter advances.
        let mut h = clock();
        assert_eq!(wc(h.now(0)), (0, 1));
    }

    #[test]
    fn now_monotonic_when_wall_goes_backwards() {
        let mut h = clock();
        assert_eq!(wc(h.now(1000)), (1000, 0));
        assert_eq!(wc(h.now(500)), (1000, 1));
        assert_eq!(wc(h.now(999)), (1000, 2));
        assert_eq!(wc(h.now(0)), (1000, 3));
        assert_eq!(wc(h.now(1001)), (1001, 0));
    }

    #[test]
    fn now_counter_overflow_borrows_next_millisecond() {
        let mut h = clock();
        h.observe(&st(1000, u32::MAX - 1, 1, 1));
        assert_eq!(wc(h.now(1000)), (1000, u32::MAX));
        // Counter exhausted: (last.wall + 1, 0), not a wrap to (1000, 0).
        assert_eq!(wc(h.now(1000)), (1001, 0));
        assert_eq!(wc(h.now(900)), (1001, 1));
    }

    #[test]
    fn now_counter_overflow_ignored_when_wall_advances() {
        let mut h = clock();
        h.observe(&st(1000, u32::MAX, 1, 1));
        assert_eq!(wc(h.now(5000)), (5000, 0));
    }

    #[test]
    fn now_at_absolute_maximum_saturates_without_panic() {
        let mut h = clock();
        h.observe(&st(u64::MAX, u32::MAX, 1, 1));
        assert_eq!(wc(h.now(0)), (u64::MAX, u32::MAX));
        assert_eq!(wc(h.now(u64::MAX)), (u64::MAX, u32::MAX));
    }

    #[test]
    fn now_near_maximum_wall_still_advances() {
        let mut h = clock();
        h.observe(&st(u64::MAX - 1, u32::MAX, 1, 1));
        assert_eq!(wc(h.now(0)), (u64::MAX, 0));
    }

    #[test]
    fn observe_makes_reaction_later_than_cause() {
        let mut a = Hlc::new(ServerId(1), Incarnation(1));
        let mut b = Hlc::new(ServerId(2), Incarnation(1));
        // a's wall clock is far ahead of b's.
        let cause = a.now(10_000);
        b.observe(&cause);
        let reaction = b.now(5_000);
        assert!(reaction > cause);
        assert_eq!(wc(reaction), (10_000, 1));
    }

    #[test]
    fn observe_reaction_later_even_with_lower_server_id() {
        // Server id is only a tie-break; the reaction must win on (wall, counter).
        let mut a = Hlc::new(ServerId(9), Incarnation(9));
        let mut b = Hlc::new(ServerId(1), Incarnation(1));
        let cause = a.now(100);
        b.observe(&cause);
        let reaction = b.now(100);
        assert!(reaction > cause);
        assert_eq!(wc(reaction), (100, 1));
    }

    #[test]
    fn observe_equal_wall_greater_counter_takes_counter() {
        let mut h = clock();
        h.now(100); // (100, 0)
        h.observe(&st(100, 5, 1, 1));
        assert_eq!(h.last(), st(100, 5, 7, 42));
        assert_eq!(wc(h.now(100)), (100, 6));
    }

    #[test]
    fn observe_equal_wall_smaller_counter_keeps_last() {
        let mut h = clock();
        h.observe(&st(100, 5, 1, 1));
        h.observe(&st(100, 3, 1, 1));
        assert_eq!(wc(h.last()), (100, 5));
    }

    #[test]
    fn observe_never_moves_backwards() {
        let mut h = clock();
        h.observe(&st(200, 0, 1, 1));
        h.observe(&st(100, u32::MAX, 1, 1));
        assert_eq!(wc(h.last()), (200, 0));
        h.observe(&Stamp::ZERO);
        assert_eq!(wc(h.last()), (200, 0));
    }

    #[test]
    fn observe_greater_wall_resets_to_observed_counter() {
        let mut h = clock();
        h.observe(&st(100, 9, 1, 1));
        h.observe(&st(101, 2, 1, 1));
        assert_eq!(wc(h.last()), (101, 2));
    }

    #[test]
    fn observe_keeps_own_server_and_incarnation() {
        let mut h = clock();
        h.observe(&st(500, 1, 99, 99));
        assert_eq!(h.last(), st(500, 1, 7, 42));
    }

    #[test]
    fn tie_break_wall_first() {
        // Greater wall wins even when every later field is smaller.
        assert!(st(2, 0, 0, 0) > st(1, u32::MAX, u32::MAX, u64::MAX));
    }

    #[test]
    fn tie_break_counter_second() {
        assert!(st(1, 2, 0, 0) > st(1, 1, u32::MAX, u64::MAX));
    }

    #[test]
    fn tie_break_server_third() {
        assert!(st(1, 1, 2, 0) > st(1, 1, 1, u64::MAX));
    }

    #[test]
    fn tie_break_incarnation_last() {
        assert!(st(1, 1, 1, 2) > st(1, 1, 1, 1));
        assert_eq!(
            st(1, 1, 1, 1).cmp(&st(1, 1, 1, 1)),
            std::cmp::Ordering::Equal
        );
    }

    fn arb_stamp() -> impl Strategy<Value = Stamp> {
        // Small ranges so that ties on leading fields are frequent.
        (0u64..4, 0u32..4, 0u32..4, 0u64..4).prop_map(|(w, c, s, i)| st(w, c, s, i))
    }

    proptest! {
        #[test]
        fn stamp_order_is_total_and_strict(a in arb_stamp(), b in arb_stamp(), c in arb_stamp()) {
            let key = |s: &Stamp| (s.wall_ms, s.counter, s.server.0, s.incarnation.0);
            // Matches the lexicographic order wall, counter, server, incarnation.
            prop_assert_eq!(a.cmp(&b), key(&a).cmp(&key(&b)));
            // Exactly one of <, ==, > holds; equality only for identical stamps.
            let n = [a < b, a == b, a > b].iter().filter(|x| **x).count();
            prop_assert_eq!(n, 1);
            prop_assert_eq!(a == b, key(&a) == key(&b));
            // Antisymmetry and transitivity.
            prop_assert_eq!(a < b, b > a);
            if a < b && b < c {
                prop_assert!(a < c);
            }
        }

        #[test]
        fn now_strictly_increases_under_any_inputs(
            ops in proptest::collection::vec((any::<bool>(), 0u64..50, 0u32..5), 1..64)
        ) {
            let mut h = clock();
            let mut max_seen = (0u64, 0u32);
            for (is_observe, wall, counter) in ops {
                if is_observe {
                    h.observe(&st(wall, counter, 1, 1));
                    max_seen = max_seen.max((wall, counter));
                    prop_assert_eq!(wc(h.last()), max_seen);
                } else {
                    let s = h.now(wall);
                    prop_assert!(wc(s) > max_seen);
                    prop_assert_eq!(s.origin(), h.last().origin());
                    max_seen = wc(s);
                }
            }
        }
    }
}
