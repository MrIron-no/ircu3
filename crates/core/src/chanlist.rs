//! IRCu's ban processing of one channel `MODE` on the issuing server (ircu2 `channel.c`: `mode_parse_ban` 2973-3026,
//! `apply_ban` 2925-2967 with `bmatch` 2883-2910, `mode_process_bans` 3031-3122), for the irc layer: it turns the
//! `+b`/`-b` (or `+e`/`-e`) of one command into the explicit changes core applies, and the masks refused for a full
//! list (`478 ERR_BANLISTFULL`).
//!
//! Each change goes through `apply_ban` in order: an addition an active entry already covers (an equal one included)
//! is dropped; one that covers entries marks them removed; a removal takes every entry it covers (added by the same
//! command included) and does nothing when there is none. Then the list is walked, existing entries first, counting
//! entries and mask bytes: a removed entry is a `-` change, an addition removed again in the same command nothing,
//! and an addition past [`Limits`] is refused, else a `+` change. The ban and except lists are separate in ircu3 (the
//! except list is an opt-in extra), each processed on its own.

use crate::silence::{Work, apply_ban};

/// When an addition is refused: ircu2 refuses once the list would hold more than `entries` entries or `length`
/// bytes of masks (`count > MAXBANS || len > AVBANLEN * MAXBANS`, `channel.c` 3076-3079).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub entries: usize,
    pub length: usize,
}

impl Limits {
    /// A local user's `MODE`: IRCu's `MAXBANS` and `AVBANLEN * MAXBANS`.
    pub const LOCAL: Limits = Limits {
        entries: crate::rules::MAX_LIST_ENTRIES,
        length: crate::rules::MAX_LIST_LENGTH,
    };

    /// A source IRCu does not limit (`OPMODE`): only apply's cap `cap` ([`crate::rules::list_cap`]), so what is
    /// refused here is what apply would drop.
    pub fn unlimited(cap: usize) -> Limits {
        Limits {
            entries: cap,
            length: usize::MAX,
        }
    }
}

/// What one command does to a list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Outcome {
    /// The changes in IRCu's order (removed entries as listed, then additions in command order): `(mask, on)`.
    pub changes: Vec<(String, bool)>,
    /// Additions refused for a full list, in order.
    pub full: Vec<String>,
}

/// The outcome of `ops` (`(mask, on)`, masks already canonified with `pretty_mask`) on the list `list` (its masks).
pub fn update<'a>(
    list: impl IntoIterator<Item = &'a str>,
    ops: &[(String, bool)],
    limits: Limits,
) -> Outcome {
    let mut work: Vec<Work> = list
        .into_iter()
        .map(|m| Work::of(false, m, false))
        .collect();
    for (mask, on) in ops {
        if !mask.is_empty() {
            apply_ban(&mut work, Work::of(false, mask, *on));
        }
    }
    let mut out = Outcome::default();
    let (mut count, mut length) = (0usize, 0usize);
    for w in &work {
        match (w.add, w.del) {
            // Added and removed again: not a real entry.
            (true, true) => {}
            (false, true) => out.changes.push((w.mask.clone(), false)),
            (true, false) => {
                if count + 1 > limits.entries || length.saturating_add(w.mask.len()) > limits.length
                {
                    out.full.push(w.mask.clone());
                } else {
                    count += 1;
                    length += w.mask.len();
                    out.changes.push((w.mask.clone(), true));
                }
            }
            (false, false) => {
                count += 1;
                length += w.mask.len();
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn op(mask: &str, on: bool) -> (String, bool) {
        (mask.to_owned(), on)
    }

    fn ch(v: &[(&str, bool)]) -> Vec<(String, bool)> {
        v.iter().map(|(m, on)| op(m, *on)).collect()
    }

    #[test]
    fn plain_add_and_remove() {
        let o = update([], &[op("a!*@*", true)], Limits::LOCAL);
        assert_eq!(o.changes, ch(&[("a!*@*", true)]));
        // `-b` names the entry case-insensitively; the change carries the listed mask.
        let o = update(["A!*@*"], &[op("a!*@*", false)], Limits::LOCAL);
        assert_eq!(o.changes, ch(&[("A!*@*", false)]));
        // Nothing to remove: nothing.
        let o = update(["a!*@*"], &[op("b!*@*", false)], Limits::LOCAL);
        assert_eq!(o, Outcome::default());
    }

    /// `apply_ban`: an addition covered by an active entry (an equal one too) is dropped; one covering entries
    /// removes them, the removals listed first (`mode_process_bans` walks the old entries before the new).
    #[test]
    fn overlapped_bans() {
        let base = ["*!*@a.example", "nick!*@*"];
        let o = update(base, &[op("x!*@a.example", true)], Limits::LOCAL);
        assert_eq!(o, Outcome::default(), "covered by *!*@a.example");
        let o = update(base, &[op("*!*@A.EXAMPLE", true)], Limits::LOCAL);
        assert_eq!(o, Outcome::default(), "equal");
        let o = update(base, &[op("*!*@*.example", true)], Limits::LOCAL);
        assert_eq!(
            o.changes,
            ch(&[("*!*@a.example", false), ("*!*@*.example", true)])
        );
        // Within one command: a later, wider addition drops an earlier one.
        let o = update(
            [],
            &[op("*!*@a.example", true), op("*!*@*.example", true)],
            Limits::LOCAL,
        );
        assert_eq!(o.changes, ch(&[("*!*@*.example", true)]));
        // A removal takes every entry it covers.
        let o = update(base, &[op("*!*@*", false)], Limits::LOCAL);
        assert_eq!(
            o.changes,
            ch(&[("*!*@a.example", false), ("nick!*@*", false)])
        );
        // `+b-b x x`: nothing; `-b+b x x`: both.
        let o = update([], &[op("x!*@*", true), op("x!*@*", false)], Limits::LOCAL);
        assert_eq!(o, Outcome::default());
        let o = update(
            ["x!*@*"],
            &[op("x!*@*", false), op("x!*@*", true)],
            Limits::LOCAL,
        );
        assert_eq!(o.changes, ch(&[("x!*@*", false), ("x!*@*", true)]));
    }

    /// `count > MAXBANS`: the 101st entry is refused, and so is every later addition of the command; entries a
    /// removal or a covering addition frees make room.
    #[test]
    fn entry_limit() {
        let base: Vec<String> = (0..100).map(|i| format!("*!*@h{i}.example")).collect();
        let list = || base.iter().map(String::as_str);
        let o = update(list(), &[op("new!*@*", true)], Limits::LOCAL);
        assert_eq!(o.full, ["new!*@*"]);
        assert!(o.changes.is_empty());
        let o = update(
            list(),
            &[op("*!*@h0.example", false), op("new!*@*", true)],
            Limits::LOCAL,
        );
        assert!(o.full.is_empty());
        assert_eq!(
            o.changes,
            ch(&[("*!*@h0.example", false), ("new!*@*", true)])
        );
        let o = update(list(), &[op("*!*@h*.example", true)], Limits::LOCAL);
        assert!(o.full.is_empty());
        assert_eq!(o.changes.len(), 101, "100 removals, one addition");
        // One place: the first addition takes it.
        let o = update(
            list().skip(1),
            &[op("a!*@*", true), op("b!*@*", true)],
            Limits::LOCAL,
        );
        assert_eq!(o.changes, ch(&[("a!*@*", true)]));
        assert_eq!(o.full, ["b!*@*"]);
    }

    /// `len > AVBANLEN * MAXBANS`: the byte budget (4000) refuses an addition under the entry limit.
    #[test]
    fn length_budget() {
        // 50 masks of 79 bytes: 3950 bytes.
        let base: Vec<String> = (0..50)
            .map(|i| format!("*!*@{i:02}{}", "x".repeat(73)))
            .collect();
        assert!(base.iter().all(|m| m.len() == 79));
        let list = || base.iter().map(String::as_str);
        // 50 more bytes fit exactly (4000 is not more than 4000); 51 do not.
        let fits = format!("*!*@{}", "y".repeat(46));
        let over = format!("*!*@{}", "z".repeat(47));
        let o = update(list(), &[op(&fits, true)], Limits::LOCAL);
        assert_eq!(o.changes, vec![op(&fits, true)]);
        let o = update(list(), &[op(&over, true)], Limits::LOCAL);
        assert_eq!(o.full, std::slice::from_ref(&over));
        // A shorter addition after a refused one still fits.
        let o = update(list(), &[op(&over, true), op("a!*@*", true)], Limits::LOCAL);
        assert_eq!(o.full, [over]);
        assert_eq!(o.changes, ch(&[("a!*@*", true)]));
    }

    /// `OPMODE` is not limited by IRCu; only apply's cap is.
    #[test]
    fn unlimited_up_to_the_cap() {
        let base: Vec<String> = (0..150).map(|i| format!("*!*@h{i}.example")).collect();
        let list = || base.iter().map(String::as_str);
        let long = format!("*!*@{}", "x".repeat(5000));
        let o = update(
            list(),
            &[op("new!*@*", true), op(&long, true)],
            Limits::unlimited(1024),
        );
        assert!(o.full.is_empty());
        assert_eq!(o.changes.len(), 2);
        let o = update(
            list(),
            &[op("a!*@*", true), op("b!*@*", true)],
            Limits::unlimited(151),
        );
        assert_eq!(o.changes, ch(&[("a!*@*", true)]));
        assert_eq!(o.full, ["b!*@*"]);
    }

    /// `bmatch` on IP masks, as SILENCE: a CIDR covers an address only when its text does too.
    #[test]
    fn ip_masks() {
        let o = update(["*!*@10.0.0.*"], &[op("*!*@10.0.0.1", true)], Limits::LOCAL);
        assert_eq!(o, Outcome::default());
        let o = update(
            ["*!*@10.0.0.0/24"],
            &[op("*!*@10.0.0.1", true)],
            Limits::LOCAL,
        );
        assert_eq!(o.changes, ch(&[("*!*@10.0.0.1", true)]));
    }
}
