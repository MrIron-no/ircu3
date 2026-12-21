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

use std::cmp::Reverse;
use std::collections::BTreeMap;

use crate::event::ModeChange;
use crate::silence::{Work, apply_ban};
use crate::state::ListEntry;

/// The setter recorded for a ban learned from a P10 net burst, as ircu2's `ms_burst` records it (`m_burst.c` 421).
pub const BURST_SETTER: &str = "*";

/// The entries of a ban (or exception) list in the order IRCu lists them (`367`), keeps them and bursts them.
///
/// `mode_process_bans` links each ban a `MODE` sets in at the head of the list (`channel.c` 3105-3106), so those come
/// newest first, by their set time ([`ListEntry::set_at`]). `ms_burst` appends the bans of a net burst at the end
/// (`m_burst.c` 409-428), so those ([`BURST_SETTER`]) follow, the earliest burst first. The list does not keep the
/// order of the masks within one event: the bans of one `MODE` line, which IRCu lists last mask first, and those of
/// one burst, which IRCu lists in the burst's order, come in the order of their casefolded masks.
pub fn listed(list: &BTreeMap<String, ListEntry>) -> Vec<&ListEntry> {
    let (mut set, mut burst): (Vec<_>, Vec<_>) =
        list.iter().partition(|(_, e)| e.set_by != BURST_SETTER);
    // The sorts are stable: equal set times keep the map's (casefolded mask) order.
    set.sort_by_key(|(_, e)| Reverse(e.set_at));
    burst.sort_by_key(|(_, e)| e.set_at);
    set.into_iter().chain(burst).map(|(_, e)| e).collect()
}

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

/// The outcome of `ops` (`(mask, on)`, masks already canonified with `pretty_mask`) on the list `list` (its masks,
/// in IRCu's list order, [`listed`], which orders the removals).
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

/// `changes`, one `MODE` on a channel whose ban and exception lists are `bans` and `excepts` (in IRCu's list order,
/// [`listed`]), with its list changes (`Ban`, `Except`) replaced by their [`update`] outcome under `limits`: the ban
/// changes, then the exception changes, at the place of the first list change; the other changes keep their order.
/// Additions refused for a full list are left out. This is the event a source that names masks rather than entries
/// (a service member, a P10 server) must carry to change the lists as IRCu does, since apply takes each change
/// literally.
pub fn expand<'a, 'b>(
    bans: impl IntoIterator<Item = &'a str>,
    excepts: impl IntoIterator<Item = &'b str>,
    changes: Vec<ModeChange>,
    limits: Limits,
) -> Vec<ModeChange> {
    let mut ban_ops = Vec::new();
    let mut except_ops = Vec::new();
    let mut at = None;
    let mut out = Vec::with_capacity(changes.len());
    for c in changes {
        match c {
            ModeChange::Ban { mask, on } => {
                at.get_or_insert(out.len());
                ban_ops.push((mask, on));
            }
            ModeChange::Except { mask, on } => {
                at.get_or_insert(out.len());
                except_ops.push((mask, on));
            }
            other => out.push(other),
        }
    }
    let Some(at) = at else {
        return out;
    };
    let bans = update(bans, &ban_ops, limits)
        .changes
        .into_iter()
        .map(|(mask, on)| ModeChange::Ban { mask, on });
    let excepts = update(excepts, &except_ops, limits)
        .changes
        .into_iter()
        .map(|(mask, on)| ModeChange::Except { mask, on });
    out.splice(at..at, bans.chain(excepts));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hlc::Stamp;
    use std::collections::BTreeMap;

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

    fn entry(mask: &str, by: &str, wall_ms: u64, counter: u32) -> (String, ListEntry) {
        (
            crate::rules::casefold_rfc1459(mask),
            ListEntry {
                mask: mask.to_owned(),
                set_by: by.to_owned(),
                set_at: Stamp {
                    wall_ms,
                    counter,
                    ..Stamp::ZERO
                },
            },
        )
    }

    fn masks(list: &BTreeMap<String, ListEntry>) -> Vec<&str> {
        listed(list).into_iter().map(|e| e.mask.as_str()).collect()
    }

    /// `mode_process_bans` links each new ban in at the head of the list: newest first, by the stamp (its counter
    /// orders events of the same millisecond). Entries of one event (one `MODE` line) are in mask order.
    #[test]
    fn listed_newest_first() {
        let list = BTreeMap::from([
            entry("a!*@*", "op", 1_000, 0),
            entry("B!*@*", "op", 3_000, 0),
            entry("c!*@*", "op", 2_000, 0),
            entry("d!*@*", "op", 3_000, 1),
            entry("f!*@*", "op", 500, 0),
            entry("e!*@*", "op", 500, 0),
        ]);
        assert_eq!(
            masks(&list),
            ["d!*@*", "B!*@*", "c!*@*", "a!*@*", "e!*@*", "f!*@*"]
        );
    }

    /// `ms_burst` appends the bans of a burst (setter `*`) to the end of the list: after every ban set by a `MODE`,
    /// earlier bursts first, each burst's bans in mask order.
    #[test]
    fn listed_burst_bans_last() {
        let list = BTreeMap::from([
            entry("old!*@*", "op", 1_000, 0),
            entry("b2!*@*", "*", 2_000, 0),
            entry("b1!*@*", "*", 2_000, 0),
            entry("new!*@*", "op", 5_000, 0),
            entry("later!*@*", "*", 4_000, 0),
        ]);
        assert_eq!(
            masks(&list),
            ["new!*@*", "old!*@*", "b1!*@*", "b2!*@*", "later!*@*"]
        );
    }

    /// [`expand`]: the list changes of a `MODE` become their outcome, at the place of the first; the other changes
    /// keep their order.
    #[test]
    fn expand_changes() {
        use crate::event::{ChanFlag, ModeChange};
        let ban = |m: &str, on| ModeChange::Ban {
            mask: m.to_owned(),
            on,
        };
        let except = |m: &str, on| ModeChange::Except {
            mask: m.to_owned(),
            on,
        };
        let flag = |on| ModeChange::Flag {
            flag: ChanFlag::Moderated,
            on,
        };
        let bans = ["*!*@a.example", "nick!*@*"];
        let excepts = ["ok!*@*"];
        let cap = Limits::unlimited(crate::rules::LIST_CEILING);
        let out = expand(
            bans,
            excepts,
            vec![
                flag(true),
                ban("*!*@*", false),
                ModeChange::Limit(Some(5)),
                except("*!*@*", false),
                ban("x!*@a.example", true),
            ],
            cap,
        );
        assert_eq!(
            out,
            vec![
                flag(true),
                ban("*!*@a.example", false),
                ban("nick!*@*", false),
                ban("x!*@a.example", true),
                except("ok!*@*", false),
                ModeChange::Limit(Some(5)),
            ]
        );
        // A covered addition is dropped; a covering one takes the entries it covers.
        let out = expand(bans, [], vec![ban("x!*@a.example", true)], cap);
        assert!(out.is_empty());
        let out = expand(bans, [], vec![ban("*!*@*.example", true)], cap);
        assert_eq!(
            out,
            vec![ban("*!*@a.example", false), ban("*!*@*.example", true)]
        );
        // Without list changes, nothing changes.
        let out = expand(bans, excepts, vec![flag(false)], cap);
        assert_eq!(out, vec![flag(false)]);
        // Past the limit, an addition is left out.
        let out = expand(bans, [], vec![ban("new!*@*", true)], Limits::unlimited(2));
        assert!(out.is_empty());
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
