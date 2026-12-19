//! SILENCE lists: IRCu's `apply_ban` (ircu2 `channel.c` 2925-2967, with `bmatch` 2883-2910) on a user's
//! list, with the limits of `forward_silences` (`m_silence.c` 117-170). Shared by apply (`UserSilence`) and the irc
//! layer, which computes the same outcome for its echo and `511` before it injects the changes.
//!
//! A list entry is a mask (`nick!user@host`, normalised by the irc layer with `pretty_mask`), `~`-prefixed for an
//! exception. Invariants kept by [`update`] (IRCu's): no entry is more specific than another active one of its kind,
//! no ban is more specific than an exception, at most [`rules::MAX_SILENCE`] entries and [`MAX_SILENCE_LENGTH`] bytes.

use crate::event::SilenceChange;
use crate::ipmask::{self, IpMask};
use crate::merge::encompasses;
use crate::rules;

/// IRCu's `FEAT_AVBANLEN` default (`ircd_features.c`): the list's byte budget is `MAXSILES * AVBANLEN`.
pub const AVBANLEN: usize = rules::AVBANLEN;

/// Most bytes of masks one list holds (`maxsiles * AVBANLEN`, `m_silence.c` 133).
pub const MAX_SILENCE_LENGTH: usize = rules::MAX_SILENCE * AVBANLEN;

/// `entry` split into (exception, mask).
pub fn split_entry(entry: &str) -> (bool, &str) {
    match entry.strip_prefix('~') {
        Some(mask) => (true, mask),
        None => (false, entry),
    }
}

/// One entry while a change is worked out: IRCu's `struct Ban` with its `BAN_*` flags.
#[derive(Debug, Clone)]
pub(crate) struct Work {
    pub(crate) mask: String,
    exception: bool,
    /// `BAN_ADD`: added by this update.
    pub(crate) add: bool,
    /// `BAN_DEL | BAN_OVERLAPPED`: removed by this update.
    pub(crate) del: bool,
    /// Refused for the list's limits (`ERR_SILELISTFULL`).
    refused: bool,
    /// `BAN_IPMASK`: the host part parses as an IP mask (`set_ban_mask`).
    ip: Option<IpMask>,
}

impl Work {
    pub(crate) fn of(exception: bool, mask: &str, add: bool) -> Work {
        let ip = mask
            .rsplit_once('@')
            .and_then(|(_, host)| ipmask::ipmask_parse(host))
            .map(|(m, _)| m);
        Work {
            mask: mask.to_string(),
            exception,
            add,
            del: false,
            refused: false,
            ip,
        }
    }

    fn nu(&self) -> &str {
        self.mask
            .rsplit_once('@')
            .map_or(self.mask.as_str(), |(nu, _)| nu)
    }

    fn entry(&self) -> String {
        if self.exception {
            format!("~{}", self.mask)
        } else {
            self.mask.clone()
        }
    }
}

/// IRCu's `bmatch(old, new) == 0`: `old` is a superset of `new`. A ban is never a superset of an exception; two IP
/// masks compare their bits and addresses before the texts.
fn superset(old: &Work, new: &Work) -> bool {
    if !old.exception && new.exception {
        return false;
    }
    let (Some(o), Some(n)) = (old.ip, new.ip) else {
        return encompasses(&old.mask, &new.mask);
    };
    if o.bits > n.bits || !encompasses(old.nu(), new.nu()) || !o.contains(&n.addr) {
        return false;
    }
    encompasses(&old.mask, &new.mask)
}

/// IRCu's `apply_ban(list, new, 1)`: whether the change applies. An addition fails when an active entry already
/// covers it, else marks the entries it covers removed and goes to the end; a removal marks the entries it covers
/// and fails when there are none.
pub(crate) fn apply_ban(list: &mut Vec<Work>, new: Work) -> bool {
    if new.add {
        if list.iter().any(|b| !b.del && superset(b, &new)) {
            return false;
        }
        for b in list.iter_mut() {
            if superset(&new, b) {
                b.del = true;
            }
        }
        list.push(new);
        return true;
    }
    let mut removed = false;
    for b in list.iter_mut() {
        if superset(&new, b) {
            b.del = true;
            removed = true;
        }
    }
    removed
}

/// What a SILENCE update does to a list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Outcome {
    /// The new list.
    pub list: Vec<String>,
    /// IRCu's echo to the user, in list order: `+<entry>` for an addition, `-<entry>` for an entry removed (asked
    /// for, or covered by an addition).
    pub echo: Vec<String>,
    /// Masks refused because the list is full (`511 ERR_SILELISTFULL`), without their `~`, in order.
    pub full: Vec<String>,
}

/// Apply `changes` (each mask an entry: `~` for an exception) to `list` (`forward_silences` for a local user):
/// each change through `apply_ban`, then additions past [`rules::MAX_SILENCE`] entries or [`MAX_SILENCE_LENGTH`]
/// bytes are refused. Empty masks are ignored.
pub fn update(list: &[String], changes: &[SilenceChange]) -> Outcome {
    update_with(list, changes, true)
}

/// [`update`] for a user of another server: `forward_silences` checks the list's limits only for its own users
/// (`MyUser(sptr)`, `m_silence.c` 128-170), so every change that applies is kept.
pub fn update_remote(list: &[String], changes: &[SilenceChange]) -> Outcome {
    update_with(list, changes, false)
}

fn update_with(list: &[String], changes: &[SilenceChange], limited: bool) -> Outcome {
    let mut work: Vec<Work> = list
        .iter()
        .map(|e| {
            let (exception, mask) = split_entry(e);
            Work::of(exception, mask, false)
        })
        .collect();
    let mut accepted: Vec<usize> = Vec::new();
    for c in changes {
        let (exception, mask) = split_entry(&c.mask);
        if mask.is_empty() {
            continue;
        }
        if apply_ban(&mut work, Work::of(exception, mask, c.on)) && c.on {
            accepted.push(work.len() - 1);
        }
    }
    let (mut count, mut length) = work
        .iter()
        .filter(|w| !w.del && !w.add)
        .fold((0, 0), |(n, l), w| (n + 1, l + w.mask.len()));
    let mut full = Vec::new();
    for i in accepted {
        let w = &mut work[i];
        if w.del {
            continue;
        }
        if limited && (count >= rules::MAX_SILENCE || length + w.mask.len() >= MAX_SILENCE_LENGTH) {
            w.refused = true;
            full.push(w.mask.clone());
            continue;
        }
        count += 1;
        length += w.mask.len();
    }
    let echo = work
        .iter()
        .filter(|w| !w.refused)
        .filter_map(|w| match (w.del, w.add) {
            (true, _) => Some(format!("-{}", w.entry())),
            (false, true) => Some(format!("+{}", w.entry())),
            (false, false) => None,
        })
        .collect();
    let list = work
        .iter()
        .filter(|w| !w.del && !w.refused)
        .map(Work::entry)
        .collect();
    Outcome { list, echo, full }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ch(mask: &str, on: bool) -> SilenceChange {
        SilenceChange {
            mask: mask.into(),
            on,
        }
    }

    fn list(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn add_and_remove() {
        let o = update(&[], &[ch("*!*@a.example", true)]);
        assert_eq!(o.list, list(&["*!*@a.example"]));
        assert_eq!(o.echo, list(&["+*!*@a.example"]));
        let o = update(&o.list, &[ch("*!*@A.EXAMPLE", false)]);
        assert!(o.list.is_empty());
        assert_eq!(o.echo, list(&["-*!*@a.example"]), "the entry as listed");
        // Nothing to remove, nothing echoed.
        let o = update(&[], &[ch("*!*@a.example", false)]);
        assert_eq!(o, Outcome::default());
    }

    /// `apply_ban`: an addition covered by an entry fails; one covering entries replaces them.
    #[test]
    fn encompassed_masks_are_dropped() {
        let base = list(&["*!*@a.example", "nick!*@*"]);
        let o = update(&base, &[ch("*!*@*.example", true)]);
        assert_eq!(o.list, list(&["nick!*@*", "*!*@*.example"]));
        assert_eq!(o.echo, list(&["-*!*@a.example", "+*!*@*.example"]));
        let o = update(&o.list, &[ch("*!*@b.example", true)]);
        assert_eq!(o.echo, Vec::<String>::new(), "already covered");
        assert_eq!(o.list, list(&["nick!*@*", "*!*@*.example"]));
        // A removal takes every entry it covers.
        let o = update(&o.list, &[ch("*!*@*", false)]);
        assert!(o.list.is_empty(), "{o:?}");
        assert_eq!(o.echo, list(&["-nick!*@*", "-*!*@*.example"]));
    }

    /// Exceptions (`~`): a ban never covers one; an exception covers bans and exceptions.
    #[test]
    fn exceptions() {
        let o = update(&list(&["*!*@*"]), &[ch("~*!*@friend.example", true)]);
        assert_eq!(o.list, list(&["*!*@*", "~*!*@friend.example"]));
        assert_eq!(o.echo, list(&["+~*!*@friend.example"]));
        // A ban the exception covers is refused (no ban more specific than an exception).
        let o2 = update(&o.list, &[ch("x!*@friend.example", true)]);
        assert!(o2.echo.is_empty());
        // `-mask` does not remove exceptions; `-~mask` removes both kinds.
        let o3 = update(&o.list, &[ch("*!*@*", false)]);
        assert_eq!(o3.list, list(&["~*!*@friend.example"]));
        let o4 = update(&o.list, &[ch("~*!*@*", false)]);
        assert!(o4.list.is_empty());
    }

    /// `bmatch` on two IP masks: a wider CIDR covers a narrower one only if its text covers it too (IRCu checks both).
    #[test]
    fn ip_masks() {
        let o = update(&list(&["*!*@10.0.0.*"]), &[ch("*!*@10.0.0.1", true)]);
        assert!(o.echo.is_empty(), "covered by text and bits: {o:?}");
        let o = update(&list(&["*!*@10.0.0.0/24"]), &[ch("*!*@10.0.0.1", true)]);
        assert_eq!(o.echo, list(&["+*!*@10.0.0.1"]), "texts differ: {o:?}");
        let o = update(&list(&["*!*@10.0.0.1"]), &[ch("*!*@10.0.0.*", true)]);
        assert_eq!(o.list, list(&["*!*@10.0.0.*"]));
    }

    /// `forward_silences`: additions past `MAXSILES` are refused (`511`); entries an addition replaces do not count.
    #[test]
    fn full_list() {
        let base: Vec<String> = (0..rules::MAX_SILENCE)
            .map(|i| format!("*!*@h{i}"))
            .collect();
        let o = update(&base, &[ch("*!*@new", true)]);
        assert_eq!(o.full, list(&["*!*@new"]));
        assert!(o.echo.is_empty());
        assert_eq!(o.list, base);
        let o = update(&base, &[ch("*!*@h*", true)]);
        assert!(o.full.is_empty());
        assert_eq!(o.list, list(&["*!*@h*"]));
        assert_eq!(o.echo.len(), rules::MAX_SILENCE + 1);
        // A removal in the same command frees a place.
        let o = update(&base, &[ch("*!*@h0", false), ch("*!*@new", true)]);
        assert!(o.full.is_empty());
        assert_eq!(o.list.len(), rules::MAX_SILENCE);
        assert_eq!(o.echo, list(&["-*!*@h0", "+*!*@new"]));
    }

    /// A remote user's list (`update_remote`): no count or byte limit, as `forward_silences` checks them only for
    /// `MyUser` (`m_silence.c` 128).
    #[test]
    fn remote_lists_have_no_limits() {
        let base: Vec<String> = (0..rules::MAX_SILENCE)
            .map(|i| format!("*!*@h{i}"))
            .collect();
        let o = update_remote(&base, &[ch("*!*@new", true)]);
        assert!(o.full.is_empty());
        assert_eq!(o.list.len(), rules::MAX_SILENCE + 1);
        let long = format!("*!*@{}", "x".repeat(MAX_SILENCE_LENGTH));
        assert_eq!(update_remote(&[], &[ch(&long, true)]).list, vec![long]);
    }

    #[test]
    fn byte_budget() {
        let long = format!("*!*@{}", "x".repeat(MAX_SILENCE_LENGTH));
        let o = update(&[], &[ch(&long, true)]);
        assert_eq!(o.full, vec![long]);
        assert!(o.list.is_empty());
    }

    /// The outcome only depends on the list and the changes; casefolding as `mmatch`.
    #[test]
    fn casefolded_matching() {
        let o = update(&list(&["*!*@A.Example"]), &[ch("*!*@a.EXAMPLE", true)]);
        assert!(o.echo.is_empty());
        let o = update(&list(&["*!*@A.Example"]), &[ch("x[!*@*", true)]);
        assert_eq!(o.list.len(), 2);
    }
}
