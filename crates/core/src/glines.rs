//! The network's G-lines ([`crate::state::State::glines`]) with a derived lookup index.
//!
//! The record map is what is replicated, hashed and encoded: [`Glines`] (de)serializes exactly as the map and
//! compares by it. Beside it lives an index that is never encoded and is rebuilt whenever a map is decoded. Without
//! it every registration, JOIN, merge and new G-line scans every G-line; with tens of thousands of G-lines that is
//! milliseconds per connecting client on every node, and seconds when a log rewind replays registrations.
//!
//! The map is readable through `Deref`; every change goes through [`Glines`]' methods, which keep the index in step,
//! so the index cannot go stale. A clone shares the index (copy on write), so a log checkpoint or rewind does not
//! rebuild it.
//!
//! **Index layout.** Each entry keeps its masks (matched casefolding as it goes) and its activity times, so a lookup
//! allocates nothing per G-line and never touches the records:
//! - IP masks: an ordered map keyed by `(prefix length, masked 128-bit address)`, probed once per distinct prefix
//!   length in use. IRCu matches IP masks family-blind (an IPv4 address is held IPv4-mapped, see [`crate::ipmask`]),
//!   so one 128-bit table covers IPv4 and IPv6 exactly. A trie would bound the probes by the address length instead,
//!   but real G-line sets use a handful of prefix lengths, and the table keeps updates and removals trivial.
//! - Host masks without wildcards or `\` escapes: by casefolded host. `*.suffix` host masks (no other wildcard or
//!   escape): by `.suffix`, probed at each `.` of the host. Any other host mask: a list.
//! - The host text of IP masks once more, laid out as above: a user without a parsable address is matched by host.
//! - Realname (`$R`) masks: a list. BADCHAN masks: by casefolded name when they have no wildcard or escape, else a
//!   list.
//!
//! Lists and buckets are ordered by key, and a lookup answers, of the active G-lines that match, the one first in key
//! order: what `find` over the map in order answers. Ordered maps rather than hash maps keep every lookup
//! deterministic.
//!
//! **Expiry.** Records past their lifetime, or expired and unchanged for a month ([`rules::gline_alive`]), are
//! forgotten whenever G-lines are set. The index orders keys by the time their record dies, so forgetting them costs
//! only the records that actually go.
//!
//! **Changes.** Every change draws a new process-wide version and is journalled (the last [`JOURNAL_MAX`] changes),
//! so an observer that remembers the version it last saw can examine just the keys changed since
//! ([`Glines::changed_since`]); clones share versions, so this holds across log rewinds too.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::ops::{Deref, DerefMut};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::ipmask::{self, IrcAddr};
use crate::rules::{self, GLINE_ONE_MONTH_MS};
use crate::state::{Gline, User};

/// How many changes the journal keeps; an observer further behind examines every G-line once.
pub const JOURNAL_MAX: usize = 1024;

/// The source of [`Glines::version`]s: unique in the process, so equal versions mean equal contents.
static NEXT_VERSION: AtomicU64 = AtomicU64::new(1);

fn next_version() -> u64 {
    NEXT_VERSION.fetch_add(1, Ordering::Relaxed)
}

/// The G-lines by [`Gline::key`], with the derived index (see the module docs).
pub struct Glines {
    map: BTreeMap<String, Gline>,
    index: Arc<Index>,
}

impl Glines {
    pub fn new() -> Glines {
        Glines::from(BTreeMap::new())
    }

    /// Adds or replaces the record under `key`; returns the replaced one.
    pub fn insert(&mut self, key: String, gline: Gline) -> Option<Gline> {
        let index = Arc::make_mut(&mut self.index);
        let shared: Arc<str> = Arc::from(key.as_str());
        index.unplace(&shared);
        index.place(&shared, &gline);
        index.note(shared);
        self.map.insert(key, gline)
    }

    /// Removes the record under `key`.
    pub fn remove(&mut self, key: &str) -> Option<Gline> {
        let old = self.map.remove(key)?;
        let index = Arc::make_mut(&mut self.index);
        index.unplace(key);
        index.note(Arc::from(key));
        Some(old)
    }

    /// Removes every record.
    pub fn clear(&mut self) {
        let keys: Vec<String> = self.map.keys().cloned().collect();
        for key in keys {
            self.remove(&key);
        }
    }

    /// `retain(|_, g| rules::gline_alive(g, now_ms))`, at the cost of the records that go.
    pub fn retain_alive(&mut self, now_ms: u64) {
        while let Some((dies_at, key)) = self.index.by_death.first()
            && *dies_at <= u128::from(now_ms)
        {
            let key = key.clone();
            if self.remove(&key).is_none() {
                // Unreachable while the index follows the map; never loop on it.
                Arc::make_mut(&mut self.index).unplace(&key);
            }
        }
    }

    /// The record under `key` for changing in place; the index follows when the guard is dropped.
    pub fn get_mut(&mut self, key: &str) -> Option<GlineMut<'_>> {
        let (key, gline) = self.map.remove_entry(key)?;
        Some(GlineMut {
            glines: self,
            key: Some(key),
            gline: Some(gline),
        })
    }

    /// Of the G-lines active at `now_ms` that match `user` ([`rules::gline_active`], [`rules::gline_matches`]), the
    /// first in key order.
    pub fn find_user(&self, user: &User, now_ms: u64) -> Option<(&String, &Gline)> {
        let key = self.index.find_user(user, now_ms)?;
        self.map.get_key_value(&**key)
    }

    /// Of the BADCHAN G-lines active at `now_ms` that match the channel `name` ([`rules::gline_matches_channel`]),
    /// the first in key order.
    pub fn find_channel(&self, name: &str, now_ms: u64) -> Option<(&String, &Gline)> {
        let key = self.index.find_channel(name, now_ms)?;
        self.map.get_key_value(&**key)
    }

    /// The version of the contents: it changes with every change and is equal only for equal contents (a clone, or
    /// the same value later without changes).
    pub fn version(&self) -> u64 {
        self.index.version
    }

    /// The keys changed (added, modified or removed) since these G-lines were at `version`, in key order; `None` when
    /// that is not known (`version` is of other contents, or older than the journal).
    pub fn changed_since(&self, version: u64) -> Option<BTreeSet<Arc<str>>> {
        let index = &self.index;
        if version == index.version {
            return Some(BTreeSet::new());
        }
        let from = if version == index.base_version {
            0
        } else {
            index.journal.iter().position(|(v, _)| *v == version)? + 1
        };
        Some(
            index
                .journal
                .range(from..)
                .map(|(_, k)| k.clone())
                .collect(),
        )
    }
}

impl Default for Glines {
    fn default() -> Self {
        Glines::new()
    }
}

impl Clone for Glines {
    fn clone(&self) -> Self {
        Glines {
            map: self.map.clone(),
            index: Arc::clone(&self.index),
        }
    }
}

impl PartialEq for Glines {
    fn eq(&self, other: &Self) -> bool {
        self.map == other.map
    }
}

impl Eq for Glines {}

impl fmt::Debug for Glines {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.map, f)
    }
}

impl Deref for Glines {
    type Target = BTreeMap<String, Gline>;

    fn deref(&self) -> &Self::Target {
        &self.map
    }
}

impl<'a> IntoIterator for &'a Glines {
    type Item = (&'a String, &'a Gline);
    type IntoIter = std::collections::btree_map::Iter<'a, String, Gline>;

    fn into_iter(self) -> Self::IntoIter {
        self.map.iter()
    }
}

impl From<BTreeMap<String, Gline>> for Glines {
    fn from(map: BTreeMap<String, Gline>) -> Self {
        let mut index = Index::fresh();
        for (key, gline) in &map {
            index.place(&Arc::from(key.as_str()), gline);
        }
        Glines {
            map,
            index: Arc::new(index),
        }
    }
}

impl FromIterator<(String, Gline)> for Glines {
    fn from_iter<I: IntoIterator<Item = (String, Gline)>>(iter: I) -> Self {
        Glines::from(iter.into_iter().collect::<BTreeMap<_, _>>())
    }
}

impl Serialize for Glines {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.map.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Glines {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        BTreeMap::deserialize(deserializer).map(Glines::from)
    }
}

/// A record of [`Glines`] being changed in place (from [`Glines::get_mut`]); put back and re-indexed on drop.
pub struct GlineMut<'a> {
    glines: &'a mut Glines,
    key: Option<String>,
    gline: Option<Gline>,
}

impl Deref for GlineMut<'_> {
    type Target = Gline;

    fn deref(&self) -> &Gline {
        self.gline.as_ref().expect("taken only on drop")
    }
}

impl DerefMut for GlineMut<'_> {
    fn deref_mut(&mut self) -> &mut Gline {
        self.gline.as_mut().expect("taken only on drop")
    }
}

impl Drop for GlineMut<'_> {
    fn drop(&mut self) {
        if let (Some(key), Some(gline)) = (self.key.take(), self.gline.take()) {
            self.glines.insert(key, gline);
        }
    }
}

/// What the index holds of one G-line, in each place it is filed.
#[derive(Debug, Clone)]
struct Entry {
    /// The mask matched first, as given (matching folds as it goes and honours its escapes): the user (ident) mask,
    /// the realname mask after `$R`, or the channel mask.
    mask: Box<str>,
    /// `mask` is `*`: the ident check is skipped.
    any: bool,
    /// The host mask as given (empty without one).
    host: Box<str>,
    active: bool,
    expire_ms: u64,
    dies_at: u128,
}

impl Entry {
    /// [`rules::gline_active`] of the record.
    fn in_force(&self, now_ms: u64) -> bool {
        self.active && self.expire_ms > now_ms && u128::from(now_ms) < self.dies_at
    }

    /// The user mask matches `ident`.
    fn ident_ok(&self, ident: &str) -> bool {
        self.any || rules::mask_matches_casefold(&self.mask, ident)
    }
}

/// Entries by key: scanned in key order.
type Bucket = BTreeMap<Arc<str>, Entry>;

/// Where a host mask is filed.
#[derive(Debug, Clone)]
enum HostKind {
    /// No wildcard: under the casefolded host.
    Exact(Box<str>),
    /// `*` then a `.suffix` without wildcards: under the suffix.
    Suffix(Box<str>),
    /// Anything else.
    Rest,
}

/// One place an entry is filed.
#[derive(Debug, Clone)]
enum Place {
    /// An IP mask: its prefix length (at most 128) and its address masked to it.
    Ip(u8, u128),
    /// A host mask; `of_ip` for the host text of an IP mask.
    Host {
        of_ip: bool,
        kind: HostKind,
    },
    Realname,
    BadchanExact(Box<str>),
    BadchanWild,
}

/// Where one key is filed, to unfile it.
#[derive(Debug, Clone)]
struct Slot {
    places: Vec<Place>,
    dies_at: u128,
}

#[derive(Debug, Clone, Default)]
struct HostIndex {
    exact: BTreeMap<Box<str>, Bucket>,
    suffix: BTreeMap<Box<str>, Bucket>,
    rest: Bucket,
}

impl HostIndex {
    /// The entries whose host mask matches the casefolded `host` and whose user mask matches `ident`.
    fn scan<'a>(&'a self, host: &str, ident: &str, now_ms: u64, best: &mut Option<&'a Arc<str>>) {
        if let Some(bucket) = self.exact.get(host) {
            scan(bucket, now_ms, best, |e| e.ident_ok(ident));
        }
        if !self.suffix.is_empty() {
            for (at, _) in host.match_indices('.') {
                if let Some(bucket) = self.suffix.get(&host[at..]) {
                    scan(bucket, now_ms, best, |e| e.ident_ok(ident));
                }
            }
        }
        scan(&self.rest, now_ms, best, |e| {
            e.ident_ok(ident) && rules::mask_matches_casefold(&e.host, host)
        });
    }
}

/// Moves `best` to the first entry of `bucket` before it in key order that is in force and satisfies `pred`.
fn scan<'a>(
    bucket: &'a Bucket,
    now_ms: u64,
    best: &mut Option<&'a Arc<str>>,
    pred: impl Fn(&Entry) -> bool,
) {
    for (key, entry) in bucket {
        if best.is_some_and(|b| key >= b) {
            return;
        }
        if entry.in_force(now_ms) && pred(entry) {
            *best = Some(key);
            return;
        }
    }
}

#[derive(Debug, Clone)]
struct Index {
    slots: BTreeMap<Arc<str>, Slot>,
    /// Keys by when their record dies ([`dies_at`]).
    by_death: BTreeSet<(u128, Arc<str>)>,
    ip: BTreeMap<(u8, u128), Bucket>,
    /// The prefix lengths in `ip`, with how many entries use each.
    ip_bits: BTreeMap<u8, usize>,
    hosts: HostIndex,
    ip_hosts: HostIndex,
    realname: Bucket,
    badchan_exact: BTreeMap<Box<str>, Bucket>,
    badchan_wild: Bucket,
    version: u64,
    /// The version before the first change in `journal`.
    base_version: u64,
    /// `(version after, key)` per change, oldest first.
    journal: VecDeque<(u64, Arc<str>)>,
}

/// The first time (wall ms) at which `gline` is no longer [`rules::gline_alive`]: its lifetime, or a month and a
/// millisecond after the later of its expiry and last change. Wide enough that it never saturates.
fn dies_at(gline: &Gline) -> u128 {
    let stale =
        u128::from(gline.expire_ms.max(gline.lastmod.wall_ms)) + u128::from(GLINE_ONE_MONTH_MS) + 1;
    match gline.lifetime_ms {
        0 => stale,
        lifetime => stale.min(u128::from(lifetime)),
    }
}

/// `addr` as one 128-bit number, its first word on top.
fn addr_bits(addr: &IrcAddr) -> u128 {
    addr.iter().fold(0, |acc, w| (acc << 16) | u128::from(*w))
}

/// The top `bits` bits of `addr` (`bits` at most 128).
fn masked(addr: u128, bits: u8) -> u128 {
    match bits {
        0 => 0,
        b => addr & (u128::MAX << (128 - u32::from(b.min(128)))),
    }
}

/// `mask` (as given) may match other than its casefolded text: it has a wildcard or a `\` escape.
fn has_wildcard(mask: &str) -> bool {
    mask.contains(['*', '?', '\\'])
}

/// Where the host mask `mask` (as given) is filed; exact hosts and suffixes are keyed casefolded.
fn host_kind(mask: &str) -> HostKind {
    if !has_wildcard(mask) {
        return HostKind::Exact(rules::casefold_rfc1459(mask).into());
    }
    match mask.strip_prefix('*') {
        Some(suffix) if suffix.starts_with('.') && !has_wildcard(suffix) => {
            HostKind::Suffix(rules::casefold_rfc1459(suffix).into())
        }
        _ => HostKind::Rest,
    }
}

impl Index {
    fn fresh() -> Index {
        let version = next_version();
        Index {
            slots: BTreeMap::new(),
            by_death: BTreeSet::new(),
            ip: BTreeMap::new(),
            ip_bits: BTreeMap::new(),
            hosts: HostIndex::default(),
            ip_hosts: HostIndex::default(),
            realname: Bucket::new(),
            badchan_exact: BTreeMap::new(),
            badchan_wild: Bucket::new(),
            version,
            base_version: version,
            journal: VecDeque::new(),
        }
    }

    fn note(&mut self, key: Arc<str>) {
        self.version = next_version();
        self.journal.push_back((self.version, key));
        if self.journal.len() > JOURNAL_MAX
            && let Some((v, _)) = self.journal.pop_front()
        {
            self.base_version = v;
        }
    }

    /// Files `gline` under `key` (not filed yet).
    fn place(&mut self, key: &Arc<str>, gline: &Gline) {
        let dies_at = dies_at(gline);
        let mut places = Vec::new();
        let mut host = Box::<str>::default();
        let mask = if gline.badchan {
            let mask = gline.user.clone();
            places.push(if has_wildcard(&mask) {
                Place::BadchanWild
            } else {
                Place::BadchanExact(rules::casefold_rfc1459(&mask).into())
            });
            mask
        } else if gline.realname {
            places.push(Place::Realname);
            gline.user.get(2..).unwrap_or_default().to_owned()
        } else {
            if let Some(m) = gline.addr {
                let bits = m.bits.min(128);
                places.push(Place::Ip(bits, masked(addr_bits(&m.addr), bits)));
            }
            if let Some(h) = &gline.host {
                places.push(Place::Host {
                    of_ip: gline.addr.is_some(),
                    kind: host_kind(h),
                });
                host = h.as_str().into();
            }
            gline.user.clone()
        };
        let entry = Entry {
            any: mask == "*",
            mask: mask.into(),
            host,
            active: gline.active,
            expire_ms: gline.expire_ms,
            dies_at,
        };
        for place in &places {
            if let Place::Ip(bits, _) = place {
                *self.ip_bits.entry(*bits).or_default() += 1;
            }
            self.bucket_mut(place).insert(key.clone(), entry.clone());
        }
        self.by_death.insert((dies_at, key.clone()));
        self.slots.insert(key.clone(), Slot { places, dies_at });
    }

    /// Unfiles `key` (if filed).
    fn unplace(&mut self, key: &str) {
        let Some((key, slot)) = self.slots.remove_entry(key) else {
            return;
        };
        self.by_death.remove(&(slot.dies_at, key.clone()));
        for place in &slot.places {
            self.unfile(place, &key);
        }
    }

    fn bucket_mut(&mut self, place: &Place) -> &mut Bucket {
        match place {
            Place::Ip(bits, addr) => self.ip.entry((*bits, *addr)).or_default(),
            Place::Host { of_ip, kind } => {
                let hosts = if *of_ip {
                    &mut self.ip_hosts
                } else {
                    &mut self.hosts
                };
                match kind {
                    HostKind::Exact(h) => hosts.exact.entry(h.clone()).or_default(),
                    HostKind::Suffix(s) => hosts.suffix.entry(s.clone()).or_default(),
                    HostKind::Rest => &mut hosts.rest,
                }
            }
            Place::Realname => &mut self.realname,
            Place::BadchanExact(name) => self.badchan_exact.entry(name.clone()).or_default(),
            Place::BadchanWild => &mut self.badchan_wild,
        }
    }

    fn unfile(&mut self, place: &Place, key: &Arc<str>) {
        /// Removes `key` from the bucket under `at`, and the bucket once empty.
        fn from_map<K: Ord>(map: &mut BTreeMap<K, Bucket>, at: &K, key: &Arc<str>) {
            if let Some(bucket) = map.get_mut(at) {
                bucket.remove(key);
                if bucket.is_empty() {
                    map.remove(at);
                }
            }
        }
        match place {
            Place::Ip(bits, addr) => {
                from_map(&mut self.ip, &(*bits, *addr), key);
                if let Some(n) = self.ip_bits.get_mut(bits) {
                    *n -= 1;
                    if *n == 0 {
                        self.ip_bits.remove(bits);
                    }
                }
            }
            Place::Host { of_ip, kind } => {
                let hosts = if *of_ip {
                    &mut self.ip_hosts
                } else {
                    &mut self.hosts
                };
                match kind {
                    HostKind::Exact(h) => from_map(&mut hosts.exact, h, key),
                    HostKind::Suffix(s) => from_map(&mut hosts.suffix, s, key),
                    HostKind::Rest => {
                        hosts.rest.remove(key);
                    }
                }
            }
            Place::Realname => {
                self.realname.remove(key);
            }
            Place::BadchanExact(name) => from_map(&mut self.badchan_exact, name, key),
            Place::BadchanWild => {
                self.badchan_wild.remove(key);
            }
        }
    }

    fn find_user(&self, user: &User, now_ms: u64) -> Option<&Arc<str>> {
        let mut best = None;
        scan(&self.realname, now_ms, &mut best, |e| {
            rules::mask_matches_casefold(&e.mask, &user.realname)
        });
        let host = rules::casefold_cow(&user.host);
        let ident = user.ident.as_str();
        match ipmask::parse_addr(&user.ip) {
            Some(addr) => {
                let addr = addr_bits(&addr);
                for &bits in self.ip_bits.keys() {
                    if let Some(bucket) = self.ip.get(&(bits, masked(addr, bits))) {
                        scan(bucket, now_ms, &mut best, |e| e.ident_ok(ident));
                    }
                }
                self.hosts.scan(&host, ident, now_ms, &mut best);
            }
            None => {
                self.hosts.scan(&host, ident, now_ms, &mut best);
                self.ip_hosts.scan(&host, ident, now_ms, &mut best);
            }
        }
        best
    }

    fn find_channel(&self, name: &str, now_ms: u64) -> Option<&Arc<str>> {
        let name = rules::casefold_cow(name);
        let mut best = None;
        if let Some(bucket) = self.badchan_exact.get(&*name) {
            scan(bucket, now_ms, &mut best, |_| true);
        }
        scan(&self.badchan_wild, now_ms, &mut best, |e| {
            rules::mask_matches_casefold(&e.mask, &name)
        });
        best
    }
}

#[cfg(test)]
mod tests;
