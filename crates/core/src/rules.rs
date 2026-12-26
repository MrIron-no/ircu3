//! Rules versions: every semantic change to `apply` is gated by a numbered rules version.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use crate::ids::{ServerId, SessionId};
use crate::ipmask;
use crate::netconfig::NetSettings;
use crate::oper::{Authority, OperClass, OperGrant};
use crate::state::{Channel, ChannelModes, Gline, Membership, State, User};

/// Rules version of a fresh `State`.
pub const INITIAL_RULES: u16 = 1;
/// Highest rules version this build can apply and a node advertises by default. Rules 2 holds
/// [`TLS_FINGERPRINT_RULES`], [`MODE_TS_RULES`], [`CHANNEL_TS_SECONDS_RULES`] and [`OPMODE_WITHOUT_CLASS_RULES`]; a
/// network runs it once every server advertises it, and until then every node applies rules 1 as before.
pub const SUPPORTED_MAX_RULES: u16 = 2;
/// Highest rules version a node may advertise under the test-only `NodeConfig::allow_unreleased_rules`. A semantic
/// change to `apply` gets a version above [`SUPPORTED_MAX_RULES`] here, gated on `state.rules_version`, and is
/// released by raising [`SUPPORTED_MAX_RULES`] to it. Equal to [`SUPPORTED_MAX_RULES`] while no such change is
/// pending. Rules 3 holds [`SERVICE_SILENCE_UNCAPPED_RULES`].
pub const UNRELEASED_MAX_RULES: u16 = 3;
const _: () = assert!(INITIAL_RULES <= SUPPORTED_MAX_RULES);
const _: () = assert!(SUPPORTED_MAX_RULES <= UNRELEASED_MAX_RULES);
/// From this rules version users carry their TLS client certificate fingerprint ([`State::tls_fingerprints`]):
/// `UserTlsFingerprint` (just before an introduction, after a resume or a Hydra promotion) and a P10 `NICK`'s
/// (`P10Op::TlsFingerprint`) record it. Below it none is recorded, those events and ops are not sent, and the state
/// encodes as in builds without fingerprints.
pub const TLS_FINGERPRINT_RULES: u16 = 2;
/// From this rules version a service may set a channel's modes with its timestamp (`ServiceAct::ModeTs`,
/// `ServiceAct::OpModeTs`), applied as a P10 server's `MODE` timestamp ([`crate::p10::strict::mode_ts`]). Below it
/// those acts are refused.
pub const MODE_TS_RULES: u16 = 2;
/// From this rules version a heal merge compares the instances of a channel by their timestamp in whole seconds, as
/// ircu2's `BURST` compares channel TS (`m_burst.c` 281-364): every instance created in the oldest second wins and
/// they merge as an equal-TS burst ([`crate::merge::merge_channel`]). Below it the oldest full `created` stamp wins
/// alone, so an instance created later in the same second loses as an older TS would make it.
pub const CHANNEL_TS_SECONDS_RULES: u16 = 2;
/// From this rules version a service grant holding the `user.opmode` scope may list no operator classes
/// ([`crate::service::check_all`]): the service may then set `+x` and take `+o` away, but never give it
/// (`OPMODE +o` finds no class to grant). Below it a network config with such a grant is not well formed.
pub const OPMODE_WITHOUT_CLASS_RULES: u16 = 2;
/// From this rules version a service member's pseudo-user keeps every SILENCE change that applies
/// ([`crate::silence::update_remote`]): ircu2's `forward_silences` checks [`MAX_SILENCE`] and the byte budget only for
/// its own users (`MyUser(sptr)`, `m_silence.c` 128-170), so a services server's users have no cap. Below it a
/// pseudo-user's list is capped as every user's ([`crate::silence::update`]).
pub const SERVICE_SILENCE_UNCAPPED_RULES: u16 = 3;
const _: () = assert!(TLS_FINGERPRINT_RULES <= UNRELEASED_MAX_RULES);
const _: () = assert!(MODE_TS_RULES <= UNRELEASED_MAX_RULES);
const _: () = assert!(CHANNEL_TS_SECONDS_RULES <= UNRELEASED_MAX_RULES);
const _: () = assert!(OPMODE_WITHOUT_CLASS_RULES <= UNRELEASED_MAX_RULES);
const _: () = assert!(SERVICE_SILENCE_UNCAPPED_RULES <= UNRELEASED_MAX_RULES);

/// Users carry their TLS certificate fingerprint at `state`'s rules version ([`TLS_FINGERPRINT_RULES`]).
pub fn tls_fingerprints(state: &State) -> bool {
    state.rules_version >= TLS_FINGERPRINT_RULES
}

/// A service's `MODE` may carry a channel timestamp at `state`'s rules version ([`MODE_TS_RULES`]).
pub fn service_mode_ts(state: &State) -> bool {
    state.rules_version >= MODE_TS_RULES
}

/// Channel instances merge by their timestamp in whole seconds at rules version `rules_version`
/// ([`CHANNEL_TS_SECONDS_RULES`]).
pub fn channel_ts_in_seconds(rules_version: u16) -> bool {
    rules_version >= CHANNEL_TS_SECONDS_RULES
}

/// A service grant with the `user.opmode` scope may list no operator classes at rules version `rules_version`
/// ([`OPMODE_WITHOUT_CLASS_RULES`]).
pub fn opmode_without_class(rules_version: u16) -> bool {
    rules_version >= OPMODE_WITHOUT_CLASS_RULES
}

/// A service member's pseudo-user has no SILENCE cap at rules version `rules_version`
/// ([`SERVICE_SILENCE_UNCAPPED_RULES`]).
pub fn service_silence_uncapped(rules_version: u16) -> bool {
    rules_version >= SERVICE_SILENCE_UNCAPPED_RULES
}

/// A TLS client certificate fingerprint as ircu2 keeps one (`cli_tls_fingerprint`, written by `tls_openssl.c` with
/// `%02x`): the SHA-256 of the certificate's DER, 64 lowercase hex digits, no separators.
pub fn valid_tls_fingerprint(fingerprint: &str) -> bool {
    fingerprint.len() == 64
        && fingerprint
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}
/// Most entries of a user's SILENCE list (IRCu `FEAT_MAXSILES`, `SILENCE=25`).
pub const MAX_SILENCE: usize = 25;
/// A G-line expires at most this long after it is set or modified (ircu2 `gline.h` `GLINE_MAX_EXPIRE`, 7
/// days), in milliseconds.
pub const GLINE_MAX_EXPIRE_MS: u64 = 604_800_000;
/// A jupe expires at most this long after it is set (ircu2 `jupe.h` `JUPE_MAX_EXPIRE`, 7 days), in
/// milliseconds.
pub const JUPE_MAX_EXPIRE_MS: u64 = 604_800_000;
/// A G-line record expired and unchanged for this long is forgotten even within its lifetime (ircu2
/// `gline.c` `ONE_MONTH`, 30 days, in `gliter`), in milliseconds.
pub const GLINE_ONE_MONTH_MS: u64 = 2_592_000_000;
/// Most standby attachments one Hydra session may have (hydra.md).
pub const MAX_HYDRA_STANDBYS: usize = 3;
/// Most Hydra sessions one account may have at a time (hydra.md).
pub const MAX_HYDRA_SESSIONS_PER_ACCOUNT: usize = 5;
/// How long a node waits for a shrunken visible set to stay stable before its side leader emits a `Partition`
/// (split-semantics.md §4 Node). `NetQuorum::suspend_ms` must be at least 10 times this.
pub const PARTITION_SETTLE_MS: u64 = 2000;
/// Maximum entries per channel list (+b and +e are counted separately): IRCu's `FEAT_MAXBANS` default, 100. A local
/// user's `MODE +b`/`+e` is refused past it (`478`, checked by the irc layer, with [`MAX_LIST_LENGTH`]); apply caps
/// lists only at [`LIST_CEILING`].
pub const MAX_LIST_ENTRIES: usize = 100;
/// IRCu's `FEAT_AVBANLEN` default (`ircd_features.c`): with [`MAX_LIST_ENTRIES`] the byte budget of one list.
pub const AVBANLEN: usize = 40;
/// Most bytes of masks a local user's `MODE +b`/`+e` may grow one list to (ircu2 `channel.c` 3076-3079,
/// `AVBANLEN * MAXBANS`).
pub const MAX_LIST_LENGTH: usize = AVBANLEN * MAX_LIST_ENTRIES;
/// The hard ceiling of entries per channel list for every source (servers, P10, `OPMODE`, users), a mesh
/// deviation from IRCu, which limits only local users: replicated state stays bounded
/// whatever a hostile or broken peer sends.
pub const LIST_CEILING: usize = 1024;

/// Default longest nick a client may take (IRCu `FEAT_NICKLEN`); the network config may change it
/// (`NetLimits::nicklen`, [`nicklen`]).
pub const DEFAULT_NICKLEN: u8 = 12;
/// Upper bound of the configurable nick length (IRCu's compiled-in `NICKLEN`, advertised as `MAXNICKLEN`).
pub const MAX_NICKLEN: u8 = 15;
/// Maximum channel name length in bytes, including the leading `#`.
pub const MAX_CHANNEL_NAME_BYTES: usize = 200;
/// Longest account name (ircu2 `ACCOUNTLEN`, `include/ircd_defs.h:71`): `UserAccount` ignores a longer one (ircu2
/// `m_account.c` 164-169) and the auth backend's longer answers fail the login (ircu2 `s_auth.c` 2363-2366, the
/// iauth `R` reply).
pub const ACCOUNTLEN: usize = 12;
/// An account name ircu3 accepts (from the auth backend and `UserAccount`): 1 to
/// [`ACCOUNTLEN`] bytes of ASCII letters, digits and ``-_.[]\`^{}|``, so it is safe as a token in any line (ircu2
/// takes any non-space text up to `:`; ircu3 is stricter so `<account>.<hidden_host>` stays a valid host).
pub fn valid_account(account: &str) -> bool {
    (1..=ACCOUNTLEN).contains(&account.len())
        && account
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.[]\\`^{}|".contains(c))
}

/// Modes of a newly created channel: none, as in IRCu (`channel.c` creates channels with mode 0).
pub const DEFAULT_CHANNEL_MODES: ChannelModes = ChannelModes {
    invite_only: false,
    moderated: false,
    no_external: false,
    topic_ops: false,
    secret: false,
    private: false,
    key: None,
    limit: None,
    reg_only: false,
    del_joins: false,
    registered: false,
    no_colour: false,
    no_ctcp: false,
    no_part_msgs: false,
    moderate_noreg: false,
    tls_only: false,
};

/// A-Z -> a-z, `[ ] \ ~` -> `{ } | ^`; other bytes unchanged.
pub fn casefold_rfc1459(nick: &str) -> String {
    nick.chars().map(casefold_char).collect()
}

/// One character of [`casefold_rfc1459`]. Folding is idempotent: no folded character folds again.
pub fn casefold_char(c: char) -> char {
    match c {
        'A'..='Z' => c.to_ascii_lowercase(),
        '[' => '{',
        ']' => '}',
        '\\' => '|',
        '~' => '^',
        _ => c,
    }
}

/// [`casefold_char`] of a byte. Every character folding changes is ASCII and folds to ASCII, and non-ASCII bytes are
/// left alone, so folding UTF-8 byte by byte equals folding it character by character.
fn casefold_byte(b: u8) -> u8 {
    match b {
        b'A'..=b'Z' => b.to_ascii_lowercase(),
        b'[' => b'{',
        b']' => b'}',
        b'\\' => b'|',
        b'~' => b'^',
        _ => b,
    }
}

/// [`casefold_rfc1459`], borrowing `s` when folding would not change it (the common case for hosts and channel
/// names), so a lookup by folded text need not allocate.
pub fn casefold_cow(s: &str) -> Cow<'_, str> {
    if s.bytes().any(|b| casefold_byte(b) != b) {
        Cow::Owned(casefold_rfc1459(s))
    } else {
        Cow::Borrowed(s)
    }
}

/// One element of a wildcard mask, as ircu2's `match()`/`mmatch()` (`match.c`) read it: `*` any run of bytes, `?`
/// any one byte, anything else one literal byte. `\*`, `\?` and `\\` are the literal `*`, `?` and `\`; a `\` before
/// any other byte (or at the end) is itself literal. Literal bytes are casefolded.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum MaskElem {
    Star,
    One,
    Byte(u8),
}

/// The element of `mask` at byte `i` and the index after it, `None` at the end.
pub(crate) fn mask_elem(mask: &[u8], i: usize) -> Option<(MaskElem, usize)> {
    let b = *mask.get(i)?;
    Some(match b {
        b'*' => (MaskElem::Star, i + 1),
        b'?' => (MaskElem::One, i + 1),
        b'\\' => match mask.get(i + 1) {
            Some(&e @ (b'*' | b'?' | b'\\')) => (MaskElem::Byte(casefold_byte(e)), i + 2),
            _ => (MaskElem::Byte(casefold_byte(b)), i + 1),
        },
        _ => (MaskElem::Byte(casefold_byte(b)), i + 1),
    })
}

/// Whether `mask` matches `subject` as ircu2's `match()` (`match.c`): byte by byte, `*` any run, `?` exactly one
/// byte (so one byte of a multi-byte UTF-8 character), `\*`/`\?`/`\\` literal ([`mask_elem`]); both sides are
/// rfc1459-casefolded while matching, so neither needs folding first and nothing is allocated. The G-line paths
/// match one subject against many masks, so an allocation per mask would dominate their cost.
///
/// Escapes only work in a mask as given: folding turns `\` into `|`.
pub fn mask_matches_casefold(mask: &str, subject: &str) -> bool {
    glob(mask.as_bytes(), subject.as_bytes()).0
}

/// Starts with `#`, is at most 200 bytes (a bare `#` is valid) and every byte is in ircu2's channel character set
/// (`strIsIrcCh`, `table_gen.c` `NTL_IRCCH`): 0x21..=0xFF except `,` and 0xA0. The check is by byte, so a UTF-8
/// character containing an 0xA0 byte is refused as in ircu2.
pub fn valid_channel_name(name: &str) -> bool {
    name.starts_with('#')
        && name.len() <= MAX_CHANNEL_NAME_BYTES
        && name.bytes().all(|b| b >= 0x21 && b != b',' && b != 0xA0)
}

/// Whether `mask` matches `nick!ident@host` ([`mask_matches_casefold`]). Iterative with single-star
/// backtracking: O(len(mask) * len(subject)) worst case, no recursion.
pub fn mask_matches(mask: &str, nick: &str, ident: &str, host: &str) -> bool {
    mask_matches_casefold(mask, &mask_subject(nick, ident, host))
}

/// The casefolded `nick!ident@host` that masks are matched against.
pub fn mask_subject(nick: &str, ident: &str, host: &str) -> String {
    casefold_rfc1459(&format!("{nick}!{ident}@{host}"))
}

/// [`mask_matches_casefold`] for a mask and subject already casefolded (folding again changes nothing). A folded
/// mask has lost its `\` escapes (`\` folds to `|`), so a list entry is matched by its mask as given where
/// escapes matter.
pub fn mask_matches_folded(folded_mask: &str, folded_subject: &str) -> bool {
    mask_matches_casefold(folded_mask, folded_subject)
}

/// Channel ban exceptions (`+e`) are enabled: the applied network config turns them on (`features.ban_exceptions`).
/// Off with no config. An extra beyond IRCu, so opt-in. While off, `+e` changes are ignored by apply and existing
/// entries are kept but exempt nobody.
pub fn ban_exceptions(state: &State) -> bool {
    state
        .network
        .as_ref()
        .is_some_and(|n| n.features.ban_exceptions)
}

/// The network's optional features beyond IRCu (`NetFeatures`, all off with no config): the IRCv3 extras
/// (`setname`, `bot_mode`, `monitor`, `standard_replies`, `sts`) besides `ban_exceptions`. Read from the
/// replicated state, so every node switches them at the same point of the order.
pub fn features(state: &State) -> crate::netconfig::NetFeatures {
    state
        .network
        .as_ref()
        .map(|n| n.features)
        .unwrap_or_default()
}

/// The longest nick, in bytes, a client may take now: the applied network config's `limits.nicklen`, or
/// [`DEFAULT_NICKLEN`] with no config; never above [`MAX_NICKLEN`] (IRCu `IRCD_MIN(NICKLEN, FEAT_NICKLEN)`). Read from
/// the replicated state, so every node uses the same limit at the same point of the order.
pub fn nicklen(state: &State) -> usize {
    let n = state
        .network
        .as_ref()
        .map_or(DEFAULT_NICKLEN, |n| n.limits.nicklen);
    usize::from(n.min(MAX_NICKLEN))
}

/// `nick!ident@host` is banned from `chan` by plain mask matching (no IP or account forms, unlike
/// [`is_banned_v2`]): a ban matches and, when `exceptions` ([`ban_exceptions`]) is on, no except does. Entries are
/// matched by their mask as given, so its escapes count. The irc layer's check of a nick change (IRCu
/// `find_no_nickchange_channel`).
pub fn is_banned(chan: &Channel, nick: &str, ident: &str, host: &str, exceptions: bool) -> bool {
    if chan.bans.is_empty() {
        return false;
    }
    let subject = mask_subject(nick, ident, host);
    let hit = |list: &std::collections::BTreeMap<String, crate::state::ListEntry>| {
        list.values()
            .any(|e| mask_matches_casefold(&e.mask, &subject))
    };
    hit(&chan.bans) && !(exceptions && hit(&chan.excepts))
}

/// `+d` (ircu2 `MODE_WASDELJOINS`, `channel.c` 1711-1716 and 3821-3826): `-D` while a delayed member is still
/// hidden. Derived from the members, never stored.
pub fn was_del_joins(chan: &Channel) -> bool {
    !chan.modes.del_joins && chan.members.values().any(|m| m.delayed)
}

/// `+z` (ircu2 `MODE_TLSINSECURE`, `channel.c` 1729-1749, `CheckChannelTLS` 116-142): `+Z` while a member is
/// not on TLS (ircu3 has no secure groups). Derived from the members, never stored.
pub fn tls_insecure(chan: &Channel, users: &BTreeMap<SessionId, User>) -> bool {
    chan.modes.tls_only
        && chan
            .members
            .keys()
            .any(|s| users.get(s).is_some_and(|u| !u.umodes.tls))
}

/// The applied network config's IRCu settings, IRCu's defaults with no config.
pub fn settings(state: &State) -> Cow<'_, NetSettings> {
    match &state.network {
        Some(n) => Cow::Borrowed(&n.settings),
        None => Cow::Owned(NetSettings::default()),
    }
}

/// `user` is a soft user (split-semantics.md, "Soft split"): a `Partition` cut its server off
/// (`State::soft_split`) but the state keeps it, and it is not held as an orphan (which a `Partition` makes of a
/// resumable session after a leaf failure, settled by the resume rules instead).
pub fn is_soft(state: &State, user: &User) -> bool {
    state.soft_split.contains_key(&user.owner.server) && !crate::apply_resume::orphaned(user)
}

/// The servers whose users this state shows (split-semantics.md, "Soft split"): the current side (every member of
/// the network config while the state never partitioned) and the soft split servers.
pub fn shown_servers(state: &State) -> BTreeSet<ServerId> {
    let mut out = crate::apply_hydra::current_side(state);
    out.extend(state.soft_split.keys().copied());
    out
}

/// The applied network config's nick jupes (none with no config).
pub fn nick_jupes(state: &State) -> &[String] {
    state
        .network
        .as_ref()
        .map_or(&[], |n| n.nick_jupes.as_slice())
}

/// `nick` is a nick jupe of the applied network config: IRCu `hash.c` `isNickJuped` 350-361 compares each jupe with
/// `ircd_strcmp`, exactly and case-insensitively (rfc1459 casemapping), no wildcards.
pub fn is_nick_juped(state: &State, nick: &str) -> bool {
    let folded = casefold_rfc1459(nick);
    nick_jupes(state)
        .iter()
        .any(|j| casefold_rfc1459(j) == folded)
}

/// The host others see: `<account>.<HIDDEN_HOST>` once the user has both `+x` and an account (ircu2 `s_user.c`
/// `hide_hostmask` 961-975), else the real host.
pub fn displayed_host<'a>(user: &'a User, settings: &NetSettings) -> Cow<'a, str> {
    match (&user.account, user.umodes.hidden_host) {
        (Some(account), true) => Cow::Owned(format!("{account}.{}", settings.hidden_host)),
        _ => Cow::Borrowed(&user.host),
    }
}

/// The applied network config's operator classes; `oper::default_oper_classes` with no config.
pub fn oper_classes(state: &State) -> Cow<'_, [OperClass]> {
    match &state.network {
        Some(n) => Cow::Borrowed(n.oper_classes.as_slice()),
        None => Cow::Owned(crate::oper::default_oper_classes()),
    }
}

/// The class named `name` exists in the applied config ([`oper_classes`]).
pub fn oper_class_exists(state: &State, name: &str) -> bool {
    oper_classes(state).iter().any(|c| c.name == name)
}

/// What `grant` may do now: resolved live against the applied config's classes (`OperGrant::resolve`).
pub fn grant_authority(state: &State, grant: &OperGrant) -> Authority {
    grant.resolve(&oper_classes(state))
}

/// What `user` may do as an operator now: `None` for a non-operator; else its grant resolved live
/// ([`grant_authority`]): the class's privileges and the class's scope narrowed by the grant's. A grant whose class is
/// gone (a service grant stays in the record) is no authority at all; it was one with
/// no privilege and no scope before, so no apply outcome changes.
pub fn oper_authority(state: &State, user: &User) -> Option<Authority> {
    user.oper
        .as_ref()
        .filter(|g| oper_class_exists(state, g.class()))
        .map(|g| grant_authority(state, g))
}

/// Receiver-side `+R` (ircu2 `s_user.c` `should_block_unauth_user` 833-841): a private message from `source`
/// to `dest` is refused (`477`) when `dest` has `+R` and `source` is not `dest`, not a channel service (`+k`),
/// not an operator (`IsAnOper`) and has no account.
pub fn blocks_unauth(source_id: SessionId, source: &User, dest_id: SessionId, dest: &User) -> bool {
    dest.umodes.block_unauth
        && source_id != dest_id
        && !source.umodes.chserv
        && source.oper.is_none()
        && source.account.is_none()
}

/// Receiver-side `+c` (ircu2 `ircd_relay.c` `commonchans_drop` 460-468): a private message from `source` to
/// `dest` is dropped silently when `dest` has `+c` and `source` is not `dest`, not a channel service nor an
/// operator, and shares no channel with `dest` where its own join is not delayed (`has_common_channel` 438-452).
/// Unknown sessions drop nothing.
pub fn common_chans_drop(state: &State, source_id: SessionId, dest_id: SessionId) -> bool {
    let (Some(source), Some(dest)) = (state.users.get(&source_id), state.users.get(&dest_id))
    else {
        return false;
    };
    if !dest.umodes.common_chans
        || source_id == dest_id
        || source.umodes.chserv
        || source.oper.is_some()
    {
        return false;
    }
    let common = source.channels.iter().any(|key| {
        dest.channels.contains(key)
            && state
                .channels
                .get(key)
                .and_then(|c| c.members.get(&source_id))
                .is_some_and(|m| !m.delayed)
    });
    !common
}

/// SILENCE (ircu2 `s_user.c` `is_silenced` 1598-1607 with `find_ban` over the list): `dest` silences
/// `source` when an entry of `dest.silence` matches `source` (as a channel ban would, [`is_banned_v2`]) and no
/// exception (`~<mask>`) does.
pub fn is_silenced(source: &User, dest: &User, settings: &NetSettings) -> bool {
    if dest.silence.is_empty() {
        return false;
    }
    let subject = BanSubject::of(source, settings);
    let mut found = false;
    for entry in &dest.silence {
        let (exception, mask) = crate::silence::split_entry(entry);
        if found && !exception {
            continue;
        }
        if !ban_entry_matches(mask, &subject) {
            continue;
        }
        if exception {
            return false;
        }
        found = true;
    }
    found
}

/// What [`ban_entry_matches`] compares, casefolded once per check.
struct BanSubject {
    nu: String,
    host: String,
    ip: Option<ipmask::IrcAddr>,
    iphost: Option<String>,
    alt_host: Option<String>,
}

impl BanSubject {
    fn of(user: &User, settings: &NetSettings) -> BanSubject {
        let ip = ipmask::parse_addr(&user.ip);
        let alt_host = user.account.as_ref().map(|account| {
            if user.umodes.hidden_host {
                user.host.clone()
            } else {
                format!("{account}.{}", settings.hidden_host)
            }
        });
        BanSubject {
            nu: casefold_rfc1459(&format!("{}!{}", user.nick, user.ident)),
            host: casefold_rfc1459(&displayed_host(user, settings)),
            iphost: ip.map(|a| ipmask::ntoa(&a)),
            ip,
            alt_host: alt_host.map(|h| casefold_rfc1459(&h)),
        }
    }
}

/// IRCu's `find_ban` (ircu2 `channel.c` 446-506) for one list entry's mask as given: the part before the last `@` must
/// match `nick!user`; the host part then matches if it is an IP mask containing the user's IP, or matches the
/// displayed host, the IP as text (`ircd_ntoa`), or (with an account) the real host when hidden, else
/// `<account>.<HIDDEN_HOST>`. An entry without `@` matches nobody (IRCu's `nu_len` 0).
fn ban_entry_matches(mask: &str, subject: &BanSubject) -> bool {
    let Some((nu_mask, host_mask)) = mask.rsplit_once('@') else {
        return false;
    };
    if !mask_matches_casefold(nu_mask, &subject.nu) {
        return false;
    }
    if let (Some(ip), Some((m, _))) = (&subject.ip, ipmask::ipmask_parse(host_mask))
        && m.contains(ip)
    {
        return true;
    }
    mask_matches_casefold(host_mask, &subject.host)
        || subject
            .iphost
            .as_ref()
            .is_some_and(|h| mask_matches_casefold(host_mask, h))
        || subject
            .alt_host
            .as_ref()
            .is_some_and(|h| mask_matches_casefold(host_mask, h))
}

/// The ban check of apply and the client-facing pre-checks: IRCu's `find_ban` over the channel's bans and (when
/// `exceptions`, [`ban_exceptions`]) its excepts: banned when a ban matches and no except does.
pub fn is_banned_v2(chan: &Channel, user: &User, settings: &NetSettings, exceptions: bool) -> bool {
    if chan.bans.is_empty() {
        return false;
    }
    let subject = BanSubject::of(user, settings);
    let hit = |list: &std::collections::BTreeMap<String, crate::state::ListEntry>| {
        list.values().any(|e| ban_entry_matches(&e.mask, &subject))
    };
    hit(&chan.bans) && !(exceptions && hit(&chan.excepts))
}

/// IRCu `member_can_send_to_channel` (ircu2 `channel.c` 774-821): op or voice may always send; otherwise not on
/// `+m`, not on `+M` or `+r` without an account, not on `+Z` without TLS, not while banned ([`is_banned_v2`]).
pub fn member_can_send(
    chan: &Channel,
    member: Membership,
    user: &User,
    settings: &NetSettings,
    exceptions: bool,
) -> bool {
    if member.op || member.voice {
        return true;
    }
    let m = &chan.modes;
    !(m.moderated
        || ((m.moderate_noreg || m.reg_only) && user.account.is_none())
        || (m.tls_only && !user.umodes.tls)
        || is_banned_v2(chan, user, settings, exceptions))
}

/// IRCu `client_can_send_to_channel` (ircu2 `channel.c` 837-864): a member as [`member_can_send`]; a
/// non-member not to `+n` or `+m`, not to `+Z` without TLS, not to `+r` or `+M` without an account, not while banned.
pub fn client_can_send(
    chan: &Channel,
    session: SessionId,
    user: &User,
    settings: &NetSettings,
    exceptions: bool,
) -> bool {
    if let Some(m) = chan.members.get(&session) {
        return member_can_send(chan, *m, user, settings, exceptions);
    }
    let m = &chan.modes;
    !(m.no_external
        || m.moderated
        || (m.tls_only && !user.umodes.tls)
        || ((m.reg_only || m.moderate_noreg) && user.account.is_none())
        || is_banned_v2(chan, user, settings, exceptions))
}

/// The `+c`/`+C` text filters of ircu2 `ircd_relay.c` 115-131: `+c` refuses colour (`^C`) and ANSI escapes (ESC);
/// `+C` refuses any `^A` unless the text starts with `^AACTION ` (case-insensitive).
pub fn channel_text_allowed(chan: &Channel, text: &str) -> bool {
    let m = &chan.modes;
    if m.no_colour && text.bytes().any(|b| b == 3 || b == 27) {
        return false;
    }
    let action = text
        .as_bytes()
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"\x01ACTION "));
    !(m.no_ctcp && !action && text.bytes().any(|b| b == 1))
}

/// Why a join is refused (ircu2 `m_join.c` 214-228, checked in that order), with the numeric.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinRefusal {
    /// 473 `ERR_INVITEONLYCHAN`.
    InviteOnly,
    /// 471 `ERR_CHANNELISFULL`.
    Full,
    /// 477 `ERR_NEEDREGGEDNICK` (`+r`).
    NeedReggedNick,
    /// 474 `ERR_BANNEDFROMCHAN`.
    Banned,
    /// 475 `ERR_BADCHANNELKEY`.
    BadKey,
    /// 469 `ERR_TLSONLYCHAN` (`+Z`; ircu2 `s_err.c` 973, `include/numeric.h`).
    TlsOnly,
}

impl JoinRefusal {
    pub fn numeric(self) -> u16 {
        match self {
            JoinRefusal::InviteOnly => 473,
            JoinRefusal::Full => 471,
            JoinRefusal::NeedReggedNick => 477,
            JoinRefusal::Banned => 474,
            JoinRefusal::BadKey => 475,
            JoinRefusal::TlsOnly => 469,
        }
    }
}

/// The join check of an existing channel (ircu2 `m_join.c` 214-228): an invite bypasses it all; then `+i`,
/// `+l`, `+r` without an account, a ban ([`is_banned_v2`]), `+k`, `+Z` without TLS.
pub fn can_join(
    chan: &Channel,
    user: &User,
    key: Option<&str>,
    invited: bool,
    settings: &NetSettings,
    exceptions: bool,
) -> Result<(), JoinRefusal> {
    if invited {
        return Ok(());
    }
    let m = &chan.modes;
    if m.invite_only {
        Err(JoinRefusal::InviteOnly)
    } else if m.limit.is_some_and(|l| chan.members.len() >= l as usize) {
        Err(JoinRefusal::Full)
    } else if m.reg_only && user.account.is_none() {
        Err(JoinRefusal::NeedReggedNick)
    } else if is_banned_v2(chan, user, settings, exceptions) {
        Err(JoinRefusal::Banned)
    } else if m.key.as_deref().is_some_and(|k| key != Some(k)) {
        Err(JoinRefusal::BadKey)
    } else if m.tls_only && !user.umodes.tls {
        Err(JoinRefusal::TlsOnly)
    } else {
        Ok(())
    }
}

/// The G-line is in force at wall time `now_ms`: `GLINE_ACTIVE`, not expired (ircu2 `gline.c` `gliter` clears
/// `GLINE_ACTIVE` once `gl_expire <= now`) and its record still kept ([`gline_alive`]).
pub fn gline_active(gline: &Gline, now_ms: u64) -> bool {
    gline.active && gline.expire_ms > now_ms && gline_alive(gline, now_ms)
}

/// The G-line's record is still kept at `now_ms` (ircu2 `gline.c` `gliter`): `gl_lifetime > now` (a lifetime of 0
/// meaning none), and not both expired and unchanged for [`GLINE_ONE_MONTH_MS`].
pub fn gline_alive(gline: &Gline, now_ms: u64) -> bool {
    let month_ago = now_ms.saturating_sub(GLINE_ONE_MONTH_MS);
    let stale = gline.expire_ms < month_ago && gline.lastmod.wall_ms < month_ago;
    (gline.lifetime_ms == 0 || gline.lifetime_ms > now_ms) && !stale
}

/// The jupe is in force at `now_ms` (ircu2 `jupe.h` `JupeIsActive`; `jupe_find` frees a jupe once `ju_expire <=
/// now`).
pub fn jupe_active(jupe: &crate::state::Jupe, now_ms: u64) -> bool {
    jupe.active && jupe.expire_ms > now_ms
}

/// A user G-line (not BADCHAN) matches `user` (ircu2 `gline.c` `gline_lookup` 1121-1139, `do_gline`): a realname
/// G-line matches the realname against the mask after `$R`; otherwise the user mask must match the ident and the
/// host part either contains the user's IP (an IP mask) or matches the real host. Whether it is in force is
/// [`gline_active`].
pub fn gline_matches(gline: &Gline, user: &User) -> bool {
    if gline.badchan {
        return false;
    }
    if gline.realname {
        let mask = gline.user.get(2..).unwrap_or_default();
        return mask_matches_casefold(mask, &user.realname);
    }
    if !mask_matches_casefold(&gline.user, &user.ident) {
        return false;
    }
    // A user without a known IP (one that did not register through `UserIntroduce`) is matched by host only. The
    // address is parsed only for an IP mask.
    if let Some(m) = &gline.addr
        && let Some(ip) = ipmask::parse_addr(&user.ip)
    {
        return m.contains(&ip);
    }
    match &gline.host {
        Some(h) => mask_matches_casefold(h, &user.host),
        None => false,
    }
}

/// A BADCHAN G-line matches the channel `name` (its mask against the name, ircu2 `gline_find` with
/// `GLINE_BADCHAN`).
pub fn gline_matches_channel(gline: &Gline, name: &str) -> bool {
    gline.badchan && mask_matches_casefold(&gline.user, name)
}

/// Parses a G-line mask as IRCu's `gline_add`/`make_gline`: `#chan`/`&chan` is BADCHAN, `$R<mask>` is a realname
/// G-line, anything else is `user@host` (a bare `host` is `*@host`, IRCu's `canon_userhost`) whose host may be an IP
/// mask, split at the first `@`. Other `$` forms are refused (`None`). The returned G-line has the given times, `active` and `set_by`, and
/// `lastmod` = `stamp`.
#[allow(clippy::too_many_arguments)]
pub fn make_gline(
    mask: &str,
    reason: &str,
    expire_ms: u64,
    lifetime_ms: u64,
    active: bool,
    set_by: &str,
    stamp: crate::hlc::Stamp,
) -> Option<Gline> {
    let base = Gline {
        user: String::new(),
        host: None,
        reason: reason.to_owned(),
        expire_ms,
        lastmod: stamp,
        lifetime_ms,
        addr: None,
        active,
        badchan: false,
        realname: false,
        set_by: set_by.to_owned(),
    };
    if mask.is_empty() {
        return None;
    }
    if mask.starts_with('#') || mask.starts_with('&') {
        return Some(Gline {
            user: mask.to_owned(),
            badchan: true,
            ..base
        });
    }
    if let Some(rest) = mask.strip_prefix('$') {
        return rest.starts_with('R').then(|| Gline {
            user: mask.to_owned(),
            realname: true,
            ..base
        });
    }
    let (user, host) = match mask.split_once('@') {
        Some((u, h)) => (
            if u.is_empty() { "*" } else { u },
            if h.is_empty() { "*" } else { h },
        ),
        None => ("*", mask),
    };
    let addr = ipmask::ipmask_parse(host).map(|(m, _)| m);
    Some(Gline {
        user: user.to_owned(),
        host: Some(host.to_owned()),
        addr,
        ..base
    })
}

/// Iterative glob of `pat` ([`mask_elem`]) over the bytes of `subject`, casefolding both; also returns the number of
/// loop steps, which is bounded by `(pat.len() + 1) * (subject.len() + 1)`.
fn glob(pat: &[u8], subject: &[u8]) -> (bool, usize) {
    let (mut p, mut s, mut steps) = (0, 0, 0);
    // Pattern position after the last `*` seen and the subject position it was tried at.
    let mut star: Option<(usize, usize)> = None;
    while let Some(&sc) = subject.get(s) {
        steps += 1;
        match mask_elem(pat, p) {
            Some((MaskElem::Star, next)) => {
                star = Some((next, s));
                p = next;
            }
            Some((MaskElem::One, next)) => {
                p = next;
                s += 1;
            }
            Some((MaskElem::Byte(c), next)) if c == casefold_byte(sc) => {
                p = next;
                s += 1;
            }
            _ => match star {
                // Let the last `*` absorb one more subject byte and retry after it.
                Some((sp, ss)) => {
                    star = Some((sp, ss + 1));
                    p = sp;
                    s = ss + 1;
                }
                None => return (false, steps),
            },
        }
    }
    (only_stars(pat, p), steps)
}

/// Whether the rest of `pat` from `p` is only `*`s (so it matches the empty string).
pub(crate) fn only_stars(pat: &[u8], p: usize) -> bool {
    pat.get(p..)
        .is_none_or(|rest| rest.iter().all(|&c| c == b'*'))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// IRCu `hash.c` `isNickJuped` 350-361: `ircd_strcmp` against each jupe, so the rfc1459 casemapping applies
    /// (`[]\\~` fold to `{}|^`) and there are no wildcards. No config: nothing is juped.
    #[test]
    fn nick_jupes_match_exactly_without_case() {
        let mut state = State::new();
        assert!(!is_nick_juped(&state, "X"));
        let mut config = crate::netconfig::test_config(1);
        config.nick_jupes = vec!["X".into(), "Bot[1]".into(), "W*".into()];
        state.network = Some(config);
        assert_eq!(nick_jupes(&state).len(), 3);
        for (nick, juped) in [
            ("X", true),
            ("x", true),
            ("bot{1}", true),
            ("BOT[1]", true),
            ("Bot[2]", false),
            ("Xy", false),
            ("W", false),
            ("Wx", false),
            ("W*", true),
        ] {
            assert_eq!(is_nick_juped(&state, nick), juped, "{nick}");
        }
    }

    fn chan_with(bans: &[&str], excepts: &[&str]) -> Channel {
        use crate::hlc::Stamp;
        use crate::ids::{Incarnation, ServerId};
        use crate::state::ListEntry;
        let stamp = Stamp {
            wall_ms: 0,
            counter: 0,
            server: ServerId(1),
            incarnation: Incarnation(1),
        };
        let list = |masks: &[&str]| {
            masks
                .iter()
                .map(|m| {
                    let entry = ListEntry {
                        mask: m.to_string(),
                        set_by: "op".to_string(),
                        set_at: stamp,
                    };
                    (casefold_rfc1459(m), entry)
                })
                .collect()
        };
        Channel {
            name: "#c".to_string(),
            created: stamp,
            members: Default::default(),
            modes: DEFAULT_CHANNEL_MODES,
            topic: None,
            bans: list(bans),
            excepts: list(excepts),
            invites: Default::default(),
        }
    }

    #[test]
    fn is_banned_needs_a_matching_ban() {
        for exceptions in [false, true] {
            let banned = |bans: &[&str], nick: &str| {
                is_banned(&chan_with(bans, &[]), nick, "id", "host", exceptions)
            };
            assert!(!banned(&[], "Nick"));
            assert!(!banned(&["other!*@*"], "Nick"));
            assert!(banned(&["NICK!*@*"], "nick"));
            assert!(banned(&["*!*@HOST"], "Nick"));
        }
    }

    /// A list entry is matched by its mask as given, so its `\` escapes count: `\\` is one literal backslash, which
    /// folding the key to `||` would lose.
    #[test]
    fn bans_match_by_the_mask_as_given() {
        let chan = chan_with(&["x\\\\y!*@*"], &[]);
        assert!(is_banned(&chan, "x\\y", "id", "host", false));
        assert!(is_banned(&chan, "X|Y", "id", "host", false));
        assert!(!is_banned(&chan, "x||y", "id", "host", false));
        let user = User {
            nick: "x\\y".into(),
            ident: "id".into(),
            host: "host".into(),
            owner: crate::ids::OriginId {
                server: crate::ids::ServerId(1),
                incarnation: crate::ids::Incarnation(1),
            },
            generation: crate::ids::Generation(0),
            realname: "r".into(),
            account: None,
            away: None,
            channels: Default::default(),
            invisible: false,
            nick_ts: crate::hlc::Stamp::ZERO,
            hydra: None,
            ip: "192.0.2.1".into(),
            umodes: Default::default(),
            oper: None,
            silence: Vec::new(),
            resume: None,
            bot: false,
            account_meta: Default::default(),
            connected_ms: 0,
        };
        assert!(is_banned_v2(&chan, &user, &NetSettings::default(), false));
    }

    #[test]
    fn is_banned_except_overrides_ban_when_enabled() {
        let banned = |bans: &[&str], excepts: &[&str], exceptions: bool| {
            is_banned(&chan_with(bans, excepts), "Nick", "id", "host", exceptions)
        };
        assert!(!banned(&["*!*@*"], &["nick!*@*"], true));
        assert!(banned(&["*!*@*"], &["other!*@*"], true));
        // An except without a ban bans nobody.
        assert!(!banned(&[], &["*!*@*"], true));
        // Disabled: exceptions are ignored.
        assert!(banned(&["*!*@*"], &["nick!*@*"], false));
        assert!(!banned(&[], &["*!*@*"], false));
    }

    #[test]
    fn nicklen_follows_the_network_config_within_maxnicklen() {
        use crate::netconfig::test_config;
        let mut state = State::default();
        assert_eq!(nicklen(&state), 12, "no config: IRCu's default");
        state.network = Some(test_config(1));
        assert_eq!(nicklen(&state), 12);
        let set =
            |state: &mut State, n: u8| state.network.as_mut().expect("config").limits.nicklen = n;
        set(&mut state, 15);
        assert_eq!(nicklen(&state), 15);
        set(&mut state, 9);
        assert_eq!(nicklen(&state), 9);
        set(&mut state, 200);
        assert_eq!(nicklen(&state), 15, "clamped to MAXNICKLEN");
    }

    #[test]
    fn ban_exceptions_follow_the_network_config() {
        use crate::netconfig::test_config;
        let mut state = State::default();
        assert!(!ban_exceptions(&state), "no config: disabled");
        state.network = Some(test_config(1));
        assert!(!ban_exceptions(&state), "default features: disabled");
        state
            .network
            .as_mut()
            .expect("config")
            .features
            .ban_exceptions = true;
        assert!(ban_exceptions(&state));
    }

    #[test]
    fn casefold_brackets_rfc1459() {
        assert_eq!(casefold_rfc1459("[Foo]"), "{foo}");
        assert_eq!(casefold_rfc1459("{foo}"), "{foo}");
        assert_eq!(casefold_rfc1459("[Foo]"), casefold_rfc1459("{foo}"));
    }

    #[test]
    fn casefold_tilde_caret_and_backslash_pipe() {
        assert_eq!(casefold_rfc1459("~"), "^");
        assert_eq!(casefold_rfc1459("^"), "^");
        assert_eq!(casefold_rfc1459("\\"), "|");
        assert_eq!(casefold_rfc1459("|"), "|");
        assert_eq!(casefold_rfc1459("A~B\\C"), "a^b|c");
        assert_eq!(casefold_rfc1459("a^b|c"), "a^b|c");
    }

    #[test]
    fn casefold_ascii_letters_only() {
        assert_eq!(
            casefold_rfc1459("ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
            "abcdefghijklmnopqrstuvwxyz"
        );
        assert_eq!(casefold_rfc1459("Nick_-09`"), "nick_-09`");
        assert_eq!(casefold_rfc1459(""), "");
    }

    #[test]
    fn casefold_non_ascii_passes_through() {
        assert_eq!(casefold_rfc1459("ÉCOLE"), "École");
        assert_eq!(casefold_rfc1459("Ünïcödé"), "Ünïcödé");
        assert_eq!(casefold_rfc1459("日本[X]"), "日本{x}");
    }

    #[test]
    fn rules_constants() {
        assert_eq!(INITIAL_RULES, 1);
        assert_eq!(SUPPORTED_MAX_RULES, 2);
        assert_eq!(UNRELEASED_MAX_RULES, 3);
        assert_eq!(SERVICE_SILENCE_UNCAPPED_RULES, 3);
        assert_eq!(MAX_HYDRA_STANDBYS, 3);
        assert_eq!(MAX_HYDRA_SESSIONS_PER_ACCOUNT, 5);
        assert_eq!(PARTITION_SETTLE_MS, 2000);
        assert_eq!(MAX_LIST_ENTRIES, 100);
        assert_eq!(MAX_LIST_LENGTH, 4000);
        assert_eq!(LIST_CEILING, 1024);
        assert_eq!(MAX_CHANNEL_NAME_BYTES, 200);
        assert_eq!(DEFAULT_NICKLEN, 12);
        assert_eq!(MAX_NICKLEN, 15);
    }

    #[test]
    fn default_channel_modes_are_empty() {
        let m = DEFAULT_CHANNEL_MODES;
        assert!(!m.no_external && !m.topic_ops);
        assert!(!m.invite_only && !m.moderated && !m.secret && !m.private);
        assert_eq!(m.key, None);
        assert_eq!(m.limit, None);
        assert_eq!(m, ChannelModes::default());
    }

    #[test]
    fn channel_name_length_boundaries() {
        assert!(!valid_channel_name(""));
        assert!(valid_channel_name("#"), "1 byte");
        assert!(valid_channel_name("#a"), "2 bytes");
        let max = format!("#{}", "a".repeat(199));
        assert_eq!(max.len(), 200);
        assert!(valid_channel_name(&max), "200 bytes");
        let over = format!("#{}", "a".repeat(200));
        assert_eq!(over.len(), 201);
        assert!(!valid_channel_name(&over), "201 bytes");
    }

    #[test]
    fn channel_name_length_counts_bytes_not_chars() {
        // 1 + 99 * 2 = 199 bytes, then one more 2-byte char = 201.
        let ok = format!("#{}", "é".repeat(99));
        assert_eq!(ok.len(), 199);
        assert!(valid_channel_name(&ok));
        let over = format!("#{}", "é".repeat(100));
        assert_eq!(over.len(), 201);
        assert!(!valid_channel_name(&over));
    }

    #[test]
    fn channel_name_must_start_with_hash() {
        for name in ["a", "ab", "&local", "+modeless", "!safe", " #a", "a#"] {
            assert!(!valid_channel_name(name), "{name:?}");
        }
        for name in [
            "#", "#a", "##", "#[Foo]", "#日本", "#a-b_c.d", "#a:b", "#a\x7fb",
        ] {
            assert!(valid_channel_name(name), "{name:?}");
        }
    }

    /// ircu2 `strIsIrcCh` (`table_gen.c` `NTL_IRCCH`): every byte 0x21..=0xFF except `,` and 0xA0. Control
    /// characters, space and any UTF-8 character with an 0xA0 byte (U+00A0, `à`) are refused.
    #[test]
    fn channel_name_forbidden_chars() {
        for bad in [
            " ", ",", "\x07", "\0", "\r", "\n", "\t", "\x01", "\x1f", "\u{a0}", "à",
        ] {
            for name in [format!("#a{bad}b"), format!("#{bad}"), format!("#ab{bad}")] {
                assert!(!valid_channel_name(&name), "{name:?}");
            }
        }
        assert!(valid_channel_name("#é\u{ff}"));
    }

    #[test]
    fn mask_matches_table() {
        let cases: &[(&str, bool)] = &[
            ("alice!al@example.org", true),
            ("ALICE!AL@EXAMPLE.ORG", true),
            ("*", true),
            ("*!*@*", true),
            ("*!*@example.org", true),
            ("*!*@*.org", true),
            ("*!*@*.com", false),
            ("alice!*@*", true),
            ("bob!*@*", false),
            ("a?ice!al@example.org", true),
            ("?lice!al@example.org", true),
            ("alice!al@example.or?", true),
            ("alice!al@example.org?", false),
            ("??????!al@example.org", false),
            ("alice!al@example.or", false),
            ("lice!al@example.org", false),
            ("*ice!*", true),
            ("*!al@*", true),
            ("*!xl@*", false),
            ("a*e*!*@*e*e*", true),
            ("**", true),
            ("*?", true),
            ("", false),
        ];
        for (mask, want) in cases {
            assert_eq!(
                mask_matches(mask, "Alice", "al", "example.org"),
                *want,
                "{mask}"
            );
        }
    }

    #[test]
    fn mask_matches_casefolds_rfc1459_both_sides() {
        assert!(mask_matches("{foo}!*@*", "[Foo]", "x", "h"));
        assert!(mask_matches("[FOO]!*@*", "{foo}", "x", "h"));
        assert!(mask_matches("a|b^!*@*", "A\\B~", "x", "h"));
        assert!(mask_matches("*!ID@HOST", "n", "id", "host"));
        assert!(!mask_matches("[foo]!*@*", "(foo)", "x", "h"));
    }

    #[test]
    fn mask_matches_folded_agrees_with_mask_matches() {
        let subject = mask_subject("[Foo]", "ID", "Host.Example");
        assert_eq!(subject, "{foo}!id@host.example");
        for mask in ["{foo}!*@*", "*!id@*.example", "*", "bar!*@*", "?foo}!*@*"] {
            let folded = casefold_rfc1459(mask);
            assert_eq!(
                mask_matches_folded(&folded, &subject),
                mask_matches(mask, "[Foo]", "ID", "Host.Example"),
                "{mask}"
            );
        }
    }

    #[test]
    fn mask_matches_empty_parts() {
        assert!(mask_matches("!@", "", "", ""));
        assert!(mask_matches("*", "", "", ""));
        assert!(!mask_matches("?!@", "", "", ""));
    }

    /// ircu2 `match()` compares bytes: `?` is one byte, so it matches one byte of a multi-byte UTF-8 character.
    #[test]
    fn mask_matches_question_mark_is_one_byte() {
        assert!(!mask_matches("?!i@h", "é", "i", "h"));
        assert!(mask_matches("??!i@h", "é", "i", "h"));
        assert!(mask_matches("日???!i@h", "日本", "i", "h"));
        assert!(!mask_matches("日?!i@h", "日本", "i", "h"));
    }

    /// ircu2 `match()`/`mmatch()`: `\*`, `\?` and `\\` match the literal character; another `\` is literal.
    #[test]
    fn mask_matches_backslash_escapes() {
        let cases: &[(&str, &str, bool)] = &[
            ("a\\*b", "a*b", true),
            ("a\\*b", "axb", false),
            ("a\\*b", "ab", false),
            ("a\\?b", "a?b", true),
            ("a\\?b", "axb", false),
            ("a\\\\b", "a\\b", true),
            ("a\\\\b", "a|b", true),
            ("a\\\\b", "a\\\\b", false),
            ("a\\b", "a\\b", true),
            ("a\\", "a\\", true),
            ("*\\*", "x*", true),
            ("*\\*", "x", false),
            ("\\**", "*abc", true),
            ("\\**", "abc", false),
        ];
        for &(mask, subject, want) in cases {
            assert_eq!(
                mask_matches_casefold(mask, subject),
                want,
                "{mask:?} {subject:?}"
            );
        }
        assert!(mask_matches("a\\*!*@*", "a*", "i", "h"));
        assert!(!mask_matches("a\\*!*@*", "ab", "i", "h"));
    }

    /// A plain recursive matcher over [`mask_elem`]s, the reference for [`glob`].
    fn reference_match(pat: &[MaskElem], subject: &[u8]) -> bool {
        match pat.split_first() {
            None => subject.is_empty(),
            Some((MaskElem::Star, rest)) => {
                (0..=subject.len()).any(|i| reference_match(rest, &subject[i..]))
            }
            Some((MaskElem::One, rest)) => {
                !subject.is_empty() && reference_match(rest, &subject[1..])
            }
            Some((MaskElem::Byte(c), rest)) => subject
                .split_first()
                .is_some_and(|(&b, tail)| casefold_byte(b) == *c && reference_match(rest, tail)),
        }
    }

    fn elems(mask: &str) -> Vec<MaskElem> {
        let mut out = Vec::new();
        let mut i = 0;
        while let Some((e, next)) = mask_elem(mask.as_bytes(), i) {
            out.push(e);
            i = next;
        }
        out
    }

    #[test]
    fn mask_matches_pathological_patterns_terminate_fast() {
        // A naive recursive matcher is exponential on these; the iterative one is bounded by
        // (|pattern| + 1) * (|subject| + 1) steps.
        let long = "a".repeat(10_000);
        let many_stars = format!("{}b", "*".repeat(5_000));
        let star_a = "*a".repeat(200);
        let star_q = "*?".repeat(1_000);
        let cases: [(&str, &str, &str, &str, bool); 5] = [
            ("*a*a*a*a*a*b", &long, &long, &long, false),
            (&star_a, "b", "b", "b", false),
            ("*a*a*a*a*a*", &long, &long, &long, true),
            (&many_stars, &long, &long, &long, false),
            (&star_q, &long, "i", "h", true),
        ];
        for (mask, nick, ident, host, want) in cases {
            assert_eq!(
                mask_matches(mask, nick, ident, host),
                want,
                "{}",
                &mask[..12.min(mask.len())]
            );
            let subject = format!("{nick}!{ident}@{host}");
            let (got, steps) = glob(mask.as_bytes(), subject.as_bytes());
            assert_eq!(got, want);
            assert!(
                steps <= (mask.len() + 1) * (subject.len() + 1),
                "steps {steps}"
            );
        }
        // The classic catastrophic case stays near-linear, not merely polynomial.
        let (got, steps) = glob(b"*a*a*a*a*a*b", long.as_bytes());
        assert!(!got);
        assert!(steps <= 4 * long.len(), "steps {steps}");
    }

    proptest::proptest! {
        /// The iterative matcher agrees with the reference; folding the subject first changes nothing, and neither
        /// does folding a mask without `\`.
        #[test]
        fn mask_matches_casefold_agrees_with_the_reference(
            mask in "[aA*?~^\\[\\]{}\\\\|.é]{0,8}",
            subject in "[aA*?~^\\[\\]{}\\\\|.é]{0,10}",
            any_mask in ".{0,6}",
            any_subject in ".{0,8}",
        ) {
            for (m, s) in [(&mask, &subject), (&any_mask, &any_subject), (&mask, &any_subject)] {
                let got = mask_matches_casefold(m, s);
                proptest::prop_assert_eq!(got, reference_match(&elems(m), s.as_bytes()), "{:?} {:?}", m, s);
                let folded = casefold_rfc1459(s);
                proptest::prop_assert_eq!(mask_matches_casefold(m, &folded), got, "{:?} {:?}", m, s);
                if !m.contains('\\') {
                    proptest::prop_assert_eq!(mask_matches_folded(&casefold_rfc1459(m), &folded), got);
                }
                proptest::prop_assert_eq!(casefold_cow(s).into_owned(), folded);
            }
        }
    }
}
