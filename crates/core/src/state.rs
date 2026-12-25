//! Replicated `State`, `User` and `Channel`, and `State::hash()` (BLAKE3 of the postcard encoding).

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::encoding;
use crate::event::Precedence;
use crate::glines::Glines;
use crate::hlc::Stamp;
use crate::ids::{AttachId, Generation, Incarnation, OriginId, ServerId, SessionId};
use crate::ipmask::IpMask;
use crate::netconfig::{self, ChainEntry, NetConfig};
use crate::oper::OperGrant;
use crate::rules;
use crate::user_index::UserIndex;

/// Encoded in declaration order (postcard has no field names): the canonical encoding behind [`State::hash`],
/// snapshots and merge blobs.
///
/// From [`rules::TLS_FINGERPRINT_RULES`] on, binary formats carry [`State::tls_fingerprints`] after every other
/// field (see the `Serialize` impl): a state below it encodes exactly as builds without fingerprints encode it, so
/// those builds and this one compare state hashes and exchange snapshots, merge blobs and hot-reload blobs on rules
/// 1. Human-readable formats (the admin API's JSON) never carry the fingerprints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self")]
pub struct State {
    /// Starts at `rules::INITIAL_RULES`.
    pub rules_version: u16,
    pub users: BTreeMap<SessionId, User>,
    /// Casefolded nick -> owning session.
    pub nicks: BTreeMap<String, SessionId>,
    pub probes: BTreeSet<(OriginId, u64)>,
    /// Permanent per `OriginId`.
    pub excluded: BTreeMap<OriginId, Exclusion>,
    pub restarted: BTreeMap<ServerId, Incarnation>,
    /// `casefold_rfc1459(name)` -> channel.
    pub channels: BTreeMap<String, Channel>,
    /// The accepted signed network config; `None` until the first one applies.
    pub network: Option<NetConfig>,
    /// Every config `apply` accepted, with its signature and quorum, and every merge of diverged
    /// configs: a DAG in canonical order whose last entry is `network` (`netconfig::verify_chain`).
    /// Lets a state received without its events (a snapshot base) prove its config: see
    /// [`State::validate`].
    pub network_chain: Vec<ChainEntry>,
    /// Genesis input, never changed by `apply` (a `Merge` takes only side states of the same root): the admin key the first network config must
    /// carry (and be signed by) to apply. Every node sets it from its pinned
    /// `NodeConfig::admin_key` ([`State::genesis`]); `None` lets no config apply. A first
    /// config under another key is then a no-op on every node alike, instead of a config each
    /// node would have to refuse on its own.
    pub admin_root: Option<[u8; 32]>,
    /// The servers of this branch after its last `Partition`; `None` until the first one (the whole network). A
    /// `Merge` sets it to the union of the merged sides.
    pub side: Option<BTreeSet<ServerId>>,
    /// Since when each network member outside `side` has been continuously away (stamp of the `Partition`
    /// that left it out). A `Merge` clears the servers of every merged side; the quorum suspends the votes of a
    /// member away for `NetQuorum::suspend_ms` (`netconfig::quorum`).
    pub absent_since: BTreeMap<ServerId, Stamp>,
    /// The channels as they were just before each `Partition` of this branch, oldest first (a stack, one
    /// entry per nested partition). `merge_sides` compares each side's channels with the base of the fork it merges
    /// across (the three-way merge, split-semantics.md Addendum A4) and keeps the older bases.
    pub fork_base: Vec<ForkBase>,
    /// The network's G-lines by [`Gline::key`] (IRCu's global G-lines; ircu3 has no local ones), encoded as the
    /// plain map; [`Glines`] adds a derived lookup index.
    pub glines: Glines,
    /// The network's jupes by [`Jupe::key`].
    pub jupes: BTreeMap<String, Jupe>,
    /// The P10 side of the border (p10-border.md), empty unless one is linked.
    pub p10: crate::p10::P10State,
    /// The network's S-lines by pattern (`crate::sline`), set only by the configured spam filter server.
    pub slines: BTreeMap<String, crate::sline::Sline>,
    /// Servers a `Partition` cut off whose users this branch still holds as **soft** users (split-semantics.md, "Soft
    /// split"), each with the stamp of that `Partition`. A soft user keeps its nick, channels and modes in this state
    /// until a `Netsplit` naming its server removes it, or a `Merge` with its server's side settles it.
    #[serde(default)]
    pub soft_split: BTreeMap<ServerId, Stamp>,
    /// Soft users this branch killed (`KILL`), by session: a tombstone that keeps the kill standing when the user's
    /// own side merges back with a copy of it.
    #[serde(default)]
    pub soft_kills: BTreeMap<SessionId, SoftKill>,
    /// The P10 numnick of every mesh user (every user but the P10 side's own), whether or not a P10 border is
    /// configured: the server it appears on to P10 and its client numeric there (`crate::numnick`). Every gateway
    /// projects the same numnicks from it.
    #[serde(default)]
    pub numnicks: crate::numnick::Numnicks,
    /// Derived from `users`, not replicated or encoded: the users by IP address and by host, for G-line enforcement
    /// ([`UserIndex`]). Equal in every state.
    #[serde(skip)]
    pub user_index: UserIndex,
    /// Not replicated or encoded: the users nick collisions removed on the way to this state, with IRCu's reason
    /// ([`NickKills`]). Equal in every state.
    #[serde(skip)]
    pub nick_kills: NickKills,
    /// The SHA-256 fingerprint of each user's TLS client certificate, 64 lowercase hex digits
    /// ([`rules::valid_tls_fingerprint`], ircu2's `cli_tls_fingerprint`), for the users that have one. Set only under
    /// [`rules::TLS_FINGERPRINT_RULES`] (empty below it), by `UserTlsFingerprint` (which the introducing server sends
    /// just before an introduction, and after a resume or a Hydra promotion onto another certificate) and by a P10
    /// `NICK`'s fingerprint. A user's entry goes with the user; an entry the introduction it was sent for did not
    /// create a user with `+z` is dropped then. Never shown to clients. Every replica holds every fingerprint: a
    /// service member reads them through `ServiceCore::tls_fingerprint`, which alone checks the
    /// `user.tls.fingerprint` scope. Encoded outside the derived fields (the `Serialize` impl).
    #[serde(skip)]
    pub tls_fingerprints: BTreeMap<SessionId, String>,
}

impl Serialize for State {
    /// The derived fields; then, in binary formats and from [`rules::TLS_FINGERPRINT_RULES`] on, the fingerprints, as
    /// a pair `(fields, fingerprints)`. Postcard writes a pair as its two encodings one after the other, so a state's
    /// bytes below that rules version are what a build without fingerprints writes.
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeTuple;
        if serializer.is_human_readable() || !rules::tls_fingerprints(self) {
            return State::serialize(self, serializer);
        }
        struct Fields<'a>(&'a State);
        impl Serialize for Fields<'_> {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                State::serialize(self.0, serializer)
            }
        }
        let mut pair = serializer.serialize_tuple(2)?;
        pair.serialize_element(&Fields(self))?;
        pair.serialize_element(&self.tls_fingerprints)?;
        pair.end()
    }
}

impl<'de> Deserialize<'de> for State {
    /// What [`State`]'s `Serialize` writes: the derived fields (a map in named formats), followed by the fingerprints
    /// when their `rules_version` says the state has them.
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
        if deserializer.is_human_readable() {
            return State::deserialize(deserializer);
        }
        struct Fields;
        impl<'de> DeserializeSeed<'de> for Fields {
            type Value = State;
            fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<State, D::Error> {
                State::deserialize(d)
            }
        }
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = State;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a state")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<State, A::Error> {
                let mut state = seq
                    .next_element_seed(Fields)?
                    .ok_or_else(|| de::Error::invalid_length(0, &self))?;
                if rules::tls_fingerprints(&state) {
                    state.tls_fingerprints = seq
                        .next_element()?
                        .ok_or_else(|| de::Error::invalid_length(1, &self))?;
                }
                Ok(state)
            }
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<State, A::Error> {
                State::deserialize(de::value::MapAccessDeserializer::new(map))
            }
        }
        deserializer.deserialize_tuple(2, V)
    }
}

/// The most recent nick-collision kills applied to a [`State`] (a nick claim in the log, a P10 `NICK`, a `Merge`),
/// each with IRCu's reason (`m_nick.c` 436). The state only says that a user is gone; this record tells the client
/// layer and the P10 border that it was killed and why, so they can show IRCu's `436`, `KILL` and
/// `QUIT :Killed (<server> (<reason>))` instead of a plain quit. It follows the applies that built the state
/// (a rewind restores it with the checkpoint, a reapply records again), is bounded to [`NickKills::CAP`] entries,
/// and takes no part in equality or the encoding: two states with the same replicated fields are equal whatever
/// their records hold.
#[derive(Clone, Default)]
pub struct NickKills {
    entries: std::collections::VecDeque<NickKill>,
    recorded: u64,
}

/// One kill of [`NickKills`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NickKill {
    pub session: SessionId,
    pub reason: crate::merge::KillReason,
    /// A P10 `NICK` decided it: the P10 server applies the same rule on its side, so the border tells it nothing.
    pub at_p10: bool,
}

impl NickKills {
    /// Most entries kept; the oldest go first.
    pub const CAP: usize = 256;

    /// Records that a collision killed `session` for `reason`; `at_p10`: a P10 `NICK` was one of the claims.
    pub fn record(&mut self, session: SessionId, reason: crate::merge::KillReason, at_p10: bool) {
        if self.entries.len() >= Self::CAP {
            self.entries.pop_front();
        }
        self.entries.push_back(NickKill {
            session,
            reason,
            at_p10,
        });
        self.recorded = self.recorded.wrapping_add(1);
    }

    /// The reason of the latest kill of `session` still held.
    pub fn get(&self, session: SessionId) -> Option<&crate::merge::KillReason> {
        self.entries
            .iter()
            .rev()
            .find(|k| k.session == session)
            .map(|k| &k.reason)
    }

    /// The kills held, oldest first.
    pub fn iter(&self) -> impl Iterator<Item = &NickKill> {
        self.entries.iter()
    }

    /// How many kills were ever recorded here (it changes whenever a kill is recorded, so a reader can tell that
    /// something new is held).
    pub fn recorded(&self) -> u64 {
        self.recorded
    }
}

impl PartialEq for NickKills {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for NickKills {}

impl std::fmt::Debug for NickKills {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "NickKills({})", self.entries.len())
    }
}

/// A global G-line, as IRCu's `struct Gline` (ircu2 `include/gline.h`): `user` is `gl_user` (the user mask; the
/// channel mask of a BADCHAN; `$R<mask>` for a realname G-line), `host` is `gl_host` (`None` for BADCHAN and
/// realname), `addr` is `gl_addr`/`gl_bits` when the host is an IP mask (`GLINE_IPMASK`), `active` is `GLINE_ACTIVE`,
/// `badchan`/`realname` are `GLINE_BADCHAN`/`GLINE_REALNAME`. Times are wall milliseconds on event stamps (no
/// `SETTIME`); `lastmod` is the stamp of the event that last set it, which orders versions of a G-line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Gline {
    pub user: String,
    pub host: Option<String>,
    pub reason: String,
    /// `gl_expire`: active until then.
    pub expire_ms: u64,
    /// `gl_lastmod`.
    pub lastmod: Stamp,
    /// `gl_lifetime`: the record is forgotten after then.
    pub lifetime_ms: u64,
    pub addr: Option<IpMask>,
    pub active: bool,
    pub badchan: bool,
    pub realname: bool,
    /// Nick of the operator that set it last.
    pub set_by: String,
}

impl Gline {
    /// The map key: the casefolded mask (`user@host`, or `user` alone for BADCHAN and realname G-lines).
    pub fn key(&self) -> String {
        match &self.host {
            Some(h) => rules::casefold_rfc1459(&format!("{}@{h}", self.user)),
            None => rules::casefold_rfc1459(&self.user),
        }
    }
}

/// A jupe, as IRCu's `struct Jupe` (ircu2 `include/jupe.h`): `active` is `JUPE_ACTIVE`; times as [`Gline`]'s. Jupes
/// are replicated now and take effect at the later P10 border.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Jupe {
    pub server: String,
    pub reason: String,
    pub expire_ms: u64,
    pub lastmod: Stamp,
    pub active: bool,
    /// Nick of the operator that set it last: IRCu's jupe notices name it (`jupe.c` `cli_name(sptr)` under
    /// `HIS_SNOTICES`). Empty when absent from JSON.
    #[serde(default)]
    pub set_by: String,
}

impl Jupe {
    /// The map key: the ASCII-lowercased server name.
    pub fn key(&self) -> String {
        self.server.to_ascii_lowercase()
    }
}

/// A soft user this branch killed ([`State::soft_kills`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftKill {
    /// The killed user's server: the tombstone is settled by the `Merge` that takes this server's side in.
    pub server: ServerId,
    /// The reason the killer gave.
    pub reason: String,
}

/// The channels of a branch just before one of its `Partition`s.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForkBase {
    /// `State::side` before that partition (`None`: the whole network).
    pub before: Option<BTreeSet<ServerId>>,
    /// Every channel then, by folded name.
    pub channels: BTreeMap<String, ChannelBase>,
}

/// What the three-way merge needs of a channel at a fork: its instance (`created`), who held op, and the fields a
/// merge reconciles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelBase {
    pub created: Stamp,
    pub ops: BTreeSet<SessionId>,
    pub modes: ChannelModes,
    pub topic: Option<Topic>,
    pub bans: BTreeMap<String, ListEntry>,
    pub excepts: BTreeMap<String, ListEntry>,
    /// The memberships of the users the `Partition` left soft ([`State::soft_split`]) at this fork: what a merge
    /// compares a side's soft members with to find what that side did to them (a kick, an op or voice change).
    #[serde(default)]
    pub soft_members: BTreeMap<SessionId, Membership>,
}

impl ChannelBase {
    /// The base of `chan` now, without soft members.
    pub fn of(chan: &Channel) -> ChannelBase {
        ChannelBase {
            created: chan.created,
            ops: chan
                .members
                .iter()
                .filter(|(_, m)| m.op)
                .map(|(sid, _)| *sid)
                .collect(),
            modes: chan.modes.clone(),
            topic: chan.topic.clone(),
            bans: chan.bans.clone(),
            excepts: chan.excepts.clone(),
            soft_members: BTreeMap::new(),
        }
    }
}

/// Why [`State::validate`] refused a state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum InvalidState {
    #[error("rules_version above the supported maximum")]
    RulesVersion,
    #[error("nick index and users do not match")]
    NickIndex,
    #[error("channel members and user channels do not mirror each other")]
    ChannelMembership,
    #[error("user of a server outside the network config")]
    NonMemberUser,
    #[error("network config chain does not verify or does not end at the network config")]
    NetworkChain,
    #[error("Hydra session record inconsistent")]
    Hydra,
    #[error("P10 side inconsistent")]
    P10,
    #[error("P10 numnicks and mesh users do not match")]
    Numnicks,
}

impl Default for State {
    fn default() -> Self {
        State {
            rules_version: rules::INITIAL_RULES,
            users: BTreeMap::new(),
            nicks: BTreeMap::new(),
            probes: BTreeSet::new(),
            excluded: BTreeMap::new(),
            restarted: BTreeMap::new(),
            channels: BTreeMap::new(),
            network: None,
            network_chain: Vec::new(),
            admin_root: None,
            side: None,
            absent_since: BTreeMap::new(),
            fork_base: Vec::new(),
            glines: Glines::new(),
            jupes: BTreeMap::new(),
            p10: crate::p10::P10State::default(),
            slines: BTreeMap::new(),
            soft_split: BTreeMap::new(),
            soft_kills: BTreeMap::new(),
            numnicks: Default::default(),
            user_index: UserIndex::default(),
            nick_kills: NickKills::default(),
            tls_fingerprints: BTreeMap::new(),
        }
    }
}

impl State {
    /// Same as `Default`.
    pub fn new() -> State {
        State::default()
    }

    /// The genesis state of a network whose first config must carry `admin_root`.
    pub fn genesis(admin_root: Option<[u8; 32]>) -> State {
        State {
            admin_root,
            ..State::default()
        }
    }

    /// `encoding::canonical_hash(self)`.
    pub fn hash(&self) -> [u8; 32] {
        encoding::canonical_hash(self)
    }

    /// `hex32(&self.hash())`.
    pub fn hash_hex(&self) -> String {
        encoding::hex32(&self.hash())
    }

    /// Checks the invariants `apply` keeps, for a state that did not come from folding events
    /// here (a snapshot base): `rules_version <= SUPPORTED_MAX_RULES`; `nicks` maps exactly the
    /// casefolded nick of every user to it; channel members and `User::channels` mirror each
    /// other; with a network config, every user and every Hydra standby belongs to a member; the
    /// Hydra invariants hold ([`State::hydra_invariants`]); and `network_chain` verifies rooted at the state's own
    /// `admin_root` and ends at `network` ([`State::chain_rooted_at`]). Whether that genesis root is trusted (the node's
    /// pinned key) is the caller's decision.
    pub fn validate(&self) -> Result<(), InvalidState> {
        self.validate_up_to(rules::SUPPORTED_MAX_RULES)
    }

    /// [`State::validate`] with `max_rules` in place of `SUPPORTED_MAX_RULES`: a node running unreleased rules under
    /// its test-only `NodeConfig::allow_unreleased_rules` loads snapshots of a network at those rules, as it applies
    /// their events. Every other check is unchanged.
    pub fn validate_up_to(&self, max_rules: u16) -> Result<(), InvalidState> {
        if self.rules_version > max_rules {
            return Err(InvalidState::RulesVersion);
        }
        let nicks_ok = self.nicks.len() == self.users.len()
            && self
                .users
                .iter()
                .all(|(sid, u)| self.nicks.get(&rules::casefold_rfc1459(&u.nick)) == Some(sid));
        if !nicks_ok {
            return Err(InvalidState::NickIndex);
        }
        let members_ok = self.channels.iter().all(|(key, ch)| {
            ch.members.keys().all(|sid| {
                self.users
                    .get(sid)
                    .is_some_and(|u| u.channels.contains(key))
            })
        });
        let user_channels_ok = self.users.iter().all(|(sid, u)| {
            u.channels.iter().all(|key| {
                self.channels
                    .get(key)
                    .is_some_and(|ch| ch.members.contains_key(sid))
            })
        });
        if !members_ok || !user_channels_ok {
            return Err(InvalidState::ChannelMembership);
        }
        if let Some(net) = &self.network
            && self.users.values().any(|u| {
                net.member(u.owner.server).is_none()
                    || u.hydra.as_ref().is_some_and(|h| {
                        h.standbys
                            .keys()
                            .any(|a| net.member(a.origin.server).is_none())
                    })
            })
        {
            return Err(InvalidState::NonMemberUser);
        }
        self.hydra_invariants()?;
        self.p10_invariants()?;
        if self.chain_rooted_at(self.admin_root) {
            Ok(())
        } else {
            Err(InvalidState::NetworkChain)
        }
    }

    /// The state's genesis root is `root` and its config chain verifies rooted there
    /// (`netconfig::verify_chain_rooted`: every root carries `root`) and ends at `network`. What a state received from
    /// a peer (a snapshot base or loaded state, a Merge's side state) must satisfy, `root` being the network's pinned
    /// admin key, before its config is trusted (split-semantics.md, "Trust in the config chain").
    pub fn chain_rooted_at(&self, root: Option<[u8; 32]>) -> bool {
        self.admin_root == root
            && matches!(
                netconfig::verify_chain_rooted(&self.network_chain, root, self.rules_version),
                Ok(head) if head.as_ref() == self.network.as_ref()
            )
    }

    /// The Hydra invariants `apply` keeps (part of [`State::validate`], callable alone): a Hydra session belongs to a user with an
    /// account; its primary attachment is the owner's (`primary.origin == owner`); it has at most
    /// [`rules::MAX_HYDRA_STANDBYS`] standbys; and at most one attachment per server (so the owner's server holds no
    /// standby and the primary is never also a standby).
    pub fn hydra_invariants(&self) -> Result<(), InvalidState> {
        for u in self.users.values() {
            let Some(h) = &u.hydra else { continue };
            let mut servers = BTreeSet::from([u.owner.server]);
            let ok = u.account.is_some()
                && h.primary.origin == u.owner
                && h.standbys.len() <= rules::MAX_HYDRA_STANDBYS
                && h.standbys.keys().all(|a| servers.insert(a.origin.server));
            if !ok {
                return Err(InvalidState::Hydra);
            }
        }
        Ok(())
    }

    /// The P10 invariants `apply` keeps (part of [`State::validate`]): every P10 user is a user owned by
    /// the P10 side's owner, on a known P10 server, and `numerics` is exactly the reverse of `users`; P10 users and
    /// servers exist only with an owner.
    pub fn p10_invariants(&self) -> Result<(), InvalidState> {
        if !self
            .numnicks
            .consistent(&self.users, |sid| self.p10.user(*sid).is_none())
        {
            return Err(InvalidState::Numnicks);
        }
        let p = &self.p10;
        let users_ok = p.users.iter().all(|(sid, f)| {
            self.users
                .get(sid)
                .is_some_and(|u| Some(u.owner) == p.owner)
                && p.servers.contains_key(&f.server)
                && p.numerics.get(&(f.server, f.numeric)) == Some(sid)
        });
        let owned = p.owner.is_some() || (p.servers.is_empty() && p.users.is_empty());
        if !users_ok || p.numerics.len() != p.users.len() || !owned {
            return Err(InvalidState::P10);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    pub nick: String,
    pub ident: String,
    pub host: String,
    pub owner: OriginId,
    pub generation: Generation,
    /// "" for legacy `UserConnect`.
    pub realname: String,
    /// From SASL, set at `UserRegister`, or once by `UserAccount`. As in ircu, an account once set
    /// is never renamed or cleared; only [`User::account_meta`] changes.
    pub account: Option<String>,
    pub away: Option<String>,
    /// Folded names of the channels this user is a member of (reverse index of
    /// `Channel::members`).
    pub channels: BTreeSet<String>,
    /// User mode `+i` (network-wide, as IRCu): hidden from WHO and NAMES of those who share no
    /// channel, counted as invisible by LUSERS. JSON may omit it (false).
    #[serde(default)]
    pub invisible: bool,
    /// Stamp of the event that gave the user its current nick (registration or nick change):
    /// IRCu's `lastnick`, which decides nick collisions at a merge (`m_nick.c` 446-497). Last
    /// field; JSON may omit it (`Stamp::ZERO`).
    #[serde(default = "zero_stamp")]
    pub nick_ts: Stamp,
    /// The Hydra session record (hydra.md) once `HydraEnable` applied; `None` for every other user. Last
    /// field; JSON may omit it (`None`).
    #[serde(default)]
    pub hydra: Option<HydraSession>,
    /// The client's IP address as text (IRCu's `cli_ip`, replicated to every node); `""` when unknown.
    /// JSON may omit it.
    #[serde(default)]
    pub ip: String,
    /// The replicated user modes beyond `+i`. JSON may omit it (none set).
    #[serde(default)]
    pub umodes: UserModes,
    /// Operator status (`+o`, network-wide) as its grant (the class and an optional narrower
    /// scope; privileges are resolved live from the network config, `rules::oper_authority`), set only by the owner's
    /// server (`UserModeChange::Oper`). JSON may omit it (`None`).
    #[serde(default)]
    pub oper: Option<OperGrant>,
    /// The SILENCE list (masks as given, at most `rules::MAX_SILENCE`). JSON may omit it (empty).
    #[serde(default)]
    pub silence: Vec<String>,
    /// resume.md: the session's resume token and hold, once its client negotiated `undernet.org/resume`;
    /// `None` for every other user. Last field; JSON may omit it (`None`).
    #[serde(default)]
    pub resume: Option<ResumeState>,
    /// User mode `+B`, IRCv3 bot mode (not an IRCu mode): set only while the network config has
    /// `features.bot_mode` on (`UserModeChange::Bot`). Not in `UserModes`, which `UserIntroduce` carries (an event
    /// payload keeps its encoding). Last field; JSON may omit it (false).
    #[serde(default)]
    pub bot: bool,
    /// The account's id and flags (ircu2 `acc_id`/`acc_flags`, `include/struct.h` 91-92), set and updated
    /// by `UserAccount` for the user's account. Not shown to clients. Last field; JSON may omit it (zero).
    #[serde(default)]
    pub account_meta: AccountMeta,
    /// When the user connected, in wall milliseconds: the stamp of the event that introduced it on the mesh, or the
    /// `NICK` timestamp of a P10 introduction (ircu2 carries no other). Nick changes, resumes and Hydra hand-offs
    /// keep it. Last field; JSON may omit it (0: unknown).
    #[serde(default)]
    pub connected_ms: u64,
}

impl User {
    /// The user is shown as an operator (`+o`: IRCu `IsAnOper` as clients and P10 servers see it): an operator grant
    /// ([`User::oper`]) or a pseudo-user's `+o` ([`UserModes::pseudo_oper`]). What an operator may do comes from the
    /// grant alone (`rules::oper_authority`).
    pub fn shows_oper(&self) -> bool {
        self.oper.is_some() || self.umodes.pseudo_oper
    }
}

/// The metadata of a user's account (ircu2's `AC <user> <account> [<id> [<flags>]]`, `m_account.c` 124-186): opaque
/// numbers the account service gives; zero when it gave none.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountMeta {
    /// ircu2 `acc_id`: set with the account or, once, later (a non-zero id never changes).
    pub id: u64,
    /// ircu2 `acc_flags`: replaced by every update that carries flags.
    pub flags: u64,
}

/// A resumable session (resume.md): the hash of its current resume token and, while no connection holds
/// it, the hold.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumeState {
    /// blake3 of the current resume token (the token itself never leaves the server that issued it).
    #[serde(with = "crate::netconfig::key_hex")]
    pub token_hash: [u8; 32],
    /// The connection the token belongs to is on TLS (the TLS-only policy refuses to resume one that is not).
    pub tls: bool,
    /// How long a hold without an explicit deadline (a `Partition` or `ServerRestarted` orphaning the session) lasts.
    pub hold_ms: u64,
    /// The session has no connection and waits for a resume until `Held::until_ms`.
    pub held: Option<Held>,
}

/// A held session (resume.md): zero attachments, a replicated deadline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Held {
    /// Wall-clock deadline: a `ResumeTake` stamped before it may apply, a `ResumeExpire` stamped at or after it.
    pub until_ms: u64,
    /// The QUIT reason shown when the hold expires.
    pub quit: String,
    /// `BRB` set the away message (restored to `prev_away` by a resume).
    pub brb: bool,
    /// The away message `BRB` replaced.
    pub prev_away: Option<String>,
    /// Held by a `Partition` or `ServerRestarted` rather than by its owner (whose server is gone or on another side).
    pub orphan: bool,
}

/// The replicated user modes other than `+i` (`User::invisible`) and the operator grant (`User::oper`), in IRCu's
/// `userModeList` letters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserModes {
    /// `+w`.
    pub wallops: bool,
    /// `+d`: receives no channel messages.
    pub deaf: bool,
    /// `+k`: channel service (cannot be kicked or deopped).
    pub chserv: bool,
    /// `+g`.
    pub debug: bool,
    /// `+R`: private messages only from users with an account.
    pub block_unauth: bool,
    /// `+x`: the host is hidden once the user also has an account (`rules::displayed_host`).
    pub hidden_host: bool,
    /// `+z`: connected over TLS (set at introduction only; there is no `-z`).
    pub tls: bool,
    /// `+I`: idle time hidden.
    pub hide_idle: bool,
    /// `+c`: private messages only from users sharing a channel.
    pub common_chans: bool,
    /// `+o` on a service member's pseudo-user (`ServiceGrant::umodes` lists `o`): shown as an operator everywhere
    /// (WHOIS, WHO, LUSERS, the P10 `N` line) but no operator grant and no privilege; the service's authority is its
    /// grant's scopes. Apply sets it only in a service member's `UserIntroduce`; `-o` clears it. Last field; JSON may
    /// omit it (false).
    #[serde(default)]
    pub pseudo_oper: bool,
}

fn zero_stamp() -> Stamp {
    Stamp::ZERO
}

/// A Hydra session (hydra.md): the user's primary attachment (on `User::owner`'s server, `primary.origin ==
/// owner`) and its passive standbys, at most one attachment per server and [`rules::MAX_HYDRA_STANDBYS`] standbys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HydraSession {
    pub primary: AttachId,
    pub standbys: BTreeMap<AttachId, Standby>,
    /// blake3 of the current attach token (the token itself never leaves the server that issued it).
    #[serde(with = "crate::netconfig::key_hex")]
    pub token_hash: [u8; 32],
    /// The client IP every attachment must come from.
    pub ip: String,
    /// Every server whose standby the owner ever acknowledged (monotone; the `Partition` step of uses
    /// it to tell whether a standby could have been promoted on another side).
    pub acked_servers: BTreeSet<ServerId>,
    /// The session's **domain** `D` (hydra.md "Owner-uplink domain"): the uplinks (hubs) its owner's server declared
    /// in `HydraEnable`, or, after a promotion made while the domain lay wholly on the side, the uplinks the new
    /// owner's standby declared in its `HydraAttach`; otherwise inherited. A `Partition` promotes the session only on a
    /// side holding all of it, a leaf owner's lease needs a confirmation from one of it, and the takeover fence waits
    /// for every hub of the previous domain. Links or hubs added to the config never join it; it loses a hub only when
    /// a network config drops that hub while the branch is whole (or at the `Merge` that makes it whole). Last field;
    /// JSON may omit it (empty: the session never migrates through a `Partition` and needs no lease).
    #[serde(default)]
    pub domain: BTreeSet<ServerId>,
}

/// One standby attachment of a [`HydraSession`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Standby {
    /// The owner acknowledged it in the current generation (`HydraAck`); only then may it be promoted
    /// (`apply_hydra::eligible`). Every promotion clears it.
    pub acked: bool,
    /// Stamp of the `HydraAttach` (or, for a former primary kept by `HydraPromote`, of the promotion).
    pub since: Stamp,
    /// The uplinks the standby's server declared in its `HydraAttach` (hydra.md "Owner-uplink domain"; empty for a
    /// former primary kept by a handoff): the session's next domain if it is promoted while the current domain lies
    /// on the side. Last field; JSON may omit it.
    #[serde(default)]
    pub uplinks: BTreeSet<ServerId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Channel {
    /// Display form from the creating join.
    pub name: String,
    /// Stamp of the creating join; P10 TS = `created.wall_ms / 1000`.
    pub created: Stamp,
    pub members: BTreeMap<SessionId, Membership>,
    pub modes: ChannelModes,
    pub topic: Option<Topic>,
    /// Casefolded mask -> entry.
    pub bans: BTreeMap<String, ListEntry>,
    /// Casefolded mask -> entry.
    pub excepts: BTreeMap<String, ListEntry>,
    pub invites: BTreeSet<SessionId>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Membership {
    pub op: bool,
    pub voice: bool,
    /// Joined under `+D` and not yet revealed (IRCu's `CHFL_DELAYED`). JSON may omit it.
    #[serde(default)]
    pub delayed: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelModes {
    pub invite_only: bool,
    pub moderated: bool,
    pub no_external: bool,
    pub topic_ops: bool,
    pub secret: bool,
    pub private: bool,
    pub key: Option<String>,
    pub limit: Option<u32>,
    /// `+r`: only users with an account may join (IRCu `MODE_REGONLY`). This and the seven flags after it may be
    /// absent from JSON (off).
    #[serde(default)]
    pub reg_only: bool,
    /// `+D`: joins are delayed until the member speaks or gets op/voice (`MODE_DELJOINS`).
    #[serde(default)]
    pub del_joins: bool,
    /// `+R`: registered with a channel service (`MODE_REGISTERED`).
    #[serde(default)]
    pub registered: bool,
    /// `+c`: no colour codes (`MODE_NOCOLOR`).
    #[serde(default)]
    pub no_colour: bool,
    /// `+C`: no CTCP but ACTION (`MODE_NOCTCP`).
    #[serde(default)]
    pub no_ctcp: bool,
    /// `+u`: no part or quit messages (`MODE_NOPARTMSGS`).
    #[serde(default)]
    pub no_part_msgs: bool,
    /// `+M`: only users with an account (or op/voice) may speak (`MODE_MODERATENOREG`).
    #[serde(default)]
    pub moderate_noreg: bool,
    /// `+Z`: only TLS users may join or speak (`MODE_TLSONLY`).
    #[serde(default)]
    pub tls_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Topic {
    pub text: String,
    /// `nick!ident@host`.
    pub set_by: String,
    pub set_at: Stamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListEntry {
    /// Mask as given.
    pub mask: String,
    /// Nick of the setter.
    pub set_by: String,
    pub set_at: Stamp,
}

/// Effective exclusion of an origin. Permanent for that OriginId.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exclusion {
    /// Min cutoff over all effective Excludes applied.
    pub cutoff_seq: u64,
    /// Max to_seq over effective Readmits applied (0 = none).
    pub readmitted_to: u64,
    /// Precedence of the strongest effective Exclude applied.
    pub votes: u16,
    pub lowest_hub: ServerId,
    pub stamp: Stamp,
    /// Emitter of that strongest Exclude.
    pub by: OriginId,
    pub by_seq: u64,
}

impl Exclusion {
    /// `(Reverse(votes), lowest_hub, stamp)` of the strongest effective Exclude applied.
    pub fn precedence(&self) -> Precedence {
        (Reverse(self.votes), self.lowest_hub, self.stamp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netconfig::{NetFeatures, NetLink, NetMember, NetRole, SignedNetConfig};

    fn origin(s: u32, i: u64) -> OriginId {
        OriginId {
            server: ServerId(s),
            incarnation: Incarnation(i),
        }
    }

    fn stamp(wall_ms: u64) -> Stamp {
        Stamp {
            wall_ms,
            counter: 0,
            server: ServerId(1),
            incarnation: Incarnation(5),
        }
    }

    fn sample_channel(member: SessionId) -> Channel {
        Channel {
            name: "#Chan".into(),
            created: stamp(100),
            members: BTreeMap::from([(
                member,
                Membership {
                    op: true,
                    voice: false,
                    delayed: false,
                },
            )]),
            modes: ChannelModes {
                no_external: true,
                topic_ops: true,
                key: Some("k".into()),
                limit: Some(10),
                ..rules::DEFAULT_CHANNEL_MODES
            },
            topic: Some(Topic {
                text: "hello".into(),
                set_by: "Alice!a@h".into(),
                set_at: stamp(101),
            }),
            bans: BTreeMap::from([(
                "*!*@bad".to_string(),
                ListEntry {
                    mask: "*!*@BAD".into(),
                    set_by: "Alice".into(),
                    set_at: stamp(102),
                },
            )]),
            excepts: BTreeMap::from([(
                "*!*@good".to_string(),
                ListEntry {
                    mask: "*!*@good".into(),
                    set_by: "Alice".into(),
                    set_at: stamp(103),
                },
            )]),
            invites: BTreeSet::from([SessionId(0xcd)]),
        }
    }

    fn sample_gline() -> Gline {
        Gline {
            user: "*".into(),
            host: Some("bad.example".into()),
            reason: "spam".into(),
            expire_ms: 5000,
            lastmod: stamp(106),
            lifetime_ms: 9000,
            addr: None,
            active: true,
            badchan: false,
            realname: false,
            set_by: "Alice".into(),
        }
    }

    fn sample() -> State {
        let mut st = State::new();
        let sid = SessionId(0xab);
        st.users.insert(
            sid,
            User {
                nick: "Alice".into(),
                ident: "a".into(),
                host: "h".into(),
                owner: origin(1, 5),
                generation: Generation(0),
                realname: "Alice A".into(),
                account: Some("acct".into()),
                away: Some("lunch".into()),
                channels: BTreeSet::from(["#chan".to_string()]),
                invisible: false,
                nick_ts: stamp(99),
                hydra: Some(sample_hydra()),
                ip: "192.0.2.1".into(),
                umodes: UserModes {
                    hidden_host: true,
                    tls: true,
                    ..UserModes::default()
                },
                oper: Some(crate::oper::OperGrant::Service {
                    class: "oper".into(),
                    scope: None,
                }),
                silence: vec!["*!*@spam".into()],
                resume: Some(ResumeState {
                    token_hash: [7; 32],
                    tls: true,
                    hold_ms: 60_000,
                    held: Some(Held {
                        until_ms: 1_000,
                        quit: "Quit: brb".into(),
                        brb: true,
                        prev_away: None,
                        orphan: false,
                    }),
                }),
                bot: false,
                account_meta: Default::default(),
                connected_ms: 1_700_000_000_000,
            },
        );
        st.nicks.insert("alice".into(), sid);
        st.numnicks.sync(sid, crate::numnick::NumnickHome::Hydra);
        let mut chan = sample_channel(sid);
        chan.modes.reg_only = true;
        chan.modes.tls_only = true;
        if let Some(m) = chan.members.get_mut(&sid) {
            m.delayed = true;
        }
        st.channels.insert("#chan".into(), chan);
        st.glines.insert("*@bad.example".into(), sample_gline());
        st.jupes.insert(
            "juped.example".into(),
            Jupe {
                server: "juped.example".into(),
                reason: "gone".into(),
                expire_ms: 7000,
                lastmod: stamp(107),
                active: true,
                set_by: "Alice".into(),
            },
        );
        st.probes.insert((origin(1, 5), 9));
        st.excluded.insert(
            origin(3, 7),
            Exclusion {
                cutoff_seq: 10,
                readmitted_to: 0,
                votes: 2,
                lowest_hub: ServerId(1),
                stamp: Stamp::ZERO,
                by: origin(1, 5),
                by_seq: 4,
            },
        );
        st.restarted.insert(ServerId(2), Incarnation(8));
        st.network = Some(sample_network());
        // Not a valid chain (see `validated`); only the shape matters here.
        st.network_chain = netconfig::linear_chain(vec![SignedNetConfig {
            config: sample_network(),
            signature: vec![1, 2],
            votes: 3,
        }]);
        st.side = Some(BTreeSet::from([ServerId(1), ServerId(2)]));
        st.absent_since.insert(ServerId(3), stamp(50));
        let mut base = ChannelBase::of(&sample_channel(sid));
        base.soft_members
            .insert(SessionId(0xcd), Membership::default());
        st.fork_base.push(ForkBase {
            before: None,
            channels: BTreeMap::from([("#chan".to_string(), base)]),
        });
        st.soft_split.insert(ServerId(3), stamp(50));
        st.soft_kills.insert(
            SessionId(0xce),
            SoftKill {
                server: ServerId(3),
                reason: "gone".into(),
            },
        );
        st
    }

    /// Primary on the owner `origin(1, 5)`, an acked standby on server 2.
    fn sample_hydra() -> HydraSession {
        HydraSession {
            primary: attach(1, 5, 1),
            standbys: BTreeMap::from([(
                attach(2, 6, 3),
                Standby {
                    acked: true,
                    since: stamp(104),
                    uplinks: Default::default(),
                },
            )]),
            token_hash: [0x77; 32],
            ip: "192.0.2.1".into(),
            acked_servers: BTreeSet::from([ServerId(2)]),
            domain: BTreeSet::from([ServerId(1), ServerId(2)]),
        }
    }

    fn attach(s: u32, i: u64, n: u64) -> AttachId {
        AttachId {
            origin: origin(s, i),
            n,
        }
    }

    fn hydra_mut(s: &mut State) -> &mut HydraSession {
        user_mut(s, SessionId(0xab))
            .hydra
            .as_mut()
            .expect("sample hydra")
    }

    fn sample_network() -> NetConfig {
        NetConfig {
            version: 2,
            name: "net".into(),
            admin_key: [0x5a; 32],
            members: vec![NetMember {
                id: ServerId(1),
                name: "hub1".into(),
                role: NetRole::Hub,
                votes: 1,
                address: Some("hub1:7000".into()),
                cert_sha256: vec!["ab".repeat(32)],
                key_sha256: Vec::new(),
                client_address: None,
            }],
            links: vec![NetLink {
                a: "hub1".into(),
                b: "leaf1".into(),
            }],
            features: NetFeatures::default(),
            limits: Default::default(),
            quorum: Default::default(),
            settings: Default::default(),
            nick_jupes: Vec::new(),
            oper_classes: crate::oper::released_default_oper_classes(),
            p10: None,
            registration_checks: Vec::new(),
            sline: None,
            services: Vec::new(),
        }
    }

    fn net_mut(s: &mut State) -> &mut NetConfig {
        s.network.as_mut().expect("sample network")
    }

    #[test]
    fn new_state_starts_at_initial_rules() {
        let st = State::new();
        assert_eq!(st.rules_version, rules::INITIAL_RULES);
        assert!(st.users.is_empty() && st.nicks.is_empty() && st.probes.is_empty());
        assert!(st.excluded.is_empty() && st.restarted.is_empty());
        assert!(st.channels.is_empty());
        assert!(st.network.is_none());
    }

    #[test]
    fn state_json_shape_matches_admin_contract() {
        let v = serde_json::to_value(sample()).expect("json");
        let sid = "000000000000000000000000000000ab";
        assert_eq!(v["rules_version"], 1);
        assert_eq!(v["users"][sid]["owner"], "1:5");
        assert_eq!(v["users"][sid]["generation"], 0);
        assert_eq!(v["nicks"]["alice"], sid);
        assert_eq!(v["probes"], serde_json::json!([["1:5", 9]]));
        assert_eq!(v["excluded"]["3:7"]["cutoff_seq"], 10);
        assert_eq!(v["excluded"]["3:7"]["by"], "1:5");
        assert_eq!(v["restarted"]["2"], 8);
        assert_eq!(v["network"]["version"], 2);
        assert_eq!(v["network"]["admin_key"], "5a".repeat(32));
        assert_eq!(v["network"]["members"][0]["name"], "hub1");
        assert_eq!(v["network"]["members"][0]["role"], "hub");
        assert_eq!(v["network"]["members"][0]["votes"], 1);
        assert_eq!(v["network"]["links"][0]["b"], "leaf1");
        let link = &v["network_chain"][0]["Signed"]["signed"];
        assert_eq!(
            v["network_chain"][0]["Signed"]["parent"],
            serde_json::Value::Null
        );
        assert_eq!(
            v["network_chain"][0]["Signed"]["quorum"],
            serde_json::Value::Null
        );
        assert_eq!(v["users"][sid]["nick_ts"]["wall_ms"], 99);
        assert_eq!(v["side"], serde_json::json!([1, 2]));
        assert_eq!(v["absent_since"]["3"]["wall_ms"], 50);
        assert_eq!(v["fork_base"][0]["before"], serde_json::Value::Null);
        assert_eq!(
            v["fork_base"][0]["channels"]["#chan"]["ops"],
            serde_json::json!([sid])
        );
        assert_eq!(v["network"]["quorum"]["suspend_ms"], 3_600_000);
        assert_eq!(v["network"]["quorum"]["floor_votes"], 1);
        assert_eq!(link["config"]["version"], 2);
        assert_eq!(link["config"]["admin_key"], "5a".repeat(32));
        assert_eq!(link["signature"], serde_json::json!([1, 2]));
        assert_eq!(link["votes"], 3);
        assert_eq!(v["users"][sid]["realname"], "Alice A");
        assert_eq!(v["users"][sid]["account"], "acct");
        assert_eq!(v["users"][sid]["away"], "lunch");
        assert_eq!(v["users"][sid]["channels"], serde_json::json!(["#chan"]));
        assert_eq!(v["users"][sid]["invisible"], false);
        // JSON of older nodes, without `invisible`, reads as visible.
        let mut old = v["users"][sid].clone();
        old.as_object_mut().expect("user").remove("invisible");
        let back: User = serde_json::from_value(old).expect("decode");
        assert!(!back.invisible);
        let h = &v["users"][sid]["hydra"];
        assert_eq!(h["primary"], "1:5/1");
        assert_eq!(h["standbys"]["2:6/3"]["acked"], true);
        assert_eq!(h["standbys"]["2:6/3"]["since"]["wall_ms"], 104);
        assert_eq!(h["token_hash"], "77".repeat(32));
        assert_eq!(h["ip"], "192.0.2.1");
        assert_eq!(h["acked_servers"], serde_json::json!([2]));
        // JSON of older nodes, without `hydra`, reads as no session.
        let mut old = v["users"][sid].clone();
        old.as_object_mut().expect("user").remove("hydra");
        let back: User = serde_json::from_value(old).expect("decode");
        assert_eq!(back.hydra, None);
        let ch = &v["channels"]["#chan"];
        assert_eq!(ch["name"], "#Chan");
        assert_eq!(ch["created"]["wall_ms"], 100);
        assert_eq!(
            ch["members"][sid],
            serde_json::json!({"op": true, "voice": false, "delayed": true})
        );
        assert_eq!(
            ch["modes"],
            serde_json::json!({
                "invite_only": false, "moderated": false, "no_external": true,
                "topic_ops": true, "secret": false, "private": false,
                "key": "k", "limit": 10, "reg_only": true, "del_joins": false,
                "registered": false, "no_colour": false, "no_ctcp": false,
                "no_part_msgs": false, "moderate_noreg": false, "tls_only": true
            })
        );
        assert_eq!(ch["topic"]["text"], "hello");
        assert_eq!(ch["topic"]["set_by"], "Alice!a@h");
        assert_eq!(ch["topic"]["set_at"]["wall_ms"], 101);
        assert_eq!(ch["bans"]["*!*@bad"]["mask"], "*!*@BAD");
        assert_eq!(ch["bans"]["*!*@bad"]["set_by"], "Alice");
        assert_eq!(ch["excepts"]["*!*@good"]["set_at"]["wall_ms"], 103);
        assert_eq!(
            ch["invites"],
            serde_json::json!(["000000000000000000000000000000cd"])
        );
    }

    #[test]
    fn empty_optionals_serialize_as_null_in_json() {
        let mut st = sample();
        let sid = SessionId(0xab);
        let u = user_mut(&mut st, sid);
        u.account = None;
        u.away = None;
        let ch = chan_mut(&mut st);
        ch.topic = None;
        ch.modes = rules::DEFAULT_CHANNEL_MODES;
        st.network = None;
        let v = serde_json::to_value(&st).expect("json");
        assert_eq!(v["network"], serde_json::Value::Null);
        let sid = "000000000000000000000000000000ab";
        assert_eq!(v["users"][sid]["account"], serde_json::Value::Null);
        assert_eq!(v["users"][sid]["away"], serde_json::Value::Null);
        assert_eq!(v["channels"]["#chan"]["topic"], serde_json::Value::Null);
        assert_eq!(
            v["channels"]["#chan"]["modes"]["key"],
            serde_json::Value::Null
        );
        assert_eq!(
            v["channels"]["#chan"]["modes"]["limit"],
            serde_json::Value::Null
        );
        let json = serde_json::to_string(&st).expect("json");
        assert_eq!(serde_json::from_str::<State>(&json).ok(), Some(st.clone()));
        let bytes = crate::encoding::encode(&st);
        assert_eq!(crate::encoding::decode::<State>(&bytes), Ok(st));
    }

    #[test]
    fn channel_types_postcard_roundtrip() {
        let ch = sample_channel(SessionId(1));
        let bytes = crate::encoding::encode(&ch);
        assert_eq!(crate::encoding::decode::<Channel>(&bytes), Ok(ch));
        assert_eq!(crate::encoding::encode(&Membership::default()), [0, 0, 0]);
        // Six flags, key, limit, then the eight flags after `+p`.
        assert_eq!(crate::encoding::encode(&ChannelModes::default()), [0; 16]);
        assert_eq!(crate::encoding::encode(&UserModes::default()), [0; 10]);
    }

    #[test]
    fn resume_json_shape() {
        let v = serde_json::to_value(sample()).expect("json");
        let r = &v["users"]["000000000000000000000000000000ab"]["resume"];
        assert_eq!(r["token_hash"], "07".repeat(32));
        assert_eq!(r["tls"], true);
        assert_eq!(r["hold_ms"], 60_000);
        assert_eq!(r["held"]["until_ms"], 1_000);
        assert_eq!(r["held"]["quit"], "Quit: brb");
        assert_eq!(r["held"]["brb"], true);
        assert_eq!(r["held"]["orphan"], false);
    }

    #[test]
    fn user_channel_and_ban_json_shape() {
        let v = serde_json::to_value(sample()).expect("json");
        let u = &v["users"]["000000000000000000000000000000ab"];
        assert_eq!(u["ip"], "192.0.2.1");
        assert_eq!(u["umodes"]["hidden_host"], true);
        assert_eq!(u["umodes"]["tls"], true);
        assert_eq!(u["umodes"]["wallops"], false);
        assert_eq!(
            u["oper"],
            serde_json::json!({"Service": {"class": "oper", "scope": null}}),
            "the grant; privileges are resolved live"
        );
        assert_eq!(u["silence"], serde_json::json!(["*!*@spam"]));
        let ch = &v["channels"]["#chan"];
        assert_eq!(ch["modes"]["reg_only"], true);
        assert_eq!(ch["modes"]["tls_only"], true);
        assert_eq!(
            ch["members"]["000000000000000000000000000000ab"]["delayed"],
            true
        );
        let g = &v["glines"]["*@bad.example"];
        assert_eq!(g["user"], "*");
        assert_eq!(g["host"], "bad.example");
        assert_eq!(g["expire_ms"], 5000);
        assert_eq!(g["active"], true);
        assert_eq!(v["jupes"]["juped.example"]["reason"], "gone");
        assert_eq!(v["jupes"]["juped.example"]["set_by"], "Alice");
    }

    #[test]
    fn state_json_and_postcard_roundtrip() {
        let st = sample();
        let json = serde_json::to_string(&st).expect("json");
        assert_eq!(serde_json::from_str::<State>(&json).ok(), Some(st.clone()));
        let bytes = crate::encoding::encode(&st);
        assert_eq!(crate::encoding::decode::<State>(&bytes), Ok(st));
    }

    /// Postcard of the empty state: rules_version 1 as varint, then six empty collections
    /// (length varint 0 each), then `network: None` (0x00), then the empty `network_chain`, then
    /// `admin_root: None` (0x00), then `side: None` (0x00), the empty `absent_since`, the
    /// empty `fork_base`, the empty `glines` and `jupes`, the empty P10 side (`owner: None`, no
    /// servers, no users, no `previous_gateways`), the empty `slines`, `soft_split`, `soft_kills` and `numnicks`.
    const EMPTY_STATE_BYTES: [u8; 23] = [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    /// blake3 of `EMPTY_STATE_BYTES`, frozen.
    const EMPTY_STATE_HASH: &str =
        "6c5fea4d30ace91facfe5b0885e075b0dc16e862db8b52a2fe5b13cefac252d6";

    #[test]
    fn empty_state_encoding_is_frozen() {
        assert_eq!(crate::encoding::encode(&State::new()), EMPTY_STATE_BYTES);
    }

    #[test]
    fn genesis_sets_only_the_admin_root() {
        let st = State::genesis(Some([3; 32]));
        assert_eq!(st.admin_root, Some([3; 32]));
        assert_eq!(
            State {
                admin_root: None,
                ..st
            },
            State::new()
        );
        assert_eq!(State::genesis(None), State::new());
    }

    /// A P10 side with one server, one user and the handoff fences of two gateways, for the encoding tests.
    fn sample_p10() -> crate::p10::P10State {
        use crate::p10::{ClientNumeric, ForeignServer, ForeignUser, ServerFlags, ServerNumeric};
        let mut p = crate::p10::P10State {
            owner: Some(OriginId {
                server: ServerId(1),
                incarnation: Incarnation(7),
            }),
            previous_gateways: BTreeMap::from([
                (ServerId(4), (Incarnation(3), stamp(2500))),
                (ServerId(6), (Incarnation(5), stamp(2600))),
            ]),
            ..Default::default()
        };
        p.servers.insert(
            ServerNumeric(3),
            ForeignServer {
                name: "leaf.example.net".into(),
                uplink: ServerNumeric(5),
                hops: 1,
                start_ts: 10,
                link_ts: 11,
                protocol: 10,
                bursting: true,
                flags: ServerFlags::default(),
                description: "a leaf".into(),
            },
        );
        p.insert_user(
            SessionId(9),
            ForeignUser {
                server: ServerNumeric(3),
                numeric: ClientNumeric(42),
            },
        );
        p
    }

    /// A state with a P10 side round-trips through postcard, JSON and MessagePack with named fields (the handover
    /// codec, `rmp_serde::to_vec_named`).
    #[test]
    fn p10_roundtrips() {
        let at = State {
            p10: sample_p10(),
            ..sample()
        };
        let bytes = crate::encoding::encode(&at);
        assert_eq!(crate::encoding::decode::<State>(&bytes), Ok(at.clone()));
        let json = serde_json::to_value(&at).expect("json");
        assert_eq!(json["p10"]["users"].as_object().map(|m| m.len()), Some(1));
        assert_eq!(serde_json::from_value::<State>(json).ok(), Some(at.clone()));
        let bytes = rmp_serde::to_vec_named(&at).expect("encode");
        assert_eq!(rmp_serde::from_slice::<State>(&bytes).ok(), Some(at));
    }

    /// `sample()` with a G-line on an IP mask, account metadata, a P10 side and an S-line: every field of the state
    /// (Hydra session, resume hold, umodes, operator grant, silence, G-lines, jupes, channel flags, P10, S-lines) set.
    fn sample_frozen() -> State {
        let mut st = sample();
        user_mut(&mut st, SessionId(0xab)).account_meta = AccountMeta { id: 42, flags: 7 };
        let ip = Gline {
            user: "*".into(),
            host: Some("192.0.2.0/24".into()),
            addr: crate::ipmask::ipmask_parse("192.0.2.0/24").map(|(m, _)| m),
            ..sample_gline()
        };
        assert!(ip.addr.is_some());
        st.glines.insert(ip.key(), ip);
        st.p10 = sample_p10();
        let sline = crate::sline::Sline {
            pattern: "^spam".into(),
            active: true,
            lastmod: stamp(3000),
            expire: 0,
            types: crate::sline::SlineTypes::ALL,
            set_by: "spam.example.net".into(),
        };
        st.slines.insert(sline.pattern.clone(), sline);
        st
    }

    /// Golden files of the frozen state encodings, under `tests/fixtures/`.
    fn state_fixture(name: &str) -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name)
    }

    /// blake3 of the postcard of `sample_frozen()`, frozen (the state hash nodes compare).
    const FROZEN_STATE_HASH: &str =
        "a838c358a8c161fdca141f4e29d930b69bc70a414c8e858fa6a33c88275dfd79";

    /// The state encodings are frozen: the postcard (snapshots, the state hash) and the named MessagePack (hot-reload
    /// handover) of `sample_frozen()` equal the golden files, and the golden files decode to it. Nodes of different
    /// builds compare state hashes and exchange snapshots, so a change to an encoded field needs a new rules version
    /// (`rules::UNRELEASED_MAX_RULES`), not an edit here.
    #[test]
    fn state_encodings_are_frozen() {
        let st = sample_frozen();
        let postcard = std::fs::read(state_fixture("state.postcard"))
            .expect("fixture (regenerate with --ignored write_state_fixtures)");
        assert_eq!(crate::encoding::encode(&st), postcard, "postcard changed");
        assert_eq!(
            crate::encoding::decode::<State>(&postcard).as_ref(),
            Ok(&st)
        );
        assert_eq!(st.hash_hex(), FROZEN_STATE_HASH);
        let named = std::fs::read(state_fixture("state.msgpack")).expect("fixture");
        assert_eq!(
            rmp_serde::to_vec_named(&st).expect("encode"),
            named,
            "msgpack changed"
        );
        assert_eq!(rmp_serde::from_slice::<State>(&named).ok(), Some(st));
    }

    /// Writes the golden files of `state_encodings_are_frozen`. Only for a deliberate new format.
    #[test]
    #[ignore = "writes the golden fixtures"]
    fn write_state_fixtures() {
        let st = sample_frozen();
        std::fs::create_dir_all(state_fixture("")).expect("dir");
        std::fs::write(
            state_fixture("state.postcard"),
            crate::encoding::encode(&st),
        )
        .expect("write");
        std::fs::write(
            state_fixture("state.msgpack"),
            rmp_serde::to_vec_named(&st).expect("encode"),
        )
        .expect("write");
        println!("hash {}", st.hash_hex());
    }

    #[test]
    fn empty_state_hash_known_answer() {
        let direct = blake3::hash(&EMPTY_STATE_BYTES);
        assert_eq!(State::new().hash(), *direct.as_bytes());
        assert_eq!(direct.to_hex().as_str(), EMPTY_STATE_HASH);
        assert_eq!(State::new().hash_hex(), EMPTY_STATE_HASH);
    }

    #[test]
    fn hash_hex_is_64_lowercase_hex_of_hash() {
        let st = sample();
        let hex = st.hash_hex();
        assert_eq!(hex.len(), 64);
        assert!(hex.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')));
        assert_eq!(hex, blake3::Hash::from(st.hash()).to_hex().as_str());
    }

    #[test]
    fn hash_is_stable_across_clones() {
        assert_eq!(sample().hash(), sample().clone().hash());
    }

    #[test]
    fn hash_changes_with_rules_version() {
        let a = State::new();
        let mut b = State::new();
        b.rules_version = 2;
        assert_ne!(a.hash(), b.hash());
        let mut c = sample();
        let before = c.hash();
        c.rules_version = 2;
        assert_ne!(before, c.hash());
    }

    #[test]
    fn hash_differs_on_any_single_field_change() {
        let sid = SessionId(0xab);
        let ex = origin(3, 7);
        type Mutation = Box<dyn Fn(&mut State)>;
        let mutations: Vec<(&str, Mutation)> = vec![
            ("rules_version", Box::new(|s| s.rules_version = 2)),
            (
                "user.nick",
                Box::new(move |s| user_mut(s, sid).nick = "alice".into()),
            ),
            (
                "user.ident",
                Box::new(move |s| user_mut(s, sid).ident = "b".into()),
            ),
            (
                "user.host",
                Box::new(move |s| user_mut(s, sid).host = "h2".into()),
            ),
            (
                "user.owner",
                Box::new(move |s| user_mut(s, sid).owner = origin(1, 6)),
            ),
            (
                "user.generation",
                Box::new(move |s| user_mut(s, sid).generation = Generation(1)),
            ),
            (
                "user.realname",
                Box::new(move |s| user_mut(s, sid).realname = "Alice B".into()),
            ),
            (
                "user.realname.empty",
                Box::new(move |s| user_mut(s, sid).realname = String::new()),
            ),
            (
                "user.account",
                Box::new(move |s| user_mut(s, sid).account = Some("acct2".into())),
            ),
            (
                "user.account.none",
                Box::new(move |s| user_mut(s, sid).account = None),
            ),
            (
                "user.away",
                Box::new(move |s| user_mut(s, sid).away = Some("dinner".into())),
            ),
            (
                "user.away.none",
                Box::new(move |s| user_mut(s, sid).away = None),
            ),
            (
                "user.invisible",
                Box::new(move |s| user_mut(s, sid).invisible = true),
            ),
            (
                "user.channels.insert",
                Box::new(move |s| {
                    user_mut(s, sid).channels.insert("#other".into());
                }),
            ),
            (
                "user.channels.clear",
                Box::new(move |s| user_mut(s, sid).channels.clear()),
            ),
            (
                "channel.name",
                Box::new(|s| chan_mut(s).name = "#chan".into()),
            ),
            (
                "channel.created",
                Box::new(|s| chan_mut(s).created = stamp(99)),
            ),
            (
                "channel.members.op",
                Box::new(move |s| {
                    if let Some(m) = chan_mut(s).members.get_mut(&sid) {
                        m.op = false;
                    }
                }),
            ),
            (
                "channel.members.voice",
                Box::new(move |s| {
                    if let Some(m) = chan_mut(s).members.get_mut(&sid) {
                        m.voice = true;
                    }
                }),
            ),
            (
                "channel.members.insert",
                Box::new(|s| {
                    chan_mut(s)
                        .members
                        .insert(SessionId(0xcd), Membership::default());
                }),
            ),
            (
                "channel.modes.invite_only",
                Box::new(|s| chan_mut(s).modes.invite_only = true),
            ),
            (
                "channel.modes.moderated",
                Box::new(|s| chan_mut(s).modes.moderated = true),
            ),
            (
                "channel.modes.no_external",
                Box::new(|s| chan_mut(s).modes.no_external = false),
            ),
            (
                "channel.modes.topic_ops",
                Box::new(|s| chan_mut(s).modes.topic_ops = false),
            ),
            (
                "channel.modes.secret",
                Box::new(|s| chan_mut(s).modes.secret = true),
            ),
            (
                "channel.modes.private",
                Box::new(|s| chan_mut(s).modes.private = true),
            ),
            (
                "channel.modes.key",
                Box::new(|s| chan_mut(s).modes.key = Some("k2".into())),
            ),
            (
                "channel.modes.key.none",
                Box::new(|s| chan_mut(s).modes.key = None),
            ),
            (
                "channel.modes.limit",
                Box::new(|s| chan_mut(s).modes.limit = Some(11)),
            ),
            (
                "channel.modes.limit.none",
                Box::new(|s| chan_mut(s).modes.limit = None),
            ),
            ("channel.topic.none", Box::new(|s| chan_mut(s).topic = None)),
            (
                "channel.topic.text",
                Box::new(|s| topic_mut(s).text = "bye".into()),
            ),
            (
                "channel.topic.set_by",
                Box::new(|s| topic_mut(s).set_by = "Bob!b@h".into()),
            ),
            (
                "channel.topic.set_at",
                Box::new(|s| topic_mut(s).set_at = stamp(200)),
            ),
            (
                "channel.bans.mask",
                Box::new(|s| ban_mut(s).mask = "*!*@bad".into()),
            ),
            (
                "channel.bans.set_by",
                Box::new(|s| ban_mut(s).set_by = "Bob".into()),
            ),
            (
                "channel.bans.set_at",
                Box::new(|s| ban_mut(s).set_at = stamp(300)),
            ),
            (
                "channel.bans.key",
                Box::new(|s| {
                    let ch = chan_mut(s);
                    if let Some(e) = ch.bans.remove("*!*@bad") {
                        ch.bans.insert("*!*@bae".into(), e);
                    }
                }),
            ),
            (
                "channel.excepts.mask",
                Box::new(|s| {
                    if let Some(e) = chan_mut(s).excepts.get_mut("*!*@good") {
                        e.mask = "*!*@GOOD".into();
                    }
                }),
            ),
            (
                "channel.excepts.insert",
                Box::new(|s| {
                    let e = ban_mut(s).clone();
                    chan_mut(s).excepts.insert("*!*@bad".into(), e);
                }),
            ),
            (
                "channel.invites",
                Box::new(|s| {
                    chan_mut(s).invites.insert(SessionId(0xce));
                }),
            ),
            (
                "channel.invites.clear",
                Box::new(|s| chan_mut(s).invites.clear()),
            ),
            (
                "channels.key",
                Box::new(|s| {
                    if let Some(c) = s.channels.remove("#chan") {
                        s.channels.insert("#chao".into(), c);
                    }
                }),
            ),
            (
                "channels.insert",
                Box::new(|s| {
                    let c = sample_channel(SessionId(0xab));
                    s.channels.insert("#zzz".into(), c);
                }),
            ),
            ("channels.clear", Box::new(|s| s.channels.clear())),
            (
                "users.insert",
                Box::new(|s| {
                    s.users.insert(
                        SessionId(1),
                        User {
                            nick: "x".into(),
                            ident: "x".into(),
                            host: "x".into(),
                            owner: origin(1, 5),
                            generation: Generation(0),
                            realname: String::new(),
                            account: None,
                            away: None,
                            channels: BTreeSet::new(),
                            invisible: false,
                            nick_ts: Stamp::ZERO,
                            hydra: None,
                            ip: String::new(),
                            umodes: Default::default(),
                            oper: None,
                            silence: Vec::new(),
                            resume: None,
                            bot: false,
                            account_meta: Default::default(),
                            connected_ms: 0,
                        },
                    );
                }),
            ),
            (
                "nicks.key",
                Box::new(move |s| {
                    s.nicks.remove("alice");
                    s.nicks.insert("alicf".into(), sid);
                }),
            ),
            (
                "nicks.value",
                Box::new(|s| {
                    s.nicks.insert("alice".into(), SessionId(0xac));
                }),
            ),
            (
                "probes",
                Box::new(|s| {
                    s.probes.insert((origin(1, 5), 10));
                }),
            ),
            (
                "excluded.cutoff_seq",
                Box::new(move |s| excl_mut(s, ex).cutoff_seq = 9),
            ),
            (
                "excluded.readmitted_to",
                Box::new(move |s| excl_mut(s, ex).readmitted_to = 1),
            ),
            (
                "excluded.votes",
                Box::new(move |s| excl_mut(s, ex).votes = 3),
            ),
            (
                "excluded.lowest_hub",
                Box::new(move |s| excl_mut(s, ex).lowest_hub = ServerId(2)),
            ),
            (
                "excluded.stamp",
                Box::new(move |s| {
                    excl_mut(s, ex).stamp = Stamp {
                        wall_ms: 1,
                        ..Stamp::ZERO
                    }
                }),
            ),
            (
                "excluded.by",
                Box::new(move |s| excl_mut(s, ex).by = origin(1, 6)),
            ),
            (
                "excluded.by_seq",
                Box::new(move |s| excl_mut(s, ex).by_seq = 5),
            ),
            (
                "excluded.key",
                Box::new(move |s| {
                    if let Some(e) = s.excluded.remove(&ex) {
                        s.excluded.insert(origin(3, 8), e);
                    }
                }),
            ),
            (
                "restarted",
                Box::new(|s| {
                    s.restarted.insert(ServerId(2), Incarnation(9));
                }),
            ),
            (
                "restarted.insert",
                Box::new(|s| {
                    s.restarted.insert(ServerId(4), Incarnation(1));
                }),
            ),
            ("network.none", Box::new(|s| s.network = None)),
            ("network.version", Box::new(|s| net_mut(s).version = 3)),
            (
                "network.name",
                Box::new(|s| net_mut(s).name = "net2".into()),
            ),
            (
                "network.admin_key",
                Box::new(|s| net_mut(s).admin_key[31] = 0),
            ),
            (
                "network.members.votes",
                Box::new(|s| net_mut(s).members[0].votes = 2),
            ),
            (
                "network.members.role",
                Box::new(|s| net_mut(s).members[0].role = NetRole::Leaf),
            ),
            (
                "network.members.address",
                Box::new(|s| net_mut(s).members[0].address = Some("x:1".into())),
            ),
            (
                "network.members.cert",
                Box::new(|s| net_mut(s).members[0].cert_sha256 = vec!["cd".repeat(32)]),
            ),
            (
                "network.members.clear",
                Box::new(|s| net_mut(s).members.clear()),
            ),
            (
                "network.links.clear",
                Box::new(|s| net_mut(s).links.clear()),
            ),
            (
                "network_chain.signature",
                Box::new(|s| signed_mut(s, 0).signature = vec![1, 3]),
            ),
            (
                "network_chain.votes",
                Box::new(|s| signed_mut(s, 0).votes = 2),
            ),
            ("network_chain.clear", Box::new(|s| s.network_chain.clear())),
            ("admin_root", Box::new(|s| s.admin_root = Some([7; 32]))),
            (
                "user.nick_ts",
                Box::new(move |s| user_mut(s, sid).nick_ts = stamp(98)),
            ),
            (
                "network.quorum.suspend_ms",
                Box::new(|s| net_mut(s).quorum.suspend_ms += 1),
            ),
            (
                "network.quorum.floor_votes",
                Box::new(|s| net_mut(s).quorum.floor_votes = 2),
            ),
            ("side.none", Box::new(|s| s.side = None)),
            (
                "side.insert",
                Box::new(|s| {
                    if let Some(side) = s.side.as_mut() {
                        side.insert(ServerId(4));
                    }
                }),
            ),
            (
                "absent_since.stamp",
                Box::new(|s| {
                    s.absent_since.insert(ServerId(3), stamp(51));
                }),
            ),
            (
                "absent_since.key",
                Box::new(|s| {
                    s.absent_since.remove(&ServerId(3));
                    s.absent_since.insert(ServerId(4), stamp(50));
                }),
            ),
            (
                "fork_base.before",
                Box::new(|s| s.fork_base[0].before = Some(BTreeSet::new())),
            ),
            (
                "fork_base.channel.ops",
                Box::new(|s| {
                    if let Some(b) = s.fork_base[0].channels.get_mut("#chan") {
                        b.ops.clear();
                    }
                }),
            ),
            (
                "fork_base.channel.topic",
                Box::new(|s| {
                    if let Some(b) = s.fork_base[0].channels.get_mut("#chan") {
                        b.topic = None;
                    }
                }),
            ),
            (
                "fork_base.channel.soft_members",
                Box::new(|s| {
                    if let Some(b) = s.fork_base[0].channels.get_mut("#chan") {
                        b.soft_members.clear();
                    }
                }),
            ),
            ("fork_base.clear", Box::new(|s| s.fork_base.clear())),
            (
                "soft_split.stamp",
                Box::new(|s| {
                    s.soft_split.insert(ServerId(3), stamp(51));
                }),
            ),
            ("soft_split.clear", Box::new(|s| s.soft_split.clear())),
            (
                "soft_kills.reason",
                Box::new(|s| {
                    if let Some(k) = s.soft_kills.get_mut(&SessionId(0xce)) {
                        k.reason = "other".into();
                    }
                }),
            ),
            ("soft_kills.clear", Box::new(|s| s.soft_kills.clear())),
            (
                "numnicks.home",
                Box::new(|s| {
                    s.numnicks.sync(
                        SessionId(0xab),
                        crate::numnick::NumnickHome::Member(ServerId(1)),
                    );
                }),
            ),
            (
                "network_chain.parent",
                Box::new(|s| {
                    if let Some(ChainEntry::Signed { parent, .. }) = s.network_chain.get_mut(0) {
                        *parent = Some(netconfig::EntryId([1; 32]));
                    }
                }),
            ),
            (
                "network_chain.quorum",
                Box::new(|s| {
                    if let Some(ChainEntry::Signed { quorum, .. }) = s.network_chain.get_mut(0) {
                        *quorum = Some(netconfig::QuorumProof {
                            side: BTreeSet::new(),
                            side_votes: 0,
                            eff_total: 0,
                        });
                    }
                }),
            ),
            (
                "user.hydra.none",
                Box::new(move |s| user_mut(s, sid).hydra = None),
            ),
            (
                "user.hydra.primary",
                Box::new(|s| hydra_mut(s).primary = attach(1, 5, 2)),
            ),
            (
                "user.hydra.standbys.key",
                Box::new(|s| {
                    let h = hydra_mut(s);
                    if let Some(sb) = h.standbys.remove(&attach(2, 6, 3)) {
                        h.standbys.insert(attach(2, 6, 4), sb);
                    }
                }),
            ),
            (
                "user.hydra.standbys.acked",
                Box::new(|s| {
                    if let Some(sb) = hydra_mut(s).standbys.get_mut(&attach(2, 6, 3)) {
                        sb.acked = false;
                    }
                }),
            ),
            (
                "user.hydra.standbys.since",
                Box::new(|s| {
                    if let Some(sb) = hydra_mut(s).standbys.get_mut(&attach(2, 6, 3)) {
                        sb.since = stamp(105);
                    }
                }),
            ),
            (
                "user.hydra.token_hash",
                Box::new(|s| hydra_mut(s).token_hash[0] = 0),
            ),
            (
                "user.hydra.ip",
                Box::new(|s| hydra_mut(s).ip = "192.0.2.2".into()),
            ),
            (
                "user.hydra.acked_servers",
                Box::new(|s| {
                    hydra_mut(s).acked_servers.insert(ServerId(3));
                }),
            ),
            (
                "user.ip",
                Box::new(move |s| user_mut(s, sid).ip = "192.0.2.2".into()),
            ),
            (
                "user.umodes.wallops",
                Box::new(move |s| user_mut(s, sid).umodes.wallops = true),
            ),
            (
                "user.umodes.deaf",
                Box::new(move |s| user_mut(s, sid).umodes.deaf = true),
            ),
            (
                "user.umodes.chserv",
                Box::new(move |s| user_mut(s, sid).umodes.chserv = true),
            ),
            (
                "user.umodes.debug",
                Box::new(move |s| user_mut(s, sid).umodes.debug = true),
            ),
            (
                "user.umodes.block_unauth",
                Box::new(move |s| user_mut(s, sid).umodes.block_unauth = true),
            ),
            (
                "user.umodes.hidden_host",
                Box::new(move |s| user_mut(s, sid).umodes.hidden_host = false),
            ),
            (
                "user.umodes.tls",
                Box::new(move |s| user_mut(s, sid).umodes.tls = false),
            ),
            (
                "user.umodes.hide_idle",
                Box::new(move |s| user_mut(s, sid).umodes.hide_idle = true),
            ),
            (
                "user.umodes.common_chans",
                Box::new(move |s| user_mut(s, sid).umodes.common_chans = true),
            ),
            (
                "user.oper.none",
                Box::new(move |s| user_mut(s, sid).oper = None),
            ),
            (
                "user.oper.class",
                Box::new(move |s| {
                    if let Some(crate::oper::OperGrant::Service { class, .. }) =
                        user_mut(s, sid).oper.as_mut()
                    {
                        class.push('x');
                    }
                }),
            ),
            (
                "user.oper.scope",
                Box::new(move |s| {
                    if let Some(crate::oper::OperGrant::Service { scope, .. }) =
                        user_mut(s, sid).oper.as_mut()
                    {
                        *scope = Some(crate::oper::OperScope::Network);
                    }
                }),
            ),
            (
                "user.silence",
                Box::new(move |s| user_mut(s, sid).silence.push("*!*@more".into())),
            ),
            (
                "user.account_meta.id",
                Box::new(move |s| user_mut(s, sid).account_meta.id = 42),
            ),
            (
                "user.account_meta.flags",
                Box::new(move |s| user_mut(s, sid).account_meta.flags = 7),
            ),
            (
                "user.resume.token_hash",
                Box::new(move |s| {
                    if let Some(r) = user_mut(s, sid).resume.as_mut() {
                        r.token_hash[0] ^= 1;
                    }
                }),
            ),
            (
                "user.resume.held",
                Box::new(move |s| {
                    if let Some(r) = user_mut(s, sid).resume.as_mut() {
                        r.held = None;
                    }
                }),
            ),
            (
                "channel.members.delayed",
                Box::new(move |s| {
                    if let Some(m) = chan_mut(s).members.get_mut(&sid) {
                        m.delayed = false;
                    }
                }),
            ),
            (
                "channel.modes.reg_only",
                Box::new(|s| chan_mut(s).modes.reg_only = false),
            ),
            (
                "channel.modes.del_joins",
                Box::new(|s| chan_mut(s).modes.del_joins = true),
            ),
            (
                "channel.modes.registered",
                Box::new(|s| chan_mut(s).modes.registered = true),
            ),
            (
                "channel.modes.no_colour",
                Box::new(|s| chan_mut(s).modes.no_colour = true),
            ),
            (
                "channel.modes.no_ctcp",
                Box::new(|s| chan_mut(s).modes.no_ctcp = true),
            ),
            (
                "channel.modes.no_part_msgs",
                Box::new(|s| chan_mut(s).modes.no_part_msgs = true),
            ),
            (
                "channel.modes.moderate_noreg",
                Box::new(|s| chan_mut(s).modes.moderate_noreg = true),
            ),
            (
                "channel.modes.tls_only",
                Box::new(|s| chan_mut(s).modes.tls_only = false),
            ),
            ("glines.clear", Box::new(|s| s.glines.clear())),
            (
                "glines.reason",
                Box::new(|s| gline_mut(s).reason = "other".into()),
            ),
            (
                "glines.expire_ms",
                Box::new(|s| gline_mut(s).expire_ms += 1),
            ),
            (
                "glines.lastmod",
                Box::new(|s| gline_mut(s).lastmod = stamp(108)),
            ),
            (
                "glines.lifetime_ms",
                Box::new(|s| gline_mut(s).lifetime_ms += 1),
            ),
            ("glines.active", Box::new(|s| gline_mut(s).active = false)),
            (
                "glines.addr",
                Box::new(|s| {
                    gline_mut(s).addr = Some(IpMask {
                        addr: [0; 8],
                        bits: 0,
                    })
                }),
            ),
            ("glines.badchan", Box::new(|s| gline_mut(s).badchan = true)),
            (
                "glines.realname",
                Box::new(|s| gline_mut(s).realname = true),
            ),
            (
                "glines.set_by",
                Box::new(|s| gline_mut(s).set_by = "Bob".into()),
            ),
            ("glines.host", Box::new(|s| gline_mut(s).host = None)),
            ("jupes.clear", Box::new(|s| s.jupes.clear())),
            (
                "jupes.active",
                Box::new(|s| {
                    if let Some(j) = s.jupes.get_mut("juped.example") {
                        j.active = false;
                    }
                }),
            ),
            (
                "jupes.set_by",
                Box::new(|s| {
                    if let Some(j) = s.jupes.get_mut("juped.example") {
                        j.set_by = "Bob".into();
                    }
                }),
            ),
        ];
        let base = sample().hash();
        let mut seen = BTreeSet::new();
        seen.insert(base);
        for (name, mutate) in &mutations {
            let mut st = sample();
            mutate(&mut st);
            assert_ne!(st, sample(), "{name} did not change the state");
            let h = st.hash();
            assert_ne!(h, base, "{name} did not change the hash");
            assert!(seen.insert(h), "{name} collided with another mutation");
        }
    }

    fn signed_mut(s: &mut State, i: usize) -> &mut SignedNetConfig {
        match &mut s.network_chain[i] {
            ChainEntry::Signed { signed, .. } => signed,
            ChainEntry::Merged { .. } => panic!("sample chain is linear"),
        }
    }

    fn gline_mut(s: &mut State) -> crate::glines::GlineMut<'_> {
        s.glines.get_mut("*@bad.example").expect("sample gline")
    }

    fn user_mut(s: &mut State, sid: SessionId) -> &mut User {
        s.users.get_mut(&sid).expect("sample user")
    }

    fn excl_mut(s: &mut State, o: OriginId) -> &mut Exclusion {
        s.excluded.get_mut(&o).expect("sample exclusion")
    }

    fn chan_mut(s: &mut State) -> &mut Channel {
        s.channels.get_mut("#chan").expect("sample channel")
    }

    fn topic_mut(s: &mut State) -> &mut Topic {
        chan_mut(s).topic.as_mut().expect("sample topic")
    }

    fn ban_mut(s: &mut State) -> &mut ListEntry {
        chan_mut(s).bans.get_mut("*!*@bad").expect("sample ban")
    }

    /// `sample()` with a valid signed chain (`test_config(1)`, then `test_config(2)`).
    fn validated() -> State {
        use crate::netconfig::{TEST_SECRET, test_config};
        let mut st = sample();
        let link = |version, votes| {
            let config = test_config(version);
            SignedNetConfig {
                signature: config.sign(&TEST_SECRET),
                config,
                votes,
            }
        };
        st.network_chain = netconfig::linear_chain(vec![link(1, 0), link(2, 2)]);
        st.network = Some(test_config(2));
        st.admin_root = Some(netconfig::public_key(&TEST_SECRET));
        st
    }

    #[test]
    fn validate_accepts_consistent_states() {
        assert_eq!(State::new().validate(), Ok(()));
        assert_eq!(validated().validate(), Ok(()));
        let mut st = validated();
        st.rules_version = rules::SUPPORTED_MAX_RULES;
        assert_eq!(st.validate(), Ok(()));
    }

    #[test]
    fn validate_names_every_broken_invariant() {
        let sid = SessionId(0xab);
        type Breakage = fn(&mut State);
        let cases: [(Breakage, InvalidState); 21] = [
            (
                |s| {
                    hydra_mut(s).standbys.insert(
                        attach(9, 1, 1),
                        Standby {
                            acked: false,
                            since: Stamp::ZERO,
                            uplinks: Default::default(),
                        },
                    );
                },
                InvalidState::NonMemberUser,
            ),
            (
                |s| hydra_mut(s).primary = attach(1, 6, 1),
                InvalidState::Hydra,
            ),
            (
                |s| user_mut(s, SessionId(0xab)).account = None,
                InvalidState::Hydra,
            ),
            (
                // The owner's server holds a standby.
                |s| {
                    hydra_mut(s).standbys.insert(
                        attach(1, 5, 9),
                        Standby {
                            acked: false,
                            since: Stamp::ZERO,
                            uplinks: Default::default(),
                        },
                    );
                },
                InvalidState::Hydra,
            ),
            (
                // The primary is also a standby.
                |s| {
                    let p = hydra_mut(s).primary;
                    hydra_mut(s).standbys.insert(
                        p,
                        Standby {
                            acked: true,
                            since: Stamp::ZERO,
                            uplinks: Default::default(),
                        },
                    );
                },
                InvalidState::Hydra,
            ),
            (
                // Two standbys on server 2.
                |s| {
                    hydra_mut(s).standbys.insert(
                        attach(2, 6, 4),
                        Standby {
                            acked: false,
                            since: Stamp::ZERO,
                            uplinks: Default::default(),
                        },
                    );
                },
                InvalidState::Hydra,
            ),
            (
                // Four standbys on four distinct member servers (the Hydra check runs before the chain check).
                |s| {
                    let net = net_mut(s);
                    for id in [5, 6] {
                        net.members
                            .push(netconfig::test_member(id, netconfig::NetRole::Leaf, 0));
                    }
                    for server in [3, 4, 5] {
                        hydra_mut(s).standbys.insert(
                            attach(server, 1, 1),
                            Standby {
                                acked: false,
                                since: Stamp::ZERO,
                                uplinks: Default::default(),
                            },
                        );
                    }
                },
                InvalidState::Hydra,
            ),
            (
                |s| s.rules_version = rules::SUPPORTED_MAX_RULES + 1,
                InvalidState::RulesVersion,
            ),
            (
                |s| {
                    s.nicks.remove("alice");
                },
                InvalidState::NickIndex,
            ),
            (
                |s| {
                    s.nicks.insert("bob".into(), SessionId(0xab));
                },
                InvalidState::NickIndex,
            ),
            (
                |s| {
                    s.nicks.insert("alice".into(), SessionId(0xac));
                },
                InvalidState::NickIndex,
            ),
            (
                |s| user_mut(s, SessionId(0xab)).nick = "Bob".into(),
                InvalidState::NickIndex,
            ),
            (
                |s| user_mut(s, SessionId(0xab)).channels.clear(),
                InvalidState::ChannelMembership,
            ),
            (
                |s| {
                    user_mut(s, SessionId(0xab)).channels.insert("#gone".into());
                },
                InvalidState::ChannelMembership,
            ),
            (
                |s| {
                    chan_mut(s)
                        .members
                        .insert(SessionId(0xcd), Membership::default());
                },
                InvalidState::ChannelMembership,
            ),
            (
                |s| user_mut(s, SessionId(0xab)).owner = origin(9, 1),
                InvalidState::NonMemberUser,
            ),
            (
                |s| s.numnicks.remove(SessionId(0xab)),
                InvalidState::Numnicks,
            ),
            (
                |s| user_mut(s, SessionId(0xab)).hydra = None,
                InvalidState::Numnicks,
            ),
            (
                |s| {
                    s.network_chain.pop();
                },
                InvalidState::NetworkChain,
            ),
            (
                |s| signed_mut(s, 1).signature[0] ^= 1,
                InvalidState::NetworkChain,
            ),
            (
                |s| net_mut(s).version = u64::MAX - 1,
                InvalidState::NetworkChain,
            ),
        ];
        for (i, (breakage, why)) in cases.into_iter().enumerate() {
            let mut st = validated();
            assert!(st.users.contains_key(&sid));
            breakage(&mut st);
            assert_eq!(st.validate(), Err(why), "case {i}");
        }
        let mut chain_without_network = validated();
        chain_without_network.network = None;
        chain_without_network.users.clear();
        chain_without_network.numnicks = Default::default();
        chain_without_network.nicks.clear();
        chain_without_network.channels.clear();
        assert_eq!(
            chain_without_network.validate(),
            Err(InvalidState::NetworkChain)
        );
        let mut network_without_chain = validated();
        network_without_chain.network_chain.clear();
        assert_eq!(
            network_without_chain.validate(),
            Err(InvalidState::NetworkChain)
        );
        // A chain that verifies but is rooted at another key than the state's genesis `admin_root`.
        for root in [None, Some([3; 32])] {
            let mut other_root = validated();
            other_root.admin_root = root;
            assert_eq!(
                other_root.validate(),
                Err(InvalidState::NetworkChain),
                "{root:?}"
            );
        }
    }

    #[test]
    fn exclusion_precedence_is_reverse_votes_hub_stamp() {
        let stamp = Stamp {
            wall_ms: 5,
            counter: 1,
            server: ServerId(1),
            incarnation: Incarnation(5),
        };
        let e = Exclusion {
            cutoff_seq: 3,
            readmitted_to: 0,
            votes: 2,
            lowest_hub: ServerId(4),
            stamp,
            by: origin(1, 5),
            by_seq: 7,
        };
        assert_eq!(e.precedence(), (Reverse(2), ServerId(4), stamp));
        let more_votes = Exclusion {
            votes: 3,
            lowest_hub: ServerId(9),
            ..e.clone()
        };
        assert!(more_votes.precedence() < e.precedence());
        let lower_hub = Exclusion {
            lowest_hub: ServerId(1),
            ..e.clone()
        };
        assert!(lower_hub.precedence() < e.precedence());
        let earlier = Exclusion {
            stamp: Stamp::ZERO,
            ..e.clone()
        };
        assert!(earlier.precedence() < e.precedence());
    }
}
