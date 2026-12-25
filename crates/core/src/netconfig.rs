//! Signed network configuration: `NetConfig`, its ed25519 signature over
//! the canonical encoding, and the acceptance test `apply` runs for `Payload::NetworkConfig`.
//!
//! Signing and verification are deterministic (RFC 8032 ed25519, `verify_strict`), so both are
//! safe inside the pure core: no randomness, clocks or I/O.

use std::collections::BTreeSet;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::encoding;
use crate::ids::ServerId;
use crate::oper::{self, OperClass, OperScope};

mod chain;
mod codec;
pub use chain::{
    ChainEntry, ChainError, ConfigTip, EntryId, MergeParent, QuorumProof, chain_head_id,
    linear_chain, merge_chains, merge_configs, quorum, quorum_ok, verify_chain,
    verify_chain_rooted,
};

/// One version of the network's membership. `members` is sorted by strictly ascending `id`; a
/// config that is not is never accepted.
///
/// Serialized by hand (`netconfig/codec.rs`): binary formats carry every field in order, human-readable ones leave
/// out what is unset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetConfig {
    /// Strictly increases with every accepted config; a network's first config may take any version from 1.
    /// `ircd network sign` sets it to the signing time in Unix milliseconds, and a merge of split sides takes the
    /// highest side's version plus one.
    pub version: u64,
    pub name: String,
    /// ed25519 public key that must sign the next config. JSON: 64 lowercase hex digits.
    pub admin_key: [u8; 32],
    pub members: Vec<NetMember>,
    pub links: Vec<NetLink>,
    /// Network-wide optional features, all off by default. JSON may omit it (all off); the canonical encoding always
    /// carries it.
    pub features: NetFeatures,
    /// Network-wide limits, IRCu's defaults unless set. JSON may omit it (all defaults); the canonical encoding always
    /// carries it.
    pub limits: NetLimits,
    /// Quorum recovery parameters (split-semantics.md Addendum A1). Last field: JSON may omit it (the
    /// defaults); the canonical encoding always carries it.
    pub quorum: NetQuorum,
    /// Network-wide IRCu feature values, IRCu's defaults unless set. JSON may omit it (the defaults);
    /// the canonical encoding always carries it.
    pub settings: NetSettings,
    /// Nick jupes: nicks no client may take (IRCu's `Jupe { nick = "..."; }` blocks of `ircd.conf`, `hash.c`
    /// `addNickJupes`/`isNickJuped`), network-wide here so that every server refuses the same nicks; see
    /// `rules::is_nick_juped`. In the order given; [`NetConfig::check`] bounds them. Last field: JSON may omit it
    /// (none); the canonical encoding always carries it.
    pub nick_jupes: Vec<String>,
    /// Operator classes: what operators of each class may do and where, resolved live
    /// (`rules::oper_authority`). Sorted by name; [`NetConfig::check`] bounds them. Last field: JSON may omit it
    /// (`oper::default_oper_classes`, as IRCu's defaults); the canonical encoding always carries it.
    pub oper_classes: Vec<OperClass>,
    /// The P10 border (p10-border.md): the mesh's P10 server name and numeric and its single border member. `None`
    /// (the default): no border. JSON may omit it.
    pub p10: Option<Box<crate::p10::P10Config>>,
    /// Registration checks (iauthd-c's `iauth_xquery` in the node), in the order given;
    /// [`NetConfig::check`] bounds them. Empty (the default): none. JSON may omit it.
    pub registration_checks: Vec<crate::regcheck::RegCheck>,
    /// S-lines (`crate::sline`): the hold timeout settings (ircu2's netconf `sline.*`); the spam filter is the service
    /// member granted `sline`. `None` (the default): S-lines disabled. JSON may omit it.
    pub sline: Option<crate::sline::SlineConfig>,
    /// Service member grants (service-members.md): what each member of role `service` may author, sorted by member
    /// name; [`NetConfig::check`] bounds them (`service::check_all`). Empty (the default): no service members. JSON may
    /// omit it.
    pub services: Vec<crate::service::ServiceGrant>,
}

/// IRCu `JUPEMAX` (`hash.c` 339): the most nick jupes a server takes.
pub const MAX_NICK_JUPES: usize = 64;

/// A nick jupe [`NetConfig::check`] accepts: 1 to `rules::MAX_NICKLEN` bytes (IRCu keeps at most `NICKLEN` of
/// one, `hash.c` 391), no comma (IRCu's list separator), space or control character.
pub fn nick_jupe_ok(nick: &str) -> bool {
    !nick.is_empty()
        && nick.len() <= usize::from(crate::rules::MAX_NICKLEN)
        && !nick.chars().any(|c| c == ',' || c == ' ' || c.is_control())
}

/// IRCu features whose values must agree on every server, set for the whole network by the signed
/// config. Each defaults to IRCu's value (`ircd_features.c`). Fields are append-only, each with a serde default.
/// Unknown names are refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetSettings {
    /// `FEAT_HOST_HIDING` (default on): users may set `+x`.
    #[serde(default = "default_host_hiding")]
    pub host_hiding: bool,
    /// `FEAT_HIDDEN_HOST` (default `users.undernet.org`): the suffix of a hidden host, `<account>.<hidden_host>`.
    #[serde(default = "default_hidden_host")]
    pub hidden_host: String,
    /// `FEAT_HIDDEN_IP` (default `127.0.0.1`): the IP shown for a user whose host is hidden.
    #[serde(default = "default_hidden_ip")]
    pub hidden_ip: String,
}

fn default_host_hiding() -> bool {
    true
}

fn default_hidden_host() -> String {
    "users.undernet.org".to_owned()
}

fn default_hidden_ip() -> String {
    "127.0.0.1".to_owned()
}

/// IRCu's `HOSTLEN`: the longest host name, and the longest server name (`clean_servername`).
pub const HOSTLEN: usize = 63;

/// `name` is a DNS host name a member may be called (TLS names a member by a SAN DNS name, and clients see it as a
/// server name): 1 to [`HOSTLEN`] bytes of dot-separated labels, each 1 or more ASCII letters, digits and `-`, not
/// starting or ending with `-`, and the last label not all digits (so not an IPv4 address, nor numeric like one).
/// Case is kept: DNS and TLS compare names without it.
pub fn host_name_ok(name: &str) -> bool {
    let label_ok = |l: &str| {
        !l.is_empty()
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    (1..=HOSTLEN).contains(&name.len())
        && name.split('.').all(label_ok)
        && !name
            .rsplit('.')
            .next()
            .is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()))
}

/// The server name clients see for the member called `member` on network `network`: the member name itself when it
/// is a full DNS name (contains a `.`, e.g. `Oslo.NO.EU.UnderNet.org`), else `<member>.<network>` (a short name,
/// e.g. `hub1.testnet`). The single source of every client-visible server name: WHOIS, WHO, LINKS, MAP, remote
/// queries and their reply prefixes, notices, the P10 name checks ([`NetConfig::names_member`]) and a node's own
/// name.
pub fn client_server_name(member: &str, network: &str) -> String {
    if member.contains('.') {
        member.to_owned()
    } else {
        format!("{member}.{network}")
    }
}

impl NetSettings {
    /// `hidden_host` is a host name: 1 to `HOSTLEN` (63) letters, digits, `.` and `-` (what `<account>.<hidden_host>`
    /// needs to stay one token of a user's mask).
    pub fn hidden_host_ok(&self) -> bool {
        let h = &self.hidden_host;
        !h.is_empty()
            && h.len() <= HOSTLEN
            && h.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    }
}

impl Default for NetSettings {
    fn default() -> Self {
        NetSettings {
            host_hiding: default_host_hiding(),
            hidden_host: default_hidden_host(),
            hidden_ip: default_hidden_ip(),
        }
    }
}

/// How the quorum of [`quorum_ok`] recovers from members that stay away (split-semantics.md Addendum A1). Fields are
/// append-only, each with a serde default. Unknown names are refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetQuorum {
    /// A member continuously absent (`State::absent_since`) for at least this long has its votes suspended: they
    /// count neither for a side nor in the total. Default one hour; `check` refuses less than
    /// `10 * rules::PARTITION_SETTLE_MS`.
    #[serde(default = "default_suspend_ms")]
    pub suspend_ms: u64,
    /// The effective (non-suspended) vote total must reach this for any quorum, so a lone 0-vote leaf never has one.
    #[serde(default = "default_floor_votes")]
    pub floor_votes: u32,
}

/// Default [`NetQuorum::suspend_ms`]: one hour.
pub const DEFAULT_SUSPEND_MS: u64 = 3_600_000;
/// Default [`NetQuorum::floor_votes`].
pub const DEFAULT_FLOOR_VOTES: u32 = 1;

fn default_suspend_ms() -> u64 {
    DEFAULT_SUSPEND_MS
}

fn default_floor_votes() -> u32 {
    DEFAULT_FLOOR_VOTES
}

impl Default for NetQuorum {
    fn default() -> Self {
        NetQuorum {
            suspend_ms: DEFAULT_SUSPEND_MS,
            floor_votes: DEFAULT_FLOOR_VOTES,
        }
    }
}

/// Limits IRCu takes from its features (`ircd_features.c`), set for the whole network by the signed config so that
/// every node applies the same ones. Each defaults to IRCu's value. Fields are append-only, each with a serde default.
/// Unknown names are refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetLimits {
    /// Longest nick a client may take, in bytes (IRCu `FEAT_NICKLEN`): `1..=rules::MAX_NICKLEN`, default
    /// `rules::DEFAULT_NICKLEN`. See `rules::nicklen`.
    #[serde(default = "default_nicklen")]
    pub nicklen: u8,
}

fn default_nicklen() -> u8 {
    crate::rules::DEFAULT_NICKLEN
}

impl Default for NetLimits {
    fn default() -> Self {
        NetLimits {
            nicklen: default_nicklen(),
        }
    }
}

/// Optional behaviour beyond IRCu, switched for the whole network by the signed config so that every node applies the
/// same rules. Every feature is off by default. Fields are append-only, each `#[serde(default)]`. Unknown names are
/// refused, so a misspelt feature is an error rather than silently off.
///
/// **Encoding.** In human-readable formats (JSON, TOML) a table of booleans by name. In binary formats (the canonical
/// postcard encoding that is signed and carried by `NetworkConfig` events, and the MessagePack hot-reload blob) one
/// field `bits` holding the features as bits (`FEATURE_BITS` order), written as a `u8`. A config with a feature on
/// that a build lacks is unreadable to it: switch a feature on only once every server runs a build that knows it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NetFeatures {
    /// Channel ban exceptions (`+e`, `EXCEPTS=e`); see `rules::ban_exceptions`.
    pub ban_exceptions: bool,
    /// IRCv3 `setname`: the `setname` capability, `SETNAME` and `NAMELEN` in `005`; apply takes
    /// `UserRealname` only while on.
    pub setname: bool,
    /// IRCv3 bot mode: user mode `+B`, `BOT=B` in `005`, `335` in WHOIS, `B` in WHO flags, the `bot` tag;
    /// apply takes `UserModeChange::Bot` only while on.
    pub bot_mode: bool,
    /// IRCv3 `MONITOR`: the command, `MONITOR=<n>` in `005` and the `730`-`734` notifications.
    pub monitor: bool,
    /// IRCv3 `standard-replies`: the capability is offered.
    pub standard_replies: bool,
    /// IRCv3 `sts`: the capability is offered by servers whose node config has an STS policy (`[sts]`).
    pub sts: bool,
    /// The client `OPMODE` command (IRCu has it on): off, `OPMODE` answers `421` and the node
    /// refuses a client's forced mode change. Apply is unchanged (a forced mode change is a network operation).
    pub opmode: bool,
}

/// [`NetFeatures`] in human-readable formats.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NetFeaturesTable {
    #[serde(default)]
    ban_exceptions: bool,
    #[serde(default)]
    setname: bool,
    #[serde(default)]
    bot_mode: bool,
    #[serde(default)]
    monitor: bool,
    #[serde(default)]
    standard_replies: bool,
    #[serde(default)]
    sts: bool,
    #[serde(default)]
    opmode: bool,
}

/// [`NetFeatures`] in binary formats: the feature bits.
#[derive(Serialize, Deserialize)]
struct NetFeaturesBinary {
    bits: FeatureBits,
}

/// The feature bits, append-only: bit `i` is `FEATURE_BITS[i]`.
const FEATURE_BITS: [&str; 7] = [
    "ban_exceptions",
    "setname",
    "bot_mode",
    "monitor",
    "standard_replies",
    "sts",
    "opmode",
];

// The byte holds eight features; a ninth needs a wider field (a new encoding, so a new rules version).
const _: () = assert!(FEATURE_BITS.len() <= 8);

/// Feature bits, written as a `u8`; read from any unsigned integer whose bits are known features.
struct FeatureBits(u8);

impl Serialize for FeatureBits {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(self.0)
    }
}

impl<'de> Deserialize<'de> for FeatureBits {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Bits;
        impl serde::de::Visitor<'_> for Bits {
            type Value = FeatureBits;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("feature bits")
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<FeatureBits, E> {
                let bits = u8::try_from(v).map_err(|_| E::custom("feature bits out of range"))?;
                if u32::from(bits) >> FEATURE_BITS.len() != 0 {
                    return Err(E::custom("unknown feature bit"));
                }
                Ok(FeatureBits(bits))
            }
        }
        deserializer.deserialize_u8(Bits)
    }
}

impl NetFeatures {
    fn flags(&self) -> [bool; 7] {
        [
            self.ban_exceptions,
            self.setname,
            self.bot_mode,
            self.monitor,
            self.standard_replies,
            self.sts,
            self.opmode,
        ]
    }

    fn from_flags(f: [bool; 7]) -> NetFeatures {
        NetFeatures {
            ban_exceptions: f[0],
            setname: f[1],
            bot_mode: f[2],
            monitor: f[3],
            standard_replies: f[4],
            sts: f[5],
            opmode: f[6],
        }
    }

    fn bits(&self) -> u8 {
        self.flags()
            .iter()
            .enumerate()
            .fold(0, |acc, (i, on)| acc | (u8::from(*on) << i))
    }

    fn from_bits(bits: u8) -> NetFeatures {
        NetFeatures::from_flags(std::array::from_fn(|i| bits & (1 << i) != 0))
    }
}

impl Serialize for NetFeatures {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            let f = self.flags();
            NetFeaturesTable {
                ban_exceptions: f[0],
                setname: f[1],
                bot_mode: f[2],
                monitor: f[3],
                standard_replies: f[4],
                sts: f[5],
                opmode: f[6],
            }
            .serialize(serializer)
        } else {
            NetFeaturesBinary {
                bits: FeatureBits(self.bits()),
            }
            .serialize(serializer)
        }
    }
}

impl<'de> Deserialize<'de> for NetFeatures {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            let t = NetFeaturesTable::deserialize(deserializer)?;
            Ok(NetFeatures::from_flags([
                t.ban_exceptions,
                t.setname,
                t.bot_mode,
                t.monitor,
                t.standard_replies,
                t.sts,
                t.opmode,
            ]))
        } else {
            let b = NetFeaturesBinary::deserialize(deserializer)?;
            Ok(NetFeatures::from_bits(b.bits.0))
        }
    }
}

/// Serialized by hand for writing (`netconfig/codec.rs`): binary formats carry every field in order; human-readable
/// ones leave out an empty pin list and write a single pin as a string (as a config with one `cert_sha256` always
/// read).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct NetMember {
    pub id: ServerId,
    pub name: String,
    pub role: NetRole,
    /// Effective majority vote weight.
    pub votes: u16,
    /// Optional mesh address (`host:port`, a DNS name or an IP) peers dial it at. Every node sees a signed
    /// address, so a network that keeps hub addresses from leaves leaves it out and lets each node name the
    /// address in its own `node.toml` (`[[peer]] address`); when both are set, this one wins. JSON may omit it
    /// (`None`); the canonical encoding always carries the option.
    #[serde(default)]
    pub address: Option<String>,
    /// Certificate pins: each the SHA-256 of the DER of a certificate the member may present (as ircu2's `tls
    /// fingerprint`), 64 lowercase hex digits ([`pin_ok`]). JSON and network.toml take one string or a list, and may
    /// omit it (none).
    #[serde(default, deserialize_with = "deserialize_pins")]
    pub cert_sha256: Vec<String>,
    /// Key pins: each the SHA-256 of a public key the member may present, over the DER of its certificate's
    /// SubjectPublicKeyInfo, 64 lowercase hex digits ([`pin_ok`]). A renewed certificate with the same key still
    /// matches. JSON and network.toml take one string or a list, and may omit it (none).
    ///
    /// Mesh TLS accepts the member's certificate when it matches any pin of either kind and its SAN names the member.
    /// Each kind holds at most [`MAX_PINS`] pins, none twice, and a member has at least one pin in all.
    #[serde(default, deserialize_with = "deserialize_pins")]
    pub key_sha256: Vec<String>,
    /// Optional **public client address** (`host:port`, normally a client TLS port such as `irc2.example.net:6697`),
    /// distinct from the mesh `address`. It is the only address of a member clients are ever told: a Hydra primary's
    /// `HYDRA SERVERS` advice lists the client addresses of the servers it suggests for standbys (hydra.md "HYDRA
    /// SERVERS advice"); a member without one is never suggested. Checked by [`client_address_ok`]. Last field: JSON
    /// and network.toml may omit it (`None`); the canonical encoding always carries the option.
    #[serde(default)]
    pub client_address: Option<String>,
}

/// Variant order is append-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetRole {
    Hub,
    Leaf,
    /// service-members.md: a service member (X, ccontrol, …), zero votes, a full replica that is never
    /// counted for quorum or rules activation, never a P10 border and never offered to clients; what it may author is
    /// its `[[service]]` grant.
    Service,
    /// p10-border.md: a gateway member, the host of the P10 link (`P10Config::gateway`). Zero votes, no mesh or client
    /// address, linked to hubs only; it counts for rules activation like a leaf. Several may exist (standbys); the one
    /// the `p10` table names carries the link.
    Gateway,
}

/// A link between two members, by name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetLink {
    pub a: String,
    pub b: String,
}

impl NetConfig {
    /// The bytes the admin signs: `encoding::encode(self)`.
    pub fn signing_bytes(&self) -> Vec<u8> {
        encoding::encode(self)
    }

    /// Sum of every member's `votes`.
    pub fn total_votes(&self) -> u32 {
        self.members.iter().map(|m| u32::from(m.votes)).sum()
    }

    pub fn member(&self, id: ServerId) -> Option<&NetMember> {
        self.members
            .binary_search_by_key(&id, |m| m.id)
            .ok()
            .and_then(|i| self.members.get(i))
    }

    pub fn member_ids(&self) -> BTreeSet<ServerId> {
        self.members.iter().map(|m| m.id).collect()
    }

    /// Member `id` is a service member (`NetRole::Service`).
    pub fn is_service(&self, id: ServerId) -> bool {
        crate::service::is_service(self, id)
    }

    /// The grant of service member `id`, if it is one.
    pub fn service_grant(&self, id: ServerId) -> Option<&crate::service::ServiceGrant> {
        crate::service::grant_of(self, id)
    }

    /// The service member named `name` (ASCII case-insensitive, its config name or its client-visible name), if any.
    pub fn service_named(&self, name: &str) -> Option<&NetMember> {
        self.members.iter().find(|m| {
            m.role == NetRole::Service
                && (m.name.eq_ignore_ascii_case(name)
                    || self.client_name(m).eq_ignore_ascii_case(name))
        })
    }

    /// The members that are not service members: those that count for rules activation (service-members.md).
    pub fn non_service_ids(&self) -> BTreeSet<ServerId> {
        self.members
            .iter()
            .filter(|m| m.role != NetRole::Service)
            .map(|m| m.id)
            .collect()
    }

    /// The uplinks member `id` declares in Hydra (hydra.md "Owner-uplink domain", as `Node::hydra_uplinks` computes
    /// them for its own server): itself on a hub; on a leaf, its link neighbours that are hubs. Empty for a
    /// non-member.
    pub fn uplinks(&self, id: ServerId) -> BTreeSet<ServerId> {
        let Some(m) = self.member(id) else {
            return BTreeSet::new();
        };
        if m.role == NetRole::Hub {
            return BTreeSet::from([id]);
        }
        let hub_named = |name: &str| {
            self.members
                .iter()
                .find(|h| h.name == name && h.role == NetRole::Hub)
                .map(|h| h.id)
        };
        self.links
            .iter()
            .filter_map(|l| {
                if l.a == m.name {
                    hub_named(&l.b)
                } else if l.b == m.name {
                    hub_named(&l.a)
                } else {
                    None
                }
            })
            .collect()
    }

    /// `check` passes.
    pub fn is_well_formed(&self) -> bool {
        self.check().is_ok()
    }

    /// Why the config is not well formed, if it is not: at least one member, members sorted by
    /// strictly ascending id (so ids are unique and `member` can search), member names unique
    /// and not IP literals (TLS names a member by a SAN DNS name), every member with at least one pin and at
    /// most [`MAX_PINS`] distinct `cert_sha256` and `key_sha256` pins each, every pin [`pin_ok`], every `address` given [`address_ok`], a positive vote total, at least one hub, links
    /// between two distinct members, `version < u64::MAX` (so a successor can exist), a nick length in
    /// `1..=MAX_NICKLEN`, `quorum.suspend_ms >= 10 * rules::PARTITION_SETTLE_MS`, valid settings, and at most
    /// [`MAX_NICK_JUPES`] nick jupes, each [`nick_jupe_ok`] and none twice (casefolded), and at most
    /// `oper::MAX_OPER_CLASSES` operator classes sorted by strictly ascending name, each name `oper::class_name_ok`,
    /// only grantable privileges, and a well-formed scope naming members only. Checked at the initial rules
    /// version ([`crate::rules::INITIAL_RULES`]); [`NetConfig::check_at`] checks at another.
    pub fn check(&self) -> Result<(), &'static str> {
        self.check_at(crate::rules::INITIAL_RULES)
    }

    /// [`NetConfig::check`] at rules version `rules_version`: what a state at that rules version accepts. Only the
    /// service grants depend on it ([`crate::service::check_all`]).
    pub fn check_at(&self, rules_version: u16) -> Result<(), &'static str> {
        if self.members.is_empty() {
            return Err("no members");
        }
        if !self.members.windows(2).all(|w| w[0].id < w[1].id) {
            return Err("members not sorted by unique id");
        }
        let mut names = BTreeSet::new();
        for m in &self.members {
            if !names.insert(m.name.as_str()) {
                return Err("duplicate member name");
            }
            if m.name.parse::<core::net::IpAddr>().is_ok() {
                return Err("member name is an IP literal");
            }
            check_pins(&m.cert_sha256, PinKind::Cert)?;
            check_pins(&m.key_sha256, PinKind::Key)?;
            if m.cert_sha256.is_empty() && m.key_sha256.is_empty() {
                return Err("member without a cert_sha256 or key_sha256 pin");
            }
            if m.address.as_deref().is_some_and(|a| !address_ok(a)) {
                return Err("member address is not host:port");
            }
            if m.client_address
                .as_deref()
                .is_some_and(|a| !client_address_ok(a))
            {
                return Err("member client_address is not host:port");
            }
        }
        if self.total_votes() == 0 {
            return Err("no votes");
        }
        if !self.members.iter().any(|m| m.role == NetRole::Hub) {
            return Err("no hub");
        }
        for l in &self.links {
            if !names.contains(l.a.as_str()) || !names.contains(l.b.as_str()) {
                return Err("link names a non-member");
            }
            if l.a == l.b {
                return Err("self link");
            }
        }
        if self.version == u64::MAX {
            return Err("version exhausted");
        }
        if !(1..=crate::rules::MAX_NICKLEN).contains(&self.limits.nicklen) {
            return Err("nicklen out of range");
        }
        if self.quorum.suspend_ms < 10 * crate::rules::PARTITION_SETTLE_MS {
            return Err("quorum suspend_ms below 10 x partition_settle_ms");
        }
        if !self.settings.hidden_host_ok() {
            return Err("hidden_host is not a host name");
        }
        if crate::ipmask::parse_addr(&self.settings.hidden_ip).is_none() {
            return Err("hidden_ip is not an IP address");
        }
        if self.nick_jupes.len() > MAX_NICK_JUPES {
            return Err("too many nick jupes");
        }
        if !self.nick_jupes.iter().all(|n| nick_jupe_ok(n)) {
            return Err("nick jupe is not a nick");
        }
        let folded: BTreeSet<String> = self
            .nick_jupes
            .iter()
            .map(|n| crate::rules::casefold_rfc1459(n))
            .collect();
        if folded.len() != self.nick_jupes.len() {
            return Err("duplicate nick jupe");
        }
        self.check_oper_classes()?;
        crate::regcheck::check_all(&self.registration_checks)?;
        if let Some(sline) = &self.sline {
            sline.check()?;
        }
        crate::service::check_all(self, rules_version)?;
        self.check_gateways()?;
        self.check_p10()
    }

    /// The gateway members (p10-border.md): each has no votes, no mesh `address` (it dials its hubs), no
    /// `client_address` (it is never suggested to Hydra clients), no `[[service]]` grant, and at least one link,
    /// every one to a hub. Gateway members exist only with a `p10` table; several may (standbys).
    fn check_gateways(&self) -> Result<(), &'static str> {
        let hub = |name: &str| {
            self.members
                .iter()
                .any(|m| m.name == name && m.role == NetRole::Hub)
        };
        for m in self.members.iter().filter(|m| m.role == NetRole::Gateway) {
            if self.p10.is_none() {
                return Err("gateway member without a p10 table");
            }
            if m.votes != 0 {
                return Err("gateway member with votes");
            }
            if m.address.is_some() {
                return Err("gateway member with an address");
            }
            if m.client_address.is_some() {
                return Err("gateway member with a client_address");
            }
            if self.services.iter().any(|g| g.member == m.name) {
                return Err("gateway member with a service grant");
            }
            let peers: Vec<&str> = self
                .links
                .iter()
                .filter_map(|l| {
                    if l.a == m.name {
                        Some(l.b.as_str())
                    } else if l.b == m.name {
                        Some(l.a.as_str())
                    } else {
                        None
                    }
                })
                .collect();
            if peers.is_empty() {
                return Err("gateway member without a link");
            }
            if !peers.into_iter().all(hub) {
                return Err("gateway member linked to a non-hub");
            }
        }
        Ok(())
    }

    /// The `p10` table (p10-border.md): well formed ([`crate::p10::P10Config::check`]), its `gateway` a member of
    /// role gateway, its operator class one of the config's, neither its server name nor an uplink a member's; and
    /// no ban exceptions while a border is configured (`+e` is not P10).
    fn check_p10(&self) -> Result<(), &'static str> {
        let Some(p10) = &self.p10 else {
            return Ok(());
        };
        p10.check()?;
        if !self
            .members
            .iter()
            .any(|m| m.name == p10.gateway && m.role == NetRole::Gateway)
        {
            return Err("p10 gateway is not a gateway member");
        }
        if p10.uplinks.iter().any(|u| self.names_member(u)) {
            return Err("p10 uplink is a member name");
        }
        if !self.oper_classes.iter().any(|c| c.name == p10.oper_class) {
            return Err("p10 oper_class is not a class");
        }
        if self
            .members
            .iter()
            .any(|m| m.name.eq_ignore_ascii_case(&p10.name))
        {
            return Err("p10 name is a member name");
        }
        if self.features.ban_exceptions {
            return Err("ban_exceptions with a p10 border");
        }
        if self.names_member(&p10.hydra_name()) {
            return Err("p10 Hydra server name (hydra.<name>) is a member name");
        }
        for m in self.members.iter().filter(|m| m.role != NetRole::Gateway) {
            match p10.member_numeric(m.id) {
                None => return Err("p10 numeric of a member (numeric + member id) above 4095"),
                Some(n) if n == p10.numeric => {
                    return Err("p10 numeric of a member (member id 0) is the gateway's numeric");
                }
                Some(n) if Some(n) == p10.hydra_numeric() => {
                    return Err(
                        "p10 numeric of a member (member id 1023) is the Hydra server's numeric",
                    );
                }
                Some(_) => {}
            }
        }
        Ok(())
    }

    /// The P10 servers the mesh shows behind its gateway (p10-border.md "Presentation to P10"): one per member that
    /// carries users (every role but gateway), as `(member id, numeric, client-visible name)` in member order.
    /// Empty without a `p10` table; a member whose numeric would be out of range is left out (`check` refuses
    /// such a config).
    pub fn p10_member_servers(&self) -> Vec<(ServerId, crate::p10::ServerNumeric, String)> {
        let Some(p10) = &self.p10 else {
            return Vec::new();
        };
        self.members
            .iter()
            .filter(|m| m.role != NetRole::Gateway)
            .filter_map(|m| Some((m.id, p10.member_numeric(m.id)?, self.client_name(m))))
            .collect()
    }

    /// `name` (ASCII case-insensitive) is a member's: its config name, which is the name clients see for a dotted
    /// one ([`client_server_name`]), or `<member>.<network>`, the name clients see for a short one. A P10 server may
    /// take neither. `<member>.<network>` is matched for a dotted member too, as before
    /// dotted names were client-visible: the P10 apply uses this, and its outcome must not change.
    pub fn names_member(&self, name: &str) -> bool {
        self.members.iter().any(|m| {
            name.eq_ignore_ascii_case(&m.name)
                || name.len() == m.name.len() + 1 + self.name.len()
                    && name
                        .get(..m.name.len())
                        .is_some_and(|a| a.eq_ignore_ascii_case(&m.name))
                    && name.as_bytes()[m.name.len()] == b'.'
                    && name
                        .get(m.name.len() + 1..)
                        .is_some_and(|n| n.eq_ignore_ascii_case(&self.name))
        })
    }

    /// The server name clients see for member `m` ([`client_server_name`]).
    pub fn client_name(&self, m: &NetMember) -> String {
        client_server_name(&m.name, &self.name)
    }

    /// The naming policy a config is signed under (`ircd netconfig sign`, and a node's `network.toml`): every member
    /// name a [`host_name_ok`] DNS name (a full one such as `Oslo.NO.EU.UnderNet.org`, or a short one such as `hub1`),
    /// its [`client_server_name`] one too (at most [`HOSTLEN`] bytes, IRCu's server name limit), no two members with
    /// the same client-visible name (ASCII case-insensitive: `hub1` and `hub1.<network>` would be one server to
    /// clients), and a `p10` server name that is not one ([`NetConfig::names_member`]).
    ///
    /// Not part of [`NetConfig::check`]: applying a config (replicated by every node) keeps the rules it had, so a
    /// node of this version and one of the previous agree on every config either accepts.
    pub fn check_member_names(&self) -> Result<(), String> {
        let mut client_names = BTreeSet::new();
        for m in &self.members {
            if !host_name_ok(&m.name) {
                return Err(format!(
                    "member name {:?} is not a DNS host name (at most {HOSTLEN} bytes of dot-separated labels of \
                     letters, digits and '-')",
                    m.name
                ));
            }
            let client_name = self.client_name(m);
            if !host_name_ok(&client_name) {
                return Err(format!(
                    "member {:?}: server name {client_name:?} is not a DNS host name of at most {HOSTLEN} bytes",
                    m.name
                ));
            }
            if !client_names.insert(client_name.to_ascii_lowercase()) {
                return Err(format!(
                    "member {:?}: server name {client_name:?} is another member's",
                    m.name
                ));
            }
        }
        if let Some(p10) = &self.p10
            && self.names_member(&p10.name)
        {
            return Err(format!("p10 name {:?} is a member's server name", p10.name));
        }
        Ok(())
    }

    /// The member that hosts the P10 link (`P10Config::gateway`), if a `p10` table names one that is a member.
    pub fn p10_gateway(&self) -> Option<&NetMember> {
        let p10 = self.p10.as_ref()?;
        self.members.iter().find(|m| m.name == p10.gateway)
    }

    fn check_oper_classes(&self) -> Result<(), &'static str> {
        if self.oper_classes.len() > oper::MAX_OPER_CLASSES {
            return Err("too many oper classes");
        }
        if !self.oper_classes.windows(2).all(|w| w[0].name < w[1].name) {
            return Err("oper classes not sorted by unique name");
        }
        for c in &self.oper_classes {
            if !oper::class_name_ok(&c.name) {
                return Err("oper class name is not [a-z0-9_-]{1,32}");
            }
            if !c.privs.is_grantable() {
                return Err("oper class holds an unknown or retired privilege");
            }
            if !c.scope.is_well_formed() {
                return Err("oper class scope is empty or not sorted");
            }
            if let OperScope::Servers(ids) = &c.scope
                && !ids.iter().all(|id| self.member(*id).is_some())
            {
                return Err("oper class scope names a non-member");
            }
        }
        Ok(())
    }

    /// `signature` is a valid strict ed25519 signature of `signing_bytes()` under `key`. False
    /// for a key that is not a valid point or a signature that is not 64 bytes.
    pub fn verify(&self, key: &[u8; 32], signature: &[u8]) -> bool {
        let Ok(key) = VerifyingKey::from_bytes(key) else {
            return false;
        };
        let Ok(sig) = Signature::from_slice(signature) else {
            return false;
        };
        key.verify_strict(&self.signing_bytes(), &sig).is_ok()
    }

    /// Ed25519 signature of `signing_bytes()` with the 32-byte secret key `secret`. Deterministic.
    pub fn sign(&self, secret: &[u8; 32]) -> Vec<u8> {
        SigningKey::from_bytes(secret)
            .sign(&self.signing_bytes())
            .to_bytes()
            .to_vec()
    }
}

/// The public key of the 32-byte ed25519 secret key `secret`.
pub fn public_key(secret: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(secret).verifying_key().to_bytes()
}

/// Why `accepts` refused a config (for callers that report it; `apply` just ignores it).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Rejection {
    #[error("invalid config: {0}")]
    Invalid(&'static str),
    /// A first config (no current one) with version 0.
    #[error("first config must be version 1 or above")]
    NotFirst,
    #[error("version not newer than the current config")]
    NotNewer,
    #[error("bad signature")]
    BadSignature,
    #[error("votes exceed the current total")]
    TooManyVotes,
    #[error("no majority of votes")]
    NoMajority,
    /// The chain entry's recorded quorum does not hold under its parent config.
    #[error("quorum proof does not hold")]
    BadQuorum,
    /// The chain entry names a parent that is not an earlier entry, or a merge with fewer than two distinct
    /// unsorted parents.
    #[error("unknown or malformed parent")]
    BadParent,
    /// The chain is not in canonical order (strictly ascending `(version, id)`) or has more than one head.
    #[error("chain not canonical")]
    NotCanonical,
    /// A merged entry's version is not what reconciling its parents gives.
    #[error("merged entry does not match its parents")]
    BadMerge,
    /// A first config (an entry without a parent) that does not carry the network's genesis admin key
    /// ([`verify_chain_rooted`]).
    #[error("root config not under the pinned admin key")]
    WrongRoot,
    /// The config names another network than the current one: a config signed for
    /// another network under the same admin key cannot be replayed here. There is no rename field, so a network
    /// cannot be renamed by a signed config.
    #[error("config of another network")]
    OtherNetwork,
}

/// The acceptance test of `Payload::NetworkConfig`: well formed at `rules_version` (`NetConfig::check_at`, the
/// rules version of the state applying it);
/// any version from 1 when there is no current config, else above the current one; signed by the current
/// `admin_key` (or, with no current config, by the new config's own key: the core accepts the
/// first config on its own signature and every node pins the key it must carry, see the node's
/// `NodeConfig::admin_key`); and, when a config exists, `votes <= current.total_votes()` and
/// `2 * votes > current.total_votes()`.
///
/// `votes` is claimed by the emitter (its reachable vote weight when it created the event) and
/// cannot be checked by the others. The bound keeps a claim within what the network has, but an
/// emitter holding an admin-signed config could still overstate it: the admin signature is what
/// authorizes a change, the votes gate keeps an honest node on the minority side from making it.
pub fn accepts(
    current: Option<&NetConfig>,
    config: &NetConfig,
    signature: &[u8],
    votes: u16,
    rules_version: u16,
) -> Result<(), Rejection> {
    accepts_signed(current, config, signature, rules_version)?;
    if let Some(c) = current {
        let total = u64::from(c.total_votes());
        if u64::from(votes) > total {
            return Err(Rejection::TooManyVotes);
        }
        if 2 * u64::from(votes) <= total {
            return Err(Rejection::NoMajority);
        }
    }
    Ok(())
}

/// [`accepts`] without the claimed votes: well formed at `rules_version`, of the current network (the same `name`,
/// compared exactly), at least 1 with no current config or above the current one, signed by the current `admin_key`
/// (or its own key when first). Apply takes the quorum from the state instead ([`quorum_ok`]); the claimed votes are
/// the emitting node's own check.
pub fn accepts_signed(
    current: Option<&NetConfig>,
    config: &NetConfig,
    signature: &[u8],
    rules_version: u16,
) -> Result<(), Rejection> {
    config.check_at(rules_version).map_err(Rejection::Invalid)?;
    if current.is_some_and(|c| c.name != config.name) {
        return Err(Rejection::OtherNetwork);
    }
    match current {
        None if config.version == 0 => return Err(Rejection::NotFirst),
        Some(c) if config.version <= c.version => return Err(Rejection::NotNewer),
        _ => {}
    }
    let key = current.map_or(&config.admin_key, |c| &c.admin_key);
    if !config.verify(key, signature) {
        return Err(Rejection::BadSignature);
    }
    Ok(())
}

/// One applied config with the proof that admitted it: the admin signature and the emitter's
/// claimed votes, as carried by its `Payload::NetworkConfig`. `State::network_chain` keeps every
/// applied one, so the config a state holds can be checked without the events behind it (a
/// snapshot's base state, for one).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedNetConfig {
    pub config: NetConfig,
    pub signature: Vec<u8>,
    pub votes: u16,
}

/// A mesh address [`NetConfig::check`] accepts: `host:port` with a non-empty host (a DNS name, an IPv4 address or a
/// bracketed IPv6 address; resolved when dialled) and a port in `1..=65535`, no whitespace or control characters.
pub fn address_ok(address: &str) -> bool {
    let Some((host, port)) = address.rsplit_once(':') else {
        return false;
    };
    !host.is_empty()
        && !address.chars().any(|c| c.is_whitespace() || c.is_control())
        && port.parse::<u16>().is_ok_and(|p| p > 0)
}

/// The longest client address [`client_address_ok`] accepts.
pub const MAX_CLIENT_ADDRESS_LEN: usize = 255;

/// A member's public client address [`NetConfig::check`] accepts: [`address_ok`], at most [`MAX_CLIENT_ADDRESS_LEN`]
/// bytes, and usable as one middle IRC parameter (it is sent in `HYDRA SERVERS`): not starting with `:` and without a
/// comma.
pub fn client_address_ok(address: &str) -> bool {
    address_ok(address)
        && address.len() <= MAX_CLIENT_ADDRESS_LEN
        && !address.starts_with(':')
        && !address.contains(',')
}

/// The most pins of one kind (`cert_sha256`, `key_sha256`) a member may list: enough for a rotation (the old and the
/// new one) with room to spare.
pub const MAX_PINS: usize = 4;

/// A pin [`NetConfig::check`] accepts: 64 lowercase hex digits (a SHA-256).
pub fn pin_ok(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[derive(Clone, Copy)]
enum PinKind {
    Cert,
    Key,
}

/// One kind of a member's pins: at most [`MAX_PINS`], each [`pin_ok`], none twice.
fn check_pins(pins: &[String], kind: PinKind) -> Result<(), &'static str> {
    let (too_many, malformed, twice) = match kind {
        PinKind::Cert => (
            "member with too many cert_sha256 pins",
            "cert_sha256 is not 64 lowercase hex digits",
            "duplicate cert_sha256 pin",
        ),
        PinKind::Key => (
            "member with too many key_sha256 pins",
            "key_sha256 is not 64 lowercase hex digits",
            "duplicate key_sha256 pin",
        ),
    };
    if pins.len() > MAX_PINS {
        return Err(too_many);
    }
    if !pins.iter().all(|p| pin_ok(p)) {
        return Err(malformed);
    }
    if pins.iter().collect::<BTreeSet<_>>().len() != pins.len() {
        return Err(twice);
    }
    Ok(())
}

/// A pin list as configs write it: in a human-readable format (JSON, TOML) one string or a list of them; in a binary
/// one always a sequence.
pub fn deserialize_pins<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
    }
    if deserializer.is_human_readable() {
        Ok(match OneOrMany::deserialize(deserializer)? {
            OneOrMany::One(s) => vec![s],
            OneOrMany::Many(v) => v,
        })
    } else {
        Vec::<String>::deserialize(deserializer)
    }
}

/// Admin secret of [`test_config`].
#[cfg(test)]
pub(crate) const TEST_SECRET: [u8; 32] = [7; 32];

#[cfg(test)]
pub(crate) fn test_member(id: u32, role: NetRole, votes: u16) -> NetMember {
    NetMember {
        id: ServerId(id),
        name: format!("s{id}"),
        role,
        votes,
        address: Some(format!("s{id}:7000")),
        cert_sha256: vec!["ab".repeat(32)],
        key_sha256: Vec::new(),
        client_address: None,
    }
}

/// Hubs s1-s3 (1 vote each) and leaf s4 (0 votes), administered by `TEST_SECRET`.
#[cfg(test)]
pub(crate) fn test_config(version: u64) -> NetConfig {
    NetConfig {
        version,
        name: "net".into(),
        admin_key: public_key(&TEST_SECRET),
        members: vec![
            test_member(1, NetRole::Hub, 1),
            test_member(2, NetRole::Hub, 1),
            test_member(3, NetRole::Hub, 1),
            test_member(4, NetRole::Leaf, 0),
        ],
        links: vec![NetLink {
            a: "s1".into(),
            b: "s4".into(),
        }],
        features: NetFeatures::default(),
        limits: NetLimits::default(),
        quorum: NetQuorum::default(),
        settings: Default::default(),
        nick_jupes: Vec::new(),
        oper_classes: crate::oper::released_default_oper_classes(),
        p10: None,
        registration_checks: Vec::new(),
        sline: None,
        services: Vec::new(),
    }
}

/// Random `Payload::NetworkConfig`: arbitrary configs (often well formed, sometimes unsorted or
/// with bad names or certs, any key) with either a random signature or a valid `TEST_SECRET`
/// one.
#[cfg(test)]
pub(crate) fn arb_network_config_payload()
-> impl proptest::strategy::Strategy<Value = crate::event::Payload> {
    use proptest::prelude::*;
    let member = (
        0u32..6,
        any::<bool>(),
        0u16..4,
        prop_oneof![3 => Just(None), 1 => ".{0,4}".prop_map(Some)],
        prop_oneof![
            3 => Just(vec!["ab".repeat(32)]),
            1 => proptest::collection::vec(".{0,4}", 0..3),
        ],
        prop_oneof![
            3 => Just(Vec::new()),
            1 => proptest::collection::vec(".{0,4}", 0..3),
        ],
    )
        .prop_map(
            |(id, hub, votes, name, cert_sha256, key_sha256)| NetMember {
                id: ServerId(id),
                name: name.unwrap_or_else(|| format!("s{id}")),
                role: if hub { NetRole::Hub } else { NetRole::Leaf },
                votes,
                address: None,
                cert_sha256,
                key_sha256,
                client_address: None,
            },
        );
    let config = (
        0u64..5,
        any::<bool>(),
        any::<[u8; 32]>(),
        proptest::collection::vec(member, 0..5),
        any::<bool>(),
        any::<bool>(),
    )
        .prop_map(
            |(version, own_key, key, mut members, sort, ban_exceptions)| {
                if sort {
                    members.sort_by_key(|m| m.id);
                    members.dedup_by_key(|m| m.id);
                }
                NetConfig {
                    version,
                    name: "n".into(),
                    admin_key: if own_key {
                        public_key(&TEST_SECRET)
                    } else {
                        key
                    },
                    members,
                    links: vec![],
                    features: NetFeatures {
                        ban_exceptions,
                        ..NetFeatures::default()
                    },
                    limits: NetLimits::default(),
                    quorum: NetQuorum::default(),
                    settings: Default::default(),
                    nick_jupes: Vec::new(),
                    oper_classes: crate::oper::default_oper_classes(),
                    p10: None,
                    registration_checks: Vec::new(),
                    sline: None,
                    services: Vec::new(),
                }
            },
        );
    (
        config,
        any::<bool>(),
        proptest::collection::vec(any::<u8>(), 0..70),
        any::<u16>(),
    )
        .prop_map(|(config, signed, junk, votes)| {
            let signature = if signed {
                config.sign(&TEST_SECRET)
            } else {
                junk
            };
            crate::event::Payload::NetworkConfig {
                config,
                signature,
                votes,
            }
        })
}

/// `[u8; 32]` as 64 lowercase hex digits in human-readable formats, raw bytes otherwise. Public for the node's Hydra
/// inject ops.
pub mod key_hex {
    use super::*;

    pub fn serialize<S: Serializer>(key: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&encoding::hex32(key))
        } else {
            key.serialize(serializer)
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 32], D::Error> {
        if !deserializer.is_human_readable() {
            return <[u8; 32]>::deserialize(deserializer);
        }
        let s = String::deserialize(deserializer)?;
        let bad = || {
            D::Error::custom(format!(
                "admin_key: expected 64 lowercase hex digits, got {s:?}"
            ))
        };
        if s.len() != 64 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(bad());
        }
        let mut key = [0u8; 32];
        for (i, byte) in key.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| bad())?;
        }
        Ok(key)
    }
}

/// [`key_hex`] for an optional key: `null` or 64 lowercase hex digits in human-readable formats.
pub mod key_hex_opt {
    use super::*;

    #[derive(Serialize, Deserialize)]
    #[serde(transparent)]
    struct Key(#[serde(with = "key_hex")] [u8; 32]);

    pub fn serialize<S: Serializer>(
        key: &Option<[u8; 32]>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        key.map(Key).serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<[u8; 32]>, D::Error> {
        Ok(Option::<Key>::deserialize(deserializer)?.map(|k| k.0))
    }
}

#[cfg(test)]
mod tests {
    /// The rules version the tests check configs at.
    const R1: u16 = crate::rules::INITIAL_RULES;

    use super::*;

    const SECRET: [u8; 32] = TEST_SECRET;
    const OTHER: [u8; 32] = [9; 32];

    fn config(version: u64) -> NetConfig {
        test_config(version)
    }

    #[test]
    fn sign_then_verify_roundtrip() {
        let c = config(1);
        let sig = c.sign(&SECRET);
        assert_eq!(sig.len(), 64);
        assert!(c.verify(&public_key(&SECRET), &sig));
        assert!(!c.verify(&public_key(&OTHER), &sig));
    }

    #[test]
    fn signing_is_deterministic() {
        assert_eq!(config(1).sign(&SECRET), config(1).sign(&SECRET));
    }

    #[test]
    fn verify_rejects_tampered_config_and_bad_bytes() {
        let c = config(1);
        let sig = c.sign(&SECRET);
        let mut tampered = c.clone();
        tampered.members.pop();
        assert!(!tampered.verify(&c.admin_key, &sig));
        assert!(!c.verify(&c.admin_key, &sig[..63]));
        assert!(!c.verify(&c.admin_key, &[]));
        let mut flipped = sig.clone();
        flipped[0] ^= 1;
        assert!(!c.verify(&c.admin_key, &flipped));
    }

    #[test]
    fn verify_rejects_invalid_point_key() {
        // y = 2 is not on the curve, so it does not decompress.
        let mut bad_key = [0u8; 32];
        bad_key[0] = 2;
        let c = config(1);
        assert!(!c.verify(&bad_key, &c.sign(&SECRET)));
    }

    #[test]
    fn total_votes_and_member_lookup() {
        let c = config(1);
        assert_eq!(c.total_votes(), 3);
        assert_eq!(c.member(ServerId(4)).map(|m| m.role), Some(NetRole::Leaf));
        assert!(c.member(ServerId(5)).is_none());
        assert_eq!(c.member_ids().len(), 4);
    }

    #[test]
    fn well_formed_needs_strictly_ascending_ids() {
        let mut c = config(1);
        assert!(c.is_well_formed());
        c.members.swap(0, 1);
        assert!(!c.is_well_formed());
        let mut d = config(1);
        d.members[1].id = ServerId(1);
        assert!(!d.is_well_formed());
    }

    #[test]
    fn accepts_first_use_needs_only_own_key_signature() {
        let c = config(1);
        assert_eq!(accepts(None, &c, &c.sign(&SECRET), 0, R1), Ok(()));
        let mut foreign = config(1);
        foreign.admin_key = public_key(&OTHER);
        assert_eq!(
            accepts(None, &foreign, &foreign.sign(&OTHER), 0, R1),
            Ok(())
        );
        assert_eq!(
            accepts(None, &foreign, &foreign.sign(&SECRET), 0, R1),
            Err(Rejection::BadSignature)
        );
    }

    #[test]
    fn accepts_rules_with_current_config() {
        let cur = config(1);
        let next = config(2);
        let sig = next.sign(&SECRET);
        assert_eq!(accepts(Some(&cur), &next, &sig, 2, R1), Ok(()));
        // Exactly half of 3 rounds down to 1; 2 * 1 = 2 <= 3.
        assert_eq!(
            accepts(Some(&cur), &next, &sig, 1, R1),
            Err(Rejection::NoMajority)
        );
        assert_eq!(
            accepts(Some(&cur), &cur, &cur.sign(&SECRET), 3, R1),
            Err(Rejection::NotNewer)
        );
        // Signed by the new key only: the current key decides after first use.
        let mut rotated = config(2);
        rotated.admin_key = public_key(&OTHER);
        assert_eq!(
            accepts(Some(&cur), &rotated, &rotated.sign(&OTHER), 3, R1),
            Err(Rejection::BadSignature)
        );
        assert_eq!(
            accepts(Some(&cur), &rotated, &rotated.sign(&SECRET), 3, R1),
            Ok(())
        );
    }

    /// A signed config binds to its network by name: a config of another network signed by the same admin key (or a
    /// rename, which has no explicit field) is refused.
    #[test]
    fn accepts_refuses_another_networks_config() {
        let cur = config(1);
        let mut other = config(2);
        other.name = format!("{}-other", cur.name);
        assert_eq!(
            accepts(Some(&cur), &other, &other.sign(&SECRET), 3, R1),
            Err(Rejection::OtherNetwork)
        );
        assert_eq!(
            accepts_signed(Some(&cur), &other, &other.sign(&SECRET), R1),
            Err(Rejection::OtherNetwork)
        );
        other.name = cur.name.to_uppercase();
        assert_eq!(
            accepts(Some(&cur), &other, &other.sign(&SECRET), 3, R1),
            Err(Rejection::OtherNetwork),
            "names compare exactly"
        );
    }

    #[test]
    fn accepts_exact_half_is_rejected() {
        let mut cur = config(1);
        cur.members[3].votes = 1; // total 4
        let next = config(2);
        let sig = next.sign(&SECRET);
        assert_eq!(
            accepts(Some(&cur), &next, &sig, 2, R1),
            Err(Rejection::NoMajority)
        );
        assert_eq!(accepts(Some(&cur), &next, &sig, 3, R1), Ok(()));
    }

    #[test]
    fn accepts_rejects_malformed() {
        let mut c = config(1);
        c.members.reverse();
        assert_eq!(
            accepts(None, &c, &c.sign(&SECRET), 0, R1),
            Err(Rejection::Invalid("members not sorted by unique id"))
        );
    }

    fn link(a: &str, b: &str) -> NetLink {
        NetLink {
            a: a.into(),
            b: b.into(),
        }
    }

    /// A member may list up to `MAX_PINS` distinct pins of each kind, either kind alone or both (a rotation lists
    /// the old and the new one).
    #[test]
    fn check_accepts_pins_of_either_kind_or_both() {
        let pins = |n: usize| -> Vec<String> { (0..n).map(|i| format!("{i:0>64}")).collect() };
        for (certs, keys) in [
            (1, 0),
            (0, 1),
            (1, 1),
            (MAX_PINS, 0),
            (0, MAX_PINS),
            (MAX_PINS, MAX_PINS),
        ] {
            let mut c = config(1);
            c.members[2].cert_sha256 = pins(certs);
            c.members[2].key_sha256 = pins(keys);
            assert_eq!(c.check(), Ok(()), "{certs} certificate and {keys} key pins");
        }
    }

    /// JSON as configs were written before key pins: `cert_sha256` one string, no `key_sha256`. It reads as one
    /// certificate pin and writes back the same; both kinds take a list too, and an empty list is left out.
    #[test]
    fn json_pins_take_one_string_or_a_list() {
        let pin = "ab".repeat(32);
        let mut m = test_member(1, NetRole::Hub, 1);
        let old = format!(
            r#"{{"id":1,"name":"s1","role":"hub","votes":1,"address":"s1:7000","cert_sha256":"{pin}","client_address":null}}"#
        );
        assert_eq!(
            serde_json::from_str::<NetMember>(&old).expect("old form"),
            m
        );
        assert_eq!(serde_json::to_string(&m).expect("json"), old);
        m.key_sha256 = vec!["cd".repeat(32), "ef".repeat(32)];
        m.cert_sha256.clear();
        let json = serde_json::to_value(&m).expect("json");
        assert_eq!(json.get("cert_sha256"), None);
        assert_eq!(json["key_sha256"], serde_json::json!(m.key_sha256));
        assert_eq!(serde_json::from_value::<NetMember>(json).expect("back"), m);
        // Binary formats carry both lists, empty or not.
        assert_eq!(encoding::decode::<NetMember>(&encoding::encode(&m)), Ok(m));
    }

    #[test]
    fn check_names_every_invalid_shape() {
        type Edit = fn(&mut NetConfig);
        let cases: [(Edit, &str); 32] = [
            (|c| c.members.clear(), "no members"),
            (
                |c| c.members[1].id = ServerId(1),
                "members not sorted by unique id",
            ),
            (|c| c.members[1].name = "s1".into(), "duplicate member name"),
            (
                |c| c.members[0].name = "10.0.0.1".into(),
                "member name is an IP literal",
            ),
            (
                |c| c.members[0].name = "::1".into(),
                "member name is an IP literal",
            ),
            (
                |c| c.members[2].cert_sha256 = vec!["AB".repeat(32)],
                "cert_sha256 is not 64 lowercase hex digits",
            ),
            (
                |c| c.members[2].cert_sha256 = vec!["ab".into()],
                "cert_sha256 is not 64 lowercase hex digits",
            ),
            (
                |c| c.members[2].key_sha256 = vec!["ab".into()],
                "key_sha256 is not 64 lowercase hex digits",
            ),
            (
                |c| c.members[2].cert_sha256.clear(),
                "member without a cert_sha256 or key_sha256 pin",
            ),
            (
                |c| {
                    c.members[2].cert_sha256 =
                        ["a", "b", "c", "d", "e"].map(|d| d.repeat(64)).to_vec()
                },
                "member with too many cert_sha256 pins",
            ),
            (
                |c| {
                    c.members[2].key_sha256 =
                        ["a", "b", "c", "d", "e"].map(|d| d.repeat(64)).to_vec()
                },
                "member with too many key_sha256 pins",
            ),
            (
                |c| c.members[2].cert_sha256.push("ab".repeat(32)),
                "duplicate cert_sha256 pin",
            ),
            (
                |c| c.members[2].key_sha256 = vec!["cd".repeat(32), "cd".repeat(32)],
                "duplicate key_sha256 pin",
            ),
            (
                |c| c.members.iter_mut().for_each(|m| m.votes = 0),
                "no votes",
            ),
            (
                |c| c.members.iter_mut().for_each(|m| m.role = NetRole::Leaf),
                "no hub",
            ),
            (
                |c| c.links.push(link("s1", "s9")),
                "link names a non-member",
            ),
            (|c| c.links.push(link("s2", "s2")), "self link"),
            (|c| c.limits.nicklen = 0, "nicklen out of range"),
            (|c| c.limits.nicklen = 16, "nicklen out of range"),
            (
                |c| c.settings.hidden_host = String::new(),
                "hidden_host is not a host name",
            ),
            (
                |c| c.settings.hidden_host = "a b".into(),
                "hidden_host is not a host name",
            ),
            (
                |c| c.settings.hidden_host = "h".repeat(64),
                "hidden_host is not a host name",
            ),
            (
                |c| c.settings.hidden_ip = "users.example".into(),
                "hidden_ip is not an IP address",
            ),
            (
                |c| c.nick_jupes = vec![String::new()],
                "nick jupe is not a nick",
            ),
            (
                |c| c.nick_jupes = vec!["a,b".into()],
                "nick jupe is not a nick",
            ),
            (
                |c| c.nick_jupes = vec!["n".repeat(16)],
                "nick jupe is not a nick",
            ),
            (
                |c| c.nick_jupes = vec!["Nick[1]".into(), "nick{1}".into()],
                "duplicate nick jupe",
            ),
            (
                |c| c.nick_jupes = (0..65).map(|i| format!("n{i}")).collect(),
                "too many nick jupes",
            ),
            (
                |c| c.members[0].address = Some("hub1".into()),
                "member address is not host:port",
            ),
            (
                |c| c.members[0].address = Some(":7000".into()),
                "member address is not host:port",
            ),
            (
                |c| c.members[0].address = Some("hub1:0".into()),
                "member address is not host:port",
            ),
            (
                |c| c.members[0].address = Some("hub 1:7000".into()),
                "member address is not host:port",
            ),
        ];
        for (edit, why) in cases {
            let mut c = config(1);
            edit(&mut c);
            assert_eq!(c.check(), Err(why));
            assert!(!c.is_well_formed());
            assert_eq!(
                accepts(None, &c, &c.sign(&SECRET), 0, R1),
                Err(Rejection::Invalid(why))
            );
        }
        let mut last = config(u64::MAX);
        assert_eq!(last.check(), Err("version exhausted"));
        last.version = u64::MAX - 1;
        assert_eq!(last.check(), Ok(()));
    }

    /// The member address is optional (per-node `[[peer]]` addresses instead): a config without any is well formed,
    /// signs and verifies, round-trips through the canonical encoding and JSON (where it may be left out), and signs
    /// other bytes than the same config with addresses.
    #[test]
    fn member_address_is_optional_in_the_signed_config() {
        let with = config(1);
        let mut without = with.clone();
        for m in &mut without.members {
            m.address = None;
        }
        assert_eq!(without.check(), Ok(()));
        let sig = without.sign(&SECRET);
        assert_eq!(accepts(None, &without, &sig, 0, R1), Ok(()));
        let back: NetConfig = encoding::decode(&without.signing_bytes()).expect("decode");
        assert_eq!(back, without);
        assert_ne!(with.signing_bytes(), without.signing_bytes());
        assert!(!with.verify(&with.admin_key, &sig));
        let mut v = serde_json::to_value(&without).expect("json");
        for m in v["members"].as_array_mut().expect("members") {
            m.as_object_mut().expect("member").remove("address");
        }
        let back: NetConfig = serde_json::from_value(v).expect("decode json");
        assert_eq!(back, without);
        let mut one = without.clone();
        one.members[0].address = Some("hub1.example.net:7000".into());
        assert_eq!(one.check(), Ok(()));
        one.members[0].address = Some("[2001:db8::1]:7000".into());
        assert_eq!(one.check(), Ok(()));
    }

    /// The public client address (hydra.md "HYDRA SERVERS advice") is optional, signed when given (a config with one
    /// encodes to other bytes, so a signature over the config without it does not cover it), JSON may omit it, and
    /// `check` takes only a `host:port` usable as one IRC parameter.
    #[test]
    fn member_client_address_is_optional_signed_and_checked() {
        let without = config(1);
        assert!(without.members.iter().all(|m| m.client_address.is_none()));
        let mut with = without.clone();
        with.members[0].client_address = Some("irc1.example.net:6697".into());
        assert_eq!(with.check(), Ok(()));
        assert_ne!(with.signing_bytes(), without.signing_bytes());
        let sig = without.sign(&SECRET);
        assert!(!with.verify(&with.admin_key, &sig));
        assert!(with.verify(&with.admin_key, &with.sign(&SECRET)));
        let back: NetConfig = encoding::decode(&with.signing_bytes()).expect("decode");
        assert_eq!(back, with);
        let mut v = serde_json::to_value(&without).expect("json");
        for m in v["members"].as_array_mut().expect("members") {
            m.as_object_mut().expect("member").remove("client_address");
        }
        let back: NetConfig = serde_json::from_value(v).expect("decode json");
        assert_eq!(back, without);
        for good in [
            "127.0.0.1:16700",
            "[2001:db8::1]:6697",
            "irc.example.net:6697",
        ] {
            with.members[0].client_address = Some(good.into());
            assert_eq!(with.check(), Ok(()), "{good}");
        }
        let long = format!("{}.net:6697", "a".repeat(MAX_CLIENT_ADDRESS_LEN));
        for bad in [
            "irc.example.net",
            ":6697",
            "::1:6697",
            "a,b:6697",
            "a b:6697",
            "h:0",
            long.as_str(),
        ] {
            with.members[0].client_address = Some(bad.into());
            assert_eq!(
                with.check(),
                Err("member client_address is not host:port"),
                "{bad}"
            );
        }
    }

    /// `uplinks`: a hub declares itself, a leaf its hub link neighbours (either link direction), a non-member none.
    #[test]
    fn uplinks_are_the_hub_itself_or_a_leafs_hub_neighbours() {
        let mut c = config(1);
        assert_eq!(c.uplinks(ServerId(1)), BTreeSet::from([ServerId(1)]));
        assert_eq!(c.uplinks(ServerId(4)), BTreeSet::from([ServerId(1)]));
        c.links.push(NetLink {
            a: "s2".into(),
            b: "s4".into(),
        });
        c.links.push(NetLink {
            a: "s4".into(),
            b: "s5".into(),
        });
        assert_eq!(
            c.uplinks(ServerId(4)),
            BTreeSet::from([ServerId(1), ServerId(2)])
        );
        assert_eq!(c.uplinks(ServerId(9)), BTreeSet::new());
    }

    #[test]
    fn first_config_takes_any_version_from_1() {
        // The signing tool stamps versions with the signing time, so a network's first config is any version >= 1.
        for version in [1, 2, 1_765_000_000_000, u64::MAX - 1] {
            let c = config(version);
            assert_eq!(
                accepts(None, &c, &c.sign(&SECRET), 0, R1),
                Ok(()),
                "{version}"
            );
        }
        let c = config(0);
        assert_eq!(
            accepts(None, &c, &c.sign(&SECRET), 0, R1),
            Err(Rejection::NotFirst)
        );
    }

    #[test]
    fn votes_above_current_total_are_rejected() {
        let cur = config(1); // 3 votes
        let next = config(2);
        let sig = next.sign(&SECRET);
        assert_eq!(accepts(Some(&cur), &next, &sig, 3, R1), Ok(()));
        assert_eq!(
            accepts(Some(&cur), &next, &sig, 4, R1),
            Err(Rejection::TooManyVotes)
        );
        assert_eq!(
            accepts(Some(&cur), &next, &sig, u16::MAX, R1),
            Err(Rejection::TooManyVotes)
        );
    }

    #[test]
    fn json_admin_key_is_hex_and_roundtrips() {
        let c = config(1);
        let v = serde_json::to_value(&c).expect("json");
        assert_eq!(v["admin_key"], encoding::hex32(&c.admin_key));
        assert_eq!(v["members"][3]["role"], "leaf");
        assert_eq!(v["members"][0]["id"], 1);
        let back: NetConfig = serde_json::from_value(v).expect("decode");
        assert_eq!(back, c);
        let bad = serde_json::json!({
            "version": 1, "name": "n", "admin_key": "XY", "members": [], "links": []
        });
        assert!(serde_json::from_value::<NetConfig>(bad).is_err());
    }

    /// Features are named in JSON and bits in binary (one byte): every combination round-trips, and an unknown name
    /// or bit is refused.
    #[test]
    fn features_are_names_in_json_and_bits_in_binary() {
        assert_eq!(encoding::encode(&NetFeatures::from_bits(5)), [5]);
        for bits in 0u8..128 {
            let f = NetFeatures::from_bits(bits);
            assert_eq!(f.bits(), bits);
            assert_eq!(
                encoding::decode::<NetFeatures>(&encoding::encode(&f)),
                Ok(f)
            );
            let named = rmp_serde::to_vec_named(&f).expect("msgpack");
            assert_eq!(rmp_serde::from_slice::<NetFeatures>(&named).ok(), Some(f));
            let json = serde_json::to_value(f).expect("json");
            assert_eq!(serde_json::from_value::<NetFeatures>(json).ok(), Some(f));
        }
        assert!(
            encoding::decode::<NetFeatures>(&[128]).is_err(),
            "unknown bit"
        );
        let all: NetFeatures = serde_json::from_value(serde_json::json!({
            "ban_exceptions": true, "setname": true, "bot_mode": true, "monitor": true,
            "standard_replies": true, "sts": true, "opmode": true
        }))
        .expect("every name");
        assert_eq!(all.bits(), 127);
        assert_eq!(
            serde_json::from_value::<NetFeatures>(serde_json::json!({ "monitor": true }))
                .ok()
                .map(|f| f.monitor),
            Some(true)
        );
        assert!(serde_json::from_value::<NetFeatures>(serde_json::json!({ "bot": true })).is_err());
    }

    #[test]
    fn features_default_off_and_are_signed() {
        let c = config(1);
        assert_eq!(c.features, NetFeatures::default());
        assert!(!c.features.ban_exceptions);
        // JSON without `features` (configs written before it existed) reads as all off.
        let mut v = serde_json::to_value(&c).expect("json");
        assert_eq!(v["features"]["ban_exceptions"], false);
        v.as_object_mut().expect("object").remove("features");
        assert_eq!(
            serde_json::from_value::<NetConfig>(v.clone()).ok(),
            Some(c.clone())
        );
        // On, it round-trips; a misspelt feature is refused.
        v["features"] = serde_json::json!({ "ban_exceptions": true });
        let on: NetConfig = serde_json::from_value(v.clone()).expect("decode");
        assert!(on.features.ban_exceptions);
        assert_eq!(
            encoding::decode::<NetConfig>(&encoding::encode(&on)),
            Ok(on.clone())
        );
        v["features"] = serde_json::json!({ "ban_exception": true });
        assert!(serde_json::from_value::<NetConfig>(v).is_err());
        // The switch is covered by the signature.
        let sig = c.sign(&SECRET);
        assert!(!on.verify(&public_key(&SECRET), &sig));
    }

    #[test]
    fn limits_default_to_ircu_and_are_signed() {
        let c = config(1);
        assert_eq!(c.limits, NetLimits { nicklen: 12 });
        assert_eq!(c.check(), Ok(()));
        // JSON without `limits` (configs written before it existed), or with an empty table, reads as the defaults.
        let mut v = serde_json::to_value(&c).expect("json");
        assert_eq!(v["limits"]["nicklen"], 12);
        v.as_object_mut().expect("object").remove("limits");
        assert_eq!(
            serde_json::from_value::<NetConfig>(v.clone()).ok(),
            Some(c.clone())
        );
        v["limits"] = serde_json::json!({});
        assert_eq!(
            serde_json::from_value::<NetConfig>(v.clone()).ok(),
            Some(c.clone())
        );
        v["limits"] = serde_json::json!({ "nicklen": 15 });
        let long: NetConfig = serde_json::from_value(v.clone()).expect("decode");
        assert_eq!(long.limits.nicklen, 15);
        assert_eq!(long.check(), Ok(()));
        assert_eq!(
            encoding::decode::<NetConfig>(&encoding::encode(&long)),
            Ok(long.clone())
        );
        v["limits"] = serde_json::json!({ "nick_len": 15 });
        assert!(serde_json::from_value::<NetConfig>(v).is_err());
        // Covered by the signature.
        assert!(!long.verify(&public_key(&SECRET), &c.sign(&SECRET)));
    }

    /// Nick jupes (IRCu `Jupe { nick }`, `hash.c` 339 `JUPEMAX` 64, 391 at most `NICKLEN` each): none by default and
    /// when absent from JSON, kept in order, covered by the signature.
    #[test]
    fn nick_jupes_default_empty_and_are_signed() {
        let c = config(1);
        assert!(c.nick_jupes.is_empty());
        let mut v = serde_json::to_value(&c).expect("json");
        assert_eq!(v["nick_jupes"], serde_json::json!([]));
        v.as_object_mut().expect("object").remove("nick_jupes");
        assert_eq!(
            serde_json::from_value::<NetConfig>(v.clone()).ok(),
            Some(c.clone())
        );
        v["nick_jupes"] = serde_json::json!(["X", "Undernet[1]"]);
        let juped: NetConfig = serde_json::from_value(v).expect("decode");
        assert_eq!(juped.nick_jupes, vec!["X", "Undernet[1]"]);
        assert_eq!(juped.check(), Ok(()));
        let mut max = c.clone();
        max.nick_jupes = (0..64).map(|i| format!("n{i}")).collect();
        max.nick_jupes.push("n".repeat(15));
        max.nick_jupes.remove(0);
        assert_eq!(max.check(), Ok(()));
        assert_eq!(
            encoding::decode::<NetConfig>(&encoding::encode(&juped)),
            Ok(juped.clone())
        );
        assert!(!juped.verify(&public_key(&SECRET), &c.sign(&SECRET)));
        assert!(juped.verify(&public_key(&SECRET), &juped.sign(&SECRET)));
    }

    #[test]
    fn postcard_roundtrip_with_raw_key() {
        let c = config(3);
        let bytes = encoding::encode(&c);
        assert_eq!(encoding::decode::<NetConfig>(&bytes), Ok(c.clone()));
        // version 3 varint, then "net" (len 3), then the 32 raw key bytes.
        assert_eq!(&bytes[..5], &[3, 3, b'n', b'e', b't']);
        assert_eq!(&bytes[5..37], &c.admin_key);
    }

    fn signed_link(c: &NetConfig, votes: u16) -> SignedNetConfig {
        SignedNetConfig {
            config: c.clone(),
            signature: c.sign(&SECRET),
            votes,
        }
    }

    #[test]
    fn verify_chain_accepts_applied_chains() {
        assert_eq!(verify_chain(&[], R1), Ok(None));
        let mut chain = vec![
            signed_link(&config(1), 0),
            signed_link(&config(2), 2),
            signed_link(&config(5), 3),
        ];
        assert_eq!(
            verify_chain(&linear_chain(chain.clone()), R1),
            Ok(Some(config(5)))
        );
        // A rotation signed by the old key, then a config signed by the new one.
        let mut rotated = config(6);
        rotated.admin_key = public_key(&OTHER);
        let mut after = config(7);
        after.admin_key = public_key(&OTHER);
        chain.push(signed_link(&rotated, 2));
        chain.push(SignedNetConfig {
            signature: after.sign(&OTHER),
            ..signed_link(&after, 2)
        });
        assert_eq!(verify_chain(&linear_chain(chain), R1), Ok(Some(after)));
    }

    #[test]
    fn verify_chain_names_the_first_refused_link() {
        assert_eq!(
            verify_chain(&linear_chain(vec![signed_link(&config(0), 0)]), R1),
            Err(ChainError {
                index: 0,
                rejection: Rejection::NotFirst
            })
        );
        let mut forged = signed_link(&config(2), 2);
        forged.signature[0] ^= 1;
        assert_eq!(
            verify_chain(&linear_chain(vec![signed_link(&config(1), 0), forged]), R1),
            Err(ChainError {
                index: 1,
                rejection: Rejection::BadSignature
            })
        );
        assert_eq!(
            verify_chain(
                &linear_chain(vec![signed_link(&config(1), 0), signed_link(&config(2), 1)]),
                R1
            ),
            Err(ChainError {
                index: 1,
                rejection: Rejection::NoMajority
            })
        );
        // An unsigned config at a huge version that carries the admin key.
        let unsigned = SignedNetConfig {
            config: config(u64::MAX - 1),
            signature: Vec::new(),
            votes: 3,
        };
        assert_eq!(
            verify_chain(
                &linear_chain(vec![signed_link(&config(1), 0), unsigned]),
                R1
            ),
            Err(ChainError {
                index: 1,
                rejection: Rejection::BadSignature
            })
        );
    }

    fn p10_table() -> crate::p10::P10Config {
        crate::p10::P10Config {
            name: "mesh.example.net".into(),
            numeric: crate::p10::ServerNumeric(9),
            description: "the mesh".into(),
            gateway: "g6".into(),
            oper_class: "oper".into(),
            uworld: vec!["services.example.net".into()],
            servers: Vec::new(),
            uplinks: vec!["services.example.net".into()],
            network_features: false,
            network_time: false,
        }
    }

    /// Gateway member `g6` (id 6), linked to hub `s1`.
    fn gateway_member() -> NetMember {
        NetMember {
            id: ServerId(6),
            name: "g6".into(),
            role: NetRole::Gateway,
            votes: 0,
            address: None,
            cert_sha256: vec!["ef".repeat(32)],
            key_sha256: Vec::new(),
            client_address: None,
        }
    }

    /// `config(version)` with gateway member `g6` on hub `s1` and the `p10` table naming it.
    fn p10_config(version: u64) -> NetConfig {
        let mut c = config(version);
        c.members.push(gateway_member());
        c.links.push(NetLink {
            a: "g6".into(),
            b: "s1".into(),
        });
        c.p10 = Some(Box::new(p10_table()));
        c
    }

    fn limits_check() -> crate::regcheck::RegCheck {
        crate::regcheck::RegCheck {
            name: "limits".into(),
            server: "ccontrol.undernet.org".into(),
            kind: crate::regcheck::CheckKind::Dronecheck,
            hold: crate::regcheck::CheckHold::Soft,
            timeout_ms: 5000,
            wait_for_sasl: true,
            on_unreachable: crate::regcheck::OnUnreachable::Accept,
            query: None,
        }
    }

    fn sline_table() -> crate::sline::SlineConfig {
        crate::sline::SlineConfig {
            hold_timeout: 30,
            hold_timeout_block: false,
        }
    }

    /// Frozen canonical encoding (the signed bytes) of `frozen_config()`.
    const FROZEN_CONFIG_BYTES: &str = "05036e6574ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c06010273310001010773313a373030300140616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261620000020273320001010773323a373030300140616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261620000030273330001010773333a373030300140616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261620000040273340100010773343a373030300140616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261620001146972632e6578616d706c652e6f72673a3636393705027835020000014063646364636463646364636463646364636463646364636463646364636463646364636463646364636463646364636463646364636463646364636463646364024064636463646364636463646364636463646364636463646364636463646364636463646364636463646364636463646364636463646364636463646364636463406365636563656365636563656365636563656365636563656365636563656365636563656365636563656365636563656365636563656365636563656365636500060267360300000140656665666566656665666566656665666566656665666566656665666566656665666566656665666566656665666566656665666566656665666566656665660000030273310273340278350273310267360273317e0f80bab70302001175736572732e6578616d706c652e6f726707302e302e302e300201580b556e6465726e65745b315d040561646d696ef1bdf5fa05000668656c706572b180a00800046f706572f1bda5fa0100067a6c6f63616c80010102010401106d6573682e6578616d706c652e6e65740908746865206d657368026736046f706572011473657276696365732e6578616d706c652e6e657400011473657276696365732e6578616d706c652e6e6574010101066c696d6974731563636f6e74726f6c2e756e6465726e65742e6f726700008827010000011e000102783581802001015804000002046f7065720561646d696e";
    /// Frozen ed25519 signature of `FROZEN_CONFIG_BYTES` under `SECRET` (RFC 8032 signing is deterministic).
    const FROZEN_CONFIG_SIGNATURE: &str = "4a62b9639e09c7777ed12dc128851f385e60d4b193e447fe1c791f0745f0cef5950d2e91436cee50f9aae9cfdf9f0b55c034af422a775126d5d9d606599b4e0b";

    /// A config with every field away from its default: every feature on, a longer nick length, a custom quorum, IRCu
    /// settings, nick jupes and an extra scoped operator class, a member client address, a P10 border on a gateway
    /// member, a registration check, an S-line table and a service member's grant.
    fn frozen_config() -> NetConfig {
        let mut c = config(5);
        c.members[3].client_address = Some("irc.example.org:6697".into());
        c.members.push(NetMember {
            id: ServerId(5),
            name: "x5".into(),
            role: NetRole::Service,
            votes: 0,
            address: None,
            cert_sha256: vec!["cd".repeat(32)],
            key_sha256: vec!["dc".repeat(32), "ce".repeat(32)],
            client_address: None,
        });
        c.links.push(NetLink {
            a: "x5".into(),
            b: "s1".into(),
        });
        c.members.push(gateway_member());
        c.links.push(NetLink {
            a: "g6".into(),
            b: "s1".into(),
        });
        // Every feature but `ban_exceptions`, which a P10 border excludes.
        c.features = NetFeatures::from_bits(126);
        c.limits.nicklen = 15;
        c.quorum = NetQuorum {
            suspend_ms: 7_200_000,
            floor_votes: 2,
        };
        c.settings.host_hiding = false;
        c.settings.hidden_host = "users.example.org".into();
        c.settings.hidden_ip = "0.0.0.0".into();
        c.nick_jupes = vec!["X".into(), "Undernet[1]".into()];
        c.oper_classes.push(OperClass {
            name: "zlocal".into(),
            privs: [crate::privs::Priv::Kill].into_iter().collect(),
            scope: OperScope::Servers(vec![ServerId(1), ServerId(4)]),
        });
        c.p10 = Some(Box::new(crate::p10::P10Config {
            network_features: true,
            network_time: true,
            ..p10_table()
        }));
        c.registration_checks = vec![limits_check()];
        c.sline = Some(sline_table());
        c.services = vec![crate::service::ServiceGrant {
            nicks: vec!["X".into()],
            oper_classes: vec!["oper".into(), "admin".into()],
            ..crate::service::ServiceGrant::new(
                "x5",
                &[
                    crate::service::Scope::Pseudo,
                    crate::service::Scope::UserOpmode,
                ],
            )
        }];
        c
    }

    /// The signed config's encoding is frozen: `frozen_config()` encodes to the golden bytes, they decode back, and
    /// the golden signature verifies. The binary form is every field in declaration order, nothing left out, so it
    /// is exactly the tuple of the fields.
    #[test]
    fn config_encoding_is_frozen() {
        let c = frozen_config();
        assert_eq!(c.check(), Ok(()));
        let bytes = c.signing_bytes();
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let unhex = |s: &str| -> Vec<u8> {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
                .collect()
        };
        assert_eq!(hex(&bytes), FROZEN_CONFIG_BYTES, "config encoding changed");
        assert_eq!(encoding::encode(&c), bytes);
        assert_eq!(
            encoding::decode::<NetConfig>(&unhex(FROZEN_CONFIG_BYTES)).as_ref(),
            Ok(&c)
        );
        let sig = c.sign(&SECRET);
        assert_eq!(hex(&sig), FROZEN_CONFIG_SIGNATURE);
        assert!(c.verify(&public_key(&SECRET), &unhex(FROZEN_CONFIG_SIGNATURE)));
        let head = (
            c.version,
            &c.name,
            c.admin_key,
            &c.members,
            &c.links,
            c.features,
            c.limits,
            c.quorum,
            &c.settings,
            &c.nick_jupes,
            &c.oper_classes,
        );
        let tail = (&c.p10, &c.registration_checks, &c.sline, &c.services);
        assert_eq!(
            bytes,
            [encoding::encode(&head), encoding::encode(&tail)].concat()
        );
    }

    /// Every field round-trips through postcard, JSON and the named MessagePack of the handover, set or unset, and
    /// inside an event. JSON leaves the unset optional tables out.
    #[test]
    fn config_round_trips_every_format() {
        let full = frozen_config();
        let plain = config(1);
        for c in [&plain, &full] {
            assert_eq!(
                encoding::decode::<NetConfig>(&c.signing_bytes()).as_ref(),
                Ok(c)
            );
            let json = serde_json::to_value(c).expect("json");
            assert_eq!(
                serde_json::from_value::<NetConfig>(json).ok().as_ref(),
                Some(c)
            );
            let mp = rmp_serde::to_vec_named(c).expect("msgpack");
            assert_eq!(
                rmp_serde::from_slice::<NetConfig>(&mp).ok().as_ref(),
                Some(c)
            );
            let ev = crate::event::Payload::NetworkConfig {
                config: c.clone(),
                signature: vec![1, 2],
                votes: 3,
            };
            assert_eq!(
                encoding::decode::<crate::event::Payload>(&encoding::encode(&ev)),
                Ok(ev)
            );
        }
        let json = serde_json::to_value(&full).expect("json");
        assert_eq!(json["p10"]["numeric"], 9);
        assert_eq!(json["registration_checks"][0]["kind"], "dronecheck");
        assert_eq!(json["sline"]["hold_timeout"], 30);
        assert_eq!(json["services"][0]["member"], "x5");
        let json = serde_json::to_value(&plain).expect("json");
        for key in ["p10", "registration_checks", "sline", "services"] {
            assert!(json.get(key).is_none(), "{key}");
        }
        // A feature bit no build knows is refused.
        let mut bytes = plain.signing_bytes();
        let head = encoding::encode(&(
            plain.version,
            &plain.name,
            plain.admin_key,
            &plain.members,
            &plain.links,
        ));
        bytes[head.len()] = 0x80;
        assert!(encoding::decode::<NetConfig>(&bytes).is_err());
    }

    #[test]
    fn registration_checks_and_sline_are_checked() {
        let plain = config(1);
        let mut bad = plain.clone();
        bad.registration_checks = vec![crate::regcheck::RegCheck {
            name: "Bad Name".into(),
            ..limits_check()
        }];
        assert!(bad.check().is_err());
        // JSON defaults: the timeout settings may be left out.
        let mut json = serde_json::to_value(&plain).expect("json");
        json["sline"] = serde_json::json!({});
        let read: NetConfig = serde_json::from_value(json).expect("reads");
        let sline = read.sline.expect("sline");
        assert_eq!(sline.hold_timeout, crate::sline::DEFAULT_HOLD_TIMEOUT);
        assert!(sline.hold_timeout_block);
        // A bad table is refused.
        let mut bad = plain.clone();
        bad.sline = Some(crate::sline::SlineConfig {
            hold_timeout: 0,
            ..sline_table()
        });
        assert!(bad.check().is_err());
    }

    #[test]
    fn client_server_name_is_a_dotted_member_name_itself() {
        assert_eq!(
            client_server_name("Oslo.NO.EU.UnderNet.org", "UnderNet"),
            "Oslo.NO.EU.UnderNet.org"
        );
        assert_eq!(client_server_name("hub1", "testnet"), "hub1.testnet");
        let mut c = config(1);
        c.members[1].name = "s2.example.net".into();
        assert_eq!(c.client_name(&c.members[0]), "s1.net");
        assert_eq!(c.client_name(&c.members[1]), "s2.example.net");
    }

    #[test]
    fn host_names() {
        for good in [
            "hub1",
            "Oslo.NO.EU.UnderNet.org",
            "a-b.c1.example",
            "x",
            &format!("{}.org", "a".repeat(59)),
        ] {
            assert!(host_name_ok(good), "{good}");
        }
        for bad in [
            "",
            "a..b",
            ".a",
            "a.",
            "-a.b",
            "a-.b",
            "a_b.example",
            "a b",
            "a*.example",
            "10.0.0.1",
            "1.2.3",
            "123",
            "::1",
            "hub1\u{e9}",
            &format!("{}.org", "a".repeat(60)),
        ] {
            assert!(!host_name_ok(bad), "{bad:?}");
        }
    }

    #[test]
    fn member_names_are_dns_names_with_unique_server_names() {
        let mut c = config(1);
        c.members[1].name = "Oslo.NO.EU.UnderNet.org".into();
        assert_eq!(c.check_member_names(), Ok(()));
        let with = |f: &dyn Fn(&mut NetConfig)| {
            let mut c = c.clone();
            f(&mut c);
            c.check_member_names()
        };
        let err = with(&|c| c.members[2].name = "s_3".into()).expect_err("underscore");
        assert!(err.contains("\"s_3\" is not a DNS host name"), "{err}");
        let err =
            with(&|c| c.members[2].name = format!("{}.org", "a".repeat(60))).expect_err("too long");
        assert!(err.contains("not a DNS host name"), "{err}");
        // A short name's `<member>.<network>` must fit HOSTLEN too.
        let err = with(&|c| c.name = "n".repeat(61)).expect_err("long network");
        assert!(err.contains("server name"), "{err}");
        // `s1` is `s1.net` to clients: no member may be called that.
        let err = with(&|c| c.members[2].name = "S1.net".into()).expect_err("clash");
        assert!(err.contains("another member's"), "{err}");
        let err = with(&|c| c.members[2].name = "oslo.no.eu.undernet.org".into())
            .expect_err("case clash");
        assert!(err.contains("another member's"), "{err}");
        // A P10 server may not take a member's client-visible name, dotted or derived.
        for taken in ["oslo.no.eu.undernet.org", "s1.net"] {
            let err = with(&|c| {
                let mut p = p10_table();
                p.name = taken.into();
                c.p10 = Some(Box::new(p));
            })
            .expect_err("p10 clash");
            assert!(err.contains("p10 name"), "{err}");
        }
    }

    #[test]
    fn names_member_matches_client_visible_names() {
        let mut c = config(1);
        c.members[1].name = "Oslo.NO.EU.UnderNet.org".into();
        for name in [
            "s1",
            "S1.NET",
            "oslo.no.eu.undernet.org",
            "OSLO.NO.EU.UNDERNET.ORG",
        ] {
            assert!(c.names_member(name), "{name}");
        }
        for name in ["s9.net", "s1.other", "oslo.no.eu", "net"] {
            assert!(!c.names_member(name), "{name}");
        }
    }

    /// `check` of the `p10` table (p10-border.md).
    #[test]
    fn p10_table_is_checked() {
        let c = p10_config(1);
        assert_eq!(c.check(), Ok(()));
        let with = |f: &dyn Fn(&mut NetConfig)| {
            let mut c = c.clone();
            f(&mut c);
            c.check()
        };
        fn p10(c: &mut NetConfig) -> &mut crate::p10::P10Config {
            c.p10.as_mut().expect("p10")
        }
        assert_eq!(
            with(&|c| p10(c).gateway = "nobody".into()),
            Err("p10 gateway is not a gateway member")
        );
        // The gateway must be a member of role gateway: a hub is not one.
        assert_eq!(
            with(&|c| p10(c).gateway = "s1".into()),
            Err("p10 gateway is not a gateway member")
        );
        assert_eq!(
            with(&|c| p10(c).uplinks.clear()),
            Err("p10 uplinks is empty")
        );
        assert_eq!(
            with(&|c| p10(c).uplinks = vec!["x.example.net".into(); crate::p10::MAX_P10_NAMES + 1]),
            Err("too many p10 uplinks")
        );
        assert_eq!(
            with(&|c| p10(c).uplinks = vec!["nodot".into()]),
            Err("p10 uplink is not a server name")
        );
        assert_eq!(
            with(&|c| p10(c).uplinks = vec!["MESH.example.net".into()]),
            Err("p10 uplink is the p10 name")
        );
        assert_eq!(
            with(&|c| p10(c).servers = vec!["*.undernet.org".into()]),
            Err("p10 uplink matches no p10 server mask")
        );
        assert_eq!(
            with(&|c| {
                p10(c).servers = vec!["*.example.net".into()];
            }),
            Ok(())
        );
        // A member's name, or its client-visible `<member>.<network>`, is no P10 uplink.
        assert_eq!(
            with(&|c| p10(c).uplinks = vec!["s2.net".into()]),
            Err("p10 uplink is a member name")
        );
        assert_eq!(
            with(&|c| c.p10.as_mut().expect("p10").oper_class = "nope".into()),
            Err("p10 oper_class is not a class")
        );
        assert_eq!(
            with(&|c| c.p10.as_mut().expect("p10").name = "s2".into()),
            Err("p10 name is not a server name")
        );
        assert_eq!(
            with(&|c| c.members[1].name = "mesh.example.net".into()),
            Err("p10 name is a member name")
        );
        assert_eq!(
            with(&|c| c.features.ban_exceptions = true),
            Err("ban_exceptions with a p10 border")
        );
        assert_eq!(
            with(&|c| c.p10.as_mut().expect("p10").numeric = crate::p10::ServerNumeric(5000)),
            Err("p10 numeric above 4095")
        );
    }

    /// The P10 numerics of the mesh's servers (p10-border.md "Presentation to P10"): the gateway's numeric plus each
    /// member's id, and the Hydra server at the gateway's plus 1023, all within 0..=4095 and distinct.
    #[test]
    fn p10_member_numerics_are_checked() {
        let c = p10_config(1);
        let p10 = c.p10.as_deref().expect("p10");
        assert_eq!(
            c.p10_member_servers(),
            vec![
                (
                    ServerId(1),
                    crate::p10::ServerNumeric(10),
                    "s1.net".to_string()
                ),
                (
                    ServerId(2),
                    crate::p10::ServerNumeric(11),
                    "s2.net".to_string()
                ),
                (
                    ServerId(3),
                    crate::p10::ServerNumeric(12),
                    "s3.net".to_string()
                ),
                (
                    ServerId(4),
                    crate::p10::ServerNumeric(13),
                    "s4.net".to_string()
                ),
            ],
            "every member but the gateway"
        );
        assert_eq!(p10.hydra_numeric(), Some(crate::p10::ServerNumeric(1032)));
        assert_eq!(p10.hydra_name(), "hydra.mesh.example.net");
        let with = |f: &dyn Fn(&mut NetConfig)| {
            let mut c = c.clone();
            f(&mut c);
            c.check()
        };
        let numeric = |n: u16| {
            move |c: &mut NetConfig| {
                c.p10.as_mut().expect("p10").numeric = crate::p10::ServerNumeric(n);
            }
        };
        // The Hydra server needs room: 3072 + 1023 = 4095 is the last numeric.
        assert_eq!(
            with(&numeric(3073)),
            Err("p10 numeric leaves no room for the Hydra server (numeric + 1023 above 4095)")
        );
        assert_eq!(with(&numeric(3072)), Ok(()));
        assert_eq!(
            with(&|c| {
                numeric(3000)(c);
                c.members[3].id = ServerId(1100);
                let g = c.members.len() - 1;
                c.members[g].id = ServerId(2000);
            }),
            Err("p10 numeric of a member (numeric + member id) above 4095")
        );
        assert_eq!(
            with(&|c| c.members[0].id = ServerId(0)),
            Err("p10 numeric of a member (member id 0) is the gateway's numeric")
        );
        assert_eq!(
            with(&|c| {
                c.members[3].id = ServerId(1023);
                let g = c.members.len() - 1;
                c.members[g].id = ServerId(2000);
            }),
            Err("p10 numeric of a member (member id 1023) is the Hydra server's numeric")
        );
        // A gateway member is no P10 server of its own: its id may be anything in range.
        assert_eq!(
            with(&|c| {
                let g = c.members.len() - 1;
                c.members[g].id = ServerId(1023);
            }),
            Ok(())
        );
        assert_eq!(
            with(&|c| c.members[1].name = "hydra.mesh.example.net".into()),
            Err("p10 Hydra server name (hydra.<name>) is a member name")
        );
        assert_eq!(
            with(&|c| c.p10.as_mut().expect("p10").uplinks = vec!["hydra.mesh.example.net".into()]),
            Err("p10 uplink is the Hydra server's name")
        );
        assert_eq!(
            with(&|c| c.p10.as_mut().expect("p10").name = format!("{}.net", "a".repeat(55))),
            Err("p10 name too long for the Hydra server's name (hydra.<name>)")
        );
    }

    /// `check` of gateway members (p10-border.md): zero votes, no address or client address, no service grant, at
    /// least one link and only to hubs, and only with a `p10` table. Several may exist.
    #[test]
    fn gateway_members_are_checked() {
        let c = p10_config(1);
        assert_eq!(c.check(), Ok(()));
        let with = |f: &dyn Fn(&mut NetConfig)| {
            let mut c = c.clone();
            f(&mut c);
            c.check()
        };
        let gw = |c: &mut NetConfig| -> usize {
            c.members.iter().position(|m| m.name == "g6").expect("g6")
        };
        assert_eq!(
            with(&|c| {
                let i = gw(c);
                c.members[i].votes = 1;
            }),
            Err("gateway member with votes")
        );
        assert_eq!(
            with(&|c| {
                let i = gw(c);
                c.members[i].address = Some("g6.example.net:7000".into());
            }),
            Err("gateway member with an address")
        );
        assert_eq!(
            with(&|c| {
                let i = gw(c);
                c.members[i].client_address = Some("g6.example.net:6697".into());
            }),
            Err("gateway member with a client_address")
        );
        assert_eq!(
            with(&|c| c.links.retain(|l| l.a != "g6" && l.b != "g6")),
            Err("gateway member without a link")
        );
        assert_eq!(
            with(&|c| c.links.push(NetLink {
                a: "s4".into(),
                b: "g6".into(),
            })),
            Err("gateway member linked to a non-hub")
        );
        assert_eq!(
            with(&|c| c.p10 = None),
            Err("gateway member without a p10 table")
        );
        // A grant for a gateway member names no service member.
        assert_eq!(
            with(&|c| c.services = vec![crate::service::ServiceGrant::new(
                "g6",
                &[crate::service::Scope::Pseudo]
            )]),
            Err("service grant names no service member")
        );
        // A second gateway member (a standby) on another hub.
        assert_eq!(
            with(&|c| {
                let mut g = gateway_member();
                g.id = ServerId(7);
                g.name = "g7".into();
                c.members.push(g);
                c.links.push(NetLink {
                    a: "g7".into(),
                    b: "s2".into(),
                });
            }),
            Ok(())
        );
    }

    #[test]
    fn role_variant_indices_are_append_only() {
        assert_eq!(encoding::encode(&NetRole::Hub), [0]);
        assert_eq!(encoding::encode(&NetRole::Leaf), [1]);
        assert_eq!(encoding::encode(&NetRole::Service), [2]);
        assert_eq!(encoding::encode(&NetRole::Gateway), [3]);
    }
}
