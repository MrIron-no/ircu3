//! `NetConfig`'s serde.
//!
//! - **Binary formats** (the canonical postcard encoding that is signed and logged, the named MessagePack of the
//!   handover): every field, in declaration order, always present. A positional reader (postcard) has no defaults, so
//!   an optional table is an `Option` and an empty list an empty sequence; nothing is left out.
//! - **Human-readable formats** (JSON, TOML): a table of named fields. Every field after `links` may be omitted when
//!   reading (its default); when writing, `p10` and `sline` are left out when `None` and `registration_checks` and
//!   `services` when empty.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::{
    NetConfig, NetFeatures, NetLimits, NetLink, NetMember, NetQuorum, NetSettings, key_hex,
};
use crate::oper::OperClass;
use crate::p10::P10Config;
use crate::regcheck::RegCheck;
use crate::service::ServiceGrant;
use crate::sline::SlineConfig;

/// The fields as written: in a human-readable format the optional ones are left out when unset (`human`).
struct NetConfigOut<'a> {
    config: &'a NetConfig,
    human: bool,
}

impl Serialize for NetConfigOut<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let c = self.config;
        let skip_p10 = self.human && c.p10.is_none();
        let skip_checks = self.human && c.registration_checks.is_empty();
        let skip_sline = self.human && c.sline.is_none();
        let skip_services = self.human && c.services.is_empty();
        let skipped = [skip_p10, skip_checks, skip_sline, skip_services]
            .iter()
            .filter(|s| **s)
            .count();
        let mut s = serializer.serialize_struct("NetConfig", 15 - skipped)?;
        s.serialize_field("version", &c.version)?;
        s.serialize_field("name", &c.name)?;
        s.serialize_field("admin_key", &AdminKey(&c.admin_key))?;
        s.serialize_field("members", &c.members)?;
        s.serialize_field("links", &c.links)?;
        s.serialize_field("features", &c.features)?;
        s.serialize_field("limits", &c.limits)?;
        s.serialize_field("quorum", &c.quorum)?;
        s.serialize_field("settings", &c.settings)?;
        s.serialize_field("nick_jupes", &c.nick_jupes)?;
        s.serialize_field("oper_classes", &c.oper_classes)?;
        if !skip_p10 {
            s.serialize_field("p10", &c.p10)?;
        }
        if !skip_checks {
            s.serialize_field("registration_checks", &c.registration_checks)?;
        }
        if !skip_sline {
            s.serialize_field("sline", &c.sline)?;
        }
        if !skip_services {
            s.serialize_field("services", &c.services)?;
        }
        s.end()
    }
}

/// `admin_key` through [`key_hex`].
struct AdminKey<'a>(&'a [u8; 32]);

impl Serialize for AdminKey<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        key_hex::serialize(self.0, serializer)
    }
}

/// The named form of human-readable formats, as read.
#[derive(Deserialize)]
struct NetConfigFields {
    version: u64,
    name: String,
    #[serde(with = "key_hex")]
    admin_key: [u8; 32],
    members: Vec<NetMember>,
    links: Vec<NetLink>,
    #[serde(default)]
    features: NetFeatures,
    #[serde(default)]
    limits: NetLimits,
    #[serde(default)]
    quorum: NetQuorum,
    #[serde(default)]
    settings: NetSettings,
    #[serde(default)]
    nick_jupes: Vec<String>,
    #[serde(default = "crate::oper::default_oper_classes")]
    oper_classes: Vec<OperClass>,
    #[serde(default)]
    p10: Option<Box<P10Config>>,
    #[serde(default)]
    registration_checks: Vec<RegCheck>,
    #[serde(default)]
    sline: Option<SlineConfig>,
    #[serde(default)]
    services: Vec<ServiceGrant>,
}

/// The binary form, as read: every field, in order.
#[derive(Deserialize)]
struct NetConfigBinary {
    version: u64,
    name: String,
    #[serde(with = "key_hex")]
    admin_key: [u8; 32],
    members: Vec<NetMember>,
    links: Vec<NetLink>,
    features: NetFeatures,
    limits: NetLimits,
    quorum: NetQuorum,
    settings: NetSettings,
    nick_jupes: Vec<String>,
    oper_classes: Vec<OperClass>,
    p10: Option<Box<P10Config>>,
    registration_checks: Vec<RegCheck>,
    sline: Option<SlineConfig>,
    services: Vec<ServiceGrant>,
}

/// The same fields of `$from` as a [`NetConfig`].
macro_rules! into_config {
    ($from:ident) => {
        NetConfig {
            version: $from.version,
            name: $from.name,
            admin_key: $from.admin_key,
            members: $from.members,
            links: $from.links,
            features: $from.features,
            limits: $from.limits,
            quorum: $from.quorum,
            settings: $from.settings,
            nick_jupes: $from.nick_jupes,
            oper_classes: $from.oper_classes,
            p10: $from.p10,
            registration_checks: $from.registration_checks,
            sline: $from.sline,
            services: $from.services,
        }
    };
}

impl Serialize for NetConfig {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let human = serializer.is_human_readable();
        NetConfigOut {
            config: self,
            human,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for NetConfig {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<NetConfig, D::Error> {
        if deserializer.is_human_readable() {
            let f = NetConfigFields::deserialize(deserializer)?;
            Ok(into_config!(f))
        } else {
            let f = NetConfigBinary::deserialize(deserializer)?;
            Ok(into_config!(f))
        }
    }
}

/// `NetMember` as written: every field in a binary format; in a human-readable one an empty pin list is left out and
/// a single pin is a string, so a member with one certificate pin reads as configs always wrote it.
impl Serialize for NetMember {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let human = serializer.is_human_readable();
        let skip_cert = human && self.cert_sha256.is_empty();
        let skip_key = human && self.key_sha256.is_empty();
        let skipped = usize::from(skip_cert) + usize::from(skip_key);
        let mut s = serializer.serialize_struct("NetMember", 8 - skipped)?;
        s.serialize_field("id", &self.id)?;
        s.serialize_field("name", &self.name)?;
        s.serialize_field("role", &self.role)?;
        s.serialize_field("votes", &self.votes)?;
        s.serialize_field("address", &self.address)?;
        if skip_cert {
            s.skip_field("cert_sha256")?;
        } else {
            s.serialize_field("cert_sha256", &Pins(&self.cert_sha256, human))?;
        }
        if skip_key {
            s.skip_field("key_sha256")?;
        } else {
            s.serialize_field("key_sha256", &Pins(&self.key_sha256, human))?;
        }
        s.serialize_field("client_address", &self.client_address)?;
        s.end()
    }
}

/// A pin list: one pin as a string in a human-readable format, else a sequence.
struct Pins<'a>(&'a [String], bool);

impl Serialize for Pins<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            [one] if self.1 => serializer.serialize_str(one),
            all => all.serialize(serializer),
        }
    }
}
