//! `ircd network verify`: checks a signed network config chain against the network's root key, offline, and
//! derives what a service outside the mesh needs from it (the members' certificate and key pins of cservice-api's
//! `irc.member_pins`).
//!
//! - **Root key**: the network admin's ed25519 public key, 64 hex digits, as every member pins it
//!   (`network_admin_key` in node.toml). It is the only trust anchor: where the chain came from (the admin API's
//!   `GET /network-chain`, a node's `network_cache` file, a copy) does not matter, the transport is untrusted.
//! - **Input** ([`parse_chain`]): JSON, either a chain object `{"chain": [<ChainEntry>, …]}` (`GET /network-chain`,
//!   a seed's reply, a node's network cache, whose other keys are ignored) or one signed config `{"config", "signature"}`
//!   as `ircd network sign` writes it (a chain of that one entry, so it verifies only as a first config).
//! - **Verification** ([`verify`]): [`netconfig::verify_chain_rooted`], the node's own trust check, under the root key:
//!   every config signed by its parent's admin key (the root by the root key), versions ascending, quorum proofs
//!   holding, merges recomputed, no foreign root merged in. An empty chain is refused (nothing is signed yet).
//! - **Output**: a human summary of the verified head ([`summary`]), or with `--member-pins yaml|json` exactly the
//!   `irc.member_pins` block of cservice-api's config ([`member_pins`]): one `{name, cert_sha256, key_sha256}` per
//!   member of the head config, in member id order, `name` the member's signed name; each pin kind is one string,
//!   a list when the member has several, and left out when it has none (as network.toml writes them).

use std::collections::BTreeMap;

use anyhow::{Context, bail};
use ircu3_core::netconfig::{
    self, ChainEntry, ChainError, EntryId, NetConfig, NetRole, Rejection, SignedNetConfig,
    linear_chain,
};
use serde::{Deserialize, Serialize};

use crate::netadmin::SignedConfig;

/// The format of `--member-pins`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinsFormat {
    Yaml,
    Json,
}

impl std::str::FromStr for PinsFormat {
    type Err = String;

    fn from_str(s: &str) -> Result<PinsFormat, String> {
        match s {
            "yaml" => Ok(PinsFormat::Yaml),
            "json" => Ok(PinsFormat::Json),
            other => Err(format!("--member-pins {other:?}: expected yaml or json")),
        }
    }
}

/// The root key given as 64 hex digits (surrounding whitespace ignored).
pub fn parse_root_key(text: &str) -> anyhow::Result<[u8; 32]> {
    let mut key = [0u8; 32];
    hex::decode_to_slice(text.trim(), &mut key)
        .map_err(|_| anyhow::anyhow!("the admin key is not 64 hex digits"))?;
    Ok(key)
}

/// A chain object: `GET /network-chain`, a seed's reply, a network cache (its `seeds` ignored).
#[derive(Deserialize)]
struct ChainDoc {
    chain: Vec<ChainEntry>,
}

/// The chain in `bytes` (see the module docs for the forms taken).
pub fn parse_chain(bytes: &[u8]) -> anyhow::Result<Vec<ChainEntry>> {
    let value: serde_json::Value = serde_json::from_slice(bytes).context("not JSON")?;
    if value.get("chain").is_some() {
        let doc: ChainDoc = serde_json::from_value(value).context("not a network config chain")?;
        return Ok(doc.chain);
    }
    if value.get("config").is_some() {
        let signed: SignedConfig =
            serde_json::from_value(value).context("not a signed network config")?;
        let signature = signed.signature_bytes()?;
        return Ok(linear_chain(vec![SignedNetConfig {
            config: signed.config,
            signature,
            votes: 0,
        }]));
    }
    bail!(
        "neither a network config chain ({{\"chain\": [..]}}) nor a signed config ({{\"config\", \"signature\"}})"
    )
}

/// Why a chain did not verify.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VerifyError {
    #[error("the network config chain is empty (no config has been signed yet)")]
    Empty,
    #[error(
        "network config chain entry {index} is rooted at admin key {found}, not the given admin key"
    )]
    WrongRoot { index: usize, found: String },
    #[error("{0}")]
    Chain(ChainError),
}

/// A chain that verified, and its head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub root: [u8; 32],
    pub head: NetConfig,
    pub head_id: EntryId,
    pub signed: usize,
    pub merged: usize,
}

/// `chain` verified rooted at `root` ([`netconfig::verify_chain_rooted`]) at the highest rules version this build
/// applies; an empty chain is refused.
pub fn verify(chain: &[ChainEntry], root: &[u8; 32]) -> Result<Verified, VerifyError> {
    verify_at(chain, root, ircu3_core::rules::SUPPORTED_MAX_RULES)
}

/// [`verify`] at rules version `rules_version`.
pub fn verify_at(
    chain: &[ChainEntry],
    root: &[u8; 32],
    rules_version: u16,
) -> Result<Verified, VerifyError> {
    let head = match netconfig::verify_chain_rooted(chain, Some(*root), rules_version) {
        Ok(Some(head)) => head,
        Ok(None) => return Err(VerifyError::Empty),
        Err(ChainError {
            index,
            rejection: Rejection::WrongRoot,
        }) => {
            let found = chain[index]
                .signed_config()
                .map_or_else(String::new, |c| hex::encode(c.admin_key));
            return Err(VerifyError::WrongRoot { index, found });
        }
        Err(e) => return Err(VerifyError::Chain(e)),
    };
    let signed = chain
        .iter()
        .filter(|e| matches!(e, ChainEntry::Signed { .. }))
        .count();
    let head_id = netconfig::chain_head_id(chain).ok_or(VerifyError::Empty)?;
    Ok(Verified {
        root: *root,
        head,
        head_id,
        signed,
        merged: chain.len() - signed,
    })
}

/// The human summary of a verified chain.
pub fn summary(v: &Verified) -> String {
    let c = &v.head;
    let mut out = String::new();
    let mut line = |s: String| {
        out.push_str(&s);
        out.push('\n');
    };
    line(format!(
        "verified: network {} rooted at admin key {}",
        c.name,
        hex::encode(v.root)
    ));
    line(format!(
        "head: version {}, entry {}; chain entries: {} ({} signed, {} merged)",
        c.version,
        hex::encode(v.head_id.0),
        v.signed + v.merged,
        v.signed,
        v.merged
    ));
    line(format!(
        "next config must be signed by admin key {}",
        hex::encode(c.admin_key)
    ));
    line(format!(
        "members: {} (total votes {})",
        c.members.len(),
        c.total_votes()
    ));
    for m in &c.members {
        let role = match m.role {
            NetRole::Hub => "hub",
            NetRole::Leaf => "leaf",
            NetRole::Service => "service",
            NetRole::Gateway => "gateway",
        };
        let mut pins = String::new();
        for (field, list) in [
            ("cert_sha256", &m.cert_sha256),
            ("key_sha256", &m.key_sha256),
        ] {
            if !list.is_empty() {
                pins.push_str(&format!(" {field} {}", list.join(",")));
            }
        }
        line(format!(
            "  {} id {} {} votes {}{pins} (client name {})",
            m.name,
            m.id.0,
            role,
            m.votes,
            c.client_name(m)
        ));
    }
    for g in &c.services {
        let scopes: Vec<&str> = g.scopes.iter().map(|s| s.name()).collect();
        line(format!(
            "service {}: scopes {} nicks {} max_pseudo_users {} umodes {:?} gline_max_ms {} oper_classes {}",
            g.member,
            scopes.join(","),
            g.nicks.join(","),
            g.max_pseudo_users,
            g.umodes,
            g.gline_max_ms,
            if g.oper_classes.is_empty() {
                "-".to_string()
            } else {
                g.oper_classes.join(",")
            }
        ));
    }
    if let Some(p10) = c.p10.as_deref() {
        line(format!(
            "p10 border: {} numeric {} on gateway {} uplinks {}",
            p10.name,
            p10.numeric.0,
            p10.gateway,
            p10.uplinks.join(",")
        ));
    }
    out
}

/// One entry of cservice-api's `irc.member_pins`.
#[derive(Serialize)]
struct MemberPin<'a> {
    name: &'a str,
    #[serde(skip_serializing_if = "PinList::is_empty")]
    cert_sha256: PinList,
    #[serde(skip_serializing_if = "PinList::is_empty")]
    key_sha256: PinList,
}

/// A member's pins of one kind, lowercase: one string when there is one, else a list.
#[derive(Serialize)]
#[serde(untagged)]
enum PinList {
    One(String),
    Many(Vec<String>),
}

impl PinList {
    fn new(mut pins: Vec<String>) -> PinList {
        if pins.len() == 1 {
            PinList::One(pins.remove(0))
        } else {
            PinList::Many(pins)
        }
    }

    fn is_empty(&self) -> bool {
        matches!(self, PinList::Many(v) if v.is_empty())
    }

    /// The YAML lines of `field` (indented as an entry's key), or none when empty. JSON string literals are YAML
    /// double-quoted scalars, so no YAML library is needed.
    fn yaml(&self, field: &str) -> anyhow::Result<String> {
        Ok(match self {
            PinList::One(p) => format!("      {field}: {}\n", serde_json::to_string(p)?),
            PinList::Many(v) if v.is_empty() => String::new(),
            PinList::Many(v) => {
                let mut out = format!("      {field}:\n");
                for p in v {
                    out.push_str(&format!("        - {}\n", serde_json::to_string(p)?));
                }
                out
            }
        })
    }
}

#[derive(Serialize)]
struct IrcPins<'a> {
    member_pins: Vec<MemberPin<'a>>,
}

#[derive(Serialize)]
struct PinsDoc<'a> {
    irc: IrcPins<'a>,
}

/// The `irc.member_pins` block of cservice-api's config for the members of `config` (in member id order), as a
/// YAML or JSON document holding only that key. Refuses a config in which two members share a pin (cservice-api
/// refuses duplicate pins).
pub fn member_pins(config: &NetConfig, format: PinsFormat) -> anyhow::Result<String> {
    let mut seen: BTreeMap<(&str, String), &str> = BTreeMap::new();
    let mut pins = Vec::with_capacity(config.members.len());
    for m in &config.members {
        let mut kinds = Vec::with_capacity(2);
        for (field, list) in [
            ("cert_sha256", &m.cert_sha256),
            ("key_sha256", &m.key_sha256),
        ] {
            let mut lower = Vec::with_capacity(list.len());
            for p in list {
                let pin = p.to_ascii_lowercase();
                if let Some(other) = seen.insert((field, pin.clone()), &m.name)
                    && other != m.name
                {
                    bail!(
                        "members {other} and {} share {field} {pin}: cservice-api refuses duplicate pins",
                        m.name
                    );
                }
                lower.push(pin);
            }
            kinds.push(PinList::new(lower));
        }
        let key_sha256 = kinds.pop().expect("two kinds");
        let cert_sha256 = kinds.pop().expect("two kinds");
        pins.push(MemberPin {
            name: &m.name,
            cert_sha256,
            key_sha256,
        });
    }
    Ok(match format {
        PinsFormat::Json => {
            let doc = PinsDoc {
                irc: IrcPins { member_pins: pins },
            };
            format!("{}\n", serde_json::to_string_pretty(&doc)?)
        }
        PinsFormat::Yaml => {
            let mut out = String::from("irc:\n  member_pins:\n");
            for p in &pins {
                out.push_str(&format!("    - name: {}\n", serde_json::to_string(p.name)?));
                out.push_str(&p.cert_sha256.yaml("cert_sha256")?);
                out.push_str(&p.key_sha256.yaml("key_sha256")?);
            }
            out
        }
    })
}

/// What `ircd network verify` prints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub stdout: String,
    pub stderr: String,
}

/// `ircd network verify`: the chain in `bytes` verified rooted at `root`, then the summary on stdout, or with
/// `pins` the `irc.member_pins` block on stdout and the summary on stderr. Any failure is an error (and nothing is
/// printed), so the command exits non-zero.
pub fn run(bytes: &[u8], root: &[u8; 32], pins: Option<PinsFormat>) -> anyhow::Result<Report> {
    let chain = parse_chain(bytes)?;
    let verified = verify(&chain, root)?;
    let text = summary(&verified);
    Ok(match pins {
        None => Report {
            stdout: text,
            stderr: String::new(),
        },
        Some(format) => Report {
            stdout: member_pins(&verified.head, format)?,
            stderr: text,
        },
    })
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;
