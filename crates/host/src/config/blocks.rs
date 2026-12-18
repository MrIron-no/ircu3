//! The blocks of `node.toml`: `[[client]]` (IRCu's `Client` blocks), `[[class]]` (IRCu's
//! connection classes) and `[caps]` (IRCu's `FEAT_CAP_*`). Parsed, validated and stored in
//! the server config; enforced at registration (client blocks) and at capability negotiation (caps). IRCu's `Kill` blocks (`[[kill]]`) are
//! refused: bans are network-wide. `[sts]` is this server's IRCv3 STS policy.

use ircu3_core::ipmask::ipmask_parse;
use ircu3_irc::caps::StsPolicy;
use ircu3_irc::config::{
    CapToggles, ClientBlock, ConnClass, DEFAULT_CLASS, DEFAULT_CLASS_PINGFREQ_SECS,
    DEFAULT_CLASS_SENDQ, DEFAULT_CLIENT_MAXLINKS,
};
use serde::Deserialize;

/// Longest mask accepted.
const TEXT_MAX: usize = 160;

/// A mask: 1..=[`TEXT_MAX`] printable ASCII characters, no spaces.
fn mask(s: &str) -> bool {
    (1..=TEXT_MAX).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic())
}

/// `user@rest` split as IRCu's parser does at the first `@` (`ircd_parser.y` `clienthost`, `clientip`).
fn split_user(s: &str) -> (Option<&str>, &str) {
    match s.split_once('@') {
        Some((user, rest)) => (Some(user), rest),
        None => (None, s),
    }
}

/// One `[[class]]` entry of `node.toml` (IRCu's `Class { name; pingfreq; maxflood; maxlinks; sendq; }`, the user
/// decision that reverses the refusal of classes). `recvq` is accepted for `maxflood`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ClassEntry {
    name: String,
    /// Bytes (IRCu `sendq`; default 512 KiB).
    sendq: Option<usize>,
    /// Bytes (IRCu `maxflood`; default `[flood] client_flood`).
    #[serde(alias = "recvq")]
    maxflood: Option<usize>,
    /// Seconds (IRCu `pingfreq`; default 90).
    pingfreq: Option<u64>,
    /// Clients in the class at once (IRCu `maxlinks`; default 0: no limit).
    maxlinks: Option<u32>,
}

/// Validates the `[[class]]` entries; `client_flood` is `[flood] client_flood` (the default `maxflood`, as IRCu's
/// `add_class` falls back to `CLIENT_FLOOD`). An error is `(field, reason)`.
pub(super) fn class_config(
    entries: Vec<ClassEntry>,
    client_flood: usize,
) -> Result<Vec<ConnClass>, (&'static str, String)> {
    let mut out: Vec<ConnClass> = Vec::with_capacity(entries.len());
    for (i, e) in entries.into_iter().enumerate() {
        if !mask(&e.name) {
            return Err((
                "class.name",
                format!("class {i}: {:?} is not a class name", e.name),
            ));
        }
        if out.iter().any(|c| c.name == e.name) {
            return Err((
                "class.name",
                format!("class {i}: {:?} is defined twice", e.name),
            ));
        }
        let positive = |field: &'static str, v: Option<usize>, default: usize| match v {
            Some(0) => Err((field, format!("class {:?}: must be greater than 0", e.name))),
            v => Ok(v.unwrap_or(default)),
        };
        let sendq = positive("class.sendq", e.sendq, DEFAULT_CLASS_SENDQ)?;
        let maxflood = positive("class.maxflood", e.maxflood, client_flood)?;
        if e.pingfreq == Some(0) {
            return Err((
                "class.pingfreq",
                format!("class {:?}: must be greater than 0", e.name),
            ));
        }
        out.push(ConnClass {
            pingfreq_secs: e.pingfreq.unwrap_or(DEFAULT_CLASS_PINGFREQ_SECS),
            name: e.name,
            sendq,
            maxflood,
            maxlinks: e.maxlinks.unwrap_or(0),
        });
    }
    Ok(out)
}

/// One `[[client]]` entry of `node.toml` (IRCu's `Client { host; ip; username; password; class; maxlinks; port; }`;
/// ircu3 takes an argon2id `password_hash`).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ClientEntry {
    host: Option<String>,
    ip: Option<String>,
    username: Option<String>,
    password_hash: Option<String>,
    /// A `[[class]]` name (or `default`); none: the default class.
    class: Option<String>,
    maxlinks: Option<u32>,
    port: Option<u16>,
}

/// Validates the `[[client]]` entries (IRCu's `clientblock`) against the `[[class]]`es; an error is
/// `(field, reason)`.
pub(super) fn client_config(
    entries: Vec<ClientEntry>,
    classes: &[ConnClass],
) -> Result<Vec<ClientBlock>, (&'static str, String)> {
    let mut out = Vec::with_capacity(entries.len());
    for (i, e) in entries.into_iter().enumerate() {
        if let Some(class) = e
            .class
            .as_deref()
            .filter(|c| *c != DEFAULT_CLASS && !classes.iter().any(|k| k.name == *c))
        {
            return Err((
                "client.class",
                format!("block {i}: no [[class]] named {class:?}"),
            ));
        }
        let mut username = e.username;
        // IRCu: `user@` in `host` or `ip` sets the username mask (the last one given wins there; here only one may).
        let mut take_user =
            |field: &'static str, value: &str| -> Result<String, (&'static str, String)> {
                let (user, rest) = split_user(value);
                if let Some(u) = user {
                    if username.is_some() {
                        return Err((
                            field,
                            format!("block {i}: the username mask is given twice"),
                        ));
                    }
                    username = Some(u.to_string());
                }
                Ok(rest.to_string())
            };
        let host = e
            .host
            .as_deref()
            .map(|h| take_user("client.host", h))
            .transpose()?;
        let ip =
            e.ip.as_deref()
                .map(|p| take_user("client.ip", p))
                .transpose()?;
        if let Some(h) = host.as_deref().filter(|h| !mask(h)) {
            return Err((
                "client.host",
                format!("block {i}: {h:?} is not a host mask"),
            ));
        }
        if let Some(p) = ip
            .as_deref()
            .filter(|p| !mask(p) || ipmask_parse(p).is_none())
        {
            return Err(("client.ip", format!("block {i}: {p:?} is not an IP mask")));
        }
        // IRCu: an empty username mask matches clients whose ident lookup failed.
        if let Some(u) = username.as_deref().filter(|u| !u.is_empty() && !mask(u)) {
            return Err((
                "client.username",
                format!("block {i}: {u:?} is not a username mask"),
            ));
        }
        if let Some(phc) = &e.password_hash {
            crate::auth::check_phc(phc).map_err(|why| {
                (
                    "client.password_hash",
                    format!(
                        "block {i}: {why}; expected an argon2id PHC string ($argon2id$...) as printed by `ircd hash-password`"
                    ),
                )
            })?;
        }
        let maxlinks = e.maxlinks.unwrap_or(DEFAULT_CLIENT_MAXLINKS);
        if !(1..=DEFAULT_CLIENT_MAXLINKS).contains(&maxlinks) {
            return Err((
                "client.maxlinks",
                format!("block {i}: must be 1 to {DEFAULT_CLIENT_MAXLINKS}"),
            ));
        }
        out.push(ClientBlock {
            class: e.class,
            username,
            host,
            ip,
            password_hash: e.password_hash,
            maxlinks,
            port: e.port.unwrap_or(0),
        });
    }
    Ok(out)
}

/// The `[caps]` table of `node.toml`: one key per capability name, each defaulting to on.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub(super) struct CapsFile {
    account_notify: Option<bool>,
    away_notify: Option<bool>,
    chghost: Option<bool>,
    echo_message: Option<bool>,
    extended_join: Option<bool>,
    invite_notify: Option<bool>,
    userhost_in_names: Option<bool>,
    message_tags: Option<bool>,
    server_time: Option<bool>,
    account_tag: Option<bool>,
    sasl: Option<bool>,
    multi_prefix: Option<bool>,
    batch: Option<bool>,
    labeled_response: Option<bool>,
}

/// `[caps]` over the defaults (every capability on).
pub(super) fn caps_config(f: &CapsFile) -> CapToggles {
    let mut c = CapToggles::ALL_ON;
    for (slot, v) in [
        (&mut c.account_notify, f.account_notify),
        (&mut c.away_notify, f.away_notify),
        (&mut c.chghost, f.chghost),
        (&mut c.echo_message, f.echo_message),
        (&mut c.extended_join, f.extended_join),
        (&mut c.invite_notify, f.invite_notify),
        (&mut c.userhost_in_names, f.userhost_in_names),
        (&mut c.message_tags, f.message_tags),
        (&mut c.server_time, f.server_time),
        (&mut c.account_tag, f.account_tag),
        (&mut c.sasl, f.sasl),
        (&mut c.multi_prefix, f.multi_prefix),
        (&mut c.batch, f.batch),
        (&mut c.labeled_response, f.labeled_response),
    ] {
        if let Some(v) = v {
            *slot = v;
        }
    }
    c
}

/// The `[sts]` table of `node.toml`: this server's IRCv3 STS policy (<https://ircv3.net/specs/extensions/sts>). The `sts` capability is offered only with it and while the network config has `features.sts` on.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StsFile {
    /// The TLS port plaintext clients are told to reconnect to (required).
    port: Option<u16>,
    /// Seconds clients keep the policy ([`DEFAULT_STS_DURATION_SECS`]; `0` tells them to drop it).
    duration_secs: Option<u64>,
    /// Advertise `preload` (off).
    preload: Option<bool>,
}

/// `[sts] duration_secs` when absent: 30 days.
pub(super) const DEFAULT_STS_DURATION_SECS: u64 = 2_592_000;

/// `[sts]`, if present; an error is `(field, reason)`.
pub(super) fn sts_config(f: Option<&StsFile>) -> Result<Option<StsPolicy>, (&'static str, String)> {
    let Some(f) = f else {
        return Ok(None);
    };
    let port = match f.port {
        Some(p) if p > 0 => p,
        Some(_) => return Err(("sts.port", "must be within 1..=65535".into())),
        None => return Err(("sts.port", "is required".into())),
    };
    Ok(Some(StsPolicy {
        port,
        duration_secs: f.duration_secs.unwrap_or(DEFAULT_STS_DURATION_SECS),
        preload: f.preload.unwrap_or(false),
    }))
}
