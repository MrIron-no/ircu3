//! `[[port]]` of `node.toml`: client listeners with options (IRCu's `Port` blocks: `tls`, `websocket`, `proxy` as on
//! ircu2's `feat/proxy-protocol` branch, `mask`), next to the plain `client_listen` and `client_listen_plain`, which
//! stay as they are. `websocket_allowed_origins` is ircu2's `FEAT_WEBSOCKET_ALLOWED_ORIGINS`.

use std::net::SocketAddr;

use ircu3_irc::ipcheck::IpMask;
use serde::Deserialize;

/// How a listener learns its clients' addresses (ircu2 `proxy = no|yes|cloudflare`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ProxyMode {
    /// The TCP peer is the client (`proxy = "no"`, the default).
    #[default]
    No,
    /// A HAProxy PROXY protocol header (v1 or v2) comes before any other byte, before the TLS ClientHello on a TLS
    /// listener; its source address is the client's (`proxy = "yes"`).
    Protocol,
    /// WebSocket behind Cloudflare: the upgrade request's `CF-Connecting-IP` is the client's address
    /// (`proxy = "cloudflare"`; needs `websocket`).
    Cloudflare,
}

/// What a client listener does besides TLS.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListenerOptions {
    /// Clients speak WebSocket (RFC 6455, the IRCv3 subprotocols; `crate::ws`).
    pub websocket: bool,
    pub proxy: ProxyMode,
    /// When not empty, the TCP peer must be in one of these (IRCu's `Port` `mask`): on a proxy listener the proxy's
    /// ranges. Others are closed at once, before a byte is read.
    pub mask: Vec<IpMask>,
}

/// One `[[port]]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortConfig {
    pub address: SocketAddr,
    /// Connections start with a TLS handshake (`client_cert`/`client_key`); after the PROXY header with
    /// `proxy = "yes"`.
    pub tls: bool,
    pub options: ListenerOptions,
}

/// `[[port]]` as written.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PortEntry {
    address: String,
    #[serde(default)]
    tls: bool,
    #[serde(default)]
    websocket: bool,
    proxy: Option<ProxyValue>,
    mask: Option<MaskValue>,
}

/// `proxy`: `"no"`, `"yes"`, `"cloudflare"`, or a boolean for no/yes.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum ProxyValue {
    Bool(bool),
    Word(String),
}

/// `mask`: one mask or a list.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum MaskValue {
    One(String),
    Many(Vec<String>),
}

/// Validates the `[[port]]` entries (addresses are checked against the other listeners by the caller); an error is
/// `(field, reason)`.
pub(super) fn port_config(
    entries: Vec<PortEntry>,
) -> Result<Vec<PortConfig>, (&'static str, String)> {
    let mut out = Vec::with_capacity(entries.len());
    for (i, e) in entries.into_iter().enumerate() {
        let address: SocketAddr = e.address.parse().map_err(|err| {
            (
                "port.address",
                format!(
                    "port {i}: {:?} is not an ip:port socket address: {err}",
                    e.address
                ),
            )
        })?;
        let proxy = match e.proxy {
            None | Some(ProxyValue::Bool(false)) => ProxyMode::No,
            Some(ProxyValue::Bool(true)) => ProxyMode::Protocol,
            Some(ProxyValue::Word(w)) => match w.as_str() {
                "no" => ProxyMode::No,
                "yes" => ProxyMode::Protocol,
                "cloudflare" => ProxyMode::Cloudflare,
                _ => {
                    return Err((
                        "port.proxy",
                        format!("port {i}: {w:?} is not \"no\", \"yes\" or \"cloudflare\""),
                    ));
                }
            },
        };
        if proxy == ProxyMode::Cloudflare && !e.websocket {
            return Err((
                "port.proxy",
                format!("port {i}: proxy = \"cloudflare\" needs websocket = true"),
            ));
        }
        let masks = match e.mask {
            None => Vec::new(),
            Some(MaskValue::One(m)) => vec![m],
            Some(MaskValue::Many(v)) => v,
        };
        let mut mask = Vec::with_capacity(masks.len());
        for m in &masks {
            mask.push(IpMask::parse(m).ok_or_else(|| {
                (
                    "port.mask",
                    format!("port {i}: {m:?} is not an IP address or addr/bits mask"),
                )
            })?);
        }
        out.push(PortConfig {
            address,
            tls: e.tls,
            options: ListenerOptions {
                websocket: e.websocket,
                proxy,
                mask,
            },
        });
    }
    Ok(out)
}

/// Longest origin accepted in `websocket_allowed_origins`.
const ORIGIN_MAX: usize = 255;

/// Validates `websocket_allowed_origins`; an error is `(field, reason)`.
pub(super) fn allowed_origins(v: Vec<String>) -> Result<Vec<String>, (&'static str, String)> {
    for o in &v {
        if o.is_empty() || o.len() > ORIGIN_MAX || !o.bytes().all(|b| b.is_ascii_graphic()) {
            return Err((
                "websocket_allowed_origins",
                format!("{o:?} must be 1..={ORIGIN_MAX} printable ASCII characters without spaces"),
            ));
        }
    }
    Ok(v)
}
