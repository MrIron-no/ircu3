//! What a client connection goes through between accept and the actor (the parent module's docs): the PROXY header
//! (`proxy = "yes"`), admission and IPcheck on the client's address, the TLS handshake and the WebSocket upgrade
//! (with `CF-Connecting-IP` on `proxy = "cloudflare"`). The caller bounds it all by `CLIENT_HANDSHAKE_TIMEOUT`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ircu3_irc::ipcheck::REASON_THROTTLED;
use ircu3_irc::server::{ConnId, PeerInfo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;

use super::{
    Admitted, ClientShared, ConnStream, Guard, REFUSAL_WRITE_TIMEOUT, Ready, admit, ipcheck,
    tls_handshake,
};
use crate::config::{ListenerOptions, ProxyMode};
use crate::{proxy, ws};

/// A PROXY header must be complete this long after accept (ircu2 `PROXY_HEADER_TIMEOUT`, its TLS handshake timeout).
pub(super) const PROXY_HEADER_TIMEOUT: Duration = Duration::from_secs(5);

/// What admission took at accept.
pub(super) enum Early {
    /// The TCP peer is the client: admitted on its address.
    Admitted(Admitted),
    /// A proxy listener: one of the handshake slots, until the client's address is known.
    Pending(Guard),
}

/// An accepted connection and its listener's settings.
pub(super) struct Accepted {
    pub(super) conn: ConnId,
    pub(super) tcp: TcpStream,
    pub(super) from: SocketAddr,
    pub(super) early: Early,
    pub(super) tls: Option<TlsAcceptor>,
    pub(super) options: Arc<ListenerOptions>,
}

/// Runs the preamble of `a`; an error is the reason it ended, for the log. `ipchecked` is set once the IP registry
/// counted the connection (the caller gives the count back on a later failure).
pub(super) async fn run(
    a: Accepted,
    shared: &ClientShared,
    ipchecked: &mut bool,
) -> Result<Ready, String> {
    let Accepted {
        conn,
        mut tcp,
        from,
        early,
        tls,
        options,
    } = a;
    let proxy_mode = options.proxy;
    let handshake = tls.is_some() || options.websocket;
    let (mut ip, mut port) = (from.ip().to_canonical(), from.port());
    // What the connection holds: its slots once admitted, a handshake slot until the handshakes end.
    let (mut slots, mut held) = match early {
        Early::Admitted(Admitted { slots, handshake }) => (Some(slots), handshake),
        Early::Pending(g) => (None, Some(g)),
    };
    if proxy_mode == ProxyMode::Protocol {
        let header = tokio::time::timeout(PROXY_HEADER_TIMEOUT, read_proxy_header(&mut tcp))
            .await
            .map_err(|_| "no PROXY header in time".to_string())??;
        // v2 LOCAL (a proxy's health check) keeps the socket's address.
        if let Some((src, sport)) = header.source {
            (ip, port) = (src.to_canonical(), sport);
        }
        let Admitted {
            slots: s,
            handshake: h,
        } = admit(shared, ip, handshake)?;
        (slots, held) = (Some(s), h);
    }
    if proxy_mode != ProxyMode::Cloudflare {
        if !ipcheck(&shared.cmd, conn, ip).await {
            // Only a plaintext IRC connection can read the reason; nothing goes to a PROXY peer at all.
            if proxy_mode == ProxyMode::No && tls.is_none() && !options.websocket {
                refuse(
                    &mut tcp,
                    format!("ERROR :{REASON_THROTTLED}\r\n").as_bytes(),
                )
                .await;
            }
            return Err(REASON_THROTTLED.into());
        }
        *ipchecked = true;
    }
    // Where the client connected to: the ident query goes out from there.
    let local = tcp.local_addr().ok();
    let (mut stream, cert_sha256) = match &tls {
        None => (ConnStream::Plain(tcp), None),
        Some(acceptor) => {
            let first_byte = shared.limits.first_byte_timeout;
            let hs = tls_handshake(acceptor, tcp, shared.ktls, first_byte).await;
            hs.map_err(|why| format!("TLS handshake failed: {why}"))?
        }
    };
    // Behind Cloudflare the certificate is Cloudflare's edge's, not the user's (ircu2 skips it too).
    let cert_sha256 = cert_sha256.filter(|_| proxy_mode != ProxyMode::Cloudflare);
    let (mode, unread) = if options.websocket {
        let rules = ws::HandshakeRules {
            trust_cloudflare: proxy_mode == ProxyMode::Cloudflare,
            allowed_origins: &shared.allowed_origins,
        };
        let (upgrade, rest) = ws_upgrade(&mut stream, rules).await?;
        if proxy_mode == ProxyMode::Cloudflare {
            // `parse_request` requires a valid `CF-Connecting-IP` when trusted.
            ip = upgrade.client_ip.ok_or("no CF-Connecting-IP")?;
            port = 0;
            let refused = match admit(shared, ip, false) {
                Ok(a) => {
                    slots = Some(a.slots);
                    None
                }
                Err(why) => Some(why.to_string()),
            };
            let refused = match refused {
                None if !ipcheck(&shared.cmd, conn, ip).await => Some(REASON_THROTTLED.to_string()),
                None => {
                    *ipchecked = true;
                    None
                }
                r => r,
            };
            if let Some(why) = refused {
                refuse(&mut stream, ws::HTTP_400).await;
                return Err(why);
            }
        }
        stream
            .write_all(&upgrade.response)
            .await
            .map_err(|e| format!("writing the upgrade answer: {e}"))?;
        (Some(upgrade.mode), rest)
    } else {
        (None, Vec::new())
    };
    drop(held);
    let slots = slots.ok_or("not admitted")?;
    Ok(Ready {
        stream,
        peer: PeerInfo {
            ip: ip.to_string(),
            tls: tls.is_some(),
            cert_sha256,
            port,
            local_ip: local.map_or_else(String::new, |a| a.ip().to_canonical().to_string()),
            local_port: local.map_or(0, |a| a.port()),
            proxied: proxy_mode != ProxyMode::No,
        },
        slots,
        ws: mode,
        unread,
    })
}

/// Writes `data` (a refusal) and closes, within [`REFUSAL_WRITE_TIMEOUT`].
async fn refuse<S: tokio::io::AsyncWrite + Unpin>(stream: &mut S, data: &[u8]) {
    let _ = tokio::time::timeout(REFUSAL_WRITE_TIMEOUT, async {
        let _ = stream.write_all(data).await;
        let _ = stream.shutdown().await;
    })
    .await;
}

/// Reads the PROXY header at the start of `tcp`, and nothing after it (a TLS ClientHello must stay in the socket for
/// the handshake): the socket is peeked, and only bytes known to belong to the header are read (ircu2
/// `proxy_protocol_read`). While the header is incomplete every byte seen belongs to it, so those are read too
/// (peeking them again would spin).
pub(super) async fn read_proxy_header(tcp: &mut TcpStream) -> Result<proxy::Header, String> {
    let mut have: Vec<u8> = Vec::new();
    let mut buf = [0u8; proxy::HEADER_MAX];
    loop {
        let room = proxy::HEADER_MAX - have.len();
        let n = tcp
            .peek(&mut buf[..room])
            .await
            .map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("closed before its PROXY header".into());
        }
        let mut seen = have.clone();
        seen.extend_from_slice(&buf[..n]);
        match proxy::parse(&seen) {
            proxy::Parse::Invalid(why) => return Err(why.into()),
            proxy::Parse::NeedMore => {
                if seen.len() >= proxy::HEADER_MAX {
                    return Err("PROXY header too long".into());
                }
                tcp.read_exact(&mut buf[..n])
                    .await
                    .map_err(|e| e.to_string())?;
                have.extend_from_slice(&buf[..n]);
            }
            proxy::Parse::Done(header) => {
                let rest = header.len - have.len();
                tcp.read_exact(&mut buf[..rest])
                    .await
                    .map_err(|e| e.to_string())?;
                return Ok(header);
            }
        }
    }
}

/// Reads and checks the WebSocket upgrade request on `stream`: the accepted upgrade and the bytes read after it. A
/// refused request is answered `400` here.
async fn ws_upgrade(
    stream: &mut ConnStream,
    rules: ws::HandshakeRules<'_>,
) -> Result<(ws::Upgrade, Vec<u8>), String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        match ws::parse_request(&buf, rules) {
            ws::Request::NeedMore => {}
            ws::Request::Invalid(why) => {
                refuse(stream, ws::HTTP_400).await;
                return Err(format!("WebSocket upgrade refused: {why}"));
            }
            ws::Request::Done(upgrade) => {
                let rest = buf.split_off(upgrade.len);
                return Ok((upgrade, rest));
            }
        }
        let room = (ws::HANDSHAKE_MAX - buf.len()).clamp(1, chunk.len());
        let n = stream
            .read(&mut chunk[..room])
            .await
            .map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("closed during the WebSocket upgrade".into());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}
