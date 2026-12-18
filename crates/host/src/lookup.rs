//! The shell's DNS and ident lookups behind the [`LookupBackend`] seam (`ircu3_irc::lookup` decides what to ask and
//! judges the answers; this module only fetches them).
//!
//! - **DNS** ([`SystemLookup`], with `[lookup] dns`): the PTR name of the client's address, then the A and AAAA
//!   addresses of that name (forward confirmation, as ircu2's resolver does it). The resolver is `hickory-resolver`
//!   with the system configuration (`/etc/resolv.conf`): the workspace had no resolver, the standard library cannot do
//!   reverse lookups, and blocking `getnameinfo` calls would need a thread each; hickory is async on tokio, pure Rust
//!   and widely used. A name with no forward addresses, an error and the budget running out all answer "no name".
//! - **Ident** (RFC 1413, with `[lookup] ident`): a TCP connection from the address the client connected to (so a
//!   multi-homed host asks from the right one) to the client's port 113, the query `<client port> , <our port>`, and
//!   one reply line of at most 512 bytes, parsed as ircu2's `check_ident_reply` does ([`parse_ident_reply`]).
//! - Each lookup has the whole budget ([`ircu3_irc::lookup::LookupConfig::timeout_ms`], IRCu's 9 s) and answers
//!   "nothing" when it runs out; the server keeps its own timeout too.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use hickory_resolver::TokioResolver;
use hickory_resolver::proto::rr::RData;
use ircu3_irc::lookup::{LookupConfig, LookupResult};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpSocket;
use tracing::{debug, warn};

use crate::runtime::BoxFuture;

/// The identd port (RFC 1413).
pub const IDENT_PORT: u16 = 113;
/// RFC 1413: a reply line is at most 512 bytes (ircu2 reads one `BUFSIZE` buffer).
const IDENT_REPLY_MAX: usize = 512;

/// Fetches DNS and ident answers for a client. Each future must not borrow `self`, never fails (a failure is the
/// "nothing" answer) and ends within the backend's budget. Dropping it cancels the lookup.
pub trait LookupBackend: Send + Sync {
    /// [`LookupResult::Dns`] for `ip`.
    fn dns(&self, ip: IpAddr) -> BoxFuture<'static, LookupResult>;
    /// [`LookupResult::Ident`]: ask the identd of `remote`, from `local` (its IP; the port is any), about the
    /// connection `remote.port() , local.port()`.
    fn ident(&self, local: SocketAddr, remote: SocketAddr) -> BoxFuture<'static, LookupResult>;
}

/// No lookups: every answer is "nothing" (the server asks only for what `[lookup]` enables, so this answers
/// nothing in practice).
pub struct NoLookup;

impl LookupBackend for NoLookup {
    fn dns(&self, _ip: IpAddr) -> BoxFuture<'static, LookupResult> {
        Box::pin(async { no_name() })
    }

    fn ident(&self, _local: SocketAddr, _remote: SocketAddr) -> BoxFuture<'static, LookupResult> {
        Box::pin(async { LookupResult::Ident { user: None } })
    }
}

/// The system resolver and RFC 1413 ident.
pub struct SystemLookup {
    /// `None`: DNS off, or the system resolver configuration could not be read.
    resolver: Option<TokioResolver>,
    budget: Duration,
    /// [`IDENT_PORT`]; tests point it at a fake identd.
    ident_port: u16,
}

impl SystemLookup {
    /// Lookups as `cfg` enables them, each within `cfg.timeout_ms`.
    pub fn new(cfg: &LookupConfig) -> SystemLookup {
        let budget = Duration::from_millis(cfg.timeout_ms);
        let resolver = if cfg.dns {
            match TokioResolver::builder_tokio() {
                Ok(mut builder) => {
                    // Per query: the budget covers the PTR and the forward lookup together.
                    builder.options_mut().timeout = budget / 3;
                    builder.options_mut().attempts = 1;
                    match builder.build() {
                        Ok(r) => Some(r),
                        Err(e) => {
                            warn!(error = %e, "cannot build the DNS resolver; hostnames are not looked up");
                            None
                        }
                    }
                }
                Err(e) => {
                    warn!(error = %e, "cannot read the system DNS configuration; hostnames are not looked up");
                    None
                }
            }
        } else {
            None
        };
        SystemLookup {
            resolver,
            budget,
            ident_port: IDENT_PORT,
        }
    }

    /// Ident queries go to `port` instead of 113 (tests).
    #[cfg(test)]
    fn with_ident_port(mut self, port: u16) -> SystemLookup {
        self.ident_port = port;
        self
    }
}

impl LookupBackend for SystemLookup {
    fn dns(&self, ip: IpAddr) -> BoxFuture<'static, LookupResult> {
        let resolver = self.resolver.clone();
        let budget = self.budget;
        Box::pin(async move {
            let Some(resolver) = resolver else {
                return no_name();
            };
            match tokio::time::timeout(budget, reverse_confirmed(&resolver, ip)).await {
                Ok(result) => result,
                Err(_) => {
                    debug!(%ip, "DNS lookup timed out");
                    no_name()
                }
            }
        })
    }

    fn ident(&self, local: SocketAddr, remote: SocketAddr) -> BoxFuture<'static, LookupResult> {
        let (budget, port) = (self.budget, self.ident_port);
        Box::pin(async move {
            let user = match tokio::time::timeout(budget, ident_query(local, remote, port)).await {
                Ok(Ok(reply)) => parse_ident_reply(&reply),
                Ok(Err(e)) => {
                    debug!(%remote, error = %e, "ident query failed");
                    None
                }
                Err(_) => {
                    debug!(%remote, "ident query timed out");
                    None
                }
            };
            LookupResult::Ident { user }
        })
    }
}

fn no_name() -> LookupResult {
    LookupResult::Dns {
        hostname: None,
        addrs: Vec::new(),
    }
}

/// The first PTR name of `ip` and the A/AAAA addresses of that name.
async fn reverse_confirmed(resolver: &TokioResolver, ip: IpAddr) -> LookupResult {
    let ptr = match resolver.reverse_lookup(ip).await {
        Ok(lookup) => lookup.answers().iter().find_map(|r| match &r.data {
            RData::PTR(name) => Some(name.0.to_ascii()),
            _ => None,
        }),
        Err(e) => {
            debug!(%ip, error = %e, "no PTR record");
            None
        }
    };
    let Some(fqdn) = ptr else {
        return no_name();
    };
    let addrs = match resolver.lookup_ip(fqdn.as_str()).await {
        Ok(found) => found.iter().collect(),
        Err(e) => {
            debug!(name = %fqdn, error = %e, "no forward record");
            Vec::new()
        }
    };
    LookupResult::Dns {
        hostname: Some(fqdn.trim_end_matches('.').to_string()),
        addrs,
    }
}

/// Connect from `local`'s IP to `remote`'s IP at `port`, send `<remote port> , <local port>`, read one reply line.
async fn ident_query(local: SocketAddr, remote: SocketAddr, port: u16) -> io::Result<String> {
    let remote_ip = remote.ip().to_canonical();
    let local_ip = local.ip().to_canonical();
    let socket = match remote_ip {
        IpAddr::V4(_) => TcpSocket::new_v4()?,
        IpAddr::V6(_) => TcpSocket::new_v6()?,
    };
    // From the address the client connected to, unless it is a wildcard or of the other family.
    if !local_ip.is_unspecified() && local_ip.is_ipv4() == remote_ip.is_ipv4() {
        socket.bind(SocketAddr::new(local_ip, 0))?;
    }
    let mut stream = socket.connect(SocketAddr::new(remote_ip, port)).await?;
    let query = format!("{} , {}\r\n", remote.port(), local.port());
    stream.write_all(query.as_bytes()).await?;
    let mut buf = Vec::with_capacity(IDENT_REPLY_MAX);
    let mut chunk = [0u8; IDENT_REPLY_MAX];
    while buf.len() < IDENT_REPLY_MAX && !buf.contains(&b'\n') {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    buf.truncate(IDENT_REPLY_MAX);
    let line = buf.split(|&b| b == b'\n').next().unwrap_or_default();
    Ok(String::from_utf8_lossy(line).into_owned())
}

/// ircu2's `check_ident_reply`: `<ports> : USERID : <os> : <user>` with exactly four `:`-separated fields (the last
/// takes any further `:`); not for an `OTHER` operating system; the user id up to the first space, `@` or `:`.
/// `None` for anything else (an `ERROR` reply, a malformed one, an empty user id).
pub fn parse_ident_reply(reply: &str) -> Option<String> {
    let mut fields = reply.splitn(4, ':');
    let (_ports, kind, os, info) = (
        fields.next()?,
        fields.next()?,
        fields.next()?,
        fields.next()?,
    );
    // token_vector stops at an empty field.
    if kind.is_empty() || os.is_empty() || info.is_empty() {
        return None;
    }
    if !kind.trim_start().starts_with("USERID") || os.trim_start().starts_with("OTHER") {
        return None;
    }
    let user: String = info
        .trim_start()
        .chars()
        .take_while(|c| !c.is_ascii_whitespace() && *c != '@' && *c != ':')
        .collect();
    (!user.is_empty()).then_some(user)
}

#[cfg(test)]
mod tests;
