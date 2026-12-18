//! Admission of connections to `mesh_listen` before their handshake, and the first-byte
//! deadline client and mesh listeners share.
//!
//! - **Known sources**: the addresses of the other members, from the signed network config's member addresses and
//!   this server's `[[peer]]` addresses (DNS names resolved, again whenever either changes and every
//!   [`SOURCES_REFRESH`]). A known address may have [`MESH_HANDSHAKES_PER_SOURCE`] handshakes in progress per member
//!   there, drawn from the [`MAX_PENDING_HANDSHAKES`] budget.
//! - **Unknown sources** (a member whose address is not listed, one behind NAT, a joining server fetching the signed
//!   config from its seed, or anyone else) share a small separate budget of [`MAX_UNKNOWN_HANDSHAKES`], at most
//!   [`MESH_HANDSHAKES_PER_SOURCE`] from one address. When it is full the oldest unknown handshake is dropped for
//!   the new one: a flood of idle connections cannot keep a joining server out, it can only make it retry.
//! - Every mesh connection must send its first byte within [`MESH_FIRST_BYTE_TIMEOUT`], and authenticate within
//!   `ACCEPT_TIMEOUT`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Weak};
use std::time::Duration;

use ircu3_core::ids::ServerId;
use ircu3_node::config::{NetworkConfig, Peer};
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::AbortHandle;
use tracing::{debug, info};

use super::client::{IpSlot, IpSlots};
use super::{MAX_PENDING_HANDSHAKES, wait_shutdown};

/// Mesh handshakes in progress at once from unknown sources.
pub const MAX_UNKNOWN_HANDSHAKES: usize = 8;
/// Mesh handshakes in progress at once from one address (per member known there; IPv6: per /64).
pub const MESH_HANDSHAKES_PER_SOURCE: usize = 2;
/// A mesh connection that sends nothing this long after accept is dropped.
pub const MESH_FIRST_BYTE_TIMEOUT: Duration = Duration::from_secs(2);
/// The known sources are resolved again this often (DNS names may move).
pub const SOURCES_REFRESH: Duration = Duration::from_secs(300);
/// Upper bound for resolving one member's address.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);

/// Per address of a known source: how many members are there.
pub(super) type KnownSources = Arc<BTreeMap<IpAddr, usize>>;

/// Waits until `tcp` has a byte to read; `false` on end of stream, an error, or nothing within `within`.
pub(super) async fn first_byte(tcp: &TcpStream, within: Duration) -> bool {
    let mut byte = [0u8; 1];
    matches!(
        tokio::time::timeout(within, tcp.peek(&mut byte)).await,
        Ok(Ok(n)) if n > 0
    )
}

/// The mesh addresses (`host:port`) of every member but `me`, one set per member: its network config address and
/// its `[[peer]]` address.
fn member_addresses(me: ServerId, net: &NetworkConfig, peers: &[Peer]) -> Vec<BTreeSet<String>> {
    net.members
        .iter()
        .filter(|m| m.id != me)
        .map(|m| {
            let peer = peers
                .iter()
                .filter(|p| p.name == m.name)
                .filter_map(|p| p.address.clone());
            m.address.clone().into_iter().chain(peer).collect()
        })
        .filter(|a: &BTreeSet<String>| !a.is_empty())
        .collect()
}

/// The known sources of `me` whose addresses are IP literals (see the module docs).
pub(super) fn literal_sources(
    me: ServerId,
    net: &NetworkConfig,
    peers: &[Peer],
) -> BTreeMap<IpAddr, usize> {
    let mut known = BTreeMap::new();
    for addresses in member_addresses(me, net, peers) {
        let ips: BTreeSet<IpAddr> = addresses
            .iter()
            .filter_map(|a| a.parse::<SocketAddr>().ok())
            .map(|sa| sa.ip().to_canonical())
            .collect();
        for ip in ips {
            *known.entry(ip).or_insert(0) += 1;
        }
    }
    known
}

/// The known sources of `me` (see the module docs), DNS names resolved (a name that does not resolve in time is
/// left out).
pub(super) async fn known_sources(
    me: ServerId,
    net: &NetworkConfig,
    peers: &[Peer],
) -> BTreeMap<IpAddr, usize> {
    let mut known = BTreeMap::new();
    for addresses in member_addresses(me, net, peers) {
        let mut ips = BTreeSet::new();
        for a in &addresses {
            if let Ok(sa) = a.parse::<SocketAddr>() {
                ips.insert(sa.ip().to_canonical());
                continue;
            }
            match tokio::time::timeout(RESOLVE_TIMEOUT, tokio::net::lookup_host(a.as_str())).await {
                Ok(Ok(found)) => ips.extend(found.map(|sa| sa.ip().to_canonical())),
                Ok(Err(e)) => debug!(address = %a, error = %e, "member address does not resolve"),
                Err(_) => debug!(address = %a, "member address did not resolve in time"),
            }
        }
        for ip in ips {
            *known.entry(ip).or_insert(0) += 1;
        }
    }
    known
}

/// Keeps `out` at the known sources of `me` for the current network and peers until shutdown.
pub(super) async fn source_resolver(
    me: ServerId,
    mut network: watch::Receiver<NetworkConfig>,
    mut peers: watch::Receiver<Vec<Peer>>,
    out: watch::Sender<KnownSources>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        let net = network.borrow_and_update().clone();
        let ps = peers.borrow_and_update().clone();
        // IP literals at once, names once resolved.
        out.send_replace(Arc::new(literal_sources(me, &net, &ps)));
        let known = tokio::select! {
            k = known_sources(me, &net, &ps) => k,
            () = wait_shutdown(&mut shutdown) => return,
        };
        debug!(addresses = known.len(), "mesh sources known");
        out.send_replace(Arc::new(known));
        tokio::select! {
            r = network.changed() => if r.is_err() { break },
            r = peers.changed() => if r.is_err() { break },
            () = tokio::time::sleep(SOURCES_REFRESH) => {}
            () = wait_shutdown(&mut shutdown) => return,
        }
    }
    wait_shutdown(&mut shutdown).await;
}

/// What an admitted mesh connection holds until it authenticated.
pub(super) struct Ticket {
    _slot: IpSlot,
    _permit: Option<OwnedSemaphorePermit>,
    /// Alive while an unknown source's handshake is in progress (the acceptor's queue holds a weak reference).
    unknown: Option<Arc<()>>,
}

impl Ticket {
    /// For an unknown source: the token [`MeshAdmission::spawned`] queues.
    pub(super) fn unknown_token(&self) -> Option<Weak<()>> {
        self.unknown.as_ref().map(Arc::downgrade)
    }
}

/// The acceptor's admission state (see the module docs).
pub(super) struct MeshAdmission {
    per_source: IpSlots,
    known_budget: Arc<Semaphore>,
    /// Unknown sources' handshakes in progress, oldest first.
    unknown: VecDeque<(Weak<()>, AbortHandle)>,
    max_unknown: usize,
    per_source_max: usize,
}

impl Default for MeshAdmission {
    fn default() -> MeshAdmission {
        MeshAdmission::new(
            MAX_PENDING_HANDSHAKES,
            MAX_UNKNOWN_HANDSHAKES,
            MESH_HANDSHAKES_PER_SOURCE,
        )
    }
}

impl MeshAdmission {
    pub(super) fn new(
        max_known: usize,
        max_unknown: usize,
        per_source_max: usize,
    ) -> MeshAdmission {
        MeshAdmission {
            per_source: IpSlots::default(),
            known_budget: Arc::new(Semaphore::new(max_known)),
            unknown: VecDeque::new(),
            max_unknown,
            per_source_max,
        }
    }

    /// Admits a connection from `ip`, where `members` members are known (0: an unknown source), or says why not.
    /// Admitting an unknown source when their budget is full aborts the oldest unknown handshake.
    pub(super) fn admit(&mut self, ip: IpAddr, members: usize) -> Result<Ticket, &'static str> {
        let cap = self.per_source_max.saturating_mul(members.max(1));
        let slot = self
            .per_source
            .try_acquire(ip, cap)
            .ok_or("too many handshakes from this address")?;
        if members > 0 {
            let permit = self
                .known_budget
                .clone()
                .try_acquire_owned()
                .map_err(|_| "too many pending handshakes")?;
            return Ok(Ticket {
                _slot: slot,
                _permit: Some(permit),
                unknown: None,
            });
        }
        self.unknown.retain(|(token, _)| token.strong_count() > 0);
        while self.unknown.len() >= self.max_unknown {
            let Some((_, oldest)) = self.unknown.pop_front() else {
                break;
            };
            info!("unknown mesh handshakes at their cap; dropping the oldest");
            oldest.abort();
        }
        Ok(Ticket {
            _slot: slot,
            _permit: None,
            unknown: Some(Arc::new(())),
        })
    }

    /// The task of an admitted unknown source's connection was spawned: `token` from [`Ticket::unknown_token`].
    pub(super) fn spawned(&mut self, token: Weak<()>, task: AbortHandle) {
        self.unknown.push_back((token, task));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ircu3_core::ids::ServerId;
    use ircu3_node::config::{Member, Role};

    fn net(addresses: &[(&str, u32, Option<&str>)]) -> NetworkConfig {
        let mut n = NetworkConfig {
            name: "testnet".into(),
            casemapping: "rfc1459".into(),
            members: Vec::new(),
            links: Vec::new(),
        };
        for (name, id, address) in addresses {
            n.members.push(Member {
                name: (*name).into(),
                id: ServerId(*id),
                role: Role::Hub,
                address: address.map(str::to_string),
                cert_sha256: Vec::new(),
                key_sha256: Vec::new(),
                votes: None,
                client_address: None,
            });
        }
        n
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("ip")
    }

    #[tokio::test]
    async fn known_sources_count_members_per_address_from_the_config_and_peers() {
        let n = net(&[
            ("hub1", 1, Some("192.0.2.1:7000")),
            ("hub2", 2, Some("192.0.2.2:7000")),
            ("hub3", 3, Some("192.0.2.2:7001")),
            ("hub4", 4, None),
            ("hub5", 5, Some("no-such-host.invalid:7000")),
        ]);
        let peers = vec![
            Peer {
                name: "hub4".into(),
                address: Some("[2001:db8::4]:7000".into()),
            },
            Peer {
                name: "hub2".into(),
                address: Some("192.0.2.2:7000".into()),
            },
        ];
        let known = literal_sources(ServerId(1), &n, &peers);
        assert_eq!(
            known,
            BTreeMap::from([(ip("192.0.2.2"), 2), (ip("2001:db8::4"), 1),]),
            "this server's own address is not a source; names wait for resolving"
        );
        let resolved = known_sources(
            ServerId(1),
            &net(&[("hub1", 1, None), ("hub2", 2, Some("localhost:7000"))]),
            &[],
        )
        .await;
        assert!(resolved.contains_key(&ip("127.0.0.1")) || resolved.contains_key(&ip("::1")));
    }

    #[tokio::test]
    async fn known_sources_get_a_per_member_cap_and_the_known_budget() {
        let mut a = MeshAdmission::new(3, 1, 2);
        let two_members = ip("192.0.2.2");
        let held: Vec<Ticket> = (0..3)
            .map(|_| a.admit(two_members, 2).expect("within 2 x 2"))
            .collect();
        assert_eq!(
            a.admit(ip("192.0.2.3"), 1).err(),
            Some("too many pending handshakes")
        );
        drop(held);
        let _t: Vec<Ticket> = (0..2)
            .map(|_| a.admit(ip("192.0.2.3"), 1).expect("one member: 2"))
            .collect();
        assert_eq!(
            a.admit(ip("192.0.2.3"), 1).err(),
            Some("too many handshakes from this address")
        );
    }

    #[tokio::test]
    async fn unknown_sources_share_a_small_budget_and_the_oldest_gives_way() {
        let mut a = MeshAdmission::new(64, 2, 2);
        let mut tasks = tokio::task::JoinSet::new();
        let mut tickets = Vec::new();
        let mut handles = Vec::new();
        for n in 1..=3 {
            let t = a
                .admit(ip(&format!("198.51.100.{n}")), 0)
                .expect("unknown sources are admitted");
            let token = t.unknown_token().expect("unknown");
            let h = tasks.spawn(std::future::pending::<()>());
            a.spawned(token, h.clone());
            handles.push(h);
            tickets.push(t);
        }
        // The third evicted the first.
        tokio::task::yield_now().await;
        assert!(
            handles[0].is_finished(),
            "the oldest unknown handshake was dropped"
        );
        assert!(!handles[1].is_finished() && !handles[2].is_finished());
        // A handshake that ended (its ticket dropped) no longer counts.
        drop(tickets.remove(1));
        let t = a.admit(ip("198.51.100.9"), 0).expect("admitted");
        a.spawned(
            t.unknown_token().expect("unknown"),
            tasks.spawn(std::future::pending::<()>()),
        );
        tokio::task::yield_now().await;
        assert!(
            !handles[2].is_finished(),
            "a slot was free: nothing evicted"
        );
        // One source gets at most two.
        let _x = a.admit(ip("198.51.100.20"), 0).expect("1");
        let _y = a.admit(ip("198.51.100.20"), 0).expect("2");
        assert_eq!(
            a.admit(ip("198.51.100.20"), 0).err(),
            Some("too many handshakes from this address")
        );
        tasks.abort_all();
    }
}
