//! `ircu3-admin`: the network admin web UI of an ircu3 mesh.
//!
//! It runs next to one hub and talks to that hub's admin API only (`GET /summary`, `GET`/`POST /network-config`,
//! `GET /network-chain`, `GET /lookup/*`; the hub learns everything about the other members over the mesh). The browser gets a login
//! page, a live mesh map (members, link states as both ends report them, reachability, majority, the P10 border), the
//! diagnostics of the former harness dashboard, the network config editor (drafts, review, sign and apply) and the
//! config history. The pages are plain HTML, CSS and ES modules compiled into the binary ([`assets`]).
//!
//! - [`config`]: `admin.toml` and the start-up checks.
//! - [`session`]: users, password logins, session cookies, CSRF and the request guard.
//! - [`hub`]: the client of the hub's admin API.
//! - [`poller`]: polls the hub every second and keeps the latest [`links::MapView`] and [`meshview::MeshView`].
//! - [`links`]: the mesh map's model, link states derived from both ends' beacon reports.
//! - [`meshview`]: the diagnostics model (rows, disagreements, beacons); users and channels are looked up through the
//!   hub on demand (`/api/lookup/*`).
//! - [`netedit`]: the config editor's logic (document, edits, paste, rebase, apply outcome, history); [`draft`]: the
//!   per-user drafts with undo.
//! - [`layout`], [`audit`]: per-user map layouts and the append-only audit log.
//! - [`api`]: the HTTP routes; [`serve`]: the listener, plain or TLS.

#![allow(clippy::disallowed_types, clippy::disallowed_methods)]

pub mod api;
pub mod assets;
pub mod audit;
pub mod config;
pub mod draft;
pub mod hub;
pub mod layout;
pub mod links;
pub mod meshview;
pub mod netedit;
pub mod poller;
pub mod serve;
pub mod session;

pub use api::App;
pub use config::AppConfig;

/// Wall time in milliseconds since the Unix epoch.
pub fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
