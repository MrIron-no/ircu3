//! Polls the hub: `GET /summary?brief=true` every [`POLL_INTERVAL`] (without the user and channel lists, so the poll
//! does not grow with the network), and `GET /network-config` when the summary's config version moves (or every
//! [`CONFIG_REFRESH`]). Nothing else is fetched in the background. Keeps the latest [`MapView`] and [`MeshView`] for the browser, which
//! asks the app, not the hub, so any number of open pages cost the hub one poll a second.

use std::sync::{Arc, RwLock};
use std::time::Duration;

use serde::Serialize;

use crate::hub::{HubClient, RunningConfig};
use crate::links::{self, History, MapView};
use crate::meshview::{self, MeshView, Probe};
use crate::unix_ms;

/// Interval between two `/summary` polls.
pub const POLL_INTERVAL: Duration = Duration::from_secs(1);
/// The running config is fetched again at least this often.
pub const CONFIG_REFRESH: Duration = Duration::from_secs(30);

/// What the poller last learnt.
#[derive(Debug, Default)]
pub struct Live {
    /// The latest map; kept (stale) while the hub does not answer.
    pub map: Option<MapView>,
    /// The diagnostics view of the latest poll.
    pub mesh: Option<MeshView>,
    /// Every node's own view, when something polls them all (the test harness; see `App::set_compare`).
    pub compare: Option<MeshView>,
    /// Why the latest poll failed; `None` after a good one.
    pub hub_error: Option<String>,
    /// Wall time (ms) of the latest good poll.
    pub updated_ms: Option<u64>,
    pub config: Option<RunningConfig>,
    config_fetched_ms: u64,
    history: History,
}

/// The poll status the browser gets with the map.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PollStatus {
    pub hub_url: String,
    pub hub_error: Option<String>,
    pub updated_ms: Option<u64>,
    pub now_ms: u64,
}

pub type SharedLive = Arc<RwLock<Live>>;

/// One poll of the hub into `live`.
pub async fn poll_once(hub: &HubClient, live: &SharedLive) {
    let now = unix_ms();
    let summary = hub.summary().await;
    let (need_config, last_name) = {
        let l = live.read().unwrap_or_else(|e| e.into_inner());
        let version = summary.as_ref().ok().and_then(|s| s.net_version);
        let have = l.config.as_ref().map(|c| c.version);
        let stale = now.saturating_sub(l.config_fetched_ms) >= CONFIG_REFRESH.as_millis() as u64;
        (
            summary.is_ok() && (version != have || (version.is_some() && stale)),
            l.map.as_ref().map(|m| m.hub.name.clone()),
        )
    };
    let config = if need_config {
        Some(hub.network_config().await)
    } else {
        None
    };
    let mut l = live.write().unwrap_or_else(|e| e.into_inner());
    match config {
        Some(Ok(c)) => {
            l.config = c;
            l.config_fetched_ms = now;
        }
        Some(Err(e)) => {
            tracing::debug!(error = %format!("{e:#}"), "GET /network-config");
        }
        None => {}
    }
    match summary {
        Ok(s) => {
            let Live {
                config, history, ..
            } = &mut *l;
            let cfg = config.as_ref().map(|c| (&c.config, c.head.as_str()));
            let map = links::build(&s, cfg, history, now);
            let mesh = meshview::build_one(&Probe {
                name: s.server_name.clone(),
                result: Ok(s),
            });
            l.map = Some(map);
            l.mesh = Some(mesh);
            l.hub_error = None;
            l.updated_ms = Some(now);
        }
        Err(e) => {
            let error = format!("{e:#}");
            l.mesh = Some(meshview::build_one(&Probe {
                name: last_name.unwrap_or_else(|| "hub".into()),
                result: Err(error.clone()),
            }));
            l.hub_error = Some(error);
        }
    }
}

/// Polls every [`POLL_INTERVAL`] for ever.
pub async fn run(hub: HubClient, live: SharedLive) {
    loop {
        poll_once(&hub, &live).await;
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}
