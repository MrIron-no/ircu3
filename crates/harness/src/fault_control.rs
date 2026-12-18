//! The fault control of `just irc-up`, next to its dashboard: [`crate::faults`] for interactive use and for tests
//! of a service run against the network.
//!
//! - `POST /_fault/partition` with `{"groups": [["hub1", "x.testnet"], ["hub2", "hub3", "leaf1", "leaf2"]]}`: drops
//!   all traffic between nodes of different groups (iptables in the containers). A group may name the external
//!   service member: the nodes of the other groups then drop its mesh links (it dials them through their published
//!   mesh ports), so it stays with its group's side. A node in no group keeps its links (as does a service named in
//!   no group).
//! - `POST /_fault/heal`: removes every partition rule.
//! - `POST /_fault/delay` with `{"node": "hub1", "ms": 200}`: delays the node's egress (netem); `ms` 0 removes it.
//!
//! Each answers `200` with the fault applied, `400` for a request naming unknown nodes or malformed, `500` when
//! applying it failed. The handlers pass requests to [`serve`], which applies them one at a time on the cluster.

use axum::Json;
use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde::Deserialize;
use tokio::sync::{mpsc, oneshot};

use crate::docker::DockerCluster;
use crate::faults;

/// The longest delay `POST /_fault/delay` takes.
pub const MAX_DELAY_MS: u64 = 60_000;

/// A fault to apply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FaultRequest {
    Partition {
        groups: Vec<Vec<String>>,
    },
    Heal,
    /// `ms` 0 removes the delay.
    Delay {
        node: String,
        ms: u64,
    },
}

/// Why a fault was not applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FaultError {
    /// The request is not valid for this network (`400`).
    Invalid(String),
    /// Applying it failed (`500`).
    Failed(String),
}

/// The fault applied, described as the fault schedule shows it, or why not.
pub type FaultReply = Result<String, FaultError>;
/// Where the handlers send requests.
pub type FaultSender = mpsc::Sender<(FaultRequest, oneshot::Sender<FaultReply>)>;
/// What [`serve`] receives.
pub type FaultReceiver = mpsc::Receiver<(FaultRequest, oneshot::Sender<FaultReply>)>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PartitionBody {
    groups: Vec<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DelayBody {
    node: String,
    ms: u64,
}

/// `POST /_fault/partition`, `/_fault/heal` and `/_fault/delay`, passed to `tx`.
pub fn router(tx: FaultSender) -> Router {
    Router::new()
        .route(
            "/_fault/partition",
            post(
                |State(tx): State<FaultSender>, Json(b): Json<PartitionBody>| async move {
                    ask(&tx, FaultRequest::Partition { groups: b.groups }).await
                },
            ),
        )
        .route(
            "/_fault/heal",
            post(|State(tx): State<FaultSender>| async move { ask(&tx, FaultRequest::Heal).await }),
        )
        .route(
            "/_fault/delay",
            post(
                |State(tx): State<FaultSender>, Json(b): Json<DelayBody>| async move {
                    ask(
                        &tx,
                        FaultRequest::Delay {
                            node: b.node,
                            ms: b.ms,
                        },
                    )
                    .await
                },
            ),
        )
        .with_state(tx)
}

async fn ask(tx: &FaultSender, request: FaultRequest) -> Response {
    let (reply, answer) = oneshot::channel();
    if tx.send((request, reply)).await.is_err() {
        return (StatusCode::SERVICE_UNAVAILABLE, "fault control stopped\n").into_response();
    }
    match answer.await {
        Ok(Ok(done)) => (StatusCode::OK, format!("{done}\n")).into_response(),
        Ok(Err(FaultError::Invalid(why))) => {
            (StatusCode::BAD_REQUEST, format!("{why}\n")).into_response()
        }
        Ok(Err(FaultError::Failed(why))) => {
            (StatusCode::INTERNAL_SERVER_ERROR, format!("{why}\n")).into_response()
        }
        Err(_) => (StatusCode::SERVICE_UNAVAILABLE, "fault control stopped\n").into_response(),
    }
}

/// Whether `request` fits a network of the containers `nodes` and the external member `external`: a partition has
/// two or more groups and names only those (each once); a delay names a container and at most [`MAX_DELAY_MS`].
pub fn check(
    request: &FaultRequest,
    nodes: &[String],
    external: Option<&str>,
) -> Result<(), String> {
    match request {
        FaultRequest::Partition { groups } => {
            if groups.len() < 2 {
                return Err("a partition needs two or more groups".into());
            }
            let mut seen = std::collections::BTreeSet::new();
            for name in groups.iter().flatten() {
                if !nodes.contains(name) && external != Some(name.as_str()) {
                    return Err(format!("{name:?} is no node of this network"));
                }
                if !seen.insert(name) {
                    return Err(format!("{name:?} is in more than one group"));
                }
            }
            Ok(())
        }
        FaultRequest::Heal => Ok(()),
        FaultRequest::Delay { node, ms } => {
            if !nodes.contains(node) {
                return Err(format!(
                    "{node:?} is no container of this network (a delay applies inside a container)"
                ));
            }
            if *ms > MAX_DELAY_MS {
                return Err(format!("delay {ms} ms is above {MAX_DELAY_MS} ms"));
            }
            Ok(())
        }
    }
}

/// How the fault schedule describes `request`.
pub fn describe(request: &FaultRequest) -> String {
    match request {
        FaultRequest::Partition { groups } => faults::describe_partition(groups),
        FaultRequest::Heal => "heal".into(),
        FaultRequest::Delay { node, ms: 0 } => format!("clear_delay {node}"),
        FaultRequest::Delay { node, ms } => format!("delay {node} {ms}ms"),
    }
}

/// Applies the requests of `rx` on `cluster` one at a time, until every sender is gone. `nodes` are the running
/// containers, `external` the service member outside Docker, if any.
pub async fn serve(
    cluster: &DockerCluster,
    nodes: &[String],
    external: Option<&str>,
    mut rx: FaultReceiver,
) -> anyhow::Result<()> {
    while let Some((request, reply)) = rx.recv().await {
        let result = match check(&request, nodes, external) {
            Err(why) => Err(FaultError::Invalid(why)),
            Ok(()) => apply(cluster, &request, external)
                .await
                .map(|()| describe(&request))
                .map_err(|e| FaultError::Failed(format!("{e:#}"))),
        };
        match &result {
            Ok(done) => eprintln!("fault: {done}"),
            Err(FaultError::Invalid(why) | FaultError::Failed(why)) => {
                eprintln!("fault {} refused: {why}", describe(&request))
            }
        }
        let _ = reply.send(result);
    }
    Ok(())
}

async fn apply(
    cluster: &DockerCluster,
    request: &FaultRequest,
    external: Option<&str>,
) -> anyhow::Result<()> {
    match request {
        FaultRequest::Partition { groups } => {
            faults::partition_with_external(cluster, groups, external).await
        }
        FaultRequest::Heal => faults::heal(cluster).await,
        FaultRequest::Delay { node, ms: 0 } => faults::clear_delay(cluster, node).await,
        FaultRequest::Delay { node, ms } => faults::delay(cluster, node, *ms).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nodes() -> Vec<String> {
        ["hub1", "hub2", "hub3", "leaf1"]
            .map(str::to_string)
            .to_vec()
    }

    fn partition(groups: &[&[&str]]) -> FaultRequest {
        FaultRequest::Partition {
            groups: groups
                .iter()
                .map(|g| g.iter().map(|s| s.to_string()).collect())
                .collect(),
        }
    }

    #[test]
    fn requests_must_name_the_networks_nodes() {
        let x = Some("x.testnet");
        assert_eq!(
            check(
                &partition(&[&["hub1", "x.testnet"], &["hub2"]]),
                &nodes(),
                x
            ),
            Ok(())
        );
        assert!(
            check(
                &partition(&[&["hub1", "x.testnet"], &["hub2"]]),
                &nodes(),
                None
            )
            .is_err()
        );
        assert!(check(&partition(&[&["hub1", "hub9"], &["hub2"]]), &nodes(), x).is_err());
        assert!(check(&partition(&[&["hub1"], &["hub1"]]), &nodes(), x).is_err());
        assert!(check(&partition(&[&["hub1", "hub2"]]), &nodes(), x).is_err());
        assert_eq!(check(&FaultRequest::Heal, &nodes(), None), Ok(()));
        let delay = |node: &str, ms| FaultRequest::Delay {
            node: node.into(),
            ms,
        };
        assert_eq!(check(&delay("hub2", 200), &nodes(), x), Ok(()));
        assert_eq!(check(&delay("hub2", 0), &nodes(), x), Ok(()));
        assert!(check(&delay("x.testnet", 200), &nodes(), x).is_err());
        assert!(check(&delay("hub2", MAX_DELAY_MS + 1), &nodes(), x).is_err());
        assert_eq!(describe(&delay("hub2", 0)), "clear_delay hub2");
        assert_eq!(describe(&delay("hub2", 200)), "delay hub2 200ms");
        assert_eq!(
            describe(&partition(&[&["hub1"], &["hub2", "hub3"]])),
            "partition [hub1] | [hub2 hub3]"
        );
    }

    async fn serve_router(router: Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move { axum::serve(listener, router).await });
        format!("http://{addr}")
    }

    /// The endpoints parse their bodies and answer with what the applier replies.
    #[tokio::test]
    async fn endpoints_pass_requests_and_answer_the_reply() {
        let (tx, mut rx) = mpsc::channel(4);
        let base = serve_router(router(tx)).await;
        // A fake applier: refuses delays of hub9, fails heals, applies the rest.
        tokio::spawn(async move {
            while let Some((request, reply)) = rx.recv().await {
                let r: FaultReply = match &request {
                    FaultRequest::Delay { node, .. } if node == "hub9" => {
                        Err(FaultError::Invalid("no hub9".into()))
                    }
                    FaultRequest::Heal => Err(FaultError::Failed("iptables gone".into())),
                    other => Ok(describe(other)),
                };
                let _ = reply.send(r);
            }
        });
        let http = reqwest::Client::new();
        let post = |path: &str, body: Option<serde_json::Value>| {
            let mut req = http.post(format!("{base}/_fault/{path}"));
            if let Some(b) = body {
                req = req.json(&b);
            }
            async move {
                let resp = req.send().await.expect("send");
                (resp.status().as_u16(), resp.text().await.expect("body"))
            }
        };
        assert_eq!(
            post(
                "partition",
                Some(serde_json::json!({"groups": [["hub1", "x.testnet"], ["hub2"]]}))
            )
            .await,
            (200, "partition [hub1 x.testnet] | [hub2]\n".into())
        );
        assert_eq!(
            post(
                "delay",
                Some(serde_json::json!({"node": "hub1", "ms": 150}))
            )
            .await,
            (200, "delay hub1 150ms\n".into())
        );
        assert_eq!(
            post("delay", Some(serde_json::json!({"node": "hub9", "ms": 1}))).await,
            (400, "no hub9\n".into())
        );
        assert_eq!(post("heal", None).await, (500, "iptables gone\n".into()));
        // Malformed bodies never reach the applier.
        let (status, _) = post("delay", Some(serde_json::json!({"node": "hub1"}))).await;
        assert!((400..500).contains(&status), "{status}");
        let (status, _) = post("partition", Some(serde_json::json!({"group": []}))).await;
        assert!((400..500).contains(&status), "{status}");
    }
}
