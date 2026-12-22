//! Whole-runtime tests of the signed network config.

use super::*;

// ---- signed network config ----

/// hub1 and hub2 (linked) plus hub3, linked to both in `full` only.
fn three_hubs(a: [SocketAddr; 3]) -> (NetworkConfig, NetworkConfig) {
    let members = vec![
        member("hub1", 1, &a[0].to_string()),
        member("hub2", 2, &a[1].to_string()),
        member("hub3", 3, &a[2].to_string()),
    ];
    let full = network(
        members.clone(),
        vec![
            link("hub1", "hub2"),
            link("hub1", "hub3"),
            link("hub2", "hub3"),
        ],
    );
    let initial = network(members[..2].to_vec(), vec![link("hub1", "hub2")]);
    (initial, full)
}

/// Each hub's `[[peer]]` list: its higher-id hubs of `full`, hub3 included before a config lists it.
fn peers_of(id: u32, full: &NetworkConfig) -> Vec<Peer> {
    lower_id_peers(ServerId(id), full)
}

/// Starts hub `id` from `net` dialling its peers of `full`.
fn start_hub(id: u32, net: &NetworkConfig, full: &NetworkConfig, l: TcpListener) -> Runtime {
    start_peers(
        admin_cfg(&format!("hub{id}"), id, net),
        l,
        peers_of(id, full),
    )
}

#[test]
fn dial_targets_follow_the_network_given() {
    let (initial, full) = three_hubs(["127.0.0.1:1".parse().expect("addr"); 3]);
    let peers = peers_of(1, &full);
    assert_eq!(
        names(&dial_targets_in(ServerId(1), &full, &peers)),
        ["hub2", "hub3"]
    );
    // hub3 is not a member of the initial network: listed, but not dialled until a config lists it.
    assert_eq!(
        names(&dial_targets_in(ServerId(1), &initial, &peers)),
        ["hub2"]
    );
    assert_eq!(
        names(&dial_targets_in(ServerId(2), &full, &peers_of(2, &full))),
        ["hub3"]
    );
    // A server that is not a member dials nobody.
    assert!(dial_targets_in(ServerId(9), &full, &peers).is_empty());
}

#[tokio::test]
async fn network_change_links_added_members_and_drops_removed_ones() {
    let ((l1, a1), (l2, a2), (l3, a3)) = (loopback().await, loopback().await, loopback().await);
    let (initial, full) = three_hubs([a1, a2, a3]);
    let r1 = start_hub(1, &initial, &full, l1);
    let r2 = start_hub(2, &initial, &full, l2);
    // hub3 already knows the network it is about to join.
    let r3 = start_hub(3, &full, &full, l3);
    let (h1, h2, h3) = (r1.handle(), r2.handle(), r3.handle());
    eventually(&h1, "hub1-hub2", |s| established_with(s, 2)).await;
    proposable(&h1, "hub1").await;
    assert!(!established_with(&h3.snapshot().await.expect("snap"), 1));

    propose_ok(&h1, &full, 1).await;
    // hub1 and hub2 (lower ids) now dial hub3.
    eventually(&h1, "hub1-hub3", |s| established_with(s, 3)).await;
    eventually(&h2, "hub2-hub3", |s| established_with(s, 3)).await;
    eventually(&h3, "hub3 has v1", |s| {
        s.state.network.as_ref().is_some_and(|c| c.version == 1)
    })
    .await;

    // Remove hub3 again: its links close and nobody redials it.
    proposable(&h1, "hub1 with hub3").await;
    propose_ok(&h1, &initial, 2).await;
    eventually(&h1, "hub1 dropped hub3", |s| {
        s.links.iter().all(|l| l.peer != ServerId(3))
    })
    .await;
    eventually(&h2, "hub2 dropped hub3", |s| {
        s.links.iter().all(|l| l.peer != ServerId(3))
    })
    .await;
    let ups = h3.link_counts().0;
    // Longer than the redial backoff cap.
    tokio::time::sleep(BACKOFF_MAX + Duration::from_millis(500)).await;
    assert_eq!(h3.link_counts().0, ups, "hub3 was linked again");
    for h in [&h1, &h2] {
        let s = h.snapshot().await.expect("snap");
        assert!(s.links.iter().all(|l| l.peer != ServerId(3)), "{s:?}");
    }
    for r in [r1, r2, r3] {
        r.shutdown().await;
    }
}

#[tokio::test]
async fn restarted_node_dials_members_of_the_replayed_config() {
    let ((l1, a1), (l2, a2), (l3, a3)) = (loopback().await, loopback().await, loopback().await);
    let (initial, full) = three_hubs([a1, a2, a3]);
    let r1 = start_hub(1, &initial, &full, l1);
    let r2 = start_hub(2, &initial, &full, l2);
    let r3 = start_hub(3, &full, &full, l3);
    let h1 = r1.handle();
    eventually(&h1, "hub1-hub2", |s| established_with(s, 2)).await;
    proposable(&h1, "hub1").await;
    propose_ok(&h1, &full, 1).await;
    eventually(&r2.handle(), "hub2-hub3", |s| established_with(s, 3)).await;

    // hub2 restarts from its static network.toml, which does not know hub3: it learns hub3
    // by replay and dials it.
    r2.shutdown().await;
    let l2 = TcpListener::bind(a2).await.expect("rebind");
    let r2 = start_hub(2, &initial, &full, l2);
    let h2 = r2.handle();
    eventually(&h2, "restarted hub2 has v1", |s| {
        s.state.network.as_ref().is_some_and(|c| c.version == 1)
    })
    .await;
    eventually(&h2, "restarted hub2-hub3", |s| established_with(s, 3)).await;
    for r in [r1, r2, r3] {
        r.shutdown().await;
    }
}

/// A REHASH (SIGHUP) on a node whose network.toml predates the signed config keeps the signed config: the reload
/// hands over the `[[peer]]` list and the server settings only, so hub2, started from a file without hub3, still
/// dials and accepts hub3 afterwards.
#[tokio::test]
async fn rehash_keeps_the_signed_config_over_an_older_file() {
    let ((l1, a1), (l2, a2), (l3, a3)) = (loopback().await, loopback().await, loopback().await);
    let (initial, full) = three_hubs([a1, a2, a3]);
    let r1 = start_hub(1, &initial, &full, l1);
    let r2 = start_hub(2, &initial, &full, l2);
    let r3 = start_hub(3, &full, &full, l3);
    let (h1, h2) = (r1.handle(), r2.handle());
    eventually(&h1, "hub1-hub2", |s| established_with(s, 2)).await;
    proposable(&h1, "hub1").await;
    propose_ok(&h1, &full, 1).await;
    eventually(&h2, "hub2-hub3", |s| established_with(s, 3)).await;

    // What `REHASH` does with the reloaded node.toml and network.toml (which still lacks hub3).
    r2.set_peers(peers_of(2, &full));
    h2.reconfigure(ServerConfig::new("hub2", &initial.name), false)
        .await
        .expect("reconfigure");
    let s = h2.snapshot().await.expect("snap");
    assert_eq!(s.state.network.as_ref().map(|c| c.version), Some(1));

    // hub3 restarts: hub2 links it again, which it would not on the file.
    r3.shutdown().await;
    eventually(&h2, "hub2 lost hub3", |s| {
        s.links.iter().all(|l| l.peer != ServerId(3))
    })
    .await;
    let l3 = TcpListener::bind(a3).await.expect("rebind");
    let r3 = start_hub(3, &full, &full, l3);
    eventually(&h2, "hub2-hub3 again", |s| established_with(s, 3)).await;
    let s = h2.snapshot().await.expect("snap");
    assert_eq!(s.state.network.as_ref().map(|c| c.version), Some(1));
    for r in [r1, r2, r3] {
        r.shutdown().await;
    }
}

#[tokio::test]
async fn proposal_refusals_are_reported() {
    let (l1, a1) = loopback().await;
    let net = network(vec![member("hub1", 1, &a1.to_string())], vec![]);
    // No admin key pinned.
    let r = start(node_cfg("hub1", 1, &net), l1);
    let h = r.handle();
    proposable(&h, "hub1").await;
    let (config, signature) = signed(&net, 1);
    let outcome = h
        .propose_network_within(config.clone(), signature.clone(), WAIT)
        .await
        .expect("propose");
    assert_eq!(
        outcome,
        InjectOutcome::Refused {
            reason: "no admin key configured".into()
        }
    );
    r.shutdown().await;

    let l1 = TcpListener::bind(a1).await.expect("rebind");
    let r = start(admin_cfg("hub1", 1, &net), l1);
    let h = r.handle();
    proposable(&h, "hub1").await;
    let mut bad = signature.clone();
    bad[0] ^= 1;
    let outcome = h
        .propose_network_within(config.clone(), bad, WAIT)
        .await
        .expect("propose");
    assert_eq!(
        outcome,
        InjectOutcome::Refused {
            reason: "bad signature".into()
        }
    );
    // The good one is accepted (no peer acks it: unconfirmed).
    let outcome = h
        .propose_network_within(config, signature, Duration::from_millis(300))
        .await
        .expect("propose");
    assert!(
        matches!(outcome, InjectOutcome::ConfirmTimeout { .. }),
        "{outcome:?}"
    );
    eventually(&h, "v1 applied", |s| {
        s.state.network.as_ref().is_some_and(|c| c.version == 1)
    })
    .await;
    r.shutdown().await;
}

/// `GET /network-chain` of the admin API on a running node: before any config an empty chain, after each accepted
/// config exactly the node's `State::network_chain`, which verifies under the admin key (`ircd network verify`).
#[tokio::test]
async fn the_admin_api_serves_exactly_the_active_chain() {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    async fn fetch(h: &RuntimeHandle) -> (StatusCode, serde_json::Value) {
        let app = crate::admin::router(crate::admin::LiveNode::new(h.clone()), 2_000);
        let req = Request::builder()
            .uri("/network-chain")
            .body(Body::empty())
            .expect("request");
        let resp = app.oneshot(req).await.expect("infallible");
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 24)
            .await
            .expect("body");
        (status, serde_json::from_slice(&bytes).expect("JSON"))
    }

    let (l1, a1) = loopback().await;
    let net = network(vec![member("hub1", 1, &a1.to_string())], vec![]);
    let r = start(admin_cfg("hub1", 1, &net), l1);
    let h = r.handle();
    proposable(&h, "hub1").await;
    let (status, body) = fetch(&h).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        serde_json::json!({ "chain": [] }),
        "nothing signed yet"
    );

    for version in [1, 2] {
        let (config, signature) = signed(&net, version);
        let outcome = h
            .propose_network_within(config, signature, Duration::from_millis(300))
            .await
            .expect("propose");
        assert!(
            !matches!(outcome, InjectOutcome::Refused { .. }),
            "{outcome:?}"
        );
        eventually(&h, "config applied", |s| {
            s.state
                .network
                .as_ref()
                .is_some_and(|c| c.version == version)
        })
        .await;
        let (status, body) = fetch(&h).await;
        assert_eq!(status, StatusCode::OK);
        let served: Vec<ircu3_core::netconfig::ChainEntry> =
            serde_json::from_value(body["chain"].clone()).expect("chain");
        assert_eq!(served, h.network_chain().await.expect("chain"));
        assert_eq!(served.len(), version as usize);
        let bytes = serde_json::to_vec(&body).expect("bytes");
        let report = crate::netverify::run(&bytes, &admin_key(), None).expect("verifies");
        assert!(
            report.stdout.contains(&format!("head: version {version},")),
            "{report:?}"
        );
        assert!(crate::netverify::run(&bytes, &[1; 32], None).is_err());
    }
    r.shutdown().await;
}

/// `GET /metrics` on a running node: every family is served, from the node's own state (its member, the running
/// config's version, readiness); an admin router without `on_admin` has no `/metrics`.
#[tokio::test]
async fn the_metrics_endpoint_serves_a_running_node() {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    async fn get(app: axum::Router) -> (StatusCode, String) {
        let req = Request::builder()
            .uri("/metrics")
            .header("host", "127.0.0.1")
            .body(Body::empty())
            .expect("request");
        let resp = app.oneshot(req).await.expect("infallible");
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 24)
            .await
            .expect("body");
        (status, String::from_utf8(bytes.to_vec()).expect("UTF-8"))
    }

    let (l1, a1) = loopback().await;
    let net = network(vec![member("hub1", 1, &a1.to_string())], vec![]);
    let r = start(admin_cfg("hub1", 1, &net), l1);
    let h = r.handle();
    proposable(&h, "hub1").await;
    let (config, signature) = signed(&net, 7);
    let outcome = h
        .propose_network_within(config, signature, Duration::from_millis(300))
        .await
        .expect("propose");
    assert!(
        !matches!(outcome, InjectOutcome::Refused { .. }),
        "{outcome:?}"
    );
    eventually(&h, "config applied", |s| {
        s.state.network.as_ref().is_some_and(|c| c.version == 7)
    })
    .await;
    // The running server reports the build's version string to the mesh, the one its IRC `351` shows.
    eventually(&h, "own version", |s| {
        s.mesh.iter().any(|m| {
            m.server == ircu3_core::ids::ServerId(1)
                && m.version.as_ref().map(|v| v.as_str()) == Some(crate::config::VERSION)
        })
    })
    .await;

    let live = crate::admin::LiveNode::new(h.clone());
    let (upgrades, _requests) = crate::handover::upgrade::Upgrades::new(
        crate::handover::upgrade::UpgradeStatus::idle(None),
    );
    let source = crate::metrics::Source {
        node: live.clone(),
        upgrades,
        profile: crate::launch::Profile::Server,
        started_unix_ms: crate::runtime::unix_ms(),
    };
    let (status, body) = get(crate::metrics::listener_router(source, None)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    for family in [
        "ircu3_up",
        "ircu3_build_info",
        "ircu3_process_start_time_seconds",
        "ircu3_server_info",
        "ircu3_ready",
        "ircu3_halted",
        "ircu3_majority",
        "ircu3_network_config_version",
        "ircu3_member_info",
        "ircu3_member_votes",
        "ircu3_member_reachable",
        "ircu3_member_on_side",
        "ircu3_link_configured",
        "ircu3_link_up",
        "ircu3_soft_split_servers",
        "ircu3_users",
        "ircu3_users_total",
        "ircu3_channels_total",
        "ircu3_local_clients",
        "ircu3_server_links",
        "ircu3_events_applied_total",
        "ircu3_protocol_mismatches_total",
        "ircu3_messages_dropped_total",
        "ircu3_events_dropped_total",
        "ircu3_upgrades_total",
    ] {
        assert!(
            body.contains(&format!("\n# TYPE {family} "))
                || body.starts_with(&format!("# HELP {family} ")),
            "no {family} in\n{body}"
        );
    }
    for sample in [
        "\nircu3_ready 1\n",
        "\nircu3_majority 1\n",
        "\nircu3_network_config_version 7\n",
        "\nircu3_member_info{member=\"hub1\",id=\"1\",role=\"hub\"} 1\n",
        "\nircu3_member_reachable{member=\"hub1\"} 1\n",
        "\nircu3_local_clients 0\n",
        "\nircu3_server_links 0\n",
    ] {
        assert!(body.contains(sample), "no {sample:?} in\n{body}");
    }
    assert!(!body.contains("ircu3_p10_"), "{body}");

    // Not enabled on the admin API: absent.
    let (status, _) = get(crate::admin::router(live, 2_000)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    r.shutdown().await;
}

/// Lost-update protection on a running node, through the admin API: two configs signed against the same head
/// (`If-Match` with `GET /network-config`'s `ETag`) both reach the node, the first is taken and the second refused
/// with `412` and the head that replaced it. `If-None-Match: *` guards the first config.
#[tokio::test]
async fn two_posts_from_the_same_base_the_second_is_412() {
    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use tower::ServiceExt;

    async fn send(
        h: &RuntimeHandle,
        method: &str,
        uri: &str,
        precondition: Option<(&str, &str)>,
        body: String,
    ) -> (StatusCode, Option<String>, serde_json::Value) {
        let app = crate::admin::router(crate::admin::LiveNode::new(h.clone()), 300);
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some((name, value)) = precondition {
            req = req.header(name, value);
        }
        let resp = app
            .oneshot(req.body(Body::from(body)).expect("request"))
            .await
            .expect("infallible");
        let status = resp.status();
        let etag = resp
            .headers()
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 24)
            .await
            .expect("body");
        (status, etag, serde_json::from_slice(&bytes).expect("JSON"))
    }

    fn body(net: &NetworkConfig, version: u64) -> String {
        let (config, _) = signed(net, version);
        let signed = crate::netadmin::sign(config, &ADMIN_SECRET).expect("sign");
        serde_json::to_string(&signed).expect("json")
    }

    let (l1, a1) = loopback().await;
    let net = network(vec![member("hub1", 1, &a1.to_string())], vec![]);
    let r = start(admin_cfg("hub1", 1, &net), l1);
    let h = r.handle();
    proposable(&h, "hub1").await;

    let (status, etag, _) = send(&h, "GET", "/network-config", None, String::new()).await;
    assert_eq!((status, etag), (StatusCode::NOT_FOUND, None));
    let first = Some(("if-none-match", "*"));
    let (status, _, reply) = send(&h, "POST", "/network-config", first, body(&net, 1)).await;
    assert!(status.is_success(), "{status} {reply}");
    eventually(&h, "v1 applied", |s| {
        s.state.network.as_ref().is_some_and(|c| c.version == 1)
    })
    .await;
    // A second first config is stale.
    let (status, _, reply) = send(&h, "POST", "/network-config", first, body(&net, 2)).await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{reply}");

    let (status, base, config) = send(&h, "GET", "/network-config", None, String::new()).await;
    assert_eq!(status, StatusCode::OK);
    let base = base.expect("ETag");
    assert_eq!(
        base,
        format!("\"{}\"", config["head"].as_str().expect("head"))
    );
    assert_eq!(config["version"], 1);

    // Both admins edited v1; the first post wins.
    let expect = Some(("if-match", base.as_str()));
    let (status, _, reply) = send(&h, "POST", "/network-config", expect, body(&net, 2)).await;
    assert!(status.is_success(), "{status} {reply}");
    let (status, etag, reply) = send(&h, "POST", "/network-config", expect, body(&net, 3)).await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{reply}");
    assert_eq!(reply["error"], "stale");
    let head = h.network_head().await.expect("head").expect("a config");
    assert_eq!(head.config.version, 2, "the second post changed nothing");
    assert_eq!(reply["head"], hex::encode(head.head.0));
    assert_eq!(etag, Some(crate::admin::etag(head.head)));
    let (_, chain_etag, _) = send(&h, "GET", "/network-chain", None, String::new()).await;
    assert_eq!(chain_etag, etag);

    // Re-read, then the change goes in.
    let expect = Some(("if-match", etag.as_deref().expect("ETag")));
    let (status, _, reply) = send(&h, "POST", "/network-config", expect, body(&net, 3)).await;
    assert!(status.is_success(), "{status} {reply}");
    eventually(&h, "v3 applied", |s| {
        s.state.network.as_ref().is_some_and(|c| c.version == 3)
    })
    .await;
    r.shutdown().await;
}
