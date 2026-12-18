use std::collections::HashMap;

use bollard::query_parameters::ListContainersOptions;
use ircu3_core::event::Payload;
use ircu3_core::ids::Incarnation;
use ircu3_node::io::Phase;

use super::*;

/// Recorded `GET /state` body (hub2 of the quick topology after one probe from hub1).
const STATE_JSON: &str = r#"{"server_name":"hub2","server_id":2,"incarnation":1767225600000,"ready":true,"halted":null,"rules_version":1,"max_rules_version":2,"state_hash":"","state":{"rules_version":1,"users":{},"nicks":{},"probes":[["1:1767225600000",1]],"excluded":{},"restarted":{},"channels":{},"network":null,"network_chain":[],"admin_root":null,"side":null,"absent_since":{},"fork_base":[],"glines":{},"jupes":{},"p10":{"owner":null,"servers":{},"users":{}},"slines":{}},"seq_vector":{"1:1767225600000":1},"watermark":null,"frontier":null,"reachable":[1,2,3,101,102],"links":[{"link":2,"peer":1,"peer_incarnation":1767225600000,"established":true},{"link":7,"peer":3,"peer_incarnation":1767225600000,"established":true},{"link":9,"peer":101,"peer_incarnation":1767225600000,"established":true},{"link":11,"peer":102,"peer_incarnation":null,"established":false}],"counters":{"rewinds":0,"rewound_events":0,"events_applied":1,"duplicates_dropped":1,"bytes_sent":189,"bytes_received":158,"compactions":0,"events_created":0,"excludes_applied":0,"readmits_applied":0,"inert_fences":0,"below_base":0,"base_conflicts":0,"snapshots_loaded":0,"snapshot_mismatches":0,"gap_requests":0,"confirm_timeouts":0,"buffer_over_limit_ticks":0},"phase":"ready","base_frontier":{"wall_ms":0,"counter":0,"server":0,"incarnation":0},"stalled":false,"unplaced":{},"log_len":1,"archive_len":0}"#;

/// Recorded `GET /audit?since=0` body (hub1 after one probe).
const AUDIT_JSON: &str = r#"{"next":1,"events":[{"origin":"1:1767225600000","seq":1,"stamp":{"wall_ms":1767225600300,"counter":0,"server":1,"incarnation":1767225600000},"session":null,"payload":{"Probe":{"value":1}}}]}"#;

fn origin(s: u32, i: u64) -> OriginId {
    OriginId {
        server: ServerId(s),
        incarnation: Incarnation(i),
    }
}

fn page(next: u64, events: &[(u32, u64, u64)]) -> AuditPage {
    let mut evs: Vec<Event> = Vec::new();
    for &(s, i, seq) in events {
        let mut ev = parse_audit(AUDIT_JSON).expect("sample").events.remove(0);
        ev.origin = origin(s, i);
        ev.stamp.server = ServerId(s);
        ev.stamp.incarnation = Incarnation(i);
        ev.seq = seq;
        evs.push(ev);
    }
    AuditPage { next, events: evs }
}

fn names(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_string()).collect()
}

#[test]
fn image_and_artifact_dir_from_env_values() {
    assert_eq!(image_from(None), "ircu3:test");
    assert_eq!(image_from(Some("  ")), "ircu3:test");
    assert_eq!(image_from(Some(" ircu3:dev ")), "ircu3:dev");
    assert_eq!(artifacts_dir_from(Some("/tmp/x")), PathBuf::from("/tmp/x"));
    assert!(artifacts_dir_from(None).ends_with("../../tests-output"));
}

#[test]
fn admin_urls() {
    let base = "http://127.0.0.1:49153";
    assert_eq!(state_url(base), "http://127.0.0.1:49153/state");
    assert_eq!(state_url("http://h:1/"), "http://h:1/state");
    assert_eq!(audit_url(base, 0), "http://127.0.0.1:49153/audit?since=0");
    assert_eq!(audit_url(base, 17), "http://127.0.0.1:49153/audit?since=17");
    assert_eq!(inject_url(base), "http://127.0.0.1:49153/inject");
    assert_eq!(clock_url(base), "http://127.0.0.1:49153/clock");
    assert_eq!(clock_body(-250), serde_json::json!({"offset_ms": -250}));
}

#[test]
fn inject_op_body_matches_admin_api() -> anyhow::Result<()> {
    assert_eq!(
        serde_json::to_value(InjectOp::Probe { value: 1 })?,
        serde_json::json!({"op":"probe","value":1})
    );
    Ok(())
}

#[test]
fn parses_recorded_state() -> anyhow::Result<()> {
    let s = parse_state(STATE_JSON)?;
    assert_eq!(s.server_name, "hub2");
    assert_eq!(s.server_id, ServerId(2));
    assert_eq!(s.incarnation, Incarnation(1_767_225_600_000));
    assert!(s.ready);
    assert_eq!(s.phase, Phase::Ready);
    assert_eq!(s.halted, None);
    assert_eq!(s.state_hash, "");
    let o = origin(1, 1_767_225_600_000);
    assert!(s.state.probes.contains(&(o, 1)));
    assert_eq!(s.seq_vector.get(&o), Some(&1));
    assert_eq!(s.reachable.len(), 5);
    assert_eq!(s.links.len(), 4);
    assert_eq!(s.links.iter().filter(|l| l.established).count(), 3);
    assert_eq!(s.links[3].peer_incarnation, None);
    assert_eq!(s.counters.events_applied, 1);
    // Round trip through the same shape.
    assert_eq!(parse_state(&serde_json::to_string(&s)?)?, s);
    assert!(parse_state(r#"{"server_name":"x"}"#).is_err());
    assert!(parse_state("not json").is_err());
    Ok(())
}

#[test]
fn parses_recorded_audit() -> anyhow::Result<()> {
    let p = parse_audit(AUDIT_JSON)?;
    assert_eq!(p.next, 1);
    assert_eq!(p.events.len(), 1);
    assert_eq!(p.events[0].origin, origin(1, 1_767_225_600_000));
    assert_eq!(p.events[0].payload, Payload::Probe { value: 1 });
    assert_eq!(parse_audit(r#"{"next":3,"events":[]}"#)?.next, 3);
    assert!(parse_audit(r#"{"events":[]}"#).is_err());
    Ok(())
}

#[test]
fn parses_network_config_responses() -> anyhow::Result<()> {
    let o = origin(1, 1_767_225_600_000);
    assert_eq!(
        network_config_url("http://h:1/"),
        "http://h:1/network-config"
    );
    assert_eq!(
        parse_propose(
            200,
            r#"{"accepted":true,"confirmed":true,"origin":"1:1767225600000","seq":4}"#
        )?,
        InjectResult::Confirmed { origin: o, seq: 4 }
    );
    assert_eq!(
        parse_propose(
            202,
            r#"{"accepted":true,"confirmed":false,"origin":"1:1767225600000","seq":5}"#
        )?,
        InjectResult::Unconfirmed { origin: o, seq: 5 }
    );
    assert_eq!(
        parse_propose(409, r#"{"accepted":false,"error":"no majority"}"#)?,
        InjectResult::Refused {
            reason: "no majority".into()
        }
    );
    assert!(
        parse_propose(
            200,
            r#"{"accepted":true,"confirmed":false,"origin":"1:1","seq":1}"#
        )
        .is_err()
    );
    assert!(parse_propose(409, "oops").is_err());
    assert!(parse_propose(400, r#"{"error":"bad"}"#).is_err());
    assert!(parse_propose(503, r#"{"error":"runtime stopped"}"#).is_err());
    Ok(())
}

/// Recorded `GET /upgrade/status` of a successor (`last_upgrade` set).
const UPGRADE_STATUS_JSON: &str = r#"{"state":"succeeded","id":"u-1","phase":"done","error":null,"pid":42,"build":"ircd 0.1.0 (ircd-next)","started_unix_ms":1,"finished_unix_ms":2,"last_upgrade":{"unix_ms":2,"freeze_ms":7}}"#;

#[test]
fn upgrade_requests_and_statuses() -> anyhow::Result<()> {
    assert_eq!(upgrade_url("http://h:1/"), "http://h:1/upgrade");
    assert_eq!(
        upgrade_status_url("http://h:1"),
        "http://h:1/upgrade/status"
    );
    assert_eq!(
        upgrade_body(&UpgradeOpts::default()),
        serde_json::json!({"allow_rules_downgrade": false})
    );
    let opts = UpgradeOpts {
        allow_rules_downgrade: true,
        fault: Some("decline".into()),
        ..UpgradeOpts::default()
    };
    assert_eq!(
        upgrade_body(&opts),
        serde_json::json!({"allow_rules_downgrade": true, "fault": "decline"})
    );
    assert_eq!(parse_upgrade_accepted(202, r#"{"id":"u-1"}"#)?, "u-1");
    let busy = parse_upgrade_accepted(
        409,
        r#"{"error":"upgrade u-0 is already running","id":"u-0"}"#,
    )
    .expect_err("busy");
    assert!(format!("{busy:#}").contains("already running"), "{busy:#}");
    assert!(parse_upgrade_accepted(400, "bad").is_err());

    let status = parse_upgrade_status(UPGRADE_STATUS_JSON)?;
    assert_eq!(status.pid, 42);
    assert_eq!(status.build, "ircd 0.1.0 (ircd-next)");
    assert_eq!(
        status.outcome_of("u-1"),
        Some((UpgradeOutcome::Succeeded, Some(7)))
    );
    // Another upgrade's status, or this one still running: not done.
    assert_eq!(status.outcome_of("u-2"), None);
    let running = parse_upgrade_status(&UPGRADE_STATUS_JSON.replace("succeeded", "running"))?;
    assert_eq!(running.outcome_of("u-1"), None);
    let failed = parse_upgrade_status(
        r#"{"state":"failed","id":"u-1","phase":"compat","error":"declined: x","pid":41,"build":"ircd 0.1.0","started_unix_ms":1,"finished_unix_ms":2,"last_upgrade":null}"#,
    )?;
    assert_eq!(
        failed.outcome_of("u-1"),
        Some((
            UpgradeOutcome::Failed {
                phase: Some("compat".into()),
                error: Some("declined: x".into())
            },
            None
        ))
    );
    Ok(())
}

#[test]
fn upgrade_binary_is_rendered_into_node_toml() -> anyhow::Result<()> {
    use crate::topology::{IMAGE_GATEWAY, IMAGE_GATEWAY_NEXT, IMAGE_IRCD, IMAGE_IRCD_NEXT};
    assert_eq!(other_binary(IMAGE_IRCD), IMAGE_IRCD_NEXT);
    assert_eq!(other_binary(IMAGE_IRCD_NEXT), IMAGE_IRCD);
    assert_eq!(other_binary(IMAGE_GATEWAY), IMAGE_GATEWAY_NEXT);
    assert_eq!(other_binary(IMAGE_GATEWAY_NEXT), IMAGE_GATEWAY);
    let topology = Topology::quick();
    let rendered = topology.render(&crate::backend_common::zero_certs(&topology))?;
    let original = &rendered.node_tomls["hub1"];
    let patched = with_upgrade_binary(original, IMAGE_IRCD)?;
    let table: toml::Table = toml::from_str(&patched)?;
    assert_eq!(table["upgrade"]["binary"].as_str(), Some(IMAGE_IRCD));
    assert_eq!(table["upgrade"]["allow_old_kernel"].as_bool(), Some(true));
    // Nothing else changes.
    let mut back: toml::Table = toml::from_str(original)?;
    back["upgrade"]
        .as_table_mut()
        .expect("upgrade table")
        .insert("binary".into(), IMAGE_IRCD.into());
    assert_eq!(table, back);
    // A node.toml without an [upgrade] table gets one.
    let bare = with_upgrade_binary("server_name = \"x\"\n", IMAGE_IRCD_NEXT)?;
    let table: toml::Table = toml::from_str(&bare)?;
    assert_eq!(table["upgrade"]["binary"].as_str(), Some(IMAGE_IRCD_NEXT));
    Ok(())
}

#[test]
fn parses_inject_responses() -> anyhow::Result<()> {
    let o = origin(1, 1_767_225_600_000);
    assert_eq!(
        parse_inject(
            200,
            r#"{"confirmed":true,"origin":"1:1767225600000","seq":4}"#
        )?,
        InjectResult::Confirmed { origin: o, seq: 4 }
    );
    assert_eq!(
        parse_inject(
            202,
            r#"{"confirmed":false,"origin":"1:1767225600000","seq":5}"#
        )?,
        InjectResult::Unconfirmed { origin: o, seq: 5 }
    );
    assert_eq!(
        parse_inject(503, r#"{"error":"not ready"}"#)?,
        InjectResult::Refused {
            reason: "not ready".into()
        }
    );
    // Mismatched flag, malformed bodies and other statuses are errors.
    assert!(parse_inject(200, r#"{"confirmed":false,"origin":"1:1","seq":1}"#).is_err());
    assert!(parse_inject(200, r#"{"confirmed":true,"origin":"bad","seq":1}"#).is_err());
    assert!(parse_inject(503, "oops").is_err());
    assert!(parse_inject(400, r#"{"error":"missing field `op`"}"#).is_err());
    assert!(parse_inject(404, r#"{"error":"not found"}"#).is_err());
    Ok(())
}

#[test]
fn audit_store_dedups_and_advances_cursor() {
    let mut st = AuditStore::default();
    assert_eq!(st.cursor("hub1"), (0, 0));
    st.ingest("hub1", 0, 0, page(2, &[(1, 10, 1), (1, 10, 2)]));
    assert_eq!(st.cursor("hub1"), (0, 2));
    // Overlapping page (e.g. a concurrent poll from the same cursor): no duplicates.
    st.ingest("hub1", 0, 0, page(3, &[(1, 10, 1), (1, 10, 2), (1, 10, 3)]));
    assert_eq!(st.events().len(), 3);
    assert_eq!(st.cursor("hub1"), (0, 3));
    // Empty page keeps the cursor.
    st.ingest("hub1", 0, 3, page(3, &[]));
    assert_eq!(st.cursor("hub1"), (0, 3));
    // Other nodes have their own cursor.
    st.ingest("hub2", 0, 0, page(1, &[(2, 10, 1)]));
    assert_eq!(st.cursor("hub2"), (0, 1));
    assert_eq!(st.events().len(), 4);
}

#[test]
fn audit_store_restart_keeps_old_events_and_ignores_stale_cursor() {
    let mut st = AuditStore::default();
    st.ingest("hub1", 0, 0, page(2, &[(1, 10, 1), (1, 10, 2)]));
    st.reset("hub1");
    assert_eq!(st.cursor("hub1"), (1, 0));
    // A page fetched from the old process before the reset adds its events but must not
    // move the new incarnation's cursor.
    st.ingest("hub1", 0, 2, page(3, &[(1, 10, 3)]));
    assert_eq!(st.cursor("hub1"), (1, 0));
    // The new incarnation's events start at 0.
    st.ingest("hub1", 1, 0, page(1, &[(1, 20, 1)]));
    assert_eq!(st.cursor("hub1"), (1, 1));
    let ids: Vec<(OriginId, u64)> = st.events().iter().map(|e| (e.origin, e.seq)).collect();
    assert_eq!(
        ids,
        vec![
            (origin(1, 10), 1),
            (origin(1, 10), 2),
            (origin(1, 10), 3),
            (origin(1, 20), 1)
        ]
    );
}

#[test]
fn audit_store_rewinds_when_process_replaced_underneath() {
    let mut st = AuditStore::default();
    st.ingest("hub1", 0, 0, page(5, &[(1, 10, 1)]));
    // The process restarted without us knowing: next < since.
    st.ingest("hub1", 0, 5, page(1, &[]));
    assert_eq!(st.cursor("hub1"), (0, 0));
    st.ingest("hub1", 0, 0, page(1, &[(1, 30, 1)]));
    assert_eq!(st.events().len(), 2);
}

fn ip_map(v: &[(&str, &str)]) -> BTreeMap<String, String> {
    v.iter()
        .map(|(n, ip)| (n.to_string(), ip.to_string()))
        .collect()
}

#[test]
fn restart_partition_plan_touches_only_the_restarted_node() -> anyhow::Result<()> {
    let groups = vec![names(&["a"]), names(&["b", "c"]), names(&["d"])];
    // b came back with a new IP (10.0.0.9, was 10.0.0.2); d is paused.
    let ips = ip_map(&[
        ("a", "10.0.0.1"),
        ("b", "10.0.0.9"),
        ("c", "10.0.0.3"),
        ("d", "10.0.0.4"),
    ]);
    let none = BTreeSet::new();
    let paused: BTreeSet<String> = ["d".to_string()].into();
    let plan = restart_partition_plan(&groups, "b", Some("10.0.0.2"), &none, &paused, &ips)?;
    // b's own rules: drop a and d, both directions.
    assert_eq!(plan.own.len(), 4);
    assert!(plan.own.iter().all(|c| c[1] == "-A"));
    assert!(plan.own.iter().any(|c| c.contains(&"10.0.0.1".to_string())));
    assert!(plan.own.iter().any(|c| c.contains(&"10.0.0.4".to_string())));
    // Only a (cross-group, running, not paused) changes; c (same group) and d (paused) do not.
    assert!(
        plan.peers_add
            .iter()
            .chain(&plan.peers_delete)
            .all(|(n, _)| n == "a")
    );
    assert_eq!(plan.peers_add.len(), 2);
    assert!(
        plan.peers_add
            .iter()
            .all(|(_, c)| c[1] == "-A" && c.contains(&"10.0.0.9".to_string()))
    );
    assert_eq!(plan.peers_delete.len(), 2);
    assert!(
        plan.peers_delete
            .iter()
            .all(|(_, c)| c[1] == "-D" && c.contains(&"10.0.0.2".to_string()))
    );
    // No known old IP: nothing to delete.
    let plan = restart_partition_plan(&groups, "b", None, &none, &paused, &ips)?;
    assert!(plan.peers_delete.is_empty());
    assert_eq!(plan.peers_add.len(), 2);
    // Killed peers get no rules and are not dropped by the restarted node.
    let killed: BTreeSet<String> = ["a".to_string()].into();
    let plan = restart_partition_plan(&groups, "b", Some("10.0.0.2"), &killed, &paused, &ips)?;
    assert!(plan.peers_add.is_empty() && plan.peers_delete.is_empty());
    assert_eq!(plan.own.len(), 2);
    // Everyone in one group: nothing at all.
    let one = [names(&["a", "b", "c", "d"])];
    let plan = restart_partition_plan(&one, "b", None, &none, &none, &ips)?;
    assert!(plan.own.is_empty() && plan.peers_add.is_empty());
    Ok(())
}

/// A local HTTP server answering every request with `body` (200), except that the first
/// `fail_first` connections are closed without a response.
async fn fake_admin(body: &'static str, fail_first: usize) -> anyhow::Result<String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let mut n = 0;
        while let Ok((mut sock, _)) = listener.accept().await {
            n += 1;
            if n <= fail_first {
                drop(sock);
                continue;
            }
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });
    Ok(format!("http://{addr}"))
}

/// A URL nothing listens on.
async fn dead_url() -> anyhow::Result<String> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    drop(listener);
    Ok(format!("http://{addr}"))
}

#[tokio::test]
async fn complete_poll_retries_and_names_failing_nodes() -> anyhow::Result<()> {
    let http = reqwest::Client::new();
    let shared = Mutex::new(Shared::default());
    let good = fake_admin(AUDIT_JSON, 1).await?;
    let dead = dead_url().await?;
    {
        let mut sh = lock(&shared);
        sh.poll_urls.insert("hub1".into(), good);
        sh.poll_urls.insert("hub2".into(), dead);
    }
    let err = poll_all_complete(&http, &shared, 3)
        .await
        .expect_err("hub2 is unreachable");
    let text = format!("{err:#}");
    assert!(text.contains("hub2"), "{text}");
    assert!(!text.contains("hub1"), "{text}");
    // hub1 failed once, then answered on a retry.
    assert_eq!(lock(&shared).audit.events().len(), 1);
    lock(&shared).poll_urls.remove("hub2");
    poll_all_complete(&http, &shared, 3).await?;
    Ok(())
}

#[test]
fn lost_audit_makes_collection_incomplete() {
    let mut sh = Shared::default();
    assert!(sh.check_complete().is_ok());
    sh.lost.insert("hub3".into(), "connection refused".into());
    let err = sh.check_complete().expect_err("lost").to_string();
    assert!(
        err.contains("hub3") && err.contains("connection refused"),
        "{err}"
    );
}

#[test]
fn artifact_note_formats_both_outcomes() {
    assert_eq!(
        artifact_note(Ok(PathBuf::from("/x/run"))),
        "artifacts in /x/run"
    );
    assert!(
        artifact_note(Err(anyhow!("disk full"))).contains("capturing artifacts failed: disk full")
    );
}

#[test]
fn partition_plan_skips_killed_and_paused() -> anyhow::Result<()> {
    let groups = vec![names(&["a"]), names(&["b", "c"])];
    let ips: BTreeMap<String, String> = [("a", "10.0.0.1"), ("b", "10.0.0.2"), ("c", "10.0.0.3")]
        .into_iter()
        .map(|(n, ip)| (n.to_string(), ip.to_string()))
        .collect();
    let none = BTreeSet::new();
    let all = partition_plan(&groups, &none, &none, &ips)?;
    // a<->b and a<->c, two rules per side.
    assert_eq!(all.len(), 8);
    let killed: BTreeSet<String> = ["c".to_string()].into();
    let mut ips_no_c = ips.clone();
    ips_no_c.remove("c");
    let k = partition_plan(&groups, &killed, &none, &ips_no_c)?;
    assert_eq!(k.len(), 4);
    assert!(
        k.iter()
            .all(|(n, cmd)| n != "c" && !cmd.contains(&"10.0.0.3".to_string()))
    );
    let paused: BTreeSet<String> = ["a".to_string()].into();
    let p = partition_plan(&groups, &none, &paused, &ips)?;
    assert_eq!(p.len(), 4);
    assert!(p.iter().all(|(n, _)| n != "a"));
    // Rules on b and c still drop a's traffic.
    assert!(
        p.iter()
            .all(|(_, cmd)| cmd.contains(&"10.0.0.1".to_string()))
    );
    // Killing everyone in a group leaves nothing to partition.
    let killed_a: BTreeSet<String> = ["a".to_string()].into();
    assert!(partition_plan(&groups, &killed_a, &none, &ips)?.is_empty());
    Ok(())
}

#[tokio::test]
async fn docker_backend_before_start() -> anyhow::Result<()> {
    let mut net = DockerBackend::new()?;
    assert_eq!(net.label(), format!("docker run={}", net.run_id()));
    assert!(net.nodes().is_empty());
    assert!(net.state("hub1").await.is_err());
    assert!(
        net.inject("hub1", InjectOp::Probe { value: 1 })
            .await
            .is_err()
    );
    assert!(net.heal().await.is_err());
    assert!(net.audit_all().await.is_err());
    assert!(net.wait_converged(Duration::from_millis(10)).await.is_err());
    net.teardown().await
}

fn docker_enabled() -> bool {
    std::env::var("IRCU3_DOCKER").is_ok_and(|v| v == "1")
}

async fn run_containers(run_id: &str) -> anyhow::Result<Vec<String>> {
    let docker = crate::docker::connect().await?;
    let options = ListContainersOptions {
        all: true,
        filters: Some(HashMap::from([(
            "name".to_string(),
            vec![format!("ircu3-{run_id}-")],
        )])),
        ..Default::default()
    };
    Ok(docker
        .list_containers(Some(options))
        .await?
        .into_iter()
        .flat_map(|c| c.names.unwrap_or_default())
        .collect())
}

/// Gated on `IRCU3_DOCKER=1`; needs the `ircu3:test` image (`just docker-build`).
#[tokio::test]
async fn docker_backend_smoke_quick() -> anyhow::Result<()> {
    if !docker_enabled() {
        eprintln!("skipping: set IRCU3_DOCKER=1 to run");
        return Ok(());
    }
    let topology = Topology::quick();
    let mut net = DockerBackend::new()?;
    let run_id = net.run_id().to_string();
    let result = smoke(&mut net, &topology).await;
    let teardown = net.teardown().await;
    drop(net);
    let left = run_containers(&run_id).await?;
    result?;
    teardown?;
    assert!(left.is_empty(), "containers left behind: {left:?}");
    Ok(())
}

async fn smoke(net: &mut DockerBackend, topology: &Topology) -> anyhow::Result<()> {
    net.start(topology, BTreeMap::new()).await?;
    assert_eq!(
        net.nodes(),
        names(&["hub1", "hub2", "hub3", "leaf1", "leaf2"])
    );
    wait_links(net).await?;
    let r = net.inject("leaf1", InjectOp::Probe { value: 7 }).await?;
    assert!(r.id().is_some(), "{r:?}");
    let report = net.wait_converged(Duration::from_secs(30)).await?;
    assert_eq!(report.nodes, net.nodes());
    for (name, s) in &report.states {
        assert_eq!(s.state.probes.len(), 1, "{name}");
    }
    // The background poller has stored the event (besides node-internal ones such as the
    // network's rules activation).
    let all = net.audit_all().await?;
    assert_eq!(probe_values(&all), [7].into());
    assert!(
        all.iter().all(|e| matches!(
            e.payload,
            Payload::Probe { .. } | Payload::ActivateRules { version: 3 }
        )),
        "{all:?}"
    );
    Ok(())
}

/// Gated on `IRCU3_DOCKER=1`: kill/restart, pause/resume, partition, clock offset and delay
/// behave as in the sim backend.
#[tokio::test]
async fn docker_backend_faults_quick() -> anyhow::Result<()> {
    if !docker_enabled() {
        eprintln!("skipping: set IRCU3_DOCKER=1 to run");
        return Ok(());
    }
    let net = DockerBackend::new()?;
    let run_id = net.run_id().to_string();
    let artifacts = std::env::temp_dir().join(format!("ircu3-artifacts-{run_id}"));
    let mut net = net.with_artifacts_dir(artifacts.clone());
    let result = faults_scenario(&mut net).await;
    let teardown = net.teardown().await;
    drop(net);
    let left = run_containers(&run_id).await?;
    if artifacts.exists() {
        std::fs::remove_dir_all(&artifacts)?;
    }
    result?;
    teardown?;
    assert!(left.is_empty(), "containers left behind: {left:?}");
    Ok(())
}

fn probe_values(events: &[Event]) -> BTreeSet<u64> {
    events
        .iter()
        .filter_map(|e| match e.payload {
            Payload::Probe { value } => Some(value),
            _ => None,
        })
        .collect()
}

async fn faults_scenario(net: &mut DockerBackend) -> anyhow::Result<()> {
    net.start(&Topology::quick(), BTreeMap::new()).await?;
    wait_links(net).await?;
    assert!(net.state("nope").await.is_err());
    // Every node supports the initial rules version: hub1 activates it network-wide.
    wait_rules(net, ircu3_core::rules::INITIAL_RULES).await?;

    // Kill: the node's events are kept, it refuses injects and has no state.
    let old = net.state("hub3").await?.incarnation;
    assert!(
        net.inject("hub3", InjectOp::Probe { value: 1 })
            .await?
            .id()
            .is_some()
    );
    net.kill("hub3").await?;
    net.kill("hub3").await?;
    assert!(net.state("hub3").await.is_err());
    assert_eq!(
        net.inject("hub3", InjectOp::Probe { value: 2 }).await?,
        InjectResult::Refused {
            reason: REFUSED_DOWN.into()
        }
    );
    assert_eq!(probe_values(&net.audit_all().await?), [1].into());
    let report = net.wait_converged(Duration::from_secs(30)).await?;
    assert!(!report.nodes.contains(&"hub3".to_string()));

    // Restart: new incarnation, fresh audit stream; it joins without halting.
    net.restart("hub3", NodeOverrides::default()).await?;
    let s = net.state("hub3").await?;
    assert!(s.incarnation > old);
    assert_eq!(net.audit("hub3", 0).await?.next, 0);
    net.wait_ready("hub3", Duration::from_secs(30)).await?;
    assert_eq!(net.state("hub3").await?.halted, None);
    let r = net.inject("hub3", InjectOp::Probe { value: 3 }).await?;
    assert_eq!(
        r.id().map(|(o, seq)| (o.incarnation, seq)),
        Some((s.incarnation, 1))
    );
    assert_eq!(probe_values(&net.audit_all().await?), [1, 3].into());

    // Pause/resume.
    net.pause("leaf2").await?;
    net.pause("leaf2").await?;
    assert!(net.state("leaf2").await.is_err());
    assert_eq!(
        net.inject("leaf2", InjectOp::Probe { value: 4 }).await?,
        InjectResult::Refused {
            reason: REFUSED_PAUSED.into()
        }
    );
    net.resume("leaf2").await?;
    net.resume("leaf2").await?;
    assert!(net.state("leaf2").await?.ready);

    // Clock offset shifts the stamps of created events.
    let before = net.audit("hub2", 0).await?.next;
    let now_ms = u64::try_from(
        std::time::UNIX_EPOCH
            .elapsed()
            .map(|d| d.as_millis())
            .unwrap_or_default(),
    )?;
    net.set_clock_offset("hub2", 60_000).await?;
    net.inject("hub2", InjectOp::Probe { value: 5 }).await?;
    let ev = net.audit("hub2", before).await?.events.remove(0);
    assert!(
        ev.stamp.wall_ms >= now_ms + 50_000,
        "{} vs {now_ms}",
        ev.stamp.wall_ms
    );
    net.set_clock_offset("hub2", 0).await?;

    // Delay set and cleared.
    net.delay("leaf1", 50).await?;
    net.delay("leaf1", 0).await?;
    net.delay("leaf1", 0).await?;

    // Partition: hub1 alone; its probe does not reach hub2.
    net.partition(vec![names(&["hub1"])]).await?;
    net.inject("hub1", InjectOp::Probe { value: 6 }).await?;
    net.sleep(1_000).await?;
    let hub2 = net.state("hub2").await?;
    assert!(
        !hub2.state.probes.iter().any(|(_, v)| *v == 6),
        "partition leaked: {:?}",
        hub2.state.probes
    );
    let err = net
        .wait_converged(Duration::from_secs(2))
        .await
        .expect_err("not converged while partitioned")
        .to_string();
    assert!(err.contains("  hub1: state_hash="), "{err}");
    assert!(err.contains("artifacts in"), "{err}");
    let run_dir = net.artifacts_dir().join(net.run_id());
    assert!(run_dir.join("audit.json").is_file(), "{err}");
    let retained: Vec<Event> = serde_json::from_slice(&std::fs::read(run_dir.join("audit.json"))?)?;
    assert!(probe_values(&retained).contains(&6));

    // Partition + restart: the restarted node comes back isolated, every peer holds exactly
    // one pair of rules for its (possibly new) IP, and no other pair was disturbed.
    net.restart("hub1", NodeOverrides::default()).await?;
    // Isolated, it finds no ready peer and starts at genesis after its join grace.
    net.wait_ready("hub1", Duration::from_secs(30)).await?;
    let hub1_ip = net
        .cluster()
        .context("started")?
        .container_ip("hub1")
        .await?;
    assert_eq!(drop_rules(net, "hub1", None).await?, 8, "hub1: 4 peers x 2");
    for peer in ["hub2", "hub3", "leaf1", "leaf2"] {
        assert_eq!(drop_rules(net, peer, Some(&hub1_ip)).await?, 2, "{peer}");
        assert_eq!(drop_rules(net, peer, None).await?, 2, "{peer}");
    }
    net.inject("hub1", InjectOp::Probe { value: 7 }).await?;
    net.sleep(1_500).await?;
    let hub1 = net.state("hub1").await?;
    assert!(
        hub1.links.iter().all(|l| !l.established),
        "{:?}",
        hub1.links
    );
    let hub2 = net.state("hub2").await?;
    assert!(!hub2.state.probes.iter().any(|(_, v)| *v == 7));

    // Partition + pause/resume: a node paused when the partition changes gets its rules on
    // resume.
    net.pause("leaf2").await?;
    net.partition(vec![names(&["leaf2"])]).await?;
    assert_eq!(
        drop_rules(net, "hub1", None).await?,
        2,
        "hub1 only drops leaf2"
    );
    net.resume("leaf2").await?;
    assert_eq!(
        drop_rules(net, "leaf2", None).await?,
        8,
        "leaf2: 4 peers x 2"
    );
    net.heal().await?;
    for node in net.nodes() {
        assert_eq!(drop_rules(net, &node, None).await?, 0, "{node}");
    }
    wait_links(net).await?;

    // Delay + restart: the netem qdisc is re-applied to the new container process.
    net.delay("leaf1", 40).await?;
    net.restart("leaf1", NodeOverrides::default()).await?;
    let (_, qdisc, _) = net
        .cluster()
        .context("started")?
        .exec("leaf1", &["tc", "qdisc", "show", "dev", "eth0"])
        .await?;
    assert!(qdisc.contains("delay 40"), "{qdisc}");
    net.delay("leaf1", 0).await?;

    // Failed restart: ircd rejects the config; artifacts are captured, the node stays down
    // and consistent, and a later restart works.
    let err = net
        .restart(
            "hub3",
            NodeOverrides {
                max_rules_version: Some(99),
                replay_buffer_max_events: None,
            },
        )
        .await
        .expect_err("invalid config");
    let text = format!("{err:#}");
    assert!(
        text.contains("restart of hub3 failed") && text.contains("artifacts in"),
        "{text}"
    );
    assert!(net.state("hub3").await.is_err());
    assert_eq!(
        net.inject("hub3", InjectOp::Probe { value: 8 }).await?,
        InjectResult::Refused {
            reason: REFUSED_DOWN.into()
        }
    );
    assert_eq!(
        net.cluster().context("started")?.run_state("hub3").await?,
        RunState::Stopped
    );
    net.kill("hub3").await?;
    net.restart("hub3", NodeOverrides::default()).await?;
    net.wait_ready("hub3", Duration::from_secs(30)).await?;
    assert!(net.state("hub3").await?.ready);
    net.audit_all().await?;
    Ok(())
}

/// The number of `DROP` rules on `node`, or only those naming `ip`.
async fn drop_rules(net: &DockerBackend, node: &str, ip: Option<&str>) -> anyhow::Result<usize> {
    let (code, out, err) = net
        .cluster()
        .context("started")?
        .exec(node, &["iptables", "-S"])
        .await?;
    ensure!(code == 0, "{node}: iptables -S exited {code}: {err}");
    Ok(out
        .lines()
        .filter(|l| l.contains("-j DROP"))
        .filter(|l| ip.is_none_or(|ip| l.contains(&format!("{ip}/32"))))
        .count())
}

/// Waits until every node reports `rules_version == v`.
async fn wait_rules(net: &mut DockerBackend, v: u16) -> anyhow::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let mut pending = Vec::new();
        for node in net.nodes() {
            let s = net.state(&node).await?;
            if s.rules_version != v || s.halted.is_some() {
                pending.push(format!(
                    "{node}: rules_version={} halted={:?}",
                    s.rules_version, s.halted
                ));
            }
        }
        if pending.is_empty() {
            return Ok(());
        }
        ensure!(
            Instant::now() < deadline,
            "rules v{v} not active: {pending:?}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Waits until every node is ready with every configured link established.
async fn wait_links(net: &mut DockerBackend) -> anyhow::Result<()> {
    let degree: BTreeMap<&str, usize> = [
        ("hub1", 3),
        ("hub2", 4),
        ("hub3", 3),
        ("leaf1", 2),
        ("leaf2", 2),
    ]
    .into();
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let mut pending = Vec::new();
        for node in net.nodes() {
            let s = net.state(&node).await?;
            // Distinct peers: ircd keeps reporting a link to a peer's previous incarnation as
            // established when that peer was killed behind a partition (no RST arrives).
            let up = s
                .links
                .iter()
                .filter(|l| l.established)
                .map(|l| l.peer)
                .collect::<BTreeSet<_>>()
                .len();
            if !s.ready || up != degree[node.as_str()] {
                pending.push(format!(
                    "{node}: ready={} established peers={up} links={:?}",
                    s.ready, s.links
                ));
            }
        }
        if pending.is_empty() {
            break;
        }
        ensure!(
            Instant::now() < deadline,
            "links not established: {pending:?}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    Ok(())
}

#[test]
fn record_poll_seen_keeps_distinct_answers_in_order() {
    let mut polls = Vec::new();
    record_poll_seen(&mut polls, 2, "running hello".into());
    record_poll_seen(&mut polls, 60, "running hello".into());
    record_poll_seen(&mut polls, 120, "error: reset".into());
    record_poll_seen(&mut polls, 180, "succeeded".into());
    record_poll_seen(&mut polls, 240, "succeeded".into());
    let seen: Vec<_> = polls
        .iter()
        .map(|p| (p.first_ms, p.last_ms, p.times, p.seen.as_str()))
        .collect();
    assert_eq!(
        seen,
        [
            (2, 60, 2, "running hello"),
            (120, 120, 1, "error: reset"),
            (180, 240, 2, "succeeded"),
        ]
    );
}
