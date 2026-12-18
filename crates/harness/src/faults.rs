//! External fault injection in Docker: iptables partitions, tc netem, kill and pause.
//!
//! Command construction is pure (and unit tested); the async functions run
//! the commands inside the containers via `docker exec` and log each fault to
//! the cluster's fault schedule. Kill and pause live on
//! [`DockerCluster`] itself.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, bail, ensure};

use crate::docker::{DockerCluster, RunState};

/// Interface faults are applied to inside each container.
const IFACE: &str = "eth0";

fn argv(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| (*s).to_string()).collect()
}

/// The commands that partition `groups` from each other: for every pair of
/// nodes in different groups, each node drops traffic from and to the other.
/// Returns `(node, argv)` in a deterministic order. Nodes in no group are
/// untouched. Fails if a node is in two groups or has no IP in `ips`.
pub fn partition_commands<G, S>(
    groups: &[G],
    ips: &BTreeMap<String, String>,
) -> anyhow::Result<Vec<(String, Vec<String>)>>
where
    G: AsRef<[S]>,
    S: AsRef<str>,
{
    let mut seen = BTreeSet::new();
    for group in groups {
        for node in group.as_ref() {
            let node = node.as_ref();
            ensure!(
                seen.insert(node.to_string()),
                "{node:?} is in more than one partition group"
            );
            ensure!(ips.contains_key(node), "no IP address known for {node:?}");
        }
    }
    let mut cmds = Vec::new();
    for (i, group) in groups.iter().enumerate() {
        for node in group.as_ref() {
            let node = node.as_ref();
            for (j, other) in groups.iter().enumerate() {
                if i == j {
                    continue;
                }
                for peer in other.as_ref() {
                    let peer_ip = &ips[peer.as_ref()];
                    cmds.push((
                        node.to_string(),
                        argv(&["iptables", "-A", "INPUT", "-s", peer_ip, "-j", "DROP"]),
                    ));
                    cmds.push((
                        node.to_string(),
                        argv(&["iptables", "-A", "OUTPUT", "-d", peer_ip, "-j", "DROP"]),
                    ));
                }
            }
        }
    }
    Ok(cmds)
}

/// The commands that remove every partition rule on one node.
pub fn heal_commands() -> Vec<Vec<String>> {
    vec![
        argv(&["iptables", "-F", "INPUT"]),
        argv(&["iptables", "-F", "OUTPUT"]),
    ]
}

/// The command that delays all egress on one node by `ms` milliseconds.
pub fn delay_command(ms: u64) -> Vec<String> {
    let delay = format!("{ms}ms");
    argv(&[
        "tc", "qdisc", "replace", "dev", IFACE, "root", "netem", "delay", &delay,
    ])
}

/// The command that removes a node's netem qdisc.
pub fn clear_delay_command() -> Vec<String> {
    argv(&["tc", "qdisc", "del", "dev", IFACE, "root"])
}

/// Whether `tc qdisc del` failed only because there was no qdisc to delete.
pub fn is_no_qdisc_error(stderr: &str) -> bool {
    let s = stderr.to_ascii_lowercase();
    s.contains("no such") || s.contains("handle of zero")
}

/// Describes a partition for the fault schedule: `partition [a b] | [c]`.
pub fn describe_partition<G, S>(groups: &[G]) -> String
where
    G: AsRef<[S]>,
    S: AsRef<str>,
{
    let parts: Vec<String> = groups
        .iter()
        .map(|g| {
            let names: Vec<&str> = g.as_ref().iter().map(AsRef::as_ref).collect();
            format!("[{}]", names.join(" "))
        })
        .collect();
    format!("partition {}", parts.join(" | "))
}

/// Splits partition `groups` that may name `external`, a member outside Docker that dials the hubs through their
/// published mesh ports (`Topology::set_service`): the container groups (`external` left out) and the nodes to cut
/// `external` off (those of every other group, in order). With `external` in no group it stays linked to every
/// node. Fails if `external` is in two groups.
pub fn split_external<S: AsRef<str>>(
    groups: &[Vec<S>],
    external: Option<&str>,
) -> anyhow::Result<(Vec<Vec<String>>, Vec<String>)> {
    let is_external = |n: &str| external.is_some_and(|e| e == n);
    let homes: Vec<usize> = groups
        .iter()
        .enumerate()
        .filter(|(_, g)| g.iter().any(|n| is_external(n.as_ref())))
        .map(|(i, _)| i)
        .collect();
    ensure!(
        homes.len() <= 1,
        "{:?} is in more than one partition group",
        external.unwrap_or_default()
    );
    let containers: Vec<Vec<String>> = groups
        .iter()
        .map(|g| {
            g.iter()
                .map(AsRef::as_ref)
                .filter(|n| !is_external(n))
                .map(str::to_string)
                .collect()
        })
        .collect();
    let cut = match homes.first() {
        Some(&home) => containers
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != home)
            .flat_map(|(_, g)| g.iter().cloned())
            .collect(),
        None => Vec::new(),
    };
    Ok((containers, cut))
}

/// The commands that cut a member outside Docker off one node: drop its mesh port's traffic with the run network's
/// `gateway` (where Docker's port proxy connects from) and with anything outside the network's `subnet`. Client
/// and admin ports and the mesh links inside the network are untouched; `heal_commands` removes them.
pub fn external_cut_commands(gateway: &str, subnet: &str) -> Vec<Vec<String>> {
    let port = crate::topology::MESH_PORT.to_string();
    vec![
        argv(&[
            "iptables", "-A", "INPUT", "-p", "tcp", "--dport", &port, "-s", gateway, "-j", "DROP",
        ]),
        argv(&[
            "iptables", "-A", "OUTPUT", "-p", "tcp", "--sport", &port, "-d", gateway, "-j", "DROP",
        ]),
        argv(&[
            "iptables", "-A", "INPUT", "-p", "tcp", "--dport", &port, "!", "-s", subnet, "-j",
            "DROP",
        ]),
        argv(&[
            "iptables", "-A", "OUTPUT", "-p", "tcp", "--sport", &port, "!", "-d", subnet, "-j",
            "DROP",
        ]),
    ]
}

/// [`partition`] where `groups` may also name `external`, a member outside Docker (the service member of `just
/// irc-up`): the containers are partitioned as by [`partition`], and every node of the other groups drops the
/// mesh traffic `external` reaches it by ([`external_cut_commands`]). [`heal`] removes both.
pub async fn partition_with_external(
    cluster: &DockerCluster,
    groups: &[Vec<String>],
    external: Option<&str>,
) -> anyhow::Result<()> {
    let (containers, cut) = split_external(groups, external)?;
    partition(cluster, &containers).await?;
    if cut.is_empty() {
        return Ok(());
    }
    let (gateway, subnet) = cluster.network_gateway().await?;
    cluster.record_fault(format!(
        "cut {} from {}",
        external.unwrap_or_default(),
        cut.join(" ")
    ));
    for node in &cut {
        for cmd in external_cut_commands(&gateway, &subnet) {
            run_checked(cluster, node, &cmd).await?;
        }
    }
    Ok(())
}

/// Combines per-node heal failures into one result.
pub fn heal_result(failures: Vec<String>) -> anyhow::Result<()> {
    if failures.is_empty() {
        return Ok(());
    }
    bail!(
        "heal failed on {} node(s): {}",
        failures.len(),
        failures.join("; ")
    )
}

async fn run_checked(cluster: &DockerCluster, node: &str, cmd: &[String]) -> anyhow::Result<()> {
    let (code, _, stderr) = cluster.exec(node, cmd).await?;
    ensure!(
        code == 0,
        "{node}: `{}` exited {code}: {}",
        cmd.join(" "),
        stderr.trim()
    );
    Ok(())
}

/// Partitions `groups` from each other with iptables DROP rules on both sides
/// of every cross-group pair.
pub async fn partition<G, S>(cluster: &DockerCluster, groups: &[G]) -> anyhow::Result<()>
where
    G: AsRef<[S]>,
    S: AsRef<str>,
{
    let mut ips = BTreeMap::new();
    for group in groups {
        for node in group.as_ref() {
            let node = node.as_ref();
            let ip = cluster
                .container_ip(node)
                .await
                .with_context(|| format!("partition: looking up {node}"))?;
            ips.insert(node.to_string(), ip);
        }
    }
    let cmds = partition_commands(groups, &ips)?;
    cluster.record_fault(describe_partition(groups));
    for (node, cmd) in &cmds {
        run_checked(cluster, node, cmd).await?;
    }
    Ok(())
}

/// Flushes INPUT and OUTPUT on every running node, attempting every node and
/// reporting all failures together.
///
/// Stopped containers are skipped: their network namespace, and its rules, is
/// gone already. Paused containers are skipped too, because Docker refuses
/// `docker exec` into them; each skip is logged to the fault schedule as
/// `heal skipped paused <node>`. A paused node keeps its partition rules, so
/// call `heal` again after unpausing it.
pub async fn heal(cluster: &DockerCluster) -> anyhow::Result<()> {
    cluster.record_fault("heal");
    let mut failures = Vec::new();
    for node in cluster.names() {
        match cluster.run_state(node).await {
            Ok(RunState::Stopped) => continue,
            Ok(RunState::Paused) => {
                cluster.record_fault(format!("heal skipped paused {node}"));
                continue;
            }
            Ok(RunState::Running) => {}
            Err(e) => {
                failures.push(format!("{node}: {e:#}"));
                continue;
            }
        }
        for cmd in heal_commands() {
            if let Err(e) = run_checked(cluster, node, &cmd).await {
                failures.push(format!("{e:#}"));
            }
        }
    }
    heal_result(failures)
}

/// Delays all egress of `name` by `ms` milliseconds (netem).
pub async fn delay(cluster: &DockerCluster, name: &str, ms: u64) -> anyhow::Result<()> {
    cluster.record_fault(format!("delay {name} {ms}ms"));
    run_checked(cluster, name, &delay_command(ms)).await
}

/// Removes any netem delay on `name`; succeeds if there was none.
pub async fn clear_delay(cluster: &DockerCluster, name: &str) -> anyhow::Result<()> {
    cluster.record_fault(format!("clear_delay {name}"));
    let cmd = clear_delay_command();
    let (code, _, stderr) = cluster.exec(name, &cmd).await?;
    if code != 0 && !is_no_qdisc_error(&stderr) {
        bail!(
            "{name}: `{}` exited {code}: {}",
            cmd.join(" "),
            stderr.trim()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ips(names: &[&str]) -> BTreeMap<String, String> {
        names
            .iter()
            .enumerate()
            .map(|(i, n)| ((*n).to_string(), format!("172.18.0.{}", i + 2)))
            .collect()
    }

    /// `(node, chain, peer_ip)` triples of DROP rules.
    fn rules(cmds: &[(String, Vec<String>)]) -> BTreeSet<(String, String, String)> {
        cmds.iter()
            .map(|(node, cmd)| {
                assert_eq!(cmd[0], "iptables");
                assert_eq!(cmd[1], "-A");
                assert_eq!(&cmd[5..], ["-j", "DROP"]);
                match (cmd[2].as_str(), cmd[3].as_str()) {
                    ("INPUT", "-s") | ("OUTPUT", "-d") => {}
                    other => panic!("unexpected rule shape {other:?}"),
                }
                (node.clone(), cmd[2].clone(), cmd[4].clone())
            })
            .collect()
    }

    #[test]
    fn partition_two_nodes_exact_commands() {
        let ips = ips(&["hub1", "hub2"]);
        let cmds = partition_commands(&[vec!["hub1"], vec!["hub2"]], &ips).expect("valid");
        let shown: Vec<(String, String)> =
            cmds.iter().map(|(n, c)| (n.clone(), c.join(" "))).collect();
        assert_eq!(
            shown,
            [
                (
                    "hub1".into(),
                    "iptables -A INPUT -s 172.18.0.3 -j DROP".into()
                ),
                (
                    "hub1".into(),
                    "iptables -A OUTPUT -d 172.18.0.3 -j DROP".into()
                ),
                (
                    "hub2".into(),
                    "iptables -A INPUT -s 172.18.0.2 -j DROP".into()
                ),
                (
                    "hub2".into(),
                    "iptables -A OUTPUT -d 172.18.0.2 -j DROP".into()
                ),
            ]
        );
    }

    #[test]
    fn partition_commands_cover_all_cross_group_pairs() {
        let names = ["hub1", "hub2", "hub3", "leaf1", "leaf2", "leaf3"];
        let ips = ips(&names);
        let groups = [
            vec!["hub1", "leaf1"],
            vec!["hub2", "hub3"],
            vec!["leaf2", "leaf3"],
        ];
        let cmds = partition_commands(&groups, &ips).expect("valid");
        let got = rules(&cmds);
        assert_eq!(got.len(), cmds.len(), "no duplicate rules");

        let group_of = |n: &str| groups.iter().position(|g| g.contains(&n)).expect("grouped");
        let mut expected = BTreeSet::new();
        for a in names {
            for b in names {
                if group_of(a) != group_of(b) {
                    expected.insert((a.to_string(), "INPUT".to_string(), ips[b].clone()));
                    expected.insert((a.to_string(), "OUTPUT".to_string(), ips[b].clone()));
                }
            }
        }
        assert_eq!(got, expected);
    }

    #[test]
    fn partition_has_no_intra_group_rules() {
        let names = ["a", "b", "c", "d", "e"];
        let ips = ips(&names);
        let groups = [vec!["a", "b"], vec!["c"], vec!["d", "e"]];
        let cmds = partition_commands(&groups, &ips).expect("valid");
        let ip_to_name: BTreeMap<&String, &str> = names.iter().map(|n| (&ips[*n], *n)).collect();
        for (node, _, peer_ip) in rules(&cmds) {
            let peer = ip_to_name[&peer_ip];
            let same = groups
                .iter()
                .any(|g| g.contains(&node.as_str()) && g.contains(&peer));
            assert!(!same, "{node} blocks same-group peer {peer}");
        }
    }

    #[test]
    fn partition_is_symmetric() {
        let names = ["a", "b", "c", "d"];
        let ips = ips(&names);
        let ip_to_name: BTreeMap<&String, &str> = names.iter().map(|n| (&ips[*n], *n)).collect();
        let cmds = partition_commands(&[vec!["a", "b", "c"], vec!["d"]], &ips).expect("valid");
        let got = rules(&cmds);
        for (node, chain, peer_ip) in &got {
            let peer = ip_to_name[peer_ip].to_string();
            let mirror = (peer.clone(), chain.clone(), ips[node].clone());
            assert!(
                got.contains(&mirror),
                "{node} {chain} {peer} has no mirror rule"
            );
        }
        // Each node blocks both directions to each cross-group peer.
        assert_eq!(got.len(), 3 * 2 * 2);
    }

    #[test]
    fn partition_leaves_ungrouped_nodes_alone() {
        let ips = ips(&["a", "b", "c"]);
        let cmds = partition_commands(&[vec!["a"], vec!["b"]], &ips).expect("valid");
        assert!(cmds.iter().all(|(n, c)| n != "c" && !c.contains(&ips["c"])));
    }

    #[test]
    fn partition_single_group_is_a_no_op() {
        let ips = ips(&["a", "b"]);
        let cmds = partition_commands(&[vec!["a", "b"]], &ips).expect("valid");
        assert!(cmds.is_empty());
    }

    #[test]
    fn partition_rejects_node_in_two_groups() {
        let ips = ips(&["a", "b"]);
        let err = partition_commands(&[vec!["a", "b"], vec!["b"]], &ips).expect_err("overlap");
        assert!(err.to_string().contains("more than one"), "{err}");
    }

    #[test]
    fn partition_rejects_unknown_node() {
        let ips = ips(&["a"]);
        let err = partition_commands(&[vec!["a"], vec!["zz"]], &ips).expect_err("unknown");
        assert!(err.to_string().contains("zz"), "{err}");
    }

    #[test]
    fn heal_flushes_both_chains() {
        let shown: Vec<String> = heal_commands().iter().map(|c| c.join(" ")).collect();
        assert_eq!(shown, ["iptables -F INPUT", "iptables -F OUTPUT"]);
    }

    #[test]
    fn delay_command_format() {
        assert_eq!(
            delay_command(150).join(" "),
            "tc qdisc replace dev eth0 root netem delay 150ms"
        );
        assert_eq!(
            delay_command(0).join(" "),
            "tc qdisc replace dev eth0 root netem delay 0ms"
        );
    }

    #[test]
    fn clear_delay_command_format() {
        assert_eq!(
            clear_delay_command().join(" "),
            "tc qdisc del dev eth0 root"
        );
    }

    #[test]
    fn no_qdisc_errors_are_recognised() {
        assert!(is_no_qdisc_error(
            "Error: Cannot delete qdisc with handle of zero.\n"
        ));
        assert!(is_no_qdisc_error(
            "RTNETLINK answers: No such file or directory"
        ));
        assert!(!is_no_qdisc_error(
            "RTNETLINK answers: Operation not permitted"
        ));
    }

    #[test]
    fn heal_failures_are_aggregated() {
        assert!(heal_result(Vec::new()).is_ok());
        let err = heal_result(vec![
            "hub1: boom".to_string(),
            "leaf2: `iptables -F INPUT` exited 1: nope".to_string(),
        ])
        .expect_err("failures reported");
        let msg = err.to_string();
        assert!(msg.contains("2 node(s)"), "{msg}");
        assert!(msg.contains("hub1: boom"), "{msg}");
        assert!(
            msg.contains("leaf2: `iptables -F INPUT` exited 1: nope"),
            "{msg}"
        );
    }

    fn docker_enabled() -> bool {
        std::env::var("IRCU3_DOCKER").is_ok_and(|v| v == "1")
    }

    async fn drop_rule_count(cluster: &DockerCluster, node: &str) -> usize {
        let (code, out, err) = cluster.exec(node, &["iptables", "-S"]).await.expect("exec");
        assert_eq!(code, 0, "{err}");
        out.lines().filter(|l| l.contains("DROP")).count()
    }

    /// Gated on `IRCU3_DOCKER=1`: heal skips a paused node, heals the rest
    /// without error, and heals the paused node once it is resumed.
    #[tokio::test]
    async fn docker_heal_skips_paused_nodes() {
        if !docker_enabled() {
            eprintln!("skipping: set IRCU3_DOCKER=1 to run");
            return;
        }
        let topology = crate::topology::Topology::custom(3, 0, 0).expect("topology");
        let run_id = crate::docker::new_run_id();
        let cluster = DockerCluster::create_with_entrypoint(
            &run_id,
            &topology,
            crate::docker::DEFAULT_IMAGE,
            Some(vec!["sleep".into(), "infinity".into()]),
        )
        .await
        .expect("cluster created");
        cluster.start_all().await.expect("started");
        partition(&cluster, &[vec!["hub1"], vec!["hub2"], vec!["hub3"]])
            .await
            .expect("partition");
        for n in ["hub1", "hub2", "hub3"] {
            assert!(drop_rule_count(&cluster, n).await > 0, "{n} partitioned");
        }

        cluster.pause("hub2").await.expect("pause");
        assert!(cluster.is_paused("hub2").await.expect("inspect"));
        heal(&cluster)
            .await
            .expect("heal succeeds with a paused node");
        assert_eq!(drop_rule_count(&cluster, "hub1").await, 0);
        assert_eq!(drop_rule_count(&cluster, "hub3").await, 0);
        let log: Vec<String> = cluster
            .fault_schedule()
            .into_iter()
            .map(|r| r.description)
            .collect();
        assert!(
            log.iter().any(|d| d == "heal skipped paused hub2"),
            "{log:?}"
        );

        cluster.unpause("hub2").await.expect("unpause");
        assert!(drop_rule_count(&cluster, "hub2").await > 0, "rules survive");
        heal(&cluster).await.expect("heal after resume");
        assert_eq!(drop_rule_count(&cluster, "hub2").await, 0);

        cluster.destroy().await.expect("destroy");
    }

    fn groups(v: &[&[&str]]) -> Vec<Vec<String>> {
        v.iter()
            .map(|g| g.iter().map(|s| s.to_string()).collect())
            .collect()
    }

    #[test]
    fn an_external_member_is_cut_off_the_other_groups() {
        let (containers, cut) = split_external(
            &groups(&[&["hub1", "x.testnet"], &["hub2", "hub3", "leaf1"]]),
            Some("x.testnet"),
        )
        .expect("valid");
        assert_eq!(containers, groups(&[&["hub1"], &["hub2", "hub3", "leaf1"]]));
        assert_eq!(cut, ["hub2", "hub3", "leaf1"]);
        // Alone in its group: cut off every other node.
        let (containers, cut) = split_external(
            &groups(&[&["x.testnet"], &["hub1", "hub2"]]),
            Some("x.testnet"),
        )
        .expect("valid");
        assert_eq!(containers, groups(&[&[], &["hub1", "hub2"]]));
        assert_eq!(cut, ["hub1", "hub2"]);
        // In no group, or no external member: left linked.
        let g = groups(&[&["hub1"], &["hub2"]]);
        assert_eq!(
            split_external(&g, Some("x.testnet")).expect("valid"),
            (g.clone(), Vec::new())
        );
        assert_eq!(split_external(&g, None).expect("valid"), (g, Vec::new()));
        assert!(
            split_external(
                &groups(&[&["x.testnet"], &["hub1", "x.testnet"]]),
                Some("x.testnet")
            )
            .is_err()
        );
    }

    #[test]
    fn external_cut_drops_only_mesh_traffic_from_outside_the_network() {
        let shown: Vec<String> = external_cut_commands("172.18.0.1", "172.18.0.0/16")
            .iter()
            .map(|c| c.join(" "))
            .collect();
        assert_eq!(
            shown,
            [
                "iptables -A INPUT -p tcp --dport 7000 -s 172.18.0.1 -j DROP",
                "iptables -A OUTPUT -p tcp --sport 7000 -d 172.18.0.1 -j DROP",
                "iptables -A INPUT -p tcp --dport 7000 ! -s 172.18.0.0/16 -j DROP",
                "iptables -A OUTPUT -p tcp --sport 7000 ! -d 172.18.0.0/16 -j DROP",
            ]
        );
    }

    #[test]
    fn partition_description_lists_groups() {
        assert_eq!(
            describe_partition(&[vec!["hub1", "leaf1"], vec!["hub2"]]),
            "partition [hub1 leaf1] | [hub2]"
        );
    }
}
