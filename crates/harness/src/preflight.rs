//! Preflight checks that the host can run the Docker suites: Docker is
//! reachable, the `ircu3:test` image exists, a container with `NET_ADMIN`
//! can use netem and iptables, and the kernel's `tls` module is loaded (every
//! TLS connection of ircd runs on kTLS: `[upgrade] enabled`).

use bollard::Docker;
use bollard::models::{ContainerCreateBody, HostConfig};
use bollard::query_parameters::{CreateContainerOptionsBuilder, StartContainerOptions};

use crate::docker::{DEFAULT_IMAGE, connect, exec_in, new_run_id, remove_all};

/// Hint printed when netem or iptables do not work in a container.
pub const KERNEL_MODULE_HINT: &str =
    "run 'sudo modprobe sch_netem iptable_filter nf_tables' on the Docker host";

/// Hint printed when the kernel `tls` module (kTLS) is missing.
pub const KTLS_HINT: &str = "run 'sudo modprobe tls' on the Docker host (colima: 'colima ssh -- sudo modprobe tls'); \
     ircd refuses to start with upgrade.enabled and no kTLS";

/// A failed preflight check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreflightFailure {
    /// Which check failed, e.g. `netem`.
    pub check: &'static str,
    /// What to do about it.
    pub hint: String,
    /// The underlying error, for diagnostics.
    pub detail: String,
}

impl std::fmt::Display for PreflightFailure {
    /// `PREFLIGHT FAIL: <check>: <hint>`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PREFLIGHT FAIL: {}: {}", self.check, self.hint)
    }
}

fn fail(
    check: &'static str,
    hint: impl Into<String>,
    detail: impl std::fmt::Display,
) -> PreflightFailure {
    PreflightFailure {
        check,
        hint: hint.into(),
        detail: detail.to_string(),
    }
}

/// The in-container checks: name, argv and the hint shown when it fails.
pub fn container_checks() -> [(&'static str, Vec<String>, &'static str); 3] {
    let argv = |s: &str| s.split(' ').map(str::to_string).collect::<Vec<_>>();
    [
        (
            "netem",
            argv("tc qdisc add dev eth0 root netem delay 1ms"),
            KERNEL_MODULE_HINT,
        ),
        ("iptables", argv("iptables -L"), KERNEL_MODULE_HINT),
        // Containers see the host's modules.
        ("ktls", argv("test -d /sys/module/tls"), KTLS_HINT),
    ]
}

/// Hint printed when the image has no `ircd-next` (an image built before the upgrade scenarios).
pub const IRCD_NEXT_HINT: &str =
    "the image has no /usr/local/bin/ircd-next; rebuild it with 'just docker-build'";

/// The checks the upgrade scenarios need on top of [`run`]'s: kTLS on the host (handover passes kTLS
/// sockets), and the image's second binary (`docker/Dockerfile`).
pub fn upgrade_checks() -> [(&'static str, Vec<String>, &'static str); 2] {
    let argv = |s: &str| s.split(' ').map(str::to_string).collect::<Vec<_>>();
    [
        ("ktls", argv("test -d /sys/module/tls"), KTLS_HINT),
        (
            "ircd-next",
            argv("test -x /usr/local/bin/ircd-next"),
            IRCD_NEXT_HINT,
        ),
    ]
}

/// Runs [`upgrade_checks`] in a container of `image`; the upgrade scenarios skip with the failure.
pub async fn upgrade_check(image: &str) -> Result<(), PreflightFailure> {
    const DOCKER_HINT: &str = "the Docker daemon is not reachable";
    let docker = connect()
        .await
        .map_err(|e| fail("docker", DOCKER_HINT, format!("{e:#}")))?;
    let name = format!("ircu3-preflight-{}", new_run_id());
    let result = container_check(&docker, &name, image, false, &upgrade_checks()).await;
    if let Err(e) = remove_all(&docker, std::slice::from_ref(&name), None).await {
        eprintln!("preflight: removing {name} failed: {e:#}");
    }
    result
}

/// Runs every check, stopping at the first failure.
pub async fn run() -> Result<(), PreflightFailure> {
    const DOCKER_HINT: &str =
        "start the Docker daemon (e.g. 'colima start') or set DOCKER_HOST to its socket";
    let docker = connect()
        .await
        .map_err(|e| fail("docker", DOCKER_HINT, format!("{e:#}")))?;
    docker
        .ping()
        .await
        .map_err(|e| fail("docker", DOCKER_HINT, e))?;

    docker
        .inspect_image(
            DEFAULT_IMAGE,
            None::<bollard::query_parameters::InspectImageOptions>,
        )
        .await
        .map_err(|e| {
            fail(
                "image",
                format!("image {DEFAULT_IMAGE} not found; run 'just docker-build'"),
                e,
            )
        })?;

    let name = format!("ircu3-preflight-{}", new_run_id());
    let result = container_check(&docker, &name, DEFAULT_IMAGE, true, &container_checks()).await;
    if let Err(e) = remove_all(&docker, std::slice::from_ref(&name), None).await {
        eprintln!("preflight: removing {name} failed: {e:#}");
    }
    result
}

/// Starts container `name` of `image` (with `NET_ADMIN` if asked) and runs `checks` in it.
async fn container_check(
    docker: &Docker,
    name: &str,
    image: &str,
    net_admin: bool,
    checks: &[(&'static str, Vec<String>, &'static str)],
) -> Result<(), PreflightFailure> {
    const CHECK: &str = "container";
    let body = ContainerCreateBody {
        image: Some(image.to_string()),
        entrypoint: Some(vec!["sleep".to_string(), "infinity".to_string()]),
        host_config: Some(HostConfig {
            cap_add: net_admin.then(|| vec!["NET_ADMIN".to_string()]),
            ..Default::default()
        }),
        ..Default::default()
    };
    let hint = "could not run a NET_ADMIN container from the image; check 'docker run --cap-add NET_ADMIN' works";
    docker
        .create_container(
            Some(CreateContainerOptionsBuilder::new().name(name).build()),
            body,
        )
        .await
        .map_err(|e| fail(CHECK, hint, e))?;
    docker
        .start_container(name, None::<StartContainerOptions>)
        .await
        .map_err(|e| fail(CHECK, hint, e))?;

    for (check, cmd, hint) in checks {
        let (check, hint) = (*check, *hint);
        let (code, _, stderr) = exec_in(docker, name, cmd)
            .await
            .map_err(|e| fail(check, hint, format!("{e:#}")))?;
        if code != 0 {
            return Err(fail(
                check,
                hint,
                format!("`{}` exited {code}: {}", cmd.join(" "), stderr.trim()),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failure_message_format() {
        let f = fail("netem", KERNEL_MODULE_HINT, "exit 2");
        assert_eq!(
            f.to_string(),
            "PREFLIGHT FAIL: netem: run 'sudo modprobe sch_netem iptable_filter nf_tables' on the Docker host"
        );
        assert_eq!(f.detail, "exit 2");
    }

    #[test]
    fn container_checks_are_netem_iptables_then_ktls() {
        let checks = container_checks();
        assert_eq!(checks[0].0, "netem");
        assert_eq!(
            checks[0].1.join(" "),
            "tc qdisc add dev eth0 root netem delay 1ms"
        );
        assert_eq!(checks[1].0, "iptables");
        assert_eq!(checks[1].1, ["iptables", "-L"]);
        assert_eq!(checks[2].0, "ktls");
        assert_eq!(checks[2].1, ["test", "-d", "/sys/module/tls"]);
        assert!(checks[2].2.contains("modprobe tls"));
    }

    #[test]
    fn upgrade_checks_are_ktls_then_the_second_binary() {
        let checks = upgrade_checks();
        assert_eq!(checks[0].0, "ktls");
        assert_eq!(checks[0].1, ["test", "-d", "/sys/module/tls"]);
        assert_eq!(checks[1].0, "ircd-next");
        assert_eq!(checks[1].1, ["test", "-x", "/usr/local/bin/ircd-next"]);
        assert!(checks[1].2.contains("just docker-build"));
    }

    /// Gated on `IRCU3_DOCKER=1`.
    #[tokio::test]
    async fn docker_preflight_passes() {
        if !std::env::var("IRCU3_DOCKER").is_ok_and(|v| v == "1") {
            eprintln!("skipping: set IRCU3_DOCKER=1 to run");
            return;
        }
        if let Err(f) = run().await {
            panic!("{f} ({})", f.detail);
        }
        if let Err(f) = upgrade_check(DEFAULT_IMAGE).await {
            panic!("{f} ({})", f.detail);
        }
    }
}
