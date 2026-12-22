//! `VERSION` tests, on the `query` harness ([`crate::commands::tests::query`]).

use crate::commands::tests::query::*;

#[test]
fn version_then_isupport() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    let lines = h.ask(a, "VERSION");
    let version = h.server.config().version.clone();
    assert_eq!(
        lines[0],
        format!(":{S} 351 alice {version}.0 {S} :ircu3 mesh server")
    );
    assert!(lines.len() > 1);
    assert!(lines[1..].iter().all(|l| l.contains(" 005 alice ")));
    assert!(has(&lines, "NETWORK=testnet"));
}

/// `351`'s version token is the build's version string (`ircu3_version::VERSION`, a release tag or git revision),
/// the one the node reports to the mesh, so every server shows the same for this one. A version set later (a service
/// member's own program) changes both; one that is not a mesh version string changes neither.
#[test]
fn the_351_version_is_the_one_the_mesh_reports() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    assert_eq!(h.server.config().version, ircu3_version::VERSION);
    let reported = |h: &H| h.server.node().version().map(|v| v.as_str().to_string());
    assert_eq!(reported(&h).as_deref(), Some(ircu3_version::VERSION));
    let lines = h.ask(a, "VERSION");
    let token = lines[0].split(' ').nth(3).expect("the version token");
    assert_eq!(token, format!("{}.0", ircu3_version::VERSION));

    h.server
        .set_version("rustworld-0.3.0")
        .expect("a valid version");
    assert_eq!(reported(&h).as_deref(), Some("rustworld-0.3.0"));
    assert!(h.ask(a, "VERSION")[0].contains(" 351 alice rustworld-0.3.0.0 "));
    assert!(h.server.set_version("two words").is_err());
    assert_eq!(h.server.config().version, "rustworld-0.3.0");
    assert_eq!(reported(&h).as_deref(), Some("rustworld-0.3.0"));
}

#[test]
fn whox_is_advertised() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    assert!(has(&h.ask(a, "VERSION"), " WHOX "));
}

/// `m_version.c` 112-120: the server form is `hunt_server_cmd` with `MustBeOper` = `HIS_REMOTE`: `481` while it is on;
/// off, this server's name (or a user of it) is answered here with the `005` lines, an unknown target is `402`.
#[test]
fn version_server_form_follows_his_remote() {
    use crate::config::{HisConfig, ServerConfig};
    let mut h = H::ready_with(ServerConfig::new(S, "testnet"));
    let (a, _) = h.client(1, "alice");
    let denied = vec![format!(
        ":{S} 481 alice :Permission Denied: Insufficient privileges"
    )];
    assert_eq!(h.ask(a, &format!("VERSION {S}")), denied);
    h.server.set_his(HisConfig::off("testnet"));
    let lines = h.ask(a, "VERSION alice");
    assert!(lines[0].contains(" 351 alice "), "{lines:?}");
    assert!(has(&lines, " 005 alice "), "{lines:?}");
    assert_eq!(
        h.ask(a, "VERSION nowhere"),
        vec![format!(":{S} 402 alice nowhere :No such server")]
    );
}
