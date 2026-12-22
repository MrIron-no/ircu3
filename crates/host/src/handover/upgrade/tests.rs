//! The decisions of the upgrade protocol that need no second process: Hello and offer checks, one upgrade at a time.

use std::path::Path;

use super::*;
use crate::config;

/// The build id is the compile-time `IRCU3_BUILD_ID` (the image's `ircd-next`), else `ircd <version>`.
#[test]
fn build_id_names_the_binary() {
    match option_env!("IRCU3_BUILD_ID") {
        Some(id) => assert_eq!(BUILD, id),
        None => assert_eq!(BUILD, concat!("ircd ", env!("CARGO_PKG_VERSION"))),
    }
    assert_eq!(UpgradeStatus::idle(None).build, BUILD);
    // The version string is a display string of its own, the one IRC and the mesh show.
    assert_eq!(UpgradeStatus::idle(None).version, ircu3_version::VERSION);
}

fn offer() -> Offer {
    Offer {
        format: HANDOVER_FORMAT,
        build: BUILD.into(),
        pid: 1,
        server_id: 1,
        server_name: "hub1".into(),
        network: "testnet".into(),
        rules_active: 1,
        rules_max_advertised: 1,
        allow_rules_downgrade: false,
        upgrade_id: "u1".into(),
    }
}

/// A loaded config for `hub1` of `testnet` with `max_rules_version` and `[upgrade]` `extra`.
fn cfg(max_rules: u16, extra: &str) -> IrcdConfig {
    // One directory per call: tests run in parallel, and two with the same arguments must not share a node.toml.
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "ircd-upgrade-compat-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let hash = "ab".repeat(32);
    std::fs::write(
        dir.join("network.toml"),
        format!(
            "[network]\nname = \"testnet\"\ncasemapping = \"rfc1459\"\n\n[[member]]\nname = \"hub1\"\nid = 1\nrole = \"hub\"\naddress = \"hub1:7000\"\ncert_sha256 = \"{hash}\"\n"
        ),
    )
    .expect("network.toml");
    let node = format!(
        "server_name = \"hub1\"\nserver_id = 1\nnetwork_config = \"{}\"\nmesh_listen = \"127.0.0.1:0\"\ncert = \"/x.crt\"\nkey = \"/x.key\"\nmax_rules_version = {max_rules}\n[upgrade]\n{extra}\n",
        dir.join("network.toml").display()
    );
    let path = dir.join("node.toml");
    std::fs::write(&path, node).expect("node.toml");
    config::load(Path::new(&path), crate::launch::Profile::Server).expect("config")
}

#[test]
fn hello_must_speak_this_protocol_and_read_this_format() {
    assert_eq!(
        check_hello(control::CONTROL_VERSION, (1, HANDOVER_FORMAT)),
        Ok(())
    );
    let e = check_hello(control::CONTROL_VERSION + 1, (1, HANDOVER_FORMAT)).expect_err("protocol");
    assert!(e.contains("control protocol"), "{e}");
    let e = check_hello(
        control::CONTROL_VERSION,
        (HANDOVER_FORMAT + 1, HANDOVER_FORMAT + 2),
    )
    .expect_err("format");
    assert!(e.contains("handover formats"), "{e}");
}

#[test]
fn compat_accepts_the_same_server_with_enough_rules() {
    assert_eq!(compat(&offer(), &cfg(1, "")), Ok(false));
}

#[test]
fn compat_refuses_another_identity_or_format() {
    let c = cfg(1, "");
    let mut o = offer();
    o.server_id = 2;
    assert!(compat(&o, &c).expect_err("id").contains("server id"));
    let mut o = offer();
    o.server_name = "hub9".into();
    assert!(compat(&o, &c).expect_err("name").contains("server name"));
    let mut o = offer();
    o.network = "othernet".into();
    assert!(
        compat(&o, &c)
            .expect_err("network")
            .contains("network name")
    );
    let mut o = offer();
    o.format = HANDOVER_FORMAT + 1;
    assert!(compat(&o, &c).expect_err("format").contains("format"));
}

#[test]
fn rules_below_active_are_refused_even_when_allowed() {
    // The predecessor runs a newer rules version than this build releases.
    let mut o = offer();
    o.rules_active = 2;
    o.rules_max_advertised = 2;
    o.allow_rules_downgrade = true;
    let e = compat(&o, &cfg(1, "allow_rules_downgrade = true")).expect_err("below active");
    assert!(
        e.contains("rules version 2 is active but the new config supports at most 1"),
        "{e}"
    );
}

#[test]
fn rules_below_advertised_need_the_override() {
    // The predecessor advertised a newer rules version than this build releases.
    let advertised = || Offer {
        rules_max_advertised: 2,
        ..offer()
    };
    let e = compat(&advertised(), &cfg(1, "")).expect_err("below advertised");
    assert!(
        e.contains("rules version 2 was advertised but the new config supports at most 1")
            && e.contains("--allow-rules-downgrade"),
        "{e}"
    );
    let mut o = advertised();
    o.allow_rules_downgrade = true;
    assert_eq!(compat(&o, &cfg(1, "")), Ok(true), "allowed by the request");
    assert_eq!(
        compat(&advertised(), &cfg(1, "allow_rules_downgrade = true")),
        Ok(true),
        "allowed by the config"
    );
}

#[tokio::test]
async fn one_upgrade_at_a_time() {
    let (upgrades, mut rx) = Upgrades::new(UpgradeStatus::idle(None));
    assert_eq!(upgrades.status().state, UpgradeState::Idle);
    assert_eq!(upgrades.status().pid, std::process::id());
    let options: UpgradeOptions =
        serde_json::from_str(r#"{"allow_rules_downgrade": true}"#).expect("options");
    let id = upgrades.request(options).expect("first");
    let status = upgrades.status();
    assert_eq!(status.state, UpgradeState::Running);
    assert_eq!(status.id.as_deref(), Some(id.as_str()));
    assert!(status.started_unix_ms.is_some());
    assert_eq!(
        upgrades.request(UpgradeOptions::default()),
        Err(Busy(id.clone()))
    );
    let req = rx.recv().await.expect("request");
    assert_eq!(req.id, id);
    assert!(req.allow_rules_downgrade);
    assert_eq!(req.fault, None);
    // Still running until it ends.
    assert!(upgrades.request(UpgradeOptions::default()).is_err());
    upgrades.phase("compat");
    upgrades.failed("the new process declined: no".into());
    let status = upgrades.status();
    assert_eq!(status.state, UpgradeState::Failed);
    assert_eq!(status.phase.as_deref(), Some("compat"));
    assert!(status.finished_unix_ms.is_some());
    let again = upgrades
        .request(UpgradeOptions::default())
        .expect("after a failure");
    assert_ne!(again, id);
    assert_eq!(upgrades.status().error, None);
}
