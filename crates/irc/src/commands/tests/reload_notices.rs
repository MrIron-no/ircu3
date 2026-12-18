//! The server notices for a hot reload and a rules activation (`SNO_NETWORK`), on the `oper` harness.

use ircu3_core::event::Payload;
use ircu3_core::rules;
use ircu3_node::config::NodeConfig;

use crate::commands::tests::oper::*;
use crate::config::ServerConfig;
use crate::server::{ConnId, Server, ServerInput};

/// A hot reload of `h`'s server through the handover blob, onto `node` and `cfg`.
fn hot_reload(h: &mut H, node: NodeConfig, cfg: ServerConfig) {
    let blob = crate::handover::encode(&h.server).expect("encode");
    let decoded = crate::handover::decode(&blob).expect("decode");
    h.server = Server::restore(decoded, node, cfg).expect("restore");
}

/// What `conn` received since the last take, as notices.
fn took_notices(h: &mut H, conn: ConnId) -> Vec<String> {
    let lines = h.take(conn);
    notices(&lines)
}

#[test]
fn a_hot_reload_is_noticed_from_the_event() {
    let mut h = H::ready(server_cfg());
    let watcher = h.oper(1, "watcher");
    h.take(watcher);
    h.input(ServerInput::HotReloaded {
        build: "ircd 9.9.9".into(),
        freeze_ms: 4,
    });
    assert_eq!(
        took_notices(&mut h, watcher),
        vec![format!("{S} hot reloaded (ircd 9.9.9, frozen 4 ms)")]
    );
    let created = h
        .server
        .node()
        .audit(0)
        .events
        .iter()
        .any(|e| matches!(&e.payload, Payload::ServerReloaded { build, freeze_ms: 4 } if build == "ircd 9.9.9"));
    assert!(created, "replicated as an event");
}

#[test]
fn reload_notices_can_be_switched_off() {
    let mut cfg = server_cfg();
    cfg.reload_notices = false;
    let mut h = H::ready(cfg);
    let watcher = h.oper(1, "watcher");
    h.take(watcher);
    h.input(ServerInput::HotReloaded {
        build: "ircd 9.9.9".into(),
        freeze_ms: 1,
    });
    assert_eq!(took_notices(&mut h, watcher), Vec::<String>::new());
}

/// A hot reload onto a config that advertises the unreleased next rules version activates it on this single-member
/// network, and operators are told once.
#[test]
fn a_rules_activation_is_noticed_once() {
    let mut h = H::ready(server_cfg());
    let watcher = h.oper(1, "watcher");
    h.take(watcher);
    let mut node = h.server.node().config().clone();
    node.allow_unreleased_rules = true;
    node.max_rules_version = rules::UNRELEASED_MAX_RULES;
    let cfg = h.server.config().clone();
    hot_reload(&mut h, node, cfg);
    let now = h.now_ms;
    h.advance(now + 2_000);
    assert_eq!(h.server.state().rules_version, rules::UNRELEASED_MAX_RULES);
    let activated = format!(
        "Network rules version {} activated",
        rules::UNRELEASED_MAX_RULES
    );
    let seen = took_notices(&mut h, watcher);
    assert_eq!(
        seen.iter().filter(|n| n.ends_with(&activated)).count(),
        1,
        "{seen:?}"
    );
    let now = h.now_ms;
    h.advance(now + 2_000);
    assert!(
        !took_notices(&mut h, watcher)
            .iter()
            .any(|n| n.ends_with(&activated))
    );
}
