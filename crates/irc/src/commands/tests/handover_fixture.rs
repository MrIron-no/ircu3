//! The hot-reload blob of a server (golden fixture `tests/fixtures/handover.bin`): a later build must keep decoding
//! it, so a field added to `Server`, `Node`, `State` or a client later needs `#[serde(default)]` (or a new handover
//! format with the older fixtures kept).

use super::oper::{H, server_cfg};
use crate::server::Server;

fn fixture_path() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/handover.bin")
}

/// One hub (with IRCu's `CONFIG_OPERCMDS` for GLINE): `admin` opered with user modes `+wgd`, a SILENCE entry, a channel
/// with IRCu's modes `+rDcC`, a G-line, nick jupes in the signed config, and a second user.
fn sample() -> H {
    let mut cfg = server_cfg();
    cfg.config_opercmds = true;
    let mut h = H::ready(cfg);
    h.set_nick_jupes(1, &["X"]);
    let o = h.oper(1, "admin");
    h.ask(o, "MODE admin +wgd");
    h.ask(o, "SILENCE +*!*@spam.example");
    h.ask(o, "JOIN #modes");
    h.ask(o, "MODE #modes +rDcCnt");
    h.ask(o, "GLINE +*@198.51.100.7 * 3600 :spam");
    h.client(2, "bob");
    h
}

fn check(server: &Server) {
    let st = server.state();
    let admin = st
        .users
        .values()
        .find(|u| u.nick == "admin")
        .expect("admin");
    assert!(admin.oper.is_some(), "operator grant");
    assert!(admin.umodes.deaf, "{:?}", admin.umodes);
    assert_eq!(admin.silence, vec!["*!*@spam.example".to_string()]);
    let chan = st.channels.get("#modes").expect("#modes");
    assert!(
        chan.modes.reg_only && chan.modes.del_joins && chan.modes.no_colour && chan.modes.no_ctcp
    );
    assert_eq!(st.glines.len(), 1, "{:?}", st.glines);
    assert!(st.users.values().any(|u| u.nick == "bob"));
    assert_eq!(ircu3_core::rules::nick_jupes(st), ["X"]);
}

/// The frozen blob still decodes to the same network state.
#[test]
fn the_frozen_blob_decodes() {
    let blob = std::fs::read(fixture_path())
        .expect("fixture (regenerate with --ignored write_handover_fixture)");
    let server: Server = crate::handover::decode(&blob).expect("decode the frozen blob");
    check(&server);
}

/// Writes the fixture: `cargo test -p ircu3-irc -- --ignored write_handover_fixture`. Only for a deliberate new
/// format; the fixture then stays as it is.
#[test]
#[ignore = "writes the golden fixture"]
fn write_handover_fixture() {
    let h = sample();
    check(&h.server);
    let blob = crate::handover::encode(&h.server).expect("encode");
    std::fs::write(fixture_path(), blob).expect("write fixture");
}
