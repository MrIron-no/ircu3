//! `MAP` tests: the matrix rendering ([`render_map`]), then MAP on the `query` harness
//! ([`crate::commands::tests::query`]).

use super::*;
use crate::commands::tests::query::*;
use ircu3_core::ids::ServerId;

#[test]
fn map_is_a_matrix_of_hubs_with_an_offline_member() {
    let (mut h, _p, a) = with_dead_hub3();
    let lines = h.ask(a, "MAP");
    assert_eq!(
        lines,
        vec![
            format!(":{S} 015 alice :                      hub1 hub2 hub3"),
            format!(":{S} 015 alice :hub1*  1u              -    o    x"),
            format!(":{S} 015 alice :hub2   1u              o    -    x"),
            format!(":{S} 015 alice :hub3    -  (offline)   x    x    -"),
            format!(":{S} 017 alice :End of /MAP"),
        ],
        "\n{}",
        lines.join("\n")
    );
}

#[test]
fn map_mask_keeps_matching_rows() {
    let (mut h, _p, a) = with_dead_hub3();
    let lines = h.ask(a, "MAP hub2*");
    assert_eq!(
        lines,
        vec![
            format!(":{S} 015 alice :          hub1 hub2 hub3"),
            format!(":{S} 015 alice :hub2  1u   o    -    x"),
            format!(":{S} 017 alice :End of /MAP"),
        ],
        "\n{}",
        lines.join("\n")
    );
}

#[test]
fn map_counts_users_and_marks_a_split_server_offline() {
    let (mut h, _p, a) = with_dead_hub3();
    h.client(2, "bob");
    let lines = h.ask(a, "MAP");
    assert!(lines[1].contains(":hub1*  2u "), "{lines:?}");
    assert!(lines[2].contains(":hub2   1u "), "{lines:?}");
    // hub2 falls silent: it is no longer visible; its link stays established until the Ping timeout. Until the
    // Netsplit it stays on the map with its users.
    let until = h.now_ms + 500;
    h.advance(until);
    assert!(!h.server.visible().contains(&ServerId(2)));
    let lines = h.ask(a, "MAP");
    assert!(lines[2].contains(":hub2   1u "), "{lines:?}");
    let until = h.now_ms + 3_000;
    h.advance(until);
    assert!(!h.server.shown().contains(&ServerId(2)));
    let lines = h.ask(a, "MAP");
    assert_eq!(
        lines[1..4],
        [
            format!(":{S} 015 alice :hub1*  2u              -    o    x"),
            format!(":{S} 015 alice :hub2    -  (offline)   o    -    x"),
            format!(":{S} 015 alice :hub3    -  (offline)   x    x    -"),
        ],
        "\n{}",
        lines.join("\n")
    );
}

#[test]
fn map_on_a_single_server() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    assert_eq!(
        h.ask(a, "MAP"),
        vec![
            format!(":{S} 015 alice :           hub1"),
            format!(":{S} 015 alice :hub1*  1u   -"),
            format!(":{S} 017 alice :End of /MAP"),
        ]
    );
}

fn srv(name: &str, hub: bool, online: bool, users: u64) -> MapServer {
    MapServer {
        name: name.into(),
        hub,
        me: false,
        online,
        users,
        listed: true,
    }
}

fn link(a: usize, b: usize, up: bool) -> MapLink {
    MapLink { a, b, up }
}

fn show(lines: &[String]) -> String {
    lines.join("\n")
}

#[test]
fn hubs_leaves_offline_down_link_and_leaf_to_leaf() {
    let mut servers = vec![
        srv("hub1", true, true, 12),
        srv("hub2", true, true, 5),
        srv("hub3", true, true, 3),
        srv("leaf1", false, true, 8),
        srv("leaf2", false, false, 0),
        srv("leaf3", false, true, 1),
    ];
    servers[0].me = true;
    let links = vec![
        link(0, 1, true),
        link(0, 2, true),
        link(1, 2, true),
        link(0, 3, true),
        link(2, 3, false),
        link(1, 4, false),
        link(3, 5, true),
        link(4, 5, false),
    ];
    let out = render_map(&servers, &links);
    let want = [
        "                       hub1 hub2 hub3",
        "hub1*  12u              -    o    o",
        "hub2    5u              o    -    o",
        "hub3    3u              o    o    -",
        "leaf1   8u              o    .    x",
        "leaf2    -  (offline)   .    x    .",
        "leaf3   1u              .    .    .",
        "leaf1 <-> leaf3 o",
        "leaf2 <-> leaf3 x",
    ];
    assert_eq!(show(&out), want.join("\n"), "\n{}", show(&out));
}

#[test]
fn all_online_has_no_status_column() {
    let mut servers = vec![srv("hub1", true, true, 1), srv("leaf1", false, true, 0)];
    servers[1].me = true;
    let out = render_map(&servers, &[link(0, 1, true)]);
    let want = ["            hub1", "hub1    1u   -", "leaf1*  0u   o"];
    assert_eq!(show(&out), want.join("\n"), "\n{}", show(&out));
}

#[test]
fn five_hub_full_mesh() {
    let mut servers: Vec<MapServer> = (1..=5)
        .map(|i| srv(&format!("hub{i}"), true, true, i * 10))
        .collect();
    servers[2].me = true;
    let mut links = Vec::new();
    for a in 0..5 {
        for b in a + 1..5 {
            links.push(link(a, b, true));
        }
    }
    let out = render_map(&servers, &links);
    let want = [
        "            hub1 hub2 hub3 hub4 hub5",
        "hub1   10u   -    o    o    o    o",
        "hub2   20u   o    -    o    o    o",
        "hub3*  30u   o    o    -    o    o",
        "hub4   40u   o    o    o    -    o",
        "hub5   50u   o    o    o    o    -",
    ];
    assert_eq!(show(&out), want.join("\n"), "\n{}", show(&out));
}

#[test]
fn unlisted_rows_are_left_out_but_columns_stay() {
    let mut servers = vec![
        srv("hub1", true, true, 1),
        srv("hub2", true, true, 2),
        srv("leaf1", false, true, 3),
        srv("leaf2", false, true, 4),
    ];
    servers[0].me = true;
    servers[0].listed = false;
    servers[1].listed = false;
    servers[3].listed = false;
    let out = render_map(&servers, &[link(0, 2, true), link(2, 3, true)]);
    let want = [
        "           hub1 hub2",
        "leaf1  3u   o    .",
        "leaf1 <-> leaf2 o",
    ];
    assert_eq!(show(&out), want.join("\n"), "\n{}", show(&out));
}

#[test]
fn without_hubs_the_linked_servers_are_columns() {
    let mut servers = vec![
        srv("a", false, true, 1),
        srv("b", false, true, 2),
        srv("c", false, false, 0),
    ];
    servers[0].me = true;
    let out = render_map(&servers, &[link(0, 1, true)]);
    let want = [
        "                   a b",
        "a*  1u             - o",
        "b   2u             o -",
        "c    -  (offline)  . .",
    ];
    assert_eq!(show(&out), want.join("\n"), "\n{}", show(&out));
}

#[test]
fn a_lone_server() {
    let mut servers = vec![srv("hub1", true, true, 1)];
    servers[0].me = true;
    let out = render_map(&servers, &[]);
    assert_eq!(out, ["           hub1", "hub1*  1u   -"]);
}

fn p10(name: &str, depth: u32, users: u64) -> P10Entry {
    P10Entry {
        numeric: ircu3_core::p10::ServerNumeric(0),
        name: name.to_string(),
        uplink: String::new(),
        depth,
        users,
        description: String::new(),
    }
}

#[test]
fn the_p10_tree_is_drawn_as_ircu2_draws_its_map() {
    let tree = [
        p10("hub.eu", 1, 1),
        p10("chainless", 2, 4),
        p10("hub2.eu", 2, 1),
        p10("Amsterdam", 3, 13),
        p10("hub.us", 3, 0),
        p10("Newark", 4, 12),
        p10("shub", 3, 6),
        p10("pylink", 4, 1),
        p10("relay", 5, 22),
        p10("uworld", 4, 8),
        p10("spawn", 5, 0),
    ];
    assert_eq!(
        render_p10_tree(&tree, |_| true),
        [
            "`-hub.eu 1u",
            "  |-chainless 4u",
            "  `-hub2.eu 1u",
            "    |-Amsterdam 13u",
            "    |-hub.us 0u",
            "    | `-Newark 12u",
            "    `-shub 6u",
            "      |-pylink 1u",
            "      | `-relay 22u",
            "      `-uworld 8u",
            "        `-spawn 0u",
        ]
    );
    // A server the mask refuses goes with everything behind it, and its siblings close the branch without it.
    assert_eq!(
        render_p10_tree(&tree, |n| n != "uworld" && n != "hub.us"),
        [
            "`-hub.eu 1u",
            "  |-chainless 4u",
            "  `-hub2.eu 1u",
            "    |-Amsterdam 13u",
            "    `-shub 6u",
            "      `-pylink 1u",
            "        `-relay 22u",
        ]
    );
}
