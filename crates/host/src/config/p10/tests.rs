use std::path::PathBuf;
use std::time::Duration;

use super::*;
use crate::config::{ConfigError, IrcdConfig, parse_network, parse_node, parse_node_as};
use crate::launch::Profile;

const HASH1: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const HASH2: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const PIN: &str = "ABCDEF0123456789abcdef0123456789ABCDEF0123456789abcdef0123456789";

/// A fresh directory with node.toml's neighbours: `p10.pass` (0600, "linkpass").
fn dir(test: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ircd-p10-{}-{test}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("mkdir");
    write_secret(&d.join("p10.pass"), "linkpass\n", 0o600);
    d
}

fn write_secret(path: &Path, text: &str, mode: u32) {
    std::fs::write(path, text).expect("write");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
    }
    #[cfg(not(unix))]
    let _ = mode;
}

/// The gateway member's config (`ircu3-gateway`), with `extra` appended.
fn node_toml(extra: &str) -> String {
    member_toml("gw1", 201, extra)
}

fn member_toml(name: &str, id: u32, extra: &str) -> String {
    format!(
        r#"
server_name = "{name}"
server_id = {id}
network_config = "network.toml"
mesh_listen = "0.0.0.0:7000"
cert = "/etc/ircu3/certs/{name}.crt"
key = "/etc/ircu3/certs/{name}.key"
{extra}
"#
    )
}

fn network_toml() -> String {
    format!(
        r#"
[network]
name = "testnet"
casemapping = "rfc1459"

[[member]]
name = "hub1"
id = 1
role = "hub"
address = "hub1:7000"
cert_sha256 = "{HASH1}"

[[member]]
name = "leaf1"
id = 101
role = "leaf"
address = "leaf1:7000"
cert_sha256 = "{HASH2}"

[[member]]
name = "gw1"
id = 201
role = "gateway"
cert_sha256 = "{HASH2}"

[[link]]
a = "hub1"
b = "leaf1"

[[link]]
a = "hub1"
b = "gw1"
"#
    )
}

/// gateway.toml with `extra`, loaded by `ircu3-gateway`.
fn load_in(d: &Path, extra: &str) -> Result<IrcdConfig, ConfigError> {
    let net = parse_network(&d.join("network.toml"), &network_toml()).expect("network");
    parse_node_as(
        Profile::Gateway,
        &d.join("gateway.toml"),
        &node_toml(extra),
        &d.join("network.toml"),
        net,
    )
}

fn err(r: Result<IrcdConfig, ConfigError>) -> String {
    match r {
        Ok(c) => panic!("config accepted: {:?}", c.p10_links),
        Err(e) => e.to_string(),
    }
}

const DIAL: &str = r#"
[[p10_link]]
name = "hub.p10.example"
address = "hub.p10.example:4400"
password_file = "p10.pass"
cert_sha256 = "ABCDEF0123456789abcdef0123456789ABCDEF0123456789abcdef0123456789"
"#;

#[test]
fn no_p10_link_by_default() {
    let d = dir("none");
    let c = load_in(&d, "").expect("loads");
    assert!(c.p10_links.is_empty());
    assert_eq!(c.p10_listen, None);
}

#[test]
fn a_dialled_link_takes_ircu2_defaults() {
    let d = dir("dial");
    let c = load_in(&d, DIAL).expect("loads");
    assert_eq!(
        c.p10_links,
        vec![P10LinkConfig {
            name: "hub.p10.example".into(),
            address: Some("hub.p10.example:4400".into()),
            accept_from: Vec::new(),
            password: "linkpass".into(),
            tls: true,
            cert_sha256: vec![PIN.to_ascii_lowercase()],
            key_sha256: Vec::new(),
            ping_freq: Duration::from_secs(90),
            autoconnect: true,
            connect_freq: Duration::from_secs(300),
            sendq: DEFAULT_SENDQ,
        }]
    );
    // The password stays out of logs.
    let shown = format!("{:?}", c.p10_links);
    assert!(!shown.contains("linkpass"), "{shown}");
}

#[test]
fn an_accepted_plaintext_link_with_every_key() {
    let d = dir("accept");
    let extra = format!(
        r#"
p10_listen = "0.0.0.0:4400"

[[p10_link]]
name = "services.p10.example"
accept_from = ["192.0.2.10", "2001:db8::/64"]
password_file = "{}"
tls = false
allow_plaintext = true
ping_freq_secs = 30
autoconnect = false
connect_freq_secs = 60
sendq = 1000000
"#,
        d.join("p10.pass").display()
    );
    let c = load_in(&d, &extra).expect("loads");
    assert_eq!(c.p10_listen, Some("0.0.0.0:4400".parse().expect("addr")));
    let l = &c.p10_links[0];
    assert_eq!(l.address, None);
    assert_eq!(l.accept_from.len(), 2);
    assert!(l.accepts("192.0.2.10".parse().expect("ip")));
    assert!(l.accepts("2001:db8::7".parse().expect("ip")));
    assert!(!l.accepts("192.0.2.11".parse().expect("ip")));
    assert!(!l.tls);
    assert!(l.cert_sha256.is_empty() && l.key_sha256.is_empty());
    assert_eq!(l.ping_freq, Duration::from_secs(30));
    assert!(!l.autoconnect);
    assert_eq!(l.connect_freq, Duration::from_secs(60));
    assert_eq!(l.sendq, 1_000_000);
}

#[test]
fn bad_links_are_refused_naming_the_field() {
    let d = dir("bad");
    let base = |extra: &str| {
        format!(
            "p10_listen = \"0.0.0.0:4400\"\n[[p10_link]]\npassword_file = \"p10.pass\"\n{extra}"
        )
    };
    let pin = format!("cert_sha256 = \"{PIN}\"\n");
    for (extra, want) in [
        (
            format!("name = \"hub\"\naddress = \"a:1\"\n{pin}"),
            "p10_link.name",
        ),
        (
            format!("name = \"hub1\"\naddress = \"a:1\"\n{pin}"),
            "p10_link.name",
        ),
        // A member's client-visible server name (`<member>.<network>` for a short one), in any case.
        (
            format!("name = \"HUB1.testnet\"\naddress = \"a:1\"\n{pin}"),
            "is a member of this network",
        ),
        (format!("name = \"x.example\"\n{pin}"), "p10_link.address"),
        (
            format!("name = \"x.example\"\naddress = \"nope\"\n{pin}"),
            "p10_link.address",
        ),
        (
            format!("name = \"x.example\"\naccept_from = [\"10.0.0.300\"]\n{pin}"),
            "p10_link.accept_from",
        ),
        (
            "name = \"x.example\"\naddress = \"a:1\"\n".to_string(),
            "p10_link.cert_sha256",
        ),
        (
            "name = \"x.example\"\naddress = \"a:1\"\ncert_sha256 = \"ab\"\n".to_string(),
            "p10_link.cert_sha256",
        ),
        (
            "name = \"x.example\"\naddress = \"a:1\"\nkey_sha256 = [\"ab\"]\n".to_string(),
            "p10_link.key_sha256",
        ),
        (
            format!(
                "name = \"x.example\"\naddress = \"a:1\"\nkey_sha256 = [\"{PIN}\", \"{PIN}\"]\n"
            ),
            "p10_link.key_sha256",
        ),
        (
            format!(
                "name = \"x.example\"\naddress = \"a:1\"\ncert_sha256 = [{}]\n",
                ["1", "2", "3", "4", "5"]
                    .map(|d| format!("\"{}\"", d.repeat(64)))
                    .join(", ")
            ),
            "p10_link.cert_sha256",
        ),
        (
            format!(
                "name = \"x.example\"\naddress = \"a:1\"\ntls = false\nallow_plaintext = true\nkey_sha256 = \"{PIN}\"\n"
            ),
            "p10_link.key_sha256",
        ),
        (
            "name = \"x.example\"\naddress = \"a:1\"\ntls = false\n".to_string(),
            "p10_link.allow_plaintext",
        ),
        (
            format!(
                "name = \"x.example\"\naddress = \"a:1\"\ntls = false\nallow_plaintext = true\n{pin}"
            ),
            "p10_link.cert_sha256",
        ),
        (
            format!("name = \"x.example\"\naddress = \"a:1\"\nping_freq_secs = 0\n{pin}"),
            "p10_link.ping_freq_secs",
        ),
        (
            format!("name = \"x.example\"\naddress = \"a:1\"\nconnect_freq_secs = 0\n{pin}"),
            "p10_link.connect_freq_secs",
        ),
        (
            format!("name = \"x.example\"\naddress = \"a:1\"\nsendq = 0\n{pin}"),
            "p10_link.sendq",
        ),
        (
            format!(
                "name = \"x.example\"\naccept_from = [\"10.0.0.1\"]\nautoconnect = true\n{pin}"
            ),
            "p10_link.autoconnect",
        ),
        (
            format!("name = \"x.example\"\naddress = \"a:1\"\nport = 4400\n{pin}"),
            "unknown field",
        ),
    ] {
        let e = err(load_in(&d, &base(&extra)));
        assert!(e.contains(want), "{extra}: {e}");
    }
    // accept_from needs a listener to accept on.
    let e = err(load_in(
        &d,
        &format!(
            "[[p10_link]]\nname = \"x.example\"\naccept_from = [\"10.0.0.1\"]\npassword_file = \"p10.pass\"\n{pin}"
        ),
    ));
    assert!(
        e.contains("p10_link.accept_from") && e.contains("p10_listen"),
        "{e}"
    );
    // A name twice (case-insensitive, as server names are).
    let twice = format!(
        "{DIAL}{}",
        DIAL.replace("hub.p10.example\"", "HUB.p10.example\"")
    );
    assert!(err(load_in(&d, &twice)).contains("listed twice"));
    // p10_listen needs its own address.
    let e = err(load_in(&d, "p10_listen = \"0.0.0.0:7000\""));
    assert!(e.contains("p10_listen") && e.contains("mesh_listen"), "{e}");
}

#[test]
fn the_password_file_must_be_private_and_hold_one_short_password() {
    let d = dir("password");
    let e = err(load_in(&d, &DIAL.replace("p10.pass", "missing.pass")));
    assert!(
        e.contains("p10_link.password_file") && e.contains("missing.pass"),
        "{e}"
    );
    for (text, mode, want) in [
        ("linkpass\n", 0o644, "chmod 600"),
        ("\n", 0o600, "empty"),
        ("123456789012345678901\n", 0o600, "at most 20"),
        ("bad\u{7}pass\n", 0o600, "control"),
    ] {
        write_secret(&d.join("other.pass"), text, mode);
        let e = err(load_in(&d, &DIAL.replace("p10.pass", "other.pass")));
        if cfg!(unix) || mode == 0o600 {
            assert!(
                e.contains("p10_link.password_file") && e.contains(want),
                "{text:?}: {e}"
            );
        }
    }
    // Only the first line counts; CR LF is fine.
    write_secret(
        &d.join("other.pass"),
        "pw with space\r\nsecond line\n",
        0o600,
    );
    let c = load_in(&d, &DIAL.replace("p10.pass", "other.pass")).expect("loads");
    assert_eq!(c.p10_links[0].password, "pw with space");
}

/// gateway.toml sets the hub lease's settle time and the lease timing; the lease bounds are checked at load.
#[test]
fn the_gateway_reads_its_lease_keys() {
    let d = dir("lease");
    let c = load_in(&d, "").expect("loads");
    assert_eq!(
        c.node.p10_lease_stable_ms,
        ircu3_node::config::DEFAULT_P10_LEASE_STABLE_MS
    );
    let c = load_in(
        &d,
        "p10_lease_stable_secs = 30\nhydra_lease_ms = 4000\npartition_settle_ms = 3000",
    )
    .expect("loads");
    assert_eq!(c.node.p10_lease_stable_ms, 30_000);
    assert_eq!(c.node.hydra_lease_ms, 4_000);
    assert_eq!(c.node.partition_settle_ms, 3_000);
    let c = load_in(&d, "p10_lease_stable_secs = 0").expect("loads");
    assert_eq!(c.node.p10_lease_stable_ms, 0);
    // 4000 + margin 1000 > 2000 + 2000.
    let e = err(load_in(&d, "hydra_lease_ms = 4000"));
    assert!(
        e.contains("gateway.toml: invalid field hydra_lease_ms"),
        "{e}"
    );
}

#[test]
fn the_ircd_refuses_p10_keys() {
    let d = dir("ircd");
    let net = || parse_network(&d.join("network.toml"), &network_toml()).expect("network");
    for (extra, key) in [
        ("p10_listen = \"0.0.0.0:4400\"", "p10_listen"),
        (DIAL, "p10_link"),
        ("p10_lease_stable_secs = 5", "p10_lease_stable_secs"),
    ] {
        let e = err(parse_node(
            &d.join("node.toml"),
            &member_toml("hub1", 1, extra),
            &d.join("network.toml"),
            net(),
        ));
        assert!(
            e.contains(&format!(
                "invalid field {key}: P10 links run on ircu3-gateway"
            )),
            "{e}"
        );
    }
}

#[test]
fn each_member_role_runs_on_its_program() {
    let d = dir("roles");
    let net = || parse_network(&d.join("network.toml"), &network_toml()).expect("network");
    // The gateway member is not the ircd's to run.
    let e = err(parse_node(
        &d.join("node.toml"),
        &member_toml("gw1", 201, ""),
        &d.join("network.toml"),
        net(),
    ));
    assert!(
        e.contains("\"gw1\" is a gateway member in network.toml: a gateway member runs on ircu3-gateway, not ircd"),
        "{e}"
    );
    // ircu3-gateway runs only the gateway member.
    for (name, id, role) in [("hub1", 1, "hub"), ("leaf1", 101, "leaf")] {
        let e = err(parse_node_as(
            Profile::Gateway,
            &d.join("gateway.toml"),
            &member_toml(name, id, ""),
            &d.join("network.toml"),
            net(),
        ));
        assert!(
            e.contains(&format!(
                "{name:?} is a {role} member in network.toml: a {role} member runs on the ircd, not ircu3-gateway"
            )),
            "{e}"
        );
    }
    assert!(load_in(&d, "").is_ok());
}

#[test]
fn the_gateway_refuses_client_facing_keys() {
    let d = dir("clientkeys");
    for (extra, key) in [
        ("client_listen = \"0.0.0.0:6697\"", "client_listen"),
        (
            "client_listen_plain = \"0.0.0.0:6667\"",
            "client_listen_plain",
        ),
        (
            "websocket_allowed_origins = [\"https://a\"]",
            "websocket_allowed_origins",
        ),
        ("max_clients = 10", "max_clients"),
        ("[[port]]\naddress = \"0.0.0.0:6697\"\ntls = true", "port"),
        ("[[class]]\nname = \"c\"", "class"),
        (
            "[[oper]]\nname = \"o\"\nhosts = [\"*\"]\npassword_hash = \"x\"",
            "oper",
        ),
        ("[policy]\nendpoints = [\"https://p\"]", "policy"),
        ("[sasl]\nbackend = \"policy\"", "sasl"),
        ("[registration]\ndisable_checks = [\"x\"]", "registration"),
        ("[resume]\nenabled = true", "resume"),
        ("[lookup]\ndns = false", "lookup"),
        ("[flood]\nclient_throttle = false", "flood"),
    ] {
        let e = err(load_in(&d, extra));
        assert!(
            e.contains(&format!(
                "invalid field {key}: ircu3-gateway takes no clients"
            )),
            "{key}: {e}"
        );
    }
    // What a gateway runs on: mesh, admin API, P10, MOTD, [admin], [upgrade].
    let c = load_in(
        &d,
        &format!(
            "admin_listen = \"127.0.0.1:8080\"\nmotd = \"motd.txt\"\np10_listen = \"0.0.0.0:4400\"\n\
             [admin]\nlocation1 = \"Somewhere\"\n[upgrade]\nenabled = false\n{DIAL}"
        ),
    )
    .expect("gateway.toml loads");
    assert_eq!(c.p10_links.len(), 1);
    assert_eq!(c.client_listen, None);
    assert!(c.ports.is_empty());
}

/// A TLS link pinned by public keys only, or by both kinds: one string or a list, lowercased.
#[test]
fn a_link_takes_key_pins_alone_or_with_certificate_pins() {
    let d = dir("keys");
    let keys = DIAL.replace("cert_sha256", "key_sha256");
    let c = load_in(&d, &keys).expect("loads");
    assert!(c.p10_links[0].cert_sha256.is_empty());
    assert_eq!(c.p10_links[0].key_sha256, [PIN.to_ascii_lowercase()]);
    let both = format!(
        "{DIAL}key_sha256 = [\"{}\", \"{}\"]\n",
        "1".repeat(64),
        "2".repeat(64)
    );
    let c = load_in(&d, &both).expect("loads");
    assert_eq!(c.p10_links[0].cert_sha256, [PIN.to_ascii_lowercase()]);
    assert_eq!(c.p10_links[0].key_sha256, ["1".repeat(64), "2".repeat(64)]);
}
