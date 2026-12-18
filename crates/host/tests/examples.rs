//! The example configs of `examples/` stay loadable and complete.
//!
//! - **They load.** Each file goes through the loader of the program that reads it: `node-hub.toml` and
//!   `node-leaf.toml` through `config::load` as `ircd`, `gateway.toml` as `ircu3-gateway`, `service.toml` through
//!   `ServiceConfig::load`, and `network.toml` through `ircd network sign` (parse, `NetConfig::check` and the naming
//!   policy). The files keep readable placeholders (`"<... 64 hex digits>"`, `"<argon2id PHC string ...>"`,
//!   `"<... token ...>"`); [`fill_placeholders`] replaces them with valid values first.
//! - **They mention every key.** The keys a loader accepts are found by probing it: a table with an unknown key makes
//!   serde's `deny_unknown_fields` error list the table's fields. Each such key must appear in the examples, set or
//!   commented out (`# key = ...`), under its table's header. The `[p10]` table, which does not deny unknown fields,
//!   is listed from a `P10Config` value instead (a new field breaks its construction here).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use ircu3_core::p10::{P10Config, ServerNumeric};
use ircu3_host::config;
use ircu3_host::launch::Profile;
use ircu3_host::netadmin;
use ircu3_service::ServiceConfig;

/// The files of `examples/`.
const EXAMPLES: [&str; 5] = [
    "network.toml",
    "node-hub.toml",
    "node-leaf.toml",
    "gateway.toml",
    "service.toml",
];

/// The `[[p10_link]]` password file `gateway.toml` names.
const P10_PASSWORD_FILE: &str = "p10-services.pass";

/// The unknown key the probes add.
const PROBE: &str = "zz_probe";

fn examples_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples")
}

fn example(name: &str) -> String {
    let path = examples_dir().join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// A fresh directory for `test` under the system's temporary directory.
fn scratch_dir(test: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ircu3-examples-{}-{test}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create scratch dir");
    dir
}

/// A cheap argon2id PHC string (the loaders warn about its parameters, which is fine here).
fn test_phc() -> String {
    let params = argon2::Params::new(8, 1, 1, None).expect("argon2 params");
    ircu3_host::auth::hash_with("example-password", b"examples-salt-01", params).expect("hash")
}

/// `text` with every quoted placeholder `"<...>"` replaced by a value its loader takes: 64 hex digits (each one
/// different), an argon2id PHC string, or an admin token. An unknown placeholder fails the test, so a new kind is
/// added here on purpose.
fn fill_placeholders(text: &str) -> String {
    let phc = test_phc();
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    let mut n: u64 = 0;
    while let Some(start) = rest.find("\"<") {
        let end = start
            + rest[start..]
                .find(">\"")
                .unwrap_or_else(|| panic!("unterminated placeholder in {:?}", &rest[start..]));
        let placeholder = &rest[start + 2..end];
        n += 1;
        let value = if placeholder.contains("64 hex digits") {
            format!("{n:064x}")
        } else if placeholder.contains("argon2id") {
            phc.clone()
        } else if placeholder.contains("token") {
            format!("example-token-{n:04}-abcdefgh")
        } else {
            panic!("unknown placeholder <{placeholder}>: teach fill_placeholders its value");
        };
        out.push_str(&rest[..start]);
        out.push('"');
        out.push_str(&value);
        out.push('"');
        rest = &rest[end + 2..];
    }
    out.push_str(rest);
    out
}

/// Every example, placeholders filled, written to a scratch directory for `test`, with the gateway's P10 password
/// file (owner-only).
fn filled_examples(test: &str) -> PathBuf {
    let dir = scratch_dir(test);
    for name in EXAMPLES {
        std::fs::write(dir.join(name), fill_placeholders(&example(name))).expect("write example");
    }
    let pass = dir.join(P10_PASSWORD_FILE);
    std::fs::write(&pass, "example-pass\n").expect("write password file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pass, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }
    dir
}

#[test]
fn placeholders_are_kept_readable_in_the_files() {
    // The files themselves must not carry values that load: an operator copying them has to fill them in.
    for name in EXAMPLES {
        let text = example(name);
        assert!(text.contains("\"<"), "{name} has no placeholder");
        assert!(!text.contains("$argon2id$"), "{name} carries a real hash");
    }
}

#[test]
fn hub_node_toml_loads() {
    let dir = filled_examples("hub");
    let cfg =
        config::load(&dir.join("node-hub.toml"), Profile::Server).expect("node-hub.toml loads");
    assert_eq!(cfg.node.server_name, "hub1.example.net");
    assert_eq!(cfg.node.network.members.len(), 6);
    assert!(cfg.policy.is_some(), "[policy] is set");
    assert_eq!(cfg.opers.len(), 1);
    assert_eq!(cfg.peers.len(), 1);
    assert!(cfg.node.admin_key.is_some());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn leaf_node_toml_loads() {
    let dir = filled_examples("leaf");
    let cfg =
        config::load(&dir.join("node-leaf.toml"), Profile::Server).expect("node-leaf.toml loads");
    assert_eq!(cfg.node.server_name, "leaf1.example.net");
    assert_eq!(cfg.peers.len(), 2);
    assert_eq!(cfg.ports.len(), 1);
    assert_eq!(cfg.disabled_checks, ["limits"]);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn gateway_toml_loads() {
    let dir = filled_examples("gateway");
    let cfg =
        config::load(&dir.join("gateway.toml"), Profile::Gateway).expect("gateway.toml loads");
    assert_eq!(cfg.node.server_name, "gw1.example.net");
    assert!(cfg.p10_listen.is_some());
    assert_eq!(cfg.p10_links.len(), 1);
    assert_eq!(cfg.p10_links[0].password, "example-pass");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn service_toml_loads() {
    let dir = filled_examples("service");
    let cfg = ServiceConfig::load(&dir.join("service.toml")).expect("service.toml loads");
    assert_eq!(cfg.node.server_name, "x.example.net");
    assert_eq!(cfg.peers.len(), 2);
    assert!(cfg.node.admin_key.is_some());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn network_toml_signs() {
    let dir = filled_examples("network");
    let signed =
        netadmin::sign_file(&dir.join("network.toml"), 1, &[7; 32]).expect("network.toml signs");
    let c = &signed.config;
    // `sign_file` ran `NetConfig::check` and the naming policy; make sure every table was read, not left empty.
    assert_eq!(c.members.len(), 6);
    assert_eq!(c.links.len(), 8);
    assert_eq!(c.settings.hidden_host, "users.example.net");
    assert_eq!(c.nick_jupes, ["Services", "Operator"]);
    let classes: Vec<&str> = c.oper_classes.iter().map(|k| k.name.as_str()).collect();
    assert_eq!(classes, ["admin", "helper", "leafop", "oper"]);
    let p10 = c.p10.as_ref().expect("[p10]");
    assert_eq!(p10.gateway, "gw1.example.net");
    assert_eq!(p10.uplinks, ["services.example.net"]);
    assert_eq!(c.registration_checks.len(), 1);
    assert!(c.sline.is_some());
    assert_eq!(c.services.len(), 1);
    assert_eq!(c.services[0].oper_classes, ["oper", "admin"]);
    let _ = std::fs::remove_dir_all(dir);
}

// ---------------------------------------------------------------------------------------------------------------------
// Every key the loaders accept is mentioned in the examples.
// ---------------------------------------------------------------------------------------------------------------------

/// One step of a table path: a table, an array of tables, or any key of a map of tables.
#[derive(Clone)]
enum Seg {
    Table(String),
    Array(String),
    MapKey,
}

/// The table at `path` with one unknown key, as TOML.
fn probe_doc(path: &[Seg]) -> String {
    let mut out = String::new();
    let mut names: Vec<&str> = Vec::new();
    for (i, seg) in path.iter().enumerate() {
        names.push(match seg {
            Seg::Table(n) | Seg::Array(n) => n,
            Seg::MapKey => "zz_key",
        });
        let last = i + 1 == path.len();
        match seg {
            Seg::Array(_) => out.push_str(&format!("[[{}]]\n", names.join("."))),
            _ if last => out.push_str(&format!("[{}]\n", names.join("."))),
            _ => {}
        }
    }
    out.push_str(&format!("{PROBE} = 1\n"));
    out
}

/// The section name the examples' headers give `path`: dotted names, `*` for a map key.
fn section_name(path: &[Seg]) -> String {
    path.iter()
        .map(|s| match s {
            Seg::Table(n) | Seg::Array(n) => n.as_str(),
            Seg::MapKey => "*",
        })
        .collect::<Vec<_>>()
        .join(".")
}

/// The fields serde's unknown-field error in `error` lists for the probe key; `None` for any other error.
fn listed_fields(error: &str) -> Option<Vec<String>> {
    let line = error
        .lines()
        .find(|l| l.contains(&format!("unknown field `{PROBE}`")))?;
    let (_, expected) = line.split_once(&format!("unknown field `{PROBE}`"))?;
    Some(
        expected
            .split('`')
            .skip(1)
            .step_by(2)
            .map(str::to_string)
            .collect(),
    )
}

/// The keys `probe` (which loads a document and returns its error) accepts, by section, found by probing each
/// field as a table, an array of tables and a map of tables. The top level is the section `""`.
fn accepted_keys(probe: &dyn Fn(&str) -> String) -> BTreeMap<String, BTreeSet<String>> {
    fn walk(
        probe: &dyn Fn(&str) -> String,
        path: Vec<Seg>,
        depth: usize,
        out: &mut BTreeMap<String, BTreeSet<String>>,
    ) -> bool {
        let Some(fields) = listed_fields(&probe(&probe_doc(&path))) else {
            return false;
        };
        out.entry(section_name(&path))
            .or_default()
            .extend(fields.iter().cloned());
        if depth == 0 {
            return true;
        }
        for f in fields {
            let as_table = [Seg::Table(f.clone())];
            let as_array = [Seg::Array(f.clone())];
            let as_map = [Seg::Table(f.clone()), Seg::MapKey];
            for tail in [&as_table[..], &as_array[..], &as_map[..]] {
                let mut p = path.clone();
                p.extend(tail.iter().cloned());
                if walk(probe, p, depth - 1, out) {
                    break;
                }
            }
        }
        true
    }
    let mut out = BTreeMap::new();
    assert!(
        walk(probe, Vec::new(), 3, &mut out),
        "the probe found no field list: the loader no longer denies unknown keys?"
    );
    out
}

/// The keys `text` mentions, set or commented out, by section: a `key =` line (after any `#`) belongs to the
/// section of the last table header (`[a.b]`, `[[a]]`, commented or not) above it. A header `[a.b]` also mentions
/// key `b` of section `a`. A map's key (`[oper_class.admin]`) is written `*` when `maps` lists the map.
fn mentioned_keys(text: &str, maps: &BTreeSet<String>) -> BTreeSet<(String, String)> {
    let mut out = BTreeSet::new();
    let mut section = String::new();
    for line in text.lines() {
        let s = line.trim_start().trim_start_matches('#').trim_start();
        if let Some(header) = table_header(s) {
            let mut parts: Vec<String> = Vec::new();
            for p in header.split('.') {
                let parent = parts.join(".");
                let mapped = if maps.contains(&parent) { "*" } else { p };
                out.insert((parent, mapped.to_string()));
                parts.push(mapped.to_string());
            }
            section = parts.join(".");
            continue;
        }
        let key: String = s
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .collect();
        if !key.is_empty() && s[key.len()..].trim_start().starts_with('=') {
            out.insert((section.clone(), key));
        }
    }
    out
}

/// The dotted name of a table header line (`[a.b]` or `[[a]]`, a comment may follow), if `s` is one.
fn table_header(s: &str) -> Option<&str> {
    let (inner, rest) = if let Some(r) = s.strip_prefix("[[") {
        r.split_once("]]")?
    } else {
        s.strip_prefix('[')?.split_once(']')?
    };
    let name_ok = !inner.is_empty()
        && inner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
    let rest = rest.trim();
    (name_ok && (rest.is_empty() || rest.starts_with('#'))).then_some(inner)
}

/// Fails listing every accepted key (minus `skip`, as `section.key`) that none of `files` mentions.
fn assert_all_mentioned(
    what: &str,
    accepted: &BTreeMap<String, BTreeSet<String>>,
    files: &[&str],
    skip: &[&str],
) {
    let maps: BTreeSet<String> = accepted
        .keys()
        .filter_map(|s| s.strip_suffix(".*").map(str::to_string))
        .collect();
    let mut mentioned = BTreeSet::new();
    for f in files {
        mentioned.extend(mentioned_keys(&example(f), &maps));
    }
    let mut missing = Vec::new();
    for (section, keys) in accepted {
        for key in keys {
            let full = if section.is_empty() {
                key.clone()
            } else {
                format!("{section}.{key}")
            };
            let skipped = skip
                .iter()
                .any(|s| *s == full || full.starts_with(&format!("{s}.")));
            if !skipped && !mentioned.contains(&(section.clone(), key.clone())) {
                missing.push(full);
            }
        }
    }
    assert!(
        missing.is_empty(),
        "{what}: keys the loader accepts but {files:?} do not mention (set or commented out, under their table): \
         {missing:?}"
    );
}

#[test]
fn node_and_gateway_keys_are_all_in_the_examples() {
    let dir = scratch_dir("node-keys");
    let path = dir.join("node.toml");
    let probe = |doc: &str| {
        std::fs::write(&path, doc).expect("write probe");
        match config::load(&path, Profile::Server) {
            Ok(_) => String::new(),
            Err(e) => e.to_string(),
        }
    };
    let accepted = accepted_keys(&probe);
    // Sanity: the probe reaches nested tables.
    assert!(accepted["flood"].contains("client_flood"), "{accepted:?}");
    assert!(
        accepted["p10_link"].contains("password_file"),
        "{accepted:?}"
    );
    assert_all_mentioned(
        "node.toml / gateway.toml",
        &accepted,
        &["node-hub.toml", "node-leaf.toml", "gateway.toml"],
        &[
            // Removed keys, read only to be refused with a clear error.
            "account",
            "kill",
            "oper.local",
            "oper.privs",
            "oper.tls_fingerprint",
            // Test networks only (test-control builds).
            "test",
            "trace_frames",
        ],
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn network_keys_are_all_in_the_example() {
    let path = Path::new("network.toml");
    let probe = |doc: &str| match config::parse_network(path, doc) {
        Ok(_) => String::new(),
        Err(e) => e.to_string(),
    };
    let mut accepted = accepted_keys(&probe);
    assert!(accepted["oper_class.*"].contains("privs"), "{accepted:?}");
    assert!(
        accepted["registration.check"].contains("on_unreachable"),
        "{accepted:?}"
    );
    // `[p10]` takes unknown keys silently, so its fields come from a value: a new field fails to compile here.
    let p10 = P10Config {
        name: String::new(),
        numeric: ServerNumeric(0),
        description: String::new(),
        gateway: String::new(),
        oper_class: String::new(),
        uworld: Vec::new(),
        servers: Vec::new(),
        uplinks: Vec::new(),
        network_features: false,
        network_time: false,
    };
    let serde_json::Value::Object(fields) = serde_json::to_value(&p10).expect("serialize") else {
        panic!("P10Config is not a JSON object");
    };
    accepted
        .entry("p10".to_string())
        .or_default()
        .extend(fields.keys().cloned());
    assert_all_mentioned("network.toml", &accepted, &["network.toml"], &[]);
}

#[test]
fn service_keys_are_all_in_the_example() {
    let dir = filled_examples("service-keys");
    let network_text = std::fs::read_to_string(dir.join("network.toml")).expect("read");
    let network = ircu3_service::config::parse_network(Path::new("network.toml"), &network_text)
        .expect("network.toml parses");
    let probe = |doc: &str| match ServiceConfig::parse(
        Path::new("service.toml"),
        &dir,
        doc,
        network.clone(),
    ) {
        Ok(_) => String::new(),
        Err(e) => e.to_string(),
    };
    let accepted = accepted_keys(&probe);
    assert!(accepted["peer"].contains("address"), "{accepted:?}");
    assert_all_mentioned("service.toml", &accepted, &["service.toml"], &[]);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn mentioned_keys_reads_headers_and_commented_keys() {
    let text = "a = 1\n# b = 2\n# [t]\n# c = 3\n[[arr]]   # note\nd = 4\n[m.x]\ne = 5\n# [p10] uplinks prose\n";
    let maps = BTreeSet::from(["m".to_string()]);
    let got = mentioned_keys(text, &maps);
    for (s, k) in [
        ("", "a"),
        ("", "b"),
        ("", "t"),
        ("t", "c"),
        ("", "arr"),
        ("arr", "d"),
        ("", "m"),
        ("m", "*"),
        ("m.*", "e"),
    ] {
        assert!(
            got.contains(&(s.to_string(), k.to_string())),
            "{s}.{k} in {got:?}"
        );
    }
    assert!(
        !got.iter().any(|(_, k)| k == "uplinks" || k == "p10"),
        "{got:?}"
    );
}
