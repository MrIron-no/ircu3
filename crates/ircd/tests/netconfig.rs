//! `ircd network export` and `ircd network diff` on the command line: export a running chain to `network.toml`,
//! sign the export to the same config, and diff an edited file against the running config.

#![allow(
    clippy::unwrap_used,
    clippy::disallowed_types,
    clippy::disallowed_methods
)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const IRCD: &str = env!("CARGO_BIN_EXE_ircd");

fn ircd(args: &[&str]) -> Output {
    Command::new(IRCD).args(args).output().unwrap()
}

fn text(out: &[u8]) -> String {
    String::from_utf8_lossy(out).into_owned()
}

fn vector(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../host/testdata/netchain")
        .join(name)
}

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("ircd-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Dir(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The head config of a chain, exported, is the file its admin would sign; diffing it against the chain shows
/// nothing, and an edit shows exactly the edit, with its warning.
#[test]
fn export_then_diff_against_the_running_chain() {
    let dir = Dir::new("netconfig-cli");
    let chain = vector("rich.json");
    let toml = dir.0.join("network.toml");
    let out = ircd(&[
        "network",
        "export",
        "--out",
        toml.to_str().unwrap(),
        chain.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let exported = std::fs::read_to_string(&toml).unwrap();
    assert!(exported.contains("\n[network]\n"), "{exported}");

    let out = ircd(&[
        "network",
        "diff",
        chain.to_str().unwrap(),
        toml.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(text(&out.stdout), "no changes\n");

    // Remove the last [[link]] table.
    let cut = exported.rfind("\n[[link]]\n").unwrap();
    let rest = &exported[cut + 1..];
    let end = rest[1..].find("\n[").map_or(rest.len(), |i| i + 1);
    let edited = format!("{}{}", &exported[..cut + 1], &rest[end..]);
    std::fs::write(&toml, &edited).unwrap();
    let out = ircd(&[
        "network",
        "diff",
        chain.to_str().unwrap(),
        toml.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let report = text(&out.stdout);
    assert!(report.starts_with("- links["), "{report}");
    assert!(report.contains("caution: link "), "{report}");

    let out = ircd(&[
        "network",
        "diff",
        "--json",
        chain.to_str().unwrap(),
        toml.to_str().unwrap(),
    ]);
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["changes"][0]["kind"], "removed");

    // JSON export: the head config itself.
    let out = ircd(&["network", "export", "--json", chain.to_str().unwrap()]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let config: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(config["members"].is_array(), "{config}");

    // A chain that does not verify is not exported.
    let out = ircd(&[
        "network",
        "export",
        vector("tampered-cert.json").to_str().unwrap(),
    ]);
    assert!(!out.status.success());
    let out = ircd(&["network", "export", vector("empty.json").to_str().unwrap()]);
    assert!(!out.status.success());
}
