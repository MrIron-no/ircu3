//! `just ircu2-diff`: the ircu2 cross-check of (`ircu3_harness::parity_diff`).
//!
//! - `ircu2_diff render <dir>`: writes a single ircu3 node's config into `<dir>` (plaintext clients on
//!   `127.0.0.1:36667`; TLS 36697, mesh 37000, admin 38080).
//! - `ircu2_diff run <ircu2 addr> <ircu3 addr> <out dir>`: runs the scripted session against both servers and
//!   writes the normalized transcripts `ircu2.txt` and `ircu3.txt` into `<out dir>` (compare them with `diff -u`).

use std::path::PathBuf;

use anyhow::{Context, bail};
use ircu3_harness::parity_diff::{NodePorts, render_single_node, run_session};

/// The ircu3 node's loopback ports.
const PORTS: NodePorts = NodePorts {
    plain: 36667,
    tls: 36697,
    mesh: 37000,
    admin: 38080,
};
/// The server descriptions the transcripts hide: ircu2's `General` block of `contrib/ircu2-diff/ircd.conf`, the ircu3
/// node's default.
const IRCU2_DESCRIPTION: &str = "Test Hub";
const IRCU3_DESCRIPTION: &str = "ircu3 mesh server";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["render", dir] => {
            render_single_node(&PathBuf::from(dir), PORTS)?;
            println!(
                "{dir}/node.toml (plaintext clients on 127.0.0.1:{})",
                PORTS.plain
            );
        }
        ["run", ircu2, ircu3, out] => {
            let out = PathBuf::from(out);
            std::fs::create_dir_all(&out).with_context(|| format!("creating {}", out.display()))?;
            for (name, addr, description) in [
                ("ircu2", ircu2, IRCU2_DESCRIPTION),
                ("ircu3", ircu3, IRCU3_DESCRIPTION),
            ] {
                eprintln!("running the session against {name} at {addr}...");
                let lines = run_session(addr, description)
                    .await
                    .with_context(|| format!("the session against {name}"))?;
                let path = out.join(format!("{name}.txt"));
                std::fs::write(&path, lines.join("\n") + "\n")?;
                eprintln!("wrote {}", path.display());
            }
        }
        _ => bail!(
            "usage: ircu2_diff render <dir> | ircu2_diff run <ircu2 addr> <ircu3 addr> <out dir>"
        ),
    }
    Ok(())
}
