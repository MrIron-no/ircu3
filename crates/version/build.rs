//! Sets `IRCU3_VERSION_ID` for the crate: the build's release tag or git revision (`src/derive.rs` says how).

use std::path::{Path, PathBuf};
use std::process::Command;

#[path = "src/derive.rs"]
#[allow(dead_code)]
mod derive;

fn main() {
    let manifest = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").expect("set by cargo"));
    let archive = manifest.join("archive.txt");
    println!("cargo:rerun-if-env-changed=IRCU3_VERSION");
    println!("cargo:rerun-if-changed={}", archive.display());

    let id = match std::env::var("IRCU3_VERSION") {
        Ok(v) if !v.is_empty() => derive::from_override(&v).unwrap_or_else(|e| panic!("{e}")),
        _ => from_work_tree(&manifest)
            .or_else(|| {
                std::fs::read_to_string(&archive)
                    .ok()
                    .and_then(|t| derive::from_archive(&t))
            })
            .unwrap_or_else(|| derive::UNKNOWN.to_string()),
    };
    println!("cargo:rustc-env=IRCU3_VERSION_ID={id}");
}

/// The id from git, when the crate is in the work tree of this repository (not an export inside some other one).
///
/// The script runs again when HEAD moves, a branch or tag changes, or the index changes (a commit, `git add`):
/// `-dirty` follows edits of tracked files from the next of those on, not every edit. Watching every source file
/// instead would rebuild every crate that embeds the version after each edit.
fn from_work_tree(manifest: &Path) -> Option<String> {
    let git = |args: &[&str]| -> Option<String> {
        let out = Command::new("git")
            .args(args)
            .current_dir(manifest)
            .output()
            .ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
    };
    let top = PathBuf::from(git(&["rev-parse", "--show-toplevel"])?);
    let workspace = manifest.parent()?.parent()?;
    if top.canonicalize().ok()? != workspace.canonicalize().ok()? {
        return None;
    }

    let mut watched = vec![
        git(&["rev-parse", "--git-path", "HEAD"])?,
        git(&["rev-parse", "--git-path", "index"])?,
        git(&["rev-parse", "--git-path", "packed-refs"])?,
        git(&["rev-parse", "--git-path", "refs/tags"])?,
    ];
    if let Some(branch) = git(&["symbolic-ref", "-q", "HEAD"]) {
        watched.push(git(&["rev-parse", "--git-path", &branch])?);
    }
    for path in watched {
        let path = Path::new(&path);
        let path = if path.is_absolute() {
            path.to_path_buf()
        } else {
            manifest.join(path)
        };
        println!("cargo:rerun-if-changed={}", path.display());
    }

    let rev = git(&["rev-parse", "HEAD"])?;
    let tag = git(&[
        "describe",
        "--tags",
        "--exact-match",
        "--match",
        "v[0-9]*",
        "HEAD",
    ]);
    // `--no-optional-locks`: no index refresh written back, which would make the next build run this script again.
    let dirty = !git(&[
        "--no-optional-locks",
        "status",
        "--porcelain",
        "--untracked-files=no",
    ])?
    .is_empty();
    derive::from_git(tag.as_deref(), &rev, dirty)
}
