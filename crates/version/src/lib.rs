//! The version string of an ircu3 build, the same everywhere a server shows it: the IRC `002`, `004` and `351`
//! replies, `ircd --version`, the admin API (`/summary`, `/upgrade/status`, `/metrics`) and the mesh topology every
//! other server reads it from.
//!
//! It is `ircu3-` followed by the build's id ([`ID`]), fixed at compile time:
//!
//! - `IRCU3_VERSION` from the build environment, when set (1 to 58 bytes of printable ASCII without spaces);
//! - else, built in a git work tree, the release tag (`v` and a digit, e.g. `v0.1.0`) HEAD is exactly at, or the
//!   revision as 12 hex digits, with `-dirty` while tracked files have uncommitted changes;
//! - else, built from a `git archive` export, the release tag or revision git wrote into `archive.txt` (it is marked
//!   `export-subst` in `.gitattributes`);
//! - else `unknown`.
//!
//! This is a display string. The hot upgrade's build check compares `IRCU3_BUILD_ID` (`ircu3-host`), not this.

// The build script runs these functions; the crate keeps them for its constants and tests.
#[allow(dead_code)]
mod derive;

pub use derive::{MAX_LEN, PREFIX};

/// The build's id: its release tag, git revision or `IRCU3_VERSION` (module docs).
pub const ID: &str = env!("IRCU3_VERSION_ID");

/// The build's version string, `ircu3-<id>` (e.g. `ircu3-v0.1.0`, `ircu3-5f40bb6942d2-dirty`).
pub const VERSION: &str = concat!("ircu3-", env!("IRCU3_VERSION_ID"));

/// Whether `s` is a version string a server may report: at most [`MAX_LEN`] bytes of printable ASCII without
/// spaces (one token of the IRC `351` reply). A service member may report its own (`rustworld-0.3.0`); it need not
/// start with [`PREFIX`].
pub fn is_valid(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_LEN && s.bytes().all(|b| b.is_ascii_graphic())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_build_version_is_its_id_after_the_prefix() {
        assert_eq!(VERSION.strip_prefix(PREFIX), Some(ID));
        assert!(derive::valid_id(ID), "{ID:?}");
        assert!(is_valid(VERSION));
    }

    #[test]
    fn a_reported_version_is_one_bounded_token() {
        assert!(is_valid("rustworld-0.3.0"));
        assert!(is_valid(&"x".repeat(MAX_LEN)));
        for bad in ["", "a b", "\u{7f}", "é", &"x".repeat(MAX_LEN + 1)] {
            assert!(!is_valid(bad), "{bad:?}");
        }
    }
}
