//! How the build script picks the version id: pure functions of what it read, shared by `build.rs` (which includes
//! this file) and the crate's tests.
//!
//! In order: the `IRCU3_VERSION` environment variable; else, in a git work tree, the release tag HEAD is exactly at,
//! or the 12-hex revision with `-dirty` while tracked files have uncommitted changes; else, in a `git archive`
//! export, the release tag or revision git wrote into `archive.txt`; else `unknown`.

/// What every version string starts with.
pub const PREFIX: &str = "ircu3-";
/// Most bytes of a whole version string, [`PREFIX`] included: what a mesh topology carries.
pub const MAX_LEN: usize = 64;
/// Hex digits of a revision.
pub const REV_LEN: usize = 12;
/// The id of a build that cannot tell where it came from.
pub const UNKNOWN: &str = "unknown";

/// Whether `id` can follow [`PREFIX`]: 1 to `MAX_LEN - PREFIX.len()` bytes of printable ASCII without spaces, so the
/// whole string is one token of the IRC `351` reply.
pub fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_LEN - PREFIX.len() && id.bytes().all(|b| b.is_ascii_graphic())
}

/// A release tag: `v` and a digit, then anything a valid id allows (`v0.1.0`, `v1.2.0-rc.1`).
pub fn is_release_tag(tag: &str) -> bool {
    let mut b = tag.bytes();
    b.next() == Some(b'v') && b.next().is_some_and(|d| d.is_ascii_digit()) && valid_id(tag)
}

/// The id of an `IRCU3_VERSION` override: the value itself, or why it cannot be one.
pub fn from_override(value: &str) -> Result<String, String> {
    if valid_id(value) {
        Ok(value.to_string())
    } else {
        Err(format!(
            "IRCU3_VERSION={value:?} is not a version: 1 to {} bytes of printable ASCII without spaces",
            MAX_LEN - PREFIX.len()
        ))
    }
}

/// The id of a git work tree: the release tag HEAD is exactly at (`git describe --tags --exact-match`) while tracked
/// files are unchanged, else the revision (`git rev-parse HEAD`, cut to [`REV_LEN`] hex digits) with `-dirty` while
/// they are changed (`dirty`). `None` if `rev` is not a revision.
pub fn from_git(exact_tag: Option<&str>, rev: &str, dirty: bool) -> Option<String> {
    if let Some(tag) = exact_tag
        .map(str::trim)
        .filter(|t| !dirty && is_release_tag(t))
    {
        return Some(tag.to_string());
    }
    let rev = short_rev(rev.trim())?;
    Some(if dirty { format!("{rev}-dirty") } else { rev })
}

/// The id `archive.txt` names once `git archive` substituted it: a release tag among its refs (`%D`, the refs that
/// point at the commit itself), else its commit (`%H`). `None` for the file as committed (not substituted) or one
/// that names no revision.
pub fn from_archive(text: &str) -> Option<String> {
    let field = |name: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(name)?.strip_prefix('='))
            .map(str::trim)
    };
    let rev = short_rev(field("commit")?)?;
    let tag = field("refs").and_then(|refs| {
        refs.split(',')
            .filter_map(|r| r.trim().strip_prefix("tag: "))
            .find(|t| is_release_tag(t))
    });
    Some(tag.map_or(rev, str::to_string))
}

/// The first [`REV_LEN`] digits of a full hex revision (at least that long); `None` for anything else, an
/// unsubstituted `$Format:%H$` included.
fn short_rev(rev: &str) -> Option<String> {
    (rev.len() >= REV_LEN && rev.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| rev[..REV_LEN].to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    const REV: &str = "5f40bb6942d26f9e8d3b399943f985deb0396a98";

    #[test]
    fn an_exact_release_tag_names_the_build() {
        assert_eq!(
            from_git(Some("v0.1.0\n"), REV, false).as_deref(),
            Some("v0.1.0")
        );
        assert_eq!(
            from_git(Some("v1.2.0-rc.1"), REV, false).as_deref(),
            Some("v1.2.0-rc.1")
        );
        // Changes on top of a tag are not that release.
        assert_eq!(
            from_git(Some("v0.1.0"), REV, true).as_deref(),
            Some("5f40bb6942d2-dirty")
        );
    }

    #[test]
    fn other_tags_fall_back_to_the_revision() {
        for tag in ["local/old-main", "release-1", "v", "vx1", "v1 2", ""] {
            assert_eq!(
                from_git(Some(tag), REV, false).as_deref(),
                Some("5f40bb6942d2"),
                "{tag:?}"
            );
        }
    }

    #[test]
    fn a_revision_is_cut_to_twelve_digits_and_marks_a_dirty_tree() {
        assert_eq!(from_git(None, REV, false).as_deref(), Some("5f40bb6942d2"));
        assert_eq!(
            from_git(None, &format!("{REV}\n"), true).as_deref(),
            Some("5f40bb6942d2-dirty")
        );
        assert_eq!(
            from_git(None, "5F40BB6942D2", false).as_deref(),
            Some("5f40bb6942d2")
        );
        assert_eq!(from_git(None, "5f40bb", false), None);
        assert_eq!(from_git(None, "", false), None);
        assert_eq!(from_git(None, "not-a-revision-at-all", false), None);
    }

    #[test]
    fn an_override_must_be_one_token_of_printable_ascii() {
        assert_eq!(from_override("v2.0.0").as_deref(), Ok("v2.0.0"));
        assert_eq!(
            from_override("custom-build+7").as_deref(),
            Ok("custom-build+7")
        );
        let longest = "x".repeat(MAX_LEN - PREFIX.len());
        assert_eq!(from_override(&longest), Ok(longest.clone()));
        for bad in ["", "two words", "tab\there", "é", &format!("{longest}x")] {
            assert!(from_override(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_committed_archive_file_names_nothing() {
        let committed = include_str!("../archive.txt");
        assert!(
            committed.contains("$Format:%H$"),
            "the file git substitutes"
        );
        assert_eq!(from_archive(committed), None);
    }

    #[test]
    fn an_archive_names_its_release_tag_or_its_commit() {
        let file = |refs: &str| format!("# comment\ncommit={REV}\nrefs={refs}\n");
        assert_eq!(
            from_archive(&file("HEAD -> main, tag: v0.1.0, origin/main")).as_deref(),
            Some("v0.1.0")
        );
        assert_eq!(
            from_archive(&file("tag: local/x, tag: v0.2.0")).as_deref(),
            Some("v0.2.0")
        );
        assert_eq!(
            from_archive(&file("HEAD -> main, tag: local/x")).as_deref(),
            Some("5f40bb6942d2")
        );
        assert_eq!(from_archive(&file("")).as_deref(), Some("5f40bb6942d2"));
        assert_eq!(
            from_archive(&format!("commit={REV}\n")).as_deref(),
            Some("5f40bb6942d2")
        );
        assert_eq!(from_archive("refs=tag: v0.1.0\n"), None);
    }

    #[test]
    fn every_derived_id_makes_a_valid_string() {
        for id in [
            from_git(None, REV, true).expect("rev"),
            from_git(Some("v0.1.0"), REV, false).expect("tag"),
            UNKNOWN.to_string(),
        ] {
            assert!(valid_id(&id), "{id}");
            assert!(PREFIX.len() + id.len() <= MAX_LEN);
        }
    }
}
