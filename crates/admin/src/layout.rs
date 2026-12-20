//! Where each user put the members on the map. Kept per user name in memory and, with `layout_file`, in a JSON
//! file (written whole, through a temporary file and a rename).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Mutex;

use anyhow::{Context, ensure};

/// Member name -> `[x, y]` in map units.
pub type Positions = BTreeMap<String, [f64; 2]>;

/// Members one layout may place.
pub const MAX_POSITIONS: usize = 2_000;
/// Coordinates are within `-LIMIT..=LIMIT`.
pub const LIMIT: f64 = 100_000.0;

#[derive(Debug)]
pub struct Layouts {
    file: Option<PathBuf>,
    by_user: Mutex<BTreeMap<String, Positions>>,
}

impl Layouts {
    /// The layouts kept in `file` (none yet if it does not exist), or in memory only.
    pub fn load(file: Option<PathBuf>) -> anyhow::Result<Layouts> {
        let by_user = match &file {
            Some(path) if path.exists() => {
                let text = std::fs::read_to_string(path)
                    .with_context(|| format!("layout_file {}", path.display()))?;
                serde_json::from_str(&text)
                    .with_context(|| format!("layout_file {}: not a layout file", path.display()))?
            }
            _ => BTreeMap::new(),
        };
        Ok(Layouts {
            file,
            by_user: Mutex::new(by_user),
        })
    }

    fn map(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Positions>> {
        self.by_user.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// `user`'s layout (empty: none saved).
    pub fn get(&self, user: &str) -> Positions {
        self.map().get(user).cloned().unwrap_or_default()
    }

    /// Replaces `user`'s layout with `positions` (checked) and writes the file.
    pub fn set(&self, user: &str, positions: Positions) -> anyhow::Result<()> {
        check(&positions)?;
        let snapshot = {
            let mut map = self.map();
            if positions.is_empty() {
                map.remove(user);
            } else {
                map.insert(user.to_string(), positions);
            }
            map.clone()
        };
        if let Some(path) = &self.file {
            let tmp = path.with_extension("tmp");
            let text = serde_json::to_string(&snapshot).context("layout JSON")?;
            std::fs::write(&tmp, text).with_context(|| tmp.display().to_string())?;
            std::fs::rename(&tmp, path).with_context(|| path.display().to_string())?;
        }
        Ok(())
    }
}

fn check(positions: &Positions) -> anyhow::Result<()> {
    ensure!(
        positions.len() <= MAX_POSITIONS,
        "at most {MAX_POSITIONS} positions"
    );
    for (name, [x, y]) in positions {
        ensure!(
            !name.is_empty() && name.len() <= 64,
            "member name {name:?}: 1 to 64 characters"
        );
        ensure!(
            x.is_finite() && y.is_finite() && x.abs() <= LIMIT && y.abs() <= LIMIT,
            "position of {name:?} out of range"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn per_user_layouts_persist() {
        let dir = std::env::temp_dir().join(format!("ircu3-admin-layout-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let file = dir.join("layout.json");
        let _ = std::fs::remove_file(&file);
        let layouts = Layouts::load(Some(file.clone())).expect("load");
        assert!(layouts.get("alice").is_empty());
        let mut p = Positions::new();
        p.insert("hub1".into(), [10.0, -20.5]);
        layouts.set("alice", p.clone()).expect("set");
        assert!(layouts.get("bob").is_empty());
        let again = Layouts::load(Some(file.clone())).expect("reload");
        assert_eq!(again.get("alice"), p);
        // Clearing removes the user's entry.
        again.set("alice", Positions::new()).expect("clear");
        assert!(
            Layouts::load(Some(file))
                .expect("reload")
                .get("alice")
                .is_empty()
        );
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn bad_positions_are_refused() {
        let layouts = Layouts::load(None).expect("memory");
        for (name, pos) in [
            ("hub1", [f64::NAN, 0.0]),
            ("hub1", [LIMIT * 2.0, 0.0]),
            ("", [0.0, 0.0]),
        ] {
            let mut p = Positions::new();
            p.insert(name.into(), pos);
            assert!(layouts.set("alice", p).is_err(), "{name:?} {pos:?}");
        }
        assert!(layouts.get("alice").is_empty());
    }
}
