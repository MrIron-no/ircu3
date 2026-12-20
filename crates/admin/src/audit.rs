//! The audit log: one JSON object per line, appended, never rewritten. Logins (and failed ones), logouts, every
//! change to a config draft (start, edit, paste, undo, rebase, discard), every signature and every apply with its
//! outcome are recorded; config records name the draft's base head and, once known, the new head.

use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::Mutex;

use anyhow::Context;
use serde::{Deserialize, Serialize};

/// The most bytes [`Audit::tail`] reads from the end of the log.
pub const TAIL_BYTES: u64 = 256 * 1024;

/// One audit record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// Wall time, ms since the Unix epoch.
    pub unix_ms: u64,
    /// The user acting (or the name tried at a failed login).
    pub user: String,
    /// `login`, `logout`, `draft_edit`, `sign`, `apply`, ...
    pub action: String,
    /// `ok`, `denied`, `rate_limited`, `applied`, `stale`, ...
    pub result: String,
    /// The client's address, where known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// For config records: the chain head the draft is based on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_head: Option<String>,
    /// For an apply: the chain head after it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_head: Option<String>,
}

#[derive(Debug)]
pub struct Audit {
    file: Option<PathBuf>,
    lock: Mutex<()>,
}

impl Audit {
    /// The log at `file` (created on the first record), or none.
    pub fn new(file: Option<PathBuf>) -> Audit {
        Audit {
            file,
            lock: Mutex::new(()),
        }
    }

    pub fn enabled(&self) -> bool {
        self.file.is_some()
    }

    /// Appends `entry`; a failure is logged, not fatal (the action already happened).
    pub fn record(&self, entry: &Entry) {
        if let Err(e) = self.append(entry) {
            tracing::error!(error = %format!("{e:#}"), "audit log");
        }
    }

    fn append(&self, entry: &Entry) -> anyhow::Result<()> {
        let Some(path) = &self.file else {
            return Ok(());
        };
        let mut line = serde_json::to_string(entry).context("audit JSON")?;
        line.push('\n');
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut options = std::fs::OpenOptions::new();
        options.append(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options
            .open(path)
            .and_then(|mut f| f.write_all(line.as_bytes()))
            .with_context(|| path.display().to_string())
    }

    /// The last `n` records, newest first (from at most the last [`TAIL_BYTES`] of the log).
    pub fn tail(&self, n: usize) -> anyhow::Result<Vec<Entry>> {
        let Some(path) = &self.file else {
            return Ok(Vec::new());
        };
        let mut f = match std::fs::File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e).with_context(|| path.display().to_string()),
        };
        let len = f.metadata()?.len();
        let start = len.saturating_sub(TAIL_BYTES);
        f.seek(SeekFrom::Start(start))?;
        let mut text = String::new();
        f.take(TAIL_BYTES).read_to_string(&mut text)?;
        let mut lines: Vec<&str> = text.lines().collect();
        if start > 0 && !lines.is_empty() {
            // The first line is cut.
            lines.remove(0);
        }
        Ok(lines
            .iter()
            .rev()
            .filter_map(|l| serde_json::from_str(l).ok())
            .take(n)
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(user: &str, action: &str) -> Entry {
        Entry {
            unix_ms: 1,
            user: user.into(),
            action: action.into(),
            result: "ok".into(),
            address: Some("127.0.0.1".into()),
            detail: None,
            base_head: None,
            new_head: None,
        }
    }

    #[test]
    fn records_are_appended_and_read_back_newest_first() {
        let dir = std::env::temp_dir().join(format!("ircu3-admin-audit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let file = dir.join("audit.jsonl");
        let _ = std::fs::remove_file(&file);
        let audit = Audit::new(Some(file.clone()));
        assert!(audit.tail(10).expect("empty").is_empty());
        audit.record(&entry("alice", "login"));
        audit.record(&entry("alice", "logout"));
        let tail = audit.tail(10).expect("tail");
        assert_eq!(tail, [entry("alice", "logout"), entry("alice", "login")]);
        assert_eq!(audit.tail(1).expect("tail").len(), 1);
        let text = std::fs::read_to_string(&file).expect("read");
        assert_eq!(text.lines().count(), 2);
        assert!(
            text.starts_with("{\"unix_ms\":1,\"user\":\"alice\",\"action\":\"login\""),
            "{text}"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&file).expect("meta").permissions().mode();
            assert_eq!(mode & 0o077, 0, "{mode:o}");
        }
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn without_a_file_nothing_is_kept() {
        let audit = Audit::new(None);
        assert!(!audit.enabled());
        audit.record(&entry("alice", "login"));
        assert!(audit.tail(10).expect("tail").is_empty());
    }
}
