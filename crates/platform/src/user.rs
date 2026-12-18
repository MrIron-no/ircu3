//! The process's user (file ownership checks of the ircd shell).

/// The effective user id of this process.
pub fn effective_uid() -> u32 {
    // SAFETY: geteuid(2) takes no arguments, touches no memory of ours and cannot fail.
    unsafe { libc::geteuid() }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn effective_uid_owns_the_files_this_process_creates() {
        let dir = std::env::temp_dir().join(format!("platform-euid-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("f");
        std::fs::write(&path, "x").expect("write");
        let owner = std::fs::metadata(&path).expect("stat").uid();
        std::fs::remove_dir_all(&dir).expect("cleanup");
        assert_eq!(super::effective_uid(), owner);
    }
}
