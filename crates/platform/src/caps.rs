//! What the running kernel can do for hot reload ([`crate::probe`]).

use std::fmt;

/// A Linux kernel release, from `uname -r` (`6.8.0-117-generic` → 6.8.0).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct KernelVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

/// The first kernel that lets userspace install new kTLS keys after a TLS 1.3 KeyUpdate.
pub const REKEY_MIN_KERNEL: KernelVersion = KernelVersion {
    major: 6,
    minor: 14,
    patch: 0,
};

impl KernelVersion {
    /// Parses the leading `major.minor[.patch]` of a release string; the rest (`-117-generic`, `+`) is ignored.
    pub fn parse(release: &str) -> Option<KernelVersion> {
        let mut parts = release.trim().split('.');
        let num = |s: Option<&str>| -> Option<u32> {
            let s = s?;
            let end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
            s[..end].parse().ok()
        };
        let major = num(parts.next())?;
        let minor = num(parts.next())?;
        let patch = num(parts.next()).unwrap_or(0);
        Some(KernelVersion {
            major,
            minor,
            patch,
        })
    }
}

impl fmt::Display for KernelVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// The kernel's kTLS capabilities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caps {
    /// kTLS works: the `tls` ULP attaches to a TCP socket and takes TX and RX keys.
    pub ktls: bool,
    /// A TLS 1.3 connection can be rekeyed (KeyUpdate): kernel ≥ [`REKEY_MIN_KERNEL`] and a second `TLS_TX`
    /// install on a probe socket succeeded.
    pub rekey: bool,
    /// The running kernel, if it is Linux and its release parsed.
    pub kernel: Option<KernelVersion>,
    /// `/sys/module/tls` exists (the module is loaded or built in).
    pub tls_module: bool,
    /// Why `ktls` or `rekey` is false, if one is.
    pub detail: Option<String>,
}

impl Caps {
    /// One line for logs and `just test-linux`: `kernel 6.8.0 tls_module=true ktls=true rekey=false (...)`.
    pub fn summary(&self) -> String {
        let kernel = self
            .kernel
            .map_or_else(|| "unknown".to_string(), |k| k.to_string());
        let mut s = format!(
            "kernel {kernel} tls_module={} ktls={} rekey={}",
            self.tls_module, self.ktls, self.rekey
        );
        if let Some(d) = &self.detail {
            s.push_str(&format!(" ({d})"));
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_releases_parse() {
        let v = |s| KernelVersion::parse(s);
        assert_eq!(
            v("6.8.0-117-generic"),
            Some(KernelVersion {
                major: 6,
                minor: 8,
                patch: 0
            })
        );
        assert_eq!(v("6.14"), Some(REKEY_MIN_KERNEL));
        assert_eq!(
            v("6.15.2-arch1-1\n"),
            Some(KernelVersion {
                major: 6,
                minor: 15,
                patch: 2
            })
        );
        assert_eq!(
            v("5.15.167.4-microsoft-standard-WSL2"),
            Some(KernelVersion {
                major: 5,
                minor: 15,
                patch: 167
            })
        );
        assert_eq!(v("6.13-rc1"), v("6.13.0"));
        assert_eq!(v("garbage"), None);
        assert!(v("6.8.0").expect("parse") < REKEY_MIN_KERNEL);
        assert!(v("6.14.1").expect("parse") >= REKEY_MIN_KERNEL);
        assert!(v("7.0.0").expect("parse") >= REKEY_MIN_KERNEL);
    }
}
