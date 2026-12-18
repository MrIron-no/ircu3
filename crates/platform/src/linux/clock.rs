//! The monotonic clock both processes of a handover read (`CLOCK_MONOTONIC_RAW`: not slewed by NTP, shared by
//! every process on the host).

/// Nanoseconds of `CLOCK_MONOTONIC_RAW`.
pub fn monotonic_raw_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid timespec for the call; CLOCK_MONOTONIC_RAW exists on Linux and macOS.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC_RAW, &mut ts) };
    if rc != 0 {
        return 0;
    }
    let secs = u64::try_from(ts.tv_sec).unwrap_or(0);
    let nanos = u64::try_from(ts.tv_nsec).unwrap_or(0);
    secs.saturating_mul(1_000_000_000).saturating_add(nanos)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monotonic_raw_moves_forward_and_is_shared_with_children() {
        let a = monotonic_raw_ns();
        let b = monotonic_raw_ns();
        assert!(a > 0 && b >= a);
        // A child process reads the same clock: its value lies between two of ours.
        let before = monotonic_raw_ns();
        let out = std::process::Command::new(std::env::current_exe().expect("exe"))
            .args(["clock::tests::print_clock", "--nocapture", "--ignored"])
            .env("IRCU3_PRINT_CLOCK", "1")
            .output()
            .expect("child");
        let after = monotonic_raw_ns();
        let text = String::from_utf8_lossy(&out.stdout);
        let child: u64 = text
            .lines()
            .find_map(|l| l.strip_prefix("CLOCK "))
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or_else(|| panic!("no clock in child output: {text}"));
        assert!(
            before <= child && child <= after,
            "{before} {child} {after}"
        );
    }

    /// Run by the test above in a child process.
    #[test]
    #[ignore = "helper: run by monotonic_raw_moves_forward_and_is_shared_with_children"]
    fn print_clock() {
        if std::env::var_os("IRCU3_PRINT_CLOCK").is_some() {
            println!("CLOCK {}", monotonic_raw_ns());
        }
    }
}
