//! The process around the sans-IO `Node`: config loading, listeners, mesh, client and P10 connections, the admin API,
//! bootstrap from a seed and hot reload. Two thin binaries run it: `ircd` (`launch::Profile::Server`, IRC clients)
//! and `ircu3-gateway` (`launch::Profile::Gateway`, the P10 border).

#![allow(clippy::disallowed_types, clippy::disallowed_methods)]

pub mod admin;
pub mod auth;
pub mod bootstrap;
pub mod config;
pub mod handover;
pub mod launch;
pub mod lookup;
pub mod metrics;
pub mod netadmin;
/// The network config diff lives in `ircu3-core`, where the IRC layer uses it too; re-exported under its old path.
pub use ircu3_core::netdiff;
pub mod netverify;
pub mod policy;
pub mod process;
pub mod proxy;
pub mod runtime;
pub mod tls;
#[cfg(feature = "test-control")]
pub mod trace;
pub mod upgrade_cli;
pub mod ws;

use std::net::SocketAddr;

/// Anything but a loopback address exposes the admin API (and `/state`) beyond this host.
pub fn admin_is_exposed(addr: SocketAddr) -> bool {
    !addr.ip().is_loopback()
}

/// Frame tracing at start: `trace_frames` in node.toml or `IRCU3_TRACE_FRAMES`, full chunk data
/// with `IRCU3_TRACE_FULL`.
#[cfg(feature = "test-control")]
pub fn trace_settings(
    trace_frames: bool,
    env: impl Fn(&str) -> Option<String>,
) -> trace::TraceSettings {
    trace::TraceSettings {
        frames: trace_frames || trace::env_flag(env(trace::ENV_FRAMES).as_deref()),
        full: trace::env_flag(env(trace::ENV_FULL).as_deref()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "test-control")]
    #[test]
    fn trace_settings_from_config_and_env() {
        use trace::TraceSettings;
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| {
                pairs
                    .iter()
                    .find(|(name, _)| *name == k)
                    .map(|(_, v)| v.to_string())
            }
        };
        let off = TraceSettings::default();
        assert_eq!(trace_settings(false, env(&[])), off);
        let frames = TraceSettings {
            frames: true,
            full: false,
        };
        assert_eq!(trace_settings(true, env(&[])), frames);
        assert_eq!(
            trace_settings(false, env(&[("IRCU3_TRACE_FRAMES", "1")])),
            frames
        );
        assert_eq!(
            trace_settings(false, env(&[("IRCU3_TRACE_FRAMES", "0")])),
            off
        );
        assert_eq!(
            trace_settings(true, env(&[("IRCU3_TRACE_FULL", "true")])),
            TraceSettings {
                frames: true,
                full: true
            }
        );
    }

    #[test]
    fn only_loopback_admin_addresses_are_private() {
        for private in ["127.0.0.1:8080", "127.9.9.9:1", "[::1]:8080"] {
            assert!(
                !admin_is_exposed(private.parse().expect("addr")),
                "{private}"
            );
        }
        for exposed in [
            "0.0.0.0:8080",
            "[::]:8080",
            "10.0.0.5:8080",
            "[2001:db8::1]:80",
        ] {
            assert!(
                admin_is_exposed(exposed.parse().expect("addr")),
                "{exposed}"
            );
        }
    }
}
