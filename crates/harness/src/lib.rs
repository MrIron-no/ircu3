//! Test harness: scenarios run once against the `Network` trait on a simulator backend and a Docker backend.

#![allow(clippy::disallowed_types, clippy::disallowed_methods)]

pub mod admin_auth;
pub mod backend_common;
pub mod certs;
pub mod csapi;
pub mod dashboard;
pub mod diff;
pub mod docker;
pub mod docker_backend;
pub mod fault_control;
pub mod faults;
pub mod gateway_link;
pub mod history;
pub mod hydra;
pub mod irc_client;
pub mod ircu2;
pub mod meshview;
pub mod netconfig;
pub mod network;
pub mod oracle;
pub mod p10_peer;
pub mod parity_diff;
pub mod policyd;
pub mod preflight;
pub mod s2s_tap;
pub mod service_member;
pub mod sim_backend;
pub mod topology;
pub mod views;

pub use docker_backend::DockerBackend;
pub use irc_client::{ClientId, IrcConnectOpts, TlsVersion};
/// The IRC crate, for scenarios comparing client views.
pub use ircu3_irc as irc;
pub use network::{ConvergedReport, InjectResult, Network, NodeState};
pub use sim_backend::{SimBackend, node_config_for};
pub use topology::{NodeOverrides, Topology};
