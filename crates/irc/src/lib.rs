//! Sans-IO IRC client layer: the IRC line codec, the per-client view projection, and the `Server` hosting the mesh
//! node and the client connections.
//!
//! Same purity rules as `core`/`node`: no async, no I/O, no clock, no randomness, `BTreeMap`/`BTreeSet`
//! only.

pub mod authfail;
pub mod bans;
pub mod caps;
pub mod client_model;
mod commands;
pub mod config;
pub mod conn;
pub mod diff;
pub mod flood;
pub mod handover;
pub mod hydra;
pub mod ipcheck;
pub mod isupport;
pub mod line;
pub mod lookup;
pub mod numeric;
pub mod oper;
pub mod p10link;
pub mod regcheck;
pub mod remote;
pub mod render;
pub mod resume;
pub mod sasl;
pub mod sasl_relay;
pub mod server;
pub mod sline;
pub mod snomask;
pub mod umode;
pub mod view;
pub mod whowas;
