//! Sans-IO mesh node: a deterministic state machine `Node::handle(now, Input) -> Vec<Output>` with no async, clock reads, randomness or I/O.

pub mod ack;
pub mod buffer;
pub mod config;
pub mod delivery;
pub mod frame;
pub mod io;
pub mod lease;
pub mod liveness;
pub mod mesh;
pub mod msgbuf;
pub mod node;
pub mod query;
pub mod rebase;
pub mod replay;
pub mod restart;
pub mod rules_gate;
pub mod split;
pub mod summary;
