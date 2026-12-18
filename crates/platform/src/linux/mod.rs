//! Linux implementations. `fdpass`, `clock` and `proc::spawn_with_fd` are plain POSIX and also serve the other
//! Unix builds (`unsupported.rs` includes them).

pub mod clock;
pub mod fdpass;
pub mod ktls;
pub mod notify;
pub mod proc;
pub mod sock;
