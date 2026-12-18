//! Hot-reload handover (`docs/design/hot-reload.md`): the state a runtime hands to its successor and the blob it
//! travels in (`state`, `codec`), its connections as descriptors (`transfer`), the control protocol between the two
//! processes (`control`) and the upgrade itself on either side (`upgrade`). Freezing, exporting and adopting live
//! with the runtime (`runtime/handover.rs`).

pub mod codec;
pub mod control;
#[cfg(test)]
pub mod load;
pub mod state;
pub mod transfer;
pub mod upgrade;
