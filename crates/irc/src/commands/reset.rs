//! `RESET <feature>` — IRCu `m_reset.c` `mo_reset` (line 100) → `ircd_features.c` `feature_reset` (line 666): sets
//! a feature back to IRCu's default.
//!
//! Operator-only (`m_not_oper`'s `481`), needs `PRIV_SET` (`481`); `461` without a name; `493` for an unknown one;
//! then GET's `284`. The features are SET's table (`set.rs`).

use crate::line::IrcLine;
use crate::server::{ConnId, Server};

/// `RESET`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    crate::commands::set::reset(server, conn, line);
}
