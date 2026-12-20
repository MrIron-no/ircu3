//! Sans-IO P10 protocol for the ircu3 border (docs/design/p10-border.md): ircu2's server-to-server protocol as
//! spoken by u2.10.12 and ircu2 `main` (`J10`/`P10`).
//!
//! - [`base64`]: numerics (server `YY`, client `YYXXX`, capacity masks) and base64 IP addresses.
//! - [`tokens`]: the command/token table (`include/msg.h`).
//! - [`wire`]: line framing and splitting into prefix, command and parameters (`ircd/parse.c` `parse_server`).
//! - [`parse`]: typed messages ([`parse::Message`]) from wire lines; [`render`]: typed messages back to lines, and
//!   BURST packing within 512 bytes (`ircd/channel.c` `send_channel_modes`).
//! - [`numnick`]: the border's allocation of client numerics for mesh sessions (`ircd/numnicks.c`
//!   `SetLocalNumNick`).
//! - [`mirror`]: a model of what the P10 peer believes, updated with ircu2's receive semantics.
//! - [`project`]: the mesh state as the P10 peer should see it; [`diff`]: the P10 lines that take the mirror there;
//!   [`scope`]: the part of both that one live change may have altered.
//! - [`translate`]: inbound P10 messages to core's mesh operations (`ircu3_core::p10::P10Op`).
//!
//! The ircu2 TS rules (nick collisions, CREATE, JOIN, MODE and TOPIC timestamps) have one source, core's
//! `ircu3_core::p10::strict`, which the mesh's apply and the [`mirror`] both call. Numerics are core's opaque
//! numbers in operations and state (`ServerNumeric::core`, `ClientNumeric::from_core`); their base64 forms are
//! here.
//!
//! No I/O, clocks or randomness: callers pass times in.

pub mod base64;
pub mod diff;
pub mod mirror;
pub mod numnick;
pub mod parse;
pub mod project;
pub mod render;
pub mod scope;
pub mod tokens;
pub mod translate;
pub mod wire;

/// The non-backwards-compatible P10 output ircu2 `main` gates with `FEATURE NETWORK_FEATURES` and `NETWORK_TIME`
/// (`doc/readme.features`): what older ircu2 releases in production cannot parse. Set by the signed config's `[p10]`
/// table ([`NetworkFeatures::of`]), both off by default, so the border speaks what every P10 release parses; inbound,
/// every extension is accepted whatever the settings, as in ircu2.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NetworkFeatures {
    /// `NETWORK_FEATURES`: the certificate fingerprint argument after `+z` in a `NICK` (`_` for none,
    /// `ircd/s_user.c` 1381-1390) and `ACCOUNT` updates of a user that already has an account (`ircd/m_account.c`
    /// 187-193). The other extensions it gates in ircu2 (IRCv3 tags on server links, `TAGMSG`, a relayed `OPMODE
    /// +x`) are never sent by the border.
    pub network_features: bool,
    /// `NETWORK_TIME`: `@time=` on server links, only with `network_features`. The border sends no tags, so this has
    /// no effect yet.
    pub network_time: bool,
}

impl NetworkFeatures {
    /// The settings of the signed config's `[p10]` table (`network_features`, `network_time`); none: both off.
    pub fn of(config: Option<&ircu3_core::p10::P10Config>) -> NetworkFeatures {
        config.map_or_else(NetworkFeatures::default, |c| NetworkFeatures {
            network_features: c.network_features,
            network_time: c.network_features && c.network_time,
        })
    }
}
