//! `ircu3-service`: the library a Rust service (RustWorld: X, ccontrol, dronescan …) links to run as an ircu3 **service
//! member** (docs/design/service-members.md): a zero-vote full replica of the mesh with scoped authority from the
//! signed network config, owning its pseudo-users.
//!
//! - [`ServiceCore`]: the sans-IO member (the irc layer's `Server` and the mesh `Node` it hosts). Read the state with
//!   [`ServiceCore::state`], act with [`ServiceCore::submit`] / [`ServiceCore::introduce`] / [`ServiceCore::send`] /
//!   [`ServiceCore::reply_check`] / [`ServiceCore::reply_sasl`], hear about the network through [`Event`]s.
//! - [`runner`]: the tokio runner (links, timers), [`tls`]: the production mesh connector, [`config`]: `service.toml`,
//!   [`bootstrap`]: joining from a seed and keeping the network cache.
//!
//! See `crates/service/README.md` for the integration guide.

pub mod bootstrap;
pub mod config;
mod core;
pub mod runner;
pub mod tls;

pub use crate::bootstrap::NetworkCache;
pub use crate::config::ServiceConfig;
pub use crate::core::{Action, Event, Frozen, PseudoUser, RestoreError, ServiceCore, SubmitError};
pub use crate::runner::{Connector, Host, Runner, RunnerHandle, ServerHost};
pub use ircu3_irc::server::InvalidVersion;

/// The version string of this ircu3 library build (its release tag or git revision, `ircu3_version::VERSION`): what
/// a service member reports unless it sets its own ([`ServiceCore::set_version`]).
pub const VERSION: &str = ircu3_version::VERSION;

/// The types a service works with, re-exported so it needs no other ircu3 crate for them.
pub mod types {
    pub use ircu3_core::event::{
        Event as LogEvent, ModeChange, Payload, ServiceAct, UserModeChange,
    };
    pub use ircu3_core::hlc::Stamp;
    pub use ircu3_core::ids::{Incarnation, OriginId, ServerId, SessionId, Time};
    pub use ircu3_core::service::{Refusal, Scope, ServiceGrant};
    pub use ircu3_core::sline::SlineTypes;
    pub use ircu3_core::state::{Channel, State, User, UserModes};
    pub use ircu3_irc::remote::{AccountLookupResult, SaslVerdict, SpamTarget};
    pub use ircu3_irc::sasl::AuthRequest;
    pub use ircu3_node::io::{InjectOp, Message, MsgKind, MsgTarget, RequestId};
}
