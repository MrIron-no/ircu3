//! Network-wide operator classes and grants (operator classes; supersedes /the Hydra operator rule's local
//! operators).
//!
//! - **Classes** ([`OperClass`]) are defined in the signed network config (`NetConfig::oper_classes`): a name, the
//!   privileges and a default [`OperScope`]. They are resolved **live**: what an operator may do follows the class as
//!   the currently applied config defines it, without re-opering.
//! - **Grants** ([`OperGrant`]) are what the replicated user record holds (`User::oper`): the class name, an optional
//!   narrower scope and where the grant came from. A *service* grant (an account backend's login result) and a
//!   *service member* grant (a service member's user `OPMODE +o`) are never removed by the ircd; an *oper* grant (`OPER <name> <password>` against an `[[oper]]` entry of a node's
//!   `node.toml`) is removed deterministically by apply when its class disappears from the config.
//! - **Authority** ([`Authority`], `rules::oper_authority`): the grant resolved against the applied config. The
//!   privileges are always the class's ([`crate::privs::finalize`]d); the effective scope is the class's scope
//!   intersected with the grant's. Scope says where a command may take *effect* ([`Target`]): the server of a KILL's
//!   victim, the whole network for a G-line, not where the operator is connected.
//!
//! **Why the scope is intersected live** rather than fixed at grant time: a class edit (narrowing or widening its
//! scope) then takes effect network-wide at once, exactly like a privilege edit, and the grant keeps only what is the
//! grant's own (the narrowing its `[[oper]]` entry or the services asked for). Both inputs are replicated state, so
//! every node computes the same authority.

use serde::{Deserialize, Serialize};

use crate::ids::ServerId;
use crate::privs::{self, Priv, Privs};

/// The most classes one network config may define.
pub const MAX_OPER_CLASSES: usize = 32;
/// The longest class name.
pub const MAX_CLASS_NAME: usize = 32;
/// The most servers a scope may name.
pub const MAX_SCOPE_SERVERS: usize = 64;

/// Where an operator's commands may take effect. Variant order is append-only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OperScope {
    /// Everywhere, including network-wide effects (G-lines, jupes, global channels).
    Network,
    /// Only the effects on these servers (sorted by strictly ascending id, non-empty, at most
    /// [`MAX_SCOPE_SERVERS`]); never a network-wide effect.
    Servers(Vec<ServerId>),
}

impl OperScope {
    /// The scope covers `target`.
    pub fn covers(&self, target: Target) -> bool {
        match (self, target) {
            (OperScope::Network, _) => true,
            (OperScope::Servers(ids), Target::Server(id)) => ids.binary_search(&id).is_ok(),
            (OperScope::Servers(_), Target::Network) => false,
        }
    }

    /// Both scopes cover it (an empty server list covers nothing).
    pub fn intersect(&self, other: &OperScope) -> OperScope {
        match (self, other) {
            (OperScope::Network, s) | (s, OperScope::Network) => s.clone(),
            (OperScope::Servers(a), OperScope::Servers(b)) => {
                OperScope::Servers(a.iter().filter(|id| b.contains(id)).copied().collect())
            }
        }
    }

    /// Well formed: a server list is non-empty, strictly ascending and at most [`MAX_SCOPE_SERVERS`] long.
    pub fn is_well_formed(&self) -> bool {
        match self {
            OperScope::Network => true,
            OperScope::Servers(ids) => {
                !ids.is_empty()
                    && ids.len() <= MAX_SCOPE_SERVERS
                    && ids.windows(2).all(|w| w[0] < w[1])
            }
        }
    }

    /// The servers named, if any (`None` for `Network`).
    pub fn servers(&self) -> Option<&[ServerId]> {
        match self {
            OperScope::Network => None,
            OperScope::Servers(ids) => Some(ids),
        }
    }
}

/// Where a command takes effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    /// Network-wide (a G-line, a jupe, a global channel, WALLUSERS).
    Network,
    /// One server (a KILL's victim's server, this server for REHASH).
    Server(ServerId),
}

/// One operator class of the signed network config.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperClass {
    /// `[a-z0-9_-]{1,32}` ([`class_name_ok`]).
    pub name: String,
    /// Grantable privileges only (`Privs::is_grantable`).
    pub privs: Privs,
    /// The class's scope (a grant may narrow it).
    pub scope: OperScope,
}

/// A class name the network config accepts: 1 to [`MAX_CLASS_NAME`] of `a-z`, `0-9`, `_`, `-`.
pub fn class_name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_CLASS_NAME
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// The classes of a config that defines none itself (as IRCu's feature defaults): `helper` (IRCu's local operator
/// defaults without the retired privileges and without `REHASH`: seeing, not acting), `oper` (IRCu's global operator
/// defaults, `client.c` `privs_global`, without the retired privileges) and `admin` (every grantable privilege: `oper`
/// plus `SET`, `BADCHAN` and `APASS_OPMODE`), all network-wide. Sorted by name.
pub fn default_oper_classes() -> Vec<OperClass> {
    let helper: Privs = [
        Priv::ChanLimit,
        Priv::ShowInvis,
        Priv::ShowAllInvis,
        Priv::Whox,
        Priv::Display,
    ]
    .into_iter()
    .collect();
    vec![
        OperClass {
            name: "admin".to_string(),
            privs: Privs::grantable(),
            scope: OperScope::Network,
        },
        OperClass {
            name: "helper".to_string(),
            privs: helper,
            scope: OperScope::Network,
        },
        OperClass {
            name: "oper".to_string(),
            privs: privs::global_defaults(),
            scope: OperScope::Network,
        },
    ]
}

/// [`default_oper_classes`] as the released config format froze them, before `SQUIT`, `CONNECT` and `CLOSE` (bits
/// 31-33) existed: the golden encodings of configs and events are built from this list, so they stay the bytes a
/// released build signed.
#[cfg(test)]
pub(crate) fn released_default_oper_classes() -> Vec<OperClass> {
    let mut classes = default_oper_classes();
    for c in &mut classes {
        c.privs = Privs(c.privs.0 & ((1 << 31) - 1));
    }
    classes
}

/// An operator's grant, the replicated `User::oper`. Variant order is append-only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OperGrant {
    /// Granted by services (the account backend's login result). Never removed by the ircd: not at logout, not when
    /// its class changes or disappears (it then has no privileges until services remove it).
    Service {
        class: String,
        /// Narrows the class's scope; `None`: the class's.
        scope: Option<OperScope>,
    },
    /// Granted by `OPER <entry> <password>` on server `node` against its `[[oper]]` entry named `entry`. Removed by
    /// apply when its class disappears from the network config, and by `node` (as the owner) when the entry
    /// disappears from its `node.toml` at a REHASH.
    Oper {
        class: String,
        /// Narrows the class's scope; `None`: the class's.
        scope: Option<OperScope>,
        entry: String,
        node: ServerId,
    },
    /// Granted by service member `by`'s user `OPMODE +o` (`ServiceAct::UserOpMode`, scope `user.opmode`): a class of
    /// its grant's `oper_classes`, network-wide. A later `+o` of the same member re-classes it; `-o` of any member
    /// removes it. Like a service grant, never removed by the ircd. Only that act creates it: apply refuses it in a
    /// `UserMode` event.
    ServiceMember { class: String, by: ServerId },
}

impl OperGrant {
    /// The class granted.
    pub fn class(&self) -> &str {
        match self {
            OperGrant::Service { class, .. }
            | OperGrant::Oper { class, .. }
            | OperGrant::ServiceMember { class, .. } => class,
        }
    }

    /// The grant's own narrowing of the class's scope.
    pub fn scope(&self) -> Option<&OperScope> {
        match self {
            OperGrant::Service { scope, .. } | OperGrant::Oper { scope, .. } => scope.as_ref(),
            OperGrant::ServiceMember { .. } => None,
        }
    }

    /// Well formed: a well-formed class name and scope.
    pub fn is_well_formed(&self) -> bool {
        class_name_ok(self.class()) && self.scope().is_none_or(OperScope::is_well_formed)
    }

    /// The grant resolved against `classes` (the applied config's): the class's privileges ([`privs::finalize`]d)
    /// and its scope intersected with the grant's. A class that does not exist gives no privilege and no scope.
    pub fn resolve(&self, classes: &[OperClass]) -> Authority {
        match classes.iter().find(|c| c.name == self.class()) {
            Some(c) => Authority {
                class: c.name.clone(),
                privs: privs::finalize(c.privs),
                scope: match self.scope() {
                    Some(s) => c.scope.intersect(s),
                    None => c.scope.clone(),
                },
            },
            None => Authority {
                class: self.class().to_string(),
                privs: Privs::NONE,
                scope: OperScope::Servers(Vec::new()),
            },
        }
    }
}

/// What an operator may do now: its class's privileges and the effective scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authority {
    pub class: String,
    pub privs: Privs,
    pub scope: OperScope,
}

impl Authority {
    /// Holds `p` (wherever).
    pub fn has(&self, p: Priv) -> bool {
        self.privs.has(p)
    }

    /// The scope covers `target`.
    pub fn covers(&self, target: Target) -> bool {
        self.scope.covers(target)
    }

    /// Holds `p` and the scope covers `target`.
    pub fn may(&self, p: Priv, target: Target) -> bool {
        self.has(p) && self.covers(target)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(v: &[u32]) -> OperScope {
        OperScope::Servers(v.iter().map(|i| ServerId(*i)).collect())
    }

    #[test]
    fn scope_covers_and_intersects() {
        let (s1, s2) = (Target::Server(ServerId(1)), Target::Server(ServerId(2)));
        assert!(OperScope::Network.covers(Target::Network) && OperScope::Network.covers(s1));
        assert!(ids(&[1]).covers(s1) && !ids(&[1]).covers(s2));
        assert!(!ids(&[1, 2]).covers(Target::Network), "never network-wide");
        assert_eq!(OperScope::Network.intersect(&ids(&[2])), ids(&[2]));
        assert_eq!(ids(&[1, 2]).intersect(&OperScope::Network), ids(&[1, 2]));
        assert_eq!(ids(&[1, 2, 3]).intersect(&ids(&[2, 3, 4])), ids(&[2, 3]));
        let none = ids(&[1]).intersect(&ids(&[2]));
        assert!(!none.covers(s1) && !none.covers(s2) && !none.is_well_formed());
        assert!(!ids(&[2, 1]).is_well_formed() && !ids(&[1, 1]).is_well_formed());
    }

    #[test]
    fn class_names() {
        for ok in ["oper", "a", "net-admin_2", &"x".repeat(32)] {
            assert!(class_name_ok(ok), "{ok}");
        }
        for bad in ["", "Oper", "a b", "ä", &"x".repeat(33), "a.b"] {
            assert!(!class_name_ok(bad), "{bad}");
        }
    }

    #[test]
    fn defaults_are_sorted_grantable_and_network_wide() {
        let c = default_oper_classes();
        let names: Vec<&str> = c.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["admin", "helper", "oper"]);
        for class in &c {
            assert!(class.privs.is_grantable() && class.scope == OperScope::Network);
        }
        assert_eq!(c[2].privs, privs::global_defaults());
        assert!(c[0].privs.has(Priv::Set) && !c[2].privs.has(Priv::Set));
        assert!(!c[1].privs.has(Priv::Kill));
    }

    #[test]
    fn grants_resolve_live_against_the_classes() {
        let mut classes = default_oper_classes();
        let grant = OperGrant::Oper {
            class: "oper".into(),
            scope: Some(ids(&[1])),
            entry: "admin".into(),
            node: ServerId(1),
        };
        let a = grant.resolve(&classes);
        assert!(a.may(Priv::Kill, Target::Server(ServerId(1))));
        assert!(!a.may(Priv::Kill, Target::Server(ServerId(2))));
        assert!(!a.may(Priv::Gline, Target::Network));
        assert!(a.has(Priv::Display));
        // A class edit takes effect at once.
        classes[2].privs = Privs::NONE;
        classes[2].scope = ids(&[2]);
        let a = grant.resolve(&classes);
        assert!(!a.has(Priv::Kill) && a.has(Priv::Display));
        assert!(
            !a.covers(Target::Server(ServerId(1))),
            "class ∩ grant is empty"
        );
        // A missing class: nothing at all.
        let gone = OperGrant::Service {
            class: "gone".into(),
            scope: None,
        };
        let a = gone.resolve(&classes);
        assert_eq!(a.privs, Privs::NONE);
        assert!(!a.covers(Target::Server(ServerId(1))));
    }

    #[test]
    fn grant_variant_indices_are_append_only() {
        let service = OperGrant::Service {
            class: "a".into(),
            scope: None,
        };
        assert_eq!(crate::encoding::encode(&service)[0], 0);
        let oper = OperGrant::Oper {
            class: "a".into(),
            scope: Some(OperScope::Network),
            entry: "e".into(),
            node: ServerId(1),
        };
        assert_eq!(crate::encoding::encode(&oper)[0], 1);
        assert_eq!(crate::encoding::encode(&OperScope::Network), vec![0]);
    }
}
