//! IRCu operator privileges: `enum Priv` (ircu2 `include/client.h` 102-135), the privilege names of `privtab`
//! (`ircd/client.c` 235-251) and the defaults of `client_set_privs` (`client.c` 138-232).
//!
//! Since operator classes an operator's privileges come from its **class**, defined in the
//! signed network config (`netconfig::OperClass`) and resolved live (`rules::oper_authority`); the replicated user
//! record holds only the grant (`oper::OperGrant`). Apply keeps a class's privileges through [`finalize`].
//!
//! **Retired privileges.** Network-wide bans (there are no local bans) retired `LOCAL_GLINE`, `LOCAL_JUPE` and
//! `LOCAL_BADCHAN`; operator classes (no local operators: every operator is network-wide, bounded by its class's scope) retired
//! `LOCAL_KILL`, `LOCAL_OPMODE`, `FORCE_LOCAL_OPMODE` and `PROPAGATE`; the removal of `&`
//! channels retired the local-channel privileges `MODE_LCHAN`, `WALK_LCHAN` and `DEOP_LCHAN`. (`OPMODE`,
//! `FORCE_OPMODE` and `APASS_OPMODE` stay, for the global OPMODE behind `features.opmode`.) Their variants keep their bit (the order is the encoding), but no default grants them, a class
//! cannot hold them (`NetConfig::check`, [`Priv::from_name`]) and `PRIVS` does not list them ([`Privs::iter`]).

use serde::{Deserialize, Serialize};

/// One IRCu privilege, in `client.h` order (the bit index). Variant order is append-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Priv {
    ChanLimit,
    /// Retired (see the module docs).
    ModeLchan,
    /// Retired (see the module docs).
    WalkLchan,
    /// Retired (see the module docs).
    DeopLchan,
    ShowInvis,
    ShowAllInvis,
    UnlimitQuery,
    Kill,
    /// Retired (see the module docs).
    LocalKill,
    Rehash,
    Restart,
    Die,
    Gline,
    /// Retired (see the module docs).
    LocalGline,
    Jupe,
    /// Retired (see the module docs).
    LocalJupe,
    Opmode,
    /// Retired (see the module docs).
    LocalOpmode,
    Set,
    Whox,
    Badchan,
    /// Retired (see the module docs).
    LocalBadchan,
    SeeChan,
    /// Retired (see the module docs).
    Propagate,
    Display,
    SeeOpers,
    WideGline,
    ListChan,
    ForceOpmode,
    /// Retired (see the module docs).
    ForceLocalOpmode,
    ApassOpmode,
    /// ircu3: `SQUIT` (IRCu has no privilege for it; any operator could).
    Squit,
    /// ircu3: `CONNECT`, local and remote.
    Connect,
    /// ircu3: `CLOSE`.
    Close,
}

impl Priv {
    /// Every privilege, in `client.h` order (`PRIV_LAST_PRIV` of them).
    pub const ALL: [Priv; 34] = [
        Priv::ChanLimit,
        Priv::ModeLchan,
        Priv::WalkLchan,
        Priv::DeopLchan,
        Priv::ShowInvis,
        Priv::ShowAllInvis,
        Priv::UnlimitQuery,
        Priv::Kill,
        Priv::LocalKill,
        Priv::Rehash,
        Priv::Restart,
        Priv::Die,
        Priv::Gline,
        Priv::LocalGline,
        Priv::Jupe,
        Priv::LocalJupe,
        Priv::Opmode,
        Priv::LocalOpmode,
        Priv::Set,
        Priv::Whox,
        Priv::Badchan,
        Priv::LocalBadchan,
        Priv::SeeChan,
        Priv::Propagate,
        Priv::Display,
        Priv::SeeOpers,
        Priv::WideGline,
        Priv::ListChan,
        Priv::ForceOpmode,
        Priv::ForceLocalOpmode,
        Priv::ApassOpmode,
        Priv::Squit,
        Priv::Connect,
        Priv::Close,
    ];

    /// The privileges ircu3 no longer has (see the module docs).
    pub const RETIRED: [Priv; 10] = [
        Priv::ModeLchan,
        Priv::WalkLchan,
        Priv::DeopLchan,
        Priv::LocalKill,
        Priv::LocalGline,
        Priv::LocalJupe,
        Priv::LocalOpmode,
        Priv::LocalBadchan,
        Priv::Propagate,
        Priv::ForceLocalOpmode,
    ];

    /// One of [`Priv::RETIRED`].
    pub fn retired(self) -> bool {
        Priv::RETIRED.contains(&self)
    }

    /// IRCu's `privtab` name (`PRIV_` stripped), as `PRIVS` shows it.
    pub fn name(self) -> &'static str {
        match self {
            Priv::ChanLimit => "CHAN_LIMIT",
            Priv::ModeLchan => "MODE_LCHAN",
            Priv::WalkLchan => "WALK_LCHAN",
            Priv::DeopLchan => "DEOP_LCHAN",
            Priv::ShowInvis => "SHOW_INVIS",
            Priv::ShowAllInvis => "SHOW_ALL_INVIS",
            Priv::UnlimitQuery => "UNLIMIT_QUERY",
            Priv::Kill => "KILL",
            Priv::LocalKill => "LOCAL_KILL",
            Priv::Rehash => "REHASH",
            Priv::Restart => "RESTART",
            Priv::Die => "DIE",
            Priv::Gline => "GLINE",
            Priv::LocalGline => "LOCAL_GLINE",
            Priv::Jupe => "JUPE",
            Priv::LocalJupe => "LOCAL_JUPE",
            Priv::Opmode => "OPMODE",
            Priv::LocalOpmode => "LOCAL_OPMODE",
            Priv::Set => "SET",
            Priv::Whox => "WHOX",
            Priv::Badchan => "BADCHAN",
            Priv::LocalBadchan => "LOCAL_BADCHAN",
            Priv::SeeChan => "SEE_CHAN",
            Priv::Propagate => "PROPAGATE",
            Priv::Display => "DISPLAY",
            Priv::SeeOpers => "SEE_OPERS",
            Priv::WideGline => "WIDE_GLINE",
            Priv::ListChan => "LIST_CHAN",
            Priv::ForceOpmode => "FORCE_OPMODE",
            Priv::ForceLocalOpmode => "FORCE_LOCAL_OPMODE",
            Priv::ApassOpmode => "APASS_OPMODE",
            Priv::Squit => "SQUIT",
            Priv::Connect => "CONNECT",
            Priv::Close => "CLOSE",
        }
    }

    /// The privilege named `name` (IRCu's name, any case: `kill`, `LOCAL_KILL`); `None` for a retired one.
    pub fn from_name(name: &str) -> Option<Priv> {
        Priv::ALL
            .into_iter()
            .filter(|p| !p.retired())
            .find(|p| p.name().eq_ignore_ascii_case(name))
    }

    fn bit(self) -> u64 {
        1 << (self as u32)
    }
}

/// A set of privileges: IRCu's `struct Privs` flag set, bit `n` for the `n`th [`Priv`]. Encoded as the integer.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct Privs(pub u64);

impl Privs {
    /// No privilege.
    pub const NONE: Privs = Privs(0);

    pub fn has(self, p: Priv) -> bool {
        self.0 & p.bit() != 0
    }

    pub fn set(&mut self, p: Priv) {
        self.0 |= p.bit();
    }

    pub fn clear(&mut self, p: Priv) {
        self.0 &= !p.bit();
    }

    /// `self` with `p` set to `on`.
    pub fn with(mut self, p: Priv, on: bool) -> Privs {
        if on {
            self.set(p);
        } else {
            self.clear(p);
        }
        self
    }

    /// The privileges held, in `privtab` order; retired ones (a set from an older build) are left out.
    pub fn iter(self) -> impl Iterator<Item = Priv> {
        Priv::ALL
            .into_iter()
            .filter(move |p| !p.retired() && self.has(*p))
    }

    /// IRCu's `client_report_privs` list: the names held, space-separated, in `privtab` order.
    pub fn names(self) -> String {
        self.iter().map(Priv::name).collect::<Vec<_>>().join(" ")
    }

    /// Bits beyond the known privileges dropped (a set from a later version).
    pub fn known(self) -> Privs {
        let all = Priv::ALL.iter().fold(0, |acc, p| acc | p.bit());
        Privs(self.0 & all)
    }

    /// Every privilege a class may hold: the known ones but the retired.
    pub fn grantable() -> Privs {
        Priv::ALL.into_iter().filter(|p| !p.retired()).collect()
    }

    /// Only privileges a class may hold ([`Privs::grantable`]).
    pub fn is_grantable(self) -> bool {
        self.0 & !Privs::grantable().0 == 0
    }
}

impl FromIterator<Priv> for Privs {
    fn from_iter<I: IntoIterator<Item = Priv>>(iter: I) -> Privs {
        let mut out = Privs::NONE;
        for p in iter {
            out.set(p);
        }
        out
    }
}

/// `privs_global` of `client_set_privs` (`client.c` 154-160): every privilege but `SET`, `BADCHAN`, `APASS_OPMODE`
/// (and IRCu's `WALK_LCHAN` and `LOCAL_BADCHAN`, which are retired), and but the retired ones; plus ircu3's `SQUIT`,
/// `CONNECT` and `CLOSE`, which every IRCu global operator may use. The privileges of the default `oper` class.
pub fn global_defaults() -> Privs {
    Priv::ALL
        .into_iter()
        .filter(|p| !p.retired() && !matches!(p, Priv::Set | Priv::Badchan | Priv::ApassOpmode))
        .collect()
}

/// What an operator of a class holding `privs` has: the known, non-retired privileges, and always `DISPLAY` (IRCu
/// gives it every global operator, `client.c` 217-222; every ircu3 operator is network-wide). Unknown and retired
/// bits are dropped.
pub fn finalize(privs: Privs) -> Privs {
    let mut p = Privs(privs.known().0 & Privs::grantable().0);
    p.set(Priv::Display);
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn privilege_order_and_names_follow_client_h_and_privtab() {
        let names: Vec<&str> = Priv::ALL.iter().map(|p| p.name()).collect();
        assert_eq!(
            names,
            [
                "CHAN_LIMIT",
                "MODE_LCHAN",
                "WALK_LCHAN",
                "DEOP_LCHAN",
                "SHOW_INVIS",
                "SHOW_ALL_INVIS",
                "UNLIMIT_QUERY",
                "KILL",
                "LOCAL_KILL",
                "REHASH",
                "RESTART",
                "DIE",
                "GLINE",
                "LOCAL_GLINE",
                "JUPE",
                "LOCAL_JUPE",
                "OPMODE",
                "LOCAL_OPMODE",
                "SET",
                "WHOX",
                "BADCHAN",
                "LOCAL_BADCHAN",
                "SEE_CHAN",
                "PROPAGATE",
                "DISPLAY",
                "SEE_OPERS",
                "WIDE_GLINE",
                "LIST_CHAN",
                "FORCE_OPMODE",
                "FORCE_LOCAL_OPMODE",
                "APASS_OPMODE",
                "SQUIT",
                "CONNECT",
                "CLOSE",
            ]
        );
        for (i, p) in Priv::ALL.iter().enumerate() {
            assert_eq!(*p as usize, i, "{p:?}");
            assert_eq!(crate::encoding::encode(p), vec![i as u8], "append-only");
            let named = (!p.retired()).then_some(*p);
            assert_eq!(Priv::from_name(p.name()), named);
            assert_eq!(Priv::from_name(&p.name().to_lowercase()), named);
        }
        assert_eq!(Priv::from_name("nope"), None);
    }

    /// `client.c` 154-160, privilege by privilege (G = IRCu's global default, but the retired privileges, which no
    /// default grants).
    #[test]
    fn global_defaults_match_client_c_without_the_retired() {
        let table: [(Priv, bool); 34] = [
            (Priv::ChanLimit, true),
            (Priv::ModeLchan, false),
            (Priv::WalkLchan, false),
            (Priv::DeopLchan, false),
            (Priv::ShowInvis, true),
            (Priv::ShowAllInvis, true),
            (Priv::UnlimitQuery, true),
            (Priv::Kill, true),
            (Priv::LocalKill, false),
            (Priv::Rehash, true),
            (Priv::Restart, true),
            (Priv::Die, true),
            (Priv::Gline, true),
            (Priv::LocalGline, false),
            (Priv::Jupe, true),
            (Priv::LocalJupe, false),
            (Priv::Opmode, true),
            (Priv::LocalOpmode, false),
            (Priv::Set, false),
            (Priv::Whox, true),
            (Priv::Badchan, false),
            (Priv::LocalBadchan, false),
            (Priv::SeeChan, true),
            (Priv::Propagate, false),
            (Priv::Display, true),
            (Priv::SeeOpers, true),
            (Priv::WideGline, true),
            (Priv::ListChan, true),
            (Priv::ForceOpmode, true),
            (Priv::ForceLocalOpmode, false),
            (Priv::ApassOpmode, false),
            (Priv::Squit, true),
            (Priv::Connect, true),
            (Priv::Close, true),
        ];
        let g = global_defaults();
        for (p, global) in table {
            assert_eq!(g.has(p), global, "global {p:?}");
        }
        assert_eq!(finalize(g), g, "finalize keeps G");
    }

    #[test]
    fn finalize_drops_unknown_and_retired_bits_and_adds_display() {
        let odd = Privs(Priv::Kill.bit() | Priv::LocalKill.bit() | Priv::Propagate.bit() | 1 << 63);
        let p = finalize(odd);
        assert!(p.has(Priv::Kill) && p.has(Priv::Display));
        assert!(!p.has(Priv::LocalKill) && !p.has(Priv::Propagate));
        assert_eq!(p.0 >> 34, 0, "unknown bits dropped");
        assert_eq!(finalize(p), p, "idempotent");
        assert_eq!(finalize(Privs::NONE), Privs::NONE.with(Priv::Display, true));
        assert!(global_defaults().is_grantable());
        assert!(!Privs(Priv::LocalOpmode.bit()).is_grantable());
        assert!(!Privs(1 << 40).is_grantable());
    }

    /// The retired privileges keep their bit (the order is the encoding) but are neither listed nor nameable.
    #[test]
    fn retired_privileges_keep_their_bit_but_are_not_listed_or_named() {
        assert_eq!(
            Priv::RETIRED.map(|p| p as u32),
            [1, 2, 3, 8, 13, 15, 17, 21, 23, 29],
            "client.h bit indexes"
        );
        let old: Privs = [
            Priv::Gline,
            Priv::LocalGline,
            Priv::LocalJupe,
            Priv::Propagate,
        ]
        .into_iter()
        .collect();
        assert_eq!(old.names(), "GLINE");
        for p in Priv::RETIRED {
            assert_eq!(Priv::from_name(p.name()), None, "{p:?}");
            assert!(!global_defaults().has(p));
        }
    }

    #[test]
    fn privs_encode_as_an_integer_and_list_names_in_order() {
        let p: Privs = [Priv::Kill, Priv::ChanLimit].into_iter().collect();
        assert_eq!(p.names(), "CHAN_LIMIT KILL");
        assert_eq!(
            serde_json::to_value(p).expect("json"),
            serde_json::json!(129)
        );
        assert_eq!(
            crate::encoding::encode(&p),
            crate::encoding::encode(&129u64)
        );
        assert_eq!(Privs::NONE.names(), "");
    }
}
