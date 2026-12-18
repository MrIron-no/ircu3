//! Operators and the local user modes: `[[oper]]` entries, IRCu's `find_conf_exact` host
//! matching, and a port of IRCu's `set_user_mode` (`s_user.c`) for the modes this server keeps per connection.
//!
//! **operator classes** (supersede /the Hydra operator rule's local operators): there is no `+O`. Every operator is
//! `+o`, its status an [`OperGrant`] naming a class of the signed network config; the class's privileges and scope
//! are resolved live (`rules::oper_authority`). An `[[oper]]` entry of this node's `node.toml` ([`OperBlock`]) names a
//! class and may narrow its scope; `OPER <name> <password>` against it gives an `OperGrant::Oper`. An entry with
//! `cert_sha256` fingerprints requires the client's TLS certificate as a second factor (`532` otherwise).
//!
//! `OPER` emits a `UserMode` `Oper` change carrying the grant and `-o` a `Deoper`: the replicated `User::oper` is the
//! status every server reads ([`oper_grant`]). The connection keeps a copy ([`LocalModes`], carried over a hot-reload
//! handover).
//!
//! User modes, in IRCu's `userModeList` order: `o` (operator), `i` (invisible), `w` (wallops), `s` (server notices, with a mask), `g` (debug). A client can never set `o`
//! itself (IRCu drops it silently); `-o` drops it and the operator-only notice bits; `O` is no mode (`501`). With
//! IRCu's default features `HIS_SNOTICES_OPER_ONLY` and `HIS_DEBUG_OPER_ONLY` only an operator may newly set `+s` or
//! `+g`; `+w` is open to everyone (`WALLOPS_OPER_ONLY` off) but WALLOPS reach only operators (`HIS_WALLOPS` on).

use std::fmt;
use std::net::IpAddr;

use ircu3_core::oper::OperGrant;
use ircu3_core::rules::{casefold_rfc1459, mask_matches_casefold};
use ircu3_core::state::User;
use serde::{Deserialize, Deserializer, Serialize};

use crate::ipcheck::IpMask;
use crate::snomask::{
    SNO_ALL, SNO_DEFAULT, SNO_OPER, SNO_OPERDEFAULT, SNO_USER, is_snomask, make_snomask,
};

/// One `[[oper]]` entry of `node.toml` (IRCu's `Operator` block).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperBlock {
    /// The `OPER <name>` (case-insensitive, as IRCu's `ircd_strcmp`).
    pub name: String,
    /// argon2id PHC string, verified by the host ([`OperRequest`]).
    pub password_hash: String,
    /// `user@host` masks (a bare `host` means `*@host`); the host part is an IP mask (`addr`, `addr/bits`) or a
    /// wildcard mask of the client's host name.
    pub hosts: Vec<String>,
    /// The operator class granted (a class of the signed network config).
    pub class: String,
    /// Member server names narrowing the class's scope; `None`: the class's scope (`scope = "network"`).
    #[serde(default)]
    pub scope: Option<Vec<String>>,
    /// SHA-256 fingerprints of client certificates (hex, any case, `:` separators allowed): if any, the client must
    /// present one of them (a second factor; `532` otherwise).
    #[serde(default)]
    pub cert_sha256: Vec<String>,
}

impl fmt::Debug for OperBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OperBlock")
            .field("name", &self.name)
            .field("password_hash", &"<redacted>")
            .field("hosts", &self.hosts)
            .field("class", &self.class)
            .field("scope", &self.scope)
            .field("cert_sha256", &self.cert_sha256)
            .finish()
    }
}

impl OperBlock {
    /// One of `hosts` matches the client `user@host` (or its `ip`), as IRCu's `find_conf_exact`.
    pub fn matches_host(&self, user: &str, host: &str, ip: Option<IpAddr>) -> bool {
        self.hosts
            .iter()
            .any(|mask| host_mask_matches(mask, user, host, ip))
    }

    /// The client certificate `cert_sha256` satisfies the entry: it lists none, or the client's is among them.
    pub fn fingerprint_ok(&self, cert_sha256: Option<&str>) -> bool {
        if self.cert_sha256.is_empty() {
            return true;
        }
        cert_sha256.is_some_and(|have| {
            let have = normalize_fp(have);
            self.cert_sha256
                .iter()
                .any(|want| normalize_fp(want) == have)
        })
    }
}

/// `user@host` mask (or bare `host`) against a client.
fn host_mask_matches(mask: &str, user: &str, host: &str, ip: Option<IpAddr>) -> bool {
    let (umask, hmask) = mask.rsplit_once('@').unwrap_or(("*", mask));
    let user_ok = mask_matches_casefold(umask, user);
    if !user_ok {
        return false;
    }
    match IpMask::parse(hmask) {
        Some(net) => ip.is_some_and(|ip| net.contains(ip)),
        None => mask_matches_casefold(hmask, host),
    }
}

/// Hex digits only, lowercase.
pub fn normalize_fp(fp: &str) -> String {
    fp.chars()
        .filter(|c| *c != ':')
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// IRCu's `find_conf_exact` over `blocks`: the first entry named `name` (case-insensitively) one of whose hosts
/// matches the client.
pub fn find_block<'a>(
    blocks: &'a [OperBlock],
    name: &str,
    user: &str,
    host: &str,
    ip: Option<IpAddr>,
) -> Option<&'a OperBlock> {
    let name = casefold_rfc1459(name);
    blocks
        .iter()
        .find(|b| casefold_rfc1459(&b.name) == name && b.matches_host(user, host, ip))
}

/// Ask the host whether `password` matches the entry's `password_hash` (argon2id, verified off the server's
/// thread). Answered with [`OperResult`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperRequest {
    pub password: String,
    pub password_hash: String,
}

impl fmt::Debug for OperRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OperRequest")
            .field("password", &"<redacted>")
            .field("password_hash", &"<redacted>")
            .finish()
    }
}

/// The host's verdict on an [`OperRequest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OperResult {
    Match,
    Mismatch,
}

/// A client's operator grant: the replicated `User.oper` of its session (`None` without a user).
pub fn oper_grant(user: Option<&User>) -> Option<&OperGrant> {
    user.and_then(|u| u.oper.as_ref())
}

/// [`LocalModes::oper`] as an older build wrote it (the `OperStatus {name, global, privs}`, before operator classes)
/// reads as no grant: the operator must `OPER` again after such a hot-reload handover. A current grant reads as is.
fn lenient_grant<'de, D: Deserializer<'de>>(d: D) -> Result<Option<OperGrant>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Any {
        Grant(OperGrant),
        Old(serde::de::IgnoredAny),
    }
    Ok(match Option::<Any>::deserialize(d)? {
        Some(Any::Grant(g)) => Some(g),
        Some(Any::Old(_)) | None => None,
    })
}

/// The user modes a server keeps per connection (everything but `+i`), and the server notice mask.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalModes {
    /// The operator grant this server gave the connection (`OPER`, or services at login); the replicated
    /// `User::oper` is authoritative ([`oper_grant`]).
    #[serde(default, deserialize_with = "lenient_grant")]
    pub oper: Option<OperGrant>,
    #[serde(default)]
    pub wallops: bool,
    #[serde(default)]
    pub servnotice: bool,
    #[serde(default)]
    pub debug: bool,
    #[serde(default)]
    pub snomask: u32,
}

impl LocalModes {
    /// IRCu `IsAnOper`: `+o`.
    pub fn is_oper(&self) -> bool {
        self.oper.is_some()
    }

    /// Receives server notices with a bit of `mask`.
    pub fn wants(&self, mask: u32) -> bool {
        self.servnotice && self.snomask & mask != 0
    }

    /// The flags, with `invisible` from the state.
    pub fn umodes(&self, invisible: bool) -> Umodes {
        Umodes {
            oper: self.is_oper(),
            invisible,
            wallops: self.wallops,
            servnotice: self.servnotice,
            debug: self.debug,
        }
    }
}

/// The user mode flags of one client.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Umodes {
    pub oper: bool,
    pub invisible: bool,
    pub wallops: bool,
    pub servnotice: bool,
    pub debug: bool,
}

impl Umodes {
    /// IRCu `IsAnOper`.
    pub fn any_oper(&self) -> bool {
        self.oper
    }

    /// `(letter, set)` in IRCu's `userModeList` order (no `O`: operator classes).
    fn list(&self) -> [(char, bool); 5] {
        [
            ('o', self.oper),
            ('i', self.invisible),
            ('w', self.wallops),
            ('s', self.servnotice),
            ('g', self.debug),
        ]
    }

    /// `221`'s mode string: `+` and every set mode.
    pub fn to_mode_string(&self) -> String {
        std::iter::once('+')
            .chain(self.list().iter().filter(|(_, on)| *on).map(|(c, _)| *c))
            .collect()
    }
}

/// IRCu `send_umode` (`ALL_UMODES`): the changes from `before` to `after` in list order, the sign written whenever it
/// switches (`+ow-i`); empty if nothing changed.
pub fn umode_change(before: &Umodes, after: &Umodes) -> String {
    let mut out = String::new();
    let mut sign = None;
    for ((c, was), (_, is)) in before.list().into_iter().zip(after.list()) {
        if was == is {
            continue;
        }
        if sign != Some(is) {
            out.push(if is { '+' } else { '-' });
            sign = Some(is);
        }
        out.push(c);
    }
    out
}

/// What [`set_user_mode`] decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UmodeOutcome {
    pub after: Umodes,
    pub snomask: u32,
    /// Letters answered with `501`, in order.
    pub unknown: Vec<char>,
    /// Send `008` (a mask was given and the result is not empty).
    pub show_snomask: bool,
}

/// IRCu `set_user_mode` for a local client: `words` are the mode words after the nick (`+s`, `1024`, `-w`, …),
/// applied to `before` and the current mask `snomask`. A word that looks like a mask ([`is_snomask`]) right after
/// the word holding an `s` is that `s`'s mask.
pub fn set_user_mode(before: Umodes, snomask: u32, words: &[String]) -> UmodeOutcome {
    let mut f = before;
    let mut tmpmask = snomask;
    let mut stored = snomask;
    let mut given = false;
    let mut unknown = Vec::new();
    let mut adding = true;
    let mut p = 0;
    while p < words.len() {
        let word = words[p].clone();
        for c in word.chars() {
            match c {
                '+' => adding = true,
                '-' => adding = false,
                's' => {
                    match words.get(p + 1).filter(|w| is_snomask(w)) {
                        Some(arg) => {
                            given = true;
                            tmpmask = make_snomask(tmpmask, arg, adding);
                            p += 1;
                            tmpmask &= if f.any_oper() { SNO_ALL } else { SNO_USER };
                        }
                        None => {
                            tmpmask = match (adding, f.any_oper()) {
                                (false, _) => 0,
                                (true, true) => SNO_OPERDEFAULT,
                                (true, false) => SNO_DEFAULT,
                            };
                        }
                    }
                    f.servnotice = tmpmask != 0;
                }
                'w' => f.wallops = adding,
                'o' => {
                    if adding {
                        f.oper = true;
                    } else {
                        f.oper = false;
                        tmpmask = stored & !SNO_OPER;
                    }
                }
                'i' => f.invisible = adding,
                'g' => f.debug = adding,
                c => unknown.push(c),
            }
        }
        p += 1;
    }
    // Clients cannot make themselves operators.
    if !before.oper && f.oper {
        f.oper = false;
    }
    // HIS_SNOTICES_OPER_ONLY, HIS_DEBUG_OPER_ONLY (IRCu's defaults: on).
    if !f.any_oper() && !before.servnotice {
        f.servnotice = false;
        stored = 0;
    }
    if !f.any_oper() && !before.debug {
        f.debug = false;
    }
    let limit = if f.any_oper() { SNO_ALL } else { SNO_USER };
    let mut show_snomask = false;
    if f.servnotice {
        if tmpmask != stored {
            stored = tmpmask & limit;
        }
        show_snomask = stored != 0 && given;
    } else {
        stored = 0;
    }
    UmodeOutcome {
        after: f,
        snomask: stored,
        unknown,
        show_snomask,
    }
}

#[cfg(test)]
mod tests;
